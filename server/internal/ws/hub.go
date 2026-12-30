package ws

import (
	"encoding/json"
	"log"
	"sync"
	"time"

	"ops-monitor/server/internal/acl"

	"github.com/gorilla/websocket"
)

const (
	maxMessageSize = 512 * 1024 // 512 KB
	pongWait       = 60 * time.Second
	pingPeriod     = 25 * time.Second
	maxPollQueue   = 64
)

type AgentMessage struct {
	Type    string          `json:"type"` // sync_acl, run_backup, ping, ack, metrics, security_event
	Payload json.RawMessage `json:"payload"`
}

type ACLRule struct {
	IP        string         `json:"ip"`
	Services  []string       `json:"services"`             // legacy: ssh, git, jenkins
	PortRules []acl.PortRule `json:"port_rules,omitempty"` // explicit protocol/port combinations
	Type      string         `json:"type"`                 // dynamic, fixed_jenkins, emergency
	ExpiresAt int64          `json:"expires_at"`           // Unix timestamp; 0 means permanent
}

type ACLSyncPayload struct {
	CommandID      string         `json:"command_id"`
	Version        int64          `json:"version"`
	SSHPort        int            `json:"ssh_port"`
	GitSSHPort     int            `json:"git_ssh_port"`
	ProtectedPorts []acl.PortRule `json:"protected_ports,omitempty"` // explicit per-node protected ports
	Rules          []ACLRule      `json:"rules"`
	UpdatedAt      int64          `json:"updated_at"`
}

type BackupCommandPayload struct {
	CommandID     string `json:"command_id"`
	JobID         uint   `json:"job_id"`
	RunToken      string `json:"run_token"`
	Name          string `json:"name"`
	BackupType    string `json:"backup_type"`
	Target        string `json:"target"`
	LocalKeepDays int    `json:"local_keep_days"`
	Bucket        string `json:"bucket"`
	Endpoint      string `json:"endpoint"`
	Region        string `json:"region"`
	Prefix        string `json:"prefix"`
	AccessKey     string `json:"access_key"`
	SecretKey     string `json:"secret_key"`
}

type CommandAckPayload struct {
	CommandID     string `json:"command_id"`
	CommandType   string `json:"command_type"` // sync_acl, run_backup
	PolicyVersion int64  `json:"policy_version"`
	Status        string `json:"status"` // applied, partial_failed, monitor_only, unsupported, received, running, succeeded, failed
	Message       string `json:"message"`
	DurationMs    int64  `json:"duration_ms"`
}

type clientConn struct {
	nodeID       uint
	conn         *websocket.Conn
	highPri      chan []byte // control commands (sync_acl, revoke, run_backup)
	lowPri       chan []byte // low priority traffic (pong, metrics_ack)
	capabilities map[string]bool
	closed       bool
}

type Hub struct {
	mu          sync.RWMutex
	clients     map[uint]*clientConn
	pollQueues  map[uint][]AgentMessage // HTTPS long-poll fallback command queue
	pollWaiters map[uint][]chan struct{}
}

func NewHub() *Hub {
	return &Hub{
		clients:     make(map[uint]*clientConn),
		pollQueues:  make(map[uint][]AgentMessage),
		pollWaiters: make(map[uint][]chan struct{}),
	}
}

func (h *Hub) Register(nodeID uint, conn *websocket.Conn) *clientConn {
	return h.RegisterWithCaps(nodeID, conn, nil)
}

func (h *Hub) RegisterWithCaps(nodeID uint, conn *websocket.Conn, caps map[string]bool) *clientConn {
	conn.SetReadLimit(maxMessageSize)
	_ = conn.SetReadDeadline(time.Now().Add(pongWait))
	conn.SetPongHandler(func(string) error {
		_ = conn.SetReadDeadline(time.Now().Add(pongWait))
		return nil
	})

	c := &clientConn{
		nodeID:       nodeID,
		conn:         conn,
		highPri:      make(chan []byte, 64),
		lowPri:       make(chan []byte, 64),
		capabilities: caps,
	}
	var pendingNonACL []AgentMessage
	h.mu.Lock()
	if old, ok := h.clients[nodeID]; ok && !old.closed {
		old.closed = true
		close(old.highPri)
		close(old.lowPri)
		_ = old.conn.Close()
	}
	h.clients[nodeID] = c
	// Preserve non-sync_acl commands (e.g. run_backup) queued during disconnect and flush over WSS;
	// stale sync_acl items are superseded by the fresh full calibration snapshot pushed on reconnect.
	for _, item := range h.pollQueues[nodeID] {
		if item.Type != "sync_acl" {
			pendingNonACL = append(pendingNonACL, item)
		}
	}
	delete(h.pollQueues, nodeID)
	h.mu.Unlock()

	go c.writePump()

	for _, item := range pendingNonACL {
		if raw, err := json.Marshal(item); err == nil {
			h.mu.RLock()
			if !c.closed {
				select {
				case c.highPri <- raw:
				default:
					log.Printf("[WS] failed to flush queued %s to reconnected node %d: highPri full", item.Type, nodeID)
				}
			}
			h.mu.RUnlock()
		}
	}
	return c
}

// HasCapability reports whether a connected node explicitly advertises the given capability.
// Returns (hasCap, capsAdvertised).
func (h *Hub) HasCapability(nodeID uint, capName string) (bool, bool) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	c, ok := h.clients[nodeID]
	if !ok || c.closed {
		return false, false
	}
	if c.capabilities == nil {
		return false, false
	}
	return c.capabilities[capName], true
}

// SendLowPri sends a non-control response (such as pong or metrics_ack) to a connected WS node.
func (h *Hub) SendLowPri(nodeID uint, msgType string, payload any) bool {
	raw, err := json.Marshal(payload)
	if err != nil {
		return false
	}
	envelope, err := json.Marshal(AgentMessage{Type: msgType, Payload: raw})
	if err != nil {
		return false
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	c, ok := h.clients[nodeID]
	if !ok || c.closed {
		return false
	}
	select {
	case c.lowPri <- envelope:
		return true
	default:
		return false
	}
}

func (h *Hub) Unregister(nodeID uint, c *clientConn) {
	h.mu.Lock()
	if cur, ok := h.clients[nodeID]; ok && cur == c && !c.closed {
		delete(h.clients, nodeID)
		c.closed = true
		close(c.highPri)
		close(c.lowPri)
	}
	h.mu.Unlock()
}

func (h *Hub) Disconnect(nodeID uint) {
	h.mu.Lock()
	if cur, ok := h.clients[nodeID]; ok {
		delete(h.clients, nodeID)
		if !cur.closed {
			cur.closed = true
			close(cur.highPri)
			close(cur.lowPri)
		}
		_ = cur.conn.Close()
	}
	delete(h.pollQueues, nodeID)
	h.mu.Unlock()
}

func (h *Hub) IsConnected(nodeID uint) bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	c, ok := h.clients[nodeID]
	return ok && !c.closed
}

// SendToNode sends a high-priority control command over WSS if connected; otherwise enqueues
// into the bounded HTTPS long-poll fallback queue and wakes any active long-poller.
// Returns (sentOverWS bool).
func (h *Hub) SendToNode(nodeID uint, msgType string, payload any) bool {
	raw, err := json.Marshal(payload)
	if err != nil {
		return false
	}
	msg := AgentMessage{
		Type:    msgType,
		Payload: raw,
	}
	envelope, err := json.Marshal(msg)
	if err != nil {
		return false
	}

	h.mu.Lock()
	defer h.mu.Unlock()

	if c, ok := h.clients[nodeID]; ok && !c.closed {
		select {
		case c.highPri <- envelope:
			return true
		default:
			log.Printf("[WS] high-priority send buffer full for node %d", nodeID)
			return false
		}
	}

	// Enqueue for HTTPS long-poll fallback (keep only latest sync_acl to avoid stale backlog)
	q := h.pollQueues[nodeID]
	if msgType == "sync_acl" {
		filtered := q[:0]
		for _, item := range q {
			if item.Type != "sync_acl" {
				filtered = append(filtered, item)
			}
		}
		q = filtered
	}
	if len(q) >= maxPollQueue {
		q = q[1:]
	}
	q = append(q, msg)
	h.pollQueues[nodeID] = q
	for _, ch := range h.pollWaiters[nodeID] {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
	delete(h.pollWaiters, nodeID)
	return false
}

// DrainPollCommands returns queued commands immediately or waits up to waitDur for HTTPS long-polling.
func (h *Hub) DrainPollCommands(nodeID uint, waitDur time.Duration) []AgentMessage {
	h.mu.Lock()
	if q := h.pollQueues[nodeID]; len(q) > 0 {
		out := append([]AgentMessage(nil), q...)
		delete(h.pollQueues, nodeID)
		h.mu.Unlock()
		return out
	}
	if waitDur <= 0 {
		h.mu.Unlock()
		return nil
	}
	ch := make(chan struct{}, 1)
	h.pollWaiters[nodeID] = append(h.pollWaiters[nodeID], ch)
	h.mu.Unlock()

	timer := time.NewTimer(waitDur)
	defer timer.Stop()
	select {
	case <-ch:
	case <-timer.C:
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	// Always remove this waiter channel to prevent unbounded pollWaiters growth on timeouts
	if waiters := h.pollWaiters[nodeID]; len(waiters) > 0 {
		filtered := waiters[:0]
		for _, w := range waiters {
			if w != ch {
				filtered = append(filtered, w)
			}
		}
		if len(filtered) == 0 {
			delete(h.pollWaiters, nodeID)
		} else {
			h.pollWaiters[nodeID] = filtered
		}
	}
	if q := h.pollQueues[nodeID]; len(q) > 0 {
		out := append([]AgentMessage(nil), q...)
		delete(h.pollQueues, nodeID)
		return out
	}
	return nil
}

func (c *clientConn) writePump() {
	ticker := time.NewTicker(pingPeriod)
	defer func() {
		ticker.Stop()
		_ = c.conn.Close()
	}()
	for {
		// Prioritize highPri control messages over lowPri
		select {
		case msg, ok := <-c.highPri:
			if !ok {
				_ = c.conn.WriteMessage(websocket.CloseMessage, []byte{})
				return
			}
			_ = c.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if err := c.conn.WriteMessage(websocket.TextMessage, msg); err != nil {
				return
			}
			continue
		default:
		}

		select {
		case msg, ok := <-c.highPri:
			if !ok {
				_ = c.conn.WriteMessage(websocket.CloseMessage, []byte{})
				return
			}
			_ = c.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if err := c.conn.WriteMessage(websocket.TextMessage, msg); err != nil {
				return
			}
		case msg, ok := <-c.lowPri:
			if !ok {
				return
			}
			_ = c.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if err := c.conn.WriteMessage(websocket.TextMessage, msg); err != nil {
				return
			}
		case <-ticker.C:
			_ = c.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if err := c.conn.WriteMessage(websocket.PingMessage, nil); err != nil {
				return
			}
		}
	}
}
