package ws

import (
	"context"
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

type WGPeerSpec struct {
	PublicKey  string `json:"public_key"`
	VirtualIP  string `json:"virtual_ip"`
	AllowedIPs string `json:"allowed_ips"`
	Endpoint   string `json:"endpoint,omitempty"`
}

type WGNodeConfig struct {
	Enabled           bool         `json:"enabled"`
	Role              string       `json:"role"` // direct | hub
	ListenPort        int          `json:"listen_port"`
	VirtualIP         string       `json:"virtual_ip"`
	PrivateKey        string       `json:"private_key,omitempty"`
	Peers             []WGPeerSpec `json:"peers,omitempty"`
	AllowedVirtualIPs []string     `json:"allowed_virtual_ips,omitempty"`
}

type ACLSyncPayload struct {
	CommandID         string         `json:"command_id"`
	Version           int64          `json:"version"`
	SSHPort           int            `json:"ssh_port"`
	GitSSHPort        int            `json:"git_ssh_port"`
	FirewallMode      string         `json:"firewall_mode,omitempty"`       // monitor | partial | full
	FirewallOpenPorts string         `json:"firewall_open_ports,omitempty"` // CSV TCP ports kept public in partial mode
	ProtectedPorts    []acl.PortRule `json:"protected_ports,omitempty"`     // explicit per-node protected ports
	Rules             []ACLRule      `json:"rules"`
	WGConfig          *WGNodeConfig  `json:"wg_config,omitempty"`
	UpdatedAt         int64          `json:"updated_at"`
}

type BackupCommandPayload struct {
	CommandID     string `json:"command_id"`
	JobID         uint   `json:"job_id"`
	RunToken      string `json:"run_token"`
	Name          string `json:"name"`
	BackupType       string `json:"backup_type"`
	Target           string `json:"target"`
	Compression      string `json:"compression,omitempty"`
	CompressionLevel int    `json:"compression_level,omitempty"`
	ExcludePatterns  string `json:"exclude_patterns,omitempty"`
	LocalKeepDays    int    `json:"local_keep_days"`
	Bucket        string `json:"bucket"`
	Endpoint      string `json:"endpoint"`
	Region        string `json:"region"`
	Prefix        string `json:"prefix"`
	AccessKey     string `json:"access_key"`
	SecretKey     string `json:"secret_key"`
}

type UpgradeAgentPayload struct {
	CommandID      string `json:"command_id"`
	TargetVersion  string `json:"target_version"`
	Arch           string `json:"arch"`          // amd64, arm64
	DownloadPath   string `json:"download_path"` // relative path on center, e.g. /downloads/ops-agent-linux-amd64
	ExpectedSHA256 string `json:"expected_sha256"`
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
	mu                sync.RWMutex
	clients           map[uint]*clientConn
	nodeCaps          map[uint]map[string]bool       // negotiated capabilities across WSS & HTTPS poll
	pollQueues        map[uint][]AgentMessage        // HTTPS long-poll fallback command queue
	pendingBackupPoll map[uint]map[string]AgentMessage // unacked run_backup commands for poll loss re-delivery
	pollWaiters       map[uint][]chan struct{}
}

func NewHub() *Hub {
	return &Hub{
		clients:           make(map[uint]*clientConn),
		nodeCaps:          make(map[uint]map[string]bool),
		pollQueues:        make(map[uint][]AgentMessage),
		pendingBackupPoll: make(map[uint]map[string]AgentMessage),
		pollWaiters:       make(map[uint][]chan struct{}),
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
	if caps != nil {
		h.nodeCaps[nodeID] = caps
	}
	// Preserve non-sync_acl commands (e.g. run_backup) queued or unacked during disconnect and flush over WSS;
	// stale sync_acl items are superseded by the fresh full calibration snapshot pushed on reconnect.
	seenBackup := map[string]bool{}
	for _, item := range h.pollQueues[nodeID] {
		if item.Type != "sync_acl" {
			if id := extractCommandID(item); id != "" {
				seenBackup[id] = true
			}
			pendingNonACL = append(pendingNonACL, item)
		}
	}
	for id, item := range h.pendingBackupPoll[nodeID] {
		if !seenBackup[id] {
			pendingNonACL = append(pendingNonACL, item)
		}
	}
	delete(h.pollQueues, nodeID)
	delete(h.pendingBackupPoll, nodeID)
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

// SetNodeCapabilities records negotiated capabilities for a node across both WSS and HTTPS long-poll.
func (h *Hub) SetNodeCapabilities(nodeID uint, caps map[string]bool) {
	if caps == nil {
		return
	}
	h.mu.Lock()
	h.nodeCaps[nodeID] = caps
	h.mu.Unlock()
}

// HasCapability reports whether a node explicitly advertises the given capability.
// Returns (hasCap, capsKnown).
func (h *Hub) HasCapability(nodeID uint, capName string) (bool, bool) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	if c, ok := h.clients[nodeID]; ok && !c.closed && c.capabilities != nil {
		return c.capabilities[capName], true
	}
	if caps, ok := h.nodeCaps[nodeID]; ok && caps != nil {
		return caps[capName], true
	}
	return false, false
}

// AckPollCommand removes an unacked run_backup command from the HTTPS poll re-delivery buffer.
func (h *Hub) AckPollCommand(nodeID uint, cmdID string) {
	if cmdID == "" {
		return
	}
	h.mu.Lock()
	if m, ok := h.pendingBackupPoll[nodeID]; ok {
		delete(m, cmdID)
		if len(m) == 0 {
			delete(h.pendingBackupPoll, nodeID)
		}
	}
	h.mu.Unlock()
}

func extractCommandID(msg AgentMessage) string {
	var meta struct {
		CommandID string `json:"command_id"`
		RunToken  string `json:"run_token"`
	}
	_ = json.Unmarshal(msg.Payload, &meta)
	if meta.CommandID != "" {
		return meta.CommandID
	}
	return meta.RunToken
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
	return h.DrainPollCommandsCtx(context.Background(), nodeID, waitDur)
}

// DrainPollCommandsCtx supports request context cancellation and retains unacked run_backup commands
// in pendingBackupPoll so dropped HTTP poll responses are re-delivered on the next poll until ACKed.
func (h *Hub) DrainPollCommandsCtx(ctx context.Context, nodeID uint, waitDur time.Duration) []AgentMessage {
	collectLocked := func() []AgentMessage {
		var out []AgentMessage
		seen := map[string]bool{}
		// Re-deliver any unacked run_backup commands first
		for id, item := range h.pendingBackupPoll[nodeID] {
			seen[id] = true
			out = append(out, item)
		}
		if q := h.pollQueues[nodeID]; len(q) > 0 {
			for _, item := range q {
				if item.Type == "run_backup" || item.Type == "upgrade_agent" {
					if id := extractCommandID(item); id != "" {
						if seen[id] {
							continue
						}
						if h.pendingBackupPoll[nodeID] == nil {
							h.pendingBackupPoll[nodeID] = make(map[string]AgentMessage)
						}
						h.pendingBackupPoll[nodeID][id] = item
					}
				}
				out = append(out, item)
			}
			delete(h.pollQueues, nodeID)
		}
		return out
	}

	h.mu.Lock()
	if out := collectLocked(); len(out) > 0 {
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
	case <-ctx.Done():
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	// Always remove this waiter channel to prevent unbounded pollWaiters growth on timeouts/cancellations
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
	if ctx.Err() != nil {
		return nil
	}
	return collectLocked()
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
