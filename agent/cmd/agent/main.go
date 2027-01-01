package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"ops-monitor/agent/internal/backup"
	"ops-monitor/agent/internal/collector"
	"ops-monitor/agent/internal/config"
	"ops-monitor/agent/internal/firewall"
	"ops-monitor/agent/internal/gate"
	"ops-monitor/agent/internal/nginxgate"
	"ops-monitor/agent/internal/security"
	"ops-monitor/agent/internal/upgrade"
	"ops-monitor/agent/internal/wg"

	"github.com/gorilla/websocket"
)

type WireMessage struct {
	Type    string          `json:"type"`
	Payload json.RawMessage `json:"payload"`
}

type ACLSyncPayload struct {
	CommandID         string          `json:"command_id"`
	Version           int64           `json:"version"`
	SSHPort           int             `json:"ssh_port"`
	GitSSHPort        int             `json:"git_ssh_port"`
	FirewallMode      string          `json:"firewall_mode,omitempty"`
	FirewallOpenPorts string          `json:"firewall_open_ports,omitempty"`
	ProtectedPorts    []gate.PortRule `json:"protected_ports,omitempty"`
	Rules             []gate.Rule     `json:"rules"`
	WGConfig          *wg.NodeConfig  `json:"wg_config,omitempty"`
}

type CommandAckPayload struct {
	CommandID     string `json:"command_id"`
	CommandType   string `json:"command_type"`
	PolicyVersion int64  `json:"policy_version"`
	Status        string `json:"status"`
	Message       string `json:"message"`
	DurationMs    int64  `json:"duration_ms"`
}

type MetricsEnvelope struct {
	BootID         string  `json:"boot_id"`
	Seq            uint64  `json:"seq"`
	RecordedAt     int64   `json:"recorded_at"`
	Hostname       string  `json:"hostname"`
	OSInfo         string  `json:"os_info"`
	AgentVersion   string  `json:"agent_version"`
	CPUCores       int     `json:"cpu_cores"`
	MemTotalMB     uint64  `json:"mem_total_mb"`
	DiskTotalGB    float64 `json:"disk_total_gb"`
	CPUUsage       float64 `json:"cpu_usage"`
	MemUsage       float64 `json:"mem_usage"`
	DiskUsage      float64 `json:"disk_usage"`
	Load1          float64 `json:"load_1"`
	NetInKBps      float64 `json:"net_in_kbps"`
	NetOutKBps     float64 `json:"net_out_kbps"`
	UptimeSeconds  uint64  `json:"uptime_seconds"`
	ServicesJSON   string  `json:"services_json"`
	NginxSitesJSON string  `json:"nginx_sites_json"`
}

type registerResponse struct {
	NodeID            uint   `json:"node_id"`
	NodeCredential    string `json:"node_credential"`
	CredentialVersion int    `json:"credential_version"`
	Error             string `json:"error"`
}

// OfflineMetricsBuffer is a bounded FIFO ring buffer for disconnected metric samples.
type OfflineMetricsBuffer struct {
	mu    sync.Mutex
	max   int
	items []MetricsEnvelope
}

func NewOfflineMetricsBuffer(max int) *OfflineMetricsBuffer {
	if max <= 0 {
		max = 300
	}
	return &OfflineMetricsBuffer{max: max}
}

func (b *OfflineMetricsBuffer) Push(m MetricsEnvelope) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.items) >= b.max {
		b.items = b.items[1:]
	}
	b.items = append(b.items, m)
}

func (b *OfflineMetricsBuffer) PopBatch(limit int) []MetricsEnvelope {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.items) == 0 {
		return nil
	}
	n := len(b.items)
	if limit > 0 && limit < n {
		n = limit
	}
	out := append([]MetricsEnvelope(nil), b.items[:n]...)
	b.items = b.items[n:]
	return out
}

// RequeueFront restores unsent samples back to the front of the buffer (preserving order and bounded capacity).
func (b *OfflineMetricsBuffer) RequeueFront(items []MetricsEnvelope) {
	if len(items) == 0 {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	combined := make([]MetricsEnvelope, 0, len(items)+len(b.items))
	combined = append(combined, items...)
	combined = append(combined, b.items...)
	if len(combined) > b.max {
		combined = combined[len(combined)-b.max:]
	}
	b.items = combined
}

func (b *OfflineMetricsBuffer) Len() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.items)
}

type metricsAckResult struct {
	Seq   uint64 `json:"seq"`
	OK    bool   `json:"ok"`
	Error string `json:"error"`
}

// AgentTransport manages a single-writer bidirectional WSS channel with priority queues
// and automatic HTTPS long-poll fallback using the exact same TLS config & credential.
type AgentTransport struct {
	cfg      *config.Config
	tlsCfg   *tls.Config
	nodeCred string
	httpCli  *http.Client

	mu               sync.RWMutex
	wsActive         bool
	centerStreamOK   bool
	centerMetricsAck bool
	lastRTTMs        int64
	highPri          chan []byte // ACKs, security events, pings
	lowPri           chan []byte // streaming metrics

	ackMu      sync.Mutex
	metricsAck map[uint64]chan metricsAckResult

	seenMu        sync.Mutex
	seenCmdIDs    map[string]time.Time
	seenCmdFile   string // 0600 file persisting executed backup command IDs ONLY (never stores cloud secrets!)
	lastACLVer    int64
}

func NewAgentTransport(cfg *config.Config, tlsCfg *tls.Config, nodeCred string) *AgentTransport {
	seenFile := ""
	if cfg != nil && strings.TrimSpace(cfg.BackupWorkDir) != "" {
		seenFile = filepath.Join(cfg.BackupWorkDir, ".executed_backup_cmds.json")
	}
	t := &AgentTransport{
		cfg:         cfg,
		tlsCfg:      tlsCfg,
		nodeCred:    nodeCred,
		httpCli:     newHTTPClient(tlsCfg, 30*time.Second),
		highPri:     make(chan []byte, 64),
		lowPri:      make(chan []byte, 32),
		metricsAck:  make(map[uint64]chan metricsAckResult),
		seenCmdIDs:  make(map[string]time.Time),
		seenCmdFile: seenFile,
	}
	t.loadSeenCommands()
	return t
}

func (t *AgentTransport) loadSeenCommands() {
	if strings.TrimSpace(t.seenCmdFile) == "" {
		return
	}
	raw, err := os.ReadFile(t.seenCmdFile)
	if err != nil {
		return
	}
	var m map[string]int64
	if err := json.Unmarshal(raw, &m); err != nil {
		return
	}
	cutoff := time.Now().Add(-24 * time.Hour)
	for k, ts := range m {
		tm := time.Unix(ts, 0)
		if tm.After(cutoff) {
			t.seenCmdIDs[k] = tm
		}
	}
}

func (t *AgentTransport) persistSeenCommandsLocked() {
	if strings.TrimSpace(t.seenCmdFile) == "" {
		return
	}
	_ = os.MkdirAll(filepath.Dir(t.seenCmdFile), 0o700)
	out := make(map[string]int64, len(t.seenCmdIDs))
	for k, ts := range t.seenCmdIDs {
		out[k] = ts.Unix()
	}
	b, err := json.Marshal(out)
	if err != nil {
		return
	}
	tmp := fmt.Sprintf("%s.tmp.%d", t.seenCmdFile, time.Now().UnixNano())
	if err := os.WriteFile(tmp, b, 0o600); err == nil {
		_ = os.Rename(tmp, t.seenCmdFile)
	}
}

func (t *AgentTransport) SetCenterCapabilities(headerVal string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.centerStreamOK = false
	t.centerMetricsAck = false
	for _, item := range strings.Split(headerVal, ",") {
		switch strings.TrimSpace(item) {
		case "stream_metrics":
			t.centerStreamOK = true
		case "metrics_ack":
			t.centerMetricsAck = true
		}
	}
}

func (t *AgentTransport) LastACLVersion() int64 {
	t.seenMu.Lock()
	defer t.seenMu.Unlock()
	return t.lastACLVer
}

func (t *AgentTransport) SetLastACLVersion(ver int64) {
	t.seenMu.Lock()
	defer t.seenMu.Unlock()
	if ver > t.lastACLVer {
		t.lastACLVer = ver
	}
}

func (t *AgentTransport) ResolveMetricsAck(res metricsAckResult) {
	t.ackMu.Lock()
	ch, ok := t.metricsAck[res.Seq]
	if ok {
		delete(t.metricsAck, res.Seq)
	}
	t.ackMu.Unlock()
	if ok {
		select {
		case ch <- res:
		default:
		}
	}
}

func (t *AgentTransport) SendSecurityEvent(ev security.EventPayload) bool {
	if !t.IsWSActive() {
		return false
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		return false
	}
	env, err := json.Marshal(WireMessage{Type: "security_event", Payload: raw})
	if err != nil {
		return false
	}
	select {
	case t.highPri <- env:
		return true
	default:
		return false
	}
}

func (t *AgentTransport) IsWSActive() bool {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.wsActive
}

func (t *AgentTransport) setWSActive(v bool) {
	t.mu.Lock()
	t.wsActive = v
	t.mu.Unlock()
}

// MarkCommandSeen prevents duplicate execution across WSS and HTTPS long-poll switches.
func (t *AgentTransport) MarkCommandSeen(cmdID string) bool {
	if strings.TrimSpace(cmdID) == "" {
		return false
	}
	t.seenMu.Lock()
	defer t.seenMu.Unlock()
	if len(t.seenCmdIDs) > 1000 {
		cutoff := time.Now().Add(-1 * time.Hour)
		for k, ts := range t.seenCmdIDs {
			if ts.Before(cutoff) {
				delete(t.seenCmdIDs, k)
			}
		}
	}
	if _, exists := t.seenCmdIDs[cmdID]; exists {
		return true
	}
	t.seenCmdIDs[cmdID] = time.Now()
	t.persistSeenCommandsLocked()
	return false
}

func (t *AgentTransport) SendAck(ack CommandAckPayload) {
	raw, _ := json.Marshal(ack)
	env, _ := json.Marshal(WireMessage{Type: "ack", Payload: raw})

	if t.IsWSActive() {
		select {
		case t.highPri <- env:
			return
		default:
		}
	}
	// Fallback: send ACK over HTTPS POST /api/agent/ack (same TLS + credential)
	req, err := http.NewRequest(http.MethodPost, t.cfg.ServerURL+"/api/agent/ack", bytes.NewReader(raw))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Node-Token", t.nodeCred)
	req.Header.Set("X-Agent-Capabilities", "stream_metrics,port_rules,metrics_ack,pong_rtt")
	resp, err := t.httpCli.Do(req)
	if err != nil {
		log.Printf("[ACK] HTTPS fallback ack failed (cmd=%s): %v", ack.CommandID, err)
		return
	}
	_ = resp.Body.Close()
}

func (t *AgentTransport) SendMetrics(m MetricsEnvelope) error {
	raw, _ := json.Marshal(m)
	// P2: stream metrics over WSS ONLY when enabled, connected, AND center negotiated stream_metrics;
	// wait for center metrics_ack so DB/disconnect failures are never falsely treated as persisted!
	t.mu.RLock()
	canStream := t.cfg.StreamMetrics && t.wsActive && t.centerStreamOK
	expectAck := t.centerMetricsAck
	t.mu.RUnlock()

	if canStream {
		env, _ := json.Marshal(WireMessage{Type: "metrics", Payload: raw})
		var ackCh chan metricsAckResult
		if expectAck {
			ackCh = make(chan metricsAckResult, 1)
			t.ackMu.Lock()
			t.metricsAck[m.Seq] = ackCh
			t.ackMu.Unlock()
		}
		select {
		case t.lowPri <- env:
			if !expectAck {
				return nil
			}
			timer := time.NewTimer(5 * time.Second)
			defer timer.Stop()
			select {
			case res := <-ackCh:
				if !res.OK {
					return fmt.Errorf("center metrics_ack error: %s", res.Error)
				}
				return nil
			case <-timer.C:
				t.ackMu.Lock()
				delete(t.metricsAck, m.Seq)
				t.ackMu.Unlock()
				// Fall through to HTTPS fallback on WSS ack timeout
			}
		default:
			if expectAck {
				t.ackMu.Lock()
				delete(t.metricsAck, m.Seq)
				t.ackMu.Unlock()
			}
			// lowPri full: do not block control plane; fall through to HTTPS or buffer
		}
	}

	req, err := http.NewRequest(http.MethodPost, t.cfg.ServerURL+"/api/agent/metrics", bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Node-Token", t.nodeCred)
	req.Header.Set("X-Agent-Capabilities", "stream_metrics,port_rules,metrics_ack,pong_rtt")
	resp, err := t.httpCli.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized {
		return fmt.Errorf("HTTP 401 unauthorized (credential rotated or revoked)")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}

func buildTLSConfig(cfg *config.Config) (*tls.Config, error) {
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if caPath := strings.TrimSpace(cfg.CACertFile); caPath != "" {
		pemBytes, err := os.ReadFile(caPath)
		if err != nil {
			return nil, fmt.Errorf("read --ca-cert %s: %w", caPath, err)
		}
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("no valid PEM certificates found in --ca-cert %s", caPath)
		}
	}
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		RootCAs:    pool,
	}
	if pin := strings.TrimSpace(cfg.CertPinSHA256); pin != "" {
		tlsCfg.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return fmt.Errorf("server presented no TLS certificate")
			}
			sum := sha256.Sum256(rawCerts[0])
			actual := hex.EncodeToString(sum[:])
			if actual != pin {
				return fmt.Errorf("TLS certificate SHA-256 fingerprint mismatch (expected %s, got %s)", pin, actual)
			}
			return nil
		}
	}
	return tlsCfg, nil
}

func newHTTPClient(tlsCfg *tls.Config, timeout time.Duration) *http.Client {
	tr := &http.Transport{TLSClientConfig: tlsCfg}
	return &http.Client{Timeout: timeout, Transport: tr}
}

func loadCredentialFromFile(path string) (string, error) {
	if strings.TrimSpace(path) == "" {
		return "", fmt.Errorf("empty credential path")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	cred := strings.TrimSpace(string(raw))
	if cred == "" {
		return "", fmt.Errorf("credential file is empty")
	}
	return cred, nil
}

func saveCredentialAtomically(path, cred string) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmpPath := fmt.Sprintf("%s.tmp.%d", path, time.Now().UnixNano())
	if err := os.WriteFile(tmpPath, []byte(cred+"\n"), 0o600); err != nil {
		return err
	}
	if err := os.Chmod(tmpPath, 0o600); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return os.Rename(tmpPath, path)
}

func exchangeRegisterToken(cfg *config.Config, tlsCfg *tls.Config, regToken string) (string, error) {
	payload, _ := json.Marshal(map[string]string{
		"register_token": regToken,
		"os_info":        fmt.Sprintf("%s/%s", runtime.GOOS, runtime.GOARCH),
		"agent_version":  "v0.1.7",
	})
	req, err := http.NewRequest(http.MethodPost, cfg.ServerURL+"/api/agent/register", bytes.NewReader(payload))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Register-Token", regToken)

	client := newHTTPClient(tlsCfg, 15*time.Second)
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 16*1024))
	var parsed registerResponse
	_ = json.Unmarshal(body, &parsed)
	if resp.StatusCode != http.StatusOK || strings.TrimSpace(parsed.NodeCredential) == "" {
		if parsed.Error != "" {
			return "", fmt.Errorf("register rejected (HTTP %d): %s", resp.StatusCode, parsed.Error)
		}
		return "", fmt.Errorf("register failed (HTTP %d)", resp.StatusCode)
	}
	if err := saveCredentialAtomically(cfg.CredFile, parsed.NodeCredential); err != nil {
		return "", fmt.Errorf("save credential file failed: %w", err)
	}
	log.Printf("[AGENT] node registration succeeded (node_id=%d, cred_version=%d, stored=%s mode=0600)", parsed.NodeID, parsed.CredentialVersion, cfg.CredFile)
	return parsed.NodeCredential, nil
}

func resolveNodeCredential(cfg *config.Config, tlsCfg *tls.Config) (string, error) {
	if regTok := strings.TrimSpace(cfg.RegisterToken); regTok != "" {
		return exchangeRegisterToken(cfg, tlsCfg, regTok)
	}
	if cred, err := loadCredentialFromFile(cfg.CredFile); err == nil {
		return cred, nil
	}
	if legacy := strings.TrimSpace(cfg.NodeToken); legacy != "" {
		log.Println("[AGENT] warning: using legacy --token/OPS_NODE_TOKEN; please migrate to --cred-file (0600) via one-time registration")
		return legacy, nil
	}
	return "", fmt.Errorf("no node credential found: provide OPS_REGISTER_TOKEN or valid --cred-file (%s)", cfg.CredFile)
}

func jitteredBackoff(attempt int) time.Duration {
	if attempt < 0 {
		attempt = 0
	}
	if attempt > 6 {
		attempt = 6
	}
	base := time.Second << uint(attempt) // 1s, 2s, 4s, 8s, 16s, 32s, 64s
	if base > 60*time.Second {
		base = 60 * time.Second
	}
	var b [2]byte
	_, _ = rand.Read(b[:])
	jitterPct := int(binary.BigEndian.Uint16(b[:]) % 25) // 0..24%
	return base + (base * time.Duration(jitterPct) / 100)
}

func main() {
	cfg := config.Load()

	tlsCfg, err := buildTLSConfig(cfg)
	if err != nil {
		log.Fatalf("[AGENT] TLS trust config error: %v", err)
	}

	nodeCred, err := resolveNodeCredential(cfg, tlsCfg)
	if err != nil {
		log.Fatalf("[AGENT] %v", err)
	}
	if cfg.RegisterOnly {
		log.Println("[AGENT] --register-only completed successfully.")
		return
	}

	gateSrv := gate.New(cfg.GateListenAddr, cfg.EmergencyIPs)
	gateSrv.Start()

	if sniListen := strings.TrimSpace(os.Getenv("AGENT_SNI_LISTEN")); sniListen != "" {
		gateSrv.StartSNIGateway(gate.SNIGatewayConfig{
			ListenAddr:       sniListen,
			UpstreamAddr:     strings.TrimSpace(os.Getenv("AGENT_SNI_UPSTREAM")),
			ProtectedDomains: gate.ParseProtectedDomains(os.Getenv("AGENT_SNI_PROTECTED_DOMAINS")),
		})
	}

	if cfg.FirewallEnabled {
		if len(cfg.EmergencyIPs) == 0 {
			log.Println("[AGENT] WARNING: firewall management enabled without --emergency-ips; ensure cloud VNC rescue console is accessible")
		} else {
			log.Printf("[AGENT] firewall management enabled with %d emergency IP(s)", len(cfg.EmergencyIPs))
		}
	} else {
		log.Println("[AGENT] running in safe monitor-only mode (--firewall=false); host iptables will not be modified")
	}
	fw := firewall.New(cfg.FirewallEnabled, cfg.EmergencyIPs)
	fw.SetSnapshotPath(cfg.SnapshotFile)
	wgMgr := wg.New(filepath.Dir(cfg.SnapshotFile))

	// P0.5: Immediately restore persisted ACL snapshot on startup & expire stale rules even if center is offline!
	persistedSnap, _ := fw.LoadAndApplyPersisted(gateSrv.UpdateRules)
	if persistedSnap != nil && persistedSnap.WGConfig != nil {
		if note, werr := wgMgr.Apply(persistedSnap.WGConfig); werr != nil {
			log.Printf("[WG] startup apply warning: %v", werr)
		} else if note != "" {
			log.Printf("[WG] startup: %s", note)
		}
	}

	// P0.5: Local expiry timer ensures expired grants are revoked locally even while disconnected
	go func() {
		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()
		for range ticker.C {
			fw.RefreshExpiredLocally(gateSrv.UpdateRules)
		}
	}()

	transport := NewAgentTransport(cfg, tlsCfg, nodeCred)
	if persistedSnap != nil && persistedSnap.Version > 0 {
		transport.SetLastACLVersion(persistedSnap.Version)
	}
	offlineBuf := NewOfflineMetricsBuffer(300)

	// Share center TLS config (--ca-cert / --cert-pin-sha256) with backup, security & self-upgrader
	bk := backup.New(cfg.BackupWorkDir, cfg.ServerURL, nodeCred)
	bk.SetCenterClient(newHTTPClient(tlsCfg, 30*time.Second))
	sec := security.New(cfg.ServerURL, nodeCred)
	sec.SetCenterClient(newHTTPClient(tlsCfg, 15*time.Second))
	sec.SetWSSender(transport.SendSecurityEvent)
	sec.Start()

	gateSrv.SetOnDenied(func(ip, service, host string) {
		targetDesc := service
		if host != "" {
			targetDesc = fmt.Sprintf("%s (%s)", service, host)
		}
		transport.SendSecurityEvent(security.EventPayload{
			EventType: "gate_444_block",
			Severity:  "P2",
			Title:     fmt.Sprintf("444 隐身门禁拦截未授权访问: %s", targetDesc),
			Detail:    fmt.Sprintf("未授权来源 IP %s 尝试访问受保护应用 %s，已被本机 Nginx 444 隐身门禁静默阻断", ip, targetDesc),
			SourceIP:  ip,
		})
	})

	exePath, _ := os.Executable()
	upg := upgrade.New(cfg.ServerURL, nodeCred, newHTTPClient(tlsCfg, 2*time.Minute), exePath, filepath.Dir(cfg.SnapshotFile))
	if cmdID, st, msg, hasPending := upg.VerifyOrRollbackOnStartup(func() error {
		req, err := http.NewRequest(http.MethodGet, cfg.ServerURL+"/api/health", nil)
		if err != nil {
			return err
		}
		resp, err := transport.httpCli.Do(req)
		if err != nil {
			return err
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("health HTTP %d", resp.StatusCode)
		}
		return nil
	}); hasPending {
		log.Printf("[UPGRADE] startup verification result: cmd=%s status=%s msg=%s", cmdID, st, msg)
		transport.SendAck(CommandAckPayload{
			CommandID:   cmdID,
			CommandType: "upgrade_agent",
			Status:      st,
			Message:     msg,
		})
		if st == "rolled_back" {
			os.Exit(0)
		}
	}

	handleMessage := func(msg WireMessage) {
		switch msg.Type {
		case "sync_acl":
			var payload ACLSyncPayload
			if err := json.Unmarshal(msg.Payload, &payload); err != nil {
				return
			}
			// Monotonic policy version guard: ignore stale ACL versions, but advance lastACLVer ONLY AFTER ApplySnapshot succeeds!
			transport.seenMu.Lock()
			if payload.Version > 0 && payload.Version < transport.lastACLVer {
				transport.seenMu.Unlock()
				return
			}
			transport.seenMu.Unlock()

			// Apply firewall BEFORE updating local gate so gate never opens ahead of failed firewall rules
			res := fw.ApplySnapshot(firewall.ACLSnapshot{
				Version:           payload.Version,
				SSHPort:           payload.SSHPort,
				GitSSHPort:        payload.GitSSHPort,
				FirewallMode:      payload.FirewallMode,
				FirewallOpenPorts: payload.FirewallOpenPorts,
				ProtectedPorts:    payload.ProtectedPorts,
				Rules:             payload.Rules,
				WGConfig:          payload.WGConfig,
			})
			if payload.WGConfig != nil {
				if wgNote, wgErr := wgMgr.Apply(payload.WGConfig); wgErr != nil {
					log.Printf("[WG] apply warning: %v", wgErr)
					res.Message += "；[WireGuard] " + wgErr.Error()
				} else if wgNote != "" {
					res.Message += "；[WireGuard] " + wgNote
				}
			}
			if res.Status == "applied" || res.Status == "monitor_only" {
				transport.SetLastACLVersion(payload.Version)
				gateRules := append([]gate.Rule(nil), payload.Rules...)
				if payload.WGConfig != nil && payload.WGConfig.Enabled {
					for _, vip := range payload.WGConfig.AllowedVirtualIPs {
						if strings.TrimSpace(vip) != "" {
							gateRules = append(gateRules, gate.Rule{
								IP:       strings.TrimSpace(vip),
								Services: []string{"ssh", "git", "jenkins"},
								Type:     "wireguard",
							})
						}
					}
				}
				gateSrv.UpdateRules(gateRules)
			}
			transport.SendAck(CommandAckPayload{
				CommandID:     payload.CommandID,
				CommandType:   "sync_acl",
				PolicyVersion: payload.Version,
				Status:        res.Status,
				Message:       res.Message,
				DurationMs:    res.DurationMs,
			})

		case "run_backup":
			var cmd backup.JobCommand
			if err := json.Unmarshal(msg.Payload, &cmd); err != nil {
				return
			}
			cmdID := cmd.RunToken
			if transport.MarkCommandSeen(cmdID) {
				log.Printf("[BACKUP] duplicate command_id=%s ignored (idempotent)", cmdID)
				return
			}
			transport.SendAck(CommandAckPayload{
				CommandID:   cmdID,
				CommandType: "run_backup",
				Status:      "received",
				Message:     "节点已收到备份指令，准备执行",
			})
			go func(c backup.JobCommand, id string) {
				start := time.Now()
				transport.SendAck(CommandAckPayload{
					CommandID:   id,
					CommandType: "run_backup",
					Status:      "running",
					Message:     "备份任务执行中",
				})
				c.RunToken = id
				if err := bk.Execute(c); err != nil {
					transport.SendAck(CommandAckPayload{
						CommandID:   id,
						CommandType: "run_backup",
						Status:      "failed",
						Message:     fmt.Sprintf("备份任务执行失败: %v", err),
						DurationMs:  time.Since(start).Milliseconds(),
					})
					return
				}
				transport.SendAck(CommandAckPayload{
					CommandID:   id,
					CommandType: "run_backup",
					Status:      "succeeded",
					Message:     "备份任务已成功打包并上传至对象存储",
					DurationMs:  time.Since(start).Milliseconds(),
				})
			}(cmd, cmdID)

		case "upgrade_agent":
			var cmd upgrade.Command
			if err := json.Unmarshal(msg.Payload, &cmd); err != nil {
				return
			}
			if transport.MarkCommandSeen(cmd.CommandID) {
				log.Printf("[UPGRADE] duplicate command_id=%s ignored (idempotent)", cmd.CommandID)
				return
			}
			transport.SendAck(CommandAckPayload{
				CommandID:   cmd.CommandID,
				CommandType: "upgrade_agent",
				Status:      "received",
				Message:     fmt.Sprintf("已收到升级指令，目标版本 %s", cmd.TargetVersion),
			})
			go func(c upgrade.Command) {
				start := time.Now()
				err := upg.Execute(c, func(st, message string) {
					transport.SendAck(CommandAckPayload{
						CommandID:   c.CommandID,
						CommandType: "upgrade_agent",
						Status:      st,
						Message:     message,
						DurationMs:  time.Since(start).Milliseconds(),
					})
				})
				if err != nil {
					transport.SendAck(CommandAckPayload{
						CommandID:   c.CommandID,
						CommandType: "upgrade_agent",
						Status:      "failed",
						Message:     err.Error(),
						DurationMs:  time.Since(start).Milliseconds(),
					})
				}
			}(cmd)

		case "toggle_nginx_gate":
			var cmd struct {
				RequestID string `json:"request_id"`
				ConfPath  string `json:"conf_path"`
				Service   string `json:"service"`
				Enable    bool   `json:"enable"`
			}
			if err := json.Unmarshal(msg.Payload, &cmd); err != nil {
				return
			}
			go func() {
				err := nginxgate.SetSiteGate(cmd.ConfPath, cmd.Service, cmd.Enable)
				sites := nginxgate.DiscoverSites()
				sitesJSON, _ := json.Marshal(sites)
				resp := map[string]any{
					"request_id":       cmd.RequestID,
					"ok":               err == nil,
					"nginx_sites_json": string(sitesJSON),
				}
				if err != nil {
					resp["error"] = err.Error()
				}
				rawPayload, _ := json.Marshal(resp)
				env, _ := json.Marshal(WireMessage{Type: "nginx_gate_result", Payload: rawPayload})
				select {
				case transport.highPri <- env:
				default:
				}
			}()

		case "exec_terminal":
			var cmd struct {
				RequestID string `json:"request_id"`
				Command   string `json:"command"`
				Cwd       string `json:"cwd"`
			}
			if err := json.Unmarshal(msg.Payload, &cmd); err != nil {
				return
			}
			go func() {
				out, nextCwd, exitCode := runTerminalCommand(cmd.Command, cmd.Cwd)
				resp := map[string]any{
					"request_id": cmd.RequestID,
					"output":     out,
					"cwd":        nextCwd,
					"exit_code":  exitCode,
				}
				rawPayload, _ := json.Marshal(resp)
				env, _ := json.Marshal(WireMessage{Type: "terminal_output", Payload: rawPayload})
				select {
				case transport.highPri <- env:
				default:
				}
			}()

		case "metrics_ack":
			var ack metricsAckResult
			if err := json.Unmarshal(msg.Payload, &ack); err == nil {
				transport.ResolveMetricsAck(ack)
			}

		case "pong":
			var p struct {
				SentUnixMs int64 `json:"sent_unix_ms"`
			}
			if err := json.Unmarshal(msg.Payload, &p); err == nil && p.SentUnixMs > 0 {
				rtt := time.Now().UnixMilli() - p.SentUnixMs
				if rtt >= 0 && rtt < 60000 {
					transport.mu.Lock()
					transport.lastRTTMs = rtt
					transport.mu.Unlock()
				}
			}
		}
	}

	// Start periodic metrics collector + offline ring-buffer replay
	col := collector.New()
	go reportMetricsLoop(cfg, transport, offlineBuf, col, sec)

	// Maintain persistent bidirectional WSS with exponential backoff + jitter + continuous HTTPS long-poll fallback
	wsURL := strings.Replace(cfg.ServerURL, "https://", "wss://", 1)
	wsURL = strings.Replace(wsURL, "http://", "ws://", 1)
	wsURL += "/api/agent/ws"

	dialer := *websocket.DefaultDialer
	dialer.TLSClientConfig = tlsCfg
	headers := http.Header{}
	headers.Set("X-Node-Token", nodeCred)
	headers.Set("X-Agent-Capabilities", "stream_metrics,port_rules,metrics_ack,pong_rtt")

	failCount := 0
	nextWSProbe := time.Now()
	for {
		if time.Now().Before(nextWSProbe) {
			// Continuous HTTPS long-poll while waiting for next WSS recovery probe (never sleeps 60s+!)
			pollOnce(transport, handleMessage)
			continue
		}

		log.Printf("[AGENT] connecting to center server WS: %s", cfg.ServerURL)
		conn, resp, err := dialer.Dial(wsURL, headers)
		if err != nil {
			status := 0
			if resp != nil {
				status = resp.StatusCode
			}
			failCount++
			wait := jitteredBackoff(failCount - 1)
			log.Printf("[AGENT] WS connect failed (status=%d, attempt=%d): %v", status, failCount, err)

			if status == http.StatusUnauthorized {
				time.Sleep(wait)
				continue
			}
			nextWSProbe = time.Now().Add(wait)
			if failCount >= 2 {
				pollOnce(transport, handleMessage)
			} else {
				time.Sleep(wait)
			}
			continue
		}

		// Reset backoff on successful WS connection & negotiate capabilities
		failCount = 0
		if resp != nil {
			transport.SetCenterCapabilities(resp.Header.Get("X-Center-Capabilities"))
		}
		transport.setWSActive(true)
		log.Println("[AGENT] WS connected")

		_ = conn.SetReadDeadline(time.Now().Add(60 * time.Second))
		conn.SetPongHandler(func(string) error {
			_ = conn.SetReadDeadline(time.Now().Add(60 * time.Second))
			return nil
		})

		done := make(chan struct{})
		// Single write goroutine with highPri > lowPri priority
		go func(c *websocket.Conn) {
			pingTicker := time.NewTicker(20 * time.Second)
			defer pingTicker.Stop()
			for {
				select {
				case <-done:
					return
				case msg := <-transport.highPri:
					_ = c.SetWriteDeadline(time.Now().Add(10 * time.Second))
					if err := c.WriteMessage(websocket.TextMessage, msg); err != nil {
						return
					}
					continue
				default:
				}
				select {
				case <-done:
					return
				case msg := <-transport.highPri:
					_ = c.SetWriteDeadline(time.Now().Add(10 * time.Second))
					if err := c.WriteMessage(websocket.TextMessage, msg); err != nil {
						return
					}
				case msg := <-transport.lowPri:
					_ = c.SetWriteDeadline(time.Now().Add(10 * time.Second))
					if err := c.WriteMessage(websocket.TextMessage, msg); err != nil {
						return
					}
				case <-pingTicker.C:
					transport.mu.RLock()
					rtt := transport.lastRTTMs
					transport.mu.RUnlock()
					p, _ := json.Marshal(map[string]int64{
						"sent_unix_ms": time.Now().UnixMilli(),
						"rtt_ms":       rtt,
					})
					env, _ := json.Marshal(WireMessage{Type: "ping", Payload: p})
					_ = c.SetWriteDeadline(time.Now().Add(10 * time.Second))
					if err := c.WriteMessage(websocket.TextMessage, env); err != nil {
						return
					}
				}
			}
		}(conn)

		for {
			_, raw, err := conn.ReadMessage()
			if err != nil {
				log.Printf("[AGENT] WS disconnected: %v", err)
				break
			}
			_ = conn.SetReadDeadline(time.Now().Add(60 * time.Second))
			var msg WireMessage
			if err := json.Unmarshal(raw, &msg); err != nil {
				continue
			}
			handleMessage(msg)
		}

		transport.setWSActive(false)
		close(done)
		_ = conn.Close()
		nextWSProbe = time.Now().Add(jitteredBackoff(0))
	}
}

func pollOnce(t *AgentTransport, handle func(WireMessage)) {
	pollURL := fmt.Sprintf("%s/api/agent/poll?wait=15&last_ver=%d", t.cfg.ServerURL, t.LastACLVersion())
	req, err := http.NewRequest(http.MethodGet, pollURL, nil)
	if err != nil {
		return
	}
	req.Header.Set("X-Node-Token", t.nodeCred)
	req.Header.Set("X-Agent-Capabilities", "stream_metrics,port_rules,metrics_ack,pong_rtt")
	resp, err := t.httpCli.Do(req)
	if err != nil {
		log.Printf("[POLL] HTTPS fallback poll failed: %v", err)
		time.Sleep(2 * time.Second)
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		log.Printf("[POLL] HTTPS fallback poll returned HTTP %d", resp.StatusCode)
		time.Sleep(2 * time.Second)
		return
	}
	var res struct {
		Commands []WireMessage `json:"commands"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&res); err == nil {
		for _, cmd := range res.Commands {
			handle(cmd)
		}
	}
}

func reportMetricsLoop(cfg *config.Config, t *AgentTransport, buf *OfflineMetricsBuffer, col *collector.Collector, sec *security.Watcher) {
	interval := time.Duration(cfg.ReportInterval) * time.Second
	if interval < 2*time.Second {
		interval = 10 * time.Second
	}
	var seq uint64
	bootBytes := make([]byte, 8)
	_, _ = rand.Read(bootBytes)
	bootID := hex.EncodeToString(bootBytes)

	sendSample := func() {
		m := col.Collect()
		sec.CheckHighCPUProcess(m.CPUUsage)
		env := MetricsEnvelope{
			BootID:         bootID,
			Seq:            atomic.AddUint64(&seq, 1),
			RecordedAt:     time.Now().Unix(),
			Hostname:       m.Hostname,
			OSInfo:         m.OSInfo,
			AgentVersion:   m.AgentVersion,
			CPUCores:       m.CPUCores,
			MemTotalMB:     m.MemTotalMB,
			DiskTotalGB:    m.DiskTotalGB,
			CPUUsage:       m.CPUUsage,
			MemUsage:       m.MemUsage,
			DiskUsage:      m.DiskUsage,
			Load1:          m.Load1,
			NetInKBps:      m.NetInKBps,
			NetOutKBps:     m.NetOutKBps,
			UptimeSeconds:  m.UptimeSeconds,
			ServicesJSON:   m.ServicesJSON,
			NginxSitesJSON: m.NginxSitesJSON,
		}
		if err := t.SendMetrics(env); err != nil {
			log.Printf("[METRICS] report error (buffered=%d): %v", buf.Len()+1, err)
			buf.Push(env)
			return
		}
		// Rate-limited replay of up to 5 buffered offline samples per tick; preserve ALL unsent items on error!
		if buf.Len() > 0 {
			batch := buf.PopBatch(5)
			for i, old := range batch {
				if err := t.SendMetrics(old); err != nil {
					buf.RequeueFront(batch[i:])
					break
				}
			}
		}
	}

	sendSample()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for range ticker.C {
		sendSample()
	}
}

func runTerminalCommand(rawCmd, cwd string) (string, string, int) {
	cmdText := strings.TrimSpace(rawCmd)
	if cmdText == "" {
		return "", cwd, 0
	}
	dir := strings.TrimSpace(cwd)
	if dir == "" {
		dir = "/root"
	}
	if _, err := os.Stat(dir); err != nil {
		dir = "/"
	}

	const marker = "__AEGIS_CWD_MARKER__"
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	wrapped := fmt.Sprintf("%s\n__ec=$?\nprintf '\\n%s%%s' \"$PWD\"\nexit $__ec", cmdText, marker)
	c := exec.CommandContext(ctx, "bash", "-c", wrapped)
	c.Dir = dir
	c.Env = append(os.Environ(), "TERM=xterm-256color")

	var buf bytes.Buffer
	c.Stdout = &buf
	c.Stderr = &buf

	err := c.Run()
	exitCode := 0
	if err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			return buf.String() + "\n[命令执行超时（30秒）已终止]", dir, 124
		}
		if ee, ok := err.(*exec.ExitError); ok {
			exitCode = ee.ExitCode()
		} else {
			exitCode = 1
		}
	}

	out := buf.String()
	nextCwd := dir
	if idx := strings.LastIndex(out, marker); idx >= 0 {
		nextCwd = strings.TrimSpace(out[idx+len(marker):])
		out = strings.TrimRight(out[:idx], "\r\n")
	}
	if len(out) > 32768 {
		out = out[len(out)-32768:]
	}
	return out, nextCwd, exitCode
}
