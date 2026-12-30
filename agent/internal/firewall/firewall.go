package firewall

import (
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"ops-monitor/agent/internal/gate"
)

const (
	chainName     = "OPS_GUARD"
	stagingChain  = "OPS_GUARD_NEXT"
	oldBackupName = "OPS_GUARD_OLD"
)

// Executor abstracts iptables execution so unit tests can verify exact rules,
// atomic chain swap, and failure preservation without touching the host firewall.
type Executor interface {
	LookPath(file string) (string, error)
	Run(args ...string) error
}

type realExecutor struct{}

func (realExecutor) LookPath(file string) (string, error) { return exec.LookPath(file) }
func (realExecutor) Run(args ...string) error {
	cmd := exec.Command("iptables", args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("iptables %v: %v (%s)", args, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// ACLSnapshot is persisted locally (0600) so restarts and offline periods still enforce expiry.
type ACLSnapshot struct {
	Version        int64           `json:"version"`
	SSHPort        int             `json:"ssh_port"`
	GitSSHPort     int             `json:"git_ssh_port"`
	ProtectedPorts []gate.PortRule `json:"protected_ports,omitempty"`
	Rules          []gate.Rule     `json:"rules"`
	SavedAt        int64           `json:"saved_at"`
}

type ApplyResult struct {
	Status     string // applied, monitor_only, unsupported, partial_failed
	Message    string
	DurationMs int64
}

// Manager safely manages dedicated IPv4 iptables chain OPS_GUARD via atomic staging-chain swap.
// Public web ports (80/443) are NEVER blocked unless explicitly configured in ProtectedPorts.
// Note: Established TCP sessions and UDP conntrack entries continue under conntrack ESTABLISHED,RELATED
// and are not forcibly reset on rule expiry. IPv6 / pure nftables / Docker FORWARD chains are outside
// current IPv4 INPUT scope and explicitly documented.
type Manager struct {
	mu           sync.Mutex
	enabled      bool
	emergencyIPs []string
	snapshotPath string
	exec         Executor
	osOverride    string // for unit testing on non-linux hosts
	nowFn         func() time.Time
	lastSnap      *ACLSnapshot
	appliedDigest string // digest of last successfully applied active rule set
}

func New(enabled bool, emergencyIPs []string) *Manager {
	return &Manager{
		enabled:      enabled,
		emergencyIPs: emergencyIPs,
		exec:         realExecutor{},
		nowFn:        time.Now,
	}
}

func (m *Manager) SetSnapshotPath(p string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.snapshotPath = p
}

func (m *Manager) SetExecutorForTest(ex Executor, osName string, nowFn func() time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.exec = ex
	m.osOverride = osName
	if nowFn != nil {
		m.nowFn = nowFn
	}
}

// LoadAndApplyPersisted restores the latest ACL snapshot on agent startup (even while offline)
// and immediately filters out any rules that expired while the agent or host was down.
func (m *Manager) LoadAndApplyPersisted(gateUpdater func([]gate.Rule)) (*ACLSnapshot, ApplyResult) {
	m.mu.Lock()
	path := m.snapshotPath
	m.mu.Unlock()
	if strings.TrimSpace(path) == "" {
		return nil, ApplyResult{Status: "monitor_only", Message: "no persisted snapshot path"}
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, ApplyResult{Status: "monitor_only", Message: "no persisted snapshot yet"}
	}
	var snap ACLSnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		return nil, ApplyResult{Status: "partial_failed", Message: "corrupted local acl snapshot"}
	}
	activeRules := m.filterActiveRules(snap.Rules, m.nowFn().Unix())
	if gateUpdater != nil {
		gateUpdater(activeRules)
	}
	res := m.ApplySnapshot(snap)
	return &snap, res
}

// RefreshExpiredLocally checks if any cached rule expired since last applied snapshot (even while disconnected)
// and re-applies OPS_GUARD + local gate immediately so expired rules cannot accept new connections.
// If a previous expiry refresh failed, appliedDigest remains stale so the next tick retries automatically.
func (m *Manager) RefreshExpiredLocally(gateUpdater func([]gate.Rule)) (changed bool, res ApplyResult) {
	m.mu.Lock()
	if m.lastSnap == nil {
		m.mu.Unlock()
		return false, ApplyResult{Status: "monitor_only"}
	}
	snap := *m.lastSnap
	prevDigest := m.appliedDigest
	m.mu.Unlock()

	nowUnix := m.nowFn().Unix()
	activeRules := m.filterActiveRules(snap.Rules, nowUnix)
	curDigest := activeRuleDigest(activeRules)
	if curDigest == prevDigest {
		return false, ApplyResult{Status: "applied"}
	}
	log.Printf("[FIREWALL] local expiry/retry detected while offline/idle; refreshing OPS_GUARD (remaining active rules=%d)", len(activeRules))
	if gateUpdater != nil {
		gateUpdater(activeRules)
	}
	return true, m.ApplySnapshot(snap)
}

func (m *Manager) Apply(sshPort, gitSSHPort int, rules []gate.Rule) error {
	res := m.ApplySnapshot(ACLSnapshot{
		SSHPort:    sshPort,
		GitSSHPort: gitSSHPort,
		Rules:      rules,
	})
	if res.Status == "partial_failed" {
		return fmt.Errorf("%s", res.Message)
	}
	return nil
}

func (m *Manager) ApplySnapshot(snap ACLSnapshot) ApplyResult {
	start := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()

	nowUnix := m.nowFn().Unix()
	activeRules := m.filterActiveRules(snap.Rules, nowUnix)
	curDigest := activeRuleDigest(activeRules)
	snap.SavedAt = nowUnix
	m.lastSnap = &snap

	if strings.TrimSpace(m.snapshotPath) != "" {
		_ = persistSnapshot(m.snapshotPath, snap)
	}

	if !m.enabled {
		m.appliedDigest = curDigest
		return ApplyResult{
			Status:     "monitor_only",
			Message:    "Agent 处于安全仅监控模式 (--firewall=false)，规则已缓存至本地门禁但未修改宿主机 iptables",
			DurationMs: time.Since(start).Milliseconds(),
		}
	}

	targetOS := runtime.GOOS
	if m.osOverride != "" {
		targetOS = m.osOverride
	}
	if targetOS != "linux" {
		return ApplyResult{
			Status:     "unsupported",
			Message:    fmt.Sprintf("当前操作系统 (%s) 不支持 Linux iptables 规则应用", targetOS),
			DurationMs: time.Since(start).Milliseconds(),
		}
	}
	if _, err := m.exec.LookPath("iptables"); err != nil {
		return ApplyResult{
			Status:     "unsupported",
			Message:    fmt.Sprintf("未检测到 iptables 命令（纯 nftables 路径暂未自动接管）: %v", err),
			DurationMs: time.Since(start).Milliseconds(),
		}
	}

	sshPort := snap.SSHPort
	if sshPort <= 0 {
		sshPort = 22
	}

	cmds, unmatchedDesc, err := m.buildStagingCommands(sshPort, snap.GitSSHPort, snap.ProtectedPorts, activeRules)
	if err != nil {
		return ApplyResult{
			Status:     "partial_failed",
			Message:    fmt.Sprintf("防火墙规则预检失败（已保留现有规则未改动）: %v", err),
			DurationMs: time.Since(start).Milliseconds(),
		}
	}

	// 1. Prepare clean staging chain OPS_GUARD_NEXT (live OPS_GUARD remains untouched during staging!)
	_ = m.exec.Run("-F", stagingChain)
	_ = m.exec.Run("-X", stagingChain)
	if err := m.exec.Run("-N", stagingChain); err != nil {
		return ApplyResult{
			Status:     "partial_failed",
			Message:    fmt.Sprintf("创建临时预检链 %s 失败（原规则未受影响）: %v", stagingChain, err),
			DurationMs: time.Since(start).Milliseconds(),
		}
	}

	for _, args := range cmds {
		if err := m.exec.Run(args...); err != nil {
			// Rollback staging chain only; live OPS_GUARD is untouched!
			_ = m.exec.Run("-F", stagingChain)
			_ = m.exec.Run("-X", stagingChain)
			return ApplyResult{
				Status:     "partial_failed",
				Message:    fmt.Sprintf("应用临时链规则失败，已清理临时链并保留原 OPS_GUARD 规则: %v", err),
				DurationMs: time.Since(start).Milliseconds(),
			}
		}
	}

	// 2. Atomic swap: attach OPS_GUARD_NEXT at INPUT #1, detach old OPS_GUARD, rename OPS_GUARD_NEXT -> OPS_GUARD
	if err := m.exec.Run("-I", "INPUT", "1", "-j", stagingChain); err != nil {
		_ = m.exec.Run("-F", stagingChain)
		_ = m.exec.Run("-X", stagingChain)
		return ApplyResult{
			Status:     "partial_failed",
			Message:    fmt.Sprintf("挂载新链到 INPUT 失败（原规则未受影响）: %v", err),
			DurationMs: time.Since(start).Milliseconds(),
		}
	}

	// Remove old INPUT jump to OPS_GUARD if present, rename old chain out, rename staging -> OPS_GUARD
	hadOldJump := m.exec.Run("-C", "INPUT", "-j", chainName) == nil
	if hadOldJump {
		_ = m.exec.Run("-D", "INPUT", "-j", chainName)
	}
	_ = m.exec.Run("-F", oldBackupName)
	_ = m.exec.Run("-X", oldBackupName)
	_ = m.exec.Run("-E", chainName, oldBackupName)
	if err := m.exec.Run("-E", stagingChain, chainName); err != nil {
		// Full rollback: restore old chain name, restore INPUT jump to OPS_GUARD, detach and clean stagingChain
		_ = m.exec.Run("-E", oldBackupName, chainName)
		if hadOldJump {
			_ = m.exec.Run("-I", "INPUT", "1", "-j", chainName)
		}
		_ = m.exec.Run("-D", "INPUT", "-j", stagingChain)
		_ = m.exec.Run("-F", stagingChain)
		_ = m.exec.Run("-X", stagingChain)
		return ApplyResult{
			Status:     "partial_failed",
			Message:    fmt.Sprintf("原子切换链名失败，已回滚原 OPS_GUARD 与 INPUT 跳转: %v", err),
			DurationMs: time.Since(start).Milliseconds(),
		}
	}
	_ = m.exec.Run("-F", oldBackupName)
	_ = m.exec.Run("-X", oldBackupName)

	if unmatchedDesc != "" {
		return ApplyResult{
			Status:     "partial_failed",
			Message:    fmt.Sprintf("节点未配置对应受保护端口，以下协议端口规则未在防火墙生效（请在节点详情配置受保护端口）: %s", unmatchedDesc),
			DurationMs: time.Since(start).Milliseconds(),
		}
	}

	m.appliedDigest = curDigest
	return ApplyResult{
		Status:     "applied",
		Message:    fmt.Sprintf("已原子切换 OPS_GUARD (v%d, active_rules=%d, protected_port_rules=%d)", snap.Version, len(activeRules), len(snap.ProtectedPorts)),
		DurationMs: time.Since(start).Milliseconds(),
	}
}

func (m *Manager) buildStagingCommands(sshPort, gitSSHPort int, protectedPorts []gate.PortRule, rules []gate.Rule) ([][]string, string, error) {
	sshAllowed := map[string]bool{}
	gitAllowed := map[string]bool{}

	// Emergency static IPs default to SSH rescue only (least privilege)
	for _, ip := range m.emergencyIPs {
		if norm := normalizeSingleIPv4(ip); norm != "" {
			sshAllowed[norm] = true
		}
	}

	// Collect independent (ip, protocol, portRange) allowances for explicit port rules (NO cartesian product!)
	type protoPortAllow struct {
		ip    string
		proto string // tcp or udp
		start int
		end   int
	}
	allowSet := map[protoPortAllow]bool{}
	var allowList []protoPortAllow

	addAllow := func(ip, proto string, start, end int) {
		k := protoPortAllow{ip: ip, proto: proto, start: start, end: end}
		if !allowSet[k] {
			allowSet[k] = true
			allowList = append(allowList, k)
		}
	}

	matchedAllow := map[protoPortAllow]bool{}
	for _, r := range rules {
		norm := normalizeSingleIPv4(r.IP)
		if norm == "" {
			continue
		}
		for _, svc := range r.Services {
			switch strings.ToLower(strings.TrimSpace(svc)) {
			case "ssh":
				sshAllowed[norm] = true
			case "git":
				gitAllowed[norm] = true
			}
		}
		for _, pr := range r.PortRules {
			protos := expandProto(pr.Protocol)
			ranges := pr.Ranges
			if pr.AllPorts {
				ranges = []gate.PortRange{{Start: 1, End: 65535}}
			}
			for _, proto := range protos {
				for _, rng := range ranges {
					if rng.Start < 1 || rng.End > 65535 || rng.Start > rng.End {
						return nil, "", fmt.Errorf("invalid port range %d-%d", rng.Start, rng.End)
					}
					k := protoPortAllow{ip: norm, proto: proto, start: rng.Start, end: rng.End}
					// If TCP covers sshPort or gitSSHPort, also include in SSH/Git allow sets
					if proto == "tcp" {
						if rng.Start <= sshPort && sshPort <= rng.End {
							sshAllowed[norm] = true
							matchedAllow[k] = true
						}
						if gitSSHPort > 0 && rng.Start <= gitSSHPort && gitSSHPort <= rng.End {
							gitAllowed[norm] = true
							matchedAllow[k] = true
						}
					}
					// Add explicit rule scoped to protected ports (never unconditional INPUT ACCEPT!)
					addAllow(norm, proto, rng.Start, rng.End)
				}
			}
		}
	}

	cmds := [][]string{
		{"-A", stagingChain, "-i", "lo", "-j", "RETURN"},
		{"-A", stagingChain, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "RETURN"},
	}

	// Deterministic ordering for testability
	sshIPs := sortedKeys(sshAllowed)
	for _, ip := range sshIPs {
		cmds = append(cmds, []string{"-A", stagingChain, "-p", "tcp", "--dport", fmt.Sprintf("%d", sshPort), "-s", ip, "-j", "ACCEPT"})
	}
	cmds = append(cmds, []string{"-A", stagingChain, "-p", "tcp", "--dport", fmt.Sprintf("%d", sshPort), "-j", "DROP"})

	if gitSSHPort > 0 && gitSSHPort != sshPort {
		for _, ip := range sortedKeys(gitAllowed) {
			cmds = append(cmds, []string{"-A", stagingChain, "-p", "tcp", "--dport", fmt.Sprintf("%d", gitSSHPort), "-s", ip, "-j", "ACCEPT"})
		}
		cmds = append(cmds, []string{"-A", stagingChain, "-p", "tcp", "--dport", fmt.Sprintf("%d", gitSSHPort), "-j", "DROP"})
	}

	// Explicitly configured node protected ports: allow authorized (ip, proto, intersection(range, protected)) then DROP protected!
	// Public 80/443 or unlisted ports are NEVER touched or blocked!
	for _, pp := range protectedPorts {
		ppProtos := expandProto(pp.Protocol)
		ppRanges := pp.Ranges
		if pp.AllPorts {
			ppRanges = []gate.PortRange{{Start: 1, End: 65535}}
		}
		for _, proto := range ppProtos {
			for _, prng := range ppRanges {
				for _, al := range allowList {
					if al.proto != proto {
						continue
					}
					lo := maxInt(al.start, prng.Start)
					hi := minInt(al.end, prng.End)
					if lo <= hi {
						matchedAllow[al] = true
						cmds = append(cmds, []string{"-A", stagingChain, "-p", proto, "--dport", formatIptablesPort(lo, hi), "-s", al.ip, "-j", "ACCEPT"})
					}
				}
				cmds = append(cmds, []string{"-A", stagingChain, "-p", proto, "--dport", formatIptablesPort(prng.Start, prng.End), "-j", "DROP"})
			}
		}
	}

	var unmatched []string
	for _, al := range allowList {
		if !matchedAllow[al] {
			unmatched = append(unmatched, fmt.Sprintf("%s %s/%s", al.ip, al.proto, formatIptablesPort(al.start, al.end)))
		}
	}

	cmds = append(cmds, []string{"-A", stagingChain, "-j", "RETURN"})
	return cmds, strings.Join(unmatched, ", "), nil
}

func (m *Manager) filterActiveRules(rules []gate.Rule, nowUnix int64) []gate.Rule {
	out := make([]gate.Rule, 0, len(rules))
	for _, r := range rules {
		if r.ExpiresAt != 0 && r.ExpiresAt <= nowUnix {
			continue
		}
		out = append(out, r)
	}
	return out
}

func activeRuleDigest(rules []gate.Rule) string {
	b, _ := json.Marshal(rules)
	return string(b)
}

func persistSnapshot(path string, snap ACLSnapshot) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	b, err := json.Marshal(snap)
	if err != nil {
		return err
	}
	tmp := fmt.Sprintf("%s.tmp.%d", path, time.Now().UnixNano())
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func expandProto(p string) []string {
	switch strings.ToLower(strings.TrimSpace(p)) {
	case "tcp":
		return []string{"tcp"}
	case "udp":
		return []string{"udp"}
	case "both":
		return []string{"tcp", "udp"}
	default:
		return nil
	}
}

func formatIptablesPort(start, end int) string {
	if start == end {
		return fmt.Sprintf("%d", start)
	}
	return fmt.Sprintf("%d:%d", start, end)
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func normalizeSingleIPv4(s string) string {
	ip := net.ParseIP(strings.TrimSpace(s))
	if ip == nil || ip.To4() == nil {
		return ""
	}
	return ip.To4().String()
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
