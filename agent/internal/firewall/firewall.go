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
	"ops-monitor/agent/internal/wg"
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
	Version           int64           `json:"version"`
	SSHPort           int             `json:"ssh_port"`
	GitSSHPort        int             `json:"git_ssh_port"`
	FirewallMode      string          `json:"firewall_mode,omitempty"`       // "" (legacy), "monitor", "partial", "full"
	FirewallOpenPorts string          `json:"firewall_open_ports,omitempty"` // CSV TCP ports kept public in partial mode
	ProtectedPorts    []gate.PortRule `json:"protected_ports,omitempty"`
	Rules             []gate.Rule     `json:"rules"`
	WGConfig          *wg.NodeConfig  `json:"wg_config,omitempty"`
	SavedAt           int64           `json:"saved_at"`
}

// HostFirewallBackup snapshots the host's original firewall configuration & daemon states
// BEFORE our first takeover, so switching back to "monitor" restores everything cleanly.
type HostFirewallBackup struct {
	SavedAt         int64  `json:"saved_at"`
	IPTablesRules   string `json:"iptables_rules"`
	FirewalldExists bool   `json:"firewalld_exists"`
	FirewalldActive bool   `json:"firewalld_active"`
	UFWExists       bool   `json:"ufw_exists"`
	UFWActive       bool   `json:"ufw_active"`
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
	pendingSnap   *ACLSnapshot // latest target snapshot to apply/retry
	appliedSnap   *ACLSnapshot // last snapshot that actually succeeded
	appliedDigest string       // full digest (version, ssh/git ports, protected ports, active rules) of appliedSnap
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
// Gate rules are updated ONLY AFTER firewall application succeeds (applied or monitor_only).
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
	res := m.ApplySnapshot(snap)
	if (res.Status == "applied" || res.Status == "monitor_only") && gateUpdater != nil {
		activeRules := m.filterActiveRules(snap.Rules, m.nowFn().Unix())
		gateUpdater(activeRules)
	}
	if res.Status != "applied" && res.Status != "monitor_only" {
		return nil, res
	}
	return &snap, res
}

// RefreshExpiredLocally checks if the full snapshot state (version, SSH/Git ports, protected ports,
// or active non-expired rules) differs from appliedDigest, and retries/applies OPS_GUARD immediately.
// Gate rules are updated ONLY AFTER firewall application succeeds.
func (m *Manager) RefreshExpiredLocally(gateUpdater func([]gate.Rule)) (changed bool, res ApplyResult) {
	m.mu.Lock()
	target := m.pendingSnap
	if target == nil {
		target = m.appliedSnap
	}
	if target == nil {
		m.mu.Unlock()
		return false, ApplyResult{Status: "monitor_only"}
	}
	snap := *target
	prevDigest := m.appliedDigest
	m.mu.Unlock()

	nowUnix := m.nowFn().Unix()
	activeRules := m.filterActiveRules(snap.Rules, nowUnix)
	curDigest := fullSnapshotDigest(snap, activeRules)
	if curDigest == prevDigest {
		return false, ApplyResult{Status: "applied"}
	}
	log.Printf("[FIREWALL] local expiry/retry detected; refreshing OPS_GUARD (v%d, ssh=%d, active_rules=%d)", snap.Version, snap.SSHPort, len(activeRules))
	res = m.ApplySnapshot(snap)
	if (res.Status == "applied" || res.Status == "monitor_only") && gateUpdater != nil {
		gateUpdater(activeRules)
	}
	return true, res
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
	curDigest := fullSnapshotDigest(snap, activeRules)
	snap.SavedAt = nowUnix

	// P0-2: Independently validate ProtectedPorts against public web/control TCP 80/443 BEFORE touching iptables or saving!
	if err := validateProtectedPortsSafe(snap.ProtectedPorts); err != nil {
		return ApplyResult{
			Status:     "partial_failed",
			Message:    fmt.Sprintf("拒绝危险受保护端口配置（未修改任何防火墙链与本地快照）: %v", err),
			DurationMs: time.Since(start).Milliseconds(),
		}
	}

	// Keep pendingSnap in memory for retry; NEVER overwrite appliedSnap or disk snapshot before success!
	snapCopy := snap
	m.pendingSnap = &snapCopy

	// P0-3: Pre-stage temp snapshot file BEFORE touching iptables!
	// If disk/directory is unwritable, fail immediately with 0 iptables commands executed.
	var stagedTmpPath string
	if strings.TrimSpace(m.snapshotPath) != "" {
		tmpPath, perr := stageSnapshotTemp(m.snapshotPath, snap)
		if perr != nil {
			return ApplyResult{
				Status:     "partial_failed",
				Message:    fmt.Sprintf("预写本地快照临时文件失败（未修改任何防火墙链与已应用状态）: %v", perr),
				DurationMs: time.Since(start).Milliseconds(),
			}
		}
		stagedTmpPath = tmpPath
	}
	cleanupStagedTmp := func() {
		if stagedTmpPath != "" {
			_ = os.Remove(stagedTmpPath)
			stagedTmpPath = ""
		}
	}

	effectiveEnabled := m.enabled
	if snap.FirewallMode == "full" || snap.FirewallMode == "partial" {
		effectiveEnabled = true
	} else if snap.FirewallMode == "monitor" {
		effectiveEnabled = false
	}

	if !effectiveEnabled {
		restoredNote := ""
		// If explicitly switched back to monitor mode on Linux, cleanly detach OPS_GUARD & restore original host firewall backup
		if snap.FirewallMode == "monitor" {
			targetOS := runtime.GOOS
			if m.osOverride != "" {
				targetOS = m.osOverride
			}
			if targetOS == "linux" {
				if _, err := m.exec.LookPath("iptables"); err == nil {
					for i := 0; i < 4; i++ {
						if err := m.exec.Run("-D", "INPUT", "-j", chainName); err != nil {
							break
						}
					}
					_ = m.exec.Run("-F", chainName)
					_ = m.exec.Run("-X", chainName)
				}
				if m.osOverride == "" {
					if note, restored := m.restoreHostFirewallBackup(); restored {
						restoredNote = "；" + note
					}
				}
			}
		}
		if stagedTmpPath != "" {
			if err := commitSnapshotTemp(stagedTmpPath, m.snapshotPath); err != nil {
				cleanupStagedTmp()
				return ApplyResult{
					Status:     "partial_failed",
					Message:    fmt.Sprintf("本地快照落盘提交失败（未推进已应用状态）: %v", err),
					DurationMs: time.Since(start).Milliseconds(),
				}
			}
			stagedTmpPath = ""
		}
		m.appliedSnap = &snapCopy
		m.appliedDigest = curDigest
		return ApplyResult{
			Status:     "monitor_only",
			Message:    "节点当前处于只读监控模式，规则已缓存至本地门禁" + restoredNote,
			DurationMs: time.Since(start).Milliseconds(),
		}
	}

	// Before first takeover on a real Linux host, snapshot the pristine host firewall config & daemon state
	if (snap.FirewallMode == "full" || snap.FirewallMode == "partial") && m.osOverride == "" && runtime.GOOS == "linux" {
		m.ensureHostFirewallBackup()
	}

	targetOS := runtime.GOOS
	if m.osOverride != "" {
		targetOS = m.osOverride
	}
	if targetOS != "linux" {
		cleanupStagedTmp()
		return ApplyResult{
			Status:     "unsupported",
			Message:    fmt.Sprintf("当前操作系统 (%s) 不支持 Linux iptables 规则应用", targetOS),
			DurationMs: time.Since(start).Milliseconds(),
		}
	}
	if _, err := m.exec.LookPath("iptables"); err != nil {
		cleanupStagedTmp()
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

	var (
		cmds             [][]string
		appliedSummary   string
		uncoveredSummary string
		err              error
	)
	if snap.FirewallMode == "full" {
		cmds, appliedSummary = m.buildTakeoverCommands(activeRules, nil, snap.WGConfig)
	} else if snap.FirewallMode == "partial" {
		cmds, appliedSummary = m.buildTakeoverCommands(activeRules, parseOpenPortsCSV(snap.FirewallOpenPorts), snap.WGConfig)
	} else {
		cmds, appliedSummary, uncoveredSummary, err = m.buildStagingCommands(sshPort, snap.GitSSHPort, snap.ProtectedPorts, activeRules)
	}
	if err != nil {
		cleanupStagedTmp()
		// Pre-check rejected (e.g. zero intersection with protected ports) BEFORE touching iptables!
		return ApplyResult{
			Status:     "partial_failed",
			Message:    fmt.Sprintf("防火墙规则预检未通过（已保留原规则未改动）: %v", err),
			DurationMs: time.Since(start).Milliseconds(),
		}
	}

	// 1. Prepare clean staging chain OPS_GUARD_NEXT (live OPS_GUARD remains untouched during staging!)
	_ = m.exec.Run("-F", stagingChain)
	_ = m.exec.Run("-X", stagingChain)
	if err := m.exec.Run("-N", stagingChain); err != nil {
		cleanupStagedTmp()
		return ApplyResult{
			Status:     "partial_failed",
			Message:    fmt.Sprintf("创建临时预检链 %s 失败（原规则未受影响）: %v", stagingChain, err),
			DurationMs: time.Since(start).Milliseconds(),
		}
	}

	for _, args := range cmds {
		if err := m.exec.Run(args...); err != nil {
			cleanupStagedTmp()
			// Rollback staging chain only; live OPS_GUARD is untouched!
			var rbErrs []string
			if rerr := m.exec.Run("-F", stagingChain); rerr != nil {
				rbErrs = append(rbErrs, rerr.Error())
			}
			if rerr := m.exec.Run("-X", stagingChain); rerr != nil {
				rbErrs = append(rbErrs, rerr.Error())
			}
			rbNote := ""
			if len(rbErrs) > 0 {
				rbNote = "；[回滚告警] 清理临时链异常: " + strings.Join(rbErrs, "; ")
			}
			return ApplyResult{
				Status:     "partial_failed",
				Message:    fmt.Sprintf("应用临时链规则失败，已保留原 OPS_GUARD 规则: %v%s", err, rbNote),
				DurationMs: time.Since(start).Milliseconds(),
			}
		}
	}

	// 2. Atomic swap: attach OPS_GUARD_NEXT at INPUT #1, detach old OPS_GUARD, rename OPS_GUARD_NEXT -> OPS_GUARD
	if err := m.exec.Run("-I", "INPUT", "1", "-j", stagingChain); err != nil {
		cleanupStagedTmp()
		_ = m.exec.Run("-F", stagingChain)
		_ = m.exec.Run("-X", stagingChain)
		return ApplyResult{
			Status:     "partial_failed",
			Message:    fmt.Sprintf("挂载新链到 INPUT 失败（原规则未受影响）: %v", err),
			DurationMs: time.Since(start).Milliseconds(),
		}
	}

	// Remove old INPUT jump to OPS_GUARD if present, rename old chain out, rename staging -> OPS_GUARD
	// Keep OPS_GUARD_OLD intact until snapshot commit succeeds!
	hadOldJump := m.exec.Run("-C", "INPUT", "-j", chainName) == nil
	if hadOldJump {
		_ = m.exec.Run("-D", "INPUT", "-j", chainName)
	}
	_ = m.exec.Run("-F", oldBackupName)
	_ = m.exec.Run("-X", oldBackupName)
	_ = m.exec.Run("-E", chainName, oldBackupName)
	if err := m.exec.Run("-E", stagingChain, chainName); err != nil {
		cleanupStagedTmp()
		// Full rollback: restore old chain name, restore INPUT jump to OPS_GUARD, detach and clean stagingChain
		var rbErrs []string
		if rerr := m.exec.Run("-E", oldBackupName, chainName); rerr != nil {
			rbErrs = append(rbErrs, "恢复旧链名失败: "+rerr.Error())
		}
		if hadOldJump {
			if rerr := m.exec.Run("-I", "INPUT", "1", "-j", chainName); rerr != nil {
				rbErrs = append(rbErrs, "恢复 INPUT 跳转失败: "+rerr.Error())
			}
		}
		if rerr := m.exec.Run("-D", "INPUT", "-j", stagingChain); rerr != nil {
			rbErrs = append(rbErrs, "摘除临时链跳转失败: "+rerr.Error())
		}
		_ = m.exec.Run("-F", stagingChain)
		_ = m.exec.Run("-X", stagingChain)
		rbNote := "已回滚原 OPS_GUARD 与 INPUT 跳转"
		if len(rbErrs) > 0 {
			rbNote = "[回滚失败告警] " + strings.Join(rbErrs, "; ")
		}
		return ApplyResult{
			Status:     "partial_failed",
			Message:    fmt.Sprintf("原子切换链名失败（%s）: %v", rbNote, err),
			DurationMs: time.Since(start).Milliseconds(),
		}
	}

	// 3. Commit pre-staged snapshot BEFORE deleting OPS_GUARD_OLD; if commit fails, roll back to OPS_GUARD_OLD!
	if stagedTmpPath != "" {
		if err := commitSnapshotTemp(stagedTmpPath, m.snapshotPath); err != nil {
			cleanupStagedTmp()
			var rbErrs []string
			if rerr := m.exec.Run("-D", "INPUT", "-j", chainName); rerr != nil {
				rbErrs = append(rbErrs, "摘除新链 INPUT 跳转失败: "+rerr.Error())
			}
			_ = m.exec.Run("-F", chainName)
			_ = m.exec.Run("-X", chainName)
			if rerr := m.exec.Run("-E", oldBackupName, chainName); rerr != nil {
				rbErrs = append(rbErrs, "恢复 OPS_GUARD_OLD 失败: "+rerr.Error())
			}
			if hadOldJump {
				if rerr := m.exec.Run("-I", "INPUT", "1", "-j", chainName); rerr != nil {
					rbErrs = append(rbErrs, "恢复原 INPUT 跳转失败: "+rerr.Error())
				}
			}
			rbNote := "已回滚恢复原 OPS_GUARD 链"
			if len(rbErrs) > 0 {
				rbNote = "[回滚失败告警] " + strings.Join(rbErrs, "; ")
			}
			return ApplyResult{
				Status:     "partial_failed",
				Message:    fmt.Sprintf("本地快照提交失败（%s）: %v", rbNote, err),
				DurationMs: time.Since(start).Milliseconds(),
			}
		}
		stagedTmpPath = ""
	}

	// Clean up old backup chain ONLY AFTER both iptables swap AND snapshot commit succeeded!
	_ = m.exec.Run("-F", oldBackupName)
	_ = m.exec.Run("-X", oldBackupName)

	m.appliedSnap = &snapCopy
	m.appliedDigest = curDigest

	msg := fmt.Sprintf("已原子切换 OPS_GUARD (v%d, active_rules=%d, protected_port_rules=%d", snap.Version, len(activeRules), len(snap.ProtectedPorts))
	if appliedSummary != "" {
		msg += ", 实际生效交集=" + appliedSummary
	}
	if uncoveredSummary != "" {
		msg += "; 未配置受保护范围项=" + uncoveredSummary
	}
	msg += ")"
	return ApplyResult{
		Status:     "applied",
		Message:    msg,
		DurationMs: time.Since(start).Milliseconds(),
	}
}

func validateProtectedPortsSafe(protectedPorts []gate.PortRule) error {
	reservedTCP := []int{80, 443}
	for idx, pp := range protectedPorts {
		protos := expandProto(pp.Protocol)
		hasTCP := false
		for _, p := range protos {
			if p == "tcp" {
				hasTCP = true
				break
			}
		}
		if !hasTCP {
			continue
		}
		if pp.AllPorts {
			return fmt.Errorf("第 %d 条受保护端口规则包含 TCP 全端口，覆盖公共端口 80/443", idx+1)
		}
		for _, rng := range pp.Ranges {
			for _, port := range reservedTCP {
				if rng.Start <= port && port <= rng.End {
					return fmt.Errorf("第 %d 条受保护端口规则覆盖公共端口 TCP %d (区间 %d-%d)", idx+1, port, rng.Start, rng.End)
				}
			}
		}
	}
	return nil
}

func (m *Manager) buildStagingCommands(sshPort, gitSSHPort int, protectedPorts []gate.PortRule, rules []gate.Rule) ([][]string, string, string, error) {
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
	ruleHasIntersection := make([]bool, len(rules))
	ruleHasPortRules := make([]bool, len(rules))
	var appliedParts []string

	for rIdx, r := range rules {
		norm := normalizeSingleIPv4(r.IP)
		if norm == "" {
			continue
		}
		for _, svc := range r.Services {
			switch strings.ToLower(strings.TrimSpace(svc)) {
			case "ssh":
				sshAllowed[norm] = true
				ruleHasIntersection[rIdx] = true
			case "git":
				gitAllowed[norm] = true
				ruleHasIntersection[rIdx] = true
			}
		}
		if len(r.PortRules) > 0 {
			ruleHasPortRules[rIdx] = true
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
						return nil, "", "", fmt.Errorf("invalid port range %d-%d", rng.Start, rng.End)
					}
					k := protoPortAllow{ip: norm, proto: proto, start: rng.Start, end: rng.End}
					// If TCP covers sshPort or gitSSHPort, also include in SSH/Git allow sets
					if proto == "tcp" {
						if rng.Start <= sshPort && sshPort <= rng.End {
							sshAllowed[norm] = true
							matchedAllow[k] = true
							ruleHasIntersection[rIdx] = true
							appliedParts = append(appliedParts, fmt.Sprintf("%s tcp/%d", norm, sshPort))
						}
						if gitSSHPort > 0 && rng.Start <= gitSSHPort && gitSSHPort <= rng.End {
							gitAllowed[norm] = true
							matchedAllow[k] = true
							ruleHasIntersection[rIdx] = true
							appliedParts = append(appliedParts, fmt.Sprintf("%s tcp/%d", norm, gitSSHPort))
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
						appliedParts = append(appliedParts, fmt.Sprintf("%s %s/%s", al.ip, proto, formatIptablesPort(lo, hi)))
						// Mark originating rule(s) as having a real protected-port intersection
						for rIdx, r := range rules {
							if normalizeSingleIPv4(r.IP) == al.ip {
								ruleHasIntersection[rIdx] = true
							}
						}
						cmds = append(cmds, []string{"-A", stagingChain, "-p", proto, "--dport", formatIptablesPort(lo, hi), "-s", al.ip, "-j", "ACCEPT"})
					}
				}
				cmds = append(cmds, []string{"-A", stagingChain, "-p", proto, "--dport", formatIptablesPort(prng.Start, prng.End), "-j", "DROP"})
			}
		}
	}

	// P0-2: If any rule with explicit PortRules had ZERO intersection with protected ports (e.g. UDP 51820 without UDP protected port),
	// REJECT before applying anything to iptables (never half-apply and then return partial_failed!).
	var zeroIntersect []string
	for rIdx, r := range rules {
		if ruleHasPortRules[rIdx] && !ruleHasIntersection[rIdx] {
			zeroIntersect = append(zeroIntersect, r.IP)
		}
	}
	if len(zeroIntersect) > 0 {
		return nil, "", "", fmt.Errorf("来源 %s 的协议端口规则与节点受保护端口无任何交集（请在节点详情配置对应受保护端口）", strings.Join(zeroIntersect, ", "))
	}

	var uncovered []string
	for _, al := range allowList {
		if !matchedAllow[al] {
			uncovered = append(uncovered, fmt.Sprintf("%s %s/%s", al.ip, al.proto, formatIptablesPort(al.start, al.end)))
		}
	}

	cmds = append(cmds, []string{"-A", stagingChain, "-j", "RETURN"})
	return cmds, strings.Join(appliedParts, ", "), strings.Join(uncovered, ", "), nil
}

func (m *Manager) backupFilePath() string {
	if m.snapshotPath != "" {
		return filepath.Join(filepath.Dir(m.snapshotPath), "firewall_backup.json")
	}
	return "/var/lib/ops-agent/firewall_backup.json"
}

// ensureHostFirewallBackup captures the host's pristine iptables rules and firewalld/ufw states
// once before our first takeover (never overwrites an existing backup).
func (m *Manager) ensureHostFirewallBackup() {
	bp := m.backupFilePath()
	if _, err := os.Stat(bp); err == nil {
		return
	}
	var bak HostFirewallBackup
	bak.SavedAt = time.Now().Unix()

	if _, err := exec.LookPath("iptables-save"); err == nil {
		if out, err := exec.Command("iptables-save").Output(); err == nil {
			bak.IPTablesRules = string(out)
		}
	}
	if _, err := exec.LookPath("systemctl"); err == nil {
		if out, err := exec.Command("systemctl", "list-unit-files", "firewalld.service").Output(); err == nil && strings.Contains(string(out), "firewalld.service") {
			bak.FirewalldExists = true
			if stOut, stErr := exec.Command("systemctl", "is-active", "firewalld").Output(); stErr == nil && strings.TrimSpace(string(stOut)) == "active" {
				bak.FirewalldActive = true
			}
		}
	}
	if _, err := exec.LookPath("ufw"); err == nil {
		bak.UFWExists = true
		if out, err := exec.Command("ufw", "status").Output(); err == nil && strings.Contains(strings.ToLower(string(out)), "status: active") {
			bak.UFWActive = true
		}
	}
	if err := os.MkdirAll(filepath.Dir(bp), 0o700); err != nil {
		return
	}
	if b, err := json.MarshalIndent(bak, "", "  "); err == nil {
		_ = os.WriteFile(bp, b, 0o600)
		log.Printf("[Firewall] backed up original host firewall state to %s (firewalld=%v, ufw=%v)", bp, bak.FirewalldActive, bak.UFWActive)
	}
}

// restoreHostFirewallBackup restores the original iptables rules and firewalld/ufw states
// captured prior to takeover, then removes the backup file.
func (m *Manager) restoreHostFirewallBackup() (string, bool) {
	bp := m.backupFilePath()
	raw, err := os.ReadFile(bp)
	if err != nil {
		return "", false
	}
	var bak HostFirewallBackup
	if err := json.Unmarshal(raw, &bak); err != nil {
		return "", false
	}

	var restoredParts []string
	if strings.TrimSpace(bak.IPTablesRules) != "" {
		if _, err := exec.LookPath("iptables-restore"); err == nil {
			cmd := exec.Command("iptables-restore")
			cmd.Stdin = strings.NewReader(bak.IPTablesRules)
			if err := cmd.Run(); err == nil {
				restoredParts = append(restoredParts, "已还原原始 iptables 规则")
			} else {
				log.Printf("[Firewall] iptables-restore warning: %v", err)
			}
		}
	}
	if bak.FirewalldExists {
		if bak.FirewalldActive {
			_ = exec.Command("systemctl", "start", "firewalld").Run()
			restoredParts = append(restoredParts, "firewalld=已恢复开启")
		} else {
			_ = exec.Command("systemctl", "stop", "firewalld").Run()
			restoredParts = append(restoredParts, "firewalld=已恢复关闭")
		}
	}
	if bak.UFWExists {
		if bak.UFWActive {
			_ = exec.Command("ufw", "--force", "enable").Run()
			restoredParts = append(restoredParts, "ufw=已恢复开启")
		} else {
			_ = exec.Command("ufw", "--force", "disable").Run()
			restoredParts = append(restoredParts, "ufw=已恢复关闭")
		}
	}

	_ = os.Remove(bp)
	if len(restoredParts) == 0 {
		return "已卸载 OPS_GUARD 接管链并清理备份", true
	}
	return "已恢复接管前原始防火墙配置（" + strings.Join(restoredParts, "，") + "）", true
}

func parseOpenPortsCSV(raw string) []int {
	seen := map[int]bool{}
	var out []int
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		var p int
		if _, err := fmt.Sscanf(part, "%d", &p); err == nil && p >= 1 && p <= 65535 && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	sort.Ints(out)
	return out
}

// buildTakeoverCommands builds iptables rules for OPS_GUARD in "full" or "partial" mode:
// - Allows loopback, ESTABLISHED/RELATED, emergency IPs, and all authorized allowlist IPs.
// - In "partial" mode, keeps explicitly listed publicOpenPorts (e.g. 80, 443) returning so public web / Nginx 444 gate works.
// - In "full" mode (publicOpenPorts empty), DROPs ALL inbound TCP & UDP ports including 80/443 for non-whitelisted IPs!
func (m *Manager) buildTakeoverCommands(rules []gate.Rule, publicOpenPorts []int, wgCfg *wg.NodeConfig) ([][]string, string) {
	cmds := [][]string{
		{"-A", stagingChain, "-i", "lo", "-j", "RETURN"},
		{"-A", stagingChain, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "RETURN"},
	}

	// Zero-Trust WireGuard virtual NIC rules (clean & minimal: 1 UDP handshake rule + 1 per activated VIP on wg0)
	var appliedParts []string
	if wgCfg != nil && wgCfg.Enabled {
		wgPort := wgCfg.ListenPort
		if wgPort <= 0 {
			wgPort = 443
		}
		cmds = append(cmds, []string{"-A", stagingChain, "-p", "udp", "--dport", fmt.Sprintf("%d", wgPort), "-j", "ACCEPT"})
		appliedParts = append(appliedParts, fmt.Sprintf("wg0 udp/%d", wgPort))
		wgVIPs := map[string]bool{}
		for _, vip := range wgCfg.AllowedVirtualIPs {
			if norm := normalizeSingleIPv4(vip); norm != "" {
				wgVIPs[norm] = true
			}
		}
		for _, vip := range sortedKeys(wgVIPs) {
			cmds = append(cmds, []string{"-A", stagingChain, "-i", wg.InterfaceName, "-s", vip, "-j", "ACCEPT"})
			appliedParts = append(appliedParts, fmt.Sprintf("wg0:%s", vip))
		}
	}

	fullAllowIPs := map[string]bool{}
	for _, ip := range m.emergencyIPs {
		if norm := normalizeSingleIPv4(ip); norm != "" {
			fullAllowIPs[norm] = true
		}
	}

	for _, r := range rules {
		norm := normalizeSingleIPv4(r.IP)
		if norm == "" {
			continue
		}
		if len(r.PortRules) == 0 {
			fullAllowIPs[norm] = true
			continue
		}
		hasAll := false
		for _, pr := range r.PortRules {
			if pr.AllPorts {
				hasAll = true
				break
			}
		}
		if hasAll {
			fullAllowIPs[norm] = true
			continue
		}
		for _, pr := range r.PortRules {
			for _, proto := range expandProto(pr.Protocol) {
				for _, rng := range pr.Ranges {
					if rng.Start >= 1 && rng.End <= 65535 && rng.Start <= rng.End {
						cmds = append(cmds, []string{"-A", stagingChain, "-p", proto, "--dport", formatIptablesPort(rng.Start, rng.End), "-s", norm, "-j", "ACCEPT"})
						appliedParts = append(appliedParts, fmt.Sprintf("%s %s/%s", norm, proto, formatIptablesPort(rng.Start, rng.End)))
					}
				}
			}
		}
	}

	for _, ip := range sortedKeys(fullAllowIPs) {
		cmds = append(cmds, []string{"-A", stagingChain, "-s", ip, "-j", "ACCEPT"})
		appliedParts = append(appliedParts, fmt.Sprintf("%s all", ip))
	}

	// Only in "partial" mode: keep explicitly chosen public TCP ports returning (e.g. 80, 443)
	for _, port := range publicOpenPorts {
		cmds = append(cmds, []string{"-A", stagingChain, "-p", "tcp", "--dport", fmt.Sprintf("%d", port), "-j", "RETURN"})
	}

	// Rate-limited SYN-only kernel drop logging (max 15/min, burst 25) so full/partial DROP events
	// appear in Overview map & IP Access History with negligible CPU/disk overhead even under port scans.
	cmds = append(cmds, []string{
		"-A", stagingChain, "-p", "tcp", "--syn",
		"-m", "limit", "--limit", "15/min", "--limit-burst", "25",
		"-j", "LOG", "--log-prefix", "OPS_GUARD_DROP: ", "--log-level", "4",
	})

	// Default DROP all other inbound TCP & UDP traffic (in full mode, this blocks 80/443 too!)
	cmds = append(cmds, []string{"-A", stagingChain, "-p", "tcp", "-j", "DROP"})
	cmds = append(cmds, []string{"-A", stagingChain, "-p", "udp", "-j", "DROP"})
	cmds = append(cmds, []string{"-A", stagingChain, "-j", "RETURN"})
	return cmds, strings.Join(appliedParts, ", ")
}

func fullSnapshotDigest(snap ACLSnapshot, activeRules []gate.Rule) string {
	payload := struct {
		Version           int64           `json:"version"`
		SSHPort           int             `json:"ssh_port"`
		GitSSHPort        int             `json:"git_ssh_port"`
		FirewallMode      string          `json:"firewall_mode,omitempty"`
		FirewallOpenPorts string          `json:"firewall_open_ports,omitempty"`
		ProtectedPorts    []gate.PortRule `json:"protected_ports,omitempty"`
		Rules             []gate.Rule     `json:"rules"`
		WGConfig          *wg.NodeConfig  `json:"wg_config,omitempty"`
	}{
		Version:           snap.Version,
		SSHPort:           snap.SSHPort,
		GitSSHPort:        snap.GitSSHPort,
		FirewallMode:      snap.FirewallMode,
		FirewallOpenPorts: snap.FirewallOpenPorts,
		ProtectedPorts:    snap.ProtectedPorts,
		Rules:             activeRules,
		WGConfig:          snap.WGConfig,
	}
	b, _ := json.Marshal(payload)
	return string(b)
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

func stageSnapshotTemp(path string, snap ACLSnapshot) (string, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", err
	}
	b, err := json.Marshal(snap)
	if err != nil {
		return "", err
	}
	tmp := fmt.Sprintf("%s.tmp.%d", path, time.Now().UnixNano())
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return "", err
	}
	return tmp, nil
}

func commitSnapshotTemp(tmpPath, finalPath string) error {
	return os.Rename(tmpPath, finalPath)
}

func persistSnapshot(path string, snap ACLSnapshot) error {
	tmp, err := stageSnapshotTemp(path, snap)
	if err != nil {
		return err
	}
	if err := commitSnapshotTemp(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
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
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if strings.Contains(s, "/") {
		ip, ipNet, err := net.ParseCIDR(s)
		if err != nil || ip == nil || ip.To4() == nil || ipNet == nil {
			return ""
		}
		ones, bits := ipNet.Mask.Size()
		if bits != 32 || ones < 16 || ones > 32 {
			return ""
		}
		if ones == 32 {
			return ip.To4().String()
		}
		return ipNet.String()
	}
	ip := net.ParseIP(s)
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
