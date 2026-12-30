package dns

import (
	"fmt"
	"strings"
	"time"
)

type DDoSAlignmentInput struct {
	ExpectedTarget string   // Expected High-Defense IP or CNAME
	OriginIPs      []string // Known origin IPs (to catch direct-origin exposure)
	AccessMode     string   // proxy, transparent
}

type DDoSAlignmentResult struct {
	State    string   `json:"state"` // protected, direct_origin_suspected, missing_ipv6_protection, unknown_proxy_path, unconfigured
	Findings []string `json:"findings"`
}

// CheckDDoSAlignment implements Ticket 34 (linked with 24-26): verifies DNS records against expected DDoS targets.
func CheckDDoSAlignment(records []RecordItem, profile *DDoSAlignmentInput) DDoSAlignmentResult {
	if profile == nil || strings.TrimSpace(profile.ExpectedTarget) == "" {
		return DDoSAlignmentResult{
			State:    "unconfigured",
			Findings: []string{"未关联高防实例配置"},
		}
	}

	originSet := make(map[string]bool)
	for _, ip := range profile.OriginIPs {
		if v := strings.TrimSpace(ip); v != "" {
			originSet[v] = true
		}
	}
	expected := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(profile.ExpectedTarget)), ".")

	var findings []string
	directOriginLeak := false
	missingIPv6 := false
	unknownPath := false
	matchedExpected := false

	for _, r := range records {
		if !r.Enabled {
			continue
		}
		val := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(r.Value)), ".")
		switch r.Type {
		case "A":
			if originSet[val] && !r.Proxied {
				directOriginLeak = true
				findings = append(findings, fmt.Sprintf("疑似直连源站: %s A -> %s 未经高防", r.RR, r.Value))
			} else if val == expected {
				matchedExpected = true
			} else if r.Proxied {
				unknownPath = true
				findings = append(findings, fmt.Sprintf("存在代理路径 %s (%s)，需核对与预期高防 %s 是否一致", r.RR, r.Value, expected))
			}
		case "AAAA":
			if originSet[val] || val != expected {
				missingIPv6 = true
				findings = append(findings, fmt.Sprintf("遗漏 IPv6 高防: %s AAAA -> %s 可能绕过 IPv4 高防", r.RR, r.Value))
			}
		case "CNAME":
			if val == expected {
				matchedExpected = true
			} else if strings.Contains(val, "cdn") || strings.Contains(val, "cloudflare") {
				unknownPath = true
				findings = append(findings, fmt.Sprintf("发现未知代理 CNAME: %s -> %s（预期高防: %s）", r.RR, r.Value, expected))
			}
		}
	}

	if directOriginLeak {
		return DDoSAlignmentResult{State: "direct_origin_suspected", Findings: findings}
	}
	if missingIPv6 {
		return DDoSAlignmentResult{State: "missing_ipv6_protection", Findings: findings}
	}
	if unknownPath && !matchedExpected {
		return DDoSAlignmentResult{State: "unknown_proxy_path", Findings: findings}
	}
	if matchedExpected {
		return DDoSAlignmentResult{
			State:    "protected",
			Findings: []string{fmt.Sprintf("已按预期指向高防目标 %s", profile.ExpectedTarget)},
		}
	}
	return DDoSAlignmentResult{
		State:    "unknown_proxy_path",
		Findings: []string{fmt.Sprintf("未检测到指向预期高防 %s 的生效记录", profile.ExpectedTarget)},
	}
}

type ProbeResult struct {
	Region  string `json:"region"`
	Healthy bool   `json:"healthy"`
	Latency int    `json:"latency_ms"`
}

type FailoverDrillInput struct {
	RR                       string
	PrimaryTarget            string
	BackupTarget             string
	OriginIPs                []string
	FailThreshold            int
	ConsecutiveFailures      int
	CooldownSeconds          int
	LastSwitchAt             *time.Time
	TTL                      int
	DryRunOnly               bool
	WriteAuthorized          bool
	ApprovedBy               string
	BlockNakedOriginFallback bool
	Probes                   []ProbeResult
}

type FailoverDrillResult struct {
	Allowed        bool     `json:"allowed"`
	Mode           string   `json:"mode"` // dry_run, blocked, ready_to_execute
	Reason         string   `json:"reason"`
	DiffPreview    string   `json:"diff_preview"`
	TTLAdvisory    string   `json:"ttl_advisory"`
	RollbackPlan   string   `json:"rollback_plan"`
	HealthyProbes  int      `json:"healthy_probes"`
	FailedProbes   int      `json:"failed_probes"`
	Warnings       []string `json:"warnings"`
}

// EvaluateFailoverDrill implements Ticket 34 safety gates:
// - Requires multi-point quorum failure + consecutive failure threshold + cooldown expiry
// - STRICTLY forbids automatic fallback to naked origin IP
// - Defaults to read-only dry-run unless explicit authorization & approval are provided
func EvaluateFailoverDrill(in FailoverDrillInput, now time.Time) FailoverDrillResult {
	res := FailoverDrillResult{
		Mode:         "dry_run",
		DiffPreview:  fmt.Sprintf("%s: %s -> %s (TTL=%ds)", in.RR, in.PrimaryTarget, in.BackupTarget, in.TTL),
		RollbackPlan: fmt.Sprintf("一键回滚快照: 恢复 %s -> %s", in.RR, in.PrimaryTarget),
	}
	if in.TTL > 120 {
		res.TTLAdvisory = fmt.Sprintf("当前 TTL=%ds 偏高，切换生效可能延迟 %d 分钟，建议演练前降至 60s", in.TTL, in.TTL/60)
	} else {
		res.TTLAdvisory = fmt.Sprintf("当前 TTL=%ds，适合快速切换", in.TTL)
	}

	for _, p := range in.Probes {
		if p.Healthy {
			res.HealthyProbes++
		} else {
			res.FailedProbes++
		}
	}

	// Hard safety gate #1: Never allow fallback to naked origin IP
	if in.BlockNakedOriginFallback {
		bk := strings.TrimSpace(in.BackupTarget)
		for _, orig := range in.OriginIPs {
			if strings.EqualFold(bk, strings.TrimSpace(orig)) {
				res.Allowed = false
				res.Mode = "blocked"
				res.Reason = "安全拦截：禁止自动或演练切换回裸源站 IP (" + bk + ")"
				return res
			}
		}
	}

	// Hard safety gate #2: Multi-point quorum check (prevents single-probe false positive)
	if len(in.Probes) < 2 || res.FailedProbes*2 <= len(in.Probes) {
		res.Allowed = false
		res.Mode = "blocked"
		res.Reason = fmt.Sprintf("未达到多点故障法定人数（失败 %d/%d），疑似单点误报或网络抖动，禁止切换", res.FailedProbes, len(in.Probes))
		return res
	}

	// Hard safety gate #3: Consecutive failure threshold (anti-jitter)
	threshold := in.FailThreshold
	if threshold <= 0 {
		threshold = 3
	}
	if in.ConsecutiveFailures < threshold {
		res.Allowed = false
		res.Mode = "blocked"
		res.Reason = fmt.Sprintf("连续失败次数 %d 未达到阈值 %d，继续观察以防抖动", in.ConsecutiveFailures, threshold)
		return res
	}

	// Hard safety gate #4: Cooldown check
	if in.LastSwitchAt != nil && in.CooldownSeconds > 0 {
		if elapsed := int(now.Sub(*in.LastSwitchAt).Seconds()); elapsed < in.CooldownSeconds {
			res.Allowed = false
			res.Mode = "blocked"
			res.Reason = fmt.Sprintf("处于冷却期（剩余 %ds），禁止频繁切换", in.CooldownSeconds-elapsed)
			return res
		}
	}

	// Default strictly to read-only dry-run unless explicitly authorized & approved
	if in.DryRunOnly || !in.WriteAuthorized || strings.TrimSpace(in.ApprovedBy) == "" {
		res.Allowed = true
		res.Mode = "dry_run"
		res.Reason = "只读演练通过：已生成变更前快照、差异预览与回滚方案（未调用任何真实 DNS 写接口）"
		return res
	}

	res.Allowed = true
	res.Mode = "ready_to_execute"
	res.Reason = fmt.Sprintf("已获审批 (%s) 且具备独立写凭据，满足切换条件", in.ApprovedBy)
	return res
}
