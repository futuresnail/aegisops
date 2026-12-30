package acl

import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"ops-monitor/server/internal/model"
)

const (
	MaxRulesPerGrant  = 32
	MaxRangesPerRule  = 64
	MinPort           = 1
	MaxPort           = 65535
)

type PortRange struct {
	Start int `json:"start"`
	End   int `json:"end"`
}

type PortRule struct {
	Protocol string      `json:"protocol"`            // tcp, udp, both
	AllPorts bool        `json:"all_ports,omitempty"` // explicit full-port flag (1-65535)
	Ranges   []PortRange `json:"ranges,omitempty"`    // sorted, merged, non-overlapping
	Spec     string      `json:"spec,omitempty"`      // canonical string e.g. "22,2222,8000-8099" or "1-65535"
}

// ParsePortSpec parses strings like "22", "22,2222,8000-8099", or "1-65535" / "all" / "*".
func ParsePortSpec(spec string) ([]PortRange, bool, error) {
	s := strings.TrimSpace(strings.ToLower(spec))
	if s == "" {
		return nil, false, fmt.Errorf("端口范围不能为空")
	}
	if s == "*" || s == "all" || s == "1-65535" {
		return []PortRange{{Start: MinPort, End: MaxPort}}, true, nil
	}
	parts := strings.Split(s, ",")
	var ranges []PortRange
	for _, raw := range parts {
		p := strings.TrimSpace(raw)
		if p == "" {
			return nil, false, fmt.Errorf("端口列表包含空项: %q", spec)
		}
		if strings.Contains(p, "-") {
			bounds := strings.Split(p, "-")
			if len(bounds) != 2 {
				return nil, false, fmt.Errorf("无效端口段格式: %q", p)
			}
			a, err1 := strconv.Atoi(strings.TrimSpace(bounds[0]))
			b, err2 := strconv.Atoi(strings.TrimSpace(bounds[1]))
			if err1 != nil || err2 != nil {
				return nil, false, fmt.Errorf("端口必须为整数: %q", p)
			}
			if a < MinPort || b > MaxPort || a > b {
				return nil, false, fmt.Errorf("端口段越界或反向区间: %q（需满足 1 <= 起始 <= 结束 <= 65535）", p)
			}
			ranges = append(ranges, PortRange{Start: a, End: b})
		} else {
			v, err := strconv.Atoi(p)
			if err != nil || v < MinPort || v > MaxPort {
				return nil, false, fmt.Errorf("无效端口: %q（有效范围 1-65535）", p)
			}
			ranges = append(ranges, PortRange{Start: v, End: v})
		}
		if len(ranges) > MaxRangesPerRule {
			return nil, false, fmt.Errorf("单条规则端口段数量超过上限 (%d)", MaxRangesPerRule)
		}
	}
	merged := mergeRanges(ranges)
	all := len(merged) == 1 && merged[0].Start == MinPort && merged[0].End == MaxPort
	return merged, all, nil
}

func mergeRanges(in []PortRange) []PortRange {
	if len(in) == 0 {
		return nil
	}
	cp := append([]PortRange(nil), in...)
	sort.Slice(cp, func(i, j int) bool {
		if cp[i].Start == cp[j].Start {
			return cp[i].End < cp[j].End
		}
		return cp[i].Start < cp[j].Start
	})
	out := []PortRange{cp[0]}
	for _, r := range cp[1:] {
		last := &out[len(out)-1]
		if r.Start <= last.End+1 {
			if r.End > last.End {
				last.End = r.End
			}
		} else {
			out = append(out, r)
		}
	}
	return out
}

func FormatPortRanges(ranges []PortRange, all bool) string {
	if all {
		return "1-65535"
	}
	parts := make([]string, 0, len(ranges))
	for _, r := range ranges {
		if r.Start == r.End {
			parts = append(parts, strconv.Itoa(r.Start))
		} else {
			parts = append(parts, fmt.Sprintf("%d-%d", r.Start, r.End))
		}
	}
	return strings.Join(parts, ",")
}

// NormalizeRules validates and canonicalizes a list of PortRules without ever creating a cartesian product
// across separate rules. Each rule keeps its own protocol and port ranges independently.
func NormalizeRules(in []PortRule) ([]PortRule, error) {
	if len(in) == 0 {
		return nil, nil
	}
	if len(in) > MaxRulesPerGrant {
		return nil, fmt.Errorf("协议端口规则数量超过上限 (%d)", MaxRulesPerGrant)
	}
	out := make([]PortRule, 0, len(in))
	for idx, r := range in {
		proto := strings.ToLower(strings.TrimSpace(r.Protocol))
		switch proto {
		case "tcp", "udp", "both":
		default:
			return nil, fmt.Errorf("第 %d 条规则协议无效: %q（仅支持 tcp、udp、both）", idx+1, r.Protocol)
		}
		var ranges []PortRange
		var all bool
		var err error
		if r.AllPorts {
			ranges = []PortRange{{Start: MinPort, End: MaxPort}}
			all = true
		} else if strings.TrimSpace(r.Spec) != "" {
			ranges, all, err = ParsePortSpec(r.Spec)
			if err != nil {
				return nil, fmt.Errorf("第 %d 条规则端口无效: %w", idx+1, err)
			}
		} else if len(r.Ranges) > 0 {
			if len(r.Ranges) > MaxRangesPerRule {
				return nil, fmt.Errorf("第 %d 条规则端口段数量超过上限 (%d)", idx+1, MaxRangesPerRule)
			}
			for _, pr := range r.Ranges {
				if pr.Start < MinPort || pr.End > MaxPort || pr.Start > pr.End {
					return nil, fmt.Errorf("第 %d 条规则端口区间越界或反向: %d-%d", idx+1, pr.Start, pr.End)
				}
			}
			ranges = mergeRanges(r.Ranges)
			all = len(ranges) == 1 && ranges[0].Start == MinPort && ranges[0].End == MaxPort
		} else {
			return nil, fmt.Errorf("第 %d 条规则未指定端口或全端口标记", idx+1)
		}
		out = append(out, PortRule{
			Protocol: proto,
			AllPorts: all,
			Ranges:   ranges,
			Spec:     FormatPortRanges(ranges, all),
		})
	}
	return out, nil
}

func ParseRulesJSON(raw string) ([]PortRule, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var rules []PortRule
	if err := json.Unmarshal([]byte(raw), &rules); err != nil {
		return nil, err
	}
	return NormalizeRules(rules)
}

func MarshalRulesJSON(rules []PortRule) string {
	if len(rules) == 0 {
		return ""
	}
	b, _ := json.Marshal(rules)
	return string(b)
}

// ValidateProtectedPorts strictly blocks any protected-port rule that covers public web/control
// TCP ports 80 or 443 (including single ports, ranges, all_ports, or protocol="both").
func ValidateProtectedPorts(rules []PortRule) error {
	reservedTCP := []int{80, 443}
	for idx, r := range rules {
		proto := strings.ToLower(strings.TrimSpace(r.Protocol))
		if proto != "tcp" && proto != "both" {
			continue
		}
		if r.AllPorts {
			return fmt.Errorf("第 %d 条受保护端口规则包含 TCP 全端口，将覆盖公共官网/控制通道端口 80/443，已拒绝", idx+1)
		}
		for _, rng := range r.Ranges {
			for _, port := range reservedTCP {
				if rng.Start <= port && port <= rng.End {
					return fmt.Errorf("第 %d 条受保护端口规则覆盖公共官网/控制通道端口 TCP %d（区间 %d-%d），为防止误封官网与控制台已拒绝", idx+1, port, rng.Start, rng.End)
				}
			}
		}
	}
	return nil
}

func RangesCoveredBy(requested, allowed []PortRange) bool {
	if len(requested) == 0 {
		return true
	}
	if len(allowed) == 0 {
		return false
	}
	mergedAllowed := mergeRanges(allowed)
	for _, req := range requested {
		covered := false
		for _, al := range mergedAllowed {
			if req.Start >= al.Start && req.End <= al.End {
				covered = true
				break
			}
		}
		if !covered {
			return false
		}
	}
	return true
}

func ParseCSVSet(raw string) map[string]bool {
	out := map[string]bool{}
	for _, p := range strings.Split(raw, ",") {
		v := strings.ToLower(strings.TrimSpace(p))
		if v != "" {
			out[v] = true
		}
	}
	return out
}

// ValidateGrantAgainstPolicy enforces user AccessPolicy boundaries (nodes, services, protocols, ports, max hours).
func ValidateGrantAgainstPolicy(
	policy *model.AccessPolicy,
	nodeIDs string,
	services string,
	rules []PortRule,
	hours int,
) error {
	if policy == nil || !policy.Enabled {
		return fmt.Errorf("当前账号未分配有效的访问授权策略 (AccessPolicy)，拒绝放行")
	}
	if hours > 0 && policy.MaxHours > 0 && hours > policy.MaxHours {
		return fmt.Errorf("申请时长 %d 小时超过策略上限 (%d 小时)", hours, policy.MaxHours)
	}

	// 1. Node scope validation
	reqNodes := strings.TrimSpace(nodeIDs)
	if reqNodes == "" {
		return fmt.Errorf("目标节点范围不能为空")
	}
	polNodes := strings.TrimSpace(policy.NodeIDs)
	if polNodes != "*" {
		if reqNodes == "*" {
			return fmt.Errorf("当前账号策略仅允许访问指定节点 (%s)，禁止申请全部节点 (*)", polNodes)
		}
		allowedNodes := ParseCSVSet(polNodes)
		for _, nid := range strings.Split(reqNodes, ",") {
			nid = strings.TrimSpace(nid)
			if nid == "" {
				continue
			}
			if !allowedNodes[nid] {
				return fmt.Errorf("越权拒绝：目标节点 %s 不在当前账号授权策略范围内", nid)
			}
		}
	}

	// 2. Must specify at least one service OR protocol/port rule (empty never expands scope!)
	reqSvcs := ParseCSVSet(services)
	if len(reqSvcs) == 0 && len(rules) == 0 {
		return fmt.Errorf("必须明确指定服务范围或协议端口规则，空值不会自动扩权")
	}

	// 3. Legacy service boundary check
	if len(reqSvcs) > 0 {
		allowedSvcs := ParseCSVSet(policy.Services)
		if !allowedSvcs["*"] {
			for svc := range reqSvcs {
				if !allowedSvcs[svc] {
					return fmt.Errorf("越权拒绝：服务 %q 不在当前账号授权策略 (%s) 范围内", svc, policy.Services)
				}
			}
		}
	}

	// 4. Protocol & Port rule boundary check (empty policy protocols/ports NEVER silently expands legacy policy!)
	if len(rules) > 0 {
		allowedProtos := ParseCSVSet(policy.Protocols)
		polPortSpec := strings.TrimSpace(policy.PortsSpec)
		if len(allowedProtos) == 0 || polPortSpec == "" {
			return fmt.Errorf("越权拒绝：当前策略未明确配置允许的协议与端口范围（历史策略不会自动扩权）")
		}
		allowedRanges, _, err := ParsePortSpec(polPortSpec)
		if err != nil {
			return fmt.Errorf("策略端口配置异常: %w", err)
		}
		for _, r := range rules {
			switch r.Protocol {
			case "tcp":
				if !allowedProtos["tcp"] && !allowedProtos["both"] && !allowedProtos["*"] {
					return fmt.Errorf("越权拒绝：策略不允许 TCP 协议授权")
				}
			case "udp":
				if !allowedProtos["udp"] && !allowedProtos["both"] && !allowedProtos["*"] {
					return fmt.Errorf("越权拒绝：策略不允许 UDP 协议授权")
				}
			case "both":
				if (!allowedProtos["tcp"] || !allowedProtos["udp"]) && !allowedProtos["both"] && !allowedProtos["*"] {
					return fmt.Errorf("越权拒绝：策略仅允许部分协议 (%s)，禁止申请 TCP+UDP", policy.Protocols)
				}
			}
			if !RangesCoveredBy(r.Ranges, allowedRanges) {
				return fmt.Errorf("越权拒绝：端口范围 %s (%s) 超出策略允许范围 (%s)", r.Spec, r.Protocol, polPortSpec)
			}
		}
	}
	return nil
}
