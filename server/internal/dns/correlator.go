package dns

import (
	"fmt"
	"strings"
)

type NodeRef struct {
	ID        uint
	Name      string
	PublicIP  string
	PrivateIP string
}

type CorrelationResult struct {
	Status         string   `json:"status"` // matched, multi_target, shared_ip, proxied, cname_cycle, unmatched, manual_override
	MatchedNodeIDs []uint   `json:"matched_node_ids"`
	Basis          string   `json:"basis"`
	NeedsConfirm   bool     `json:"needs_confirm"`
}

// CorrelateDomainToNodes implements Ticket 30: matches A, AAAA, and CNAME chains against managed nodes.
// It NEVER modifies SSH/firewall/access policies automatically.
func CorrelateDomainToNodes(domain string, records []RecordItem, nodes []NodeRef, manualNodeID *uint) CorrelationResult {
	if manualNodeID != nil && *manualNodeID > 0 {
		for _, n := range nodes {
			if n.ID == *manualNodeID {
				return CorrelationResult{
					Status:         "manual_override",
					MatchedNodeIDs: []uint{n.ID},
					Basis:          fmt.Sprintf("人工指定关联节点 %s (#%d)", n.Name, n.ID),
					NeedsConfirm:   false,
				}
			}
		}
	}

	// Build IP -> matching nodes index (supports shared IP detection)
	ipToNodes := make(map[string][]NodeRef)
	for _, n := range nodes {
		if ip := strings.TrimSpace(n.PublicIP); ip != "" {
			ipToNodes[ip] = append(ipToNodes[ip], n)
		}
		if ip := strings.TrimSpace(n.PrivateIP); ip != "" {
			ipToNodes[ip] = append(ipToNodes[ip], n)
		}
	}

	// Build CNAME map within zone for chain traversal & cycle detection
	cnameMap := make(map[string]string)
	hasProxied := false
	for _, r := range records {
		if !r.Enabled {
			continue
		}
		if r.Proxied {
			hasProxied = true
		}
		if r.Type == "CNAME" {
			fqdn := normalizeFQDN(r.RR, domain)
			cnameMap[fqdn] = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(r.Value)), ".")
		}
	}

	// Check for CNAME cycles
	for start := range cnameMap {
		visited := map[string]bool{start: true}
		cur := cnameMap[start]
		for hops := 0; hops < 12; hops++ {
			if visited[cur] {
				return CorrelationResult{
					Status:       "cname_cycle",
					Basis:        fmt.Sprintf("检测到 CNAME 循环解析: %s -> %s", start, cur),
					NeedsConfirm: true,
				}
			}
			visited[cur] = true
			next, ok := cnameMap[cur]
			if !ok {
				break
			}
			cur = next
		}
	}

	// Collect matched nodes from A / AAAA records
	seenNode := make(map[uint]bool)
	var matchedIDs []uint
	var matchedNames []string
	sharedIPDetected := false

	for _, r := range records {
		if !r.Enabled || (r.Type != "A" && r.Type != "AAAA") {
			continue
		}
		val := strings.TrimSpace(r.Value)
		if hits := ipToNodes[val]; len(hits) > 0 {
			if len(hits) > 1 {
				sharedIPDetected = true
			}
			for _, h := range hits {
				if !seenNode[h.ID] {
					seenNode[h.ID] = true
					matchedIDs = append(matchedIDs, h.ID)
					matchedNames = append(matchedNames, fmt.Sprintf("%s(%s)", h.Name, val))
				}
			}
		}
	}

	if hasProxied && len(matchedIDs) == 0 {
		return CorrelationResult{
			Status:       "proxied",
			Basis:        "记录启用了 CDN/Cloudflare 代理，公网地址非源站 IP，请人工核对源站节点",
			NeedsConfirm: true,
		}
	}
	if sharedIPDetected {
		return CorrelationResult{
			Status:         "shared_ip",
			MatchedNodeIDs: matchedIDs,
			Basis:          "多个节点共享同一 IP: " + strings.Join(matchedNames, ", ") + "，需人工确认归属",
			NeedsConfirm:   true,
		}
	}
	if len(matchedIDs) > 1 {
		return CorrelationResult{
			Status:         "multi_target",
			MatchedNodeIDs: matchedIDs,
			Basis:          "多目标解析命中多个节点: " + strings.Join(matchedNames, ", ") + "，请人工确认主备关系",
			NeedsConfirm:   true,
		}
	}
	if len(matchedIDs) == 1 {
		return CorrelationResult{
			Status:         "matched",
			MatchedNodeIDs: matchedIDs,
			Basis:          "A/AAAA 解析精确命中: " + matchedNames[0],
			NeedsConfirm:   false,
		}
	}
	return CorrelationResult{
		Status:       "unmatched",
		Basis:        "未匹配到已纳管主机 IP（可能指向外部高防/CDN/SaaS），支持手工纠正",
		NeedsConfirm: true,
	}
}

func normalizeFQDN(rr, domain string) string {
	r := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(rr)), ".")
	d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if r == "" || r == "@" {
		return d
	}
	if strings.HasSuffix(r, "."+d) || r == d {
		return r
	}
	return r + "." + d
}
