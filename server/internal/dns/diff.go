package dns

import (
	"fmt"
	"strings"
)

type ChangeDiff struct {
	ChangeType  string `json:"change_type"` // added, deleted, modified
	RR          string `json:"rr"`
	RecordType  string `json:"record_type"`
	Severity    string `json:"severity"` // P1, P2
	DiffSummary string `json:"diff_summary"`
	DedupKey    string `json:"dedup_key"`
}

// DiffSnapshots implements Ticket 31: compares two COMPLETE snapshots.
// If isBaseline is true (first sync) or currentComplete is false (partial pagination failure),
// it returns nil so no false batch-delete alerts are ever fired.
func DiffSnapshots(prev []RecordItem, curr []RecordItem, isBaseline bool, currentComplete bool) []ChangeDiff {
	if isBaseline || !currentComplete {
		return nil
	}
	prevMap := indexRecords(prev)
	currMap := indexRecords(curr)

	var diffs []ChangeDiff

	for k, c := range currMap {
		p, existed := prevMap[k]
		if !existed {
			val := RedactTXT(c.Type, c.Value)
			diffs = append(diffs, ChangeDiff{
				ChangeType:  "added",
				RR:          c.RR,
				RecordType:  c.Type,
				Severity:    classifySeverity(c.RR, c.Type),
				DiffSummary: fmt.Sprintf("新增 %s %s -> %s (TTL=%d, 线路=%s, 代理=%v)", c.RR, c.Type, val, c.TTL, c.Line, c.Proxied),
				DedupKey:    "add:" + k + ":" + val,
			})
			continue
		}
		var changes []string
		if p.Value != c.Value {
			changes = append(changes, fmt.Sprintf("记录值 %s -> %s", RedactTXT(p.Type, p.Value), RedactTXT(c.Type, c.Value)))
		}
		if p.Line != c.Line {
			changes = append(changes, fmt.Sprintf("线路 %s -> %s", p.Line, c.Line))
		}
		if p.TTL != c.TTL {
			changes = append(changes, fmt.Sprintf("TTL %d -> %d", p.TTL, c.TTL))
		}
		if p.Proxied != c.Proxied {
			changes = append(changes, fmt.Sprintf("代理状态 %v -> %v", p.Proxied, c.Proxied))
		}
		if p.Enabled != c.Enabled {
			changes = append(changes, fmt.Sprintf("启停 %v -> %v", p.Enabled, c.Enabled))
		}
		if len(changes) > 0 {
			diffs = append(diffs, ChangeDiff{
				ChangeType:  "modified",
				RR:          c.RR,
				RecordType:  c.Type,
				Severity:    classifySeverity(c.RR, c.Type),
				DiffSummary: fmt.Sprintf("变更 %s %s: %s", c.RR, c.Type, strings.Join(changes, "；")),
				DedupKey:    "mod:" + k + ":" + strings.Join(changes, "|"),
			})
		}
	}

	for k, p := range prevMap {
		if _, stillExists := currMap[k]; !stillExists {
			val := RedactTXT(p.Type, p.Value)
			diffs = append(diffs, ChangeDiff{
				ChangeType:  "deleted",
				RR:          p.RR,
				RecordType:  p.Type,
				Severity:    classifySeverity(p.RR, p.Type),
				DiffSummary: fmt.Sprintf("删除 %s %s (原值 %s, 线路=%s)", p.RR, p.Type, val, p.Line),
				DedupKey:    "del:" + k + ":" + val,
			})
		}
	}
	return diffs
}

func indexRecords(list []RecordItem) map[string]RecordItem {
	m := make(map[string]RecordItem, len(list))
	for _, r := range list {
		key := r.RecordID
		if key == "" {
			key = fmt.Sprintf("%s|%s|%s|%s", strings.ToLower(r.RR), strings.ToUpper(r.Type), r.Line, r.Value)
		}
		m[key] = r
	}
	return m
}

func classifySeverity(rr, recordType string) string {
	t := strings.ToUpper(strings.TrimSpace(recordType))
	r := strings.ToLower(strings.TrimSpace(rr))
	if t == "NS" || t == "A" || t == "AAAA" || t == "CNAME" {
		if r == "@" || r == "www" || r == "git" || r == "jenkins" || r == "api" || r == "ops" || r == "*" {
			return "P1"
		}
	}
	return "P2"
}
