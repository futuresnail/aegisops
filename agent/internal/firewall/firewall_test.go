package firewall

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ops-monitor/agent/internal/gate"
)

type mockExecutor struct {
	cmds      []string
	failOnSub string
}

func (m *mockExecutor) LookPath(string) (string, error) { return "/usr/sbin/iptables", nil }
func (m *mockExecutor) Run(args ...string) error {
	line := strings.Join(args, " ")
	m.cmds = append(m.cmds, line)
	if m.failOnSub != "" && strings.Contains(line, m.failOnSub) {
		return fmt.Errorf("simulated iptables error on %q", line)
	}
	return nil
}

func TestFirewall_AtomicSwap_IndependentTCPUDP_PublicWebUntouched_AndLocalExpiry(t *testing.T) {
	now := time.Unix(1700000000, 0)
	ex := &mockExecutor{}
	snapFile := filepath.Join(t.TempDir(), "acl_snapshot.json")

	mgr := New(true, []string{"198.51.100.1"})
	mgr.SetSnapshotPath(snapFile)
	mgr.SetExecutorForTest(ex, "linux", func() time.Time { return now })

	snap := ACLSnapshot{
		Version:    10,
		SSHPort:    22,
		GitSSHPort: 2222,
		ProtectedPorts: []gate.PortRule{
			{Protocol: "tcp", Ranges: []gate.PortRange{{Start: 8000, End: 8099}}},
			{Protocol: "udp", Ranges: []gate.PortRange{{Start: 51820, End: 51820}}},
		},
		Rules: []gate.Rule{
			{
				IP:        "203.0.113.50",
				Services:  []string{"ssh"},
				PortRules: []gate.PortRule{
					{Protocol: "tcp", Ranges: []gate.PortRange{{Start: 8000, End: 8050}}},
					{Protocol: "udp", Ranges: []gate.PortRange{{Start: 51820, End: 51820}}},
				},
				Type:      "dynamic",
				ExpiresAt: now.Add(5 * time.Minute).Unix(),
			},
		},
	}

	res := mgr.ApplySnapshot(snap)
	if res.Status != "applied" {
		t.Fatalf("expected status=applied, got %+v", res)
	}

	joined := strings.Join(ex.cmds, "\n")
	// 1. Atomic staging chain swap (never flushes live OPS_GUARD directly)
	if strings.Contains(joined, "-F OPS_GUARD\n") {
		t.Fatalf("must NOT flush live OPS_GUARD directly; use atomic staging swap")
	}
	if !strings.Contains(joined, "-N OPS_GUARD_NEXT") || !strings.Contains(joined, "-E OPS_GUARD_NEXT OPS_GUARD") {
		t.Fatalf("expected atomic staging chain swap commands, got:\n%s", joined)
	}
	// 2. Preserves loopback, ESTABLISHED/RELATED, and rescue SSH IP
	if !strings.Contains(joined, "-i lo -j RETURN") || !strings.Contains(joined, "ESTABLISHED,RELATED -j RETURN") {
		t.Fatalf("missing loopback or conntrack preservation")
	}
	if !strings.Contains(joined, "-p tcp --dport 22 -s 198.51.100.1 -j ACCEPT") {
		t.Fatalf("missing rescue emergency SSH IP")
	}
	// 3. Independent TCP vs UDP port ranges (NO cartesian product, NO 65535 expansion, NO public 80/443 DROP!)
	if !strings.Contains(joined, "-p tcp --dport 8000:8050 -s 203.0.113.50 -j ACCEPT") {
		t.Fatalf("expected TCP 8000:8050 range rule, got:\n%s", joined)
	}
	if !strings.Contains(joined, "-p udp --dport 51820 -s 203.0.113.50 -j ACCEPT") {
		t.Fatalf("expected UDP 51820 rule, got:\n%s", joined)
	}
	if strings.Contains(joined, "-p tcp --dport 51820") || strings.Contains(joined, "-p udp --dport 8000") {
		t.Fatalf("cartesian product leak between TCP and UDP rules!")
	}
	if strings.Contains(joined, "--dport 80 ") || strings.Contains(joined, "--dport 443 ") {
		t.Fatalf("public 80/443 must NEVER be touched by OPS_GUARD!")
	}

	// 4. Advance clock past expiry while offline -> RefreshExpiredLocally MUST revoke 203.0.113.50!
	ex.cmds = nil
	now = now.Add(10 * time.Minute)
	changed, expRes := mgr.RefreshExpiredLocally(nil)
	if !changed || expRes.Status != "applied" {
		t.Fatalf("expected local expiry refresh to re-apply, got changed=%v res=%+v", changed, expRes)
	}
	afterExp := strings.Join(ex.cmds, "\n")
	if strings.Contains(afterExp, "203.0.113.50") {
		t.Fatalf("expired IP 203.0.113.50 must be removed after local expiry:\n%s", afterExp)
	}

	// 5. Simulate restart with persisted snapshot -> expired rule stays removed!
	ex2 := &mockExecutor{}
	mgr2 := New(true, []string{"198.51.100.1"})
	mgr2.SetSnapshotPath(snapFile)
	mgr2.SetExecutorForTest(ex2, "linux", func() time.Time { return now })
	_, bootRes := mgr2.LoadAndApplyPersisted(nil)
	if bootRes.Status != "applied" {
		t.Fatalf("restart snapshot restore failed: %+v", bootRes)
	}
	if strings.Contains(strings.Join(ex2.cmds, "\n"), "203.0.113.50") {
		t.Fatalf("expired IP reappeared after restart!")
	}

	// 6. Preflight/staging failure MUST clean up OPS_GUARD_NEXT without detaching live OPS_GUARD!
	exFail := &mockExecutor{failOnSub: "--dport 51820"}
	mgrFail := New(true, nil)
	mgrFail.SetExecutorForTest(exFail, "linux", func() time.Time { return now })
	failRes := mgrFail.ApplySnapshot(snap)
	if failRes.Status != "partial_failed" {
		t.Fatalf("expected partial_failed on staging error, got %+v", failRes)
	}
	failLog := strings.Join(exFail.cmds, "\n")
	if strings.Contains(failLog, "-D INPUT -j OPS_GUARD") || strings.Contains(failLog, "-E OPS_GUARD_NEXT OPS_GUARD") {
		t.Fatalf("staging failure must NOT touch live OPS_GUARD:\n%s", failLog)
	}
}
