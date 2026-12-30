package firewall

import (
	"errors"
	"strings"
	"testing"
	"time"

	"ops-monitor/agent/internal/gate"
)

type reviewExec struct {
	failCmdPrefix string
	failOnce      bool
	failed        bool
	ran           []string
}

func (e *reviewExec) LookPath(string) (string, error) { return "/sbin/iptables", nil }
func (e *reviewExec) Run(args ...string) error {
	cmd := strings.Join(args, " ")
	e.ran = append(e.ran, cmd)
	if e.failCmdPrefix != "" && strings.HasPrefix(cmd, e.failCmdPrefix) {
		if !e.failOnce || !e.failed {
			e.failed = true
			return errors.New("simulated iptables failure")
		}
	}
	return nil
}

// P0-02: UDP 51820 without protected port MUST NOT return "applied" and MUST NOT silently allow TCP 22;
// with protected UDP 51820 configured, MUST return "applied" and generate exact UDP 51820 ACCEPT + DROP.
func TestRegression_UDPOnlyScopeAndProtectedPortIntersection(t *testing.T) {
	ex1 := &reviewExec{}
	mgr1 := New(true, nil)
	mgr1.SetExecutorForTest(ex1, "linux", time.Now)
	res1 := mgr1.ApplySnapshot(ACLSnapshot{
		Version: 1,
		SSHPort: 22,
		Rules: []gate.Rule{{
			IP:        "198.51.100.7",
			PortRules: []gate.PortRule{{Protocol: "udp", Ranges: []gate.PortRange{{Start: 51820, End: 51820}}}},
		}},
	})
	if res1.Status == "applied" {
		t.Fatalf("P0-02 FAILED: UDP 51820 without protected port falsely returned applied: %+v", res1)
	}
	for _, cmd := range ex1.ran {
		if strings.Contains(cmd, "--dport 22") && strings.Contains(cmd, "198.51.100.7") && strings.Contains(cmd, "ACCEPT") {
			t.Fatalf("P0-02 FAILED: UDP-only grant unexpectedly generated TCP 22 ACCEPT: %s", cmd)
		}
	}

	ex2 := &reviewExec{}
	mgr2 := New(true, nil)
	mgr2.SetExecutorForTest(ex2, "linux", time.Now)
	res2 := mgr2.ApplySnapshot(ACLSnapshot{
		Version:        2,
		SSHPort:        22,
		ProtectedPorts: []gate.PortRule{{Protocol: "udp", Ranges: []gate.PortRange{{Start: 51820, End: 51820}}}},
		Rules: []gate.Rule{{
			IP:        "198.51.100.7",
			PortRules: []gate.PortRule{{Protocol: "udp", Ranges: []gate.PortRange{{Start: 51820, End: 51820}}}},
		}},
	})
	if res2.Status != "applied" {
		t.Fatalf("P0-02 FAILED: UDP 51820 with protected port expected applied, got %+v", res2)
	}
	foundUDP := false
	for _, cmd := range ex2.ran {
		if strings.Contains(cmd, "-p udp --dport 51820 -s 198.51.100.7 -j ACCEPT") {
			foundUDP = true
		}
	}
	if !foundUDP {
		t.Fatalf("P0-02 FAILED: missing UDP 51820 ACCEPT rule in %v", ex2.ran)
	}
}

// P0-05: Failed expiry refresh MUST retry on the next tick and succeed once iptables recovers;
// swap rename failure MUST restore both OPS_GUARD chain name AND INPUT jump!
func TestRegression_ExpiryRetryAfterFailureAndSwapRollback(t *testing.T) {
	now := time.Unix(1700000000, 0)
	ex := &reviewExec{}
	mgr := New(true, nil)
	mgr.SetExecutorForTest(ex, "linux", func() time.Time { return now })

	res := mgr.ApplySnapshot(ACLSnapshot{
		Version: 1,
		SSHPort: 22,
		Rules:   []gate.Rule{{IP: "198.51.100.8", Services: []string{"ssh"}, ExpiresAt: now.Add(time.Minute).Unix()}},
	})
	if res.Status != "applied" {
		t.Fatalf("initial apply failed: %+v", res)
	}

	// Advance past expiry and inject a one-time iptables failure
	now = now.Add(2 * time.Minute)
	ex.failCmdPrefix = "-A OPS_GUARD_NEXT -p tcp --dport 22 -j DROP"
	ex.failOnce = true

	changed1, res1 := mgr.RefreshExpiredLocally(nil)
	if !changed1 || res1.Status != "partial_failed" {
		t.Fatalf("expected first expiry refresh to fail (changed=%v, res=%+v)", changed1, res1)
	}

	// Next tick: MUST retry because appliedDigest was NOT overwritten by the failed attempt!
	changed2, res2 := mgr.RefreshExpiredLocally(nil)
	if !changed2 || res2.Status != "applied" {
		t.Fatalf("P0-05 FAILED: expiry refresh did NOT retry & recover on next tick (changed=%v, res=%+v)", changed2, res2)
	}

	// Swap rename failure: MUST restore OPS_GUARD and re-insert INPUT jump to OPS_GUARD
	exSwap := &reviewExec{failCmdPrefix: "-E OPS_GUARD_NEXT OPS_GUARD"}
	mgrSwap := New(true, nil)
	mgrSwap.SetExecutorForTest(exSwap, "linux", time.Now)
	resSwap := mgrSwap.ApplySnapshot(ACLSnapshot{Version: 3, SSHPort: 22})
	if resSwap.Status != "partial_failed" {
		t.Fatalf("expected partial_failed on swap rename failure, got %+v", resSwap)
	}
	restoredName := false
	restoredJump := false
	for _, cmd := range exSwap.ran {
		if cmd == "-E OPS_GUARD_OLD OPS_GUARD" {
			restoredName = true
		}
		if cmd == "-I INPUT 1 -j OPS_GUARD" {
			restoredJump = true
		}
	}
	if !restoredName || !restoredJump {
		t.Fatalf("P0-05 FAILED: swap rollback missing restore (name=%v, jump=%v, cmds=%v)", restoredName, restoredJump, exSwap.ran)
	}
}
