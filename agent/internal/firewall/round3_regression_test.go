package firewall

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ops-monitor/agent/internal/gate"
)

func TestRound3_FirewallPublicBlockDefaultIntersectionAndFullSnapshotRetry(t *testing.T) {
	// 1. P0-2: Public TCP 80/443 blocked in all forms with 0 iptables commands executed
	badProtected := [][]gate.PortRule{
		{{Protocol: "tcp", Ranges: []gate.PortRange{{Start: 443, End: 443}}}},
		{{Protocol: "tcp", Ranges: []gate.PortRange{{Start: 80, End: 80}}}},
		{{Protocol: "both", Ranges: []gate.PortRange{{Start: 440, End: 450}}}},
		{{Protocol: "tcp", AllPorts: true}},
	}
	for _, pp := range badProtected {
		ex := &reviewExec{}
		m := New(true, nil)
		m.SetExecutorForTest(ex, "linux", time.Now)
		res := m.ApplySnapshot(ACLSnapshot{Version: 1, SSHPort: 22, ProtectedPorts: pp})
		if res.Status != "partial_failed" || len(ex.ran) != 0 {
			t.Fatalf("P0-2 FAILED: public protected port %+v expected partial_failed & 0 cmds, got %+v cmds=%d", pp, res, len(ex.ran))
		}
	}

	// 2. P0-2: Default both 1-65535 on SSH-only node intersects TCP 22 -> applied with explicit intersection/uncovered summary (no half-applied partial_failed!)
	exDef := &reviewExec{}
	mDef := New(true, nil)
	mDef.SetExecutorForTest(exDef, "linux", time.Now)
	resDef := mDef.ApplySnapshot(ACLSnapshot{
		Version: 1,
		SSHPort: 22,
		Rules:   []gate.Rule{{IP: "192.0.2.1", PortRules: []gate.PortRule{{Protocol: "both", AllPorts: true}}}},
	})
	if resDef.Status != "applied" {
		t.Fatalf("P0-2 FAILED: default both all_ports on SSH-only node expected applied with intersection summary, got %+v", resDef)
	}
	// Next local refresh must NOT re-trigger iptables (no 10s rebuild storm)
	changed, _ := mDef.RefreshExpiredLocally(nil)
	if changed {
		t.Fatalf("P0-2 FAILED: RefreshExpiredLocally unnecessarily rebuilt already-applied snapshot")
	}

	// 3. P0-3: Full snapshot port-only change (SSH 22 -> 222) fails once -> does NOT overwrite disk snapshot -> retries & succeeds on next tick
	tmpDir := t.TempDir()
	snapPath := filepath.Join(tmpDir, "acl_snapshot.json")
	exPort := &reviewExec{}
	mPort := New(true, nil)
	mPort.SetSnapshotPath(snapPath)
	mPort.SetExecutorForTest(exPort, "linux", time.Now)

	if r := mPort.ApplySnapshot(ACLSnapshot{Version: 1, SSHPort: 22}); r.Status != "applied" {
		t.Fatalf("initial v1 apply failed: %+v", r)
	}
	exPort.failCmdPrefix = "-A OPS_GUARD_NEXT -p tcp --dport 222 -j DROP"
	exPort.failOnce = true
	if r := mPort.ApplySnapshot(ACLSnapshot{Version: 2, SSHPort: 222}); r.Status != "partial_failed" {
		t.Fatalf("expected injected port change failure, got %+v", r)
	}

	gateUpdated := false
	changed2, r2 := mPort.RefreshExpiredLocally(func([]gate.Rule) { gateUpdated = true })
	if !changed2 || r2.Status != "applied" || !gateUpdated {
		t.Fatalf("P0-3 FAILED: port-only retry expected changed=true, applied, gateUpdated=true; got changed=%v res=%+v gate=%v", changed2, r2, gateUpdated)
	}

	// 4. P0-3: Rollback failure alert surfaced when swap rename AND restore fail
	exRB := &reviewExec{failCmdPrefix: "-E "}
	mRB := New(true, nil)
	mRB.SetExecutorForTest(exRB, "linux", time.Now)
	resRB := mRB.ApplySnapshot(ACLSnapshot{Version: 3, SSHPort: 22})
	if resRB.Status != "partial_failed" || !strings.Contains(resRB.Message, "回滚失败告警") {
		t.Fatalf("P0-3 FAILED: rollback failure alert missing from %+v", resRB)
	}
}
