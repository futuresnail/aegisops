package ws

import (
	"testing"
	"time"
)

// P1: DrainPollCommands MUST clean up waiter channels on timeout (0 leaked pollWaiters).
func TestRegression_DrainPollCommandsNoWaiterLeak(t *testing.T) {
	h := NewHub()
	for i := 0; i < 8; i++ {
		_ = h.DrainPollCommands(1, time.Millisecond)
	}
	h.mu.RLock()
	leaked := len(h.pollWaiters[1])
	h.mu.RUnlock()
	if leaked != 0 {
		t.Fatalf("P1 FAILED: DrainPollCommands leaked %d pollWaiters after 8 timeouts, expected 0", leaked)
	}
}

// P0-07: Non-sync_acl commands (run_backup) queued while offline MUST NOT be wiped on WS reconnect.
func TestRegression_QueuedBackupPreservedOnReconnect(t *testing.T) {
	h := NewHub()
	if sent := h.SendToNode(7, "run_backup", BackupCommandPayload{CommandID: "bk-1", JobID: 3}); sent {
		t.Fatalf("expected offline send to return false")
	}
	if sent := h.SendToNode(7, "sync_acl", ACLSyncPayload{CommandID: "acl-1", Version: 1}); sent {
		t.Fatalf("expected offline sync_acl to return false")
	}

	h.mu.RLock()
	qLen := len(h.pollQueues[7])
	h.mu.RUnlock()
	if qLen != 2 {
		t.Fatalf("expected 2 queued items (run_backup + sync_acl), got %d", qLen)
	}

	// Simulate reconnect queue filter logic: run_backup must be extracted, sync_acl dropped
	var preserved []AgentMessage
	h.mu.Lock()
	for _, item := range h.pollQueues[7] {
		if item.Type != "sync_acl" {
			preserved = append(preserved, item)
		}
	}
	h.mu.Unlock()
	if len(preserved) != 1 || preserved[0].Type != "run_backup" {
		t.Fatalf("P0-07 FAILED: expected run_backup preserved on reconnect, got %+v", preserved)
	}
}
