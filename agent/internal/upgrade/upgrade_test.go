package upgrade

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestAgentUpgrader_ELFAndSHA256AndStartupAutoRollback(t *testing.T) {
	oldBin := append([]byte{0x7f, 'E', 'L', 'F'}, []byte("agent-v1.3.2")...)
	newBin := append([]byte{0x7f, 'E', 'L', 'F'}, []byte("agent-v1.4.0")...)
	newSum := sha256.Sum256(newBin)
	newSHA := hex.EncodeToString(newSum[:])

	var served []byte
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(served)
	}))
	defer ts.Close()

	dir := t.TempDir()
	exePath := filepath.Join(dir, "ops-agent")
	if err := os.WriteFile(exePath, oldBin, 0o755); err != nil {
		t.Fatal(err)
	}

	exited := false
	upg := New(ts.URL, "node-tok", ts.Client(), exePath, dir)
	upg.SetExitFuncForTest(func(int) { exited = true })

	// 1. Reject traversal/external download path
	if err := upg.Execute(Command{CommandID: "u1", DownloadPath: "https://evil.example/bin", ExpectedSHA256: newSHA}, nil); err == nil {
		t.Fatal("expected external URL download path to be rejected")
	}

	// 2. Reject HTML fallback (non-ELF) without modifying exePath
	served = []byte("<!doctype html><html>spa</html>")
	htmlSum := sha256.Sum256(served)
	if err := upg.Execute(Command{CommandID: "u2", DownloadPath: "/downloads/ops-agent-linux-amd64", ExpectedSHA256: hex.EncodeToString(htmlSum[:])}, nil); err == nil {
		t.Fatal("expected non-ELF HTML fallback to be rejected")
	}

	// 3. Reject mismatched SHA-256 without modifying exePath
	served = newBin
	if err := upg.Execute(Command{CommandID: "u3", DownloadPath: "/downloads/ops-agent-linux-amd64", ExpectedSHA256: "0000000000000000000000000000000000000000000000000000000000000000"}, nil); err == nil {
		t.Fatal("expected SHA-256 mismatch to be rejected")
	}

	// 4. Valid ELF + matching SHA-256 -> replaces exePath, creates .bak + marker, calls exitFn
	if err := upg.Execute(Command{CommandID: "u4", TargetVersion: "v1.4.0", DownloadPath: "/downloads/ops-agent-linux-amd64", ExpectedSHA256: newSHA}, nil); err != nil {
		t.Fatalf("valid upgrade failed: %v", err)
	}
	if !exited {
		t.Fatal("expected exitFn to be triggered after atomic swap")
	}
	gotCur, _ := os.ReadFile(exePath)
	if !bytes.Equal(gotCur, newBin) {
		t.Fatal("exePath was not replaced with new binary")
	}

	// 5. Startup health check failure -> MUST automatically roll back exePath to oldBin and report rolled_back!
	cmdID, st, _, hasPending := upg.VerifyOrRollbackOnStartup(func() error {
		return errors.New("simulated center unreachable")
	})
	if !hasPending || cmdID != "u4" || st != "rolled_back" {
		t.Fatalf("expected rolled_back on startup health failure, got pending=%v cmd=%s st=%s", hasPending, cmdID, st)
	}
	restored, _ := os.ReadFile(exePath)
	if !bytes.Equal(restored, oldBin) {
		t.Fatal("rollback did NOT restore previous binary!")
	}
}
