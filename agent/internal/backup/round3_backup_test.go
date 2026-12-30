package backup

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// P0-6: Backup report MUST check HTTP status, retry on 500, and return error on persistent failure.
func TestRound3_P0_6_BackupReportRetriesOn500AndReturnsError(t *testing.T) {
	var attempts int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&attempts, 1)
		if n < 3 {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("db busy"))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"healthy"}`))
	}))
	defer ts.Close()

	runner := New(t.TempDir(), ts.URL, "tok")
	runner.SetCenterClient(ts.Client())
	if err := runner.sendReport(ReportPayload{JobID: 1, Success: true}, time.Now()); err != nil {
		t.Fatalf("expected 3rd retry to succeed, got err: %v", err)
	}
	if atomic.LoadInt32(&attempts) != 3 {
		t.Fatalf("expected 3 attempts, got %d", attempts)
	}

	// Persistent 500 must return error (never silently succeed)
	tsFail := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer tsFail.Close()
	runnerFail := New(t.TempDir(), tsFail.URL, "tok")
	runnerFail.SetCenterClient(tsFail.Client())
	if err := runnerFail.sendReport(ReportPayload{JobID: 1, Success: true}, time.Now()); err == nil {
		t.Fatalf("P0-6 FAILED: persistent HTTP 500 backup report silently returned nil")
	}
}
