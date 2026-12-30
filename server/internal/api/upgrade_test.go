package api

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ops-monitor/server/internal/model"
	"ops-monitor/server/internal/scheduler"
	"ops-monitor/server/internal/ws"
)

func TestUpgradePanel_TargetNodesDispatchRBACAndCenterStaging(t *testing.T) {
	srv, db, hub := setupReviewServer(t)
	_ = db.AutoMigrate(&model.SystemUpgradeTask{})
	tmpDir := t.TempDir()
	srv.cfg.CenterVersion = "v1.4.0"
	srv.cfg.DownloadsDir = filepath.Join(tmpDir, "downloads")
	srv.cfg.UpgradeDir = filepath.Join(tmpDir, "upgrades")
	_ = os.MkdirAll(srv.cfg.DownloadsDir, 0o700)

	// Host fake ELF + matching .sha256 for amd64
	elfBytes := append([]byte{0x7f, 'E', 'L', 'F'}, []byte("fake-agent-v1.4.0")...)
	sum := sha256.Sum256(elfBytes)
	amd64SHA := hex.EncodeToString(sum[:])
	_ = os.WriteFile(filepath.Join(srv.cfg.DownloadsDir, "ops-agent-linux-amd64"), elfBytes, 0o644)
	_ = os.WriteFile(filepath.Join(srv.cfg.DownloadsDir, "ops-agent-linux-amd64.sha256"), []byte(amd64SHA+"  ops-agent-linux-amd64\n"), 0o644)

	r := srv.Router()
	admin := model.User{Username: "admin", Role: "admin", Active: true, TokenVersion: 1}
	op := model.User{Username: "op", Role: "operator", Active: true, TokenVersion: 1}
	db.Create(&admin)
	db.Create(&op)
	db.Create(&model.Node{ID: 1, Name: "canary-node", OSInfo: "linux/amd64", AgentVersion: "v1.3.2", Status: "online"})
	db.Create(&model.Node{ID: 2, Name: "prod-node", OSInfo: "linux/amd64", AgentVersion: "v1.3.2", Status: "online"})

	adminTok := makeJWT(srv.cfg.JWTSecret, admin.ID, admin.Role, 1)
	opTok := makeJWT(srv.cfg.JWTSecret, op.ID, op.Role, 1)

	// 1. Non-admin MUST be rejected 403
	reqOp := httptest.NewRequest(http.MethodPost, "/api/system/upgrade/nodes", strings.NewReader(`{"node_ids":[1]}`))
	reqOp.Header.Set("Authorization", "Bearer "+opTok)
	reqOp.Header.Set("Content-Type", "application/json")
	wOp := httptest.NewRecorder()
	r.ServeHTTP(wOp, reqOp)
	if wOp.Code != http.StatusForbidden {
		t.Fatalf("non-admin node upgrade expected 403, got %d", wOp.Code)
	}

	// 2. Admin upgrades ONLY canary node 1 -> node 1 gets upgrade_agent, node 2 gets 0 commands!
	reqUp := httptest.NewRequest(http.MethodPost, "/api/system/upgrade/nodes", strings.NewReader(`{"node_ids":[1],"target_version":"v1.4.0"}`))
	reqUp.Header.Set("Authorization", "Bearer "+adminTok)
	reqUp.Header.Set("Content-Type", "application/json")
	wUp := httptest.NewRecorder()
	r.ServeHTTP(wUp, reqUp)
	if wUp.Code != http.StatusOK {
		t.Fatalf("admin target node upgrade expected 200, got %d: %s", wUp.Code, wUp.Body.String())
	}
	cmds1 := hub.DrainPollCommands(1, 0)
	cmds2 := hub.DrainPollCommands(2, 0)
	if len(cmds1) != 1 || cmds1[0].Type != "upgrade_agent" || len(cmds2) != 0 {
		t.Fatalf("expected upgrade_agent ONLY on node 1, got node1=%d node2=%d", len(cmds1), len(cmds2))
	}
	var upPayload ws.UpgradeAgentPayload
	_ = json.Unmarshal(cmds1[0].Payload, &upPayload)
	if upPayload.ExpectedSHA256 != amd64SHA {
		t.Fatalf("expected sha %s, got %s", amd64SHA, upPayload.ExpectedSHA256)
	}

	// 3. Full ACK lifecycle: received -> downloading -> verifying -> restarting -> succeeded (terminal)
	for _, st := range []string{"received", "downloading", "verifying", "restarting", "succeeded"} {
		if err := scheduler.RecordCommandAck(db, 1, ws.CommandAckPayload{
			CommandID: upPayload.CommandID, CommandType: "upgrade_agent", Status: st,
		}); err != nil {
			t.Fatalf("ack status %s failed: %v", st, err)
		}
	}
	// Terminal state must not regress
	if err := scheduler.RecordCommandAck(db, 1, ws.CommandAckPayload{
		CommandID: upPayload.CommandID, CommandType: "upgrade_agent", Status: "downloading",
	}); err == nil {
		t.Fatalf("terminal upgrade_agent state regressed")
	}

	// 4. Center bundle multipart upload: bad SHA rejected 400, matching SHA staged 200
	bundleData := []byte("fake-center-tar-gz-bytes")
	bSum := sha256.Sum256(bundleData)
	goodSHA := hex.EncodeToString(bSum[:])

	uploadBundle := func(expectedSHA string) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		_ = mw.WriteField("target_version", "v1.4.0")
		_ = mw.WriteField("expected_sha256", expectedSHA)
		fw, _ := mw.CreateFormFile("bundle", "aegisops-src-v1.4.0.tar.gz")
		_, _ = fw.Write(bundleData)
		_ = mw.Close()
		req := httptest.NewRequest(http.MethodPost, "/api/system/upgrade/center/stage", &buf)
		req.Header.Set("Authorization", "Bearer "+adminTok)
		req.Header.Set("Content-Type", mw.FormDataContentType())
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		return w
	}

	if wBad := uploadBundle(strings.Repeat("0", 64)); wBad.Code != http.StatusBadRequest {
		t.Fatalf("mismatched center bundle SHA expected 400, got %d", wBad.Code)
	}
	wGood := uploadBundle(goodSHA)
	if wGood.Code != http.StatusOK {
		t.Fatalf("valid center bundle stage expected 200, got %d: %s", wGood.Code, wGood.Body.String())
	}
	if !strings.Contains(wGood.Body.String(), "deploy/upgrade-center.sh") {
		t.Fatalf("expected upgrade_command in response, got %s", wGood.Body.String())
	}
}
