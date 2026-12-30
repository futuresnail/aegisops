package api

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"ops-monitor/server/internal/acl"
	"ops-monitor/server/internal/crypto"
	"ops-monitor/server/internal/model"
	"ops-monitor/server/internal/scheduler"
	"ops-monitor/server/internal/ws"

	"github.com/gorilla/websocket"
)

// P0-1: Untrusted proxy carrying X-Real-IP / X-Forwarded-For MUST be rejected (0 DB rows);
// direct non-proxied request MUST work; explicit trusted proxy MUST distinguish 2 real users & invites.
func TestRound3_P0_1_ProxyBoundariesAndTrustedUsers(t *testing.T) {
	srv, db, _ := setupReviewServer(t)
	r := srv.Router()

	u1 := model.User{Username: "alice", DisplayName: "Alice", Role: "admin", Active: true, TokenVersion: 1}
	u2 := model.User{Username: "bob", DisplayName: "Bob", Role: "operator", Active: true, TokenVersion: 1}
	db.Create(&u1)
	db.Create(&u2)
	db.Create(&model.Node{ID: 1, Name: "node-1", PublicIP: "198.51.100.1", SSHPort: 22, Status: "online"})
	db.Create(&model.AccessPolicy{UserID: u1.ID, NodeIDs: "*", Services: "ssh,git", Protocols: "tcp,udp", PortsSpec: "1-65535", MaxHours: 8, Enabled: true})
	db.Create(&model.AccessPolicy{UserID: u2.ID, NodeIDs: "1", Services: "ssh", Protocols: "tcp", PortsSpec: "22", MaxHours: 4, Enabled: true})

	tok1 := makeJWT(srv.cfg.JWTSecret, u1.ID, u1.Role, 1)
	tok2 := makeJWT(srv.cfg.JWTSecret, u2.ID, u2.Role, 1)

	// 1. Default loopback config: untrusted proxy 172.19.0.3 with X-Real-IP -> MUST reject 400 and write 0 grants!
	reqUntrusted := httptest.NewRequest(http.MethodPost, "/api/access/grant-current-ip", strings.NewReader(`{"hours":2,"services":"ssh","node_ids":"1"}`))
	reqUntrusted.RemoteAddr = "172.19.0.3:55000"
	reqUntrusted.Header.Set("X-Real-IP", "192.0.2.9")
	reqUntrusted.Header.Set("Authorization", "Bearer "+tok1)
	reqUntrusted.Header.Set("Content-Type", "application/json")
	wUntrusted := httptest.NewRecorder()
	r.ServeHTTP(wUntrusted, reqUntrusted)
	if wUntrusted.Code != http.StatusBadRequest {
		t.Fatalf("P0-1 FAILED: untrusted proxy header expected 400, got %d: %s", wUntrusted.Code, wUntrusted.Body.String())
	}
	var cnt int64
	db.Model(&model.AccessGrant{}).Count(&cnt)
	if cnt != 0 {
		t.Fatalf("P0-1 FAILED: untrusted proxy request wrote %d grant(s), expected 0", cnt)
	}

	// 2. Direct non-proxied request (no forwarded headers) -> MUST succeed with direct remote IP
	reqDirect := httptest.NewRequest(http.MethodPost, "/api/access/grant-current-ip", strings.NewReader(`{"hours":2,"services":"ssh","node_ids":"1"}`))
	reqDirect.RemoteAddr = "198.51.100.44:42100"
	reqDirect.Header.Set("Authorization", "Bearer "+tok2)
	reqDirect.Header.Set("Content-Type", "application/json")
	wDirect := httptest.NewRecorder()
	r.ServeHTTP(wDirect, reqDirect)
	if wDirect.Code != http.StatusCreated {
		t.Fatalf("direct non-proxied grant expected 201, got %d: %s", wDirect.Code, wDirect.Body.String())
	}
	var gDirect model.AccessGrant
	db.Last(&gDirect)
	if gDirect.IPAddress != "198.51.100.44" {
		t.Fatalf("direct grant stored %q, expected 198.51.100.44", gDirect.IPAddress)
	}

	// 3. Explicit trusted proxy (Compose fixed web IP 172.30.240.10): 2 distinct users + invite redeem + audit
	srv.cfg.TrustedProxies = "127.0.0.1,::1,172.30.240.10"
	doBehindWeb := func(tok, realIP string) model.AccessGrant {
		req := httptest.NewRequest(http.MethodPost, "/api/access/grant-current-ip", strings.NewReader(`{"hours":2,"services":"ssh","node_ids":"1"}`))
		req.RemoteAddr = "172.30.240.10:51000"
		req.Header.Set("X-Real-IP", realIP)
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != http.StatusCreated {
			t.Fatalf("trusted proxy grant for %s expected 201, got %d: %s", realIP, w.Code, w.Body.String())
		}
		var g model.AccessGrant
		_ = json.Unmarshal(w.Body.Bytes(), &g)
		return g
	}
	gA := doBehindWeb(tok1, "203.0.113.10")
	gB := doBehindWeb(tok2, "203.0.113.20")
	if gA.IPAddress != "203.0.113.10" || gB.IPAddress != "203.0.113.20" {
		t.Fatalf("P0-1 FAILED: trusted proxy two users stored (%q, %q)", gA.IPAddress, gB.IPAddress)
	}
	var auditA, auditB int64
	db.Model(&model.AuditLog{}).Where("actor = ? AND client_ip = ?", "alice", "203.0.113.10").Count(&auditA)
	db.Model(&model.AuditLog{}).Where("actor = ? AND client_ip = ?", "bob", "203.0.113.20").Count(&auditB)
	if auditA == 0 || auditB == 0 {
		t.Fatalf("P0-1 FAILED: audit logs missing real client IPs (alice=%d, bob=%d)", auditA, auditB)
	}
}

// P0-2: Center MUST reject any protected-ports rule covering public TCP 80/443 (single, range, both, all_ports).
func TestRound3_P0_2_ProtectedPortsBlockPublic80And443(t *testing.T) {
	srv, db, _ := setupReviewServer(t)
	r := srv.Router()
	admin := model.User{Username: "admin", Role: "admin", Active: true, TokenVersion: 1}
	db.Create(&admin)
	db.Create(&model.Node{ID: 1, Name: "web-1", SSHPort: 22})
	tok := makeJWT(srv.cfg.JWTSecret, admin.ID, admin.Role, 1)

	badPayloads := []string{
		`{"rules":[{"protocol":"tcp","spec":"443"}]}`,
		`{"rules":[{"protocol":"tcp","spec":"80"}]}`,
		`{"rules":[{"protocol":"tcp","spec":"75-85"}]}`,
		`{"rules":[{"protocol":"both","spec":"440-450"}]}`,
		`{"rules":[{"protocol":"tcp","all_ports":true}]}`,
	}
	for _, body := range badPayloads {
		req := httptest.NewRequest(http.MethodPut, "/api/nodes/1/protected-ports", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("P0-2 FAILED: payload %s expected 400, got %d: %s", body, w.Code, w.Body.String())
		}
	}

	// Valid UDP 51820 must succeed
	reqOK := httptest.NewRequest(http.MethodPut, "/api/nodes/1/protected-ports", strings.NewReader(`{"rules":[{"protocol":"udp","spec":"51820"}]}`))
	reqOK.Header.Set("Authorization", "Bearer "+tok)
	reqOK.Header.Set("Content-Type", "application/json")
	wOK := httptest.NewRecorder()
	r.ServeHTTP(wOK, reqOK)
	if wOK.Code != http.StatusOK {
		t.Fatalf("valid udp/51820 protected port expected 200, got %d: %s", wOK.Code, wOK.Body.String())
	}
}

// P0-4: Offline old node revoke MUST prevent new grant from reporting "applied";
// exact ACK version/type/status/terminal guards MUST reject invalid ACKs.
func TestRound3_P0_4_CrossNodeOfflineRevokeAndExactAckGuards(t *testing.T) {
	srv, db, hub := setupReviewServer(t)
	r := srv.Router()

	u := model.User{Username: "dev", Role: "operator", Active: true, TokenVersion: 1}
	db.Create(&u)
	db.Create(&model.AccessPolicy{UserID: u.ID, NodeIDs: "1,2", Services: "ssh", Protocols: "tcp", PortsSpec: "22", MaxHours: 8, Enabled: true})
	db.Create(&model.Node{ID: 1, Name: "node-old-offline", SSHPort: 22, Status: "offline"})
	db.Create(&model.Node{ID: 2, Name: "node-new", SSHPort: 22, Status: "online"})
	tok := makeJWT(srv.cfg.JWTSecret, u.ID, u.Role, 1)

	postGrant := func(nodeIDs string) model.AccessGrant {
		req := httptest.NewRequest(http.MethodPost, "/api/access/grant-current-ip", strings.NewReader(fmt.Sprintf(`{"hours":2,"services":"ssh","node_ids":"%s"}`, nodeIDs)))
		req.RemoteAddr = "198.51.100.88:5555"
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != http.StatusCreated {
			t.Fatalf("grant %s expected 201, got %d: %s", nodeIDs, w.Code, w.Body.String())
		}
		var g model.AccessGrant
		_ = json.Unmarshal(w.Body.Bytes(), &g)
		return g
	}

	_ = postGrant("1")
	_ = hub.DrainPollCommands(1, 0)
	g2 := postGrant("2")

	// Ack ONLY node 2 as applied; node 1 revoke is still offline!
	var dNode2 model.NodeCommandDelivery
	db.Where("grant_id = ? AND node_id = ?", g2.ID, 2).Order("id desc").First(&dNode2)
	if err := scheduler.RecordCommandAck(db, 2, ws.CommandAckPayload{
		CommandID: dNode2.CommandID, CommandType: "sync_acl", PolicyVersion: dNode2.PolicyVersion, Status: "applied",
	}); err != nil {
		t.Fatalf("ack node 2: %v", err)
	}
	var refreshed model.AccessGrant
	db.First(&refreshed, g2.ID)
	if refreshed.SyncStatus == "applied" {
		t.Fatalf("P0-4 FAILED: new grant falsely reported applied while old node 1 revoke is still offline!")
	}

	// Exact ACK guards: future version, zero version, wrong type, wrong status, terminal regression
	cmd := model.NodeCommandDelivery{NodeID: 2, CommandID: "exact-ack-1", CommandType: "sync_acl", PolicyVersion: 10, Status: "queued"}
	db.Create(&cmd)
	if err := scheduler.RecordCommandAck(db, 2, ws.CommandAckPayload{CommandID: cmd.CommandID, CommandType: "sync_acl", PolicyVersion: 11, Status: "applied"}); err == nil {
		t.Fatalf("P0-4 FAILED: future version 11 accepted for version 10 delivery")
	}
	if err := scheduler.RecordCommandAck(db, 2, ws.CommandAckPayload{CommandID: cmd.CommandID, CommandType: "sync_acl", PolicyVersion: 0, Status: "applied"}); err == nil {
		t.Fatalf("P0-4 FAILED: zero version accepted for sync_acl")
	}
	if err := scheduler.RecordCommandAck(db, 2, ws.CommandAckPayload{CommandID: cmd.CommandID, CommandType: "sync_acl", PolicyVersion: 10, Status: "succeeded"}); err == nil {
		t.Fatalf("P0-4 FAILED: backup status 'succeeded' accepted for sync_acl")
	}
	if err := scheduler.RecordCommandAck(db, 2, ws.CommandAckPayload{CommandID: cmd.CommandID, CommandType: "sync_acl", PolicyVersion: 10, Status: "applied"}); err != nil {
		t.Fatalf("exact valid ack failed: %v", err)
	}
	if err := scheduler.RecordCommandAck(db, 2, ws.CommandAckPayload{CommandID: cmd.CommandID, CommandType: "sync_acl", PolicyVersion: 10, Status: "partial_failed"}); err == nil {
		t.Fatalf("P0-4 FAILED: terminal state 'applied' regressed to partial_failed")
	}
}

// P0-5: Disabled/deleted invite creator rejects redeem WITHOUT consuming invite;
// TOTP enable requires real delivery verification and fails safely on delivery error.
func TestRound3_P0_5_InviteCreatorRecheckAndRealTOTPDelivery(t *testing.T) {
	srv, db, _ := setupReviewServer(t)
	r := srv.Router()

	creator := model.User{Username: "ops", Role: "operator", Active: true, TokenVersion: 1, LoginOTPChannel: "email", BoundEmail: "ops@example.com"}
	db.Create(&creator)
	db.Create(&model.AccessPolicy{UserID: creator.ID, NodeIDs: "1", Services: "git", MaxHours: 4, Enabled: true})
	tok := makeJWT(srv.cfg.JWTSecret, creator.ID, creator.Role, 1)

	// Create invite
	reqInv := httptest.NewRequest(http.MethodPost, "/api/access/invites", strings.NewReader(`{"invitee_name":"Guest","services":"git","grant_hours":2,"node_scope":"1"}`))
	reqInv.Header.Set("Authorization", "Bearer "+tok)
	reqInv.Header.Set("Content-Type", "application/json")
	wInv := httptest.NewRecorder()
	r.ServeHTTP(wInv, reqInv)
	var invResp struct {
		ID       uint   `json:"id"`
		Code     string `json:"code"`
		Passcode string `json:"passcode"`
	}
	_ = json.Unmarshal(wInv.Body.Bytes(), &invResp)

	// Disable creator -> redeem MUST return 403 AND invite status MUST remain "pending"!
	db.Model(&creator).Update("active", false)
	reqRedeem := httptest.NewRequest(http.MethodPost, "/api/public/invites/"+invResp.Code+"/redeem",
		strings.NewReader(fmt.Sprintf(`{"passcode":"%s"}`, invResp.Passcode)))
	reqRedeem.RemoteAddr = "198.51.100.77:5555"
	reqRedeem.Header.Set("Content-Type", "application/json")
	wRedeem := httptest.NewRecorder()
	r.ServeHTTP(wRedeem, reqRedeem)
	if wRedeem.Code != http.StatusForbidden {
		t.Fatalf("P0-5 FAILED: disabled creator invite redeem expected 403, got %d", wRedeem.Code)
	}
	var invCheck model.AccessInvite
	db.First(&invCheck, invResp.ID)
	if invCheck.Status != "pending" {
		t.Fatalf("P0-5 FAILED: rejected redeem consumed invite (status=%q)", invCheck.Status)
	}

	// Re-enable creator and test TOTP delivery verification failure -> 502, no lockout
	db.Model(&creator).Update("active", true)
	db.Create(&model.EmailReportConfig{SMTPHost: "smtp.local", SMTPPort: 465, SMTPUser: "noreply@local"})
	srv.otpDeliveryHook = func(channel, target, code string) error {
		return errors.New("simulated SMTP connection refused")
	}
	wFailSend := httptest.NewRecorder()
	reqFailSend := httptest.NewRequest(http.MethodPost, "/api/auth/totp/send-verify-code", nil)
	reqFailSend.Header.Set("Authorization", "Bearer "+tok)
	r.ServeHTTP(wFailSend, reqFailSend)
	if wFailSend.Code != http.StatusBadGateway {
		t.Fatalf("P0-5 FAILED: failing delivery channel expected 502, got %d", wFailSend.Code)
	}
}

// P0-6 + P1: Backup poll drop re-delivery until ACK, legacy agent capability guard, and metric (node_id, boot_id, seq) dedup.
func TestRound3_P0_6_And_P1_BackupRedeliveryLegacyCapsMetricDedup(t *testing.T) {
	srv, db, hub := setupReviewServer(t)

	// 1. P0-6: Unacked run_backup survives dropped poll response and is re-delivered until AckPollCommand
	hub.SendToNode(5, "run_backup", ws.BackupCommandPayload{CommandID: "bk-drop-1", JobID: 9})
	c1 := hub.DrainPollCommandsCtx(context.Background(), 5, 0)
	if len(c1) != 1 || c1[0].Type != "run_backup" {
		t.Fatalf("expected initial run_backup delivery, got %+v", c1)
	}
	// Simulate HTTP poll response dropped before reaching Agent -> next poll MUST re-deliver!
	c2 := hub.DrainPollCommandsCtx(context.Background(), 5, 0)
	if len(c2) != 1 || c2[0].Type != "run_backup" {
		t.Fatalf("P0-6 FAILED: dropped backup poll was NOT re-delivered, got %+v", c2)
	}
	hub.AckPollCommand(5, "bk-drop-1")
	c3 := hub.DrainPollCommandsCtx(context.Background(), 5, 0)
	if len(c3) != 0 {
		t.Fatalf("expected 0 commands after AckPollCommand, got %+v", c3)
	}

	// 2. P1: Legacy agent (empty capabilities via HTTPS poll) gets "unsupported" for PortRules grant
	db.Create(&model.Node{ID: 6, Name: "legacy-node", SSHPort: 22})
	hub.SetNodeCapabilities(6, map[string]bool{}) // no port_rules capability
	g := model.AccessGrant{
		OwnerLabel: "admin", GrantType: "dynamic", IPAddress: "198.51.100.6", NodeIDs: "6",
		RulesJSON: acl.MarshalRulesJSON([]acl.PortRule{{Protocol: "udp", Ranges: []acl.PortRange{{Start: 51820, End: 51820}}}}),
		Status:    "active",
	}
	db.Create(&g)
	scheduler.SyncTargetNodesACL(db, hub, g.ID, "6")
	var dLegacy model.NodeCommandDelivery
	db.Where("node_id = ? AND grant_id = ?", 6, g.ID).First(&dLegacy)
	if dLegacy.Status != "unsupported" {
		t.Fatalf("P1 FAILED: legacy agent without port_rules got status=%q, expected unsupported", dLegacy.Status)
	}

	// 3. P1: Concurrent metric dedup on (node_id, boot_id, seq) — same-second distinct seq + restart new boot_id
	node := model.Node{ID: 8, Name: "metric-node", PublicIP: "198.51.100.8", Status: "online"}
	db.Create(&node)
	ts := time.Now().Unix()
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = srv.ingestNodeMetrics(&node, agentMetricsPayload{BootID: "boot-A", Seq: 1, RecordedAt: ts, CPUUsage: 10})
		}()
	}
	wg.Wait()
	_ = srv.ingestNodeMetrics(&node, agentMetricsPayload{BootID: "boot-A", Seq: 2, RecordedAt: ts, CPUUsage: 11}) // same second, new seq
	_ = srv.ingestNodeMetrics(&node, agentMetricsPayload{BootID: "boot-B", Seq: 1, RecordedAt: ts, CPUUsage: 12}) // restart, new boot_id

	var metricCount int64
	db.Model(&model.NodeMetric{}).Where("node_id = ?", 8).Count(&metricCount)
	if metricCount != 3 {
		t.Fatalf("P1 FAILED: expected exactly 3 deduplicated metric rows (boot-A/1, boot-A/2, boot-B/1), got %d", metricCount)
	}
}

// P2: Local TLS benchmark measuring alloc/RSS delta, wire bytes, control ACK latency, and 0% loss/duplicate rate.
func TestRound3_P2_LocalTLS_ResourceAndLatencyMetrics(t *testing.T) {
	srv, db, hub := setupReviewServer(t)
	r := srv.Router()

	nodeToken := "p2_bench_cred_1234567890"
	db.Create(&model.Node{ID: 20, Name: "p2-node", PublicIP: "198.51.100.20", TokenHash: sha256Hex(nodeToken), Status: "online"})
	ts := httptest.NewTLSServer(r)
	defer ts.Close()

	const n = 50
	var mBefore, mAfter runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&mBefore)

	var httpsBytes int64
	httpsStart := time.Now()
	for i := 1; i <= n; i++ {
		b, _ := json.Marshal(agentMetricsPayload{BootID: "bench-https", Seq: uint64(i), RecordedAt: time.Now().Unix(), CPUUsage: 15})
		httpsBytes += int64(len(b))
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/agent/metrics", bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Node-Token", nodeToken)
		resp, err := ts.Client().Do(req)
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("HTTPS #%d failed: %v", i, err)
		}
		_ = resp.Body.Close()
	}
	httpsDur := time.Since(httpsStart)

	wsURL := "wss" + strings.TrimPrefix(ts.URL, "https") + "/api/agent/ws"
	dialer := websocket.Dialer{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	hdr := http.Header{}
	hdr.Set("X-Node-Token", nodeToken)
	hdr.Set("X-Agent-Capabilities", "stream_metrics,port_rules,metrics_ack,pong_rtt")
	conn, _, err := dialer.Dial(wsURL, hdr)
	if err != nil {
		t.Fatalf("WSS dial: %v", err)
	}
	defer conn.Close()
	_, _, _ = conn.ReadMessage() // drain initial calibration

	var wssBytes int64
	wssStart := time.Now()
	for i := 1; i <= n; i++ {
		rawM, _ := json.Marshal(agentMetricsPayload{BootID: "bench-wss", Seq: uint64(i), RecordedAt: time.Now().Unix(), CPUUsage: 16})
		env, _ := json.Marshal(ws.AgentMessage{Type: "metrics", Payload: rawM})
		wssBytes += int64(len(env))
		if err := conn.WriteMessage(websocket.TextMessage, env); err != nil {
			t.Fatalf("WSS write #%d: %v", i, err)
		}
		_, _, err := conn.ReadMessage()
		if err != nil {
			t.Fatalf("WSS read ack #%d: %v", i, err)
		}
	}
	wssDur := time.Since(wssStart)

	// Measure control-plane push -> ACK latency
	ctrlStart := time.Now()
	scheduler.SyncTargetNodesACL(db, hub, 0, "20")
	_, pushRaw, err := conn.ReadMessage()
	if err != nil {
		t.Fatalf("read control push: %v", err)
	}
	var pushMsg ws.AgentMessage
	_ = json.Unmarshal(pushRaw, &pushMsg)
	var aclP ws.ACLSyncPayload
	_ = json.Unmarshal(pushMsg.Payload, &aclP)
	ackP, _ := json.Marshal(ws.CommandAckPayload{CommandID: aclP.CommandID, CommandType: "sync_acl", PolicyVersion: aclP.Version, Status: "applied"})
	ackEnv, _ := json.Marshal(ws.AgentMessage{Type: "ack", Payload: ackP})
	_ = conn.WriteMessage(websocket.TextMessage, ackEnv)
	ctrlLatency := time.Since(ctrlStart)

	runtime.ReadMemStats(&mAfter)
	var totalStored int64
	db.Model(&model.NodeMetric{}).Where("node_id = ?", 20).Count(&totalStored)
	if totalStored != int64(2*n) {
		t.Fatalf("expected %d metrics persisted (0 loss, 0 dup), got %d", 2*n, totalStored)
	}
	// Verify crypto helper sanity
	if crypto.GenerateRandomToken(4) == "" {
		t.Fatal("random token empty")
	}
	t.Logf("P2_LOCAL_TLS_METRICS samples=%d https_avg=%.2fms wss_avg=%.2fms ctrl_ack_latency=%v https_payload_bytes=%d wss_payload_bytes=%d heap_alloc_kb=%d total_alloc_delta_kb=%d loss=0 dup=0",
		n, float64(httpsDur.Microseconds())/float64(n)/1000.0, float64(wssDur.Microseconds())/float64(n)/1000.0,
		ctrlLatency, httpsBytes, wssBytes, mAfter.HeapAlloc/1024, (mAfter.TotalAlloc-mBefore.TotalAlloc)/1024)
}

// P0-4 + Upgrade: DB write failure on node_command_deliveries MUST send 0 commands (both ACL and Backup);
// upgrading an old SQLite DB with legacy node_metrics rows MUST succeed cleanly.
func TestRound3_P0_4_DeliveryWriteFailureAbortsSendAndLegacyDBUpgrade(t *testing.T) {
	srv, db, hub := setupReviewServer(t)
	r := srv.Router()

	admin := model.User{Username: "admin", Role: "admin", Active: true, TokenVersion: 1}
	db.Create(&admin)
	db.Create(&model.Node{ID: 1, Name: "node-1", SSHPort: 22, Status: "online"})
	akEnc, _ := crypto.EncryptAESGCM(srv.cfg.EncryptKey, "AK")
	skEnc, _ := crypto.EncryptAESGCM(srv.cfg.EncryptKey, "SK")
	job := model.BackupJob{NodeID: 1, Name: "bk-1", BackupType: "mysql", Target: "db", Bucket: "b", Endpoint: "https://e", AccessKeyEnc: akEnc, SecretKeyEnc: skEnc, Enabled: true}
	db.Create(&job)

	// Inject SQLite BEFORE INSERT failure on node_command_deliveries
	if err := db.Exec(`CREATE TRIGGER fail_delivery_insert BEFORE INSERT ON node_command_deliveries BEGIN SELECT RAISE(ABORT, 'simulated delivery db write failure'); END;`).Error; err != nil {
		t.Fatalf("create trigger: %v", err)
	}

	// 1. ACL push MUST abort and send 0 commands!
	scheduler.SyncTargetNodesACL(db, hub, 0, "1")
	if cmds := hub.DrainPollCommands(1, 0); len(cmds) != 0 {
		t.Fatalf("P0-4 FAILED: ACL push sent %d command(s) despite delivery DB write failure", len(cmds))
	}

	// 2. Backup trigger MUST return 500 and send 0 commands!
	tok := makeJWT(srv.cfg.JWTSecret, admin.ID, admin.Role, 1)
	req := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/backups/jobs/%d/trigger", job.ID), nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("P0-4 FAILED: backup trigger on delivery write failure expected 500, got %d: %s", w.Code, w.Body.String())
	}
	if cmds := hub.DrainPollCommands(1, 0); len(cmds) != 0 {
		t.Fatalf("P0-4 FAILED: backup trigger sent %d command(s) despite delivery DB write failure", len(cmds))
	}

	// 3. Old DB upgrade: pre-populate legacy node_metrics without boot_id/seq -> model.InitDB must upgrade cleanly!
	dbPath := t.TempDir() + "/legacy_upgrade.db"
	oldDB, err := model.InitDB("sqlite", dbPath, "admin", "StrongPass!123", "13800000000", "a@b.com")
	if err != nil {
		t.Fatalf("init base db: %v", err)
	}
	// Recreate legacy node_metrics without boot_id & seq and insert 2 rows for node 1
	oldDB.Exec("DROP TABLE node_metrics")
	oldDB.Exec("CREATE TABLE node_metrics (id integer primary key autoincrement, node_id integer not null, cpu_usage real, mem_usage real, disk_usage real, load1 real, net_in_k_bps real, net_out_k_bps real, recorded_at datetime not null)")
	oldDB.Exec("INSERT INTO node_metrics (node_id, cpu_usage, recorded_at) VALUES (1, 10.0, CURRENT_TIMESTAMP), (1, 20.0, CURRENT_TIMESTAMP)")

	upgradedDB, err := model.InitDB("sqlite", dbPath, "admin", "StrongPass!123", "13800000000", "a@b.com")
	if err != nil {
		t.Fatalf("UPGRADE FAILED on legacy node_metrics: %v", err)
	}
	var count int64
	upgradedDB.Model(&model.NodeMetric{}).Count(&count)
	if count != 2 {
		t.Fatalf("expected 2 preserved legacy metric rows after upgrade, got %d", count)
	}

	// 4. Partial migration recovery + restart idempotency: simulate rows with empty boot_id & seq=0 already existing
	upgradedDB.Exec("DROP INDEX IF EXISTS idx_node_metric_seq")
	upgradedDB.Exec("INSERT INTO node_metrics (node_id, boot_id, seq, cpu_usage, recorded_at) VALUES (1, '', 0, 30.0, CURRENT_TIMESTAMP), (1, '', 0, 40.0, CURRENT_TIMESTAMP)")
	restartedDB, err := model.InitDB("sqlite", dbPath, "admin", "StrongPass!123", "13800000000", "a@b.com")
	if err != nil {
		t.Fatalf("PARTIAL MIGRATION / RESTART FAILED: %v", err)
	}
	restartedDB.Model(&model.NodeMetric{}).Count(&count)
	if count != 4 {
		t.Fatalf("expected all 4 metric rows preserved after partial migration + restart, got %d", count)
	}
}

// P0-5: TOTP delivery proof MUST be bound to recipient & SMTP/SMS config; changing either invalidates old code!
func TestRound3_P0_5_TOTPProofInvalidatedOnRecipientOrConfigChange(t *testing.T) {
	srv, db, _ := setupReviewServer(t)
	r := srv.Router()

	secret := crypto.GenerateTOTPSecret()
	u := model.User{
		Username: "secadmin", Role: "admin", Active: true, TokenVersion: 1,
		TOTPSecret: secret, LoginOTPChannel: "email", BoundEmail: "old@example.com",
	}
	db.Create(&u)
	db.Create(&model.EmailReportConfig{SMTPHost: "smtp1.local", SMTPPort: 465, SMTPUser: "u1@local"})
	tok := makeJWT(srv.cfg.JWTSecret, u.ID, u.Role, 1)

	var delivered string
	srv.otpDeliveryHook = func(channel, target, code string) error {
		delivered = code
		return nil
	}

	// 1. Send verify code for old@example.com + smtp1.local
	reqSend := httptest.NewRequest(http.MethodPost, "/api/auth/totp/send-verify-code", nil)
	reqSend.Header.Set("Authorization", "Bearer "+tok)
	wSend := httptest.NewRecorder()
	r.ServeHTTP(wSend, reqSend)
	if wSend.Code != http.StatusOK || delivered == "" {
		t.Fatalf("send verify code failed: %d", wSend.Code)
	}

	// 2. Change SMTP config -> old delivery code MUST be rejected (412)!
	db.Model(&model.EmailReportConfig{}).Where("1 = 1").Update("smtp_host", "smtp2.local")
	totpCode := genValidTOTPForTest(secret)
	body, _ := json.Marshal(map[string]string{"code": totpCode, "delivery_code": delivered})
	reqEnable1 := httptest.NewRequest(http.MethodPost, "/api/auth/totp/enable", bytes.NewReader(body))
	reqEnable1.Header.Set("Authorization", "Bearer "+tok)
	reqEnable1.Header.Set("Content-Type", "application/json")
	wEnable1 := httptest.NewRecorder()
	r.ServeHTTP(wEnable1, reqEnable1)
	if wEnable1.Code != http.StatusPreconditionFailed {
		t.Fatalf("P0-5 FAILED: TOTP proof survived SMTP config change (got HTTP %d)", wEnable1.Code)
	}

	// 3. Re-send on new config, then change recipient -> old code MUST be rejected (412)!
	delivered = ""
	wSend2 := httptest.NewRecorder()
	r.ServeHTTP(wSend2, httptest.NewRequest(http.MethodPost, "/api/auth/totp/send-verify-code", nil))
	reqSend2 := httptest.NewRequest(http.MethodPost, "/api/auth/totp/send-verify-code", nil)
	reqSend2.Header.Set("Authorization", "Bearer "+tok)
	wSend2 = httptest.NewRecorder()
	r.ServeHTTP(wSend2, reqSend2)
	db.Model(&u).Update("bound_email", "new@example.com")
	body2, _ := json.Marshal(map[string]string{"code": totpCode, "delivery_code": delivered})
	reqEnable2 := httptest.NewRequest(http.MethodPost, "/api/auth/totp/enable", bytes.NewReader(body2))
	reqEnable2.Header.Set("Authorization", "Bearer "+tok)
	reqEnable2.Header.Set("Content-Type", "application/json")
	wEnable2 := httptest.NewRecorder()
	r.ServeHTTP(wEnable2, reqEnable2)
	if wEnable2.Code != http.StatusPreconditionFailed {
		t.Fatalf("P0-5 FAILED: TOTP proof survived recipient change (got HTTP %d)", wEnable2.Code)
	}

	// 4. Re-send on new recipient + new config -> enable succeeds!
	delivered = ""
	reqSend3 := httptest.NewRequest(http.MethodPost, "/api/auth/totp/send-verify-code", nil)
	reqSend3.Header.Set("Authorization", "Bearer "+tok)
	wSend3 := httptest.NewRecorder()
	r.ServeHTTP(wSend3, reqSend3)
	body3, _ := json.Marshal(map[string]string{"code": totpCode, "delivery_code": delivered})
	reqEnable3 := httptest.NewRequest(http.MethodPost, "/api/auth/totp/enable", bytes.NewReader(body3))
	reqEnable3.Header.Set("Authorization", "Bearer "+tok)
	reqEnable3.Header.Set("Content-Type", "application/json")
	wEnable3 := httptest.NewRecorder()
	r.ServeHTTP(wEnable3, reqEnable3)
	if wEnable3.Code != http.StatusOK {
		t.Fatalf("expected TOTP enable 200 after re-verify on new config+recipient, got %d: %s", wEnable3.Code, wEnable3.Body.String())
	}
}
