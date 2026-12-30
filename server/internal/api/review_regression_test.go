package api

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"ops-monitor/server/internal/acl"
	"ops-monitor/server/internal/alert"
	"ops-monitor/server/internal/config"
	"ops-monitor/server/internal/crypto"
	"ops-monitor/server/internal/model"
	"ops-monitor/server/internal/scheduler"
	"ops-monitor/server/internal/ws"

	"github.com/gin-gonic/gin"
	"github.com/glebarez/sqlite"
	"github.com/golang-jwt/jwt/v5"
	"github.com/gorilla/websocket"
	"gorm.io/gorm"
)

func setupReviewServer(t *testing.T) (*Server, *gorm.DB, *ws.Hub) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	dsn := fmt.Sprintf("file:%s?mode=memory&cache=shared", strings.ReplaceAll(t.Name(), "/", "_"))
	db, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{})
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	if err := db.AutoMigrate(
		&model.User{}, &model.AccessPolicy{}, &model.Node{}, &model.NodeMetric{},
		&model.AccessGrant{}, &model.AccessInvite{}, &model.NodeCommandDelivery{},
		&model.ACLPolicyState{}, &model.BackupJob{}, &model.BackupRun{},
		&model.AlertChannel{}, &model.AlertEvent{}, &model.AuditLog{},
		&model.EmailReportConfig{},
	); err != nil {
		t.Fatalf("automigrate: %v", err)
	}
	cfg := &config.Config{
		JWTSecret:      "review-regression-jwt-secret-key",
		EncryptKey:     "0123456789abcdef0123456789abcdef",
		PublicBaseURL:  "https://127.0.0.1",
		TrustedProxies: "127.0.0.1,::1",
	}
	hub := ws.NewHub()
	srv := NewServer(cfg, db, hub, alert.NewEngine(db, cfg.EncryptKey))
	return srv, db, hub
}

func makeJWT(secret string, uid uint, role string, tver int) string {
	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"uid":  uid,
		"role": role,
		"tver": tver,
		"mfa":  true,
		"sms":  true,
		"exp":  time.Now().Add(time.Hour).Unix(),
	})
	s, _ := tok.SignedString([]byte(secret))
	return s
}

// P0-04: Cross-node grant switch (node 1 -> node 2) MUST push revoked ACL snapshot to node 1!
func TestRegression_CrossNodeRevokePushesOldNode(t *testing.T) {
	srv, db, hub := setupReviewServer(t)
	r := srv.Router()

	u := model.User{Username: "dev", DisplayName: "Dev", Role: "operator", Active: true, TokenVersion: 1}
	db.Create(&u)
	db.Create(&model.AccessPolicy{
		UserID: u.ID, NodeIDs: "1,2", Services: "ssh,git", Protocols: "tcp,udp", PortsSpec: "1-65535", MaxHours: 12, Enabled: true,
	})
	db.Create(&model.Node{ID: 1, Name: "node-a", PublicIP: "198.51.100.1", Status: "online"})
	db.Create(&model.Node{ID: 2, Name: "node-b", PublicIP: "198.51.100.2", Status: "online"})

	tok := makeJWT(srv.cfg.JWTSecret, u.ID, u.Role, u.TokenVersion)
	postGrant := func(nodeIDs string) int {
		body := fmt.Sprintf(`{"hours":4,"services":"ssh","node_ids":"%s"}`, nodeIDs)
		req := httptest.NewRequest(http.MethodPost, "/api/access/grant-current-ip", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Content-Type", "application/json")
		req.RemoteAddr = "198.51.100.9:12345"
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		return w.Code
	}

	if code := postGrant("1"); code != http.StatusCreated {
		t.Fatalf("grant node 1 expected 201, got %d", code)
	}
	_ = hub.DrainPollCommands(1, 0)

	if code := postGrant("2"); code != http.StatusCreated {
		t.Fatalf("grant node 2 expected 201, got %d", code)
	}
	cmdsNode1 := hub.DrainPollCommands(1, 0)
	if len(cmdsNode1) == 0 {
		t.Fatalf("P0-04 FAILED: node 1 did NOT receive revoked ACL snapshot after switching grant to node 2")
	}
	var snap ws.ACLSyncPayload
	if err := json.Unmarshal(cmdsNode1[0].Payload, &snap); err != nil {
		t.Fatalf("unmarshal node 1 snapshot: %v", err)
	}
	if len(snap.Rules) != 0 {
		t.Fatalf("P0-04 FAILED: node 1 snapshot should have 0 active rules after revoke, got %d", len(snap.Rules))
	}
}

// P0-06: Mixed applied + monitor_only MUST NOT aggregate to "applied", and retry MUST preserve GrantID!
func TestRegression_MixedStatusAggregationAndRetryPreservesGrantID(t *testing.T) {
	srv, db, _ := setupReviewServer(t)
	r := srv.Router()

	admin := model.User{Username: "admin", DisplayName: "Admin", Role: "admin", Active: true, TokenVersion: 1}
	db.Create(&admin)
	db.Create(&model.Node{ID: 1, Name: "node-1", PublicIP: "198.51.100.1", Status: "online"})
	db.Create(&model.Node{ID: 2, Name: "node-2", PublicIP: "198.51.100.2", Status: "online"})

	g := model.AccessGrant{UserID: admin.ID, OwnerLabel: "admin", GrantType: "dynamic", IPAddress: "198.51.100.9", NodeIDs: "1,2", Services: "ssh", Status: "active", SyncStatus: "queued"}
	db.Create(&g)
	d1 := model.NodeCommandDelivery{CommandID: "cmd-1", CommandType: "sync_acl", PolicyVersion: 2, GrantID: g.ID, NodeID: 1, NodeName: "node-1", Status: "queued"}
	d2 := model.NodeCommandDelivery{CommandID: "cmd-2", CommandType: "sync_acl", PolicyVersion: 2, GrantID: g.ID, NodeID: 2, NodeName: "node-2", Status: "queued"}
	db.Create(&d1)
	db.Create(&d2)

	if err := scheduler.RecordCommandAck(db, 1, ws.CommandAckPayload{CommandID: "cmd-1", CommandType: "sync_acl", PolicyVersion: 2, Status: "applied"}); err != nil {
		t.Fatalf("ack node 1: %v", err)
	}
	if err := scheduler.RecordCommandAck(db, 2, ws.CommandAckPayload{CommandID: "cmd-2", CommandType: "sync_acl", PolicyVersion: 2, Status: "monitor_only"}); err != nil {
		t.Fatalf("ack node 2: %v", err)
	}

	var refreshed model.AccessGrant
	db.First(&refreshed, g.ID)
	if refreshed.SyncStatus != "partial_applied" {
		t.Fatalf("P0-06 FAILED: mixed applied+monitor_only aggregated to %q, expected partial_applied", refreshed.SyncStatus)
	}

	// Simulate failure on node 2 and retry via API: new delivery must preserve GrantID and update original grant!
	db.Model(&d2).Update("status", "partial_failed")
	scheduler.RecomputeGrantSyncStatus(db, g.ID)
	db.First(&refreshed, g.ID)
	if refreshed.SyncStatus != "partial_failed" {
		t.Fatalf("expected partial_failed before retry, got %q", refreshed.SyncStatus)
	}

	tok := makeJWT(srv.cfg.JWTSecret, admin.ID, admin.Role, admin.TokenVersion)
	req := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/access/deliveries/%d/retry", d2.ID), nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("retry delivery expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var newer model.NodeCommandDelivery
	db.Where("node_id = ? AND id > ?", 2, d2.ID).Order("id desc").First(&newer)
	if newer.GrantID != g.ID {
		t.Fatalf("P0-06 FAILED: retried delivery GrantID=%d, expected %d", newer.GrantID, g.ID)
	}

	if err := scheduler.RecordCommandAck(db, 2, ws.CommandAckPayload{CommandID: newer.CommandID, CommandType: "sync_acl", PolicyVersion: newer.PolicyVersion, Status: "applied"}); err != nil {
		t.Fatalf("ack retried delivery: %v", err)
	}
	db.First(&refreshed, g.ID)
	if refreshed.SyncStatus != "applied" {
		t.Fatalf("P0-06 FAILED: after retry ACK applied on node 2, grant SyncStatus=%q, expected applied", refreshed.SyncStatus)
	}
}

// P0-03: Legacy git-only policy (empty Protocols/PortsSpec) MUST reject both all_ports;
// non-admin invites MUST enforce creator policy & atomic single-use redemption!
func TestRegression_LegacyPolicyAndAtomicInvite(t *testing.T) {
	srv, db, _ := setupReviewServer(t)
	r := srv.Router()

	u := model.User{Username: "gitonly", DisplayName: "GitOnly", Role: "operator", Active: true, TokenVersion: 1}
	db.Create(&u)
	legacyPol := model.AccessPolicy{
		UserID: u.ID, NodeIDs: "1", Services: "git", Protocols: "", PortsSpec: "", MaxHours: 4, Enabled: true,
	}
	db.Create(&legacyPol)
	db.Create(&model.Node{ID: 1, Name: "node-1", PublicIP: "198.51.100.1", Status: "online"})

	tok := makeJWT(srv.cfg.JWTSecret, u.ID, u.Role, u.TokenVersion)
	// Attempt to escalate legacy git-only policy to both 1-65535 -> MUST be 403!
	req := httptest.NewRequest(http.MethodPost, "/api/access/grant-current-ip", strings.NewReader(`{
		"hours":4,"services":"","node_ids":"1","rules":[{"protocol":"both","all_ports":true}]
	}`))
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("P0-03 FAILED: legacy git-only policy was NOT rejected for both all_ports (got HTTP %d: %s)", w.Code, w.Body.String())
	}

	// Non-admin tries to create invite exceeding policy (ssh instead of git) -> MUST be 403!
	invReq := httptest.NewRequest(http.MethodPost, "/api/access/invites", strings.NewReader(`{
		"invitee_name":"Outsider","services":"ssh","grant_hours":4,"node_scope":"1"
	}`))
	invReq.Header.Set("Authorization", "Bearer "+tok)
	invReq.Header.Set("Content-Type", "application/json")
	iw := httptest.NewRecorder()
	r.ServeHTTP(iw, invReq)
	if iw.Code != http.StatusForbidden {
		t.Fatalf("P0-03 FAILED: invite exceeding creator policy expected 403, got %d: %s", iw.Code, iw.Body.String())
	}

	// Valid invite within policy -> concurrent double redeem MUST allow exactly 1!
	validInvReq := httptest.NewRequest(http.MethodPost, "/api/access/invites", strings.NewReader(`{
		"invitee_name":"Partner","services":"git","grant_hours":4,"node_scope":"1"
	}`))
	validInvReq.Header.Set("Authorization", "Bearer "+tok)
	validInvReq.Header.Set("Content-Type", "application/json")
	viw := httptest.NewRecorder()
	r.ServeHTTP(viw, validInvReq)
	if viw.Code != http.StatusOK {
		t.Fatalf("valid invite create expected 200, got %d: %s", viw.Code, viw.Body.String())
	}
	var created struct {
		Code     string `json:"code"`
		Passcode string `json:"passcode"`
	}
	_ = json.Unmarshal(viw.Body.Bytes(), &created)

	var wg sync.WaitGroup
	codes := make([]int, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			rr := httptest.NewRequest(http.MethodPost, "/api/public/invites/"+created.Code+"/redeem",
				strings.NewReader(fmt.Sprintf(`{"passcode":"%s"}`, created.Passcode)))
			rr.Header.Set("Content-Type", "application/json")
			rr.RemoteAddr = "203.0.113.55:4444"
			rw := httptest.NewRecorder()
			r.ServeHTTP(rw, rr)
			codes[idx] = rw.Code
		}(i)
	}
	wg.Wait()
	okCount := 0
	for _, c := range codes {
		if c == http.StatusOK {
			okCount++
		}
	}
	if okCount != 1 {
		t.Fatalf("P0-03 FAILED: concurrent invite redeem succeeded %d times (codes=%v), expected exactly 1", okCount, codes)
	}
}

// P0-07: Retry on a run_backup delivery MUST re-dispatch run_backup (NOT sync_acl)!
func TestRegression_RetryBackupDeliveryDispatchesBackup(t *testing.T) {
	srv, db, hub := setupReviewServer(t)
	r := srv.Router()

	admin := model.User{Username: "admin", DisplayName: "Admin", Role: "admin", Active: true, TokenVersion: 1}
	db.Create(&admin)
	db.Create(&model.Node{ID: 1, Name: "node-1", PublicIP: "198.51.100.1", Status: "online"})
	akEnc, _ := crypto.EncryptAESGCM(srv.cfg.EncryptKey, "AK_TEST")
	skEnc, _ := crypto.EncryptAESGCM(srv.cfg.EncryptKey, "SK_TEST")
	job := model.BackupJob{NodeID: 1, Name: "mysql-daily", BackupType: "mysql", Target: "appdb", Bucket: "bk", Endpoint: "https://cos.example", AccessKeyEnc: akEnc, SecretKeyEnc: skEnc, Enabled: true}
	db.Create(&job)

	tok := makeJWT(srv.cfg.JWTSecret, admin.ID, admin.Role, admin.TokenVersion)
	req := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/backups/jobs/%d/trigger", job.ID), nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("trigger backup expected 200, got %d", w.Code)
	}
	_ = hub.DrainPollCommands(1, 0)

	var d model.NodeCommandDelivery
	db.Where("command_type = ?", "run_backup").First(&d)
	if d.JobID != job.ID {
		t.Fatalf("expected backup delivery JobID=%d, got %d", job.ID, d.JobID)
	}

	retryReq := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/access/deliveries/%d/retry", d.ID), nil)
	retryReq.Header.Set("Authorization", "Bearer "+tok)
	rw := httptest.NewRecorder()
	r.ServeHTTP(rw, retryReq)
	if rw.Code != http.StatusOK {
		t.Fatalf("retry backup delivery expected 200, got %d: %s", rw.Code, rw.Body.String())
	}
	cmds := hub.DrainPollCommands(1, 0)
	if len(cmds) != 1 || cmds[0].Type != "run_backup" {
		t.Fatalf("P0-07 FAILED: retry backup delivery dispatched %+v, expected single run_backup", cmds)
	}
}

// P1: Trusted proxy default loopback-only prevents spoofed X-Forwarded-For from non-loopback peers.
func TestRegression_TrustedProxyDefaultLoopbackOnly(t *testing.T) {
	srv, _, _ := setupReviewServer(t)
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodGet, "/", nil)
	c.Request.RemoteAddr = "10.0.0.55:12345"
	c.Request.Header.Set("X-Forwarded-For", "1.2.3.4")

	if got := srv.clientIP(c); got != "10.0.0.55" {
		t.Fatalf("P1 FAILED: non-loopback private IP 10.0.0.55 should NOT be trusted by default; got %q", got)
	}
}

// P2: Real TLS (httptest.NewTLSServer) benchmark comparing HTTPS POST vs WSS streaming metrics with metrics_ack!
func TestBenchmark_RealTLS_HTTPS_vs_WSS(t *testing.T) {
	srv, db, _ := setupReviewServer(t)
	r := srv.Router()

	nodeToken := "bench_node_cred_real_tls_123456"
	node := model.Node{
		ID:        10,
		Name:      "bench-node",
		PublicIP:  "198.51.100.10",
		TokenHash: sha256Hex(nodeToken),
		Status:    "online",
	}
	db.Create(&node)

	ts := httptest.NewTLSServer(r)
	defer ts.Close()

	tlsClient := ts.Client()
	tlsCfg := &tls.Config{InsecureSkipVerify: true} // test-only ephemeral httptest TLS server

	const samples = 50
	// 1. HTTPS POST /api/agent/metrics (50 samples)
	httpsStart := time.Now()
	for i := 1; i <= samples; i++ {
		payload, _ := json.Marshal(agentMetricsPayload{
			Seq: uint64(i), RecordedAt: time.Now().Unix() + int64(i), CPUUsage: 22.5, MemUsage: 48.0, DiskUsage: 35.0,
		})
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/agent/metrics", bytes.NewReader(payload))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Node-Token", nodeToken)
		resp, err := tlsClient.Do(req)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("HTTPS metrics #%d failed: err=%v", i, err)
		}
		_ = resp.Body.Close()
	}
	httpsDur := time.Since(httpsStart)

	// 2. WSS streaming metrics with real metrics_ack (50 samples)
	wsURL := "wss" + strings.TrimPrefix(ts.URL, "https") + "/api/agent/ws"
	dialer := websocket.Dialer{TLSClientConfig: tlsCfg}
	hdr := http.Header{}
	hdr.Set("X-Node-Token", nodeToken)
	hdr.Set("X-Agent-Capabilities", "stream_metrics,port_rules,metrics_ack,pong_rtt")
	conn, resp, err := dialer.Dial(wsURL, hdr)
	if err != nil {
		t.Fatalf("WSS dial failed: %v", err)
	}
	defer conn.Close()
	if !strings.Contains(resp.Header.Get("X-Center-Capabilities"), "metrics_ack") {
		t.Fatalf("expected X-Center-Capabilities to advertise metrics_ack, got %q", resp.Header.Get("X-Center-Capabilities"))
	}

	// Drain initial calibration sync_acl
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	_, _, _ = conn.ReadMessage()

	wssStart := time.Now()
	for i := 1; i <= samples; i++ {
		rawM, _ := json.Marshal(agentMetricsPayload{
			Seq: uint64(1000 + i), RecordedAt: time.Now().Unix() + int64(1000+i), CPUUsage: 24.0, MemUsage: 49.0, DiskUsage: 35.0,
		})
		env, _ := json.Marshal(ws.AgentMessage{Type: "metrics", Payload: rawM})
		if err := conn.WriteMessage(websocket.TextMessage, env); err != nil {
			t.Fatalf("WSS write #%d: %v", i, err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		_, ackRaw, err := conn.ReadMessage()
		if err != nil {
			t.Fatalf("WSS read metrics_ack #%d: %v", i, err)
		}
		var ackMsg ws.AgentMessage
		_ = json.Unmarshal(ackRaw, &ackMsg)
		if ackMsg.Type != "metrics_ack" {
			t.Fatalf("expected metrics_ack, got %q", ackMsg.Type)
		}
	}
	wssDur := time.Since(wssStart)

	// Verify ACL normalize helper still works for default TCP+UDP full ports
	if _, err := acl.NormalizeRules([]acl.PortRule{{Protocol: "both", AllPorts: true}}); err != nil {
		t.Fatalf("default both all_ports must remain valid: %v", err)
	}

	t.Logf("REAL_TLS_BENCH samples=%d https_total=%v (avg=%.2fms) wss_total=%v (avg=%.2fms)",
		samples, httpsDur, float64(httpsDur.Microseconds())/float64(samples)/1000.0,
		wssDur, float64(wssDur.Microseconds())/float64(samples)/1000.0)
}
