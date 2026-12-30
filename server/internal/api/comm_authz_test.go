package api

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"ops-monitor/server/internal/acl"
	"ops-monitor/server/internal/crypto"
	"ops-monitor/server/internal/model"
	"ops-monitor/server/internal/ws"

	"github.com/golang-jwt/jwt/v5"
	"github.com/gorilla/websocket"
)

func genValidTOTPForTest(secret string) string {
	key, _ := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(strings.TrimSpace(secret)))
	counter := uint64(time.Now().Unix() / 30)
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], counter)
	mac := hmac.New(sha1.New, key)
	mac.Write(buf[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	code := (uint32(sum[off]&0x7f)<<24 | uint32(sum[off+1])<<16 | uint32(sum[off+2])<<8 | uint32(sum[off+3])) % 1000000
	return fmt.Sprintf("%06d", code)
}

func TestP0P1P2_NodeOnline_RealTOTPPassword_PolicyACK_HTTPSPoll_AndStreamingBenchmark(t *testing.T) {
	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "comm_authz.db")
	otpFile := filepath.Join(tmpDir, ".bootstrap_otp")

	srv, ts, cleanup := setupTestServer(t, dbPath, otpFile)
	defer cleanup()

	adminJWT := performBootstrapAdminLogin(t, ts.URL, otpFile)

	// --- P0.1: Register node -> report metrics -> verify nodes.status=online, last_seen_at, net_in_kbps persisted ---
	node := model.Node{Name: "p0-node-1", Provider: "腾讯云", PublicIP: "119.29.1.1", SSHPort: 22, GitSSHPort: 2222, Token: "tok-p0-1", Status: "offline"}
	srv.db.Create(&node)
	node2 := model.Node{Name: "p0-node-2", Provider: "小厂商", PublicIP: "154.82.1.2", SSHPort: 22, Token: "tok-p0-2", Status: "offline"}
	srv.db.Create(&node2)

	nowUnix := time.Now().Unix()
	mBody, _ := json.Marshal(map[string]any{
		"seq": 1, "recorded_at": nowUnix, "os_info": "Ubuntu 24.04", "agent_version": "v1.3.0",
		"cpu_usage": 23.5, "mem_usage": 48.2, "disk_usage": 35.1, "load_1": 0.65,
		"net_in_kbps": 128.75, "net_out_kbps": 64.25, "uptime_seconds": 86400,
	})
	mReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/agent/metrics", bytes.NewReader(mBody))
	mReq.Header.Set("Content-Type", "application/json")
	mReq.Header.Set("X-Node-Token", "tok-p0-1")
	mResp, err := http.DefaultClient.Do(mReq)
	if err != nil || mResp.StatusCode != http.StatusOK {
		t.Fatalf("P0.1 metrics report failed: err=%v status=%v", err, mResp)
	}
	_ = mResp.Body.Close()

	var dbNode model.Node
	srv.db.First(&dbNode, node.ID)
	if dbNode.Status != "online" || dbNode.LastSeenAt == nil || dbNode.LastMetricAt == nil || dbNode.NetInKBps != 128.75 || dbNode.NetOutKBps != 64.25 {
		t.Fatalf("P0.1 node false offline regression! got status=%s last_seen=%v net_in=%v net_out=%v", dbNode.Status, dbNode.LastSeenAt, dbNode.NetInKBps, dbNode.NetOutKBps)
	}

	// Out-of-order older sample MUST NOT overwrite latest NetInKBps / CPUUsage
	oldBody, _ := json.Marshal(map[string]any{
		"seq": 0, "recorded_at": nowUnix - 600, "cpu_usage": 99.9, "net_in_kbps": 1.0,
	})
	oReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/agent/metrics", bytes.NewReader(oldBody))
	oReq.Header.Set("Content-Type", "application/json")
	oReq.Header.Set("X-Node-Token", "tok-p0-1")
	oResp, _ := http.DefaultClient.Do(oReq)
	_ = oResp.Body.Close()
	srv.db.First(&dbNode, node.ID)
	if dbNode.CPUUsage != 23.5 || dbNode.NetInKBps != 128.75 {
		t.Fatalf("older sample overwrote latest node state! cpu=%v net_in=%v", dbNode.CPUUsage, dbNode.NetInKBps)
	}

	// --- P0.2: Real TOTP Prepare/Enable/Disable + Password Change Session Invalidation ---
	prepReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/auth/totp/prepare", nil)
	prepReq.Header.Set("Authorization", "Bearer "+adminJWT)
	prepResp, _ := http.DefaultClient.Do(prepReq)
	var prepRes struct{ Secret string `json:"secret"` }
	_ = json.NewDecoder(prepResp.Body).Decode(&prepRes)
	_ = prepResp.Body.Close()
	if prepRes.Secret == "" {
		t.Fatalf("expected non-empty TOTP secret from /api/auth/totp/prepare")
	}

	// Enable without delivery channel configured -> MUST fail 412 to prevent lockout!
	validCode := genValidTOTPForTest(prepRes.Secret)
	enBody, _ := json.Marshal(map[string]string{"code": validCode})
	enReq1, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/auth/totp/enable", bytes.NewReader(enBody))
	enReq1.Header.Set("Authorization", "Bearer "+adminJWT)
	enReq1.Header.Set("Content-Type", "application/json")
	enResp1, _ := http.DefaultClient.Do(enReq1)
	_ = enResp1.Body.Close()
	if enResp1.StatusCode != http.StatusPreconditionFailed {
		t.Fatalf("expected 412 when enabling 2FA without any OTP delivery channel, got %d", enResp1.StatusCode)
	}

	// Configure SMTP channel + verify real OTP delivery -> now TOTP enable succeeds and returns recovery code
	srv.db.Create(&model.EmailReportConfig{SMTPHost: "smtp.test.local", SMTPPort: 465, SMTPUser: "ops@test.local"})
	srv.db.Model(&model.User{}).Where("username = ?", "admin").Updates(map[string]any{
		"login_otp_channel": "email",
		"bound_email":       "admin@test.local",
	})
	var deliveredCode string
	srv.otpDeliveryHook = func(channel, target, code string) error {
		deliveredCode = code
		return nil
	}
	vReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/auth/totp/send-verify-code", nil)
	vReq.Header.Set("Authorization", "Bearer "+adminJWT)
	vResp, err := http.DefaultClient.Do(vReq)
	if err != nil || vResp.StatusCode != http.StatusOK || deliveredCode == "" {
		t.Fatalf("expected totp delivery verify send 200, err=%v code=%q", err, deliveredCode)
	}
	_ = vResp.Body.Close()

	enBody2, _ := json.Marshal(map[string]string{"code": validCode, "delivery_code": deliveredCode})
	enReq2, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/auth/totp/enable", bytes.NewReader(enBody2))
	enReq2.Header.Set("Authorization", "Bearer "+adminJWT)
	enReq2.Header.Set("Content-Type", "application/json")
	enResp2, _ := http.DefaultClient.Do(enReq2)
	var enRes struct {
		TOTPEnabled  bool   `json:"totp_enabled"`
		RecoveryCode string `json:"recovery_code"`
	}
	_ = json.NewDecoder(enResp2.Body).Decode(&enRes)
	_ = enResp2.Body.Close()
	if enResp2.StatusCode != http.StatusOK || !enRes.TOTPEnabled || enRes.RecoveryCode == "" {
		t.Fatalf("expected TOTP enable success with recovery code, got status=%d res=%+v", enResp2.StatusCode, enRes)
	}

	// Grant with wrong TOTP MUST fail 401 on server!
	badGrantBody, _ := json.Marshal(map[string]any{"hours": 2, "services": "ssh", "node_ids": "1", "totp_code": "000000"})
	bgReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/access/grant-current-ip", bytes.NewReader(badGrantBody))
	bgReq.Header.Set("Authorization", "Bearer "+adminJWT)
	bgReq.Header.Set("Content-Type", "application/json")
	bgResp, _ := http.DefaultClient.Do(bgReq)
	_ = bgResp.Body.Close()
	if bgResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on grant with invalid TOTP, got %d", bgResp.StatusCode)
	}

	// Password change requires old password + TOTP -> invalidates old JWT immediately!
	pwBody, _ := json.Marshal(map[string]string{
		"old_password": "StrongPass!2026",
		"new_password": "NewStrongPass!2026",
		"totp_code":    genValidTOTPForTest(prepRes.Secret),
	})
	pwReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/auth/password/change", bytes.NewReader(pwBody))
	pwReq.Header.Set("Authorization", "Bearer "+adminJWT)
	pwReq.Header.Set("Content-Type", "application/json")
	pwResp, _ := http.DefaultClient.Do(pwReq)
	_ = pwResp.Body.Close()
	if pwResp.StatusCode != http.StatusOK {
		t.Fatalf("password change failed: %d", pwResp.StatusCode)
	}
	// Old JWT MUST now be rejected with 401!
	meReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/auth/me", nil)
	meReq.Header.Set("Authorization", "Bearer "+adminJWT)
	meResp, _ := http.DefaultClient.Do(meReq)
	_ = meResp.Body.Close()
	if meResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for old JWT after password change, got %d", meResp.StatusCode)
	}

	// Re-mint fresh admin JWT with updated TokenVersion=2 for remaining tests & test protected TOTP disable via recovery code
	var adminUser model.User
	srv.db.Where("username = ?", "admin").First(&adminUser)
	freshTok := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"uid": adminUser.ID, "role": "admin", "tver": adminUser.TokenVersion, "mfa": true, "sms": true, "exp": time.Now().Add(time.Hour).Unix(),
	})
	adminJWT, _ = freshTok.SignedString([]byte(srv.cfg.JWTSecret))

	disBody, _ := json.Marshal(map[string]string{"password": "NewStrongPass!2026", "recovery_code": enRes.RecoveryCode})
	disReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/auth/totp/disable", bytes.NewReader(disBody))
	disReq.Header.Set("Authorization", "Bearer "+adminJWT)
	disReq.Header.Set("Content-Type", "application/json")
	disResp, _ := http.DefaultClient.Do(disReq)
	_ = disResp.Body.Close()
	if disResp.StatusCode != http.StatusOK {
		t.Fatalf("protected TOTP disable with recovery code failed: %d", disResp.StatusCode)
	}

	// --- P0.3: AccessPolicy boundary + failed auth does NOT revoke existing active grant + ownership check ---
	pwHash, _ := crypto.HashPassword("MemberPass!2026")
	member := model.User{Username: "dev1", DisplayName: "Dev1", PasswordHash: pwHash, Role: "member", Active: true, TokenVersion: 1}
	srv.db.Create(&member)
	srv.db.Create(&model.AccessPolicy{
		UserID: member.ID, NodeIDs: fmt.Sprintf("%d", node.ID), Services: "ssh", Protocols: "tcp", PortsSpec: "22,8000-8050", MaxHours: 4, Enabled: true,
	})
	memTok := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"uid": member.ID, "role": "member", "tver": 1, "mfa": true, "sms": true, "exp": time.Now().Add(time.Hour).Unix(),
	})
	memJWT, _ := memTok.SignedString([]byte(srv.cfg.JWTSecret))

	// Valid grant for member on node 1
	okMemBody, _ := json.Marshal(map[string]any{
		"hours": 2, "services": "ssh", "node_ids": fmt.Sprintf("%d", node.ID),
		"rules": []acl.PortRule{{Protocol: "tcp", Spec: "22,8010-8020"}},
	})
	mgReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/access/grant-current-ip", bytes.NewReader(okMemBody))
	mgReq.Header.Set("Authorization", "Bearer "+memJWT)
	mgReq.Header.Set("Content-Type", "application/json")
	mgResp, _ := http.DefaultClient.Do(mgReq)
	var createdGrant model.AccessGrant
	_ = json.NewDecoder(mgResp.Body).Decode(&createdGrant)
	_ = mgResp.Body.Close()
	if mgResp.StatusCode != http.StatusCreated || createdGrant.ID == 0 {
		t.Fatalf("expected member valid grant 201, got %d", mgResp.StatusCode)
	}

	// Unauthorized grant (UDP or node 2) -> MUST return 403 AND NOT revoke createdGrant!
	badMemBody, _ := json.Marshal(map[string]any{
		"hours": 2, "node_ids": fmt.Sprintf("%d", node2.ID),
		"rules": []acl.PortRule{{Protocol: "udp", Spec: "51820"}},
	})
	bmReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/access/grant-current-ip", bytes.NewReader(badMemBody))
	bmReq.Header.Set("Authorization", "Bearer "+memJWT)
	bmReq.Header.Set("Content-Type", "application/json")
	bmResp, _ := http.DefaultClient.Do(bmReq)
	_ = bmResp.Body.Close()
	if bmResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for member policy violation, got %d", bmResp.StatusCode)
	}
	var stillActive model.AccessGrant
	srv.db.First(&stillActive, createdGrant.ID)
	if stillActive.Status != "active" {
		t.Fatalf("failed policy check MUST NOT revoke existing active grant! got status=%s", stillActive.Status)
	}

	// --- P0.4 & P1: HTTPS Long-Poll Fallback + Real ACK transitions grant offline -> applied ---
	pollReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/agent/poll?wait=0", nil)
	pollReq.Header.Set("X-Node-Token", "tok-p0-1")
	pollResp, _ := http.DefaultClient.Do(pollReq)
	var pollRes struct {
		Commands []ws.AgentMessage `json:"commands"`
	}
	_ = json.NewDecoder(pollResp.Body).Decode(&pollRes)
	_ = pollResp.Body.Close()
	if len(pollRes.Commands) == 0 {
		t.Fatalf("expected queued sync_acl in HTTPS long-poll fallback")
	}
	var aclPayload ws.ACLSyncPayload
	_ = json.Unmarshal(pollRes.Commands[0].Payload, &aclPayload)

	ackBody, _ := json.Marshal(ws.CommandAckPayload{
		CommandID: aclPayload.CommandID, CommandType: "sync_acl", PolicyVersion: aclPayload.Version,
		Status: "applied", Message: "atomic OPS_GUARD applied", DurationMs: 12,
	})
	ackReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/agent/ack", bytes.NewReader(ackBody))
	ackReq.Header.Set("Content-Type", "application/json")
	ackReq.Header.Set("X-Node-Token", "tok-p0-1")
	ackResp, _ := http.DefaultClient.Do(ackReq)
	_ = ackResp.Body.Close()
	if ackResp.StatusCode != http.StatusOK {
		t.Fatalf("HTTPS ACK failed: %d", ackResp.StatusCode)
	}
	srv.db.First(&stillActive, createdGrant.ID)
	if stillActive.SyncStatus != "applied" {
		t.Fatalf("expected grant sync_status=applied after real ACK, got %s", stillActive.SyncStatus)
	}

	// --- P2: Benchmark HTTPS POST vs WSS Streaming Metrics (100 samples each) ---
	const sampleN = 100
	var mBefore, mAfter runtime.MemStats
	runtime.ReadMemStats(&mBefore)

	tHTTP := time.Now()
	var httpBytes int
	for i := 0; i < sampleN; i++ {
		p, _ := json.Marshal(map[string]any{
			"seq": uint64(100 + i), "recorded_at": nowUnix + int64(i+1),
			"cpu_usage": 20.0 + float64(i%10), "mem_usage": 45.0, "net_in_kbps": 100.0, "net_out_kbps": 50.0,
		})
		httpBytes += len(p)
		r, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/agent/metrics", bytes.NewReader(p))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-Node-Token", "tok-p0-1")
		resp, err := http.DefaultClient.Do(r)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("HTTP metrics bench sample %d failed: %v", i, err)
		}
		_ = resp.Body.Close()
	}
	httpDur := time.Since(tHTTP)

	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/api/agent/ws"
	conn, _, err := websocket.DefaultDialer.Dial(wsURL, http.Header{"X-Node-Token": []string{"tok-p0-1"}})
	if err != nil {
		t.Fatalf("WS connect for streaming benchmark failed: %v", err)
	}
	defer conn.Close()

	tWS := time.Now()
	var wsBytes int
	for i := 0; i < sampleN; i++ {
		rawP, _ := json.Marshal(map[string]any{
			"seq": uint64(500 + i), "recorded_at": nowUnix + int64(200+i),
			"cpu_usage": 25.0 + float64(i%10), "mem_usage": 46.0, "net_in_kbps": 110.0, "net_out_kbps": 55.0,
		})
		env, _ := json.Marshal(ws.AgentMessage{Type: "metrics", Payload: rawP})
		wsBytes += len(env)
		if err := conn.WriteMessage(websocket.TextMessage, env); err != nil {
			t.Fatalf("WS metrics write failed: %v", err)
		}
	}
	// Wait briefly for server read loop to commit all 100 WSS metric samples
	deadline := time.Now().Add(5 * time.Second)
	var totalMetrics int64
	for time.Now().Before(deadline) {
		srv.db.Model(&model.NodeMetric{}).Where("node_id = ?", node.ID).Count(&totalMetrics)
		if totalMetrics >= int64(2*sampleN+1) {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	wsDur := time.Since(tWS)
	runtime.ReadMemStats(&mAfter)

	if totalMetrics < int64(2*sampleN) {
		t.Fatalf("expected >= %d metric samples persisted (zero loss), got %d", 2*sampleN, totalMetrics)
	}
	t.Logf("[P2 BENCHMARK %d samples] HTTPS_POST=%v (%d B payload) | WSS_STREAM=%v (%d B payload) | persisted=%d | heap_alloc=%d KB",
		sampleN, httpDur, httpBytes, wsDur, wsBytes, totalMetrics, mAfter.HeapAlloc/1024)
}
