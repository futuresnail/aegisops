package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ops-monitor/server/internal/alert"
	"ops-monitor/server/internal/config"
	"ops-monitor/server/internal/model"
	"ops-monitor/server/internal/ws"

	"github.com/gorilla/websocket"
)

func setupTestServer(t *testing.T, dbPath, otpFile string) (*Server, *httptest.Server, func()) {
	t.Helper()
	cfg := &config.Config{
		ListenAddr:        ":0",
		DBDriver:          "sqlite",
		DBMode:            "create",
		DBDSN:             dbPath,
		JWTSecret:         "test-jwt-secret-0123456789abcdef",
		EncryptKey:        "0123456789abcdef0123456789abcdef",
		PublicBaseURL:     "https://ops.test.local",
		BootstrapOTPFile:  otpFile,
		MetricsKeepDays:   7,
		OfflineThreshold:  45,
		DefaultAdminUser:  "admin",
		DefaultAdminPass:  "StrongPass!2026",
		DefaultAdminPhone: "13800138000",
		DefaultAdminEmail: "admin@test.local",
	}
	db, err := model.InitDB(cfg.DBDriver, cfg.DBDSN, cfg.DefaultAdminUser, cfg.DefaultAdminPass, cfg.DefaultAdminPhone, cfg.DefaultAdminEmail)
	if err != nil {
		t.Fatalf("InitDB(sqlite) failed: %v", err)
	}
	hub := ws.NewHub()
	alertEngine := alert.NewEngine(db, cfg.EncryptKey)
	srv := NewServer(cfg, db, hub, alertEngine)
	ts := httptest.NewServer(srv.Router())

	cleanup := func() {
		ts.Close()
		if sqlDB, err := db.DB(); err == nil {
			_ = sqlDB.Close()
		}
	}
	return srv, ts, cleanup
}

func performBootstrapAdminLogin(t *testing.T, baseURL, otpFile string) string {
	t.Helper()

	// Step 1: Slide challenge
	resp, err := http.Post(baseURL+"/api/auth/captcha/slide-challenge", "application/json", nil)
	if err != nil {
		t.Fatalf("slide-challenge request failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("slide-challenge status=%d", resp.StatusCode)
	}
	var capRes struct {
		CaptchaID string `json:"captcha_id"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&capRes)
	if capRes.CaptchaID == "" {
		t.Fatalf("empty captcha_id")
	}

	// Step 2: Send OTP (seed admin has TOTPEnabled=false & no SMS/SMTP configured -> bootstrap_mode=true)
	otpReqBody, _ := json.Marshal(map[string]string{
		"username":     "admin",
		"password":     "StrongPass!2026",
		"captcha_id":   capRes.CaptchaID,
		"captcha_code": "SLIDE_OK",
		"totp_code":    "",
		"channel":      "sms",
	})
	otpResp, err := http.Post(baseURL+"/api/auth/otp/send", "application/json", bytes.NewReader(otpReqBody))
	if err != nil {
		t.Fatalf("otp/send failed: %v", err)
	}
	defer otpResp.Body.Close()
	if otpResp.StatusCode != http.StatusOK {
		t.Fatalf("otp/send status=%d", otpResp.StatusCode)
	}
	var otpRes struct {
		Sent          bool   `json:"sent"`
		BootstrapMode bool   `json:"bootstrap_mode"`
		PreAuthToken  string `json:"pre_auth_token"`
	}
	_ = json.NewDecoder(otpResp.Body).Decode(&otpRes)
	if !otpRes.Sent || !otpRes.BootstrapMode || otpRes.PreAuthToken == "" {
		t.Fatalf("unexpected otp/send response: %+v", otpRes)
	}

	// Verify 0600 bootstrap OTP file exists and read code
	fi, err := os.Stat(otpFile)
	if err != nil {
		t.Fatalf("bootstrap otp file missing: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 mode on bootstrap otp file, got %o", fi.Mode().Perm())
	}
	otpBytes, err := os.ReadFile(otpFile)
	if err != nil {
		t.Fatalf("read bootstrap otp file failed: %v", err)
	}
	code := strings.TrimSpace(string(otpBytes))
	if len(code) != 6 {
		t.Fatalf("expected 6-digit bootstrap OTP, got %q", code)
	}

	// Step 3: Final login
	loginReqBody, _ := json.Marshal(map[string]string{
		"username":       "admin",
		"pre_auth_token": otpRes.PreAuthToken,
		"sms_code":       code,
	})
	loginResp, err := http.Post(baseURL+"/api/auth/login", "application/json", bytes.NewReader(loginReqBody))
	if err != nil {
		t.Fatalf("login failed: %v", err)
	}
	defer loginResp.Body.Close()
	if loginResp.StatusCode != http.StatusOK {
		t.Fatalf("login status=%d", loginResp.StatusCode)
	}
	var loginRes struct {
		Token string `json:"token"`
	}
	_ = json.NewDecoder(loginResp.Body).Decode(&loginRes)
	if loginRes.Token == "" {
		t.Fatalf("empty JWT token after login")
	}

	// Bootstrap OTP file must be deleted after login
	if _, err := os.Stat(otpFile); !os.IsNotExist(err) {
		t.Fatalf("expected bootstrap otp file to be removed after login")
	}

	return loginRes.Token
}

func TestE2E_SQLiteInitLoginPersistenceAndAgentLifecycle(t *testing.T) {
	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "aegisops.db")
	otpFile := filepath.Join(tmpDir, ".bootstrap_login_otp")

	srv, ts, cleanup := setupTestServer(t, dbPath, otpFile)

	// 1. Real health check
	hResp, err := http.Get(ts.URL + "/api/health")
	if err != nil || hResp.StatusCode != http.StatusOK {
		t.Fatalf("health check failed: err=%v resp=%v", err, hResp)
	}
	_ = hResp.Body.Close()

	// 2. Real first-time admin login (bootstrap OTP + JWT)
	jwtToken := performBootstrapAdminLogin(t, ts.URL, otpFile)

	// 3. Create node via POST /api/nodes -> returns real one-time registration command
	createBody, _ := json.Marshal(map[string]any{
		"name":      "tencent-gz-01",
		"provider":  "腾讯云",
		"region":    "广州四区",
		"role_tag":  "mixed-web-git-jenkins",
		"public_ip": "119.29.10.20",
		"ssh_port":  22,
	})
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/nodes", bytes.NewReader(createBody))
	req.Header.Set("Authorization", "Bearer "+jwtToken)
	req.Header.Set("Content-Type", "application/json")
	cResp, err := http.DefaultClient.Do(req)
	if err != nil || cResp.StatusCode != http.StatusCreated {
		t.Fatalf("create node failed: err=%v status=%v", err, cResp)
	}
	var createRes struct {
		Node struct {
			ID uint `json:"id"`
		} `json:"node"`
		InstallCmd            string `json:"install_cmd"`
		RegistrationExpiresAt string `json:"registration_expires_at"`
	}
	_ = json.NewDecoder(cResp.Body).Decode(&createRes)
	_ = cResp.Body.Close()

	if !strings.Contains(createRes.InstallCmd, "https://ops.test.local/deploy/install-agent.sh") ||
		!strings.Contains(createRes.InstallCmd, "--register-token reg_") {
		t.Fatalf("unexpected install_cmd: %s", createRes.InstallCmd)
	}
	idx := strings.Index(createRes.InstallCmd, "--register-token ")
	regToken := strings.TrimSpace(createRes.InstallCmd[idx+len("--register-token "):])

	// 4. Exchange one-time registration token -> long-lived node credential
	regPayload, _ := json.Marshal(map[string]string{
		"register_token": regToken,
		"os_info":        "linux/amd64",
		"agent_version":  "v1.1.0",
	})
	rResp, err := http.Post(ts.URL+"/api/agent/register", "application/json", bytes.NewReader(regPayload))
	if err != nil || rResp.StatusCode != http.StatusOK {
		t.Fatalf("agent register failed: err=%v status=%v", err, rResp)
	}
	var regRes struct {
		NodeID            uint   `json:"node_id"`
		NodeCredential    string `json:"node_credential"`
		CredentialVersion int    `json:"credential_version"`
	}
	_ = json.NewDecoder(rResp.Body).Decode(&regRes)
	_ = rResp.Body.Close()
	if !strings.HasPrefix(regRes.NodeCredential, "aegis_node_") {
		t.Fatalf("unexpected node_credential: %q", regRes.NodeCredential)
	}

	// 5. Replay same registration token MUST be rejected (401)
	replayResp, err := http.Post(ts.URL+"/api/agent/register", "application/json", bytes.NewReader(regPayload))
	if err != nil || replayResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on registration token replay, got err=%v status=%d", err, replayResp.StatusCode)
	}
	_ = replayResp.Body.Close()

	// 6. Expired registration token MUST be rejected (401)
	expiredRaw := "reg_expired_token_123456"
	srv.db.Create(&model.NodeRegistrationToken{
		NodeID:    createRes.Node.ID,
		TokenHash: sha256Hex(expiredRaw),
		ExpiresAt: time.Now().Add(-2 * time.Minute),
	})
	expPayload, _ := json.Marshal(map[string]string{"register_token": expiredRaw})
	expResp, err := http.Post(ts.URL+"/api/agent/register", "application/json", bytes.NewReader(expPayload))
	if err != nil || expResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on expired registration token, got err=%v status=%d", err, expResp.StatusCode)
	}
	_ = expResp.Body.Close()

	// 7. Connect WS using X-Node-Token header (NOT query string) + receive sync_acl + reconnect
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/api/agent/ws"
	wsHeaders := http.Header{"X-Node-Token": []string{regRes.NodeCredential}}
	conn1, _, err := websocket.DefaultDialer.Dial(wsURL, wsHeaders)
	if err != nil {
		t.Fatalf("WS connect failed: %v", err)
	}
	_ = conn1.SetReadDeadline(time.Now().Add(3 * time.Second))
	_, msgBytes, err := conn1.ReadMessage()
	if err != nil || !strings.Contains(string(msgBytes), "sync_acl") {
		t.Fatalf("expected initial sync_acl on WS connect, got err=%v msg=%s", err, string(msgBytes))
	}
	_ = conn1.Close()

	// Reconnect WS
	conn2, _, err := websocket.DefaultDialer.Dial(wsURL, wsHeaders)
	if err != nil {
		t.Fatalf("WS reconnect failed: %v", err)
	}
	_ = conn2.Close()

	// 8. Send first heartbeat metrics
	metricBody, _ := json.Marshal(map[string]any{
		"os_info":       "Ubuntu 24.04",
		"agent_version": "v1.1.0",
		"cpu_usage":     18.5,
		"mem_usage":     42.1,
		"disk_usage":    31.0,
		"load_1":        0.42,
	})
	mReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/agent/metrics", bytes.NewReader(metricBody))
	mReq.Header.Set("Content-Type", "application/json")
	mReq.Header.Set("X-Node-Token", regRes.NodeCredential)
	mResp, err := http.DefaultClient.Do(mReq)
	if err != nil || mResp.StatusCode != http.StatusOK {
		t.Fatalf("agent metrics failed: err=%v status=%v", err, mResp)
	}
	_ = mResp.Body.Close()

	// 9. Legacy node compatibility check
	legacyNode := model.Node{Name: "legacy-node", Token: "legacy_plain_token_999", Status: "offline"}
	srv.db.Create(&legacyNode)
	legReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/agent/metrics", bytes.NewReader(metricBody))
	legReq.Header.Set("Content-Type", "application/json")
	legReq.Header.Set("X-Node-Token", "legacy_plain_token_999")
	legResp, err := http.DefaultClient.Do(legReq)
	if err != nil || legResp.StatusCode != http.StatusOK {
		t.Fatalf("legacy node compatibility failed: err=%v status=%v", err, legResp)
	}
	_ = legResp.Body.Close()

	// 10. Rotate credential -> old credential immediately rejected (401)
	rotReq, _ := http.NewRequest(http.MethodPost, fmt.Sprintf("%s/api/nodes/%d/rotate-token", ts.URL, createRes.Node.ID), nil)
	rotReq.Header.Set("Authorization", "Bearer "+jwtToken)
	rotResp, err := http.DefaultClient.Do(rotReq)
	if err != nil || rotResp.StatusCode != http.StatusOK {
		t.Fatalf("rotate-token failed: err=%v status=%v", err, rotResp)
	}
	_ = rotResp.Body.Close()

	oldReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/agent/metrics", bytes.NewReader(metricBody))
	oldReq.Header.Set("Content-Type", "application/json")
	oldReq.Header.Set("X-Node-Token", regRes.NodeCredential)
	oldResp, err := http.DefaultClient.Do(oldReq)
	if err != nil || oldResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for rotated old credential, got err=%v status=%d", err, oldResp.StatusCode)
	}
	_ = oldResp.Body.Close()

	// 11. Revoke credential on legacy node -> immediately rejected (401)
	revReq, _ := http.NewRequest(http.MethodPost, fmt.Sprintf("%s/api/nodes/%d/revoke-token", ts.URL, legacyNode.ID), nil)
	revReq.Header.Set("Authorization", "Bearer "+jwtToken)
	revResp, err := http.DefaultClient.Do(revReq)
	if err != nil || revResp.StatusCode != http.StatusOK {
		t.Fatalf("revoke-token failed: err=%v status=%v", err, revResp)
	}
	_ = revResp.Body.Close()

	revCheckReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/agent/metrics", bytes.NewReader(metricBody))
	revCheckReq.Header.Set("Content-Type", "application/json")
	revCheckReq.Header.Set("X-Node-Token", "legacy_plain_token_999")
	revCheckResp, err := http.DefaultClient.Do(revCheckReq)
	if err != nil || revCheckResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for revoked legacy credential, got err=%v status=%d", err, revCheckResp.StatusCode)
	}
	_ = revCheckResp.Body.Close()

	// 12. Simulate restart: close server + DB, reopen same SQLite file, verify data persisted!
	cleanup()

	srv2, ts2, cleanup2 := setupTestServer(t, dbPath, otpFile)
	defer cleanup2()

	var persistedCount int64
	srv2.db.Model(&model.Node{}).Where("name = ?", "tencent-gz-01").Count(&persistedCount)
	if persistedCount != 1 {
		t.Fatalf("expected persisted node tencent-gz-01 after restart, got count=%d", persistedCount)
	}
	var metricCount int64
	srv2.db.Model(&model.NodeMetric{}).Count(&metricCount)
	if metricCount < 1 {
		t.Fatalf("expected persisted node metrics after restart, got count=%d", metricCount)
	}
	// Verify admin still authenticates after restart
	_ = performBootstrapAdminLogin(t, ts2.URL, otpFile)
}

func TestBootstrapOTPWriteFailureAndEnabledTOTPGuard(t *testing.T) {
	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "aegisops_guard.db")
	// Use an existing directory path as BootstrapOTPFile so os.WriteFile fails deterministically
	badOTPPath := filepath.Join(tmpDir, "dir_as_file")
	_ = os.MkdirAll(badOTPPath, 0o700)

	srv, ts, cleanup := setupTestServer(t, dbPath, badOTPPath)
	defer cleanup()

	// 1. Writing bootstrap OTP fails -> MUST return 500, NOT fake sent=true
	capResp, _ := http.Post(ts.URL+"/api/auth/captcha/slide-challenge", "application/json", nil)
	var capRes struct{ CaptchaID string `json:"captcha_id"` }
	_ = json.NewDecoder(capResp.Body).Decode(&capRes)
	_ = capResp.Body.Close()

	otpReqBody, _ := json.Marshal(map[string]string{
		"username":     "admin",
		"password":     "StrongPass!2026",
		"captcha_id":   capRes.CaptchaID,
		"captcha_code": "SLIDE_OK",
		"totp_code":    "",
		"channel":      "sms",
	})
	resp, err := http.Post(ts.URL+"/api/auth/otp/send", "application/json", bytes.NewReader(otpReqBody))
	if err != nil {
		t.Fatalf("otp/send request failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("expected 500 when bootstrap OTP file write fails, got %d", resp.StatusCode)
	}

	// 2. Once user has TOTPEnabled=true, empty totp_code MUST be strictly rejected with 401
	srv.db.Model(&model.User{}).Where("username = ?", "admin").Update("totp_enabled", true)

	capResp2, _ := http.Post(ts.URL+"/api/auth/captcha/slide-challenge", "application/json", nil)
	var capRes2 struct{ CaptchaID string `json:"captcha_id"` }
	_ = json.NewDecoder(capResp2.Body).Decode(&capRes2)
	_ = capResp2.Body.Close()

	otpReqBody2, _ := json.Marshal(map[string]string{
		"username":     "admin",
		"password":     "StrongPass!2026",
		"captcha_id":   capRes2.CaptchaID,
		"captcha_code": "SLIDE_OK",
		"totp_code":    "",
		"channel":      "sms",
	})
	resp2, err := http.Post(ts.URL+"/api/auth/otp/send", "application/json", bytes.NewReader(otpReqBody2))
	if err != nil {
		t.Fatalf("otp/send (totp enabled) request failed: %v", err)
	}
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 when TOTP is enabled and totp_code is empty, got %d", resp2.StatusCode)
	}
}
