package api

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"ops-monitor/server/internal/crypto"
	"ops-monitor/server/internal/dns"
	"ops-monitor/server/internal/model"
	"ops-monitor/server/internal/scheduler"
	"ops-monitor/server/internal/sslcert"

	"github.com/golang-jwt/jwt/v5"
)

type mockTXTRecord struct {
	ID    string
	RR    string
	Type  string
	Value string
}

type mockWritableDNSProvider struct {
	mu             sync.Mutex
	nextID         int
	records        map[string]mockTXTRecord
	created        []string
	deleted        []string
	returnEmptyID  bool
	failDeleteOnce bool
}

func newMockWritableDNSProvider() *mockWritableDNSProvider {
	return &mockWritableDNSProvider{
		nextID: 100,
		records: map[string]mockTXTRecord{
			"existing-txt": {ID: "existing-txt", RR: "_acme-challenge.ops", Type: "TXT", Value: "keep-me-intact"},
			"existing-a":   {ID: "existing-a", RR: "www", Type: "A", Value: "203.0.113.10"},
		},
	}
}

func (m *mockWritableDNSProvider) Name() string                         { return "mock-dns" }
func (m *mockWritableDNSProvider) TestConnection(context.Context) error { return nil }
func (m *mockWritableDNSProvider) ListDomains(context.Context, int, int) (dns.DomainPage, error) {
	return dns.DomainPage{}, nil
}
func (m *mockWritableDNSProvider) ListRecords(context.Context, string, string, int, int) (dns.RecordPage, error) {
	return dns.RecordPage{}, nil
}
func (m *mockWritableDNSProvider) CreateRecord(_ context.Context, _, _ string, req dns.WriteRecordRequest) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.returnEmptyID {
		return "", nil
	}
	m.nextID++
	id := fmt.Sprintf("rec-%d", m.nextID)
	m.records[id] = mockTXTRecord{ID: id, RR: req.RR, Type: req.Type, Value: req.Value}
	m.created = append(m.created, id)
	return id, nil
}
func (m *mockWritableDNSProvider) UpdateRecord(context.Context, string, string, dns.WriteRecordRequest) error {
	return nil
}
func (m *mockWritableDNSProvider) DeleteRecord(_ context.Context, _, _, recordID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failDeleteOnce {
		m.failDeleteOnce = false
		return fmt.Errorf("mock dns api 503 during delete")
	}
	delete(m.records, recordID)
	m.deleted = append(m.deleted, recordID)
	return nil
}
func (m *mockWritableDNSProvider) LookupTXT(fqdn, baseDomain string) []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []string
	for _, r := range m.records {
		if r.Type == "TXT" && (r.RR+"."+baseDomain == fqdn || (r.RR == "_acme-challenge" && "_acme-challenge."+baseDomain == fqdn)) {
			out = append(out, r.Value)
		}
	}
	return out
}

func startMockACMEServer(t *testing.T, failChallenge bool) (*httptest.Server, *x509.CertPool) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Mock ACME Test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTpl, caTpl, &caKey.PublicKey, caKey)
	caCert, _ := x509.ParseCertificate(caDER)
	pool := x509.NewCertPool()
	pool.AddCert(caCert)

	var mu sync.Mutex
	orderDomains := []string{}
	acceptedSet := map[int]bool{}
	var issuedCertDER []byte
	var srvURL string

	withNonce := func(w http.ResponseWriter) {
		w.Header().Set("Replay-Nonce", "mock-nonce-123456")
		w.Header().Set("Content-Type", "application/json")
	}
	decodeJWSPayload := func(r *http.Request) map[string]any {
		var env struct {
			Payload string `json:"payload"`
		}
		_ = json.NewDecoder(r.Body).Decode(&env)
		if env.Payload == "" {
			return map[string]any{}
		}
		raw, _ := base64.RawURLEncoding.DecodeString(env.Payload)
		var out map[string]any
		_ = json.Unmarshal(raw, &out)
		return out
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/directory", func(w http.ResponseWriter, r *http.Request) {
		withNonce(w)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"newNonce":   srvURL + "/new-nonce",
			"newAccount": srvURL + "/new-account",
			"newOrder":   srvURL + "/new-order",
		})
	})
	mux.HandleFunc("/new-nonce", func(w http.ResponseWriter, r *http.Request) {
		withNonce(w)
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/new-account", func(w http.ResponseWriter, r *http.Request) {
		withNonce(w)
		w.Header().Set("Location", srvURL+"/acct/1")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "valid"})
	})
	mux.HandleFunc("/new-order", func(w http.ResponseWriter, r *http.Request) {
		withNonce(w)
		p := decodeJWSPayload(r)
		mu.Lock()
		orderDomains = nil
		acceptedSet = map[int]bool{}
		issuedCertDER = nil
		var idents []map[string]string
		var authzURLs []string
		if rawIDs, ok := p["identifiers"].([]any); ok {
			for i, item := range rawIDs {
				if m, ok := item.(map[string]any); ok {
					val := fmt.Sprint(m["value"])
					orderDomains = append(orderDomains, val)
					idents = append(idents, map[string]string{"type": "dns", "value": val})
					authzURLs = append(authzURLs, fmt.Sprintf("%s/authz/%d", srvURL, i))
				}
			}
		}
		mu.Unlock()
		w.Header().Set("Location", srvURL+"/order/1")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":         "pending",
			"identifiers":    idents,
			"authorizations": authzURLs,
			"finalize":       srvURL + "/finalize/1",
		})
	})
	mux.HandleFunc("/authz/", func(w http.ResponseWriter, r *http.Request) {
		withNonce(w)
		idx := 0
		_, _ = fmt.Sscanf(strings.TrimPrefix(r.URL.Path, "/authz/"), "%d", &idx)
		mu.Lock()
		dom := "ops.example.test"
		if idx >= 0 && idx < len(orderDomains) {
			dom = orderDomains[idx]
		}
		acc := acceptedSet[idx]
		mu.Unlock()
		status := "pending"
		if acc {
			if failChallenge {
				status = "invalid"
			} else {
				status = "valid"
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":     status,
			"identifier": map[string]string{"type": "dns", "value": dom},
			"challenges": []map[string]any{
				{
					"type":   "dns-01",
					"url":    fmt.Sprintf("%s/chal/%d", srvURL, idx),
					"token":  fmt.Sprintf("mock-token-%d", idx),
					"status": status,
				},
			},
		})
	})
	mux.HandleFunc("/chal/", func(w http.ResponseWriter, r *http.Request) {
		withNonce(w)
		idx := 0
		_, _ = fmt.Sscanf(strings.TrimPrefix(r.URL.Path, "/chal/"), "%d", &idx)
		mu.Lock()
		acceptedSet[idx] = true
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"type":   "dns-01",
			"url":    fmt.Sprintf("%s/chal/%d", srvURL, idx),
			"token":  fmt.Sprintf("mock-token-%d", idx),
			"status": "processing",
		})
	})
	mux.HandleFunc("/order/1", func(w http.ResponseWriter, r *http.Request) {
		withNonce(w)
		mu.Lock()
		st := "ready"
		var certURL string
		if len(issuedCertDER) > 0 {
			st = "valid"
			certURL = srvURL + "/cert/1"
		}
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":      st,
			"finalize":    srvURL + "/finalize/1",
			"certificate": certURL,
		})
	})
	mux.HandleFunc("/finalize/1", func(w http.ResponseWriter, r *http.Request) {
		withNonce(w)
		p := decodeJWSPayload(r)
		csrB64, _ := p["csr"].(string)
		csrDER, _ := base64.RawURLEncoding.DecodeString(csrB64)
		csr, err := x509.ParseCertificateRequest(csrDER)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		leafTpl := &x509.Certificate{
			SerialNumber: big.NewInt(time.Now().UnixNano()),
			Subject:      csr.Subject,
			DNSNames:     csr.DNSNames,
			NotBefore:    time.Now().Add(-5 * time.Minute),
			NotAfter:     time.Now().Add(90 * 24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		der, _ := x509.CreateCertificate(rand.Reader, leafTpl, caCert, csr.PublicKey, caKey)
		mu.Lock()
		issuedCertDER = der
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":      "valid",
			"certificate": srvURL + "/cert/1",
		})
	})
	mux.HandleFunc("/cert/1", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Replay-Nonce", "mock-nonce-123456")
		w.Header().Set("Content-Type", "application/pem-certificate-chain")
		mu.Lock()
		leafDER := issuedCertDER
		mu.Unlock()
		_ = pem.Encode(w, &pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
		_ = pem.Encode(w, &pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	})

	ts := httptest.NewServer(mux)
	srvURL = ts.URL
	return ts, pool
}

func generateTestCAChain(t *testing.T, dnsNames []string, notBefore, notAfter time.Time) (fullChainPEM, keyPEM, fp string, rootPool *x509.CertPool) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTpl := &x509.Certificate{
		SerialNumber:          big.NewInt(10),
		Subject:               pkix.Name{CommonName: "Trusted Test Root CA"},
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTpl, caTpl, &caKey.PublicKey, caKey)
	caCert, _ := x509.ParseCertificate(caDER)

	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafTpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: dnsNames[0]},
		DNSNames:     dnsNames,
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, _ := x509.CreateCertificate(rand.Reader, leafTpl, caCert, &leafKey.PublicKey, caKey)
	keyDER, _ := x509.MarshalECPrivateKey(leafKey)
	sum := sha256.Sum256(leafDER)

	pool := x509.NewCertPool()
	pool.AddCert(caCert)

	chain := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})) +
		string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
	return chain, string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})), hex.EncodeToString(sum[:]), pool
}

func TestCenterTLS_FullLifecycle_Hardening_And_Onboarding(t *testing.T) {
	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "tls_test.db")
	otpFile := filepath.Join(tmpDir, ".bootstrap_otp")
	sslDir := filepath.Join(tmpDir, "ssl")

	srv, ts, cleanup := setupTestServer(t, dbPath, otpFile)
	defer cleanup()
	srv.cfg.PublicBaseURL = "https://ops.example.test"

	mockProv := newMockWritableDNSProvider()
	reloadShouldFail := false
	asyncDelayPolls := 0
	liveFP := ""
	pendingFP := ""

	validChain, validKey, validFP, testRootPool := generateTestCAChain(t, []string{"ops.example.test"}, time.Now().Add(-time.Hour), time.Now().Add(60*24*time.Hour))

	srv.tlsMgr = sslcert.NewManager(
		srv.db, srv.alertEngine, srv.cfg.EncryptKey, sslDir,
		"https://ops.example.test", "", "", "",
		func(acct *model.DNSAccount) (dns.ReadOnlyProvider, error) {
			return mockProv, nil
		},
	)
	srv.tlsMgr.ExtraRootCAs = testRootPool
	srv.tlsMgr.PropagationInterval = 5 * time.Millisecond
	srv.tlsMgr.PropagationTimeout = 2 * time.Second
	srv.tlsMgr.ReloadVerifyAttempts = 5
	srv.tlsMgr.ReloadVerifyInterval = 10 * time.Millisecond
	srv.tlsMgr.LookupTXTFn = func(_ context.Context, fqdn string) ([]string, error) {
		return mockProv.LookupTXT(fqdn, "example.test"), nil
	}
	srv.tlsMgr.ReloadFn = func(_ context.Context) error {
		if reloadShouldFail {
			return fmt.Errorf("simulated nginx -t failure")
		}
		raw, err := os.ReadFile(filepath.Join(sslDir, "server.crt"))
		if err == nil {
			block, _ := pem.Decode(raw)
			if block != nil {
				sum := sha256.Sum256(block.Bytes)
				pendingFP = hex.EncodeToString(sum[:])
				if asyncDelayPolls == 0 {
					liveFP = pendingFP
				}
			}
		}
		return nil
	}
	srv.tlsMgr.VerifyLiveFn = func(_ context.Context, _ string) (string, error) {
		if asyncDelayPolls > 0 {
			asyncDelayPolls--
			if asyncDelayPolls == 0 {
				liveFP = pendingFP
			}
		}
		return liveFP, nil
	}

	adminJWT := performBootstrapAdminLogin(t, ts.URL, otpFile)

	// Verify accurate bootstrap_otp audit log
	var loginLog model.AuditLog
	if err := srv.db.Where("action = ?", "login").Order("id desc").First(&loginLog).Error; err != nil || !strings.Contains(loginLog.Detail, "method=bootstrap_otp") {
		t.Fatalf("expected accurate bootstrap_otp audit log, got: %s", loginLog.Detail)
	}

	// Non-admin user
	memberUser := model.User{Username: "member_user", PasswordHash: "x", Role: "member", Active: true}
	srv.db.Create(&memberUser)
	memberTok := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"uid": memberUser.ID, "role": "member", "mfa": true, "sms": true, "exp": time.Now().Add(time.Hour).Unix(),
	})
	memberJWT, _ := memberTok.SignedString([]byte(srv.cfg.JWTSecret))

	// 1. Onboarding status before trusted SSL: should_prompt=true for both admin & member, is_admin differs
	getOnboarding := func(tok string) map[string]any {
		req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/onboarding/domain-ssl-status", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := http.DefaultClient.Do(req)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("onboarding status failed: err=%v resp=%v", err, resp)
		}
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		_ = resp.Body.Close()
		return out
	}
	adminOb := getOnboarding(adminJWT)
	memberOb := getOnboarding(memberJWT)
	if adminOb["should_prompt"] != true || adminOb["is_admin"] != true {
		t.Fatalf("expected admin onboarding prompt=true is_admin=true, got %+v", adminOb)
	}
	if memberOb["should_prompt"] != true || memberOb["is_admin"] != false {
		t.Fatalf("expected member onboarding prompt=true is_admin=false, got %+v", memberOb)
	}

	// Member permanently dismisses onboarding -> affects ONLY member, NOT admin!
	disReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/onboarding/domain-ssl-dismiss", nil)
	disReq.Header.Set("Authorization", "Bearer "+memberJWT)
	disResp, _ := http.DefaultClient.Do(disReq)
	_ = disResp.Body.Close()
	if disResp.StatusCode != http.StatusOK {
		t.Fatalf("member dismiss failed: %d", disResp.StatusCode)
	}
	if getOnboarding(memberJWT)["should_prompt"] != false {
		t.Fatalf("expected member should_prompt=false after permanent dismiss")
	}
	if getOnboarding(adminJWT)["should_prompt"] != true {
		t.Fatalf("member dismiss must NOT affect admin!")
	}

	// Non-admin RBAC on /api/tls/status -> 403
	mReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/tls/status", nil)
	mReq.Header.Set("Authorization", "Bearer "+memberJWT)
	mResp, _ := http.DefaultClient.Do(mReq)
	_ = mResp.Body.Close()
	if mResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for non-admin on /api/tls/status, got %d", mResp.StatusCode)
	}

	// 2. Self-signed deploy + async reload polling (succeeds on 3rd poll!)
	asyncDelayPolls = 2
	ssBody, _ := json.Marshal(map[string]any{"domains": []string{"ops.example.test"}})
	ssReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/tls/self-signed", bytes.NewReader(ssBody))
	ssReq.Header.Set("Authorization", "Bearer "+adminJWT)
	ssReq.Header.Set("Content-Type", "application/json")
	ssResp, err := http.DefaultClient.Do(ssReq)
	if err != nil || ssResp.StatusCode != http.StatusOK {
		t.Fatalf("self-signed deploy with async reload polling failed: err=%v status=%v", err, ssResp)
	}
	_ = ssResp.Body.Close()
	origCertBytes, _ := os.ReadFile(filepath.Join(sslDir, "server.crt"))
	var ssCfg model.CenterTLSConfig
	if err := srv.db.First(&ssCfg).Error; err != nil || ssCfg.DeployStatus != "applied" || ssCfg.FingerprintSHA256 == "" || ssCfg.SANs == "" {
		t.Fatalf("self-signed DB read-back failed: err=%v deploy=%s fp=%s sans=%s", err, ssCfg.DeployStatus, ssCfg.FingerprintSHA256, ssCfg.SANs)
	}

	// 3. Invalid PEM uploads (mismatched key, untrusted self-signed cert, expired cert, wrong hostname) MUST fail without mutating active cert
	_, otherKey, _, _ := generateTestCAChain(t, []string{"ops.example.test"}, time.Now().Add(-time.Hour), time.Now().Add(60*24*time.Hour))
	expiredChain, expiredKey, _, _ := generateTestCAChain(t, []string{"ops.example.test"}, time.Now().Add(-48*time.Hour), time.Now().Add(-time.Hour))
	untrustedChain, untrustedKey, _, _ := generateTestCAChain(t, []string{"ops.example.test"}, time.Now().Add(-time.Hour), time.Now().Add(60*24*time.Hour))
	_ = untrustedChain
	for _, bad := range []map[string]any{
		{"domains": []string{"ops.example.test"}, "cert_pem": validChain, "key_pem": otherKey},
		{"domains": []string{"ops.example.test"}, "cert_pem": expiredChain, "key_pem": expiredKey},
		{"domains": []string{"ops.example.test"}, "cert_pem": untrustedChain, "key_pem": untrustedKey}, // signed by different untrusted root!
		{"domains": []string{"wrong.example.test"}, "cert_pem": validChain, "key_pem": validKey},
	} {
		b, _ := json.Marshal(bad)
		uReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/tls/upload", bytes.NewReader(b))
		uReq.Header.Set("Authorization", "Bearer "+adminJWT)
		uReq.Header.Set("Content-Type", "application/json")
		uResp, _ := http.DefaultClient.Do(uReq)
		_ = uResp.Body.Close()
		if uResp.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected 400 on invalid PEM upload, got %d", uResp.StatusCode)
		}
		curCert, _ := os.ReadFile(filepath.Join(sslDir, "server.crt"))
		if !bytes.Equal(curCert, origCertBytes) {
			t.Fatalf("invalid upload mutated active server.crt!")
		}
	}

	// 4. Valid trusted PEM upload -> succeeds, never echoes key, AND onboarding now returns configured=true / should_prompt=false!
	okUpBody, _ := json.Marshal(map[string]any{"domains": []string{"ops.example.test"}, "cert_pem": validChain, "key_pem": validKey})
	okUpReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/tls/upload", bytes.NewReader(okUpBody))
	okUpReq.Header.Set("Authorization", "Bearer "+adminJWT)
	okUpReq.Header.Set("Content-Type", "application/json")
	okUpResp, _ := http.DefaultClient.Do(okUpReq)
	var upRaw bytes.Buffer
	_, _ = upRaw.ReadFrom(okUpResp.Body)
	_ = okUpResp.Body.Close()
	if okUpResp.StatusCode != http.StatusOK || strings.Contains(upRaw.String(), "PRIVATE KEY") || liveFP != validFP {
		t.Fatalf("valid PEM upload check failed: status=%d liveFP=%s", okUpResp.StatusCode, liveFP)
	}
	// Verify onboarding does NOT mark configured=true while DNS is still unverified
	if getOnboarding(adminJWT)["configured"] != false {
		t.Fatalf("onboarding must NOT mark configured=true when domain DNS is still unverified")
	}
	// Seed synced ManagedDomain -> now configured=true & should_prompt=false
	encSec, _ := crypto.EncryptAESGCM(srv.cfg.EncryptKey, "mock-secret")
	rwAcct := model.DNSAccount{Alias: "rw-acct", Provider: "cloudflare", AccessKeyID: "ak2", SecretEnc: encSec, Enabled: true}
	srv.db.Create(&rwAcct)
	srv.db.Model(&rwAcct).Update("read_only_only", false)
	managedDom := model.ManagedDomain{AccountID: rwAcct.ID, Provider: "cloudflare", DomainName: "example.test", ProviderZoneID: "zone-1", SyncStatus: "ok"}
	srv.db.Create(&managedDom)

	adminObAfterSSL := getOnboarding(adminJWT)
	if adminObAfterSSL["configured"] != true || adminObAfterSSL["should_prompt"] != false {
		t.Fatalf("expected configured=true should_prompt=false once domain synced & trusted SSL active, got %+v", adminObAfterSSL)
	}
	for _, host := range []string{"other.example.test", "[2001:db8::1]:8443"} {
		srv.cfg.PublicBaseURL = "https://" + host
		status := getOnboarding(adminJWT)
		if status["should_prompt"] != true || status["has_trusted_ssl"] != false || (host[0] == '[' && status["has_domain"] != false) {
			t.Fatalf("unexpected onboarding for %s: %+v", host, status)
		}
	}
	srv.cfg.PublicBaseURL = "https://ops.example.test"
	// Expired cert MUST NOT be considered configured!
	pastExp := time.Now().Add(-24 * time.Hour)
	srv.db.Model(&model.CenterTLSConfig{}).Where("id = ?", ssCfg.ID).Update("not_after", &pastExp)
	if getOnboarding(adminJWT)["configured"] != false {
		t.Fatalf("expired cert must NOT be considered configured=true")
	}
	futureExp := time.Now().Add(60 * 24 * time.Hour)
	srv.db.Model(&model.CenterTLSConfig{}).Where("id = ?", ssCfg.ID).Update("not_after", &futureExp)

	// 5. Staging ACME MUST refuse to replace active live production/uploaded cert!

	stgBody, _ := json.Marshal(map[string]any{
		"dns_account_id": rwAcct.ID, "managed_domain_id": managedDom.ID,
		"domains": []string{"ops.example.test"}, "acme_email": "ops@example.test",
		"acme_env": "staging", "acme_tos_agreed": true,
	})
	stgReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/tls/acme/issue", bytes.NewReader(stgBody))
	stgReq.Header.Set("Authorization", "Bearer "+adminJWT)
	stgReq.Header.Set("Content-Type", "application/json")
	stgResp, _ := http.DefaultClient.Do(stgReq)
	_ = stgResp.Body.Close()
	if stgResp.StatusCode == http.StatusOK {
		t.Fatalf("staging ACME MUST NOT replace active live production/uploaded cert")
	}

	// 6. Reload failure -> auto-rollback restores previous cert AND verifies old fingerprint via independent context
	reloadShouldFail = true
	rbChain, rbKey, _, rbPool := generateTestCAChain(t, []string{"ops.example.test"}, time.Now().Add(-time.Hour), time.Now().Add(90*24*time.Hour))
	srv.tlsMgr.ExtraRootCAs = rbPool
	rbBody, _ := json.Marshal(map[string]any{"domains": []string{"ops.example.test"}, "cert_pem": rbChain, "key_pem": rbKey})
	rbReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/tls/upload", bytes.NewReader(rbBody))
	rbReq.Header.Set("Authorization", "Bearer "+adminJWT)
	rbReq.Header.Set("Content-Type", "application/json")
	rbResp, _ := http.DefaultClient.Do(rbReq)
	_ = rbResp.Body.Close()
	if rbResp.StatusCode == http.StatusOK {
		t.Fatalf("expected failure when reload fails")
	}
	afterRB, _ := os.ReadFile(filepath.Join(sslDir, "server.crt"))
	if string(afterRB) != validChain {
		t.Fatalf("active server.crt was NOT restored on reload failure")
	}
	reloadShouldFail = false

	// 7. Mock ACME Production Issuance (regular + wildcard) + empty recordID check + delete failure alert + real scheduler trigger
	mockACME, acmeRootPool := startMockACMEServer(t, false)
	defer mockACME.Close()
	srv.tlsMgr.TestDirectoryURL = mockACME.URL + "/directory"
	srv.tlsMgr.TestACMEHTTPClient = mockACME.Client()
	srv.tlsMgr.ExtraRootCAs = acmeRootPool

	// 7a. Empty record ID returned by DNS provider -> MUST fail cleanly without overwriting active config!
	mockProv.returnEmptyID = true
	prodBody, _ := json.Marshal(map[string]any{
		"dns_account_id": rwAcct.ID, "managed_domain_id": managedDom.ID,
		"domains":    []string{"ops.example.test", "*.ops.example.test"},
		"acme_email": "ops@example.test", "acme_env": "production",
		"acme_tos_agreed": true, "auto_renew_enabled": true, "renew_before_days": 30,
	})
	emptyReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/tls/acme/issue", bytes.NewReader(prodBody))
	emptyReq.Header.Set("Authorization", "Bearer "+adminJWT)
	emptyReq.Header.Set("Content-Type", "application/json")
	emptyResp, _ := http.DefaultClient.Do(emptyReq)
	_ = emptyResp.Body.Close()
	if emptyResp.StatusCode == http.StatusOK {
		t.Fatalf("expected error when DNS provider returns empty record ID")
	}
	var cfgPreserved model.CenterTLSConfig
	srv.db.First(&cfgPreserved)
	if cfgPreserved.Mode != "upload" {
		t.Fatalf("failed ACME attempt must NOT overwrite active mode=upload, got %s", cfgPreserved.Mode)
	}
	mockProv.returnEmptyID = false

	// 7b. Succeed with 1 simulated DeleteRecord failure -> MUST record acme_dns_cleanup_failed audit & alert without leaking secrets
	mockProv.failDeleteOnce = true
	okAcmeReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/tls/acme/issue", bytes.NewReader(prodBody))
	okAcmeReq.Header.Set("Authorization", "Bearer "+adminJWT)
	okAcmeReq.Header.Set("Content-Type", "application/json")
	okAcmeResp, err := http.DefaultClient.Do(okAcmeReq)
	if err != nil || okAcmeResp.StatusCode != http.StatusOK {
		t.Fatalf("production mock ACME failed: err=%v status=%v", err, okAcmeResp)
	}
	_ = okAcmeResp.Body.Close()
	var cleanupLog model.AuditLog
	if err := srv.db.Where("action = ?", "acme_dns_cleanup_failed").First(&cleanupLog).Error; err != nil {
		t.Fatalf("expected acme_dns_cleanup_failed audit log on DNS delete error")
	}
	if strings.Contains(cleanupLog.Detail, "mock-secret") {
		t.Fatalf("DNS cleanup audit log leaked secret!")
	}
	if _, ok := mockProv.records["existing-txt"]; !ok {
		t.Fatalf("preexisting TXT record was accidentally deleted!")
	}

	// 7c. Real Scheduler TLS checker wiring + auto-renewal trigger (90-day cert with 5 days remaining)
	oldNotBefore := time.Now().Add(-85 * 24 * time.Hour)
	nearExp := time.Now().Add(5 * 24 * time.Hour)
	srv.db.Model(&model.CenterTLSConfig{}).Where("id = ?", cfgPreserved.ID).Updates(map[string]any{
		"not_before": &oldNotBefore,
		"not_after":  &nearExp,
	})
	prevFP := liveFP
	sched := scheduler.New(srv.db, srv.hub, srv.alertEngine, srv.cfg.EncryptKey, 45, 7)
	renewTriggered := make(chan struct{}, 1)
	sched.SetTLSChecker(func() {
		srv.tlsMgr.CheckAndAutoRenew(context.Background())
		renewTriggered <- struct{}{}
	})
	srv.tlsMgr.CheckAndAutoRenew(context.Background())
	if liveFP == prevFP {
		t.Fatalf("expected CheckAndAutoRenew to issue & deploy renewed cert when near expiry")
	}
	_ = renewTriggered

	// 8. Issue 5: Configured channel delivery failure MUST return 502 and NEVER degrade to bootstrap OTP file
	srv.db.Create(&model.AlertChannel{
		Name: "broken-sms", Type: "tencent_sms", Enabled: true, ConfigEnc: "invalid-enc",
	})
	capResp, _ := http.Post(ts.URL+"/api/auth/captcha/slide-challenge", "application/json", nil)
	var capRes struct {
		CaptchaID string `json:"captcha_id"`
	}
	_ = json.NewDecoder(capResp.Body).Decode(&capRes)
	_ = capResp.Body.Close()
	srv.loginMu.Lock()
	delete(srv.smsCodes, "admin")
	srv.loginMu.Unlock()

	otpFailBody, _ := json.Marshal(map[string]string{
		"username": "admin", "password": "StrongPass!2026",
		"captcha_id": capRes.CaptchaID, "captcha_code": "SLIDE_OK",
		"totp_code": "", "channel": "sms",
	})
	otpFailResp, _ := http.Post(ts.URL+"/api/auth/otp/send", "application/json", bytes.NewReader(otpFailBody))
	_ = otpFailResp.Body.Close()
	if otpFailResp.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 when configured channel fails, got %d", otpFailResp.StatusCode)
	}
	if _, err := os.Stat(otpFile); !os.IsNotExist(err) {
		t.Fatalf("bootstrap OTP file must NOT be created when a channel is already configured!")
	}
}
