package main

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"ops-monitor/agent/internal/config"
)

func TestAgentTLSTrust_CACertAndFingerprintPinning(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer ts.Close()

	cert := ts.Certificate()
	sum := sha256.Sum256(cert.Raw)
	goodPin := hex.EncodeToString(sum[:])
	badPin := "0000000000000000000000000000000000000000000000000000000000000000"

	caPath := filepath.Join(t.TempDir(), "center-ca.crt")
	pemBytes := ts.TLS.Certificates[0].Certificate[0]
	// Write PEM using standard encoding
	if err := os.WriteFile(caPath, encodeCertPEM(pemBytes), 0o644); err != nil {
		t.Fatalf("write ca cert failed: %v", err)
	}

	// 1. Default config (no CA cert) MUST reject untrusted self-signed server
	tlsDefault, err := buildTLSConfig(&config.Config{})
	if err != nil {
		t.Fatalf("buildTLSConfig default: %v", err)
	}
	if resp, err := newHTTPClient(tlsDefault, 3*time.Second).Get(ts.URL); err == nil {
		_ = resp.Body.Close()
		t.Fatalf("expected default Agent TLS config to reject untrusted self-signed cert")
	}

	// 2. With --ca-cert MUST succeed cleanly without skipping TLS verification
	tlsCA, err := buildTLSConfig(&config.Config{CACertFile: caPath})
	if err != nil {
		t.Fatalf("buildTLSConfig with CA: %v", err)
	}
	resp, err := newHTTPClient(tlsCA, 3*time.Second).Get(ts.URL)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("expected Agent with --ca-cert to trust center server, err=%v", err)
	}
	_ = resp.Body.Close()

	// 3. With --ca-cert + matching --cert-pin-sha256 MUST succeed
	tlsPinOK, err := buildTLSConfig(&config.Config{CACertFile: caPath, CertPinSHA256: goodPin})
	if err != nil {
		t.Fatalf("buildTLSConfig with pin: %v", err)
	}
	resp2, err := newHTTPClient(tlsPinOK, 3*time.Second).Get(ts.URL)
	if err != nil || resp2.StatusCode != http.StatusOK {
		t.Fatalf("expected matching pin to succeed, err=%v", err)
	}
	_ = resp2.Body.Close()

	// 4. With mismatched --cert-pin-sha256 MUST fail
	tlsPinBad, err := buildTLSConfig(&config.Config{CACertFile: caPath, CertPinSHA256: badPin})
	if err != nil {
		t.Fatalf("buildTLSConfig with bad pin: %v", err)
	}
	if resp3, err := newHTTPClient(tlsPinBad, 3*time.Second).Get(ts.URL); err == nil {
		_ = resp3.Body.Close()
		t.Fatalf("expected mismatched SHA-256 pin to be rejected")
	}
}

func encodeCertPEM(der []byte) []byte {
	const header = "-----BEGIN CERTIFICATE-----\n"
	const footer = "-----END CERTIFICATE-----\n"
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	var b64 []byte
	for i := 0; i < len(der); i += 3 {
		var val uint32
		rem := len(der) - i
		val |= uint32(der[i]) << 16
		if rem > 1 {
			val |= uint32(der[i+1]) << 8
		}
		if rem > 2 {
			val |= uint32(der[i+2])
		}
		b64 = append(b64, alphabet[(val>>18)&0x3f], alphabet[(val>>12)&0x3f])
		if rem > 1 {
			b64 = append(b64, alphabet[(val>>6)&0x3f])
		} else {
			b64 = append(b64, '=')
		}
		if rem > 2 {
			b64 = append(b64, alphabet[val&0x3f])
		} else {
			b64 = append(b64, '=')
		}
	}
	var out []byte
	out = append(out, header...)
	for i := 0; i < len(b64); i += 64 {
		end := i + 64
		if end > len(b64) {
			end = len(b64)
		}
		out = append(out, b64[i:end]...)
		out = append(out, '\n')
	}
	out = append(out, footer...)
	return out
}
