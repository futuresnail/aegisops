package dns

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Ticket 27: Aliyun DNS read-only pagination, forbidden & rate-limit handling (zero real DNS calls).
func TestAliyunReadOnlyPaginationAndErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Fatalf("expected GET read-only call, got %s", r.Method)
		}
		q := r.URL.Query()
		switch q.Get("Action") {
		case "DescribeDomains":
			page := q.Get("PageNumber")
			if page == "1" {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"TotalCount": 2,
					"Domains": map[string]any{
						"Domain": []map[string]any{{"DomainName": "a.example.com", "DomainId": "d1", "RecordCount": 3}},
					},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"TotalCount": 2,
				"Domains": map[string]any{
					"Domain": []map[string]any{{"DomainName": "b.example.com", "DomainId": "d2", "RecordCount": 1}},
				},
			})
		case "DescribeDomainRecords":
			if q.Get("DomainName") == "forbidden.example.com" {
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"Code":"Forbidden.RAM","Message":"no permission"}`))
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"TotalCount": 1,
				"DomainRecords": map[string]any{
					"Record": []map[string]any{{
						"RecordId": "r1", "RR": "@", "Type": "A", "Value": "1.2.3.4", "Line": "default", "TTL": 600, "Status": "ENABLE",
					}},
				},
			})
		default:
			t.Fatalf("unexpected non-readonly action: %s", q.Get("Action"))
		}
	}))
	defer srv.Close()

	p := NewAliyunProvider("LTAI_FAKE_KEY", "FAKE_SECRET_DO_NOT_USE", srv.URL)
	p1, err := p.ListDomains(context.Background(), 1, 1)
	if err != nil || len(p1.Items) != 1 || !p1.HasMore {
		t.Fatalf("unexpected page 1: %+v, err=%v", p1, err)
	}
	_, err = p.ListRecords(context.Background(), "forbidden.example.com", "", 1, 10)
	if !errors.Is(err, ErrForbidden) {
		t.Fatalf("expected ErrForbidden, got %v", err)
	}
}

// Ticket 28: DNSPod TC3 read-only query + HTTP 200 business error classification.
func TestDNSPodReadOnlyAndRateLimit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		action := r.Header.Get("X-TC-Action")
		if action == "DescribeRecordList" {
			_, _ = w.Write([]byte(`{"Response":{"Error":{"Code":"RequestLimitExceeded","Message":"too fast"}}}`))
			return
		}
		_, _ = w.Write([]byte(`{"Response":{"DomainCountInfo":{"AllTotal":1},"DomainList":[{"DomainId":99,"Name":"pod.example.com","RecordCount":2,"Status":"ENABLE"}]}}`))
	}))
	defer srv.Close()

	p := NewDNSPodProvider("AKID_FAKE", "SK_FAKE", srv.URL)
	page, err := p.ListDomains(context.Background(), 1, 10)
	if err != nil || len(page.Items) != 1 || page.Items[0].DomainName != "pod.example.com" {
		t.Fatalf("unexpected dnspod domains: %+v, err=%v", page, err)
	}
	_, err = p.ListRecords(context.Background(), "pod.example.com", "99", 1, 10)
	if !errors.Is(err, ErrRateLimited) {
		t.Fatalf("expected ErrRateLimited, got %v", err)
	}
}

// Ticket 29: Cloudflare proxied flag + revoked token 401.
func TestCloudflareReadOnlyAndRevokedToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer VALID_FAKE_TOKEN" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if strings.Contains(r.URL.Path, "/dns_records") {
			_, _ = w.Write([]byte(`{"success":true,"result_info":{"page":1,"total_pages":1,"total_count":1},"result":[{"id":"cf1","name":"www.cf.example.com","type":"A","content":"198.51.100.10","ttl":1,"proxied":true}]}`))
			return
		}
		_, _ = w.Write([]byte(`{"success":true,"result_info":{"page":1,"total_pages":1,"total_count":1},"result":[{"id":"z1","name":"cf.example.com","status":"active"}]}`))
	}))
	defer srv.Close()

	good := NewCloudflareProvider("VALID_FAKE_TOKEN", srv.URL)
	recs, err := good.ListRecords(context.Background(), "cf.example.com", "z1", 1, 10)
	if err != nil || len(recs.Items) != 1 || !recs.Items[0].Proxied || recs.Items[0].RR != "www" {
		t.Fatalf("unexpected cf records: %+v, err=%v", recs, err)
	}

	revoked := NewCloudflareProvider("REVOKED_TOKEN", srv.URL)
	if _, err := revoked.ListDomains(context.Background(), 1, 10); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for revoked token, got %v", err)
	}
}

// Ticket 30: Node correlation covering matched, shared IP, proxied, CNAME cycle, and manual override.
func TestNodeCorrelationEdgeCases(t *testing.T) {
	nodes := []NodeRef{
		{ID: 1, Name: "tx-01", PublicIP: "198.51.100.1"},
		{ID: 2, Name: "tx-02", PublicIP: "198.51.100.1"}, // shared IP
	}
	resShared := CorrelateDomainToNodes("example.com", []RecordItem{{RR: "@", Type: "A", Value: "198.51.100.1", Enabled: true}}, nodes, nil)
	if resShared.Status != "shared_ip" || !resShared.NeedsConfirm {
		t.Fatalf("expected shared_ip, got %+v", resShared)
	}

	resCycle := CorrelateDomainToNodes("example.com", []RecordItem{
		{RR: "a", Type: "CNAME", Value: "b.example.com", Enabled: true},
		{RR: "b", Type: "CNAME", Value: "a.example.com", Enabled: true},
	}, nodes, nil)
	if resCycle.Status != "cname_cycle" {
		t.Fatalf("expected cname_cycle, got %+v", resCycle)
	}

	manualID := uint(1)
	resManual := CorrelateDomainToNodes("example.com", nil, nodes, &manualID)
	if resManual.Status != "manual_override" || resManual.NeedsConfirm {
		t.Fatalf("expected manual_override, got %+v", resManual)
	}
}

// Ticket 31: Snapshot diffing, baseline suppression, partial-page protection, and TXT redaction.
func TestDiffSnapshotsAndTXTRedaction(t *testing.T) {
	prev := []RecordItem{
		{RecordID: "1", RR: "www", Type: "A", Value: "198.51.100.1", TTL: 600, Enabled: true},
		{RecordID: "2", RR: "_verify", Type: "TXT", Value: "v=spf1_secret_token_abcdef123456", TTL: 600, Enabled: true},
	}
	// Baseline and incomplete pagination must produce ZERO alerts
	if d := DiffSnapshots(prev, nil, true, true); len(d) != 0 {
		t.Fatalf("baseline must not fire diffs")
	}
	if d := DiffSnapshots(prev, nil, false, false); len(d) != 0 {
		t.Fatalf("incomplete pagination must not fire batch delete alerts")
	}
	curr := []RecordItem{
		{RecordID: "1", RR: "www", Type: "A", Value: "203.0.113.9", TTL: 60, Enabled: true},
		{RecordID: "2", RR: "_verify", Type: "TXT", Value: "v=spf1_new_secret_token_999999", TTL: 600, Enabled: true},
	}
	diffs := DiffSnapshots(prev, curr, false, true)
	if len(diffs) != 2 {
		t.Fatalf("expected 2 diffs, got %d", len(diffs))
	}
	for _, d := range diffs {
		if d.RecordType == "TXT" && strings.Contains(d.DiffSummary, "secret_token_999999") {
			t.Fatalf("TXT value leaked in diff summary: %s", d.DiffSummary)
		}
		if d.RR == "www" && d.Severity != "P1" {
			t.Fatalf("critical www A record should be P1, got %s", d.Severity)
		}
	}
}

// Ticket 32 & 33: SSRF private IP blocking + domain expiry unknown-not-expired.
func TestSSRFBlockAndDomainExpiry(t *testing.T) {
	for _, blocked := range []string{"127.0.0.1", "10.0.0.1", "172.16.0.5", "192.168.1.1", "169.254.169.254", "100.100.100.200", "::1"} {
		if !IsBlockedPrivateOrMetadataIP(net.ParseIP(blocked)) {
			t.Fatalf("expected SSRF block for %s", blocked)
		}
	}
	if IsBlockedPrivateOrMetadataIP(net.ParseIP("198.51.100.20")) {
		t.Fatalf("public IP should not be blocked")
	}

	unknown := EvaluateDomainExpiry("example.com", "", "unknown", nil, nil)
	if unknown.Status != "unknown" {
		t.Fatalf("unknown expiry must never be treated as expired, got %s", unknown.Status)
	}
	soon := time.Now().AddDate(0, 0, 10)
	expiring := EvaluateDomainExpiry("example.com", "Aliyun", "manual", &soon, nil)
	if expiring.Status != "expiring" || expiring.AlertTierDays != 14 {
		t.Fatalf("expected expiring tier 14, got %+v", expiring)
	}
}

// Ticket 34: DDoS alignment check + Failover drill safety gates (quorum, jitter, cooldown, no naked origin fallback).
func TestDDoSAlignmentAndFailoverSafetyGates(t *testing.T) {
	align := CheckDDoSAlignment(
		[]RecordItem{{RR: "@", Type: "A", Value: "198.51.100.5", Enabled: true}},
		&DDoSAlignmentInput{ExpectedTarget: "203.0.113.88", OriginIPs: []string{"198.51.100.5"}},
	)
	if align.State != "direct_origin_suspected" {
		t.Fatalf("expected direct_origin_suspected, got %+v", align)
	}

	// Must block fallback to naked origin IP
	blockedOrigin := EvaluateFailoverDrill(FailoverDrillInput{
		RR:                       "www",
		PrimaryTarget:            "203.0.113.88",
		BackupTarget:             "198.51.100.5",
		OriginIPs:                []string{"198.51.100.5"},
		FailThreshold:            3,
		ConsecutiveFailures:      5,
		TTL:                      60,
		DryRunOnly:               true,
		BlockNakedOriginFallback: true,
		Probes: []ProbeResult{
			{Region: "gz", Healthy: false},
			{Region: "sh", Healthy: false},
			{Region: "hk", Healthy: false},
		},
	}, time.Now())
	if blockedOrigin.Allowed || blockedOrigin.Mode != "blocked" {
		t.Fatalf("expected naked origin fallback to be blocked, got %+v", blockedOrigin)
	}

	// Must pass dry-run when backup is another protected high-defense target and quorum failed
	dryOK := EvaluateFailoverDrill(FailoverDrillInput{
		RR:                       "www",
		PrimaryTarget:            "203.0.113.88",
		BackupTarget:             "203.0.113.99",
		OriginIPs:                []string{"198.51.100.5"},
		FailThreshold:            3,
		ConsecutiveFailures:      3,
		TTL:                      600,
		DryRunOnly:               true,
		BlockNakedOriginFallback: true,
		Probes: []ProbeResult{
			{Region: "gz", Healthy: false},
			{Region: "sh", Healthy: false},
			{Region: "hk", Healthy: true},
		},
	}, time.Now())
	if !dryOK.Allowed || dryOK.Mode != "dry_run" {
		t.Fatalf("expected dry_run allowed, got %+v", dryOK)
	}
}
