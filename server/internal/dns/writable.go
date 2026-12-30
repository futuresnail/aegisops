package dns

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
)

type WriteRecordRequest struct {
	RecordID string `json:"record_id,omitempty"`
	RR       string `json:"rr" binding:"required"`
	Type     string `json:"type" binding:"required"`
	Value    string `json:"value" binding:"required"`
	Line     string `json:"line"`
	TTL      int    `json:"ttl"`
	Enabled  bool   `json:"enabled"`
	Proxied  bool   `json:"proxied"`
	Remark   string `json:"remark"`
}

// WritableProvider is an opt-in extension implemented only when an account is explicitly
// authorized for controlled read-write management (ReadOnlyOnly == false).
type WritableProvider interface {
	ReadOnlyProvider
	CreateRecord(ctx context.Context, domain, zoneID string, req WriteRecordRequest) (string, error)
	UpdateRecord(ctx context.Context, domain, zoneID string, req WriteRecordRequest) error
	DeleteRecord(ctx context.Context, domain, zoneID, recordID string) error
}

// --- Aliyun DNS controlled write methods ---

func (a *AliyunProvider) CreateRecord(ctx context.Context, domain, _ string, req WriteRecordRequest) (string, error) {
	ttl := req.TTL
	if ttl <= 0 {
		ttl = 600
	}
	raw, err := a.doRPC(ctx, map[string]string{
		"Action":     "AddDomainRecord",
		"DomainName": domain,
		"RR":         req.RR,
		"Type":       strings.ToUpper(req.Type),
		"Value":      req.Value,
		"Line":       normalizeAliyunLine(req.Line),
		"TTL":        strconv.Itoa(ttl),
	})
	if err != nil {
		return "", err
	}
	var resp struct {
		RecordId string `json:"RecordId"`
	}
	_ = json.Unmarshal(raw, &resp)
	return resp.RecordId, nil
}

func (a *AliyunProvider) UpdateRecord(ctx context.Context, _, _ string, req WriteRecordRequest) error {
	ttl := req.TTL
	if ttl <= 0 {
		ttl = 600
	}
	_, err := a.doRPC(ctx, map[string]string{
		"Action":   "UpdateDomainRecord",
		"RecordId": req.RecordID,
		"RR":       req.RR,
		"Type":     strings.ToUpper(req.Type),
		"Value":    req.Value,
		"Line":     normalizeAliyunLine(req.Line),
		"TTL":      strconv.Itoa(ttl),
	})
	return err
}

func (a *AliyunProvider) DeleteRecord(ctx context.Context, _, _, recordID string) error {
	_, err := a.doRPC(ctx, map[string]string{
		"Action":   "DeleteDomainRecord",
		"RecordId": recordID,
	})
	return err
}

// --- Tencent DNSPod controlled write methods ---

func (p *DNSPodProvider) CreateRecord(ctx context.Context, domain, _ string, req WriteRecordRequest) (string, error) {
	ttl := req.TTL
	if ttl <= 0 {
		ttl = 600
	}
	raw, err := p.doTC3(ctx, "CreateRecord", map[string]any{
		"Domain":     domain,
		"SubDomain":  req.RR,
		"RecordType": strings.ToUpper(req.Type),
		"RecordLine": normalizeDNSPodLine(req.Line),
		"Value":      req.Value,
		"TTL":        ttl,
	})
	if err != nil {
		return "", err
	}
	var resp struct {
		Response struct {
			RecordId uint64 `json:"RecordId"`
		} `json:"Response"`
	}
	_ = json.Unmarshal(raw, &resp)
	return strconv.FormatUint(resp.Response.RecordId, 10), nil
}

func (p *DNSPodProvider) UpdateRecord(ctx context.Context, domain, _ string, req WriteRecordRequest) error {
	rid, _ := strconv.ParseUint(req.RecordID, 10, 64)
	ttl := req.TTL
	if ttl <= 0 {
		ttl = 600
	}
	status := "ENABLE"
	if !req.Enabled {
		status = "DISABLE"
	}
	_, err := p.doTC3(ctx, "ModifyRecord", map[string]any{
		"Domain":     domain,
		"RecordId":   rid,
		"SubDomain":  req.RR,
		"RecordType": strings.ToUpper(req.Type),
		"RecordLine": normalizeDNSPodLine(req.Line),
		"Value":      req.Value,
		"TTL":        ttl,
		"Status":     status,
	})
	return err
}

func (p *DNSPodProvider) DeleteRecord(ctx context.Context, domain, _, recordID string) error {
	rid, _ := strconv.ParseUint(recordID, 10, 64)
	_, err := p.doTC3(ctx, "DeleteRecord", map[string]any{
		"Domain":   domain,
		"RecordId": rid,
	})
	return err
}

// --- Cloudflare controlled write methods ---

func (c *CloudflareProvider) CreateRecord(ctx context.Context, domain, zoneID string, req WriteRecordRequest) (string, error) {
	if zoneID == "" {
		return "", fmt.Errorf("cloudflare zone_id is required")
	}
	name := domain
	if req.RR != "@" && req.RR != "" {
		name = req.RR + "." + domain
	}
	body, _ := json.Marshal(map[string]any{
		"type":    strings.ToUpper(req.Type),
		"name":    name,
		"content": req.Value,
		"ttl":     req.TTL,
		"proxied": req.Proxied,
		"comment": req.Remark,
	})
	raw, err := c.doMutation(ctx, http.MethodPost, fmt.Sprintf("%s/zones/%s/dns_records", c.baseURL, zoneID), body)
	if err != nil {
		return "", err
	}
	var resp struct {
		Result struct {
			ID string `json:"id"`
		} `json:"result"`
	}
	_ = json.Unmarshal(raw, &resp)
	return resp.Result.ID, nil
}

func (c *CloudflareProvider) UpdateRecord(ctx context.Context, domain, zoneID string, req WriteRecordRequest) error {
	name := domain
	if req.RR != "@" && req.RR != "" {
		name = req.RR + "." + domain
	}
	body, _ := json.Marshal(map[string]any{
		"type":    strings.ToUpper(req.Type),
		"name":    name,
		"content": req.Value,
		"ttl":     req.TTL,
		"proxied": req.Proxied,
		"comment": req.Remark,
	})
	_, err := c.doMutation(ctx, http.MethodPut, fmt.Sprintf("%s/zones/%s/dns_records/%s", c.baseURL, zoneID, req.RecordID), body)
	return err
}

func (c *CloudflareProvider) DeleteRecord(ctx context.Context, _, zoneID, recordID string) error {
	_, err := c.doMutation(ctx, http.MethodDelete, fmt.Sprintf("%s/zones/%s/dns_records/%s", c.baseURL, zoneID, recordID), nil)
	return err
}

func (c *CloudflareProvider) doMutation(ctx context.Context, method, endpoint string, body []byte) ([]byte, error) {
	if c.apiToken == "" {
		return nil, &ProviderError{Kind: ErrUnauthorized, Code: "MissingToken", Message: "missing cloudflare api token"}
	}
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, reader)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.apiToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusUnauthorized {
		return nil, &ProviderError{Kind: ErrUnauthorized, Code: "401", Message: "token invalid or revoked"}
	}
	if resp.StatusCode == http.StatusForbidden {
		return nil, &ProviderError{Kind: ErrForbidden, Code: "403", Message: "write permission denied"}
	}
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("cloudflare %s status %d: %s", method, resp.StatusCode, string(raw))
	}
	return raw, nil
}

func normalizeAliyunLine(v string) string {
	s := strings.TrimSpace(v)
	switch strings.ToLower(s) {
	case "", "默认", "default", "global":
		return "default"
	case "电信":
		return "telecom"
	case "联通":
		return "unicom"
	case "移动":
		return "mobile"
	case "海外", "境外":
		return "oversea"
	default:
		return s
	}
}

func normalizeDNSPodLine(v string) string {
	s := strings.TrimSpace(v)
	switch strings.ToLower(s) {
	case "", "default", "global", "默认":
		return "默认"
	default:
		return s
	}
}

func defaultLine(v, fallback string) string {
	if strings.TrimSpace(v) == "" {
		return fallback
	}
	return v
}
