package dns

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// CloudflareProvider implements Ticket 29 read-only Cloudflare API v4 (Zones & DNS Records).
type CloudflareProvider struct {
	apiToken   string
	baseURL    string
	httpClient *http.Client
}

func NewCloudflareProvider(apiToken, baseURL string) *CloudflareProvider {
	if strings.TrimSpace(baseURL) == "" {
		baseURL = "https://api.cloudflare.com/client/v4"
	}
	return &CloudflareProvider{
		apiToken:   strings.TrimSpace(apiToken),
		baseURL:    strings.TrimRight(baseURL, "/"),
		httpClient: &http.Client{Timeout: 12 * time.Second},
	}
}

func (c *CloudflareProvider) Name() string { return "cloudflare" }

func (c *CloudflareProvider) TestConnection(ctx context.Context) error {
	_, err := c.ListDomains(ctx, 1, 1)
	return err
}

func (c *CloudflareProvider) ListDomains(ctx context.Context, page, pageSize int) (DomainPage, error) {
	if page <= 0 {
		page = 1
	}
	if pageSize <= 0 {
		pageSize = 50
	}
	endpoint := fmt.Sprintf("%s/zones?page=%d&per_page=%d", c.baseURL, page, pageSize)
	raw, err := c.doGET(ctx, endpoint)
	if err != nil {
		return DomainPage{}, err
	}
	var resp struct {
		Success    bool `json:"success"`
		ResultInfo struct {
			Page       int `json:"page"`
			TotalPages int `json:"total_pages"`
			TotalCount int `json:"total_count"`
		} `json:"result_info"`
		Result []struct {
			ID     string `json:"id"`
			Name   string `json:"name"`
			Status string `json:"status"`
		} `json:"result"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return DomainPage{}, err
	}
	items := make([]DomainSummary, 0, len(resp.Result))
	for _, z := range resp.Result {
		items = append(items, DomainSummary{
			DomainName: z.Name,
			ZoneID:     z.ID,
			Status:     z.Status,
		})
	}
	return DomainPage{
		Items:      items,
		TotalCount: resp.ResultInfo.TotalCount,
		HasMore:    resp.ResultInfo.Page < resp.ResultInfo.TotalPages,
	}, nil
}

func (c *CloudflareProvider) ListRecords(ctx context.Context, domain, zoneID string, page, pageSize int) (RecordPage, error) {
	if page <= 0 {
		page = 1
	}
	if pageSize <= 0 {
		pageSize = 100
	}
	if zoneID == "" {
		return RecordPage{}, fmt.Errorf("cloudflare zone_id is required for domain %s", domain)
	}
	endpoint := fmt.Sprintf("%s/zones/%s/dns_records?page=%d&per_page=%d", c.baseURL, zoneID, page, pageSize)
	raw, err := c.doGET(ctx, endpoint)
	if err != nil {
		return RecordPage{}, err
	}
	var resp struct {
		Success    bool `json:"success"`
		ResultInfo struct {
			Page       int `json:"page"`
			TotalPages int `json:"total_pages"`
			TotalCount int `json:"total_count"`
		} `json:"result_info"`
		Result []struct {
			ID      string `json:"id"`
			Name    string `json:"name"`
			Type    string `json:"type"`
			Content string `json:"content"`
			TTL     int    `json:"ttl"`
			Proxied bool   `json:"proxied"`
			Comment string `json:"comment"`
		} `json:"result"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return RecordPage{}, err
	}
	items := make([]RecordItem, 0, len(resp.Result))
	for _, r := range resp.Result {
		rr := extractRR(r.Name, domain)
		items = append(items, RecordItem{
			RecordID: r.ID,
			RR:       rr,
			Type:     strings.ToUpper(r.Type),
			Value:    r.Content,
			Line:     "global",
			TTL:      r.TTL,
			Enabled:  true,
			Proxied:  r.Proxied,
			Remark:   r.Comment,
		})
	}
	return RecordPage{
		Items:      items,
		TotalCount: resp.ResultInfo.TotalCount,
		HasMore:    resp.ResultInfo.Page < resp.ResultInfo.TotalPages,
	}, nil
}

func (c *CloudflareProvider) doGET(ctx context.Context, endpoint string) ([]byte, error) {
	if c.apiToken == "" {
		return nil, &ProviderError{Kind: ErrUnauthorized, Code: "MissingToken", Message: "missing cloudflare api token"}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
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

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusTooManyRequests {
		return nil, &ProviderError{Kind: ErrRateLimited, Code: "429", Message: "cloudflare rate limit exceeded"}
	}
	if resp.StatusCode == http.StatusUnauthorized {
		return nil, &ProviderError{Kind: ErrUnauthorized, Code: "401", Message: "cloudflare token invalid or revoked"}
	}
	if resp.StatusCode == http.StatusForbidden {
		return nil, &ProviderError{Kind: ErrForbidden, Code: "403", Message: "cloudflare token lacks permission for zone"}
	}
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("cloudflare status %d: %s", resp.StatusCode, strconv.Itoa(resp.StatusCode))
	}
	return raw, nil
}

func extractRR(fqdn, domain string) string {
	f := strings.TrimSuffix(strings.ToLower(fqdn), ".")
	d := strings.TrimSuffix(strings.ToLower(domain), ".")
	if f == d {
		return "@"
	}
	if strings.HasSuffix(f, "."+d) {
		return strings.TrimSuffix(f, "."+d)
	}
	return f
}
