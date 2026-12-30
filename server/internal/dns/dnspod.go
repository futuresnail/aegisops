package dns

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// DNSPodProvider implements Ticket 28 read-only Tencent Cloud DNSPod API (TC3-HMAC-SHA256).
type DNSPodProvider struct {
	secretID   string
	secretKey  string
	baseURL    string
	httpClient *http.Client
}

func NewDNSPodProvider(secretID, secretKey, baseURL string) *DNSPodProvider {
	if strings.TrimSpace(baseURL) == "" {
		baseURL = "https://dnspod.tencentcloudapi.com"
	}
	return &DNSPodProvider{
		secretID:   strings.TrimSpace(secretID),
		secretKey:  strings.TrimSpace(secretKey),
		baseURL:    strings.TrimRight(baseURL, "/"),
		httpClient: &http.Client{Timeout: 12 * time.Second},
	}
}

func (p *DNSPodProvider) Name() string { return "dnspod" }

func (p *DNSPodProvider) TestConnection(ctx context.Context) error {
	_, err := p.ListDomains(ctx, 1, 1)
	return err
}

func (p *DNSPodProvider) ListDomains(ctx context.Context, page, pageSize int) (DomainPage, error) {
	if page <= 0 {
		page = 1
	}
	if pageSize <= 0 {
		pageSize = 50
	}
	offset := (page - 1) * pageSize
	raw, err := p.doTC3(ctx, "DescribeDomainList", map[string]any{
		"Offset": offset,
		"Limit":  pageSize,
	})
	if err != nil {
		return DomainPage{}, err
	}
	var resp struct {
		Response struct {
			DomainCountInfo struct {
				AllTotal int `json:"AllTotal"`
			} `json:"DomainCountInfo"`
			DomainList []struct {
				DomainId    uint64 `json:"DomainId"`
				Name        string `json:"Name"`
				RecordCount int    `json:"RecordCount"`
				Status      string `json:"Status"`
			} `json:"DomainList"`
		} `json:"Response"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return DomainPage{}, err
	}
	items := make([]DomainSummary, 0, len(resp.Response.DomainList))
	for _, d := range resp.Response.DomainList {
		items = append(items, DomainSummary{
			DomainName: d.Name,
			ZoneID:     strconv.FormatUint(d.DomainId, 10),
			RecordNum:  d.RecordCount,
			Status:     strings.ToLower(d.Status),
		})
	}
	total := resp.Response.DomainCountInfo.AllTotal
	return DomainPage{
		Items:      items,
		TotalCount: total,
		HasMore:    offset+len(items) < total,
	}, nil
}

func (p *DNSPodProvider) ListRecords(ctx context.Context, domain, _ string, page, pageSize int) (RecordPage, error) {
	if page <= 0 {
		page = 1
	}
	if pageSize <= 0 {
		pageSize = 100
	}
	offset := (page - 1) * pageSize
	raw, err := p.doTC3(ctx, "DescribeRecordList", map[string]any{
		"Domain": domain,
		"Offset": offset,
		"Limit":  pageSize,
	})
	if err != nil {
		return RecordPage{}, err
	}
	var resp struct {
		Response struct {
			RecordCountInfo struct {
				TotalCount int `json:"TotalCount"`
			} `json:"RecordCountInfo"`
			RecordList []struct {
				RecordId uint64 `json:"RecordId"`
				Name     string `json:"Name"`
				Type     string `json:"Type"`
				Value    string `json:"Value"`
				Line     string `json:"Line"`
				TTL      int    `json:"TTL"`
				Status   string `json:"Status"`
				Remark   string `json:"Remark"`
			} `json:"RecordList"`
		} `json:"Response"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return RecordPage{}, err
	}
	items := make([]RecordItem, 0, len(resp.Response.RecordList))
	for _, r := range resp.Response.RecordList {
		items = append(items, RecordItem{
			RecordID: strconv.FormatUint(r.RecordId, 10),
			RR:       r.Name,
			Type:     strings.ToUpper(r.Type),
			Value:    r.Value,
			Line:     r.Line,
			TTL:      r.TTL,
			Enabled:  strings.EqualFold(r.Status, "ENABLE"),
			Proxied:  false,
			Remark:   r.Remark,
		})
	}
	total := resp.Response.RecordCountInfo.TotalCount
	return RecordPage{
		Items:      items,
		TotalCount: total,
		HasMore:    offset+len(items) < total,
	}, nil
}

func (p *DNSPodProvider) doTC3(ctx context.Context, action string, bodyObj map[string]any) ([]byte, error) {
	if p.secretID == "" || p.secretKey == "" {
		return nil, &ProviderError{Kind: ErrUnauthorized, Code: "MissingCredentials", Message: "missing dnspod secret"}
	}
	u, err := url.Parse(p.baseURL)
	if err != nil {
		return nil, err
	}
	host := u.Host
	service := "dnspod"
	version := "2021-03-23"
	ts := time.Now().Unix()
	date := time.Unix(ts, 0).UTC().Format("2006-01-02")

	payloadBytes, _ := json.Marshal(bodyObj)
	payload := string(payloadBytes)

	canonicalHeaders := fmt.Sprintf("content-type:application/json; charset=utf-8\nhost:%s\nx-tc-action:%s\n", host, strings.ToLower(action))
	signedHeaders := "content-type;host;x-tc-action"
	canonicalReq := fmt.Sprintf("POST\n/\n\n%s\n%s\n%s", canonicalHeaders, signedHeaders, sha256Hex(payload))
	scope := fmt.Sprintf("%s/%s/tc3_request", date, service)
	strToSign := fmt.Sprintf("TC3-HMAC-SHA256\n%d\n%s\n%s", ts, scope, sha256Hex(canonicalReq))

	kDate := hmacSHA256([]byte("TC3"+p.secretKey), date)
	kService := hmacSHA256(kDate, service)
	kSigning := hmacSHA256(kService, "tc3_request")
	sig := hex.EncodeToString(hmacSHA256(kSigning, strToSign))

	auth := fmt.Sprintf("TC3-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		p.secretID, scope, signedHeaders, sig)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.baseURL+"/", bytes.NewReader(payloadBytes))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", auth)
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set("Host", host)
	req.Header.Set("X-TC-Action", action)
	req.Header.Set("X-TC-Timestamp", strconv.FormatInt(ts, 10))
	req.Header.Set("X-TC-Version", version)

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		return nil, err
	}
	// Tencent Cloud often returns HTTP 200 with Response.Error populated!
	var errWrap struct {
		Response struct {
			Error *struct {
				Code    string `json:"Code"`
				Message string `json:"Message"`
			} `json:"Error"`
		} `json:"Response"`
	}
	_ = json.Unmarshal(raw, &errWrap)
	if errWrap.Response.Error != nil {
		return nil, classifyDNSPodError(errWrap.Response.Error.Code, errWrap.Response.Error.Message)
	}
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("dnspod http status %d", resp.StatusCode)
	}
	return raw, nil
}

func classifyDNSPodError(code, msg string) error {
	switch {
	case strings.Contains(code, "RequestLimitExceeded"):
		return &ProviderError{Kind: ErrRateLimited, Code: code, Message: msg}
	case strings.Contains(code, "UnauthorizedOperation") || strings.Contains(code, "FailedOperation.DomainNotOwner"):
		return &ProviderError{Kind: ErrForbidden, Code: code, Message: msg}
	case strings.Contains(code, "AuthFailure"):
		return &ProviderError{Kind: ErrUnauthorized, Code: code, Message: msg}
	default:
		return fmt.Errorf("dnspod api error %s: %s", code, msg)
	}
}

func sha256Hex(s string) string {
	b := sha256.Sum256([]byte(s))
	return hex.EncodeToString(b[:])
}

func hmacSHA256(key []byte, msg string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(msg))
	return mac.Sum(nil)
}
