package dns

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

// AliyunProvider implements Ticket 27 read-only Aliyun DNS API (DescribeDomains / DescribeDomainRecords).
type AliyunProvider struct {
	accessKeyID     string
	accessKeySecret string
	baseURL         string
	httpClient      *http.Client
}

func NewAliyunProvider(accessKeyID, accessKeySecret, baseURL string) *AliyunProvider {
	if strings.TrimSpace(baseURL) == "" {
		baseURL = "https://alidns.aliyuncs.com/"
	}
	return &AliyunProvider{
		accessKeyID:     strings.TrimSpace(accessKeyID),
		accessKeySecret: strings.TrimSpace(accessKeySecret),
		baseURL:         baseURL,
		httpClient:      &http.Client{Timeout: 12 * time.Second},
	}
}

func (a *AliyunProvider) Name() string { return "aliyun" }

func (a *AliyunProvider) TestConnection(ctx context.Context) error {
	_, err := a.ListDomains(ctx, 1, 1)
	return err
}

func (a *AliyunProvider) ListDomains(ctx context.Context, page, pageSize int) (DomainPage, error) {
	if page <= 0 {
		page = 1
	}
	if pageSize <= 0 {
		pageSize = 50
	}
	body, err := a.doRPC(ctx, map[string]string{
		"Action":     "DescribeDomains",
		"PageNumber": strconv.Itoa(page),
		"PageSize":   strconv.Itoa(pageSize),
	})
	if err != nil {
		return DomainPage{}, err
	}
	var resp struct {
		TotalCount int `json:"TotalCount"`
		Domains    struct {
			Domain []struct {
				DomainName  string `json:"DomainName"`
				DomainId    string `json:"DomainId"`
				RecordCount int    `json:"RecordCount"`
			} `json:"Domain"`
		} `json:"Domains"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return DomainPage{}, err
	}
	items := make([]DomainSummary, 0, len(resp.Domains.Domain))
	for _, d := range resp.Domains.Domain {
		items = append(items, DomainSummary{
			DomainName: d.DomainName,
			ZoneID:     d.DomainId,
			RecordNum:  d.RecordCount,
			Status:     "active",
		})
	}
	return DomainPage{
		Items:      items,
		TotalCount: resp.TotalCount,
		HasMore:    page*pageSize < resp.TotalCount,
	}, nil
}

func (a *AliyunProvider) ListRecords(ctx context.Context, domain, _ string, page, pageSize int) (RecordPage, error) {
	if page <= 0 {
		page = 1
	}
	if pageSize <= 0 {
		pageSize = 100
	}
	body, err := a.doRPC(ctx, map[string]string{
		"Action":     "DescribeDomainRecords",
		"DomainName": domain,
		"PageNumber": strconv.Itoa(page),
		"PageSize":   strconv.Itoa(pageSize),
	})
	if err != nil {
		return RecordPage{}, err
	}
	var resp struct {
		TotalCount    int `json:"TotalCount"`
		DomainRecords struct {
			Record []struct {
				RecordId string `json:"RecordId"`
				RR       string `json:"RR"`
				Type     string `json:"Type"`
				Value    string `json:"Value"`
				Line     string `json:"Line"`
				TTL      int    `json:"TTL"`
				Status   string `json:"Status"`
				Remark   string `json:"Remark"`
			} `json:"Record"`
		} `json:"DomainRecords"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return RecordPage{}, err
	}
	items := make([]RecordItem, 0, len(resp.DomainRecords.Record))
	for _, r := range resp.DomainRecords.Record {
		items = append(items, RecordItem{
			RecordID: r.RecordId,
			RR:       r.RR,
			Type:     strings.ToUpper(r.Type),
			Value:    r.Value,
			Line:     r.Line,
			TTL:      r.TTL,
			Enabled:  strings.EqualFold(r.Status, "ENABLE"),
			Proxied:  false,
			Remark:   r.Remark,
		})
	}
	return RecordPage{
		Items:      items,
		TotalCount: resp.TotalCount,
		HasMore:    page*pageSize < resp.TotalCount,
	}, nil
}

func (a *AliyunProvider) doRPC(ctx context.Context, extra map[string]string) ([]byte, error) {
	if a.accessKeyID == "" || a.accessKeySecret == "" {
		return nil, &ProviderError{Kind: ErrUnauthorized, Code: "MissingCredentials", Message: "missing aliyun access key"}
	}
	nonceBytes := make([]byte, 8)
	_, _ = rand.Read(nonceBytes)

	params := map[string]string{
		"Format":           "JSON",
		"Version":          "2015-01-09",
		"AccessKeyId":      a.accessKeyID,
		"SignatureMethod":  "HMAC-SHA1",
		"Timestamp":        time.Now().UTC().Format("2006-01-02T15:04:05Z"),
		"SignatureVersion": "1.0",
		"SignatureNonce":   hex.EncodeToString(nonceBytes),
	}
	for k, v := range extra {
		params[k] = v
	}

	keys := make([]string, 0, len(params))
	for k := range params {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var parts []string
	for _, k := range keys {
		parts = append(parts, aliyunPercentEncode(k)+"="+aliyunPercentEncode(params[k]))
	}
	canonicalQuery := strings.Join(parts, "&")
	stringToSign := "GET&%2F&" + aliyunPercentEncode(canonicalQuery)

	mac := hmac.New(sha1.New, []byte(a.accessKeySecret+"&"))
	mac.Write([]byte(stringToSign))
	sig := base64.StdEncoding.EncodeToString(mac.Sum(nil))

	reqURL := strings.TrimRight(a.baseURL, "/") + "/?" + canonicalQuery + "&Signature=" + aliyunPercentEncode(sig)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := a.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 300 {
		var apiErr struct {
			Code    string `json:"Code"`
			Message string `json:"Message"`
		}
		_ = json.Unmarshal(raw, &apiErr)
		return nil, classifyAliyunError(resp.StatusCode, apiErr.Code, apiErr.Message)
	}
	return raw, nil
}

func classifyAliyunError(status int, code, msg string) error {
	switch {
	case status == http.StatusTooManyRequests || strings.Contains(code, "Throttling"):
		return &ProviderError{Kind: ErrRateLimited, Code: code, Message: msg}
	case status == http.StatusForbidden || strings.Contains(code, "Forbidden") || strings.Contains(code, "NoPermission"):
		return &ProviderError{Kind: ErrForbidden, Code: code, Message: msg}
	case status == http.StatusUnauthorized || strings.Contains(code, "InvalidAccessKeyId") || strings.Contains(code, "SignatureDoesNotMatch"):
		return &ProviderError{Kind: ErrUnauthorized, Code: code, Message: msg}
	default:
		return fmt.Errorf("aliyun dns status %d (%s): %s", status, code, msg)
	}
}

func aliyunPercentEncode(s string) string {
	enc := url.QueryEscape(s)
	enc = strings.ReplaceAll(enc, "+", "%20")
	enc = strings.ReplaceAll(enc, "*", "%2A")
	enc = strings.ReplaceAll(enc, "%7E", "~")
	return enc
}
