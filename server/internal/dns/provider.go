package dns

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

var (
	ErrUnauthorized = errors.New("provider credentials invalid or revoked")
	ErrForbidden    = errors.New("provider permission denied")
	ErrRateLimited  = errors.New("provider api rate limited")
)

type ProviderError struct {
	Kind    error
	Code    string
	Message string
}

func (e *ProviderError) Error() string {
	return fmt.Sprintf("%s (%s): %s", e.Kind.Error(), e.Code, e.Message)
}

func (e *ProviderError) Unwrap() error { return e.Kind }

type DomainSummary struct {
	DomainName string `json:"domain_name"`
	ZoneID     string `json:"zone_id"`
	RecordNum  int    `json:"record_num"`
	Status     string `json:"status"`
}

type RecordItem struct {
	RecordID string `json:"record_id"`
	RR       string `json:"rr"`
	Type     string `json:"type"`
	Value    string `json:"value"`
	Line     string `json:"line"`
	TTL      int    `json:"ttl"`
	Enabled  bool   `json:"enabled"`
	Proxied  bool   `json:"proxied"`
	Remark   string `json:"remark"`
}

type DomainPage struct {
	Items      []DomainSummary
	TotalCount int
	HasMore    bool
}

type RecordPage struct {
	Items      []RecordItem
	TotalCount int
	HasMore    bool
}

// ReadOnlyProvider strictly exposes read-only DNS inspection operations (no write/delete methods).
type ReadOnlyProvider interface {
	Name() string
	TestConnection(ctx context.Context) error
	ListDomains(ctx context.Context, page, pageSize int) (DomainPage, error)
	ListRecords(ctx context.Context, domain, zoneID string, page, pageSize int) (RecordPage, error)
}

// FetchAllRecords paginates until all records are retrieved. If ANY page fails,
// it returns an error so callers NEVER treat a partial page as a complete snapshot.
func FetchAllRecords(ctx context.Context, p ReadOnlyProvider, domain, zoneID string, pageSize int) ([]RecordItem, error) {
	if pageSize <= 0 || pageSize > 500 {
		pageSize = 100
	}
	var all []RecordItem
	for page := 1; page <= 100; page++ {
		res, err := p.ListRecords(ctx, domain, zoneID, page, pageSize)
		if err != nil {
			return nil, fmt.Errorf("fetch page %d failed: %w", page, err)
		}
		all = append(all, res.Items...)
		if !res.HasMore || len(res.Items) == 0 {
			break
		}
	}
	return all, nil
}

// RedactTXT prevents full TXT verification tokens or SPF/DKIM secrets from leaking into audit logs or alerts.
func RedactTXT(recordType, value string) string {
	if !strings.EqualFold(recordType, "TXT") {
		return value
	}
	v := strings.TrimSpace(value)
	if len(v) <= 10 {
		return "[TXT-REDACTED]"
	}
	return v[:6] + "...[REDACTED]..." + v[len(v)-4:]
}

func MaskKey(key string) string {
	k := strings.TrimSpace(key)
	if len(k) <= 8 {
		return "****"
	}
	return k[:4] + "****" + k[len(k)-4:]
}
