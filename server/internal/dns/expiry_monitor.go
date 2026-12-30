package dns

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

type DomainExpiryResult struct {
	Domain        string     `json:"domain"`
	Registrar     string     `json:"registrar"`
	Source        string     `json:"source"` // rdap, registrar_api, manual, unknown
	ExpiresAt     *time.Time `json:"expires_at"`
	DaysRemaining *int       `json:"days_remaining"`
	Status        string     `json:"status"` // valid, expiring, expired, unknown
	AlertTierDays int        `json:"alert_tier_days"`
}

// FetchRDAPExpiry implements Ticket 33: queries RDAP for independent registration expiry.
// Unknown expiry is NEVER treated as expired.
func FetchRDAPExpiry(ctx context.Context, domain, rdapBaseURL string) DomainExpiryResult {
	if strings.TrimSpace(rdapBaseURL) == "" {
		rdapBaseURL = "https://rdap.org/domain/"
	}
	endpoint := strings.TrimRight(rdapBaseURL, "/") + "/" + strings.ToLower(strings.TrimSpace(domain))
	res := DomainExpiryResult{
		Domain: domain,
		Source: "unknown",
		Status: "unknown",
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return res
	}
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return res
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return res
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1024*1024))
	if err != nil {
		return res
	}
	var payload struct {
		Events []struct {
			EventAction string `json:"eventAction"`
			EventDate   string `json:"eventDate"`
		} `json:"events"`
		Entities []struct {
			Roles      []string `json:"roles"`
			VCardArray []any    `json:"vcardArray"`
		} `json:"entities"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return res
	}

	for _, ev := range payload.Events {
		if strings.EqualFold(ev.EventAction, "expiration") {
			if t, err := time.Parse(time.RFC3339, ev.EventDate); err == nil {
				return EvaluateDomainExpiry(domain, "RDAP", "rdap", &t, nil)
			}
		}
	}
	return res
}

// EvaluateDomainExpiry evaluates expiry tiers while ensuring unknown expiry is never treated as expired.
func EvaluateDomainExpiry(domain, registrar, source string, expiresAt *time.Time, thresholds []int) DomainExpiryResult {
	if len(thresholds) == 0 {
		thresholds = []int{60, 30, 14, 7, 1}
	}
	res := DomainExpiryResult{
		Domain:    domain,
		Registrar: registrar,
		Source:    source,
		ExpiresAt: expiresAt,
		Status:    "unknown",
	}
	if expiresAt == nil {
		return res
	}
	days := int(time.Until(*expiresAt).Hours() / 24)
	res.DaysRemaining = &days
	if time.Now().After(*expiresAt) {
		res.Status = "expired"
		res.AlertTierDays = 1
		return res
	}
	tier := EvaluateTLSTier(days, thresholds)
	res.AlertTierDays = tier
	if tier > 0 {
		res.Status = "expiring"
	} else {
		res.Status = "valid"
	}
	return res
}

func FormatExpiryNote(res DomainExpiryResult) string {
	if res.Status == "unknown" || res.ExpiresAt == nil {
		return "注册到期时间未知（支持人工填报并标注来源）"
	}
	return fmt.Sprintf("到期 %s（来源: %s）", res.ExpiresAt.Format("2006-01-02"), res.Source)
}
