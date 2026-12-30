package dns

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

type TLSCheckResult struct {
	Domain        string    `json:"domain"`
	Port          int       `json:"port"`
	Status        string    `json:"status"` // valid, expiring, expired, chain_error, timeout, blocked_private_ip
	Issuer        string    `json:"issuer"`
	ExpiresAt     time.Time `json:"expires_at"`
	DaysRemaining int       `json:"days_remaining"`
	AlertTierDays int       `json:"alert_tier_days"` // 30, 14, 7, 1, or 0
	ErrorMessage  string    `json:"error_message"`
	CheckedAt     time.Time `json:"checked_at"`
}

var defaultTLSPorts = map[int]bool{443: true, 8443: true}

// IsBlockedPrivateOrMetadataIP blocks loopback, RFC1918, link-local, and cloud metadata IPs (SSRF guard).
func IsBlockedPrivateOrMetadataIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() {
		return true
	}
	// Explicit check for AWS/Aliyun/Tencent cloud metadata 169.254.169.254 and Alibaba 100.100.100.200
	if ip4 := ip.To4(); ip4 != nil {
		if ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127 { // CGNAT 100.64.0.0/10
			return true
		}
	}
	return false
}

// EvaluateTLSTier maps remaining days to configurable alert thresholds (30/14/7/1).
func EvaluateTLSTier(days int, thresholds []int) int {
	if len(thresholds) == 0 {
		thresholds = []int{30, 14, 7, 1}
	}
	matched := 0
	for _, t := range thresholds {
		if days <= t {
			if matched == 0 || t < matched {
				matched = t
			}
		}
	}
	return matched
}

// CheckTLS implements Ticket 32: checks SNI certificate validity on allowed ports with SSRF protection.
func CheckTLS(ctx context.Context, domain string, port int, thresholds []int) TLSCheckResult {
	now := time.Now()
	if port == 0 {
		port = 443
	}
	res := TLSCheckResult{Domain: domain, Port: port, CheckedAt: now}
	if !defaultTLSPorts[port] {
		res.Status = "blocked_private_ip"
		res.ErrorMessage = fmt.Sprintf("端口 %d 不在允许检测列表 (443/8443) 内", port)
		return res
	}

	ips, err := net.DefaultResolver.LookupIPAddr(ctx, domain)
	if err != nil || len(ips) == 0 {
		res.Status = "timeout"
		res.ErrorMessage = fmt.Sprintf("域名解析失败: %v", err)
		return res
	}

	var targetIP net.IP
	for _, ipAddr := range ips {
		if IsBlockedPrivateOrMetadataIP(ipAddr.IP) {
			res.Status = "blocked_private_ip"
			res.ErrorMessage = fmt.Sprintf("拒绝探测私网/元数据地址 %s（SSRF 防护）", ipAddr.IP.String())
			return res
		}
		if targetIP == nil {
			targetIP = ipAddr.IP
		}
	}

	dialer := &net.Dialer{Timeout: 8 * time.Second}
	addr := net.JoinHostPort(targetIP.String(), strconv.Itoa(port))
	conn, err := tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{
		ServerName: domain,
		MinVersion: tls.VersionTLS12,
	})
	if err != nil {
		msg := err.Error()
		if strings.Contains(msg, "timeout") || strings.Contains(msg, "deadline") {
			res.Status = "timeout"
		} else {
			res.Status = "chain_error"
		}
		res.ErrorMessage = msg
		return res
	}
	defer conn.Close()

	state := conn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		res.Status = "chain_error"
		res.ErrorMessage = "未返回对端证书"
		return res
	}

	leaf := state.PeerCertificates[0]
	res.Issuer = leaf.Issuer.CommonName
	res.ExpiresAt = leaf.NotAfter
	res.DaysRemaining = int(time.Until(leaf.NotAfter).Hours() / 24)
	res.AlertTierDays = EvaluateTLSTier(res.DaysRemaining, thresholds)

	if now.After(leaf.NotAfter) {
		res.Status = "expired"
		res.ErrorMessage = "证书已过期"
	} else if res.AlertTierDays > 0 {
		res.Status = "expiring"
	} else {
		res.Status = "valid"
	}
	return res
}
