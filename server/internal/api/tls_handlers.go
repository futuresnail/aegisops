package api

import (
	"context"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"ops-monitor/server/internal/dns"
	"ops-monitor/server/internal/model"
	"ops-monitor/server/internal/sslcert"

	"github.com/gin-gonic/gin"
)

func (s *Server) registerTLSRoutes(authGroup *gin.RouterGroup) {
	// Post-login Domain & SSL onboarding status/dismiss (per-user, authenticated for all roles)
	authGroup.GET("/onboarding/domain-ssl-status", s.handleGetDomainSSLOnboardingStatus)
	authGroup.POST("/onboarding/domain-ssl-dismiss", s.handleDismissDomainSSLOnboarding)

	tlsGroup := authGroup.Group("/tls", s.requireAdmin())
	{
		tlsGroup.GET("/status", s.handleGetTLSStatus)
		tlsGroup.GET("/records", s.handleGetTLSRecords)
		tlsGroup.PUT("/auto-renew", s.handleUpdateTLSAutoRenew)
		tlsGroup.POST("/self-signed", s.handleGenerateSelfSignedTLS)
		tlsGroup.POST("/upload", s.handleUploadTLS)
		tlsGroup.POST("/acme/issue", s.handleIssueACMETLS)
		tlsGroup.POST("/acme/renew", s.handleRenewACMETLS)
		tlsGroup.POST("/rollback/:id", s.handleRollbackTLS)
		tlsGroup.GET("/ca-cert", s.handleDownloadPublicCert)
	}
}

func (s *Server) TLSManager() *sslcert.Manager {
	return s.tlsMgr
}

func (s *Server) handleGetTLSStatus(c *gin.Context) {
	cfg, err := s.tlsMgr.GetOrInitConfig()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "读取证书状态失败: " + err.Error()})
		return
	}
	revs := s.tlsMgr.ListRevisions()

	var accounts []model.DNSAccount
	s.db.Order("id asc").Find(&accounts)
	for i := range accounts {
		accounts[i].AccessKeyID = dns.MaskKey(accounts[i].AccessKeyID)
		accounts[i].SecretEnc = ""
	}
	var domains []model.ManagedDomain
	s.db.Order("id asc").Find(&domains)

	c.JSON(http.StatusOK, gin.H{
		"config":          cfg,
		"revisions":       revs,
		"dns_accounts":    accounts,
		"managed_domains": domains,
	})
}

func (s *Server) handleGenerateSelfSignedTLS(c *gin.Context) {
	user := c.MustGet("user").(*model.User)
	var req struct {
		Domains []string `json:"domains"`
	}
	_ = c.ShouldBindJSON(&req)

	ctx, cancel := context.WithTimeout(c.Request.Context(), 30*time.Second)
	defer cancel()

	cfg, err := s.tlsMgr.GenerateAndDeploySelfSigned(ctx, user.Username, s.clientIP(c), req.Domains)
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error(), "config": cfg})
		return
	}
	c.JSON(http.StatusOK, gin.H{"config": cfg, "revisions": s.tlsMgr.ListRevisions()})
}

func (s *Server) handleUploadTLS(c *gin.Context) {
	user := c.MustGet("user").(*model.User)
	var req struct {
		Domains []string `json:"domains"`
		CertPEM string   `json:"cert_pem" binding:"required"`
		KeyPEM  string   `json:"key_pem" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请提供完整的 PEM 证书链 (cert_pem) 与私钥 (key_pem)"})
		return
	}
	// Never echo or log KeyPEM under any circumstance
	ctx, cancel := context.WithTimeout(c.Request.Context(), 30*time.Second)
	defer cancel()

	cfg, err := s.tlsMgr.UploadAndDeployPEM(ctx, user.Username, s.clientIP(c), req.Domains, []byte(req.CertPEM), []byte(req.KeyPEM))
	if err != nil {
		status := http.StatusBadRequest
		if cfg != nil && cfg.IssuedStatus == "issued" {
			status = http.StatusBadGateway
		}
		c.JSON(status, gin.H{"error": err.Error(), "config": cfg})
		return
	}
	c.JSON(http.StatusOK, gin.H{"config": cfg, "revisions": s.tlsMgr.ListRevisions()})
}

func (s *Server) handleIssueACMETLS(c *gin.Context) {
	user := c.MustGet("user").(*model.User)
	var req struct {
		DNSAccountID     uint     `json:"dns_account_id" binding:"required"`
		ManagedDomainID  uint     `json:"managed_domain_id" binding:"required"`
		Domains          []string `json:"domains" binding:"required"`
		Email            string   `json:"acme_email" binding:"required"`
		Env              string   `json:"acme_env" binding:"required"`
		TOSAgreed        bool     `json:"acme_tos_agreed"`
		AutoRenewEnabled bool     `json:"auto_renew_enabled"`
		RenewBeforeDays  int      `json:"renew_before_days"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "参数不完整：请选择可写 DNS 账户、受管域名、目标域名、联系邮箱与 CA 环境"})
		return
	}

	ctx, cancel := context.WithTimeout(c.Request.Context(), 3*time.Minute)
	defer cancel()

	cfg, err := s.tlsMgr.IssueOrRenewACME(ctx, user.Username, s.clientIP(c), sslcert.ACMEIssueRequest{
		DNSAccountID:     req.DNSAccountID,
		ManagedDomainID:  req.ManagedDomainID,
		Domains:          req.Domains,
		Email:            req.Email,
		Env:              req.Env,
		TOSAgreed:        req.TOSAgreed,
		AutoRenewEnabled: req.AutoRenewEnabled,
		RenewBeforeDays:  req.RenewBeforeDays,
	})
	if err != nil {
		status := http.StatusBadRequest
		errStr := err.Error()
		if strings.Contains(errStr, "只读") || strings.Contains(errStr, "越权") || strings.Contains(errStr, "禁用") {
			status = http.StatusForbidden
		} else if strings.Contains(errStr, "已有证书") {
			status = http.StatusConflict
		} else if strings.Contains(errStr, "Nginx") || strings.Contains(errStr, "ACME") || strings.Contains(errStr, "DNS-01") {
			status = http.StatusBadGateway
		}
		c.JSON(status, gin.H{"error": errStr, "config": cfg})
		return
	}
	c.JSON(http.StatusOK, gin.H{"config": cfg, "revisions": s.tlsMgr.ListRevisions()})
}

func (s *Server) handleRenewACMETLS(c *gin.Context) {
	user := c.MustGet("user").(*model.User)
	cfg, err := s.tlsMgr.GetOrInitConfig()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if cfg.Mode != "acme" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "仅 ACME 自动模式支持手动或定时续期"})
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 3*time.Minute)
	defer cancel()

	updated, err := s.tlsMgr.IssueOrRenewACME(ctx, user.Username, s.clientIP(c), sslcert.ACMEIssueRequest{
		DNSAccountID:     cfg.DNSAccountID,
		ManagedDomainID:  cfg.ManagedDomainID,
		Domains:          strings.Split(cfg.Domains, ","),
		Email:            cfg.ACMEEmail,
		Env:              cfg.ACMEEnv,
		TOSAgreed:        cfg.ACMETOSAgreed,
		AutoRenewEnabled: cfg.AutoRenewEnabled,
		RenewBeforeDays:  cfg.RenewBeforeDays,
	})
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error(), "config": updated})
		return
	}
	c.JSON(http.StatusOK, gin.H{"config": updated, "revisions": s.tlsMgr.ListRevisions()})
}

func (s *Server) handleRollbackTLS(c *gin.Context) {
	user := c.MustGet("user").(*model.User)
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil || id <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "无效的证书版本 ID"})
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 30*time.Second)
	defer cancel()

	cfg, err := s.tlsMgr.RollbackToRevision(ctx, uint(id), user.Username, s.clientIP(c))
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error(), "config": cfg})
		return
	}
	c.JSON(http.StatusOK, gin.H{"config": cfg, "revisions": s.tlsMgr.ListRevisions()})
}

// handleDownloadPublicCert serves ONLY the public PEM certificate (never the private key) for trusted Agent CA distribution.
func (s *Server) handleDownloadPublicCert(c *gin.Context) {
	certPath := filepath.Join(s.cfg.SSLDir, "server.crt")
	raw, err := os.ReadFile(certPath)
	if err != nil || len(raw) == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "当前中心端尚未生成或部署可用证书"})
		return
	}
	c.Header("Content-Disposition", "attachment; filename=center-ca.crt")
	c.Data(http.StatusOK, "application/x-pem-file", raw)
}

func (s *Server) handleGetDomainSSLOnboardingStatus(c *gin.Context) {
	user := c.MustGet("user").(*model.User)
	cfg, err := s.tlsMgr.GetOrInitConfig()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "无法读取中心端证书状态"})
		return
	}

	address := strings.TrimSpace(s.cfg.PublicBaseURL)
	if !strings.Contains(address, "://") {
		address = "//" + address
	}
	rawHost := ""
	if parsed, err := url.Parse(address); err == nil {
		rawHost = strings.ToLower(strings.TrimSuffix(parsed.Hostname(), "."))
	}

	hasDomain := rawHost != "" && rawHost != "localhost" && net.ParseIP(rawHost) == nil
	dnsStatus := "unconfigured"
	if hasDomain {
		dnsStatus = "unverified"
		var doms []model.ManagedDomain
		s.db.Where("sync_status = ?", "ok").Find(&doms)
		for _, d := range doms {
			base := strings.ToLower(strings.TrimSpace(d.DomainName))
			if base != "" && (rawHost == base || strings.HasSuffix(rawHost, "."+base)) {
				dnsStatus = "managed_synced"
				break
			}
		}
	}

	cert := x509.Certificate{DNSNames: strings.Split(cfg.SANs, ",")}
	hasTrustedSSL := hasDomain && cert.VerifyHostname(rawHost) == nil && cfg.DeployStatus == "applied" &&
		cfg.NotAfter != nil && time.Now().Before(*cfg.NotAfter) &&
		(cfg.Mode == "upload" || (cfg.Mode == "acme" && cfg.ACMEEnv == "production"))
	configured := hasDomain && dnsStatus == "managed_synced" && hasTrustedSSL
	shouldPrompt := !configured && !user.DismissDomainSSLGuide

	c.JSON(http.StatusOK, gin.H{
		"should_prompt":   shouldPrompt,
		"configured":      configured,
		"dismissed":       user.DismissDomainSSLGuide,
		"is_admin":        user.Role == "admin",
		"current_host":    rawHost,
		"has_domain":      hasDomain,
		"dns_status":      dnsStatus,
		"has_trusted_ssl": hasTrustedSSL,
		"tls_mode":        cfg.Mode,
	})
}

func (s *Server) handleDismissDomainSSLOnboarding(c *gin.Context) {
	user := c.MustGet("user").(*model.User)
	now := time.Now()
	if err := s.db.Model(&model.User{}).Where("id = ?", user.ID).Updates(map[string]any{
		"dismiss_domain_ssl_guide":    true,
		"dismiss_domain_ssl_guide_at": &now,
	}).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "保存忽略状态失败，请重试"})
		return
	}
	s.db.Create(&model.AuditLog{
		Actor:    user.Username,
		Action:   "dismiss_domain_ssl_guide",
		Target:   "onboarding",
		ClientIP: s.clientIP(c),
		Detail:   fmt.Sprintf("用户 %s 确认永久忽略登录后域名与 SSL 配置引导", user.Username),
	})
	c.JSON(http.StatusOK, gin.H{"dismissed": true})
}

type TLSApplicationRecordDTO struct {
	ID          string `json:"id"`
	Time        string `json:"time"`
	Action      string `json:"action"`
	ActionLabel string `json:"action_label"`
	Mode        string `json:"mode"`
	Domains     string `json:"domains"`
	Issuer      string `json:"issuer"`
	Status      string `json:"status"` // "success" | "failed" | "warning"
	Actor       string `json:"actor"`
	Detail      string `json:"detail"`
	Fingerprint string `json:"fingerprint,omitempty"`
	NotAfter    string `json:"not_after,omitempty"`
	RevisionID  uint   `json:"revision_id,omitempty"`
	Active      bool   `json:"active,omitempty"`
}

type TLSAutoRenewEntryDTO struct {
	Scope               string `json:"scope"` // "center" | "managed_domain"
	Domains             string `json:"domains"`
	Mode                string `json:"mode"`
	Issuer              string `json:"issuer"`
	ACMEEnv             string `json:"acme_env,omitempty"`
	NotAfter            string `json:"not_after"`
	DaysRemaining       *int   `json:"days_remaining"`
	AutoRenewEnabled    bool   `json:"auto_renew_enabled"`
	RenewBeforeDays     int    `json:"renew_before_days"`
	NextRenewDate       string `json:"next_renew_date"`
	RenewStatus         string `json:"renew_status"`
	LastRenewAttemptAt  string `json:"last_renew_attempt_at"`
	ConsecutiveFailures int    `json:"consecutive_failures"`
	LastError           string `json:"last_error"`
	CanConfigureRenew   bool   `json:"can_configure_renew"`
}

func tlsActionLabelZH(action, mode string) (label, status string) {
	switch action {
	case "tls_deploy_applied":
		switch mode {
		case "acme":
			return "ACME 证书申请 / 部署生效", "success"
		case "upload":
			return "上传自定义 PEM 部署生效", "success"
		case "self_signed":
			return "自签引导证书部署生效", "success"
		default:
			return "SSL 证书部署生效", "success"
		}
	case "tls_auto_renew_update":
		return "自动续期策略变更", "success"
	case "acme_dns_cleanup_failed":
		return "ACME TXT 清理告警", "warning"
	default:
		if strings.Contains(action, "fail") || strings.Contains(action, "rollback") || strings.Contains(action, "error") {
			return "SSL 申请 / 部署失败", "failed"
		}
		if strings.HasPrefix(action, "acme_") {
			return "ACME 证书申请 / 续期记录", "failed"
		}
		return "SSL 证书管理事件", "success"
	}
}

func (s *Server) handleGetTLSRecords(c *gin.Context) {
	cfg, err := s.tlsMgr.GetOrInitConfig()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "读取证书配置失败: " + err.Error()})
		return
	}
	revs := s.tlsMgr.ListRevisions()

	type timedRecord struct {
		ts  time.Time
		dto TLSApplicationRecordDTO
	}
	merged := make([]timedRecord, 0, len(revs)+32)
	revByFP := make(map[string]model.CenterTLSRevision, len(revs))

	for _, rev := range revs {
		shortFP := rev.FingerprintSHA256
		if len(shortFP) > 16 {
			shortFP = shortFP[:16]
		}
		revByFP[shortFP] = rev
		lbl, st := tlsActionLabelZH("tls_deploy_applied", rev.Mode)
		merged = append(merged, timedRecord{
			ts: rev.CreatedAt,
			dto: TLSApplicationRecordDTO{
				ID:          fmt.Sprintf("rev-%d", rev.ID),
				Time:        rev.CreatedAt.Local().Format("2006-01-02 15:04:05"),
				Action:      "tls_revision",
				ActionLabel: lbl,
				Mode:        rev.Mode,
				Domains:     rev.Domains,
				Issuer:      rev.Issuer,
				Status:      st,
				Actor:       "system",
				Detail:      fmt.Sprintf("证书版本 #%d 已部署（到期 %s）", rev.ID, rev.NotAfter.Local().Format("2006-01-02")),
				Fingerprint: rev.FingerprintSHA256,
				NotAfter:    rev.NotAfter.Local().Format("2006-01-02"),
				RevisionID:  rev.ID,
				Active:      rev.Active,
			},
		})
	}

	var auditLogs []model.AuditLog
	s.db.Where("action LIKE ? OR action LIKE ?", "tls_%", "acme_%").
		Order("created_at desc").Limit(100).Find(&auditLogs)
	for _, lg := range auditLogs {
		// Skip duplicate applied audit logs when we already emitted the exact revision row within 3 seconds
		if lg.Action == "tls_deploy_applied" {
			dup := false
			for i := range merged {
				if merged[i].dto.RevisionID > 0 {
					diff := lg.CreatedAt.Sub(merged[i].ts)
					if diff < 0 {
						diff = -diff
					}
					if diff <= 5*time.Second {
						merged[i].dto.Actor = lg.Actor
						merged[i].dto.Detail = lg.Detail
						dup = true
						break
					}
				}
			}
			if dup {
				continue
			}
		}
		lbl, st := tlsActionLabelZH(lg.Action, cfg.Mode)
		merged = append(merged, timedRecord{
			ts: lg.CreatedAt,
			dto: TLSApplicationRecordDTO{
				ID:          fmt.Sprintf("audit-%d", lg.ID),
				Time:        lg.CreatedAt.Local().Format("2006-01-02 15:04:05"),
				Action:      lg.Action,
				ActionLabel: lbl,
				Mode:        cfg.Mode,
				Domains:     lg.Target,
				Issuer:      "-",
				Status:      st,
				Actor:       lg.Actor,
				Detail:      lg.Detail,
			},
		})
	}

	sort.Slice(merged, func(i, j int) bool {
		return merged[i].ts.After(merged[j].ts)
	})
	records := make([]TLSApplicationRecordDTO, 0, len(merged))
	for _, m := range merged {
		records = append(records, m.dto)
	}

	// Build Auto-Renewal Table entries (Center TLS + Managed Domains SSL monitoring)
	autoRenewList := make([]TLSAutoRenewEntryDTO, 0, 8)
	now := time.Now()

	var centerDays *int
	centerNotAfter := ""
	nextRenewDate := "-"
	if cfg.NotAfter != nil && !cfg.NotAfter.IsZero() {
		centerNotAfter = cfg.NotAfter.Local().Format("2006-01-02 15:04")
		d := int(cfg.NotAfter.Sub(now).Hours() / 24)
		centerDays = &d
		if cfg.Mode == "acme" && cfg.AutoRenewEnabled {
			beforeDays := cfg.RenewBeforeDays
			if beforeDays <= 0 {
				beforeDays = 30
			}
			nr := cfg.NotAfter.AddDate(0, 0, -beforeDays)
			if nr.Before(now) {
				nextRenewDate = "待下次巡检立即续期（每 15 分钟）"
			} else {
				nextRenewDate = nr.Local().Format("2006-01-02")
			}
		}
	}
	lastAttempt := "-"
	if cfg.LastIssuedAt != nil && !cfg.LastIssuedAt.IsZero() {
		lastAttempt = cfg.LastIssuedAt.Local().Format("2006-01-02 15:04:05")
	} else if cfg.LastDeployedAt != nil && !cfg.LastDeployedAt.IsZero() {
		lastAttempt = cfg.LastDeployedAt.Local().Format("2006-01-02 15:04:05")
	}
	autoRenewList = append(autoRenewList, TLSAutoRenewEntryDTO{
		Scope:               "center",
		Domains:             defaultStr(cfg.Domains, cfg.Subject),
		Mode:                cfg.Mode,
		Issuer:              defaultStr(cfg.Issuer, "-"),
		ACMEEnv:             cfg.ACMEEnv,
		NotAfter:            centerNotAfter,
		DaysRemaining:       centerDays,
		AutoRenewEnabled:    cfg.Mode == "acme" && cfg.AutoRenewEnabled,
		RenewBeforeDays:     defaultInt(cfg.RenewBeforeDays, 30),
		NextRenewDate:       nextRenewDate,
		RenewStatus:         defaultStr(cfg.RenewStatus, "idle"),
		LastRenewAttemptAt:  lastAttempt,
		ConsecutiveFailures: cfg.ConsecutiveFailures,
		LastError:           cfg.LastError,
		CanConfigureRenew:   cfg.Mode == "acme",
	})

	var managedDomains []model.ManagedDomain
	s.db.Order("id asc").Find(&managedDomains)
	for _, dom := range managedDomains {
		if strings.TrimSpace(dom.DomainName) == "" {
			continue
		}
		var days *int
		expStr := "未探测"
		if dom.TLSExpiresAt != nil && !dom.TLSExpiresAt.IsZero() {
			expStr = dom.TLSExpiresAt.Local().Format("2006-01-02")
			d := int(dom.TLSExpiresAt.Sub(now).Hours() / 24)
			days = &d
		}
		// Check if covered by Center ACME cert
		coveredByCenter := cfg.Mode == "acme" && strings.Contains(strings.ToLower(cfg.Domains), strings.ToLower(dom.DomainName))
		autoRenewList = append(autoRenewList, TLSAutoRenewEntryDTO{
			Scope:              "managed_domain",
			Domains:            dom.DomainName,
			Mode:               "dns_monitor",
			Issuer:             defaultStr(dom.TLSIssuer, defaultStr(dom.Provider, "受管域名")),
			NotAfter:           expStr,
			DaysRemaining:      days,
			AutoRenewEnabled:   coveredByCenter && cfg.AutoRenewEnabled,
			RenewBeforeDays:    defaultInt(cfg.RenewBeforeDays, 30),
			NextRenewDate:      func() string { if coveredByCenter && cfg.AutoRenewEnabled { return nextRenewDate }; return "由目标主机/CDN 管理" }(),
			RenewStatus:        func() string { if coveredByCenter { return defaultStr(cfg.RenewStatus, "idle") }; return defaultStr(dom.TLSStatus, "monitor_only") }(),
			LastRenewAttemptAt: "-",
			LastError:          dom.TLSError,
			CanConfigureRenew:  false,
		})
	}

	c.JSON(http.StatusOK, gin.H{
		"application_records": records,
		"auto_renew_entries":  autoRenewList,
	})
}

func (s *Server) handleUpdateTLSAutoRenew(c *gin.Context) {
	user := c.MustGet("user").(*model.User)
	cfg, err := s.tlsMgr.GetOrInitConfig()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	var req struct {
		AutoRenewEnabled bool `json:"auto_renew_enabled"`
		RenewBeforeDays  int  `json:"renew_before_days"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "参数格式错误"})
		return
	}
	if cfg.Mode != "acme" && req.AutoRenewEnabled {
		c.JSON(http.StatusBadRequest, gin.H{"error": "仅 ACME DNS-01 模式支持开启自动续期"})
		return
	}
	beforeDays := req.RenewBeforeDays
	if beforeDays < 7 {
		beforeDays = 7
	}
	if beforeDays > 60 {
		beforeDays = 60
	}
	if err := s.db.Model(cfg).Updates(map[string]any{
		"auto_renew_enabled": req.AutoRenewEnabled,
		"renew_before_days":  beforeDays,
	}).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "更新自动续期策略失败: " + err.Error()})
		return
	}
	cfg.AutoRenewEnabled = req.AutoRenewEnabled
	cfg.RenewBeforeDays = beforeDays

	stateText := "关闭"
	if req.AutoRenewEnabled {
		stateText = fmt.Sprintf("开启（到期前 %d 天自动续期）", beforeDays)
	}
	s.db.Create(&model.AuditLog{
		Actor:    user.Username,
		Action:   "tls_auto_renew_update",
		Target:   cfg.Domains,
		ClientIP: s.clientIP(c),
		Detail:   fmt.Sprintf("中心端 SSL 证书自动续期策略更新为：%s", stateText),
	})

	c.JSON(http.StatusOK, gin.H{"ok": true, "config": cfg})
}
