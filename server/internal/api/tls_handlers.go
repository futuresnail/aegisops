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
