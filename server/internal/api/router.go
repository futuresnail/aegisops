package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"ops-monitor/server/internal/accessarchive"
	"ops-monitor/server/internal/acl"
	"ops-monitor/server/internal/alert"
	"ops-monitor/server/internal/config"
	"ops-monitor/server/internal/crypto"
	"ops-monitor/server/internal/model"
	"ops-monitor/server/internal/report"
	"ops-monitor/server/internal/scheduler"
	"ops-monitor/server/internal/sslcert"
	"ops-monitor/server/internal/ws"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/gorilla/websocket"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type loginBucket struct {
	count     int
	expiresAt time.Time
}

type captchaItem struct {
	code      string
	expiresAt time.Time
}

type smsCodeItem struct {
	code         string
	preAuthToken string
	phone        string
	authMethod   string
	attempts     int
	sentAt       time.Time
	expiresAt    time.Time
}

type totpVerifyItem struct {
	code       string
	channel    string
	target     string
	configHash string
	expiresAt  time.Time
}

type Server struct {
	cfg             *config.Config
	db              *gorm.DB
	hub             *ws.Hub
	alertEngine     *alert.Engine
	tlsMgr          *sslcert.Manager
	loginMu         sync.Mutex
	loginFails      map[string]loginBucket
	captchas        map[string]captchaItem
	smsCodes        map[string]smsCodeItem // keyed by username
	totpVerifyCodes map[string]totpVerifyItem
	wgDownloads     map[string]wgDownloadItem // in-memory burn-after-reading .conf download tokens (never persisted)
	otpDeliveryHook func(channel, target, code string) error
}

func NewServer(cfg *config.Config, db *gorm.DB, hub *ws.Hub, alertEngine *alert.Engine) *Server {
	scheduler.SetEncryptKey(cfg.EncryptKey)
	s := &Server{
		cfg:             cfg,
		db:              db,
		hub:             hub,
		alertEngine:     alertEngine,
		loginFails:      make(map[string]loginBucket),
		captchas:        make(map[string]captchaItem),
		smsCodes:        make(map[string]smsCodeItem),
		totpVerifyCodes: make(map[string]totpVerifyItem),
		wgDownloads:     make(map[string]wgDownloadItem),
	}
	s.tlsMgr = sslcert.NewManager(
		db, alertEngine, cfg.EncryptKey, cfg.SSLDir,
		cfg.PublicBaseURL, cfg.NginxReloadURL, cfg.NginxReloadToken, cfg.NginxVerifyAddr,
		s.buildProvider,
	)
	return s
}

func (s *Server) Router() *gin.Engine {
	r := gin.Default()
	r.Use(corsMiddleware())

	r.GET("/api/health", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"status": "ok", "time": time.Now()})
	})
	r.GET("/api/public/branding", s.handleGetPublicBranding)

	// Auth (3-layer: Server-verified Slide/Image Captcha + 2FA -> Fixed Bound Phone SMS OR Bound Email OTP)
	r.GET("/api/auth/captcha", s.handleGetCaptcha)
	r.POST("/api/auth/captcha/slide-challenge", s.handleSlideChallenge)
	r.POST("/api/auth/sms/send", s.handleSendLoginSMS)
	r.POST("/api/auth/otp/send", s.handleSendLoginSMS)
	r.POST("/api/auth/login", s.handleLogin)

	// Agent one-time registration (exchanges short-lived registration token for long-lived node credential)
	r.POST("/api/agent/register", s.handleAgentRegister)

	// Agent endpoints (authenticated by long-lived X-Node-Token / Authorization Bearer)
	agentGroup := r.Group("/api/agent", s.agentAuthMiddleware())
	{
		agentGroup.GET("/ws", s.handleAgentWS)
		agentGroup.GET("/poll", s.handleAgentPoll)
		agentGroup.POST("/ack", s.handleAgentAck)
		agentGroup.POST("/metrics", s.handleAgentMetrics)
		agentGroup.POST("/backup-report", s.handleAgentBackupReport)
		agentGroup.POST("/security-event", s.handleAgentSecurityEvent)
	}

	// Interactive SSH PTY WebSocket terminal (JWT + SSH credentials verified inside first WSS frame)
	r.GET("/api/nodes/:id/terminal/ws", s.handleNodeTerminalWS)

	// Authenticated UI API
	authGroup := r.Group("/api", s.jwtAuthMiddleware())
	{
		authGroup.GET("/auth/me", s.handleMe)
		authGroup.POST("/auth/totp/prepare", s.handlePrepareTOTP)
		authGroup.POST("/auth/totp/send-verify-code", s.handleSendTOTPVerifyCode)
		authGroup.POST("/auth/totp/enable", s.handleEnableTOTP)
		authGroup.POST("/auth/totp/disable", s.handleDisableTOTP)
		authGroup.POST("/auth/password/change", s.handleChangePassword)
		authGroup.PUT("/auth/otp-channel", s.handleUpdateOTPChannel)
		authGroup.PUT("/auth/contact", s.handleUpdateContact)
		authGroup.GET("/overview", s.handleOverview)
		authGroup.GET("/overview/access-flows", s.handleOverviewAccessFlows)
		authGroup.GET("/overview/access-logs", s.handleOverviewAccessLogs)
		authGroup.GET("/overview/access-archives", s.handleListAccessArchives)
		authGroup.POST("/overview/access-archives/compress", s.requireAdmin(), s.handleCompressAccessArchives)

		authGroup.GET("/nodes", s.handleListNodes)
		authGroup.GET("/nodes/self-host", s.handleGetSelfHostStatus)
		authGroup.POST("/nodes/enroll-self", s.requireAdmin(), s.handleEnrollSelfHost)
		authGroup.PUT("/nodes/reorder", s.requireAdmin(), s.handleReorderNodes)
		authGroup.POST("/nodes", s.requireAdmin(), s.handleCreateNode)
		authGroup.PUT("/nodes/:id", s.requireAdmin(), s.handleUpdateNode)
		authGroup.POST("/nodes/:id/ssh-install", s.requireAdmin(), s.handleSSHInstallNodeAgent)
		authGroup.POST("/nodes/:id/nginx-gate", s.requireAdmin(), s.handleToggleNginxGate)
		authGroup.POST("/nodes/:id/terminal/exec", s.requireAdmin(), s.handleExecNodeTerminal)
		authGroup.POST("/nodes/:id/fs/list", s.requireAdmin(), s.handleListNodeFS)
		authGroup.POST("/nodes/:id/rotate-token", s.requireAdmin(), s.handleRotateNodeToken)
		authGroup.POST("/nodes/:id/revoke-token", s.requireAdmin(), s.handleRevokeNodeToken)
		authGroup.PUT("/nodes/:id/protected-ports", s.requireAdmin(), s.handleUpdateNodeProtectedPorts)
		authGroup.PUT("/nodes/:id/firewall-mode", s.requireAdmin(), s.handleUpdateNodeFirewallMode)
		authGroup.DELETE("/nodes/:id", s.requireAdmin(), s.handleDeleteNode)
		authGroup.GET("/nodes/:id/metrics", s.handleNodeMetrics)

		authGroup.GET("/access/grants", s.handleListGrants)
		authGroup.GET("/access/deliveries", s.handleListDeliveries)
		authGroup.POST("/access/deliveries/:id/retry", s.requireWriteRole(), s.handleRetryDelivery)
		authGroup.POST("/access/grant-current-ip", s.requireWriteRole(), s.handleGrantCurrentIP)
		authGroup.POST("/access/fixed", s.requireAdmin(), s.handleCreateFixedGrant)
		authGroup.POST("/access/grants/:id/revoke", s.requireWriteRole(), s.handleRevokeGrant)

		authGroup.GET("/backups/storages", s.handleListBackupStorages)
		authGroup.POST("/backups/storages", s.requireAdmin(), s.handleCreateBackupStorage)
		authGroup.POST("/backups/storages/test", s.requireAdmin(), s.handleTestBackupStorageDraft)
		authGroup.POST("/backups/storages/test-action", s.requireAdmin(), s.handleManualTestBackupStorage)
		authGroup.PUT("/backups/storages/:id", s.requireAdmin(), s.handleUpdateBackupStorage)
		authGroup.DELETE("/backups/storages/:id", s.requireAdmin(), s.handleDeleteBackupStorage)
		authGroup.POST("/backups/storages/:id/test", s.requireAdmin(), s.handleTestBackupStorage)
		authGroup.POST("/backups/storages/:id/test-action", s.requireAdmin(), s.handleManualTestBackupStorage)
		authGroup.GET("/backups/jobs", s.handleListBackupJobs)
		authGroup.POST("/backups/jobs", s.requireAdmin(), s.handleCreateBackupJob)
		authGroup.PUT("/backups/jobs/:id", s.requireAdmin(), s.handleUpdateBackupJob)
		authGroup.DELETE("/backups/jobs/:id", s.requireAdmin(), s.handleDeleteBackupJob)
		authGroup.POST("/backups/jobs/:id/trigger", s.requireAdmin(), s.handleTriggerBackup)
		authGroup.GET("/backups/runs", s.handleListBackupRuns)

		authGroup.GET("/alerts/events", s.handleListAlertEvents)
		authGroup.POST("/alerts/events/:id/resolve", s.requireWriteRole(), s.handleResolveAlertEvent)
		authGroup.GET("/alerts/channels", s.handleListAlertChannels)
		authGroup.POST("/alerts/channels", s.requireAdmin(), s.handleCreateAlertChannel)
		authGroup.POST("/alerts/channels/:id/test", s.requireAdmin(), s.handleTestAlertChannel)
		authGroup.GET("/alerts/rules", s.handleListAlertRules)
		authGroup.POST("/alerts/rules", s.requireAdmin(), s.handleCreateAlertRule)

		authGroup.GET("/audit/logs", s.handleListAuditLogs)

		// Tickets 24-34: Network Protection (DNS Read-Only, TLS, Expiry, DDoS & Failover Drill)
		s.registerDNSRoutes(authGroup)

		// Email SMTP config & Daily automated PDF reports
		s.registerReportRoutes(authGroup)

		// Zero-Trust WireGuard Virtual NIC
		s.registerWGRoutes(r, authGroup)
		// One-time access invites (with SMTP email delivery & public self-service redeem)
		s.registerInviteRoutes(r, authGroup)
		// Center HTTPS/WSS SSL Certificate Management (Self-signed / Upload / ACME DNS-01)
		s.registerTLSRoutes(authGroup)
		// Center Upgrade Panel & Target Node Agent Rolling Upgrade
		s.registerUpgradeRoutes(authGroup)
		// Real database connectivity test (admin-only to prevent unauthenticated SSRF)
		authGroup.POST("/system/db/test-connection", s.requireAdmin(), s.handleTestDatabaseConnection)
		// White-label site name & custom logo customization (admin-only write)
		authGroup.PUT("/system/branding", s.requireAdmin(), s.handleUpdateBranding)
		// Real SMS Gateway configuration & live test (Aliyun / Tencent Cloud / Webhook)
		authGroup.GET("/system/sms", s.requireAdmin(), s.handleGetSMSConfig)
		authGroup.PUT("/system/sms", s.requireAdmin(), s.handleUpdateSMSConfig)
		authGroup.POST("/system/sms/test", s.requireAdmin(), s.handleTestSMSConfig)
		// GitHub latest release version check (cached 30 min)
		authGroup.GET("/system/version/check", s.handleCheckLatestVersion)
	}

	// Native zero-Docker distribution routes (safe to register unconditionally:
	// /deploy/install-agent.sh only exposes that single script, /downloads/:filename
	// only serves regular files inside DownloadsDir, and SPA fallback never matches
	// /api/, /downloads/, or /deploy/).
	s.registerNativeStaticRoutes(r)

	return r
}

func (s *Server) registerNativeStaticRoutes(r *gin.Engine) {
	if s.cfg == nil {
		return
	}

	if scriptPath := strings.TrimSpace(s.cfg.AgentScriptPath); scriptPath != "" {
		r.GET("/deploy/install-agent.sh", func(c *gin.Context) {
			info, err := os.Stat(scriptPath)
			if err != nil || info.IsDir() {
				c.JSON(http.StatusNotFound, gin.H{"error": "install-agent.sh not found"})
				return
			}
			c.Header("Content-Type", "text/x-shellscript; charset=utf-8")
			c.Header("Cache-Control", "no-store")
			c.File(scriptPath)
		})
	}

	if downloadsDir := strings.TrimSpace(s.cfg.DownloadsDir); downloadsDir != "" {
		absDownloads, err := filepath.Abs(downloadsDir)
		if err == nil {
			r.GET("/downloads/:filename", func(c *gin.Context) {
				name := filepath.Base(strings.TrimSpace(c.Param("filename")))
				if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\`) {
					c.JSON(http.StatusBadRequest, gin.H{"error": "invalid download filename"})
					return
				}
				target := filepath.Join(absDownloads, name)
				if !strings.HasPrefix(target, absDownloads+string(filepath.Separator)) {
					c.JSON(http.StatusForbidden, gin.H{"error": "forbidden path"})
					return
				}
				info, statErr := os.Stat(target)
				if statErr != nil || info.IsDir() {
					c.JSON(http.StatusNotFound, gin.H{"error": "artifact not found"})
					return
				}
				c.Header("X-Content-Type-Options", "nosniff")
				c.File(target)
			})
		}
	}

	if webDir := strings.TrimSpace(s.cfg.WebDistDir); webDir != "" {
		absWeb, err := filepath.Abs(webDir)
		if err == nil {
			if info, statErr := os.Stat(filepath.Join(absWeb, "index.html")); statErr == nil && !info.IsDir() {
				r.NoRoute(func(c *gin.Context) {
					reqPath := c.Request.URL.Path
					if strings.HasPrefix(reqPath, "/api/") || reqPath == "/api" ||
						strings.HasPrefix(reqPath, "/downloads/") || reqPath == "/downloads" ||
						strings.HasPrefix(reqPath, "/deploy/") || reqPath == "/deploy" {
						c.JSON(http.StatusNotFound, gin.H{"error": "not found"})
						return
					}
					if c.Request.Method != http.MethodGet && c.Request.Method != http.MethodHead {
						c.JSON(http.StatusNotFound, gin.H{"error": "not found"})
						return
					}
					cleanRel := strings.TrimPrefix(filepath.Clean("/"+reqPath), "/")
					if cleanRel != "" && cleanRel != "." {
						candidate := filepath.Join(absWeb, cleanRel)
						if strings.HasPrefix(candidate, absWeb+string(filepath.Separator)) {
							if st, err := os.Stat(candidate); err == nil && !st.IsDir() {
								c.File(candidate)
								return
							}
						}
					}
					c.Header("Cache-Control", "no-cache")
					c.File(filepath.Join(absWeb, "index.html"))
				})
			}
		}
	}
}

func corsMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Header("Access-Control-Allow-Origin", "*")
		c.Header("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
		c.Header("Access-Control-Allow-Headers", "Authorization, Content-Type, X-Node-Token")
		if c.Request.Method == http.MethodOptions {
			c.AbortWithStatus(http.StatusNoContent)
			return
		}
		c.Next()
	}
}

func (s *Server) isTrustedProxyIP(raw string) bool {
	ip := net.ParseIP(strings.TrimSpace(raw))
	if ip == nil {
		return false
	}
	spec := "127.0.0.1,::1"
	if s.cfg != nil && strings.TrimSpace(s.cfg.TrustedProxies) != "" {
		spec = s.cfg.TrustedProxies
	}
	for _, entry := range strings.Split(spec, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if strings.Contains(entry, "/") {
			if _, ipNet, err := net.ParseCIDR(entry); err == nil && ipNet.Contains(ip) {
				return true
			}
		} else if tip := net.ParseIP(entry); tip != nil && tip.Equal(ip) {
			return true
		}
	}
	return false
}

func (s *Server) clientIP(c *gin.Context) string {
	remote := strings.TrimSpace(c.RemoteIP())
	if s.isTrustedProxyIP(remote) {
		if ip := strings.TrimSpace(c.GetHeader("X-Real-IP")); net.ParseIP(ip) != nil {
			return ip
		}
		if xff := c.GetHeader("X-Forwarded-For"); xff != "" {
			parts := strings.Split(xff, ",")
			if ip := strings.TrimSpace(parts[0]); net.ParseIP(ip) != nil {
				return ip
			}
		}
	}
	if remote != "" {
		return remote
	}
	return c.ClientIP()
}

// resolveSelfServiceClientIP strictly rejects self-service IP grants/redemptions when an UNTRUSTED
// proxy carries X-Real-IP / X-Forwarded-For headers (preventing silently persisting the proxy's own IP
// as the user's IP), while still allowing direct non-proxied access and explicitly trusted proxies.
func (s *Server) resolveSelfServiceClientIP(c *gin.Context) (string, error) {
	remote := strings.TrimSpace(c.RemoteIP())
	hasProxyHeaders := strings.TrimSpace(c.GetHeader("X-Real-IP")) != "" || strings.TrimSpace(c.GetHeader("X-Forwarded-For")) != ""
	if hasProxyHeaders && !s.isTrustedProxyIP(remote) {
		return "", fmt.Errorf("检测到未受信任的反向代理 (%s) 携带转发头，为防止误将代理 IP 落库放行已拒绝；请在部署配置 OPS_TRUSTED_PROXIES 中显式加入可信代理 IP", remote)
	}
	ip := s.clientIP(c)
	if net.ParseIP(ip) == nil {
		return "", fmt.Errorf("无法识别有效的客户端来源 IP (%q)", ip)
	}
	return ip, nil
}

func (s *Server) jwtAuthMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		auth := c.GetHeader("Authorization")
		if !strings.HasPrefix(auth, "Bearer ") {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "missing token"})
			return
		}
		tokenStr := strings.TrimPrefix(auth, "Bearer ")
		tok, err := jwt.Parse(tokenStr, func(t *jwt.Token) (any, error) {
			return []byte(s.cfg.JWTSecret), nil
		})
		if err != nil || !tok.Valid {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "invalid token"})
			return
		}
		claims, ok := tok.Claims.(jwt.MapClaims)
		if !ok {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "invalid claims"})
			return
		}
		// Enforce that the token was issued ONLY after passing both 2FA and SMS verification
		mfaOK, _ := claims["mfa"].(bool)
		smsOK, _ := claims["sms"].(bool)
		if !mfaOK || !smsOK {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "incomplete multi-factor authentication"})
			return
		}
		userID := uint(claims["uid"].(float64))
		var user model.User
		if err := s.db.First(&user, userID).Error; err != nil || !user.Active {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "user inactive"})
			return
		}
		// Enforce TokenVersion so password changes immediately invalidate all previous sessions
		if tverRaw, ok := claims["tver"].(float64); ok {
			if int(tverRaw) != user.TokenVersion {
				c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "session invalidated, please login again"})
				return
			}
		} else if user.TokenVersion > 1 {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "session invalidated, please login again"})
			return
		}
		c.Set("user", &user)
		c.Next()
	}
}

func sha256Hex(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func (s *Server) agentAuthMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		token := strings.TrimSpace(c.GetHeader("X-Node-Token"))
		if token == "" {
			if auth := strings.TrimSpace(c.GetHeader("Authorization")); strings.HasPrefix(auth, "Bearer ") {
				token = strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
			}
		}
		if token == "" {
			token = strings.TrimSpace(c.Query("token"))
		}
		if token == "" {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "missing node credential"})
			return
		}
		tokenHash := sha256Hex(token)
		var node model.Node
		if err := s.db.Where("credential_revoked = ? AND (token_hash = ? OR (token != '' AND token = ?))", false, tokenHash, token).First(&node).Error; err != nil {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "invalid or revoked node credential"})
			return
		}
		c.Set("node", &node)
		c.Next()
	}
}

func (s *Server) requireAdmin() gin.HandlerFunc {
	return func(c *gin.Context) {
		user := c.MustGet("user").(*model.User)
		if user.Role != "admin" {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "需要管理员权限"})
			return
		}
		c.Next()
	}
}

func (s *Server) requireWriteRole() gin.HandlerFunc {
	return func(c *gin.Context) {
		user := c.MustGet("user").(*model.User)
		if user.Role == "readonly" {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "只读账号无写入权限"})
			return
		}
		c.Next()
	}
}

// handleSlideChallenge issues a one-time server challenge ID for the sliding puzzle captcha.
func (s *Server) handleSlideChallenge(c *gin.Context) {
	id := crypto.GenerateRandomToken(12)
	s.loginMu.Lock()
	s.captchas[id] = captchaItem{code: "SLIDE_OK", expiresAt: time.Now().Add(5 * time.Minute)}
	s.loginMu.Unlock()
	c.JSON(http.StatusOK, gin.H{"captcha_id": id})
}

func (s *Server) handleGetCaptcha(c *gin.Context) {
	const charset = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	raw := crypto.GenerateRandomToken(8)
	var b strings.Builder
	for i := 0; i < 4; i++ {
		b.WriteByte(charset[int(raw[i])%len(charset)])
	}
	code := b.String()
	id := crypto.GenerateRandomToken(12)

	s.loginMu.Lock()
	if len(s.captchas) > 5000 {
		now := time.Now()
		for k, v := range s.captchas {
			if now.After(v.expiresAt) {
				delete(s.captchas, k)
			}
		}
	}
	s.captchas[id] = captchaItem{code: code, expiresAt: time.Now().Add(5 * time.Minute)}
	s.loginMu.Unlock()

	svg := fmt.Sprintf(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 116 42"><rect width="116" height="42" fill="#0f172a"/><line x1="6" y1="10" x2="110" y2="32" stroke="#38bdf8" stroke-opacity="0.4"/><line x1="10" y1="34" x2="106" y2="9" stroke="#818cf8" stroke-opacity="0.4"/><text x="16" y="28" fill="#38bdf8" font-size="22" font-family="monospace" font-weight="700" letter-spacing="6">%s</text></svg>`, code)
	c.JSON(http.StatusOK, gin.H{"captcha_id": id, "svg": svg})
}

func (s *Server) handleSendLoginSMS(c *gin.Context) {
	ip := s.clientIP(c)
	now := time.Now()
	s.loginMu.Lock()
	bucket := s.loginFails[ip]
	if !bucket.expiresAt.IsZero() && now.After(bucket.expiresAt) {
		delete(s.loginFails, ip)
		bucket = loginBucket{}
	}
	s.loginMu.Unlock()
	if bucket.count >= 10 {
		c.JSON(http.StatusTooManyRequests, gin.H{"error": "验证失败次数过多，请 15 分钟后再试"})
		return
	}

	var req struct {
		Username    string `json:"username" binding:"required"`
		Password    string `json:"password" binding:"required"`
		CaptchaID   string `json:"captcha_id" binding:"required"`
		CaptchaCode string `json:"captcha_code" binding:"required"`
		TOTPCode    string `json:"totp_code"`
		Channel     string `json:"channel"` // optional override: sms or email; defaults to user.LoginOTPChannel
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "必须先完成账号密码与人机验证才能发送验证码"})
		return
	}

	// 1. Verify one-time Image Captcha
	s.loginMu.Lock()
	capItem, ok := s.captchas[req.CaptchaID]
	delete(s.captchas, req.CaptchaID)
	s.loginMu.Unlock()
	if !ok || now.After(capItem.expiresAt) || !strings.EqualFold(strings.TrimSpace(req.CaptchaCode), capItem.code) {
		s.recordLoginFail(ip, now)
		c.JSON(http.StatusBadRequest, gin.H{"error": "图形验证码无效或已过期"})
		return
	}

	// 2. Verify Username + Password
	var user model.User
	if err := s.db.Where("username = ? AND active = ?", req.Username, true).First(&user).Error; err != nil || !crypto.CheckPassword(user.PasswordHash, req.Password) {
		s.recordLoginFail(ip, now)
		c.JSON(http.StatusUnauthorized, gin.H{"error": "用户名或密码错误"})
		return
	}

	// 3. Verify TOTP 2FA BEFORE sending any SMS (blocks SMS bombing completely)
	if user.TOTPEnabled && !crypto.VerifyTOTP(user.TOTPSecret, req.TOTPCode) {
		s.recordLoginFail(ip, now)
		c.JSON(http.StatusUnauthorized, gin.H{"error": "2FA 动态口令无效，拒绝发送短信验证码"})
		return
	}

	// Check whether ANY OTP delivery channel (SMS Gateway, legacy AlertChannel SMS, or SMTP) has been initialized in DB
	var smsCount int64
	s.db.Model(&model.AlertChannel{}).Where("type = ? AND enabled = ?", "tencent_sms", true).Count(&smsCount)
	smsGatewayCfg, hasSMSGateway := s.getSMSGatewayConfig()
	smsGatewayEnabled := hasSMSGateway && smsGatewayCfg.Enabled
	var mailCfgCheck model.EmailReportConfig
	emailConfigured := s.db.First(&mailCfgCheck).Error == nil && strings.TrimSpace(mailCfgCheck.SMTPHost) != ""
	anyChannelInitialized := smsCount > 0 || smsGatewayEnabled || emailConfigured

	s.loginMu.Lock()
	if anyChannelInitialized {
		if prev, exists := s.smsCodes[user.Username]; exists && now.Sub(prev.sentAt) < 60*time.Second {
			s.loginMu.Unlock()
			c.JSON(http.StatusTooManyRequests, gin.H{"error": "验证码发送过于频繁，请 60 秒后重试"})
			return
		}
	}
	hexTok := crypto.GenerateRandomToken(4)
	var num uint32
	for i := 0; i < len(hexTok); i++ {
		num = num*16 + uint32(hexTok[i])
	}
	smsCode := fmt.Sprintf("%06d", 100000+(num%900000))
	preAuthToken := crypto.GenerateRandomToken(24)
	s.smsCodes[user.Username] = smsCodeItem{
		code:         smsCode,
		preAuthToken: preAuthToken,
		phone:        user.BoundPhone,
		sentAt:       now,
		expiresAt:    now.Add(5 * time.Minute),
	}
	s.loginMu.Unlock()

	channel := strings.ToLower(strings.TrimSpace(req.Channel))
	if channel != "sms" && channel != "email" {
		channel = defaultStr(user.LoginOTPChannel, "sms")
	}

	var maskedTarget string
	delivered := false
	channelConfigured := false
	bootstrapMode := false

	if channel == "email" {
		if emailConfigured {
			channelConfigured = true
			if strings.TrimSpace(user.BoundEmail) == "" {
				s.loginMu.Lock()
				delete(s.smsCodes, user.Username)
				s.loginMu.Unlock()
				c.JSON(http.StatusBadRequest, gin.H{"error": "账号尚未绑定安全邮箱，请先登录后在「系统设置 -> 身份认证与 2FA」中配置"})
				return
			}
			if pass, decErr := crypto.DecryptAESGCM(s.cfg.EncryptKey, mailCfgCheck.SMTPPassEnc); decErr == nil {
				siteName := "AegisOps 海滩云卫"
				var brand model.SiteBranding
				if err := s.db.First(&brand).Error; err == nil && strings.TrimSpace(brand.SiteName) != "" {
					siteName = strings.TrimSpace(brand.SiteName)
				}
				if sendErr := report.SendPDFEmail(report.SMTPSettings{
					Host:       mailCfgCheck.SMTPHost,
					Port:       mailCfgCheck.SMTPPort,
					User:       mailCfgCheck.SMTPUser,
					Pass:       pass,
					UseTLS:     mailCfgCheck.UseTLS,
					SenderName: siteName,
					Recipients: []string{user.BoundEmail},
				}, fmt.Sprintf("【%s】登录安全验证码", siteName), report.RenderOTPEmailHTML(siteName, smsCode, "安全登录身份验证", s.cfg.PublicBaseURL), "", nil); sendErr == nil {
					delivered = true
				}
			}
		} else if anyChannelInitialized && strings.TrimSpace(user.BoundEmail) == "" {
			s.loginMu.Lock()
			delete(s.smsCodes, user.Username)
			s.loginMu.Unlock()
			c.JSON(http.StatusBadRequest, gin.H{"error": "账号尚未绑定安全邮箱"})
			return
		}
		parts := strings.Split(user.BoundEmail, "@")
		if len(parts) == 2 && len(parts[0]) >= 2 {
			maskedTarget = parts[0][:2] + "***@" + parts[1]
		} else {
			maskedTarget = user.BoundEmail
		}
	} else {
		if smsGatewayEnabled {
			channelConfigured = true
			if strings.TrimSpace(user.BoundPhone) == "" {
				s.loginMu.Lock()
				delete(s.smsCodes, user.Username)
				s.loginMu.Unlock()
				c.JSON(http.StatusBadRequest, gin.H{"error": "账号尚未绑定安全手机号，请先通过邮箱通道或管理员协助在「系统设置 -> 身份认证与 2FA」中配置手机号"})
				return
			}
			if decCfg, decErr := s.buildDecryptedSMSConfig(smsGatewayCfg); decErr == nil {
				ctx, cancel := context.WithTimeout(c.Request.Context(), 12*time.Second)
				sendErr := alert.SendSMSCode(ctx, decCfg, user.BoundPhone, smsCode)
				cancel()
				if sendErr == nil {
					delivered = true
				}
			}
		} else {
			var smsCh model.AlertChannel
			if err := s.db.Where("type = ? AND enabled = ?", "tencent_sms", true).First(&smsCh).Error; err == nil {
				channelConfigured = true
				if strings.TrimSpace(user.BoundPhone) == "" {
					s.loginMu.Lock()
					delete(s.smsCodes, user.Username)
					s.loginMu.Unlock()
					c.JSON(http.StatusBadRequest, gin.H{"error": "账号尚未绑定安全手机号，请先在「系统设置 -> 身份认证与 2FA」中配置手机号"})
					return
				}
				if sendErr := s.alertEngine.SendToChannel(&smsCh, "P1", "AegisOps 登录验证码", fmt.Sprintf("验证码 %s，5分钟内有效", smsCode)); sendErr == nil {
					delivered = true
				}
			}
		}
		maskedTarget = user.BoundPhone
		if len(maskedTarget) >= 7 {
			maskedTarget = maskedTarget[:3] + "****" + maskedTarget[len(maskedTarget)-4:]
		}
	}

	bootstrapHint := ""
	authMethod := channel
	if user.TOTPEnabled {
		authMethod = "totp+" + channel
	}

	if !delivered {
		// Only allow local restricted bootstrap OTP file when system is genuinely uninitialized:
		// neither SMS nor SMTP channel has been configured AND admin has not yet bound TOTP 2FA.
		if channelConfigured || anyChannelInitialized || user.TOTPEnabled {
			s.loginMu.Lock()
			delete(s.smsCodes, user.Username)
			s.loginMu.Unlock()
			c.JSON(http.StatusBadGateway, gin.H{
				"error": "验证码通道投递失败（已配置通道或已启用 2FA 时禁止自动降级到本地引导码）。请检查短信/SMTP 配置；如误配导致无法登录，请在服务器终端执行 aops recover 恢复首登引导码",
			})
			return
		}
		bootstrapMode = true
		authMethod = "bootstrap_otp"
		if strings.TrimSpace(s.cfg.BootstrapOTPFile) == "" {
			s.loginMu.Lock()
			delete(s.smsCodes, user.Username)
			s.loginMu.Unlock()
			c.JSON(http.StatusInternalServerError, gin.H{"error": "未配置短信/邮箱网关，且未设置本地引导码文件路径，无法发送登录验证码"})
			return
		}
		if err := os.MkdirAll(filepath.Dir(s.cfg.BootstrapOTPFile), 0o700); err != nil {
			s.loginMu.Lock()
			delete(s.smsCodes, user.Username)
			s.loginMu.Unlock()
			c.JSON(http.StatusInternalServerError, gin.H{"error": "无法创建本地引导码目录，拒绝假报发送成功: " + err.Error()})
			return
		}
		if err := os.WriteFile(s.cfg.BootstrapOTPFile, []byte(smsCode+"\n"), 0o600); err != nil {
			s.loginMu.Lock()
			delete(s.smsCodes, user.Username)
			s.loginMu.Unlock()
			c.JSON(http.StatusInternalServerError, gin.H{"error": "写入本地引导码文件失败，拒绝假报发送成功: " + err.Error()})
			return
		}
		bootstrapHint = "尚未配置短信/邮箱网关，请在服务器终端执行 aops otp 获取 6 位首登验证码"
		maskedTarget = "命令获取 (aops otp)"
	}

	s.loginMu.Lock()
	if cur, ok := s.smsCodes[user.Username]; ok {
		cur.authMethod = authMethod
		s.smsCodes[user.Username] = cur
	}
	s.loginMu.Unlock()

	c.JSON(http.StatusOK, gin.H{
		"sent":               true,
		"channel":            channel,
		"bootstrap_mode":     bootstrapMode,
		"bootstrap_otp_hint": bootstrapHint,
		"masked_phone":       maskedTarget,
		"masked_target":      maskedTarget,
		"pre_auth_token":     preAuthToken,
	})
}

func (s *Server) handleLogin(c *gin.Context) {
	ip := s.clientIP(c)
	now := time.Now()
	s.loginMu.Lock()
	bucket := s.loginFails[ip]
	if !bucket.expiresAt.IsZero() && now.After(bucket.expiresAt) {
		delete(s.loginFails, ip)
		bucket = loginBucket{}
	}
	s.loginMu.Unlock()
	if bucket.count >= 10 {
		c.JSON(http.StatusTooManyRequests, gin.H{"error": "登录失败次数过多，请 15 分钟后再试"})
		return
	}

	var req struct {
		Username     string `json:"username" binding:"required"`
		PreAuthToken string `json:"pre_auth_token" binding:"required"`
		SMSCode      string `json:"sms_code"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "登录会话已过期，请返回重新完成拼图与 2FA 验证"})
		return
	}
	if strings.TrimSpace(req.SMSCode) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请输入 6 位验证码（首次未配置通道请在服务器执行 aops otp 获取）"})
		return
	}

	var user model.User
	if err := s.db.Where("username = ? AND active = ?", req.Username, true).First(&user).Error; err != nil {
		s.recordLoginFail(ip, now)
		c.JSON(http.StatusUnauthorized, gin.H{"error": "账号无效"})
		return
	}

	// Final Layer: Verify PreAuthToken (proving Password+Captcha+2FA passed) + SMS OTP
	s.loginMu.Lock()
	smsItem, smsOK := s.smsCodes[user.Username]
	if smsOK {
		if now.After(smsItem.expiresAt) || smsItem.attempts >= 5 || smsItem.preAuthToken != req.PreAuthToken {
			delete(s.smsCodes, user.Username)
			smsOK = false
		} else if smsItem.code != strings.TrimSpace(req.SMSCode) {
			smsItem.attempts++
			s.smsCodes[user.Username] = smsItem
			smsOK = false
		} else {
			delete(s.smsCodes, user.Username)
		}
	}
	s.loginMu.Unlock()
	if !smsOK {
		s.recordLoginFail(ip, now)
		c.JSON(http.StatusUnauthorized, gin.H{"error": "手机短信验证码错误或前置会话已过期"})
		return
	}

	s.loginMu.Lock()
	delete(s.loginFails, ip)
	s.loginMu.Unlock()
	if s.cfg.BootstrapOTPFile != "" {
		_ = os.Remove(s.cfg.BootstrapOTPFile)
	}

	authDesc := "人机验证 + 本地首次受限引导码（尚未配置 2FA 与短信/邮箱通道）"
	switch smsItem.authMethod {
	case "totp+sms":
		authDesc = "三层验证（人机拼图 + TOTP 2FA + 手机短信验证码）"
	case "totp+email":
		authDesc = "三层验证（人机拼图 + TOTP 2FA + 邮箱验证码）"
	case "sms":
		authDesc = "两层验证（人机拼图 + 手机短信验证码，未启用 2FA）"
	case "email":
		authDesc = "两层验证（人机拼图 + 邮箱验证码，未启用 2FA）"
	}

	s.db.Model(&user).Updates(map[string]any{"last_login_ip": ip, "last_login_at": &now})
	loginCity, _, _, _ := lookupIPGeo(ip)
	loginProto := "HTTPS / TLS"
	if xfProto := strings.TrimSpace(c.GetHeader("X-Forwarded-Proto")); xfProto != "" {
		loginProto = strings.ToUpper(xfProto)
	} else if c.Request.TLS == nil {
		loginProto = "HTTP"
	}
	loginChain := accessarchive.SynthesizeRouteChain(accessarchive.ChainContext{
		Action:       "login",
		ClientIP:     ip,
		SourceCity:   loginCity,
		TargetNode:   "海滩云卫中心端",
		Actor:        user.Username,
		Detail:       fmt.Sprintf("通过 %s 登录监控大盘成功 (method=%s)", authDesc, defaultStr(smsItem.authMethod, "bootstrap_otp")),
		RequestHost:  c.Request.Host,
		ForwardedFor: c.GetHeader("X-Forwarded-For"),
		Protocol:     loginProto,
		UserAgent:    c.GetHeader("User-Agent"),
	})
	loginChainGz, _, _ := accessarchive.EncodeRouteChain(loginChain)
	s.db.Create(&model.AuditLog{
		Actor:        user.Username,
		Action:       "login",
		Target:       "dashboard",
		ClientIP:     ip,
		Detail:       fmt.Sprintf("通过 %s 登录监控大盘成功 (method=%s)", authDesc, defaultStr(smsItem.authMethod, "bootstrap_otp")),
		AccessMethod: loginChain.Method,
		RouteChainGz: loginChainGz,
	})

	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"uid":  user.ID,
		"role": user.Role,
		"tver": user.TokenVersion,
		"mfa":  true,
		"sms":  true,
		"exp":  time.Now().Add(24 * time.Hour).Unix(),
	})
	signed, _ := tok.SignedString([]byte(s.cfg.JWTSecret))
	c.JSON(http.StatusOK, gin.H{
		"token":     signed,
		"user":      user,
		"client_ip": ip,
	})
}

func (s *Server) recordLoginFail(ip string, now time.Time) {
	s.loginMu.Lock()
	defer s.loginMu.Unlock()
	if len(s.loginFails) > 10000 {
		for k, v := range s.loginFails {
			if now.After(v.expiresAt) {
				delete(s.loginFails, k)
			}
		}
	}
	b := s.loginFails[ip]
	b.count++
	b.expiresAt = now.Add(15 * time.Minute)
	s.loginFails[ip] = b
}

func (s *Server) handleMe(c *gin.Context) {
	user := c.MustGet("user").(*model.User)
	// Never expose TOTP secret after it has been enabled
	resp := gin.H{
		"user":      user,
		"client_ip": s.clientIP(c),
	}
	if !user.TOTPEnabled {
		resp["totp_setup_secret"] = user.TOTPSecret
	}
	c.JSON(http.StatusOK, resp)
}

func (s *Server) handleUpdateOTPChannel(c *gin.Context) {
	user := c.MustGet("user").(*model.User)
	var req struct {
		Channel    string `json:"channel" binding:"required,oneof=sms email"`
		BoundEmail string `json:"bound_email"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "仅支持 sms 或 email"})
		return
	}
	updates := map[string]any{"login_otp_channel": req.Channel}
	if strings.TrimSpace(req.BoundEmail) != "" {
		updates["bound_email"] = strings.TrimSpace(req.BoundEmail)
	}
	s.db.Model(user).Updates(updates)
	// Invalidate any pending TOTP delivery proof when OTP channel or recipient changes
	s.loginMu.Lock()
	delete(s.totpVerifyCodes, user.Username)
	s.loginMu.Unlock()
	s.db.Create(&model.AuditLog{
		Actor:    user.Username,
		Action:   "otp_channel_switch",
		Target:   req.Channel,
		ClientIP: s.clientIP(c),
		Detail:   fmt.Sprintf("切换登录第 3 层验证码方式为 %s", req.Channel),
	})
	c.JSON(http.StatusOK, gin.H{"login_otp_channel": req.Channel})
}

func (s *Server) handlePrepareTOTP(c *gin.Context) {
	user := c.MustGet("user").(*model.User)
	if user.TOTPEnabled {
		c.JSON(http.StatusOK, gin.H{"already_enabled": true})
		return
	}
	secret := strings.TrimSpace(user.TOTPSecret)
	if secret == "" {
		secret = crypto.GenerateTOTPSecret()
		if err := s.db.Model(user).Update("totp_secret", secret).Error; err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "生成 2FA 密钥失败"})
			return
		}
		user.TOTPSecret = secret
	}
	otpauthURI := fmt.Sprintf("otpauth://totp/AegisOps:%s?secret=%s&issuer=AegisOps&digits=6&period=30", user.Username, secret)
	c.JSON(http.StatusOK, gin.H{
		"already_enabled": false,
		"secret":          secret,
		"otpauth_uri":     otpauthURI,
	})
}

func (s *Server) currentOTPDeliveryConfigHash(user *model.User, ch string) (string, string, error) {
	if ch == "email" {
		target := strings.TrimSpace(user.BoundEmail)
		if target == "" {
			return "", "", fmt.Errorf("当前账号未绑定收件邮箱，请先设置绑定邮箱")
		}
		var mailCfg model.EmailReportConfig
		if err := s.db.First(&mailCfg).Error; err != nil || strings.TrimSpace(mailCfg.SMTPHost) == "" || strings.TrimSpace(mailCfg.SMTPUser) == "" {
			return "", "", fmt.Errorf("请先配置完整的 SMTP 邮箱通道后再验证收码")
		}
		raw := fmt.Sprintf("email|%s|%s|%d|%s|%s|%v", target, mailCfg.SMTPHost, mailCfg.SMTPPort, mailCfg.SMTPUser, mailCfg.SMTPPassEnc, mailCfg.UseTLS)
		return target, sha256Hex(raw), nil
	}
	target := strings.TrimSpace(user.BoundPhone)
	if target == "" {
		return "", "", fmt.Errorf("当前账号未绑定安全手机号，请先配置或切换为邮箱通道")
	}
	if smsCfg, ok := s.getSMSGatewayConfig(); ok && smsCfg.Enabled {
		raw := fmt.Sprintf("sms_gw|%s|%s|%s|%s|%s|%s|%s|%s|%v",
			target, smsCfg.Provider, smsCfg.AccessKeyID, smsCfg.AccessKeySecretEnc,
			smsCfg.SignName, smsCfg.TemplateCode, smsCfg.TencentAppID, smsCfg.WebhookURL, smsCfg.Enabled)
		return target, sha256Hex(raw), nil
	}
	var smsCh model.AlertChannel
	if err := s.db.Where("type = ? AND enabled = ?", "tencent_sms", true).First(&smsCh).Error; err != nil {
		return "", "", fmt.Errorf("请先配置并启用短信网关通道，或切换登录验证码为邮箱通道")
	}
	raw := fmt.Sprintf("sms|%s|%d|%s|%v", target, smsCh.ID, smsCh.ConfigEnc, smsCh.Enabled)
	return target, sha256Hex(raw), nil
}

func (s *Server) handleSendTOTPVerifyCode(c *gin.Context) {
	user := c.MustGet("user").(*model.User)
	ch := strings.ToLower(strings.TrimSpace(user.LoginOTPChannel))
	if ch != "email" {
		ch = "sms"
	}
	target, cfgHash, cfgErr := s.currentOTPDeliveryConfigHash(user, ch)
	if cfgErr != nil {
		c.JSON(http.StatusPreconditionFailed, gin.H{"error": cfgErr.Error()})
		return
	}

	code := randomSixDigitPasscode()
	var sendErr error
	if ch == "email" {
		var mailCfg model.EmailReportConfig
		_ = s.db.First(&mailCfg).Error
		if s.otpDeliveryHook != nil {
			sendErr = s.otpDeliveryHook("email", target, code)
		} else {
			pass, decErr := crypto.DecryptAESGCM(s.cfg.EncryptKey, mailCfg.SMTPPassEnc)
			if decErr != nil {
				sendErr = fmt.Errorf("SMTP 授权码解密失败")
			} else {
				siteName := "AegisOps 海滩云卫"
				var brand model.SiteBranding
				if err := s.db.First(&brand).Error; err == nil && strings.TrimSpace(brand.SiteName) != "" {
					siteName = strings.TrimSpace(brand.SiteName)
				}
				sendErr = report.SendPDFEmail(report.SMTPSettings{
					Host: mailCfg.SMTPHost, Port: mailCfg.SMTPPort, User: mailCfg.SMTPUser,
					Pass: pass, UseTLS: mailCfg.UseTLS, SenderName: siteName, Recipients: []string{target},
				}, fmt.Sprintf("【%s】启用 2FA 前通道收码验证", siteName), report.RenderOTPEmailHTML(siteName, code, "2FA 绑定前邮箱通道核验", s.cfg.PublicBaseURL), "", nil)
			}
		}
	} else {
		if s.otpDeliveryHook != nil {
			sendErr = s.otpDeliveryHook("sms", target, code)
		} else if smsCfg, ok := s.getSMSGatewayConfig(); ok && smsCfg.Enabled {
			decCfg, decErr := s.buildDecryptedSMSConfig(smsCfg)
			if decErr != nil {
				sendErr = decErr
			} else {
				ctx, cancel := context.WithTimeout(c.Request.Context(), 15*time.Second)
				sendErr = alert.SendSMSCode(ctx, decCfg, target, code)
				cancel()
			}
		} else {
			var smsCh model.AlertChannel
			_ = s.db.Where("type = ? AND enabled = ?", "tencent_sms", true).First(&smsCh).Error
			sendErr = s.alertEngine.SendToChannel(&smsCh, "P1", "启用 2FA 通道验证", fmt.Sprintf("验证码 %s，5 分钟内有效", code))
		}
	}

	if sendErr != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": fmt.Sprintf("投递通道实际发送失败，禁止启用强制 2FA 以防锁死: %v", sendErr)})
		return
	}

	s.loginMu.Lock()
	s.totpVerifyCodes[user.Username] = totpVerifyItem{
		code:       code,
		channel:    ch,
		target:     target,
		configHash: cfgHash,
		expiresAt:  time.Now().Add(5 * time.Minute),
	}
	s.loginMu.Unlock()

	c.JSON(http.StatusOK, gin.H{
		"sent":    true,
		"channel": ch,
		"target":  maskContactSimple(target),
	})
}

func maskContactSimple(s string) string {
	s = strings.TrimSpace(s)
	if len(s) <= 4 {
		return "****"
	}
	return s[:2] + "****" + s[len(s)-2:]
}

func (s *Server) handleEnableTOTP(c *gin.Context) {
	user := c.MustGet("user").(*model.User)
	var req struct {
		Code         string `json:"code" binding:"required"`
		DeliveryCode string `json:"delivery_code"`
	}
	if err := c.ShouldBindJSON(&req); err != nil || !crypto.VerifyTOTP(user.TOTPSecret, strings.TrimSpace(req.Code)) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "2FA 动态验证码校验失败，请检查设备时间同步后重试"})
		return
	}
	// P0-5: Require real delivery proof bound to CURRENT channel, recipient, and SMTP/SMS config!
	ch := strings.ToLower(strings.TrimSpace(user.LoginOTPChannel))
	if ch != "email" {
		ch = "sms"
	}
	curTarget, curCfgHash, cfgErr := s.currentOTPDeliveryConfigHash(user, ch)
	if cfgErr != nil {
		c.JSON(http.StatusPreconditionFailed, gin.H{"error": cfgErr.Error()})
		return
	}

	s.loginMu.Lock()
	vItem, hasProof := s.totpVerifyCodes[user.Username]
	now := time.Now()
	proofOK := false
	if hasProof && !now.After(vItem.expiresAt) &&
		strings.TrimSpace(req.DeliveryCode) != "" &&
		strings.TrimSpace(req.DeliveryCode) == vItem.code &&
		vItem.channel == ch &&
		vItem.target == curTarget &&
		vItem.configHash == curCfgHash {
		proofOK = true
		delete(s.totpVerifyCodes, user.Username)
	}
	s.loginMu.Unlock()
	if !proofOK {
		c.JSON(http.StatusPreconditionFailed, gin.H{
			"error": "启用强制 2FA 前必须使用当前收件人与当前投递通道配置重新完成收码验证（收件人或通道配置变更后原验证码自动失效）",
		})
		return
	}

	recoveryCode := strings.ToUpper(crypto.GenerateRandomToken(8))
	if err := s.db.Model(user).Updates(map[string]any{
		"totp_enabled":       true,
		"totp_recovery_hash": sha256Hex(recoveryCode),
	}).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "持久化 2FA 绑定状态失败"})
		return
	}
	s.db.Create(&model.AuditLog{
		Actor:    user.Username,
		Action:   "totp_enable",
		Target:   user.Username,
		ClientIP: s.clientIP(c),
		Detail:   "账号已校验并正式绑定 TOTP 2FA（已签发一次性恢复码，审计已脱敏）",
	})
	c.JSON(http.StatusOK, gin.H{
		"status":        "enabled",
		"totp_enabled":  true,
		"recovery_code": recoveryCode,
	})
}

func (s *Server) handleDisableTOTP(c *gin.Context) {
	user := c.MustGet("user").(*model.User)
	if !user.TOTPEnabled {
		c.JSON(http.StatusOK, gin.H{"status": "disabled", "totp_enabled": false})
		return
	}
	var req struct {
		Password     string `json:"password" binding:"required"`
		Code         string `json:"code"`
		RecoveryCode string `json:"recovery_code"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "解绑 2FA 必须提供当前登录密码与 6 位动态口令（或恢复码）"})
		return
	}
	if !crypto.CheckPassword(user.PasswordHash, req.Password) {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "当前登录密码错误"})
		return
	}
	verified := false
	if strings.TrimSpace(req.Code) != "" && crypto.VerifyTOTP(user.TOTPSecret, strings.TrimSpace(req.Code)) {
		verified = true
	} else if strings.TrimSpace(req.RecoveryCode) != "" && user.TOTPRecoveryHash != "" &&
		sha256Hex(strings.ToUpper(strings.TrimSpace(req.RecoveryCode))) == user.TOTPRecoveryHash {
		verified = true
	}
	if !verified {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "2FA 动态口令或恢复码校验失败，拒绝解绑"})
		return
	}

	newSecret := crypto.GenerateTOTPSecret()
	if err := s.db.Model(user).Updates(map[string]any{
		"totp_enabled":       false,
		"totp_secret":        newSecret,
		"totp_recovery_hash": "",
	}).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "解绑 2FA 落库失败"})
		return
	}
	s.db.Create(&model.AuditLog{
		Actor:    user.Username,
		Action:   "totp_disable",
		Target:   user.Username,
		ClientIP: s.clientIP(c),
		Detail:   "账号通过密码与二次校验完成 2FA 受保护解绑并重置密钥（审计已脱敏）",
	})
	c.JSON(http.StatusOK, gin.H{"status": "disabled", "totp_enabled": false})
}

func (s *Server) handleChangePassword(c *gin.Context) {
	user := c.MustGet("user").(*model.User)
	var req struct {
		OldPassword string `json:"old_password" binding:"required"`
		NewPassword string `json:"new_password" binding:"required"`
		TOTPCode    string `json:"totp_code"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请提供当前密码与新密码"})
		return
	}
	if len(req.NewPassword) < 8 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "新密码长度不得少于 8 位"})
		return
	}
	if !crypto.CheckPassword(user.PasswordHash, req.OldPassword) {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "当前密码错误"})
		return
	}
	if user.TOTPEnabled && !crypto.VerifyTOTP(user.TOTPSecret, strings.TrimSpace(req.TOTPCode)) {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "已启用 2FA，修改密码必须提供有效的 6 位动态口令"})
		return
	}
	newHash, err := crypto.HashPassword(req.NewPassword)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "密码哈希生成失败"})
		return
	}
	nextVer := user.TokenVersion + 1
	if err := s.db.Model(user).Updates(map[string]any{
		"password_hash": newHash,
		"token_version": nextVer,
	}).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "保存新密码失败"})
		return
	}
	s.db.Create(&model.AuditLog{
		Actor:    user.Username,
		Action:   "password_change",
		Target:   user.Username,
		ClientIP: s.clientIP(c),
		Detail:   fmt.Sprintf("账号修改登录密码成功，会话版本升级至 v%d，旧会话已全部失效（密码已脱敏）", nextVer),
	})
	c.JSON(http.StatusOK, gin.H{"changed": true, "reauth_required": true, "token_version": nextVer})
}

func (s *Server) handleOverview(c *gin.Context) {
	var nodes []model.Node
	s.db.Find(&nodes)
	var onlineCount int
	var avgCPU, avgMem float64
	for _, n := range nodes {
		if n.Status == "online" {
			onlineCount++
		}
		avgCPU += n.CPUUsage
		avgMem += n.MemUsage
	}
	if len(nodes) > 0 {
		avgCPU /= float64(len(nodes))
		avgMem /= float64(len(nodes))
	}

	var activeGrants int64
	s.db.Model(&model.AccessGrant{}).Where("status = ?", "active").Count(&activeGrants)

	var totalBackups, healthyBackups int64
	s.db.Model(&model.BackupJob{}).Where("enabled = ?", true).Count(&totalBackups)
	s.db.Model(&model.BackupJob{}).Where("enabled = ? AND last_status = ?", true, "healthy").Count(&healthyBackups)

	var firingAlerts int64
	s.db.Model(&model.AlertEvent{}).Where("status = ?", "firing").Count(&firingAlerts)

	c.JSON(http.StatusOK, gin.H{
		"client_ip":       s.clientIP(c),
		"total_nodes":     len(nodes),
		"online_nodes":    onlineCount,
		"avg_cpu":         avgCPU,
		"avg_mem":         avgMem,
		"active_grants":   activeGrants,
		"total_backups":   totalBackups,
		"healthy_backups": healthyBackups,
		"firing_alerts":   firingAlerts,
	})
}

func (s *Server) handleListNodes(c *gin.Context) {
	var nodes []model.Node
	s.db.Order("sort_order asc, id asc").Find(&nodes)
	// Strip node tokens from list responses (tokens are only shown once at creation)
	for i := range nodes {
		nodes[i].Token = ""
	}
	c.JSON(http.StatusOK, nodes)
}

func (s *Server) handleReorderNodes(c *gin.Context) {
	var req struct {
		NodeIDs []uint `json:"node_ids" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil || len(req.NodeIDs) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请提供有效的节点排序列表"})
		return
	}
	err := s.db.Transaction(func(tx *gorm.DB) error {
		for idx, id := range req.NodeIDs {
			if err := tx.Model(&model.Node{}).Where("id = ?", id).Update("sort_order", idx+1).Error; err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "保存节点排序失败"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"status": "ok", "count": len(req.NodeIDs)})
}

func (s *Server) handleCreateNode(c *gin.Context) {
	var req struct {
		Name       string `json:"name" binding:"required"`
		Provider   string `json:"provider" binding:"required"`
		Region     string `json:"region"`
		RoleTag    string `json:"role_tag"`
		PublicIP   string `json:"public_ip"`
		PrivateIP  string `json:"private_ip"`
		SSHPort    int    `json:"ssh_port"`
		GitSSHPort int    `json:"git_ssh_port"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if req.SSHPort == 0 {
		req.SSHPort = 22
	}
	if req.GitSSHPort == 0 {
		req.GitSSHPort = 2222
	}
	node := model.Node{
		Name:              req.Name,
		Provider:          req.Provider,
		Region:            req.Region,
		RoleTag:           req.RoleTag,
		PublicIP:          req.PublicIP,
		PrivateIP:         req.PrivateIP,
		SSHPort:           req.SSHPort,
		GitSSHPort:        req.GitSSHPort,
		CredentialVersion: 1,
		CredentialRevoked: false,
		Status:            "pending",
	}
	if err := s.db.Create(&node).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "创建节点失败: " + err.Error()})
		return
	}
	rawRegToken, expiresAt, err := s.issueRegistrationToken(node.ID, 15*time.Minute)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "签发一次性注册凭据失败"})
		return
	}
	baseURL := strings.TrimRight(s.cfg.PublicBaseURL, "/")
	c.JSON(http.StatusCreated, gin.H{
		"node":                    node,
		"registration_expires_at": expiresAt.Format(time.RFC3339),
		"install_cmd": fmt.Sprintf(
			"curl -fsSL %s/deploy/install-agent.sh | sudo bash -s -- --server %s --register-token %s",
			baseURL, baseURL, rawRegToken,
		),
	})
}

func (s *Server) issueRegistrationToken(nodeID uint, ttl time.Duration) (string, time.Time, error) {
	now := time.Now()
	// Invalidate any previous unused registration tokens for this node
	s.db.Model(&model.NodeRegistrationToken{}).
		Where("node_id = ? AND used_at IS NULL", nodeID).
		Update("used_at", &now)

	rawToken := "reg_" + crypto.GenerateRandomToken(24)
	expiresAt := now.Add(ttl)
	rec := model.NodeRegistrationToken{
		NodeID:    nodeID,
		TokenHash: sha256Hex(rawToken),
		ExpiresAt: expiresAt,
	}
	if err := s.db.Create(&rec).Error; err != nil {
		return "", time.Time{}, err
	}
	return rawToken, expiresAt, nil
}

// handleAgentRegister atomically consumes a short-lived one-time registration token
// and exchanges it for a long-lived node credential stored only as SHA-256 hash on the server.
func (s *Server) handleAgentRegister(c *gin.Context) {
	var req struct {
		RegisterToken string `json:"register_token"`
		OSInfo        string `json:"os_info"`
		AgentVersion  string `json:"agent_version"`
	}
	_ = c.ShouldBindJSON(&req)
	rawToken := strings.TrimSpace(req.RegisterToken)
	if rawToken == "" {
		rawToken = strings.TrimSpace(c.GetHeader("X-Register-Token"))
	}
	if rawToken == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "missing register_token"})
		return
	}

	tokenHash := sha256Hex(rawToken)
	now := time.Now()
	var node model.Node
	var newCred string
	var newVersion int

	err := s.db.Transaction(func(tx *gorm.DB) error {
		var reg model.NodeRegistrationToken
		if err := tx.Where("token_hash = ?", tokenHash).First(&reg).Error; err != nil {
			return fmt.Errorf("invalid_token")
		}
		if reg.UsedAt != nil {
			return fmt.Errorf("already_used")
		}
		if now.After(reg.ExpiresAt) {
			return fmt.Errorf("expired")
		}
		// Atomic single-use update prevents concurrent replay race conditions
		res := tx.Model(&model.NodeRegistrationToken{}).
			Where("id = ? AND used_at IS NULL AND expires_at > ?", reg.ID, now).
			Update("used_at", &now)
		if res.Error != nil || res.RowsAffected != 1 {
			return fmt.Errorf("already_used")
		}

		if err := tx.First(&node, reg.NodeID).Error; err != nil {
			return fmt.Errorf("node_not_found")
		}
		newCred = "aegis_node_" + crypto.GenerateRandomToken(32)
		newVersion = node.CredentialVersion + 1
		updates := map[string]any{
			"token":              "",
			"token_hash":         sha256Hex(newCred),
			"credential_version": newVersion,
			"credential_revoked": false,
			"status":             "online",
			"last_seen_at":       &now,
		}
		if strings.TrimSpace(req.OSInfo) != "" {
			updates["os_info"] = req.OSInfo
		}
		if strings.TrimSpace(req.AgentVersion) != "" {
			updates["agent_version"] = req.AgentVersion
		}
		if err := tx.Model(&node).Updates(updates).Error; err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "注册凭据无效、已过期或已被核销 (" + err.Error() + ")"})
		return
	}

	s.db.Create(&model.AuditLog{
		Actor:    node.Name,
		Action:   "agent_register",
		Target:   node.Name,
		ClientIP: s.clientIP(c),
		Detail:   fmt.Sprintf("节点 %s 完成一次性注册凭据核销，已签发第 %d 版长期节点身份凭据", node.Name, newVersion),
	})

	c.JSON(http.StatusOK, gin.H{
		"node_id":            node.ID,
		"node_credential":    newCred,
		"credential_version": newVersion,
	})
}

func (s *Server) handleRotateNodeToken(c *gin.Context) {
	id, _ := strconv.Atoi(c.Param("id"))
	var node model.Node
	if err := s.db.First(&node, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "节点不存在"})
		return
	}
	user := c.MustGet("user").(*model.User)
	s.db.Model(&node).Updates(map[string]any{
		"token":              "",
		"token_hash":         "",
		"credential_revoked": true,
		"status":             "offline",
	})
	s.hub.Disconnect(node.ID)

	rawRegToken, expiresAt, err := s.issueRegistrationToken(node.ID, 15*time.Minute)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "签发轮换注册凭据失败"})
		return
	}
	s.db.Create(&model.AuditLog{
		Actor:    user.Username,
		Action:   "rotate_node_credential",
		Target:   node.Name,
		ClientIP: s.clientIP(c),
		Detail:   fmt.Sprintf("轮换节点 %s 身份凭据并断开旧连接，已签发 15 分钟一次性重注册凭据", node.Name),
	})
	baseURL := strings.TrimRight(s.cfg.PublicBaseURL, "/")
	c.JSON(http.StatusOK, gin.H{
		"node_id":                 node.ID,
		"registration_expires_at": expiresAt.Format(time.RFC3339),
		"install_cmd": fmt.Sprintf(
			"curl -fsSL %s/deploy/install-agent.sh | sudo bash -s -- --server %s --register-token %s",
			baseURL, baseURL, rawRegToken,
		),
	})
}

func (s *Server) handleRevokeNodeToken(c *gin.Context) {
	id, _ := strconv.Atoi(c.Param("id"))
	var node model.Node
	if err := s.db.First(&node, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "节点不存在"})
		return
	}
	user := c.MustGet("user").(*model.User)
	now := time.Now()
	s.db.Model(&node).Updates(map[string]any{
		"token":              "",
		"token_hash":         "",
		"credential_revoked": true,
		"status":             "offline",
	})
	s.db.Model(&model.NodeRegistrationToken{}).
		Where("node_id = ? AND used_at IS NULL", node.ID).
		Update("used_at", &now)
	s.hub.Disconnect(node.ID)

	s.db.Create(&model.AuditLog{
		Actor:    user.Username,
		Action:   "revoke_node_credential",
		Target:   node.Name,
		ClientIP: s.clientIP(c),
		Detail:   fmt.Sprintf("已吊销节点 %s 全部长期与待核销凭据并断开连接", node.Name),
	})
	c.JSON(http.StatusOK, gin.H{"revoked": true, "node_id": node.ID})
}

func (s *Server) handleDeleteNode(c *gin.Context) {
	id, _ := strconv.Atoi(c.Param("id"))
	s.hub.Disconnect(uint(id))
	s.db.Delete(&model.Node{}, id)
	c.JSON(http.StatusOK, gin.H{"deleted": id})
}

func (s *Server) handleNodeMetrics(c *gin.Context) {
	id, _ := strconv.Atoi(c.Param("id"))
	rangeParam := strings.ToLower(strings.TrimSpace(c.DefaultQuery("range", "1h")))

	var since time.Time
	var bucketSec int64
	now := time.Now()
	switch rangeParam {
	case "24h", "1d", "day":
		since = now.Add(-24 * time.Hour)
		bucketSec = 15 * 60 // ~96 buckets
	case "7d", "1w", "week":
		since = now.Add(-7 * 24 * time.Hour)
		bucketSec = 2 * 3600 // ~84 buckets
	case "30d", "1m", "month":
		since = now.Add(-30 * 24 * time.Hour)
		bucketSec = 8 * 3600 // ~90 buckets
	default:
		since = now.Add(-1 * time.Hour)
		bucketSec = 0 // raw points for 1h
	}

	if bucketSec == 0 {
		var metrics []model.NodeMetric
		s.db.Where("node_id = ? AND recorded_at >= ?", id, since).Order("recorded_at desc").Limit(120).Find(&metrics)
		if len(metrics) == 0 {
			// Fallback to latest 60 points if node recently went offline
			s.db.Where("node_id = ?", id).Order("recorded_at desc").Limit(60).Find(&metrics)
		}
		c.JSON(http.StatusOK, metrics)
		return
	}

	var raw []model.NodeMetric
	s.db.Where("node_id = ? AND recorded_at >= ?", id, since).Order("recorded_at asc").Find(&raw)
	if len(raw) == 0 {
		c.JSON(http.StatusOK, []model.NodeMetric{})
		return
	}

	// Downsample into fixed time buckets (averaging values) for fast, smooth 24h / 7d / 30d rendering
	type agg struct {
		nodeID uint
		ts     int64
		count  float64
		cpu    float64
		mem    float64
		disk   float64
		load1  float64
		netIn  float64
		netOut float64
	}
	buckets := make([]*agg, 0, 100)
	bucketMap := make(map[int64]*agg, 100)
	for _, m := range raw {
		bKey := (m.RecordedAt.Unix() / bucketSec) * bucketSec
		a, ok := bucketMap[bKey]
		if !ok {
			a = &agg{nodeID: m.NodeID, ts: bKey}
			bucketMap[bKey] = a
			buckets = append(buckets, a)
		}
		a.count++
		a.cpu += m.CPUUsage
		a.mem += m.MemUsage
		a.disk += m.DiskUsage
		a.load1 += m.Load1
		a.netIn += m.NetInKBps
		a.netOut += m.NetOutKBps
	}

	// Return newest-first to stay 100% compatible with existing clients
	out := make([]model.NodeMetric, 0, len(buckets))
	for i := len(buckets) - 1; i >= 0; i-- {
		a := buckets[i]
		out = append(out, model.NodeMetric{
			NodeID:     a.nodeID,
			CPUUsage:   a.cpu / a.count,
			MemUsage:   a.mem / a.count,
			DiskUsage:  a.disk / a.count,
			Load1:      a.load1 / a.count,
			NetInKBps:  a.netIn / a.count,
			NetOutKBps: a.netOut / a.count,
			RecordedAt: time.Unix(a.ts, 0),
		})
	}
	c.JSON(http.StatusOK, out)
}

func (s *Server) handleListGrants(c *gin.Context) {
	var grants []model.AccessGrant
	s.db.Order("created_at desc").Limit(100).Find(&grants)
	c.JSON(http.StatusOK, gin.H{
		"client_ip": s.clientIP(c),
		"grants":    grants,
	})
}

func (s *Server) handleUpdateNodeProtectedPorts(c *gin.Context) {
	id, _ := strconv.Atoi(c.Param("id"))
	var node model.Node
	if err := s.db.First(&node, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "节点不存在"})
		return
	}
	var req struct {
		Rules []acl.PortRule `json:"rules"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "无效的受保护端口配置: " + err.Error()})
		return
	}
	norm, err := acl.NormalizeRules(req.Rules)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if err := acl.ValidateProtectedPorts(norm); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	user := c.MustGet("user").(*model.User)
	if err := s.db.Model(&node).Update("protected_ports_json", acl.MarshalRulesJSON(norm)).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "保存节点受保护端口失败"})
		return
	}
	s.db.Create(&model.AuditLog{
		Actor:    user.Username,
		Action:   "update_protected_ports",
		Target:   node.Name,
		ClientIP: s.clientIP(c),
		Detail:   fmt.Sprintf("更新节点 %s 显式受保护端口规则 (%d 条)", node.Name, len(norm)),
	})
	ver, queued, _ := scheduler.SyncTargetNodesACL(s.db, s.hub, 0, fmt.Sprintf("%d", node.ID))
	c.JSON(http.StatusOK, gin.H{"node_id": node.ID, "protected_ports": norm, "policy_version": ver, "queued": queued > 0})
}

func (s *Server) handleUpdateNodeFirewallMode(c *gin.Context) {
	id, _ := strconv.Atoi(c.Param("id"))
	var node model.Node
	if err := s.db.First(&node, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "节点不存在"})
		return
	}
	var req struct {
		FirewallMode       string  `json:"firewall_mode" binding:"required"`
		FirewallOpenPorts  string  `json:"firewall_open_ports"`
		InterNodeMesh      *bool   `json:"inter_node_mesh"`
		InterNodeMeshPorts *string `json:"inter_node_mesh_ports"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请指定防火墙模式（monitor、partial 或 full）"})
		return
	}
	mode := strings.TrimSpace(req.FirewallMode)
	if mode != "monitor" && mode != "partial" && mode != "full" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "仅支持「只读监控 (monitor)」、「部分接管 (partial)」或「全部接管 (full)」模式"})
		return
	}
	if mode == "partial" || mode == "full" {
		var activeCount int64
		s.db.Model(&model.AccessGrant{}).Where("status = ?", "active").Count(&activeCount)
		if activeCount == 0 {
			c.JSON(http.StatusBadRequest, gin.H{"error": "请先在「访问授权中心」放行您当前的公网 IP，再开启防火墙接管模式，以防锁死 SSH 和宝塔面板"})
			return
		}
	}

	// Sanitize public open ports CSV for partial mode
	openPorts := strings.TrimSpace(req.FirewallOpenPorts)
	if openPorts == "" {
		openPorts = strings.TrimSpace(node.FirewallOpenPorts)
	}
	if openPorts == "" {
		openPorts = "80,443"
	}
	var cleaned []string
	seen := map[int]bool{}
	for _, part := range strings.Split(openPorts, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		p, err := strconv.Atoi(part)
		if err != nil || p < 1 || p > 65535 {
			c.JSON(http.StatusBadRequest, gin.H{"error": fmt.Sprintf("无效的公网开放端口号: %s（范围 1-65535）", part)})
			return
		}
		if !seen[p] {
			seen[p] = true
			cleaned = append(cleaned, strconv.Itoa(p))
		}
	}
	cleanOpenPorts := strings.Join(cleaned, ",")

	interNodeMesh := node.InterNodeMesh
	if req.InterNodeMesh != nil {
		interNodeMesh = *req.InterNodeMesh
	}
	interNodeMeshPorts := strings.TrimSpace(node.InterNodeMeshPorts)
	if req.InterNodeMeshPorts != nil {
		rawMeshPorts := strings.TrimSpace(*req.InterNodeMeshPorts)
		if rawMeshPorts == "" || rawMeshPorts == "*" || strings.EqualFold(rawMeshPorts, "all") || rawMeshPorts == "1-65535" {
			interNodeMeshPorts = ""
		} else {
			if _, allPorts, err := acl.ParsePortSpec(rawMeshPorts); err != nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": fmt.Sprintf("无效的节点互联端口范围: %v（示例: 3306,6379,8000-8099）", err)})
				return
			} else if allPorts {
				interNodeMeshPorts = ""
			} else {
				interNodeMeshPorts = rawMeshPorts
			}
		}
	}

	user := c.MustGet("user").(*model.User)
	if err := s.db.Model(&node).Updates(map[string]any{
		"firewall_mode":         mode,
		"firewall_open_ports":   cleanOpenPorts,
		"inter_node_mesh":       interNodeMesh,
		"inter_node_mesh_ports": interNodeMeshPorts,
	}).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "保存节点防火墙模式失败"})
		return
	}
	modeLabel := "只读监控（已恢复原宿主机防火墙备份）"
	if mode == "partial" {
		modeLabel = fmt.Sprintf("部分接管（对外开放端口: %s，其余端口默认拦截）", defaultStr(cleanOpenPorts, "无"))
	} else if mode == "full" {
		modeLabel = "全部接管（含 80/443 在内的全部 1-65535 端口默认拦截，仅白名单 IP 可访问）"
	}
	meshLabel := "关闭（节点间隔离，仅保障中心端 WSS 上传）"
	if interNodeMesh {
		if interNodeMeshPorts == "" {
			meshLabel = "开启（允许其他已纳管节点访问全部端口）"
		} else {
			meshLabel = fmt.Sprintf("开启（允许其他已纳管节点访问端口: %s）", interNodeMeshPorts)
		}
	}
	s.db.Create(&model.AuditLog{
		Actor:    user.Username,
		Action:   "update_firewall_mode",
		Target:   node.Name,
		ClientIP: s.clientIP(c),
		Detail:   fmt.Sprintf("切换节点 %s 防火墙模式为：%s；节点间互联：%s", node.Name, modeLabel, meshLabel),
	})
	ver, queued, _ := scheduler.SyncTargetNodesACL(s.db, s.hub, 0, fmt.Sprintf("%d", node.ID))
	c.JSON(http.StatusOK, gin.H{
		"node_id":               node.ID,
		"firewall_mode":         mode,
		"firewall_open_ports":   cleanOpenPorts,
		"inter_node_mesh":       interNodeMesh,
		"inter_node_mesh_ports": interNodeMeshPorts,
		"policy_version":        ver,
		"queued":                queued > 0,
	})
}

func (s *Server) handleListDeliveries(c *gin.Context) {
	var deliveries []model.NodeCommandDelivery
	q := s.db.Order("id desc").Limit(100)
	if gid := strings.TrimSpace(c.Query("grant_id")); gid != "" {
		q = q.Where("grant_id = ?", gid)
	}
	q.Find(&deliveries)
	c.JSON(http.StatusOK, deliveries)
}

func (s *Server) handleRetryDelivery(c *gin.Context) {
	id, _ := strconv.Atoi(c.Param("id"))
	var delivery model.NodeCommandDelivery
	if err := s.db.First(&delivery, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "下发记录不存在"})
		return
	}
	var node model.Node
	if err := s.db.First(&node, delivery.NodeID).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "目标节点不存在"})
		return
	}
	if delivery.CommandType == "run_backup" {
		if delivery.JobID == 0 {
			c.JSON(http.StatusBadRequest, gin.H{"error": "历史备份下发记录缺少 job_id，请从备份健康页重新触发"})
			return
		}
		var job model.BackupJob
		if err := s.db.First(&job, delivery.JobID).Error; err != nil {
			c.JSON(http.StatusNotFound, gin.H{"error": "关联备份任务不存在"})
			return
		}
		// Supersede the previous unacked poll entry so retry doesn't dispatch both old and new command IDs
		s.hub.AckPollCommand(delivery.NodeID, delivery.CommandID)
		sent, cmdID, st, derr := s.dispatchBackupJob(&job)
		if derr != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "写入备份下发记录失败，已中止发送: " + derr.Error()})
			return
		}
		c.JSON(http.StatusOK, gin.H{"retried": true, "command_type": "run_backup", "command_id": cmdID, "status": st, "queued_over_ws": sent, "node_id": node.ID})
		return
	}
	sent, cmdID := scheduler.SyncNodeACLForGrant(s.db, s.hub, &node, delivery.GrantID)
	if cmdID == "" {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "写入 ACL 重试下发记录失败，已中止发送"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"retried": true, "command_type": "sync_acl", "command_id": cmdID, "grant_id": delivery.GrantID, "queued_over_ws": sent, "node_id": node.ID})
}

func (s *Server) handleGrantCurrentIP(c *gin.Context) {
	user := c.MustGet("user").(*model.User)
	var req struct {
		Hours    int            `json:"hours" binding:"required,min=1,max=8760"`
		Services string         `json:"services"`
		Rules    []acl.PortRule `json:"rules"`
		NodeIDs  string         `json:"node_ids" binding:"required"` // "*" or "1,2"
		Note     string         `json:"note"`
		TOTPCode string         `json:"totp_code"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请求参数不完整或无效: " + err.Error()})
		return
	}

	// 1. Server-side TOTP verification if user has 2FA enabled (never trust frontend format check alone)
	if user.TOTPEnabled && !crypto.VerifyTOTP(user.TOTPSecret, strings.TrimSpace(req.TOTPCode)) {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "已启用 2FA，请提供有效的 6 位动态口令", "code": "totp_invalid"})
		return
	}

	// 2. Validate protocol/port rules (no cartesian product, no empty expansion)
	normRules, err := acl.NormalizeRules(req.Rules)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	// 3. Strictly enforce AccessPolicy BEFORE revoking any existing active grant!
	var policy model.AccessPolicy
	if err := s.db.Where("user_id = ? AND enabled = ?", user.ID, true).First(&policy).Error; err != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": "当前账号未分配有效的访问授权策略 (AccessPolicy)，拒绝放行"})
		return
	}
	if err := acl.ValidateGrantAgainstPolicy(&policy, req.NodeIDs, req.Services, normRules, req.Hours); err != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": err.Error()})
		return
	}

	// Self-service always binds strictly to trusted-proxy-verified client IP (rejects untrusted proxy headers!)
	targetIP, ipErr := s.resolveSelfServiceClientIP(c)
	if ipErr != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": ipErr.Error()})
		return
	}

	exp := time.Now().Add(time.Duration(req.Hours) * time.Hour)
	grant := model.AccessGrant{
		UserID:     user.ID,
		OwnerLabel: fmt.Sprintf("%s (动态放行)", user.DisplayName),
		GrantType:  "dynamic",
		IPAddress:  targetIP,
		NodeIDs:    strings.TrimSpace(req.NodeIDs),
		Services:   strings.TrimSpace(req.Services),
		RulesJSON:  acl.MarshalRulesJSON(normRules),
		Status:     "active",
		SyncStatus: "queued",
		Note:       req.Note,
		ExpiresAt:  &exp,
	}
	var oldNodeIDs []string
	if err := s.db.Transaction(func(tx *gorm.DB) error {
		var prevGrants []model.AccessGrant
		if err := tx.Where("user_id = ? AND grant_type = ? AND status = ?", user.ID, "dynamic", "active").Find(&prevGrants).Error; err != nil {
			return err
		}
		for _, pg := range prevGrants {
			oldNodeIDs = append(oldNodeIDs, pg.NodeIDs)
		}
		if err := tx.Model(&model.AccessGrant{}).
			Where("user_id = ? AND grant_type = ? AND status = ?", user.ID, "dynamic", "active").
			Update("status", "revoked").Error; err != nil {
			return err
		}
		if err := tx.Create(&grant).Error; err != nil {
			return err
		}
		return tx.Create(&model.AuditLog{
			Actor:    user.Username,
			Action:   "grant_ip",
			Target:   targetIP,
			ClientIP: targetIP,
			Detail:   fmt.Sprintf("动态放行 IP %s（节点: %s，服务: %s，规则数: %d，有效期: %d 小时）", targetIP, grant.NodeIDs, grant.Services, len(normRules), req.Hours),
		}).Error
	}); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "保存授权失败"})
		return
	}

	// P0-4: Push revoked snapshot to any previously authorized nodes that are NOT in the new target scope,
	// linked to grant.ID so if an old node is offline, grant.SyncStatus will NOT falsely report "applied"!
	if removedNodes := subtractNodeScopes(oldNodeIDs, grant.NodeIDs, s.db); removedNodes != "" {
		scheduler.SyncTargetNodesACL(s.db, s.hub, grant.ID, removedNodes)
	}

	ver, _, total := scheduler.SyncTargetNodesACL(s.db, s.hub, grant.ID, grant.NodeIDs)
	s.db.Model(&grant).Update("policy_version", ver)
	if total == 0 {
		s.db.Model(&grant).Update("sync_status", "pending")
	} else {
		scheduler.RecomputeGrantSyncStatus(s.db, grant.ID)
	}
	s.db.First(&grant, grant.ID)
	c.JSON(http.StatusCreated, grant)
}

func subtractNodeScopes(oldScopes []string, newScope string, db *gorm.DB) string {
	newScope = strings.TrimSpace(newScope)
	if newScope == "*" || len(oldScopes) == 0 {
		return ""
	}
	newSet := map[string]bool{}
	for _, p := range strings.Split(newScope, ",") {
		if v := strings.TrimSpace(p); v != "" {
			newSet[v] = true
		}
	}
	needAll := false
	oldSet := map[string]bool{}
	for _, sc := range oldScopes {
		sc = strings.TrimSpace(sc)
		if sc == "*" {
			needAll = true
			break
		}
		for _, p := range strings.Split(sc, ",") {
			if v := strings.TrimSpace(p); v != "" {
				oldSet[v] = true
			}
		}
	}
	if needAll && db != nil {
		var nodes []model.Node
		db.Select("id").Find(&nodes)
		for _, n := range nodes {
			oldSet[fmt.Sprintf("%d", n.ID)] = true
		}
	}
	var removed []string
	for id := range oldSet {
		if !newSet[id] {
			removed = append(removed, id)
		}
	}
	return strings.Join(removed, ",")
}

func (s *Server) handleCreateFixedGrant(c *gin.Context) {
	user := c.MustGet("user").(*model.User)
	var req struct {
		OwnerLabel string         `json:"owner_label" binding:"required"`
		GrantType  string         `json:"grant_type"` // fixed_jenkins, emergency, fixed_custom, manual_dynamic
		IPAddress  string         `json:"ip_address" binding:"required"`
		NodeIDs    string         `json:"node_ids"`
		Services   string         `json:"services"`
		Rules      []acl.PortRule `json:"rules"`
		Hours      int            `json:"hours"`
		Note       string         `json:"note"`
		TOTPCode   string         `json:"totp_code"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if user.TOTPEnabled && !crypto.VerifyTOTP(user.TOTPSecret, strings.TrimSpace(req.TOTPCode)) {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "已启用 2FA，创建固定/手动白名单必须提供有效的 6 位动态口令", "code": "totp_invalid"})
		return
	}
	ipStr, ipErr := normalizeGrantIPOrCIDR(req.IPAddress)
	if ipErr != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": ipErr.Error()})
		return
	}
	normRules, err := acl.NormalizeRules(req.Rules)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	gt := strings.TrimSpace(req.GrantType)
	if gt == "" {
		gt = "fixed_jenkins"
	}
	// Never share GrantType "dynamic" with admin's self-service dynamic grants
	if gt == "dynamic" || gt == "manual" {
		gt = "manual_dynamic"
	}
	if strings.TrimSpace(req.NodeIDs) == "" {
		req.NodeIDs = "*"
	}
	// Legacy Jenkins/rescue fixed grants default to SSH only if neither services nor rules provided (never expand!)
	if strings.TrimSpace(req.Services) == "" && len(normRules) == 0 {
		req.Services = "ssh"
	}

	var exp *time.Time
	if req.Hours > 0 {
		t := time.Now().Add(time.Duration(req.Hours) * time.Hour)
		exp = &t
	}

	grant := model.AccessGrant{
		UserID:     user.ID,
		OwnerLabel: req.OwnerLabel,
		GrantType:  gt,
		IPAddress:  ipStr,
		NodeIDs:    strings.TrimSpace(req.NodeIDs),
		Services:   strings.TrimSpace(req.Services),
		RulesJSON:  acl.MarshalRulesJSON(normRules),
		Status:     "active",
		SyncStatus: "queued",
		Note:       req.Note,
		ExpiresAt:  exp,
	}
	if err := s.db.Create(&grant).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "创建白名单失败"})
		return
	}
	grantCity, _, _, _ := lookupIPGeo(grant.IPAddress)
	grantChain := accessarchive.SynthesizeRouteChain(accessarchive.ChainContext{
		Action:       "grant_fixed_ip",
		ClientIP:     grant.IPAddress,
		SourceCity:   grantCity,
		TargetNode:   grant.NodeIDs,
		Actor:        user.Username,
		Detail:       fmt.Sprintf("添加白名单 %s (%s) 节点:%s 服务:%s 规则数:%d", grant.OwnerLabel, grant.IPAddress, grant.NodeIDs, grant.Services, len(normRules)),
		ForwardedFor: c.GetHeader("X-Forwarded-For"),
		UserAgent:    c.GetHeader("User-Agent"),
	})
	grantChainGz, _, _ := accessarchive.EncodeRouteChain(grantChain)
	s.db.Create(&model.AuditLog{
		Actor:        user.Username,
		Action:       "grant_fixed_ip",
		Target:       grant.IPAddress,
		ClientIP:     s.clientIP(c),
		Detail:       fmt.Sprintf("添加白名单 %s (%s) 节点:%s 服务:%s 规则数:%d", grant.OwnerLabel, grant.IPAddress, grant.NodeIDs, grant.Services, len(normRules)),
		AccessMethod: grantChain.Method,
		RouteChainGz: grantChainGz,
	})
	ver, _, total := scheduler.SyncTargetNodesACL(s.db, s.hub, grant.ID, grant.NodeIDs)
	s.db.Model(&grant).Update("policy_version", ver)
	if total == 0 {
		s.db.Model(&grant).Update("sync_status", "pending")
	} else {
		scheduler.RecomputeGrantSyncStatus(s.db, grant.ID)
	}
	s.db.First(&grant, grant.ID)
	c.JSON(http.StatusCreated, grant)
}

func (s *Server) handleRevokeGrant(c *gin.Context) {
	user := c.MustGet("user").(*model.User)
	id, _ := strconv.Atoi(c.Param("id"))
	var grant model.AccessGrant
	if err := s.db.First(&grant, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "记录不存在"})
		return
	}
	// Ownership boundary: non-admin can only revoke their own grants
	if user.Role != "admin" && grant.UserID != user.ID {
		c.JSON(http.StatusForbidden, gin.H{"error": "越权拒绝：仅管理员或授权本人可撤销该条放行记录"})
		return
	}
	if err := s.db.Model(&grant).Update("status", "revoked").Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "撤销授权失败"})
		return
	}
	s.db.Create(&model.AuditLog{
		Actor:    user.Username,
		Action:   "revoke_ip",
		Target:   grant.IPAddress,
		ClientIP: s.clientIP(c),
		Detail:   fmt.Sprintf("手动撤销放行: %s (%s)", grant.OwnerLabel, grant.IPAddress),
	})
	scheduler.SyncTargetNodesACL(s.db, s.hub, grant.ID, grant.NodeIDs)
	c.JSON(http.StatusOK, gin.H{"revoked": id})
}

func (s *Server) handleListBackupJobs(c *gin.Context) {
	var jobs []model.BackupJob
	s.db.Order("id asc").Find(&jobs)
	c.JSON(http.StatusOK, jobs)
}

func (s *Server) handleCreateBackupJob(c *gin.Context) {
	var req struct {
		NodeID            uint    `json:"node_id" binding:"required"`
		StorageID         *uint   `json:"storage_id"`
		Name              string  `json:"name" binding:"required"`
		BackupType        string  `json:"backup_type" binding:"required"`
		Target            string  `json:"target" binding:"required"`
		Compression       string  `json:"compression"`
		CompressionLevel  int     `json:"compression_level"`
		ExcludePatterns   string  `json:"exclude_patterns"`
		CronExpr          string  `json:"cron_expr"`
		ExpectedByHour    int     `json:"expected_by_hour"`
		LocalKeepDays     int     `json:"local_keep_days"`
		SizeDropThreshold float64 `json:"size_drop_threshold"`
		StorageProvider   string  `json:"storage_provider"`
		Bucket            string  `json:"bucket"`
		Endpoint          string  `json:"endpoint"`
		Region            string  `json:"region"`
		Prefix            string  `json:"prefix"`
		AccessKey         string  `json:"access_key"`
		SecretKey         string  `json:"secret_key"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	var (
		storageProvider   = defaultStr(req.StorageProvider, "tencent_cos")
		bucket            = strings.TrimSpace(req.Bucket)
		endpoint          = strings.TrimSpace(req.Endpoint)
		region            = strings.TrimSpace(req.Region)
		prefix            = strings.Trim(strings.TrimSpace(req.Prefix), "/")
		akEnc             string
		skEnc             string
		writeOnlyVerified bool
	)
	if req.StorageID != nil && *req.StorageID > 0 {
		var st model.BackupStorage
		if err := s.db.First(&st, *req.StorageID).Error; err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "所选对象存储不存在"})
			return
		}
		storageProvider = st.Provider
		bucket = st.Bucket
		endpoint = st.Endpoint
		region = st.Region
		if prefix == "" {
			prefix = st.Prefix
		}
		akEnc = st.AccessKeyEnc
		skEnc = st.SecretKeyEnc
		writeOnlyVerified = st.WriteOnlyVerified
	} else {
		if bucket == "" || endpoint == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "请选择已配置的对象存储，或手动填写 Bucket 与 Endpoint"})
			return
		}
		var err error
		akEnc, err = crypto.EncryptAESGCM(s.cfg.EncryptKey, req.AccessKey)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "密钥加密失败"})
			return
		}
		skEnc, err = crypto.EncryptAESGCM(s.cfg.EncryptKey, req.SecretKey)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "密钥加密失败"})
			return
		}
	}
	job := model.BackupJob{
		NodeID:            req.NodeID,
		StorageID:         req.StorageID,
		Name:              strings.TrimSpace(req.Name),
		BackupType:        strings.TrimSpace(req.BackupType),
		Target:            strings.TrimSpace(req.Target),
		Compression:       defaultStr(strings.TrimSpace(req.Compression), "tar.gz"),
		CompressionLevel:  defaultInt(req.CompressionLevel, 6),
		ExcludePatterns:   strings.TrimSpace(req.ExcludePatterns),
		CronExpr:          defaultStr(req.CronExpr, "0 3 * * *"),
		ExpectedByHour:    defaultInt(req.ExpectedByHour, 5),
		LocalKeepDays:     defaultInt(req.LocalKeepDays, 2),
		SizeDropThreshold: req.SizeDropThreshold,
		StorageProvider:   storageProvider,
		Bucket:            bucket,
		Endpoint:          endpoint,
		Region:            region,
		Prefix:            prefix,
		AccessKeyEnc:      akEnc,
		SecretKeyEnc:      skEnc,
		WriteOnlyVerified: writeOnlyVerified,
		Enabled:           true,
	}
	if job.SizeDropThreshold <= 0 {
		job.SizeDropThreshold = 30
	}
	s.db.Create(&job)
	c.JSON(http.StatusCreated, job)
}

func (s *Server) dispatchBackupJob(job *model.BackupJob) (bool, string, string, error) {
	bucket := job.Bucket
	endpoint := job.Endpoint
	region := job.Region
	prefix := job.Prefix
	akEnc := job.AccessKeyEnc
	skEnc := job.SecretKeyEnc
	if job.StorageID != nil && *job.StorageID > 0 {
		var st model.BackupStorage
		if err := s.db.First(&st, *job.StorageID).Error; err == nil {
			bucket = st.Bucket
			endpoint = st.Endpoint
			region = st.Region
			if strings.TrimSpace(prefix) == "" {
				prefix = st.Prefix
			}
			akEnc = st.AccessKeyEnc
			skEnc = st.SecretKeyEnc
		}
	}
	ak, _ := crypto.DecryptAESGCM(s.cfg.EncryptKey, akEnc)
	sk, _ := crypto.DecryptAESGCM(s.cfg.EncryptKey, skEnc)
	cmdID := fmt.Sprintf("bk-%d-%s", job.ID, crypto.GenerateRandomToken(6))

	var node model.Node
	_ = s.db.Select("name, public_ip").First(&node, job.NodeID).Error

	// Default storage directory prefix: <backup_server_ip>/<custom_prefix>
	cleanPrefix := strings.Trim(strings.TrimSpace(prefix), "/")
	nodeIP := strings.TrimSpace(node.PublicIP)
	if nodeIP != "" && cleanPrefix != nodeIP && !strings.HasPrefix(cleanPrefix, nodeIP+"/") {
		if cleanPrefix != "" {
			cleanPrefix = nodeIP + "/" + cleanPrefix
		} else {
			cleanPrefix = nodeIP
		}
	}
	prefix = cleanPrefix

	// P0-4: Insert DB delivery BEFORE sending to hub; if DB write fails, ABORT and NEVER send!
	delivery := model.NodeCommandDelivery{
		CommandID:   cmdID,
		CommandType: "run_backup",
		JobID:       job.ID,
		NodeID:      job.NodeID,
		NodeName:    node.Name,
		Status:      "queued",
		Message:     fmt.Sprintf("备份任务 %s 已下发，等待节点回执", job.Name),
	}
	if err := s.db.Create(&delivery).Error; err != nil {
		return false, "", "failed", err
	}

	sent := s.hub.SendToNode(job.NodeID, "run_backup", ws.BackupCommandPayload{
		CommandID:     cmdID,
		JobID:         job.ID,
		RunToken:      cmdID,
		Name:          job.Name,
		BackupType:       job.BackupType,
		Target:           job.Target,
		Compression:      defaultStr(strings.TrimSpace(job.Compression), "tar.gz"),
		CompressionLevel: defaultInt(job.CompressionLevel, 6),
		ExcludePatterns:  strings.TrimSpace(job.ExcludePatterns),
		LocalKeepDays:    job.LocalKeepDays,
		Bucket:        bucket,
		Endpoint:      endpoint,
		Region:        region,
		Prefix:        prefix,
		AccessKey:     ak,
		SecretKey:     sk,
	})
	st := "queued"
	if !sent {
		st = "offline"
		if delivery.ID > 0 {
			_ = s.db.Model(&model.NodeCommandDelivery{}).
				Where("id = ? AND acked_at IS NULL", delivery.ID).
				Updates(map[string]any{
					"status":  "offline",
					"message": fmt.Sprintf("节点离线，备份任务 %s 已进入 HTTPS 长轮询待下发队列", job.Name),
				}).Error
		}
	}
	return sent, cmdID, st, nil
}

func (s *Server) handleTriggerBackup(c *gin.Context) {
	user := c.MustGet("user").(*model.User)
	id, _ := strconv.Atoi(c.Param("id"))
	var job model.BackupJob
	if err := s.db.First(&job, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "备份任务不存在"})
		return
	}
	sent, cmdID, st, derr := s.dispatchBackupJob(&job)
	if derr != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "写入备份下发记录失败，已中止派发: " + derr.Error()})
		return
	}
	s.db.Create(&model.AuditLog{
		Actor:    user.Username,
		Action:   "backup_trigger",
		Target:   job.Name,
		ClientIP: s.clientIP(c),
		Detail:   fmt.Sprintf("手动触发备份任务 %s (command_id=%s, 状态=%s)", job.Name, cmdID, st),
	})
	c.JSON(http.StatusOK, gin.H{"dispatched": sent, "command_id": cmdID, "status": st})
}

func (s *Server) handleListBackupRuns(c *gin.Context) {
	var runs []model.BackupRun
	s.db.Order("started_at desc").Limit(100).Find(&runs)
	c.JSON(http.StatusOK, runs)
}

func (s *Server) handleListAlertEvents(c *gin.Context) {
	var events []model.AlertEvent
	s.db.Order("fired_at desc").Limit(100).Find(&events)
	c.JSON(http.StatusOK, events)
}

func (s *Server) handleResolveAlertEvent(c *gin.Context) {
	id, _ := strconv.Atoi(c.Param("id"))
	now := time.Now()
	s.db.Model(&model.AlertEvent{}).Where("id = ?", id).Updates(map[string]any{
		"status":      "resolved",
		"resolved_at": &now,
	})
	c.JSON(http.StatusOK, gin.H{"resolved": id})
}

func (s *Server) handleListAlertChannels(c *gin.Context) {
	var channels []model.AlertChannel
	s.db.Order("id asc").Find(&channels)
	c.JSON(http.StatusOK, channels)
}

func (s *Server) handleCreateAlertChannel(c *gin.Context) {
	var req struct {
		Name   string              `json:"name" binding:"required"`
		Type   string              `json:"type" binding:"required"`
		Config alert.ChannelConfig `json:"config" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	raw, _ := json.Marshal(req.Config)
	enc, _ := crypto.EncryptAESGCM(s.cfg.EncryptKey, string(raw))
	ch := model.AlertChannel{
		Name:      req.Name,
		Type:      req.Type,
		ConfigEnc: enc,
		Enabled:   true,
	}
	s.db.Create(&ch)
	c.JSON(http.StatusCreated, ch)
}

func (s *Server) handleTestAlertChannel(c *gin.Context) {
	id, _ := strconv.Atoi(c.Param("id"))
	var ch model.AlertChannel
	if err := s.db.First(&ch, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "通道不存在"})
		return
	}
	if err := s.alertEngine.SendToChannel(&ch, "P2", "监控大盘告警通道测试", "这是一条测试消息，说明该通知通道工作正常。"); err != nil {
		s.db.Model(&ch).Update("last_test_ok", false)
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		return
	}
	s.db.Model(&ch).Update("last_test_ok", true)
	c.JSON(http.StatusOK, gin.H{"status": "ok"})
}

func (s *Server) handleListAlertRules(c *gin.Context) {
	var rules []model.AlertRule
	s.db.Order("id asc").Find(&rules)
	c.JSON(http.StatusOK, rules)
}

func (s *Server) handleCreateAlertRule(c *gin.Context) {
	var rule model.AlertRule
	if err := c.ShouldBindJSON(&rule); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	s.db.Create(&rule)
	c.JSON(http.StatusCreated, rule)
}

func (s *Server) handleListAuditLogs(c *gin.Context) {
	var logs []model.AuditLog
	s.db.Order("created_at desc").Limit(200).Find(&logs)
	c.JSON(http.StatusOK, logs)
}

// --- Agent endpoints ---

var wsUpgrader = websocket.Upgrader{
	CheckOrigin: func(r *http.Request) bool { return true },
}

type agentMetricsPayload struct {
	BootID        string  `json:"boot_id"`
	Seq           uint64  `json:"seq"`
	RecordedAt    int64   `json:"recorded_at"` // optional Unix timestamp for offline buffered replay
	Hostname       string  `json:"hostname"`
	OSInfo         string  `json:"os_info"`
	AgentVersion   string  `json:"agent_version"`
	CPUCores       int     `json:"cpu_cores"`
	MemTotalMB     uint64  `json:"mem_total_mb"`
	DiskTotalGB    float64 `json:"disk_total_gb"`
	CPUUsage       float64 `json:"cpu_usage"`
	MemUsage      float64 `json:"mem_usage"`
	DiskUsage     float64 `json:"disk_usage"`
	Load1         float64 `json:"load_1"`
	NetInKBps     float64 `json:"net_in_kbps"`
	NetOutKBps    float64 `json:"net_out_kbps"`
	UptimeSeconds  uint64  `json:"uptime_seconds"`
	ServicesJSON   string  `json:"services_json"`
	NginxSitesJSON string  `json:"nginx_sites_json"`
}

func (s *Server) ingestNodeMetrics(node *model.Node, req agentMetricsPayload) error {
	now := time.Now()
	sampleTime := now
	if req.RecordedAt > 0 {
		sampleTime = time.Unix(req.RecordedAt, 0)
	}
	bootID := strings.TrimSpace(req.BootID)
	seq := req.Seq
	if bootID == "" {
		if seq > 0 {
			bootID = "default"
		} else {
			bootID = fmt.Sprintf("ts-%d", sampleTime.UnixNano())
		}
	}

	// Reload fresh node state for accurate out-of-order check
	var fresh model.Node
	if err := s.db.First(&fresh, node.ID).Error; err != nil {
		return err
	}
	isOlderSample := fresh.LastMetricAt != nil && sampleTime.Before(*fresh.LastMetricAt)

	if err := s.db.Transaction(func(tx *gorm.DB) error {
		// P1: DB-level concurrent idempotent deduplication on (node_id, boot_id, seq)
		if err := tx.Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "node_id"}, {Name: "boot_id"}, {Name: "seq"}},
			DoNothing: true,
		}).Create(&model.NodeMetric{
			NodeID:     node.ID,
			BootID:     bootID,
			Seq:        seq,
			CPUUsage:   req.CPUUsage,
			MemUsage:   req.MemUsage,
			DiskUsage:  req.DiskUsage,
			Load1:      req.Load1,
			NetInKBps:  req.NetInKBps,
			NetOutKBps: req.NetOutKBps,
			RecordedAt: sampleTime,
		}).Error; err != nil {
			return err
		}

		// Older buffered samples must NOT overwrite latest node online status or metrics!
		if !isOlderSample {
			// Use struct + Select so GORM always writes to exact model column names (net_in_k_bps / net_out_k_bps)
			updateCols := []string{"OSInfo", "AgentVersion", "Status", "CPUUsage", "MemUsage", "DiskUsage", "Load1", "NetInKBps", "NetOutKBps", "UptimeSeconds", "ServicesJSON", "LastSeenAt", "LastMetricAt"}
			updateObj := &model.Node{
				OSInfo:        req.OSInfo,
				AgentVersion:  req.AgentVersion,
				Status:        "online",
				CPUUsage:      req.CPUUsage,
				MemUsage:      req.MemUsage,
				DiskUsage:     req.DiskUsage,
				Load1:         req.Load1,
				NetInKBps:     req.NetInKBps,
				NetOutKBps:    req.NetOutKBps,
				UptimeSeconds: req.UptimeSeconds,
				ServicesJSON:  req.ServicesJSON,
				LastSeenAt:    &now,
				LastMetricAt:  &sampleTime,
			}
			if req.CPUCores > 0 {
				updateObj.CPUCores = req.CPUCores
				updateCols = append(updateCols, "CPUCores")
			}
			if req.MemTotalMB > 0 {
				updateObj.MemTotalMB = req.MemTotalMB
				updateCols = append(updateCols, "MemTotalMB")
			}
			if req.DiskTotalGB > 0 {
				updateObj.DiskTotalGB = req.DiskTotalGB
				updateCols = append(updateCols, "DiskTotalGB")
			}
			if hn := strings.TrimSpace(req.Hostname); hn != "" {
				updateObj.Hostname = hn
				updateCols = append(updateCols, "Hostname")
			}
			if ns := strings.TrimSpace(req.NginxSitesJSON); ns != "" {
				updateObj.NginxSitesJSON = ns
				updateCols = append(updateCols, "NginxSitesJSON")
			}
			if err := tx.Model(&model.Node{}).Where("id = ?", node.ID).
				Select(updateCols).
				Updates(updateObj).Error; err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return err
	}

	if !isOlderSample && req.DiskUsage >= 90 {
		s.alertEngine.Fire(node.ID, node.Name, "P1", "resource",
			fmt.Sprintf("磁盘空间告警: %s (%.1f%%)", node.Name, req.DiskUsage),
			fmt.Sprintf("服务器 %s 磁盘使用率已达 %.1f%%，请及时清理或扩容", node.Name, req.DiskUsage))
	}
	return nil
}

func parseCapabilitiesHeader(raw string) map[string]bool {
	caps := make(map[string]bool)
	for _, item := range strings.Split(strings.TrimSpace(raw), ",") {
		if k := strings.TrimSpace(item); k != "" {
			caps[k] = true
		}
	}
	return caps
}

func (s *Server) handleAgentWS(c *gin.Context) {
	node := c.MustGet("node").(*model.Node)
	// Always record negotiated capabilities (empty map for legacy agents without X-Agent-Capabilities)
	caps := parseCapabilitiesHeader(c.GetHeader("X-Agent-Capabilities"))
	respHeader := http.Header{}
	respHeader.Set("X-Center-Capabilities", "stream_metrics,port_rules,metrics_ack,pong_rtt")
	conn, err := wsUpgrader.Upgrade(c.Writer, c.Request, respHeader)
	if err != nil {
		return
	}
	client := s.hub.RegisterWithCaps(node.ID, conn, caps)
	now := time.Now()
	// Only count subsequent connections (after a prior heartbeat) as reconnects
	updates := map[string]any{
		"control_channel":   "ws",
		"control_connected": true,
		"last_heartbeat_at": &now,
	}
	if node.LastHeartbeatAt != nil {
		updates["reconnect_count"] = gorm.Expr("reconnect_count + 1")
	}
	s.db.Model(&model.Node{}).Where("id = ?", node.ID).Updates(updates)
	defer func() {
		s.hub.Unregister(node.ID, client)
		if !s.hub.IsConnected(node.ID) {
			s.db.Model(&model.Node{}).Where("id = ?", node.ID).Updates(map[string]any{
				"control_connected": false,
				"control_channel":   "offline",
			})
		}
	}()

	// Push full ACL calibration snapshot to this reconnecting node
	scheduler.SyncNodeACL(s.db, s.hub, node)

	for {
		_, raw, err := conn.ReadMessage()
		if err != nil {
			return
		}
		var msg ws.AgentMessage
		if err := json.Unmarshal(raw, &msg); err != nil {
			continue
		}
		hb := time.Now()
		s.db.Model(&model.Node{}).Where("id = ?", node.ID).Update("last_heartbeat_at", &hb)

		switch msg.Type {
		case "ack":
			var ack ws.CommandAckPayload
			if err := json.Unmarshal(msg.Payload, &ack); err == nil {
				if ack.CommandType == "run_backup" || ack.CommandType == "upgrade_agent" {
					s.hub.AckPollCommand(node.ID, ack.CommandID)
				}
				_ = scheduler.RecordCommandAck(s.db, node.ID, ack)
			}
		case "metrics":
			var m agentMetricsPayload
			if err := json.Unmarshal(msg.Payload, &m); err == nil {
				ingestErr := s.ingestNodeMetrics(node, m)
				ackPayload := map[string]any{
					"seq": m.Seq,
					"ok":  ingestErr == nil,
				}
				if ingestErr != nil {
					ackPayload["error"] = ingestErr.Error()
				}
				s.hub.SendLowPri(node.ID, "metrics_ack", ackPayload)
			}
		case "security_event":
			var ev struct {
				EventType string `json:"event_type"`
				Severity  string `json:"severity"`
				Title     string `json:"title"`
				Detail    string `json:"detail"`
				SourceIP  string `json:"source_ip"`
			}
			if err := json.Unmarshal(msg.Payload, &ev); err == nil && ev.Title != "" {
				s.db.Create(&model.AuditLog{
					Actor: node.Name, Action: ev.EventType, Target: node.PublicIP, ClientIP: ev.SourceIP, Detail: ev.Detail,
				})
				s.alertEngine.Fire(node.ID, node.Name, defaultStr(ev.Severity, "P2"), "security", ev.Title, ev.Detail)
			}
		case "nginx_gate_result":
			s.resolveNginxGateResult(node.ID, msg.Payload)
		case "terminal_output":
			s.resolveTerminalOutput(msg.Payload)
		case "ping":
			var p struct {
				SentUnixMs int64 `json:"sent_unix_ms"`
				RTTMs      int64 `json:"rtt_ms"`
			}
			_ = json.Unmarshal(msg.Payload, &p)
			if p.RTTMs > 0 && p.RTTMs < 60000 {
				s.db.Model(&model.Node{}).Where("id = ?", node.ID).Update("rtt_ms", p.RTTMs)
			}
			// Echo pong so Agent can measure true bidirectional round-trip RTT without clock skew
			s.hub.SendLowPri(node.ID, "pong", map[string]any{
				"sent_unix_ms": p.SentUnixMs,
			})
		}
	}
}

// handleAgentPoll provides HTTPS long-polling fallback when WSS is blocked or unavailable.
func (s *Server) handleAgentPoll(c *gin.Context) {
	node := c.MustGet("node").(*model.Node)
	s.hub.SetNodeCapabilities(node.ID, parseCapabilitiesHeader(c.GetHeader("X-Agent-Capabilities")))
	c.Header("X-Center-Capabilities", "stream_metrics,port_rules,metrics_ack,pong_rtt")

	waitSec, _ := strconv.Atoi(c.DefaultQuery("wait", "15"))
	if waitSec < 0 {
		waitSec = 0
	}
	if waitSec > 25 {
		waitSec = 25
	}
	now := time.Now()
	s.db.Model(&model.Node{}).Where("id = ?", node.ID).Updates(map[string]any{
		"control_channel":   "https_poll",
		"control_connected": true,
		"last_heartbeat_at": &now,
	})

	curVer := scheduler.CurrentPolicyVersion(s.db)
	if lastVerStr := strings.TrimSpace(c.Query("last_ver")); lastVerStr != "" {
		if lastVer, err := strconv.ParseInt(lastVerStr, 10, 64); err == nil && lastVer < curVer {
			// Trigger immediate ACL calibration on degraded long-poll if node is behind current policy version
			scheduler.SyncNodeACL(s.db, s.hub, node)
		}
	}

	cmds := s.hub.DrainPollCommandsCtx(c.Request.Context(), node.ID, time.Duration(waitSec)*time.Second)
	c.JSON(http.StatusOK, gin.H{"commands": cmds, "policy_version": curVer})
}

func (s *Server) handleAgentAck(c *gin.Context) {
	node := c.MustGet("node").(*model.Node)
	var ack ws.CommandAckPayload
	if err := c.ShouldBindJSON(&ack); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if ack.CommandType == "run_backup" || ack.CommandType == "upgrade_agent" {
		s.hub.AckPollCommand(node.ID, ack.CommandID)
	}
	if err := scheduler.RecordCommandAck(s.db, node.ID, ack); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) handleAgentMetrics(c *gin.Context) {
	node := c.MustGet("node").(*model.Node)
	var req agentMetricsPayload
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if err := s.ingestNodeMetrics(node, req); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "写入节点状态与指标失败: " + err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) handleAgentBackupReport(c *gin.Context) {
	node := c.MustGet("node").(*model.Node)
	var req struct {
		JobID           uint   `json:"job_id" binding:"required"`
		RunToken        string `json:"run_token"`
		Success         bool   `json:"success"`
		ObjectKey       string `json:"object_key"`
		SizeBytes       int64  `json:"size_bytes"`
		SHA256          string `json:"sha256"`
		DurationSeconds int    `json:"duration_seconds"`
		ErrorMessage    string `json:"error_message"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	var job model.BackupJob
	if err := s.db.Where("id = ? AND node_id = ?", req.JobID, node.ID).First(&job).Error; err != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": "job not found for authenticated node"})
		return
	}

	runToken := strings.TrimSpace(req.RunToken)
	// Idempotent replay check: if this (job_id, run_token) was already persisted, return 200 without duplicating!
	if runToken != "" {
		var existing model.BackupRun
		if err := s.db.Where("job_id = ? AND run_token = ?", job.ID, runToken).First(&existing).Error; err == nil {
			c.JSON(http.StatusOK, gin.H{"status": job.LastStatus, "idempotent_replay": true, "run_id": existing.ID})
			return
		}
	}

	// Calculate size delta compared to recent successful runs
	var prevRuns []model.BackupRun
	s.db.Where("job_id = ? AND status = ?", job.ID, "success").Order("started_at desc").Limit(7).Find(&prevRuns)
	var deltaPct float64
	if len(prevRuns) > 0 {
		var sum int64
		for _, r := range prevRuns {
			sum += r.SizeBytes
		}
		avg := float64(sum) / float64(len(prevRuns))
		if avg > 0 {
			deltaPct = ((float64(req.SizeBytes) - avg) / avg) * 100
		}
	}

	runStatus := "success"
	jobStatus := "healthy"
	if !req.Success {
		runStatus = "failed"
		jobStatus = "failed"
	} else if req.SizeBytes == 0 || (len(prevRuns) > 0 && -deltaPct > job.SizeDropThreshold) {
		runStatus = "size_anomaly"
		jobStatus = "size_anomaly"
	}

	now := time.Now()
	replayed := false
	txErr := s.db.Transaction(func(tx *gorm.DB) error {
		if runToken != "" {
			var dup model.BackupRun
			if err := tx.Where("job_id = ? AND run_token = ?", job.ID, runToken).First(&dup).Error; err == nil {
				replayed = true
				return nil
			}
		}
		run := model.BackupRun{
			JobID:           job.ID,
			RunToken:        runToken,
			NodeID:          node.ID,
			Status:          runStatus,
			ObjectKey:       req.ObjectKey,
			SizeBytes:       req.SizeBytes,
			SizeDeltaPct:    deltaPct,
			SHA256:          req.SHA256,
			DurationSeconds: req.DurationSeconds,
			ErrorMessage:    req.ErrorMessage,
			StartedAt:       now.Add(-time.Duration(req.DurationSeconds) * time.Second),
			FinishedAt:      now,
		}
		if err := tx.Create(&run).Error; err != nil {
			// Handle concurrent duplicate race on unique (job_id, run_token)
			if runToken != "" {
				var dup model.BackupRun
				if ferr := tx.Where("job_id = ? AND run_token = ?", job.ID, runToken).First(&dup).Error; ferr == nil {
					replayed = true
					return nil
				}
			}
			return err
		}
		return tx.Model(&job).Updates(map[string]any{
			"last_status":     jobStatus,
			"last_run_at":     &now,
			"last_size_bytes": req.SizeBytes,
		}).Error
	})
	if txErr != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "持久化备份执行记录失败: " + txErr.Error()})
		return
	}

	if !replayed {
		if runStatus == "failed" {
			s.alertEngine.Fire(node.ID, node.Name, "P1", "backup",
				fmt.Sprintf("备份失败: %s", job.Name),
				fmt.Sprintf("节点 %s 备份任务 %s 失败: %s", node.Name, job.Name, req.ErrorMessage))
		} else if runStatus == "size_anomaly" {
			s.alertEngine.Fire(node.ID, node.Name, "P1", "backup",
				fmt.Sprintf("备份体积异常骤降: %s", job.Name),
				fmt.Sprintf("节点 %s 本次备份大小 %d 字节，较近7次均值变化 %.1f%%，请排查是否导出空文件", node.Name, req.SizeBytes, deltaPct))
		}
	}
	c.JSON(http.StatusOK, gin.H{"status": jobStatus, "idempotent_replay": replayed})
}

func (s *Server) handleAgentSecurityEvent(c *gin.Context) {
	node := c.MustGet("node").(*model.Node)
	var req struct {
		EventType string `json:"event_type" binding:"required"` // ssh_login, file_tamper, high_cpu_process
		Severity  string `json:"severity"`                      // P1, P2
		Title     string `json:"title" binding:"required"`
		Detail    string `json:"detail"`
		SourceIP  string `json:"source_ip"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	sev := defaultStr(req.Severity, "P2")
	evtCity := ""
	if strings.TrimSpace(req.SourceIP) != "" {
		evtCity, _, _, _ = lookupIPGeo(req.SourceIP)
	}
	evtChain := accessarchive.SynthesizeRouteChain(accessarchive.ChainContext{
		Action:       req.EventType,
		ClientIP:     req.SourceIP,
		SourceCity:   evtCity,
		TargetNode:   node.Name,
		TargetIP:     node.PublicIP,
		Provider:     node.Provider,
		FirewallMode: node.FirewallMode,
		SSHPort:      node.SSHPort,
		Actor:        node.Name,
		Detail:       req.Detail,
	})
	evtChainGz, _, _ := accessarchive.EncodeRouteChain(evtChain)
	s.db.Create(&model.AuditLog{
		Actor:        node.Name,
		Action:       req.EventType,
		Target:       node.PublicIP,
		ClientIP:     req.SourceIP,
		Detail:       req.Detail,
		AccessMethod: evtChain.Method,
		RouteChainGz: evtChainGz,
	})
	if req.EventType != "firewall_drop" {
		s.alertEngine.Fire(node.ID, node.Name, sev, "security", req.Title, req.Detail)
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func defaultStr(v, fallback string) string {
	if strings.TrimSpace(v) == "" {
		return fallback
	}
	return v
}

func defaultInt(v, fallback int) int {
	if v <= 0 {
		return fallback
	}
	return v
}

// normalizeGrantIPOrCIDR validates a single IPv4/IPv6 address or a safe CIDR subnet
// (IPv4 /16-/32, IPv6 /48-/128) and returns its canonical string representation.
func normalizeGrantIPOrCIDR(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", fmt.Errorf("请输入来源 IP 或 CIDR 网段")
	}
	if strings.Contains(s, "/") {
		ip, ipNet, err := net.ParseCIDR(s)
		if err != nil || ip == nil || ipNet == nil {
			return "", fmt.Errorf("无效的 CIDR 网段格式（示例：39.157.102.0/24）")
		}
		ones, bits := ipNet.Mask.Size()
		if bits == 32 {
			if ones < 16 {
				return "", fmt.Errorf("安全限制：IPv4 网段范围过大（/%d），仅允许 /16 至 /32 网段（推荐 /24）", ones)
			}
			if ones == 32 {
				return ip.To4().String(), nil
			}
			return ipNet.String(), nil
		}
		if bits == 128 {
			if ones < 48 {
				return "", fmt.Errorf("安全限制：IPv6 网段范围过大（/%d），仅允许 /48 至 /128 网段", ones)
			}
			if ones == 128 {
				return ip.String(), nil
			}
			return ipNet.String(), nil
		}
		return "", fmt.Errorf("不支持的网段格式")
	}
	ip := net.ParseIP(s)
	if ip == nil {
		return "", fmt.Errorf("无效的来源 IP 地址（支持单 IP 或 CIDR 网段，如 39.157.102.0/24）")
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String(), nil
	}
	return ip.String(), nil
}
