package api

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"ops-monitor/server/internal/alert"
	"ops-monitor/server/internal/crypto"
	"ops-monitor/server/internal/dns"
	"ops-monitor/server/internal/model"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

// --- 1. Admin Contact (Bound Phone & Bound Email) Management ---

func (s *Server) handleUpdateContact(c *gin.Context) {
	user := c.MustGet("user").(*model.User)
	var req struct {
		CurrentPassword string `json:"current_password" binding:"required"`
		TOTPCode        string `json:"totp_code"`
		BoundPhone      string `json:"bound_phone"`
		BoundEmail      string `json:"bound_email"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请输入当前管理员密码后再保存联系方式"})
		return
	}
	if !crypto.CheckPassword(user.PasswordHash, req.CurrentPassword) {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "当前管理员密码错误"})
		return
	}
	if user.TOTPEnabled && !crypto.VerifyTOTP(user.TOTPSecret, strings.TrimSpace(req.TOTPCode)) {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "已开启 2FA，请输入正确的 6 位动态口令"})
		return
	}

	phone := strings.TrimSpace(req.BoundPhone)
	email := strings.TrimSpace(req.BoundEmail)
	if phone != "" && (len(phone) < 7 || len(phone) > 24) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "手机号格式无效"})
		return
	}
	if email != "" && (!strings.Contains(email, "@") || len(email) > 128) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "邮箱地址格式无效"})
		return
	}

	if err := s.db.Model(user).Updates(map[string]any{
		"bound_phone": phone,
		"bound_email": email,
	}).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "保存安全联系方式失败"})
		return
	}

	s.db.Create(&model.AuditLog{
		Actor:    user.Username,
		Action:   "contact_update",
		Target:   user.Username,
		ClientIP: s.clientIP(c),
		Detail:   fmt.Sprintf("更新安全绑定联系方式（手机=%v，邮箱=%v）", phone != "", email != ""),
	})

	c.JSON(http.StatusOK, gin.H{
		"bound_phone": phone,
		"bound_email": email,
	})
}

// --- 2. Real SMS Gateway Configuration & Live Test (Aliyun / Tencent / Webhook) ---

func (s *Server) getSMSGatewayConfig() (model.SMSGatewayConfig, bool) {
	var cfg model.SMSGatewayConfig
	if err := s.db.First(&cfg, 1).Error; err != nil {
		return model.SMSGatewayConfig{ID: 1, Provider: "aliyun"}, false
	}
	return cfg, true
}

func (s *Server) buildDecryptedSMSConfig(cfg model.SMSGatewayConfig) (alert.SMSConfig, error) {
	secret := ""
	if strings.TrimSpace(cfg.AccessKeySecretEnc) != "" {
		dec, err := crypto.DecryptAESGCM(s.cfg.EncryptKey, cfg.AccessKeySecretEnc)
		if err != nil {
			return alert.SMSConfig{}, fmt.Errorf("短信密钥解密失败: %w", err)
		}
		secret = dec
	}
	return alert.SMSConfig{
		Provider:        cfg.Provider,
		AccessKeyID:     cfg.AccessKeyID,
		AccessKeySecret: secret,
		SignName:        cfg.SignName,
		TemplateCode:    cfg.TemplateCode,
		TencentAppID:    cfg.TencentAppID,
		WebhookURL:      cfg.WebhookURL,
	}, nil
}

func (s *Server) handleGetSMSConfig(c *gin.Context) {
	cfg, _ := s.getSMSGatewayConfig()
	c.JSON(http.StatusOK, gin.H{
		"enabled":              cfg.Enabled,
		"provider":             defaultStr(cfg.Provider, "aliyun"),
		"access_key_id":        dns.MaskKey(cfg.AccessKeyID),
		"access_key_id_raw":    cfg.AccessKeyID,
		"has_secret":           strings.TrimSpace(cfg.AccessKeySecretEnc) != "",
		"sign_name":            cfg.SignName,
		"template_code":        cfg.TemplateCode,
		"tencent_app_id":       cfg.TencentAppID,
		"webhook_url":          cfg.WebhookURL,
		"updated_at":           cfg.UpdatedAt,
	})
}

func (s *Server) handleUpdateSMSConfig(c *gin.Context) {
	user := c.MustGet("user").(*model.User)
	var req struct {
		Enabled         bool   `json:"enabled"`
		Provider        string `json:"provider"`
		AccessKeyID     string `json:"access_key_id"`
		AccessKeySecret string `json:"access_key_secret"`
		SignName        string `json:"sign_name"`
		TemplateCode    string `json:"template_code"`
		TencentAppID    string `json:"tencent_app_id"`
		WebhookURL      string `json:"webhook_url"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请求参数错误"})
		return
	}

	prov := strings.ToLower(strings.TrimSpace(req.Provider))
	if prov == "" {
		prov = "aliyun"
	}
	if prov != "aliyun" && prov != "tencent" && prov != "webhook" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "不支持的短信厂商（支持 aliyun / tencent / webhook）"})
		return
	}

	if req.Enabled && strings.TrimSpace(user.BoundPhone) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请先在「系统设置 → 身份认证与 2FA」中绑定您的安全手机号，再开启短信网关开关（可先关闭开关保存密钥并测试发送），避免下次登录无法接收短信验证码"})
		return
	}

	var existing model.SMSGatewayConfig
	err := s.db.First(&existing, 1).Error
	isNew := err == gorm.ErrRecordNotFound
	if err != nil && !isNew {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "读取短信配置失败"})
		return
	}

	secretEnc := existing.AccessKeySecretEnc
	if strings.TrimSpace(req.AccessKeySecret) != "" {
		enc, encErr := crypto.EncryptAESGCM(s.cfg.EncryptKey, strings.TrimSpace(req.AccessKeySecret))
		if encErr != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "加密短信密钥失败"})
			return
		}
		secretEnc = enc
	}

	keyID := strings.TrimSpace(req.AccessKeyID)
	if keyID == "" || strings.Contains(keyID, "****") {
		keyID = existing.AccessKeyID
	}

	existing.ID = 1
	existing.Enabled = req.Enabled
	existing.Provider = prov
	existing.AccessKeyID = keyID
	existing.AccessKeySecretEnc = secretEnc
	existing.SignName = strings.TrimSpace(req.SignName)
	existing.TemplateCode = strings.TrimSpace(req.TemplateCode)
	existing.TencentAppID = strings.TrimSpace(req.TencentAppID)
	existing.WebhookURL = strings.TrimSpace(req.WebhookURL)
	existing.UpdatedAt = time.Now()

	if isNew {
		if err := s.db.Create(&existing).Error; err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "保存短信配置失败"})
			return
		}
	} else {
		if err := s.db.Save(&existing).Error; err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "更新短信配置失败"})
			return
		}
	}

	s.db.Create(&model.AuditLog{
		Actor:    user.Username,
		Action:   "sms_config_update",
		Target:   prov,
		ClientIP: s.clientIP(c),
		Detail:   fmt.Sprintf("更新短信网关配置（厂商=%s，启用=%v，签名=%s）", prov, req.Enabled, existing.SignName),
	})

	c.JSON(http.StatusOK, gin.H{
		"ok":         true,
		"enabled":    existing.Enabled,
		"provider":   existing.Provider,
		"has_secret": existing.AccessKeySecretEnc != "",
	})
}

func (s *Server) handleTestSMSConfig(c *gin.Context) {
	user := c.MustGet("user").(*model.User)
	var req struct {
		Phone           string `json:"phone" binding:"required"`
		Provider        string `json:"provider"`
		AccessKeyID     string `json:"access_key_id"`
		AccessKeySecret string `json:"access_key_secret"`
		SignName        string `json:"sign_name"`
		TemplateCode    string `json:"template_code"`
		TencentAppID    string `json:"tencent_app_id"`
		WebhookURL      string `json:"webhook_url"`
	}
	if err := c.ShouldBindJSON(&req); err != nil || strings.TrimSpace(req.Phone) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"ok": false, "error": "请输入测试接收手机号"})
		return
	}

	stored, _ := s.getSMSGatewayConfig()
	merged := stored
	if strings.TrimSpace(req.Provider) != "" {
		merged.Provider = strings.ToLower(strings.TrimSpace(req.Provider))
	}
	if k := strings.TrimSpace(req.AccessKeyID); k != "" && !strings.Contains(k, "****") {
		merged.AccessKeyID = k
	}
	if strings.TrimSpace(req.SignName) != "" {
		merged.SignName = strings.TrimSpace(req.SignName)
	}
	if strings.TrimSpace(req.TemplateCode) != "" {
		merged.TemplateCode = strings.TrimSpace(req.TemplateCode)
	}
	if strings.TrimSpace(req.TencentAppID) != "" {
		merged.TencentAppID = strings.TrimSpace(req.TencentAppID)
	}
	if strings.TrimSpace(req.WebhookURL) != "" {
		merged.WebhookURL = strings.TrimSpace(req.WebhookURL)
	}

	smsCfg, err := s.buildDecryptedSMSConfig(merged)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"ok": false, "error": err.Error()})
		return
	}
	if strings.TrimSpace(req.AccessKeySecret) != "" {
		smsCfg.AccessKeySecret = strings.TrimSpace(req.AccessKeySecret)
	}

	n, _ := rand.Int(rand.Reader, big.NewInt(900000))
	testCode := fmt.Sprintf("%06d", 100000+n.Int64())

	ctx, cancel := context.WithTimeout(c.Request.Context(), 15*time.Second)
	defer cancel()
	if err := alert.SendSMSCode(ctx, smsCfg, strings.TrimSpace(req.Phone), testCode); err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"ok": false, "error": err.Error()})
		return
	}

	masked := strings.TrimSpace(req.Phone)
	if len(masked) >= 7 {
		masked = masked[:3] + "****" + masked[len(masked)-4:]
	}
	s.db.Create(&model.AuditLog{
		Actor:    user.Username,
		Action:   "sms_test_send",
		Target:   masked,
		ClientIP: s.clientIP(c),
		Detail:   fmt.Sprintf("通过 %s 短信网关向 %s 发送测试验证码成功", smsCfg.Provider, masked),
	})

	c.JSON(http.StatusOK, gin.H{
		"ok":      true,
		"message": fmt.Sprintf("测试短信已通过 %s 真实发送至 %s，请注意查收", smsCfg.Provider, masked),
	})
}

// --- 3. GitHub Latest Release Version Checker (30-min in-memory cache) ---

type versionCheckCache struct {
	mu          sync.Mutex
	checkedAt   time.Time
	latestTag   string
	releaseURL  string
	releaseName string
	notes       string
	publishedAt string
	lastErr     string
}

var globalVersionCache = &versionCheckCache{}

func compareSemver(latest, current string) bool {
	parse := func(v string) [3]int {
		v = strings.TrimPrefix(strings.TrimSpace(v), "v")
		v = strings.SplitN(v, "-", 2)[0]
		parts := strings.Split(v, ".")
		var out [3]int
		for i := 0; i < 3 && i < len(parts); i++ {
			out[i], _ = strconv.Atoi(parts[i])
		}
		return out
	}
	l := parse(latest)
	c := parse(current)
	for i := 0; i < 3; i++ {
		if l[i] > c[i] {
			return true
		}
		if l[i] < c[i] {
			return false
		}
	}
	return false
}

func (s *Server) handleCheckLatestVersion(c *gin.Context) {
	currentVer := defaultStr(s.cfg.CenterVersion, "v0.1.5")
	force := c.Query("force") == "1"

	globalVersionCache.mu.Lock()
	defer globalVersionCache.mu.Unlock()

	if force || globalVersionCache.checkedAt.IsZero() || time.Since(globalVersionCache.checkedAt) > 30*time.Minute {
		ctx, cancel := context.WithTimeout(c.Request.Context(), 6*time.Second)
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.github.com/repos/futuresnail/aegisops/releases/latest", nil)
		req.Header.Set("User-Agent", "AegisOps-Center/"+currentVer)
		req.Header.Set("Accept", "application/vnd.github+json")
		client := &http.Client{Timeout: 6 * time.Second}
		resp, err := client.Do(req)
		globalVersionCache.checkedAt = time.Now()
		if err != nil {
			globalVersionCache.lastErr = "暂无法连接 GitHub 检查更新"
		} else {
			defer resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				raw, _ := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
				var rel struct {
					TagName     string `json:"tag_name"`
					Name        string `json:"name"`
					HTMLURL     string `json:"html_url"`
					Body        string `json:"body"`
					PublishedAt string `json:"published_at"`
				}
				if json.Unmarshal(raw, &rel) == nil && strings.TrimSpace(rel.TagName) != "" {
					globalVersionCache.latestTag = strings.TrimSpace(rel.TagName)
					globalVersionCache.releaseName = strings.TrimSpace(rel.Name)
					globalVersionCache.releaseURL = strings.TrimSpace(rel.HTMLURL)
					notes := strings.TrimSpace(rel.Body)
					if len([]rune(notes)) > 500 {
						notes = string([]rune(notes)[:500]) + "..."
					}
					globalVersionCache.notes = notes
					globalVersionCache.publishedAt = rel.PublishedAt
					globalVersionCache.lastErr = ""
				}
			} else {
				globalVersionCache.lastErr = fmt.Sprintf("GitHub Release 检查返回 HTTP %d", resp.StatusCode)
			}
		}
	}

	latest := globalVersionCache.latestTag
	hasUpdate := latest != "" && compareSemver(latest, currentVer)
	c.JSON(http.StatusOK, gin.H{
		"current_version": currentVer,
		"latest_version":  defaultStr(latest, currentVer),
		"has_update":      hasUpdate,
		"release_name":    globalVersionCache.releaseName,
		"release_url":     defaultStr(globalVersionCache.releaseURL, "https://github.com/futuresnail/aegisops/releases"),
		"release_notes":   globalVersionCache.notes,
		"published_at":    globalVersionCache.publishedAt,
		"checked_at":      globalVersionCache.checkedAt,
		"check_error":     globalVersionCache.lastErr,
	})
}
