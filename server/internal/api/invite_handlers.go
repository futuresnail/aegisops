package api

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"time"

	"ops-monitor/server/internal/acl"
	"ops-monitor/server/internal/crypto"
	"ops-monitor/server/internal/model"
	"ops-monitor/server/internal/report"
	"ops-monitor/server/internal/scheduler"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

func (s *Server) registerInviteRoutes(r *gin.Engine, authGroup *gin.RouterGroup) {
	authGroup.GET("/access/invites", s.handleListInvites)
	authGroup.POST("/access/invites", s.requireWriteRole(), s.handleCreateInvite)
	authGroup.POST("/access/invites/:id/revoke", s.requireWriteRole(), s.handleRevokeInvite)

	// Public self-service invite endpoints (no admin login required; validated by single-use passcode or personal 2FA)
	r.GET("/api/public/invites/:code", s.handleGetPublicInvite)
	r.POST("/api/public/invites/:code/setup-2fa", s.handleSetupInvite2FA)
	r.POST("/api/public/invites/:code/confirm-2fa", s.handleConfirmInvite2FA)
	r.POST("/api/public/invites/:code/redeem", s.handleRedeemInvite)
	r.POST("/api/public/invites/:code/revoke-grant", s.handleInviteeRevokeGrant)
}

func randomHexCode(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return "inv_" + hex.EncodeToString(b)
}

func randomSixDigitPasscode() string {
	n, err := rand.Int(rand.Reader, big.NewInt(900000))
	if err != nil {
		return "628491"
	}
	return fmt.Sprintf("%06d", 100000+n.Int64())
}

func (s *Server) resolveInviteNodeScopeLabel(scope string) string {
	if scope == "" || scope == "*" || scope == "全部节点" {
		return "全部受管服务器"
	}
	var targetNode model.Node
	if err := s.db.First(&targetNode, scope).Error; err == nil && targetNode.Name != "" {
		if targetNode.PublicIP != "" {
			return fmt.Sprintf("%s (%s)", targetNode.Name, targetNode.PublicIP)
		}
		return targetNode.Name
	}
	return scope
}

func (s *Server) resolveSiteName() string {
	siteName := "AegisOps 海滩云卫"
	var brand model.SiteBranding
	if err := s.db.First(&brand).Error; err == nil && strings.TrimSpace(brand.SiteName) != "" {
		siteName = strings.TrimSpace(brand.SiteName)
	}
	return siteName
}

func (s *Server) listActiveGrantsForInvite(invCode string) []model.AccessGrant {
	var grants []model.AccessGrant
	likePattern := "%" + invCode + "%"
	s.db.Where("status = ? AND grant_type = ? AND note LIKE ?", "active", "invite", likePattern).
		Order("created_at desc").Limit(20).Find(&grants)
	return grants
}

func (s *Server) handleListInvites(c *gin.Context) {
	var invites []model.AccessInvite
	s.db.Order("created_at desc").Limit(50).Find(&invites)
	c.JSON(http.StatusOK, invites)
}

func (s *Server) handleCreateInvite(c *gin.Context) {
	user := c.MustGet("user").(*model.User)
	var req struct {
		InviteType   string `json:"invite_type"` // "one_time" | "long_term"
		InviteeName  string `json:"invitee_name" binding:"required"`
		InviteeEmail string `json:"invitee_email"`
		Services     string `json:"services"`
		GrantHours   int    `json:"grant_hours"`
		LinkMinutes  int    `json:"link_minutes"`
		LinkDays     int    `json:"link_days"`
		NodeScope    string `json:"node_scope"`
		BaseURL      string `json:"base_url"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请填写受邀人信息: " + err.Error()})
		return
	}

	inviteType := strings.TrimSpace(req.InviteType)
	if inviteType != "long_term" {
		inviteType = "one_time"
	}

	grantHours := defaultInt(req.GrantHours, 4)
	if grantHours < 1 || grantHours > 8760 {
		grantHours = 4
	}

	var linkExpiresAt time.Time
	if inviteType == "long_term" {
		days := req.LinkDays
		if days <= 0 {
			if req.LinkMinutes >= 1440 {
				days = req.LinkMinutes / 1440
			} else {
				days = 90
			}
		}
		if days < 1 {
			days = 1
		}
		if days > 365 {
			days = 365
		}
		linkExpiresAt = time.Now().Add(time.Duration(days) * 24 * time.Hour)
	} else {
		linkMinutes := defaultInt(req.LinkMinutes, 30)
		if linkMinutes < 5 || linkMinutes > 1440 {
			linkMinutes = 30
		}
		linkExpiresAt = time.Now().Add(time.Duration(linkMinutes) * time.Minute)
	}

	services := defaultStr(strings.TrimSpace(req.Services), "git,jenkins")
	scope := defaultStr(strings.TrimSpace(req.NodeScope), "*")

	// Enforce creator's AccessPolicy boundary on invite creation so non-admin cannot escalate via invites
	if user.Role != "admin" {
		var policy model.AccessPolicy
		if err := s.db.Where("user_id = ? AND enabled = ?", user.ID, true).First(&policy).Error; err != nil {
			c.JSON(http.StatusForbidden, gin.H{"error": "当前账号未分配有效访问策略 (AccessPolicy)，无法签发授权邀请"})
			return
		}
		if err := acl.ValidateGrantAgainstPolicy(&policy, scope, services, nil, grantHours); err != nil {
			c.JSON(http.StatusForbidden, gin.H{"error": "邀请权限超出创建人策略范围: " + err.Error()})
			return
		}
	}

	inv := model.AccessInvite{
		Code:          randomHexCode(8),
		InviteType:    inviteType,
		InviteeName:   strings.TrimSpace(req.InviteeName),
		InviteeEmail:  strings.TrimSpace(req.InviteeEmail),
		Passcode:      randomSixDigitPasscode(),
		NodeScope:     scope,
		Services:      services,
		GrantHours:    grantHours,
		LinkExpiresAt: linkExpiresAt,
		Status:        "pending",
		CreatorUserID: user.ID,
		CreatedBy:     user.Username,
	}

	var emailErr string
	if inv.InviteeEmail != "" {
		var mailCfg model.EmailReportConfig
		if err := s.db.First(&mailCfg).Error; err != nil || mailCfg.SMTPHost == "" || mailCfg.SMTPUser == "" {
			emailErr = "尚未配置 SMTP 邮箱网关，请在「系统设置 -> 短信与邮箱日报」中先保存 SMTP 配置"
		} else {
			pass, decErr := crypto.DecryptAESGCM(s.cfg.EncryptKey, mailCfg.SMTPPassEnc)
			if decErr != nil {
				emailErr = "SMTP 授权码解密失败"
			} else {
				baseURL := strings.TrimRight(strings.TrimSpace(req.BaseURL), "/")
				if baseURL == "" {
					baseURL = strings.TrimRight(strings.TrimSpace(s.cfg.PublicBaseURL), "/")
				}
				if baseURL == "" {
					baseURL = "https://ops.yourdomain.com"
				}
				siteName := s.resolveSiteName()
				nodeScopeText := s.resolveInviteNodeScopeLabel(inv.NodeScope)
				durationText := formatInviteDurationCN(inv.GrantHours)
				inviteURL := fmt.Sprintf("%s/?invite=%s", baseURL, inv.Code)
				subject := fmt.Sprintf("【%s 访问授权邀请】请核销您的临时访问权限（%s）", siteName, durationText)
				if inv.InviteType == "long_term" {
					subject = fmt.Sprintf("【%s 长期多 IP 授权通道】请绑定个人 2FA 启用自助放行", siteName)
				}
				body := report.RenderInviteEmailHTML(report.InviteEmailData{
					SiteName:      siteName,
					ConsoleURL:    baseURL,
					InviteType:    inv.InviteType,
					InviteeName:   inv.InviteeName,
					CreatedBy:     user.Username,
					NodeScopeText: nodeScopeText,
					ServicesText:  formatInviteServicesCN(inv.Services),
					DurationText:  durationText,
					ExpiresAtText: inv.LinkExpiresAt.Format("2006-01-02 15:04:05"),
					InviteURL:     inviteURL,
					Passcode:      inv.Passcode,
				})
				err := report.SendPDFEmail(report.SMTPSettings{
					Host:       mailCfg.SMTPHost,
					Port:       mailCfg.SMTPPort,
					User:       mailCfg.SMTPUser,
					Pass:       pass,
					UseTLS:     mailCfg.UseTLS,
					SenderName: siteName,
					Recipients: []string{inv.InviteeEmail},
				}, subject, body, "", nil)
				if err != nil {
					emailErr = err.Error()
				} else {
					inv.EmailSent = true
				}
			}
		}
	}

	if err := s.db.Create(&inv).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "保存邀请记录失败"})
		return
	}

	modeCN := "一次性邀请"
	if inv.InviteType == "long_term" {
		modeCN = "长期多IP(2FA)通道"
	}
	s.db.Create(&model.AuditLog{
		Actor:    user.Username,
		Action:   "grant_ip",
		Target:   defaultStr(inv.InviteeEmail, inv.InviteeName),
		ClientIP: s.clientIP(c),
		Detail:   fmt.Sprintf("创建%s %s（受邀人=%s 邮件已发=%v 服务=%s %dh）", modeCN, inv.Code, inv.InviteeName, inv.EmailSent, inv.Services, inv.GrantHours),
	})

	c.JSON(http.StatusOK, gin.H{
		"id":              inv.ID,
		"code":            inv.Code,
		"invite_type":     inv.InviteType,
		"invitee_name":    inv.InviteeName,
		"invitee_email":   inv.InviteeEmail,
		"email_sent":      inv.EmailSent,
		"passcode":        inv.Passcode,
		"totp_enabled":    inv.TOTPEnabled,
		"redeem_count":    inv.RedeemCount,
		"node_scope":      inv.NodeScope,
		"services":        inv.Services,
		"grant_hours":     inv.GrantHours,
		"link_expires_at": inv.LinkExpiresAt,
		"status":          inv.Status,
		"created_at":      inv.CreatedAt,
		"email_error":     emailErr,
	})
}

func (s *Server) handleRevokeInvite(c *gin.Context) {
	user := c.MustGet("user").(*model.User)
	id := c.Param("id")
	if err := s.db.Model(&model.AccessInvite{}).Where("id = ?", id).Update("status", "revoked").Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "作废邀请失败"})
		return
	}
	s.db.Create(&model.AuditLog{
		Actor:    user.Username,
		Action:   "revoke_ip",
		Target:   "invite:" + id,
		ClientIP: s.clientIP(c),
		Detail:   "手动作废授权邀请通道",
	})
	c.JSON(http.StatusOK, gin.H{"status": "revoked"})
}

func (s *Server) handleGetPublicInvite(c *gin.Context) {
	code := strings.TrimSpace(c.Param("code"))
	var inv model.AccessInvite
	if err := s.db.Where("code = ?", code).First(&inv).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "邀请链接不存在或已失效"})
		return
	}
	clientIP := s.clientIP(c)
	activeGrants := s.listActiveGrantsForInvite(inv.Code)
	grantDTOs := make([]gin.H, 0, len(activeGrants))
	for _, g := range activeGrants {
		grantDTOs = append(grantDTOs, gin.H{
			"id":         g.ID,
			"ip_address": g.IPAddress,
			"expires_at": g.ExpiresAt,
			"created_at": g.CreatedAt,
			"is_last":    g.ID == inv.LastGrantID,
		})
	}
	expired := time.Now().After(inv.LinkExpiresAt)
	inviteType := inv.InviteType
	if inviteType == "" {
		inviteType = "one_time"
	}
	c.JSON(http.StatusOK, gin.H{
		"code":             inv.Code,
		"invite_type":      inviteType,
		"invitee_name":     inv.InviteeName,
		"node_scope":       inv.NodeScope,
		"node_scope_label": s.resolveInviteNodeScopeLabel(inv.NodeScope),
		"services":         inv.Services,
		"services_label":   formatInviteServicesCN(inv.Services),
		"grant_hours":      inv.GrantHours,
		"duration_label":   formatInviteDurationCN(inv.GrantHours),
		"status":           inv.Status,
		"expired":          expired,
		"link_expires_at":  inv.LinkExpiresAt,
		"totp_enabled":     inv.TOTPEnabled,
		"last_grant_id":    inv.LastGrantID,
		"used_by_ip":       inv.UsedByIP,
		"redeem_count":     inv.RedeemCount,
		"client_ip":        clientIP,
		"active_grants":    grantDTOs,
	})
}

func (s *Server) handleSetupInvite2FA(c *gin.Context) {
	code := strings.TrimSpace(c.Param("code"))
	var req struct {
		Passcode string `json:"passcode" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请输入 6 位初始激活码"})
		return
	}
	var inv model.AccessInvite
	if err := s.db.Where("code = ?", code).First(&inv).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "邀请链接不存在"})
		return
	}
	if inv.InviteType != "long_term" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "该链接为一次性邀请，无需绑定 2FA"})
		return
	}
	if inv.Status == "revoked" || time.Now().After(inv.LinkExpiresAt) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "该授权通道已过期或已作废"})
		return
	}
	if inv.TOTPEnabled {
		c.JSON(http.StatusBadRequest, gin.H{"error": "您已完成 2FA 绑定，请直接使用 6 位 2FA 动态口令核销"})
		return
	}
	if strings.TrimSpace(req.Passcode) != inv.Passcode {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "6 位初始激活码不正确"})
		return
	}

	var secret string
	if inv.TOTPSecretEnc != "" {
		if dec, err := crypto.DecryptAESGCM(s.cfg.EncryptKey, inv.TOTPSecretEnc); err == nil && dec != "" {
			secret = dec
		}
	}
	if secret == "" {
		secret = crypto.GenerateTOTPSecret()
		enc, err := crypto.EncryptAESGCM(s.cfg.EncryptKey, secret)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "生成 2FA 密钥失败"})
			return
		}
		if err := s.db.Model(&inv).Update("totp_secret_enc", enc).Error; err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "保存 2FA 密钥失败"})
			return
		}
	}
	issuer := s.resolveSiteName()
	account := fmt.Sprintf("%s (%s)", inv.InviteeName, inv.Code[:8])
	otpauthURI := fmt.Sprintf("otpauth://totp/%s:%s?secret=%s&issuer=%s&digits=6&period=30",
		url.PathEscape(issuer), url.PathEscape(account), secret, url.QueryEscape(issuer))
	c.JSON(http.StatusOK, gin.H{
		"secret":      secret,
		"otpauth_uri": otpauthURI,
		"issuer":      issuer,
		"account":     account,
	})
}

func (s *Server) handleConfirmInvite2FA(c *gin.Context) {
	code := strings.TrimSpace(c.Param("code"))
	var req struct {
		Passcode       string `json:"passcode" binding:"required"`
		TOTPCode       string `json:"totp_code" binding:"required"`
		GrantCurrentIP *bool  `json:"grant_current_ip"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请填写初始激活码和 6 位 2FA 动态口令"})
		return
	}
	var inv model.AccessInvite
	if err := s.db.Where("code = ?", code).First(&inv).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "邀请链接不存在"})
		return
	}
	if inv.InviteType != "long_term" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "非长期多 IP 通道"})
		return
	}
	if inv.Status == "revoked" || time.Now().After(inv.LinkExpiresAt) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "该授权通道已过期或已作废"})
		return
	}
	if strings.TrimSpace(req.Passcode) != inv.Passcode {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "6 位初始激活码不正确"})
		return
	}
	if inv.TOTPSecretEnc == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请先获取 2FA 绑定密钥"})
		return
	}
	secret, err := crypto.DecryptAESGCM(s.cfg.EncryptKey, inv.TOTPSecretEnc)
	if err != nil || secret == "" {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "2FA 密钥读取失败"})
		return
	}
	if !crypto.VerifyTOTP(secret, strings.TrimSpace(req.TOTPCode)) {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "6 位 2FA 动态口令验证失败，请确认手机时间准确后重试"})
		return
	}

	if err := s.db.Model(&inv).Update("totp_enabled", true).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "启用 2FA 失败"})
		return
	}
	inv.TOTPEnabled = true

	// By default immediately grant the invitee's current IP upon completing 2FA binding
	shouldGrant := req.GrantCurrentIP == nil || *req.GrantCurrentIP
	if !shouldGrant {
		c.JSON(http.StatusOK, gin.H{"status": "ok", "totp_enabled": true})
		return
	}

	ip, ipErr := s.resolveSelfServiceClientIP(c)
	if ipErr != nil {
		c.JSON(http.StatusOK, gin.H{"status": "ok", "totp_enabled": true, "warning": ipErr.Error()})
		return
	}

	grant, exp, grantErr := s.createLongTermInviteGrant(&inv, ip, false, nil)
	if grantErr != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": grantErr.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"status":       "ok",
		"totp_enabled": true,
		"grant_id":     grant.ID,
		"client_ip":    ip,
		"services":     inv.Services,
		"expires_at":   exp,
	})
}

func (s *Server) createLongTermInviteGrant(inv *model.AccessInvite, ip string, revokePrevious bool, revokeGrantIDs []uint) (model.AccessGrant, time.Time, error) {
	now := time.Now()
	exp := now.Add(time.Duration(inv.GrantHours) * time.Hour)
	var grant model.AccessGrant
	var revokedIDs []uint

	err := s.db.Transaction(func(tx *gorm.DB) error {
		// Re-verify creator & policy on every redeem (P0-5)
		if inv.CreatorUserID == 0 {
			return fmt.Errorf("邀请创建人信息异常，拒绝放行")
		}
		var creator model.User
		if err := tx.First(&creator, inv.CreatorUserID).Error; err != nil || !creator.Active {
			return fmt.Errorf("邀请创建人账号已禁用或不存在，拒绝放行")
		}
		if creator.Role != "admin" {
			var policy model.AccessPolicy
			if err := tx.Where("user_id = ? AND enabled = ?", creator.ID, true).First(&policy).Error; err != nil {
				return fmt.Errorf("邀请创建人权限策略已撤销，拒绝放行")
			}
			if err := acl.ValidateGrantAgainstPolicy(&policy, defaultStr(inv.NodeScope, "*"), inv.Services, nil, inv.GrantHours); err != nil {
				return fmt.Errorf("邀请权限超出创建人当前策略范围")
			}
		}

		// Optional revocation of previous IP(s) chosen by the invitee
		toRevoke := map[uint]bool{}
		if revokePrevious && inv.LastGrantID > 0 {
			toRevoke[inv.LastGrantID] = true
		}
		for _, gid := range revokeGrantIDs {
			if gid > 0 {
				toRevoke[gid] = true
			}
		}
		if len(toRevoke) > 0 {
			ids := make([]uint, 0, len(toRevoke))
			for gid := range toRevoke {
				ids = append(ids, gid)
			}
			// Only revoke grants that belong to THIS invite
			likePattern := "%" + inv.Code + "%"
			var owned []model.AccessGrant
			tx.Where("id IN ? AND status = ? AND grant_type = ? AND note LIKE ?", ids, "active", "invite", likePattern).Find(&owned)
			for _, og := range owned {
				if err := tx.Model(&model.AccessGrant{}).Where("id = ?", og.ID).Update("status", "revoked").Error; err == nil {
					revokedIDs = append(revokedIDs, og.ID)
				}
			}
		}

		grant = model.AccessGrant{
			UserID:     0,
			OwnerLabel: fmt.Sprintf("%s (长期邀请)", inv.InviteeName),
			GrantType:  "invite",
			IPAddress:  ip,
			NodeIDs:    defaultStr(inv.NodeScope, "*"),
			Services:   inv.Services,
			Status:     "active",
			SyncStatus: "queued",
			ExpiresAt:  &exp,
			Note:       fmt.Sprintf("通过长期多IP通道 %s (2FA 自助放行)", inv.Code),
		}
		if err := tx.Create(&grant).Error; err != nil {
			return err
		}

		if err := tx.Model(&model.AccessInvite{}).Where("id = ?", inv.ID).Updates(map[string]any{
			"last_grant_id": grant.ID,
			"used_by_ip":    ip,
			"used_at":       &now,
			"redeem_count":  gorm.Expr("redeem_count + 1"),
		}).Error; err != nil {
			return err
		}

		return tx.Create(&model.AuditLog{
			Actor:    inv.InviteeName,
			Action:   "grant_ip",
			Target:   ip,
			ClientIP: ip,
			Detail:   fmt.Sprintf("受邀人 %s 通过个人 2FA 自助放行公网 IP %s（通道 %s，服务 %s，%dh，撤销旧凭据=%d）", inv.InviteeName, ip, inv.Code, inv.Services, inv.GrantHours, len(revokedIDs)),
		}).Error
	})
	if err != nil {
		return grant, exp, err
	}

	ver, _, total := scheduler.SyncTargetNodesACL(s.db, s.hub, grant.ID, grant.NodeIDs)
	s.db.Model(&grant).Update("policy_version", ver)
	if total == 0 {
		s.db.Model(&grant).Update("sync_status", "pending")
	} else {
		scheduler.RecomputeGrantSyncStatus(s.db, grant.ID)
	}
	return grant, exp, nil
}

func (s *Server) handleInviteeRevokeGrant(c *gin.Context) {
	code := strings.TrimSpace(c.Param("code"))
	var req struct {
		TOTPCode string `json:"totp_code" binding:"required"`
		GrantID  uint   `json:"grant_id" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请提供 6 位 2FA 动态口令与要撤销的 IP 凭据"})
		return
	}
	var inv model.AccessInvite
	if err := s.db.Where("code = ?", code).First(&inv).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "邀请通道不存在"})
		return
	}
	if inv.InviteType != "long_term" || !inv.TOTPEnabled || inv.TOTPSecretEnc == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "该通道未启用个人 2FA"})
		return
	}
	secret, err := crypto.DecryptAESGCM(s.cfg.EncryptKey, inv.TOTPSecretEnc)
	if err != nil || !crypto.VerifyTOTP(secret, strings.TrimSpace(req.TOTPCode)) {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "6 位 2FA 动态口令不正确"})
		return
	}
	likePattern := "%" + inv.Code + "%"
	var grant model.AccessGrant
	if err := s.db.Where("id = ? AND status = ? AND grant_type = ? AND note LIKE ?", req.GrantID, "active", "invite", likePattern).First(&grant).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "未找到对应的生效 IP 凭据"})
		return
	}
	s.db.Model(&grant).Update("status", "revoked")
	scheduler.SyncTargetNodesACL(s.db, s.hub, grant.ID, grant.NodeIDs)
	s.db.Create(&model.AuditLog{
		Actor:    inv.InviteeName,
		Action:   "revoke_ip",
		Target:   grant.IPAddress,
		ClientIP: s.clientIP(c),
		Detail:   fmt.Sprintf("受邀人 %s 通过 2FA 自助撤销旧 IP 放行凭据 %s", inv.InviteeName, grant.IPAddress),
	})
	c.JSON(http.StatusOK, gin.H{"status": "revoked", "grant_id": grant.ID, "ip_address": grant.IPAddress})
}

func (s *Server) handleRedeemInvite(c *gin.Context) {
	code := strings.TrimSpace(c.Param("code"))
	var req struct {
		Passcode       string `json:"passcode"`
		TOTPCode       string `json:"totp_code"`
		RevokePrevious bool   `json:"revoke_previous"`
		RevokeGrantIDs []uint `json:"revoke_grant_ids"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请求参数不完整"})
		return
	}

	var inv model.AccessInvite
	if err := s.db.Where("code = ?", code).First(&inv).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "邀请链接不存在或已失效"})
		return
	}
	if inv.Status == "revoked" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "该邀请链接已被作废"})
		return
	}
	if time.Now().After(inv.LinkExpiresAt) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "该邀请链接已过期"})
		return
	}

	// Branch A: Long-term multi-IP personal channel (2FA verified, reusable)
	if inv.InviteType == "long_term" {
		if !inv.TOTPEnabled || inv.TOTPSecretEnc == "" {
			c.JSON(http.StatusPreconditionRequired, gin.H{"error": "请先使用初始激活码完成个人 2FA 绑定", "code": "need_setup_2fa"})
			return
		}
		totpCode := strings.TrimSpace(req.TOTPCode)
		if totpCode == "" {
			totpCode = strings.TrimSpace(req.Passcode)
		}
		secret, decErr := crypto.DecryptAESGCM(s.cfg.EncryptKey, inv.TOTPSecretEnc)
		if decErr != nil || !crypto.VerifyTOTP(secret, totpCode) {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "6 位 2FA 动态口令不正确，请重试"})
			return
		}
		ip, ipErr := s.resolveSelfServiceClientIP(c)
		if ipErr != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": ipErr.Error()})
			return
		}
		grant, exp, grantErr := s.createLongTermInviteGrant(&inv, ip, req.RevokePrevious, req.RevokeGrantIDs)
		if grantErr != nil {
			c.JSON(http.StatusForbidden, gin.H{"error": grantErr.Error()})
			return
		}
		c.JSON(http.StatusOK, gin.H{
			"status":        "ok",
			"invite_type":   "long_term",
			"grant_id":      grant.ID,
			"client_ip":     ip,
			"services":      inv.Services,
			"expires_at":    exp,
			"active_grants": s.listActiveGrantsForInvite(inv.Code),
		})
		return
	}

	// Branch B: One-time single-use invite (original behavior)
	if strings.TrimSpace(req.Passcode) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请输入 6 位核销口令"})
		return
	}
	if inv.Status != "pending" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "该邀请链接已被使用或已作废"})
		return
	}
	if strings.TrimSpace(req.Passcode) != inv.Passcode {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "6 位核销口令不正确"})
		return
	}

	ip, ipErr := s.resolveSelfServiceClientIP(c)
	if ipErr != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": ipErr.Error()})
		return
	}
	now := time.Now()
	exp := now.Add(time.Duration(inv.GrantHours) * time.Hour)

	var grant model.AccessGrant
	err := s.db.Transaction(func(tx *gorm.DB) error {
		// P0-5: ALWAYS re-verify creator existence, active status, current role, and current AccessPolicy!
		if inv.CreatorUserID == 0 {
			return fmt.Errorf("creator_missing")
		}
		var creator model.User
		if err := tx.First(&creator, inv.CreatorUserID).Error; err != nil {
			return fmt.Errorf("creator_lookup_failed: %v", err)
		}
		if !creator.Active {
			return fmt.Errorf("creator_disabled")
		}
		if creator.Role != "admin" {
			var policy model.AccessPolicy
			if err := tx.Where("user_id = ? AND enabled = ?", creator.ID, true).First(&policy).Error; err != nil {
				return fmt.Errorf("policy_revoked")
			}
			if err := acl.ValidateGrantAgainstPolicy(&policy, defaultStr(inv.NodeScope, "*"), inv.Services, nil, inv.GrantHours); err != nil {
				return fmt.Errorf("policy_exceeded: %v", err)
			}
		}

		res := tx.Model(&model.AccessInvite{}).
			Where("id = ? AND status = ? AND link_expires_at > ?", inv.ID, "pending", now).
			Updates(map[string]any{
				"status":       "used",
				"used_by_ip":   ip,
				"used_at":      &now,
				"redeem_count": 1,
			})
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected != 1 {
			return fmt.Errorf("already_used")
		}

		grant = model.AccessGrant{
			UserID:     0,
			OwnerLabel: fmt.Sprintf("%s (邀请放行)", inv.InviteeName),
			GrantType:  "invite",
			IPAddress:  ip,
			NodeIDs:    defaultStr(inv.NodeScope, "*"),
			Services:   inv.Services,
			Status:     "active",
			SyncStatus: "queued",
			ExpiresAt:  &exp,
			Note:       fmt.Sprintf("通过邀请链接 %s 自助核销放行", inv.Code),
		}
		if err := tx.Create(&grant).Error; err != nil {
			return err
		}
		return tx.Create(&model.AuditLog{
			Actor:    inv.InviteeName,
			Action:   "grant_ip",
			Target:   ip,
			ClientIP: ip,
			Detail:   fmt.Sprintf("受邀人 %s 核销邀请 %s，自动放行公网 IP %s（%s，%dh）", inv.InviteeName, inv.Code, ip, inv.Services, inv.GrantHours),
		}).Error
	})
	if err != nil {
		if strings.HasPrefix(err.Error(), "policy_") || strings.HasPrefix(err.Error(), "creator_") {
			c.JSON(http.StatusForbidden, gin.H{"error": "邀请创建人账号已禁用/删除或权限策略已收紧，拒绝核销（邀请未消耗）"})
			return
		}
		c.JSON(http.StatusConflict, gin.H{"error": "该邀请链接已被核销或已过期"})
		return
	}

	ver, _, total := scheduler.SyncTargetNodesACL(s.db, s.hub, grant.ID, grant.NodeIDs)
	s.db.Model(&grant).Update("policy_version", ver)
	if total == 0 {
		s.db.Model(&grant).Update("sync_status", "pending")
	} else {
		scheduler.RecomputeGrantSyncStatus(s.db, grant.ID)
	}

	c.JSON(http.StatusOK, gin.H{
		"status":      "ok",
		"invite_type": "one_time",
		"client_ip":   ip,
		"services":    inv.Services,
		"expires_at":  exp,
	})
}

func formatInviteDurationCN(hours int) string {
	switch {
	case hours >= 8760:
		return "1 年"
	case hours >= 4320:
		return "6 个月"
	case hours >= 2160:
		return "3 个月"
	case hours >= 24 && hours%24 == 0:
		return fmt.Sprintf("%d 天", hours/24)
	default:
		return fmt.Sprintf("%d 小时", hours)
	}
}

func formatInviteServicesCN(raw string) string {
	labels := map[string]string{
		"ssh":       "SSH",
		"git":       "Git",
		"jenkins":   "Jenkins",
		"admin":     "Admin 后台",
		"biz_a":     "业务系统A组",
		"biz_b":     "业务系统B组",
		"biz_other": "其他业务系统",
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		k := strings.ToLower(strings.TrimSpace(p))
		if k == "" {
			continue
		}
		if lbl, ok := labels[k]; ok {
			out = append(out, lbl)
		} else {
			out = append(out, strings.ToUpper(k))
		}
	}
	if len(out) == 0 {
		return "全部授权服务"
	}
	return strings.Join(out, " / ")
}
