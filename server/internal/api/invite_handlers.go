package api

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"math/big"
	"net/http"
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
	// Public self-service redeem endpoint (no admin login required; validated by single-use code + 6-digit passcode)
	r.POST("/api/public/invites/:code/redeem", s.handleRedeemInvite)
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

func (s *Server) handleListInvites(c *gin.Context) {
	var invites []model.AccessInvite
	s.db.Order("created_at desc").Limit(50).Find(&invites)
	c.JSON(http.StatusOK, invites)
}

func (s *Server) handleCreateInvite(c *gin.Context) {
	user := c.MustGet("user").(*model.User)
	var req struct {
		InviteeName  string `json:"invitee_name" binding:"required"`
		InviteeEmail string `json:"invitee_email"`
		Services     string `json:"services"`
		GrantHours   int    `json:"grant_hours"`
		LinkMinutes  int    `json:"link_minutes"`
		NodeScope    string `json:"node_scope"`
		BaseURL      string `json:"base_url"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请填写受邀人信息: " + err.Error()})
		return
	}

	grantHours := defaultInt(req.GrantHours, 4)
	if grantHours < 1 || grantHours > 8760 {
		grantHours = 4
	}
	linkMinutes := defaultInt(req.LinkMinutes, 30)
	if linkMinutes < 5 || linkMinutes > 1440 {
		linkMinutes = 30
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
		InviteeName:   strings.TrimSpace(req.InviteeName),
		InviteeEmail:  strings.TrimSpace(req.InviteeEmail),
		Passcode:      randomSixDigitPasscode(),
		NodeScope:     scope,
		Services:      services,
		GrantHours:    grantHours,
		LinkExpiresAt: time.Now().Add(time.Duration(linkMinutes) * time.Minute),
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
					baseURL = "https://ops.yourdomain.com"
				}
				siteName := "AegisOps 海滩云卫"
				var brand model.SiteBranding
				if err := s.db.First(&brand).Error; err == nil && strings.TrimSpace(brand.SiteName) != "" {
					siteName = strings.TrimSpace(brand.SiteName)
				}
				nodeScopeText := "全部受管服务器"
				if inv.NodeScope != "" && inv.NodeScope != "*" {
					var targetNode model.Node
					if err := s.db.First(&targetNode, inv.NodeScope).Error; err == nil && targetNode.Name != "" {
						if targetNode.PublicIP != "" {
							nodeScopeText = fmt.Sprintf("%s (%s)", targetNode.Name, targetNode.PublicIP)
						} else {
							nodeScopeText = targetNode.Name
						}
					} else {
						nodeScopeText = inv.NodeScope
					}
				}
				durationText := formatInviteDurationCN(inv.GrantHours)
				inviteURL := fmt.Sprintf("%s/?invite=%s", baseURL, inv.Code)
				subject := fmt.Sprintf("【%s 访问授权邀请】请核销您的临时访问权限（%s）", siteName, durationText)
				body := report.RenderInviteEmailHTML(report.InviteEmailData{
					SiteName:      siteName,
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

	s.db.Create(&model.AuditLog{
		Actor:    user.Username,
		Action:   "grant_ip",
		Target:   defaultStr(inv.InviteeEmail, inv.InviteeName),
		ClientIP: s.clientIP(c),
		Detail:   fmt.Sprintf("创建授权邀请 %s（受邀人=%s 邮件已发=%v 服务=%s %dh）", inv.Code, inv.InviteeName, inv.EmailSent, inv.Services, inv.GrantHours),
	})

	c.JSON(http.StatusOK, gin.H{
		"id":              inv.ID,
		"code":            inv.Code,
		"invitee_name":    inv.InviteeName,
		"invitee_email":   inv.InviteeEmail,
		"email_sent":      inv.EmailSent,
		"passcode":        inv.Passcode,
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
		Detail:   "手动作废一次性授权邀请链接",
	})
	c.JSON(http.StatusOK, gin.H{"status": "revoked"})
}

func (s *Server) handleRedeemInvite(c *gin.Context) {
	code := strings.TrimSpace(c.Param("code"))
	var req struct {
		Passcode string `json:"passcode" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请输入 6 位核销口令"})
		return
	}

	var inv model.AccessInvite
	if err := s.db.Where("code = ?", code).First(&inv).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "邀请链接不存在或已失效"})
		return
	}
	if inv.Status != "pending" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "该邀请链接已被使用或已作废"})
		return
	}
	if time.Now().After(inv.LinkExpiresAt) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "该邀请链接已过期"})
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
		// Any DB error, missing/disabled creator, or tightened policy MUST reject WITHOUT consuming the invite!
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

		// Atomic single-use redemption prevents concurrent double-redeem races
		res := tx.Model(&model.AccessInvite{}).
			Where("id = ? AND status = ? AND link_expires_at > ?", inv.ID, "pending", now).
			Updates(map[string]any{
				"status":     "used",
				"used_by_ip": ip,
				"used_at":    &now,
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
		"status":     "ok",
		"client_ip":  ip,
		"services":   inv.Services,
		"expires_at": exp,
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
