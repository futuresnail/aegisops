package api

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"ops-monitor/server/internal/crypto"
	"ops-monitor/server/internal/model"
	"ops-monitor/server/internal/report"

	"github.com/gin-gonic/gin"
)

func (s *Server) registerReportRoutes(authGroup *gin.RouterGroup) {
	authGroup.GET("/reports/email-config", s.handleGetEmailConfig)
	authGroup.PUT("/reports/email-config", s.requireAdmin(), s.handleSaveEmailConfig)
	authGroup.POST("/reports/email-config/test", s.requireAdmin(), s.handleTestEmailConfig)
	authGroup.POST("/reports/daily/send-now", s.requireAdmin(), s.handleSendDailyReportNow)
	authGroup.GET("/reports/daily/download", s.handleDownloadDailyPDF)
	authGroup.GET("/reports/logs", s.handleListReportLogs)
}

func (s *Server) handleGetEmailConfig(c *gin.Context) {
	var cfg model.EmailReportConfig
	if err := s.db.First(&cfg).Error; err != nil {
		c.JSON(http.StatusOK, gin.H{
			"smtp_host":        "",
			"smtp_port":        465,
			"smtp_user":        "",
			"has_password":     false,
			"use_tls":          true,
			"recipients":       "",
			"daily_enabled":    false,
			"send_hour":        8,
			"send_minute":      0,
			"include_sections": "nodes,access,backups,domains,alerts",
		})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"id":               cfg.ID,
		"smtp_host":        cfg.SMTPHost,
		"smtp_port":        cfg.SMTPPort,
		"smtp_user":        cfg.SMTPUser,
		"has_password":     strings.TrimSpace(cfg.SMTPPassEnc) != "",
		"use_tls":          cfg.UseTLS,
		"recipients":       cfg.Recipients,
		"daily_enabled":    cfg.DailyEnabled,
		"send_hour":        cfg.SendHour,
		"send_minute":      cfg.SendMinute,
		"include_sections": cfg.IncludeSections,
		"last_status":      cfg.LastStatus,
		"last_error":       cfg.LastError,
	})
}

func (s *Server) handleSaveEmailConfig(c *gin.Context) {
	user := c.MustGet("user").(*model.User)
	var req struct {
		SMTPHost        string `json:"smtp_host" binding:"required"`
		SMTPPort        int    `json:"smtp_port"`
		SMTPUser        string `json:"smtp_user" binding:"required"`
		SMTPPass        string `json:"smtp_pass"` // optional on update if keeping existing secret
		UseTLS          bool   `json:"use_tls"`
		Recipients      string `json:"recipients" binding:"required"`
		DailyEnabled    bool   `json:"daily_enabled"`
		SendHour        int    `json:"send_hour"`
		SendMinute      int    `json:"send_minute"`
		IncludeSections string `json:"include_sections"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "邮箱配置参数不完整: " + err.Error()})
		return
	}

	var cfg model.EmailReportConfig
	exists := s.db.First(&cfg).Error == nil
	cfg.SMTPHost = strings.TrimSpace(req.SMTPHost)
	cfg.SMTPPort = defaultInt(req.SMTPPort, 465)
	cfg.SMTPUser = strings.TrimSpace(req.SMTPUser)
	cfg.UseTLS = req.UseTLS
	cfg.Recipients = strings.TrimSpace(req.Recipients)
	cfg.DailyEnabled = req.DailyEnabled
	cfg.SendHour = req.SendHour
	cfg.SendMinute = req.SendMinute
	cfg.IncludeSections = defaultStr(req.IncludeSections, "nodes,access,backups,domains,alerts")

	if cleanPass := strings.TrimSpace(req.SMTPPass); cleanPass != "" {
		enc, err := crypto.EncryptAESGCM(s.cfg.EncryptKey, cleanPass)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "授权码加密失败"})
			return
		}
		cfg.SMTPPassEnc = enc
	}

	if exists {
		s.db.Save(&cfg)
	} else {
		s.db.Create(&cfg)
	}

	s.db.Create(&model.AuditLog{
		Actor:    user.Username,
		Action:   "email_config_update",
		Target:   cfg.Recipients,
		ClientIP: s.clientIP(c),
		Detail:   fmt.Sprintf("更新 SMTP 邮箱与每日 PDF 日报配置（定时=%v %02d:%02d）", cfg.DailyEnabled, cfg.SendHour, cfg.SendMinute),
	})
	c.JSON(http.StatusOK, cfg)
}

func (s *Server) buildDailySummary() report.DailySummaryData {
	now := time.Now()
	var nodes []model.Node
	s.db.Find(&nodes)
	var online int
	var sumCPU, sumMem float64
	for _, n := range nodes {
		if n.Status == "online" || n.Status == "warning" {
			online++
		}
		sumCPU += n.CPUUsage
		sumMem += n.MemUsage
	}
	if len(nodes) > 0 {
		sumCPU /= float64(len(nodes))
		sumMem /= float64(len(nodes))
	}

	var activeGrants, totalBackups, healthyBackups, totalDomains, expiringTLS, firingAlerts int64
	s.db.Model(&model.AccessGrant{}).Where("status = ?", "active").Count(&activeGrants)
	s.db.Model(&model.BackupJob{}).Where("enabled = ?", true).Count(&totalBackups)
	s.db.Model(&model.BackupJob{}).Where("enabled = ? AND last_status = ?", true, "healthy").Count(&healthyBackups)
	s.db.Model(&model.ManagedDomain{}).Count(&totalDomains)
	s.db.Model(&model.ManagedDomain{}).Where("tls_status IN ?", []string{"expiring", "expired"}).Count(&expiringTLS)
	s.db.Model(&model.AlertEvent{}).Where("status = ?", "firing").Count(&firingAlerts)

	var highlights []string
	if firingAlerts > 0 {
		highlights = append(highlights, fmt.Sprintf("%d firing alerts require operator review.", firingAlerts))
	}
	if healthyBackups < totalBackups {
		highlights = append(highlights, fmt.Sprintf("%d backup jobs reported anomaly or overdue status.", totalBackups-healthyBackups))
	}
	if expiringTLS > 0 {
		highlights = append(highlights, fmt.Sprintf("%d domains have expiring or expired TLS certificates.", expiringTLS))
	}

	return report.DailySummaryData{
		ReportDate:     now.Format("2006-01-02"),
		GeneratedAt:    now.Format("2006-01-02 15:04:05"),
		TotalNodes:     len(nodes),
		OnlineNodes:    online,
		AvgCPU:         sumCPU,
		AvgMem:         sumMem,
		ActiveGrants:   int(activeGrants),
		HealthyBackups: int(healthyBackups),
		TotalBackups:   int(totalBackups),
		TotalDomains:   int(totalDomains),
		ExpiringTLS:    int(expiringTLS),
		FiringAlerts:   int(firingAlerts),
		Highlights:     highlights,
	}
}

func (s *Server) handleTestEmailConfig(c *gin.Context) {
	var req struct {
		SMTPHost   string `json:"smtp_host"`
		SMTPPort   int    `json:"smtp_port"`
		SMTPUser   string `json:"smtp_user"`
		SMTPPass   string `json:"smtp_pass"`
		UseTLS     *bool  `json:"use_tls"`
		Recipient  string `json:"recipient"`
		Recipients string `json:"recipients"`
	}
	_ = c.ShouldBindJSON(&req)

	var stored model.EmailReportConfig
	hasStored := s.db.First(&stored).Error == nil

	host := strings.TrimSpace(req.SMTPHost)
	if host == "" && hasStored {
		host = stored.SMTPHost
	}
	port := req.SMTPPort
	if port <= 0 {
		if hasStored && stored.SMTPPort > 0 {
			port = stored.SMTPPort
		} else {
			port = 465
		}
	}
	user := strings.TrimSpace(req.SMTPUser)
	if user == "" && hasStored {
		user = stored.SMTPUser
	}
	useTLS := true
	if req.UseTLS != nil {
		useTLS = *req.UseTLS
	} else if hasStored {
		useTLS = stored.UseTLS
	}

	pass := strings.TrimSpace(req.SMTPPass)
	if pass == "" {
		if !hasStored || strings.TrimSpace(stored.SMTPPassEnc) == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "请输入 SMTP 授权码/密码后再测试"})
			return
		}
		dec, err := crypto.DecryptAESGCM(s.cfg.EncryptKey, stored.SMTPPassEnc)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "SMTP 授权码解密失败"})
			return
		}
		pass = dec
	}

	rcptRaw := strings.TrimSpace(req.Recipient)
	if rcptRaw == "" {
		rcptRaw = strings.TrimSpace(req.Recipients)
	}
	if rcptRaw == "" && hasStored {
		rcptRaw = stored.Recipients
	}
	rcpts := splitEmails(rcptRaw)
	if host == "" || user == "" || len(rcpts) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请先填写 SMTP 服务器、发件账号与收件人邮箱"})
		return
	}

	if err := report.SendPDFEmail(report.SMTPSettings{
		Host:       host,
		Port:       port,
		User:       user,
		Pass:       pass,
		UseTLS:     useTLS,
		Recipients: rcpts,
	}, "[AegisOps] 邮箱通道连通性测试", "这是一封测试邮件，说明您的 SMTP 邮箱与每日 PDF 报告投递配置正常。", "", nil); err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "message": "测试邮件发送成功，请查收收件箱（确认无误后记得点击「保存邮箱配置」）"})
}

func (s *Server) handleSendDailyReportNow(c *gin.Context) {
	var cfg model.EmailReportConfig
	if err := s.db.First(&cfg).Error; err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请先配置并保存 SMTP 邮箱"})
		return
	}
	pass, err := crypto.DecryptAESGCM(s.cfg.EncryptKey, cfg.SMTPPassEnc)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "授权码解密失败"})
		return
	}
	summary := s.buildDailySummary()
	pdfBytes := report.GenerateDailyPDF(summary)
	filename := fmt.Sprintf("AegisOps-Daily-Report-%s.pdf", summary.ReportDate)
	rcpts := splitEmails(cfg.Recipients)

	err = report.SendPDFEmail(report.SMTPSettings{
		Host:       cfg.SMTPHost,
		Port:       cfg.SMTPPort,
		User:       cfg.SMTPUser,
		Pass:       pass,
		UseTLS:     cfg.UseTLS,
		Recipients: rcpts,
	}, fmt.Sprintf("[AegisOps] 每日运维与安全健康报告 (%s)", summary.ReportDate),
		fmt.Sprintf("您好，附件为 %s 的多云服务器运维、访问授权、对象存储只写备份与域名证书健康日报 PDF。", summary.ReportDate),
		filename, pdfBytes)

	now := time.Now()
	logEntry := model.DailyReportLog{
		ReportDate:  summary.ReportDate,
		Filename:    filename,
		Recipients:  cfg.Recipients,
		SizeBytes:   len(pdfBytes),
		TriggerType: "manual",
		Status:      "sent",
		SentAt:      now,
	}
	if err != nil {
		logEntry.Status = "failed"
		logEntry.ErrorMsg = err.Error()
		s.db.Create(&logEntry)
		s.db.Model(&cfg).Updates(map[string]any{"last_status": "failed", "last_error": err.Error()})
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		return
	}
	s.db.Create(&logEntry)
	s.db.Model(&cfg).Updates(map[string]any{
		"last_sent_date": summary.ReportDate,
		"last_sent_at":   &now,
		"last_status":    "ok",
		"last_error":     "",
	})
	c.JSON(http.StatusOK, logEntry)
}

func (s *Server) handleDownloadDailyPDF(c *gin.Context) {
	summary := s.buildDailySummary()
	pdfBytes := report.GenerateDailyPDF(summary)
	filename := fmt.Sprintf("AegisOps-Daily-Report-%s.pdf", summary.ReportDate)
	c.Header("Content-Disposition", fmt.Sprintf("attachment; filename=\"%s\"", filename))
	c.Data(http.StatusOK, "application/pdf", pdfBytes)
}

func (s *Server) handleListReportLogs(c *gin.Context) {
	var logs []model.DailyReportLog
	s.db.Order("sent_at desc").Limit(60).Find(&logs)
	c.JSON(http.StatusOK, logs)
}

func splitEmails(csv string) []string {
	var out []string
	for _, s := range strings.Split(csv, ",") {
		if v := strings.TrimSpace(s); v != "" {
			out = append(out, v)
		}
	}
	return out
}
