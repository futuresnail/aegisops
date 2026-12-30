package api

import (
	"net/http"
	"strings"
	"time"

	"ops-monitor/server/internal/model"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

const (
	defaultSiteName     = "AegisOps"
	defaultSiteSubtitle = "多云运维 · 零信任门禁"
	defaultSiteBadge    = "PRO"
	maxLogoDataLen      = 360 * 1024 // ~256KB binary base64-encoded
)

func (s *Server) getOrDefaultBranding() model.SiteBranding {
	var b model.SiteBranding
	if err := s.db.First(&b, 1).Error; err != nil {
		return model.SiteBranding{
			ID:           1,
			SiteName:     defaultSiteName,
			SiteSubtitle: defaultSiteSubtitle,
			SiteBadge:    defaultSiteBadge,
			LogoDataURL:  "",
		}
	}
	if strings.TrimSpace(b.SiteName) == "" {
		b.SiteName = defaultSiteName
	}
	return b
}

func isValidLogoSource(raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" {
		return true
	}
	if len(s) > maxLogoDataLen {
		return false
	}
	lower := strings.ToLower(s)
	// Strictly allow raster image data URLs (no SVG data URLs to prevent stored XSS) or HTTPS URLs.
	if strings.HasPrefix(lower, "data:image/png;base64,") ||
		strings.HasPrefix(lower, "data:image/jpeg;base64,") ||
		strings.HasPrefix(lower, "data:image/jpg;base64,") ||
		strings.HasPrefix(lower, "data:image/webp;base64,") ||
		strings.HasPrefix(lower, "data:image/x-icon;base64,") ||
		strings.HasPrefix(lower, "data:image/vnd.microsoft.icon;base64,") {
		return true
	}
	if strings.HasPrefix(lower, "https://") && !strings.ContainsAny(s, " \t\r\n\"'<>") {
		return true
	}
	return false
}

func (s *Server) handleGetPublicBranding(c *gin.Context) {
	b := s.getOrDefaultBranding()
	c.JSON(http.StatusOK, gin.H{
		"site_name":     b.SiteName,
		"site_subtitle": b.SiteSubtitle,
		"site_badge":    b.SiteBadge,
		"icp_number":    b.ICPNumber,
		"logo_url":      b.LogoDataURL,
		"updated_at":    b.UpdatedAt,
	})
}

func (s *Server) handleUpdateBranding(c *gin.Context) {
	user := c.MustGet("user").(*model.User)
	var req struct {
		SiteName     string `json:"site_name"`
		SiteSubtitle string `json:"site_subtitle"`
		SiteBadge    string `json:"site_badge"`
		ICPNumber    string `json:"icp_number"`
		LogoURL      string `json:"logo_url"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请求参数格式错误"})
		return
	}

	siteName := strings.TrimSpace(req.SiteName)
	if siteName == "" {
		siteName = defaultSiteName
	}
	if len([]rune(siteName)) > 40 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "站点名称不能超过 40 个字符"})
		return
	}

	siteSubtitle := strings.TrimSpace(req.SiteSubtitle)
	if len([]rune(siteSubtitle)) > 80 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "站点副标题不能超过 80 个字符"})
		return
	}

	siteBadge := strings.TrimSpace(req.SiteBadge)
	if len([]rune(siteBadge)) > 16 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "角标文字不能超过 16 个字符"})
		return
	}

	icpNumber := strings.TrimSpace(req.ICPNumber)
	if len([]rune(icpNumber)) > 64 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "域名备案号不能超过 64 个字符"})
		return
	}

	logoURL := strings.TrimSpace(req.LogoURL)
	if !isValidLogoSource(logoURL) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Logo 仅支持 <= 256KB 的 PNG/JPG/WebP/ICO 图片上传或合法的 HTTPS 图片链接"})
		return
	}

	now := time.Now()
	var existing model.SiteBranding
	err := s.db.First(&existing, 1).Error
	if err == gorm.ErrRecordNotFound {
		existing = model.SiteBranding{
			ID:           1,
			SiteName:     siteName,
			SiteSubtitle: siteSubtitle,
			SiteBadge:    siteBadge,
			ICPNumber:    icpNumber,
			LogoDataURL:  logoURL,
			UpdatedAt:    now,
		}
		if createErr := s.db.Create(&existing).Error; createErr != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "保存品牌配置失败"})
			return
		}
	} else if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "读取品牌配置失败"})
		return
	} else {
		existing.SiteName = siteName
		existing.SiteSubtitle = siteSubtitle
		existing.SiteBadge = siteBadge
		existing.ICPNumber = icpNumber
		existing.LogoDataURL = logoURL
		existing.UpdatedAt = now
		if saveErr := s.db.Save(&existing).Error; saveErr != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "更新品牌配置失败"})
			return
		}
	}

	s.db.Create(&model.AuditLog{
		Actor:    user.Username,
		Action:   "branding_update",
		Target:   siteName,
		ClientIP: s.clientIP(c),
		Detail:   "更新站点名称与自定义 Logo 配置",
	})

	c.JSON(http.StatusOK, gin.H{
		"site_name":     existing.SiteName,
		"site_subtitle": existing.SiteSubtitle,
		"site_badge":    existing.SiteBadge,
		"icp_number":    existing.ICPNumber,
		"logo_url":      existing.LogoDataURL,
		"updated_at":    existing.UpdatedAt,
	})
}
