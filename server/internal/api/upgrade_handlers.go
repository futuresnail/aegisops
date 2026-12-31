package api

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"ops-monitor/server/internal/crypto"
	"ops-monitor/server/internal/model"
	"ops-monitor/server/internal/ws"

	"github.com/gin-gonic/gin"
)

var sha256HexRe = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)

type hostedAgentArtifact struct {
	Arch      string `json:"arch"`
	Filename  string `json:"filename"`
	Available bool   `json:"available"`
	SizeBytes int64  `json:"size_bytes"`
	SHA256    string `json:"sha256"`
}

func (s *Server) registerUpgradeRoutes(authGroup *gin.RouterGroup) {
	authGroup.GET("/system/upgrade/overview", s.handleUpgradeOverview)
	authGroup.POST("/system/upgrade/nodes", s.requireAdmin(), s.handleUpgradeNodes)
	authGroup.POST("/system/upgrade/center/stage", s.requireAdmin(), s.handleStageCenterUpgrade)
}

func (s *Server) inspectHostedAgentArtifact(arch string) hostedAgentArtifact {
	name := fmt.Sprintf("ops-agent-linux-%s", arch)
	art := hostedAgentArtifact{Arch: arch, Filename: name}
	dir := strings.TrimSpace(s.cfg.DownloadsDir)
	if dir != "" {
		binPath := filepath.Join(dir, name)
		if st, err := os.Stat(binPath); err == nil && !st.IsDir() {
			art.Available = true
			art.SizeBytes = st.Size()
		}
		shaPath := binPath + ".sha256"
		if raw, err := os.ReadFile(shaPath); err == nil {
			fields := strings.Fields(string(raw))
			if len(fields) > 0 && sha256HexRe.MatchString(fields[0]) {
				art.SHA256 = strings.ToLower(fields[0])
			}
		}
	}
	if art.SHA256 == "" {
		// In Docker Compose, ops-web hosts /downloads/ops-agent-linux-<arch>.sha256
		candidates := []string{fmt.Sprintf("https://web/downloads/%s.sha256", name)}
		if pub := strings.TrimRight(strings.TrimSpace(s.cfg.PublicBaseURL), "/"); pub != "" {
			candidates = append(candidates, fmt.Sprintf("%s/downloads/%s.sha256", pub, name))
		}
		httpClient := &http.Client{
			Timeout: 4 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			},
		}
		for _, u := range candidates {
			resp, err := httpClient.Get(u)
			if err != nil {
				continue
			}
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				fields := strings.Fields(string(body))
				if len(fields) > 0 && sha256HexRe.MatchString(fields[0]) {
					art.SHA256 = strings.ToLower(fields[0])
					art.Available = true
					break
				}
			}
		}
	}
	return art
}

func detectNodeArch(osInfo string) string {
	lower := strings.ToLower(osInfo)
	if strings.Contains(lower, "arm64") || strings.Contains(lower, "aarch64") {
		return "arm64"
	}
	return "amd64"
}

func (s *Server) handleUpgradeOverview(c *gin.Context) {
	centerVer := defaultStr(s.cfg.CenterVersion, "v0.1.5")
	var nodes []model.Node
	s.db.Order("id asc").Find(&nodes)

	type nodeUpgradeRow struct {
		ID             uint   `json:"id"`
		Name           string `json:"name"`
		Provider       string `json:"provider"`
		PublicIP       string `json:"public_ip"`
		OSInfo         string `json:"os_info"`
		Arch           string `json:"arch"`
		AgentVersion   string `json:"agent_version"`
		Status         string `json:"status"`
		ControlChannel string `json:"control_channel"`
		NeedsUpgrade   bool   `json:"needs_upgrade"`
	}
	nodeRows := make([]nodeUpgradeRow, 0, len(nodes))
	for _, n := range nodes {
		curVer := strings.TrimSpace(n.AgentVersion)
		nodeRows = append(nodeRows, nodeUpgradeRow{
			ID:             n.ID,
			Name:           n.Name,
			Provider:       n.Provider,
			PublicIP:       n.PublicIP,
			OSInfo:         n.OSInfo,
			Arch:           detectNodeArch(n.OSInfo),
			AgentVersion:   defaultStr(curVer, "未知"),
			Status:         n.Status,
			ControlChannel: n.ControlChannel,
			NeedsUpgrade:   curVer != "" && curVer != centerVer,
		})
	}

	var tasks []model.SystemUpgradeTask
	s.db.Order("id desc").Limit(20).Find(&tasks)

	var deliveries []model.NodeCommandDelivery
	s.db.Where("command_type = ?", "upgrade_agent").Order("id desc").Limit(50).Find(&deliveries)

	c.JSON(http.StatusOK, gin.H{
		"center_version": centerVer,
		"public_url":     s.cfg.PublicBaseURL,
		"artifacts": []hostedAgentArtifact{
			s.inspectHostedAgentArtifact("amd64"),
			s.inspectHostedAgentArtifact("arm64"),
		},
		"nodes":      nodeRows,
		"tasks":      tasks,
		"deliveries": deliveries,
	})
}

func (s *Server) handleUpgradeNodes(c *gin.Context) {
	user := c.MustGet("user").(*model.User)
	var req struct {
		NodeIDs             []uint `json:"node_ids" binding:"required,min=1"`
		TargetVersion       string `json:"target_version"`
		ExpectedSHA256Amd64 string `json:"expected_sha256_amd64"`
		ExpectedSHA256Arm64 string `json:"expected_sha256_arm64"`
		TOTPCode            string `json:"totp_code"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请选择至少一个目标节点: " + err.Error()})
		return
	}
	if user.TOTPEnabled && !crypto.VerifyTOTP(user.TOTPSecret, strings.TrimSpace(req.TOTPCode)) {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "已启用 2FA，触发节点 Agent 升级必须提供有效的 6 位动态口令", "code": "totp_invalid"})
		return
	}

	targetVer := defaultStr(strings.TrimSpace(req.TargetVersion), defaultStr(s.cfg.CenterVersion, "v0.1.5"))
	hostedAmd64 := s.inspectHostedAgentArtifact("amd64")
	hostedArm64 := s.inspectHostedAgentArtifact("arm64")

	shaForArch := func(arch string) string {
		if arch == "arm64" {
			if v := strings.ToLower(strings.TrimSpace(req.ExpectedSHA256Arm64)); sha256HexRe.MatchString(v) {
				return v
			}
			return hostedArm64.SHA256
		}
		if v := strings.ToLower(strings.TrimSpace(req.ExpectedSHA256Amd64)); sha256HexRe.MatchString(v) {
			return v
		}
		return hostedAmd64.SHA256
	}

	var nodes []model.Node
	if err := s.db.Where("id IN ?", req.NodeIDs).Find(&nodes).Error; err != nil || len(nodes) == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "未找到指定的目标节点"})
		return
	}

	// Pre-validate every target node has a valid 64-hex SHA-256 (never dispatch an unverified binary!)
	for _, n := range nodes {
		arch := detectNodeArch(n.OSInfo)
		if shaForArch(arch) == "" {
			c.JSON(http.StatusPreconditionFailed, gin.H{
				"error": fmt.Sprintf("缺少 %s 架构 Agent 的 SHA-256 校验摘要（请确认中心端 downloads 目录或手动填入目标版本 SHA-256），已拒绝下发未校验升级", arch),
			})
			return
		}
	}

	idStrs := make([]string, 0, len(nodes))
	for _, n := range nodes {
		idStrs = append(idStrs, fmt.Sprintf("%d", n.ID))
	}
	task := model.SystemUpgradeTask{
		Scope:         "agent",
		TargetVersion: targetVer,
		TargetNodeIDs: strings.Join(idStrs, ","),
		Status:        "queued",
		Message:       fmt.Sprintf("已向 %d 个指定节点派发 Agent 升级至 %s（带 ELF/SHA-256 校验与失联自动回滚）", len(nodes), targetVer),
		CreatedBy:     user.Username,
	}
	if err := s.db.Create(&task).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "保存升级任务失败: " + err.Error()})
		return
	}

	dispatched := make([]gin.H, 0, len(nodes))
	for _, n := range nodes {
		arch := detectNodeArch(n.OSInfo)
		sha := shaForArch(arch)
		cmdID := fmt.Sprintf("upg-%d-%s", n.ID, crypto.GenerateRandomToken(6))
		delivery := model.NodeCommandDelivery{
			CommandID:   cmdID,
			CommandType: "upgrade_agent",
			NodeID:      n.ID,
			NodeName:    n.Name,
			Status:      "queued",
			Message:     fmt.Sprintf("等待节点下载并校验 ops-agent-linux-%s (%s)", arch, targetVer),
		}
		if err := s.db.Create(&delivery).Error; err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": fmt.Sprintf("写入节点 %s 升级下发记录失败，已中止发送: %v", n.Name, err)})
			return
		}
		sent := s.hub.SendToNode(n.ID, "upgrade_agent", ws.UpgradeAgentPayload{
			CommandID:      cmdID,
			TargetVersion:  targetVer,
			Arch:           arch,
			DownloadPath:   fmt.Sprintf("/downloads/ops-agent-linux-%s", arch),
			ExpectedSHA256: sha,
		})
		st := "queued"
		if !sent {
			st = "offline"
			_ = s.db.Model(&model.NodeCommandDelivery{}).
				Where("id = ? AND acked_at IS NULL", delivery.ID).
				Updates(map[string]any{
					"status":  "offline",
					"message": "节点离线，升级指令已加入 HTTPS 长轮询待下发队列",
				}).Error
		}
		dispatched = append(dispatched, gin.H{
			"node_id":        n.ID,
			"node_name":      n.Name,
			"arch":           arch,
			"command_id":     cmdID,
			"status":         st,
			"queued_over_ws": sent,
		})
	}

	s.db.Create(&model.AuditLog{
		Actor:    user.Username,
		Action:   "upgrade_agent",
		Target:   task.TargetNodeIDs,
		ClientIP: s.clientIP(c),
		Detail:   fmt.Sprintf("向指定节点 [%s] 下发 Agent 升级至 %s（强制 ELF + SHA-256 校验与失联回滚）", task.TargetNodeIDs, targetVer),
	})

	c.JSON(http.StatusOK, gin.H{
		"task":       task,
		"dispatched": dispatched,
	})
}

func (s *Server) handleStageCenterUpgrade(c *gin.Context) {
	user := c.MustGet("user").(*model.User)
	ct := c.GetHeader("Content-Type")

	var targetVer, expectedSHA, bundleFilename, stagedPath, totpCode string
	if strings.HasPrefix(ct, "multipart/form-data") {
		targetVer = strings.TrimSpace(c.PostForm("target_version"))
		expectedSHA = strings.ToLower(strings.TrimSpace(c.PostForm("expected_sha256")))
		totpCode = strings.TrimSpace(c.PostForm("totp_code"))
		if user.TOTPEnabled && !crypto.VerifyTOTP(user.TOTPSecret, totpCode) {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "已启用 2FA，暂存中心端升级包必须提供有效的 6 位动态口令", "code": "totp_invalid"})
			return
		}
		if !sha256HexRe.MatchString(expectedSHA) {
			c.JSON(http.StatusBadRequest, gin.H{"error": "请提供有效的 64 位十六进制 SHA-256 校验值"})
			return
		}
		file, header, err := c.Request.FormFile("bundle")
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "请上传 .tar.gz 中心端升级包"})
			return
		}
		defer file.Close()

		bundleFilename = filepath.Base(header.Filename)
		if !strings.HasSuffix(bundleFilename, ".tar.gz") {
			c.JSON(http.StatusBadRequest, gin.H{"error": "仅支持 .tar.gz 格式的中心端源码/发布包"})
			return
		}
		upDir := defaultStr(s.cfg.UpgradeDir, "./data/upgrades")
		if err := os.MkdirAll(upDir, 0o700); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "创建升级暂存目录失败: " + err.Error()})
			return
		}
		tmpFile, err := os.CreateTemp(upDir, "stage-*.tar.gz")
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "创建临时升级文件失败"})
			return
		}
		tmpPath := tmpFile.Name()
		h := sha256.New()
		if _, err := io.Copy(io.MultiWriter(tmpFile, h), io.LimitReader(file, 256*1024*1024)); err != nil {
			_ = tmpFile.Close()
			_ = os.Remove(tmpPath)
			c.JSON(http.StatusInternalServerError, gin.H{"error": "写入升级包失败"})
			return
		}
		_ = tmpFile.Close()
		actualSHA := hex.EncodeToString(h.Sum(nil))
		if actualSHA != expectedSHA {
			_ = os.Remove(tmpPath)
			c.JSON(http.StatusBadRequest, gin.H{
				"error": fmt.Sprintf("升级包 SHA-256 校验不匹配（预期 %s，实际 %s），已拒绝并删除", expectedSHA, actualSHA),
			})
			return
		}
		stagedPath = filepath.Join(upDir, bundleFilename)
		_ = os.Chmod(tmpPath, 0o600)
		if err := os.Rename(tmpPath, stagedPath); err != nil {
			_ = os.Remove(tmpPath)
			c.JSON(http.StatusInternalServerError, gin.H{"error": "保存升级包失败"})
			return
		}
	} else {
		var req struct {
			TargetVersion  string `json:"target_version" binding:"required"`
			BundleFilename string `json:"bundle_filename" binding:"required"`
			ExpectedSHA256 string `json:"expected_sha256" binding:"required"`
			TOTPCode       string `json:"totp_code"`
		}
		if err := c.ShouldBindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "请填写目标版本、包名和 64 位 SHA-256: " + err.Error()})
			return
		}
		if user.TOTPEnabled && !crypto.VerifyTOTP(user.TOTPSecret, strings.TrimSpace(req.TOTPCode)) {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "已启用 2FA，登记中心端升级计划必须提供有效的 6 位动态口令", "code": "totp_invalid"})
			return
		}
		expectedSHA = strings.ToLower(strings.TrimSpace(req.ExpectedSHA256))
		if !sha256HexRe.MatchString(expectedSHA) {
			c.JSON(http.StatusBadRequest, gin.H{"error": "无效的 64 位 SHA-256 校验值"})
			return
		}
		targetVer = strings.TrimSpace(req.TargetVersion)
		bundleFilename = filepath.Base(strings.TrimSpace(req.BundleFilename))
		stagedPath = bundleFilename
	}

	task := model.SystemUpgradeTask{
		Scope:          "center",
		TargetVersion:  defaultStr(targetVer, "custom"),
		BundleFilename: bundleFilename,
		ExpectedSHA256: expectedSHA,
		Status:         "staged",
		Message:        "中心端升级包已通过 SHA-256 校验并暂存，请在宿主机执行受限升级脚本（自动备份 DB 并支持失败回滚，绝不向容器暴露 docker.sock）",
		CreatedBy:      user.Username,
	}
	if err := s.db.Create(&task).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "记录中心端升级任务失败"})
		return
	}

	s.db.Create(&model.AuditLog{
		Actor:    user.Username,
		Action:   "stage_center_upgrade",
		Target:   bundleFilename,
		ClientIP: s.clientIP(c),
		Detail:   fmt.Sprintf("暂存中心端升级包 %s (target=%s, sha256=%s...)", bundleFilename, task.TargetVersion, expectedSHA[:12]),
	})

	cmd := fmt.Sprintf("sudo bash deploy/upgrade-center.sh --bundle %s --sha256 %s", stagedPath, expectedSHA)
	c.JSON(http.StatusOK, gin.H{
		"task":            task,
		"staged_path":     stagedPath,
		"upgrade_command": cmd,
	})
}
