package api

import (
	"fmt"
	"html"
	"net/http"
	"strconv"
	"strings"
	"time"

	"ops-monitor/server/internal/crypto"
	"ops-monitor/server/internal/model"
	"ops-monitor/server/internal/report"
	"ops-monitor/server/internal/scheduler"
	"ops-monitor/server/internal/wg"

	"github.com/gin-gonic/gin"
)

type wgDownloadItem struct {
	Filename   string
	Config     string
	PeerName   string
	VirtualIP  string
	ModeLabel  string
	Recipient  string
	ExpiresAt  time.Time
}

func (s *Server) registerWGRoutes(r *gin.Engine, rg *gin.RouterGroup) {
	rg.GET("/wg/overview", s.handleWGOverview)
	rg.PUT("/wg/nodes/:id", s.requireAdmin(), s.handleWGUpdateNode)
	rg.POST("/wg/peers", s.requireWriteRole(), s.handleWGCreatePeer)
	rg.POST("/wg/peers/:id/activate", s.requireWriteRole(), s.handleWGActivatePeer)
	rg.POST("/wg/peers/:id/lock", s.requireWriteRole(), s.handleWGLockPeer)
	rg.DELETE("/wg/peers/:id", s.requireWriteRole(), s.handleWGRevokePeer)

	// Public one-time burn-after-reading .conf download endpoints (GET shows confirmation page so email link scanners don't burn it; POST downloads & destroys)
	r.GET("/api/public/wg/download/:token", s.handleWGPublicDownloadPage)
	r.POST("/api/public/wg/download/:token", s.handleWGPublicDownloadConsume)
}

func resolveNodeWGEndpoint(n *model.Node) string {
	port := n.WGListenPort
	if port <= 0 {
		port = 443
	}
	ep := strings.TrimSpace(n.WGEndpoint)
	if ep != "" {
		if strings.Contains(ep, ":") {
			return ep
		}
		return fmt.Sprintf("%s:%d", ep, port)
	}
	ip := strings.TrimSpace(n.PublicIP)
	if ip == "" {
		return ""
	}
	return fmt.Sprintf("%s:%d", ip, port)
}

func (s *Server) allocateNodeVirtualIP() (string, error) {
	var nodes []model.Node
	if err := s.db.Where("wg_virtual_ip <> ''").Find(&nodes).Error; err != nil {
		return "", err
	}
	used := map[string]bool{}
	for _, n := range nodes {
		used[strings.TrimSpace(n.WGVirtualIP)] = true
	}
	for host := 1; host <= 99; host++ {
		cand := fmt.Sprintf("10.99.0.%d", host)
		if !used[cand] {
			return cand, nil
		}
	}
	return "", fmt.Errorf("节点虚拟 IP 池 (10.99.0.1-99) 已满")
}

func (s *Server) allocatePeerVirtualIP() (string, error) {
	var peers []model.WireGuardPeer
	if err := s.db.Where("status = ?", "active").Find(&peers).Error; err != nil {
		return "", err
	}
	used := map[string]bool{}
	for _, p := range peers {
		used[strings.TrimSpace(p.VirtualIP)] = true
	}
	for host := 101; host <= 250; host++ {
		cand := fmt.Sprintf("10.99.0.%d", host)
		if !used[cand] {
			return cand, nil
		}
	}
	return "", fmt.Errorf("设备虚拟 IP 池 (10.99.0.101-250) 已满")
}

func (s *Server) handleWGOverview(c *gin.Context) {
	var nodes []model.Node
	s.db.Order("sort_order asc, id asc").Find(&nodes)

	type wgNodeDTO struct {
		ID            uint   `json:"id"`
		Name          string `json:"name"`
		Provider      string `json:"provider"`
		PublicIP      string `json:"public_ip"`
		Status        string `json:"status"`
		AgentVersion  string `json:"agent_version"`
		FirewallMode  string `json:"firewall_mode"`
		WGEnabled     bool   `json:"wg_enabled"`
		WGRole        string `json:"wg_role"`
		WGListenPort  int    `json:"wg_listen_port"`
		WGVirtualIP   string `json:"wg_virtual_ip"`
		WGEndpoint    string `json:"wg_endpoint"`
		WGPublicKey   string `json:"wg_public_key"`
		WGStatus      string `json:"wg_status"`       // ready | error | pending | disabled
		WGStatusMsg   string `json:"wg_status_msg"`
	}

	// Fetch latest sync_acl delivery per node to surface live wg0 status (ready / error)
	latestWGStatus := map[uint]string{}
	latestWGMsg := map[uint]string{}
	var recentDeliveries []model.NodeCommandDelivery
	s.db.Where("command_type = ?", "sync_acl").Order("id desc").Limit(100).Find(&recentDeliveries)
	for _, d := range recentDeliveries {
		if _, seen := latestWGStatus[d.NodeID]; seen {
			continue
		}
		if idx := strings.Index(d.Message, "[WireGuard]"); idx >= 0 {
			wgPart := strings.TrimSpace(d.Message[idx+len("[WireGuard]"):])
			latestWGMsg[d.NodeID] = wgPart
			if strings.Contains(wgPart, "已就绪") {
				latestWGStatus[d.NodeID] = "ready"
			} else if strings.Contains(wgPart, "已关闭") {
				latestWGStatus[d.NodeID] = "disabled"
			} else {
				latestWGStatus[d.NodeID] = "error"
			}
		} else {
			latestWGStatus[d.NodeID] = "pending"
		}
	}

	nodeDTOs := make([]wgNodeDTO, 0, len(nodes))
	for _, n := range nodes {
		role := strings.TrimSpace(n.WGRole)
		if role == "" {
			role = "direct"
		}
		port := n.WGListenPort
		if port <= 0 {
			port = 443
		}
		wgSt := "disabled"
		wgMsg := ""
		if n.WGEnabled {
			wgSt = latestWGStatus[n.ID]
			wgMsg = latestWGMsg[n.ID]
			if wgSt == "" || wgSt == "disabled" {
				wgSt = "pending"
			}
		}
		nodeDTOs = append(nodeDTOs, wgNodeDTO{
			ID:           n.ID,
			Name:         n.Name,
			Provider:     n.Provider,
			PublicIP:     n.PublicIP,
			Status:       n.Status,
			AgentVersion: n.AgentVersion,
			FirewallMode: n.FirewallMode,
			WGEnabled:    n.WGEnabled,
			WGRole:       role,
			WGListenPort: port,
			WGVirtualIP:  n.WGVirtualIP,
			WGEndpoint:   resolveNodeWGEndpoint(&n),
			WGPublicKey:  n.WGPublicKey,
			WGStatus:     wgSt,
			WGStatusMsg:  wgMsg,
		})
	}

	var peers []model.WireGuardPeer
	s.db.Where("status <> ?", "revoked").Order("id desc").Find(&peers)

	now := time.Now()
	type wgPeerDTO struct {
		model.WireGuardPeer
		IsActivated      bool  `json:"is_activated"`
		RemainingSeconds int64 `json:"remaining_seconds"`
	}
	peerDTOs := make([]wgPeerDTO, 0, len(peers))
	for _, p := range peers {
		isAct := false
		var rem int64
		if p.Status == "active" && (p.ExpiresAt == nil || p.ExpiresAt.After(now)) {
			if !p.Require2FA {
				isAct = true
			} else if p.ActivatedUntil != nil && p.ActivatedUntil.After(now) {
				isAct = true
				rem = int64(p.ActivatedUntil.Sub(now).Seconds())
			}
		}
		peerDTOs = append(peerDTOs, wgPeerDTO{
			WireGuardPeer:    p,
			IsActivated:      isAct,
			RemainingSeconds: rem,
		})
	}

	user := c.MustGet("user").(*model.User)
	c.JSON(http.StatusOK, gin.H{
		"nodes":        nodeDTOs,
		"peers":        peerDTOs,
		"totp_enabled": user.TOTPEnabled,
	})
}

func (s *Server) handleWGUpdateNode(c *gin.Context) {
	id, _ := strconv.Atoi(c.Param("id"))
	var node model.Node
	if err := s.db.First(&node, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "节点不存在"})
		return
	}
	var req struct {
		WGEnabled    bool   `json:"wg_enabled"`
		WGRole       string `json:"wg_role"`        // direct | hub
		WGListenPort int    `json:"wg_listen_port"` // default 443
		WGEndpoint   string `json:"wg_endpoint"`    // optional override host or host:port
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "参数无效: " + err.Error()})
		return
	}
	role := strings.ToLower(strings.TrimSpace(req.WGRole))
	if role != "hub" {
		role = "direct"
	}
	port := req.WGListenPort
	if port <= 0 {
		port = 443
	}
	if port > 65535 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "UDP 端口范围应为 1-65535"})
		return
	}

	updates := map[string]any{
		"wg_enabled":     req.WGEnabled,
		"wg_role":        role,
		"wg_listen_port": port,
		"wg_endpoint":    strings.TrimSpace(req.WGEndpoint),
	}

	if req.WGEnabled {
		if strings.TrimSpace(node.WGVirtualIP) == "" {
			vip, err := s.allocateNodeVirtualIP()
			if err != nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
				return
			}
			updates["wg_virtual_ip"] = vip
			node.WGVirtualIP = vip
		}
		if strings.TrimSpace(node.WGPublicKey) == "" || strings.TrimSpace(node.WGPrivateKeyEnc) == "" {
			priv, pub, err := wg.GenerateKeyPair()
			if err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"error": "生成 WireGuard 密钥对失败"})
				return
			}
			encPriv, err := crypto.EncryptAESGCM(s.cfg.EncryptKey, priv)
			if err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"error": "加密 WireGuard 私钥失败"})
				return
			}
			updates["wg_public_key"] = pub
			updates["wg_private_key_enc"] = encPriv
			node.WGPublicKey = pub
			node.WGPrivateKeyEnc = encPriv
		}
	}

	if err := s.db.Model(&node).Updates(updates).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "更新节点 WireGuard 配置失败"})
		return
	}

	user := c.MustGet("user").(*model.User)
	actionLabel := "关闭"
	if req.WGEnabled {
		modeStr := "去中心化直连节点"
		if role == "hub" {
			modeStr = "中心化中转网关 (Hub)"
		}
		actionLabel = fmt.Sprintf("开启（%s，UDP %d，虚拟 IP %s）", modeStr, port, node.WGVirtualIP)
	}
	s.db.Create(&model.AuditLog{
		Actor:    user.Username,
		Action:   "wg_update_node",
		Target:   node.Name,
		ClientIP: s.clientIP(c),
		Detail:   fmt.Sprintf("更新节点 %s WireGuard 虚拟网卡：%s", node.Name, actionLabel),
	})

	queued, total := scheduler.SyncAllNodesACL(s.db, s.hub)
	c.JSON(http.StatusOK, gin.H{
		"node_id":        node.ID,
		"wg_enabled":     req.WGEnabled,
		"wg_role":        role,
		"wg_listen_port": port,
		"wg_virtual_ip":  node.WGVirtualIP,
		"wg_public_key":  node.WGPublicKey,
		"synced_nodes":   queued,
		"total_nodes":    total,
	})
}

func (s *Server) handleWGCreatePeer(c *gin.Context) {
	var req struct {
		Name           string `json:"name" binding:"required"`
		OwnerLabel     string `json:"owner_label"`
		RecipientEmail string `json:"recipient_email"`
		BaseURL        string `json:"base_url"`
		Mode           string `json:"mode"` // direct (recommended) | hub
		HubNodeID      uint   `json:"hub_node_id"`
		TargetNodeIDs  string `json:"target_node_ids"` // "*" or CSV node IDs
		Require2FA     *bool  `json:"require_2fa"`
		ActivateHours  int    `json:"activate_hours"` // initial activation duration (default 24h)
		ExpiresDays    int    `json:"expires_days"`   // 0 = permanent credential
		TOTPCode       string `json:"totp_code"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请填写设备名称"})
		return
	}

	user := c.MustGet("user").(*model.User)
	if user.TOTPEnabled {
		if !crypto.VerifyTOTP(user.TOTPSecret, strings.TrimSpace(req.TOTPCode)) {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "2FA 动态口令验证失败，请输入正确的 6 位验证码"})
			return
		}
	}

	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode != "hub" {
		mode = "direct"
	}
	targetSpec := strings.TrimSpace(req.TargetNodeIDs)
	if targetSpec == "" {
		targetSpec = "*"
	}

	var wgNodes []model.Node
	s.db.Where("wg_enabled = ?", true).Order("sort_order asc, id asc").Find(&wgNodes)
	if len(wgNodes) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请先在上方至少为一台服务器节点开启 WireGuard 虚拟网卡"})
		return
	}

	var targetSpecs []wg.NodeEndpointSpec
	var hubSpec *wg.NodeEndpointSpec
	var chosenHubID uint

	for i := range wgNodes {
		n := &wgNodes[i]
		ep := resolveNodeWGEndpoint(n)
		spec := wg.NodeEndpointSpec{
			Name:      n.Name,
			PublicKey: n.WGPublicKey,
			Endpoint:  ep,
			VirtualIP: n.WGVirtualIP,
			Role:      n.WGRole,
		}
		if mode == "hub" {
			if (req.HubNodeID > 0 && n.ID == req.HubNodeID) || (req.HubNodeID == 0 && n.WGRole == "hub") {
				cp := spec
				hubSpec = &cp
				chosenHubID = n.ID
			}
		}
		if targetSpec == "*" || csvHasID(targetSpec, n.ID) {
			targetSpecs = append(targetSpecs, spec)
		}
	}

	if mode == "hub" {
		if hubSpec == nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "中心化模式需要先将至少一台节点的角色设为「中心中转网关 (Hub)」并开启 WireGuard"})
			return
		}
	} else if len(targetSpecs) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "所选目标节点均未开启 WireGuard 虚拟网卡，请先开启后再签发"})
		return
	}

	vip, err := s.allocatePeerVirtualIP()
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	clientPriv, clientPub, err := wg.GenerateKeyPair()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "生成客户端密钥对失败"})
		return
	}

	require2FA := true
	if req.Require2FA != nil {
		require2FA = *req.Require2FA
	}

	now := time.Now()
	var activatedUntil *time.Time
	actHours := req.ActivateHours
	if actHours <= 0 {
		actHours = 24
	}
	if actHours > 720 {
		actHours = 720
	}
	if !require2FA || req.ActivateHours > 0 || user.TOTPEnabled {
		t := now.Add(time.Duration(actHours) * time.Hour)
		activatedUntil = &t
	}
	var expiresAt *time.Time
	if req.ExpiresDays > 0 {
		t := now.Add(time.Duration(req.ExpiresDays) * 24 * time.Hour)
		expiresAt = &t
	}

	owner := strings.TrimSpace(req.OwnerLabel)
	if owner == "" {
		owner = user.Username
	}
	peer := model.WireGuardPeer{
		Name:           strings.TrimSpace(req.Name),
		OwnerLabel:     owner,
		Mode:           mode,
		HubNodeID:      chosenHubID,
		TargetNodeIDs:  targetSpec,
		VirtualIP:      vip,
		PublicKey:      clientPub, // ONLY public key is persisted; private key is never saved!
		Require2FA:     require2FA,
		ActivatedUntil: activatedUntil,
		ExpiresAt:      expiresAt,
		Status:         "active",
		CreatedBy:      user.Username,
	}
	if err := s.db.Create(&peer).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "保存虚拟网卡凭证失败: " + err.Error()})
		return
	}

	clientConf := wg.RenderClientConfig(clientPriv, vip, mode, targetSpecs, hubSpec)
	filename := fmt.Sprintf("aegisops-wg-%s.conf", sanitizeFilename(peer.Name))

	modeName := "去中心化直连（推荐）"
	if mode == "hub" {
		modeName = "中心化中转网关"
	}

	recipientEmail := strings.TrimSpace(req.RecipientEmail)
	var downloadURL string
	var emailSent bool
	var emailErr string

	if recipientEmail != "" {
		token := crypto.GenerateRandomToken(24)
		expiresAt := time.Now().Add(15 * time.Minute)
		s.loginMu.Lock()
		// Lazy cleanup of expired tokens
		for k, v := range s.wgDownloads {
			if time.Now().After(v.ExpiresAt) {
				delete(s.wgDownloads, k)
			}
		}
		s.wgDownloads[token] = wgDownloadItem{
			Filename:  filename,
			Config:    clientConf,
			PeerName:  peer.Name,
			VirtualIP: vip,
			ModeLabel: modeName,
			Recipient: recipientEmail,
			ExpiresAt: expiresAt,
		}
		s.loginMu.Unlock()

		baseURL := strings.TrimRight(strings.TrimSpace(req.BaseURL), "/")
		if baseURL == "" {
			baseURL = strings.TrimRight(strings.TrimSpace(s.cfg.PublicBaseURL), "/")
		}
		if baseURL == "" {
			baseURL = "https://ops.yourdomain.com"
		}
		downloadURL = fmt.Sprintf("%s/api/public/wg/download/%s", baseURL, token)

		var mailCfg model.EmailReportConfig
		if err := s.db.First(&mailCfg).Error; err != nil || mailCfg.SMTPHost == "" || mailCfg.SMTPUser == "" {
			emailErr = "尚未配置 SMTP 邮箱网关，请在「系统设置」中先保存 SMTP 配置（可先复制下方一次性下载链接手动发送）"
		} else {
			pass, decErr := crypto.DecryptAESGCM(s.cfg.EncryptKey, mailCfg.SMTPPassEnc)
			if decErr != nil {
				emailErr = "SMTP 授权码解密失败"
			} else {
				siteName := s.resolveSiteName()
				subject := fmt.Sprintf("【%s】您的零信任虚拟网卡配置一次性下载链接（15分钟有效）", siteName)
				body := renderWGDownloadEmailHTML(siteName, peer.Name, vip, modeName, downloadURL, expiresAt.Format("2006-01-02 15:04:05"), user.Username)
				if err := report.SendPDFEmail(report.SMTPSettings{
					Host:       mailCfg.SMTPHost,
					Port:       mailCfg.SMTPPort,
					User:       mailCfg.SMTPUser,
					Pass:       pass,
					UseTLS:     mailCfg.UseTLS,
					SenderName: siteName,
					Recipients: []string{recipientEmail},
				}, subject, body, "", nil); err != nil {
					emailErr = err.Error()
				} else {
					emailSent = true
				}
			}
		}
	}

	s.db.Create(&model.AuditLog{
		Actor:    user.Username,
		Action:   "wg_issue_peer",
		Target:   vip,
		ClientIP: s.clientIP(c),
		Detail:   fmt.Sprintf("签发 WireGuard 设备凭证：%s (%s，模式：%s，2FA 动态锁：%v，邮件分发：%s/%v)", peer.Name, vip, modeName, require2FA, recipientEmail, emailSent),
	})

	queued, total := scheduler.SyncAllNodesACL(s.db, s.hub)
	c.JSON(http.StatusCreated, gin.H{
		"peer":          peer,
		"client_config": clientConf,
		"filename":      filename,
		"download_url":  downloadURL,
		"email_sent":    emailSent,
		"email_error":   emailErr,
		"synced_nodes":  queued,
		"total_nodes":   total,
	})
}

func (s *Server) handleWGActivatePeer(c *gin.Context) {
	id, _ := strconv.Atoi(c.Param("id"))
	var peer model.WireGuardPeer
	if err := s.db.First(&peer, id).Error; err != nil || peer.Status != "active" {
		c.JSON(http.StatusNotFound, gin.H{"error": "设备凭证不存在或已吊销"})
		return
	}
	var req struct {
		Hours    int    `json:"hours"`
		TOTPCode string `json:"totp_code"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "参数无效"})
		return
	}
	user := c.MustGet("user").(*model.User)
	if user.TOTPEnabled {
		if !crypto.VerifyTOTP(user.TOTPSecret, strings.TrimSpace(req.TOTPCode)) {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "2FA 动态口令验证失败"})
			return
		}
	}
	hours := req.Hours
	if hours <= 0 {
		hours = 24
	}
	if hours > 720 {
		hours = 720
	}
	until := time.Now().Add(time.Duration(hours) * time.Hour)
	s.db.Model(&peer).Update("activated_until", &until)
	s.db.Create(&model.AuditLog{
		Actor:    user.Username,
		Action:   "wg_activate_peer",
		Target:   peer.VirtualIP,
		ClientIP: s.clientIP(c),
		Detail:   fmt.Sprintf("2FA 激活 WireGuard 设备 %s (%s) 有效 %d 小时", peer.Name, peer.VirtualIP, hours),
	})
	queued, total := scheduler.SyncAllNodesACL(s.db, s.hub)
	c.JSON(http.StatusOK, gin.H{
		"activated_until": until,
		"synced_nodes":    queued,
		"total_nodes":     total,
	})
}

func (s *Server) handleWGLockPeer(c *gin.Context) {
	id, _ := strconv.Atoi(c.Param("id"))
	var peer model.WireGuardPeer
	if err := s.db.First(&peer, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "设备凭证不存在"})
		return
	}
	user := c.MustGet("user").(*model.User)
	s.db.Model(&peer).Updates(map[string]any{"activated_until": nil, "require_2fa": true})
	s.db.Create(&model.AuditLog{
		Actor:    user.Username,
		Action:   "wg_lock_peer",
		Target:   peer.VirtualIP,
		ClientIP: s.clientIP(c),
		Detail:   fmt.Sprintf("立即锁定 WireGuard 设备 %s (%s)，所有节点已撤销虚拟 IP 放行", peer.Name, peer.VirtualIP),
	})
	queued, total := scheduler.SyncAllNodesACL(s.db, s.hub)
	c.JSON(http.StatusOK, gin.H{"locked": true, "synced_nodes": queued, "total_nodes": total})
}

func (s *Server) handleWGRevokePeer(c *gin.Context) {
	id, _ := strconv.Atoi(c.Param("id"))
	var peer model.WireGuardPeer
	if err := s.db.First(&peer, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "设备凭证不存在"})
		return
	}
	user := c.MustGet("user").(*model.User)
	s.db.Model(&peer).Updates(map[string]any{"status": "revoked", "activated_until": nil})
	s.db.Create(&model.AuditLog{
		Actor:    user.Username,
		Action:   "wg_revoke_peer",
		Target:   peer.VirtualIP,
		ClientIP: s.clientIP(c),
		Detail:   fmt.Sprintf("永久吊销 WireGuard 设备 %s (%s)", peer.Name, peer.VirtualIP),
	})
	queued, total := scheduler.SyncAllNodesACL(s.db, s.hub)
	c.JSON(http.StatusOK, gin.H{"revoked": true, "synced_nodes": queued, "total_nodes": total})
}

func csvHasID(csv string, id uint) bool {
	target := strconv.FormatUint(uint64(id), 10)
	for _, part := range strings.Split(csv, ",") {
		if strings.TrimSpace(part) == target {
			return true
		}
	}
	return false
}

func sanitizeFilename(name string) string {
	var b strings.Builder
	for _, r := range name {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteRune('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return "device"
	}
	return out
}

func (s *Server) handleWGPublicDownloadPage(c *gin.Context) {
	token := strings.TrimSpace(c.Param("token"))
	s.loginMu.Lock()
	item, ok := s.wgDownloads[token]
	if ok && time.Now().After(item.ExpiresAt) {
		delete(s.wgDownloads, token)
		ok = false
	}
	s.loginMu.Unlock()

	siteName := html.EscapeString(s.resolveSiteName())
	c.Header("Cache-Control", "no-store, no-cache, must-revalidate")
	if !ok {
		c.Data(http.StatusGone, "text/html; charset=utf-8", []byte(fmt.Sprintf(`<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>链接已失效 - %s</title></head>
<body style="margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#0f172a;color:#e2e8f0;font-family:-apple-system,BlinkMacSystemFont,Segoe UI,Roboto,sans-serif;padding:20px;">
<div style="max-width:440px;width:100%%;background:#1e293b;border:1px solid #334155;border-radius:16px;padding:28px;text-align:center;">
<div style="font-size:18px;font-weight:700;color:#f87171;">一次性下载链接已失效或已销毁</div>
<p style="font-size:13px;line-height:1.7;color:#94a3b8;margin-top:12px;">出于零信任安全策略，WireGuard 虚拟网卡配置链接仅支持<strong>单次下载（阅后即焚）</strong>且 15 分钟内有效。如尚未保存文件，请联系管理员重新签发。</p>
</div></body></html>`, siteName)))
		return
	}

	c.Data(http.StatusOK, "text/html; charset=utf-8", []byte(fmt.Sprintf(`<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>领取虚拟网卡配置 - %s</title></head>
<body style="margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#0f172a;color:#e2e8f0;font-family:-apple-system,BlinkMacSystemFont,Segoe UI,Roboto,sans-serif;padding:20px;">
<div style="max-width:480px;width:100%%;background:#1e293b;border:1px solid #334155;border-radius:16px;padding:28px;">
<div style="font-size:12px;color:#38bdf8;font-weight:600;letter-spacing:.04em;">%s · 零信任虚拟网卡</div>
<h1 style="font-size:20px;margin:8px 0 6px;color:#fff;">领取 WireGuard 配置文件</h1>
<p style="font-size:13px;color:#94a3b8;line-height:1.65;margin:0 0 18px;">点击下方按钮下载后，服务端将<strong>立即销毁该私钥副本</strong>，链接不可再次使用。</p>
<div style="background:#0f172a;border:1px solid #334155;border-radius:10px;padding:12px 14px;font-size:13px;line-height:1.8;margin-bottom:20px;">
<div><span style="color:#94a3b8;">设备名称：</span><strong>%s</strong></div>
<div><span style="color:#94a3b8;">虚拟内网 IP：</span><code style="color:#38bdf8;">%s</code></div>
<div><span style="color:#94a3b8;">组网模式：</span>%s</div>
<div><span style="color:#94a3b8;">链接截止：</span>%s</div>
</div>
<form method="POST" action="">
<button type="submit" style="width:100%%;padding:12px 16px;border:none;border-radius:10px;background:#0284c7;color:#fff;font-size:14px;font-weight:700;cursor:pointer;">确认下载 %s（阅后即焚）</button>
</form>
<div style="margin-top:16px;background:#0f172a;border:1px solid #334155;border-radius:10px;padding:12px 14px;font-size:12px;line-height:1.8;">
  <div style="font-weight:700;color:#e2e8f0;margin-bottom:4px;">WireGuard 官方客户端安装包下载</div>
  <div>• Windows：<a href="https://download.wireguard.com/windows-client/wireguard-installer.exe" target="_blank" style="color:#38bdf8;">wireguard-installer.exe</a></div>
  <div>• macOS：<a href="https://apps.apple.com/us/app/wireguard/id1451685025" target="_blank" style="color:#38bdf8;">Mac App Store 官方版</a></div>
  <div>• iOS：<a href="https://apps.apple.com/us/app/wireguard/id1441195209" target="_blank" style="color:#38bdf8;">iPhone / iPad App Store</a></div>
  <div>• Android：<a href="https://download.wireguard.com/android-client/" target="_blank" style="color:#38bdf8;">官方 APK 下载页</a></div>
  <div>• 全平台汇总（含 Linux）：<a href="https://www.wireguard.com/install/" target="_blank" style="color:#38bdf8;">wireguard.com/install</a></div>
</div>
<p style="font-size:11.5px;color:#64748b;margin-top:12px;line-height:1.6;">安装后导入下载的 .conf 文件并点击「激活」即可稳定连接。</p>
</div></body></html>`,
		siteName,
		siteName,
		html.EscapeString(item.PeerName),
		html.EscapeString(item.VirtualIP),
		html.EscapeString(item.ModeLabel),
		item.ExpiresAt.Format("2006-01-02 15:04:05"),
		html.EscapeString(item.Filename),
	)))
}

func (s *Server) handleWGPublicDownloadConsume(c *gin.Context) {
	token := strings.TrimSpace(c.Param("token"))
	s.loginMu.Lock()
	item, ok := s.wgDownloads[token]
	if ok {
		delete(s.wgDownloads, token)
		if time.Now().After(item.ExpiresAt) {
			ok = false
		}
	}
	s.loginMu.Unlock()

	c.Header("Cache-Control", "no-store, no-cache, must-revalidate")
	if !ok {
		c.String(http.StatusGone, "该一次性下载链接已失效或已被领取销毁，请联系管理员重新签发。")
		return
	}

	s.db.Create(&model.AuditLog{
		Actor:    defaultStr(item.Recipient, "employee"),
		Action:   "wg_download_burned",
		Target:   item.VirtualIP,
		ClientIP: s.clientIP(c),
		Detail:   fmt.Sprintf("已通过一次性链接下载 WireGuard 配置 %s (%s)，服务端临时副本已销毁", item.PeerName, item.Filename),
	})

	c.Header("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, item.Filename))
	c.Data(http.StatusOK, "text/plain; charset=utf-8", []byte(item.Config))
}

func renderWGDownloadEmailHTML(siteName, peerName, virtualIP, modeLabel, downloadURL, expiresAtText, issuedBy string) string {
	return fmt.Sprintf(`<!doctype html>
<html lang="zh-CN"><body style="margin:0;padding:24px;background:#f1f5f9;font-family:-apple-system,BlinkMacSystemFont,Segoe UI,Roboto,sans-serif;color:#0f172a;">
<div style="max-width:560px;margin:0 auto;background:#ffffff;border-radius:14px;border:1px solid #e2e8f0;overflow:hidden;">
  <div style="background:linear-gradient(135deg,#0284c7,#0f172a);padding:22px 26px;color:#fff;">
    <div style="font-size:12px;opacity:.85;">%s · 零信任虚拟网卡</div>
    <h2 style="margin:6px 0 0;font-size:18px;">您的 WireGuard 虚拟网卡配置已签发</h2>
  </div>
  <div style="padding:24px 26px;font-size:14px;line-height:1.75;color:#334155;">
    <p style="margin-top:0;">管理员 <strong>%s</strong> 已为您签发零信任虚拟网卡凭证。为避免私钥残留在邮件中，本邮件仅提供<strong>一次性阅后即焚下载链接</strong>（15 分钟内有效，下载一次后立即销毁）：</p>
    <div style="background:#f8fafc;border:1px solid #e2e8f0;border-radius:10px;padding:12px 16px;margin:16px 0;font-size:13px;">
      <div><strong>设备名称：</strong>%s</div>
      <div><strong>分配虚拟 IP：</strong><code style="color:#0284c7;font-weight:700;">%s</code></div>
      <div><strong>组网模式：</strong>%s（仅分流受管内网，不影响日常上网）</div>
      <div><strong>链接有效期至：</strong>%s</div>
    </div>
    <div style="text-align:center;margin:22px 0;">
      <a href="%s" style="display:inline-block;background:#0284c7;color:#ffffff;text-decoration:none;font-weight:700;padding:12px 26px;border-radius:10px;font-size:14px;">前往安全领取并下载 .conf</a>
    </div>
    <div style="background:#f8fafc;border:1px solid #e2e8f0;border-radius:10px;padding:12px 16px;margin:16px 0;font-size:12.5px;line-height:1.85;">
      <div style="font-weight:700;color:#0f172a;margin-bottom:4px;">WireGuard 官方客户端安装包下载地址：</div>
      <div>• <strong>Windows 客户端：</strong><a href="https://download.wireguard.com/windows-client/wireguard-installer.exe" style="color:#0284c7;">点击直接下载 wireguard-installer.exe</a></div>
      <div>• <strong>macOS 客户端：</strong><a href="https://apps.apple.com/us/app/wireguard/id1451685025" style="color:#0284c7;">Mac App Store 官方版</a></div>
      <div>• <strong>iOS 客户端：</strong><a href="https://apps.apple.com/us/app/wireguard/id1441195209" style="color:#0284c7;">App Store 官方版</a></div>
      <div>• <strong>Android 客户端：</strong><a href="https://download.wireguard.com/android-client/" style="color:#0284c7;">官方 APK 下载页</a></div>
      <div>• <strong>全平台官方页（含 Linux）：</strong><a href="https://www.wireguard.com/install/" style="color:#0284c7;">https://www.wireguard.com/install/</a></div>
    </div>
    <p style="font-size:12px;color:#64748b;margin-bottom:0;">使用方式：安装对应平台 WireGuard 客户端后，导入下载的 .conf 文件并点击「激活」即可稳定访问受管服务器，不再受家庭宽带 IP 变化影响。</p>
  </div>
</div></body></html>`,
		html.EscapeString(siteName),
		html.EscapeString(issuedBy),
		html.EscapeString(peerName),
		html.EscapeString(virtualIP),
		html.EscapeString(modeLabel),
		html.EscapeString(expiresAtText),
		html.EscapeString(downloadURL),
	)
}
