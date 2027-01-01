package api

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"ops-monitor/server/internal/crypto"
	"ops-monitor/server/internal/model"
	"ops-monitor/server/internal/scheduler"
	"ops-monitor/server/internal/wg"

	"github.com/gin-gonic/gin"
)

func (s *Server) registerWGRoutes(rg *gin.RouterGroup) {
	rg.GET("/wg/overview", s.handleWGOverview)
	rg.PUT("/wg/nodes/:id", s.requireAdmin(), s.handleWGUpdateNode)
	rg.POST("/wg/peers", s.requireWriteRole(), s.handleWGCreatePeer)
	rg.POST("/wg/peers/:id/activate", s.requireWriteRole(), s.handleWGActivatePeer)
	rg.POST("/wg/peers/:id/lock", s.requireWriteRole(), s.handleWGLockPeer)
	rg.DELETE("/wg/peers/:id", s.requireWriteRole(), s.handleWGRevokePeer)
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
		ID           uint   `json:"id"`
		Name         string `json:"name"`
		Provider     string `json:"provider"`
		PublicIP     string `json:"public_ip"`
		Status       string `json:"status"`
		AgentVersion string `json:"agent_version"`
		FirewallMode string `json:"firewall_mode"`
		WGEnabled    bool   `json:"wg_enabled"`
		WGRole       string `json:"wg_role"`
		WGListenPort int    `json:"wg_listen_port"`
		WGVirtualIP  string `json:"wg_virtual_ip"`
		WGEndpoint   string `json:"wg_endpoint"`
		WGPublicKey  string `json:"wg_public_key"`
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
		Name          string `json:"name" binding:"required"`
		OwnerLabel    string `json:"owner_label"`
		Mode          string `json:"mode"` // direct (recommended) | hub
		HubNodeID     uint   `json:"hub_node_id"`
		TargetNodeIDs string `json:"target_node_ids"` // "*" or CSV node IDs
		Require2FA    *bool  `json:"require_2fa"`
		ActivateHours int    `json:"activate_hours"` // initial activation duration (default 24h)
		ExpiresDays   int    `json:"expires_days"`   // 0 = permanent credential
		TOTPCode      string `json:"totp_code"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请填写设备名称"})
		return
	}

	user := c.MustGet("user").(*model.User)
	if user.TOTPEnabled {
		if !crypto.ValidateTOTP(user.TOTPSecret, strings.TrimSpace(req.TOTPCode), time.Now()) {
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

	modeName := "去中心化直连"
	if mode == "hub" {
		modeName = "中心化中转"
	}
	s.db.Create(&model.AuditLog{
		Actor:    user.Username,
		Action:   "wg_issue_peer",
		Target:   vip,
		ClientIP: s.clientIP(c),
		Detail:   fmt.Sprintf("签发 WireGuard 设备凭证：%s (%s，模式：%s，2FA 动态锁：%v)", peer.Name, vip, modeName, require2FA),
	})

	queued, total := scheduler.SyncAllNodesACL(s.db, s.hub)
	c.JSON(http.StatusCreated, gin.H{
		"peer":          peer,
		"client_config": clientConf,
		"filename":      fmt.Sprintf("aegisops-wg-%s.conf", sanitizeFilename(peer.Name)),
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
		if !crypto.ValidateTOTP(user.TOTPSecret, strings.TrimSpace(req.TOTPCode), time.Now()) {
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
