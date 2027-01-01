package scheduler

import (
	"fmt"
	"log"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"ops-monitor/server/internal/accessarchive"
	"ops-monitor/server/internal/acl"
	"ops-monitor/server/internal/alert"
	"ops-monitor/server/internal/crypto"
	"ops-monitor/server/internal/model"
	"ops-monitor/server/internal/report"
	"ops-monitor/server/internal/ws"

	"gorm.io/gorm"
)

type Scheduler struct {
	db               *gorm.DB
	hub              *ws.Hub
	alertEngine      *alert.Engine
	encryptKey       string
	offlineThreshold int
	metricsKeepDays  int
	accessArchiveDir string
	accessHotDays    int
	onCheckTLS       func()
}

func (s *Scheduler) SetTLSChecker(fn func()) {
	s.onCheckTLS = fn
}

func (s *Scheduler) SetAccessArchive(dir string, hotDays int) {
	s.accessArchiveDir = dir
	if hotDays <= 0 {
		hotDays = 7
	}
	s.accessHotDays = hotDays
}

var (
	wgEncryptKeyMu sync.RWMutex
	wgEncryptKey   string
)

// SetEncryptKey stores the AES-GCM key so SyncNodeACL / SyncAllNodesACL can decrypt node WireGuard private keys.
func SetEncryptKey(key string) {
	wgEncryptKeyMu.Lock()
	wgEncryptKey = key
	wgEncryptKeyMu.Unlock()
}

func getEncryptKey() string {
	wgEncryptKeyMu.RLock()
	defer wgEncryptKeyMu.RUnlock()
	return wgEncryptKey
}

func New(db *gorm.DB, hub *ws.Hub, alertEngine *alert.Engine, encryptKey string, offlineThreshold, metricsKeepDays int) *Scheduler {
	SetEncryptKey(encryptKey)
	return &Scheduler{
		db:               db,
		hub:              hub,
		alertEngine:      alertEngine,
		encryptKey:       encryptKey,
		offlineThreshold: offlineThreshold,
		metricsKeepDays:  metricsKeepDays,
	}
}

func (s *Scheduler) Start() {
	go s.loopEvery(30*time.Second, s.checkOfflineNodes)
	go s.loopEvery(30*time.Second, s.expireAccessGrants)
	go s.loopEvery(30*time.Second, s.markTimedOutDeliveries)
	go s.loopEvery(10*time.Minute, s.checkOverdueBackups)
	go s.loopEvery(1*time.Hour, s.cleanupOldMetrics)
	go s.loopEvery(1*time.Hour, s.archiveOldAccessLogs)
	go s.loopEvery(1*time.Minute, s.checkDailyEmailReport)
	go s.loopEvery(15*time.Minute, func() {
		if s.onCheckTLS != nil {
			s.onCheckTLS()
		}
	})
	log.Println("[SCHEDULER] background jobs started")
}

func (s *Scheduler) loopEvery(interval time.Duration, fn func()) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for range ticker.C {
		fn()
	}
}

func (s *Scheduler) checkOfflineNodes() {
	cutoff := time.Now().Add(-time.Duration(s.offlineThreshold) * time.Second)
	// Clean up stale https_poll control_connected states when pollers stop heartbeating
	s.db.Model(&model.Node{}).
		Where("control_channel = ? AND control_connected = ? AND (last_heartbeat_at IS NULL OR last_heartbeat_at < ?)", "https_poll", true, cutoff).
		Updates(map[string]any{"control_connected": false, "control_channel": "offline"})

	var nodes []model.Node
	if err := s.db.Where("status = ? AND last_seen_at < ?", "online", cutoff).Find(&nodes).Error; err != nil {
		log.Printf("[SCHEDULER] query offline nodes failed: %v", err)
		return
	}
	for _, n := range nodes {
		s.db.Model(&n).Updates(map[string]any{"status": "offline", "control_connected": false})
		s.alertEngine.Fire(n.ID, n.Name, "P1", "system",
			fmt.Sprintf("服务器节点失联: %s", n.Name),
			fmt.Sprintf("节点 %s (%s / %s) 超过 %d 秒未上报心跳", n.Name, n.Provider, n.PublicIP, s.offlineThreshold))
	}
}

func (s *Scheduler) expireAccessGrants() {
	now := time.Now()
	needSync := false

	var expired []model.AccessGrant
	if err := s.db.Where("status = ? AND expires_at IS NOT NULL AND expires_at < ?", "active", now).Find(&expired).Error; err != nil {
		log.Printf("[SCHEDULER] query expired grants failed: %v", err)
	} else if len(expired) > 0 {
		for _, g := range expired {
			s.db.Model(&g).Update("status", "expired")
			s.db.Create(&model.AuditLog{
				Actor:    "system",
				Action:   "expire_ip",
				Target:   g.IPAddress,
				ClientIP: g.IPAddress,
				Detail:   fmt.Sprintf("动态放行到期自动回收: %s (%s)", g.OwnerLabel, g.Services),
			})
		}
		needSync = true
	}

	// Expire WireGuard peers whose credential lifetime elapsed
	var expiredWG []model.WireGuardPeer
	if err := s.db.Where("status = ? AND expires_at IS NOT NULL AND expires_at < ?", "active", now).Find(&expiredWG).Error; err == nil && len(expiredWG) > 0 {
		for _, p := range expiredWG {
			s.db.Model(&p).Updates(map[string]any{"status": "expired", "activated_until": nil})
			s.db.Create(&model.AuditLog{
				Actor:    "system",
				Action:   "wg_peer_expire",
				Target:   p.VirtualIP,
				ClientIP: p.VirtualIP,
				Detail:   fmt.Sprintf("WireGuard 虚拟网卡凭证到期自动失效: %s (%s)", p.Name, p.OwnerLabel),
			})
		}
		needSync = true
	}

	// Auto-lock WireGuard peers whose 2FA activation window elapsed
	var expiredAct []model.WireGuardPeer
	if err := s.db.Where("status = ? AND require_2fa = ? AND activated_until IS NOT NULL AND activated_until < ?", "active", true, now).Find(&expiredAct).Error; err == nil && len(expiredAct) > 0 {
		for _, p := range expiredAct {
			s.db.Model(&p).Update("activated_until", nil)
			s.db.Create(&model.AuditLog{
				Actor:    "system",
				Action:   "wg_auto_lock",
				Target:   p.VirtualIP,
				ClientIP: p.VirtualIP,
				Detail:   fmt.Sprintf("WireGuard 2FA 激活时段结束自动锁定: %s (%s)", p.Name, p.OwnerLabel),
			})
		}
		needSync = true
	}

	if needSync {
		_, _ = SyncAllNodesACL(s.db, s.hub)
	}
}

func (s *Scheduler) checkOverdueBackups() {
	now := time.Now()
	todayStart := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location())

	var jobs []model.BackupJob
	if err := s.db.Where("enabled = ?", true).Find(&jobs).Error; err != nil {
		return
	}
	for _, job := range jobs {
		if now.Hour() < job.ExpectedByHour {
			continue
		}
		if job.LastRunAt != nil && job.LastRunAt.After(todayStart) && job.LastStatus == "healthy" {
			continue
		}
		// Deduplicate per day by checking if today's overdue alert already exists
		var existingCount int64
		s.db.Model(&model.AlertEvent{}).
			Where("category = ? AND node_id = ? AND fired_at >= ? AND title LIKE ?", "backup", job.NodeID, todayStart, "%"+job.Name+"%").
			Count(&existingCount)
		if existingCount > 0 {
			continue
		}

		s.db.Model(&job).Update("last_status", "overdue")
		var node model.Node
		s.db.First(&node, job.NodeID)
		s.alertEngine.Fire(node.ID, node.Name, "P1", "backup",
			fmt.Sprintf("备份超时未完成: %s", job.Name),
			fmt.Sprintf("节点 %s 的备份任务 %s 超过今日 %02d:00 截止窗口仍未上报成功记录", node.Name, job.Name, job.ExpectedByHour))
	}
}

func (s *Scheduler) cleanupOldMetrics() {
	cutoff := time.Now().AddDate(0, 0, -s.metricsKeepDays)
	s.db.Where("recorded_at < ?", cutoff).Delete(&model.NodeMetric{})
}

// checkDailyEmailReport automatically generates and emails the daily PDF report at the configured time.
func (s *Scheduler) checkDailyEmailReport() {
	var cfg model.EmailReportConfig
	if err := s.db.First(&cfg).Error; err != nil || !cfg.DailyEnabled || cfg.SMTPHost == "" || cfg.Recipients == "" {
		return
	}
	now := time.Now()
	today := now.Format("2006-01-02")
	if cfg.LastSentDate == today {
		return
	}
	if now.Hour() < cfg.SendHour || (now.Hour() == cfg.SendHour && now.Minute() < cfg.SendMinute) {
		return
	}

	pass, err := crypto.DecryptAESGCM(s.encryptKey, cfg.SMTPPassEnc)
	if err != nil {
		log.Printf("[REPORT] decrypt SMTP pass failed: %v", err)
		return
	}

	var nodes []model.Node
	s.db.Order("id asc").Find(&nodes)
	var online int
	var sumCPU, sumMem float64
	nodeRows := make([]report.DailyNodeRow, 0, len(nodes))
	for _, n := range nodes {
		if n.Status == "online" || n.Status == "warning" {
			online++
			sumCPU += n.CPUUsage
			sumMem += n.MemUsage
		}
		nodeRows = append(nodeRows, report.DailyNodeRow{
			Name:         n.Name,
			PublicIP:     n.PublicIP,
			Provider:     n.Provider,
			Status:       n.Status,
			CPUUsage:     n.CPUUsage,
			MemUsage:     n.MemUsage,
			DiskUsage:    n.DiskUsage,
			AgentVersion: n.AgentVersion,
		})
	}
	if online > 0 {
		sumCPU /= float64(online)
		sumMem /= float64(online)
	}
	var activeGrants, totalBackups, healthyBackups, totalDomains, expiringTLS, firingAlerts int64
	s.db.Model(&model.AccessGrant{}).Where("status = ?", "active").Count(&activeGrants)
	s.db.Model(&model.BackupJob{}).Where("enabled = ?", true).Count(&totalBackups)
	s.db.Model(&model.BackupJob{}).Where("enabled = ? AND last_status = ?", true, "healthy").Count(&healthyBackups)
	s.db.Model(&model.ManagedDomain{}).Count(&totalDomains)
	s.db.Model(&model.ManagedDomain{}).Where("tls_status IN ?", []string{"expiring", "expired"}).Count(&expiringTLS)
	s.db.Model(&model.AlertEvent{}).Where("status = ?", "firing").Count(&firingAlerts)

	personCount, authPeople, deniedTotal, deniedRegions := report.CollectAccessAndDeniedStats(s.db, now)

	var highlights []string
	if firingAlerts > 0 {
		highlights = append(highlights, fmt.Sprintf("当前有 %d 条待处理安全或资源告警，请登录控制台核查。", firingAlerts))
	}
	if deniedTotal > 0 {
		topReg := ""
		if len(deniedRegions) > 0 {
			topReg = fmt.Sprintf("（高频来源：%s %d 次）", deniedRegions[0].Region, deniedRegions[0].Count)
		}
		highlights = append(highlights, fmt.Sprintf("近 24 小时零信任门禁共拦截未授权访问 %d 次%s。", deniedTotal, topReg))
	}
	if healthyBackups < totalBackups {
		highlights = append(highlights, fmt.Sprintf("有 %d 项备份任务存在异常或超时，请检查对象存储写入状态。", totalBackups-healthyBackups))
	}
	if expiringTLS > 0 {
		highlights = append(highlights, fmt.Sprintf("有 %d 个托管域名 SSL 证书即将到期或已过期，请及时续签。", expiringTLS))
	}
	if len(nodes) > online {
		highlights = append(highlights, fmt.Sprintf("有 %d 台已登记节点当前离线，请检查主机连通性或 Agent 状态。", len(nodes)-online))
	}

	siteName := "AegisOps 海滩云卫"
	var brand model.SiteBranding
	if err := s.db.First(&brand).Error; err == nil && strings.TrimSpace(brand.SiteName) != "" {
		siteName = strings.TrimSpace(brand.SiteName)
	}

	summary := report.DailySummaryData{
		ReportDate:            today,
		WindowRange:           fmt.Sprintf("%s ~ %s（近 24 小时）", now.Add(-24*time.Hour).Format("2006-01-02 15:04"), now.Format("2006-01-02 15:04")),
		GeneratedAt:           now.Format("2006-01-02 15:04:05"),
		SiteName:              siteName,
		ConsoleURL:            strings.TrimSpace(os.Getenv("OPS_PUBLIC_URL")),
		TotalNodes:            len(nodes),
		OnlineNodes:           online,
		AvgCPU:                sumCPU,
		AvgMem:                sumMem,
		ActiveGrants:          int(activeGrants),
		AuthorizedPersonCount: personCount,
		AuthorizedPeople:      authPeople,
		DeniedTodayTotal:      deniedTotal,
		DeniedRegions:         deniedRegions,
		HealthyBackups:        int(healthyBackups),
		TotalBackups:          int(totalBackups),
		TotalDomains:          int(totalDomains),
		ExpiringTLS:           int(expiringTLS),
		FiringAlerts:          int(firingAlerts),
		Highlights:            highlights,
		Nodes:                 nodeRows,
	}
	pdfBytes := report.GenerateDailyPDF(summary)
	filename := fmt.Sprintf("AegisOps-Daily-Report-%s.pdf", today)
	var rcpts []string
	for _, r := range strings.Split(cfg.Recipients, ",") {
		if v := strings.TrimSpace(r); v != "" {
			rcpts = append(rcpts, v)
		}
	}

	err = report.SendPDFEmail(report.SMTPSettings{
		Host:       cfg.SMTPHost,
		Port:       cfg.SMTPPort,
		User:       cfg.SMTPUser,
		Pass:       pass,
		UseTLS:     cfg.UseTLS,
		SenderName: siteName,
		Recipients: rcpts,
	}, fmt.Sprintf("[%s] 每日运维与安全巡检日报 (%s)", siteName, today),
		report.RenderDailyReportHTML(summary),
		filename, pdfBytes)

	entry := model.DailyReportLog{
		ReportDate:  today,
		Filename:    filename,
		Recipients:  cfg.Recipients,
		SizeBytes:   len(pdfBytes),
		TriggerType: "scheduled",
		Status:      "sent",
		SentAt:      now,
	}
	if err != nil {
		entry.Status = "failed"
		entry.ErrorMsg = err.Error()
		s.db.Create(&entry)
		s.db.Model(&cfg).Updates(map[string]any{"last_status": "failed", "last_error": err.Error()})
		log.Printf("[REPORT] daily PDF email failed: %v", err)
		return
	}
	s.db.Create(&entry)
	s.db.Model(&cfg).Updates(map[string]any{
		"last_sent_date": today,
		"last_sent_at":   &now,
		"last_status":    "ok",
		"last_error":     "",
	})
	log.Printf("[REPORT] daily PDF report sent to %s (%d bytes)", cfg.Recipients, len(pdfBytes))
}

func (s *Scheduler) markTimedOutDeliveries() {
	cutoff := time.Now().Add(-30 * time.Second)
	var stale []model.NodeCommandDelivery
	if err := s.db.Where("status = ? AND created_at < ?", "queued", cutoff).Find(&stale).Error; err != nil || len(stale) == 0 {
		return
	}
	grantIDs := map[uint]bool{}
	for _, d := range stale {
		s.db.Model(&d).Updates(map[string]any{
			"status":  "timeout",
			"message": "超过 30 秒未收到节点执行回执 (ACK)",
		})
		if d.GrantID > 0 {
			grantIDs[d.GrantID] = true
		}
	}
	for gid := range grantIDs {
		RecomputeGrantSyncStatus(s.db, gid)
	}
}

// NextPolicyVersion atomically allocates a monotonically increasing ACL policy version persisted in DB.
func NextPolicyVersion(db *gorm.DB) (int64, error) {
	var ver int64
	err := db.Transaction(func(tx *gorm.DB) error {
		var maxDelivered int64
		_ = tx.Model(&model.NodeCommandDelivery{}).Select("COALESCE(MAX(policy_version), 0)").Scan(&maxDelivered).Error

		var st model.ACLPolicyState
		if err := tx.First(&st).Error; err != nil {
			if err == gorm.ErrRecordNotFound {
				next := maxDelivered + 1
				if next < 1 {
					next = 1
				}
				st = model.ACLPolicyState{Version: next, UpdatedAt: time.Now()}
				if cerr := tx.Create(&st).Error; cerr != nil {
					return cerr
				}
				ver = next
				return nil
			}
			return err
		}
		next := st.Version + 1
		if maxDelivered >= next {
			next = maxDelivered + 1
		}
		st.Version = next
		st.UpdatedAt = time.Now()
		if uerr := tx.Model(&st).Updates(map[string]any{"version": st.Version, "updated_at": st.UpdatedAt}).Error; uerr != nil {
			return uerr
		}
		ver = st.Version
		return nil
	})
	if err != nil {
		return 0, err
	}
	return ver, nil
}

// CurrentPolicyVersion returns the latest persisted ACL policy version without incrementing.
func CurrentPolicyVersion(db *gorm.DB) int64 {
	var st model.ACLPolicyState
	if err := db.First(&st).Error; err != nil {
		return 1
	}
	return st.Version
}

// SyncNodeACL builds and sends the effective ACL snapshot for a single node (used on WS reconnect).
func SyncNodeACL(db *gorm.DB, hub *ws.Hub, node *model.Node) bool {
	var grants []model.AccessGrant
	if err := db.Where("status = ?", "active").Find(&grants).Error; err != nil {
		log.Printf("[ACL] abort sync for node %d: DB read failed: %v", node.ID, err)
		return false
	}
	var allNodes []model.Node
	_ = db.Find(&allNodes).Error
	ver := CurrentPolicyVersion(db)
	sent, _ := pushACLToNode(db, hub, node, allNodes, grants, ver, 0)
	return sent
}

// SyncNodeACLForGrant increments policy version and pushes an ACL snapshot for a single node while
// preserving the original GrantID so retry ACKs update the original AccessGrant.SyncStatus.
func SyncNodeACLForGrant(db *gorm.DB, hub *ws.Hub, node *model.Node, grantID uint) (bool, string) {
	var grants []model.AccessGrant
	if err := db.Where("status = ?", "active").Find(&grants).Error; err != nil {
		log.Printf("[ACL] abort retry sync for node %d: DB read failed: %v", node.ID, err)
		return false, ""
	}
	var allNodes []model.Node
	_ = db.Find(&allNodes).Error
	ver, err := NextPolicyVersion(db)
	if err != nil {
		log.Printf("[ACL] abort retry sync for node %d: allocate policy version failed: %v", node.ID, err)
		return false, ""
	}
	sent, cmdID := pushACLToNode(db, hub, node, allNodes, grants, ver, grantID)
	if grantID > 0 {
		RecomputeGrantSyncStatus(db, grantID)
	}
	return sent, cmdID
}

// SyncTargetNodesACL pushes updated ACL snapshots ONLY to target nodes (never inflates count with unrelated nodes),
// creates per-node NodeCommandDelivery records (queued / offline — never marked applied before ACK),
// and returns (policyVersion, queuedCount, targetCount).
func SyncTargetNodesACL(db *gorm.DB, hub *ws.Hub, grantID uint, targetNodeIDs string) (int64, int, int) {
	var allNodes []model.Node
	if err := db.Find(&allNodes).Error; err != nil {
		log.Printf("[ACL] abort sync: failed to list nodes: %v", err)
		return 0, 0, 0
	}
	var targets []model.Node
	targetSpec := strings.TrimSpace(targetNodeIDs)
	for _, n := range allNodes {
		if targetSpec == "" || targetSpec == "*" || containsCSV(targetSpec, fmt.Sprintf("%d", n.ID)) {
			targets = append(targets, n)
		}
	}
	if len(targets) == 0 {
		return CurrentPolicyVersion(db), 0, 0
	}

	var grants []model.AccessGrant
	if err := db.Where("status = ?", "active").Find(&grants).Error; err != nil {
		log.Printf("[ACL] abort sync: failed to list active grants: %v", err)
		return 0, 0, len(targets)
	}

	ver, err := NextPolicyVersion(db)
	if err != nil {
		log.Printf("[ACL] abort sync: allocate policy version failed: %v", err)
		return 0, 0, len(targets)
	}
	queued := 0
	for i := range targets {
		sent, _ := pushACLToNode(db, hub, &targets[i], allNodes, grants, ver, grantID)
		if sent {
			queued++
		}
	}
	return ver, queued, len(targets)
}

// SyncAllNodesACL pushes updated ACL snapshots to all nodes and returns (queuedCount, totalCount).
func SyncAllNodesACL(db *gorm.DB, hub *ws.Hub) (int, int) {
	_, queued, total := SyncTargetNodesACL(db, hub, 0, "*")
	return queued, total
}

func pushACLToNode(db *gorm.DB, hub *ws.Hub, node *model.Node, allNodes []model.Node, grants []model.AccessGrant, version int64, grantID uint) (bool, string) {
	now := time.Now()
	cmdID := fmt.Sprintf("acl-%d-%d-%s", node.ID, version, crypto.GenerateRandomToken(4))
	rules := buildRulesForNode(node.ID, grants, now)
	protectedPorts, _ := acl.ParseRulesJSON(node.ProtectedPortsJSON)
	hasPortRules := false
	for _, r := range rules {
		if len(r.PortRules) > 0 {
			hasPortRules = true
			break
		}
	}
	rules = appendSystemAndMeshRules(node, allNodes, rules)
	if !hasPortRules && node.InterNodeMesh && strings.TrimSpace(node.InterNodeMeshPorts) != "" {
		hasPortRules = true
	}

	// Detect legacy connected agent that explicitly advertised capabilities without port_rules
	if hasPortRules {
		if hasPortCap, advertised := hub.HasCapability(node.ID, "port_rules"); advertised && !hasPortCap {
			if db != nil {
				_ = db.Create(&model.NodeCommandDelivery{
					CommandID:     cmdID,
					CommandType:   "sync_acl",
					PolicyVersion: version,
					GrantID:       grantID,
					NodeID:        node.ID,
					NodeName:      node.Name,
					Status:        "unsupported",
					Message:       "旧版 Agent 未声明 port_rules 能力，无法执行自定义协议/端口规则，请升级 Agent",
				}).Error
				if grantID > 0 {
					RecomputeGrantSyncStatus(db, grantID)
				}
			}
			return false, cmdID
		}
	}

	fwMode := strings.TrimSpace(node.FirewallMode)
	if fwMode == "" {
		fwMode = "monitor"
	}
	openPorts := strings.TrimSpace(node.FirewallOpenPorts)
	if openPorts == "" {
		openPorts = "80,443"
	}
	wgCfg := buildWGConfigForNode(db, node, allNodes, now)
	payload := ws.ACLSyncPayload{
		CommandID:         cmdID,
		Version:           version,
		SSHPort:           node.SSHPort,
		GitSSHPort:        node.GitSSHPort,
		FirewallMode:      fwMode,
		FirewallOpenPorts: openPorts,
		ProtectedPorts:    protectedPorts,
		Rules:             rules,
		WGConfig:          wgCfg,
		UpdatedAt:         now.Unix(),
	}

	// Persist delivery BEFORE sending over WSS to eliminate fast-ACK race conditions!
	// P0-4: If DB persistence fails, ABORT immediately and NEVER send the command to the node!
	var delivery model.NodeCommandDelivery
	if db != nil {
		delivery = model.NodeCommandDelivery{
			CommandID:     cmdID,
			CommandType:   "sync_acl",
			PolicyVersion: version,
			GrantID:       grantID,
			NodeID:        node.ID,
			NodeName:      node.Name,
			Status:        "queued",
			Message:       "已通过 WSS 下发，等待节点应用并回执 (ACK)",
		}
		if err := db.Create(&delivery).Error; err != nil {
			log.Printf("[ACL] abort push to node %d: persist delivery failed: %v", node.ID, err)
			return false, ""
		}
	}

	sent := hub.SendToNode(node.ID, "sync_acl", payload)
	if !sent && db != nil && delivery.ID > 0 {
		_ = db.Model(&model.NodeCommandDelivery{}).
			Where("id = ? AND acked_at IS NULL", delivery.ID).
			Updates(map[string]any{
				"status":  "offline",
				"message": "节点离线，已加入 HTTPS 长轮询待下发队列",
			}).Error
	}
	return sent, cmdID
}

// RecordCommandAck records an Agent ACK with strict CommandType, EXACT PolicyVersion,
// per-command-type status allowlist, and terminal-state immutability protection.
func RecordCommandAck(db *gorm.DB, nodeID uint, ack ws.CommandAckPayload) error {
	if strings.TrimSpace(ack.CommandID) == "" {
		return fmt.Errorf("missing command_id")
	}
	var delivery model.NodeCommandDelivery
	if err := db.Where("command_id = ? AND node_id = ?", ack.CommandID, nodeID).First(&delivery).Error; err != nil {
		return err
	}

	// Require exact CommandType match (missing or mismatched type rejected)
	ct := strings.TrimSpace(ack.CommandType)
	if ct == "" || ct != delivery.CommandType {
		return fmt.Errorf("command_type mismatch: expected %q, got %q", delivery.CommandType, ct)
	}

	// Require EXACT PolicyVersion match for sync_acl (reject 0/missing, stale, AND future versions like v11 acking v10!)
	if delivery.CommandType == "sync_acl" {
		if ack.PolicyVersion <= 0 {
			return fmt.Errorf("missing policy_version in sync_acl ack")
		}
		if delivery.PolicyVersion > 0 && ack.PolicyVersion != delivery.PolicyVersion {
			return fmt.Errorf("policy_version mismatch: delivery=%d, ack=%d", delivery.PolicyVersion, ack.PolicyVersion)
		}
		var newerCount int64
		db.Model(&model.NodeCommandDelivery{}).
			Where("node_id = ? AND command_type = ? AND policy_version > ? AND acked_at IS NOT NULL", nodeID, "sync_acl", delivery.PolicyVersion).
			Count(&newerCount)
		if newerCount > 0 {
			return fmt.Errorf("superseded by newer acked policy_version on node %d", nodeID)
		}
	}

	// Strict status allowlist per CommandType
	st := strings.ToLower(strings.TrimSpace(ack.Status))
	var validStatus bool
	switch delivery.CommandType {
	case "sync_acl":
		validStatus = st == "applied" || st == "partial_failed" || st == "monitor_only" || st == "unsupported"
	case "run_backup":
		validStatus = st == "received" || st == "running" || st == "succeeded" || st == "failed"
	case "upgrade_agent":
		validStatus = st == "received" || st == "downloading" || st == "verifying" || st == "restarting" || st == "succeeded" || st == "rolled_back" || st == "failed"
	}
	if !validStatus {
		return fmt.Errorf("invalid ack status %q for command_type %q", st, delivery.CommandType)
	}

	// Prevent terminal state regression (duplicate or late non-terminal ACK must not overwrite terminal status)
	terminalStates := map[string]bool{
		"applied": true, "monitor_only": true, "unsupported": true, "succeeded": true, "rolled_back": true, "failed": true,
	}
	if terminalStates[delivery.Status] {
		return fmt.Errorf("delivery %s already in terminal state %q", delivery.CommandID, delivery.Status)
	}

	now := time.Now()
	dur := ack.DurationMs
	if dur <= 0 {
		dur = time.Since(delivery.CreatedAt).Milliseconds()
	}
	if err := db.Model(&delivery).Updates(map[string]any{
		"status":      st,
		"message":     ack.Message,
		"duration_ms": dur,
		"acked_at":    &now,
	}).Error; err != nil {
		return err
	}

	if delivery.GrantID > 0 {
		RecomputeGrantSyncStatus(db, delivery.GrantID)
	}
	return nil
}

// RecomputeGrantSyncStatus aggregates the LATEST delivery per target NodeID into AccessGrant.SyncStatus.
// Mixed applied + monitor_only is NEVER falsely aggregated as "applied" (uses "partial_applied").
func RecomputeGrantSyncStatus(db *gorm.DB, grantID uint) {
	var deliveries []model.NodeCommandDelivery
	if err := db.Where("grant_id = ?", grantID).Order("id desc").Find(&deliveries).Error; err != nil || len(deliveries) == 0 {
		return
	}
	latestByNode := make(map[uint]model.NodeCommandDelivery)
	for _, d := range deliveries {
		if _, exists := latestByNode[d.NodeID]; !exists {
			latestByNode[d.NodeID] = d
		}
	}
	var applied, monitorOnly, queued, offline, failed int
	for _, d := range latestByNode {
		switch d.Status {
		case "applied":
			applied++
		case "monitor_only":
			monitorOnly++
		case "queued":
			queued++
		case "offline":
			offline++
		default:
			failed++
		}
	}
	total := len(latestByNode)
	agg := "queued"
	switch {
	case applied == total:
		agg = "applied"
	case monitorOnly == total:
		agg = "monitor_only"
	case applied+monitorOnly == total && applied > 0 && monitorOnly > 0:
		agg = "partial_applied"
	case failed > 0:
		agg = "partial_failed"
	case offline == total:
		agg = "offline"
	case queued > 0:
		agg = "queued"
	default:
		agg = "partial_failed"
	}
	db.Model(&model.AccessGrant{}).Where("id = ?", grantID).Update("sync_status", agg)
}

func buildRulesForNode(nodeID uint, grants []model.AccessGrant, now time.Time) []ws.ACLRule {
	nodeIDStr := fmt.Sprintf("%d", nodeID)
	var rules []ws.ACLRule
	for _, g := range grants {
		if g.ExpiresAt != nil && g.ExpiresAt.Before(now) {
			continue
		}
		if g.NodeIDs != "*" && !containsCSV(g.NodeIDs, nodeIDStr) {
			continue
		}
		var expUnix int64
		if g.ExpiresAt != nil {
			expUnix = g.ExpiresAt.Unix()
		}
		portRules, _ := acl.ParseRulesJSON(g.RulesJSON)
		svcs := splitCSV(g.Services)
		if len(svcs) == 0 && portRulesAllowHTTPGate(portRules) {
			svcs = []string{"*", "git", "jenkins", "admin", "biz_a", "biz_b", "biz_other"}
		}
		rules = append(rules, ws.ACLRule{
			IP:        g.IPAddress,
			Services:  svcs,
			PortRules: portRules,
			Type:      g.GrantType,
			ExpiresAt: expUnix,
		})
	}
	return rules
}

var (
	centerInfoMu      sync.Mutex
	centerInfoCacheIP map[string]bool
	centerInfoPort    int
	centerInfoAt      time.Time
)

func detectCenterHostInfo() (map[string]bool, int) {
	centerInfoMu.Lock()
	defer centerInfoMu.Unlock()
	if time.Since(centerInfoAt) < 5*time.Minute && centerInfoPort > 0 {
		return centerInfoCacheIP, centerInfoPort
	}
	ips := map[string]bool{}
	port := 443
	rawURL := strings.TrimSpace(os.Getenv("OPS_PUBLIC_URL"))
	if rawURL != "" {
		if u, err := url.Parse(rawURL); err == nil {
			if u.Scheme == "http" {
				port = 80
			}
			if pStr := u.Port(); pStr != "" {
				if p, err := strconv.Atoi(pStr); err == nil && p >= 1 && p <= 65535 {
					port = p
				}
			}
			host := strings.TrimSpace(u.Hostname())
			if host != "" {
				if ip := net.ParseIP(host); ip != nil {
					if v4 := ip.To4(); v4 != nil {
						ips[v4.String()] = true
					}
				} else if resolved, err := net.LookupHost(host); err == nil {
					for _, addr := range resolved {
						if ip := net.ParseIP(addr); ip != nil {
							if v4 := ip.To4(); v4 != nil {
								ips[v4.String()] = true
							}
						}
					}
				}
			}
		}
	}
	if ifAddrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range ifAddrs {
			if ipNet, ok := a.(*net.IPNet); ok && !ipNet.IP.IsLoopback() {
				if v4 := ipNet.IP.To4(); v4 != nil {
					ips[v4.String()] = true
				}
			}
		}
	}
	centerInfoCacheIP = ips
	centerInfoPort = port
	centerInfoAt = time.Now()
	return ips, port
}

func normalizeIPv4String(raw string) string {
	s := strings.TrimSpace(raw)
	if idx := strings.IndexByte(s, '/'); idx > 0 {
		s = s[:idx]
	}
	ip := net.ParseIP(s)
	if ip == nil {
		return ""
	}
	v4 := ip.To4()
	if v4 == nil || v4.IsLoopback() {
		return ""
	}
	return v4.String()
}

func isCenterHostNode(node *model.Node, centerIPs map[string]bool) bool {
	if node == nil {
		return false
	}
	if pub := normalizeIPv4String(node.PublicIP); pub != "" && centerIPs[pub] {
		return true
	}
	if priv := normalizeIPv4String(node.PrivateIP); priv != "" && centerIPs[priv] {
		return true
	}
	return false
}

// appendSystemAndMeshRules injects:
// 1. Center WSS Self-Lockout Safeguard: when the Center host itself is in partial/full firewall takeover,
//    always allow all managed nodes' IPs (including self hairpin IP) to reach the Center HTTPS/WSS port so
//    Agents can never be locked out of heartbeat/WSS uploads.
// 2. Per-node Inter-Node Mesh: when node.InterNodeMesh is enabled, allow other managed nodes' public & private IPs
//    on either all ports (empty InterNodeMeshPorts) or the specified port list/ranges.
func appendSystemAndMeshRules(node *model.Node, allNodes []model.Node, rules []ws.ACLRule) []ws.ACLRule {
	if node == nil || len(allNodes) == 0 {
		return rules
	}
	fwMode := strings.TrimSpace(node.FirewallMode)
	centerIPs, centerPort := detectCenterHostInfo()

	// 1. Center WSS self-lockout safeguard (always on when center host is under firewall takeover)
	if (fwMode == "full" || fwMode == "partial") && isCenterHostNode(node, centerIPs) {
		seen := map[string]bool{}
		wssPortRule := []acl.PortRule{{
			Protocol: "tcp",
			Ranges:   []acl.PortRange{{Start: centerPort, End: centerPort}},
			Spec:     strconv.Itoa(centerPort),
		}}
		for _, peer := range allNodes {
			for _, rawIP := range []string{peer.PublicIP, peer.PrivateIP} {
				ip := normalizeIPv4String(rawIP)
				if ip == "" || seen[ip] {
					continue
				}
				seen[ip] = true
				rules = append(rules, ws.ACLRule{
					IP:        ip,
					PortRules: wssPortRule,
					Type:      "center_wss_safeguard",
					ExpiresAt: 0,
				})
			}
		}
	}

	// 2. Optional per-node Inter-Node Mesh (default disabled for zero-trust isolation)
	if node.InterNodeMesh {
		spec := strings.TrimSpace(node.InterNodeMeshPorts)
		var meshPortRules []acl.PortRule
		if spec != "" && spec != "*" && !strings.EqualFold(spec, "all") && spec != "1-65535" {
			if ranges, allPorts, err := acl.ParsePortSpec(spec); err == nil && !allPorts && len(ranges) > 0 {
				meshPortRules = []acl.PortRule{{
					Protocol: "both",
					Ranges:   ranges,
					Spec:     spec,
				}}
			}
		}
		seen := map[string]bool{}
		for _, peer := range allNodes {
			if peer.ID == node.ID {
				continue
			}
			for _, rawIP := range []string{peer.PublicIP, peer.PrivateIP} {
				ip := normalizeIPv4String(rawIP)
				if ip == "" || seen[ip] {
					continue
				}
				seen[ip] = true
				rules = append(rules, ws.ACLRule{
					IP:        ip,
					PortRules: meshPortRules,
					Type:      "inter_node_mesh",
					ExpiresAt: 0,
				})
			}
		}
	}
	return rules
}

func portRulesAllowHTTPGate(portRules []acl.PortRule) bool {
	for _, r := range portRules {
		p := strings.ToLower(strings.TrimSpace(r.Protocol))
		if p != "tcp" && p != "both" {
			continue
		}
		if r.AllPorts {
			return true
		}
		for _, rg := range r.Ranges {
			if (rg.Start <= 80 && rg.End >= 80) || (rg.Start <= 443 && rg.End >= 443) {
				return true
			}
		}
	}
	return false
}

func containsCSV(csv, target string) bool {
	for _, item := range strings.Split(csv, ",") {
		if strings.TrimSpace(item) == target {
			return true
		}
	}
	return false
}

func splitCSV(csv string) []string {
	var out []string
	for _, item := range strings.Split(csv, ",") {
		if v := strings.TrimSpace(item); v != "" {
			out = append(out, v)
		}
	}
	return out
}

func (s *Scheduler) archiveOldAccessLogs() {
	if strings.TrimSpace(s.accessArchiveDir) == "" {
		return
	}
	hotDays := s.accessHotDays
	if hotDays <= 0 {
		hotDays = 7
	}
	now := time.Now()
	todayStart := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location())
	cutoff := todayStart.AddDate(0, 0, -(hotDays - 1))
	res, err := accessarchive.CompressBefore(s.db, s.accessArchiveDir, cutoff)
	if err != nil {
		log.Printf("[SCHEDULER] archive old access logs failed: %v", err)
		return
	}
	if res != nil && res.ArchivedRecords > 0 {
		log.Printf("[SCHEDULER] auto-compressed %d IP access logs across %d day(s) into gzip archives (%d B -> %d B)",
			res.ArchivedRecords, len(res.ArchivedDates), res.RawBytes, res.CompressedBytes)
	}
}

func resolveWGEndpointForSync(n *model.Node) string {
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

func buildWGConfigForNode(db *gorm.DB, node *model.Node, allNodes []model.Node, now time.Time) *ws.WGNodeConfig {
	if node == nil || !node.WGEnabled || strings.TrimSpace(node.WGVirtualIP) == "" || strings.TrimSpace(node.WGPrivateKeyEnc) == "" {
		return &ws.WGNodeConfig{Enabled: false}
	}
	key := getEncryptKey()
	if key == "" {
		return &ws.WGNodeConfig{Enabled: false}
	}
	privKey, err := crypto.DecryptAESGCM(key, node.WGPrivateKeyEnc)
	if err != nil || strings.TrimSpace(privKey) == "" {
		log.Printf("[WG] decrypt node %d private key failed: %v", node.ID, err)
		return &ws.WGNodeConfig{Enabled: false}
	}

	role := strings.ToLower(strings.TrimSpace(node.WGRole))
	if role != "hub" {
		role = "direct"
	}
	port := node.WGListenPort
	if port <= 0 {
		port = 443
	}

	cfg := &ws.WGNodeConfig{
		Enabled:    true,
		Role:       role,
		ListenPort: port,
		VirtualIP:  strings.TrimSpace(node.WGVirtualIP),
		PrivateKey: privKey,
	}

	if db == nil {
		return cfg
	}

	var peers []model.WireGuardPeer
	_ = db.Where("status = ?", "active").Find(&peers).Error

	nodeIDStr := fmt.Sprintf("%d", node.ID)
	seenPeerPub := map[string]bool{}
	seenAllowedVIP := map[string]bool{}

	for _, p := range peers {
		if p.ExpiresAt != nil && now.After(*p.ExpiresAt) {
			continue
		}
		pub := strings.TrimSpace(p.PublicKey)
		vip := strings.TrimSpace(p.VirtualIP)
		if pub == "" || vip == "" {
			continue
		}
		targeted := strings.TrimSpace(p.TargetNodeIDs) == "" || strings.TrimSpace(p.TargetNodeIDs) == "*" || containsCSV(p.TargetNodeIDs, nodeIDStr)
		isActivated := !p.Require2FA || (p.ActivatedUntil != nil && p.ActivatedUntil.After(now))

		if p.Mode == "hub" {
			// Hub node terminates the client WireGuard tunnel
			if (p.HubNodeID > 0 && node.ID == p.HubNodeID) || (p.HubNodeID == 0 && role == "hub") {
				if !seenPeerPub[pub] {
					seenPeerPub[pub] = true
					cfg.Peers = append(cfg.Peers, ws.WGPeerSpec{
						PublicKey:  pub,
						VirtualIP:  vip,
						AllowedIPs: vip + "/32",
					})
				}
			}
			// Any targeted node (including hub itself) allows traffic from activated client VIP over wg0
			if targeted && isActivated && !seenAllowedVIP[vip] {
				seenAllowedVIP[vip] = true
				cfg.AllowedVirtualIPs = append(cfg.AllowedVirtualIPs, vip)
			}
		} else {
			// Decentralized direct mode: peer connects directly to each targeted node
			if !targeted {
				continue
			}
			if !seenPeerPub[pub] {
				seenPeerPub[pub] = true
				cfg.Peers = append(cfg.Peers, ws.WGPeerSpec{
					PublicKey:  pub,
					VirtualIP:  vip,
					AllowedIPs: vip + "/32",
				})
			}
			if isActivated && !seenAllowedVIP[vip] {
				seenAllowedVIP[vip] = true
				cfg.AllowedVirtualIPs = append(cfg.AllowedVirtualIPs, vip)
			}
		}
	}

	// Hub <-> Spoke peering so centralized hub mode can forward 10.99.0.0/24 traffic to spoke nodes
	if role == "hub" {
		for i := range allNodes {
			other := &allNodes[i]
			if other.ID == node.ID || !other.WGEnabled || strings.TrimSpace(other.WGPublicKey) == "" || strings.TrimSpace(other.WGVirtualIP) == "" {
				continue
			}
			if !seenPeerPub[other.WGPublicKey] {
				seenPeerPub[other.WGPublicKey] = true
				cfg.Peers = append(cfg.Peers, ws.WGPeerSpec{
					PublicKey:  strings.TrimSpace(other.WGPublicKey),
					VirtualIP:  strings.TrimSpace(other.WGVirtualIP),
					AllowedIPs: strings.TrimSpace(other.WGVirtualIP) + "/32",
					Endpoint:   resolveWGEndpointForSync(other),
				})
			}
		}
	} else {
		for i := range allNodes {
			hubNode := &allNodes[i]
			if hubNode.ID == node.ID || !hubNode.WGEnabled || strings.ToLower(strings.TrimSpace(hubNode.WGRole)) != "hub" || strings.TrimSpace(hubNode.WGPublicKey) == "" {
				continue
			}
			if !seenPeerPub[hubNode.WGPublicKey] {
				seenPeerPub[hubNode.WGPublicKey] = true
				cfg.Peers = append(cfg.Peers, ws.WGPeerSpec{
					PublicKey:  strings.TrimSpace(hubNode.WGPublicKey),
					VirtualIP:  strings.TrimSpace(hubNode.WGVirtualIP),
					AllowedIPs: "10.99.0.0/24",
					Endpoint:   resolveWGEndpointForSync(hubNode),
				})
			}
		}
	}

	return cfg
}
