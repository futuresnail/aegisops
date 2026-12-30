package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"ops-monitor/server/internal/crypto"
	"ops-monitor/server/internal/dns"
	"ops-monitor/server/internal/model"

	"github.com/gin-gonic/gin"
)

func (s *Server) registerDNSRoutes(authGroup *gin.RouterGroup) {
	// Tickets 27-29: Multi-provider read-only DNS accounts & records
	authGroup.GET("/dns/accounts", s.handleListDNSAccounts)
	authGroup.POST("/dns/accounts", s.requireAdmin(), s.handleCreateDNSAccount)
	authGroup.PUT("/dns/accounts/:id/mode", s.requireAdmin(), s.handleUpdateDNSAccountMode)
	authGroup.DELETE("/dns/accounts/:id", s.requireAdmin(), s.handleDeleteDNSAccount)
	authGroup.POST("/dns/accounts/:id/test", s.requireAdmin(), s.handleTestDNSAccount)

	authGroup.GET("/dns/domains", s.handleListManagedDomains)
	authGroup.GET("/dns/domains/:id/records", s.handleListDomainRecords)
	authGroup.POST("/dns/domains/:id/sync", s.requireWriteRole(), s.handleSyncDomain)

	// Controlled Read-Write DNS record management (admin-only + requires account ReadOnlyOnly == false)
	authGroup.POST("/dns/domains/:id/records", s.requireAdmin(), s.handleCreateDNSRecord)
	authGroup.PUT("/dns/domains/:id/records/:recordId", s.requireAdmin(), s.handleUpdateDNSRecord)
	authGroup.DELETE("/dns/domains/:id/records/:recordId", s.requireAdmin(), s.handleDeleteDNSRecord)

	// Ticket 30: Manual node correlation override
	authGroup.POST("/dns/domains/:id/correlate-manual", s.requireWriteRole(), s.handleManualCorrelate)

	// Ticket 31: DNS change alerts & acknowledgement
	authGroup.GET("/dns/changes", s.handleListDNSChanges)
	authGroup.POST("/dns/changes/:id/ack", s.requireWriteRole(), s.handleAckDNSChange)

	// Ticket 32 & 33: TLS certificate & domain registration expiry
	authGroup.POST("/dns/domains/:id/check-tls", s.requireWriteRole(), s.handleCheckDomainTLS)
	authGroup.POST("/dns/domains/:id/check-expiry", s.requireWriteRole(), s.handleCheckDomainExpiry)
	authGroup.POST("/dns/domains/:id/manual-expiry", s.requireWriteRole(), s.handleSetManualExpiry)

	// Tickets 24-26 & 34: DDoS high-defense profiles & DNS failover drills
	authGroup.GET("/ddos/profiles", s.handleListDDoSProfiles)
	authGroup.POST("/ddos/profiles", s.requireAdmin(), s.handleCreateDDoSProfile)
	authGroup.GET("/dns/failover/policies", s.handleListFailoverPolicies)
	authGroup.POST("/dns/failover/policies", s.requireAdmin(), s.handleCreateFailoverPolicy)
	authGroup.POST("/dns/failover/policies/:id/drill", s.requireWriteRole(), s.handleRunFailoverDrill)
}

func (s *Server) buildProvider(acct *model.DNSAccount) (dns.ReadOnlyProvider, error) {
	secret, err := crypto.DecryptAESGCM(s.cfg.EncryptKey, acct.SecretEnc)
	if err != nil {
		return nil, fmt.Errorf("凭据解密失败: %w", err)
	}
	switch acct.Provider {
	case "aliyun":
		return dns.NewAliyunProvider(acct.AccessKeyID, secret, ""), nil
	case "dnspod":
		return dns.NewDNSPodProvider(acct.AccessKeyID, secret, ""), nil
	case "cloudflare":
		return dns.NewCloudflareProvider(secret, ""), nil
	default:
		return nil, fmt.Errorf("不支持的 DNS 厂商: %s", acct.Provider)
	}
}

func (s *Server) handleListDNSAccounts(c *gin.Context) {
	var accounts []model.DNSAccount
	s.db.Order("id asc").Find(&accounts)
	// Never echo full keys or secrets
	for i := range accounts {
		accounts[i].AccessKeyID = dns.MaskKey(accounts[i].AccessKeyID)
		accounts[i].SecretEnc = ""
	}
	c.JSON(http.StatusOK, accounts)
}

func (s *Server) handleCreateDNSAccount(c *gin.Context) {
	user := c.MustGet("user").(*model.User)
	var req struct {
		Alias         string `json:"alias" binding:"required"`
		Provider      string `json:"provider" binding:"required,oneof=aliyun dnspod cloudflare"`
		AuthMode      string `json:"auth_mode"`
		DiscoveryMode string `json:"discovery_mode"` // auto, manual
		ManualDomains string `json:"manual_domains"`
		AccessKeyID   string `json:"access_key_id"`
		Secret        string `json:"secret" binding:"required"`
		ReadOnlyOnly  *bool  `json:"read_only_only"` // defaults to true unless explicitly set false
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "参数错误: " + err.Error()})
		return
	}
	secretEnc, err := crypto.EncryptAESGCM(s.cfg.EncryptKey, req.Secret)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "凭据加密失败"})
		return
	}
	ro := true
	if req.ReadOnlyOnly != nil {
		ro = *req.ReadOnlyOnly
	}
	acct := model.DNSAccount{
		Alias:         strings.TrimSpace(req.Alias),
		Provider:      req.Provider,
		AuthMode:      defaultStr(req.AuthMode, "access_key"),
		DiscoveryMode: defaultStr(req.DiscoveryMode, "auto"),
		ManualDomains: strings.TrimSpace(req.ManualDomains),
		AccessKeyID:   strings.TrimSpace(req.AccessKeyID),
		SecretEnc:     secretEnc,
		ReadOnlyOnly:  ro,
		Enabled:       true,
	}
	if err := s.db.Create(&acct).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "保存账号失败"})
		return
	}
	// If manual domains are specified, register them immediately for scoped query without ListDomains permission
	if acct.DiscoveryMode == "manual" && acct.ManualDomains != "" {
		for _, d := range strings.Split(acct.ManualDomains, ",") {
			dn := strings.ToLower(strings.TrimSpace(d))
			if dn == "" {
				continue
			}
			s.db.FirstOrCreate(&model.ManagedDomain{}, model.ManagedDomain{
				AccountID:  acct.ID,
				Provider:   acct.Provider,
				DomainName: dn,
				SyncStatus: "pending",
			})
		}
	} else if acct.DiscoveryMode == "auto" {
		if prov, pErr := s.buildProvider(&acct); pErr == nil {
			ctx, cancel := context.WithTimeout(c.Request.Context(), 10*time.Second)
			defer cancel()
			if page, lErr := prov.ListDomains(ctx, 1, 50); lErr == nil {
				now := time.Now()
				s.db.Model(&acct).Updates(map[string]any{"last_test_ok": true, "last_error": "", "last_sync_at": &now})
				acct.LastTestOK = true
				for _, item := range page.Items {
					dn := strings.ToLower(strings.TrimSpace(item.DomainName))
					if dn == "" {
						continue
					}
					s.db.FirstOrCreate(&model.ManagedDomain{}, model.ManagedDomain{
						AccountID:      acct.ID,
						Provider:       acct.Provider,
						DomainName:     dn,
						ProviderZoneID: item.ZoneID,
						SyncStatus:     "pending",
					})
				}
			} else {
				s.db.Model(&acct).Updates(map[string]any{"last_test_ok": false, "last_error": lErr.Error()})
				acct.LastTestOK = false
				acct.LastError = lErr.Error()
			}
		}
	}

	s.db.Create(&model.AuditLog{
		Actor:    user.Username,
		Action:   "dns_account_create",
		Target:   acct.Alias,
		ClientIP: s.clientIP(c),
		Detail:   fmt.Sprintf("新增 DNS 账号 %s (%s, 发现模式=%s, 只读=%v)", acct.Alias, acct.Provider, acct.DiscoveryMode, acct.ReadOnlyOnly),
	})
	acct.AccessKeyID = dns.MaskKey(acct.AccessKeyID)
	acct.SecretEnc = ""
	c.JSON(http.StatusCreated, acct)
}

func (s *Server) handleUpdateDNSAccountMode(c *gin.Context) {
	user := c.MustGet("user").(*model.User)
	id, _ := strconv.Atoi(c.Param("id"))
	var acct model.DNSAccount
	if err := s.db.First(&acct, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "DNS 账号不存在"})
		return
	}
	var req struct {
		ReadOnlyOnly bool `json:"read_only_only"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "参数错误"})
		return
	}
	if err := s.db.Model(&acct).Update("read_only_only", req.ReadOnlyOnly).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "更新账号权限模式失败"})
		return
	}
	modeLabel := "受控读写模式"
	if req.ReadOnlyOnly {
		modeLabel = "只读安全模式"
	}
	s.db.Create(&model.AuditLog{
		Actor:    user.Username,
		Action:   "dns_account_mode_update",
		Target:   acct.Alias,
		ClientIP: s.clientIP(c),
		Detail:   fmt.Sprintf("切换 DNS 账号 %s 为 %s", acct.Alias, modeLabel),
	})
	c.JSON(http.StatusOK, gin.H{"id": acct.ID, "read_only_only": req.ReadOnlyOnly})
}

func (s *Server) handleDeleteDNSAccount(c *gin.Context) {
	id, _ := strconv.Atoi(c.Param("id"))
	s.db.Where("account_id = ?", id).Delete(&model.DNSRecordCache{})
	s.db.Where("account_id = ?", id).Delete(&model.ManagedDomain{})
	s.db.Delete(&model.DNSAccount{}, id)
	c.JSON(http.StatusOK, gin.H{"deleted": id})
}

func (s *Server) handleTestDNSAccount(c *gin.Context) {
	id, _ := strconv.Atoi(c.Param("id"))
	var acct model.DNSAccount
	if err := s.db.First(&acct, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "账号不存在"})
		return
	}
	prov, err := s.buildProvider(&acct)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 12*time.Second)
	defer cancel()

	if acct.DiscoveryMode == "manual" {
		// In manual discovery mode, validate against first configured domain without needing ListDomains permission
		firstDomain := strings.TrimSpace(strings.Split(acct.ManualDomains, ",")[0])
		if firstDomain == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "手动模式未配置任何域名"})
			return
		}
		_, err = prov.ListRecords(ctx, firstDomain, "", 1, 1)
	} else {
		err = prov.TestConnection(ctx)
	}

	if err != nil {
		s.db.Model(&acct).Updates(map[string]any{"last_test_ok": false, "last_error": err.Error()})
		c.JSON(http.StatusBadGateway, gin.H{"ok": false, "error": err.Error()})
		return
	}
	s.db.Model(&acct).Updates(map[string]any{"last_test_ok": true, "last_error": ""})
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) handleListManagedDomains(c *gin.Context) {
	q := s.db.Model(&model.ManagedDomain{})
	if acctID := c.Query("account_id"); acctID != "" {
		q = q.Where("account_id = ?", acctID)
	}
	if prov := c.Query("provider"); prov != "" {
		q = q.Where("provider = ?", prov)
	}
	var domains []model.ManagedDomain
	q.Order("id asc").Find(&domains)
	c.JSON(http.StatusOK, domains)
}

func (s *Server) handleListDomainRecords(c *gin.Context) {
	id, _ := strconv.Atoi(c.Param("id"))
	var domain model.ManagedDomain
	if err := s.db.First(&domain, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "域名不存在"})
		return
	}
	q := s.db.Model(&model.DNSRecordCache{}).Where("domain_id = ? AND account_id = ?", domain.ID, domain.AccountID)
	if rtype := strings.ToUpper(strings.TrimSpace(c.Query("type"))); rtype != "" && rtype != "ALL" {
		q = q.Where("type = ?", rtype)
	}
	if kw := strings.TrimSpace(c.Query("q")); kw != "" {
		like := "%" + kw + "%"
		q = q.Where("rr LIKE ? OR value LIKE ? OR remark LIKE ?", like, like, like)
	}
	page, _ := strconv.Atoi(defaultStr(c.Query("page"), "1"))
	pageSize, _ := strconv.Atoi(defaultStr(c.Query("page_size"), "20"))
	if page < 1 {
		page = 1
	}
	if pageSize < 1 || pageSize > 200 {
		pageSize = 20
	}
	var total int64
	q.Count(&total)
	var items []model.DNSRecordCache
	q.Order("id asc").Offset((page - 1) * pageSize).Limit(pageSize).Find(&items)

	c.JSON(http.StatusOK, gin.H{
		"domain":    domain,
		"total":     total,
		"page":      page,
		"page_size": pageSize,
		"items":     items,
		"notice":    "当前展示云解析控制台只读配置，不直接代表公网生效；若与实际解析不符请核对权威 DNS 与子域委派。",
	})
}

func (s *Server) handleSyncDomain(c *gin.Context) {
	user := c.MustGet("user").(*model.User)
	id, _ := strconv.Atoi(c.Param("id"))
	var domain model.ManagedDomain
	if err := s.db.First(&domain, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "域名不存在"})
		return
	}
	var acct model.DNSAccount
	if err := s.db.First(&acct, domain.AccountID).Error; err != nil || !acct.Enabled {
		c.JSON(http.StatusBadRequest, gin.H{"error": "关联 DNS 账号不可用"})
		return
	}
	prov, err := s.buildProvider(&acct)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	ctx, cancel := context.WithTimeout(c.Request.Context(), 20*time.Second)
	defer cancel()

	// Fetch ALL pages; if any page fails, abort diffing to prevent false batch-delete alerts!
	records, err := dns.FetchAllRecords(ctx, prov, domain.DomainName, domain.ProviderZoneID, 100)
	if err != nil {
		status := "error"
		if errors.Is(err, dns.ErrUnauthorized) {
			status = "unauthorized"
		} else if errors.Is(err, dns.ErrForbidden) {
			status = "unauthorized"
		} else if errors.Is(err, dns.ErrRateLimited) {
			status = "rate_limited"
		} else if domain.LastSuccessSyncAt != nil {
			status = "stale"
		}
		s.db.Model(&domain).Updates(map[string]any{"sync_status": status, "sync_error": err.Error()})
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error(), "sync_status": status})
		return
	}

	// Ticket 31: Load previous complete snapshot for diff
	var lastSnap model.DNSSnapshot
	hasPrev := s.db.Where("domain_id = ? AND account_id = ? AND complete = ?", domain.ID, domain.AccountID, true).
		Order("captured_at desc").First(&lastSnap).Error == nil

	var prevRecords []dns.RecordItem
	if hasPrev {
		_ = json.Unmarshal([]byte(lastSnap.PayloadJSON), &prevRecords)
	}
	diffs := dns.DiffSnapshots(prevRecords, records, !hasPrev, true)

	// Persist new complete snapshot & cache records
	snapBytes, _ := json.Marshal(records)
	sum := sha256.Sum256(snapBytes)
	now := time.Now()
	s.db.Create(&model.DNSSnapshot{
		DomainID:    domain.ID,
		AccountID:   domain.AccountID,
		RecordCount: len(records),
		Hash:        hex.EncodeToString(sum[:]),
		PayloadJSON: string(snapBytes),
		Complete:    true,
		CapturedAt:  now,
	})
	s.db.Where("domain_id = ? AND account_id = ?", domain.ID, domain.AccountID).Delete(&model.DNSRecordCache{})
	for _, r := range records {
		s.db.Create(&model.DNSRecordCache{
			DomainID:         domain.ID,
			AccountID:        domain.AccountID,
			ProviderRecordID: r.RecordID,
			RR:               r.RR,
			Type:             r.Type,
			Value:            r.Value,
			Line:             r.Line,
			TTL:              r.TTL,
			Enabled:          r.Enabled,
			Proxied:          r.Proxied,
			Remark:           r.Remark,
		})
	}

	for _, d := range diffs {
		s.db.Create(&model.DNSChangeEvent{
			DomainID:    domain.ID,
			AccountID:   domain.AccountID,
			DomainName:  domain.DomainName,
			ChangeType:  d.ChangeType,
			RR:          d.RR,
			RecordType:  d.RecordType,
			Severity:    d.Severity,
			DiffSummary: d.DiffSummary,
			DetectedAt:  now,
		})
		s.alertEngine.Fire(0, domain.DomainName, d.Severity, "dns",
			fmt.Sprintf("DNS 解析变更 (%s): %s.%s", d.ChangeType, d.RR, domain.DomainName),
			d.DiffSummary)
	}

	// Ticket 30: Correlate against managed nodes
	var nodes []model.Node
	s.db.Find(&nodes)
	refs := make([]dns.NodeRef, 0, len(nodes))
	for _, n := range nodes {
		refs = append(refs, dns.NodeRef{ID: n.ID, Name: n.Name, PublicIP: n.PublicIP, PrivateIP: n.PrivateIP})
	}
	corr := dns.CorrelateDomainToNodes(domain.DomainName, records, refs, domain.ManualNodeID)
	var idStrs []string
	for _, nid := range corr.MatchedNodeIDs {
		idStrs = append(idStrs, strconv.FormatUint(uint64(nid), 10))
	}

	// Ticket 34: DDoS alignment check if a profile is linked
	ddosState, ddosNote := "unconfigured", "未关联高防实例"
	if domain.DDoSProfileID != nil {
		var prof model.DDoSProfile
		if s.db.First(&prof, *domain.DDoSProfileID).Error == nil {
			res := dns.CheckDDoSAlignment(records, &dns.DDoSAlignmentInput{
				ExpectedTarget: prof.ExpectedTarget,
				OriginIPs:      strings.Split(prof.OriginIPs, ","),
				AccessMode:     prof.AccessMode,
			})
			ddosState = res.State
			ddosNote = strings.Join(res.Findings, "；")
		}
	}

	domain.RecordCount = len(records)
	domain.SyncStatus = "ok"
	domain.SyncError = ""
	domain.LastSuccessSyncAt = &now
	domain.CorrelationStatus = corr.Status
	domain.MatchedNodeIDs = strings.Join(idStrs, ",")
	domain.CorrelationBasis = corr.Basis
	domain.DDoSCheckState = ddosState
	domain.DDoSCheckNote = ddosNote
	if err := s.db.Model(&domain).Select(
		"RecordCount", "SyncStatus", "SyncError", "LastSuccessSyncAt",
		"CorrelationStatus", "MatchedNodeIDs", "CorrelationBasis",
		"DDoSCheckState", "DDoSCheckNote",
	).Updates(&domain).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "保存域名同步状态失败: " + err.Error()})
		return
	}
	s.db.Create(&model.AuditLog{
		Actor:    user.Username,
		Action:   "dns_sync",
		Target:   domain.DomainName,
		ClientIP: s.clientIP(c),
		Detail:   fmt.Sprintf("只读同步域名 %s 成功（共 %d 条记录，变更 %d 条；TXT 值已脱敏）", domain.DomainName, len(records), len(diffs)),
	})

	c.JSON(http.StatusOK, gin.H{
		"record_count": len(records),
		"changes":      len(diffs),
		"correlation":  corr,
		"ddos_state":   ddosState,
	})
}

func (s *Server) resolveWritableProvider(domainID int) (*model.ManagedDomain, *model.DNSAccount, dns.WritableProvider, error) {
	var domain model.ManagedDomain
	if err := s.db.First(&domain, domainID).Error; err != nil {
		return nil, nil, nil, fmt.Errorf("域名不存在")
	}
	var acct model.DNSAccount
	if err := s.db.First(&acct, domain.AccountID).Error; err != nil || !acct.Enabled {
		return nil, nil, nil, fmt.Errorf("关联 DNS 账号不可用")
	}
	if acct.ReadOnlyOnly {
		return nil, nil, nil, fmt.Errorf("该 DNS 账号处于只读模式，禁止写入解析记录")
	}
	prov, err := s.buildProvider(&acct)
	if err != nil {
		return nil, nil, nil, err
	}
	wp, ok := prov.(dns.WritableProvider)
	if !ok {
		return nil, nil, nil, fmt.Errorf("当前厂商适配器不支持写入")
	}
	return &domain, &acct, wp, nil
}

func (s *Server) handleCreateDNSRecord(c *gin.Context) {
	user := c.MustGet("user").(*model.User)
	id, _ := strconv.Atoi(c.Param("id"))
	domain, acct, wp, err := s.resolveWritableProvider(id)
	if err != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": err.Error()})
		return
	}
	var req dns.WriteRecordRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 15*time.Second)
	defer cancel()
	recID, err := wp.CreateRecord(ctx, domain.DomainName, domain.ProviderZoneID, req)
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		return
	}
	s.db.Create(&model.DNSRecordCache{
		DomainID:         domain.ID,
		AccountID:        acct.ID,
		ProviderRecordID: recID,
		RR:               req.RR,
		Type:             strings.ToUpper(req.Type),
		Value:            req.Value,
		Line:             defaultStr(req.Line, "默认"),
		TTL:              defaultInt(req.TTL, 600),
		Enabled:          true,
		Proxied:          req.Proxied,
		Remark:           req.Remark,
	})
	s.db.Create(&model.AuditLog{
		Actor:    user.Username,
		Action:   "dns_record_write",
		Target:   fmt.Sprintf("%s.%s", req.RR, domain.DomainName),
		ClientIP: s.clientIP(c),
		Detail:   fmt.Sprintf("新增解析 %s %s -> %s (TTL=%d)", req.RR, req.Type, dns.RedactTXT(req.Type, req.Value), req.TTL),
	})
	c.JSON(http.StatusCreated, gin.H{"record_id": recID})
}

func (s *Server) handleUpdateDNSRecord(c *gin.Context) {
	user := c.MustGet("user").(*model.User)
	id, _ := strconv.Atoi(c.Param("id"))
	recID := c.Param("recordId")
	domain, _, wp, err := s.resolveWritableProvider(id)
	if err != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": err.Error()})
		return
	}
	var req dns.WriteRecordRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	req.RecordID = recID
	ctx, cancel := context.WithTimeout(c.Request.Context(), 15*time.Second)
	defer cancel()
	if err := wp.UpdateRecord(ctx, domain.DomainName, domain.ProviderZoneID, req); err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		return
	}
	s.db.Model(&model.DNSRecordCache{}).
		Where("domain_id = ? AND provider_record_id = ?", domain.ID, recID).
		Updates(map[string]any{
			"rr":      req.RR,
			"type":    strings.ToUpper(req.Type),
			"value":   req.Value,
			"line":    defaultStr(req.Line, "默认"),
			"ttl":     defaultInt(req.TTL, 600),
			"enabled": req.Enabled,
			"proxied": req.Proxied,
			"remark":  req.Remark,
		})
	s.db.Create(&model.AuditLog{
		Actor:    user.Username,
		Action:   "dns_record_write",
		Target:   fmt.Sprintf("%s.%s", req.RR, domain.DomainName),
		ClientIP: s.clientIP(c),
		Detail:   fmt.Sprintf("修改解析 %s %s -> %s (启停=%v)", req.RR, req.Type, dns.RedactTXT(req.Type, req.Value), req.Enabled),
	})
	c.JSON(http.StatusOK, gin.H{"updated": recID})
}

func (s *Server) handleDeleteDNSRecord(c *gin.Context) {
	user := c.MustGet("user").(*model.User)
	id, _ := strconv.Atoi(c.Param("id"))
	recID := c.Param("recordId")
	domain, _, wp, err := s.resolveWritableProvider(id)
	if err != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": err.Error()})
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 15*time.Second)
	defer cancel()
	if err := wp.DeleteRecord(ctx, domain.DomainName, domain.ProviderZoneID, recID); err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		return
	}
	s.db.Where("domain_id = ? AND provider_record_id = ?", domain.ID, recID).Delete(&model.DNSRecordCache{})
	s.db.Create(&model.AuditLog{
		Actor:    user.Username,
		Action:   "dns_record_delete",
		Target:   domain.DomainName,
		ClientIP: s.clientIP(c),
		Detail:   fmt.Sprintf("删除解析记录 ID=%s (%s)", recID, domain.DomainName),
	})
	c.JSON(http.StatusOK, gin.H{"deleted": recID})
}

func (s *Server) handleManualCorrelate(c *gin.Context) {
	id, _ := strconv.Atoi(c.Param("id"))
	var req struct {
		NodeID *uint  `json:"node_id"`
		Basis  string `json:"basis"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	status := "manual_override"
	if req.NodeID == nil || *req.NodeID == 0 {
		status = "unmatched"
	}
	s.db.Model(&model.ManagedDomain{}).Where("id = ?", id).Updates(map[string]any{
		"manual_node_id":     req.NodeID,
		"correlation_status": status,
		"correlation_basis":  defaultStr(req.Basis, "人工纠正节点关联（不自动变更访问权限）"),
	})
	c.JSON(http.StatusOK, gin.H{"status": status})
}

func (s *Server) handleListDNSChanges(c *gin.Context) {
	var events []model.DNSChangeEvent
	s.db.Order("detected_at desc").Limit(100).Find(&events)
	c.JSON(http.StatusOK, events)
}

func (s *Server) handleAckDNSChange(c *gin.Context) {
	user := c.MustGet("user").(*model.User)
	id, _ := strconv.Atoi(c.Param("id"))
	now := time.Now()
	s.db.Model(&model.DNSChangeEvent{}).Where("id = ?", id).Updates(map[string]any{
		"acknowledged":    true,
		"acknowledged_by": user.Username,
		"acknowledged_at": &now,
	})
	c.JSON(http.StatusOK, gin.H{"acknowledged": id})
}

func (s *Server) handleCheckDomainTLS(c *gin.Context) {
	id, _ := strconv.Atoi(c.Param("id"))
	var domain model.ManagedDomain
	if err := s.db.First(&domain, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "域名不存在"})
		return
	}
	res := dns.CheckTLS(c.Request.Context(), domain.DomainName, 443, []int{30, 14, 7, 1})
	updates := map[string]any{
		"tls_status":     res.Status,
		"tls_issuer":     res.Issuer,
		"tls_checked_at": &res.CheckedAt,
		"tls_error":      res.ErrorMessage,
	}
	if !res.ExpiresAt.IsZero() {
		updates["tls_expires_at"] = &res.ExpiresAt
	}
	s.db.Model(&domain).Updates(updates)
	c.JSON(http.StatusOK, res)
}

func (s *Server) handleCheckDomainExpiry(c *gin.Context) {
	id, _ := strconv.Atoi(c.Param("id"))
	var domain model.ManagedDomain
	if err := s.db.First(&domain, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "域名不存在"})
		return
	}
	res := dns.FetchRDAPExpiry(c.Request.Context(), domain.DomainName, "")
	now := time.Now()
	updates := map[string]any{
		"expiry_source":     res.Source,
		"expiry_checked_at": &now,
	}
	if res.Registrar != "" {
		updates["registrar"] = res.Registrar
	}
	if res.ExpiresAt != nil {
		updates["domain_expires_at"] = res.ExpiresAt
	}
	s.db.Model(&domain).Updates(updates)
	c.JSON(http.StatusOK, res)
}

func (s *Server) handleSetManualExpiry(c *gin.Context) {
	id, _ := strconv.Atoi(c.Param("id"))
	var req struct {
		Registrar string `json:"registrar"`
		ExpiresAt string `json:"expires_at" binding:"required"` // YYYY-MM-DD
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	t, err := time.Parse("2006-01-02", req.ExpiresAt)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "日期格式须为 YYYY-MM-DD"})
		return
	}
	now := time.Now()
	s.db.Model(&model.ManagedDomain{}).Where("id = ?", id).Updates(map[string]any{
		"registrar":         defaultStr(req.Registrar, "手工登记"),
		"expiry_source":     "manual",
		"domain_expires_at": &t,
		"expiry_checked_at": &now,
	})
	c.JSON(http.StatusOK, gin.H{"status": "saved", "source": "manual"})
}

func (s *Server) handleListDDoSProfiles(c *gin.Context) {
	var list []model.DDoSProfile
	s.db.Order("id asc").Find(&list)
	c.JSON(http.StatusOK, list)
}

func (s *Server) handleCreateDDoSProfile(c *gin.Context) {
	var p model.DDoSProfile
	if err := c.ShouldBindJSON(&p); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	// Manual registration must never be marked as vendor-verified
	if p.Provider == "manual_vendor" {
		p.VerifiedByVendor = false
	}
	s.db.Create(&p)
	c.JSON(http.StatusCreated, p)
}

func (s *Server) handleListFailoverPolicies(c *gin.Context) {
	var list []model.FailoverPolicy
	s.db.Order("id asc").Find(&list)
	c.JSON(http.StatusOK, list)
}

func (s *Server) handleCreateFailoverPolicy(c *gin.Context) {
	var pol model.FailoverPolicy
	if err := c.ShouldBindJSON(&pol); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	// Enforce safe defaults: dry-run enabled and naked-origin fallback blocked
	pol.DryRunOnly = true
	pol.BlockNakedOriginFallback = true
	s.db.Create(&pol)
	c.JSON(http.StatusCreated, pol)
}

func (s *Server) handleRunFailoverDrill(c *gin.Context) {
	user := c.MustGet("user").(*model.User)
	id, _ := strconv.Atoi(c.Param("id"))
	var pol model.FailoverPolicy
	if err := s.db.First(&pol, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "演练策略不存在"})
		return
	}
	var req struct {
		ConsecutiveFailures int               `json:"consecutive_failures"`
		Probes              []dns.ProbeResult `json:"probes"`
		OriginIPs           []string          `json:"origin_ips"`
	}
	_ = c.ShouldBindJSON(&req)
	res := dns.EvaluateFailoverDrill(dns.FailoverDrillInput{
		RR:                       pol.RR,
		PrimaryTarget:            pol.PrimaryTarget,
		BackupTarget:             pol.BackupTarget,
		OriginIPs:                req.OriginIPs,
		FailThreshold:            pol.FailThreshold,
		ConsecutiveFailures:      req.ConsecutiveFailures,
		CooldownSeconds:          pol.CooldownSeconds,
		LastSwitchAt:             pol.LastDrillAt,
		TTL:                      pol.TTLAdvisory,
		DryRunOnly:               pol.DryRunOnly,
		WriteAuthorized:          pol.WriteAuthorized,
		ApprovedBy:               user.Username,
		BlockNakedOriginFallback: pol.BlockNakedOriginFallback,
		Probes:                   req.Probes,
	}, time.Now())

	now := time.Now()
	s.db.Model(&pol).Updates(map[string]any{"last_drill_status": res.Mode, "last_drill_at": &now})
	s.db.Create(&model.AuditLog{
		Actor:    user.Username,
		Action:   "dns_failover_drill",
		Target:   pol.RR,
		ClientIP: s.clientIP(c),
		Detail:   fmt.Sprintf("故障切换演练 (%s): %s | %s", res.Mode, res.DiffPreview, res.Reason),
	})
	c.JSON(http.StatusOK, res)
}
