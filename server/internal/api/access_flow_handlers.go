package api

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"ops-monitor/server/internal/accessarchive"
	"ops-monitor/server/internal/model"

	"github.com/gin-gonic/gin"
)

type AccessFlowDTO struct {
	Source     string  `json:"source"`
	SourceLon  float64 `json:"source_lon"`
	SourceLat  float64 `json:"source_lat"`
	Domestic   bool    `json:"domestic"`
	Target     string  `json:"target"`
	TargetNode string  `json:"target_node"`
	IP         string  `json:"ip"`
	UniqueIPs  int     `json:"unique_ips"`
	Count      int     `json:"count"`
	Service    string  `json:"service"`
	Action     string  `json:"action"` // "allow" | "deny"
	LastSeenAt string  `json:"last_seen_at"`
}

type geoCacheEntry struct {
	City      string
	Lon       float64
	Lat       float64
	Domestic  bool
	ExpiresAt time.Time
}

var (
	geoCacheMu sync.RWMutex
	geoCache   = map[string]geoCacheEntry{}
	geoHTTP    = &http.Client{Timeout: 1500 * time.Millisecond}
)

var knownRegionCoords = map[string][2]float64{
	"广州":   {113.26, 23.13},
	"上海":   {121.47, 31.23},
	"深圳":   {114.06, 22.54},
	"香港":   {114.17, 22.32},
	"北京":   {116.40, 39.90},
	"成都":   {104.06, 30.67},
	"杭州":   {120.15, 30.27},
	"宁波":   {121.55, 29.87},
	"武汉":   {114.30, 30.60},
	"南京":   {118.80, 32.06},
	"西安":   {108.94, 34.34},
	"重庆":   {106.55, 29.56},
	"青岛":   {120.38, 36.07},
	"天津":   {117.20, 39.08},
	"苏州":   {120.58, 31.30},
	"无锡":   {120.31, 31.49},
	"宿迁":   {118.28, 33.96},
	"嘉兴":   {120.75, 30.75},
	"温州":   {120.70, 28.00},
	"金华":   {119.65, 29.08},
	"绍兴":   {120.58, 30.00},
	"合肥":   {117.23, 31.82},
	"郑州":   {113.62, 34.75},
	"长沙":   {112.94, 28.23},
	"福州":   {119.30, 26.08},
	"厦门":   {118.09, 24.48},
	"泉州":   {118.68, 24.87},
	"南昌":   {115.86, 28.68},
	"济南":   {117.12, 36.65},
	"烟台":   {121.45, 37.46},
	"沈阳":   {123.43, 41.80},
	"大连":   {121.61, 38.91},
	"哈尔滨":  {126.53, 45.80},
	"长春":   {125.32, 43.82},
	"昆明":   {102.83, 24.88},
	"贵阳":   {106.63, 26.65},
	"南宁":   {108.37, 22.82},
	"海口":   {110.20, 20.04},
	"太原":   {112.55, 37.87},
	"呼和浩特": {111.75, 40.84},
	"乌兰察布": {113.13, 41.00},
	"张家口":  {114.88, 40.82},
	"廊坊":   {116.70, 39.52},
	"乌鲁木齐": {87.62, 43.83},
	"兰州":   {103.83, 36.06},
	"银川":   {106.23, 38.49},
	"西宁":   {101.78, 36.62},
	"拉萨":   {91.17, 29.65},
	"佛山":   {113.12, 23.02},
	"东莞":   {113.75, 23.02},
	"珠海":   {113.58, 22.27},
	"惠州":   {114.42, 23.11},
	"河源":   {114.70, 23.74},
	"清远":   {113.06, 23.68},
	"绵阳":   {104.68, 31.47},
	"十堰":   {110.80, 32.63},
	"襄阳":   {112.12, 32.01},
	"台北":   {121.56, 25.03},
	"澳门":   {113.54, 22.20},
	"石家庄":  {114.51, 38.04},
	"伦敦":   {-0.12, 51.50},
	"纽约":   {-74.00, 40.70},
	"新加坡":  {103.80, 1.35},
	"悉尼":   {151.20, -33.87},
	"旧金山":  {-122.40, 37.77},
	"洛杉矶":  {-118.24, 34.05},
	"东京":   {139.69, 35.69},
	"首尔":   {126.98, 37.57},
	"法兰克福": {8.68, 50.11},
	"圣保罗":  {-46.60, -23.55},
}

func isPrivateOrLoopbackIP(ipStr string) bool {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil {
		return true
	}
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified()
}

func lookupIPGeo(ipStr string) (city string, lon, lat float64, domestic bool) {
	ipStr = strings.TrimSpace(ipStr)
	if isPrivateOrLoopbackIP(ipStr) {
		return "内网/本地", 116.40, 39.90, true
	}

	geoCacheMu.RLock()
	if ent, ok := geoCache[ipStr]; ok && time.Now().Before(ent.ExpiresAt) {
		geoCacheMu.RUnlock()
		return ent.City, ent.Lon, ent.Lat, ent.Domestic
	}
	geoCacheMu.RUnlock()

	var respData struct {
		Status     string  `json:"status"`
		Country    string  `json:"country"`
		CountryCod string  `json:"countryCode"`
		RegionName string  `json:"regionName"`
		City       string  `json:"city"`
		Lat        float64 `json:"lat"`
		Lon        float64 `json:"lon"`
	}
	url := fmt.Sprintf("http://ip-api.com/json/%s?lang=zh-CN&fields=status,country,countryCode,regionName,city,lat,lon", ipStr)
	if resp, err := geoHTTP.Get(url); err == nil {
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			_ = json.NewDecoder(resp.Body).Decode(&respData)
		}
	}

	if respData.Status == "success" && (respData.Lat != 0 || respData.Lon != 0) {
		cName := strings.TrimSuffix(strings.TrimSpace(respData.City), "市")
		if cName == "" {
			cName = strings.TrimSpace(respData.RegionName)
		}
		if cName == "" {
			cName = strings.TrimSpace(respData.Country)
		}
		dom := respData.CountryCod == "CN" || respData.CountryCod == "HK" || respData.CountryCod == "TW" || respData.CountryCod == "MO" ||
			strings.Contains(respData.Country, "中国") || strings.Contains(respData.Country, "香港")
		ent := geoCacheEntry{
			City:      cName,
			Lon:       respData.Lon,
			Lat:       respData.Lat,
			Domestic:  dom,
			ExpiresAt: time.Now().Add(24 * time.Hour),
		}
		geoCacheMu.Lock()
		if len(geoCache) > 2000 {
			geoCache = map[string]geoCacheEntry{}
		}
		geoCache[ipStr] = ent
		geoCacheMu.Unlock()
		return ent.City, ent.Lon, ent.Lat, ent.Domestic
	}

	// Offline / rate-limited fallback: cache briefly for 10m
	ent := geoCacheEntry{
		City:      "未知区域",
		Lon:       116.40,
		Lat:       39.90,
		Domestic:  true,
		ExpiresAt: time.Now().Add(10 * time.Minute),
	}
	geoCacheMu.Lock()
	geoCache[ipStr] = ent
	geoCacheMu.Unlock()
	return ent.City, ent.Lon, ent.Lat, ent.Domestic
}

func resolveNodeCity(n model.Node) string {
	for city := range knownRegionCoords {
		if strings.Contains(n.Region, city) || strings.Contains(n.Name, city) {
			return city
		}
	}
	if n.PublicIP != "" && !isPrivateOrLoopbackIP(n.PublicIP) {
		c, _, _, _ := lookupIPGeo(n.PublicIP)
		if c != "" && c != "未知区域" && c != "内网/本地" {
			return c
		}
	}
	return "广州"
}

// handleOverviewAccessFlows returns region-aggregated allow & deny IP access flows for the Overview map.
// Multiple hits from the same (source region -> target region, action) are automatically merged into a single route with hit counts.
func (s *Server) handleOverviewAccessFlows(c *gin.Context) {
	var nodes []model.Node
	s.db.Order("id asc").Find(&nodes)
	if len(nodes) == 0 {
		c.JSON(http.StatusOK, []AccessFlowDTO{})
		return
	}

	nodeByID := make(map[uint]model.Node, len(nodes))
	nodeByIP := make(map[string]model.Node, len(nodes))
	nodeByName := make(map[string]model.Node, len(nodes))
	nodeCity := make(map[uint]string, len(nodes))
	for _, n := range nodes {
		nodeByID[n.ID] = n
		nodeByIP[strings.TrimSpace(n.PublicIP)] = n
		nodeByName[strings.TrimSpace(n.Name)] = n
		nodeCity[n.ID] = resolveNodeCity(n)
	}
	defaultNode := nodes[0]
	for _, n := range nodes {
		if n.Status == "online" {
			defaultNode = n
			break
		}
	}

	type flowAgg struct {
		dto      AccessFlowDTO
		ipSet    map[string]bool
		lastTime time.Time
	}
	aggMap := map[string]*flowAgg{}
	addSample := func(srcIP string, targetNode model.Node, service, action string, ts time.Time) {
		srcIP = strings.TrimSpace(srcIP)
		if srcIP == "" || isPrivateOrLoopbackIP(srcIP) {
			return
		}
		city, lon, lat, dom := lookupIPGeo(srcIP)
		targetCity := nodeCity[targetNode.ID]
		if targetCity == "" {
			targetCity = "广州"
		}
		key := fmt.Sprintf("%s|%s|%s", city, targetCity, action)
		fa, ok := aggMap[key]
		if !ok {
			fa = &flowAgg{
				dto: AccessFlowDTO{
					Source:     city,
					SourceLon:  lon,
					SourceLat:  lat,
					Domestic:   dom,
					Target:     targetCity,
					TargetNode: targetNode.Name,
					IP:         srcIP,
					Service:    service,
					Action:     action,
					LastSeenAt: ts.Format("2006-01-02 15:04:05"),
				},
				ipSet:    map[string]bool{},
				lastTime: ts,
			}
			aggMap[key] = fa
		}
		fa.dto.Count++
		fa.ipSet[srcIP] = true
		fa.dto.UniqueIPs = len(fa.ipSet)
		if ts.After(fa.lastTime) {
			fa.lastTime = ts
			fa.dto.IP = srcIP
			fa.dto.LastSeenAt = ts.Format("2006-01-02 15:04:05")
			if service != "" {
				fa.dto.Service = service
			}
		}
	}

	// 1. Denied / blocked security events from last 24h (gate_444_block, firewall_drop, ssh_brute, etc.)
	since := time.Now().Add(-24 * time.Hour)
	var logs []model.AuditLog
	s.db.Where("created_at >= ? AND action IN ?", since, []string{"gate_444_block", "firewall_drop", "ssh_brute", "intrusion_block", "grant_ip", "grant_fixed_ip", "login"}).
		Order("created_at desc").Limit(1500).Find(&logs)

	for _, lg := range logs {
		if lg.Action == "gate_444_block" || lg.Action == "firewall_drop" || lg.Action == "ssh_brute" || lg.Action == "intrusion_block" {
			tn := defaultNode
			if n, ok := nodeByIP[strings.TrimSpace(lg.Target)]; ok {
				tn = n
			} else if n, ok := nodeByName[strings.TrimSpace(lg.Actor)]; ok {
				tn = n
			}
			svc := inferAccessService(lg.Action, lg.Detail)
			addSample(lg.ClientIP, tn, svc, "deny", lg.CreatedAt)
		} else if lg.Action == "grant_ip" || lg.Action == "grant_fixed_ip" || lg.Action == "login" {
			svc := "HTTPS"
			if lg.Action == "grant_ip" {
				svc = "已放行"
			}
			addSample(lg.ClientIP, defaultNode, svc, "allow", lg.CreatedAt)
		}
	}

	// 2. Active allowlist grants
	var grants []model.AccessGrant
	s.db.Where("status = ?", "active").Order("created_at desc").Limit(200).Find(&grants)
	for _, g := range grants {
		tn := defaultNode
		if g.NodeIDs != "" && g.NodeIDs != "*" {
			parts := strings.Split(g.NodeIDs, ",")
			for _, p := range parts {
				var nid uint
				if _, err := fmt.Sscanf(strings.TrimSpace(p), "%d", &nid); err == nil {
					if n, ok := nodeByID[nid]; ok {
						tn = n
						break
					}
				}
			}
		}
		svc := strings.ToUpper(strings.Split(g.Services, ",")[0])
		if svc == "" {
			svc = "HTTPS"
		}
		addSample(g.IPAddress, tn, svc, "allow", g.CreatedAt)
	}

	out := make([]AccessFlowDTO, 0, len(aggMap))
	for _, fa := range aggMap {
		out = append(out, fa.dto)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Action != out[j].Action {
			return out[i].Action == "deny" // surface blocked attacks prominently
		}
		return out[i].Count > out[j].Count
	})
	if len(out) > 100 {
		out = out[:100]
	}
	c.JSON(http.StatusOK, out)
}

type AccessLogItemDTO struct {
	ID           uint                           `json:"id"`
	IP           string                         `json:"ip"`
	Source       string                         `json:"source"`
	Target       string                         `json:"target"`
	TargetNode   string                         `json:"target_node"`
	Service      string                         `json:"service"`
	Action       string                         `json:"action"` // "allow" | "deny"
	RawAction    string                         `json:"raw_action"`
	Actor        string                         `json:"actor"`
	Detail       string                         `json:"detail"`
	AccessMethod string                         `json:"access_method"`
	RouteChain   accessarchive.AccessRouteChain `json:"route_chain"`
	LastSeenAt   string                         `json:"last_seen_at"`
	FromArchive  bool                           `json:"from_archive"`
	ArchiveDate  string                         `json:"archive_date,omitempty"`
}

type AccessArchiveInfoDTO struct {
	ArchiveDate      string  `json:"archive_date"`
	FileName         string  `json:"file_name"`
	RecordCount      int     `json:"record_count"`
	RawBytes         int64   `json:"raw_bytes"`
	CompressedBytes  int64   `json:"compressed_bytes"`
	CompressionRatio float64 `json:"compression_ratio"`
	UpdatedAt        string  `json:"updated_at"`
}

func inferAccessService(action, detail string) string {
	lower := strings.ToLower(detail)
	switch action {
	case "firewall_drop":
		if strings.Contains(detail, "DPT=443") || strings.Contains(detail, "DPT=80") {
			return "防火墙拦截 (HTTPS)"
		}
		if strings.Contains(detail, "DPT=22") || strings.Contains(detail, "DPT=10022") {
			return "防火墙拦截 (SSH)"
		}
		if strings.Contains(detail, "DPT=3306") {
			return "防火墙拦截 (MySQL)"
		}
		if strings.Contains(detail, "DPT=8888") {
			return "防火墙拦截 (宝塔)"
		}
		return "防火墙四层 DROP"
	case "gate_444_block", "ssh_brute", "intrusion_block":
		if strings.Contains(lower, "git") {
			return "Git 拦截"
		}
		if strings.Contains(lower, "ssh") || action == "ssh_brute" {
			return "SSH 拦截"
		}
		if strings.Contains(lower, "jenkins") {
			return "Jenkins 拦截"
		}
		return "444 拦截"
	case "grant_ip":
		return "动态放行"
	case "grant_fixed_ip":
		return "固定白名单"
	case "login":
		return "控制台登录"
	default:
		return "HTTPS"
	}
}

func buildAccessArchiveDTO(a model.AccessLogArchive) AccessArchiveInfoDTO {
	ratio := 1.0
	if a.CompressedBytes > 0 && a.RawBytes > 0 {
		ratio = float64(a.RawBytes) / float64(a.CompressedBytes)
	}
	return AccessArchiveInfoDTO{
		ArchiveDate:      a.ArchiveDate,
		FileName:         a.FileName,
		RecordCount:      a.RecordCount,
		RawBytes:         a.RawBytes,
		CompressedBytes:  a.CompressedBytes,
		CompressionRatio: ratio,
		UpdatedAt:        a.UpdatedAt.Format("2006-01-02 15:04:05"),
	}
}

// handleOverviewAccessLogs returns paginated IP access & block history.
// When the requested date or time range overlaps compressed daily .jsonl.gz archives,
// it automatically streams and decompresses those archives on the fly.
func (s *Server) handleOverviewAccessLogs(c *gin.Context) {
	page, _ := strconv.Atoi(strings.TrimSpace(c.DefaultQuery("page", "1")))
	if page < 1 {
		page = 1
	}
	pageSize, _ := strconv.Atoi(strings.TrimSpace(c.DefaultQuery("page_size", "20")))
	if pageSize < 5 {
		pageSize = 20
	}
	if pageSize > 100 {
		pageSize = 100
	}

	actionFilter := strings.ToLower(strings.TrimSpace(c.DefaultQuery("action", "all"))) // all | allow | deny
	queryStr := strings.ToLower(strings.TrimSpace(c.Query("q")))
	dateFilter := strings.TrimSpace(c.Query("date")) // optional YYYY-MM-DD
	rangeFilter := strings.ToLower(strings.TrimSpace(c.DefaultQuery("range", "7d")))

	now := time.Now()
	var startTime, endTime time.Time
	hasStart := false
	hasEnd := false

	if dateFilter != "" {
		if parsed, err := time.ParseInLocation("2006-01-02", dateFilter, now.Location()); err == nil {
			startTime = parsed
			endTime = parsed.AddDate(0, 0, 1)
			hasStart = true
			hasEnd = true
		}
	} else {
		switch rangeFilter {
		case "24h":
			startTime = now.Add(-24 * time.Hour)
			hasStart = true
		case "7d":
			startTime = now.AddDate(0, 0, -7)
			hasStart = true
		case "30d":
			startTime = now.AddDate(0, 0, -30)
			hasStart = true
		case "all":
			// no start bound
		default:
			startTime = now.AddDate(0, 0, -7)
			hasStart = true
		}
	}

	var nodes []model.Node
	s.db.Order("id asc").Find(&nodes)
	nodeByIP := make(map[string]model.Node, len(nodes))
	nodeByName := make(map[string]model.Node, len(nodes))
	nodeCity := make(map[uint]string, len(nodes))
	for _, n := range nodes {
		nodeByIP[strings.TrimSpace(n.PublicIP)] = n
		nodeByName[strings.TrimSpace(n.Name)] = n
		nodeCity[n.ID] = resolveNodeCity(n)
	}
	var defaultNode model.Node
	if len(nodes) > 0 {
		defaultNode = nodes[0]
		for _, n := range nodes {
			if n.Status == "online" {
				defaultNode = n
				break
			}
		}
	}

	type rawEntry struct {
		id           uint
		actor        string
		action       string
		target       string
		clientIP     string
		detail       string
		accessMethod string
		routeChainGz string
		ts           time.Time
		fromArchive  bool
		archiveDate  string
	}

	matchesFilter := func(e rawEntry) bool {
		isDeny := accessarchive.IsDenyAction(e.action)
		if actionFilter == "deny" && !isDeny {
			return false
		}
		if actionFilter == "allow" && isDeny {
			return false
		}
		if hasStart && e.ts.Before(startTime) {
			return false
		}
		if hasEnd && !e.ts.Before(endTime) {
			return false
		}
		if queryStr != "" {
			if !strings.Contains(strings.ToLower(e.clientIP), queryStr) &&
				!strings.Contains(strings.ToLower(e.target), queryStr) &&
				!strings.Contains(strings.ToLower(e.actor), queryStr) &&
				!strings.Contains(strings.ToLower(e.detail), queryStr) {
				return false
			}
		}
		return true
	}

	entries := make([]rawEntry, 0, 256)

	// 1. Load matching hot records from SQLite
	tx := s.db.Where("action IN ?", accessarchive.AccessLogActions)
	if hasStart {
		tx = tx.Where("created_at >= ?", startTime)
	}
	if hasEnd {
		tx = tx.Where("created_at < ?", endTime)
	}
	var hotLogs []model.AuditLog
	tx.Order("created_at desc").Limit(5000).Find(&hotLogs)
	for _, lg := range hotLogs {
		e := rawEntry{
			id:           lg.ID,
			actor:        lg.Actor,
			action:       lg.Action,
			target:       lg.Target,
			clientIP:     lg.ClientIP,
			detail:       lg.Detail,
			accessMethod: lg.AccessMethod,
			routeChainGz: lg.RouteChainGz,
			ts:           lg.CreatedAt,
		}
		if matchesFilter(e) {
			entries = append(entries, e)
		}
	}

	// 2. Automatically discover & transparently decompress matching .jsonl.gz history archives
	var archives []model.AccessLogArchive
	archTx := s.db.Order("archive_date desc")
	if dateFilter != "" {
		archTx = archTx.Where("archive_date = ?", dateFilter)
	} else if hasStart {
		archTx = archTx.Where("archive_date >= ?", startTime.Local().Format("2006-01-02"))
	}
	archTx.Find(&archives)

	decompressedArchives := make([]AccessArchiveInfoDTO, 0)
	for _, arch := range archives {
		recs, err := accessarchive.ReadArchiveDate(s.cfg.AccessArchiveDir, arch.ArchiveDate)
		if err != nil {
			continue
		}
		decompressedArchives = append(decompressedArchives, buildAccessArchiveDTO(arch))
		for _, rec := range recs {
			ts, err := time.Parse(time.RFC3339, rec.CreatedAt)
			if err != nil {
				continue
			}
			e := rawEntry{
				id:           rec.ID,
				actor:        rec.Actor,
				action:       rec.Action,
				target:       rec.Target,
				clientIP:     rec.ClientIP,
				detail:       rec.Detail,
				accessMethod: rec.AccessMethod,
				routeChainGz: rec.RouteChainGz,
				ts:           ts,
				fromArchive:  true,
				archiveDate:  arch.ArchiveDate,
			}
			if matchesFilter(e) {
				entries = append(entries, e)
			}
		}
	}

	// Sort descending by timestamp (latest access first)
	sort.Slice(entries, func(i, j int) bool {
		if !entries[i].ts.Equal(entries[j].ts) {
			return entries[i].ts.After(entries[j].ts)
		}
		return entries[i].id > entries[j].id
	})

	total := len(entries)
	totalPages := (total + pageSize - 1) / pageSize
	if totalPages < 1 {
		totalPages = 1
	}
	if page > totalPages {
		page = totalPages
	}
	startIdx := (page - 1) * pageSize
	endIdx := startIdx + pageSize
	if startIdx > total {
		startIdx = total
	}
	if endIdx > total {
		endIdx = total
	}

	// Only resolve geo city for the current page slice to keep response latency low
	pageSlice := entries[startIdx:endIdx]
	items := make([]AccessLogItemDTO, 0, len(pageSlice))
	for _, e := range pageSlice {
		tn := defaultNode
		if n, ok := nodeByIP[strings.TrimSpace(e.target)]; ok {
			tn = n
		} else if n, ok := nodeByName[strings.TrimSpace(e.actor)]; ok {
			tn = n
		}
		targetCity := nodeCity[tn.ID]
		if targetCity == "" {
			targetCity = "广州"
		}
		targetNodeName := tn.Name
		if targetNodeName == "" {
			targetNodeName = e.target
		}

		srcCity := "未知区域"
		if ip := strings.TrimSpace(e.clientIP); ip != "" {
			cName, _, _, _ := lookupIPGeo(ip)
			if cName != "" {
				srcCity = cName
			}
		}
		act := "allow"
		if accessarchive.IsDenyAction(e.action) {
			act = "deny"
		}

		// Decode stored compressed route chain if present, otherwise synthesize on the fly
		var chain accessarchive.AccessRouteChain
		if decoded, err := accessarchive.DecodeRouteChain(e.routeChainGz); err == nil && decoded != nil && len(decoded.Hops) > 0 {
			chain = *decoded
		} else {
			chain = accessarchive.SynthesizeRouteChain(accessarchive.ChainContext{
				Action:       e.action,
				ClientIP:     e.clientIP,
				SourceCity:   srcCity,
				TargetNode:   targetNodeName,
				TargetIP:     tn.PublicIP,
				Provider:     tn.Provider,
				FirewallMode: tn.FirewallMode,
				SSHPort:      tn.SSHPort,
				Actor:        e.actor,
				Detail:       e.detail,
			})
			_, rawB, compB := accessarchive.EncodeRouteChain(chain)
			chain.RawBytes = rawB
			chain.CompBytes = compB
		}
		method := strings.TrimSpace(e.accessMethod)
		if method == "" {
			method = chain.Method
		}

		items = append(items, AccessLogItemDTO{
			ID:           e.id,
			IP:           e.clientIP,
			Source:       srcCity,
			Target:       targetCity,
			TargetNode:   targetNodeName,
			Service:      inferAccessService(e.action, e.detail),
			Action:       act,
			RawAction:    e.action,
			Actor:        e.actor,
			Detail:       e.detail,
			AccessMethod: method,
			RouteChain:   chain,
			LastSeenAt:   e.ts.Local().Format("2006-01-02 15:04:05"),
			FromArchive:  e.fromArchive,
			ArchiveDate:  e.archiveDate,
		})
	}

	c.JSON(http.StatusOK, gin.H{
		"items":                 items,
		"total":                 total,
		"page":                  page,
		"page_size":             pageSize,
		"total_pages":           totalPages,
		"decompressed_archives": decompressedArchives,
	})
}

// handleListAccessArchives returns hot DB stats and daily gzip-compressed archive metadata.
func (s *Server) handleListAccessArchives(c *gin.Context) {
	var hotCount int64
	s.db.Model(&model.AuditLog{}).Where("action IN ?", accessarchive.AccessLogActions).Count(&hotCount)

	var archives []model.AccessLogArchive
	s.db.Order("archive_date desc").Find(&archives)

	list := make([]AccessArchiveInfoDTO, 0, len(archives))
	var totalRaw, totalComp int64
	var totalArchivedRecords int
	for _, a := range archives {
		list = append(list, buildAccessArchiveDTO(a))
		totalRaw += a.RawBytes
		totalComp += a.CompressedBytes
		totalArchivedRecords += a.RecordCount
	}

	savedPct := 0.0
	if totalRaw > 0 && totalComp < totalRaw {
		savedPct = float64(totalRaw-totalComp) / float64(totalRaw) * 100.0
	}

	c.JSON(http.StatusOK, gin.H{
		"hot_record_count":       hotCount,
		"hot_days":               s.cfg.AccessHotDays,
		"archived_record_count":  totalArchivedRecords,
		"total_raw_bytes":        totalRaw,
		"total_compressed_bytes": totalComp,
		"saved_percent":          savedPct,
		"archives":               list,
	})
}

// handleCompressAccessArchives triggers gzip compression of historical IP access logs into daily .jsonl.gz files.
func (s *Server) handleCompressAccessArchives(c *gin.Context) {
	var req struct {
		BeforeDays *int `json:"before_days"`
	}
	_ = c.ShouldBindJSON(&req)

	beforeDays := 1
	if req.BeforeDays != nil {
		beforeDays = *req.BeforeDays
		if beforeDays < 0 {
			beforeDays = 0
		}
		if beforeDays > 365 {
			beforeDays = 365
		}
	}

	now := time.Now()
	var cutoff time.Time
	if beforeDays == 0 {
		// Compress all records up to now (useful for immediate testing / manual archival)
		cutoff = now.Add(time.Second)
	} else {
		todayStart := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location())
		cutoff = todayStart.AddDate(0, 0, -(beforeDays - 1))
	}

	res, err := accessarchive.CompressBefore(s.db, s.cfg.AccessArchiveDir, cutoff)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "历史日志压缩归档失败: " + err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"message":          fmt.Sprintf("归档完成：压缩 %d 条记录（%d 天）", res.ArchivedRecords, len(res.ArchivedDates)),
		"archived_dates":   res.ArchivedDates,
		"archived_records": res.ArchivedRecords,
		"raw_bytes":        res.RawBytes,
		"compressed_bytes": res.CompressedBytes,
	})
}
