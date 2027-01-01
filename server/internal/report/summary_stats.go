package report

import (
	"encoding/json"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"ops-monitor/server/internal/model"

	"gorm.io/gorm"
)

var (
	reportGeoMu    sync.RWMutex
	reportGeoCache = map[string]string{}
	reportGeoHTTP  = &http.Client{Timeout: 1200 * time.Millisecond}
)

// LookupRegionCN resolves an IP to a concise Chinese region label with in-memory caching.
func LookupRegionCN(ipStr string) string {
	ipStr = strings.TrimSpace(ipStr)
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return "未知地区"
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() {
		return "内网/本地"
	}

	reportGeoMu.RLock()
	if cached, ok := reportGeoCache[ipStr]; ok {
		reportGeoMu.RUnlock()
		return cached
	}
	reportGeoMu.RUnlock()

	region := "海外/未知地区"
	var respData struct {
		Status     string `json:"status"`
		Country    string `json:"country"`
		RegionName string `json:"regionName"`
		City       string `json:"city"`
	}
	if resp, err := reportGeoHTTP.Get("http://ip-api.com/json/" + ipStr + "?lang=zh-CN&fields=status,country,regionName,city"); err == nil {
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusOK && json.NewDecoder(resp.Body).Decode(&respData) == nil && respData.Status == "success" {
			country := strings.TrimSpace(respData.Country)
			prov := strings.TrimSpace(respData.RegionName)
			city := strings.TrimSuffix(strings.TrimSpace(respData.City), "市")
			switch {
			case country == "中国" && prov != "" && city != "" && prov != city:
				region = prov + "·" + city
			case country == "中国" && city != "":
				region = "中国·" + city
			case country != "" && city != "":
				region = country + "·" + city
			case country != "":
				region = country
			}
		}
	}

	reportGeoMu.Lock()
	reportGeoCache[ipStr] = region
	reportGeoMu.Unlock()
	return region
}

// CollectAccessAndDeniedStats aggregates live authorized people (with per-person IP counts)
// and today's denied/blocked events grouped by geographic region.
func CollectAccessAndDeniedStats(db *gorm.DB, now time.Time) (int, []DailyAuthPersonRow, int, []DailyDeniedRegionRow) {
	// 1. Live active grants grouped by authorized person (OwnerLabel)
	var grants []model.AccessGrant
	db.Where("status = ?", "active").Order("created_at desc").Find(&grants)

	type personAgg struct {
		label   string
		ipSet   map[string]bool
		ips     []string
		svcSet  map[string]bool
		svcs    []string
		latest  string
	}
	personMap := map[string]*personAgg{}
	for _, g := range grants {
		lbl := strings.TrimSpace(g.OwnerLabel)
		if lbl == "" {
			lbl = "未命名授权"
		}
		pa, ok := personMap[lbl]
		if !ok {
			pa = &personAgg{
				label:  lbl,
				ipSet:  map[string]bool{},
				svcSet: map[string]bool{},
			}
			personMap[lbl] = pa
		}
		ip := strings.TrimSpace(g.IPAddress)
		if ip != "" && !pa.ipSet[ip] {
			pa.ipSet[ip] = true
			pa.ips = append(pa.ips, ip)
		}
		for _, s := range strings.Split(g.Services, ",") {
			s = strings.TrimSpace(s)
			if s != "" && !pa.svcSet[s] {
				pa.svcSet[s] = true
				pa.svcs = append(pa.svcs, strings.ToUpper(s))
			}
		}
		if g.ExpiresAt != nil {
			expStr := g.ExpiresAt.Format("01-02 15:04")
			if expStr > pa.latest {
				pa.latest = expStr
			}
		} else if pa.latest == "" {
			pa.latest = "永久固定"
		}
	}

	people := make([]DailyAuthPersonRow, 0, len(personMap))
	for _, pa := range personMap {
		people = append(people, DailyAuthPersonRow{
			OwnerLabel:    pa.label,
			ActiveIPCount: len(pa.ips),
			IPs:           pa.ips,
			Services:      strings.Join(pa.svcs, " / "),
			LatestExpires: pa.latest,
		})
	}
	sort.Slice(people, func(i, j int) bool {
		if people[i].ActiveIPCount != people[j].ActiveIPCount {
			return people[i].ActiveIPCount > people[j].ActiveIPCount
		}
		return people[i].OwnerLabel < people[j].OwnerLabel
	})

	// 2. Denied/blocked events in the rolling 24h window before report generation [now-24h, now]
	windowStart := now.Add(-24 * time.Hour)
	var deniedLogs []model.AuditLog
	db.Where("created_at >= ? AND created_at <= ? AND action IN ?", windowStart, now, []string{"gate_444_block", "firewall_drop", "ssh_brute", "intrusion_block"}).
		Order("created_at desc").Limit(5000).Find(&deniedLogs)

	type regionAgg struct {
		region   string
		count    int
		ipSet    map[string]bool
		ips      []string
		latestAt time.Time
	}
	regionMap := map[string]*regionAgg{}
	totalDenied := 0
	for _, lg := range deniedLogs {
		ip := strings.TrimSpace(lg.ClientIP)
		if ip == "" {
			continue
		}
		totalDenied++
		reg := LookupRegionCN(ip)
		ra, ok := regionMap[reg]
		if !ok {
			ra = &regionAgg{
				region:   reg,
				ipSet:    map[string]bool{},
				latestAt: lg.CreatedAt,
			}
			regionMap[reg] = ra
		}
		ra.count++
		if !ra.ipSet[ip] && len(ra.ips) < 3 {
			ra.ipSet[ip] = true
			ra.ips = append(ra.ips, ip)
		}
		if lg.CreatedAt.After(ra.latestAt) {
			ra.latestAt = lg.CreatedAt
		}
	}

	regions := make([]DailyDeniedRegionRow, 0, len(regionMap))
	for _, ra := range regionMap {
		regions = append(regions, DailyDeniedRegionRow{
			Region:    ra.region,
			Count:     ra.count,
			SampleIPs: ra.ips,
			LatestAt:  ra.latestAt.Local().Format("01-02 15:04:05"),
		})
	}
	sort.Slice(regions, func(i, j int) bool {
		if regions[i].Count != regions[j].Count {
			return regions[i].Count > regions[j].Count
		}
		return regions[i].Region < regions[j].Region
	})

	return len(people), people, totalDenied, regions
}
