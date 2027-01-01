package collector

import (
	"bufio"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"ops-monitor/agent/internal/nginxgate"
)

type ServiceStatus struct {
	Name     string `json:"name"`
	Port     int    `json:"port"`
	Status   string `json:"status"`             // up, down
	Exposure string `json:"exposure,omitempty"` // public, restricted, internal
}

type MetricsPayload struct {
	Hostname       string  `json:"hostname"`
	OSInfo         string  `json:"os_info"`
	AgentVersion   string  `json:"agent_version"`
	CPUCores       int     `json:"cpu_cores"`
	MemTotalMB     uint64  `json:"mem_total_mb"`
	DiskTotalGB    float64 `json:"disk_total_gb"`
	CPUUsage       float64 `json:"cpu_usage"`
	MemUsage       float64 `json:"mem_usage"`
	DiskUsage      float64 `json:"disk_usage"`
	Load1          float64 `json:"load_1"`
	NetInKBps      float64 `json:"net_in_kbps"`
	NetOutKBps     float64 `json:"net_out_kbps"`
	UptimeSeconds  uint64  `json:"uptime_seconds"`
	ServicesJSON   string  `json:"services_json"`
	NginxSitesJSON string  `json:"nginx_sites_json"`
}

type Collector struct {
	prevIdle  uint64
	prevTotal uint64
	prevRx    uint64
	prevTx    uint64
	prevTime  time.Time
}

func New() *Collector {
	c := &Collector{prevTime: time.Now()}
	c.prevIdle, c.prevTotal = readProcStat()
	c.prevRx, c.prevTx = readProcNetDev()
	return c
}

func (c *Collector) Collect() MetricsPayload {
	now := time.Now()
	elapsed := now.Sub(c.prevTime).Seconds()
	if elapsed <= 0 {
		elapsed = 1
	}

	idle, total := readProcStat()
	var cpuPct float64
	if total > c.prevTotal {
		deltaTotal := float64(total - c.prevTotal)
		deltaIdle := float64(idle - c.prevIdle)
		cpuPct = ((deltaTotal - deltaIdle) / deltaTotal) * 100
	}
	c.prevIdle, c.prevTotal = idle, total

	rx, tx := readProcNetDev()
	var inKBps, outKBps float64
	if rx >= c.prevRx {
		inKBps = float64(rx-c.prevRx) / 1024.0 / elapsed
	}
	if tx >= c.prevTx {
		outKBps = float64(tx-c.prevTx) / 1024.0 / elapsed
	}
	c.prevRx, c.prevTx = rx, tx
	c.prevTime = now

	services := probeCommonServices()
	svcJSON, _ := json.Marshal(services)
	nginxSites := nginxgate.DiscoverSites()
	nginxJSON, _ := json.Marshal(nginxSites)
	hostname, _ := os.Hostname()

	memPct, memTotalMB := readMemStats()
	diskPct, diskTotalGB := readDiskStats()

	return MetricsPayload{
		Hostname:       strings.TrimSpace(hostname),
		OSInfo:         runtime.GOOS + "/" + runtime.GOARCH,
		AgentVersion:   "v0.1.8",
		CPUCores:       runtime.NumCPU(),
		MemTotalMB:     memTotalMB,
		DiskTotalGB:    diskTotalGB,
		CPUUsage:       round1(cpuPct),
		MemUsage:       round1(memPct),
		DiskUsage:      round1(diskPct),
		Load1:          round1(readLoad1()),
		NetInKBps:      round1(inKBps),
		NetOutKBps:     round1(outKBps),
		UptimeSeconds:  readUptime(),
		ServicesJSON:   string(svcJSON),
		NginxSitesJSON: string(nginxJSON),
	}
}

func probeCommonServices() []ServiceStatus {
	if runtime.GOOS == "linux" {
		if discovered := discoverListeningTCP(); len(discovered) > 0 {
			return discovered
		}
	}
	// Fallback for non-Linux or restricted environments: only return ports that are ACTUALLY listening.
	targets := []struct {
		name string
		port int
	}{
		{"Nginx HTTP", 80},
		{"Nginx HTTPS", 443},
		{"SSH", 22},
		{"MySQL", 3306},
		{"PostgreSQL", 5432},
		{"Redis", 6379},
	}
	var res []ServiceStatus
	for _, t := range targets {
		conn, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(t.port), 250*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			exp := "internal"
			if t.port == 80 || t.port == 443 {
				exp = "public"
			} else if t.port == 22 {
				exp = "restricted"
			}
			res = append(res, ServiceStatus{Name: t.name, Port: t.port, Status: "up", Exposure: exp})
		}
	}
	return res
}

func discoverListeningTCP() []ServiceStatus {
	out, err := exec.Command("ss", "-tlnpH").Output()
	if err != nil {
		out, err = exec.Command("ss", "-tlnH").Output()
		if err != nil {
			return nil
		}
	}

	type entry struct {
		name     string
		exposure string
	}
	byPort := make(map[int]entry)

	sc := bufio.NewScanner(strings.NewReader(string(out)))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		localAddr := fields[3]
		idx := strings.LastIndex(localAddr, ":")
		if idx < 0 {
			continue
		}
		port, err := strconv.Atoi(localAddr[idx+1:])
		if err != nil || port <= 0 || port > 65535 {
			continue
		}
		hostPart := strings.Trim(localAddr[:idx], "[]")
		isLoopback := hostPart == "127.0.0.1" || hostPart == "::1" || strings.HasPrefix(hostPart, "127.")

		procName := ""
		if idxUsers := strings.Index(line, `users:(("`); idxUsers >= 0 {
			rest := line[idxUsers+len(`users:(("`):]
			if end := strings.Index(rest, `"`); end > 0 {
				procName = rest[:end]
			}
		}

		label := friendlyServiceName(procName, port)
		exposure := "internal"
		if !isLoopback {
			if port == 80 || port == 443 {
				exposure = "public"
			} else {
				exposure = "restricted"
			}
		}

		prev, exists := byPort[port]
		if !exists || (prev.exposure == "internal" && exposure != "internal") || (prev.name == "TCP" && label != "TCP") {
			byPort[port] = entry{name: label, exposure: exposure}
		}
	}

	if len(byPort) == 0 {
		return nil
	}
	ports := make([]int, 0, len(byPort))
	for p := range byPort {
		ports = append(ports, p)
	}
	sort.Ints(ports)
	if len(ports) > 20 {
		ports = ports[:20]
	}

	res := make([]ServiceStatus, 0, len(ports))
	for _, p := range ports {
		e := byPort[p]
		res = append(res, ServiceStatus{
			Name:     e.name,
			Port:     p,
			Status:   "up",
			Exposure: e.exposure,
		})
	}
	return res
}

func friendlyServiceName(proc string, port int) string {
	p := strings.ToLower(strings.TrimSpace(proc))
	switch {
	case p == "nginx" && port == 80:
		return "Nginx HTTP"
	case p == "nginx" && port == 443:
		return "Nginx HTTPS"
	case p == "nginx":
		return "Nginx"
	case p == "sshd":
		return "SSH"
	case p == "mysqld" || p == "mariadbd":
		return "MySQL"
	case p == "postgres":
		return "PostgreSQL"
	case p == "redis-server":
		return "Redis"
	case p == "docker-proxy":
		return "Docker"
	case p != "":
		return proc
	}
	switch port {
	case 22:
		return "SSH"
	case 80:
		return "HTTP"
	case 443:
		return "HTTPS"
	case 3306:
		return "MySQL"
	case 5432:
		return "PostgreSQL"
	case 6379:
		return "Redis"
	default:
		return "TCP"
	}
}

func readProcStat() (idle, total uint64) {
	f, err := os.Open("/proc/stat")
	if err != nil {
		return 0, 0
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	if sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) >= 5 && fields[0] == "cpu" {
			for i := 1; i < len(fields); i++ {
				v, _ := strconv.ParseUint(fields[i], 10, 64)
				total += v
				if i == 4 || i == 5 {
					idle += v
				}
			}
		}
	}
	return idle, total
}

func readMemStats() (float64, uint64) {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return 0, 0
	}
	defer f.Close()
	var total, avail uint64
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 {
			continue
		}
		val, _ := strconv.ParseUint(fields[1], 10, 64)
		switch fields[0] {
		case "MemTotal:":
			total = val
		case "MemAvailable:":
			avail = val
		}
	}
	if total == 0 {
		return 0, 0
	}
	return float64(total-avail) / float64(total) * 100, total / 1024
}

func readLoad1() float64 {
	data, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return 0
	}
	fields := strings.Fields(string(data))
	if len(fields) == 0 {
		return 0
	}
	v, _ := strconv.ParseFloat(fields[0], 64)
	return v
}

func readUptime() uint64 {
	data, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0
	}
	fields := strings.Fields(string(data))
	if len(fields) == 0 {
		return 0
	}
	v, _ := strconv.ParseFloat(fields[0], 64)
	return uint64(v)
}

func readProcNetDev() (rx, tx uint64) {
	f, err := os.Open("/proc/net/dev")
	if err != nil {
		return 0, 0
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if !strings.Contains(line, ":") || strings.HasPrefix(line, "lo:") {
			continue
		}
		parts := strings.SplitN(line, ":", 2)
		fields := strings.Fields(parts[1])
		if len(fields) >= 9 {
			r, _ := strconv.ParseUint(fields[0], 10, 64)
			t, _ := strconv.ParseUint(fields[8], 10, 64)
			rx += r
			tx += t
		}
	}
	return rx, tx
}

func readDiskStats() (float64, float64) {
	out, err := exec.Command("df", "-Pk", "/").Output()
	if err != nil {
		return 0, 0
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(lines) < 2 {
		return 0, 0
	}
	fields := strings.Fields(lines[1])
	if len(fields) < 5 {
		return 0, 0
	}
	totalKB, _ := strconv.ParseFloat(fields[1], 64)
	totalGB := round1(totalKB / 1024.0 / 1024.0)
	pctStr := strings.TrimSuffix(fields[4], "%")
	v, _ := strconv.ParseFloat(pctStr, 64)
	return v, totalGB
}

func round1(v float64) float64 {
	return float64(int(v*10+0.5)) / 10
}
