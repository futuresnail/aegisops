package collector

import (
	"bufio"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"
)

type ServiceStatus struct {
	Name   string `json:"name"`
	Port   int    `json:"port"`
	Status string `json:"status"` // up, down
}

type MetricsPayload struct {
	Hostname      string  `json:"hostname"`
	OSInfo        string  `json:"os_info"`
	AgentVersion  string  `json:"agent_version"`
	CPUUsage      float64 `json:"cpu_usage"`
	MemUsage      float64 `json:"mem_usage"`
	DiskUsage     float64 `json:"disk_usage"`
	Load1         float64 `json:"load_1"`
	NetInKBps     float64 `json:"net_in_kbps"`
	NetOutKBps    float64 `json:"net_out_kbps"`
	UptimeSeconds uint64  `json:"uptime_seconds"`
	ServicesJSON  string  `json:"services_json"`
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
	hostname, _ := os.Hostname()

	return MetricsPayload{
		Hostname:      strings.TrimSpace(hostname),
		OSInfo:        runtime.GOOS + "/" + runtime.GOARCH,
		AgentVersion:  "v0.1.1",
		CPUUsage:      round1(cpuPct),
		MemUsage:      round1(readMemUsage()),
		DiskUsage:     round1(readDiskUsage()),
		Load1:         round1(readLoad1()),
		NetInKBps:     round1(inKBps),
		NetOutKBps:    round1(outKBps),
		UptimeSeconds: readUptime(),
		ServicesJSON:  string(svcJSON),
	}
}

func probeCommonServices() []ServiceStatus {
	targets := []struct {
		name string
		port int
	}{
		{"Nginx HTTP", 80},
		{"Nginx HTTPS", 443},
		{"SSH", 22},
		{"MySQL", 3306},
		{"Git", 3000},
		{"Jenkins", 8080},
	}
	var res []ServiceStatus
	for _, t := range targets {
		conn, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(t.port), 300*time.Millisecond)
		st := "down"
		if err == nil {
			st = "up"
			_ = conn.Close()
		}
		res = append(res, ServiceStatus{Name: t.name, Port: t.port, Status: st})
	}
	return res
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

func readMemUsage() float64 {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return 0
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
		return 0
	}
	return float64(total-avail) / float64(total) * 100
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

func readDiskUsage() float64 {
	out, err := exec.Command("df", "-P", "/").Output()
	if err != nil {
		return 0
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(lines) < 2 {
		return 0
	}
	fields := strings.Fields(lines[1])
	if len(fields) < 5 {
		return 0
	}
	pctStr := strings.TrimSuffix(fields[4], "%")
	v, _ := strconv.ParseFloat(pctStr, 64)
	return v
}

func round1(v float64) float64 {
	return float64(int(v*10+0.5)) / 10
}
