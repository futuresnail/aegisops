package security

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"
)

type EventPayload struct {
	EventType string `json:"event_type"`
	Severity  string `json:"severity"`
	Title     string `json:"title"`
	Detail    string `json:"detail"`
	SourceIP  string `json:"source_ip"`
}

type Watcher struct {
	serverURL   string
	nodeToken   string
	httpClient  *http.Client
	wsSender    func(EventPayload) bool
	fileHashes  map[string]string
	watchFiles  []string
}

func New(serverURL, nodeToken string) *Watcher {
	return &Watcher{
		serverURL:  serverURL,
		nodeToken:  nodeToken,
		httpClient: &http.Client{Timeout: 10 * time.Second},
		fileHashes: make(map[string]string),
		watchFiles: []string{
			"/etc/crontab",
			"/etc/passwd",
			"/root/.ssh/authorized_keys",
		},
	}
}

func (w *Watcher) SetCenterClient(c *http.Client) {
	if c != nil {
		w.httpClient = c
	}
}

func (w *Watcher) SetWSSender(fn func(EventPayload) bool) {
	w.wsSender = fn
}

func (w *Watcher) Start() {
	// Capture baseline hashes on startup
	for _, f := range w.watchFiles {
		if h, err := hashFile(f); err == nil {
			w.fileHashes[f] = h
		}
	}
	go w.watchFileIntegrity()
	go w.watchSSHLogins()
}

func (w *Watcher) CheckHighCPUProcess(cpuUsage float64) {
	if cpuUsage < 90 {
		return
	}
	out, err := exec.Command("ps", "-eo", "pid,pcpu,comm,args", "--sort=-pcpu").Output()
	if err != nil {
		return
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	maxLines := 6
	if len(lines) < maxLines {
		maxLines = len(lines)
	}
	topProcs := strings.Join(lines[:maxLines], "\n")
	w.report(EventPayload{
		EventType: "high_cpu_process",
		Severity:  "P1",
		Title:     fmt.Sprintf("CPU 持续飙高 (%.1f%%) — 疑似异常/挖矿进程", cpuUsage),
		Detail:    topProcs,
	})
}

func (w *Watcher) watchFileIntegrity() {
	ticker := time.NewTicker(60 * time.Second)
	defer ticker.Stop()
	for range ticker.C {
		for _, f := range w.watchFiles {
			h, err := hashFile(f)
			if err != nil {
				continue
			}
			prev, exists := w.fileHashes[f]
			if exists && prev != h {
				w.fileHashes[f] = h
				w.report(EventPayload{
					EventType: "file_tamper",
					Severity:  "P1",
					Title:     fmt.Sprintf("敏感系统文件被修改: %s", f),
					Detail:    fmt.Sprintf("文件 %s 的 SHA256 已变化 (old=%s..., new=%s...)，请确认是否为合法变更，警惕病毒/后门持久化！", f, prev[:12], h[:12]),
				})
			} else if !exists {
				w.fileHashes[f] = h
			}
		}
	}
}

func (w *Watcher) watchSSHLogins() {
	logPath := "/var/log/auth.log"
	if _, err := os.Stat(logPath); err != nil {
		logPath = "/var/log/secure"
		if _, err := os.Stat(logPath); err != nil {
			return
		}
	}
	f, err := os.Open(logPath)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.Seek(0, io.SeekEnd)
	reader := bufio.NewReader(f)

	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			time.Sleep(2 * time.Second)
			continue
		}
		if strings.Contains(line, "sshd") && strings.Contains(line, "Accepted ") {
			srcIP := extractIPFromSSHLine(line)
			w.report(EventPayload{
				EventType: "ssh_login",
				Severity:  "P2",
				Title:     fmt.Sprintf("SSH 登录成功 (来源 IP: %s)", srcIP),
				Detail:    strings.TrimSpace(line),
				SourceIP:  srcIP,
			})
		}
	}
}

func (w *Watcher) report(ev EventPayload) {
	if w.wsSender != nil && w.wsSender(ev) {
		return
	}
	body, _ := json.Marshal(ev)
	req, err := http.NewRequest(http.MethodPost, w.serverURL+"/api/agent/security-event", bytes.NewReader(body))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Node-Token", w.nodeToken)
	resp, err := w.httpClient.Do(req)
	if err != nil {
		log.Printf("[SECURITY] report failed: %v", err)
		return
	}
	_ = resp.Body.Close()
}

func hashFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func extractIPFromSSHLine(line string) string {
	fields := strings.Fields(line)
	for i, f := range fields {
		if f == "from" && i+1 < len(fields) {
			return fields[i+1]
		}
	}
	return "unknown"
}
