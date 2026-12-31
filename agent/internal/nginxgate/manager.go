package nginxgate

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

const (
	blockBegin = "# >>> AEGISOPS_GATE_BEGIN"
	blockEnd   = "# <<< AEGISOPS_GATE_END"
	locBegin   = "# >>> AEGISOPS_GATE_LOC_BEGIN"
	locEnd     = "# <<< AEGISOPS_GATE_LOC_END"
)

// SiteInfo describes a discovered Nginx virtual host and its AegisOps 444 gate state.
type SiteInfo struct {
	Domain   string `json:"domain"`
	ConfPath string `json:"conf_path"`
	Enabled  bool   `json:"enabled"`
	Service  string `json:"service"`
}

var allowedNginxDirs = []string{
	"/www/server/panel/vhost/nginx",
	"/etc/nginx/conf.d",
	"/etc/nginx/sites-enabled",
	"/usr/local/nginx/conf/vhost",
}

var (
	reServerBlock = regexp.MustCompile(`(?m)^\s*server\s*\{`)
	reServerName  = regexp.MustCompile(`(?m)^\s*server_name\s+([^;]+);`)
	reGateService = regexp.MustCompile(`127\.0\.0\.1:18900/verify\?service=([a-zA-Z0-9_-]+)`)
	reBlockStrip  = regexp.MustCompile(`(?s)[ \t]*# >>> AEGISOPS_GATE_BEGIN.*?# <<< AEGISOPS_GATE_END\r?\n?`)
	reLocStrip    = regexp.MustCompile(`(?s)[ \t]*# >>> AEGISOPS_GATE_LOC_BEGIN.*?# <<< AEGISOPS_GATE_LOC_END\r?\n?`)
)

func isAllowedConfPath(p string) bool {
	clean := filepath.Clean(strings.TrimSpace(p))
	if !strings.HasSuffix(clean, ".conf") && !strings.Contains(clean, "sites-enabled") {
		return false
	}
	for _, dir := range allowedNginxDirs {
		if strings.HasPrefix(clean, dir+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

// DiscoverSites scans standard & Baota Nginx vhost directories for configured sites.
func DiscoverSites() []SiteInfo {
	seen := make(map[string]bool)
	var sites []SiteInfo

	for _, dir := range allowedNginxDirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			name := e.Name()
			if strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".bak") || strings.HasSuffix(name, ".aegisops.bak") {
				continue
			}
			if dir != "/etc/nginx/sites-enabled" && !strings.HasSuffix(name, ".conf") {
				continue
			}
			// Skip Baota / Nginx global helper snippets & status configs
			lowerName := strings.ToLower(name)
			if strings.HasPrefix(lowerName, "0.") ||
				strings.HasPrefix(lowerName, "waf2monitor") ||
				lowerName == "phpfpm_status.conf" ||
				lowerName == "nginx_status.conf" ||
				lowerName == "btwaf.conf" ||
				lowerName == "default.conf" {
				continue
			}
			full := filepath.Join(dir, name)
			if seen[full] {
				continue
			}
			seen[full] = true

			raw, err := os.ReadFile(full)
			if err != nil {
				continue
			}
			content := string(raw)
			if !reServerBlock.MatchString(content) {
				continue
			}
			domain := extractPrimaryDomain(content)
			if domain == "" || domain == "_" || domain == "localhost" || domain == "127.0.0.1" {
				continue
			}
			enabled := strings.Contains(content, blockBegin) || strings.Contains(content, "127.0.0.1:18900/verify")
			svc := "git"
			if m := reGateService.FindStringSubmatch(content); len(m) > 1 {
				svc = m[1]
			} else {
				low := strings.ToLower(domain)
				if strings.Contains(low, "jenkins") {
					svc = "jenkins"
				} else if strings.Contains(low, "git") {
					svc = "git"
				} else {
					svc = "admin"
				}
			}
			sites = append(sites, SiteInfo{
				Domain:   domain,
				ConfPath: full,
				Enabled:  enabled,
				Service:  svc,
			})
		}
	}

	sort.Slice(sites, func(i, j int) bool {
		return sites[i].Domain < sites[j].Domain
	})
	return sites
}

func extractPrimaryDomain(content string) string {
	matches := reServerName.FindAllStringSubmatch(content, -1)
	for _, m := range matches {
		if len(m) < 2 {
			continue
		}
		for _, tok := range strings.Fields(m[1]) {
			tok = strings.TrimSpace(tok)
			if tok != "" && tok != "_" && tok != "localhost" && tok != "127.0.0.1" {
				return tok
			}
		}
	}
	return ""
}

func findNginxBin() string {
	candidates := []string{
		"/www/server/nginx/sbin/nginx",
		"/usr/sbin/nginx",
		"/usr/local/nginx/sbin/nginx",
	}
	for _, c := range candidates {
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			return c
		}
	}
	if p, err := exec.LookPath("nginx"); err == nil {
		return p
	}
	return "nginx"
}

// SetSiteGate atomically enables or disables the AegisOps Nginx 444 auth_request gate
// on the specified vhost config, running `nginx -t` and rolling back automatically on error.
func SetSiteGate(confPath, service string, enable bool) error {
	cleanPath := filepath.Clean(strings.TrimSpace(confPath))
	if !isAllowedConfPath(cleanPath) {
		return fmt.Errorf("拒绝修改非标准 Nginx 站点目录的文件: %s", cleanPath)
	}
	svc := strings.ToLower(strings.TrimSpace(service))
	if svc == "" {
		svc = "git"
	}
	for _, r := range svc {
		if !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' || r == '-') {
			return fmt.Errorf("无效的服务标识: %s", svc)
		}
	}

	origBytes, err := os.ReadFile(cleanPath)
	if err != nil {
		return fmt.Errorf("读取站点配置失败: %w", err)
	}
	origContent := string(origBytes)

	// Always strip any existing managed gate markers first (idempotent)
	cleaned := reBlockStrip.ReplaceAllString(origContent, "")
	cleaned = reLocStrip.ReplaceAllString(cleaned, "")

	nextContent := cleaned
	if enable {
		gateServerSnippet := fmt.Sprintf(`    %s
    location @aegis_denied {
        return 444;
    }
    location = /_ops_gate {
        internal;
        proxy_pass http://127.0.0.1:18900/verify?service=%s;
        proxy_pass_request_body off;
        proxy_set_header Content-Length "";
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Gate-Host $host;
    }
    %s
`, blockBegin, svc, blockEnd)

		locGuardSnippet := fmt.Sprintf(`        %s
        auth_request /_ops_gate;
        error_page 401 403 500 502 503 504 = @aegis_denied;
        %s
`, locBegin, locEnd)

		// Inject server-level @aegis_denied and /_ops_gate inside the first `server {` block
		reServerOpen := regexp.MustCompile(`(?m)^[ \t]*server\s*\{\s*\r?\n`)
		if loc := reServerOpen.FindStringIndex(nextContent); loc != nil {
			nextContent = nextContent[:loc[1]] + gateServerSnippet + nextContent[loc[1]:]
		} else {
			return fmt.Errorf("未在配置文件中找到 server { 块，无法自动注入门禁")
		}

		// Inject auth_request into `location / {` or `location ^~ / {` if present;
		// otherwise inject at server level right after blockEnd so all locations inherit it.
		reRootLoc := regexp.MustCompile(`(?m)^[ \t]*location\s+(?:\^~\s+|=\s+)?/\s*\{\s*\r?\n`)
		if reRootLoc.MatchString(nextContent) {
			nextContent = reRootLoc.ReplaceAllStringFunc(nextContent, func(m string) string {
				return m + locGuardSnippet
			})
		} else {
			idx := strings.Index(nextContent, blockEnd)
			if idx >= 0 {
				after := idx + len(blockEnd)
				nextContent = nextContent[:after] + "\n" + locGuardSnippet + nextContent[after:]
			}
		}
	}

	// Backup original config before writing
	backupPath := cleanPath + ".aegisops.bak"
	_ = os.WriteFile(backupPath, origBytes, 0o600)

	if err := os.WriteFile(cleanPath, []byte(nextContent), 0o644); err != nil {
		return fmt.Errorf("写入站点配置失败: %w", err)
	}

	nginxBin := findNginxBin()
	var testOut bytes.Buffer
	testCmd := exec.Command(nginxBin, "-t")
	testCmd.Stdout = &testOut
	testCmd.Stderr = &testOut
	if err := testCmd.Run(); err != nil {
		// Automatic rollback on syntax check failure!
		_ = os.WriteFile(cleanPath, origBytes, 0o644)
		return fmt.Errorf("nginx -t 校验失败，已自动回滚原配置: %s", strings.TrimSpace(testOut.String()))
	}

	var reloadOut bytes.Buffer
	reloadCmd := exec.Command(nginxBin, "-s", "reload")
	reloadCmd.Stdout = &reloadOut
	reloadCmd.Stderr = &reloadOut
	if err := reloadCmd.Run(); err != nil {
		_ = os.WriteFile(cleanPath, origBytes, 0o644)
		return fmt.Errorf("nginx -s reload 失败，已自动回滚原配置: %s", strings.TrimSpace(reloadOut.String()))
	}
	return nil
}
