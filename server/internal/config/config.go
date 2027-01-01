package config

import (
	"crypto/rand"
	"encoding/hex"
	"log"
	"math/big"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

type Config struct {
	ListenAddr        string
	DBDriver          string // sqlite, mysql, postgres
	DBMode            string // existing, create
	DBDSN             string // unified DSN (falls back to OPS_MYSQL_DSN for backward compatibility)
	JWTSecret         string
	EncryptKey        string // 32-byte key for AES-256-GCM
	PublicBaseURL     string
	BootstrapOTPFile  string // 0600 local file for first-login OTP when no SMS/SMTP channel is configured
	SSLDir            string // Directory holding active server.crt / server.key shared with Nginx
	NginxReloadURL    string // Internal reload hook URL (e.g. http://web:18081/reload), no docker.sock
	NginxReloadToken  string // Shared secret for Nginx reload hook
	NginxVerifyAddr   string // Live Nginx TLS address for post-reload certificate verification (e.g. web:443)
	TrustedProxies    string // Comma-separated trusted proxy IPs/CIDRs (default loopback only)
	CenterVersion     string // Current center version (e.g. v0.1.1)
	DownloadsDir      string // Directory containing ops-agent-linux-{amd64,arm64} and .sha256
	UpgradeDir        string // Directory for staged center upgrade bundles
	WebDistDir        string // Optional built frontend dist dir for native zero-Docker serving
	AgentScriptPath   string // Optional path to install-agent.sh for native /deploy/install-agent.sh serving
	TLSEnable         bool   // Native HTTPS mode (serves TLS directly from SSLDir without Docker/Nginx)
	HTTPRedirectAddr  string // Optional HTTP->HTTPS redirect listener (e.g. :80) in native TLS mode
	MetricsKeepDays   int
	AccessArchiveDir  string // Directory for daily gzip-compressed IP access history archives (.jsonl.gz)
	AccessHotDays     int    // Hot retention days in SQLite before auto-compressing into .jsonl.gz archives
	OfflineThreshold  int    // seconds before marking node offline
	DefaultAdminUser  string
	DefaultAdminPass  string
	DefaultAdminPhone string
	DefaultAdminEmail string
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		log.Fatalf("failed to generate cryptographic random bytes: %v", err)
	}
	return hex.EncodeToString(b)
}

func randomStrongPassword(length int) string {
	const charset = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*"
	out := make([]byte, length)
	max := big.NewInt(int64(len(charset)))
	for i := range out {
		n, err := rand.Int(rand.Reader, max)
		if err != nil {
			log.Fatalf("failed to generate random password: %v", err)
		}
		out[i] = charset[n.Int64()]
	}
	return string(out)
}

func resolveDataDir(driver, dsn string) string {
	if strings.HasPrefix(strings.ToLower(driver), "sqlite") {
		dbPath := strings.Split(dsn, "?")[0]
		if dir := filepath.Dir(dbPath); dir != "" && dir != "." {
			return dir
		}
	}
	return "./data"
}

func Load() *Config {
	driver := getEnv("OPS_DB_DRIVER", "sqlite")
	dsn := getEnv("OPS_DB_DSN", "")
	if dsn == "" {
		switch driver {
		case "postgres", "pgsql":
			driver = "postgres"
			dsn = getEnv("OPS_PGSQL_DSN", "")
		case "mysql":
			driver = "mysql"
			dsn = getEnv("OPS_MYSQL_DSN", "")
		default:
			driver = "sqlite"
			dsn = getEnv("OPS_SQLITE_PATH", "./data/aegisops.db")
		}
	}

	dataDir := resolveDataDir(driver, dsn)
	_ = os.MkdirAll(dataDir, 0o700)

	jwtSecret := os.Getenv("OPS_JWT_SECRET")
	if jwtSecret == "" {
		jwtSecret = randomHex(24)
		log.Println("[SECURITY] OPS_JWT_SECRET 未配置，已自动随机生成临时会话密钥（生产请运行 deploy/init-secrets.sh 固化至 .env）")
	}

	encryptKey := os.Getenv("OPS_ENCRYPT_KEY")
	if encryptKey == "" {
		encryptKey = randomHex(16) // 32 ASCII hex bytes for AES-256-GCM
		log.Println("[SECURITY] OPS_ENCRYPT_KEY 未配置，已自动随机生成 32 字节加密密钥（生产请固化至 .env 以防重启后无法解密）")
	}

	adminPass := os.Getenv("OPS_ADMIN_PASS")
	if adminPass == "" {
		adminPass = randomStrongPassword(18)
		passFile := filepath.Join(dataDir, ".initial_admin_pass")
		_ = os.WriteFile(passFile, []byte(adminPass+"\n"), 0o600)
		log.Printf("[SECURITY] OPS_ADMIN_PASS 未配置，首次初始化随机管理员密码已写入受限文件 %s (权限 600，绝不打印到日志)", passFile)
	}

	bootstrapOTPFile := getEnv("OPS_BOOTSTRAP_OTP_FILE", filepath.Join(dataDir, ".bootstrap_login_otp"))

	return &Config{
		ListenAddr:        getEnv("OPS_LISTEN_ADDR", ":8080"),
		DBDriver:          driver,
		DBMode:            getEnv("OPS_DB_MODE", "create"),
		DBDSN:             dsn,
		JWTSecret:         jwtSecret,
		EncryptKey:        encryptKey,
		PublicBaseURL:     strings.TrimRight(getEnv("OPS_PUBLIC_URL", "https://127.0.0.1"), "/"),
		BootstrapOTPFile:  bootstrapOTPFile,
		SSLDir:            getEnv("OPS_SSL_DIR", filepath.Join(dataDir, "ssl")),
		NginxReloadURL:    strings.TrimSpace(getEnv("OPS_NGINX_RELOAD_URL", "")),
		NginxReloadToken:  strings.TrimSpace(getEnv("OPS_NGINX_RELOAD_TOKEN", "")),
		NginxVerifyAddr:   strings.TrimSpace(getEnv("OPS_NGINX_VERIFY_ADDR", "")),
		TrustedProxies:    strings.TrimSpace(getEnv("OPS_TRUSTED_PROXIES", "127.0.0.1,::1")),
		CenterVersion:     strings.TrimSpace(getEnv("OPS_CENTER_VERSION", "v0.1.6")),
		DownloadsDir:      getEnv("OPS_DOWNLOADS_DIR", filepath.Join(dataDir, "downloads")),
		UpgradeDir:        getEnv("OPS_UPGRADE_DIR", filepath.Join(dataDir, "upgrades")),
		WebDistDir:        strings.TrimSpace(getEnv("OPS_WEB_DIR", "")),
		AgentScriptPath:   strings.TrimSpace(getEnv("OPS_AGENT_SCRIPT_PATH", "")),
		TLSEnable:         getEnvBool("OPS_TLS_ENABLE", false),
		HTTPRedirectAddr:  strings.TrimSpace(getEnv("OPS_HTTP_REDIRECT_ADDR", "")),
		MetricsKeepDays:   getEnvInt("OPS_METRICS_KEEP_DAYS", 7),
		AccessArchiveDir:  getEnv("OPS_ACCESS_ARCHIVE_DIR", filepath.Join(dataDir, "access-archives")),
		AccessHotDays:     getEnvInt("OPS_ACCESS_HOT_DAYS", 7),
		OfflineThreshold:  getEnvInt("OPS_OFFLINE_THRESHOLD", 45),
		DefaultAdminUser:  getEnv("OPS_ADMIN_USER", "admin"),
		DefaultAdminPass:  adminPass,
		DefaultAdminPhone: getEnv("OPS_ADMIN_PHONE", ""),
		DefaultAdminEmail: getEnv("OPS_ADMIN_EMAIL", ""),
	}
}

func getEnv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func getEnvInt(key string, fallback int) int {
	if v := os.Getenv(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return fallback
}

func getEnvBool(key string, fallback bool) bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
	switch v {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	default:
		return fallback
	}
}
