package config

import (
	"flag"
	"os"
	"strings"
)

type Config struct {
	ServerURL       string
	NodeToken       string // Legacy fallback only; prefer CredFile (0600)
	CredFile        string // Restricted 0600 file storing long-lived node credential
	CACertFile      string // Optional custom CA certificate PEM for trusting center server TLS
	CertPinSHA256   string // Optional leaf certificate SHA-256 hex fingerprint pin
	RegisterToken   string // Short-lived one-time registration token (env OPS_REGISTER_TOKEN preferred)
	RegisterOnly    bool   // Exchange RegisterToken -> CredFile and exit
	GateListenAddr  string
	FirewallEnabled bool // Default false (monitor-only) to prevent accidental admin SSH lockout
	EmergencyIPs    []string
	BackupWorkDir   string
	SnapshotFile    string // Local 0600 ACL snapshot for offline/restart expiry enforcement
	StreamMetrics   bool   // P2: stream metrics over WSS when connected (falls back to HTTPS)
	ReportInterval  int
}

func Load() *Config {
	cfg := &Config{}
	var emergencyCSV string
	flag.StringVar(&cfg.ServerURL, "server", getEnv("OPS_SERVER_URL", "http://127.0.0.1:8080"), "Center server base URL")
	flag.StringVar(&cfg.NodeToken, "token", getEnv("OPS_NODE_TOKEN", ""), "Legacy node authentication token (deprecated; use --cred-file)")
	flag.StringVar(&cfg.CredFile, "cred-file", getEnv("OPS_NODE_CRED_FILE", "/etc/ops-monitor/node.cred"), "Path to restricted 0600 node credential file")
	flag.StringVar(&cfg.CACertFile, "ca-cert", getEnv("OPS_CA_CERT_FILE", ""), "Path to trusted CA certificate PEM for center server HTTPS/WSS")
	flag.StringVar(&cfg.CertPinSHA256, "cert-pin-sha256", getEnv("OPS_CERT_PIN_SHA256", ""), "Expected center server leaf certificate SHA-256 hex fingerprint")
	flag.StringVar(&cfg.RegisterToken, "register-token", getEnv("OPS_REGISTER_TOKEN", ""), "Short-lived one-time registration token")
	flag.BoolVar(&cfg.RegisterOnly, "register-only", false, "Register node, save long-lived credential to --cred-file, and exit")
	flag.StringVar(&cfg.GateListenAddr, "gate-addr", getEnv("OPS_GATE_ADDR", "127.0.0.1:18900"), "Local Nginx auth_request listen address")
	flag.BoolVar(&cfg.FirewallEnabled, "firewall", getEnv("OPS_FIREWALL_ENABLED", "false") == "true", "Enable iptables OPS_GUARD management (default false: monitor-only)")
	flag.StringVar(&emergencyCSV, "emergency-ips", getEnv("OPS_EMERGENCY_IPS", ""), "Comma-separated emergency static IPs that are never blocked")
	flag.StringVar(&cfg.BackupWorkDir, "backup-dir", getEnv("OPS_BACKUP_DIR", "/var/backups/ops-monitor"), "Local temporary backup directory")
	flag.StringVar(&cfg.SnapshotFile, "snapshot-file", getEnv("OPS_ACL_SNAPSHOT_FILE", "/var/backups/ops-monitor/acl_snapshot.json"), "Local 0600 ACL snapshot file")
	flag.BoolVar(&cfg.StreamMetrics, "stream-metrics", getEnv("OPS_STREAM_METRICS", "true") == "true", "Stream metrics over WSS when connected (HTTPS fallback when disconnected)")
	flag.IntVar(&cfg.ReportInterval, "interval", 10, "Metrics report interval in seconds")
	flag.Parse()

	cfg.ServerURL = strings.TrimRight(cfg.ServerURL, "/")
	cfg.CertPinSHA256 = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(cfg.CertPinSHA256), ":", ""))
	for _, ip := range strings.Split(emergencyCSV, ",") {
		if v := strings.TrimSpace(ip); v != "" {
			cfg.EmergencyIPs = append(cfg.EmergencyIPs, v)
		}
	}
	return cfg
}

func getEnv(k, fallback string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return fallback
}
