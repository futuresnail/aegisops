package model

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"ops-monitor/server/internal/crypto"

	"github.com/glebarez/sqlite"
	"gorm.io/driver/mysql"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

type User struct {
	ID              uint       `gorm:"primaryKey" json:"id"`
	Username        string     `gorm:"size:64;uniqueIndex;not null" json:"username"`
	DisplayName     string     `gorm:"size:64" json:"display_name"`
	PasswordHash    string     `gorm:"size:255;not null" json:"-"`
	BoundPhone      string     `gorm:"size:32;not null;default:''" json:"bound_phone"` // Configurable by authenticated user with password (+2FA) verification
	BoundEmail      string     `gorm:"size:128" json:"bound_email"`
	LoginOTPChannel string     `gorm:"size:16;default:sms" json:"login_otp_channel"` // sms, email
	Role            string     `gorm:"size:32;default:member" json:"role"`           // admin, member, readonly
	TOTPSecret              string     `gorm:"size:128" json:"-"`
	TOTPEnabled             bool       `gorm:"default:false" json:"totp_enabled"`
	TOTPRecoveryHash        string     `gorm:"size:128" json:"-"`
	TokenVersion            int        `gorm:"default:1" json:"token_version"`
	Active                  bool       `gorm:"default:true" json:"active"`
	DismissDomainSSLGuide   bool       `gorm:"default:false" json:"dismiss_domain_ssl_guide"`
	DismissDomainSSLGuideAt *time.Time `json:"dismiss_domain_ssl_guide_at"`
	LastLoginIP             string     `gorm:"size:64" json:"last_login_ip"`
	LastLoginAt  *time.Time `json:"last_login_at"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

type Node struct {
	ID            uint       `gorm:"primaryKey" json:"id"`
	SortOrder     int        `gorm:"default:0;index" json:"sort_order"`
	Name          string     `gorm:"size:100;not null" json:"name"`     // User-defined host alias
	Hostname      string     `gorm:"size:128" json:"hostname"`          // Real OS hostname auto-reported by Agent
	Provider      string     `gorm:"size:64;index" json:"provider"`     // tencent, aliyun, huawei, volcengine, baidu, other
	Region        string     `gorm:"size:64" json:"region"`
	RoleTag       string     `gorm:"size:64" json:"role_tag"` // mixed-web-git-jenkins, app, db, jenkins
	PublicIP      string     `gorm:"size:64" json:"public_ip"`
	PrivateIP     string     `gorm:"size:64" json:"private_ip"`
	SSHPort           int        `gorm:"default:22" json:"ssh_port"`
	GitSSHPort        int        `gorm:"default:2222" json:"git_ssh_port"`
	Token             string     `gorm:"size:128;index" json:"-"`      // Legacy compatibility only; cleared on rotation/revocation
	TokenHash         string     `gorm:"size:128;index" json:"-"`      // SHA-256 hex digest of long-lived node credential
	CredentialVersion int        `gorm:"default:1" json:"credential_version"`
	CredentialRevoked bool       `gorm:"default:false;index" json:"credential_revoked"`
	OSInfo            string     `gorm:"size:128" json:"os_info"`
	AgentVersion  string     `gorm:"size:32" json:"agent_version"`
	Status             string     `gorm:"size:24;default:offline;index" json:"status"` // online, offline, warning
	ControlChannel     string     `gorm:"size:24;default:offline" json:"control_channel"` // ws, https_poll, offline
	ControlConnected   bool       `gorm:"default:false" json:"control_connected"`
	CPUCores           int        `gorm:"default:0" json:"cpu_cores"`
	MemTotalMB         uint64     `gorm:"default:0" json:"mem_total_mb"`
	DiskTotalGB        float64    `gorm:"default:0" json:"disk_total_gb"`
	CPUUsage           float64    `json:"cpu_usage"`
	MemUsage           float64    `json:"mem_usage"`
	DiskUsage          float64    `json:"disk_usage"`
	Load1              float64    `json:"load_1"`
	NetInKBps          float64    `json:"net_in_kbps"`
	NetOutKBps         float64    `json:"net_out_kbps"`
	UptimeSeconds      uint64     `json:"uptime_seconds"`
	ServicesJSON       string     `gorm:"type:text" json:"services_json"`        // JSON array of monitored services/ports
	NginxSitesJSON     string     `gorm:"type:text" json:"nginx_sites_json"`     // JSON array of discovered Nginx vhosts & 444 gate state
	FirewallMode       string     `gorm:"size:16;default:monitor" json:"firewall_mode"`     // monitor | partial | full
	FirewallOpenPorts  string     `gorm:"size:256;default:80,443" json:"firewall_open_ports"` // CSV TCP ports kept public in partial mode
	InterNodeMesh      bool       `gorm:"default:false" json:"inter_node_mesh"`               // Allow inbound inter-node traffic from other managed nodes
	InterNodeMeshPorts string     `gorm:"size:256;default:''" json:"inter_node_mesh_ports"`   // Empty = all ports; or CSV/ranges like "3306,6379,8000-8099"
	WGEnabled          bool       `gorm:"default:false" json:"wg_enabled"`                    // Per-node WireGuard virtual NIC toggle
	WGRole             string     `gorm:"size:16;default:direct" json:"wg_role"`              // direct (decentralized) | hub (centralized relay)
	WGListenPort       int        `gorm:"default:443" json:"wg_listen_port"`                  // UDP port (default 443, zero conflict with TCP 443)
	WGVirtualIP        string     `gorm:"size:32" json:"wg_virtual_ip"`                       // e.g. 10.99.0.2
	WGEndpoint         string     `gorm:"size:160" json:"wg_endpoint"`                        // optional custom domain/IP (defaults to public_ip)
	WGPublicKey        string     `gorm:"size:64" json:"wg_public_key"`
	WGPrivateKeyEnc    string     `gorm:"type:text" json:"-"`                                 // AES-256-GCM encrypted node WG private key
	ProtectedPortsJSON string     `gorm:"type:text" json:"protected_ports_json"` // Explicit per-node protected ports (never auto-wraps public 80/443)
	ReconnectCount     int        `gorm:"default:0" json:"reconnect_count"`
	RTTMs              int64      `gorm:"default:0" json:"rtt_ms"`
	LastSeenAt         *time.Time `json:"last_seen_at"`
	LastMetricAt       *time.Time `json:"last_metric_at"`
	LastHeartbeatAt    *time.Time `json:"last_heartbeat_at"`
	CreatedAt          time.Time  `json:"created_at"`
	UpdatedAt          time.Time  `json:"updated_at"`
}

type NodeRegistrationToken struct {
	ID        uint       `gorm:"primaryKey" json:"id"`
	NodeID    uint       `gorm:"index;not null" json:"node_id"`
	TokenHash string     `gorm:"size:128;uniqueIndex;not null" json:"-"`
	ExpiresAt time.Time  `gorm:"index;not null" json:"expires_at"`
	UsedAt    *time.Time `gorm:"index" json:"used_at"`
	CreatedAt time.Time  `json:"created_at"`
}

type NodeMetric struct {
	ID         uint      `gorm:"primaryKey" json:"id"`
	NodeID     uint      `gorm:"index:idx_node_ts,priority:1;uniqueIndex:idx_node_metric_seq,priority:1;not null" json:"node_id"`
	BootID     string    `gorm:"size:64;uniqueIndex:idx_node_metric_seq,priority:2;not null;default:''" json:"boot_id"`
	Seq        uint64    `gorm:"uniqueIndex:idx_node_metric_seq,priority:3;not null;default:0" json:"seq"`
	CPUUsage   float64   `json:"cpu_usage"`
	MemUsage   float64   `json:"mem_usage"`
	DiskUsage  float64   `json:"disk_usage"`
	Load1      float64   `json:"load_1"`
	NetInKBps  float64   `json:"net_in_kbps"`
	NetOutKBps float64   `json:"net_out_kbps"`
	RecordedAt time.Time `gorm:"index:idx_node_ts,priority:2;not null" json:"recorded_at"`
}

// BeforeCreate ensures legacy inserts with empty BootID and Seq=0 get a unique BootID
// so they never collide on idx_node_metric_seq while explicit (boot_id, seq) inserts deduplicate strictly.
func (m *NodeMetric) BeforeCreate(tx *gorm.DB) error {
	if m.BootID == "" && m.Seq == 0 {
		m.BootID = fmt.Sprintf("legacy-%d-%s", m.RecordedAt.UnixNano(), crypto.GenerateRandomToken(4))
	}
	return nil
}

type NodeMetricHourly struct {
	ID           uint      `gorm:"primaryKey" json:"id"`
	NodeID       uint      `gorm:"index:idx_node_hour,priority:1;not null" json:"node_id"`
	HourBucket   time.Time `gorm:"index:idx_node_hour,priority:2;not null" json:"hour_bucket"`
	AvgCPU       float64   `json:"avg_cpu"`
	MaxCPU       float64   `json:"max_cpu"`
	AvgMem       float64   `json:"avg_mem"`
	AvgDisk      float64   `json:"avg_disk"`
	AvgNetInKBps float64   `json:"avg_net_in_kbps"`
	AvgNetOutKBps float64  `json:"avg_net_out_kbps"`
}

// AccessPolicy defines which user is allowed to request dynamic IP grants for which nodes, services, protocols & ports.
// Note: Protocols and PortsSpec intentionally have NO wildcard default so legacy policies never silently expand scope.
type AccessPolicy struct {
	ID        uint      `gorm:"primaryKey" json:"id"`
	UserID    uint      `gorm:"index;not null" json:"user_id"`
	NodeIDs   string    `gorm:"size:255" json:"node_ids"`   // comma-separated IDs or "*"
	Services  string    `gorm:"size:128" json:"services"`   // comma-separated: ssh,git,jenkins
	Protocols string    `gorm:"size:64" json:"protocols"`   // explicit allowed protocols: tcp, udp (empty = no port-rule expansion)
	PortsSpec string    `gorm:"size:255" json:"ports_spec"` // explicit allowed port ranges (empty = no port-rule expansion)
	MaxHours  int       `gorm:"default:12" json:"max_hours"`
	Enabled   bool      `gorm:"default:true" json:"enabled"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// AccessGrant represents an active or historical IP allowlist entry pushed to agents.
type AccessGrant struct {
	ID            uint       `gorm:"primaryKey" json:"id"`
	UserID        uint       `gorm:"index" json:"user_id"`
	OwnerLabel    string     `gorm:"size:100;not null" json:"owner_label"` // e.g. "admin (动态放行)" or "Jenkins 发布机"
	GrantType     string     `gorm:"size:24;index;not null" json:"grant_type"` // dynamic, fixed_jenkins, emergency
	IPAddress     string     `gorm:"size:64;index;not null" json:"ip_address"`
	NodeIDs       string     `gorm:"size:255;not null" json:"node_ids"` // comma-separated IDs or "*"
	Services      string     `gorm:"size:128;not null" json:"services"` // legacy services: ssh,git,jenkins
	RulesJSON     string     `gorm:"type:text" json:"rules_json"`       // JSON []PortRule: explicit protocol/port combinations (no cartesian product)
	PolicyVersion int64      `gorm:"default:0;index" json:"policy_version"`
	Status        string     `gorm:"size:24;index;default:active" json:"status"` // active, revoked, expired
	SyncStatus    string     `gorm:"size:24;default:pending" json:"sync_status"` // queued, applied, partial_failed, offline, monitor_only, timeout, pending
	Note          string     `gorm:"size:255" json:"note"`
	ExpiresAt     *time.Time `gorm:"index" json:"expires_at"` // nil for fixed/permanent
	CreatedAt     time.Time  `json:"created_at"`
	UpdatedAt     time.Time  `json:"updated_at"`
}

// ACLPolicyState persists a monotonically increasing policy version across center restarts.
type ACLPolicyState struct {
	ID        uint      `gorm:"primaryKey" json:"id"`
	Version   int64     `gorm:"default:1;not null" json:"version"`
	UpdatedAt time.Time `json:"updated_at"`
}

// NodeCommandDelivery tracks per-node command dispatch, ACK state, latency, and idempotency.
type NodeCommandDelivery struct {
	ID            uint       `gorm:"primaryKey" json:"id"`
	CommandID     string     `gorm:"size:64;uniqueIndex;not null" json:"command_id"`
	CommandType   string     `gorm:"size:32;index;not null" json:"command_type"` // sync_acl, run_backup
	PolicyVersion int64      `gorm:"index" json:"policy_version"`
	GrantID       uint       `gorm:"index" json:"grant_id"`
	NodeID        uint       `gorm:"index;not null" json:"node_id"`
	NodeName      string     `gorm:"size:100" json:"node_name"`
	JobID         uint       `gorm:"index" json:"job_id"` // populated for run_backup so retry re-dispatches backup
	PayloadJSON   string     `gorm:"type:text" json:"-"`
	Status        string     `gorm:"size:32;index;not null" json:"status"` // queued, offline, applied, partial_failed, timeout, monitor_only, unsupported, received, running, succeeded, failed
	Message       string     `gorm:"size:512" json:"message"`
	DurationMs    int64      `json:"duration_ms"`
	Attempts      int        `gorm:"default:1" json:"attempts"`
	AckedAt       *time.Time `json:"acked_at"`
	CreatedAt     time.Time  `json:"created_at"`
	UpdatedAt     time.Time  `json:"updated_at"`
}

type BackupStorage struct {
	ID                uint       `gorm:"primaryKey" json:"id"`
	Name              string     `gorm:"size:100;not null" json:"name"`
	Provider          string     `gorm:"size:32;default:tencent_cos" json:"provider"` // tencent_cos, aliyun_oss, huawei_obs, qiniu_kodo, cloudflare_r2, aws_s3, minio, custom_s3
	Bucket            string     `gorm:"size:128;not null" json:"bucket"`
	Endpoint          string     `gorm:"size:255;not null" json:"endpoint"`
	Region            string     `gorm:"size:64" json:"region"`
	Prefix            string     `gorm:"size:128;default:aegisops-backups" json:"prefix"`
	AccessKeyEnc      string     `gorm:"type:text" json:"-"`
	SecretKeyEnc      string     `gorm:"type:text" json:"-"`
	AccessKeyMasked   string     `gorm:"-" json:"access_key_masked"`
	LastTestStatus    string     `gorm:"size:24;default:untested" json:"last_test_status"` // untested, ok_safe, ok_dangerous, failed
	LastTestMessage   string     `gorm:"type:text" json:"last_test_message"`
	WriteOnlyVerified bool       `gorm:"default:false" json:"write_only_verified"`
	CanDelete         bool       `gorm:"default:false" json:"can_delete"`
	CanOverwrite      bool       `gorm:"default:false" json:"can_overwrite"`
	LastTestedAt      *time.Time `json:"last_tested_at"`
	CreatedAt         time.Time  `json:"created_at"`
	UpdatedAt         time.Time  `json:"updated_at"`
}

type BackupJob struct {
	ID                uint       `gorm:"primaryKey" json:"id"`
	NodeID            uint       `gorm:"index;not null" json:"node_id"`
	StorageID         *uint      `gorm:"index" json:"storage_id"`
	Name              string     `gorm:"size:100;not null" json:"name"`
	BackupType        string     `gorm:"size:32;not null" json:"backup_type"` // mysql, directory, custom
	Target            string     `gorm:"size:512;not null" json:"target"`     // db name or file/directory paths (comma/newline separated)
	Compression       string     `gorm:"size:16;default:tar.gz" json:"compression"` // tar.gz | zip | tar.xz | none
	CompressionLevel  int        `gorm:"default:6" json:"compression_level"`        // 1 (fast) | 6 (standard) | 9 (max)
	ExcludePatterns   string     `gorm:"size:512;default:''" json:"exclude_patterns"` // comma-separated exclude globs, e.g. node_modules,*.log
	CronExpr          string     `gorm:"size:64;default:0 3 * * *" json:"cron_expr"`
	ExpectedByHour    int        `gorm:"default:5" json:"expected_by_hour"` // alert if no success by 05:00
	LocalKeepDays     int        `gorm:"default:2" json:"local_keep_days"`
	SizeDropThreshold float64    `gorm:"default:30" json:"size_drop_threshold"` // percent drop alert
	StorageProvider   string     `gorm:"size:32;default:tencent_cos" json:"storage_provider"`
	Bucket            string     `gorm:"size:128" json:"bucket"`
	Endpoint          string     `gorm:"size:255" json:"endpoint"`
	Region            string     `gorm:"size:64" json:"region"`
	Prefix            string     `gorm:"size:128" json:"prefix"`
	AccessKeyEnc      string     `gorm:"type:text" json:"-"`
	SecretKeyEnc      string     `gorm:"type:text" json:"-"`
	WriteOnlyVerified bool       `gorm:"default:true" json:"write_only_verified"`
	Enabled           bool       `gorm:"default:true" json:"enabled"`
	LastStatus        string     `gorm:"size:24;default:pending" json:"last_status"` // healthy, failed, overdue, size_anomaly, pending
	LastRunAt         *time.Time `json:"last_run_at"`
	LastSizeBytes     int64      `json:"last_size_bytes"`
	CreatedAt         time.Time  `json:"created_at"`
	UpdatedAt         time.Time  `json:"updated_at"`
}

type BackupRun struct {
	ID              uint      `gorm:"primaryKey" json:"id"`
	JobID           uint      `gorm:"index;uniqueIndex:idx_backup_run_token,priority:1;not null" json:"job_id"`
	RunToken        string    `gorm:"size:128;uniqueIndex:idx_backup_run_token,priority:2;not null;default:''" json:"run_token"`
	NodeID          uint      `gorm:"index;not null" json:"node_id"`
	Status          string    `gorm:"size:24;not null" json:"status"` // success, failed, size_anomaly
	ObjectKey       string    `gorm:"size:255" json:"object_key"`
	SizeBytes       int64     `json:"size_bytes"`
	SizeDeltaPct    float64   `json:"size_delta_pct"`
	SHA256          string    `gorm:"size:64" json:"sha256"`
	DurationSeconds int       `json:"duration_seconds"`
	ErrorMessage    string    `gorm:"type:text" json:"error_message"`
	StartedAt       time.Time `json:"started_at"`
	FinishedAt      time.Time `json:"finished_at"`
}

func (b *BackupRun) BeforeCreate(tx *gorm.DB) error {
	if strings.TrimSpace(b.RunToken) == "" {
		b.RunToken = fmt.Sprintf("legacy-run-%d-%s", time.Now().UnixNano(), crypto.GenerateRandomToken(4))
	}
	return nil
}

type AlertChannel struct {
	ID         uint      `gorm:"primaryKey" json:"id"`
	Name       string    `gorm:"size:100;not null" json:"name"`
	Type       string    `gorm:"size:32;not null" json:"type"` // wecom, dingtalk, feishu, smtp, tencent_sms
	ConfigEnc  string    `gorm:"type:text;not null" json:"-"`  // Encrypted JSON config
	Enabled    bool      `gorm:"default:true" json:"enabled"`
	LastTestOK bool      `json:"last_test_ok"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

type AlertRule struct {
	ID              uint      `gorm:"primaryKey" json:"id"`
	Name            string    `gorm:"size:100;not null" json:"name"`
	MetricType      string    `gorm:"size:48;not null" json:"metric_type"` // cpu, mem, disk, offline, backup, ssh_login, file_tamper, miner
	Threshold       float64   `json:"threshold"`
	DurationSeconds int       `gorm:"default:60" json:"duration_seconds"`
	Severity        string    `gorm:"size:16;default:P2" json:"severity"` // P1, P2
	ChannelIDs      string    `gorm:"size:128" json:"channel_ids"`        // comma-separated AlertChannel IDs
	SilenceUntil    *time.Time `json:"silence_until"`
	Enabled         bool      `gorm:"default:true" json:"enabled"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
}

type AlertEvent struct {
	ID         uint       `gorm:"primaryKey" json:"id"`
	RuleID     uint       `gorm:"index" json:"rule_id"`
	NodeID     uint       `gorm:"index" json:"node_id"`
	NodeName   string     `gorm:"size:100" json:"node_name"`
	Severity   string     `gorm:"size:16;index" json:"severity"` // P1, P2
	Category   string     `gorm:"size:32;index" json:"category"` // resource, backup, security, system
	Title      string     `gorm:"size:200;not null" json:"title"`
	Detail     string     `gorm:"type:text" json:"detail"`
	Status     string     `gorm:"size:24;default:firing;index" json:"status"` // firing, resolved
	NotifiedBy string     `gorm:"size:128" json:"notified_by"`
	FiredAt    time.Time  `gorm:"index" json:"fired_at"`
	ResolvedAt *time.Time `json:"resolved_at"`
}

type AuditLog struct {
	ID           uint      `gorm:"primaryKey" json:"id"`
	Actor        string    `gorm:"size:64;index" json:"actor"`
	Action       string    `gorm:"size:64;index" json:"action"` // login, grant_ip, revoke_ip, ssh_login, file_tamper, backup_trigger
	Target       string    `gorm:"size:128" json:"target"`
	ClientIP     string    `gorm:"size:64" json:"client_ip"`
	Detail       string    `gorm:"type:text" json:"detail"`
	AccessMethod string    `gorm:"size:96" json:"access_method,omitempty"`
	RouteChainGz string    `gorm:"type:text" json:"-"` // Base64(Gzip(AccessRouteChain JSON))
	CreatedAt    time.Time `gorm:"index" json:"created_at"`
}

// AccessLogArchive indexes daily gzip-compressed IP access history archives (<dataDir>/access-archives/YYYY-MM-DD.jsonl.gz).
type AccessLogArchive struct {
	ID              uint      `gorm:"primaryKey" json:"id"`
	ArchiveDate     string    `gorm:"uniqueIndex;size:16;not null" json:"archive_date"` // YYYY-MM-DD
	FileName        string    `gorm:"size:64;not null" json:"file_name"`
	RecordCount     int       `json:"record_count"`
	RawBytes        int64     `json:"raw_bytes"`
	CompressedBytes int64     `json:"compressed_bytes"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
}

// WireGuardPeer represents an issued zero-trust virtual NIC client credential (public key only; private key is never stored).
type WireGuardPeer struct {
	ID             uint       `gorm:"primaryKey" json:"id"`
	Name           string     `gorm:"size:100;not null" json:"name"`
	OwnerLabel     string     `gorm:"size:64" json:"owner_label"`
	Mode           string     `gorm:"size:16;default:direct" json:"mode"` // direct (decentralized) | hub (centralized)
	HubNodeID      uint       `json:"hub_node_id"`
	TargetNodeIDs  string     `gorm:"size:255;default:*" json:"target_node_ids"` // "*" or CSV of node IDs
	VirtualIP      string     `gorm:"uniqueIndex;size:32;not null" json:"virtual_ip"`
	PublicKey      string     `gorm:"uniqueIndex;size:64;not null" json:"public_key"`
	Require2FA     bool       `gorm:"default:true" json:"require_2fa"`
	ActivatedUntil *time.Time `gorm:"index" json:"activated_until"`
	ExpiresAt      *time.Time `gorm:"index" json:"expires_at"`
	Status         string     `gorm:"size:24;default:active;index" json:"status"` // active | revoked | expired
	CreatedBy      string     `gorm:"size:64" json:"created_by"`
	Note           string     `gorm:"size:255" json:"note"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
}

// SiteBranding stores white-label site name, subtitle, badge, ICP filing number, and custom logo (singleton ID=1).
type SiteBranding struct {
	ID           uint      `gorm:"primaryKey" json:"id"`
	SiteName     string    `gorm:"size:64;not null" json:"site_name"`
	SiteSubtitle string    `gorm:"size:128" json:"site_subtitle"`
	SiteBadge    string    `gorm:"size:24" json:"site_badge"`
	ICPNumber    string    `gorm:"size:64" json:"icp_number"`
	LogoDataURL  string    `gorm:"type:longtext" json:"logo_url"`
	UpdatedAt    time.Time `json:"updated_at"`
}

type AccessInvite struct {
	ID            uint       `gorm:"primaryKey" json:"id"`
	Code          string     `gorm:"uniqueIndex;size:64;not null" json:"code"`
	InviteType    string     `gorm:"size:24;default:one_time;index" json:"invite_type"` // one_time, long_term
	CreatorUserID uint       `gorm:"index" json:"creator_user_id"`
	InviteeName   string     `gorm:"size:100;not null" json:"invitee_name"`
	InviteeEmail  string     `gorm:"size:160" json:"invitee_email"`
	EmailSent     bool       `json:"email_sent"`
	Passcode      string     `gorm:"size:16;not null" json:"passcode"`
	TOTPSecretEnc string     `gorm:"type:text" json:"-"`
	TOTPEnabled   bool       `gorm:"default:false" json:"totp_enabled"`
	LastGrantID   uint       `json:"last_grant_id"`
	RedeemCount   int        `gorm:"default:0" json:"redeem_count"`
	NodeScope     string     `gorm:"size:128" json:"node_scope"`
	Services      string     `gorm:"size:64;not null" json:"services"`
	GrantHours    int        `gorm:"default:4" json:"grant_hours"`
	LinkExpiresAt time.Time  `gorm:"index" json:"link_expires_at"`
	Status        string     `gorm:"size:24;default:pending;index" json:"status"` // pending, used, revoked
	UsedByIP      string     `gorm:"size:64" json:"used_by_ip"`
	UsedAt        *time.Time `json:"used_at"`
	CreatedBy     string     `gorm:"size:64" json:"created_by"`
	CreatedAt     time.Time  `json:"created_at"`
}

type CenterTLSConfig struct {
	ID                       uint       `gorm:"primaryKey" json:"id"`
	Mode                     string     `gorm:"column:mode;size:24;default:self_signed" json:"mode"` // self_signed, upload, acme
	Domains                  string     `gorm:"column:domains;size:512" json:"domains"`
	DNSAccountID             uint       `gorm:"column:dns_account_id" json:"dns_account_id"`
	ManagedDomainID          uint       `gorm:"column:managed_domain_id" json:"managed_domain_id"`
	ACMEEmail                string     `gorm:"column:acme_email;size:160" json:"acme_email"`
	ACMEEnv                  string     `gorm:"column:acme_env;size:24;default:staging" json:"acme_env"` // staging, production
	ACMETOSAgreed            bool       `gorm:"column:acme_tos_agreed" json:"acme_tos_agreed"`
	ACMEStagingTOSAgreed     bool       `gorm:"column:acme_staging_tos_agreed" json:"acme_staging_tos_agreed"`
	ACMEProdTOSAgreed        bool       `gorm:"column:acme_prod_tos_agreed" json:"acme_prod_tos_agreed"`
	ACMEAccountKeyEnc        string     `gorm:"column:acme_account_key_enc;type:text" json:"-"`         // Production ACME ECDSA key (AES-256-GCM)
	ACMEStagingAccountKeyEnc string     `gorm:"column:acme_staging_account_key_enc;type:text" json:"-"` // Staging ACME ECDSA key (AES-256-GCM)
	AutoRenewEnabled         bool       `gorm:"column:auto_renew_enabled;default:false" json:"auto_renew_enabled"`
	RenewBeforeDays          int        `gorm:"column:renew_before_days;default:30" json:"renew_before_days"`
	Issuer                   string     `gorm:"column:issuer;size:255" json:"issuer"`
	Subject                  string     `gorm:"column:subject;size:255" json:"subject"`
	SANs                     string     `gorm:"column:sans;size:512" json:"sans"`
	FingerprintSHA256        string     `gorm:"column:fingerprint_sha256;size:128" json:"fingerprint_sha256"`
	NotBefore                *time.Time `gorm:"column:not_before" json:"not_before"`
	NotAfter                 *time.Time `gorm:"column:not_after" json:"not_after"`
	IssuedStatus             string     `gorm:"column:issued_status;size:24;default:none" json:"issued_status"` // none, issued, failed
	DeployStatus             string     `gorm:"column:deploy_status;size:24;default:none" json:"deploy_status"` // none, applied, rolled_back, rollback_failed, failed
	RenewStatus              string     `gorm:"column:renew_status;size:24;default:idle" json:"renew_status"`   // idle, running, succeeded, failed
	LastError                string     `gorm:"column:last_error;type:text" json:"last_error"`
	ConsecutiveFailures      int        `gorm:"column:consecutive_failures" json:"consecutive_failures"`
	NextRetryAt              *time.Time `gorm:"column:next_retry_at" json:"next_retry_at"`
	LastIssuedAt             *time.Time `gorm:"column:last_issued_at" json:"last_issued_at"`
	LastDeployedAt           *time.Time `gorm:"column:last_deployed_at" json:"last_deployed_at"`
	UpdatedAt                time.Time  `gorm:"column:updated_at" json:"updated_at"`
}

type CenterTLSRevision struct {
	ID                uint      `gorm:"primaryKey" json:"id"`
	Mode              string    `gorm:"size:24" json:"mode"`
	Domains           string    `gorm:"size:512" json:"domains"`
	Issuer            string    `gorm:"size:255" json:"issuer"`
	FingerprintSHA256 string    `gorm:"size:128;index" json:"fingerprint_sha256"`
	NotBefore         time.Time `json:"not_before"`
	NotAfter          time.Time `json:"not_after"`
	CertFile          string    `gorm:"size:255" json:"-"`
	KeyFile           string    `gorm:"size:255" json:"-"`
	Active            bool      `gorm:"index" json:"active"`
	CreatedAt         time.Time `json:"created_at"`
}

// SystemUpgradeTask tracks center bundle staging and per-node Agent rolling upgrade batches.
type SystemUpgradeTask struct {
	ID             uint      `gorm:"primaryKey" json:"id"`
	Scope          string    `gorm:"size:24;index;not null" json:"scope"` // center, agent
	TargetVersion  string    `gorm:"size:64;not null" json:"target_version"`
	TargetNodeIDs  string    `gorm:"size:255" json:"target_node_ids"`
	BundleFilename string    `gorm:"size:255" json:"bundle_filename"`
	ExpectedSHA256 string    `gorm:"size:128" json:"expected_sha256"`
	Status         string    `gorm:"size:32;default:queued" json:"status"` // staged, queued, running, succeeded, partial_failed, rolled_back, failed
	Message        string    `gorm:"type:text" json:"message"`
	CreatedBy      string    `gorm:"size:64" json:"created_by"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

// SMSGatewayConfig stores real SMS provider credentials (Aliyun / Tencent Cloud / Custom Webhook).
type SMSGatewayConfig struct {
	ID                 uint      `gorm:"primaryKey" json:"id"`
	Enabled            bool      `gorm:"default:false" json:"enabled"`
	Provider           string    `gorm:"size:32;default:aliyun" json:"provider"` // aliyun, tencent, webhook
	AccessKeyID        string    `gorm:"size:128" json:"access_key_id"`
	AccessKeySecretEnc string    `gorm:"type:text" json:"-"`
	SignName           string    `gorm:"size:128" json:"sign_name"`
	TemplateCode       string    `gorm:"size:128" json:"template_code"`
	TencentAppID       string    `gorm:"size:64" json:"tencent_app_id"`
	WebhookURL         string    `gorm:"size:512" json:"webhook_url"`
	UpdatedAt          time.Time `json:"updated_at"`
}

func InitDB(driver, dsn, adminUser, adminPass, adminPhone, adminEmail string) (*gorm.DB, error) {
	var dialector gorm.Dialector
	switch strings.ToLower(strings.TrimSpace(driver)) {
	case "sqlite", "sqlite3":
		dbPath := strings.Split(dsn, "?")[0]
		if dir := filepath.Dir(dbPath); dir != "" && dir != "." {
			_ = os.MkdirAll(dir, 0o750)
		}
		dialector = sqlite.Open(dsn)
	case "postgres", "postgresql", "pgsql":
		dialector = postgres.Open(dsn)
	case "mysql", "":
		dialector = mysql.Open(dsn)
	default:
		return nil, fmt.Errorf("unsupported database driver: %s (expected sqlite, mysql, or postgres)", driver)
	}

	db, err := gorm.Open(dialector, &gorm.Config{
		Logger: logger.Default.LogMode(logger.Warn),
	})
	if err != nil {
		return nil, err
	}

	sqlDB, err := db.DB()
	if err == nil {
		if strings.HasPrefix(strings.ToLower(driver), "sqlite") {
			sqlDB.SetMaxOpenConns(1)
			_ = db.Exec("PRAGMA journal_mode=WAL;").Error
			_ = db.Exec("PRAGMA busy_timeout=5000;").Error
			_ = db.Exec("PRAGMA foreign_keys=ON;").Error
		} else {
			sqlDB.SetMaxIdleConns(10)
			sqlDB.SetMaxOpenConns(50)
			sqlDB.SetConnMaxLifetime(30 * time.Minute)
		}
	}

	// Old-DB upgrade compatibility (SQLite / MySQL / PostgreSQL):
	// Handle legacy node_metrics without boot_id/seq AND partial failed migrations with empty boot_id
	// BEFORE AutoMigrate creates UNIQUE INDEX idx_node_metric_seq (node_id, boot_id, seq).
	if db.Migrator().HasTable(&NodeMetric{}) {
		if !db.Migrator().HasColumn(&NodeMetric{}, "boot_id") {
			if err := db.Migrator().AddColumn(&NodeMetric{}, "boot_id"); err != nil {
				return nil, fmt.Errorf("migrate node_metrics add boot_id: %w", err)
			}
		}
		if !db.Migrator().HasColumn(&NodeMetric{}, "seq") {
			if err := db.Migrator().AddColumn(&NodeMetric{}, "seq"); err != nil {
				return nil, fmt.Errorf("migrate node_metrics add seq: %w", err)
			}
		}
		var backfillErr error
		if strings.ToLower(driver) == "mysql" {
			backfillErr = db.Exec("UPDATE node_metrics SET boot_id = CONCAT('legacy-', id), seq = COALESCE(seq, 0) WHERE boot_id IS NULL OR boot_id = ''").Error
		} else {
			backfillErr = db.Exec("UPDATE node_metrics SET boot_id = 'legacy-' || CAST(id AS TEXT), seq = COALESCE(seq, 0) WHERE boot_id IS NULL OR boot_id = ''").Error
		}
		if backfillErr != nil {
			return nil, fmt.Errorf("migrate node_metrics backfill legacy boot_id: %w", backfillErr)
		}
	}

	// Old-DB upgrade compatibility for backup_runs (unique (job_id, run_token) across SQLite / MySQL / PostgreSQL)
	if db.Migrator().HasTable(&BackupRun{}) {
		if !db.Migrator().HasColumn(&BackupRun{}, "run_token") {
			if err := db.Migrator().AddColumn(&BackupRun{}, "run_token"); err != nil {
				return nil, fmt.Errorf("migrate backup_runs add run_token: %w", err)
			}
		}
		var bfErr error
		if strings.ToLower(driver) == "mysql" {
			bfErr = db.Exec("UPDATE backup_runs SET run_token = CONCAT('legacy-run-', id) WHERE run_token IS NULL OR run_token = ''").Error
		} else {
			bfErr = db.Exec("UPDATE backup_runs SET run_token = 'legacy-run-' || CAST(id AS TEXT) WHERE run_token IS NULL OR run_token = ''").Error
		}
		if bfErr != nil {
			return nil, fmt.Errorf("migrate backup_runs backfill legacy run_token: %w", bfErr)
		}
	}

	if err := db.AutoMigrate(
		&User{},
		&Node{},
		&NodeRegistrationToken{},
		&NodeMetric{},
		&NodeMetricHourly{},
		&AccessPolicy{},
		&AccessGrant{},
		&ACLPolicyState{},
		&NodeCommandDelivery{},
		&AccessInvite{},
		&BackupStorage{},
		&BackupJob{},
		&BackupRun{},
		&AlertChannel{},
		&AlertRule{},
		&AlertEvent{},
		&AuditLog{},
		&AccessLogArchive{},
		&WireGuardPeer{},
		&DNSAccount{},
		&ManagedDomain{},
		&DNSRecordCache{},
		&DNSSnapshot{},
		&DNSChangeEvent{},
		&DDoSProfile{},
		&FailoverPolicy{},
		&EmailReportConfig{},
		&DailyReportLog{},
		&CenterTLSConfig{},
		&CenterTLSRevision{},
		&SystemUpgradeTask{},
		&SiteBranding{},
		&SMSGatewayConfig{},
	); err != nil {
		return nil, err
	}

	seedDefaults(db, adminUser, adminPass, adminPhone, adminEmail)
	log.Printf("[DB] initialized successfully using driver=%s", driver)
	return db, nil
}

func seedDefaults(db *gorm.DB, adminUser, adminPass, adminPhone, adminEmail string) {
	var count int64
	db.Model(&User{}).Count(&count)
	if count == 0 {
		hash, err := crypto.HashPassword(adminPass)
		if err != nil {
			log.Printf("failed to hash default admin password: %v", err)
			return
		}
		admin := User{
			Username:        adminUser,
			DisplayName:     "超级管理员",
			PasswordHash:    hash,
			BoundPhone:      strings.TrimSpace(adminPhone),
			BoundEmail:      strings.TrimSpace(adminEmail),
			LoginOTPChannel: "sms",
			Role:            "admin",
			TOTPSecret:      crypto.GenerateTOTPSecret(),
			TOTPEnabled:     false,
			Active:          true,
		}
		db.Create(&admin)
		db.Create(&AccessPolicy{
			UserID:    admin.ID,
			NodeIDs:   "*",
			Services:  "*",
			Protocols: "tcp,udp",
			PortsSpec: "1-65535",
			MaxHours:  8760,
			Enabled:   true,
		})
		log.Printf("[INIT] Default admin created: username=%s (enable 2FA after first login)", adminUser)
	} else {
		// Upgrade legacy default admin AccessPolicy (24h / ssh,git,jenkins) to support up to 1 year (8760h) and all business service groups.
		var admins []User
		if err := db.Where("role = ?", "admin").Find(&admins).Error; err == nil {
			for _, a := range admins {
				db.Model(&AccessPolicy{}).
					Where("user_id = ? AND max_hours <= ?", a.ID, 24).
					Update("max_hours", 8760)
				db.Model(&AccessPolicy{}).
					Where("user_id = ? AND services = ?", a.ID, "ssh,git,jenkins").
					Update("services", "*")
			}
		}
	}
}
