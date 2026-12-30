package model

import "time"

// DNSAccount stores read-only credentials for Aliyun DNS, Tencent DNSPod, or Cloudflare.
// SecretEnc is encrypted with AES-256-GCM and NEVER serialized in API responses.
type DNSAccount struct {
	ID            uint       `gorm:"primaryKey" json:"id"`
	Alias         string     `gorm:"size:100;not null" json:"alias"`
	Provider      string     `gorm:"size:32;index;not null" json:"provider"` // aliyun, dnspod, cloudflare
	AuthMode      string     `gorm:"size:32;default:access_key" json:"auth_mode"` // access_key, sts_role, api_token
	DiscoveryMode string     `gorm:"size:24;default:auto" json:"discovery_mode"`  // auto, manual
	ManualDomains string     `gorm:"type:text" json:"manual_domains"`             // comma-separated when discovery_mode=manual
	AccessKeyID   string     `gorm:"size:128" json:"access_key_id"`               // masked in DTO
	SecretEnc     string     `gorm:"type:text;not null" json:"-"`                 // AES-256-GCM encrypted
	ReadOnlyOnly  bool       `gorm:"default:true" json:"read_only_only"`
	Enabled       bool       `gorm:"default:true" json:"enabled"`
	LastTestOK    bool       `json:"last_test_ok"`
	LastError     string     `gorm:"size:255" json:"last_error"`
	LastSyncAt    *time.Time `json:"last_sync_at"`
	CreatedAt     time.Time  `json:"created_at"`
	UpdatedAt     time.Time  `json:"updated_at"`
}

// ManagedDomain represents a domain under a specific DNSAccount (strictly isolated by account_id + domain_name).
type ManagedDomain struct {
	ID                uint       `gorm:"primaryKey" json:"id"`
	AccountID         uint       `gorm:"uniqueIndex:idx_acct_domain,priority:1;not null" json:"account_id"`
	Provider          string     `gorm:"size:32;index;not null" json:"provider"`
	DomainName        string     `gorm:"size:190;uniqueIndex:idx_acct_domain,priority:2;not null" json:"domain_name"`
	ProviderZoneID    string     `gorm:"size:128" json:"provider_zone_id"`
	RecordCount       int        `json:"record_count"`
	SyncStatus        string     `gorm:"size:32;default:pending" json:"sync_status"` // ok, stale, unauthorized, rate_limited, error, pending
	SyncError         string     `gorm:"size:255" json:"sync_error"`
	LastSuccessSyncAt *time.Time `json:"last_success_sync_at"`

	// Ticket 30: Node correlation summary
	CorrelationStatus string `gorm:"size:32;default:unmatched" json:"correlation_status"` // matched, multi_target, shared_ip, proxied, cname_cycle, unmatched, manual_override
	MatchedNodeIDs    string `gorm:"size:255" json:"matched_node_ids"`
	ManualNodeID      *uint  `json:"manual_node_id"`
	CorrelationBasis  string `gorm:"size:255" json:"correlation_basis"`

	// Ticket 32: TLS certificate status
	TLSStatus    string     `gorm:"size:32;default:unknown" json:"tls_status"` // valid, expiring, expired, chain_error, timeout, blocked_private_ip, unknown
	TLSIssuer    string     `gorm:"size:128" json:"tls_issuer"`
	TLSExpiresAt *time.Time `json:"tls_expires_at"`
	TLSCheckedAt *time.Time `json:"tls_checked_at"`
	TLSError     string     `gorm:"size:255" json:"tls_error"`

	// Ticket 33: Domain registration expiry (independent of DNS & TLS)
	Registrar       string     `gorm:"size:128" json:"registrar"`
	ExpirySource    string     `gorm:"size:32;default:unknown" json:"expiry_source"` // rdap, registrar_api, manual, unknown
	DomainExpiresAt *time.Time `json:"domain_expires_at"`
	ExpiryCheckedAt *time.Time `json:"expiry_checked_at"`

	// Ticket 34 & 24-26: DDoS high-defense linkage
	DDoSProfileID  *uint  `json:"ddos_profile_id"`
	DDoSCheckState string `gorm:"size:32;default:unconfigured" json:"ddos_check_state"` // protected, direct_origin_suspected, missing_ipv6_protection, unknown_proxy_path, unconfigured
	DDoSCheckNote  string `gorm:"size:255" json:"ddos_check_note"`

	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

type DNSRecordCache struct {
	ID               uint      `gorm:"primaryKey" json:"id"`
	DomainID         uint      `gorm:"index;not null" json:"domain_id"`
	AccountID        uint      `gorm:"index;not null" json:"account_id"`
	ProviderRecordID string    `gorm:"size:128;index" json:"provider_record_id"`
	RR               string    `gorm:"size:128;not null" json:"rr"`
	Type             string    `gorm:"size:16;index;not null" json:"type"` // A, AAAA, CNAME, MX, TXT, NS, SRV
	Value            string    `gorm:"size:512;not null" json:"value"`
	Line             string    `gorm:"size:64" json:"line"`
	TTL              int       `json:"ttl"`
	Enabled          bool      `json:"enabled"`
	Proxied          bool      `json:"proxied"` // Cloudflare orange-cloud proxy
	Remark           string    `gorm:"size:255" json:"remark"`
	UpdatedAt        time.Time `json:"updated_at"`
}

// DNSSnapshot stores complete successful snapshots for Ticket 31 diffing.
type DNSSnapshot struct {
	ID          uint      `gorm:"primaryKey" json:"id"`
	DomainID    uint      `gorm:"index;not null" json:"domain_id"`
	AccountID   uint      `gorm:"index;not null" json:"account_id"`
	RecordCount int       `json:"record_count"`
	Hash        string    `gorm:"size:64" json:"hash"`
	PayloadJSON string    `gorm:"type:longtext" json:"-"`
	Complete    bool      `gorm:"default:true" json:"complete"`
	CapturedAt  time.Time `gorm:"index" json:"captured_at"`
}

type DNSChangeEvent struct {
	ID             uint       `gorm:"primaryKey" json:"id"`
	DomainID       uint       `gorm:"index;not null" json:"domain_id"`
	AccountID      uint       `gorm:"index;not null" json:"account_id"`
	DomainName     string     `gorm:"size:190" json:"domain_name"`
	ChangeType     string     `gorm:"size:24" json:"change_type"` // added, deleted, modified
	RR             string     `gorm:"size:128" json:"rr"`
	RecordType     string     `gorm:"size:16" json:"record_type"`
	Severity       string     `gorm:"size:8" json:"severity"` // P1, P2
	DiffSummary    string     `gorm:"type:text" json:"diff_summary"` // TXT values redacted
	Acknowledged   bool       `gorm:"default:false" json:"acknowledged"`
	AcknowledgedBy string     `gorm:"size:64" json:"acknowledged_by"`
	AcknowledgedAt *time.Time `json:"acknowledged_at"`
	DetectedAt     time.Time  `gorm:"index" json:"detected_at"`
}

// DDoSProfile links Tickets 24-26 and Ticket 34 (Tencent High-Defense or manual third-party).
type DDoSProfile struct {
	ID                uint      `gorm:"primaryKey" json:"id"`
	Name              string    `gorm:"size:100;not null" json:"name"`
	Provider          string    `gorm:"size:64;not null" json:"provider"` // tencent_antiddos, cloudflare, manual_vendor
	InstanceID        string    `gorm:"size:128" json:"instance_id"`
	AccessMode        string    `gorm:"size:32;default:proxy" json:"access_mode"` // proxy, transparent
	ExpectedTarget    string    `gorm:"size:255;not null" json:"expected_target"` // Expected High-Defense IP or CNAME
	OriginIPs         string    `gorm:"size:255" json:"origin_ips"`               // Comma-separated origin IPs to detect direct-origin leaks
	BackToOriginCIDRs string    `gorm:"type:text" json:"back_to_origin_cidrs"`
	CapacityGbps      int       `json:"capacity_gbps"`
	VerifiedByVendor  bool      `gorm:"default:false" json:"verified_by_vendor"` // Manual entries must remain false
	EmergencyContact  string    `gorm:"size:128" json:"emergency_contact"`
	CreatedAt         time.Time `json:"created_at"`
	UpdatedAt         time.Time `json:"updated_at"`
}

// FailoverPolicy defines Ticket 34 DNS failover & drill policy (defaults strictly to dry-run).
type FailoverPolicy struct {
	ID                       uint       `gorm:"primaryKey" json:"id"`
	DomainID                 uint       `gorm:"index;not null" json:"domain_id"`
	RR                       string     `gorm:"size:128;not null" json:"rr"`
	PrimaryTarget            string     `gorm:"size:255;not null" json:"primary_target"`
	BackupTarget             string     `gorm:"size:255;not null" json:"backup_target"`
	HealthProbes             string     `gorm:"size:255" json:"health_probes"` // comma-separated probe regions
	FailThreshold            int        `gorm:"default:3" json:"fail_threshold"`
	CooldownSeconds          int        `gorm:"default:300" json:"cooldown_seconds"`
	TTLAdvisory              int        `gorm:"default:60" json:"ttl_advisory"`
	DryRunOnly               bool       `gorm:"default:true" json:"dry_run_only"`
	WriteAuthorized          bool       `gorm:"default:false" json:"write_authorized"`
	BlockNakedOriginFallback bool       `gorm:"default:true" json:"block_naked_origin_fallback"`
	LastDrillStatus          string     `gorm:"size:32;default:idle" json:"last_drill_status"`
	LastDrillAt              *time.Time `json:"last_drill_at"`
	CreatedAt                time.Time  `json:"created_at"`
	UpdatedAt                time.Time  `json:"updated_at"`
}
