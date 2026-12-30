package sslcert

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"ops-monitor/server/internal/alert"
	appcrypto "ops-monitor/server/internal/crypto"
	"ops-monitor/server/internal/dns"
	"ops-monitor/server/internal/model"

	"golang.org/x/crypto/acme"
	"gorm.io/gorm"
)

const (
	LetsEncryptStagingURL    = "https://acme-staging-v02.api.letsencrypt.org/directory"
	LetsEncryptProductionURL = "https://acme-v02.api.letsencrypt.org/directory"
)

type ProviderBuilder func(acct *model.DNSAccount) (dns.ReadOnlyProvider, error)
type ReloadFunc func(ctx context.Context) error
type VerifyLiveFunc func(ctx context.Context, serverName string) (string, error)
type LookupTXTFunc func(ctx context.Context, fqdn string) ([]string, error)

type Manager struct {
	db          *gorm.DB
	alertEngine *alert.Engine
	encryptKey  string
	sslDir      string
	publicURL   string
	reloadURL   string
	reloadToken string
	verifyAddr  string

	buildProvider ProviderBuilder
	ReloadFn      ReloadFunc
	VerifyLiveFn  VerifyLiveFunc
	LookupTXTFn   LookupTXTFunc

	// Configurable polling intervals & test hooks (never accepted from untrusted HTTP API)
	TestDirectoryURL     string
	TestACMEHTTPClient   *http.Client
	ExtraRootCAs         *x509.CertPool
	PropagationInterval  time.Duration
	PropagationTimeout   time.Duration
	ReloadVerifyAttempts int
	ReloadVerifyInterval time.Duration

	mu       sync.Mutex
	inFlight bool
}

type CertMetadata struct {
	Issuer            string
	Subject           string
	SANs              []string
	FingerprintSHA256 string
	NotBefore         time.Time
	NotAfter          time.Time
	IsSelfSigned      bool
}

func NewManager(
	db *gorm.DB,
	alertEngine *alert.Engine,
	encryptKey, sslDir, publicURL, reloadURL, reloadToken, verifyAddr string,
	buildProvider ProviderBuilder,
) *Manager {
	m := &Manager{
		db:                   db,
		alertEngine:          alertEngine,
		encryptKey:           encryptKey,
		sslDir:               sslDir,
		publicURL:            strings.TrimRight(strings.TrimSpace(publicURL), "/"),
		reloadURL:            strings.TrimSpace(reloadURL),
		reloadToken:          strings.TrimSpace(reloadToken),
		verifyAddr:           strings.TrimSpace(verifyAddr),
		buildProvider:        buildProvider,
		PropagationInterval:  3 * time.Second,
		PropagationTimeout:   90 * time.Second,
		ReloadVerifyAttempts: 10,
		ReloadVerifyInterval: 300 * time.Millisecond,
	}
	m.ReloadFn = m.defaultReloadNginx
	m.VerifyLiveFn = m.defaultVerifyLiveCert
	m.LookupTXTFn = func(ctx context.Context, fqdn string) ([]string, error) {
		return net.DefaultResolver.LookupTXT(ctx, fqdn)
	}
	return m
}

func (m *Manager) acquireOpLock() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.inFlight {
		return fmt.Errorf("当前已有证书签发、部署或回滚任务正在执行，请稍后再试")
	}
	m.inFlight = true
	return nil
}

func (m *Manager) releaseOpLock() {
	m.mu.Lock()
	m.inFlight = false
	m.mu.Unlock()
}

func (m *Manager) activeCertPath() string { return filepath.Join(m.sslDir, "server.crt") }
func (m *Manager) activeKeyPath() string  { return filepath.Join(m.sslDir, "server.key") }
func (m *Manager) revisionsDir() string   { return filepath.Join(m.sslDir, "revisions") }

func (m *Manager) GetOrInitConfig() (*model.CenterTLSConfig, error) {
	var cfg model.CenterTLSConfig
	err := m.db.First(&cfg).Error
	if err == gorm.ErrRecordNotFound {
		defaultHost := extractHostFromURL(m.publicURL)
		if defaultHost == "" {
			defaultHost = "localhost"
		}
		cfg = model.CenterTLSConfig{
			Mode:            "self_signed",
			Domains:         defaultHost,
			ACMEEnv:         "staging",
			RenewBeforeDays: 30,
			IssuedStatus:    "none",
			DeployStatus:    "none",
			RenewStatus:     "idle",
		}
		if err := m.db.Create(&cfg).Error; err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}

	if rawCert, rErr := os.ReadFile(m.activeCertPath()); rErr == nil && len(rawCert) > 0 {
		if certs, pErr := parseCertChainPEM(rawCert); pErr == nil && len(certs) > 0 {
			meta := extractMetadata(certs[0])
			if cfg.FingerprintSHA256 != meta.FingerprintSHA256 {
				nb, na := meta.NotBefore, meta.NotAfter
				updates := map[string]any{
					"issuer":             meta.Issuer,
					"subject":            meta.Subject,
					"sans":               strings.Join(meta.SANs, ","),
					"fingerprint_sha256": meta.FingerprintSHA256,
					"not_before":         &nb,
					"not_after":          &na,
				}
				if cfg.DeployStatus == "none" {
					updates["deploy_status"] = "applied"
				}
				if cfg.IssuedStatus == "none" {
					updates["issued_status"] = "issued"
				}
				m.db.Model(&cfg).Updates(updates)
				_ = m.db.First(&cfg, cfg.ID).Error
			}
		}
	}
	return &cfg, nil
}

func (m *Manager) ListRevisions() []model.CenterTLSRevision {
	var revs []model.CenterTLSRevision
	m.db.Order("id desc").Limit(20).Find(&revs)
	return revs
}

// ValidatePEMBundle strictly verifies PEM certificate chain, trusted root chain (when not self-signed),
// private key match, ServerAuth usage, validity window, and target hostnames.
func ValidatePEMBundle(certPEM, keyPEM []byte, targetDomains []string, allowSelfSigned bool, extraRoots *x509.CertPool) (*CertMetadata, error) {
	certs, err := parseCertChainPEM(certPEM)
	if err != nil {
		return nil, err
	}
	_, pubKey, err := parsePrivateKeyPEM(keyPEM)
	if err != nil {
		return nil, err
	}
	leaf := certs[0]

	if !publicKeysEqual(leaf.PublicKey, pubKey) {
		return nil, fmt.Errorf("证书公钥与上传私钥不匹配")
	}

	now := time.Now()
	if now.After(leaf.NotAfter) {
		return nil, fmt.Errorf("证书已于 %s 过期", leaf.NotAfter.Format(time.RFC3339))
	}
	if now.Before(leaf.NotBefore.Add(-5 * time.Minute)) {
		return nil, fmt.Errorf("证书尚未生效（生效时间 %s）", leaf.NotBefore.Format(time.RFC3339))
	}

	if len(leaf.ExtKeyUsage) > 0 {
		hasServerAuth := false
		for _, u := range leaf.ExtKeyUsage {
			if u == x509.ExtKeyUsageServerAuth || u == x509.ExtKeyUsageAny {
				hasServerAuth = true
				break
			}
		}
		if !hasServerAuth {
			return nil, fmt.Errorf("证书扩展用途不包含 TLS 服务器认证 (ExtKeyUsageServerAuth)")
		}
	}

	meta := extractMetadata(leaf)
	if !allowSelfSigned {
		if leaf.IsCA || meta.IsSelfSigned {
			return nil, fmt.Errorf("上传模式禁止提交自签或 CA 证书，请提供由受信任 CA 签发的完整服务器证书链")
		}
		interPool := x509.NewCertPool()
		for _, ic := range certs[1:] {
			interPool.AddCert(ic)
		}
		roots := extraRoots
		if roots == nil {
			sysRoots, err := x509.SystemCertPool()
			if err == nil && sysRoots != nil {
				roots = sysRoots
			}
		}
		verifyOpts := x509.VerifyOptions{
			Intermediates: interPool,
			Roots:         roots,
			CurrentTime:   now,
			KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		if _, err := leaf.Verify(verifyOpts); err != nil {
			return nil, fmt.Errorf("上传证书未构成完整可信证书链（请包含中间证书并由受信任 CA 签发）: %w", err)
		}
	} else if len(certs) > 1 {
		for i := 0; i < len(certs)-1; i++ {
			if err := certs[i].CheckSignatureFrom(certs[i+1]); err != nil {
				return nil, fmt.Errorf("证书链校验失败（第 %d 级无法由第 %d 级验证）: %w", i+1, i+2, err)
			}
		}
	}

	for _, host := range normalizeDomains(targetDomains) {
		if err := leaf.VerifyHostname(host); err != nil {
			return nil, fmt.Errorf("证书未覆盖目标主机名 %s: %w", host, err)
		}
	}

	return meta, nil
}

func (m *Manager) requiredPublicHost() string {
	h := extractHostFromURL(m.publicURL)
	if h == "" || h == "localhost" || h == "127.0.0.1" {
		return ""
	}
	return h
}

func (m *Manager) enforcePublicHostCoverage(hosts []string) []string {
	reqHost := m.requiredPublicHost()
	if reqHost == "" {
		return hosts
	}
	for _, h := range hosts {
		if strings.EqualFold(h, reqHost) {
			return hosts
		}
		if strings.HasPrefix(h, "*.") {
			suffix := strings.TrimPrefix(strings.ToLower(h), "*")
			if strings.HasSuffix(strings.ToLower(reqHost), suffix) && strings.Count(reqHost, ".") == strings.Count(suffix, ".") {
				return hosts
			}
		}
	}
	return append(hosts, reqHost)
}

func (m *Manager) checkPublicHostInList(hosts []string) error {
	reqHost := m.requiredPublicHost()
	if reqHost == "" {
		return nil
	}
	for _, h := range hosts {
		lh := strings.ToLower(h)
		lreq := strings.ToLower(reqHost)
		if lh == lreq {
			return nil
		}
		if strings.HasPrefix(lh, "*.") {
			suffix := strings.TrimPrefix(lh, "*")
			if strings.HasSuffix(lreq, suffix) && strings.Count(lreq, ".") == strings.Count(suffix, ".") {
				return nil
			}
		}
	}
	return fmt.Errorf("目标域名列表 %v 未覆盖当前中心端 OPS_PUBLIC_URL 主机名 (%s)，拒绝部署以防管理面板失联", hosts, reqHost)
}

func (m *Manager) GenerateAndDeploySelfSigned(ctx context.Context, actor, clientIP string, domains []string) (*model.CenterTLSConfig, error) {
	if err := m.acquireOpLock(); err != nil {
		return nil, err
	}
	defer m.releaseOpLock()

	hosts := normalizeDomains(domains)
	if len(hosts) == 0 {
		if h := extractHostFromURL(m.publicURL); h != "" {
			hosts = []string{h}
		} else {
			hosts = []string{"localhost"}
		}
	}
	hosts = m.enforcePublicHostCoverage(hosts)

	certPEM, keyPEM, err := generateSelfSignedPEM(hosts)
	if err != nil {
		return nil, fmt.Errorf("生成自签证书失败: %w", err)
	}
	meta, err := ValidatePEMBundle(certPEM, keyPEM, hosts, true, m.ExtraRootCAs)
	if err != nil {
		return nil, err
	}

	cfg, err := m.GetOrInitConfig()
	if err != nil {
		return nil, err
	}
	nb, na := meta.NotBefore, meta.NotAfter
	if err := m.deployAndRecord(ctx, cfg, "self_signed", hosts, certPEM, keyPEM, meta, actor, clientIP, nb, na, nil); err != nil {
		return cfg, err
	}
	now := time.Now()
	if err := m.db.Model(cfg).Updates(map[string]any{
		"mode":                 "self_signed",
		"domains":              strings.Join(hosts, ","),
		"auto_renew_enabled":   false,
		"issued_status":        "issued",
		"last_issued_at":       &now,
		"last_error":           "",
		"consecutive_failures": 0,
		"next_retry_at":        nil,
	}).Error; err != nil {
		return cfg, fmt.Errorf("更新自签证书配置状态失败: %w", err)
	}
	_ = m.db.First(cfg, cfg.ID).Error
	return cfg, nil
}

func (m *Manager) UploadAndDeployPEM(ctx context.Context, actor, clientIP string, targetDomains []string, certPEM, keyPEM []byte) (*model.CenterTLSConfig, error) {
	if err := m.acquireOpLock(); err != nil {
		return nil, err
	}
	defer m.releaseOpLock()

	hosts := normalizeDomains(targetDomains)
	if reqHost := m.requiredPublicHost(); reqHost != "" {
		hosts = m.enforcePublicHostCoverage(hosts)
	}
	meta, err := ValidatePEMBundle(certPEM, keyPEM, hosts, false, m.ExtraRootCAs)
	if err != nil {
		return nil, err
	}
	if len(hosts) == 0 {
		hosts = meta.SANs
	}

	cfg, err := m.GetOrInitConfig()
	if err != nil {
		return nil, err
	}
	nb, na := meta.NotBefore, meta.NotAfter
	if err := m.deployAndRecord(ctx, cfg, "upload", hosts, certPEM, keyPEM, meta, actor, clientIP, nb, na, nil); err != nil {
		return cfg, err
	}
	now := time.Now()
	if err := m.db.Model(cfg).Updates(map[string]any{
		"mode":                 "upload",
		"domains":              strings.Join(hosts, ","),
		"auto_renew_enabled":   false,
		"issued_status":        "issued",
		"last_issued_at":       &now,
		"last_error":           "",
		"consecutive_failures": 0,
		"next_retry_at":        nil,
	}).Error; err != nil {
		return cfg, fmt.Errorf("更新上传证书配置状态失败: %w", err)
	}
	_ = m.db.First(cfg, cfg.ID).Error
	return cfg, nil
}

func (m *Manager) RollbackToRevision(ctx context.Context, revisionID uint, actor, clientIP string) (*model.CenterTLSConfig, error) {
	if err := m.acquireOpLock(); err != nil {
		return nil, err
	}
	defer m.releaseOpLock()

	var rev model.CenterTLSRevision
	if err := m.db.First(&rev, revisionID).Error; err != nil {
		return nil, fmt.Errorf("历史证书版本不存在")
	}
	certPEM, err := os.ReadFile(rev.CertFile)
	if err != nil {
		return nil, fmt.Errorf("读取历史证书文件失败: %w", err)
	}
	keyPEM, err := os.ReadFile(rev.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("读取历史私钥文件失败: %w", err)
	}
	meta, err := ValidatePEMBundle(certPEM, keyPEM, nil, true, m.ExtraRootCAs)
	if err != nil {
		return nil, fmt.Errorf("历史证书校验失败，无法回滚: %w", err)
	}

	cfg, err := m.GetOrInitConfig()
	if err != nil {
		return nil, err
	}
	hosts := normalizeDomains(strings.Split(rev.Domains, ","))
	if err := m.deployAndRecord(ctx, cfg, rev.Mode, hosts, certPEM, keyPEM, meta, actor, clientIP, meta.NotBefore, meta.NotAfter, nil); err != nil {
		return cfg, err
	}
	m.db.Model(cfg).Updates(map[string]any{
		"mode":               rev.Mode,
		"domains":            rev.Domains,
		"auto_renew_enabled": rev.Mode == "acme" && cfg.AutoRenewEnabled,
	})
	_ = m.db.First(cfg, cfg.ID).Error
	return cfg, nil
}

type ACMEIssueRequest struct {
	DNSAccountID     uint
	ManagedDomainID  uint
	Domains          []string
	Email            string
	Env              string // staging | production
	TOSAgreed        bool
	AutoRenewEnabled bool
	RenewBeforeDays  int
}

func (m *Manager) IssueOrRenewACME(ctx context.Context, actor, clientIP string, req ACMEIssueRequest) (*model.CenterTLSConfig, error) {
	if err := m.acquireOpLock(); err != nil {
		return nil, err
	}
	defer m.releaseOpLock()

	hosts := normalizeDomains(req.Domains)
	if len(hosts) == 0 {
		return nil, fmt.Errorf("请至少指定一个有效域名")
	}
	for _, h := range hosts {
		if net.ParseIP(strings.TrimPrefix(h, "*.")) != nil {
			return nil, fmt.Errorf("ACME DNS-01 仅支持域名或泛域名，禁止为裸 IP (%s) 伪造 DNS 验证", h)
		}
	}
	if strings.TrimSpace(req.Email) == "" || !strings.Contains(req.Email, "@") {
		return nil, fmt.Errorf("必须填写有效的 ACME 联系邮箱")
	}
	env := strings.ToLower(strings.TrimSpace(req.Env))
	if env != "staging" && env != "production" {
		return nil, fmt.Errorf("ACME 环境仅支持 staging（测试）或 production（生产）")
	}
	if !req.TOSAgreed {
		return nil, fmt.Errorf("申请 Let's Encrypt (%s) 证书前必须由管理员针对当前环境明确同意 CA 服务条款 (TOS)", env)
	}

	cfg, err := m.GetOrInitConfig()
	if err != nil {
		return nil, err
	}

	// Staging protection: NEVER replace an active production CA certificate!
	isLiveProductionCert := cfg.DeployStatus == "applied" &&
		(cfg.Mode == "upload" || (cfg.Mode == "acme" && cfg.ACMEEnv == "production"))
	if env == "staging" && isLiveProductionCert {
		return cfg, fmt.Errorf("拒绝覆盖：当前线上正在服务正式证书（mode=%s），禁止使用 ACME Staging 测试证书替换正在服务的正式证书", cfg.Mode)
	}

	// Production issuance MUST cover actual OPS_PUBLIC_URL hostname
	if env == "production" {
		if err := m.checkPublicHostInList(hosts); err != nil {
			return cfg, err
		}
	}

	// Strictly validate DNSAccount & ManagedDomain authorization
	var acct model.DNSAccount
	if err := m.db.First(&acct, req.DNSAccountID).Error; err != nil {
		return cfg, fmt.Errorf("指定的 DNS 账户不存在")
	}
	if !acct.Enabled {
		return cfg, fmt.Errorf("该 DNS 账户已被禁用，拒绝用于 ACME 自动验证")
	}
	if acct.ReadOnlyOnly {
		return cfg, fmt.Errorf("该 DNS 账户处于只读模式，禁止执行 DNS-01 TXT 写入操作")
	}

	var domain model.ManagedDomain
	if err := m.db.First(&domain, req.ManagedDomainID).Error; err != nil {
		return cfg, fmt.Errorf("指定的受管域名不存在")
	}
	if domain.AccountID != acct.ID {
		return cfg, fmt.Errorf("越权拒绝：受管域名 %s 不属于所选 DNS 账户", domain.DomainName)
	}
	baseDomain := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain.DomainName), "."))
	for _, h := range hosts {
		clean := strings.TrimPrefix(strings.ToLower(h), "*.")
		if clean != baseDomain && !strings.HasSuffix(clean, "."+baseDomain) {
			return cfg, fmt.Errorf("越权拒绝：申请域名 %s 超出受管域名 %s 范围", h, baseDomain)
		}
	}

	prov, err := m.buildProvider(&acct)
	if err != nil {
		return cfg, fmt.Errorf("初始化 DNS 适配器失败: %w", err)
	}
	wp, ok := prov.(dns.WritableProvider)
	if !ok {
		return cfg, fmt.Errorf("当前 DNS 适配器不支持受控写入")
	}

	renewDays := req.RenewBeforeDays
	if renewDays <= 0 || renewDays > 60 {
		renewDays = 30
	}

	// Do NOT overwrite active mode/domains/renew params before issuance succeeds!
	m.db.Model(cfg).Updates(map[string]any{"renew_status": "running"})

	acctKey, err := m.loadOrCreateACMEAccountKey(cfg, env)
	if err != nil {
		m.recordFailure(cfg, actor, clientIP, "acme_key_init", hosts, err)
		return cfg, err
	}

	dirURL := LetsEncryptStagingURL
	if env == "production" {
		dirURL = LetsEncryptProductionURL
	}
	if m.TestDirectoryURL != "" {
		dirURL = m.TestDirectoryURL
	}

	client := &acme.Client{
		Key:          acctKey,
		DirectoryURL: dirURL,
		HTTPClient:   m.TestACMEHTTPClient,
	}

	_, err = client.Register(ctx, &acme.Account{Contact: []string{"mailto:" + strings.TrimSpace(req.Email)}}, acme.AcceptTOS)
	if err != nil && err != acme.ErrAccountAlreadyExists {
		m.recordFailure(cfg, actor, clientIP, "acme_register", hosts, fmt.Errorf("ACME 账户注册失败: %w", err))
		return cfg, err
	}

	order, err := client.AuthorizeOrder(ctx, acme.DomainIDs(hosts...))
	if err != nil {
		m.recordFailure(cfg, actor, clientIP, "acme_order", hosts, fmt.Errorf("创建 ACME 订单失败: %w", err))
		return cfg, err
	}

	type createdTXT struct {
		recordID string
		rr       string
		fqdn     string
	}
	var createdRecords []createdTXT
	defer func() {
		cleanCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		for _, rec := range createdRecords {
			if delErr := wp.DeleteRecord(cleanCtx, domain.DomainName, domain.ProviderZoneID, rec.recordID); delErr != nil {
				detail := fmt.Sprintf("ACME DNS-01 TXT 清理失败（请手工核查并删除残留记录）：domain=%s rr=%s fqdn=%s record_id=%s", domain.DomainName, rec.rr, rec.fqdn, rec.recordID)
				m.db.Create(&model.AuditLog{
					Actor:    actor,
					Action:   "acme_dns_cleanup_failed",
					Target:   rec.fqdn,
					ClientIP: clientIP,
					Detail:   detail,
				})
				if m.alertEngine != nil {
					m.alertEngine.Fire(0, "center-dashboard", "P2", "tls",
						"ACME DNS-01 TXT 记录清理失败",
						detail)
				}
			}
		}
	}()

	for _, authzURL := range order.AuthzURLs {
		authz, err := client.GetAuthorization(ctx, authzURL)
		if err != nil {
			m.recordFailure(cfg, actor, clientIP, "acme_authz", hosts, fmt.Errorf("获取 ACME 授权失败: %w", err))
			return cfg, err
		}
		if authz.Status == acme.StatusValid {
			continue
		}
		var chal *acme.Challenge
		for _, c := range authz.Challenges {
			if c.Type == "dns-01" {
				chal = c
				break
			}
		}
		if chal == nil {
			err := fmt.Errorf("CA 未提供 dns-01 挑战 (%s)", authz.Identifier.Value)
			m.recordFailure(cfg, actor, clientIP, "acme_challenge", hosts, err)
			return cfg, err
		}
		txtVal, err := client.DNS01ChallengeRecord(chal.Token)
		if err != nil {
			m.recordFailure(cfg, actor, clientIP, "acme_challenge", hosts, err)
			return cfg, err
		}
		rr, fqdn := computeACMERelativeRR(authz.Identifier.Value, baseDomain)
		recID, err := wp.CreateRecord(ctx, domain.DomainName, domain.ProviderZoneID, dns.WriteRecordRequest{
			RR:      rr,
			Type:    "TXT",
			Value:   txtVal,
			TTL:     600,
			Enabled: true,
			Remark:  "AegisOps ACME DNS-01 challenge (auto-cleaned)",
		})
		if err != nil {
			m.recordFailure(cfg, actor, clientIP, "acme_dns_create", hosts, fmt.Errorf("写入 DNS-01 TXT 记录失败 (%s): %w", fqdn, err))
			return cfg, err
		}
		if strings.TrimSpace(recID) == "" {
			err := fmt.Errorf("DNS 厂商未返回有效的 TXT 记录 ID (%s)，为防止残留记录无法清理已中止申请", fqdn)
			m.recordFailure(cfg, actor, clientIP, "acme_dns_create", hosts, err)
			return cfg, err
		}
		createdRecords = append(createdRecords, createdTXT{recordID: recID, rr: rr, fqdn: fqdn})

		if err := m.waitForTXTPropagation(ctx, fqdn, txtVal); err != nil {
			m.recordFailure(cfg, actor, clientIP, "acme_dns_propagation", hosts, err)
			return cfg, err
		}
		if _, err := client.Accept(ctx, chal); err != nil {
			m.recordFailure(cfg, actor, clientIP, "acme_accept", hosts, fmt.Errorf("提交 DNS-01 校验失败: %w", err))
			return cfg, err
		}
		if _, err := client.WaitAuthorization(ctx, authzURL); err != nil {
			m.recordFailure(cfg, actor, clientIP, "acme_wait_authz", hosts, fmt.Errorf("CA 验证 DNS-01 未通过: %w", err))
			return cfg, err
		}
	}

	if _, err := client.WaitOrder(ctx, order.URI); err != nil {
		m.recordFailure(cfg, actor, clientIP, "acme_wait_order", hosts, fmt.Errorf("等待 ACME 订单就绪失败: %w", err))
		return cfg, err
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		m.recordFailure(cfg, actor, clientIP, "acme_key", hosts, err)
		return cfg, err
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: hosts[0]},
		DNSNames: hosts,
	}, leafKey)
	if err != nil {
		m.recordFailure(cfg, actor, clientIP, "acme_csr", hosts, err)
		return cfg, err
	}

	derChain, _, err := client.CreateOrderCert(ctx, order.FinalizeURL, csrDER, true)
	if err != nil {
		m.recordFailure(cfg, actor, clientIP, "acme_finalize", hosts, fmt.Errorf("ACME 签发证书失败: %w", err))
		return cfg, err
	}

	var certBuf bytes.Buffer
	for _, der := range derChain {
		_ = pem.Encode(&certBuf, &pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		m.recordFailure(cfg, actor, clientIP, "acme_key_marshal", hosts, err)
		return cfg, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	certPEM := certBuf.Bytes()

	// Validate chain (for staging/mock test CA, ExtraRootCAs or allowSelfSigned=true when staging)
	allowUntrustedRoot := env == "staging" && m.ExtraRootCAs == nil
	meta, err := ValidatePEMBundle(certPEM, keyPEM, hosts, allowUntrustedRoot, m.ExtraRootCAs)
	if err != nil {
		m.recordFailure(cfg, actor, clientIP, "acme_validate", hosts, err)
		return cfg, err
	}

	// Mark IssuedStatus = "issued" BEFORE deployment (distinguish issued vs deployed)
	now := time.Now()
	m.db.Model(cfg).Updates(map[string]any{
		"issued_status":  "issued",
		"last_issued_at": &now,
	})

	successConfigUpdates := map[string]any{
		"mode":                    "acme",
		"domains":                 strings.Join(hosts, ","),
		"dns_account_id":          acct.ID,
		"managed_domain_id":       domain.ID,
		"acme_email":              strings.TrimSpace(req.Email),
		"acme_env":                env,
		"acme_tos_agreed":         true,
		"acme_staging_tos_agreed": cfg.ACMEStagingTOSAgreed || env == "staging",
		"acme_prod_tos_agreed":    cfg.ACMEProdTOSAgreed || env == "production",
		"auto_renew_enabled":      req.AutoRenewEnabled,
		"renew_before_days":       renewDays,
		"renew_status":            "succeeded",
		"consecutive_failures":    0,
		"next_retry_at":           nil,
		"last_error":              "",
	}
	if err := m.deployAndRecord(ctx, cfg, "acme", hosts, certPEM, keyPEM, meta, actor, clientIP, meta.NotBefore, meta.NotAfter, successConfigUpdates); err != nil {
		return cfg, err
	}
	_ = m.db.First(cfg, cfg.ID).Error
	return cfg, nil
}

func (m *Manager) CheckAndAutoRenew(ctx context.Context) {
	cfg, err := m.GetOrInitConfig()
	if err != nil || cfg.NotAfter == nil {
		return
	}
	now := time.Now()
	remaining := time.Until(*cfg.NotAfter)

	if remaining <= 7*24*time.Hour {
		m.fireExpiryAlert("P1", cfg, remaining)
	} else if remaining <= 30*24*time.Hour {
		m.fireExpiryAlert("P2", cfg, remaining)
	}

	if cfg.Mode != "acme" || !cfg.AutoRenewEnabled {
		return
	}
	if cfg.NextRetryAt != nil && now.Before(*cfg.NextRetryAt) {
		return
	}
	// Enforce per-environment TOS agreement (never carry over across environments)
	envTOSAgreed := (cfg.ACMEEnv == "production" && cfg.ACMEProdTOSAgreed) ||
		(cfg.ACMEEnv == "staging" && cfg.ACMEStagingTOSAgreed)
	if !envTOSAgreed {
		return
	}

	threshold := time.Duration(cfg.RenewBeforeDays) * 24 * time.Hour
	if threshold <= 0 {
		threshold = 30 * 24 * time.Hour
	}
	if cfg.NotBefore != nil {
		lifetime := cfg.NotAfter.Sub(*cfg.NotBefore)
		third := lifetime / 3
		if third > 0 && third < threshold {
			threshold = third
		}
	}
	if remaining > threshold {
		return
	}

	_, _ = m.IssueOrRenewACME(ctx, "system-scheduler", "127.0.0.1", ACMEIssueRequest{
		DNSAccountID:     cfg.DNSAccountID,
		ManagedDomainID:  cfg.ManagedDomainID,
		Domains:          strings.Split(cfg.Domains, ","),
		Email:            cfg.ACMEEmail,
		Env:              cfg.ACMEEnv,
		TOSAgreed:        envTOSAgreed,
		AutoRenewEnabled: cfg.AutoRenewEnabled,
		RenewBeforeDays:  cfg.RenewBeforeDays,
	})
}

func (m *Manager) fireExpiryAlert(sev string, cfg *model.CenterTLSConfig, remaining time.Duration) {
	if m.alertEngine == nil {
		return
	}
	todayStart := time.Now().Truncate(24 * time.Hour)
	var cnt int64
	m.db.Model(&model.AlertEvent{}).
		Where("category = ? AND fired_at >= ? AND title LIKE ?", "tls", todayStart, "%中心端 HTTPS 证书即将到期%").
		Count(&cnt)
	if cnt > 0 {
		return
	}
	days := int(remaining.Hours() / 24)
	m.alertEngine.Fire(0, "center-dashboard", sev, "tls",
		fmt.Sprintf("中心端 HTTPS 证书即将到期（剩余 %d 天）", days),
		fmt.Sprintf("当前中心端证书（模式=%s，域名=%s，到期=%s）剩余 %d 天，请及时检查自动续期或手动更新。", cfg.Mode, cfg.Domains, cfg.NotAfter.Format("2006-01-02"), days))
}

func (m *Manager) pollVerifyFingerprint(ctx context.Context, serverName, expectedFP string) (string, error) {
	attempts := m.ReloadVerifyAttempts
	if attempts <= 0 {
		attempts = 1
	}
	interval := m.ReloadVerifyInterval
	if interval <= 0 {
		interval = 100 * time.Millisecond
	}
	var lastFP string
	var lastErr error
	for i := 0; i < attempts; i++ {
		fp, err := m.VerifyLiveFn(ctx, serverName)
		if err == nil {
			if fp == "" || strings.EqualFold(fp, expectedFP) {
				return fp, nil
			}
			lastFP = fp
			lastErr = fmt.Errorf("Nginx 实际服务证书指纹 (%s) 与预期 (%s) 不一致", fp, expectedFP)
		} else {
			lastErr = err
		}
		if i < attempts-1 {
			select {
			case <-ctx.Done():
				return lastFP, ctx.Err()
			case <-time.After(interval):
			}
		}
	}
	return lastFP, lastErr
}

func (m *Manager) deployAndRecord(
	ctx context.Context,
	cfg *model.CenterTLSConfig,
	mode string,
	hosts []string,
	certPEM, keyPEM []byte,
	meta *CertMetadata,
	actor, clientIP string,
	nb, na time.Time,
	extraSuccessUpdates map[string]any,
) error {
	if err := os.MkdirAll(m.sslDir, 0o750); err != nil {
		return fmt.Errorf("创建证书目录失败: %w", err)
	}
	if err := os.MkdirAll(m.revisionsDir(), 0o700); err != nil {
		return fmt.Errorf("创建证书版本目录失败: %w", err)
	}

	prevCert, prevCertErr := os.ReadFile(m.activeCertPath())
	prevKey, prevKeyErr := os.ReadFile(m.activeKeyPath())
	hasPrev := prevCertErr == nil && prevKeyErr == nil && len(prevCert) > 0 && len(prevKey) > 0
	prevFP := ""
	if hasPrev {
		if prevChain, err := parseCertChainPEM(prevCert); err == nil && len(prevChain) > 0 {
			prevFP = extractMetadata(prevChain[0]).FingerprintSHA256
		}
	}

	revStamp := fmt.Sprintf("%d_%s", time.Now().UnixNano(), meta.FingerprintSHA256[:12])
	revCertFile := filepath.Join(m.revisionsDir(), revStamp+".crt")
	revKeyFile := filepath.Join(m.revisionsDir(), revStamp+".key")
	if err := writeFileAtomic(revCertFile, certPEM, 0o644); err != nil {
		return err
	}
	if err := writeFileAtomic(revKeyFile, keyPEM, 0o600); err != nil {
		return err
	}

	if err := writeFileAtomic(m.activeCertPath(), certPEM, 0o644); err != nil {
		return err
	}
	if err := writeFileAtomic(m.activeKeyPath(), keyPEM, 0o600); err != nil {
		if hasPrev {
			_ = writeFileAtomic(m.activeCertPath(), prevCert, 0o644)
		}
		return err
	}

	verifyHost := ""
	if len(hosts) > 0 {
		verifyHost = strings.TrimPrefix(hosts[0], "*.")
	}

	// Reload Nginx and poll live TLS certificate fingerprint (handles async nginx -s reload)
	deployErr := m.ReloadFn(ctx)
	if deployErr == nil && verifyHost != "" {
		if _, vErr := m.pollVerifyFingerprint(ctx, verifyHost, meta.FingerprintSHA256); vErr != nil {
			deployErr = fmt.Errorf("Nginx 重载后实测证书验证失败: %w", vErr)
		}
	}

	if deployErr != nil {
		status := "failed"
		rollbackErrMsg := ""
		if hasPrev {
			// Independent context for rollback so caller cancellation cannot prevent restoring old cert!
			rbCtx, rbCancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer rbCancel()

			wErr1 := writeFileAtomic(m.activeCertPath(), prevCert, 0o644)
			wErr2 := writeFileAtomic(m.activeKeyPath(), prevKey, 0o600)
			if wErr1 != nil || wErr2 != nil {
				status = "rollback_failed"
				rollbackErrMsg = fmt.Sprintf("回滚写入旧证书失败: %v / %v", wErr1, wErr2)
			} else if rbReloadErr := m.ReloadFn(rbCtx); rbReloadErr != nil {
				status = "rollback_failed"
				rollbackErrMsg = fmt.Sprintf("回滚重载 Nginx 失败: %v", rbReloadErr)
			} else if prevFP != "" && verifyHost != "" {
				if _, rbVerifyErr := m.pollVerifyFingerprint(rbCtx, verifyHost, prevFP); rbVerifyErr != nil {
					status = "rollback_failed"
					rollbackErrMsg = fmt.Sprintf("回滚后核实旧证书指纹失败: %v", rbVerifyErr)
				} else {
					status = "rolled_back"
				}
			} else {
				status = "rolled_back"
			}
		}

		fullErr := deployErr.Error()
		if rollbackErrMsg != "" {
			fullErr = fullErr + "；" + rollbackErrMsg
		}
		m.db.Model(cfg).Updates(map[string]any{
			"deploy_status": status,
			"last_error":    fullErr,
		})
		m.db.Create(&model.AuditLog{
			Actor:    actor,
			Action:   "tls_deploy_" + status,
			Target:   strings.Join(hosts, ","),
			ClientIP: clientIP,
			Detail:   fmt.Sprintf("中心端证书部署失败 (status=%s, new_fp=%s): %s", status, meta.FingerprintSHA256[:16], fullErr),
		})
		if m.alertEngine != nil {
			title := "中心端 HTTPS 证书部署失败并已回滚"
			if status == "rollback_failed" {
				title = "【严重】中心端 HTTPS 证书回滚失败，请立即人工介入"
			}
			m.alertEngine.Fire(0, "center-dashboard", "P1", "tls", title,
				fmt.Sprintf("模式=%s，域名=%s，状态=%s，原因：%s", mode, strings.Join(hosts, ","), status, fullErr))
		}
		return fmt.Errorf("%s", fullErr)
	}

	now := time.Now()
	m.db.Model(&model.CenterTLSRevision{}).Where("active = ?", true).Update("active", false)
	m.db.Create(&model.CenterTLSRevision{
		Mode:              mode,
		Domains:           strings.Join(hosts, ","),
		Issuer:            meta.Issuer,
		FingerprintSHA256: meta.FingerprintSHA256,
		NotBefore:         nb,
		NotAfter:          na,
		CertFile:          revCertFile,
		KeyFile:           revKeyFile,
		Active:            true,
	})
	updates := map[string]any{
		"issuer":             meta.Issuer,
		"subject":            meta.Subject,
		"sans":               strings.Join(meta.SANs, ","),
		"fingerprint_sha256": meta.FingerprintSHA256,
		"not_before":         &nb,
		"not_after":          &na,
		"deploy_status":      "applied",
		"last_deployed_at":   &now,
		"last_error":         "",
	}
	for k, v := range extraSuccessUpdates {
		updates[k] = v
	}
	if err := m.db.Model(cfg).Updates(updates).Error; err != nil {
		return fmt.Errorf("持久化证书生效状态到数据库失败: %w", err)
	}
	m.db.Create(&model.AuditLog{
		Actor:    actor,
		Action:   "tls_deploy_applied",
		Target:   strings.Join(hosts, ","),
		ClientIP: clientIP,
		Detail:   fmt.Sprintf("中心端 HTTPS 证书已生效 (mode=%s, issuer=%s, fingerprint=%s, expires=%s)", mode, meta.Issuer, meta.FingerprintSHA256[:16], na.Format("2006-01-02")),
	})
	return nil
}

func (m *Manager) defaultReloadNginx(ctx context.Context) error {
	if m.reloadURL == "" {
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, m.reloadURL, nil)
	if err != nil {
		return err
	}
	if m.reloadToken != "" {
		req.Header.Set("X-Reload-Token", m.reloadToken)
	}
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("调用 Nginx 重载服务失败: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("Nginx 配置校验或重载失败 (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}

func (m *Manager) defaultVerifyLiveCert(ctx context.Context, serverName string) (string, error) {
	if m.verifyAddr == "" {
		return "", nil
	}
	d := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 6 * time.Second},
		Config: &tls.Config{
			ServerName:         serverName,
			InsecureSkipVerify: true, //nolint:gosec // fingerprint compared strictly against expected cert
		},
	}
	conn, err := d.DialContext(ctx, "tcp", m.verifyAddr)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		return "", fmt.Errorf("unexpected non-TLS connection")
	}
	state := tlsConn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return "", fmt.Errorf("live Nginx returned no peer certificate")
	}
	sum := sha256.Sum256(state.PeerCertificates[0].Raw)
	return hex.EncodeToString(sum[:]), nil
}

func (m *Manager) loadOrCreateACMEAccountKey(cfg *model.CenterTLSConfig, env string) (*ecdsa.PrivateKey, error) {
	col := "acme_account_key_enc"
	encVal := cfg.ACMEAccountKeyEnc
	if env == "staging" {
		col = "acme_staging_account_key_enc"
		encVal = cfg.ACMEStagingAccountKeyEnc
	}
	if strings.TrimSpace(encVal) != "" {
		pemStr, err := appcrypto.DecryptAESGCM(m.encryptKey, encVal)
		if err == nil {
			block, _ := pem.Decode([]byte(pemStr))
			if block != nil {
				if key, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
					return key, nil
				}
			}
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
	enc, err := appcrypto.EncryptAESGCM(m.encryptKey, string(pemBytes))
	if err != nil {
		return nil, err
	}
	m.db.Model(cfg).Update(col, enc)
	if env == "staging" {
		cfg.ACMEStagingAccountKeyEnc = enc
	} else {
		cfg.ACMEAccountKeyEnc = enc
	}
	return key, nil
}

func (m *Manager) waitForTXTPropagation(ctx context.Context, fqdn, expected string) error {
	deadline := time.Now().Add(m.PropagationTimeout)
	for {
		records, err := m.LookupTXTFn(ctx, fqdn)
		if err == nil {
			for _, v := range records {
				if strings.TrimSpace(v) == expected {
					return nil
				}
			}
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("等待 DNS-01 TXT 记录生效超时 (%s)", fqdn)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(m.PropagationInterval):
		}
	}
}

func (m *Manager) recordFailure(cfg *model.CenterTLSConfig, actor, clientIP, action string, attemptedHosts []string, err error) {
	failures := cfg.ConsecutiveFailures + 1
	backoff := 15 * time.Minute * time.Duration(1<<min(failures-1, 6))
	if backoff > 24*time.Hour {
		backoff = 24 * time.Hour
	}
	nextRetry := time.Now().Add(backoff)
	// Preserve active mode/domains/renew params; only record error & retry backoff
	m.db.Model(cfg).Updates(map[string]any{
		"renew_status":         "failed",
		"last_error":           err.Error(),
		"consecutive_failures": failures,
		"next_retry_at":        &nextRetry,
	})
	m.db.Create(&model.AuditLog{
		Actor:    actor,
		Action:   action,
		Target:   strings.Join(attemptedHosts, ","),
		ClientIP: clientIP,
		Detail:   fmt.Sprintf("ACME 证书申请/续期失败 (第 %d 次，下次重试 %s): %v", failures, nextRetry.Format("15:04:05"), err),
	})
	if m.alertEngine != nil {
		m.alertEngine.Fire(0, "center-dashboard", "P1", "tls",
			"中心端 ACME 证书申请/续期失败",
			fmt.Sprintf("尝试域名=%s，连续失败=%d 次，原因：%v", strings.Join(attemptedHosts, ","), failures, err))
	}
}

func computeACMERelativeRR(identifier, baseDomain string) (rr, fqdn string) {
	id := strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(identifier), "*."), "."))
	base := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(baseDomain), "."))
	if id == base {
		return "_acme-challenge", "_acme-challenge." + base
	}
	sub := strings.TrimSuffix(id, "."+base)
	return "_acme-challenge." + sub, "_acme-challenge." + id
}

func generateSelfSignedPEM(hosts []string) (certPEM, keyPEM []byte, err error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return nil, nil, err
	}
	now := time.Now()
	tpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   hosts[0],
			Organization: []string{"AegisOps Self-Signed"},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	seenDNS := map[string]bool{}
	seenIP := map[string]bool{}
	for _, h := range append(hosts, "localhost", "127.0.0.1") {
		if ip := net.ParseIP(h); ip != nil {
			if !seenIP[ip.String()] {
				tpl.IPAddresses = append(tpl.IPAddresses, ip)
				seenIP[ip.String()] = true
			}
		} else if h != "" && !seenDNS[h] {
			tpl.DNSNames = append(tpl.DNSNames, h)
			seenDNS[h] = true
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), nil
}

func parseCertChainPEM(raw []byte) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	rest := raw
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("解析 PEM 证书失败: %w", err)
		}
		certs = append(certs, c)
	}
	if len(certs) == 0 {
		return nil, fmt.Errorf("未找到有效的 PEM 证书块 (BEGIN CERTIFICATE)")
	}
	return certs, nil
}

func parsePrivateKeyPEM(raw []byte) (crypto.Signer, crypto.PublicKey, error) {
	var block *pem.Block
	rest := raw
	for {
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if strings.Contains(block.Type, "PRIVATE KEY") {
			break
		}
	}
	if block == nil {
		return nil, nil, fmt.Errorf("未找到有效的 PEM 私钥块 (BEGIN PRIVATE KEY)")
	}
	if k, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		if signer, ok := k.(crypto.Signer); ok {
			return signer, signer.Public(), nil
		}
	}
	if k, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return k, k.Public(), nil
	}
	if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return k, k.Public(), nil
	}
	return nil, nil, fmt.Errorf("不支持或损坏的私钥格式（仅支持 RSA / ECDSA PEM）")
}

func publicKeysEqual(a, b crypto.PublicKey) bool {
	switch ka := a.(type) {
	case *rsa.PublicKey:
		kb, ok := b.(*rsa.PublicKey)
		return ok && ka.Equal(kb)
	case *ecdsa.PublicKey:
		kb, ok := b.(*ecdsa.PublicKey)
		return ok && ka.Equal(kb)
	default:
		if eq, ok := a.(interface{ Equal(crypto.PublicKey) bool }); ok {
			return eq.Equal(b)
		}
		return false
	}
}

func extractMetadata(leaf *x509.Certificate) *CertMetadata {
	sum := sha256.Sum256(leaf.Raw)
	var sans []string
	sans = append(sans, leaf.DNSNames...)
	for _, ip := range leaf.IPAddresses {
		sans = append(sans, ip.String())
	}
	issuer := leaf.Issuer.CommonName
	if issuer == "" {
		issuer = leaf.Issuer.String()
	}
	subject := leaf.Subject.CommonName
	if subject == "" {
		subject = leaf.Subject.String()
	}
	return &CertMetadata{
		Issuer:            issuer,
		Subject:           subject,
		SANs:              sans,
		FingerprintSHA256: hex.EncodeToString(sum[:]),
		NotBefore:         leaf.NotBefore,
		NotAfter:          leaf.NotAfter,
		IsSelfSigned:      leaf.Issuer.String() == leaf.Subject.String() && leaf.CheckSignatureFrom(leaf) == nil,
	}
}

func normalizeDomains(raw []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, item := range raw {
		for _, part := range strings.Split(item, ",") {
			d := strings.ToLower(strings.TrimSpace(part))
			if d != "" && !seen[d] {
				out = append(out, d)
				seen[d] = true
			}
		}
	}
	return out
}

func extractHostFromURL(raw string) string {
	s := strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(raw), "https://"), "http://")
	s = strings.Split(s, "/")[0]
	s = strings.Split(s, ":")[0]
	return strings.TrimSpace(s)
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	tmp := fmt.Sprintf("%s.tmp.%d", path, time.Now().UnixNano())
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	if err := os.Chmod(tmp, mode); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
