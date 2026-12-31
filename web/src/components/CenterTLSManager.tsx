import React, { useEffect, useState } from 'react';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  ClipboardList,
  Copy,
  Download,
  History,
  Lock,
  RefreshCw,
  RotateCcw,
  ShieldCheck,
  Upload,
} from 'lucide-react';
import {
  CenterTLSConfigDTO,
  CenterTLSRevisionDTO,
  CenterTLSStatusResponse,
  downloadCenterPublicCert,
  fetchCenterTLSStatus,
  generateSelfSignedTLS,
  issueCenterACMETLS,
  renewCenterACMETLS,
  rollbackCenterTLS,
  uploadCenterTLSPEM,
} from '../lib/apiClient';
import { TLSRecordsModal } from './TLSRecordsModal';

interface CenterTLSManagerProps {
  isLiveMode: boolean;
}

const DEMO_STATUS: CenterTLSStatusResponse = {
  config: {
    id: 1,
    mode: 'self_signed',
    domains: 'ops.example.com',
    dns_account_id: 0,
    managed_domain_id: 0,
    acme_email: '',
    acme_env: 'staging',
    acme_tos_agreed: false,
    auto_renew_enabled: false,
    renew_before_days: 30,
    issuer: 'AegisOps Self-Signed',
    subject: 'ops.example.com',
    sans: 'ops.example.com,localhost,127.0.0.1',
    fingerprint_sha256: '演示模式（连接真实后端后展示实机证书 SHA-256 指纹）',
    not_before: '2026-12-30T00:00:00Z',
    not_after: '2027-12-30T00:00:00Z',
    issued_status: 'issued',
    deploy_status: 'applied',
    renew_status: 'idle',
    last_error: '',
    consecutive_failures: 0,
  },
  revisions: [],
  dns_accounts: [],
  managed_domains: [],
};

const EMPTY_LIVE_STATUS: CenterTLSStatusResponse = {
  config: {
    id: 0,
    mode: 'self_signed',
    domains: '',
    dns_account_id: 0,
    managed_domain_id: 0,
    acme_email: '',
    acme_env: 'production',
    acme_tos_agreed: false,
    auto_renew_enabled: false,
    renew_before_days: 30,
    issuer: '加载中...',
    subject: '',
    sans: '',
    fingerprint_sha256: '正在从中心端读取实机证书指纹...',
    not_before: '',
    not_after: '',
    issued_status: 'none',
    deploy_status: 'none',
    renew_status: 'idle',
    last_error: '',
    consecutive_failures: 0,
  },
  revisions: [],
  dns_accounts: [],
  managed_domains: [],
};

export const CenterTLSManager: React.FC<CenterTLSManagerProps> = ({ isLiveMode }) => {
  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState(false);
  const [status, setStatus] = useState<CenterTLSStatusResponse>(() => (isLiveMode ? EMPTY_LIVE_STATUS : DEMO_STATUS));
  const [modeTab, setModeTab] = useState<'self_signed' | 'upload' | 'acme'>('self_signed');
  const [feedback, setFeedback] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);
  const [copiedFP, setCopiedFP] = useState(false);
  const [recordsModalOpen, setRecordsModalOpen] = useState(false);

  // Self-signed form
  const [selfDomains, setSelfDomains] = useState(() => (isLiveMode ? window.location.hostname : 'ops.example.com'));

  // Upload PEM form (private key never persisted in browser storage or echoed)
  const [uploadDomains, setUploadDomains] = useState('');
  const [certPEM, setCertPEM] = useState('');
  const [keyPEM, setKeyPEM] = useState('');

  // ACME DNS-01 form
  const [dnsAccountId, setDnsAccountId] = useState<number>(0);
  const [managedDomainId, setManagedDomainId] = useState<number>(0);
  const [acmeDomains, setAcmeDomains] = useState('');
  const [acmeEmail, setAcmeEmail] = useState('');
  const [acmeEnv, setAcmeEnv] = useState<'staging' | 'production'>('staging');
  const [acmeTOSAgreed, setAcmeTOSAgreed] = useState(false);
  const [autoRenewEnabled, setAutoRenewEnabled] = useState(true);
  const [renewBeforeDays, setRenewBeforeDays] = useState(30);

  const applyStatus = (res: CenterTLSStatusResponse) => {
    setStatus(res);
    setModeTab(res.config.mode || 'self_signed');
    setSelfDomains(res.config.domains || '');
    setUploadDomains(res.config.domains || '');
    setAcmeDomains(res.config.domains || '');
    setDnsAccountId(res.config.dns_account_id || 0);
    setManagedDomainId(res.config.managed_domain_id || 0);
    setAcmeEmail(res.config.acme_email || '');
    setAcmeEnv(res.config.acme_env === 'production' ? 'production' : 'staging');
    setAcmeTOSAgreed(Boolean(res.config.acme_tos_agreed));
    setAutoRenewEnabled(Boolean(res.config.auto_renew_enabled));
    setRenewBeforeDays(res.config.renew_before_days || 30);
  };

  const loadStatus = async () => {
    if (!isLiveMode) return;
    setLoading(true);
    try {
      const res = await fetchCenterTLSStatus();
      applyStatus(res);
    } catch (err) {
      setFeedback({ type: 'err', text: err instanceof Error ? err.message : '加载 SSL 证书状态失败' });
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadStatus();
  }, [isLiveMode]);

  const cfg: CenterTLSConfigDTO = status.config;
  const revisions: CenterTLSRevisionDTO[] = status.revisions || [];
  const filteredDomains = status.managed_domains.filter((d) => d.account_id === dnsAccountId);

  const daysRemaining = cfg.not_after
    ? Math.floor((new Date(cfg.not_after).getTime() - Date.now()) / (1000 * 3600 * 24))
    : null;

  const parseDomains = (raw: string) =>
    raw
      .split(/[,\n]/)
      .map((s) => s.trim())
      .filter(Boolean);

  const handleCopyFP = async () => {
    if (!cfg.fingerprint_sha256) return;
    try {
      await navigator.clipboard.writeText(cfg.fingerprint_sha256);
      setCopiedFP(true);
      setTimeout(() => setCopiedFP(false), 1800);
    } catch {
      setCopiedFP(false);
    }
  };

  const handleDownloadCert = async () => {
    if (!isLiveMode) {
      setFeedback({ type: 'err', text: '演示模式无真实中心端证书，请在实机环境下载。' });
      return;
    }
    try {
      const pemText = await downloadCenterPublicCert();
      const blob = new Blob([pemText], { type: 'application/x-pem-file' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'center-ca.crt';
      a.click();
      URL.revokeObjectURL(url);
      setFeedback({ type: 'ok', text: '已下载中心端公开证书 center-ca.crt（不含私钥），可通过可信渠道分发给 Agent 使用 --ca-cert 信任。' });
    } catch (err) {
      setFeedback({ type: 'err', text: err instanceof Error ? err.message : '下载公开证书失败' });
    }
  };

  const handleSelfSigned = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!isLiveMode) {
      setFeedback({ type: 'err', text: '演示模式仅展示界面，无法修改实机 Nginx 证书。' });
      return;
    }
    setBusy(true);
    setFeedback(null);
    try {
      const res = await generateSelfSignedTLS(parseDomains(selfDomains));
      setStatus((prev) => ({ ...prev, config: res.config, revisions: res.revisions }));
      setFeedback({ type: 'ok', text: '已生成带 SAN 的自签证书并原子重载 Nginx 生效。' });
    } catch (err) {
      setFeedback({ type: 'err', text: err instanceof Error ? err.message : '自签证书生成或部署失败' });
      await loadStatus();
    } finally {
      setBusy(false);
    }
  };

  const handleUpload = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!isLiveMode) {
      setFeedback({ type: 'err', text: '演示模式仅展示界面，无法上传实机 Nginx 证书。' });
      return;
    }
    setBusy(true);
    setFeedback(null);
    try {
      const res = await uploadCenterTLSPEM({
        domains: parseDomains(uploadDomains),
        cert_pem: certPEM,
        key_pem: keyPEM,
      });
      setKeyPEM(''); // Immediately clear private key from browser memory
      setCertPEM('');
      setStatus((prev) => ({ ...prev, config: res.config, revisions: res.revisions }));
      setFeedback({ type: 'ok', text: 'PEM 证书链与私钥校验通过，已原子部署并重载 Nginx 生效（私钥未回显且已清空输入框）。' });
    } catch (err) {
      setFeedback({ type: 'err', text: err instanceof Error ? err.message : '证书校验或部署失败，原证书未受影响' });
      await loadStatus();
    } finally {
      setBusy(false);
    }
  };

  const handleIssueACME = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!isLiveMode) {
      setFeedback({ type: 'err', text: '演示模式禁止发起真实 ACME 申请。' });
      return;
    }
    setBusy(true);
    setFeedback(null);
    try {
      const res = await issueCenterACMETLS({
        dns_account_id: dnsAccountId,
        managed_domain_id: managedDomainId,
        domains: parseDomains(acmeDomains),
        acme_email: acmeEmail.trim(),
        acme_env: acmeEnv,
        acme_tos_agreed: acmeTOSAgreed,
        auto_renew_enabled: autoRenewEnabled,
        renew_before_days: renewBeforeDays,
      });
      setStatus((prev) => ({ ...prev, config: res.config, revisions: res.revisions }));
      setFeedback({ type: 'ok', text: 'ACME DNS-01 证书已签发、清理 TXT 挑战记录并重载 Nginx 验证生效。' });
    } catch (err) {
      setFeedback({ type: 'err', text: err instanceof Error ? err.message : 'ACME 证书申请失败' });
      await loadStatus();
    } finally {
      setBusy(false);
    }
  };

  const handleManualRenew = async () => {
    if (!isLiveMode) return;
    setBusy(true);
    setFeedback(null);
    try {
      const res = await renewCenterACMETLS();
      setStatus((prev) => ({ ...prev, config: res.config, revisions: res.revisions }));
      setFeedback({ type: 'ok', text: '手动续期成功并已验证 Nginx 生效。' });
    } catch (err) {
      setFeedback({ type: 'err', text: err instanceof Error ? err.message : '手动续期失败' });
      await loadStatus();
    } finally {
      setBusy(false);
    }
  };

  const handleRollback = async (revId: number) => {
    if (!isLiveMode) return;
    setBusy(true);
    setFeedback(null);
    try {
      const res = await rollbackCenterTLS(revId);
      setStatus((prev) => ({ ...prev, config: res.config, revisions: res.revisions }));
      setFeedback({ type: 'ok', text: `已成功回滚至历史版本 #${revId} 并重载 Nginx 生效。` });
    } catch (err) {
      setFeedback({ type: 'err', text: err instanceof Error ? err.message : '回滚失败' });
      await loadStatus();
    } finally {
      setBusy(false);
    }
  };

  const modeLabel = cfg.mode === 'acme' ? 'ACME DNS-01 自动' : cfg.mode === 'upload' ? '自定义 PEM 上传' : '自签引导证书';

  return (
    <div className="space-y-4">
      {!isLiveMode && (
        <div className="rounded-[10px] border border-amber-500/30 bg-amber-500/10 px-4 py-3 text-xs text-amber-800 dark:text-amber-200">
          当前为离线演示模式，下方展示证书管理面板结构；连接真实后端并以管理员身份登录后，可执行自签生成、PEM 上传、ACME DNS-01 自动续期及 Nginx 真实重载回滚。
        </div>
      )}

      {/* 1. Current Active Certificate Overview */}
      <div className="ops-card rounded-[10px] p-4 md:p-5">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 pb-3 dark:border-slate-800">
          <div className="flex items-center gap-2">
            <Lock className="h-4 w-4 text-sky-600 dark:text-cyan-400" />
            <h3 className="text-sm font-semibold text-slate-900 dark:text-white">中心端 HTTPS / WSS 证书状态</h3>
            <span className="rounded-full bg-sky-500/15 px-2.5 py-0.5 text-[11px] font-medium text-sky-700 dark:text-cyan-300">
              {modeLabel}
            </span>
            {daysRemaining !== null && daysRemaining <= 30 && (
              <span className="inline-flex items-center gap-1 rounded-full bg-rose-500/15 px-2.5 py-0.5 text-[11px] font-semibold text-rose-700 dark:text-rose-300">
                <AlertTriangle className="h-3 w-3" />
                剩余 {daysRemaining} 天到期
              </span>
            )}
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => setRecordsModalOpen(true)}
              className="inline-flex items-center gap-1.5 rounded-lg border border-indigo-500/40 bg-indigo-500/10 px-3 py-1.5 text-xs font-medium text-indigo-700 transition hover:bg-indigo-500/20 dark:text-indigo-300"
            >
              <ClipboardList className="h-3.5 w-3.5" />
              申请与续期记录
            </button>
            <button
              type="button"
              onClick={handleDownloadCert}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 px-3 py-1.5 text-xs text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800"
            >
              <Download className="h-3.5 w-3.5" />
              下载公开证书 (CA)
            </button>
            {cfg.mode === 'acme' && (
              <button
                type="button"
                disabled={busy || !isLiveMode}
                onClick={handleManualRenew}
                className="inline-flex items-center gap-1.5 rounded-lg border border-sky-500/35 bg-sky-500/10 px-3 py-1.5 text-xs font-medium text-sky-700 hover:bg-sky-500/20 disabled:opacity-50 dark:text-cyan-300"
              >
                <RefreshCw className={`h-3.5 w-3.5 ${busy ? 'animate-spin' : ''}`} />
                立即手动续期
              </button>
            )}
            <button
              type="button"
              disabled={loading || !isLiveMode}
              onClick={() => void loadStatus()}
              className="inline-flex items-center gap-1 rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs text-slate-600 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
              刷新
            </button>
          </div>
        </div>

        <div className="mt-4 grid grid-cols-1 gap-3 text-xs sm:grid-cols-2 lg:grid-cols-4">
          <div className="rounded-lg bg-slate-50 p-3 dark:bg-slate-900/70">
            <div className="text-[11px] text-slate-500">目标域名 / SAN</div>
            <div className="mt-1 break-all font-mono font-semibold text-slate-900 dark:text-white">
              {cfg.sans || cfg.domains || '--'}
            </div>
          </div>
          <div className="rounded-lg bg-slate-50 p-3 dark:bg-slate-900/70">
            <div className="text-[11px] text-slate-500">签发者 / 有效期</div>
            <div className="mt-1 font-medium text-slate-900 dark:text-white">{cfg.issuer || '--'}</div>
            <div className="mt-0.5 font-mono text-[11px] text-slate-500">
              {cfg.not_after ? `至 ${cfg.not_after.slice(0, 10)}` : '未部署'}
            </div>
          </div>
          <div className="rounded-lg bg-slate-50 p-3 dark:bg-slate-900/70">
            <div className="text-[11px] text-slate-500">签发 / Nginx 生效状态</div>
            <div className="mt-1 flex flex-wrap items-center gap-1.5">
              <span className="rounded bg-emerald-500/15 px-1.5 py-0.5 text-[11px] font-medium text-emerald-700 dark:text-emerald-300">
                签发: {cfg.issued_status}
              </span>
              <span
                className={`rounded px-1.5 py-0.5 text-[11px] font-medium ${
                  cfg.deploy_status === 'applied'
                    ? 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300'
                    : cfg.deploy_status === 'rolled_back'
                      ? 'bg-amber-500/15 text-amber-700 dark:text-amber-300'
                      : 'bg-slate-200 text-slate-600 dark:bg-slate-800 dark:text-slate-300'
                }`}
              >
                生效: {cfg.deploy_status}
              </span>
            </div>
            <div className="mt-0.5 text-[11px] text-slate-500">
              续期: {cfg.mode === 'acme' ? (cfg.auto_renew_enabled ? `自动 (${cfg.renew_status})` : '仅手动') : '不自动续期'}
            </div>
          </div>
          <div className="rounded-lg bg-slate-50 p-3 dark:bg-slate-900/70">
            <div className="flex items-center justify-between text-[11px] text-slate-500">
              <span>SHA-256 指纹 (Agent 钉扎)</span>
              <button type="button" onClick={handleCopyFP} className="inline-flex items-center gap-0.5 text-sky-600 dark:text-cyan-400">
                {copiedFP ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
                {copiedFP ? '已复制' : '复制'}
              </button>
            </div>
            <div className="mt-1 break-all font-mono text-[10px] text-slate-700 dark:text-slate-300">
              {cfg.fingerprint_sha256 || '--'}
            </div>
          </div>
        </div>

        {cfg.last_error && (
          <div className="mt-3 rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-700 dark:text-rose-300">
            最近错误：{cfg.last_error}
          </div>
        )}
        {feedback && (
          <div
            className={`mt-3 flex items-center gap-2 rounded-lg px-3 py-2 text-xs ${
              feedback.type === 'ok'
                ? 'border border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                : 'border border-rose-500/30 bg-rose-500/10 text-rose-700 dark:text-rose-300'
            }`}
          >
            {feedback.type === 'ok' ? <CheckCircle2 className="h-4 w-4 shrink-0" /> : <AlertTriangle className="h-4 w-4 shrink-0" />}
            <span>{feedback.text}</span>
          </div>
        )}
      </div>

      {/* 2. Mode Switcher & Action Panel */}
      <div className="ops-card rounded-[10px] p-4 md:p-5">
        <div className="flex flex-wrap gap-2 border-b border-slate-200 pb-3 dark:border-slate-800">
          {[
            { id: 'self_signed' as const, label: '1. 自签引导证书' },
            { id: 'upload' as const, label: '2. 上传 PEM 证书链' },
            { id: 'acme' as const, label: '3. ACME DNS-01 自动申请与续期' },
          ].map((t) => (
            <button
              key={t.id}
              type="button"
              onClick={() => setModeTab(t.id)}
              className={`rounded-lg px-3 py-1.5 text-xs font-medium transition ${
                modeTab === t.id
                  ? 'bg-sky-600 text-white dark:bg-cyan-500 dark:text-slate-950'
                  : 'border border-slate-200 text-slate-600 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800'
              }`}
            >
              {t.label}
            </button>
          ))}
        </div>

        {modeTab === 'self_signed' && (
          <form onSubmit={handleSelfSigned} className="mt-4 space-y-3 text-xs">
            <p className="text-slate-600 dark:text-slate-300">
              生成带完整 SAN（自动包含 localhost / 127.0.0.1 及指定域名/IP）的自签证书并重载 Nginx。受控节点接入时请通过可信渠道分发上方下载的公开证书并使用 <code className="font-mono">--ca-cert</code> 或 <code className="font-mono">--cert-pin-sha256</code> 验证，切勿跳过 TLS 校验。
            </p>
            <div>
              <label className="mb-1 block text-slate-500">SAN 主机名 / IP（逗号分隔）</label>
              <input
                value={selfDomains}
                onChange={(e) => setSelfDomains(e.target.value)}
                placeholder="ops.example.com, 192.168.1.10"
                className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
              />
            </div>
            <button
              type="submit"
              disabled={busy || !isLiveMode}
              className="btn-primary inline-flex items-center gap-1.5 rounded-lg px-4 py-2 text-xs font-semibold disabled:opacity-50"
            >
              <ShieldCheck className="h-3.5 w-3.5" />
              {busy ? '部署中...' : '生成并原子部署自签证书'}
            </button>
          </form>
        )}

        {modeTab === 'upload' && (
          <form onSubmit={handleUpload} className="mt-4 space-y-3 text-xs">
            <p className="text-slate-600 dark:text-slate-300">
              服务端严格校验私钥匹配、完整证书链、ServerAuth 用途、有效期与目标主机名；校验失败绝不影响当前线上证书。私钥仅写入 <code className="font-mono">0600</code> 受限文件，不回显、不写入审计或日志。
            </p>
            <div>
              <label className="mb-1 block text-slate-500">目标验证主机名（可选，逗号分隔）</label>
              <input
                value={uploadDomains}
                onChange={(e) => setUploadDomains(e.target.value)}
                placeholder="ops.example.com"
                className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
              />
            </div>
            <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
              <div>
                <label className="mb-1 block text-slate-500">完整证书链 PEM (fullchain.pem)</label>
                <textarea
                  rows={5}
                  value={certPEM}
                  onChange={(e) => setCertPEM(e.target.value)}
                  placeholder="-----BEGIN CERTIFICATE-----"
                  required
                  className="w-full rounded-lg border border-slate-300 bg-white p-2.5 font-mono text-[11px] text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                />
              </div>
              <div>
                <label className="mb-1 block text-slate-500">私钥 PEM (privkey.pem，提交后立即清空)</label>
                <textarea
                  rows={5}
                  value={keyPEM}
                  onChange={(e) => setKeyPEM(e.target.value)}
                  placeholder="-----BEGIN PRIVATE KEY-----"
                  required
                  className="w-full rounded-lg border border-slate-300 bg-white p-2.5 font-mono text-[11px] text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                />
              </div>
            </div>
            <button
              type="submit"
              disabled={busy || !isLiveMode}
              className="btn-primary inline-flex items-center gap-1.5 rounded-lg px-4 py-2 text-xs font-semibold disabled:opacity-50"
            >
              <Upload className="h-3.5 w-3.5" />
              {busy ? '校验并部署中...' : '校验上传并重载 Nginx'}
            </button>
          </form>
        )}

        {modeTab === 'acme' && (
          <form onSubmit={handleIssueACME} className="mt-4 space-y-3 text-xs">
            <p className="text-slate-600 dark:text-slate-300">
              复用已授权可写的阿里云 DNS / 腾讯 DNSPod / Cloudflare 账户执行 Let&apos;s Encrypt DNS-01 自动验证（支持常规域名与泛域名，禁止裸 IP、只读账户与越权域名），验证完成后按记录 ID 精确清理 TXT 记录并保留其他解析值。
            </p>
            <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
              <div>
                <label className="mb-1 block text-slate-500">已授权可写 DNS 账户</label>
                <select
                  value={dnsAccountId}
                  onChange={(e) => {
                    setDnsAccountId(Number(e.target.value));
                    setManagedDomainId(0);
                  }}
                  required
                  className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                >
                  <option value={0}>请选择 DNS 账户...</option>
                  {status.dns_accounts.map((a) => (
                    <option key={a.id} value={a.id} disabled={a.read_only_only || !a.enabled}>
                      {a.alias} ({a.provider}) {a.read_only_only ? '[只读不可用]' : !a.enabled ? '[已禁用]' : '[可写]'}
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className="mb-1 block text-slate-500">所属受管域名</label>
                <select
                  value={managedDomainId}
                  onChange={(e) => setManagedDomainId(Number(e.target.value))}
                  required
                  className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                >
                  <option value={0}>请选择受管域名...</option>
                  {filteredDomains.map((d) => (
                    <option key={d.id} value={d.id}>
                      {d.domain_name}
                    </option>
                  ))}
                </select>
              </div>
            </div>

            <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
              <div>
                <label className="mb-1 block text-slate-500">申请域名（支持泛域名，逗号分隔）</label>
                <input
                  value={acmeDomains}
                  onChange={(e) => setAcmeDomains(e.target.value)}
                  placeholder="ops.example.com, *.ops.example.com"
                  required
                  className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs text-slate-900 outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                />
              </div>
              <div>
                <label className="mb-1 block text-slate-500">ACME 联系邮箱</label>
                <input
                  type="email"
                  value={acmeEmail}
                  onChange={(e) => setAcmeEmail(e.target.value)}
                  placeholder="ops@example.com"
                  required
                  className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                />
              </div>
              <div>
                <label className="mb-1 block text-slate-500">Let&apos;s Encrypt CA 环境</label>
                <select
                  value={acmeEnv}
                  onChange={(e) => setAcmeEnv(e.target.value === 'production' ? 'production' : 'staging')}
                  className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                >
                  <option value="staging">测试环境 (Staging，推荐先验通)</option>
                  <option value="production">生产环境 (Production)</option>
                </select>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-4">
              <label className="inline-flex items-center gap-2 text-slate-700 dark:text-slate-200">
                <input
                  type="checkbox"
                  checked={autoRenewEnabled}
                  onChange={(e) => setAutoRenewEnabled(e.target.checked)}
                />
                启用自动续期（仅 ACME 模式生效）
              </label>
              <label className="inline-flex items-center gap-1.5 text-slate-600 dark:text-slate-300">
                提前续期天数：
                <input
                  type="number"
                  min={7}
                  max={60}
                  value={renewBeforeDays}
                  onChange={(e) => setRenewBeforeDays(Number(e.target.value) || 30)}
                  className="w-16 rounded border border-slate-300 bg-white px-2 py-1 font-mono text-xs dark:border-slate-700 dark:bg-slate-900"
                />
              </label>
            </div>

            <label className="flex items-start gap-2 rounded-lg border border-slate-200 bg-slate-50 p-2.5 text-slate-700 dark:border-slate-800 dark:bg-slate-900/60 dark:text-slate-300">
              <input
                type="checkbox"
                checked={acmeTOSAgreed}
                onChange={(e) => setAcmeTOSAgreed(e.target.checked)}
                className="mt-0.5"
              />
              <span>我已阅读并明确同意 Let&apos;s Encrypt 服务条款 (Subscriber Agreement / TOS)，授权系统使用上方所选 DNS 账户写入并自动清理本次 DNS-01 TXT 挑战记录。</span>
            </label>

            <button
              type="submit"
              disabled={busy || !isLiveMode || !acmeTOSAgreed}
              className="btn-primary inline-flex items-center gap-1.5 rounded-lg px-4 py-2 text-xs font-semibold disabled:opacity-50"
            >
              <ShieldCheck className="h-3.5 w-3.5" />
              {busy ? '正在执行 DNS-01 申请与重载...' : '申请 ACME 证书并部署生效'}
            </button>
          </form>
        )}
      </div>

      {/* 3. Certificate Revision History & Rollback */}
      <div className="ops-card rounded-[10px] p-4 md:p-5">
        <div className="flex items-center gap-2 border-b border-slate-200 pb-2.5 dark:border-slate-800">
          <History className="h-4 w-4 text-indigo-500 dark:text-indigo-400" />
          <h4 className="text-xs font-semibold text-slate-900 dark:text-white md:text-sm">历史证书版本与一键回滚</h4>
        </div>
        {revisions.length === 0 ? (
          <p className="py-4 text-center text-xs text-slate-500">暂无历史证书切换记录</p>
        ) : (
          <div className="mt-3 space-y-2">
            {revisions.map((rev) => (
              <div
                key={rev.id}
                className="flex flex-wrap items-center justify-between gap-2 rounded-lg bg-slate-50 px-3 py-2 text-xs dark:bg-slate-900/60"
              >
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    <span className="font-mono font-semibold text-slate-800 dark:text-slate-200">#{rev.id}</span>
                    <span className="rounded bg-slate-200 px-1.5 py-0.5 text-[10px] dark:bg-slate-800">{rev.mode}</span>
                    <span className="truncate font-mono text-slate-700 dark:text-slate-300">{rev.domains}</span>
                    {rev.active && (
                      <span className="rounded-full bg-emerald-500/15 px-2 py-0.5 text-[10px] font-medium text-emerald-700 dark:text-emerald-300">
                        当前生效
                      </span>
                    )}
                  </div>
                  <div className="mt-0.5 font-mono text-[10px] text-slate-500">
                    {rev.issuer} · 指纹 {rev.fingerprint_sha256.slice(0, 20)}... · 到期 {rev.not_after.slice(0, 10)}
                  </div>
                </div>
                {!rev.active && (
                  <button
                    type="button"
                    disabled={busy || !isLiveMode}
                    onClick={() => void handleRollback(rev.id)}
                    className="inline-flex items-center gap-1 rounded-lg border border-amber-500/35 bg-amber-500/10 px-2.5 py-1 text-[11px] font-medium text-amber-700 hover:bg-amber-500/20 disabled:opacity-50 dark:text-amber-300"
                  >
                    <RotateCcw className="h-3 w-3" />
                    回滚至此版本
                  </button>
                )}
              </div>
            ))}
          </div>
        )}
      </div>

      <TLSRecordsModal
        open={recordsModalOpen}
        isLiveMode={isLiveMode}
        busy={busy}
        onClose={() => setRecordsModalOpen(false)}
        onManualRenew={handleManualRenew}
        onRollback={handleRollback}
        onAutoRenewUpdated={loadStatus}
      />
    </div>
  );
};
