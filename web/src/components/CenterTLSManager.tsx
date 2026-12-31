import React, { useEffect, useState } from 'react';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  ClipboardList,
  Copy,
  Download,
  History,
  Lock,
  RefreshCw,
  RotateCcw,
  ShieldCheck,
  Sparkles,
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
  const [modeTab, setModeTab] = useState<'acme' | 'upload' | 'self_signed'>('acme');
  const [feedback, setFeedback] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);
  const [copiedFP, setCopiedFP] = useState(false);
  const [recordsModalOpen, setRecordsModalOpen] = useState(false);
  const [showAcmeAdvanced, setShowAcmeAdvanced] = useState(false);

  // Self-signed form
  const [selfDomains, setSelfDomains] = useState(() => (isLiveMode ? window.location.hostname : 'ops.example.com'));

  // Upload PEM form (private key never persisted in browser storage or echoed)
  const [uploadDomains, setUploadDomains] = useState('');
  const [certPEM, setCertPEM] = useState('');
  const [keyPEM, setKeyPEM] = useState('');

  // ACME DNS-01 1-Click Free SSL form (defaults to Production + Auto-Renew like Baota Panel)
  const [dnsAccountId, setDnsAccountId] = useState<number>(0);
  const [managedDomainId, setManagedDomainId] = useState<number>(0);
  const [acmeDomains, setAcmeDomains] = useState('');
  const [acmeEmail, setAcmeEmail] = useState('');
  const [acmeEnv, setAcmeEnv] = useState<'staging' | 'production'>('production');
  const [acmeTOSAgreed, setAcmeTOSAgreed] = useState(true);
  const [autoRenewEnabled, setAutoRenewEnabled] = useState(true);
  const [renewBeforeDays, setRenewBeforeDays] = useState(30);

  const isLikelyDomain = (host: string) =>
    /^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/.test(host) && !/^\d+\.\d+\.\d+\.\d+$/.test(host);

  const autoMatchDomainAndAccount = (
    domainInput: string,
    accounts: CenterTLSStatusResponse['dns_accounts'],
    managedDomains: CenterTLSStatusResponse['managed_domains'],
  ) => {
    const firstHost = domainInput
      .split(/[,\n]/)
      .map((s) => s.trim().toLowerCase().replace(/^\*\./, ''))
      .find(Boolean);
    const writableAccountIds = new Set(accounts.filter((a) => a.enabled && !a.read_only_only).map((a) => a.id));

    if (firstHost) {
      const matched = managedDomains.find((d) => {
        const base = d.domain_name.toLowerCase();
        return writableAccountIds.has(d.account_id) && (firstHost === base || firstHost.endsWith('.' + base));
      });
      if (matched) {
        return { accountId: matched.account_id, domainId: matched.id, rootDomain: matched.domain_name };
      }
    }
    // Fallback: pick first writable domain if only one exists
    const writableDomains = managedDomains.filter((d) => writableAccountIds.has(d.account_id));
    if (writableDomains.length === 1) {
      return {
        accountId: writableDomains[0].account_id,
        domainId: writableDomains[0].id,
        rootDomain: writableDomains[0].domain_name,
      };
    }
    return null;
  };

  const applyStatus = (res: CenterTLSStatusResponse) => {
    setStatus(res);
    // Always default to 1-click Free SSL (ACME) unless user explicitly uploaded a custom PEM cert
    setModeTab(res.config.mode === 'upload' ? 'upload' : 'acme');

    const currentHost = typeof window !== 'undefined' ? window.location.hostname : '';
    const defaultDomain =
      res.config.domains && res.config.domains !== 'localhost'
        ? res.config.domains
        : isLikelyDomain(currentHost)
          ? currentHost
          : '';

    setSelfDomains(defaultDomain || currentHost);
    setUploadDomains(defaultDomain);
    setAcmeDomains(defaultDomain);

    let nextAcct = res.config.dns_account_id || 0;
    let nextDom = res.config.managed_domain_id || 0;
    let matchedRoot = '';
    if (!nextAcct || !nextDom) {
      const auto = autoMatchDomainAndAccount(defaultDomain, res.dns_accounts || [], res.managed_domains || []);
      if (auto) {
        nextAcct = auto.accountId;
        nextDom = auto.domainId;
        matchedRoot = auto.rootDomain;
      }
    } else {
      const domObj = (res.managed_domains || []).find((d) => d.id === nextDom);
      if (domObj) matchedRoot = domObj.domain_name;
    }

    setDnsAccountId(nextAcct);
    setManagedDomainId(nextDom);
    setAcmeEmail(res.config.acme_email || (matchedRoot ? `admin@${matchedRoot}` : isLikelyDomain(currentHost) ? `admin@${currentHost.split('.').slice(-2).join('.')}` : ''));
    setAcmeEnv(res.config.acme_env === 'staging' && res.config.mode === 'acme' ? 'staging' : 'production');
    setAcmeTOSAgreed(true);
    setAutoRenewEnabled(res.config.mode === 'acme' ? Boolean(res.config.auto_renew_enabled) : true);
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
                签发: {cfg.issued_status === 'issued' ? '已签发' : cfg.issued_status === 'failed' ? '失败' : '未签发'}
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
                生效: {cfg.deploy_status === 'applied' ? '已生效' : cfg.deploy_status === 'rolled_back' ? '已回滚' : '未部署'}
              </span>
            </div>
            <div className="mt-0.5 text-[11px] text-slate-500">
              续期: {cfg.mode === 'acme' ? (cfg.auto_renew_enabled ? `自动续期已开启（提前 ${cfg.renew_before_days || 30} 天）` : '仅手动续期') : '未启用自动续期'}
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
            { id: 'acme' as const, label: '1. 一键申请免费证书（推荐 · 自动续期）' },
            { id: 'upload' as const, label: '2. 上传已有证书 (PEM)' },
            { id: 'self_signed' as const, label: '3. 内网自签证书（仅测试）' },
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

        {modeTab === 'acme' && (() => {
          const matchedAcct = status.dns_accounts.find((a) => a.id === dnsAccountId);
          const matchedDom = status.managed_domains.find((d) => d.id === managedDomainId);
          const hasWritableDNS = status.dns_accounts.some((a) => a.enabled && !a.read_only_only);
          const isReadyForOneClick = Boolean(acmeDomains.trim() && dnsAccountId > 0 && managedDomainId > 0 && acmeEmail.trim());
          return (
            <form onSubmit={handleIssueACME} className="mt-4 space-y-3.5 text-xs">
              {/* Baota-style 1-Click Hero Guidance */}
              <div className="rounded-xl border border-sky-500/25 bg-sky-500/[0.06] p-3.5 dark:border-cyan-500/25 dark:bg-cyan-500/[0.06]">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <Sparkles className="h-4 w-4 text-sky-600 dark:text-cyan-400" />
                    <span className="font-semibold text-slate-900 dark:text-white">
                      宝塔同款 · 一键申请 Let&apos;s Encrypt 免费正式 HTTPS 证书
                    </span>
                  </div>
                  {matchedAcct && matchedDom ? (
                    <span className="inline-flex items-center gap-1 rounded-full bg-emerald-500/15 px-2.5 py-0.5 text-[11px] font-medium text-emerald-700 dark:text-emerald-300">
                      <CheckCircle2 className="h-3 w-3" />
                      已自动匹配 DNS：{matchedDom.domain_name}（{matchedAcct.alias}）
                    </span>
                  ) : (
                    <span className="inline-flex items-center gap-1 rounded-full bg-amber-500/15 px-2.5 py-0.5 text-[11px] font-medium text-amber-700 dark:text-amber-300">
                      <AlertTriangle className="h-3 w-3" />
                      {hasWritableDNS ? '请在下方选择对应的 DNS 账户与域名' : '请先在「多云域名」添加一个可写 DNS 账号'}
                    </span>
                  )}
                </div>
                <p className="mt-1.5 text-[11.5px] leading-relaxed text-slate-600 dark:text-slate-300">
                  无需手动配置验证文件或修改服务器配置：输入您的域名，勾选自动续期后点击下方按钮，系统自动完成域名所有权验证、签发浏览器信任的正式证书、保存并热重载生效。
                </p>
              </div>

              {/* Primary 1-Click Input Row */}
              <div className="grid grid-cols-1 gap-3 md:grid-cols-[1.5fr_1fr]">
                <div>
                  <label className="mb-1 block font-medium text-slate-700 dark:text-slate-200">
                    要申请 HTTPS 证书的域名（支持泛域名，多个用逗号分隔）*
                  </label>
                  <input
                    value={acmeDomains}
                    onChange={(e) => {
                      const val = e.target.value;
                      setAcmeDomains(val);
                      const auto = autoMatchDomainAndAccount(val, status.dns_accounts, status.managed_domains);
                      if (auto) {
                        setDnsAccountId(auto.accountId);
                        setManagedDomainId(auto.domainId);
                        if (!acmeEmail) setAcmeEmail(`admin@${auto.rootDomain}`);
                      }
                    }}
                    placeholder="例如：ops.haitansoft.com 或 *.haitansoft.com"
                    required
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                  />
                </div>
                <div className="flex flex-col justify-end">
                  <label className="flex cursor-pointer items-center gap-2.5 rounded-lg border border-emerald-500/35 bg-emerald-500/[0.07] px-3 py-2 text-slate-800 dark:border-emerald-500/30 dark:text-slate-100">
                    <input
                      type="checkbox"
                      checked={autoRenewEnabled}
                      onChange={(e) => setAutoRenewEnabled(e.target.checked)}
                      className="h-4 w-4 accent-emerald-600"
                    />
                    <span>
                      <strong className="font-semibold">开启自动续期</strong>
                      <span className="ml-1 text-[11px] text-slate-500 dark:text-slate-400">
                        （到期前 {renewBeforeDays} 天自动续签）
                      </span>
                    </span>
                  </label>
                </div>
              </div>

              {/* Show DNS selector automatically if not yet auto-matched, or inside Advanced */}
              {(!matchedAcct || !matchedDom || showAcmeAdvanced) && (
                <div className="space-y-3 rounded-lg border border-slate-200 bg-slate-50/70 p-3 dark:border-slate-800 dark:bg-slate-900/50">
                  <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                    <div>
                      <label className="mb-1 block text-slate-500">DNS 托管账户（用于自动完成域名验证）</label>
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
                      <label className="mb-1 block text-slate-500">所属主域名</label>
                      <select
                        value={managedDomainId}
                        onChange={(e) => {
                          const nextId = Number(e.target.value);
                          setManagedDomainId(nextId);
                          const dom = filteredDomains.find((d) => d.id === nextId);
                          if (dom && !acmeEmail) setAcmeEmail(`admin@${dom.domain_name}`);
                        }}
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

                  {showAcmeAdvanced && (
                    <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
                      <div>
                        <label className="mb-1 block text-slate-500">通知邮箱（自动填充）</label>
                        <input
                          type="email"
                          value={acmeEmail}
                          onChange={(e) => setAcmeEmail(e.target.value)}
                          placeholder="admin@example.com"
                          required
                          className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                        />
                      </div>
                      <div>
                        <label className="mb-1 block text-slate-500">证书环境</label>
                        <select
                          value={acmeEnv}
                          onChange={(e) => setAcmeEnv(e.target.value === 'production' ? 'production' : 'staging')}
                          className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                        >
                          <option value="production">正式环境（浏览器绿锁 · 默认推荐）</option>
                          <option value="staging">测试环境（Staging · 仅调试）</option>
                        </select>
                      </div>
                      <div>
                        <label className="mb-1 block text-slate-500">提前续期天数（7–60 天）</label>
                        <input
                          type="number"
                          min={7}
                          max={60}
                          value={renewBeforeDays}
                          onChange={(e) => setRenewBeforeDays(Number(e.target.value) || 30)}
                          className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                        />
                      </div>
                    </div>
                  )}
                </div>
              )}

              {/* Action Row */}
              <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
                <div className="flex flex-wrap items-center gap-3">
                  <button
                    type="submit"
                    disabled={busy || !isLiveMode || !acmeTOSAgreed || !isReadyForOneClick}
                    className="btn-primary inline-flex items-center gap-1.5 rounded-lg px-5 py-2.5 text-xs font-semibold shadow-sm disabled:opacity-50"
                  >
                    <ShieldCheck className="h-4 w-4" />
                    {busy ? '正在自动验证并签发部署（约 30 秒）...' : '一键申请并自动部署免费 HTTPS 证书'}
                  </button>
                  <label className="inline-flex cursor-pointer items-center gap-1.5 text-[11px] text-slate-500 dark:text-slate-400">
                    <input
                      type="checkbox"
                      checked={acmeTOSAgreed}
                      onChange={(e) => setAcmeTOSAgreed(e.target.checked)}
                    />
                    同意 Let&apos;s Encrypt 免费证书服务条款
                  </label>
                </div>

                <button
                  type="button"
                  onClick={() => setShowAcmeAdvanced((v) => !v)}
                  className="inline-flex items-center gap-1 text-[11px] font-medium text-slate-500 hover:text-sky-600 dark:text-slate-400 dark:hover:text-cyan-400"
                >
                  {showAcmeAdvanced ? <ChevronUp className="h-3.5 w-3.5" /> : <ChevronDown className="h-3.5 w-3.5" />}
                  {showAcmeAdvanced ? '收起高级选项' : '高级选项（邮箱 / CA 环境 / 提前天数）'}
                </button>
              </div>
            </form>
          );
        })()}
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
