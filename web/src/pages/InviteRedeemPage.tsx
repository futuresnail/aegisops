import React, { useCallback, useEffect, useState } from 'react';
import {
  Check,
  CheckCircle2,
  Copy,
  Globe,
  KeyRound,
  RefreshCw,
  Server,
  Shield,
  ShieldCheck,
  Smartphone,
  Trash2,
} from 'lucide-react';
import { apiFetch } from '../lib/apiClient';

interface InviteRedeemPageProps {
  inviteCode: string;
  siteName?: string;
  isLiveMode: boolean;
  onExitToLogin: () => void;
}

interface ActiveGrantBrief {
  id: number;
  ip_address: string;
  expires_at?: string;
  created_at?: string;
  is_last?: boolean;
}

interface PublicInviteMeta {
  code: string;
  invite_type: 'one_time' | 'long_term';
  invitee_name: string;
  node_scope: string;
  node_scope_label: string;
  services: string;
  services_label: string;
  grant_hours: number;
  duration_label: string;
  status: string;
  expired: boolean;
  link_expires_at: string;
  totp_enabled: boolean;
  last_grant_id: number;
  used_by_ip: string;
  redeem_count: number;
  client_ip: string;
  active_grants: ActiveGrantBrief[];
}

export const InviteRedeemPage: React.FC<InviteRedeemPageProps> = ({
  inviteCode,
  siteName = '海滩云卫',
  isLiveMode,
  onExitToLogin,
}) => {
  const [meta, setMeta] = useState<PublicInviteMeta | null>(null);
  const [metaLoading, setMetaLoading] = useState(true);
  const [passcode, setPasscode] = useState('');
  const [totpCode, setTotpCode] = useState('');
  const [setupSecret, setSetupSecret] = useState('');
  const [setupUri, setSetupUri] = useState('');
  const [copiedSecret, setCopiedSecret] = useState(false);

  // User chooses whether to revoke previous IP(s) on long-term multi-IP redeem
  const [revokePrevious, setRevokePrevious] = useState(true);
  const [selectedRevokeIds, setSelectedRevokeIds] = useState<number[]>([]);

  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState<{
    clientIp: string;
    services: string;
    expiresAt: string;
    inviteType: 'one_time' | 'long_term';
  } | null>(null);

  const loadInviteMeta = useCallback(async () => {
    if (!isLiveMode) {
      setMeta({
        code: inviteCode,
        invite_type: 'one_time',
        invitee_name: '受邀成员',
        node_scope: '*',
        node_scope_label: '全部受管服务器',
        services: 'git',
        services_label: 'Git',
        grant_hours: 4,
        duration_label: '4 小时',
        status: 'pending',
        expired: false,
        link_expires_at: new Date(Date.now() + 30 * 60 * 1000).toISOString(),
        totp_enabled: false,
        last_grant_id: 0,
        used_by_ip: '',
        redeem_count: 0,
        client_ip: '183.14.205.77',
        active_grants: [],
      });
      setMetaLoading(false);
      return;
    }
    setMetaLoading(true);
    setError('');
    try {
      const data = await apiFetch<PublicInviteMeta>(`/api/public/invites/${encodeURIComponent(inviteCode)}`);
      setMeta(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : '无法加载邀请信息，链接可能已失效');
    } finally {
      setMetaLoading(false);
    }
  }, [inviteCode, isLiveMode]);

  useEffect(() => {
    void loadInviteMeta();
  }, [loadInviteMeta]);

  const handleCopySecret = async () => {
    if (!setupSecret) return;
    try {
      await navigator.clipboard.writeText(setupSecret);
      setCopiedSecret(true);
      setTimeout(() => setCopiedSecret(false), 1800);
    } catch {
      setCopiedSecret(false);
    }
  };

  // Step 1 for long-term invite: verify initial 6-digit passcode to get personal 2FA secret/QR
  const handleInit2FASetup = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!/^\d{6}$/.test(passcode.trim())) {
      setError('请输入邮件中收到的 6 位初始激活码');
      return;
    }
    setError('');
    setLoading(true);
    try {
      const res = await apiFetch<{ secret: string; otpauth_uri: string }>(
        `/api/public/invites/${encodeURIComponent(inviteCode)}/setup-2fa`,
        {
          method: 'POST',
          body: JSON.stringify({ passcode: passcode.trim() }),
        },
      );
      setSetupSecret(res.secret);
      setSetupUri(res.otpauth_uri);
    } catch (err) {
      setError(err instanceof Error ? err.message : '校验初始激活码失败');
    } finally {
      setLoading(false);
    }
  };

  // Step 2 for long-term invite: verify first 6-digit 2FA code to bind & immediately allow current IP
  const handleConfirm2FA = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!/^\d{6}$/.test(totpCode.trim())) {
      setError('请输入身份验证器生成的 6 位 2FA 动态口令');
      return;
    }
    setError('');
    setLoading(true);
    try {
      const res = await apiFetch<{
        client_ip?: string;
        services?: string;
        expires_at?: string;
      }>(`/api/public/invites/${encodeURIComponent(inviteCode)}/confirm-2fa`, {
        method: 'POST',
        body: JSON.stringify({
          passcode: passcode.trim(),
          totp_code: totpCode.trim(),
          grant_current_ip: true,
        }),
      });
      setTotpCode('');
      setSetupSecret('');
      setSetupUri('');
      if (res.client_ip) {
        setResult({
          clientIp: res.client_ip,
          services: res.services || meta?.services_label || '',
          expiresAt: res.expires_at ? new Date(res.expires_at).toLocaleString('zh-CN', { hour12: false }) : '',
          inviteType: 'long_term',
        });
      }
      await loadInviteMeta();
    } catch (err) {
      setError(err instanceof Error ? err.message : '2FA 绑定校验失败');
    } finally {
      setLoading(false);
    }
  };

  // Redeem for one-time (passcode) or long-term (2FA + optional revoke previous IP)
  const handleRedeem = async (e: React.FormEvent) => {
    e.preventDefault();
    const isLongTerm = meta?.invite_type === 'long_term';
    const codeInput = isLongTerm ? totpCode.trim() : passcode.trim();
    if (!/^\d{6}$/.test(codeInput)) {
      setError(isLongTerm ? '请输入您手机身份验证器的 6 位 2FA 动态口令' : '请输入 6 位数字核销口令');
      return;
    }
    setError('');
    setLoading(true);
    try {
      if (isLiveMode) {
        const res = await apiFetch<{
          client_ip: string;
          services: string;
          expires_at: string;
          invite_type?: 'one_time' | 'long_term';
        }>(`/api/public/invites/${encodeURIComponent(inviteCode)}/redeem`, {
          method: 'POST',
          body: JSON.stringify(
            isLongTerm
              ? {
                  totp_code: codeInput,
                  revoke_previous: revokePrevious,
                  revoke_grant_ids: selectedRevokeIds,
                }
              : { passcode: codeInput },
          ),
        });
        setTotpCode('');
        setSelectedRevokeIds([]);
        setResult({
          clientIp: res.client_ip,
          services: res.services,
          expiresAt: new Date(res.expires_at).toLocaleString('zh-CN', { hour12: false }),
          inviteType: res.invite_type || (isLongTerm ? 'long_term' : 'one_time'),
        });
        await loadInviteMeta();
      } else {
        setResult({
          clientIp: '183.14.205.77',
          services: 'GIT / JENKINS',
          expiresAt: new Date(Date.now() + 4 * 3600 * 1000).toLocaleString('zh-CN', { hour12: false }),
          inviteType: isLongTerm ? 'long_term' : 'one_time',
        });
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : '核销失败，请检查链接状态或动态口令');
    } finally {
      setLoading(false);
    }
  };

  const toggleRevokeId = (id: number) => {
    setSelectedRevokeIds((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  };

  const isLongTerm = meta?.invite_type === 'long_term';
  const isInvalid = meta && (meta.status === 'revoked' || meta.expired || (!isLongTerm && meta.status === 'used'));

  return (
    <div className="flex min-h-screen w-full items-center justify-center bg-slate-100/70 p-4 dark:bg-slate-950">
      <div className="ops-card w-full max-w-[480px] overflow-hidden rounded-2xl border border-slate-200/90 shadow-xl dark:border-slate-800">
        {/* Branded Header */}
        <div className="bg-gradient-to-br from-slate-900 via-[#12264a] to-indigo-900 px-6 py-5 text-white">
          <div className="flex items-center justify-between gap-3">
            <div className="flex items-center gap-3">
              <span className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-white/10 ring-1 ring-white/20">
                <Shield className="h-5 w-5 text-sky-300" />
              </span>
              <div>
                <h1 className="text-base font-bold tracking-tight">{siteName} · 自助访问授权</h1>
                <p className="text-xs text-slate-300">
                  {isLongTerm ? '长期多 IP 个人零信任通道（2FA 验证）' : '一次性零信任门禁放行通道'}
                </p>
              </div>
            </div>
            {meta && (
              <span
                className={`rounded-full px-2.5 py-1 text-[11px] font-semibold ${
                  isLongTerm
                    ? 'bg-sky-400/20 text-sky-200 ring-1 ring-sky-300/30'
                    : 'bg-amber-400/20 text-amber-200 ring-1 ring-amber-300/30'
                }`}
              >
                {isLongTerm ? '长期多 IP' : '一次性'}
              </span>
            )}
          </div>
        </div>

        <div className="p-6">
          {metaLoading ? (
            <div className="flex items-center justify-center gap-2 py-10 text-xs text-slate-500">
              <RefreshCw className="h-4 w-4 animate-spin text-sky-500" />
              正在加载授权通道信息...
            </div>
          ) : !meta ? (
            <div className="space-y-4 py-4 text-center">
              <p className="text-xs text-rose-600 dark:text-rose-400">{error || '邀请链接无效或已过期'}</p>
              <button
                type="button"
                onClick={onExitToLogin}
                className="text-xs text-sky-600 hover:underline dark:text-cyan-400"
              >
                返回控制台登录页
              </button>
            </div>
          ) : (
            <div className="space-y-5">
              {/* Summary Info Card */}
              <div className="grid grid-cols-2 gap-2.5 rounded-xl border border-slate-200 bg-slate-50/90 p-3.5 text-xs dark:border-slate-800 dark:bg-slate-900/70">
                <div>
                  <div className="text-[11px] text-slate-400">受邀人</div>
                  <div className="mt-0.5 font-semibold text-slate-900 dark:text-white">{meta.invitee_name}</div>
                </div>
                <div>
                  <div className="text-[11px] text-slate-400">当前检测公网 IP</div>
                  <div className="mt-0.5 inline-flex items-center gap-1 font-mono font-semibold text-sky-700 dark:text-cyan-300">
                    <Globe className="h-3 w-3" />
                    {meta.client_ip || '自动识别'}
                  </div>
                </div>
                <div>
                  <div className="text-[11px] text-slate-400">授权服务器</div>
                  <div className="mt-0.5 inline-flex items-center gap-1 font-medium text-slate-800 dark:text-slate-200">
                    <Server className="h-3 w-3 text-slate-400" />
                    {meta.node_scope_label}
                  </div>
                </div>
                <div>
                  <div className="text-[11px] text-slate-400">允许服务 · 单次时长</div>
                  <div className="mt-0.5 font-medium text-slate-800 dark:text-slate-200">
                    {meta.services_label} · {meta.duration_label}
                  </div>
                </div>
              </div>

              {/* Success Result Banner */}
              {result && (
                <div className="space-y-2.5 rounded-xl border border-emerald-500/30 bg-emerald-500/10 p-4 text-xs">
                  <div className="flex items-center gap-2 font-semibold text-emerald-700 dark:text-emerald-300">
                    <CheckCircle2 className="h-4 w-4 shrink-0" />
                    放行成功！公网 IP {result.clientIp} 已下发至零信任门禁。
                  </div>
                  <div className="flex flex-wrap justify-between gap-2 text-[11px] text-emerald-800/80 dark:text-emerald-200/80">
                    <span>允许服务：{result.services.toUpperCase()}</span>
                    <span>自动回收：{result.expiresAt}</span>
                  </div>
                  {result.inviteType === 'one_time' ? (
                    <p className="text-[11px] text-slate-500 dark:text-slate-400">
                      此一次性链接已自动失效，您现在可以直接访问对应的内部服务。
                    </p>
                  ) : (
                    <p className="text-[11px] text-slate-600 dark:text-slate-300">
                      请收藏本页面链接：下次更换网络或公网 IP 变动时，随时打开本页输入您的 6 位 2FA 动态口令即可放行新 IP。
                    </p>
                  )}
                </div>
              )}

              {isInvalid ? (
                <div className="rounded-xl border border-rose-500/30 bg-rose-500/10 p-4 text-center text-xs text-rose-600 dark:text-rose-300">
                  {meta.status === 'revoked'
                    ? '该授权通道已被管理员作废。'
                    : meta.expired
                      ? '该授权通道已超过有效期。'
                      : '该一次性邀请链接已被核销使用。'}
                </div>
              ) : isLongTerm && !meta.totp_enabled ? (
                /* Long-term invite: First-time personal 2FA binding flow */
                !setupSecret ? (
                  <form onSubmit={handleInit2FASetup} className="space-y-4">
                    <div className="rounded-xl border border-sky-500/25 bg-sky-500/5 p-3.5 text-xs leading-relaxed text-slate-600 dark:text-slate-300">
                      <div className="flex items-center gap-1.5 font-semibold text-sky-700 dark:text-cyan-300">
                        <Smartphone className="h-3.5 w-3.5" />
                        首次使用需绑定您的个人 2FA 验证器
                      </div>
                      <p className="mt-1">
                        绑定后，您今后在任何网络环境下均可通过手机身份验证器（Google / Microsoft Authenticator 等）自助获取新 IP 放行授权。
                      </p>
                    </div>
                    <div>
                      <label className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300">
                        第 1 步：输入管理员发给您的 6 位初始激活码
                      </label>
                      <div className="relative">
                        <KeyRound className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" />
                        <input
                          value={passcode}
                          onChange={(e) => setPasscode(e.target.value.replace(/\D/g, '').slice(0, 6))}
                          placeholder="6 位数字初始激活码"
                          autoFocus
                          className="w-full rounded-lg border border-slate-300 bg-white py-2.5 pl-10 pr-4 font-mono text-base tracking-[0.2em] text-slate-900 outline-none placeholder:font-sans placeholder:text-xs placeholder:tracking-normal focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                        />
                      </div>
                    </div>
                    {error && <p className="text-xs text-rose-600 dark:text-rose-400">{error}</p>}
                    <button
                      type="submit"
                      disabled={loading}
                      className="btn-primary flex w-full items-center justify-center gap-2 rounded-lg py-2.5 text-xs font-semibold disabled:opacity-60"
                    >
                      <Smartphone className="h-4 w-4" />
                      {loading ? '正在验证...' : '验证激活码并生成个人 2FA 二维码'}
                    </button>
                  </form>
                ) : (
                  <form onSubmit={handleConfirm2FA} className="space-y-4">
                    <div className="rounded-xl border border-slate-200 bg-slate-50 p-4 text-center dark:border-slate-800 dark:bg-slate-900/70">
                      <div className="text-xs font-semibold text-slate-800 dark:text-white">
                        第 2 步：使用手机身份验证器扫描下方二维码
                      </div>
                      <div className="mt-3 flex justify-center">
                        <img
                          src={`https://api.qrserver.com/v1/create-qr-code/?size=168x168&data=${encodeURIComponent(setupUri)}`}
                          alt="2FA QR Code"
                          className="h-42 w-42 rounded-lg border border-slate-200 bg-white p-1.5"
                        />
                      </div>
                      <div className="mt-3 flex items-center justify-between gap-2 rounded-lg bg-slate-200/70 px-2.5 py-1.5 dark:bg-slate-800/90">
                        <code
                          title={setupSecret}
                          className="min-w-0 flex-1 truncate text-left font-mono text-[10px] tracking-tight text-slate-800 dark:text-cyan-300"
                        >
                          {setupSecret}
                        </code>
                        <button
                          type="button"
                          onClick={handleCopySecret}
                          className="inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded-md border border-slate-300 bg-white px-2 py-1 text-[10px] font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"
                        >
                          {copiedSecret ? <Check className="h-3 w-3 shrink-0 text-emerald-500" /> : <Copy className="h-3 w-3 shrink-0" />}
                          {copiedSecret ? '已复制' : '复制密钥'}
                        </button>
                      </div>
                    </div>

                    <div>
                      <label className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300">
                        输入身份验证器当前显示的 6 位动态口令完成绑定并放行
                      </label>
                      <input
                        value={totpCode}
                        onChange={(e) => setTotpCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
                        placeholder="6 位 2FA 动态口令"
                        autoFocus
                        className="w-full rounded-lg border border-slate-300 bg-white px-4 py-2.5 text-center font-mono text-lg tracking-[0.3em] text-slate-900 outline-none placeholder:font-sans placeholder:text-xs placeholder:tracking-normal focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                      />
                    </div>
                    {error && <p className="text-xs text-rose-600 dark:text-rose-400">{error}</p>}
                    <button
                      type="submit"
                      disabled={loading}
                      className="btn-primary flex w-full items-center justify-center gap-2 rounded-lg py-2.5 text-xs font-semibold disabled:opacity-60"
                    >
                      <ShieldCheck className="h-4 w-4" />
                      {loading ? '正在绑定并下发策略...' : '完成 2FA 绑定并放行当前 IP'}
                    </button>
                  </form>
                )
              ) : isLongTerm && meta.totp_enabled ? (
                /* Long-term invite: Bound 2FA — reusable multi-IP switch with optional previous IP revocation */
                <form onSubmit={handleRedeem} className="space-y-4">
                  {meta.active_grants.length > 0 && (
                    <div className="space-y-2 rounded-xl border border-slate-200 bg-slate-50/80 p-3.5 text-xs dark:border-slate-800 dark:bg-slate-900/60">
                      <div className="flex items-center justify-between">
                        <span className="font-semibold text-slate-800 dark:text-slate-200">
                          您当前生效中的 IP 凭据 ({meta.active_grants.length})
                        </span>
                        <span className="text-[11px] text-slate-400">可勾选放行新 IP 时顺带撤销</span>
                      </div>
                      <div className="space-y-1.5">
                        {meta.active_grants.map((g) => (
                          <label
                            key={g.id}
                            className="flex cursor-pointer items-center justify-between rounded-lg border border-slate-200/80 bg-white px-2.5 py-2 dark:border-slate-800 dark:bg-slate-950/70"
                          >
                            <div className="flex items-center gap-2">
                              <input
                                type="checkbox"
                                checked={selectedRevokeIds.includes(g.id) || (revokePrevious && Boolean(g.is_last))}
                                onChange={() => {
                                  if (g.is_last && revokePrevious) {
                                    setRevokePrevious(false);
                                  } else {
                                    toggleRevokeId(g.id);
                                  }
                                }}
                                className="h-3.5 w-3.5 accent-rose-500"
                              />
                              <span className="font-mono font-semibold text-slate-800 dark:text-cyan-300">
                                {g.ip_address}
                              </span>
                              {g.is_last && (
                                <span className="rounded bg-amber-500/15 px-1.5 py-0.5 text-[10px] font-medium text-amber-700 dark:text-amber-300">
                                  上次放行
                                </span>
                              )}
                            </div>
                            <span className="inline-flex items-center gap-1 text-[10px] text-slate-400">
                              <Trash2 className="h-3 w-3 text-rose-400" />
                              撤销
                            </span>
                          </label>
                        ))}
                      </div>
                      <label className="flex cursor-pointer items-center gap-2 pt-1 text-[11px] text-slate-600 dark:text-slate-300">
                        <input
                          type="checkbox"
                          checked={revokePrevious}
                          onChange={(e) => setRevokePrevious(e.target.checked)}
                          className="h-3.5 w-3.5 accent-sky-600"
                        />
                        放行本次新 IP 时，自动撤销上一次放行的旧 IP（取消勾选则多 IP 同时生效）
                      </label>
                    </div>
                  )}

                  <div>
                    <label className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300">
                      输入您的 6 位 2FA 动态口令获取当前 IP 放行授权
                    </label>
                    <input
                      value={totpCode}
                      onChange={(e) => setTotpCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
                      placeholder="6 位 2FA 动态口令"
                      autoFocus
                      className="w-full rounded-lg border border-slate-300 bg-white px-4 py-2.5 text-center font-mono text-lg tracking-[0.3em] text-slate-900 outline-none placeholder:font-sans placeholder:text-xs placeholder:tracking-normal focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                    />
                  </div>
                  {error && <p className="text-xs text-rose-600 dark:text-rose-400">{error}</p>}
                  <button
                    type="submit"
                    disabled={loading}
                    className="btn-primary flex w-full items-center justify-center gap-2 rounded-lg py-2.5 text-xs font-semibold disabled:opacity-60"
                  >
                    <ShieldCheck className="h-4 w-4" />
                    {loading ? '正在校验 2FA 并下发防火墙策略...' : `校验 2FA 并放行当前 IP (${meta.client_ip})`}
                  </button>
                </form>
              ) : !result ? (
                /* One-time invite redeem form */
                <form onSubmit={handleRedeem} className="space-y-4">
                  <div>
                    <label className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300">
                      请输入邮件或消息中的 6 位核销口令
                    </label>
                    <div className="relative">
                      <KeyRound className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" />
                      <input
                        value={passcode}
                        onChange={(e) => setPasscode(e.target.value.replace(/\D/g, '').slice(0, 6))}
                        placeholder="6 位数字核销口令"
                        autoFocus
                        className="w-full rounded-lg border border-slate-300 bg-white py-2.5 pl-10 pr-4 font-mono text-base tracking-[0.2em] text-slate-900 outline-none placeholder:font-sans placeholder:text-xs placeholder:tracking-normal focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                      />
                    </div>
                  </div>
                  {error && <p className="text-xs text-rose-600 dark:text-rose-400">{error}</p>}
                  <button
                    type="submit"
                    disabled={loading}
                    className="btn-primary flex w-full items-center justify-center gap-2 rounded-lg py-2.5 text-xs font-semibold disabled:opacity-60"
                  >
                    <ShieldCheck className="h-4 w-4" />
                    {loading ? '正在核销并下发防火墙策略...' : '核销并放行我当前 IP'}
                  </button>
                </form>
              ) : null}

              <div className="border-t border-slate-200/80 pt-3 text-center dark:border-slate-800">
                <button
                  type="button"
                  onClick={onExitToLogin}
                  className="text-[11px] text-slate-400 hover:text-sky-600 dark:hover:text-cyan-300"
                >
                  返回管理员登录页
                </button>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
