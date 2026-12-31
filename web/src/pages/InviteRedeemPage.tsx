import React, { useState } from 'react';
import { CheckCircle2, KeyRound, Shield, ShieldCheck } from 'lucide-react';
import { apiFetch } from '../lib/apiClient';

interface InviteRedeemPageProps {
  inviteCode: string;
  siteName?: string;
  isLiveMode: boolean;
  onExitToLogin: () => void;
}

export const InviteRedeemPage: React.FC<InviteRedeemPageProps> = ({
  inviteCode,
  siteName = '海滩云卫',
  isLiveMode,
  onExitToLogin,
}) => {
  const [passcode, setPasscode] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState<{
    clientIp: string;
    services: string;
    expiresAt: string;
  } | null>(null);

  const handleRedeem = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!/^\d{6}$/.test(passcode.trim())) {
      setError('请输入邮件中收到的 6 位数字核销口令');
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
        }>(`/api/public/invites/${encodeURIComponent(inviteCode)}/redeem`, {
          method: 'POST',
          body: JSON.stringify({ passcode: passcode.trim() }),
        });
        setResult({
          clientIp: res.client_ip,
          services: res.services,
          expiresAt: new Date(res.expires_at).toLocaleString('zh-CN', { hour12: false }),
        });
      } else {
        setResult({
          clientIp: '183.14.205.77 (演示识别 IP)',
          services: 'GIT / JENKINS',
          expiresAt: new Date(Date.now() + 4 * 3600 * 1000).toLocaleString('zh-CN', { hour12: false }),
        });
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : '核销失败，请检查邀请链接是否已过期或口令有误');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="flex min-h-screen w-full items-center justify-center p-4">
      <div className="ops-card w-full max-w-[420px] rounded-[10px] p-6 md:p-7">
        <div className="flex items-center gap-3 border-b border-slate-200 pb-4 dark:border-slate-800">
          <span className="flex h-10 w-10 shrink-0 items-center justify-center rounded-lg bg-gradient-to-br from-sky-500 to-indigo-600 text-white shadow">
            <Shield className="h-5 w-5" />
          </span>
          <div>
            <h1 className="text-base font-bold text-slate-900 dark:text-white">{siteName} · 自助访问授权核销</h1>
            <p className="text-xs text-slate-500 dark:text-slate-400">一次性零信任门禁放行通道</p>
          </div>
        </div>

        {result ? (
          <div className="mt-5 space-y-4">
            <div className="flex items-center gap-2 rounded-lg border border-emerald-500/30 bg-emerald-500/10 p-3.5 text-xs font-medium text-emerald-700 dark:text-emerald-300">
              <CheckCircle2 className="h-4 w-4 shrink-0" />
              核销成功！您当前网络的公网 IP 已自动放行生效。
            </div>
            <div className="space-y-2 rounded-lg bg-slate-50 p-4 text-xs dark:bg-slate-900/70">
              <div className="flex justify-between">
                <span className="text-slate-500">已放行公网 IP</span>
                <span className="font-mono font-semibold text-sky-700 dark:text-cyan-300">{result.clientIp}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-slate-500">允许访问服务</span>
                <span className="font-mono font-semibold uppercase text-slate-800 dark:text-slate-200">
                  {result.services}
                </span>
              </div>
              <div className="flex justify-between">
                <span className="text-slate-500">自动回收时间</span>
                <span className="font-mono text-slate-700 dark:text-slate-300">{result.expiresAt}</span>
              </div>
            </div>
            <p className="text-[11px] leading-relaxed text-slate-500 dark:text-slate-400">
              此邀请链接已自动失效。您现在可以直接访问对应的内部服务，无需登录运维控制台。
            </p>
          </div>
        ) : (
          <form onSubmit={handleRedeem} className="mt-5 space-y-4">
            <div className="rounded-lg bg-slate-50 px-3.5 py-2.5 text-xs text-slate-600 dark:bg-slate-900/70 dark:text-slate-300">
              邀请凭证：<span className="font-mono font-semibold text-slate-900 dark:text-cyan-300">{inviteCode}</span>
            </div>

            <div>
              <label className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300">
                请输入邮件中的 6 位核销口令
              </label>
              <div className="relative">
                <KeyRound className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" />
                <input
                  value={passcode}
                  onChange={(e) => setPasscode(e.target.value.replace(/\D/g, '').slice(0, 6))}
                  placeholder="6 位数字口令"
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

            <div className="pt-1 text-center">
              <button
                type="button"
                onClick={onExitToLogin}
                className="text-[11px] text-slate-400 hover:text-sky-600 dark:hover:text-cyan-300"
              >
                返回管理员登录页
              </button>
            </div>
          </form>
        )}
      </div>
    </div>
  );
};
