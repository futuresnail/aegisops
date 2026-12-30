import React, { useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Globe,
  Lock,
  ShieldAlert,
  X,
} from 'lucide-react';
import { DomainSSLOnboardingStatus, dismissDomainSSLOnboarding } from '../lib/apiClient';

interface DomainSSLOnboardingModalProps {
  status: DomainSSLOnboardingStatus;
  onRemindLater: () => void;
  onDismissedForever: () => void;
  onGoToDomains: () => void;
  onGoToTLSSettings: () => void;
}

export const DomainSSLOnboardingModal: React.FC<DomainSSLOnboardingModalProps> = ({
  status,
  onRemindLater,
  onDismissedForever,
  onGoToDomains,
  onGoToTLSSettings,
}) => {
  const [confirmingIgnore, setConfirmingIgnore] = useState(false);
  const [savingIgnore, setSavingIgnore] = useState(false);
  const [ignoreError, setIgnoreError] = useState<string | null>(null);

  const handleConfirmIgnoreForever = async () => {
    setSavingIgnore(true);
    setIgnoreError(null);
    try {
      const result = await dismissDomainSSLOnboarding();
      if (result?.dismissed !== true) throw new Error('未能确认保存结果，请重试');
      onDismissedForever();
    } catch (err) {
      setIgnoreError(err instanceof Error ? err.message : '保存永久忽略状态失败，请重试');
    } finally {
      setSavingIgnore(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/70 p-3 backdrop-blur-sm sm:p-4"
      role="dialog"
      aria-modal="true"
      aria-label="域名解析与 SSL 证书引导"
    >
      <div className="ops-card max-h-[90vh] w-full max-w-lg overflow-y-auto rounded-[10px] p-5 sm:p-6">
        {/* Header */}
        <div className="flex items-start justify-between gap-3 border-b border-slate-200 pb-3.5 dark:border-slate-800">
          <div className="flex items-center gap-2.5">
            <span className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-sky-500/15 text-sky-600 dark:bg-cyan-500/15 dark:text-cyan-400">
              <Lock className="h-4 w-4" />
            </span>
            <div>
              <h3 className="text-sm font-semibold text-slate-900 dark:text-white sm:text-base">
                {confirmingIgnore ? '确认永久忽略此引导？' : '完成域名解析与可信 SSL 绑定'}
              </h3>
              <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                {confirmingIgnore
                  ? '永久忽略按当前账号保存，不影响其他账号'
                  : '建议为控制台绑定正式域名与受信任 HTTPS/WSS 证书'}
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onRemindLater}
            disabled={savingIgnore}
            aria-label="关闭"
            className="rounded-lg p-1 text-slate-400 hover:bg-slate-100 hover:text-slate-700 dark:hover:bg-slate-800 dark:hover:text-white"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Secondary Confirmation View */}
        {confirmingIgnore ? (
          <div className="mt-4 space-y-4 text-xs">
            <div className="flex items-start gap-2.5 rounded-lg border border-amber-500/35 bg-amber-500/10 p-3.5 text-amber-800 dark:text-amber-200">
              <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" />
              <div className="leading-relaxed">
                确认后，<strong>当前账号</strong>在任何设备登录时都不再显示此引导。其他账号和安全告警不受影响。管理员仍可在「系统设置 → SSL 证书管理」中配置证书。
              </div>
            </div>

            {ignoreError && (
              <div className="flex items-center gap-2 rounded-lg border border-rose-500/35 bg-rose-500/10 px-3 py-2 text-rose-700 dark:text-rose-300">
                <AlertTriangle className="h-4 w-4 shrink-0" />
                <span>{ignoreError}</span>
              </div>
            )}

            <div className="flex flex-wrap justify-end gap-2 pt-1">
              <button
                type="button"
                disabled={savingIgnore}
                onClick={() => {
                  setConfirmingIgnore(false);
                  setIgnoreError(null);
                }}
                className="rounded-lg border border-slate-300 px-4 py-2 text-xs text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
              >
                取消
              </button>
              <button
                type="button"
                disabled={savingIgnore}
                onClick={() => void handleConfirmIgnoreForever()}
                className="rounded-lg bg-rose-600 px-4 py-2 text-xs font-semibold text-white hover:bg-rose-500 disabled:opacity-50"
              >
                {savingIgnore ? '保存中...' : ignoreError ? '重试保存永久忽略' : '确认永久忽略'}
              </button>
            </div>
          </div>
        ) : (
          <div className="mt-4 space-y-3.5 text-xs">
            {/* Step 1: Domain & DNS */}
            <div className="rounded-lg border border-slate-200 bg-slate-50/90 p-3.5 dark:border-slate-800 dark:bg-slate-900/60">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2 font-semibold text-slate-900 dark:text-white">
                  <Globe className="h-4 w-4 text-sky-600 dark:text-cyan-400" />
                  <span>步骤 1：将正式域名解析到本机</span>
                </div>
                {status.has_domain ? (
                  <span className="inline-flex items-center gap-1 rounded-full bg-emerald-500/15 px-2 py-0.5 text-[11px] font-medium text-emerald-700 dark:text-emerald-300">
                    <CheckCircle2 className="h-3 w-3" />
                    已配置域名
                  </span>
                ) : (
                  <span className="rounded-full bg-amber-500/15 px-2 py-0.5 text-[11px] font-medium text-amber-700 dark:text-amber-300">
                    待配置
                  </span>
                )}
              </div>
              <p className="mt-1.5 leading-relaxed text-slate-600 dark:text-slate-300">
                中心端地址：<code className="break-all font-mono font-semibold">{status.current_host || '未设置'}</code>。
                {!status.has_domain
                  ? ' 请在域名服务商处添加 A/AAAA 记录指向中心端服务器公网 IP，并在 deploy/.env 更新 OPS_PUBLIC_URL。'
                  : status.dns_status === 'managed_synced'
                    ? ' 域名已纳入受管域名同步列表，可直接进入步骤 2 绑定可信 SSL 证书。'
                    : ' 已配置域名但当前无法自动核实公网 DNS 解析是否生效，请在域名控制台确认解析指向本机（系统不会擅自修改 DNS）。'}
              </p>
            </div>

            {/* Step 2: Trusted SSL */}
            <div className="rounded-lg border border-slate-200 bg-slate-50/90 p-3.5 dark:border-slate-800 dark:bg-slate-900/60">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2 font-semibold text-slate-900 dark:text-white">
                  <Lock className="h-4 w-4 text-indigo-500 dark:text-indigo-400" />
                  <span>步骤 2：绑定受信任 SSL 证书</span>
                </div>
                <span className="rounded-full bg-amber-500/15 px-2 py-0.5 text-[11px] font-medium text-amber-700 dark:text-amber-300">
                  {status.has_trusted_ssl ? '已绑定' : status.tls_mode === 'self_signed' ? '自签证书' : '待核验'}
                </span>
              </div>
              <p className="mt-1.5 leading-relaxed text-slate-600 dark:text-slate-300">
                支持上传 CA 完整 PEM 证书链或通过阿里云 DNS / 腾讯 DNSPod / Cloudflare 自动申请 Let&apos;s Encrypt 证书并平滑重载 Nginx。
              </p>
            </div>

            {!status.is_admin && (
              <div className="rounded-lg border border-sky-500/30 bg-sky-500/10 p-3 text-sky-800 dark:text-cyan-200">
                当前账号为非管理员角色，无权修改中心端域名与 SSL 证书；请联系系统管理员完成上述配置。
              </div>
            )}

            {/* Action Buttons */}
            <div className="flex flex-col-reverse gap-2 border-t border-slate-200 pt-3.5 dark:border-slate-800 sm:flex-row sm:items-center sm:justify-between">
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={() => setConfirmingIgnore(true)}
                  className="rounded-lg px-2.5 py-1.5 text-xs text-slate-500 hover:bg-slate-100 hover:text-slate-800 dark:text-slate-400 dark:hover:bg-slate-800 dark:hover:text-slate-200"
                >
                  永久忽略
                </button>
                <button
                  type="button"
                  onClick={onRemindLater}
                  className="rounded-lg border border-slate-300 px-3 py-1.5 text-xs text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
                >
                  稍后提醒
                </button>
              </div>

              {status.is_admin && (
                <div className="flex flex-wrap items-center gap-2">
                  {!status.has_domain && (
                    <button
                      type="button"
                      onClick={onGoToDomains}
                      className="rounded-lg border border-sky-500/35 bg-sky-500/10 px-3 py-1.5 text-xs font-medium text-sky-700 hover:bg-sky-500/20 dark:text-cyan-300"
                    >
                      域名管理
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={onGoToTLSSettings}
                    className="btn-primary inline-flex items-center gap-1.5 rounded-lg px-3.5 py-1.5 text-xs font-semibold"
                  >
                    {status.has_domain ? '直接前往 SSL 设置' : '前往 SSL 证书管理'}
                    <ArrowRight className="h-3.5 w-3.5" />
                  </button>
                </div>
              )}
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
