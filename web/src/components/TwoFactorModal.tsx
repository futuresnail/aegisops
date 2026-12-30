import React, { useEffect, useState } from 'react';
import {
  Check,
  CheckCircle2,
  Copy,
  KeyRound,
  Lock,
  ShieldCheck,
  Smartphone,
  X,
} from 'lucide-react';
import {
  changeAdminPassword,
  disableTOTP,
  enableTOTP,
  prepareTOTP,
  sendTOTPVerifyCode,
} from '../lib/apiClient';

interface TwoFactorModalProps {
  open: boolean;
  isLiveMode?: boolean;
  totpEnabled: boolean;
  requireTotpForGrant: boolean;
  loginOtpChannel: 'sms' | 'email';
  onChangeLoginOtpChannel: (ch: 'sms' | 'email') => void;
  onClose: () => void;
  onEnableTotp: () => void;
  onDisableTotp: () => void;
  onToggleRequireForGrant: (val: boolean) => void;
  onPasswordChanged?: () => void;
}

export const TwoFactorModal: React.FC<TwoFactorModalProps> = ({
  open,
  isLiveMode = false,
  totpEnabled,
  requireTotpForGrant,
  loginOtpChannel,
  onChangeLoginOtpChannel,
  onClose,
  onEnableTotp,
  onDisableTotp,
  onToggleRequireForGrant,
  onPasswordChanged,
}) => {
  const [code, setCode] = useState('');
  const [deliveryCode, setDeliveryCode] = useState('');
  const [deliverySentHint, setDeliverySentHint] = useState('');
  const [sendingDelivery, setSendingDelivery] = useState(false);
  const [secret, setSecret] = useState('');
  const [recoveryCode, setRecoveryCode] = useState('');
  const [unbindPassword, setUnbindPassword] = useState('');
  const [unbindCode, setUnbindCode] = useState('');
  const [unbindRecovery, setUnbindRecovery] = useState('');

  const [oldPass, setOldPass] = useState('');
  const [newPass, setNewPass] = useState('');
  const [passTotp, setPassTotp] = useState('');

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [okMsg, setOkMsg] = useState('');
  const [copiedSecret, setCopiedSecret] = useState(false);

  useEffect(() => {
    if (!open) return;
    setError('');
    setOkMsg('');
    setRecoveryCode('');
    if (isLiveMode && !totpEnabled) {
      void prepareTOTP()
        .then((res) => {
          if (res.secret) setSecret(res.secret);
        })
        .catch((err) => setError(err instanceof Error ? err.message : '获取 2FA 密钥失败'));
    }
  }, [open, isLiveMode, totpEnabled]);

  if (!open) return null;

  const handleCopySecret = async () => {
    if (!secret) return;
    try {
      await navigator.clipboard.writeText(secret);
      setCopiedSecret(true);
      setTimeout(() => setCopiedSecret(false), 1800);
    } catch {
      setCopiedSecret(false);
    }
  };

  const handleSendDeliveryVerify = async () => {
    if (!isLiveMode || sendingDelivery) return;
    setError('');
    setOkMsg('');
    setSendingDelivery(true);
    try {
      const res = await sendTOTPVerifyCode();
      setDeliverySentHint(`已通过 ${res.channel === 'email' ? '邮箱' : '短信'} 发送至 ${res.target}，请查收并填写 6 位码`);
    } catch (err) {
      setError(err instanceof Error ? err.message : '发送通道验证码失败');
    } finally {
      setSendingDelivery(false);
    }
  };

  const handleBind = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!/^\d{6}$/.test(code.trim())) {
      setError('请输入身份验证器生成的 6 位数字动态验证码');
      return;
    }
    setError('');
    setOkMsg('');
    if (!isLiveMode) {
      setCode('');
      onEnableTotp();
      setOkMsg('演示模式已模拟开启 2FA（真实校验需连接后端）');
      return;
    }
    if (!/^\d{6}$/.test(deliveryCode.trim())) {
      setError('请先点击「发送收码验证」并输入当前短信/邮箱通道收到的 6 位验证码');
      return;
    }
    setBusy(true);
    try {
      const res = await enableTOTP(code.trim(), deliveryCode.trim());
      setCode('');
      setDeliveryCode('');
      setDeliverySentHint('');
      if (res.recovery_code) setRecoveryCode(res.recovery_code);
      onEnableTotp();
      setOkMsg('已通过服务端校验并正式绑定 TOTP 2FA，请妥善保存下方一次性恢复码！');
    } catch (err) {
      setError(err instanceof Error ? err.message : '绑定 2FA 失败');
    } finally {
      setBusy(false);
    }
  };

  const handleUnbind = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setOkMsg('');
    if (!isLiveMode) {
      onDisableTotp();
      return;
    }
    if (!unbindPassword || (!unbindCode.trim() && !unbindRecovery.trim())) {
      setError('受保护解绑必须输入当前密码，并提供 6 位动态口令或一次性恢复码');
      return;
    }
    setBusy(true);
    try {
      await disableTOTP({
        password: unbindPassword,
        code: unbindCode.trim(),
        recovery_code: unbindRecovery.trim(),
      });
      setUnbindPassword('');
      setUnbindCode('');
      setUnbindRecovery('');
      onDisableTotp();
      setOkMsg('已通过密码与二次校验完成受保护解绑，密钥已轮换。');
    } catch (err) {
      setError(err instanceof Error ? err.message : '解绑 2FA 失败');
    } finally {
      setBusy(false);
    }
  };

  const handleChangePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setOkMsg('');
    if (newPass.length < 8) {
      setError('新密码长度不得少于 8 位');
      return;
    }
    if (!isLiveMode) {
      setOkMsg('演示模式无法持久化密码修改');
      return;
    }
    setBusy(true);
    try {
      await changeAdminPassword({
        old_password: oldPass,
        new_password: newPass,
        totp_code: passTotp.trim(),
      });
      setOldPass('');
      setNewPass('');
      setPassTotp('');
      setOkMsg('密码修改成功，旧会话已全部失效，请使用新密码重新登录。');
      if (onPasswordChanged) {
        setTimeout(() => onPasswordChanged(), 900);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : '修改密码失败');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/70 p-4 backdrop-blur-sm">
      <div className="ops-card max-h-[90vh] w-full max-w-[560px] overflow-y-auto rounded-[10px] p-6">
        <div className="flex items-center justify-between border-b border-slate-200 pb-3.5 dark:border-slate-800">
          <div className="flex items-center gap-2.5">
            <span className="flex h-9 w-9 items-center justify-center rounded-lg bg-sky-500/15 text-sky-600 dark:bg-cyan-500/15 dark:text-cyan-400">
              <Smartphone className="h-4 w-4" />
            </span>
            <div>
              <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
                账号安全中心（真实 TOTP 2FA 与密码修改）
              </h3>
              <p className="text-[11px] text-slate-500 dark:text-slate-400">
                所有绑定、受保护解绑、改密与会话失效均由后端严格校验并脱敏审计
              </p>
            </div>
          </div>
          <button
            onClick={onClose}
            className="rounded-lg p-1 text-slate-400 hover:bg-slate-100 hover:text-slate-700 dark:hover:bg-slate-800 dark:hover:text-white"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="mt-4 space-y-5 text-xs">
          {error && (
            <div className="rounded-lg border border-rose-500/35 bg-rose-500/10 px-3 py-2 text-rose-700 dark:text-rose-300">
              {error}
            </div>
          )}
          {okMsg && (
            <div className="flex items-center gap-2 rounded-lg border border-emerald-500/35 bg-emerald-500/10 px-3 py-2 text-emerald-700 dark:text-emerald-300">
              <CheckCircle2 className="h-4 w-4 shrink-0" />
              <span>{okMsg}</span>
            </div>
          )}

          {recoveryCode && (
            <div className="rounded-lg border border-amber-500/35 bg-amber-500/10 p-3 text-amber-800 dark:text-amber-200">
              <div className="font-semibold">一次性 2FA 恢复码（仅展示一次，请离线保存）：</div>
              <div className="mt-1 font-mono text-sm font-bold tracking-wider">{recoveryCode}</div>
            </div>
          )}

          {/* 1. TOTP Bind or Protected Unbind */}
          {!totpEnabled ? (
            <form onSubmit={handleBind} className="space-y-3 rounded-lg border border-slate-200 p-4 dark:border-slate-800">
              <div className="flex items-center gap-2 font-semibold text-slate-900 dark:text-white">
                <KeyRound className="h-4 w-4 text-sky-600 dark:text-cyan-400" />
                绑定 TOTP 双因素认证
              </div>
              <p className="text-slate-600 dark:text-slate-400">
                请先在「系统设置 → 短信与邮箱日报」配置可用投递通道以防锁死，再将下方密钥添加到身份验证器并输入 6 位动态码验证：
              </p>
              <div className="flex items-center justify-between gap-2 rounded-lg bg-slate-100 px-3 py-2 font-mono dark:bg-slate-900">
                <span className="break-all text-slate-900 dark:text-cyan-300">{secret || '连接后端后自动生成'}</span>
                {secret && (
                  <button type="button" onClick={handleCopySecret} className="inline-flex shrink-0 items-center gap-1 text-sky-600 dark:text-cyan-400">
                    {copiedSecret ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                    {copiedSecret ? '已复制' : '复制'}
                  </button>
                )}
              </div>
              <div className="space-y-2">
                {isLiveMode && (
                  <div className="flex gap-2">
                    <input
                      value={deliveryCode}
                      onChange={(e) => setDeliveryCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
                      placeholder="输入短信/邮箱通道收到的 6 位收码验证码"
                      className="flex-1 rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs text-slate-900 outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                    />
                    <button
                      type="button"
                      disabled={sendingDelivery}
                      onClick={() => void handleSendDeliveryVerify()}
                      className="rounded-lg border border-sky-500/40 bg-sky-500/10 px-3 py-2 text-xs font-semibold text-sky-700 hover:bg-sky-500/20 disabled:opacity-50 dark:text-cyan-300"
                    >
                      {sendingDelivery ? '发送中...' : '发送收码验证'}
                    </button>
                  </div>
                )}
                {deliverySentHint && (
                  <p className="text-[11px] text-emerald-600 dark:text-emerald-400">{deliverySentHint}</p>
                )}
                <div className="flex gap-2">
                  <input
                    value={code}
                    onChange={(e) => setCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
                    placeholder="输入 6 位 TOTP 验证码"
                    className="flex-1 rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs text-slate-900 outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                  />
                  <button
                    type="submit"
                    disabled={busy}
                    className="btn-primary rounded-lg px-4 py-2 text-xs font-semibold disabled:opacity-50"
                  >
                    {busy ? '校验中...' : '校验并绑定'}
                  </button>
                </div>
              </div>
            </form>
          ) : (
            <form onSubmit={handleUnbind} className="space-y-3 rounded-lg border border-emerald-500/30 bg-emerald-500/5 p-4">
              <div className="flex items-center justify-between">
                <span className="inline-flex items-center gap-1.5 font-semibold text-emerald-700 dark:text-emerald-300">
                  <ShieldCheck className="h-4 w-4" />
                  TOTP 2FA 已启用保护
                </span>
                <label className="inline-flex items-center gap-1.5 text-[11px] text-slate-600 dark:text-slate-300">
                  <input
                    type="checkbox"
                    checked={requireTotpForGrant}
                    onChange={(e) => onToggleRequireForGrant(e.target.checked)}
                  />
                  放行 IP 时校验 2FA
                </label>
              </div>
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                <input
                  type="password"
                  value={unbindPassword}
                  onChange={(e) => setUnbindPassword(e.target.value)}
                  placeholder="当前登录密码"
                  className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs dark:border-slate-700 dark:bg-slate-900"
                />
                <input
                  value={unbindCode}
                  onChange={(e) => setUnbindCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
                  placeholder="6 位 2FA 口令（或下方填恢复码）"
                  className="rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs dark:border-slate-700 dark:bg-slate-900"
                />
              </div>
              <div className="flex gap-2">
                <input
                  value={unbindRecovery}
                  onChange={(e) => setUnbindRecovery(e.target.value)}
                  placeholder="如丢失验证器，可填一次性恢复码"
                  className="flex-1 rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs dark:border-slate-700 dark:bg-slate-900"
                />
                <button
                  type="submit"
                  disabled={busy}
                  className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs font-medium text-rose-700 hover:bg-rose-500/20 disabled:opacity-50 dark:text-rose-300"
                >
                  受保护解绑
                </button>
              </div>
            </form>
          )}

          {/* 2. Real Admin Password Change (invalidates old JWT sessions) */}
          <form onSubmit={handleChangePassword} className="space-y-2.5 rounded-lg border border-slate-200 p-4 dark:border-slate-800">
            <div className="flex items-center gap-2 font-semibold text-slate-900 dark:text-white">
              <Lock className="h-4 w-4 text-indigo-500 dark:text-indigo-400" />
              修改管理员登录密码（修改后旧会话立即失效）
            </div>
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              <input
                type="password"
                value={oldPass}
                onChange={(e) => setOldPass(e.target.value)}
                placeholder="当前密码"
                required
                className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs dark:border-slate-700 dark:bg-slate-900"
              />
              <input
                type="password"
                value={newPass}
                onChange={(e) => setNewPass(e.target.value)}
                placeholder="新密码（至少 8 位）"
                required
                className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs dark:border-slate-700 dark:bg-slate-900"
              />
            </div>
            <div className="flex gap-2">
              {totpEnabled && (
                <input
                  value={passTotp}
                  onChange={(e) => setPassTotp(e.target.value.replace(/\D/g, '').slice(0, 6))}
                  placeholder="已启用 2FA：输入 6 位动态口令"
                  required
                  className="flex-1 rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs dark:border-slate-700 dark:bg-slate-900"
                />
              )}
              <button
                type="submit"
                disabled={busy}
                className="btn-primary rounded-lg px-4 py-2 text-xs font-semibold disabled:opacity-50"
              >
                {busy ? '提交中...' : '确认修改密码'}
              </button>
            </div>
          </form>

          {/* 3. Login OTP Channel Toggle */}
          <div className="flex items-center justify-between rounded-lg bg-slate-50 px-3.5 py-2.5 dark:bg-slate-900/60">
            <span className="text-slate-600 dark:text-slate-300">登录第 3 层验证码通道</span>
            <div className="flex gap-1.5">
              {(['sms', 'email'] as const).map((ch) => (
                <button
                  key={ch}
                  type="button"
                  onClick={() => onChangeLoginOtpChannel(ch)}
                  className={`rounded-md px-2.5 py-1 text-[11px] font-medium ${
                    loginOtpChannel === ch
                      ? 'bg-sky-600 text-white dark:bg-cyan-500 dark:text-slate-950'
                      : 'border border-slate-300 text-slate-600 dark:border-slate-700 dark:text-slate-300'
                  }`}
                >
                  {ch === 'sms' ? '手机短信' : '安全邮箱'}
                </button>
              ))}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
