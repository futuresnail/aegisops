import React, { useState } from 'react';
import {
  ArrowRight,
  Bell,
  CheckCircle2,
  DatabaseBackup,
  Eye,
  EyeOff,
  KeyRound,
  Lock,
  Mail,
  MessageSquareCode,
  Moon,
  Puzzle,
  Database,
  Shield,
  ShieldCheck,
  Sun,
  User,
  X,
} from 'lucide-react';
import { ThemeMode } from '../types';
import { SlideCaptcha } from '../components/SlideCaptcha';
import { BrandLogo } from '../components/BrandLogo';
import {
  ApiError,
  requestSlideChallenge,
  sendLoginOTP,
  setAuthToken,
  SiteBrandingDTO,
  submitFinalLogin,
} from '../lib/apiClient';

interface LoginPageProps {
  theme: ThemeMode;
  backendOnline: boolean;
  totpEnabled: boolean;
  defaultOtpChannel: 'sms' | 'email';
  branding?: SiteBrandingDTO;
  onToggleTheme: (t: ThemeMode) => void;
  onOpenSetupWizard: () => void;
  onLoginSuccess: (username: string, used2FA: boolean, channel: 'sms' | 'email', clientIp?: string) => void;
}

const FIXED_BOUND_PHONE_MASKED = '188****3856';
const BOUND_EMAIL_MASKED = 'ad***@company.com';

export const LoginPage: React.FC<LoginPageProps> = ({
  theme,
  backendOnline,
  defaultOtpChannel,
  branding,
  onToggleTheme,
  onOpenSetupWizard,
  onLoginSuccess,
}) => {
  const isDevDemo = import.meta.env.DEV && !backendOnline;
  const [username, setUsername] = useState(isDevDemo ? 'admin' : '');
  const [password, setPassword] = useState(isDevDemo ? 'Admin@2026!' : '');
  const [showPass, setShowPass] = useState(false);
  const [error, setError] = useState('');

  // Unified 3-step Verification Modal: Step 1 (Puzzle) -> Step 2 (2FA) -> Step 3 (SMS or Email OTP)
  const [modalStep, setModalStep] = useState<null | 'captcha' | 'totp' | 'otp'>(null);
  const [otpChannel, setOtpChannel] = useState<'sms' | 'email'>(defaultOtpChannel);
  const [serverCaptchaId, setServerCaptchaId] = useState('');
  const [preAuthToken, setPreAuthToken] = useState('');
  const [maskedTarget, setMaskedTarget] = useState(FIXED_BOUND_PHONE_MASKED);

  const [totpCode, setTotpCode] = useState('');
  const [totpError, setTotpError] = useState('');

  const [otpExpected, setOtpExpected] = useState<string | null>(null);
  const [otpInput, setOtpInput] = useState('');
  const [otpCooldown, setOtpCooldown] = useState(0);
  const [otpHint, setOtpHint] = useState('');
  const [otpError, setOtpError] = useState('');
  const [loading, setLoading] = useState(false);

  const startCooldown = () => {
    setOtpCooldown(60);
    const timer = setInterval(() => {
      setOtpCooldown((prev) => {
        if (prev <= 1) {
          clearInterval(timer);
          return 0;
        }
        return prev - 1;
      });
    }, 1000);
  };

  const sendOtpCode = async (ch: 'sms' | 'email') => {
    if (isDevDemo) {
      const code = String(Math.floor(100000 + Math.random() * 900000));
      setOtpExpected(code);
      const target = ch === 'sms' ? FIXED_BOUND_PHONE_MASKED : BOUND_EMAIL_MASKED;
      setMaskedTarget(target);
      setOtpHint(`${ch === 'sms' ? '短信' : '邮箱'}验证码已发送至 ${target}（开发演示码：${code}）`);
      startCooldown();
      return true;
    }

    setLoading(true);
    try {
      const res = await sendLoginOTP({
        username: username.trim(),
        password,
        captcha_id: serverCaptchaId,
        captcha_code: 'SLIDE_OK',
        totp_code: totpCode.trim(),
        channel: ch,
      });
      setPreAuthToken(res.pre_auth_token);
      setMaskedTarget(res.masked_target || (ch === 'sms' ? FIXED_BOUND_PHONE_MASKED : BOUND_EMAIL_MASKED));
      if (res.bootstrap_mode && res.bootstrap_otp_hint) {
        setOtpHint(res.bootstrap_otp_hint);
      } else {
        setOtpHint(`${ch === 'sms' ? '短信' : '邮箱'}验证码已发送至 ${res.masked_target}`);
      }
      startCooldown();
      return true;
    } catch (err) {
      const msg = err instanceof ApiError ? err.message : '发送验证码失败';
      setTotpError(msg);
      setOtpError(msg);
      return false;
    } finally {
      setLoading(false);
    }
  };

  const handlePrimarySubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!username.trim() || !password.trim()) {
      setError('请输入账号和密码');
      return;
    }
    setError('');
    setTotpCode('');
    setTotpError('');
    setOtpInput('');
    setOtpError('');
    setOtpChannel(defaultOtpChannel);
    setServerCaptchaId('');
    setModalStep('captcha');
    if (!isDevDemo) {
      requestSlideChallenge()
        .then((res) => setServerCaptchaId(res.captcha_id))
        .catch(() => {
          // Will retry lazily inside handleCaptchaSuccess if pre-fetch failed
        });
    }
  };

  const handleCaptchaSuccess = async () => {
    if (!isDevDemo && !serverCaptchaId) {
      try {
        const res = await requestSlideChallenge();
        setServerCaptchaId(res.captcha_id);
      } catch (err) {
        setError(err instanceof ApiError ? err.message : '无法连接认证服务');
        setModalStep(null);
        return;
      }
    }
    setModalStep('totp');
  };

  const handleTotpNext = async (e: React.FormEvent) => {
    e.preventDefault();
    const cleaned = totpCode.trim();
    if (cleaned !== '' && !/^\d{6}$/.test(cleaned)) {
      setTotpError('请输入 6 位 2FA 动态口令（首次初始化尚未绑定 2FA 时可留空直接继续）');
      return;
    }
    setTotpError('');
    const ok = await sendOtpCode(otpChannel);
    if (ok) {
      setModalStep('otp');
    }
  };

  const handleSwitchOtpChannel = async (next: 'sms' | 'email') => {
    if (next === otpChannel || loading) return;
    setOtpChannel(next);
    setOtpInput('');
    setOtpError('');
    if (!isDevDemo) {
      try {
        const chRes = await requestSlideChallenge();
        setServerCaptchaId(chRes.captcha_id);
      } catch {
        // handled by sendOtpCode
      }
    }
    await sendOtpCode(next);
  };

  const handleOtpConfirm = async (e: React.FormEvent) => {
    e.preventDefault();
    if (isDevDemo) {
      if (!otpExpected || otpInput.trim() !== otpExpected) {
        setOtpError('验证码错误，请重新输入');
        return;
      }
      setOtpError('');
      setModalStep(null);
      onLoginSuccess(username.trim(), true, otpChannel);
      return;
    }

    setOtpError('');
    setLoading(true);
    try {
      const res = await submitFinalLogin({
        username: username.trim(),
        pre_auth_token: preAuthToken,
        sms_code: otpInput.trim(),
      });
      setAuthToken(res.token);
      setModalStep(null);
      onLoginSuccess(res.user.username, true, otpChannel, res.client_ip);
    } catch (err) {
      setOtpError(err instanceof ApiError ? err.message : '登录校验失败');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="relative flex min-h-screen w-full flex-col lg:flex-row">
      {/* Top-right Theme Switcher */}
      <div className="absolute right-5 top-5 z-20">
        <div className="inline-flex items-center rounded-lg border border-slate-200 bg-white/90 p-0.5 shadow-sm backdrop-blur dark:border-slate-800 dark:bg-slate-900/90">
          <button
            onClick={() => onToggleTheme('light')}
            className={`inline-flex items-center gap-1 rounded-[10px] px-2.5 py-1 text-xs font-medium transition ${
              theme === 'light'
                ? 'bg-slate-100 text-slate-900'
                : 'text-slate-500 hover:text-slate-700 dark:text-slate-400 dark:hover:text-slate-200'
            }`}
          >
            <Sun className="h-3.5 w-3.5 text-amber-500" />
            浅色
          </button>
          <button
            onClick={() => onToggleTheme('dark')}
            className={`inline-flex items-center gap-1 rounded-[10px] px-2.5 py-1 text-xs font-medium transition ${
              theme === 'dark'
                ? 'bg-slate-800 text-cyan-300'
                : 'text-slate-500 hover:text-slate-800'
            }`}
          >
            <Moon className="h-3.5 w-3.5" />
            深色
          </button>
        </div>
      </div>

      {/* Left Executive Brand Showcase */}
      <div className="relative hidden w-1/2 flex-col justify-between overflow-hidden border-r border-slate-200/80 bg-gradient-to-br from-slate-900 via-[#0A1224] to-[#060A13] p-14 text-white dark:border-slate-800/80 lg:flex">
        <div className="pointer-events-none absolute -left-24 -top-24 h-96 w-96 rounded-full bg-cyan-500/15 blur-3xl" />
        <div className="pointer-events-none absolute -bottom-24 -right-24 h-96 w-96 rounded-full bg-indigo-500/15 blur-3xl" />

        <div className="relative z-10 flex items-center gap-3">
          <BrandLogo
            logoUrl={branding?.logo_url}
            alt={branding?.site_name || 'AegisOps'}
            className="h-11 w-11 rounded-[11px]"
            background="dark"
          />
          <div>
            <div className="flex items-center gap-2">
              <span className="text-lg font-bold tracking-tight">{branding?.site_name || 'AegisOps'}</span>
              {(branding ? branding.site_badge : 'PRO') && (
                <span className="rounded bg-cyan-500/20 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-cyan-300">
                  {branding ? branding.site_badge : 'PRO'}
                </span>
              )}
            </div>
            <div className="text-xs text-slate-400">
              {branding?.site_subtitle || '多云基础设施运维监控与安全管理平台'}
            </div>
          </div>
        </div>

        <div className="relative z-10 max-w-md space-y-6">
          <h2 className="text-3xl font-bold leading-tight tracking-tight text-white">
            跨云资产全景掌控
            <br />
            <span className="bg-gradient-to-r from-cyan-300 to-indigo-300 bg-clip-text text-transparent">
              稳定、可观测、可信赖
            </span>
          </h2>
          <p className="text-sm leading-relaxed text-slate-300">
            面向多云架构的一体化运维控制台，实时聚合主机状态、访问授权、数据备份健康与分级告警通知。
          </p>

          <div className="grid grid-cols-1 gap-3 pt-2">
            <div className="flex items-start gap-3 rounded-lg border border-slate-800/90 bg-slate-900/60 p-4">
              <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-cyan-400" />
              <div className="text-xs">
                <div className="font-semibold text-slate-100">多云实时监控与访问授权</div>
                <div className="mt-1 text-slate-400">统一纳管跨云主机指标、服务状态与精细化访问策略</div>
              </div>
            </div>
            <div className="flex items-start gap-3 rounded-lg border border-slate-800/90 bg-slate-900/60 p-4">
              <DatabaseBackup className="mt-0.5 h-4 w-4 shrink-0 text-indigo-400" />
              <div className="text-xs">
                <div className="font-semibold text-slate-100">数据备份健康巡检</div>
                <div className="mt-1 text-slate-400">自动追踪备份周期、归档完整性与有效恢复点</div>
              </div>
            </div>
            <div className="flex items-start gap-3 rounded-lg border border-slate-800/90 bg-slate-900/60 p-4">
              <Bell className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
              <div className="text-xs">
                <div className="font-semibold text-slate-100">多渠道分级预警通知</div>
                <div className="mt-1 text-slate-400">异常即时触达值班通道，全量操作审计可追溯</div>
              </div>
            </div>
          </div>
        </div>

        <div className="relative z-10 flex flex-wrap items-center justify-between gap-2 text-xs text-slate-500">
          <span>© 2026 {branding?.site_name || 'AegisOps'}</span>
          <div className="flex items-center gap-3">
            {branding?.icp_number && (
              <a
                href="https://beian.miit.gov.cn/"
                target="_blank"
                rel="noopener noreferrer"
                className="font-mono text-[11px] text-slate-400 transition hover:text-cyan-300"
              >
                {branding.icp_number}
              </a>
            )}
            <span className="font-mono">v0.1.1</span>
          </div>
        </div>
      </div>

      {/* Right Ultra-Clean Minimalist Login Card */}
      <div className="flex flex-1 items-center justify-center p-6 md:p-12">
        <div className="ops-card w-full max-w-[400px] rounded-[10px] p-7 md:p-9">
          {/* Mobile Brand Header */}
          <div className="mb-7 flex items-center gap-2.5 lg:hidden">
            <BrandLogo
              logoUrl={branding?.logo_url}
              alt={branding?.site_name || 'AegisOps'}
              className="h-9 w-9 rounded-lg"
              background={theme}
            />
            <div>
              <div className="text-sm font-bold text-slate-900 dark:text-white">
                {branding?.site_name || 'AegisOps 运维大盘'}
              </div>
              <div className="text-[11px] text-slate-500 dark:text-slate-400">
                {branding?.site_subtitle || '多云监控与安全管理平台'}
              </div>
            </div>
          </div>

          <form onSubmit={handlePrimarySubmit} className="space-y-5">
            <div>
              <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
                欢迎登录
              </h1>
              <p className="mt-1.5 text-xs text-slate-500 dark:text-slate-400">
                请输入您的管理员账号与密码继续访问控制台
              </p>
            </div>

            <div className="space-y-4 pt-1">
              {/* Row 1: Account */}
              <div>
                <label className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300">
                  账号
                </label>
                <div className="relative">
                  <User className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" />
                  <input
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                    placeholder="请输入账号"
                    autoComplete="username"
                    className="w-full rounded-lg border border-slate-300 bg-white py-3 pl-10 pr-3.5 text-sm text-slate-900 outline-none transition focus:border-sky-500 focus:ring-2 focus:ring-sky-500/20 dark:border-slate-700 dark:bg-slate-900/90 dark:text-white"
                  />
                </div>
              </div>

              {/* Row 2: Password */}
              <div>
                <label className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300">
                  密码
                </label>
                <div className="relative">
                  <Lock className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" />
                  <input
                    type={showPass ? 'text' : 'password'}
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder="请输入密码"
                    autoComplete="current-password"
                    className="w-full rounded-lg border border-slate-300 bg-white py-3 pl-10 pr-10 text-sm text-slate-900 outline-none transition focus:border-sky-500 focus:ring-2 focus:ring-sky-500/20 dark:border-slate-700 dark:bg-slate-900/90 dark:text-white"
                  />
                  <button
                    type="button"
                    onClick={() => setShowPass((v) => !v)}
                    className="absolute right-3.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-600 dark:hover:text-slate-200"
                  >
                    {showPass ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                  </button>
                </div>
              </div>
            </div>

            {error && <p className="text-xs text-rose-600 dark:text-rose-400">{error}</p>}

            <button
              type="submit"
              className="btn-primary flex w-full items-center justify-center gap-2 rounded-lg py-3 text-sm font-semibold"
            >
              安全登录
              <ArrowRight className="h-4 w-4" />
            </button>

            <div className="border-t border-slate-200/80 pt-4 dark:border-slate-800/80">
              <button
                type="button"
                onClick={onOpenSetupWizard}
                className="group flex w-full items-center justify-between gap-2 rounded-lg border border-slate-200/90 bg-slate-50/80 px-3.5 py-2.5 text-left transition hover:border-sky-500/40 hover:bg-sky-500/5 dark:border-slate-800 dark:bg-slate-900/60 dark:hover:border-cyan-500/40 dark:hover:bg-cyan-500/5"
              >
                <div className="flex min-w-0 items-center gap-2.5">
                  <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-lg bg-slate-200/70 text-slate-600 transition group-hover:bg-sky-500/15 group-hover:text-sky-600 dark:bg-slate-800 dark:text-slate-300 dark:group-hover:bg-cyan-500/15 dark:group-hover:text-cyan-300">
                    <Database className="h-3.5 w-3.5" />
                  </span>
                  <div className="min-w-0">
                    <div className="truncate text-xs font-medium text-slate-700 group-hover:text-sky-700 dark:text-slate-200 dark:group-hover:text-cyan-300">
                      首次安装与数据库向导
                    </div>
                    <div className="mt-0.5 font-mono text-[10px] text-slate-400 dark:text-slate-500">
                      SQLite · PostgreSQL · MySQL
                    </div>
                  </div>
                </div>
                <span className="shrink-0 text-xs font-medium text-slate-400 transition group-hover:translate-x-0.5 group-hover:text-sky-600 dark:group-hover:text-cyan-300">
                  配置 →
                </span>
              </button>
            </div>
          </form>
          {branding?.icp_number && (
            <div className="mt-4 text-center lg:hidden">
              <a
                href="https://beian.miit.gov.cn/"
                target="_blank"
                rel="noopener noreferrer"
                className="font-mono text-[11px] text-slate-400 transition hover:text-sky-600 dark:text-slate-500 dark:hover:text-cyan-300"
              >
                {branding.icp_number}
              </a>
            </div>
          )}
        </div>
      </div>

      {/* Unified 3-Step Security Verification Modal: Puzzle -> 2FA -> SMS */}
      {modalStep !== null && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/75 p-4 backdrop-blur-sm">
          <div
            className={`ops-card w-full rounded-[10px] p-6 ${
              modalStep === 'captcha' ? 'max-w-[420px]' : 'max-w-[420px]'
            }`}
          >
            {/* Modal Header */}
            <div className="flex items-center justify-between border-b border-slate-200 pb-4 dark:border-slate-800">
              <div className="flex items-center gap-3">
                <span className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-sky-500/15 text-sky-600 dark:bg-cyan-500/15 dark:text-cyan-400">
                  {modalStep === 'captcha' ? (
                    <Puzzle className="h-4 w-4" />
                  ) : modalStep === 'totp' ? (
                    <KeyRound className="h-4 w-4" />
                  ) : (
                    <MessageSquareCode className="h-4 w-4" />
                  )}
                </span>
                <div>
                  <h3 className="whitespace-nowrap text-sm font-semibold text-slate-900 dark:text-white">
                    {modalStep === 'captcha'
                      ? '人机安全验证'
                      : modalStep === 'totp'
                        ? '2FA 动态口令验证'
                        : otpChannel === 'sms'
                          ? '手机短信安全验证'
                          : '安全邮箱验证码'}
                  </h3>
                  <div className="mt-1 flex items-center gap-2 text-[11px] text-slate-500">
                    <span className={modalStep === 'captcha' ? 'font-semibold text-sky-600 dark:text-cyan-400' : 'text-emerald-600 dark:text-emerald-400'}>
                      1. 拼图验证
                    </span>
                    <span>→</span>
                    <span
                      className={
                        modalStep === 'totp'
                          ? 'font-semibold text-sky-600 dark:text-cyan-400'
                          : modalStep === 'otp'
                            ? 'text-emerald-600 dark:text-emerald-400'
                            : ''
                      }
                    >
                      2. 2FA 口令
                    </span>
                    <span>→</span>
                    <span className={modalStep === 'otp' ? 'font-semibold text-sky-600 dark:text-cyan-400' : ''}>
                      3. {otpChannel === 'sms' ? '短信' : '邮箱'}核验
                    </span>
                  </div>
                </div>
              </div>
              <button
                onClick={() => setModalStep(null)}
                className="rounded-lg p-1 text-slate-400 hover:bg-slate-100 hover:text-slate-700 dark:hover:bg-slate-800 dark:hover:text-white"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            {/* Step 1: Proportional Sliding Puzzle Captcha */}
            {modalStep === 'captcha' && (
              <div className="mt-4">
                <SlideCaptcha onSuccess={handleCaptchaSuccess} />
              </div>
            )}

            {/* Step 2: 2FA TOTP */}
            {modalStep === 'totp' && (
              <form onSubmit={handleTotpNext} className="mt-4 space-y-4">
                <div className="flex items-center gap-1.5 rounded-[10px] bg-emerald-500/10 px-2.5 py-1.5 text-[11px] font-medium text-emerald-700 dark:text-emerald-300">
                  <CheckCircle2 className="h-3.5 w-3.5 shrink-0" />
                  人机拼图验证已通过
                </div>

                <p className="text-xs leading-relaxed text-slate-600 dark:text-slate-300">
                  请打开手机身份验证器，输入当前 6 位动态口令以继续；<strong>首次部署尚未绑定 2FA 时可留空直接点击下一步</strong>。
                </p>

                <input
                  value={totpCode}
                  onChange={(e) => setTotpCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
                  placeholder="6 位 2FA 口令（首次未绑定可留空）"
                  autoFocus
                  className="w-full rounded-lg border border-slate-300 bg-white px-4 py-2.5 text-center font-mono text-base tracking-[0.22em] text-slate-900 outline-none placeholder:font-sans placeholder:text-xs placeholder:tracking-normal focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                />

                {totpError && <p className="text-xs text-rose-600 dark:text-rose-400">{totpError}</p>}

                <div className="flex justify-end gap-2 pt-1">
                  <button
                    type="button"
                    onClick={() => setModalStep(null)}
                    className="rounded-lg border border-slate-300 px-4 py-2 text-xs text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
                  >
                    取消
                  </button>
                  <button
                    type="submit"
                    className="btn-primary inline-flex items-center gap-1.5 rounded-lg px-4 py-2 text-xs font-semibold"
                  >
                    下一步
                    <ArrowRight className="h-3.5 w-3.5" />
                  </button>
                </div>
              </form>
            )}

            {/* Step 3: SMS or Email OTP (wide, non-wrapping layout) */}
            {modalStep === 'otp' && (
              <form onSubmit={handleOtpConfirm} className="mt-4 space-y-4">
                <div className="flex items-center justify-between gap-2 overflow-hidden rounded-lg bg-emerald-500/10 px-3 py-2 text-xs font-medium text-emerald-700 dark:text-emerald-300">
                  <span className="inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap">
                    <CheckCircle2 className="h-3.5 w-3.5 shrink-0" />
                    拼图与 2FA 已通过
                  </span>
                  <span
                    title={maskedTarget}
                    className="min-w-0 truncate font-mono text-[11px] opacity-90"
                  >
                    {maskedTarget.includes('引导码') || maskedTarget.includes('aegisops otp')
                      ? '终端执行 aegisops otp'
                      : maskedTarget}
                  </span>
                </div>

                {/* Channel Switcher: SMS vs Email */}
                <div className="grid grid-cols-2 gap-1.5 rounded-lg border border-slate-200 bg-slate-100 p-1 text-xs dark:border-slate-800 dark:bg-slate-900">
                  <button
                    type="button"
                    onClick={() => handleSwitchOtpChannel('sms')}
                    className={`inline-flex items-center justify-center gap-1.5 whitespace-nowrap rounded-lg py-2 font-medium transition ${
                      otpChannel === 'sms'
                        ? 'bg-white text-sky-700 shadow-sm dark:bg-slate-800 dark:text-cyan-300'
                        : 'text-slate-500 hover:text-slate-800 dark:text-slate-400'
                    }`}
                  >
                    <MessageSquareCode className="h-3.5 w-3.5 shrink-0" />
                    手机短信验证码
                  </button>
                  <button
                    type="button"
                    onClick={() => handleSwitchOtpChannel('email')}
                    className={`inline-flex items-center justify-center gap-1.5 whitespace-nowrap rounded-lg py-2 font-medium transition ${
                      otpChannel === 'email'
                        ? 'bg-white text-sky-700 shadow-sm dark:bg-slate-800 dark:text-cyan-300'
                        : 'text-slate-500 hover:text-slate-800 dark:text-slate-400'
                    }`}
                  >
                    <Mail className="h-3.5 w-3.5 shrink-0" />
                    安全邮箱验证码
                  </button>
                </div>

                <div className="flex items-center gap-2.5">
                  <input
                    value={otpInput}
                    onChange={(e) => setOtpInput(e.target.value.replace(/\D/g, '').slice(0, 6))}
                    placeholder={otpChannel === 'sms' ? '6 位短信验证码' : '6 位邮箱验证码'}
                    autoFocus
                    className="min-w-0 flex-1 rounded-lg border border-slate-300 bg-white px-3.5 py-2.5 font-mono text-sm tracking-[0.18em] text-slate-900 outline-none placeholder:font-sans placeholder:text-xs placeholder:tracking-normal focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                  />
                  <button
                    type="button"
                    onClick={() => {
                      if (otpCooldown === 0) sendOtpCode(otpChannel);
                    }}
                    disabled={otpCooldown > 0}
                    className="shrink-0 whitespace-nowrap rounded-lg border border-sky-500/40 bg-sky-500/10 px-3.5 py-2.5 text-xs font-semibold text-sky-700 transition hover:bg-sky-500/20 disabled:opacity-50 dark:text-cyan-300"
                  >
                    {otpCooldown > 0 ? `${otpCooldown}s 重发` : '重新发送'}
                  </button>
                </div>

                {otpHint && (
                  <p className="break-words text-xs leading-relaxed text-emerald-600 dark:text-emerald-400">
                    {otpHint.includes('.bootstrap_login_otp') || otpHint.includes('aegisops otp')
                      ? '尚未配置短信/邮箱网关，请在服务器终端执行 aegisops otp 获取 6 位首登验证码。'
                      : otpHint}
                  </p>
                )}
                {otpError && <p className="text-xs text-rose-600 dark:text-rose-400">{otpError}</p>}

                <div className="flex items-center justify-end gap-2.5 pt-1">
                  <button
                    type="button"
                    onClick={() => setModalStep('totp')}
                    className="whitespace-nowrap rounded-lg border border-slate-300 px-4 py-2 text-xs text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
                  >
                    上一步
                  </button>
                  <button
                    type="submit"
                    disabled={loading}
                    className="btn-primary inline-flex items-center gap-1.5 rounded-lg px-4 py-2 text-xs font-semibold disabled:opacity-60"
                  >
                    <ShieldCheck className="h-3.5 w-3.5" />
                    {loading ? '登录中...' : '确认登录'}
                  </button>
                </div>
              </form>
            )}
          </div>
        </div>
      )}
    </div>
  );
};
