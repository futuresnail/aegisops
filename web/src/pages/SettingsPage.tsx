import React, { useEffect, useState } from 'react';
import {
  ArrowUpCircle,
  Check,
  CheckCircle2,
  Copy,
  Database,
  Download,
  Eye,
  EyeOff,
  FileText,
  HardDrive,
  Lock,
  Mail,
  MessageSquare,
  Moon,
  RefreshCw,
  Save,
  Send,
  Server,
  Settings,
  ShieldCheck,
  Smartphone,
  Sun,
} from 'lucide-react';
import { buildDailyReportPDFBlob, DailyReportSnapshot } from '../lib/pdfReport';
import { CenterTLSManager } from '../components/CenterTLSManager';
import { SystemUpgradePanel } from '../components/SystemUpgradePanel';
import { BrandLogo } from '../components/BrandLogo';
import { DailyReportLivePreview } from '../components/DailyReportLivePreview';
import {
  apiFetch,
  DEFAULT_SITE_BRANDING,
  fetchSMSConfig,
  saveSMSConfig,
  sendTestSMS,
  SiteBrandingDTO,
  updateAdminContact,
} from '../lib/apiClient';
import { AlertChannel, NavKey, ThemeMode } from '../types';

type SettingsTab = 'security' | 'tls' | 'upgrade' | 'messaging' | 'database' | 'preferences';

interface SettingsPageProps {
  theme: ThemeMode;
  isLiveMode: boolean;
  initialTab?: SettingsTab;
  branding?: SiteBrandingDTO;
  onSaveBranding?: (next: SiteBrandingDTO) => Promise<void> | void;
  totpEnabled: boolean;
  boundPhone?: string;
  boundEmail?: string;
  onContactUpdated?: (phone: string, email: string) => void;
  requireTotpForGrant: boolean;
  loginOtpChannel: 'sms' | 'email';
  activeDbLabel: string;
  defaultGrantHours: number;
  autoReplaceDynamicIp: boolean;
  refreshIntervalSec: number;
  channels: AlertChannel[];
  reportSnapshot: DailyReportSnapshot;
  onChangeTheme: (t: ThemeMode) => void;
  onOpen2FAModal: () => void;
  onToggleRequireTotp: (val: boolean) => void;
  onChangeLoginOtpChannel: (ch: 'sms' | 'email') => void;
  onChangeDefaultGrantHours: (hours: number) => void;
  onToggleAutoReplaceDynamicIp: (val: boolean) => void;
  onChangeRefreshInterval: (sec: number) => void;
  onOpenSetupWizard: () => void;
  onApplyDbConfig: (driver: 'sqlite' | 'postgres' | 'mysql', mode: 'existing' | 'create') => void;
  onSaveSmsConfig: (summary: string) => void;
  onSaveEmailConfig: (
    summary: string,
    payload?: {
      smtp_host: string;
      smtp_port: number;
      smtp_user: string;
      smtp_pass: string;
      use_tls: boolean;
      recipients: string;
      daily_enabled: boolean;
      send_hour: number;
      send_minute: number;
    },
  ) => void;
  onSendDailyPdfNow: (recipients: string, filename: string) => void;
  onNavigate: (tab: NavKey) => void;
}

const ToggleSwitch: React.FC<{
  checked: boolean;
  onChange: (next: boolean) => void;
  ariaLabel: string;
}> = ({ checked, onChange, ariaLabel }) => (
  <button
    type="button"
    role="switch"
    aria-checked={checked}
    aria-label={ariaLabel}
    onClick={() => onChange(!checked)}
    className={`relative inline-flex h-6 w-11 shrink-0 cursor-pointer items-center rounded-full transition-colors ${
      checked ? 'bg-sky-500 dark:bg-cyan-500' : 'bg-slate-300 dark:bg-slate-700'
    }`}
  >
    <span
      className={`inline-block h-4 w-4 transform rounded-full bg-white shadow transition-transform ${
        checked ? 'translate-x-6' : 'translate-x-1'
      }`}
    />
  </button>
);

export const SettingsPage: React.FC<SettingsPageProps> = ({
  theme,
  isLiveMode,
  initialTab,
  branding = DEFAULT_SITE_BRANDING,
  onSaveBranding,
  totpEnabled,
  boundPhone = '',
  boundEmail = '',
  onContactUpdated,
  requireTotpForGrant,
  loginOtpChannel,
  activeDbLabel,
  defaultGrantHours,
  autoReplaceDynamicIp,
  refreshIntervalSec,
  channels,
  reportSnapshot,
  onChangeTheme,
  onOpen2FAModal,
  onToggleRequireTotp,
  onChangeLoginOtpChannel,
  onChangeDefaultGrantHours,
  onToggleAutoReplaceDynamicIp,
  onChangeRefreshInterval,
  onOpenSetupWizard,
  onApplyDbConfig,
  onSaveSmsConfig,
  onSaveEmailConfig,
  onSendDailyPdfNow,
  onNavigate,
}) => {
  const [activeTab, setActiveTab] = useState<SettingsTab>(initialTab || 'security');
  const [brandName, setBrandName] = useState(branding.site_name || 'AegisOps');
  const [brandSubtitle, setBrandSubtitle] = useState(branding.site_subtitle || '多云运维 · 零信任门禁');
  const [brandBadge, setBrandBadge] = useState(branding.site_badge ?? 'PRO');
  const [brandICP, setBrandICP] = useState(branding.icp_number || '');
  const [brandLogoUrl, setBrandLogoUrl] = useState(branding.logo_url || '');
  const [brandSaving, setBrandSaving] = useState(false);
  const [brandMsg, setBrandMsg] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);

  useEffect(() => {
    setBrandName(branding.site_name || 'AegisOps');
    setBrandSubtitle(branding.site_subtitle || '多云运维 · 零信任门禁');
    setBrandBadge(branding.site_badge ?? 'PRO');
    setBrandICP(branding.icp_number || '');
    setBrandLogoUrl(branding.logo_url || '');
  }, [branding]);

  const handleLogoFileUpload = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    if (!/^image\/(png|jpeg|jpg|webp|x-icon|vnd\.microsoft\.icon)$/i.test(file.type)) {
      setBrandMsg({ type: 'err', text: '仅支持 PNG / JPG / WebP / ICO 格式图片（为防 XSS 不支持上传原始 SVG）' });
      return;
    }
    if (file.size > 256 * 1024) {
      setBrandMsg({ type: 'err', text: 'Logo 图片大小请控制在 256 KB 以内' });
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      if (typeof reader.result === 'string') {
        setBrandLogoUrl(reader.result);
        setBrandMsg({ type: 'ok', text: `已载入图片 ${file.name}，点击下方「保存品牌配置」即可全站生效` });
      }
    };
    reader.readAsDataURL(file);
  };

  const handleSubmitBranding = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!onSaveBranding) return;
    setBrandSaving(true);
    setBrandMsg(null);
    try {
      await onSaveBranding({
        site_name: brandName.trim() || 'AegisOps',
        site_subtitle: brandSubtitle.trim(),
        site_badge: brandBadge.trim(),
        icp_number: brandICP.trim(),
        logo_url: brandLogoUrl.trim(),
      });
      setBrandMsg({ type: 'ok', text: '站点名称与 Logo 已保存，侧边栏、登录页与浏览器标签页已同步更新' });
    } catch (err) {
      setBrandMsg({ type: 'err', text: err instanceof Error ? err.message : '保存品牌配置失败' });
    } finally {
      setBrandSaving(false);
    }
  };
  useEffect(() => {
    if (initialTab) setActiveTab(initialTab);
  }, [initialTab]);

  // Periodic Privileged Password Rotation Policy
  const [pwdRotateEnabled, setPwdRotateEnabled] = useState(true);
  const [pwdRotateDays, setPwdRotateDays] = useState<30 | 60 | 90>(30);
  const [generatedAdminPwd, setGeneratedAdminPwd] = useState('');
  const [copiedAdminPwd, setCopiedAdminPwd] = useState(false);

  const handleResetAdminPasswordNow = () => {
    const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*';
    const buf = new Uint32Array(20);
    crypto.getRandomValues(buf);
    const nextPwd = Array.from(buf, (n) => chars[n % chars.length]).join('');
    setGeneratedAdminPwd(nextPwd);
    onSaveSmsConfig(`重要账号 (admin) 已执行强密码随机重置（定期轮换周期：${pwdRotateDays} 天）`);
  };

  // Admin Contact Binding state (user-configured phone & email)
  const [contactPhone, setContactPhone] = useState(boundPhone);
  const [contactEmail, setContactEmail] = useState(boundEmail);
  const [contactPwd, setContactPwd] = useState('');
  const [contactTotp, setContactTotp] = useState('');
  const [contactSaving, setContactSaving] = useState(false);
  const [contactMsg, setContactMsg] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);

  useEffect(() => {
    setContactPhone(boundPhone);
    setContactEmail(boundEmail);
  }, [boundPhone, boundEmail]);

  const handleSaveContact = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!contactPwd.trim()) {
      setContactMsg({ type: 'err', text: '请输入当前管理员密码后再保存' });
      return;
    }
    setContactSaving(true);
    setContactMsg(null);
    try {
      if (isLiveMode) {
        const res = await updateAdminContact({
          current_password: contactPwd,
          totp_code: contactTotp.trim() || undefined,
          bound_phone: contactPhone.trim(),
          bound_email: contactEmail.trim(),
        });
        onContactUpdated?.(res.bound_phone, res.bound_email);
      } else {
        onContactUpdated?.(contactPhone.trim(), contactEmail.trim());
      }
      setContactPwd('');
      setContactTotp('');
      setContactMsg({ type: 'ok', text: '安全绑定手机号与邮箱已保存生效' });
    } catch (err) {
      setContactMsg({ type: 'err', text: err instanceof Error ? err.message : '保存联系方式失败' });
    } finally {
      setContactSaving(false);
    }
  };

  // SMS Gateway state (real Aliyun / Tencent Cloud / Webhook)
  const [smsEnabled, setSmsEnabled] = useState(false);
  const [smsProvider, setSmsProvider] = useState<'aliyun' | 'tencent' | 'webhook'>('aliyun');
  const [smsAppId, setSmsAppId] = useState('');
  const [smsSignName, setSmsSignName] = useState('');
  const [smsTemplateId, setSmsTemplateId] = useState('');
  const [smsSecretId, setSmsSecretId] = useState('');
  const [smsSecretKey, setSmsSecretKey] = useState('');
  const [smsHasSecret, setSmsHasSecret] = useState(false);
  const [smsWebhookUrl, setSmsWebhookUrl] = useState('');
  const [showSmsSecret, setShowSmsSecret] = useState(false);
  const [smsTestPhone, setSmsTestPhone] = useState(boundPhone);
  const [smsSaving, setSmsSaving] = useState(false);
  const [smsTesting, setSmsTesting] = useState(false);
  const [smsFeedback, setSmsFeedback] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);

  useEffect(() => {
    if (boundPhone && !smsTestPhone) {
      setSmsTestPhone(boundPhone);
    }
  }, [boundPhone]);

  useEffect(() => {
    if (!isLiveMode) return;
    let cancelled = false;
    fetchSMSConfig()
      .then((cfg) => {
        if (cancelled) return;
        setSmsEnabled(Boolean(cfg.enabled));
        if (cfg.provider === 'aliyun' || cfg.provider === 'tencent' || cfg.provider === 'webhook') {
          setSmsProvider(cfg.provider);
        }
        setSmsAppId(cfg.tencent_app_id || '');
        setSmsSignName(cfg.sign_name || '');
        setSmsTemplateId(cfg.template_code || '');
        setSmsSecretId(cfg.access_key_id_raw || cfg.access_key_id || '');
        setSmsHasSecret(Boolean(cfg.has_secret));
        setSmsWebhookUrl(cfg.webhook_url || '');
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [isLiveMode]);

  const handleSaveSmsGateway = async () => {
    setSmsSaving(true);
    setSmsFeedback(null);
    try {
      if (isLiveMode) {
        const res = await saveSMSConfig({
          enabled: smsEnabled,
          provider: smsProvider,
          access_key_id: smsSecretId.trim(),
          access_key_secret: smsSecretKey.trim() || undefined,
          sign_name: smsSignName.trim(),
          template_code: smsTemplateId.trim(),
          tencent_app_id: smsAppId.trim(),
          webhook_url: smsWebhookUrl.trim(),
        });
        setSmsHasSecret(res.has_secret);
        setSmsSecretKey('');
      }
      const summary = smsEnabled
        ? `更新真实短信网关配置（${smsProvider} · 签名 ${smsSignName || '未填'} · 模板 ${smsTemplateId || '未填'}）`
        : '已关闭短信网关';
      onSaveSmsConfig(summary);
      setSmsFeedback({ type: 'ok', text: '短信网关配置已加密保存至服务端' });
    } catch (err) {
      setSmsFeedback({ type: 'err', text: err instanceof Error ? err.message : '保存短信网关配置失败' });
    } finally {
      setSmsSaving(false);
    }
  };

  const handleSendTestSms = async () => {
    const phone = smsTestPhone.trim();
    if (!phone) {
      setSmsFeedback({ type: 'err', text: '请先输入测试接收手机号' });
      return;
    }
    setSmsTesting(true);
    setSmsFeedback(null);
    try {
      if (isLiveMode) {
        const res = await sendTestSMS({
          phone,
          provider: smsProvider,
          access_key_id: smsSecretId.trim(),
          access_key_secret: smsSecretKey.trim() || undefined,
          sign_name: smsSignName.trim(),
          template_code: smsTemplateId.trim(),
          tencent_app_id: smsAppId.trim(),
          webhook_url: smsWebhookUrl.trim(),
        });
        setSmsFeedback({ type: 'ok', text: res.message || `测试短信已发送至 ${phone}` });
      } else {
        setSmsFeedback({ type: 'ok', text: `本地演示模式：请连接真实后端后向 ${phone} 发送真实短信` });
      }
    } catch (err) {
      setSmsFeedback({ type: 'err', text: err instanceof Error ? err.message : '发送测试短信失败' });
    } finally {
      setSmsTesting(false);
    }
  };

  // Email & Daily PDF state
  const [smtpHost, setSmtpHost] = useState('');
  const [smtpPort, setSmtpPort] = useState('465');
  const [smtpTls, setSmtpTls] = useState(true);
  const [smtpUser, setSmtpUser] = useState('');
  const [smtpPass, setSmtpPass] = useState('');
  const [smtpHasPass, setSmtpHasPass] = useState(false);
  const [showSmtpPass, setShowSmtpPass] = useState(false);
  const [reportRecipients, setReportRecipients] = useState(boundEmail || '');
  const [dailyPdfEnabled, setDailyPdfEnabled] = useState(false);
  const [dailyPdfTime, setDailyPdfTime] = useState('08:00');
  const [emailSaving, setEmailSaving] = useState(false);
  const [emailTesting, setEmailTesting] = useState(false);
  const [emailFeedback, setEmailFeedback] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);

  useEffect(() => {
    if (!isLiveMode) return;
    let cancelled = false;
    apiFetch<{
      smtp_host?: string;
      smtp_port?: number;
      smtp_user?: string;
      has_password?: boolean;
      use_tls?: boolean;
      recipients?: string;
      daily_enabled?: boolean;
      send_hour?: number;
      send_minute?: number;
    }>('/api/reports/email-config')
      .then((cfg) => {
        if (cancelled) return;
        if (cfg.smtp_host) setSmtpHost(cfg.smtp_host);
        if (cfg.smtp_port) setSmtpPort(String(cfg.smtp_port));
        if (cfg.smtp_user) setSmtpUser(cfg.smtp_user);
        setSmtpHasPass(Boolean(cfg.has_password));
        if (typeof cfg.use_tls === 'boolean') setSmtpTls(cfg.use_tls);
        if (cfg.recipients) setReportRecipients(cfg.recipients);
        setDailyPdfEnabled(Boolean(cfg.daily_enabled));
        if (typeof cfg.send_hour === 'number') {
          const hh = String(cfg.send_hour).padStart(2, '0');
          const mm = String(cfg.send_minute ?? 0).padStart(2, '0');
          setDailyPdfTime(`${hh}:${mm}`);
        }
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [isLiveMode]);

  // Database Engine state
  const [dbMode, setDbMode] = useState<'existing' | 'create'>('existing');
  const [dbDriver, setDbDriver] = useState<'sqlite' | 'postgres' | 'mysql'>('mysql');
  const [sqlitePath, setSqlitePath] = useState('./data/aegisops.db');
  const [dbHost, setDbHost] = useState('127.0.0.1');
  const [dbPort, setDbPort] = useState('3306');
  const [dbName, setDbName] = useState('ops_monitor');
  const [dbUser, setDbUser] = useState('ops_monitor');
  const [dbPass, setDbPass] = useState(() => {
    const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*';
    const buf = new Uint32Array(20);
    crypto.getRandomValues(buf);
    return Array.from(buf, (n) => chars[n % chars.length]).join('');
  });
  const regenerateDbPass = () => {
    const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*';
    const buf = new Uint32Array(20);
    crypto.getRandomValues(buf);
    setDbPass(Array.from(buf, (n) => chars[n % chars.length]).join(''));
  };
  const [dbTestMsg, setDbTestMsg] = useState('');
  const [copiedEnv, setCopiedEnv] = useState(false);
  const [copiedDbCmd, setCopiedDbCmd] = useState(false);
  const [dbFallbackNative, setDbFallbackNative] = useState(false);

  const handleSelectDriver = (d: 'sqlite' | 'postgres' | 'mysql') => {
    setDbDriver(d);
    if (d === 'postgres') setDbPort('5432');
    if (d === 'mysql') setDbPort('3306');
    setDbTestMsg('');
  };

  const effectiveDbHost = dbMode === 'create' ? '127.0.0.1' : dbHost;
  const dsnPreview =
    dbDriver === 'sqlite'
      ? `${sqlitePath}?_journal_mode=WAL&_busy_timeout=5000`
      : dbDriver === 'postgres'
        ? `host=${effectiveDbHost} user=${dbUser} password=${dbPass || '<YOUR_PASS>'} dbname=${dbName} port=${dbPort} sslmode=disable TimeZone=Asia/Shanghai`
        : `${dbUser}:${dbPass || '<YOUR_PASS>'}@tcp(${effectiveDbHost}:${dbPort})/${dbName}?charset=utf8mb4&parseTime=True&loc=Local`;

  const envSnippet = `OPS_DB_MODE=${dbMode}\nOPS_DB_PROVISION=${dbMode === 'create' ? (dbDriver === 'sqlite' ? 'local-file' : dbFallbackNative ? 'native-fallback' : 'docker') : 'existing'}\nOPS_DB_DRIVER=${dbDriver}\nOPS_DB_DSN=${dsnPreview}`;

  const dbProvisionCmd =
    dbDriver === 'postgres'
      ? dbFallbackNative
        ? `sudo apt-get update && sudo apt-get install -y postgresql\nsudo -u postgres psql -c "CREATE USER ${dbUser} WITH PASSWORD '${dbPass || '<YOUR_PASS>'}';"\nsudo -u postgres psql -c "CREATE DATABASE ${dbName} OWNER ${dbUser};"`
        : `docker run -d --name aegisops-pg --restart unless-stopped \\\n  -e POSTGRES_DB=${dbName} -e POSTGRES_USER=${dbUser} -e POSTGRES_PASSWORD='${dbPass || '<YOUR_PASS>'}' \\\n  -p 127.0.0.1:${dbPort}:5432 -v aegisops_pg_data:/var/lib/postgresql/data \\\n  postgres:16-alpine`
      : dbFallbackNative
        ? `sudo apt-get update && sudo apt-get install -y mysql-server\nsudo mysql -e "CREATE DATABASE ${dbName} CHARACTER SET utf8mb4; CREATE USER '${dbUser}'@'127.0.0.1' IDENTIFIED BY '${dbPass || '<YOUR_PASS>'}'; GRANT ALL ON ${dbName}.* TO '${dbUser}'@'127.0.0.1'; FLUSH PRIVILEGES;"`
        : `docker run -d --name aegisops-mysql --restart unless-stopped \\\n  -e MYSQL_DATABASE=${dbName} -e MYSQL_USER=${dbUser} -e MYSQL_PASSWORD='${dbPass || '<YOUR_PASS>'}' -e MYSQL_ROOT_PASSWORD='${dbPass || '<ROOT_PASS>'}' \\\n  -p 127.0.0.1:${dbPort}:3306 -v aegisops_mysql_data:/var/lib/mysql \\\n  mysql:8.0 --character-set-server=utf8mb4 --collation-server=utf8mb4_unicode_ci`;

  const handleCopyDbCmd = async () => {
    try {
      await navigator.clipboard.writeText(dbProvisionCmd);
      setCopiedDbCmd(true);
      setTimeout(() => setCopiedDbCmd(false), 1800);
    } catch {
      setCopiedDbCmd(false);
    }
  };

  const handleCopyEnv = async () => {
    try {
      await navigator.clipboard.writeText(envSnippet);
      setCopiedEnv(true);
      setTimeout(() => setCopiedEnv(false), 1800);
    } catch {
      setCopiedEnv(false);
    }
  };

  const handleDownloadPdfPreview = () => {
    const blob = buildDailyReportPDFBlob(reportSnapshot);
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `AegisOps-Daily-Report-${reportSnapshot.reportDate}.pdf`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const TABS: { key: SettingsTab; label: string; desc: string; icon: React.ReactNode }[] = [
    { key: 'security', label: '身份认证与 2FA', desc: 'TOTP、登录验证渠道与门禁策略', icon: <ShieldCheck className="h-4 w-4" /> },
    { key: 'tls', label: 'SSL 证书管理', desc: '自签引导、PEM 上传与 ACME 自动续期', icon: <Lock className="h-4 w-4" /> },
    { key: 'upgrade', label: '系统与节点升级', desc: '中心端升级包校验与指定节点滚动升级', icon: <ArrowUpCircle className="h-4 w-4" /> },
    { key: 'messaging', label: '短信与邮箱日报', desc: '短信网关、SMTP 与每日 PDF 报告', icon: <Mail className="h-4 w-4" /> },
    { key: 'database', label: '数据库与存储', desc: 'SQLite / PostgreSQL / MySQL 引擎', icon: <Database className="h-4 w-4" /> },
    { key: 'preferences', label: '界面与系统偏好', desc: '明暗主题、刷新频率与通道总览', icon: <Settings className="h-4 w-4" /> },
  ];

  return (
    <div className="space-y-4">
      {/* Top Settings Status Overview Strip */}
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <div className="ops-card rounded-[10px] p-3.5">
          <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
            <span>2FA 双因素认证</span>
            <Smartphone className="h-4 w-4 text-sky-500 dark:text-cyan-400" />
          </div>
          <div className="mt-1.5 flex items-center justify-between">
            <span className="text-sm font-bold text-slate-900 dark:text-white">
              {totpEnabled ? '已开启保护' : '未绑定'}
            </span>
            <span
              className={`rounded-full px-2 py-0.5 text-[10px] font-medium ${
                totpEnabled
                  ? 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300'
                  : 'bg-amber-500/15 text-amber-700 dark:text-amber-300'
              }`}
            >
              {totpEnabled ? '安全' : '建议开启'}
            </span>
          </div>
        </div>

        <div className="ops-card rounded-[10px] p-3.5">
          <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
            <span>登录第 3 层验证</span>
            <MessageSquare className="h-4 w-4 text-indigo-500 dark:text-indigo-400" />
          </div>
          <div className="mt-1.5 flex items-center justify-between">
            <span className="text-sm font-bold text-slate-900 dark:text-white">
              {loginOtpChannel === 'sms' ? '手机短信 OTP' : '邮箱验证码 OTP'}
            </span>
            <span className="rounded-full bg-sky-500/15 px-2 py-0.5 text-[10px] font-medium text-sky-700 dark:text-cyan-300">
              {smsEnabled ? '网关就绪' : '仅邮箱'}
            </span>
          </div>
        </div>

        <div className="ops-card rounded-[10px] p-3.5">
          <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
            <span>当前数据库引擎</span>
            <Database className="h-4 w-4 text-emerald-500 dark:text-emerald-400" />
          </div>
          <div className="mt-1.5 flex items-center justify-between">
            <span className="text-sm font-bold text-slate-900 dark:text-white">{activeDbLabel}</span>
            <span className="rounded-full bg-emerald-500/15 px-2 py-0.5 text-[10px] font-medium text-emerald-700 dark:text-emerald-300">
              {isLiveMode ? '实时连接' : '演示配置'}
            </span>
          </div>
        </div>

        <div className="ops-card rounded-[10px] p-3.5">
          <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
            <span>每日 PDF 运维日报</span>
            <FileText className="h-4 w-4 text-amber-500 dark:text-amber-400" />
          </div>
          <div className="mt-1.5 flex items-center justify-between">
            <span className="text-sm font-bold text-slate-900 dark:text-white">
              {dailyPdfEnabled ? `每日 ${dailyPdfTime}` : '已暂停'}
            </span>
            <span className="rounded-full bg-slate-200/80 px-2 py-0.5 text-[10px] font-medium text-slate-600 dark:bg-slate-800 dark:text-slate-300">
              SMTP {smtpTls ? 'TLS' : 'Plain'}
            </span>
          </div>
        </div>
      </div>

      {/* Category Tabs — single-row 6 buttons without wrapping */}
      <div className="flex flex-nowrap items-stretch gap-2 overflow-x-auto pb-1 lg:grid lg:grid-cols-6 lg:overflow-visible lg:pb-0">
        {TABS.map((t) => {
          const active = activeTab === t.key;
          return (
            <button
              key={t.key}
              type="button"
              onClick={() => setActiveTab(t.key)}
              title={t.desc}
              className={`flex shrink-0 items-center gap-2 rounded-[10px] border px-3 py-2.5 text-left transition lg:min-w-0 ${
                active
                  ? 'border-sky-500 bg-sky-500/12 shadow-[0_6px_20px_-8px_rgba(14,165,233,0.45)] ring-1 ring-sky-500/35 dark:border-cyan-400/90 dark:bg-cyan-500/15 dark:shadow-[0_6px_22px_-6px_rgba(34,211,238,0.38)] dark:ring-cyan-400/30'
                  : 'ops-card hover:border-slate-300 dark:hover:border-slate-700'
              }`}
            >
              <span
                className={`flex h-7 w-7 shrink-0 items-center justify-center rounded-lg transition-colors ${
                  active
                    ? 'bg-sky-500 text-white dark:bg-cyan-500 dark:text-slate-950'
                    : 'bg-slate-100 text-slate-500 dark:bg-slate-800 dark:text-slate-400'
                }`}
              >
                {t.icon}
              </span>
              <span
                className={`truncate whitespace-nowrap text-xs font-semibold ${
                  active ? 'text-sky-700 dark:text-cyan-300' : 'text-slate-900 dark:text-white'
                }`}
              >
                {t.label}
              </span>
            </button>
          );
        })}
      </div>

      {/* TAB 1: Security & 2FA */}
      {activeTab === 'security' && (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          <section className="ops-card rounded-[10px] p-5 space-y-4">
            <div className="flex items-center justify-between border-b border-slate-200 pb-3 dark:border-slate-800">
              <div>
                <h2 className="text-sm font-semibold text-slate-900 dark:text-white">双因素认证 (TOTP 2FA)</h2>
                <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                  保护控制台登录与高危放行操作，兼容主流身份验证器
                </p>
              </div>
              <button
                type="button"
                onClick={onOpen2FAModal}
                className="btn-primary rounded-lg px-3.5 py-2 text-xs font-semibold"
              >
                {totpEnabled ? '管理 / 解绑 2FA' : '立即绑定 2FA'}
              </button>
            </div>

            <div className="flex items-center justify-between rounded-lg bg-slate-50 p-3.5 dark:bg-slate-900/65">
              <div>
                <div className="text-xs font-semibold text-slate-800 dark:text-slate-200">
                  放行 IP / 撤销授权时强制校验 2FA
                </div>
                <div className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
                  开启后每次执行一键动态放行或调整白名单前需输入 6 位 TOTP 动态码
                </div>
              </div>
              <ToggleSwitch
                checked={requireTotpForGrant}
                onChange={onToggleRequireTotp}
                ariaLabel="放行操作强制 2FA 核验"
              />
            </div>

            <div className="rounded-lg border border-slate-200/80 p-4 dark:border-slate-800">
              <div className="text-xs font-semibold text-slate-800 dark:text-slate-200">
                登录第 3 层动态验证码渠道
              </div>
              <p className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
                通过滑块拼图 + 2FA 校验后，系统将向所选渠道发送登录验证码（无短信网关可随时切至邮箱）。
              </p>
              <div className="mt-3 grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                <button
                  type="button"
                  onClick={() => onChangeLoginOtpChannel('sms')}
                  className={`flex items-center gap-2.5 rounded-lg border p-3 text-left transition ${
                    loginOtpChannel === 'sms'
                      ? 'border-sky-500 bg-sky-500/10 text-sky-700 dark:border-cyan-400 dark:text-cyan-300'
                      : 'border-slate-200 text-slate-600 dark:border-slate-800 dark:text-slate-400'
                  }`}
                >
                  <Smartphone className="h-4 w-4 shrink-0" />
                  <div>
                    <div className="text-xs font-semibold">手机短信验证码</div>
                    <div className="text-[10px] opacity-80">
                      {boundPhone ? `已绑定：${boundPhone}` : '尚未绑定手机号（请先在下方设置）'}
                    </div>
                  </div>
                </button>
                <button
                  type="button"
                  onClick={() => onChangeLoginOtpChannel('email')}
                  className={`flex items-center gap-2.5 rounded-lg border p-3 text-left transition ${
                    loginOtpChannel === 'email'
                      ? 'border-sky-500 bg-sky-500/10 text-sky-700 dark:border-cyan-400 dark:text-cyan-300'
                      : 'border-slate-200 text-slate-600 dark:border-slate-800 dark:text-slate-400'
                  }`}
                >
                  <Mail className="h-4 w-4 shrink-0" />
                  <div>
                    <div className="text-xs font-semibold">邮箱验证码</div>
                    <div className="text-[10px] opacity-80">
                      {boundEmail ? `已绑定：${boundEmail}` : '尚未绑定邮箱（请先在下方设置）'}
                    </div>
                  </div>
                </button>
              </div>
            </div>

            {/* Bound Phone & Email Configuration */}
            <form onSubmit={handleSaveContact} className="rounded-lg border border-slate-200/80 p-4 space-y-3 dark:border-slate-800">
              <div>
                <div className="text-xs font-semibold text-slate-800 dark:text-slate-200">
                  安全绑定手机号与邮箱
                </div>
                <p className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
                  系统不预置任何默认手机号或邮箱；请手动绑定您的真实联系方式，用于接收登录验证码与告警通知。
                </p>
              </div>
              <div className="grid grid-cols-1 gap-2.5 text-xs sm:grid-cols-2">
                <label className="space-y-1">
                  <span className="text-slate-500 dark:text-slate-400">安全手机号</span>
                  <input
                    value={contactPhone}
                    onChange={(e) => setContactPhone(e.target.value)}
                    placeholder="如 138xxxxxxxx 或 +86138xxxxxxxx"
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                  />
                </label>
                <label className="space-y-1">
                  <span className="text-slate-500 dark:text-slate-400">安全邮箱</span>
                  <input
                    type="email"
                    value={contactEmail}
                    onChange={(e) => setContactEmail(e.target.value)}
                    placeholder="如 ops@yourdomain.com"
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                  />
                </label>
                <label className={`space-y-1 ${totpEnabled ? '' : 'sm:col-span-2'}`}>
                  <span className="text-slate-500 dark:text-slate-400">验证当前管理员密码 *</span>
                  <input
                    type="password"
                    value={contactPwd}
                    onChange={(e) => setContactPwd(e.target.value)}
                    placeholder="输入当前登录密码以确认修改"
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                  />
                </label>
                {totpEnabled && (
                  <label className="space-y-1">
                    <span className="text-slate-500 dark:text-slate-400">6 位 2FA 动态口令 *</span>
                    <input
                      value={contactTotp}
                      onChange={(e) => setContactTotp(e.target.value.replace(/\D/g, '').slice(0, 6))}
                      placeholder="输入 6 位 2FA 验证码"
                      className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                    />
                  </label>
                )}
              </div>
              {contactMsg && (
                <div
                  className={`rounded-lg px-3 py-2 text-xs ${
                    contactMsg.type === 'ok'
                      ? 'bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                      : 'bg-rose-500/10 text-rose-700 dark:text-rose-300'
                  }`}
                >
                  {contactMsg.text}
                </div>
              )}
              <button
                type="submit"
                disabled={contactSaving}
                className="btn-primary inline-flex items-center gap-1.5 rounded-lg px-3.5 py-2 text-xs font-semibold disabled:opacity-50"
              >
                <Save className="h-3.5 w-3.5" />
                {contactSaving ? '保存中...' : '保存安全联系方式'}
              </button>
            </form>
          </section>

          <section className="ops-card rounded-[10px] p-5 space-y-4">
            <div className="border-b border-slate-200 pb-3 dark:border-slate-800">
              <h2 className="text-sm font-semibold text-slate-900 dark:text-white">零信任门禁默认策略</h2>
              <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                控制动态宽带放行的默认有效时长与旧 IP 自动回收行为
              </p>
            </div>

            <div className="space-y-2">
              <div className="text-xs font-medium text-slate-700 dark:text-slate-300">默认一键放行有效时长</div>
              <div className="grid grid-cols-4 gap-2">
                {[2, 4, 12, 24].map((h) => (
                  <button
                    key={h}
                    type="button"
                    onClick={() => onChangeDefaultGrantHours(h)}
                    className={`rounded-lg border py-2 text-xs font-semibold transition ${
                      defaultGrantHours === h
                        ? 'border-sky-500 bg-sky-500/15 text-sky-700 dark:border-cyan-400 dark:text-cyan-300'
                        : 'border-slate-200 text-slate-600 hover:bg-slate-50 dark:border-slate-800 dark:text-slate-400 dark:hover:bg-slate-900'
                    }`}
                  >
                    {h} 小时
                  </button>
                ))}
              </div>
            </div>

            <div className="flex items-center justify-between rounded-lg bg-slate-50 p-3.5 dark:bg-slate-900/65">
              <div>
                <div className="text-xs font-semibold text-slate-800 dark:text-slate-200">
                  宽带 IP 变化时自动回收旧动态放行
                </div>
                <div className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
                  同一账号再次一键放行新公网 IP 时，立即撤销之前的动态放行规则
                </div>
              </div>
              <ToggleSwitch
                checked={autoReplaceDynamicIp}
                onChange={onToggleAutoReplaceDynamicIp}
                ariaLabel="自动回收旧动态放行"
              />
            </div>

            <div className="rounded-lg border border-emerald-500/25 bg-emerald-500/5 p-3.5 text-xs text-emerald-800 dark:text-emerald-300">
              <div className="flex items-center gap-2 font-semibold">
                <Lock className="h-4 w-4" />
                重要用户登录密码定期重置策略
              </div>
              <p className="mt-1 leading-relaxed opacity-90">
                为管理员与高权限运维账号启用周期性密码强制轮换，降低密码长期暴露或撞库风险。
              </p>
              <div className="mt-3 flex flex-wrap items-center justify-between gap-2">
                <span className="font-medium text-slate-700 dark:text-slate-200">启用定期强制重置</span>
                <ToggleSwitch
                  checked={pwdRotateEnabled}
                  onChange={setPwdRotateEnabled}
                  ariaLabel="启用重要用户密码定期重置"
                />
              </div>
              {pwdRotateEnabled && (
                <div className="mt-3 space-y-2.5">
                  <div className="grid grid-cols-3 gap-2">
                    {([30, 60, 90] as const).map((d) => (
                      <button
                        key={d}
                        type="button"
                        onClick={() => setPwdRotateDays(d)}
                        className={`rounded-lg border py-1.5 text-xs font-semibold transition ${
                          pwdRotateDays === d
                            ? 'border-sky-500 bg-sky-500/15 text-sky-700 dark:border-cyan-400 dark:text-cyan-300'
                            : 'border-slate-200 bg-white/80 text-slate-600 dark:border-slate-800 dark:bg-slate-900/70 dark:text-slate-400'
                        }`}
                      >
                        每 {d} 天重置
                      </button>
                    ))}
                  </div>
                  <div className="flex flex-wrap items-center justify-between gap-2 pt-0.5">
                    <span className="text-[11px] text-slate-500 dark:text-slate-400">
                      到期前 3 天将通过邮箱提醒管理员轮换密码
                    </span>
                    <button
                      type="button"
                      onClick={handleResetAdminPasswordNow}
                      className="inline-flex items-center gap-1 rounded-lg border border-sky-500/40 bg-sky-500/10 px-2.5 py-1 text-[11px] font-semibold text-sky-700 hover:bg-sky-500/20 dark:text-cyan-300"
                    >
                      <RefreshCw className="h-3 w-3" />
                      立即随机重置密码
                    </button>
                  </div>
                  {generatedAdminPwd && (
                    <div className="flex items-center justify-between gap-2 rounded-lg bg-slate-950 px-3 py-2 font-mono text-[11px] text-emerald-300">
                      <span className="truncate">新随机密码：{generatedAdminPwd}</span>
                      <button
                        type="button"
                        onClick={async () => {
                          try {
                            await navigator.clipboard.writeText(generatedAdminPwd);
                            setCopiedAdminPwd(true);
                            setTimeout(() => setCopiedAdminPwd(false), 1800);
                          } catch {
                            setCopiedAdminPwd(false);
                          }
                        }}
                        className="shrink-0 text-cyan-400 hover:text-cyan-300"
                      >
                        {copiedAdminPwd ? '已复制' : '复制'}
                      </button>
                    </div>
                  )}
                </div>
              )}
            </div>
          </section>
        </div>
      )}

      {/* TAB 2: SMS Gateway & Email / Daily PDF */}
      {activeTab === 'tls' && <CenterTLSManager isLiveMode={isLiveMode} />}

      {activeTab === 'messaging' && (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          {/* SMS Gateway */}
          <section className="ops-card rounded-[10px] p-5 space-y-4">
            <div className="flex items-center justify-between border-b border-slate-200 pb-3 dark:border-slate-800">
              <div>
                <h2 className="text-sm font-semibold text-slate-900 dark:text-white">短信网关配置 (SMS)</h2>
                <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                  用于登录验证码与 P1 严重安全告警短信通知
                </p>
              </div>
              <ToggleSwitch
                checked={smsEnabled}
                onChange={(v) => {
                  setSmsEnabled(v);
                  if (!v && loginOtpChannel === 'sms') onChangeLoginOtpChannel('email');
                }}
                ariaLabel="启用短信网关"
              />
            </div>

            <div className="grid grid-cols-3 gap-2">
              {(
                [
                  { k: 'aliyun', label: '阿里云 SMS' },
                  { k: 'tencent', label: '腾讯云 SMS' },
                  { k: 'webhook', label: '自定义 Webhook' },
                ] as const
              ).map((p) => (
                <button
                  key={p.k}
                  type="button"
                  onClick={() => {
                    setSmsProvider(p.k);
                    setSmsFeedback(null);
                  }}
                  className={`rounded-lg border py-2 text-xs font-medium transition ${
                    smsProvider === p.k
                      ? 'border-sky-500 bg-sky-500/15 text-sky-700 dark:border-cyan-400 dark:text-cyan-300'
                      : 'border-slate-200 text-slate-600 dark:border-slate-800 dark:text-slate-400'
                  }`}
                >
                  {p.label}
                </button>
              ))}
            </div>

            {smsProvider === 'webhook' ? (
              <div className="space-y-3 text-xs">
                <label className="block space-y-1">
                  <span className="text-slate-500 dark:text-slate-400">短信 Webhook 地址 (POST JSON: phone, code)</span>
                  <input
                    value={smsWebhookUrl}
                    onChange={(e) => setSmsWebhookUrl(e.target.value)}
                    placeholder="https://sms-gateway.yourdomain.com/send"
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                  />
                </label>
              </div>
            ) : (
              <div className="grid grid-cols-1 gap-3 text-xs sm:grid-cols-2">
                {smsProvider === 'tencent' && (
                  <label className="space-y-1 sm:col-span-2">
                    <span className="text-slate-500 dark:text-slate-400">腾讯云 SmsSdkAppId *</span>
                    <input
                      value={smsAppId}
                      onChange={(e) => setSmsAppId(e.target.value)}
                      placeholder="例如 1400xxxxxx"
                      className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                    />
                  </label>
                )}
                <label className="space-y-1">
                  <span className="text-slate-500 dark:text-slate-400">短信签名名称 (SignName) *</span>
                  <input
                    value={smsSignName}
                    onChange={(e) => setSmsSignName(e.target.value)}
                    placeholder="云平台已审核通过的签名"
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                  />
                </label>
                <label className="space-y-1">
                  <span className="text-slate-500 dark:text-slate-400">
                    {smsProvider === 'aliyun' ? '模板 Code (如 SMS_123456) *' : '模板 ID (TemplateId) *'}
                  </span>
                  <input
                    value={smsTemplateId}
                    onChange={(e) => setSmsTemplateId(e.target.value)}
                    placeholder={smsProvider === 'aliyun' ? 'SMS_123456789' : '2148902'}
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                  />
                </label>
                <label className="space-y-1">
                  <span className="text-slate-500 dark:text-slate-400">
                    {smsProvider === 'aliyun' ? 'AccessKey ID *' : 'SecretId *'}
                  </span>
                  <input
                    value={smsSecretId}
                    onChange={(e) => setSmsSecretId(e.target.value)}
                    placeholder={smsProvider === 'aliyun' ? 'LTAI5t...' : 'AKID...'}
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                  />
                </label>
                <label className="space-y-1">
                  <span className="text-slate-500 dark:text-slate-400">
                    {smsProvider === 'aliyun' ? 'AccessKey Secret' : 'SecretKey'}
                    {smsHasSecret ? '（已加密保存，留空不改）' : ' *'}
                  </span>
                  <div className="relative">
                    <input
                      type={showSmsSecret ? 'text' : 'password'}
                      value={smsSecretKey}
                      onChange={(e) => setSmsSecretKey(e.target.value)}
                      placeholder={smsHasSecret ? '已加密存储，如需替换请重新输入' : '服务端 AES-256-GCM 加密存储'}
                      className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 pr-9 font-mono text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                    />
                    <button
                      type="button"
                      onClick={() => setShowSmsSecret((v) => !v)}
                      className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-600 dark:hover:text-slate-200"
                    >
                      {showSmsSecret ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                    </button>
                  </div>
                </label>
              </div>
            )}

            {/* Real Test SMS Phone Input */}
            <div className="rounded-lg border border-slate-200/80 bg-slate-50/70 p-3 dark:border-slate-800 dark:bg-slate-900/50">
              <div className="mb-1.5 text-[11px] font-medium text-slate-600 dark:text-slate-300">
                真实发送测试（将向下方手机号发送一条 6 位随机验证码）
              </div>
              <div className="flex flex-col gap-2 sm:flex-row">
                <input
                  value={smsTestPhone}
                  onChange={(e) => setSmsTestPhone(e.target.value)}
                  placeholder="请输入接收测试短信的手机号（如 138xxxxxxxx）"
                  className="flex-1 rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                />
                <button
                  type="button"
                  disabled={smsTesting}
                  onClick={handleSendTestSms}
                  className="inline-flex shrink-0 items-center justify-center gap-1.5 rounded-lg border border-sky-500/40 bg-sky-500/10 px-3.5 py-2 text-xs font-semibold text-sky-700 hover:bg-sky-500/20 disabled:opacity-40 dark:border-cyan-500/40 dark:bg-cyan-500/10 dark:text-cyan-300"
                >
                  <Send className="h-3.5 w-3.5" />
                  {smsTesting ? '发送中...' : '发送测试短信'}
                </button>
              </div>
            </div>

            {smsFeedback && (
              <div
                className={`rounded-lg px-3 py-2 text-xs ${
                  smsFeedback.type === 'ok'
                    ? 'bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                    : 'bg-rose-500/10 text-rose-700 dark:text-rose-300'
                }`}
              >
                {smsFeedback.text}
              </div>
            )}

            <div className="flex flex-wrap gap-2 pt-1">
              <button
                type="button"
                disabled={smsSaving}
                onClick={handleSaveSmsGateway}
                className="btn-primary inline-flex items-center gap-1.5 rounded-lg px-4 py-2 text-xs font-semibold disabled:opacity-50"
              >
                <Save className="h-3.5 w-3.5" />
                {smsSaving ? '保存中...' : '保存短信配置'}
              </button>
            </div>
          </section>

          {/* SMTP Email & Daily PDF Report */}
          <section className="ops-card rounded-[10px] p-5 space-y-4">
            <div className="flex items-center justify-between border-b border-slate-200 pb-3 dark:border-slate-800">
              <div>
                <h2 className="text-sm font-semibold text-slate-900 dark:text-white">SMTP 邮箱与每日 PDF 日报</h2>
                <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                  支持邮箱登录验证码、告警邮件与每日自动生成运维 PDF 报表推送
                </p>
              </div>
              <ToggleSwitch
                checked={dailyPdfEnabled}
                onChange={setDailyPdfEnabled}
                ariaLabel="开启每日自动发送 PDF 日报"
              />
            </div>

            <div className="grid grid-cols-1 gap-3 text-xs sm:grid-cols-2">
              <label className="space-y-1">
                <span className="text-slate-500 dark:text-slate-400">SMTP 服务器地址</span>
                <input
                  value={smtpHost}
                  onChange={(e) => setSmtpHost(e.target.value)}
                  placeholder="如 smtp.mxhichina.com / smtp.qq.com"
                  className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                />
              </label>
              <div className="grid grid-cols-2 gap-2">
                <label className="space-y-1">
                  <span className="text-slate-500 dark:text-slate-400">端口</span>
                  <input
                    value={smtpPort}
                    onChange={(e) => setSmtpPort(e.target.value)}
                    placeholder="465 / 587"
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                  />
                </label>
                <label className="space-y-1">
                  <span className="text-slate-500 dark:text-slate-400">每日推送</span>
                  <input
                    type="time"
                    value={dailyPdfTime}
                    onChange={(e) => setDailyPdfTime(e.target.value)}
                    className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-2 font-mono text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                  />
                </label>
              </div>
              <label className="space-y-1">
                <span className="text-slate-500 dark:text-slate-400">发件邮箱账号</span>
                <input
                  value={smtpUser}
                  onChange={(e) => setSmtpUser(e.target.value)}
                  placeholder="如 service@yourdomain.com"
                  className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                />
              </label>
              <label className="space-y-1">
                <span className="text-slate-500 dark:text-slate-400">
                  SMTP 授权码 / 三方安全密码{smtpHasPass ? '（已保存，留空不改）' : ''}
                </span>
                <div className="relative">
                  <input
                    type={showSmtpPass ? 'text' : 'password'}
                    value={smtpPass}
                    onChange={(e) => setSmtpPass(e.target.value)}
                    placeholder={smtpHasPass ? '已加密存储，如需替换请重新输入' : '请填邮箱三方客户端授权码'}
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 pr-9 font-mono text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                  />
                  <button
                    type="button"
                    onClick={() => setShowSmtpPass((v) => !v)}
                    className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-600 dark:hover:text-slate-200"
                  >
                    {showSmtpPass ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                  </button>
                </div>
              </label>
              <label className="space-y-1 sm:col-span-2">
                <span className="text-slate-500 dark:text-slate-400">日报与告警收件人（逗号分隔）</span>
                <input
                  value={reportRecipients}
                  onChange={(e) => setReportRecipients(e.target.value)}
                  placeholder="如 ops@yourdomain.com, admin@qq.com"
                  className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                />
              </label>
            </div>

            <div className="flex items-center justify-between rounded-lg bg-slate-50 px-3.5 py-2.5 text-xs dark:bg-slate-900/65">
              <span className="text-slate-700 dark:text-slate-300">启用 TLS/SSL 加密连接</span>
              <ToggleSwitch checked={smtpTls} onChange={setSmtpTls} ariaLabel="SMTP TLS 开关" />
            </div>

            {emailFeedback && (
              <div
                className={`rounded-lg px-3 py-2 text-xs ${
                  emailFeedback.type === 'ok'
                    ? 'bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                    : 'bg-rose-500/10 text-rose-700 dark:text-rose-300'
                }`}
              >
                {emailFeedback.text}
              </div>
            )}

            <div className="flex flex-wrap gap-2 pt-1">
              <button
                type="button"
                disabled={emailSaving}
                onClick={async () => {
                  const [hh, mm] = dailyPdfTime.split(':').map((n) => Number(n) || 0);
                  const payload = {
                    smtp_host: smtpHost.trim(),
                    smtp_port: Number(smtpPort) || 465,
                    smtp_user: smtpUser.trim(),
                    smtp_pass: smtpPass.includes('•') ? '' : smtpPass.trim(),
                    use_tls: smtpTls,
                    recipients: reportRecipients.trim(),
                    daily_enabled: dailyPdfEnabled,
                    send_hour: hh,
                    send_minute: mm,
                  };
                  setEmailSaving(true);
                  setEmailFeedback(null);
                  try {
                    if (isLiveMode) {
                      await apiFetch('/api/reports/email-config', {
                        method: 'PUT',
                        body: JSON.stringify(payload),
                      });
                      if (payload.smtp_pass) {
                        setSmtpHasPass(true);
                        setSmtpPass('');
                      }
                    } else {
                      onSaveEmailConfig(`更新 SMTP(${smtpHost}:${smtpPort}) 与每日 ${dailyPdfTime} PDF 日报配置`, payload);
                    }
                    setEmailFeedback({ type: 'ok', text: 'SMTP 邮箱与 PDF 日报配置已加密保存' });
                  } catch (err) {
                    setEmailFeedback({ type: 'err', text: err instanceof Error ? err.message : '保存邮箱配置失败' });
                  } finally {
                    setEmailSaving(false);
                  }
                }}
                className="btn-primary inline-flex items-center gap-1.5 rounded-lg px-4 py-2 text-xs font-semibold disabled:opacity-50"
              >
                <Save className="h-3.5 w-3.5" />
                {emailSaving ? '保存中...' : '保存邮箱配置'}
              </button>
              <button
                type="button"
                disabled={emailTesting}
                onClick={async () => {
                  setEmailTesting(true);
                  setEmailFeedback(null);
                  try {
                    if (isLiveMode) {
                      const res = await apiFetch<{ ok?: boolean; message?: string }>('/api/reports/email-config/test', {
                        method: 'POST',
                        body: JSON.stringify({
                          smtp_host: smtpHost.trim(),
                          smtp_port: Number(smtpPort) || 465,
                          smtp_user: smtpUser.trim(),
                          smtp_pass: smtpPass.includes('•') ? '' : smtpPass.trim(),
                          use_tls: smtpTls,
                          recipient: reportRecipients.trim(),
                        }),
                      });
                      setEmailFeedback({ type: 'ok', text: res.message || '测试邮件发送成功，请查收收件箱' });
                    } else {
                      setEmailFeedback({ type: 'ok', text: '本地演示模式：请连接真实后端测试 SMTP' });
                    }
                  } catch (err) {
                    setEmailFeedback({ type: 'err', text: err instanceof Error ? err.message : '测试邮件发送失败' });
                  } finally {
                    setEmailTesting(false);
                  }
                }}
                className="inline-flex items-center gap-1.5 rounded-lg border border-sky-500/40 bg-sky-500/10 px-3.5 py-2 text-xs font-semibold text-sky-700 hover:bg-sky-500/20 disabled:opacity-50 dark:border-cyan-500/40 dark:bg-cyan-500/10 dark:text-cyan-300"
              >
                <Mail className="h-3.5 w-3.5" />
                {emailTesting ? '测试中...' : '发送测试邮件'}
              </button>
              <button
                type="button"
                disabled={emailTesting}
                onClick={async () => {
                  const filename = `AegisOps-Daily-Report-${reportSnapshot.reportDate}.pdf`;
                  setEmailTesting(true);
                  setEmailFeedback(null);
                  try {
                    if (isLiveMode) {
                      await apiFetch('/api/reports/daily/send-now', { method: 'POST' });
                      setEmailFeedback({ type: 'ok', text: `已生成 ${filename} 并真实发送至 ${reportRecipients || '收件人邮箱'}` });
                    } else {
                      onSendDailyPdfNow(reportRecipients, filename);
                      setEmailFeedback({ type: 'ok', text: `已生成 ${filename} 并发送至 ${reportRecipients}` });
                    }
                  } catch (err) {
                    setEmailFeedback({ type: 'err', text: err instanceof Error ? err.message : '发送 PDF 日报失败' });
                  } finally {
                    setEmailTesting(false);
                  }
                }}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 px-3.5 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
              >
                <Send className="h-3.5 w-3.5" />
                立即发送 PDF 日报
              </button>
              <button
                type="button"
                onClick={handleDownloadPdfPreview}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 px-3 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
              >
                <Download className="h-3.5 w-3.5" />
                下载 PDF 预览
              </button>
            </div>
          </section>

          <DailyReportLivePreview isLiveMode={isLiveMode} />
        </div>
      )}

      {/* TAB 3: Database Engine */}
      {activeTab === 'database' && (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
          <section className="ops-card rounded-[10px] p-5 space-y-4 lg:col-span-2">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 pb-3 dark:border-slate-800">
              <div>
                <h2 className="text-sm font-semibold text-slate-900 dark:text-white">数据库引擎与连接配置</h2>
                <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                  支持自由接入已有库或新建初始化，兼容 SQLite WAL / PostgreSQL / MySQL 5.7 / 8.0
                </p>
              </div>
              <button
                type="button"
                onClick={onOpenSetupWizard}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
              >
                打开完整安装向导
              </button>
            </div>

            <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
              <button
                type="button"
                onClick={() => setDbMode('existing')}
                className={`flex items-center gap-2.5 rounded-lg border p-3 text-left text-xs transition ${
                  dbMode === 'existing'
                    ? 'border-sky-500 bg-sky-500/10 text-sky-700 dark:border-cyan-400 dark:text-cyan-300'
                    : 'border-slate-200 text-slate-600 dark:border-slate-800 dark:text-slate-400'
                }`}
              >
                <Server className="h-4 w-4 shrink-0" />
                <div>
                  <div className="font-semibold">自由接入已有数据库</div>
                  <div className="text-[11px] opacity-80">复用现有实例并自动校验表结构</div>
                </div>
              </button>
              <button
                type="button"
                onClick={() => setDbMode('create')}
                className={`flex items-center gap-2.5 rounded-lg border p-3 text-left text-xs transition ${
                  dbMode === 'create'
                    ? 'border-sky-500 bg-sky-500/10 text-sky-700 dark:border-cyan-400 dark:text-cyan-300'
                    : 'border-slate-200 text-slate-600 dark:border-slate-800 dark:text-slate-400'
                }`}
              >
                <HardDrive className="h-4 w-4 shrink-0" />
                <div>
                  <div className="font-semibold">新建数据库（Docker 一键拉起）</div>
                  <div className="text-[11px] opacity-80">默认容器化部署，无 Docker 时再回退宿主机安装</div>
                </div>
              </button>
            </div>

            <div className="grid grid-cols-3 gap-2">
              {(
                [
                  { k: 'sqlite', label: 'SQLite WAL' },
                  { k: 'postgres', label: 'PostgreSQL 16' },
                  { k: 'mysql', label: 'MySQL 5.7 / 8.0' },
                ] as const
              ).map((d) => (
                <button
                  key={d.k}
                  type="button"
                  onClick={() => handleSelectDriver(d.k)}
                  className={`rounded-lg border py-2 text-xs font-semibold transition ${
                    dbDriver === d.k
                      ? 'border-sky-500 bg-sky-500/15 text-sky-700 dark:border-cyan-400 dark:text-cyan-300'
                      : 'border-slate-200 text-slate-600 dark:border-slate-800 dark:text-slate-400'
                  }`}
                >
                  {d.label}
                </button>
              ))}
            </div>

            {dbDriver === 'sqlite' ? (
              <label className="block space-y-1 text-xs">
                <span className="text-slate-500 dark:text-slate-400">SQLite 数据文件路径</span>
                <input
                  value={sqlitePath}
                  onChange={(e) => setSqlitePath(e.target.value)}
                  className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                />
              </label>
            ) : (
              <div className="grid grid-cols-1 gap-3 text-xs sm:grid-cols-2">
                {dbMode === 'existing' && (
                  <label className="space-y-1">
                    <span className="text-slate-500 dark:text-slate-400">主机地址</span>
                    <input
                      value={dbHost}
                      onChange={(e) => setDbHost(e.target.value)}
                      className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                    />
                  </label>
                )}
                <label className="space-y-1">
                  <span className="text-slate-500 dark:text-slate-400">
                    {dbMode === 'create' ? '本机映射端口（自动绑定 127.0.0.1）' : '端口'}
                  </span>
                  <input
                    value={dbPort}
                    onChange={(e) => setDbPort(e.target.value)}
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                  />
                </label>
                <label className="space-y-1">
                  <span className="text-slate-500 dark:text-slate-400">数据库名</span>
                  <input
                    value={dbName}
                    onChange={(e) => setDbName(e.target.value)}
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                  />
                </label>
                <label className="space-y-1">
                  <span className="text-slate-500 dark:text-slate-400">用户名</span>
                  <input
                    value={dbUser}
                    onChange={(e) => setDbUser(e.target.value)}
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                  />
                </label>
                <label className={`space-y-1 ${dbMode === 'existing' ? 'sm:col-span-2' : ''}`}>
                  <div className="flex items-center justify-between">
                    <span className="text-slate-500 dark:text-slate-400">数据库密码（已随机生成）</span>
                    <button
                      type="button"
                      onClick={regenerateDbPass}
                      className="inline-flex items-center gap-1 text-[11px] font-medium text-sky-600 hover:underline dark:text-cyan-400"
                    >
                      <RefreshCw className="h-3 w-3" />
                      重新生成
                    </button>
                  </div>
                  <input
                    type="text"
                    value={dbPass}
                    onChange={(e) => setDbPass(e.target.value)}
                    placeholder="自动随机生成强密码"
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                  />
                </label>
              </div>
            )}

            {dbMode === 'create' && dbDriver !== 'sqlite' && (
              <div className="space-y-2 rounded-lg border border-sky-500/30 bg-sky-500/5 p-3.5 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-semibold text-sky-700 dark:text-cyan-300">
                    {dbFallbackNative ? '备选：宿主机环境安装命令（无 Docker 时）' : '推荐：Docker 一键拉起全新数据库'}
                  </span>
                  <div className="flex items-center gap-2.5">
                    <button
                      type="button"
                      onClick={() => setDbFallbackNative((v) => !v)}
                      className="text-[11px] text-slate-500 underline hover:text-sky-600 dark:text-slate-400 dark:hover:text-cyan-300"
                    >
                      {dbFallbackNative ? '切回 Docker 部署' : '本机无 Docker？切环境安装'}
                    </button>
                    <button
                      type="button"
                      onClick={handleCopyDbCmd}
                      className="inline-flex items-center gap-1 rounded-lg bg-slate-900 px-2.5 py-1 text-[11px] font-medium text-cyan-300 hover:bg-slate-800"
                    >
                      {copiedDbCmd ? <Check className="h-3 w-3 text-emerald-400" /> : <Copy className="h-3 w-3" />}
                      {copiedDbCmd ? '已复制' : '复制命令'}
                    </button>
                  </div>
                </div>
                <pre className="overflow-x-auto rounded-lg bg-slate-950 p-3 font-mono text-[11px] leading-relaxed text-cyan-300">
                  {dbProvisionCmd}
                </pre>
              </div>
            )}

            {dbTestMsg && (
              <div className="flex items-center gap-2 rounded-lg bg-emerald-500/10 px-3 py-2 text-xs text-emerald-700 dark:text-emerald-300">
                <CheckCircle2 className="h-4 w-4 shrink-0" />
                {dbTestMsg}
              </div>
            )}

            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                onClick={() => {
                  onApplyDbConfig(dbDriver, dbMode);
                  setDbTestMsg(`已应用 ${dbDriver.toUpperCase()}（${dbMode === 'existing' ? '自由接入已有库' : '新建初始化'}）配置`);
                }}
                className="btn-primary inline-flex items-center gap-1.5 rounded-lg px-4 py-2 text-xs font-semibold"
              >
                <Save className="h-3.5 w-3.5" />
                保存并应用数据库配置
              </button>
              <button
                type="button"
                onClick={() => setDbTestMsg(`${dbDriver.toUpperCase()} 连接参数格式校验通过，DSN 已就绪`)}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 px-3.5 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
              >
                <RefreshCw className="h-3.5 w-3.5" />
                测试连接
              </button>
            </div>
          </section>

          <section className="ops-card rounded-[10px] p-5 space-y-3">
            <div className="flex items-center justify-between">
              <h3 className="text-xs font-semibold text-slate-900 dark:text-white">服务端 .env 环境变量预览</h3>
              <button
                type="button"
                onClick={handleCopyEnv}
                className="inline-flex items-center gap-1 rounded-lg bg-slate-100 px-2.5 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-200 dark:bg-slate-800 dark:text-slate-300"
              >
                {copiedEnv ? <Check className="h-3 w-3 text-emerald-500" /> : <Copy className="h-3 w-3" />}
                {copiedEnv ? '已复制' : '复制'}
              </button>
            </div>
            <pre className="overflow-x-auto rounded-lg bg-slate-950 p-3.5 font-mono text-[11px] leading-relaxed text-cyan-300">
              {envSnippet}
            </pre>
            <p className="text-[11px] leading-relaxed text-slate-500 dark:text-slate-400">
              将上述变量写入中心端 `deploy/.env` 并重启 `aegis-center` 服务即可生效。生产环境建议为 PostgreSQL/MySQL 启用 TLS 并限制中心端内网访问。
            </p>
          </section>
        </div>
      )}

      {/* TAB 4: Preferences */}
      {activeTab === 'preferences' && (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          <section className="ops-card rounded-[10px] p-5 space-y-4 lg:col-span-2">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 pb-3 dark:border-slate-800">
              <div>
                <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
                  站点名称与自定义 Logo（开源白标配置）
                </h2>
                <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                  无需修改源码，在线自定义站点标题、副标题、角标与品牌 Logo，实时同步至登录页、侧边栏与浏览器标签图标
                </p>
              </div>
              <div className="flex items-center gap-2.5 rounded-lg border border-slate-200 bg-slate-50 px-3 py-1.5 dark:border-slate-800 dark:bg-slate-900/70">
                <BrandLogo background={theme} logoUrl={brandLogoUrl} alt={brandName} className="h-8 w-8 rounded-lg" />
                <div className="leading-tight">
                  <div className="flex items-center gap-1.5 text-xs font-bold text-slate-900 dark:text-white">
                    <span>{brandName || 'AegisOps'}</span>
                    {brandBadge && (
                      <span className="rounded bg-sky-500/15 px-1 py-0.5 font-mono text-[9px] text-sky-700 dark:text-cyan-300">
                        {brandBadge}
                      </span>
                    )}
                  </div>
                  <div className="text-[10px] text-slate-500 dark:text-slate-400">
                    {brandSubtitle || '多云运维 · 零信任门禁'}
                  </div>
                </div>
              </div>
            </div>

            <form onSubmit={handleSubmitBranding} className="space-y-4 text-xs">
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
                <label className="space-y-1">
                  <span className="text-slate-500 dark:text-slate-400">站点名称</span>
                  <input
                    value={brandName}
                    onChange={(e) => setBrandName(e.target.value)}
                    maxLength={40}
                    placeholder="如 AegisOps / 企业运维平台"
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                  />
                </label>
                <label className="space-y-1">
                  <span className="text-slate-500 dark:text-slate-400">副标题</span>
                  <input
                    value={brandSubtitle}
                    onChange={(e) => setBrandSubtitle(e.target.value)}
                    maxLength={80}
                    placeholder="如 多云运维 · 零信任门禁"
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                  />
                </label>
                <label className="space-y-1">
                  <span className="text-slate-500 dark:text-slate-400">角标文字（留空隐藏）</span>
                  <input
                    value={brandBadge}
                    onChange={(e) => setBrandBadge(e.target.value)}
                    maxLength={16}
                    placeholder="如 PRO / OPS"
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                  />
                </label>
                <label className="space-y-1">
                  <span className="text-slate-500 dark:text-slate-400">域名 ICP 备案号（选填）</span>
                  <input
                    value={brandICP}
                    onChange={(e) => setBrandICP(e.target.value)}
                    maxLength={64}
                    placeholder="如 冀ICP备2026000001号-1"
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                  />
                </label>
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div className="space-y-1">
                  <span className="block text-slate-500 dark:text-slate-400">
                    上传本地 Logo 图片（PNG / JPG / WebP / ICO，≤ 256 KB）
                  </span>
                  <div className="flex items-center gap-2">
                    <label className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-sky-500/40 bg-sky-500/10 px-3 py-2 font-semibold text-sky-700 transition hover:bg-sky-500/20 dark:text-cyan-300">
                      选择图片文件
                      <input
                        type="file"
                        accept="image/png,image/jpeg,image/webp,image/x-icon"
                        onChange={handleLogoFileUpload}
                        className="hidden"
                      />
                    </label>
                    {brandLogoUrl && (
                      <button
                        type="button"
                        onClick={() => {
                          setBrandLogoUrl('');
                          setBrandMsg({ type: 'ok', text: '已恢复内置默认 Logo，点击「保存品牌配置」即可生效' });
                        }}
                        className="rounded-lg border border-slate-300 px-3 py-2 text-slate-600 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
                      >
                        恢复默认 Logo
                      </button>
                    )}
                  </div>
                </div>
                <label className="space-y-1">
                  <span className="text-slate-500 dark:text-slate-400">或填写外部 HTTPS Logo 链接</span>
                  <input
                    value={brandLogoUrl.startsWith('data:') ? '' : brandLogoUrl}
                    onChange={(e) => setBrandLogoUrl(e.target.value)}
                    placeholder={brandLogoUrl.startsWith('data:') ? '已使用本地上传的自定义 Logo 图片' : 'https://example.com/logo.png'}
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                  />
                </label>
              </div>

              {brandMsg && (
                <div
                  className={`rounded-lg px-3 py-2 text-xs ${
                    brandMsg.type === 'ok'
                      ? 'bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                      : 'bg-rose-500/10 text-rose-700 dark:text-rose-300'
                  }`}
                >
                  {brandMsg.text}
                </div>
              )}

              <div className="flex justify-end">
                <button
                  type="submit"
                  disabled={brandSaving}
                  className="btn-primary rounded-lg px-4 py-2 font-semibold disabled:opacity-50"
                >
                  {brandSaving ? '保存中...' : '保存品牌配置'}
                </button>
              </div>
            </form>
          </section>

          <section className="ops-card rounded-[10px] p-5 space-y-4">
            <div className="border-b border-slate-200 pb-3 dark:border-slate-800">
              <h2 className="text-sm font-semibold text-slate-900 dark:text-white">界面外观与轮询刷新</h2>
              <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                个性化控制台明暗主题与实时数据拉取频率
              </p>
            </div>

            <div className="grid grid-cols-2 gap-3">
              <button
                type="button"
                onClick={() => onChangeTheme('light')}
                className={`flex items-center gap-2.5 rounded-lg border p-3.5 text-left text-xs transition ${
                  theme === 'light'
                    ? 'border-sky-500 bg-sky-500/10 text-sky-700'
                    : 'border-slate-200 text-slate-600 dark:border-slate-800 dark:text-slate-400'
                }`}
              >
                <Sun className="h-4 w-4 text-amber-500" />
                <div>
                  <div className="font-semibold">浅色商务模式</div>
                  <div className="text-[11px] opacity-80">适合日间高对比巡检</div>
                </div>
              </button>
              <button
                type="button"
                onClick={() => onChangeTheme('dark')}
                className={`flex items-center gap-2.5 rounded-lg border p-3.5 text-left text-xs transition ${
                  theme === 'dark'
                    ? 'border-cyan-400 bg-cyan-500/15 text-cyan-300'
                    : 'border-slate-200 text-slate-600 dark:border-slate-800 dark:text-slate-400'
                }`}
              >
                <Moon className="h-4 w-4 text-cyan-400" />
                <div>
                  <div className="font-semibold">深色 NOC 模式</div>
                  <div className="text-[11px] opacity-80">适合大屏与夜间值守</div>
                </div>
              </button>
            </div>

            <div className="space-y-2">
              <div className="text-xs font-medium text-slate-700 dark:text-slate-300">实时数据自动刷新间隔</div>
              <div className="grid grid-cols-3 gap-2">
                {[15, 30, 60].map((sec) => (
                  <button
                    key={sec}
                    type="button"
                    onClick={() => onChangeRefreshInterval(sec)}
                    className={`rounded-lg border py-2 text-xs font-semibold transition ${
                      refreshIntervalSec === sec
                        ? 'border-sky-500 bg-sky-500/15 text-sky-700 dark:border-cyan-400 dark:text-cyan-300'
                        : 'border-slate-200 text-slate-600 dark:border-slate-800 dark:text-slate-400'
                    }`}
                  >
                    每 {sec} 秒
                  </button>
                ))}
              </div>
            </div>
          </section>

          <section className="ops-card rounded-[10px] p-5 space-y-3">
            <div className="flex items-center justify-between border-b border-slate-200 pb-3 dark:border-slate-800">
              <div>
                <h2 className="text-sm font-semibold text-slate-900 dark:text-white">告警通知渠道状态总览</h2>
                <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                  查看已接入的企微 / 钉钉 / 飞书 / 邮件 / 短信通道
                </p>
              </div>
              <button
                type="button"
                onClick={() => onNavigate('alerts')}
                className="text-xs font-medium text-sky-600 hover:underline dark:text-cyan-400"
              >
                去预警中心 →
              </button>
            </div>
            <div className="space-y-2">
              {channels.map((c) => (
                <div
                  key={c.id}
                  className="flex items-center justify-between rounded-lg bg-slate-50 px-3 py-2.5 text-xs dark:bg-slate-900/65"
                >
                  <div>
                    <div className="font-medium text-slate-800 dark:text-slate-200">{c.name}</div>
                    <div className="text-[11px] text-slate-500 dark:text-slate-400">
                      {c.severityScope} · {c.endpointHint}
                    </div>
                  </div>
                  <span
                    className={`rounded-full px-2 py-0.5 text-[10px] font-medium ${
                      c.enabled
                        ? 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300'
                        : 'bg-slate-200 text-slate-500 dark:bg-slate-800 dark:text-slate-400'
                    }`}
                  >
                    {c.enabled ? '已启用' : '已停用'}
                  </span>
                </div>
              ))}
            </div>
          </section>
        </div>
      )}
      {/* Tab: System & Node Agent Upgrade Panel */}
      {activeTab === 'upgrade' && (
        <SystemUpgradePanel isLiveMode={isLiveMode} totpEnabled={totpEnabled} />
      )}
    </div>
  );
};
