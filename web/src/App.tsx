import React, { Suspense, lazy, useEffect, useRef, useState } from 'react';
import {
  ArrowUpCircle,
  Bell,
  DatabaseBackup,
  ExternalLink,
  FileClock,
  Globe,
  LayoutDashboard,
  Lock,
  LogOut,
  Moon,
  Server,
  Settings,
  Shield,
  ShieldCheck,
  Smartphone,
  Sparkles,
  Sun,
  X,
  Zap,
} from 'lucide-react';
import {
  CURRENT_USER_ID,
  INITIAL_ALERT_CHANNELS,
  INITIAL_ALERT_EVENTS,
  INITIAL_AUDIT_LOGS,
  INITIAL_BACKUP_JOBS,
  INITIAL_CLIENT_IP,
  INITIAL_GRANTS,
  INITIAL_INVITES,
  INITIAL_NODES,
} from './data/mockData';
import { AccessGrant, AccessInvite, AlertEvent, AuditLog, BackupJob, NavKey, ProtectedApp, ServerNode, ThemeMode } from './types';
import { TwoFactorModal } from './components/TwoFactorModal';
import { TotpConfirmModal } from './components/TotpConfirmModal';
import { BrandLogo } from './components/BrandLogo';
import { BrandLoader, TopProgressBar } from './components/BrandLoader';
import { SetupWizardModal } from './components/SetupWizardModal';
import { DomainSSLOnboardingModal } from './components/DomainSSLOnboardingModal';
import { DEFAULT_FULL_PORT_RULE, isFullPortRule, PortRuleInput, ProtocolPortSelector } from './components/ProtocolPortSelector';
import { LoginPage } from './pages/LoginPage';
import { InviteRedeemPage } from './pages/InviteRedeemPage';
import {
  INITIAL_DDOS_PROFILES,
  INITIAL_DNS_ACCOUNTS,
  INITIAL_DNS_CHANGES,
  INITIAL_FAILOVER_POLICIES,
  INITIAL_MANAGED_DOMAINS,
} from './data/dnsMockData';
import { DNSAccountItem, DNSChangeItem, DNSRecordItem, ManagedDomainItem } from './lib/dnsEngine';
import {
  DomainSSLOnboardingStatus,
  apiFetch,
  checkBackendHealth,
  checkLatestVersion,
  DEFAULT_SITE_BRANDING,
  deleteNodeById,
  execNodeTerminal,
  fetchDomainSSLOnboardingStatus,
  fetchMe,
  fetchPublicBranding,
  getAuthToken,
  mapAlertChannel,
  mapAlertEvent,
  mapAuditLog,
  mapBackupJob,
  mapDDoSProfile,
  mapDNSAccount,
  mapDNSChange,
  mapFailoverPolicy,
  mapGrant,
  mapManagedDomain,
  mapNode,
  setAuthToken,
  setUnauthorizedHandler,
  SiteBrandingDTO,
  sshInstallNodeAgent,
  toggleNodeNginxGate,
  triggerNodesAgentUpgrade,
  updateNodeInfo,
  updateOTPChannel,
  updateSiteBranding,
  VersionCheckDTO,
} from './lib/apiClient';

const OverviewPage = lazy(() => import('./pages/OverviewPage').then((m) => ({ default: m.OverviewPage })));
const NodesPage = lazy(() => import('./pages/NodesPage').then((m) => ({ default: m.NodesPage })));
const DomainsPage = lazy(() => import('./pages/DomainsPage').then((m) => ({ default: m.DomainsPage })));
const AccessPage = lazy(() => import('./pages/AccessPage').then((m) => ({ default: m.AccessPage })));
const BackupsPage = lazy(() => import('./pages/BackupsPage').then((m) => ({ default: m.BackupsPage })));
const AlertsPage = lazy(() => import('./pages/AlertsPage').then((m) => ({ default: m.AlertsPage })));
const AuditPage = lazy(() => import('./pages/AuditPage').then((m) => ({ default: m.AuditPage })));
const SettingsPage = lazy(() => import('./pages/SettingsPage').then((m) => ({ default: m.SettingsPage })));

interface NavItem {
  key: NavKey;
  group: 'monitor' | 'security';
  label: string;
  subtitle: string;
  icon: React.ReactNode;
}

const NAV_ITEMS: NavItem[] = [
  {
    key: 'overview',
    group: 'monitor',
    label: '总览大盘',
    subtitle: '多云基础设施全局健康、高危异常与实时资源趋势',
    icon: <LayoutDashboard className="h-4 w-4" />,
  },
  {
    key: 'nodes',
    group: 'monitor',
    label: '服务器节点',
    subtitle: '多云主机水位、端口暴露面与 Agent 纳管',
    icon: <Server className="h-4 w-4" />,
  },
  {
    key: 'backups',
    group: 'monitor',
    label: '备份健康',
    subtitle: '防勒索只写对象存储 (COS/S3) 巡检与有效恢复点追踪',
    icon: <DatabaseBackup className="h-4 w-4" />,
  },
  {
    key: 'domains',
    group: 'security',
    label: '域名与 DNS',
    subtitle: '阿里云 / DNSPod / Cloudflare 只读解析、节点关联、证书到期与高防切换演练',
    icon: <Globe className="h-4 w-4" />,
  },
  {
    key: 'access',
    group: 'security',
    label: '访问授权中心',
    subtitle: '动态宽带放行、发送他人授权邀请链接与 Nginx 444 隐身门禁',
    icon: <ShieldCheck className="h-4 w-4" />,
  },
  {
    key: 'alerts',
    group: 'security',
    label: '预警与安全',
    subtitle: '待处理告警事件、主机防入侵巡检与分级通知渠道',
    icon: <Bell className="h-4 w-4" />,
  },
  {
    key: 'audit',
    group: 'security',
    label: '审计日志',
    subtitle: '身份鉴权、IP 放行回收、SSH 登录及关键操作时间线',
    icon: <FileClock className="h-4 w-4" />,
  },
  {
    key: 'settings',
    group: 'security',
    label: '系统设置',
    subtitle: '短信网关、SMTP 邮箱与 PDF 日报、数据库引擎及 2FA 安全开关',
    icon: <Settings className="h-4 w-4" />,
  },
];

export default function App() {
  const [theme, setTheme] = useState<ThemeMode>(() => {
    const saved = localStorage.getItem('aegis_theme');
    return saved === 'light' ? 'light' : 'dark';
  });
  const [branding, setBranding] = useState<SiteBrandingDTO>(() => {
    try {
      const raw = localStorage.getItem('aegis_branding');
      if (raw) return { ...DEFAULT_SITE_BRANDING, ...JSON.parse(raw) };
    } catch {
      // ignore invalid cache
    }
    return DEFAULT_SITE_BRANDING;
  });
  // Live backend connectivity & authenticated session restoration
  const [backendOnline, setBackendOnline] = useState(false);
  const [apiBannerError, setApiBannerError] = useState<string | null>(null);
  const [loggedInUser, setLoggedInUser] = useState<string | null>(() =>
    import.meta.env.DEV && new URLSearchParams(window.location.search).get('demo') === '1' ? 'admin' : null,
  );
  const [authChecking, setAuthChecking] = useState<boolean>(() => Boolean(getAuthToken()));
  const [activeTab, setActiveTab] = useState<NavKey>(() => {
    if (import.meta.env.DEV) {
      const t = new URLSearchParams(window.location.search).get('tab') as NavKey | null;
      if (t && ['overview', 'nodes', 'domains', 'access', 'backups', 'alerts', 'audit', 'settings'].includes(t)) {
        return t;
      }
    }
    return 'overview';
  });
  const [selectedNodeId, setSelectedNodeId] = useState<number | undefined>(undefined);
  const [clientIp, setClientIp] = useState(INITIAL_CLIENT_IP);
  const [nodes, setNodes] = useState<ServerNode[]>(() => (import.meta.env.DEV ? INITIAL_NODES : []));
  const [grants, setGrants] = useState<AccessGrant[]>(() => (import.meta.env.DEV ? INITIAL_GRANTS : []));
  const [invites, setInvites] = useState<AccessInvite[]>(() => (import.meta.env.DEV ? INITIAL_INVITES : []));
  const [protectedApps, setProtectedApps] = useState<ProtectedApp[]>(() => [
    { id: 'ssh', label: 'SSH', port: 22, builtin: true },
    { id: 'git', label: 'Git', builtin: true },
    { id: 'jenkins', label: 'Jenkins', builtin: true },
    { id: 'admin', label: 'Admin 后台', builtin: true },
    { id: 'biz_a', label: '业务系统A组', builtin: true },
    { id: 'biz_b', label: '业务系统B组', builtin: true },
    { id: 'biz_other', label: '其他业务系统', builtin: true },
  ]);
  const [backups, setBackups] = useState<BackupJob[]>(() => (import.meta.env.DEV ? INITIAL_BACKUP_JOBS : []));
  const [alerts, setAlerts] = useState<AlertEvent[]>(INITIAL_ALERT_EVENTS);
  const [alertChannels, setAlertChannels] = useState(INITIAL_ALERT_CHANNELS);
  const [auditLogs, setAuditLogs] = useState<AuditLog[]>(INITIAL_AUDIT_LOGS);
  const [dnsAccounts, setDnsAccounts] = useState<DNSAccountItem[]>(INITIAL_DNS_ACCOUNTS);
  const [managedDomains, setManagedDomains] = useState<ManagedDomainItem[]>(INITIAL_MANAGED_DOMAINS);
  const [dnsChanges, setDnsChanges] = useState<DNSChangeItem[]>(INITIAL_DNS_CHANGES);
  const [ddosProfiles, setDdosProfiles] = useState(INITIAL_DDOS_PROFILES);
  const [failoverPolicies, setFailoverPolicies] = useState(INITIAL_FAILOVER_POLICIES);
  const [toast, setToast] = useState<string | null>(null);
  const [navProgressKey, setNavProgressKey] = useState(0);
  const [navProgressActive, setNavProgressActive] = useState(false);
  const [refreshIntervalSec, setRefreshIntervalSec] = useState(15);
  const mainScrollRef = useRef<HTMLElement | null>(null);

  const isLiveMode = backendOnline || !import.meta.env.DEV;

  const refreshLiveClusterData = async () => {
    try {
      const [
        rawNodes,
        rawGrantsRes,
        rawInvites,
        rawBackups,
        rawEvents,
        rawChannels,
        rawAudit,
        rawDnsAccts,
        rawDomains,
        rawChanges,
        rawDdos,
        rawFailover,
      ] = await Promise.all([
        apiFetch<Record<string, unknown>[]>('/api/nodes'),
        apiFetch<{ client_ip: string; grants: Record<string, unknown>[] }>('/api/access/grants'),
        apiFetch<Record<string, unknown>[]>('/api/access/invites').catch(() => []),
        apiFetch<Record<string, unknown>[]>('/api/backups/jobs'),
        apiFetch<Record<string, unknown>[]>('/api/alerts/events'),
        apiFetch<Record<string, unknown>[]>('/api/alerts/channels'),
        apiFetch<Record<string, unknown>[]>('/api/audit/logs'),
        apiFetch<Record<string, unknown>[]>('/api/dns/accounts'),
        apiFetch<Record<string, unknown>[]>('/api/dns/domains'),
        apiFetch<Record<string, unknown>[]>('/api/dns/changes'),
        apiFetch<Record<string, unknown>[]>('/api/ddos/profiles'),
        apiFetch<Record<string, unknown>[]>('/api/dns/failover/policies'),
      ]);

      setNodes((rawNodes ?? []).map(mapNode));
      if (rawGrantsRes?.client_ip) setClientIp(rawGrantsRes.client_ip);
      setGrants((rawGrantsRes?.grants ?? []).map(mapGrant));
      setInvites(
        (rawInvites ?? []).map((item) => ({
          id: Number(item.id ?? 0),
          code: String(item.code ?? ''),
          inviteType: (String(item.invite_type ?? 'one_time') === 'long_term' ? 'long_term' : 'one_time'),
          inviteeName: String(item.invitee_name ?? ''),
          inviteeEmail: item.invitee_email ? String(item.invitee_email) : undefined,
          emailSent: Boolean(item.email_sent),
          passcode: String(item.passcode ?? ''),
          totpEnabled: Boolean(item.totp_enabled),
          redeemCount: Number(item.redeem_count ?? 0),
          nodeScope: String(item.node_scope ?? '*'),
          services: String(item.services ?? '')
            .split(',')
            .map((s) => s.trim())
            .filter(Boolean),
          grantHours: Number(item.grant_hours ?? 4),
          linkExpiresAt: String(item.link_expires_at ?? ''),
          status: (String(item.status ?? 'pending') as 'pending' | 'used' | 'revoked'),
          usedByIp: item.used_by_ip ? String(item.used_by_ip) : undefined,
          createdAt: String(item.created_at ?? ''),
        })),
      );
      setBackups((rawBackups ?? []).map(mapBackupJob));
      setAlerts((rawEvents ?? []).map(mapAlertEvent));
      setAlertChannels((rawChannels ?? []).map(mapAlertChannel));
      setAuditLogs((rawAudit ?? []).map(mapAuditLog));
      setDnsAccounts((rawDnsAccts ?? []).map(mapDNSAccount));
      const domainRows = rawDomains ?? [];
      const domainWithRecords = await Promise.all(
        domainRows.map(async (d) => {
          const id = Number(d.id ?? 0);
          let recs: DNSRecordItem[] = [];
          if (id > 0) {
            try {
              const rawRecsRes = await apiFetch<
                Record<string, unknown>[] | { items?: Record<string, unknown>[] }
              >(`/api/dns/domains/${id}/records?page_size=500`);
              const rawRecs = Array.isArray(rawRecsRes) ? rawRecsRes : (rawRecsRes?.items ?? []);
              recs = rawRecs.map((r) => ({
                id: String(r.provider_record_id ?? r.id ?? ''),
                rr: String(r.rr ?? '@'),
                type: String(r.type ?? 'A') as DNSRecordItem['type'],
                value: String(r.value ?? ''),
                line: String(r.line ?? '默认'),
                ttl: Number(r.ttl ?? 600),
                enabled: r.enabled !== false,
                proxied: Boolean(r.proxied),
                remark: String(r.remark ?? ''),
              }));
            } catch {
              recs = [];
            }
          }
          return mapManagedDomain(d, recs);
        }),
      );
      setManagedDomains(domainWithRecords);
      setDnsChanges((rawChanges ?? []).map(mapDNSChange));
      setDdosProfiles((rawDdos ?? []).map(mapDDoSProfile));
      setFailoverPolicies((rawFailover ?? []).map(mapFailoverPolicy));
      setApiBannerError(null);
    } catch (err) {
      setApiBannerError(err instanceof Error ? err.message : '后端数据同步失败');
    }
  };

  useEffect(() => {
    setUnauthorizedHandler(() => {
      setLoggedInUser(null);
      setOnboardingStatus(null);
      setToast('会话已过期或未授权，请重新登录');
    });

    (async () => {
      try {
        const alive = await checkBackendHealth();
        setBackendOnline(alive);
        if (alive) {
          fetchPublicBranding()
            .then((b) => {
              setBranding(b);
              try {
                localStorage.setItem('aegis_branding', JSON.stringify(b));
              } catch {
                // ignore storage quota errors
              }
            })
            .catch(() => {});
        }
        if (alive && getAuthToken()) {
          try {
            const me = await fetchMe();
            setLoggedInUser(me.user.username);
            setClientIp(me.client_ip);
            setTotpEnabled(me.user.totp_enabled);
            setBoundPhone(me.user.bound_phone || '');
            setBoundEmail(me.user.bound_email || '');
            setLoginOtpChannel(me.user.login_otp_channel || 'sms');
          } catch {
            setAuthToken(null);
          }
        }
      } finally {
        setAuthChecking(false);
      }
    })();
  }, []);

  useEffect(() => {
    const titleBase = branding.site_name?.trim() || 'AegisOps';
    const sub = branding.site_subtitle?.trim();
    document.title = sub ? `${titleBase} · ${sub}` : titleBase;
    let link = document.querySelector<HTMLLinkElement>('link[rel="icon"]');
    if (!link) {
      link = document.createElement('link');
      link.rel = 'icon';
      document.head.appendChild(link);
    }
    link.href = branding.logo_url?.trim() || '/favicon.svg?v=prism03';
  }, [branding]);

  useEffect(() => {
    if (!loggedInUser || !isLiveMode) return;
    void refreshLiveClusterData();
    const timer = setInterval(() => void refreshLiveClusterData(), refreshIntervalSec * 1000);
    return () => clearInterval(timer);
  }, [loggedInUser, isLiveMode, refreshIntervalSec]);

  useEffect(() => {
    if (!loggedInUser || !isLiveMode) return;
    let cancelled = false;
    checkLatestVersion()
      .then((res) => {
        if (cancelled) return;
        setVersionInfo(res);
        if (res.has_update) {
          const dismissed = localStorage.getItem('aegis_dismissed_version');
          if (dismissed !== res.latest_version) {
            setShowUpdateModal(true);
          }
        }
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [loggedInUser, isLiveMode]);

  // 2FA, Contact & Version Check state
  const [totpEnabled, setTotpEnabled] = useState(false);
  const [boundPhone, setBoundPhone] = useState('');
  const [boundEmail, setBoundEmail] = useState('');
  const [versionInfo, setVersionInfo] = useState<VersionCheckDTO | null>(null);
  const [showUpdateModal, setShowUpdateModal] = useState(false);
  const [wssUpgradePrompt, setWssUpgradePrompt] = useState<{
    nodeId: number;
    nodeName: string;
    resolve: (res: { ok: boolean; message?: string; error?: string }) => void;
  } | null>(null);
  const [wssUpgradeLoading, setWssUpgradeLoading] = useState(false);
  const [wssUpgradeErr, setWssUpgradeErr] = useState<string | null>(null);
  const [requireTotpForGrant, setRequireTotpForGrant] = useState(true);
  const [loginOtpChannel, setLoginOtpChannel] = useState<'sms' | 'email'>('sms');
  const [show2FAModal, setShow2FAModal] = useState(false);

  // Database Setup Wizard state (SQLite / PostgreSQL / MySQL)
  const [showSetupWizard, setShowSetupWizard] = useState(false);
  const [onboardingStatus, setOnboardingStatus] = useState<DomainSSLOnboardingStatus | null>(null);
  const [settingsInitialTab, setSettingsInitialTab] = useState<'security' | 'tls' | 'upgrade' | 'messaging' | 'database' | 'preferences' | undefined>(undefined);
  const [activeDbLabel, setActiveDbLabel] = useState('MySQL 5.7 / 8.0');
  const [autoReplaceDynamicIp, setAutoReplaceDynamicIp] = useState(true);

  // Quick-grant modal state (separated Service Mode vs Protocol/Port Mode, with target node selector)
  const [showQuickGrantModal, setShowQuickGrantModal] = useState(false);
  const [quickHours, setQuickHours] = useState(4);
  const [quickMode, setQuickMode] = useState<'port_rules' | 'services'>('port_rules');
  const [quickNodeScope, setQuickNodeScope] = useState<string>('*');
  const [quickServices, setQuickServices] = useState<string[]>(['ssh', 'git', 'jenkins']);
  const [quickRules, setQuickRules] = useState<PortRuleInput[]>([{ ...DEFAULT_FULL_PORT_RULE }]);
  const [quickConfirmFull, setQuickConfirmFull] = useState(false);
  const [quickTotp, setQuickTotp] = useState('');
  const [quickTotpErr, setQuickTotpErr] = useState('');

  useEffect(() => {
    const root = document.documentElement;
    if (theme === 'dark') {
      root.classList.add('dark');
    } else {
      root.classList.remove('dark');
    }
    localStorage.setItem('aegis_theme', theme);
  }, [theme]);

  const handleNavigate = (tab: NavKey) => {
    setActiveTab(tab);
    setNavProgressKey((k) => k + 1);
    setNavProgressActive(true);
    window.setTimeout(() => setNavProgressActive(false), 600);
    if (mainScrollRef.current) {
      mainScrollRef.current.scrollTo({ top: 0, behavior: 'smooth' });
    }
  };

  const showToast = (msg: string) => {
    setToast(msg);
    setTimeout(() => setToast(null), 3200);
  };

  const nowString = () => {
    const d = new Date();
    const pad = (n: number) => String(n).padStart(2, '0');
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  };

  const handleGrantCurrentIp = async (
    hours: number,
    services: string[],
    rules?: PortRuleInput[],
    totpCode?: string,
    nodeIds: string = '*',
  ): Promise<boolean> => {
    if (isLiveMode) {
      try {
        await apiFetch('/api/access/grant-current-ip', {
          method: 'POST',
          body: JSON.stringify({
            hours,
            services: services.join(','),
            rules: rules || [],
            node_ids: nodeIds || '*',
            totp_code: totpCode || '',
          }),
        });
        await refreshLiveClusterData();
        showToast(`已下发动态放行 ${clientIp}（节点: ${nodeIds === '*' ? '全部' : nodeIds}，${hours} 小时，等待目标节点回执）`);
        return true;
      } catch (err) {
        const msg = err instanceof Error ? err.message : '放行失败';
        setQuickTotpErr(msg);
        showToast(msg);
        return false;
      }
    }
    const exp = new Date(Date.now() + hours * 3600 * 1000).toISOString();
    setGrants((prev) => [
      {
        id: Date.now(),
        ownerId: CURRENT_USER_ID,
        ownerLabel: '张总 · 超级管理员',
        grantType: 'dynamic',
        ipAddress: clientIp,
        nodeScope: nodeIds === '*' ? `全部节点 (${nodes.length}台)` : `节点 ${nodeIds}`,
        services,
        rulesJson: rules && rules.length > 0 ? JSON.stringify(rules) : undefined,
        status: 'active',
        syncStatus: 'synced',
        expiresAt: exp,
        createdAt: nowString(),
        note: `一键动态放行 (${hours} 小时后自动回收)`,
      },
      ...prev.map((g) =>
        g.grantType === 'dynamic' && g.ownerId === CURRENT_USER_ID
          ? { ...g, status: 'revoked' as const }
          : g,
      ),
    ]);
    setAuditLogs((prev) => [
      {
        id: Date.now(),
        actor: 'admin',
        action: 'grant_ip',
        target: clientIp,
        clientIp,
        detail: `一键放行动态 IP ${clientIp}（节点: ${nodeIds}，服务: ${services.join('/') || '自定义协议端口'}，有效期 ${hours}h）`,
        createdAt: nowString(),
      },
      ...prev,
    ]);
    showToast(`演示模式：已记录放行 ${clientIp}（${hours} 小时）`);
    return true;
  };

  const handleGrantOtherIp = async (
    label: string,
    ip: string,
    services: string[],
    hours: number | null,
    grantType: 'manual_dynamic' | 'fixed_jenkins' | 'fixed_custom' | 'emergency',
    note: string,
    rules?: PortRuleInput[],
    nodeIds: string = '*',
    totpCode?: string,
  ): Promise<boolean> => {
    if (isLiveMode) {
      try {
        await apiFetch('/api/access/fixed', {
          method: 'POST',
          body: JSON.stringify({
            owner_label: label,
            grant_type: grantType,
            ip_address: ip,
            node_ids: nodeIds || '*',
            services: services.join(','),
            rules: rules || [],
            hours: hours ?? 0,
            note,
            totp_code: totpCode || '',
          }),
        });
        await refreshLiveClusterData();
        showToast(`已在后端创建白名单 ${label} (${ip})，等待目标节点回执`);
        return true;
      } catch (err) {
        showToast(err instanceof Error ? err.message : '创建白名单失败');
        return false;
      }
    }
    const exp = hours ? new Date(Date.now() + hours * 3600 * 1000).toISOString() : null;
    setGrants((prev) => [
      {
        id: Date.now(),
        ownerId: `other_${Date.now()}`,
        ownerLabel: label,
        grantType,
        ipAddress: ip,
        nodeScope: nodeIds === '*' ? '全部业务服务器' : `节点 ${nodeIds}`,
        services,
        rulesJson: rules && rules.length > 0 ? JSON.stringify(rules) : undefined,
        status: 'active',
        syncStatus: 'synced',
        expiresAt: exp,
        createdAt: nowString(),
        note,
      },
      ...prev,
    ]);
    setAuditLogs((prev) => [
      {
        id: Date.now(),
        actor: 'admin',
        action: grantType === 'manual_dynamic' ? 'grant_ip' : 'grant_fixed_ip',
        target: ip,
        clientIp,
        detail: `为 ${label} 放行 IP ${ip}（节点: ${nodeIds}，服务: ${services.join('/') || '自定义协议端口'}${hours ? `，有效期 ${hours}h` : '，永久'}）`,
        createdAt: nowString(),
      },
      ...prev,
    ]);
    showToast(`已为 ${label} 放行 IP ${ip}`);
    return true;
  };

  const handleCreateInvite = async (
    inviteeName: string,
    inviteeEmail: string,
    services: string[],
    grantHours: number,
    linkMinutes: number,
    nodeScope: string,
    inviteType: 'one_time' | 'long_term' = 'one_time',
    linkDays = 90,
  ) => {
    if (isLiveMode) {
      try {
        const res = await apiFetch<{
          id: number;
          code: string;
          invite_type?: 'one_time' | 'long_term';
          invitee_name: string;
          invitee_email: string;
          email_sent: boolean;
          passcode: string;
          totp_enabled?: boolean;
          redeem_count?: number;
          node_scope: string;
          services: string;
          grant_hours: number;
          link_expires_at: string;
          status: 'pending' | 'used' | 'revoked';
          created_at: string;
          email_error?: string;
        }>('/api/access/invites', {
          method: 'POST',
          body: JSON.stringify({
            invite_type: inviteType,
            invitee_name: inviteeName,
            invitee_email: inviteeEmail,
            services: services.join(','),
            grant_hours: grantHours,
            link_minutes: linkMinutes,
            link_days: linkDays,
            node_scope: nodeScope,
            base_url: window.location.origin,
          }),
        });
        setInvites((prev) => [
          {
            id: res.id,
            code: res.code,
            inviteType: res.invite_type === 'long_term' ? 'long_term' : 'one_time',
            inviteeName: res.invitee_name,
            inviteeEmail: res.invitee_email || undefined,
            emailSent: res.email_sent,
            passcode: res.passcode,
            totpEnabled: Boolean(res.totp_enabled),
            redeemCount: Number(res.redeem_count ?? 0),
            nodeScope: res.node_scope,
            services: res.services.split(',').filter(Boolean),
            grantHours: res.grant_hours,
            linkExpiresAt: res.link_expires_at,
            status: res.status,
            createdAt: res.created_at,
          },
          ...prev,
        ]);
        const modeLabel = inviteType === 'long_term' ? '长期多 IP 个人通道' : '一次性授权邀请';
        if (res.email_sent) {
          showToast(`已生成${modeLabel}并通过 SMTP 邮箱网关发送至 ${res.invitee_email}`);
        } else if (res.email_error) {
          showToast(`${modeLabel}已生成，但邮件发送失败：${res.email_error}`);
        } else {
          showToast(`已生成 ${inviteeName} 的${modeLabel}与 6 位口令`);
        }
      } catch (err) {
        showToast(err instanceof Error ? err.message : '生成邀请失败');
      }
      return;
    }

    const randCode = 'inv_' + Math.random().toString(16).slice(2, 14);
    const passcode = String(Math.floor(100000 + Math.random() * 900000));
    const created: AccessInvite = {
      id: Date.now(),
      code: randCode,
      inviteType,
      inviteeName,
      inviteeEmail: inviteeEmail || undefined,
      emailSent: Boolean(inviteeEmail),
      passcode,
      totpEnabled: false,
      redeemCount: 0,
      nodeScope,
      services,
      grantHours,
      linkExpiresAt: new Date(
        Date.now() + (inviteType === 'long_term' ? linkDays * 86400 : linkMinutes * 60) * 1000,
      ).toISOString(),
      status: 'pending',
      createdAt: nowString(),
    };
    setInvites((prev) => [created, ...prev]);
    setAuditLogs((prev) => [
      {
        id: Date.now(),
        actor: 'admin',
        action: 'grant_ip',
        target: inviteeEmail || inviteeName,
        clientIp,
        detail: inviteeEmail
          ? `生成授权邀请并通过 SMTP 邮箱网关发送至 ${inviteeEmail}（受邀人: ${inviteeName}，服务: ${services.join('/')}，放行 ${grantHours}h）`
          : `生成一次性授权邀请链接（受邀人: ${inviteeName}，服务: ${services.join('/')}，放行 ${grantHours}h）`,
        createdAt: nowString(),
      },
      ...prev,
    ]);
    showToast(
      inviteeEmail
        ? `已生成邀请并通过邮箱网关发送至 ${inviteeEmail}`
        : `已生成 ${inviteeName} 的授权邀请链接与 6 位口令`,
    );
  };

  const handleRevokeInvite = async (inviteId: number) => {
    if (isLiveMode) {
      try {
        await apiFetch(`/api/access/invites/${inviteId}/revoke`, { method: 'POST' });
        setInvites((prev) => prev.map((i) => (i.id === inviteId ? { ...i, status: 'revoked' } : i)));
        showToast('已作废该授权邀请链接');
      } catch (err) {
        showToast(err instanceof Error ? err.message : '作废邀请失败');
      }
      return;
    }
    setInvites((prev) => prev.map((i) => (i.id === inviteId ? { ...i, status: 'revoked' } : i)));
    showToast('已作废该授权邀请链接');
  };

  const handleRevokeGrant = async (id: number) => {
    if (isLiveMode) {
      try {
        await apiFetch(`/api/access/grants/${id}/revoke`, { method: 'POST' });
        await refreshLiveClusterData();
        showToast('已撤销访问授权并同步至节点');
      } catch (err) {
        showToast(err instanceof Error ? err.message : '撤销失败');
      }
      return;
    }
    const target = grants.find((g) => g.id === id);
    setGrants((prev) => prev.map((g) => (g.id === id ? { ...g, status: 'revoked' } : g)));
    if (target) {
      setAuditLogs((prev) => [
        {
          id: Date.now(),
          actor: 'admin',
          action: 'revoke_ip',
          target: target.ipAddress,
          clientIp,
          detail: `手动撤销放行 ${target.ownerLabel} (${target.ipAddress})`,
          createdAt: nowString(),
        },
        ...prev,
      ]);
      showToast(`已撤销 ${target.ipAddress} 的访问授权`);
    }
  };

  const handleTriggerBackup = async (id: number) => {
    if (isLiveMode) {
      try {
        await apiFetch(`/api/backups/jobs/${id}/trigger`, { method: 'POST' });
        await refreshLiveClusterData();
        showToast('已向目标节点下发备份执行指令');
      } catch (err) {
        showToast(err instanceof Error ? err.message : '触发备份失败');
      }
      return;
    }
    const job = backups.find((b) => b.id === id);
    const ts = nowString();
    setBackups((prev) =>
      prev.map((b) => {
        if (b.id !== id) return b;
        const nextSize = b.lastStatus === 'size_anomaly' ? 479.2 : Number((b.lastSizeMB + 1.2).toFixed(1));
        return {
          ...b,
          lastStatus: 'healthy',
          lastRunAt: ts,
          lastValidPoint: `${ts} (${nextSize} MB)`,
          sizeDeltaPct: 0.9,
          lastSizeMB: nextSize,
          sizeTrendMB: [...b.sizeTrendMB.slice(0, -1), nextSize],
        };
      }),
    );
    if (job) {
      setAuditLogs((prev) => [
        {
          id: Date.now(),
          actor: 'admin',
          action: 'backup_trigger',
          target: job.name,
          clientIp,
          detail: `手动触发备份任务「${job.name}」，已同步更新体积趋势与有效恢复点`,
          createdAt: ts,
        },
        ...prev,
      ]);
      showToast(`备份任务「${job.name}」执行完成`);
    }
  };

  const handleResolveEvent = async (id: number) => {
    if (isLiveMode) {
      try {
        await apiFetch(`/api/alerts/events/${id}/resolve`, { method: 'POST' });
        await refreshLiveClusterData();
        showToast('已标记该告警为已处理');
      } catch (err) {
        showToast(err instanceof Error ? err.message : '操作失败');
      }
      return;
    }
    const ev = alerts.find((e) => e.id === id);
    setAlerts((prev) => prev.map((e) => (e.id === id ? { ...e, status: 'resolved' } : e)));
    if (ev) {
      setAuditLogs((prev) => [
        {
          id: Date.now(),
          actor: 'admin',
          action: 'resolve_alert',
          target: ev.nodeName,
          clientIp,
          detail: `标记告警已处理：${ev.title}`,
          createdAt: nowString(),
        },
        ...prev,
      ]);
    }
    showToast('已标记该告警为已处理');
  };

  const handleAddNode = async (node: ServerNode): Promise<{ ok: boolean; nodeId?: number; installCmd?: string; expiresAt?: string; error?: string }> => {
    if (isLiveMode) {
      try {
        const res = await apiFetch<{
          node?: Record<string, unknown>;
          install_cmd?: string;
          registration_expires_at?: string;
        }>('/api/nodes', {
          method: 'POST',
          body: JSON.stringify({
            name: node.name,
            provider: node.provider,
            region: node.region,
            role_tag: node.roleTag,
            public_ip: node.publicIp,
            private_ip: node.privateIp,
            ssh_port: node.sshPort,
          }),
        });
        await refreshLiveClusterData();
        const createdId = res.node?.id ? Number(res.node.id) : undefined;
        showToast(`已在后端创建待接入节点 ${node.name}，并签发 15 分钟一次性注册命令`);
        return {
          ok: true,
          nodeId: createdId,
          installCmd: res.install_cmd,
          expiresAt: res.registration_expires_at,
        };
      } catch (err) {
        const msg = err instanceof Error ? err.message : '创建节点失败';
        showToast(msg);
        return { ok: false, error: msg };
      }
    }
    setNodes((prev) => [...prev, node]);
    setAuditLogs((prev) => [
      {
        id: Date.now(),
        actor: 'admin',
        action: 'add_node',
        target: node.name,
        clientIp,
        detail: `创建待接入节点 ${node.name} (${node.provider} · ${node.publicIp})`,
        createdAt: nowString(),
      },
      ...prev,
    ]);
    showToast(`演示模式已添加节点 ${node.name}（连接真实后端后可生成一次性注册命令）`);
    return {
      ok: false,
      error: '当前处于前端演示模式，未连接真实后端，无法签发真实一次性注册命令。请部署并登录真实后端后重试。',
    };
  };

  const handleRotateNodeToken = async (nodeId: number): Promise<{ ok: boolean; installCmd?: string; expiresAt?: string; error?: string }> => {
    if (!isLiveMode) {
      return { ok: false, error: '当前处于前端演示模式，无法轮换真实节点凭据。' };
    }
    try {
      const res = await apiFetch<{ install_cmd?: string; registration_expires_at?: string }>(`/api/nodes/${nodeId}/rotate-token`, {
        method: 'POST',
      });
      await refreshLiveClusterData();
      showToast('已吊销旧凭据并签发新的一次性重注册命令');
      return { ok: true, installCmd: res.install_cmd, expiresAt: res.registration_expires_at };
    } catch (err) {
      const msg = err instanceof Error ? err.message : '轮换节点凭据失败';
      showToast(msg);
      return { ok: false, error: msg };
    }
  };

  const handleRevokeNodeToken = async (nodeId: number): Promise<{ ok: boolean; error?: string }> => {
    if (!isLiveMode) {
      return { ok: false, error: '当前处于前端演示模式，无法吊销真实节点凭据。' };
    }
    try {
      await apiFetch(`/api/nodes/${nodeId}/revoke-token`, { method: 'POST' });
      await refreshLiveClusterData();
      showToast('已吊销该节点凭据并强制断开其 Agent 连接');
      return { ok: true };
    } catch (err) {
      const msg = err instanceof Error ? err.message : '吊销节点凭据失败';
      showToast(msg);
      return { ok: false, error: msg };
    }
  };

  const toggleQuickSvc = (svc: string) => {
    setQuickServices((prev) =>
      prev.includes(svc) ? (prev.length > 1 ? prev.filter((s) => s !== svc) : prev) : [...prev, svc],
    );
  };

  const handleConfirmQuickGrant = async () => {
    if (quickMode === 'port_rules' && isFullPortRule(quickRules) && !quickConfirmFull) {
      setQuickTotpErr('请先勾选确认全端口放行说明');
      return;
    }
    if (totpEnabled && requireTotpForGrant && !/^\d{6}$/.test(quickTotp.trim())) {
      setQuickTotpErr('已开启 2FA 保护，请输入 6 位动态验证码');
      return;
    }
    setQuickTotpErr('');
    const sendServices = quickMode === 'services' ? quickServices : [];
    const sendRules = quickMode === 'port_rules' ? quickRules : [];
    const ok = await handleGrantCurrentIp(quickHours, sendServices, sendRules, quickTotp.trim(), quickNodeScope);
    if (ok !== false) {
      setQuickTotp('');
      setShowQuickGrantModal(false);
    }
  };

  const [inviteRedeemCode, setInviteRedeemCode] = useState<string | null>(() => {
    const code = new URLSearchParams(window.location.search).get('invite');
    return code ? code.trim() : null;
  });

  const activeNav = NAV_ITEMS.find((i) => i.key === activeTab)!;

  if (inviteRedeemCode) {
    return (
      <InviteRedeemPage
        inviteCode={inviteRedeemCode}
        siteName={branding.site_name}
        isLiveMode={isLiveMode}
        onExitToLogin={() => {
          setInviteRedeemCode(null);
          const url = new URL(window.location.href);
          url.searchParams.delete('invite');
          window.history.replaceState({}, '', url.toString());
        }}
      />
    );
  }

  if (authChecking) {
    return (
      <BrandLoader
        variant="fullscreen"
        theme={theme}
        branding={branding}
        subtitle="正在校验零信任安全会话..."
      />
    );
  }

  if (!loggedInUser) {
    return (
      <>
        <LoginPage
          theme={theme}
          backendOnline={backendOnline}
          totpEnabled={totpEnabled}
          defaultOtpChannel={loginOtpChannel}
          branding={branding}
          onToggleTheme={setTheme}
          onOpenSetupWizard={() => setShowSetupWizard(true)}
          onLoginSuccess={(user, used2FA, channel, detectedIp) => {
            setLoggedInUser(user);
            setLoginOtpChannel(channel);
            if (detectedIp) setClientIp(detectedIp);
            if (!backendOnline && used2FA) setTotpEnabled(true);
            setAuditLogs((prev) => [
              {
                id: Date.now(),
                actor: user,
                action: 'login',
                target: 'dashboard',
                clientIp: detectedIp || clientIp,
                detail: `通过安全验证（${channel === 'sms' ? '短信/引导码' : '邮箱验证码'}）登录监控大盘`,
                createdAt: nowString(),
              },
              ...prev,
            ]);
            const loginToken = getAuthToken();
            if (backendOnline && loginToken) {
              void fetchMe()
                .then((me) => {
                  if (loginToken === getAuthToken()) {
                    setTotpEnabled(Boolean(me.user.totp_enabled));
                    setBoundPhone(me.user.bound_phone || '');
                    setBoundEmail(me.user.bound_email || '');
                    setLoginOtpChannel(me.user.login_otp_channel || channel);
                  }
                })
                .catch(() => {});
              void fetchDomainSSLOnboardingStatus()
                .then((st) => {
                  if (st.should_prompt && loginToken === getAuthToken()) {
                    setOnboardingStatus(st);
                  }
                })
                .catch(() => {
                  // Do not block dashboard login on transient onboarding check error
                });
            }
          }}
        />
        <SetupWizardModal
          open={showSetupWizard}
          onClose={() => setShowSetupWizard(false)}
          onSaved={(drv, mode) => {
            const nameMap = { sqlite: 'SQLite WAL', postgres: 'PostgreSQL 16', mysql: 'MySQL 5.7 / 8.0' };
            setActiveDbLabel(nameMap[drv]);
            showToast(`数据库向导已配置：${nameMap[drv]}（${mode === 'existing' ? '自由接入已有库' : '新建初始化'}）`);
          }}
        />
      </>
    );
  }

  const handleLogout = () => {
    setAuthToken(null);
    setLoggedInUser(null);
    setOnboardingStatus(null);
  };
  const firingCount = alerts.filter((a) => a.status === 'firing').length;
  const activeGrantCount = grants.filter(
    (g) => g.status === 'active' && (!g.expiresAt || new Date(g.expiresAt).getTime() > Date.now()),
  ).length;

  const renderNavGroup = (group: 'monitor' | 'security', title: string) => (
    <div className="space-y-1">
      <div className="px-3 pb-1 text-[10px] font-semibold uppercase tracking-widest text-slate-400 dark:text-slate-500">
        {title}
      </div>
      {NAV_ITEMS.filter((i) => i.group === group).map((item) => {
        const isActive = activeTab === item.key;
        return (
          <button
            key={item.key}
            onClick={() => handleNavigate(item.key)}
            className={`group relative flex w-full items-center justify-between rounded-lg px-3 py-2.5 text-[13px] font-medium transition-all ${
              isActive
                ? 'bg-sky-500/10 text-sky-700 dark:bg-cyan-500/15 dark:text-cyan-300'
                : 'text-slate-600 hover:bg-slate-100/90 hover:text-slate-900 dark:text-slate-400 dark:hover:bg-slate-800/60 dark:hover:text-slate-100'
            }`}
          >
            {isActive && (
              <span className="absolute left-0 top-1/2 h-5 w-1 -translate-y-1/2 rounded-r-full bg-sky-500 dark:bg-cyan-400" />
            )}
            <span className="flex items-center gap-2.5">
              {item.icon}
              {item.label}
            </span>
            {item.key === 'alerts' && firingCount > 0 && (
              <span className="rounded-full bg-rose-500/15 px-2 py-0.5 font-mono text-[10px] font-semibold text-rose-600 dark:text-rose-300">
                {firingCount}
              </span>
            )}
            {item.key === 'access' && (
              <span className="rounded-full bg-emerald-500/15 px-2 py-0.5 font-mono text-[10px] font-semibold text-emerald-700 dark:text-emerald-300">
                {activeGrantCount}
              </span>
            )}
          </button>
        );
      })}
    </div>
  );

  return (
    <div className="flex h-screen w-full max-w-full overflow-hidden">
      <TopProgressBar key={navProgressKey} active={navProgressActive} />
      {/* Locked Executive Sidebar (never scrolls with main content) */}
      <aside className="hidden h-full w-[216px] shrink-0 flex-col overflow-y-auto border-r border-slate-200/80 bg-white/95 px-3 py-4 backdrop-blur-xl dark:border-slate-800/80 dark:bg-[#080D1A]/95 lg:flex">
        <div className="flex items-center gap-3 px-1">
          <BrandLogo
            logoUrl={branding.logo_url}
            alt={branding.site_name}
            className="h-10 w-10 rounded-[10px]"
            background={theme}
          />
          <div className="min-w-0">
            <div className="flex items-center gap-1.5">
              <span className="truncate text-[15px] font-bold tracking-tight text-slate-900 dark:text-white">
                {branding.site_name || 'AegisOps'}
              </span>
              {branding.site_badge && (
                <span className="shrink-0 rounded bg-sky-500/10 px-1.5 py-0.5 font-mono text-[9px] font-semibold text-sky-700 dark:text-cyan-300">
                  {branding.site_badge}
                </span>
              )}
            </div>
            <div className="truncate text-[11px] text-slate-500 dark:text-slate-400">
              {branding.site_subtitle || '多云运维 · 零信任门禁'}
            </div>
          </div>
        </div>

        <nav className="mt-8 flex-1 space-y-6">
          {renderNavGroup('monitor', '基础设施监控')}
          {renderNavGroup('security', '网络防护与安全')}
        </nav>

        {/* Bottom Environment & Version Card */}
        <div className="space-y-2">
          <div className="rounded-[10px] border border-slate-200/80 bg-slate-50/90 p-3 dark:border-slate-800/80 dark:bg-slate-900/70">
            <div className="flex items-center justify-between text-[11px]">
              <span className="flex items-center gap-1.5 font-semibold text-emerald-700 dark:text-emerald-300">
                <span className="h-2 w-2 animate-pulse rounded-full bg-emerald-500" />
                {isLiveMode ? '实时连接' : '本地演示'}
              </span>
              <button
                onClick={handleLogout}
                className="inline-flex items-center gap-1 rounded-[10px] px-2 py-0.5 text-[11px] font-medium text-slate-500 transition hover:bg-rose-500/10 hover:text-rose-600 dark:text-slate-400 dark:hover:text-rose-300"
              >
                <LogOut className="h-3 w-3" />
                退出
              </button>
            </div>
            <div className="mt-2 flex items-center gap-1 border-t border-slate-200/70 pt-2 dark:border-slate-800/80">
              <a
                href="https://github.com/futuresnail/aegisops"
                target="_blank"
                rel="noreferrer"
                title="访问 GitHub 开源仓库 (futuresnail/aegisops)"
                className="inline-flex h-6 w-6 shrink-0 items-center justify-center rounded-md text-slate-500 transition hover:bg-slate-200/70 hover:text-slate-900 dark:text-slate-400 dark:hover:bg-slate-800 dark:hover:text-white"
              >
                <svg viewBox="0 0 24 24" className="h-3.5 w-3.5 fill-current" aria-hidden="true">
                  <path d="M12 0.3C5.37 0.3 0 5.67 0 12.3c0 5.3 3.44 9.8 8.21 11.39.6.11.82-.26.82-.58 0-.29-.01-1.05-.02-2.06-3.34.73-4.04-1.61-4.04-1.61-.55-1.39-1.34-1.76-1.34-1.76-1.09-.75.08-.73.08-.73 1.21.08 1.85 1.24 1.85 1.24 1.07 1.84 2.81 1.31 3.5 1 .11-.78.42-1.31.76-1.61-2.67-.3-5.47-1.33-5.47-5.93 0-1.31.47-2.38 1.24-3.22-.13-.3-.54-1.52.12-3.18 0 0 1.01-.32 3.3 1.23a11.5 11.5 0 0 1 6.01 0c2.29-1.55 3.3-1.23 3.3-1.23.66 1.66.25 2.88.12 3.18.77.84 1.24 1.91 1.24 3.22 0 4.61-2.81 5.63-5.48 5.92.43.37.81 1.1.81 2.22 0 1.61-.01 2.9-.01 3.29 0 .32.21.7.82.58C20.57 22.1 24 17.6 24 12.3 24 5.67 18.63 0.3 12 0.3z" />
                </svg>
              </a>
              <button
                type="button"
                onClick={async () => {
                  if (versionInfo?.has_update) {
                    setShowUpdateModal(true);
                    return;
                  }
                  if (isLiveMode) {
                    try {
                      const fresh = await checkLatestVersion(true);
                      setVersionInfo(fresh);
                      if (fresh.has_update) {
                        setShowUpdateModal(true);
                      } else {
                        showToast(`当前已是最新版本（${fresh.current_version}）`);
                      }
                      return;
                    } catch {
                      // fallback to cached current version toast
                    }
                  }
                  showToast(`当前已是最新版本（${versionInfo?.current_version || 'v0.1.5'}）`);
                }}
                className="flex min-w-0 flex-1 items-center justify-between rounded-md px-1.5 py-1 text-[11px] transition hover:bg-slate-200/60 dark:hover:bg-slate-800/70"
                title={
                  versionInfo?.has_update
                    ? `发现 GitHub 新版本 ${versionInfo.latest_version}，点击查看更新`
                    : '点击检查 GitHub 最新版本'
                }
              >
                <span className="flex items-center gap-1.5 font-mono text-slate-500 dark:text-slate-400">
                  <ArrowUpCircle className="h-3.5 w-3.5 text-sky-500 dark:text-cyan-400" />
                  <span>{versionInfo?.current_version || 'v0.1.5'}</span>
                </span>
                {versionInfo?.has_update ? (
                  <span className="inline-flex items-center gap-1 rounded-full bg-rose-500/15 px-1.5 py-0.5 text-[10px] font-semibold text-rose-600 dark:text-rose-300">
                    <span className="h-1.5 w-1.5 animate-ping rounded-full bg-rose-500" />
                    新版本 {versionInfo.latest_version}
                  </span>
                ) : (
                  <span className="text-[10px] text-slate-400 dark:text-slate-500">已是最新</span>
                )}
              </button>
            </div>
          </div>
        </div>
      </aside>

      {/* Main Workspace (Header locked at top; ONLY <main> scrolls!) */}
      <div className="flex h-full min-w-0 flex-1 flex-col overflow-hidden">
        {/* Locked Topbar */}
        <header className="z-30 shrink-0 border-b border-slate-200/80 bg-white/95 px-4 py-3 backdrop-blur-xl dark:border-slate-800/80 dark:bg-[#060A13]/95 md:px-6">
          <div className="mx-auto flex max-w-[1440px] flex-wrap items-center justify-between gap-3">
            <div className="min-w-0">
              <div className="flex items-center gap-2.5">
                <h1 className="truncate text-lg font-bold tracking-tight text-slate-900 dark:text-white md:text-xl">
                  {activeNav.label}
                </h1>
                <span
                  className={`hidden items-center gap-1 rounded-full border px-2 py-0.5 text-[10px] font-medium md:inline-flex ${
                    isLiveMode
                      ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                      : 'border-amber-500/30 bg-amber-500/10 text-amber-700 dark:text-amber-300'
                  }`}
                >
                  {isLiveMode ? '实时模式' : '本地演示'}
                </span>
              </div>
              <p className="mt-0.5 truncate text-xs text-slate-500 dark:text-slate-400">{activeNav.subtitle}</p>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              {/* Live Detected IP Pill */}
              <div className="flex items-center gap-2 rounded-lg border border-slate-200 bg-slate-50 px-3 py-1.5 text-xs dark:border-slate-800 dark:bg-slate-900/90">
                <span className="h-2 w-2 rounded-full bg-emerald-500" />
                <span className="hidden text-slate-500 dark:text-slate-400 sm:inline">当前 IP</span>
                <span className="font-mono font-semibold text-slate-800 dark:text-cyan-300">{clientIp}</span>
              </div>

              {/* 2FA Quick Access Button */}
              <button
                onClick={() => setShow2FAModal(true)}
                className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-xs font-medium transition ${
                  totpEnabled
                    ? 'border-emerald-500/35 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                    : 'border-amber-500/35 bg-amber-500/10 text-amber-800 dark:text-amber-300'
                }`}
              >
                <Lock className="h-3.5 w-3.5" />
                <span>{totpEnabled ? '2FA 已开' : '2FA'}</span>
              </button>

              {/* Segmented Theme Switcher */}
              <div className="inline-flex items-center rounded-lg border border-slate-200 bg-slate-100 p-0.5 dark:border-slate-800 dark:bg-slate-900">
                <button
                  onClick={() => setTheme('light')}
                  title="浅色模式"
                  className={`inline-flex items-center gap-1 rounded-[10px] px-2.5 py-1 text-xs font-medium transition ${
                    theme === 'light'
                      ? 'bg-white text-slate-900 shadow-sm'
                      : 'text-slate-500 hover:text-slate-700 dark:text-slate-400 dark:hover:text-slate-200'
                  }`}
                >
                  <Sun className="h-3.5 w-3.5 text-amber-500" />
                  <span className="hidden sm:inline">浅色</span>
                </button>
                <button
                  onClick={() => setTheme('dark')}
                  title="深色模式"
                  className={`inline-flex items-center gap-1 rounded-[10px] px-2.5 py-1 text-xs font-medium transition ${
                    theme === 'dark'
                      ? 'bg-slate-800 text-cyan-300 shadow-sm'
                      : 'text-slate-500 hover:text-slate-800'
                  }`}
                >
                  <Moon className="h-3.5 w-3.5" />
                  <span className="hidden sm:inline">深色</span>
                </button>
              </div>

              {/* Primary CTA */}
              <button
                onClick={() => {
                  setQuickTotpErr('');
                  setShowQuickGrantModal(true);
                }}
                className="btn-primary inline-flex items-center gap-1.5 whitespace-nowrap rounded-lg px-3.5 py-2 text-xs font-semibold"
              >
                <Zap className="h-3.5 w-3.5" />
                放行当前 IP
              </button>

              {/* Mobile Logout */}
              <button
                onClick={handleLogout}
                title="退出登录"
                className="inline-flex items-center justify-center rounded-lg border border-slate-200 bg-white p-2 text-slate-500 hover:border-rose-500/40 hover:text-rose-600 dark:border-slate-800 dark:bg-slate-900 dark:text-slate-400 dark:hover:text-rose-300 lg:hidden"
              >
                <LogOut className="h-3.5 w-3.5" />
              </button>
            </div>
          </div>

          {/* Mobile & Tablet Nav Pills */}
          <div className="mt-3 flex gap-1.5 overflow-x-auto pb-0.5 lg:hidden">
            {NAV_ITEMS.map((item) => (
              <button
                key={item.key}
                onClick={() => handleNavigate(item.key)}
                className={`shrink-0 rounded-[10px] px-3 py-1.5 text-xs font-medium transition ${
                  activeTab === item.key
                    ? 'bg-sky-600 text-white shadow-sm dark:bg-cyan-500/20 dark:text-cyan-300'
                    : 'bg-slate-100 text-slate-600 dark:bg-slate-900 dark:text-slate-400'
                }`}
              >
                {item.label}
              </button>
            ))}
          </div>
        </header>

        <main ref={mainScrollRef} className="flex-1 overflow-y-auto p-4 md:p-6">
          <div className="mx-auto w-full max-w-[1440px]">
          {apiBannerError && (
            <div className="mb-4 rounded-lg border border-rose-500/35 bg-rose-500/10 px-4 py-2.5 text-xs font-medium text-rose-700 dark:text-rose-300">
              后端接口异常：{apiBannerError}（当前数据可能已过期，未回退模拟数据）
            </div>
          )}
          <Suspense
            fallback={
              <BrandLoader
                variant="panel"
                theme={theme}
                branding={branding}
                subtitle={`正在加载「${activeNav.label}」视图...`}
              />
            }
          >
            {activeTab === 'overview' && (
              <OverviewPage
                theme={theme}
                live={isLiveMode}
                nodes={nodes}
                grants={grants}
                backups={backups}
                alerts={alerts}
                domains={managedDomains}
                dnsChanges={dnsChanges}
                onNavigate={handleNavigate}
                onResolveEvent={handleResolveEvent}
                openHost={(id) => {
                  setSelectedNodeId(id);
                  handleNavigate('nodes');
                }}
              />
            )}
            {activeTab === 'nodes' && (
              <NodesPage
                theme={theme}
                isLiveMode={isLiveMode}
                centerVersion={versionInfo?.current_version || 'v0.1.5'}
                siteName={branding.site_name}
                clientIp={clientIp}
                nodes={nodes}
                grants={grants}
                backups={backups}
                onRefreshNodes={refreshLiveClusterData}
                initialSelectedId={selectedNodeId}
                onAddNode={handleAddNode}
                onUpdateNode={async (nodeId, patch) => {
                  if (isLiveMode) {
                    try {
                      await updateNodeInfo(nodeId, patch);
                      await refreshLiveClusterData();
                      showToast('已更新服务器节点信息');
                      return { ok: true };
                    } catch (err) {
                      const msg = err instanceof Error ? err.message : '更新节点信息失败';
                      showToast(msg);
                      return { ok: false, error: msg };
                    }
                  }
                  setNodes((prev) =>
                    prev.map((n) =>
                      n.id === nodeId
                        ? {
                            ...n,
                            name: patch.name ?? n.name,
                            provider: (patch.provider as ServerNode['provider']) ?? n.provider,
                            region: patch.region ?? n.region,
                            roleTag: patch.role_tag ?? n.roleTag,
                            publicIp: patch.public_ip ?? n.publicIp,
                            privateIp: patch.private_ip ?? n.privateIp,
                            sshPort: patch.ssh_port ?? n.sshPort,
                          }
                        : n,
                    ),
                  );
                  showToast('已更新服务器节点信息');
                  return { ok: true };
                }}
                onDeleteNode={async (nodeId) => {
                  if (isLiveMode) {
                    try {
                      await deleteNodeById(nodeId);
                      await refreshLiveClusterData();
                      showToast('已删除该服务器节点');
                      return { ok: true };
                    } catch (err) {
                      const msg = err instanceof Error ? err.message : '删除节点失败';
                      showToast(msg);
                      return { ok: false, error: msg };
                    }
                  }
                  setNodes((prev) => prev.filter((n) => n.id !== nodeId));
                  showToast('已删除该服务器节点');
                  return { ok: true };
                }}
                onSSHInstallNode={async (nodeId, payload) => {
                  if (!isLiveMode) {
                    return { ok: false, error: '当前处于演示模式，请连接真实后端执行 SSH 自动安装' };
                  }
                  try {
                    const res = await sshInstallNodeAgent(nodeId, payload);
                    await refreshLiveClusterData();
                    if (res.ok) {
                      showToast(res.message || 'SSH 自动安装 Agent 成功');
                    }
                    return res;
                  } catch (err) {
                    const msg = err instanceof Error ? err.message : 'SSH 自动安装失败';
                    return { ok: false, error: msg };
                  }
                }}
                onToggleNginxGate={async (nodeId, payload) => {
                  if (!isLiveMode) {
                    return { ok: false, error: '演示模式不支持实时修改 Nginx 配置' };
                  }
                  try {
                    const res = await toggleNodeNginxGate(nodeId, payload);
                    await refreshLiveClusterData();
                    if (res.ok) {
                      showToast(res.message || '已更新站点 444 隐身门禁并重载 Nginx');
                    }
                    return res;
                  } catch (err) {
                    const msg = err instanceof Error ? err.message : '切换 Nginx 444 门禁失败';
                    return { ok: false, error: msg };
                  }
                }}
                onUpgradeNodeWSS={async (nodeId) => {
                  if (!isLiveMode) {
                    return { ok: false, error: '演示模式不支持 WSS 远程升级 Agent' };
                  }
                  const targetNode = nodes.find((n) => n.id === nodeId);
                  const dispatchUpgrade = async (totpCode?: string) => {
                    const res = await triggerNodesAgentUpgrade({
                      node_ids: [nodeId],
                      totp_code: totpCode || undefined,
                    });
                    const item = res.dispatched?.[0];
                    const msg = item?.queued_over_ws
                      ? '已通过 WSS 实时下发 Agent 自我升级指令（SHA-256 校验 + 自动回滚），约 10 秒后自动重启生效'
                      : '已下发 Agent 升级任务，等待节点下次心跳拉取生效';
                    showToast(msg);
                    window.setTimeout(() => {
                      void refreshLiveClusterData();
                    }, 6000);
                    window.setTimeout(() => {
                      void refreshLiveClusterData();
                    }, 12000);
                    window.setTimeout(() => {
                      void refreshLiveClusterData();
                    }, 18000);
                    return { ok: true, message: msg };
                  };
                  if (!totpEnabled) {
                    try {
                      return await dispatchUpgrade();
                    } catch (err) {
                      const msg = err instanceof Error ? err.message : 'WSS 下发升级失败';
                      showToast(msg);
                      return { ok: false, error: msg };
                    }
                  }
                  return new Promise<{ ok: boolean; message?: string; error?: string }>((resolve) => {
                    setWssUpgradeErr(null);
                    setWssUpgradeLoading(false);
                    setWssUpgradePrompt({
                      nodeId,
                      nodeName: targetNode ? `${targetNode.name} (${targetNode.publicIp})` : `节点 #${nodeId}`,
                      resolve,
                    });
                  });
                }}
                onExecTerminal={async (nodeId, payload) => {
                  if (!isLiveMode) {
                    return { ok: false, output: '', cwd: '/root', exit_code: 1, error: '演示模式不支持远程终端执行' };
                  }
                  try {
                    return await execNodeTerminal(nodeId, payload);
                  } catch (err) {
                    return {
                      ok: false,
                      output: '',
                      cwd: payload.cwd || '/root',
                      exit_code: 1,
                      error: err instanceof Error ? err.message : '终端命令执行失败',
                    };
                  }
                }}
                onRotateNodeToken={handleRotateNodeToken}
                onRevokeNodeToken={handleRevokeNodeToken}
                onReorderNodes={async (orderedIds) => {
                  setNodes((prev) => {
                    const orderMap = new Map(orderedIds.map((id, i) => [id, i]));
                    return [...prev].sort((a, b) => (orderMap.get(a.id) ?? 9999) - (orderMap.get(b.id) ?? 9999));
                  });
                  if (isLiveMode) {
                    try {
                      await apiFetch('/api/nodes/reorder', {
                        method: 'PUT',
                        body: JSON.stringify({ node_ids: orderedIds }),
                      });
                      showToast('已保存服务器主机排序');
                    } catch (err) {
                      showToast(err instanceof Error ? err.message : '保存排序失败');
                      await refreshLiveClusterData();
                    }
                  }
                }}
                onUpdateFirewallMode={async (nodeId, mode, openPorts, interNodeMesh, interNodeMeshPorts) => {
                  if (isLiveMode) {
                    try {
                      const payload: Record<string, unknown> = {
                        firewall_mode: mode,
                        firewall_open_ports: openPorts,
                      };
                      if (typeof interNodeMesh === 'boolean') {
                        payload.inter_node_mesh = interNodeMesh;
                      }
                      if (typeof interNodeMeshPorts === 'string') {
                        payload.inter_node_mesh_ports = interNodeMeshPorts;
                      }
                      await apiFetch(`/api/nodes/${nodeId}/firewall-mode`, {
                        method: 'PUT',
                        body: JSON.stringify(payload),
                      });
                      await refreshLiveClusterData();
                      const meshTip =
                        typeof interNodeMesh === 'boolean'
                          ? interNodeMesh
                            ? ` · 节点互联：已开启（${interNodeMeshPorts?.trim() ? `端口 ${interNodeMeshPorts.trim()}` : '全部端口'}）`
                            : ' · 节点互联：已关闭（仅接管规则 + 中心端 WSS 上传）'
                          : '';
                      showToast(
                        (mode === 'full'
                          ? '已切换为「全部接管」（含 80/443 在内的全部端口默认拦截，已自动保障中心端 WSS 上传）'
                          : mode === 'partial'
                            ? `已切换为「部分接管」（对外放行端口: ${openPorts || '80,443'}，其余端口默认拦截）`
                            : '已切换回「只读监控」，并自动还原接管前备份的宿主机原始防火墙状态与规则') + meshTip,
                      );
                      return { ok: true };
                    } catch (err) {
                      const msg = err instanceof Error ? err.message : '保存防火墙与互联策略失败';
                      showToast(msg);
                      return { ok: false, error: msg };
                    }
                  }
                  setNodes((prev) =>
                    prev.map((n) =>
                      n.id === nodeId
                        ? {
                            ...n,
                            firewallMode: mode,
                            firewallOpenPorts: openPorts ?? n.firewallOpenPorts,
                            interNodeMesh: typeof interNodeMesh === 'boolean' ? interNodeMesh : n.interNodeMesh,
                            interNodeMeshPorts:
                              typeof interNodeMeshPorts === 'string' ? interNodeMeshPorts : n.interNodeMeshPorts,
                          }
                        : n,
                    ),
                  );
                  showToast(`演示模式：已保存防火墙与节点互联策略`);
                  return { ok: true };
                }}
                onUpdateProtectedPorts={async (nodeId, rules) => {
                  if (isLiveMode) {
                    try {
                      await apiFetch(`/api/nodes/${nodeId}/protected-ports`, {
                        method: 'PUT',
                        body: JSON.stringify({ rules }),
                      });
                      await refreshLiveClusterData();
                      showToast(`已保存节点 #${nodeId} 受保护端口配置并下发最新防火墙快照`);
                      return { ok: true };
                    } catch (err) {
                      const msg = err instanceof Error ? err.message : '保存受保护端口失败';
                      showToast(msg);
                      return { ok: false, error: msg };
                    }
                  }
                  setNodes((prev) =>
                    prev.map((n) => (n.id === nodeId ? { ...n, protectedPortsJson: JSON.stringify(rules) } : n)),
                  );
                  showToast('演示模式：已更新节点受保护端口配置');
                  return { ok: true };
                }}
              />
            )}
            {activeTab === 'domains' && (
              <DomainsPage
                nodes={nodes}
                accounts={dnsAccounts}
                domains={managedDomains}
                changes={dnsChanges}
                ddosProfiles={ddosProfiles}
                failoverPolicies={failoverPolicies}
                onAddAccount={async (acct, manualList, credentials) => {
                  if (isLiveMode && credentials?.secret) {
                    try {
                      await apiFetch('/api/dns/accounts', {
                        method: 'POST',
                        body: JSON.stringify({
                          alias: acct.alias,
                          provider: acct.provider,
                          discovery_mode: acct.discoveryMode,
                          manual_domains: acct.manualDomains,
                          access_key_id: credentials.accessKeyId,
                          secret: credentials.secret,
                          read_only_only: acct.readOnlyOnly,
                        }),
                      });
                      await refreshLiveClusterData();
                      showToast(`已保存 DNS 账号「${acct.alias}」并完成云端同步`);
                      return;
                    } catch (err) {
                      showToast(`保存 DNS 账号失败：${err instanceof Error ? err.message : '请求失败'}`);
                      return;
                    }
                  }
                  setDnsAccounts((prev) => [...prev, acct]);
                  if (manualList && manualList.length > 0) {
                    const added: ManagedDomainItem[] = manualList.map((dn, idx) => ({
                      id: Date.now() + idx + 1,
                      accountId: acct.id,
                      accountAlias: acct.alias,
                      provider: acct.provider,
                      domainName: dn,
                      syncStatus: 'ok',
                      lastSuccessSyncAt: nowString(),
                      records: [],
                      tlsStatus: 'valid',
                      tlsIssuer: '待探测',
                      tlsExpiresAt: null,
                      tlsDaysLeft: null,
                      tlsCheckedAt: nowString(),
                      registrar: '未知',
                      expirySource: 'unknown',
                      domainExpiresAt: null,
                      domainDaysLeft: null,
                    }));
                    setManagedDomains((prev) => [...prev, ...added]);
                  }
                  setAuditLogs((prev) => [
                    {
                      id: Date.now(),
                      actor: loggedInUser,
                      action: 'dns_account_create',
                      target: acct.alias,
                      clientIp,
                      detail: `添加 DNS 账号 ${acct.alias} (${acct.provider})`,
                      createdAt: nowString(),
                    },
                    ...prev,
                  ]);
                  showToast(`已添加 DNS 账号「${acct.alias}」`);
                }}
                onToggleAccountMode={async (accountId, readOnlyOnly) => {
                  if (isLiveMode) {
                    try {
                      await apiFetch(`/api/dns/accounts/${accountId}/mode`, {
                        method: 'PUT',
                        body: JSON.stringify({ read_only_only: readOnlyOnly }),
                      });
                      await refreshLiveClusterData();
                      showToast(readOnlyOnly ? '已切回只读安全模式' : '已切换为受控读写模式，可直接新增/编辑/删除解析');
                      return;
                    } catch (err) {
                      showToast(`切换权限模式失败：${err instanceof Error ? err.message : '请求失败'}`);
                      return;
                    }
                  }
                  setDnsAccounts((prev) =>
                    prev.map((a) => (a.id === accountId ? { ...a, readOnlyOnly } : a)),
                  );
                  showToast(readOnlyOnly ? '已切回只读安全模式' : '已切换为受控读写模式');
                }}
                onSyncDomain={async (domainId) => {
                  const target = managedDomains.find((d) => d.id === domainId);
                  if (isLiveMode) {
                    try {
                      await apiFetch(`/api/dns/domains/${domainId}/sync`, { method: 'POST' });
                      await refreshLiveClusterData();
                      showToast(`已完成 ${target?.domainName ?? '域名'} 真实云端解析同步`);
                      return;
                    } catch (err) {
                      showToast(`同步失败：${err instanceof Error ? err.message : '请求失败'}`);
                      return;
                    }
                  }
                  const ts = nowString();
                  setManagedDomains((prev) =>
                    prev.map((d) => (d.id === domainId ? { ...d, syncStatus: 'ok', lastSuccessSyncAt: ts } : d)),
                  );
                  if (target) {
                    setAuditLogs((prev) => [
                      {
                        id: Date.now(),
                        actor: loggedInUser,
                        action: 'dns_sync',
                        target: target.domainName,
                        clientIp,
                        detail: `同步域名 ${target.domainName}（${target.records.length} 条记录，TXT 已脱敏）`,
                        createdAt: ts,
                      },
                      ...prev,
                    ]);
                    showToast(`已完成 ${target.domainName} 解析同步`);
                  }
                }}
                onSaveRecord={async (domainId, record, isEdit) => {
                  const dom = managedDomains.find((d) => d.id === domainId);
                  if (isLiveMode) {
                    try {
                      const path = isEdit
                        ? `/api/dns/domains/${domainId}/records/${encodeURIComponent(record.id)}`
                        : `/api/dns/domains/${domainId}/records`;
                      await apiFetch(path, {
                        method: isEdit ? 'PUT' : 'POST',
                        body: JSON.stringify({
                          rr: record.rr,
                          type: record.type,
                          value: record.value,
                          line: record.line || '默认',
                          ttl: record.ttl || 600,
                          proxied: Boolean(record.proxied),
                          remark: record.remark || '',
                        }),
                      });
                      await refreshLiveClusterData();
                      showToast(`${isEdit ? '已更新' : '已新增'}真实云端解析 ${record.rr}.${dom?.domainName ?? ''}`);
                      return;
                    } catch (err) {
                      showToast(`保存解析失败：${err instanceof Error ? err.message : '请求失败'}`);
                      return;
                    }
                  }
                  setManagedDomains((prev) =>
                    prev.map((d) => {
                      if (d.id !== domainId) return d;
                      const nextRecords = isEdit
                        ? d.records.map((r) => (r.id === record.id ? record : r))
                        : [record, ...d.records];
                      return { ...d, records: nextRecords, lastSuccessSyncAt: nowString() };
                    }),
                  );
                  if (dom) {
                    setAuditLogs((prev) => [
                      {
                        id: Date.now(),
                        actor: loggedInUser,
                        action: 'dns_record_write',
                        target: `${record.rr}.${dom.domainName}`,
                        clientIp,
                        detail: `${isEdit ? '编辑' : '新增'}解析 ${record.rr} ${record.type} -> ${record.type === 'TXT' ? '[TXT-REDACTED]' : record.value} (TTL=${record.ttl})`,
                        createdAt: nowString(),
                      },
                      ...prev,
                    ]);
                    showToast(`${isEdit ? '已更新' : '已新增'}解析 ${record.rr}.${dom.domainName}`);
                  }
                }}
                onToggleRecord={(domainId, recordId) => {
                  setManagedDomains((prev) =>
                    prev.map((d) =>
                      d.id === domainId
                        ? {
                            ...d,
                            records: d.records.map((r) =>
                              r.id === recordId ? { ...r, enabled: !r.enabled } : r,
                            ),
                          }
                        : d,
                    ),
                  );
                  showToast('已切换解析记录启停状态');
                }}
                onDeleteRecord={async (domainId, recordId) => {
                  const dom = managedDomains.find((d) => d.id === domainId);
                  if (isLiveMode) {
                    try {
                      await apiFetch(`/api/dns/domains/${domainId}/records/${encodeURIComponent(recordId)}`, {
                        method: 'DELETE',
                      });
                      await refreshLiveClusterData();
                      showToast('已删除真实云端解析记录');
                      return;
                    } catch (err) {
                      showToast(`删除解析失败：${err instanceof Error ? err.message : '请求失败'}`);
                      return;
                    }
                  }
                  const rec = dom?.records.find((r) => r.id === recordId);
                  setManagedDomains((prev) =>
                    prev.map((d) =>
                      d.id === domainId
                        ? { ...d, records: d.records.filter((r) => r.id !== recordId) }
                        : d,
                    ),
                  );
                  if (dom && rec) {
                    setAuditLogs((prev) => [
                      {
                        id: Date.now(),
                        actor: loggedInUser,
                        action: 'dns_record_delete',
                        target: `${rec.rr}.${dom.domainName}`,
                        clientIp,
                        detail: `删除解析记录 ${rec.rr} ${rec.type}`,
                        createdAt: nowString(),
                      },
                      ...prev,
                    ]);
                    showToast(`已删除解析 ${rec.rr}.${dom.domainName}`);
                  }
                }}
                onManualCorrelate={(domainId, nodeId) => {
                  setManagedDomains((prev) =>
                    prev.map((d) => (d.id === domainId ? { ...d, manualNodeId: nodeId } : d)),
                  );
                  showToast('已更新域名关联节点（不会自动改动 SSH/防火墙权限）');
                }}
                onAckChange={(changeId) => {
                  setDnsChanges((prev) =>
                    prev.map((c) =>
                      c.id === changeId ? { ...c, acknowledged: true, acknowledgedBy: loggedInUser } : c,
                    ),
                  );
                  showToast('已确认该 DNS 变更并留痕');
                }}
                onSetManualExpiry={(domainId, registrar, expiresAt) => {
                  const days = Math.floor((new Date(expiresAt).getTime() - Date.now()) / (86400 * 1000));
                  setManagedDomains((prev) =>
                    prev.map((d) =>
                      d.id === domainId
                        ? { ...d, registrar, expirySource: 'manual', domainExpiresAt: expiresAt, domainDaysLeft: days }
                        : d,
                    ),
                  );
                  showToast(`已保存手工到期时间 ${expiresAt}（来源标注：manual）`);
                }}
                onRecordDrillAudit={(summary) => {
                  setAuditLogs((prev) => [
                    {
                      id: Date.now(),
                      actor: loggedInUser,
                      action: 'dns_failover_drill',
                      target: 'failover-drill',
                      clientIp,
                      detail: summary,
                      createdAt: nowString(),
                    },
                    ...prev,
                  ]);
                  showToast('故障切换演练结果已记录审计日志');
                }}
              />
            )}
            {activeTab === 'access' && (
              <AccessPage
                clientIp={clientIp}
                siteName={branding.site_name}
                nodes={nodes}
                grants={grants}
                invites={invites}
                protectedApps={protectedApps}
                totpEnabled={totpEnabled}
                requireTotpForGrant={requireTotpForGrant}
                onOpen2FA={() => setShow2FAModal(true)}
                onAddProtectedApp={(app) => {
                  setProtectedApps((prev) => [...prev, app]);
                  showToast(`已新增受保护应用「${app.label}」，现在可单独为其发放授权链接`);
                }}
                onRemoveProtectedApp={(id) => {
                  setProtectedApps((prev) => prev.filter((a) => a.id !== id));
                  showToast(`已移除自定义应用 ${id}`);
                }}
                onGrantCurrentIp={handleGrantCurrentIp}
                onGrantOtherIp={handleGrantOtherIp}
                onCreateInvite={handleCreateInvite}
                onRevokeInvite={handleRevokeInvite}
                onRevokeGrant={handleRevokeGrant}
              />
            )}
            {activeTab === 'backups' && (
              <BackupsPage
                theme={theme}
                jobs={backups}
                nodes={nodes}
                isLiveMode={isLiveMode}
                onTriggerBackup={handleTriggerBackup}
                onRefreshJobs={refreshLiveClusterData}
              />
            )}
            {activeTab === 'alerts' && (
              <AlertsPage
                events={alerts}
                channels={alertChannels}
                reportSnapshot={{
                  reportDate: nowString().split(' ')[0],
                  generatedAt: nowString(),
                  totalNodes: nodes.length,
                  onlineNodes: nodes.filter((n) => n.status === 'online' || n.status === 'warning').length,
                  avgCpu: nodes.reduce((s, n) => s + n.cpuUsage, 0) / Math.max(nodes.length, 1),
                  avgMem: nodes.reduce((s, n) => s + n.memUsage, 0) / Math.max(nodes.length, 1),
                  activeGrants: activeGrantCount,
                  healthyBackups: backups.filter((b) => b.lastStatus === 'healthy').length,
                  totalBackups: backups.length,
                  totalDomains: managedDomains.length,
                  expiringTls: managedDomains.filter((d) => d.tlsStatus === 'expiring' || d.tlsStatus === 'expired').length,
                  firingAlerts: firingCount,
                  highlights: alerts.filter((a) => a.status === 'firing').map((a) => `[${a.severity}] ${a.nodeName}：${a.title}`),
                }}
                onResolveEvent={handleResolveEvent}
                onSaveEmailConfig={async (summary: string, payload?: Record<string, unknown>) => {
                  if (isLiveMode && payload) {
                    try {
                      await apiFetch('/api/reports/email-config', {
                        method: 'PUT',
                        body: JSON.stringify(payload),
                      });
                    } catch (err) {
                      showToast(err instanceof Error ? err.message : '保存 SMTP 配置失败');
                      return;
                    }
                  }
                  setAuditLogs((prev) => [
                    {
                      id: Date.now(),
                      actor: loggedInUser,
                      action: 'email_config_update',
                      target: 'SMTP / Daily PDF',
                      clientIp,
                      detail: summary,
                      createdAt: nowString(),
                    },
                    ...prev,
                  ]);
                  showToast('SMTP 邮箱与每日 PDF 日报配置已保存');
                }}
                onSendDailyPdfNow={async (rcpts, filename) => {
                  if (isLiveMode) {
                    try {
                      await apiFetch('/api/reports/daily/send-now', { method: 'POST' });
                    } catch (err) {
                      showToast(err instanceof Error ? err.message : '发送 PDF 日报失败');
                      return;
                    }
                  }
                  setAuditLogs((prev) => [
                    {
                      id: Date.now(),
                      actor: loggedInUser,
                      action: 'daily_pdf_send',
                      target: rcpts,
                      clientIp,
                      detail: `生成并发送每日运维 PDF 报告 ${filename} 至 ${rcpts}`,
                      createdAt: nowString(),
                    },
                    ...prev,
                  ]);
                  showToast(`已生成并发送 ${filename} 至绑定邮箱`);
                }}
              />
            )}
            {activeTab === 'audit' && <AuditPage logs={auditLogs} />}
            {activeTab === 'settings' && (
              <SettingsPage
                theme={theme}
                isLiveMode={isLiveMode}
                initialTab={settingsInitialTab}
                branding={branding}
                onSaveBranding={async (next) => {
                  if (isLiveMode) {
                    const saved = await updateSiteBranding(next);
                    setBranding(saved);
                    try {
                      localStorage.setItem('aegis_branding', JSON.stringify(saved));
                    } catch {
                      // ignore
                    }
                    showToast('已保存站点名称与自定义 Logo，全站已实时生效');
                    return;
                  }
                  setBranding(next);
                  try {
                    localStorage.setItem('aegis_branding', JSON.stringify(next));
                  } catch {
                    // ignore
                  }
                  showToast('已更新站点品牌配置');
                }}
                totpEnabled={totpEnabled}
                boundPhone={boundPhone}
                boundEmail={boundEmail}
                onContactUpdated={(phone, email) => {
                  setBoundPhone(phone);
                  setBoundEmail(email);
                  showToast('已更新安全绑定手机号与邮箱');
                }}
                requireTotpForGrant={requireTotpForGrant}
                loginOtpChannel={loginOtpChannel}
                activeDbLabel={activeDbLabel}
                defaultGrantHours={quickHours}
                autoReplaceDynamicIp={autoReplaceDynamicIp}
                refreshIntervalSec={refreshIntervalSec}
                channels={alertChannels}
                reportSnapshot={{
                  reportDate: nowString().split(' ')[0],
                  generatedAt: nowString(),
                  totalNodes: nodes.length,
                  onlineNodes: nodes.filter((n) => n.status === 'online' || n.status === 'warning').length,
                  avgCpu: nodes.reduce((s, n) => s + n.cpuUsage, 0) / Math.max(nodes.length, 1),
                  avgMem: nodes.reduce((s, n) => s + n.memUsage, 0) / Math.max(nodes.length, 1),
                  activeGrants: activeGrantCount,
                  healthyBackups: backups.filter((b) => b.lastStatus === 'healthy').length,
                  totalBackups: backups.length,
                  totalDomains: managedDomains.length,
                  expiringTls: managedDomains.filter((d) => d.tlsStatus === 'expiring' || d.tlsStatus === 'expired').length,
                  firingAlerts: firingCount,
                  highlights: alerts.filter((a) => a.status === 'firing').map((a) => `[${a.severity}] ${a.nodeName}：${a.title}`),
                }}
                onChangeTheme={setTheme}
                onOpen2FAModal={() => setShow2FAModal(true)}
                onToggleRequireTotp={setRequireTotpForGrant}
                onChangeLoginOtpChannel={async (ch) => {
                  if (isLiveMode) {
                    try {
                      await updateOTPChannel(ch);
                    } catch (err) {
                      showToast(err instanceof Error ? err.message : '切换失败');
                      return;
                    }
                  }
                  setLoginOtpChannel(ch);
                  showToast(`登录第 3 层验证码已切换为：${ch === 'sms' ? '手机短信' : '邮箱验证码'}`);
                }}
                onChangeDefaultGrantHours={(h) => {
                  setQuickHours(h);
                  showToast(`默认一键放行时长已更新为 ${h} 小时`);
                }}
                onToggleAutoReplaceDynamicIp={(v) => {
                  setAutoReplaceDynamicIp(v);
                  showToast(v ? '已开启：宽带 IP 变化时自动回收旧放行' : '已关闭：保留历史动态放行至自然到期');
                }}
                onChangeRefreshInterval={(sec) => {
                  setRefreshIntervalSec(sec);
                  showToast(`自动刷新频率已调整为每 ${sec} 秒`);
                }}
                onOpenSetupWizard={() => setShowSetupWizard(true)}
                onApplyDbConfig={(drv, mode) => {
                  const nameMap = { sqlite: 'SQLite WAL', postgres: 'PostgreSQL 16', mysql: 'MySQL 5.7 / 8.0' };
                  setActiveDbLabel(nameMap[drv]);
                  setAuditLogs((prev) => [
                    {
                      id: Date.now(),
                      actor: loggedInUser,
                      action: 'db_config_update',
                      target: nameMap[drv],
                      clientIp,
                      detail: `更新数据库引擎配置：${nameMap[drv]}（${mode === 'existing' ? '自由接入已有库' : '新建初始化'}）`,
                      createdAt: nowString(),
                    },
                    ...prev,
                  ]);
                  showToast(`数据库配置已更新：${nameMap[drv]}`);
                }}
                onSaveSmsConfig={(summary) => {
                  setAuditLogs((prev) => [
                    {
                      id: Date.now(),
                      actor: loggedInUser,
                      action: 'sms_config_update',
                      target: 'SMS Gateway',
                      clientIp,
                      detail: summary,
                      createdAt: nowString(),
                    },
                    ...prev,
                  ]);
                  showToast('短信网关配置已保存');
                }}
                onSaveEmailConfig={async (summary: string, payload?: Record<string, unknown>) => {
                  if (isLiveMode && payload) {
                    try {
                      await apiFetch('/api/reports/email-config', {
                        method: 'PUT',
                        body: JSON.stringify(payload),
                      });
                    } catch (err) {
                      showToast(err instanceof Error ? err.message : '保存 SMTP 配置失败');
                      return;
                    }
                  }
                  setAuditLogs((prev) => [
                    {
                      id: Date.now(),
                      actor: loggedInUser,
                      action: 'email_config_update',
                      target: 'SMTP / Daily PDF',
                      clientIp,
                      detail: summary,
                      createdAt: nowString(),
                    },
                    ...prev,
                  ]);
                  showToast('SMTP 邮箱与每日 PDF 日报配置已保存');
                }}
                onSendDailyPdfNow={async (rcpts, filename) => {
                  if (isLiveMode) {
                    try {
                      await apiFetch('/api/reports/daily/send-now', { method: 'POST' });
                    } catch (err) {
                      showToast(err instanceof Error ? err.message : '发送 PDF 日报失败');
                      return;
                    }
                  }
                  setAuditLogs((prev) => [
                    {
                      id: Date.now(),
                      actor: loggedInUser,
                      action: 'daily_pdf_send',
                      target: rcpts,
                      clientIp,
                      detail: `生成并发送每日运维 PDF 报告 ${filename} 至 ${rcpts}`,
                      createdAt: nowString(),
                    },
                    ...prev,
                  ]);
                  showToast(`已生成并发送 ${filename} 至绑定邮箱`);
                }}
                onNavigate={handleNavigate}
              />
            )}
          </Suspense>
          {branding.icp_number && (
            <footer className="mt-8 border-t border-slate-200/70 pt-3 text-center text-[11px] text-slate-400 dark:border-slate-800/70 dark:text-slate-500">
              <a
                href="https://beian.miit.gov.cn/"
                target="_blank"
                rel="noopener noreferrer"
                className="font-mono transition hover:text-sky-600 dark:hover:text-cyan-300"
              >
                {branding.icp_number}
              </a>
            </footer>
          )}
          </div>
        </main>
      </div>

      {/* 2FA & Login OTP Channel Modal */}
      <TwoFactorModal
        open={show2FAModal}
        isLiveMode={isLiveMode}
        totpEnabled={totpEnabled}
        requireTotpForGrant={requireTotpForGrant}
        loginOtpChannel={loginOtpChannel}
        onChangeLoginOtpChannel={async (ch) => {
          if (isLiveMode) {
            try {
              await updateOTPChannel(ch);
            } catch (err) {
              showToast(err instanceof Error ? err.message : '切换失败');
              return;
            }
          }
          setLoginOtpChannel(ch);
          showToast(`登录第 3 层验证码已切换为：${ch === 'sms' ? '手机短信' : '邮箱验证码'}`);
        }}
        onClose={() => setShow2FAModal(false)}
        onEnableTotp={() => {
          setTotpEnabled(true);
          setAuditLogs((prev) => [
            {
              id: Date.now(),
              actor: 'admin',
              action: 'login',
              target: '2FA (TOTP)',
              clientIp,
              detail: '成功绑定并开启 TOTP 双因素认证 (2FA)',
              createdAt: nowString(),
            },
            ...prev,
          ]);
          showToast('TOTP 2FA 双因素认证已成功开启！');
        }}
        onDisableTotp={() => {
          setTotpEnabled(false);
          showToast('已解绑 2FA');
        }}
        onToggleRequireForGrant={setRequireTotpForGrant}
        onPasswordChanged={handleLogout}
      />

      {/* Unified Quick-Grant Modal (with Protocol/Port Selector & real server-side 2FA check) */}
      {showQuickGrantModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/65 p-4 backdrop-blur-sm">
          <div className="ops-card max-h-[90vh] w-full max-w-lg overflow-y-auto rounded-[10px] p-6">
            <div className="flex items-center justify-between border-b border-slate-200 pb-3.5 dark:border-slate-800">
              <div className="flex items-center gap-2">
                <span className="flex h-8 w-8 items-center justify-center rounded-lg bg-sky-500/15 text-sky-600 dark:text-cyan-400">
                  <Zap className="h-4 w-4" />
                </span>
                <div>
                  <h3 className="text-sm font-semibold text-slate-900 dark:text-white">一键动态放行当前 IP</h3>
                  <p className="text-[11px] text-slate-500">自动替换旧动态 IP，到期自动回收</p>
                </div>
              </div>
              <button onClick={() => setShowQuickGrantModal(false)} className="text-slate-400 hover:text-slate-700 dark:hover:text-white">
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="mt-4 space-y-3.5 text-xs">
              <div className="flex items-center justify-between rounded-lg bg-slate-100 px-3.5 py-2.5 dark:bg-slate-900/90">
                <span className="text-slate-500 dark:text-slate-400">识别公网 IP</span>
                <span className="font-mono text-sm font-semibold text-sky-700 dark:text-cyan-300">{clientIp}</span>
              </div>

              <div className="flex items-center justify-between">
                <span className="text-slate-500 dark:text-slate-400">目标节点</span>
                <select
                  value={quickNodeScope}
                  onChange={(e) => setQuickNodeScope(e.target.value)}
                  className="rounded-lg border border-slate-300 bg-white px-2.5 py-1 text-xs text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                >
                  <option value="*">策略允许的全部节点 (*)</option>
                  {nodes.map((n) => (
                    <option key={n.id} value={String(n.id)}>
                      {n.name} ({n.publicIp})
                    </option>
                  ))}
                </select>
              </div>

              <div className="flex items-center justify-between">
                <span className="text-slate-500 dark:text-slate-400">授权模式</span>
                <div className="flex gap-1.5">
                  <button
                    type="button"
                    onClick={() => setQuickMode('port_rules')}
                    className={`rounded-[10px] px-3 py-1.5 font-medium transition ${
                      quickMode === 'port_rules'
                        ? 'bg-sky-500/15 text-sky-700 ring-1 ring-sky-500/40 dark:bg-cyan-500/20 dark:text-cyan-300'
                        : 'bg-slate-100 text-slate-500 dark:bg-slate-800'
                    }`}
                  >
                    协议/端口模式
                  </button>
                  <button
                    type="button"
                    onClick={() => setQuickMode('services')}
                    className={`rounded-[10px] px-3 py-1.5 font-medium transition ${
                      quickMode === 'services'
                        ? 'bg-sky-500/15 text-sky-700 ring-1 ring-sky-500/40 dark:bg-cyan-500/20 dark:text-cyan-300'
                        : 'bg-slate-100 text-slate-500 dark:bg-slate-800'
                    }`}
                  >
                    按服务快捷模式
                  </button>
                </div>
              </div>

              {quickMode === 'services' && (
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="shrink-0 text-slate-500 dark:text-slate-400">放行服务</span>
                  <div className="flex flex-wrap justify-end gap-1.5">
                    {([
                      { id: 'ssh', label: 'SSH' },
                      { id: 'git', label: 'Git' },
                      { id: 'jenkins', label: 'Jenkins' },
                      { id: 'admin', label: 'Admin 后台' },
                      { id: 'biz_a', label: '业务系统A组' },
                      { id: 'biz_b', label: '业务系统B组' },
                      { id: 'biz_other', label: '其他业务系统' },
                    ] as const).map((svc) => (
                      <button
                        type="button"
                        key={svc.id}
                        onClick={() => toggleQuickSvc(svc.id)}
                        className={`rounded-[10px] px-2.5 py-1 text-[11px] font-medium transition ${
                          quickServices.includes(svc.id)
                            ? 'bg-sky-500/15 text-sky-700 ring-1 ring-sky-500/40 dark:bg-cyan-500/20 dark:text-cyan-300'
                            : 'bg-slate-100 text-slate-500 dark:bg-slate-800'
                        }`}
                      >
                        {svc.label}
                      </button>
                    ))}
                  </div>
                </div>
              )}

              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="shrink-0 text-slate-500 dark:text-slate-400">有效时长</span>
                <div className="flex flex-wrap justify-end gap-1.5">
                  {([
                    { h: 2, label: '2h' },
                    { h: 4, label: '4h' },
                    { h: 12, label: '12h' },
                    { h: 24, label: '24h' },
                    { h: 168, label: '7天' },
                    { h: 360, label: '15天' },
                    { h: 720, label: '30天' },
                    { h: 2160, label: '3个月' },
                    { h: 4320, label: '6个月' },
                    { h: 8760, label: '1年' },
                  ] as const).map((opt) => (
                    <button
                      type="button"
                      key={opt.h}
                      onClick={() => setQuickHours(opt.h)}
                      className={`rounded-[10px] px-2.5 py-1 text-[11px] font-medium transition ${
                        quickHours === opt.h
                          ? 'bg-indigo-500/20 text-indigo-700 ring-1 ring-indigo-500/40 dark:text-indigo-200'
                          : 'bg-slate-100 text-slate-600 dark:bg-slate-800 dark:text-slate-400'
                      }`}
                    >
                      {opt.label}
                    </button>
                  ))}
                </div>
              </div>

              {quickMode === 'port_rules' && (
                <ProtocolPortSelector
                  rules={quickRules}
                  onChange={setQuickRules}
                  sourceIpPreview={clientIp}
                  targetNodesPreview={quickNodeScope === '*' ? '策略允许的全部节点 (*)' : `节点 #${quickNodeScope}`}
                  expiresPreview={`${quickHours} 小时后自动回收`}
                confirmFullAccess={quickConfirmFull}
                onConfirmFullAccessChange={setQuickConfirmFull}
              />
              )}

              {totpEnabled && requireTotpForGrant && (
                <div>
                  <label className="mb-1 block text-slate-500 dark:text-slate-400">
                    2FA 动态验证码（已开启高危操作保护）
                  </label>
                  <input
                    value={quickTotp}
                    onChange={(e) => setQuickTotp(e.target.value.replace(/\D/g, '').slice(0, 6))}
                    placeholder="输入 6 位数字（演示可填 628491）"
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-sm tracking-[0.18em] text-slate-900 outline-none placeholder:font-sans placeholder:text-xs placeholder:tracking-normal focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                  />
                  {quickTotpErr && <p className="mt-1 text-rose-500">{quickTotpErr}</p>}
                </div>
              )}
            </div>

            <div className="mt-6 flex justify-end gap-2">
              <button
                onClick={() => setShowQuickGrantModal(false)}
                className="rounded-lg border border-slate-300 px-4 py-2 text-xs font-medium text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
              >
                取消
              </button>
              <button
                onClick={handleConfirmQuickGrant}
                className="btn-primary rounded-lg px-4 py-2 text-xs font-semibold"
              >
                确认放行 ({quickHours}h)
              </button>
            </div>
          </div>
        </div>
      )}

      {onboardingStatus && (
        <DomainSSLOnboardingModal
          status={onboardingStatus}
          onRemindLater={() => setOnboardingStatus(null)}
          onDismissedForever={() => {
            setOnboardingStatus(null);
            showToast('已按当前账号永久忽略该引导，后续可随时在「系统设置 → SSL 证书管理」配置');
          }}
          onGoToDomains={() => {
            setOnboardingStatus(null);
            handleNavigate('domains');
          }}
          onGoToTLSSettings={() => {
            setOnboardingStatus(null);
            setSettingsInitialTab('tls');
            handleNavigate('settings');
          }}
        />
      )}

      <SetupWizardModal
        open={showSetupWizard}
        onClose={() => setShowSetupWizard(false)}
        onSaved={(drv, mode) => {
          const nameMap = { sqlite: 'SQLite WAL', postgres: 'PostgreSQL 16', mysql: 'MySQL 5.7 / 8.0' };
          setActiveDbLabel(nameMap[drv]);
          showToast(`数据库配置已更新：${nameMap[drv]}（${mode === 'existing' ? '自由接入已有库' : '新建初始化'}）`);
        }}
      />

      {/* First-Entry GitHub New Version Available Modal */}
      {showUpdateModal && versionInfo?.has_update && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/65 p-4 backdrop-blur-sm">
          <div className="ops-card w-full max-w-md rounded-[12px] p-6">
            <div className="flex items-start justify-between gap-3 border-b border-slate-200 pb-3.5 dark:border-slate-800">
              <div className="flex items-center gap-2.5">
                <span className="flex h-9 w-9 items-center justify-center rounded-lg bg-rose-500/15 text-rose-500">
                  <ArrowUpCircle className="h-5 w-5" />
                </span>
                <div>
                  <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
                    发现新版本 {versionInfo.latest_version}
                  </h3>
                  <p className="text-[11px] text-slate-500 dark:text-slate-400">
                    当前运行版本 <span className="font-mono">{versionInfo.current_version}</span> · GitHub 已发布更新
                  </p>
                </div>
              </div>
              <button
                type="button"
                onClick={() => setShowUpdateModal(false)}
                className="text-slate-400 hover:text-slate-700 dark:hover:text-white"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="mt-4 space-y-3 text-xs text-slate-600 dark:text-slate-300">
              {versionInfo.release_name && (
                <div className="font-semibold text-slate-800 dark:text-slate-100">{versionInfo.release_name}</div>
              )}
              {versionInfo.release_notes ? (
                <div className="max-h-40 overflow-y-auto whitespace-pre-wrap rounded-lg bg-slate-100 p-3 font-mono text-[11px] leading-relaxed text-slate-700 dark:bg-slate-900/90 dark:text-slate-300">
                  {versionInfo.release_notes}
                </div>
              ) : (
                <p>建议前往「系统设置 → 系统与节点升级」完成中心端与节点 Agent 的平滑升级。</p>
              )}
              {versionInfo.release_url && (
                <a
                  href={versionInfo.release_url}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-1 text-sky-600 hover:underline dark:text-cyan-400"
                >
                  查看 GitHub Release 更新日志
                  <ExternalLink className="h-3 w-3" />
                </a>
              )}
            </div>

            <div className="mt-5 flex items-center justify-end gap-2">
              <button
                type="button"
                onClick={() => {
                  try {
                    localStorage.setItem('aegis_dismissed_version', versionInfo.latest_version);
                  } catch {
                    // ignore
                  }
                  setShowUpdateModal(false);
                }}
                className="rounded-lg border border-slate-300 px-3.5 py-2 text-xs font-medium text-slate-600 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
              >
                忽略此版本
              </button>
              <button
                type="button"
                onClick={() => {
                  setShowUpdateModal(false);
                  setSettingsInitialTab('upgrade');
                  handleNavigate('settings');
                }}
                className="btn-primary inline-flex items-center gap-1.5 rounded-lg px-4 py-2 text-xs font-semibold"
              >
                <ArrowUpCircle className="h-3.5 w-3.5" />
                立即前往升级
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Sleek 6-Digit 2FA Confirmation Modal for WSS Agent Self-Upgrade */}
      <TotpConfirmModal
        open={Boolean(wssUpgradePrompt)}
        title="WSS 一键自我升级 Agent"
        subtitle={
          wssUpgradePrompt
            ? `目标节点：${wssUpgradePrompt.nodeName}。验证通过后将通过加密 WSS 通道下发新版 Agent 二进制并自动热重启。`
            : undefined
        }
        badge="SHA-256 强校验 · 无需 SSH 密码 · 失败自动回滚"
        confirmLabel="核验并升级节点"
        loading={wssUpgradeLoading}
        error={wssUpgradeErr}
        onCancel={() => {
          if (wssUpgradeLoading) return;
          wssUpgradePrompt?.resolve({ ok: false, error: '已取消升级' });
          setWssUpgradePrompt(null);
          setWssUpgradeErr(null);
        }}
        onConfirm={async (code) => {
          if (!wssUpgradePrompt) return;
          setWssUpgradeLoading(true);
          setWssUpgradeErr(null);
          try {
            const res = await triggerNodesAgentUpgrade({
              node_ids: [wssUpgradePrompt.nodeId],
              totp_code: code,
            });
            const item = res.dispatched?.[0];
            const msg = item?.queued_over_ws
              ? '已通过 WSS 实时下发 Agent 自我升级指令（SHA-256 校验 + 自动回滚），约 10 秒后自动重启生效'
              : '已下发 Agent 升级任务，等待节点下次心跳拉取生效';
            showToast(msg);
            window.setTimeout(() => {
              void refreshLiveClusterData();
            }, 6000);
            window.setTimeout(() => {
              void refreshLiveClusterData();
            }, 12000);
            window.setTimeout(() => {
              void refreshLiveClusterData();
            }, 18000);
            wssUpgradePrompt.resolve({ ok: true, message: msg });
            setWssUpgradePrompt(null);
          } catch (err) {
            const msg = err instanceof Error ? err.message : 'WSS 下发升级失败';
            setWssUpgradeErr(msg);
          } finally {
            setWssUpgradeLoading(false);
          }
        }}
      />

      {/* Toast */}
      {toast && (
        <div className="fixed bottom-5 right-5 z-50 flex items-center gap-2 rounded-lg border border-sky-500/35 bg-white/95 px-4 py-3 text-xs font-medium text-slate-800 shadow-2xl backdrop-blur-md dark:bg-slate-900/95 dark:text-cyan-200">
          <ShieldCheck className="h-4 w-4 text-sky-500 dark:text-cyan-400" />
          {toast}
        </div>
      )}
    </div>
  );
}
