import React, { useEffect, useState } from 'react';
import {
  Check,
  ChevronDown,
  ChevronUp,
  Clock,
  Copy,
  ExternalLink,
  KeyRound,
  Link2,
  Lock,
  Mail,
  Plus,
  RefreshCw,
  Send,
  Shield,
  ShieldCheck,
  Trash2,
  UserPlus,
  X,
  Zap,
} from 'lucide-react';
import { AccessGrant, AccessInvite, ProtectedApp, ServerNode } from '../types';
import { AccessDeliveriesCard } from '../components/AccessDeliveriesCard';
import { DEFAULT_FULL_PORT_RULE, isFullPortRule, PortRuleInput, ProtocolPortSelector } from '../components/ProtocolPortSelector';

interface AccessPageProps {
  clientIp: string;
  nodes?: ServerNode[];
  grants: AccessGrant[];
  invites: AccessInvite[];
  protectedApps: ProtectedApp[];
  totpEnabled: boolean;
  requireTotpForGrant: boolean;
  onOpen2FA: () => void;
  onAddProtectedApp: (app: ProtectedApp) => void;
  onRemoveProtectedApp: (id: string) => void;
  onGrantCurrentIp: (
    hours: number,
    services: string[],
    rules?: PortRuleInput[],
    totpCode?: string,
    nodeIds?: string,
  ) => Promise<boolean> | boolean | void;
  onGrantOtherIp: (
    label: string,
    ip: string,
    services: string[],
    hours: number | null, // null = fixed permanent
    grantType: 'manual_dynamic' | 'fixed_jenkins' | 'fixed_custom' | 'emergency',
    note: string,
    rules?: PortRuleInput[],
    nodeIds?: string,
    totpCode?: string,
  ) => Promise<boolean> | boolean | void;
  onCreateInvite: (
    inviteeName: string,
    inviteeEmail: string,
    services: string[],
    grantHours: number,
    linkMinutes: number,
    nodeScope: string,
  ) => void;
  onSimulateInviteeAccept: (inviteId: number, simulatedIp: string) => void;
  onRevokeInvite: (inviteId: number) => void;
  onRevokeGrant: (id: number) => void;
}

export const AccessPage: React.FC<AccessPageProps> = ({
  clientIp,
  nodes = [],
  grants,
  invites,
  protectedApps,
  totpEnabled,
  requireTotpForGrant,
  onOpen2FA,
  onAddProtectedApp,
  onRemoveProtectedApp,
  onGrantCurrentIp,
  onGrantOtherIp,
  onCreateInvite,
  onSimulateInviteeAccept,
  onRevokeInvite,
  onRevokeGrant,
}) => {
  const [actionTab, setActionTab] = useState<'self' | 'invite' | 'manual'>('self');
  const [nowTick, setNowTick] = useState(Date.now());

  // Tab 1: Self dynamic IP (separated Service Mode vs Protocol/Port Mode — never leaks default TCP services on UDP-only!)
  const [hours, setHours] = useState(4);
  const [selfMode, setSelfMode] = useState<'port_rules' | 'services'>('port_rules');
  const [services, setServices] = useState<string[]>(['ssh', 'git', 'jenkins']);
  const [selfNodeScope, setSelfNodeScope] = useState<string>('*');
  const [selfTotp, setSelfTotp] = useState('');
  const [selfTotpErr, setSelfTotpErr] = useState('');
  const [selfSubmitting, setSelfSubmitting] = useState(false);
  const [justSynced, setJustSynced] = useState(false);

  // Tab 2: Invite link for others (supports per-app selection + custom app creation)
  const [inviteeName, setInviteeName] = useState('');
  const [inviteeEmail, setInviteeEmail] = useState('');
  const [inviteServices, setInviteServices] = useState<string[]>(['git']);
  const [inviteGrantHours, setInviteGrantHours] = useState(4);
  const [inviteLinkMinutes, setInviteLinkMinutes] = useState(30);
  const [inviteScope, setInviteScope] = useState('*');
  const [showAddApp, setShowAddApp] = useState(false);
  const [newAppId, setNewAppId] = useState('');
  const [newAppLabel, setNewAppLabel] = useState('');
  const [newAppDomain, setNewAppDomain] = useState('');
  const [newAppPort, setNewAppPort] = useState('');
  const [copiedInviteId, setCopiedInviteId] = useState<number | null>(null);
  const [previewInvite, setPreviewInvite] = useState<AccessInvite | null>(null);
  const [previewPasscode, setPreviewPasscode] = useState('');
  const [previewIp, setPreviewIp] = useState('183.14.205.77');
  const [previewErr, setPreviewErr] = useState('');

  // Tab 3: Direct grant for someone else / Jenkins fixed IP / custom protocol fixed grant
  const [otherLabel, setOtherLabel] = useState('');
  const [otherIp, setOtherIp] = useState('');
  const [otherType, setOtherType] = useState<'manual_dynamic' | 'fixed_jenkins' | 'fixed_custom' | 'emergency'>('manual_dynamic');
  const [otherMode, setOtherMode] = useState<'port_rules' | 'services'>('port_rules');
  const [otherNodeScope, setOtherNodeScope] = useState<string>('*');
  const [otherHours, setOtherHours] = useState(4);
  const [otherServices, setOtherServices] = useState<string[]>(['git', 'jenkins']);
  const [otherNote, setOtherNote] = useState('');
  const [otherTotp, setOtherTotp] = useState('');
  const [otherErr, setOtherErr] = useState('');
  const [otherSubmitting, setOtherSubmitting] = useState(false);
  const [selfPortRules, setSelfPortRules] = useState<PortRuleInput[]>([{ ...DEFAULT_FULL_PORT_RULE }]);
  const [selfConfirmFull, setSelfConfirmFull] = useState(false);
  const [otherPortRules, setOtherPortRules] = useState<PortRuleInput[]>([{ ...DEFAULT_FULL_PORT_RULE }]);
  const [otherConfirmFull, setOtherConfirmFull] = useState(false);

  // Collapsible 3-Mode Stealth Gate Generator (Port L4 / Agent TLS SNI / Nginx 444)
  const [showNginxGen, setShowNginxGen] = useState(false);
  const [gateMode, setGateMode] = useState<'sni' | 'port' | 'nginx'>('sni');
  const [gitDomain, setGitDomain] = useState('git.yourdomain.com');
  const [jenkinsDomain, setJenkinsDomain] = useState('jenkins.yourdomain.com');
  const [sniUpstream, setSniUpstream] = useState('127.0.0.1:4443');
  const [gitPort, setGitPort] = useState('8443');
  const [jenkinsPort, setJenkinsPort] = useState('9443');
  const [copiedNginx, setCopiedNginx] = useState(false);

  useEffect(() => {
    const t = setInterval(() => setNowTick(Date.now()), 30000);
    return () => clearInterval(t);
  }, []);

  const toggleSvcList = (
    list: string[],
    setter: React.Dispatch<React.SetStateAction<string[]>>,
    svc: string,
  ) => {
    setter(list.includes(svc) ? (list.length > 1 ? list.filter((s) => s !== svc) : list) : [...list, svc]);
  };

  const handleAddCustomApp = (e: React.FormEvent) => {
    e.preventDefault();
    const id = newAppId.trim().toLowerCase().replace(/[^a-z0-9_-]/g, '');
    if (!id) return;
    if (protectedApps.some((a) => a.id === id)) return;
    const app: ProtectedApp = {
      id,
      label: newAppLabel.trim() || id.toUpperCase(),
      domain: newAppDomain.trim() || undefined,
      port: newAppPort.trim() ? Number(newAppPort.trim()) || undefined : undefined,
    };
    onAddProtectedApp(app);
    setInviteServices([id]);
    setNewAppId('');
    setNewAppLabel('');
    setNewAppDomain('');
    setNewAppPort('');
    setShowAddApp(false);
  };

  const handleSelfGrant = async () => {
    if (selfSubmitting) return;
    if (selfMode === 'port_rules' && isFullPortRule(selfPortRules) && !selfConfirmFull) {
      setSelfTotpErr('请先勾选确认全端口放行说明');
      return;
    }
    if (totpEnabled && requireTotpForGrant && !/^\d{6}$/.test(selfTotp.trim())) {
      setSelfTotpErr('已开启 2FA 保护，请先输入 6 位动态验证码');
      return;
    }
    setSelfTotpErr('');
    setSelfSubmitting(true);
    try {
      const code = selfTotp.trim();
      const sendServices = selfMode === 'services' ? services : [];
      const sendRules = selfMode === 'port_rules' ? selfPortRules : [];
      const ok = await onGrantCurrentIp(hours, sendServices, sendRules, code, selfNodeScope);
      if (ok !== false) {
        setSelfTotp('');
        setJustSynced(true);
        setTimeout(() => setJustSynced(false), 2200);
      }
    } finally {
      setSelfSubmitting(false);
    }
  };

  const handleCreateInvite = (e: React.FormEvent) => {
    e.preventDefault();
    if (!inviteeName.trim()) return;
    onCreateInvite(
      inviteeName.trim(),
      inviteeEmail.trim(),
      inviteServices,
      inviteGrantHours,
      inviteLinkMinutes,
      inviteScope,
    );
    setInviteeName('');
    setInviteeEmail('');
  };

  const copyInvitePackage = async (inv: AccessInvite) => {
    const url = `https://ops.yourdomain.com/invite/${inv.code}`;
    const text = `【AegisOps 访问授权邀请】\n受邀人：${inv.inviteeName}\n允许服务：${inv.services.join(' / ').toUpperCase()}\n放行时长：${inv.grantHours} 小时\n自助放行链接：${url}\n6位提取口令：${inv.passcode}\n（链接仅限使用一次，请用需要访问的电脑打开）`;
    try {
      await navigator.clipboard.writeText(text);
      setCopiedInviteId(inv.id);
      setTimeout(() => setCopiedInviteId(null), 2000);
    } catch {
      setCopiedInviteId(null);
    }
  };

  const handleConfirmPreviewInvite = (e: React.FormEvent) => {
    e.preventDefault();
    if (!previewInvite) return;
    if (previewPasscode.trim() !== previewInvite.passcode) {
      setPreviewErr(`口令不正确（该邀请的 6 位口令为 ${previewInvite.passcode}）`);
      return;
    }
    setPreviewErr('');
    onSimulateInviteeAccept(previewInvite.id, previewIp.trim() || '183.14.205.77');
    setPreviewInvite(null);
    setPreviewPasscode('');
  };

  const handleManualGrant = async (e: React.FormEvent) => {
    e.preventDefault();
    if (otherSubmitting || !otherLabel.trim() || !otherIp.trim()) return;
    const isFixedRescue = otherType === 'fixed_jenkins' || otherType === 'emergency';
    if (!isFixedRescue && otherMode === 'port_rules' && isFullPortRule(otherPortRules) && !otherConfirmFull) {
      setOtherErr('请先勾选确认全端口放行说明');
      return;
    }
    if (totpEnabled && !/^\d{6}$/.test(otherTotp.trim())) {
      setOtherErr('已开启 2FA，创建固定/手动白名单必须输入 6 位动态口令');
      return;
    }
    setOtherErr('');
    setOtherSubmitting(true);
    try {
      const finalHours = otherType === 'manual_dynamic' ? otherHours : null;
      const finalSvcs = isFixedRescue
        ? (['ssh'] as ('ssh' | 'git' | 'jenkins')[])
        : otherMode === 'services'
          ? otherServices
          : [];
      const finalRules = isFixedRescue ? [] : otherMode === 'port_rules' ? otherPortRules : [];
      const ok = await onGrantOtherIp(
        otherLabel.trim(),
        otherIp.trim(),
        finalSvcs,
        finalHours,
        otherType,
        otherNote.trim() || (otherType === 'manual_dynamic' ? '管理员代为临时放行' : '固定信任白名单'),
        finalRules,
        otherNodeScope,
        otherTotp.trim(),
      );
      if (ok !== false) {
        setOtherLabel('');
        setOtherIp('');
        setOtherNote('');
        setOtherTotp('');
      }
    } finally {
      setOtherSubmitting(false);
    }
  };

  const nginxSnippet = `# 官网/门户 server 块保持公网直通，仅在 Git / Jenkins 加入以下隐身门禁：

server {
    listen 443 ssl http2;
    server_name ${gitDomain};

    location @denied { return 444; }

    location = /_ops_gate_git {
        internal;
        auth_request off;
        proxy_pass http://127.0.0.1:18900/verify?service=git;
        proxy_pass_request_body off;
        proxy_set_header Content-Length "";
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Gate-Service "git";
    }

    location / {
        auth_request /_ops_gate_git;
        error_page 401 403 500 502 503 504 = @denied;
        proxy_pass http://127.0.0.1:3000;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
    }
}

server {
    listen 443 ssl http2;
    server_name ${jenkinsDomain};

    location @denied { return 444; }

    location = /_ops_gate_jenkins {
        internal;
        auth_request off;
        proxy_pass http://127.0.0.1:18900/verify?service=jenkins;
        proxy_pass_request_body off;
        proxy_set_header Content-Length "";
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Gate-Service "jenkins";
    }

    location / {
        auth_request /_ops_gate_jenkins;
        error_page 401 403 500 502 503 504 = @denied;
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
    }
}`;

  const sniDomainPairs = [
    `${gitDomain}=git`,
    `${jenkinsDomain}=jenkins`,
    ...protectedApps
      .filter((a) => !a.builtin && a.domain)
      .map((a) => `${a.domain}=${a.id}`),
  ].join(',');

  const portPairs = [
    `${gitPort}:git`,
    `${jenkinsPort}:jenkins`,
    ...protectedApps
      .filter((a) => !a.builtin && a.port)
      .map((a) => `${a.port}:${a.id}`),
  ].join(',');

  const sniSnippet = `# 模式 2（推荐）：Agent 内置 TLS SNI 透明门禁（共用 443 不带端口，免改 Nginx 站点配置）
# 1. 将本机 Nginx 原 443 改为仅监听 ${sniUpstream}（SSL 证书与所有站点配置保持原样不动）
# 2. 在 Agent 环境变量 (/etc/default/aegis-agent) 中加入以下配置并重启 Agent：

AGENT_SNI_LISTEN=:443
AGENT_SNI_UPSTREAM=${sniUpstream}
AGENT_SNI_PROTECTED_DOMAINS=${sniDomainPairs}

# 效果：
# - 官网/门户域名访问 443 -> Agent 零解密直接透传给 Nginx
# - 受保护应用域名 -> 按单个应用独立鉴权，未授权 IP 在 TLS 握手前静默断开 TCP`;

  const portSnippet = `# 模式 1（最简单）：独立端口 + iptables 四层直接 DROP（完全不改 Nginx）
# 官网继续独占 80/443 公网直通；内部应用监听独立端口并交由 Agent iptables 按应用独立放行：

AGENT_FIREWALL_ENABLED=true
AGENT_PROTECTED_PORTS=${portPairs}

# 效果：
# - 未授权 IP 访问受保护端口时在 TCP 握手阶段直接被内核 DROP，零响应彻底隐身
# - 已放行 IP（一键放行 / 按单个应用邮件邀请核销）立即放行对应应用，到期自动回收`;

  const activeGateSnippet = gateMode === 'sni' ? sniSnippet : gateMode === 'port' ? portSnippet : nginxSnippet;

  const copyNginx = async () => {
    try {
      await navigator.clipboard.writeText(activeGateSnippet);
      setCopiedNginx(true);
      setTimeout(() => setCopiedNginx(false), 1800);
    } catch {
      setCopiedNginx(false);
    }
  };

  const activeGrants = grants.filter(
    (g) => g.status === 'active' && (!g.expiresAt || new Date(g.expiresAt).getTime() > nowTick),
  );

  return (
    <div className="space-y-5">
      {/* 1. Compact Zero-Trust Action Hub (No empty whitespace void!) */}
      <div className="ops-hero-surface rounded-[10px] p-4 md:p-5">
        <div className="flex flex-wrap items-center justify-between gap-2.5 border-b border-slate-200/80 pb-3 dark:border-slate-800/80">
          <div className="flex flex-wrap gap-1.5">
            {([
              ['self', '放行我当前 IP', <Zap key="z" className="h-3.5 w-3.5" />],
              ['invite', '发送授权邀请链接', <Link2 key="l" className="h-3.5 w-3.5" />],
              ['manual', '指定他人 IP / Jenkins 固定', <UserPlus key="u" className="h-3.5 w-3.5" />],
            ] as const).map(([key, label, icon]) => (
              <button
                key={key}
                onClick={() => setActionTab(key)}
                className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-semibold transition ${
                  actionTab === key
                    ? 'bg-sky-600 text-white shadow-sm dark:bg-cyan-500 dark:text-slate-950'
                    : 'bg-white/80 text-slate-600 hover:bg-white dark:bg-slate-900/70 dark:text-slate-300 dark:hover:bg-slate-800'
                }`}
              >
                {icon}
                {label}
              </button>
            ))}
          </div>

          <button
            onClick={onOpen2FA}
            className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1 text-xs font-medium transition ${
              totpEnabled
                ? 'border-emerald-500/35 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                : 'border-amber-500/35 bg-amber-500/10 text-amber-800 dark:text-amber-300'
            }`}
          >
            <Lock className="h-3.5 w-3.5" />
            {totpEnabled ? '2FA 已开启保护' : '未开启 2FA（点击绑定）'}
          </button>
        </div>

        {/* Mode A: Self Dynamic IP — Tight balanced grid */}
        {actionTab === 'self' && (
          <div className="mt-4 grid grid-cols-1 items-center gap-4 lg:grid-cols-12">
            <div className="space-y-2.5 lg:col-span-6">
              <h2 className="text-base font-bold text-slate-900 dark:text-white">一键动态放行我的当前 IP</h2>
              <p className="text-xs leading-relaxed text-slate-600 dark:text-slate-300">
                自动识别当前公网 IP{' '}
                <span className="font-mono font-semibold text-sky-700 dark:text-cyan-300">{clientIp}</span>，
                下发至各节点防火墙与 Nginx Gate，自动顶替旧动态 IP 并在到期后回收。
              </p>
              <div className="grid grid-cols-3 gap-2 pt-1 text-xs">
                <div className="rounded-lg border border-slate-200/80 bg-white/80 px-3 py-2 dark:border-slate-800 dark:bg-slate-900/70">
                  <div className="text-[11px] text-slate-500">生效白名单</div>
                  <div className="mt-0.5 font-mono text-sm font-bold text-slate-900 dark:text-white tabular-nums">{activeGrants.length}</div>
                </div>
                <div className="rounded-lg border border-slate-200/80 bg-white/80 px-3 py-2 dark:border-slate-800 dark:bg-slate-900/70">
                  <div className="text-[11px] text-slate-500">待核销邀请</div>
                  <div className="mt-0.5 font-mono text-sm font-bold text-slate-900 dark:text-white tabular-nums">
                    {invites.filter((i) => i.status === 'pending').length}
                  </div>
                </div>
                <div className="rounded-lg border border-slate-200/80 bg-white/80 px-3 py-2 dark:border-slate-800 dark:bg-slate-900/70">
                  <div className="text-[11px] text-slate-500">未授权策略</div>
                  <div className="mt-0.5 font-mono text-sm font-bold text-emerald-600 dark:text-emerald-400">DROP / 444</div>
                </div>
              </div>
            </div>

            <div className="flex flex-col gap-2.5 rounded-[10px] border border-slate-200 bg-white/95 p-3.5 dark:border-slate-800 dark:bg-slate-950/80 lg:col-span-6">
              <div className="flex items-center justify-between text-xs">
                <span className="text-slate-500 dark:text-slate-400">当前识别公网 IP</span>
                <span className="rounded-[10px] bg-slate-100 px-2.5 py-1 font-mono font-semibold text-sky-700 dark:bg-slate-900 dark:text-cyan-300">
                  {clientIp}
                </span>
              </div>

              <div className="flex items-center justify-between text-xs">
                <span className="text-slate-500 dark:text-slate-400">目标节点</span>
                <select
                  value={selfNodeScope}
                  onChange={(e) => setSelfNodeScope(e.target.value)}
                  className="rounded-lg border border-slate-300 bg-white px-2.5 py-1 text-xs text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                >
                  <option value="*">全部策略允许节点 (*)</option>
                  {nodes.map((n) => (
                    <option key={n.id} value={String(n.id)}>
                      {n.name} ({n.publicIp})
                    </option>
                  ))}
                </select>
              </div>

              <div className="flex items-center justify-between text-xs">
                <span className="text-slate-500 dark:text-slate-400">授权模式</span>
                <div className="flex gap-1.5">
                  <button
                    type="button"
                    onClick={() => setSelfMode('port_rules')}
                    className={`rounded-[10px] px-2.5 py-1 font-medium transition ${
                      selfMode === 'port_rules'
                        ? 'bg-sky-500/15 text-sky-700 ring-1 ring-sky-500/40 dark:bg-cyan-500/20 dark:text-cyan-300'
                        : 'bg-slate-100 text-slate-500 dark:bg-slate-800'
                    }`}
                  >
                    协议/端口模式
                  </button>
                  <button
                    type="button"
                    onClick={() => setSelfMode('services')}
                    className={`rounded-[10px] px-2.5 py-1 font-medium transition ${
                      selfMode === 'services'
                        ? 'bg-sky-500/15 text-sky-700 ring-1 ring-sky-500/40 dark:bg-cyan-500/20 dark:text-cyan-300'
                        : 'bg-slate-100 text-slate-500 dark:bg-slate-800'
                    }`}
                  >
                    按服务快捷模式
                  </button>
                </div>
              </div>

              {selfMode === 'services' && (
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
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
                        onClick={() => toggleSvcList(services, setServices, svc.id)}
                        className={`rounded-[10px] px-2.5 py-1 text-[11px] font-medium transition ${
                          services.includes(svc.id)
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

              <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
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
                      onClick={() => setHours(opt.h)}
                      className={`rounded-[10px] px-2.5 py-1 text-[11px] font-medium transition ${
                        hours === opt.h
                          ? 'bg-indigo-500/20 text-indigo-700 ring-1 ring-indigo-500/40 dark:text-indigo-200'
                          : 'bg-slate-100 text-slate-600 dark:bg-slate-800 dark:text-slate-400'
                      }`}
                    >
                      {opt.label}
                    </button>
                  ))}
                </div>
              </div>

              {selfMode === 'port_rules' && (
                <ProtocolPortSelector
                  rules={selfPortRules}
                  onChange={setSelfPortRules}
                  sourceIpPreview={clientIp}
                  targetNodesPreview={selfNodeScope === '*' ? '策略允许节点 (*)' : `节点 #${selfNodeScope}`}
                  expiresPreview={`${hours}h 后自动回收`}
                  confirmFullAccess={selfConfirmFull}
                  onConfirmFullAccessChange={setSelfConfirmFull}
                />
              )}

              {totpEnabled && requireTotpForGrant && (
                <div>
                  <input
                    value={selfTotp}
                    onChange={(e) => setSelfTotp(e.target.value.replace(/\D/g, '').slice(0, 6))}
                    placeholder="输入 6 位 2FA 动态验证码"
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                  />
                  {selfTotpErr && <p className="mt-1 text-[11px] text-rose-500">{selfTotpErr}</p>}
                </div>
              )}

              <button
                type="button"
                disabled={selfSubmitting}
                onClick={() => void handleSelfGrant()}
                className="btn-primary flex w-full items-center justify-center gap-2 whitespace-nowrap rounded-lg py-2.5 text-xs font-semibold disabled:opacity-60"
              >
                {justSynced ? (
                  <>
                    <Check className="h-4 w-4" />
                    已下发放行策略（等待节点回执）
                  </>
                ) : selfSubmitting ? (
                  <>
                    <RefreshCw className="h-4 w-4 animate-spin" />
                    正在提交放行...
                  </>
                ) : (
                  <>
                    <RefreshCw className="h-4 w-4" />
                    放行 {clientIp}（{hours} 小时）
                  </>
                )}
              </button>
            </div>
          </div>
        )}

        {/* Mode B: Send One-Time Invite Link to Others */}
        {actionTab === 'invite' && (
          <div className="mt-5 space-y-4">
            <div>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h2 className="text-lg font-bold text-slate-900 dark:text-white">
                    按应用发放「一次性授权邀请链接」
                  </h2>
                  <p className="mt-1 text-xs leading-relaxed text-slate-600 dark:text-slate-300">
                    可<strong>仅勾选某一个内部应用</strong>（如只开放 Git、Grafana 或后台），填写对方邮箱自动通过 SMTP 网关发信，核销后仅放行所选应用，同机其他应用依然彻底隐身。
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => setShowAddApp((v) => !v)}
                  className="inline-flex shrink-0 items-center gap-1 rounded-lg border border-sky-500/40 bg-sky-500/10 px-3 py-1.5 text-xs font-semibold text-sky-700 hover:bg-sky-500/20 dark:text-cyan-300"
                >
                  <Plus className="h-3.5 w-3.5" />
                  {showAddApp ? '收起新增应用' : '新增受保护应用'}
                </button>
              </div>
            </div>

            {showAddApp && (
              <form
                onSubmit={handleAddCustomApp}
                className="grid grid-cols-1 gap-2.5 rounded-[10px] border border-sky-500/30 bg-sky-500/5 p-3.5 text-xs sm:grid-cols-2 lg:grid-cols-5"
              >
                <input
                  value={newAppId}
                  onChange={(e) => setNewAppId(e.target.value)}
                  placeholder="应用标识（如 grafana / erp）"
                  required
                  className="rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                />
                <input
                  value={newAppLabel}
                  onChange={(e) => setNewAppLabel(e.target.value)}
                  placeholder="显示名称（如 Grafana 监控）"
                  className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                />
                <input
                  value={newAppDomain}
                  onChange={(e) => setNewAppDomain(e.target.value)}
                  placeholder="域名（SNI 门禁用，如 grafana.xxx.com）"
                  className="rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                />
                <input
                  value={newAppPort}
                  onChange={(e) => setNewAppPort(e.target.value.replace(/\D/g, ''))}
                  placeholder="独立端口（可选，如 3001）"
                  className="rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                />
                <button type="submit" className="btn-primary rounded-lg px-3 py-2 font-semibold">
                  添加到受保护应用
                </button>
              </form>
            )}

            <form
              onSubmit={handleCreateInvite}
              className="space-y-3 rounded-[10px] border border-slate-200 bg-white/95 p-4 dark:border-slate-800 dark:bg-slate-950/80"
            >
              {/* Per-App Selection Bar */}
              <div className="flex flex-wrap items-center gap-2 border-b border-slate-200/80 pb-3 dark:border-slate-800/80">
                <span className="text-xs font-medium text-slate-500 dark:text-slate-400">授权应用（支持单选）：</span>
                {protectedApps.map((app) => {
                  const selected = inviteServices.includes(app.id);
                  return (
                    <span
                      key={app.id}
                      className={`inline-flex items-center gap-1 rounded-lg border px-2.5 py-1 text-xs font-medium transition ${
                        selected
                          ? 'border-sky-500 bg-sky-500/15 text-sky-700 dark:border-cyan-400 dark:text-cyan-300'
                          : 'border-slate-200 bg-slate-50 text-slate-600 hover:border-slate-300 dark:border-slate-800 dark:bg-slate-900 dark:text-slate-400'
                      }`}
                    >
                      <button
                        type="button"
                        onClick={() => toggleSvcList(inviteServices, setInviteServices, app.id)}
                        className="inline-flex items-center gap-1.5"
                      >
                        <span>{app.label}</span>
                        {app.domain && <span className="hidden font-mono text-[10px] opacity-70 sm:inline">({app.domain})</span>}
                      </button>
                      {!app.builtin && (
                        <button
                          type="button"
                          title="移除该自定义应用"
                          onClick={() => {
                            onRemoveProtectedApp(app.id);
                            setInviteServices((prev) => {
                              const next = prev.filter((s) => s !== app.id);
                              return next.length > 0 ? next : ['git'];
                            });
                          }}
                          className="ml-0.5 text-slate-400 hover:text-rose-500"
                        >
                          <X className="h-3 w-3" />
                        </button>
                      )}
                    </span>
                  );
                })}
              </div>

              <div className="grid grid-cols-1 gap-3 md:grid-cols-2 lg:grid-cols-5">
                <input
                  value={inviteeName}
                  onChange={(e) => setInviteeName(e.target.value)}
                  placeholder="受邀人姓名（如 赵工·外包）"
                  required
                  className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                />

                <div className="relative">
                  <Mail className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-400" />
                  <input
                    type="email"
                    value={inviteeEmail}
                    onChange={(e) => setInviteeEmail(e.target.value)}
                    placeholder="受邀人邮箱（自动发邮件）"
                    className="w-full rounded-lg border border-slate-300 bg-white py-2 pl-8 pr-3 text-xs text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                  />
                </div>

                <select
                  value={inviteScope}
                  onChange={(e) => setInviteScope(e.target.value)}
                  className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                >
                  <option value="tx-gz-portal-git-01">混布节点 (Git/Jenkins)</option>
                  <option value="全部节点">全部服务器节点</option>
                  <option value="vendor-hk-app-01">小厂商香港应用机</option>
                </select>

                <div className="grid grid-cols-2 gap-2">
                  <select
                    value={inviteGrantHours}
                    onChange={(e) => setInviteGrantHours(Number(e.target.value))}
                    className="rounded-lg border border-slate-300 bg-white px-2 py-2 text-xs text-slate-900 outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                  >
                    <option value={2}>放行 2h</option>
                    <option value={4}>放行 4h</option>
                    <option value={12}>放行 12h</option>
                    <option value={24}>放行 24h</option>
                  </select>
                  <select
                    value={inviteLinkMinutes}
                    onChange={(e) => setInviteLinkMinutes(Number(e.target.value))}
                    className="rounded-lg border border-slate-300 bg-white px-2 py-2 text-xs text-slate-900 outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                  >
                    <option value={15}>有效15分</option>
                    <option value={30}>有效30分</option>
                    <option value={60}>有效1小时</option>
                  </select>
                </div>

                <button
                  type="submit"
                  className="btn-primary inline-flex items-center justify-center gap-1.5 whitespace-nowrap rounded-lg px-4 py-2 text-xs font-semibold"
                >
                  {inviteeEmail.trim() ? <Mail className="h-3.5 w-3.5" /> : <Send className="h-3.5 w-3.5" />}
                  {inviteeEmail.trim() ? '生成并邮件发送' : '生成邀请链接'}
                </button>
              </div>
            </form>

            {/* Issued Invite Links List */}
            {invites.length > 0 && (
              <div className="space-y-2">
                <div className="text-xs font-semibold text-slate-700 dark:text-slate-300">
                  已生成的授权邀请链接 ({invites.length})
                </div>
                {invites.map((inv) => (
                  <div
                    key={inv.id}
                    className="flex flex-col justify-between gap-3 rounded-lg border border-slate-200 bg-white/95 p-3.5 dark:border-slate-800 dark:bg-slate-950/75 sm:flex-row sm:items-center"
                  >
                    <div className="min-w-0 space-y-1 text-xs">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-semibold text-slate-900 dark:text-white">{inv.inviteeName}</span>
                        <span
                          className={`rounded-full px-2 py-0.5 text-[10px] font-semibold ${
                            inv.status === 'pending'
                              ? 'bg-amber-500/15 text-amber-700 dark:text-amber-300'
                              : inv.status === 'used'
                                ? 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300'
                                : 'bg-slate-500/15 text-slate-500'
                          }`}
                        >
                          {inv.status === 'pending' ? '待对方确认' : inv.status === 'used' ? `已核销 (${inv.usedByIp})` : '已作废'}
                        </span>
                        <span className="font-mono text-[11px] text-slate-500">
                          口令：<strong className="text-sky-700 dark:text-cyan-300">{inv.passcode}</strong>
                        </span>
                        {inv.inviteeEmail && (
                          <span className="inline-flex items-center gap-1 rounded-full bg-sky-500/10 px-2 py-0.5 text-[10px] font-medium text-sky-700 dark:text-cyan-300">
                            <Mail className="h-3 w-3" />
                            {inv.emailSent ? `已发送至 ${inv.inviteeEmail}` : inv.inviteeEmail}
                          </span>
                        )}
                      </div>
                      <div className="break-all font-mono text-[11px] text-slate-500 dark:text-slate-400">
                        https://ops.yourdomain.com/invite/{inv.code} · {inv.services.join('/').toUpperCase()} · {inv.grantHours}h
                      </div>
                    </div>

                    {inv.status === 'pending' && (
                      <div className="flex shrink-0 flex-wrap gap-1.5">
                        <button
                          onClick={() => copyInvitePackage(inv)}
                          className="inline-flex items-center gap-1 rounded-[10px] border border-sky-500/35 bg-sky-500/10 px-2.5 py-1.5 text-[11px] font-medium text-sky-700 hover:bg-sky-500/20 dark:text-cyan-300"
                        >
                          {copiedInviteId === inv.id ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
                          {copiedInviteId === inv.id ? '已复制链接+口令' : '复制发给对方'}
                        </button>
                        <button
                          onClick={() => {
                            setPreviewInvite(inv);
                            setPreviewPasscode(inv.passcode);
                            setPreviewErr('');
                          }}
                          className="inline-flex items-center gap-1 rounded-[10px] border border-indigo-500/35 bg-indigo-500/10 px-2.5 py-1.5 text-[11px] font-medium text-indigo-700 hover:bg-indigo-500/20 dark:text-indigo-300"
                        >
                          <ExternalLink className="h-3 w-3" />
                          模拟对方打开
                        </button>
                        <button
                          onClick={() => onRevokeInvite(inv.id)}
                          className="inline-flex items-center gap-1 rounded-[10px] border border-rose-500/30 bg-rose-500/10 px-2 py-1.5 text-[11px] text-rose-600 hover:bg-rose-500/20 dark:text-rose-300"
                        >
                          作废
                        </button>
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>
        )}

        {/* Mode C: Directly Grant Another Person's IP or Fixed Jenkins IP */}
        {actionTab === 'manual' && (
          <div className="mt-5 space-y-4">
            <div>
              <h2 className="text-lg font-bold text-slate-900 dark:text-white">
                直接指定他人 IP 放行 / 添加 Jenkins 固定白名单
              </h2>
              <p className="mt-1 text-xs text-slate-600 dark:text-slate-300">
                如果你已经知道对方的公网 IP，或需要配置 Jenkins 发布机固定 SSH 白名单、公司专线紧急救援 IP，可直接在此添加。
              </p>
            </div>

            <form
              onSubmit={(e) => void handleManualGrant(e)}
              className="grid grid-cols-1 gap-3 rounded-[10px] border border-slate-200 bg-white/95 p-4 dark:border-slate-800 dark:bg-slate-950/80 md:grid-cols-2 lg:grid-cols-3"
            >
              {(otherType === 'manual_dynamic' || otherType === 'fixed_custom') && (
                <div className="space-y-2 md:col-span-2 lg:col-span-3">
                  <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                    <span className="text-slate-500 dark:text-slate-400">授权模式（协议端口与服务二选一，互不串扰）</span>
                    <div className="flex gap-1.5">
                      <button
                        type="button"
                        onClick={() => setOtherMode('port_rules')}
                        className={`rounded-lg px-2.5 py-1 font-medium ${
                          otherMode === 'port_rules'
                            ? 'bg-sky-500/15 text-sky-700 ring-1 ring-sky-500/40 dark:bg-cyan-500/20 dark:text-cyan-300'
                            : 'bg-slate-100 text-slate-500 dark:bg-slate-800'
                        }`}
                      >
                        协议/端口模式
                      </button>
                      <button
                        type="button"
                        onClick={() => setOtherMode('services')}
                        className={`rounded-lg px-2.5 py-1 font-medium ${
                          otherMode === 'services'
                            ? 'bg-sky-500/15 text-sky-700 ring-1 ring-sky-500/40 dark:bg-cyan-500/20 dark:text-cyan-300'
                            : 'bg-slate-100 text-slate-500 dark:bg-slate-800'
                        }`}
                      >
                        按服务快捷模式
                      </button>
                    </div>
                  </div>
                  {otherMode === 'port_rules' && (
                    <ProtocolPortSelector
                      rules={otherPortRules}
                      onChange={setOtherPortRules}
                      sourceIpPreview={otherIp || '待输入来源 IP'}
                      targetNodesPreview={otherNodeScope === '*' ? '全部节点 (*)' : `节点 #${otherNodeScope}`}
                      expiresPreview={otherType === 'manual_dynamic' ? `${otherHours}h 后自动回收` : '永久固定白名单'}
                      confirmFullAccess={otherConfirmFull}
                      onConfirmFullAccessChange={setOtherConfirmFull}
                    />
                  )}
                </div>
              )}
              <input
                value={otherLabel}
                onChange={(e) => setOtherLabel(e.target.value)}
                placeholder="归属人 / 设备名（如 李工 或 Jenkins 发布机）"
                required
                className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
              />
              <input
                value={otherIp}
                onChange={(e) => setOtherIp(e.target.value)}
                placeholder="目标单 IP（如 183.14.205.77）"
                required
                className="rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
              />
              <select
                value={otherType}
                onChange={(e) => setOtherType(e.target.value as 'manual_dynamic' | 'fixed_jenkins' | 'fixed_custom' | 'emergency')}
                className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
              >
                <option value="manual_dynamic">他人临时放行（到期自动回收）</option>
                <option value="fixed_custom">固定白名单（自定义协议/端口，永久）</option>
                <option value="fixed_jenkins">Jenkins 发布机固定 SSH（永久）</option>
                <option value="emergency">紧急 SSH 救援白名单（永久）</option>
              </select>

              <select
                value={otherNodeScope}
                onChange={(e) => setOtherNodeScope(e.target.value)}
                className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
              >
                <option value="*">全部目标节点 (*)</option>
                {nodes.map((n) => (
                  <option key={n.id} value={String(n.id)}>
                    {n.name} ({n.publicIp})
                  </option>
                ))}
              </select>

              {(otherType === 'manual_dynamic' || otherType === 'fixed_custom') && otherMode === 'services' && (
                <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs dark:border-slate-700 dark:bg-slate-900">
                  <span className="shrink-0 text-slate-400">服务</span>
                  <div className="flex flex-wrap gap-1">
                    {([
                      { id: 'ssh', label: 'SSH' },
                      { id: 'git', label: 'Git' },
                      { id: 'jenkins', label: 'Jenkins' },
                      { id: 'admin', label: 'Admin' },
                      { id: 'biz_a', label: '业务A组' },
                      { id: 'biz_b', label: '业务B组' },
                      { id: 'biz_other', label: '其他业务' },
                    ] as const).map((svc) => (
                      <button
                        type="button"
                        key={svc.id}
                        onClick={() => toggleSvcList(otherServices, setOtherServices, svc.id)}
                        className={`rounded px-2 py-0.5 text-[11px] font-medium ${
                          otherServices.includes(svc.id)
                            ? 'bg-sky-500/20 text-sky-700 dark:text-cyan-300'
                            : 'bg-slate-100 text-slate-400 dark:bg-slate-800'
                        }`}
                      >
                        {svc.label}
                      </button>
                    ))}
                  </div>
                </div>
              )}

              {otherType === 'manual_dynamic' && (
                <select
                  value={otherHours}
                  onChange={(e) => setOtherHours(Number(e.target.value))}
                  className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                >
                  <option value={2}>有效期 2 小时</option>
                  <option value={4}>有效期 4 小时</option>
                  <option value={12}>有效期 12 小时</option>
                  <option value={24}>有效期 24 小时</option>
                  <option value={168}>有效期 7 天</option>
                  <option value={360}>有效期 15 天</option>
                  <option value={720}>有效期 30 天</option>
                  <option value={2160}>有效期 3 个月</option>
                  <option value={4320}>有效期 6 个月</option>
                  <option value={8760}>有效期 1 年</option>
                </select>
              )}

              <input
                value={otherNote}
                onChange={(e) => setOtherNote(e.target.value)}
                placeholder="备注说明（选填）"
                className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
              />

              {totpEnabled && (
                <input
                  value={otherTotp}
                  onChange={(e) => setOtherTotp(e.target.value.replace(/\D/g, '').slice(0, 6))}
                  placeholder="6 位 2FA 动态口令（必填）"
                  className="rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                />
              )}

              <button
                type="submit"
                disabled={otherSubmitting}
                className="btn-primary inline-flex items-center justify-center gap-1.5 whitespace-nowrap rounded-lg px-4 py-2 text-xs font-semibold disabled:opacity-60"
              >
                <Plus className="h-4 w-4" />
                {otherSubmitting ? '正在下发...' : '立即放行该 IP'}
              </button>

              {otherErr && (
                <div className="text-[11px] text-rose-500 md:col-span-2 lg:col-span-3">{otherErr}</div>
              )}
            </form>
          </div>
        )}
      </div>

      {/* 2. Active Grants List */}
      <div className="ops-card rounded-[10px] p-4 md:p-5">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
              当前生效白名单 ({activeGrants.length})
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              未在列表中的公网 IP 访问 SSH 将被 DROP，访问 Git/Jenkins 将返回 444
            </p>
          </div>
        </div>

        {activeGrants.length === 0 ? (
          <div className="rounded-lg border border-dashed border-slate-300 py-8 text-center text-xs text-slate-500 dark:border-slate-700">
            当前无生效白名单（公网所有 SSH / Git / Jenkins 访问均被拦截）
          </div>
        ) : (
          <div className="space-y-2.5">
            {activeGrants.map((g) => (
              <div
                key={g.id}
                className="rounded-lg border border-slate-200 bg-slate-50/70 p-3.5 dark:border-slate-800 dark:bg-slate-900/55"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    {g.grantType === 'fixed_jenkins' ? (
                      <span className="rounded bg-indigo-500/15 px-1.5 py-0.5 text-[11px] font-semibold text-indigo-700 dark:text-indigo-300">
                        Jenkins 固定
                      </span>
                    ) : g.grantType === 'emergency' ? (
                      <span className="rounded bg-amber-500/15 px-1.5 py-0.5 text-[11px] font-semibold text-amber-700 dark:text-amber-300">
                        SSH 救援保底
                      </span>
                    ) : (
                      <span className="rounded bg-sky-500/15 px-1.5 py-0.5 text-[11px] font-semibold text-sky-700 dark:text-cyan-300">
                        动态临时
                      </span>
                    )}
                    <span className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                      {g.ownerLabel}
                    </span>
                  </div>

                  {g.expiresAt ? (
                    <span className="inline-flex items-center gap-1 text-xs font-medium text-amber-600 dark:text-amber-300 tabular-nums">
                      <Clock className="h-3.5 w-3.5" />
                      {formatRemaining(g.expiresAt, nowTick)}
                    </span>
                  ) : (
                    <span className="inline-flex items-center gap-1 text-xs font-medium text-emerald-600 dark:text-emerald-300">
                      <ShieldCheck className="h-3.5 w-3.5" />
                      永久放行
                    </span>
                  )}
                </div>

                <div className="mt-2.5 flex flex-wrap items-center justify-between gap-3">
                  <div className="flex flex-wrap items-center gap-2 text-xs">
                    <span className="font-mono font-semibold text-sky-700 dark:text-cyan-300">{g.ipAddress}</span>
                    <span className="text-slate-400">·</span>
                    <span className="text-slate-600 dark:text-slate-300">{g.nodeScope}</span>
                    <div className="flex gap-1">
                      {g.services.map((s) => (
                        <span
                          key={s}
                          className="rounded border border-slate-300 bg-white px-1.5 py-0.5 font-mono text-[10px] uppercase text-slate-700 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200"
                        >
                          {s}
                        </span>
                      ))}
                    </div>
                  </div>

                  <button
                    onClick={() => onRevokeGrant(g.id)}
                    className="inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded-[10px] border border-rose-500/35 bg-rose-500/10 px-2.5 py-1 text-xs font-medium text-rose-700 transition hover:bg-rose-500/20 dark:text-rose-300"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                    立即撤销
                  </button>
                </div>

                {g.note && <p className="mt-1.5 text-[11px] text-slate-500 dark:text-slate-400">{g.note}</p>}
              </div>
            ))}
          </div>
        )}
      </div>

      {/* 3. Collapsible 3-Mode Stealth Gate Config Generator */}
      <div className="ops-card rounded-[10px]">
        <button
          onClick={() => setShowNginxGen((v) => !v)}
          className="flex w-full items-center justify-between gap-2 px-4 py-3.5 text-left md:px-5"
        >
          <div className="flex items-center gap-2">
            <Shield className="h-4 w-4 text-sky-500 dark:text-cyan-400" />
            <span className="text-xs font-semibold text-slate-800 dark:text-slate-200 md:text-sm">
              混部署隐身门禁配置中心（支持 TLS SNI 免改 Nginx / 独立端口四层 DROP / Nginx 444 三种模式）
            </span>
          </div>
          {showNginxGen ? <ChevronUp className="h-4 w-4 text-slate-400" /> : <ChevronDown className="h-4 w-4 text-slate-400" />}
        </button>

        {showNginxGen && (
          <div className="space-y-3.5 border-t border-slate-200 p-4 dark:border-slate-800 md:p-5">
            {/* 3 Mode Switcher */}
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
              {([
                ['sni', 'Agent TLS SNI 透明门禁（推荐）', '共用 443 不带端口 · 免改 Nginx 站点配置'],
                ['port', '独立端口 + iptables 四层 DROP', '零 Nginx 改动 · TCP 握手前直接丢包'],
                ['nginx', 'Nginx auth_request 444 门禁', '适合已有宝塔/Nginx 443 统一反代'],
              ] as const).map(([key, title, desc]) => (
                <button
                  key={key}
                  type="button"
                  onClick={() => setGateMode(key)}
                  className={`rounded-lg border p-3 text-left transition ${
                    gateMode === key
                      ? 'border-sky-500 bg-sky-500/10 text-sky-700 dark:border-cyan-400 dark:text-cyan-300'
                      : 'border-slate-200 bg-white/70 text-slate-600 hover:border-slate-300 dark:border-slate-800 dark:bg-slate-900/50 dark:text-slate-400'
                  }`}
                >
                  <div className="text-xs font-semibold">{title}</div>
                  <div className="mt-0.5 text-[11px] opacity-80">{desc}</div>
                </button>
              ))}
            </div>

            {gateMode === 'port' ? (
              <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                <input
                  value={gitPort}
                  onChange={(e) => setGitPort(e.target.value)}
                  className="rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200"
                  placeholder="Git 独立端口（如 8443）"
                />
                <input
                  value={jenkinsPort}
                  onChange={(e) => setJenkinsPort(e.target.value)}
                  className="rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200"
                  placeholder="Jenkins 独立端口（如 9443）"
                />
              </div>
            ) : (
              <div className={`grid grid-cols-1 gap-2.5 ${gateMode === 'sni' ? 'sm:grid-cols-3' : 'sm:grid-cols-2'}`}>
                <input
                  value={gitDomain}
                  onChange={(e) => setGitDomain(e.target.value)}
                  className="rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200"
                  placeholder="Git 域名"
                />
                <input
                  value={jenkinsDomain}
                  onChange={(e) => setJenkinsDomain(e.target.value)}
                  className="rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200"
                  placeholder="Jenkins 域名"
                />
                {gateMode === 'sni' && (
                  <input
                    value={sniUpstream}
                    onChange={(e) => setSniUpstream(e.target.value)}
                    className="rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200"
                    placeholder="本机 Nginx 转发地址 (127.0.0.1:4443)"
                  />
                )}
              </div>
            )}

            <div className="flex justify-end">
              <button
                onClick={copyNginx}
                className="inline-flex items-center gap-1.5 rounded-[10px] border border-sky-500/30 bg-sky-500/10 px-3 py-1.5 text-xs font-medium text-sky-700 hover:bg-sky-500/20 dark:text-cyan-300"
              >
                {copiedNginx ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                {copiedNginx ? '已复制当前模式配置' : '复制配置'}
              </button>
            </div>
            <pre className="max-h-64 overflow-auto rounded-lg border border-slate-200 bg-slate-950 p-3.5 font-mono text-[11px] leading-relaxed text-slate-200 dark:border-slate-800">
              {activeGateSnippet}
            </pre>
          </div>
        )}
      </div>

      {/* Per-Node Command Delivery ACK & Retry Table */}
      <AccessDeliveriesCard />

      {/* Simulated Invitee Self-Grant Preview Modal */}
      {previewInvite && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/70 p-4 backdrop-blur-sm">
          <div className="ops-card w-full max-w-md rounded-[10px] p-6">
            <div className="flex items-center justify-between border-b border-slate-200 pb-3 dark:border-slate-800">
              <div className="flex items-center gap-2">
                <KeyRound className="h-4 w-4 text-indigo-500 dark:text-cyan-400" />
                <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
                  受邀人自助放行页面（模拟预览）
                </h3>
              </div>
              <button onClick={() => setPreviewInvite(null)} className="text-slate-400 hover:text-slate-700 dark:hover:text-white">
                <X className="h-4 w-4" />
              </button>
            </div>

            <form onSubmit={handleConfirmPreviewInvite} className="mt-4 space-y-3 text-xs">
              <div className="rounded-lg bg-slate-100 p-3 dark:bg-slate-900">
                <div className="text-slate-500 dark:text-slate-400">
                  管理员已为您开放 <strong className="text-slate-900 dark:text-white">{previewInvite.nodeScope}</strong> 的{' '}
                  <strong className="uppercase text-sky-700 dark:text-cyan-300">{previewInvite.services.join(' / ')}</strong>{' '}
                  临时访问权限（有效期 {previewInvite.grantHours} 小时）。
                </div>
              </div>

              <div>
                <label className="mb-1 block text-slate-500 dark:text-slate-400">自动识别受邀人当前公网 IP（演示可改）</label>
                <input
                  value={previewIp}
                  onChange={(e) => setPreviewIp(e.target.value)}
                  className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs text-slate-900 outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-cyan-300"
                />
              </div>

              <div>
                <label className="mb-1 block text-slate-500 dark:text-slate-400">输入 6 位授权口令</label>
                <input
                  value={previewPasscode}
                  onChange={(e) => setPreviewPasscode(e.target.value)}
                  className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-sm tracking-[0.18em] text-slate-900 outline-none placeholder:font-sans placeholder:text-xs placeholder:tracking-normal dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                />
                {previewErr && <p className="mt-1 text-rose-500">{previewErr}</p>}
              </div>

              <div className="flex justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setPreviewInvite(null)}
                  className="rounded-lg border border-slate-300 px-4 py-2 text-xs text-slate-700 dark:border-slate-700 dark:text-slate-300"
                >
                  取消
                </button>
                <button type="submit" className="btn-primary rounded-lg px-4 py-2 text-xs font-semibold">
                  确认放行我的 IP
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
};

function formatRemaining(iso: string, nowMs: number): string {
  const diffMs = new Date(iso).getTime() - nowMs;
  if (diffMs <= 0) return '已过期';
  const mins = Math.floor(diffMs / 60000);
  const h = Math.floor(mins / 60);
  const m = mins % 60;
  return h > 0 ? `剩余 ${h}h ${m}m` : `剩余 ${m}m`;
}
