import { useState, useEffect } from 'react';
import {
  AlertTriangle,
  ArrowUpRight,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  ChevronUp,
  Clock,
  DatabaseBackup,
  Globe,
  HardDrive,
  KeyRound,
  Lock,
  Server,
  ShieldCheck,
  Terminal,
  X,
} from 'lucide-react';
import { AccessFlowRecord, AccessMap } from '../components/AccessMap';
import { EChartBox } from '../components/EChartBox';
import { fetchOverviewAccessFlows } from '../lib/apiClient';
import type { DNSChangeItem, ManagedDomainItem } from '../lib/dnsEngine';
import type { AccessGrant, AlertEvent, BackupJob, NavKey, ServerNode, ThemeMode } from '../types';

interface OverviewPageProps {
  nodes: ServerNode[];
  backups: BackupJob[];
  alerts: AlertEvent[];
  grants: AccessGrant[];
  domains: ManagedDomainItem[];
  dnsChanges: DNSChangeItem[];
  live: boolean;
  theme: ThemeMode;
  onNavigate: (tab: NavKey) => void;
  onResolveEvent: (id: number) => void;
  openHost: (id: number) => void;
}

type Sample = { time: number; cpu: number; mem: number };

const isOnline = (n: ServerNode) => n.status === 'online' || n.status === 'warning';

function average(group: ServerNode[], key: 'cpuUsage' | 'memUsage') {
  return group.reduce((sum, n) => sum + n[key], 0) / Math.max(1, group.length);
}

function seriesForPreview(period: number, cpu: number, mem: number): Sample[] {
  return Array.from({ length: 73 }, (_, i) => {
    const line = (k: number) => {
      const t = i + period * 32 + k * 8;
      return (
        (k ? 28 : 56) +
        (k ? 6 : 3) * Math.sin(t * 0.26) +
        Math.sin(t * 0.65) * 2 +
        Math.cos(t * 1.8) * 1.5 +
        18 * Math.exp(-(((i - 42 - period * 3) / 3) ** 2)) +
        8 * Math.exp(-(((i - 23) / 2) ** 2))
      );
    };
    return { time: i, cpu: i === 72 ? cpu : line(1), mem: i === 72 ? mem : line(0) };
  });
}

function Trend({ nodes, theme, live }: Pick<OverviewPageProps, 'nodes' | 'theme' | 'live'>) {
  const [period, setPeriod] = useState(1);
  const [samples, setSamples] = useState<Sample[]>([]);
  const group = nodes.filter(isOnline);
  const cpu = average(group, 'cpuUsage');
  const mem = average(group, 'memUsage');

  useEffect(() => {
    if (live && group.length) {
      setSamples((prev) => [...prev.slice(-239), { time: Date.now(), cpu, mem }]);
    }
  }, [nodes, live]);

  const series = live ? samples : seriesForPreview(period, cpu, mem);
  const dark = theme === 'dark';
  const colors = dark ? ['#45d9f8', '#9d92ff'] : ['#0284c7', '#6366f1'];

  const ticks = series.map(({ time }) => {
    if (live) return new Date(time).toLocaleTimeString('zh-CN', { hour12: false });
    if (!period) return time === 72 ? '现在' : Math.round(((72 - time) * 5) / 6) + ' 分钟前';
    const minutes = time * (period === 1 ? 20 : 140);
    return (
      (period === 2 ? '第' + (1 + Math.floor(minutes / 1440)) + '天 ' : '') +
      String(Math.floor(minutes / 60) % 24).padStart(2, '0') +
      ':' +
      String(minutes % 60).padStart(2, '0')
    );
  });

  const names = ['CPU', '内存'];

  return (
    <section className="ops-card ht-panel">
      <div className="ht-line">
        <h2>资源使用趋势</h2>
        {live ? (
          <small>本次会话采样</small>
        ) : (
          <div className="ht-tabs">
            {['1 小时', '24 小时', '7 天'].map((t, i) => (
              <button key={t} aria-pressed={i === period} onClick={() => setPeriod(i)}>
                {t}
              </button>
            ))}
          </div>
        )}
      </div>
      <div className="ht-legend">
        {names.map((n, i) => (
          <span key={n}>
            <i style={{ background: colors[i] }} />
            {n} <b>{group.length ? (i ? mem : cpu).toFixed(1) + '%' : '—'}</b>
          </span>
        ))}
      </div>
      {series.length < 2 || !group.length ? (
        <p className="ht-empty">等待主机上报更多采样数据</p>
      ) : (
        <EChartBox
          height={180}
          option={{
            animationDuration: 350,
            color: colors,
            grid: { left: 40, right: 20, top: 12, bottom: 26 },
            tooltip: {
              trigger: 'axis',
              backgroundColor: dark ? '#0F172A' : '#FFFFFF',
              borderColor: dark ? '#334155' : '#CBD5E1',
              textStyle: { color: dark ? '#F1F5F9' : '#0F172A', fontSize: 12 },
              valueFormatter: (v: unknown) => (typeof v === 'number' ? v.toFixed(1) + '%' : String(v)),
            },
            xAxis: {
              type: 'category',
              boundaryGap: false,
              data: ticks,
              axisTick: { show: false },
              axisLine: { show: false },
              axisLabel: { color: dark ? '#96aac4' : '#64748b', hideOverlap: true, fontSize: 11, interval: live ? 'auto' : 11 },
            },
            yAxis: {
              type: 'value',
              max: 100,
              interval: 25,
              axisLabel: { formatter: '{value}%', color: dark ? '#96aac4' : '#64748b', fontSize: 11 },
              splitLine: { lineStyle: { type: 'dashed', color: dark ? '#233247' : '#dde6f1' } },
            },
            series: names.map((name, i) => ({
              name,
              type: 'line',
              showSymbol: false,
              smooth: 0.38,
              data: series.map((s) => (i ? s.mem : s.cpu)),
              areaStyle: {
                color: {
                  type: 'linear',
                  x: 0,
                  y: 0,
                  x2: 0,
                  y2: 1,
                  colorStops: [
                    { offset: 0, color: colors[i] + '55' },
                    { offset: 1, color: colors[i] + '01' },
                  ],
                },
              },
            })),
          }}
        />
      )}
    </section>
  );
}

export function OverviewPage({
  theme,
  live,
  nodes,
  grants,
  backups,
  alerts,
  domains,
  dnsChanges,
  onNavigate,
  onResolveEvent,
  openHost,
}: OverviewPageProps) {
  const [showArchGuide, setShowArchGuide] = useState(false);
  const [event, setEvent] = useState<number>();
  const [network, setNetwork] = useState(false);
  const [now, setNow] = useState(Date.now);
  const [accessFlows, setAccessFlows] = useState<AccessFlowRecord[]>([]);

  useEffect(() => {
    if (!live) {
      setAccessFlows([]);
      return;
    }
    let cancelled = false;
    const loadFlows = () => {
      fetchOverviewAccessFlows()
        .then((rows) => {
          if (!cancelled) {
            setAccessFlows(
              (rows || []).map((r) => ({
                source: r.source,
                sourceLon: r.source_lon,
                sourceLat: r.source_lat,
                domestic: r.domestic,
                target: r.target,
                ip: r.ip,
                service: r.service,
                action: r.action,
                count: r.count,
                uniqueIps: r.unique_ips,
                lastSeenAt: r.last_seen_at,
              })),
            );
          }
        })
        .catch(() => {});
    };
    loadFlows();
    const t = setInterval(loadFlows, 20000);
    return () => {
      cancelled = true;
      clearInterval(t);
    };
  }, [live]);

  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), 30000);
    const esc = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setEvent(undefined);
    };
    window.addEventListener('keydown', esc);
    return () => {
      clearInterval(timer);
      window.removeEventListener('keydown', esc);
    };
  }, []);

  const onlineNodes = nodes.filter(isOnline);
  const online = onlineNodes.length;
  const avgCpu = average(onlineNodes, 'cpuUsage');
  const avgMem = average(onlineNodes, 'memUsage');

  const firing = alerts.filter((a) => a.status === 'firing').sort((a, b) => a.severity.localeCompare(b.severity));
  const p1Count = firing.filter((a) => a.severity === 'P1').length;
  const p2Count = firing.filter((a) => a.severity === 'P2').length;
  const selected = firing.find((a) => a.id === event);

  const activeGrants = grants.filter((g) => g.status === 'active' && (!g.expiresAt || Date.parse(g.expiresAt) > now));
  const dynamicGrantCount = activeGrants.filter((g) => g.grantType === 'dynamic').length;
  const fixedGrantCount = activeGrants.length - dynamicGrantCount;

  const healthyBackups = backups.filter((b) => b.lastStatus === 'healthy').length;
  const abnormalBackups = backups.length - healthyBackups;

  const expiringTlsCount = domains.filter((d) => d.tlsStatus === 'expiring' || d.tlsStatus === 'expired').length;
  const unackDnsChanges = dnsChanges.filter((c) => !c.acknowledged).length;

  const sorted = [...nodes].sort((a, b) => b.diskUsage - a.diskUsage);

  const formatRemain = (expiresAt: string | null) => {
    if (!expiresAt) return '永久放行';
    const diffMin = Math.max(0, Math.round((Date.parse(expiresAt) - now) / 60000));
    if (diffMin >= 60) return `剩余 ${Math.floor(diffMin / 60)}h ${diffMin % 60}m`;
    return `剩余 ${diffMin}m`;
  };

  return (
    <div className="ht-overview">
      {/* 1. Top KPI Strip (High-density with sub-context) */}
      <section className="ht-hero">
        <button className="ht-online" onClick={() => onNavigate('nodes')}>
          <span>
            <Server />
            在线主机
          </span>
          <strong>
            {online} <small>/ {nodes.length}</small>
          </strong>
          <em className={online !== nodes.length ? 'caution' : ''}>
            {!nodes.length ? '等待接入' : online === nodes.length ? '全部在线' : nodes.length - online + ' 台未在线'}
          </em>
          <i className="ht-sub not-italic">
            {online ? `均载 CPU ${avgCpu.toFixed(1)}% · 内存 ${avgMem.toFixed(1)}%` : '暂无在线采样'}
          </i>
        </button>
        <div className="ht-stats">
          <button onClick={() => onNavigate('alerts')}>
            <span>
              <AlertTriangle />
              待处理告警
            </span>
            <b className={firing.length ? 'danger' : ''}>{firing.length}</b>
            <i className="ht-sub not-italic">P1 严重 {p1Count} · P2 预警 {p2Count}</i>
          </button>
          <button onClick={() => onNavigate('backups')}>
            <span>
              <DatabaseBackup />
              健康备份
            </span>
            <b>
              {healthyBackups} <small>/ {backups.length}</small>
            </b>
            <i className="ht-sub not-italic">
              {abnormalBackups > 0 ? `${abnormalBackups} 项体积/状态异常` : 'SHA-256 与体积巡检正常'}
            </i>
          </button>
          <button onClick={() => onNavigate('access')}>
            <span>
              <KeyRound />
              有效授权
            </span>
            <b>{activeGrants.length}</b>
            <i className="ht-sub not-italic">
              动态宽带 {dynamicGrantCount} · 固定白名单 {fixedGrantCount}
            </i>
          </button>
          <button onClick={() => onNavigate('domains')}>
            <span>
              <Globe />
              托管域名
            </span>
            <b>{domains.length}</b>
            <i className="ht-sub not-italic">
              证书预警 {expiringTlsCount} · 未确认变更 {unackDnsChanges}
            </i>
          </button>
        </div>
      </section>

      {/* 2. Compact World / China Access Map & IP Log (Aggregated Allow + Deny Flows) */}
      <AccessMap nodes={nodes} live={live} theme={theme} openHost={openHost} records={accessFlows} />

      {/* 3. Trend + Pending Alerts */}
      <div className="ht-grid">
        <Trend nodes={nodes} theme={theme} live={live} />
        <section className="ops-card ht-panel ht-events">
          <div className="ht-line">
            <h2>
              待处理告警 <i>{firing.length}</i>
            </h2>
            <button onClick={() => onNavigate('alerts')}>
              全部告警 <ArrowUpRight />
            </button>
          </div>
          {!firing.length && (
            <div className="ht-empty">
              <CheckCircle2 /> 暂无待处理告警
            </div>
          )}
          {firing.slice(0, 3).map((e) => (
            <button key={e.id} className={'ht-event ' + e.severity} onClick={() => setEvent(e.id)}>
              <i>
                {e.category === 'backup' ? (
                  <DatabaseBackup />
                ) : e.category === 'resource' ? (
                  <HardDrive />
                ) : (
                  <AlertTriangle />
                )}
              </i>
              <div>
                <strong>
                  <span>
                    {live
                      ? e.title
                      : e.title.replace('备份体积异常骤降 (-61.4%)：门户网站上传附件目录', '门户附件备份体积骤降')}
                  </span>
                  <b>{e.severity}</b>
                </strong>
                <p>{live ? e.detail : e.detail.split(/[，。]/).slice(0, 2).join('，')}</p>
                <small>
                  {e.nodeName}　·　{e.firedAt}
                </small>
              </div>
              <ChevronRight />
            </button>
          ))}
        </section>
      </div>

      {/* 4. Dense Security & Operations Pulse Strip (Access / Backups / Domains) */}
      <div className="grid grid-cols-1 gap-3.5 lg:grid-cols-3">
        {/* 4.1 Active Access Grants */}
        <section className="ops-card rounded-[10px] p-4">
          <div className="flex items-center justify-between border-b border-slate-200/80 pb-2.5 dark:border-slate-800/80">
            <div className="flex items-center gap-2 text-[13px] font-semibold text-slate-900 dark:text-white">
              <ShieldCheck className="h-4 w-4 text-sky-500 dark:text-cyan-400" />
              零信任门禁放行
              <span className="rounded-full bg-emerald-500/15 px-2 py-0.5 font-mono text-[10px] text-emerald-700 dark:text-emerald-300">
                {activeGrants.length} 生效
              </span>
            </div>
            <button
              onClick={() => onNavigate('access')}
              className="inline-flex items-center gap-0.5 text-xs text-slate-500 hover:text-sky-600 dark:text-slate-400 dark:hover:text-cyan-300"
            >
              管理 <ArrowUpRight className="h-3.5 w-3.5" />
            </button>
          </div>
          <div className="mt-2.5 space-y-2">
            {activeGrants.length === 0 ? (
              <p className="py-4 text-center text-xs text-slate-400">暂无生效中的放行规则</p>
            ) : (
              activeGrants.slice(0, 3).map((g) => (
                <div
                  key={g.id}
                  className="flex items-center justify-between gap-2 rounded-lg bg-slate-50/90 px-3 py-2 text-xs dark:bg-slate-900/65"
                >
                  <div className="min-w-0">
                    <div className="flex items-center gap-1.5">
                      <span className="truncate font-medium text-slate-800 dark:text-slate-200">{g.ownerLabel}</span>
                      <span className="rounded bg-sky-500/10 px-1.5 py-0.5 font-mono text-[10px] text-sky-700 dark:text-cyan-300">
                        {g.ipAddress}
                      </span>
                    </div>
                    <div className="mt-0.5 flex items-center gap-1.5 text-[11px] text-slate-500 dark:text-slate-400">
                      <span className="uppercase">{g.services.join(' / ')}</span>
                      <span>·</span>
                      <span className="truncate">{g.nodeScope}</span>
                    </div>
                  </div>
                  <span className="inline-flex shrink-0 items-center gap-1 text-[11px] text-slate-500 dark:text-slate-400">
                    <Clock className="h-3 w-3" />
                    {formatRemain(g.expiresAt)}
                  </span>
                </div>
              ))
            )}
          </div>
        </section>

        {/* 4.2 Anti-Ransomware Backup Health */}
        <section className="ops-card rounded-[10px] p-4">
          <div className="flex items-center justify-between border-b border-slate-200/80 pb-2.5 dark:border-slate-800/80">
            <div className="flex items-center gap-2 text-[13px] font-semibold text-slate-900 dark:text-white">
              <DatabaseBackup className="h-4 w-4 text-indigo-500 dark:text-indigo-400" />
              对象存储只写备份巡检
              {abnormalBackups > 0 && (
                <span className="rounded-full bg-rose-500/15 px-2 py-0.5 font-mono text-[10px] text-rose-600 dark:text-rose-300">
                  {abnormalBackups} 异常
                </span>
              )}
            </div>
            <button
              onClick={() => onNavigate('backups')}
              className="inline-flex items-center gap-0.5 text-xs text-slate-500 hover:text-sky-600 dark:text-slate-400 dark:hover:text-cyan-300"
            >
              详情 <ArrowUpRight className="h-3.5 w-3.5" />
            </button>
          </div>
          <div className="mt-2.5 space-y-2">
            {backups.length === 0 ? (
              <p className="py-4 text-center text-xs text-slate-400">暂无配置备份任务</p>
            ) : (
              backups.slice(0, 3).map((b) => {
                const isOk = b.lastStatus === 'healthy';
                return (
                  <div
                    key={b.id}
                    className="flex items-center justify-between gap-2 rounded-lg bg-slate-50/90 px-3 py-2 text-xs dark:bg-slate-900/65"
                  >
                    <div className="min-w-0">
                      <div className="flex items-center gap-1.5">
                        <span
                          className={`h-2 w-2 shrink-0 rounded-full ${isOk ? 'bg-emerald-500' : 'bg-rose-500'}`}
                        />
                        <span className="truncate font-medium text-slate-800 dark:text-slate-200">{b.shortName || b.name}</span>
                      </div>
                      <div className="mt-0.5 truncate text-[11px] text-slate-500 dark:text-slate-400">
                        {b.nodeName} · {b.lastRunAt}
                      </div>
                    </div>
                    <div className="shrink-0 text-right">
                      <div className="font-mono text-[11px] font-semibold text-slate-800 dark:text-slate-200">
                        {b.lastSizeMB.toFixed(1)} MB
                      </div>
                      <div
                        className={`font-mono text-[10px] ${
                          isOk ? 'text-emerald-600 dark:text-emerald-400' : 'text-rose-600 dark:text-rose-400'
                        }`}
                      >
                        {isOk ? '归档正常' : `${b.sizeDeltaPct}% 异常`}
                      </div>
                    </div>
                  </div>
                );
              })
            )}
          </div>
        </section>

        {/* 4.3 Domains, TLS & DNS Changes */}
        <section className="ops-card rounded-[10px] p-4">
          <div className="flex items-center justify-between border-b border-slate-200/80 pb-2.5 dark:border-slate-800/80">
            <div className="flex items-center gap-2 text-[13px] font-semibold text-slate-900 dark:text-white">
              <Globe className="h-4 w-4 text-emerald-500 dark:text-emerald-400" />
              域名与证书到期监控
              {unackDnsChanges > 0 && (
                <span className="rounded-full bg-amber-500/15 px-2 py-0.5 font-mono text-[10px] text-amber-700 dark:text-amber-300">
                  {unackDnsChanges} 变更
                </span>
              )}
            </div>
            <button
              onClick={() => onNavigate('domains')}
              className="inline-flex items-center gap-0.5 text-xs text-slate-500 hover:text-sky-600 dark:text-slate-400 dark:hover:text-cyan-300"
            >
              管理 <ArrowUpRight className="h-3.5 w-3.5" />
            </button>
          </div>
          <div className="mt-2.5 space-y-2">
            {domains.length === 0 ? (
              <p className="py-4 text-center text-xs text-slate-400">暂无接入托管域名</p>
            ) : (
              domains.slice(0, 3).map((d) => {
                const tlsWarn = d.tlsStatus === 'expiring' || d.tlsStatus === 'expired';
                return (
                  <div
                    key={d.id}
                    className="flex items-center justify-between gap-2 rounded-lg bg-slate-50/90 px-3 py-2 text-xs dark:bg-slate-900/65"
                  >
                    <div className="min-w-0">
                      <div className="truncate font-mono font-medium text-slate-800 dark:text-slate-200">
                        {d.domainName}
                      </div>
                      <div className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
                        {d.provider.toUpperCase()} · {d.records.length} 条解析记录
                      </div>
                    </div>
                    <div className="shrink-0 text-right">
                      <span
                        className={`inline-block rounded-full px-2 py-0.5 font-mono text-[10px] font-medium ${
                          tlsWarn
                            ? 'bg-amber-500/15 text-amber-700 dark:text-amber-300'
                            : 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300'
                        }`}
                      >
                        {d.tlsDaysLeft !== null ? `TLS ${d.tlsDaysLeft}天` : '待探测'}
                      </span>
                    </div>
                  </div>
                );
              })
            )}
          </div>
        </section>
      </div>

      {/* 5. Enriched Host Status Table */}
      <section className="ops-card ht-panel">
        <div className="ht-line">
          <h2>
            主机状态 <small>{nodes.length} 台</small>
          </h2>
          <div className="flex items-center gap-4">
            <button onClick={() => setNetwork(!network)}>{network ? '资源用量' : '网络吞吐'}</button>
            <button onClick={() => onNavigate('nodes')}>
              查看全部 <ArrowUpRight />
            </button>
          </div>
        </div>
        <div className="ht-table">
          <table>
            <thead>
              <tr>
                <th>主机名称</th>
                <th>公网 IP · 地域</th>
                <th>运行状态</th>
                {network ? (
                  <>
                    <th>入站 KB/s</th>
                    <th>出站 KB/s</th>
                    <th className="ht-memory">Load1</th>
                  </>
                ) : (
                  <>
                    <th>CPU</th>
                    <th className="ht-memory">内存</th>
                    <th>磁盘</th>
                  </>
                )}
                <th className="ht-memory">暴露面</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {sorted.map((n) => {
                const pubCount = n.services.filter((s) => s.exposure === 'public').length;
                const resCount = n.services.filter((s) => s.exposure === 'restricted').length;
                return (
                  <tr key={n.id} onClick={() => openHost(n.id)}>
                    <td>
                      <button>
                        <Server />
                        <span>{n.name}</span>
                        <span className="ml-1 hidden rounded bg-slate-200/70 px-1.5 py-0.5 text-[10px] text-slate-600 dark:bg-slate-800 dark:text-slate-300 sm:inline">
                          {n.provider}
                        </span>
                      </button>
                    </td>
                    <td>
                      <span className="font-mono text-xs">{n.publicIp}</span>
                      <span className="ml-1.5 text-xs text-slate-400">{n.region}</span>
                    </td>
                    <td className={isOnline(n) ? 'ht-ok' : ''}>
                      ●　{isOnline(n) ? '在线' : n.status === 'pending' ? '待接入' : '离线'}
                    </td>
                    {network ? (
                      <>
                        <td className="font-mono">{n.netInKBps}</td>
                        <td className="font-mono">{n.netOutKBps}</td>
                        <td className="ht-memory font-mono">{n.load1.toFixed(2)}</td>
                      </>
                    ) : (
                      [n.cpuUsage, n.memUsage, n.diskUsage].map((v, i) => (
                        <td key={i} className={i === 1 ? 'ht-memory' : ''}>
                          {isOnline(n) ? (
                            <>
                              <span className="ht-bar">
                                <i
                                  style={{
                                    width: Math.min(100, v) + '%',
                                    background: v >= 80 ? '#ffb554' : ['#30bfef', '#9688fb', '#38c8a4'][i],
                                  }}
                                />
                              </span>
                              {v.toFixed(1)}%
                            </>
                          ) : (
                            '—'
                          )}
                        </td>
                      ))
                    )}
                    <td className="ht-memory text-xs text-slate-500 dark:text-slate-400">
                      公网 {pubCount} · 门禁 {resCount}
                    </td>
                    <td>
                      <ChevronRight />
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
          {!nodes.length && <p className="ht-empty">暂无主机，请先前往主机页接入节点。</p>}
        </div>
      </section>

      {/* Alert Detail Dialog */}
      {selected && (
        <div
          className="fixed inset-0 z-50 grid place-items-center bg-slate-950/60 p-4 backdrop-blur-sm"
          onClick={() => setEvent(undefined)}
        >
          <section
            role="dialog"
            aria-label="告警详情"
            className="ops-card ht-panel w-full max-w-lg rounded-[10px]"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="ht-line">
              <h2>{selected.severity} · 告警详情</h2>
              <button autoFocus aria-label="关闭" onClick={() => setEvent(undefined)}>
                <X />
              </button>
            </div>
            <h3 className="mt-5 text-sm font-semibold text-slate-900 dark:text-white">{selected.title}</h3>
            <p className="my-3 text-xs leading-relaxed text-slate-600 dark:text-slate-300">{selected.detail}</p>
            <small className="block text-xs text-slate-500">
              {selected.nodeName} · {selected.firedAt}
            </small>
            <button
              className="btn-primary mt-5 inline-flex items-center justify-center rounded-lg px-4 py-2 text-xs font-semibold"
              onClick={() => {
                onResolveEvent(selected.id);
                setEvent(undefined);
              }}
            >
              标记已处理
            </button>
          </section>
        </div>
      )}

      {/* 6. Collapsible Security Architecture Reference */}
      <div className="ops-card rounded-[10px]">
        <button
          onClick={() => setShowArchGuide((v) => !v)}
          className="flex w-full items-center justify-between gap-2 px-4 py-3 text-left md:px-5"
        >
          <div className="flex items-center gap-2">
            <Lock className="h-4 w-4 text-sky-500 dark:text-cyan-400" />
            <span className="text-xs font-semibold text-slate-800 dark:text-slate-200 md:text-sm">
              混部署边界隔离与防勒索架构说明
            </span>
          </div>
          <span className="inline-flex items-center gap-1 text-xs text-slate-500 dark:text-slate-400">
            {showArchGuide ? '收起' : '展开查看'}
            {showArchGuide ? <ChevronUp className="h-4 w-4" /> : <ChevronDown className="h-4 w-4" />}
          </span>
        </button>

        {showArchGuide && (
          <div className="grid grid-cols-1 gap-3 border-t border-slate-200 p-4 dark:border-slate-800 sm:grid-cols-2 lg:grid-cols-4 md:p-5">
            <div className="rounded-lg bg-slate-50 p-3.5 dark:bg-slate-900/60">
              <div className="flex items-center gap-2 text-xs font-semibold text-emerald-700 dark:text-emerald-300">
                <Globe className="h-4 w-4" /> 官网 / 门户网站
              </div>
              <p className="mt-1.5 text-xs leading-relaxed text-slate-600 dark:text-slate-400">
                80/443 公网直通，独立域名反代，不受内部服务拦截影响。
              </p>
            </div>
            <div className="rounded-lg bg-slate-50 p-3.5 dark:bg-slate-900/60">
              <div className="flex items-center gap-2 text-xs font-semibold text-sky-700 dark:text-cyan-300">
                <ShieldCheck className="h-4 w-4" /> Git / Jenkins 隐身
              </div>
              <p className="mt-1.5 text-xs leading-relaxed text-slate-600 dark:text-slate-400">
                Nginx auth_request 联动本机 Agent，未授权 IP 返回 444 直接断连。
              </p>
            </div>
            <div className="rounded-lg bg-slate-50 p-3.5 dark:bg-slate-900/60">
              <div className="flex items-center gap-2 text-xs font-semibold text-indigo-700 dark:text-indigo-300">
                <Terminal className="h-4 w-4" /> SSH 双轨白名单
              </div>
              <p className="mt-1.5 text-xs leading-relaxed text-slate-600 dark:text-slate-400">
                公网默认 DROP；永久放行 Jenkins，人员动态放行并到期自动回收。
              </p>
            </div>
            <div className="rounded-lg bg-slate-50 p-3.5 dark:bg-slate-900/60">
              <div className="flex items-center gap-2 text-xs font-semibold text-amber-700 dark:text-amber-300">
                <KeyRound className="h-4 w-4" /> 对象存储只写备份
              </div>
              <p className="mt-1.5 text-xs leading-relaxed text-slate-600 dark:text-slate-400">
                每日凌晨本地压缩（.tar.gz）并计算 SHA-256 经 HTTPS 上传 COS/S3；主机仅存 PutObject 密钥，需在云端开启版本控制与 WORM 防范同名覆盖。
              </p>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
