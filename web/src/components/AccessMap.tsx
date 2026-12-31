import { useState, useEffect, useMemo, useRef } from 'react';
import {
  Globe,
  Pause,
  Play,
  ArrowRight,
  Radio,
  ShieldAlert,
  ShieldCheck,
  Clock,
  ChevronLeft,
  ChevronRight,
  FileArchive,
} from 'lucide-react';
import type { ServerNode, ThemeMode } from '../types';
import { AccessHistoryModal } from './AccessHistoryModal';
import './access-map.css';

const cities: Record<string, [number, number]> = {
  广州: [113.26, 23.13],
  上海: [121.47, 31.23],
  深圳: [114.06, 22.54],
  香港: [114.17, 22.32],
  北京: [116.4, 39.9],
  成都: [104.06, 30.67],
  杭州: [120.15, 30.27],
  宁波: [121.55, 29.87],
  武汉: [114.3, 30.6],
  南京: [118.8, 32.06],
  西安: [108.94, 34.34],
  重庆: [106.55, 29.56],
  青岛: [120.38, 36.07],
  天津: [117.2, 39.08],
  石家庄: [114.51, 38.04],
  苏州: [120.58, 31.3],
  无锡: [120.31, 31.49],
  宿迁: [118.28, 33.96],
  嘉兴: [120.75, 30.75],
  温州: [120.7, 28.0],
  金华: [119.65, 29.08],
  绍兴: [120.58, 30.0],
  合肥: [117.23, 31.82],
  郑州: [113.62, 34.75],
  长沙: [112.94, 28.23],
  福州: [119.3, 26.08],
  厦门: [118.09, 24.48],
  泉州: [118.68, 24.87],
  南昌: [115.86, 28.68],
  济南: [117.12, 36.65],
  烟台: [121.45, 37.46],
  沈阳: [123.43, 41.8],
  大连: [121.61, 38.91],
  哈尔滨: [126.53, 45.8],
  长春: [125.32, 43.82],
  昆明: [102.83, 24.88],
  贵阳: [106.63, 26.65],
  南宁: [108.37, 22.82],
  海口: [110.2, 20.04],
  太原: [112.55, 37.87],
  呼和浩特: [111.75, 40.84],
  乌兰察布: [113.13, 41.0],
  张家口: [114.88, 40.82],
  廊坊: [116.7, 39.52],
  乌鲁木齐: [87.62, 43.83],
  兰州: [103.83, 36.06],
  银川: [106.23, 38.49],
  西宁: [101.78, 36.62],
  拉萨: [91.17, 29.65],
  佛山: [113.12, 23.02],
  东莞: [113.75, 23.02],
  珠海: [113.58, 22.27],
  惠州: [114.42, 23.11],
  河源: [114.7, 23.74],
  清远: [113.06, 23.68],
  绵阳: [104.68, 31.47],
  十堰: [110.8, 32.63],
  襄阳: [112.12, 32.01],
  台北: [121.56, 25.03],
  澳门: [113.54, 22.2],
  伦敦: [-0.12, 51.5],
  纽约: [-74, 40.7],
  新加坡: [103.8, 1.35],
  悉尼: [151.2, -33.87],
  旧金山: [-122.4, 37.77],
  洛杉矶: [-118.24, 34.05],
  东京: [139.69, 35.69],
  首尔: [126.98, 37.57],
  法兰克福: [8.68, 50.11],
  圣保罗: [-46.6, -23.55],
};

const domesticCities = new Set(
  '广州 上海 深圳 香港 北京 成都 杭州 宁波 武汉 南京 西安 重庆 青岛 天津 石家庄 苏州 无锡 宿迁 嘉兴 温州 金华 绍兴 合肥 郑州 长沙 福州 厦门 泉州 南昌 济南 烟台 沈阳 大连 哈尔滨 长春 昆明 贵阳 南宁 海口 太原 呼和浩特 乌兰察布 张家口 廊坊 乌鲁木齐 兰州 银川 西宁 拉萨 佛山 东莞 珠海 惠州 河源 清远 绵阳 十堰 襄阳 台北 澳门'.split(
    ' ',
  ),
);

export interface AccessFlowRecord {
  source: string;
  sourceLon?: number;
  sourceLat?: number;
  domestic?: boolean;
  target: string;
  ip: string;
  service: string;
  action: 'allow' | 'deny';
  count: number;
  uniqueIps?: number;
  lastSeenAt?: string;
}

const demoFlows: AccessFlowRecord[] = [
  { source: '旧金山', target: '广州', ip: '198.51.100.67', service: 'Git 444', action: 'deny', count: 1480, uniqueIps: 26, lastSeenAt: '2027-01-01 01:21:08' },
  { source: '纽约', target: '上海', ip: '198.51.100.26', service: 'SSH 拦截', action: 'deny', count: 326, uniqueIps: 9, lastSeenAt: '2027-01-01 01:19:42' },
  { source: '伦敦', target: '广州', ip: '192.0.2.18', service: 'HTTPS', action: 'allow', count: 84, uniqueIps: 3, lastSeenAt: '2027-01-01 01:16:15' },
  { source: '新加坡', target: '上海', ip: '203.0.113.7', service: 'HTTPS', action: 'allow', count: 42, uniqueIps: 2, lastSeenAt: '2027-01-01 01:12:03' },
  { source: '北京', target: '广州', ip: '192.0.2.29', service: 'Git', action: 'allow', count: 215, uniqueIps: 5, lastSeenAt: '2027-01-01 01:20:51' },
  { source: '成都', target: '上海', ip: '203.0.113.35', service: 'SSH 拦截', action: 'deny', count: 96, uniqueIps: 4, lastSeenAt: '2027-01-01 01:14:27' },
  { source: '西安', target: '香港', ip: '198.51.100.5', service: 'SSH', action: 'allow', count: 18, uniqueIps: 1, lastSeenAt: '2027-01-01 01:08:39' },
  { source: '武汉', target: '深圳', ip: '192.0.2.83', service: 'HTTPS', action: 'allow', count: 64, uniqueIps: 2, lastSeenAt: '2027-01-01 01:05:11' },
  { source: '青岛', target: '广州', ip: '203.0.113.21', service: '444 拦截', action: 'deny', count: 520, uniqueIps: 11, lastSeenAt: '2027-01-01 01:18:54' },
];

const domesticDemoFlows = demoFlows.filter((f) => domesticCities.has(f.source));

function formatHitCount(n: number): string {
  if (n >= 10000) return `${(n / 10000).toFixed(1)}w`;
  if (n >= 1000) return `${(n / 1000).toFixed(1)}k`;
  return String(n);
}

function formatShortTime(ts?: string): string {
  if (!ts) return '';
  const trimmed = ts.trim();
  // "2027-01-01 01:18:54" -> "01-01 01:18:54"
  if (trimmed.length >= 19 && trimmed[4] === '-') {
    return trimmed.slice(5, 19);
  }
  return trimmed;
}

interface AccessMapProps {
  nodes: ServerNode[];
  live: boolean;
  theme: ThemeMode;
  openHost: (id: number) => void;
  records?: AccessFlowRecord[];
}

export function AccessMap({ nodes, live, theme, openHost, records = [] }: AccessMapProps) {
  const isDark = theme === 'dark';
  const [manual, setCn] = useState<boolean | null>(null);
  const [actionFilter, setActionFilter] = useState<'all' | 'allow' | 'deny'>('all');
  const mixedPreview = new URLSearchParams(location.search).get('traffic') === 'mixed';
  const incoming = live ? records : mixedPreview ? demoFlows : domesticDemoFlows;
  const allDomestic =
    incoming.length > 0 &&
    incoming.every((r) => (typeof r.domestic === 'boolean' ? r.domestic : domesticCities.has(r.source)));
  const cn = manual ?? allDomestic;
  const [paused, setPaused] = useState(() => matchMedia('(prefers-reduced-motion: reduce)').matches);
  const [pick, setPick] = useState(-1);
  const [logPage, setLogPage] = useState(1);
  const [historyOpen, setHistoryOpen] = useState(false);
  const svg = useRef<SVGSVGElement>(null);
  const LOG_PAGE_SIZE = 6;

  useEffect(() => {
    if (paused) svg.current?.pauseAnimations();
    else svg.current?.unpauseAnimations();
  }, [paused, cn]);

  const groups = useMemo(() => {
    const map = new Map<string, ServerNode[]>();
    for (const n of nodes) {
      const city = Object.keys(cities).find((c) => n.region.includes(c) || n.name.includes(c)) || '广州';
      map.set(city, [...(map.get(city) || []), n]);
    }
    return map;
  }, [nodes]);

  const projectLonLat = (lon: number, lat: number): [number, number] => {
    return cn ? [(lon - 103) * 10 + 400, (54 - lat) * 11 + 10] : [((lon + 180) * 800) / 360, (86 - lat) * 2.75];
  };

  const projectCity = (name: string, fallbackLon?: number, fallbackLat?: number): [number, number] | null => {
    if (Object.prototype.hasOwnProperty.call(cities, name)) {
      const [lon, lat] = cities[name];
      return projectLonLat(lon, lat);
    }
    if (typeof fallbackLon === 'number' && typeof fallbackLat === 'number' && (fallbackLon !== 0 || fallbackLat !== 0)) {
      return projectLonLat(fallbackLon, fallbackLat);
    }
    return null;
  };

  const height = cn ? 560 : 400;
  const candidates = !live && manual === false ? demoFlows : incoming;

  // Automatic region aggregation: merge multiple hits from the same (source -> target, action) into ONE flow
  const routes = useMemo(() => {
    const merged = new Map<string, AccessFlowRecord>();
    for (const item of candidates) {
      if (actionFilter !== 'all' && item.action !== actionFilter) continue;
      const isDomSrc = typeof item.domestic === 'boolean' ? item.domestic : domesticCities.has(item.source);
      if (cn && (!isDomSrc || !domesticCities.has(item.target))) continue;
      if (!groups.has(item.target)) continue;
      if (!projectCity(item.source, item.sourceLon, item.sourceLat)) continue;

      const key = `${item.source}|${item.target}|${item.action}`;
      const existing = merged.get(key);
      if (existing) {
        existing.count += item.count || 1;
        existing.uniqueIps = (existing.uniqueIps || 1) + (item.uniqueIps || 1);
        if (item.lastSeenAt && (!existing.lastSeenAt || item.lastSeenAt > existing.lastSeenAt)) {
          existing.lastSeenAt = item.lastSeenAt;
          existing.ip = item.ip;
        }
      } else {
        merged.set(key, { ...item, count: Math.max(1, item.count || 1), uniqueIps: Math.max(1, item.uniqueIps || 1) });
      }
    }
    return [...merged.values()].sort((a, b) => b.count - a.count);
  }, [candidates, actionFilter, cn, groups]);

  const mapRoutes = useMemo(() => routes.slice(0, 16), [routes]);
  const totalLogPages = Math.max(1, Math.ceil(routes.length / LOG_PAGE_SIZE));
  const safeLogPage = Math.min(logPage, totalLogPages);
  const pagedRoutes = useMemo(() => {
    const start = (safeLogPage - 1) * LOG_PAGE_SIZE;
    return routes.slice(start, start + LOG_PAGE_SIZE);
  }, [routes, safeLogPage]);

  const visible = [...groups.keys()].filter((n) => {
    const pt = projectCity(n);
    if (!pt) return false;
    const [x, y] = pt;
    return x >= 0 && x <= 800 && y >= 0 && y <= height;
  });

  const denyTotal = routes.filter((r) => r.action === 'deny').reduce((acc, r) => acc + r.count, 0);

  return (
    <section className={'geo ' + (paused ? 'still' : '')}>
      <div className="geo-stage">
        <div className="geo-top">
          <h2>
            <Globe size={18} />
            访问分布
            {denyTotal > 0 && (
              <span className="geo-deny-pill">
                拦截 {formatHitCount(denyTotal)}
              </span>
            )}
          </h2>
          <div className="ht-tabs">
            {['世界', '中国'].map((name, i) => (
              <button
                key={name}
                aria-pressed={cn === !!i}
                onClick={() => {
                  setCn(!!i);
                  setPick(-1);
                  setLogPage(1);
                }}
              >
                {name}
              </button>
            ))}
          </div>
        </div>

        <svg
          ref={svg}
          viewBox={cn ? '110 15 610 470' : '30 18 740 345'}
          preserveAspectRatio="xMidYMid meet"
          className="geo-svg"
          role="img"
          aria-label="服务器城市与放行/拦截访问流量分布"
        >
          {/* Pre-mount both World & China base maps so switching viewBox + markers happens in the exact same paint frame */}
          <image
            href={isDark ? '/cn.svg' : '/cn-light.svg'}
            width="800"
            height="560"
            style={{ display: cn ? 'inline' : 'none' }}
          />
          <image
            href={isDark ? '/land.svg' : '/land-light.svg'}
            width="800"
            height="400"
            style={{ display: cn ? 'none' : 'inline' }}
          />
          <g key={cn ? 'cn-layer' : 'world-layer'}>
            {mapRoutes.map((flow, i) => {
              const srcPt = projectCity(flow.source, flow.sourceLon, flow.sourceLat);
              const dstPt = projectCity(flow.target);
              if (!srcPt || !dstPt) return null;
              const [x, y] = srcPt;
              const [a, b] = dstPt;
              const bend = Math.min(150, Math.hypot(a - x, b - y) * 0.34);
              const path =
                'M' +
                x +
                ' ' +
                y +
                ' Q' +
                ((x + a) / 2 + (y - b) * 0.25) +
                ' ' +
                Math.max(-55, (y + b) / 2 - bend) +
                ' ' +
                a +
                ' ' +
                b;

              const isDeny = flow.action === 'deny';
              const color = isDeny
                ? isDark
                  ? i === pick
                    ? '#fda4af'
                    : '#fb7185'
                  : i === pick
                    ? '#be123c'
                    : '#e11d48'
                : isDark
                  ? i === pick
                    ? '#ffe193'
                    : i % 2
                      ? '#54baff'
                      : '#44f3df'
                  : i === pick
                    ? '#d97706'
                    : i % 2
                      ? '#0284c7'
                      : '#0d9488';

              // Keep lines sleek & refined; express traffic volume via 1x-5x flow speed (default 1x, >=1000 hits -> 5x)
              const baseStroke = isDeny ? 1.35 : 1.25;
              const strokeWidth = i === pick ? baseStroke + 0.55 : baseStroke;
              const particleCount = flow.count >= 200 ? 3 : flow.count >= 20 ? 2 : 1;
              const speedMultiplier =
                flow.count <= 10 ? 1 : Math.min(5, 1 + (Math.log10(flow.count) - 1) * 2);
              const durSec = 4.5 / speedMultiplier;

              return (
                <g key={`${flow.source}-${flow.target}-${flow.action}-${i}`} opacity={pick === -1 || pick === i ? 1 : 0.22}>
                  <path
                    d={path}
                    stroke={color}
                    strokeWidth={strokeWidth}
                    className={isDeny ? 'geo-deny-path' : undefined}
                    opacity={isDeny ? undefined : isDark ? '.78' : '.88'}
                    fill="none"
                  />
                  {i === pick && (
                    <text
                      x={x}
                      y={y - 12}
                      textAnchor="middle"
                      fill={color}
                      fontSize="15"
                      fontWeight="600"
                      stroke={isDark ? '#091e36' : '#f8fbff'}
                      strokeWidth="4"
                      paintOrder="stroke"
                    >
                      {flow.source} ({isDeny ? '拦截' : '放行'} {formatHitCount(flow.count)} · {speedMultiplier.toFixed(1)}x)
                    </text>
                  )}
                  <circle cx={x} cy={y} r={isDeny ? 3 : 2.8} fill={color} />
                  <circle cx={x} cy={y} r={flow.count >= 100 ? 8 : 6.5} stroke={color} fill="none" opacity=".5" />

                  {/* Moving flow markers: red X for denied/blocked traffic, arrow for allowed traffic */}
                  {Array.from({ length: particleCount }).map((_, pIdx) => {
                    const beginOffset = -((pIdx + 0.3) * (durSec / particleCount) + i * 0.41);
                    return isDeny ? (
                      <g key={pIdx} className="geo-deny-mark">
                        <circle r="4.8" fill={isDark ? '#4c0519' : '#ffe4e6'} stroke={color} strokeWidth="1.1" />
                        <path
                          d="M-2.5 -2.5 L2.5 2.5 M2.5 -2.5 L-2.5 2.5"
                          stroke={color}
                          strokeWidth="1.5"
                          strokeLinecap="round"
                        />
                        <animateMotion
                          path={path}
                          dur={`${durSec.toFixed(2)}s`}
                          begin={`${beginOffset.toFixed(2)}s`}
                          repeatCount="indefinite"
                          rotate="0"
                        />
                      </g>
                    ) : (
                      <g key={pIdx} fill={color} className="geo-arrow">
                        <path d="M8 0L-6 -4L-3 0L-6 4Z" />
                        <animateMotion
                          path={path}
                          dur={`${durSec.toFixed(2)}s`}
                          begin={`${beginOffset.toFixed(2)}s`}
                          repeatCount="indefinite"
                          rotate="auto"
                        />
                      </g>
                    );
                  })}
                </g>
              );
            })}

            {visible.map((name, i) => {
              const pt = projectCity(name);
              if (!pt) return null;
              const [x, y] = pt;
              const offset: Record<string, number[]> = {
                广州: [-69, 22],
                深圳: [65, 4],
                香港: [5, 57],
                上海: [52, -30],
              };
              const [dx, dy] = offset[name] || [-34, -24];
              const list = groups.get(name)!;
              const hasWarn = list.some((n) => n.status !== 'online');
              const color = isDark ? (hasWarn ? '#ffc069' : '#59edff') : hasWarn ? '#d97706' : '#0284c7';
              const badgeBg = isDark ? '#092339' : '#ffffff';
              const badgeText = isDark ? color : hasWarn ? '#b45309' : '#0369a1';
              return (
                <g
                  key={name}
                  transform={'translate(' + x + ' ' + y + ')'}
                  className="geo-city"
                  onClick={() => openHost(list[0].id)}
                >
                  <title>{list.map((n) => n.name).join('、')}</title>
                  <circle r="14" fill={color} className="pulse" style={{ animationDelay: -i * 0.6 + 's' }} />
                  <circle r="4" fill={color} stroke="#fff" strokeWidth="1.5" />
                  <path d={'M0 0 L' + dx + ' ' + dy} stroke={color} opacity=".75" fill="none" />
                  <rect
                    x={dx - 31}
                    y={dy - 12}
                    width="62"
                    height="24"
                    fill={badgeBg}
                    rx="6"
                    stroke={color}
                    strokeOpacity={isDark ? '.55' : '.65'}
                  />
                  <text x={dx} y={dy + 5} fill={badgeText} textAnchor="middle" fontSize="14">
                    {name} {list.length}
                  </text>
                </g>
              );
            })}
          </g>
        </svg>

        <div className="geo-key">
          <span>● 主机城市 {visible.length}</span>
          <span>● 异常节点</span>
          <span className="geo-key-allow">➤ 放行（线粗=流量）</span>
          <span className="geo-key-deny">✕ 拒绝拦截（区域汇聚）</span>
          {!live && (
            <button onClick={() => setPaused(!paused)}>
              {paused ? <Play size={13} /> : <Pause size={13} />}
              {paused ? '播放' : '暂停'}
            </button>
          )}
        </div>
      </div>

      <div className="geo-log">
        <div className="geo-log-head">
          <h2>
            <Radio size={18} /> IP 访问记录
          </h2>
          <div className="geo-filter">
            {([
              { id: 'all', label: '全部' },
              { id: 'allow', label: '放行' },
              { id: 'deny', label: '拒绝' },
            ] as const).map((tab) => (
              <button
                key={tab.id}
                type="button"
                aria-pressed={actionFilter === tab.id}
                onClick={() => {
                  setActionFilter(tab.id);
                  setPick(-1);
                  setLogPage(1);
                }}
              >
                {tab.label}
              </button>
            ))}
          </div>
        </div>

        <div className="geo-log-list">
          {pagedRoutes.length ? (
            pagedRoutes.map((flow, idx) => {
              const globalIdx = (safeLogPage - 1) * LOG_PAGE_SIZE + idx;
              const isDeny = flow.action === 'deny';
              return (
                <button
                  key={`${flow.source}-${flow.target}-${flow.action}-${globalIdx}`}
                  className={isDeny ? 'geo-row-deny' : 'geo-row-allow'}
                  aria-pressed={pick === globalIdx}
                  onClick={() => setPick(pick === globalIdx ? -1 : globalIdx)}
                >
                  <span>
                    <div className="geo-row-ip">
                      {isDeny ? <ShieldAlert size={13} /> : <ShieldCheck size={13} />}
                      <b>{flow.ip}</b>
                      <em className={isDeny ? 'badge-deny' : 'badge-allow'}>
                        {isDeny ? '拒绝' : '放行'}
                      </em>
                    </div>
                    <small className="geo-row-meta">
                      <span>
                        {flow.service}
                        {flow.count > 1 ? ` · 汇聚 ${formatHitCount(flow.count)} 次` : ''}
                        {flow.uniqueIps && flow.uniqueIps > 1 ? ` (${flow.uniqueIps} IP)` : ''}
                      </span>
                      {flow.lastSeenAt && (
                        <span className="geo-row-time" title={`最后访问时间：${flow.lastSeenAt}`}>
                          <Clock size={10} />
                          {formatShortTime(flow.lastSeenAt)}
                        </span>
                      )}
                    </small>
                  </span>
                  <span className="geo-row-route">
                    {flow.source}
                    <ArrowRight size={13} />
                    {flow.target}
                  </span>
                </button>
              );
            })
          ) : (
            <p>暂无含来源区域及目标主机的访问或拦截记录</p>
          )}
        </div>

        <div className="geo-log-pager">
          <span className="geo-pager-info">
            共 {routes.length} 条 · {safeLogPage}/{totalLogPages} 页
          </span>
          <div className="geo-pager-actions">
            <button
              type="button"
              className="geo-pager-btn"
              disabled={safeLogPage <= 1}
              onClick={() => {
                setLogPage((p) => Math.max(1, p - 1));
                setPick(-1);
              }}
              title="上一页"
            >
              <ChevronLeft size={13} />
            </button>
            <button
              type="button"
              className="geo-pager-btn"
              disabled={safeLogPage >= totalLogPages}
              onClick={() => {
                setLogPage((p) => Math.min(totalLogPages, p + 1));
                setPick(-1);
              }}
              title="下一页"
            >
              <ChevronRight size={13} />
            </button>
            <button
              type="button"
              className="geo-archive-btn"
              onClick={() => setHistoryOpen(true)}
              title="查看完整分页历史并自动解压 Gzip 归档"
            >
              <FileArchive size={12} />
              历史归档
            </button>
          </div>
        </div>
      </div>

      <AccessHistoryModal open={historyOpen} live={live} onClose={() => setHistoryOpen(false)} />
    </section>
  );
}
