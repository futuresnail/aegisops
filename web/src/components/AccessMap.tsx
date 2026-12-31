import { useState, useEffect, useRef } from 'react';
import { Globe, Pause, Play, ArrowRight, Radio } from 'lucide-react';
import type { ServerNode, ThemeMode } from '../types';
import './access-map.css';

const cities: Record<string, number[]> = {
  广州: [113.26, 23.13],
  上海: [121.47, 31.23],
  深圳: [114.06, 22.54],
  香港: [114.17, 22.32],
  北京: [116.4, 39.9],
  成都: [104.06, 30.67],
  杭州: [120.15, 30.27],
  武汉: [114.3, 30.6],
  南京: [118.8, 32.06],
  西安: [108.94, 34.34],
  重庆: [106.55, 29.56],
  青岛: [120.38, 36.07],
  伦敦: [-0.12, 51.5],
  纽约: [-74, 40.7],
  新加坡: [103.8, 1.35],
  悉尼: [151.2, -33.87],
  旧金山: [-122.4, 37.77],
  圣保罗: [-46.6, -23.55],
};

const domesticCities = new Set('广州 上海 深圳 香港 北京 成都 杭州 武汉 南京 西安 重庆 青岛'.split(' '));

export type AccessRoute = [source: string, target: string, ip: string, service: string];

const demo: AccessRoute[] = [
  ['伦敦', '广州', '192.0.2.18', 'HTTPS'],
  ['纽约', '上海', '198.51.100.26', 'SSH'],
  ['悉尼', '香港', '203.0.113.42', 'HTTPS'],
  ['旧金山', '深圳', '192.0.2.67', 'Git'],
  ['圣保罗', '广州', '198.51.100.91', 'HTTPS'],
  ['新加坡', '上海', '203.0.113.7', 'HTTPS'],
  ['北京', '广州', '192.0.2.29', 'HTTPS'],
  ['成都', '上海', '203.0.113.35', 'Git'],
  ['西安', '香港', '198.51.100.5', 'SSH'],
  ['武汉', '深圳', '192.0.2.83', 'HTTPS'],
  ['青岛', '广州', '203.0.113.21', 'HTTPS'],
  ['重庆', '上海', '198.51.100.65', 'HTTPS'],
];

const domesticDemo = demo.filter(([src]) => domesticCities.has(src));

interface AccessMapProps {
  nodes: ServerNode[];
  live: boolean;
  theme: ThemeMode;
  openHost: (id: number) => void;
  records?: AccessRoute[];
}

export function AccessMap({ nodes, live, theme, openHost, records = [] }: AccessMapProps) {
  const isDark = theme === 'dark';
  const [manual, setCn] = useState<boolean | null>(null);
  const mixedPreview = new URLSearchParams(location.search).get('traffic') === 'mixed';
  const incoming = live ? records : mixedPreview ? demo : domesticDemo;
  const allDomestic = incoming.length > 0 && incoming.every(([src]) => domesticCities.has(src));
  const cn = manual ?? allDomestic;
  const [paused, setPaused] = useState(() => matchMedia('(prefers-reduced-motion: reduce)').matches);
  const [pick, setPick] = useState(-1);
  const svg = useRef<SVGSVGElement>(null);

  useEffect(() => {
    if (paused) svg.current?.pauseAnimations();
    else svg.current?.unpauseAnimations();
  }, [paused, cn]);

  const groups = new Map<string, ServerNode[]>();
  for (const n of nodes) {
    const city = Object.keys(cities).find((c) => n.region.includes(c));
    if (city) groups.set(city, [...(groups.get(city) || []), n]);
  }

  const project = (name: string) => {
    const [x, y] = cities[name];
    return cn ? [(x - 103) * 10 + 400, (54 - y) * 11 + 10] : [((x + 180) * 800) / 360, (86 - y) * 2.75];
  };

  const height = cn ? 560 : 400;
  const candidates = !live && manual === false ? demo : incoming;
  const routes = candidates
    .filter(
      ([src, dest]) =>
        Object.prototype.hasOwnProperty.call(cities, src) &&
        groups.has(dest) &&
        (!cn || (domesticCities.has(src) && domesticCities.has(dest))),
    )
    .slice(0, 6);

  const visible = [...groups.keys()].filter((n) => {
    const [x, y] = project(n);
    return x >= 0 && x <= 800 && y >= 0 && y <= height;
  });

  return (
    <section className={'geo ' + (paused ? 'still' : '')}>
      <div className="geo-stage">
        <div className="geo-top">
          <h2>
            <Globe size={18} />
            访问分布
          </h2>
          <div className="ht-tabs">
            {['世界', '中国'].map((name, i) => (
              <button
                key={name}
                aria-pressed={cn === !!i}
                onClick={() => {
                  setCn(!!i);
                  setPick(-1);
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
          aria-label="服务器城市和访问方向"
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
            {routes.map(([src, dest], i) => {
            const [x, y] = project(src);
            const [a, b] = project(dest);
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
            const color = isDark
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
            return (
              <g key={src + i} opacity={pick === -1 || pick === i ? 1 : 0.25}>
                <path d={path} stroke={color} strokeWidth={i === pick ? 2.2 : 1.4} opacity={isDark ? '.78' : '.85'} fill="none" />
                {i === pick && (
                  <text
                    x={x}
                    y={y - 12}
                    textAnchor="middle"
                    fill={color}
                    fontSize="16"
                    fontWeight="600"
                    stroke={isDark ? '#091e36' : '#f8fbff'}
                    strokeWidth="4"
                    paintOrder="stroke"
                  >
                    {src}
                  </text>
                )}
                <circle cx={x} cy={y} r="3" fill={color} />
                <circle cx={x} cy={y} r="7" stroke={color} fill="none" opacity=".5" />
                <g fill={color} className="geo-arrow">
                  <path d="M8 0L-6 -4L-3 0L-6 4Z" />
                  <animateMotion
                    path={path}
                    dur={3 + i * 0.36 + 's'}
                    begin={-(i + 1) * 0.64 + 's'}
                    repeatCount="indefinite"
                    rotate="auto"
                  />
                </g>
              </g>
            );
          })}

          {visible.map((name, i) => {
            const [x, y] = project(name);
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
          {!live && (
            <button onClick={() => setPaused(!paused)}>
              {paused ? <Play size={13} /> : <Pause size={13} />}
              {paused ? '播放' : '暂停'}
            </button>
          )}
        </div>
      </div>

      <div className="geo-log">
        <h2>
          <Radio size={18} /> IP 访问记录 <small>{live ? (records.length ? '访问来源' : '待接入') : '模拟回放'}</small>
        </h2>
        {routes.length ? (
          routes.map(([src, dest, ip, service], i) => (
            <button key={ip + i} aria-pressed={pick === i} onClick={() => setPick(pick === i ? -1 : i)}>
              <span>
                <b>{ip}</b>
                <small>{service}</small>
              </span>
              <span>
                {src}
                <ArrowRight size={14} />
                {dest}
              </span>
            </button>
          ))
        ) : (
          <p>暂无含来源城市及目标主机的访问记录</p>
        )}
      </div>
    </section>
  );
}
