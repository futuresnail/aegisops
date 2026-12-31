import React from 'react';
import {
  Cloud,
  FileArchive,
  Globe,
  Lock,
  Network,
  Server,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import type { AccessRouteChainDTO, AccessRouteHopDTO } from '../lib/apiClient';

interface AccessRouteTopologyProps {
  chain: AccessRouteChainDTO;
  action: 'allow' | 'deny';
  lastSeenAt: string;
}

function HopIcon({ kind, status }: { kind: AccessRouteHopDTO['kind']; status: AccessRouteHopDTO['status'] }) {
  const cls =
    status === 'blocked'
      ? 'h-4 w-4 text-rose-500 dark:text-rose-400'
      : status === 'unreached'
        ? 'h-4 w-4 text-slate-400 dark:text-slate-500'
        : status === 'target'
          ? 'h-4 w-4 text-emerald-600 dark:text-emerald-400'
          : 'h-4 w-4 text-sky-600 dark:text-cyan-400';

  switch (kind) {
    case 'client':
      return <Globe className={cls} />;
    case 'router':
      return <Network className={cls} />;
    case 'gateway':
      return <Cloud className={cls} />;
    case 'firewall':
      return status === 'blocked' ? <ShieldAlert className={cls} /> : <ShieldCheck className={cls} />;
    case 'nginx':
      return <Lock className={cls} />;
    case 'service':
    default:
      return <Server className={cls} />;
  }
}

export const AccessRouteTopology: React.FC<AccessRouteTopologyProps> = ({ chain, action, lastSeenAt }) => {
  const hops = chain.hops || [];
  const isDeny = action === 'deny';
  const savedPct =
    chain.raw_bytes > 0 && chain.comp_bytes > 0 && chain.comp_bytes < chain.raw_bytes
      ? Math.round(((chain.raw_bytes - chain.comp_bytes) / chain.raw_bytes) * 100)
      : 0;

  return (
    <div className="rounded-xl border border-slate-200/90 bg-slate-50/90 p-3.5 dark:border-slate-700/80 dark:bg-[#0d1a2f]/90">
      {/* Top Meta Row */}
      <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <span
            className={`inline-flex items-center gap-1 rounded-full px-2.5 py-0.5 text-[11px] font-semibold ${
              isDeny
                ? 'bg-rose-500/15 text-rose-600 dark:bg-rose-500/20 dark:text-rose-300'
                : 'bg-emerald-500/15 text-emerald-700 dark:bg-emerald-500/20 dark:text-emerald-300'
            }`}
          >
            {isDeny ? <ShieldAlert className="h-3 w-3" /> : <ShieldCheck className="h-3 w-3" />}
            {chain.method}
          </span>
          <span className="rounded-md border border-slate-200 bg-white px-2 py-0.5 font-mono text-[10px] text-slate-600 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300">
            {chain.protocol}
          </span>
          <span className="font-mono text-[10.5px] text-slate-500 dark:text-slate-400">时间：{lastSeenAt}</span>
        </div>

        {chain.raw_bytes > 0 && chain.comp_bytes > 0 && (
          <span
            className="inline-flex items-center gap-1 rounded-md bg-sky-500/10 px-2 py-0.5 font-mono text-[10px] text-sky-700 dark:text-cyan-300"
            title="链路节点拓扑采用 Gzip 压缩快照存储，查看时自动解压还原"
          >
            <FileArchive className="h-3 w-3" />
            {chain.compressed ? '已解压链路快照' : 'Gzip 链路模型'} · {chain.raw_bytes}B → {chain.comp_bytes}B
            {savedPct > 0 ? ` (省 ${savedPct}%)` : ''}
          </span>
        )}
      </div>

      {/* Chinese Plain-Language Link Explanation */}
      <p className="mb-3 rounded-lg border border-slate-200/80 bg-white/90 px-3 py-2 text-xs leading-relaxed text-slate-700 dark:border-slate-800 dark:bg-slate-950/60 dark:text-slate-200">
        <span className="mr-1.5 font-semibold text-sky-700 dark:text-cyan-300">链路解读：</span>
        {chain.summary_zh}
      </p>

      {/* Interactive Network Hop Topology Diagram */}
      <div className="overflow-x-auto pb-1">
        <div className="flex min-w-[660px] items-center justify-between gap-1.5">
          {hops.map((hop, idx) => {
            const isBlocked = hop.status === 'blocked';
            const isUnreached = hop.status === 'unreached';
            const isTarget = hop.status === 'target';
            const nextHop = hops[idx + 1];
            const linkUnreached = isBlocked || isUnreached || nextHop?.status === 'unreached';
            const linkBlocked = nextHop?.status === 'blocked';

            const cardCls = isBlocked
              ? 'border-rose-400/80 bg-rose-50/90 shadow-sm shadow-rose-500/10 dark:border-rose-500/70 dark:bg-rose-950/40'
              : isUnreached
                ? 'border-dashed border-slate-300 bg-slate-100/70 opacity-65 dark:border-slate-700 dark:bg-slate-900/40'
                : isTarget
                  ? 'border-emerald-400/75 bg-emerald-50/80 dark:border-emerald-500/60 dark:bg-emerald-950/30'
                  : 'border-sky-300/70 bg-white dark:border-cyan-500/40 dark:bg-slate-900/80';

            return (
              <React.Fragment key={`${hop.id}-${idx}`}>
                <div className={`relative flex min-w-0 flex-1 flex-col rounded-lg border p-2.5 transition ${cardCls}`}>
                  {isBlocked && (
                    <span className="absolute -top-2 right-2 rounded-full bg-rose-600 px-1.5 py-0.5 text-[9px] font-bold text-white shadow">
                      ✕ 拦截点
                    </span>
                  )}
                  <div className="mb-1 flex items-center gap-1.5">
                    <span
                      className={`flex h-6 w-6 shrink-0 items-center justify-center rounded-md ${
                        isBlocked
                          ? 'bg-rose-500/15'
                          : isUnreached
                            ? 'bg-slate-200/80 dark:bg-slate-800'
                            : isTarget
                              ? 'bg-emerald-500/15'
                              : 'bg-sky-500/12'
                      }`}
                    >
                      <HopIcon kind={hop.kind} status={hop.status} />
                    </span>
                    <span className="truncate text-[10.5px] font-semibold text-slate-500 dark:text-slate-400">
                      {hop.role}
                    </span>
                  </div>
                  <div
                    className={`truncate text-xs font-semibold ${
                      isBlocked
                        ? 'text-rose-700 dark:text-rose-300'
                        : isUnreached
                          ? 'text-slate-500 dark:text-slate-400'
                          : 'text-slate-900 dark:text-white'
                    }`}
                    title={hop.label}
                  >
                    {hop.label}
                  </div>
                  <div
                    className="mt-0.5 truncate font-mono text-[10px] text-slate-500 dark:text-slate-400"
                    title={hop.sub}
                  >
                    {hop.sub || '—'}
                  </div>
                </div>

                {/* SVG Animated Connector Arrow between Hops */}
                {idx < hops.length - 1 && (
                  <div className="flex w-9 shrink-0 flex-col items-center justify-center">
                    <svg width="36" height="22" viewBox="0 0 36 22" className="overflow-visible">
                      <line
                        x1="2"
                        y1="11"
                        x2="28"
                        y2="11"
                        stroke={linkUnreached ? '#94a3b8' : linkBlocked ? '#f43f5e' : '#0ea5e9'}
                        strokeWidth={linkUnreached ? '1.5' : '2'}
                        strokeDasharray={linkUnreached ? '3 3' : 'none'}
                        strokeOpacity={linkUnreached ? '0.6' : '0.85'}
                      />
                      {linkUnreached ? (
                        <g transform="translate(18, 11)">
                          <circle r="5.5" fill="#1e293b" stroke="#94a3b8" strokeWidth="1" />
                          <path d="M-2.2 -2.2 L2.2 2.2 M2.2 -2.2 L-2.2 2.2" stroke="#cbd5e1" strokeWidth="1.2" />
                        </g>
                      ) : (
                        <>
                          <polygon
                            points="26,7 34,11 26,15"
                            fill={linkBlocked ? '#f43f5e' : '#0ea5e9'}
                          />
                          <circle r="2.5" cy="11" fill={linkBlocked ? '#fda4af' : '#38bdf8'}>
                            <animate attributeName="cx" from="2" to="28" dur="1.4s" repeatCount="indefinite" />
                          </circle>
                        </>
                      )}
                    </svg>
                  </div>
                )}
              </React.Fragment>
            );
          })}
        </div>
      </div>
    </div>
  );
};
