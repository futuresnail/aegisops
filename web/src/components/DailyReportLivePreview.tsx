import React, { useCallback, useEffect, useState } from 'react';
import { RefreshCw, ShieldAlert, ShieldCheck, Users } from 'lucide-react';
import { apiFetch } from '../lib/apiClient';

interface DailyAuthPersonRow {
  owner_label: string;
  active_ip_count: number;
  ips: string[];
  services: string;
  latest_expires: string;
}

interface DailyDeniedRegionRow {
  region: string;
  count: number;
  sample_ips: string[];
  latest_at: string;
}

interface DailySummaryDTO {
  report_date: string;
  generated_at: string;
  active_grants: number;
  authorized_person_count: number;
  authorized_people: DailyAuthPersonRow[];
  denied_today_total: number;
  denied_regions: DailyDeniedRegionRow[];
}

export const DailyReportLivePreview: React.FC<{ isLiveMode: boolean }> = ({ isLiveMode }) => {
  const [data, setData] = useState<DailySummaryDTO | null>(null);
  const [loading, setLoading] = useState(false);

  const load = useCallback(async () => {
    if (!isLiveMode) return;
    setLoading(true);
    try {
      const res = await apiFetch<DailySummaryDTO>('/api/reports/daily/summary');
      setData(res);
    } catch {
      // ignore silently if offline
    } finally {
      setLoading(false);
    }
  }, [isLiveMode]);

  useEffect(() => {
    void load();
  }, [load]);

  if (!isLiveMode) return null;

  return (
    <section className="ops-card space-y-4 rounded-[10px] p-5 lg:col-span-2">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 pb-3 dark:border-slate-800">
        <div>
          <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
            当日巡检报告实时明细（将同步写入每日 HTML 邮件与 PDF）
          </h3>
          <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
            实时统计当前生效的授权人数、每人持有的 IP 凭据数量，以及今日门禁按地区聚合的拒绝拦截记录
          </p>
        </div>
        <button
          type="button"
          onClick={() => void load()}
          disabled={loading}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
          刷新实时数据
        </button>
      </div>

      {/* Summary KPI Strip */}
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
        <div className="rounded-xl border border-sky-500/20 bg-sky-500/5 p-3.5">
          <div className="flex items-center gap-1.5 text-[11px] font-medium text-slate-500 dark:text-slate-400">
            <Users className="h-3.5 w-3.5 text-sky-500" />
            实时授权人数
          </div>
          <div className="mt-1 font-mono text-2xl font-bold text-slate-900 dark:text-white">
            {data?.authorized_person_count ?? 0}
            <span className="ml-1 text-xs font-normal text-slate-400">人</span>
          </div>
        </div>
        <div className="rounded-xl border border-emerald-500/20 bg-emerald-500/5 p-3.5">
          <div className="flex items-center gap-1.5 text-[11px] font-medium text-slate-500 dark:text-slate-400">
            <ShieldCheck className="h-3.5 w-3.5 text-emerald-500" />
            生效 IP 放行凭据
          </div>
          <div className="mt-1 font-mono text-2xl font-bold text-sky-700 dark:text-cyan-300">
            {data?.active_grants ?? 0}
            <span className="ml-1 text-xs font-normal text-slate-400">条</span>
          </div>
        </div>
        <div className="rounded-xl border border-rose-500/20 bg-rose-500/5 p-3.5">
          <div className="flex items-center gap-1.5 text-[11px] font-medium text-slate-500 dark:text-slate-400">
            <ShieldAlert className="h-3.5 w-3.5 text-rose-500" />
            当日拒绝拦截次数
          </div>
          <div className="mt-1 font-mono text-2xl font-bold text-rose-600 dark:text-rose-400">
            {data?.denied_today_total ?? 0}
            <span className="ml-1 text-xs font-normal text-slate-400">
              次（{data?.denied_regions?.length ?? 0} 个地区）
            </span>
          </div>
        </div>
      </div>

      {/* Two-Column Breakdown */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        {/* Authorized People & IP Credentials */}
        <div className="overflow-hidden rounded-xl border border-slate-200 dark:border-slate-800">
          <div className="border-b border-slate-200 bg-slate-50 px-3.5 py-2.5 text-xs font-semibold text-slate-800 dark:border-slate-800 dark:bg-slate-900/70 dark:text-slate-200">
            实时授权人员与 IP 凭据明细
          </div>
          {!data || data.authorized_people.length === 0 ? (
            <div className="p-5 text-center text-xs text-slate-400">当前暂无生效的授权放行记录</div>
          ) : (
            <div className="max-h-60 divide-y divide-slate-200/80 overflow-y-auto dark:divide-slate-800/80">
              {data.authorized_people.map((p) => (
                <div key={p.owner_label} className="flex items-start justify-between gap-3 px-3.5 py-2.5 text-xs">
                  <div className="min-w-0">
                    <div className="font-semibold text-slate-900 dark:text-white">{p.owner_label}</div>
                    <div className="mt-0.5 break-all font-mono text-[11px] text-slate-500 dark:text-slate-400">
                      {p.ips.join('、') || '-'}
                    </div>
                  </div>
                  <span className="shrink-0 rounded-full bg-sky-500/15 px-2.5 py-0.5 font-mono text-[11px] font-semibold text-sky-700 dark:text-cyan-300">
                    {p.active_ip_count} 个 IP
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>

        {/* Today's Denied / Blocked Regions */}
        <div className="overflow-hidden rounded-xl border border-rose-200/80 dark:border-rose-500/20">
          <div className="border-b border-rose-200/80 bg-rose-50/70 px-3.5 py-2.5 text-xs font-semibold text-rose-900 dark:border-rose-500/20 dark:bg-rose-500/10 dark:text-rose-200">
            当日拒绝访问与地域拦截记录
          </div>
          {!data || data.denied_regions.length === 0 ? (
            <div className="p-5 text-center text-xs text-slate-400">今日暂未记录到外部未授权拦截事件</div>
          ) : (
            <div className="max-h-60 divide-y divide-rose-100 overflow-y-auto dark:divide-rose-500/15">
              {data.denied_regions.map((dr) => (
                <div key={dr.region} className="flex items-start justify-between gap-3 px-3.5 py-2.5 text-xs">
                  <div className="min-w-0">
                    <div className="font-semibold text-rose-800 dark:text-rose-300">{dr.region}</div>
                    <div className="mt-0.5 break-all font-mono text-[11px] text-slate-500 dark:text-slate-400">
                      代表 IP：{dr.sample_ips.join('、')} · 最近 {dr.latest_at}
                    </div>
                  </div>
                  <span className="shrink-0 rounded-full bg-rose-500/15 px-2.5 py-0.5 font-mono text-[11px] font-semibold text-rose-600 dark:text-rose-300">
                    拦截 {dr.count} 次
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </section>
  );
};
