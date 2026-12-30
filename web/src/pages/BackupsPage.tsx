import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  DatabaseBackup,
  History,
  Lock,
  Play,
  ShieldCheck,
} from 'lucide-react';
import type { EChartsCoreOption } from 'echarts/core';
import { EChartBox } from '../components/EChartBox';
import { BackupJob, ThemeMode } from '../types';

interface BackupsPageProps {
  theme: ThemeMode;
  jobs: BackupJob[];
  onTriggerBackup: (id: number) => void;
}

export const BackupsPage: React.FC<BackupsPageProps> = ({ theme, jobs, onTriggerBackup }) => {
  const [runningIds, setRunningIds] = useState<number[]>([]);
  const [showPolicy, setShowPolicy] = useState(false);
  const isDark = theme === 'dark';

  // Always sort anomaly/failed jobs to the top for immediate SRE attention
  const sortedJobs = useMemo(
    () =>
      [...jobs].sort((a, b) => {
        const aBad = a.lastStatus !== 'healthy' ? 0 : 1;
        const bBad = b.lastStatus !== 'healthy' ? 0 : 1;
        return aBad - bBad;
      }),
    [jobs],
  );

  const handleTrigger = (id: number) => {
    if (runningIds.includes(id)) return;
    setRunningIds((prev) => [...prev, id]);
    setTimeout(() => {
      onTriggerBackup(id);
      setRunningIds((prev) => prev.filter((x) => x !== id));
    }, 900);
  };

  const days = ['12-23', '12-24', '12-25', '12-26', '12-27', '12-28', '12-29'];
  const trendOption: EChartsCoreOption = {
    backgroundColor: 'transparent',
    tooltip: {
      trigger: 'axis',
      backgroundColor: isDark ? '#0F172A' : '#FFFFFF',
      borderColor: isDark ? '#334155' : '#CBD5E1',
      textStyle: { color: isDark ? '#F1F5F9' : '#0F172A', fontSize: 12 },
    },
    legend: {
      type: 'scroll',
      top: 0,
      left: 0,
      right: 0,
      textStyle: { color: '#64748B', fontSize: 11 },
      itemWidth: 10,
      itemHeight: 8,
    },
    grid: { left: 48, right: 12, top: 38, bottom: 24 },
    xAxis: {
      type: 'category',
      data: days,
      axisLine: { lineStyle: { color: isDark ? '#1E293B' : '#E2E8F0' } },
      axisLabel: { color: '#64748B', fontSize: 11 },
    },
    yAxis: {
      type: 'value',
      splitLine: { lineStyle: { color: isDark ? '#1E293B' : '#E2E8F0', type: 'dashed' } },
      axisLabel: { color: '#64748B', fontSize: 11, formatter: '{value}M' },
    },
    series: sortedJobs.map((job) => {
      const color =
        job.lastStatus !== 'healthy'
          ? '#F43F5E'
          : job.id === 1
            ? '#0EA5E9'
            : job.id === 2
              ? '#6366F1'
              : '#10B981';
      return {
        name: job.shortName,
        type: 'line',
        smooth: true,
        lineStyle: { width: job.lastStatus !== 'healthy' ? 3 : 2, color },
        itemStyle: { color },
        data: job.sizeTrendMB,
      };
    }),
  };

  const healthyCount = jobs.filter((j) => j.lastStatus === 'healthy').length;
  const anomalyCount = jobs.length - healthyCount;
  const totalSizeGB = (jobs.reduce((s, j) => s + j.lastSizeMB, 0) / 1024).toFixed(2);

  return (
    <div className="space-y-5">
      {/* Executive Backup Health Summary Row */}
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-3 md:gap-4">
        <div className="ops-card rounded-[10px] p-4 md:p-5">
          <div className="text-xs font-medium text-slate-500 dark:text-slate-400">今日备份健康率</div>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="text-2xl font-bold text-slate-900 dark:text-white tabular-nums md:text-3xl">
              {healthyCount}/{jobs.length}
            </span>
            <span className={`text-xs font-medium ${anomalyCount > 0 ? 'text-rose-600 dark:text-rose-400' : 'text-emerald-600 dark:text-emerald-400'}`}>
              {anomalyCount > 0 ? `${anomalyCount} 项异常需核查` : '全部通过校验'}
            </span>
          </div>
        </div>
        <div className="ops-card rounded-[10px] p-4 md:p-5">
          <div className="text-xs font-medium text-slate-500 dark:text-slate-400">最近单次全量归档</div>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="text-2xl font-bold text-slate-900 dark:text-white tabular-nums md:text-3xl">
              {totalSizeGB} GB
            </span>
            <span className="text-xs text-slate-500 dark:text-slate-400">SHA256 完整校验</span>
          </div>
        </div>
        <div className="ops-card rounded-[10px] p-4 md:p-5">
          <div className="text-xs font-medium text-slate-500 dark:text-slate-400">对象存储只写基线</div>
          <div className="mt-2 flex items-center gap-2">
            <span className="inline-flex items-center gap-1.5 rounded-full bg-emerald-500/15 px-2.5 py-1 text-xs font-semibold text-emerald-700 dark:text-emerald-300">
              <ShieldCheck className="h-3.5 w-3.5" />
              PutObject Only · 需云端开启版本控制/WORM
            </span>
          </div>
        </div>
      </div>

      {/* 1. Backup Job Cards (Anomalies pinned first!) */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        {sortedJobs.map((job) => {
          const isHealthy = job.lastStatus === 'healthy';
          const isRunning = runningIds.includes(job.id);
          return (
            <div
              key={job.id}
              className={`ops-card min-w-0 rounded-[10px] p-4 md:p-5 ${
                !isHealthy ? 'border-l-4 border-l-rose-500 ring-1 ring-rose-500/25' : ''
              }`}
            >
              {/* Header row with non-wrapping button */}
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <h4 className="break-words text-sm font-semibold text-slate-900 dark:text-white">
                      {job.name}
                    </h4>
                    <span className="shrink-0 rounded bg-slate-100 px-1.5 py-0.5 text-[11px] text-slate-600 dark:bg-slate-800 dark:text-slate-300">
                      {job.backupType}
                    </span>
                    {isHealthy ? (
                      <span className="inline-flex shrink-0 items-center gap-1 rounded-full bg-emerald-500/15 px-2 py-0.5 text-[11px] font-medium text-emerald-700 dark:text-emerald-300">
                        <CheckCircle2 className="h-3 w-3" />
                        健康
                      </span>
                    ) : (
                      <span className="inline-flex shrink-0 items-center gap-1 rounded-full bg-rose-500/15 px-2 py-0.5 text-[11px] font-semibold text-rose-700 dark:text-rose-300">
                        <AlertTriangle className="h-3 w-3" />
                        体积骤降 {job.sizeDeltaPct}%
                      </span>
                    )}
                  </div>
                  <p className="mt-1 break-all font-mono text-xs text-slate-500 dark:text-slate-400">
                    {job.nodeName} ({job.provider}) · {job.target}
                  </p>
                </div>

                <button
                  onClick={() => handleTrigger(job.id)}
                  disabled={isRunning}
                  className="inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-lg border border-sky-500/35 bg-sky-500/10 px-3 py-1.5 text-xs font-medium text-sky-700 transition hover:bg-sky-500/20 disabled:opacity-50 dark:text-cyan-300"
                >
                  <Play className="h-3.5 w-3.5" />
                  {isRunning ? '执行中...' : '立即备份'}
                </button>
              </div>

              {/* Last valid recovery point highlight */}
              <div
                className={`mt-3 flex items-center gap-2 rounded-lg px-3 py-2 text-xs ${
                  isHealthy
                    ? 'bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                    : 'bg-rose-500/10 text-rose-700 dark:text-rose-300'
                }`}
              >
                <History className="h-3.5 w-3.5 shrink-0" />
                <span className="break-words">
                  最近有效恢复点：<strong className="font-mono">{job.lastValidPoint}</strong>
                </span>
              </div>

              {/* Metrics Grid */}
              <div className="mt-3 grid grid-cols-3 gap-2 rounded-lg bg-slate-100/80 p-3 text-xs dark:bg-slate-900/70">
                <div className="min-w-0">
                  <div className="text-[11px] text-slate-500">本次大小</div>
                  <div className="mt-0.5 font-mono font-semibold text-slate-900 dark:text-white tabular-nums">
                    {job.lastSizeMB.toFixed(1)} MB
                  </div>
                  <div
                    className={`mt-0.5 font-mono text-[11px] ${
                      job.sizeDeltaPct < -30 ? 'text-rose-600 dark:text-rose-400' : 'text-emerald-600 dark:text-emerald-400'
                    }`}
                  >
                    {job.sizeDeltaPct >= 0 ? `+${job.sizeDeltaPct}%` : `${job.sizeDeltaPct}%`}
                  </div>
                </div>
                <div className="min-w-0">
                  <div className="text-[11px] text-slate-500">调度 / 截止</div>
                  <div className="mt-0.5 truncate font-mono text-slate-800 dark:text-slate-200">{job.cronExpr}</div>
                  <div className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">{job.expectedBy} 前必达</div>
                </div>
                <div className="min-w-0">
                  <div className="text-[11px] text-slate-500">最近完成</div>
                  <div className="mt-0.5 font-mono text-slate-800 dark:text-slate-200 tabular-nums">
                    {job.lastRunAt.split(' ')[1]}
                  </div>
                  <div className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">耗时 {job.durationSec}s</div>
                </div>
              </div>

              <div className="mt-2.5 flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-500">
                <span className="break-all font-mono text-slate-600 dark:text-slate-300">{job.bucket}</span>
                <span className="font-mono">SHA256: {job.sha256}</span>
              </div>
            </div>
          );
        })}
      </div>

      {/* 2. Size Trend Chart */}
      <div className="ops-card min-w-0 rounded-[10px] p-4 md:p-5">
        <div className="mb-3 flex items-center justify-between gap-2">
          <div>
            <h3 className="text-sm font-semibold text-slate-900 dark:text-white">近 7 日备份体积健康趋势</h3>
            <p className="text-xs text-slate-500 dark:text-slate-400">红色高亮线为异常骤降任务，辅助识别空库或目录未挂载</p>
          </div>
          <DatabaseBackup className="h-4 w-4 shrink-0 text-indigo-500 dark:text-indigo-400" />
        </div>
        <EChartBox option={trendOption} height={240} />
      </div>

      {/* 3. Collapsible Ransomware-Proof Policy Reference */}
      <div className="ops-card rounded-[10px]">
        <button
          onClick={() => setShowPolicy((v) => !v)}
          className="flex w-full items-center justify-between gap-2 px-4 py-3.5 text-left md:px-5"
        >
          <div className="flex items-center gap-2">
            <Lock className="h-4 w-4 text-indigo-500 dark:text-indigo-400" />
            <span className="text-xs font-semibold text-slate-800 dark:text-slate-200 md:text-sm">
              只写密钥 (PutObject Only)、同名覆盖风险与 WORM / 恢复验证说明
            </span>
          </div>
          {showPolicy ? <ChevronUp className="h-4 w-4 text-slate-400" /> : <ChevronDown className="h-4 w-4 text-slate-400" />}
        </button>

        {showPolicy && (
          <div className="border-t border-slate-200 p-4 text-xs leading-relaxed text-slate-600 dark:border-slate-800 dark:text-slate-300 md:p-5">
            <p>
              当前 Agent 本地执行 <code className="font-mono">mysqldump</code> / <code className="font-mono">tar -czf</code> 生成 <code className="font-mono">.tar.gz</code> 压缩包、计算本地 <code className="font-mono">SHA-256</code> 并通过 HTTPS（需配置 <code className="font-mono">https://</code> 端点）上传至对象存储；<strong>当前版本尚未实现备份文件客户端加密</strong>，如需静态加密请在云端存储桶开启服务端加密（SSE）或在上游扩展。
            </p>
            <p className="mt-2">
              节点本地仅持有 <code className="font-mono">PutObject</code> 子账号密钥并显式拒绝 <code className="font-mono">DeleteObject</code>，但单独 <code className="font-mono">PutObject</code> 仍存在被控主机重写同名对象键（Key）的覆盖风险。生产防勒索必须同时在对象存储主账号控制台开启<strong>存储桶版本控制（Versioning）</strong>与<strong>合规保留策略（WORM / Object Lock）</strong>，并定期在隔离环境执行<strong>恢复演练验证</strong>。
            </p>
            <div className="mt-3 flex flex-wrap gap-2">
              <span className="inline-flex items-center gap-1 rounded-[10px] border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-1 text-emerald-700 dark:text-emerald-300">
                <ShieldCheck className="h-3.5 w-3.5" />
                SHA-256 完整性校验 + HTTPS 传输
              </span>
              <span className="inline-flex items-center gap-1 rounded-[10px] border border-amber-500/30 bg-amber-500/10 px-2.5 py-1 text-amber-700 dark:text-amber-300">
                防同名覆盖前提：云端开启版本控制 + WORM
              </span>
              <span className="inline-flex items-center gap-1 rounded-[10px] border border-sky-500/30 bg-sky-500/10 px-2.5 py-1 text-sky-700 dark:text-cyan-300">
                当前缺口：客户端文件加密 / 自动恢复演练
              </span>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
