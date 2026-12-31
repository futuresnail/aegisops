import React, { useEffect, useState } from 'react';
import {
  AlertTriangle,
  CalendarClock,
  CheckCircle2,
  ClipboardList,
  Clock,
  Loader2,
  RefreshCw,
  RotateCcw,
  ShieldAlert,
  X,
} from 'lucide-react';
import {
  fetchCenterTLSRecords,
  TLSApplicationRecordDTO,
  TLSAutoRenewEntryDTO,
  updateCenterTLSAutoRenew,
} from '../lib/apiClient';

interface TLSRecordsModalProps {
  open: boolean;
  isLiveMode: boolean;
  busy: boolean;
  onClose: () => void;
  onManualRenew: () => Promise<void>;
  onRollback: (revisionId: number) => Promise<void>;
  onAutoRenewUpdated: () => Promise<void>;
}

const MODE_LABELS: Record<string, string> = {
  acme: 'ACME 自动',
  upload: 'PEM 上传',
  self_signed: '自签引导',
  dns_monitor: '域名巡检',
};

const RENEW_STATUS_META: Record<string, { label: string; cls: string }> = {
  idle: { label: '就绪等待', cls: 'bg-slate-500/15 text-slate-600 dark:text-slate-300' },
  running: { label: '续期中', cls: 'bg-sky-500/15 text-sky-700 dark:text-cyan-300' },
  succeeded: { label: '续期成功', cls: 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300' },
  failed: { label: '续期失败', cls: 'bg-rose-500/15 text-rose-700 dark:text-rose-300' },
  valid: { label: '证书有效', cls: 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300' },
  expiring: { label: '即将到期', cls: 'bg-amber-500/15 text-amber-700 dark:text-amber-300' },
  expired: { label: '已过期', cls: 'bg-rose-500/15 text-rose-700 dark:text-rose-300' },
  monitor_only: { label: '仅巡检监控', cls: 'bg-slate-500/15 text-slate-600 dark:text-slate-300' },
};

export const TLSRecordsModal: React.FC<TLSRecordsModalProps> = ({
  open,
  isLiveMode,
  busy,
  onClose,
  onManualRenew,
  onRollback,
  onAutoRenewUpdated,
}) => {
  const [tab, setTab] = useState<'records' | 'renew'>('records');
  const [statusFilter, setStatusFilter] = useState<'all' | 'success' | 'failed'>('all');
  const [loading, setLoading] = useState(false);
  const [savingRenew, setSavingRenew] = useState(false);
  const [records, setRecords] = useState<TLSApplicationRecordDTO[]>([]);
  const [renewEntries, setRenewEntries] = useState<TLSAutoRenewEntryDTO[]>([]);
  const [beforeDaysInput, setBeforeDaysInput] = useState(30);
  const [notice, setNotice] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);

  const loadData = async () => {
    if (!isLiveMode) return;
    setLoading(true);
    setNotice(null);
    try {
      const res = await fetchCenterTLSRecords();
      setRecords(res.application_records || []);
      setRenewEntries(res.auto_renew_entries || []);
      const center = (res.auto_renew_entries || []).find((e) => e.scope === 'center');
      if (center && center.renew_before_days) {
        setBeforeDaysInput(center.renew_before_days);
      }
    } catch (err) {
      setNotice({ type: 'err', text: err instanceof Error ? err.message : '加载 SSL 管理记录失败' });
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (!open) return;
    void loadData();
  }, [open, isLiveMode]);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose]);

  if (!open) return null;

  const filteredRecords = records.filter((r) => {
    if (statusFilter === 'all') return true;
    if (statusFilter === 'success') return r.status === 'success';
    return r.status === 'failed' || r.status === 'warning';
  });

  const handleToggleAutoRenew = async (nextEnabled: boolean, days = beforeDaysInput) => {
    if (!isLiveMode || savingRenew) return;
    setSavingRenew(true);
    setNotice(null);
    try {
      await updateCenterTLSAutoRenew({
        auto_renew_enabled: nextEnabled,
        renew_before_days: Math.min(60, Math.max(7, Number(days) || 30)),
      });
      setNotice({
        type: 'ok',
        text: nextEnabled
          ? `已开启中心端 SSL 证书自动续期（到期前 ${days} 天自动执行）`
          : '已关闭中心端 SSL 证书自动续期',
      });
      await loadData();
      await onAutoRenewUpdated();
    } catch (err) {
      setNotice({ type: 'err', text: err instanceof Error ? err.message : '更新自动续期策略失败' });
    } finally {
      setSavingRenew(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/70 p-3 backdrop-blur-sm sm:p-5"
      onClick={onClose}
    >
      <div
        className="flex max-h-[88vh] w-full max-w-5xl flex-col overflow-hidden rounded-xl border border-slate-200 bg-white shadow-2xl dark:border-slate-700/80 dark:bg-[#0b1526]"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Header */}
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 px-5 py-3.5 dark:border-slate-800">
          <div className="flex items-center gap-2.5">
            <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-sky-500/15 text-sky-600 dark:bg-cyan-500/15 dark:text-cyan-300">
              <ClipboardList className="h-4 w-4" />
            </div>
            <div>
              <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
                SSL 证书申请记录与自动续期管理
              </h3>
              <p className="text-[11px] text-slate-500 dark:text-slate-400">
                集中查看所有证书申请、签发、上传、回滚与失败日志，并统一管理各域名自动续期策略
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={loading || !isLiveMode}
              onClick={() => void loadData()}
              className="inline-flex items-center gap-1 rounded-lg border border-slate-300 bg-white px-2.5 py-1 text-xs text-slate-600 hover:border-sky-400 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
              刷新
            </button>
            <button
              type="button"
              onClick={onClose}
              className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-100 hover:text-slate-700 dark:hover:bg-slate-800 dark:hover:text-slate-200"
            >
              <X className="h-4 w-4" />
            </button>
          </div>
        </div>

        {/* Tabs Bar */}
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 bg-slate-50/70 px-5 py-2.5 dark:border-slate-800 dark:bg-slate-900/50">
          <div className="inline-flex rounded-lg border border-slate-200 bg-white p-0.5 text-xs dark:border-slate-700 dark:bg-slate-950">
            <button
              type="button"
              onClick={() => setTab('records')}
              className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 font-medium transition ${
                tab === 'records'
                  ? 'bg-sky-600 text-white shadow-xs dark:bg-cyan-500 dark:text-slate-950'
                  : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-white'
              }`}
            >
              <ClipboardList className="h-3.5 w-3.5" />
              SSL 申请与变更记录表 ({records.length})
            </button>
            <button
              type="button"
              onClick={() => setTab('renew')}
              className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 font-medium transition ${
                tab === 'renew'
                  ? 'bg-sky-600 text-white shadow-xs dark:bg-cyan-500 dark:text-slate-950'
                  : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-white'
              }`}
            >
              <CalendarClock className="h-3.5 w-3.5" />
              证书自动续期管理表 ({renewEntries.length})
            </button>
          </div>

          {tab === 'records' && (
            <div className="inline-flex rounded-lg border border-slate-200 bg-white p-0.5 text-[11px] dark:border-slate-700 dark:bg-slate-950">
              {(
                [
                  ['all', '全部'],
                  ['success', '成功生效'],
                  ['failed', '失败 / 告警'],
                ] as const
              ).map(([k, lbl]) => (
                <button
                  key={k}
                  type="button"
                  onClick={() => setStatusFilter(k)}
                  className={`rounded-md px-2.5 py-1 font-medium transition ${
                    statusFilter === k
                      ? 'bg-slate-200/80 text-slate-900 dark:bg-slate-800 dark:text-white'
                      : 'text-slate-500 hover:text-slate-800 dark:text-slate-400'
                  }`}
                >
                  {lbl}
                </button>
              ))}
            </div>
          )}
        </div>

        {notice && (
          <div
            className={`border-b px-5 py-2 text-xs ${
              notice.type === 'err'
                ? 'border-rose-500/30 bg-rose-500/10 text-rose-700 dark:text-rose-300'
                : 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
            }`}
          >
            {notice.text}
          </div>
        )}

        {/* Body */}
        <div className="flex-1 overflow-y-auto px-5 py-3">
          {!isLiveMode ? (
            <div className="py-12 text-center text-xs text-slate-500">
              当前处于演示模式，连接真实中心端后可查看完整 SSL 申请记录与自动续期策略表。
            </div>
          ) : loading ? (
            <div className="flex items-center justify-center gap-2 py-14 text-xs text-slate-500">
              <Loader2 className="h-4 w-4 animate-spin text-sky-500" />
              正在加载 SSL 申请与续期数据...
            </div>
          ) : tab === 'records' ? (
            filteredRecords.length === 0 ? (
              <div className="py-14 text-center text-xs text-slate-500">暂无 SSL 证书申请或变更记录</div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full border-collapse text-left text-xs">
                  <thead>
                    <tr className="border-b border-slate-200 text-[11px] font-medium text-slate-500 dark:border-slate-800 dark:text-slate-400">
                      <th className="py-2 pr-3">时间</th>
                      <th className="py-2 pr-3">操作类型</th>
                      <th className="py-2 pr-3">证书域名</th>
                      <th className="py-2 pr-3">方式 / 颁发机构</th>
                      <th className="py-2 pr-3">状态</th>
                      <th className="py-2 pr-3">操作人 & 详情</th>
                      <th className="py-2 text-right">操作</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
                    {filteredRecords.map((rec) => {
                      const isFail = rec.status === 'failed';
                      const isWarn = rec.status === 'warning';
                      return (
                        <tr
                          key={rec.id}
                          className={
                            isFail
                              ? 'bg-rose-500/[0.03] hover:bg-rose-500/[0.07]'
                              : 'hover:bg-slate-50 dark:hover:bg-slate-800/40'
                          }
                        >
                          <td className="whitespace-nowrap py-2.5 pr-3 font-mono text-[11px] text-slate-600 dark:text-slate-300">
                            <span className="inline-flex items-center gap-1">
                              <Clock className="h-3 w-3 text-slate-400" />
                              {rec.time}
                            </span>
                          </td>
                          <td className="whitespace-nowrap py-2.5 pr-3 font-medium text-slate-800 dark:text-slate-100">
                            {rec.action_label}
                          </td>
                          <td className="max-w-[180px] truncate py-2.5 pr-3 font-mono text-slate-700 dark:text-slate-200" title={rec.domains}>
                            {rec.domains || '-'}
                          </td>
                          <td className="py-2.5 pr-3">
                            <span className="rounded bg-slate-100 px-1.5 py-0.5 text-[10px] font-medium text-slate-700 dark:bg-slate-800 dark:text-slate-300">
                              {MODE_LABELS[rec.mode] || rec.mode}
                            </span>
                            {rec.issuer && rec.issuer !== '-' && (
                              <div className="mt-0.5 max-w-[160px] truncate text-[10.5px] text-slate-500" title={rec.issuer}>
                                {rec.issuer}
                              </div>
                            )}
                          </td>
                          <td className="whitespace-nowrap py-2.5 pr-3">
                            <span
                              className={`inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[10px] font-semibold ${
                                isFail
                                  ? 'bg-rose-500/15 text-rose-600 dark:text-rose-300'
                                  : isWarn
                                    ? 'bg-amber-500/15 text-amber-700 dark:text-amber-300'
                                    : 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300'
                              }`}
                            >
                              {isFail ? (
                                <ShieldAlert className="h-3 w-3" />
                              ) : isWarn ? (
                                <AlertTriangle className="h-3 w-3" />
                              ) : (
                                <CheckCircle2 className="h-3 w-3" />
                              )}
                              {isFail ? '失败' : isWarn ? '告警' : rec.active ? '当前生效' : '成功'}
                            </span>
                          </td>
                          <td className="max-w-[260px] py-2.5 pr-3">
                            <div className="text-[11px] font-medium text-slate-600 dark:text-slate-300">
                              操作人：{rec.actor || 'system'}
                            </div>
                            <div className="truncate text-[11px] text-slate-500 dark:text-slate-400" title={rec.detail}>
                              {rec.detail}
                            </div>
                          </td>
                          <td className="whitespace-nowrap py-2.5 text-right">
                            {rec.revision_id && !rec.active ? (
                              <button
                                type="button"
                                disabled={busy}
                                onClick={async () => {
                                  await onRollback(rec.revision_id!);
                                  await loadData();
                                }}
                                className="inline-flex items-center gap-1 rounded-md border border-amber-500/40 bg-amber-500/10 px-2 py-0.5 text-[10.5px] font-medium text-amber-700 hover:bg-amber-500/20 disabled:opacity-50 dark:text-amber-300"
                              >
                                <RotateCcw className="h-3 w-3" />
                                回滚
                              </button>
                            ) : (
                              <span className="text-[11px] text-slate-400">—</span>
                            )}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )
          ) : (
            /* Tab 2: Auto-Renewal Status & Policy Table */
            <div className="overflow-x-auto">
              <table className="w-full border-collapse text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-200 text-[11px] font-medium text-slate-500 dark:border-slate-800 dark:text-slate-400">
                    <th className="py-2 pr-3">证书域名</th>
                    <th className="py-2 pr-3">归属 / 模式</th>
                    <th className="py-2 pr-3">到期时间（剩余）</th>
                    <th className="py-2 pr-3">是否自动续期</th>
                    <th className="py-2 pr-3">预计下次续期</th>
                    <th className="py-2 pr-3">续期状态</th>
                    <th className="py-2 text-right">操作</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
                  {renewEntries.map((entry, idx) => {
                    const meta = RENEW_STATUS_META[entry.renew_status] || RENEW_STATUS_META.idle;
                    const urgent = entry.days_remaining !== null && entry.days_remaining <= 15;
                    return (
                      <tr key={`${entry.scope}-${entry.domains}-${idx}`} className="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                        <td className="py-2.5 pr-3">
                          <div className="font-mono font-semibold text-slate-900 dark:text-white">
                            {entry.domains || '未配置域名'}
                          </div>
                          <div className="text-[10.5px] text-slate-500">{entry.issuer}</div>
                        </td>
                        <td className="whitespace-nowrap py-2.5 pr-3">
                          <span
                            className={`rounded px-1.5 py-0.5 text-[10.5px] font-medium ${
                              entry.scope === 'center'
                                ? 'bg-sky-500/15 text-sky-700 dark:text-cyan-300'
                                : 'bg-slate-100 text-slate-600 dark:bg-slate-800 dark:text-slate-300'
                            }`}
                          >
                            {entry.scope === 'center' ? '中心主站' : '受管域名'} · {MODE_LABELS[entry.mode] || entry.mode}
                          </span>
                          {entry.acme_env && entry.mode === 'acme' && (
                            <span className="ml-1 rounded bg-indigo-500/15 px-1.5 py-0.5 font-mono text-[10px] text-indigo-700 dark:text-indigo-300">
                              {entry.acme_env}
                            </span>
                          )}
                        </td>
                        <td className="whitespace-nowrap py-2.5 pr-3 font-mono text-[11px]">
                          <div className="text-slate-700 dark:text-slate-200">{entry.not_after || '未探测'}</div>
                          {entry.days_remaining !== null && (
                            <div
                              className={`text-[10.5px] font-semibold ${
                                urgent ? 'text-rose-600 dark:text-rose-400' : 'text-emerald-600 dark:text-emerald-400'
                              }`}
                            >
                              剩余 {entry.days_remaining} 天
                            </div>
                          )}
                        </td>
                        <td className="whitespace-nowrap py-2.5 pr-3">
                          {entry.can_configure_renew ? (
                            <div className="flex flex-wrap items-center gap-2">
                              <button
                                type="button"
                                disabled={savingRenew}
                                onClick={() => void handleToggleAutoRenew(!entry.auto_renew_enabled)}
                                className={`inline-flex items-center gap-1 rounded-full px-2.5 py-0.5 text-[11px] font-semibold transition ${
                                  entry.auto_renew_enabled
                                    ? 'bg-emerald-500/15 text-emerald-700 ring-1 ring-emerald-500/40 dark:text-emerald-300'
                                    : 'bg-slate-200 text-slate-600 dark:bg-slate-800 dark:text-slate-400'
                                }`}
                              >
                                {entry.auto_renew_enabled ? '已开启' : '未开启'}
                              </button>
                              <label className="inline-flex items-center gap-1 text-[10.5px] text-slate-500">
                                提前
                                <input
                                  type="number"
                                  min={7}
                                  max={60}
                                  value={beforeDaysInput}
                                  onChange={(e) => setBeforeDaysInput(Number(e.target.value) || 30)}
                                  onBlur={() => {
                                    if (beforeDaysInput !== entry.renew_before_days) {
                                      void handleToggleAutoRenew(entry.auto_renew_enabled, beforeDaysInput);
                                    }
                                  }}
                                  className="w-12 rounded border border-slate-300 bg-white px-1.5 py-0.5 font-mono text-[11px] text-slate-800 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                                />
                                天
                              </label>
                            </div>
                          ) : (
                            <span
                              className={`inline-flex items-center rounded-full px-2 py-0.5 text-[10.5px] font-medium ${
                                entry.auto_renew_enabled
                                  ? 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300'
                                  : 'bg-slate-100 text-slate-500 dark:bg-slate-800 dark:text-slate-400'
                              }`}
                            >
                              {entry.auto_renew_enabled ? '随中心 ACME 自动续期' : '不支持 / 外部管理'}
                            </span>
                          )}
                        </td>
                        <td className="whitespace-nowrap py-2.5 pr-3 font-mono text-[11px] text-slate-600 dark:text-slate-300">
                          {entry.next_renew_date}
                        </td>
                        <td className="py-2.5 pr-3">
                          <span className={`inline-flex rounded-full px-2 py-0.5 text-[10px] font-semibold ${meta.cls}`}>
                            {meta.label}
                          </span>
                          {entry.consecutive_failures > 0 && (
                            <div className="mt-0.5 text-[10px] text-rose-500">
                              连续失败 {entry.consecutive_failures} 次
                            </div>
                          )}
                          {entry.last_error && (
                            <div className="mt-0.5 max-w-[200px] truncate text-[10px] text-rose-500" title={entry.last_error}>
                              {entry.last_error}
                            </div>
                          )}
                        </td>
                        <td className="whitespace-nowrap py-2.5 text-right">
                          {entry.scope === 'center' && entry.mode === 'acme' ? (
                            <button
                              type="button"
                              disabled={busy}
                              onClick={async () => {
                                await onManualRenew();
                                await loadData();
                              }}
                              className="inline-flex items-center gap-1 rounded-md border border-sky-500/35 bg-sky-500/10 px-2.5 py-1 text-[11px] font-medium text-sky-700 hover:bg-sky-500/20 disabled:opacity-50 dark:text-cyan-300"
                            >
                              <RefreshCw className={`h-3 w-3 ${busy ? 'animate-spin' : ''}`} />
                              立即续期
                            </button>
                          ) : (
                            <span className="text-[11px] text-slate-400">—</span>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
