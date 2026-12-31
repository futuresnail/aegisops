import React, { useEffect, useState } from 'react';
import {
  Archive,
  ArrowRight,
  ChevronLeft,
  ChevronRight,
  Clock,
  Database,
  FileArchive,
  GitBranch,
  Loader2,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  X,
} from 'lucide-react';
import {
  AccessArchiveInfoDTO,
  AccessArchiveSummaryResponse,
  AccessLogItemDTO,
  compressAccessArchives,
  fetchAccessArchives,
  fetchOverviewAccessLogs,
} from '../lib/apiClient';
import { AccessRouteTopology } from './AccessRouteTopology';

interface AccessHistoryModalProps {
  open: boolean;
  live: boolean;
  onClose: () => void;
}

function formatBytes(bytes: number): string {
  if (!bytes || bytes <= 0) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export const AccessHistoryModal: React.FC<AccessHistoryModalProps> = ({ open, live, onClose }) => {
  const [range, setRange] = useState<'24h' | '7d' | '30d' | 'all'>('7d');
  const [selectedDate, setSelectedDate] = useState<string>('');
  const [actionFilter, setActionFilter] = useState<'all' | 'allow' | 'deny'>('all');
  const [queryInput, setQueryInput] = useState('');
  const [query, setQuery] = useState('');
  const [page, setPage] = useState(1);
  const pageSize = 20;

  const [items, setItems] = useState<AccessLogItemDTO[]>([]);
  const [total, setTotal] = useState(0);
  const [totalPages, setTotalPages] = useState(1);
  const [decompressed, setDecompressed] = useState<AccessArchiveInfoDTO[]>([]);
  const [loading, setLoading] = useState(false);

  const [archiveSummary, setArchiveSummary] = useState<AccessArchiveSummaryResponse | null>(null);
  const [compressing, setCompressing] = useState(false);
  const [notice, setNotice] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);
  const [expandedKey, setExpandedKey] = useState<string | null>(null);

  const loadArchives = async () => {
    if (!live) return;
    try {
      const data = await fetchAccessArchives();
      setArchiveSummary(data);
    } catch {
      // ignore
    }
  };

  const loadLogs = async () => {
    if (!live) return;
    setLoading(true);
    try {
      const res = await fetchOverviewAccessLogs({
        page,
        page_size: pageSize,
        action: actionFilter,
        q: query,
        date: selectedDate || undefined,
        range: selectedDate ? undefined : range,
      });
      setItems(res.items || []);
      setTotal(res.total || 0);
      setTotalPages(res.total_pages || 1);
      setDecompressed(res.decompressed_archives || []);
    } catch (err) {
      setNotice({ type: 'err', text: err instanceof Error ? err.message : '加载访问记录失败' });
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (!open) return;
    loadArchives();
  }, [open, live]);

  useEffect(() => {
    if (!open) return;
    loadLogs();
  }, [open, live, page, actionFilter, query, range, selectedDate]);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose]);

  if (!open) return null;

  const handleCompress = async (beforeDays: number) => {
    if (!live || compressing) return;
    setCompressing(true);
    setNotice(null);
    try {
      const res = await compressAccessArchives(beforeDays);
      if (res.archived_records === 0) {
        setNotice({ type: 'ok', text: '当前没有需要压缩归档的历史记录（所有符合条件的记录已压缩）。' });
      } else {
        const saved =
          res.raw_bytes > 0 ? (((res.raw_bytes - res.compressed_bytes) / res.raw_bytes) * 100).toFixed(1) : '0';
        setNotice({
          type: 'ok',
          text: `${res.message}（${formatBytes(res.raw_bytes)} → ${formatBytes(res.compressed_bytes)}，节省 ${saved}% 空间）`,
        });
      }
      await loadArchives();
      await loadLogs();
    } catch (err) {
      setNotice({ type: 'err', text: err instanceof Error ? err.message : '历史日志压缩失败' });
    } finally {
      setCompressing(false);
    }
  };

  const applySearch = (e: React.FormEvent) => {
    e.preventDefault();
    setPage(1);
    setQuery(queryInput.trim());
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/70 p-3 backdrop-blur-sm sm:p-5"
      onClick={onClose}
    >
      <div
        className="flex max-h-[90vh] w-full max-w-5xl flex-col overflow-hidden rounded-xl border border-slate-200 bg-white shadow-2xl dark:border-slate-700/80 dark:bg-[#0b1526]"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Modal Header */}
        <div className="flex items-center justify-between border-b border-slate-200 px-5 py-3.5 dark:border-slate-800">
          <div className="flex items-center gap-2.5">
            <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-sky-500/15 text-sky-600 dark:bg-cyan-500/15 dark:text-cyan-300">
              <FileArchive className="h-4 w-4" />
            </div>
            <div>
              <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
                IP 访问历史记录与自动压缩归档
              </h3>
              <p className="text-[11px] text-slate-500 dark:text-slate-400">
                热数据实时检索 · 历史日志按天 Gzip 高压缩归档（.jsonl.gz）· 查看历史自动透明解压
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg p-1.5 text-slate-400 transition hover:bg-slate-100 hover:text-slate-700 dark:hover:bg-slate-800 dark:hover:text-slate-200"
            title="关闭"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Archive Storage Summary & Compression Controls */}
        {live && archiveSummary && (
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200/80 bg-slate-50/80 px-5 py-2.5 text-xs dark:border-slate-800 dark:bg-slate-900/50">
            <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-slate-600 dark:text-slate-300">
              <span className="inline-flex items-center gap-1.5">
                <Database className="h-3.5 w-3.5 text-sky-500" />
                热库记录 <b className="font-mono text-slate-900 dark:text-white">{archiveSummary.hot_record_count}</b> 条
                <span className="text-[11px] text-slate-400">（自动保留近 {archiveSummary.hot_days} 天）</span>
              </span>
              <span className="inline-flex items-center gap-1.5">
                <Archive className="h-3.5 w-3.5 text-emerald-500" />
                已压缩归档 <b className="font-mono text-slate-900 dark:text-white">{archiveSummary.archives.length}</b> 天 /{' '}
                <b className="font-mono text-slate-900 dark:text-white">{archiveSummary.archived_record_count}</b> 条
                {archiveSummary.total_raw_bytes > 0 && (
                  <span className="rounded bg-emerald-500/15 px-1.5 py-0.5 font-mono text-[10px] font-medium text-emerald-700 dark:text-emerald-300">
                    {formatBytes(archiveSummary.total_raw_bytes)} → {formatBytes(archiveSummary.total_compressed_bytes)} · 省{' '}
                    {archiveSummary.saved_percent.toFixed(1)}%
                  </span>
                )}
              </span>
            </div>

            <div className="flex items-center gap-2">
              <button
                type="button"
                disabled={compressing}
                onClick={() => handleCompress(1)}
                className="inline-flex items-center gap-1.5 rounded-lg border border-sky-500/40 bg-sky-500/10 px-2.5 py-1 text-[11px] font-medium text-sky-700 transition hover:bg-sky-500/20 disabled:opacity-50 dark:text-cyan-300"
                title="将今天 00:00 之前的历史 IP 访问记录按天压缩为 .jsonl.gz 归档文件"
              >
                {compressing ? <Loader2 className="h-3 w-3 animate-spin" /> : <Archive className="h-3 w-3" />}
                压缩昨日及更早记录
              </button>
              <button
                type="button"
                disabled={loading}
                onClick={() => {
                  loadArchives();
                  loadLogs();
                }}
                className="inline-flex items-center gap-1 rounded-lg border border-slate-300 bg-white px-2 py-1 text-[11px] text-slate-600 transition hover:border-sky-400 hover:text-sky-600 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-300"
              >
                <RefreshCw className={`h-3 w-3 ${loading ? 'animate-spin' : ''}`} />
                刷新
              </button>
            </div>
          </div>
        )}

        {/* Compressed Archive Date Chips (Click to auto-decompress) */}
        {live && archiveSummary && archiveSummary.archives.length > 0 && (
          <div className="flex flex-wrap items-center gap-1.5 border-b border-slate-200/70 px-5 py-2 text-[11px] dark:border-slate-800/80">
            <span className="text-slate-500 dark:text-slate-400">历史压缩包（点击自动解压查看）：</span>
            {selectedDate && (
              <button
                type="button"
                onClick={() => {
                  setSelectedDate('');
                  setPage(1);
                }}
                className="rounded-md border border-slate-300 bg-slate-100 px-2 py-0.5 text-slate-600 hover:bg-slate-200 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-300"
              >
                返回时间范围
              </button>
            )}
            {archiveSummary.archives.slice(0, 14).map((arch) => {
              const active = selectedDate === arch.archive_date;
              return (
                <button
                  key={arch.archive_date}
                  type="button"
                  onClick={() => {
                    setSelectedDate(active ? '' : arch.archive_date);
                    setPage(1);
                  }}
                  title={`${arch.file_name} · ${arch.record_count} 条 · ${formatBytes(arch.raw_bytes)} → ${formatBytes(arch.compressed_bytes)} (${arch.compression_ratio.toFixed(1)}x)`}
                  className={`inline-flex items-center gap-1 rounded-md border px-2 py-0.5 font-mono transition ${
                    active
                      ? 'border-sky-500 bg-sky-500/15 font-semibold text-sky-700 dark:border-cyan-400 dark:text-cyan-300'
                      : 'border-slate-200 bg-white text-slate-600 hover:border-sky-400 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300'
                  }`}
                >
                  <FileArchive className="h-3 w-3 text-emerald-500" />
                  {arch.archive_date}
                  <span className="text-[10px] opacity-70">({arch.record_count})</span>
                </button>
              );
            })}
          </div>
        )}

        {/* Filter Bar */}
        <div className="flex flex-wrap items-center justify-between gap-2.5 border-b border-slate-200 px-5 py-2.5 dark:border-slate-800">
          <div className="flex flex-wrap items-center gap-2">
            {/* Time range selector */}
            <div className="inline-flex rounded-lg border border-slate-200 bg-slate-100/80 p-0.5 text-xs dark:border-slate-700 dark:bg-slate-900">
              {(
                [
                  { id: '24h', label: '近 24 小时' },
                  { id: '7d', label: '近 7 天' },
                  { id: '30d', label: '近 30 天' },
                  { id: 'all', label: '全部历史' },
                ] as const
              ).map((r) => (
                <button
                  key={r.id}
                  type="button"
                  onClick={() => {
                    setSelectedDate('');
                    setRange(r.id);
                    setPage(1);
                  }}
                  className={`rounded-md px-2.5 py-1 text-[11px] font-medium transition ${
                    !selectedDate && range === r.id
                      ? 'bg-white text-sky-700 shadow-sm dark:bg-slate-800 dark:text-cyan-300'
                      : 'text-slate-500 hover:text-slate-800 dark:text-slate-400 dark:hover:text-slate-200'
                  }`}
                >
                  {r.label}
                </button>
              ))}
            </div>

            {/* Action filter */}
            <div className="inline-flex rounded-lg border border-slate-200 bg-slate-100/80 p-0.5 text-xs dark:border-slate-700 dark:bg-slate-900">
              {(
                [
                  { id: 'all', label: '全部' },
                  { id: 'allow', label: '放行' },
                  { id: 'deny', label: '拒绝' },
                ] as const
              ).map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => {
                    setActionFilter(tab.id);
                    setPage(1);
                  }}
                  className={`rounded-md px-2.5 py-1 text-[11px] font-medium transition ${
                    actionFilter === tab.id
                      ? 'bg-white text-sky-700 shadow-sm dark:bg-slate-800 dark:text-cyan-300'
                      : 'text-slate-500 hover:text-slate-800 dark:text-slate-400 dark:hover:text-slate-200'
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>
          </div>

          <form onSubmit={applySearch} className="relative flex items-center gap-1.5">
            <Search className="pointer-events-none absolute left-2.5 h-3.5 w-3.5 text-slate-400" />
            <input
              value={queryInput}
              onChange={(e) => setQueryInput(e.target.value)}
              placeholder="搜索 IP / 节点 / 详情..."
              className="w-52 rounded-lg border border-slate-300 bg-white py-1 pl-8 pr-2.5 text-xs text-slate-800 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
            />
            <button
              type="submit"
              className="rounded-lg bg-sky-600 px-2.5 py-1 text-xs font-medium text-white hover:bg-sky-500"
            >
              查询
            </button>
          </form>
        </div>

        {/* Notice & Auto-Decompression Indicator */}
        {(notice || decompressed.length > 0) && (
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200/60 bg-slate-50/50 px-5 py-1.5 text-[11px] dark:border-slate-800/60 dark:bg-slate-900/30">
            {decompressed.length > 0 ? (
              <span className="inline-flex items-center gap-1.5 text-emerald-700 dark:text-emerald-300">
                <FileArchive className="h-3.5 w-3.5" />
                已自动解压 {decompressed.length} 个历史压缩归档（
                {decompressed
                  .slice(0, 3)
                  .map((d) => d.file_name)
                  .join('、')}
                {decompressed.length > 3 ? ' 等' : ''}）
              </span>
            ) : (
              <span />
            )}
            {notice && (
              <span className={notice.type === 'err' ? 'text-rose-600 dark:text-rose-400' : 'text-sky-700 dark:text-cyan-300'}>
                {notice.text}
              </span>
            )}
          </div>
        )}

        {/* Paginated Table Body */}
        <div className="flex-1 overflow-y-auto px-5 py-3">
          {!live ? (
            <div className="py-12 text-center text-xs text-slate-500 dark:text-slate-400">
              当前处于演示模式，连接真实中心端后可查看完整历史记录与自动压缩归档。
            </div>
          ) : loading ? (
            <div className="flex items-center justify-center gap-2 py-14 text-xs text-slate-500 dark:text-slate-400">
              <Loader2 className="h-4 w-4 animate-spin text-sky-500" />
              正在查询热库并自动解压匹配的历史归档...
            </div>
          ) : items.length === 0 ? (
            <div className="py-14 text-center text-xs text-slate-500 dark:text-slate-400">
              当前筛选条件下暂无 IP 访问或拦截记录
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full border-collapse text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-200 text-[11px] font-medium text-slate-500 dark:border-slate-800 dark:text-slate-400">
                    <th className="py-2 pr-3">状态</th>
                    <th className="py-2 pr-3">来源 IP</th>
                    <th className="py-2 pr-3">路由（区域 → 节点）</th>
                    <th className="py-2 pr-3">访问方式 / 事件</th>
                    <th className="py-2 pr-3">最后访问时间</th>
                    <th className="py-2 pr-2">存储源</th>
                    <th className="py-2 text-right">链路图</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
                  {items.map((item, idx) => {
                    const isDeny = item.action === 'deny';
                    const rowKey = `${item.id}-${item.last_seen_at}-${idx}`;
                    const isExpanded = expandedKey === rowKey;
                    return (
                      <React.Fragment key={rowKey}>
                        <tr
                          onClick={() => setExpandedKey(isExpanded ? null : rowKey)}
                          className={`cursor-pointer transition ${
                            isExpanded
                              ? 'bg-sky-500/[0.08] dark:bg-cyan-500/[0.1]'
                              : isDeny
                                ? 'bg-rose-500/[0.03] hover:bg-rose-500/[0.07] dark:bg-rose-500/[0.05]'
                                : 'hover:bg-slate-50 dark:hover:bg-slate-800/40'
                          }`}
                        >
                          <td className="whitespace-nowrap py-2 pr-3">
                            <span
                              className={`inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[10px] font-semibold ${
                                isDeny
                                  ? 'bg-rose-500/15 text-rose-600 dark:bg-rose-500/20 dark:text-rose-300'
                                  : 'bg-emerald-500/15 text-emerald-700 dark:bg-emerald-500/20 dark:text-emerald-300'
                              }`}
                            >
                              {isDeny ? <ShieldAlert className="h-3 w-3" /> : <ShieldCheck className="h-3 w-3" />}
                              {isDeny ? '拒绝' : '放行'}
                            </span>
                          </td>
                          <td className="whitespace-nowrap py-2 pr-3 font-mono font-medium text-slate-900 dark:text-slate-100">
                            {item.ip || '-'}
                          </td>
                          <td className="whitespace-nowrap py-2 pr-3 text-slate-600 dark:text-slate-300">
                            <span className="inline-flex items-center gap-1">
                              {item.source}
                              <ArrowRight className="h-3 w-3 text-slate-400" />
                              {item.target_node || item.target}
                            </span>
                          </td>
                          <td className="max-w-[260px] py-2 pr-3">
                            <div className="truncate font-medium text-slate-800 dark:text-slate-200" title={item.access_method || item.service}>
                              {item.access_method || item.service}
                            </div>
                            {item.detail && (
                              <div className="truncate text-[11px] text-slate-500 dark:text-slate-400" title={item.detail}>
                                {item.detail}
                              </div>
                            )}
                          </td>
                          <td className="whitespace-nowrap py-2 pr-3 font-mono text-[11px] text-slate-600 dark:text-slate-300">
                            <span className="inline-flex items-center gap-1">
                              <Clock className="h-3 w-3 text-slate-400" />
                              {item.last_seen_at}
                            </span>
                          </td>
                          <td className="whitespace-nowrap py-2 pr-2">
                            {item.from_archive ? (
                              <span
                                className="inline-flex items-center gap-1 rounded bg-emerald-500/12 px-1.5 py-0.5 font-mono text-[10px] text-emerald-700 dark:text-emerald-300"
                                title={`自动实时解压自 ${item.archive_date}.jsonl.gz`}
                              >
                                <FileArchive className="h-3 w-3" />
                                解压 · {item.archive_date}
                              </span>
                            ) : (
                              <span className="inline-flex items-center gap-1 rounded bg-sky-500/10 px-1.5 py-0.5 text-[10px] text-sky-700 dark:text-cyan-300">
                                <Database className="h-3 w-3" />
                                热库
                              </span>
                            )}
                          </td>
                          <td className="whitespace-nowrap py-2 text-right">
                            <button
                              type="button"
                              onClick={(e) => {
                                e.stopPropagation();
                                setExpandedKey(isExpanded ? null : rowKey);
                              }}
                              className={`inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-[10.5px] font-medium transition ${
                                isExpanded
                                  ? 'border-sky-500 bg-sky-500 text-white'
                                  : 'border-sky-500/35 bg-sky-500/10 text-sky-700 hover:bg-sky-500/20 dark:text-cyan-300'
                              }`}
                            >
                              <GitBranch className="h-3 w-3" />
                              {isExpanded ? '收起' : '链路图'}
                            </button>
                          </td>
                        </tr>
                        {isExpanded && item.route_chain && (
                          <tr>
                            <td colSpan={7} className="bg-slate-50/40 px-2 py-2.5 dark:bg-slate-900/30">
                              <AccessRouteTopology
                                chain={item.route_chain}
                                action={item.action}
                                lastSeenAt={item.last_seen_at}
                              />
                            </td>
                          </tr>
                        )}
                      </React.Fragment>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>

        {/* Modal Footer Pagination */}
        <div className="flex items-center justify-between border-t border-slate-200 px-5 py-2.5 text-xs text-slate-600 dark:border-slate-800 dark:text-slate-400">
          <span>
            共 <b className="font-mono text-slate-900 dark:text-white">{total}</b> 条记录 · 第{' '}
            <b className="font-mono text-slate-900 dark:text-white">{page}</b> / {totalPages} 页
          </span>
          <div className="flex items-center gap-1.5">
            <button
              type="button"
              disabled={page <= 1 || loading}
              onClick={() => setPage((p) => Math.max(1, p - 1))}
              className="inline-flex items-center gap-1 rounded-lg border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 transition hover:border-sky-400 disabled:opacity-40 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200"
            >
              <ChevronLeft className="h-3.5 w-3.5" />
              上一页
            </button>
            <button
              type="button"
              disabled={page >= totalPages || loading}
              onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
              className="inline-flex items-center gap-1 rounded-lg border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 transition hover:border-sky-400 disabled:opacity-40 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200"
            >
              下一页
              <ChevronRight className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
