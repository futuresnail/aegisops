import React, { useEffect, useState } from 'react';
import { RefreshCw, RotateCw, Server } from 'lucide-react';
import { fetchAccessDeliveries, NodeDeliveryDTO, retryAccessDelivery } from '../lib/apiClient';

const STATUS_META: Record<string, { label: string; cls: string }> = {
  applied: { label: '已应用', cls: 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300' },
  monitor_only: { label: '仅监控', cls: 'bg-sky-500/15 text-sky-700 dark:text-cyan-300' },
  queued: { label: '排队中', cls: 'bg-indigo-500/15 text-indigo-700 dark:text-indigo-300' },
  offline: { label: '节点离线', cls: 'bg-slate-200 text-slate-700 dark:bg-slate-800 dark:text-slate-300' },
  timeout: { label: '回执超时', cls: 'bg-amber-500/15 text-amber-700 dark:text-amber-300' },
  partial_failed: { label: '部分失败', cls: 'bg-rose-500/15 text-rose-700 dark:text-rose-300' },
  unsupported: { label: '不支持', cls: 'bg-amber-500/15 text-amber-700 dark:text-amber-300' },
  received: { label: '已收到', cls: 'bg-sky-500/15 text-sky-700 dark:text-cyan-300' },
  running: { label: '执行中', cls: 'bg-indigo-500/15 text-indigo-700 dark:text-indigo-300' },
  succeeded: { label: '已完成', cls: 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300' },
  failed: { label: '失败', cls: 'bg-rose-500/15 text-rose-700 dark:text-rose-300' },
};

export const AccessDeliveriesCard: React.FC = () => {
  const [items, setItems] = useState<NodeDeliveryDTO[]>([]);
  const [loading, setLoading] = useState(false);
  const [retryingId, setRetryingId] = useState<number | null>(null);

  const load = async () => {
    setLoading(true);
    try {
      const list = await fetchAccessDeliveries();
      setItems(Array.isArray(list) ? list : []);
    } catch {
      // Offline demo mode or unauthenticated: show empty gracefully
      setItems([]);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void load();
  }, []);

  const handleRetry = async (id: number) => {
    setRetryingId(id);
    try {
      await retryAccessDelivery(id);
      await load();
    } finally {
      setRetryingId(null);
    }
  };

  return (
    <div className="ops-card rounded-[10px] p-4 md:p-5">
      <div className="flex items-center justify-between gap-2 border-b border-slate-200 pb-3 dark:border-slate-800">
        <div className="flex items-center gap-2">
          <Server className="h-4 w-4 text-sky-600 dark:text-cyan-400" />
          <h3 className="text-sm font-semibold text-slate-900 dark:text-white">逐节点策略应用回执 (ACK) 与失败重试</h3>
        </div>
        <button
          type="button"
          onClick={() => void load()}
          disabled={loading}
          className="inline-flex items-center gap-1 rounded-lg border border-slate-300 px-2.5 py-1 text-xs text-slate-600 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
          刷新
        </button>
      </div>

      {items.length === 0 ? (
        <p className="py-4 text-center text-xs text-slate-500">
          暂无逐节点下发回执记录（真实后端下发授权或备份指令后，此处实时展示目标节点应用状态、耗时与失败重试）
        </p>
      ) : (
        <div className="mt-3 overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-200 text-[11px] text-slate-500 dark:border-slate-800">
                <th className="py-2 pr-3">节点</th>
                <th className="py-2 pr-3">策略版本 / 指令</th>
                <th className="py-2 pr-3">应用状态</th>
                <th className="py-2 pr-3">耗时</th>
                <th className="py-2 pr-3">回执说明</th>
                <th className="py-2 text-right">操作</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
              {items.slice(0, 15).map((d) => {
                const st = STATUS_META[d.status] || { label: d.status, cls: 'bg-slate-200 text-slate-700' };
                const canRetry = ['offline', 'timeout', 'partial_failed', 'failed'].includes(d.status);
                return (
                  <tr key={d.id}>
                    <td className="py-2 pr-3 font-mono font-medium text-slate-800 dark:text-slate-200">
                      {d.node_name || `#${d.node_id}`}
                    </td>
                    <td className="py-2 pr-3 font-mono text-[11px] text-slate-500">
                      {d.policy_version > 0 ? `v${d.policy_version}` : d.command_type} · {d.command_id.slice(0, 14)}
                    </td>
                    <td className="py-2 pr-3">
                      <span className={`inline-flex rounded-full px-2 py-0.5 text-[11px] font-medium ${st.cls}`}>
                        {st.label}
                      </span>
                    </td>
                    <td className="py-2 pr-3 font-mono text-[11px] text-slate-500 tabular-nums">
                      {d.duration_ms > 0 ? `${d.duration_ms}ms` : '--'}
                    </td>
                    <td className="max-w-xs truncate py-2 pr-3 text-[11px] text-slate-600 dark:text-slate-400" title={d.message}>
                      {d.message || '--'}
                    </td>
                    <td className="py-2 text-right">
                      {canRetry && (
                        <button
                          type="button"
                          disabled={retryingId === d.id}
                          onClick={() => void handleRetry(d.id)}
                          className="inline-flex items-center gap-1 rounded-md border border-sky-500/35 bg-sky-500/10 px-2 py-1 text-[11px] font-medium text-sky-700 hover:bg-sky-500/20 disabled:opacity-50 dark:text-cyan-300"
                        >
                          <RotateCw className={`h-3 w-3 ${retryingId === d.id ? 'animate-spin' : ''}`} />
                          重试
                        </button>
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
  );
};
