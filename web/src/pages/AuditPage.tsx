import React, { useState } from 'react';
import { FileClock, Search } from 'lucide-react';
import { AuditLog } from '../types';

interface AuditPageProps {
  logs: AuditLog[];
}

const ACTION_META: Record<string, { label: string; cls: string }> = {
  grant_ip: { label: '动态放行', cls: 'bg-sky-500/15 text-sky-700 dark:text-cyan-300' },
  grant_fixed_ip: { label: '固定白名单', cls: 'bg-indigo-500/15 text-indigo-700 dark:text-indigo-300' },
  revoke_ip: { label: '手动撤销', cls: 'bg-rose-500/15 text-rose-700 dark:text-rose-300' },
  expire_ip: { label: '到期回收', cls: 'bg-amber-500/15 text-amber-700 dark:text-amber-300' },
  ssh_login: { label: 'SSH 登录', cls: 'bg-violet-500/15 text-violet-700 dark:text-violet-300' },
  file_tamper: { label: '文件篡改', cls: 'bg-rose-500/20 text-rose-700 dark:text-rose-300' },
  high_cpu_process: { label: '高耗进程', cls: 'bg-rose-500/20 text-rose-700 dark:text-rose-300' },
  backup_trigger: { label: '触发备份', cls: 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300' },
  resolve_alert: { label: '处理告警', cls: 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300' },
  add_node: { label: '纳管节点', cls: 'bg-sky-500/15 text-sky-700 dark:text-cyan-300' },
  dns_account_create: { label: 'DNS 账号', cls: 'bg-sky-500/15 text-sky-700 dark:text-cyan-300' },
  dns_sync: { label: 'DNS 同步', cls: 'bg-indigo-500/15 text-indigo-700 dark:text-indigo-300' },
  dns_record_write: { label: '修改解析', cls: 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300' },
  dns_record_delete: { label: '删除解析', cls: 'bg-rose-500/15 text-rose-700 dark:text-rose-300' },
  dns_failover_drill: { label: '切换演练', cls: 'bg-amber-500/15 text-amber-700 dark:text-amber-300' },
  email_config_update: { label: '邮箱配置', cls: 'bg-sky-500/15 text-sky-700 dark:text-cyan-300' },
  daily_pdf_send: { label: 'PDF 日报', cls: 'bg-indigo-500/15 text-indigo-700 dark:text-indigo-300' },
  login: { label: '大盘登录', cls: 'bg-slate-500/15 text-slate-700 dark:text-slate-300' },
  file_check: { label: '基线巡检', cls: 'bg-amber-500/15 text-amber-700 dark:text-amber-300' },
};

const FALLBACK_META = {
  label: '系统事件',
  cls: 'bg-slate-500/15 text-slate-600 dark:text-slate-300',
};

export const AuditPage: React.FC<AuditPageProps> = ({ logs }) => {
  const [query, setQuery] = useState('');
  const [actionFilter, setActionFilter] = useState<string>('all');

  const filtered = logs.filter((l) => {
    const matchAction = actionFilter === 'all' || l.action === actionFilter;
    const q = query.trim().toLowerCase();
    const matchQuery =
      !q ||
      l.actor.toLowerCase().includes(q) ||
      l.clientIp.toLowerCase().includes(q) ||
      l.target.toLowerCase().includes(q) ||
      l.detail.toLowerCase().includes(q);
    return matchAction && matchQuery;
  });

  return (
    <div className="ops-card rounded-[10px] p-4 md:p-5">
      {/* Header & Filters */}
      <div className="mb-4 flex flex-col gap-3 md:flex-row md:items-center md:justify-between">
        <div className="flex items-center gap-2">
          <FileClock className="h-4 w-4 text-sky-500 dark:text-cyan-400" />
          <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
            安全与操作审计日志（最近 200 条 · 匹配 {filtered.length} 条）
          </h3>
        </div>

        <div className="flex flex-col gap-2 sm:flex-row">
          <select
            value={actionFilter}
            onChange={(e) => setActionFilter(e.target.value)}
            className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-800 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200"
          >
            <option value="all">全部动作类型</option>
            <option value="grant_ip">动态放行</option>
            <option value="grant_fixed_ip">固定白名单</option>
            <option value="revoke_ip">手动撤销</option>
            <option value="expire_ip">到期回收</option>
            <option value="ssh_login">SSH 登录</option>
            <option value="backup_trigger">触发备份</option>
            <option value="resolve_alert">处理告警</option>
            <option value="login">大盘登录</option>
          </select>

          <div className="relative">
            <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-400" />
            <input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="搜索操作人、IP 或详情..."
              className="w-full rounded-lg border border-slate-300 bg-white py-1.5 pl-8 pr-3 text-xs text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white sm:w-56"
            />
          </div>
        </div>
      </div>

      {filtered.length === 0 ? (
        <div className="rounded-lg border border-dashed border-slate-300 py-10 text-center text-xs text-slate-500 dark:border-slate-700">
          未找到匹配的审计日志记录
        </div>
      ) : (
        /* Executive Vertical Timeline */
        <div className="relative space-y-3 pl-5 before:absolute before:bottom-3 before:left-[7px] before:top-3 before:w-px before:bg-slate-200 dark:before:bg-slate-800">
          {filtered.map((log) => {
            const meta = ACTION_META[log.action] ?? FALLBACK_META;
            return (
              <div
                key={log.id}
                className="relative rounded-lg border border-slate-200/80 bg-slate-50/70 p-4 transition hover:border-sky-500/35 dark:border-slate-800 dark:bg-slate-900/55"
              >
                <span className="absolute -left-[18px] top-5 h-2.5 w-2.5 rounded-full border-2 border-white bg-sky-500 dark:border-[#0B111F] dark:bg-cyan-400" />
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className={`rounded-lg px-2 py-0.5 text-[11px] font-semibold ${meta.cls}`}>
                      {meta.label}
                    </span>
                    <span className="font-mono text-xs font-semibold text-slate-800 dark:text-slate-100">
                      {log.actor}
                    </span>
                    <span className="text-xs text-slate-400">→</span>
                    <span className="break-all font-mono text-xs text-sky-700 dark:text-cyan-300">
                      {log.target}
                    </span>
                  </div>
                  <span className="font-mono text-[11px] text-slate-500 tabular-nums">{log.createdAt}</span>
                </div>

                <p className="mt-2 break-words text-xs leading-relaxed text-slate-600 dark:text-slate-300">{log.detail}</p>

                <div className="mt-2 text-[11px] text-slate-500">
                  请求来源 IP：<span className="font-mono text-slate-700 dark:text-slate-300">{log.clientIp}</span>
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
};
