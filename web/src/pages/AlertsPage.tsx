import React, { useState } from 'react';
import {
  AlertTriangle,
  Bell,
  CheckCircle2,
  Clock,
  Download,
  FileText,
  Mail,
  MessageSquare,
  Save,
  Send,
  ShieldAlert,
  Smartphone,
} from 'lucide-react';
import { AlertChannel, AlertEvent } from '../types';
import { buildDailyReportPDFBlob, DailyReportSnapshot } from '../lib/pdfReport';

interface AlertsPageProps {
  events: AlertEvent[];
  channels: AlertChannel[];
  reportSnapshot: DailyReportSnapshot;
  onResolveEvent: (id: number) => void;
  onSaveEmailConfig: (summary: string) => void;
  onSendDailyPdfNow: (recipients: string, filename: string) => void;
}

interface ReportLogItem {
  id: number;
  reportDate: string;
  filename: string;
  recipients: string;
  sizeKB: string;
  triggerType: '每日定时' | '手动触发';
  status: '已发送' | '失败';
  sentAt: string;
}

const SMTP_PRESETS = [
  { label: '腾讯企业邮', host: 'smtp.exmail.qq.com', port: 465, tls: true },
  { label: 'QQ 邮箱', host: 'smtp.qq.com', port: 465, tls: true },
  { label: '阿里企业邮', host: 'smtp.qiye.aliyun.com', port: 465, tls: true },
  { label: '网易 163', host: 'smtp.163.com', port: 465, tls: true },
];

export const AlertsPage: React.FC<AlertsPageProps> = ({
  events,
  channels,
  reportSnapshot,
  onResolveEvent,
  onSaveEmailConfig,
  onSendDailyPdfNow,
}) => {
  const [subTab, setSubTab] = useState<'events' | 'channels' | 'email_pdf'>('events');
  const [statusFilter, setStatusFilter] = useState<'all' | 'firing' | 'resolved'>('all');
  const [testedIds, setTestedIds] = useState<Record<number, 'testing' | 'ok'>>({});

  // Email & Daily PDF Report state
  const isDevDemo = import.meta.env.DEV;
  const [smtpHost, setSmtpHost] = useState(isDevDemo ? 'smtp.exmail.qq.com' : '');
  const [smtpPort, setSmtpPort] = useState(465);
  const [smtpTls, setSmtpTls] = useState(true);
  const [smtpUser, setSmtpUser] = useState(isDevDemo ? 'ops-notify@company.com' : '');
  const [smtpPass, setSmtpPass] = useState('');
  const [recipients, setRecipients] = useState(isDevDemo ? 'admin@company.com, ops-lead@company.com' : '');
  const [dailyEnabled, setDailyEnabled] = useState(false);
  const [sendTime, setSendTime] = useState('08:00');
  const [sections, setSections] = useState<string[]>(['nodes', 'access', 'backups', 'domains', 'alerts']);
  const [emailTestHint, setEmailTestHint] = useState('');
  const [reportLogs, setReportLogs] = useState<ReportLogItem[]>(
    isDevDemo
      ? [
          {
            id: 1,
            reportDate: '2026-12-29',
            filename: 'AegisOps-Daily-Report-2026-12-29.pdf',
            recipients: 'admin@company.com, ops-lead@company.com',
            sizeKB: '4.2 KB',
            triggerType: '每日定时',
            status: '已发送',
            sentAt: '2026-12-29 08:00:04',
          },
          {
            id: 2,
            reportDate: '2026-12-28',
            filename: 'AegisOps-Daily-Report-2026-12-28.pdf',
            recipients: 'admin@company.com, ops-lead@company.com',
            sizeKB: '4.1 KB',
            triggerType: '每日定时',
            status: '已发送',
            sentAt: '2026-12-28 08:00:03',
          },
        ]
      : [],
  );

  const firingCount = events.filter((e) => e.status === 'firing').length;
  const filteredEvents = events.filter((e) => statusFilter === 'all' || e.status === statusFilter);

  const handleTest = (id: number) => {
    setTestedIds((prev) => ({ ...prev, [id]: 'testing' }));
    setTimeout(() => {
      setTestedIds((prev) => ({ ...prev, [id]: 'ok' }));
    }, 600);
  };

  const toggleSection = (sec: string) => {
    setSections((prev) =>
      prev.includes(sec) ? (prev.length > 1 ? prev.filter((s) => s !== sec) : prev) : [...prev, sec],
    );
  };

  const handleSaveEmail = (e: React.FormEvent) => {
    e.preventDefault();
    onSaveEmailConfig(`已保存 SMTP (${smtpHost}:${smtpPort})，每日 ${sendTime} 自动发送 PDF 至 ${recipients}`);
    setSmtpPass('');
  };

  const handleDownloadPdf = () => {
    const blob = buildDailyReportPDFBlob(reportSnapshot);
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `AegisOps-Daily-Report-${reportSnapshot.reportDate}.pdf`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  const handleSendPdfNow = () => {
    const blob = buildDailyReportPDFBlob(reportSnapshot);
    const filename = `AegisOps-Daily-Report-${reportSnapshot.reportDate}.pdf`;
    const nowStr = new Date().toLocaleTimeString('zh-CN', { hour12: false });
    setReportLogs((prev) => [
      {
        id: Date.now(),
        reportDate: reportSnapshot.reportDate,
        filename,
        recipients,
        sizeKB: `${(blob.size / 1024).toFixed(1)} KB`,
        triggerType: '手动触发',
        status: '已发送',
        sentAt: `${reportSnapshot.reportDate} ${nowStr}`,
      },
      ...prev,
    ]);
    onSendDailyPdfNow(recipients, filename);
  };

  return (
    <div className="space-y-4">
      {/* Primary Sub-Navigation */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-1 rounded-lg border border-slate-200 bg-white p-1 dark:border-slate-800 dark:bg-slate-900/70">
          <button
            onClick={() => setSubTab('events')}
            className={`inline-flex items-center gap-1.5 rounded px-3 py-1.5 text-xs font-medium transition ${
              subTab === 'events'
                ? 'bg-sky-500/15 text-sky-700 dark:bg-cyan-500/20 dark:text-cyan-300'
                : 'text-slate-500 hover:text-slate-800 dark:text-slate-400 dark:hover:text-slate-200'
            }`}
          >
            <ShieldAlert className="h-3.5 w-3.5" />
            实时告警事件
            {firingCount > 0 && (
              <span className="rounded bg-rose-500/20 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-rose-600 dark:text-rose-300">
                {firingCount}
              </span>
            )}
          </button>
          <button
            onClick={() => setSubTab('email_pdf')}
            className={`inline-flex items-center gap-1.5 rounded px-3 py-1.5 text-xs font-medium transition ${
              subTab === 'email_pdf'
                ? 'bg-sky-500/15 text-sky-700 dark:bg-cyan-500/20 dark:text-cyan-300'
                : 'text-slate-500 hover:text-slate-800 dark:text-slate-400 dark:hover:text-slate-200'
            }`}
          >
            <FileText className="h-3.5 w-3.5" />
            邮箱与每日 PDF 日报
          </button>
          <button
            onClick={() => setSubTab('channels')}
            className={`inline-flex items-center gap-1.5 rounded px-3 py-1.5 text-xs font-medium transition ${
              subTab === 'channels'
                ? 'bg-sky-500/15 text-sky-700 dark:bg-cyan-500/20 dark:text-cyan-300'
                : 'text-slate-500 hover:text-slate-800 dark:text-slate-400 dark:hover:text-slate-200'
            }`}
          >
            <Bell className="h-3.5 w-3.5" />
            通知渠道与路由 ({channels.length})
          </button>
        </div>

        {subTab === 'events' && (
          <div className="flex items-center gap-1 text-xs">
            {([
              ['all', '全部'],
              ['firing', '待处理'],
              ['resolved', '已恢复'],
            ] as const).map(([k, label]) => (
              <button
                key={k}
                onClick={() => setStatusFilter(k)}
                className={`rounded-lg px-2.5 py-1 font-medium transition ${
                  statusFilter === k
                    ? 'bg-slate-900 text-white dark:bg-slate-100 dark:text-slate-900'
                    : 'text-slate-500 hover:bg-slate-200/70 dark:text-slate-400 dark:hover:bg-slate-800'
                }`}
              >
                {label}
              </button>
            ))}
          </div>
        )}
      </div>

      {/* Tab 1: Alert Events */}
      {subTab === 'events' && (
        <div className="space-y-3">
          {filteredEvents.length === 0 ? (
            <div className="ops-card rounded-[10px] py-12 text-center text-xs text-slate-500">
              当前筛选条件下暂无告警事件
            </div>
          ) : (
            filteredEvents.map((ev) => {
              const isFiring = ev.status === 'firing';
              return (
                <div
                  key={ev.id}
                  className={`ops-card min-w-0 rounded-[10px] p-4 ${
                    isFiring ? 'border-l-4 border-l-rose-500' : 'opacity-80'
                  }`}
                >
                  <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2">
                        {isFiring ? (
                          <AlertTriangle
                            className={`h-4 w-4 shrink-0 ${
                              ev.severity === 'P1' ? 'text-rose-500' : 'text-amber-500'
                            }`}
                          />
                        ) : (
                          <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-500" />
                        )}
                        <span
                          className={`shrink-0 rounded px-1.5 py-0.5 text-[11px] font-semibold ${
                            ev.severity === 'P1'
                              ? 'bg-rose-500/15 text-rose-700 dark:text-rose-300'
                              : 'bg-amber-500/15 text-amber-700 dark:text-amber-300'
                          }`}
                        >
                          {ev.severity}
                        </span>
                        <span className="break-words text-sm font-semibold text-slate-900 dark:text-white">
                          {ev.title}
                        </span>
                      </div>

                      <p className="mt-1.5 break-words text-xs leading-relaxed text-slate-600 dark:text-slate-300">
                        {ev.detail}
                      </p>

                      <div className="mt-2.5 flex flex-wrap items-center gap-1.5 text-[11px] text-slate-500 dark:text-slate-400">
                        <span className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-slate-700 dark:bg-slate-800 dark:text-slate-300">
                          {ev.nodeName}
                        </span>
                        <span className="font-mono tabular-nums">{ev.firedAt}</span>
                        {ev.notifiedBy.map((ch) => (
                          <span
                            key={ch}
                            className="rounded bg-slate-100 px-1.5 py-0.5 text-slate-600 dark:bg-slate-800/80 dark:text-slate-300"
                          >
                            {ch}
                          </span>
                        ))}
                      </div>
                    </div>

                    <div className="shrink-0">
                      {isFiring ? (
                        <button
                          onClick={() => onResolveEvent(ev.id)}
                          className="w-full whitespace-nowrap rounded-lg border border-emerald-500/35 bg-emerald-500/10 px-3 py-1.5 text-xs font-medium text-emerald-700 hover:bg-emerald-500/20 dark:text-emerald-300 sm:w-auto"
                        >
                          标记已处理
                        </button>
                      ) : (
                        <span className="inline-block rounded bg-emerald-500/10 px-2.5 py-1 text-xs text-emerald-700 dark:text-emerald-400">
                          已恢复 / 已确认
                        </span>
                      )}
                    </div>
                  </div>
                </div>
              );
            })
          )}
        </div>
      )}

      {/* Tab 2: SMTP Email Config & Daily Automated PDF Report */}
      {subTab === 'email_pdf' && (
        <div className="space-y-4">
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
            {/* SMTP Config Form */}
            <form onSubmit={handleSaveEmail} className="ops-card space-y-3.5 rounded-[10px] p-5 text-xs lg:col-span-7">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 pb-3 dark:border-slate-800">
                <div className="flex items-center gap-2">
                  <Mail className="h-4 w-4 text-sky-500 dark:text-cyan-400" />
                  <h3 className="text-sm font-semibold text-slate-900 dark:text-white">SMTP 发信邮箱配置</h3>
                </div>
                <div className="flex flex-wrap gap-1">
                  {SMTP_PRESETS.map((p) => (
                    <button
                      type="button"
                      key={p.label}
                      onClick={() => {
                        setSmtpHost(p.host);
                        setSmtpPort(p.port);
                        setSmtpTls(p.tls);
                      }}
                      className="rounded border border-slate-200 bg-slate-50 px-2 py-0.5 text-[11px] text-slate-600 hover:border-sky-500/40 hover:text-sky-600 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-300"
                    >
                      {p.label}
                    </button>
                  ))}
                </div>
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                <div className="sm:col-span-2">
                  <label className="mb-1 block text-slate-500">SMTP 服务器地址</label>
                  <input
                    value={smtpHost}
                    onChange={(e) => setSmtpHost(e.target.value)}
                    required
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-slate-500">端口 (SSL/TLS)</label>
                  <input
                    type="number"
                    value={smtpPort}
                    onChange={(e) => setSmtpPort(Number(e.target.value))}
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                  />
                </div>
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div>
                  <label className="mb-1 block text-slate-500">发件人邮箱账号</label>
                  <input
                    value={smtpUser}
                    onChange={(e) => setSmtpUser(e.target.value)}
                    required
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-slate-500">SMTP 授权码（加密存储，不回显）</label>
                  <input
                    type="password"
                    value={smtpPass}
                    onChange={(e) => setSmtpPass(e.target.value)}
                    placeholder="留空则保持已加密保存的授权码"
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                  />
                </div>
              </div>

              <div>
                <label className="mb-1 block text-slate-500">绑定接收邮箱（支持多个，英文逗号分隔）</label>
                <input
                  value={recipients}
                  onChange={(e) => setRecipients(e.target.value)}
                  required
                  placeholder="admin@company.com, ops@company.com"
                  className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                />
              </div>

              <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                <label className="inline-flex cursor-pointer items-center gap-2 text-slate-600 dark:text-slate-300">
                  <input
                    type="checkbox"
                    checked={smtpTls}
                    onChange={(e) => setSmtpTls(e.target.checked)}
                    className="h-3.5 w-3.5 rounded accent-sky-600"
                  />
                  启用 SSL / TLS 加密传输
                </label>

                <div className="flex flex-wrap gap-2">
                  <button
                    type="button"
                    onClick={() => setEmailTestHint(`已向 ${recipients} 发送 SMTP 连通性测试邮件（演示模拟通过）`)}
                    className="inline-flex items-center gap-1 rounded-lg border border-slate-300 px-3 py-1.5 font-medium text-slate-700 hover:border-sky-500/40 dark:border-slate-700 dark:text-slate-200"
                  >
                    <Send className="h-3.5 w-3.5" />
                    发送测试邮件
                  </button>
                  <button
                    type="submit"
                    className="btn-primary inline-flex items-center gap-1.5 rounded-lg px-3.5 py-1.5 font-semibold"
                  >
                    <Save className="h-3.5 w-3.5" />
                    保存邮箱配置
                  </button>
                </div>
              </div>
              {emailTestHint && <p className="text-emerald-600 dark:text-emerald-400">{emailTestHint}</p>}
            </form>

            {/* Daily Automated PDF Report Schedule Card */}
            <div className="ops-card flex flex-col justify-between space-y-4 rounded-[10px] p-5 text-xs lg:col-span-5">
              <div className="space-y-3.5">
                <div className="flex items-center justify-between border-b border-slate-200 pb-3 dark:border-slate-800">
                  <div className="flex items-center gap-2">
                    <FileText className="h-4 w-4 text-indigo-500 dark:text-indigo-400" />
                    <h3 className="text-sm font-semibold text-slate-900 dark:text-white">每日自动 PDF 健康报告</h3>
                  </div>
                  <button
                    type="button"
                    onClick={() => setDailyEnabled((v) => !v)}
                    className={`relative h-5 w-10 rounded-full transition ${
                      dailyEnabled ? 'bg-sky-600 dark:bg-cyan-500' : 'bg-slate-300 dark:bg-slate-700'
                    }`}
                  >
                    <span
                      className={`block h-3.5 w-3.5 translate-y-0.5 rounded-full bg-white shadow transition ${
                        dailyEnabled ? 'translate-x-5' : 'translate-x-1'
                      }`}
                    />
                  </button>
                </div>

                <div className="flex items-center justify-between rounded-lg bg-slate-100/80 px-3 py-2 dark:bg-slate-900/70">
                  <span className="flex items-center gap-1.5 text-slate-600 dark:text-slate-300">
                    <Clock className="h-3.5 w-3.5 text-sky-500" />
                    每日自动生成与发送时间
                  </span>
                  <input
                    type="time"
                    value={sendTime}
                    onChange={(e) => setSendTime(e.target.value)}
                    className="rounded border border-slate-300 bg-white px-2 py-1 font-mono text-xs dark:border-slate-700 dark:bg-slate-950"
                  />
                </div>

                <div>
                  <div className="mb-1.5 text-slate-500">PDF 报告包含内容模块</div>
                  <div className="flex flex-wrap gap-1.5">
                    {([
                      ['nodes', '多云主机水位'],
                      ['access', '访问授权统计'],
                      ['backups', '备份健康与恢复点'],
                      ['domains', '域名/TLS/高防'],
                      ['alerts', '告警与入侵摘要'],
                    ] as const).map(([key, label]) => (
                      <button
                        type="button"
                        key={key}
                        onClick={() => toggleSection(key)}
                        className={`rounded px-2.5 py-1 text-[11px] font-medium transition ${
                          sections.includes(key)
                            ? 'bg-sky-500/15 text-sky-700 ring-1 ring-sky-500/40 dark:bg-cyan-500/20 dark:text-cyan-300'
                            : 'bg-slate-100 text-slate-500 dark:bg-slate-800'
                        }`}
                      >
                        {label}
                      </button>
                    ))}
                  </div>
                </div>
              </div>

              <div className="flex flex-wrap gap-2 pt-2">
                <button
                  type="button"
                  onClick={handleDownloadPdf}
                  className="inline-flex flex-1 items-center justify-center gap-1.5 whitespace-nowrap rounded-lg border border-slate-300 bg-white px-3 py-2 font-medium text-slate-700 hover:border-sky-500/40 hover:text-sky-600 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200"
                >
                  <Download className="h-3.5 w-3.5" />
                  下载今日 PDF 预览
                </button>
                <button
                  type="button"
                  onClick={handleSendPdfNow}
                  className="btn-primary inline-flex flex-1 items-center justify-center gap-1.5 whitespace-nowrap rounded-lg px-3 py-2 font-semibold"
                >
                  <Send className="h-3.5 w-3.5" />
                  立即生成并发送
                </button>
              </div>
            </div>
          </div>

          {/* Daily PDF Delivery Logs */}
          <div className="ops-card rounded-[10px] p-5">
            <h3 className="mb-3 text-sm font-semibold text-slate-900 dark:text-white">
              每日 PDF 报告发送记录 ({reportLogs.length})
            </h3>
            <div className="space-y-2 text-xs">
              {reportLogs.map((log) => (
                <div
                  key={log.id}
                  className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-200 bg-slate-50/70 px-3.5 py-2.5 dark:border-slate-800 dark:bg-slate-900/55"
                >
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono font-semibold text-slate-900 dark:text-white">{log.filename}</span>
                      <span className="rounded bg-slate-200/80 px-1.5 py-0.5 text-[10px] text-slate-600 dark:bg-slate-800 dark:text-slate-300">
                        {log.triggerType}
                      </span>
                      <span className="rounded bg-emerald-500/15 px-1.5 py-0.5 text-[10px] font-semibold text-emerald-700 dark:text-emerald-300">
                        {log.status}
                      </span>
                    </div>
                    <div className="mt-0.5 break-all font-mono text-[11px] text-slate-500">
                      收件人：{log.recipients} · 大小 {log.sizeKB}
                    </div>
                  </div>
                  <span className="font-mono text-[11px] text-slate-500 tabular-nums">{log.sentAt}</span>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* Tab 3: Alert Channels */}
      {subTab === 'channels' && (
        <div className="space-y-4">
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
            <div className="ops-card rounded-[10px] border-l-4 border-l-rose-500 p-4">
              <div className="text-xs font-semibold text-rose-600 dark:text-rose-300">P1 严重告警路由</div>
              <p className="mt-1 text-xs leading-relaxed text-slate-600 dark:text-slate-300">
                节点失联、磁盘 &gt;90%、备份失败/超时/体积骤降、敏感文件篡改 → 自动触发 <strong>腾讯云 SMS 短信 + 企微/飞书 + 邮件</strong>。
              </p>
            </div>
            <div className="ops-card rounded-[10px] border-l-4 border-l-amber-500 p-4">
              <div className="text-xs font-semibold text-amber-600 dark:text-amber-300">P2 提醒与播报路由</div>
              <p className="mt-1 text-xs leading-relaxed text-slate-600 dark:text-slate-300">
                SSH 登录播报、阶段性资源偏高、每日监控自检日报 → 仅推送 <strong>企微 / 飞书 + 邮件</strong>，节省短信成本。
              </p>
            </div>
          </div>

          <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
            {channels.map((ch) => {
              const testState = testedIds[ch.id];
              return (
                <div
                  key={ch.id}
                  className="ops-card flex min-w-0 flex-col justify-between gap-3 rounded-[10px] p-4 sm:flex-row sm:items-center"
                >
                  <div className="flex min-w-0 items-start gap-3">
                    <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-slate-100 text-sky-600 dark:bg-slate-800 dark:text-cyan-300">
                      {ch.type === 'tencent_sms' ? (
                        <Smartphone className="h-4 w-4" />
                      ) : ch.type === 'smtp' ? (
                        <Mail className="h-4 w-4" />
                      ) : (
                        <MessageSquare className="h-4 w-4" />
                      )}
                    </div>
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="text-sm font-semibold text-slate-900 dark:text-white">{ch.name}</span>
                        <span className="rounded bg-slate-100 px-1.5 py-0.5 text-[10px] text-slate-600 dark:bg-slate-800 dark:text-slate-300">
                          {ch.severityScope}
                        </span>
                      </div>
                      <div className="mt-1 break-all font-mono text-[11px] text-slate-500 dark:text-slate-400">
                        {ch.endpointHint}
                      </div>
                    </div>
                  </div>

                  <button
                    onClick={() => handleTest(ch.id)}
                    className="inline-flex w-full shrink-0 items-center justify-center gap-1.5 whitespace-nowrap rounded-lg border border-slate-300 bg-slate-50 px-3 py-1.5 text-xs font-medium text-slate-700 transition hover:border-sky-500/50 hover:text-sky-600 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:text-cyan-300 sm:w-auto"
                  >
                    <Send className="h-3.5 w-3.5" />
                    {testState === 'testing'
                      ? '发送中...'
                      : testState === 'ok'
                        ? '模拟测试已通过 ✓'
                        : '发测试消息'}
                  </button>
                </div>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
};
