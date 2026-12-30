import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Cloud,
  Globe,
  Info,
  KeyRound,
  Link2,
  Lock,
  Pencil,
  Play,
  Plus,
  Power,
  RefreshCw,
  RotateCcw,
  Search,
  Server,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  X,
  Zap,
} from 'lucide-react';
import {
  checkDDoSAlignment,
  correlateDomainRecords,
  DDoSProfileItem,
  DNSAccountItem,
  DNSChangeItem,
  DNSProviderType,
  DNSRecordItem,
  evaluateFailoverDrill,
  FailoverDrillPolicy,
  ManagedDomainItem,
  redactTxtValue,
} from '../lib/dnsEngine';
import { ServerNode } from '../types';

interface DomainsPageProps {
  nodes: ServerNode[];
  accounts: DNSAccountItem[];
  domains: ManagedDomainItem[];
  changes: DNSChangeItem[];
  ddosProfiles: DDoSProfileItem[];
  failoverPolicies: FailoverDrillPolicy[];
  onAddAccount: (
    acct: DNSAccountItem,
    manualDomains?: string[],
    credentials?: { accessKeyId: string; secret: string },
  ) => void | Promise<void>;
  onToggleAccountMode?: (accountId: number, readOnlyOnly: boolean) => void | Promise<void>;
  onSyncDomain: (domainId: number) => void;
  onSaveRecord: (domainId: number, record: DNSRecordItem, isEdit: boolean) => void;
  onToggleRecord: (domainId: number, recordId: string) => void;
  onDeleteRecord: (domainId: number, recordId: string) => void;
  onManualCorrelate: (domainId: number, nodeId: number | null) => void;
  onAckChange: (changeId: number) => void;
  onSetManualExpiry: (domainId: number, registrar: string, expiresAt: string) => void;
  onRecordDrillAudit: (summary: string) => void;
}

const PROVIDER_META: Record<DNSProviderType, { label: string; badge: string }> = {
  aliyun: { label: '阿里云 DNS', badge: 'bg-orange-500/15 text-orange-700 dark:text-orange-300' },
  dnspod: { label: '腾讯云 DNSPod', badge: 'bg-sky-500/15 text-sky-700 dark:text-sky-300' },
  cloudflare: { label: 'Cloudflare', badge: 'bg-amber-500/15 text-amber-700 dark:text-amber-300' },
};

export const DomainsPage: React.FC<DomainsPageProps> = ({
  nodes,
  accounts,
  domains,
  changes,
  ddosProfiles,
  failoverPolicies,
  onAddAccount,
  onToggleAccountMode,
  onSyncDomain,
  onSaveRecord,
  onToggleRecord,
  onDeleteRecord,
  onManualCorrelate,
  onAckChange,
  onSetManualExpiry,
  onRecordDrillAudit,
}) => {
  const [subTab, setSubTab] = useState<'dns' | 'correlation' | 'alerts' | 'failover'>('dns');
  const [accountFilter, setAccountFilter] = useState<number | 'all'>('all');
  const [selectedDomainId, setSelectedDomainId] = useState<number>(domains[0]?.id ?? 0);
  const [recordQuery, setRecordQuery] = useState('');
  const [recordTypeFilter, setRecordTypeFilter] = useState<string>('ALL');
  const [recordPage, setRecordPage] = useState(1);
  const [syncingId, setSyncingId] = useState<number | null>(null);

  // Add Read-Only Account Modal
  const [showAcctModal, setShowAcctModal] = useState(false);
  const [acctAlias, setAcctAlias] = useState('');
  const [acctProvider, setAcctProvider] = useState<DNSProviderType>('aliyun');
  const [acctDiscovery, setAcctDiscovery] = useState<'auto' | 'manual'>('auto');
  const [acctReadOnly, setAcctReadOnly] = useState(false);
  const [acctManualDomains, setAcctManualDomains] = useState('');
  const [acctKeyId, setAcctKeyId] = useState('');
  const [acctSecret, setAcctSecret] = useState('');
  const [acctTestMsg, setAcctTestMsg] = useState('');

  // Controlled Read-Write Record Modal (Create / Edit + Quick-bind to Node or DDoS target)
  const [showRecModal, setShowRecModal] = useState(false);
  const [editingRecId, setEditingRecId] = useState<string | null>(null);
  const [recRR, setRecRR] = useState('');
  const [recType, setRecType] = useState<DNSRecordItem['type']>('A');
  const [recValue, setRecValue] = useState('');
  const [recTTL, setRecTTL] = useState(600);
  const [recLine, setRecLine] = useState('默认');
  const [recProxied, setRecProxied] = useState(false);
  const [recRemark, setRecRemark] = useState('');

  // Baota-style One-Click Resolve to Current Server Public IP Modal
  const detectedCenterIp =
    typeof window !== 'undefined' && /^\d{1,3}(\.\d{1,3}){3}$/.test(window.location.hostname)
      ? window.location.hostname
      : '';
  const [showQuickIpModal, setShowQuickIpModal] = useState(false);
  const [quickRR, setQuickRR] = useState('www');
  const [quickNodeId, setQuickNodeId] = useState<number>(nodes[0]?.id ?? 0);
  const [quickTargetIp, setQuickTargetIp] = useState<string>(() => nodes[0]?.publicIp || detectedCenterIp);
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);

  // Ticket 33 manual expiry editor
  const [manualExpDomainId, setManualExpDomainId] = useState<number | null>(null);
  const [manualExpDate, setManualExpDate] = useState('2027-06-30');
  const [manualExpRegistrar, setManualExpRegistrar] = useState('Namecheap');

  // Ticket 34 Failover Drill interactive controls
  const activePolicy = failoverPolicies[0];
  const [drillBackupTarget, setDrillBackupTarget] = useState(activePolicy?.backupTarget ?? '203.0.113.99');
  const [drillProbes, setDrillProbes] = useState([
    { region: '广州探针', healthy: false },
    { region: '上海探针', healthy: false },
    { region: '香港探针', healthy: true },
  ]);
  const [drillConsecutive, setDrillConsecutive] = useState(3);
  const [drillCooldownElapsed, setDrillCooldownElapsed] = useState(360);
  const [drillResult, setDrillResult] = useState<ReturnType<typeof evaluateFailoverDrill> | null>(null);
  const [rolledBack, setRolledBack] = useState(false);

  const visibleDomains = domains.filter((d) => accountFilter === 'all' || d.accountId === accountFilter);
  const selectedDomain = visibleDomains.find((d) => d.id === selectedDomainId) ?? visibleDomains[0] ?? null;
  const selectedAccount = selectedDomain ? accounts.find((a) => a.id === selectedDomain.accountId) : null;
  const canWriteSelected = Boolean(selectedAccount && !selectedAccount.readOnlyOnly);

  const openCreateRecord = () => {
    setEditingRecId(null);
    setRecRR('');
    setRecType('A');
    setRecValue('');
    setRecTTL(600);
    setRecLine(selectedDomain?.provider === 'cloudflare' ? 'global' : '默认');
    setRecProxied(false);
    setRecRemark('');
    setShowRecModal(true);
  };

  const openEditRecord = (r: DNSRecordItem) => {
    setEditingRecId(r.id);
    setRecRR(r.rr);
    setRecType(r.type);
    setRecValue(r.value);
    setRecTTL(r.ttl);
    setRecLine(r.line);
    setRecProxied(r.proxied);
    setRecRemark(r.remark ?? '');
    setShowRecModal(true);
  };

  const handleApplyQuickTarget = (val: string) => {
    if (!val) return;
    const [kind, target, label] = val.split('|');
    setRecValue(target);
    setRecType(target.includes('.') && !/^\d+\.\d+\.\d+\.\d+$/.test(target) ? 'CNAME' : 'A');
    if (!recRemark) {
      setRecRemark(kind === 'ddos' ? `关联高防: ${label}` : `关联主机: ${label}`);
    }
  };

  const handleQuickResolveSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedDomain || !quickRR.trim()) return;
    const node = nodes.find((n) => n.id === quickNodeId);
    const targetIp = quickTargetIp.trim() || node?.publicIp || detectedCenterIp;
    if (!targetIp) return;
    onSaveRecord(
      selectedDomain.id,
      {
        id: `rec_${Date.now()}`,
        rr: quickRR.trim(),
        type: 'A',
        value: targetIp,
        line: selectedDomain.provider === 'cloudflare' ? 'global' : '默认',
        ttl: 600,
        enabled: true,
        proxied: false,
        remark: node ? `一键解析到 ${node.name} (${node.provider})` : `一键解析到当前服务器 (${targetIp})`,
      },
      false,
    );
    setShowQuickIpModal(false);
  };

  const handleSaveRecordSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedDomain || !recRR.trim() || !recValue.trim()) return;
    onSaveRecord(
      selectedDomain.id,
      {
        id: editingRecId ?? `rec_${Date.now()}`,
        rr: recRR.trim(),
        type: recType,
        value: recValue.trim(),
        line: recLine.trim() || '默认',
        ttl: recTTL,
        enabled: true,
        proxied: recProxied,
        remark: recRemark.trim(),
      },
      Boolean(editingRecId),
    );
    setShowRecModal(false);
  };

  const filteredRecords = useMemo(() => {
    if (!selectedDomain) return [];
    const q = recordQuery.trim().toLowerCase();
    return selectedDomain.records.filter((r) => {
      const okType = recordTypeFilter === 'ALL' || r.type === recordTypeFilter;
      const okQ =
        !q ||
        r.rr.toLowerCase().includes(q) ||
        r.value.toLowerCase().includes(q) ||
        (r.remark ?? '').toLowerCase().includes(q);
      return okType && okQ;
    });
  }, [selectedDomain, recordQuery, recordTypeFilter]);

  const pageSize = 5;
  const totalPages = Math.max(1, Math.ceil(filteredRecords.length / pageSize));
  const pagedRecords = filteredRecords.slice((recordPage - 1) * pageSize, recordPage * pageSize);

  const unackedChanges = changes.filter((c) => !c.acknowledged).length;

  const handleSync = (domainId: number) => {
    setSyncingId(domainId);
    setTimeout(() => {
      onSyncDomain(domainId);
      setSyncingId(null);
    }, 500);
  };

  const handleCreateAccount = (e: React.FormEvent) => {
    e.preventDefault();
    if (!acctAlias.trim() || !acctSecret.trim()) return;
    const masked =
      acctKeyId.trim().length > 8
        ? `${acctKeyId.trim().slice(0, 4)}****${acctKeyId.trim().slice(-4)}`
        : acctProvider === 'cloudflare'
          ? 'cf_r****XXXX'
          : 'AK****XXXX';
    const created: DNSAccountItem = {
      id: Date.now(),
      alias: acctAlias.trim(),
      provider: acctProvider,
      discoveryMode: acctDiscovery,
      manualDomains: acctManualDomains.trim(),
      accessKeyMasked: masked,
      readOnlyOnly: acctReadOnly,
      enabled: true,
      lastTestOk: true,
      lastSyncAt: '刚刚',
    };
    const manualList =
      acctDiscovery === 'manual'
        ? acctManualDomains
            .split(',')
            .map((s) => s.trim())
            .filter(Boolean)
        : [];
    onAddAccount(created, manualList, {
      accessKeyId: acctKeyId.trim(),
      secret: acctSecret.trim(),
    });
    // Immediately clear secret from memory (never stored in browser persistence)
    setAcctAlias('');
    setAcctKeyId('');
    setAcctSecret('');
    setAcctManualDomains('');
    setAcctTestMsg('');
    setShowAcctModal(false);
  };

  const runDrill = () => {
    if (!activePolicy) return;
    const res = evaluateFailoverDrill({
      rr: activePolicy.rr,
      primaryTarget: activePolicy.primaryTarget,
      backupTarget: drillBackupTarget,
      originIps: activePolicy.originIps,
      failThreshold: activePolicy.failThreshold,
      consecutiveFailures: drillConsecutive,
      cooldownSeconds: activePolicy.cooldownSeconds,
      secondsSinceLastSwitch: drillCooldownElapsed,
      ttl: activePolicy.ttl,
      probes: drillProbes,
      dryRunOnly: true,
      blockNakedOriginFallback: true,
    });
    setDrillResult(res);
    setRolledBack(false);
    onRecordDrillAudit(`故障切换演练 (${res.mode}): ${res.diffPreview} — ${res.reason}`);
  };

  return (
    <div className="space-y-5">
      {/* Top Sub-Navigation */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-1 rounded-lg border border-slate-200 bg-white p-1 dark:border-slate-800 dark:bg-slate-900/70">
          {([
            ['dns', '域名与解析管理'],
            ['correlation', '节点关联与高防检查'],
            ['alerts', `变更预警与到期${unackedChanges > 0 ? ` (${unackedChanges})` : ''}`],
            ['failover', '故障切换演练'],
          ] as const).map(([key, label]) => (
            <button
              key={key}
              onClick={() => setSubTab(key)}
              className={`rounded-[10px] px-3 py-1.5 text-xs font-medium transition ${
                subTab === key
                  ? 'bg-sky-500/15 text-sky-700 dark:bg-cyan-500/20 dark:text-cyan-300'
                  : 'text-slate-500 hover:text-slate-800 dark:text-slate-400 dark:hover:text-slate-200'
              }`}
            >
              {label}
            </button>
          ))}
        </div>

        <button
          onClick={() => setShowAcctModal(true)}
          className="btn-primary inline-flex items-center gap-1.5 whitespace-nowrap rounded-lg px-3.5 py-2 text-xs font-semibold"
        >
          <Plus className="h-4 w-4" />
          添加 DNS 账号
        </button>
      </div>

      {/* TAB 1: Multi-Cloud Read-Only Domains & Records (Tickets 27, 28, 29) */}
      {subTab === 'dns' && (
        <div className="space-y-4">
          {/* Account Filter Strip */}
          <div className="flex flex-wrap items-center gap-2">
            <button
              onClick={() => setAccountFilter('all')}
              className={`rounded-lg border px-3 py-1.5 text-xs font-medium transition ${
                accountFilter === 'all'
                  ? 'border-sky-500/50 bg-sky-500/15 text-sky-700 dark:text-cyan-300'
                  : 'border-slate-200 bg-white text-slate-600 dark:border-slate-800 dark:bg-slate-900 dark:text-slate-400'
              }`}
            >
              全部账号 ({accounts.length})
            </button>
            {accounts.map((a) => (
              <button
                key={a.id}
                onClick={() => setAccountFilter(a.id)}
                className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-medium transition ${
                  accountFilter === a.id
                    ? 'border-sky-500/50 bg-sky-500/15 text-sky-700 dark:text-cyan-300'
                    : 'border-slate-200 bg-white text-slate-600 dark:border-slate-800 dark:bg-slate-900 dark:text-slate-400'
                }`}
              >
                <span className={`rounded px-1.5 py-0.5 text-[10px] font-semibold ${PROVIDER_META[a.provider].badge}`}>
                  {PROVIDER_META[a.provider].label}
                </span>
                <span>{a.alias}</span>
                <span className="font-mono text-[10px] text-slate-400">{a.accessKeyMasked}</span>
              </button>
            ))}
          </div>

          <div className="grid grid-cols-1 items-start gap-4 xl:grid-cols-3">
            {/* Domain Cards */}
            <div className="space-y-3">
              {visibleDomains.map((dom) => {
                const isSel = selectedDomain?.id === dom.id;
                const corr = correlateDomainRecords(dom.domainName, dom.records, nodes, dom.manualNodeId);
                const prof = ddosProfiles.find((p) => p.id === dom.ddosProfileId) ?? null;
                const ddos = checkDDoSAlignment(dom.records, prof);

                return (
                  <div
                    key={dom.id}
                    onClick={() => {
                      setSelectedDomainId(dom.id);
                      setRecordPage(1);
                    }}
                    className={`ops-card cursor-pointer rounded-[10px] p-4 transition ${
                      isSel
                        ? 'border-l-4 border-l-sky-500 ring-1 ring-sky-500/30 dark:border-l-cyan-400'
                        : 'ops-card-hover'
                    }`}
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className={`rounded px-1.5 py-0.5 text-[10px] font-semibold ${PROVIDER_META[dom.provider].badge}`}>
                            {PROVIDER_META[dom.provider].label}
                          </span>
                          <span className="break-all font-mono text-sm font-semibold text-slate-900 dark:text-white">
                            {dom.domainName}
                          </span>
                        </div>
                        <div className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
                          {dom.accountAlias} · {dom.records.length} 条记录
                        </div>
                      </div>

                      <button
                        onClick={(e) => {
                          e.stopPropagation();
                          handleSync(dom.id);
                        }}
                        title="只读刷新"
                        className="shrink-0 rounded-[10px] border border-slate-200 p-1.5 text-slate-500 hover:border-sky-500/40 hover:text-sky-600 dark:border-slate-700 dark:text-slate-400 dark:hover:text-cyan-300"
                      >
                        <RefreshCw className={`h-3.5 w-3.5 ${syncingId === dom.id ? 'animate-spin' : ''}`} />
                      </button>
                    </div>

                    {/* Multi-signal status pills */}
                    <div className="mt-3 flex flex-wrap gap-1.5 text-[11px]">
                      <span
                        className={`rounded-lg px-2 py-0.5 font-medium ${
                          ddos.state === 'protected'
                            ? 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300'
                            : ddos.state === 'direct_origin_suspected' || ddos.state === 'missing_ipv6_protection'
                              ? 'bg-rose-500/15 text-rose-700 dark:text-rose-300'
                              : 'bg-amber-500/15 text-amber-700 dark:text-amber-300'
                        }`}
                      >
                        {ddos.state === 'protected'
                          ? '高防已对齐'
                          : ddos.state === 'direct_origin_suspected'
                            ? '疑似直连源站'
                            : ddos.state === 'missing_ipv6_protection'
                              ? '遗漏 IPv6 高防'
                              : '需核对高防'}
                      </span>

                      <span
                        className={`rounded-lg px-2 py-0.5 font-medium ${
                          dom.tlsStatus === 'valid'
                            ? 'bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                            : 'bg-amber-500/15 text-amber-700 dark:text-amber-300'
                        }`}
                      >
                        TLS {dom.tlsDaysLeft !== null ? `剩 ${dom.tlsDaysLeft} 天` : '未知'}
                      </span>

                      <span className="rounded-lg bg-slate-100 px-2 py-0.5 text-slate-600 dark:bg-slate-800 dark:text-slate-300">
                        域名 {dom.domainDaysLeft !== null ? `剩 ${dom.domainDaysLeft} 天` : '到期未知'}
                      </span>
                    </div>

                    <div className="mt-2.5 flex items-center justify-between text-[11px] text-slate-500">
                      <span className="truncate">{corr.matchedNodes[0]?.name ?? '待人工核对节点'}</span>
                      <span className="shrink-0 font-mono tabular-nums">{dom.lastSuccessSyncAt.split(' ')[1]}</span>
                    </div>
                  </div>
                );
              })}
            </div>

            {/* Selected Domain Read-Only Records Panel */}
            <div className="ops-card min-w-0 rounded-[10px] p-4 md:p-5 xl:col-span-2">
              {selectedDomain ? (
                <div className="space-y-4">
                  <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 pb-3 dark:border-slate-800">
                    <div>
                      <div className="flex flex-wrap items-center gap-2">
                        <Globe className="h-4 w-4 text-sky-500 dark:text-cyan-400" />
                        <h3 className="font-mono text-sm font-bold text-slate-900 dark:text-white">
                          {selectedDomain.domainName}
                        </h3>
                        <span
                          className={`rounded-full px-2 py-0.5 text-[10px] font-semibold ${
                            canWriteSelected
                              ? 'bg-sky-500/15 text-sky-700 dark:text-cyan-300'
                              : 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300'
                          }`}
                        >
                          {canWriteSelected ? '受控读写模式（可管理解析与 SSL）' : '只读安全模式'}
                        </span>
                        {selectedAccount && onToggleAccountMode && (
                          <button
                            type="button"
                            onClick={() => onToggleAccountMode(selectedAccount.id, !selectedAccount.readOnlyOnly)}
                            className="rounded-lg border border-sky-500/35 bg-sky-500/10 px-2 py-0.5 text-[11px] font-medium text-sky-700 transition hover:bg-sky-500/20 dark:text-cyan-300"
                          >
                            {canWriteSelected ? '切回只读' : '切换为读写模式'}
                          </button>
                        )}
                      </div>
                      <p className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
                        上次成功同步：{selectedDomain.lastSuccessSyncAt}
                      </p>
                    </div>

                    {canWriteSelected && (
                      <div className="flex flex-wrap items-center gap-2">
                        <button
                          onClick={() => {
                            setQuickRR('www');
                            setQuickNodeId(nodes[0]?.id ?? 0);
                            setShowQuickIpModal(true);
                          }}
                          className="inline-flex items-center gap-1.5 whitespace-nowrap rounded-lg border border-sky-500/40 bg-sky-500/10 px-3 py-1.5 text-xs font-semibold text-sky-700 transition hover:bg-sky-500/20 dark:text-cyan-300"
                        >
                          <Zap className="h-3.5 w-3.5" />
                          一键解析当前服务公网 IP
                        </button>
                        <button
                          onClick={openCreateRecord}
                          className="btn-primary inline-flex items-center gap-1.5 whitespace-nowrap rounded-lg px-3 py-1.5 text-xs font-semibold"
                        >
                          <Plus className="h-3.5 w-3.5" />
                          添加解析
                        </button>
                      </div>
                    )}
                  </div>

                  {/* Boundary notice per Ticket 27 */}
                  <div className="flex items-start gap-2 rounded-lg border border-sky-500/25 bg-sky-500/10 p-3 text-[11px] text-sky-800 dark:text-cyan-200">
                    <Info className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                    <span>
                      当前展示云解析控制台只读配置，不直接等同于公网生效结果；若注册商与 DNS 托管商不同，请核对权威 NS 与子域委派。
                    </span>
                  </div>

                  {/* Search + Type Filter */}
                  <div className="flex flex-col gap-2 sm:flex-row">
                    <div className="relative flex-1">
                      <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-400" />
                      <input
                        value={recordQuery}
                        onChange={(e) => {
                          setRecordQuery(e.target.value);
                          setRecordPage(1);
                        }}
                        placeholder="搜索主机记录、记录值或备注..."
                        className="w-full rounded-lg border border-slate-300 bg-white py-1.5 pl-8 pr-3 text-xs text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                      />
                    </div>
                    <select
                      value={recordTypeFilter}
                      onChange={(e) => {
                        setRecordTypeFilter(e.target.value);
                        setRecordPage(1);
                      }}
                      className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-800 outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200"
                    >
                      <option value="ALL">全部类型</option>
                      <option value="A">A</option>
                      <option value="AAAA">AAAA</option>
                      <option value="CNAME">CNAME</option>
                      <option value="MX">MX</option>
                      <option value="TXT">TXT</option>
                      <option value="NS">NS</option>
                    </select>
                  </div>

                  {/* Responsive Record Cards (zero 375px overflow!) */}
                  <div className="space-y-2">
                    {pagedRecords.length === 0 ? (
                      <div className="rounded-lg border border-dashed border-slate-300 py-8 text-center text-xs text-slate-500 dark:border-slate-700">
                        当前筛选条件下无解析记录
                      </div>
                    ) : (
                      pagedRecords.map((r) => (
                        <div
                          key={r.id}
                          className={`rounded-lg border p-3 text-xs ${
                            r.enabled
                              ? 'border-slate-200 bg-slate-50/70 dark:border-slate-800 dark:bg-slate-900/55'
                              : 'border-slate-200/60 bg-slate-100/50 opacity-65 dark:border-slate-800/60 dark:bg-slate-900/30'
                          }`}
                        >
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <div className="flex flex-wrap items-center gap-2">
                              <span className="rounded bg-sky-500/15 px-1.5 py-0.5 font-mono text-[11px] font-semibold text-sky-700 dark:text-cyan-300">
                                {r.type}
                              </span>
                              <span className="font-mono font-semibold text-slate-900 dark:text-white">{r.rr}</span>
                              {r.proxied && (
                                <span className="inline-flex items-center gap-1 rounded bg-orange-500/15 px-1.5 py-0.5 text-[10px] font-semibold text-orange-700 dark:text-orange-300">
                                  <Cloud className="h-3 w-3" />
                                  橙云代理
                                </span>
                              )}
                              {!r.enabled && (
                                <span className="rounded bg-slate-500/15 px-1.5 py-0.5 text-[10px] text-slate-500">
                                  已停用
                                </span>
                              )}
                            </div>
                            <div className="flex items-center gap-2 font-mono text-[11px] text-slate-500 tabular-nums">
                              <span>线路: {r.line}</span>
                              <span>TTL {r.ttl}s</span>
                            </div>
                          </div>

                          <div className="mt-1.5 flex flex-wrap items-center justify-between gap-2">
                            <div className="min-w-0 flex-1 break-all font-mono text-xs text-slate-700 dark:text-slate-200">
                              {r.type === 'TXT' ? redactTxtValue(r.type, r.value) : r.value}
                            </div>

                            {canWriteSelected && (
                              <div className="flex shrink-0 items-center gap-1">
                                <button
                                  onClick={() => openEditRecord(r)}
                                  title="编辑解析"
                                  className="inline-flex items-center gap-1 rounded-[10px] border border-slate-300 px-2 py-1 text-[11px] text-slate-600 hover:border-sky-500/40 hover:text-sky-600 dark:border-slate-700 dark:text-slate-300 dark:hover:text-cyan-300"
                                >
                                  <Pencil className="h-3 w-3" />
                                  编辑
                                </button>
                                <button
                                  onClick={() => onToggleRecord(selectedDomain.id, r.id)}
                                  title={r.enabled ? '停用' : '启用'}
                                  className="inline-flex items-center gap-1 rounded-[10px] border border-slate-300 px-2 py-1 text-[11px] text-slate-600 hover:border-amber-500/40 hover:text-amber-600 dark:border-slate-700 dark:text-slate-300"
                                >
                                  <Power className="h-3 w-3" />
                                  {r.enabled ? '停用' : '启用'}
                                </button>
                                {confirmDeleteId === r.id ? (
                                  <button
                                    onClick={() => {
                                      onDeleteRecord(selectedDomain.id, r.id);
                                      setConfirmDeleteId(null);
                                    }}
                                    className="inline-flex items-center gap-1 rounded-[10px] bg-rose-600 px-2 py-1 text-[11px] font-semibold text-white"
                                  >
                                    确认删除
                                  </button>
                                ) : (
                                  <button
                                    onClick={() => setConfirmDeleteId(r.id)}
                                    title="删除"
                                    className="inline-flex items-center gap-1 rounded-[10px] border border-rose-500/30 bg-rose-500/10 px-2 py-1 text-[11px] text-rose-600 hover:bg-rose-500/20 dark:text-rose-300"
                                  >
                                    <Trash2 className="h-3 w-3" />
                                    删除
                                  </button>
                                )}
                              </div>
                            )}
                          </div>
                          {r.remark && <div className="mt-1 text-[11px] text-slate-500">{r.remark}</div>}
                        </div>
                      ))
                    )}
                  </div>

                  {/* Pagination */}
                  <div className="flex items-center justify-between border-t border-slate-200 pt-3 text-xs text-slate-500 dark:border-slate-800">
                    <span>
                      共 {filteredRecords.length} 条 · 第 {recordPage}/{totalPages} 页
                    </span>
                    <div className="flex gap-1.5">
                      <button
                        disabled={recordPage <= 1}
                        onClick={() => setRecordPage((p) => Math.max(1, p - 1))}
                        className="rounded-[10px] border border-slate-300 px-2.5 py-1 disabled:opacity-40 dark:border-slate-700"
                      >
                        上一页
                      </button>
                      <button
                        disabled={recordPage >= totalPages}
                        onClick={() => setRecordPage((p) => Math.min(totalPages, p + 1))}
                        className="rounded-[10px] border border-slate-300 px-2.5 py-1 disabled:opacity-40 dark:border-slate-700"
                      >
                        下一页
                      </button>
                    </div>
                  </div>
                </div>
              ) : (
                <div className="py-12 text-center text-xs text-slate-500">
                  {domains.length === 0
                    ? '尚未接入任何域名，请点击右上角「添加 DNS 账号」同步或手动指定域名'
                    : '请选择左侧域名查看解析记录'}
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* TAB 2: Node Correlation (30) & DDoS High-Defense Linkage (24-26 & 34) */}
      {subTab === 'correlation' && (
        <div className="space-y-5">
          {/* DDoS High-Defense Profiles (24-26) */}
          <div className="ops-card rounded-[10px] p-4 md:p-5">
            <div className="mb-3 flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Shield className="h-4 w-4 text-sky-500 dark:text-cyan-400" />
                <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
                  DDoS 高防实例登记（多厂商并存）
                </h3>
              </div>
            </div>
            {ddosProfiles.length === 0 ? (
              <div className="rounded-lg border border-dashed border-slate-300 py-8 text-center text-xs text-slate-500 dark:border-slate-700">
                暂未登记高防实例；接入域名并配置高防策略后，将自动巡检是否发生直连源站泄漏。
              </div>
            ) : (
            <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
              {ddosProfiles.map((p) => (
                <div
                  key={p.id}
                  className="rounded-lg border border-slate-200 bg-slate-50/70 p-4 text-xs dark:border-slate-800 dark:bg-slate-900/55"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-semibold text-slate-900 dark:text-white">{p.name}</span>
                    <span
                      className={`rounded-full px-2 py-0.5 text-[10px] font-semibold ${
                        p.verifiedByVendor
                          ? 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300'
                          : 'bg-amber-500/15 text-amber-700 dark:text-amber-300'
                      }`}
                    >
                      {p.verifiedByVendor ? '厂商只读已核验' : '手工登记（未自动确认）'}
                    </span>
                  </div>
                  <div className="mt-2 space-y-1 text-slate-600 dark:text-slate-300">
                    <div>
                      预期高防目标：<span className="font-mono text-sky-700 dark:text-cyan-300">{p.expectedTarget}</span> · {p.accessMode} · {p.capacityGbps} Gbps
                    </div>
                    <div className="break-all">
                      回源网段：<span className="font-mono text-slate-500 dark:text-slate-400">{p.backToOriginCidrs}</span>
                    </div>
                  </div>
                </div>
              ))}
            </div>
            )}
          </div>

          {/* Domain -> Node Correlation & DDoS Alignment */}
          <div className="space-y-3">
            {domains.map((dom) => {
              const corr = correlateDomainRecords(dom.domainName, dom.records, nodes, dom.manualNodeId);
              const prof = ddosProfiles.find((p) => p.id === dom.ddosProfileId) ?? null;
              const ddos = checkDDoSAlignment(dom.records, prof);

              return (
                <div key={dom.id} className="ops-card rounded-[10px] p-4 md:p-5">
                  <div className="flex flex-col justify-between gap-3 md:flex-row md:items-center">
                    <div>
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-mono text-sm font-bold text-slate-900 dark:text-white">{dom.domainName}</span>
                        <span
                          className={`rounded-full px-2 py-0.5 text-[11px] font-semibold ${
                            corr.needsConfirm
                              ? 'bg-amber-500/15 text-amber-700 dark:text-amber-300'
                              : 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300'
                          }`}
                        >
                          {corr.status}
                        </span>
                      </div>
                      <p className="mt-1 text-xs text-slate-600 dark:text-slate-400">{corr.basis}</p>
                    </div>

                    {/* Manual Override Selector (never alters SSH/firewall) */}
                    <div className="flex items-center gap-2 text-xs">
                      <Link2 className="h-3.5 w-3.5 text-slate-400" />
                      <select
                        value={dom.manualNodeId ?? ''}
                        onChange={(e) => onManualCorrelate(dom.id, e.target.value ? Number(e.target.value) : null)}
                        className="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-800 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200"
                      >
                        <option value="">自动匹配（A/AAAA/CNAME）</option>
                        {nodes.map((n) => (
                          <option key={n.id} value={n.id}>
                            手工指定 → {n.name} ({n.publicIp})
                          </option>
                        ))}
                      </select>
                    </div>
                  </div>

                  {/* High-Defense Alignment Findings */}
                  <div
                    className={`mt-3 rounded-lg border p-3 text-xs ${
                      ddos.state === 'protected'
                        ? 'border-emerald-500/25 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                        : 'border-rose-500/30 bg-rose-500/10 text-rose-700 dark:text-rose-300'
                    }`}
                  >
                    <div className="font-semibold">高防路径核查 ({ddos.state})</div>
                    <ul className="mt-1 list-disc space-y-0.5 pl-4">
                      {ddos.findings.map((f, idx) => (
                        <li key={idx}>{f}</li>
                      ))}
                    </ul>
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* TAB 3: DNS Diff Alerts (31), TLS Certs (32) & Domain Expiry (33) */}
      {subTab === 'alerts' && (
        <div className="space-y-5">
          {/* Ticket 31: DNS Change Alerts */}
          <div className="ops-card rounded-[10px] p-4 md:p-5">
            <h3 className="mb-3 text-sm font-semibold text-slate-900 dark:text-white">
              DNS 解析变更预警（快照比对 · TXT 已自动脱敏）
            </h3>
            <div className="space-y-2.5">
              {changes.map((ev) => (
                <div
                  key={ev.id}
                  className={`rounded-lg border p-3.5 text-xs ${
                    ev.acknowledged
                      ? 'border-slate-200 bg-slate-50/70 opacity-75 dark:border-slate-800 dark:bg-slate-900/40'
                      : 'border-rose-500/35 bg-rose-500/[0.05]'
                  }`}
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <span
                        className={`rounded px-1.5 py-0.5 text-[11px] font-semibold ${
                          ev.severity === 'P1'
                            ? 'bg-rose-500/15 text-rose-700 dark:text-rose-300'
                            : 'bg-amber-500/15 text-amber-700 dark:text-amber-300'
                        }`}
                      >
                        {ev.severity}
                      </span>
                      <span className="font-mono font-semibold text-slate-900 dark:text-white">
                        {ev.rr}.{ev.domainName} ({ev.recordType})
                      </span>
                      <span className="font-mono text-[11px] text-slate-500">{ev.detectedAt}</span>
                    </div>

                    {!ev.acknowledged ? (
                      <button
                        onClick={() => onAckChange(ev.id)}
                        className="rounded-[10px] border border-emerald-500/35 bg-emerald-500/10 px-2.5 py-1 text-xs font-medium text-emerald-700 hover:bg-emerald-500/20 dark:text-emerald-300"
                      >
                        确认变更留痕
                      </button>
                    ) : (
                      <span className="text-emerald-600 dark:text-emerald-400">已由 {ev.acknowledgedBy} 确认</span>
                    )}
                  </div>
                  <p className="mt-1.5 break-words text-slate-600 dark:text-slate-300">{ev.diffSummary}</p>
                </div>
              ))}
            </div>
          </div>

          {/* Tickets 32 & 33: TLS Certs & Domain Registration Expiry side-by-side */}
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            <div className="ops-card rounded-[10px] p-4 md:p-5">
              <div className="mb-3 flex items-center justify-between">
                <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
                  TLS 证书监测（SNI · 30/14/7/1 天提醒）
                </h3>
                <Lock className="h-4 w-4 text-emerald-500" />
              </div>
              <div className="space-y-2.5 text-xs">
                {domains.map((d) => (
                  <div
                    key={d.id}
                    className="rounded-lg border border-slate-200 bg-slate-50/70 p-3.5 dark:border-slate-800 dark:bg-slate-900/55"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono font-semibold text-slate-900 dark:text-white">{d.domainName}</span>
                      <span
                        className={`rounded-full px-2 py-0.5 text-[11px] font-semibold ${
                          d.tlsStatus === 'valid'
                            ? 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300'
                            : 'bg-amber-500/15 text-amber-700 dark:text-amber-300'
                        }`}
                      >
                        {d.tlsDaysLeft !== null ? `剩余 ${d.tlsDaysLeft} 天` : d.tlsStatus}
                      </span>
                    </div>
                    <div className="mt-1 text-slate-500 dark:text-slate-400">
                      颁发商：{d.tlsIssuer} · 到期：{d.tlsExpiresAt ?? '未知'} · 端口 443 (已启 SSRF 防护)
                    </div>
                  </div>
                ))}
              </div>
            </div>

            <div className="ops-card rounded-[10px] p-4 md:p-5">
              <div className="mb-3 flex items-center justify-between">
                <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
                  域名注册到期监测（独立于 DNS/证书）
                </h3>
                <KeyRound className="h-4 w-4 text-indigo-500" />
              </div>
              <div className="space-y-2.5 text-xs">
                {domains.map((d) => (
                  <div
                    key={d.id}
                    className="rounded-lg border border-slate-200 bg-slate-50/70 p-3.5 dark:border-slate-800 dark:bg-slate-900/55"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-mono font-semibold text-slate-900 dark:text-white">{d.domainName}</span>
                      <div className="flex items-center gap-1.5">
                        <span className="rounded bg-slate-200/80 px-1.5 py-0.5 text-[10px] text-slate-600 dark:bg-slate-800 dark:text-slate-300">
                          来源: {d.expirySource}
                        </span>
                        <span
                          className={`rounded-full px-2 py-0.5 text-[11px] font-semibold ${
                            d.expirySource === 'unknown'
                              ? 'bg-slate-500/15 text-slate-600 dark:text-slate-300'
                              : (d.domainDaysLeft ?? 999) <= 30
                                ? 'bg-amber-500/15 text-amber-700 dark:text-amber-300'
                                : 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300'
                          }`}
                        >
                          {d.domainDaysLeft !== null ? `剩余 ${d.domainDaysLeft} 天` : '未知（不误报过期）'}
                        </span>
                      </div>
                    </div>
                    <div className="mt-1.5 flex flex-wrap items-center justify-between gap-2 text-slate-500 dark:text-slate-400">
                      <span>
                        注册商：{d.registrar} · 到期：{d.domainExpiresAt ?? '未获取'}
                      </span>
                      <button
                        onClick={() => {
                          setManualExpDomainId(d.id);
                          setManualExpRegistrar(d.registrar);
                          setManualExpDate(d.domainExpiresAt ?? '2027-06-30');
                        }}
                        className="text-sky-600 hover:underline dark:text-cyan-400"
                      >
                        手工填报
                      </button>
                    </div>

                    {manualExpDomainId === d.id && (
                      <div className="mt-2.5 flex flex-wrap gap-2 border-t border-slate-200 pt-2.5 dark:border-slate-700">
                        <input
                          value={manualExpRegistrar}
                          onChange={(e) => setManualExpRegistrar(e.target.value)}
                          placeholder="注册商"
                          className="w-32 rounded-[10px] border border-slate-300 bg-white px-2 py-1 text-xs dark:border-slate-700 dark:bg-slate-950"
                        />
                        <input
                          type="date"
                          value={manualExpDate}
                          onChange={(e) => setManualExpDate(e.target.value)}
                          className="rounded-[10px] border border-slate-300 bg-white px-2 py-1 text-xs dark:border-slate-700 dark:bg-slate-950"
                        />
                        <button
                          onClick={() => {
                            onSetManualExpiry(d.id, manualExpRegistrar, manualExpDate);
                            setManualExpDomainId(null);
                          }}
                          className="rounded-[10px] bg-sky-600 px-2.5 py-1 text-xs font-semibold text-white"
                        >
                          保存
                        </button>
                      </div>
                    )}
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* TAB 4: Failover Drill & Rollback */}
      {subTab === 'failover' && !activePolicy && (
        <div className="ops-card rounded-[10px] px-6 py-12 text-center">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-white">尚未配置 DNS 故障切换演练策略</h3>
          <p className="mt-1.5 text-xs text-slate-500 dark:text-slate-400">
            请先添加 DNS 云账号并关联受管域名与高防目标，随后即可在此执行只读演练与回滚校验。
          </p>
        </div>
      )}
      {subTab === 'failover' && activePolicy && (
        <div className="ops-card rounded-[10px] p-5 space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 pb-3 dark:border-slate-800">
            <div>
              <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
                DNS 故障切换演练台（默认只读演练 · 禁止自动回退裸源站）
              </h3>
              <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                演练域名：<span className="font-mono">{activePolicy.rr}.{activePolicy.domainName}</span> · 主高防：
                <span className="font-mono">{activePolicy.primaryTarget}</span>
              </p>
            </div>
            <span className="inline-flex items-center gap-1 rounded-full bg-emerald-500/15 px-2.5 py-1 text-xs font-semibold text-emerald-700 dark:text-emerald-300">
              <ShieldCheck className="h-3.5 w-3.5" />
              Dry-Run 只读安全锁开启
            </span>
          </div>

          <div className="grid grid-cols-1 gap-4 md:grid-cols-3 text-xs">
            <div className="rounded-lg border border-slate-200 bg-slate-50 p-3.5 dark:border-slate-800 dark:bg-slate-900/60">
              <div className="mb-2 font-semibold text-slate-800 dark:text-slate-200">1. 模拟多点探针状态</div>
              <div className="space-y-2">
                {drillProbes.map((p, idx) => (
                  <label key={p.region} className="flex cursor-pointer items-center justify-between">
                    <span>{p.region}</span>
                    <button
                      type="button"
                      onClick={() =>
                        setDrillProbes((prev) =>
                          prev.map((item, i) => (i === idx ? { ...item, healthy: !item.healthy } : item)),
                        )
                      }
                      className={`rounded-lg px-2 py-0.5 font-semibold ${
                        p.healthy
                          ? 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300'
                          : 'bg-rose-500/15 text-rose-700 dark:text-rose-300'
                      }`}
                    >
                      {p.healthy ? '正常' : '故障'}
                    </button>
                  </label>
                ))}
              </div>
            </div>

            <div className="rounded-lg border border-slate-200 bg-slate-50 p-3.5 dark:border-slate-800 dark:bg-slate-900/60 space-y-2.5">
              <div className="font-semibold text-slate-800 dark:text-slate-200">2. 备选目标与防抖阈值</div>
              <div>
                <label className="mb-1 block text-[11px] text-slate-500">切换备选目标（选裸源站可测试安全拦截）</label>
                <select
                  value={drillBackupTarget}
                  onChange={(e) => setDrillBackupTarget(e.target.value)}
                  className="w-full rounded-[10px] border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs dark:border-slate-700 dark:bg-slate-950"
                >
                  <option value="203.0.113.99">203.0.113.99（备用高防 IP）</option>
                  <option value="119.29.88.142">119.29.88.142（裸源站 IP - 应拦截）</option>
                </select>
              </div>
              <div className="grid grid-cols-2 gap-2">
                <div>
                  <label className="mb-1 block text-[11px] text-slate-500">连续失败次数</label>
                  <input
                    type="number"
                    min={0}
                    max={10}
                    value={drillConsecutive}
                    onChange={(e) => setDrillConsecutive(Number(e.target.value))}
                    className="w-full rounded-[10px] border border-slate-300 bg-white px-2.5 py-1 font-mono dark:border-slate-700 dark:bg-slate-950"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-[11px] text-slate-500">距上次切换(秒)</label>
                  <input
                    type="number"
                    min={0}
                    max={999}
                    value={drillCooldownElapsed}
                    onChange={(e) => setDrillCooldownElapsed(Number(e.target.value))}
                    className="w-full rounded-[10px] border border-slate-300 bg-white px-2.5 py-1 font-mono dark:border-slate-700 dark:bg-slate-950"
                  />
                </div>
              </div>
            </div>

            <div className="flex flex-col justify-between rounded-lg border border-slate-200 bg-slate-50 p-3.5 dark:border-slate-800 dark:bg-slate-900/60">
              <div>
                <div className="font-semibold text-slate-800 dark:text-slate-200">3. 执行只读演练与回滚校验</div>
                <p className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
                  生成变更前快照、差异预览、TTL 提示与回滚计划，绝不向任何真实云解析发起写入。
                </p>
              </div>
              <button
                onClick={runDrill}
                className="btn-primary mt-3 inline-flex w-full items-center justify-center gap-1.5 rounded-lg py-2.5 text-xs font-semibold"
              >
                <Play className="h-3.5 w-3.5" />
                运行故障切换只读演练
              </button>
            </div>
          </div>

          {drillResult && (
            <div
              className={`rounded-lg border p-4 text-xs ${
                drillResult.allowed
                  ? 'border-emerald-500/35 bg-emerald-500/10 text-emerald-800 dark:text-emerald-200'
                  : 'border-rose-500/35 bg-rose-500/10 text-rose-800 dark:text-rose-200'
              }`}
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2 font-semibold">
                  {drillResult.allowed ? <CheckCircle2 className="h-4 w-4" /> : <ShieldAlert className="h-4 w-4" />}
                  演练结论 ({drillResult.mode})：{drillResult.reason}
                </div>
                {drillResult.allowed && (
                  <button
                    onClick={() => {
                      setRolledBack(true);
                      onRecordDrillAudit(`故障切换演练回滚验证：${drillResult.rollbackPlan}`);
                    }}
                    className="inline-flex items-center gap-1 rounded-[10px] border border-slate-400/40 bg-white/80 px-2.5 py-1 text-xs font-medium text-slate-800 dark:bg-slate-900 dark:text-slate-200"
                  >
                    <RotateCcw className="h-3.5 w-3.5" />
                    {rolledBack ? '已演练回滚 ✓' : '验证一键回滚'}
                  </button>
                )}
              </div>
              <div className="mt-2 space-y-1 font-mono text-[11px]">
                <div>差异预览：{drillResult.diffPreview}</div>
                <div>TTL 提示：{drillResult.ttlAdvisory}</div>
                <div>回滚方案：{drillResult.rollbackPlan}</div>
              </div>
            </div>
          )}
        </div>
      )}

      {/* Add Read-Only DNS Account Modal */}
      {showAcctModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/70 p-4 backdrop-blur-sm">
          <div className="ops-card w-full max-w-lg rounded-[10px] p-6">
            <div className="flex items-center justify-between border-b border-slate-200 pb-3 dark:border-slate-800">
              <div className="flex items-center gap-2">
                <Globe className="h-4 w-4 text-sky-500 dark:text-cyan-400" />
                <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
                  添加 DNS 云账号（阿里云 / DNSPod / Cloudflare）
                </h3>
              </div>
              <button onClick={() => setShowAcctModal(false)} className="text-slate-400 hover:text-slate-700 dark:hover:text-white">
                <X className="h-4 w-4" />
              </button>
            </div>

            <form onSubmit={handleCreateAccount} className="mt-4 space-y-3 text-xs">
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div>
                  <label className="mb-1 block text-slate-500">账号别名</label>
                  <input
                    value={acctAlias}
                    onChange={(e) => setAcctAlias(e.target.value)}
                    placeholder="如 阿里云生产主站"
                    required
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-slate-500">DNS 厂商</label>
                  <select
                    value={acctProvider}
                    onChange={(e) => setAcctProvider(e.target.value as DNSProviderType)}
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                  >
                    <option value="aliyun">阿里云 DNS（AccessKey）</option>
                    <option value="dnspod">腾讯云 DNSPod（SecretId / Key）</option>
                    <option value="cloudflare">Cloudflare（API Token）</option>
                  </select>
                </div>
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div>
                  <label className="mb-1 block text-slate-500">域名发现模式</label>
                  <select
                    value={acctDiscovery}
                    onChange={(e) => setAcctDiscovery(e.target.value as 'auto' | 'manual')}
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                  >
                    <option value="auto">自动发现（需 DescribeDomains/Zones）</option>
                    <option value="manual">手动指定域名（无需域名列表权限）</option>
                  </select>
                </div>
                {acctProvider !== 'cloudflare' && (
                  <div>
                    <label className="mb-1 block text-slate-500">AccessKey ID / SecretId</label>
                    <input
                      value={acctKeyId}
                      onChange={(e) => setAcctKeyId(e.target.value)}
                      placeholder="仅存中心端，响应自动脱敏"
                      className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                    />
                  </div>
                )}
              </div>

              {acctDiscovery === 'manual' && (
                <div>
                  <label className="mb-1 block text-slate-500">手动指定主域名（逗号分隔）</label>
                  <input
                    value={acctManualDomains}
                    onChange={(e) => setAcctManualDomains(e.target.value)}
                    placeholder="example.com, sub.example.net"
                    required
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                  />
                </div>
              )}

              <div>
                <label className="mb-1 block text-slate-500">
                  {acctProvider === 'cloudflare' ? 'Cloudflare API Token（DNS 读写/只读权限）' : 'AccessKey Secret / SecretKey'}
                </label>
                <input
                  type="password"
                  value={acctSecret}
                  onChange={(e) => setAcctSecret(e.target.value)}
                  placeholder="服务端 AES-256-GCM 加密保存，不回显、不落浏览器存储"
                  required
                  className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                />
              </div>

              <div>
                <label className="mb-1 block text-slate-500">账号权限模式</label>
                <div className="grid grid-cols-2 gap-2">
                  <button
                    type="button"
                    onClick={() => setAcctReadOnly(false)}
                    className={`rounded-lg border px-3 py-2 text-left text-xs transition ${
                      !acctReadOnly
                        ? 'border-sky-500/50 bg-sky-500/10 text-sky-700 dark:text-cyan-300'
                        : 'border-slate-300 text-slate-500 dark:border-slate-700'
                    }`}
                  >
                    <div className="font-semibold">受控读写模式（推荐）</div>
                    <div className="text-[10px] opacity-80">支持增删改解析、一键解析与自动签发 SSL</div>
                  </button>
                  <button
                    type="button"
                    onClick={() => setAcctReadOnly(true)}
                    className={`rounded-lg border px-3 py-2 text-left text-xs transition ${
                      acctReadOnly
                        ? 'border-emerald-500/50 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                        : 'border-slate-300 text-slate-500 dark:border-slate-700'
                    }`}
                  >
                    <div className="font-semibold">只读巡检模式</div>
                    <div className="text-[10px] opacity-80">仅查询记录、变更预警与巡检</div>
                  </button>
                </div>
              </div>

              <div className="flex items-center justify-between gap-2 rounded-lg border border-sky-500/25 bg-sky-500/10 px-3 py-2 text-[11px] text-sky-800 dark:text-sky-200">
                <span className="flex items-center gap-1.5">
                  <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
                  密钥由中心端 AES-256-GCM 加密存储，响应自动脱敏，绝不落浏览器缓存
                </span>
              </div>
              {acctTestMsg && <p className="text-emerald-600 dark:text-emerald-400">{acctTestMsg}</p>}

              <div className="flex justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setShowAcctModal(false)}
                  className="rounded-lg border border-slate-300 px-4 py-2 text-slate-700 dark:border-slate-700 dark:text-slate-300"
                >
                  取消
                </button>
                <button type="submit" className="btn-primary rounded-lg px-4 py-2 font-semibold">
                  {acctReadOnly ? '保存只读账号' : '保存 DNS 账号'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
      {/* Baota-Style One-Click Resolve to Current Server Public IP Modal */}
      {showQuickIpModal && selectedDomain && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/70 p-4 backdrop-blur-sm">
          <div className="ops-card w-full max-w-md rounded-[10px] p-6">
            <div className="flex items-center justify-between border-b border-slate-200 pb-3 dark:border-slate-800">
              <div className="flex items-center gap-2">
                <Zap className="h-4 w-4 text-sky-500 dark:text-cyan-400" />
                <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
                  一键解析到服务器公网 IP
                </h3>
              </div>
              <button onClick={() => setShowQuickIpModal(false)} className="text-slate-400 hover:text-slate-700 dark:hover:text-white">
                <X className="h-4 w-4" />
              </button>
            </div>

            <form onSubmit={handleQuickResolveSubmit} className="mt-4 space-y-4 text-xs">
              <div>
                <label className="mb-1.5 block text-slate-500">主域名</label>
                <div className="rounded-lg bg-slate-100 px-3 py-2 font-mono font-semibold text-slate-800 dark:bg-slate-900 dark:text-cyan-300">
                  {selectedDomain.domainName}
                </div>
              </div>

              <div>
                <label className="mb-1.5 block text-slate-500">主机记录（点击快捷填充或自定义）</label>
                <div className="mb-2 flex flex-wrap gap-1.5">
                  {['@', 'www', 'api', 'git', 'jenkins', 'ops'].map((preset) => (
                    <button
                      type="button"
                      key={preset}
                      onClick={() => setQuickRR(preset)}
                      className={`rounded-[10px] px-2.5 py-1 font-mono text-[11px] font-medium transition ${
                        quickRR === preset
                          ? 'bg-sky-500/20 text-sky-700 ring-1 ring-sky-500/40 dark:bg-cyan-500/20 dark:text-cyan-300'
                          : 'bg-slate-100 text-slate-600 hover:bg-slate-200 dark:bg-slate-800 dark:text-slate-300'
                      }`}
                    >
                      {preset}
                    </button>
                  ))}
                </div>
                <input
                  value={quickRR}
                  onChange={(e) => setQuickRR(e.target.value)}
                  placeholder="输入前缀，如 www 或 @"
                  required
                  className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                />
              </div>

              <div>
                <label className="mb-1.5 flex items-center gap-1.5 text-slate-500">
                  <Server className="h-3.5 w-3.5" />
                  目标服务器公网 IP（默认当前服务器）
                </label>
                <select
                  value={quickNodeId}
                  onChange={(e) => {
                    const id = Number(e.target.value);
                    setQuickNodeId(id);
                    if (id === 0) {
                      setQuickTargetIp(detectedCenterIp);
                    } else {
                      const picked = nodes.find((n) => n.id === id);
                      if (picked?.publicIp) setQuickTargetIp(picked.publicIp);
                    }
                  }}
                  className="mb-2 w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                >
                  <option value={0}>
                    {detectedCenterIp ? `当前中心端服务器 · ${detectedCenterIp}` : '手动输入目标公网 IP'}
                  </option>
                  {nodes.map((n) => (
                    <option key={n.id} value={n.id}>
                      {n.name} · {n.publicIp} ({n.provider})
                    </option>
                  ))}
                </select>
                <input
                  value={quickTargetIp}
                  onChange={(e) => setQuickTargetIp(e.target.value)}
                  placeholder="输入目标服务器公网 IPv4，如 49.233.15.47"
                  required
                  className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                />
              </div>

              <div className="rounded-lg border border-sky-500/25 bg-sky-500/10 p-3 font-mono text-[11px] text-sky-800 dark:text-cyan-200">
                将添加 A 记录：{quickRR || '@'}.{selectedDomain.domainName} →{' '}
                {(nodes.find((n) => n.id === quickNodeId) ?? nodes[0])?.publicIp}（TTL 600s）
              </div>

              <div className="flex justify-end gap-2 pt-1">
                <button
                  type="button"
                  onClick={() => setShowQuickIpModal(false)}
                  className="rounded-lg border border-slate-300 px-4 py-2 text-slate-700 dark:border-slate-700 dark:text-slate-300"
                >
                  取消
                </button>
                <button type="submit" className="btn-primary inline-flex items-center gap-1.5 rounded-lg px-4 py-2 font-semibold">
                  <Zap className="h-3.5 w-3.5" />
                  立即一键解析
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Add / Edit DNS Record Modal with Quick-Bind to Managed Nodes & DDoS Targets */}
      {showRecModal && selectedDomain && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/70 p-4 backdrop-blur-sm">
          <div className="ops-card w-full max-w-lg rounded-[10px] p-6">
            <div className="flex items-center justify-between border-b border-slate-200 pb-3 dark:border-slate-800">
              <div className="flex items-center gap-2">
                <Link2 className="h-4 w-4 text-sky-500 dark:text-cyan-400" />
                <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
                  {editingRecId ? '编辑解析记录' : '新增解析并关联资产'} · {selectedDomain.domainName}
                </h3>
              </div>
              <button onClick={() => setShowRecModal(false)} className="text-slate-400 hover:text-slate-700 dark:hover:text-white">
                <X className="h-4 w-4" />
              </button>
            </div>

            <form onSubmit={handleSaveRecordSubmit} className="mt-4 space-y-3 text-xs">
              {/* Quick-Bind Dropdown */}
              <div className="rounded-lg border border-sky-500/25 bg-sky-500/10 p-3">
                <label className="mb-1 block font-semibold text-sky-800 dark:text-cyan-200">
                  一键关联已纳管主机或高防目标（可选）
                </label>
                <select
                  defaultValue=""
                  onChange={(e) => handleApplyQuickTarget(e.target.value)}
                  className="w-full rounded-[10px] border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                >
                  <option value="">-- 选择高防实例或服务器节点自动填充 --</option>
                  <optgroup label="推荐 · 已登记高防目标">
                    {ddosProfiles.map((p) => (
                      <option key={`ddos-${p.id}`} value={`ddos|${p.expectedTarget}|${p.name}`}>
                        [高防] {p.name} → {p.expectedTarget}
                      </option>
                    ))}
                  </optgroup>
                  <optgroup label="已纳管服务器主机">
                    {nodes.map((n) => (
                      <option key={`node-${n.id}`} value={`node|${n.publicIp}|${n.name}`}>
                        [{n.provider}] {n.name} → {n.publicIp}
                      </option>
                    ))}
                  </optgroup>
                </select>
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div>
                  <label className="mb-1 block text-slate-500">主机记录 (RR)</label>
                  <input
                    value={recRR}
                    onChange={(e) => setRecRR(e.target.value)}
                    placeholder="如 @ / www / api / git"
                    required
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-slate-500">记录类型</label>
                  <select
                    value={recType}
                    onChange={(e) => setRecType(e.target.value as DNSRecordItem['type'])}
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                  >
                    <option value="A">A (IPv4)</option>
                    <option value="AAAA">AAAA (IPv6)</option>
                    <option value="CNAME">CNAME</option>
                    <option value="TXT">TXT</option>
                    <option value="MX">MX</option>
                  </select>
                </div>
              </div>

              <div>
                <label className="mb-1 block text-slate-500">记录值（IP 或域名）</label>
                <input
                  value={recValue}
                  onChange={(e) => setRecValue(e.target.value)}
                  placeholder="如 203.0.113.88 或 119.29.88.142"
                  required
                  className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                />
              </div>

              {/* Direct-origin exposure reminder */}
              {ddosProfiles.some((p) => p.originIps.includes(recValue.trim())) && (
                <div className="flex items-start gap-2 rounded-lg border border-amber-500/35 bg-amber-500/10 p-2.5 text-[11px] text-amber-800 dark:text-amber-200">
                  <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                  <span>
                    注意：{recValue.trim()} 属于业务源站 IP。官网等公网入口建议指向高防目标；如为混布 Git/Jenkins 444 隐身入口请确认已开启门禁。
                  </span>
                </div>
              )}

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="mb-1 block text-slate-500">TTL (秒)</label>
                  <input
                    type="number"
                    min={1}
                    value={recTTL}
                    onChange={(e) => setRecTTL(Number(e.target.value))}
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-slate-500">备注</label>
                  <input
                    value={recRemark}
                    onChange={(e) => setRecRemark(e.target.value)}
                    placeholder="选填"
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                  />
                </div>
              </div>

              <div className="flex justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setShowRecModal(false)}
                  className="rounded-lg border border-slate-300 px-4 py-2 text-slate-700 dark:border-slate-700 dark:text-slate-300"
                >
                  取消
                </button>
                <button type="submit" className="btn-primary rounded-lg px-4 py-2 font-semibold">
                  {editingRecId ? '保存修改' : '确认添加解析'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
};
