import React, { useCallback, useEffect, useState } from 'react';
import {
  Check,
  Copy,
  Download,
  KeyRound,
  Lock,
  Network,
  RefreshCw,
  Server,
  Shield,
  ShieldCheck,
  Trash2,
  Unlock,
  X,
} from 'lucide-react';
import {
  activateWGPeer,
  createWGPeer,
  fetchWGOverview,
  lockWGPeer,
  revokeWGPeer,
  updateWGNode,
  WGNodeDTO,
  WGPeerDTO,
} from '../lib/apiClient';

interface WireGuardPanelProps {
  totpEnabled: boolean;
  onOpen2FA: () => void;
}

export const WireGuardPanel: React.FC<WireGuardPanelProps> = ({ totpEnabled, onOpen2FA }) => {
  const [nodes, setNodes] = useState<WGNodeDTO[]>([]);
  const [peers, setPeers] = useState<WGPeerDTO[]>([]);
  const [serverTotpEnabled, setServerTotpEnabled] = useState(totpEnabled);
  const [loading, setLoading] = useState(true);
  const [banner, setBanner] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);

  // Per-node draft edits
  const [nodeDrafts, setNodeDrafts] = useState<
    Record<number, { enabled: boolean; role: 'direct' | 'hub'; port: number; endpoint: string }>
  >({});
  const [savingNodeId, setSavingNodeId] = useState<number | null>(null);

  // Issue new peer form
  const [peerName, setPeerName] = useState('');
  const [ownerLabel, setOwnerLabel] = useState('');
  const [recipientEmail, setRecipientEmail] = useState('');
  const [peerMode, setPeerMode] = useState<'direct' | 'hub'>('direct');
  const [hubNodeId, setHubNodeId] = useState<number>(0);
  const [targetNodeIds, setTargetNodeIds] = useState<string>('*');
  const [require2FA, setRequire2FA] = useState(true);
  const [activateHours, setActivateHours] = useState(24);
  const [expiresDays, setExpiresDays] = useState(0);
  const [issueTotp, setIssueTotp] = useState('');
  const [issuing, setIssuing] = useState(false);

  // One-time config modal
  const [issuedModal, setIssuedModal] = useState<{
    filename: string;
    config: string;
    virtualIp: string;
    mode: string;
    downloadUrl?: string;
    emailSent?: boolean;
    emailError?: string;
  } | null>(null);
  const [copiedConf, setCopiedConf] = useState(false);
  const [copiedLink, setCopiedLink] = useState(false);

  // Activate modal for locked peer
  const [activateTarget, setActivateTarget] = useState<WGPeerDTO | null>(null);
  const [activateModalHours, setActivateModalHours] = useState(24);
  const [activateModalTotp, setActivateModalTotp] = useState('');
  const [activating, setActivating] = useState(false);

  const loadData = useCallback(async () => {
    setLoading(true);
    try {
      const data = await fetchWGOverview();
      setNodes(data.nodes || []);
      setPeers(data.peers || []);
      setServerTotpEnabled(Boolean(data.totp_enabled));
      const drafts: Record<number, { enabled: boolean; role: 'direct' | 'hub'; port: number; endpoint: string }> = {};
      for (const n of data.nodes || []) {
        drafts[n.id] = {
          enabled: Boolean(n.wg_enabled),
          role: n.wg_role === 'hub' ? 'hub' : 'direct',
          port: n.wg_listen_port || 443,
          endpoint: n.wg_endpoint || '',
        };
      }
      setNodeDrafts(drafts);
      const firstHub = (data.nodes || []).find((n) => n.wg_enabled && n.wg_role === 'hub');
      if (firstHub) setHubNodeId((prev) => prev || firstHub.id);
    } catch (err) {
      setBanner({ type: 'err', text: err instanceof Error ? err.message : '加载 WireGuard 状态失败' });
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const effectiveTotp = serverTotpEnabled || totpEnabled;
  const enabledNodes = nodes.filter((n) => n.wg_enabled);
  const hubNodes = enabledNodes.filter((n) => n.wg_role === 'hub');

  const handleSaveNode = async (nodeId: number) => {
    const draft = nodeDrafts[nodeId];
    if (!draft) return;
    setSavingNodeId(nodeId);
    setBanner(null);
    try {
      const res = await updateWGNode(nodeId, {
        wg_enabled: draft.enabled,
        wg_role: draft.role,
        wg_listen_port: Number(draft.port) || 443,
        wg_endpoint: draft.endpoint.trim(),
      });
      setBanner({
        type: 'ok',
        text: res.wg_enabled
          ? `已开启虚拟网卡（虚拟 IP ${res.wg_virtual_ip}，UDP ${res.wg_listen_port}），并下发至 ${res.synced_nodes}/${res.total_nodes} 台在线节点。请确认云厂商安全组已放行 UDP ${res.wg_listen_port}。`
          : `已关闭该节点 WireGuard 虚拟网卡并同步至在线节点。`,
      });
      await loadData();
    } catch (err) {
      setBanner({ type: 'err', text: err instanceof Error ? err.message : '更新节点失败' });
    } finally {
      setSavingNodeId(null);
    }
  };

  const handleIssuePeer = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!peerName.trim()) return;
    if (effectiveTotp && issueTotp.trim().length !== 6) {
      setBanner({ type: 'err', text: '请输入 6 位 2FA 动态验证码后再签发设备凭证' });
      return;
    }
    setIssuing(true);
    setBanner(null);
    try {
      const res = await createWGPeer({
        name: peerName.trim(),
        owner_label: ownerLabel.trim(),
        recipient_email: recipientEmail.trim(),
        base_url: window.location.origin,
        mode: peerMode,
        hub_node_id: peerMode === 'hub' ? hubNodeId : 0,
        target_node_ids: targetNodeIds,
        require_2fa: require2FA,
        activate_hours: activateHours,
        expires_days: expiresDays,
        totp_code: issueTotp.trim(),
      });
      setIssuedModal({
        filename: res.filename || 'aegisops-wg.conf',
        config: res.client_config,
        virtualIp: res.peer.virtual_ip,
        mode: res.peer.mode,
        downloadUrl: res.download_url,
        emailSent: res.email_sent,
        emailError: res.email_error,
      });
      setPeerName('');
      setRecipientEmail('');
      setIssueTotp('');
      const mailNote = res.email_sent
        ? ' 一次性阅后即焚下载链接已发送至对方邮箱。'
        : res.email_error
          ? ` 邮件发送提示：${res.email_error}`
          : '';
      setBanner({
        type: 'ok',
        text: `已签发设备凭证（虚拟 IP ${res.peer.virtual_ip}），配置已下发至 ${res.synced_nodes}/${res.total_nodes} 台节点。${mailNote}`,
      });
      await loadData();
    } catch (err) {
      setBanner({ type: 'err', text: err instanceof Error ? err.message : '签发失败' });
    } finally {
      setIssuing(false);
    }
  };

  const handleConfirmActivate = async () => {
    if (!activateTarget) return;
    if (effectiveTotp && activateModalTotp.trim().length !== 6) {
      setBanner({ type: 'err', text: '请输入 6 位 2FA 动态验证码' });
      return;
    }
    setActivating(true);
    setBanner(null);
    try {
      const res = await activateWGPeer(activateTarget.id, {
        hours: activateModalHours,
        totp_code: activateModalTotp.trim(),
      });
      setBanner({
        type: 'ok',
        text: `设备 ${activateTarget.name} (${activateTarget.virtual_ip}) 已通过 2FA 激活，有效期 ${activateModalHours} 小时，已推送至 ${res.synced_nodes}/${res.total_nodes} 台节点。`,
      });
      setActivateTarget(null);
      setActivateModalTotp('');
      await loadData();
    } catch (err) {
      setBanner({ type: 'err', text: err instanceof Error ? err.message : '激活失败' });
    } finally {
      setActivating(false);
    }
  };

  const handleLock = async (peer: WGPeerDTO) => {
    setBanner(null);
    try {
      await lockWGPeer(peer.id);
      setBanner({
        type: 'ok',
        text: `设备 ${peer.name} (${peer.virtual_ip}) 已立即锁定，所有节点已撤销该虚拟 IP 的放行规则。`,
      });
      await loadData();
    } catch (err) {
      setBanner({ type: 'err', text: err instanceof Error ? err.message : '锁定失败' });
    }
  };

  const handleRevoke = async (peer: WGPeerDTO) => {
    if (!window.confirm(`确定永久吊销设备「${peer.name} (${peer.virtual_ip})」？吊销后其 .conf 将永久失效。`)) {
      return;
    }
    setBanner(null);
    try {
      await revokeWGPeer(peer.id);
      setBanner({ type: 'ok', text: `已永久吊销设备 ${peer.name} (${peer.virtual_ip})。` });
      await loadData();
    } catch (err) {
      setBanner({ type: 'err', text: err instanceof Error ? err.message : '吊销失败' });
    }
  };

  const downloadConf = (filename: string, content: string) => {
    const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  };

  const formatRemaining = (sec: number) => {
    if (sec <= 0) return '已过期';
    const h = Math.floor(sec / 3600);
    const m = Math.floor((sec % 3600) / 60);
    if (h >= 24) return `${Math.floor(h / 24)} 天 ${h % 24} 小时`;
    if (h > 0) return `${h} 小时 ${m} 分`;
    return `${m} 分钟`;
  };

  return (
    <div className="mt-4 space-y-5">
      {/* Architecture & Security Banner */}
      <div className="rounded-xl border border-sky-500/30 bg-gradient-to-r from-sky-500/10 via-cyan-500/5 to-emerald-500/10 p-3.5 text-xs leading-relaxed text-slate-700 dark:border-cyan-500/30 dark:text-slate-200">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 font-semibold text-sky-800 dark:text-cyan-300">
            <Network className="h-4 w-4" />
            海滩云卫 · 零信任虚拟网卡组网 (WireGuard Split-Tunnel)
          </div>
          <button
            type="button"
            onClick={loadData}
            className="inline-flex items-center gap-1 rounded-md border border-slate-300/80 bg-white/80 px-2 py-1 text-[11px] font-medium text-slate-600 hover:bg-white dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300"
          >
            <RefreshCw className={`h-3 w-3 ${loading ? 'animate-spin' : ''}`} />
            刷新状态
          </button>
        </div>
        <p className="mt-1.5 text-[11.5px] text-slate-600 dark:text-slate-300">
          彻底解决家庭宽带动态 IP 频繁变化问题：客户端分配固定内网虚拟 IP（<code className="font-mono">10.99.0.101+</code>），
          <strong>强烈推荐「去中心化直连模式」</strong>（直连各业务节点，0 中心转发压力、精准分流不劫持日常上网）；同时也支持<strong>「中心化中转网关模式」</strong>（仅需中转节点开 1 个 UDP 端口）。默认复用 <strong>UDP 443</strong>（与 TCP 443 HTTPS/WSS 协议隔离互不冲突），并支持 <strong>2FA 动态门禁锁</strong> 防配置泄露。
        </p>
      </div>

      {banner && (
        <div
          className={`flex items-center justify-between gap-2 rounded-lg border px-3 py-2 text-xs ${
            banner.type === 'ok'
              ? 'border-emerald-500/35 bg-emerald-500/10 text-emerald-800 dark:text-emerald-200'
              : 'border-rose-500/35 bg-rose-500/10 text-rose-700 dark:text-rose-200'
          }`}
        >
          <span>{banner.text}</span>
          <button type="button" onClick={() => setBanner(null)} className="opacity-70 hover:opacity-100">
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      )}

      {/* 1. Node WireGuard Configuration Table */}
      <div className="rounded-xl border border-slate-200/80 bg-white/80 p-3.5 dark:border-slate-800 dark:bg-slate-900/60">
        <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="flex items-center gap-1.5 text-xs font-bold text-slate-900 dark:text-white">
              <Server className="h-3.5 w-3.5 text-sky-500" />
              第 1 步：选择需要开启虚拟网卡的服务器节点（默认关闭，按需开启）
            </h3>
            <p className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
              目标节点需升级至 Agent v0.1.9+，开启后 Agent 将自动安装 <code className="font-mono">wireguard-tools</code> 并拉起 <code className="font-mono">wg0</code> 虚拟网卡（仅需在云厂商安全组放行对应 UDP 端口，默认 UDP 443）。
            </p>
          </div>
          <span className="rounded-full bg-sky-500/10 px-2.5 py-0.5 text-[11px] font-semibold text-sky-700 dark:text-cyan-300">
            已开启 {enabledNodes.length} / {nodes.length} 台
          </span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full min-w-[680px] text-left text-xs">
            <thead>
              <tr className="border-b border-slate-200/80 text-[11px] text-slate-500 dark:border-slate-800 dark:text-slate-400">
                <th className="py-2 pr-3 font-medium">节点名称 / 公网 IP</th>
                <th className="py-2 pr-3 font-medium">虚拟网卡开关</th>
                <th className="py-2 pr-3 font-medium">节点角色</th>
                <th className="py-2 pr-3 font-medium">UDP 监听端口</th>
                <th className="py-2 pr-3 font-medium">分配虚拟 IP</th>
                <th className="py-2 text-right font-medium">操作</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200/60 dark:divide-slate-800/70">
              {nodes.map((n) => {
                const draft = nodeDrafts[n.id] || {
                  enabled: n.wg_enabled,
                  role: n.wg_role || 'direct',
                  port: n.wg_listen_port || 443,
                  endpoint: n.wg_endpoint || '',
                };
                return (
                  <tr key={n.id} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/40">
                    <td className="py-2.5 pr-3">
                      <div className="font-semibold text-slate-900 dark:text-slate-100">{n.name}</div>
                      <div className="font-mono text-[11px] text-slate-500">
                        {n.public_ip} · {n.agent_version || '未知版本'}
                      </div>
                    </td>
                    <td className="py-2.5 pr-3">
                      <label className="inline-flex cursor-pointer items-center gap-1.5">
                        <input
                          type="checkbox"
                          checked={draft.enabled}
                          onChange={(e) =>
                            setNodeDrafts((prev) => ({
                              ...prev,
                              [n.id]: { ...draft, enabled: e.target.checked },
                            }))
                          }
                          className="h-3.5 w-3.5 rounded accent-sky-600"
                        />
                        <span className={draft.enabled ? 'font-semibold text-emerald-600 dark:text-emerald-400' : 'text-slate-500'}>
                          {draft.enabled ? '开启 wg0' : '关闭'}
                        </span>
                      </label>
                    </td>
                    <td className="py-2.5 pr-3">
                      <select
                        value={draft.role}
                        onChange={(e) =>
                          setNodeDrafts((prev) => ({
                            ...prev,
                            [n.id]: { ...draft, role: e.target.value === 'hub' ? 'hub' : 'direct' },
                          }))
                        }
                        className="rounded-md border border-slate-300 bg-white px-2 py-1 text-[11px] text-slate-800 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200"
                      >
                        <option value="direct">去中心化直连节点（推荐）</option>
                        <option value="hub">中心化中转网关 (Hub)</option>
                      </select>
                    </td>
                    <td className="py-2.5 pr-3">
                      <input
                        type="number"
                        min={1}
                        max={65535}
                        value={draft.port}
                        onChange={(e) =>
                          setNodeDrafts((prev) => ({
                            ...prev,
                            [n.id]: { ...draft, port: Number(e.target.value) || 443 },
                          }))
                        }
                        className="w-20 rounded-md border border-slate-300 bg-white px-2 py-1 font-mono text-[11px] text-slate-800 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200"
                      />
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-[11px]">
                      <div className="text-sky-700 dark:text-cyan-300">{n.wg_virtual_ip || '保存后自动分配'}</div>
                      {n.wg_enabled && n.wg_status === 'ready' && (
                        <div className="mt-0.5 font-sans text-[10.5px] font-medium text-emerald-600 dark:text-emerald-400">
                          ● wg0 已就绪
                        </div>
                      )}
                      {n.wg_enabled && n.wg_status === 'error' && (
                        <div
                          title={n.wg_status_msg}
                          className="mt-0.5 max-w-[220px] truncate font-sans text-[10.5px] font-medium text-rose-600 dark:text-rose-400"
                        >
                          ▲ {n.wg_status_msg || 'wg0 拉起异常'}
                        </div>
                      )}
                      {n.wg_enabled && (!n.wg_status || n.wg_status === 'pending') && (
                        <div className="mt-0.5 font-sans text-[10.5px] text-amber-600 dark:text-amber-400">
                          ○ 等待节点回执
                        </div>
                      )}
                    </td>
                    <td className="py-2.5 text-right">
                      <button
                        type="button"
                        disabled={savingNodeId === n.id}
                        onClick={() => handleSaveNode(n.id)}
                        className="inline-flex items-center gap-1 rounded-md bg-sky-600 px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-sky-700 disabled:opacity-50 dark:bg-cyan-500 dark:text-slate-950 dark:hover:bg-cyan-400"
                      >
                        {savingNodeId === n.id ? '同步中...' : '保存并下发'}
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>

      {/* 2. Issue Device Credential Form */}
      <form
        onSubmit={handleIssuePeer}
        className="rounded-xl border border-slate-200/80 bg-white/80 p-3.5 dark:border-slate-800 dark:bg-slate-900/60"
      >
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="flex items-center gap-1.5 text-xs font-bold text-slate-900 dark:text-white">
              <KeyRound className="h-3.5 w-3.5 text-emerald-500" />
              第 2 步：签发个人设备虚拟网卡配置（私钥仅展示一次，服务端绝不落库）
            </h3>
            <p className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
              下载 <code className="font-mono">.conf</code> 导入官方 WireGuard 客户端（macOS / Windows / iOS / Android）即可稳定连接。
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 rounded-lg border border-slate-200/80 bg-slate-50/90 px-2.5 py-1.5 text-[11px] text-slate-600 dark:border-slate-800 dark:bg-slate-950/60 dark:text-slate-300">
            <span className="inline-flex items-center gap-1 font-semibold text-slate-700 dark:text-slate-200">
              <Download className="h-3 w-3 text-sky-500" />
              客户端下载：
            </span>
            <a href="https://download.wireguard.com/windows-client/wireguard-installer.exe" target="_blank" rel="noreferrer" className="text-sky-600 hover:underline dark:text-cyan-400">Windows</a>
            <a href="https://apps.apple.com/us/app/wireguard/id1451685025" target="_blank" rel="noreferrer" className="text-sky-600 hover:underline dark:text-cyan-400">macOS</a>
            <a href="https://apps.apple.com/us/app/wireguard/id1441195209" target="_blank" rel="noreferrer" className="text-sky-600 hover:underline dark:text-cyan-400">iOS</a>
            <a href="https://download.wireguard.com/android-client/" target="_blank" rel="noreferrer" className="text-sky-600 hover:underline dark:text-cyan-400">Android</a>
            <a href="https://www.wireguard.com/install/" target="_blank" rel="noreferrer" className="text-sky-600 hover:underline dark:text-cyan-400">官网全平台</a>
          </div>
        </div>

        {/* Mode Selection Cards: Recommend Decentralized Direct, also support Centralized Hub */}
        <div className="mb-3 grid grid-cols-1 gap-2.5 md:grid-cols-2">
          <button
            type="button"
            onClick={() => setPeerMode('direct')}
            className={`flex items-start gap-2.5 rounded-lg border p-3 text-left transition ${
              peerMode === 'direct'
                ? 'border-emerald-500 bg-emerald-500/10 ring-1 ring-emerald-500/30 dark:border-emerald-400'
                : 'border-slate-200 bg-white/60 hover:border-slate-300 dark:border-slate-800 dark:bg-slate-950/40'
            }`}
          >
            <ShieldCheck className={`mt-0.5 h-4 w-4 shrink-0 ${peerMode === 'direct' ? 'text-emerald-600 dark:text-emerald-400' : 'text-slate-400'}`} />
            <div>
              <div className="flex items-center gap-1.5 text-xs font-bold text-slate-900 dark:text-white">
                去中心化直连模式
                <span className="rounded bg-emerald-500/20 px-1.5 py-0.5 text-[10px] font-semibold text-emerald-700 dark:text-emerald-300">
                  强烈推荐
                </span>
              </div>
              <p className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
                一份 .conf 内置多个直连节点，数据直达目标服务器、0 中心带宽瓶颈、无单点故障，仅分流受管服务器内网 IP。
              </p>
            </div>
          </button>

          <button
            type="button"
            onClick={() => setPeerMode('hub')}
            className={`flex items-start gap-2.5 rounded-lg border p-3 text-left transition ${
              peerMode === 'hub'
                ? 'border-sky-500 bg-sky-500/10 ring-1 ring-sky-500/30 dark:border-cyan-400'
                : 'border-slate-200 bg-white/60 hover:border-slate-300 dark:border-slate-800 dark:bg-slate-950/40'
            }`}
          >
            <Network className={`mt-0.5 h-4 w-4 shrink-0 ${peerMode === 'hub' ? 'text-sky-600 dark:text-cyan-400' : 'text-slate-400'}`} />
            <div>
              <div className="flex items-center gap-1.5 text-xs font-bold text-slate-900 dark:text-white">
                中心化中转网关模式 (Hub)
                <span className="rounded bg-slate-200 px-1.5 py-0.5 text-[10px] font-medium text-slate-600 dark:bg-slate-800 dark:text-slate-300">
                  传统 VPN
                </span>
              </div>
              <p className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
                统一经由上方指定的 Hub 节点转发至 10.99.0.0/24 虚拟内网，适合仅希望对外暴露 1 个 UDP 入口的场景。
              </p>
            </div>
          </button>
        </div>

        <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-5">
          <input
            value={peerName}
            onChange={(e) => setPeerName(e.target.value)}
            placeholder="设备名称 *（如 张三-MacBook）"
            required
            className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
          />
          <input
            value={ownerLabel}
            onChange={(e) => setOwnerLabel(e.target.value)}
            placeholder="归属人标签（可选）"
            className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
          />
          <input
            type="email"
            value={recipientEmail}
            onChange={(e) => setRecipientEmail(e.target.value)}
            placeholder="接收邮箱（可选，发一次性下载链接）"
            className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
          />

          {peerMode === 'hub' ? (
            <select
              value={hubNodeId}
              onChange={(e) => setHubNodeId(Number(e.target.value))}
              className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
            >
              {hubNodes.length === 0 ? (
                <option value={0}>请先在上方将某台节点设为 Hub</option>
              ) : (
                hubNodes.map((n) => (
                  <option key={n.id} value={n.id}>
                    中转网关：{n.name} ({n.wg_virtual_ip})
                  </option>
                ))
              )}
            </select>
          ) : (
            <select
              value={targetNodeIds}
              onChange={(e) => setTargetNodeIds(e.target.value)}
              className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
            >
              <option value="*">全部已开启 wg0 的节点 ({enabledNodes.length} 台)</option>
              {enabledNodes.map((n) => (
                <option key={n.id} value={String(n.id)}>
                  仅直连：{n.name} ({n.wg_virtual_ip})
                </option>
              ))}
            </select>
          )}

          <select
            value={activateHours}
            onChange={(e) => setActivateHours(Number(e.target.value))}
            className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
          >
            <option value={12}>初始激活时长：12 小时</option>
            <option value={24}>初始激活时长：24 小时（推荐）</option>
            <option value={72}>初始激活时长：3 天</option>
            <option value={168}>初始激活时长：7 天</option>
          </select>
        </div>

        <div className="mt-3 flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-4 text-xs">
            <label className="inline-flex cursor-pointer items-center gap-1.5 text-slate-700 dark:text-slate-200">
              <input
                type="checkbox"
                checked={require2FA}
                onChange={(e) => setRequire2FA(e.target.checked)}
                className="h-3.5 w-3.5 rounded accent-emerald-600"
              />
              <span>启用 2FA 动态门禁锁（到期自动锁死，防 .conf 泄露）</span>
            </label>
            <select
              value={expiresDays}
              onChange={(e) => setExpiresDays(Number(e.target.value))}
              className="rounded-md border border-slate-300 bg-white px-2 py-1 text-[11px] text-slate-700 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200"
            >
              <option value={0}>凭证有效期：永久有效（可随时吊销）</option>
              <option value={30}>凭证有效期：30 天</option>
              <option value={90}>凭证有效期：90 天</option>
            </select>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {effectiveTotp ? (
              <input
                value={issueTotp}
                onChange={(e) => setIssueTotp(e.target.value.replace(/\D/g, '').slice(0, 6))}
                placeholder="6 位 2FA 验证码"
                maxLength={6}
                className="w-36 rounded-lg border border-emerald-500/40 bg-white px-3 py-1.5 font-mono text-xs text-slate-900 outline-none focus:border-emerald-500 dark:bg-slate-900 dark:text-white"
              />
            ) : (
              <button
                type="button"
                onClick={onOpen2FA}
                className="text-[11px] text-amber-600 underline hover:text-amber-700 dark:text-amber-400"
              >
                建议开启 2FA 增强签发安全
              </button>
            )}
            <button
              type="submit"
              disabled={issuing || enabledNodes.length === 0}
              className="btn-primary inline-flex items-center gap-1.5 rounded-lg px-4 py-1.5 text-xs font-semibold disabled:opacity-50"
            >
              <Shield className="h-3.5 w-3.5" />
              {issuing ? '正在生成并同步...' : '签发并下载 .conf'}
            </button>
          </div>
        </div>
      </form>

      {/* 3. Active Devices & 2FA Dynamic Lock Table */}
      <div className="rounded-xl border border-slate-200/80 bg-white/80 p-3.5 dark:border-slate-800 dark:bg-slate-900/60">
        <div className="mb-2.5 flex items-center justify-between">
          <h3 className="text-xs font-bold text-slate-900 dark:text-white">
            已签发设备凭证与 2FA 动态锁 ({peers.length})
          </h3>
          <span className="text-[11px] text-slate-500 dark:text-slate-400">
            锁定后客户端即使连上 WireGuard，节点防火墙也会立即拦截其虚拟 IP
          </span>
        </div>

        {peers.length === 0 ? (
          <div className="rounded-lg border border-dashed border-slate-300 py-6 text-center text-xs text-slate-500 dark:border-slate-700">
            暂无已签发设备。请先在第 1 步开启至少一台节点的虚拟网卡，再在第 2 步签发设备配置。
          </div>
        ) : (
          <div className="space-y-2">
            {peers.map((p) => (
              <div
                key={p.id}
                className="flex flex-wrap items-center justify-between gap-2.5 rounded-lg border border-slate-200 bg-slate-50/70 px-3 py-2.5 text-xs dark:border-slate-800 dark:bg-slate-950/50"
              >
                <div className="min-w-0 space-y-0.5">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-semibold text-slate-900 dark:text-white">{p.name}</span>
                    <span className="rounded bg-sky-500/15 px-1.5 py-0.5 font-mono text-[11px] font-semibold text-sky-700 dark:text-cyan-300">
                      {p.virtual_ip}
                    </span>
                    <span
                      className={`rounded px-1.5 py-0.5 text-[10px] font-semibold ${
                        p.mode === 'hub'
                          ? 'bg-indigo-500/15 text-indigo-700 dark:text-indigo-300'
                          : 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300'
                      }`}
                    >
                      {p.mode === 'hub' ? '中心中转' : '去中心化直连'}
                    </span>
                    {p.is_activated ? (
                      <span className="inline-flex items-center gap-1 rounded bg-emerald-500/15 px-1.5 py-0.5 text-[10px] font-semibold text-emerald-700 dark:text-emerald-300">
                        <Unlock className="h-3 w-3" />
                        {p.require_2fa ? `已激活 · 剩 ${formatRemaining(p.remaining_seconds)}` : '常驻放行'}
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1 rounded bg-amber-500/15 px-1.5 py-0.5 text-[10px] font-semibold text-amber-700 dark:text-amber-300">
                        <Lock className="h-3 w-3" />
                        已锁定（需 2FA 激活）
                      </span>
                    )}
                  </div>
                  <div className="text-[11px] text-slate-500 dark:text-slate-400">
                    归属：{p.owner_label || p.created_by} · 节点范围：{p.target_node_ids === '*' ? '全部已启用节点' : `节点 #${p.target_node_ids}`} · 公钥：
                    <span className="font-mono">{p.public_key.slice(0, 14)}...</span>
                  </div>
                </div>

                <div className="flex items-center gap-1.5">
                  <button
                    type="button"
                    onClick={() => {
                      setActivateTarget(p);
                      setActivateModalHours(24);
                      setActivateModalTotp('');
                    }}
                    className="inline-flex items-center gap-1 rounded-md border border-emerald-500/40 bg-emerald-500/10 px-2.5 py-1 text-[11px] font-semibold text-emerald-700 hover:bg-emerald-500/20 dark:text-emerald-300"
                  >
                    <Unlock className="h-3 w-3" />
                    {p.is_activated ? '续期激活' : '2FA 激活'}
                  </button>
                  {p.is_activated && (
                    <button
                      type="button"
                      onClick={() => handleLock(p)}
                      className="inline-flex items-center gap-1 rounded-md border border-amber-500/40 bg-amber-500/10 px-2.5 py-1 text-[11px] font-semibold text-amber-700 hover:bg-amber-500/20 dark:text-amber-300"
                    >
                      <Lock className="h-3 w-3" />
                      立即锁定
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={() => handleRevoke(p)}
                    className="inline-flex items-center gap-1 rounded-md border border-rose-500/40 bg-rose-500/10 px-2.5 py-1 text-[11px] font-semibold text-rose-700 hover:bg-rose-500/20 dark:text-rose-300"
                  >
                    <Trash2 className="h-3 w-3" />
                    吊销
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* One-Time Client Config Modal */}
      {issuedModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/60 p-4 backdrop-blur-xs">
          <div className="w-full max-w-2xl rounded-2xl border border-slate-200 bg-white p-5 shadow-2xl dark:border-slate-800 dark:bg-slate-900">
            <div className="flex items-start justify-between gap-3">
              <div>
                <h3 className="text-sm font-bold text-slate-900 dark:text-white">
                  设备虚拟网卡配置已生成（虚拟 IP：{issuedModal.virtualIp}）
                </h3>
                <p className="mt-0.5 text-xs text-amber-700 dark:text-amber-300">
                  安全提示：客户端私钥仅本次展示，服务端已销毁且绝不落库，请立即下载或复制保存！
                </p>
              </div>
              <button
                type="button"
                onClick={() => setIssuedModal(null)}
                className="rounded-lg p-1 text-slate-400 hover:bg-slate-100 hover:text-slate-600 dark:hover:bg-slate-800"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            {issuedModal.downloadUrl && (
              <div className="mt-3 rounded-lg border border-sky-500/35 bg-sky-500/10 p-3 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-semibold text-sky-800 dark:text-cyan-300">
                    {issuedModal.emailSent
                      ? '已发送一次性阅后即焚下载链接至对方邮箱（15 分钟有效）'
                      : '已生成一次性阅后即焚下载链接（15 分钟有效，下载一次即销毁）'}
                  </span>
                  <button
                    type="button"
                    onClick={async () => {
                      await navigator.clipboard.writeText(issuedModal.downloadUrl || '');
                      setCopiedLink(true);
                      setTimeout(() => setCopiedLink(false), 1800);
                    }}
                    className="inline-flex items-center gap-1 rounded-md border border-sky-500/40 bg-white px-2 py-0.5 text-[11px] font-semibold text-sky-700 hover:bg-sky-50 dark:bg-slate-900 dark:text-cyan-300"
                  >
                    {copiedLink ? <Check className="h-3 w-3 text-emerald-500" /> : <Copy className="h-3 w-3" />}
                    {copiedLink ? '已复制链接' : '复制下载链接'}
                  </button>
                </div>
                <div className="mt-1 break-all font-mono text-[11px] text-slate-600 dark:text-slate-300">
                  {issuedModal.downloadUrl}
                </div>
                {issuedModal.emailError && (
                  <div className="mt-1 text-[11px] text-amber-700 dark:text-amber-300">
                    邮件发送提示：{issuedModal.emailError}
                  </div>
                )}
              </div>
            )}

            <pre className="mt-3 max-h-72 overflow-auto rounded-lg border border-slate-200 bg-slate-950 p-3 font-mono text-[11.5px] leading-relaxed text-emerald-300 dark:border-slate-800">
              {issuedModal.config}
            </pre>

            <div className="mt-3 flex flex-wrap items-center gap-x-3 gap-y-1 rounded-lg border border-slate-200/80 bg-slate-50 px-3 py-2 text-[11px] text-slate-600 dark:border-slate-800 dark:bg-slate-950/60 dark:text-slate-300">
              <span className="font-semibold text-slate-800 dark:text-slate-200">官方客户端下载：</span>
              <a href="https://download.wireguard.com/windows-client/wireguard-installer.exe" target="_blank" rel="noreferrer" className="text-sky-600 hover:underline dark:text-cyan-400">Windows (.exe)</a>
              <a href="https://apps.apple.com/us/app/wireguard/id1451685025" target="_blank" rel="noreferrer" className="text-sky-600 hover:underline dark:text-cyan-400">macOS</a>
              <a href="https://apps.apple.com/us/app/wireguard/id1441195209" target="_blank" rel="noreferrer" className="text-sky-600 hover:underline dark:text-cyan-400">iOS</a>
              <a href="https://download.wireguard.com/android-client/" target="_blank" rel="noreferrer" className="text-sky-600 hover:underline dark:text-cyan-400">Android (APK)</a>
              <a href="https://www.wireguard.com/install/" target="_blank" rel="noreferrer" className="text-sky-600 hover:underline dark:text-cyan-400">全平台官网</a>
            </div>

            <div className="mt-4 flex flex-wrap items-center justify-between gap-2">
              <span className="text-[11px] text-slate-500 dark:text-slate-400">
                导入 WireGuard 客户端后点击「激活」，即可通过服务器虚拟 IP（如 <code className="font-mono">10.99.0.1</code>）免 IP 变动稳定访问。
              </span>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={async () => {
                    await navigator.clipboard.writeText(issuedModal.config);
                    setCopiedConf(true);
                    setTimeout(() => setCopiedConf(false), 1800);
                  }}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 px-3 py-1.5 text-xs font-semibold text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800"
                >
                  {copiedConf ? <Check className="h-3.5 w-3.5 text-emerald-500" /> : <Copy className="h-3.5 w-3.5" />}
                  {copiedConf ? '已复制' : '复制配置'}
                </button>
                <button
                  type="button"
                  onClick={() => downloadConf(issuedModal.filename, issuedModal.config)}
                  className="btn-primary inline-flex items-center gap-1.5 rounded-lg px-3.5 py-1.5 text-xs font-semibold"
                >
                  <Download className="h-3.5 w-3.5" />
                  下载 {issuedModal.filename}
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* 2FA Activate Peer Modal */}
      {activateTarget && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/60 p-4 backdrop-blur-xs">
          <div className="w-full max-w-md rounded-2xl border border-slate-200 bg-white p-5 shadow-2xl dark:border-slate-800 dark:bg-slate-900">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-bold text-slate-900 dark:text-white">
                2FA 动态激活：{activateTarget.name}
              </h3>
              <button
                type="button"
                onClick={() => setActivateTarget(null)}
                className="rounded-lg p-1 text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
              激活后，目标节点防火墙将立即放行虚拟网卡 <code className="font-mono">{activateTarget.virtual_ip}</code>，到期自动重新锁死。
            </p>
            <div className="mt-3 space-y-3">
              <select
                value={activateModalHours}
                onChange={(e) => setActivateModalHours(Number(e.target.value))}
                className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-white"
              >
                <option value={12}>激活 12 小时</option>
                <option value={24}>激活 24 小时（推荐）</option>
                <option value={72}>激活 3 天</option>
                <option value={168}>激活 7 天</option>
              </select>
              {effectiveTotp && (
                <input
                  value={activateModalTotp}
                  onChange={(e) => setActivateModalTotp(e.target.value.replace(/\D/g, '').slice(0, 6))}
                  placeholder="请输入 6 位 2FA 动态口令"
                  maxLength={6}
                  className="w-full rounded-lg border border-emerald-500/50 bg-white px-3 py-2 font-mono text-xs text-slate-900 dark:bg-slate-950 dark:text-white"
                />
              )}
            </div>
            <div className="mt-4 flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setActivateTarget(null)}
                className="rounded-lg border border-slate-300 px-3 py-1.5 text-xs font-medium text-slate-600 dark:border-slate-700 dark:text-slate-300"
              >
                取消
              </button>
              <button
                type="button"
                disabled={activating}
                onClick={handleConfirmActivate}
                className="btn-primary rounded-lg px-4 py-1.5 text-xs font-semibold disabled:opacity-50"
              >
                {activating ? '正在激活...' : '确认激活并下发'}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
