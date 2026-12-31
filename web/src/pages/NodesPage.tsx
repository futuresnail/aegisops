import React, { useEffect, useMemo, useState } from 'react';
import {
  Check,
  ChevronDown,
  ChevronUp,
  Copy,
  Cpu,
  Edit3,
  Globe,
  GripVertical,
  HardDrive,
  HelpCircle,
  KeyRound,
  MemoryStick,
  Network,
  Plus,
  Server,
  Shield,
  Terminal,
  Trash2,
  Upload,
  X,
} from 'lucide-react';
import type { EChartsCoreOption } from 'echarts/core';
import { EChartBox } from '../components/EChartBox';
import { NetworkTopologyModal } from '../components/NetworkTopologyModal';
import { WebSSHTerminalModal } from '../components/WebSSHTerminalModal';
import { enrollSelfHost, fetchNodeMetrics, fetchSelfHostStatus, NodeMetricPoint, NodeMetricRange, SelfHostStatusDTO } from '../lib/apiClient';
import { clearNodeSSHCred, loadNodeSSHCred, saveNodeSSHCred } from '../lib/sshVault';
import { AccessGrant, CloudProvider, ServerNode, ThemeMode } from '../types';

const CLOUD_PROVIDERS: CloudProvider[] = ['腾讯云', '阿里云', '华为云', '火山引擎', '百度智能云', '其他云'];

const providerBadgeClass = (provider: CloudProvider): string => {
  switch (provider) {
    case '腾讯云':
      return 'bg-sky-500/15 text-sky-700 dark:text-sky-300';
    case '阿里云':
      return 'bg-orange-500/15 text-orange-700 dark:text-orange-300';
    case '华为云':
      return 'bg-rose-500/15 text-rose-700 dark:text-rose-300';
    case '火山引擎':
      return 'bg-indigo-500/15 text-indigo-700 dark:text-indigo-300';
    case '百度智能云':
      return 'bg-blue-500/15 text-blue-700 dark:text-blue-300';
    default:
      return 'bg-violet-500/15 text-violet-700 dark:text-violet-300';
  }
};

interface NodeActionResult {
  ok: boolean;
  nodeId?: number;
  installCmd?: string;
  expiresAt?: string;
  error?: string;
}

interface SSHInstallPayload {
  ssh_host?: string;
  ssh_port?: number;
  ssh_user?: string;
  ssh_password?: string;
  ssh_private_key?: string;
  ssh_passphrase?: string;
}

interface TerminalExecPayload {
  command: string;
  cwd?: string;
  mode?: 'agent' | 'ssh';
  ssh_host?: string;
  ssh_port?: number;
  ssh_user?: string;
  ssh_password?: string;
  ssh_private_key?: string;
  ssh_passphrase?: string;
}

interface ProtectedPortRule {
  protocol: 'tcp' | 'udp' | 'both';
  all_ports?: boolean;
  ranges?: Array<{ start: number; end: number }>;
}

interface NodesPageProps {
  theme: ThemeMode;
  isLiveMode?: boolean;
  centerVersion?: string;
  siteName?: string;
  clientIp?: string;
  nodes: ServerNode[];
  grants?: AccessGrant[];
  backups?: import('../types').BackupJob[];
  initialSelectedId?: number;
  onAddNode: (node: ServerNode) => Promise<NodeActionResult> | NodeActionResult | void;
  onUpdateNode?: (
    nodeId: number,
    patch: {
      name?: string;
      provider?: string;
      region?: string;
      role_tag?: string;
      public_ip?: string;
      private_ip?: string;
      ssh_port?: number;
    },
  ) => Promise<{ ok: boolean; error?: string }>;
  onDeleteNode?: (nodeId: number) => Promise<{ ok: boolean; error?: string }>;
  onSSHInstallNode?: (
    nodeId: number,
    payload: SSHInstallPayload,
  ) => Promise<{ ok: boolean; message?: string; output?: string; error?: string }>;
  onToggleNginxGate?: (
    nodeId: number,
    payload: { conf_path: string; service: string; enable: boolean },
  ) => Promise<{ ok: boolean; message?: string; error?: string }>;
  onUpgradeNodeWSS?: (nodeId: number) => Promise<{ ok: boolean; message?: string; error?: string }>;
  onExecTerminal?: (
    nodeId: number,
    payload: TerminalExecPayload,
  ) => Promise<{ ok: boolean; output: string; cwd: string; exit_code: number; channel?: string; error?: string }>;
  onRotateNodeToken?: (nodeId: number) => Promise<NodeActionResult>;
  onRevokeNodeToken?: (nodeId: number) => Promise<{ ok: boolean; error?: string }>;
  onReorderNodes?: (orderedNodeIds: number[]) => Promise<void> | void;
  onUpdateFirewallMode?: (
    nodeId: number,
    mode: 'monitor' | 'partial' | 'full',
    openPorts?: string,
    interNodeMesh?: boolean,
    interNodeMeshPorts?: string,
  ) => Promise<{ ok: boolean; error?: string }>;
  onUpdateProtectedPorts?: (nodeId: number, rules: ProtectedPortRule[]) => Promise<{ ok: boolean; error?: string }>;
  onRefreshNodes?: () => Promise<void> | void;
}

export const NodesPage: React.FC<NodesPageProps> = ({
  theme,
  isLiveMode = false,
  centerVersion = 'v0.1.5',
  siteName = 'AegisOps 海滩云卫',
  clientIp = '',
  nodes,
  grants = [],
  backups = [],
  initialSelectedId,
  onAddNode,
  onUpdateNode,
  onDeleteNode,
  onSSHInstallNode,
  onToggleNginxGate,
  onUpgradeNodeWSS,
  onExecTerminal,
  onRotateNodeToken,
  onRevokeNodeToken,
  onReorderNodes,
  onUpdateFirewallMode,
  onUpdateProtectedPorts,
  onRefreshNodes,
}) => {
  const [fwModeBusy, setFwModeBusy] = useState(false);
  const [fwOpenPortsDraft, setFwOpenPortsDraft] = useState('80,443');
  const [meshPortScope, setMeshPortScope] = useState<'all' | 'custom'>('all');
  const [meshPortsDraft, setMeshPortsDraft] = useState('');
  const [showTopology, setShowTopology] = useState(false);
  const [draggingNodeId, setDraggingNodeId] = useState<number | null>(null);
  const [dragOverNodeId, setDragOverNodeId] = useState<number | null>(null);
  const [inlineEditNodeId, setInlineEditNodeId] = useState<number | null>(null);
  const [inlineEditName, setInlineEditName] = useState('');
  const [inlineSaving, setInlineSaving] = useState(false);

  const commitInlineNameEdit = async (node: ServerNode) => {
    const trimmed = inlineEditName.trim();
    setInlineEditNodeId(null);
    if (!trimmed || trimmed === node.name || !onUpdateNode || inlineSaving) return;
    setInlineSaving(true);
    try {
      await onUpdateNode(node.id, {
        name: trimmed,
        provider: node.provider,
        region: node.region,
        role_tag: node.roleTag,
        public_ip: node.publicIp,
        ssh_port: node.sshPort,
      });
    } finally {
      setInlineSaving(false);
    }
  };

  const handleDropOnNode = (targetId: number) => {
    if (draggingNodeId === null || draggingNodeId === targetId || !onReorderNodes) {
      setDraggingNodeId(null);
      setDragOverNodeId(null);
      return;
    }
    const ids = nodes.map((n) => n.id);
    const fromIdx = ids.indexOf(draggingNodeId);
    const toIdx = ids.indexOf(targetId);
    if (fromIdx !== -1 && toIdx !== -1) {
      const next = [...ids];
      const [moved] = next.splice(fromIdx, 1);
      next.splice(toIdx, 0, moved);
      void onReorderNodes(next);
    }
    setDraggingNodeId(null);
    setDragOverNodeId(null);
  };
  const [providerFilter, setProviderFilter] = useState<'全部' | CloudProvider>('全部');
  const [selectedId, setSelectedId] = useState<number>(initialSelectedId ?? nodes[0]?.id ?? 0);

  useEffect(() => {
    if (initialSelectedId !== undefined) {
      setSelectedId(initialSelectedId);
      setProviderFilter('全部');
    }
  }, [initialSelectedId]);
  const [showAddModal, setShowAddModal] = useState(false);
  const [copied, setCopied] = useState(false);
  const [creating, setCreating] = useState(false);
  const [issuedCmd, setIssuedCmd] = useState<string | null>(null);
  const [issuedExpiresAt, setIssuedExpiresAt] = useState<string | null>(null);
  const [createError, setCreateError] = useState<string | null>(null);
  const [newName, setNewName] = useState('');
  const [newProvider, setNewProvider] = useState<CloudProvider>('腾讯云');
  const [newRegion, setNewRegion] = useState('');
  const [newIp, setNewIp] = useState('');
  const [newRole, setNewRole] = useState('业务应用节点');
  const [addInstallMode, setAddInstallMode] = useState<'manual' | 'ssh'>('manual');
  const [newSshAuthType, setNewSshAuthType] = useState<'password' | 'key'>('password');
  const [newSshPort, setNewSshPort] = useState('22');
  const [newSshUser, setNewSshUser] = useState('root');
  const [newSshPass, setNewSshPass] = useState('');
  const [newSshKey, setNewSshKey] = useState('');
  const [newSshKeyFileName, setNewSshKeyFileName] = useState('');
  const [newSshPassphrase, setNewSshPassphrase] = useState('');
  const [sshInstallOutput, setSshInstallOutput] = useState<string | null>(null);
  const [sshInstallSuccessMsg, setSshInstallSuccessMsg] = useState<string | null>(null);
  const [selfHostStatus, setSelfHostStatus] = useState<SelfHostStatusDTO | null>(null);
  const [enrollingSelf, setEnrollingSelf] = useState(false);

  useEffect(() => {
    if (!showAddModal || !isLiveMode) return;
    let cancelled = false;
    void fetchSelfHostStatus()
      .then((st) => {
        if (!cancelled) setSelfHostStatus(st);
      })
      .catch(() => {
        if (!cancelled) setSelfHostStatus(null);
      });
    return () => {
      cancelled = true;
    };
  }, [showAddModal, isLiveMode]);

  const handleEnrollSelf = async () => {
    if (enrollingSelf || !isLiveMode) return;
    setEnrollingSelf(true);
    setCreateError(null);
    setIssuedCmd(null);
    setIssuedExpiresAt(null);
    setSshInstallOutput(null);
    setSshInstallSuccessMsg(null);
    try {
      const res = await enrollSelfHost();
      if (onRefreshNodes) await onRefreshNodes();
      if (res.installed) {
        setSshInstallSuccessMsg(res.message || `已自动在中心端本机 (${res.center_ip}) 完成监控接入`);
        setSshInstallOutput(res.output || null);
        setSelfHostStatus((prev) => (prev ? { ...prev, enrolled: true, node_online: true, node_id: res.node_id } : prev));
      } else {
        setSshInstallSuccessMsg(res.message || `已登记中心端本机 (${res.center_ip})，请复制下方命令在本机执行`);
        if (res.install_cmd) setIssuedCmd(res.install_cmd);
        if (res.expires_at) setIssuedExpiresAt(res.expires_at);
        if (res.output) setSshInstallOutput(res.output);
        setSelfHostStatus((prev) => (prev ? { ...prev, enrolled: true, node_id: res.node_id } : prev));
        if (res.center_ip) {
          setNewName('中心主站');
          setNewIp(res.center_ip);
        }
      }
    } catch (err) {
      setCreateError(err instanceof Error ? err.message : '一键纳管本机失败');
    } finally {
      setEnrollingSelf(false);
    }
  };

  // Edit Node Modal state
  const [editingNode, setEditingNode] = useState<ServerNode | null>(null);
  const [editName, setEditName] = useState('');
  const [editProvider, setEditProvider] = useState<CloudProvider>('腾讯云');
  const [editRegion, setEditRegion] = useState('');
  const [editRole, setEditRole] = useState('');
  const [editPublicIp, setEditPublicIp] = useState('');
  const [editPrivateIp, setEditPrivateIp] = useState('');
  const [editSshPort, setEditSshPort] = useState('22');
  const [editSaving, setEditSaving] = useState(false);
  const [editError, setEditError] = useState('');

  // SSH Auto-Install Modal for existing node
  const [sshTargetNode, setSshTargetNode] = useState<ServerNode | null>(null);
  const [sshAuthType, setSshAuthType] = useState<'password' | 'key'>('password');
  const [sshHostInput, setSshHostInput] = useState('');
  const [sshPortInput, setSshPortInput] = useState('22');
  const [sshUserInput, setSshUserInput] = useState('root');
  const [sshPassInput, setSshPassInput] = useState('');
  const [sshKeyInput, setSshKeyInput] = useState('');
  const [sshKeyFileName, setSshKeyFileName] = useState('');
  const [sshPassphraseInput, setSshPassphraseInput] = useState('');
  const [sshRememberCred, setSshRememberCred] = useState(true);
  const [sshRunning, setSshRunning] = useState(false);
  const [sshResult, setSshResult] = useState<{ ok: boolean; text: string; output?: string } | null>(null);

  // Delete confirmation state
  const [deletingNode, setDeletingNode] = useState<ServerNode | null>(null);
  const [deleteLoading, setDeleteLoading] = useState(false);

  // One-click Nginx 444 Gate toggle state
  const [gateBusyPath, setGateBusyPath] = useState<string | null>(null);
  const [gateServiceMap, setGateServiceMap] = useState<Record<string, string>>({});
  const [gateMsg, setGateMsg] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);
  const [wssUpgradingId, setWssUpgradingId] = useState<number | null>(null);
  const [showSiteProtect, setShowSiteProtect] = useState(false);
  const [showAdvancedNodeOps, setShowAdvancedNodeOps] = useState(false);

  const handleWSSUpgradeNode = async (nodeId: number) => {
    if (!onUpgradeNodeWSS || wssUpgradingId !== null) return;
    setWssUpgradingId(nodeId);
    setGateMsg(null);
    try {
      const res = await onUpgradeNodeWSS(nodeId);
      setGateMsg({
        type: res.ok ? 'ok' : 'err',
        text: res.ok ? res.message || '已通过 WSS 下发 Agent 自我升级指令，约 10 秒后自动重启生效' : res.error || 'WSS 升级失败',
      });
    } finally {
      setWssUpgradingId(null);
    }
  };

  // Interactive Web Virtual Terminal Modal state (store node ID so live version/status updates flow in automatically)
  const [terminalNodeId, setTerminalNodeId] = useState<number | null>(null);
  const terminalNode = useMemo(
    () => (terminalNodeId === null ? null : nodes.find((n) => n.id === terminalNodeId) ?? null),
    [nodes, terminalNodeId],
  );

  const readPrivateKeyFile = (
    file: File | undefined,
    onLoaded: (content: string, fileName: string) => void,
    onError?: (msg: string) => void,
  ) => {
    if (!file) return;
    if (file.size > 64 * 1024) {
      onError?.('密钥文件过大（超过 64KB），请确认选择的是 SSH 私钥文件');
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      const text = typeof reader.result === 'string' ? reader.result : '';
      if (!text.trim()) {
        onError?.('读取到的密钥文件内容为空');
        return;
      }
      onLoaded(text, file.name);
    };
    reader.onerror = () => {
      onError?.('读取本地密钥文件失败');
    };
    reader.readAsText(file);
  };

  const openTerminalModal = (node: ServerNode) => {
    setTerminalNodeId(node.id);
  };

  const handleToggleSiteGate = async (node: ServerNode, confPath: string, service: string, nextEnable: boolean) => {
    if (!onToggleNginxGate || gateBusyPath) return;
    setGateBusyPath(confPath);
    setGateMsg(null);
    try {
      const res = await onToggleNginxGate(node.id, {
        conf_path: confPath,
        service,
        enable: nextEnable,
      });
      if (res.ok) {
        setGateMsg({ type: 'ok', text: res.message || `已${nextEnable ? '开启' : '关闭'} 444 隐身门禁并重载 Nginx` });
      } else {
        setGateMsg({ type: 'err', text: res.error || '切换失败' });
      }
    } finally {
      setGateBusyPath(null);
    }
  };

  const openEditModal = (node: ServerNode) => {
    setEditingNode(node);
    setEditName(node.name);
    setEditProvider(node.provider);
    setEditRegion(node.region || '');
    setEditRole(node.roleTag || '');
    setEditPublicIp(node.publicIp || '');
    setEditPrivateIp(node.privateIp || '');
    setEditSshPort(String(node.sshPort || 22));
    setEditError('');
  };

  const handleSaveEdit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!editingNode || !onUpdateNode || editSaving) return;
    if (!editName.trim()) {
      setEditError('主机别名不能为空');
      return;
    }
    setEditSaving(true);
    setEditError('');
    try {
      const res = await onUpdateNode(editingNode.id, {
        name: editName.trim(),
        provider: editProvider,
        region: editRegion.trim(),
        role_tag: editRole.trim(),
        public_ip: editPublicIp.trim(),
        private_ip: editPrivateIp.trim(),
        ssh_port: Number(editSshPort) || 22,
      });
      if (res.ok) {
        setEditingNode(null);
      } else {
        setEditError(res.error || '更新节点信息失败');
      }
    } finally {
      setEditSaving(false);
    }
  };

  const openSSHInstallModal = (node: ServerNode) => {
    setSshTargetNode(node);
    setSshAuthType('password');
    setSshHostInput(node.publicIp || '');
    setSshPortInput(String(node.sshPort || 22));
    setSshUserInput('root');
    setSshPassInput('');
    setSshKeyInput('');
    setSshKeyFileName('');
    setSshPassphraseInput('');
    setSshRememberCred(true);
    setSshResult(null);
    void loadNodeSSHCred(node.id).then((saved) => {
      if (!saved) return;
      if (saved.sshHost) setSshHostInput(saved.sshHost);
      if (saved.sshPort) setSshPortInput(saved.sshPort);
      if (saved.sshUser) setSshUserInput(saved.sshUser);
      setSshAuthType(saved.authType === 'key' ? 'key' : 'password');
      if (saved.sshPass) setSshPassInput(saved.sshPass);
      if (saved.sshKey) setSshKeyInput(saved.sshKey);
      if (saved.sshKeyFileName) setSshKeyFileName(saved.sshKeyFileName);
      if (saved.sshPassphrase) setSshPassphraseInput(saved.sshPassphrase);
      setSshRememberCred(true);
    });
  };

  const handleRunSSHInstall = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!sshTargetNode || !onSSHInstallNode || sshRunning) return;
    if (sshAuthType === 'password' && !sshPassInput) {
      setSshResult({ ok: false, text: '请填写 SSH 登录密码' });
      return;
    }
    if (sshAuthType === 'key' && !sshKeyInput.trim()) {
      setSshResult({ ok: false, text: '请上传 SSH 密钥文件或粘贴私钥内容' });
      return;
    }
    setSshRunning(true);
    setSshResult(null);
    try {
      const res = await onSSHInstallNode(sshTargetNode.id, {
        ssh_host: sshHostInput.trim(),
        ssh_port: Number(sshPortInput) || 22,
        ssh_user: sshUserInput.trim() || 'root',
        ssh_password: sshAuthType === 'password' ? sshPassInput : undefined,
        ssh_private_key: sshAuthType === 'key' ? sshKeyInput.trim() : undefined,
        ssh_passphrase: sshAuthType === 'key' && sshPassphraseInput ? sshPassphraseInput : undefined,
      });
      if (sshRememberCred) {
        void saveNodeSSHCred(sshTargetNode.id, {
          sshHost: sshHostInput.trim(),
          sshPort: String(Number(sshPortInput) || 22),
          sshUser: sshUserInput.trim() || 'root',
          authType: sshAuthType,
          sshPass: sshAuthType === 'password' ? sshPassInput : '',
          sshKey: sshAuthType === 'key' ? sshKeyInput.trim() : '',
          sshKeyFileName: sshAuthType === 'key' ? sshKeyFileName : '',
          sshPassphrase: sshAuthType === 'key' ? sshPassphraseInput : '',
          savedAt: Date.now(),
        });
      } else {
        clearNodeSSHCred(sshTargetNode.id);
        setSshPassInput('');
        setSshKeyInput('');
        setSshKeyFileName('');
        setSshPassphraseInput('');
      }
      setSshResult({
        ok: Boolean(res.ok),
        text: res.ok ? res.message || 'SSH 自动安装成功，节点即将上线' : res.error || 'SSH 自动安装失败',
        output: res.output,
      });
    } finally {
      setSshRunning(false);
    }
  };

  const handleConfirmDelete = async () => {
    if (!deletingNode || !onDeleteNode || deleteLoading) return;
    setDeleteLoading(true);
    try {
      const res = await onDeleteNode(deletingNode.id);
      if (res.ok) {
        if (selectedId === deletingNode.id) setSelectedId(0);
        setDeletingNode(null);
      }
    } finally {
      setDeleteLoading(false);
    }
  };
  const [ppProto, setPpProto] = useState<'tcp' | 'udp' | 'both'>('tcp');
  const [ppPortText, setPpPortText] = useState('');
  const [ppSaving, setPpSaving] = useState(false);
  const [ppError, setPpError] = useState('');

  const parseProtectedPorts = (raw?: string): ProtectedPortRule[] => {
    if (!raw) return [];
    try {
      const arr = JSON.parse(raw);
      return Array.isArray(arr) ? arr : [];
    } catch {
      return [];
    }
  };

  const handleAddProtectedPort = async (node: ServerNode) => {
    if (!onUpdateProtectedPorts || ppSaving) return;
    const parts = ppPortText.trim().split('-').map((s) => Number(s.trim()));
    const start = parts[0];
    const end = parts.length > 1 ? parts[1] : start;
    if (!Number.isInteger(start) || !Number.isInteger(end) || start < 1 || end > 65535 || start > end) {
      setPpError('端口格式无效，请填写 1-65535 的单端口或起止区间');
      return;
    }
    if ((ppProto === 'tcp' || ppProto === 'both') && ((start <= 80 && end >= 80) || (start <= 443 && end >= 443))) {
      setPpError('禁止将公共官网/控制通道端口 TCP 80 或 443 加入受保护端口，以免误封官网与控制台');
      return;
    }
    setPpError('');
    const existing = parseProtectedPorts(node.protectedPortsJson);
    const next: ProtectedPortRule[] = [...existing, { protocol: ppProto, ranges: [{ start, end }] }];
    setPpSaving(true);
    try {
      const res = await onUpdateProtectedPorts(node.id, next);
      if (res && !res.ok && res.error) setPpError(res.error);
    } finally {
      setPpSaving(false);
    }
  };

  const handleRemoveProtectedPort = async (node: ServerNode, idx: number) => {
    if (!onUpdateProtectedPorts || ppSaving) return;
    const existing = parseProtectedPorts(node.protectedPortsJson);
    const next = existing.filter((_, i) => i !== idx);
    setPpSaving(true);
    try {
      await onUpdateProtectedPorts(node.id, next);
    } finally {
      setPpSaving(false);
    }
  };

  const isDark = theme === 'dark';
  const activeProvidersKey = useMemo(
    () => CLOUD_PROVIDERS.filter((p) => nodes.some((n) => n.provider === p)).join(','),
    [nodes],
  );
  const activeProviders = useMemo(
    () => (activeProvidersKey ? (activeProvidersKey.split(',') as CloudProvider[]) : []),
    [activeProvidersKey],
  );
  useEffect(() => {
    if (providerFilter !== '全部' && !activeProviders.includes(providerFilter)) {
      setProviderFilter('全部');
    }
  }, [providerFilter, activeProviders]);
  const filtered = nodes.filter((n) => providerFilter === '全部' || n.provider === providerFilter);
  const selectedNode = filtered.find((n) => n.id === selectedId) ?? filtered[0] ?? null;

  // Real time-series metrics for selected node (1h / 24h / 7d / 30d)
  const [metricRange, setMetricRange] = useState<NodeMetricRange>('1h');
  const [liveMetrics, setLiveMetrics] = useState<NodeMetricPoint[]>([]);
  const selectedNodeIdVal = selectedNode?.id ?? 0;

  useEffect(() => {
    setFwOpenPortsDraft(selectedNode?.firewallOpenPorts || '80,443');
    const mp = (selectedNode?.interNodeMeshPorts || '').trim();
    setMeshPortsDraft(mp);
    setMeshPortScope(mp ? 'custom' : 'all');
  }, [selectedNodeIdVal, selectedNode?.firewallOpenPorts, selectedNode?.interNodeMeshPorts]);

  useEffect(() => {
    if (!isLiveMode || !selectedNodeIdVal) {
      setLiveMetrics([]);
      return;
    }
    let cancelled = false;
    const load = () => {
      fetchNodeMetrics(selectedNodeIdVal, metricRange)
        .then((pts) => {
          if (!cancelled) {
            setLiveMetrics(pts);
          }
        })
        .catch(() => {});
    };
    load();
    const refreshMs = metricRange === '1h' ? 15000 : 60000;
    const timer = setInterval(load, refreshMs);
    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, [isLiveMode, selectedNodeIdVal, metricRange]);

  const handleCopy = async (text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      setCopied(false);
    }
  };

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newName.trim() || !newIp.trim() || creating) return;
    if (addInstallMode === 'ssh') {
      if (newSshAuthType === 'password' && !newSshPass) {
        setCreateError('SSH 一键自动安装模式请填写目标服务器登录密码');
        return;
      }
      if (newSshAuthType === 'key' && !newSshKey.trim()) {
        setCreateError('SSH 密钥认证模式请上传密钥文件或粘贴私钥内容');
        return;
      }
    }
    setCreating(true);
    setCreateError(null);
    setIssuedCmd(null);
    setIssuedExpiresAt(null);
    setSshInstallOutput(null);
    setSshInstallSuccessMsg(null);
    const created: ServerNode = {
      id: Date.now(),
      name: newName.trim(),
      provider: newProvider,
      region: newRegion.trim(),
      roleTag: newRole.trim() || '通用服务器',
      publicIp: newIp.trim(),
      privateIp: '待上报',
      sshPort: Number(newSshPort) || 22,
      gitSshPort: 0,
      osInfo: '等待 Agent 首次心跳上报',
      agentVersion: '待接入',
      status: 'pending',
      cpuUsage: 0,
      memUsage: 0,
      diskUsage: 0,
      load1: 0,
      netInKBps: 0,
      netOutKBps: 0,
      uptimeDays: 0,
      services: [],
      cpuHistory: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
      memHistory: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    };
    try {
      const result = await onAddNode(created);
      if (result && result.ok && result.installCmd) {
        if (addInstallMode === 'ssh' && result.nodeId && onSSHInstallNode) {
          const sshRes = await onSSHInstallNode(result.nodeId, {
            ssh_host: newIp.trim(),
            ssh_port: Number(newSshPort) || 22,
            ssh_user: newSshUser.trim() || 'root',
            ssh_password: newSshAuthType === 'password' ? newSshPass : undefined,
            ssh_private_key: newSshAuthType === 'key' ? newSshKey.trim() : undefined,
            ssh_passphrase: newSshAuthType === 'key' && newSshPassphrase ? newSshPassphrase : undefined,
          });
          setNewSshPass('');
          setNewSshKey('');
          setNewSshKeyFileName('');
          setNewSshPassphrase('');
          if (sshRes.ok) {
            setSshInstallSuccessMsg(sshRes.message || '已通过 SSH 自动完成 Agent 安装并接入监控');
            setSshInstallOutput(sshRes.output || null);
            setNewName('');
            setNewIp('');
          } else {
            setCreateError(`节点已创建，但 SSH 自动安装失败：${sshRes.error || '未知错误'}（仍可复制下方命令手动安装）`);
            setIssuedCmd(result.installCmd);
            setIssuedExpiresAt(result.expiresAt ?? null);
            setSshInstallOutput(sshRes.output || null);
          }
        } else {
          setIssuedCmd(result.installCmd);
          setIssuedExpiresAt(result.expiresAt ?? null);
          setNewName('');
          setNewIp('');
        }
      } else {
        setCreateError(result?.error || '后端未返回真实安装命令，请检查权限与服务连接后重试。');
      }
    } catch (err) {
      setCreateError(err instanceof Error ? err.message : '创建节点失败');
    } finally {
      setCreating(false);
    }
  };

  const cpuColor = isDark ? '#38BDF8' : '#0284C7';
  const memColor = isDark ? '#A78BFA' : '#6366F1';

  const buildDetailOption = (node: ServerNode): EChartsCoreOption => {
    const useLive = isLiveMode && liveMetrics.length > 0;
    const xLabels = useLive
      ? liveMetrics.map((p) => {
          const d = new Date(p.recorded_at);
          if (!Number.isFinite(d.getTime())) return String(p.recorded_at).slice(11, 19);
          if (metricRange === '1h') {
            return d.toLocaleTimeString('zh-CN', { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' });
          }
          if (metricRange === '24h') {
            return d.toLocaleTimeString('zh-CN', { hour12: false, hour: '2-digit', minute: '2-digit' });
          }
          const mm = String(d.getMonth() + 1).padStart(2, '0');
          const dd = String(d.getDate()).padStart(2, '0');
          const hh = String(d.getHours()).padStart(2, '0');
          return metricRange === '7d' ? `${mm}-${dd} ${hh}:00` : `${mm}-${dd}`;
        })
      : ['-55m', '-50m', '-45m', '-40m', '-35m', '-30m', '-25m', '-20m', '-15m', '-10m', '-5m', '现在'];
    const cpuData = useLive ? liveMetrics.map((p) => Number(p.cpu_usage.toFixed(1))) : node.cpuHistory;
    const memData = useLive ? liveMetrics.map((p) => Number(p.mem_usage.toFixed(1))) : node.memHistory;

    return {
      backgroundColor: 'transparent',
      color: [cpuColor, memColor],
      tooltip: {
        trigger: 'axis',
        backgroundColor: isDark ? '#0F172A' : '#FFFFFF',
        borderColor: isDark ? '#334155' : '#CBD5E1',
        textStyle: { color: isDark ? '#F1F5F9' : '#0F172A', fontSize: 12 },
        valueFormatter: (v: unknown) => (typeof v === 'number' ? `${v.toFixed(1)}%` : String(v)),
      },
      legend: {
        top: 0,
        right: 0,
        icon: 'circle',
        itemWidth: 8,
        itemHeight: 8,
        textStyle: { color: isDark ? '#CBD5E1' : '#475569', fontSize: 11 },
      },
      grid: { left: 36, right: 10, top: 28, bottom: 22 },
      xAxis: {
        type: 'category',
        boundaryGap: false,
        data: xLabels,
        axisLine: { lineStyle: { color: isDark ? '#1E293B' : '#E2E8F0' } },
        axisLabel: { color: '#64748B', fontSize: 10, hideOverlap: true },
      },
      yAxis: {
        type: 'value',
        min: 0,
        max: 100,
        splitLine: { lineStyle: { color: isDark ? '#1E293B' : '#E2E8F0', type: 'dashed' } },
        axisLabel: { color: '#64748B', fontSize: 10, formatter: '{value}%' },
      },
      series: [
        {
          name: 'CPU',
          type: 'line',
          smooth: true,
          showSymbol: false,
          itemStyle: { color: cpuColor },
          lineStyle: { color: cpuColor, width: 2 },
          areaStyle: { color: isDark ? 'rgba(56, 189, 248, 0.14)' : 'rgba(2, 132, 199, 0.12)' },
          data: cpuData,
        },
        {
          name: '内存',
          type: 'line',
          smooth: true,
          showSymbol: false,
          itemStyle: { color: memColor },
          lineStyle: { color: memColor, width: 2 },
          areaStyle: { color: isDark ? 'rgba(167, 139, 250, 0.14)' : 'rgba(99, 102, 241, 0.12)' },
          data: memData,
        },
      ],
    };
  };

  const statusBadge = (status: ServerNode['status']) => {
    if (status === 'warning')
      return { text: '高水位预警', cls: 'bg-amber-500/15 text-amber-700 dark:text-amber-300', dot: 'bg-amber-500' };
    if (status === 'pending')
      return { text: '待接入 Agent', cls: 'bg-slate-500/15 text-slate-600 dark:text-slate-300', dot: 'bg-slate-400' };
    if (status === 'offline')
      return { text: '已离线', cls: 'bg-rose-500/15 text-rose-700 dark:text-rose-300', dot: 'bg-rose-500' };
    return { text: '运行正常', cls: 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300', dot: 'bg-emerald-500' };
  };

  return (
    <div className="space-y-4">
      {/* Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <div className="flex flex-wrap items-center gap-1 rounded-lg border border-slate-200 bg-white p-1 dark:border-slate-800 dark:bg-slate-900/70">
            {(['全部', ...activeProviders] as const).map((tab) => (
              <button
                key={tab}
                type="button"
                onClick={() => setProviderFilter(tab)}
                className={`whitespace-nowrap rounded-[10px] px-2.5 py-1.5 text-xs font-medium transition-colors ${
                  providerFilter === tab
                    ? 'bg-sky-500/15 text-sky-700 dark:bg-cyan-500/20 dark:text-cyan-300'
                    : 'text-slate-500 hover:text-slate-800 dark:text-slate-400 dark:hover:text-slate-200'
                }`}
              >
                {tab}
              </button>
            ))}
          </div>
          <button
            type="button"
            onClick={() => setShowTopology(true)}
            className="inline-flex items-center gap-1.5 whitespace-nowrap rounded-lg border border-sky-500/35 bg-sky-500/10 px-3 py-2 text-xs font-semibold text-sky-700 transition hover:bg-sky-500/20 dark:border-cyan-500/35 dark:bg-cyan-500/10 dark:text-cyan-300 dark:hover:bg-cyan-500/20"
            title="查看多云节点互联与个人放行通讯拓扑图（支持下载 PNG/SVG）"
          >
            <Network className="h-3.5 w-3.5" />
            拓扑图
          </button>
        </div>

        <button
          onClick={() => setShowAddModal(true)}
          className="inline-flex items-center gap-1.5 whitespace-nowrap rounded-lg bg-sky-600 px-3.5 py-2 text-xs font-semibold text-white shadow-sm transition hover:bg-sky-500 dark:bg-cyan-500 dark:text-slate-950 dark:hover:bg-cyan-400"
        >
          <Plus className="h-4 w-4" />
          纳管新服务器
        </button>
      </div>

      <div className="grid grid-cols-1 items-start gap-4 xl:grid-cols-3">
        {/* Node List */}
        <div className="space-y-3 xl:col-span-2">
          {filtered.length === 0 && (
            <div className="ops-card flex flex-col items-center justify-center rounded-[10px] px-6 py-14 text-center">
              <div className="mb-3 flex h-11 w-11 items-center justify-center rounded-xl bg-sky-500/10 text-sky-600 dark:bg-cyan-500/10 dark:text-cyan-400">
                <Server className="h-5 w-5" />
              </div>
              <h4 className="text-sm font-semibold text-slate-900 dark:text-white">尚未纳管任何 Linux 服务器节点</h4>
              <p className="mt-1.5 max-w-md text-xs leading-relaxed text-slate-500 dark:text-slate-400">
                点击下方按钮生成一次性安全注册命令，在目标 Linux 服务器运行即可接入（零 Docker，约 15MB 内存，实时监控资源并下发动态零信任放行规则）。
              </p>
              <button
                type="button"
                onClick={() => setShowAddModal(true)}
                className="btn-primary mt-4 inline-flex items-center gap-1.5 rounded-lg px-4 py-2 text-xs font-semibold"
              >
                <Plus className="h-3.5 w-3.5" />
                纳管第一台服务器
              </button>
            </div>
          )}
          {filtered.map((node) => {
            const isSelected = selectedNode?.id === node.id;
            const isDragging = draggingNodeId === node.id;
            const isDragOver = dragOverNodeId === node.id && draggingNodeId !== node.id;
            const badge = statusBadge(node.status);
            return (
              <div
                key={node.id}
                draggable={Boolean(onReorderNodes) && inlineEditNodeId !== node.id}
                onDragStart={(e) => {
                  setDraggingNodeId(node.id);
                  e.dataTransfer.effectAllowed = 'move';
                  e.dataTransfer.setData('text/plain', String(node.id));
                }}
                onDragOver={(e) => {
                  if (draggingNodeId === null) return;
                  e.preventDefault();
                  e.dataTransfer.dropEffect = 'move';
                  if (dragOverNodeId !== node.id) setDragOverNodeId(node.id);
                }}
                onDragLeave={() => {
                  if (dragOverNodeId === node.id) setDragOverNodeId(null);
                }}
                onDrop={(e) => {
                  e.preventDefault();
                  handleDropOnNode(node.id);
                }}
                onDragEnd={() => {
                  setDraggingNodeId(null);
                  setDragOverNodeId(null);
                }}
                onClick={() => {
                  if (inlineEditNodeId === node.id) return;
                  if (isSelected && onUpdateNode) {
                    openEditModal(node);
                  } else {
                    setSelectedId(node.id);
                  }
                }}
                onDoubleClick={() => {
                  if (onUpdateNode) openEditModal(node);
                }}
                className={`ops-card relative cursor-pointer rounded-[10px] p-4 transition-all ${
                  isDragging
                    ? 'scale-[0.99] opacity-55 ring-2 ring-sky-400/50'
                    : isDragOver
                      ? 'ring-2 ring-sky-500 dark:ring-cyan-400'
                      : isSelected
                        ? 'ring-1 ring-sky-500/35 dark:ring-cyan-500/30'
                        : 'ops-card-hover'
                }`}
              >
                {isSelected && (
                  <span
                    aria-hidden="true"
                    className="pointer-events-none absolute inset-y-0 left-0 w-1 rounded-l-[10px] bg-sky-500 dark:bg-cyan-400"
                  />
                )}
                <div className="flex items-start justify-between gap-3">
                  <div className="flex min-w-0 items-start gap-2.5">
                    {onReorderNodes && (
                      <div
                        title="按住拖拽调整主机排序"
                        onClick={(e) => e.stopPropagation()}
                        className="mt-2 shrink-0 cursor-grab text-slate-300 transition hover:text-slate-500 active:cursor-grabbing dark:text-slate-600 dark:hover:text-slate-300"
                      >
                        <GripVertical className="h-4 w-4" />
                      </div>
                    )}
                    <div
                      className={`mt-0.5 flex h-9 w-9 shrink-0 items-center justify-center rounded-lg ${
                        node.status === 'warning'
                          ? 'bg-amber-500/15 text-amber-600 dark:text-amber-400'
                          : node.status === 'pending'
                            ? 'bg-slate-500/15 text-slate-500'
                            : 'bg-sky-500/15 text-sky-600 dark:text-cyan-400'
                      }`}
                    >
                      <Server className="h-4 w-4" />
                    </div>
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-1.5">
                        {inlineEditNodeId === node.id ? (
                          <input
                            autoFocus
                            value={inlineEditName}
                            onClick={(e) => e.stopPropagation()}
                            onChange={(e) => setInlineEditName(e.target.value)}
                            onBlur={() => void commitInlineNameEdit(node)}
                            onKeyDown={(e) => {
                              if (e.key === 'Enter') {
                                e.preventDefault();
                                void commitInlineNameEdit(node);
                              } else if (e.key === 'Escape') {
                                setInlineEditNodeId(null);
                              }
                            }}
                            className="w-40 rounded-md border border-sky-500 bg-white px-2 py-0.5 font-mono text-sm font-semibold text-slate-900 outline-none ring-2 ring-sky-500/20 dark:bg-slate-900 dark:text-white"
                          />
                        ) : (
                          <span
                            title="点击直接快速修改主机别名；再次点击卡片编辑完整信息"
                            onClick={(e) => {
                              if (!onUpdateNode) return;
                              e.stopPropagation();
                              setSelectedId(node.id);
                              setInlineEditNodeId(node.id);
                              setInlineEditName(node.name);
                            }}
                            className="group/name inline-flex items-center gap-1 break-all rounded px-0.5 font-mono text-sm font-semibold text-slate-900 transition hover:bg-sky-500/10 hover:text-sky-700 dark:text-white dark:hover:text-cyan-300"
                          >
                            {node.name}
                            {onUpdateNode && (
                              <Edit3 className="h-3 w-3 opacity-0 transition group-hover/name:opacity-70" />
                            )}
                          </span>
                        )}
                        <span className={`rounded-lg px-1.5 py-0.5 text-[11px] font-medium ${providerBadgeClass(node.provider)}`}>
                          {node.region ? `${node.provider} · ${node.region}` : node.provider}
                        </span>
                        <span className={`inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[11px] font-medium ${badge.cls}`}>
                          <span className={`h-1.5 w-1.5 rounded-full ${badge.dot}`} />
                          {badge.text}
                        </span>
                      </div>
                      <p className="mt-1 break-words text-xs text-slate-500 dark:text-slate-400">
                        {node.hostname ? (
                          <>
                            主机名 <span className="font-mono text-slate-700 dark:text-slate-200">{node.hostname}</span> ·{' '}
                          </>
                        ) : (
                          <>主机名待 Agent 上报 · </>
                        )}
                        {node.roleTag} · <span className="font-mono text-slate-700 dark:text-slate-300">{node.publicIp}</span>
                      </p>
                    </div>
                  </div>
                  <div className="shrink-0 text-right text-xs text-slate-500 dark:text-slate-400 tabular-nums">
                    <div title="Linux 近 1 分钟实时平均负载（不超过 CPU 核心数为健康）">1分钟负载 {node.load1}</div>
                    <div className="mt-0.5 flex items-center justify-end gap-1 xl:hidden">
                      {isSelected ? <ChevronUp className="h-4 w-4" /> : <ChevronDown className="h-4 w-4" />}
                    </div>
                  </div>
                </div>

                {/* Resource Bars */}
                <div className="mt-3.5 grid grid-cols-3 gap-2.5">
                  <MetricBar
                    icon={<Cpu className="h-3 w-3" />}
                    label="CPU"
                    spec={node.cpuCores ? `${node.cpuCores}核` : undefined}
                    title={node.cpuCores ? `CPU 核心数：${node.cpuCores} 核` : undefined}
                    value={node.cpuUsage}
                  />
                  <MetricBar
                    icon={<MemoryStick className="h-3 w-3" />}
                    label="内存"
                    spec={
                      node.memTotalMb
                        ? node.memTotalMb >= 1024
                          ? `${Math.max(1, Math.round(node.memTotalMb / 1024))}G`
                          : `${node.memTotalMb}M`
                        : undefined
                    }
                    title={
                      node.memTotalMb
                        ? `总内存：${(node.memTotalMb / 1024).toFixed(1)} GB (${node.memTotalMb} MB)`
                        : undefined
                    }
                    value={node.memUsage}
                  />
                  <MetricBar
                    icon={<HardDrive className="h-3 w-3" />}
                    label="磁盘"
                    spec={
                      node.diskTotalGb
                        ? node.diskTotalGb >= 1024
                          ? `${(node.diskTotalGb / 1024).toFixed(1)}T`
                          : `${Math.round(node.diskTotalGb)}G`
                        : undefined
                    }
                    title={node.diskTotalGb ? `根分区总容量：${node.diskTotalGb.toFixed(1)} GB` : undefined}
                    value={node.diskUsage}
                  />
                </div>

                {/* Services (only actual listening ports reported by Agent) */}
                {node.services.filter((s) => s.status === 'up').length > 0 && (
                  <div className="mt-3 flex flex-wrap gap-1.5">
                    {node.services
                      .filter((s) => s.status === 'up')
                      .slice(0, 10)
                      .map((svc, idx) => (
                        <span
                          key={`${svc.port}-${idx}`}
                          title={
                            svc.exposure === 'public'
                              ? '公网监听端口'
                              : svc.exposure === 'restricted'
                                ? '非回环监听端口（受控面）'
                                : '本机回环监听端口 (127.0.0.1)'
                          }
                          className={`inline-flex items-center gap-1 rounded-[10px] border px-2 py-0.5 text-[11px] ${
                            svc.exposure === 'public'
                              ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                              : svc.exposure === 'restricted'
                                ? 'border-sky-500/30 bg-sky-500/10 text-sky-700 dark:text-cyan-300'
                                : 'border-slate-200 bg-slate-100 text-slate-600 dark:border-slate-700 dark:bg-slate-800/70 dark:text-slate-300'
                          }`}
                        >
                          <span className="h-1.5 w-1.5 rounded-full bg-emerald-500" />
                          {svc.name}:{svc.port}
                        </span>
                      ))}
                    {node.services.filter((s) => s.status === 'up').length > 10 && (
                      <span className="inline-flex items-center rounded-[10px] border border-slate-200 bg-slate-50 px-2 py-0.5 text-[11px] text-slate-500 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-400">
                        +{node.services.filter((s) => s.status === 'up').length - 10} 端口
                      </span>
                    )}
                  </div>
                )}

                {/* Mobile & Tablet Inline Detail Drawer (no scrolling to bottom!) */}
                {isSelected && (
                  <div className="mt-4 border-t border-slate-200 pt-3.5 dark:border-slate-800 xl:hidden">
                    <NodeDetailContent
                      node={node}
                      option={buildDetailOption(node)}
                      metricRange={metricRange}
                      onChangeMetricRange={setMetricRange}
                    />
                  </div>
                )}
              </div>
            );
          })}
        </div>

        {/* Desktop Sticky Detail Panel */}
        <div className="ops-card sticky top-0 hidden rounded-[10px] p-5 xl:block">
          {selectedNode ? (
            <>
              <NodeDetailContent
                node={selectedNode}
                option={buildDetailOption(selectedNode)}
                metricRange={metricRange}
                onChangeMetricRange={setMetricRange}
              />
              {(onUpdateNode || onExecTerminal || onSSHInstallNode || onDeleteNode) && (
                <div className="mt-4 flex flex-nowrap items-center gap-2 overflow-x-auto border-t border-slate-200 pt-3 dark:border-slate-800">
                  {onExecTerminal && (
                    <button
                      type="button"
                      title={
                        selectedNode.controlChannel === 'ws'
                          ? '打开远程终端（在线节点默认免密直连）'
                          : '打开远程终端（支持密码与密钥文件登录）'
                      }
                      onClick={() => openTerminalModal(selectedNode)}
                      className="inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded-lg bg-sky-600 px-3 py-1.5 text-[11px] font-semibold text-white hover:bg-sky-500 dark:bg-cyan-500 dark:text-slate-950 dark:hover:bg-cyan-400"
                    >
                      <Terminal className="h-3.5 w-3.5 shrink-0" />
                      远程终端
                    </button>
                  )}
                  {onSSHInstallNode && selectedNode.controlChannel !== 'ws' && (
                    <button
                      type="button"
                      title="输入服务器密码或上传密钥文件，一键安装监控组件上线"
                      onClick={() => openSSHInstallModal(selectedNode)}
                      className="inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-2.5 py-1.5 text-[11px] font-semibold text-emerald-700 hover:bg-emerald-500/20 dark:text-emerald-300"
                    >
                      一键接入监控
                    </button>
                  )}
                  {onUpdateNode && (
                    <button
                      type="button"
                      title="编辑服务器信息"
                      onClick={() => openEditModal(selectedNode)}
                      className="inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-[11px] font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"
                    >
                      <Edit3 className="h-3 w-3 shrink-0" />
                      编辑
                    </button>
                  )}
                  {onDeleteNode && (
                    <button
                      type="button"
                      title="删除服务器节点"
                      onClick={() => setDeletingNode(selectedNode)}
                      className="ml-auto inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded-lg border border-rose-500/35 bg-rose-500/10 px-2.5 py-1.5 text-[11px] font-medium text-rose-700 hover:bg-rose-500/20 dark:text-rose-300"
                    >
                      <Trash2 className="h-3 w-3 shrink-0" />
                      删除
                    </button>
                  )}
                </div>
              )}

              {/* Host Firewall Takeover Mode: Read-Only Monitor / Partial Takeover / Full Takeover */}
              {onUpdateFirewallMode && (() => {
                const curMode: 'monitor' | 'partial' | 'full' =
                  selectedNode.firewallMode === 'full'
                    ? 'full'
                    : selectedNode.firewallMode === 'partial'
                      ? 'partial'
                      : 'monitor';
                const savedOpenPorts = selectedNode.firewallOpenPorts || '80,443';
                const savedMeshEnabled = Boolean(selectedNode.interNodeMesh);
                const savedMeshPorts = (selectedNode.interNodeMeshPorts || '').trim();
                const isVersionOlder = (cur: string, target: string) => {
                  const parse = (v: string) =>
                    v
                      .replace(/^v/i, '')
                      .split('.')
                      .map((n) => parseInt(n, 10) || 0);
                  const a = parse(cur);
                  const b = parse(target);
                  for (let i = 0; i < Math.max(a.length, b.length); i++) {
                    const av = a[i] ?? 0;
                    const bv = b[i] ?? 0;
                    if (av !== bv) return av < bv;
                  }
                  return false;
                };
                const isOldAgent = Boolean(
                  selectedNode.controlChannel === 'ws' &&
                    centerVersion &&
                    selectedNode.agentVersion &&
                    isVersionOlder(selectedNode.agentVersion, centerVersion),
                );
                const applyMode = async (
                  nextMode: 'monitor' | 'partial' | 'full',
                  portsVal?: string,
                  nextMesh?: boolean,
                  nextMeshPorts?: string,
                ) => {
                  setFwModeBusy(true);
                  try {
                    await onUpdateFirewallMode(
                      selectedNode.id,
                      nextMode,
                      portsVal ?? savedOpenPorts,
                      nextMesh ?? savedMeshEnabled,
                      nextMeshPorts ?? savedMeshPorts,
                    );
                  } finally {
                    setFwModeBusy(false);
                  }
                };
                return (
                  <div className="mt-4 rounded-lg border border-slate-200 bg-slate-50/80 p-3 dark:border-slate-800 dark:bg-slate-950/60">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="min-w-0">
                        <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-800 dark:text-slate-100">
                          <Shield
                            className={`h-3.5 w-3.5 shrink-0 ${
                              curMode === 'full'
                                ? 'text-rose-500'
                                : curMode === 'partial'
                                  ? 'text-sky-500'
                                  : 'text-slate-400'
                            }`}
                          />
                          <span>宿主机防火墙接管模式</span>
                          <span
                            className={`rounded px-1.5 py-0.5 text-[10px] font-semibold ${
                              curMode === 'full'
                                ? 'bg-rose-500/15 text-rose-700 dark:text-rose-300'
                                : curMode === 'partial'
                                  ? 'bg-sky-500/15 text-sky-700 dark:text-cyan-300'
                                  : 'bg-slate-500/15 text-slate-600 dark:text-slate-300'
                            }`}
                          >
                            {curMode === 'full'
                              ? '全部接管（含 80/443）'
                              : curMode === 'partial'
                                ? `部分接管（公开 ${savedOpenPorts}）`
                                : '只读监控'}
                          </span>
                        </div>
                        <p className="mt-1 text-[11px] leading-relaxed text-slate-500 dark:text-slate-400">
                          {curMode === 'full'
                            ? '已全面接管宿主机防火墙：包括 80/443、8888 宝塔、22 SSH、3306 在内的全部 1-65535 端口默认拦截，仅白名单 IP 可访问（接管前已自动备份原防火墙，切回只读时自动还原）。'
                            : curMode === 'partial'
                              ? `已部分接管宿主机防火墙：仅对外公开 ${savedOpenPorts}（供公开官网或下方 Nginx 444 站点门禁使用），其余所有端口（8888 宝塔 / 22 SSH / 3306 等）一律拦截，仅放行白名单 IP。`
                              : '当前为只读监控模式，不修改宿主机防火墙；开启接管前将自动备份宿主机原始防火墙配置与开关状态，切回只读时自动恢复原状。'}
                        </p>
                      </div>
                      <div className="inline-flex shrink-0 rounded-lg border border-slate-200 bg-white p-0.5 text-[11px] font-semibold dark:border-slate-700 dark:bg-slate-900">
                        <button
                          type="button"
                          disabled={fwModeBusy || curMode === 'monitor'}
                          onClick={() => void applyMode('monitor')}
                          className={`rounded-md px-2.5 py-1 transition ${
                            curMode === 'monitor'
                              ? 'bg-slate-800 text-white shadow-xs dark:bg-slate-700'
                              : 'text-slate-500 hover:text-slate-800 dark:text-slate-400 dark:hover:text-white'
                          }`}
                        >
                          只读监控
                        </button>
                        <button
                          type="button"
                          disabled={fwModeBusy || curMode === 'partial'}
                          onClick={() => {
                            setFwOpenPortsDraft(savedOpenPorts);
                            void applyMode('partial', savedOpenPorts);
                          }}
                          className={`rounded-md px-2.5 py-1 transition ${
                            curMode === 'partial'
                              ? 'bg-sky-600 text-white shadow-xs'
                              : 'text-slate-500 hover:text-sky-700 dark:text-slate-400 dark:hover:text-cyan-300'
                          }`}
                        >
                          部分接管
                        </button>
                        <button
                          type="button"
                          disabled={fwModeBusy || curMode === 'full'}
                          onClick={() => void applyMode('full')}
                          className={`rounded-md px-2.5 py-1 transition ${
                            curMode === 'full'
                              ? 'bg-rose-600 text-white shadow-xs'
                              : 'text-slate-500 hover:text-rose-700 dark:text-slate-400 dark:hover:text-rose-300'
                          }`}
                        >
                          全部接管
                        </button>
                      </div>
                    </div>

                    {curMode === 'partial' && (
                      <div className="mt-2.5 flex flex-wrap items-center gap-2 border-t border-slate-200/80 pt-2.5 text-[11px] dark:border-slate-800">
                        <span className="font-medium text-slate-600 dark:text-slate-300">对外放行端口（逗号分隔）：</span>
                        <input
                          value={fwOpenPortsDraft}
                          onChange={(e) => setFwOpenPortsDraft(e.target.value)}
                          placeholder="例如：80,443"
                          className="w-40 rounded-md border border-slate-300 bg-white px-2.5 py-1 font-mono text-[11px] text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                        />
                        <button
                          type="button"
                          disabled={fwModeBusy}
                          onClick={() => void applyMode('partial', fwOpenPortsDraft)}
                          className="rounded-md border border-sky-500/40 bg-sky-500/10 px-2.5 py-1 font-semibold text-sky-700 hover:bg-sky-500/20 disabled:opacity-50 dark:text-cyan-300"
                        >
                          保存并下发
                        </button>
                      </div>
                    )}

                    {/* Inter-Node Mesh Toggle + All/Custom Ports */}
                    <div className="mt-2.5 border-t border-slate-200/80 pt-2.5 text-[11px] dark:border-slate-800">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <label className="inline-flex cursor-pointer items-center gap-2 select-none">
                          <input
                            type="checkbox"
                            disabled={fwModeBusy}
                            checked={savedMeshEnabled}
                            onChange={(e) => {
                              const checked = e.target.checked;
                              if (checked) {
                                const hasCustom = Boolean(savedMeshPorts);
                                setMeshPortScope(hasCustom ? 'custom' : 'all');
                                setMeshPortsDraft(savedMeshPorts);
                                void applyMode(curMode, savedOpenPorts, true, savedMeshPorts);
                              } else {
                                void applyMode(curMode, savedOpenPorts, false, savedMeshPorts);
                              }
                            }}
                            className="h-3.5 w-3.5 rounded border-slate-300 text-sky-600 focus:ring-sky-500 dark:border-slate-600 dark:bg-slate-900"
                          />
                          <span className="font-semibold text-slate-700 dark:text-slate-200">
                            允许与其他已纳管节点互联
                          </span>
                          <span
                            className={`rounded px-1.5 py-0.5 text-[10px] font-medium ${
                              savedMeshEnabled
                                ? 'bg-violet-500/15 text-violet-700 dark:text-violet-300'
                                : 'bg-slate-500/10 text-slate-500 dark:text-slate-400'
                            }`}
                          >
                            {savedMeshEnabled
                              ? savedMeshPorts
                                ? `已开启 · 端口 ${savedMeshPorts}`
                                : '已开启 · 全部端口'
                              : '未开启 · 节点隔离'}
                          </span>
                        </label>

                        {savedMeshEnabled && (
                          <div className="inline-flex items-center rounded-md border border-slate-200 bg-white p-0.5 text-[10px] font-semibold dark:border-slate-700 dark:bg-slate-900">
                            <button
                              type="button"
                              disabled={fwModeBusy}
                              onClick={() => {
                                setMeshPortScope('all');
                                setMeshPortsDraft('');
                                void applyMode(curMode, savedOpenPorts, true, '');
                              }}
                              className={`rounded px-2 py-0.5 transition ${
                                meshPortScope === 'all' && !savedMeshPorts
                                  ? 'bg-violet-600 text-white shadow-xs'
                                  : 'text-slate-500 hover:text-slate-800 dark:text-slate-400 dark:hover:text-white'
                              }`}
                            >
                              全部端口
                            </button>
                            <button
                              type="button"
                              disabled={fwModeBusy}
                              onClick={() => {
                                setMeshPortScope('custom');
                                if (!meshPortsDraft && savedMeshPorts) {
                                  setMeshPortsDraft(savedMeshPorts);
                                }
                              }}
                              className={`rounded px-2 py-0.5 transition ${
                                meshPortScope === 'custom' || Boolean(savedMeshPorts)
                                  ? 'bg-violet-600 text-white shadow-xs'
                                  : 'text-slate-500 hover:text-slate-800 dark:text-slate-400 dark:hover:text-white'
                              }`}
                            >
                              指定端口
                            </button>
                          </div>
                        )}
                      </div>

                      {!savedMeshEnabled ? (
                        <p className="mt-1 pl-5.5 text-[10.5px] text-slate-500 dark:text-slate-400">
                          未勾选时默认节点间隔离，仅执行接管规则 + 自动保障中心端 WSS 心跳与指标上传。
                        </p>
                      ) : meshPortScope === 'custom' || Boolean(savedMeshPorts) ? (
                        <div className="mt-2 flex flex-wrap items-center gap-2 pl-5.5">
                          <span className="text-slate-600 dark:text-slate-300">互联放行端口（支持区间）：</span>
                          <input
                            value={meshPortsDraft}
                            onChange={(e) => setMeshPortsDraft(e.target.value)}
                            placeholder="例如：3306,6379,8000-8099"
                            className="w-52 rounded-md border border-slate-300 bg-white px-2.5 py-1 font-mono text-[11px] text-slate-900 outline-none focus:border-violet-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                          />
                          <button
                            type="button"
                            disabled={fwModeBusy || !meshPortsDraft.trim()}
                            onClick={() => void applyMode(curMode, savedOpenPorts, true, meshPortsDraft.trim())}
                            className="rounded-md border border-violet-500/40 bg-violet-500/10 px-2.5 py-1 font-semibold text-violet-700 hover:bg-violet-500/20 disabled:opacity-50 dark:text-violet-300"
                          >
                            保存互联端口
                          </button>
                        </div>
                      ) : (
                        <p className="mt-1 pl-5.5 text-[10.5px] text-violet-600/90 dark:text-violet-300/80">
                          已放行其他已纳管节点公网 / 内网 IP 访问本机全部端口（TCP + UDP），并在拓扑图中实时显示互联连线。
                        </p>
                      )}
                    </div>

                    {isOldAgent && curMode !== 'monitor' && (
                      <div className="mt-2 rounded-md border border-amber-500/30 bg-amber-500/10 px-2.5 py-1.5 text-[11px] text-amber-700 dark:text-amber-300">
                        提示：该节点 Agent 当前为 {selectedNode.agentVersion}，请先点击「WSS 升级 Agent」升级至 {centerVersion} 以启用三模式接管与原始防火墙自动备份还原。
                      </div>
                    )}
                  </div>
                );
              })()}

              {/* Collapsible One-Click Website Access Protection (Auto-discovered Nginx sites) */}
              {onToggleNginxGate && (() => {
                const isAgentLatest = Boolean(
                  centerVersion && selectedNode.agentVersion && selectedNode.agentVersion === centerVersion,
                );
                const siteCount = selectedNode.nginxSites?.length ?? 0;
                const enabledCount = selectedNode.nginxSites?.filter((s) => s.enabled).length ?? 0;
                return (
                <div className="mt-4 rounded-lg border border-slate-200 bg-slate-50/80 dark:border-slate-800 dark:bg-slate-950/60">
                  <button
                    type="button"
                    onClick={() => setShowSiteProtect((v) => !v)}
                    className="flex w-full items-center justify-between gap-2 px-3 py-2.5 text-left"
                  >
                    <span className="inline-flex min-w-0 items-center gap-1.5 text-xs font-semibold text-slate-800 dark:text-slate-100">
                      <Shield className="h-3.5 w-3.5 shrink-0 text-sky-500 dark:text-cyan-400" />
                      <span className="truncate">网站访问保护（一键开关）</span>
                      {siteCount > 0 && (
                        <span className="shrink-0 rounded bg-sky-500/15 px-1.5 py-0.5 font-mono text-[10px] font-medium text-sky-700 dark:text-cyan-300">
                          {enabledCount}/{siteCount}
                        </span>
                      )}
                    </span>
                    <span className="flex shrink-0 items-center gap-1.5">
                      {selectedNode.controlChannel === 'ws' && isAgentLatest ? (
                        <span className="rounded bg-emerald-500/15 px-1.5 py-0.5 text-[10px] font-medium text-emerald-700 dark:text-emerald-300">
                          已是最新 ({selectedNode.agentVersion})
                        </span>
                      ) : selectedNode.controlChannel === 'ws' ? (
                        <span className="rounded bg-amber-500/15 px-1.5 py-0.5 text-[10px] font-medium text-amber-700 dark:text-amber-300">
                          可升级 {centerVersion}
                        </span>
                      ) : null}
                      {showSiteProtect ? (
                        <ChevronUp className="h-3.5 w-3.5 text-slate-400" />
                      ) : (
                        <ChevronDown className="h-3.5 w-3.5 text-slate-400" />
                      )}
                    </span>
                  </button>
                  {showSiteProtect && (
                  <div className="border-t border-slate-200/80 px-3 pb-3 pt-2.5 dark:border-slate-800">
                  <div className="flex items-center justify-between gap-2">
                    <p className="text-[11px] text-slate-500 dark:text-slate-400">
                      自动识别本机宝塔 / Nginx 网站；开启后仅允许已放行 IP 访问，其他人无法打开且自动记录拦截日志。
                    </p>
                    <span className="group relative inline-flex shrink-0 items-center">
                      <HelpCircle className="h-3.5 w-3.5 cursor-help text-slate-400 transition hover:text-sky-500 dark:hover:text-cyan-400" />
                      <div className="pointer-events-none invisible absolute right-0 top-5 z-30 w-64 rounded-xl border border-slate-200 bg-white/95 p-3 text-[11px] leading-relaxed text-slate-600 opacity-0 shadow-xl backdrop-blur-md transition group-hover:pointer-events-auto group-hover:visible group-hover:opacity-100 dark:border-slate-700 dark:bg-slate-900/95 dark:text-slate-300">
                        <div className="font-semibold text-slate-900 dark:text-white">如何配置网站访问保护？</div>
                        <ol className="mt-1.5 list-decimal space-y-1 pl-3.5">
                          <li>下拉选择该网站所属的<strong>权限分组</strong>（如 Git、Admin 后台、业务系统 A/B 组或其他业务系统）。</li>
                          <li>点击<strong>「一键开启保护」</strong>，系统会自动备份 Nginx 配置并生效 444 隐身拦截。</li>
                          <li>点击页面顶部<strong>「一键放行当前 IP」</strong>或在「动态访问与门禁」勾选对应权限分组，即可放行指定人员访问。</li>
                        </ol>
                      </div>
                    </span>
                  </div>
                  {selectedNode.nginxSites && selectedNode.nginxSites.length > 0 ? (
                    <div className="mt-2.5 space-y-2">
                      {selectedNode.nginxSites.map((site) => {
                        const chosenSvc = gateServiceMap[site.confPath] || site.service || 'git';
                        const busy = gateBusyPath === site.confPath;
                        return (
                          <div
                            key={site.confPath}
                            className="flex items-center justify-between gap-2 rounded-lg border border-slate-200/80 bg-white px-2.5 py-2 text-[11px] dark:border-slate-800 dark:bg-slate-900/90"
                          >
                            <div className="min-w-0 flex-1">
                              <div className="flex items-center gap-1.5">
                                <Globe className="h-3 w-3 shrink-0 text-sky-500" />
                                <span className="truncate font-mono font-semibold text-slate-800 dark:text-slate-100" title={site.confPath}>
                                  {site.domain}
                                </span>
                              </div>
                            </div>
                            <div className="flex shrink-0 items-center gap-1.5">
                              <select
                                value={chosenSvc}
                                disabled={busy}
                                onChange={(e) =>
                                  setGateServiceMap((prev) => ({ ...prev, [site.confPath]: e.target.value }))
                                }
                                title="选择该网站绑定的放行权限分组"
                                className="rounded border border-slate-300 bg-white px-1.5 py-1 text-[10px] text-slate-700 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-200"
                              >
                                <option value="git">Git</option>
                                <option value="jenkins">Jenkins</option>
                                <option value="admin">Admin 后台</option>
                                <option value="biz_a">业务系统A组</option>
                                <option value="biz_b">业务系统B组</option>
                                <option value="biz_other">其他业务系统</option>
                              </select>
                              <button
                                type="button"
                                disabled={busy}
                                onClick={() =>
                                  void handleToggleSiteGate(selectedNode, site.confPath, chosenSvc, !site.enabled)
                                }
                                className={`whitespace-nowrap rounded-md px-2 py-1 text-[10px] font-semibold transition disabled:opacity-50 ${
                                  site.enabled
                                    ? 'bg-emerald-500/15 text-emerald-700 hover:bg-rose-500/15 hover:text-rose-700 dark:text-emerald-300 dark:hover:text-rose-300'
                                    : 'bg-sky-600 text-white hover:bg-sky-500 dark:bg-cyan-500 dark:text-slate-950'
                                }`}
                              >
                                {busy ? '处理中...' : site.enabled ? '保护中 · 关闭' : '一键开启保护'}
                              </button>
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  ) : selectedNode.controlChannel !== 'ws' ? (
                    <div className="mt-2 rounded-md border border-dashed border-slate-300/80 px-2.5 py-2 text-[11px] text-slate-500 dark:border-slate-700 dark:text-slate-400">
                      该服务器尚未上线监控，请点击上方「一键接入监控」后自动扫描本机网站。
                    </div>
                  ) : isAgentLatest ? (
                    <div className="mt-2 rounded-md border border-dashed border-slate-300/80 px-2.5 py-2 text-[11px] text-slate-500 dark:border-slate-700 dark:text-slate-400">
                      节点组件已是最新版本（{selectedNode.agentVersion}），当前未检测到本机 Nginx 网站配置。
                    </div>
                  ) : (
                    <div className="mt-2 flex flex-wrap items-center justify-between gap-2 rounded-md border border-amber-500/30 bg-amber-500/5 px-2.5 py-2 text-[11px] text-amber-800 dark:text-amber-200">
                      <span>
                        检测到节点组件可升级（{selectedNode.agentVersion || '旧版'} → {centerVersion}），升级后自动扫描本机网站。
                      </span>
                      {onUpgradeNodeWSS && (
                        <button
                          type="button"
                          disabled={wssUpgradingId === selectedNode.id}
                          onClick={() => void handleWSSUpgradeNode(selectedNode.id)}
                          className="shrink-0 rounded-md bg-sky-600 px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-sky-500 disabled:opacity-50 dark:bg-cyan-500 dark:text-slate-950"
                        >
                          {wssUpgradingId === selectedNode.id ? '下发中...' : `一键升级至 ${centerVersion}`}
                        </button>
                      )}
                    </div>
                  )}
                  {gateMsg && (
                    <div
                      className={`mt-2 rounded-md px-2.5 py-1.5 text-[11px] ${
                        gateMsg.type === 'ok'
                          ? 'bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                          : 'bg-rose-500/10 text-rose-700 dark:text-rose-300'
                      }`}
                    >
                      {gateMsg.text}
                    </div>
                  )}
                  </div>
                  )}
                </div>
                );
              })()}

              {/* Collapsible Advanced Security Settings (Firewall Ports & Credentials) */}
              {(onUpdateProtectedPorts || onSSHInstallNode || onRotateNodeToken || onRevokeNodeToken) && (
                <div className="mt-3 rounded-lg border border-slate-200/90 bg-slate-50/50 dark:border-slate-800 dark:bg-slate-950/40">
                  <button
                    type="button"
                    onClick={() => setShowAdvancedNodeOps((v) => !v)}
                    className="flex w-full items-center justify-between px-3 py-2 text-[11px] font-medium text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-200"
                  >
                    <span>高级安全设置（端口防火墙 / 重装 / 凭据管理）</span>
                    {showAdvancedNodeOps ? <ChevronUp className="h-3.5 w-3.5" /> : <ChevronDown className="h-3.5 w-3.5" />}
                  </button>
                  {showAdvancedNodeOps && (
                    <div className="space-y-3 border-t border-slate-200/80 p-3 dark:border-slate-800">
                      <div className="flex flex-wrap items-center gap-1.5">
                        {onSSHInstallNode && (
                          <button
                            type="button"
                            onClick={() => openSSHInstallModal(selectedNode)}
                            className="rounded-md border border-emerald-500/35 bg-emerald-500/10 px-2.5 py-1 text-[11px] font-medium text-emerald-700 hover:bg-emerald-500/20 dark:text-emerald-300"
                          >
                            SSH 重装 Agent
                          </button>
                        )}
                        {onRotateNodeToken && (
                          <button
                            type="button"
                            onClick={async () => {
                              const res = await onRotateNodeToken(selectedNode.id);
                              setCreateError(res.ok ? null : res.error || '轮换凭据失败');
                              setIssuedCmd(res.ok && res.installCmd ? res.installCmd : null);
                              setIssuedExpiresAt(res.expiresAt ?? null);
                              setShowAddModal(true);
                            }}
                            className="rounded-md border border-sky-500/35 bg-sky-500/10 px-2.5 py-1 text-[11px] font-medium text-sky-700 hover:bg-sky-500/20 dark:text-cyan-300"
                          >
                            轮换节点凭据
                          </button>
                        )}
                        {onRevokeNodeToken && (
                          <button
                            type="button"
                            onClick={() => void onRevokeNodeToken(selectedNode.id)}
                            className="rounded-md border border-amber-500/35 bg-amber-500/10 px-2.5 py-1 text-[11px] font-medium text-amber-700 hover:bg-amber-500/20 dark:text-amber-300"
                          >
                            吊销凭据
                          </button>
                        )}
                      </div>

                      {onUpdateProtectedPorts && (
                        <div className="rounded-lg border border-slate-200 bg-white/80 p-2.5 dark:border-slate-800 dark:bg-slate-900/60">
                          <div className="flex flex-wrap items-center justify-between gap-1">
                            <span className="text-[11px] font-semibold text-slate-800 dark:text-slate-100">
                              受保护端口配置 (IPv4 iptables)
                            </span>
                          </div>
                          <div className="mt-1.5 flex flex-wrap gap-1.5">
                            {parseProtectedPorts(selectedNode.protectedPortsJson).length === 0 ? (
                              <span className="text-[11px] text-slate-400">暂未配置额外受保护端口（默认仅保护 SSH {selectedNode.sshPort}）</span>
                            ) : (
                              parseProtectedPorts(selectedNode.protectedPortsJson).map((r, idx) => (
                                <span
                                  key={idx}
                                  className="inline-flex items-center gap-1 rounded-md border border-sky-500/30 bg-sky-500/10 px-2 py-0.5 font-mono text-[11px] text-sky-700 dark:text-cyan-300"
                                >
                                  {r.protocol.toUpperCase()}{' '}
                                  {r.all_ports
                                    ? '1-65535'
                                    : (r.ranges || []).map((rg) => (rg.start === rg.end ? `${rg.start}` : `${rg.start}-${rg.end}`)).join(',')}
                                  <button
                                    type="button"
                                    disabled={ppSaving}
                                    onClick={() => void handleRemoveProtectedPort(selectedNode, idx)}
                                    className="ml-0.5 text-slate-400 hover:text-rose-500"
                                    title="移除该受保护端口"
                                  >
                                    <X className="h-3 w-3" />
                                  </button>
                                </span>
                              ))
                            )}
                          </div>
                          <div className="mt-2 flex items-center gap-1.5">
                            <select
                              value={ppProto}
                              onChange={(e) => setPpProto(e.target.value as 'tcp' | 'udp' | 'both')}
                              className="rounded-md border border-slate-300 bg-white px-2 py-1 text-[11px] text-slate-900 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                            >
                              <option value="tcp">TCP</option>
                              <option value="udp">UDP</option>
                              <option value="both">TCP+UDP</option>
                            </select>
                            <input
                              value={ppPortText}
                              onChange={(e) => setPpPortText(e.target.value)}
                              placeholder="端口或段，如 3306"
                              className="min-w-0 flex-1 rounded-md border border-slate-300 bg-white px-2 py-1 font-mono text-[11px] text-slate-900 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                            />
                            <button
                              type="button"
                              disabled={ppSaving}
                              onClick={() => void handleAddProtectedPort(selectedNode)}
                              className="rounded-md bg-sky-600 px-2.5 py-1 text-[11px] font-medium text-white hover:bg-sky-500 disabled:opacity-60 dark:bg-cyan-500 dark:text-slate-950"
                            >
                              添加并下发
                            </button>
                          </div>
                          {ppError && <p className="mt-1.5 text-[11px] text-rose-500">{ppError}</p>}
                        </div>
                      )}
                    </div>
                  )}
                </div>
              )}
            </>
          ) : (
            <div className="py-12 text-center text-xs text-slate-500">点击左侧主机查看实时监控详情</div>
          )}
        </div>
      </div>

      {/* Add Node Modal */}
      {showAddModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/65 p-4 backdrop-blur-sm">
          <div className="ops-card w-full max-w-lg rounded-[10px] p-5 md:p-6">
            <div className="flex items-center justify-between border-b border-slate-200 pb-3 dark:border-slate-800">
              <div className="flex items-center gap-2">
                <Terminal className="h-4 w-4 text-sky-500 dark:text-cyan-400" />
                <h3 className="text-sm font-semibold text-slate-900 dark:text-white">纳管新服务器</h3>
              </div>
              <button onClick={() => setShowAddModal(false)} className="text-slate-400 hover:text-slate-700 dark:hover:text-white">
                <X className="h-4 w-4" />
              </button>
            </div>

            {/* Auto-detected Center Host One-Click Self-Enroll Banner */}
            {isLiveMode && selfHostStatus && selfHostStatus.center_ip && (!selfHostStatus.enrolled || !selfHostStatus.node_online) && (
              <div className="mt-3 flex flex-wrap items-center justify-between gap-2.5 rounded-xl border border-sky-500/35 bg-gradient-to-r from-sky-500/10 via-indigo-500/10 to-cyan-500/10 px-3.5 py-2.5">
                <div className="min-w-0 flex-1">
                  <div className="flex items-center gap-1.5 text-xs font-semibold text-sky-800 dark:text-cyan-200">
                    <Server className="h-3.5 w-3.5 shrink-0" />
                    <span>
                      {selfHostStatus.enrolled
                        ? `检测到中心端本机（${selfHostStatus.center_ip}）尚未上线监控`
                        : `检测到中心端本机（${selfHostStatus.center_ip}）尚未纳入监控`}
                    </span>
                  </div>
                  <p className="mt-0.5 text-[11px] text-slate-600 dark:text-slate-400">
                    {selfHostStatus.can_direct_install
                      ? '支持裸机免密直接安装监控组件（仅监控模式，零配置）。'
                      : '点击后自动创建本机记录并生成专属安装指令，无需手动填写 IP 或表单。'}
                  </p>
                </div>
                <button
                  type="button"
                  disabled={enrollingSelf}
                  onClick={() => void handleEnrollSelf()}
                  className="shrink-0 rounded-lg bg-sky-600 px-3 py-1.5 text-xs font-semibold text-white shadow-sm hover:bg-sky-500 disabled:opacity-50 dark:bg-cyan-500 dark:text-slate-950 dark:hover:bg-cyan-400"
                >
                  {enrollingSelf
                    ? '正在纳管本机...'
                    : selfHostStatus.enrolled
                      ? '一键接入本机'
                      : '一键纳管本机'}
                </button>
              </div>
            )}

            <form onSubmit={handleCreate} className="mt-4 space-y-3">
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div>
                  <label className="mb-1 block text-xs text-slate-500 dark:text-slate-400">主机别名</label>
                  <input
                    value={newName}
                    onChange={(e) => setNewName(e.target.value)}
                    placeholder="如 深圳官网主节点（真实主机名自动上报）"
                    required
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs text-slate-500 dark:text-slate-400">所属云厂商</label>
                  <select
                    value={newProvider}
                    onChange={(e) => setNewProvider(e.target.value as CloudProvider)}
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                  >
                    {CLOUD_PROVIDERS.map((p) => (
                      <option key={p} value={p}>
                        {p}
                      </option>
                    ))}
                  </select>
                </div>
              </div>
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div>
                  <label className="mb-1 block text-xs text-slate-500 dark:text-slate-400">公网 IP</label>
                  <input
                    value={newIp}
                    onChange={(e) => setNewIp(e.target.value)}
                    placeholder="如 154.82.119.50"
                    required
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs text-slate-500 dark:text-slate-400">地域 / 机房</label>
                  <input
                    value={newRegion}
                    onChange={(e) => setNewRegion(e.target.value)}
                    placeholder="如 广州四区 / 北京一区（可选）"
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                  />
                </div>
              </div>
              <div>
                <label className="mb-1 block text-xs text-slate-500 dark:text-slate-400">角色标签</label>
                <input
                  value={newRole}
                  onChange={(e) => setNewRole(e.target.value)}
                  className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                />
              </div>

              {/* Install Mode Switcher: Manual Command vs SSH Auto-Install */}
              <div className="grid grid-cols-2 gap-1.5 rounded-lg border border-slate-200 bg-slate-100 p-1 text-xs dark:border-slate-800 dark:bg-slate-900">
                <button
                  type="button"
                  onClick={() => setAddInstallMode('manual')}
                  className={`rounded-md py-1.5 font-medium transition ${
                    addInstallMode === 'manual'
                      ? 'bg-white text-sky-700 shadow-sm dark:bg-slate-800 dark:text-cyan-300'
                      : 'text-slate-500 hover:text-slate-800 dark:text-slate-400'
                  }`}
                >
                  方式一：复制命令手动安装
                </button>
                <button
                  type="button"
                  onClick={() => setAddInstallMode('ssh')}
                  className={`rounded-md py-1.5 font-medium transition ${
                    addInstallMode === 'ssh'
                      ? 'bg-white text-emerald-700 shadow-sm dark:bg-slate-800 dark:text-emerald-300'
                      : 'text-slate-500 hover:text-slate-800 dark:text-slate-400'
                  }`}
                >
                  方式二：SSH 密码 / 密钥文件一键安装
                </button>
              </div>

              {addInstallMode === 'ssh' && (
                <div className="space-y-2.5 rounded-lg border border-emerald-500/30 bg-emerald-500/5 p-3">
                  <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
                    <div>
                      <label className="mb-1 block text-[11px] text-slate-500 dark:text-slate-400">SSH 端口</label>
                      <input
                        value={newSshPort}
                        onChange={(e) => setNewSshPort(e.target.value)}
                        placeholder="22"
                        className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 outline-none focus:border-emerald-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                      />
                    </div>
                    <div>
                      <label className="mb-1 block text-[11px] text-slate-500 dark:text-slate-400">SSH 账号</label>
                      <input
                        value={newSshUser}
                        onChange={(e) => setNewSshUser(e.target.value)}
                        placeholder="root"
                        className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 outline-none focus:border-emerald-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                      />
                    </div>
                    <div>
                      <label className="mb-1 block text-[11px] text-slate-500 dark:text-slate-400">认证方式</label>
                      <div className="grid grid-cols-2 gap-1 rounded-lg border border-slate-300 bg-white p-0.5 text-[11px] dark:border-slate-700 dark:bg-slate-900">
                        <button
                          type="button"
                          onClick={() => setNewSshAuthType('password')}
                          className={`rounded-md py-1 font-medium transition ${
                            newSshAuthType === 'password'
                              ? 'bg-emerald-600 text-white'
                              : 'text-slate-500 hover:text-slate-800 dark:text-slate-400'
                          }`}
                        >
                          密码
                        </button>
                        <button
                          type="button"
                          onClick={() => setNewSshAuthType('key')}
                          className={`rounded-md py-1 font-medium transition ${
                            newSshAuthType === 'key'
                              ? 'bg-emerald-600 text-white'
                              : 'text-slate-500 hover:text-slate-800 dark:text-slate-400'
                          }`}
                        >
                          密钥文件
                        </button>
                      </div>
                    </div>
                  </div>

                  {newSshAuthType === 'password' ? (
                    <div>
                      <label className="mb-1 block text-[11px] text-slate-500 dark:text-slate-400">SSH 登录密码 *</label>
                      <input
                        type="password"
                        value={newSshPass}
                        onChange={(e) => setNewSshPass(e.target.value)}
                        placeholder="输入 root 或 sudo 用户密码（仅本次使用，绝不保存）"
                        className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 outline-none focus:border-emerald-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                      />
                    </div>
                  ) : (
                    <div className="space-y-2">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <label className="text-[11px] text-slate-500 dark:text-slate-400">
                          SSH 私钥文件（支持 .pem / .key / id_rsa / id_ed25519）*
                        </label>
                        <div className="flex items-center gap-1.5">
                          <label className="inline-flex cursor-pointer items-center gap-1 rounded-md border border-emerald-500/40 bg-emerald-500/10 px-2 py-1 text-[11px] font-medium text-emerald-700 hover:bg-emerald-500/20 dark:text-emerald-300">
                            <Upload className="h-3 w-3" />
                            选择密钥文件
                            <input
                              type="file"
                              className="hidden"
                              onChange={(e) => {
                                const file = e.target.files?.[0];
                                readPrivateKeyFile(
                                  file,
                                  (content, name) => {
                                    setNewSshKey(content);
                                    setNewSshKeyFileName(name);
                                    setCreateError(null);
                                  },
                                  (msg) => setCreateError(msg),
                                );
                                e.target.value = '';
                              }}
                            />
                          </label>
                          {newSshKeyFileName && (
                            <span className="inline-flex items-center gap-1 rounded bg-slate-200/80 px-1.5 py-0.5 font-mono text-[10px] text-slate-700 dark:bg-slate-800 dark:text-slate-200">
                              <KeyRound className="h-2.5 w-2.5 text-emerald-500" />
                              {newSshKeyFileName}
                              <button
                                type="button"
                                onClick={() => {
                                  setNewSshKey('');
                                  setNewSshKeyFileName('');
                                }}
                                className="text-slate-400 hover:text-rose-500"
                              >
                                <X className="h-2.5 w-2.5" />
                              </button>
                            </span>
                          )}
                        </div>
                      </div>
                      <textarea
                        rows={2}
                        value={newSshKey}
                        onChange={(e) => {
                          setNewSshKey(e.target.value);
                          setNewSshKeyFileName('');
                        }}
                        placeholder="点击上方「选择密钥文件」上传，或直接粘贴 -----BEGIN OPENSSH PRIVATE KEY----- ..."
                        className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-[11px] text-slate-900 outline-none focus:border-emerald-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                      />
                      <input
                        type="password"
                        value={newSshPassphrase}
                        onChange={(e) => setNewSshPassphrase(e.target.value)}
                        placeholder="私钥口令 Passphrase（如密钥未加密请留空）"
                        className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-[11px] text-slate-900 outline-none focus:border-emerald-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                      />
                    </div>
                  )}
                  <p className="text-[11px] text-slate-500 dark:text-slate-400">
                    安全说明：SSH 密码 / 密钥文件仅在服务端内存中用于本次一次性远程安装 Agent（默认仅监控模式），绝不写入数据库或日志。
                  </p>
                </div>
              )}

              {createError && (
                <div className="rounded-lg border border-rose-500/35 bg-rose-500/10 p-3 text-xs text-rose-700 dark:text-rose-300">
                  {createError}
                </div>
              )}

              {sshInstallSuccessMsg && (
                <div className="rounded-lg border border-emerald-500/35 bg-emerald-500/10 p-3 text-xs text-emerald-700 dark:text-emerald-300">
                  {sshInstallSuccessMsg}
                </div>
              )}

              {sshInstallOutput && (
                <pre className="max-h-36 overflow-auto rounded-lg bg-slate-950 p-2.5 font-mono text-[11px] text-slate-200">
                  {sshInstallOutput}
                </pre>
              )}

              {issuedCmd ? (
                <div className="rounded-lg border border-emerald-500/35 bg-emerald-500/10 p-3">
                  <div className="mb-1.5 flex items-center justify-between gap-2 text-[11px] font-medium text-emerald-800 dark:text-emerald-300">
                    <span className="min-w-0 truncate">
                      一次性 Agent 注册命令（{issuedExpiresAt ? `有效至 ${issuedExpiresAt}` : '15 分钟内有效'}）
                    </span>
                    <button
                      type="button"
                      onClick={() => handleCopy(issuedCmd)}
                      className="inline-flex shrink-0 items-center gap-1 whitespace-nowrap text-sky-600 hover:underline dark:text-cyan-400"
                    >
                      {copied ? <Check className="h-3.5 w-3.5 shrink-0" /> : <Copy className="h-3.5 w-3.5 shrink-0" />}
                      {copied ? '已复制' : '复制'}
                    </button>
                  </div>
                  <pre className="overflow-x-auto font-mono text-[11px] text-emerald-900 dark:text-emerald-200">{issuedCmd}</pre>
                </div>
              ) : !sshInstallSuccessMsg ? (
                <div className="rounded-lg border border-slate-200 bg-slate-50 p-3 text-[11px] leading-relaxed text-slate-600 dark:border-slate-800 dark:bg-slate-950 dark:text-slate-400">
                  提交后由中心端实时签发 <strong>15 分钟一次性注册命令</strong>（核销后自动换发权限为 <code className="font-mono">0600</code> 的长期节点凭据，绝不写入 systemd 单元正文或进程参数）。创建失败不会生成占位命令。
                </div>
              ) : null}

              <div className="flex justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => {
                    setShowAddModal(false);
                    setIssuedCmd(null);
                    setCreateError(null);
                    setSshInstallOutput(null);
                    setSshInstallSuccessMsg(null);
                  }}
                  className="rounded-lg border border-slate-300 px-4 py-2 text-xs text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
                >
                  {issuedCmd || sshInstallSuccessMsg ? '关闭' : '取消'}
                </button>
                <button
                  type="submit"
                  disabled={creating}
                  className="rounded-lg bg-sky-600 px-4 py-2 text-xs font-semibold text-white hover:bg-sky-500 disabled:opacity-50 dark:bg-cyan-500 dark:text-slate-950 dark:hover:bg-cyan-400"
                >
                  {creating
                    ? addInstallMode === 'ssh'
                      ? 'SSH 远程安装中...'
                      : '签发中...'
                    : addInstallMode === 'ssh'
                      ? '创建并 SSH 一键安装'
                      : issuedCmd
                        ? '继续添加节点'
                        : '创建并签发一次性命令'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Edit Node Modal */}
      {editingNode && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/65 p-4 backdrop-blur-sm">
          <div className="ops-card w-full max-w-lg rounded-[10px] p-5 md:p-6">
            <div className="flex items-center justify-between border-b border-slate-200 pb-3 dark:border-slate-800">
              <div className="flex items-center gap-2">
                <Edit3 className="h-4 w-4 text-sky-500 dark:text-cyan-400" />
                <h3 className="text-sm font-semibold text-slate-900 dark:text-white">编辑服务器信息</h3>
              </div>
              <button onClick={() => setEditingNode(null)} className="text-slate-400 hover:text-slate-700 dark:hover:text-white">
                <X className="h-4 w-4" />
              </button>
            </div>
            <form onSubmit={handleSaveEdit} className="mt-4 space-y-3 text-xs">
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div>
                  <label className="mb-1 block text-slate-500 dark:text-slate-400">主机别名 *</label>
                  <input
                    value={editName}
                    onChange={(e) => setEditName(e.target.value)}
                    required
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-slate-500 dark:text-slate-400">所属云厂商</label>
                  <select
                    value={editProvider}
                    onChange={(e) => setEditProvider(e.target.value as CloudProvider)}
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                  >
                    {CLOUD_PROVIDERS.map((p) => (
                      <option key={p} value={p}>
                        {p}
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="mb-1 block text-slate-500 dark:text-slate-400">公网 IP</label>
                  <input
                    value={editPublicIp}
                    onChange={(e) => setEditPublicIp(e.target.value)}
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-slate-500 dark:text-slate-400">内网 IP</label>
                  <input
                    value={editPrivateIp}
                    onChange={(e) => setEditPrivateIp(e.target.value)}
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-slate-500 dark:text-slate-400">地域 / 机房</label>
                  <input
                    value={editRegion}
                    onChange={(e) => setEditRegion(e.target.value)}
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-slate-500 dark:text-slate-400">SSH 端口</label>
                  <input
                    value={editSshPort}
                    onChange={(e) => setEditSshPort(e.target.value)}
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                  />
                </div>
              </div>
              <div>
                <label className="mb-1 block text-slate-500 dark:text-slate-400">角色标签</label>
                <input
                  value={editRole}
                  onChange={(e) => setEditRole(e.target.value)}
                  className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                />
              </div>
              {editError && <div className="rounded-lg bg-rose-500/10 p-2.5 text-rose-600 dark:text-rose-300">{editError}</div>}
              <div className="flex flex-wrap items-center justify-between gap-2 pt-2">
                {editingNode.id > 0 && onExecTerminal ? (
                  <button
                    type="button"
                    onClick={() => {
                      const targetId = editingNode.id;
                      setEditingNode(null);
                      setTerminalNodeId(targetId);
                    }}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-sky-500/35 bg-sky-500/10 px-3.5 py-2 font-semibold text-sky-700 transition hover:bg-sky-500/20 dark:border-cyan-500/35 dark:bg-cyan-500/10 dark:text-cyan-300 dark:hover:bg-cyan-500/20"
                  >
                    <Terminal className="h-3.5 w-3.5" />
                    远程终端
                  </button>
                ) : (
                  <span />
                )}
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => setEditingNode(null)}
                    className="rounded-lg border border-slate-300 px-4 py-2 text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
                  >
                    取消
                  </button>
                  <button
                    type="submit"
                    disabled={editSaving}
                    className="btn-primary rounded-lg px-4 py-2 font-semibold disabled:opacity-50"
                  >
                    {editSaving ? '保存中...' : '保存修改'}
                  </button>
                </div>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* SSH One-Click Auto-Install Modal for Existing Node */}
      {sshTargetNode && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/65 p-4 backdrop-blur-sm">
          <div className="ops-card w-full max-w-lg rounded-[10px] p-5 md:p-6">
            <div className="flex items-center justify-between border-b border-slate-200 pb-3 dark:border-slate-800">
              <div className="flex items-center gap-2">
                <Terminal className="h-4 w-4 text-emerald-500" />
                <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
                  SSH 一键自动安装 Agent · {sshTargetNode.name}
                </h3>
              </div>
              <button onClick={() => setSshTargetNode(null)} className="text-slate-400 hover:text-slate-700 dark:hover:text-white">
                <X className="h-4 w-4" />
              </button>
            </div>
            <form onSubmit={handleRunSSHInstall} className="mt-4 space-y-3 text-xs">
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                <div className="sm:col-span-2">
                  <label className="mb-1 block text-slate-500 dark:text-slate-400">SSH 主机地址</label>
                  <input
                    value={sshHostInput}
                    onChange={(e) => setSshHostInput(e.target.value)}
                    required
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-slate-900 outline-none focus:border-emerald-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-slate-500 dark:text-slate-400">SSH 端口</label>
                  <input
                    value={sshPortInput}
                    onChange={(e) => setSshPortInput(e.target.value)}
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-slate-900 outline-none focus:border-emerald-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                  />
                </div>
              </div>
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div>
                  <label className="mb-1 block text-slate-500 dark:text-slate-400">SSH 登录账号</label>
                  <input
                    value={sshUserInput}
                    onChange={(e) => setSshUserInput(e.target.value)}
                    placeholder="root"
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-slate-900 outline-none focus:border-emerald-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-slate-500 dark:text-slate-400">认证方式</label>
                  <div className="grid grid-cols-2 gap-1 rounded-lg border border-slate-300 bg-slate-100 p-0.5 dark:border-slate-700 dark:bg-slate-900">
                    <button
                      type="button"
                      onClick={() => setSshAuthType('password')}
                      className={`rounded-md py-1.5 text-xs font-medium transition ${
                        sshAuthType === 'password'
                          ? 'bg-emerald-600 text-white shadow-sm'
                          : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-white'
                      }`}
                    >
                      密码登录
                    </button>
                    <button
                      type="button"
                      onClick={() => setSshAuthType('key')}
                      className={`rounded-md py-1.5 text-xs font-medium transition ${
                        sshAuthType === 'key'
                          ? 'bg-emerald-600 text-white shadow-sm'
                          : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-white'
                      }`}
                    >
                      密钥文件 / 私钥
                    </button>
                  </div>
                </div>
              </div>

              {sshAuthType === 'password' ? (
                <div>
                  <label className="mb-1 block text-slate-500 dark:text-slate-400">SSH 登录密码</label>
                  <input
                    type="password"
                    value={sshPassInput}
                    onChange={(e) => setSshPassInput(e.target.value)}
                    placeholder="输入 root 或 sudo 用户密码"
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-slate-900 outline-none focus:border-emerald-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                  />
                </div>
              ) : (
                <div className="space-y-2">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <label className="text-slate-500 dark:text-slate-400">
                      上传密钥文件（.pem / .key / id_rsa / id_ed25519）或粘贴私钥
                    </label>
                    <div className="flex items-center gap-1.5">
                      <label className="inline-flex cursor-pointer items-center gap-1 rounded-md border border-emerald-500/40 bg-emerald-500/10 px-2.5 py-1 text-[11px] font-medium text-emerald-700 hover:bg-emerald-500/20 dark:text-emerald-300">
                        <Upload className="h-3 w-3" />
                        选择密钥文件
                        <input
                          type="file"
                          className="hidden"
                          onChange={(e) => {
                            const file = e.target.files?.[0];
                            readPrivateKeyFile(
                              file,
                              (content, name) => {
                                setSshKeyInput(content);
                                setSshKeyFileName(name);
                                setSshResult(null);
                              },
                              (msg) => setSshResult({ ok: false, text: msg }),
                            );
                            e.target.value = '';
                          }}
                        />
                      </label>
                      {sshKeyFileName && (
                        <span className="inline-flex items-center gap-1 rounded bg-slate-200/80 px-2 py-0.5 font-mono text-[11px] text-slate-700 dark:bg-slate-800 dark:text-slate-200">
                          <KeyRound className="h-3 w-3 text-emerald-500" />
                          {sshKeyFileName}
                          <button
                            type="button"
                            onClick={() => {
                              setSshKeyInput('');
                              setSshKeyFileName('');
                            }}
                            className="text-slate-400 hover:text-rose-500"
                          >
                            <X className="h-3 w-3" />
                          </button>
                        </span>
                      )}
                    </div>
                  </div>
                  <textarea
                    rows={3}
                    value={sshKeyInput}
                    onChange={(e) => {
                      setSshKeyInput(e.target.value);
                      setSshKeyFileName('');
                    }}
                    placeholder="-----BEGIN OPENSSH PRIVATE KEY-----（可直接点击上方选择本地私钥文件，或在此粘贴）"
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-[11px] text-slate-900 outline-none focus:border-emerald-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                  />
                  <input
                    type="password"
                    value={sshPassphraseInput}
                    onChange={(e) => setSshPassphraseInput(e.target.value)}
                    placeholder="私钥口令 Passphrase（可选，未加密私钥留空）"
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs text-slate-900 outline-none focus:border-emerald-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                  />
                </div>
              )}

              <label
                className="inline-flex cursor-pointer items-center gap-1.5 text-[11px] text-slate-600 dark:text-slate-300"
                title="使用浏览器 Web Crypto AES-256-GCM 加密保存在本机，与 SSH 终端共用且绝不上传明文落库"
              >
                <input
                  type="checkbox"
                  checked={sshRememberCred}
                  onChange={(e) => {
                    const next = e.target.checked;
                    setSshRememberCred(next);
                    if (!next && sshTargetNode) clearNodeSSHCred(sshTargetNode.id);
                  }}
                  className="h-3.5 w-3.5 accent-emerald-600"
                />
                记住{sshAuthType === 'password' ? '密码' : '密钥'}（本机加密存储，下次自动填充）
              </label>

              {sshResult && (
                <div
                  className={`rounded-lg p-3 ${
                    sshResult.ok
                      ? 'border border-emerald-500/35 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                      : 'border border-rose-500/35 bg-rose-500/10 text-rose-700 dark:text-rose-300'
                  }`}
                >
                  {sshResult.text}
                </div>
              )}
              {sshResult?.output && (
                <pre className="max-h-40 overflow-auto rounded-lg bg-slate-950 p-2.5 font-mono text-[11px] text-slate-200">
                  {sshResult.output}
                </pre>
              )}

              <div className="flex justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setSshTargetNode(null)}
                  className="rounded-lg border border-slate-300 px-4 py-2 text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
                >
                  关闭
                </button>
                <button
                  type="submit"
                  disabled={sshRunning}
                  className="rounded-lg bg-emerald-600 px-4 py-2 font-semibold text-white hover:bg-emerald-500 disabled:opacity-50"
                >
                  {sshRunning ? '正在 SSH 远程安装...' : '立即 SSH 自动安装'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Real Interactive xterm.js SSH PTY Web Terminal Modal */}
      {terminalNode && (
        <WebSSHTerminalModal
          node={terminalNode}
          centerVersion={centerVersion}
          isLiveMode={isLiveMode}
          onUpgradeNodeWSS={onUpgradeNodeWSS}
          onClose={() => setTerminalNodeId(null)}
        />
      )}

      {/* Delete Node Confirmation Modal */}
      {deletingNode && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/65 p-4 backdrop-blur-sm">
          <div className="ops-card w-full max-w-md rounded-[10px] p-5">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-white">确认删除服务器节点？</h3>
            <p className="mt-2 text-xs leading-relaxed text-slate-600 dark:text-slate-400">
              即将从监控中心移除节点 <strong className="font-mono text-slate-900 dark:text-white">{deletingNode.name}</strong>（{deletingNode.publicIp}）。该操作仅删除中心端纳管记录与历史指标，不会影响目标服务器自身运行。
            </p>
            <div className="mt-5 flex justify-end gap-2 text-xs">
              <button
                type="button"
                onClick={() => setDeletingNode(null)}
                className="rounded-lg border border-slate-300 px-4 py-2 text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
              >
                取消
              </button>
              <button
                type="button"
                disabled={deleteLoading}
                onClick={() => void handleConfirmDelete()}
                className="rounded-lg bg-rose-600 px-4 py-2 font-semibold text-white hover:bg-rose-500 disabled:opacity-50"
              >
                {deleteLoading ? '删除中...' : '确认删除'}
              </button>
            </div>
          </div>
        </div>
      )}

      <NetworkTopologyModal
        open={showTopology}
        theme={theme}
        isLiveMode={isLiveMode}
        siteName={siteName}
        clientIp={clientIp}
        nodes={nodes}
        grants={grants}
        backups={backups}
        onClose={() => setShowTopology(false)}
      />
    </div>
  );
};

const METRIC_RANGE_OPTIONS: Array<{ key: NodeMetricRange; label: string; title: string }> = [
  { key: '1h', label: '1小时', title: '近 1 小时' },
  { key: '24h', label: '天', title: '近 24 小时' },
  { key: '7d', label: '周', title: '近 7 天' },
  { key: '30d', label: '月', title: '近 30 天' },
];

const NodeDetailContent: React.FC<{
  node: ServerNode;
  option: EChartsCoreOption;
  metricRange: NodeMetricRange;
  onChangeMetricRange: (r: NodeMetricRange) => void;
}> = ({ node, option, metricRange, onChangeMetricRange }) => {
  const rangeTitle = METRIC_RANGE_OPTIONS.find((r) => r.key === metricRange)?.title ?? '近 1 小时';
  return (
  <>
    <div className="flex items-center justify-between border-b border-slate-200 pb-3 dark:border-slate-800">
      <div className="min-w-0">
        <h3 className="truncate font-mono text-sm font-semibold text-slate-900 dark:text-white">{node.name}</h3>
        <p className="truncate text-xs text-slate-500 dark:text-slate-400">{node.osInfo}</p>
      </div>
      <span className="shrink-0 rounded-[10px] bg-slate-100 px-2 py-1 font-mono text-[11px] text-sky-700 dark:bg-slate-800 dark:text-cyan-300">
        Agent {node.agentVersion}
      </span>
    </div>

    <div className="mt-3 space-y-2 text-xs">
      <div className="flex justify-between gap-2">
        <span className="text-slate-500 dark:text-slate-400">真实主机名 (Agent 上报)</span>
        <span className="font-mono text-slate-800 dark:text-slate-200">{node.hostname || '待 Agent 上报'}</span>
      </div>
      <div className="flex justify-between gap-2">
        <span className="text-slate-500 dark:text-slate-400">公网 / 内网 IP</span>
        <span className="font-mono text-slate-800 dark:text-slate-200">{node.publicIp} / {node.privateIp}</span>
      </div>
      <div className="flex justify-between gap-2">
        <span className="text-slate-500 dark:text-slate-400">控制通道 / RTT</span>
        <span className="font-mono text-slate-800 dark:text-slate-200 tabular-nums">
          {node.controlChannel === 'ws'
            ? `WSS 已连接${node.rttMs ? ` (${node.rttMs}ms)` : ''}`
            : node.controlChannel === 'https_poll'
              ? 'HTTPS 长轮询降级'
              : '控制通道离线'}
          {node.reconnectCount ? ` · 重连 ${node.reconnectCount} 次` : ''}
        </span>
      </div>
      <div className="flex justify-between gap-2">
        <span className="text-slate-500 dark:text-slate-400">最近指标采样</span>
        <span className="font-mono text-slate-800 dark:text-slate-200 tabular-nums">
          {node.lastMetricAt || '尚未收到采样'}
        </span>
      </div>
      <div className="flex justify-between gap-2">
        <span className="text-slate-500 dark:text-slate-400">实时带宽 (入/出)</span>
        <span className="font-mono text-slate-800 dark:text-slate-200 tabular-nums">
          {node.netInKBps} / {node.netOutKBps} KB/s
        </span>
      </div>
      <div className="flex justify-between gap-2">
        <span className="text-slate-500 dark:text-slate-400">持续运行</span>
        <span className="font-mono text-slate-800 dark:text-slate-200 tabular-nums">{node.uptimeDays} 天</span>
      </div>
      <div className="flex justify-between gap-2">
        <span className="text-slate-500 dark:text-slate-400">防火墙边界</span>
        <span className="text-emerald-600 dark:text-emerald-300">OPS_GUARD (SSH DROP)</span>
      </div>
    </div>

    <div className="mt-4">
      <div className="mb-1.5 flex items-center justify-between gap-2">
        <div className="text-xs font-medium text-slate-700 dark:text-slate-300">{rangeTitle} CPU &amp; 内存趋势</div>
        <div className="inline-flex rounded-md border border-slate-200 bg-slate-100/90 p-0.5 text-[10px] dark:border-slate-700/80 dark:bg-slate-900">
          {METRIC_RANGE_OPTIONS.map((opt) => (
            <button
              key={opt.key}
              type="button"
              onClick={() => onChangeMetricRange(opt.key)}
              className={`rounded px-1.5 py-0.5 font-medium transition ${
                metricRange === opt.key
                  ? 'bg-white text-sky-700 shadow-sm dark:bg-slate-800 dark:text-cyan-300'
                  : 'text-slate-500 hover:text-slate-800 dark:text-slate-400 dark:hover:text-slate-200'
              }`}
            >
              {opt.label}
            </button>
          ))}
        </div>
      </div>
      <EChartBox option={option} height={180} />
    </div>
  </>
  );
};

const MetricBar: React.FC<{ icon: React.ReactNode; label: string; spec?: string; title?: string; value: number }> = ({
  icon,
  label,
  spec,
  title,
  value,
}) => {
  const color = value >= 80 ? 'bg-rose-500' : value >= 65 ? 'bg-amber-500' : 'bg-sky-500 dark:bg-cyan-400';
  return (
    <div title={title} className="rounded-lg bg-slate-100/80 p-2 dark:bg-slate-900/70">
      <div className="flex items-center justify-between gap-1 text-[11px]">
        <span className="flex min-w-0 items-center gap-1 truncate text-slate-500 dark:text-slate-400">
          {icon}
          <span className="truncate">
            {label}
            {spec ? (
              <span className="ml-0.5 font-mono text-[10px] text-slate-400 dark:text-slate-500">· {spec}</span>
            ) : null}
          </span>
        </span>
        <span className="shrink-0 font-mono font-semibold text-slate-800 dark:text-slate-200 tabular-nums">{value}%</span>
      </div>
      <div className="mt-1.5 h-1.5 w-full overflow-hidden rounded-full bg-slate-200 dark:bg-slate-800">
        <div className={`h-full rounded-full transition-all ${color}`} style={{ width: `${Math.min(value, 100)}%` }} />
      </div>
    </div>
  );
};
