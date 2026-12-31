import React, { useEffect, useMemo, useState } from 'react';
import {
  Check,
  ChevronDown,
  ChevronUp,
  Copy,
  Cpu,
  Edit3,
  Globe,
  HardDrive,
  KeyRound,
  MemoryStick,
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
import { fetchNodeMetrics, NodeMetricPoint } from '../lib/apiClient';
import { CloudProvider, ServerNode, ThemeMode } from '../types';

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
  nodes: ServerNode[];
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
  onExecTerminal?: (
    nodeId: number,
    payload: TerminalExecPayload,
  ) => Promise<{ ok: boolean; output: string; cwd: string; exit_code: number; channel?: string; error?: string }>;
  onRotateNodeToken?: (nodeId: number) => Promise<NodeActionResult>;
  onRevokeNodeToken?: (nodeId: number) => Promise<{ ok: boolean; error?: string }>;
  onUpdateProtectedPorts?: (nodeId: number, rules: ProtectedPortRule[]) => Promise<{ ok: boolean; error?: string }>;
}

export const NodesPage: React.FC<NodesPageProps> = ({
  theme,
  isLiveMode = false,
  nodes,
  initialSelectedId,
  onAddNode,
  onUpdateNode,
  onDeleteNode,
  onSSHInstallNode,
  onToggleNginxGate,
  onExecTerminal,
  onRotateNodeToken,
  onRevokeNodeToken,
  onUpdateProtectedPorts,
}) => {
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
  const [sshRunning, setSshRunning] = useState(false);
  const [sshResult, setSshResult] = useState<{ ok: boolean; text: string; output?: string } | null>(null);

  // Delete confirmation state
  const [deletingNode, setDeletingNode] = useState<ServerNode | null>(null);
  const [deleteLoading, setDeleteLoading] = useState(false);

  // One-click Nginx 444 Gate toggle state
  const [gateBusyPath, setGateBusyPath] = useState<string | null>(null);
  const [gateServiceMap, setGateServiceMap] = useState<Record<string, string>>({});
  const [gateMsg, setGateMsg] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);

  // Interactive Web Virtual Terminal Modal state (Agent WSS or Direct SSH password/keyfile)
  const [terminalNode, setTerminalNode] = useState<ServerNode | null>(null);
  const [termMode, setTermMode] = useState<'agent' | 'ssh'>('agent');
  const [termSshAuthType, setTermSshAuthType] = useState<'password' | 'key'>('password');
  const [termSshHost, setTermSshHost] = useState('');
  const [termSshPort, setTermSshPort] = useState('22');
  const [termSshUser, setTermSshUser] = useState('root');
  const [termSshPass, setTermSshPass] = useState('');
  const [termSshKey, setTermSshKey] = useState('');
  const [termSshKeyFileName, setTermSshKeyFileName] = useState('');
  const [termSshPassphrase, setTermSshPassphrase] = useState('');
  const [termSshPanelOpen, setTermSshPanelOpen] = useState(true);
  const [termCwd, setTermCwd] = useState('/root');
  const [termInput, setTermInput] = useState('');
  const [termRunning, setTermRunning] = useState(false);
  const [termCmdHistory, setTermCmdHistory] = useState<string[]>([]);
  const [termHistIdx, setTermHistIdx] = useState(-1);
  const [termLines, setTermLines] = useState<
    Array<{ id: number; prompt: string; cmd: string; output: string; exitCode: number; error?: string }>
  >([]);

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
    setTerminalNode(node);
    const defaultMode: 'agent' | 'ssh' = node.controlChannel === 'ws' ? 'agent' : 'ssh';
    setTermMode(defaultMode);
    setTermSshAuthType('password');
    setTermSshHost(node.publicIp || '');
    setTermSshPort(String(node.sshPort || 22));
    setTermSshUser('root');
    setTermSshPass('');
    setTermSshKey('');
    setTermSshKeyFileName('');
    setTermSshPassphrase('');
    setTermSshPanelOpen(true);
    setTermCwd('/root');
    setTermInput('');
    setTermLines([]);
    setTermHistIdx(-1);
  };

  const runTermCommand = async (rawCmd: string) => {
    if (!terminalNode || !onExecTerminal || termRunning) return;
    const cmd = rawCmd.trim();
    if (!cmd) return;
    if (cmd === 'clear') {
      setTermLines([]);
      setTermInput('');
      return;
    }
    if (termMode === 'ssh') {
      if (termSshAuthType === 'password' && !termSshPass) {
        setTermSshPanelOpen(true);
        setTermLines((prev) => [
          ...prev,
          {
            id: Date.now(),
            prompt: `${termSshUser || 'root'}@${termSshHost || terminalNode.publicIp}:${termCwd}#`,
            cmd,
            output: '',
            exitCode: 1,
            error: '请先在上方填写 SSH 登录密码，或切换为「密钥文件」并上传私钥',
          },
        ]);
        return;
      }
      if (termSshAuthType === 'key' && !termSshKey.trim()) {
        setTermSshPanelOpen(true);
        setTermLines((prev) => [
          ...prev,
          {
            id: Date.now(),
            prompt: `${termSshUser || 'root'}@${termSshHost || terminalNode.publicIp}:${termCwd}#`,
            cmd,
            output: '',
            exitCode: 1,
            error: '请先在上方选择 SSH 密钥文件或粘贴私钥内容',
          },
        ]);
        return;
      }
    }
    setTermRunning(true);
    setTermCmdHistory((prev) => [cmd, ...prev.slice(0, 49)]);
    setTermHistIdx(-1);
    setTermInput('');
    const promptUser = termMode === 'ssh' ? termSshUser.trim() || 'root' : 'root';
    const promptHost = termMode === 'ssh' ? termSshHost.trim() || terminalNode.publicIp : terminalNode.hostname || terminalNode.name;
    const prompt = `${promptUser}@${promptHost}:${termCwd}#`;
    try {
      const payload: TerminalExecPayload =
        termMode === 'ssh'
          ? {
              command: cmd,
              cwd: termCwd,
              mode: 'ssh',
              ssh_host: termSshHost.trim() || terminalNode.publicIp,
              ssh_port: Number(termSshPort) || terminalNode.sshPort || 22,
              ssh_user: termSshUser.trim() || 'root',
              ssh_password: termSshAuthType === 'password' ? termSshPass : undefined,
              ssh_private_key: termSshAuthType === 'key' ? termSshKey.trim() : undefined,
              ssh_passphrase: termSshAuthType === 'key' && termSshPassphrase ? termSshPassphrase : undefined,
            }
          : { command: cmd, cwd: termCwd, mode: 'agent' };
      const res = await onExecTerminal(terminalNode.id, payload);
      if (res.cwd) setTermCwd(res.cwd);
      if (res.ok && termMode === 'ssh') {
        setTermSshPanelOpen(false);
      }
      setTermLines((prev) => [
        ...prev,
        {
          id: Date.now(),
          prompt,
          cmd,
          output: res.output || '',
          exitCode: res.exit_code ?? (res.ok ? 0 : 1),
          error: res.ok ? undefined : res.error,
        },
      ]);
    } finally {
      setTermRunning(false);
    }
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
    setSshResult(null);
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
      setSshPassInput('');
      setSshKeyInput('');
      setSshKeyFileName('');
      setSshPassphraseInput('');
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

  // Real 1h time-series metrics for selected node
  const [liveMetrics, setLiveMetrics] = useState<NodeMetricPoint[]>([]);
  const selectedNodeIdVal = selectedNode?.id ?? 0;

  useEffect(() => {
    if (!isLiveMode || !selectedNodeIdVal) {
      setLiveMetrics([]);
      return;
    }
    let cancelled = false;
    const load = () => {
      fetchNodeMetrics(selectedNodeIdVal)
        .then((pts) => {
          if (!cancelled) {
            const cutoff = Date.now() - 3600 * 1000;
            const recent = pts.filter((p) => {
              const t = new Date(p.recorded_at).getTime();
              return Number.isFinite(t) && t >= cutoff;
            });
            setLiveMetrics(recent.length > 0 ? recent : pts.slice(-60));
          }
        })
        .catch(() => {});
    };
    load();
    const timer = setInterval(load, 15000);
    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, [isLiveMode, selectedNodeIdVal]);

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
          return Number.isFinite(d.getTime())
            ? d.toLocaleTimeString('zh-CN', { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' })
            : String(p.recorded_at).slice(11, 19);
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
            const badge = statusBadge(node.status);
            return (
              <div
                key={node.id}
                onClick={() => setSelectedId(node.id)}
                className={`ops-card cursor-pointer rounded-[10px] p-4 transition-all ${
                  isSelected
                    ? 'border-l-4 border-l-sky-500 ring-1 ring-sky-500/30 dark:border-l-cyan-400 dark:ring-cyan-500/30'
                    : 'ops-card-hover'
                }`}
              >
                <div className="flex items-start justify-between gap-3">
                  <div className="flex min-w-0 items-start gap-3">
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
                        <span className="break-all font-mono text-sm font-semibold text-slate-900 dark:text-white">
                          {node.name}
                        </span>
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
                    <div>Load {node.load1}</div>
                    <div className="mt-0.5 flex items-center justify-end gap-1 xl:hidden">
                      {isSelected ? <ChevronUp className="h-4 w-4" /> : <ChevronDown className="h-4 w-4" />}
                    </div>
                  </div>
                </div>

                {/* Resource Bars */}
                <div className="mt-3.5 grid grid-cols-3 gap-2.5">
                  <MetricBar icon={<Cpu className="h-3 w-3" />} label="CPU" value={node.cpuUsage} />
                  <MetricBar icon={<MemoryStick className="h-3 w-3" />} label="内存" value={node.memUsage} />
                  <MetricBar icon={<HardDrive className="h-3 w-3" />} label="磁盘" value={node.diskUsage} />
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
                    <NodeDetailContent node={node} option={buildDetailOption(node)} />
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
              <NodeDetailContent node={selectedNode} option={buildDetailOption(selectedNode)} />
              {(onUpdateNode || onExecTerminal || onSSHInstallNode || onRotateNodeToken || onRevokeNodeToken || onDeleteNode) && (
                <div className="mt-4 flex flex-nowrap items-center gap-1.5 overflow-x-auto border-t border-slate-200 pt-3 dark:border-slate-800">
                  {onUpdateNode && (
                    <button
                      type="button"
                      title="编辑服务器信息"
                      onClick={() => openEditModal(selectedNode)}
                      className="inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded-lg border border-slate-300 bg-white px-2 py-1.5 text-[11px] font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"
                    >
                      <Edit3 className="h-3 w-3 shrink-0" />
                      编辑
                    </button>
                  )}
                  {onExecTerminal && (
                    <button
                      type="button"
                      title="打开加密 WSS 虚拟终端（无需 SSH 密码）"
                      onClick={() => openTerminalModal(selectedNode)}
                      className="inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded-lg border border-indigo-500/40 bg-indigo-500/10 px-2 py-1.5 text-[11px] font-semibold text-indigo-700 hover:bg-indigo-500/20 dark:text-indigo-300"
                    >
                      <Terminal className="h-3 w-3 shrink-0" />
                      终端
                    </button>
                  )}
                  {onSSHInstallNode && (
                    <button
                      type="button"
                      title="通过 SSH 账号密码一键安装/更新 Agent"
                      onClick={() => openSSHInstallModal(selectedNode)}
                      className="inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-2 py-1.5 text-[11px] font-semibold text-emerald-700 hover:bg-emerald-500/20 dark:text-emerald-300"
                    >
                      SSH装Agent
                    </button>
                  )}
                  {onRotateNodeToken && (
                    <button
                      type="button"
                      title="轮换节点凭据"
                      onClick={async () => {
                        const res = await onRotateNodeToken(selectedNode.id);
                        setCreateError(res.ok ? null : res.error || '轮换凭据失败');
                        setIssuedCmd(res.ok && res.installCmd ? res.installCmd : null);
                        setIssuedExpiresAt(res.expiresAt ?? null);
                        setShowAddModal(true);
                      }}
                      className="shrink-0 whitespace-nowrap rounded-lg border border-sky-500/35 bg-sky-500/10 px-2 py-1.5 text-[11px] font-medium text-sky-700 hover:bg-sky-500/20 dark:text-cyan-300"
                    >
                      轮换
                    </button>
                  )}
                  {onRevokeNodeToken && (
                    <button
                      type="button"
                      title="吊销节点凭据"
                      onClick={() => void onRevokeNodeToken(selectedNode.id)}
                      className="shrink-0 whitespace-nowrap rounded-lg border border-amber-500/35 bg-amber-500/10 px-2 py-1.5 text-[11px] font-medium text-amber-700 hover:bg-amber-500/20 dark:text-amber-300"
                    >
                      吊销
                    </button>
                  )}
                  {onDeleteNode && (
                    <button
                      type="button"
                      title="删除服务器节点"
                      onClick={() => setDeletingNode(selectedNode)}
                      className="inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded-lg border border-rose-500/35 bg-rose-500/10 px-2 py-1.5 text-[11px] font-medium text-rose-700 hover:bg-rose-500/20 dark:text-rose-300"
                    >
                      <Trash2 className="h-3 w-3 shrink-0" />
                      删除
                    </button>
                  )}
                </div>
              )}

              {/* One-Click Nginx 444 Stealth Gate Manager (Auto-discovered sites) */}
              {onToggleNginxGate && (
                <div className="mt-4 rounded-lg border border-slate-200 bg-slate-50/80 p-3 dark:border-slate-800 dark:bg-slate-950/60">
                  <div className="flex items-center justify-between gap-2">
                    <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-slate-800 dark:text-slate-100">
                      <Shield className="h-3.5 w-3.5 text-sky-500 dark:text-cyan-400" />
                      Nginx 444 站点隐身门禁（一键开关）
                    </span>
                    <span className="rounded bg-emerald-500/15 px-1.5 py-0.5 text-[10px] font-medium text-emerald-700 dark:text-emerald-300">
                      自动备份 · 失败回滚
                    </span>
                  </div>
                  <p className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
                    自动发现宝塔 / 标准 Nginx 站点；开启后未授权 IP 访问该域名直接 444 静默断连并上报拦截日志，零手改配置。
                  </p>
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
                                className="rounded border border-slate-300 bg-white px-1.5 py-1 font-mono text-[10px] text-slate-700 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-200"
                              >
                                <option value="git">git</option>
                                <option value="jenkins">jenkins</option>
                                <option value="admin">admin</option>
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
                                {busy ? '处理中...' : site.enabled ? '已隐身 · 关闭' : '一键开启 444'}
                              </button>
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  ) : (
                    <div className="mt-2 rounded-md border border-dashed border-slate-300/80 px-2.5 py-2 text-[11px] text-slate-400 dark:border-slate-700">
                      暂未发现 Nginx 站点（请点击上方「SSH装Agent」将节点更新至最新版 Agent，10 秒内自动上报站点列表）。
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

              {/* Explicit Protected Ports Management (IPv4 INPUT iptables scope) */}
              {onUpdateProtectedPorts && (
                <div className="mt-4 rounded-lg border border-slate-200 bg-slate-50/80 p-3 dark:border-slate-800 dark:bg-slate-950/60">
                  <div className="flex flex-wrap items-center justify-between gap-1">
                    <span className="text-xs font-semibold text-slate-800 dark:text-slate-100">
                      受保护端口配置 (Protected Ports)
                    </span>
                    <span className="rounded bg-amber-500/15 px-1.5 py-0.5 text-[10px] font-medium text-amber-700 dark:text-amber-300">
                      仅接管 IPv4 INPUT (iptables)
                    </span>
                  </div>
                  <p className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
                    除默认 SSH/Git 端口外，自定义 TCP/UDP 授权仅对此处登记的受保护端口生效；IPv6、纯 nftables 与 Docker FORWARD 链不在当前自动接管范围。
                  </p>
                  <div className="mt-2 flex flex-wrap gap-1.5">
                    {parseProtectedPorts(selectedNode.protectedPortsJson).length === 0 ? (
                      <span className="text-[11px] text-slate-400">暂未配置额外受保护端口（仅保护 SSH {selectedNode.sshPort}）</span>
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
                  <div className="mt-2.5 flex items-center gap-1.5">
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
                      placeholder="端口或段，如 3306 或 3000-3010"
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
              <div className="flex justify-end gap-2 pt-2">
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
                  <label className="mb-1 block text-slate-500 dark:text-slate-400">SSH 登录密码（仅本次使用不保存）</label>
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

      {/* Interactive Web Virtual Terminal Modal (Agent WSS or Direct SSH Password/KeyFile) */}
      {terminalNode && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-sm">
          <div className="flex h-[84vh] w-full max-w-4xl flex-col overflow-hidden rounded-[12px] border border-slate-700/80 bg-[#0a0f1c] text-slate-100 shadow-2xl">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 bg-[#0f172a] px-4 py-2.5">
              <div className="flex items-center gap-2.5">
                <div className="flex items-center gap-1.5">
                  <span className="h-2.5 w-2.5 rounded-full bg-rose-500/80" />
                  <span className="h-2.5 w-2.5 rounded-full bg-amber-400/80" />
                  <span className="h-2.5 w-2.5 rounded-full bg-emerald-400/80" />
                </div>
                <Terminal className="ml-1 h-4 w-4 text-cyan-400" />
                <span className="font-mono text-xs font-semibold text-white">
                  {terminalNode.name} ({terminalNode.hostname || terminalNode.publicIp})
                </span>
              </div>
              <div className="flex items-center gap-2">
                <div className="inline-flex rounded-lg border border-slate-700 bg-slate-900 p-0.5 text-[11px]">
                  <button
                    type="button"
                    onClick={() => setTermMode('agent')}
                    className={`rounded-md px-2.5 py-1 font-medium transition ${
                      termMode === 'agent'
                        ? 'bg-cyan-500/20 text-cyan-300'
                        : 'text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    Agent WSS 免密
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setTermMode('ssh');
                      setTermSshPanelOpen(true);
                    }}
                    className={`rounded-md px-2.5 py-1 font-medium transition ${
                      termMode === 'ssh'
                        ? 'bg-emerald-500/20 text-emerald-300'
                        : 'text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    SSH 直连（密码 / 密钥文件）
                  </button>
                </div>
                {termMode === 'ssh' && (
                  <button
                    type="button"
                    onClick={() => setTermSshPanelOpen((v) => !v)}
                    className="rounded border border-slate-700 bg-slate-900 px-2 py-1 text-[11px] text-slate-300 hover:border-emerald-500/50 hover:text-emerald-300"
                  >
                    {termSshPanelOpen ? '收起凭据' : 'SSH 凭据'}
                  </button>
                )}
                <button
                  type="button"
                  onClick={() => {
                    setTermSshPass('');
                    setTermSshKey('');
                    setTermSshKeyFileName('');
                    setTermSshPassphrase('');
                    setTerminalNode(null);
                  }}
                  className="text-slate-400 hover:text-white"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>
            </div>

            {/* Direct SSH Auth Bar (Password or Key File + Passphrase, memory-only) */}
            {termMode === 'ssh' && termSshPanelOpen && (
              <div className="space-y-2 border-b border-slate-800 bg-[#0d1629] px-4 py-3 text-[11px]">
                <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
                  <div>
                    <label className="mb-1 block text-slate-400">SSH 主机</label>
                    <input
                      value={termSshHost}
                      onChange={(e) => setTermSshHost(e.target.value)}
                      placeholder={terminalNode.publicIp}
                      className="w-full rounded border border-slate-700 bg-slate-950 px-2 py-1 font-mono text-white outline-none focus:border-emerald-500"
                    />
                  </div>
                  <div>
                    <label className="mb-1 block text-slate-400">端口</label>
                    <input
                      value={termSshPort}
                      onChange={(e) => setTermSshPort(e.target.value)}
                      placeholder="22"
                      className="w-full rounded border border-slate-700 bg-slate-950 px-2 py-1 font-mono text-white outline-none focus:border-emerald-500"
                    />
                  </div>
                  <div>
                    <label className="mb-1 block text-slate-400">账号</label>
                    <input
                      value={termSshUser}
                      onChange={(e) => setTermSshUser(e.target.value)}
                      placeholder="root"
                      className="w-full rounded border border-slate-700 bg-slate-950 px-2 py-1 font-mono text-white outline-none focus:border-emerald-500"
                    />
                  </div>
                  <div>
                    <label className="mb-1 block text-slate-400">认证方式</label>
                    <div className="grid grid-cols-2 gap-1 rounded border border-slate-700 bg-slate-950 p-0.5">
                      <button
                        type="button"
                        onClick={() => setTermSshAuthType('password')}
                        className={`rounded py-0.5 font-medium ${
                          termSshAuthType === 'password' ? 'bg-emerald-600 text-white' : 'text-slate-400 hover:text-white'
                        }`}
                      >
                        密码
                      </button>
                      <button
                        type="button"
                        onClick={() => setTermSshAuthType('key')}
                        className={`rounded py-0.5 font-medium ${
                          termSshAuthType === 'key' ? 'bg-emerald-600 text-white' : 'text-slate-400 hover:text-white'
                        }`}
                      >
                        密钥文件
                      </button>
                    </div>
                  </div>
                </div>

                {termSshAuthType === 'password' ? (
                  <div className="flex flex-wrap items-center gap-2">
                    <input
                      type="password"
                      value={termSshPass}
                      onChange={(e) => setTermSshPass(e.target.value)}
                      placeholder="输入 SSH 登录密码（仅保留在当前弹窗内存，关闭即销毁，绝不落库）"
                      className="min-w-[240px] flex-1 rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-white outline-none focus:border-emerald-500"
                    />
                  </div>
                ) : (
                  <div className="space-y-1.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <label className="inline-flex cursor-pointer items-center gap-1 rounded border border-emerald-500/40 bg-emerald-500/15 px-2.5 py-1 font-medium text-emerald-300 hover:bg-emerald-500/25">
                        <Upload className="h-3 w-3" />
                        选择本地密钥文件 (.pem / .key / id_ed25519 / id_rsa)
                        <input
                          type="file"
                          className="hidden"
                          onChange={(e) => {
                            const file = e.target.files?.[0];
                            readPrivateKeyFile(file, (content, name) => {
                              setTermSshKey(content);
                              setTermSshKeyFileName(name);
                            });
                            e.target.value = '';
                          }}
                        />
                      </label>
                      {termSshKeyFileName && (
                        <span className="inline-flex items-center gap-1 rounded bg-slate-800 px-2 py-0.5 font-mono text-emerald-300">
                          <KeyRound className="h-3 w-3" />
                          {termSshKeyFileName}
                          <button
                            type="button"
                            onClick={() => {
                              setTermSshKey('');
                              setTermSshKeyFileName('');
                            }}
                            className="text-slate-400 hover:text-rose-400"
                          >
                            <X className="h-3 w-3" />
                          </button>
                        </span>
                      )}
                      <input
                        type="password"
                        value={termSshPassphrase}
                        onChange={(e) => setTermSshPassphrase(e.target.value)}
                        placeholder="私钥口令 Passphrase（未加密留空）"
                        className="min-w-[180px] flex-1 rounded border border-slate-700 bg-slate-950 px-2 py-1 font-mono text-white outline-none focus:border-emerald-500"
                      />
                    </div>
                    <textarea
                      rows={2}
                      value={termSshKey}
                      onChange={(e) => {
                        setTermSshKey(e.target.value);
                        setTermSshKeyFileName('');
                      }}
                      placeholder="也可直接粘贴 -----BEGIN OPENSSH PRIVATE KEY----- ..."
                      className="w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1 font-mono text-[11px] text-slate-200 outline-none focus:border-emerald-500"
                    />
                  </div>
                )}
              </div>
            )}

            {/* Quick Ops Command Shortcuts */}
            <div className="flex flex-wrap items-center gap-1.5 border-b border-slate-800/80 bg-[#0c1324] px-4 py-2 text-[11px]">
              <span className="text-slate-400">快捷指令：</span>
              {[
                { label: '系统负载', cmd: 'uptime && free -h && df -h /' },
                { label: '监听端口', cmd: 'ss -tlnp' },
                { label: 'Nginx 站点', cmd: 'ls -la /www/server/panel/vhost/nginx/ /etc/nginx/conf.d/ 2>/dev/null' },
                { label: 'Nginx 语法检测', cmd: '(/www/server/nginx/sbin/nginx -t 2>&1 || nginx -t 2>&1)' },
                { label: 'Agent 日志', cmd: 'journalctl -u ops-agent -n 30 --no-pager' },
              ].map((q) => (
                <button
                  key={q.label}
                  type="button"
                  disabled={termRunning}
                  onClick={() => void runTermCommand(q.cmd)}
                  className="rounded border border-slate-700 bg-slate-900 px-2 py-0.5 text-slate-300 transition hover:border-cyan-500/50 hover:text-cyan-300 disabled:opacity-40"
                >
                  {q.label}
                </button>
              ))}
              <button
                type="button"
                onClick={() => setTermLines([])}
                className="ml-auto rounded border border-slate-700 px-2 py-0.5 text-slate-400 hover:text-white"
              >
                清屏
              </button>
            </div>

            {/* Scrollable Output Area */}
            <div className="flex-1 overflow-y-auto p-4 font-mono text-xs leading-relaxed">
              {termLines.length === 0 && (
                <div className="text-slate-500">
                  {termMode === 'agent' ? (
                    <>
                      已通过 AegisOps Agent 加密 WSS 通道连接至 {terminalNode.hostname || terminalNode.publicIp}（免密直连）。
                      <br />
                      如节点离线或尚未升级 Agent，可点击右上角切换为「SSH 直连（密码 / 密钥文件）」。
                    </>
                  ) : (
                    <>
                      当前为 SSH 直连模式：请在上方填写密码或上传本地密钥文件（.pem / .key / id_ed25519 / id_rsa），凭据仅内存使用、关闭即销毁。
                    </>
                  )}
                  <br />
                  输入任意 Linux 命令按回车执行（支持上下方向键翻阅历史命令，所有操作自动写入安全审计日志）。
                </div>
              )}
              {termLines.map((line) => (
                <div key={line.id} className="mb-3">
                  <div className="flex items-center gap-2">
                    <span className="text-emerald-400">{line.prompt}</span>
                    <span className="text-white">{line.cmd}</span>
                    <span
                      className={`ml-auto rounded px-1.5 py-0.5 text-[10px] ${
                        line.exitCode === 0
                          ? 'bg-emerald-500/15 text-emerald-300'
                          : 'bg-rose-500/15 text-rose-300'
                      }`}
                    >
                      exit {line.exitCode}
                    </span>
                  </div>
                  {line.output && (
                    <pre className="mt-1 whitespace-pre-wrap break-all text-slate-300">{line.output}</pre>
                  )}
                  {line.error && (
                    <div className="mt-1 flex flex-wrap items-center gap-2 text-rose-400">
                      <span>{line.error}</span>
                      {termMode === 'agent' && (
                        <button
                          type="button"
                          onClick={() => {
                            setTermMode('ssh');
                            setTermSshPanelOpen(true);
                          }}
                          className="rounded border border-emerald-500/40 bg-emerald-500/10 px-2 py-0.5 font-sans text-[11px] text-emerald-300 hover:bg-emerald-500/20"
                        >
                          改用 SSH 密码 / 密钥文件直连
                        </button>
                      )}
                    </div>
                  )}
                </div>
              ))}
              {termRunning && (
                <div className="animate-pulse text-cyan-400">
                  正在通过 {termMode === 'ssh' ? 'SSH 直连' : 'Agent WSS'} 执行命令...
                </div>
              )}
            </div>

            {/* Command Input Bar */}
            <form
              onSubmit={(e) => {
                e.preventDefault();
                void runTermCommand(termInput);
              }}
              className="flex items-center gap-2 border-t border-slate-800 bg-[#0f172a] px-4 py-2.5 font-mono text-xs"
            >
              <span className="shrink-0 text-emerald-400">
                {termMode === 'ssh' ? termSshUser.trim() || 'root' : 'root'}@
                {termMode === 'ssh' ? termSshHost.trim() || terminalNode.publicIp : terminalNode.hostname || terminalNode.name}:
                {termCwd}#
              </span>
              <input
                value={termInput}
                onChange={(e) => setTermInput(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'ArrowUp' && termCmdHistory.length > 0) {
                    e.preventDefault();
                    const nextIdx = Math.min(termHistIdx + 1, termCmdHistory.length - 1);
                    setTermHistIdx(nextIdx);
                    setTermInput(termCmdHistory[nextIdx]);
                  } else if (e.key === 'ArrowDown') {
                    e.preventDefault();
                    if (termHistIdx <= 0) {
                      setTermHistIdx(-1);
                      setTermInput('');
                    } else {
                      const nextIdx = termHistIdx - 1;
                      setTermHistIdx(nextIdx);
                      setTermInput(termCmdHistory[nextIdx]);
                    }
                  }
                }}
                autoFocus
                disabled={termRunning}
                placeholder="输入命令后按 Enter 执行..."
                className="min-w-0 flex-1 bg-transparent text-white outline-none placeholder:text-slate-600"
              />
              <button
                type="submit"
                disabled={termRunning || !termInput.trim()}
                className="shrink-0 rounded-md bg-cyan-500 px-3 py-1 font-sans text-xs font-semibold text-slate-950 hover:bg-cyan-400 disabled:opacity-40"
              >
                执行
              </button>
            </form>
          </div>
        </div>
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
    </div>
  );
};

const NodeDetailContent: React.FC<{ node: ServerNode; option: EChartsCoreOption }> = ({ node, option }) => (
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
      <div className="mb-1 text-xs font-medium text-slate-700 dark:text-slate-300">近 1 小时 CPU &amp; 内存趋势</div>
      <EChartBox option={option} height={180} />
    </div>
  </>
);

const MetricBar: React.FC<{ icon: React.ReactNode; label: string; value: number }> = ({
  icon,
  label,
  value,
}) => {
  const color = value >= 80 ? 'bg-rose-500' : value >= 65 ? 'bg-amber-500' : 'bg-sky-500 dark:bg-cyan-400';
  return (
    <div className="rounded-lg bg-slate-100/80 p-2 dark:bg-slate-900/70">
      <div className="flex items-center justify-between text-[11px]">
        <span className="flex items-center gap-1 text-slate-500 dark:text-slate-400">
          {icon}
          {label}
        </span>
        <span className="font-mono font-semibold text-slate-800 dark:text-slate-200 tabular-nums">{value}%</span>
      </div>
      <div className="mt-1.5 h-1.5 w-full overflow-hidden rounded-full bg-slate-200 dark:bg-slate-800">
        <div className={`h-full rounded-full transition-all ${color}`} style={{ width: `${Math.min(value, 100)}%` }} />
      </div>
    </div>
  );
};
