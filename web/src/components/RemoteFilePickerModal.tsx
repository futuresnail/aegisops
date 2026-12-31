import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  ArrowRight,
  Check,
  ChevronDown,
  ChevronRight,
  File,
  FileCode,
  Folder,
  FolderOpen,
  FolderTree,
  KeyRound,
  Loader2,
  RefreshCw,
  Search,
  Server,
  Trash2,
  Wifi,
  X,
} from 'lucide-react';
import { listNodeFS, RemoteFSEntryDTO } from '../lib/apiClient';
import type { ServerNode } from '../types';

interface RemoteFilePickerModalProps {
  open: boolean;
  node: ServerNode | undefined;
  initialPaths: string[];
  initialIgnoreText: string;
  onClose: () => void;
  onConfirm: (selectedPaths: string[], excludeCsv: string) => void;
}

const QUICK_ROOTS = ['/', '/www/wwwroot', '/etc', '/opt', '/var', '/data', '/root', '/home'];

const IGNORE_DIR_PRESETS = [
  'node_modules/',
  '.git/',
  'dist/',
  'build/',
  'vendor/',
  '__pycache__/',
  'tmp/',
  'cache/',
  'logs/',
];

const IGNORE_FILE_PRESETS = ['*.log', '*.tmp', '*.bak', '*.swp', '*.gz', '*.zip', '*.mp4', '*.iso'];

function formatSize(bytes: number): string {
  if (!bytes || bytes <= 0) return '';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function parseIgnoreRules(raw: string): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const line of raw.replace(/\r\n/g, '\n').split('\n')) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    for (const part of trimmed.split(',')) {
      const p = part.trim();
      if (!p || p.startsWith('#') || seen.has(p)) continue;
      seen.add(p);
      out.push(p);
    }
  }
  return out;
}

function globToRegex(glob: string): RegExp {
  const escaped = glob.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.');
  return new RegExp(`^${escaped}$`, 'i');
}

function matchesIgnore(name: string, fullPath: string, isDir: boolean, rules: string[]): boolean {
  for (const rule of rules) {
    const dirOnly = rule.endsWith('/');
    const clean = rule.replace(/^\/+/, '').replace(/\/+$/, '');
    if (!clean) continue;
    if (dirOnly && !isDir) continue;
    const rx = globToRegex(clean);
    if (rx.test(name)) return true;
    if (clean.includes('/') && fullPath.toLowerCase().endsWith('/' + clean.toLowerCase())) return true;
  }
  return false;
}

export const RemoteFilePickerModal: React.FC<RemoteFilePickerModalProps> = ({
  open,
  node,
  initialPaths,
  initialIgnoreText,
  onClose,
  onConfirm,
}) => {
  const [rootPath, setRootPath] = useState('/');
  const [jumpInput, setJumpInput] = useState('/');
  const [showHidden, setShowHidden] = useState(true);
  const [filterText, setFilterText] = useState('');

  // Tree state: map from dirPath -> entries[]
  const [childrenMap, setChildrenMap] = useState<Record<string, RemoteFSEntryDTO[]>>({});
  const [expandedDirs, setExpandedDirs] = useState<Record<string, boolean>>({});
  const [loadingDirs, setLoadingDirs] = useState<Record<string, boolean>>({});
  const [errorMsg, setErrorMsg] = useState('');
  const [activeChannel, setActiveChannel] = useState<'wss' | 'ssh' | ''>('');

  // SSH credentials fallback / explicit login
  const [useSSH, setUseSSH] = useState(false);
  const [sshUser, setSshUser] = useState('root');
  const [sshPort, setSshPort] = useState(22);
  const [sshAuthType, setSshAuthType] = useState<'password' | 'key'>('password');
  const [sshPassword, setSshPassword] = useState('');
  const [sshPrivateKey, setSshPrivateKey] = useState('');

  // Selected paths (right transfer pane) & .gitignore-style rules
  const [selectedPaths, setSelectedPaths] = useState<string[]>([]);
  const [dirHintMap, setDirHintMap] = useState<Record<string, boolean>>({});
  const [ignoreText, setIgnoreText] = useState('');

  const ignoreRules = useMemo(() => parseIgnoreRules(ignoreText), [ignoreText]);

  // Reset state when modal opens
  useEffect(() => {
    if (!open) return;
    const initClean = initialPaths.map((p) => p.trim()).filter(Boolean);
    setSelectedPaths(initClean);
    const rules = parseIgnoreRules(initialIgnoreText);
    setIgnoreText(rules.join('\n'));
    setSshPort(node?.sshPort || 22);
    setErrorMsg('');
    setChildrenMap({});
    setExpandedDirs({});
    setUseSSH(false);
    setRootPath('/');
    setJumpInput('/');
  }, [open, node?.id]);

  const fetchDir = useCallback(
    async (targetDir: string, overrideSSH?: boolean) => {
      if (!node) return;
      const clean = targetDir.trim() || '/';
      setLoadingDirs((prev) => ({ ...prev, [clean]: true }));
      setErrorMsg('');
      try {
        const sshMode = overrideSSH ?? useSSH;
        const res = await listNodeFS(node.id, {
          path: clean,
          show_hidden: showHidden,
          mode: sshMode ? 'ssh' : 'auto',
          ssh_user: sshMode ? sshUser.trim() || 'root' : undefined,
          ssh_port: sshMode ? sshPort || 22 : undefined,
          ssh_password: sshMode && sshAuthType === 'password' ? sshPassword : undefined,
          ssh_private_key: sshMode && sshAuthType === 'key' ? sshPrivateKey : undefined,
        });
        if (!res.ok) {
          setErrorMsg(res.error || '读取远程目录失败');
          if (res.need_ssh) setUseSSH(true);
          return;
        }
        setActiveChannel(res.channel);
        setChildrenMap((prev) => ({ ...prev, [res.path]: res.entries || [] }));
        setDirHintMap((prev) => {
          const next = { ...prev };
          for (const e of res.entries || []) {
            next[e.path] = e.is_dir;
          }
          return next;
        });
      } catch (err) {
        const msg = err instanceof Error ? err.message : '读取远程目录失败';
        setErrorMsg(msg);
        if (msg.includes('WSS') || msg.includes('超时')) {
          setUseSSH(true);
        }
      } finally {
        setLoadingDirs((prev) => ({ ...prev, [clean]: false }));
      }
    },
    [node, showHidden, useSSH, sshUser, sshPort, sshAuthType, sshPassword, sshPrivateKey],
  );

  // Initial load on open
  useEffect(() => {
    if (!open || !node) return;
    void fetchDir('/', false);
  }, [open, node?.id]);

  // Reload root when showHidden changes
  useEffect(() => {
    if (!open || !node) return;
    setChildrenMap({});
    setExpandedDirs({});
    void fetchDir(rootPath);
  }, [showHidden]);

  if (!open || !node) return null;

  const toggleExpand = (dirPath: string) => {
    const nextOpen = !expandedDirs[dirPath];
    setExpandedDirs((prev) => ({ ...prev, [dirPath]: nextOpen }));
    if (nextOpen && !childrenMap[dirPath]) {
      void fetchDir(dirPath);
    }
  };

  const toggleSelect = (entryPath: string, isDir: boolean) => {
    setDirHintMap((prev) => ({ ...prev, [entryPath]: isDir }));
    setSelectedPaths((prev) =>
      prev.includes(entryPath) ? prev.filter((p) => p !== entryPath) : [...prev, entryPath],
    );
  };

  const handleJump = (nextPath: string) => {
    const normalized = nextPath.trim() || '/';
    setRootPath(normalized);
    setJumpInput(normalized);
    setExpandedDirs({});
    void fetchDir(normalized);
  };

  const togglePresetRule = (rule: string) => {
    const current = parseIgnoreRules(ignoreText);
    const next = current.includes(rule) ? current.filter((r) => r !== rule) : [...current, rule];
    setIgnoreText(next.join('\n'));
  };

  const rootEntries = childrenMap[rootPath] || [];
  const lowerFilter = filterText.trim().toLowerCase();

  const renderTree = (entries: RemoteFSEntryDTO[], depth: number): React.ReactNode => {
    const visible = lowerFilter
      ? entries.filter(
          (e) =>
            e.name.toLowerCase().includes(lowerFilter) ||
            (e.is_dir && expandedDirs[e.path]),
        )
      : entries;

    if (visible.length === 0 && depth === 0) {
      return (
        <div className="py-10 text-center text-xs text-slate-400">
          {loadingDirs[rootPath] ? '正在连接服务器读取目录...' : '当前目录为空或无匹配项'}
        </div>
      );
    }

    return visible.map((entry) => {
      const checked = selectedPaths.includes(entry.path);
      const isExpanded = !!expandedDirs[entry.path];
      const isLoading = !!loadingDirs[entry.path];
      const ignored = matchesIgnore(entry.name, entry.path, entry.is_dir, ignoreRules);
      const subEntries = childrenMap[entry.path] || [];

      return (
        <div key={entry.path}>
          <div
            style={{ paddingLeft: `${depth * 16 + 6}px` }}
            className={`group flex items-center gap-1.5 rounded-md py-1 pr-2 text-xs transition ${
              checked
                ? 'bg-sky-500/12 text-sky-900 dark:bg-cyan-500/15 dark:text-cyan-100'
                : 'hover:bg-slate-100 dark:hover:bg-slate-800/70'
            } ${ignored ? 'opacity-55' : ''}`}
          >
            {/* Expand Chevron */}
            {entry.is_dir ? (
              <button
                type="button"
                onClick={() => toggleExpand(entry.path)}
                className="flex h-5 w-5 shrink-0 items-center justify-center rounded text-slate-400 hover:bg-slate-200/70 hover:text-slate-700 dark:hover:bg-slate-700 dark:hover:text-slate-200"
                title={isExpanded ? '折叠目录' : '展开子目录'}
              >
                {isLoading ? (
                  <Loader2 className="h-3 w-3 animate-spin text-sky-500" />
                ) : isExpanded ? (
                  <ChevronDown className="h-3.5 w-3.5" />
                ) : (
                  <ChevronRight className="h-3.5 w-3.5" />
                )}
              </button>
            ) : (
              <span className="h-5 w-5 shrink-0" />
            )}

            {/* Checkbox */}
            <button
              type="button"
              onClick={() => toggleSelect(entry.path, entry.is_dir)}
              className={`flex h-4 w-4 shrink-0 items-center justify-center rounded border transition ${
                checked
                  ? 'border-sky-600 bg-sky-600 text-white dark:border-cyan-500 dark:bg-cyan-500 dark:text-slate-950'
                  : 'border-slate-300 bg-white hover:border-sky-500 dark:border-slate-600 dark:bg-slate-900'
              }`}
              title={checked ? '取消选择' : '加入备份清单'}
            >
              {checked && <Check className="h-3 w-3 stroke-[3]" />}
            </button>

            {/* Icon + Name */}
            <button
              type="button"
              onClick={() => (entry.is_dir ? toggleExpand(entry.path) : toggleSelect(entry.path, false))}
              className="flex min-w-0 flex-1 items-center gap-1.5 text-left"
            >
              {entry.is_dir ? (
                isExpanded ? (
                  <FolderOpen className="h-3.5 w-3.5 shrink-0 text-amber-500" />
                ) : (
                  <Folder className="h-3.5 w-3.5 shrink-0 text-amber-500" />
                )
              ) : (
                <File className="h-3.5 w-3.5 shrink-0 text-slate-400" />
              )}
              <span
                className={`truncate font-mono ${
                  ignored ? 'line-through text-slate-400' : 'text-slate-800 dark:text-slate-200'
                }`}
                title={entry.path}
              >
                {entry.name}
                {entry.is_dir ? '/' : ''}
              </span>
            </button>

            {/* Ignored Badge or Size */}
            {ignored ? (
              <span className="shrink-0 rounded bg-amber-500/15 px-1.5 py-0.5 text-[10px] font-medium text-amber-700 dark:text-amber-300">
                已忽略
              </span>
            ) : !entry.is_dir && entry.size > 0 ? (
              <span className="shrink-0 font-mono text-[10px] text-slate-400">{formatSize(entry.size)}</span>
            ) : null}
          </div>

          {entry.is_dir && isExpanded && (
            <div>
              {isLoading && subEntries.length === 0 ? (
                <div
                  style={{ paddingLeft: `${(depth + 1) * 16 + 26}px` }}
                  className="py-1 text-[11px] text-slate-400"
                >
                  读取中...
                </div>
              ) : subEntries.length === 0 ? (
                <div
                  style={{ paddingLeft: `${(depth + 1) * 16 + 26}px` }}
                  className="py-1 text-[11px] italic text-slate-400"
                >
                  （空目录）
                </div>
              ) : (
                renderTree(subEntries, depth + 1)
              )}
            </div>
          )}
        </div>
      );
    });
  };

  return (
    <div
      className="fixed inset-0 z-[60] flex items-center justify-center bg-slate-950/75 p-3 backdrop-blur-sm sm:p-5"
      onClick={onClose}
    >
      <div
        className="flex max-h-[92vh] w-full max-w-6xl flex-col overflow-hidden rounded-xl border border-slate-200 bg-white shadow-2xl dark:border-slate-700/80 dark:bg-[#0b1526]"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Header */}
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 px-5 py-3.5 dark:border-slate-800">
          <div className="flex items-center gap-2.5">
            <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-sky-500/15 text-sky-600 dark:bg-cyan-500/15 dark:text-cyan-300">
              <FolderTree className="h-4 w-4" />
            </div>
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
                  远程服务器文件树多选与忽略规则
                </h3>
                <span className="inline-flex items-center gap-1 rounded-full bg-slate-100 px-2 py-0.5 font-mono text-[11px] text-slate-700 dark:bg-slate-800 dark:text-slate-300">
                  <Server className="h-3 w-3 text-sky-500" />
                  {node.name} ({node.publicIp})
                </span>
                {activeChannel && (
                  <span
                    className={`inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[10px] font-semibold ${
                      activeChannel === 'wss'
                        ? 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300'
                        : 'bg-violet-500/15 text-violet-700 dark:text-violet-300'
                    }`}
                  >
                    <Wifi className="h-3 w-3" />
                    {activeChannel === 'wss' ? 'Agent WSS 免密直连' : 'SSH 通道直连'}
                  </span>
                )}
              </div>
              <p className="text-[11px] text-slate-500 dark:text-slate-400">
                左侧树形展开多选文件/文件夹 → 右侧管理已选清单并配置类 .gitignore 忽略规则
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => setUseSSH((v) => !v)}
              className={`inline-flex items-center gap-1 rounded-lg border px-2.5 py-1 text-[11px] font-medium transition ${
                useSSH
                  ? 'border-violet-500 bg-violet-500/15 text-violet-700 dark:text-violet-300'
                  : 'border-slate-300 bg-white text-slate-600 hover:border-sky-400 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300'
              }`}
            >
              <KeyRound className="h-3 w-3" />
              {useSSH ? '收起 SSH 登录' : 'SSH 登录切换'}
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

        {/* Optional SSH Credentials Bar */}
        {useSSH && (
          <div className="border-b border-violet-500/25 bg-violet-500/5 px-5 py-2.5 text-xs">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-semibold text-violet-700 dark:text-violet-300">SSH 登录凭据：</span>
              <input
                value={sshUser}
                onChange={(e) => setSshUser(e.target.value)}
                placeholder="root"
                className="w-24 rounded-md border border-slate-300 bg-white px-2 py-1 font-mono text-xs dark:border-slate-700 dark:bg-slate-900 dark:text-white"
              />
              <input
                type="number"
                value={sshPort}
                onChange={(e) => setSshPort(Number(e.target.value) || 22)}
                placeholder="22"
                className="w-20 rounded-md border border-slate-300 bg-white px-2 py-1 font-mono text-xs dark:border-slate-700 dark:bg-slate-900 dark:text-white"
              />
              <select
                value={sshAuthType}
                onChange={(e) => setSshAuthType(e.target.value as 'password' | 'key')}
                className="rounded-md border border-slate-300 bg-white px-2 py-1 text-xs dark:border-slate-700 dark:bg-slate-900 dark:text-white"
              >
                <option value="password">密码认证</option>
                <option value="key">私钥认证</option>
              </select>
              {sshAuthType === 'password' ? (
                <input
                  type="password"
                  value={sshPassword}
                  onChange={(e) => setSshPassword(e.target.value)}
                  placeholder="输入 SSH 密码"
                  className="w-48 rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                />
              ) : (
                <textarea
                  rows={1}
                  value={sshPrivateKey}
                  onChange={(e) => setSshPrivateKey(e.target.value)}
                  placeholder="粘贴 PEM 私钥内容..."
                  className="w-60 rounded-md border border-slate-300 bg-white px-2.5 py-1 font-mono text-[11px] dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                />
              )}
              <button
                type="button"
                onClick={() => void fetchDir(rootPath, true)}
                className="rounded-md bg-violet-600 px-3 py-1 text-xs font-medium text-white hover:bg-violet-500"
              >
                连接并读取
              </button>
            </div>
          </div>
        )}

        {/* Quick Path Bar */}
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 bg-slate-50/70 px-5 py-2 text-xs dark:border-slate-800 dark:bg-slate-900/50">
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="text-[11px] text-slate-500">常用入口：</span>
            {QUICK_ROOTS.map((p) => (
              <button
                key={p}
                type="button"
                onClick={() => handleJump(p)}
                className={`rounded-md px-2 py-0.5 font-mono text-[11px] transition ${
                  rootPath === p
                    ? 'bg-sky-600 font-semibold text-white dark:bg-cyan-500 dark:text-slate-950'
                    : 'border border-slate-200 bg-white text-slate-600 hover:border-sky-400 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300'
                }`}
              >
                {p}
              </button>
            ))}
          </div>

          <div className="flex items-center gap-1.5">
            <input
              value={jumpInput}
              onChange={(e) => setJumpInput(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter') {
                  e.preventDefault();
                  handleJump(jumpInput);
                }
              }}
              placeholder="输入任意绝对路径回车跳转"
              className="w-44 rounded-md border border-slate-300 bg-white px-2.5 py-1 font-mono text-[11px] text-slate-800 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
            />
            <button
              type="button"
              onClick={() => handleJump(jumpInput)}
              className="rounded-md border border-slate-300 bg-white px-2.5 py-1 text-[11px] font-medium text-slate-700 hover:border-sky-400 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200"
            >
              进入
            </button>
            <button
              type="button"
              onClick={() => void fetchDir(rootPath)}
              className="rounded-md border border-slate-300 bg-white p-1 text-slate-600 hover:border-sky-400 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-300"
              title="刷新当前目录"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loadingDirs[rootPath] ? 'animate-spin' : ''}`} />
            </button>
          </div>
        </div>

        {errorMsg && (
          <div className="border-b border-rose-500/30 bg-rose-500/10 px-5 py-2 text-xs text-rose-600 dark:text-rose-300">
            {errorMsg}
          </div>
        )}

        {/* Dual-Pane Transfer Body */}
        <div className="grid min-h-0 flex-1 grid-cols-1 divide-y divide-slate-200 overflow-hidden dark:divide-slate-800 lg:grid-cols-[1.15fr_auto_1fr] lg:divide-x lg:divide-y-0">
          {/* LEFT PANE: Remote Server File Tree */}
          <div className="flex min-h-[300px] flex-col overflow-hidden">
            <div className="flex items-center justify-between gap-2 border-b border-slate-200/80 px-4 py-2 dark:border-slate-800">
              <div className="relative flex-1">
                <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-400" />
                <input
                  value={filterText}
                  onChange={(e) => setFilterText(e.target.value)}
                  placeholder={`在 ${rootPath} 中过滤文件名...`}
                  className="w-full rounded-md border border-slate-200 bg-white py-1 pl-8 pr-2.5 text-xs text-slate-800 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
                />
              </div>
              <label className="inline-flex cursor-pointer items-center gap-1 text-[11px] text-slate-500 dark:text-slate-400">
                <input
                  type="checkbox"
                  checked={showHidden}
                  onChange={(e) => setShowHidden(e.target.checked)}
                  className="rounded border-slate-300"
                />
                隐藏文件
              </label>
            </div>

            <div className="flex-1 overflow-y-auto p-2.5">{renderTree(rootEntries, 0)}</div>
          </div>

          {/* CENTER TRANSFER INDICATOR */}
          <div className="hidden flex-col items-center justify-center bg-slate-50/70 px-2.5 dark:bg-slate-900/40 lg:flex">
            <div className="flex h-8 w-8 items-center justify-center rounded-full border border-sky-500/30 bg-sky-500/10 text-sky-600 dark:text-cyan-300">
              <ArrowRight className="h-4 w-4" />
            </div>
            <span className="mt-1.5 font-mono text-[10px] font-semibold text-slate-500 dark:text-slate-400">
              {selectedPaths.length} 项
            </span>
          </div>

          {/* RIGHT PANE: Selected Paths + .gitignore Ignore Editor */}
          <div className="flex min-h-[300px] flex-col divide-y divide-slate-200 overflow-hidden dark:divide-slate-800">
            {/* Upper: Selected Paths */}
            <div className="flex min-h-[150px] flex-1 flex-col overflow-hidden">
              <div className="flex items-center justify-between border-b border-slate-200/80 px-4 py-2 dark:border-slate-800">
                <span className="text-xs font-semibold text-slate-800 dark:text-slate-100">
                  已选备份路径（{selectedPaths.length}）
                </span>
                {selectedPaths.length > 0 && (
                  <button
                    type="button"
                    onClick={() => setSelectedPaths([])}
                    className="inline-flex items-center gap-1 text-[11px] text-rose-500 hover:text-rose-600"
                  >
                    <Trash2 className="h-3 w-3" />
                    清空已选
                  </button>
                )}
              </div>

              <div className="flex-1 space-y-1 overflow-y-auto p-3">
                {selectedPaths.length === 0 ? (
                  <div className="py-8 text-center text-xs text-slate-400">
                    请在左侧勾选要备份的目录或文件，支持跨目录多选
                  </div>
                ) : (
                  selectedPaths.map((p) => {
                    const isDir = dirHintMap[p];
                    return (
                      <div
                        key={p}
                        className="flex items-center justify-between gap-2 rounded-lg border border-slate-200/80 bg-slate-50/80 px-2.5 py-1.5 text-xs dark:border-slate-800 dark:bg-slate-900/60"
                      >
                        <div className="flex min-w-0 items-center gap-1.5">
                          {isDir ? (
                            <Folder className="h-3.5 w-3.5 shrink-0 text-amber-500" />
                          ) : (
                            <File className="h-3.5 w-3.5 shrink-0 text-sky-500" />
                          )}
                          <span className="truncate font-mono text-slate-800 dark:text-slate-200" title={p}>
                            {p}
                          </span>
                        </div>
                        <button
                          type="button"
                          onClick={() => setSelectedPaths((prev) => prev.filter((x) => x !== p))}
                          className="rounded p-0.5 text-slate-400 hover:bg-rose-500/10 hover:text-rose-500"
                          title="移除"
                        >
                          <X className="h-3.5 w-3.5" />
                        </button>
                      </div>
                    );
                  })
                )}
              </div>
            </div>

            {/* Lower: .gitignore-style Ignore Rules */}
            <div className="flex flex-col bg-slate-50/50 p-3.5 dark:bg-slate-900/40">
              <div className="mb-2 flex items-center justify-between">
                <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-slate-800 dark:text-slate-100">
                  <FileCode className="h-3.5 w-3.5 text-amber-500" />
                  忽略规则（类 .gitignore 语法）
                </span>
                <span className="font-mono text-[10.5px] text-slate-500 dark:text-slate-400">
                  生效 {ignoreRules.length} 条
                </span>
              </div>

              {/* Preset Chips: Directories */}
              <div className="mb-1.5 flex flex-wrap items-center gap-1">
                <span className="text-[10.5px] text-slate-500">忽略目录：</span>
                {IGNORE_DIR_PRESETS.map((rule) => {
                  const active = ignoreRules.includes(rule);
                  return (
                    <button
                      key={rule}
                      type="button"
                      onClick={() => togglePresetRule(rule)}
                      className={`rounded px-1.5 py-0.5 font-mono text-[10.5px] transition ${
                        active
                          ? 'bg-amber-500/20 font-semibold text-amber-800 ring-1 ring-amber-500/50 dark:text-amber-200'
                          : 'border border-slate-200 bg-white text-slate-600 hover:border-amber-400 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300'
                      }`}
                    >
                      {rule}
                    </button>
                  );
                })}
              </div>

              {/* Preset Chips: File Extensions */}
              <div className="mb-2 flex flex-wrap items-center gap-1">
                <span className="text-[10.5px] text-slate-500">忽略格式：</span>
                {IGNORE_FILE_PRESETS.map((rule) => {
                  const active = ignoreRules.includes(rule);
                  return (
                    <button
                      key={rule}
                      type="button"
                      onClick={() => togglePresetRule(rule)}
                      className={`rounded px-1.5 py-0.5 font-mono text-[10.5px] transition ${
                        active
                          ? 'bg-amber-500/20 font-semibold text-amber-800 ring-1 ring-amber-500/50 dark:text-amber-200'
                          : 'border border-slate-200 bg-white text-slate-600 hover:border-amber-400 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300'
                      }`}
                    >
                      {rule}
                    </button>
                  );
                })}
              </div>

              <textarea
                rows={4}
                value={ignoreText}
                onChange={(e) => setIgnoreText(e.target.value)}
                placeholder={'# 每行一条规则，支持目录与通配符（同 .gitignore）\nnode_modules/\n.git/\n*.log\n*.tmp'}
                className="w-full rounded-lg border border-slate-300 bg-white p-2 font-mono text-[11.5px] leading-relaxed text-slate-800 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
              />
            </div>
          </div>
        </div>

        {/* Footer */}
        <div className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-200 px-5 py-3 text-xs dark:border-slate-800">
          <span className="text-slate-500 dark:text-slate-400">
            已选 <b className="font-mono text-slate-900 dark:text-white">{selectedPaths.length}</b> 个路径 ·{' '}
            <b className="font-mono text-amber-600 dark:text-amber-300">{ignoreRules.length}</b> 条忽略规则（左侧树已实时预览忽略项）
          </span>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={onClose}
              className="rounded-lg border border-slate-300 px-3.5 py-1.5 text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
            >
              取消
            </button>
            <button
              type="button"
              disabled={selectedPaths.length === 0}
              onClick={() => onConfirm(selectedPaths, ignoreRules.join(', '))}
              className="btn-primary rounded-lg px-4 py-1.5 font-semibold disabled:opacity-50"
            >
              确认应用到备份任务
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
