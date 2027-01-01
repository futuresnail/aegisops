import React, { useEffect, useState } from 'react';
import {
  ArrowUpCircle,
  Check,
  Copy,
  RefreshCw,
  Server,
  ShieldCheck,
  Upload,
} from 'lucide-react';
import {
  fetchUpgradeOverview,
  stageCenterUpgradeBundle,
  triggerNodesAgentUpgrade,
  UpgradeOverviewResponse,
} from '../lib/apiClient';

interface SystemUpgradePanelProps {
  isLiveMode: boolean;
  totpEnabled: boolean;
}

const DELIVERY_STATUS_STYLE: Record<string, { label: string; cls: string }> = {
  queued: { label: '已下发待执行', cls: 'bg-sky-500/15 text-sky-700 dark:text-cyan-300' },
  offline: { label: '离线待轮询', cls: 'bg-slate-500/15 text-slate-600 dark:text-slate-300' },
  received: { label: '节点已接收', cls: 'bg-sky-500/15 text-sky-700 dark:text-cyan-300' },
  downloading: { label: '下载中', cls: 'bg-indigo-500/15 text-indigo-700 dark:text-indigo-300' },
  verifying: { label: 'ELF/SHA256 校验中', cls: 'bg-indigo-500/15 text-indigo-700 dark:text-indigo-300' },
  restarting: { label: '重启探活中', cls: 'bg-amber-500/15 text-amber-700 dark:text-amber-300' },
  succeeded: { label: '升级成功', cls: 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300' },
  rolled_back: { label: '异常已自动回滚', cls: 'bg-amber-500/15 text-amber-700 dark:text-amber-300' },
  failed: { label: '升级失败', cls: 'bg-rose-500/15 text-rose-700 dark:text-rose-300' },
};

export const SystemUpgradePanel: React.FC<SystemUpgradePanelProps> = ({ isLiveMode, totpEnabled }) => {
  const [overview, setOverview] = useState<UpgradeOverviewResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [okMsg, setOkMsg] = useState('');

  // Target nodes rolling upgrade state
  const [selectedNodeIds, setSelectedNodeIds] = useState<number[]>([]);
  const [targetVersion, setTargetVersion] = useState('v0.1.1');
  const [shaAmd64, setShaAmd64] = useState('');
  const [shaArm64, setShaArm64] = useState('');
  const [nodeTotp, setNodeTotp] = useState('');
  const [upgradingNodes, setUpgradingNodes] = useState(false);

  // Center upgrade bundle staging state
  const [centerTargetVer, setCenterTargetVer] = useState('v0.1.0');
  const [centerExpectedSha, setCenterExpectedSha] = useState('');
  const [centerBundleFile, setCenterBundleFile] = useState<File | null>(null);
  const [centerBundleName, setCenterBundleName] = useState('aegisops-src-v0.1.0.tar.gz');
  const [centerTotp, setCenterTotp] = useState('');
  const [stagingCenter, setStagingCenter] = useState(false);
  const [upgradeCommand, setUpgradeCommand] = useState('');
  const [copiedCmd, setCopiedCmd] = useState(false);

  const load = async () => {
    if (!isLiveMode) return;
    setLoading(true);
    setError('');
    try {
      const data = await fetchUpgradeOverview();
      setOverview(data);
      if (data.center_version) setTargetVersion(data.center_version);
    } catch (err) {
      setError(err instanceof Error ? err.message : '读取系统升级信息失败');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void load();
  }, [isLiveMode]);

  const toggleNode = (id: number) => {
    setSelectedNodeIds((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  };

  const handleUpgradeSelectedNodes = async () => {
    if (!isLiveMode || upgradingNodes || selectedNodeIds.length === 0) return;
    setError('');
    setOkMsg('');
    setUpgradingNodes(true);
    try {
      const res = await triggerNodesAgentUpgrade({
        node_ids: selectedNodeIds,
        target_version: targetVersion.trim(),
        expected_sha256_amd64: shaAmd64.trim() || undefined,
        expected_sha256_arm64: shaArm64.trim() || undefined,
        totp_code: nodeTotp.trim(),
      });
      setOkMsg(`已向 ${res.dispatched.length} 个指定节点下发 Agent 升级指令（目标 ${targetVersion}），可在下方回执表查看实时进度`);
      setNodeTotp('');
      setSelectedNodeIds([]);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : '下发节点升级失败');
    } finally {
      setUpgradingNodes(false);
    }
  };

  const handleStageCenter = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!isLiveMode || stagingCenter) return;
    setError('');
    setOkMsg('');
    setStagingCenter(true);
    try {
      let res;
      if (centerBundleFile) {
        const fd = new FormData();
        fd.append('bundle', centerBundleFile);
        fd.append('target_version', centerTargetVer.trim());
        fd.append('expected_sha256', centerExpectedSha.trim());
        if (centerTotp.trim()) fd.append('totp_code', centerTotp.trim());
        res = await stageCenterUpgradeBundle(fd);
      } else {
        res = await stageCenterUpgradeBundle({
          target_version: centerTargetVer.trim(),
          bundle_filename: centerBundleName.trim(),
          expected_sha256: centerExpectedSha.trim(),
          totp_code: centerTotp.trim(),
        });
      }
      setUpgradeCommand(res.upgrade_command);
      setOkMsg('中心端升级包已通过 SHA-256 校验并暂存，请复制下方命令在宿主机安全执行（自动备份 DB，失败自动回滚）');
      setCenterTotp('');
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : '暂存中心端升级包失败');
    } finally {
      setStagingCenter(false);
    }
  };

  const copyCmd = async () => {
    if (!upgradeCommand) return;
    try {
      await navigator.clipboard.writeText(upgradeCommand);
      setCopiedCmd(true);
      setTimeout(() => setCopiedCmd(false), 1800);
    } catch {
      setCopiedCmd(false);
    }
  };

  return (
    <div className="space-y-4">
      {!isLiveMode && (
        <div className="rounded-lg border border-amber-500/35 bg-amber-500/10 p-3 text-xs text-amber-800 dark:text-amber-300">
          当前处于前端演示模式，连接真实中心端后端后可使用「指定节点 Agent 滚动升级」与「中心端升级包校验暂存」。
        </div>
      )}

      {error && (
        <div className="rounded-lg border border-rose-500/35 bg-rose-500/10 px-3.5 py-2.5 text-xs text-rose-700 dark:text-rose-300">
          {error}
        </div>
      )}
      {okMsg && (
        <div className="rounded-lg border border-emerald-500/35 bg-emerald-500/10 px-3.5 py-2.5 text-xs text-emerald-700 dark:text-emerald-300">
          {okMsg}
        </div>
      )}

      {/* 1. Target Node Agent Rolling Upgrade Card */}
      <section className="ops-card rounded-[10px] p-5">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 pb-3 dark:border-slate-800">
          <div className="flex items-center gap-2">
            <ArrowUpCircle className="h-4 w-4 text-sky-600 dark:text-cyan-400" />
            <div>
              <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
                指定节点 Agent 在线滚动升级（灰度 / 批量）
              </h3>
              <p className="text-[11px] text-slate-500 dark:text-slate-400">
                中心端当前版本：<span className="font-mono font-semibold text-sky-700 dark:text-cyan-300">{overview?.center_version || 'v0.1.0'}</span>
                {' · '}仅从可信中心端拉取，强制校验 ELF 头与 SHA-256，重启探活失败自动回滚 `.bak`
              </p>
            </div>
          </div>
          <button
            type="button"
            disabled={loading || !isLiveMode}
            onClick={() => void load()}
            className="inline-flex items-center gap-1 rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs text-slate-600 hover:bg-slate-100 disabled:opacity-50 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
            刷新状态
          </button>
        </div>

        {/* Hosted Agent Artifacts Strip */}
        {overview && (
          <div className="mt-3 grid grid-cols-1 gap-2 sm:grid-cols-2">
            {overview.artifacts.map((art) => (
              <div key={art.arch} className="rounded-lg border border-slate-200 bg-slate-50/80 px-3 py-2 text-[11px] dark:border-slate-800 dark:bg-slate-950/60">
                <div className="flex items-center justify-between">
                  <span className="font-mono font-semibold text-slate-800 dark:text-slate-200">{art.filename}</span>
                  <span className={art.available ? 'text-emerald-600 dark:text-emerald-400' : 'text-amber-600 dark:text-amber-400'}>
                    {art.available ? `${(art.size_bytes / 1024 / 1024).toFixed(1)} MB 就绪` : '未检测到本地制品'}
                  </span>
                </div>
                <div className="mt-1 truncate font-mono text-[10px] text-slate-500">
                  SHA-256: {art.sha256 || '未找到 .sha256（可在下方手动指定）'}
                </div>
              </div>
            ))}
          </div>
        )}

        {/* Selectable Node List */}
        <div className="mt-4 overflow-x-auto rounded-lg border border-slate-200 dark:border-slate-800">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-50 text-[11px] text-slate-500 dark:bg-slate-900/70 dark:text-slate-400">
              <tr>
                <th className="w-14 whitespace-nowrap px-3 py-2">选择</th>
                <th className="px-3 py-2">节点名称 / IP</th>
                <th className="px-3 py-2">架构</th>
                <th className="px-3 py-2">当前 Agent 版本</th>
                <th className="px-3 py-2">通道状态</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
              {(overview?.nodes || []).length === 0 ? (
                <tr>
                  <td colSpan={5} className="px-3 py-6 text-center text-slate-400">
                    暂无纳管节点
                  </td>
                </tr>
              ) : (
                (overview?.nodes || []).map((n) => (
                  <tr key={n.id} className="hover:bg-slate-50/70 dark:hover:bg-slate-900/40">
                    <td className="px-3 py-2">
                      <input
                        type="checkbox"
                        checked={selectedNodeIds.includes(n.id)}
                        onChange={() => toggleNode(n.id)}
                        className="h-3.5 w-3.5 accent-sky-600"
                      />
                    </td>
                    <td className="px-3 py-2">
                      <div className="font-mono font-medium text-slate-900 dark:text-white">{n.name}</div>
                      <div className="font-mono text-[11px] text-slate-500">{n.public_ip}</div>
                    </td>
                    <td className="px-3 py-2 font-mono text-[11px] uppercase">{n.arch}</td>
                    <td className="px-3 py-2">
                      <span className="font-mono">{n.agent_version}</span>
                      {n.needs_upgrade && (
                        <span className="ml-1.5 rounded bg-amber-500/15 px-1.5 py-0.5 text-[10px] font-medium text-amber-700 dark:text-amber-300">
                          可升级
                        </span>
                      )}
                    </td>
                    <td className="px-3 py-2 text-[11px]">
                      <span className={n.status === 'online' ? 'text-emerald-600 dark:text-emerald-400' : 'text-slate-400'}>
                        {n.status} ({n.control_channel || 'offline'})
                      </span>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

        {/* Dispatch Controls */}
        <div className="mt-3 grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-4">
          <div className="flex items-center gap-2">
            {(() => {
              const allIds = (overview?.nodes || []).map((n) => n.id);
              const allSelected = allIds.length > 0 && allIds.every((id) => selectedNodeIds.includes(id));
              return (
                <button
                  type="button"
                  disabled={allIds.length === 0}
                  onClick={() => setSelectedNodeIds(allSelected ? [] : allIds)}
                  className="shrink-0 whitespace-nowrap rounded-lg border border-slate-300 bg-white px-2.5 py-2 text-xs font-medium text-slate-700 transition hover:bg-slate-100 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"
                >
                  {allSelected ? '取消全选' : '全选'}
                </button>
              );
            })()}
            <input
              value={targetVersion}
              onChange={(e) => setTargetVersion(e.target.value)}
              placeholder="目标版本号（如 v0.1.5）"
              className="min-w-0 flex-1 rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
            />
          </div>
          <input
            value={shaAmd64}
            onChange={(e) => setShaAmd64(e.target.value)}
            placeholder="amd64 SHA-256（可选，默认读中心托管）"
            className="rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
          />
          <input
            value={shaArm64}
            onChange={(e) => setShaArm64(e.target.value)}
            placeholder="arm64 SHA-256（可选，默认读中心托管）"
            className="rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
          />
          {totpEnabled && (
            <input
              value={nodeTotp}
              onChange={(e) => setNodeTotp(e.target.value.replace(/\D/g, '').slice(0, 6))}
              placeholder="6 位 2FA 动态口令（必填）"
              className="rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
            />
          )}
        </div>

        <div className="mt-3 flex flex-wrap items-center justify-between gap-2">
          <span className="text-[11px] text-slate-500">
            建议先勾选 1 台测试节点灰度升级，确认回执为「升级成功」后再批量升级其余节点。
          </span>
          <button
            type="button"
            disabled={!isLiveMode || upgradingNodes || selectedNodeIds.length === 0}
            onClick={() => void handleUpgradeSelectedNodes()}
            className="btn-primary inline-flex items-center gap-1.5 rounded-lg px-4 py-2 text-xs font-semibold disabled:opacity-50"
          >
            <Server className="h-3.5 w-3.5" />
            {upgradingNodes ? '正在下发...' : `升级所选节点 (${selectedNodeIds.length} 台)`}
          </button>
        </div>

        {/* Recent Node Upgrade Deliveries */}
        {(overview?.deliveries || []).length > 0 && (
          <div className="mt-4 space-y-1.5">
            <div className="text-xs font-semibold text-slate-700 dark:text-slate-300">最近节点升级回执</div>
            {(overview?.deliveries || []).slice(0, 8).map((d) => {
              const st = DELIVERY_STATUS_STYLE[d.status] || { label: d.status, cls: 'bg-slate-500/15 text-slate-500' };
              return (
                <div
                  key={d.id}
                  className="flex flex-wrap items-center justify-between gap-2 rounded-lg bg-slate-50 px-3 py-2 text-xs dark:bg-slate-900/60"
                >
                  <div className="min-w-0">
                    <span className="font-mono font-semibold text-slate-800 dark:text-slate-200">{d.node_name || `节点 #${d.node_id}`}</span>
                    <span className="ml-2 font-mono text-[11px] text-slate-400">{d.command_id}</span>
                    <div className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">{d.message}</div>
                  </div>
                  <span className={`rounded-full px-2 py-0.5 text-[10px] font-medium ${st.cls}`}>{st.label}</span>
                </div>
              );
            })}
          </div>
        )}
      </section>

      {/* 2. Center Safe Upgrade Panel (Zero docker.sock Escape) */}
      <section className="ops-card rounded-[10px] p-5">
        <div className="flex items-center gap-2 border-b border-slate-200 pb-3 dark:border-slate-800">
          <ShieldCheck className="h-4 w-4 text-emerald-600 dark:text-emerald-400" />
          <div>
            <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
              中心端安全升级面板（强烈推荐零编译预构建镜像 · 自动备份与回滚）
            </h3>
            <p className="text-[11px] text-slate-500 dark:text-slate-400">
              为防止容器逃逸，中心端不挂载 docker.sock；生产环境强烈推荐使用下方「零编译预构建镜像」在宿主机 5 秒平滑升级（不消耗 Go/Vite 编译内存，2G 小内存服务器零风险）。
            </p>
          </div>
        </div>

        {/* Strongly Recommended: Zero-Compile Prebuilt Image Upgrade */}
        <div className="mt-4 rounded-lg border border-emerald-500/35 bg-emerald-500/10 p-3.5 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-1.5 font-semibold text-emerald-800 dark:text-emerald-200">
              <ShieldCheck className="h-4 w-4 text-emerald-600 dark:text-emerald-400" />
              官方强烈推荐：零编译预构建镜像升级（5 秒完成 · 绝不卡死小内存机器）
            </div>
            <span className="rounded-full bg-emerald-500/20 px-2 py-0.5 font-mono text-[10px] font-semibold text-emerald-700 dark:text-emerald-300">
              ghcr.io/futuresnail/aegisops-*
            </span>
          </div>
          <p className="mt-1 text-[11px] text-emerald-700/90 dark:text-emerald-300/85">
            直接拉取 GitHub Actions 构建好的多架构（amd64 / arm64）官方镜像，自动备份数据库、健康核验失败自动回滚，全程零本机编译：
          </p>
          <pre className="mt-2 overflow-x-auto rounded-md bg-slate-950/90 px-3 py-2 font-mono text-[11px] text-emerald-300">
{`cd /opt/aegisops && sudo bash deploy/upgrade-center.sh --image-tag ${overview?.center_version || 'latest'}`}
          </pre>
        </div>

        <form onSubmit={(e) => void handleStageCenter(e)} className="mt-4 grid grid-cols-1 gap-3 md:grid-cols-2">
          <div>
            <label className="mb-1 block text-xs text-slate-500 dark:text-slate-400">目标版本号</label>
            <input
              value={centerTargetVer}
              onChange={(e) => setCenterTargetVer(e.target.value)}
              required
              placeholder="如 v1.4.0"
              className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
            />
          </div>
          <div>
            <label className="mb-1 block text-xs text-slate-500 dark:text-slate-400">升级包文件名（未上传文件时填写宿主机路径）</label>
            <input
              value={centerBundleName}
              onChange={(e) => setCenterBundleName(e.target.value)}
              placeholder="aegisops-src-v1.4.0.tar.gz"
              className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
            />
          </div>
          <div className="md:col-span-2">
            <label className="mb-1 block text-xs text-slate-500 dark:text-slate-400">预期 64 位 SHA-256 校验值（强制核验）</label>
            <input
              value={centerExpectedSha}
              onChange={(e) => setCenterExpectedSha(e.target.value)}
              required
              placeholder="输入对应 .sha256 文件中的 64 位十六进制摘要"
              className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
            />
          </div>
          <div>
            <label className="mb-1 block text-xs text-slate-500 dark:text-slate-400">可选：直接上传 `.tar.gz` 升级包至中心端暂存校验</label>
            <input
              type="file"
              accept=".tar.gz,.tgz"
              onChange={(e) => setCenterBundleFile(e.target.files?.[0] || null)}
              className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-700 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300"
            />
          </div>
          {totpEnabled && (
            <div>
              <label className="mb-1 block text-xs text-slate-500 dark:text-slate-400">6 位 2FA 动态口令（必填）</label>
              <input
                value={centerTotp}
                onChange={(e) => setCenterTotp(e.target.value.replace(/\D/g, '').slice(0, 6))}
                placeholder="输入 6 位动态口令"
                className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
              />
            </div>
          )}
          <div className="flex items-end md:col-span-2">
            <button
              type="submit"
              disabled={!isLiveMode || stagingCenter}
              className="btn-primary inline-flex items-center gap-1.5 rounded-lg px-4 py-2 text-xs font-semibold disabled:opacity-50"
            >
              <Upload className="h-3.5 w-3.5" />
              {stagingCenter ? '校验并暂存中...' : '校验 SHA-256 并生成宿主机安全升级命令'}
            </button>
          </div>
        </form>

        {upgradeCommand && (
          <div className="mt-4 rounded-lg border border-emerald-500/35 bg-emerald-500/10 p-3">
            <div className="mb-1.5 flex items-center justify-between text-[11px] font-semibold text-emerald-800 dark:text-emerald-300">
              <span>宿主机受限升级命令（支持 --mode docker 或 --mode baremetal，失败自动回滚）</span>
              <button type="button" onClick={() => void copyCmd()} className="inline-flex items-center gap-1 text-sky-700 dark:text-cyan-300">
                {copiedCmd ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                {copiedCmd ? '已复制' : '复制命令'}
              </button>
            </div>
            <pre className="overflow-x-auto font-mono text-[11px] text-emerald-900 dark:text-emerald-200">{upgradeCommand}</pre>
          </div>
        )}
      </section>
    </div>
  );
};
