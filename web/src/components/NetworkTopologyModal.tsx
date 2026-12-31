import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  Download,
  FileCode2,
  FileJson,
  Network,
  RotateCcw,
  X,
  ZoomIn,
  ZoomOut,
} from 'lucide-react';
import { fetchBackupStorages } from '../lib/apiClient';
import { AccessGrant, BackupJob, BackupStorageItem, ServerNode, ThemeMode } from '../types';

interface NetworkTopologyModalProps {
  open: boolean;
  theme: ThemeMode;
  isLiveMode?: boolean;
  siteName?: string;
  clientIp?: string;
  nodes: ServerNode[];
  grants: AccessGrant[];
  backups?: BackupJob[];
  onClose: () => void;
}

interface PersonNodeItem {
  id: string;
  label: string;
  ips: string[];
  services: string[];
  targetNodeIds: number[]; // empty = none, all = matched
  grantType: string;
}

export const NetworkTopologyModal: React.FC<NetworkTopologyModalProps> = ({
  open,
  theme,
  isLiveMode = false,
  siteName = 'AegisOps 海滩云卫',
  clientIp = '',
  nodes,
  grants,
  backups = [],
  onClose,
}) => {
  const isDark = theme === 'dark';
  const svgRef = useRef<SVGSVGElement | null>(null);
  const [zoom, setZoom] = useState(1);
  const [showUserLinks, setShowUserLinks] = useState(true);
  const [showNodeLinks, setShowNodeLinks] = useState(true);
  const [showBackupLinks, setShowBackupLinks] = useState(true);
  const [hoveredNodeKey, setHoveredNodeKey] = useState<string | null>(null);
  const [exporting, setExporting] = useState(false);
  const [storages, setStorages] = useState<BackupStorageItem[]>([]);

  useEffect(() => {
    if (!open || !isLiveMode) return;
    fetchBackupStorages()
      .then((list) => setStorages(list))
      .catch(() => {});
  }, [open, isLiveMode]);

  const effectiveStorages = useMemo(() => {
    const items: Array<{
      key: string;
      id?: number;
      name: string;
      provider: string;
      bucket: string;
      safe: boolean;
      dangerous: boolean;
      tested: boolean;
    }> = storages.map((s) => ({
      key: `storage_${s.id}`,
      id: s.id,
      name: s.name,
      provider: s.provider,
      bucket: s.bucket,
      safe: !s.can_delete && (s.write_only_verified || s.last_test_status === 'ok_safe'),
      dangerous: Boolean(s.can_delete),
      tested: s.last_test_status !== 'untested',
    }));
    for (const j of backups) {
      if (!j.bucket) continue;
      if (j.storageId && items.some((x) => x.id === j.storageId)) continue;
      if (items.some((x) => x.bucket === j.bucket)) continue;
      items.push({
        key: `bucket_${j.bucket}`,
        name: j.bucket,
        provider: 's3',
        bucket: j.bucket,
        safe: j.writeOnlyVerified,
        dangerous: false,
        tested: j.writeOnlyVerified,
      });
    }
    return items;
  }, [storages, backups]);

  const activeGrants = useMemo(
    () => grants.filter((g) => g.status === 'active'),
    [grants],
  );

  // Aggregate active grants by ownerLabel for the left column (personal -> server communications)
  const people = useMemo<PersonNodeItem[]>(() => {
    const map = new Map<string, PersonNodeItem>();
    const allNodeIds = nodes.map((n) => n.id);

    for (const g of activeGrants) {
      const lbl = (g.ownerLabel || '授权用户').trim();
      let item = map.get(lbl);
      if (!item) {
        item = {
          id: `person_${map.size}`,
          label: lbl,
          ips: [],
          services: [],
          targetNodeIds: [],
          grantType: g.grantType,
        };
        map.set(lbl, item);
      }
      if (g.ipAddress && !item.ips.includes(g.ipAddress)) {
        item.ips.push(g.ipAddress);
      }
      for (const s of g.services || []) {
        const up = s.toUpperCase();
        if (up && !item.services.includes(up)) item.services.push(up);
      }
      if (item.services.length === 0) {
        item.services.push('全端口');
      }
      const scope = (g.nodeScope || '*').trim();
      if (!scope || scope === '*' || scope === '全部节点') {
        for (const nid of allNodeIds) {
          if (!item.targetNodeIds.includes(nid)) item.targetNodeIds.push(nid);
        }
      } else {
        for (const part of scope.split(',')) {
          const nid = Number(part.trim());
          if (Number.isFinite(nid) && nid > 0 && allNodeIds.includes(nid) && !item.targetNodeIds.includes(nid)) {
            item.targetNodeIds.push(nid);
          }
        }
      }
    }

    const list = Array.from(map.values());
    if (list.length === 0) {
      list.push({
        id: 'person_admin',
        label: '当前管理员控制台',
        ips: [clientIp || '本机浏览器'],
        services: ['HTTPS / 2FA'],
        targetNodeIds: [],
        grantType: 'console',
      });
    }
    return list;
  }, [activeGrants, nodes, clientIp]);

  // Compute dynamic canvas size based on node & storage counts (generous right margin so nothing clips!)
  const hasStorages = effectiveStorages.length > 0;
  const rowCount = Math.max(people.length, nodes.length, effectiveStorages.length, 3);
  const svgW = hasStorages ? 1480 : 1240;
  const svgH = Math.max(540, 140 + rowCount * 116);

  const personPos = useMemo(() => {
    const startY = (svgH - people.length * 102) / 2 + 12;
    return people.map((p, idx) => ({
      ...p,
      x: 32,
      y: Math.max(76, startY + idx * 106),
      w: 240,
      h: 78,
    }));
  }, [people, svgH]);

  const centerBox = useMemo(
    () => ({
      x: 392,
      y: Math.round(svgH / 2 - 66),
      w: 230,
      h: 132,
    }),
    [svgH],
  );

  const serverPos = useMemo(() => {
    const startY = (svgH - nodes.length * 108) / 2 + 12;
    return nodes.map((n, idx) => ({
      node: n,
      x: 742,
      y: Math.max(76, startY + idx * 112),
      w: 268,
      h: 86,
    }));
  }, [nodes, svgH]);

  const storagePos = useMemo(() => {
    const startY = (svgH - effectiveStorages.length * 108) / 2 + 12;
    return effectiveStorages.map((st, idx) => ({
      storage: st,
      x: 1170,
      y: Math.max(76, startY + idx * 112),
      w: 268,
      h: 86,
    }));
  }, [effectiveStorages, svgH]);

  const backupLinks = useMemo(() => {
    const links: Array<{ serverIdx: number; storageIdx: number; label: string; healthy: boolean }> = [];
    const seen = new Map<string, { serverIdx: number; storageIdx: number; count: number; healthy: boolean; comp: string }>();
    for (const j of backups) {
      const sIdx = serverPos.findIndex((s) => (j.nodeId ? s.node.id === j.nodeId : s.node.name === j.nodeName));
      const stIdx = storagePos.findIndex(
        (st) => (j.storageId && st.storage.id === j.storageId) || (j.bucket && st.storage.bucket === j.bucket),
      );
      if (sIdx < 0 || stIdx < 0) continue;
      const k = `${sIdx}_${stIdx}`;
      const existing = seen.get(k);
      if (existing) {
        existing.count += 1;
        existing.healthy = existing.healthy && j.lastStatus === 'healthy';
      } else {
        seen.set(k, {
          serverIdx: sIdx,
          storageIdx: stIdx,
          count: 1,
          healthy: j.lastStatus === 'healthy',
          comp: j.compression || 'tar.gz',
        });
      }
    }
    for (const v of seen.values()) {
      links.push({
        serverIdx: v.serverIdx,
        storageIdx: v.storageIdx,
        label: v.count > 1 ? `${v.count} 项备份` : `备份·${v.comp}`,
        healthy: v.healthy,
      });
    }
    return links;
  }, [backups, serverPos, storagePos]);

  // Inter-node links: strictly reflect REAL per-node interNodeMesh firewall configuration!
  const interNodeLinks = useMemo(() => {
    const pairs: Array<{ fromIdx: number; toIdx: number; label: string; shortLabel: string; sameCloud: boolean }> = [];
    for (let i = 0; i < serverPos.length; i++) {
      for (let j = i + 1; j < serverPos.length; j++) {
        const a = serverPos[i].node;
        const b = serverPos[j].node;
        const aMesh = Boolean(a.interNodeMesh);
        const bMesh = Boolean(b.interNodeMesh);
        if (!aMesh && !bMesh) continue;
        const sameCloud = a.provider === b.provider;
        const fmtPorts = (p?: string) => (p && p.trim() ? `端口 ${p.trim()}` : '全端口');
        let label = '';
        let shortLabel = '';
        if (aMesh && bMesh) {
          const pA = fmtPorts(a.interNodeMeshPorts);
          const pB = fmtPorts(b.interNodeMeshPorts);
          label = `双向互联 (${pA === pB ? pA : `${pA} / ${pB}`})`;
          shortLabel = pA === pB ? `双向·${pA}` : '双向互联';
        } else if (aMesh) {
          const pA = fmtPorts(a.interNodeMeshPorts);
          label = `${b.name} → ${a.name} (${pA})`;
          shortLabel = pA;
        } else {
          const pB = fmtPorts(b.interNodeMeshPorts);
          label = `${a.name} → ${b.name} (${pB})`;
          shortLabel = pB;
        }
        pairs.push({
          fromIdx: i,
          toIdx: j,
          label,
          shortLabel,
          sameCloud,
        });
      }
    }
    return pairs.slice(0, 12);
  }, [serverPos]);

  if (!open) return null;

  const bgFill = isDark ? '#070D19' : '#F8FAFC';
  const gridStroke = isDark ? '#162238' : '#E2E8F0';
  const cardBg = isDark ? '#0F172A' : '#FFFFFF';
  const cardStroke = isDark ? '#1E293B' : '#CBD5E1';
  const textPrimary = isDark ? '#F8FAFC' : '#0F172A';
  const textMuted = isDark ? '#94A3B8' : '#64748B';

  const dateTag = new Date().toISOString().slice(0, 10);

  const serializeSVG = (): string => {
    if (!svgRef.current) return '';
    const clone = svgRef.current.cloneNode(true) as SVGSVGElement;
    clone.setAttribute('xmlns', 'http://www.w3.org/2000/svg');
    clone.setAttribute('width', String(svgW));
    clone.setAttribute('height', String(svgH));
    return new XMLSerializer().serializeToString(clone);
  };

  const handleDownloadSVG = () => {
    const svgStr = serializeSVG();
    if (!svgStr) return;
    const blob = new Blob([svgStr], { type: 'image/svg+xml;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegisops-topology-${dateTag}.svg`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  // Export standard XMind ZEN / XMind 2020+ content.json structure (with cross-branch relationships)
  const handleDownloadXMindJSON = () => {
    let seq = 1;
    const nextId = (prefix: string) => `${prefix}_${seq++}`;
    const makeTopic = (title: string, children?: Record<string, unknown>[], customId?: string) => {
      const node: Record<string, unknown> = {
        id: customId || nextId('topic'),
        class: 'topic',
        title,
      };
      if (children && children.length > 0) {
        node.children = { attached: children };
      }
      return node;
    };

    const nodeTopicIdMap = new Map<number, string>();
    const serverTopics = nodes.map((n) => {
      const tid = `node_${n.id}`;
      nodeTopicIdMap.set(n.id, tid);
      const fwLabel =
        n.firewallMode === 'full'
          ? '全部接管（含 80/443 全端口拦截）'
          : n.firewallMode === 'partial'
            ? `部分接管（公开端口: ${n.firewallOpenPorts || '80,443'}）`
            : '只读监控';
      const stLabel = n.status === 'online' ? '在线' : n.status === 'warning' ? '高水位预警' : '离线';
      return makeTopic(
        `${n.name} (${n.publicIp})`,
        [
          makeTopic(`云厂商 / 地域：${n.provider}${n.region ? ` · ${n.region}` : ''}`),
          makeTopic(`运行状态：${stLabel}${n.rttMs ? ` · WSS ${n.rttMs}ms` : ''}`),
          makeTopic(`防火墙模式：${fwLabel}`),
          makeTopic(`资源水位：CPU ${n.cpuUsage.toFixed(1)}% · 内存 ${n.memUsage.toFixed(1)}% · 磁盘 ${n.diskUsage.toFixed(1)}%`),
          makeTopic(`Agent 版本：${n.agentVersion || '未接入'}`),
        ],
        tid,
      );
    });

    const relationships: Record<string, unknown>[] = [];
    const personTopics = people.map((p) => {
      const pid = p.id;
      const targetNames = p.targetNodeIds
        .map((nid) => nodes.find((n) => n.id === nid)?.name)
        .filter(Boolean)
        .join('、');
      for (const nid of p.targetNodeIds) {
        const targetTid = nodeTopicIdMap.get(nid);
        if (targetTid) {
          relationships.push({
            id: nextId('rel'),
            end1Id: pid,
            end2Id: targetTid,
            title: p.services.slice(0, 3).join('/') || '放行直连',
          });
        }
      }
      return makeTopic(
        p.label,
        [
          makeTopic(`公网 IP：${p.ips.join('、') || '-'}`),
          makeTopic(`授权服务：${p.services.join(' / ') || '全端口放行'}`),
          makeTopic(`直连目标节点：${targetNames || '无（仅控制台）'}`),
        ],
        pid,
      );
    });

    const interNodeTopics = interNodeLinks.map((lnk) => {
      const a = serverPos[lnk.fromIdx].node;
      const b = serverPos[lnk.toIdx].node;
      return makeTopic(`${a.name} ↔ ${b.name}（${lnk.label}）`);
    });

    const xmindDoc = [
      {
        id: nextId('sheet'),
        class: 'sheet',
        title: `${siteName} 网络拓扑`,
        rootTopic: {
          id: 'root_center',
          class: 'topic',
          title: `${siteName} · 多云零信任通讯拓扑 (${dateTag})`,
          structureClass: 'org.xmind.ui.logic.right',
          children: {
            attached: [
              makeTopic(`01 · 个人与授权访问端 (${people.length})`, personTopics),
              makeTopic('02 · 零信任控制中心', [
                makeTopic(`控制中心：${siteName}`),
                makeTopic(`受管服务器：${nodes.length} 台（WSS 在线 ${onlineWssCount} 台）`),
                makeTopic(`生效白名单凭据：${activeGrants.length} 条`),
              ]),
              makeTopic(`03 · 受管服务器节点群 (${nodes.length})`, serverTopics),
              ...(interNodeTopics.length > 0
                ? [makeTopic(`04 · 节点间互联关系 (${interNodeTopics.length})`, interNodeTopics)]
                : []),
            ],
          },
        },
        relationships,
      },
    ];

    const blob = new Blob([JSON.stringify(xmindDoc, null, 2)], {
      type: 'application/json;charset=utf-8',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegisops-topology-xmind-${dateTag}.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  const handleDownloadPNG = async () => {
    const svgStr = serializeSVG();
    if (!svgStr) return;
    setExporting(true);
    try {
      const blob = new Blob([svgStr], { type: 'image/svg+xml;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      await new Promise<void>((resolve, reject) => {
        const img = new Image();
        img.onload = () => {
          const scale = 2;
          const canvas = document.createElement('canvas');
          canvas.width = svgW * scale;
          canvas.height = svgH * scale;
          const ctx = canvas.getContext('2d');
          if (!ctx) {
            URL.revokeObjectURL(url);
            reject(new Error('canvas unavailable'));
            return;
          }
          ctx.scale(scale, scale);
          ctx.fillStyle = bgFill;
          ctx.fillRect(0, 0, svgW, svgH);
          ctx.drawImage(img, 0, 0, svgW, svgH);
          URL.revokeObjectURL(url);
          const pngUrl = canvas.toDataURL('image/png');
          const a = document.createElement('a');
          a.href = pngUrl;
          a.download = `aegisops-topology-${dateTag}.png`;
          document.body.appendChild(a);
          a.click();
          a.remove();
          resolve();
        };
        img.onerror = () => {
          URL.revokeObjectURL(url);
          reject(new Error('image render failed'));
        };
        img.src = url;
      });
    } finally {
      setExporting(false);
    }
  };

  const onlineWssCount = nodes.filter((n) => n.controlChannel === 'ws' || n.status === 'online').length;

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/75 p-3 backdrop-blur-sm md:p-5">
      <div className="ops-card flex max-h-[92vh] w-full max-w-[1220px] flex-col overflow-hidden rounded-2xl border border-slate-200 shadow-2xl dark:border-slate-800">
        {/* Top Toolbar */}
        <div className="relative flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 bg-white/95 py-3.5 pl-5 pr-12 dark:border-slate-800 dark:bg-slate-950/95">
          <button
            type="button"
            onClick={onClose}
            className="absolute right-3.5 top-3.5 rounded-lg p-1.5 text-slate-400 transition hover:bg-slate-100 hover:text-slate-700 dark:hover:bg-slate-800 dark:hover:text-white"
            title="关闭"
          >
            <X className="h-4 w-4" />
          </button>
          <div className="flex items-center gap-2.5">
            <span className="flex h-8 w-8 items-center justify-center rounded-lg bg-sky-500/15 text-sky-600 dark:text-cyan-400">
              <Network className="h-4 w-4" />
            </span>
            <div>
              <h3 className="text-sm font-bold text-slate-900 dark:text-white">
                多云节点与零信任通讯拓扑图
              </h3>
              <p className="text-[11px] text-slate-500 dark:text-slate-400">
                实时展示授权人员对服务器的直连放行、中心端 WSS 加密控制通道及服务器节点间互联关系
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {/* Layer Filter Toggles */}
            <label className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-1.5 text-[11px] font-medium text-slate-700 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300">
              <input
                type="checkbox"
                checked={showUserLinks}
                onChange={(e) => setShowUserLinks(e.target.checked)}
                className="h-3 w-3 accent-emerald-500"
              />
              个人对服务器通讯
            </label>
            <label className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-1.5 text-[11px] font-medium text-slate-700 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300">
              <input
                type="checkbox"
                checked={showNodeLinks}
                onChange={(e) => setShowNodeLinks(e.target.checked)}
                className="h-3 w-3 accent-sky-500"
              />
              节点控制与互联
            </label>
            {hasStorages && (
              <label className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-1.5 text-[11px] font-medium text-slate-700 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300">
                <input
                  type="checkbox"
                  checked={showBackupLinks}
                  onChange={(e) => setShowBackupLinks(e.target.checked)}
                  className="h-3 w-3 accent-amber-500"
                />
                对象存储备份池
              </label>
            )}

            {/* Zoom */}
            <div className="inline-flex items-center rounded-lg border border-slate-200 bg-slate-50 p-0.5 dark:border-slate-700 dark:bg-slate-900">
              <button
                type="button"
                onClick={() => setZoom((z) => Math.max(0.65, Number((z - 0.15).toFixed(2))))}
                className="rounded p-1 text-slate-500 hover:bg-slate-200/70 hover:text-slate-900 dark:hover:bg-slate-800 dark:hover:text-white"
                title="缩小"
              >
                <ZoomOut className="h-3.5 w-3.5" />
              </button>
              <span className="px-1.5 font-mono text-[11px] text-slate-600 dark:text-slate-300">
                {Math.round(zoom * 100)}%
              </span>
              <button
                type="button"
                onClick={() => setZoom((z) => Math.min(1.45, Number((z + 0.15).toFixed(2))))}
                className="rounded p-1 text-slate-500 hover:bg-slate-200/70 hover:text-slate-900 dark:hover:bg-slate-800 dark:hover:text-white"
                title="放大"
              >
                <ZoomIn className="h-3.5 w-3.5" />
              </button>
              <button
                type="button"
                onClick={() => setZoom(1)}
                className="rounded p-1 text-slate-500 hover:bg-slate-200/70 hover:text-slate-900 dark:hover:bg-slate-800 dark:hover:text-white"
                title="重置缩放"
              >
                <RotateCcw className="h-3.5 w-3.5" />
              </button>
            </div>

            {/* Download Buttons */}
            <button
              type="button"
              disabled={exporting}
              onClick={() => void handleDownloadPNG()}
              className="btn-primary inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-semibold disabled:opacity-60"
            >
              <Download className="h-3.5 w-3.5" />
              {exporting ? '导出中...' : '下载 PNG'}
            </button>
            <button
              type="button"
              onClick={handleDownloadSVG}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"
            >
              <FileCode2 className="h-3.5 w-3.5" />
              下载 SVG
            </button>
            <button
              type="button"
              onClick={handleDownloadXMindJSON}
              title="导出标准 XMind ZEN JSON（含跨节点连线关系），可导入 XMind 自由编辑"
              className="inline-flex items-center gap-1.5 rounded-lg border border-indigo-500/35 bg-indigo-500/10 px-3 py-1.5 text-xs font-medium text-indigo-700 hover:bg-indigo-500/20 dark:border-indigo-400/35 dark:bg-indigo-500/15 dark:text-indigo-300 dark:hover:bg-indigo-500/25"
            >
              <FileJson className="h-3.5 w-3.5" />
              下载 XMind JSON
            </button>
          </div>
        </div>

        {/* Interactive Scrollable SVG Canvas (auto-fits width at 100% zoom so right side is never clipped!) */}
        <div className="flex-1 overflow-auto bg-slate-50 p-4 dark:bg-[#070D19]">
          <div
            style={
              zoom <= 1
                ? {
                    width: `${Math.round(zoom * 100)}%`,
                    maxWidth: `${svgW}px`,
                    margin: '0 auto',
                  }
                : {
                    width: `${svgW * zoom}px`,
                    height: `${svgH * zoom}px`,
                    margin: '0 auto',
                  }
            }
          >
            <svg
              ref={svgRef}
              viewBox={`0 0 ${svgW} ${svgH}`}
              width={zoom <= 1 ? '100%' : svgW * zoom}
              height={zoom <= 1 ? undefined : svgH * zoom}
              style={{ display: 'block', borderRadius: 12, background: bgFill }}
            >
              <defs>
                <pattern id="topoGrid" width="32" height="32" patternUnits="userSpaceOnUse">
                  <path d="M 32 0 L 0 0 0 32" fill="none" stroke={gridStroke} strokeWidth="0.7" opacity="0.65" />
                </pattern>
                <linearGradient id="centerGrad" x1="0" y1="0" x2="1" y2="1">
                  <stop offset="0%" stopColor="#0ea5e9" />
                  <stop offset="100%" stopColor="#6366f1" />
                </linearGradient>
                <marker id="arrowCyan" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
                  <path d="M 0 1.5 L 8.5 5 L 0 8.5 z" fill="#0ea5e9" />
                </marker>
                <marker id="arrowEmerald" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
                  <path d="M 0 1.5 L 8.5 5 L 0 8.5 z" fill="#10b981" />
                </marker>
                <marker id="arrowIndigo" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
                  <path d="M 0 1.5 L 8.5 5 L 0 8.5 z" fill="#818cf8" />
                </marker>
                <marker id="arrowAmber" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
                  <path d="M 0 1.5 L 8.5 5 L 0 8.5 z" fill="#f59e0b" />
                </marker>
              </defs>

              {/* Background & Subtle Grid */}
              <rect x="0" y="0" width={svgW} height={svgH} fill={bgFill} />
              <rect x="0" y="0" width={svgW} height={svgH} fill="url(#topoGrid)" />

              {/* Column Headers */}
              <text x="32" y="38" fill={textMuted} fontSize="12" fontWeight="700" fontFamily="system-ui, -apple-system, sans-serif">
                01 · 个人与授权访问端 ({people.length})
              </text>
              <text x="392" y="38" fill={textMuted} fontSize="12" fontWeight="700" fontFamily="system-ui, -apple-system, sans-serif">
                02 · 零信任控制中心
              </text>
              <text x="742" y="38" fill={textMuted} fontSize="12" fontWeight="700" fontFamily="system-ui, -apple-system, sans-serif">
                03 · 受管服务器节点群 ({nodes.length})
              </text>
              {hasStorages && showBackupLinks && (
                <text x="1170" y="38" fill={textMuted} fontSize="12" fontWeight="700" fontFamily="system-ui, -apple-system, sans-serif">
                  04 · 对象存储备份池 ({effectiveStorages.length})
                </text>
              )}

              {/* Legend */}
              <g transform="translate(742, 50)">
                <line x1="0" y1="6" x2="18" y2="6" stroke="#10b981" strokeWidth="2" />
                <text x="23" y="10" fill={textMuted} fontSize="10.5" fontFamily="system-ui, sans-serif">个人放行直连</text>
                <line x1="100" y1="6" x2="118" y2="6" stroke="#0ea5e9" strokeWidth="2" />
                <text x="123" y="10" fill={textMuted} fontSize="10.5" fontFamily="system-ui, sans-serif">WSS 控制隧道</text>
                <line x1="205" y1="6" x2="223" y2="6" stroke="#a855f7" strokeWidth="1.8" strokeDasharray="4 3" />
                <text x="228" y="10" fill={textMuted} fontSize="10.5" fontFamily="system-ui, sans-serif">节点间互联</text>
                {hasStorages && showBackupLinks && (
                  <>
                    <line x1="300" y1="6" x2="318" y2="6" stroke="#f59e0b" strokeWidth="2" />
                    <text x="323" y="10" fill={textMuted} fontSize="10.5" fontFamily="system-ui, sans-serif">异地备份上传</text>
                  </>
                )}
              </g>

              {/* Connection Layer 1: Person -> Center (HTTPS / 2FA Auth) */}
              {showUserLinks &&
                personPos.map((p) => {
                  const x1 = p.x + p.w;
                  const y1 = p.y + p.h / 2;
                  const x2 = centerBox.x;
                  const y2 = centerBox.y + centerBox.h / 2;
                  const cx1 = x1 + 65;
                  const cx2 = x2 - 65;
                  const dimmed = hoveredNodeKey && hoveredNodeKey !== p.id && hoveredNodeKey !== 'center';
                  return (
                    <g key={`p2c_${p.id}`} opacity={dimmed ? 0.2 : 0.85}>
                      <path
                        d={`M ${x1} ${y1} C ${cx1} ${y1}, ${cx2} ${y2}, ${x2} ${y2}`}
                        fill="none"
                        stroke="#818cf8"
                        strokeWidth="1.6"
                        strokeDasharray="5 4"
                        markerEnd="url(#arrowIndigo)"
                      />
                    </g>
                  );
                })}

              {/* Connection Layer 2: Center -> Server Nodes (WSS Control Tunnel) */}
              {showNodeLinks &&
                serverPos.map((s) => {
                  const x1 = centerBox.x + centerBox.w;
                  const y1 = centerBox.y + centerBox.h / 2;
                  const x2 = s.x;
                  const y2 = s.y + s.h / 2;
                  const cx1 = x1 + 60;
                  const cx2 = x2 - 60;
                  const isOnline = s.node.status === 'online' || s.node.status === 'warning';
                  const key = `node_${s.node.id}`;
                  const dimmed = hoveredNodeKey && hoveredNodeKey !== key && hoveredNodeKey !== 'center';
                  const midX = (x1 + x2) / 2;
                  const midY = (y1 + y2) / 2 - 6;
                  return (
                    <g key={`c2n_${s.node.id}`} opacity={dimmed ? 0.2 : 0.92}>
                      <path
                        d={`M ${x1} ${y1} C ${cx1} ${y1}, ${cx2} ${y2}, ${x2} ${y2}`}
                        fill="none"
                        stroke={isOnline ? '#0ea5e9' : '#64748b'}
                        strokeWidth={isOnline ? '2.2' : '1.4'}
                        strokeDasharray={isOnline ? undefined : '4 4'}
                        markerEnd={isOnline ? 'url(#arrowCyan)' : undefined}
                      />
                      <rect
                        x={midX - 42}
                        y={midY - 9}
                        width="84"
                        height="16"
                        rx="8"
                        fill={cardBg}
                        stroke={isOnline ? '#0ea5e9' : cardStroke}
                        strokeWidth="0.8"
                      />
                      <text
                        x={midX}
                        y={midY + 2.5}
                        textAnchor="middle"
                        fill={isOnline ? '#0ea5e9' : textMuted}
                        fontSize="9.5"
                        fontFamily="Menlo, Consolas, monospace"
                      >
                        {isOnline ? `WSS ${s.node.rttMs ? `${s.node.rttMs}ms` : '在线'}` : '离线待接入'}
                      </text>
                    </g>
                  );
                })}

              {/* Connection Layer 3: Person -> Target Server Nodes (Direct Authorized Access) */}
              {showUserLinks &&
                personPos.map((p) =>
                  p.targetNodeIds.map((nid) => {
                    const target = serverPos.find((s) => s.node.id === nid);
                    if (!target) return null;
                    const x1 = p.x + p.w;
                    const y1 = p.y + p.h / 2 + 12;
                    const x2 = target.x;
                    const y2 = target.y + target.h / 2 + 12;
                    const bendY = y1 < centerBox.y ? Math.min(y1, y2) - 46 : Math.max(y1, y2) + 46;
                    const key = `node_${target.node.id}`;
                    const dimmed = hoveredNodeKey && hoveredNodeKey !== p.id && hoveredNodeKey !== key;
                    return (
                      <g key={`p2n_${p.id}_${nid}`} opacity={dimmed ? 0.12 : 0.78}>
                        <path
                          d={`M ${x1} ${y1} Q ${(x1 + x2) / 2} ${bendY}, ${x2} ${y2}`}
                          fill="none"
                          stroke="#10b981"
                          strokeWidth="1.8"
                          markerEnd="url(#arrowEmerald)"
                        />
                      </g>
                    );
                  }),
                )}

              {/* Connection Layer 4: Inter-Node Mesh Arcs on Right Edge */}
              {showNodeLinks &&
                interNodeLinks.map((lnk, idx) => {
                  const a = serverPos[lnk.fromIdx];
                  const b = serverPos[lnk.toIdx];
                  const x = a.x + a.w;
                  const y1 = a.y + a.h / 2;
                  const y2 = b.y + b.h / 2;
                  const arcX = x + 36 + (idx % 3) * 16;
                  return (
                    <g key={`n2n_${idx}`} opacity={hoveredNodeKey ? 0.35 : 0.75}>
                      <path
                        d={`M ${x} ${y1} C ${arcX} ${y1}, ${arcX} ${y2}, ${x} ${y2}`}
                        fill="none"
                        stroke={lnk.sameCloud ? '#a855f7' : '#f59e0b'}
                        strokeWidth="1.6"
                        strokeDasharray="4 3"
                      />
                      <text
                        x={arcX + 4}
                        y={(y1 + y2) / 2 + 3}
                        fill={lnk.sameCloud ? '#a855f7' : '#f59e0b'}
                        fontSize="9"
                        fontFamily="system-ui, sans-serif"
                      >
                        {lnk.shortLabel.length > 14 ? lnk.shortLabel.slice(0, 14) + '…' : lnk.shortLabel}
                      </text>
                    </g>
                  );
                })}

              {/* Left Column Cards: Personal / Authorized Clients */}
              {personPos.map((p) => {
                const isHover = hoveredNodeKey === p.id;
                return (
                  <g
                    key={p.id}
                    onMouseEnter={() => setHoveredNodeKey(p.id)}
                    onMouseLeave={() => setHoveredNodeKey(null)}
                    style={{ cursor: 'pointer' }}
                  >
                    <rect
                      x={p.x}
                      y={p.y}
                      width={p.w}
                      height={p.h}
                      rx="12"
                      fill={cardBg}
                      stroke={isHover ? '#10b981' : cardStroke}
                      strokeWidth={isHover ? '2' : '1.2'}
                    />
                    <rect x={p.x} y={p.y + 12} width="4" height={p.h - 24} rx="2" fill="#10b981" />
                    <text x={p.x + 16} y={p.y + 24} fill={textPrimary} fontSize="12.5" fontWeight="700" fontFamily="system-ui, sans-serif">
                      {p.label.length > 16 ? p.label.slice(0, 16) + '…' : p.label}
                    </text>
                    <text x={p.x + 16} y={p.y + 44} fill="#0ea5e9" fontSize="11" fontFamily="Menlo, Consolas, monospace">
                      {p.ips.slice(0, 2).join(', ')}{p.ips.length > 2 ? ` +${p.ips.length - 2}` : ''}
                    </text>
                    <text x={p.x + 16} y={p.y + 63} fill={textMuted} fontSize="10" fontFamily="system-ui, sans-serif">
                      权限：{p.services.slice(0, 3).join(' / ') || '全端口放行'} · 目标 {p.targetNodeIds.length} 台
                    </text>
                  </g>
                );
              })}

              {/* Center Hub Card: AegisOps Control Center */}
              <g
                onMouseEnter={() => setHoveredNodeKey('center')}
                onMouseLeave={() => setHoveredNodeKey(null)}
                style={{ cursor: 'pointer' }}
              >
                <rect
                  x={centerBox.x}
                  y={centerBox.y}
                  width={centerBox.w}
                  height={centerBox.h}
                  rx="16"
                  fill="url(#centerGrad)"
                />
                <rect
                  x={centerBox.x + 2}
                  y={centerBox.y + 2}
                  width={centerBox.w - 4}
                  height={centerBox.h - 4}
                  rx="14"
                  fill={isDark ? '#0B1528' : '#0F172A'}
                  opacity="0.88"
                />
                <text
                  x={centerBox.x + centerBox.w / 2}
                  y={centerBox.y + 34}
                  textAnchor="middle"
                  fill="#38bdf8"
                  fontSize="10.5"
                  fontWeight="700"
                  letterSpacing="1"
                  fontFamily="system-ui, sans-serif"
                >
                  AEGISOPS CENTER
                </text>
                <text
                  x={centerBox.x + centerBox.w / 2}
                  y={centerBox.y + 58}
                  textAnchor="middle"
                  fill="#FFFFFF"
                  fontSize="15"
                  fontWeight="800"
                  fontFamily="system-ui, sans-serif"
                >
                  {siteName}
                </text>
                <text
                  x={centerBox.x + centerBox.w / 2}
                  y={centerBox.y + 82}
                  textAnchor="middle"
                  fill="#CBD5E1"
                  fontSize="11"
                  fontFamily="system-ui, sans-serif"
                >
                  受管节点 {nodes.length} 台 · WSS 在线 {onlineWssCount}
                </text>
                <text
                  x={centerBox.x + centerBox.w / 2}
                  y={centerBox.y + 104}
                  textAnchor="middle"
                  fill="#34d399"
                  fontSize="11"
                  fontWeight="600"
                  fontFamily="system-ui, sans-serif"
                >
                  生效白名单凭据 {activeGrants.length} 条
                </text>
              </g>

              {/* Right Column Cards: Managed Server Nodes */}
              {serverPos.map((s) => {
                const n = s.node;
                const key = `node_${n.id}`;
                const isHover = hoveredNodeKey === key;
                const dotColor = n.status === 'online' ? '#10b981' : n.status === 'warning' ? '#f59e0b' : '#ef4444';
                const fwLabel =
                  n.firewallMode === 'full' ? '全部接管' : n.firewallMode === 'partial' ? '部分接管' : '只读监控';
                const fwColor =
                  n.firewallMode === 'full' ? '#f43f5e' : n.firewallMode === 'partial' ? '#0ea5e9' : '#64748b';
                return (
                  <g
                    key={key}
                    onMouseEnter={() => setHoveredNodeKey(key)}
                    onMouseLeave={() => setHoveredNodeKey(null)}
                    style={{ cursor: 'pointer' }}
                  >
                    <rect
                      x={s.x}
                      y={s.y}
                      width={s.w}
                      height={s.h}
                      rx="12"
                      fill={cardBg}
                      stroke={isHover ? '#0ea5e9' : cardStroke}
                      strokeWidth={isHover ? '2' : '1.2'}
                    />
                    <circle cx={s.x + 18} cy={s.y + 23} r="4.5" fill={dotColor} />
                    <text x={s.x + 30} y={s.y + 27} fill={textPrimary} fontSize="13" fontWeight="700" fontFamily="system-ui, sans-serif">
                      {n.name.length > 13 ? n.name.slice(0, 13) + '…' : n.name}
                    </text>
                    <rect x={s.x + s.w - 68} y={s.y + 12} width="56" height="18" rx="9" fill={fwColor} opacity="0.16" />
                    <text x={s.x + s.w - 40} y={s.y + 24} textAnchor="middle" fill={fwColor} fontSize="9.5" fontWeight="700" fontFamily="system-ui, sans-serif">
                      {fwLabel}
                    </text>
                    <text x={s.x + 16} y={s.y + 49} fill="#0ea5e9" fontSize="11" fontFamily="Menlo, Consolas, monospace">
                      {n.publicIp} · {n.provider}
                    </text>
                    <text x={s.x + 16} y={s.y + 69} fill={textMuted} fontSize="10" fontFamily="Menlo, Consolas, monospace">
                      CPU {n.cpuUsage.toFixed(0)}% · MEM {n.memUsage.toFixed(0)}% · {n.agentVersion || '未接入'}
                    </text>
                  </g>
                );
              })}

              {/* Connection Layer 5: Server Nodes -> Object Storage Backup Pool */}
              {hasStorages &&
                showBackupLinks &&
                backupLinks.map((lnk, idx) => {
                  const s = serverPos[lnk.serverIdx];
                  const st = storagePos[lnk.storageIdx];
                  const x1 = s.x + s.w;
                  const y1 = s.y + s.h / 2;
                  const x2 = st.x;
                  const y2 = st.y + st.h / 2;
                  const cx1 = x1 + 65;
                  const cx2 = x2 - 65;
                  const dimmed =
                    hoveredNodeKey && hoveredNodeKey !== `node_${s.node.id}` && hoveredNodeKey !== st.storage.key;
                  return (
                    <g key={`s2b_${idx}`} opacity={dimmed ? 0.15 : 0.88}>
                      <path
                        d={`M ${x1} ${y1} C ${cx1} ${y1}, ${cx2} ${y2}, ${x2} ${y2}`}
                        fill="none"
                        stroke="#f59e0b"
                        strokeWidth="1.9"
                        markerEnd="url(#arrowAmber)"
                      />
                      <text
                        x={(x1 + x2) / 2}
                        y={(y1 + y2) / 2 - 6}
                        textAnchor="middle"
                        fill="#f59e0b"
                        fontSize="9.5"
                        fontWeight="600"
                        fontFamily="system-ui, sans-serif"
                      >
                        {lnk.label}
                      </text>
                    </g>
                  );
                })}

              {/* 4th Column Cards: Object Storage Backup Pool */}
              {hasStorages &&
                showBackupLinks &&
                storagePos.map((item) => {
                  const st = item.storage;
                  const isHover = hoveredNodeKey === st.key;
                  const badgeColor = st.dangerous ? '#f43f5e' : st.safe ? '#10b981' : '#f59e0b';
                  const badgeText = st.dangerous ? '含删除权限' : st.safe ? '防勒索通过' : '待测试';
                  return (
                    <g
                      key={st.key}
                      onMouseEnter={() => setHoveredNodeKey(st.key)}
                      onMouseLeave={() => setHoveredNodeKey(null)}
                      style={{ cursor: 'pointer' }}
                    >
                      <rect
                        x={item.x}
                        y={item.y}
                        width={item.w}
                        height={item.h}
                        rx="12"
                        fill={cardBg}
                        stroke={isHover ? '#f59e0b' : st.dangerous ? '#f43f5e' : cardStroke}
                        strokeWidth={isHover ? '2' : '1.2'}
                      />
                      <rect x={item.x} y={item.y + 12} width="4" height={item.h - 24} rx="2" fill="#f59e0b" />
                      <text
                        x={item.x + 16}
                        y={item.y + 26}
                        fill={textPrimary}
                        fontSize="12.5"
                        fontWeight="700"
                        fontFamily="system-ui, sans-serif"
                      >
                        {st.name.length > 12 ? st.name.slice(0, 12) + '…' : st.name}
                      </text>
                      <rect
                        x={item.x + item.w - 72}
                        y={item.y + 12}
                        width="60"
                        height="18"
                        rx="9"
                        fill={badgeColor}
                        opacity="0.16"
                      />
                      <text
                        x={item.x + item.w - 42}
                        y={item.y + 24}
                        textAnchor="middle"
                        fill={badgeColor}
                        fontSize="9.5"
                        fontWeight="700"
                        fontFamily="system-ui, sans-serif"
                      >
                        {badgeText}
                      </text>
                      <text
                        x={item.x + 16}
                        y={item.y + 49}
                        fill="#f59e0b"
                        fontSize="10.5"
                        fontFamily="Menlo, Consolas, monospace"
                      >
                        {st.bucket.length > 26 ? st.bucket.slice(0, 26) + '…' : st.bucket}
                      </text>
                      <text
                        x={item.x + 16}
                        y={item.y + 69}
                        fill={textMuted}
                        fontSize="10"
                        fontFamily="system-ui, sans-serif"
                      >
                        对象存储备份池 · {st.provider.toUpperCase()}
                      </text>
                    </g>
                  );
                })}

              {/* Footer Watermark */}
              <text x="32" y={svgH - 18} fill={textMuted} fontSize="10" fontFamily="system-ui, sans-serif">
                {siteName} · 零信任网络通讯拓扑快照 · 导出日期 {dateTag}
              </text>
            </svg>
          </div>
        </div>
      </div>
    </div>
  );
};
