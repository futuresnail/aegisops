import React from 'react';
import { AlertTriangle, Plus, Trash2 } from 'lucide-react';

export interface PortRuleInput {
  protocol: 'both' | 'tcp' | 'udp';
  all_ports: boolean;
  spec: string;
}

export const DEFAULT_FULL_PORT_RULE: PortRuleInput = {
  protocol: 'both',
  all_ports: true,
  spec: '1-65535',
};

export function validatePortSpecClient(spec: string): string | null {
  const s = spec.trim().toLowerCase();
  if (!s) return '端口范围不能为空';
  if (s === '*' || s === 'all' || s === '1-65535') return null;
  const parts = s.split(',');
  if (parts.length > 64) return '单条规则端口段数量不能超过 64';
  for (const raw of parts) {
    const p = raw.trim();
    if (!p) return '端口列表包含空项';
    if (p.includes('-')) {
      const bounds = p.split('-');
      if (bounds.length !== 2) return `无效端口段: ${p}`;
      const a = Number(bounds[0].trim());
      const b = Number(bounds[1].trim());
      if (!Number.isInteger(a) || !Number.isInteger(b) || a < 1 || b > 65535 || a > b) {
        return `端口段越界或反向: ${p}（范围 1-65535）`;
      }
    } else {
      const v = Number(p);
      if (!Number.isInteger(v) || v < 1 || v > 65535) {
        return `无效端口: ${p}（范围 1-65535）`;
      }
    }
  }
  return null;
}

export function isFullPortRule(rules: PortRuleInput[]): boolean {
  return rules.some((r) => r.all_ports || r.spec.trim() === '1-65535' || r.spec.trim() === '*');
}

interface ProtocolPortSelectorProps {
  rules: PortRuleInput[];
  onChange: (next: PortRuleInput[]) => void;
  sourceIpPreview?: string;
  targetNodesPreview?: string;
  expiresPreview?: string;
  confirmFullAccess?: boolean;
  onConfirmFullAccessChange?: (v: boolean) => void;
}

export const ProtocolPortSelector: React.FC<ProtocolPortSelectorProps> = ({
  rules,
  onChange,
  sourceIpPreview,
  targetNodesPreview,
  expiresPreview,
  confirmFullAccess,
  onConfirmFullAccessChange,
}) => {
  const hasFull = isFullPortRule(rules);

  const updateRow = (idx: number, patch: Partial<PortRuleInput>) => {
    const next = rules.map((r, i) => (i === idx ? { ...r, ...patch } : r));
    onChange(next);
  };

  const addRow = () => {
    if (rules.length >= 32) return;
    onChange([...rules, { protocol: 'tcp', all_ports: false, spec: '22,2222' }]);
  };

  const removeRow = (idx: number) => {
    if (rules.length <= 1) return;
    onChange(rules.filter((_, i) => i !== idx));
  };

  return (
    <div className="space-y-2.5 text-xs">
      <div className="flex items-center justify-between">
        <span className="font-medium text-slate-700 dark:text-slate-300">协议与端口范围（每条独立生效，不做笛卡尔积）</span>
        <button
          type="button"
          onClick={addRow}
          className="inline-flex items-center gap-1 rounded-md border border-sky-500/35 bg-sky-500/10 px-2 py-1 text-[11px] font-medium text-sky-700 hover:bg-sky-500/20 dark:text-cyan-300"
        >
          <Plus className="h-3 w-3" />
          添加组合
        </button>
      </div>

      <div className="space-y-2">
        {rules.map((r, idx) => {
          const specErr = r.all_ports ? null : validatePortSpecClient(r.spec);
          return (
            <div key={idx} className="rounded-lg border border-slate-200 bg-slate-50/80 p-2.5 dark:border-slate-800 dark:bg-slate-900/60">
              <div className="flex flex-wrap items-center gap-2">
                <select
                  value={r.protocol}
                  onChange={(e) => updateRow(idx, { protocol: e.target.value as PortRuleInput['protocol'] })}
                  className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-white"
                >
                  <option value="both">全部协议 (TCP + UDP)</option>
                  <option value="tcp">仅 TCP</option>
                  <option value="udp">仅 UDP</option>
                </select>

                <label className="inline-flex items-center gap-1.5 text-slate-700 dark:text-slate-300">
                  <input
                    type="checkbox"
                    checked={r.all_ports}
                    onChange={(e) =>
                      updateRow(idx, {
                        all_ports: e.target.checked,
                        spec: e.target.checked ? '1-65535' : '22,2222',
                      })
                    }
                  />
                  全部端口 (1–65535)
                </label>

                {!r.all_ports && (
                  <input
                    value={r.spec}
                    onChange={(e) => updateRow(idx, { spec: e.target.value })}
                    placeholder="如 22,2222,8000-8099"
                    className="min-w-[140px] flex-1 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-950 dark:text-white"
                  />
                )}

                {rules.length > 1 && (
                  <button
                    type="button"
                    onClick={() => removeRow(idx)}
                    aria-label="删除此规则"
                    className="rounded p-1 text-slate-400 hover:bg-rose-500/10 hover:text-rose-600"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </button>
                )}
              </div>
              {specErr && <p className="mt-1 text-[11px] text-rose-600 dark:text-rose-400">{specErr}</p>}
            </div>
          );
        })}
      </div>

      {/* Preview Box */}
      {(sourceIpPreview || targetNodesPreview || expiresPreview) && (
        <div className="rounded-lg border border-slate-200 bg-white/70 p-2.5 text-[11px] text-slate-600 dark:border-slate-800 dark:bg-slate-950/60 dark:text-slate-300">
          <div className="font-semibold text-slate-800 dark:text-slate-200">授权生效预览</div>
          <div className="mt-1 grid grid-cols-1 gap-1 sm:grid-cols-2">
            {sourceIpPreview && <div>来源 IP：<span className="font-mono font-semibold">{sourceIpPreview}</span></div>}
            {targetNodesPreview && <div>目标节点：<span className="font-mono">{targetNodesPreview}</span></div>}
            {expiresPreview && <div>有效期：<span className="font-mono">{expiresPreview}</span></div>}
            <div>
              实际范围：
              <span className="font-mono">
                {rules.map((r) => `${r.protocol.toUpperCase()} ${r.all_ports ? '1-65535' : r.spec}`).join(' ; ')}
              </span>
            </div>
          </div>
        </div>
      )}

      {hasFull && (
        <div className="rounded-lg border border-amber-500/35 bg-amber-500/10 p-2.5 text-[11px] leading-relaxed text-amber-800 dark:text-amber-200">
          <div className="flex items-start gap-1.5">
            <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
            <span>
              <strong>全端口放行说明：</strong>仅针对当前授权来源 IP、选定节点、有效期内且在策略允许范围内生效；绝不向公网开放，不自动启用防火墙，不影响官网 80/443 公网直通，亦不绕过共享 443 的 Git/Jenkins 应用鉴权。
            </span>
          </div>
          {onConfirmFullAccessChange && (
            <label className="mt-2 flex items-center gap-1.5 font-medium">
              <input
                type="checkbox"
                checked={Boolean(confirmFullAccess)}
                onChange={(e) => onConfirmFullAccessChange(e.target.checked)}
              />
              我已核对来源 IP、目标节点与范围，确认下发全端口授权
            </label>
          )}
        </div>
      )}
    </div>
  );
};
