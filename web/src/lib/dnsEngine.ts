export type DNSProviderType = 'aliyun' | 'dnspod' | 'cloudflare';

export interface DNSAccountItem {
  id: number;
  alias: string;
  provider: DNSProviderType;
  discoveryMode: 'auto' | 'manual';
  manualDomains: string;
  accessKeyMasked: string;
  readOnlyOnly: boolean; // true = read-only safe baseline; false = controlled read-write
  enabled: boolean;
  lastTestOk: boolean;
  lastError?: string;
  lastSyncAt: string;
}

export interface DNSRecordItem {
  id: string;
  rr: string;
  type: 'A' | 'AAAA' | 'CNAME' | 'MX' | 'TXT' | 'NS';
  value: string;
  line: string;
  ttl: number;
  enabled: boolean;
  proxied: boolean;
  remark?: string;
}

export interface ManagedDomainItem {
  id: number;
  accountId: number;
  accountAlias: string;
  provider: DNSProviderType;
  domainName: string;
  syncStatus: 'ok' | 'stale' | 'unauthorized' | 'rate_limited';
  syncError?: string;
  lastSuccessSyncAt: string;
  records: DNSRecordItem[];
  // Ticket 30
  manualNodeId?: number | null;
  // Ticket 32
  tlsStatus: 'valid' | 'expiring' | 'expired' | 'chain_error' | 'timeout' | 'blocked_private_ip';
  tlsIssuer: string;
  tlsExpiresAt: string | null;
  tlsDaysLeft: number | null;
  tlsCheckedAt: string;
  tlsError?: string;
  // Ticket 33
  registrar: string;
  expirySource: 'rdap' | 'registrar_api' | 'manual' | 'unknown';
  domainExpiresAt: string | null;
  domainDaysLeft: number | null;
  // Ticket 34 & 24-26
  ddosProfileId?: number | null;
}

export interface DNSChangeItem {
  id: number;
  accountId: number;
  domainName: string;
  changeType: 'added' | 'deleted' | 'modified';
  rr: string;
  recordType: string;
  severity: 'P1' | 'P2';
  diffSummary: string;
  acknowledged: boolean;
  acknowledgedBy?: string;
  detectedAt: string;
}

export interface DDoSProfileItem {
  id: number;
  name: string;
  provider: '腾讯云高防' | 'Cloudflare' | '其他厂商(手工登记)';
  instanceId: string;
  accessMode: '代理转发' | '透明防护';
  expectedTarget: string;
  originIps: string[];
  backToOriginCidrs: string;
  capacityGbps: number;
  verifiedByVendor: boolean;
  emergencyContact: string;
}

export interface FailoverDrillPolicy {
  id: number;
  domainName: string;
  rr: string;
  primaryTarget: string;
  backupTarget: string;
  originIps: string[];
  failThreshold: number;
  cooldownSeconds: number;
  ttl: number;
  dryRunOnly: boolean;
  blockNakedOriginFallback: boolean;
}

export function redactTxtValue(type: string, value: string): string {
  if (type.toUpperCase() !== 'TXT') return value;
  const v = value.trim();
  if (v.length <= 10) return '[TXT-REDACTED]';
  return `${v.slice(0, 6)}...[REDACTED]...${v.slice(-4)}`;
}

export function isBlockedPrivateOrMetadataIp(ip: string): boolean {
  const s = ip.trim();
  if (s === '::1' || s.startsWith('fc') || s.startsWith('fd') || s.startsWith('fe80:')) return true;
  const parts = s.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return true;
  const [a, b] = parts;
  if (a === 127 || a === 10 || a === 0) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 169 && b === 254) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  return false;
}

export function correlateDomainRecords(
  domainName: string,
  records: DNSRecordItem[],
  nodes: { id: number; name: string; publicIp: string; privateIp: string }[],
  manualNodeId?: number | null,
) {
  if (manualNodeId) {
    const found = nodes.find((n) => n.id === manualNodeId);
    if (found) {
      return {
        status: 'manual_override' as const,
        matchedNodes: [found],
        basis: `人工纠正关联至 ${found.name}（仅资产映射，不自动变更 SSH/访问权限）`,
        needsConfirm: false,
      };
    }
  }

  const ipMap = new Map<string, typeof nodes>();
  for (const n of nodes) {
    for (const ip of [n.publicIp, n.privateIp]) {
      if (!ip) continue;
      ipMap.set(ip, [...(ipMap.get(ip) ?? []), n]);
    }
  }

  const cnameMap = new Map<string, string>();
  let hasProxied = false;
  for (const r of records) {
    if (!r.enabled) continue;
    if (r.proxied) hasProxied = true;
    if (r.type === 'CNAME') {
      const fqdn = r.rr === '@' ? domainName.toLowerCase() : `${r.rr.toLowerCase()}.${domainName.toLowerCase()}`;
      cnameMap.set(fqdn, r.value.toLowerCase().replace(/\.$/, ''));
    }
  }

  // Detect CNAME cycle
  for (const [start, first] of cnameMap.entries()) {
    const seen = new Set<string>([start]);
    let cur = first;
    for (let i = 0; i < 10; i++) {
      if (seen.has(cur)) {
        return {
          status: 'cname_cycle' as const,
          matchedNodes: [],
          basis: `检测到 CNAME 循环解析：${start} -> ${cur}`,
          needsConfirm: true,
        };
      }
      seen.add(cur);
      const next = cnameMap.get(cur);
      if (!next) break;
      cur = next;
    }
  }

  const matched: typeof nodes = [];
  const seenIds = new Set<number>();
  let sharedIp = false;
  for (const r of records) {
    if (!r.enabled || (r.type !== 'A' && r.type !== 'AAAA')) continue;
    const hits = ipMap.get(r.value.trim()) ?? [];
    if (hits.length > 1) sharedIp = true;
    for (const h of hits) {
      if (!seenIds.has(h.id)) {
        seenIds.add(h.id);
        matched.push(h);
      }
    }
  }

  if (hasProxied && matched.length === 0) {
    return {
      status: 'proxied' as const,
      matchedNodes: [],
      basis: 'Cloudflare/CDN 橙云代理隐藏源站 IP，需人工核对源站归属',
      needsConfirm: true,
    };
  }
  if (sharedIp) {
    return {
      status: 'shared_ip' as const,
      matchedNodes: matched,
      basis: `多台主机共享同一 IP (${matched.map((m) => m.name).join(', ')})，请人工确认`,
      needsConfirm: true,
    };
  }
  if (matched.length > 1) {
    return {
      status: 'multi_target' as const,
      matchedNodes: matched,
      basis: `多目标解析命中 ${matched.map((m) => m.name).join(', ')}`,
      needsConfirm: true,
    };
  }
  if (matched.length === 1) {
    return {
      status: 'matched' as const,
      matchedNodes: matched,
      basis: `A/AAAA 记录精确命中 ${matched[0].name} (${matched[0].publicIp})`,
      needsConfirm: false,
    };
  }
  return {
    status: 'unmatched' as const,
    matchedNodes: [],
    basis: '未匹配到已纳管主机（可能指向高防/外部托管），支持手工纠正',
    needsConfirm: true,
  };
}

export function diffDnsSnapshots(
  prev: DNSRecordItem[],
  curr: DNSRecordItem[],
  isBaseline: boolean,
  currentComplete: boolean,
) {
  if (isBaseline || !currentComplete) return [];
  const prevMap = new Map(prev.map((r) => [r.id, r]));
  const currMap = new Map(curr.map((r) => [r.id, r]));
  const criticalRRs = new Set(['@', 'www', 'git', 'jenkins', 'api', 'ops', '*']);
  const sev = (rr: string, type: string): 'P1' | 'P2' =>
    ['A', 'AAAA', 'CNAME', 'NS'].includes(type.toUpperCase()) && criticalRRs.has(rr.toLowerCase()) ? 'P1' : 'P2';

  const diffs: { changeType: 'added' | 'deleted' | 'modified'; rr: string; recordType: string; severity: 'P1' | 'P2'; diffSummary: string }[] = [];

  for (const [id, c] of currMap.entries()) {
    const p = prevMap.get(id);
    if (!p) {
      diffs.push({
        changeType: 'added',
        rr: c.rr,
        recordType: c.type,
        severity: sev(c.rr, c.type),
        diffSummary: `新增 ${c.rr} ${c.type} -> ${redactTxtValue(c.type, c.value)} (TTL=${c.ttl})`,
      });
      continue;
    }
    const changes: string[] = [];
    if (p.value !== c.value) changes.push(`值 ${redactTxtValue(p.type, p.value)} -> ${redactTxtValue(c.type, c.value)}`);
    if (p.line !== c.line) changes.push(`线路 ${p.line} -> ${c.line}`);
    if (p.ttl !== c.ttl) changes.push(`TTL ${p.ttl} -> ${c.ttl}`);
    if (p.proxied !== c.proxied) changes.push(`代理 ${p.proxied} -> ${c.proxied}`);
    if (p.enabled !== c.enabled) changes.push(`启停 ${p.enabled} -> ${c.enabled}`);
    if (changes.length > 0) {
      diffs.push({
        changeType: 'modified',
        rr: c.rr,
        recordType: c.type,
        severity: sev(c.rr, c.type),
        diffSummary: `变更 ${c.rr} ${c.type}：${changes.join('；')}`,
      });
    }
  }
  for (const [id, p] of prevMap.entries()) {
    if (!currMap.has(id)) {
      diffs.push({
        changeType: 'deleted',
        rr: p.rr,
        recordType: p.type,
        severity: sev(p.rr, p.type),
        diffSummary: `删除 ${p.rr} ${p.type}（原值 ${redactTxtValue(p.type, p.value)}）`,
      });
    }
  }
  return diffs;
}

export function checkDDoSAlignment(records: DNSRecordItem[], profile?: DDoSProfileItem | null) {
  if (!profile) {
    return { state: 'unconfigured' as const, findings: ['未配置高防实例关联'] };
  }
  const origins = new Set(profile.originIps.map((x) => x.trim().toLowerCase()));
  const expected = profile.expectedTarget.trim().toLowerCase().replace(/\.$/, '');

  const findings: string[] = [];
  let directOrigin = false;
  let missingIPv6 = false;
  let unknownProxy = false;
  let matched = false;

  for (const r of records) {
    if (!r.enabled) continue;
    const val = r.value.trim().toLowerCase().replace(/\.$/, '');
    if (r.type === 'A') {
      if (origins.has(val) && !r.proxied) {
        directOrigin = true;
        findings.push(`疑似直连源站：${r.rr} A -> ${r.value} 未经过高防 ${profile.expectedTarget}`);
      } else if (val === expected) {
        matched = true;
      } else if (r.proxied) {
        unknownProxy = true;
        findings.push(`存在代理路径 ${r.rr} (${r.value})，请核对与预期高防是否一致`);
      }
    } else if (r.type === 'AAAA') {
      if (origins.has(val) || val !== expected) {
        missingIPv6 = true;
        findings.push(`遗漏 IPv6 防护：${r.rr} AAAA -> ${r.value} 可能绕过 IPv4 高防`);
      }
    } else if (r.type === 'CNAME') {
      if (val === expected) {
        matched = true;
      } else if (val.includes('cdn') || val.includes('cloudflare')) {
        unknownProxy = true;
        findings.push(`未知代理路径：${r.rr} CNAME -> ${r.value}`);
      }
    }
  }

  if (directOrigin) return { state: 'direct_origin_suspected' as const, findings };
  if (missingIPv6) return { state: 'missing_ipv6_protection' as const, findings };
  if (unknownProxy && !matched) return { state: 'unknown_proxy_path' as const, findings };
  if (matched) return { state: 'protected' as const, findings: [`已按预期接入高防 ${profile.expectedTarget}`] };
  return { state: 'unknown_proxy_path' as const, findings: [`未发现指向预期高防 ${profile.expectedTarget} 的记录`] };
}

export function evaluateFailoverDrill(input: {
  rr: string;
  primaryTarget: string;
  backupTarget: string;
  originIps: string[];
  failThreshold: number;
  consecutiveFailures: number;
  cooldownSeconds: number;
  secondsSinceLastSwitch: number;
  ttl: number;
  probes: { region: string; healthy: boolean }[];
  dryRunOnly: boolean;
  blockNakedOriginFallback: boolean;
}) {
  const failedProbes = input.probes.filter((p) => !p.healthy).length;
  const diffPreview = `${input.rr}: ${input.primaryTarget} -> ${input.backupTarget} (TTL=${input.ttl}s)`;
  const rollbackPlan = `一键回滚变更前快照：恢复 ${input.rr} -> ${input.primaryTarget}`;
  const ttlAdvisory =
    input.ttl > 120
      ? `当前 TTL=${input.ttl}s 偏高，切换生效可能延迟 ${Math.round(input.ttl / 60)} 分钟，建议演练前降至 60s`
      : `当前 TTL=${input.ttl}s，适合快速收敛`;

  if (input.blockNakedOriginFallback && input.originIps.includes(input.backupTarget.trim())) {
    return {
      allowed: false,
      mode: 'blocked' as const,
      reason: `安全拦截：禁止自动或演练回退到裸源站 IP (${input.backupTarget})`,
      diffPreview,
      rollbackPlan,
      ttlAdvisory,
    };
  }
  if (input.probes.length < 2 || failedProbes * 2 <= input.probes.length) {
    return {
      allowed: false,
      mode: 'blocked' as const,
      reason: `未达到多点故障法定人数（失败 ${failedProbes}/${input.probes.length}），疑似单点误报`,
      diffPreview,
      rollbackPlan,
      ttlAdvisory,
    };
  }
  if (input.consecutiveFailures < input.failThreshold) {
    return {
      allowed: false,
      mode: 'blocked' as const,
      reason: `连续失败 ${input.consecutiveFailures} 次未达阈值 ${input.failThreshold}，防抖拦截`,
      diffPreview,
      rollbackPlan,
      ttlAdvisory,
    };
  }
  if (input.secondsSinceLastSwitch < input.cooldownSeconds) {
    return {
      allowed: false,
      mode: 'blocked' as const,
      reason: `处于冷却期（剩余 ${input.cooldownSeconds - input.secondsSinceLastSwitch}s），禁止频繁切换`,
      diffPreview,
      rollbackPlan,
      ttlAdvisory,
    };
  }
  return {
    allowed: true,
    mode: 'dry_run' as const,
    reason: '只读演练通过：已生成变更前快照、差异预览与回滚方案（严格只读，未改动任何真实 DNS）',
    diffPreview,
    rollbackPlan,
    ttlAdvisory,
  };
}
