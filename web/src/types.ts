export type NavKey = 'overview' | 'nodes' | 'domains' | 'access' | 'backups' | 'alerts' | 'audit' | 'settings';
export type ThemeMode = 'dark' | 'light';

export interface ServiceProbe {
  name: string;
  port: number;
  status: 'up' | 'down';
  exposure: 'public' | 'restricted' | 'internal';
}

export interface NginxSiteItem {
  domain: string;
  confPath: string;
  enabled: boolean;
  service: string;
}

export type CloudProvider = '腾讯云' | '阿里云' | '华为云' | '火山引擎' | '百度智能云' | '其他云';

export interface ServerNode {
  id: number;
  sortOrder?: number;
  name: string;
  hostname?: string;
  provider: CloudProvider;
  region: string;
  roleTag: string;
  publicIp: string;
  privateIp: string;
  sshPort: number;
  gitSshPort: number;
  firewallMode?: 'monitor' | 'partial' | 'full';
  firewallOpenPorts?: string;
  interNodeMesh?: boolean;
  interNodeMeshPorts?: string;
  protectedPortsJson?: string;
  nginxSites?: NginxSiteItem[];
  osInfo: string;
  agentVersion: string;
  status: 'online' | 'warning' | 'offline' | 'pending';
  controlChannel?: 'ws' | 'https_poll' | 'offline';
  controlConnected?: boolean;
  lastMetricAt?: string;
  lastHeartbeatAt?: string;
  reconnectCount?: number;
  rttMs?: number;
  cpuCores?: number;
  memTotalMb?: number;
  diskTotalGb?: number;
  cpuUsage: number;
  memUsage: number;
  diskUsage: number;
  load1: number;
  netInKBps: number;
  netOutKBps: number;
  uptimeDays: number;
  services: ServiceProbe[];
  cpuHistory: number[];
  memHistory: number[];
}

export interface ProtectedApp {
  id: string;
  label: string;
  domain?: string;
  port?: number;
  builtin?: boolean;
}

export interface AccessGrant {
  id: number;
  ownerId: string;
  ownerLabel: string;
  grantType: 'dynamic' | 'manual_dynamic' | 'fixed_jenkins' | 'fixed_custom' | 'emergency' | 'invite';
  ipAddress: string;
  nodeScope: string;
  services: string[];
  rulesJson?: string;
  policyVersion?: number;
  status: 'active' | 'revoked' | 'expired';
  syncStatus: 'synced' | 'applied' | 'partial_applied' | 'queued' | 'offline' | 'monitor_only' | 'partial_failed' | 'unsupported' | 'timeout' | 'pending' | 'partial';
  expiresAt: string | null;
  createdAt: string;
  note: string;
}

export interface AccessInvite {
  id: number;
  code: string;
  inviteType?: 'one_time' | 'long_term';
  inviteeName: string;
  inviteeEmail?: string;
  emailSent?: boolean;
  passcode: string;
  totpEnabled?: boolean;
  redeemCount?: number;
  nodeScope: string;
  services: string[];
  grantHours: number;
  linkExpiresAt: string;
  status: 'pending' | 'used' | 'revoked';
  usedByIp?: string;
  createdAt: string;
}

export interface BackupStorageItem {
  id: number;
  name: string;
  provider: string;
  bucket: string;
  endpoint: string;
  region: string;
  prefix: string;
  access_key_masked?: string;
  last_test_status: 'untested' | 'ok_safe' | 'ok_dangerous' | 'failed';
  last_test_message?: string;
  write_only_verified: boolean;
  can_delete: boolean;
  can_overwrite: boolean;
  last_tested_at?: string | null;
}

export interface StorageTestResult {
  ok: boolean;
  status: 'ok_safe' | 'ok_dangerous' | 'failed';
  can_write: boolean;
  can_read: boolean;
  can_overwrite: boolean;
  can_delete: boolean;
  write_only_verified: boolean;
  dangerous_warning?: string;
  message: string;
  probe_key?: string;
  duration_ms: number;
}

export interface StorageManualActionResult {
  action: 'upload' | 'read' | 'edit' | 'delete';
  ok: boolean;
  safe_blocked: boolean;
  dangerous: boolean;
  http_status: number;
  probe_key: string;
  content?: string;
  message: string;
  duration_ms: number;
}

export interface BackupJob {
  id: number;
  nodeId?: number;
  storageId?: number | null;
  nodeName: string;
  provider: CloudProvider;
  name: string;
  shortName: string;
  backupType: 'MySQL' | '文件/目录';
  target: string;
  compression?: 'tar.gz' | 'zip' | 'tar.xz' | 'none';
  compressionLevel?: number;
  excludePatterns?: string;
  cronExpr: string;
  expectedBy: string;
  localKeepDays?: number;
  prefix?: string;
  sizeDropThreshold?: number;
  bucket: string;
  writeOnlyVerified: boolean;
  wormEnabled: boolean;
  lastStatus: 'healthy' | 'size_anomaly' | 'failed' | 'overdue';
  lastRunAt: string;
  lastValidPoint: string;
  lastSizeMB: number;
  sizeDeltaPct: number;
  sha256: string;
  durationSec: number;
  sizeTrendMB: number[];
}

export interface AlertChannel {
  id: number;
  name: string;
  type: 'wecom' | 'dingtalk' | 'feishu' | 'smtp' | 'tencent_sms';
  severityScope: 'P1 严重告警' | 'P1 + P2 全部';
  enabled: boolean;
  lastTestOk: boolean;
  endpointHint: string;
}

export interface AlertEvent {
  id: number;
  nodeName: string;
  severity: 'P1' | 'P2';
  category: 'security' | 'backup' | 'resource' | 'system';
  title: string;
  detail: string;
  status: 'firing' | 'resolved';
  notifiedBy: string[];
  firedAt: string;
}

export interface AuditLog {
  id: number;
  actor: string;
  action: string; // Supports all backend actions safely with fallback
  target: string;
  clientIp: string;
  detail: string;
  createdAt: string;
}
