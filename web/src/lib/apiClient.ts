import {
  AccessGrant,
  AlertChannel,
  AlertEvent,
  AuditLog,
  BackupJob,
  CloudProvider,
  ServerNode,
  ServiceProbe,
} from '../types';
import {
  DDoSProfileItem,
  DNSAccountItem,
  DNSChangeItem,
  DNSProviderType,
  DNSRecordItem,
  FailoverDrillPolicy,
  ManagedDomainItem,
} from './dnsEngine';

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

let memoryToken: string | null = null;
let onUnauthorizedHandler: (() => void) | null = null;

export function setAuthToken(token: string | null) {
  memoryToken = token;
  if (token) {
    sessionStorage.setItem('aegis_jwt', token);
  } else {
    sessionStorage.removeItem('aegis_jwt');
  }
}

export function getAuthToken(): string | null {
  if (!memoryToken) {
    memoryToken = sessionStorage.getItem('aegis_jwt');
  }
  return memoryToken;
}

export function setUnauthorizedHandler(fn: () => void) {
  onUnauthorizedHandler = fn;
}

export async function apiFetch<T>(path: string, init: RequestInit = {}): Promise<T> {
  const controller = new AbortController();
  const timeoutMs =
    path.startsWith('/api/tls/acme/') ||
    path.startsWith('/api/system/upgrade/') ||
    path.endsWith('/ssh-install')
      ? 180000
      : path.endsWith('/terminal/exec') || path.endsWith('/nginx-gate')
        ? 45000
        : 15000;
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...(init.headers as Record<string, string> | undefined),
  };
  const tok = getAuthToken();
  if (tok) {
    headers.Authorization = `Bearer ${tok}`;
  }

  try {
    const resp = await fetch(path, { ...init, headers, signal: controller.signal });
    const text = await resp.text();
    let data: unknown = null;
    try {
      data = text ? JSON.parse(text) : null;
    } catch {
      const cleanErr = /^\s*</.test(text)
        ? `服务正在重启或网关暂时不可用 (HTTP ${resp.status})，请稍候自动恢复`
        : text || `HTTP ${resp.status}`;
      data = { error: cleanErr };
    }
    if (!resp.ok) {
      const errCode =
        data && typeof data === 'object' && 'code' in data
          ? String((data as { code: unknown }).code)
          : '';
      const isTotpChallenge = errCode === 'totp_invalid' || errCode === 'totp_required';
      if (resp.status === 401 && !path.startsWith('/api/auth/') && !isTotpChallenge) {
        setAuthToken(null);
        onUnauthorizedHandler?.();
      }
      const errMsg: string =
        data && typeof data === 'object' && 'error' in data
          ? String((data as { error: unknown }).error)
          : `请求失败 (HTTP ${resp.status})`;
      throw new ApiError(resp.status, errMsg);
    }
    return data as T;
  } catch (err) {
    if (err instanceof ApiError) throw err;
    if (err instanceof DOMException && err.name === 'AbortError') {
      throw new ApiError(408, '后端服务响应超时');
    }
    throw new ApiError(0, '无法连接后端中心服务，请检查服务是否已启动');
  } finally {
    clearTimeout(timer);
  }
}

// --- Auth APIs ---

export interface MeResponse {
  user: {
    id: number;
    username: string;
    display_name: string;
    role: string;
    totp_enabled: boolean;
    bound_phone?: string;
    bound_email: string;
    login_otp_channel: 'sms' | 'email';
  };
  client_ip: string;
}

export async function checkBackendHealth(): Promise<boolean> {
  try {
    await apiFetch<{ status: string }>('/api/health');
    return true;
  } catch {
    return false;
  }
}

export async function requestSlideChallenge(): Promise<{ captcha_id: string }> {
  return apiFetch('/api/auth/captcha/slide-challenge', { method: 'POST' });
}

export async function sendLoginOTP(payload: {
  username: string;
  password: string;
  captcha_id: string;
  captcha_code: string;
  totp_code: string;
  channel: 'sms' | 'email';
}): Promise<{
  sent: boolean;
  channel: 'sms' | 'email';
  bootstrap_mode?: boolean;
  bootstrap_otp_hint?: string;
  masked_target: string;
  pre_auth_token: string;
}> {
  return apiFetch('/api/auth/otp/send', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export async function submitFinalLogin(payload: {
  username: string;
  pre_auth_token: string;
  sms_code: string;
}): Promise<{ token: string; user: MeResponse['user']; client_ip: string }> {
  return apiFetch('/api/auth/login', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export async function fetchMe(): Promise<MeResponse> {
  return apiFetch('/api/auth/me');
}

export async function updateOTPChannel(channel: 'sms' | 'email', boundEmail?: string) {
  return apiFetch('/api/auth/otp-channel', {
    method: 'PUT',
    body: JSON.stringify({ channel, bound_email: boundEmail }),
  });
}

// --- Center HTTPS/WSS SSL Certificate Management ---

export interface CenterTLSConfigDTO {
  id: number;
  mode: 'self_signed' | 'upload' | 'acme';
  domains: string;
  dns_account_id: number;
  managed_domain_id: number;
  acme_email: string;
  acme_env: 'staging' | 'production';
  acme_tos_agreed: boolean;
  auto_renew_enabled: boolean;
  renew_before_days: number;
  issuer: string;
  subject: string;
  sans: string;
  fingerprint_sha256: string;
  not_before?: string | null;
  not_after?: string | null;
  issued_status: 'none' | 'issued' | 'failed';
  deploy_status: 'none' | 'applied' | 'rolled_back' | 'failed';
  renew_status: 'idle' | 'running' | 'succeeded' | 'failed';
  last_error: string;
  consecutive_failures: number;
  next_retry_at?: string | null;
  last_issued_at?: string | null;
  last_deployed_at?: string | null;
}

export interface CenterTLSRevisionDTO {
  id: number;
  mode: string;
  domains: string;
  issuer: string;
  fingerprint_sha256: string;
  not_before: string;
  not_after: string;
  active: boolean;
  created_at: string;
}

export interface CenterTLSStatusResponse {
  config: CenterTLSConfigDTO;
  revisions: CenterTLSRevisionDTO[];
  dns_accounts: Array<{
    id: number;
    alias: string;
    provider: string;
    read_only_only: boolean;
    enabled: boolean;
  }>;
  managed_domains: Array<{
    id: number;
    account_id: number;
    domain_name: string;
    provider: string;
  }>;
}

export async function fetchCenterTLSStatus(): Promise<CenterTLSStatusResponse> {
  return apiFetch('/api/tls/status');
}

export async function generateSelfSignedTLS(domains: string[]) {
  return apiFetch<{ config: CenterTLSConfigDTO; revisions: CenterTLSRevisionDTO[] }>('/api/tls/self-signed', {
    method: 'POST',
    body: JSON.stringify({ domains }),
  });
}

export async function uploadCenterTLSPEM(payload: { domains: string[]; cert_pem: string; key_pem: string }) {
  return apiFetch<{ config: CenterTLSConfigDTO; revisions: CenterTLSRevisionDTO[] }>('/api/tls/upload', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export async function issueCenterACMETLS(payload: {
  dns_account_id: number;
  managed_domain_id: number;
  domains: string[];
  acme_email: string;
  acme_env: 'staging' | 'production';
  acme_tos_agreed: boolean;
  auto_renew_enabled: boolean;
  renew_before_days: number;
}) {
  return apiFetch<{ config: CenterTLSConfigDTO; revisions: CenterTLSRevisionDTO[] }>('/api/tls/acme/issue', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export async function renewCenterACMETLS() {
  return apiFetch<{ config: CenterTLSConfigDTO; revisions: CenterTLSRevisionDTO[] }>('/api/tls/acme/renew', {
    method: 'POST',
  });
}

export async function rollbackCenterTLS(revisionId: number) {
  return apiFetch<{ config: CenterTLSConfigDTO; revisions: CenterTLSRevisionDTO[] }>(`/api/tls/rollback/${revisionId}`, {
    method: 'POST',
  });
}

export interface TLSApplicationRecordDTO {
  id: string;
  time: string;
  action: string;
  action_label: string;
  mode: string;
  domains: string;
  issuer: string;
  status: 'success' | 'failed' | 'warning';
  actor: string;
  detail: string;
  fingerprint?: string;
  not_after?: string;
  revision_id?: number;
  active?: boolean;
}

export interface TLSAutoRenewEntryDTO {
  scope: 'center' | 'managed_domain';
  domains: string;
  mode: string;
  issuer: string;
  acme_env?: string;
  not_after: string;
  days_remaining: number | null;
  auto_renew_enabled: boolean;
  renew_before_days: number;
  next_renew_date: string;
  renew_status: string;
  last_renew_attempt_at: string;
  consecutive_failures: number;
  last_error: string;
  can_configure_renew: boolean;
}

export interface TLSRecordsResponse {
  application_records: TLSApplicationRecordDTO[];
  auto_renew_entries: TLSAutoRenewEntryDTO[];
}

export async function fetchCenterTLSRecords(): Promise<TLSRecordsResponse> {
  return apiFetch<TLSRecordsResponse>('/api/tls/records');
}

export async function updateCenterTLSAutoRenew(payload: {
  auto_renew_enabled: boolean;
  renew_before_days: number;
}): Promise<{ ok: boolean; config: CenterTLSConfigDTO }> {
  return apiFetch<{ ok: boolean; config: CenterTLSConfigDTO }>('/api/tls/auto-renew', {
    method: 'PUT',
    body: JSON.stringify(payload),
  });
}

export async function downloadCenterPublicCert(): Promise<string> {
  const token = getAuthToken();
  const resp = await fetch('/api/tls/ca-cert', {
    headers: token ? { Authorization: `Bearer ${token}` } : {},
  });
  if (!resp.ok) {
    throw new ApiError(resp.status, '无法下载中心端公开证书');
  }
  return resp.text();
}

export interface DomainSSLOnboardingStatus {
  should_prompt: boolean;
  configured: boolean;
  dismissed: boolean;
  is_admin: boolean;
  current_host: string;
  has_domain: boolean;
  dns_status: 'unconfigured' | 'unverified' | 'managed_synced';
  has_trusted_ssl: boolean;
  tls_mode: string;
}

export async function fetchDomainSSLOnboardingStatus(): Promise<DomainSSLOnboardingStatus> {
  return apiFetch('/api/onboarding/domain-ssl-status');
}

export async function dismissDomainSSLOnboarding(): Promise<{ dismissed: boolean }> {
  return apiFetch('/api/onboarding/domain-ssl-dismiss', { method: 'POST' });
}

// --- Real TOTP & Password Security (P0.2) ---

export async function prepareTOTP(): Promise<{ already_enabled: boolean; secret?: string; otpauth_uri?: string }> {
  return apiFetch('/api/auth/totp/prepare', { method: 'POST' });
}

export async function sendTOTPVerifyCode(): Promise<{ sent: boolean; channel: string; target: string }> {
  return apiFetch('/api/auth/totp/send-verify-code', { method: 'POST' });
}

export async function enableTOTP(code: string, deliveryCode?: string): Promise<{ status: string; totp_enabled: boolean; recovery_code?: string }> {
  return apiFetch('/api/auth/totp/enable', {
    method: 'POST',
    body: JSON.stringify({ code, delivery_code: deliveryCode || '' }),
  });
}

export async function disableTOTP(payload: { password: string; code?: string; recovery_code?: string }): Promise<{ status: string; totp_enabled: boolean }> {
  return apiFetch('/api/auth/totp/disable', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export async function changeAdminPassword(payload: { old_password: string; new_password: string; totp_code?: string }): Promise<{ changed: boolean; reauth_required: boolean }> {
  return apiFetch('/api/auth/password/change', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export interface NodeDeliveryDTO {
  id: number;
  command_id: string;
  command_type: string;
  policy_version: number;
  grant_id: number;
  node_id: number;
  node_name: string;
  status: string;
  message: string;
  duration_ms: number;
  acked_at?: string | null;
  created_at: string;
}

export async function fetchAccessDeliveries(grantId?: number): Promise<NodeDeliveryDTO[]> {
  const qs = grantId ? `?grant_id=${grantId}` : '';
  return apiFetch(`/api/access/deliveries${qs}`);
}

export async function retryAccessDelivery(deliveryId: number) {
  return apiFetch(`/api/access/deliveries/${deliveryId}/retry`, { method: 'POST' });
}

// --- System Upgrade Panel & Target Node Rolling Upgrade ---

export interface UpgradeOverviewResponse {
  center_version: string;
  public_url: string;
  artifacts: Array<{
    arch: string;
    filename: string;
    available: boolean;
    size_bytes: number;
    sha256: string;
  }>;
  nodes: Array<{
    id: number;
    name: string;
    provider: string;
    public_ip: string;
    os_info: string;
    arch: 'amd64' | 'arm64';
    agent_version: string;
    status: string;
    control_channel: string;
    needs_upgrade: boolean;
  }>;
  tasks: Array<{
    id: number;
    scope: 'center' | 'agent';
    target_version: string;
    target_node_ids: string;
    bundle_filename: string;
    expected_sha256: string;
    status: string;
    message: string;
    created_by: string;
    created_at: string;
  }>;
  deliveries: NodeDeliveryDTO[];
}

export async function fetchUpgradeOverview(): Promise<UpgradeOverviewResponse> {
  return apiFetch('/api/system/upgrade/overview');
}

export async function triggerNodesAgentUpgrade(payload: {
  node_ids: number[];
  target_version?: string;
  expected_sha256_amd64?: string;
  expected_sha256_arm64?: string;
  totp_code?: string;
}) {
  return apiFetch<{
    task: UpgradeOverviewResponse['tasks'][number];
    dispatched: Array<{ node_id: number; node_name: string; arch: string; command_id: string; status: string; queued_over_ws: boolean }>;
  }>('/api/system/upgrade/nodes', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export async function stageCenterUpgradeBundle(formOrJson: FormData | {
  target_version: string;
  bundle_filename: string;
  expected_sha256: string;
  totp_code?: string;
}): Promise<{ task: UpgradeOverviewResponse['tasks'][number]; staged_path: string; upgrade_command: string }> {
  if (formOrJson instanceof FormData) {
    const tok = getAuthToken();
    const resp = await fetch('/api/system/upgrade/center/stage', {
      method: 'POST',
      headers: tok ? { Authorization: `Bearer ${tok}` } : {},
      body: formOrJson,
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      throw new ApiError(resp.status, data?.error || `上传暂存失败 (HTTP ${resp.status})`);
    }
    return data;
  }
  return apiFetch('/api/system/upgrade/center/stage', {
    method: 'POST',
    body: JSON.stringify(formOrJson),
  });
}

export interface NodeMetricPoint {
  recorded_at: string;
  cpu_usage: number;
  mem_usage: number;
  disk_usage: number;
  load_1: number;
  net_in_kbps: number;
  net_out_kbps: number;
}

export type NodeMetricRange = '1h' | '24h' | '7d' | '30d';

export interface AccessFlowDTO {
  source: string;
  source_lon: number;
  source_lat: number;
  domestic: boolean;
  target: string;
  target_node: string;
  ip: string;
  unique_ips: number;
  count: number;
  service: string;
  action: 'allow' | 'deny';
  last_seen_at: string;
}

export async function fetchOverviewAccessFlows(): Promise<AccessFlowDTO[]> {
  return apiFetch<AccessFlowDTO[]>('/api/overview/access-flows');
}

export interface AccessRouteHopDTO {
  id: string;
  role: string;
  label: string;
  sub: string;
  status: 'pass' | 'blocked' | 'target' | 'unreached';
  kind: 'client' | 'router' | 'gateway' | 'firewall' | 'nginx' | 'service';
}

export interface AccessRouteChainDTO {
  method: string;
  protocol: string;
  summary_zh: string;
  compressed: boolean;
  raw_bytes: number;
  comp_bytes: number;
  hops: AccessRouteHopDTO[];
}

export interface AccessLogItemDTO {
  id: number;
  ip: string;
  source: string;
  target: string;
  target_node: string;
  service: string;
  action: 'allow' | 'deny';
  raw_action: string;
  actor: string;
  detail: string;
  access_method: string;
  route_chain?: AccessRouteChainDTO;
  last_seen_at: string;
  from_archive: boolean;
  archive_date?: string;
}

export interface AccessArchiveInfoDTO {
  archive_date: string;
  file_name: string;
  record_count: number;
  raw_bytes: number;
  compressed_bytes: number;
  compression_ratio: number;
  updated_at: string;
}

export interface AccessLogPageResponse {
  items: AccessLogItemDTO[];
  total: number;
  page: number;
  page_size: number;
  total_pages: number;
  decompressed_archives: AccessArchiveInfoDTO[];
}

export interface AccessArchiveSummaryResponse {
  hot_record_count: number;
  hot_days: number;
  archived_record_count: number;
  total_raw_bytes: number;
  total_compressed_bytes: number;
  saved_percent: number;
  archives: AccessArchiveInfoDTO[];
}

export interface CompressAccessArchiveResponse {
  message: string;
  archived_dates: string[];
  archived_records: number;
  raw_bytes: number;
  compressed_bytes: number;
}

export async function fetchOverviewAccessLogs(params: {
  page?: number;
  page_size?: number;
  action?: 'all' | 'allow' | 'deny';
  q?: string;
  date?: string;
  range?: '24h' | '7d' | '30d' | 'all';
}): Promise<AccessLogPageResponse> {
  const qs = new URLSearchParams();
  if (params.page) qs.set('page', String(params.page));
  if (params.page_size) qs.set('page_size', String(params.page_size));
  if (params.action && params.action !== 'all') qs.set('action', params.action);
  if (params.q && params.q.trim()) qs.set('q', params.q.trim());
  if (params.date) qs.set('date', params.date);
  else if (params.range) qs.set('range', params.range);
  return apiFetch<AccessLogPageResponse>(`/api/overview/access-logs?${qs.toString()}`);
}

export async function fetchAccessArchives(): Promise<AccessArchiveSummaryResponse> {
  return apiFetch<AccessArchiveSummaryResponse>('/api/overview/access-archives');
}

export async function compressAccessArchives(beforeDays = 1): Promise<CompressAccessArchiveResponse> {
  return apiFetch<CompressAccessArchiveResponse>('/api/overview/access-archives/compress', {
    method: 'POST',
    body: JSON.stringify({ before_days: beforeDays }),
  });
}

export interface RemoteFSEntryDTO {
  name: string;
  path: string;
  is_dir: boolean;
  is_link: boolean;
  size: number;
  mod_time: string;
}

export interface ListNodeFSResponse {
  ok: boolean;
  path: string;
  channel: 'wss' | 'ssh';
  entries: RemoteFSEntryDTO[];
  need_ssh?: boolean;
  error?: string;
}

export async function listNodeFS(
  nodeId: number,
  payload: {
    path: string;
    show_hidden?: boolean;
    mode?: 'auto' | 'agent' | 'ssh';
    ssh_host?: string;
    ssh_port?: number;
    ssh_user?: string;
    ssh_password?: string;
    ssh_private_key?: string;
    ssh_passphrase?: string;
  },
): Promise<ListNodeFSResponse> {
  return apiFetch<ListNodeFSResponse>(`/api/nodes/${nodeId}/fs/list`, {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export async function fetchNodeMetrics(nodeId: number, range: NodeMetricRange = '1h'): Promise<NodeMetricPoint[]> {
  const rows = await apiFetch<NodeMetricPoint[]>(`/api/nodes/${nodeId}/metrics?range=${encodeURIComponent(range)}`);
  return [...(rows ?? [])].reverse();
}

export async function updateNodeInfo(
  nodeId: number,
  payload: {
    name?: string;
    provider?: string;
    region?: string;
    role_tag?: string;
    public_ip?: string;
    private_ip?: string;
    ssh_port?: number;
  },
) {
  return apiFetch<Record<string, unknown>>(`/api/nodes/${nodeId}`, {
    method: 'PUT',
    body: JSON.stringify(payload),
  });
}

export async function deleteNodeById(nodeId: number) {
  return apiFetch<{ deleted: boolean }>(`/api/nodes/${nodeId}`, {
    method: 'DELETE',
  });
}

export interface SelfHostStatusDTO {
  center_ip: string;
  center_host: string;
  enrolled: boolean;
  node_id: number;
  node_name: string;
  node_online: boolean;
  can_direct_install: boolean;
}

export async function fetchSelfHostStatus(): Promise<SelfHostStatusDTO> {
  return apiFetch<SelfHostStatusDTO>('/api/nodes/self-host');
}

export async function enrollSelfHost(payload?: {
  name?: string;
  provider?: string;
  region?: string;
  ssh_port?: number;
}): Promise<{
  ok: boolean;
  installed: boolean;
  created: boolean;
  node_id: number;
  center_ip: string;
  center_host?: string;
  message?: string;
  error?: string;
  output?: string;
  install_cmd?: string;
  expires_at?: string;
}> {
  return apiFetch('/api/nodes/enroll-self', {
    method: 'POST',
    body: JSON.stringify(payload || {}),
  });
}

export async function sshInstallNodeAgent(
  nodeId: number,
  payload: {
    ssh_host?: string;
    ssh_port?: number;
    ssh_user?: string;
    ssh_password?: string;
    ssh_private_key?: string;
    ssh_passphrase?: string;
  },
): Promise<{ ok: boolean; message?: string; output?: string; error?: string }> {
  return apiFetch(`/api/nodes/${nodeId}/ssh-install`, {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export async function toggleNodeNginxGate(
  nodeId: number,
  payload: { conf_path: string; service: string; enable: boolean },
): Promise<{ ok: boolean; message?: string; error?: string; nginx_sites_json?: string }> {
  return apiFetch(`/api/nodes/${nodeId}/nginx-gate`, {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export async function execNodeTerminal(
  nodeId: number,
  payload: {
    command: string;
    cwd?: string;
    mode?: 'agent' | 'ssh';
    ssh_host?: string;
    ssh_port?: number;
    ssh_user?: string;
    ssh_password?: string;
    ssh_private_key?: string;
    ssh_passphrase?: string;
  },
): Promise<{ ok: boolean; output: string; cwd: string; exit_code: number; channel?: string; error?: string }> {
  return apiFetch(`/api/nodes/${nodeId}/terminal/exec`, {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export async function updateNodeProtectedPorts(
  nodeId: number,
  rules: Array<{ protocol: 'tcp' | 'udp' | 'both'; all_ports?: boolean; ranges?: Array<{ start: number; end: number }> }>,
) {
  return apiFetch<{ node_id: number; protected_ports: unknown[]; policy_version?: number }>(
    `/api/nodes/${nodeId}/protected-ports`,
    {
      method: 'PUT',
      body: JSON.stringify({ rules }),
    },
  );
}

// --- Resource Mappers (Go snake_case -> UI camelCase) ---

export function normalizeCloudProvider(raw: unknown): CloudProvider {
  const s = String(raw ?? '').trim().toLowerCase();
  if (s.includes('腾讯') || s === 'tencent') return '腾讯云';
  if (s.includes('阿里') || s === 'aliyun' || s === 'alibaba') return '阿里云';
  if (s.includes('华为') || s === 'huawei') return '华为云';
  if (s.includes('火山') || s === 'volcengine' || s === 'bytedance') return '火山引擎';
  if (s.includes('百度') || s === 'baidu') return '百度智能云';
  return '其他云';
}

export function mapNode(raw: Record<string, unknown>): ServerNode {
  let services: ServiceProbe[] = [];
  if (typeof raw.services_json === 'string' && raw.services_json) {
    try {
      const parsed = JSON.parse(raw.services_json) as {
        name: string;
        port: number;
        status: 'up' | 'down';
        exposure?: 'public' | 'restricted' | 'internal';
      }[];
      services = parsed
        .filter((s) => s.status === 'up')
        .map((s) => ({
          name: s.name,
          port: s.port,
          status: s.status,
          exposure:
            s.exposure ||
            (s.port === 80 || s.port === 443 ? 'public' : s.port === 22 ? 'restricted' : 'internal'),
        }));
    } catch {
      services = [];
    }
  }
  let nginxSites: ServerNode['nginxSites'] = [];
  if (typeof raw.nginx_sites_json === 'string' && raw.nginx_sites_json) {
    try {
      const parsedSites = JSON.parse(raw.nginx_sites_json) as Array<{
        domain: string;
        conf_path: string;
        enabled: boolean;
        service: string;
      }>;
      if (Array.isArray(parsedSites)) {
        nginxSites = parsedSites.map((s) => ({
          domain: String(s.domain ?? ''),
          confPath: String(s.conf_path ?? ''),
          enabled: Boolean(s.enabled),
          service: String(s.service ?? 'git'),
        }));
      }
    } catch {
      nginxSites = [];
    }
  }
  const uptimeSec = Number(raw.uptime_seconds ?? 0);
  const cpu = Number(raw.cpu_usage ?? 0);
  const mem = Number(raw.mem_usage ?? 0);
  return {
    id: Number(raw.id),
    name: String(raw.name ?? ''),
    hostname: String(raw.hostname ?? ''),
    provider: normalizeCloudProvider(raw.provider),
    region: String(raw.region ?? ''),
    roleTag: String(raw.role_tag ?? ''),
    publicIp: String(raw.public_ip ?? ''),
    privateIp: String(raw.private_ip ?? ''),
    sshPort: Number(raw.ssh_port ?? 22),
    gitSshPort: Number(raw.git_ssh_port ?? 2222),
    firewallMode:
      String(raw.firewall_mode ?? 'monitor') === 'full'
        ? 'full'
        : String(raw.firewall_mode ?? 'monitor') === 'partial'
          ? 'partial'
          : 'monitor',
    firewallOpenPorts: String(raw.firewall_open_ports ?? '80,443'),
    interNodeMesh: Boolean(raw.inter_node_mesh),
    interNodeMeshPorts: String(raw.inter_node_mesh_ports ?? ''),
    protectedPortsJson: String(raw.protected_ports_json ?? ''),
    nginxSites,
    osInfo: String(raw.os_info ?? '等待 Agent 上报'),
    agentVersion: String(raw.agent_version ?? '待接入'),
    status: (raw.status as ServerNode['status']) || 'offline',
    controlChannel: (raw.control_channel as ServerNode['controlChannel']) || 'offline',
    controlConnected: Boolean(raw.control_connected),
    lastMetricAt: raw.last_metric_at ? formatTs(raw.last_metric_at) : undefined,
    lastHeartbeatAt: raw.last_heartbeat_at ? formatTs(raw.last_heartbeat_at) : undefined,
    reconnectCount: Number(raw.reconnect_count ?? 0),
    rttMs: Number(raw.rtt_ms ?? 0),
    cpuCores: Number(raw.cpu_cores ?? 0) || undefined,
    memTotalMb: Number(raw.mem_total_mb ?? 0) || undefined,
    diskTotalGb: Number(raw.disk_total_gb ?? 0) || undefined,
    cpuUsage: cpu,
    memUsage: mem,
    diskUsage: Number(raw.disk_usage ?? 0),
    load1: Number(raw.load_1 ?? 0),
    netInKBps: Number(raw.net_in_kbps ?? 0),
    netOutKBps: Number(raw.net_out_kbps ?? 0),
    uptimeDays: Math.floor(uptimeSec / 86400),
    services,
    cpuHistory: Array(12).fill(cpu),
    memHistory: Array(12).fill(mem),
  };
}

export function mapGrant(raw: Record<string, unknown>): AccessGrant {
  const svcs = String(raw.services ?? '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  const rulesJson = typeof raw.rules_json === 'string' ? raw.rules_json.trim() : '';
  return {
    id: Number(raw.id),
    ownerId: String(raw.user_id ?? '0'),
    ownerLabel: String(raw.owner_label ?? ''),
    grantType: (raw.grant_type as AccessGrant['grantType']) || 'dynamic',
    ipAddress: String(raw.ip_address ?? ''),
    nodeScope: raw.node_ids === '*' ? '全部节点' : `节点 ${String(raw.node_ids ?? '')}`,
    services: svcs.length > 0 ? svcs : rulesJson ? [] : ['ssh'],
    rulesJson: rulesJson || undefined,
    policyVersion: raw.policy_version ? Number(raw.policy_version) : undefined,
    status: (raw.status as AccessGrant['status']) || 'active',
    syncStatus: (raw.sync_status as AccessGrant['syncStatus']) || 'pending',
    expiresAt: raw.expires_at ? String(raw.expires_at) : null,
    createdAt: formatTs(raw.created_at),
    note: String(raw.note ?? ''),
  };
}

export function mapBackupJob(raw: Record<string, unknown>): BackupJob {
  const sizeMB = Number(raw.last_size_bytes ?? 0) / (1024 * 1024);
  return {
    id: Number(raw.id),
    nodeId: Number(raw.node_id ?? 0) || undefined,
    storageId: raw.storage_id != null ? Number(raw.storage_id) : null,
    nodeName: `节点 #${raw.node_id}`,
    provider: '腾讯云',
    name: String(raw.name ?? ''),
    shortName: String(raw.name ?? '').slice(0, 8),
    backupType: raw.backup_type === 'mysql' ? 'MySQL' : '文件/目录',
    target: String(raw.target ?? ''),
    compression: (['tar.gz', 'zip', 'tar.xz', 'none'].includes(String(raw.compression ?? ''))
      ? String(raw.compression)
      : 'tar.gz') as BackupJob['compression'],
    compressionLevel: Number(raw.compression_level ?? 6) || 6,
    excludePatterns: String(raw.exclude_patterns ?? ''),
    cronExpr: String(raw.cron_expr ?? '0 3 * * *'),
    expectedBy: `${String(raw.expected_by_hour ?? 5).padStart(2, '0')}:00`,
    localKeepDays: Number(raw.local_keep_days ?? 2),
    prefix: String(raw.prefix ?? ''),
    sizeDropThreshold: Number(raw.size_drop_threshold ?? 30),
    bucket: String(raw.bucket ?? ''),
    writeOnlyVerified: Boolean(raw.write_only_verified),
    wormEnabled: true,
    lastStatus: (raw.last_status as BackupJob['lastStatus']) || 'healthy',
    lastRunAt: formatTs(raw.last_run_at),
    lastValidPoint: raw.last_run_at ? `${formatTs(raw.last_run_at)} (${sizeMB.toFixed(1)} MB)` : '暂无记录',
    lastSizeMB: Number(sizeMB.toFixed(1)),
    sizeDeltaPct: 0,
    sha256: '已上报中心校验',
    durationSec: 0,
    sizeTrendMB: Array(7).fill(Number(sizeMB.toFixed(1))),
  };
}

export async function fetchBackupStorages(): Promise<import('../types').BackupStorageItem[]> {
  return apiFetch<import('../types').BackupStorageItem[]>('/api/backups/storages');
}

export async function createBackupStorage(payload: {
  name: string;
  provider: string;
  bucket: string;
  endpoint: string;
  region: string;
  prefix: string;
  access_key: string;
  secret_key: string;
}): Promise<import('../types').BackupStorageItem> {
  return apiFetch<import('../types').BackupStorageItem>('/api/backups/storages', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export async function updateBackupStorage(
  id: number,
  payload: {
    name: string;
    provider: string;
    bucket: string;
    endpoint: string;
    region: string;
    prefix: string;
    access_key?: string;
    secret_key?: string;
  },
): Promise<import('../types').BackupStorageItem> {
  return apiFetch<import('../types').BackupStorageItem>(`/api/backups/storages/${id}`, {
    method: 'PUT',
    body: JSON.stringify(payload),
  });
}

export async function deleteBackupStorage(id: number): Promise<{ deleted: boolean }> {
  return apiFetch<{ deleted: boolean }>(`/api/backups/storages/${id}`, { method: 'DELETE' });
}

export async function testBackupStorage(id: number): Promise<import('../types').StorageTestResult> {
  return apiFetch<import('../types').StorageTestResult>(`/api/backups/storages/${id}/test`, { method: 'POST' });
}

export async function testBackupStorageDraft(payload: {
  id?: number;
  bucket: string;
  endpoint: string;
  region: string;
  prefix: string;
  access_key?: string;
  secret_key?: string;
}): Promise<import('../types').StorageTestResult> {
  return apiFetch<import('../types').StorageTestResult>('/api/backups/storages/test', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export async function manualTestBackupStorage(payload: {
  id?: number;
  action: 'upload' | 'read' | 'edit' | 'delete';
  probe_key?: string;
  bucket?: string;
  endpoint?: string;
  region?: string;
  prefix?: string;
  access_key?: string;
  secret_key?: string;
}): Promise<import('../types').StorageManualActionResult> {
  const url = payload.id ? `/api/backups/storages/${payload.id}/test-action` : '/api/backups/storages/test-action';
  return apiFetch<import('../types').StorageManualActionResult>(url, {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export async function createBackupJob(payload: {
  node_id: number;
  storage_id: number;
  name: string;
  backup_type: 'mysql' | 'directory';
  target: string;
  compression?: string;
  compression_level?: number;
  exclude_patterns?: string;
  cron_expr: string;
  expected_by_hour: number;
  local_keep_days: number;
  size_drop_threshold: number;
  prefix?: string;
}): Promise<Record<string, unknown>> {
  return apiFetch<Record<string, unknown>>('/api/backups/jobs', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export async function updateBackupJob(
  id: number,
  payload: {
    node_id: number;
    storage_id?: number;
    name: string;
    backup_type: 'mysql' | 'directory';
    target: string;
    compression?: string;
    compression_level?: number;
    exclude_patterns?: string;
    cron_expr: string;
    expected_by_hour: number;
    local_keep_days: number;
    size_drop_threshold: number;
    prefix?: string;
  },
): Promise<Record<string, unknown>> {
  return apiFetch<Record<string, unknown>>(`/api/backups/jobs/${id}`, {
    method: 'PUT',
    body: JSON.stringify(payload),
  });
}

export async function deleteBackupJob(id: number): Promise<{ deleted: boolean }> {
  return apiFetch<{ deleted: boolean }>(`/api/backups/jobs/${id}`, { method: 'DELETE' });
}

export function mapAlertEvent(raw: Record<string, unknown>): AlertEvent {
  return {
    id: Number(raw.id),
    nodeName: String(raw.node_name ?? ''),
    severity: raw.severity === 'P1' ? 'P1' : 'P2',
    category: (raw.category as AlertEvent['category']) || 'system',
    title: String(raw.title ?? ''),
    detail: String(raw.detail ?? ''),
    status: raw.status === 'resolved' ? 'resolved' : 'firing',
    notifiedBy: String(raw.notified_by ?? '')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean),
    firedAt: formatTs(raw.fired_at),
  };
}

export function mapAlertChannel(raw: Record<string, unknown>): AlertChannel {
  return {
    id: Number(raw.id),
    name: String(raw.name ?? ''),
    type: (raw.type as AlertChannel['type']) || 'wecom',
    severityScope: raw.type === 'tencent_sms' ? 'P1 严重告警' : 'P1 + P2 全部',
    enabled: Boolean(raw.enabled),
    lastTestOk: Boolean(raw.last_test_ok),
    endpointHint: '凭证已加密存储于服务端',
  };
}

export function mapAuditLog(raw: Record<string, unknown>): AuditLog {
  return {
    id: Number(raw.id),
    actor: String(raw.actor ?? ''),
    action: String(raw.action ?? 'system'),
    target: String(raw.target ?? ''),
    clientIp: String(raw.client_ip ?? ''),
    detail: String(raw.detail ?? ''),
    createdAt: formatTs(raw.created_at),
  };
}

export function mapDNSAccount(raw: Record<string, unknown>): DNSAccountItem {
  return {
    id: Number(raw.id),
    alias: String(raw.alias ?? ''),
    provider: (raw.provider as DNSProviderType) || 'aliyun',
    discoveryMode: raw.discovery_mode === 'manual' ? 'manual' : 'auto',
    manualDomains: String(raw.manual_domains ?? ''),
    accessKeyMasked: String(raw.access_key_id ?? '****'),
    readOnlyOnly: raw.read_only_only !== false,
    enabled: Boolean(raw.enabled),
    lastTestOk: Boolean(raw.last_test_ok),
    lastError: String(raw.last_error ?? ''),
    lastSyncAt: formatTs(raw.last_sync_at),
  };
}

export function mapManagedDomain(raw: Record<string, unknown>, records: DNSRecordItem[] = []): ManagedDomainItem {
  const tlsExp = raw.tls_expires_at ? String(raw.tls_expires_at).slice(0, 10) : null;
  const domExp = raw.domain_expires_at ? String(raw.domain_expires_at).slice(0, 10) : null;
  return {
    id: Number(raw.id),
    accountId: Number(raw.account_id),
    accountAlias: `账号 #${raw.account_id}`,
    provider: (raw.provider as DNSProviderType) || 'aliyun',
    domainName: String(raw.domain_name ?? ''),
    syncStatus: (raw.sync_status as ManagedDomainItem['syncStatus']) || 'ok',
    syncError: String(raw.sync_error ?? ''),
    lastSuccessSyncAt: formatTs(raw.last_success_sync_at),
    records,
    manualNodeId: raw.manual_node_id ? Number(raw.manual_node_id) : null,
    tlsStatus: (raw.tls_status as ManagedDomainItem['tlsStatus']) || 'valid',
    tlsIssuer: String(raw.tls_issuer ?? '待探测'),
    tlsExpiresAt: tlsExp,
    tlsDaysLeft: tlsExp ? daysUntil(tlsExp) : null,
    tlsCheckedAt: formatTs(raw.tls_checked_at),
    tlsError: String(raw.tls_error ?? ''),
    registrar: String(raw.registrar ?? '未知'),
    expirySource: (raw.expiry_source as ManagedDomainItem['expirySource']) || 'unknown',
    domainExpiresAt: domExp,
    domainDaysLeft: domExp ? daysUntil(domExp) : null,
    ddosProfileId: raw.ddos_profile_id ? Number(raw.ddos_profile_id) : null,
  };
}

export function mapDNSChange(raw: Record<string, unknown>): DNSChangeItem {
  return {
    id: Number(raw.id),
    accountId: Number(raw.account_id),
    domainName: String(raw.domain_name ?? ''),
    changeType: (raw.change_type as DNSChangeItem['changeType']) || 'modified',
    rr: String(raw.rr ?? ''),
    recordType: String(raw.record_type ?? ''),
    severity: raw.severity === 'P1' ? 'P1' : 'P2',
    diffSummary: String(raw.diff_summary ?? ''),
    acknowledged: Boolean(raw.acknowledged),
    acknowledgedBy: raw.acknowledged_by ? String(raw.acknowledged_by) : undefined,
    detectedAt: formatTs(raw.detected_at),
  };
}

export function mapDDoSProfile(raw: Record<string, unknown>): DDoSProfileItem {
  return {
    id: Number(raw.id),
    name: String(raw.name ?? ''),
    provider: raw.provider === 'tencent_antiddos' ? '腾讯云高防' : raw.provider === 'cloudflare' ? 'Cloudflare' : '其他厂商(手工登记)',
    instanceId: String(raw.instance_id ?? ''),
    accessMode: raw.access_mode === 'transparent' ? '透明防护' : '代理转发',
    expectedTarget: String(raw.expected_target ?? ''),
    originIps: String(raw.origin_ips ?? '')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean),
    backToOriginCidrs: String(raw.back_to_origin_cidrs ?? ''),
    capacityGbps: Number(raw.capacity_gbps ?? 0),
    verifiedByVendor: Boolean(raw.verified_by_vendor),
    emergencyContact: String(raw.emergency_contact ?? ''),
  };
}

export function mapFailoverPolicy(raw: Record<string, unknown>): FailoverDrillPolicy {
  return {
    id: Number(raw.id),
    domainName: `域名 #${raw.domain_id}`,
    rr: String(raw.rr ?? 'www'),
    primaryTarget: String(raw.primary_target ?? ''),
    backupTarget: String(raw.backup_target ?? ''),
    originIps: [],
    failThreshold: Number(raw.fail_threshold ?? 3),
    cooldownSeconds: Number(raw.cooldown_seconds ?? 300),
    ttl: Number(raw.ttl_advisory ?? 60),
    dryRunOnly: raw.dry_run_only !== false,
    blockNakedOriginFallback: raw.block_naked_origin_fallback !== false,
  };
}

function formatTs(v: unknown): string {
  if (!v) return '--';
  const s = String(v);
  if (s.includes('T')) {
    return s.replace('T', ' ').slice(0, 19);
  }
  return s;
}

function daysUntil(dateStr: string): number {
  return Math.floor((new Date(dateStr).getTime() - Date.now()) / 86400000);
}

export interface SiteBrandingDTO {
  site_name: string;
  site_subtitle: string;
  site_badge: string;
  icp_number?: string;
  logo_url: string;
  updated_at?: string;
}

export const DEFAULT_SITE_BRANDING: SiteBrandingDTO = {
  site_name: 'AegisOps',
  site_subtitle: '多云运维 · 零信任门禁',
  site_badge: 'PRO',
  icp_number: '',
  logo_url: '',
};

export async function fetchPublicBranding(): Promise<SiteBrandingDTO> {
  return apiFetch<SiteBrandingDTO>('/api/public/branding');
}

export async function updateSiteBranding(payload: {
  site_name: string;
  site_subtitle: string;
  site_badge: string;
  icp_number?: string;
  logo_url: string;
}): Promise<SiteBrandingDTO> {
  return apiFetch<SiteBrandingDTO>('/api/system/branding', {
    method: 'PUT',
    body: JSON.stringify(payload),
  });
}

// --- Contact Binding, Real SMS Gateway & GitHub Version Check ---

export async function updateAdminContact(payload: {
  current_password: string;
  totp_code?: string;
  bound_phone: string;
  bound_email: string;
}): Promise<{ bound_phone: string; bound_email: string }> {
  return apiFetch('/api/auth/contact', {
    method: 'PUT',
    body: JSON.stringify(payload),
  });
}

export interface SMSGatewayConfigDTO {
  enabled: boolean;
  provider: 'aliyun' | 'tencent' | 'webhook';
  access_key_id: string;
  access_key_id_raw?: string;
  has_secret: boolean;
  sign_name: string;
  template_code: string;
  tencent_app_id: string;
  webhook_url: string;
  updated_at?: string;
}

export async function fetchSMSConfig(): Promise<SMSGatewayConfigDTO> {
  return apiFetch<SMSGatewayConfigDTO>('/api/system/sms');
}

export async function saveSMSConfig(payload: {
  enabled: boolean;
  provider: 'aliyun' | 'tencent' | 'webhook';
  access_key_id: string;
  access_key_secret?: string;
  sign_name: string;
  template_code: string;
  tencent_app_id?: string;
  webhook_url?: string;
}): Promise<{ ok: boolean; enabled: boolean; provider: string; has_secret: boolean }> {
  return apiFetch('/api/system/sms', {
    method: 'PUT',
    body: JSON.stringify(payload),
  });
}

export async function sendTestSMS(payload: {
  phone: string;
  provider?: 'aliyun' | 'tencent' | 'webhook';
  access_key_id?: string;
  access_key_secret?: string;
  sign_name?: string;
  template_code?: string;
  tencent_app_id?: string;
  webhook_url?: string;
}): Promise<{ ok: boolean; message: string }> {
  return apiFetch('/api/system/sms/test', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export interface VersionCheckDTO {
  current_version: string;
  latest_version: string;
  has_update: boolean;
  release_name?: string;
  release_url: string;
  release_notes?: string;
  published_at?: string;
  checked_at?: string;
  check_error?: string;
}

export async function checkLatestVersion(force = false): Promise<VersionCheckDTO> {
  return apiFetch<VersionCheckDTO>(`/api/system/version/check${force ? '?force=1' : ''}`);
}

export interface WGNodeDTO {
  id: number;
  name: string;
  provider: string;
  public_ip: string;
  status: string;
  agent_version: string;
  firewall_mode: string;
  wg_enabled: boolean;
  wg_role: 'direct' | 'hub';
  wg_listen_port: number;
  wg_virtual_ip: string;
  wg_endpoint: string;
  wg_public_key: string;
  wg_status?: 'ready' | 'error' | 'pending' | 'disabled';
  wg_status_msg?: string;
}

export interface WGPeerDTO {
  id: number;
  name: string;
  owner_label: string;
  mode: 'direct' | 'hub';
  hub_node_id: number;
  target_node_ids: string;
  virtual_ip: string;
  public_key: string;
  require_2fa: boolean;
  activated_until?: string | null;
  expires_at?: string | null;
  status: string;
  created_by: string;
  created_at: string;
  is_activated: boolean;
  remaining_seconds: number;
}

export interface WGOverviewDTO {
  nodes: WGNodeDTO[];
  peers: WGPeerDTO[];
  totp_enabled: boolean;
}

export async function fetchWGOverview(): Promise<WGOverviewDTO> {
  return apiFetch<WGOverviewDTO>('/api/wg/overview');
}

export async function updateWGNode(
  nodeId: number,
  payload: {
    wg_enabled: boolean;
    wg_role: 'direct' | 'hub';
    wg_listen_port: number;
    wg_endpoint?: string;
  },
): Promise<{
  node_id: number;
  wg_enabled: boolean;
  wg_role: string;
  wg_listen_port: number;
  wg_virtual_ip: string;
  wg_public_key: string;
  synced_nodes: number;
  total_nodes: number;
}> {
  return apiFetch(`/api/wg/nodes/${nodeId}`, {
    method: 'PUT',
    body: JSON.stringify(payload),
  });
}

export async function createWGPeer(payload: {
  name: string;
  owner_label?: string;
  recipient_email?: string;
  base_url?: string;
  mode: 'direct' | 'hub';
  hub_node_id?: number;
  target_node_ids: string;
  require_2fa: boolean;
  activate_hours: number;
  expires_days: number;
  totp_code?: string;
}): Promise<{
  peer: WGPeerDTO;
  client_config: string;
  filename: string;
  download_url?: string;
  email_sent?: boolean;
  email_error?: string;
  synced_nodes: number;
  total_nodes: number;
}> {
  return apiFetch('/api/wg/peers', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export async function activateWGPeer(
  peerId: number,
  payload: { hours: number; totp_code?: string },
): Promise<{ activated_until: string; synced_nodes: number; total_nodes: number }> {
  return apiFetch(`/api/wg/peers/${peerId}/activate`, {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export async function lockWGPeer(peerId: number): Promise<{ locked: boolean; synced_nodes: number; total_nodes: number }> {
  return apiFetch(`/api/wg/peers/${peerId}/lock`, { method: 'POST' });
}

export async function revokeWGPeer(peerId: number): Promise<{ revoked: boolean; synced_nodes: number; total_nodes: number }> {
  return apiFetch(`/api/wg/peers/${peerId}`, { method: 'DELETE' });
}
