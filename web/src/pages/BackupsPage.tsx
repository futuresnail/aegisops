import React, { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Cloud,
  DatabaseBackup,
  Edit3,
  FolderTree,
  History,
  Lock,
  Play,
  Plus,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  X,
} from 'lucide-react';
import type { EChartsCoreOption } from 'echarts/core';
import { EChartBox } from '../components/EChartBox';
import { RemoteFilePickerModal } from '../components/RemoteFilePickerModal';
import {
  createBackupJob,
  createBackupStorage,
  deleteBackupJob,
  deleteBackupStorage,
  fetchBackupStorages,
  manualTestBackupStorage,
  testBackupStorage,
  testBackupStorageDraft,
  updateBackupJob,
  updateBackupStorage,
} from '../lib/apiClient';
import { BackupJob, BackupStorageItem, ServerNode, StorageManualActionResult, StorageTestResult, ThemeMode } from '../types';

interface BackupsPageProps {
  theme: ThemeMode;
  jobs: BackupJob[];
  nodes?: ServerNode[];
  isLiveMode?: boolean;
  onTriggerBackup: (id: number) => void;
  onRefreshJobs?: () => Promise<void> | void;
}

const STORAGE_PROVIDERS: Array<{ value: string; label: string; endpointHint: string; regionHint: string }> = [
  {
    value: 'tencent_cos',
    label: '腾讯云 COS',
    endpointHint: 'https://<bucket>-<appid>.cos.ap-beijing.myqcloud.com',
    regionHint: 'ap-beijing',
  },
  {
    value: 'aliyun_oss',
    label: '阿里云 OSS',
    endpointHint: 'https://<bucket>.oss-cn-beijing.aliyuncs.com',
    regionHint: 'cn-beijing',
  },
  {
    value: 'huawei_obs',
    label: '华为云 OBS',
    endpointHint: 'https://<bucket>.obs.cn-north-4.myhuaweicloud.com',
    regionHint: 'cn-north-4',
  },
  {
    value: 'qiniu_kodo',
    label: '七牛云 Kodo (S3)',
    endpointHint: 'https://s3-cn-east-1.qiniucs.com',
    regionHint: 'cn-east-1',
  },
  {
    value: 'cloudflare_r2',
    label: 'Cloudflare R2',
    endpointHint: 'https://<account_id>.r2.cloudflarestorage.com',
    regionHint: 'auto',
  },
  {
    value: 'aws_s3',
    label: 'AWS S3',
    endpointHint: 'https://<bucket>.s3.ap-southeast-1.amazonaws.com',
    regionHint: 'ap-southeast-1',
  },
  {
    value: 'minio',
    label: '自建 MinIO / 兼容 S3',
    endpointHint: 'https://s3.example.com:9000',
    regionHint: 'us-east-1',
  },
];

function providerLabel(val: string): string {
  return STORAGE_PROVIDERS.find((p) => p.value === val)?.label || val || '兼容 S3';
}

export const BackupsPage: React.FC<BackupsPageProps> = ({
  theme,
  jobs,
  nodes = [],
  isLiveMode = false,
  onTriggerBackup,
  onRefreshJobs,
}) => {
  const [runningIds, setRunningIds] = useState<number[]>([]);
  const [showPolicy, setShowPolicy] = useState(false);
  const [showStoragePool, setShowStoragePool] = useState(false);
  const isDark = theme === 'dark';

  // Object Storage Pool state
  const [storages, setStorages] = useState<BackupStorageItem[]>([]);
  const [loadingStorages, setLoadingStorages] = useState(false);
  const [testingStorageId, setTestingStorageId] = useState<number | null>(null);
  const [storageTestMap, setStorageTestMap] = useState<Record<number, StorageTestResult>>({});
  const [manualOpenStorageId, setManualOpenStorageId] = useState<number | null>(null);
  const [manualBusyKey, setManualBusyKey] = useState<string | null>(null);
  const [manualResultsMap, setManualResultsMap] = useState<
    Record<string, Partial<Record<'upload' | 'read' | 'edit' | 'delete', StorageManualActionResult>>>
  >({});
  const [modalManualOpen, setModalManualOpen] = useState(false);
  const [bannerError, setBannerError] = useState('');

  // Storage Modal state
  const [storageModalOpen, setStorageModalOpen] = useState(false);
  const [editingStorage, setEditingStorage] = useState<BackupStorageItem | null>(null);
  const [stName, setStName] = useState('');
  const [stProvider, setStProvider] = useState('tencent_cos');
  const [stBucket, setStBucket] = useState('');
  const [stEndpoint, setStEndpoint] = useState('');
  const [stRegion, setStRegion] = useState('ap-beijing');
  const [stPrefix, setStPrefix] = useState('');
  const [stAK, setStAK] = useState('');
  const [stSK, setStSK] = useState('');
  const [stSaving, setStSaving] = useState(false);
  const [stTesting, setStTesting] = useState(false);
  const [stModalTestResult, setStModalTestResult] = useState<StorageTestResult | null>(null);
  const [stModalError, setStModalError] = useState('');

  // Backup Job Modal state
  const [jobModalOpen, setJobModalOpen] = useState(false);
  const [editingJob, setEditingJob] = useState<BackupJob | null>(null);
  const [jobName, setJobName] = useState('');
  const [jobNodeId, setJobNodeId] = useState<number>(0);
  const [jobStorageId, setJobStorageId] = useState<number>(0);
  const [jobType, setJobType] = useState<'mysql' | 'directory'>('mysql');
  const [jobTarget, setJobTarget] = useState('');
  const [jobCompression, setJobCompression] = useState<'tar.gz' | 'zip' | 'tar.xz' | 'none'>('tar.gz');
  const [jobCompressionLevel, setJobCompressionLevel] = useState<number>(6);
  const [jobExcludePatterns, setJobExcludePatterns] = useState('');
  const [jobCron, setJobCron] = useState('0 3 * * *');
  const [jobExpectedHour, setJobExpectedHour] = useState(5);
  const [jobLocalKeepDays, setJobLocalKeepDays] = useState(2);
  const [jobSizeDropPct, setJobSizeDropPct] = useState(30);
  const [jobPrefix, setJobPrefix] = useState('');
  const [jobSaving, setJobSaving] = useState(false);
  const [jobModalError, setJobModalError] = useState('');
  const [fsPickerOpen, setFsPickerOpen] = useState(false);

  const loadStorages = async () => {
    if (!isLiveMode) return;
    setLoadingStorages(true);
    try {
      const list = await fetchBackupStorages();
      setStorages(list);
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : '加载对象存储列表失败');
    } finally {
      setLoadingStorages(false);
    }
  };

  useEffect(() => {
    void loadStorages();
  }, [isLiveMode]);

  const openCreateStorageModal = () => {
    setEditingStorage(null);
    setStName('');
    setStProvider('tencent_cos');
    setStBucket('');
    setStEndpoint('');
    setStRegion('ap-beijing');
    setStPrefix('');
    setStAK('');
    setStSK('');
    setStModalTestResult(null);
    setModalManualOpen(false);
    setStModalError('');
    setStorageModalOpen(true);
  };

  const openEditStorageModal = (st: BackupStorageItem) => {
    setEditingStorage(st);
    setStName(st.name);
    setStProvider(st.provider || 'tencent_cos');
    setStBucket(st.bucket);
    setStEndpoint(st.endpoint);
    setStRegion(st.region || '');
    setStPrefix(st.prefix || '');
    setStAK('');
    setStSK('');
    setStModalTestResult(null);
    setModalManualOpen(false);
    setStModalError('');
    setStorageModalOpen(true);
  };

  const runManualAction = async (
    scopeKey: string,
    action: 'upload' | 'read' | 'edit' | 'delete',
    opts: {
      id?: number;
      bucket?: string;
      endpoint?: string;
      region?: string;
      prefix?: string;
      access_key?: string;
      secret_key?: string;
    },
  ) => {
    const busyId = `${scopeKey}:${action}`;
    setManualBusyKey(busyId);
    setBannerError('');
    setStModalError('');
    try {
      const res = await manualTestBackupStorage({
        ...opts,
        action,
      });
      setManualResultsMap((prev) => ({
        ...prev,
        [scopeKey]: {
          ...(prev[scopeKey] || {}),
          [action]: res,
        },
      }));
    } catch (err) {
      const msg = err instanceof Error ? err.message : '手动测试请求失败';
      if (scopeKey === 'modal') setStModalError(msg);
      else setBannerError(msg);
    } finally {
      setManualBusyKey(null);
    }
  };

  const handleTestDraftInModal = async () => {
    if (!stBucket.trim() || !stEndpoint.trim()) {
      setStModalError('请先填写 Bucket 与 Endpoint');
      return;
    }
    if (!editingStorage && (!stAK.trim() || !stSK.trim())) {
      setStModalError('请先填写 AccessKey 与 SecretKey');
      return;
    }
    setStTesting(true);
    setStModalError('');
    setStModalTestResult(null);
    try {
      const res = await testBackupStorageDraft({
        id: editingStorage?.id,
        bucket: stBucket.trim(),
        endpoint: stEndpoint.trim(),
        region: stRegion.trim(),
        prefix: stPrefix.trim(),
        access_key: stAK.trim() || undefined,
        secret_key: stSK.trim() || undefined,
      });
      setStModalTestResult(res);
      if (editingStorage?.id) {
        await loadStorages();
      }
    } catch (err) {
      setStModalError(err instanceof Error ? err.message : '连通性测试请求失败');
    } finally {
      setStTesting(false);
    }
  };

  const handleSaveStorage = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!stName.trim() || !stBucket.trim() || !stEndpoint.trim()) {
      setStModalError('请填写存储名称、Bucket 与 Endpoint');
      return;
    }
    if (!editingStorage && (!stAK.trim() || !stSK.trim())) {
      setStModalError('新建对象存储必须填写 AccessKey 与 SecretKey');
      return;
    }
    setStSaving(true);
    setStModalError('');
    try {
      if (editingStorage) {
        await updateBackupStorage(editingStorage.id, {
          name: stName.trim(),
          provider: stProvider,
          bucket: stBucket.trim(),
          endpoint: stEndpoint.trim(),
          region: stRegion.trim(),
          prefix: stPrefix.trim(),
          access_key: stAK.trim() || undefined,
          secret_key: stSK.trim() || undefined,
        });
      } else {
        await createBackupStorage({
          name: stName.trim(),
          provider: stProvider,
          bucket: stBucket.trim(),
          endpoint: stEndpoint.trim(),
          region: stRegion.trim(),
          prefix: stPrefix.trim(),
          access_key: stAK.trim(),
          secret_key: stSK.trim(),
        });
      }
      setStorageModalOpen(false);
      await loadStorages();
    } catch (err) {
      setStModalError(err instanceof Error ? err.message : '保存对象存储失败');
    } finally {
      setStSaving(false);
    }
  };

  const handleTestSavedStorage = async (st: BackupStorageItem) => {
    setTestingStorageId(st.id);
    setBannerError('');
    try {
      const res = await testBackupStorage(st.id);
      setStorageTestMap((prev) => ({ ...prev, [st.id]: res }));
      await loadStorages();
      await onRefreshJobs?.();
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : '测试连通性失败');
    } finally {
      setTestingStorageId(null);
    }
  };

  const handleDeleteStorage = async (st: BackupStorageItem) => {
    if (!window.confirm(`确定删除对象存储「${st.name}」吗？`)) return;
    setBannerError('');
    try {
      await deleteBackupStorage(st.id);
      await loadStorages();
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : '删除对象存储失败');
    }
  };

  const openCreateJobModal = () => {
    setEditingJob(null);
    setJobName('');
    setJobNodeId(nodes[0]?.id ?? 0);
    setJobStorageId(storages[0]?.id ?? 0);
    setJobType('mysql');
    setJobTarget('');
    setJobCompression('tar.gz');
    setJobCompressionLevel(6);
    setJobExcludePatterns('');
    setJobCron('0 3 * * *');
    setJobExpectedHour(5);
    setJobLocalKeepDays(2);
    setJobSizeDropPct(30);
    setJobPrefix('');
    setJobModalError('');
    setJobModalOpen(true);
  };

  const openEditJobModal = (job: BackupJob) => {
    setEditingJob(job);
    setJobName(job.name);
    setJobNodeId(job.nodeId || nodes[0]?.id || 0);
    setJobStorageId(job.storageId || storages[0]?.id || 0);
    setJobType(job.backupType === 'MySQL' ? 'mysql' : 'directory');
    setJobTarget(job.target);
    setJobCompression(job.compression || 'tar.gz');
    setJobCompressionLevel(job.compressionLevel || 6);
    setJobExcludePatterns(job.excludePatterns || '');
    setJobCron(job.cronExpr || '0 3 * * *');
    setJobExpectedHour(parseInt((job.expectedBy || '05:00').split(':')[0], 10) || 5);
    setJobLocalKeepDays(job.localKeepDays ?? 2);
    setJobSizeDropPct(job.sizeDropThreshold ?? 30);
    setJobPrefix(job.prefix || '');
    setJobModalError('');
    setJobModalOpen(true);
  };

  const handleSaveJob = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!jobName.trim() || !jobTarget.trim() || !jobNodeId) {
      setJobModalError('请完整填写任务名称、目标服务器与备份目标');
      return;
    }
    if (!jobStorageId) {
      setJobModalError('请先在上方添加一个对象存储桶，并在此处选择绑定');
      return;
    }
    setJobSaving(true);
    setJobModalError('');
    try {
      const payload = {
        node_id: jobNodeId,
        storage_id: jobStorageId,
        name: jobName.trim(),
        backup_type: jobType,
        target: jobTarget.trim(),
        compression: jobCompression,
        compression_level: jobCompressionLevel,
        exclude_patterns: jobExcludePatterns.trim(),
        cron_expr: jobCron.trim() || '0 3 * * *',
        expected_by_hour: jobExpectedHour,
        local_keep_days: jobLocalKeepDays,
        size_drop_threshold: jobSizeDropPct,
        prefix: jobPrefix.trim() || undefined,
      };
      if (editingJob) {
        await updateBackupJob(editingJob.id, payload);
      } else {
        await createBackupJob(payload);
      }
      setJobModalOpen(false);
      await onRefreshJobs?.();
    } catch (err) {
      setJobModalError(err instanceof Error ? err.message : '保存备份任务失败');
    } finally {
      setJobSaving(false);
    }
  };

  const handleDeleteJob = async (job: BackupJob) => {
    if (!window.confirm(`确定删除备份任务「${job.name}」吗？`)) return;
    setBannerError('');
    try {
      await deleteBackupJob(job.id);
      await onRefreshJobs?.();
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : '删除备份任务失败');
    }
  };

  // Always sort anomaly/failed jobs to the top for immediate SRE attention
  const sortedJobs = useMemo(
    () =>
      [...jobs].sort((a, b) => {
        const aBad = a.lastStatus !== 'healthy' ? 0 : 1;
        const bBad = b.lastStatus !== 'healthy' ? 0 : 1;
        return aBad - bBad;
      }),
    [jobs],
  );

  const nodeNameById = useMemo(() => {
    const m = new Map<number, string>();
    for (const n of nodes) m.set(n.id, n.name);
    return m;
  }, [nodes]);

  const handleTrigger = (id: number) => {
    if (runningIds.includes(id)) return;
    setRunningIds((prev) => [...prev, id]);
    setTimeout(() => {
      onTriggerBackup(id);
      setRunningIds((prev) => prev.filter((x) => x !== id));
    }, 900);
  };

  const days = ['Day-6', 'Day-5', 'Day-4', 'Day-3', 'Day-2', '昨日', '今日'];
  const trendOption: EChartsCoreOption = {
    backgroundColor: 'transparent',
    tooltip: {
      trigger: 'axis',
      backgroundColor: isDark ? '#0F172A' : '#FFFFFF',
      borderColor: isDark ? '#334155' : '#CBD5E1',
      textStyle: { color: isDark ? '#F1F5F9' : '#0F172A', fontSize: 12 },
    },
    legend: {
      type: 'scroll',
      top: 0,
      left: 0,
      right: 0,
      textStyle: { color: '#64748B', fontSize: 11 },
      itemWidth: 10,
      itemHeight: 8,
    },
    grid: { left: 48, right: 12, top: 38, bottom: 24 },
    xAxis: {
      type: 'category',
      data: days,
      axisLine: { lineStyle: { color: isDark ? '#1E293B' : '#E2E8F0' } },
      axisLabel: { color: '#64748B', fontSize: 11 },
    },
    yAxis: {
      type: 'value',
      splitLine: { lineStyle: { color: isDark ? '#1E293B' : '#E2E8F0', type: 'dashed' } },
      axisLabel: { color: '#64748B', fontSize: 11, formatter: '{value}M' },
    },
    series: sortedJobs.map((job) => {
      const color =
        job.lastStatus !== 'healthy'
          ? '#F43F5E'
          : job.id % 3 === 1
            ? '#0EA5E9'
            : job.id % 3 === 2
              ? '#6366F1'
              : '#10B981';
      return {
        name: job.shortName,
        type: 'line',
        smooth: true,
        lineStyle: { width: job.lastStatus !== 'healthy' ? 3 : 2, color },
        itemStyle: { color },
        data: job.sizeTrendMB,
      };
    }),
  };

  const healthyCount = jobs.filter((j) => j.lastStatus === 'healthy').length;
  const anomalyCount = jobs.length - healthyCount;
  const totalSizeGB = (jobs.reduce((s, j) => s + j.lastSizeMB, 0) / 1024).toFixed(2);
  const dangerousStorageCount = storages.filter((s) => s.can_delete).length;
  const activeProviderMeta = STORAGE_PROVIDERS.find((p) => p.value === stProvider) || STORAGE_PROVIDERS[0];
  const selectedJobStorage = storages.find((s) => s.id === jobStorageId);

  return (
    <div className="space-y-5">
      {/* Executive Backup Health Summary Row */}
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-3 md:gap-4">
        <div className="ops-card rounded-[10px] p-4 md:p-5">
          <div className="text-xs font-medium text-slate-500 dark:text-slate-400">今日备份健康率</div>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="text-2xl font-bold text-slate-900 dark:text-white tabular-nums md:text-3xl">
              {healthyCount}/{jobs.length}
            </span>
            <span className={`text-xs font-medium ${anomalyCount > 0 ? 'text-rose-600 dark:text-rose-400' : 'text-emerald-600 dark:text-emerald-400'}`}>
              {jobs.length === 0 ? '尚未配置任务' : anomalyCount > 0 ? `${anomalyCount} 项异常需核查` : '全部通过校验'}
            </span>
          </div>
        </div>
        <div className="ops-card rounded-[10px] p-4 md:p-5">
          <div className="text-xs font-medium text-slate-500 dark:text-slate-400">最近单次全量归档</div>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="text-2xl font-bold text-slate-900 dark:text-white tabular-nums md:text-3xl">
              {totalSizeGB} GB
            </span>
            <span className="text-xs text-slate-500 dark:text-slate-400">SHA256 完整校验</span>
          </div>
        </div>
        <div className="ops-card rounded-[10px] p-4 md:p-5">
          <div className="text-xs font-medium text-slate-500 dark:text-slate-400">对象存储防勒索基线</div>
          <div className="mt-2 flex items-center gap-2">
            {dangerousStorageCount > 0 ? (
              <span className="inline-flex items-center gap-1.5 rounded-full bg-rose-500/15 px-2.5 py-1 text-xs font-semibold text-rose-700 dark:text-rose-300">
                <ShieldAlert className="h-3.5 w-3.5" />
                {dangerousStorageCount} 个存储桶含删除高危权限
              </span>
            ) : (
              <span className="inline-flex items-center gap-1.5 rounded-full bg-emerald-500/15 px-2.5 py-1 text-xs font-semibold text-emerald-700 dark:text-emerald-300">
                <ShieldCheck className="h-3.5 w-3.5" />
                已配 {storages.length} 个存储桶 · 建议仅授予读写并开启 WORM
              </span>
            )}
          </div>
        </div>
      </div>

      {bannerError && (
        <div className="flex items-center justify-between rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-2.5 text-xs text-rose-700 dark:text-rose-300">
          <span>{bannerError}</span>
          <button type="button" onClick={() => setBannerError('')} className="ml-2 opacity-70 hover:opacity-100">
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      )}

      {/* 0. Collapsible Object Storage Pool (Multi-Bucket + Anti-Ransomware Permission Audit) */}
      <section className="ops-card rounded-[10px] p-4 md:p-5">
        <div className={`flex flex-wrap items-center justify-between gap-2 ${showStoragePool ? 'border-b border-slate-200 pb-3 dark:border-slate-800' : ''}`}>
          <button
            type="button"
            onClick={() => setShowStoragePool((v) => !v)}
            className="flex min-w-0 flex-1 items-center gap-2 text-left"
          >
            <Cloud className="h-4 w-4 shrink-0 text-sky-600 dark:text-cyan-400" />
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2">
                <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
                  对象存储池（支持配置多个云厂商存储桶）
                </h3>
                <span className="rounded-full bg-slate-100 px-2 py-0.5 font-mono text-[10.5px] font-medium text-slate-600 dark:bg-slate-800 dark:text-slate-300">
                  {storages.length} 个存储桶
                </span>
                {dangerousStorageCount > 0 ? (
                  <span className="inline-flex items-center gap-1 rounded-full bg-rose-500/15 px-2 py-0.5 text-[10px] font-semibold text-rose-700 dark:text-rose-300">
                    <ShieldAlert className="h-3 w-3" />
                    {dangerousStorageCount} 个含删除权限
                  </span>
                ) : storages.length > 0 ? (
                  <span className="inline-flex items-center gap-1 rounded-full bg-emerald-500/15 px-2 py-0.5 text-[10px] font-semibold text-emerald-700 dark:text-emerald-300">
                    <ShieldCheck className="h-3 w-3" />
                    防勒索基线正常
                  </span>
                ) : null}
              </div>
              {showStoragePool && (
                <p className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
                  支持腾讯云 COS、阿里云 OSS、华为云 OBS、七牛云、Cloudflare R2、AWS S3 与自建 MinIO；测试连通性时将自动审计是否误授予删除权限。
                </p>
              )}
            </div>
          </button>
          <div className="flex shrink-0 items-center gap-2">
            {showStoragePool && (
              <button
                type="button"
                disabled={loadingStorages || !isLiveMode}
                onClick={() => void loadStorages()}
                className="inline-flex items-center gap-1 rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs text-slate-600 hover:bg-slate-100 disabled:opacity-50 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
              >
                <RefreshCw className={`h-3.5 w-3.5 ${loadingStorages ? 'animate-spin' : ''}`} />
                刷新
              </button>
            )}
            <button
              type="button"
              disabled={!isLiveMode}
              onClick={() => {
                setShowStoragePool(true);
                openCreateStorageModal();
              }}
              className="btn-primary inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-semibold disabled:opacity-50"
            >
              <Plus className="h-3.5 w-3.5" />
              添加对象存储
            </button>
            <button
              type="button"
              onClick={() => setShowStoragePool((v) => !v)}
              title={showStoragePool ? '收起对象存储池' : '展开对象存储池'}
              className="inline-flex items-center gap-1 rounded-lg border border-slate-300 px-2 py-1.5 text-xs text-slate-600 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
            >
              {showStoragePool ? <ChevronUp className="h-3.5 w-3.5" /> : <ChevronDown className="h-3.5 w-3.5" />}
              {showStoragePool ? '收起' : '展开'}
            </button>
          </div>
        </div>

        {showStoragePool && (storages.length === 0 ? (
          <div className="mt-4 rounded-lg border border-dashed border-slate-300 py-6 text-center text-xs text-slate-500 dark:border-slate-700 dark:text-slate-400">
            暂未配置对象存储桶。请先点击右上角「添加对象存储」，再创建备份任务并下拉绑定。
          </div>
        ) : (
          <div className="mt-4 grid grid-cols-1 gap-3 lg:grid-cols-2">
            {storages.map((st) => {
              const liveTest = storageTestMap[st.id];
              const isDangerous = liveTest
                ? liveTest.status === 'ok_dangerous'
                : st.can_delete;
              const isSafe = liveTest
                ? liveTest.status === 'ok_safe'
                : (st.last_test_status === 'ok_safe' || (st.last_test_status === 'ok_dangerous' && !st.can_delete)) && !st.can_delete;
              const isFailed = liveTest ? liveTest.status === 'failed' : st.last_test_status === 'failed';
              return (
                <div
                  key={st.id}
                  className={`rounded-lg border p-3.5 text-xs ${
                    isDangerous
                      ? 'border-rose-500/50 bg-rose-50/40 dark:border-rose-500/40 dark:bg-rose-950/20'
                      : 'border-slate-200 bg-slate-50/70 dark:border-slate-800 dark:bg-slate-900/50'
                  }`}
                >
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="font-semibold text-slate-900 dark:text-white">{st.name}</span>
                        <span className="rounded bg-sky-500/10 px-1.5 py-0.5 text-[10px] font-medium text-sky-700 dark:text-cyan-300">
                          {providerLabel(st.provider)}
                        </span>
                        {isSafe && (
                          <span className="inline-flex items-center gap-1 rounded-full bg-emerald-500/15 px-2 py-0.5 text-[10px] font-semibold text-emerald-700 dark:text-emerald-300">
                            <ShieldCheck className="h-3 w-3" />
                            防勒索校验通过
                          </span>
                        )}
                        {isDangerous && (
                          <span className="inline-flex items-center gap-1 rounded-full bg-rose-500/15 px-2 py-0.5 text-[10px] font-semibold text-rose-700 dark:text-rose-300">
                            <ShieldAlert className="h-3 w-3" />
                            高危：含删除权限
                          </span>
                        )}
                        {isFailed && (
                          <span className="inline-flex items-center gap-1 rounded-full bg-amber-500/15 px-2 py-0.5 text-[10px] font-semibold text-amber-700 dark:text-amber-300">
                            <AlertTriangle className="h-3 w-3" />
                            连通失败
                          </span>
                        )}
                      </div>
                      <div className="mt-1 truncate font-mono text-[11px] text-slate-500 dark:text-slate-400">
                        Bucket: {st.bucket} · {st.endpoint}
                      </div>
                      <div className="mt-0.5 font-mono text-[10px] text-slate-400 dark:text-slate-500">
                        Region: {st.region || '默认'} · 目录规则: {'<服务器IP>'}{st.prefix ? `/${st.prefix}` : ''} · AK: {st.access_key_masked || '已加密'}
                      </div>
                    </div>
                    <div className="flex shrink-0 items-center gap-1.5">
                      <button
                        type="button"
                        disabled={testingStorageId === st.id}
                        onClick={() => void handleTestSavedStorage(st)}
                        className="rounded-md border border-sky-500/40 bg-sky-500/10 px-2 py-1 text-[11px] font-semibold text-sky-700 hover:bg-sky-500/20 disabled:opacity-50 dark:text-cyan-300"
                      >
                        {testingStorageId === st.id ? '检测中...' : '测试连通'}
                      </button>
                      <button
                        type="button"
                        onClick={() => setManualOpenStorageId((cur) => (cur === st.id ? null : st.id))}
                        className={`rounded-md border px-2 py-1 text-[11px] font-semibold transition ${
                          manualOpenStorageId === st.id
                            ? 'border-violet-500/50 bg-violet-500/15 text-violet-700 dark:text-violet-300'
                            : 'border-slate-300 bg-white text-slate-600 hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300 dark:hover:bg-slate-800'
                        }`}
                      >
                        手动测试
                      </button>
                      <button
                        type="button"
                        onClick={() => openEditStorageModal(st)}
                        title="编辑对象存储"
                        className="rounded-md border border-slate-300 p-1 text-slate-500 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-400 dark:hover:bg-slate-800"
                      >
                        <Edit3 className="h-3.5 w-3.5" />
                      </button>
                      <button
                        type="button"
                        onClick={() => void handleDeleteStorage(st)}
                        title="删除对象存储"
                        className="rounded-md border border-rose-500/30 p-1 text-rose-500 hover:bg-rose-500/10"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  </div>

                  {manualOpenStorageId === st.id && (
                    <ManualProbePanel
                      scopeKey={`st-${st.id}`}
                      probePath={`${st.prefix ? `${st.prefix.replace(/^\/+|\/+$/g, '')}/` : ''}aegisops-manual-test.txt`}
                      busyKey={manualBusyKey}
                      results={manualResultsMap[`st-${st.id}`] || {}}
                      onRun={(action) => void runManualAction(`st-${st.id}`, action, { id: st.id })}
                    />
                  )}

                  {isDangerous && (
                    <div className="mt-2.5 flex items-start gap-2 rounded-lg border border-rose-500/50 bg-rose-500/15 px-3 py-2 text-[11px] leading-relaxed text-rose-700 dark:text-rose-200">
                      <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-rose-600 dark:text-rose-400" />
                      <div>
                        <div className="font-semibold">
                          高危安全警告：检测到当前密钥具备「删除文件 (DeleteObject)」权限！
                        </div>
                        <p className="mt-0.5 opacity-90">
                          备份密钥仅需上传/读取权限，请在云厂商 RAM/CAM 策略中收回 DeleteObject 等删除权限，改由对象存储端配置生命周期自动清理与合规保留（WORM 锁定）规则。
                        </p>
                      </div>
                    </div>
                  )}

                  {!isDangerous && (liveTest?.message || st.last_test_message) && (
                    <div
                      className={`mt-2 rounded-md px-2.5 py-1.5 text-[11px] ${
                        isSafe
                          ? 'bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                          : 'bg-amber-500/10 text-amber-700 dark:text-amber-300'
                      }`}
                    >
                      {liveTest?.message || st.last_test_message}
                    </div>
                  )}

                  {!isDangerous && isSafe && (st.can_overwrite || liveTest?.can_overwrite) && (
                    <div className="mt-2 flex items-start gap-2 rounded-lg border border-amber-500/45 bg-amber-500/10 px-3 py-2 text-[11px] leading-relaxed text-amber-800 dark:text-amber-200">
                      <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-600 dark:text-amber-400" />
                      <span>
                        <strong>版本控制提醒：</strong>当前允许覆盖编辑同名文件，请确认已在对象存储桶开启<strong>「文件版本控制」</strong>，这样即使文件被覆盖编辑，在一定周期内仍可找回历史版本。
                      </span>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        ))}
      </section>

      {/* 1. Backup Job Header + Cards (Anomalies pinned first!) */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <DatabaseBackup className="h-4 w-4 text-sky-600 dark:text-cyan-400" />
          <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
            定时备份任务（{jobs.length} 个）
          </h3>
        </div>
        <button
          type="button"
          disabled={!isLiveMode}
          onClick={openCreateJobModal}
          className="btn-primary inline-flex items-center gap-1.5 rounded-lg px-3.5 py-1.5 text-xs font-semibold disabled:opacity-50"
        >
          <Plus className="h-3.5 w-3.5" />
          新建备份任务
        </button>
      </div>

      {sortedJobs.length === 0 ? (
        <div className="ops-card rounded-[10px] py-10 text-center text-xs text-slate-500 dark:text-slate-400">
          暂无定时备份任务。配置好对象存储桶后，点击右上角「新建备份任务」即可自动定时备份 MySQL 或指定目录。
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          {sortedJobs.map((job) => {
            const isHealthy = job.lastStatus === 'healthy';
            const running = runningIds.includes(job.id);
            const displayNodeName = (job.nodeId && nodeNameById.get(job.nodeId)) || job.nodeName;
            return (
              <div
                key={job.id}
                className={`ops-card rounded-[10px] p-4 md:p-5 ${
                  !isHealthy ? 'border-l-4 border-l-rose-500 ring-1 ring-rose-500/30' : ''
                }`}
              >
                <div className="flex items-start justify-between gap-3">
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <DatabaseBackup className={`h-4 w-4 shrink-0 ${isHealthy ? 'text-sky-500 dark:text-cyan-400' : 'text-rose-500'}`} />
                      <h3 className="text-sm font-semibold text-slate-900 dark:text-white">{job.name}</h3>
                      <span
                        className={`inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[11px] font-medium ${
                          isHealthy
                            ? 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300'
                            : 'bg-rose-500/15 text-rose-700 dark:text-rose-300'
                        }`}
                      >
                        {isHealthy ? <CheckCircle2 className="h-3 w-3" /> : <AlertTriangle className="h-3 w-3" />}
                        {isHealthy ? '健康' : job.lastStatus === 'size_anomaly' ? '体积异常下降' : '待执行 / 需核查'}
                      </span>
                    </div>
                    <p className="mt-1 break-all text-xs text-slate-500 dark:text-slate-400">
                      目标节点 <span className="font-mono text-slate-700 dark:text-slate-200">{displayNodeName}</span> · {job.backupType} ·{' '}
                      <span className="font-mono">{job.target}</span>
                      {' · '}
                      <span className="rounded bg-slate-200/70 px-1.5 py-0.5 font-mono text-[10px] text-slate-700 dark:bg-slate-800 dark:text-slate-300">
                        {job.compression === 'none'
                          ? '不压缩直传'
                          : `${job.compression || 'tar.gz'} · L${job.compressionLevel || 6}`}
                      </span>
                    </p>
                  </div>

                  <div className="flex shrink-0 items-center gap-1.5">
                    <button
                      onClick={() => handleTrigger(job.id)}
                      disabled={running}
                      className="inline-flex items-center gap-1 rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 transition hover:bg-slate-100 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"
                    >
                      <Play className="h-3 w-3 text-emerald-500" />
                      {running ? '执行中...' : '立即备份'}
                    </button>
                    {isLiveMode && (
                      <>
                        <button
                          type="button"
                          onClick={() => openEditJobModal(job)}
                          title="编辑备份任务"
                          className="rounded-lg border border-slate-300 p-1.5 text-slate-500 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-400 dark:hover:bg-slate-800"
                        >
                          <Edit3 className="h-3.5 w-3.5" />
                        </button>
                        <button
                          type="button"
                          onClick={() => void handleDeleteJob(job)}
                          title="删除备份任务"
                          className="rounded-lg border border-rose-500/30 p-1.5 text-rose-500 hover:bg-rose-500/10"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      </>
                    )}
                  </div>
                </div>

                {/* Essential Metrics Grid */}
                <div className="mt-4 grid grid-cols-2 gap-2.5 text-xs sm:grid-cols-4">
                  <div className="rounded-lg bg-slate-100/80 p-2.5 dark:bg-slate-900/70">
                    <div className="text-[11px] text-slate-500">最近体积</div>
                    <div className="mt-0.5 font-mono font-semibold text-slate-900 dark:text-white tabular-nums">
                      {job.lastSizeMB} MB
                    </div>
                  </div>
                  <div className="rounded-lg bg-slate-100/80 p-2.5 dark:bg-slate-900/70">
                    <div className="text-[11px] text-slate-500">较上次变化</div>
                    <div
                      className={`mt-0.5 font-mono font-semibold tabular-nums ${
                        job.sizeDeltaPct < -20 ? 'text-rose-600 dark:text-rose-400' : 'text-emerald-600 dark:text-emerald-400'
                      }`}
                    >
                      {job.sizeDeltaPct >= 0 ? `+${job.sizeDeltaPct}%` : `${job.sizeDeltaPct}%`}
                    </div>
                  </div>
                  <div className="rounded-lg bg-slate-100/80 p-2.5 dark:bg-slate-900/70">
                    <div className="text-[11px] text-slate-500">Cron 计划</div>
                    <div className="mt-0.5 font-mono font-semibold text-slate-900 dark:text-white tabular-nums">
                      {job.cronExpr}
                    </div>
                  </div>
                  <div className="rounded-lg bg-slate-100/80 p-2.5 dark:bg-slate-900/70">
                    <div className="text-[11px] text-slate-500">安全权限</div>
                    <div
                      className={`mt-0.5 font-semibold ${
                        job.writeOnlyVerified ? 'text-emerald-600 dark:text-emerald-300' : 'text-rose-600 dark:text-rose-400'
                      }`}
                    >
                      {job.writeOnlyVerified ? '防勒索已校验' : '待核查权限'}
                    </div>
                  </div>
                </div>

                {/* Last Valid Point + Storage Bucket */}
                <div className="mt-3 flex flex-wrap items-center justify-between gap-2 border-t border-slate-200 pt-2.5 text-[11px] text-slate-500 dark:border-slate-800 dark:text-slate-400">
                  <span className="inline-flex items-center gap-1">
                    <History className="h-3.5 w-3.5 text-sky-500 dark:text-cyan-400" />
                    最近有效点：<strong className="font-mono text-slate-700 dark:text-slate-200">{job.lastValidPoint}</strong>
                  </span>
                  <span className="font-mono">Bucket: {job.bucket || '未绑定'}</span>
                </div>
              </div>
            );
          })}
        </div>
      )}

      {/* 2. Trend Chart */}
      {sortedJobs.length > 0 && (
        <div className="ops-card rounded-[10px] p-4 md:p-5">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <div>
              <h3 className="text-sm font-semibold text-slate-900 dark:text-white">近 7 天备份体积趋势（MB）</h3>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                若单次归档体积较前日骤降超过设定阈值（默认 30%），将立即触发 P1 级「空包/截断异常」告警
              </p>
            </div>
            <span className="inline-flex items-center gap-1 rounded-[10px] bg-slate-100 px-2.5 py-1 text-[11px] text-slate-600 dark:bg-slate-800 dark:text-slate-300">
              <Lock className="h-3 w-3 text-emerald-500" />
              Agent 本地不保存 DeleteObject 权限
            </span>
          </div>
          <EChartBox option={trendOption} height={240} />
        </div>
      )}

      {/* 3. Collapsible Compliance Policy Details */}
      <div className="ops-card rounded-[10px] p-4">
        <button
          onClick={() => setShowPolicy((v) => !v)}
          className="flex w-full items-center justify-between text-left text-xs font-semibold text-slate-700 dark:text-slate-200"
        >
          <span className="flex items-center gap-2">
            <ShieldCheck className="h-4 w-4 text-emerald-500" />
            防勒索备份安全基线与对象存储权限规范（点击展开）
          </span>
          {showPolicy ? <ChevronUp className="h-4 w-4" /> : <ChevronDown className="h-4 w-4" />}
        </button>
        {showPolicy && (
          <div className="mt-3 grid grid-cols-1 gap-3 border-t border-slate-200 pt-3 text-xs text-slate-600 dark:border-slate-800 dark:text-slate-300 md:grid-cols-3">
            <div className="rounded-lg bg-slate-100/70 p-3 dark:bg-slate-900/60">
              <div className="font-semibold text-slate-900 dark:text-white">1. 最小读写原则（拒绝删除与覆盖）</div>
              <p className="mt-1 leading-relaxed text-slate-500 dark:text-slate-400">
                子账号密钥仅需授予上传（PutObject）与校验读取（GetObject）权限，严禁授予 DeleteObject / DeleteObjectVersion 权限，确保即使业务机沦陷也无法删除历史备份。
              </p>
            </div>
            <div className="rounded-lg bg-slate-100/70 p-3 dark:bg-slate-900/60">
              <div className="font-semibold text-slate-900 dark:text-white">2. 云端生命周期 + WORM 防篡改锁定</div>
              <p className="mt-1 leading-relaxed text-slate-500 dark:text-slate-400">
                所有自动清理与过期淘汰均在云厂商存储桶端通过「生命周期规则」与「版本控制 + 合规保留（WORM）」托管，Agent 端不持有任何删除能力。
              </p>
            </div>
            <div className="rounded-lg bg-slate-100/70 p-3 dark:bg-slate-900/60">
              <div className="font-semibold text-slate-900 dark:text-white">3. 体积波动与漏备双监控</div>
              <p className="mt-1 leading-relaxed text-slate-500 dark:text-slate-400">
                超过设定截止小时仍未收到成功回执，或归档体积较前一次骤降超过阈值，大盘自动标红并推送 P1 级告警。
              </p>
            </div>
          </div>
        )}
      </div>

      {/* Modal 1: Add / Edit Object Storage */}
      {storageModalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/65 p-4 backdrop-blur-sm">
          <div className="ops-card max-h-[92vh] w-full max-w-lg overflow-y-auto rounded-[10px] p-5 md:p-6">
            <div className="flex items-center justify-between border-b border-slate-200 pb-3 dark:border-slate-800">
              <div className="flex items-center gap-2">
                <Cloud className="h-4 w-4 text-sky-500 dark:text-cyan-400" />
                <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
                  {editingStorage ? '编辑对象存储桶' : '添加对象存储桶'}
                </h3>
              </div>
              <button type="button" onClick={() => setStorageModalOpen(false)} className="text-slate-400 hover:text-slate-700 dark:hover:text-white">
                <X className="h-4 w-4" />
              </button>
            </div>

            <form onSubmit={handleSaveStorage} className="mt-4 space-y-3 text-xs">
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div>
                  <label className="mb-1 block text-slate-500 dark:text-slate-400">存储别名 *</label>
                  <input
                    value={stName}
                    onChange={(e) => setStName(e.target.value)}
                    required
                    placeholder="如：腾讯云北京归档桶"
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-slate-500 dark:text-slate-400">云厂商 / 协议</label>
                  <select
                    value={stProvider}
                    onChange={(e) => {
                      const v = e.target.value;
                      setStProvider(v);
                      const meta = STORAGE_PROVIDERS.find((p) => p.value === v);
                      if (meta && !editingStorage) {
                        setStRegion(meta.regionHint);
                      }
                    }}
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                  >
                    {STORAGE_PROVIDERS.map((p) => (
                      <option key={p.value} value={p.value}>
                        {p.label}
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="mb-1 block text-slate-500 dark:text-slate-400">Bucket 名称 *</label>
                  <input
                    value={stBucket}
                    onChange={(e) => setStBucket(e.target.value)}
                    required
                    placeholder="如：ops-backup-1250000000"
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-slate-500 dark:text-slate-400">Region（地域标识）</label>
                  <input
                    value={stRegion}
                    onChange={(e) => setStRegion(e.target.value)}
                    placeholder={activeProviderMeta.regionHint}
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                  />
                </div>
              </div>

              <div>
                <label className="mb-1 block text-slate-500 dark:text-slate-400">访问域名 Endpoint *</label>
                <input
                  value={stEndpoint}
                  onChange={(e) => setStEndpoint(e.target.value)}
                  required
                  placeholder={activeProviderMeta.endpointHint}
                  className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                />
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div>
                  <label className="mb-1 block text-slate-500 dark:text-slate-400">
                    AccessKey (SecretId) {editingStorage ? '（留空则保持原值）' : '*'}
                  </label>
                  <input
                    name="s3_access_key"
                    autoComplete="off"
                    data-lpignore="true"
                    value={stAK}
                    onChange={(e) => setStAK(e.target.value)}
                    required={!editingStorage}
                    placeholder={editingStorage ? editingStorage.access_key_masked || '保持不变' : '填写子账号 AK'}
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-slate-500 dark:text-slate-400">
                    SecretKey {editingStorage ? '（留空则保持原值）' : '*'}
                  </label>
                  <input
                    name="s3_secret_key"
                    type="password"
                    autoComplete="new-password"
                    data-lpignore="true"
                    value={stSK}
                    onChange={(e) => setStSK(e.target.value)}
                    required={!editingStorage}
                    placeholder={editingStorage ? '••••••••（留空不改）' : '填写子账号 SK'}
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                  />
                </div>
              </div>

              <div>
                <label className="mb-1 block text-slate-500 dark:text-slate-400">
                  默认存储目录前缀（自动拼接为 <span className="font-mono text-sky-600 dark:text-cyan-400">备份服务器IP/自定义前缀</span>）
                </label>
                <input
                  value={stPrefix}
                  onChange={(e) => setStPrefix(e.target.value)}
                  placeholder="可选，如 backups 或 prod（留空则直接存放在 <服务器IP>/ 下）"
                  className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                />
                <p className="mt-1 font-mono text-[10.5px] text-slate-400 dark:text-slate-500">
                  上传路径示例：{'<备份服务器IP>'}{stPrefix.trim() ? `/${stPrefix.trim().replace(/^\/+|\/+$/g, '')}` : ''}/archive.tar.gz
                </p>
              </div>

              {stModalError && (
                <div className="rounded-lg bg-rose-500/10 p-2.5 text-rose-600 dark:text-rose-300">{stModalError}</div>
              )}

              {stModalTestResult && (
                <div
                  className={`rounded-lg border p-3 text-[11px] leading-relaxed ${
                    stModalTestResult.status === 'ok_safe'
                      ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                      : stModalTestResult.status === 'ok_dangerous'
                        ? 'border-rose-500/60 bg-rose-500/15 text-rose-700 dark:text-rose-200'
                        : 'border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-300'
                  }`}
                >
                  <div className="flex items-start gap-2">
                    {stModalTestResult.status === 'ok_safe' ? (
                      <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-emerald-500" />
                    ) : stModalTestResult.status === 'ok_dangerous' ? (
                      <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-rose-600 dark:text-rose-400" />
                    ) : (
                      <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-500" />
                    )}
                    <div className="space-y-1">
                      <div className="font-semibold">
                        {stModalTestResult.status === 'ok_safe'
                          ? '连通性正常 · 防勒索权限审计通过'
                          : stModalTestResult.status === 'ok_dangerous'
                            ? '高危安全警告：检测到删除文件 (DeleteObject) 权限！'
                            : '连通性测试失败'}
                        {stModalTestResult.duration_ms > 0 ? ` (${stModalTestResult.duration_ms}ms)` : ''}
                      </div>
                      <p>{stModalTestResult.dangerous_warning || stModalTestResult.message}</p>
                    </div>
                  </div>
                </div>
              )}

              {modalManualOpen && (
                <ManualProbePanel
                  scopeKey="modal"
                  probePath={`${stPrefix.trim() ? `${stPrefix.trim().replace(/^\/+|\/+$/g, '')}/` : ''}aegisops-manual-test.txt`}
                  busyKey={manualBusyKey}
                  results={manualResultsMap['modal'] || {}}
                  onRun={(action) => {
                    if (!stBucket.trim() || !stEndpoint.trim()) {
                      setStModalError('请先填写 Bucket 与 Endpoint');
                      return;
                    }
                    if (!editingStorage && (!stAK.trim() || !stSK.trim())) {
                      setStModalError('请先填写 AccessKey 与 SecretKey');
                      return;
                    }
                    void runManualAction('modal', action, {
                      id: editingStorage?.id,
                      bucket: stBucket.trim(),
                      endpoint: stEndpoint.trim(),
                      region: stRegion.trim(),
                      prefix: stPrefix.trim(),
                      access_key: stAK.trim() || undefined,
                      secret_key: stSK.trim() || undefined,
                    });
                  }}
                />
              )}

              <div className="flex flex-wrap items-center justify-between gap-2 pt-2">
                <div className="flex items-center gap-1.5">
                  <button
                    type="button"
                    disabled={stTesting}
                    onClick={() => void handleTestDraftInModal()}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-sky-500/40 bg-sky-500/10 px-3 py-2 font-semibold text-sky-700 hover:bg-sky-500/20 disabled:opacity-50 dark:text-cyan-300"
                  >
                    <ShieldCheck className="h-3.5 w-3.5" />
                    {stTesting ? '审计中...' : '一键测试'}
                  </button>
                  <button
                    type="button"
                    onClick={() => setModalManualOpen((v) => !v)}
                    className={`rounded-lg border px-3 py-2 font-semibold transition ${
                      modalManualOpen
                        ? 'border-violet-500/50 bg-violet-500/15 text-violet-700 dark:text-violet-300'
                        : 'border-slate-300 bg-white text-slate-600 hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300 dark:hover:bg-slate-800'
                    }`}
                  >
                    手动测试
                  </button>
                </div>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => setStorageModalOpen(false)}
                    className="rounded-lg border border-slate-300 px-4 py-2 text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
                  >
                    取消
                  </button>
                  <button
                    type="submit"
                    disabled={stSaving}
                    className="btn-primary rounded-lg px-4 py-2 font-semibold disabled:opacity-50"
                  >
                    {stSaving ? '保存中...' : '保存配置'}
                  </button>
                </div>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Modal 2: Create / Edit Backup Job */}
      {jobModalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/65 p-4 backdrop-blur-sm">
          <div className="ops-card max-h-[92vh] w-full max-w-lg overflow-y-auto rounded-[10px] p-5 md:p-6">
            <div className="flex items-center justify-between border-b border-slate-200 pb-3 dark:border-slate-800">
              <div className="flex items-center gap-2">
                <DatabaseBackup className="h-4 w-4 text-sky-500 dark:text-cyan-400" />
                <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
                  {editingJob ? '编辑定时备份任务' : '新建定时备份任务'}
                </h3>
              </div>
              <button type="button" onClick={() => setJobModalOpen(false)} className="text-slate-400 hover:text-slate-700 dark:hover:text-white">
                <X className="h-4 w-4" />
              </button>
            </div>

            <form onSubmit={handleSaveJob} className="mt-4 space-y-3 text-xs">
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div>
                  <label className="mb-1 block text-slate-500 dark:text-slate-400">任务名称 *</label>
                  <input
                    value={jobName}
                    onChange={(e) => setJobName(e.target.value)}
                    required
                    placeholder="如：主库 MySQL 每日全量"
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-slate-500 dark:text-slate-400">执行节点 *</label>
                  <select
                    value={jobNodeId}
                    onChange={(e) => setJobNodeId(Number(e.target.value))}
                    required
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                  >
                    <option value={0}>请选择服务器节点</option>
                    {nodes.map((n) => (
                      <option key={n.id} value={n.id}>
                        {n.name} ({n.publicIp})
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="mb-1 block text-slate-500 dark:text-slate-400">备份类型</label>
                  <select
                    value={jobType}
                    onChange={(e) => setJobType(e.target.value as 'mysql' | 'directory')}
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                  >
                    <option value="mysql">MySQL 数据库 (mysqldump)</option>
                    <option value="directory">文件 / 文件夹（支持多路径与压缩计划）</option>
                  </select>
                </div>
                <div>
                  <div className="mb-1 flex items-center justify-between gap-2">
                    <label className="whitespace-nowrap text-slate-500 dark:text-slate-400">
                      {jobType === 'mysql' ? '数据库名 *' : '文件 / 文件夹路径 *'}
                    </label>
                    {jobType === 'directory' && isLiveMode && (
                      <button
                        type="button"
                        disabled={!jobNodeId}
                        onClick={() => setFsPickerOpen(true)}
                        title={jobNodeId ? '连接目标服务器树形多选文件/文件夹并配置忽略规则' : '请先在上方选择执行节点'}
                        className="inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded-md border border-sky-500/40 bg-sky-500/10 px-2 py-0.5 text-[11px] font-semibold text-sky-700 transition hover:bg-sky-500/20 disabled:cursor-not-allowed disabled:opacity-45 dark:text-cyan-300"
                      >
                        <FolderTree className="h-3 w-3" />
                        浏览服务器文件
                      </button>
                    )}
                  </div>
                  <input
                    value={jobTarget}
                    onChange={(e) => setJobTarget(e.target.value)}
                    required
                    placeholder={
                      jobType === 'mysql'
                        ? '如：app_prod 或 --all-databases'
                        : '如：/www/wwwroot/site, /etc/nginx/conf.d, /data/app.db'
                    }
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                  />
                </div>
              </div>

              {/* Compression Plan */}
              <div className="rounded-lg border border-slate-200 bg-slate-50/80 p-3 dark:border-slate-800 dark:bg-slate-900/60">
                <div className="mb-2 font-semibold text-slate-700 dark:text-slate-200">压缩计划与排除规则</div>
                <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                  <div>
                    <label className="mb-1 block text-[11px] text-slate-500 dark:text-slate-400">压缩格式</label>
                    <select
                      value={jobCompression}
                      onChange={(e) => setJobCompression(e.target.value as 'tar.gz' | 'zip' | 'tar.xz' | 'none')}
                      className="w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                    >
                      <option value="tar.gz">tar.gz（通用 gzip 压缩 · 推荐）</option>
                      <option value="zip">zip（Windows 友好，可直接解压）</option>
                      <option value="tar.xz">tar.xz（高压缩率，更省存储空间）</option>
                      <option value="none">不压缩（单文件直传 / 仅打包 .tar）</option>
                    </select>
                  </div>
                  <div>
                    <label className="mb-1 block text-[11px] text-slate-500 dark:text-slate-400">压缩级别</label>
                    <select
                      disabled={jobCompression === 'none'}
                      value={jobCompressionLevel}
                      onChange={(e) => setJobCompressionLevel(Number(e.target.value))}
                      className="w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 outline-none focus:border-sky-500 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                    >
                      <option value={1}>快速压缩 (-1 · 低 CPU 占用)</option>
                      <option value={6}>标准压缩 (-6 · 均衡推荐)</option>
                      <option value={9}>极限压缩 (-9 · 最小体积)</option>
                    </select>
                  </div>
                </div>
                {jobType === 'directory' && (
                  <div className="mt-2.5">
                    <div className="mb-1 flex items-center justify-between gap-2">
                      <label className="truncate text-[11px] text-slate-500 dark:text-slate-400">
                        排除规则（类 .gitignore 语法，支持目录与后缀通配符）
                      </label>
                      {isLiveMode && jobNodeId > 0 && (
                        <button
                          type="button"
                          onClick={() => setFsPickerOpen(true)}
                          className="shrink-0 whitespace-nowrap text-[10.5px] font-medium text-sky-600 hover:underline dark:text-cyan-400"
                        >
                          可视化配置忽略项 →
                        </button>
                      )}
                    </div>
                    <input
                      value={jobExcludePatterns}
                      onChange={(e) => setJobExcludePatterns(e.target.value)}
                      placeholder="例如：node_modules/, *.log, .git/, dist/, *.tmp"
                      className="w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                    />
                  </div>
                )}
              </div>

              <div>
                <label className="mb-1 block text-slate-500 dark:text-slate-400">上传目标对象存储桶 *</label>
                <select
                  value={jobStorageId}
                  onChange={(e) => setJobStorageId(Number(e.target.value))}
                  required
                  className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                >
                  <option value={0}>请选择已配置的对象存储</option>
                  {storages.map((s) => (
                    <option key={s.id} value={s.id}>
                      {s.name} ({providerLabel(s.provider)} · {s.bucket})
                    </option>
                  ))}
                </select>
                {selectedJobStorage && selectedJobStorage.can_delete && (
                  <p className="mt-1 text-[11px] font-medium text-rose-600 dark:text-rose-400">
                    注意：所选存储桶检测存在删除文件 (DeleteObject) 权限，建议在云端收回删除权限并开启生命周期/WORM 锁定。
                  </p>
                )}
              </div>

              {/* Visual Cron Schedule Builder */}
              <CronVisualEditor value={jobCron} onChange={setJobCron} />

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div>
                  <label className="mb-1 block text-slate-500 dark:text-slate-400">本地保留天数</label>
                  <input
                    type="number"
                    min={0}
                    max={30}
                    value={jobLocalKeepDays}
                    onChange={(e) => setJobLocalKeepDays(Number(e.target.value) || 0)}
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-slate-500 dark:text-slate-400">体积骤降告警 (%)</label>
                  <input
                    type="number"
                    min={5}
                    max={95}
                    value={jobSizeDropPct}
                    onChange={(e) => setJobSizeDropPct(Number(e.target.value) || 30)}
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                  />
                </div>
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div>
                  <label className="mb-1 block text-slate-500 dark:text-slate-400">每日最晚完成时间（小时）</label>
                  <input
                    type="number"
                    min={0}
                    max={23}
                    value={jobExpectedHour}
                    onChange={(e) => setJobExpectedHour(Number(e.target.value) || 5)}
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-slate-500 dark:text-slate-400">自定义存储子目录（可选）</label>
                  <input
                    value={jobPrefix}
                    onChange={(e) => setJobPrefix(e.target.value)}
                    placeholder="留空则使用 <服务器IP>/存储默认前缀"
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                  />
                  {(() => {
                    const targetNode = nodes.find((n) => n.id === jobNodeId);
                    const ip = targetNode?.publicIp || '<服务器IP>';
                    const sub = (jobPrefix.trim() || selectedJobStorage?.prefix || '').replace(/^\/+|\/+$/g, '');
                    return (
                      <p className="mt-1 font-mono text-[10.5px] text-slate-400 dark:text-slate-500">
                        实际路径：{ip}{sub ? `/${sub}` : ''}/...
                      </p>
                    );
                  })()}
                </div>
              </div>

              {jobModalError && (
                <div className="rounded-lg bg-rose-500/10 p-2.5 text-rose-600 dark:text-rose-300">{jobModalError}</div>
              )}

              <div className="flex justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setJobModalOpen(false)}
                  className="rounded-lg border border-slate-300 px-4 py-2 text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
                >
                  取消
                </button>
                <button
                  type="submit"
                  disabled={jobSaving}
                  className="btn-primary rounded-lg px-4 py-2 font-semibold disabled:opacity-50"
                >
                  {jobSaving ? '保存中...' : '保存任务'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Remote Server Tree-Transfer File Picker & .gitignore Modal */}
      <RemoteFilePickerModal
        open={fsPickerOpen}
        node={nodes.find((n) => n.id === jobNodeId)}
        initialPaths={jobTarget
          .split(/[,\n]/)
          .map((s) => s.trim())
          .filter(Boolean)}
        initialIgnoreText={jobExcludePatterns}
        onClose={() => setFsPickerOpen(false)}
        onConfirm={(paths, excludeCsv) => {
          setJobTarget(paths.join(', '));
          setJobExcludePatterns(excludeCsv);
          setFsPickerOpen(false);
        }}
      />
    </div>
  );
};

const MANUAL_ACTIONS: Array<{ key: 'upload' | 'read' | 'edit' | 'delete'; label: string; desc: string }> = [
  { key: 'upload', label: '1. 上传', desc: '写入 v1 测试文件' },
  { key: 'read', label: '2. 读取', desc: '回读验证内容' },
  { key: 'edit', label: '3. 编辑', desc: '尝试覆盖写入 v2' },
  { key: 'delete', label: '4. 删除', desc: '尝试删除测试文件' },
];

const ManualProbePanel: React.FC<{
  scopeKey: string;
  probePath: string;
  busyKey: string | null;
  results: Partial<Record<'upload' | 'read' | 'edit' | 'delete', StorageManualActionResult>>;
  onRun: (action: 'upload' | 'read' | 'edit' | 'delete') => void;
}> = ({ scopeKey, probePath, busyKey, results, onRun }) => {
  const latestAction = (['delete', 'edit', 'read', 'upload'] as const).find((k) => results[k]);
  const latest = latestAction ? results[latestAction] : undefined;

  return (
    <div className="mt-2.5 rounded-lg border border-violet-500/30 bg-violet-500/5 p-3 text-[11px]">
      <div className="flex flex-wrap items-center justify-between gap-1.5">
        <span className="font-semibold text-violet-700 dark:text-violet-300">
          手动分步测试（点击后可同步刷新云端存储桶核对文件变化）
        </span>
        <span className="font-mono text-[10px] text-slate-500 dark:text-slate-400">测试文件：{probePath}</span>
      </div>
      <div className="mt-2 grid grid-cols-2 gap-2 sm:grid-cols-4">
        {MANUAL_ACTIONS.map((item) => {
          const r = results[item.key];
          const busy = busyKey === `${scopeKey}:${item.key}`;
          const isEditWarn = item.key === 'edit' && r?.ok && !r?.safe_blocked;
          const btnStyle = r
            ? r.dangerous
              ? 'border-rose-500/60 bg-rose-500/15 text-rose-700 dark:text-rose-200'
              : isEditWarn
                ? 'border-amber-500/60 bg-amber-500/15 text-amber-800 dark:text-amber-200'
                : r.ok
                  ? 'border-emerald-500/50 bg-emerald-500/15 text-emerald-700 dark:text-emerald-300'
                  : 'border-amber-500/50 bg-amber-500/10 text-amber-700 dark:text-amber-300'
            : 'border-slate-300 bg-white text-slate-700 hover:border-violet-400 hover:text-violet-700 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:border-violet-500';
          return (
            <button
              key={item.key}
              type="button"
              disabled={busyKey !== null}
              onClick={() => onRun(item.key)}
              title={item.desc}
              className={`flex flex-col items-center justify-center rounded-lg border px-2 py-1.5 transition disabled:opacity-50 ${btnStyle}`}
            >
              <span className="font-semibold">{busy ? '执行中...' : item.label}</span>
              <span className="mt-0.5 text-[10px] opacity-80">
                {r
                  ? r.dangerous
                    ? `高危可删 ${r.http_status}`
                    : r.safe_blocked
                      ? `已拦截 ${r.http_status}`
                      : r.ok
                        ? item.key === 'edit'
                          ? `可覆盖 ${r.http_status}`
                          : `成功 ${r.http_status}`
                        : `失败 ${r.http_status || ''}`
                  : item.desc}
              </span>
            </button>
          );
        })}
      </div>
      {latest && (
        <div
          className={`mt-2 rounded-md border px-2.5 py-2 leading-relaxed ${
            latest.dangerous
              ? 'border-rose-500/50 bg-rose-500/15 text-rose-700 dark:text-rose-200'
              : latest.action === 'edit' && latest.ok && !latest.safe_blocked
                ? 'border-amber-500/50 bg-amber-500/12 text-amber-800 dark:text-amber-200'
                : latest.ok
                  ? 'border-emerald-500/35 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                  : 'border-amber-500/35 bg-amber-500/10 text-amber-700 dark:text-amber-300'
          }`}
        >
          <div>
            {latest.message}
            {latest.duration_ms > 0 ? ` (${latest.duration_ms}ms)` : ''}
          </div>
          {latest.content && (
            <pre className="mt-1.5 whitespace-pre-wrap rounded bg-slate-950/85 px-2 py-1.5 font-mono text-[10px] text-emerald-300">
              {latest.content}
            </pre>
          )}
        </div>
      )}
    </div>
  );
};

type CronMode = 'daily' | 'weekly' | 'monthly' | 'hourly' | 'custom';

const WEEKDAYS: Array<{ v: number; label: string }> = [
  { v: 1, label: '周一' },
  { v: 2, label: '周二' },
  { v: 3, label: '周三' },
  { v: 4, label: '周四' },
  { v: 5, label: '周五' },
  { v: 6, label: '周六' },
  { v: 0, label: '周日' },
];

function parseCronState(expr: string): {
  mode: CronMode;
  minute: number;
  hour: number;
  everyHours: number;
  weekdays: number[];
  dayOfMonth: number;
} {
  const parts = expr.trim().split(/\s+/);
  if (parts.length !== 5) {
    return { mode: 'custom', minute: 0, hour: 3, everyHours: 6, weekdays: [0], dayOfMonth: 1 };
  }
  const [minStr, hourStr, domStr, monStr, dowStr] = parts;
  const min = /^\d+$/.test(minStr) ? Math.min(59, Math.max(0, parseInt(minStr, 10))) : -1;
  const hr = /^\d+$/.test(hourStr) ? Math.min(23, Math.max(0, parseInt(hourStr, 10))) : -1;

  if (min >= 0 && hourStr.startsWith('*/') && domStr === '*' && monStr === '*' && dowStr === '*') {
    const n = parseInt(hourStr.slice(2), 10);
    if ([1, 2, 3, 4, 6, 8, 12].includes(n)) {
      return { mode: 'hourly', minute: min, hour: 3, everyHours: n, weekdays: [0], dayOfMonth: 1 };
    }
  }
  if (min >= 0 && hr >= 0 && domStr === '*' && monStr === '*' && dowStr === '*') {
    return { mode: 'daily', minute: min, hour: hr, everyHours: 6, weekdays: [0], dayOfMonth: 1 };
  }
  if (min >= 0 && hr >= 0 && domStr === '*' && monStr === '*' && /^[0-6](,[0-6])*$/.test(dowStr)) {
    const dows = dowStr.split(',').map((d) => parseInt(d, 10));
    return { mode: 'weekly', minute: min, hour: hr, everyHours: 6, weekdays: dows, dayOfMonth: 1 };
  }
  if (min >= 0 && hr >= 0 && /^\d+$/.test(domStr) && monStr === '*' && dowStr === '*') {
    const dom = Math.min(28, Math.max(1, parseInt(domStr, 10)));
    return { mode: 'monthly', minute: min, hour: hr, everyHours: 6, weekdays: [0], dayOfMonth: dom };
  }
  return { mode: 'custom', minute: 0, hour: 3, everyHours: 6, weekdays: [0], dayOfMonth: 1 };
}

function describeCron(expr: string): string {
  const st = parseCronState(expr);
  const pad = (n: number) => String(n).padStart(2, '0');
  if (st.mode === 'daily') return `每天 ${pad(st.hour)}:${pad(st.minute)} 自动执行`;
  if (st.mode === 'hourly') return `每隔 ${st.everyHours} 小时（第 ${pad(st.minute)} 分）自动执行`;
  if (st.mode === 'weekly') {
    const names = st.weekdays
      .map((d) => WEEKDAYS.find((w) => w.v === d)?.label || `周${d}`)
      .join('、');
    return `每周 ${names} ${pad(st.hour)}:${pad(st.minute)} 自动执行`;
  }
  if (st.mode === 'monthly') return `每月 ${st.dayOfMonth} 日 ${pad(st.hour)}:${pad(st.minute)} 自动执行`;
  return `自定义 Cron 表达式：${expr}`;
}

const CronVisualEditor: React.FC<{ value: string; onChange: (next: string) => void }> = ({ value, onChange }) => {
  const parsed = useMemo(() => parseCronState(value), [value]);
  const [mode, setMode] = useState<CronMode>(parsed.mode);
  const [hour, setHour] = useState(parsed.hour);
  const [minute, setMinute] = useState(parsed.minute);
  const [everyHours, setEveryHours] = useState(parsed.everyHours);
  const [weekdays, setWeekdays] = useState<number[]>(parsed.weekdays);
  const [dayOfMonth, setDayOfMonth] = useState(parsed.dayOfMonth);

  const emit = (
    nextMode: CronMode,
    h = hour,
    m = minute,
    eh = everyHours,
    dows = weekdays,
    dom = dayOfMonth,
  ) => {
    if (nextMode === 'daily') onChange(`${m} ${h} * * *`);
    else if (nextMode === 'hourly') onChange(`${m} */${eh} * * *`);
    else if (nextMode === 'weekly') {
      const list = dows.length > 0 ? dows : [0];
      onChange(`${m} ${h} * * ${list.join(',')}`);
    } else if (nextMode === 'monthly') onChange(`${m} ${h} ${dom} * *`);
  };

  return (
    <div className="rounded-lg border border-slate-200 bg-slate-50/80 p-3 dark:border-slate-800 dark:bg-slate-900/60">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="font-semibold text-slate-700 dark:text-slate-200">定时执行计划（可视化配置）</span>
        <span className="rounded bg-sky-500/10 px-2 py-0.5 font-mono text-[10.5px] font-semibold text-sky-700 dark:text-cyan-300">
          {value || '0 3 * * *'}
        </span>
      </div>

      {/* Mode Tabs */}
      <div className="mt-2 flex flex-wrap gap-1.5">
        {(
          [
            ['daily', '每天'],
            ['weekly', '每周'],
            ['monthly', '每月'],
            ['hourly', '每 N 小时'],
            ['custom', '高级 Cron'],
          ] as Array<[CronMode, string]>
        ).map(([k, label]) => (
          <button
            key={k}
            type="button"
            onClick={() => {
              setMode(k);
              if (k !== 'custom') emit(k);
            }}
            className={`rounded-md px-2.5 py-1 text-[11px] font-semibold transition ${
              mode === k
                ? 'bg-sky-600 text-white shadow-xs dark:bg-cyan-500 dark:text-slate-950'
                : 'border border-slate-200 bg-white text-slate-600 hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300 dark:hover:bg-slate-800'
            }`}
          >
            {label}
          </button>
        ))}
      </div>

      {/* Mode-specific Controls */}
      <div className="mt-2.5 space-y-2">
        {mode === 'weekly' && (
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="text-[11px] text-slate-500 dark:text-slate-400">执行星期：</span>
            {WEEKDAYS.map((w) => {
              const active = weekdays.includes(w.v);
              return (
                <button
                  key={w.v}
                  type="button"
                  onClick={() => {
                    const next = active
                      ? weekdays.length > 1
                        ? weekdays.filter((x) => x !== w.v)
                        : weekdays
                      : [...weekdays, w.v];
                    setWeekdays(next);
                    emit('weekly', hour, minute, everyHours, next, dayOfMonth);
                  }}
                  className={`rounded px-2 py-0.5 text-[11px] font-medium transition ${
                    active
                      ? 'bg-sky-500/20 text-sky-700 ring-1 ring-sky-500/40 dark:text-cyan-300'
                      : 'border border-slate-200 bg-white text-slate-500 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-400'
                  }`}
                >
                  {w.label}
                </button>
              );
            })}
          </div>
        )}

        {mode === 'monthly' && (
          <div className="flex items-center gap-2">
            <span className="text-[11px] text-slate-500 dark:text-slate-400">每月第</span>
            <select
              value={dayOfMonth}
              onChange={(e) => {
                const d = Number(e.target.value);
                setDayOfMonth(d);
                emit('monthly', hour, minute, everyHours, weekdays, d);
              }}
              className="rounded-md border border-slate-300 bg-white px-2 py-1 font-mono text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
            >
              {Array.from({ length: 28 }, (_, i) => i + 1).map((d) => (
                <option key={d} value={d}>
                  {d} 日
                </option>
              ))}
            </select>
          </div>
        )}

        {mode === 'hourly' && (
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-[11px] text-slate-500 dark:text-slate-400">执行间隔：每</span>
            <select
              value={everyHours}
              onChange={(e) => {
                const eh = Number(e.target.value);
                setEveryHours(eh);
                emit('hourly', hour, minute, eh, weekdays, dayOfMonth);
              }}
              className="rounded-md border border-slate-300 bg-white px-2 py-1 font-mono text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
            >
              {[1, 2, 3, 4, 6, 8, 12].map((n) => (
                <option key={n} value={n}>
                  {n} 小时
                </option>
              ))}
            </select>
            <span className="text-[11px] text-slate-500 dark:text-slate-400">第</span>
            <select
              value={minute}
              onChange={(e) => {
                const m = Number(e.target.value);
                setMinute(m);
                emit('hourly', hour, m, everyHours, weekdays, dayOfMonth);
              }}
              className="rounded-md border border-slate-300 bg-white px-2 py-1 font-mono text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
            >
              {[0, 15, 30, 45].map((m) => (
                <option key={m} value={m}>
                  {String(m).padStart(2, '0')} 分
                </option>
              ))}
            </select>
          </div>
        )}

        {(mode === 'daily' || mode === 'weekly' || mode === 'monthly') && (
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-[11px] text-slate-500 dark:text-slate-400">执行时间：</span>
            <select
              value={hour}
              onChange={(e) => {
                const h = Number(e.target.value);
                setHour(h);
                emit(mode, h, minute, everyHours, weekdays, dayOfMonth);
              }}
              className="rounded-md border border-slate-300 bg-white px-2 py-1 font-mono text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
            >
              {Array.from({ length: 24 }, (_, i) => i).map((h) => (
                <option key={h} value={h}>
                  {String(h).padStart(2, '0')} 时
                </option>
              ))}
            </select>
            <span className="font-mono text-slate-400">:</span>
            <select
              value={minute}
              onChange={(e) => {
                const m = Number(e.target.value);
                setMinute(m);
                emit(mode, hour, m, everyHours, weekdays, dayOfMonth);
              }}
              className="rounded-md border border-slate-300 bg-white px-2 py-1 font-mono text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
            >
              {[0, 5, 10, 15, 20, 30, 40, 45, 50, 55].map((m) => (
                <option key={m} value={m}>
                  {String(m).padStart(2, '0')} 分
                </option>
              ))}
            </select>
          </div>
        )}

        {mode === 'custom' && (
          <input
            value={value}
            onChange={(e) => onChange(e.target.value)}
            placeholder="分 时 日 月 周，例如：0 3 * * *"
            className="w-full rounded-md border border-slate-300 bg-white px-3 py-1.5 font-mono text-xs text-slate-900 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-white"
          />
        )}
      </div>

      <div className="mt-2 text-[11px] text-emerald-700 dark:text-emerald-300">
        计划预览：{describeCron(value || '0 3 * * *')}
      </div>
    </div>
  );
};
