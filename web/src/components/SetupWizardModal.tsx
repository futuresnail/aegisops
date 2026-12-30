import React, { useState } from 'react';
import {
  Check,
  CheckCircle2,
  Copy,
  Database,
  HardDrive,
  RefreshCw,
  Server,
  X,
} from 'lucide-react';
import { getAuthToken } from '../lib/apiClient';

function generateRandomSecret(len = 20): string {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789@#%^&*';
  const buf = new Uint32Array(len);
  crypto.getRandomValues(buf);
  return Array.from(buf, (n) => chars[n % chars.length]).join('');
}

interface SetupWizardModalProps {
  open: boolean;
  onClose: () => void;
  onSaved?: (driver: 'sqlite' | 'postgres' | 'mysql', mode: 'existing' | 'create') => void;
}

export const SetupWizardModal: React.FC<SetupWizardModalProps> = ({ open, onClose, onSaved }) => {
  const [step, setStep] = useState<1 | 2>(1);
  const [dbMode, setDbMode] = useState<'existing' | 'create'>('existing');
  const [driver, setDriver] = useState<'sqlite' | 'postgres' | 'mysql'>('sqlite');

  const [sqlitePath, setSqlitePath] = useState('./data/aegisops.db');
  const [host, setHost] = useState('127.0.0.1');
  const [port, setPort] = useState('5432');
  const [dbName, setDbName] = useState('ops_monitor');
  const [dbUser, setDbUser] = useState('ops_monitor');
  const [dbPass, setDbPass] = useState(() => generateRandomSecret(20));
  const [testMsg, setTestMsg] = useState('');
  const [testStatus, setTestStatus] = useState<'idle' | 'ok' | 'warn' | 'error'>('idle');
  const [testing, setTesting] = useState(false);
  const [copiedEnv, setCopiedEnv] = useState(false);
  const [copiedCmd, setCopiedCmd] = useState(false);
  const [fallbackNative, setFallbackNative] = useState(false);

  if (!open) return null;

  const handleSelectDriver = (d: 'sqlite' | 'postgres' | 'mysql') => {
    setDriver(d);
    if (d === 'postgres') setPort('5432');
    if (d === 'mysql') setPort('3306');
    setTestMsg('');
  };

  const effectiveHost = dbMode === 'create' ? '127.0.0.1' : host;
  const dsnPreview =
    driver === 'sqlite'
      ? `${sqlitePath}?_journal_mode=WAL&_busy_timeout=5000`
      : driver === 'postgres'
        ? `host=${effectiveHost} user=${dbUser} password=${dbPass || '<YOUR_PASS>'} dbname=${dbName} port=${port} sslmode=disable TimeZone=Asia/Shanghai`
        : `${dbUser}:${dbPass || '<YOUR_PASS>'}@tcp(${effectiveHost}:${port})/${dbName}?charset=utf8mb4&parseTime=True&loc=Local`;

  const envSnippet = `OPS_DB_MODE=${dbMode}
OPS_DB_PROVISION=${dbMode === 'create' ? (driver === 'sqlite' ? 'local-file' : fallbackNative ? 'native-fallback' : 'docker') : 'existing'}
OPS_DB_DRIVER=${driver}
OPS_DB_DSN=${dsnPreview}`;

  const dockerRunCmd =
    driver === 'postgres'
      ? `docker run -d --name aegisops-pg --restart unless-stopped \\
  -e POSTGRES_DB=${dbName} -e POSTGRES_USER=${dbUser} -e POSTGRES_PASSWORD='${dbPass || '<YOUR_PASS>'}' \\
  -p 127.0.0.1:${port}:5432 -v aegisops_pg_data:/var/lib/postgresql/data \\
  postgres:16-alpine`
      : `docker run -d --name aegisops-mysql --restart unless-stopped \\
  -e MYSQL_DATABASE=${dbName} -e MYSQL_USER=${dbUser} -e MYSQL_PASSWORD='${dbPass || '<YOUR_PASS>'}' -e MYSQL_ROOT_PASSWORD='${dbPass || '<ROOT_PASS>'}' \\
  -p 127.0.0.1:${port}:3306 -v aegisops_mysql_data:/var/lib/mysql \\
  mysql:8.0 --character-set-server=utf8mb4 --collation-server=utf8mb4_unicode_ci`;

  const nativeFallbackCmd =
    driver === 'postgres'
      ? `# 仅宿主机无 Docker 时使用（Ubuntu/Debian）
sudo apt-get update && sudo apt-get install -y postgresql postgresql-contrib
sudo -u postgres psql -c "CREATE USER ${dbUser} WITH PASSWORD '${dbPass || '<YOUR_PASS>'}';"
sudo -u postgres psql -c "CREATE DATABASE ${dbName} OWNER ${dbUser};"`
      : `# 仅宿主机无 Docker 时使用（Ubuntu/Debian）
sudo apt-get update && sudo apt-get install -y mysql-server
sudo mysql -e "CREATE DATABASE ${dbName} CHARACTER SET utf8mb4; CREATE USER '${dbUser}'@'127.0.0.1' IDENTIFIED BY '${dbPass || '<YOUR_PASS>'}'; GRANT ALL ON ${dbName}.* TO '${dbUser}'@'127.0.0.1'; FLUSH PRIVILEGES;"`;

  const copyCmd = async () => {
    try {
      await navigator.clipboard.writeText(fallbackNative ? nativeFallbackCmd : dockerRunCmd);
      setCopiedCmd(true);
      setTimeout(() => setCopiedCmd(false), 1800);
    } catch {
      setCopiedCmd(false);
    }
  };

  const copyEnv = async () => {
    try {
      await navigator.clipboard.writeText(envSnippet);
      setCopiedEnv(true);
      setTimeout(() => setCopiedEnv(false), 1800);
    } catch {
      setCopiedEnv(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/75 p-4 backdrop-blur-sm">
      <div className="ops-card max-h-[90vh] w-full max-w-[560px] overflow-y-auto rounded-[10px] p-6">
        <div className="flex items-center justify-between border-b border-slate-200 pb-4 dark:border-slate-800">
          <div className="flex items-center gap-2">
            <span className="flex h-8 w-8 items-center justify-center rounded-lg bg-sky-500/15 text-sky-600 dark:bg-cyan-500/15 dark:text-cyan-400">
              <Database className="h-4 w-4" />
            </span>
            <div>
              <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
                系统安装与数据库配置向导
              </h3>
              <p className="text-[11px] text-slate-500">
                {step === 1 ? '第 1 / 2 步：选择已有或新建数据库' : '第 2 / 2 步：选择数据库类型与连接配置'}
              </p>
            </div>
          </div>
          <button onClick={onClose} className="text-slate-400 hover:text-slate-700 dark:hover:text-white">
            <X className="h-4 w-4" />
          </button>
        </div>

        {step === 1 ? (
          <div className="mt-5 space-y-5 text-xs">
            <p className="text-slate-600 dark:text-slate-300">
              请先选择安装时的数据库准备方式，完成后进入下一步配置具体数据库类型（SQLite / PostgreSQL / MySQL）：
            </p>

            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <button
                type="button"
                onClick={() => setDbMode('existing')}
                className={`rounded-lg border p-4 text-left transition ${
                  dbMode === 'existing'
                    ? 'border-sky-500 bg-sky-500/10 text-slate-900 dark:text-white'
                    : 'border-slate-200 hover:border-slate-300 dark:border-slate-800'
                }`}
              >
                <div className="flex items-center gap-2 font-semibold text-sky-700 dark:text-cyan-300">
                  <Server className="h-4 w-4" />
                  使用已有数据库（自由接入）
                </div>
                <p className="mt-1.5 leading-relaxed text-slate-500 dark:text-slate-400">
                  直接连接您服务器上已有的 MySQL / PostgreSQL 实例，或挂载已有 SQLite 数据文件。
                </p>
              </button>

              <button
                type="button"
                onClick={() => setDbMode('create')}
                className={`rounded-lg border p-4 text-left transition ${
                  dbMode === 'create'
                    ? 'border-sky-500 bg-sky-500/10 text-slate-900 dark:text-white'
                    : 'border-slate-200 hover:border-slate-300 dark:border-slate-800'
                }`}
              >
                <div className="flex items-center gap-2 font-semibold text-indigo-700 dark:text-indigo-300">
                  <HardDrive className="h-4 w-4" />
                  新建数据库（Docker 一键部署）
                </div>
                <p className="mt-1.5 leading-relaxed text-slate-500 dark:text-slate-400">
                  默认使用 Docker 容器一键拉起全新数据库并初始化（SQLite 零依赖直建）；仅本机无 Docker 时再切宿主机环境安装。
                </p>
              </button>
            </div>

            <div className="flex justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={onClose}
                className="rounded-lg border border-slate-300 px-4 py-2 text-slate-700 dark:border-slate-700 dark:text-slate-300"
              >
                取消
              </button>
              <button
                type="button"
                onClick={() => setStep(2)}
                className="btn-primary rounded-lg px-4 py-2 font-semibold"
              >
                下一步：配置数据库类型 →
              </button>
            </div>
          </div>
        ) : (
          <div className="mt-5 space-y-4 text-xs">
            {/* Database Driver Selector */}
            <div>
              <label className="mb-2 block font-medium text-slate-700 dark:text-slate-300">
                选择数据库类型（当前模式：{dbMode === 'existing' ? '自由接入已有库' : 'Docker 新建并初始化'}）
              </label>
              <div className="grid grid-cols-3 gap-3">
                {([
                  ['sqlite', 'SQLite', '单文件零运维'],
                  ['postgres', 'PostgreSQL', '高并发推荐'],
                  ['mysql', 'MySQL 5.7 / 8.0', '通用生产'],
                ] as const).map(([key, title, desc]) => (
                  <button
                    type="button"
                    key={key}
                    onClick={() => handleSelectDriver(key)}
                    className={`rounded-lg border p-2.5 text-left transition ${
                      driver === key
                        ? 'border-sky-500 bg-sky-500/10 text-sky-700 dark:text-cyan-300'
                        : 'border-slate-200 text-slate-600 dark:border-slate-800 dark:text-slate-400'
                    }`}
                  >
                    <div className="font-semibold">{title}</div>
                    <div className="text-[10px] opacity-80">{desc}</div>
                  </button>
                ))}
              </div>
            </div>

            {driver === 'sqlite' ? (
              <div>
                <label className="mb-1 block text-slate-500">SQLite 数据库文件路径（自动开启 WAL 模式）</label>
                <input
                  value={sqlitePath}
                  onChange={(e) => setSqlitePath(e.target.value)}
                  className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                />
              </div>
            ) : (
              <div className="grid grid-cols-1 gap-3.5 sm:grid-cols-2">
                {dbMode === 'existing' && (
                  <div>
                    <label className="mb-1.5 block text-slate-500">主机地址</label>
                    <input
                      value={host}
                      onChange={(e) => setHost(e.target.value)}
                      className="w-full rounded-lg border border-slate-300 bg-white px-3.5 py-2.5 font-mono dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                    />
                  </div>
                )}
                <div>
                  <label className="mb-1.5 block text-slate-500">
                    {dbMode === 'create' ? '本机映射端口（自动绑定 127.0.0.1）' : '端口'}
                  </label>
                  <input
                    value={port}
                    onChange={(e) => setPort(e.target.value)}
                    className="w-full rounded-lg border border-slate-300 bg-white px-3.5 py-2.5 font-mono dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                  />
                </div>
                <div>
                  <label className="mb-1.5 block text-slate-500">数据库名</label>
                  <input
                    value={dbName}
                    onChange={(e) => setDbName(e.target.value)}
                    className="w-full rounded-lg border border-slate-300 bg-white px-3.5 py-2.5 font-mono dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                  />
                </div>
                <div>
                  <label className="mb-1.5 block text-slate-500">用户名</label>
                  <input
                    value={dbUser}
                    onChange={(e) => setDbUser(e.target.value)}
                    className="w-full rounded-lg border border-slate-300 bg-white px-3.5 py-2.5 font-mono dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                  />
                </div>
                <div className={dbMode === 'existing' ? 'sm:col-span-2' : ''}>
                  <div className="mb-1.5 flex items-center justify-between">
                    <label className="text-slate-500">数据库密码（已自动随机生成）</label>
                    <button
                      type="button"
                      onClick={() => setDbPass(generateRandomSecret(20))}
                      className="inline-flex items-center gap-1 text-[11px] font-medium text-sky-600 hover:underline dark:text-cyan-400"
                    >
                      <RefreshCw className="h-3 w-3" />
                      重新生成
                    </button>
                  </div>
                  <input
                    type="text"
                    value={dbPass}
                    onChange={(e) => setDbPass(e.target.value)}
                    placeholder="自动随机生成强密码"
                    className="w-full rounded-lg border border-slate-300 bg-white px-3.5 py-2.5 font-mono text-xs dark:border-slate-700 dark:bg-slate-900 dark:text-white"
                  />
                </div>
              </div>
            )}

            {dbMode === 'create' && driver === 'sqlite' && (
              <div className="rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-[11px] text-emerald-700 dark:text-emerald-300">
                SQLite WAL 为零依赖单文件引擎，无需安装 Docker 或宿主机数据库服务，启动时自动创建并初始化表结构。
              </div>
            )}

            {dbMode === 'create' && driver !== 'sqlite' && (
              <div className="space-y-2 rounded-lg border border-sky-500/30 bg-sky-500/5 p-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-semibold text-sky-700 dark:text-cyan-300">
                    {fallbackNative ? '备选：宿主机环境安装脚本（无 Docker 时）' : '推荐：Docker 一键拉起新库（免复杂环境安装）'}
                  </span>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={() => setFallbackNative((v) => !v)}
                      className="text-[11px] text-slate-500 underline hover:text-sky-600 dark:text-slate-400 dark:hover:text-cyan-300"
                    >
                      {fallbackNative ? '切回 Docker 部署' : '本机无 Docker？切环境安装'}
                    </button>
                    <button
                      type="button"
                      onClick={copyCmd}
                      className="inline-flex items-center gap-1 rounded bg-slate-900 px-2 py-0.5 text-[11px] text-cyan-300 hover:bg-slate-800"
                    >
                      {copiedCmd ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
                      {copiedCmd ? '已复制' : '复制命令'}
                    </button>
                  </div>
                </div>
                <pre className="overflow-x-auto rounded-lg bg-slate-950 p-2.5 font-mono text-[11px] leading-relaxed text-cyan-300">
                  {fallbackNative ? nativeFallbackCmd : dockerRunCmd}
                </pre>
              </div>
            )}

            {/* Generated .env Preview */}
            <div className="rounded-lg border border-slate-200 bg-slate-950 p-3 dark:border-slate-800">
              <div className="mb-1.5 flex items-center justify-between text-[11px] text-slate-400">
                <span>生成的环境变量配置（deploy/.env）</span>
                <button
                  type="button"
                  onClick={copyEnv}
                  className="inline-flex items-center gap-1 text-cyan-400 hover:text-cyan-300"
                >
                  {copiedEnv ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
                  {copiedEnv ? '已复制' : '复制'}
                </button>
              </div>
              <pre className="overflow-x-auto font-mono text-[11px] text-emerald-300">{envSnippet}</pre>
            </div>

            {testMsg && (
              <div
                className={`flex items-start gap-1.5 rounded-lg px-3 py-2 text-xs ${
                  testStatus === 'ok'
                    ? 'bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                    : testStatus === 'error'
                      ? 'bg-rose-500/10 text-rose-700 dark:text-rose-300'
                      : 'bg-amber-500/10 text-amber-700 dark:text-amber-300'
                }`}
              >
                <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                <span>{testMsg}</span>
              </div>
            )}

            <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
              <button
                type="button"
                onClick={() => setStep(1)}
                className="rounded-lg border border-slate-300 px-3 py-1.5 text-slate-700 dark:border-slate-700 dark:text-slate-300"
              >
                ← 上一步
              </button>
              <div className="flex gap-2">
                <button
                  type="button"
                  disabled={testing}
                  onClick={async () => {
                    if (driver !== 'sqlite') {
                      const p = Number(port);
                      if (!effectiveHost.trim() || !Number.isInteger(p) || p < 1 || p > 65535) {
                        setTestStatus('error');
                        setTestMsg('请填写有效的主机地址与端口号（1–65535）');
                        return;
                      }
                      if (!dbName.trim() || !dbUser.trim()) {
                        setTestStatus('error');
                        setTestMsg('请填写数据库名与用户名');
                        return;
                      }
                      if (dbMode === 'existing' && !dbPass.trim()) {
                        setTestStatus('error');
                        setTestMsg('已有库模式下请填写数据库密码');
                        return;
                      }
                    } else if (!sqlitePath.trim()) {
                      setTestStatus('error');
                      setTestMsg('请填写 SQLite 文件路径');
                      return;
                    }

                    const token = getAuthToken();
                    if (!token) {
                      setTestStatus('warn');
                      setTestMsg(
                        '当前处于未登录状态：为防止公网 SSRF 探测，登录页仅检查参数格式并生成 .env 配置片段，不会直连目标数据库。请登录后在「系统设置 -> 数据库配置」执行真实连通性测试，或直接在服务器终端安装向导中配置。',
                      );
                      return;
                    }

                    setTesting(true);
                    setTestStatus('idle');
                    setTestMsg('');
                    try {
                      const res = await fetch('/api/system/db/test-connection', {
                        method: 'POST',
                        headers: {
                          'Content-Type': 'application/json',
                          Authorization: `Bearer ${token}`,
                        },
                        body: JSON.stringify({
                          driver,
                          host: effectiveHost.trim(),
                          port: String(port).trim(),
                          db_name: dbName.trim(),
                          username: dbUser.trim(),
                          password: dbPass,
                          sqlite_path: sqlitePath.trim(),
                        }),
                      });
                      const data = await res.json().catch(() => ({}));
                      if (!res.ok || !data.ok) {
                        setTestStatus('error');
                        setTestMsg(data.error || `连接测试失败（HTTP ${res.status}）`);
                      } else {
                        setTestStatus('ok');
                        setTestMsg(data.message || '数据库真实连通性测试通过');
                      }
                    } catch (err) {
                      setTestStatus('error');
                      setTestMsg(`无法请求后端检测接口：${err instanceof Error ? err.message : '网络异常'}`);
                    } finally {
                      setTesting(false);
                    }
                  }}
                  className="rounded-lg border border-sky-500/40 bg-sky-500/10 px-3 py-1.5 font-medium text-sky-700 disabled:opacity-50 dark:text-cyan-300"
                >
                  {testing ? '正在真实连接测试...' : '测试连接'}
                </button>
                <button
                  type="button"
                  onClick={() => {
                    onSaved?.(driver, dbMode);
                    onClose();
                  }}
                  className="btn-primary rounded-lg px-4 py-1.5 font-semibold"
                >
                  应用并保存
                </button>
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
