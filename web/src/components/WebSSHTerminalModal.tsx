import React, { useEffect, useRef, useState } from 'react';
import { Terminal as XTerm } from '@xterm/xterm';
import { FitAddon } from '@xterm/addon-fit';
import '@xterm/xterm/css/xterm.css';
import { KeyRound, Plug, Power, Terminal, Upload, X } from 'lucide-react';
import { getAuthToken } from '../lib/apiClient';
import { ServerNode } from '../types';

interface WebSSHTerminalModalProps {
  node: ServerNode;
  isLiveMode?: boolean;
  onClose: () => void;
}

const QUICK_COMMANDS = [
  { label: '系统负载', cmd: 'uptime && free -h && df -h /' },
  { label: '监听端口', cmd: 'ss -tlnp' },
  { label: 'Nginx 站点', cmd: 'ls -la /www/server/panel/vhost/nginx/ /etc/nginx/conf.d/ 2>/dev/null' },
  { label: 'Nginx 检测', cmd: '(/www/server/nginx/sbin/nginx -t 2>&1 || nginx -t 2>&1)' },
  { label: 'Agent 日志', cmd: 'journalctl -u ops-agent -n 30 --no-pager' },
  { label: '清屏', cmd: 'clear' },
];

export const WebSSHTerminalModal: React.FC<WebSSHTerminalModalProps> = ({
  node,
  isLiveMode = true,
  onClose,
}) => {
  const [sshHost, setSshHost] = useState(node.publicIp || '');
  const [sshPort, setSshPort] = useState(String(node.sshPort || 22));
  const [sshUser, setSshUser] = useState('root');
  const [authType, setAuthType] = useState<'password' | 'key'>('password');
  const [sshPass, setSshPass] = useState('');
  const [sshKey, setSshKey] = useState('');
  const [sshKeyFileName, setSshKeyFileName] = useState('');
  const [sshPassphrase, setSshPassphrase] = useState('');

  const [status, setStatus] = useState<'idle' | 'connecting' | 'connected' | 'closed'>('idle');
  const [statusLabel, setStatusLabel] = useState('');
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const containerRef = useRef<HTMLDivElement | null>(null);
  const termRef = useRef<XTerm | null>(null);
  const fitRef = useRef<FitAddon | null>(null);
  const wsRef = useRef<WebSocket | null>(null);
  const pingTimerRef = useRef<number | null>(null);

  const cleanupConnection = () => {
    if (pingTimerRef.current !== null) {
      window.clearInterval(pingTimerRef.current);
      pingTimerRef.current = null;
    }
    if (wsRef.current) {
      try {
        wsRef.current.close();
      } catch {
        // ignore
      }
      wsRef.current = null;
    }
  };

  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;

    const term = new XTerm({
      cursorBlink: true,
      cursorStyle: 'block',
      fontSize: 13,
      lineHeight: 1.25,
      fontFamily: 'JetBrains Mono, Menlo, Monaco, Consolas, "Courier New", monospace',
      scrollback: 5000,
      theme: {
        background: '#080d18',
        foreground: '#e2e8f0',
        cursor: '#22d3ee',
        cursorAccent: '#080d18',
        selectionBackground: 'rgba(56, 189, 248, 0.35)',
        black: '#0f172a',
        red: '#fb7185',
        green: '#34d399',
        yellow: '#fbbf24',
        blue: '#38bdf8',
        magenta: '#c084fc',
        cyan: '#22d3ee',
        white: '#f1f5f9',
      },
    });
    const fit = new FitAddon();
    term.loadAddon(fit);
    term.open(el);
    fit.fit();

    term.writeln('\x1b[36mAegisOps 交互式 SSH PTY 虚拟终端 (xterm-256color)\x1b[0m');
    term.writeln('\x1b[90m请在上方输入 SSH 密码或选择本地密钥文件后点击「连接 SSH 终端」。支持 vim / top / Tab 补全 / Ctrl+C / 实时流式输出。\x1b[0m');

    const dataDisposable = term.onData((data) => {
      const ws = wsRef.current;
      if (ws && ws.readyState === WebSocket.OPEN) {
        ws.send(JSON.stringify({ type: 'input', data }));
      }
    });

    const resizeDisposable = term.onResize(({ cols, rows }) => {
      const ws = wsRef.current;
      if (ws && ws.readyState === WebSocket.OPEN) {
        ws.send(JSON.stringify({ type: 'resize', cols, rows }));
      }
    });

    const ro = new ResizeObserver(() => {
      try {
        fit.fit();
      } catch {
        // ignore during unmount
      }
    });
    ro.observe(el);

    termRef.current = term;
    fitRef.current = fit;

    return () => {
      ro.disconnect();
      dataDisposable.dispose();
      resizeDisposable.dispose();
      cleanupConnection();
      term.dispose();
      termRef.current = null;
      fitRef.current = null;
    };
  }, []);

  // Re-fit terminal whenever the auth header collapses/expands
  useEffect(() => {
    const t = window.setTimeout(() => {
      try {
        fitRef.current?.fit();
      } catch {
        // ignore
      }
    }, 60);
    return () => window.clearTimeout(t);
  }, [status, authType]);

  const handleKeyFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    if (file.size > 64 * 1024) {
      setErrorMsg('密钥文件过大（超过 64KB），请确认选择的是 SSH 私钥文件');
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      const text = typeof reader.result === 'string' ? reader.result : '';
      if (!text.trim()) {
        setErrorMsg('读取到的密钥文件内容为空');
        return;
      }
      setSshKey(text);
      setSshKeyFileName(file.name);
      setErrorMsg(null);
    };
    reader.onerror = () => setErrorMsg('读取本地密钥文件失败');
    reader.readAsText(file);
  };

  const handleConnect = (e: React.FormEvent) => {
    e.preventDefault();
    if (!isLiveMode) {
      setErrorMsg('当前为演示模式，未连接真实后端，无法建立 SSH PTY 会话');
      return;
    }
    if (!sshHost.trim()) {
      setErrorMsg('请填写目标服务器 SSH 主机地址');
      return;
    }
    if (authType === 'password' && !sshPass) {
      setErrorMsg('请填写 SSH 登录密码');
      return;
    }
    if (authType === 'key' && !sshKey.trim()) {
      setErrorMsg('请选择本地 SSH 密钥文件或粘贴私钥内容');
      return;
    }

    const token = getAuthToken();
    if (!token) {
      setErrorMsg('未检测到登录会话，请刷新页面重新登录');
      return;
    }

    cleanupConnection();
    setErrorMsg(null);
    setStatus('connecting');
    setStatusLabel(`正在连接 ${sshUser.trim() || 'root'}@${sshHost.trim()}:${Number(sshPort) || 22}...`);

    const term = termRef.current;
    if (term) {
      term.clear();
      term.writeln(`\x1b[36m[AegisOps]\x1b[0m 正在建立 SSH PTY 会话 (${sshUser.trim() || 'root'}@${sshHost.trim()}:${Number(sshPort) || 22})...`);
    }

    const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const wsUrl = `${proto}//${window.location.host}/api/nodes/${node.id}/terminal/ws`;
    const ws = new WebSocket(wsUrl);
    ws.binaryType = 'arraybuffer';
    wsRef.current = ws;

    ws.onopen = () => {
      try {
        fitRef.current?.fit();
      } catch {
        // ignore
      }
      const cols = termRef.current?.cols || 120;
      const rows = termRef.current?.rows || 32;
      ws.send(
        JSON.stringify({
          type: 'auth',
          token,
          ssh_host: sshHost.trim(),
          ssh_port: Number(sshPort) || node.sshPort || 22,
          ssh_user: sshUser.trim() || 'root',
          ssh_password: authType === 'password' ? sshPass : undefined,
          ssh_private_key: authType === 'key' ? sshKey.trim() : undefined,
          ssh_passphrase: authType === 'key' && sshPassphrase ? sshPassphrase : undefined,
          cols,
          rows,
        }),
      );
      pingTimerRef.current = window.setInterval(() => {
        if (ws.readyState === WebSocket.OPEN) {
          ws.send(JSON.stringify({ type: 'ping' }));
        }
      }, 25000);
    };

    ws.onmessage = (ev) => {
      if (ev.data instanceof ArrayBuffer) {
        termRef.current?.write(new Uint8Array(ev.data));
        return;
      }
      if (typeof ev.data === 'string') {
        try {
          const msg = JSON.parse(ev.data);
          if (msg.type === 'ready') {
            setStatus('connected');
            setStatusLabel(`${msg.host || sshHost} · ${msg.auth || 'SSH'} · PTY 已连接`);
            setErrorMsg(null);
            // Clear sensitive password from component state once authenticated
            setSshPass('');
            setSshPassphrase('');
            termRef.current?.clear();
            termRef.current?.focus();
            window.setTimeout(() => {
              fitRef.current?.fit();
              if (termRef.current && ws.readyState === WebSocket.OPEN) {
                ws.send(
                  JSON.stringify({
                    type: 'resize',
                    cols: termRef.current.cols,
                    rows: termRef.current.rows,
                  }),
                );
              }
            }, 80);
          } else if (msg.type === 'error') {
            setErrorMsg(msg.message || 'SSH 连接失败');
            setStatus('idle');
            setStatusLabel('');
            termRef.current?.writeln(`\r\n\x1b[31m[错误] ${msg.message || 'SSH 连接失败'}\x1b[0m`);
          } else if (msg.type === 'closed') {
            setStatus('closed');
            setStatusLabel('会话已断开');
            termRef.current?.writeln(`\r\n\x1b[33m[AegisOps] ${msg.message || '远程 Shell 会话已结束'}\x1b[0m`);
          }
        } catch {
          termRef.current?.write(ev.data);
        }
      }
    };

    ws.onerror = () => {
      setErrorMsg('WebSocket 终端通道连接失败，请检查网络或刷新重试');
      setStatus('idle');
    };

    ws.onclose = () => {
      if (pingTimerRef.current !== null) {
        window.clearInterval(pingTimerRef.current);
        pingTimerRef.current = null;
      }
      setStatus((prev) => (prev === 'connected' ? 'closed' : prev === 'connecting' ? 'idle' : prev));
    };
  };

  const handleDisconnect = () => {
    cleanupConnection();
    setStatus('idle');
    setStatusLabel('');
    termRef.current?.writeln('\r\n\x1b[33m[AegisOps] 已主动断开 SSH 会话。\x1b[0m');
  };

  const sendQuickCmd = (cmd: string) => {
    const ws = wsRef.current;
    if (!ws || ws.readyState !== WebSocket.OPEN) return;
    ws.send(JSON.stringify({ type: 'input', data: `${cmd}\r` }));
    termRef.current?.focus();
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-3 backdrop-blur-sm md:p-5">
      <div className="flex h-[88vh] w-full max-w-5xl flex-col overflow-hidden rounded-[12px] border border-slate-700/80 bg-[#080d18] text-slate-100 shadow-2xl">
        {/* Top Window Bar */}
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 bg-[#0f172a] px-4 py-2.5">
          <div className="flex items-center gap-2.5">
            <div className="flex items-center gap-1.5">
              <span className="h-2.5 w-2.5 rounded-full bg-rose-500/80" />
              <span className="h-2.5 w-2.5 rounded-full bg-amber-400/80" />
              <span className="h-2.5 w-2.5 rounded-full bg-emerald-400/80" />
            </div>
            <Terminal className="ml-1 h-4 w-4 text-cyan-400" />
            <span className="font-mono text-xs font-semibold text-white">
              {node.name} ({node.hostname || node.publicIp})
            </span>
            {status === 'connected' ? (
              <span className="inline-flex items-center gap-1.5 rounded bg-emerald-500/15 px-2 py-0.5 font-mono text-[11px] text-emerald-300">
                <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-emerald-400" />
                {statusLabel}
              </span>
            ) : status === 'connecting' ? (
              <span className="rounded bg-amber-500/15 px-2 py-0.5 font-mono text-[11px] text-amber-300">
                {statusLabel}
              </span>
            ) : (
              <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-[11px] text-slate-400">
                SSH PTY 交互终端 · 未连接
              </span>
            )}
          </div>
          <div className="flex items-center gap-2">
            {status === 'connected' && (
              <button
                type="button"
                onClick={handleDisconnect}
                className="inline-flex items-center gap-1 rounded-md border border-rose-500/40 bg-rose-500/15 px-2.5 py-1 text-[11px] font-medium text-rose-300 hover:bg-rose-500/25"
              >
                <Power className="h-3 w-3" />
                断开连接
              </button>
            )}
            <button
              type="button"
              onClick={() => {
                cleanupConnection();
                setSshPass('');
                setSshKey('');
                setSshPassphrase('');
                onClose();
              }}
              className="rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-white"
              title="关闭终端"
            >
              <X className="h-4 w-4" />
            </button>
          </div>
        </div>

        {/* SSH Connection Panel (shown when not connected) */}
        {status !== 'connected' && (
          <form
            onSubmit={handleConnect}
            className="space-y-2.5 border-b border-slate-800 bg-[#0d1629] px-4 py-3 text-xs"
          >
            <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
              <div>
                <label className="mb-1 block text-[11px] text-slate-400">SSH 主机</label>
                <input
                  value={sshHost}
                  onChange={(e) => setSshHost(e.target.value)}
                  required
                  placeholder={node.publicIp}
                  className="w-full rounded-md border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-xs text-white outline-none focus:border-cyan-500"
                />
              </div>
              <div>
                <label className="mb-1 block text-[11px] text-slate-400">SSH 端口</label>
                <input
                  value={sshPort}
                  onChange={(e) => setSshPort(e.target.value)}
                  placeholder="22"
                  className="w-full rounded-md border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-xs text-white outline-none focus:border-cyan-500"
                />
              </div>
              <div>
                <label className="mb-1 block text-[11px] text-slate-400">登录账号</label>
                <input
                  value={sshUser}
                  onChange={(e) => setSshUser(e.target.value)}
                  placeholder="root"
                  className="w-full rounded-md border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-xs text-white outline-none focus:border-cyan-500"
                />
              </div>
              <div>
                <label className="mb-1 block text-[11px] text-slate-400">认证方式</label>
                <div className="grid grid-cols-2 gap-1 rounded-md border border-slate-700 bg-slate-950 p-0.5 text-[11px]">
                  <button
                    type="button"
                    onClick={() => setAuthType('password')}
                    className={`rounded py-1 font-medium transition ${
                      authType === 'password' ? 'bg-cyan-500 text-slate-950' : 'text-slate-400 hover:text-white'
                    }`}
                  >
                    密码登录
                  </button>
                  <button
                    type="button"
                    onClick={() => setAuthType('key')}
                    className={`rounded py-1 font-medium transition ${
                      authType === 'key' ? 'bg-cyan-500 text-slate-950' : 'text-slate-400 hover:text-white'
                    }`}
                  >
                    密钥文件
                  </button>
                </div>
              </div>
            </div>

            {authType === 'password' ? (
              <div className="flex flex-wrap items-center gap-2">
                <input
                  type="password"
                  value={sshPass}
                  onChange={(e) => setSshPass(e.target.value)}
                  placeholder="输入 SSH 登录密码（仅本次会话内存使用，连接成功即清除，绝不落库）"
                  className="min-w-[260px] flex-1 rounded-md border border-slate-700 bg-slate-950 px-3 py-1.5 font-mono text-xs text-white outline-none focus:border-cyan-500"
                />
                <button
                  type="submit"
                  disabled={status === 'connecting'}
                  className="inline-flex shrink-0 items-center gap-1.5 rounded-md bg-cyan-500 px-4 py-1.5 text-xs font-semibold text-slate-950 hover:bg-cyan-400 disabled:opacity-50"
                >
                  <Plug className="h-3.5 w-3.5" />
                  {status === 'connecting' ? '正在连接...' : '连接 SSH 终端'}
                </button>
              </div>
            ) : (
              <div className="space-y-2">
                <div className="flex flex-wrap items-center gap-2">
                  <label className="inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-cyan-500/40 bg-cyan-500/15 px-3 py-1.5 text-[11px] font-medium text-cyan-300 hover:bg-cyan-500/25">
                    <Upload className="h-3.5 w-3.5" />
                    选择本地密钥文件 (.pem / .key / id_ed25519 / id_rsa)
                    <input type="file" className="hidden" onChange={handleKeyFileChange} />
                  </label>
                  {sshKeyFileName && (
                    <span className="inline-flex items-center gap-1 rounded bg-slate-800 px-2 py-1 font-mono text-[11px] text-emerald-300">
                      <KeyRound className="h-3 w-3" />
                      {sshKeyFileName}
                      <button
                        type="button"
                        onClick={() => {
                          setSshKey('');
                          setSshKeyFileName('');
                        }}
                        className="text-slate-400 hover:text-rose-400"
                      >
                        <X className="h-3 w-3" />
                      </button>
                    </span>
                  )}
                  <input
                    type="password"
                    value={sshPassphrase}
                    onChange={(e) => setSshPassphrase(e.target.value)}
                    placeholder="私钥口令 Passphrase（未加密留空）"
                    className="min-w-[180px] flex-1 rounded-md border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-xs text-white outline-none focus:border-cyan-500"
                  />
                  <button
                    type="submit"
                    disabled={status === 'connecting'}
                    className="inline-flex shrink-0 items-center gap-1.5 rounded-md bg-cyan-500 px-4 py-1.5 text-xs font-semibold text-slate-950 hover:bg-cyan-400 disabled:opacity-50"
                  >
                    <Plug className="h-3.5 w-3.5" />
                    {status === 'connecting' ? '正在连接...' : '连接 SSH 终端'}
                  </button>
                </div>
                <textarea
                  rows={2}
                  value={sshKey}
                  onChange={(e) => {
                    setSshKey(e.target.value);
                    setSshKeyFileName('');
                  }}
                  placeholder="也可直接粘贴 -----BEGIN OPENSSH PRIVATE KEY----- ..."
                  className="w-full rounded-md border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-[11px] text-slate-200 outline-none focus:border-cyan-500"
                />
              </div>
            )}

            {errorMsg && (
              <div className="rounded-md border border-rose-500/40 bg-rose-500/15 px-3 py-1.5 text-[11px] text-rose-300">
                {errorMsg}
              </div>
            )}
          </form>
        )}

        {/* Quick Ops Bar (active when connected) */}
        {status === 'connected' && (
          <div className="flex flex-wrap items-center gap-1.5 border-b border-slate-800/80 bg-[#0c1324] px-4 py-1.5 text-[11px]">
            <span className="text-slate-400">快捷指令：</span>
            {QUICK_COMMANDS.map((q) => (
              <button
                key={q.label}
                type="button"
                onClick={() => sendQuickCmd(q.cmd)}
                className="rounded border border-slate-700 bg-slate-900 px-2 py-0.5 text-slate-300 transition hover:border-cyan-500/50 hover:text-cyan-300"
              >
                {q.label}
              </button>
            ))}
          </div>
        )}

        {/* Real Interactive xterm.js Canvas */}
        <div
          ref={containerRef}
          onClick={() => termRef.current?.focus()}
          className="min-h-0 flex-1 overflow-hidden bg-[#080d18] p-2.5"
        />
      </div>
    </div>
  );
};
