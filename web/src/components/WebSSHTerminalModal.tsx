import React, { useEffect, useRef, useState } from 'react';
import { Terminal as XTerm } from '@xterm/xterm';
import { FitAddon } from '@xterm/addon-fit';
import '@xterm/xterm/css/xterm.css';
import { ArrowUpCircle, CheckCircle2, KeyRound, Plug, Power, Terminal, Upload, X } from 'lucide-react';
import { execNodeTerminal, getAuthToken } from '../lib/apiClient';
import { clearNodeSSHCred, loadNodeSSHCred, saveNodeSSHCred } from '../lib/sshVault';
import { ServerNode } from '../types';

interface WebSSHTerminalModalProps {
  node: ServerNode;
  centerVersion?: string;
  isLiveMode?: boolean;
  onUpgradeNodeWSS?: (nodeId: number) => Promise<{ ok: boolean; message?: string; error?: string }>;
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
  centerVersion = 'v0.1.5',
  isLiveMode = true,
  onUpgradeNodeWSS,
  onClose,
}) => {
  const wsOnline = node.controlChannel === 'ws';
  const isAgentLatest = Boolean(centerVersion && node.agentVersion && node.agentVersion === centerVersion);
  const [channel, setChannel] = useState<'agent' | 'ssh'>(wsOnline ? 'agent' : 'ssh');

  // SSH PTY connection form state
  const [sshHost, setSshHost] = useState(node.publicIp || '');
  const [sshPort, setSshPort] = useState(String(node.sshPort || 22));
  const [sshUser, setSshUser] = useState('root');
  const [authType, setAuthType] = useState<'password' | 'key'>('password');
  const [sshPass, setSshPass] = useState('');
  const [sshKey, setSshKey] = useState('');
  const [sshKeyFileName, setSshKeyFileName] = useState('');
  const [sshPassphrase, setSshPassphrase] = useState('');
  const [rememberCred, setRememberCred] = useState(true);

  useEffect(() => {
    let active = true;
    void loadNodeSSHCred(node.id).then((saved) => {
      if (!active || !saved) return;
      if (saved.sshHost) setSshHost(saved.sshHost);
      if (saved.sshPort) setSshPort(saved.sshPort);
      if (saved.sshUser) setSshUser(saved.sshUser);
      setAuthType(saved.authType === 'key' ? 'key' : 'password');
      if (saved.sshPass) setSshPass(saved.sshPass);
      if (saved.sshKey) setSshKey(saved.sshKey);
      if (saved.sshKeyFileName) setSshKeyFileName(saved.sshKeyFileName);
      if (saved.sshPassphrase) setSshPassphrase(saved.sshPassphrase);
      setRememberCred(true);
    });
    return () => {
      active = false;
    };
  }, [node.id]);

  const [status, setStatus] = useState<'idle' | 'connecting' | 'connected' | 'closed'>('idle');
  const [statusLabel, setStatusLabel] = useState('');
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [upgrading, setUpgrading] = useState(false);
  const [winMode, setWinMode] = useState<'normal' | 'maximized' | 'minimized'>('normal');

  const containerRef = useRef<HTMLDivElement | null>(null);
  const termRef = useRef<XTerm | null>(null);
  const fitRef = useRef<FitAddon | null>(null);
  const wsRef = useRef<WebSocket | null>(null);
  const pingTimerRef = useRef<number | null>(null);

  // Refs for Agent WSS interactive line-editing inside xterm.js
  const channelRef = useRef<'agent' | 'ssh'>(channel);
  const agentCwdRef = useRef<string>('/root');
  const agentBufRef = useRef<string>('');
  const agentBusyRef = useRef<boolean>(false);
  const agentHistRef = useRef<string[]>([]);
  const agentHistIdxRef = useRef<number>(-1);

  channelRef.current = channel;

  const hostDisplay = node.hostname || node.publicIp || node.name;

  const writeAgentPrompt = () => {
    const term = termRef.current;
    if (!term) return;
    term.write(`\x1b[32mroot@${hostDisplay}\x1b[0m:\x1b[36m${agentCwdRef.current}\x1b[0m# `);
  };

  const runAgentCommand = async (rawCmd: string) => {
    const term = termRef.current;
    if (!term || agentBusyRef.current) return;
    const cmd = rawCmd.trim();
    if (!cmd) {
      writeAgentPrompt();
      return;
    }
    if (cmd === 'clear') {
      term.clear();
      writeAgentPrompt();
      return;
    }
    agentHistRef.current = [cmd, ...agentHistRef.current.slice(0, 49)];
    agentHistIdxRef.current = -1;

    if (!isLiveMode) {
      term.writeln('\x1b[33m[演示模式] 未连接真实后端，无法下发远程命令。\x1b[0m');
      writeAgentPrompt();
      return;
    }

    agentBusyRef.current = true;
    try {
      const res = await execNodeTerminal(node.id, {
        command: cmd,
        cwd: agentCwdRef.current,
        mode: 'agent',
      });
      if (res.cwd) agentCwdRef.current = res.cwd;
      if (res.output) {
        const normalized = res.output.replace(/\r?\n/g, '\r\n');
        term.write(normalized);
        if (!normalized.endsWith('\r\n')) term.write('\r\n');
      }
      if (!res.ok) {
        term.writeln(`\x1b[31m[错误] ${res.error || '命令执行失败'}\x1b[0m`);
        if ((res.error || '').includes('超时') || (res.error || '').includes('最新版')) {
          term.writeln('\x1b[33m提示：可点击右上角「WSS 一键升级 Agent」自动升级节点，或切换「SSH PTY 直连」。\x1b[0m');
        }
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : '命令执行失败';
      term.writeln(`\x1b[31m[错误] ${msg}\x1b[0m`);
      if (msg.includes('超时') || msg.includes('最新版')) {
        term.writeln('\x1b[33m提示：可点击右上角「WSS 一键升级 Agent」自动升级节点，或切换「SSH PTY 直连」。\x1b[0m');
      }
    } finally {
      agentBusyRef.current = false;
      writeAgentPrompt();
    }
  };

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

    termRef.current = term;
    fitRef.current = fit;

    if (wsOnline) {
      term.writeln('\x1b[36mAegisOps 免密 WSS 虚拟终端（xterm.js）\x1b[0m');
      term.writeln('\x1b[90m当前节点 WSS 长连接在线，无需输入密码即可直接执行 Shell 命令；如需运行 vim / top 等全屏交互程序可切换「SSH PTY 直连」。\x1b[0m');
      writeAgentPrompt();
      term.focus();
    } else {
      term.writeln('\x1b[36mAegisOps 交互式 SSH PTY 虚拟终端（xterm-256color）\x1b[0m');
      term.writeln('\x1b[90m当前节点 WSS 未在线，请在上方输入 SSH 密码或选择本地密钥文件后点击「连接 SSH 终端」。\x1b[0m');
    }

    const dataDisposable = term.onData((data) => {
      if (channelRef.current === 'ssh') {
        const ws = wsRef.current;
        if (ws && ws.readyState === WebSocket.OPEN) {
          ws.send(JSON.stringify({ type: 'input', data }));
        }
        return;
      }

      // Agent WSS interactive shell input handling inside xterm.js
      if (agentBusyRef.current) return;

      if (data === '\r') {
        const cmd = agentBufRef.current;
        agentBufRef.current = '';
        term.write('\r\n');
        void runAgentCommand(cmd);
        return;
      }
      if (data === '\x03') {
        // Ctrl+C
        agentBufRef.current = '';
        term.write('^C\r\n');
        writeAgentPrompt();
        return;
      }
      if (data === '\x0c') {
        // Ctrl+L
        agentBufRef.current = '';
        term.clear();
        writeAgentPrompt();
        return;
      }
      if (data === '\x7f' || data === '\b') {
        // Backspace
        if (agentBufRef.current.length > 0) {
          agentBufRef.current = agentBufRef.current.slice(0, -1);
          term.write('\b \b');
        }
        return;
      }
      if (data === '\x1b[A') {
        // Up arrow: command history
        if (agentHistRef.current.length > 0) {
          const nextIdx = Math.min(agentHistIdxRef.current + 1, agentHistRef.current.length - 1);
          agentHistIdxRef.current = nextIdx;
          const prevLen = agentBufRef.current.length;
          if (prevLen > 0) term.write('\b \b'.repeat(prevLen));
          const histCmd = agentHistRef.current[nextIdx];
          agentBufRef.current = histCmd;
          term.write(histCmd);
        }
        return;
      }
      if (data === '\x1b[B') {
        // Down arrow
        const prevLen = agentBufRef.current.length;
        if (prevLen > 0) term.write('\b \b'.repeat(prevLen));
        if (agentHistIdxRef.current <= 0) {
          agentHistIdxRef.current = -1;
          agentBufRef.current = '';
        } else {
          const nextIdx = agentHistIdxRef.current - 1;
          agentHistIdxRef.current = nextIdx;
          const histCmd = agentHistRef.current[nextIdx];
          agentBufRef.current = histCmd;
          term.write(histCmd);
        }
        return;
      }
      // Ignore other escape sequences in agent mode
      if (data.startsWith('\x1b')) return;

      // Normal printable characters / paste
      const cleaned = data.replace(/\r?\n/g, ' ');
      agentBufRef.current += cleaned;
      term.write(cleaned);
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

  // Re-fit terminal whenever channel, window size, or SSH header changes
  useEffect(() => {
    if (winMode === 'minimized') return;
    const t = window.setTimeout(() => {
      try {
        fitRef.current?.fit();
        const ws = wsRef.current;
        if (termRef.current && ws && ws.readyState === WebSocket.OPEN) {
          ws.send(
            JSON.stringify({
              type: 'resize',
              cols: termRef.current.cols,
              rows: termRef.current.rows,
            }),
          );
        }
      } catch {
        // ignore
      }
    }, 60);
    return () => window.clearTimeout(t);
  }, [channel, status, authType, winMode]);

  const switchChannel = (next: 'agent' | 'ssh') => {
    if (next === channel) return;
    setErrorMsg(null);
    if (next === 'agent') {
      cleanupConnection();
      setStatus('idle');
      setStatusLabel('');
      setChannel('agent');
      const term = termRef.current;
      if (term) {
        term.clear();
        term.writeln('\x1b[36m已切换至 Agent WSS 免密通道（xterm.js）\x1b[0m');
        writeAgentPrompt();
        term.focus();
      }
    } else {
      agentBufRef.current = '';
      setChannel('ssh');
      const term = termRef.current;
      if (term) {
        term.clear();
        term.writeln('\x1b[36m已切换至 SSH PTY 完整交互模式（支持 vim / top / Tab 补全 / Ctrl+C）\x1b[0m');
        term.writeln('\x1b[90m请在上方输入 SSH 密码或上传密钥文件后点击「连接 SSH 终端」。\x1b[0m');
      }
    }
  };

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

  const handleConnectSSH = (e: React.FormEvent) => {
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
            if (rememberCred) {
              void saveNodeSSHCred(node.id, {
                sshHost: sshHost.trim(),
                sshPort: String(Number(sshPort) || node.sshPort || 22),
                sshUser: sshUser.trim() || 'root',
                authType,
                sshPass: authType === 'password' ? sshPass : '',
                sshKey: authType === 'key' ? sshKey.trim() : '',
                sshKeyFileName: authType === 'key' ? sshKeyFileName : '',
                sshPassphrase: authType === 'key' ? sshPassphrase : '',
                savedAt: Date.now(),
              });
            } else {
              clearNodeSSHCred(node.id);
              setSshPass('');
              setSshPassphrase('');
            }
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

  const handleDisconnectSSH = () => {
    cleanupConnection();
    setStatus('idle');
    setStatusLabel('');
    termRef.current?.writeln('\r\n\x1b[33m[AegisOps] 已主动断开 SSH 会话。\x1b[0m');
  };

  const sendQuickCmd = (cmd: string) => {
    if (channel === 'agent') {
      if (agentBusyRef.current) return;
      const term = termRef.current;
      if (term) {
        term.write(`${cmd}\r\n`);
      }
      agentBufRef.current = '';
      void runAgentCommand(cmd);
      termRef.current?.focus();
      return;
    }
    const ws = wsRef.current;
    if (!ws || ws.readyState !== WebSocket.OPEN) return;
    ws.send(JSON.stringify({ type: 'input', data: `${cmd}\r` }));
    termRef.current?.focus();
  };

  const handleWSSUpgrade = async () => {
    if (!onUpgradeNodeWSS || upgrading) return;
    setUpgrading(true);
    try {
      const res = await onUpgradeNodeWSS(node.id);
      if (res.ok) {
        termRef.current?.writeln(`\r\n\x1b[32m[WSS 自我升级] ${res.message || '已通过 WSS 下发 Agent 热升级指令，节点约 10 秒后自动重启生效。'}\x1b[0m`);
        if (channel === 'agent') writeAgentPrompt();
      } else {
        termRef.current?.writeln(`\r\n\x1b[31m[WSS 自我升级失败] ${res.error || '请确认已输入正确的 2FA 验证码'}\x1b[0m`);
        if (channel === 'agent') writeAgentPrompt();
      }
    } finally {
      setUpgrading(false);
    }
  };

  const handleCloseModal = () => {
    cleanupConnection();
    setSshPass('');
    setSshKey('');
    setSshPassphrase('');
    onClose();
  };

  return (
    <>
      {/* Minimized Floating Dock Pill (keeps live xterm & WebSocket session alive!) */}
      {winMode === 'minimized' && (
        <div className="fixed bottom-5 right-5 z-50 flex items-center gap-2 rounded-full border border-cyan-500/40 bg-[#0f172a]/95 px-3.5 py-2 text-xs text-slate-100 shadow-2xl backdrop-blur-md">
          <Terminal className="h-4 w-4 text-cyan-400" />
          <button
            type="button"
            onClick={() => setWinMode('normal')}
            className="font-mono font-semibold text-white hover:text-cyan-300"
            title="点击恢复终端窗口"
          >
            {node.name} ({hostDisplay})
          </button>
          <span className="rounded bg-cyan-500/15 px-1.5 py-0.5 text-[10px] text-cyan-300">会话保持中</span>
          <button
            type="button"
            onClick={() => setWinMode('normal')}
            className="rounded-md bg-cyan-500/20 px-2 py-0.5 text-[11px] font-medium text-cyan-300 hover:bg-cyan-500/30"
          >
            恢复
          </button>
          <button
            type="button"
            onClick={handleCloseModal}
            className="rounded p-0.5 text-slate-400 hover:text-rose-400"
            title="关闭终端"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      )}

      <div
        className={`fixed inset-0 z-50 flex items-center justify-center bg-black/75 backdrop-blur-sm transition-all ${
          winMode === 'minimized' ? 'pointer-events-none invisible opacity-0' : winMode === 'maximized' ? 'p-0' : 'p-3 md:p-5'
        }`}
      >
        <div
          className={`flex flex-col overflow-hidden border border-slate-700/80 bg-[#080d18] text-slate-100 shadow-2xl transition-all ${
            winMode === 'maximized' ? 'h-screen w-screen rounded-none' : 'h-[88vh] w-full max-w-5xl rounded-[12px]'
          }`}
        >
          {/* Top Window Bar */}
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 bg-[#0f172a] px-4 py-2.5">
            <div className="flex items-center gap-2.5">
              <div className="group flex items-center gap-1.5">
                <button
                  type="button"
                  title="关闭终端"
                  onClick={handleCloseModal}
                  className="flex h-3 w-3 items-center justify-center rounded-full bg-rose-500 text-[8px] font-bold text-rose-950/0 transition hover:bg-rose-400 group-hover:text-rose-950"
                >
                  ×
                </button>
                <button
                  type="button"
                  title="最小化（保持会话）"
                  onClick={() => setWinMode('minimized')}
                  className="flex h-3 w-3 items-center justify-center rounded-full bg-amber-400 text-[8px] font-bold text-amber-950/0 transition hover:bg-amber-300 group-hover:text-amber-950"
                >
                  −
                </button>
                <button
                  type="button"
                  title={winMode === 'maximized' ? '还原窗口大小' : '全屏显示'}
                  onClick={() => setWinMode((m) => (m === 'maximized' ? 'normal' : 'maximized'))}
                  className="flex h-3 w-3 items-center justify-center rounded-full bg-emerald-400 text-[8px] font-bold text-emerald-950/0 transition hover:bg-emerald-300 group-hover:text-emerald-950"
                >
                  +
                </button>
              </div>
              <Terminal className="ml-1 h-4 w-4 text-cyan-400" />
            <span className="font-mono text-xs font-semibold text-white">
              {node.name} ({hostDisplay})
            </span>
            {channel === 'agent' ? (
              <span className="inline-flex items-center gap-1.5 rounded bg-cyan-500/15 px-2 py-0.5 font-mono text-[11px] text-cyan-300">
                <span className={`h-1.5 w-1.5 rounded-full ${wsOnline ? 'animate-pulse bg-emerald-400' : 'bg-amber-400'}`} />
                {wsOnline ? 'WSS 在线 · 免密直连' : 'WSS 离线'}
              </span>
            ) : status === 'connected' ? (
              <span className="inline-flex items-center gap-1.5 rounded bg-emerald-500/15 px-2 py-0.5 font-mono text-[11px] text-emerald-300">
                <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-emerald-400" />
                {statusLabel}
              </span>
            ) : (
              <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-[11px] text-slate-400">
                SSH PTY · {status === 'connecting' ? '连接中...' : '未连接'}
              </span>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {/* Dual-Channel Switcher */}
            <div className="inline-flex rounded-lg border border-slate-700 bg-slate-900 p-0.5 text-[11px]">
              <button
                type="button"
                disabled={!wsOnline}
                title={wsOnline ? '复用当前在线加密通道，无需密码直连' : '该节点当前离线，请先接入监控或使用右侧密码/密钥登录'}
                onClick={() => switchChannel('agent')}
                className={`rounded-md px-2.5 py-1 font-medium transition disabled:cursor-not-allowed disabled:opacity-40 ${
                  channel === 'agent' ? 'bg-cyan-500/20 text-cyan-300' : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                免密直连
              </button>
              <button
                type="button"
                onClick={() => switchChannel('ssh')}
                className={`rounded-md px-2.5 py-1 font-medium transition ${
                  channel === 'ssh' ? 'bg-emerald-500/20 text-emerald-300' : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                SSH 密码 / 密钥
              </button>
            </div>

            {wsOnline && isAgentLatest ? (
              <span className="inline-flex items-center gap-1 rounded-md border border-emerald-500/30 bg-emerald-500/10 px-2 py-1 text-[11px] font-medium text-emerald-300">
                <CheckCircle2 className="h-3.5 w-3.5" />
                已是最新 ({node.agentVersion})
              </span>
            ) : onUpgradeNodeWSS && wsOnline ? (
              <button
                type="button"
                disabled={upgrading}
                onClick={() => void handleWSSUpgrade()}
                className="inline-flex items-center gap-1 rounded-md border border-amber-500/40 bg-amber-500/15 px-2.5 py-1 text-[11px] font-medium text-amber-300 hover:bg-amber-500/25 disabled:opacity-50"
              >
                <ArrowUpCircle className="h-3.5 w-3.5" />
                {upgrading ? '下发中...' : `升级至 ${centerVersion}`}
              </button>
            ) : null}

            {channel === 'ssh' && status === 'connected' && (
              <button
                type="button"
                onClick={handleDisconnectSSH}
                className="inline-flex items-center gap-1 rounded-md border border-rose-500/40 bg-rose-500/15 px-2.5 py-1 text-[11px] font-medium text-rose-300 hover:bg-rose-500/25"
              >
                <Power className="h-3 w-3" />
                断开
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

        {/* SSH Connection Panel (only shown in SSH PTY mode before connected) */}
        {channel === 'ssh' && status !== 'connected' && (
          <form
            onSubmit={handleConnectSSH}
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
                  placeholder="输入 SSH 登录密码"
                  className="min-w-[220px] flex-1 rounded-md border border-slate-700 bg-slate-950 px-3 py-1.5 font-mono text-xs text-white outline-none focus:border-cyan-500"
                />
                <label className="inline-flex shrink-0 cursor-pointer items-center gap-1.5 text-[11px] text-slate-300" title="使用浏览器 Web Crypto AES-256-GCM 加密保存在本机，绝不上传明文落库">
                  <input
                    type="checkbox"
                    checked={rememberCred}
                    onChange={(e) => {
                      const next = e.target.checked;
                      setRememberCred(next);
                      if (!next) clearNodeSSHCred(node.id);
                    }}
                    className="h-3.5 w-3.5 accent-cyan-500"
                  />
                  记住密码（本地加密）
                </label>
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
                    className="min-w-[160px] flex-1 rounded-md border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-xs text-white outline-none focus:border-cyan-500"
                  />
                  <label className="inline-flex shrink-0 cursor-pointer items-center gap-1.5 text-[11px] text-slate-300" title="使用浏览器 Web Crypto AES-256-GCM 加密保存在本机，绝不上传明文落库">
                    <input
                      type="checkbox"
                      checked={rememberCred}
                      onChange={(e) => {
                        const next = e.target.checked;
                        setRememberCred(next);
                        if (!next) clearNodeSSHCred(node.id);
                      }}
                      className="h-3.5 w-3.5 accent-cyan-500"
                    />
                    记住密钥（本地加密）
                  </label>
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

        {/* Quick Ops Bar (always active in Agent WSS mode, and in SSH mode once connected) */}
        {(channel === 'agent' || status === 'connected') && (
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
    </>
  );
};
