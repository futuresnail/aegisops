import React, { useEffect, useRef, useState } from 'react';
import { ArrowUpCircle, Loader2, ShieldCheck, X } from 'lucide-react';

interface TotpConfirmModalProps {
  open: boolean;
  title: string;
  subtitle?: string;
  badge?: string;
  confirmLabel?: string;
  loading?: boolean;
  error?: string | null;
  onCancel: () => void;
  onConfirm: (code: string) => void | Promise<void>;
}

export const TotpConfirmModal: React.FC<TotpConfirmModalProps> = ({
  open,
  title,
  subtitle,
  badge,
  confirmLabel = '验证并执行',
  loading = false,
  error,
  onCancel,
  onConfirm,
}) => {
  const [digits, setDigits] = useState<string[]>(['', '', '', '', '', '']);
  const [localErr, setLocalErr] = useState<string | null>(null);
  const inputRefs = useRef<Array<HTMLInputElement | null>>([]);

  useEffect(() => {
    if (open) {
      setDigits(['', '', '', '', '', '']);
      setLocalErr(null);
      window.setTimeout(() => {
        inputRefs.current[0]?.focus();
      }, 40);
    }
  }, [open]);

  if (!open) return null;

  const fullCode = digits.join('');

  const handleDigitChange = (idx: number, raw: string) => {
    const cleaned = raw.replace(/\D/g, '');
    setLocalErr(null);
    if (!cleaned) {
      const next = [...digits];
      next[idx] = '';
      setDigits(next);
      return;
    }
    if (cleaned.length > 1) {
      // Handle paste or autofill across all 6 slots
      const next = [...digits];
      for (let i = 0; i < 6 && i < cleaned.length; i++) {
        next[i] = cleaned[i];
      }
      setDigits(next);
      const focusIdx = Math.min(cleaned.length, 5);
      inputRefs.current[focusIdx]?.focus();
      return;
    }
    const next = [...digits];
    next[idx] = cleaned[0];
    setDigits(next);
    if (idx < 5) {
      inputRefs.current[idx + 1]?.focus();
    }
  };

  const handleKeyDown = (idx: number, e: React.KeyboardEvent<HTMLInputElement>) => {
    if (e.key === 'Backspace' && !digits[idx] && idx > 0) {
      e.preventDefault();
      const next = [...digits];
      next[idx - 1] = '';
      setDigits(next);
      inputRefs.current[idx - 1]?.focus();
    } else if (e.key === 'ArrowLeft' && idx > 0) {
      inputRefs.current[idx - 1]?.focus();
    } else if (e.key === 'ArrowRight' && idx < 5) {
      inputRefs.current[idx + 1]?.focus();
    } else if (e.key === 'Escape' && !loading) {
      onCancel();
    }
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (loading) return;
    if (!/^\d{6}$/.test(fullCode)) {
      setLocalErr('请输入完整的 6 位动态口令');
      const firstEmpty = digits.findIndex((d) => !d);
      inputRefs.current[firstEmpty >= 0 ? firstEmpty : 0]?.focus();
      return;
    }
    void onConfirm(fullCode);
  };

  const displayError = localErr || error;

  return (
    <div
      className="fixed inset-0 z-[70] flex items-center justify-center bg-slate-950/70 p-4 backdrop-blur-sm"
      onClick={(e) => {
        if (e.target === e.currentTarget && !loading) onCancel();
      }}
    >
      <div className="relative w-full max-w-md overflow-hidden rounded-2xl border border-slate-200/90 bg-white shadow-2xl dark:border-slate-700/80 dark:bg-[#0d1526]">
        {/* Subtle top gradient accent */}
        <div className="h-1 w-full bg-gradient-to-r from-sky-500 via-indigo-500 to-cyan-400" />

        <div className="p-6">
          <div className="flex items-start justify-between gap-3">
            <div className="flex items-center gap-3">
              <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl bg-gradient-to-br from-sky-500/15 to-indigo-500/20 text-sky-600 ring-1 ring-sky-500/25 dark:text-cyan-400">
                <ShieldCheck className="h-5 w-5" />
              </div>
              <div>
                <h3 className="text-sm font-semibold text-slate-900 dark:text-white">{title}</h3>
                <p className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
                  零信任高危操作二次核验 (2FA TOTP)
                </p>
              </div>
            </div>
            <button
              type="button"
              disabled={loading}
              onClick={onCancel}
              className="rounded-lg p-1 text-slate-400 transition hover:bg-slate-100 hover:text-slate-700 disabled:opacity-40 dark:hover:bg-slate-800 dark:hover:text-white"
            >
              <X className="h-4 w-4" />
            </button>
          </div>

          {(subtitle || badge) && (
            <div className="mt-4 rounded-xl border border-slate-200/80 bg-slate-50/90 px-3.5 py-2.5 text-xs text-slate-600 dark:border-slate-800 dark:bg-slate-900/70 dark:text-slate-300">
              {subtitle && <p className="leading-relaxed">{subtitle}</p>}
              {badge && (
                <div className="mt-1.5 inline-flex items-center gap-1.5 rounded-md bg-emerald-500/10 px-2 py-0.5 text-[10px] font-medium text-emerald-700 dark:text-emerald-300">
                  <ArrowUpCircle className="h-3 w-3" />
                  {badge}
                </div>
              )}
            </div>
          )}

          <form onSubmit={handleSubmit} className="mt-5">
            <label className="block text-center text-[11px] font-medium text-slate-500 dark:text-slate-400">
              请打开手机身份验证器，输入当前 6 位动态口令
            </label>

            <div className="mt-3 flex items-center justify-center gap-2 sm:gap-2.5">
              {digits.map((d, idx) => (
                <React.Fragment key={idx}>
                  {idx === 3 && <span className="text-slate-300 dark:text-slate-700">—</span>}
                  <input
                    ref={(el) => {
                      inputRefs.current[idx] = el;
                    }}
                    type="text"
                    inputMode="numeric"
                    autoComplete="one-time-code"
                    maxLength={6}
                    disabled={loading}
                    value={d}
                    onChange={(e) => handleDigitChange(idx, e.target.value)}
                    onKeyDown={(e) => handleKeyDown(idx, e)}
                    onFocus={(e) => e.currentTarget.select()}
                    className={`h-12 w-10 rounded-xl border text-center font-mono text-lg font-bold outline-none transition sm:w-11 ${
                      displayError
                        ? 'border-rose-500/70 bg-rose-500/5 text-rose-600 dark:text-rose-300'
                        : d
                          ? 'border-sky-500 bg-sky-500/5 text-slate-900 shadow-sm shadow-sky-500/10 dark:border-cyan-400 dark:text-white'
                          : 'border-slate-300 bg-white text-slate-900 focus:border-sky-500 focus:ring-2 focus:ring-sky-500/20 dark:border-slate-700 dark:bg-slate-900/90 dark:text-white dark:focus:border-cyan-400 dark:focus:ring-cyan-400/20'
                    }`}
                  />
                </React.Fragment>
              ))}
            </div>

            {displayError && (
              <div className="mt-3 rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-center text-xs text-rose-600 dark:text-rose-300">
                {displayError}
              </div>
            )}

            <div className="mt-6 flex items-center justify-end gap-2">
              <button
                type="button"
                disabled={loading}
                onClick={onCancel}
                className="rounded-xl border border-slate-300 px-4 py-2 text-xs font-medium text-slate-700 transition hover:bg-slate-100 disabled:opacity-40 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
              >
                取消
              </button>
              <button
                type="submit"
                disabled={loading || fullCode.length !== 6}
                className="inline-flex items-center gap-1.5 rounded-xl bg-gradient-to-r from-sky-600 to-indigo-600 px-5 py-2 text-xs font-semibold text-white shadow-sm shadow-sky-600/20 transition hover:from-sky-500 hover:to-indigo-500 disabled:opacity-50 dark:from-cyan-500 dark:to-sky-500 dark:text-slate-950"
              >
                {loading && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                {loading ? '正在核验并下发...' : confirmLabel}
              </button>
            </div>
          </form>
        </div>
      </div>
    </div>
  );
};
