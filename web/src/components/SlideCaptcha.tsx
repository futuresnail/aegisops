import React, { useCallback, useEffect, useRef, useState } from 'react';
import { CheckCircle2, ChevronsRight, RefreshCw, ShieldAlert } from 'lucide-react';

interface SlideCaptchaProps {
  onSuccess: () => void;
}

const CANVAS_W = 360;
const CANVAS_H = 168;
const PIECE_SIZE = 46;
const TAB_R = 8;

function drawPuzzlePath(ctx: CanvasRenderingContext2D, x: number, y: number, s: number, r: number) {
  ctx.beginPath();
  ctx.moveTo(x, y);
  ctx.lineTo(x + s / 2 - r, y);
  ctx.arc(x + s / 2, y - r / 2, r, Math.PI * 0.85, Math.PI * 2.15, false);
  ctx.lineTo(x + s, y);
  ctx.lineTo(x + s, y + s / 2 - r);
  ctx.arc(x + s + r / 2, y + s / 2, r, Math.PI * 1.35, Math.PI * 0.65, false);
  ctx.lineTo(x + s, y + s);
  ctx.lineTo(x, y + s);
  ctx.lineTo(x, y + s / 2 + r);
  ctx.arc(x + r / 2, y + s / 2, r, Math.PI * 0.65, Math.PI * 1.35, true);
  ctx.closePath();
}

export const SlideCaptcha: React.FC<SlideCaptchaProps> = ({ onSuccess }) => {
  const bgCanvasRef = useRef<HTMLCanvasElement | null>(null);
  const pieceCanvasRef = useRef<HTMLCanvasElement | null>(null);
  const trackRef = useRef<HTMLDivElement | null>(null);
  const knobRef = useRef<HTMLDivElement | null>(null);
  const fillRef = useRef<HTMLDivElement | null>(null);

  const [targetX, setTargetX] = useState(210);
  const sliderXRef = useRef(0);
  const [dragging, setDragging] = useState(false);
  const [status, setStatus] = useState<'idle' | 'success' | 'fail'>('idle');
  const [elapsedMs, setElapsedMs] = useState(0);

  const startClientXRef = useRef(0);
  const startTimeRef = useRef(0);
  const trailRef = useRef<{ x: number; y: number; t: number }[]>([]);

  const KNOB_W = 44;
  const TRACK_PAD = 3;

  const applyDragVisuals = useCallback((knobPx: number, dx: number) => {
    if (knobRef.current) {
      knobRef.current.style.transform = `translate3d(${knobPx}px, 0, 0)`;
    }
    if (fillRef.current) {
      fillRef.current.style.width = `${knobPx + KNOB_W / 2 + TRACK_PAD}px`;
    }
    if (pieceCanvasRef.current) {
      pieceCanvasRef.current.style.transform = `translate3d(${(dx / CANVAS_W) * 100}%, 0, 0)`;
    }
  }, []);

  const renderPuzzle = useCallback(() => {
    const bgCanvas = bgCanvasRef.current;
    const pieceCanvas = pieceCanvasRef.current;
    if (!bgCanvas || !pieceCanvas) return;

    const bgCtx = bgCanvas.getContext('2d');
    const pieceCtx = pieceCanvas.getContext('2d');
    if (!bgCtx || !pieceCtx) return;

    const dpr = Math.min(window.devicePixelRatio || 2, 2);
    bgCanvas.width = CANVAS_W * dpr;
    bgCanvas.height = CANVAS_H * dpr;
    pieceCanvas.width = CANVAS_W * dpr;
    pieceCanvas.height = CANVAS_H * dpr;
    bgCtx.setTransform(dpr, 0, 0, dpr, 0, 0);
    pieceCtx.setTransform(dpr, 0, 0, dpr, 0, 0);

    const tx = Math.floor(130 + Math.random() * (CANVAS_W - PIECE_SIZE - 156));
    const ty = Math.floor(28 + Math.random() * (CANVAS_H - PIECE_SIZE - 42));
    setTargetX(tx);
    sliderXRef.current = 0;
    applyDragVisuals(0, 0);
    setStatus('idle');

    // Refined coastal horizon twilight artwork
    const themes = [
      { sky: ['#0c1930', '#16355c', '#1e5b7d'], glow: '#38bdf8', hill1: '#0f2847', hill2: '#091a30' },
      { sky: ['#121836', '#28316b', '#1b557a'], glow: '#818cf8', hill1: '#172347', hill2: '#0b1429' },
      { sky: ['#0a1f2e', '#14445c', '#1c6d7a'], glow: '#2dd4bf', hill1: '#0e3042', hill2: '#071d29' },
    ];
    const theme = themes[Math.floor(Math.random() * themes.length)];

    const grad = bgCtx.createLinearGradient(0, 0, 0, CANVAS_H);
    grad.addColorStop(0, theme.sky[0]);
    grad.addColorStop(0.58, theme.sky[1]);
    grad.addColorStop(1, theme.sky[2]);
    bgCtx.fillStyle = grad;
    bgCtx.fillRect(0, 0, CANVAS_W, CANVAS_H);

    // Subtle luminous sun/moon halo
    const sunX = 75 + Math.random() * 210;
    const sunY = 38 + Math.random() * 34;
    const rad = bgCtx.createRadialGradient(sunX, sunY, 4, sunX, sunY, 72);
    rad.addColorStop(0, 'rgba(255, 255, 255, 0.72)');
    rad.addColorStop(0.22, theme.glow + '55');
    rad.addColorStop(1, 'rgba(0,0,0,0)');
    bgCtx.fillStyle = rad;
    bgCtx.fillRect(0, 0, CANVAS_W, CANVAS_H);

    // Subtle geometric constellation dots
    bgCtx.fillStyle = 'rgba(226, 232, 240, 0.35)';
    for (let i = 0; i < 22; i++) {
      bgCtx.beginPath();
      bgCtx.arc(Math.random() * CANVAS_W, Math.random() * (CANVAS_H * 0.55), 0.7 + Math.random() * 1.1, 0, Math.PI * 2);
      bgCtx.fill();
    }

    // Distant smooth ridge
    bgCtx.fillStyle = theme.hill1;
    bgCtx.beginPath();
    bgCtx.moveTo(0, CANVAS_H);
    bgCtx.lineTo(0, 108);
    bgCtx.bezierCurveTo(90, 74, 150, 122, 240, 88);
    bgCtx.bezierCurveTo(300, 68, 330, 102, CANVAS_W, 92);
    bgCtx.lineTo(CANVAS_W, CANVAS_H);
    bgCtx.closePath();
    bgCtx.fill();

    // Foreground ridge
    bgCtx.fillStyle = theme.hill2;
    bgCtx.beginPath();
    bgCtx.moveTo(0, CANVAS_H);
    bgCtx.lineTo(0, 130);
    bgCtx.bezierCurveTo(85, 106, 175, 145, 265, 118);
    bgCtx.bezierCurveTo(315, 105, 342, 126, CANVAS_W, 120);
    bgCtx.lineTo(CANVAS_W, CANVAS_H);
    bgCtx.closePath();
    bgCtx.fill();

    // Delicate security wave lines
    bgCtx.strokeStyle = 'rgba(186, 230, 253, 0.16)';
    bgCtx.lineWidth = 1;
    for (let w = 0; w < 2; w++) {
      bgCtx.beginPath();
      bgCtx.moveTo(0, 134 + w * 14);
      bgCtx.bezierCurveTo(110, 122 + w * 12, 230, 150 + w * 8, CANVAS_W, 132 + w * 12);
      bgCtx.stroke();
    }

    // Decoy faint slot
    const decoyX = tx > CANVAS_W / 2 ? Math.max(28, tx - 92) : Math.min(CANVAS_W - 76, tx + 78);
    const decoyY = Math.max(22, Math.min(CANVAS_H - PIECE_SIZE - 22, ty + (Math.random() > 0.5 ? 16 : -16)));
    bgCtx.save();
    drawPuzzlePath(bgCtx, decoyX, decoyY, PIECE_SIZE, TAB_R);
    bgCtx.fillStyle = 'rgba(255, 255, 255, 0.04)';
    bgCtx.fill();
    bgCtx.strokeStyle = 'rgba(226, 232, 240, 0.18)';
    bgCtx.lineWidth = 1;
    bgCtx.stroke();
    bgCtx.restore();

    // Extract textured piece at x=12
    pieceCtx.clearRect(0, 0, CANVAS_W, CANVAS_H);
    pieceCtx.save();
    pieceCtx.shadowColor = 'rgba(2, 6, 23, 0.65)';
    pieceCtx.shadowBlur = 8;
    pieceCtx.shadowOffsetY = 2;
    drawPuzzlePath(pieceCtx, 12, ty, PIECE_SIZE, TAB_R);
    pieceCtx.fillStyle = '#0f172a';
    pieceCtx.fill();
    pieceCtx.restore();

    pieceCtx.save();
    drawPuzzlePath(pieceCtx, 12, ty, PIECE_SIZE, TAB_R);
    pieceCtx.clip();
    pieceCtx.drawImage(bgCanvas, (tx - 12) * dpr, 0, CANVAS_W * dpr, CANVAS_H * dpr, 0, 0, CANVAS_W, CANVAS_H);
    pieceCtx.restore();

    pieceCtx.save();
    drawPuzzlePath(pieceCtx, 12, ty, PIECE_SIZE, TAB_R);
    pieceCtx.strokeStyle = 'rgba(255, 255, 255, 0.92)';
    pieceCtx.lineWidth = 1.8;
    pieceCtx.stroke();
    pieceCtx.restore();

    // Recessed target slot
    bgCtx.save();
    drawPuzzlePath(bgCtx, tx, ty, PIECE_SIZE, TAB_R);
    bgCtx.fillStyle = 'rgba(2, 6, 23, 0.62)';
    bgCtx.fill();
    bgCtx.strokeStyle = 'rgba(125, 211, 252, 0.85)';
    bgCtx.lineWidth = 1.5;
    bgCtx.stroke();
    bgCtx.restore();
  }, []);

  useEffect(() => {
    renderPuzzle();
  }, [renderPuzzle]);

  const maxSlide = CANVAS_W - PIECE_SIZE - 24;

  const getMaxKnobPx = () => {
    const trackWidth = trackRef.current?.clientWidth || CANVAS_W;
    return Math.max(1, trackWidth - KNOB_W - TRACK_PAD * 2);
  };

  const handlePointerDown = (e: React.PointerEvent<HTMLDivElement>) => {
    if (status === 'success') return;
    e.currentTarget.setPointerCapture(e.pointerId);
    setDragging(true);
    setStatus('idle');
    startClientXRef.current = e.clientX;
    startTimeRef.current = performance.now();
    trailRef.current = [{ x: 0, y: e.clientY, t: 0 }];
  };

  const handlePointerMove = (e: React.PointerEvent<HTMLDivElement>) => {
    if (!dragging || status === 'success') return;
    const maxKnobPx = getMaxKnobPx();
    const clampedKnob = Math.max(0, Math.min(maxKnobPx, e.clientX - startClientXRef.current));
    const dx = (clampedKnob / maxKnobPx) * maxSlide;
    sliderXRef.current = dx;
    applyDragVisuals(clampedKnob, dx);
    trailRef.current.push({ x: dx, y: e.clientY, t: performance.now() - startTimeRef.current });
  };

  const handlePointerUp = () => {
    if (!dragging || status === 'success') return;
    setDragging(false);

    const duration = Math.round(performance.now() - startTimeRef.current);
    const pieceCurrentX = 12 + sliderXRef.current;
    const delta = Math.abs(pieceCurrentX - targetX);
    const hasHumanTrail = trailRef.current.length >= 3 && duration >= 80;

    if (delta <= 9 && hasHumanTrail) {
      setStatus('success');
      setElapsedMs(duration);
      setTimeout(() => onSuccess(), 120);
    } else {
      setStatus('fail');
      setTimeout(() => renderPuzzle(), 450);
    }
  };

  return (
    <div className="space-y-3.5">
      {/* Crisp Retina Canvas Artwork */}
      <div className="relative aspect-[360/168] w-full overflow-hidden rounded-lg border border-slate-200/90 bg-slate-950 shadow-sm dark:border-slate-700/80">
        <canvas ref={bgCanvasRef} className="block h-full w-full select-none" />
        <canvas
          ref={pieceCanvasRef}
          style={{ transform: 'translate3d(0%, 0, 0)', willChange: 'transform' }}
          className="pointer-events-none absolute inset-0 block h-full w-full select-none"
        />

        <button
          type="button"
          onClick={renderPuzzle}
          title="刷新拼图"
          className="absolute right-2.5 top-2.5 inline-flex items-center gap-1 rounded-lg bg-slate-950/65 px-2 py-1 text-[11px] font-medium text-slate-200 backdrop-blur-md transition hover:bg-slate-900/85 hover:text-cyan-300"
        >
          <RefreshCw className="h-3 w-3" />
          换一张
        </button>

        {status === 'success' && (
          <div className="absolute inset-x-0 bottom-0 flex items-center justify-center gap-1.5 bg-emerald-600/95 py-1.5 text-xs font-semibold text-white backdrop-blur-sm">
            <CheckCircle2 className="h-3.5 w-3.5" />
            安全验证通过（{(elapsedMs / 1000).toFixed(1)}s）
          </div>
        )}
        {status === 'fail' && (
          <div className="absolute inset-x-0 bottom-0 flex items-center justify-center gap-1.5 bg-rose-600/95 py-1.5 text-xs font-semibold text-white backdrop-blur-sm">
            <ShieldAlert className="h-3.5 w-3.5" />
            拼图未对齐，请重新拖动
          </div>
        )}
      </div>

      {/* Refined Recessed Slider Track */}
      <div
        ref={trackRef}
        className={`relative flex h-11 select-none items-center overflow-hidden rounded-lg border text-xs transition ${
          status === 'success'
            ? 'border-emerald-500/50 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
            : status === 'fail'
              ? 'border-rose-500/50 bg-rose-500/10 text-rose-600 dark:text-rose-300'
              : 'border-slate-200 bg-slate-100/90 text-slate-500 dark:border-slate-700/90 dark:bg-slate-900/90 dark:text-slate-400'
        }`}
      >
        <div
          ref={fillRef}
          style={{ width: `${KNOB_W / 2 + TRACK_PAD}px` }}
          className={`absolute inset-y-0 left-0 ${
            status === 'success'
              ? 'bg-emerald-500/20'
              : status === 'fail'
                ? 'bg-rose-500/20'
                : 'bg-gradient-to-r from-sky-500/15 to-cyan-500/25'
          }`}
        />

        <span className="pointer-events-none relative z-10 w-full whitespace-nowrap pl-6 text-center text-xs font-medium tracking-wide">
          {status === 'success' ? '拼图验证通过' : dragging ? '' : '向右拖动滑块完成安全拼图'}
        </span>

        <div
          ref={knobRef}
          onPointerDown={handlePointerDown}
          onPointerMove={handlePointerMove}
          onPointerUp={handlePointerUp}
          onPointerCancel={handlePointerUp}
          style={{ left: `${TRACK_PAD}px`, transform: 'translate3d(0px, 0, 0)', willChange: 'transform' }}
          className={`absolute top-1 z-20 flex h-9 w-11 touch-none items-center justify-center rounded-lg transition-colors ${
            status === 'success'
              ? 'cursor-default bg-emerald-500 text-white shadow-md shadow-emerald-500/30'
              : dragging
                ? 'cursor-grabbing bg-sky-500 text-white shadow-lg shadow-sky-500/35 dark:bg-cyan-400 dark:text-slate-950'
                : 'cursor-grab bg-white text-sky-600 shadow-sm ring-1 ring-slate-300/90 hover:text-sky-700 dark:bg-slate-800 dark:text-cyan-300 dark:ring-slate-600'
          }`}
        >
          {status === 'success' ? <CheckCircle2 className="h-4 w-4" /> : <ChevronsRight className="h-4 w-4" />}
        </div>
      </div>
    </div>
  );
};
