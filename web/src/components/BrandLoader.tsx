import React from 'react';
import { BrandLogo } from './BrandLogo';
import { DEFAULT_SITE_BRANDING, SiteBrandingDTO } from '../lib/apiClient';
import { ThemeMode } from '../types';

interface BrandLoaderProps {
  variant?: 'fullscreen' | 'panel';
  theme?: ThemeMode;
  branding?: SiteBrandingDTO;
  title?: string;
  subtitle?: string;
}

export const BrandLoader: React.FC<BrandLoaderProps> = ({
  variant = 'panel',
  theme = 'dark',
  branding = DEFAULT_SITE_BRANDING,
  title,
  subtitle = '正在加载控制台视图...',
}) => {
  const displayTitle = title || branding.site_name?.trim() || 'AegisOps';
  const isFullscreen = variant === 'fullscreen';

  return (
    <div
      className={
        isFullscreen
          ? 'fixed inset-0 z-50 flex flex-col items-center justify-center bg-[#f6f5fa] text-slate-900 transition-colors dark:bg-[#060a13] dark:text-slate-100'
          : 'flex min-h-[380px] w-full flex-col items-center justify-center rounded-[12px] py-16'
      }
      role="status"
      aria-live="polite"
    >
      <div className="relative flex items-center justify-center">
        <div
          className="pointer-events-none absolute -inset-4 rounded-full opacity-55 blur-xl dark:opacity-70"
          style={{
            background:
              'radial-gradient(circle, rgba(99,102,241,0.34) 0%, rgba(56,189,248,0.2) 52%, transparent 75%)',
          }}
        />
        <div className="aegis-logo-breathe relative rounded-2xl border border-slate-200/80 bg-white/90 p-2.5 shadow-[0_12px_36px_-12px_rgba(99,102,241,0.35)] backdrop-blur-md dark:border-slate-700/60 dark:bg-slate-900/80 dark:shadow-[0_16px_42px_-12px_rgba(56,189,248,0.28)]">
          <BrandLogo
            logoUrl={branding.logo_url}
            alt={displayTitle}
            className={isFullscreen ? 'h-12 w-12 rounded-xl' : 'h-10 w-10 rounded-xl'}
            background={theme}
          />
        </div>
      </div>

      <strong
        className={`mt-4 font-semibold tracking-tight text-[#16294a] dark:text-slate-100 ${
          isFullscreen ? 'text-[22px]' : 'text-[16px]'
        }`}
      >
        {displayTitle}
      </strong>
      <span className="mt-1 text-[13px] text-[#576b86] dark:text-slate-400">{subtitle}</span>

      <div className="aegis-boot-track mt-5" aria-hidden="true">
        <div className="aegis-boot-bar" />
      </div>
    </div>
  );
};

export const TopProgressBar: React.FC<{ active: boolean }> = ({ active }) => {
  if (!active) return null;
  return (
    <div className="pointer-events-none fixed left-0 right-0 top-0 z-[100] h-[2px] overflow-hidden bg-transparent">
      <div className="aegis-top-bar h-full w-full" />
    </div>
  );
};
