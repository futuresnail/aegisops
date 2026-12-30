import React from 'react';

interface BrandLogoProps {
  className?: string;
  logoUrl?: string;
  alt?: string;
}

export const BrandLogo: React.FC<BrandLogoProps> = ({
  className = 'h-10 w-10',
  logoUrl,
  alt = 'AegisOps 海滩云卫 Logo',
}) => {
  if (logoUrl && logoUrl.trim()) {
    return (
      <img
        src={logoUrl}
        alt={alt}
        className={`shrink-0 object-contain ${className}`}
      />
    );
  }

  return (
    <svg
      viewBox="0 0 64 64"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className={`shrink-0 ${className}`}
      aria-label={alt}
    >
      <defs>
        <linearGradient id="aegisLogoBg" x1="6" y1="4" x2="58" y2="60" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#0ea5e9" />
          <stop offset="52%" stopColor="#0284c7" />
          <stop offset="100%" stopColor="#1e3a8a" />
        </linearGradient>
        <linearGradient id="aegisLogoWave" x1="16" y1="36" x2="48" y2="48" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#67e8f9" />
          <stop offset="100%" stopColor="#e0f2fe" />
        </linearGradient>
      </defs>
      <rect width="64" height="64" rx="15" fill="url(#aegisLogoBg)" />
      <path
        d="M32 10.5L50 17.5V31.2C50 42.6 42.2 50.9 32 54.5C21.8 50.9 14 42.6 14 31.2V17.5L32 10.5Z"
        fill="rgba(255,255,255,0.12)"
        stroke="rgba(255,255,255,0.9)"
        strokeWidth="2.4"
        strokeLinejoin="round"
      />
      <path
        d="M32 19L41.5 39H36.6L34.7 34.8H29.3L27.4 39H22.5L32 19ZM32 25.4L30.2 31.2H33.8L32 25.4Z"
        fill="#ffffff"
      />
      <path
        d="M19.5 41.2C23.5 38.6 27.6 38.6 31.8 41.2C36 43.8 40.2 43.8 44.5 40.8"
        stroke="url(#aegisLogoWave)"
        strokeWidth="2.8"
        strokeLinecap="round"
      />
    </svg>
  );
};
