import React from 'react';

interface BrandLogoProps {
  className?: string;
  logoUrl?: string;
  background: 'light' | 'dark';
  alt?: string;
}

export const BrandLogo: React.FC<BrandLogoProps> = ({
  className = 'h-10 w-10',
  logoUrl,
  background,
  alt = 'AegisOps 海滩云卫 Logo',
}) => {
  const defaultLogo = background === 'dark' ? '/prism-dark.svg' : '/prism.svg';
  return (
    <img
      src={logoUrl?.trim() || defaultLogo}
      alt={alt}
      className={`shrink-0 object-contain ${className}`}
    />
  );
};
