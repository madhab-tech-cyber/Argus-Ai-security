import React from 'react';

export type ProvenanceLabel = 'LIVE' | 'TEST' | 'SIMULATED' | 'IMPORTED' | 'UNAVAILABLE';

const PROVENANCE_CONFIG: Record<ProvenanceLabel, { label: string; className: string }> = {
  LIVE:        { label: 'LIVE',        className: 'bg-emerald-500/20 text-emerald-400 border border-emerald-500/30' },
  TEST:        { label: 'TEST',        className: 'bg-blue-500/20 text-blue-400 border border-blue-500/30' },
  SIMULATED:   { label: 'SIMULATED',   className: 'bg-amber-500/20 text-amber-400 border border-amber-500/30' },
  IMPORTED:    { label: 'IMPORTED',    className: 'bg-purple-500/20 text-purple-400 border border-purple-500/30' },
  UNAVAILABLE: { label: 'UNAVAILABLE', className: 'bg-slate-500/20 text-slate-500 border border-slate-500/30' },
};

interface ProvenanceBadgeProps {
  label: ProvenanceLabel | string;
  className?: string;
}

export const ProvenanceBadge: React.FC<ProvenanceBadgeProps> = ({ label, className = '' }) => {
  const normalized = (label?.toUpperCase() || 'UNAVAILABLE') as ProvenanceLabel;
  const config = PROVENANCE_CONFIG[normalized] || PROVENANCE_CONFIG.UNAVAILABLE;
  return (
    <span className={`inline-flex items-center px-1.5 py-0.5 rounded text-[10px] font-mono font-bold tracking-widest ${config.className} ${className}`}>
      {config.label}
    </span>
  );
};
