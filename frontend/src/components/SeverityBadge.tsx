import React from 'react';
import { AlertTriangle, CheckCircle2, HelpCircle, ShieldAlert } from 'lucide-react';
import type { VerdictLevel } from '../types/kavach';

interface SeverityBadgeProps {
  verdict: VerdictLevel;
  size?: 'sm' | 'md' | 'lg';
}

export const SeverityBadge: React.FC<SeverityBadgeProps> = ({
  verdict,
  size = 'sm',
}) => {
  const styles: Record<
    VerdictLevel,
    { bg: string; text: string; border: string; icon: React.ReactNode }
  > = {
    SAFE: {
      bg: 'bg-emerald-500/15',
      text: 'text-emerald-400',
      border: 'border-emerald-500/35',
      icon: <CheckCircle2 className="h-3.5 w-3.5" />,
    },
    SUSPICIOUS: {
      bg: 'bg-amber-500/15',
      text: 'text-amber-400',
      border: 'border-amber-500/35',
      icon: <AlertTriangle className="h-3.5 w-3.5" />,
    },
    'CRITICAL SCAM': {
      bg: 'bg-red-500/15',
      text: 'text-red-400',
      border: 'border-red-500/40',
      icon: <ShieldAlert className="h-3.5 w-3.5" />,
    },
    UNVERIFIED: {
      bg: 'bg-slate-500/15',
      text: 'text-slate-300',
      border: 'border-slate-500/35',
      icon: <AlertTriangle className="h-3.5 w-3.5" />,
    },
    NEEDS_CONTEXT: {
      bg: 'bg-sky-500/15',
      text: 'text-sky-300',
      border: 'border-sky-400/35',
      icon: <HelpCircle className="h-3.5 w-3.5" />,
    },
    UNKNOWN: {
      bg: 'bg-sky-500/15',
      text: 'text-sky-300',
      border: 'border-sky-400/35',
      icon: <HelpCircle className="h-3.5 w-3.5" />,
    },
  };

  const s = styles[verdict] ?? styles.UNVERIFIED;
  const padding =
    size === 'lg'
      ? 'px-3.5 py-1.5 text-sm'
      : size === 'md'
        ? 'px-2.5 py-1 text-xs'
        : 'px-2 py-0.5 text-[11px]';

  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border font-semibold tracking-wide uppercase ${s.bg} ${s.text} ${s.border} ${padding}`}
    >
      {s.icon}
      <span>{verdict}</span>
    </span>
  );
};
