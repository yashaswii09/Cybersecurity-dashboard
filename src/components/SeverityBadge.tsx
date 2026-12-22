import React from 'react';
import type { Severity } from '../types';

const SEVERITY_STYLES: Record<Severity, { bg: string; text: string; border: string; dot: string }> = {
  critical: {
    bg: 'bg-rose-500/12',
    text: 'text-rose-500 dark:text-rose-400',
    border: 'border-rose-500/30',
    dot: 'bg-rose-500',
  },
  high: {
    bg: 'bg-orange-500/12',
    text: 'text-orange-600 dark:text-orange-400',
    border: 'border-orange-500/30',
    dot: 'bg-orange-500',
  },
  medium: {
    bg: 'bg-amber-500/12',
    text: 'text-amber-600 dark:text-amber-400',
    border: 'border-amber-500/30',
    dot: 'bg-amber-500',
  },
  low: {
    bg: 'bg-emerald-500/12',
    text: 'text-emerald-600 dark:text-emerald-400',
    border: 'border-emerald-500/30',
    dot: 'bg-emerald-500',
  },
  info: {
    bg: 'bg-sky-500/12',
    text: 'text-sky-600 dark:text-sky-400',
    border: 'border-sky-500/30',
    dot: 'bg-sky-500',
  },
};

export function SeverityBadge({ severity, label }: { severity: Severity; label?: string }) {
  const s = SEVERITY_STYLES[severity];
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wide ${s.bg} ${s.text} ${s.border}`}
    >
      <span className={`h-1.5 w-1.5 rounded-full ${s.dot}`} />
      {label ?? severity}
    </span>
  );
}

export function KpiCard({
  label,
  value,
  delta,
  deltaType = 'neutral',
  icon,
  accentClass = 'text-sky-500',
}: {
  label: string;
  value: string | number;
  delta?: string;
  deltaType?: 'good' | 'bad' | 'neutral';
  icon: React.ReactNode;
  accentClass?: string;
}) {
  const deltaColor =
    deltaType === 'good'
      ? 'text-emerald-600 dark:text-emerald-400'
      : deltaType === 'bad'
        ? 'text-rose-600 dark:text-rose-400'
        : 'text-[var(--text-muted)]';

  return (
    <div className="surface-card p-4 transition-colors hover:border-[var(--border-strong)]">
      <div className="flex items-start justify-between gap-3">
        <div>
          <p className="text-xs font-medium text-[var(--text-secondary)]">{label}</p>
          <p className="mt-1.5 text-2xl font-bold tracking-tight tabular-nums text-[var(--text-primary)]">
            {value}
          </p>
        </div>
        <div className={`surface-elevated flex h-9 w-9 shrink-0 items-center justify-center ${accentClass}`}>
          {icon}
        </div>
      </div>
      {delta && <p className={`mt-2 text-xs font-medium ${deltaColor}`}>{delta}</p>}
    </div>
  );
}
