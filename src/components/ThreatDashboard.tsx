import { useMemo, useState } from 'react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import {
  AlertTriangle,
  ArrowRight,
  CheckCheck,
  CheckCircle2,
  Copy,
  Download,
  Globe2,
  KeyRound,
  Link2,
  LockKeyhole,
  Pause,
  Play,
  Radar,
  ShieldCheck,
  X,
  Zap,
} from 'lucide-react';
import type { NavRoute, Severity, ThreatEvent, TrafficPoint } from '../types';
import { ATTACK_VECTOR_BREAKDOWN, GEO_THREATS } from '../data/mockData';
import { copyToClipboard, downloadFile, toCsv } from '../utils/exportUtils';
import { KpiCard, SeverityBadge } from './SeverityBadge';

interface ThreatDashboardProps {
  events: ThreatEvent[];
  trafficSeries: TrafficPoint[];
  liveEnabled: boolean;
  onToggleLive: () => void;
  onAcknowledge: (id: string) => void;
  onAcknowledgeAll: () => void;
  onNavigate: (route: NavRoute) => void;
  onNotify: (msg: string) => void;
  isDark: boolean;
}

export function ThreatDashboard({
  events,
  trafficSeries,
  liveEnabled,
  onToggleLive,
  onAcknowledge,
  onAcknowledgeAll,
  onNavigate,
  onNotify,
  isDark,
}: ThreatDashboardProps) {
  const [severityFilter, setSeverityFilter] = useState<Severity | 'all'>('all');
  const [search, setSearch] = useState('');
  const [selectedEvent, setSelectedEvent] = useState<ThreatEvent | null>(null);

  const unackCount = useMemo(() => events.filter((e) => !e.acknowledged).length, [events]);
  const criticalCount = useMemo(
    () => events.filter((e) => e.severity === 'critical' && !e.acknowledged).length,
    [events]
  );
  const blockedTotal = useMemo(
    () => trafficSeries.reduce((acc, p) => acc + p.blocked, 0),
    [trafficSeries]
  );

  const filteredEvents = useMemo(() => {
    return events.filter((e) => {
      if (severityFilter !== 'all' && e.severity !== severityFilter) return false;
      if (search.trim()) {
        const q = search.toLowerCase();
        return (
          e.type.toLowerCase().includes(q) ||
          e.sourceIp.toLowerCase().includes(q) ||
          e.target.toLowerCase().includes(q) ||
          e.summary.toLowerCase().includes(q)
        );
      }
      return true;
    });
  }, [events, severityFilter, search]);

  const exportCsv = () => {
    const csv = toCsv(
      filteredEvents.map((e) => ({
        time: e.timestamp,
        severity: e.severity,
        type: e.type,
        sourceIp: e.sourceIp,
        country: e.country,
        target: e.target,
        protocol: e.protocol,
        action: e.action,
        acknowledged: Boolean(e.acknowledged),
        summary: e.summary,
      }))
    );
    downloadFile(csv, `aegissec-alerts-${Date.now()}.csv`, 'text/csv;charset=utf-8');
    onNotify('Alerts exported as CSV');
  };

  const gridColor = isDark ? '#1f2b3f' : '#e2e8f0';
  const tickColor = '#64748b';
  const tooltipStyle = {
    backgroundColor: isDark ? '#0f172a' : '#ffffff',
    border: `1px solid ${isDark ? '#2d3d57' : '#cbd5e1'}`,
    borderRadius: '8px',
    fontSize: '12px',
    color: isDark ? '#f1f5f9' : '#0f172a',
  };

  return (
    <div className="space-y-5 sm:space-y-6">
      {/* Header Banner */}
      <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-end">
        <div>
          <h1 className="text-xl font-bold tracking-tight text-[var(--text-primary)] sm:text-2xl">
            Threat Overview
          </h1>
          <p className="mt-1 text-xs text-[var(--text-secondary)] sm:text-sm">
            Real-time simulated SOC telemetry with responsive alert inspection, triage, and CSV export.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <span className="inline-flex items-center gap-1.5 rounded-full border border-[var(--border-subtle)] bg-[var(--bg-card)] px-3 py-1 text-xs font-medium text-[var(--text-secondary)]">
            <span className={`h-2 w-2 rounded-full ${liveEnabled ? 'live-dot bg-emerald-500' : 'bg-slate-400'}`} />
            {liveEnabled ? 'Simulated live' : 'Paused'}
          </span>
          <button
            onClick={onToggleLive}
            className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-card)] px-3 py-1.5 text-xs font-semibold text-[var(--text-primary)] transition-colors hover:border-[var(--border-strong)]"
          >
            {liveEnabled ? <Pause className="h-3.5 w-3.5" /> : <Play className="h-3.5 w-3.5" />}
            {liveEnabled ? 'Pause' : 'Resume'}
          </button>
          <button
            onClick={exportCsv}
            className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-card)] px-3 py-1.5 text-xs font-semibold text-[var(--text-secondary)] hover:border-sky-500/40 hover:text-[var(--text-primary)]"
          >
            <Download className="h-3.5 w-3.5" />
            Export CSV
          </button>
        </div>
      </div>

      {/* KPI Row */}
      <div className="grid grid-cols-2 gap-3 sm:gap-4 xl:grid-cols-4">
        <KpiCard
          label="Active Alerts"
          value={unackCount}
          delta={`${criticalCount} critical pending`}
          deltaType={criticalCount > 0 ? 'bad' : 'good'}
          icon={<AlertTriangle className="h-4 w-4" />}
          accentClass="text-rose-500"
        />
        <KpiCard
          label="Blocked (24h)"
          value={blockedTotal.toLocaleString()}
          delta="99.2% auto-mitigated"
          deltaType="good"
          icon={<ShieldCheck className="h-4 w-4" />}
          accentClass="text-emerald-500"
        />
        <KpiCard
          label="Mean Detect Time"
          value="1.8s"
          delta="WAF + rule engine"
          deltaType="neutral"
          icon={<Zap className="h-4 w-4" />}
          accentClass="text-sky-500"
        />
        <KpiCard
          label="Posture Score"
          value="87 / 100"
          delta="+4 pts vs last week"
          deltaType="good"
          icon={<Globe2 className="h-4 w-4" />}
          accentClass="text-indigo-500"
        />
      </div>

      {/* Charts Row */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <div className="surface-card p-4 sm:p-5 lg:col-span-2">
          <div className="mb-4 flex flex-col justify-between gap-2 sm:flex-row sm:items-center">
            <div>
              <h2 className="text-sm font-semibold text-[var(--text-primary)]">
                Network Traffic & Blocked Events
              </h2>
              <p className="text-xs text-[var(--text-muted)]">
                Inspected requests vs suspicious and blocked traffic
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-3 text-[11px] text-[var(--text-secondary)]">
              <span className="flex items-center gap-1.5">
                <span className="h-2 w-2 rounded-full bg-sky-500" /> Total
              </span>
              <span className="flex items-center gap-1.5">
                <span className="h-2 w-2 rounded-full bg-amber-500" /> Suspicious
              </span>
              <span className="flex items-center gap-1.5">
                <span className="h-2 w-2 rounded-full bg-rose-500" /> Blocked
              </span>
            </div>
          </div>
          <div className="h-56 w-full sm:h-64">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={trafficSeries} margin={{ top: 5, right: 8, left: -16, bottom: 0 }}>
                <defs>
                  <linearGradient id="gradTotal" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#38bdf8" stopOpacity={0.28} />
                    <stop offset="95%" stopColor="#38bdf8" stopOpacity={0} />
                  </linearGradient>
                  <linearGradient id="gradBlocked" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#f43f5e" stopOpacity={0.35} />
                    <stop offset="95%" stopColor="#f43f5e" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke={gridColor} vertical={false} />
                <XAxis dataKey="time" stroke={tickColor} fontSize={11} tickLine={false} axisLine={false} />
                <YAxis stroke={tickColor} fontSize={11} tickLine={false} axisLine={false} />
                <Tooltip contentStyle={tooltipStyle} />
                <Area type="monotone" dataKey="total" name="Total" stroke="#38bdf8" strokeWidth={2} fill="url(#gradTotal)" />
                <Area type="monotone" dataKey="suspicious" name="Suspicious" stroke="#eab308" strokeWidth={1.75} fill="transparent" />
                <Area type="monotone" dataKey="blocked" name="Blocked" stroke="#f43f5e" strokeWidth={2} fill="url(#gradBlocked)" />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="surface-card p-4 sm:p-5">
          <div className="mb-4">
            <h2 className="text-sm font-semibold text-[var(--text-primary)]">Top Attack Vectors</h2>
            <p className="text-xs text-[var(--text-muted)]">Detected probes by category (24h)</p>
          </div>
          <div className="h-56 w-full sm:h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={ATTACK_VECTOR_BREAKDOWN} layout="vertical" margin={{ top: 0, right: 12, left: 0, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke={gridColor} horizontal={false} />
                <XAxis type="number" stroke={tickColor} fontSize={11} tickLine={false} axisLine={false} />
                <YAxis type="category" dataKey="name" width={114} stroke={tickColor} fontSize={11} tickLine={false} axisLine={false} />
                <Tooltip contentStyle={tooltipStyle} />
                <Bar dataKey="count" name="Events" radius={[0, 4, 4, 0]} barSize={16}>
                  {ATTACK_VECTOR_BREAKDOWN.map((entry) => (
                    <Cell key={entry.name} fill={entry.color} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Live Alerts + Origins */}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-3">
        <div className="surface-card overflow-hidden xl:col-span-2">
          <div className="flex flex-col justify-between gap-3 border-b border-[var(--border-subtle)] p-4 sm:flex-row sm:items-center">
            <div>
              <h2 className="text-sm font-semibold text-[var(--text-primary)]">Live Security Alerts</h2>
              <p className="text-xs text-[var(--text-muted)]">Tap any alert to inspect full details & IOCs</p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <input
                type="text"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search IP, type..."
                className="surface-elevated w-36 px-2.5 py-1.5 text-xs text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus:border-sky-500 focus:outline-none sm:w-40"
              />
              <select
                value={severityFilter}
                onChange={(e) => setSeverityFilter(e.target.value as Severity | 'all')}
                className="surface-elevated px-2.5 py-1.5 text-xs text-[var(--text-primary)] focus:border-sky-500 focus:outline-none"
              >
                <option value="all">All</option>
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
              </select>
              {unackCount > 0 && (
                <button
                  onClick={onAcknowledgeAll}
                  className="inline-flex items-center gap-1 rounded-lg border border-[var(--border-subtle)] px-2.5 py-1.5 text-xs font-semibold text-sky-500 hover:border-sky-500/40"
                >
                  <CheckCheck className="h-3.5 w-3.5" />
                  Ack All
                </button>
              )}
            </div>
          </div>

          {/* Mobile Stacked Cards */}
          <div className="divide-y divide-[var(--border-subtle)] md:hidden">
            {filteredEvents.slice(0, 10).map((evt) => (
              <div
                key={evt.id}
                onClick={() => setSelectedEvent(evt)}
                className={`cursor-pointer p-3.5 active:bg-[var(--bg-elevated)]/60 ${evt.acknowledged ? 'opacity-60' : ''}`}
              >
                <div className="flex items-center justify-between gap-2">
                  <SeverityBadge severity={evt.severity} />
                  <span className="font-mono-code text-[11px] text-[var(--text-muted)]">{evt.timestamp}</span>
                </div>
                <p className="mt-1.5 text-xs font-semibold text-[var(--text-primary)]">{evt.type}</p>
                <p className="font-mono-code mt-0.5 truncate text-[11px] text-[var(--text-muted)]">{evt.target}</p>
                <div className="mt-2 flex items-center justify-between gap-2">
                  <span className="font-mono-code text-[11px] text-[var(--text-secondary)]">
                    {evt.sourceIp} ({evt.country})
                  </span>
                  {evt.acknowledged ? (
                    <span className="inline-flex items-center gap-1 text-[11px] text-emerald-500">
                      <CheckCircle2 className="h-3.5 w-3.5" /> Ack
                    </span>
                  ) : (
                    <button
                      onClick={(e) => {
                        e.stopPropagation();
                        onAcknowledge(evt.id);
                      }}
                      className="rounded border border-[var(--border-subtle)] px-2.5 py-1 text-[11px] font-semibold text-[var(--text-secondary)]"
                    >
                      Ack
                    </button>
                  )}
                </div>
              </div>
            ))}
          </div>

          {/* Desktop Table */}
          <div className="hidden overflow-x-auto md:block">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-[var(--border-subtle)] bg-[var(--bg-elevated)]/60 text-[10px] uppercase tracking-wider text-[var(--text-muted)]">
                <tr>
                  <th className="px-3 py-2.5 font-semibold">Time</th>
                  <th className="px-2.5 py-2.5 font-semibold">Severity</th>
                  <th className="px-2.5 py-2.5 font-semibold">Event & Target</th>
                  <th className="px-2.5 py-2.5 font-semibold">Source IP</th>
                  <th className="px-2.5 py-2.5 font-semibold">Action</th>
                  <th className="px-3 py-2.5 text-right font-semibold">Triage</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border-subtle)]">
                {filteredEvents.slice(0, 10).map((evt) => (
                  <tr
                    key={evt.id}
                    onClick={() => setSelectedEvent(evt)}
                    className={`animate-slide-in cursor-pointer transition-colors hover:bg-[var(--bg-elevated)]/50 ${
                      evt.acknowledged ? 'opacity-55' : ''
                    }`}
                  >
                    <td className="font-mono-code whitespace-nowrap px-3 py-2.5 text-[11px] text-[var(--text-muted)]">
                      {evt.timestamp}
                    </td>
                    <td className="whitespace-nowrap px-2.5 py-2.5">
                      <SeverityBadge severity={evt.severity} />
                    </td>
                    <td className="max-w-[185px] px-2.5 py-2.5">
                      <p className="truncate font-medium text-[var(--text-primary)]" title={evt.type}>
                        {evt.type}
                      </p>
                      <p className="font-mono-code mt-0.5 truncate text-[10px] text-[var(--text-muted)]" title={evt.target}>
                        {evt.target}
                      </p>
                    </td>
                    <td className="font-mono-code whitespace-nowrap px-2.5 py-2.5 text-[11px] text-[var(--text-secondary)]">
                      {evt.sourceIp}{' '}
                      <span className="ml-0.5 rounded bg-[var(--bg-elevated)] px-1 py-0.5 text-[10px] text-[var(--text-muted)]">
                        {evt.country}
                      </span>
                    </td>
                    <td className="whitespace-nowrap px-2.5 py-2.5">
                      <span className="rounded bg-[var(--bg-elevated)] px-1.5 py-0.5 text-[10px] font-medium text-[var(--text-secondary)]">
                        {evt.action}
                      </span>
                    </td>
                    <td className="whitespace-nowrap px-3 py-2.5 text-right">
                      {evt.acknowledged ? (
                        <span className="inline-flex items-center gap-1 text-[11px] text-emerald-500">
                          <CheckCircle2 className="h-3.5 w-3.5" /> Ack
                        </span>
                      ) : (
                        <button
                          onClick={(e) => {
                            e.stopPropagation();
                            onAcknowledge(evt.id);
                          }}
                          className="rounded border border-[var(--border-subtle)] px-2 py-1 text-[11px] font-medium text-[var(--text-secondary)] transition-colors hover:border-sky-500/50 hover:text-sky-500"
                        >
                          Ack
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {filteredEvents.length === 0 && (
            <p className="px-4 py-8 text-center text-xs text-[var(--text-muted)]">
              No events match the current filter.
            </p>
          )}
        </div>

        {/* Source Countries + Quick Launch */}
        <div className="space-y-4">
          <div className="surface-card p-4 sm:p-5">
            <h2 className="text-sm font-semibold text-[var(--text-primary)]">Top Threat Origins</h2>
            <p className="mb-4 text-xs text-[var(--text-muted)]">Simulated source IP distribution</p>
            <div className="space-y-3">
              {GEO_THREATS.map((row) => (
                <div key={row.code} className="space-y-1">
                  <div className="flex items-center justify-between text-xs">
                    <span className="flex items-center gap-2 text-[var(--text-secondary)]">
                      <span className="font-mono-code w-6 rounded bg-[var(--bg-elevated)] py-0.5 text-center text-[10px] font-semibold text-[var(--text-muted)]">
                        {row.code}
                      </span>
                      {row.country}
                    </span>
                    <span className="font-mono-code text-[11px] text-[var(--text-primary)] tabular-nums">
                      {row.events.toLocaleString()} ({row.pct}%)
                    </span>
                  </div>
                  <div className="h-1.5 w-full overflow-hidden rounded-full bg-[var(--bg-elevated)]">
                    <div className="h-full rounded-full bg-sky-500" style={{ width: `${row.pct * 3}%` }} />
                  </div>
                </div>
              ))}
            </div>
          </div>

          <div className="surface-card p-4 sm:p-5">
            <h2 className="mb-3 text-sm font-semibold text-[var(--text-primary)]">Quick Launch</h2>
            <div className="space-y-2">
              {[
                { route: 'toolkit' as NavRoute, title: 'Crypto & JWT Toolkit', icon: <LockKeyhole className="h-4 w-4 text-purple-500" /> },
                { route: 'phishing' as NavRoute, title: 'URL & Phishing Check', icon: <Link2 className="h-4 w-4 text-amber-500" /> },
                { route: 'password' as NavRoute, title: 'Password Strength Lab', icon: <KeyRound className="h-4 w-4 text-emerald-500" /> },
                { route: 'ports' as NavRoute, title: 'Run Port Scan', icon: <Radar className="h-4 w-4 text-sky-500" /> },
              ].map((item) => (
                <button
                  key={item.route}
                  onClick={() => onNavigate(item.route)}
                  className="surface-elevated flex w-full items-center justify-between px-3 py-2.5 text-xs font-medium text-[var(--text-primary)] transition-colors hover:border-sky-500/40"
                >
                  <span className="flex items-center gap-2.5">
                    {item.icon}
                    {item.title}
                  </span>
                  <ArrowRight className="h-3.5 w-3.5 text-[var(--text-muted)]" />
                </button>
              ))}
            </div>
          </div>
        </div>
      </div>

      {/* Alert Detail Modal */}
      {selectedEvent && (
        <div
          className="fixed inset-0 z-50 flex items-end justify-center bg-black/60 p-0 backdrop-blur-[2px] sm:items-center sm:p-4"
          onClick={() => setSelectedEvent(null)}
        >
          <div
            className="surface-card w-full max-w-lg rounded-b-none p-5 shadow-2xl sm:rounded-xl"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-start justify-between gap-3">
              <div>
                <SeverityBadge severity={selectedEvent.severity} />
                <h3 className="mt-2 text-base font-bold text-[var(--text-primary)]">{selectedEvent.type}</h3>
                <p className="font-mono-code text-xs text-[var(--text-muted)]">{selectedEvent.timestamp} · {selectedEvent.protocol}</p>
              </div>
              <button
                onClick={() => setSelectedEvent(null)}
                className="rounded-md p-1 text-[var(--text-muted)] hover:text-[var(--text-primary)]"
                aria-label="Close alert details"
              >
                <X className="h-5 w-5" />
              </button>
            </div>
            <p className="mt-3 text-xs leading-relaxed text-[var(--text-secondary)]">{selectedEvent.summary}</p>
            <div className="mt-4 grid grid-cols-1 gap-2 sm:grid-cols-2">
              <div className="surface-elevated p-3">
                <p className="text-[10px] uppercase text-[var(--text-muted)]">Source IP</p>
                <div className="mt-1 flex items-center justify-between gap-2">
                  <span className="font-mono-code text-xs font-semibold text-[var(--text-primary)]">
                    {selectedEvent.sourceIp} ({selectedEvent.country})
                  </span>
                  <button
                    onClick={async () => {
                      await copyToClipboard(selectedEvent.sourceIp);
                      onNotify('Source IP copied');
                    }}
                    className="text-[var(--text-muted)] hover:text-sky-500"
                    aria-label="Copy source IP"
                  >
                    <Copy className="h-3.5 w-3.5" />
                  </button>
                </div>
              </div>
              <div className="surface-elevated p-3">
                <p className="text-[10px] uppercase text-[var(--text-muted)]">Automated Action</p>
                <p className="mt-1 text-xs font-semibold text-emerald-500">{selectedEvent.action}</p>
              </div>
            </div>
            <div className="surface-elevated mt-2 p-3">
              <p className="text-[10px] uppercase text-[var(--text-muted)]">Target Resource</p>
              <p className="font-mono-code mt-1 break-all text-xs text-[var(--text-primary)]">{selectedEvent.target}</p>
            </div>
            <div className="mt-4 flex flex-wrap justify-end gap-2">
              <button
                onClick={async () => {
                  await copyToClipboard(`sudo ufw deny from ${selectedEvent.sourceIp} to any`);
                  onNotify('UFW block rule copied');
                }}
                className="rounded-lg border border-[var(--border-subtle)] px-3 py-2 text-xs font-semibold text-[var(--text-secondary)] hover:border-sky-500/40"
              >
                Copy UFW Rule
              </button>
              {!selectedEvent.acknowledged && (
                <button
                  onClick={() => {
                    onAcknowledge(selectedEvent.id);
                    setSelectedEvent({ ...selectedEvent, acknowledged: true });
                    onNotify('Alert acknowledged');
                  }}
                  className="rounded-lg bg-sky-500 px-3.5 py-2 text-xs font-semibold text-white hover:bg-sky-600"
                >
                  Acknowledge Alert
                </button>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
