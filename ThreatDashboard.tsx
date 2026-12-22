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
  CheckCircle2,
  Globe2,
  KeyRound,
  Pause,
  Play,
  Radar,
  ShieldCheck,
  Zap,
} from 'lucide-react';
import type { NavRoute, Severity, ThreatEvent, TrafficPoint } from '../types';
import { ATTACK_VECTOR_BREAKDOWN, GEO_THREATS } from '../data/mockData';
import { KpiCard, SeverityBadge } from './SeverityBadge';

interface ThreatDashboardProps {
  events: ThreatEvent[];
  trafficSeries: TrafficPoint[];
  liveEnabled: boolean;
  onToggleLive: () => void;
  onAcknowledge: (id: string) => void;
  onNavigate: (route: NavRoute) => void;
  isDark: boolean;
}

export function ThreatDashboard({
  events,
  trafficSeries,
  liveEnabled,
  onToggleLive,
  onAcknowledge,
  onNavigate,
  isDark,
}: ThreatDashboardProps) {
  const [severityFilter, setSeverityFilter] = useState<Severity | 'all'>('all');
  const [search, setSearch] = useState('');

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

  const gridColor = isDark ? '#1f2b3f' : '#e2e8f0';
  const tickColor = isDark ? '#64748b' : '#64748b';
  const tooltipStyle = {
    backgroundColor: isDark ? '#0f172a' : '#ffffff',
    border: `1px solid ${isDark ? '#2d3d57' : '#cbd5e1'}`,
    borderRadius: '8px',
    fontSize: '12px',
    color: isDark ? '#f1f5f9' : '#0f172a',
  };

  return (
    <div className="space-y-6">
      {/* Header Banner */}
      <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-end">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-[var(--text-primary)]">
            Threat Overview
          </h1>
          <p className="mt-1 text-sm text-[var(--text-secondary)]">
            Real-time simulated SOC telemetry demonstrating alert triage, attack vectors, and traffic defense.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <span className="inline-flex items-center gap-1.5 rounded-full border border-[var(--border-subtle)] bg-[var(--bg-card)] px-3 py-1 text-xs font-medium text-[var(--text-secondary)]">
            <span className={`h-2 w-2 rounded-full ${liveEnabled ? 'live-dot bg-emerald-500' : 'bg-slate-400'}`} />
            {liveEnabled ? 'Simulated live feed' : 'Feed paused'}
          </span>
          <button
            onClick={onToggleLive}
            className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-card)] px-3 py-1.5 text-xs font-semibold text-[var(--text-primary)] transition-colors hover:border-[var(--border-strong)]"
          >
            {liveEnabled ? <Pause className="h-3.5 w-3.5" /> : <Play className="h-3.5 w-3.5" />}
            {liveEnabled ? 'Pause Stream' : 'Resume Stream'}
          </button>
        </div>
      </div>

      {/* KPI Row */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <KpiCard
          label="Active Unacknowledged Alerts"
          value={unackCount}
          delta={`${criticalCount} critical requiring triage`}
          deltaType={criticalCount > 0 ? 'bad' : 'good'}
          icon={<AlertTriangle className="h-4 w-4" />}
          accentClass="text-rose-500"
        />
        <KpiCard
          label="Blocked Threats (24h)"
          value={blockedTotal.toLocaleString()}
          delta="99.2% mitigated automatically"
          deltaType="good"
          icon={<ShieldCheck className="h-4 w-4" />}
          accentClass="text-emerald-500"
        />
        <KpiCard
          label="Mean Time to Detect"
          value="1.8s"
          delta="Rule engine + WAF correlation"
          deltaType="neutral"
          icon={<Zap className="h-4 w-4" />}
          accentClass="text-sky-500"
        />
        <KpiCard
          label="Posture Score"
          value="87 / 100"
          delta="+4 pts vs last week baseline"
          deltaType="good"
          icon={<Globe2 className="h-4 w-4" />}
          accentClass="text-indigo-500"
        />
      </div>

      {/* Charts Row */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <div className="surface-card p-5 lg:col-span-2">
          <div className="mb-4 flex items-center justify-between gap-2">
            <div>
              <h2 className="text-sm font-semibold text-[var(--text-primary)]">
                Network Traffic & Blocked Events
              </h2>
              <p className="text-xs text-[var(--text-muted)]">
                Total requests inspected vs suspicious and blocked traffic
              </p>
            </div>
            <div className="flex items-center gap-3 text-[11px] text-[var(--text-secondary)]">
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
          <div className="h-64 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={trafficSeries} margin={{ top: 5, right: 10, left: -12, bottom: 0 }}>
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
                <Area
                  type="monotone"
                  dataKey="total"
                  name="Total Requests"
                  stroke="#38bdf8"
                  strokeWidth={2}
                  fill="url(#gradTotal)"
                />
                <Area
                  type="monotone"
                  dataKey="suspicious"
                  name="Suspicious"
                  stroke="#eab308"
                  strokeWidth={1.75}
                  fill="transparent"
                />
                <Area
                  type="monotone"
                  dataKey="blocked"
                  name="Blocked"
                  stroke="#f43f5e"
                  strokeWidth={2}
                  fill="url(#gradBlocked)"
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="surface-card p-5">
          <div className="mb-4">
            <h2 className="text-sm font-semibold text-[var(--text-primary)]">Top Attack Vectors</h2>
            <p className="text-xs text-[var(--text-muted)]">Detected probes by category (24h)</p>
          </div>
          <div className="h-64 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart
                data={ATTACK_VECTOR_BREAKDOWN}
                layout="vertical"
                margin={{ top: 0, right: 16, left: 0, bottom: 0 }}
              >
                <CartesianGrid strokeDasharray="3 3" stroke={gridColor} horizontal={false} />
                <XAxis type="number" stroke={tickColor} fontSize={11} tickLine={false} axisLine={false} />
                <YAxis
                  type="category"
                  dataKey="name"
                  width={118}
                  stroke={tickColor}
                  fontSize={11}
                  tickLine={false}
                  axisLine={false}
                />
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

      {/* Live Alerts Table + Origin Breakdown */}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-3">
        <div className="surface-card overflow-hidden xl:col-span-2">
          <div className="flex flex-col justify-between gap-3 border-b border-[var(--border-subtle)] p-4 sm:flex-row sm:items-center">
            <div>
              <h2 className="text-sm font-semibold text-[var(--text-primary)]">Live Security Alerts</h2>
              <p className="text-xs text-[var(--text-muted)]">
                Filter and acknowledge simulated SOC detections
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <input
                type="text"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search IP, type, target..."
                className="surface-elevated w-44 px-2.5 py-1.5 text-xs text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus:border-sky-500 focus:outline-none"
              />
              <select
                value={severityFilter}
                onChange={(e) => setSeverityFilter(e.target.value as Severity | 'all')}
                className="surface-elevated px-2.5 py-1.5 text-xs text-[var(--text-primary)] focus:border-sky-500 focus:outline-none"
              >
                <option value="all">All Severities</option>
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
              </select>
            </div>
          </div>

          <div className="overflow-x-auto">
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
                    className={`animate-slide-in transition-colors hover:bg-[var(--bg-elevated)]/50 ${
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
                      <p
                        className="font-mono-code mt-0.5 truncate text-[10px] text-[var(--text-muted)]"
                        title={evt.target}
                      >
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
                          onClick={() => onAcknowledge(evt.id)}
                          className="rounded border border-[var(--border-subtle)] px-2 py-1 text-[11px] font-medium text-[var(--text-secondary)] transition-colors hover:border-sky-500/50 hover:text-sky-500"
                          title="Acknowledge alert"
                        >
                          Ack
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
                {filteredEvents.length === 0 && (
                  <tr>
                    <td colSpan={6} className="px-4 py-8 text-center text-xs text-[var(--text-muted)]">
                      No events match the current filter.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>

        {/* Source Countries + Quick Launch */}
        <div className="space-y-4">
          <div className="surface-card p-5">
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
                    <div
                      className="h-full rounded-full bg-sky-500"
                      style={{ width: `${row.pct * 3}%` }}
                    />
                  </div>
                </div>
              ))}
            </div>
          </div>

          <div className="surface-card p-5">
            <h2 className="mb-3 text-sm font-semibold text-[var(--text-primary)]">Quick Launch</h2>
            <div className="space-y-2">
              {[
                { route: 'password' as NavRoute, title: 'Password Strength Lab', icon: <KeyRound className="h-4 w-4 text-emerald-500" /> },
                { route: 'ports' as NavRoute, title: 'Run Port Scan', icon: <Radar className="h-4 w-4 text-sky-500" /> },
                { route: 'learn-security' as NavRoute, title: 'Learn OWASP & Security', icon: <ShieldCheck className="h-4 w-4 text-rose-500" /> },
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
    </div>
  );
}
