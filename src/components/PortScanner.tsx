import { useEffect, useState } from 'react';
import { Download, Info, Play, Radar, Server, ShieldAlert } from 'lucide-react';
import type { PortScanResult, Severity } from '../types';
import { PORT_LAB_PROFILES } from '../data/mockData';
import { downloadFile, toCsv } from '../utils/exportUtils';
import { SeverityBadge } from './SeverityBadge';

const PORT_GUIDANCE: Record<number, { risk: Severity; note: string; remediation: string }> = {
  21: { risk: 'critical', note: 'FTP transmits credentials in cleartext.', remediation: 'Disable FTP and migrate to SFTP.' },
  22: { risk: 'low', note: 'SSH remote administration port.', remediation: 'Restrict source IPs & require SSH keys.' },
  23: { risk: 'critical', note: 'Telnet is unencrypted and insecure.', remediation: 'Disable Telnet immediately.' },
  80: { risk: 'low', note: 'Plaintext HTTP listener.', remediation: 'Redirect to HTTPS with HSTS enabled.' },
  443: { risk: 'info', note: 'Encrypted HTTPS listener.', remediation: 'Keep TLS 1.2+/1.3 and certs updated.' },
  445: { risk: 'high', note: 'SMB file sharing exposed locally.', remediation: 'Block port 445 on untrusted networks.' },
  3000: { risk: 'medium', note: 'Local web/Node dev server active.', remediation: 'Bind to 127.0.0.1 in development.' },
  3306: { risk: 'high', note: 'MySQL database listener open.', remediation: 'Restrict to private subnet or localhost.' },
  3389: { risk: 'high', note: 'RDP remote desktop listener.', remediation: 'Protect behind VPN + MFA.' },
  4173: { risk: 'info', note: 'AegisSec local web server.', remediation: 'Expected while running dashboard.' },
  5173: { risk: 'info', note: 'Vite dev server listener.', remediation: 'Expected during local development.' },
  5432: { risk: 'high', note: 'PostgreSQL database listener open.', remediation: 'Require TLS & restrict via firewall.' },
  6379: { risk: 'critical', note: 'Redis cache port listening.', remediation: 'Enable auth ACLs & bind loopback only.' },
  8080: { risk: 'medium', note: 'Alternate HTTP / proxy listener.', remediation: 'Ensure auth & TLS before exposing.' },
};

const PRESET_PORTS = [
  { label: 'Common Web & Dev', value: '22,80,443,3000,4173,5173,8080,8443' },
  { label: 'Databases & Caches', value: '1433,3306,5432,6379,9200,27017' },
  { label: 'Legacy High-Risk', value: '21,22,23,80,139,445,3389,5900' },
];

export function PortScanner({ onNotify }: { onNotify: (msg: string) => void }) {
  const [mode, setMode] = useState<'lab' | 'live'>('lab');
  const [selectedProfileId, setSelectedProfileId] = useState(PORT_LAB_PROFILES[1].id);
  const [liveHost, setLiveHost] = useState('127.0.0.1');
  const [portsInput, setPortsInput] = useState(PRESET_PORTS[0].value);
  const [apiAvailable, setApiAvailable] = useState<boolean | null>(null);
  const [scanning, setScanning] = useState(false);
  const [progress, setProgress] = useState(0);
  const [error, setError] = useState<string | null>(null);
  const [results, setResults] = useState<PortScanResult[]>(PORT_LAB_PROFILES[1].ports);
  const [lastScannedTarget, setLastScannedTarget] = useState<string>(PORT_LAB_PROFILES[1].host);
  const [statusFilter, setStatusFilter] = useState<'all' | 'open' | 'closed' | 'filtered'>('all');

  useEffect(() => {
    fetch('/api/health')
      .then((res) => (res.ok ? setApiAvailable(true) : setApiAvailable(false)))
      .catch(() => setApiAvailable(false));
  }, []);

  const runScan = async () => {
    setError(null);
    setScanning(true);
    setProgress(15);

    if (mode === 'lab') {
      const profile = PORT_LAB_PROFILES.find((p) => p.id === selectedProfileId) || PORT_LAB_PROFILES[0];
      setResults([]);
      setLastScannedTarget(`${profile.host} (${profile.name})`);
      for (let i = 0; i < profile.ports.length; i++) {
        await new Promise((r) => setTimeout(r, 110));
        setProgress(Math.round(((i + 1) / profile.ports.length) * 100));
        setResults((prev) => [...prev, profile.ports[i]]);
      }
      setScanning(false);
      return;
    }

    try {
      setProgress(40);
      const res = await fetch(
        `/api/scan?host=${encodeURIComponent(liveHost)}&ports=${encodeURIComponent(portsInput)}`
      );
      const data = await res.json();
      if (!res.ok) {
        setError(data.error || 'Live loopback scan failed.');
        setScanning(false);
        return;
      }
      const mapped: PortScanResult[] = (data.results || []).map(
        (r: { port: number; status: 'open' | 'closed' | 'filtered'; service: string; latencyMs: number }) => {
          const g = PORT_GUIDANCE[r.port] || {
            risk: (r.status === 'open' ? 'low' : 'info') as Severity,
            note: r.status === 'open' ? 'Service accepted TCP connection.' : 'No listener responded.',
            remediation: r.status === 'open' ? 'Verify this service is intentionally running.' : 'No action required.',
          };
          return {
            port: r.port,
            status: r.status,
            service: r.service,
            latencyMs: r.latencyMs,
            risk: r.status === 'open' ? g.risk : 'info',
            note: r.status === 'open' ? g.note : `Port ${r.status} on ${data.host}.`,
            remediation: r.status === 'open' ? g.remediation : 'No action needed.',
          };
        }
      );
      setResults(mapped);
      setLastScannedTarget(`${data.host} (Live Loopback TCP)`);
      setProgress(100);
    } catch {
      setError('Local scan server is not reachable. Run `npm run start` after building to enable real localhost TCP checks, or use Lab Simulation mode.');
    } finally {
      setScanning(false);
    }
  };

  const exportJson = () => {
    downloadFile(
      JSON.stringify({ target: lastScannedTarget, mode, results }, null, 2),
      `aegissec-portscan-${Date.now()}.json`,
      'application/json'
    );
    onNotify('Port scan exported as JSON');
  };

  const exportCsv = () => {
    const csv = toCsv(
      results.map((r) => ({
        target: lastScannedTarget,
        port: r.port,
        status: r.status,
        service: r.service,
        risk: r.risk,
        latencyMs: r.latencyMs,
        note: r.note,
        remediation: r.remediation,
      }))
    );
    downloadFile(csv, `aegissec-portscan-${Date.now()}.csv`, 'text/csv;charset=utf-8');
    onNotify('Port scan exported as CSV');
  };

  const filtered = results.filter((r) => statusFilter === 'all' || r.status === statusFilter);
  const openCount = results.filter((r) => r.status === 'open').length;
  const filteredCount = results.filter((r) => r.status === 'filtered').length;
  const closedCount = results.filter((r) => r.status === 'closed').length;
  const highRiskOpen = results.filter(
    (r) => r.status === 'open' && (r.risk === 'critical' || r.risk === 'high')
  ).length;

  return (
    <div className="space-y-6">
      <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-end">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-[var(--text-primary)]">Port Scanner</h1>
          <p className="mt-1 text-sm text-[var(--text-secondary)]">
            Inspect exposed TCP services using realistic training labs or safe localhost-only live checks.
          </p>
        </div>
        <div className="flex rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-card)] p-1">
          <button
            onClick={() => setMode('lab')}
            className={`rounded-md px-3 py-1.5 text-xs font-semibold transition-colors ${
              mode === 'lab'
                ? 'bg-sky-500 text-white'
                : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
            }`}
          >
            Lab Simulation
          </button>
          <button
            onClick={() => setMode('live')}
            className={`rounded-md px-3 py-1.5 text-xs font-semibold transition-colors ${
              mode === 'live'
                ? 'bg-sky-500 text-white'
                : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
            }`}
          >
            Live Loopback
          </button>
        </div>
      </div>

      {/* Transparency Banner */}
      <div className="flex items-start gap-3 rounded-xl border border-sky-500/25 bg-sky-500/8 px-4 py-3 text-xs text-[var(--text-secondary)]">
        <Info className="mt-0.5 h-4 w-4 shrink-0 text-sky-500" />
        <div>
          {mode === 'lab' ? (
            <p>
              <strong className="text-[var(--text-primary)]">Lab Simulation Mode:</strong> Demonstrates how port scanners
              classify <code className="font-mono-code">open</code>, <code className="font-mono-code">closed</code>, and{' '}
              <code className="font-mono-code">filtered</code> TCP sockets with realistic risk & remediation guidance.
            </p>
          ) : (
            <p>
              <strong className="text-[var(--text-primary)]">Safe Localhost TCP Scan:</strong> Browsers cannot open raw TCP sockets directly, so Live Mode uses the bundled Node backend (<code className="font-mono-code">/api/scan</code>) strictly restricted to{' '}
              <code className="font-mono-code">127.0.0.1</code> / <code className="font-mono-code">localhost</code> / <code className="font-mono-code">::1</code>.
              Backend status:{' '}
              <strong className={apiAvailable ? 'text-emerald-500' : 'text-amber-500'}>
                {apiAvailable === null ? 'Checking...' : apiAvailable ? 'Connected' : 'Offline (start server.mjs)'}
              </strong>
            </p>
          )}
        </div>
      </div>

      {/* Controls Card */}
      <div className="surface-card p-5">
        {mode === 'lab' ? (
          <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
            {PORT_LAB_PROFILES.map((profile) => {
              const selected = selectedProfileId === profile.id;
              return (
                <button
                  key={profile.id}
                  onClick={() => setSelectedProfileId(profile.id)}
                  className={`rounded-xl border p-4 text-left transition-all ${
                    selected
                      ? 'border-sky-500 bg-sky-500/8 ring-1 ring-sky-500/30'
                      : 'border-[var(--border-subtle)] bg-[var(--bg-elevated)]/60 hover:border-[var(--border-strong)]'
                  }`}
                >
                  <div className="flex items-center justify-between">
                    <Server className={`h-4 w-4 ${selected ? 'text-sky-500' : 'text-[var(--text-muted)]'}`} />
                    <span className="font-mono-code text-[10px] text-[var(--text-muted)]">{profile.environment}</span>
                  </div>
                  <p className="mt-2 text-xs font-semibold text-[var(--text-primary)]">{profile.name}</p>
                  <p className="font-mono-code mt-0.5 text-[11px] text-sky-500">{profile.host}</p>
                  <p className="mt-1.5 text-[11px] text-[var(--text-secondary)]">{profile.description}</p>
                </button>
              );
            })}
          </div>
        ) : (
          <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
            <div>
              <label className="mb-1.5 block text-xs font-medium text-[var(--text-secondary)]">
                Loopback Host (restricted)
              </label>
              <select
                value={liveHost}
                onChange={(e) => setLiveHost(e.target.value)}
                className="font-mono-code surface-elevated w-full px-3 py-2 text-xs text-[var(--text-primary)] focus:border-sky-500 focus:outline-none"
              >
                <option value="127.0.0.1">127.0.0.1</option>
                <option value="localhost">localhost</option>
              </select>
            </div>
            <div className="md:col-span-2">
              <label className="mb-1.5 block text-xs font-medium text-[var(--text-secondary)]">
                TCP Ports (comma-separated, max 64)
              </label>
              <input
                type="text"
                value={portsInput}
                onChange={(e) => setPortsInput(e.target.value)}
                className="font-mono-code surface-elevated w-full px-3 py-2 text-xs text-[var(--text-primary)] focus:border-sky-500 focus:outline-none"
              />
              <div className="mt-2 flex flex-wrap gap-1.5">
                {PRESET_PORTS.map((p) => (
                  <button
                    key={p.label}
                    onClick={() => setPortsInput(p.value)}
                    className="rounded border border-[var(--border-subtle)] bg-[var(--bg-card)] px-2 py-0.5 text-[11px] text-[var(--text-secondary)] hover:border-sky-500/40 hover:text-[var(--text-primary)]"
                  >
                    {p.label}
                  </button>
                ))}
              </div>
            </div>
          </div>
        )}

        <div className="mt-4 flex flex-wrap items-center justify-between gap-3 border-t border-[var(--border-subtle)] pt-4">
          <div className="flex items-center gap-3">
            <button
              onClick={runScan}
              disabled={scanning}
              className="inline-flex items-center gap-2 rounded-lg bg-sky-500 px-4 py-2 text-xs font-semibold text-white transition-colors hover:bg-sky-600 disabled:opacity-60"
            >
              {scanning ? <Radar className="h-3.5 w-3.5 animate-spin" /> : <Play className="h-3.5 w-3.5" />}
              {scanning ? `Scanning (${progress}%)...` : 'Start Port Scan'}
            </button>
            <button
              onClick={exportJson}
              disabled={results.length === 0}
              className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--border-subtle)] px-3 py-2 text-xs font-medium text-[var(--text-secondary)] hover:border-[var(--border-strong)] hover:text-[var(--text-primary)] disabled:opacity-50"
            >
              <Download className="h-3.5 w-3.5" />
              JSON
            </button>
            <button
              onClick={exportCsv}
              disabled={results.length === 0}
              className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--border-subtle)] px-3 py-2 text-xs font-medium text-[var(--text-secondary)] hover:border-[var(--border-strong)] hover:text-[var(--text-primary)] disabled:opacity-50"
            >
              <Download className="h-3.5 w-3.5" />
              CSV
            </button>
          </div>
          <span className="font-mono-code text-xs text-[var(--text-muted)]">
            Last target: {lastScannedTarget}
          </span>
        </div>

        {scanning && (
          <div className="mt-3 h-1.5 w-full overflow-hidden rounded-full bg-[var(--bg-elevated)]">
            <div className="h-full rounded-full bg-sky-500 transition-all duration-150" style={{ width: `${progress}%` }} />
          </div>
        )}
        {error && (
          <div className="mt-3 flex items-center gap-2 rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-500">
            <ShieldAlert className="h-4 w-4 shrink-0" />
            {error}
          </div>
        )}
      </div>

      {/* Summary Counts */}
      <div className="grid grid-cols-2 gap-4 sm:grid-cols-4">
        {[
          { label: 'Open Ports', value: openCount, color: 'text-emerald-500' },
          { label: 'Filtered', value: filteredCount, color: 'text-amber-500' },
          { label: 'Closed', value: closedCount, color: 'text-[var(--text-secondary)]' },
          { label: 'High/Critical Open', value: highRiskOpen, color: highRiskOpen > 0 ? 'text-rose-500' : 'text-emerald-500' },
        ].map((stat) => (
          <div key={stat.label} className="surface-card p-4">
            <p className="text-xs text-[var(--text-secondary)]">{stat.label}</p>
            <p className={`mt-1 text-2xl font-bold tabular-nums ${stat.color}`}>{stat.value}</p>
          </div>
        ))}
      </div>

      {/* Results Table */}
      <div className="surface-card overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--border-subtle)] px-4 py-3">
          <h2 className="text-sm font-semibold text-[var(--text-primary)]">Scan Results</h2>
          <div className="flex gap-1">
            {(['all', 'open', 'filtered', 'closed'] as const).map((s) => (
              <button
                key={s}
                onClick={() => setStatusFilter(s)}
                className={`rounded-md px-2.5 py-1 text-[11px] font-semibold capitalize transition-colors ${
                  statusFilter === s
                    ? 'bg-[var(--bg-elevated)] text-[var(--text-primary)]'
                    : 'text-[var(--text-muted)] hover:text-[var(--text-primary)]'
                }`}
              >
                {s}
              </button>
            ))}
          </div>
        </div>
        {/* Mobile Stacked Cards */}
        <div className="divide-y divide-[var(--border-subtle)] md:hidden">
          {filtered.map((r) => (
            <div key={r.port} className="space-y-1.5 p-4">
              <div className="flex items-center justify-between gap-2">
                <span className="font-mono-code text-sm font-bold text-[var(--text-primary)]">
                  {r.port}/tcp · {r.service}
                </span>
                <span
                  className={`inline-flex rounded-full px-2 py-0.5 text-[10px] font-semibold uppercase ${
                    r.status === 'open'
                      ? 'bg-emerald-500/15 text-emerald-500'
                      : r.status === 'filtered'
                        ? 'bg-amber-500/15 text-amber-500'
                        : 'bg-slate-500/15 text-[var(--text-muted)]'
                  }`}
                >
                  {r.status}
                </span>
              </div>
              <div className="flex items-center gap-2">
                <SeverityBadge severity={r.risk} />
                <span className="font-mono-code text-[11px] text-[var(--text-muted)]">{r.latencyMs} ms</span>
              </div>
              <p className="text-xs text-[var(--text-primary)]">{r.note}</p>
              <p className="text-[11px] text-[var(--text-muted)]">{r.remediation}</p>
            </div>
          ))}
        </div>

        <div className="hidden overflow-x-auto md:block">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-[var(--border-subtle)] bg-[var(--bg-elevated)]/60 text-[10px] uppercase tracking-wider text-[var(--text-muted)]">
              <tr>
                <th className="px-4 py-2.5 font-semibold">Port / Proto</th>
                <th className="px-4 py-2.5 font-semibold">State</th>
                <th className="px-4 py-2.5 font-semibold">Service / Banner</th>
                <th className="px-4 py-2.5 font-semibold">Risk</th>
                <th className="px-4 py-2.5 font-semibold">Latency</th>
                <th className="px-4 py-2.5 font-semibold">Remediation Guidance</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--border-subtle)]">
              {filtered.map((r) => (
                <tr key={r.port} className="hover:bg-[var(--bg-elevated)]/45">
                  <td className="font-mono-code whitespace-nowrap px-4 py-3 font-semibold text-[var(--text-primary)]">
                    {r.port}/tcp
                  </td>
                  <td className="whitespace-nowrap px-4 py-3">
                    <span
                      className={`inline-flex rounded-full px-2 py-0.5 text-[11px] font-semibold uppercase ${
                        r.status === 'open'
                          ? 'bg-emerald-500/15 text-emerald-500'
                          : r.status === 'filtered'
                            ? 'bg-amber-500/15 text-amber-500'
                            : 'bg-slate-500/15 text-[var(--text-muted)]'
                      }`}
                    >
                      {r.status}
                    </span>
                  </td>
                  <td className="px-4 py-3">
                    <p className="font-medium text-[var(--text-primary)]">{r.service}</p>
                    {r.banner && (
                      <p className="font-mono-code text-[11px] text-[var(--text-muted)]">{r.banner}</p>
                    )}
                  </td>
                  <td className="whitespace-nowrap px-4 py-3">
                    <SeverityBadge severity={r.risk} />
                  </td>
                  <td className="font-mono-code whitespace-nowrap px-4 py-3 text-[11px] text-[var(--text-muted)]">
                    {r.latencyMs} ms
                  </td>
                  <td className="max-w-sm px-4 py-3">
                    <p className="text-[var(--text-primary)]">{r.note}</p>
                    <p className="mt-0.5 text-[11px] text-[var(--text-muted)]">{r.remediation}</p>
                  </td>
                </tr>
              ))}
              {filtered.length === 0 && (
                <tr>
                  <td colSpan={6} className="px-4 py-8 text-center text-xs text-[var(--text-muted)]">
                    {scanning ? 'Probing ports...' : 'No ports match this filter.'}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
