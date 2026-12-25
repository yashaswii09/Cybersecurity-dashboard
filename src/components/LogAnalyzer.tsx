import { useMemo, useRef, useState } from 'react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { Copy, Download, FileSearch, Trash2, Upload } from 'lucide-react';
import type { Severity } from '../types';
import { SAMPLE_LOGS } from '../data/mockData';
import { analyzeLogs } from '../utils/logAnalyzer';
import { copyToClipboard, downloadFile, toCsv } from '../utils/exportUtils';
import { SeverityBadge } from './SeverityBadge';

export function LogAnalyzer({ isDark, onNotify }: { isDark: boolean; onNotify: (msg: string) => void }) {
  const [rawLog, setRawLog] = useState(SAMPLE_LOGS.mixed);
  const [severityFilter, setSeverityFilter] = useState<Severity | 'all'>('all');
  const [categoryFilter, setCategoryFilter] = useState<string>('all');
  const fileRef = useRef<HTMLInputElement>(null);

  const result = useMemo(() => analyzeLogs(rawLog), [rawLog]);

  const filteredFindings = useMemo(() => {
    return result.findings.filter((f) => {
      if (severityFilter !== 'all' && f.severity !== severityFilter) return false;
      if (categoryFilter !== 'all' && f.category !== categoryFilter) return false;
      return true;
    });
  }, [result.findings, severityFilter, categoryFilter]);

  const handleUpload = (file: File | undefined) => {
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      if (typeof reader.result === 'string') {
        setRawLog(reader.result.slice(0, 120_000));
      }
    };
    reader.readAsText(file);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-end">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-[var(--text-primary)]">Log Analyzer</h1>
          <p className="mt-1 text-sm text-[var(--text-secondary)]">
            Paste or upload Nginx, SSH auth, firewall, or JSON logs to detect attack signatures locally.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            onClick={() => setRawLog(SAMPLE_LOGS.mixed)}
            className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-card)] px-2.5 py-1.5 text-xs font-medium text-[var(--text-secondary)] hover:border-sky-500/40"
          >
            Mixed SOC
          </button>
          <button
            onClick={() => setRawLog(SAMPLE_LOGS.ssh)}
            className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-card)] px-2.5 py-1.5 text-xs font-medium text-[var(--text-secondary)] hover:border-sky-500/40"
          >
            SSH Auth
          </button>
          <button
            onClick={() => setRawLog(SAMPLE_LOGS.web)}
            className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-card)] px-2.5 py-1.5 text-xs font-medium text-[var(--text-secondary)] hover:border-sky-500/40"
          >
            Web Access
          </button>
          <button
            onClick={() => fileRef.current?.click()}
            className="inline-flex items-center gap-1.5 rounded-lg bg-sky-500 px-3 py-1.5 text-xs font-semibold text-white hover:bg-sky-600"
          >
            <Upload className="h-3.5 w-3.5" />
            Upload .log
          </button>
          <input
            ref={fileRef}
            type="file"
            accept=".log,.txt,.json,.csv"
            className="hidden"
            onChange={(e) => handleUpload(e.target.files?.[0])}
          />
        </div>
      </div>

      {/* Input Area */}
      <div className="surface-card p-4">
        <div className="mb-2 flex items-center justify-between text-xs">
          <span className="flex items-center gap-2 font-medium text-[var(--text-secondary)]">
            <FileSearch className="h-3.5 w-3.5 text-sky-500" />
            Format detected: <strong className="text-[var(--text-primary)]">{result.detectedFormat}</strong>
          </span>
          <button
            onClick={() => setRawLog('')}
            className="inline-flex items-center gap-1 text-[var(--text-muted)] hover:text-rose-500"
          >
            <Trash2 className="h-3.5 w-3.5" />
            Clear
          </button>
        </div>
        <textarea
          value={rawLog}
          onChange={(e) => setRawLog(e.target.value)}
          rows={7}
          spellCheck={false}
          placeholder="Paste server logs here..."
          className="font-mono-code w-full rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-elevated)] p-3 text-xs leading-relaxed text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus:border-sky-500 focus:outline-none"
        />
      </div>

      {/* Summary Row */}
      <div className="grid grid-cols-2 gap-4 sm:grid-cols-5">
        {[
          { label: 'Lines Parsed', value: result.totalLines, color: 'text-[var(--text-primary)]', span: 'col-span-2 sm:col-span-1' },
          { label: 'Critical', value: result.severityCounts.critical, color: 'text-rose-500', span: '' },
          { label: 'High', value: result.severityCounts.high, color: 'text-orange-500', span: '' },
          { label: 'Medium', value: result.severityCounts.medium, color: 'text-amber-500', span: '' },
          { label: 'Low', value: result.severityCounts.low, color: 'text-emerald-500', span: '' },
        ].map((s) => (
          <div key={s.label} className={`surface-card p-4 ${s.span}`}>
            <p className="text-xs text-[var(--text-secondary)]">{s.label}</p>
            <p className={`mt-1 text-2xl font-bold tabular-nums ${s.color}`}>{s.value}</p>
          </div>
        ))}
      </div>

      {/* Chart & Suspicious IPs */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <div className="surface-card p-5 lg:col-span-2">
          <h2 className="mb-3 text-sm font-semibold text-[var(--text-primary)]">Detections by Category</h2>
          {result.categoryCounts.length === 0 ? (
            <p className="py-12 text-center text-xs text-[var(--text-muted)]">
              No suspicious patterns detected in the current log input.
            </p>
          ) : (
            <div className="h-56 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart
                  data={result.categoryCounts}
                  layout="vertical"
                  margin={{ top: 0, right: 16, left: 0, bottom: 0 }}
                >
                  <CartesianGrid strokeDasharray="3 3" stroke={isDark ? '#1f2b3f' : '#e2e8f0'} horizontal={false} />
                  <XAxis type="number" allowDecimals={false} stroke="#64748b" fontSize={11} axisLine={false} tickLine={false} />
                  <YAxis type="category" dataKey="name" width={155} stroke="#64748b" fontSize={11} axisLine={false} tickLine={false} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: isDark ? '#0f172a' : '#fff',
                      border: `1px solid ${isDark ? '#2d3d57' : '#cbd5e1'}`,
                      borderRadius: '8px',
                      fontSize: '12px',
                    }}
                  />
                  <Bar dataKey="count" name="Matches" fill="#38bdf8" radius={[0, 4, 4, 0]} barSize={16} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>

        <div className="surface-card p-5">
          <div className="mb-3 flex items-center justify-between gap-2">
            <h2 className="text-sm font-semibold text-[var(--text-primary)]">Top Flagged Source IPs</h2>
            {result.topIps.length > 0 && (
              <button
                onClick={async () => {
                  const rules = result.topIps
                    .map((i) => `sudo ufw deny from ${i.ip} to any`)
                    .join('\n');
                  await copyToClipboard(rules);
                  onNotify(`Copied ${result.topIps.length} UFW block rules`);
                }}
                className="inline-flex items-center gap-1 rounded border border-[var(--border-subtle)] px-2 py-1 text-[10px] font-semibold text-sky-500 hover:border-sky-500/40"
              >
                <Copy className="h-3 w-3" />
                UFW Rules
              </button>
            )}
          </div>
          {result.topIps.length === 0 ? (
            <p className="py-12 text-center text-xs text-[var(--text-muted)]">No flagged IP addresses.</p>
          ) : (
            <div className="space-y-2.5">
              {result.topIps.map((item) => (
                <div
                  key={item.ip}
                  className="surface-elevated flex items-center justify-between px-3 py-2 text-xs"
                >
                  <div>
                    <p className="font-mono-code font-semibold text-[var(--text-primary)]">{item.ip}</p>
                    <p className="text-[11px] text-[var(--text-muted)]">{item.count} flagged event(s)</p>
                  </div>
                  <SeverityBadge severity={item.highestSeverity} />
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* Detailed Findings Table */}
      <div className="surface-card overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--border-subtle)] px-4 py-3">
          <h2 className="text-sm font-semibold text-[var(--text-primary)]">
            Security Findings ({filteredFindings.length})
          </h2>
          <div className="flex flex-wrap gap-2">
            <select
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value as Severity | 'all')}
              className="surface-elevated px-2.5 py-1 text-xs text-[var(--text-primary)]"
            >
              <option value="all">All Severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>
            <select
              value={categoryFilter}
              onChange={(e) => setCategoryFilter(e.target.value)}
              className="surface-elevated px-2.5 py-1 text-xs text-[var(--text-primary)]"
            >
              <option value="all">All Categories</option>
              {result.categoryCounts.map((c) => (
                <option key={c.name} value={c.name}>
                  {c.name}
                </option>
              ))}
            </select>
            <button
              onClick={() => {
                const csv = toCsv(
                  filteredFindings.map((f) => ({
                    line: f.lineNumber,
                    timestamp: f.timestamp,
                    severity: f.severity,
                    category: f.category,
                    sourceIp: f.sourceIp,
                    message: f.message,
                    recommendation: f.recommendation,
                  }))
                );
                downloadFile(csv, `aegissec-log-findings-${Date.now()}.csv`, 'text/csv;charset=utf-8');
                onNotify('Log findings exported as CSV');
              }}
              disabled={filteredFindings.length === 0}
              className="inline-flex items-center gap-1 rounded border border-[var(--border-subtle)] px-2.5 py-1 text-xs font-medium text-[var(--text-secondary)] hover:border-sky-500/40 disabled:opacity-50"
            >
              <Download className="h-3 w-3" />
              CSV
            </button>
          </div>
        </div>

        <div className="divide-y divide-[var(--border-subtle)]">
          {filteredFindings.map((f) => (
            <div key={f.id} className="p-4 hover:bg-[var(--bg-elevated)]/40">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2">
                  <SeverityBadge severity={f.severity} />
                  <span className="text-xs font-semibold text-[var(--text-primary)]">{f.category}</span>
                  <span className="font-mono-code rounded bg-[var(--bg-elevated)] px-1.5 py-0.5 text-[10px] text-[var(--text-muted)]">
                    Line {f.lineNumber}
                  </span>
                </div>
                <div className="font-mono-code flex items-center gap-3 text-[11px] text-[var(--text-muted)]">
                  <span>{f.sourceIp}</span>
                  <span>{f.timestamp}</span>
                </div>
              </div>
              <p className="mt-1.5 text-xs text-[var(--text-secondary)]">{f.message}</p>
              <pre className="font-mono-code mt-2 overflow-x-auto rounded-md border border-[var(--border-subtle)] bg-[var(--bg-elevated)] px-3 py-2 text-[11px] text-[var(--text-primary)]">
                {f.raw}
              </pre>
              <p className="mt-1.5 text-[11px] text-sky-600 dark:text-sky-400">
                <strong>Mitigation:</strong> {f.recommendation}
              </p>
            </div>
          ))}
          {filteredFindings.length === 0 && (
            <p className="px-4 py-10 text-center text-xs text-[var(--text-muted)]">
              No findings match your current filters.
            </p>
          )}
        </div>
      </div>
    </div>
  );
}
