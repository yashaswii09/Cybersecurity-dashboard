import { useEffect, useState } from 'react';
import { CheckCircle2, ClipboardCheck, Download, RotateCcw } from 'lucide-react';
import { downloadFile } from '../utils/exportUtils';

interface ChecklistItem {
  id: string;
  category: 'Personal' | 'Web & API' | 'Linux Server' | 'Incident Response';
  title: string;
  priority: 'Critical' | 'Recommended';
  tip: string;
}

const CHECKLIST_ITEMS: ChecklistItem[] = [
  // Personal
  { id: 'p1', category: 'Personal', title: 'Enable phishing-resistant MFA (Passkey / Authenticator)', priority: 'Critical', tip: 'Prefer WebAuthn/security keys over SMS codes on email, GitHub, and banking.' },
  { id: 'p2', category: 'Personal', title: 'Use a password manager with unique 16+ char passwords', priority: 'Critical', tip: 'Zero password reuse stops credential stuffing cold.' },
  { id: 'p3', category: 'Personal', title: 'Store offline recovery codes safely', priority: 'Recommended', tip: 'Print or keep encrypted backup codes away from your primary device.' },
  { id: 'p4', category: 'Personal', title: 'Turn on automatic OS, browser & router updates', priority: 'Critical', tip: 'Most opportunistic exploits target unpatched known CVEs.' },
  { id: 'p5', category: 'Personal', title: 'Maintain 3-2-1 encrypted backups', priority: 'Recommended', tip: '3 copies, 2 media types, 1 offsite/offline copy for ransomware resilience.' },

  // Web & API
  { id: 'w1', category: 'Web & API', title: 'Enforce parameterized SQL / ORM queries everywhere', priority: 'Critical', tip: 'Never concatenate user input into SQL, shell, or LDAP statements.' },
  { id: 'w2', category: 'Web & API', title: 'Authorize every object lookup server-side (prevent BOLA/IDOR)', priority: 'Critical', tip: 'Check owner/tenant scope alongside resource ID on every API route.' },
  { id: 'w3', category: 'Web & API', title: 'Ship strict CSP, HSTS, X-Content-Type-Options & frame-ancestors', priority: 'Critical', tip: 'Verify header grades in the Vulnerability Checker.' },
  { id: 'w4', category: 'Web & API', title: 'Pin JWT algorithms & keep access tokens short-lived', priority: 'Critical', tip: 'Reject alg:"none" and validate exp, iss, and aud claims.' },
  { id: 'w5', category: 'Web & API', title: 'Add per-IP & per-account rate limits on auth and search endpoints', priority: 'Recommended', tip: 'Return HTTP 429 with Retry-After to throttle brute-force traffic.' },
  { id: 'w6', category: 'Web & API', title: 'Scan dependencies & secrets on every CI pull request', priority: 'Recommended', tip: 'Prevent committing .env files or shipping vulnerable npm/pip packages.' },

  // Linux Server
  { id: 'l1', category: 'Linux Server', title: 'Disable SSH root login & password authentication', priority: 'Critical', tip: 'Set PermitRootLogin no and PasswordAuthentication no in sshd_config.' },
  { id: 'l2', category: 'Linux Server', title: 'Enable default-deny host firewall (UFW / nftables)', priority: 'Critical', tip: 'Allow only needed ports (e.g., 443, VPN-scoped 22).' },
  { id: 'l3', category: 'Linux Server', title: 'Bind databases & Redis to private/loopback interfaces', priority: 'Critical', tip: 'Check exposure with ss -tulpn or AegisSec Live Loopback scan.' },
  { id: 'l4', category: 'Linux Server', title: 'Lock private SSH keys to chmod 600 (~/.ssh to 700)', priority: 'Recommended', tip: 'Use the Linux Learn track chmod builder to verify modes.' },
  { id: 'l5', category: 'Linux Server', title: 'Enable unattended security upgrades & Fail2ban', priority: 'Recommended', tip: 'Automate patching and ban repeated SSH brute-force IPs.' },

  // Incident Response
  { id: 'i1', category: 'Incident Response', title: 'Contain affected hosts/accounts without destroying evidence', priority: 'Critical', tip: 'Isolate network ACLs or revoke sessions before wiping machines.' },
  { id: 'i2', category: 'Incident Response', title: 'Preserve logs & timeline before cleanup', priority: 'Critical', tip: 'Export auth, proxy, and audit logs with timestamps and hashes.' },
  { id: 'i3', category: 'Incident Response', title: 'Rotate compromised passwords, API keys & signing secrets', priority: 'Critical', tip: 'Revoke active OAuth refresh tokens and SSH authorized_keys.' },
  { id: 'i4', category: 'Incident Response', title: 'Run root-cause analysis & document preventive fixes', priority: 'Recommended', tip: 'Convert every lesson learned into a permanent detection rule or test.' },
];

const STORAGE_KEY = 'aegissec_hardening_checklist_v1';

export function SecurityChecklist({ onNotify }: { onNotify: (msg: string) => void }) {
  const [checked, setChecked] = useState<string[]>(() => {
    try {
      const saved = localStorage.getItem(STORAGE_KEY);
      return saved ? JSON.parse(saved) : ['p1', 'p2', 'w1'];
    } catch {
      return ['p1', 'p2', 'w1'];
    }
  });
  const [categoryFilter, setCategoryFilter] = useState<'All' | ChecklistItem['category']>('All');

  useEffect(() => {
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(checked));
    } catch {
      // ignore
    }
  }, [checked]);

  const toggle = (id: string) => {
    setChecked((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  };

  const categories: ('All' | ChecklistItem['category'])[] = [
    'All',
    'Personal',
    'Web & API',
    'Linux Server',
    'Incident Response',
  ];

  const visible = CHECKLIST_ITEMS.filter(
    (item) => categoryFilter === 'All' || item.category === categoryFilter
  );

  const pct = Math.round((checked.length / CHECKLIST_ITEMS.length) * 100);
  const criticalTotal = CHECKLIST_ITEMS.filter((i) => i.priority === 'Critical').length;
  const criticalDone = CHECKLIST_ITEMS.filter(
    (i) => i.priority === 'Critical' && checked.includes(i.id)
  ).length;

  const exportMarkdown = () => {
    const lines = [
      '# AegisSec Hardening Checklist Report',
      '',
      `Readiness: **${pct}%** (${checked.length}/${CHECKLIST_ITEMS.length} completed, ${criticalDone}/${criticalTotal} critical)`,
      '',
    ];
    for (const cat of ['Personal', 'Web & API', 'Linux Server', 'Incident Response'] as const) {
      lines.push(`## ${cat}`);
      for (const item of CHECKLIST_ITEMS.filter((i) => i.category === cat)) {
        const mark = checked.includes(item.id) ? 'x' : ' ';
        lines.push(`- [${mark}] **${item.title}** (${item.priority}) — ${item.tip}`);
      }
      lines.push('');
    }
    downloadFile(lines.join('\n'), `aegissec-checklist-${Date.now()}.md`, 'text/markdown;charset=utf-8');
    onNotify('Checklist exported as Markdown');
  };

  const resetAll = () => {
    setChecked([]);
    onNotify('Checklist progress reset');
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-end">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-[var(--text-primary)]">
            Hardening & IR Checklist
          </h1>
          <p className="mt-1 text-sm text-[var(--text-secondary)]">
            Track real-world defensive posture across personal accounts, apps, servers, and incident response.
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <button
            onClick={resetAll}
            className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-card)] px-3 py-1.5 text-xs font-medium text-[var(--text-secondary)] hover:border-rose-500/40 hover:text-rose-500"
          >
            <RotateCcw className="h-3.5 w-3.5" />
            Reset
          </button>
          <button
            onClick={exportMarkdown}
            className="inline-flex items-center gap-1.5 rounded-lg bg-sky-500 px-3 py-1.5 text-xs font-semibold text-white hover:bg-sky-600"
          >
            <Download className="h-3.5 w-3.5" />
            Export .md
          </button>
        </div>
      </div>

      {/* Readiness Summary */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
        <div className="surface-card flex items-center gap-4 p-4 sm:col-span-2">
          <div className="flex h-14 w-14 shrink-0 items-center justify-center rounded-full border-4 border-sky-500/25 bg-sky-500/10">
            <span className="font-mono-code text-base font-bold text-sky-500">{pct}%</span>
          </div>
          <div className="min-w-0 flex-1">
            <p className="flex items-center gap-1.5 text-xs font-semibold text-[var(--text-primary)]">
              <ClipboardCheck className="h-4 w-4 text-sky-500" />
              Overall Security Readiness
            </p>
            <div className="mt-2 h-2.5 w-full overflow-hidden rounded-full bg-[var(--bg-elevated)]">
              <div
                className={`h-full rounded-full transition-all duration-300 ${
                  pct >= 80 ? 'bg-emerald-500' : pct >= 45 ? 'bg-sky-500' : 'bg-amber-500'
                }`}
                style={{ width: `${pct}%` }}
              />
            </div>
            <p className="mt-1.5 text-xs text-[var(--text-muted)]">
              {checked.length} of {CHECKLIST_ITEMS.length} controls saved locally in your browser.
            </p>
          </div>
        </div>
        <div className="surface-card flex flex-col justify-center p-4">
          <p className="text-xs text-[var(--text-secondary)]">Critical Controls</p>
          <p className="mt-1 font-mono-code text-2xl font-bold text-[var(--text-primary)]">
            {criticalDone} / {criticalTotal}
          </p>
          <p className={`mt-1 text-xs font-medium ${criticalDone === criticalTotal ? 'text-emerald-500' : 'text-amber-500'}`}>
            {criticalDone === criticalTotal ? 'All critical baselines done!' : 'Prioritize critical items first'}
          </p>
        </div>
      </div>

      {/* Category Filter Pills */}
      <div className="flex flex-wrap gap-1.5">
        {categories.map((cat) => (
          <button
            key={cat}
            onClick={() => setCategoryFilter(cat)}
            className={`rounded-full border px-3 py-1.5 text-xs font-semibold transition-colors ${
              categoryFilter === cat
                ? 'border-sky-500 bg-sky-500/15 text-sky-500'
                : 'border-[var(--border-subtle)] bg-[var(--bg-card)] text-[var(--text-secondary)] hover:border-[var(--border-strong)]'
            }`}
          >
            {cat}
          </button>
        ))}
      </div>

      {/* Checklist Rows */}
      <div className="surface-card divide-y divide-[var(--border-subtle)] overflow-hidden">
        {visible.map((item) => {
          const isDone = checked.includes(item.id);
          return (
            <button
              key={item.id}
              onClick={() => toggle(item.id)}
              className="flex w-full items-start gap-3.5 p-4 text-left transition-colors hover:bg-[var(--bg-elevated)]/45"
            >
              <span
                className={`mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded-md border transition-colors ${
                  isDone
                    ? 'border-emerald-500 bg-emerald-500 text-white'
                    : 'border-[var(--border-strong)] bg-[var(--bg-elevated)]'
                }`}
              >
                {isDone && <CheckCircle2 className="h-3.5 w-3.5" />}
              </span>
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-2">
                  <span
                    className={`text-sm font-semibold ${
                      isDone ? 'text-[var(--text-muted)] line-through' : 'text-[var(--text-primary)]'
                    }`}
                  >
                    {item.title}
                  </span>
                  <span
                    className={`rounded-full px-2 py-0.5 text-[10px] font-semibold uppercase ${
                      item.priority === 'Critical'
                        ? 'bg-rose-500/15 text-rose-500'
                        : 'bg-sky-500/15 text-sky-500'
                    }`}
                  >
                    {item.priority}
                  </span>
                  <span className="rounded bg-[var(--bg-elevated)] px-1.5 py-0.5 text-[10px] text-[var(--text-muted)]">
                    {item.category}
                  </span>
                </div>
                <p className="mt-1 text-xs text-[var(--text-secondary)]">{item.tip}</p>
              </div>
            </button>
          );
        })}
      </div>
    </div>
  );
}
