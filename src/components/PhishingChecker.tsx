import { useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Copy,
  Link2,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import type { Severity } from '../types';
import { copyToClipboard } from '../utils/exportUtils';
import { SeverityBadge } from './SeverityBadge';

interface Finding {
  label: string;
  severity: Severity;
  detail: string;
}

const SHORTENERS = new Set([
  'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly', 'rebrand.ly', 'cutt.ly',
]);

const SUSPICIOUS_TLDS = new Set([
  'zip', 'mov', 'tk', 'ml', 'ga', 'cf', 'gq', 'top', 'xyz', 'click', 'link', 'rest', 'support', 'work',
]);

const BRAND_LOOKALIKES = [
  { brand: 'paypal', pattern: /payp[a4@][l1i]/i, exact: 'paypal' },
  { brand: 'microsoft', pattern: /(rnicrosoft|micr0soft|m1crosoft|microsft)/i, exact: 'microsoft' },
  { brand: 'google', pattern: /(g00gle|goog1e|go0gle)/i, exact: 'google' },
  { brand: 'amazon', pattern: /(amaz0n|arnazon|amzon)/i, exact: 'amazon' },
  { brand: 'apple', pattern: /(app1e|appl3)/i, exact: 'apple' },
  { brand: 'github', pattern: /(g1thub|githb)/i, exact: 'github' },
];

const LURE_WORDS = /(login|signin|verify|secure|update|account|billing|wallet|suspended|reset|password|confirm|invoice)/i;

function defangIoc(input: string): string {
  return input
    .replace(/^https:\/\//i, 'hxxps://')
    .replace(/^http:\/\//i, 'hxxp://')
    .replace(/\./g, '[.]');
}

function refangIoc(input: string): string {
  return input
    .replace(/^hxxps:\/\//i, 'https://')
    .replace(/^hxxp:\/\//i, 'http://')
    .replace(/\[\.\]/g, '.');
}

function inspectUrl(raw: string): {
  riskScore: number;
  verdict: 'Low Risk' | 'Suspicious' | 'High Risk';
  severity: Severity;
  host: string;
  protocol: string;
  defanged: string;
  findings: Finding[];
} {
  const trimmed = refangIoc(raw.trim());
  const findings: Finding[] = [];
  let risk = 0;

  if (!trimmed) {
    return {
      riskScore: 0,
      verdict: 'Low Risk',
      severity: 'info',
      host: '—',
      protocol: '—',
      defanged: '',
      findings: [],
    };
  }

  if (/^(javascript|data|vbscript):/i.test(trimmed)) {
    return {
      riskScore: 100,
      verdict: 'High Risk',
      severity: 'critical',
      host: 'inline-scheme',
      protocol: trimmed.split(':')[0],
      defanged: defangIoc(trimmed),
      findings: [
        {
          label: 'Dangerous URI Scheme',
          severity: 'critical',
          detail: 'Inline javascript:/data:/vbscript: URIs execute code or spoof login pages directly.',
        },
      ],
    };
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed.includes('://') ? trimmed : `https://${trimmed}`);
  } catch {
    return {
      riskScore: 30,
      verdict: 'Suspicious',
      severity: 'medium',
      host: 'invalid',
      protocol: 'unknown',
      defanged: defangIoc(trimmed),
      findings: [
        {
          label: 'Malformed URL',
          severity: 'medium',
          detail: 'Could not parse as a standard URL — inspect carefully for obfuscation.',
        },
      ],
    };
  }

  const host = parsed.hostname.toLowerCase();
  const pathAndQuery = `${parsed.pathname}${parsed.search}`.toLowerCase();

  if (parsed.protocol === 'http:') {
    risk += 20;
    findings.push({
      label: 'Unencrypted HTTP',
      severity: 'medium',
      detail: 'Traffic is transmitted in plaintext — never submit credentials over HTTP.',
    });
  }

  if (parsed.username || parsed.password || trimmed.includes('@')) {
    risk += 35;
    findings.push({
      label: 'Embedded "@" Credential Trick',
      severity: 'high',
      detail: 'Attackers place fake brands before "@" so browsers actually navigate to the host after "@".',
    });
  }

  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.startsWith('[')) {
    risk += 35;
    findings.push({
      label: 'Raw IP Address Host',
      severity: 'high',
      detail: 'Legitimate consumer portals rarely ask users to sign in at bare IP addresses.',
    });
  }

  if (host.includes('xn--')) {
    risk += 40;
    findings.push({
      label: 'Punycode / Homograph Domain (xn--)',
      severity: 'critical',
      detail: 'Uses internationalized characters that can visually impersonate trusted domains.',
    });
  }

  const tld = host.split('.').pop() || '';
  if (SUSPICIOUS_TLDS.has(tld)) {
    risk += 22;
    findings.push({
      label: `High-Abuse TLD (.${tld})`,
      severity: 'medium',
      detail: `The .${tld} TLD is frequently abused in phishing campaigns and executable-name spoofing.`,
    });
  }

  if (SHORTENERS.has(host)) {
    risk += 18;
    findings.push({
      label: 'URL Shortener',
      severity: 'medium',
      detail: 'Hides the real final destination host — expand before clicking.',
    });
  }

  const labels = host.split('.');
  if (labels.length >= 4) {
    risk += 18;
    findings.push({
      label: 'Excessive Subdomains',
      severity: 'medium',
      detail: `Host has ${labels.length} dot-separated levels — attackers nest brand names as subdomains.`,
    });
  }

  for (const look of BRAND_LOOKALIKES) {
    if (look.pattern.test(host) && !host.endsWith(`${look.exact}.com`)) {
      risk += 38;
      findings.push({
        label: `Possible Typosquat (${look.brand})`,
        severity: 'high',
        detail: `Hostname resembles "${look.brand}" using character substitution.`,
      });
    }
  }

  if (parsed.port && parsed.port !== '80' && parsed.port !== '443') {
    risk += 15;
    findings.push({
      label: `Non-Standard Port (:${parsed.port})`,
      severity: 'low',
      detail: 'Unexpected ports on user-facing links are common in ad-hoc phishing hosts.',
    });
  }

  if (LURE_WORDS.test(pathAndQuery) || LURE_WORDS.test(host)) {
    risk += 15;
    findings.push({
      label: 'Urgency / Credential Keywords',
      severity: 'low',
      detail: 'Contains account-action wording often paired with social engineering lures.',
    });
  }

  if (raw.length > 100) {
    risk += 10;
    findings.push({
      label: 'Very Long URL',
      severity: 'low',
      detail: 'Overly long URLs can hide real hosts or redirect targets on narrow mobile screens.',
    });
  }

  if (findings.length === 0) {
    findings.push({
      label: 'No Local Heuristic Red Flags',
      severity: 'info',
      detail: 'Still verify sender identity and TLS certificate before entering credentials.',
    });
  }

  const score = Math.min(100, risk);
  const verdict = score >= 55 ? 'High Risk' : score >= 25 ? 'Suspicious' : 'Low Risk';
  const severity: Severity = score >= 75 ? 'critical' : score >= 55 ? 'high' : score >= 25 ? 'medium' : 'low';

  return {
    riskScore: score,
    verdict,
    severity,
    host,
    protocol: parsed.protocol.replace(':', '').toUpperCase(),
    defanged: defangIoc(parsed.toString()),
    findings,
  };
}

export function PhishingChecker({ onNotify }: { onNotify: (msg: string) => void }) {
  const [urlInput, setUrlInput] = useState(
    'http://paypa1.secure-account-verify.example.zip:8080/login?update=true'
  );
  const [iocInput, setIocInput] = useState('https://suspicious.example.com/payload.exe');

  const analysis = useMemo(() => inspectUrl(urlInput), [urlInput]);
  const defangedIoc = useMemo(() => defangIoc(iocInput), [iocInput]);
  const refangedIoc = useMemo(() => refangIoc(iocInput), [iocInput]);

  const handleCopy = async (text: string, label: string) => {
    const ok = await copyToClipboard(text);
    onNotify(ok ? `${label} copied` : 'Clipboard unavailable');
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight text-[var(--text-primary)]">
          URL & Phishing Inspector
        </h1>
        <p className="mt-1 text-sm text-[var(--text-secondary)]">
          Analyze suspicious links safely using local heuristics (never visits or fetches the target URL).
        </p>
      </div>

      <div className="surface-card p-4 sm:p-5">
        <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
          <label className="flex items-center gap-2 text-xs font-semibold text-[var(--text-secondary)]">
            <Link2 className="h-3.5 w-3.5 text-sky-500" />
            Suspicious URL or defanged link
          </label>
          <div className="flex flex-wrap gap-1.5">
            {[
              { label: 'Phishing demo', val: 'http://paypa1.secure-account-verify.example.zip:8080/login?update=true' },
              { label: 'Punycode demo', val: 'https://xn--pple-43d.com/account/reset' },
              { label: 'Clean HTTPS', val: 'https://github.com/settings/security' },
            ].map((s) => (
              <button
                key={s.label}
                onClick={() => setUrlInput(s.val)}
                className="rounded border border-[var(--border-subtle)] bg-[var(--bg-elevated)] px-2 py-1 text-[11px] font-medium text-[var(--text-secondary)] hover:border-sky-500/40"
              >
                {s.label}
              </button>
            ))}
          </div>
        </div>
        <input
          type="text"
          value={urlInput}
          onChange={(e) => setUrlInput(e.target.value)}
          spellCheck={false}
          placeholder="Paste suspicious URL (e.g., hxxps://example[.]com/login)..."
          className="font-mono-code w-full rounded-lg border border-[var(--border-strong)] bg-[var(--bg-elevated)] px-3.5 py-3 text-sm text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus:border-sky-500 focus:outline-none"
        />
      </div>

      {/* Verdict & Metadata */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <div className="surface-card flex flex-col items-center justify-center p-6 text-center">
          <p className="text-xs font-semibold uppercase tracking-wider text-[var(--text-muted)]">
            Heuristic Risk Score
          </p>
          <p
            className={`mt-2 text-5xl font-bold tabular-nums ${
              analysis.riskScore >= 55
                ? 'text-rose-500'
                : analysis.riskScore >= 25
                  ? 'text-amber-500'
                  : 'text-emerald-500'
            }`}
          >
            {analysis.riskScore}
            <span className="text-lg text-[var(--text-muted)]"> / 100</span>
          </p>
          <div className="mt-3">
            <SeverityBadge severity={analysis.severity} label={analysis.verdict} />
          </div>
        </div>

        <div className="surface-card space-y-3 p-5 lg:col-span-2">
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div className="surface-elevated p-3">
              <p className="text-[10px] font-semibold uppercase tracking-wider text-[var(--text-muted)]">
                Parsed Host
              </p>
              <p className="font-mono-code mt-1 break-all text-xs font-semibold text-[var(--text-primary)]">
                {analysis.host}
              </p>
            </div>
            <div className="surface-elevated p-3">
              <p className="text-[10px] font-semibold uppercase tracking-wider text-[var(--text-muted)]">
                Scheme / Protocol
              </p>
              <p className="font-mono-code mt-1 text-xs font-semibold text-[var(--text-primary)]">
                {analysis.protocol}
              </p>
            </div>
          </div>

          <div className="surface-elevated flex flex-col justify-between gap-2 p-3 sm:flex-row sm:items-center">
            <div className="min-w-0">
              <p className="text-[10px] font-semibold uppercase tracking-wider text-sky-500">
                Safe-to-Share Defanged IOC
              </p>
              <p className="font-mono-code mt-1 break-all text-xs text-[var(--text-primary)]">
                {analysis.defanged || '—'}
              </p>
            </div>
            {analysis.defanged && (
              <button
                onClick={() => handleCopy(analysis.defanged, 'Defanged IOC')}
                className="inline-flex shrink-0 items-center justify-center gap-1.5 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-card)] px-3 py-1.5 text-xs font-semibold text-[var(--text-secondary)] hover:border-sky-500/40"
              >
                <Copy className="h-3.5 w-3.5" />
                Copy
              </button>
            )}
          </div>
        </div>
      </div>

      {/* Findings */}
      <div className="surface-card divide-y divide-[var(--border-subtle)] overflow-hidden">
        <div className="px-4 py-3">
          <h2 className="text-sm font-semibold text-[var(--text-primary)]">
            Detected Signals ({analysis.findings.length})
          </h2>
        </div>
        {analysis.findings.map((f, idx) => (
          <div key={idx} className="flex items-start gap-3 p-4">
            {f.severity === 'critical' || f.severity === 'high' ? (
              <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-rose-500" />
            ) : f.severity === 'medium' ? (
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-500" />
            ) : f.severity === 'low' ? (
              <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-sky-500" />
            ) : (
              <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-emerald-500" />
            )}
            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-xs font-semibold text-[var(--text-primary)]">{f.label}</span>
                <SeverityBadge severity={f.severity} />
              </div>
              <p className="mt-1 text-xs text-[var(--text-secondary)]">{f.detail}</p>
            </div>
          </div>
        ))}
      </div>

      {/* Standalone Defang / Refang Converter */}
      <div className="surface-card p-4 sm:p-5">
        <h2 className="text-sm font-semibold text-[var(--text-primary)]">Quick IOC Defang / Refang</h2>
        <p className="mt-0.5 text-xs text-[var(--text-secondary)]">
          Neutralize URLs and IPs before pasting them into tickets, email, or chat.
        </p>
        <input
          type="text"
          value={iocInput}
          onChange={(e) => setIocInput(e.target.value)}
          className="font-mono-code surface-elevated mt-3 w-full px-3 py-2 text-xs text-[var(--text-primary)]"
        />
        <div className="mt-3 grid grid-cols-1 gap-3 md:grid-cols-2">
          <div className="surface-elevated flex items-center justify-between gap-2 p-3">
            <div className="min-w-0">
              <p className="text-[10px] font-semibold uppercase text-emerald-500">Defanged</p>
              <p className="font-mono-code mt-0.5 break-all text-xs text-[var(--text-primary)]">{defangedIoc}</p>
            </div>
            <button onClick={() => handleCopy(defangedIoc, 'Defanged IOC')} className="shrink-0 p-1.5 text-[var(--text-muted)] hover:text-sky-500" aria-label="Copy defanged">
              <Copy className="h-3.5 w-3.5" />
            </button>
          </div>
          <div className="surface-elevated flex items-center justify-between gap-2 p-3">
            <div className="min-w-0">
              <p className="text-[10px] font-semibold uppercase text-amber-500">Refanged</p>
              <p className="font-mono-code mt-0.5 break-all text-xs text-[var(--text-primary)]">{refangedIoc}</p>
            </div>
            <button onClick={() => handleCopy(refangedIoc, 'Refanged IOC')} className="shrink-0 p-1.5 text-[var(--text-muted)] hover:text-sky-500" aria-label="Copy refanged">
              <Copy className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
