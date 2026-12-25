import { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  Binary,
  Check,
  CheckCircle2,
  Copy,
  Fingerprint,
  KeyRound,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { SAMPLE_JWT } from '../data/learnData';
import { copyToClipboard } from '../utils/exportUtils';

type ToolTab = 'hash' | 'encode' | 'jwt' | 'secrets';

interface CryptoToolkitProps {
  onNotify: (msg: string) => void;
}

function toHex(buf: ArrayBuffer): string {
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function decodeBase64Url(segment: string): string {
  const padded = segment
    .replace(/-/g, '+')
    .replace(/_/g, '/')
    .padEnd(Math.ceil(segment.length / 4) * 4, '=');
  return decodeURIComponent(escape(atob(padded)));
}

function safeBase64Encode(input: string, urlSafe = false): string {
  const b64 = btoa(unescape(encodeURIComponent(input)));
  return urlSafe ? b64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '') : b64;
}

function toHexString(input: string): string {
  return Array.from(new TextEncoder().encode(input))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join(' ');
}

function fromHexString(input: string): string {
  const clean = input.replace(/[^0-9a-fA-F]/g, '');
  if (clean.length % 2 !== 0) throw new Error('Hex string must have an even number of characters.');
  const bytes = new Uint8Array(clean.length / 2);
  for (let i = 0; i < clean.length; i += 2) {
    bytes[i / 2] = parseInt(clean.slice(i, i + 2), 16);
  }
  return new TextDecoder().decode(bytes);
}

function escapeHtml(str: string): string {
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function unescapeHtml(str: string): string {
  const doc = new DOMParser().parseFromString(str, 'text/html');
  return doc.documentElement.textContent || '';
}

function randomSecret(bytes: number, format: 'hex' | 'base64url' | 'api-key'): string {
  const buf = new Uint8Array(bytes);
  crypto.getRandomValues(buf);
  if (format === 'hex') {
    return Array.from(buf, (b) => b.toString(16).padStart(2, '0')).join('');
  }
  let bin = '';
  buf.forEach((b) => (bin += String.fromCharCode(b)));
  const b64url = btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  return format === 'api-key' ? `sk_aegis_${b64url}` : b64url;
}

export function CryptoToolkit({ onNotify }: CryptoToolkitProps) {
  const [tab, setTab] = useState<ToolTab>('hash');

  // Hash & HMAC state
  const [hashInput, setHashInput] = useState('AegisSec integrity verification sample');
  const [hmacKey, setHmacKey] = useState('my-webhook-secret');
  const [expectedHash, setExpectedHash] = useState('');
  const [hashes, setHashes] = useState<Record<string, string>>({});
  const [hmac256, setHmac256] = useState('');

  // Encode / Decode state
  const [encMode, setEncMode] = useState<'base64' | 'base64url' | 'url' | 'hex' | 'html'>('base64');
  const [encInput, setEncInput] = useState('{"role":"analyst","access":"read:alerts"}');
  const [encDir, setEncDir] = useState<'encode' | 'decode'>('encode');

  // JWT state
  const [jwtInput, setJwtInput] = useState(SAMPLE_JWT);

  // Secrets state
  const [secretBytes, setSecretBytes] = useState(32);
  const [secretFormat, setSecretFormat] = useState<'hex' | 'base64url' | 'api-key'>('api-key');
  const [generatedList, setGeneratedList] = useState<string[]>(() => [
    randomSecret(32, 'api-key'),
    crypto.randomUUID(),
  ]);

  useEffect(() => {
    let active = true;
    const data = new TextEncoder().encode(hashInput);
    Promise.all([
      crypto.subtle.digest('SHA-1', data),
      crypto.subtle.digest('SHA-256', data),
      crypto.subtle.digest('SHA-384', data),
      crypto.subtle.digest('SHA-512', data),
    ])
      .then(([s1, s256, s384, s512]) => {
        if (!active) return;
        setHashes({
          'SHA-1 (legacy)': toHex(s1),
          'SHA-256': toHex(s256),
          'SHA-384': toHex(s384),
          'SHA-512': toHex(s512),
        });
      })
      .catch(() => {});

    if (hmacKey) {
      crypto.subtle
        .importKey(
          'raw',
          new TextEncoder().encode(hmacKey),
          { name: 'HMAC', hash: 'SHA-256' },
          false,
          ['sign']
        )
        .then((key) => crypto.subtle.sign('HMAC', key, data))
        .then((sig) => active && setHmac256(toHex(sig)))
        .catch(() => active && setHmac256(''));
    } else {
      setHmac256('');
    }
    return () => {
      active = false;
    };
  }, [hashInput, hmacKey]);

  const compareResult = useMemo(() => {
    const target = expectedHash.trim().toLowerCase();
    if (!target) return null;
    const matchedAlg = Object.entries(hashes).find(([, val]) => val.toLowerCase() === target);
    if (matchedAlg) return { matched: true, label: `Exact match with ${matchedAlg[0]}` };
    if (hmac256 && hmac256.toLowerCase() === target) {
      return { matched: true, label: 'Exact match with HMAC-SHA256' };
    }
    return { matched: false, label: 'No match — digest differs from computed hashes.' };
  }, [expectedHash, hashes, hmac256]);

  const encResult = useMemo(() => {
    try {
      if (encMode === 'base64') {
        return { out: encDir === 'encode' ? safeBase64Encode(encInput, false) : decodeBase64Url(encInput) };
      }
      if (encMode === 'base64url') {
        return { out: encDir === 'encode' ? safeBase64Encode(encInput, true) : decodeBase64Url(encInput) };
      }
      if (encMode === 'url') {
        return { out: encDir === 'encode' ? encodeURIComponent(encInput) : decodeURIComponent(encInput) };
      }
      if (encMode === 'hex') {
        return { out: encDir === 'encode' ? toHexString(encInput) : fromHexString(encInput) };
      }
      return { out: encDir === 'encode' ? escapeHtml(encInput) : unescapeHtml(encInput) };
    } catch (err) {
      return { error: String(err instanceof Error ? err.message : 'Conversion failed — verify input format.') };
    }
  }, [encMode, encDir, encInput]);

  const jwtAudit = useMemo(() => {
    const parts = jwtInput.trim().split('.');
    if (parts.length < 2) return { error: 'JWT must contain at least header.payload separated by dots.' };
    try {
      const header = JSON.parse(decodeBase64Url(parts[0]));
      const payload = JSON.parse(decodeBase64Url(parts[1]));
      const warnings: string[] = [];
      const alg = String(header?.alg || '').toLowerCase();
      if (!alg || alg === 'none') {
        warnings.push('Critical: Token uses alg:"none" — unsigned tokens MUST be rejected.');
      }
      if (alg === 'hs256' && header?.jwk) {
        warnings.push('Warning: Embedded jwk header with HMAC can signal algorithm confusion.');
      }
      if (!parts[2]) {
        warnings.push('Warning: Missing signature segment.');
      }
      if (!payload?.exp) {
        warnings.push('Medium: Missing `exp` claim — token never expires.');
      } else if (Number(payload.exp) * 1000 < Date.now()) {
        warnings.push(`Expired: Token expired on ${new Date(Number(payload.exp) * 1000).toLocaleString()}.`);
      }
      const sensitiveKeys = Object.keys(payload || {}).filter((k) =>
        /password|secret|apikey|api_key|private|ssn|token/i.test(k)
      );
      if (sensitiveKeys.length > 0) {
        warnings.push(`Sensitive keys exposed in Base64 payload: ${sensitiveKeys.join(', ')}`);
      }
      return { header, payload, hasSig: Boolean(parts[2]), warnings };
    } catch {
      return { error: 'Unable to parse Base64URL JSON segments.' };
    }
  }, [jwtInput]);

  const handleCopy = async (text: string, label: string) => {
    const ok = await copyToClipboard(text);
    onNotify(ok ? `${label} copied to clipboard` : 'Clipboard unavailable');
  };

  const regenerateSecrets = () => {
    setGeneratedList([
      randomSecret(secretBytes, secretFormat),
      randomSecret(secretBytes, secretFormat),
      crypto.randomUUID(),
    ]);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-end">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-[var(--text-primary)]">Crypto & Encoding Toolkit</h1>
          <p className="mt-1 text-sm text-[var(--text-secondary)]">
            Everyday hashing, HMAC signing, encoding, JWT auditing, and CSPRNG secrets — 100% local in your browser.
          </p>
        </div>
        <div className="grid grid-cols-2 gap-1 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-card)] p-1 sm:flex">
          {[
            { id: 'hash' as ToolTab, label: 'Hashes', icon: <Fingerprint className="h-3.5 w-3.5" /> },
            { id: 'encode' as ToolTab, label: 'Encode', icon: <Binary className="h-3.5 w-3.5" /> },
            { id: 'jwt' as ToolTab, label: 'JWT Audit', icon: <ShieldCheck className="h-3.5 w-3.5" /> },
            { id: 'secrets' as ToolTab, label: 'Secrets', icon: <KeyRound className="h-3.5 w-3.5" /> },
          ].map((t) => (
            <button
              key={t.id}
              onClick={() => setTab(t.id)}
              className={`inline-flex items-center justify-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-semibold transition-colors ${
                tab === t.id
                  ? 'bg-sky-500 text-white'
                  : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
              }`}
            >
              {t.icon}
              {t.label}
            </button>
          ))}
        </div>
      </div>

      {tab === 'hash' && (
        <div className="space-y-4">
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
            <div className="surface-card p-4 sm:p-5 lg:col-span-2">
              <label className="mb-1.5 block text-xs font-semibold text-[var(--text-secondary)]">
                Input text / payload
              </label>
              <textarea
                rows={4}
                value={hashInput}
                onChange={(e) => setHashInput(e.target.value)}
                spellCheck={false}
                className="font-mono-code w-full rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-elevated)] p-3 text-xs text-[var(--text-primary)] focus:border-sky-500 focus:outline-none"
              />
            </div>
            <div className="surface-card space-y-3 p-4 sm:p-5">
              <div>
                <label className="mb-1.5 block text-xs font-semibold text-[var(--text-secondary)]">
                  HMAC-SHA256 Secret Key
                </label>
                <input
                  type="text"
                  value={hmacKey}
                  onChange={(e) => setHmacKey(e.target.value)}
                  className="font-mono-code surface-elevated w-full px-3 py-2 text-xs text-[var(--text-primary)] focus:border-sky-500 focus:outline-none"
                />
              </div>
              <div>
                <label className="mb-1.5 block text-xs font-semibold text-[var(--text-secondary)]">
                  Verify Expected Hash
                </label>
                <input
                  type="text"
                  value={expectedHash}
                  onChange={(e) => setExpectedHash(e.target.value)}
                  placeholder="Paste checksum to compare..."
                  className="font-mono-code surface-elevated w-full px-3 py-2 text-xs text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus:border-sky-500 focus:outline-none"
                />
              </div>
              {compareResult && (
                <div
                  className={`flex items-center gap-2 rounded-lg border px-3 py-2 text-xs ${
                    compareResult.matched
                      ? 'border-emerald-500/35 bg-emerald-500/12 text-emerald-500'
                      : 'border-rose-500/35 bg-rose-500/12 text-rose-500'
                  }`}
                >
                  {compareResult.matched ? (
                    <CheckCircle2 className="h-4 w-4 shrink-0" />
                  ) : (
                    <ShieldAlert className="h-4 w-4 shrink-0" />
                  )}
                  <span>{compareResult.label}</span>
                </div>
              )}
            </div>
          </div>

          <div className="surface-card divide-y divide-[var(--border-subtle)] overflow-hidden">
            {[...Object.entries(hashes), ...(hmac256 ? [['HMAC-SHA256', hmac256] as const] : [])].map(
              ([alg, digest]) => (
                <div
                  key={alg}
                  className="flex flex-col justify-between gap-2 p-4 sm:flex-row sm:items-center"
                >
                  <div className="min-w-0 flex-1">
                    <p className="text-[11px] font-semibold uppercase tracking-wider text-sky-500">{alg}</p>
                    <p className="font-mono-code mt-1 break-all text-xs text-[var(--text-primary)]">{digest}</p>
                  </div>
                  <button
                    onClick={() => handleCopy(digest, alg)}
                    className="surface-elevated inline-flex shrink-0 items-center justify-center gap-1.5 px-3 py-1.5 text-xs font-medium text-[var(--text-secondary)] hover:border-sky-500/40 hover:text-[var(--text-primary)]"
                  >
                    <Copy className="h-3.5 w-3.5" />
                    Copy
                  </button>
                </div>
              )
            )}
          </div>
        </div>
      )}

      {tab === 'encode' && (
        <div className="space-y-4">
          <div className="surface-card p-4 sm:p-5">
            <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
              <div className="flex flex-wrap gap-1.5">
                {(
                  [
                    { id: 'base64', label: 'Base64' },
                    { id: 'base64url', label: 'Base64URL' },
                    { id: 'url', label: 'URL Encode' },
                    { id: 'hex', label: 'Hex' },
                    { id: 'html', label: 'HTML Entities' },
                  ] as const
                ).map((m) => (
                  <button
                    key={m.id}
                    onClick={() => setEncMode(m.id)}
                    className={`rounded-md border px-3 py-1.5 text-xs font-semibold transition-colors ${
                      encMode === m.id
                        ? 'border-sky-500 bg-sky-500/15 text-sky-500'
                        : 'border-[var(--border-subtle)] bg-[var(--bg-elevated)] text-[var(--text-secondary)]'
                    }`}
                  >
                    {m.label}
                  </button>
                ))}
              </div>
              <div className="flex rounded-lg bg-[var(--bg-elevated)] p-1">
                {(['encode', 'decode'] as const).map((d) => (
                  <button
                    key={d}
                    onClick={() => setEncDir(d)}
                    className={`rounded-md px-3 py-1 text-xs font-semibold capitalize ${
                      encDir === d
                        ? 'bg-[var(--bg-card)] text-[var(--text-primary)] shadow-sm'
                        : 'text-[var(--text-muted)]'
                    }`}
                  >
                    {d}
                  </button>
                ))}
              </div>
            </div>

            <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
              <div>
                <label className="mb-1.5 block text-xs font-semibold text-[var(--text-secondary)]">Input</label>
                <textarea
                  rows={6}
                  value={encInput}
                  onChange={(e) => setEncInput(e.target.value)}
                  spellCheck={false}
                  className="font-mono-code w-full rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-elevated)] p-3 text-xs text-[var(--text-primary)] focus:border-sky-500 focus:outline-none"
                />
              </div>
              <div>
                <div className="mb-1.5 flex items-center justify-between">
                  <label className="text-xs font-semibold text-[var(--text-secondary)]">Output</label>
                  {'out' in encResult && encResult.out && (
                    <button
                      onClick={() => handleCopy(encResult.out || '', 'Converted output')}
                      className="inline-flex items-center gap-1 text-xs font-semibold text-sky-500 hover:underline"
                    >
                      <Copy className="h-3 w-3" /> Copy
                    </button>
                  )}
                </div>
                {'error' in encResult ? (
                  <div className="rounded-lg border border-rose-500/35 bg-rose-500/10 p-3 text-xs text-rose-500">
                    {encResult.error}
                  </div>
                ) : (
                  <textarea
                    rows={6}
                    readOnly
                    value={encResult.out}
                    className="font-mono-code w-full rounded-lg border border-[var(--border-subtle)] bg-[#0b1120] p-3 text-xs text-sky-100 focus:outline-none"
                  />
                )}
              </div>
            </div>
          </div>
        </div>
      )}

      {tab === 'jwt' && (
        <div className="space-y-4">
          <div className="surface-card p-4 sm:p-5">
            <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
              <label className="text-xs font-semibold text-[var(--text-secondary)]">
                Paste JWT token to inspect & audit risks
              </label>
              <div className="flex flex-wrap gap-1.5">
                <button
                  onClick={() => setJwtInput(SAMPLE_JWT)}
                  className="rounded border border-[var(--border-subtle)] bg-[var(--bg-elevated)] px-2 py-1 text-[11px] font-medium text-[var(--text-secondary)]"
                >
                  Standard sample
                </button>
                <button
                  onClick={() =>
                    setJwtInput(
                      `${safeBase64Encode('{"alg":"none","typ":"JWT"}', true)}.${safeBase64Encode(
                        '{"sub":"admin","role":"superuser","api_key":"demo_secret"}',
                        true
                      )}.`
                    )
                  }
                  className="rounded border border-rose-500/30 bg-rose-500/10 px-2 py-1 text-[11px] font-medium text-rose-500"
                >
                  Risky alg:none sample
                </button>
              </div>
            </div>
            <textarea
              rows={3}
              value={jwtInput}
              onChange={(e) => setJwtInput(e.target.value)}
              spellCheck={false}
              className="font-mono-code w-full rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-elevated)] p-3 text-xs text-[var(--text-primary)] focus:border-sky-500 focus:outline-none"
            />
          </div>

          {'error' in jwtAudit ? (
            <div className="rounded-xl border border-rose-500/35 bg-rose-500/10 p-4 text-xs text-rose-500">
              {jwtAudit.error}
            </div>
          ) : (
            <>
              {jwtAudit.warnings.length > 0 ? (
                <div className="space-y-2">
                  {jwtAudit.warnings.map((w, idx) => (
                    <div
                      key={idx}
                      className="flex items-start gap-2 rounded-lg border border-amber-500/30 bg-amber-500/10 px-3.5 py-2.5 text-xs text-amber-700 dark:text-amber-300"
                    >
                      <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
                      <span>{w}</span>
                    </div>
                  ))}
                </div>
              ) : (
                <div className="flex items-center gap-2 rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-3.5 py-2.5 text-xs text-emerald-600 dark:text-emerald-400">
                  <CheckCircle2 className="h-4 w-4" />
                  No structural JWT red flags detected (always verify signature server-side).
                </div>
              )}

              <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
                <div className="overflow-hidden rounded-xl border border-[var(--border-subtle)] bg-[#0b1120] p-4">
                  <p className="text-[11px] font-semibold uppercase tracking-wider text-rose-400">Header</p>
                  <pre className="font-mono-code mt-2 overflow-x-auto text-xs text-rose-200">
                    {JSON.stringify(jwtAudit.header, null, 2)}
                  </pre>
                </div>
                <div className="overflow-hidden rounded-xl border border-[var(--border-subtle)] bg-[#0b1120] p-4">
                  <p className="text-[11px] font-semibold uppercase tracking-wider text-purple-400">Payload</p>
                  <pre className="font-mono-code mt-2 overflow-x-auto text-xs text-purple-200">
                    {JSON.stringify(jwtAudit.payload, null, 2)}
                  </pre>
                </div>
              </div>
            </>
          )}
        </div>
      )}

      {tab === 'secrets' && (
        <div className="surface-card space-y-5 p-4 sm:p-5">
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
            <div>
              <label className="mb-1.5 block text-xs font-semibold text-[var(--text-secondary)]">
                Format
              </label>
              <select
                value={secretFormat}
                onChange={(e) => setSecretFormat(e.target.value as 'hex' | 'base64url' | 'api-key')}
                className="surface-elevated w-full px-3 py-2 text-xs text-[var(--text-primary)]"
              >
                <option value="api-key">Prefixed API Key (sk_aegis_...)</option>
                <option value="base64url">Base64URL Token (JWT / OAuth)</option>
                <option value="hex">Hexadecimal Secret (HMAC / AES)</option>
              </select>
            </div>
            <div>
              <label className="mb-1.5 flex justify-between text-xs font-semibold text-[var(--text-secondary)]">
                <span>Entropy Bytes</span>
                <span className="font-mono-code text-sky-500">{secretBytes} B ({secretBytes * 8} bits)</span>
              </label>
              <input
                type="range"
                min={16}
                max={64}
                step={8}
                value={secretBytes}
                onChange={(e) => setSecretBytes(Number(e.target.value))}
                className="mt-2 w-full accent-sky-500"
              />
            </div>
            <div className="flex items-end">
              <button
                onClick={regenerateSecrets}
                className="inline-flex w-full items-center justify-center gap-2 rounded-lg bg-sky-500 px-4 py-2 text-xs font-semibold text-white hover:bg-sky-600"
              >
                <RefreshCw className="h-3.5 w-3.5" />
                Generate Fresh Keys
              </button>
            </div>
          </div>

          <div className="space-y-2.5">
            {generatedList.map((val, i) => (
              <div
                key={`${i}-${val.slice(0, 8)}`}
                className="surface-elevated flex flex-col justify-between gap-2 px-3.5 py-3 sm:flex-row sm:items-center"
              >
                <div className="min-w-0">
                  <p className="text-[10px] font-semibold uppercase tracking-wider text-[var(--text-muted)]">
                    {i === generatedList.length - 1 ? 'UUID v4' : `Secret #${i + 1}`}
                  </p>
                  <p className="font-mono-code mt-0.5 break-all text-xs text-[var(--text-primary)]">{val}</p>
                </div>
                <button
                  onClick={() => handleCopy(val, i === generatedList.length - 1 ? 'UUID v4' : 'Secret')}
                  className="inline-flex shrink-0 items-center justify-center gap-1 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-card)] px-2.5 py-1.5 text-xs font-medium text-[var(--text-secondary)] hover:border-sky-500/40"
                >
                  <Check className="hidden h-3 w-3" />
                  <Copy className="h-3.5 w-3.5" />
                  Copy
                </button>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
