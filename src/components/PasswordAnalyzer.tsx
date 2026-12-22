import { useMemo, useState } from 'react';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  Eye,
  EyeOff,
  KeyRound,
  Lock,
  RefreshCw,
  ShieldCheck,
  XCircle,
} from 'lucide-react';
import { analyzePassword, generatePassword } from '../utils/passwordAnalyzer';

const SCORE_META = [
  { color: 'bg-rose-500', text: 'text-rose-500', width: '20%' },
  { color: 'bg-orange-500', text: 'text-orange-500', width: '40%' },
  { color: 'bg-amber-500', text: 'text-amber-500', width: '60%' },
  { color: 'bg-sky-500', text: 'text-sky-500', width: '80%' },
  { color: 'bg-emerald-500', text: 'text-emerald-500', width: '100%' },
];

export function PasswordAnalyzer() {
  const [password, setPassword] = useState('Saffron-Lantern-92-Quartz');
  const [showPassword, setShowPassword] = useState(true);
  const [copied, setCopied] = useState(false);

  const [genLength, setGenLength] = useState(18);
  const [genMode, setGenMode] = useState<'random' | 'passphrase'>('random');
  const [useUpper, setUseUpper] = useState(true);
  const [useLower, setUseLower] = useState(true);
  const [useDigits, setUseDigits] = useState(true);
  const [useSymbols, setUseSymbols] = useState(true);

  const analysis = useMemo(() => analyzePassword(password), [password]);
  const scoreStyle = SCORE_META[analysis.score];

  const handleGenerate = () => {
    const next = generatePassword({
      length: genLength,
      uppercase: useUpper,
      lowercase: useLower,
      digits: useDigits,
      symbols: useSymbols,
      mode: genMode,
    });
    setPassword(next);
  };

  const handleCopy = async () => {
    if (!password) return;
    await navigator.clipboard.writeText(password);
    setCopied(true);
    setTimeout(() => setCopied(false), 1600);
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight text-[var(--text-primary)]">
          Password Strength Analyzer
        </h1>
        <p className="mt-1 text-sm text-[var(--text-secondary)]">
          Runs 100% locally in your browser — nothing you type is ever transmitted or logged.
        </p>
      </div>

      {/* Main Input Card */}
      <div className="surface-card p-5">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <label
            htmlFor="pw-input"
            className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-[var(--text-muted)]"
          >
            <Lock className="h-3.5 w-3.5 text-emerald-500" />
            Local Password Inspector
          </label>
          <div className="flex flex-wrap gap-1.5">
            {[
              { label: 'Weak sample', val: 'Password123' },
              { label: 'Pattern sample', val: 'qwerty2025!' },
              { label: 'Strong sample', val: 'C0b4lt!Raven_Marble#79' },
            ].map((sample) => (
              <button
                key={sample.label}
                onClick={() => setPassword(sample.val)}
                className="rounded border border-[var(--border-subtle)] bg-[var(--bg-elevated)] px-2 py-1 text-[11px] font-medium text-[var(--text-secondary)] hover:border-sky-500/40 hover:text-[var(--text-primary)]"
              >
                {sample.label}
              </button>
            ))}
          </div>
        </div>

        <div className="relative flex items-center">
          <input
            id="pw-input"
            type={showPassword ? 'text' : 'password'}
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            placeholder="Type or generate a password to evaluate..."
            spellCheck={false}
            autoComplete="off"
            className="font-mono-code w-full rounded-lg border border-[var(--border-strong)] bg-[var(--bg-elevated)] py-3.5 pl-4 pr-24 text-base text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus:border-sky-500 focus:outline-none focus:ring-2 focus:ring-sky-500/20"
          />
          <div className="absolute right-2 flex items-center gap-1">
            <button
              onClick={() => setShowPassword((s) => !s)}
              className="rounded-md p-2 text-[var(--text-muted)] hover:bg-[var(--bg-card)] hover:text-[var(--text-primary)]"
              title={showPassword ? 'Hide password' : 'Show password'}
              aria-label="Toggle password visibility"
            >
              {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
            </button>
            <button
              onClick={handleCopy}
              className="rounded-md p-2 text-[var(--text-muted)] hover:bg-[var(--bg-card)] hover:text-[var(--text-primary)]"
              title="Copy password"
              aria-label="Copy password"
            >
              {copied ? <Check className="h-4 w-4 text-emerald-500" /> : <Copy className="h-4 w-4" />}
            </button>
          </div>
        </div>

        {/* Strength Bar */}
        <div className="mt-4">
          <div className="mb-1.5 flex items-center justify-between text-xs">
            <span className={`text-sm font-bold ${password ? scoreStyle.text : 'text-[var(--text-muted)]'}`}>
              {password ? analysis.label : 'Enter a password'}
            </span>
            <div className="flex items-center gap-4 text-[var(--text-secondary)]">
              <span>
                Length: <strong className="font-mono-code text-[var(--text-primary)]">{analysis.length}</strong>
              </span>
              <span>
                Entropy: <strong className="font-mono-code text-[var(--text-primary)]">{analysis.entropyBits} bits</strong>
              </span>
              <span>
                Pool: <strong className="font-mono-code text-[var(--text-primary)]">{analysis.charsetSize} chars</strong>
              </span>
            </div>
          </div>
          <div className="h-2.5 w-full overflow-hidden rounded-full bg-[var(--bg-elevated)]">
            <div
              className={`h-full rounded-full transition-all duration-300 ${password ? scoreStyle.color : 'w-0'}`}
              style={{ width: password ? scoreStyle.width : '0%' }}
            />
          </div>
        </div>
      </div>

      {/* Crack Times */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        {[
          {
            label: 'Online Throttled',
            sub: '100 guesses / hour',
            value: analysis.crackTimes.onlineThrottled,
          },
          {
            label: 'Online Unthrottled',
            sub: '100 guesses / sec',
            value: analysis.crackTimes.onlineUnthrottled,
          },
          {
            label: 'Offline Slow Hash',
            sub: 'bcrypt / Argon2 (10k/s)',
            value: analysis.crackTimes.offlineSlowHash,
          },
          {
            label: 'Offline Fast GPU Rig',
            sub: 'MD5 / NTLM (100B/s)',
            value: analysis.crackTimes.offlineFastGpu,
          },
        ].map((item) => (
          <div key={item.label} className="surface-card p-4">
            <p className="text-xs font-medium text-[var(--text-secondary)]">{item.label}</p>
            <p className="mt-1.5 text-lg font-bold tracking-tight text-[var(--text-primary)]">
              {password ? item.value : '—'}
            </p>
            <p className="mt-1 text-[11px] text-[var(--text-muted)]">{item.sub}</p>
          </div>
        ))}
      </div>

      {/* Checks + Warnings + Generator */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <div className="surface-card p-5">
          <h2 className="mb-3 flex items-center gap-2 text-sm font-semibold text-[var(--text-primary)]">
            <ShieldCheck className="h-4 w-4 text-sky-500" />
            Policy Checklist
          </h2>
          <ul className="space-y-2.5">
            {analysis.checks.map((c) => (
              <li key={c.id} className="flex items-center justify-between text-xs">
                <span className={c.passed ? 'text-[var(--text-primary)]' : 'text-[var(--text-muted)]'}>
                  {c.label}
                </span>
                {c.passed ? (
                  <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-500" />
                ) : (
                  <XCircle className="h-4 w-4 shrink-0 text-rose-500/70" />
                )}
              </li>
            ))}
          </ul>

          <div className="mt-5 grid grid-cols-4 gap-2 border-t border-[var(--border-subtle)] pt-4 text-center">
            {[
              { label: 'a-z', val: analysis.composition.lowercase },
              { label: 'A-Z', val: analysis.composition.uppercase },
              { label: '0-9', val: analysis.composition.digits },
              { label: '!@#', val: analysis.composition.symbols },
            ].map((b) => (
              <div key={b.label} className="surface-elevated py-2">
                <p className="font-mono-code text-sm font-bold text-[var(--text-primary)]">{b.val}</p>
                <p className="text-[10px] text-[var(--text-muted)]">{b.label}</p>
              </div>
            ))}
          </div>
        </div>

        <div className="surface-card p-5">
          <h2 className="mb-3 flex items-center gap-2 text-sm font-semibold text-[var(--text-primary)]">
            <AlertTriangle className="h-4 w-4 text-amber-500" />
            Findings & Recommendations
          </h2>
          {analysis.warnings.length > 0 ? (
            <div className="space-y-2">
              {analysis.warnings.map((w, i) => (
                <div
                  key={i}
                  className="rounded-lg border border-amber-500/25 bg-amber-500/10 px-3 py-2 text-xs text-amber-700 dark:text-amber-300"
                >
                  {w}
                </div>
              ))}
            </div>
          ) : (
            <div className="rounded-lg border border-emerald-500/25 bg-emerald-500/10 px-3 py-2.5 text-xs text-emerald-700 dark:text-emerald-300">
              No common weaknesses, sequences, or dictionary fragments detected.
            </div>
          )}

          {analysis.suggestions.length > 0 && (
            <div className="mt-4">
              <p className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-[var(--text-muted)]">
                How to improve
              </p>
              <ul className="space-y-1.5 text-xs text-[var(--text-secondary)]">
                {analysis.suggestions.map((s, i) => (
                  <li key={i} className="flex gap-2">
                    <span className="text-sky-500">•</span>
                    <span>{s}</span>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>

        <div className="surface-card p-5">
          <h2 className="mb-3 flex items-center gap-2 text-sm font-semibold text-[var(--text-primary)]">
            <KeyRound className="h-4 w-4 text-emerald-500" />
            CSPRNG Generator
          </h2>
          <div className="mb-4 grid grid-cols-2 gap-1.5 rounded-lg bg-[var(--bg-elevated)] p-1">
            {(['random', 'passphrase'] as const).map((m) => (
              <button
                key={m}
                onClick={() => setGenMode(m)}
                className={`rounded-md py-1.5 text-xs font-semibold capitalize transition-colors ${
                  genMode === m
                    ? 'bg-[var(--bg-card)] text-[var(--text-primary)] shadow-sm'
                    : 'text-[var(--text-muted)] hover:text-[var(--text-primary)]'
                }`}
              >
                {m}
              </button>
            ))}
          </div>

          <div className="mb-4">
            <div className="mb-1.5 flex justify-between text-xs">
              <span className="text-[var(--text-secondary)]">
                {genMode === 'random' ? 'Length' : 'Target complexity'}
              </span>
              <span className="font-mono-code font-semibold text-[var(--text-primary)]">
                {genMode === 'random' ? `${genLength} chars` : `${Math.max(4, Math.min(7, Math.round(genLength / 4)))} words`}
              </span>
            </div>
            <input
              type="range"
              min={10}
              max={32}
              value={genLength}
              onChange={(e) => setGenLength(Number(e.target.value))}
              className="w-full accent-sky-500"
            />
          </div>

          <div className="mb-4 grid grid-cols-2 gap-2 text-xs">
            {[
              { label: 'Uppercase', checked: useUpper, set: setUseUpper },
              { label: 'Lowercase', checked: useLower, set: setUseLower },
              { label: 'Numbers', checked: useDigits, set: setUseDigits },
              { label: 'Symbols', checked: useSymbols, set: setUseSymbols },
            ].map((opt) => (
              <label
                key={opt.label}
                className="surface-elevated flex cursor-pointer items-center gap-2 px-2.5 py-2 text-[var(--text-secondary)]"
              >
                <input
                  type="checkbox"
                  checked={opt.checked}
                  onChange={(e) => opt.set(e.target.checked)}
                  className="accent-sky-500"
                />
                {opt.label}
              </label>
            ))}
          </div>

          <button
            onClick={handleGenerate}
            className="flex w-full items-center justify-center gap-2 rounded-lg bg-sky-500 px-4 py-2.5 text-xs font-semibold text-white transition-colors hover:bg-sky-600"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            Generate Strong {genMode === 'random' ? 'Password' : 'Passphrase'}
          </button>
          <p className="mt-2.5 text-[11px] text-[var(--text-muted)]">
            Uses <code className="font-mono-code">crypto.getRandomValues()</code> for cryptographic randomness.
          </p>
        </div>
      </div>
    </div>
  );
}
