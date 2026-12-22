import { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  BookOpen,
  Check,
  CheckCircle2,
  Copy,
  FlaskConical,
  HelpCircle,
  XCircle,
} from 'lucide-react';
import { LEARN_TRACKS, SAMPLE_JWT, type LearnTrack } from '../data/learnData';

interface LearnHubProps {
  trackId: LearnTrack['id'];
}

function CopySnippet({ label, code }: { label: string; code: string }) {
  const [copied, setCopied] = useState(false);
  const handleCopy = async () => {
    await navigator.clipboard.writeText(code);
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  };
  return (
    <div className="mt-3 overflow-hidden rounded-lg border border-[var(--border-subtle)] bg-[#0b1120]">
      <div className="flex items-center justify-between border-b border-slate-800 px-3 py-1.5 text-[11px] text-slate-400">
        <span>{label}</span>
        <button
          onClick={handleCopy}
          className="inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-slate-300 hover:bg-slate-800"
        >
          {copied ? <Check className="h-3 w-3 text-emerald-400" /> : <Copy className="h-3 w-3" />}
          {copied ? 'Copied' : 'Copy'}
        </button>
      </div>
      <pre className="font-mono-code overflow-x-auto p-3 text-xs leading-relaxed text-sky-100">
        {code}
      </pre>
    </div>
  );
}

/* Interactive Mini-Lab: Networking (TCP Handshake + Subnet Calculator) */
function NetworkingLab() {
  const [step, setStep] = useState(0);
  const [cidr, setCidr] = useState(24);

  const totalIps = Math.pow(2, 32 - cidr);
  const usableIps = cidr >= 31 ? totalIps : Math.max(0, totalIps - 2);
  const maskOctets = Array.from({ length: 4 }, (_, i) => {
    const bits = Math.max(0, Math.min(8, cidr - i * 8));
    return bits === 0 ? 0 : 256 - Math.pow(2, 8 - bits);
  }).join('.');

  const steps = [
    { label: '1. SYN', from: 'Client → Server', desc: 'Client picks random sequence number seq=1000 and sets SYN=1 to request a connection.' },
    { label: '2. SYN-ACK', from: 'Server → Client', desc: 'Open port responds with SYN=1, ACK=1001, and its own sequence number seq=5000.' },
    { label: '3. ACK', from: 'Client → Server', desc: 'Client confirms with ACK=5001. TCP socket is now ESTABLISHED and ready for TLS/HTTP.' },
  ];

  return (
    <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
      <div className="surface-card p-5">
        <h3 className="flex items-center gap-2 text-sm font-semibold text-[var(--text-primary)]">
          <FlaskConical className="h-4 w-4 text-sky-500" />
          TCP 3-Way Handshake Stepper
        </h3>
        <div className="mt-4 flex gap-2">
          {steps.map((s, idx) => (
            <button
              key={s.label}
              onClick={() => setStep(idx)}
              className={`flex-1 rounded-lg border px-2 py-2 text-xs font-semibold transition-colors ${
                step === idx
                  ? 'border-sky-500 bg-sky-500/15 text-sky-500'
                  : 'border-[var(--border-subtle)] bg-[var(--bg-elevated)] text-[var(--text-secondary)]'
              }`}
            >
              {s.label}
            </button>
          ))}
        </div>
        <div className="surface-elevated mt-4 p-4">
          <p className="font-mono-code text-xs font-bold text-sky-500">{steps[step].from}</p>
          <p className="mt-1.5 text-xs leading-relaxed text-[var(--text-secondary)]">{steps[step].desc}</p>
        </div>
      </div>

      <div className="surface-card p-5">
        <h3 className="flex items-center gap-2 text-sm font-semibold text-[var(--text-primary)]">
          <FlaskConical className="h-4 w-4 text-sky-500" />
          IPv4 CIDR Subnet Calculator
        </h3>
        <div className="mt-4">
          <div className="mb-1.5 flex justify-between text-xs">
            <span className="text-[var(--text-secondary)]">Prefix length</span>
            <span className="font-mono-code font-bold text-sky-500">/{cidr}</span>
          </div>
          <input
            type="range"
            min={8}
            max={32}
            value={cidr}
            onChange={(e) => setCidr(Number(e.target.value))}
            className="w-full accent-sky-500"
          />
        </div>
        <div className="mt-4 grid grid-cols-3 gap-2 text-center">
          <div className="surface-elevated p-2.5">
            <p className="text-[10px] uppercase text-[var(--text-muted)]">Subnet Mask</p>
            <p className="font-mono-code mt-1 text-xs font-bold text-[var(--text-primary)]">{maskOctets}</p>
          </div>
          <div className="surface-elevated p-2.5">
            <p className="text-[10px] uppercase text-[var(--text-muted)]">Total IPs</p>
            <p className="font-mono-code mt-1 text-xs font-bold text-[var(--text-primary)]">{totalIps.toLocaleString()}</p>
          </div>
          <div className="surface-elevated p-2.5">
            <p className="text-[10px] uppercase text-[var(--text-muted)]">Usable Hosts</p>
            <p className="font-mono-code mt-1 text-xs font-bold text-emerald-500">{usableIps.toLocaleString()}</p>
          </div>
        </div>
      </div>
    </div>
  );
}

/* Interactive Mini-Lab: Security (Real Web Crypto SHA-256 + Base64 contrast) */
function SecurityLab() {
  const [text, setText] = useState('AegisSec-Integrity-Check');
  const [sha256, setSha256] = useState('');

  useEffect(() => {
    let active = true;
    const enc = new TextEncoder().encode(text);
    crypto.subtle
      .digest('SHA-256', enc)
      .then((buf) => {
        if (!active) return;
        const hex = Array.from(new Uint8Array(buf))
          .map((b) => b.toString(16).padStart(2, '0'))
          .join('');
        setSha256(hex);
      })
      .catch(() => setSha256('Web Crypto unavailable'));
    return () => {
      active = false;
    };
  }, [text]);

  const base64 = useMemo(() => {
    try {
      return btoa(unescape(encodeURIComponent(text)));
    } catch {
      return '';
    }
  }, [text]);

  return (
    <div className="surface-card p-5">
      <h3 className="flex items-center gap-2 text-sm font-semibold text-[var(--text-primary)]">
        <FlaskConical className="h-4 w-4 text-rose-500" />
        Interactive Encoding vs Cryptographic Hashing Lab
      </h3>
      <p className="mt-1 text-xs text-[var(--text-secondary)]">
        Change a single character and notice how Base64 barely shifts while SHA-256 completely avalanches.
      </p>
      <input
        type="text"
        value={text}
        onChange={(e) => setText(e.target.value)}
        className="font-mono-code surface-elevated mt-3 w-full px-3 py-2 text-xs text-[var(--text-primary)] focus:border-sky-500 focus:outline-none"
      />
      <div className="mt-3 grid grid-cols-1 gap-3 md:grid-cols-2">
        <div className="surface-elevated p-3">
          <p className="text-[10px] font-semibold uppercase tracking-wider text-amber-500">
            Base64 Encoding (Reversible — NOT Encryption)
          </p>
          <p className="font-mono-code mt-1.5 break-all text-xs text-[var(--text-primary)]">{base64 || '—'}</p>
        </div>
        <div className="surface-elevated p-3">
          <p className="text-[10px] font-semibold uppercase tracking-wider text-emerald-500">
            SHA-256 Hash (One-Way Integrity Digest)
          </p>
          <p className="font-mono-code mt-1.5 break-all text-xs text-[var(--text-primary)]">{sha256 || '—'}</p>
        </div>
      </div>
    </div>
  );
}

/* Interactive Mini-Lab: Linux (chmod Permission Calculator) */
function LinuxLab() {
  const [bits, setBits] = useState({
    owner: { r: true, w: true, x: false },
    group: { r: false, w: false, x: false },
    other: { r: false, w: false, x: false },
  });

  const calc = (g: { r: boolean; w: boolean; x: boolean }) => (g.r ? 4 : 0) + (g.w ? 2 : 0) + (g.x ? 1 : 0);
  const sym = (g: { r: boolean; w: boolean; x: boolean }) =>
    `${g.r ? 'r' : '-'}${g.w ? 'w' : '-'}${g.x ? 'x' : '-'}`;

  const octal = `${calc(bits.owner)}${calc(bits.group)}${calc(bits.other)}`;
  const symbolic = `-${sym(bits.owner)}${sym(bits.group)}${sym(bits.other)}`;

  const toggle = (role: 'owner' | 'group' | 'other', perm: 'r' | 'w' | 'x') => {
    setBits((prev) => ({ ...prev, [role]: { ...prev[role], [perm]: !prev[role][perm] } }));
  };

  return (
    <div className="surface-card p-5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="flex items-center gap-2 text-sm font-semibold text-[var(--text-primary)]">
          <FlaskConical className="h-4 w-4 text-emerald-500" />
          Interactive <code className="font-mono-code">chmod</code> Permission Builder
        </h3>
        <div className="flex items-center gap-2">
          <span className="font-mono-code rounded bg-emerald-500/15 px-2.5 py-1 text-xs font-bold text-emerald-500">
            chmod {octal}
          </span>
          <span className="font-mono-code rounded bg-[var(--bg-elevated)] px-2.5 py-1 text-xs text-[var(--text-primary)]">
            {symbolic}
          </span>
        </div>
      </div>

      <div className="mt-4 grid grid-cols-1 gap-3 sm:grid-cols-3">
        {(['owner', 'group', 'other'] as const).map((role) => (
          <div key={role} className="surface-elevated p-3">
            <p className="mb-2 text-xs font-semibold capitalize text-[var(--text-primary)]">
              {role} ({calc(bits[role])})
            </p>
            <div className="flex flex-col gap-1.5 text-xs">
              {(['r', 'w', 'x'] as const).map((p) => (
                <label key={p} className="flex cursor-pointer items-center gap-2 text-[var(--text-secondary)]">
                  <input
                    type="checkbox"
                    checked={bits[role][p]}
                    onChange={() => toggle(role, p)}
                    className="accent-emerald-500"
                  />
                  {p === 'r' ? 'Read (4)' : p === 'w' ? 'Write (2)' : 'Execute (1)'}
                </label>
              ))}
            </div>
          </div>
        ))}
      </div>
      {octal === '777' && (
        <p className="mt-3 flex items-center gap-1.5 text-xs text-rose-500">
          <AlertTriangle className="h-3.5 w-3.5" />
          Warning: 777 grants every user read, write, and execute permissions — avoid on servers.
        </p>
      )}
    </div>
  );
}

/* Interactive Mini-Lab: APIs (Safe client-side JWT Inspector) */
function decodeBase64Url(segment: string): string {
  const padded = segment.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(segment.length / 4) * 4, '=');
  return decodeURIComponent(escape(atob(padded)));
}

function ApisLab() {
  const [token, setToken] = useState(SAMPLE_JWT);

  const decoded = useMemo(() => {
    const parts = token.trim().split('.');
    if (parts.length < 2) return { error: 'JWT must have header.payload.signature segments separated by dots.' };
    try {
      const header = JSON.parse(decodeBase64Url(parts[0]));
      const payload = JSON.parse(decodeBase64Url(parts[1]));
      return { header, payload, hasSig: Boolean(parts[2]) };
    } catch {
      return { error: 'Could not decode Base64URL JSON segments.' };
    }
  }, [token]);

  const algNone = decoded && 'header' in decoded && String(decoded.header?.alg || '').toLowerCase() === 'none';

  return (
    <div className="surface-card p-5">
      <h3 className="flex items-center gap-2 text-sm font-semibold text-[var(--text-primary)]">
        <FlaskConical className="h-4 w-4 text-purple-500" />
        Interactive JWT Header & Payload Inspector
      </h3>
      <p className="mt-1 text-xs text-[var(--text-secondary)]">
        Decodes locally without sending tokens anywhere. Notice the payload is readable without a secret key.
      </p>
      <textarea
        value={token}
        onChange={(e) => setToken(e.target.value)}
        rows={3}
        spellCheck={false}
        className="font-mono-code surface-elevated mt-3 w-full p-2.5 text-xs text-[var(--text-primary)] focus:border-purple-500 focus:outline-none"
      />
      {'error' in decoded ? (
        <p className="mt-2 text-xs text-rose-500">{decoded.error}</p>
      ) : (
        <div className="mt-3 grid grid-cols-1 gap-3 md:grid-cols-2">
          <div className="overflow-hidden rounded-lg border border-[var(--border-subtle)] bg-[#0b1120] p-3">
            <p className="text-[10px] font-semibold uppercase tracking-wider text-rose-400">Header</p>
            <pre className="font-mono-code mt-1.5 overflow-x-auto text-xs text-rose-200">
              {JSON.stringify(decoded.header, null, 2)}
            </pre>
            {algNone && (
              <p className="mt-2 text-[11px] font-semibold text-amber-400">
                Warning: alg="none" detected — servers MUST reject unsigned tokens!
              </p>
            )}
          </div>
          <div className="overflow-hidden rounded-lg border border-[var(--border-subtle)] bg-[#0b1120] p-3">
            <p className="text-[10px] font-semibold uppercase tracking-wider text-purple-400">Payload</p>
            <pre className="font-mono-code mt-1.5 overflow-x-auto text-xs text-purple-200">
              {JSON.stringify(decoded.payload, null, 2)}
            </pre>
          </div>
        </div>
      )}
    </div>
  );
}

export function LearnHub({ trackId }: LearnHubProps) {
  const track = LEARN_TRACKS[trackId];
  const storageKey = `aegissec_learn_${trackId}`;

  const [completedLessons, setCompletedLessons] = useState<string[]>(() => {
    try {
      const saved = localStorage.getItem(storageKey);
      return saved ? JSON.parse(saved) : [];
    } catch {
      return [];
    }
  });
  const [answers, setAnswers] = useState<Record<string, number>>({});

  useEffect(() => {
    try {
      const saved = localStorage.getItem(storageKey);
      setCompletedLessons(saved ? JSON.parse(saved) : []);
    } catch {
      setCompletedLessons([]);
    }
    setAnswers({});
  }, [storageKey]);

  const toggleComplete = (lessonId: string) => {
    setCompletedLessons((prev) => {
      const next = prev.includes(lessonId) ? prev.filter((id) => id !== lessonId) : [...prev, lessonId];
      try {
        localStorage.setItem(storageKey, JSON.stringify(next));
      } catch {
        // ignore storage quota errors
      }
      return next;
    });
  };

  const progressPct = Math.round((completedLessons.length / track.lessons.length) * 100);
  const quizCorrect = track.quiz.filter((q) => answers[q.id] === q.correctIndex).length;
  const quizAnswered = Object.keys(answers).length;

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="surface-card p-5">
        <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-center">
          <div>
            <p className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-widest text-sky-500">
              <BookOpen className="h-3.5 w-3.5" />
              Learn Track · {track.subtitle}
            </p>
            <h1 className="mt-1 text-2xl font-bold tracking-tight text-[var(--text-primary)]">
              {track.title}
            </h1>
            <p className="mt-1 max-w-2xl text-sm text-[var(--text-secondary)]">{track.description}</p>
          </div>
          <div className="shrink-0 sm:text-right">
            <p className="text-xs text-[var(--text-muted)]">Track Progress</p>
            <p className="font-mono-code text-xl font-bold text-[var(--text-primary)]">
              {completedLessons.length}/{track.lessons.length} lessons
            </p>
            <div className="mt-1.5 h-2 w-40 overflow-hidden rounded-full bg-[var(--bg-elevated)]">
              <div
                className="h-full rounded-full transition-all duration-300"
                style={{ width: `${progressPct}%`, backgroundColor: track.accent }}
              />
            </div>
          </div>
        </div>
      </div>

      {/* Track Interactive Lab */}
      {trackId === 'networking' && <NetworkingLab />}
      {trackId === 'security' && <SecurityLab />}
      {trackId === 'linux' && <LinuxLab />}
      {trackId === 'apis' && <ApisLab />}

      {/* Lessons + Cheat Sheet */}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-3">
        <div className="space-y-4 xl:col-span-2">
          {track.lessons.map((lesson, idx) => {
            const done = completedLessons.includes(lesson.id);
            return (
              <div key={lesson.id} className="surface-card p-5">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div>
                    <div className="flex items-center gap-2 text-[11px]">
                      <span className="font-mono-code font-semibold text-sky-500">
                        Lesson {idx + 1}
                      </span>
                      <span className="rounded bg-[var(--bg-elevated)] px-1.5 py-0.5 font-medium text-[var(--text-muted)]">
                        {lesson.level}
                      </span>
                      <span className="text-[var(--text-muted)]">{lesson.duration}</span>
                    </div>
                    <h2 className="mt-1 text-base font-bold text-[var(--text-primary)]">{lesson.title}</h2>
                  </div>
                  <button
                    onClick={() => toggleComplete(lesson.id)}
                    className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-xs font-semibold transition-colors ${
                      done
                        ? 'border-emerald-500/40 bg-emerald-500/12 text-emerald-500'
                        : 'border-[var(--border-subtle)] bg-[var(--bg-elevated)] text-[var(--text-secondary)] hover:border-sky-500/40'
                    }`}
                  >
                    <CheckCircle2 className="h-3.5 w-3.5" />
                    {done ? 'Completed' : 'Mark Complete'}
                  </button>
                </div>

                <p className="mt-2 text-xs leading-relaxed text-[var(--text-secondary)]">{lesson.summary}</p>
                <ul className="mt-3 space-y-1.5 text-xs text-[var(--text-primary)]">
                  {lesson.keyPoints.map((pt, i) => (
                    <li key={i} className="flex gap-2">
                      <span className="mt-0.5 text-sky-500">▸</span>
                      <span>{pt}</span>
                    </li>
                  ))}
                </ul>

                {lesson.codeExample && (
                  <CopySnippet label={lesson.codeExample.label} code={lesson.codeExample.code} />
                )}
              </div>
            );
          })}
        </div>

        <div className="space-y-4">
          {/* Quick Reference Cheat Sheet */}
          <div className="surface-card p-5">
            <h3 className="mb-3 text-sm font-semibold text-[var(--text-primary)]">Quick Cheat Sheet</h3>
            <div className="space-y-2">
              {track.cheatSheet.map((item) => (
                <div key={item.term} className="surface-elevated p-2.5">
                  <p className="font-mono-code text-xs font-bold text-sky-500">{item.term}</p>
                  <p className="mt-0.5 text-[11px] text-[var(--text-secondary)]">{item.detail}</p>
                </div>
              ))}
            </div>
          </div>

          {/* Knowledge Check Quiz */}
          <div className="surface-card p-5">
            <div className="mb-3 flex items-center justify-between">
              <h3 className="flex items-center gap-1.5 text-sm font-semibold text-[var(--text-primary)]">
                <HelpCircle className="h-4 w-4 text-sky-500" />
                Knowledge Check
              </h3>
              {quizAnswered > 0 && (
                <span className="font-mono-code text-xs font-bold text-emerald-500">
                  {quizCorrect}/{track.quiz.length}
                </span>
              )}
            </div>
            <div className="space-y-4">
              {track.quiz.map((q, qi) => {
                const picked = answers[q.id];
                const isAnswered = picked !== undefined;
                return (
                  <div key={q.id} className="border-t border-[var(--border-subtle)] pt-3 first:border-t-0 first:pt-0">
                    <p className="text-xs font-medium text-[var(--text-primary)]">
                      {qi + 1}. {q.question}
                    </p>
                    <div className="mt-2 space-y-1.5">
                      {q.options.map((opt, oi) => {
                        const isPicked = picked === oi;
                        const isCorrect = q.correctIndex === oi;
                        let style =
                          'border-[var(--border-subtle)] bg-[var(--bg-elevated)] text-[var(--text-secondary)] hover:border-sky-500/40';
                        if (isAnswered && isCorrect) {
                          style = 'border-emerald-500/50 bg-emerald-500/12 text-emerald-600 dark:text-emerald-400';
                        } else if (isAnswered && isPicked && !isCorrect) {
                          style = 'border-rose-500/50 bg-rose-500/12 text-rose-600 dark:text-rose-400';
                        }
                        return (
                          <button
                            key={opt}
                            onClick={() => setAnswers((prev) => ({ ...prev, [q.id]: oi }))}
                            className={`flex w-full items-center justify-between rounded-lg border px-2.5 py-2 text-left text-[11px] font-medium transition-colors ${style}`}
                          >
                            <span>{opt}</span>
                            {isAnswered && isCorrect && <CheckCircle2 className="h-3.5 w-3.5 shrink-0" />}
                            {isAnswered && isPicked && !isCorrect && <XCircle className="h-3.5 w-3.5 shrink-0" />}
                          </button>
                        );
                      })}
                    </div>
                    {isAnswered && (
                      <p className="mt-2 rounded bg-[var(--bg-elevated)] px-2.5 py-1.5 text-[11px] text-[var(--text-secondary)]">
                        {q.explanation}
                      </p>
                    )}
                  </div>
                );
              })}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
