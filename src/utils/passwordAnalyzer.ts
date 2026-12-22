export interface PasswordAnalysis {
  password: string;
  length: number;
  score: 0 | 1 | 2 | 3 | 4; // 0 Very Weak -> 4 Very Strong
  label: 'Very Weak' | 'Weak' | 'Fair' | 'Strong' | 'Very Strong';
  entropyBits: number;
  charsetSize: number;
  crackTimes: {
    onlineThrottled: string; // 100 / hour
    onlineUnthrottled: string; // 100 / sec
    offlineSlowHash: string; // bcrypt 10k / sec
    offlineFastGpu: string; // MD5/NTLM 100B / sec
  };
  checks: {
    id: string;
    label: string;
    passed: boolean;
  }[];
  composition: {
    lowercase: number;
    uppercase: number;
    digits: number;
    symbols: number;
  };
  warnings: string[];
  suggestions: string[];
  isCommon: boolean;
}

const COMMON_PASSWORDS = new Set([
  '123456',
  '12345678',
  '123456789',
  '1234567890',
  'password',
  'password1',
  'password123',
  'qwerty',
  'qwerty123',
  'abc123',
  'admin',
  'admin123',
  'letmein',
  'welcome',
  'welcome1',
  'iloveyou',
  'monkey',
  'dragon',
  'football',
  'master',
  'sunshine',
  'superman',
  'trustno1',
  'root',
  'toor',
  'changeme',
  'p@ssw0rd',
  'p@ssword',
  'passw0rd',
  'summer2024',
  'winter2025',
  'spring2026',
]);

const KEYBOARD_PATTERNS = ['qwerty', 'asdfgh', 'zxcvbn', 'qazwsx', '1qaz2wsx', 'poiuy', 'lkjhg', 'mnbvc'];
const DICTIONARY_FRAGMENTS = [
  'password',
  'admin',
  'welcome',
  'login',
  'secret',
  'company',
  'security',
  'system',
  'summer',
  'winter',
  'spring',
  'autumn',
  'qwerty',
  'dragon',
  'shadow',
  'master',
  'football',
  'baseball',
  'cookie',
  'coffee',
];

function formatDuration(seconds: number): string {
  if (!Number.isFinite(seconds) || seconds < 0.001) return 'Instant';
  if (seconds < 1) return '< 1 second';
  if (seconds < 60) return `${Math.round(seconds)} seconds`;
  const minutes = seconds / 60;
  if (minutes < 60) return `${Math.round(minutes)} minutes`;
  const hours = minutes / 60;
  if (hours < 24) return `${Math.round(hours)} hours`;
  const days = hours / 24;
  if (days < 30) return `${Math.round(days)} days`;
  const months = days / 30.4375;
  if (months < 12) return `${Math.round(months)} months`;
  const years = days / 365.25;
  if (years < 1000) return `${years.toFixed(years < 10 ? 1 : 0)} years`;
  if (years < 1_000_000) return `${Math.round(years / 1000).toLocaleString()} thousand years`;
  if (years < 1_000_000_000) return `${Math.round(years / 1_000_000).toLocaleString()} million years`;
  if (years < 1_000_000_000_000) return `${Math.round(years / 1_000_000_000).toLocaleString()} billion years`;
  return 'Centuries+ (> 1T yrs)';
}

function hasSequentialRun(str: string, minLen = 4): boolean {
  const lower = str.toLowerCase();
  let asc = 1;
  let desc = 1;
  for (let i = 1; i < lower.length; i++) {
    const diff = lower.charCodeAt(i) - lower.charCodeAt(i - 1);
    if (diff === 1) {
      asc++;
      desc = 1;
    } else if (diff === -1) {
      desc++;
      asc = 1;
    } else {
      asc = 1;
      desc = 1;
    }
    if (asc >= minLen || desc >= minLen) return true;
  }
  return false;
}

export function analyzePassword(password: string): PasswordAnalysis {
  const composition = {
    lowercase: (password.match(/[a-z]/g) || []).length,
    uppercase: (password.match(/[A-Z]/g) || []).length,
    digits: (password.match(/[0-9]/g) || []).length,
    symbols: (password.match(/[^a-zA-Z0-9]/g) || []).length,
  };

  let charsetSize = 0;
  if (composition.lowercase > 0) charsetSize += 26;
  if (composition.uppercase > 0) charsetSize += 26;
  if (composition.digits > 0) charsetSize += 10;
  if (composition.symbols > 0) charsetSize += 32;

  const uniqueChars = new Set(password).size;
  const rawEntropy = password.length > 0 && charsetSize > 0 ? password.length * Math.log2(charsetSize) : 0;

  const warnings: string[] = [];
  const suggestions: string[] = [];
  let penaltyBits = 0;

  const lower = password.toLowerCase();
  const isCommon = COMMON_PASSWORDS.has(lower);
  if (isCommon) {
    warnings.push('Matches a top commonly breached password list entry.');
    penaltyBits += 42;
  }

  if (password.length > 0 && password.length < 12) {
    warnings.push('Shorter than the recommended 12-character minimum.');
    suggestions.push('Increase length to at least 14–16 characters or use a 4+ word passphrase.');
  }

  if (/(.)\1{2,}/.test(password)) {
    warnings.push('Contains repeated characters (e.g., "aaa" or "111").');
    penaltyBits += 10;
  }

  if (hasSequentialRun(password, 4)) {
    warnings.push('Contains a sequential character or number run (e.g., "abcd" or "1234").');
    penaltyBits += 14;
  }

  const foundKb = KEYBOARD_PATTERNS.find((pat) => lower.includes(pat));
  if (foundKb) {
    warnings.push(`Contains a keyboard walk pattern ("${foundKb}").`);
    penaltyBits += 16;
  }

  const foundWord = DICTIONARY_FRAGMENTS.find((w) => lower.includes(w));
  if (foundWord && !isCommon) {
    warnings.push(`Contains a predictable word fragment ("${foundWord}").`);
    penaltyBits += 12;
  }

  if (/^(19|20)\d{2}$/.test(password) || /(19|20)\d{2}$/.test(password)) {
    warnings.push('Ends with or contains a predictable calendar year.');
    penaltyBits += 8;
  }

  if (password.length >= 6 && uniqueChars <= Math.max(2, password.length * 0.45)) {
    warnings.push('Low character diversity reduces effective entropy.');
    penaltyBits += 10;
  }

  const effectiveEntropy = password.length === 0 ? 0 : Math.max(4, Math.round((rawEntropy - penaltyBits) * 10) / 10);

  // Average guesses = 2^(entropy - 1)
  const guesses = password.length === 0 ? 0 : Math.pow(2, Math.max(0, effectiveEntropy - 1));

  const crackTimes = {
    onlineThrottled: formatDuration(guesses / (100 / 3600)),
    onlineUnthrottled: formatDuration(guesses / 100),
    offlineSlowHash: formatDuration(guesses / 10_000),
    offlineFastGpu: formatDuration(guesses / 100_000_000_000),
  };

  let score: 0 | 1 | 2 | 3 | 4 = 0;
  if (password.length === 0 || isCommon || effectiveEntropy < 28) score = 0;
  else if (effectiveEntropy < 42) score = 1;
  else if (effectiveEntropy < 60) score = 2;
  else if (effectiveEntropy < 80) score = 3;
  else score = 4;

  const labels: Record<0 | 1 | 2 | 3 | 4, PasswordAnalysis['label']> = {
    0: 'Very Weak',
    1: 'Weak',
    2: 'Fair',
    3: 'Strong',
    4: 'Very Strong',
  };

  if (composition.uppercase === 0 && password.length > 0) {
    suggestions.push('Add uppercase letters to expand the character pool.');
  }
  if (composition.digits === 0 && password.length > 0) {
    suggestions.push('Include unpredictable numbers (avoid dates or "123").');
  }
  if (composition.symbols === 0 && password.length > 0) {
    suggestions.push('Mix in symbols or punctuation outside the start/end.');
  }
  if (score <= 2 && suggestions.length === 0) {
    suggestions.push('Try combining 4–5 unrelated random words with separators.');
  }
  if (score === 4 && suggestions.length === 0) {
    suggestions.push('Store this credential in a password manager and enable MFA/passkeys.');
  }

  return {
    password,
    length: password.length,
    score,
    label: labels[score],
    entropyBits: effectiveEntropy,
    charsetSize,
    crackTimes,
    checks: [
      { id: 'len12', label: '12+ characters', passed: password.length >= 12 },
      { id: 'upper', label: 'Uppercase letter', passed: composition.uppercase > 0 },
      { id: 'lower', label: 'Lowercase letter', passed: composition.lowercase > 0 },
      { id: 'digit', label: 'Number', passed: composition.digits > 0 },
      { id: 'symbol', label: 'Special symbol', passed: composition.symbols > 0 },
      { id: 'notCommon', label: 'Not in common breach list', passed: password.length > 0 && !isCommon },
      { id: 'noPattern', label: 'No keyboard/sequence run', passed: password.length > 0 && !foundKb && !hasSequentialRun(password, 4) },
    ],
    composition,
    warnings,
    suggestions,
    isCommon,
  };
}

export function generatePassword(options: {
  length: number;
  uppercase: boolean;
  lowercase: boolean;
  digits: boolean;
  symbols: boolean;
  mode: 'random' | 'passphrase';
}): string {
  if (options.mode === 'passphrase') {
    const words = [
      'anchor', 'beacon', 'cipher', 'cobalt', 'delta', 'ember', 'falcon', 'granite',
      'harbor', 'horizon', 'ivory', 'jasper', 'kernel', 'lantern', 'marble', 'nebula',
      'orchid', 'prism', 'quartz', 'raven', 'saffron', 'summit', 'timber', 'vector',
      'velvet', 'walnut', 'zephyr', 'canvas', 'bridge', 'canyon', 'fable', 'meadow',
    ];
    const count = Math.max(4, Math.min(7, Math.round(options.length / 4)));
    const buf = new Uint32Array(count + 1);
    crypto.getRandomValues(buf);
    const chosen = Array.from({ length: count }, (_, i) => {
      const w = words[buf[i] % words.length];
      return options.uppercase && i % 2 === 0 ? w[0].toUpperCase() + w.slice(1) : w;
    });
    const sep = options.symbols ? '-' : ' ';
    const tail = options.digits ? `${sep}${buf[count] % 90 + 10}` : '';
    return chosen.join(sep) + tail;
  }

  let pool = '';
  if (options.lowercase) pool += 'abcdefghijkmnpqrstuvwxyz';
  if (options.uppercase) pool += 'ABCDEFGHJKLMNPQRSTUVWXYZ';
  if (options.digits) pool += '23456789';
  if (options.symbols) pool += '!@#$%^&*()-_=+[]{}';
  if (!pool) pool = 'abcdefghijklmnopqrstuvwxyz';

  const arr = new Uint32Array(options.length);
  crypto.getRandomValues(arr);
  return Array.from(arr, (val) => pool[val % pool.length]).join('');
}
