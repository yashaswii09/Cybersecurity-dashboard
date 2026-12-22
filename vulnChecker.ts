import type { Severity, VulnEntry } from '../types';

export const KNOWN_VULNS: VulnEntry[] = [
  {
    id: 'CVE-2021-44228',
    packageName: 'log4j-core',
    affectedRange: '< 2.17.1',
    fixedVersion: '2.17.1',
    severity: 'critical',
    cvss: 10.0,
    title: 'Log4Shell Remote Code Execution',
    description: 'JNDI lookup substitution in log messages allows unauthenticated remote code execution.',
    remediation: 'Upgrade org.apache.logging.log4j:log4j-core to 2.17.1+ and disable message lookups.',
    cwe: 'CWE-502',
  },
  {
    id: 'CVE-2021-23337',
    packageName: 'lodash',
    affectedRange: '< 4.17.21',
    fixedVersion: '4.17.21',
    severity: 'high',
    cvss: 7.2,
    title: 'Command Injection via template()',
    description: 'Improper sanitization of the variable option in lodash template leads to command injection.',
    remediation: 'Upgrade lodash to 4.17.21 or newer.',
    cwe: 'CWE-94',
  },
  {
    id: 'CVE-2022-24999',
    packageName: 'express',
    affectedRange: '< 4.18.2',
    fixedVersion: '4.18.2',
    severity: 'high',
    cvss: 7.5,
    title: 'qs Prototype Pollution DoS',
    description: 'Vulnerable transitive qs dependency allows denial of service via crafted query strings.',
    remediation: 'Upgrade express to 4.19.2+ and qs to 6.11.0+.',
    cwe: 'CWE-1321',
  },
  {
    id: 'CVE-2023-45857',
    packageName: 'axios',
    affectedRange: '< 1.6.0',
    fixedVersion: '1.6.0',
    severity: 'medium',
    cvss: 6.5,
    title: 'XSRF-TOKEN Cross-Origin Leakage',
    description: 'Axios inadvertently attaches the confidential XSRF-TOKEN cookie header to third-party hosts.',
    remediation: 'Upgrade axios to 1.6.0 or newer.',
    cwe: 'CWE-352',
  },
  {
    id: 'CVE-2024-29041',
    packageName: 'express',
    affectedRange: '< 4.19.2',
    fixedVersion: '4.19.2',
    severity: 'medium',
    cvss: 6.1,
    title: 'Open Redirect via Malformed URL',
    description: 'res.location and res.redirect improperly validate untrusted URL inputs.',
    remediation: 'Upgrade express to 4.19.2+ and strictly allowlist redirect destinations.',
    cwe: 'CWE-601',
  },
  {
    id: 'CVE-2023-46233',
    packageName: 'crypto-js',
    affectedRange: '< 4.2.0',
    fixedVersion: '4.2.0',
    severity: 'critical',
    cvss: 9.1,
    title: 'Weak PBKDF2 Default Hash & Iterations',
    description: 'Uses SHA-1 and a single iteration by default, making derived keys trivially brute-forced.',
    remediation: 'Upgrade to 4.2.0+ or migrate to Web Crypto API / Argon2id.',
    cwe: 'CWE-916',
  },
  {
    id: 'CVE-2024-4068',
    packageName: 'braces',
    affectedRange: '< 3.0.3',
    fixedVersion: '3.0.3',
    severity: 'high',
    cvss: 7.5,
    title: 'Uncontrolled Resource Consumption (ReDoS)',
    description: 'Deeply nested brace patterns cause excessive memory allocation and CPU starvation.',
    remediation: 'Upgrade braces to 3.0.3 or newer.',
    cwe: 'CWE-1333',
  },
  {
    id: 'CVE-2024-39338',
    packageName: 'axios',
    affectedRange: '< 1.7.4',
    fixedVersion: '1.7.4',
    severity: 'high',
    cvss: 7.5,
    title: 'SSRF via Protocol-Relative URLs',
    description: 'Server-side requests may bypass baseURL restrictions using protocol-relative URLs.',
    remediation: 'Upgrade axios to 1.7.4+ and validate outbound hosts.',
    cwe: 'CWE-918',
  },
  {
    id: 'CVE-2023-26136',
    packageName: 'tough-cookie',
    affectedRange: '< 4.1.3',
    fixedVersion: '4.1.3',
    severity: 'critical',
    cvss: 9.8,
    title: 'Prototype Pollution in CookieJar',
    description: 'RejectPublicSuffixes=false enables prototype pollution via crafted cookie domains.',
    remediation: 'Upgrade tough-cookie to 4.1.3+.',
    cwe: 'CWE-1321',
  },
  {
    id: 'CVE-2024-21538',
    packageName: 'cross-spawn',
    affectedRange: '< 7.0.5',
    fixedVersion: '7.0.5',
    severity: 'high',
    cvss: 7.7,
    title: 'Regular Expression Denial of Service',
    description: 'Specially crafted argument strings trigger catastrophic regex backtracking.',
    remediation: 'Upgrade cross-spawn to 7.0.5+.',
    cwe: 'CWE-1333',
  },
  {
    id: 'CVE-2024-45801',
    packageName: 'dompurify',
    affectedRange: '< 3.1.3',
    fixedVersion: '3.1.3',
    severity: 'high',
    cvss: 7.3,
    title: 'Mutation XSS Bypass in Deep Nesting',
    description: 'Depth-check bypass allows crafted HTML markup to survive sanitization.',
    remediation: 'Upgrade dompurify to 3.1.3+.',
    cwe: 'CWE-79',
  },
  {
    id: 'CVE-2022-41881',
    packageName: 'netty',
    affectedRange: '< 4.1.86',
    fixedVersion: '4.1.86',
    severity: 'high',
    cvss: 7.5,
    title: 'HAProxyMessageDecoder StackOverflowError',
    description: 'Malformed HAProxy packets cause infinite recursion and service crash.',
    remediation: 'Upgrade Netty to 4.1.86.Final or newer.',
    cwe: 'CWE-674',
  },
  {
    id: 'CVE-2023-29017',
    packageName: 'vm2',
    affectedRange: '< 3.9.19',
    fixedVersion: '3.9.19',
    severity: 'critical',
    cvss: 9.8,
    title: 'Sandbox Escape to Host RCE',
    description: 'Asynchronous error handling permits arbitrary code execution outside the VM sandbox.',
    remediation: 'Discontinue vm2 (deprecated) and migrate to isolated-vm or OS containers.',
    cwe: 'CWE-94',
  },
  {
    id: 'CVE-2024-27304',
    packageName: 'pg',
    affectedRange: '< 8.11.5',
    fixedVersion: '8.11.5',
    severity: 'medium',
    cvss: 5.9,
    title: 'Buffer Under-read on Unsanitized Protocol Input',
    description: 'Rare malformed server message parsing issues under untrusted network conditions.',
    remediation: 'Upgrade pg to 8.11.5+ and enforce TLS verification.',
    cwe: 'CWE-125',
  },
  {
    id: 'CVE-2023-38545',
    packageName: 'curl',
    affectedRange: '< 8.4.0',
    fixedVersion: '8.4.0',
    severity: 'critical',
    cvss: 9.8,
    title: 'SOCKS5 Heap Buffer Overflow',
    description: 'Overlong hostnames during SOCKS5 handshake may overflow heap memory.',
    remediation: 'Upgrade curl / libcurl to 8.4.0+ immediately.',
    cwe: 'CWE-787',
  },
];

function parseSemver(ver: string): [number, number, number] | null {
  const cleaned = ver.trim().replace(/^[\^~>=<v\s]+/, '');
  const parts = cleaned.split('.').map((p) => Number.parseInt(p, 10));
  if (parts.length < 2 || parts.some((n) => Number.isNaN(n))) return null;
  return [parts[0] || 0, parts[1] || 0, parts[2] || 0];
}

function compareSemver(a: [number, number, number], b: [number, number, number]): number {
  if (a[0] !== b[0]) return a[0] - b[0];
  if (a[1] !== b[1]) return a[1] - b[1];
  return a[2] - b[2];
}

export interface DependencyScanHit extends VulnEntry {
  detectedVersion: string;
}

export function scanDependenciesInput(input: string): {
  parsedCount: number;
  hits: DependencyScanHit[];
  cleanPackages: { name: string; version: string }[];
} {
  const packages: { name: string; version: string }[] = [];
  const trimmed = input.trim();

  if (trimmed.startsWith('{')) {
    try {
      const json = JSON.parse(trimmed);
      const sources = [json.dependencies, json.devDependencies, json];
      for (const src of sources) {
        if (src && typeof src === 'object' && src !== json) {
          for (const [name, version] of Object.entries(src)) {
            if (typeof version === 'string') {
              packages.push({ name: name.toLowerCase(), version });
            }
          }
        }
      }
      if (packages.length === 0) {
        for (const [name, version] of Object.entries(json)) {
          if (typeof version === 'string') {
            packages.push({ name: name.toLowerCase(), version });
          }
        }
      }
    } catch {
      // Fallback to line parsing below
    }
  }

  if (packages.length === 0) {
    for (const rawLine of trimmed.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line || line.startsWith('#')) continue;
      // Supports "lodash@4.17.15", "lodash: 4.17.15", "lodash==4.17.15", "lodash 4.17.15"
      const match = line.match(/^([@a-zA-Z0-9._/-]+)\s*(?:@|:|==|=|\s)\s*["']?([\^~>=<v\d.]+)["']?,?$/);
      if (match) {
        packages.push({ name: match[1].toLowerCase(), version: match[2] });
      }
    }
  }

  const hits: DependencyScanHit[] = [];
  const cleanPackages: { name: string; version: string }[] = [];

  for (const pkg of packages) {
    const parsedVer = parseSemver(pkg.version);
    const matching = KNOWN_VULNS.filter((vuln) => {
      if (vuln.packageName !== pkg.name) return false;
      const fixed = parseSemver(vuln.fixedVersion);
      if (!parsedVer || !fixed) return true;
      return compareSemver(parsedVer, fixed) < 0;
    });

    if (matching.length > 0) {
      for (const m of matching) {
        hits.push({ ...m, detectedVersion: pkg.version });
      }
    } else {
      cleanPackages.push(pkg);
    }
  }

  hits.sort((a, b) => b.cvss - a.cvss);
  return { parsedCount: packages.length, hits, cleanPackages };
}

export interface HeaderAuditItem {
  header: string;
  status: 'pass' | 'warn' | 'fail';
  severity: Severity;
  currentValue: string;
  recommendation: string;
  why: string;
}

export function auditSecurityHeaders(rawHeaders: string): {
  score: number;
  grade: 'A+' | 'A' | 'B' | 'C' | 'D' | 'F';
  items: HeaderAuditItem[];
} {
  const headerMap = new Map<string, string>();
  for (const line of rawHeaders.split(/\r?\n/)) {
    const idx = line.indexOf(':');
    if (idx > 0) {
      const key = line.slice(0, idx).trim().toLowerCase();
      const val = line.slice(idx + 1).trim();
      headerMap.set(key, val);
    }
  }

  const items: HeaderAuditItem[] = [];
  let score = 100;

  const hsts = headerMap.get('strict-transport-security');
  if (!hsts) {
    score -= 18;
    items.push({
      header: 'Strict-Transport-Security',
      status: 'fail',
      severity: 'high',
      currentValue: 'Missing',
      recommendation: 'max-age=31536000; includeSubDomains; preload',
      why: 'Prevents SSL-stripping and protocol downgrade attacks by forcing HTTPS.',
    });
  } else if (!/max-age=\d{7,}/i.test(hsts)) {
    score -= 6;
    items.push({
      header: 'Strict-Transport-Security',
      status: 'warn',
      severity: 'medium',
      currentValue: hsts,
      recommendation: 'Increase max-age to at least 31536000 (1 year).',
      why: 'Short HSTS max-age reduces protection window against downgrade attacks.',
    });
  } else {
    items.push({
      header: 'Strict-Transport-Security',
      status: 'pass',
      severity: 'info',
      currentValue: hsts,
      recommendation: 'Configured properly.',
      why: 'Forces browsers to connect over HTTPS only.',
    });
  }

  const csp = headerMap.get('content-security-policy');
  if (!csp) {
    score -= 22;
    items.push({
      header: 'Content-Security-Policy',
      status: 'fail',
      severity: 'high',
      currentValue: 'Missing',
      recommendation: "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'",
      why: 'Primary browser-level defense against XSS and unauthorized script injection.',
    });
  } else if (/unsafe-inline|unsafe-eval/i.test(csp)) {
    score -= 10;
    items.push({
      header: 'Content-Security-Policy',
      status: 'warn',
      severity: 'medium',
      currentValue: csp,
      recommendation: "Remove 'unsafe-inline' / 'unsafe-eval' and use nonces or hashes.",
      why: 'Permissive directives significantly weaken XSS protection.',
    });
  } else {
    items.push({
      header: 'Content-Security-Policy',
      status: 'pass',
      severity: 'info',
      currentValue: csp,
      recommendation: 'Strong baseline policy present.',
      why: 'Restricts allowed script, style, and resource origins.',
    });
  }

  const xcto = headerMap.get('x-content-type-options');
  if (xcto?.toLowerCase() === 'nosniff') {
    items.push({
      header: 'X-Content-Type-Options',
      status: 'pass',
      severity: 'info',
      currentValue: xcto,
      recommendation: 'Configured properly.',
      why: 'Prevents MIME-type sniffing attacks.',
    });
  } else {
    score -= 10;
    items.push({
      header: 'X-Content-Type-Options',
      status: 'fail',
      severity: 'medium',
      currentValue: xcto || 'Missing',
      recommendation: 'nosniff',
      why: 'Stops browsers from misinterpreting uploaded text/data as executable scripts.',
    });
  }

  const xfo = headerMap.get('x-frame-options');
  const hasFrameAncestors = csp?.toLowerCase().includes('frame-ancestors');
  if (hasFrameAncestors || xfo?.toUpperCase() === 'DENY' || xfo?.toUpperCase() === 'SAMEORIGIN') {
    items.push({
      header: 'X-Frame-Options / frame-ancestors',
      status: 'pass',
      severity: 'info',
      currentValue: xfo || 'CSP frame-ancestors set',
      recommendation: 'Protected against clickjacking.',
      why: 'Controls whether your site can be embedded in iframes.',
    });
  } else {
    score -= 12;
    items.push({
      header: 'X-Frame-Options / frame-ancestors',
      status: 'fail',
      severity: 'medium',
      currentValue: xfo || 'Missing',
      recommendation: "X-Frame-Options: DENY (or CSP frame-ancestors 'none')",
      why: 'Mitigates UI redressing / clickjacking attacks.',
    });
  }

  const refPol = headerMap.get('referrer-policy');
  if (refPol && !/unsafe-url/i.test(refPol)) {
    items.push({
      header: 'Referrer-Policy',
      status: 'pass',
      severity: 'info',
      currentValue: refPol,
      recommendation: 'Configured properly.',
      why: 'Prevents leaking sensitive query strings in Referer headers.',
    });
  } else {
    score -= 8;
    items.push({
      header: 'Referrer-Policy',
      status: 'warn',
      severity: 'low',
      currentValue: refPol || 'Missing',
      recommendation: 'strict-origin-when-cross-origin',
      why: 'Limits cross-origin URL disclosure.',
    });
  }

  const permPol = headerMap.get('permissions-policy');
  if (permPol) {
    items.push({
      header: 'Permissions-Policy',
      status: 'pass',
      severity: 'info',
      currentValue: permPol,
      recommendation: 'Configured properly.',
      why: 'Restricts browser APIs like camera, mic, and geolocation.',
    });
  } else {
    score -= 8;
    items.push({
      header: 'Permissions-Policy',
      status: 'warn',
      severity: 'low',
      currentValue: 'Missing',
      recommendation: 'camera=(), microphone=(), geolocation=()',
      why: 'Reduces attack surface of powerful browser capabilities.',
    });
  }

  const serverHeader = headerMap.get('server');
  const poweredBy = headerMap.get('x-powered-by');
  if (poweredBy || (serverHeader && /\d+\.\d+/.test(serverHeader))) {
    score -= 8;
    items.push({
      header: 'Server / X-Powered-By Leakage',
      status: 'warn',
      severity: 'low',
      currentValue: [serverHeader && `Server: ${serverHeader}`, poweredBy && `X-Powered-By: ${poweredBy}`]
        .filter(Boolean)
        .join(' | '),
      recommendation: 'Strip X-Powered-By and hide exact software version strings.',
      why: 'Exact version banners help attackers match known CVEs quickly.',
    });
  } else {
    items.push({
      header: 'Server / X-Powered-By Leakage',
      status: 'pass',
      severity: 'info',
      currentValue: serverHeader || 'Hidden / Generic',
      recommendation: 'No excessive banner version disclosed.',
      why: 'Limits passive fingerprinting.',
    });
  }

  const clamped = Math.max(0, Math.min(100, score));
  let grade: 'A+' | 'A' | 'B' | 'C' | 'D' | 'F' = 'F';
  if (clamped >= 96) grade = 'A+';
  else if (clamped >= 88) grade = 'A';
  else if (clamped >= 76) grade = 'B';
  else if (clamped >= 62) grade = 'C';
  else if (clamped >= 45) grade = 'D';

  return { score: clamped, grade, items };
}
