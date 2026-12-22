import type { LogFinding, Severity } from '../types';

export interface LogAnalysisResult {
  totalLines: number;
  parsedLines: number;
  findings: LogFinding[];
  severityCounts: Record<Severity, number>;
  categoryCounts: { name: string; count: number }[];
  topIps: { ip: string; count: number; highestSeverity: Severity }[];
  detectedFormat: string;
}

const SEVERITY_RANK: Record<Severity, number> = {
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

interface Rule {
  id: string;
  category: string;
  severity: Severity;
  regex: RegExp;
  message: string;
  recommendation: string;
}

const RULES: Rule[] = [
  {
    id: 'sqli',
    category: 'SQL Injection',
    severity: 'critical',
    regex: /(\bunion\s+select\b|\bor\s+1\s*=\s*1\b|'\s*or\s*'|--\s*$|;\s*drop\s+table\b|\bsleep\(\d+\)|\bwaitfor\s+delay\b)/i,
    message: 'SQL injection payload signature detected in request.',
    recommendation: 'Enforce parameterized queries / prepared statements and inspect WAF rules.',
  },
  {
    id: 'rce-cmd',
    category: 'Command Injection / RCE',
    severity: 'critical',
    regex: /(\$\{jndi:|;\s*(cat|whoami|id|uname|curl|wget)\b|\|\s*(sh|bash)\b|\/bin\/sh)/i,
    message: 'Potential remote code execution or JNDI/shell injection attempt.',
    recommendation: 'Block source IP, patch vulnerable libraries (e.g., Log4j), and audit outbound egress.',
  },
  {
    id: 'traversal',
    category: 'Path Traversal',
    severity: 'high',
    regex: /(\.\.\/|\.\.%2f|\.\.\\|\/etc\/passwd|\/etc\/shadow|boot\.ini|win\.ini)/i,
    message: 'Directory traversal or sensitive file read attempt detected.',
    recommendation: 'Normalize and validate file paths against an explicit allowlist.',
  },
  {
    id: 'xss',
    category: 'Cross-Site Scripting (XSS)',
    severity: 'high',
    regex: /(<script|%3cscript|javascript:|onerror\s*=|onload\s*=)/i,
    message: 'Reflected or stored XSS payload pattern detected.',
    recommendation: 'Apply context-aware output encoding and enforce a strict Content-Security-Policy.',
  },
  {
    id: 'ssh-fail',
    category: 'Auth Brute Force',
    severity: 'medium',
    regex: /(failed password|invalid user|authentication failure|auth fail|status[=:\s]+401\b)/i,
    message: 'Failed authentication attempt observed.',
    recommendation: 'Enable MFA, disable SSH password login in favor of keys, and deploy Fail2ban/rate limits.',
  },
  {
    id: 'priv-esc',
    category: 'Privilege Escalation',
    severity: 'high',
    regex: /(sudo:.*incorrect password|user not in sudoers|su: failed|privilege.*escalat)/i,
    message: 'Unauthorized privilege escalation attempt detected.',
    recommendation: 'Review sudoers policy, enforce least privilege, and alert on repeated failures.',
  },
  {
    id: 'scanner-ua',
    category: 'Automated Recon / Scanner',
    severity: 'medium',
    regex: /(sqlmap|nikto|nmap|masscan|acunetix|dirbuster|gobuster|wpscan|curl\/|python-requests)/i,
    message: 'Automated reconnaissance or vulnerability scanner signature.',
    recommendation: 'Verify authorization; throttle or block abusive clients at the edge.',
  },
  {
    id: 'sensitive-path',
    category: 'Sensitive Endpoint Probe',
    severity: 'medium',
    regex: /(\/\.env|\/\.git\/|\/wp-admin|\/wp-login\.php|\/phpmyadmin|\/actuator\/env|\/admin\/config)/i,
    message: 'Probe targeting configuration, VCS metadata, or admin endpoints.',
    recommendation: 'Ensure dotfiles and internal management routes are blocked from public access.',
  },
  {
    id: 'fw-drop',
    category: 'Firewall Drop / Block',
    severity: 'low',
    regex: /(\bDENY\b|\bDROP\b|\bBLOCKED\b|UFW BLOCK)/i,
    message: 'Packet or connection dropped by firewall policy.',
    recommendation: 'Monitor for sustained spikes indicating port scans or volumetric probes.',
  },
  {
    id: 'server-err',
    category: 'Server Error / 5xx',
    severity: 'low',
    regex: /(\s50[0-9]\s|status[=:\s]+50[0-9]\b|internal server error|exception|stack trace)/i,
    message: 'Application error response (may indicate instability or exploit probing).',
    recommendation: 'Correlate with application stack traces and ensure errors do not leak internals.',
  },
];

const IP_REGEX = /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/;
const TIMESTAMP_REGEX =
  /(\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?|\d{2}\/[A-Za-z]{3}\/\d{4}:\d{2}:\d{2}:\d{2}|[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})/;

function detectFormat(lines: string[]): string {
  const sample = lines.slice(0, 8).join('\n');
  if (lines.some((l) => l.trim().startsWith('{') && l.trim().endsWith('}'))) return 'JSON Structured Logs';
  if (/sshd|sudo:|kernel:|UFW/i.test(sample)) return 'Linux Syslog / Auth';
  if (/"(GET|POST|PUT|DELETE|PATCH|HEAD)\s/.test(sample)) return 'Nginx / Apache Access Log';
  if (/ALLOW|DENY|DROP|SRC=/.test(sample)) return 'Firewall Packet Log';
  return 'Generic Plaintext Log';
}

export function analyzeLogs(rawInput: string): LogAnalysisResult {
  const lines = rawInput
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.length > 0);

  const findings: LogFinding[] = [];
  const ipFailureCounts = new Map<string, number>();
  const ipCounts = new Map<string, { count: number; highestSeverity: Severity }>();
  const categoryMap = new Map<string, number>();
  const severityCounts: Record<Severity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
  };

  lines.forEach((line, idx) => {
    const ipMatch = line.match(IP_REGEX);
    const sourceIp = ipMatch ? ipMatch[0] : 'unknown';
    const tsMatch = line.match(TIMESTAMP_REGEX);
    const timestamp = tsMatch ? tsMatch[1] : `Line ${idx + 1}`;

    let matchedAny = false;
    for (const rule of RULES) {
      if (rule.regex.test(line)) {
        matchedAny = true;
        let effectiveSeverity: Severity = rule.severity;

        if (rule.id === 'ssh-fail' && sourceIp !== 'unknown') {
          const next = (ipFailureCounts.get(sourceIp) || 0) + 1;
          ipFailureCounts.set(sourceIp, next);
          if (next >= 4) {
            effectiveSeverity = 'high';
          }
        }

        findings.push({
          id: `${idx + 1}-${rule.id}`,
          lineNumber: idx + 1,
          timestamp,
          sourceIp,
          severity: effectiveSeverity,
          category: rule.category,
          message: rule.message,
          raw: line,
          recommendation: rule.recommendation,
        });

        severityCounts[effectiveSeverity]++;
        categoryMap.set(rule.category, (categoryMap.get(rule.category) || 0) + 1);

        if (sourceIp !== 'unknown') {
          const prev = ipCounts.get(sourceIp);
          if (!prev) {
            ipCounts.set(sourceIp, { count: 1, highestSeverity: effectiveSeverity });
          } else {
            ipCounts.set(sourceIp, {
              count: prev.count + 1,
              highestSeverity:
                SEVERITY_RANK[effectiveSeverity] > SEVERITY_RANK[prev.highestSeverity]
                  ? effectiveSeverity
                  : prev.highestSeverity,
            });
          }
        }
        break; // keep primary highest-priority finding per line to avoid clutter
      }
    }

    if (!matchedAny) {
      // still parsed cleanly as benign
    }
  });

  // Sort findings by severity descending, then line number
  findings.sort(
    (a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] || a.lineNumber - b.lineNumber
  );

  const categoryCounts = Array.from(categoryMap.entries())
    .map(([name, count]) => ({ name, count }))
    .sort((a, b) => b.count - a.count);

  const topIps = Array.from(ipCounts.entries())
    .map(([ip, data]) => ({ ip, count: data.count, highestSeverity: data.highestSeverity }))
    .sort((a, b) => SEVERITY_RANK[b.highestSeverity] - SEVERITY_RANK[a.highestSeverity] || b.count - a.count)
    .slice(0, 8);

  return {
    totalLines: lines.length,
    parsedLines: lines.length,
    findings,
    severityCounts,
    categoryCounts,
    topIps,
    detectedFormat: detectFormat(lines),
  };
}
