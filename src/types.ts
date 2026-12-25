export type NavRoute =
  | 'dashboard'
  | 'password'
  | 'ports'
  | 'logs'
  | 'vulns'
  | 'toolkit'
  | 'phishing'
  | 'checklist'
  | 'learn-networking'
  | 'learn-security'
  | 'learn-linux'
  | 'learn-apis';

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export interface ThreatEvent {
  id: string;
  timestamp: string;
  severity: Severity;
  type: string;
  sourceIp: string;
  country: string;
  target: string;
  protocol: string;
  action: 'Blocked' | 'Mitigated' | 'Alerted' | 'Quarantined';
  summary: string;
  acknowledged?: boolean;
}

export interface TrafficPoint {
  time: string;
  total: number;
  blocked: number;
  suspicious: number;
}

export interface PortScanResult {
  port: number;
  status: 'open' | 'closed' | 'filtered';
  service: string;
  banner?: string;
  latencyMs: number;
  risk: Severity;
  note: string;
  remediation: string;
}

export interface LogFinding {
  id: string;
  lineNumber: number;
  timestamp: string;
  sourceIp: string;
  severity: Severity;
  category: string;
  message: string;
  raw: string;
  recommendation: string;
}

export interface VulnEntry {
  id: string;
  packageName: string;
  affectedRange: string;
  fixedVersion: string;
  severity: Severity;
  cvss: number;
  title: string;
  description: string;
  remediation: string;
  cwe: string;
}

export interface LearnTrackId {
  id: 'networking' | 'security' | 'linux' | 'apis';
}
