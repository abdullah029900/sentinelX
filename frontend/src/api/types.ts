/* Shared API contract types. */

export type Role = 'administrator' | 'soc_analyst' | 'security_engineer' | 'viewer';

export interface User {
  id: number;
  name: string;
  email: string;
  role: Role;
  is_active: boolean;
  created_at: string;
}

export interface SecurityEvent {
  id: number;
  source: string;
  source_ip: string | null;
  event_type: string;
  category: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  description: string;
  investigation: 'unassigned' | 'reviewing' | 'cleared';
  timestamp: string;
}

export interface Paged<T> {
  items: T[];
  total: number;
  page: number;
  page_size: number;
  pages?: number;
}

export interface Alert {
  id: number;
  event_id: number | null;
  rule_id: string;
  title: string;
  severity: string;
  status: 'open' | 'acknowledged' | 'resolved';
  description: string;
  created_at: string;
}

export interface Incident {
  id: number;
  incident_ref: string;
  title: string;
  description: string;
  severity: string;
  status: 'new' | 'investigating' | 'contained' | 'resolved' | 'closed';
  source: string;
  detected_at: string;
  assigned_to: number | null;
  assignee_name: string | null;
  created_at: string;
  updated_at: string;
  notes?: IncidentNote[];
  evidence?: IncidentEvidence[];
}

export interface IncidentNote {
  id: number;
  author: string;
  content: string;
  created_at: string;
}

export interface IncidentEvidence {
  id: number;
  kind: string;
  ref: string;
  description: string;
  payload: any;
  created_at: string;
}

export interface MonitoredAsset {
  id: number;
  hostname: string;
  ip_address: string;
  operating_system: string;
  asset_type: string;
  status: 'online' | 'offline' | 'warning' | 'critical';
  last_seen: string;
  created_at: string;
}

export interface FimRecord {
  id: number;
  file_path: string;
  sha256_hash: string;
  size_bytes: number;
  change_type: 'baseline' | 'modified' | 'created' | 'deleted' | 'restored';
  directory: string;
  prev_hash: string | null;
  timestamp: string;
}

export interface ThreatIndicator {
  id: number;
  indicator: string;
  indicator_type: 'ipv4' | 'domain' | 'url' | 'hash';
  reputation: string;
  risk_score: number;
  source: string;
  context: any;
  last_seen: string;
  created_at: string;
}

export interface ProviderResult {
  status: string;
  provider: string;
  reputation?: string;
  message?: string;
  detection_ratio?: string;
  detected_by?: number;
  last_analysis_stats?: Record<string, number>;
  community_score?: number;
  abuse_confidence_score?: number;
  total_reports?: number;
  usage_type?: string | null;
  is_tor?: boolean;
  country_code?: string | null;
}

export interface LookupResponse {
  indicator: ThreatIndicator;
  virustotal: ProviderResult;
  abuseipdb: ProviderResult;
  local_risk: {
    risk_score: number;
    reputation: string;
    signals: string[];
    generated_at: string;
    method: string;
  };
  overall_reputation: string | null;
  sources_note: string;
}

export interface AutomationTask {
  id: number;
  key: string;
  name: string;
  description: string;
  category: string;
  config: Record<string, any>;
  min_role: string;
  last_status: string;
  last_run_id: number | null;
  updated_at: string;
}

export interface AutomationRun {
  id: number;
  task_id: number;
  status: string;
  started_at: string;
  finished_at: string | null;
  execution_time: number;
  trigger: string;
  triggered_by: string;
  result: { output?: Record<string, any> } | null;
  error: string | null;
  task_name?: string;
}

export interface Report {
  id: number;
  report_type: string;
  title: string;
  format: 'pdf' | 'csv' | 'json';
  params: Record<string, any> | null;
  generated_by: string;
  created_at: string;
  size?: number | null;
  file_name?: string | null;
}

export interface AuditLog {
  id: number;
  timestamp: string;
  user_email: string;
  action: string;
  resource: string;
  severity: string;
  details: Record<string, any> | null;
}

export interface ScanResult {
  id: number;
  target: string;
  scanner: 'nmap' | 'builtin';
  status: string;
  ports_found: number;
  started_by: string;
  started_at: string;
  finished_at: string | null;
  result: {
    scanner?: string;
    note?: string;
    error?: string;
    hosts?: {
      ip: string;
      hostnames: string[];
      open_ports: { port: number; protocol: string; service: string | null; product: string | null; version: string | null }[];
    }[];
  } | null;
}

export interface WebSecFinding {
  id: string;
  title: string;
  severity: string;
  description: string;
  recommendation: string;
}

export interface WebSecResult {
  url: string;
  reachable: boolean;
  status_code?: number;
  title?: string | null;
  tls?: { subject?: any; issuer?: any; not_after?: string; days_remaining?: number } | null;
  headers_observed?: string[];
  findings: WebSecFinding[];
  summary: Record<string, number>;
  error?: string;
}

export interface ReconResult {
  target: string;
  performed_at: string;
  dns: Record<string, string[]>;
  ips: string[];
  reverse_dns: Record<string, string>;
  http: { scheme: string; status_code: number; redirect?: string | null; server?: string | null; content_type?: string | null; title?: string | null } | null;
  technologies: string[];
  notes: string[];
}
