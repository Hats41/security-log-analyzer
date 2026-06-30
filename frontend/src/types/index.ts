// ─── Types mirroring backend Pydantic schemas ───

export type SeverityLevel = 'critical' | 'high' | 'medium' | 'low' | 'info';

export interface UploadResponse {
  file_id: string;
  filename: string;
  total_lines: number;
  parsed_lines: number;
  failed_lines: number;
}

export interface OverviewStats {
  total_requests: number;
  unique_ips: number;
  date_range_start: string | null;
  date_range_end: string | null;
  avg_requests_per_hour: number;
  error_rate: number;
}

export interface StatusDistribution {
  status_code: number;
  count: number;
  percentage: number;
}

export interface TimelinePoint {
  timestamp: string;
  total_requests: number;
  error_requests: number;
  auth_failures: number;
}

export interface TopIPEntry {
  ip: string;
  request_count: number;
  unique_paths: number;
  error_count: number;
  is_suspicious: boolean;
}

export interface ThreatAlert {
  severity: SeverityLevel;
  category: string;
  source_ip: string;
  description: string;
  event_count: number;
  first_seen: string;
  last_seen: string;
}

export interface AuthSummary {
  total_attempts: number;
  successful: number;
  failed: number;
  success_rate: number;
  brute_force_ips: string[];
}

export interface DashboardResponse {
  overview: OverviewStats;
  status_distribution: StatusDistribution[];
  timeline: TimelinePoint[];
  top_ips: TopIPEntry[];
  threats: ThreatAlert[];
  auth_summary: AuthSummary;
}

// ─── View state ───

export type AppView = 'upload' | 'dashboard';
