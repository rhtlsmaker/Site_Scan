export interface MonitorTarget {
  id: string;
  name: string;
  url: string;
  intervalSec: number;
  timeoutMs: number;
  allowPrivateHosts: boolean;
  expectedKeyword?: string;
  paused: boolean;
  createdAt: string;
}

export interface MonitorTargetInput {
  name: string;
  url: string;
  intervalSec: number;
  timeoutMs: number;
  allowPrivateHosts: boolean;
  expectedKeyword?: string;
}

export interface MonitorCheckRecord {
  id: string;
  targetId: string;
  checkedAt: string;
  statusCode: number;
  healthy: boolean;
  durationMs: number;
  finalUrl: string;
  title?: string;
  h1?: string;
  previewText?: string;
  bodyBytes: number;
  frameBlocked: boolean;
  keywordMatched?: boolean;
  error?: string;
  errorCode?: string;
}

export interface MonitorStatusCounts {
  s2xx: number;
  s3xx: number;
  s4xx: number;
  s5xx: number;
  err: number;
}

export interface MonitorTargetSummary {
  target: MonitorTarget;
  latestCheck?: MonitorCheckRecord;
  recentChecks: MonitorCheckRecord[];
  uptimePercent: number;
  avgDurationMs: number;
  statusCounts: MonitorStatusCounts;
  screenshotUpdatedAt?: string;
}

export interface MonitorListResponse {
  monitors: MonitorTargetSummary[];
  overview: {
    totalSites: number;
    healthySites: number;
    degradedSites: number;
    avgDurationMs: number;
    overallUptimePercent: number;
    statusCounts: MonitorStatusCounts;
  };
}

export interface MonitorEvent {
  type: 'check' | 'target-added' | 'target-removed' | 'target-updated';
  timestamp: string;
  targetId: string;
  check?: MonitorCheckRecord;
}

export type MonitorLogStatusFilter = 'all' | 'down' | 'ok' | '4xx' | '5xx' | 'err';

export interface MonitorLogQuery {
  from?: string;
  to?: string;
  status?: MonitorLogStatusFilter;
  limit?: number;
  offset?: number;
}

export interface MonitorLogsResponse {
  target: MonitorTarget;
  totalCount: number;
  downCount: number;
  avgDurationMs: number;
  logs: MonitorCheckRecord[];
}
