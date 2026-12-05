import type { CrawlLimits, ReconConfig, ScanResult, ScanSession, ScanStatus } from './index.js';
import type { ActiveIntensity, ActiveProbeName, ActiveScanResult } from '../active/types.js';

export interface StartScanRequest {
  targetUrl: string;
  allowedHosts?: string[];
  allowPrivateHosts?: boolean;
  userAgent?: string;
  headers?: Record<string, string>;
  limits?: Partial<CrawlLimits>;
  recon?: Partial<ReconConfig>;
  archiveDir?: string;
}

export interface ResumeScanRequest {
  maxPages?: number;
  maxDepth?: number;
  archiveDir?: string;
}

export interface ScanProgressEvent {
  type: 'started' | 'page' | 'checkpoint' | 'completed' | 'paused' | 'failed';
  scanId: string;
  timestamp: string;
  pagesCrawled: number;
  errorCount: number;
  maxPages?: number;
  url?: string;
  statusCode?: number;
  durationMs?: number;
  findingsCount?: number;
  message?: string;
}

export interface ActiveJobInfo {
  scanId: string;
  status: ScanStatus;
  targetUrl: string;
  startedAt: string;
  pagesCrawled: number;
  errorCount: number;
  maxPages: number;
  active: boolean;
}

export interface ScanListResponse {
  scans: Array<ScanSession & { active: boolean }>;
}

export interface ScanDetailResponse {
  result: ScanResult;
  active: boolean;
}

export interface AttackStartRequest {
  targetUrl: string;
  allowedHosts?: string[];
  allowPrivateHosts?: boolean;
  intensity?: ActiveIntensity;
  maxRequests?: number;
  rateLimitMs?: number;
  concurrency?: number;
  timeoutMs?: number;
  portScan?: boolean;
  ports?: number[];
  hiddenPages?: boolean;
  probes?: ActiveProbeName[];
  destructive?: boolean;
}

export type AttackJobStatus = 'running' | 'completed' | 'failed' | 'cancelled';

export interface AttackJobInfo {
  attackId: string;
  status: AttackJobStatus;
  targetUrl: string;
  intensity: ActiveIntensity;
  startedAt: string;
  finishedAt?: string;
  requestsUsed: number;
  maxRequests: number;
  findingsCount: number;
  active: boolean;
  error?: string;
}

export interface AttackProgressEvent {
  type: 'started' | 'progress' | 'completed' | 'failed' | 'cancelled';
  attackId: string;
  timestamp: string;
  phase?: 'discovery' | 'probing' | 'complete';
  currentProbe?: string;
  requestsUsed: number;
  findingsCount: number;
  maxRequests?: number;
  message?: string;
}

export interface AttackDetailResponse {
  job: AttackJobInfo;
  result?: ActiveScanResult;
  error?: string;
}

export interface AttackListResponse {
  attacks: AttackJobInfo[];
}

export interface ApiErrorResponse {
  error: string;
  code: string;
}

export interface UiServerOptions {
  host: string;
  port: number;
  dbPath: string;
  staticDir?: string;
  openBrowser?: boolean;
  monitorsFilePath?: string;
}

export interface UiServerHandle {
  url: string;
  host: string;
  port: number;
  close(): Promise<void>;
}
