export const ACTIVE_PROBE_NAMES = [
  'http-methods',
  'cors',
  'open-redirect',
  'reflected-xss',
  'sql-injection',
  'path-traversal',
  'sensitive-paths',
  'api-docs-graphql',
  'jwt-analysis',
  'tls-certificate',
  'waf-fingerprint',
  'port-scan',
  'hidden-pages',
  'host-header-injection',
  'crlf-injection',
  'directory-listing',
  'debug-exposure',
  'source-map-exposure',
  'login-admin-surface',
] as const;

export type ActiveProbeName = (typeof ACTIVE_PROBE_NAMES)[number];
export type ActiveIntensity = 'light' | 'normal' | 'aggressive';
export type ActiveSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info';
export type ActiveConfidence = 'high' | 'medium' | 'low';

export interface ActiveProgress {
  phase: 'discovery' | 'probing' | 'complete';
  currentProbe: string;
  requestsUsed: number;
  findingsCount: number;
}

export interface ActiveScanOptions {
  targetUrl: string;
  allowedHosts?: string[];
  allowPrivateHosts?: boolean;
  intensity?: ActiveIntensity;
  maxRequests?: number;
  rateLimitMs?: number;
  concurrency?: number;
  timeoutMs?: number;
  maxBodyBytes?: number;
  /** Enumerate common TCP ports and identify exposed services. Defaults to true for normal/aggressive profiles. */
  portScan?: boolean;
  /** Explicit TCP ports to scan instead of the intensity profile. */
  ports?: number[];
  /** Probe curated hidden directories and administrative surfaces. Defaults to true for normal/aggressive profiles. */
  hiddenPages?: boolean;
  destructive?: boolean;
  signal?: AbortSignal;
  onProgress?: (progress: ActiveProgress) => void;
  /** Restrict execution to these probes. Intensity still controls payload depth. */
  probes?: ActiveProbeName[];
}

export interface ResolvedActiveScanOptions {
  targetUrl: string;
  allowedHosts: string[];
  allowPrivateHosts: boolean;
  intensity: ActiveIntensity;
  maxRequests: number;
  rateLimitMs: number;
  concurrency: number;
  timeoutMs: number;
  maxBodyBytes: number;
  portScan: boolean;
  ports: number[];
  hiddenPages: boolean;
  destructive: boolean;
  signal?: AbortSignal;
  onProgress?: (progress: ActiveProgress) => void;
  probes: ActiveProbeName[];
}

export interface ActiveFinding {
  id: string;
  probe: ActiveProbeName;
  severity: ActiveSeverity;
  confidence: ActiveConfidence;
  title: string;
  description: string;
  url: string;
  method: string;
  requestEvidence: string;
  responseEvidence: string;
  remediation: string;
  cwe?: string;
  owasp?: string;
}

export interface ActiveResponse {
  url: string;
  status: number;
  statusText: string;
  headers: Record<string, string>;
  setCookie: string[];
  body: string;
  durationMs: number;
  redirectChain: string[];
  truncated: boolean;
}

export interface ActiveRequestInit {
  method?: string;
  headers?: Record<string, string>;
  body?: string;
  followRedirects?: boolean;
}

export interface ActiveFormInput {
  name: string;
  type: string;
  value: string;
}

export interface ActiveForm {
  pageUrl: string;
  action: string;
  method: 'GET' | 'POST';
  inputs: ActiveFormInput[];
}

export interface ActiveDiscovery {
  responses: ActiveResponse[];
  urls: string[];
  forms: ActiveForm[];
  scripts: string[];
  directories: string[];
}

export interface ActiveScanError {
  probe: string;
  message: string;
}

export interface ActiveScanResult {
  targetUrl: string;
  intensity: ActiveIntensity;
  startedAt: string;
  completedAt: string;
  status: 'completed' | 'aborted';
  budgetExhausted: boolean;
  requestsUsed: number;
  findings: ActiveFinding[];
  errors: ActiveScanError[];
  summary: {
    total: number;
    critical: number;
    high: number;
    medium: number;
    low: number;
    info: number;
    requestsUsed: number;
    durationMs: number;
  };
}

export interface ActiveProbeContext {
  options: ResolvedActiveScanOptions;
  client: import('./http-client.js').ActiveHttpClient;
  discovery: ActiveDiscovery;
  report: (currentProbe?: string) => void;
}

export interface ActiveProbe {
  name: ActiveProbeName;
  run: (context: ActiveProbeContext) => Promise<ActiveFinding[]>;
}

export interface ActiveReportArtifacts {
  jsonPath: string;
  markdownPath: string;
  htmlPath: string;
}
