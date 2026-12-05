import type { RedirectHop } from './config.js';

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';
export type SecurityGrade = 'A' | 'B' | 'C' | 'D' | 'F';

export interface LinkInfo {
  sourceUrl: string;
  targetUrl: string;
  text: string;
  rel?: string;
  isInternal: boolean;
  statusCode?: number;
  broken?: boolean;
}

export interface AssetInfo {
  url: string;
  type: 'script' | 'stylesheet' | 'image' | 'other';
  isInternal: boolean;
}

export interface PageMeta {
  title: string;
  description: string;
  canonical?: string;
  lang?: string;
  robotsMeta?: string;
  h1: string[];
  headingCounts: Record<string, number>;
}

export interface SecurityHeaderReport {
  present: Record<string, string>;
  missing: string[];
  corsAllowOrigin?: string;
  serverHeader?: string;
  poweredByHeader?: string;
}

export interface CookieIssue {
  cookieName: string;
  missingFlags: Array<'HttpOnly' | 'Secure' | 'SameSite'>;
  qualityIssues?: string[];
  /** Cookie value masked as name=***; attributes preserved for diagnostics. */
  rawHeader: string;
}

export interface SecurityFinding {
  id: string;
  category:
    | 'security-header'
    | 'cookie'
    | 'cors'
    | 'info-disclosure'
    | 'exposed-path'
    | 'js-secret'
    | 'js-endpoint'
    | 'broken-link'
    | 'redirect'
    | 'meta'
    | 'security-header-info'
    | 'html-security'
    | 'html-quality'
    | 'js-sink';
  severity: Severity;
  title: string;
  description: string;
  url: string;
  evidence?: string;
}

export interface JsEndpoint {
  endpoint: string;
  sourceUrl: string;
  kind: 'api-path' | 'absolute-url' | 'relative-path';
}

export interface JsSecretCandidate {
  type: string;
  sourceUrl: string;
  /** Redacted snippet — never expose raw full secret verbatim in reports */
  redactedMatch: string;
  entropy: number;
}

export interface JsAnalysisResult {
  sourceUrl: string;
  endpoints: JsEndpoint[];
  secretCandidates: JsSecretCandidate[];
  dangerousSinks?: JsDangerousSink[];
  /** True when the analyzed source was an inline script on the page. */
  inline?: boolean;
  /** UTF-8 byte size of the analyzed source. */
  sizeBytes?: number;
  /** SHA-256 of the analyzed source. */
  contentHash?: string;
  /** Bounded, secret-masked source preview for inspection. */
  preview?: string;
  /** True when the preview is shorter than the source. */
  previewTruncated?: boolean;
  /** Full fetched script source when raw-data capture is enabled (bounded by maxBodyBytes). */
  sourceCode?: string;
}

export interface JsDangerousSink {
  type: string;
  occurrences: number;
}

export interface TechFingerprint {
  name: string;
  category: 'framework' | 'server' | 'cms' | 'library' | 'analytics' | 'other';
  evidence: string;
}

export interface ExtractedContent {
  title: string;
  text: string;
  markdown: string;
  wordCount: number;
  contentHash: string;
}

export interface PageRecord {
  url: string;
  normalizedUrl: string;
  finalUrl: string;
  depth: number;
  statusCode: number;
  contentType: string;
  durationMs: number;
  bodyBytes: number;
  fetchedAt: string;
  redirectChain: RedirectHop[];
  error?: string;
  errorCode?: string;
  skippedBinary?: boolean;
  meta?: PageMeta;
  links: LinkInfo[];
  assets: AssetInfo[];
  securityHeaders?: SecurityHeaderReport;
  cookieIssues: CookieIssue[];
  findings: SecurityFinding[];
  jsResults: JsAnalysisResult[];
  technologies: TechFingerprint[];
  content?: ExtractedContent;
  securityGrade?: SecurityGrade;
  /** Lowercased response headers minus Set-Cookie, stored for local inspection. */
  responseHeaders?: Record<string, string>;
  /** Bounded response-body preview for local inspection. */
  bodyPreview?: string;
  bodyPreviewTruncated?: boolean;
  /** Full fetched response body when raw-data capture is enabled (bounded by maxBodyBytes). */
  rawBody?: string;
  /** SHA-256 of the fetched response body. */
  bodyHash?: string;
}

export interface QueuedUrl {
  url: string;
  normalizedUrl: string;
  depth: number;
  parentUrl?: string;
}

export type ScanStatus = 'running' | 'completed' | 'paused' | 'failed';

export interface ScanSession {
  scanId: string;
  targetUrl: string;
  status: ScanStatus;
  startedAt: string;
  finishedAt?: string;
  configJson: string;
  pagesCrawled: number;
  errorCount: number;
}

export interface ScanSummary {
  scanId: string;
  targetUrl: string;
  status: ScanStatus;
  startedAt: string;
  finishedAt?: string;
  totalPages: number;
  okPages: number;
  errorPages: number;
  brokenLinksCount: number;
  redirectPagesCount: number;
  avgDurationMs: number;
  findingsBySeverity: Record<Severity, number>;
  uniqueEndpointsCount: number;
  technologies: string[];
  securityGrade?: SecurityGrade;
  pageSecurityGrades?: Record<string, SecurityGrade>;
}

export interface ScanResult {
  session: ScanSession;
  summary: ScanSummary;
  pages: PageRecord[];
  findings: SecurityFinding[];
  brokenLinks: LinkInfo[];
  endpoints: JsEndpoint[];
  technologies: TechFingerprint[];
}

export interface PageChange {
  normalizedUrl: string;
  status: 'added' | 'removed' | 'modified';
  oldStatusCode?: number;
  newStatusCode?: number;
  oldContentHash?: string;
  newContentHash?: string;
}

export interface ScanDiff {
  baseScanId: string;
  targetScanId: string;
  generatedAt: string;
  addedPages: PageChange[];
  removedPages: PageChange[];
  modifiedPages: PageChange[];
  newFindings: SecurityFinding[];
  resolvedFindings: SecurityFinding[];
  unchangedPagesCount: number;
}
