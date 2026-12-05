import type { Fetcher, FetchResponse, ScanConfig } from './config.js';
import type {
  ExtractedContent,
  JsAnalysisResult,
  LinkInfo,
  PageMeta,
  PageRecord,
  QueuedUrl,
  ScanDiff,
  ScanResult,
  ScanSession,
  ScanStatus,
  SecurityFinding,
  SecurityHeaderReport,
  TechFingerprint,
  AssetInfo,
  CookieIssue,
} from './models.js';

export interface CrawlCheckpoint {
  visited: string[];
  queue: QueuedUrl[];
}

export interface CrawlCallbacks {
  /** Called for every fetched page (including error pages) to analyze/persist */
  onResponse: (item: QueuedUrl, response: FetchResponse) => Promise<string[]>;
  /** Called after each step or abort to save resume checkpoint */
  onCheckpoint?: (checkpoint: CrawlCheckpoint) => Promise<void>;
}

export interface CrawlRunResult {
  fetchedCount: number;
  skippedCount: number;
  errorCount: number;
  aborted: boolean;
  remainingQueue: QueuedUrl[];
  visited: string[];
  robotsDisallowed: string[];
  discoveredSitemaps: string[];
}

export interface ICrawler {
  readonly fetcher: Fetcher;
  crawl(
    config: ScanConfig,
    callbacks: CrawlCallbacks,
    initialState?: CrawlCheckpoint,
    signal?: AbortSignal,
  ): Promise<CrawlRunResult>;
  close?(): Promise<void>;
}

export interface PageAnalysisFeatures {
  headers: boolean;
  cookies: boolean;
  html: boolean;
  quality: boolean;
  technologies: boolean;
}

export interface PageAnalysisInput {
  url: string;
  finalUrl: string;
  statusCode: number;
  headers: Record<string, string>;
  setCookies: string[];
  contentType: string;
  body: string;
  redirectChain: FetchResponse['redirectChain'];
  allowedHosts: string[];
  features?: PageAnalysisFeatures;
}

export interface PageAnalysisOutput {
  meta?: PageMeta;
  links: LinkInfo[];
  assets: AssetInfo[];
  securityHeaders: SecurityHeaderReport;
  cookieIssues: CookieIssue[];
  findings: SecurityFinding[];
  technologies: TechFingerprint[];
  inlineScripts: string[];
}

export interface IPageAnalyzer {
  analyze(input: PageAnalysisInput): PageAnalysisOutput;
}

export interface JsAnalysisInput {
  sourceUrl: string;
  code: string;
}

export interface IJsAnalyzer {
  analyze(input: JsAnalysisInput): JsAnalysisResult;
  toFindings(result: JsAnalysisResult): SecurityFinding[];
}

export interface IContentExtractor {
  extract(html: string, url: string): ExtractedContent;
}

export interface IScanStore {
  init(): void;
  createSession(session: ScanSession): void;
  updateSessionStatus(
    scanId: string,
    status: ScanStatus,
    pagesCrawled: number,
    errorCount: number,
    finishedAt?: string,
  ): void;
  getSession(scanId: string): ScanSession | undefined;
  listSessions(): ScanSession[];
  savePage(scanId: string, page: PageRecord): void;
  getPages(scanId: string): PageRecord[];
  saveCheckpoint(scanId: string, checkpoint: CrawlCheckpoint): void;
  loadCheckpoint(scanId: string): CrawlCheckpoint | undefined;
  buildScanResult(scanId: string): ScanResult;
  diffScans(baseScanId: string, targetScanId: string): ScanDiff;
  close(): void;
}

export interface ReportArtifacts {
  jsonPath?: string;
  markdownPath?: string;
  htmlPath?: string;
  sarifPath?: string;
  csvPath?: string;
  archivedFiles: string[];
}

export interface IReporter {
  generateReports(
    result: ScanResult,
    options: {
      reportDir?: string;
      formats: Array<'json' | 'md' | 'html' | 'sarif' | 'csv'>;
      archiveDir?: string;
    },
  ): Promise<ReportArtifacts>;
  formatDiffMarkdown(diff: ScanDiff): string;
}

export interface IScanRunner {
  runScan(config: ScanConfig, signal?: AbortSignal): Promise<{ result: ScanResult; artifacts: ReportArtifacts }>;
  resumeScan(
    scanId: string,
    dbPath: string,
    overrides?: Partial<Pick<ScanConfig, 'limits' | 'output'>>,
    signal?: AbortSignal,
  ): Promise<{ result: ScanResult; artifacts: ReportArtifacts }>;
  diffScans(baseScanId: string, targetScanId: string, dbPath: string): ScanDiff;
  exportReport(
    scanId: string,
    dbPath: string,
    options: { reportDir: string; formats: Array<'json' | 'md' | 'html' | 'sarif' | 'csv'>; archiveDir?: string },
  ): Promise<ReportArtifacts>;
}
