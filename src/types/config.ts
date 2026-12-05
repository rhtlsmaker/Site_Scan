export interface CrawlLimits {
  /** Maximum link depth from seed URL (0 = seed only) */
  maxDepth: number;
  /** Maximum total pages to fetch */
  maxPages: number;
  /** Maximum concurrent in-flight HTTP requests */
  concurrency: number;
  /** Minimum delay in milliseconds between requests to the same host */
  rateLimitMs: number;
  /** Per-request timeout in milliseconds */
  timeoutMs: number;
  /** Maximum redirects allowed per single URL before treating as loop/excessive */
  maxRedirects: number;
  /** Maximum response body size in bytes before aborting stream */
  maxBodyBytes: number;
  /** Maximum unique query-string variants per normalized path (crawler trap guard) */
  maxQueryVariantsPerPath: number;
}

export interface ReconConfig {
  /** Whether to respect robots.txt Disallow rules */
  respectRobotsTxt: boolean;
  /** Whether to discover URLs from sitemap.xml */
  useSitemap: boolean;
  /** Whether to probe standard whitelisted metadata/config paths (robots, sitemap, security.txt, etc.) */
  probeStandardPaths: boolean;
  /** Whether to fetch and statically inspect same-origin JS assets for endpoints and secret patterns */
  analyzeJs: boolean;
  /** Whether to evaluate security headers and CORS policy */
  analyzeSecurityHeaders: boolean;
  /** Whether to evaluate cookie attributes */
  analyzeCookies: boolean;
  /** Whether to run HTML security and quality checks */
  analyzeHtml: boolean;
  /** Whether to add metadata/quality findings (title, H1, redirects, broken responses) */
  analyzeQuality: boolean;
  /** Whether to fingerprint server/framework technology signatures */
  fingerprintTechnologies: boolean;
  /** Whether to extract clean text/Markdown content and compute SHA-256 hash */
  extractContent: boolean;
  /** Check external links with HEAD/GET status without crawling beyond them */
  checkExternalLinks: boolean;
  /** Include sibling/parent subdomains of the seed host in crawl and script/endpoint discovery */
  includeSubdomains: boolean;
  /** Store full fetched response bodies and script source in SQLite (bounded by maxBodyBytes) */
  captureRawData: boolean;
}

export interface OutputConfig {
  /** Path to SQLite database file */
  dbPath: string;
  /** Output directory for reports (JSON / Markdown / HTML / SARIF / CSV) */
  reportDir?: string;
  /** Report formats to generate */
  formats: Array<'json' | 'md' | 'html' | 'sarif' | 'csv'>;
  /** Optional directory to archive extracted Markdown page content */
  archiveDir?: string;
}

export interface ScanConfig {
  /** Seed URL to start scanning from */
  targetUrl: string;
  /** Optional explicit allowed hostnames; defaults to seed URL hostname */
  allowedHosts?: string[];
  /** Allow scanning localhost / 127.0.0.1 / private loopback (false by default for SSRF protection; true for local testing) */
  allowPrivateHosts: boolean;
  /** Custom User-Agent header */
  userAgent: string;
  /** Custom extra request headers */
  headers?: Record<string, string>;
  /** Crawl execution and safety limits */
  limits: CrawlLimits;
  /** Analysis and recon feature switches */
  recon: ReconConfig;
  /** Persistence and reporting configuration */
  output: OutputConfig;
}

export const DEFAULT_CRAWL_LIMITS: CrawlLimits = {
  maxDepth: 3,
  maxPages: 100,
  concurrency: 4,
  rateLimitMs: 100,
  timeoutMs: 10000,
  maxRedirects: 5,
  maxBodyBytes: 2 * 1024 * 1024, // 2 MiB
  maxQueryVariantsPerPath: 5,
};

export const DEFAULT_RECON_CONFIG: ReconConfig = {
  respectRobotsTxt: true,
  useSitemap: true,
  probeStandardPaths: true,
  analyzeJs: true,
  analyzeSecurityHeaders: true,
  analyzeCookies: true,
  analyzeHtml: true,
  analyzeQuality: true,
  fingerprintTechnologies: true,
  extractContent: true,
  checkExternalLinks: false,
  includeSubdomains: false,
  captureRawData: true,
};

export interface RedirectHop {
  url: string;
  statusCode: number;
  location: string;
}

export interface FetchRequest {
  url: string;
  method?: 'GET' | 'HEAD';
  headers?: Record<string, string>;
  timeoutMs: number;
  maxRedirects: number;
  maxBodyBytes: number;
  allowPrivateHosts: boolean;
  allowedHosts?: string[];
  /** Only buffer body when content-type matches text/html/json/xml/javascript; abort binary streams early */
  textOnly?: boolean;
  signal?: AbortSignal;
}

export interface FetchResponse {
  requestedUrl: string;
  finalUrl: string;
  statusCode: number;
  ok: boolean;
  headers: Record<string, string>;
  /** Raw Set-Cookie header values preserved individually */
  setCookies: string[];
  contentType: string;
  body: string;
  bodyBytes: number;
  truncated: boolean;
  skippedBinary: boolean;
  redirectChain: RedirectHop[];
  durationMs: number;
  fetchedAt: string;
  error?: string;
  errorCode?:
    | 'TIMEOUT'
    | 'REDIRECT_LOOP'
    | 'MAX_REDIRECTS'
    | 'BODY_TOO_LARGE'
    | 'SSRF_BLOCKED'
    | 'SCOPE_BLOCKED'
    | 'NETWORK_ERROR'
    | 'INVALID_URL'
    | 'ABORTED';
}

/**
 * Plugin boundary for page fetching.
 * Default implementation uses Node Async HTTP (HttpFetcher).
 * Future Playwright/headless browser adapters implement this exact interface
 * without modifying CrawlerEngine, Analyzers, Storage, or Reporter.
 */
export interface Fetcher {
  readonly name: string;
  fetch(request: FetchRequest): Promise<FetchResponse>;
  close?(): Promise<void>;
}
