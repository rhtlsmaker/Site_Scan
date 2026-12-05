import { createHash } from 'node:crypto';
import type {
  AssetInfo,
  FetchRequest,
  FetchResponse,
  Fetcher,
  IContentExtractor,
  IJsAnalyzer,
  IPageAnalyzer,
  JsAnalysisResult,
  PageAnalysisOutput,
  PageRecord,
  QueuedUrl,
  ScanConfig,
  SecurityFinding,
} from '../types/index.js';
import { isHostAllowed, registrableDomain } from '../crawler/url-utils.js';

export const ANALYSIS_ERROR_CODE = 'ANALYSIS_ERROR';

export interface ProcessedPage {
  page: PageRecord;
  /** Absolute URLs of the same-scope links discovered on the page, to be enqueued by the crawler. */
  internalLinks: string[];
}

const EMPTY_ANALYSIS: PageAnalysisOutput = {
  links: [],
  assets: [],
  securityHeaders: { present: {}, missing: [] },
  cookieIssues: [],
  findings: [],
  technologies: [],
  inlineScripts: [],
};

export function isHtmlContentType(contentType: string): boolean {
  const essence = contentType.split(';')[0]?.trim().toLowerCase() ?? '';
  return essence === 'text/html' || essence === 'application/xhtml+xml';
}

/** Resolves a link or asset reference to an absolute http(s) URL without its fragment. */
export function resolveHttpUrl(rawUrl: string, baseUrl: string): string | undefined {
  let url: URL;
  try {
    url = new URL(rawUrl, baseUrl);
  } catch {
    return undefined;
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    return undefined;
  }
  url.hash = '';
  return url.href;
}

function describeError(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

/**
 * Turns one fetched response into a persisted `PageRecord`.
 *
 * Analysis stages run in order: page audit, JavaScript analysis (inline scripts plus every
 * same-origin external script, each fetched at most once per scan), and content extraction.
 * A stage that throws does not abort the crawl: the failure is recorded on the page record as
 * an error so it surfaces in every report.
 */
export class PageProcessor {
  private readonly analyzedScripts = new Set<string>();
  private readonly allowedHosts: string[];

  constructor(
    private readonly config: ScanConfig,
    private readonly fetcher: Fetcher,
    private readonly pageAnalyzer: IPageAnalyzer,
    private readonly jsAnalyzer: IJsAnalyzer,
    private readonly contentExtractor: IContentExtractor,
    private readonly signal?: AbortSignal,
  ) {
    const configured = (config.allowedHosts ?? [])
      .map((host) => host.trim().toLowerCase())
      .filter((host) => host !== '');
    this.allowedHosts = configured.length > 0 ? configured : [new URL(config.targetUrl).hostname];
    if (config.recon.includeSubdomains) {
      const domain = registrableDomain(new URL(config.targetUrl).hostname);
      if (domain !== '' && !this.allowedHosts.includes(`*.${domain}`)) {
        this.allowedHosts.push(`*.${domain}`);
      }
    }
  }

  async process(item: QueuedUrl, response: FetchResponse): Promise<ProcessedPage> {
    const pageUrl = response.finalUrl || item.url;
    const problems: string[] = [];

    let analysis: PageAnalysisOutput = EMPTY_ANALYSIS;
    try {
      analysis = this.pageAnalyzer.analyze({
        url: item.url,
        finalUrl: response.finalUrl,
        statusCode: response.statusCode,
        headers: response.headers,
        setCookies: response.setCookies,
        contentType: response.contentType,
        body: response.body,
        redirectChain: response.redirectChain,
        allowedHosts: this.allowedHosts,
        features: {
          headers: this.config.recon.analyzeSecurityHeaders ?? true,
          cookies: this.config.recon.analyzeCookies ?? true,
          html: this.config.recon.analyzeHtml ?? true,
          quality: this.config.recon.analyzeQuality ?? true,
          technologies: this.config.recon.fingerprintTechnologies ?? true,
        },
      });
    } catch (error) {
      problems.push(`Analysis failed: ${describeError(error)}`);
    }

    const jsResults: JsAnalysisResult[] = [];
    const jsFindings: SecurityFinding[] = [];
    if (this.config.recon.analyzeJs) {
      for (const code of analysis.inlineScripts) {
        if (code.trim() === '') {
          continue;
        }
        try {
          this.recordJsResult(
            this.withScriptMetadata(this.jsAnalyzer.analyze({ sourceUrl: pageUrl, code }), code, true, pageUrl),
            jsResults,
            jsFindings,
          );
        } catch (error) {
          problems.push(`Inline script analysis failed: ${describeError(error)}`);
        }
      }
      for (const scriptUrl of this.collectSameOriginScripts(analysis.assets, pageUrl)) {
        if (this.analyzedScripts.has(scriptUrl)) {
          continue;
        }
        // Claim the URL before awaiting so concurrent pages cannot fetch the same script twice.
        this.analyzedScripts.add(scriptUrl);
        try {
          const script = await this.fetcher.fetch(this.buildScriptRequest(scriptUrl));
          if (isUsableScript(script)) {
            const result = this.jsAnalyzer.analyze({ sourceUrl: script.finalUrl || scriptUrl, code: script.body });
            this.recordJsResult(
              this.withScriptMetadata(result, script.body, false, script.finalUrl || scriptUrl),
              jsResults,
              jsFindings,
            );
          }
        } catch (error) {
          problems.push(`Script analysis failed for ${scriptUrl}: ${describeError(error)}`);
        }
      }
    }

    const page: PageRecord = {
      url: item.url,
      normalizedUrl: item.normalizedUrl,
      finalUrl: response.finalUrl,
      depth: item.depth,
      statusCode: response.statusCode,
      contentType: response.contentType,
      durationMs: response.durationMs,
      bodyBytes: response.bodyBytes,
      fetchedAt: response.fetchedAt,
      redirectChain: response.redirectChain,
      meta: analysis.meta,
      links: analysis.links,
      assets: analysis.assets,
      securityHeaders: analysis.securityHeaders,
      cookieIssues: analysis.cookieIssues,
      findings: [...analysis.findings, ...jsFindings],
      jsResults,
      technologies: analysis.technologies,
      responseHeaders: Object.fromEntries(
        Object.entries(response.headers).filter(([name]) => name.toLowerCase() !== 'set-cookie'),
      ),
      ...(response.body !== ''
        ? {
            bodyPreview: maskRawText(response.body.slice(0, 8192)),
            bodyPreviewTruncated: response.body.length > 8192,
            ...(this.config.recon.captureRawData ? { rawBody: maskRawText(response.body) } : {}),
            bodyHash: createHash('sha256').update(response.body).digest('hex'),
          }
        : {}),
    };
    if (response.skippedBinary) {
      page.skippedBinary = true;
    }
    if (this.config.recon.extractContent && !response.skippedBinary && isHtmlContentType(response.contentType)) {
      try {
        page.content = this.contentExtractor.extract(response.body, pageUrl);
      } catch (error) {
        problems.push(`Content extraction failed: ${describeError(error)}`);
      }
    }
    if (response.error !== undefined || problems.length > 0) {
      page.error = [response.error, ...problems].filter((entry) => entry !== undefined).join('; ');
    }
    if (response.errorCode !== undefined || problems.length > 0) {
      page.errorCode = response.errorCode ?? ANALYSIS_ERROR_CODE;
    }

    const internalLinks: string[] = [];
    const seen = new Set<string>();
    const addCandidate = (rawUrl: string): void => {
      const absolute = resolveHttpUrl(rawUrl, pageUrl);
      if (absolute === undefined || seen.has(absolute)) return;
      let parsed: URL;
      try {
        parsed = new URL(absolute);
      } catch {
        return;
      }
      if (!isHostAllowed(parsed, this.allowedHosts)) return;
      seen.add(absolute);
      internalLinks.push(absolute);
    };
    for (const link of analysis.links) {
      if (link.isInternal) addCandidate(link.targetUrl);
    }
    // Redirect targets are real pages too. Keep every in-scope hop so its headers,
    // cookies, scripts, and content are analyzed instead of only the final response.
    for (const hop of response.redirectChain) {
      try {
        addCandidate(new URL(hop.location, hop.url).toString());
      } catch {
        // malformed Location is already represented on the fetch response
      }
    }
    if (response.finalUrl !== '') addCandidate(response.finalUrl);
    // Statically discovered API/page references are crawl seeds too. They are
    // bounded by maxPages and maxQueryVariantsPerPath in the crawler.
    for (const result of jsResults) {
      for (const endpoint of result.endpoints) {
        addCandidate(endpoint.endpoint);
      }
    }
    return { page, internalLinks };
  }

  private recordJsResult(result: JsAnalysisResult, results: JsAnalysisResult[], findings: SecurityFinding[]): void {
    if (result.endpoints.length === 0 && result.secretCandidates.length === 0 && !result.dangerousSinks?.length && !result.sourceCode) {
      return;
    }
    results.push(result);
    findings.push(...this.jsAnalyzer.toFindings(result));
  }

  private withScriptMetadata(result: JsAnalysisResult, code: string, inline: boolean, sourceUrl: string): JsAnalysisResult {
    const bytes = Buffer.byteLength(code, 'utf8');
    return {
      ...result,
      sourceUrl,
      inline,
      sizeBytes: bytes,
      contentHash: createHash('sha256').update(code).digest('hex'),
      preview: maskScriptPreview(code.slice(0, 1600)),
      previewTruncated: code.length > 1600,
      ...(this.config.recon.captureRawData ? { sourceCode: maskScriptPreview(code) } : {}),
    };
  }

  private collectSameOriginScripts(assets: AssetInfo[], pageUrl: string): string[] {
    const scripts: string[] = [];
    const seen = new Set<string>();
    for (const asset of assets) {
      if (asset.type !== 'script') {
        continue;
      }
      const absolute = resolveHttpUrl(asset.url, pageUrl);
      if (absolute === undefined || seen.has(absolute)) {
        continue;
      }
      let parsed: URL;
      try {
        parsed = new URL(absolute);
      } catch {
        continue;
      }
      if (!isHostAllowed(parsed, this.allowedHosts)) continue;
      seen.add(absolute);
      scripts.push(absolute);
    }
    return scripts;
  }

  private buildScriptRequest(scriptUrl: string): FetchRequest {
    const { limits } = this.config;
    const request: FetchRequest = {
      url: scriptUrl,
      method: 'GET',
      headers: { 'user-agent': this.config.userAgent, ...this.config.headers },
      timeoutMs: limits.timeoutMs,
      maxRedirects: limits.maxRedirects,
      maxBodyBytes: limits.maxBodyBytes,
      allowPrivateHosts: this.config.allowPrivateHosts,
      textOnly: true,
    };
    if (this.config.allowedHosts !== undefined) {
      request.allowedHosts = this.config.allowedHosts;
    }
    if (this.signal !== undefined) {
      request.signal = this.signal;
    }
    return request;
  }
}

function maskScriptPreview(code: string): string {
  return code
    .replace(
      /((?:api[_-]?key|apikey|client[_-]?secret|secret|access[_-]?token|auth[_-]?token|token|password|passwd|private[_-]?key)["']?\s*[:=]\s*["'])([^"'\n]{4,})(["'])/gi,
      '$1[REDACTED]$3',
    )
    .replace(/\bsk_live_[0-9A-Za-z]{16,}\b/g, '[REDACTED_STRIPE_KEY]')
    .replace(/\bsk_test_[0-9A-Za-z]{16,}\b/g, '[REDACTED_STRIPE_KEY]')
    .replace(/\bAKIA[0-9A-Z]{16}\b/g, '[REDACTED_AWS_KEY]')
    .replace(/\bghp_[0-9A-Za-z]{36}\b/g, '[REDACTED_GITHUB_TOKEN]')
    .replace(/\bxox[baprs]-[0-9A-Za-z-]{10,}\b/g, '[REDACTED_SLACK_TOKEN]')
    .replace(/eyJ[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]*/g, '[REDACTED_JWT]');
}

function maskRawText(value: string): string {
  return maskScriptPreview(value);
}

function isUsableScript(response: FetchResponse): boolean {
  return (
    response.error === undefined &&
    response.statusCode >= 200 &&
    response.statusCode < 300 &&
    !response.skippedBinary &&
    response.body !== ''
  );
}
