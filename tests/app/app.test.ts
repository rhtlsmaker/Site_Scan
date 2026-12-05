import { existsSync, mkdtempSync, readFileSync, rmSync, unlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { createCli, parseFormats } from '../../src/app/cli.js';
import { ScanRunner } from '../../src/app/runner.js';
import { createReporter } from '../../src/reporter/index.js';
import { createScanStore } from '../../src/storage/index.js';
import { DEFAULT_CRAWL_LIMITS, DEFAULT_RECON_CONFIG } from '../../src/types/index.js';
import type {
  CrawlCheckpoint,
  FetchResponse,
  ICrawler,
  IScanStore,
  PageRecord,
  ScanConfig,
  ScanResult,
  SecurityFinding,
} from '../../src/types/index.js';

const temporaryDirectories: string[] = [];
const openStores: IScanStore[] = [];

function temporaryDirectory(): string {
  const directory = mkdtempSync(join(tmpdir(), 'site-scan-app-'));
  temporaryDirectories.push(directory);
  return directory;
}

function trackStore(path: string): IScanStore {
  const store = createScanStore(path);
  openStores.push(store);
  store.init();
  return store;
}

function config(targetUrl = 'https://example.test/'): ScanConfig {
  return {
    targetUrl,
    allowPrivateHosts: true,
    userAgent: 'site-scan-test',
    limits: { ...DEFAULT_CRAWL_LIMITS },
    recon: { ...DEFAULT_RECON_CONFIG },
    output: { dbPath: ':memory:', formats: [] },
  };
}

function finding(id: string, url = 'https://example.test/'): SecurityFinding {
  return {
    id,
    category: 'security-header',
    severity: 'medium',
    title: `Finding ${id}`,
    description: 'Test finding',
    url,
  };
}

function page(url: string, overrides: Partial<PageRecord> = {}): PageRecord {
  return {
    url,
    normalizedUrl: url,
    finalUrl: url,
    depth: 0,
    statusCode: 200,
    contentType: 'text/html; charset=utf-8',
    durationMs: 12,
    bodyBytes: 100,
    fetchedAt: '2026-01-01T00:00:00.000Z',
    redirectChain: [],
    links: [],
    assets: [],
    cookieIssues: [],
    findings: [],
    jsResults: [],
    technologies: [],
    ...overrides,
  };
}

function result(scanId: string, pages: PageRecord[]): ScanResult {
  const findings = pages.flatMap((entry) => entry.findings);
  return {
    session: {
      scanId,
      targetUrl: 'https://example.test/',
      status: 'completed',
      startedAt: '2026-01-01T00:00:00.000Z',
      finishedAt: '2026-01-01T00:00:01.000Z',
      configJson: '{}',
      pagesCrawled: pages.length,
      errorCount: 0,
    },
    summary: {
      scanId,
      targetUrl: 'https://example.test/',
      status: 'completed',
      startedAt: '2026-01-01T00:00:00.000Z',
      finishedAt: '2026-01-01T00:00:01.000Z',
      totalPages: pages.length,
      okPages: pages.length,
      errorPages: 0,
      brokenLinksCount: 0,
      redirectPagesCount: 0,
      avgDurationMs: 12,
      findingsBySeverity: { critical: 0, high: 0, medium: findings.length, low: 0, info: 0 },
      uniqueEndpointsCount: 0,
      technologies: [],
    },
    pages,
    findings,
    brokenLinks: [],
    endpoints: [],
    technologies: [],
  };
}

function response(url: string, overrides: Partial<FetchResponse> = {}): FetchResponse {
  return {
    requestedUrl: url,
    finalUrl: url,
    statusCode: 200,
    ok: true,
    headers: { 'content-type': 'text/html' },
    setCookies: [],
    contentType: 'text/html; charset=utf-8',
    body: '<html><title>Test</title></html>',
    bodyBytes: 40,
    truncated: false,
    skippedBinary: false,
    redirectChain: [],
    durationMs: 8,
    fetchedAt: '2026-01-01T00:00:00.000Z',
    ...overrides,
  };
}

afterEach(() => {
  for (const store of openStores.splice(0)) store.close();
  for (const directory of temporaryDirectories.splice(0)) rmSync(directory, { recursive: true, force: true });
});

describe('SqliteScanStore', () => {
  it('persists pages and checkpoints, aggregates broken links, and computes diffs', () => {
    const directory = temporaryDirectory();
    const dbPath = join(directory, 'scan.db');
    const store = trackStore(dbPath);
    const base = config();
    store.createSession({
      scanId: 'base', targetUrl: base.targetUrl, status: 'running', startedAt: '2026-01-01T00:00:00.000Z',
      configJson: JSON.stringify(base), pagesCrawled: 0, errorCount: 0,
    });
    const home = page('https://example.test/', {
      links: [{ sourceUrl: 'https://example.test/', targetUrl: 'https://example.test/missing', text: 'missing', isInternal: true }],
      findings: [finding('resolved')],
      jsResults: [
        { sourceUrl: 'a.js', endpoints: [{ endpoint: '/api/users', sourceUrl: 'a.js', kind: 'api-path' }], secretCandidates: [] },
        { sourceUrl: 'b.js', endpoints: [{ endpoint: '/api/users', sourceUrl: 'b.js', kind: 'api-path' }], secretCandidates: [] },
      ],
      technologies: [{ name: 'Express', category: 'framework', evidence: 'header' }],
      content: { title: 'Home', text: 'home', markdown: '# Home', wordCount: 1, contentHash: 'a'.repeat(64) },
    });
    store.savePage('base', home);
    store.savePage('base', page('https://example.test/about', {
      content: { title: 'About', text: 'before', markdown: 'before', wordCount: 1, contentHash: 'b'.repeat(64) },
    }));
    store.savePage('base', page('https://example.test/missing', { statusCode: 404 }));
    const checkpoint: CrawlCheckpoint = { visited: ['https://example.test/'], queue: [{ url: 'https://example.test/next', normalizedUrl: 'https://example.test/next', depth: 1 }] };
    store.saveCheckpoint('base', checkpoint);
    store.updateSessionStatus('base', 'paused', 3, 1, '2026-01-01T00:01:00.000Z');

    store.createSession({
      scanId: 'target', targetUrl: base.targetUrl, status: 'completed', startedAt: '2026-01-02T00:00:00.000Z',
      finishedAt: '2026-01-02T00:01:00.000Z', configJson: JSON.stringify(base), pagesCrawled: 3, errorCount: 0,
    });
    store.savePage('target', { ...home, findings: [finding('new')] });
    store.savePage('target', page('https://example.test/about', {
      content: { title: 'About', text: 'after', markdown: 'after', wordCount: 1, contentHash: 'c'.repeat(64) },
    }));
    store.savePage('target', page('https://example.test/new'));

    expect(store.loadCheckpoint('base')).toEqual(checkpoint);
    expect(store.listSessions().map((session) => session.scanId)).toEqual(['target', 'base']);
    const baseResult = store.buildScanResult('base');
    expect(baseResult.brokenLinks).toHaveLength(1);
    expect(baseResult.brokenLinks[0]).toMatchObject({ broken: true, statusCode: 404 });
    expect(baseResult.endpoints).toHaveLength(1);
    expect(baseResult.summary.findingsBySeverity.medium).toBe(1);
    const diff = store.diffScans('base', 'target');
    expect(diff.addedPages.map((change) => change.normalizedUrl)).toEqual(['https://example.test/new']);
    expect(diff.removedPages.map((change) => change.normalizedUrl)).toEqual(['https://example.test/missing']);
    expect(diff.modifiedPages.map((change) => change.normalizedUrl)).toEqual(['https://example.test/about']);
    expect(diff.newFindings.map((entry) => entry.id)).toEqual(['new']);
    expect(diff.resolvedFindings.map((entry) => entry.id)).toEqual(['resolved']);
    expect(diff.unchangedPagesCount).toBe(1);
    expect(() => store.buildScanResult('absent')).toThrow('Scan not found: absent');

    store.close();
    store.close();
    const reopened = trackStore(dbPath);
    expect(reopened.getPages('base')).toHaveLength(3);
    reopened.close();
    unlinkSync(dbPath);
  });

  it('replaces duplicate pages on resume instead of duplicating records', () => {
    const store = trackStore(':memory:');
    store.createSession({ scanId: 's', targetUrl: 'https://example.test/', status: 'running', startedAt: '2026-01-01T00:00:00.000Z', configJson: '{}', pagesCrawled: 0, errorCount: 0 });
    store.savePage('s', page('https://example.test/', { statusCode: 500 }));
    store.savePage('s', page('https://example.test/', { statusCode: 200 }));
    expect(store.getPages('s')).toHaveLength(1);
    expect(store.getPages('s')[0]?.statusCode).toBe(200);
  });
});

describe('Reporter', () => {
  it('does not create report files when reportDir is omitted', async () => {
    const directory = temporaryDirectory();
    const previousCwd = process.cwd();
    try {
      process.chdir(directory);
      const artifacts = await createReporter().generateReports(
        result('without-report-dir', [page('https://example.test/')]),
        { formats: ['json', 'md', 'html'] },
      );

      expect(artifacts).toEqual({ archivedFiles: [] });
      expect(existsSync(join(directory, 'reports'))).toBe(false);
    } finally {
      process.chdir(previousCwd);
    }
  });

  it('writes parseable JSON, Markdown, escaped offline HTML, and safe archives', async () => {
    const directory = temporaryDirectory();
    const xss = `\"><script>alert('xss')</script>`;
    const scan = result('report-test', [page('https://example.test/?q=<danger>', {
      meta: { title: xss, description: 'description', h1: [], headingCounts: {} },
      findings: [{ ...finding('xss'), title: xss, evidence: xss }],
      content: { title: xss, text: 'Body', markdown: '# Body\n\nText', wordCount: 2, contentHash: 'd'.repeat(64) },
    })]);
    const reporter = createReporter();
    const artifacts = await reporter.generateReports(scan, {
      reportDir: join(directory, 'reports'), archiveDir: join(directory, 'archive'), formats: ['json', 'md', 'html'],
    });
    const json = readFileSync(artifacts.jsonPath!, 'utf8');
    const markdown = readFileSync(artifacts.markdownPath!, 'utf8');
    const html = readFileSync(artifacts.htmlPath!, 'utf8');
    expect(JSON.parse(json).session.scanId).toBe('report-test');
    expect(markdown).toContain('## Summary');
    expect(markdown).toContain('## Broken Links');
    expect(markdown).toContain('## JS Endpoints');
    expect(html).toContain('<html');
    expect(html).not.toContain(xss);
    expect(html).toContain('&lt;script&gt;');
    expect(html).not.toMatch(/https?:\/\/(cdn|unpkg|cdnjs|fonts\.googleapis)/i);
    expect(artifacts.archivedFiles).toHaveLength(1);
    const archive = readFileSync(artifacts.archivedFiles[0]!, 'utf8');
    expect(archive).toContain('contentHash:');
    expect(archive).toContain('# Body');
    expect(reporter.formatDiffMarkdown({
      baseScanId: 'a', targetScanId: 'b', generatedAt: 'now', addedPages: [], removedPages: [], modifiedPages: [],
      newFindings: [], resolvedFindings: [], unchangedPagesCount: 1,
    })).toContain('Unchanged pages');
  });
});

describe('ScanRunner', () => {
  it('runs analysis, external JavaScript, content, persistence, reporting, and cleanup', async () => {
    const directory = temporaryDirectory();
    const dbPath = join(directory, 'runner.db');
    const scanConfig = config();
    scanConfig.output.dbPath = dbPath;
    let closed = false;
    const externalFetch = vi.fn(async (request: { url: string }) => response(request.url, { contentType: 'text/javascript', body: 'fetch("/api/users")' }));
    const crawler: ICrawler = {
      fetcher: { name: 'fake', fetch: externalFetch },
      crawl: async (_config, callbacks) => {
        const item = { url: scanConfig.targetUrl, normalizedUrl: scanConfig.targetUrl, depth: 0 };
        await callbacks.onResponse(item, response(scanConfig.targetUrl));
        await callbacks.onCheckpoint?.({ visited: [item.normalizedUrl], queue: [] });
        return { fetchedCount: 1, skippedCount: 0, errorCount: 0, aborted: false, remainingQueue: [], visited: [item.normalizedUrl], robotsDisallowed: [], discoveredSitemaps: [] };
      },
      close: async () => { closed = true; },
    };
    const runner = new ScanRunner({
      createCrawler: () => crawler,
      createPageAnalyzer: () => ({
        analyze: () => ({
          meta: { title: 'Home', description: '', h1: [], headingCounts: {} },
          links: [{ sourceUrl: scanConfig.targetUrl, targetUrl: 'https://example.test/next', text: 'next', isInternal: true }],
          assets: [{ url: 'https://example.test/app.js', type: 'script', isInternal: true }],
          securityHeaders: { present: {}, missing: [] }, cookieIssues: [], findings: [], technologies: [], inlineScripts: ['fetch("/api/inline")'],
        }),
      }),
      createJsAnalyzer: () => ({
        analyze: ({ sourceUrl }) => ({ sourceUrl, endpoints: [{ endpoint: '/api/test', sourceUrl, kind: 'api-path' }], secretCandidates: [] }),
        toFindings: (analysis) => [{ ...finding(analysis.sourceUrl), category: 'js-endpoint' }],
      }),
      createContentExtractor: () => ({
        extract: () => ({ title: 'Home', text: 'text', markdown: '# Home', wordCount: 1, contentHash: 'e'.repeat(64) }),
      }),
    });
    const { result: scan } = await runner.runScan(scanConfig);
    expect(scan.summary.status).toBe('completed');
    expect(scan.pages).toHaveLength(1);
    expect(scan.pages[0]?.jsResults).toHaveLength(2);
    expect(scan.pages[0]?.content?.contentHash).toBe('e'.repeat(64));
    expect(externalFetch).toHaveBeenCalledTimes(1);
    expect(closed).toBe(true);
    const reopened = trackStore(dbPath);
    expect(reopened.loadCheckpoint(scan.session.scanId)?.queue).toEqual([]);
    reopened.close();
    unlinkSync(dbPath);
  });

  it('resumes from the persisted checkpoint and merges overrides', async () => {
    const directory = temporaryDirectory();
    const dbPath = join(directory, 'resume.db');
    const savedConfig = config();
    savedConfig.output.dbPath = dbPath;
    const store = trackStore(dbPath);
    store.createSession({ scanId: 'resume-me', targetUrl: savedConfig.targetUrl, status: 'paused', startedAt: '2026-01-01T00:00:00.000Z', configJson: JSON.stringify(savedConfig), pagesCrawled: 1, errorCount: 0 });
    store.savePage('resume-me', page('https://example.test/'));
    const next = { url: 'https://example.test/next', normalizedUrl: 'https://example.test/next', depth: 1 };
    store.saveCheckpoint('resume-me', { visited: ['https://example.test/'], queue: [next] });
    store.close();
    let receivedCheckpoint: CrawlCheckpoint | undefined;
    const crawler: ICrawler = {
      fetcher: { name: 'fake', fetch: vi.fn() },
      crawl: async (_config, callbacks, initialState) => {
        receivedCheckpoint = initialState;
        await callbacks.onResponse(next, response(next.url));
        return { fetchedCount: 1, skippedCount: 0, errorCount: 0, aborted: false, remainingQueue: [], visited: [next.normalizedUrl], robotsDisallowed: [], discoveredSitemaps: [] };
      },
    };
    const runner = new ScanRunner({
      createCrawler: () => crawler,
      createPageAnalyzer: () => ({ analyze: () => ({ links: [], assets: [], securityHeaders: { present: {}, missing: [] }, cookieIssues: [], findings: [], technologies: [], inlineScripts: [] }) }),
      createJsAnalyzer: () => ({ analyze: ({ sourceUrl }) => ({ sourceUrl, endpoints: [], secretCandidates: [] }), toFindings: () => [] }),
      createContentExtractor: () => ({ extract: () => ({ title: '', text: '', markdown: '', wordCount: 0, contentHash: 'f'.repeat(64) }) }),
    });
    const { result: resumed } = await runner.resumeScan('resume-me', dbPath, { limits: { maxPages: 10 } });
    expect(receivedCheckpoint?.queue).toEqual([next]);
    expect(resumed.pages).toHaveLength(2);
    expect(resumed.session.status).toBe('completed');
    unlinkSync(dbPath);
  });

  it('rejects invalid and private seed URLs before opening resources', async () => {
    const runner = new ScanRunner();
    await expect(runner.runScan(config('not-a-url'))).rejects.toThrow('Invalid target URL');
    const privateConfig = config('http://127.0.0.1:8080/');
    privateConfig.allowPrivateHosts = false;
    await expect(runner.runScan(privateConfig)).rejects.toThrow('Private or local target host is blocked');
    expect(() => runner.diffScans('missing-a', 'missing-b', join(temporaryDirectory(), 'missing.db'))).toThrow('Scan not found: missing-a');
  });
});

describe('CLI', () => {
  it('provides every command and validates report formats', () => {
    expect(parseFormats('json,md,html,json')).toEqual(['json', 'md', 'html']);
    expect(() => parseFormats('xml')).toThrow('Invalid report formats');
    expect(createCli().commands.map((command) => command.name())).toEqual(['crawl', 'resume', 'diff', 'report', 'list']);
  });
});
