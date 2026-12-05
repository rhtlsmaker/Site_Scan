import { existsSync, mkdtempSync, readFileSync, rmSync, unlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import { createCli } from '../../src/app/cli.js';
import { ScanRunner } from '../../src/app/runner.js';
import { createScanStore } from '../../src/storage/index.js';
import { DEFAULT_CRAWL_LIMITS, DEFAULT_RECON_CONFIG } from '../../src/types/index.js';
import type { CrawlLimits, ReconConfig, ScanConfig } from '../../src/types/index.js';
import { startTestServer, type TestServerHandle } from '../fixtures/test-server.js';

const RAW_TEST_SECRET = ['sk', 'live', '9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c'].join('_');
const temporaryDirectories: string[] = [];
let server: TestServerHandle;

beforeAll(async () => {
  server = await startTestServer();
});

afterAll(async () => {
  await server.close();
});

afterEach(() => {
  server.setMutationMode(false);
  for (const directory of temporaryDirectories.splice(0)) {
    rmSync(directory, { recursive: true, force: true });
  }
});

function temporaryDirectory(): string {
  const directory = mkdtempSync(join(tmpdir(), 'site-scan-integration-'));
  temporaryDirectories.push(directory);
  return directory;
}

function makeConfig(
  targetUrl: string,
  dbPath: string,
  limits: Partial<CrawlLimits> = {},
  recon: Partial<ReconConfig> = {},
): ScanConfig {
  return {
    targetUrl,
    allowPrivateHosts: true,
    userAgent: 'site-scan-integration-test',
    limits: {
      ...DEFAULT_CRAWL_LIMITS,
      concurrency: 4,
      rateLimitMs: 0,
      timeoutMs: 800,
      maxBodyBytes: 512 * 1024,
      maxQueryVariantsPerPath: 3,
      ...limits,
    },
    recon: { ...DEFAULT_RECON_CONFIG, ...recon },
    output: { dbPath, formats: [] },
  };
}

function singlePageConfig(targetUrl: string, dbPath: string, limits: Partial<CrawlLimits> = {}): ScanConfig {
  return makeConfig(targetUrl, dbPath, { maxDepth: 0, ...limits }, {
    respectRobotsTxt: false,
    useSitemap: false,
    probeStandardPaths: false,
  });
}

function pathOf(url: string): string {
  return new URL(url).pathname;
}

describe('full-stack integration', () => {
  it('crawls concurrently and audits redirects, traps, binary content, JavaScript, and content', async () => {
    const directory = temporaryDirectory();
    const runner = new ScanRunner();
    const appJsRequestsBefore = server.getRequestLog().filter((path) => path === '/static/app.js').length;
    const startedAt = Date.now();

    const { result } = await runner.runScan(makeConfig(`${server.baseUrl}/`, join(directory, 'full.db')));

    expect(Date.now() - startedAt).toBeLessThan(15_000);
    expect(result.session.status).toBe('completed');
    const paths = result.pages.map((page) => pathOf(page.normalizedUrl));
    expect(paths).toEqual(expect.arrayContaining(['/', '/about', '/blog', '/blog/post-1', '/sitemap-only']));
    expect(paths).not.toContain('/secret-disallowed');
    expect(paths.filter((path) => path === '/trap')).toHaveLength(3);

    const redirect = result.pages.find((page) => pathOf(page.normalizedUrl) === '/old-page');
    expect(redirect?.finalUrl).toBe(`${server.baseUrl}/about`);
    expect(redirect?.redirectChain.map((hop) => hop.statusCode)).toEqual([301, 302]);
    expect(result.pages.find((page) => pathOf(page.normalizedUrl) === '/loop-a')?.errorCode).toBe('REDIRECT_LOOP');
    expect(result.pages.find((page) => pathOf(page.normalizedUrl) === '/large.bin')?.skippedBinary).toBe(true);

    expect(result.endpoints.map((endpoint) => endpoint.endpoint)).toEqual(expect.arrayContaining([
      '/api/v1/users',
      '/api/v2/orders?limit=20',
      '/api/v1/articles',
    ]));
    const secrets = result.pages.flatMap((page) => page.jsResults.flatMap((analysis) => analysis.secretCandidates));
    expect(secrets.length).toBeGreaterThan(0);
    expect(secrets.every((secret) => secret.redactedMatch.includes('***REDACTED***'))).toBe(true);
    expect(JSON.stringify(result)).not.toContain(RAW_TEST_SECRET);
    expect(server.getRequestLog().filter((path) => path === '/static/app.js')).toHaveLength(appJsRequestsBefore + 1);
  });

  it('isolates oversized-body and timeout failures in page records', async () => {
    const directory = temporaryDirectory();
    const runner = new ScanRunner();

    const huge = await runner.runScan(singlePageConfig(
      `${server.baseUrl}/huge-html`,
      join(directory, 'huge.db'),
      { maxBodyBytes: 64 * 1024 },
    ));
    expect(huge.result.pages).toHaveLength(1);
    expect(huge.result.pages[0]).toMatchObject({ errorCode: 'BODY_TOO_LARGE', statusCode: 200 });

    const slow = await runner.runScan(singlePageConfig(
      `${server.baseUrl}/slow`,
      join(directory, 'slow.db'),
      { timeoutMs: 150 },
    ));
    expect(slow.result.pages).toHaveLength(1);
    expect(slow.result.pages[0]?.errorCode).toBe('TIMEOUT');
    expect(slow.result.session.status).toBe('completed');
  });

  it('marks a scan failed and rejects when page persistence fails', async () => {
    const directory = temporaryDirectory();
    const dbPath = join(directory, 'save-page-failure.db');
    const runner = new ScanRunner({
      createScanStore: (path) => {
        const store = createScanStore(path);
        store.savePage = () => {
          throw new Error('Injected savePage failure');
        };
        return store;
      },
    });

    await expect(runner.runScan(singlePageConfig(`${server.baseUrl}/`, dbPath)))
      .rejects.toThrow('Injected savePage failure');

    const store = createScanStore(dbPath);
    store.init();
    try {
      expect(store.listSessions()).toHaveLength(1);
      expect(store.listSessions()[0]?.status).toBe('failed');
    } finally {
      store.close();
    }
  });

  it('does not create cwd/reports when CLI crawl omits --report-dir', async () => {
    const directory = temporaryDirectory();
    const previousCwd = process.cwd();
    try {
      process.chdir(directory);
      await createCli().parseAsync([
        'node',
        'site-scan',
        'crawl',
        server.baseUrl,
        '--allow-private',
        '--db',
        join(directory, 'cli.db'),
        '--max-depth',
        '0',
        '--no-robots',
        '--no-sitemap',
        '--no-js',
        '--no-content',
      ]);
      expect(existsSync(join(directory, 'reports'))).toBe(false);
    } finally {
      process.chdir(previousCwd);
    }
  });

  it('does not use a saved report directory when CLI resume omits --report-dir', async () => {
    const directory = temporaryDirectory();
    const dbPath = join(directory, 'resume-no-report-dir.db');
    const savedReportDir = join(directory, 'saved-reports');
    const scanConfig = singlePageConfig(`${server.baseUrl}/`, dbPath);
    scanConfig.output.reportDir = savedReportDir;
    scanConfig.output.formats = ['json'];

    const store = createScanStore(dbPath);
    store.init();
    store.createSession({
      scanId: 'resume-with-saved-report-dir',
      targetUrl: scanConfig.targetUrl,
      status: 'paused',
      startedAt: new Date().toISOString(),
      configJson: JSON.stringify(scanConfig),
      pagesCrawled: 0,
      errorCount: 0,
    });
    store.saveCheckpoint('resume-with-saved-report-dir', {
      visited: [],
      queue: [{ url: scanConfig.targetUrl, normalizedUrl: scanConfig.targetUrl, depth: 0 }],
    });
    store.close();

    const previousCwd = process.cwd();
    try {
      process.chdir(directory);
      await createCli().parseAsync([
        'node',
        'site-scan',
        'resume',
        'resume-with-saved-report-dir',
        '--db',
        dbPath,
      ]);
      expect(existsSync(savedReportDir)).toBe(false);
      expect(existsSync(join(directory, 'reports'))).toBe(false);
    } finally {
      process.chdir(previousCwd);
    }
  });

  it('persists an exact capped checkpoint and resumes without duplicate page records', async () => {
    const directory = temporaryDirectory();
    const dbPath = join(directory, 'resume.db');
    const runner = new ScanRunner();

    const first = await runner.runScan(makeConfig(`${server.baseUrl}/`, dbPath, { maxPages: 3, concurrency: 2 }));
    expect(first.result.session.status).toBe('paused');
    expect(first.result.pages).toHaveLength(3);

    const store = createScanStore(dbPath);
    store.init();
    const checkpoint = store.loadCheckpoint(first.result.session.scanId);
    store.close();
    expect(checkpoint?.visited).toHaveLength(3);
    expect(checkpoint?.queue.length).toBeGreaterThan(0);
    expect(new Set(checkpoint?.visited).size).toBe(3);

    const resumed = await runner.resumeScan(first.result.session.scanId, dbPath, {
      limits: { maxPages: 100 },
      output: { formats: [] },
    });
    expect(resumed.result.session.status).toBe('completed');
    expect(resumed.result.pages.length).toBeGreaterThan(first.result.pages.length);
    const normalizedUrls = resumed.result.pages.map((page) => page.normalizedUrl);
    expect(new Set(normalizedUrls).size).toBe(normalizedUrls.length);

    const verificationStore = createScanStore(dbPath);
    verificationStore.init();
    expect(verificationStore.loadCheckpoint(first.result.session.scanId)?.queue).toEqual([]);
    verificationStore.close();
    unlinkSync(dbPath);
    expect(existsSync(dbPath)).toBe(false);
    expect(existsSync(`${dbPath}-wal`)).toBe(false);
    expect(existsSync(`${dbPath}-shm`)).toBe(false);
  });

  it('diffs added and content-modified pages from two persisted scans', async () => {
    const directory = temporaryDirectory();
    const dbPath = join(directory, 'diff.db');
    const runner = new ScanRunner();
    const config = makeConfig(`${server.baseUrl}/`, dbPath);

    const baseline = await runner.runScan(config);
    server.setMutationMode(true);
    const mutated = await runner.runScan(config);
    const diff = runner.diffScans(baseline.result.session.scanId, mutated.result.session.scanId, dbPath);

    expect(diff.addedPages.map((page) => pathOf(page.normalizedUrl))).toContain('/new-mutated-page');
    expect(diff.modifiedPages.map((page) => pathOf(page.normalizedUrl))).toContain('/about');
    const aboutChange = diff.modifiedPages.find((page) => pathOf(page.normalizedUrl) === '/about');
    expect(aboutChange?.oldContentHash).toBeDefined();
    expect(aboutChange?.newContentHash).toBeDefined();
    expect(aboutChange?.oldContentHash).not.toBe(aboutChange?.newContentHash);
  });

  it('exports an offline HTML report with persisted hostile text escaped', async () => {
    const directory = temporaryDirectory();
    const dbPath = join(directory, 'report.db');
    const runner = new ScanRunner();
    const { result } = await runner.runScan(makeConfig(`${server.baseUrl}/`, dbPath));
    const xss = `"><script>alert('integration-xss')</script>`;

    const store = createScanStore(dbPath);
    store.init();
    const home = store.getPages(result.session.scanId).find((page) => pathOf(page.normalizedUrl) === '/');
    if (!home?.meta) {
      store.close();
      throw new Error('The full-stack scan did not persist home-page metadata');
    }
    store.savePage(result.session.scanId, {
      ...home,
      meta: { ...home.meta, title: xss },
      findings: [...home.findings, {
        id: 'integration-xss',
        category: 'meta',
        severity: 'info',
        title: xss,
        description: xss,
        evidence: xss,
        url: home.finalUrl,
      }],
    });
    store.close();

    const artifacts = await runner.exportReport(result.session.scanId, dbPath, {
      reportDir: join(directory, 'reports'),
      formats: ['html'],
    });
    if (!artifacts.htmlPath) {
      throw new Error('The reporter did not return an HTML artifact path');
    }
    const html = readFileSync(artifacts.htmlPath, 'utf8');
    expect(html).toContain('&lt;script&gt;');
    expect(html).not.toContain(xss);
    expect(html).not.toContain(RAW_TEST_SECRET);
    expect(html).not.toMatch(/(?:src|href)=["']https?:\/\/(?:cdn|unpkg|cdnjs|fonts\.googleapis)/i);
  });
});
