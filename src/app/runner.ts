import { randomBytes } from 'node:crypto';
import { createContentExtractor, createJsAnalyzer, createPageAnalyzer } from '../analyzers/index.js';
import { createCrawler } from '../crawler/index.js';
import { createReporter } from '../reporter/index.js';
import { createScanStore } from '../storage/index.js';
import type {
  CrawlCheckpoint,
  CrawlLimits,
  ICrawler,
  IContentExtractor,
  IJsAnalyzer,
  IPageAnalyzer,
  IReporter,
  IScanRunner,
  IScanStore,
  OutputConfig,
  ReportArtifacts,
  ScanConfig,
  ScanDiff,
  ScanResult,
  ScanProgressEvent,
} from '../types/index.js';
import { assertSeedHostAllowed, parseSeedUrl } from './host-guard.js';
import { PageProcessor } from './page-processor.js';

export interface ScanRunnerDependencies {
  createCrawler: () => ICrawler;
  createPageAnalyzer: () => IPageAnalyzer;
  createJsAnalyzer: () => IJsAnalyzer;
  createContentExtractor: () => IContentExtractor;
  createScanStore: (dbPath: string) => IScanStore;
  createReporter: () => IReporter;
}

export interface ScanOverrides {
  limits?: Partial<CrawlLimits>;
  output?: Partial<OutputConfig>;
}

export interface ScanRunnerCallbacks {
  onScanCreated?: (scanId: string) => void;
  onProgress?: (event: ScanProgressEvent) => void;
}

const defaultDependencies: ScanRunnerDependencies = {
  createCrawler,
  createPageAnalyzer,
  createJsAnalyzer,
  createContentExtractor,
  createScanStore,
  createReporter,
};

async function validateTarget(config: ScanConfig): Promise<URL> {
  const target = parseSeedUrl(config.targetUrl);
  await assertSeedHostAllowed(target, config.allowPrivateHosts);
  return target;
}

export class ScanRunner implements IScanRunner {
  private readonly dependencies: ScanRunnerDependencies;

  constructor(dependencies: Partial<ScanRunnerDependencies> = {}) {
    this.dependencies = { ...defaultDependencies, ...dependencies };
  }

  async runScan(
    config: ScanConfig,
    signal?: AbortSignal,
    callbacks: ScanRunnerCallbacks = {},
  ): Promise<{ result: ScanResult; artifacts: ReportArtifacts }> {
    await validateTarget(config);
    let store: IScanStore | undefined;
    let crawler: ICrawler | undefined;
    const scanId = `scan-${Date.now()}-${randomBytes(3).toString('hex')}`;
    const startedAt = new Date().toISOString();
    try {
      store = this.dependencies.createScanStore(config.output.dbPath);
      store.init();
      store.createSession({
        scanId,
        targetUrl: config.targetUrl,
        status: 'running',
        startedAt,
        configJson: JSON.stringify(config),
        pagesCrawled: 0,
        errorCount: 0,
      });
      callbacks.onScanCreated?.(scanId);
      callbacks.onProgress?.({
        type: 'started',
        scanId,
        timestamp: startedAt,
        pagesCrawled: 0,
        errorCount: 0,
        maxPages: config.limits.maxPages,
      });
      crawler = this.dependencies.createCrawler();
      const result = await this.executeCrawl(scanId, config, store, crawler, undefined, signal, callbacks);
      const artifacts = await this.dependencies.createReporter().generateReports(result, config.output);
      callbacks.onProgress?.({
        type: result.session.status === 'paused' ? 'paused' : 'completed',
        scanId,
        timestamp: new Date().toISOString(),
        pagesCrawled: result.summary.totalPages,
        errorCount: result.session.errorCount,
        maxPages: config.limits.maxPages,
      });
      return { result, artifacts };
    } catch (error) {
      callbacks.onProgress?.({
        type: 'failed',
        scanId,
        timestamp: new Date().toISOString(),
        pagesCrawled: 0,
        errorCount: 1,
        message: error instanceof Error ? error.message : String(error),
      });
      throw error;
    } finally {
      try {
        await crawler?.close?.();
      } finally {
        store?.close();
      }
    }
  }

  async resumeScan(
    scanId: string,
    dbPath: string,
    overrides: ScanOverrides = {},
    signal?: AbortSignal,
    callbacks: Pick<ScanRunnerCallbacks, 'onProgress'> = {},
  ): Promise<{ result: ScanResult; artifacts: ReportArtifacts }> {
    let store: IScanStore | undefined;
    let crawler: ICrawler | undefined;
    try {
      store = this.dependencies.createScanStore(dbPath);
      store.init();
      const session = store.getSession(scanId);
      if (!session) throw new Error(`Scan not found: ${scanId}`);
      const savedConfig = JSON.parse(session.configJson) as ScanConfig;
      const config: ScanConfig = {
        ...savedConfig,
        limits: { ...savedConfig.limits, ...overrides.limits },
        output: { ...savedConfig.output, ...overrides.output, dbPath },
      };
      await validateTarget(config);
      const existingPages = store.getPages(scanId);
      const checkpoint = store.loadCheckpoint(scanId) ?? {
        visited: existingPages.map((page) => page.normalizedUrl),
        queue: [],
      };
      store.updateSessionStatus(scanId, 'running', existingPages.length, session.errorCount);
      crawler = this.dependencies.createCrawler();
      callbacks.onProgress?.({
        type: 'started',
        scanId,
        timestamp: new Date().toISOString(),
        pagesCrawled: existingPages.length,
        errorCount: session.errorCount,
        maxPages: config.limits.maxPages,
      });
      const result = await this.executeCrawl(scanId, config, store, crawler, checkpoint, signal, callbacks);
      const artifacts = await this.dependencies.createReporter().generateReports(result, config.output);
      callbacks.onProgress?.({
        type: result.session.status === 'paused' ? 'paused' : 'completed',
        scanId,
        timestamp: new Date().toISOString(),
        pagesCrawled: result.summary.totalPages,
        errorCount: result.session.errorCount,
        maxPages: config.limits.maxPages,
      });
      return { result, artifacts };
    } catch (error) {
      callbacks.onProgress?.({
        type: 'failed',
        scanId,
        timestamp: new Date().toISOString(),
        pagesCrawled: 0,
        errorCount: 1,
        message: error instanceof Error ? error.message : String(error),
      });
      throw error;
    } finally {
      try {
        await crawler?.close?.();
      } finally {
        store?.close();
      }
    }
  }

  diffScans(baseScanId: string, targetScanId: string, dbPath: string): ScanDiff {
    const store = this.dependencies.createScanStore(dbPath);
    try {
      store.init();
      return store.diffScans(baseScanId, targetScanId);
    } finally {
      store.close();
    }
  }

  async exportReport(
    scanId: string,
    dbPath: string,
    options: { reportDir: string; formats: Array<'json' | 'md' | 'html' | 'sarif' | 'csv'>; archiveDir?: string },
  ): Promise<ReportArtifacts> {
    const store = this.dependencies.createScanStore(dbPath);
    try {
      store.init();
      const result = store.buildScanResult(scanId);
      return await this.dependencies.createReporter().generateReports(result, options);
    } finally {
      store.close();
    }
  }

  private async executeCrawl(
    scanId: string,
    config: ScanConfig,
    store: IScanStore,
    crawler: ICrawler,
    checkpoint: CrawlCheckpoint | undefined,
    signal?: AbortSignal,
    callbacks: Pick<ScanRunnerCallbacks, 'onProgress'> = {},
  ): Promise<ScanResult> {
    const processor = new PageProcessor(
      config,
      crawler.fetcher,
      this.dependencies.createPageAnalyzer(),
      this.dependencies.createJsAnalyzer(),
      this.dependencies.createContentExtractor(),
      signal,
    );

    try {
      const crawlResult = await crawler.crawl(config, {
        onResponse: async (item, response) => {
          const { page, internalLinks } = await processor.process(item, response);
          store.savePage(scanId, page);
          const pages = store.getPages(scanId);
          callbacks.onProgress?.({
            type: 'page',
            scanId,
            timestamp: new Date().toISOString(),
            pagesCrawled: pages.length,
            errorCount: pages.filter((entry) => entry.statusCode >= 400 || Boolean(entry.error || entry.errorCode)).length,
            maxPages: config.limits.maxPages,
            url: page.url,
            statusCode: page.statusCode,
            durationMs: page.durationMs,
            findingsCount: page.findings.length,
          });
          return internalLinks;
        },
        onCheckpoint: async (state) => {
          store.saveCheckpoint(scanId, state);
          callbacks.onProgress?.({
            type: 'checkpoint',
            scanId,
            timestamp: new Date().toISOString(),
            pagesCrawled: state.visited.length,
            errorCount: 0,
            maxPages: config.limits.maxPages,
          });
        },
      }, checkpoint, signal);

      const pages = store.getPages(scanId);
      const errorCount = pages.filter((page) => page.statusCode >= 400 || Boolean(page.error || page.errorCode)).length;
      const status = crawlResult.aborted || crawlResult.remainingQueue.length > 0 ? 'paused' : 'completed';
      store.updateSessionStatus(scanId, status, pages.length, errorCount, new Date().toISOString());
      return store.buildScanResult(scanId);
    } catch (error) {
      const pages = store.getPages(scanId);
      const errorCount = pages.filter((page) => page.statusCode >= 400 || Boolean(page.error || page.errorCode)).length;
      store.updateSessionStatus(scanId, 'failed', pages.length, errorCount, new Date().toISOString());
      throw error;
    }
  }
}

export function createScanRunner(dependencies: Partial<ScanRunnerDependencies> = {}): ScanRunner {
  return new ScanRunner(dependencies);
}
