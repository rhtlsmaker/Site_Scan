import { assertSeedHostAllowed, parseSeedUrl } from '../app/host-guard.js';
import { createScanRunner, type ScanRunner, type ScanRunnerCallbacks } from '../app/runner.js';
import { createScanStore } from '../storage/index.js';
import type {
  ActiveJobInfo, ResumeScanRequest, ScanDetailResponse, ScanListResponse, ScanProgressEvent, ScanResult,
  ScanStatus, StartScanRequest,
} from '../types/index.js';
import { renderHtmlReport, renderJsonReport, renderMarkdownReport, renderSarifReport, renderCsvFindings } from '../reporter/index.js';
import type { CrawlLimits, OutputConfig, ScanConfig } from '../types/index.js';
import { DEFAULT_CRAWL_LIMITS, DEFAULT_RECON_CONFIG } from '../types/index.js';

export class JobError extends Error {
  constructor(public readonly code: 'NOT_FOUND' | 'CONFLICT' | 'BAD_REQUEST', message: string) {
    super(message);
  }
}

interface Job {
  controller: AbortController;
  info: ActiveJobInfo;
  events: ScanProgressEvent[];
  listeners: Set<(event: ScanProgressEvent) => void>;
  promise: Promise<unknown>;
}

export class ScanJobManager {
  private readonly jobs = new Map<string, Job>();
  private readonly completed = new Map<string, ScanProgressEvent[]>();
  private readonly runner: ScanRunner;
  private closing = false;
  private pendingSequence = 0;

  constructor(private readonly dbPath: string, runner = createScanRunner()) {
    this.runner = runner;
  }

  async startScan(request: StartScanRequest): Promise<ActiveJobInfo> {
    try {
      const target = parseSeedUrl(request.targetUrl);
      await assertSeedHostAllowed(target, request.allowPrivateHosts ?? false);
    } catch (error) {
      throw new JobError('BAD_REQUEST', error instanceof Error ? error.message : String(error));
    }
    const config: ScanConfig = {
      targetUrl: request.targetUrl,
      allowedHosts: request.allowedHosts,
      allowPrivateHosts: request.allowPrivateHosts ?? false,
      userAgent: request.userAgent ?? 'site-scan/0.1.0',
      headers: request.headers,
      limits: { ...DEFAULT_CRAWL_LIMITS, ...request.limits },
      recon: { ...DEFAULT_RECON_CONFIG, ...request.recon },
      output: { dbPath: this.dbPath, formats: ['json'], archiveDir: request.archiveDir },
    };
    const controller = new AbortController();
    const events: ScanProgressEvent[] = [];
    const listeners = new Set<(event: ScanProgressEvent) => void>();
    const pendingKey = `pending-${++this.pendingSequence}`;
    let scanId = '';
    let resolveCreated: (id: string) => void = () => undefined;
    const created = new Promise<string>((resolve) => { resolveCreated = resolve; });
    const callbacks: ScanRunnerCallbacks = {
      onScanCreated: (id) => {
        scanId = id;
        const pending = this.jobs.get(pendingKey);
        if (pending) {
          this.jobs.delete(pendingKey);
          pending.info.scanId = id;
          this.jobs.set(id, pending);
        }
        resolveCreated(id);
      },
      onProgress: (event) => this.publish(scanId, event, pendingKey),
    };
    const info: ActiveJobInfo = {
      scanId: pendingKey,
      status: 'running',
      targetUrl: request.targetUrl,
      startedAt: new Date().toISOString(),
      pagesCrawled: 0,
      errorCount: 0,
      maxPages: config.limits.maxPages,
      active: true,
    };
    const job: Job = { controller, info, events, listeners, promise: Promise.resolve() };
    this.jobs.set(pendingKey, job);
    job.promise = this.runner.runScan(config, controller.signal, callbacks).then(({ result }) => {
      this.finish(scanId, result.session.status, result, undefined, pendingKey);
    }).catch((error: unknown) => {
      this.finish(scanId, 'failed', undefined, error instanceof Error ? error.message : String(error), pendingKey);
    });
    await created;
    return info;
  }

  async resumeScan(scanId: string, request: ResumeScanRequest): Promise<ActiveJobInfo> {
    if (this.jobs.has(scanId)) throw new JobError('CONFLICT', `Scan ${scanId} is already running`);
    const store = createScanStore(this.dbPath);
    try {
      store.init();
      const session = store.getSession(scanId);
      if (!session) throw new JobError('NOT_FOUND', `Scan ${scanId} was not found`);
      const controller = new AbortController();
      const events: ScanProgressEvent[] = [];
      const listeners = new Set<(event: ScanProgressEvent) => void>();
      const info: ActiveJobInfo = {
        scanId, status: 'running', targetUrl: session.targetUrl, startedAt: new Date().toISOString(),
        pagesCrawled: session.pagesCrawled, errorCount: session.errorCount,
        maxPages: request.maxPages ?? DEFAULT_CRAWL_LIMITS.maxPages, active: true,
      };
      const job: Job = { controller, info, events, listeners, promise: Promise.resolve() };
      const limits: Partial<CrawlLimits> = {};
      if (request.maxPages !== undefined) limits.maxPages = request.maxPages;
      if (request.maxDepth !== undefined) limits.maxDepth = request.maxDepth;
      const output: Partial<OutputConfig> = { dbPath: this.dbPath, formats: ['json'] };
      if (request.archiveDir !== undefined) output.archiveDir = request.archiveDir;
      const overrides: { limits?: Partial<CrawlLimits>; output?: Partial<OutputConfig> } = { limits, output };
      job.promise = this.runner.resumeScan(scanId, this.dbPath, {
        ...overrides,
      }, controller.signal, { onProgress: (event) => this.publish(scanId, event) })
        .then(({ result }) => this.finish(scanId, result.session.status, result))
        .catch((error: unknown) => this.finish(scanId, 'failed', undefined, error instanceof Error ? error.message : String(error)));
      this.jobs.set(scanId, job);
      return info;
    } finally {
      store.close();
    }
  }

  cancelScan(scanId: string): ActiveJobInfo {
    const job = this.jobs.get(scanId);
    if (!job) throw new JobError('NOT_FOUND', `Scan ${scanId} is not active`);
    job.controller.abort();
    return { ...job.info, status: 'paused' };
  }

  subscribe(scanId: string, listener: (event: ScanProgressEvent) => void): () => void {
    const buffered = this.getBufferedEvents(scanId);
    for (const event of buffered) listener(event);
    const job = this.jobs.get(scanId);
    if (!job) return () => undefined;
    job.listeners.add(listener);
    return () => job.listeners.delete(listener);
  }

  getBufferedEvents(scanId: string): ScanProgressEvent[] {
    return [...(this.jobs.get(scanId)?.events ?? this.completed.get(scanId) ?? [])];
  }

  listScans(): ScanListResponse {
    const store = createScanStore(this.dbPath);
    try {
      store.init();
      return { scans: store.listSessions().map((session) => ({ ...session, active: this.jobs.has(session.scanId) })) };
    } finally {
      store.close();
    }
  }

  getScanDetail(scanId: string): ScanDetailResponse | undefined {
    const store = createScanStore(this.dbPath);
    try {
      store.init();
      if (!store.getSession(scanId)) return undefined;
      const result = store.buildScanResult(scanId);
      return { result, active: this.jobs.has(scanId) };
    } finally {
      store.close();
    }
  }

  renderReport(scanId: string, format: 'json' | 'md' | 'html' | 'sarif' | 'csv'): string | undefined {
    const detail = this.getScanDetail(scanId);
    if (!detail) return undefined;
    if (format === 'json') return renderJsonReport(detail.result);
    if (format === 'md') return renderMarkdownReport(detail.result);
    if (format === 'sarif') return renderSarifReport(detail.result);
    if (format === 'csv') return renderCsvFindings(detail.result);
    return renderHtmlReport(detail.result);
  }

  async close(): Promise<void> {
    this.closing = true;
    for (const job of this.jobs.values()) job.controller.abort();
    await Promise.all([...this.jobs.values()].map((job) => job.promise));
    this.jobs.clear();
  }

  private publish(scanId: string, event: ScanProgressEvent, pendingKey?: string): void {
    const job = this.jobs.get(scanId) ?? (pendingKey ? this.jobs.get(pendingKey) : undefined);
    if (!job) return;
    job.events.push(event);
    if (event.type === 'page') {
      job.info.pagesCrawled = event.pagesCrawled;
      job.info.errorCount = event.errorCount;
    }
    for (const listener of job.listeners) listener(event);
  }

  private finish(scanId: string, status: ScanStatus, result?: ScanResult, message?: string, pendingKey?: string): void {
    const job = this.jobs.get(scanId) ?? (pendingKey ? this.jobs.get(pendingKey) : undefined);
    if (!job) return;
    job.info.status = status;
    job.info.active = false;
    if (result) {
      job.info.pagesCrawled = result.session.pagesCrawled;
      job.info.errorCount = result.session.errorCount;
    }
    if (message) {
      const event: ScanProgressEvent = {
        type: 'failed', scanId, timestamp: new Date().toISOString(),
        pagesCrawled: job.info.pagesCrawled, errorCount: job.info.errorCount, message,
      };
      this.publish(scanId, event, pendingKey);
    }
    if (!job.events.some((event) => event.type === 'completed' || event.type === 'paused' || event.type === 'failed')) {
      const terminalType: ScanProgressEvent['type'] = status === 'completed' ? 'completed' : status === 'paused' ? 'paused' : 'failed';
      this.publish(scanId, {
        type: terminalType,
        scanId,
        timestamp: new Date().toISOString(),
        pagesCrawled: job.info.pagesCrawled,
        errorCount: job.info.errorCount,
        ...(status === 'failed' && message ? { message } : {}),
      }, pendingKey);
    }
    this.completed.set(scanId, [...job.events]);
    this.jobs.delete(scanId);
    if (pendingKey) this.jobs.delete(pendingKey);
    if (this.closing) job.listeners.clear();
  }
}
