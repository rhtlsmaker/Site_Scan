import { randomBytes } from 'node:crypto';
import { resolveActiveScanOptions, runActiveScan } from '../active/engine.js';
import { sanitizeEvidence } from '../active/evidence.js';
import type { ActiveScanResult } from '../active/types.js';
import { renderActiveHtml, renderActiveJson, renderActiveMarkdown } from '../app/attack-runner.js';
import type {
  AttackDetailResponse,
  AttackJobInfo,
  AttackJobStatus,
  AttackListResponse,
  AttackProgressEvent,
  AttackStartRequest,
} from '../types/ui.js';

export class AttackJobError extends Error {
  constructor(
    public readonly code: 'NOT_FOUND' | 'CONFLICT' | 'BAD_REQUEST',
    message: string,
  ) {
    super(message);
  }
}

interface AttackJob {
  controller: AbortController;
  info: AttackJobInfo;
  events: AttackProgressEvent[];
  listeners: Set<(event: AttackProgressEvent) => void>;
  result?: ActiveScanResult;
  error?: string;
  promise: Promise<void>;
}

const DEFAULT_RETAINED = 20;

/**
 * In-memory lifecycle manager for active (offensive) scans.
 * Active results are intentionally not written to the passive scan store: the two
 * engines have different result models and retention expectations.
 */
export class AttackJobManager {
  private readonly jobs = new Map<string, AttackJob>();
  private closing = false;

  constructor(private readonly maxRetained = DEFAULT_RETAINED) {}

  async startAttack(request: AttackStartRequest): Promise<AttackJobInfo> {
    let resolved;
    try {
      resolved = resolveActiveScanOptions({
        targetUrl: request.targetUrl,
        allowedHosts: request.allowedHosts,
        allowPrivateHosts: request.allowPrivateHosts ?? false,
        intensity: request.intensity,
        maxRequests: request.maxRequests,
        rateLimitMs: request.rateLimitMs,
        concurrency: request.concurrency,
        timeoutMs: request.timeoutMs,
        portScan: request.portScan ?? true,
        ports: request.ports,
        hiddenPages: request.hiddenPages ?? true,
        probes: request.probes,
        destructive: request.destructive ?? false,
      });
    } catch (error) {
      throw new AttackJobError('BAD_REQUEST', error instanceof Error ? error.message : String(error));
    }

    const attackId = `attack-${Date.now()}-${randomBytes(3).toString('hex')}`;
    const startedAt = new Date().toISOString();
    const controller = new AbortController();
    const events: AttackProgressEvent[] = [];
    const listeners = new Set<(event: AttackProgressEvent) => void>();
    const info: AttackJobInfo = {
      attackId,
      status: 'running',
      targetUrl: resolved.targetUrl,
      intensity: resolved.intensity,
      startedAt,
      requestsUsed: 0,
      maxRequests: resolved.maxRequests,
      findingsCount: 0,
      active: true,
    };
    const job: AttackJob = { controller, info, events, listeners, promise: Promise.resolve() };
    this.jobs.set(attackId, job);

    this.publish(job, {
      type: 'started',
      attackId,
      timestamp: startedAt,
      phase: 'discovery',
      currentProbe: 'surface-discovery',
      requestsUsed: 0,
      findingsCount: 0,
      maxRequests: resolved.maxRequests,
    });

    job.promise = runActiveScan({
      ...resolved,
      signal: controller.signal,
      onProgress: (progress) => {
        info.requestsUsed = progress.requestsUsed;
        info.findingsCount = progress.findingsCount;
        this.publish(job, {
          type: 'progress',
          attackId,
          timestamp: new Date().toISOString(),
          phase: progress.phase,
          currentProbe: progress.currentProbe,
          requestsUsed: progress.requestsUsed,
          findingsCount: progress.findingsCount,
          maxRequests: info.maxRequests,
        });
      },
    })
      .then((result) => this.finish(job, result))
      .catch((error: unknown) => this.fail(job, error));

    return { ...info };
  }

  cancelAttack(attackId: string): AttackJobInfo {
    const job = this.jobs.get(attackId);
    if (!job) throw new AttackJobError('NOT_FOUND', `Attack ${attackId} was not found`);
    if (job.info.active) job.controller.abort();
    return { ...job.info };
  }

  getAttack(attackId: string): AttackDetailResponse | undefined {
    const job = this.jobs.get(attackId);
    if (!job) return undefined;
    return {
      job: { ...job.info },
      ...(job.result !== undefined ? { result: job.result } : {}),
      ...(job.error !== undefined ? { error: job.error } : {}),
    };
  }

  listAttacks(): AttackListResponse {
    return {
      attacks: [...this.jobs.values()]
        .map((job) => ({ ...job.info }))
        .sort((a, b) => b.startedAt.localeCompare(a.startedAt)),
    };
  }

  subscribe(attackId: string, listener: (event: AttackProgressEvent) => void): () => void {
    const job = this.jobs.get(attackId);
    if (!job) return () => undefined;
    for (const event of job.events) listener(event);
    job.listeners.add(listener);
    return () => job.listeners.delete(listener);
  }

  getBufferedEvents(attackId: string): AttackProgressEvent[] {
    return [...(this.jobs.get(attackId)?.events ?? [])];
  }

  renderReport(attackId: string, format: 'json' | 'md' | 'html'): string | undefined {
    const result = this.jobs.get(attackId)?.result;
    if (!result) return undefined;
    if (format === 'json') return renderActiveJson(result);
    if (format === 'md') return renderActiveMarkdown(result);
    return renderActiveHtml(result);
  }

  async close(): Promise<void> {
    this.closing = true;
    for (const job of this.jobs.values()) job.controller.abort();
    await Promise.all([...this.jobs.values()].map((job) => job.promise));
    this.jobs.clear();
  }

  private publish(job: AttackJob, event: AttackProgressEvent): void {
    job.events.push(event);
    if (job.events.length > 500) job.events.splice(0, job.events.length - 500);
    for (const listener of job.listeners) listener(event);
  }

  private finish(job: AttackJob, result: ActiveScanResult, error?: string): void {
    job.result = result;
    const status: AttackJobStatus =
      job.controller.signal.aborted || result.status === 'aborted' ? 'cancelled' : 'completed';
    this.finishInfo(job, status, error);
    this.publish(job, {
      type: status === 'cancelled' ? 'cancelled' : 'completed',
      attackId: job.info.attackId,
      timestamp: new Date().toISOString(),
      phase: 'complete',
      currentProbe: 'complete',
      requestsUsed: result.requestsUsed,
      findingsCount: result.findings.length,
      maxRequests: job.info.maxRequests,
      ...(error !== undefined ? { message: error } : {}),
    });
    this.prune();
  }

  private fail(job: AttackJob, error: unknown): void {
    if (this.closing) return;
    const message = sanitizeEvidence(error instanceof Error ? error.message : String(error), 500);
    job.error = message;
    const cancelled = job.controller.signal.aborted;
    this.finishInfo(job, cancelled ? 'cancelled' : 'failed', message);
    this.publish(job, {
      type: cancelled ? 'cancelled' : 'failed',
      attackId: job.info.attackId,
      timestamp: new Date().toISOString(),
      requestsUsed: job.info.requestsUsed,
      findingsCount: job.info.findingsCount,
      maxRequests: job.info.maxRequests,
      message,
    });
    this.prune();
  }

  private finishInfo(job: AttackJob, status: AttackJobStatus, error?: string): void {
    job.info.status = status;
    job.info.active = false;
    job.info.finishedAt = new Date().toISOString();
    if (error !== undefined) job.info.error = error;
  }

  private prune(): void {
    if (this.jobs.size <= this.maxRetained) return;
    const completed = [...this.jobs.values()]
      .filter((job) => !job.info.active)
      .sort((a, b) => a.info.startedAt.localeCompare(b.info.startedAt));
    for (const job of completed) {
      if (this.jobs.size <= this.maxRetained) break;
      this.jobs.delete(job.info.attackId);
    }
  }
}
