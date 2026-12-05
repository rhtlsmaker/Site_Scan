import { createHash, randomUUID } from 'node:crypto';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import * as cheerio from 'cheerio';
import { createHttpFetcher } from '../crawler/index.js';
import type { FetchResponse } from '../types/config.js';
import { assertSeedHostAllowed, parseSeedUrl } from '../app/host-guard.js';
import { JobError } from './job-manager.js';
import { captureSiteScreenshot } from './monitor-screenshot.js';
import { MonitorStore } from './monitor-store.js';
import type {
  MonitorCheckRecord,
  MonitorEvent,
  MonitorListResponse,
  MonitorLogQuery,
  MonitorLogsResponse,
  MonitorStatusCounts,
  MonitorTarget,
  MonitorTargetInput,
  MonitorTargetSummary,
} from './monitor-types.js';

interface InFlightCheck {
  controller: AbortController;
  promise: Promise<MonitorCheckRecord>;
}

function envInteger(name: string, fallback: number, minimum: number): number {
  const parsed = Number(process.env[name]);
  return Number.isSafeInteger(parsed) && parsed >= minimum ? parsed : fallback;
}

// Headless screenshot capture is the most expensive part of monitoring. Default to a
// five-minute refresh with one browser at a time; operators can tune or disable it.
const SCREENSHOT_INTERVAL_MS = envInteger('SITE_SCAN_SCREENSHOT_INTERVAL_MS', 300_000, 30_000);
const SCREENSHOT_INITIAL_DELAY_MS = envInteger('SITE_SCAN_SCREENSHOT_INITIAL_DELAY_MS', 30_000, 5_000);
const SCREENSHOT_CONCURRENCY = envInteger('SITE_SCAN_SCREENSHOT_CONCURRENCY', 1, 1);
const MONITOR_CONCURRENCY = envInteger('SITE_SCAN_MONITOR_CONCURRENCY', 4, 1);
const SCREENSHOTS_DISABLED = process.env.SITE_SCAN_DISABLE_SCREENSHOTS === '1';

function emptyCounts(): MonitorStatusCounts {
  return { s2xx: 0, s3xx: 0, s4xx: 0, s5xx: 0, err: 0 };
}

function countStatus(counts: MonitorStatusCounts, check: MonitorCheckRecord): void {
  if (check.statusCode >= 200 && check.statusCode < 300) counts.s2xx += 1;
  else if (check.statusCode >= 300 && check.statusCode < 400) counts.s3xx += 1;
  else if (check.statusCode >= 400 && check.statusCode < 500) counts.s4xx += 1;
  else if (check.statusCode >= 500 && check.statusCode < 600) counts.s5xx += 1;
  else counts.err += 1;
}

function average(values: number[]): number {
  return values.length === 0 ? 0 : Math.round(values.reduce((sum, value) => sum + value, 0) / values.length);
}

function responseDetails(body: string, isHtml: boolean): {
  title?: string;
  h1?: string;
  previewText?: string;
} {
  if (!isHtml) return {};
  const $ = cheerio.load(body);
  $('script, style, noscript, svg').remove();
  const title = $('title').first().text().replace(/\s+/g, ' ').trim();
  const h1 = $('h1').first().text().replace(/\s+/g, ' ').trim();
  const previewText = $('body').text().replace(/\s+/g, ' ').trim().slice(0, 280);
  return {
    ...(title ? { title } : {}),
    ...(h1 ? { h1 } : {}),
    ...(previewText ? { previewText } : {}),
  };
}

function frameIsBlocked(response: FetchResponse): boolean {
  if (response.headers['x-frame-options'] !== undefined) return true;
  const policy = response.headers['content-security-policy']?.toLowerCase() ?? '';
  return /(?:^|;)\s*frame-ancestors(?:\s|;|$)/.test(policy);
}

function injectBaseHref(html: string, baseUrl: string): string {
  if (/<base\b/i.test(html)) return html;
  const safeHref = baseUrl
    .replace(/&/g, '&amp;')
    .replace(/"/g, '&quot;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
  const baseTag = `<base href="${safeHref}">`;
  if (/<head\b[^>]*>/i.test(html)) {
    return html.replace(/<head\b[^>]*>/i, (match) => `${match}${baseTag}`);
  }
  return `${baseTag}${html}`;
}

const MONITORS_FILE_HEADER = `// ============================================================================
// SiteScan Studio 모니터링 URL 설정 파일 (monitors.json)
// - 이 파일에 사이트를 미리 적어두고 SiteScan.bat을 실행하면 자동 등록됩니다.
// - 웹 화면에서 추가/삭제/주기 변경 시에도 이 파일에 자동 동기화됩니다.
// - // 한 줄 주석과 /* 블록 주석 */ 을 자유롭게 사용할 수 있습니다.
//
// [필드 설명]
//   name              (필수) 화면에 표시될 사이트 이름 (1~160자)
//   url               (필수) 점검할 대상 URL (http:// 또는 https:// 포함)
//   intervalSec       (선택, 기본 5)     응답 점검 주기(초, 1~86400)
//   timeoutMs         (선택, 기본 5000)  응답 제한시간(ms, 100~120000)
//   allowPrivateHosts (선택, 기본 false) 사내망/사설 IP(localhost, 192.168.x.x 등) 허용 여부
//   expectedKeyword   (선택)             HTML 본문에 꼭 포함돼야 할 단어 (없으면 장애 판정)
//   paused            (선택, 기본 false) true 시 등록만 하고 자동 점검 일시정지
//
// [부하 조절]
//   화면 캡처 기본값: 대상당 5분, 동시 1개 브라우저
//   SITE_SCAN_DISABLE_SCREENSHOTS=1          -> 자동 화면 캡처 끄기
//   SITE_SCAN_SCREENSHOT_INTERVAL_MS=600000  -> 10분마다 캡처
//   SITE_SCAN_SCREENSHOT_CONCURRENCY=1       -> 동시 캡처 1개
//   SITE_SCAN_MONITOR_CONCURRENCY=2          -> 동시 HTTP 점검 2개
//   사이트가 많으면 intervalSec를 30~60초로 올리거나 paused: true 사용
// ============================================================================
`;

export function stripJsonComments(input: string): string {
  let out = '';
  let inString = false;
  let escaped = false;
  for (let i = 0; i < input.length; i += 1) {
    const ch = input[i]!;
    const next = input[i + 1];
    if (inString) {
      out += ch;
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === '"') inString = false;
      continue;
    }
    if (ch === '"') {
      inString = true;
      out += ch;
      continue;
    }
    if (ch === '/' && next === '/') {
      i += 1;
      while (i + 1 < input.length && input[i + 1] !== '\n') i += 1;
      continue;
    }
    if (ch === '/' && next === '*') {
      i += 2;
      while (i < input.length && !(input[i] === '*' && input[i + 1] === '/')) i += 1;
      i += 1;
      continue;
    }
    out += ch;
  }
  return out;
}

export class SiteMonitorManager {
  private readonly store: MonitorStore;
  private readonly monitorsFilePath: string | undefined;
  private readonly fetcher = createHttpFetcher();
  private readonly timers = new Map<string, ReturnType<typeof setInterval>>();
  private readonly inFlight = new Map<string, InFlightCheck>();
  private readonly inFlightShots = new Map<string, { controller: AbortController; promise: Promise<void> }>();
  private readonly shotQueue: Array<{ targetId: string; url: string }> = [];
  private readonly lastShotAttemptAt = new Map<string, number>();
  private readonly lastSnapshotHash = new Map<string, string>();
  private activeChecks = 0;
  private readonly checkWaiters: Array<() => void> = [];
  private readonly removing = new Set<string>();
  private readonly listeners = new Set<(event: MonitorEvent) => void>();
  private closed = false;

  constructor(dbPath: string, monitorsFilePath?: string) {
    this.store = new MonitorStore(dbPath);
    this.monitorsFilePath = monitorsFilePath;
    this.loadPreRegisteredTargets();
    const initialTargets = this.store.listTargets();
    initialTargets.forEach((target, idx) => {
      if (!target.paused) {
        this.startTimer(target);
        const kick = setTimeout(() => {
          if (!this.closed && !target.paused) {
            void this.checkOne(target.id).catch((error: unknown) => {
              console.error(`Initial monitor check failed for ${target.id}`, error);
            });
          }
        }, 250 + idx * 150);
        kick.unref();
      }
    });
    this.syncMonitorsFile();
  }

  private loadPreRegisteredTargets(): void {
    if (!this.monitorsFilePath || !existsSync(this.monitorsFilePath)) return;
    try {
      const rawText = readFileSync(this.monitorsFilePath, 'utf8');
      const parsed = JSON.parse(stripJsonComments(rawText)) as unknown;
      if (!Array.isArray(parsed)) return;
      const existingUrls = new Set(this.store.listTargets().map((t) => t.url));
      for (const item of parsed) {
        if (!item || typeof item !== 'object') continue;
        const row = item as Record<string, unknown>;
        const rawName = typeof row.name === 'string' ? row.name.trim() : '';
        const rawUrl = typeof row.url === 'string' ? row.url.trim() : '';
        if (!rawName || !rawUrl) continue;
        let normalizedUrl: string;
        try {
          normalizedUrl = parseSeedUrl(rawUrl).toString();
        } catch {
          continue;
        }
        if (existingUrls.has(normalizedUrl)) continue;
        const intervalSec = typeof row.intervalSec === 'number' && Number.isInteger(row.intervalSec) && row.intervalSec >= 1 && row.intervalSec <= 86400
          ? row.intervalSec
          : 5;
        const timeoutMs = typeof row.timeoutMs === 'number' && Number.isInteger(row.timeoutMs) && row.timeoutMs >= 100 && row.timeoutMs <= 120000
          ? row.timeoutMs
          : 5000;
        const expectedKeyword = typeof row.expectedKeyword === 'string' && row.expectedKeyword.trim()
          ? row.expectedKeyword.trim()
          : undefined;
        const target: MonitorTarget = {
          id: randomUUID(),
          name: rawName.slice(0, 160),
          url: normalizedUrl,
          intervalSec,
          timeoutMs,
          allowPrivateHosts: Boolean(row.allowPrivateHosts),
          ...(expectedKeyword ? { expectedKeyword } : {}),
          paused: Boolean(row.paused),
          createdAt: new Date().toISOString(),
        };
        this.store.addTarget(target);
        existingUrls.add(normalizedUrl);
      }
    } catch (error) {
      console.error(`Failed to load pre-registered monitors from ${this.monitorsFilePath}:`, error);
    }
  }

  private syncMonitorsFile(): void {
    if (!this.monitorsFilePath) return;
    try {
      const payload = this.store.listTargets().map((target) => ({
        name: target.name,
        url: target.url,
        intervalSec: target.intervalSec,
        timeoutMs: target.timeoutMs,
        allowPrivateHosts: target.allowPrivateHosts,
        ...(target.expectedKeyword ? { expectedKeyword: target.expectedKeyword } : {}),
        ...(target.paused ? { paused: true } : {}),
      }));
      writeFileSync(this.monitorsFilePath, `${MONITORS_FILE_HEADER}${JSON.stringify(payload, null, 2)}\n`, 'utf8');
    } catch (error) {
      console.error(`Failed to sync monitors file ${this.monitorsFilePath}:`, error);
    }
  }

  async addTarget(input: MonitorTargetInput): Promise<MonitorTarget> {
    if (this.closed) throw new JobError('CONFLICT', 'Monitor manager is closed');
    const name = input.name.trim();
    if (!name || name.length > 160) throw new JobError('BAD_REQUEST', 'Site name must contain 1 to 160 characters');
    if (!Number.isInteger(input.intervalSec) || input.intervalSec < 1 || input.intervalSec > 86400) {
      throw new JobError('BAD_REQUEST', 'Check interval must be between 1 and 86400 seconds');
    }
    if (!Number.isInteger(input.timeoutMs) || input.timeoutMs < 100 || input.timeoutMs > 120000) {
      throw new JobError('BAD_REQUEST', 'Timeout must be between 100 and 120000 milliseconds');
    }

    let url: URL;
    try {
      url = parseSeedUrl(input.url);
      await assertSeedHostAllowed(url, input.allowPrivateHosts);
    } catch (error) {
      throw new JobError('BAD_REQUEST', error instanceof Error ? error.message : String(error));
    }

    const expectedKeyword = input.expectedKeyword?.trim();
    const target: MonitorTarget = {
      id: randomUUID(),
      name,
      url: url.toString(),
      intervalSec: input.intervalSec,
      timeoutMs: input.timeoutMs,
      allowPrivateHosts: input.allowPrivateHosts,
      ...(expectedKeyword ? { expectedKeyword } : {}),
      paused: false,
      createdAt: new Date().toISOString(),
    };
    this.store.addTarget(target);
    this.syncMonitorsFile();
    this.startTimer(target);
    this.broadcast({ type: 'target-added', timestamp: new Date().toISOString(), targetId: target.id });
    await this.checkOne(target.id);
    return target;
  }

  async removeTarget(id: string): Promise<boolean> {
    const target = this.store.getTarget(id);
    if (!target) return false;
    this.removing.add(id);
    this.stopTimer(id);
    for (let i = this.shotQueue.length - 1; i >= 0; i -= 1) {
      if (this.shotQueue[i]?.targetId === id) this.shotQueue.splice(i, 1);
    }
    try {
      const active = this.inFlight.get(id);
      if (active) {
        active.controller.abort();
        await active.promise;
      }
      const activeShot = this.inFlightShots.get(id);
      if (activeShot) {
        activeShot.controller.abort();
        await activeShot.promise;
      }
      this.lastShotAttemptAt.delete(id);
      const removed = this.store.deleteTarget(id);
      if (removed) {
        this.syncMonitorsFile();
        this.broadcast({ type: 'target-removed', timestamp: new Date().toISOString(), targetId: id });
      }
      return removed;
    } finally {
      this.removing.delete(id);
    }
  }

  toggleTarget(id: string): MonitorTarget | undefined {
    if (this.closed) throw new JobError('CONFLICT', 'Monitor manager is closed');
    const current = this.store.getTarget(id);
    if (!current) return undefined;
    const target = this.store.setPaused(id, !current.paused);
    if (!target) return undefined;
    if (target.paused) this.stopTimer(id);
    else this.startTimer(target);
    this.syncMonitorsFile();
    this.broadcast({ type: 'target-updated', timestamp: new Date().toISOString(), targetId: id });
    return target;
  }

  updateInterval(id: string, intervalSec: number): MonitorTarget | undefined {
    if (this.closed) throw new JobError('CONFLICT', 'Monitor manager is closed');
    if (!Number.isInteger(intervalSec) || intervalSec < 1 || intervalSec > 86400) {
      throw new JobError('BAD_REQUEST', 'Check interval must be between 1 and 86400 seconds');
    }
    const target = this.store.setIntervalSec(id, intervalSec);
    if (!target) return undefined;
    if (!target.paused) this.startTimer(target);
    this.syncMonitorsFile();
    this.broadcast({ type: 'target-updated', timestamp: new Date().toISOString(), targetId: id });
    return target;
  }

  updateAllIntervals(intervalSec: number): MonitorListResponse {
    if (this.closed) throw new JobError('CONFLICT', 'Monitor manager is closed');
    if (!Number.isInteger(intervalSec) || intervalSec < 1 || intervalSec > 86400) {
      throw new JobError('BAD_REQUEST', 'Check interval must be between 1 and 86400 seconds');
    }
    this.store.setAllIntervalSec(intervalSec);
    for (const target of this.store.listTargets()) {
      if (!target.paused) this.startTimer(target);
    }
    this.syncMonitorsFile();
    this.broadcast({ type: 'target-updated', timestamp: new Date().toISOString(), targetId: 'all' });
    return this.listMonitors();
  }

  refreshAllScreenshots(): { queued: number } {
    if (this.closed) throw new JobError('CONFLICT', 'Monitor manager is closed');
    let queued = 0;
    for (const target of this.store.listTargets()) {
      if (target.paused || this.removing.has(target.id)) continue;
      const latest = this.store.listRecentChecks(target.id)[0];
      if (!latest?.healthy) continue;
      this.lastShotAttemptAt.delete(target.id);
      if (!this.inFlightShots.has(target.id) && !this.shotQueue.some((i) => i.targetId === target.id)) {
        this.shotQueue.push({ targetId: target.id, url: latest.finalUrl || target.url });
        queued += 1;
      }
    }
    this.drainScreenshotQueue();
    return { queued };
  }

  checkOne(id: string): Promise<MonitorCheckRecord> {
    if (this.closed) return Promise.reject(new JobError('CONFLICT', 'Monitor manager is closed'));
    if (this.removing.has(id)) return Promise.reject(new JobError('NOT_FOUND', `Monitor ${id} was not found`));
    const running = this.inFlight.get(id);
    if (running) return running.promise;
    const target = this.store.getTarget(id);
    if (!target) return Promise.reject(new JobError('NOT_FOUND', `Monitor ${id} was not found`));

    const controller = new AbortController();
    const promise = this.withCheckSlot(() => this.performCheck(target, controller)).finally(() => {
      if (this.inFlight.get(id)?.promise === promise) this.inFlight.delete(id);
    });
    this.inFlight.set(id, { controller, promise });
    return promise;
  }

  private async withCheckSlot<T>(task: () => Promise<T>): Promise<T> {
    if (this.activeChecks >= MONITOR_CONCURRENCY) {
      await new Promise<void>((resolve) => this.checkWaiters.push(resolve));
      if (this.closed) throw new JobError('CONFLICT', 'Monitor manager is closed');
    }
    this.activeChecks += 1;
    try {
      return await task();
    } finally {
      this.activeChecks = Math.max(0, this.activeChecks - 1);
      this.checkWaiters.shift()?.();
    }
  }

  async checkAll(): Promise<MonitorListResponse> {
    const targets = this.store.listTargets();
    await Promise.all(targets.map((target) => this.checkOne(target.id)));
    return this.listMonitors();
  }

  listMonitors(): MonitorListResponse {
    const monitors: MonitorTargetSummary[] = this.store.listTargets().map((target) => {
      const recentChecks = this.store.listRecentChecks(target.id);
      const latestCheck = recentChecks[0];
      const statusCounts = emptyCounts();
      for (const check of recentChecks) countStatus(statusCounts, check);
      const healthyCount = recentChecks.filter((check) => check.healthy).length;
      const screenshotUpdatedAt = this.store.getScreenshotUpdatedAt(target.id);
      return {
        target,
        ...(latestCheck ? { latestCheck } : {}),
        recentChecks,
        uptimePercent: recentChecks.length === 0 ? 0 : Math.round((healthyCount / recentChecks.length) * 10000) / 100,
        avgDurationMs: average(recentChecks.map((check) => check.durationMs)),
        statusCounts,
        ...(screenshotUpdatedAt ? { screenshotUpdatedAt } : {}),
      };
    });

    const overviewCounts = emptyCounts();
    const allChecks = monitors.flatMap((monitor) => monitor.recentChecks);
    for (const check of allChecks) countStatus(overviewCounts, check);
    const healthySites = monitors.filter((monitor) => !monitor.target.paused && monitor.latestCheck?.healthy).length;
    const latestDurations = monitors.flatMap((monitor) => monitor.latestCheck ? [monitor.latestCheck.durationMs] : []);
    const healthyChecks = allChecks.filter((check) => check.healthy).length;
    return {
      monitors,
      overview: {
        totalSites: monitors.length,
        healthySites,
        degradedSites: monitors.length - healthySites,
        avgDurationMs: average(latestDurations),
        overallUptimePercent: allChecks.length === 0
          ? 0
          : Math.round((healthyChecks / allChecks.length) * 10000) / 100,
        statusCounts: overviewCounts,
      },
    };
  }

  getSnapshot(id: string): string | undefined {
    if (!this.store.getTarget(id)) return undefined;
    return this.store.getSnapshot(id);
  }

  getScreenshot(id: string): { png: Buffer; updatedAt: string } | undefined {
    if (!this.store.getTarget(id)) return undefined;
    return this.store.getScreenshot(id);
  }

  async refreshScreenshot(id: string): Promise<{ updatedAt: string } | undefined> {
    if (this.closed) throw new JobError('CONFLICT', 'Monitor manager is closed');
    const target = this.store.getTarget(id);
    if (!target) return undefined;
    const latest = this.store.listRecentChecks(id)[0];
    const url = latest?.finalUrl ?? target.url;
    this.lastShotAttemptAt.delete(id);
    const png = await captureSiteScreenshot(url);
    if (!png || this.closed || !this.store.getTarget(id)) {
      throw new JobError('CONFLICT', 'Failed to capture rendered screenshot');
    }
    const updatedAt = new Date().toISOString();
    this.store.saveScreenshot(id, png, updatedAt);
    this.broadcast({ type: 'target-updated', timestamp: updatedAt, targetId: id });
    return { updatedAt };
  }

  queryLogs(id: string, query: MonitorLogQuery = {}): MonitorLogsResponse | undefined {
    const target = this.store.getTarget(id);
    if (!target) return undefined;
    return {
      target,
      ...this.store.queryChecks(id, query),
    };
  }

  subscribe(listener: (event: MonitorEvent) => void): () => void {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    this.shotQueue.length = 0;
    for (const wake of this.checkWaiters) wake();
    this.checkWaiters.length = 0;
    for (const id of this.timers.keys()) this.stopTimer(id);
    const checks = [...this.inFlight.values()];
    for (const check of checks) check.controller.abort();
    const shots = [...this.inFlightShots.values()];
    for (const shot of shots) shot.controller.abort();
    const settled = await Promise.allSettled([
      ...checks.map((check) => check.promise),
      ...shots.map((shot) => shot.promise),
    ]);
    try {
      await this.fetcher.close?.();
    } finally {
      this.store.close();
      this.listeners.clear();
    }
    const failed = settled.find((result): result is PromiseRejectedResult => result.status === 'rejected');
    if (failed) throw failed.reason;
  }

  private startTimer(target: MonitorTarget): void {
    this.stopTimer(target.id);
    if (target.paused || this.closed) return;
    const timer = setInterval(() => {
      void this.checkOne(target.id).catch((error: unknown) => {
        console.error(`Scheduled monitor check failed for ${target.id}`, error);
      });
    }, target.intervalSec * 1000);
    timer.unref();
    this.timers.set(target.id, timer);
  }

  private stopTimer(id: string): void {
    const timer = this.timers.get(id);
    if (!timer) return;
    clearInterval(timer);
    this.timers.delete(id);
  }

  private broadcast(event: MonitorEvent): void {
    for (const listener of this.listeners) listener(event);
  }

  private async performCheck(target: MonitorTarget, controller: AbortController): Promise<MonitorCheckRecord> {
    let response: FetchResponse | undefined;
    let failure: unknown;
    try {
      response = await this.fetcher.fetch({
        url: target.url,
        timeoutMs: target.timeoutMs,
        maxRedirects: 5,
        maxBodyBytes: 2 * 1024 * 1024,
        allowPrivateHosts: target.allowPrivateHosts,
        signal: controller.signal,
      });
    } catch (error) {
      failure = error;
    }

    const checkedAt = new Date().toISOString();
    const body = response?.body ?? '';
    const html = Boolean(response?.contentType.toLowerCase().includes('html'));
    const details = response ? responseDetails(body, html) : {};
    const keywordMatched = target.expectedKeyword === undefined
      ? undefined
      : body.toLocaleLowerCase().includes(target.expectedKeyword.toLocaleLowerCase());
    const error = response?.error ?? (failure instanceof Error ? failure.message : failure === undefined ? undefined : String(failure));
    const errorCode = response?.errorCode ?? (failure === undefined ? undefined : 'NETWORK_ERROR');
    const statusCode = response?.statusCode ?? 0;
    const check: MonitorCheckRecord = {
      id: randomUUID(),
      targetId: target.id,
      checkedAt,
      statusCode,
      healthy: !error && !errorCode && statusCode >= 200 && statusCode < 400 &&
        (target.expectedKeyword === undefined || keywordMatched === true),
      durationMs: response?.durationMs ?? 0,
      finalUrl: response?.finalUrl ?? target.url,
      ...details,
      bodyBytes: response?.bodyBytes ?? 0,
      frameBlocked: response ? frameIsBlocked(response) : false,
      ...(keywordMatched === undefined ? {} : { keywordMatched }),
      ...(error === undefined ? {} : { error }),
      ...(errorCode === undefined ? {} : { errorCode }),
    };

    this.store.saveCheck(check);
    if (html && body) {
      const hash = createHash('sha256').update(body).digest('hex');
      if (this.lastSnapshotHash.get(target.id) !== hash) {
        this.lastSnapshotHash.set(target.id, hash);
        this.store.saveSnapshot(target.id, injectBaseHref(body, check.finalUrl), checkedAt);
      }
    }
    this.broadcast({ type: 'check', timestamp: checkedAt, targetId: target.id, check });
    if (check.healthy && html) this.scheduleScreenshot(target, check.finalUrl);
    return check;
  }

  private scheduleScreenshot(target: MonitorTarget, url: string): void {
    if (SCREENSHOTS_DISABLED || this.closed || this.removing.has(target.id)) return;
    if (process.env.VITEST === 'true' && process.env.SITE_SCAN_ENABLE_SCREENSHOT_IN_TEST !== '1') return;
    if (this.inFlightShots.has(target.id)) return;
    if (this.shotQueue.some((item) => item.targetId === target.id)) return;
    const now = Date.now();
    const lastAttempt = this.lastShotAttemptAt.get(target.id) ?? 0;
    const hasSaved = this.store.getScreenshotUpdatedAt(target.id) !== undefined;
    const minIntervalMs = hasSaved ? SCREENSHOT_INTERVAL_MS : SCREENSHOT_INITIAL_DELAY_MS;
    if (now - lastAttempt < minIntervalMs) return;

    this.shotQueue.push({ targetId: target.id, url });
    this.drainScreenshotQueue();
  }

  private drainScreenshotQueue(): void {
    while (!this.closed && this.inFlightShots.size < SCREENSHOT_CONCURRENCY && this.shotQueue.length > 0) {
      const next = this.shotQueue.shift();
      if (!next) break;
      if (this.removing.has(next.targetId) || this.inFlightShots.has(next.targetId)) continue;
      if (!this.store.getTarget(next.targetId)) continue;

      this.lastShotAttemptAt.set(next.targetId, Date.now());
      const controller = new AbortController();
      const promise = captureSiteScreenshot(next.url, controller.signal)
        .then((png) => {
          if (!png || this.closed || this.removing.has(next.targetId)) return;
          if (!this.store.getTarget(next.targetId)) return;
          const updatedAt = new Date().toISOString();
          this.store.saveScreenshot(next.targetId, png, updatedAt);
          this.broadcast({ type: 'target-updated', timestamp: updatedAt, targetId: next.targetId });
        })
        .catch(() => undefined)
        .finally(() => {
          if (this.inFlightShots.get(next.targetId)?.promise === promise) {
            this.inFlightShots.delete(next.targetId);
          }
          this.drainScreenshotQueue();
        });
      this.inFlightShots.set(next.targetId, { controller, promise });
    }
  }
}
