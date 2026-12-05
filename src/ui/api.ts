import type { IncomingMessage, ServerResponse } from 'node:http';
import type { ScanJobManager } from './job-manager.js';
import { JobError } from './job-manager.js';
import type { AttackJobManager } from './attack-job-manager.js';
import { AttackJobError } from './attack-job-manager.js';
import type { SiteMonitorManager } from './monitor-manager.js';
import type { MonitorLogStatusFilter, MonitorTargetInput } from './monitor-types.js';
import { isAllowedOrigin } from './security.js';
import { ACTIVE_PROBE_NAMES } from '../active/types.js';
import type { AttackStartRequest, ResumeScanRequest, StartScanRequest } from '../types/index.js';

const jsonHeaders = { 'Content-Type': 'application/json; charset=utf-8' };

export function sendJson(res: ServerResponse, status: number, value: unknown): void {
  res.writeHead(status, jsonHeaders);
  res.end(JSON.stringify(value));
}

export async function readJson(req: IncomingMessage): Promise<unknown> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  if (chunks.length === 0) return {};
  try {
    return JSON.parse(Buffer.concat(chunks).toString('utf8')) as unknown;
  } catch (error) {
    throw new JobError('BAD_REQUEST', `Invalid JSON: ${error instanceof Error ? error.message : String(error)}`);
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null;
}

function validStart(value: unknown): value is StartScanRequest {
  return isRecord(value) && typeof value.targetUrl === 'string';
}

function validResume(value: unknown): value is ResumeScanRequest {
  return isRecord(value);
}

function validAttackStart(value: unknown): value is AttackStartRequest {
  return isRecord(value) &&
    typeof value.targetUrl === 'string' &&
    (value.allowedHosts === undefined || (Array.isArray(value.allowedHosts) && value.allowedHosts.every((host) => typeof host === 'string'))) &&
    (value.allowPrivateHosts === undefined || typeof value.allowPrivateHosts === 'boolean') &&
    (value.intensity === undefined || value.intensity === 'light' || value.intensity === 'normal' || value.intensity === 'aggressive') &&
    (value.maxRequests === undefined || typeof value.maxRequests === 'number') &&
    (value.rateLimitMs === undefined || typeof value.rateLimitMs === 'number') &&
    (value.concurrency === undefined || typeof value.concurrency === 'number') &&
    (value.timeoutMs === undefined || typeof value.timeoutMs === 'number') &&
    (value.portScan === undefined || typeof value.portScan === 'boolean') &&
    (value.ports === undefined || (Array.isArray(value.ports) && value.ports.every((port) => typeof port === 'number'))) &&
    (value.hiddenPages === undefined || typeof value.hiddenPages === 'boolean') &&
    (value.probes === undefined || (Array.isArray(value.probes) && value.probes.every((probe) => typeof probe === 'string' && (ACTIVE_PROBE_NAMES as readonly string[]).includes(probe)))) &&
    (value.destructive === undefined || typeof value.destructive === 'boolean');
}

function validMonitorTarget(value: unknown): value is MonitorTargetInput {
  return isRecord(value) &&
    typeof value.name === 'string' &&
    typeof value.url === 'string' &&
    typeof value.intervalSec === 'number' &&
    typeof value.timeoutMs === 'number' &&
    typeof value.allowPrivateHosts === 'boolean' &&
    (value.expectedKeyword === undefined || typeof value.expectedKeyword === 'string');
}

async function handleMonitorRequest(
  req: IncomingMessage,
  res: ServerResponse,
  parsed: URL,
  monitorManager: SiteMonitorManager,
): Promise<boolean> {
  if (!parsed.pathname.startsWith('/api/monitors')) return false;
  try {
    if (req.method === 'GET' && parsed.pathname === '/api/monitors') {
      sendJson(res, 200, monitorManager.listMonitors());
      return true;
    }
    if (req.method === 'GET' && parsed.pathname === '/api/monitors/events') {
      res.writeHead(200, {
        'Content-Type': 'text/event-stream; charset=utf-8',
        'Cache-Control': 'no-cache, no-transform',
        Connection: 'keep-alive',
        'X-Accel-Buffering': 'no',
      });
      res.flushHeaders?.();
      res.write(': connected\n\n');
      let cleaned = false;
      const heartbeat = setInterval(() => {
        if (!res.writableEnded) res.write(': keepalive\n\n');
      }, 15000);
      heartbeat.unref();
      const cleanup = monitorManager.subscribe((event) => {
        if (!res.writableEnded) res.write(`data: ${JSON.stringify(event)}\n\n`);
      });
      const closeSubscription = (): void => {
        if (cleaned) return;
        cleaned = true;
        clearInterval(heartbeat);
        cleanup();
      };
      req.on('close', closeSubscription);
      res.on('close', closeSubscription);
      return true;
    }
    if (req.method === 'POST' && parsed.pathname === '/api/monitors') {
      const body = await readJson(req);
      if (!validMonitorTarget(body)) throw new JobError('BAD_REQUEST', 'A site name, URL, interval, timeout, and privacy setting are required');
      sendJson(res, 201, await monitorManager.addTarget(body));
      return true;
    }
    if (req.method === 'POST' && parsed.pathname === '/api/monitors/check-all') {
      sendJson(res, 200, await monitorManager.checkAll());
      return true;
    }
    if (req.method === 'POST' && parsed.pathname === '/api/monitors/interval') {
      const body = await readJson(req);
      const intervalSec = isRecord(body) && typeof body.intervalSec === 'number' ? body.intervalSec : Number.NaN;
      sendJson(res, 200, monitorManager.updateAllIntervals(intervalSec));
      return true;
    }
    if (req.method === 'POST' && parsed.pathname === '/api/monitors/screenshots/refresh') {
      sendJson(res, 200, monitorManager.refreshAllScreenshots());
      return true;
    }
    const match = parsed.pathname.match(/^\/api\/monitors\/([^/]+)(?:\/(check|toggle|interval|snapshot|screenshot|logs))?$/);
    if (!match) {
      sendJson(res, 404, { error: 'Monitor endpoint not found', code: 'NOT_FOUND' });
      return true;
    }
    const id = decodeURIComponent(match[1] ?? '');
    const action = match[2];
    if (req.method === 'GET' && action === 'logs') {
      const fromRaw = parsed.searchParams.get('from') ?? undefined;
      const toRaw = parsed.searchParams.get('to') ?? undefined;
      const statusRaw = parsed.searchParams.get('status') ?? 'all';
      const allowedStatuses = new Set<MonitorLogStatusFilter>(['all', 'down', 'ok', '4xx', '5xx', 'err']);
      if (!allowedStatuses.has(statusRaw as MonitorLogStatusFilter)) {
        throw new JobError('BAD_REQUEST', 'status must be one of all, down, ok, 4xx, 5xx, err');
      }
      const parseIsoParam = (label: string, value: string | undefined): string | undefined => {
        if (!value) return undefined;
        const parsedDate = new Date(value);
        if (Number.isNaN(parsedDate.getTime())) throw new JobError('BAD_REQUEST', `${label} must be a valid ISO timestamp`);
        return parsedDate.toISOString();
      };
      const from = parseIsoParam('from', fromRaw);
      const to = parseIsoParam('to', toRaw);
      const limitParam = parsed.searchParams.get('limit');
      const offsetParam = parsed.searchParams.get('offset');
      const limit = limitParam ? Number(limitParam) : 200;
      const offset = offsetParam ? Number(offsetParam) : 0;
      if (!Number.isFinite(limit) || limit < 1 || limit > 2000) {
        throw new JobError('BAD_REQUEST', 'limit must be between 1 and 2000');
      }
      if (!Number.isFinite(offset) || offset < 0) {
        throw new JobError('BAD_REQUEST', 'offset must be 0 or greater');
      }
      const result = monitorManager.queryLogs(id, {
        ...(from ? { from } : {}),
        ...(to ? { to } : {}),
        status: statusRaw as MonitorLogStatusFilter,
        limit,
        offset,
      });
      if (!result) sendJson(res, 404, { error: 'Monitor not found', code: 'NOT_FOUND' });
      else sendJson(res, 200, result);
      return true;
    }
    if (req.method === 'POST' && action === 'screenshot') {
      const updated = await monitorManager.refreshScreenshot(id);
      if (!updated) sendJson(res, 404, { error: 'Monitor not found', code: 'NOT_FOUND' });
      else sendJson(res, 200, updated);
      return true;
    }
    if (req.method === 'GET' && action === 'screenshot') {
      const shot = monitorManager.getScreenshot(id);
      if (!shot) {
        sendJson(res, 404, { error: 'Monitor screenshot not found', code: 'NOT_FOUND' });
      } else {
        res.writeHead(200, {
          'Content-Type': 'image/png',
          'Cache-Control': 'no-cache',
          'X-Content-Type-Options': 'nosniff',
        });
        res.end(shot.png);
      }
      return true;
    }
    if (req.method === 'GET' && action === 'snapshot') {
      const snapshot = monitorManager.getSnapshot(id);
      if (snapshot === undefined) {
        sendJson(res, 404, { error: 'Monitor snapshot not found', code: 'NOT_FOUND' });
      } else {
        res.writeHead(200, {
          'Content-Type': 'text/html; charset=utf-8',
          'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'; img-src * data:;",
          'X-Content-Type-Options': 'nosniff',
        });
        res.end(snapshot);
      }
      return true;
    }
    if (req.method === 'POST' && action === 'check') {
      sendJson(res, 200, { check: await monitorManager.checkOne(id) });
      return true;
    }
    if (req.method === 'POST' && action === 'toggle') {
      const target = monitorManager.toggleTarget(id);
      if (!target) sendJson(res, 404, { error: 'Monitor not found', code: 'NOT_FOUND' });
      else sendJson(res, 200, { target });
      return true;
    }
    if (req.method === 'POST' && action === 'interval') {
      const body = await readJson(req);
      const intervalSec = isRecord(body) && typeof body.intervalSec === 'number' ? body.intervalSec : Number.NaN;
      const target = monitorManager.updateInterval(id, intervalSec);
      if (!target) sendJson(res, 404, { error: 'Monitor not found', code: 'NOT_FOUND' });
      else sendJson(res, 200, { target });
      return true;
    }
    if (req.method === 'DELETE' && action === undefined) {
      const deleted = await monitorManager.removeTarget(id);
      if (!deleted) sendJson(res, 404, { error: 'Monitor not found', code: 'NOT_FOUND' });
      else sendJson(res, 200, { deleted: true, id });
      return true;
    }
    sendJson(res, 405, { error: 'Method not allowed', code: 'METHOD_NOT_ALLOWED' });
    return true;
  } catch (error) {
    const status = error instanceof JobError ? (error.code === 'NOT_FOUND' ? 404 : error.code === 'CONFLICT' ? 409 : 400) : 500;
    if (!res.headersSent) {
      sendJson(res, status, {
        error: error instanceof Error ? error.message : String(error),
        code: error instanceof JobError ? error.code : 'INTERNAL_ERROR',
      });
    } else if (!res.writableEnded) {
      res.end();
    }
    return true;
  }
}

async function handleAttackRequest(
  req: IncomingMessage,
  res: ServerResponse,
  parsed: URL,
  attackManager: AttackJobManager,
): Promise<boolean> {
  if (!parsed.pathname.startsWith('/api/attacks')) return false;
  try {
    if (req.method === 'GET' && parsed.pathname === '/api/attacks') {
      sendJson(res, 200, attackManager.listAttacks());
      return true;
    }
    if (req.method === 'POST' && parsed.pathname === '/api/attacks') {
      const body = await readJson(req);
      if (!validAttackStart(body)) throw new AttackJobError('BAD_REQUEST', 'A valid targetUrl and scan options are required');
      sendJson(res, 202, await attackManager.startAttack(body));
      return true;
    }
    const match = parsed.pathname.match(/^\/api\/attacks\/([^/]+)(?:\/(events|report|cancel))?$/);
    if (!match) {
      sendJson(res, 404, { error: 'Not found', code: 'NOT_FOUND' });
      return true;
    }
    const attackId = decodeURIComponent(match[1] ?? '');
    const action = match[2];
    if (req.method === 'GET' && action === undefined) {
      const detail = attackManager.getAttack(attackId);
      if (!detail) sendJson(res, 404, { error: 'Attack not found', code: 'NOT_FOUND' });
      else sendJson(res, 200, detail);
      return true;
    }
    if (req.method === 'GET' && action === 'events') {
      if (!attackManager.getAttack(attackId)) {
        sendJson(res, 404, { error: 'Attack not found', code: 'NOT_FOUND' });
        return true;
      }
      res.writeHead(200, {
        'Content-Type': 'text/event-stream; charset=utf-8',
        'Cache-Control': 'no-cache, no-transform',
        Connection: 'keep-alive',
      });
      let ended = false;
      let cleanup: (() => void) | undefined;
      const write = (event: Parameters<Parameters<typeof attackManager.subscribe>[1]>[0]): void => {
        if (ended) return;
        res.write(`data: ${JSON.stringify(event)}\n\n`);
        if (event.type === 'completed' || event.type === 'failed' || event.type === 'cancelled') {
          ended = true;
          cleanup?.();
          res.end();
        }
      };
      cleanup = attackManager.subscribe(attackId, write);
      req.on('close', () => { ended = true; cleanup?.(); });
      return true;
    }
    if (req.method === 'GET' && action === 'report') {
      const format = parsed.searchParams.get('format') ?? '';
      if (!['json', 'md', 'html'].includes(format)) {
        sendJson(res, 400, { error: 'format must be json, md, or html', code: 'BAD_FORMAT' });
        return true;
      }
      const content = attackManager.renderReport(attackId, format as 'json' | 'md' | 'html');
      if (content === undefined) {
        sendJson(res, 404, { error: 'Attack result not found', code: 'NOT_FOUND' });
        return true;
      }
      const ext = format === 'md' ? 'md' : format;
      res.writeHead(200, {
        'Content-Type': format === 'json' ? 'application/json; charset=utf-8' : format === 'html' ? 'text/html; charset=utf-8' : 'text/markdown; charset=utf-8',
        'Content-Disposition': `attachment; filename="attack-${attackId.replace(/[^A-Za-z0-9._-]+/g, '_')}.${ext}"`,
      });
      res.end(content);
      return true;
    }
    if (req.method === 'POST' && action === 'cancel') {
      sendJson(res, 200, attackManager.cancelAttack(attackId));
      return true;
    }
    sendJson(res, 405, { error: 'Method not allowed', code: 'METHOD_NOT_ALLOWED' });
    return true;
  } catch (error) {
    const status = error instanceof AttackJobError
      ? (error.code === 'NOT_FOUND' ? 404 : error.code === 'CONFLICT' ? 409 : 400)
      : 500;
    if (!res.headersSent) {
      sendJson(res, status, {
        error: error instanceof Error ? error.message : String(error),
        code: error instanceof AttackJobError ? error.code : 'INTERNAL_ERROR',
      });
    } else if (!res.writableEnded) {
      res.end();
    }
    return true;
  }
}

export async function handleApiRequest(
  req: IncomingMessage,
  res: ServerResponse,
  manager: ScanJobManager,
  monitorManager: SiteMonitorManager,
  serverHost: string,
  serverPort: number,
  attackManager?: AttackJobManager,
): Promise<boolean> {
  const parsed = new URL(req.url ?? '/', `http://${serverHost}:${serverPort}`);
  if (!parsed.pathname.startsWith('/api/')) return false;
  if ((req.method === 'POST' || req.method === 'DELETE') && !isAllowedOrigin(req.headers.origin, serverHost, serverPort)) {
    sendJson(res, 403, { error: 'Origin is not allowed', code: 'CSRF_BLOCKED' });
    return true;
  }
  try {
    if (await handleMonitorRequest(req, res, parsed, monitorManager)) return true;
    if (parsed.pathname.startsWith('/api/attacks')) {
      if (!attackManager) {
        sendJson(res, 503, { error: 'Active scanner is not available', code: 'UNAVAILABLE' });
        return true;
      }
      if (await handleAttackRequest(req, res, parsed, attackManager)) return true;
    }
    if (req.method === 'GET' && parsed.pathname === '/api/health') {
      sendJson(res, 200, { ok: true });
      return true;
    }
    if (req.method === 'GET' && parsed.pathname === '/api/scans') {
      sendJson(res, 200, manager.listScans());
      return true;
    }
    if (req.method === 'POST' && parsed.pathname === '/api/scans') {
      const body = await readJson(req);
      if (!validStart(body)) throw new JobError('BAD_REQUEST', 'targetUrl is required');
      sendJson(res, 202, await manager.startScan(body));
      return true;
    }
    const match = parsed.pathname.match(/^\/api\/scans\/([^/]+)(?:\/(events|report|cancel|resume))?$/);
    if (!match) {
      sendJson(res, 404, { error: 'Not found', code: 'NOT_FOUND' });
      return true;
    }
    const scanId = decodeURIComponent(match[1] ?? '');
    const action = match[2];
    if (req.method === 'GET' && action === undefined) {
      const detail = manager.getScanDetail(scanId);
      if (!detail) sendJson(res, 404, { error: 'Scan not found', code: 'NOT_FOUND' });
      else sendJson(res, 200, detail);
      return true;
    }
    if (req.method === 'GET' && action === 'events') {
      res.writeHead(200, {
        'Content-Type': 'text/event-stream; charset=utf-8',
        'Cache-Control': 'no-cache, no-transform',
        Connection: 'keep-alive',
      });
      let ended = false;
      let cleanup: (() => void) | undefined;
      const write = (event: Parameters<Parameters<typeof manager.subscribe>[1]>[0]): void => {
        if (ended) return;
        res.write(`data: ${JSON.stringify(event)}\n\n`);
        if (event.type === 'completed' || event.type === 'paused' || event.type === 'failed') {
          ended = true;
          cleanup?.();
          res.end();
        }
      };
      cleanup = manager.subscribe(scanId, write);
      req.on('close', () => { ended = true; cleanup?.(); });
      const buffered = manager.getBufferedEvents(scanId);
      if (buffered.length === 0 && !manager.getScanDetail(scanId)) {
        cleanup?.();
        if (!res.writableEnded) res.end();
      }
      return true;
    }
    if (req.method === 'GET' && action === 'report') {
      const format = parsed.searchParams.get('format') ?? '';
      if (!['json', 'md', 'html', 'sarif', 'csv'].includes(format)) {
        sendJson(res, 400, { error: 'format must be json, md, html, sarif, or csv', code: 'BAD_FORMAT' });
        return true;
      }
      const content = manager.renderReport(scanId, format as 'json' | 'md' | 'html' | 'sarif' | 'csv');
      if (content === undefined) sendJson(res, 404, { error: 'Scan not found', code: 'NOT_FOUND' });
      else {
        const ext = format === 'md' ? 'md' : format;
        const contentType = format === 'json'
          ? 'application/json; charset=utf-8'
          : format === 'html'
            ? 'text/html; charset=utf-8'
            : format === 'sarif'
              ? 'application/sarif+json; charset=utf-8'
              : format === 'csv'
                ? 'text/csv; charset=utf-8'
                : 'text/markdown; charset=utf-8';
        res.writeHead(200, {
          'Content-Type': contentType,
          'Content-Disposition': `attachment; filename="report-${scanId}.${ext}"`,
        });
        res.end(content);
      }
      return true;
    }
    if (req.method === 'POST' && action === 'cancel') {
      sendJson(res, 200, manager.cancelScan(scanId));
      return true;
    }
    if (req.method === 'POST' && action === 'resume') {
      const body = await readJson(req);
      if (!validResume(body)) throw new JobError('BAD_REQUEST', 'Invalid resume request');
      sendJson(res, 202, await manager.resumeScan(scanId, body));
      return true;
    }
    sendJson(res, 405, { error: 'Method not allowed', code: 'METHOD_NOT_ALLOWED' });
    return true;
  } catch (error) {
    const status = error instanceof JobError ? (error.code === 'NOT_FOUND' ? 404 : error.code === 'CONFLICT' ? 409 : 400) : 500;
    if (!res.headersSent) {
      sendJson(res, status, { error: error instanceof Error ? error.message : String(error), code: error instanceof JobError ? error.code : 'INTERNAL_ERROR' });
    } else if (!res.writableEnded) {
      res.end();
    }
    return true;
  }
}
