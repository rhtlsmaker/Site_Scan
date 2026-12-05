import { existsSync, unlinkSync } from 'node:fs';
import { request as httpRequest } from 'node:http';
import { mkdtemp, mkdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { startTestServer } from '../fixtures/test-server.js';
import { startUiServer } from '../../src/ui/index.js';

interface RawResponse {
  statusCode: number;
  body: string;
}

function requestRawPath(port: number, path: string): Promise<RawResponse> {
  return new Promise((resolve, reject) => {
    const request = httpRequest({ host: '127.0.0.1', port, path, method: 'GET' }, (response) => {
      const chunks: Buffer[] = [];
      response.on('data', (chunk: Buffer | string) => {
        chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
      });
      response.on('end', () => {
        resolve({
          statusCode: response.statusCode ?? 0,
          body: Buffer.concat(chunks).toString('utf8'),
        });
      });
    });
    request.on('error', reject);
    request.end();
  });
}

describe('UI HTTP server integration', () => {
  it('handles scan lifecycle, SSE, reports, guards, and database release', async () => {
    const tempDir = await mkdtemp(join(tmpdir(), 'site-scan-ui-'));
    const staticDir = join(tempDir, 'web');
    const dbPath = join(tempDir, 'scans.sqlite');
    await mkdir(staticDir);
    await writeFile(join(staticDir, 'index.html'), '<main>Integration UI</main>');
    const fixture = await startTestServer();
    let ui: Awaited<ReturnType<typeof startUiServer>> | undefined;

    try {
      ui = await startUiServer({ host: '127.0.0.1', port: 0, dbPath, staticDir });
      expect(ui.port).toBeGreaterThan(0);

      const health = await fetch(`${ui.url}/api/health`);
      expect(health.status).toBe(200);
      expect(await health.json()).toEqual({ ok: true });

      const staticPage = await fetch(ui.url);
      expect(staticPage.status).toBe(200);
      expect(await staticPage.text()).toContain('Integration UI');

      for (const path of [
        '/%2e%2e/package.json',
        '/%2E%2e/package.json',
        '/../package.json',
        '/assets/../../package.json',
        '/..\\package.json',
      ]) {
        const response = await requestRawPath(ui.port, path);
        expect(response.statusCode).toBe(403);
        expect(response.body).toBe('Forbidden');
      }

      const initialList = await fetch(`${ui.url}/api/scans`);
      expect(initialList.status).toBe(200);
      expect((await initialList.json()).scans).toEqual([]);

      const invalidUrl = await fetch(`${ui.url}/api/scans`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ targetUrl: 'ftp://example.invalid/', allowPrivateHosts: true }),
      });
      expect(invalidUrl.status).toBe(400);
      expect((await invalidUrl.json()).code).toBe('BAD_REQUEST');

      const blockedLocalTarget = await fetch(`${ui.url}/api/scans`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ targetUrl: fixture.baseUrl, allowPrivateHosts: false }),
      });
      expect(blockedLocalTarget.status).toBe(400);
      expect((await blockedLocalTarget.json()).code).toBe('BAD_REQUEST');

      const blockedOrigin = await fetch(`${ui.url}/api/scans`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: 'https://evil.example',
        },
        body: JSON.stringify({ targetUrl: fixture.baseUrl, allowPrivateHosts: true }),
      });
      expect(blockedOrigin.status).toBe(403);
      expect((await blockedOrigin.json()).code).toBe('CSRF_BLOCKED');

      for (const response of [
        await fetch(`${ui.url}/api/scans/missing`),
        await fetch(`${ui.url}/api/scans/missing/report?format=json`),
        await fetch(`${ui.url}/api/scans/missing/cancel`, { method: 'POST' }),
        await fetch(`${ui.url}/api/scans/missing/resume`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: '{}',
        }),
      ]) {
        expect(response.status).toBe(404);
      }

      const startResponsePromise = fetch(`${ui.url}/api/scans`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: ui.url },
        body: JSON.stringify({
          targetUrl: fixture.baseUrl,
          allowPrivateHosts: true,
          limits: { maxPages: 20, maxDepth: 1, concurrency: 1, rateLimitMs: 200 },
          recon: {
            respectRobotsTxt: false,
            useSitemap: false,
            probeStandardPaths: false,
            analyzeJs: false,
            extractContent: false,
            checkExternalLinks: false,
          },
        }),
      });
      const concurrentStartResponsePromise = fetch(`${ui.url}/api/scans`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: ui.url },
        body: JSON.stringify({
          targetUrl: `${fixture.baseUrl}/slow`,
          allowPrivateHosts: true,
          limits: { maxPages: 1, maxDepth: 0, concurrency: 1, rateLimitMs: 0 },
          recon: {
            respectRobotsTxt: false,
            useSitemap: false,
            probeStandardPaths: false,
            analyzeJs: false,
            extractContent: false,
            checkExternalLinks: false,
          },
        }),
      });
      const [startResponse, concurrentStartResponse] = await Promise.all([
        startResponsePromise,
        concurrentStartResponsePromise,
      ]);
      expect(startResponse.status).toBe(202);
      const startedJob = await startResponse.json() as { scanId: string };
      expect(startedJob.scanId).toBeTruthy();
      expect(concurrentStartResponse.status).toBe(202);
      const concurrentJob = await concurrentStartResponse.json() as { scanId: string };
      expect(concurrentJob.scanId).toBeTruthy();
      expect(concurrentJob.scanId).not.toBe(startedJob.scanId);

      const activeScansResponse = await fetch(`${ui.url}/api/scans`);
      const activeIds = (await activeScansResponse.json()).scans
        .filter((scan: { active: boolean }) => scan.active)
        .map((scan: { scanId: string }) => scan.scanId);
      expect(activeIds).toContain(startedJob.scanId);
      expect(activeIds).toContain(concurrentJob.scanId);

      const concurrentCancelResponse = await fetch(`${ui.url}/api/scans/${concurrentJob.scanId}/cancel`, {
        method: 'POST',
      });
      expect(concurrentCancelResponse.status).toBe(200);

      const liveEventsResponse = await fetch(`${ui.url}/api/scans/${startedJob.scanId}/events`);
      expect(liveEventsResponse.status).toBe(200);
      expect(liveEventsResponse.headers.get('content-type')).toContain('text/event-stream');
      const eventReader = liveEventsResponse.body?.getReader();
      expect(eventReader).toBeDefined();
      const decoder = new TextDecoder();
      let liveEvents = '';
      while (!liveEvents.includes('"type":"started"')) {
        const next = await eventReader!.read();
        expect(next.done).toBe(false);
        liveEvents += decoder.decode(next.value, { stream: true });
      }
      while (!liveEvents.includes('"type":"page"')) {
        const next = await eventReader!.read();
        expect(next.done).toBe(false);
        liveEvents += decoder.decode(next.value, { stream: true });
      }

      const cancelResponse = await fetch(`${ui.url}/api/scans/${startedJob.scanId}/cancel`, { method: 'POST' });
      expect(cancelResponse.status).toBe(200);
      expect((await cancelResponse.json()).status).toBe('paused');
      while (!liveEvents.includes('"type":"paused"')) {
        const next = await eventReader!.read();
        if (next.done) break;
        liveEvents += decoder.decode(next.value, { stream: true });
      }
      eventReader!.releaseLock();
      expect(liveEvents).toContain('"type":"paused"');

      const pausedDetailResponse = await fetch(`${ui.url}/api/scans/${startedJob.scanId}`);
      expect(pausedDetailResponse.status).toBe(200);
      const pausedDetail = await pausedDetailResponse.json();
      expect(pausedDetail.active).toBe(false);
      expect(pausedDetail.result.session.status).toBe('paused');

      const resumeResponse = await fetch(`${ui.url}/api/scans/${startedJob.scanId}/resume`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ maxPages: 20 }),
      });
      expect(resumeResponse.status).toBe(202);

      const resumedEventsResponse = await fetch(`${ui.url}/api/scans/${startedJob.scanId}/events`);
      expect(resumedEventsResponse.status).toBe(200);
      const resumedEvents = await resumedEventsResponse.text();
      expect(resumedEvents).toContain('"type":"started"');
      expect(resumedEvents).toContain('"type":"page"');
      expect(resumedEvents).toContain('"type":"completed"');

      const terminalReplayResponse = await fetch(`${ui.url}/api/scans/${startedJob.scanId}/events`);
      expect(terminalReplayResponse.status).toBe(200);
      const terminalReplay = await terminalReplayResponse.text();
      expect(terminalReplay).toContain('"type":"completed"');
      expect(terminalReplay.match(/"type":"completed"/g)).toHaveLength(1);

      const listResponse = await fetch(`${ui.url}/api/scans`);
      const listedScan = (await listResponse.json()).scans.find(
        (scan: { scanId: string }) => scan.scanId === startedJob.scanId,
      );
      expect(listedScan.status).toBe('completed');
      expect(listedScan.active).toBe(false);

      const detailResponse = await fetch(`${ui.url}/api/scans/${startedJob.scanId}`);
      const detail = await detailResponse.json();
      expect(detail.result.session.status).toBe('completed');
      expect(detail.active).toBe(false);
      expect(detail.result.pages.length).toBeGreaterThan(1);
      expect(detail.result.pages.every((page: { depth: number }) => page.depth <= 1)).toBe(true);

      for (const format of ['json', 'md', 'html']) {
        const reportResponse = await fetch(`${ui.url}/api/scans/${startedJob.scanId}/report?format=${format}`);
        expect(reportResponse.status).toBe(200);
        expect(reportResponse.headers.get('content-disposition')).toContain(
          `attachment; filename="report-${startedJob.scanId}.${format}`,
        );
        const content = await reportResponse.text();
        expect(content.length).toBeGreaterThan(0);
        if (format === 'json') {
          expect(JSON.parse(content).session.scanId).toBe(startedJob.scanId);
        }
      }

      const invalidFormat = await fetch(`${ui.url}/api/scans/${startedJob.scanId}/report?format=pdf`);
      expect(invalidFormat.status).toBe(400);
      expect((await invalidFormat.json()).code).toBe('BAD_FORMAT');

      await ui.close();
      ui = undefined;
      unlinkSync(dbPath);
      expect(existsSync(dbPath)).toBe(false);
    } finally {
      await ui?.close();
      await fixture.close();
      await rm(tempDir, { recursive: true, force: true });
    }
  });
});
