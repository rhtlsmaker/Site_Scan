import { existsSync, unlinkSync } from 'node:fs';
import { mkdtemp, mkdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { startTestServer } from '../fixtures/test-server.js';
import { startUiServer } from '../../src/ui/index.js';

describe('site monitor HTTP integration', () => {
  it('checks multiple sites, streams updates, serves snapshots, and closes SQLite handles', async () => {
    const tempDir = await mkdtemp(join(tmpdir(), 'site-scan-monitor-'));
    const staticDir = join(tempDir, 'web');
    const dbPath = join(tempDir, 'monitor.sqlite');
    await mkdir(staticDir);
    await writeFile(join(staticDir, 'index.html'), '<div id="root"></div>');
    const fixture = await startTestServer();
    let ui: Awaited<ReturnType<typeof startUiServer>> | undefined;

    try {
      ui = await startUiServer({ host: '127.0.0.1', port: 0, dbPath, staticDir });
      const base = ui.url;

      const addTarget = async (target: {
        name: string;
        url: string;
        expectedKeyword?: string;
      }) => fetch(`${base}/api/monitors`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          ...target,
          intervalSec: 1,
          timeoutMs: 2000,
          allowPrivateHosts: true,
        }),
      });

      const healthyResponse = await addTarget({
        name: 'Demo Home',
        url: fixture.baseUrl,
        expectedKeyword: 'SiteScan',
      });
      const failedResponse = await addTarget({
        name: 'Server Error',
        url: `${fixture.baseUrl}/server-error`,
      });
      const keywordResponse = await addTarget({
        name: 'Keyword Check',
        url: fixture.baseUrl,
        expectedKeyword: 'phrase-that-is-not-on-the-page',
      });
      const framedResponse = await addTarget({
        name: 'Frame Guard',
        url: `${fixture.baseUrl}/about`,
      });

      expect(healthyResponse.status).toBe(201);
      expect(failedResponse.status).toBe(201);
      expect(keywordResponse.status).toBe(201);
      expect(framedResponse.status).toBe(201);
      const healthyTarget = await healthyResponse.json() as { id: string };
      const failedTarget = await failedResponse.json() as { id: string };
      const keywordTarget = await keywordResponse.json() as { id: string };
      const framedTarget = await framedResponse.json() as { id: string };

      const initialListResponse = await fetch(`${base}/api/monitors`);
      expect(initialListResponse.status).toBe(200);
      const initialList = await initialListResponse.json();
      expect(initialList.overview.totalSites).toBe(4);
      expect(initialList.monitors).toHaveLength(4);
      const healthySummary = initialList.monitors.find(
        (monitor: { target: { id: string } }) => monitor.target.id === healthyTarget.id,
      );
      const failedSummary = initialList.monitors.find(
        (monitor: { target: { id: string } }) => monitor.target.id === failedTarget.id,
      );
      const keywordSummary = initialList.monitors.find(
        (monitor: { target: { id: string } }) => monitor.target.id === keywordTarget.id,
      );
      const framedSummary = initialList.monitors.find(
        (monitor: { target: { id: string } }) => monitor.target.id === framedTarget.id,
      );
      expect(healthySummary.latestCheck.statusCode).toBe(200);
      expect(healthySummary.latestCheck.healthy).toBe(true);
      expect(healthySummary.latestCheck.keywordMatched).toBe(true);
      expect(failedSummary.latestCheck.statusCode).toBe(500);
      expect(failedSummary.latestCheck.healthy).toBe(false);
      expect(keywordSummary.latestCheck.statusCode).toBe(200);
      expect(keywordSummary.latestCheck.healthy).toBe(false);
      expect(keywordSummary.latestCheck.keywordMatched).toBe(false);
      expect(framedSummary.latestCheck.frameBlocked).toBe(true);
      expect(framedSummary.latestCheck.title).toContain('About');

      const eventResponse = await fetch(`${base}/api/monitors/events`);
      expect(eventResponse.status).toBe(200);
      expect(eventResponse.headers.get('content-type')).toContain('text/event-stream');
      const eventReader = eventResponse.body?.getReader();
      expect(eventReader).toBeDefined();
      const manualCheckResponse = await fetch(`${base}/api/monitors/${healthyTarget.id}/check`, { method: 'POST' });
      expect(manualCheckResponse.status).toBe(200);
      expect((await manualCheckResponse.json()).check.healthy).toBe(true);
      const decoder = new TextDecoder();
      let sseBuffer = '';
      for (let step = 0; step < 4 && !sseBuffer.includes('"type":"check"'); step += 1) {
        const eventChunk = await eventReader!.read();
        expect(eventChunk.done).toBe(false);
        sseBuffer += decoder.decode(eventChunk.value, { stream: true });
      }
      expect(sseBuffer).toContain(': connected');
      expect(sseBuffer).toContain('"type":"check"');
      await eventReader!.cancel();

      const checkAllResponse = await fetch(`${base}/api/monitors/check-all`, { method: 'POST' });
      expect(checkAllResponse.status).toBe(200);
      const checkedAll = await checkAllResponse.json();
      expect(checkedAll.overview.totalSites).toBe(4);
      expect(checkedAll.overview.healthySites).toBe(2);
      expect(checkedAll.overview.statusCounts.s2xx).toBeGreaterThan(0);
      expect(checkedAll.overview.statusCounts.s5xx).toBeGreaterThan(0);

      const snapshotResponse = await fetch(`${base}/api/monitors/${healthyTarget.id}/snapshot`);
      expect(snapshotResponse.status).toBe(200);
      expect(snapshotResponse.headers.get('content-type')).toContain('text/html');
      expect(snapshotResponse.headers.get('content-security-policy')).toBe(
        "default-src 'none'; style-src 'unsafe-inline'; img-src * data:;",
      );
      expect(snapshotResponse.headers.get('x-content-type-options')).toBe('nosniff');
      expect(await snapshotResponse.text()).toContain('SiteScan Demo Home');

      const allLogsResponse = await fetch(`${base}/api/monitors/${failedTarget.id}/logs?status=down`);
      expect(allLogsResponse.status).toBe(200);
      const downLogs = await allLogsResponse.json();
      expect(downLogs.totalCount).toBeGreaterThanOrEqual(2);
      expect(downLogs.downCount).toBe(downLogs.totalCount);
      expect(downLogs.logs[0].statusCode).toBe(500);
      const futureFrom = new Date(Date.now() + 3600_000).toISOString();
      const emptyWindowResponse = await fetch(`${base}/api/monitors/${failedTarget.id}/logs?from=${encodeURIComponent(futureFrom)}`);
      expect(emptyWindowResponse.status).toBe(200);
      expect((await emptyWindowResponse.json()).totalCount).toBe(0);
      const badLogsStatus = await fetch(`${base}/api/monitors/${failedTarget.id}/logs?status=invalid`);
      expect(badLogsStatus.status).toBe(400);

      const invalidUrl = await fetch(`${base}/api/monitors`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: 'Invalid URL',
          url: 'file:///etc/passwd',
          intervalSec: 60,
          timeoutMs: 1000,
          allowPrivateHosts: true,
        }),
      });
      expect(invalidUrl.status).toBe(400);

      const blockedPrivateHost = await fetch(`${base}/api/monitors`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: 'Blocked localhost',
          url: fixture.baseUrl,
          intervalSec: 60,
          timeoutMs: 1000,
          allowPrivateHosts: false,
        }),
      });
      expect(blockedPrivateHost.status).toBe(400);

      const csrfDelete = await fetch(`${base}/api/monitors/${keywordTarget.id}`, {
        method: 'DELETE',
        headers: { Origin: 'https://evil.example' },
      });
      expect(csrfDelete.status).toBe(403);

      const togglePaused = await fetch(`${base}/api/monitors/${healthyTarget.id}/toggle`, { method: 'POST' });
      expect(togglePaused.status).toBe(200);
      expect((await togglePaused.json()).target.paused).toBe(true);
      const toggleResumed = await fetch(`${base}/api/monitors/${healthyTarget.id}/toggle`, { method: 'POST' });
      expect((await toggleResumed.json()).target.paused).toBe(false);

      const updateAllInterval = await fetch(`${base}/api/monitors/interval`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ intervalSec: 5 }),
      });
      expect(updateAllInterval.status).toBe(200);
      const afterInterval = await updateAllInterval.json();
      expect(afterInterval.monitors.every((m: { target: { intervalSec: number } }) => m.target.intervalSec === 5)).toBe(true);

      const updateOneInterval = await fetch(`${base}/api/monitors/${healthyTarget.id}/interval`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ intervalSec: 1 }),
      });
      expect(updateOneInterval.status).toBe(200);
      expect((await updateOneInterval.json()).target.intervalSec).toBe(1);

      for (const response of [
        await fetch(`${base}/api/monitors/missing/check`, { method: 'POST' }),
        await fetch(`${base}/api/monitors/missing/toggle`, { method: 'POST' }),
        await fetch(`${base}/api/monitors/missing`, { method: 'DELETE' }),
        await fetch(`${base}/api/monitors/missing/snapshot`),
      ]) {
        expect(response.status).toBe(404);
      }

      const deleteResponse = await fetch(`${base}/api/monitors/${failedTarget.id}`, { method: 'DELETE' });
      expect(deleteResponse.status).toBe(200);
      expect(await deleteResponse.json()).toEqual({ deleted: true, id: failedTarget.id });
      const finalList = await fetch(`${base}/api/monitors`).then((response) => response.json());
      expect(finalList.overview.totalSites).toBe(3);
      expect(finalList.monitors.some((monitor: { target: { id: string } }) => monitor.target.id === failedTarget.id)).toBe(false);

      await new Promise((resolve) => setTimeout(resolve, 1100));
      const scheduledList = await fetch(`${base}/api/monitors`).then((response) => response.json());
      const scheduledTarget = scheduledList.monitors.find(
        (monitor: { target: { id: string } }) => monitor.target.id === healthyTarget.id,
      );
      expect(scheduledTarget.recentChecks.length).toBeGreaterThan(1);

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

  it('pre-registers monitors from monitors.json and keeps additions/deletions synced', async () => {
    const tempDir = await mkdtemp(join(tmpdir(), 'site-scan-seed-'));
    const staticDir = join(tempDir, 'web');
    const dbPath = join(tempDir, 'monitor.sqlite');
    const monitorsFilePath = join(tempDir, 'monitors.json');
    await mkdir(staticDir);
    await writeFile(join(staticDir, 'index.html'), '<div id="root"></div>');
    const fixture = await startTestServer();
    let ui: Awaited<ReturnType<typeof startUiServer>> | undefined;

    try {
      await writeFile(monitorsFilePath, `// 사전 등록 주석 테스트\n/* 블록 주석 */\n${JSON.stringify([
        { name: 'Pre-registered Home', url: fixture.baseUrl, intervalSec: 30, timeoutMs: 2000, allowPrivateHosts: true },
      ], null, 2)}`);

      ui = await startUiServer({ host: '127.0.0.1', port: 0, dbPath, staticDir, monitorsFilePath });
      const firstList = await fetch(`${ui.url}/api/monitors`).then((r) => r.json());
      expect(firstList.monitors).toHaveLength(1);
      expect(firstList.monitors[0].target.name).toBe('Pre-registered Home');

      const added = await fetch(`${ui.url}/api/monitors`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: 'Added In UI',
          url: `${fixture.baseUrl}/about`,
          intervalSec: 15,
          timeoutMs: 2000,
          allowPrivateHosts: true,
        }),
      });
      expect(added.status).toBe(201);
      await ui.close();
      ui = undefined;

      // Restarting keeps both monitors without duplicating
      ui = await startUiServer({ host: '127.0.0.1', port: 0, dbPath, staticDir, monitorsFilePath });
      const secondList = await fetch(`${ui.url}/api/monitors`).then((r) => r.json());
      expect(secondList.monitors).toHaveLength(2);
    } finally {
      await ui?.close();
      await fixture.close();
      await rm(tempDir, { recursive: true, force: true });
    }
  });
});
