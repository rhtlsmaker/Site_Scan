import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { startUiServer } from '../../src/ui/index.js';
import type { AttackDetailResponse, AttackJobInfo } from '../../src/types/ui.js';
import { startActiveFixture } from '../fixtures/active-server.js';
import type { ActiveFixtureHandle } from '../fixtures/active-server.js';

describe('attack scan UI API', () => {
  let fixture: ActiveFixtureHandle;
  let directory: string;
  let ui: Awaited<ReturnType<typeof startUiServer>>;

  beforeAll(async () => {
    fixture = await startActiveFixture();
    directory = await mkdtemp(join(tmpdir(), 'site-scan-attack-ui-'));
    ui = await startUiServer({
      host: '127.0.0.1',
      port: 0,
      dbPath: join(directory, 'scans.sqlite'),
    });
  });

  afterAll(async () => {
    await ui?.close();
    await fixture?.close();
    await rm(directory, { recursive: true, force: true });
  });

  it('starts, streams, completes, lists, and exports an active scan', async () => {
    const start = await fetch(`${ui.url}/api/attacks`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: ui.url },
      body: JSON.stringify({
        targetUrl: fixture.baseUrl,
        allowPrivateHosts: true,
        intensity: 'light',
        maxRequests: 40,
        rateLimitMs: 0,
        concurrency: 2,
        timeoutMs: 5000,
      }),
    });
    expect(start.status).toBe(202);
    const job = (await start.json()) as AttackJobInfo;
    expect(job.active).toBe(true);
    expect(job.attackId).toMatch(/^attack-/);

    let detail: AttackDetailResponse | undefined;
    for (let attempt = 0; attempt < 300; attempt += 1) {
      const response = await fetch(`${ui.url}/api/attacks/${encodeURIComponent(job.attackId)}`);
      expect(response.status).toBe(200);
      detail = (await response.json()) as AttackDetailResponse;
      if (!detail.job.active) break;
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
    expect(detail?.job.active).toBe(false);
    expect(detail?.job.status).toBe('completed');
    expect(detail?.result?.findings.length).toBeGreaterThan(0);
    expect(detail?.result?.summary.total).toBe(detail?.result?.findings.length);

    const report = await fetch(`${ui.url}/api/attacks/${encodeURIComponent(job.attackId)}/report?format=html`);
    expect(report.status).toBe(200);
    expect(report.headers.get('content-type')).toContain('text/html');
    const html = await report.text();
    expect(html).toContain('SiteScan active security report');
    expect(html).not.toMatch(/<script\s+src=/i);

    const list = await fetch(`${ui.url}/api/attacks`);
    expect(list.status).toBe(200);
    const listed = (await list.json()) as { attacks: AttackJobInfo[] };
    expect(listed.attacks.some((entry) => entry.attackId === job.attackId)).toBe(true);
  }, 30_000);

  it('rejects invalid attack options and unknown ids', async () => {
    const invalid = await fetch(`${ui.url}/api/attacks`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: ui.url },
      body: JSON.stringify({ targetUrl: 'ftp://example.invalid/', allowPrivateHosts: true }),
    });
    expect(invalid.status).toBe(400);

    const missing = await fetch(`${ui.url}/api/attacks/attack-missing`);
    expect(missing.status).toBe(404);
  });
});
