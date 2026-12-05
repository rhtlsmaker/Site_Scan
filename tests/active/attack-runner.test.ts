import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { runActiveScan } from '../../src/active/engine.js';
import type { ActiveScanResult } from '../../src/active/types.js';
import { renderActiveHtml, runAttack } from '../../src/app/attack-runner.js';
import { createCli } from '../../src/app/cli.js';
import { startActiveFixture } from '../fixtures/active-server.js';
import type { ActiveFixtureHandle } from '../fixtures/active-server.js';

let fixture: ActiveFixtureHandle;
let directory: string;

beforeAll(async () => {
  fixture = await startActiveFixture();
  directory = await mkdtemp(join(tmpdir(), 'site-scan-active-reports-'));
});

afterEach(() => {
  vi.restoreAllMocks();
});

afterAll(async () => {
  await fixture.close();
  await rm(directory, { recursive: true, force: true });
});

describe('active reports and CLI', () => {
  it('writes JSON, Markdown, and standalone HTML reports', async () => {
    const { result, artifacts } = await runAttack({
      targetUrl: fixture.baseUrl,
      allowPrivateHosts: true,
      probes: ['waf-fingerprint'],
      maxRequests: 30,
      rateLimitMs: 0,
      reportDir: directory,
    });
    expect(result.findings.length).toBeGreaterThan(0);
    const json = JSON.parse(await readFile(artifacts.jsonPath, 'utf8')) as ActiveScanResult;
    expect(json.summary.total).toBe(result.findings.length);
    expect(await readFile(artifacts.markdownPath, 'utf8')).toContain('# SiteScan active security report');
    const html = await readFile(artifacts.htmlPath, 'utf8');
    expect(html).toContain('<!doctype html>');
    expect(html).toContain('SiteScan active security report');
    expect(html).not.toMatch(/<script\s+src=/i);
  });

  it('escapes finding fields when rendering standalone HTML', () => {
    const payload = '<img src=x onerror=alert(1)>';
    const result: ActiveScanResult = {
      targetUrl: 'https://example.invalid/',
      intensity: 'light',
      startedAt: '2026-01-01T00:00:00.000Z',
      completedAt: '2026-01-01T00:00:01.000Z',
      status: 'completed',
      budgetExhausted: false,
      requestsUsed: 1,
      errors: [{ probe: payload, message: payload }],
      summary: { total: 1, critical: 0, high: 1, medium: 0, low: 0, info: 0, requestsUsed: 1, durationMs: 1000 },
      findings: [{
        id: 'act_test',
        probe: 'reflected-xss',
        severity: 'high',
        confidence: 'high',
        title: payload,
        description: payload,
        url: 'https://example.invalid/?q=1',
        method: 'GET',
        requestEvidence: payload,
        responseEvidence: payload,
        remediation: payload,
        cwe: payload,
        owasp: payload,
      }],
    };
    const html = renderActiveHtml(result);
    expect(html).not.toContain(payload);
    expect(html).toContain('&lt;img src=x onerror=alert(1)&gt;');
  });

  it('parses attack options without changing existing command behavior', async () => {
    const result = await runActiveScan({
      targetUrl: fixture.baseUrl,
      allowPrivateHosts: true,
      probes: ['waf-fingerprint'],
      maxRequests: 30,
      rateLimitMs: 0,
    });
    const artifacts = { jsonPath: 'a.json', markdownPath: 'a.md', htmlPath: 'a.html' };
    const runAttackMock = vi.fn().mockResolvedValue({ result, artifacts });
    const log = vi.spyOn(console, 'log').mockImplementation(() => undefined);
    const program = createCli(undefined, { runAttack: runAttackMock });
    await program.parseAsync([
      'node', 'site-scan', 'attack', fixture.baseUrl,
      '--intensity', 'light', '--max-requests', '42', '--rate-limit', '0',
      '--concurrency', '2', '--timeout', '5000', '--allow-private-hosts',
      '--report-dir', directory, '--json',
    ]);
    expect(runAttackMock).toHaveBeenCalledWith({
      targetUrl: fixture.baseUrl,
      intensity: 'light',
      maxRequests: 42,
      rateLimitMs: 0,
      concurrency: 2,
      timeoutMs: 5000,
      allowPrivateHosts: true,
      portScan: true,
      ports: undefined,
      hiddenPages: true,
      probes: undefined,
      destructive: false,
      reportDir: directory,
    });
    expect(log).toHaveBeenCalled();
  });
});
