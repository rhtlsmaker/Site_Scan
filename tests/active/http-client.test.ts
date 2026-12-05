import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { runActiveScan } from '../../src/active/engine.js';
import { sanitizeEvidence } from '../../src/active/evidence.js';
import { ActiveHttpClient, RequestBudgetExceededError } from '../../src/active/http-client.js';
import { ActiveScope, ScopeViolationError } from '../../src/active/scope.js';
import type { ActiveScanOptions } from '../../src/active/types.js';
import { FIXTURE_JWT_NONE, startActiveFixture } from '../fixtures/active-server.js';
import type { ActiveFixtureHandle } from '../fixtures/active-server.js';

let fixture: ActiveFixtureHandle;

function client(maxRequests = 20): ActiveHttpClient {
  return new ActiveHttpClient(new ActiveScope(fixture.baseUrl, [], true), {
    maxRequests,
    rateLimitMs: 0,
    concurrency: 2,
    timeoutMs: 2000,
    maxBodyBytes: 1024 * 1024,
  });
}

beforeAll(async () => {
  fixture = await startActiveFixture();
});

afterAll(async () => {
  await fixture.close();
});

describe('active HTTP safety controls', () => {
  it('blocks direct out-of-scope hosts and out-of-scope redirects', async () => {
    const scoped = client();
    await expect(scoped.request('http://outside.invalid/')).rejects.toBeInstanceOf(ScopeViolationError);
    expect(scoped.requestsUsed).toBe(0);
    await expect(scoped.request(`${fixture.baseUrl}/external-redirect`)).rejects.toBeInstanceOf(ScopeViolationError);
    expect(scoped.requestsUsed).toBe(1);
  });

  it('blocks loopback targets unless private hosts are explicitly enabled', async () => {
    const blocked = new ActiveHttpClient(new ActiveScope(fixture.baseUrl), {
      maxRequests: 1,
      rateLimitMs: 0,
      concurrency: 1,
      timeoutMs: 1000,
      maxBodyBytes: 1024,
    });
    await expect(blocked.request(fixture.baseUrl)).rejects.toBeInstanceOf(ScopeViolationError);
    expect(blocked.requestsUsed).toBe(0);
    await expect(client(1).request(fixture.baseUrl)).resolves.toMatchObject({ status: 200 });
  });

  it('blocks IPv4-mapped IPv6 loopback and honors explicit allowed hosts', () => {
    const blocked = new ActiveScope('http://[::ffff:127.0.0.1]/');
    expect(() => blocked.parse('http://[::ffff:127.0.0.1]/')).toThrow(ScopeViolationError);
    const scoped = new ActiveScope('https://target.invalid/', ['api.target.invalid'], false);
    expect(() => scoped.parse('https://api.target.invalid/v1')).not.toThrow();
    expect(() => scoped.parse('https://other.invalid/')).toThrow(ScopeViolationError);
  });

  it('honors an already-aborted request signal', async () => {
    const controller = new AbortController();
    controller.abort();
    const scoped = new ActiveHttpClient(new ActiveScope(fixture.baseUrl, [], true), {
      maxRequests: 2,
      rateLimitMs: 0,
      concurrency: 1,
      timeoutMs: 1000,
      maxBodyBytes: 1024,
      signal: controller.signal,
    });
    await expect(scoped.request(fixture.baseUrl)).rejects.toMatchObject({ name: 'AbortError' });
    expect(scoped.requestsUsed).toBe(0);
  });

  it('enforces the hard request budget', async () => {
    const limited = client(1);
    await limited.request(fixture.baseUrl);
    await expect(limited.request(`${fixture.baseUrl}/robots.txt`)).rejects.toBeInstanceOf(RequestBudgetExceededError);
    expect(limited.requestsUsed).toBe(1);
  });

  it('maintains a session cookie jar', async () => {
    const scoped = client();
    await scoped.request(fixture.baseUrl);
    expect(scoped.jar.header(fixture.baseUrl)).toContain('fixture_session=abc123');
    expect(scoped.jar.header(fixture.baseUrl)).toContain('auth_jwt=');
  });
});

describe('active scan behavior', () => {
  it('skips destructive methods unless explicitly enabled', async () => {
    fixture.requestLog.length = 0;
    await runActiveScan({
      targetUrl: fixture.baseUrl,
      allowPrivateHosts: true,
      probes: ['http-methods'],
      maxRequests: 40,
      rateLimitMs: 0,
    });
    expect(fixture.requestLog.some((entry) => ['PUT', 'DELETE', 'PATCH'].includes(entry.method))).toBe(false);

    fixture.requestLog.length = 0;
    await runActiveScan({
      targetUrl: fixture.baseUrl,
      allowPrivateHosts: true,
      probes: ['http-methods'],
      destructive: true,
      maxRequests: 60,
      rateLimitMs: 0,
    });
    expect(fixture.requestLog.some((entry) => entry.method === 'PUT')).toBe(true);
    expect(fixture.requestLog.some((entry) => entry.method === 'DELETE')).toBe(true);
    expect(fixture.requestLog.some((entry) => entry.method === 'PATCH')).toBe(true);
  });

  it('stops the engine at the configured budget', async () => {
    const result = await runActiveScan({
      targetUrl: fixture.baseUrl,
      allowPrivateHosts: true,
      intensity: 'aggressive',
      maxRequests: 5,
      rateLimitMs: 0,
    });
    expect(result.requestsUsed).toBe(5);
    expect(result.budgetExhausted).toBe(true);
  });

  it('produces deterministic finding IDs despite randomized canaries', async () => {
    const options: ActiveScanOptions = {
      targetUrl: fixture.baseUrl,
      allowPrivateHosts: true,
      probes: ['reflected-xss'],
      maxRequests: 60,
      rateLimitMs: 0,
    };
    const first = await runActiveScan(options);
    const second = await runActiveScan(options);
    expect(first.findings.length).toBeGreaterThan(0);
    expect(first.findings.map((finding) => finding.id)).toEqual(second.findings.map((finding) => finding.id));
    const ordering = first.findings.map((finding) => `${finding.probe}|${finding.url}|${finding.method}|${finding.title}|${finding.id}`);
    expect(ordering).toEqual([...ordering].sort((a, b) => a.localeCompare(b)));
  });
});

describe('evidence handling', () => {
  it('redacts secrets and JWTs, escapes markup, and bounds evidence', () => {
    const jwt = 'eyJhbGciOiJIUzI1NiJ9.eyJhZG1pbiI6dHJ1ZX0.c2lnbmF0dXJl';
    const sanitized = sanitizeEvidence(`<script>token=super-secret authorization: Bearer ${jwt}</script>${'x'.repeat(800)}`);
    expect(sanitized).toContain('&lt;script&gt;');
    expect(sanitized).toContain('token=[REDACTED]');
    expect(sanitized).toContain('authorization: [REDACTED]');
    expect(sanitized).not.toContain(jwt);
    expect(sanitized.length).toBeLessThanOrEqual(500);
    expect(sanitizeEvidence(FIXTURE_JWT_NONE)).toBe('[REDACTED_JWT]');
    expect(sanitizeEvidence('{"apiKey":"json-secret"}')).toBe('{&quot;apiKey&quot;:&quot;[REDACTED]&quot;}');
  });
});
