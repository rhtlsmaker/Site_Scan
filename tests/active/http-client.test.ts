import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { runActiveScan } from '../../src/active/engine.js';
import { sanitizeEvidence } from '../../src/active/evidence.js';
import { ActiveHttpClient, RequestBudgetExceededError } from '../../src/active/http-client.js';
import { ActiveScope, ScopeViolationError } from '../../src/active/scope.js';
import type { ActiveScanOptions } from '../../src/active/types.js';
import { isPrivateHost } from '../../src/crawler/url-utils.js';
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
    expect(() => new ActiveScope('http://[0:0:0:0:0:ffff:127.0.0.1]/').parse('http://[0:0:0:0:0:ffff:127.0.0.1]/')).toThrow(ScopeViolationError);
    expect(isPrivateHost('fe80::1%eth0')).toBe(true);
    expect(isPrivateHost('[fe80::1%25eth0]')).toBe(true);
    expect(isPrivateHost('0.1.2.3')).toBe(true);
    expect(isPrivateHost('100.64.0.1')).toBe(true);
    expect(isPrivateHost('100.127.255.254')).toBe(true);
    expect(isPrivateHost('100.63.255.255')).toBe(false);
    expect(isPrivateHost('100.128.0.0')).toBe(false);
    expect(isPrivateHost('0:0:0:0:0:ffff:127.0.0.1')).toBe(true);
    expect(isPrivateHost('0000:0000:0000:0000:0000:ffff:10.0.0.1')).toBe(true);
    expect(isPrivateHost('0:0:0:0:0:ffff:7f00:1')).toBe(true);
    expect(isPrivateHost('0:0:0:0:0:ffff:93.184.216.34')).toBe(false);
    const scoped = new ActiveScope('https://target.invalid/', ['api.target.invalid'], false);
    expect(() => scoped.parse('https://api.target.invalid/v1')).not.toThrow();
    expect(() => scoped.parse('https://other.invalid/')).toThrow(ScopeViolationError);
  });

  it('catches malformed redirect Location headers and skips out-of-scope redirects during discovery', async () => {
    const server = http.createServer((req, res) => {
      const pathname = new URL(req.url ?? '/', 'http://127.0.0.1').pathname;
      if (pathname === '/malformed-redirect') {
        res.writeHead(302, { Location: 'http://[::1' });
        res.end();
        return;
      }
      if (pathname === '/') {
        res.writeHead(200, { 'Content-Type': 'text/html' });
        res.end('<!doctype html><html><head><script src="/app.js"></script></head><body><a href="/xss?q=1">XSS</a></body></html>');
        return;
      }
      if (pathname === '/robots.txt' || pathname === '/.well-known/security.txt' || pathname === '/security.txt' || pathname === '/app.js') {
        res.writeHead(302, { Location: 'https://outside.invalid/redirected' });
        res.end();
        return;
      }
      if (pathname === '/xss') {
        const q = new URL(req.url ?? '/', 'http://127.0.0.1').searchParams.get('q') ?? '';
        res.writeHead(200, { 'Content-Type': 'text/html' });
        res.end(`<!doctype html><html><body><div>${q}</div></body></html>`);
        return;
      }
      res.writeHead(404);
      res.end();
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    try {
      const localClient = new ActiveHttpClient(new ActiveScope(base, [], true), {
        maxRequests: 10,
        rateLimitMs: 0,
        concurrency: 2,
        timeoutMs: 2000,
        maxBodyBytes: 4096,
      });
      await expect(localClient.request(`${base}/malformed-redirect`)).rejects.toBeInstanceOf(ScopeViolationError);

      const scanResult = await runActiveScan({
        targetUrl: `${base}/`,
        allowPrivateHosts: true,
        probes: ['reflected-xss'],
        maxRequests: 30,
        rateLimitMs: 0,
      });
      expect(scanResult.errors).toEqual([]);
      expect(scanResult.findings.length).toBeGreaterThan(0);
    } finally {
      server.closeAllConnections();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  it('reads bodies incrementally up to maxBodyBytes, enforces wall-clock TRACE timeout, reserves budget before rate limit, and aborts queued waiters', async () => {
    const server = http.createServer((req, res) => {
      if (req.method === 'TRACE') {
        res.writeHead(200, { 'Content-Type': 'message/http' });
        const interval = setInterval(() => {
          res.write('a');
        }, 40);
        req.on('close', () => clearInterval(interval));
        return;
      }
      const pathname = new URL(req.url ?? '/', 'http://127.0.0.1').pathname;
      if (pathname === '/large') {
        res.writeHead(200, { 'Content-Type': 'text/plain' });
        res.write('1234567890');
        res.write('abcdefghij');
        res.end('zzzzzzzzzz');
        return;
      }
      if (pathname === '/slow') {
        setTimeout(() => {
          res.writeHead(200, { 'Content-Type': 'text/plain' });
          res.end('ok');
        }, 300);
        return;
      }
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      res.end('ok');
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    try {
      const boundedClient = new ActiveHttpClient(new ActiveScope(base, [], true), {
        maxRequests: 10,
        rateLimitMs: 0,
        concurrency: 2,
        timeoutMs: 150,
        maxBodyBytes: 12,
      });
      const largeResponse = await boundedClient.request(`${base}/large`);
      expect(largeResponse.truncated).toBe(true);
      expect(largeResponse.body).toBe('1234567890ab');

      await expect(boundedClient.request(`${base}/`, { method: 'TRACE' })).rejects.toMatchObject({ name: 'TimeoutError' });

      // Reserve budget before waiting on rate limit: second concurrent request fails immediately without waiting
      const rateGated = new ActiveHttpClient(new ActiveScope(base, [], true), {
        maxRequests: 1,
        rateLimitMs: 200,
        concurrency: 2,
        timeoutMs: 1000,
        maxBodyBytes: 1024,
      });
      const [first, second] = await Promise.allSettled([
        rateGated.request(`${base}/`),
        rateGated.request(`${base}/`),
      ]);
      expect(first.status === 'fulfilled' || second.status === 'fulfilled').toBe(true);
      expect(first.status === 'rejected' || second.status === 'rejected').toBe(true);
      expect(rateGated.requestsUsed).toBe(1);

      // Abort queued waiter while concurrency slot is full
      const abortController = new AbortController();
      const queuedClient = new ActiveHttpClient(new ActiveScope(base, [], true), {
        maxRequests: 5,
        rateLimitMs: 0,
        concurrency: 1,
        timeoutMs: 1000,
        maxBodyBytes: 1024,
        signal: abortController.signal,
      });
      const inFlight = queuedClient.request(`${base}/slow`);
      const queued = queuedClient.request(`${base}/`);
      setTimeout(() => abortController.abort(), 30);
      await expect(queued).rejects.toMatchObject({ name: 'AbortError' });
      await expect(inFlight).rejects.toMatchObject({ name: 'AbortError' });
    } finally {
      server.closeAllConnections();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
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
  it('redacts secrets and JWTs, preserves text, and bounds evidence', () => {
    const jwt = 'eyJhbGciOiJIUzI1NiJ9.eyJhZG1pbiI6dHJ1ZX0.c2lnbmF0dXJl';
    const sanitized = sanitizeEvidence(`<script>token=super-secret authorization: Bearer ${jwt}</script>${'x'.repeat(800)}`);
    expect(sanitized).toContain('<script>');
    expect(sanitized).not.toContain('&lt;script&gt;');
    expect(sanitized).toContain('token=[REDACTED]');
    expect(sanitized).toContain('authorization: [REDACTED]');
    expect(sanitized).not.toContain(jwt);
    expect(sanitized.length).toBeLessThanOrEqual(500);
    expect(sanitizeEvidence(FIXTURE_JWT_NONE)).toBe('[REDACTED_JWT]');
    expect(sanitizeEvidence('{"apiKey":"json-secret"}')).toBe('{"apiKey":"[REDACTED]"}');
    const bearer = sanitizeEvidence('Authorization: Bearer sk_live_super_secret_token');
    expect(bearer).not.toContain('sk_live_super_secret_token');
    expect(bearer).toContain('[REDACTED]');
    const basic = sanitizeEvidence('Authorization: Basic dXNlcjpwYXNzd29yZA==');
    expect(basic).not.toContain('dXNlcjpwYXNzd29yZA==');
    expect(basic).toContain('[REDACTED]');
  });
});
