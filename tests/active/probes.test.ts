import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { runActiveScan } from '../../src/active/engine.js';
import type { ActiveIntensity, ActiveProbeName, ActiveScanResult } from '../../src/active/types.js';
import { startActiveFixture } from '../fixtures/active-server.js';
import type { ActiveFixtureHandle } from '../fixtures/active-server.js';
import { serviceNameForPort } from '../../src/active/probes/port-scan.js';

let fixture: ActiveFixtureHandle;

beforeAll(async () => {
  fixture = await startActiveFixture();
});

afterAll(async () => {
  await fixture.close();
});

async function scan(
  probe: ActiveProbeName,
  intensity: ActiveIntensity = 'normal',
  maxRequests = 180,
  targetUrl = fixture.baseUrl,
): Promise<ActiveScanResult> {
  const result = await runActiveScan({
    targetUrl,
    allowPrivateHosts: true,
    intensity,
    probes: [probe],
    maxRequests,
    rateLimitMs: 0,
    timeoutMs: 6000,
  });
  expect(result.errors).toEqual([]);
  return result;
}

function titles(result: ActiveScanResult): string {
  return result.findings.map((finding) => `${finding.title} ${finding.description} ${finding.responseEvidence}`).join('\n');
}

describe('active probe fixture coverage', () => {
  it('detects dangerous HTTP methods and echoed TRACE', async () => {
    const result = await scan('http-methods', 'aggressive');
    expect(titles(result)).toMatch(/TRACE|PUT|DELETE|PATCH|dangerous/i);
    expect(result.findings.some((finding) => finding.method === 'TRACE')).toBe(true);
  });

  it('detects credentialed CORS reflection and wildcard headers', async () => {
    const result = await scan('cors');
    expect(result.findings.length).toBeGreaterThan(0);
    expect(titles(result)).toMatch(/credential|reflect|wildcard/i);
  });

  it('detects query and path open redirects without following the marker', async () => {
    const result = await scan('open-redirect');
    expect(result.findings.length).toBeGreaterThan(0);
    expect(titles(result)).toContain('ssx-redirect.invalid');
    expect(titles(result)).toMatch(/scheme-relative path/i);
  });

  it('detects unencoded XSS reflection and classifies its context', async () => {
    const result = await scan('reflected-xss');
    expect(result.findings.length).toBeGreaterThan(0);
    expect(titles(result)).toMatch(/HTML body/i);
    expect(titles(result)).toMatch(/HTML attribute/i);
    expect(titles(result)).toMatch(/script/i);
  });

  it('detects error-based and boolean-differential SQL injection', async () => {
    const result = await scan('sql-injection');
    const evidence = titles(result);
    expect(evidence).toMatch(/error|MySQL|SQL syntax/i);
    expect(evidence).toMatch(/boolean|differential|true|false/i);
  });

  it('verifies aggressive time-based SQL injection against a baseline', async () => {
    const result = await scan('sql-injection', 'aggressive', 120, `${fixture.baseUrl}/sql?id=1`);
    expect(titles(result)).toMatch(/Time-based SQL injection/i);
  }, 15000);

  it('detects path traversal using operating-system file signatures', async () => {
    const result = await scan('path-traversal');
    expect(result.findings.length).toBeGreaterThan(0);
    expect(titles(result)).toMatch(/root:x:0:0|etc\/passwd|win\.ini|\[extensions\]/i);
  });

  it('validates sensitive environment exposure against a missing-path baseline', async () => {
    const result = await scan('sensitive-paths');
    expect(titles(result)).toMatch(/\.env|environment/i);
    expect(result.findings.some((finding) => finding.url.includes('.git/HEAD'))).toBe(true);
  });

  it('detects OpenAPI, Swagger UI, GraphQL introspection, and GraphiQL', async () => {
    const result = await scan('api-docs-graphql');
    const evidence = titles(result);
    expect(evidence).toMatch(/OpenAPI|Swagger/i);
    expect(evidence).toMatch(/__schema|introspection/i);
    expect(evidence).toMatch(/GraphiQL/i);
  });

  it('detects unsigned JWTs and safely reports privilege claims', async () => {
    const result = await scan('jwt-analysis');
    const evidence = titles(result);
    expect(evidence).toMatch(/none|unsigned/i);
    expect(evidence).toMatch(/admin|role|exp/i);
    expect(evidence).not.toContain('eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0');
  });

  it('fingerprints the WAF vendor', async () => {
    const result = await scan('waf-fingerprint');
    expect(titles(result)).toMatch(/Cloudflare/i);
  });

  it('detects aggressive host-header injection', async () => {
    const result = await scan('host-header-injection', 'aggressive');
    expect(titles(result)).toMatch(/ssx-host\.invalid|host header/i);
  });

  it('detects aggressive CRLF response-header injection', async () => {
    const result = await scan('crlf-injection', 'aggressive');
    expect(titles(result)).toMatch(/CRLF|X-SSX|header/i);
  });

  it('detects directory listings on discovered directory paths', async () => {
    const result = await scan('directory-listing');
    expect(titles(result)).toMatch(/Index of \/listing|Directory listing/i);
  });

  it('detects stack traces and framework debug output', async () => {
    const result = await scan('debug-exposure');
    expect(titles(result)).toMatch(/stack|Express|\/srv\/fixture|debug/i);
  });

  it('validates exposed JavaScript source maps', async () => {
    const result = await scan('source-map-exposure');
    expect(titles(result)).toMatch(/source map|sources|app\.js\.map/i);
  });

  it('reports password forms and admin surfaces without credential attempts', async () => {
    fixture.requestLog.length = 0;
    const result = await scan('login-admin-surface');
    expect(titles(result)).toMatch(/password|login|admin/i);
    expect(fixture.requestLog.some((entry) => entry.url === '/session')).toBe(false);
  });

  it('does not report reflected XSS on escaped quoted attributes or JSON/text responses', async () => {
    const server = http.createServer((req, res) => {
      const parsed = new URL(req.url ?? '/', 'http://127.0.0.1');
      const q = parsed.searchParams.get('q') ?? '';
      if (parsed.pathname === '/') {
        res.writeHead(200, { 'Content-Type': 'text/html' });
        res.end(`<!doctype html><html><body>
          <a href="/escaped-attr?q=hello">Escaped</a>
          <a href="/json?q=hello">JSON</a>
          <a href="/text?q=hello">Text</a>
        </body></html>`);
        return;
      }
      if (parsed.pathname === '/escaped-attr') {
        const doubleEscaped = q
          .replace(/&/g, '&amp;')
          .replace(/</g, '&lt;')
          .replace(/>/g, '&gt;')
          .replace(/"/g, '&quot;');
        const singleEscaped = q
          .replace(/&/g, '&amp;')
          .replace(/</g, '&lt;')
          .replace(/>/g, '&gt;')
          .replace(/'/g, '&#39;');
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(`<!doctype html><html><body>
          <input data-double="${doubleEscaped}" data-single='${singleEscaped}'>
        </body></html>`);
        return;
      }
      if (parsed.pathname === '/json') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ reflected: q }));
        return;
      }
      if (parsed.pathname === '/text') {
        res.writeHead(200, { 'Content-Type': 'text/plain' });
        res.end(`Reflected: ${q}`);
        return;
      }
      res.writeHead(404, { 'Content-Type': 'text/plain' });
      res.end('not found');
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}/`;
    try {
      const result = await scan('reflected-xss', 'aggressive', 80, url);
      expect(result.findings).toEqual([]);
    } finally {
      server.closeAllConnections();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  it('confirms time-based SQLi with a second baseline+delay pair and rejects single spikes', async () => {
    let spikeCount = 0;
    const server = http.createServer(async (req, res) => {
      const parsed = new URL(req.url ?? '/', 'http://127.0.0.1');
      const id = parsed.searchParams.get('id') ?? '';
      if (parsed.pathname === '/spike') {
        if (/SLEEP\s*\(/i.test(id)) {
          spikeCount += 1;
          if (spikeCount === 1) {
            await new Promise((resolve) => setTimeout(resolve, 320));
          }
        }
        res.writeHead(200, { 'Content-Type': 'text/html' });
        res.end('<html><body>Result</body></html>');
        return;
      }
      if (parsed.pathname === '/confirmed') {
        if (/SLEEP\s*\(/i.test(id)) {
          await new Promise((resolve) => setTimeout(resolve, 320));
        }
        res.writeHead(200, { 'Content-Type': 'text/html' });
        res.end('<html><body>Result</body></html>');
        return;
      }
      res.writeHead(404);
      res.end();
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    try {
      const spikeResult = await scan('sql-injection', 'aggressive', 60, `${base}/spike?id=1`);
      expect(spikeResult.findings.some((f) => /Time-based/i.test(f.title))).toBe(false);

      const confirmedResult = await scan('sql-injection', 'aggressive', 60, `${base}/confirmed?id=1`);
      expect(confirmedResult.findings.some((f) => /Time-based SQL injection/i.test(f.title))).toBe(true);
    } finally {
      server.closeAllConnections();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  it('requires structural difference for boolean SQLi and ignores minor per-request jitter', async () => {
    let counter = 0;
    const server = http.createServer((req, res) => {
      counter += 1;
      const parsed = new URL(req.url ?? '/', 'http://127.0.0.1');
      if (parsed.pathname === '/jitter') {
        res.writeHead(200, { 'Content-Type': 'text/html' });
        res.end(`<html><body><h1>Profile</h1><p>Static user account details and settings overview for testing normalized similarity</p><span>req_${counter}</span></body></html>`);
        return;
      }
      res.writeHead(404);
      res.end();
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    try {
      const jitterResult = await scan('sql-injection', 'normal', 40, `${base}/jitter?id=1`);
      expect(jitterResult.findings).toEqual([]);
    } finally {
      server.closeAllConnections();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  it('reduces false positives across WAF body signatures, path traversal baseline, SPA application.properties, JWT JWK objects, and finding URLs', async () => {
    const hs256Token = [
      Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url'),
      Buffer.from(JSON.stringify({ sub: 'user-1', exp: Math.floor(Date.now() / 1000) + 600 })).toString('base64url'),
      'c2lnbmF0dXJl',
    ].join('.');
    let requestCounter = 0;
    const server = http.createServer((req, res) => {
      requestCounter += 1;
      const parsed = new URL(req.url ?? '/', 'http://127.0.0.1');
      if (parsed.pathname === '/waf-200') {
        res.writeHead(200, { 'Content-Type': 'text/html' });
        res.end('<html><body>We reviewed Fastly, Wallarm, ModSecurity, and AWS WAF in this article.</body></html>');
        return;
      }
      if (parsed.pathname === '/waf-403') {
        res.writeHead(403, { 'Content-Type': 'text/html' });
        res.end('<html><body>Blocked by Wallarm</body></html>');
        return;
      }
      if (parsed.pathname === '/traversal-baseline') {
        res.writeHead(200, { 'Content-Type': 'text/plain' });
        res.end('Documentation example:\nroot:x:0:0:root:/root:/bin/bash\n[extensions]\n');
        return;
      }
      if (parsed.pathname === '/jwt-split-jwk') {
        res.writeHead(200, { 'Content-Type': 'application/javascript' });
        res.end(`const token = "${hs256Token}"; const a = {"kty":"RSA"}; const b = {"n":"abc123","e":"AQAB"};`);
        return;
      }
      if (parsed.pathname === '/jwt-single-jwk') {
        res.writeHead(200, { 'Content-Type': 'application/javascript' });
        res.end(`const token = "${hs256Token}"; const jwk = {"kty":"RSA","n":"abc123","e":"AQAB"};`);
        return;
      }
      // Default SPA shell with dynamic nonce and CSS/JS properties that could resemble key:value
      res.writeHead(200, { 'Content-Type': 'text/html' });
      res.end(`<!doctype html><html><head><style>
        body {
          color: #111;
          margin: 0;
        }
      </style></head><body><div id="app" data-nonce="${requestCounter}">SPA shell ${requestCounter}</div></body></html>`);
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    try {
      const waf200 = await scan('waf-fingerprint', 'normal', 20, `${base}/waf-200`);
      expect(waf200.findings).toEqual([]);

      const waf403 = await scan('waf-fingerprint', 'normal', 20, `${base}/waf-403`);
      expect(waf403.findings.some((f) => /Wallarm/i.test(f.title))).toBe(true);

      const traversal = await scan('path-traversal', 'normal', 40, `${base}/traversal-baseline?file=guide.txt`);
      expect(traversal.findings).toEqual([]);

      const sensitive = await scan('sensitive-paths', 'normal', 120, `${base}/`);
      expect(sensitive.findings.some((f) => f.description.includes('application.properties'))).toBe(false);

      const jwtSplit = await scan('jwt-analysis', 'normal', 20, `${base}/jwt-split-jwk`);
      expect(jwtSplit.findings.some((f) => /public key material/i.test(f.title))).toBe(false);

      const jwtSingle = await scan('jwt-analysis', 'normal', 20, `${base}/jwt-single-jwk`);
      expect(jwtSingle.findings.some((f) => /public key material/i.test(f.title))).toBe(true);

      const xss = await scan('reflected-xss', 'normal', 60, `${fixture.baseUrl}/xss?q=hello`);
      expect(xss.findings.length).toBeGreaterThan(0);
      for (const finding of xss.findings) {
        expect(finding.url).not.toMatch(/ssx[0-9a-f]{16}/i);
      }
    } finally {
      server.closeAllConnections();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  it('discovers hidden administrative pages without soft-404 noise', async () => {
    const result = await scan('hidden-pages', 'normal', 140);
    expect(result.findings.some((finding) => finding.probe === 'hidden-pages')).toBe(true);
    expect(titles(result)).toMatch(/admin|login|hidden/i);
  });

  it('maps common ports to service names before banner detection', () => {
    expect(serviceNameForPort(21)).toBe('ftp');
    expect(serviceNameForPort(22)).toBe('ssh');
    expect(serviceNameForPort(443)).toBe('https');
    expect(serviceNameForPort(3306)).toBe('mysql');
    expect(serviceNameForPort(6379)).toBe('redis');
    expect(serviceNameForPort(27017)).toBe('mongodb');
  });

  it('enumerates a requested TCP port and identifies its HTTP service', async () => {
    const result = await runActiveScan({
      targetUrl: fixture.baseUrl,
      allowPrivateHosts: true,
      probes: ['port-scan'],
      ports: [fixture.port],
      maxRequests: 10,
      rateLimitMs: 0,
      timeoutMs: 3000,
    });
    expect(result.errors).toEqual([]);
    expect(result.findings.some((finding) =>
      finding.probe === 'port-scan'
      && finding.title.includes(`Open TCP port ${fixture.port}`)
      && /http|https/i.test(finding.title),
    )).toBe(true);
  });
});
