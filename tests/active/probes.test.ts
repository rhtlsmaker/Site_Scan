import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { runActiveScan } from '../../src/active/engine.js';
import type { ActiveIntensity, ActiveProbeName, ActiveScanResult } from '../../src/active/types.js';
import { startActiveFixture } from '../fixtures/active-server.js';
import type { ActiveFixtureHandle } from '../fixtures/active-server.js';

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
});
