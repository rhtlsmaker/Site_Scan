import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  createContentExtractor,
  createJsAnalyzer,
  createPageAnalyzer,
} from '../../src/analyzers/index.js';
import type {
  JsAnalysisResult,
  PageAnalysisInput,
  SecurityFinding,
} from '../../src/types/index.js';
import { startTestServer, type TestServerHandle } from '../fixtures/test-server.js';

const BASE = 'http://127.0.0.1:9999';

function makeInput(overrides: Partial<PageAnalysisInput> = {}): PageAnalysisInput {
  return {
    url: `${BASE}/page`,
    finalUrl: `${BASE}/page`,
    statusCode: 200,
    headers: { 'content-type': 'text/html; charset=utf-8' },
    setCookies: [],
    contentType: 'text/html; charset=utf-8',
    body: '<html><head><title>T</title></head><body><h1>H</h1></body></html>',
    redirectChain: [],
    allowedHosts: ['127.0.0.1'],
    ...overrides,
  };
}

function categories(findings: SecurityFinding[]): string[] {
  return findings.map((f) => f.category);
}

const AUDIT_HTML = `<!doctype html>
<html lang="en">
<head>
  <title>  Audit Fixture Page  </title>
  <meta name="description" content="Fixture description">
  <meta name="robots" content="noindex, follow">
  <link rel="canonical" href="/canonical-target">
  <link rel="stylesheet" href="/static/style.css">
  <script src="/static/app.js"></script>
  <script src="https://cdn.example.net/lib.js"></script>
</head>
<body>
  <h1>First Heading</h1>
  <h1>Second Heading</h1>
  <h2>Sub</h2>
  <h3>SubSub</h3>
  <a href="/about">About</a>
  <a href="/about">About</a>
  <a href="http://127.0.0.1:9999/contact" rel="nofollow">Contact</a>
  <a href="https://external.example.invalid/out">External</a>
  <a href="https://allowed-partner.example.org/x">Partner</a>
  <a href="mailto:hi@example.local">Mail</a>
  <a href="javascript:void(0)">JS</a>
  <a href="tel:+1234567890">Call</a>
  <a href="#section">Fragment</a>
  <img src="/img/logo.png">
  <img src="data:image/png;base64,AAAA">
  <script>window.__API_BASE__ = "/api/v1/articles";</script>
</body>
</html>`;

describe('factories', () => {
  it('createPageAnalyzer / createJsAnalyzer / createContentExtractor return working instances', () => {
    const page = createPageAnalyzer();
    const js = createJsAnalyzer();
    const content = createContentExtractor();
    expect(typeof page.analyze).toBe('function');
    expect(typeof js.analyze).toBe('function');
    expect(typeof js.toFindings).toBe('function');
    expect(typeof content.extract).toBe('function');
    const out = page.analyze(makeInput());
    expect(out.links).toBeInstanceOf(Array);
    expect(out.findings).toBeInstanceOf(Array);
  });
});

describe('PageAnalyzer — HTML quality audit (AC-03)', () => {
  const analyzer = createPageAnalyzer();
  const input = makeInput({
    body: AUDIT_HTML,
    finalUrl: `${BASE}/page`,
    allowedHosts: ['127.0.0.1', 'allowed-partner.example.org'],
  });
  const out = analyzer.analyze(input);

  it('extracts full PageMeta including canonical resolution and heading counts', () => {
    expect(out.meta).toBeDefined();
    expect(out.meta?.title).toBe('Audit Fixture Page');
    expect(out.meta?.description).toBe('Fixture description');
    expect(out.meta?.robotsMeta).toBe('noindex, follow');
    expect(out.meta?.canonical).toBe(`${BASE}/canonical-target`);
    expect(out.meta?.lang).toBe('en');
    expect(out.meta?.h1).toEqual(['First Heading', 'Second Heading']);
    expect(out.meta?.headingCounts).toEqual({ h1: 2, h2: 1, h3: 1, h4: 0, h5: 0, h6: 0 });
  });

  it('resolves links to absolute URLs, dedupes, and flags scope via allowedHosts', () => {
    const targets = out.links.map((l) => l.targetUrl);
    expect(targets).toContain(`${BASE}/about`);
    expect(targets).toContain(`${BASE}/contact`);
    expect(targets).toContain('https://external.example.invalid/out');
    expect(targets).toContain('https://allowed-partner.example.org/x');
    expect(targets.filter((t) => t === `${BASE}/about`)).toHaveLength(1);

    const about = out.links.find((l) => l.targetUrl === `${BASE}/about`);
    expect(about?.isInternal).toBe(true);
    expect(about?.sourceUrl).toBe(`${BASE}/page`);
    expect(about?.text).toBe('About');

    const external = out.links.find((l) => l.targetUrl.includes('external.example.invalid'));
    expect(external?.isInternal).toBe(false);
    const partner = out.links.find((l) => l.targetUrl.includes('allowed-partner.example.org'));
    expect(partner?.isInternal).toBe(true);
    const contact = out.links.find((l) => l.targetUrl === `${BASE}/contact`);
    expect(contact?.rel).toBe('nofollow');
  });

  it('filters mailto:/javascript:/tel:/fragment-only links', () => {
    const targets = out.links.map((l) => l.targetUrl.toLowerCase());
    expect(targets.some((t) => t.startsWith('mailto:'))).toBe(false);
    expect(targets.some((t) => t.startsWith('javascript:'))).toBe(false);
    expect(targets.some((t) => t.startsWith('tel:'))).toBe(false);
    expect(targets.some((t) => t.includes('#section'))).toBe(false);
    expect(out.links).toHaveLength(4);
  });

  it('extracts script/stylesheet/image assets with scope flags, skipping data: URIs', () => {
    expect(out.assets).toHaveLength(4);
    const style = out.assets.find((a) => a.url === `${BASE}/static/style.css`);
    expect(style?.type).toBe('stylesheet');
    expect(style?.isInternal).toBe(true);
    const app = out.assets.find((a) => a.url === `${BASE}/static/app.js`);
    expect(app?.type).toBe('script');
    const cdn = out.assets.find((a) => a.url === 'https://cdn.example.net/lib.js');
    expect(cdn?.type).toBe('script');
    expect(cdn?.isInternal).toBe(false);
    const img = out.assets.find((a) => a.url === `${BASE}/img/logo.png`);
    expect(img?.type).toBe('image');
    expect(out.assets.some((a) => a.url.startsWith('data:'))).toBe(false);
  });

  it('extracts inline script bodies for JS analysis', () => {
    expect(out.inlineScripts).toHaveLength(1);
    expect(out.inlineScripts[0]).toContain('window.__API_BASE__ = "/api/v1/articles";');
  });

  it('produces deterministic output (stable finding ids) for identical input', () => {
    const again = analyzer.analyze(input);
    expect(again).toEqual(out);
  });

  it('flags HTTP 404 as broken-link (medium) and 500 as broken-link (high)', () => {
    const notFound = analyzer.analyze(makeInput({ statusCode: 404, finalUrl: `${BASE}/missing-page` }));
    const broken404 = notFound.findings.filter((f) => f.category === 'broken-link');
    expect(broken404).toHaveLength(1);
    expect(broken404[0]?.severity).toBe('medium');
    expect(broken404[0]?.url).toBe(`${BASE}/missing-page`);

    const serverError = analyzer.analyze(makeInput({ statusCode: 500 }));
    const broken500 = serverError.findings.filter((f) => f.category === 'broken-link');
    expect(broken500).toHaveLength(1);
    expect(broken500[0]?.severity).toBe('high');
  });

  it('records redirect chain diagnostics with full hop evidence', () => {
    const redirected = analyzer.analyze(
      makeInput({
        url: `${BASE}/old-page`,
        finalUrl: `${BASE}/about`,
        redirectChain: [
          { url: `${BASE}/old-page`, statusCode: 301, location: `${BASE}/moved-page` },
          { url: `${BASE}/moved-page`, statusCode: 302, location: `${BASE}/about` },
        ],
      }),
    );
    const redirect = redirected.findings.filter((f) => f.category === 'redirect');
    expect(redirect).toHaveLength(1);
    expect(redirect[0]?.severity).toBe('info');
    expect(redirect[0]?.evidence).toContain(`${BASE}/old-page [301]`);
    expect(redirect[0]?.evidence).toContain(`${BASE}/moved-page [302]`);
    expect(redirect[0]?.evidence).toContain(`${BASE}/about`);
  });

  it('flags missing title and missing h1 as meta findings on successful pages', () => {
    const bare = analyzer.analyze(
      makeInput({ body: '<html><head></head><body><p>no headings here</p></body></html>' }),
    );
    const metaFindings = bare.findings.filter((f) => f.category === 'meta');
    expect(metaFindings).toHaveLength(2);
    expect(metaFindings.map((f) => f.title).sort()).toEqual([
      'Missing <h1> heading',
      'Missing <title> element',
    ]);
    expect(metaFindings.every((f) => f.severity === 'low')).toBe(true);
  });

  it('does not emit meta findings when title and h1 are present', () => {
    const ok = analyzer.analyze(makeInput());
    expect(ok.findings.some((f) => f.category === 'meta')).toBe(false);
  });

  it('skips DOM extraction for non-HTML content but still evaluates headers', () => {
    const robots = analyzer.analyze(
      makeInput({
        finalUrl: `${BASE}/robots.txt`,
        contentType: 'text/plain; charset=utf-8',
        headers: { 'content-type': 'text/plain', server: 'nginx' },
        body: 'User-agent: *\nDisallow: /secret-disallowed\n',
      }),
    );
    expect(robots.meta).toBeUndefined();
    expect(robots.links).toEqual([]);
    expect(robots.assets).toEqual([]);
    expect(robots.inlineScripts).toEqual([]);
    expect(robots.securityHeaders.missing).toHaveLength(6);
    expect(robots.technologies.some((t) => t.name === 'Nginx')).toBe(true);
    expect(categories(robots.findings)).toContain('exposed-path');
  });
});

describe('PageAnalyzer — passive security recon (AC-04)', () => {
  const analyzer = createPageAnalyzer();

  it('reports all six missing security headers with correct severities', () => {
    const httpsUrl = 'https://example.test/page';
    const out = analyzer.analyze(makeInput({ url: httpsUrl, finalUrl: httpsUrl, headers: {} }));
    expect(out.securityHeaders.missing.sort()).toEqual([
      'content-security-policy',
      'permissions-policy',
      'referrer-policy',
      'strict-transport-security',
      'x-content-type-options',
      'x-frame-options',
    ]);
    const headerFindings = out.findings.filter((f) => f.category === 'security-header');
    expect(headerFindings).toHaveLength(6);
    const bySeverity = new Map(headerFindings.map((f) => [f.title, f.severity]));
    expect(bySeverity.get('Missing security header: content-security-policy')).toBe('medium');
    expect(bySeverity.get('Missing security header: strict-transport-security')).toBe('medium');
    expect(bySeverity.get('Missing security header: x-frame-options')).toBe('low');
    expect(bySeverity.get('Missing security header: x-content-type-options')).toBe('low');
    expect(bySeverity.get('Missing security header: referrer-policy')).toBe('low');
    expect(bySeverity.get('Missing security header: permissions-policy')).toBe('low');
  });

  it('accepts a fully hardened header set (case-insensitive lookup)', () => {
    const out = analyzer.analyze(
      makeInput({
        headers: {
          'Content-Security-Policy': "default-src 'self'",
          'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
          'X-Frame-Options': 'DENY',
          'X-Content-Type-Options': 'nosniff',
          'Referrer-Policy': 'strict-origin-when-cross-origin',
          'Permissions-Policy': 'geolocation=()',
        },
      }),
    );
    expect(out.securityHeaders.missing).toEqual([]);
    expect(Object.keys(out.securityHeaders.present)).toHaveLength(6);
    expect(out.securityHeaders.present['content-security-policy']).toBe("default-src 'self'");
    expect(out.findings.some((f) => f.category === 'security-header')).toBe(false);
  });

  it('flags wildcard CORS as medium and records the header value', () => {
    const out = analyzer.analyze(
      makeInput({ headers: { 'access-control-allow-origin': '*' } }),
    );
    const cors = out.findings.filter((f) => f.category === 'cors');
    expect(cors).toHaveLength(1);
    expect(cors[0]?.severity).toBe('medium');
    expect(out.securityHeaders.corsAllowOrigin).toBe('*');
  });

  it('does not flag a specific CORS origin', () => {
    const out = analyzer.analyze(
      makeInput({ headers: { 'access-control-allow-origin': 'https://app.example.com' } }),
    );
    expect(out.findings.some((f) => f.category === 'cors')).toBe(false);
    expect(out.securityHeaders.corsAllowOrigin).toBe('https://app.example.com');
  });

  it('flags Server/X-Powered-By disclosure and records header values', () => {
    const out = analyzer.analyze(
      makeInput({ headers: { server: 'Apache/2.4.51', 'x-powered-by': 'Express' } }),
    );
    const disclosure = out.findings.filter((f) => f.category === 'info-disclosure');
    expect(disclosure).toHaveLength(1);
    expect(disclosure[0]?.severity).toBe('low');
    expect(disclosure[0]?.evidence).toContain('Server: Apache/2.4.51');
    expect(disclosure[0]?.evidence).toContain('X-Powered-By: Express');
    expect(out.securityHeaders.serverHeader).toBe('Apache/2.4.51');
    expect(out.securityHeaders.poweredByHeader).toBe('Express');
  });

  it('detects cookies missing HttpOnly/Secure/SameSite and passes fully flagged cookies', () => {
    const out = analyzer.analyze(
      makeInput({
        setCookies: [
          'session_id=abc12345; Path=/',
          'prefs=dark; Path=/; HttpOnly; Secure; SameSite=Lax',
        ],
      }),
    );
    expect(out.cookieIssues).toHaveLength(1);
    const issue = out.cookieIssues[0];
    expect(issue?.cookieName).toBe('session_id');
    expect(issue?.missingFlags).toEqual(['HttpOnly', 'Secure', 'SameSite']);
    expect(issue?.rawHeader).toBe('session_id=***; Path=/');
    const cookieFindings = out.findings.filter((f) => f.category === 'cookie');
    expect(cookieFindings).toHaveLength(1);
    expect(cookieFindings[0]?.title).toContain('session_id');
  });

  it('detects partial cookie flag gaps (only SameSite missing)', () => {
    const out = analyzer.analyze(
      makeInput({ setCookies: ['token=xyz; Path=/; HttpOnly; Secure'] }),
    );
    expect(out.cookieIssues).toHaveLength(1);
    expect(out.cookieIssues[0]?.missingFlags).toEqual(['SameSite']);
  });

  it('records standard whitelisted paths as info-level exposed-path findings', () => {
    for (const path of ['/.well-known/security.txt', '/robots.txt', '/sitemap.xml']) {
      const out = analyzer.analyze(
        makeInput({
          finalUrl: `${BASE}${path}`,
          contentType: 'text/plain',
          body: 'placeholder',
        }),
      );
      const exposed = out.findings.filter((f) => f.category === 'exposed-path');
      expect(exposed).toHaveLength(1);
      expect(exposed[0]?.severity).toBe('info');
      expect(exposed[0]?.title).toContain(path);
    }
    const normal = analyzer.analyze(makeInput({ finalUrl: `${BASE}/about` }));
    expect(normal.findings.some((f) => f.category === 'exposed-path')).toBe(false);
    const missing = analyzer.analyze(
      makeInput({ finalUrl: `${BASE}/robots.txt`, statusCode: 404, contentType: 'text/plain', body: '' }),
    );
    expect(missing.findings.some((f) => f.category === 'exposed-path')).toBe(false);
  });

  it('fingerprints server/framework/cms/library technologies from headers and HTML', () => {
    const out = analyzer.analyze(
      makeInput({
        headers: { server: 'Apache/2.4.51', 'x-powered-by': 'Express' },
        body: `<html><head>
          <meta name="generator" content="WordPress 6.5">
          <script src="/static/jquery.min.js"></script>
        </head><body><h1>Hi</h1></body></html>`,
      }),
    );
    const names = out.technologies.map((t) => t.name);
    expect(names).toContain('Apache');
    expect(names).toContain('Express');
    expect(names).toContain('WordPress');
    expect(names).toContain('jQuery');
    const wp = out.technologies.find((t) => t.name === 'WordPress');
    expect(wp?.category).toBe('cms');
    expect(wp?.evidence).toContain('WordPress 6.5');
    const apache = out.technologies.find((t) => t.name === 'Apache');
    expect(apache?.category).toBe('server');
  });

  it('fingerprints React/Vue/Next.js signatures and other server stacks', () => {
    const react = analyzer.analyze(
      makeInput({ body: '<html><body><div data-reactroot="x"></div><h1>R</h1></body></html>' }),
    );
    expect(react.technologies.some((t) => t.name === 'React')).toBe(true);

    const vue = analyzer.analyze(
      makeInput({ body: '<html><body><div data-v-1a2b3c4d></div><h1>V</h1></body></html>' }),
    );
    expect(vue.technologies.some((t) => t.name === 'Vue')).toBe(true);

    const next = analyzer.analyze(
      makeInput({ body: '<html><body><script id="__NEXT_DATA__" type="application/json">{}</script><h1>N</h1></body></html>' }),
    );
    expect(next.technologies.some((t) => t.name === 'Next.js')).toBe(true);

    const stacks = analyzer.analyze(
      makeInput({
        headers: { server: 'cloudflare', 'x-powered-by': 'PHP/8.2' },
        body: '<html><head><title>S</title></head><body><h1>S</h1></body></html>',
      }),
    );
    const names = stacks.technologies.map((t) => t.name);
    expect(names).toContain('Cloudflare');
    expect(names).toContain('PHP');

    const iis = analyzer.analyze(
      makeInput({ headers: { server: 'Microsoft-IIS/10.0', 'x-powered-by': 'ASP.NET' } }),
    );
    expect(iis.technologies.some((t) => t.name === 'IIS')).toBe(true);
    expect(iis.technologies.some((t) => t.name === 'ASP.NET')).toBe(true);
  });
});

describe('JsAnalyzer — static JS analysis (AC-05)', () => {
  const analyzer = createJsAnalyzer();
  const RAW_STRIPE = ['sk', 'live', '9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c'].join('_');
  const JS_FIXTURE = `
    const API_USERS = "/api/v1/users";
    async function loadOrders() {
      return fetch("/api/v2/orders?limit=20");
    }
    axios.get('/api/v1/articles');
    const xhr = new XMLHttpRequest();
    xhr.open('GET', 'https://api.example.com/v1/data');
    const dup = "/api/v1/users";
    const TEST_TOKEN = "${RAW_STRIPE}";
  `;

  it('extracts deduplicated endpoints from literals, fetch, axios and XHR with kinds', () => {
    const result = analyzer.analyze({ sourceUrl: `${BASE}/static/app.js`, code: JS_FIXTURE });
    const endpoints = result.endpoints.map((e) => e.endpoint);
    expect(endpoints).toContain('/api/v1/users');
    expect(endpoints).toContain('/api/v2/orders?limit=20');
    expect(endpoints).toContain('/api/v1/articles');
    expect(endpoints).toContain('https://api.example.com/v1/data');
    expect(endpoints.filter((e) => e === '/api/v1/users')).toHaveLength(1);
    expect(result.endpoints).toHaveLength(4);

    const users = result.endpoints.find((e) => e.endpoint === '/api/v1/users');
    expect(users?.kind).toBe('api-path');
    expect(users?.sourceUrl).toBe(`${BASE}/static/app.js`);
    const absolute = result.endpoints.find((e) => e.endpoint.startsWith('https://'));
    expect(absolute?.kind).toBe('absolute-url');
  });

  it('detects the Stripe key but NEVER exposes the raw secret anywhere', () => {
    const result = analyzer.analyze({ sourceUrl: `${BASE}/static/app.js`, code: JS_FIXTURE });
    expect(result.secretCandidates.length).toBeGreaterThanOrEqual(1);
    const stripe = result.secretCandidates.find((c) => c.type === 'stripe-live-secret-key');
    expect(stripe).toBeDefined();
    expect(stripe?.redactedMatch).toBe('sk_l***REDACTED***5b4c');
    expect(stripe?.entropy).toBeGreaterThanOrEqual(3.3);

    const serialized = JSON.stringify(result);
    expect(serialized).not.toContain(RAW_STRIPE);
    expect(serialized).not.toContain('9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c');

    const findings = analyzer.toFindings(result);
    const serializedFindings = JSON.stringify(findings);
    expect(serializedFindings).not.toContain(RAW_STRIPE);
    const secretFinding = findings.find((f) => f.category === 'js-secret');
    expect(secretFinding?.severity).toBe('high');
    expect(secretFinding?.evidence).toContain('sk_l***REDACTED***5b4c');
    expect(secretFinding?.evidence).not.toContain('9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c');
  });

  it('detects AWS, GitHub and Google key patterns with masking', () => {
    const code = `
      const aws = "AKIAIOSFODNN7EXAMPLE";
      const gh = "ghp_${'A'.repeat(36)}";
      const google = "AIza${'x'.repeat(35)}";
    `;
    const result = analyzer.analyze({ sourceUrl: `${BASE}/keys.js`, code });
    const types = result.secretCandidates.map((c) => c.type);
    expect(types).toContain('aws-access-key-id');
    expect(types).toContain('github-personal-access-token');
    expect(types).toContain('google-api-key');
    for (const candidate of result.secretCandidates) {
      expect(candidate.redactedMatch).toMatch(/^.{4}\*\*\*REDACTED\*\*\*.{4}$/);
    }
    expect(JSON.stringify(result)).not.toContain('AKIAIOSFODNN7EXAMPLE');
  });

  it('flags high-entropy api_key/secret assignments but not low-entropy values', () => {
    const code = `
      const api_key = "aB3xK9mQ2vL7pR4tY8wZ1nH6";
      const secret = "aaaaaaaaaaaaaaaa";
      const password = "hunter2hunter2";
    `;
    const result = analyzer.analyze({ sourceUrl: `${BASE}/cfg.js`, code });
    expect(result.secretCandidates).toHaveLength(1);
    expect(result.secretCandidates[0]?.type).toBe('high-entropy-api_key');
    expect(result.secretCandidates[0]?.redactedMatch).toBe('aB3x***REDACTED***1nH6');
    expect(result.secretCandidates[0]?.entropy).toBeGreaterThanOrEqual(3.3);
  });

  it('converts endpoints to info findings and secrets to high findings', () => {
    const result = analyzer.analyze({ sourceUrl: `${BASE}/static/app.js`, code: JS_FIXTURE });
    const findings = analyzer.toFindings(result);
    const endpointFindings = findings.filter((f) => f.category === 'js-endpoint');
    expect(endpointFindings).toHaveLength(result.endpoints.length);
    expect(endpointFindings.every((f) => f.severity === 'info')).toBe(true);
    expect(endpointFindings.every((f) => f.url === `${BASE}/static/app.js`)).toBe(true);
    const secretFindings = findings.filter((f) => f.category === 'js-secret');
    expect(secretFindings.length).toBeGreaterThanOrEqual(1);
    expect(secretFindings.every((f) => f.severity === 'high')).toBe(true);
  });

  it('handles empty and endpoint-free code gracefully', () => {
    const empty = analyzer.analyze({ sourceUrl: `${BASE}/empty.js`, code: '' });
    expect(empty.endpoints).toEqual([]);
    expect(empty.secretCandidates).toEqual([]);
    expect(analyzer.toFindings(empty)).toEqual([]);

    const plain = analyzer.analyze({ sourceUrl: `${BASE}/plain.js`, code: 'const x = 1 + 2;' });
    expect(plain.endpoints).toEqual([]);
    expect(plain.secretCandidates).toEqual([]);
  });

  it('is deterministic across repeated runs', () => {
    const a = analyzer.analyze({ sourceUrl: `${BASE}/static/app.js`, code: JS_FIXTURE });
    const b = analyzer.analyze({ sourceUrl: `${BASE}/static/app.js`, code: JS_FIXTURE });
    expect(a).toEqual(b);
  });
});

describe('ContentExtractor — extraction & archive (AC-06)', () => {
  const extractor = createContentExtractor();
  const CONTENT_HTML = `<!doctype html>
<html><head><title>Content Fixture</title>
<style>body { color: red; }</style>
<script>var noise = "should vanish";</script>
</head>
<body>
<nav><a href="/">Home Nav</a></nav>
<aside>Sidebar noise</aside>
<main>
  <h1>Welcome</h1>
  <p>Hello <strong>world</strong> with <a href="/about">About link</a>.</p>
  <h2>Section</h2>
  <ul><li>First item</li><li>Second item</li></ul>
  <p>Another paragraph.</p>
</main>
<footer>Copyright noise</footer>
<svg><text>svg noise</text></svg>
</body></html>`;

  it('removes nav/footer/aside/script/style/svg noise from text and markdown', () => {
    const content = extractor.extract(CONTENT_HTML, `${BASE}/content`);
    for (const noise of ['Home Nav', 'Sidebar noise', 'Copyright noise', 'svg noise', 'should vanish', 'color: red']) {
      expect(content.text).not.toContain(noise);
      expect(content.markdown).not.toContain(noise);
    }
    expect(content.title).toBe('Content Fixture');
  });

  it('produces clean block-structured text and correct wordCount', () => {
    const content = extractor.extract(CONTENT_HTML, `${BASE}/content`);
    expect(content.text).toBe(
      'Welcome\nHello world with About link.\nSection\nFirst item\nSecond item\nAnother paragraph.',
    );
    expect(content.wordCount).toBe(13);
  });

  it('generates structured Markdown with headings, lists, bold and resolved links', () => {
    const content = extractor.extract(CONTENT_HTML, `${BASE}/content`);
    expect(content.markdown).toContain('# Welcome');
    expect(content.markdown).toContain('## Section');
    expect(content.markdown).toContain('- First item');
    expect(content.markdown).toContain('- Second item');
    expect(content.markdown).toContain('**world**');
    expect(content.markdown).toContain(`[About link](${BASE}/about)`);
    expect(content.markdown).toContain('Another paragraph.');
  });

  it('computes a deterministic 64-char SHA-256 contentHash that changes with content', () => {
    const a = extractor.extract(CONTENT_HTML, `${BASE}/content`);
    const b = extractor.extract(CONTENT_HTML, `${BASE}/content`);
    expect(a.contentHash).toMatch(/^[0-9a-f]{64}$/);
    expect(a.contentHash).toBe(b.contentHash);
    expect(a.markdown).toBe(b.markdown);

    const mutated = extractor.extract(
      CONTENT_HTML.replace('Hello', 'Goodbye'),
      `${BASE}/content`,
    );
    expect(mutated.contentHash).not.toBe(a.contentHash);
    expect(mutated.wordCount).toBe(a.wordCount);
  });

  it('prefers <article> when no <main> exists, and <body> when neither exists', () => {
    const articleHtml =
      '<html><head><title>A</title></head><body><nav>Nav noise</nav><article><h1>Article Title</h1><p>Article body text.</p></article><footer>Foot noise</footer></body></html>';
    const article = extractor.extract(articleHtml, `${BASE}/article`);
    expect(article.text).toContain('Article Title');
    expect(article.text).toContain('Article body text.');
    expect(article.text).not.toContain('Nav noise');
    expect(article.markdown).toContain('# Article Title');

    const bodyHtml =
      '<html><head><title>B</title></head><body><h1>Body Heading</h1><p>Body paragraph.</p></body></html>';
    const body = extractor.extract(bodyHtml, `${BASE}/body`);
    expect(body.text).toContain('Body Heading');
    expect(body.text).toContain('Body paragraph.');
    expect(body.markdown).toContain('# Body Heading');
  });

  it('handles ordered lists, blockquotes, code and inline emphasis', () => {
    const html = `<html><head><title>C</title></head><body><main>
      <ol><li>One</li><li>Two</li></ol>
      <blockquote><p>Quoted wisdom.</p></blockquote>
      <p>Use <code>npm test</code> and <em>care</em>.</p>
      <pre>line1
line2</pre>
    </main></body></html>`;
    const content = extractor.extract(html, `${BASE}/c`);
    expect(content.markdown).toContain('1. One');
    expect(content.markdown).toContain('2. Two');
    expect(content.markdown).toContain('> Quoted wisdom.');
    expect(content.markdown).toContain('`npm test`');
    expect(content.markdown).toContain('*care*');
    expect(content.markdown).toContain('```');
    expect(content.markdown).toContain('line1');
  });

  it('returns zero words and a stable hash for empty content', () => {
    const empty = extractor.extract('<html><head></head><body></body></html>', `${BASE}/empty`);
    expect(empty.wordCount).toBe(0);
    expect(empty.text).toBe('');
    expect(empty.contentHash).toMatch(/^[0-9a-f]{64}$/);
  });
});

describe('Integration — real test-server responses (AC-03/04/05/06 runtime evidence)', () => {
  let srv: TestServerHandle;
  const pageAnalyzer = createPageAnalyzer();
  const jsAnalyzer = createJsAnalyzer();
  const extractor = createContentExtractor();

  beforeAll(async () => {
    srv = await startTestServer();
  });

  afterAll(async () => {
    await srv.close();
  });

  async function fetchInput(path: string): Promise<{ input: PageAnalysisInput; body: string }> {
    const res = await fetch(`${srv.baseUrl}${path}`);
    const body = await res.text();
    const headers: Record<string, string> = {};
    res.headers.forEach((value, key) => {
      headers[key] = value;
    });
    return {
      body,
      input: {
        url: `${srv.baseUrl}${path}`,
        finalUrl: res.url,
        statusCode: res.status,
        headers,
        setCookies: res.headers.getSetCookie(),
        contentType: res.headers.get('content-type') ?? '',
        body,
        redirectChain: [],
        allowedHosts: ['127.0.0.1'],
      },
    };
  }

  it('audits the home page: meta, broken-link targets, cookies, CORS, tech stack', async () => {
    const { input } = await fetchInput('/');
    const out = pageAnalyzer.analyze(input);

    expect(out.meta?.title).toBe('SiteScan Demo Home');
    expect(out.meta?.h1).toContain('Welcome to SiteScan Test Target');
    expect(out.links.some((l) => l.targetUrl.endsWith('/missing-page') && l.isInternal)).toBe(true);
    expect(out.links.some((l) => l.targetUrl.endsWith('/server-error'))).toBe(true);
    expect(out.links.some((l) => l.targetUrl.includes('external.example.invalid') && !l.isInternal)).toBe(true);
    expect(out.assets.some((a) => a.type === 'script' && a.url.endsWith('/static/app.js'))).toBe(true);
    expect(out.assets.some((a) => a.type === 'stylesheet' && a.url.endsWith('/static/style.css'))).toBe(true);

    expect(out.cookieIssues.some((c) => c.cookieName === 'session_id')).toBe(true);
    expect(out.cookieIssues.some((c) => c.cookieName === 'prefs')).toBe(false);
    expect(out.findings.some((f) => f.category === 'cors' && f.severity === 'medium')).toBe(true);
    expect(out.findings.some((f) => f.category === 'security-header')).toBe(true);
    expect(out.findings.some((f) => f.category === 'info-disclosure')).toBe(true);

    const names = out.technologies.map((t) => t.name);
    expect(names).toContain('Apache');
    expect(names).toContain('Express');
  });

  it('analyzes /static/app.js: endpoints found, Stripe secret redacted, raw never serialized', async () => {
    const res = await fetch(`${srv.baseUrl}/static/app.js`);
    const code = await res.text();
    const result: JsAnalysisResult = jsAnalyzer.analyze({ sourceUrl: `${srv.baseUrl}/static/app.js`, code });

    expect(result.endpoints.map((e) => e.endpoint)).toContain('/api/v1/users');
    expect(result.endpoints.map((e) => e.endpoint)).toContain('/api/v2/orders?limit=20');
    expect(result.secretCandidates.length).toBeGreaterThanOrEqual(1);

    const findings = jsAnalyzer.toFindings(result);
    expect(findings.some((f) => f.category === 'js-secret' && f.severity === 'high')).toBe(true);
    const serialized = JSON.stringify({ result, findings });
    expect(serialized).not.toContain(['sk', 'live', '9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c'].join('_'));
    expect(serialized).toContain('***REDACTED***');
  });

  it('fingerprints WordPress on /blog and extracts inline-script API endpoint', async () => {
    const { input } = await fetchInput('/blog');
    const out = pageAnalyzer.analyze(input);
    expect(out.technologies.some((t) => t.name === 'WordPress')).toBe(true);
    expect(out.inlineScripts.length).toBeGreaterThanOrEqual(1);

    const jsResults = out.inlineScripts.map((code) =>
      jsAnalyzer.analyze({ sourceUrl: `${srv.baseUrl}/blog`, code }),
    );
    const endpoints = jsResults.flatMap((r) => r.endpoints.map((e) => e.endpoint));
    expect(endpoints).toContain('/api/v1/articles');
  });

  it('extracts home content: noise-free markdown, 64-char hash, deterministic across calls', async () => {
    const { body } = await fetchInput('/');
    const a = extractor.extract(body, `${srv.baseUrl}/`);
    const b = extractor.extract(body, `${srv.baseUrl}/`);
    expect(a.contentHash).toMatch(/^[0-9a-f]{64}$/);
    expect(a.contentHash).toBe(b.contentHash);
    expect(a.markdown.length).toBeGreaterThan(0);
    expect(a.markdown).toContain('# Welcome to SiteScan Test Target');
    expect(a.text).not.toContain('Copyright Test Site');
    expect(a.wordCount).toBeGreaterThan(5);
  });

  it('records 404/500 error pages as broken-link findings without crashing', async () => {
    const missing = await fetchInput('/missing-page');
    expect(missing.input.statusCode).toBe(404);
    const out404 = pageAnalyzer.analyze(missing.input);
    expect(out404.findings.some((f) => f.category === 'broken-link' && f.severity === 'medium')).toBe(true);

    const error = await fetchInput('/server-error');
    expect(error.input.statusCode).toBe(500);
    const out500 = pageAnalyzer.analyze(error.input);
    expect(out500.findings.some((f) => f.category === 'broken-link' && f.severity === 'high')).toBe(true);
  });

  it('marks standard paths (robots.txt, sitemap.xml, security.txt) as exposed-path info', async () => {
    for (const path of ['/robots.txt', '/sitemap.xml', '/.well-known/security.txt']) {
      const { input } = await fetchInput(path);
      const out = pageAnalyzer.analyze(input);
      const exposed = out.findings.filter((f) => f.category === 'exposed-path');
      expect(exposed).toHaveLength(1);
      expect(exposed[0]?.severity).toBe('info');
    }
  });
});
