import { describe, expect, it } from 'vitest';
import * as cheerio from 'cheerio';
import { PageAnalyzer } from '../../src/analyzers/audit.js';
import { ContentExtractor } from '../../src/analyzers/content.js';
import { JsAnalyzer } from '../../src/analyzers/js-analyzer.js';
import { evaluateCookies, evaluateHeaders, fingerprintTechnologies } from '../../src/analyzers/security.js';
import { decodeTextBody } from '../../src/crawler/http-fetcher.js';
import type {
  PageAnalysisInput,
  PageRecord,
  ScanResult,
  SecurityFinding,
  Severity,
} from '../../src/types/index.js';
import {
  calculateSecurityGrade,
  countFindingSeverities,
  gradeFindings,
  renderCsvFindings,
  renderHtmlReport,
  renderJsonReport,
  renderMarkdownReport,
  renderSarifReport,
} from '../../src/reporter/index.js';

const PAGE_URL = 'https://example.test/page';

function makeInput(overrides: Partial<PageAnalysisInput> = {}): PageAnalysisInput {
  return {
    url: PAGE_URL,
    finalUrl: PAGE_URL,
    statusCode: 200,
    headers: { 'content-type': 'text/html; charset=utf-8' },
    setCookies: [],
    contentType: 'text/html; charset=utf-8',
    body: '<html lang="en"><head><title>Fixture</title></head><body><h1>Fixture</h1></body></html>',
    redirectChain: [],
    allowedHosts: ['example.test'],
    ...overrides,
  };
}

function finding(id: string, severity: Severity, overrides: Partial<SecurityFinding> = {}): SecurityFinding {
  return {
    id,
    category: 'html-security',
    severity,
    title: `Finding ${id}`,
    description: 'Fixture finding description',
    url: PAGE_URL,
    evidence: 'fixture evidence',
    ...overrides,
  };
}

function makeResult(findings: SecurityFinding[]): ScanResult {
  const page: PageRecord = {
    url: PAGE_URL,
    normalizedUrl: PAGE_URL,
    finalUrl: PAGE_URL,
    depth: 0,
    statusCode: 200,
    contentType: 'text/html',
    durationMs: 1,
    bodyBytes: 10,
    fetchedAt: '2026-01-01T00:00:00.000Z',
    redirectChain: [],
    links: [],
    assets: [],
    cookieIssues: [],
    findings,
    jsResults: [],
    technologies: [],
  };
  const findingsBySeverity = countFindingSeverities(findings);
  return {
    session: {
      scanId: 'scan-passive-test',
      targetUrl: PAGE_URL,
      status: 'completed',
      startedAt: '2026-01-01T00:00:00.000Z',
      finishedAt: '2026-01-01T00:00:01.000Z',
      configJson: '{}',
      pagesCrawled: 1,
      errorCount: 0,
    },
    summary: {
      scanId: 'scan-passive-test',
      targetUrl: PAGE_URL,
      status: 'completed',
      startedAt: '2026-01-01T00:00:00.000Z',
      finishedAt: '2026-01-01T00:00:01.000Z',
      totalPages: 1,
      okPages: 1,
      errorPages: 0,
      brokenLinksCount: 0,
      redirectPagesCount: 0,
      avgDurationMs: 1,
      findingsBySeverity,
      uniqueEndpointsCount: 0,
      technologies: [],
    },
    pages: [page],
    findings,
    brokenLinks: [],
    endpoints: [],
    technologies: [],
  };
}

describe('response text decoding', () => {
  it('decodes Korean and other declared legacy charsets', () => {
    expect(decodeTextBody(Buffer.from('bec8b3e7c7cfbcbcbfe4', 'hex'), 'text/html; charset=cp949')).toBe(
      '안녕하세요',
    );
    expect(decodeTextBody(Buffer.from('82b182f182c982bf82cd', 'hex'), 'text/plain; charset=shift_jis')).toBe(
      'こんにちは',
    );
    expect(decodeTextBody(Buffer.from('c4e3bac3', 'hex'), 'text/plain; charset=gb18030')).toBe('你好');
    expect(decodeTextBody(Buffer.from('c4e3bac3', 'hex'), 'text/plain; charset=gbk')).toBe('你好');
    expect(decodeTextBody(Buffer.from('8097', 'hex'), 'text/plain; charset=iso-8859-1')).toBe('€—');
  });

  it('sniffs direct and http-equiv meta charset declarations after the header charset', () => {
    const metaDocument = Buffer.concat([
      Buffer.from('<meta http-equiv="Content-Type" content="text/html; charset=gb18030"><p>', 'ascii'),
      Buffer.from('c4e3bac3', 'hex'),
      Buffer.from('</p>', 'ascii'),
    ]);
    expect(decodeTextBody(metaDocument, 'text/html')).toContain('你好');

    const directCharsetDocument = Buffer.concat([
      Buffer.from('<meta charset="euc-kr"><p>', 'ascii'),
      Buffer.from('bec8b3e7', 'hex'),
      Buffer.from('</p>', 'ascii'),
    ]);
    expect(decodeTextBody(directCharsetDocument, 'text/html')).toContain('안녕');
    expect(decodeTextBody(directCharsetDocument, 'text/html; charset=cp949')).toContain('안녕');
    expect(decodeTextBody(Buffer.from('plain utf8'), 'text/plain')).toBe('plain utf8');
  });

  it('uses UTF BOMs before header or meta charset declarations', () => {
    const utf8 = Buffer.concat([
      Buffer.from([0xef, 0xbb, 0xbf]),
      Buffer.from('café', 'utf8'),
    ]);
    expect(decodeTextBody(utf8, 'text/plain; charset=windows-1252')).toBe('café');

    const utf16le = Buffer.concat([
      Buffer.from([0xff, 0xfe]),
      Buffer.from('Hello Ω', 'utf16le'),
    ]);
    expect(decodeTextBody(utf16le, 'text/plain; charset=utf-8')).toBe('Hello Ω');

    const littleEndianText = Buffer.from('Hello Ω', 'utf16le');
    const bigEndianText = Buffer.alloc(littleEndianText.length);
    for (let index = 0; index < littleEndianText.length; index += 2) {
      bigEndianText[index] = littleEndianText[index + 1] ?? 0;
      bigEndianText[index + 1] = littleEndianText[index] ?? 0;
    }
    const utf16be = Buffer.concat([Buffer.from([0xfe, 0xff]), bigEndianText]);
    expect(decodeTextBody(utf16be, 'text/html; charset=windows-1252')).toBe('Hello Ω');
  });
});

describe('security header quality', () => {
  it('evaluates CSP directives, HSTS, XFO, referrer policy, CORS and disclosure headers', () => {
    const { findings } = evaluateHeaders('https://example.test/', {
      'content-security-policy': "script-src * 'unsafe-inline' 'unsafe-eval' data:",
      'strict-transport-security': 'max-age=100',
      'x-frame-options': 'DENY, SAMEORIGIN',
      'referrer-policy': 'unsafe-url',
      'access-control-allow-origin': '*',
      'access-control-allow-credentials': 'true',
      'access-control-allow-headers': '*',
      server: 'Example/1.2',
      'x-debug-token': 'never-include-this-value',
    });
    const titles = findings.map((item) => item.title);
    expect(titles).toContain('CSP is missing default-src');
    expect(titles).toContain('CSP permits data: scripts');
    expect(titles.some((title) => title.includes('unsafe-inline'))).toBe(true);
    expect(titles.some((title) => title.includes('unsafe-eval'))).toBe(true);
    expect(titles.some((title) => title.includes('wildcard'))).toBe(true);
    expect(titles).toContain('HSTS max-age is weak or missing');
    expect(titles).toContain('HSTS does not include subdomains');
    expect(titles).toContain('X-Frame-Options has an invalid or conflicting value');
    expect(titles).toContain('Referrer-Policy may disclose full URLs');
    expect(titles).toContain('Wildcard CORS is combined with credentials');
    expect(findings.find((item) => item.title === 'Wildcard CORS is combined with credentials')?.severity).toBe(
      'medium',
    );
    expect(
      findings.find((item) => item.title === 'Wildcard CORS is combined with credentials')?.description,
    ).toContain('invalid credentialed CORS combination');
    expect(titles).toContain('CORS allows wildcard request headers');
    expect(findings.some((item) => item.category === 'security-header-info' && item.title.includes('cross-origin'))).toBe(
      true,
    );
    expect(findings.map((item) => item.evidence).join(' ')).not.toContain('never-include-this-value');
  });

  it('flags report-only CSP, HTTP HSTS, frame-ancestor conflicts and reflected CORS review', () => {
    const reportOnly = evaluateHeaders('https://example.test/', {
      'content-security-policy-report-only': "default-src 'self'",
    });
    expect(reportOnly.findings.some((item) => item.title === 'Content Security Policy is report-only')).toBe(true);

    const http = evaluateHeaders('http://example.test/', {
      'strict-transport-security': 'max-age=31536000; includeSubDomains; preload',
      'x-frame-options': 'SAMEORIGIN',
      'content-security-policy': "frame-ancestors 'self' https://frame.example.test",
      'access-control-allow-origin': 'https://tenant.example.test',
      vary: 'Origin',
      'x-aspnet-version': '8.0',
      via: 'proxy.example.test',
      'x-drupal-cache': 'HIT',
      'x-generator': 'CMS 1',
    });
    expect(http.findings.some((item) => item.title === 'HSTS sent over plain HTTP')).toBe(true);
    expect(http.findings.some((item) => item.title === 'HSTS preload directive is enabled')).toBe(true);
    expect(http.findings.some((item) => item.title === 'X-Frame-Options conflicts with CSP frame-ancestors')).toBe(true);
    expect(http.findings.some((item) => item.title === 'CORS response varies by Origin')).toBe(true);
    expect(http.findings.some((item) => item.category === 'info-disclosure' && item.evidence?.includes('Via:'))).toBe(
      true,
    );
  });

  it('uses an informational HTTPS-upgrade finding instead of missing-HSTS severity on HTTP', () => {
    const result = evaluateHeaders('http://example.test/', {});

    expect(result.report.missing).toContain('strict-transport-security');
    expect(result.findings.some((item) => item.title === 'Missing security header: strict-transport-security')).toBe(
      false,
    );
    const upgrade = result.findings.find((item) => item.title === 'HTTPS upgrade recommended before HSTS');
    expect(upgrade?.category).toBe('security-header-info');
    expect(upgrade?.severity).toBe('info');
  });

  it('suppresses ineffective unsafe-inline CSP sources and uses the last valid Referrer-Policy', () => {
    const csp = evaluateHeaders('https://example.test/', {
      'content-security-policy':
        "script-src 'unsafe-inline' 'nonce-abc123'; style-src 'unsafe-inline' 'sha256-AbCdEf1234567890='",
    });
    expect(csp.findings.some((item) => item.title.includes('unsafe-inline'))).toBe(false);

    const safeReferrerPolicy = evaluateHeaders('https://example.test/', {
      'referrer-policy': 'unsafe-url, invalid-policy, strict-origin-when-cross-origin',
    });
    expect(safeReferrerPolicy.findings.some((item) => item.title === 'Referrer-Policy may disclose full URLs')).toBe(
      false,
    );

    const weakReferrerPolicy = evaluateHeaders('https://example.test/', {
      'referrer-policy': 'strict-origin, invalid-policy, unsafe-url, also-invalid',
    });
    const weakFinding = weakReferrerPolicy.findings.find(
      (item) => item.title === 'Referrer-Policy may disclose full URLs',
    );
    expect(weakFinding?.severity).toBe('medium');
    expect(weakFinding?.evidence).toBe('Referrer-Policy: unsafe-url');
  });
});

describe('cookie quality', () => {
  it('flags SameSite, prefix, domain, lifetime and Path problems without exposing values in findings', () => {
    const hostValue = 'host-cookie-sensitive-value';
    const secureValue = 'secure-cookie-sensitive-value';
    const sessionValue = 'session-cookie-sensitive-value';
    const result = evaluateCookies('https://app.example.test/login', [
      `__Host-session=${hostValue}; Domain=example.test; Path=/private; SameSite=None; Max-Age=4000000`,
      `__Secure-api=${secureValue}; Path=/`,
      `session_id=${sessionValue}; Domain=example.test; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=4000000`,
      'pathless=value; Secure; HttpOnly; SameSite=Lax',
    ]);

    expect(result.findings.some((item) => item.title.includes('SameSite=None without Secure'))).toBe(true);
    expect(result.findings.some((item) => item.title.includes('violates the __Host- prefix'))).toBe(true);
    expect(result.findings.some((item) => item.title.includes('violates the __Secure- prefix'))).toBe(true);
    expect(result.findings.some((item) => item.title.includes('shared with sibling subdomains'))).toBe(true);
    expect(result.findings.some((item) => item.title.includes('long Max-Age'))).toBe(true);
    expect(result.findings.some((item) => item.title.includes('no Path attribute'))).toBe(true);
    const evidence = result.findings.map((item) => item.evidence ?? '').join('\n');
    expect(evidence).not.toContain(hostValue);
    expect(evidence).not.toContain(secureValue);
    expect(evidence).not.toContain(sessionValue);
    const issue = result.issues.find((item) => item.cookieName === '__Host-session');
    expect(issue?.rawHeader).toBe(
      '__Host-session=***; Domain=example.test; Path=/private; SameSite=None; Max-Age=4000000',
    );
    expect(issue?.rawHeader).toContain('Domain=example.test; Path=/private; SameSite=None');
    expect(JSON.stringify(result)).not.toContain(hostValue);
    expect(JSON.stringify(result)).not.toContain(secureValue);
    expect(JSON.stringify(result)).not.toContain(sessionValue);
  });
});

describe('HTML security and quality audit', () => {
  it('requires an exact HTML MIME essence', () => {
    const wrongMime = new PageAnalyzer().analyze(
      makeInput({ contentType: 'text/htmlx', body: '<html><head><title>Fixture</title></head><body><h1>H</h1></body></html>' }),
    );
    expect(wrongMime.meta).toBeUndefined();
    expect(wrongMime.links).toEqual([]);

    const html = new PageAnalyzer().analyze(
      makeInput({ contentType: 'text/html; charset=utf-8', body: '<html><head><title>Fixture</title></head><body><h1>H</h1></body></html>' }),
    );
    expect(html.meta?.title).toBe('Fixture');
  });

  it('resolves fragment-only links against base href and skips only same-document fragments', () => {
    const based = new PageAnalyzer().analyze(
      makeInput({
        body: '<html><head><base href="https://cdn.example.test/docs/"></head><body><a href="#section">Section</a></body></html>',
      }),
    );
    expect(based.links.map((link) => link.targetUrl)).toEqual([
      'https://cdn.example.test/docs/#section',
    ]);

    const sameDocument = new PageAnalyzer().analyze(
      makeInput({ body: '<html><body><a href="#section">Section</a></body></html>' }),
    );
    expect(sameDocument.links).toEqual([]);
  });

  it('accepts current-password autocomplete and recognizes only actual event-handler attributes', () => {
    const output = new PageAnalyzer().analyze(
      makeInput({
        body: `<html><body>
          <form method="post"><input type="password" autocomplete="current-password"></form>
          <button onclick="run()">Click</button>
          <div onload="run()" onion="not an event" oncustom="not an event"></div>
        </body></html>`,
      }),
    );

    expect(output.findings.some((item) => item.title === 'Password form does not restrict autocomplete')).toBe(
      false,
    );
    const eventFinding = output.findings.find((item) => item.title === 'Inline event handlers are present');
    expect(eventFinding?.evidence).toBe('Event handler attributes: onclick, onload');
    expect(eventFinding?.evidence).not.toContain('onion');
    expect(eventFinding?.evidence).not.toContain('oncustom');
  });

  it('redacts query credentials from redirect and meta-refresh evidence', () => {
    const output = new PageAnalyzer().analyze(
      makeInput({
        redirectChain: [
          {
            url: 'https://example.test/start?access_token=redirect-secret',
            statusCode: 302,
            location: '/next?code=location-secret',
          },
          {
            url: 'https://example.test/next?session=session-secret',
            statusCode: 301,
            location: '/final?jwt=location-jwt-secret',
          },
        ],
        body: `<html><head>
          <meta http-equiv="refresh" content="0;url=https://redirect.example.test/path?access_token=meta-secret&amp;code=oauth-secret">
        </head><body></body></html>`,
      }),
    );
    const evidence = output.findings.map((item) => item.evidence ?? '').join('\n');

    for (const secret of [
      'redirect-secret',
      'location-secret',
      'session-secret',
      'location-jwt-secret',
      'meta-secret',
      'oauth-secret',
    ]) {
      expect(evidence).not.toContain(secret);
    }
    expect(output.findings.find((item) => item.category === 'redirect')?.evidence).toContain(
      'access_token',
    );
    expect(output.findings.find((item) => item.title === 'Meta refresh can redirect visitors')?.evidence).toContain(
      'access_token',
    );
  });

  it('finds mixed content, unsafe targets/forms, missing SRI, and resolves references against base href', () => {
    const sourceMapDirective = '/' + '/# sourceMappingURL=app.js.map';
    const body = `<!doctype html>
      <html><head>
        <base href="https://cdn.example.test/assets/">
        <title>Audit</title>
        <link rel="canonical" href="https://other.example.test/canonical">
        <link rel="stylesheet" href="styles.css">
        <script src="https://cdn.example.test/app.js"></script>
        <meta http-equiv="refresh" content="0;url=https://redirect.example.test/">
      </head><body>
        <a href="/go" target="_blank">Open</a>
        <a href="javascript:alert(1)">Script URL</a>
        <img src="http://images.example.test/photo.png">
        <iframe src="/frame"></iframe>
        <form action="http://login.example.test/session" method="GET">
          <input type="password" name="password">
        </form>
        <button onclick="run()">Click</button>
        <!-- TODO: remove password credential note -->
        <input type="hidden" name="api_token" value="AbC123xYz890LmN456pQrStUvW">
        <script>${sourceMapDirective}</script>
        <script type="application/ld+json">{invalid}</script>
        <h1>One</h1><h1>Two</h1>
      </body></html>`;
    const output = new PageAnalyzer().analyze(makeInput({ body }));
    const titles = output.findings.map((item) => item.title);

    expect(titles).toContain('Mixed content loaded from HTTP');
    expect(titles).toContain('target="_blank" link is missing rel="noopener" or rel="noreferrer"');
    expect(titles).toContain('Password form submits over HTTP');
    expect(titles).toContain('Password form does not restrict autocomplete');
    expect(titles).toContain('GET form contains a password field');
    expect(titles).toContain('Cross-origin script or stylesheet is missing SRI');
    expect(titles).toContain('Iframe is missing sandbox');
    expect(titles).toContain('Document base URL points off-origin');
    expect(titles).toContain('Meta refresh can redirect visitors');
    expect(titles).toContain('Inline event handlers are present');
    expect(titles).toContain('javascript: URL is present');
    expect(titles).toContain('HTML comment contains a credential or TODO marker');
    expect(titles).toContain('Hidden input contains a token-like value');
    expect(titles).toContain('Source map reference is present');
    expect(titles).toContain('JSON-LD block is invalid');
    expect(titles).toContain('Missing meta description');
    expect(titles).toContain('HTML language is missing');
    expect(titles).toContain('Missing viewport metadata');
    expect(titles).toContain('Page has multiple H1 headings');
    expect(titles).toContain('Canonical URL points off-origin');
    expect(titles).toContain('Open Graph metadata is incomplete');
    expect(titles).toContain('Twitter card metadata is missing');
    expect(output.links.some((link) => link.targetUrl === 'https://cdn.example.test/go')).toBe(true);
    expect(output.assets.some((asset) => asset.url === 'https://cdn.example.test/assets/styles.css')).toBe(true);

    const content = new ContentExtractor().extract(
      '<html><head><base href="https://cdn.example.test/docs/"></head><body><main><p><a href="guide">Guide</a></p></main></body></html>',
      PAGE_URL,
    );
    expect(content.markdown).toContain('https://cdn.example.test/docs/guide');
  });
});

describe('JavaScript static analysis', () => {
  it('extracts modern endpoint forms and inventories sinks while redacting secret families', () => {
    const githubToken = `github_pat_${'A'.repeat(30)}`;
    const awsSecret = 'A'.repeat(40);
    const anthropicKey = `sk-ant-api03-${'B'.repeat(40)}`;
    const dbUri = 'postgresql://scanner:DbPasswordSensitive123@db.example.test/app';
    const code = `
      const users = fetch(\`/api/v1/users/\${userId}?token=QuerySecretValue123\`);
      const stream = new EventSource('/events');
      const socket = new WebSocket('wss://socket.example.test/live');
      const graphql = new URL('/graphql', window.location.href);
      const routes = [{ path: '/admin' }];
      const bucket = 's3://assets.example.test/public/app.js';
      const absolute = 'https://api.example.test/v1/items';
      const pat = '${githubToken}';
      const aws_secret_access_key = '${awsSecret}';
      const anthropic = '${anthropicKey}';
      const database = '${dbUri}';
      element.innerHTML = source;
      element.outerHTML = value;
      element.insertAdjacentHTML('beforeend', value);
      document.write(value);
      eval(source);
      const dynamic = new Function('value', 'return value');
      setTimeout('run()', 10);
      window.postMessage(data, '*');
      window.addEventListener('message', (event) => { consume(event.data); });
    `;
    const analyzer = new JsAnalyzer();
    const result = analyzer.analyze({ sourceUrl: `${PAGE_URL}/app.js`, code });
    const endpoints = result.endpoints.map((endpoint) => endpoint.endpoint);
    const secretTypes = result.secretCandidates.map((candidate) => candidate.type);
    const sinkTypes = (result.dangerousSinks ?? []).map((sink) => sink.type);

    expect(endpoints).toContain('/api/v1/users/{dynamic}?token=***REDACTED***');
    expect(endpoints).toContain('/events');
    expect(endpoints).toContain('wss://socket.example.test/live');
    expect(endpoints).toContain('/graphql');
    expect(endpoints).toContain('/admin');
    expect(endpoints).toContain('s3://assets.example.test/public/app.js');
    expect(endpoints).toContain('https://api.example.test/v1/items');
    expect(secretTypes).toContain('github-fine-grained-token');
    expect(secretTypes).toContain('aws-secret-access-key');
    expect(secretTypes).toContain('anthropic-api-key');
    expect(secretTypes).toContain('database-connection-uri');
    for (const sink of [
      'innerHTML',
      'outerHTML',
      'insertAdjacentHTML',
      'document.write',
      'eval',
      'new Function',
      'string setTimeout',
      'postMessage wildcard origin',
      'message listener without origin check',
    ]) {
      expect(sinkTypes).toContain(sink);
    }

    const serialized = JSON.stringify({ result, findings: analyzer.toFindings(result) });
    for (const raw of [githubToken, awsSecret, anthropicKey, dbUri, 'QuerySecretValue123']) {
      expect(serialized).not.toContain(raw);
    }
    expect(serialized).toContain('***REDACTED***');
  });

  it('classifies JWTs as JWT and only matches Discord tokens with the real token shape', () => {
    const jwt = [
      'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9',
      'eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIn0',
      'SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c',
    ].join('.');
    const discord = `${'A'.repeat(24)}.${'B'.repeat(6)}.${'C'.repeat(27)}`;
    const mfaDiscord = `mfa.${'D'.repeat(84)}`;
    const looseNonDiscord = `${'E'.repeat(20)}.${'F'.repeat(10)}.${'G'.repeat(20)}`;

    const result = new JsAnalyzer().analyze({
      sourceUrl: `${PAGE_URL}/tokens.js`,
      code: `const jwt = "${jwt}"; const discord = "${discord}"; const mfa = "${mfaDiscord}"; const other = "${looseNonDiscord}";`,
    });
    const types = result.secretCandidates.map((candidate) => candidate.type);

    expect(types).toContain('jwt');
    expect(types).toContain('discord-bot-token');
    expect(types.filter((type) => type === 'discord-bot-token')).toHaveLength(2);
    expect(
      result.secretCandidates.find((candidate) => candidate.redactedMatch === `${jwt.slice(0, 4)}***REDACTED***${jwt.slice(-4)}`)?.type,
    ).toBe('jwt');
  });

  it('fingerprints expanded infrastructure, frameworks, libraries, analytics and services deterministically', () => {
    const $ = cheerio.load('<html><head><meta name="generator" content="Ghost"><script src="/_nuxt/app.js"></script><script src="https://js.stripe.com/v3"></script><link rel="stylesheet" href="/tailwind.css"></head><body><div class="flex grid items-center mx-auto text-xl bg-blue-500 p-4"></div></body></html>');
    const techs = fingerprintTechnologies(
      { server: 'Caddy', 'x-vercel-id': 'iad1::abc', 'x-powered-by': 'FastAPI' },
      $,
      ['laravel_session=redacted'],
    );
    const names = techs.map((technology) => technology.name);
    expect(names).toContain('Caddy');
    expect(names).toContain('Vercel');
    expect(names).toContain('FastAPI');
    expect(names).toContain('Ghost');
    expect(names).toContain('Nuxt');
    expect(names).toContain('Tailwind');
    expect(names).toContain('Stripe');
    expect(names).toContain('Laravel');
    expect(names).toEqual([...names].sort());
    expect(techs).toEqual(fingerprintTechnologies(
      { server: 'Caddy', 'x-vercel-id': 'iad1::abc', 'x-powered-by': 'FastAPI' },
      $,
      ['laravel_session=redacted'],
    ));
  });
});

describe('grades and report renderers', () => {
  it('calculates site/page grades and includes them in JSON, Markdown and offline HTML', () => {
    expect(calculateSecurityGrade({ critical: 0, high: 0, medium: 0, low: 0, info: 0 })).toBe('A');
    expect(calculateSecurityGrade({ critical: 1, high: 0, medium: 0, low: 0, info: 0 })).toBe('F');

    const findings = [
      finding('cookie-1', 'medium', { category: 'cookie' }),
      finding('header-1', 'low', { category: 'security-header' }),
    ];
    const result = makeResult(findings);
    const json = JSON.parse(renderJsonReport(result)) as ScanResult;
    expect(json.summary.securityGrade).toBe(gradeFindings(findings));
    expect(json.summary.pageSecurityGrades?.[PAGE_URL]).toBe(gradeFindings(findings));
    expect(json.pages[0]?.securityGrade).toBe(gradeFindings(findings));

    const markdown = renderMarkdownReport(result);
    expect(markdown).toContain('Security grade');
    expect(markdown).toContain('### cookie');
    expect(markdown).toContain('### security-header');
    const html = renderHtmlReport(result);
    expect(html).toContain('Security grade');
    expect(html).toContain('finding-category');
    expect(html).toContain('Grade');
  });

  it('renders SARIF 2.1.0 and safe CSV findings', () => {
    const result = makeResult([
      finding('html-1', 'high', {
        title: '=HYPERLINK("https://bad.example","open")',
        evidence: 'a "quoted" value',
      }),
    ]);
    const sarif = JSON.parse(renderSarifReport(result)) as {
      version: string;
      runs: Array<{ results: Array<{ ruleId: string; level: string; locations: unknown[] }> }>;
    };
    expect(sarif.version).toBe('2.1.0');
    expect(sarif.runs[0]?.results[0]?.ruleId).toBe('html-1');
    expect(sarif.runs[0]?.results[0]?.level).toBe('error');
    expect(sarif.runs[0]?.results[0]?.locations).toHaveLength(1);

    const csv = renderCsvFindings(result);
    expect(csv).toContain("'=HYPERLINK");
    expect(csv).toContain('"a ""quoted"" value"');
    expect(csv.startsWith('"id","category","severity"')).toBe(true);
  });

  it('allows every page analysis stage to be disabled independently', () => {
    const output = new PageAnalyzer().analyze(makeInput({
      headers: { 'content-type': 'text/html; charset=utf-8', server: 'nginx', 'x-powered-by': 'Express' },
      setCookies: ['session=abc123'],
      features: { headers: false, cookies: false, html: false, quality: false, technologies: false },
    }));
    expect(output.findings).toEqual([]);
    expect(output.securityHeaders).toEqual({ present: {}, missing: [] });
    expect(output.cookieIssues).toEqual([]);
    expect(output.technologies).toEqual([]);
  });
});
