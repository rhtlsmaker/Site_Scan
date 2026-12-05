import { describe, expect, it } from 'vitest';
import { createCrawler, isAllowedByRobots, parseRobotsTxt } from '../../src/crawler/index.js';
import { HttpFetcher } from '../../src/crawler/http-fetcher.js';
import type { FetchRequest, FetchResponse, Fetcher, ScanConfig } from '../../src/types/index.js';
import { DEFAULT_CRAWL_LIMITS, DEFAULT_RECON_CONFIG } from '../../src/types/index.js';

const BASE_URL = 'https://sitemap.example.test/';

function response(request: FetchRequest, body: string, contentType = 'application/xml'): FetchResponse {
  return {
    requestedUrl: request.url,
    finalUrl: request.url,
    statusCode: 200,
    ok: true,
    headers: { 'content-type': contentType },
    setCookies: [],
    contentType,
    body,
    bodyBytes: Buffer.byteLength(body),
    truncated: false,
    skippedBinary: false,
    redirectChain: [],
    durationMs: 1,
    fetchedAt: '2026-01-01T00:00:00.000Z',
  };
}

function httpRequest(overrides: Partial<FetchRequest> = {}): FetchRequest {
  return {
    url: 'https://example.test/',
    timeoutMs: 1000,
    maxRedirects: 5,
    maxBodyBytes: 1024 * 1024,
    allowPrivateHosts: true,
    ...overrides,
  };
}

function config(overrides: Partial<ScanConfig> = {}): ScanConfig {
  return {
    targetUrl: BASE_URL,
    allowedHosts: ['sitemap.example.test'],
    allowPrivateHosts: false,
    userAgent: 'SiteScanPassiveTest/1.0',
    limits: { ...DEFAULT_CRAWL_LIMITS, maxDepth: 1, maxPages: 10, concurrency: 1, rateLimitMs: 0 },
    recon: {
      ...DEFAULT_RECON_CONFIG,
      respectRobotsTxt: true,
      useSitemap: true,
      probeStandardPaths: false,
      analyzeJs: false,
    },
    output: { dbPath: ':memory:', formats: [] },
    ...overrides,
  };
}

function mapFetcher(documents: Map<string, { body: string; contentType?: string }>, calls: string[]): Fetcher {
  return {
    name: 'sitemap-test',
    async fetch(request: FetchRequest): Promise<FetchResponse> {
      const url = new URL(request.url);
      calls.push(url.pathname);
      const document = documents.get(url.pathname);
      if (document === undefined) {
        return {
          ...response(request, '', 'text/html'),
          statusCode: 404,
          ok: false,
        };
      }
      return response(request, document.body, document.contentType ?? 'application/xml');
    },
  };
}

describe('robots and sitemap handling', () => {
  it('collects Sitemap entries across User-Agent groups and preserves wildcard/end-anchor rules', () => {
    const parsed = parseRobotsTxt(
      [
        'User-agent: OtherCrawler',
        'Disallow: /other-only',
        'Sitemap: https://sitemap.example.test/first.xml',
        'User-agent: *',
        'Disallow: /private',
        'Sitemap: https://sitemap.example.test/second.xml',
      ].join('\n'),
      'SiteScanPassiveTest/1.0',
    );
    expect(parsed.sitemaps).toEqual([
      'https://sitemap.example.test/first.xml',
      'https://sitemap.example.test/second.xml',
    ]);
    expect(parsed.disallow).toEqual(['/private']);
    expect(isAllowedByRobots('/assets/app.js', ['/assets/*.js$'])).toBe(false);
    expect(isAllowedByRobots('/assets/app.js.map', ['/assets/*.js$'])).toBe(true);
    expect(isAllowedByRobots('/private/docs', ['/private'])).toBe(false);
    expect(isAllowedByRobots('/exact', ['/exact$'])).toBe(false);
    expect(isAllowedByRobots('/exact/more', ['/exact$'])).toBe(true);
  });

  it('strips inline comments and applies longest Allow/Disallow matches with Allow winning ties', () => {
    const parsed = parseRobotsTxt(
      [
        'User-agent: * # applies to every crawler',
        'Disallow: /private # protect this section',
        'Allow: /private/public # public subsection',
        'Disallow: /private/public/blocked',
        'Disallow: /shared',
        'Allow: /shared # explicit tie override',
        'Sitemap: https://sitemap.example.test/map.xml # discovered sitemap',
      ].join('\n'),
      'SiteScanPassiveTest/1.0',
    );

    expect(parsed.allow).toEqual(['/private/public', '/shared']);
    expect(parsed.disallow).toEqual(['/private', '/private/public/blocked', '/shared']);
    expect(parsed.sitemaps).toEqual(['https://sitemap.example.test/map.xml']);
    expect(isAllowedByRobots('/private/page', parsed.disallow, parsed.allow)).toBe(false);
    expect(isAllowedByRobots('/private/public/page', parsed.disallow, parsed.allow)).toBe(true);
    expect(isAllowedByRobots('/private/public/blocked', parsed.disallow, parsed.allow)).toBe(false);
    expect(isAllowedByRobots('/shared', parsed.disallow, parsed.allow)).toBe(true);
  });

  it('matches adversarial wildcard rules without regex backtracking', () => {
    const rule = `/${'*a'.repeat(100)}z`;
    const pathname = `/${'a'.repeat(20_000)}y`;

    expect(isAllowedByRobots(pathname, [rule])).toBe(true);
  });

  it('follows sitemap indexes and multiple sitemaps once, honoring robots for listed pages', async () => {
    const documents = new Map([
      [
        '/robots.txt',
        {
          contentType: 'text/plain',
          body: [
            'User-agent: UnrelatedBot',
            'Disallow: /other-only',
            `Sitemap: ${BASE_URL}index.xml`,
            'User-agent: *',
            'Disallow: /blocked',
            'Allow: /blocked/public',
            `Sitemap: ${BASE_URL}secondary.xml`,
            `Sitemap: ${BASE_URL}secondary.xml`,
          ].join('\n'),
        },
      ],
      [
        '/index.xml',
        {
          body: `<sitemapindex>
            <sitemap><loc>${BASE_URL}child.xml</loc></sitemap>
            <sitemap><loc>${BASE_URL}secondary.xml</loc></sitemap>
          </sitemapindex>`,
        },
      ],
      [
        '/secondary.xml',
        { body: `<urlset><url><loc>${BASE_URL}two</loc></url></urlset>` },
      ],
      [
        '/child.xml',
        {
          body: `<urlset>
            <url><loc>${BASE_URL}one</loc></url>
            <url><loc>${BASE_URL}blocked/page</loc></url>
            <url><loc>${BASE_URL}blocked/public/page</loc></url>
            <url><loc>${BASE_URL}two</loc></url>
          </urlset>`,
        },
      ],
      ['/', { contentType: 'text/html', body: '<html></html>' }],
      ['/one', { contentType: 'text/html', body: '<html></html>' }],
      ['/two', { contentType: 'text/html', body: '<html></html>' }],
      ['/blocked/public/page', { contentType: 'text/html', body: '<html></html>' }],
    ]);
    const calls: string[] = [];
    const crawler = createCrawler(mapFetcher(documents, calls));
    const result = await crawler.crawl(config(), { onResponse: async () => [] });

    expect(result.discoveredSitemaps).toEqual([
      `${BASE_URL}index.xml`,
      `${BASE_URL}secondary.xml`,
      `${BASE_URL}child.xml`,
    ]);
    expect(calls.filter((path) => path.endsWith('.xml'))).toEqual(['/index.xml', '/secondary.xml', '/child.xml']);
    expect(calls).toContain('/one');
    expect(calls).toContain('/two');
    expect(calls).toContain('/blocked/public/page');
    expect(calls).not.toContain('/blocked/page');
    expect(result.robotsDisallowed).toContain(`${BASE_URL}blocked/page`);
  });

  it('bounds sitemap-index traversal and deduplicates child entries', async () => {
    const childSitemaps = Array.from({ length: 40 }, (_, index) =>
      `<sitemap><loc>${BASE_URL}sitemap-${index}.xml</loc></sitemap>`,
    ).join('');
    const documents = new Map<string, { body: string; contentType?: string }>([
      ['/robots.txt', { contentType: 'text/plain', body: `Sitemap: ${BASE_URL}index.xml` }],
      ['/index.xml', { body: `<sitemapindex>${childSitemaps}${childSitemaps}</sitemapindex>` }],
      ['/', { contentType: 'text/html', body: '<html></html>' }],
    ]);
    const calls: string[] = [];
    const crawler = createCrawler(mapFetcher(documents, calls));
    const result = await crawler.crawl(config(), { onResponse: async () => [] });

    expect(result.discoveredSitemaps).toHaveLength(20);
    expect(new Set(result.discoveredSitemaps).size).toBe(20);
    expect(calls.filter((path) => path.startsWith('/sitemap-'))).toHaveLength(19);
  });
});

describe('HTTP response body handling', () => {
  it('treats structured +json and +xml media types as text', async () => {
    const originalFetch = globalThis.fetch;
    let responseContentType = '';
    globalThis.fetch = async () =>
      new Response('{"type":"problem"}', {
        status: 200,
        headers: { 'content-type': responseContentType },
      });

    try {
      for (const contentType of ['application/problem+json', 'application/vnd.api+json', 'application/example+xml']) {
        responseContentType = contentType;
        const result = await new HttpFetcher().fetch(httpRequest());
        expect(result.skippedBinary).toBe(false);
        expect(result.body).toBe('{"type":"problem"}');
      }
    } finally {
      globalThis.fetch = originalFetch;
    }
  });

  it('preserves timeout and abort codes when a body stream stops', async () => {
    const originalFetch = globalThis.fetch;
    let notifyBodyStarted = (): void => {};
    const waitForBodyStarted = (): Promise<void> =>
      new Promise((resolve) => {
        notifyBodyStarted = resolve;
      });
    globalThis.fetch = async (_input, init) => {
      const body = new ReadableStream<Uint8Array>({
        start(controller) {
          controller.enqueue(new TextEncoder().encode('partial body'));
          init?.signal?.addEventListener(
            'abort',
            () => controller.error(new DOMException('The operation was aborted.', 'AbortError')),
            { once: true },
          );
          notifyBodyStarted();
        },
      });
      return new Response(body, {
        status: 200,
        headers: { 'content-type': 'text/html' },
      });
    };

    try {
      const timedOut = await new HttpFetcher().fetch(httpRequest({ timeoutMs: 25 }));
      expect(timedOut.errorCode).toBe('TIMEOUT');

      const controller = new AbortController();
      const bodyStarted = waitForBodyStarted();
      const pending = new HttpFetcher().fetch(
        httpRequest({ signal: controller.signal, timeoutMs: 5000 }),
      );
      await bodyStarted;
      controller.abort();
      const aborted = await pending;
      expect(aborted.errorCode).toBe('ABORTED');
    } finally {
      globalThis.fetch = originalFetch;
    }
  });
});
