import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import {
  createCrawler,
  createHttpFetcher,
  isAllowedByRobots,
  isHostAllowed,
  isPrivateHost,
  normalizeUrl,
  registrableDomain,
  parseRobotsTxt,
  parseSitemapXml,
  extractPathKey,
} from '../../src/crawler/index.ts';
import type {
  FetchRequest,
  Fetcher,
  FetchResponse,
  ScanConfig,
  CrawlCheckpoint,
} from '../../src/types/index.ts';
import { DEFAULT_CRAWL_LIMITS, DEFAULT_RECON_CONFIG } from '../../src/types/index.ts';
import { startTestServer, type TestServerHandle } from '../fixtures/test-server.ts';

let server: TestServerHandle;

beforeAll(async () => {
  server = await startTestServer();
});

afterAll(async () => {
  await server.close();
});

function makeConfig(baseUrl: string, overrides: Partial<ScanConfig> = {}): ScanConfig {
  return {
    targetUrl: baseUrl,
    allowPrivateHosts: true,
    userAgent: 'site-scan-test/1.0',
    limits: { ...DEFAULT_CRAWL_LIMITS },
    recon: { ...DEFAULT_RECON_CONFIG },
    output: { dbPath: ':memory:', formats: ['json'] },
    ...overrides,
  };
}

function makeFetchRequest(url: string, overrides: Partial<FetchRequest> = {}): FetchRequest {
  let hostname = '';
  try {
    hostname = new URL(url).hostname;
  } catch {
    hostname = '';
  }
  return {
    url,
    timeoutMs: 3000,
    maxRedirects: 5,
    maxBodyBytes: 2 * 1024 * 1024,
    allowPrivateHosts: true,
    allowedHosts: hostname !== '' ? [hostname] : [],
    ...overrides,
  };
}

function extractLinks(html: string): string[] {
  const links: string[] = [];
  const re = /<a\b[^>]*href\s*=\s*["']([^"']*)["']/gi;
  let match = re.exec(html);
  while (match !== null) {
    if (match[1] !== undefined) links.push(match[1]);
    match = re.exec(html);
  }
  return links;
}

function pathOf(url: string): string {
  try {
    return new URL(url).pathname;
  } catch {
    return url;
  }
}

describe('url-utils', () => {
  it('normalizes fragments, host casing, default ports, and query ordering', () => {
    expect(normalizeUrl('HTTP://Example.COM:80/a/b#frag')).toBe('http://example.com/a/b');
    expect(normalizeUrl('https://example.com:443/x')).toBe('https://example.com/x');
    expect(normalizeUrl('https://example.com/path?b=2&a=1')).toBe(
      'https://example.com/path?a=1&b=2',
    );
  });

  it('resolves relative URLs against a base', () => {
    expect(normalizeUrl('/about', 'http://example.com/')).toBe('http://example.com/about');
    expect(normalizeUrl('about', 'http://example.com/')).toBe('http://example.com/about');
  });

  it('rejects non-http(s) protocols', () => {
    expect(normalizeUrl('mailto:a@b.com')).toBeNull();
    expect(normalizeUrl('javascript:alert(1)')).toBeNull();
    expect(normalizeUrl('data:text/plain,hi')).toBeNull();
    expect(normalizeUrl('ftp://example.com/x')).toBeNull();
  });

  it('classifies private hosts', () => {
    expect(isPrivateHost('localhost')).toBe(true);
    expect(isPrivateHost('127.0.0.1')).toBe(true);
    expect(isPrivateHost('10.1.2.3')).toBe(true);
    expect(isPrivateHost('172.16.0.1')).toBe(true);
    expect(isPrivateHost('172.31.255.255')).toBe(true);
    expect(isPrivateHost('192.168.1.1')).toBe(true);
    expect(isPrivateHost('169.254.0.1')).toBe(true);
    expect(isPrivateHost('0.0.0.0')).toBe(true);
    expect(isPrivateHost('::1')).toBe(true);
    expect(isPrivateHost('fc00::1')).toBe(true);
    expect(isPrivateHost('fe80::1')).toBe(true);
    expect(isPrivateHost('93.184.216.34')).toBe(false);
    expect(isPrivateHost('example.com')).toBe(false);
  });

  it('checks host allow-list', () => {
    expect(isHostAllowed(new URL('http://example.com/x'), ['example.com'])).toBe(true);
    expect(isHostAllowed(new URL('http://example.com/x'), ['other.com'])).toBe(false);
    expect(isHostAllowed(new URL('http://example.com/x'), [])).toBe(false);
    expect(isHostAllowed(new URL('http://news.example.com/x'), ['*.example.com'])).toBe(true);
    expect(isHostAllowed(new URL('http://example.com/x'), ['*.example.com'])).toBe(true);
    expect(isHostAllowed(new URL('http://badexample.com/x'), ['*.example.com'])).toBe(false);
    expect(registrableDomain('www.naver.com')).toBe('naver.com');
    expect(registrableDomain('news.naver.com')).toBe('naver.com');
    expect(registrableDomain('www.example.co.kr')).toBe('example.co.kr');
  });

  it('extracts the query-free path key', () => {
    expect(extractPathKey('http://example.com/a/b?x=1')).toBe('http://example.com/a/b');
  });
});

describe('robots', () => {
  it('parses disallow rules and sitemaps', () => {
    const parsed = parseRobotsTxt(
      'User-agent: *\nDisallow: /secret\nDisallow: /private/\nSitemap: https://example.com/sitemap.xml\n',
      'MyBot/1.0',
    );
    expect(parsed.disallow).toEqual(['/secret', '/private/']);
    expect(parsed.sitemaps).toEqual(['https://example.com/sitemap.xml']);
  });

  it('applies rules only to matching user agents', () => {
    const body = 'User-agent: Googlebot\nDisallow: /google-only\nUser-agent: *\nDisallow: /all\n';
    expect(parseRobotsTxt(body, 'MyBot').disallow).toEqual(['/all']);
  });

  it('matches disallow prefix and wildcard rules', () => {
    expect(isAllowedByRobots('/secret-disallowed', ['/secret-disallowed'])).toBe(false);
    expect(isAllowedByRobots('/secret-disallowed/x', ['/secret-disallowed'])).toBe(false);
    expect(isAllowedByRobots('/public', ['/secret-disallowed'])).toBe(true);
    expect(isAllowedByRobots('/foo/bar', ['/foo*'])).toBe(false);
    expect(isAllowedByRobots('/x', [])).toBe(true);
  });

  it('extracts sitemap <loc> URLs', () => {
    const xml = `<?xml version="1.0"?>
      <urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
        <url><loc>http://example.com/a</loc></url>
        <url><loc>http://example.com/b?x=1&amp;y=2</loc></url>
      </urlset>`;
    expect(parseSitemapXml(xml)).toEqual(['http://example.com/a', 'http://example.com/b?x=1&y=2']);
  });
});

describe('HttpFetcher', () => {
  const fetcher = createHttpFetcher();

  it('fetches a page and preserves headers and cookies', async () => {
    const res = await fetcher.fetch(makeFetchRequest(`${server.baseUrl}/`));
    expect(res.statusCode).toBe(200);
    expect(res.ok).toBe(true);
    expect(res.body).toContain('SiteScan Demo Home');
    expect(res.setCookies.length).toBe(2);
    expect(res.contentType.toLowerCase()).toContain('text/html');
  });

  it('tracks redirect chains manually', async () => {
    const res = await fetcher.fetch(makeFetchRequest(`${server.baseUrl}/old-page`));
    expect(res.finalUrl).toBe(`${server.baseUrl}/about`);
    expect(res.redirectChain.length).toBeGreaterThanOrEqual(2);
    expect(res.redirectChain[0]?.statusCode).toBe(301);
    expect(res.redirectChain[0]?.location).toBe('/moved-page');
  });

  it('detects redirect loops', async () => {
    const res = await fetcher.fetch(makeFetchRequest(`${server.baseUrl}/loop-a`));
    expect(res.errorCode).toBe('REDIRECT_LOOP');
  });

  it('skips binary content early', async () => {
    const res = await fetcher.fetch(makeFetchRequest(`${server.baseUrl}/large.bin`));
    expect(res.skippedBinary).toBe(true);
    expect(res.bodyBytes).toBe(0);
    expect(res.body).toBe('');
  });

  it('truncates oversized bodies', async () => {
    const res = await fetcher.fetch(
      makeFetchRequest(`${server.baseUrl}/huge-html`, { maxBodyBytes: 1024 * 512 }),
    );
    expect(res.errorCode).toBe('BODY_TOO_LARGE');
    expect(res.truncated).toBe(true);
    expect(res.bodyBytes).toBe(0);
  });

  it('times out slow requests', async () => {
    const res = await fetcher.fetch(
      makeFetchRequest(`${server.baseUrl}/slow`, { timeoutMs: 300 }),
    );
    expect(res.errorCode).toBe('TIMEOUT');
  });

  it('blocks SSRF to private hosts by default', async () => {
    const res = await fetcher.fetch(
      makeFetchRequest(`${server.baseUrl}/`, { allowPrivateHosts: false }),
    );
    expect(res.errorCode).toBe('SSRF_BLOCKED');
  });

  it('blocks out-of-scope hosts', async () => {
    const res = await fetcher.fetch(
      makeFetchRequest(`${server.baseUrl}/`, { allowedHosts: ['other.example'] }),
    );
    expect(res.errorCode).toBe('SCOPE_BLOCKED');
  });

  it('rejects invalid URLs', async () => {
    const res = await fetcher.fetch(makeFetchRequest('not-a-valid-url'));
    expect(res.errorCode).toBe('INVALID_URL');
  });
});

describe('CrawlerEngine', () => {
  it('crawls same-origin pages, discovers sitemap, and honors robots.txt', async () => {
    const crawler = createCrawler();
    const pages = new Map<string, FetchResponse>();

    const result = await crawler.crawl(
      makeConfig(server.baseUrl, {
        limits: { ...DEFAULT_CRAWL_LIMITS, concurrency: 4, rateLimitMs: 0 },
      }),
      {
        onResponse: async (_item, response) => {
          pages.set(_item.normalizedUrl, response);
          return extractLinks(response.body);
        },
      },
    );

    const paths = [...pages.keys()].map(pathOf);
    expect(paths).toContain('/');
    expect(paths).toContain('/about');
    expect(paths).toContain('/sitemap-only');
    expect(paths).not.toContain('/secret-disallowed');
    expect(result.robotsDisallowed.some((u) => pathOf(u) === '/secret-disallowed')).toBe(true);
    expect(result.discoveredSitemaps.length).toBeGreaterThanOrEqual(1);
    expect([...pages.values()].some((p) => p.finalUrl.includes('external.example.invalid'))).toBe(
      false,
    );
  });

  it('records redirect chains and redirect-loop errors as page records', async () => {
    const crawler = createCrawler();
    const pages = new Map<string, FetchResponse>();

    await crawler.crawl(
      makeConfig(server.baseUrl, {
        limits: { ...DEFAULT_CRAWL_LIMITS, concurrency: 4, rateLimitMs: 0 },
      }),
      {
        onResponse: async (item, response) => {
          pages.set(pathOf(item.normalizedUrl), response);
          return extractLinks(response.body);
        },
      },
    );

    const redirect = pages.get('/old-page');
    expect(redirect?.redirectChain.length).toBeGreaterThanOrEqual(2);

    const loop = pages.get('/loop-a');
    expect(loop?.errorCode).toBe('REDIRECT_LOOP');
  });

  it('caps query-trap variants per path', async () => {
    const crawler = createCrawler();
    const pages = new Map<string, FetchResponse>();

    await crawler.crawl(
      makeConfig(server.baseUrl, {
        limits: {
          ...DEFAULT_CRAWL_LIMITS,
          concurrency: 4,
          rateLimitMs: 0,
          maxQueryVariantsPerPath: 3,
        },
      }),
      {
        onResponse: async (item, response) => {
          pages.set(item.normalizedUrl, response);
          return extractLinks(response.body);
        },
      },
    );

    const trapCount = [...pages.keys()].filter((u) => pathOf(u) === '/trap').length;
    expect(trapCount).toBeLessThanOrEqual(3);
  });

  it('skips binary pages without buffering them', async () => {
    const crawler = createCrawler();
    const pages = new Map<string, FetchResponse>();

    await crawler.crawl(
      makeConfig(server.baseUrl, {
        limits: { ...DEFAULT_CRAWL_LIMITS, concurrency: 4, rateLimitMs: 0 },
      }),
      {
        onResponse: async (item, response) => {
          pages.set(pathOf(item.normalizedUrl), response);
          return extractLinks(response.body);
        },
      },
    );

    const bin = pages.get('/large.bin');
    expect(bin?.skippedBinary).toBe(true);
    expect(bin?.bodyBytes).toBe(0);
  });

  it('throws on an invalid seed URL', async () => {
    const crawler = createCrawler();
    await expect(
      crawler.crawl(makeConfig('not-a-valid-url'), {
        onResponse: async () => [],
      }),
    ).rejects.toThrow(/INVALID_URL/);
  });

  it('throws SSRF_BLOCKED for a private seed without allowPrivateHosts', async () => {
    const crawler = createCrawler();
    await expect(
      crawler.crawl(makeConfig(server.baseUrl, { allowPrivateHosts: false }), {
        onResponse: async () => [],
      }),
    ).rejects.toThrow(/SSRF_BLOCKED/);
  });

  it('accepts a custom Fetcher plugin without modification', async () => {
    const calls: string[] = [];
    const customFetcher: Fetcher = {
      name: 'mock',
      async fetch(request: FetchRequest): Promise<FetchResponse> {
        calls.push(request.url);
        return {
          requestedUrl: request.url,
          finalUrl: request.url,
          statusCode: 200,
          ok: true,
          headers: { 'content-type': 'text/html' },
          setCookies: [],
          contentType: 'text/html',
          body: '<a href="/next">next</a>',
          bodyBytes: 26,
          truncated: false,
          skippedBinary: false,
          redirectChain: [],
          durationMs: 1,
          fetchedAt: new Date().toISOString(),
        };
      },
    };

    const crawler = createCrawler(customFetcher);
    expect(crawler.fetcher).toBe(customFetcher);

    await crawler.crawl(
      makeConfig('http://example.com/', {
        limits: { ...DEFAULT_CRAWL_LIMITS, concurrency: 1, rateLimitMs: 0, maxDepth: 2 },
      }),
      {
        onResponse: async (_item, response) => extractLinks(response.body),
      },
    );

    expect(calls.length).toBeGreaterThan(0);
    expect(calls[0]).toContain('example.com');
  });

  it('resumes from a checkpoint without re-fetching visited pages', async () => {
    const fetchLog: string[] = [];

    const run = (initialState?: CrawlCheckpoint, maxPages = 100) =>
      createCrawler().crawl(
        makeConfig(server.baseUrl, {
          limits: { ...DEFAULT_CRAWL_LIMITS, concurrency: 1, rateLimitMs: 0, maxPages },
        }),
        {
          onResponse: async (item, response) => {
            fetchLog.push(item.normalizedUrl);
            return extractLinks(response.body);
          },
        },
        initialState,
      );

    const first = await run(undefined, 2);
    expect(first.fetchedCount).toBe(2);
    expect(first.remainingQueue.length).toBeGreaterThan(0);

    const checkpoint: CrawlCheckpoint = {
      visited: first.visited,
      queue: first.remainingQueue,
    };

    const second = await run(checkpoint, 100);
    expect(second.fetchedCount).toBeGreaterThan(0);
    expect(new Set(fetchLog).size).toBe(fetchLog.length);
  });
});
