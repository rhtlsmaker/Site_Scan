import { describe, expect, it } from 'vitest';
import { createCrawler } from '../../src/crawler/index.js';
import { DEFAULT_CRAWL_LIMITS, DEFAULT_RECON_CONFIG } from '../../src/types/index.js';
import type {
  CrawlCheckpoint,
  FetchResponse,
  Fetcher,
  QueuedUrl,
  ScanConfig,
} from '../../src/types/index.js';

function response(url: string, body: string): FetchResponse {
  return {
    requestedUrl: url,
    finalUrl: url,
    statusCode: 200,
    ok: true,
    headers: { 'content-type': 'text/html' },
    setCookies: [],
    contentType: 'text/html; charset=utf-8',
    body,
    bodyBytes: body.length,
    truncated: false,
    skippedBinary: false,
    redirectChain: [],
    durationMs: 1,
    fetchedAt: new Date().toISOString(),
  };
}

function config(overrides: Partial<ScanConfig['limits']> = {}): ScanConfig {
  return {
    targetUrl: 'http://example.com/',
    allowPrivateHosts: true,
    userAgent: 'site-scan-engine-regression-test',
    limits: { ...DEFAULT_CRAWL_LIMITS, rateLimitMs: 0, maxDepth: 2, ...overrides },
    recon: {
      ...DEFAULT_RECON_CONFIG,
      respectRobotsTxt: false,
      useSitemap: false,
      probeStandardPaths: false,
    },
    output: { dbPath: ':memory:', formats: [] },
  };
}

function links(body: string): string[] {
  return [...body.matchAll(/<a\s+href="([^"]+)"/g)].map((match) => match[1] ?? '');
}

describe('CrawlerEngine worker and checkpoint regressions', () => {
  it('rejects with an onResponse callback error instead of swallowing it', async () => {
    const failure = new Error('onResponse persistence failed');
    const fetcher: Fetcher = {
      name: 'on-response-error-test',
      fetch: async (request) => response(request.url, ''),
    };

    await expect(createCrawler(fetcher).crawl(config({ concurrency: 2 }), {
      onResponse: async () => { throw failure; },
    })).rejects.toBe(failure);
  });

  it('rejects with an onCheckpoint callback error instead of swallowing it', async () => {
    const failure = new Error('onCheckpoint persistence failed');
    const fetcher: Fetcher = {
      name: 'on-checkpoint-error-test',
      fetch: async (request) => response(request.url, ''),
    };

    await expect(createCrawler(fetcher).crawl(config({ concurrency: 1 }), {
      onResponse: async () => [],
      onCheckpoint: async () => { throw failure; },
    })).rejects.toBe(failure);
  });

  it('retains links discovered on the final allowed page for resume', async () => {
    const calls: string[] = [];
    const fetcher: Fetcher = {
      name: 'frontier-test',
      fetch: async (request) => {
        calls.push(request.url);
        return response(request.url, request.url === 'http://example.com/' ? '<a href="/next">next</a>' : '');
      },
    };
    const callbacks = {
      onResponse: async (_item: QueuedUrl, fetched: FetchResponse) => links(fetched.body),
    };

    const first = await createCrawler(fetcher).crawl(config({ concurrency: 1, maxPages: 1 }), callbacks);
    expect(first.fetchedCount).toBe(1);
    expect(first.remainingQueue.map((item) => item.normalizedUrl)).toEqual(['http://example.com/next']);
    const checkpoint: CrawlCheckpoint = { visited: first.visited, queue: first.remainingQueue };

    const second = await createCrawler(fetcher).crawl(
      config({ concurrency: 1, maxPages: 1 }),
      callbacks,
      checkpoint,
    );
    expect(second.fetchedCount).toBe(1);
    expect(second.remainingQueue).toEqual([]);
    expect(calls).toEqual(['http://example.com/', 'http://example.com/next']);
  });

  it('keeps idle workers available when an active page discovers new work', async () => {
    let releaseSeed!: () => void;
    let markSeedStarted!: () => void;
    const seedGate = new Promise<void>((resolve) => { releaseSeed = resolve; });
    const seedStarted = new Promise<void>((resolve) => { markSeedStarted = resolve; });
    let active = 0;
    let maxActive = 0;
    const fetcher: Fetcher = {
      name: 'worker-pool-test',
      fetch: async (request) => {
        const pathname = new URL(request.url).pathname;
        active += 1;
        maxActive = Math.max(maxActive, active);
        try {
          if (pathname === '/') {
            markSeedStarted();
            await seedGate;
            return response(request.url, '<a href="/one">1</a><a href="/two">2</a><a href="/three">3</a>');
          }
          await new Promise<void>((resolve) => { setTimeout(resolve, 25); });
          return response(request.url, '');
        } finally {
          active -= 1;
        }
      },
    };

    const crawling = createCrawler(fetcher).crawl(config({ concurrency: 3, maxPages: 4 }), {
      onResponse: async (_item, fetched) => links(fetched.body),
    });
    await seedStarted;
    releaseSeed();
    const result = await crawling;

    expect(result.fetchedCount).toBe(4);
    expect(result.remainingQueue).toEqual([]);
    expect(maxActive).toBe(3);
  });

  it('passes the crawl AbortSignal to robots and sitemap control fetches', async () => {
    const controller = new AbortController();
    const requests: Array<{ pathname: string; signal?: AbortSignal }> = [];
    const fetcher: Fetcher = {
      name: 'control-signal-test',
      fetch: async (request) => {
        const pathname = new URL(request.url).pathname;
        requests.push({ pathname, signal: request.signal });
        if (pathname === '/robots.txt') {
          return response(request.url, 'Sitemap: http://example.com/index.xml');
        }
        if (pathname === '/index.xml') {
          return response(request.url, '<urlset></urlset>');
        }
        return response(request.url, '');
      },
    };
    const scanConfig = config();
    scanConfig.recon = {
      ...scanConfig.recon,
      respectRobotsTxt: true,
      useSitemap: true,
      probeStandardPaths: false,
    };

    await createCrawler(fetcher).crawl(
      scanConfig,
      { onResponse: async () => [] },
      undefined,
      controller.signal,
    );

    expect(requests.filter(({ pathname }) => pathname === '/robots.txt' || pathname === '/index.xml')).toEqual([
      { pathname: '/robots.txt', signal: controller.signal },
      { pathname: '/index.xml', signal: controller.signal },
    ]);
  });

  it('does not start another serial sitemap request after the crawl is aborted', async () => {
    const controller = new AbortController();
    const calls: string[] = [];
    const fetcher: Fetcher = {
      name: 'sitemap-abort-test',
      fetch: async (request) => {
        const pathname = new URL(request.url).pathname;
        calls.push(pathname);
        if (pathname === '/robots.txt') {
          return response(
            request.url,
            [
              'Sitemap: http://example.com/first.xml',
              'Sitemap: http://example.com/second.xml',
            ].join('\n'),
          );
        }
        if (pathname === '/first.xml') {
          controller.abort();
          return response(request.url, '<urlset></urlset>');
        }
        return response(request.url, '');
      },
    };
    const scanConfig = config();
    scanConfig.recon = {
      ...scanConfig.recon,
      respectRobotsTxt: true,
      useSitemap: true,
      probeStandardPaths: false,
    };

    const result = await createCrawler(fetcher).crawl(
      scanConfig,
      { onResponse: async () => [] },
      undefined,
      controller.signal,
    );

    expect(calls).toEqual(['/robots.txt', '/first.xml']);
    expect(result.aborted).toBe(true);
  });
});
