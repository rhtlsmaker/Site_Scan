import type {
  Fetcher,
  FetchResponse,
  ScanConfig,
} from '../types/config.js';
import type {
  CrawlCallbacks,
  CrawlCheckpoint,
  CrawlRunResult,
  ICrawler,
} from '../types/interfaces.js';
import type { QueuedUrl } from '../types/models.js';
import { HttpFetcher } from './http-fetcher.js';
import { HostRateLimiter } from './rate-limiter.js';
import { isAllowedByRobots, parseRobotsTxt, parseSitemapXml } from './robots.js';
import { extractPathKey, isHostAllowed, isPrivateHost, normalizeUrl, registrableDomain } from './url-utils.js';

const STANDARD_PATHS = ['/.well-known/security.txt', '/robots.txt', '/sitemap.xml'];
const MAX_SITEMAP_FILES = 20;

/**
 * BFS web crawler built on the pluggable `Fetcher` boundary.
 *
 * Implements same-host scope enforcement, robots.txt / sitemap discovery, standard-path
 * probing, per-host rate limiting with a global concurrency pool, crawler-trap (query
 * variant) protection, and resumable checkpoints.
 */
export class CrawlerEngine implements ICrawler {
  readonly fetcher: Fetcher;

  constructor(fetcher: Fetcher) {
    this.fetcher = fetcher;
  }

  async crawl(
    config: ScanConfig,
    callbacks: CrawlCallbacks,
    initialState?: CrawlCheckpoint,
    signal?: AbortSignal,
  ): Promise<CrawlRunResult> {
    const { limits, recon } = config;

    const seedNorm = normalizeUrl(config.targetUrl);
    if (!seedNorm) {
      throw new Error(`INVALID_URL: ${config.targetUrl}`);
    }
    const seed = new URL(seedNorm);
    if (!config.allowPrivateHosts && isPrivateHost(seed.hostname)) {
      throw new Error(`SSRF_BLOCKED: seed host ${seed.hostname} is private`);
    }

    const allowedHosts =
      config.allowedHosts && config.allowedHosts.length > 0 ? [...config.allowedHosts] : [seed.hostname];
    if (config.recon.includeSubdomains) {
      const domain = registrableDomain(seed.hostname);
      if (domain !== '' && !allowedHosts.includes(`*.${domain}`)) {
        allowedHosts.push(`*.${domain}`);
      }
    }

    const limiter = new HostRateLimiter(limits.rateLimitMs, limits.concurrency);

    const visited = new Set<string>(initialState?.visited ?? []);
    const queue: QueuedUrl[] = (initialState?.queue ?? []).map((item) => ({ ...item }));
    const queuedSet = new Set<string>(queue.map((item) => item.normalizedUrl));
    const inFlight = new Map<string, QueuedUrl>();

    if (!visited.has(seedNorm) && !queuedSet.has(seedNorm)) {
      queue.push({ url: seedNorm, normalizedUrl: seedNorm, depth: 0 });
      queuedSet.add(seedNorm);
    }

    const pathVariants = new Map<string, Set<string>>();
    for (const normalized of [...visited, ...queuedSet]) {
      const key = extractPathKey(normalized);
      let variants = pathVariants.get(key);
      if (!variants) {
        variants = new Set<string>();
        pathVariants.set(key, variants);
      }
      variants.add(normalized);
    }

    const robotsDisallowed: string[] = [];
    const discoveredSitemaps: string[] = [];
    const sitemapQueue: string[] = [];
    const seenSitemaps = new Set<string>();
    const seenSitemapUrls = new Set<string>();
    let allowRules: string[] = [];
    let disallowRules: string[] = [];

    let fetched = 0;
    let skipped = 0;
    let errorCount = 0;
    let aborted = signal?.aborted ?? false;

    const requestHeaders: Record<string, string> = {
      'user-agent': config.userAgent,
      ...(config.headers ?? {}),
    };
    const fetchControlRateLimited = async (url: string): Promise<FetchResponse | undefined> => {
      if (signal?.aborted) {
        aborted = true;
        return undefined;
      }
      const hostname = new URL(url).hostname;
      await limiter.acquire(hostname);
      try {
        if (signal?.aborted) {
          aborted = true;
          return undefined;
        }
        return await this.fetchControl(url, config, allowedHosts, requestHeaders, signal);
      } finally {
        limiter.release();
      }
    };

    const admitQueryVariant = (normalizedUrl: string): boolean => {
      const key = extractPathKey(normalizedUrl);
      let variants = pathVariants.get(key);
      if (!variants) {
        variants = new Set<string>();
        pathVariants.set(key, variants);
      }
      if (variants.has(normalizedUrl)) return true;
      if (variants.size >= limits.maxQueryVariantsPerPath) return false;
      variants.add(normalizedUrl);
      return true;
    };

    const enqueueLinks = (links: string[], parentDepth: number, baseUrl: string): void => {
      for (const raw of links) {
        const normalized = normalizeUrl(raw, baseUrl);
        if (!normalized) continue;
        let url: URL;
        try {
          url = new URL(normalized);
        } catch {
          continue;
        }
        if (!isHostAllowed(url, allowedHosts)) {
          skipped += 1;
          continue;
        }
        if (
          recon.respectRobotsTxt &&
          disallowRules.length > 0 &&
          !isAllowedByRobots(url.pathname, disallowRules, allowRules)
        ) {
          if (!robotsDisallowed.includes(normalized)) robotsDisallowed.push(normalized);
          skipped += 1;
          continue;
        }
        if (visited.has(normalized) || queuedSet.has(normalized)) continue;
        const depth = parentDepth + 1;
        if (depth > limits.maxDepth) {
          skipped += 1;
          continue;
        }
        if (!admitQueryVariant(normalized)) {
          skipped += 1;
          continue;
        }
        queuedSet.add(normalized);
        queue.push({ url: normalized, normalizedUrl: normalized, depth, parentUrl: baseUrl });
      }
    };

    const addSitemap = (rawUrl: string, baseUrl: string): void => {
      if (discoveredSitemaps.length >= MAX_SITEMAP_FILES) return;
      const normalized = normalizeUrl(rawUrl, baseUrl);
      if (normalized === null || seenSitemaps.has(normalized)) return;
      const sitemapUrl = new URL(normalized);
      if (!isHostAllowed(sitemapUrl, allowedHosts)) return;
      if (!config.allowPrivateHosts && isPrivateHost(sitemapUrl.hostname)) return;
      seenSitemaps.add(normalized);
      discoveredSitemaps.push(normalized);
      sitemapQueue.push(normalized);
    };

    const snapshotCheckpoint = (): CrawlCheckpoint => {
      const pending = [...inFlight.values(), ...queue];
      const seen = new Set<string>();
      return {
        visited: [...visited].filter((normalizedUrl) => !inFlight.has(normalizedUrl)),
        queue: pending.filter((item) => {
          if (seen.has(item.normalizedUrl)) return false;
          seen.add(item.normalizedUrl);
          return true;
        }).map((item) => ({ ...item })),
      };
    };
    let fatalError: unknown;
    let hasFatalError = false;
    const waitingWorkers = new Set<() => void>();
    const wakeWorkers = (): void => {
      for (const wake of waitingWorkers) wake();
      waitingWorkers.clear();
    };
    const waitForWork = (): Promise<void> => new Promise((resolve) => {
      waitingWorkers.add(resolve);
    });
    const recordFatalError = (error: unknown): void => {
      if (!hasFatalError) {
        fatalError = error;
        hasFatalError = true;
      }
      aborted = true;
      wakeWorkers();
    };

    let checkpointWrite: Promise<void> = Promise.resolve();
    const writeCheckpoint = (checkpoint: CrawlCheckpoint): Promise<void> => {
      checkpointWrite = checkpointWrite.then(async () => {
        if (hasFatalError || !callbacks.onCheckpoint) return;
        try {
          await callbacks.onCheckpoint(checkpoint);
        } catch (error) {
          recordFatalError(error);
        }
      });
      return checkpointWrite;
    };

    // Control fetch: robots.txt (disallow rules + sitemap discovery).
    if (recon.respectRobotsTxt || recon.useSitemap) {
      if (signal?.aborted) {
        aborted = true;
      } else {
        const robotsUrl = new URL('/robots.txt', seed).toString();
        const robotsRes = await fetchControlRateLimited(robotsUrl);
        if (signal?.aborted) aborted = true;
        if (
          robotsRes !== undefined &&
          !signal?.aborted &&
          !robotsRes.error &&
          !robotsRes.errorCode &&
          robotsRes.statusCode === 200
        ) {
          const parsed = parseRobotsTxt(robotsRes.body, config.userAgent);
          allowRules = parsed.allow;
          disallowRules = parsed.disallow;
          if (recon.useSitemap) {
            for (const sitemap of parsed.sitemaps) addSitemap(sitemap, robotsUrl);
          }
        }
      }
    }

    // Fall back to the standard sitemap location when robots.txt has no entries.
    if (recon.useSitemap && !signal?.aborted && discoveredSitemaps.length === 0) {
      addSitemap(new URL('/sitemap.xml', seed).toString(), seedNorm);
    }

    // Fetch multiple sitemaps and bounded sitemap-index children before starting workers.
    if (recon.useSitemap) {
      let sitemapUrlCount = 0;
      while (sitemapQueue.length > 0 && discoveredSitemaps.length <= MAX_SITEMAP_FILES) {
        if (signal?.aborted) {
          aborted = true;
          break;
        }
        const sitemapUrl = sitemapQueue.shift();
        if (sitemapUrl === undefined) break;
        const sitemapRes = await fetchControlRateLimited(sitemapUrl);
        if (signal?.aborted) {
          aborted = true;
          break;
        }
        if (
          sitemapRes === undefined ||
          sitemapRes.error ||
          sitemapRes.errorCode ||
          sitemapRes.statusCode !== 200
        ) continue;

        const locs = parseSitemapXml(sitemapRes.body);
        if (/<\s*sitemapindex\b/i.test(sitemapRes.body)) {
          for (const childSitemap of locs) addSitemap(childSitemap, sitemapUrl);
          continue;
        }

        for (const location of locs) {
          if (sitemapUrlCount >= limits.maxPages) break;
          const normalized = normalizeUrl(location, sitemapUrl);
          if (normalized === null || seenSitemapUrls.has(normalized)) continue;
          const pageUrl = new URL(normalized);
          if (!isHostAllowed(pageUrl, allowedHosts)) continue;
          seenSitemapUrls.add(normalized);
          sitemapUrlCount += 1;
          enqueueLinks([normalized], 0, sitemapUrl);
        }
      }
    }

    // Probe standard whitelisted metadata/config paths.
    if (recon.probeStandardPaths && !signal?.aborted) {
      const probeUrls = STANDARD_PATHS.map((path) => new URL(path, seed).toString());
      enqueueLinks(probeUrls, 0, seedNorm);
    }

    let activeWorkers = 0;
    let pagesSinceCheckpoint = 0;

    const worker = async (): Promise<void> => {
      while (!aborted && !hasFatalError && !signal?.aborted) {
        if (fetched >= limits.maxPages) return;
        const item = queue.shift();
        if (!item) {
          if (activeWorkers === 0) return;
          await waitForWork();
          continue;
        }
        if (visited.has(item.normalizedUrl)) continue;
        visited.add(item.normalizedUrl);
        inFlight.set(item.normalizedUrl, item);
        fetched += 1;
        activeWorkers += 1;

        let hostname = '';
        try {
          hostname = new URL(item.normalizedUrl).hostname;
        } catch {
          hostname = '';
        }

        await limiter.acquire(hostname);
        try {
          if (signal?.aborted) {
            aborted = true;
            visited.delete(item.normalizedUrl);
            inFlight.delete(item.normalizedUrl);
            fetched -= 1;
            queue.unshift(item);
            break;
          }

          let response: FetchResponse;
          try {
            response = await this.fetcher.fetch({
              url: item.normalizedUrl,
              timeoutMs: limits.timeoutMs,
              maxRedirects: limits.maxRedirects,
              maxBodyBytes: limits.maxBodyBytes,
              allowPrivateHosts: config.allowPrivateHosts,
              allowedHosts,
              signal,
              headers: requestHeaders,
            });
          } catch (err) {
            errorCount += 1;
            response = {
              requestedUrl: item.normalizedUrl,
              finalUrl: item.normalizedUrl,
              statusCode: 0,
              ok: false,
              headers: {},
              setCookies: [],
              contentType: '',
              body: '',
              bodyBytes: 0,
              truncated: false,
              skippedBinary: false,
              redirectChain: [],
              durationMs: 0,
              fetchedAt: new Date().toISOString(),
              error: err instanceof Error ? err.message : String(err),
              errorCode: 'NETWORK_ERROR',
            };
          }

          if (response.error || response.errorCode) errorCount += 1;

          let newLinks: string[] = [];
          if (!hasFatalError) {
            try {
              newLinks = await callbacks.onResponse(item, response);
            } catch (error) {
              recordFatalError(error);
            }
          }
          if (!hasFatalError && Array.isArray(newLinks)) {
            enqueueLinks(newLinks, item.depth, response.finalUrl || item.normalizedUrl);
            wakeWorkers();
          }
          inFlight.delete(item.normalizedUrl);
          pagesSinceCheckpoint += 1;
          if (!hasFatalError && (pagesSinceCheckpoint >= 5 || aborted || signal?.aborted)) {
            pagesSinceCheckpoint = 0;
            await writeCheckpoint(snapshotCheckpoint());
          }
        } finally {
          limiter.release();
          activeWorkers -= 1;
          wakeWorkers();
        }
      }
    };

    const workerCount = Math.max(1, limits.concurrency);
    await Promise.all(Array.from({ length: workerCount }, () => worker()));

    if (signal?.aborted) aborted = true;
    await checkpointWrite;
    if (hasFatalError) throw fatalError;
    const finalCheckpoint = snapshotCheckpoint();
    await writeCheckpoint(finalCheckpoint);
    if (hasFatalError) throw fatalError;

    return {
      fetchedCount: fetched,
      skippedCount: skipped,
      errorCount,
      aborted,
      remainingQueue: finalCheckpoint.queue.map((item) => ({ ...item })),
      visited: [...finalCheckpoint.visited],
      robotsDisallowed,
      discoveredSitemaps,
    };
  }

  private async fetchControl(
    url: string,
    config: ScanConfig,
    allowedHosts: string[],
    headers: Record<string, string>,
    signal?: AbortSignal,
  ): Promise<FetchResponse> {
    return this.fetcher.fetch({
      url,
      timeoutMs: config.limits.timeoutMs,
      maxRedirects: config.limits.maxRedirects,
      maxBodyBytes: config.limits.maxBodyBytes,
      allowPrivateHosts: config.allowPrivateHosts,
      allowedHosts,
      headers,
      signal,
    });
  }

  async close(): Promise<void> {
    await this.fetcher.close?.();
  }
}

export function createCrawler(fetcher?: Fetcher): ICrawler {
  return new CrawlerEngine(fetcher ?? new HttpFetcher());
}
