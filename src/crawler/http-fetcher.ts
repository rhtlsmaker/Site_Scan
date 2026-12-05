import type {
  Fetcher,
  FetchRequest,
  FetchResponse,
  RedirectHop,
} from '../types/config.js';
import { isHostAllowed, isPrivateHost } from './url-utils.js';

interface BodyReadResult {
  body: string;
  bodyBytes: number;
  truncated: boolean;
  skippedBinary: boolean;
  error?: string;
  errorCode?: FetchResponse['errorCode'];
}

const TEXT_CONTENT_TYPES = new Set([
  'application/json',
  'application/xml',
  'application/xhtml+xml',
  'application/javascript',
  'application/x-javascript',
  'application/ecmascript',
  'application/ld+json',
  'application/manifest+json',
  'application/graphql+json',
  'application/atom+xml',
  'application/rss+xml',
  'application/x-www-form-urlencoded',
  'image/svg+xml',
]);

function isBinaryContentType(contentType: string): boolean {
  const mime = contentType.split(';')[0]?.trim().toLowerCase() ?? '';
  if (mime === '') return false;
  if (mime.startsWith('text/')) return false;
  return !TEXT_CONTENT_TYPES.has(mime);
}

/**
 * Default `Fetcher` implementation backed by Node's global `fetch`.
 *
 * Tracks 3xx redirects manually (`redirect: 'manual'`) so redirect loops, excessive
 * redirects, and per-hop SSRF / scope validation are handled by the crawler core rather
 * than hidden inside the HTTP client. Also enforces per-hop SSRF / scope guards and
 * early-cancels binary or oversized streams.
 */
export class HttpFetcher implements Fetcher {
  readonly name = 'http';

  async fetch(request: FetchRequest): Promise<FetchResponse> {
    const startedAt = Date.now();

    const build = (partial: Partial<FetchResponse>): FetchResponse => ({
      requestedUrl: request.url,
      finalUrl: request.url,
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
      ...partial,
      durationMs: Date.now() - startedAt,
      fetchedAt: new Date().toISOString(),
    });

    let initialUrl: URL;
    try {
      initialUrl = new URL(request.url);
    } catch {
      return build({ error: `Invalid URL: ${request.url}`, errorCode: 'INVALID_URL' });
    }
    if (initialUrl.protocol !== 'http:' && initialUrl.protocol !== 'https:') {
      return build({ error: `Unsupported protocol: ${initialUrl.protocol}`, errorCode: 'INVALID_URL' });
    }

    const timeoutMs = request.timeoutMs;
    const controller = new AbortController();
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      controller.abort();
    }, timeoutMs);

    const onExternalAbort = (): void => {
      if (!timedOut) controller.abort();
    };
    if (request.signal) {
      if (request.signal.aborted) {
        clearTimeout(timer);
        return build({ error: 'Request aborted', errorCode: 'ABORTED' });
      }
      request.signal.addEventListener('abort', onExternalAbort, { once: true });
    }

    try {
      const redirectChain: RedirectHop[] = [];
      const visitedHops = new Set<string>();
      const allowedHosts = request.allowedHosts ?? [];
      let hopUrl = initialUrl.toString();

      for (let redirectCount = 0; ; redirectCount++) {
        const hop = new URL(hopUrl);

        if (!request.allowPrivateHosts && isPrivateHost(hop.hostname)) {
          return build({
            error: `SSRF blocked for private host: ${hop.hostname}`,
            errorCode: 'SSRF_BLOCKED',
            finalUrl: hopUrl,
            redirectChain,
          });
        }
        if (allowedHosts.length > 0 && !isHostAllowed(hop, allowedHosts)) {
          return build({
            error: `Host out of scope: ${hop.hostname}`,
            errorCode: 'SCOPE_BLOCKED',
            finalUrl: hopUrl,
            redirectChain,
          });
        }

        if (visitedHops.has(hop.toString())) {
          return build({
            error: 'Redirect loop detected',
            errorCode: 'REDIRECT_LOOP',
            finalUrl: hopUrl,
            redirectChain,
          });
        }
        visitedHops.add(hop.toString());

        const response = await fetch(hop.toString(), {
          method: request.method ?? 'GET',
          redirect: 'manual',
          headers: request.headers,
          signal: controller.signal,
        });

        const statusCode = response.status;
        const contentType = response.headers.get('content-type') ?? '';
        const setCookies =
          typeof response.headers.getSetCookie === 'function'
            ? response.headers.getSetCookie()
            : [];
        const headers: Record<string, string> = {};
        response.headers.forEach((value, key) => {
          headers[key.toLowerCase()] = value;
        });

        if (statusCode >= 300 && statusCode < 400) {
          const location = response.headers.get('location');
          await response.body?.cancel().catch(() => undefined);
          if (!location) {
            return build({
              error: `Redirect response (${statusCode}) missing Location header`,
              errorCode: 'NETWORK_ERROR',
              finalUrl: hop.toString(),
              statusCode,
              headers,
              setCookies,
              contentType,
              redirectChain,
            });
          }
          redirectChain.push({ url: hop.toString(), statusCode, location });
          if (redirectCount + 1 > request.maxRedirects) {
            return build({
              error: `Too many redirects (limit ${request.maxRedirects})`,
              errorCode: 'MAX_REDIRECTS',
              finalUrl: hop.toString(),
              redirectChain,
            });
          }
          hopUrl = new URL(location, hop).toString();
          continue;
        }

        const bodyResult = await this.readBody(response, request);
        return build({
          finalUrl: hop.toString(),
          statusCode,
          ok: statusCode >= 200 && statusCode < 300,
          headers,
          setCookies,
          contentType,
          body: bodyResult.body,
          bodyBytes: bodyResult.bodyBytes,
          truncated: bodyResult.truncated,
          skippedBinary: bodyResult.skippedBinary,
          error: bodyResult.error,
          errorCode: bodyResult.errorCode,
          redirectChain,
        });
      }
    } catch (err) {
      if (timedOut) {
        return build({ error: `Request timed out after ${timeoutMs}ms`, errorCode: 'TIMEOUT' });
      }
      if (request.signal?.aborted) {
        return build({ error: 'Request aborted', errorCode: 'ABORTED' });
      }
      const cause = err instanceof Error ? (err as Error & { cause?: unknown }).cause : undefined;
      const causeCode =
        cause && typeof cause === 'object' && 'code' in cause && typeof (cause as { code?: unknown }).code === 'string'
          ? (cause as { code: string }).code
          : undefined;
      const baseMsg = err instanceof Error ? err.message : String(err);
      return build({
        error: causeCode ? `${baseMsg} (${causeCode})` : baseMsg,
        errorCode: 'NETWORK_ERROR',
      });
    } finally {
      clearTimeout(timer);
      if (request.signal) {
        request.signal.removeEventListener('abort', onExternalAbort);
      }
    }
  }

  private async readBody(
    response: Awaited<ReturnType<typeof fetch>>,
    request: FetchRequest,
  ): Promise<BodyReadResult> {
    const contentType = response.headers.get('content-type') ?? '';

    if (request.textOnly !== false && isBinaryContentType(contentType)) {
      await response.body?.cancel().catch(() => undefined);
      return { body: '', bodyBytes: 0, truncated: false, skippedBinary: true };
    }

    const reader = response.body?.getReader();
    if (!reader) {
      return { body: '', bodyBytes: 0, truncated: false, skippedBinary: false };
    }

    const chunks: Uint8Array[] = [];
    let totalBytes = 0;
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        if (value && value.byteLength > 0) {
          totalBytes += value.byteLength;
          if (totalBytes > request.maxBodyBytes) {
            await reader.cancel().catch(() => undefined);
            return {
              body: '',
              bodyBytes: 0,
              truncated: true,
              skippedBinary: false,
              error: `Body exceeds ${request.maxBodyBytes} bytes`,
              errorCode: 'BODY_TOO_LARGE',
            };
          }
          chunks.push(value);
        }
      }
    } catch (err) {
      await reader.cancel().catch(() => undefined);
      return {
        body: '',
        bodyBytes: totalBytes,
        truncated: false,
        skippedBinary: false,
        error: err instanceof Error ? err.message : String(err),
        errorCode: 'NETWORK_ERROR',
      };
    }

    const buffers = chunks.map((chunk) => Buffer.from(chunk.buffer, chunk.byteOffset, chunk.byteLength));
    const merged = Buffer.concat(buffers);
    return {
      body: merged.toString('utf8'),
      bodyBytes: merged.length,
      truncated: false,
      skippedBinary: false,
    };
  }

  async close(): Promise<void> {
    // Nothing to release for a stateless HTTP fetcher.
  }
}

export function createHttpFetcher(): Fetcher {
  return new HttpFetcher();
}
