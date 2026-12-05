import { TextDecoder } from 'node:util';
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
  if (mime.endsWith('+json') || mime.endsWith('+xml')) return false;
  return !TEXT_CONTENT_TYPES.has(mime);
}

function declaredCharset(contentType: string): string | undefined {
  const match = /(?:^|;)\s*charset\s*=\s*(?:"([^"]+)"|'([^']+)'|([^;\s]+))/i.exec(contentType);
  return match?.[1] ?? match?.[2] ?? match?.[3];
}

function normalizeCharset(label: string): string {
  const normalized = label.trim().replace(/^["']|["']$/g, '').trim().toLowerCase();
  if (normalized === 'cp949' || normalized === 'x-cp949' || normalized === 'windows-949') {
    return 'euc-kr';
  }
  if (normalized === 'iso8859-1' || normalized === 'latin1' || normalized === 'latin-1') {
    return 'windows-1252';
  }
  return normalized;
}

function decodeWithCharset(bytes: Uint8Array, label: string): string | undefined {
  const charset = normalizeCharset(label);
  if (charset === '') return undefined;
  try {
    return new TextDecoder(charset).decode(bytes);
  } catch {
    return undefined;
  }
}

function metaCharsets(bytes: Uint8Array): string[] {
  // HTML charset declarations are ASCII-compatible and must occur near the start
  // of the document. Inspecting raw bytes avoids corrupting the label itself.
  const prefix = String.fromCharCode(...bytes.subarray(0, 1024));
  const labels: string[] = [];
  const tags = prefix.matchAll(/<meta\b[^>]*>/gi);
  for (const tagMatch of tags) {
    const tag = tagMatch[0] ?? '';
    const attributes = new Map<string, string>();
    const attributeText = tag.replace(/^<meta\b/i, '').replace(/\/?>$/, '');
    const attributePattern =
      /([^\s"'<>/=]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;
    let attributeMatch = attributePattern.exec(attributeText);
    while (attributeMatch !== null) {
      const name = (attributeMatch[1] ?? '').toLowerCase();
      const value = attributeMatch[2] ?? attributeMatch[3] ?? attributeMatch[4] ?? '';
      if (name !== '') attributes.set(name, value);
      attributeMatch = attributePattern.exec(attributeText);
    }

    const directCharset = attributes.get('charset')?.trim();
    if (directCharset) labels.push(directCharset);

    const httpEquiv = attributes.get('http-equiv')?.trim().toLowerCase();
    const content = attributes.get('content') ?? '';
    if (httpEquiv === 'content-type') {
      const contentCharset = declaredCharset(content);
      if (contentCharset !== undefined) labels.push(contentCharset);
    }
  }
  return labels;
}

function shouldSniffHtmlCharset(contentType: string, bytes: Uint8Array): boolean {
  const mimeType = contentType.split(';')[0]?.trim().toLowerCase() ?? '';
  if (mimeType === 'text/html' || mimeType === 'application/xhtml+xml') return true;
  if (mimeType !== '') return false;
  const prefix = String.fromCharCode(...bytes.subarray(0, 256)).trimStart().toLowerCase();
  return prefix.startsWith('<!doctype html') || prefix.startsWith('<html');
}

function sniffBomCharset(bytes: Uint8Array): { charset: string; byteLength: number } | undefined {
  if (bytes.length >= 3 && bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) {
    return { charset: 'utf-8', byteLength: 3 };
  }
  if (bytes.length >= 2 && bytes[0] === 0xff && bytes[1] === 0xfe) {
    return { charset: 'utf-16le', byteLength: 2 };
  }
  if (bytes.length >= 2 && bytes[0] === 0xfe && bytes[1] === 0xff) {
    return { charset: 'utf-16be', byteLength: 2 };
  }
  return undefined;
}

/**
 * Decode a buffered response using a BOM, declared charset, HTML meta charset
 * declarations, then UTF-8. Unsupported labels fall through to the next source.
 */
export function decodeTextBody(bytes: Uint8Array, contentType: string): string {
  const bom = sniffBomCharset(bytes);
  if (bom !== undefined) {
    const body = bytes.subarray(bom.byteLength);
    return decodeWithCharset(body, bom.charset) ?? new TextDecoder().decode(body);
  }

  const headerCharset = declaredCharset(contentType);
  if (headerCharset !== undefined) {
    const decoded = decodeWithCharset(bytes, headerCharset);
    if (decoded !== undefined) return decoded;
  }

  if (shouldSniffHtmlCharset(contentType, bytes)) {
    for (const charset of metaCharsets(bytes)) {
      const decoded = decodeWithCharset(bytes, charset);
      if (decoded !== undefined) return decoded;
    }
  }

  return new TextDecoder('utf-8').decode(bytes);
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

        const bodyResult = await this.readBody(response, request, controller.signal, () => timedOut);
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
    signal: AbortSignal,
    isTimedOut: () => boolean,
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
      const timedOut = isTimedOut();
      const aborted = signal.aborted || request.signal?.aborted === true;
      return {
        body: '',
        bodyBytes: totalBytes,
        truncated: false,
        skippedBinary: false,
        error: timedOut
          ? `Request timed out after ${request.timeoutMs}ms`
          : aborted
            ? 'Request aborted'
            : err instanceof Error
              ? err.message
              : String(err),
        errorCode: timedOut ? 'TIMEOUT' : aborted ? 'ABORTED' : 'NETWORK_ERROR',
      };
    }

    const buffers = chunks.map((chunk) => Buffer.from(chunk.buffer, chunk.byteOffset, chunk.byteLength));
    const merged = Buffer.concat(buffers);
    return {
      body: decodeTextBody(merged, contentType),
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
