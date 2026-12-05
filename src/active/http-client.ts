import { request as httpRequest } from 'node:http';
import { request as httpsRequest } from 'node:https';
import { TextDecoder } from 'node:util';
import { ActiveScope, ScopeViolationError } from './scope.js';
import type { ActiveRequestInit, ActiveResponse } from './types.js';

export class RequestBudgetExceededError extends Error {
  override readonly name = 'RequestBudgetExceededError';
}

interface ActiveHttpClientOptions {
  maxRequests: number;
  rateLimitMs: number;
  concurrency: number;
  timeoutMs: number;
  maxBodyBytes: number;
  signal?: AbortSignal;
}

interface CookieRecord {
  name: string;
  value: string;
  domain: string;
  hostOnly: boolean;
  path: string;
  secure: boolean;
  expiresAt: number;
}

function abortError(): Error {
  const error = new Error('The active scan was aborted.');
  error.name = 'AbortError';
  return error;
}

function wait(ms: number, signal?: AbortSignal): Promise<void> {
  if (ms <= 0) return Promise.resolve();
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(abortError());
      return;
    }
    const timer = setTimeout(done, ms);
    const onAbort = (): void => {
      clearTimeout(timer);
      signal?.removeEventListener('abort', onAbort);
      reject(abortError());
    };
    function done(): void {
      signal?.removeEventListener('abort', onAbort);
      resolve();
    }
    signal?.addEventListener('abort', onAbort, { once: true });
  });
}

function defaultCookiePath(pathname: string): string {
  if (!pathname.startsWith('/') || pathname === '/') return '/';
  const end = pathname.lastIndexOf('/');
  return end <= 0 ? '/' : pathname.slice(0, end);
}

function cookieMatches(cookie: CookieRecord, url: URL): boolean {
  const hostname = url.hostname.toLowerCase();
  const domainMatch = cookie.hostOnly
    ? hostname === cookie.domain
    : hostname === cookie.domain || hostname.endsWith(`.${cookie.domain}`);
  return domainMatch
    && url.pathname.startsWith(cookie.path)
    && (!cookie.secure || url.protocol === 'https:')
    && cookie.expiresAt > Date.now();
}

function decodeResponseBody(buffer: Uint8Array, contentType: string, maxBodyBytes: number): { body: string; truncated: boolean } {
  const truncated = buffer.byteLength > maxBodyBytes;
  const bounded = truncated ? buffer.slice(0, maxBodyBytes) : buffer;
  const charset = /charset\s*=\s*["']?([a-zA-Z0-9_-]+)/i.exec(contentType)?.[1] ?? 'utf-8';
  try {
    return { body: new TextDecoder(charset).decode(bounded), truncated };
  } catch {
    return { body: new TextDecoder('utf-8').decode(bounded), truncated };
  }
}

/** Fetch rejects TRACE as an unsafe method, so this narrow transport handles the echo probe. */
function rawTraceRequest(
  url: URL,
  headers: Record<string, string>,
  body: string | undefined,
  options: ActiveHttpClientOptions,
): Promise<ActiveResponse> {
  return new Promise((resolve, reject) => {
    const startedAt = Date.now();
    const transport = url.protocol === 'https:' ? httpsRequest : httpRequest;
    const request = transport(url, { method: 'TRACE', headers, signal: options.signal }, (response) => {
      const chunks: Buffer[] = [];
      response.on('data', (chunk: Buffer | string) => chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)));
      response.on('error', reject);
      response.on('end', () => {
        const buffer = Buffer.concat(chunks);
        const responseHeaders: Record<string, string> = {};
        for (const [key, value] of Object.entries(response.headers)) {
          if (value !== undefined && key.toLowerCase() !== 'set-cookie') {
            responseHeaders[key.toLowerCase()] = Array.isArray(value) ? value.join(', ') : String(value);
          }
        }
        const setCookie = response.headers['set-cookie'] ?? [];
        const decoded = decodeResponseBody(buffer, responseHeaders['content-type'] ?? '', options.maxBodyBytes);
        resolve({
          url: url.toString(),
          status: response.statusCode ?? 0,
          statusText: response.statusMessage ?? '',
          headers: responseHeaders,
          setCookie,
          body: decoded.body,
          durationMs: Date.now() - startedAt,
          redirectChain: [],
          truncated: decoded.truncated,
        });
      });
    });
    request.on('error', reject);
    request.setTimeout(options.timeoutMs, () => {
      const error = new Error(`Request timed out after ${options.timeoutMs} ms: ${url.toString()}`);
      error.name = 'TimeoutError';
      request.destroy(error);
    });
    request.end(body);
  });
}

export class SessionCookieJar {
  private readonly cookies = new Map<string, CookieRecord>();

  store(urlValue: string, setCookieValues: string[]): void {
    const url = new URL(urlValue);
    for (const header of setCookieValues) {
      const parts = header.split(';').map((part) => part.trim());
      const [nameValue, ...attributes] = parts;
      if (!nameValue) continue;
      const separator = nameValue.indexOf('=');
      if (separator <= 0) continue;
      const name = nameValue.slice(0, separator).trim();
      const value = nameValue.slice(separator + 1).trim();
      let domain = url.hostname.toLowerCase();
      let hostOnly = true;
      let path = defaultCookiePath(url.pathname);
      let secure = false;
      let expiresAt = Number.POSITIVE_INFINITY;
      for (const attribute of attributes) {
        const equals = attribute.indexOf('=');
        const key = (equals === -1 ? attribute : attribute.slice(0, equals)).toLowerCase();
        const attributeValue = equals === -1 ? '' : attribute.slice(equals + 1);
        if (key === 'domain' && attributeValue) {
          domain = attributeValue.replace(/^\./, '').toLowerCase();
          hostOnly = false;
        } else if (key === 'path' && attributeValue.startsWith('/')) path = attributeValue;
        else if (key === 'secure') secure = true;
        else if (key === 'max-age') {
          const seconds = Number(attributeValue);
          if (Number.isFinite(seconds)) expiresAt = Date.now() + seconds * 1000;
        } else if (key === 'expires') {
          const timestamp = Date.parse(attributeValue);
          if (!Number.isNaN(timestamp)) expiresAt = timestamp;
        }
      }
      const hostname = url.hostname.toLowerCase();
      if (!hostOnly && hostname !== domain && !hostname.endsWith(`.${domain}`)) continue;
      const key = `${domain}|${path}|${name}`;
      if (!value || expiresAt <= Date.now()) this.cookies.delete(key);
      else this.cookies.set(key, { name, value, domain, hostOnly, path, secure, expiresAt });
    }
  }

  header(urlValue: string): string | undefined {
    const url = new URL(urlValue);
    const cookies = [...this.cookies.values()]
      .filter((cookie) => cookieMatches(cookie, url))
      .sort((a, b) => b.path.length - a.path.length || a.name.localeCompare(b.name));
    return cookies.length ? cookies.map((cookie) => `${cookie.name}=${cookie.value}`).join('; ') : undefined;
  }

  values(): string[] {
    return [...this.cookies.values()].map((cookie) => `${cookie.name}=${cookie.value}`);
  }
}

export class ActiveHttpClient {
  readonly jar = new SessionCookieJar();
  private active = 0;
  private readonly waiters: Array<() => void> = [];
  private readonly lastRequestAt = new Map<string, number>();
  private used = 0;

  constructor(readonly scope: ActiveScope, private readonly options: ActiveHttpClientOptions) {}

  get requestsUsed(): number {
    return this.used;
  }

  async request(rawUrl: string, init: ActiveRequestInit = {}): Promise<ActiveResponse> {
    let current = await this.scope.assertResolvable(rawUrl);
    const redirectChain: string[] = [];
    let method = (init.method ?? 'GET').toUpperCase();
    let body = init.body;
    const followRedirects = init.followRedirects ?? true;

    for (let redirects = 0; redirects <= 5; redirects += 1) {
      const response = await this.singleRequest(current, method, init.headers ?? {}, body);
      response.redirectChain = [...redirectChain];
      if (!followRedirects || ![301, 302, 303, 307, 308].includes(response.status) || !response.headers.location) {
        return response;
      }
      if (redirects === 5) throw new ScopeViolationError(`Redirect limit exceeded for ${rawUrl}`);
      const location = new URL(response.headers.location, current).toString();
      current = await this.scope.assertResolvable(location);
      redirectChain.push(current.toString());
      if (response.status === 303 || ((response.status === 301 || response.status === 302) && method === 'POST')) {
        method = 'GET';
        body = undefined;
      }
    }
    throw new ScopeViolationError(`Redirect limit exceeded for ${rawUrl}`);
  }

  private async singleRequest(url: URL, method: string, headers: Record<string, string>, body?: string): Promise<ActiveResponse> {
    await this.acquire();
    try {
      if (this.options.signal?.aborted) throw abortError();
      if (this.used >= this.options.maxRequests) {
        throw new RequestBudgetExceededError(`Active scan request budget exhausted (${this.options.maxRequests}).`);
      }
      const hostKey = url.hostname.toLowerCase();
      const now = Date.now();
      const previous = this.lastRequestAt.get(hostKey) ?? 0;
      const scheduledAt = Math.max(now, previous + this.options.rateLimitMs);
      // Reserve the slot before awaiting so concurrent callers cannot select the same slot.
      this.lastRequestAt.set(hostKey, scheduledAt);
      await wait(scheduledAt - now, this.options.signal);
      if (this.used >= this.options.maxRequests) {
        throw new RequestBudgetExceededError(`Active scan request budget exhausted (${this.options.maxRequests}).`);
      }
      this.used += 1;

      const requestHeaders: Record<string, string> = {
        'user-agent': 'SiteScan-Active/1.0',
        accept: '*/*',
        ...headers,
      };
      const cookie = this.jar.header(url.toString());
      if (cookie && !Object.keys(requestHeaders).some((key) => key.toLowerCase() === 'cookie')) {
        requestHeaders.cookie = cookie;
      }

      if (method === 'TRACE') {
        const traceResponse = await rawTraceRequest(url, requestHeaders, body, this.options);
        this.jar.store(url.toString(), traceResponse.setCookie);
        return traceResponse;
      }

      const controller = new AbortController();
      let timedOut = false;
      const onAbort = (): void => controller.abort(this.options.signal?.reason);
      this.options.signal?.addEventListener('abort', onAbort, { once: true });
      const timer = setTimeout(() => {
        timedOut = true;
        controller.abort();
      }, this.options.timeoutMs);
      const startedAt = Date.now();
      try {
        const response = await fetch(url, {
          method,
          headers: requestHeaders,
          body,
          redirect: 'manual',
          signal: controller.signal,
        });
        const setCookie = response.headers.getSetCookie();
        this.jar.store(url.toString(), setCookie);
        const responseHeaders: Record<string, string> = {};
        response.headers.forEach((value, key) => {
          if (key.toLowerCase() !== 'set-cookie') responseHeaders[key.toLowerCase()] = value;
        });
        const buffer = new Uint8Array(await response.arrayBuffer());
        const truncated = buffer.byteLength > this.options.maxBodyBytes;
        const bounded = truncated ? buffer.slice(0, this.options.maxBodyBytes) : buffer;
        const contentType = response.headers.get('content-type') ?? '';
        const charset = /charset\s*=\s*["']?([a-zA-Z0-9_-]+)/i.exec(contentType)?.[1] ?? 'utf-8';
        let decoded: string;
        try {
          decoded = new TextDecoder(charset).decode(bounded);
        } catch {
          decoded = new TextDecoder('utf-8').decode(bounded);
        }
        return {
          url: url.toString(),
          status: response.status,
          statusText: response.statusText,
          headers: responseHeaders,
          setCookie,
          body: decoded,
          durationMs: Date.now() - startedAt,
          redirectChain: [],
          truncated,
        };
      } catch (error) {
        if (timedOut) {
          const timeoutError = new Error(`Request timed out after ${this.options.timeoutMs} ms: ${url.toString()}`);
          timeoutError.name = 'TimeoutError';
          throw timeoutError;
        }
        if (this.options.signal?.aborted) throw abortError();
        throw error;
      } finally {
        clearTimeout(timer);
        this.options.signal?.removeEventListener('abort', onAbort);
      }
    } finally {
      this.release();
    }
  }

  private async acquire(): Promise<void> {
    if (this.active < this.options.concurrency) {
      this.active += 1;
      return;
    }
    await new Promise<void>((resolve) => this.waiters.push(resolve));
    this.active += 1;
  }

  private release(): void {
    this.active = Math.max(0, this.active - 1);
    const next = this.waiters.shift();
    if (next) next();
  }
}
