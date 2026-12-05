import { createHash } from 'node:crypto';

/**
 * Lower-case all header names so lookups are case-insensitive (HTTP semantics).
 * FetchResponse headers may arrive with mixed casing from custom Fetcher plugins.
 */
export function lowercaseHeaders(headers: Record<string, string>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [name, value] of Object.entries(headers)) {
    out[name.toLowerCase()] = value;
  }
  return out;
}

/**
 * Resolve a possibly-relative href against a base URL.
 * Returns undefined for malformed URLs so callers can skip them as invalid input
 * (deliberate input filtering via URL.canParse, not error suppression).
 */
export function resolveUrl(href: string, baseUrl: string): string | undefined {
  if (!URL.canParse(href, baseUrl)) return undefined;
  return new URL(href, baseUrl).href;
}

/** Host scope check: explicitly allowed host, or the same host as the page itself. */
export function isInternalHost(hostname: string, pageUrl: string, allowedHosts: string[]): boolean {
  const host = hostname.toLowerCase();
  if (allowedHosts.some((allowed) => allowed.toLowerCase() === host)) return true;
  if (!URL.canParse(pageUrl)) return false;
  return new URL(pageUrl).hostname.toLowerCase() === host;
}

/**
 * Deterministic finding id derived from category + url + distinguishing key.
 * Stable across scans so storage diffing can match findings by signature.
 */
export function createFindingId(category: string, url: string, key: string): string {
  const digest = createHash('sha256').update(`${category}|${url}|${key}`).digest('hex');
  return `${category}-${digest.slice(0, 12)}`;
}
