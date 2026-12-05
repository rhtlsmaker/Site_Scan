/**
 * Storage-layer URL matching key.
 *
 * `PageRecord.normalizedUrl` is produced by the crawler layer, whose exact normalization
 * rules are deliberately not duplicated here. To correlate stored pages with link targets
 * without coupling to that algorithm, both sides are reduced through this same function:
 * an absolute http(s) URL with the fragment removed and the query parameters sorted.
 */
export function toUrlMatchKey(rawUrl: string, baseUrl?: string): string | undefined {
  let url: URL;
  try {
    url = new URL(rawUrl, baseUrl);
  } catch {
    return undefined;
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    return undefined;
  }
  url.hash = '';
  url.searchParams.sort();
  return `${url.protocol}//${url.host}${url.pathname}${url.search}`;
}
