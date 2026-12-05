export interface RobotsResult {
  disallow: string[];
  sitemaps: string[];
}

const SITEMAP_LOC_RE = /<loc(?:\s[^>]*)?>([\s\S]*?)<\/loc>/gi;

function decodeXmlEntities(text: string): string {
  return text
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&apos;/gi, "'")
    .replace(/&#(\d+);/g, (_, code: string) => String.fromCodePoint(Number(code)))
    .replace(/&#x([0-9a-f]+);/gi, (_, code: string) =>
      String.fromCodePoint(Number.parseInt(code, 16)),
    );
}

function userAgentMatches(pattern: string, userAgent: string): boolean {
  const normalized = pattern.trim();
  if (normalized === '*') return true;
  if (normalized === '') return false;
  return userAgent.toLowerCase().includes(normalized.toLowerCase());
}

/**
 * Parse a `robots.txt` body for the given user agent.
 * Returns the effective `Disallow` path rules and every discovered `Sitemap` URL.
 */
export function parseRobotsTxt(content: string, userAgent: string): RobotsResult {
  const disallow: string[] = [];
  const sitemaps: string[] = [];

  let blockApplies = false;

  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (line === '' || line.startsWith('#')) continue;

    const colon = line.indexOf(':');
    if (colon === -1) continue;

    const field = line.slice(0, colon).trim().toLowerCase();
    const value = line.slice(colon + 1).trim();

    if (field === 'user-agent') {
      blockApplies = userAgentMatches(value, userAgent);
    } else if (field === 'disallow') {
      if (blockApplies && value !== '') {
        disallow.push(value);
      }
    } else if (field === 'sitemap') {
      if (value !== '') {
        sitemaps.push(value);
      }
    }
  }

  return { disallow, sitemaps };
}

/**
 * Return whether `pathname` is allowed given the robots `Disallow` rules.
 * Supports the `*` wildcard (prefix matching per RFC 9309).
 */
export function isAllowedByRobots(pathname: string, disallowRules: string[]): boolean {
  if (disallowRules.length === 0) return true;
  return !disallowRules.some((rule) => pathMatchesRule(pathname, rule));
}

function pathMatchesRule(pathname: string, rule: string): boolean {
  if (rule === '') return false;
  let regex = '^';
  for (const ch of rule) {
    regex += ch === '*' ? '.*' : escapeRegExp(ch);
  }
  return new RegExp(regex).test(pathname);
}

function escapeRegExp(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/** Extract every `<loc>...</loc>` URL from a `sitemap.xml` document. */
export function parseSitemapXml(xml: string): string[] {
  const results: string[] = [];
  SITEMAP_LOC_RE.lastIndex = 0;
  let match = SITEMAP_LOC_RE.exec(xml);
  while (match !== null) {
    const value = (match[1] ?? '').trim();
    if (value !== '') {
      results.push(decodeXmlEntities(value));
    }
    match = SITEMAP_LOC_RE.exec(xml);
  }
  return results;
}
