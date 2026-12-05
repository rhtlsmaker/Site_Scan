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
    .replace(/&#(\d+);/g, (entity, code: string) => decodeCodePoint(entity, Number(code)))
    .replace(/&#x([0-9a-f]+);/gi, (entity, code: string) =>
      decodeCodePoint(entity, Number.parseInt(code, 16)),
    );
}

function decodeCodePoint(entity: string, value: number): string {
  if (!Number.isInteger(value) || value < 0 || value > 0x10ffff || (value >= 0xd800 && value <= 0xdfff)) {
    return entity;
  }
  return String.fromCodePoint(value);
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
  const seenSitemaps = new Set<string>();
  let groupAgents: string[] = [];
  let groupHasDirectives = false;
  let blockApplies = false;

  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (line === '' || line.startsWith('#')) continue;

    const colon = line.indexOf(':');
    if (colon === -1) continue;

    const field = line.slice(0, colon).trim().toLowerCase();
    const value = line.slice(colon + 1).trim();

    if (field === 'user-agent') {
      if (groupHasDirectives) {
        groupAgents = [];
        groupHasDirectives = false;
      }
      groupAgents.push(value);
      blockApplies = groupAgents.some((agent) => userAgentMatches(agent, userAgent));
    } else if (field === 'disallow') {
      groupHasDirectives = true;
      if (blockApplies && value !== '') {
        disallow.push(value);
      }
    } else if (field === 'sitemap') {
      if (value !== '' && !seenSitemaps.has(value)) {
        seenSitemaps.add(value);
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
  const endAnchored = rule.endsWith('$');
  const value = endAnchored ? rule.slice(0, -1) : rule;
  let regex = '^';
  for (const ch of value) {
    regex += ch === '*' ? '.*' : escapeRegExp(ch);
  }
  if (endAnchored) regex += '$';
  return new RegExp(regex).test(pathname);
}

function escapeRegExp(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/** Extract every `<loc>...</loc>` URL from a `sitemap.xml` document. */
export function parseSitemapXml(xml: string): string[] {
  const results: string[] = [];
  const seen = new Set<string>();
  SITEMAP_LOC_RE.lastIndex = 0;
  let match = SITEMAP_LOC_RE.exec(xml);
  while (match !== null) {
    const value = (match[1] ?? '').trim();
    if (value !== '') {
      const decoded = decodeXmlEntities(value);
      if (!seen.has(decoded)) {
        seen.add(decoded);
        results.push(decoded);
      }
    }
    match = SITEMAP_LOC_RE.exec(xml);
  }
  return results;
}
