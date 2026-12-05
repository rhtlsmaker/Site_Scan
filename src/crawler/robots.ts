export interface RobotsResult {
  allow: string[];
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
 * Returns the effective `Allow` / `Disallow` path rules and every discovered `Sitemap` URL.
 */
export function parseRobotsTxt(content: string, userAgent: string): RobotsResult {
  const allow: string[] = [];
  const disallow: string[] = [];
  const sitemaps: string[] = [];
  const seenSitemaps = new Set<string>();
  let groupAgents: string[] = [];
  let groupHasDirectives = false;
  let blockApplies = false;

  for (const rawLine of content.split(/\r?\n/)) {
    const line = (rawLine.split('#', 1)[0] ?? '').trim();
    if (line === '') continue;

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
    } else if (field === 'allow') {
      groupHasDirectives = true;
      if (blockApplies && value !== '') {
        allow.push(value);
      }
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

  return { allow, disallow, sitemaps };
}

/**
 * Return whether `pathname` is allowed given the robots `Allow` and `Disallow`
 * rules. The longest matching rule wins; `Allow` wins a tie.
 */
export function isAllowedByRobots(
  pathname: string,
  disallowRules: string[],
  allowRules: string[] = [],
): boolean {
  let longestDisallow = -1;
  let longestAllow = -1;

  for (const rule of disallowRules) {
    if (pathMatchesRule(pathname, rule)) {
      longestDisallow = Math.max(longestDisallow, ruleSpecificity(rule));
    }
  }
  for (const rule of allowRules) {
    if (pathMatchesRule(pathname, rule)) {
      longestAllow = Math.max(longestAllow, ruleSpecificity(rule));
    }
  }

  if (longestAllow === -1 && longestDisallow === -1) return true;
  return longestAllow >= longestDisallow;
}

function pathMatchesRule(pathname: string, rule: string): boolean {
  if (rule === '') return false;
  const endAnchored = rule.endsWith('$');
  const value = endAnchored ? rule.slice(0, -1) : rule;
  if (value === '') return pathname === '';
  if (!value.includes('*')) {
    return endAnchored ? pathname === value : pathname.startsWith(value);
  }

  const segments = value.split('*');
  let cursor = 0;
  for (let index = 0; index < segments.length; index += 1) {
    const segment = segments[index] ?? '';
    if (segment === '') continue;

    const isFirstLiteral = index === 0 && !value.startsWith('*');
    const isLastLiteral = index === segments.length - 1 && !value.endsWith('*');
    let position: number;
    if (isFirstLiteral) {
      if (!pathname.startsWith(segment)) return false;
      position = 0;
    } else if (endAnchored && isLastLiteral) {
      position = pathname.length - segment.length;
      if (position < cursor || !pathname.startsWith(segment, position)) return false;
    } else {
      position = findSubstring(pathname, cursor, segment);
      if (position === -1) return false;
    }
    cursor = position + segment.length;
  }

  return true;
}

function ruleSpecificity(rule: string): number {
  const value = rule.endsWith('$') ? rule.slice(0, -1) : rule;
  return value.replace(/\*/g, '').length;
}

/** Find a substring in O(text length + needle length), starting at `start`. */
function findSubstring(text: string, start: number, needle: string): number {
  if (needle === '') return start;
  if (start > text.length - needle.length) return -1;

  const prefix = new Array<number>(needle.length).fill(0);
  for (let index = 1, matched = 0; index < needle.length; index += 1) {
    while (matched > 0 && needle[index] !== needle[matched]) {
      matched = prefix[matched - 1] ?? 0;
    }
    if (needle[index] === needle[matched]) matched += 1;
    prefix[index] = matched;
  }

  let matched = 0;
  for (let index = start; index < text.length; index += 1) {
    while (matched > 0 && text[index] !== needle[matched]) {
      matched = prefix[matched - 1] ?? 0;
    }
    if (text[index] === needle[matched]) matched += 1;
    if (matched === needle.length) return index - needle.length + 1;
  }
  return -1;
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
