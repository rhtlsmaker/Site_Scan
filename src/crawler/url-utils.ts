import net from 'node:net';

/**
 * Normalize an absolute or relative URL into a canonical form.
 *
 * - Rejects any protocol other than `http:` / `https:` (mailto:, javascript:, data:, etc.).
 * - Strips the fragment (`#...`).
 * - Lowercases the hostname.
 * - Removes the default port (`:80` for http, `:443` for https).
 * - Resolves `.` / `..` dot segments and collapses duplicate slashes in the path.
 * - Sorts query-string parameter keys for deterministic ordering.
 *
 * Returns `null` when the URL cannot be parsed or uses a disallowed protocol.
 */
export function normalizeUrl(rawUrl: string, baseUrl?: string): string | null {
  let url: URL;
  try {
    url = new URL(rawUrl, baseUrl);
  } catch {
    return null;
  }

  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    return null;
  }

  url.hostname = url.hostname.toLowerCase();
  if (url.port === '80' && url.protocol === 'http:') {
    url.port = '';
  } else if (url.port === '443' && url.protocol === 'https:') {
    url.port = '';
  }

  url.hash = '';
  url.pathname = normalizePath(url.pathname);

  const params = Array.from(url.searchParams.entries()).sort((a, b) =>
    a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0,
  );
  if (params.length > 0) {
    const sorted = new URLSearchParams();
    for (const [key, value] of params) {
      sorted.append(key, value);
    }
    url.search = sorted.toString();
  }

  return url.toString();
}

/** Resolve dot segments and collapse duplicate slashes (keeps a single trailing slash on the root). */
function normalizePath(pathname: string): string {
  const segments = pathname.split('/');
  const out: string[] = [];
  for (const segment of segments) {
    if (segment === '' || segment === '.') {
      continue;
    }
    if (segment === '..') {
      out.pop();
      continue;
    }
    out.push(segment);
  }
  return `/${out.join('/')}`;
}

/**
 * Return whether `hostname` is a loopback / private / link-local address that must be
 * blocked by default (`allowPrivateHosts === false`) to prevent SSRF.
 */
export function isPrivateHost(hostname: string): boolean {
  let host = hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
  const zoneIndex = host.indexOf('%');
  if (zoneIndex !== -1) {
    host = host.slice(0, zoneIndex);
  }
  if (host === 'localhost' || host.endsWith('.localhost')) {
    return true;
  }

  const version = net.isIP(host);
  if (version === 4) {
    return isPrivateIPv4(host);
  }
  if (version === 6 || host.includes(':')) {
    return isPrivateIPv6(host);
  }
  return false;
}

function isPrivateIPv4(ip: string): boolean {
  const octets = ip.split('.').map((part) => Number(part));
  if (octets.length !== 4 || octets.some((o) => !Number.isInteger(o) || o < 0 || o > 255)) {
    return false;
  }
  const a = octets[0] ?? -1;
  const b = octets[1] ?? -1;
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // 10.0.0.0/8
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10
  if (a === 127) return true; // 127.0.0.0/8
  if (a === 169 && b === 254) return true; // 169.254.0.0/16
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
  if (a === 192 && b === 168) return true; // 192.168.0.0/16
  return false;
}

function isPrivateIPv6(ip: string): boolean {
  const groups = parseIPv6(ip);
  if (!groups) {
    return false;
  }
  // :: unspecified (0:0:0:0:0:0:0:0)
  if (groups.every((value) => value === 0)) return true;
  // ::1 loopback
  const isLoopback = groups.every((value, index) => value === (index === 7 ? 1 : 0));
  if (isLoopback) return true;
  // ::ffff:w.x.y.z / 0:0:0:0:0:ffff:w.x.y.z IPv4-mapped IPv6
  const isIpv4Mapped = groups[0] === 0
    && groups[1] === 0
    && groups[2] === 0
    && groups[3] === 0
    && groups[4] === 0
    && groups[5] === 0xffff;
  if (isIpv4Mapped) {
    const high = groups[6] ?? 0;
    const low = groups[7] ?? 0;
    return isPrivateIPv4(`${high >>> 8}.${high & 0xff}.${low >>> 8}.${low & 0xff}`);
  }
  const first = groups[0] ?? 0;
  // fc00::/7 unique-local
  if ((first & 0xfe00) === 0xfc00) return true;
  // fe80::/10 link-local
  if ((first & 0xffc0) === 0xfe80) return true;
  return false;
}

/** Expand an IPv6 literal into its 8 x 16-bit groups, or null when malformed. */
function parseIPv6(ip: string): number[] | null {
  const zoneIndex = ip.indexOf('%');
  if (zoneIndex !== -1) {
    ip = ip.slice(0, zoneIndex);
  }
  const lastColon = ip.lastIndexOf(':');
  if (lastColon !== -1 && ip.slice(lastColon + 1).includes('.')) {
    const ipv4Part = ip.slice(lastColon + 1);
    const octets = ipv4Part.split('.').map((part) => Number(part));
    if (octets.length !== 4 || octets.some((o) => !Number.isInteger(o) || o < 0 || o > 255)) {
      return null;
    }
    const high = ((octets[0] ?? 0) << 8) | (octets[1] ?? 0);
    const low = ((octets[2] ?? 0) << 8) | (octets[3] ?? 0);
    ip = `${ip.slice(0, lastColon)}:${high.toString(16)}:${low.toString(16)}`;
  }
  const halves = ip.split('::');
  if (halves.length > 2) return null;

  const parseGroups = (text: string): number[] | null => {
    if (text === '') return [];
    const groups: number[] = [];
    for (const group of text.split(':')) {
      if (!/^[0-9a-f]{1,4}$/i.test(group)) return null;
      const value = Number.parseInt(group, 16);
      if (!Number.isInteger(value) || value < 0 || value > 0xffff) return null;
      groups.push(value);
    }
    return groups;
  };

  const left = halves[0] === undefined ? null : parseGroups(halves[0]);
  const right = halves.length === 2 ? parseGroups(halves[1] ?? '') : halves.length === 1 ? [] : null;
  if (left === null || right === null) return null;

  const groups: number[] = [...left];
  if (halves.length === 2) {
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    for (let i = 0; i < missing; i++) groups.push(0);
  }
  groups.push(...right);
  if (groups.length !== 8) return null;
  return groups;
}

/**
 * Best-effort registrable-domain helper for optional subdomain-inclusive crawling.
 * It intentionally uses a small common suffix list rather than claiming full PSL coverage.
 */
export function registrableDomain(hostname: string): string {
  const host = hostname.toLowerCase().replace(/\.$/, '');
  if (host === '' || net.isIP(host) !== 0 || host === 'localhost') return host;
  const parts = host.split('.').filter(Boolean);
  if (parts.length <= 2) return host;
  const multiPartSuffixes = new Set([
    'co.kr', 'or.kr', 'go.kr', 'ac.kr', 'ne.kr', 're.kr',
    'com.au', 'co.jp', 'co.uk', 'com.cn', 'com.br', 'co.in',
    'com.tw', 'com.hk', 'co.nz', 'co.za', 'com.sg', 'com.tr',
  ]);
  const suffix = parts.slice(-2).join('.');
  return (multiPartSuffixes.has(suffix) ? parts.slice(-3) : parts.slice(-2)).join('.');
}

/**
 * Return whether `url`'s hostname is contained in `allowedHosts`.
 * Each allowed entry may be a bare hostname, `host:port`, or an absolute URL.
 */
export function isHostAllowed(url: URL, allowedHosts: string[]): boolean {
  if (allowedHosts.length === 0) {
    return false;
  }
  const host = url.hostname.toLowerCase();
  return allowedHosts.some((entry) => {
    let candidate = entry.trim().toLowerCase();
    if (candidate.startsWith('http://') || candidate.startsWith('https://')) {
      try {
        candidate = new URL(candidate).hostname;
      } catch {
        return false;
      }
    } else {
      const colon = candidate.indexOf(':');
      if (colon !== -1) {
        candidate = candidate.slice(0, colon);
      }
    }
    candidate = candidate.replace(/\.$/, '');
    if (candidate.startsWith('*.')) {
      const base = candidate.slice(2);
      return host === base || host.endsWith(`.${base}`);
    }
    return candidate === host;
  });
}

/**
 * Extract the `origin + pathname` key (query string stripped) used to bound the number
 * of distinct query variants per path — the crawler trap guard.
 */
export function extractPathKey(normalizedUrl: string): string {
  try {
    const url = new URL(normalizedUrl);
    return `${url.origin}${url.pathname}`;
  } catch {
    return normalizedUrl;
  }
}
