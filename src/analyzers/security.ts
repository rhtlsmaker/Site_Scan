import type { CheerioAPI } from 'cheerio';
import type {
  CookieIssue,
  SecurityFinding,
  SecurityHeaderReport,
  TechFingerprint,
} from '../types/index.js';
import { createFindingId, lowercaseHeaders } from './util.js';

/** The six security headers every HTML response is expected to declare. */
export const REQUIRED_SECURITY_HEADERS: readonly string[] = [
  'content-security-policy',
  'strict-transport-security',
  'x-frame-options',
  'x-content-type-options',
  'referrer-policy',
  'permissions-policy',
];

/** Whitelisted standard metadata/config paths probed during passive recon. */
export const STANDARD_PATHS: readonly string[] = [
  '/.well-known/security.txt',
  '/robots.txt',
  '/sitemap.xml',
];

const HEADER_REMEDIATION: Record<string, string> = {
  'content-security-policy':
    'Add a Content-Security-Policy restricting script/style/connect sources to mitigate XSS and injection.',
  'strict-transport-security':
    'Add Strict-Transport-Security (max-age >= 31536000) so browsers enforce HTTPS for this host.',
  'x-frame-options':
    'Add X-Frame-Options (DENY or SAMEORIGIN) to prevent clickjacking via framing.',
  'x-content-type-options':
    'Add X-Content-Type-Options: nosniff to stop browsers from MIME-sniffing responses.',
  'referrer-policy':
    'Add Referrer-Policy (e.g. strict-origin-when-cross-origin) to limit referrer leakage to third parties.',
  'permissions-policy':
    'Add Permissions-Policy to disable unused browser features (camera, microphone, geolocation, ...).',
};

export interface HeaderEvaluation {
  report: SecurityHeaderReport;
  findings: SecurityFinding[];
}

/**
 * Evaluate the six required security headers, wildcard CORS and server info disclosure.
 * CSP/HSTS absence is medium severity; the remaining headers are low.
 */
export function evaluateHeaders(url: string, headers: Record<string, string>): HeaderEvaluation {
  const h = lowercaseHeaders(headers);
  const present: Record<string, string> = {};
  const missing: string[] = [];
  const findings: SecurityFinding[] = [];

  for (const name of REQUIRED_SECURITY_HEADERS) {
    const value = h[name];
    if (value !== undefined && value.trim() !== '') {
      present[name] = value;
      continue;
    }
    missing.push(name);
    const severity =
      name === 'content-security-policy' || name === 'strict-transport-security' ? 'medium' : 'low';
    findings.push({
      id: createFindingId('security-header', url, name),
      category: 'security-header',
      severity,
      title: `Missing security header: ${name}`,
      description: HEADER_REMEDIATION[name] ?? `Add the ${name} security header to harden responses.`,
      url,
      evidence: `${name} header not present in response`,
    });
  }

  const corsAllowOrigin = h['access-control-allow-origin'];
  if (corsAllowOrigin === '*') {
    findings.push({
      id: createFindingId('cors', url, 'wildcard'),
      category: 'cors',
      severity: 'medium',
      title: 'Wildcard CORS policy (Access-Control-Allow-Origin: *)',
      description:
        'Any origin can read cross-origin responses. Restrict to trusted origins unless the API is intentionally public.',
      url,
      evidence: 'Access-Control-Allow-Origin: *',
    });
  }

  const serverHeader = h['server'];
  const poweredByHeader = h['x-powered-by'];
  if (serverHeader !== undefined || poweredByHeader !== undefined) {
    const evidence = [
      serverHeader !== undefined ? `Server: ${serverHeader}` : undefined,
      poweredByHeader !== undefined ? `X-Powered-By: ${poweredByHeader}` : undefined,
    ]
      .filter((part): part is string => part !== undefined)
      .join('; ');
    findings.push({
      id: createFindingId('info-disclosure', url, evidence),
      category: 'info-disclosure',
      severity: 'low',
      title: 'Server technology information disclosure',
      description:
        'Server/X-Powered-By headers reveal software and versions. Remove or genericize them to reduce fingerprinting.',
      url,
      evidence,
    });
  }

  return {
    report: { present, missing, corsAllowOrigin, serverHeader, poweredByHeader },
    findings,
  };
}

export interface CookieEvaluation {
  issues: CookieIssue[];
  findings: SecurityFinding[];
}

/**
 * Parse each raw Set-Cookie header and flag cookies missing HttpOnly / Secure / SameSite.
 * A cookie with all three attributes produces no issue.
 */
export function evaluateCookies(url: string, setCookies: string[]): CookieEvaluation {
  const issues: CookieIssue[] = [];
  const findings: SecurityFinding[] = [];

  for (const rawHeader of setCookies) {
    if (rawHeader.trim() === '') continue;
    const segments = rawHeader.split(';');
    const first = segments[0] ?? '';
    const eq = first.indexOf('=');
    const cookieName = (eq >= 0 ? first.slice(0, eq) : first).trim();
    if (cookieName === '') continue;

    let hasHttpOnly = false;
    let hasSecure = false;
    let hasSameSite = false;
    for (const segment of segments.slice(1)) {
      const attrName = (segment.split('=')[0] ?? '').trim().toLowerCase();
      if (attrName === 'httponly') hasHttpOnly = true;
      else if (attrName === 'secure') hasSecure = true;
      else if (attrName === 'samesite') hasSameSite = true;
    }

    const missingFlags: CookieIssue['missingFlags'] = [];
    if (!hasHttpOnly) missingFlags.push('HttpOnly');
    if (!hasSecure) missingFlags.push('Secure');
    if (!hasSameSite) missingFlags.push('SameSite');
    if (missingFlags.length === 0) continue;

    issues.push({ cookieName, missingFlags, rawHeader });
    findings.push({
      id: createFindingId('cookie', url, cookieName),
      category: 'cookie',
      severity: 'low',
      title: `Cookie "${cookieName}" missing security flags`,
      description: `Set-Cookie for "${cookieName}" lacks: ${missingFlags.join(', ')}. Add HttpOnly, Secure and SameSite attributes.`,
      url,
      evidence: rawHeader,
    });
  }

  return { issues, findings };
}

/**
 * Record successful responses at whitelisted standard paths as informational
 * exposed-path findings (presence only — never brute-forced).
 */
export function evaluateStandardPath(url: string, statusCode: number): SecurityFinding | undefined {
  if (!URL.canParse(url)) return undefined;
  const pathname = new URL(url).pathname;
  if (!STANDARD_PATHS.includes(pathname)) return undefined;
  if (statusCode < 200 || statusCode >= 400) return undefined;
  return {
    id: createFindingId('exposed-path', url, pathname),
    category: 'exposed-path',
    severity: 'info',
    title: `Standard metadata path present: ${pathname}`,
    description:
      'A whitelisted standard path (security.txt / robots.txt / sitemap.xml) responded successfully. Informational only.',
    url,
    evidence: `HTTP ${statusCode} at ${pathname}`,
  };
}

/**
 * Passive technology fingerprinting from response headers plus (for HTML)
 * meta generator tags and representative script/DOM signatures.
 * Deduplicated by technology name; deterministic for identical input.
 */
export function fingerprintTechnologies(
  headers: Record<string, string>,
  $?: CheerioAPI,
): TechFingerprint[] {
  const h = lowercaseHeaders(headers);
  const techs = new Map<string, TechFingerprint>();
  const add = (name: string, category: TechFingerprint['category'], evidence: string): void => {
    if (!techs.has(name)) techs.set(name, { name, category, evidence });
  };

  const server = h['server'] ?? '';
  if (/apache/i.test(server)) add('Apache', 'server', `Server header: ${server}`);
  if (/nginx/i.test(server)) add('Nginx', 'server', `Server header: ${server}`);
  if (/cloudflare/i.test(server)) add('Cloudflare', 'server', `Server header: ${server}`);
  if (/iis/i.test(server)) add('IIS', 'server', `Server header: ${server}`);

  const powered = h['x-powered-by'] ?? '';
  if (/express/i.test(powered)) add('Express', 'framework', `X-Powered-By header: ${powered}`);
  if (/php/i.test(powered)) add('PHP', 'framework', `X-Powered-By header: ${powered}`);
  if (/asp\.net/i.test(powered)) add('ASP.NET', 'framework', `X-Powered-By header: ${powered}`);
  if (/next\.?js/i.test(powered)) add('Next.js', 'framework', `X-Powered-By header: ${powered}`);

  if ($ !== undefined) {
    const generator = $('meta')
      .filter((_, el) => ($(el).attr('name') ?? '').toLowerCase() === 'generator')
      .first()
      .attr('content')
      ?.trim();
    if (generator !== undefined && generator !== '') {
      if (/wordpress/i.test(generator)) add('WordPress', 'cms', `meta generator: ${generator}`);
      else if (/hugo/i.test(generator)) add('Hugo', 'cms', `meta generator: ${generator}`);
      else if (/drupal/i.test(generator)) add('Drupal', 'cms', `meta generator: ${generator}`);
      else if (/joomla/i.test(generator)) add('Joomla', 'cms', `meta generator: ${generator}`);
      else add(generator, 'other', `meta generator: ${generator}`);
    }

    const scriptSrcs: string[] = [];
    const inlineBodies: string[] = [];
    $('script').each((_, el) => {
      const src = $(el).attr('src');
      if (src !== undefined && src !== '') scriptSrcs.push(src);
      else inlineBodies.push($(el).text());
    });
    const srcJoined = scriptSrcs.join(' ');
    const inlineJoined = inlineBodies.join('\n');
    const html = $.html();

    if (/jquery/i.test(srcJoined) || /\bjQuery\b/.test(inlineJoined)) {
      add('jQuery', 'library', 'jQuery script signature detected');
    }
    if (
      /(?:^|[^a-z])react(?:[^a-z]|$)/i.test(srcJoined) ||
      /data-reactroot|data-reactid/.test(html) ||
      /\bReact\.createElement\b|__REACT_DEVTOOLS_GLOBAL_HOOK__/.test(inlineJoined)
    ) {
      add('React', 'framework', 'React script/DOM signature detected');
    }
    if (
      /(?:^|[^a-z])vue(?:[^a-z]|$)/i.test(srcJoined) ||
      /data-v-[0-9a-f]{6,}/.test(html) ||
      /\bVue\.createApp\b|new\s+Vue\s*\(|__VUE__/.test(inlineJoined)
    ) {
      add('Vue', 'framework', 'Vue script/DOM signature detected');
    }
    if (
      /_next\//.test(srcJoined) ||
      /_next\//.test(html) ||
      /__NEXT_DATA__/.test(html) ||
      /__NEXT_DATA__/.test(inlineJoined)
    ) {
      add('Next.js', 'framework', 'Next.js _next/__NEXT_DATA__ signature detected');
    }
    if (/\/wp-content\/|\/wp-includes\//.test(html)) {
      add('WordPress', 'cms', 'wp-content/wp-includes path signature detected');
    }
    if (/google-analytics\.com|googletagmanager\.com/.test(srcJoined) || /\bgtag\s*\(/.test(inlineJoined)) {
      add('Google Analytics', 'analytics', 'Google Analytics script signature detected');
    }
  }

  return [...techs.values()];
}
