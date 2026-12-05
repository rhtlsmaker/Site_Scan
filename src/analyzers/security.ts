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

type HeaderFindingCategory = 'security-header' | 'security-header-info' | 'cors' | 'info-disclosure';

function headerFinding(
  url: string,
  category: HeaderFindingCategory,
  key: string,
  severity: SecurityFinding['severity'],
  title: string,
  description: string,
  evidence: string,
): SecurityFinding {
  return {
    id: createFindingId(category, url, key),
    category,
    severity,
    title,
    description,
    url,
    evidence,
  };
}

type CspDirectives = Map<string, string[]>;
const CSP_NONCE_OR_HASH_SOURCE =
  /^'(?:nonce-[A-Za-z0-9+/_=-]+|sha(?:256|384|512)-[A-Za-z0-9+/_=-]+)'$/i;
const VALID_REFERRER_POLICIES = new Set([
  'no-referrer',
  'no-referrer-when-downgrade',
  'same-origin',
  'origin',
  'strict-origin',
  'origin-when-cross-origin',
  'strict-origin-when-cross-origin',
  'unsafe-url',
]);

function parseCspPolicy(policy: string): CspDirectives {
  const directives: CspDirectives = new Map();
  for (const rawDirective of policy.split(';')) {
    const [name, ...values] = rawDirective.trim().split(/\s+/);
    if (!name) continue;
    const normalizedName = name.toLowerCase();
    if (!directives.has(normalizedName)) directives.set(normalizedName, values);
  }
  return directives;
}

function parseCspHeader(value: string): CspDirectives[] {
  return value
    .split(',')
    .map((policy) => policy.trim())
    .filter((policy) => policy !== '')
    .map(parseCspPolicy);
}

function cspHasDirective(policies: CspDirectives[], name: string): boolean {
  return policies.some((policy) => policy.has(name));
}

function checkCspQuality(url: string, csp: string, findings: SecurityFinding[]): void {
  const policies = parseCspHeader(csp);
  const requiredDirectives = ['default-src', 'object-src', 'base-uri', 'frame-ancestors'];
  for (const directive of requiredDirectives) {
    if (!cspHasDirective(policies, directive)) {
      findings.push(
        headerFinding(
          url,
          'security-header-info',
          `csp-missing-${directive}`,
          'info',
          `CSP is missing ${directive}`,
          `Add an explicit ${directive} directive to reduce reliance on browser defaults.`,
          `Content-Security-Policy does not declare ${directive}`,
        ),
      );
    }
  }

  const sourceDirectives = [
    'default-src',
    'script-src',
    'script-src-elem',
    'script-src-attr',
    'style-src',
    'style-src-elem',
    'style-src-attr',
    'img-src',
    'connect-src',
    'font-src',
    'object-src',
    'media-src',
    'frame-src',
    'child-src',
    'worker-src',
    'manifest-src',
    'form-action',
    'base-uri',
    'frame-ancestors',
    'navigate-to',
  ];
  const riskySources = new Set<string>();
  const scriptSources = new Set<string>();
  for (const policy of policies) {
    for (const directive of sourceDirectives) {
      const values = policy.get(directive) ?? [];
      const hasNonceOrHash = values.some((value) => CSP_NONCE_OR_HASH_SOURCE.test(value));
      for (const value of values) {
        const normalized = value.toLowerCase();
        if (normalized.includes('*')) riskySources.add(`${directive}:${value}`);
        if (directive.startsWith('script-src') && normalized === 'data:') {
          scriptSources.add(`${directive}:${value}`);
        }
        if (
          ['default-src', 'script-src', 'script-src-elem', 'script-src-attr', 'style-src', 'style-src-elem', 'style-src-attr'].includes(directive) &&
          (normalized === "'unsafe-inline'" || normalized === "'unsafe-eval'") &&
          (normalized !== "'unsafe-inline'" || !hasNonceOrHash)
        ) {
          riskySources.add(`${directive}:${value}`);
        }
      }
    }
  }

  for (const source of [...riskySources].sort()) {
    const separator = source.indexOf(':');
    const directive = source.slice(0, separator);
    const value = source.slice(separator + 1);
    const isUnsafe = value === "'unsafe-inline'" || value === "'unsafe-eval'";
    const isWildcard = value.includes('*');
    const risk = isUnsafe ? value.slice(1, -1) : isWildcard ? 'wildcard' : value;
    findings.push(
      headerFinding(
        url,
        'security-header',
        `csp-${directive}-${risk}`,
        'medium',
        `CSP ${directive} contains ${risk}`,
        isUnsafe
          ? `${value} weakens the protection provided by Content Security Policy.`
          : 'Broad wildcard sources increase the set of locations allowed by Content Security Policy.',
        `Content-Security-Policy ${directive}: ${value}`,
      ),
    );
  }

  for (const source of [...scriptSources].sort()) {
    const separator = source.indexOf(':');
    const directive = source.slice(0, separator);
    const value = source.slice(separator + 1);
    findings.push(
      headerFinding(
        url,
        'security-header',
        `csp-${directive}-data`,
        'medium',
        'CSP permits data: scripts',
        'Remove data: from script sources unless it is required by the application.',
        `Content-Security-Policy ${directive}: ${value}`,
      ),
    );
  }
}

/**
 * Evaluate the six required security headers, wildcard CORS and server info disclosure.
 * CSP/HSTS absence is medium severity; the remaining headers are low.
 */
export function evaluateHeaders(url: string, headers: Record<string, string>): HeaderEvaluation {
  const h = lowercaseHeaders(headers);
  const isPlainHttp = URL.canParse(url) && new URL(url).protocol === 'http:';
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
    if (name === 'strict-transport-security' && isPlainHttp) continue;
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

  if (isPlainHttp && (h['strict-transport-security'] ?? '').trim() === '') {
    findings.push(
      headerFinding(
        url,
        'security-header-info',
        'https-upgrade-before-hsts',
        'info',
        'HTTPS upgrade recommended before HSTS',
        'Serve the site over HTTPS before evaluating HSTS; browsers ignore Strict-Transport-Security received over plain HTTP.',
        'The response uses HTTP, where HSTS cannot be enforced',
      ),
    );
  }

  const csp = h['content-security-policy']?.trim();
  const reportOnlyCsp = h['content-security-policy-report-only']?.trim();
  if (csp) checkCspQuality(url, csp, findings);
  if (reportOnlyCsp) {
    findings.push(
      headerFinding(
        url,
        'security-header-info',
        'csp-report-only',
        'low',
        'Content Security Policy is report-only',
        'Content-Security-Policy-Report-Only reports violations but does not block them.',
        'Content-Security-Policy-Report-Only is present',
      ),
    );
  }

  const hsts = h['strict-transport-security']?.trim();
  if (hsts) {
    let protocol = '';
    if (URL.canParse(url)) protocol = new URL(url).protocol;
    if (protocol === 'http:') {
      findings.push(
        headerFinding(
          url,
          'security-header-info',
          'hsts-on-http',
          'medium',
          'HSTS sent over plain HTTP',
          'Browsers ignore Strict-Transport-Security received over an insecure HTTP connection.',
          'Strict-Transport-Security was present on an HTTP URL',
        ),
      );
    }

    const maxAgeMatch = /(?:^|;)\s*max-age\s*=\s*"?(\d+)/i.exec(hsts);
    const maxAge = maxAgeMatch?.[1] === undefined ? Number.NaN : Number(maxAgeMatch[1]);
    if (!Number.isFinite(maxAge) || maxAge < 15_552_000) {
      findings.push(
        headerFinding(
          url,
          'security-header',
          'hsts-weak-max-age',
          'medium',
          'HSTS max-age is weak or missing',
          'Use a Strict-Transport-Security max-age of at least 15,552,000 seconds.',
          maxAgeMatch === null ? 'Strict-Transport-Security has no valid max-age' : `max-age=${maxAge}`,
        ),
      );
    }
    if (!/(?:^|;)\s*includesubdomains\s*(?:;|$)/i.test(hsts)) {
      findings.push(
        headerFinding(
          url,
          'security-header-info',
          'hsts-missing-includesubdomains',
          'info',
          'HSTS does not include subdomains',
          'Consider includeSubDomains when every subdomain is HTTPS-ready.',
          'Strict-Transport-Security does not include includeSubDomains',
        ),
      );
    }
    if (/(?:^|;)\s*preload\s*(?:;|$)/i.test(hsts)) {
      findings.push(
        headerFinding(
          url,
          'security-header-info',
          'hsts-preload',
          'info',
          'HSTS preload directive is enabled',
          'The preload directive signals intent to meet browser preload-list requirements.',
          'Strict-Transport-Security includes preload',
        ),
      );
    }
  }

  const xFrameOptions = h['x-frame-options']?.trim();
  const frameAncestors = csp ? parseCspHeader(csp).find((policy) => policy.has('frame-ancestors'))?.get('frame-ancestors') : undefined;
  if (xFrameOptions) {
    const values = xFrameOptions.split(',').map((value) => value.trim().toLowerCase());
    const normalized = values.length === 1 ? values[0] : undefined;
    if (normalized !== 'deny' && normalized !== 'sameorigin') {
      findings.push(
        headerFinding(
          url,
          'security-header',
          'x-frame-options-invalid',
          'medium',
          'X-Frame-Options has an invalid or conflicting value',
          'Use exactly DENY or SAMEORIGIN; multiple or unsupported values are inconsistently handled by browsers.',
          `X-Frame-Options: ${xFrameOptions}`,
        ),
      );
    } else if (frameAncestors !== undefined) {
      const sources = frameAncestors.map((source) => source.toLowerCase());
      const cspBlocksAll = sources.includes("'none'");
      const cspAllowsOtherOrigins = sources.some((source) => source !== "'self'" && source !== "'none'");
      const conflicts =
        (normalized === 'deny' && !cspBlocksAll) ||
        (normalized === 'sameorigin' && (cspBlocksAll || cspAllowsOtherOrigins));
      if (conflicts) {
        findings.push(
          headerFinding(
            url,
            'security-header-info',
            'x-frame-options-csp-conflict',
            'info',
            'X-Frame-Options conflicts with CSP frame-ancestors',
            'Align the legacy X-Frame-Options policy with Content-Security-Policy frame-ancestors.',
            `X-Frame-Options: ${xFrameOptions}; frame-ancestors ${frameAncestors.join(' ')}`,
          ),
        );
      }
    }
  }

  const referrerPolicy =
    h['referrer-policy']?.split(',').map((value) => value.trim().toLowerCase()) ?? [];
  const effectiveReferrerPolicy = [...referrerPolicy]
    .reverse()
    .find((value) => VALID_REFERRER_POLICIES.has(value));
  if (
    effectiveReferrerPolicy === 'unsafe-url' ||
    effectiveReferrerPolicy === 'no-referrer-when-downgrade'
  ) {
    findings.push(
      headerFinding(
        url,
        'security-header',
        `referrer-policy-${effectiveReferrerPolicy}`,
        'medium',
        'Referrer-Policy may disclose full URLs',
        'Prefer strict-origin-when-cross-origin, same-origin, or no-referrer to limit referrer leakage.',
        `Referrer-Policy: ${effectiveReferrerPolicy}`,
      ),
    );
  }

  const corsAllowOrigin = h['access-control-allow-origin'];
  const serverHeader = h['server'];
  const poweredByHeader = h['x-powered-by'];
  const allowCredentials = h['access-control-allow-credentials']?.trim().toLowerCase() === 'true';
  const allowHeaders = h['access-control-allow-headers']?.split(',').map((value) => value.trim()) ?? [];
  if (corsAllowOrigin?.trim() === '*') {
    findings.push(
      headerFinding(
        url,
        'cors',
        allowCredentials ? 'wildcard-with-credentials' : 'wildcard',
        'medium',
        allowCredentials
          ? 'Wildcard CORS is combined with credentials'
          : 'Wildcard CORS policy (Access-Control-Allow-Origin: *)',
        allowCredentials
          ? 'Access-Control-Allow-Origin: * with Access-Control-Allow-Credentials: true is an invalid credentialed CORS combination; browsers reject credentialed cross-origin reads. Use an explicit trusted origin.'
          : 'Any origin can read cross-origin responses. Restrict to trusted origins unless the API is intentionally public.',
        `Access-Control-Allow-Origin: *${allowCredentials ? '; Access-Control-Allow-Credentials: true' : ''}`,
      ),
    );
  } else if (corsAllowOrigin?.trim().toLowerCase() === 'null') {
    findings.push(
      headerFinding(
        url,
        'cors',
        'null-origin',
        'medium',
        'CORS permits the null origin',
        'Avoid allowing the null origin unless opaque-origin clients are explicitly required.',
        'Access-Control-Allow-Origin: null',
      ),
    );
  } else if (corsAllowOrigin?.includes('*')) {
    findings.push(
      headerFinding(
        url,
        'cors',
        'wildcard-pattern',
        'medium',
        'CORS origin contains a wildcard pattern',
        'Access-Control-Allow-Origin does not support safe wildcard subdomain matching; use an explicit allowlist.',
        `Access-Control-Allow-Origin: ${corsAllowOrigin}`,
      ),
    );
  }

  const variesByOrigin = (h['vary'] ?? '').split(',').some((value) => value.trim().toLowerCase() === 'origin');
  if (corsAllowOrigin && corsAllowOrigin !== '*' && corsAllowOrigin.toLowerCase() !== 'null' && variesByOrigin) {
    findings.push(
      headerFinding(
        url,
        'cors',
        'origin-reflection-review',
        'info',
        'CORS response varies by Origin',
        'Review that dynamically returned Access-Control-Allow-Origin values are restricted to an explicit trusted-origin allowlist.',
        `Vary: Origin; Access-Control-Allow-Origin: ${corsAllowOrigin}`,
      ),
    );
  }
  if (allowHeaders.some((value) => value === '*')) {
    findings.push(
      headerFinding(
        url,
        'cors',
        'wildcard-allowed-headers',
        'low',
        'CORS allows wildcard request headers',
        'List only the request headers required by the application.',
        'Access-Control-Allow-Headers: *',
      ),
    );
  }

  const disclosureHeaders = [
    'server',
    'x-powered-by',
    'x-aspnet-version',
    'x-generator',
    'x-drupal-cache',
    'x-debug-token',
    'x-debug-token-link',
    'via',
  ];
  const disclosed = disclosureHeaders
    .filter((name) => h[name] !== undefined)
    .map((name) => {
      const value = name.startsWith('x-debug-token') ? 'present' : h[name];
      const displayName = name
        .split('-')
        .map((part) => part === 'x' ? 'X' : `${part[0]?.toUpperCase() ?? ''}${part.slice(1)}`)
        .join('-');
      return `${displayName}: ${value}`;
    });
  if (disclosed.length > 0) {
    findings.push(
      headerFinding(
        url,
        'info-disclosure',
        disclosed.join('|'),
        'low',
        'Server technology information disclosure',
        'Server, framework, proxy, and debug headers can reveal implementation details. Remove or genericize them where practical.',
        disclosed.join('; '),
      ),
    );
  }

  for (const name of [
    'cross-origin-opener-policy',
    'cross-origin-embedder-policy',
    'cross-origin-resource-policy',
  ]) {
    if (h[name] === undefined || h[name].trim() === '') {
      findings.push(
        headerFinding(
          url,
          'security-header-info',
          `missing-${name}`,
          'info',
          `Informational header gap: ${name}`,
          `Consider whether ${name} is appropriate for the site's cross-origin isolation and resource policy.`,
          `${name} header not present`,
        ),
      );
    }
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

interface CookieFindingDetail {
  code: string;
  severity: SecurityFinding['severity'];
  title: string;
  description: string;
  evidence: string;
}

function redactCookieHeader(rawHeader: string): string {
  const firstSeparator = rawHeader.indexOf(';');
  const pair = firstSeparator === -1 ? rawHeader : rawHeader.slice(0, firstSeparator);
  const equals = pair.indexOf('=');
  const name = (equals === -1 ? pair : pair.slice(0, equals)).trim();
  const attributes = firstSeparator === -1 ? '' : rawHeader.slice(firstSeparator);
  return `${name}=***${attributes}`;
}

function cookieAttributes(segments: string[]): Map<string, string | true> {
  const attributes = new Map<string, string | true>();
  for (const segment of segments) {
    const trimmed = segment.trim();
    if (trimmed === '') continue;
    const equals = trimmed.indexOf('=');
    const name = (equals === -1 ? trimmed : trimmed.slice(0, equals)).trim().toLowerCase();
    if (name === '') continue;
    const value = equals === -1 ? true : trimmed.slice(equals + 1).trim();
    attributes.set(name, value);
  }
  return attributes;
}

/**
 * Parse Set-Cookie headers for missing flags and common quality problems.
 * CookieIssue and finding evidence both mask the cookie value while retaining
 * the cookie attributes needed to understand each issue.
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

    const attributes = cookieAttributes(segments.slice(1));
    const hasHttpOnly = attributes.has('httponly');
    const hasSecure = attributes.has('secure');
    const hasSameSite = attributes.has('samesite');

    const missingFlags: CookieIssue['missingFlags'] = [];
    if (!hasHttpOnly) missingFlags.push('HttpOnly');
    if (!hasSecure) missingFlags.push('Secure');
    if (!hasSameSite) missingFlags.push('SameSite');
    const qualityIssues: string[] = [];
    const qualityFindings: CookieFindingDetail[] = [];
    const safeHeader = redactCookieHeader(rawHeader);
    const addQualityIssue = (detail: CookieFindingDetail): void => {
      qualityIssues.push(detail.code);
      qualityFindings.push(detail);
    };

    const sameSite = attributes.get('samesite');
    if (typeof sameSite === 'string' && sameSite.toLowerCase() === 'none' && !hasSecure) {
      addQualityIssue({
        code: 'samesite-none-without-secure',
        severity: 'high',
        title: `Cookie "${cookieName}" uses SameSite=None without Secure`,
        description: 'Cookies marked SameSite=None must also be Secure so browsers only send them over HTTPS.',
        evidence: safeHeader,
      });
    }

    const path = attributes.get('path');
    const domain = attributes.get('domain');
    const prefixViolations: string[] = [];
    if (cookieName.startsWith('__Host-')) {
      if (!hasSecure) prefixViolations.push('Secure is missing');
      if (path !== '/') prefixViolations.push('Path must be /');
      if (domain !== undefined) prefixViolations.push('Domain must not be set');
    }
    if (cookieName.startsWith('__Secure-') && !hasSecure) {
      addQualityIssue({
        code: 'secure-prefix-without-secure',
        severity: 'high',
        title: `Cookie "${cookieName}" violates the __Secure- prefix`,
        description: 'Cookies using the __Secure- prefix must include the Secure attribute.',
        evidence: safeHeader,
      });
    }
    if (prefixViolations.length > 0) {
      addQualityIssue({
        code: 'host-prefix-violation',
        severity: 'high',
        title: `Cookie "${cookieName}" violates the __Host- prefix`,
        description: `A __Host- cookie requires Secure, Path=/, and no Domain attribute (${prefixViolations.join('; ')}).`,
        evidence: safeHeader,
      });
    }

    if (typeof path !== 'string' || path === '') {
      addQualityIssue({
        code: 'missing-path',
        severity: 'low',
        title: `Cookie "${cookieName}" has no Path attribute`,
        description: 'Set an explicit Path, usually Path=/, to make the cookie scope predictable.',
        evidence: safeHeader,
      });
    }

    if (typeof domain === 'string' && URL.canParse(url)) {
      const host = new URL(url).hostname.toLowerCase().replace(/\.$/, '');
      const normalizedDomain = domain.toLowerCase().replace(/^\./, '').replace(/\.$/, '');
      if (host !== normalizedDomain && host.endsWith(`.${normalizedDomain}`)) {
        addQualityIssue({
          code: 'broad-domain',
          severity: 'low',
          title: `Cookie "${cookieName}" is shared with sibling subdomains`,
          description: 'A parent Domain attribute broadens which subdomains receive the cookie; use the narrowest required scope.',
          evidence: `${safeHeader}; Domain=${domain}`,
        });
      }
    }

    const maxAge = attributes.get('max-age');
    const sessionLikeName = /(?:sess|session|sid|auth|token)/i.test(cookieName);
    if (
      typeof maxAge === 'string' &&
      Number.isFinite(Number(maxAge)) &&
      Number(maxAge) > 2_592_000 &&
      sessionLikeName
    ) {
      addQualityIssue({
        code: 'long-lived-session',
        severity: 'medium',
        title: `Session-like cookie "${cookieName}" has a long Max-Age`,
        description: 'Review whether a session or authentication cookie needs a lifetime longer than 30 days.',
        evidence: `${safeHeader}; Max-Age=${maxAge}`,
      });
    }

    if (missingFlags.length > 0 || qualityIssues.length > 0) {
      issues.push({
        cookieName,
        missingFlags,
        qualityIssues,
        rawHeader: safeHeader,
      });
    }
    if (missingFlags.length > 0) {
      findings.push({
        id: createFindingId('cookie', url, cookieName),
        category: 'cookie',
        severity: 'low',
        title: `Cookie "${cookieName}" missing security flags`,
        description: `Set-Cookie for "${cookieName}" lacks: ${missingFlags.join(', ')}. Add HttpOnly, Secure and SameSite attributes.`,
        url,
        evidence: safeHeader,
      });
    }
    for (const detail of qualityFindings) {
      findings.push({
        id: createFindingId('cookie', url, `${cookieName}|${detail.code}`),
        category: 'cookie',
        severity: detail.severity,
        title: detail.title,
        description: detail.description,
        url,
        evidence: detail.evidence,
      });
    }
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
  setCookies: string[] = [],
): TechFingerprint[] {
  const h = lowercaseHeaders(headers);
  const techs = new Map<string, TechFingerprint>();
  const add = (name: string, category: TechFingerprint['category'], evidence: string): void => {
    if (!techs.has(name)) techs.set(name, { name, category, evidence });
  };

  const headerText = Object.entries(h)
    .map(([name, value]) => `${name}: ${value}`)
    .join('\n');
  const cookieNames = setCookies
    .map((cookie) => cookie.slice(0, cookie.indexOf('=') === -1 ? undefined : cookie.indexOf('=')))
    .join(' ');
  const serverSignatures: Array<{ name: string; pattern: RegExp }> = [
    { name: 'Apache', pattern: /\bapache\b/i },
    { name: 'Nginx', pattern: /\bnginx\b/i },
    { name: 'IIS', pattern: /microsoft-iis|\biis\b/i },
    { name: 'Caddy', pattern: /\bcaddy\b/i },
    { name: 'Tomcat', pattern: /\btomcat\b/i },
    { name: 'Cloudflare', pattern: /cloudflare|cf-ray|cf-cache-status/i },
    { name: 'Fastly', pattern: /fastly|x-served-by/i },
    { name: 'Akamai', pattern: /akamai|x-akamai/i },
    { name: 'AWS CloudFront', pattern: /cloudfront|x-amz-cf-/i },
    { name: 'Vercel', pattern: /\bvercel\b|x-vercel-id/i },
    { name: 'Netlify', pattern: /\bnetlify\b|x-nf-request-id/i },
  ];
  for (const signature of serverSignatures) {
    if (signature.pattern.test(headerText)) {
      add(signature.name, 'server', `${signature.name} response-header signature detected`);
    }
  }

  const powered = h['x-powered-by'] ?? '';
  if (/express/i.test(powered) || /connect\.sid/i.test(cookieNames)) {
    add('Express', 'framework', 'Express header or session-cookie signature detected');
  }
  if (/php/i.test(powered) || /phpsessid/i.test(cookieNames)) {
    add('PHP', 'framework', 'PHP header or PHPSESSID signature detected');
  }
  if (/asp\.net/i.test(`${powered} ${h['x-aspnet-version'] ?? ''}`)) {
    add('ASP.NET', 'framework', 'ASP.NET response-header signature detected');
  }
  if (/next\.?js/i.test(powered)) add('Next.js', 'framework', `X-Powered-By header: ${powered}`);
  if (/laravel_session|xsrf-token/i.test(cookieNames)) {
    add('Laravel', 'framework', 'Laravel session or XSRF cookie signature detected');
  }
  if (/csrftoken|django_language|sessionid/i.test(cookieNames) || /django/i.test(headerText)) {
    add('Django', 'framework', 'Django cookie or response-header signature detected');
  }
  if (/rack\.session|_rails|_session/i.test(cookieNames) || /rails/i.test(headerText)) {
    add('Rails', 'framework', 'Rails cookie or response-header signature detected');
  }
  if (/jsessionid/i.test(cookieNames) || /spring/i.test(headerText)) {
    add('Spring', 'framework', 'Spring or JSESSIONID signature detected');
  }
  if (/fastapi|uvicorn/i.test(headerText)) add('FastAPI', 'framework', 'FastAPI/Uvicorn response-header signature detected');
  if (/werkzeug|flask/i.test(headerText)) add('Flask', 'framework', 'Flask/Werkzeug response-header signature detected');

  let html = '';
  let generator = '';
  let scriptSources: string[] = [];
  let stylesheetSources: string[] = [];
  let inlineBodies: string[] = [];
  if ($ !== undefined) {
    html = $.html();
    generator = $('meta')
      .filter((_, el) => ($(el).attr('name') ?? '').toLowerCase() === 'generator')
      .map((_, el) => $(el).attr('content')?.trim() ?? '')
      .get()
      .filter((value) => value !== '')
      .join(' ');
    $('script').each((_, el) => {
      const source = $(el).attr('src');
      if (source !== undefined && source.trim() !== '') scriptSources.push(source);
      else inlineBodies.push($(el).text());
    });
    $('link').each((_, el) => {
      const rel = ($(el).attr('rel') ?? '').toLowerCase().split(/\s+/);
      const href = $(el).attr('href');
      if (rel.includes('stylesheet') && href !== undefined) stylesheetSources.push(href);
    });
  }

  const scriptText = scriptSources.join(' ');
  const stylesheetText = stylesheetSources.join(' ');
  const inlineText = inlineBodies.join('\n');
  const signatureText =
    `${html}\n${scriptText}\n${stylesheetText}\n${inlineText}\n${generator}\n${cookieNames}\n${headerText}`.toLowerCase();
  const generatorRules: Array<{ name: string; category: TechFingerprint['category']; pattern: RegExp }> = [
    { name: 'WordPress', category: 'cms', pattern: /wordpress/i },
    { name: 'Drupal', category: 'cms', pattern: /drupal/i },
    { name: 'Joomla', category: 'cms', pattern: /joomla/i },
    { name: 'Ghost', category: 'cms', pattern: /\bghost\b/i },
    { name: 'Shopify', category: 'cms', pattern: /shopify/i },
    { name: 'Magento', category: 'cms', pattern: /magento/i },
    { name: 'Hugo', category: 'cms', pattern: /\bhugo\b/i },
  ];
  for (const rule of generatorRules) {
    if (rule.pattern.test(generator)) add(rule.name, rule.category, `meta generator: ${generator}`);
  }
  if (generator !== '' && !generatorRules.some((rule) => rule.pattern.test(generator))) {
    add(generator, 'other', `meta generator: ${generator}`);
  }

  const htmlSignatures: Array<{
    name: string;
    category: TechFingerprint['category'];
    pattern: RegExp;
    evidence: string;
  }> = [
    { name: 'WordPress', category: 'cms', pattern: /wp-content|wp-includes|wp-json|wp-emoji|wordpress_|wp-settings/i, evidence: 'WordPress path, cookie, or DOM signature detected' },
    { name: 'Drupal', category: 'cms', pattern: /drupalsettings|\/sites\/default\/|drupal-|(?:^|\s)sess(?:ion)?[a-z0-9_]+=|ssess/i, evidence: 'Drupal path, cookie, or DOM signature detected' },
    { name: 'Joomla', category: 'cms', pattern: /\/media\/system\/|\/components\/com_|joomla|joomla_user_state/i, evidence: 'Joomla path, cookie, or DOM signature detected' },
    { name: 'Ghost', category: 'cms', pattern: /ghost-sdk|ghost\.org|data-ghost|\/ghost\/api/i, evidence: 'Ghost script or DOM signature detected' },
    { name: 'Shopify', category: 'cms', pattern: /cdn\.shopify\.com|shopify-section|shopify\.theme|_shopify/i, evidence: 'Shopify asset or DOM signature detected' },
    { name: 'Magento', category: 'cms', pattern: /mage-cache|mage\/|static\/frontend|magento_/i, evidence: 'Magento asset or cookie signature detected' },
    { name: 'Next.js', category: 'framework', pattern: /_next\/|__next_data__/i, evidence: 'Next.js _next/__NEXT_DATA__ signature detected' },
    { name: 'Nuxt', category: 'framework', pattern: /\/_nuxt\/|__nuxt__|data-nuxt/i, evidence: 'Nuxt script or DOM signature detected' },
    { name: 'Astro', category: 'framework', pattern: /astro-island|astro-slot|\/@astro\//i, evidence: 'Astro component or asset signature detected' },
    { name: 'React', category: 'framework', pattern: /data-reactroot|data-reactid|react\.createelement|__react_devtools_global_hook__|\/react(?:\.|\/)/i, evidence: 'React script or DOM signature detected' },
    { name: 'Vue', category: 'framework', pattern: /data-v-[0-9a-f]{6,}|vue\.createapp|__vue__|\/vue(?:\.|\/)/i, evidence: 'Vue script or DOM signature detected' },
    { name: 'Angular', category: 'framework', pattern: /ng-version|_ngcontent-|ng-app|\/angular(?:\.|\/)|@angular/i, evidence: 'Angular script or DOM signature detected' },
    { name: 'Svelte', category: 'framework', pattern: /svelte-[a-z0-9]+|\/svelte(?:\.|\/)/i, evidence: 'Svelte component or asset signature detected' },
    { name: 'jQuery', category: 'library', pattern: /jquery|(?:^|[^\w])jquery(?:[^\w]|$)|\bjQuery\b/i, evidence: 'jQuery script signature detected' },
    { name: 'Bootstrap', category: 'library', pattern: /bootstrap(?:\.min)?\.(?:css|js)|bootstrap-icons/i, evidence: 'Bootstrap asset signature detected' },
    { name: 'Tailwind', category: 'library', pattern: /tailwindcss|tailwind\.config|\/tailwind(?:\.|\/)/i, evidence: 'Tailwind asset or configuration signature detected' },
    { name: 'Google Analytics', category: 'analytics', pattern: /google-analytics\.com|analytics\.google\.com|gtag\s*\(|\bG-[A-Z0-9]{6,}\b|\bUA-\d+-\d+\b/i, evidence: 'Google Analytics script signature detected' },
    { name: 'Google Tag Manager', category: 'analytics', pattern: /googletagmanager\.com|\bGTM-[A-Z0-9]+\b/i, evidence: 'Google Tag Manager script signature detected' },
    { name: 'Sentry', category: 'other', pattern: /sentry\.io|@sentry\/|sentry\.init/i, evidence: 'Sentry script signature detected' },
    { name: 'Stripe', category: 'other', pattern: /js\.stripe\.com|stripe\(|stripe\.js/i, evidence: 'Stripe script signature detected' },
  ];
  for (const signature of htmlSignatures) {
    if (signature.pattern.test(signatureText)) {
      add(signature.name, signature.category, signature.evidence);
    }
  }
  const utilityClasses = new Set(
    [...signatureText.matchAll(
      /(?:^|[\s"'=])(?:sm:|md:|lg:|xl:|2xl:)?(?:flex|grid|items-center|justify-center|mx-auto|text-(?:xs|sm|base|lg|[2-9]xl)|bg-[a-z]+-\d{2,3}|p[trblxy]?-\d{1,3})(?=$|[\s"'])/gi,
    )]
      .map((match) => match[0]?.trim().toLowerCase())
      .filter((value): value is string => value !== ''),
  );
  if (utilityClasses.size >= 4) {
    add('Tailwind', 'library', 'Multiple Tailwind-style utility classes detected');
  }
  const bootstrapClassMatches = [...signatureText.matchAll(
    /class=["'][^"']*\b(?:btn|container(?:-fluid)?|row|col-(?:sm|md|lg|xl|xxl)?-\d+)\b/gi,
  )];
  if (bootstrapClassMatches.length >= 2) {
    add('Bootstrap', 'library', 'Bootstrap component class signatures detected');
  }

  if (/jquery/i.test(scriptText) || /\bjQuery\b/.test(inlineText)) {
    add('jQuery', 'library', 'jQuery script signature detected');
  }
  if (/bootstrap/i.test(scriptText) || /bootstrap/i.test(stylesheetText)) {
    add('Bootstrap', 'library', 'Bootstrap script or stylesheet signature detected');
  }
  if (/tailwind/i.test(scriptText) || /tailwind/i.test(stylesheetText)) {
    add('Tailwind', 'library', 'Tailwind script or stylesheet signature detected');
  }
  if (/google-analytics\.com|googletagmanager\.com/i.test(scriptText) || /\bgtag\s*\(/.test(inlineText)) {
    add('Google Analytics', 'analytics', 'Google Analytics script signature detected');
  }
  if (/googletagmanager\.com/i.test(scriptText) || /\bGTM-[A-Z0-9]+\b/i.test(inlineText)) {
    add('Google Tag Manager', 'analytics', 'Google Tag Manager script signature detected');
  }
  if (/sentry\.io|@sentry\//i.test(scriptText) || /\bSentry\.init\b/.test(inlineText)) {
    add('Sentry', 'other', 'Sentry script signature detected');
  }
  if (/js\.stripe\.com|stripe/i.test(scriptText) || /\bStripe\s*\(/.test(inlineText)) {
    add('Stripe', 'other', 'Stripe script signature detected');
  }

  return [...techs.values()].sort((left, right) =>
    left.name < right.name ? -1 : left.name > right.name ? 1 : 0,
  );
}
