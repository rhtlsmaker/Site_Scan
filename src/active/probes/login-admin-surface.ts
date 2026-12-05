import type {
  ActiveFinding,
  ActiveProbe,
  ActiveProbeContext,
  ActiveResponse,
} from '../types.js';
import {
  createFinding,
  normalizeBody,
  normalizedSimilarity,
  probeRequest,
  requestEvidence,
  responseEvidence,
  uniqueInScopeUrls,
} from '../probe.js';

interface LoginFormSurface {
  pageUrl: string;
  action: string;
  method: 'GET' | 'POST';
  passwordFields: string[];
}

interface AdminMatch {
  label: string;
  evidence: string;
}

const ADMIN_PATHS = [
  '/admin',
  '/admin/',
  '/admin/login',
  '/login',
  '/login/',
  '/signin',
  '/wp-admin/',
  '/wp-login.php',
  '/administrator/',
  '/phpmyadmin/',
  '/adminer.php',
  '/admin/login.php',
  '/auth/login',
  '/sign-in',
  '/manager/html',
  '/console/',
  '/dashboard/',
  '/backend/',
  '/manage/',
  '/controlpanel/',
  '/user/login',
  '/account/login',
  '/pma/',
  '/cpanel/',
  '/jmx-console/',
  '/web-console/',
  '/customer/login',
  '/adminarea/',
  '/site/admin',
  '/webadmin/',
  '/moderator/',
  '/cms/admin',
  '/typo3/',
  '/admin/cms',
  '/console',
  '/_admin/',
] as const;

function canonicalUrl(rawUrl: string, baseUrl?: string): string | null {
  try {
    const url = new URL(rawUrl, baseUrl);
    if (!['http:', 'https:'].includes(url.protocol)) return null;
    url.hash = '';
    return url.toString();
  } catch {
    return null;
  }
}

function decodeAttribute(value: string): string {
  return value
    .replace(/&#(\d+);/g, (_, code: string) => String.fromCodePoint(Number(code)))
    .replace(/&#x([0-9a-f]+);/gi, (_, code: string) => String.fromCodePoint(Number.parseInt(code, 16)))
    .replace(/&quot;/gi, '"')
    .replace(/&#39;|&apos;/gi, "'")
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&amp;/gi, '&');
}

function attribute(tag: string, name: string): string | null {
  const expression = new RegExp(`\\b${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>]+))`, 'i');
  const match = expression.exec(tag);
  const value = match?.[1] ?? match?.[2] ?? match?.[3];
  return value === undefined ? null : decodeAttribute(value);
}

function passwordFields(formHtml: string): string[] {
  const fields: string[] = [];
  for (const input of formHtml.match(/<input\b[^>]*>/gi) ?? []) {
    if (attribute(input, 'type')?.toLowerCase() !== 'password') continue;
    fields.push(attribute(input, 'name') || '(unnamed password field)');
  }
  return fields;
}

function formsFromHtml(response: ActiveResponse, context: ActiveProbeContext): LoginFormSurface[] {
  const pageUrl = canonicalUrl(response.url);
  if (!pageUrl || response.status !== 200 || !context.client.scope.isInScope(pageUrl)) return [];
  const forms: LoginFormSurface[] = [];
  for (const match of response.body.matchAll(/<form\b[^>]*>[\s\S]*?<\/form\s*>/gi)) {
    const formHtml = match[0];
    const passwords = passwordFields(formHtml);
    if (passwords.length === 0) continue;
    const openingTag = /^<form\b[^>]*>/i.exec(formHtml)?.[0] ?? '';
    const action = canonicalUrl(attribute(openingTag, 'action') || pageUrl, pageUrl);
    if (!action || !context.client.scope.isInScope(action)) continue;
    forms.push({
      pageUrl,
      action,
      method: attribute(openingTag, 'method')?.toUpperCase() === 'POST' ? 'POST' : 'GET',
      passwordFields: [...new Set(passwords)].sort(),
    });
  }
  return forms;
}

function discoveredForms(context: ActiveProbeContext): LoginFormSurface[] {
  const forms = new Map<string, LoginFormSurface>();
  for (const form of context.discovery.forms) {
    const passwords = form.inputs
      .filter((input) => input.type.toLowerCase() === 'password')
      .map((input) => input.name || '(unnamed password field)');
    if (passwords.length === 0) continue;
    const pageUrl = canonicalUrl(form.pageUrl);
    const action = pageUrl ? canonicalUrl(form.action, pageUrl) : null;
    if (!pageUrl || !action || !context.client.scope.isInScope(pageUrl) || !context.client.scope.isInScope(action)) continue;
    const surface: LoginFormSurface = {
      pageUrl,
      action,
      method: form.method,
      passwordFields: [...new Set(passwords)].sort(),
    };
    const key = `${surface.pageUrl}|${surface.action}|${surface.method}|${surface.passwordFields.join(',')}`;
    if (!forms.has(key)) forms.set(key, surface);
  }
  for (const response of [...context.discovery.responses].sort((left, right) => left.url.localeCompare(right.url))) {
    for (const surface of formsFromHtml(response, context)) {
      const key = `${surface.pageUrl}|${surface.action}|${surface.method}|${surface.passwordFields.join(',')}`;
      if (!forms.has(key)) forms.set(key, surface);
    }
  }
  return [...forms.values()].sort((left, right) => `${left.pageUrl}|${left.action}`.localeCompare(`${right.pageUrl}|${right.action}`));
}

function hasPasswordInput(body: string): boolean {
  return /<input\b[^>]*\btype\s*=\s*(?:"password"|'password'|password)(?:\s|>|\/)/i.test(body);
}

function adminMatch(response: ActiveResponse): AdminMatch | null {
  if (response.status >= 300 && response.status < 400) {
    const location = response.headers.location;
    if (!location) return null;
    const destination = canonicalUrl(location, response.url);
    if (!destination) return null;
    const current = new URL(response.url);
    const target = new URL(destination);
    const currentPath = current.pathname.replace(/\/+$/, '') || '/';
    const targetPath = target.pathname.replace(/\/+$/, '') || '/';
    if (currentPath === targetPath && current.search === target.search) return null;
    if (/(?:\/(?:wp-)?login\b|\/sign-?in\b|\/auth\/|\/admin(?:istrator)?\b|\/wp-admin\b|\/phpmyadmin\b|\/adminer\b|\/manager\/html\b|\/dashboard\b)/i.test(target.pathname)) {
      return { label: 'Authentication redirect', evidence: `Administrative route redirects to ${target.pathname}${target.search}` };
    }
    return null;
  }
  if (response.status === 401 && response.headers['www-authenticate']) {
    return {
      label: 'Protected administrative route',
      evidence: `Route requires HTTP authentication (${response.headers['www-authenticate'].split(' ')[0]}).`,
    };
  }
  if (![200, 403].includes(response.status)) return null;
  if (response.status === 200 && hasPasswordInput(response.body)) {
    return { label: 'Password authentication page', evidence: 'Route returns an HTML form containing a password input.' };
  }
  if (/<(?:title|h1)\b[^>]*>[^<]*(?:Admin(?:istrator)?|Dashboard|phpMyAdmin|Adminer|WordPress|Tomcat|Manager|Log\s*in|Sign\s*in)/i.test(response.body)) {
    return { label: 'Administrative page title', evidence: 'Response title or heading identifies an administrative or authentication interface.' };
  }
  if (/(?:wp-login\.php|administrator\/index\.php|phpMyAdmin|Adminer\s*\d|Tomcat Manager|name=["']pwd["']|id=["']loginform["'])/i.test(response.body)) {
    return { label: 'Product-specific login marker', evidence: 'Response contains a product-specific administrative login marker.' };
  }
  return null;
}

function tokenOverlap(left: string, right: string): number {
  const leftTokens = new Set(left.split(/\s+/).filter(Boolean));
  const rightTokens = new Set(right.split(/\s+/).filter(Boolean));
  if (leftTokens.size === 0 || rightTokens.size === 0) return leftTokens.size === rightTokens.size ? 1 : 0;
  let shared = 0;
  for (const token of leftTokens) if (rightTokens.has(token)) shared += 1;
  return (2 * shared) / (leftTokens.size + rightTokens.size);
}

function sameSoft404(response: ActiveResponse, baseline: ActiveResponse | null): boolean {
  if (!baseline) return false;
  const responseRedirect = response.status >= 300 && response.status < 400;
  const baselineRedirect = baseline.status >= 300 && baseline.status < 400;
  if (responseRedirect || baselineRedirect) {
    const location = response.headers.location ? canonicalUrl(response.headers.location, response.url) : null;
    const baselineLocation = baseline.headers.location ? canonicalUrl(baseline.headers.location, baseline.url) : null;
    return responseRedirect && baselineRedirect && location !== null && location === baselineLocation;
  }
  const body = normalizeBody(response.body);
  const baselineBody = normalizeBody(baseline.body);
  if (body === baselineBody) return true;
  const baselineMissing = baseline.status === 404 || /(?:404|not\s+found|does\s+not\s+exist|unknown\s+(?:route|path))/i.test(baseline.body);
  return baselineMissing && body.length > 0 && baselineBody.length > 0
    && normalizedSimilarity(body, baselineBody)
    && tokenOverlap(body, baselineBody) >= 0.92;
}

function adminCandidates(context: ActiveProbeContext): string[] {
  const target = new URL(context.options.targetUrl);
  const discovered = context.discovery.urls.filter((rawUrl) => {
    const url = canonicalUrl(rawUrl, target.toString());
    return url !== null && /(?:^|\/)(?:admin(?:istrator|area)?|login|sign-?in|wp-admin|wp-login\.php|phpmyadmin|adminer\.php|dashboard|backend|manager|console)(?:\/|\.|$)/i.test(new URL(url).pathname);
  });
  const values = [
    ...discovered.map((url) => canonicalUrl(url, target.toString())).filter((url): url is string => url !== null),
    ...ADMIN_PATHS.map((path) => new URL(path, target.origin).toString()),
  ];
  const limit = context.options.intensity === 'light' ? 16 : context.options.intensity === 'normal' ? 24 : ADMIN_PATHS.length + 12;
  const inScope = new Set(uniqueInScopeUrls(context, values));
  return [...new Set(values)].filter((url) => inScope.has(url)).slice(0, limit);
}

function formKey(surface: LoginFormSurface): string {
  return `${surface.pageUrl}|${surface.action}|${surface.method}|${surface.passwordFields.join(',')}`;
}

export const loginAdminSurfaceProbe: ActiveProbe = {
  name: 'login-admin-surface',
  async run(context: ActiveProbeContext): Promise<ActiveFinding[]> {
    context.report('login-admin-surface');
    const findings: ActiveFinding[] = [];
    const reportedForms = new Set<string>();
    const formPages = new Set<string>();
    for (const form of discoveredForms(context)) {
      const key = formKey(form);
      if (reportedForms.has(key)) continue;
      reportedForms.add(key);
      formPages.add(form.pageUrl);
      findings.push(createFinding({
        probe: 'login-admin-surface',
        severity: 'info',
        confidence: 'high',
        title: 'Password authentication form discovered',
        description: `A ${form.method} form on ${new URL(form.pageUrl).pathname} contains ${form.passwordFields.length} password field${form.passwordFields.length === 1 ? '' : 's'} and submits to ${new URL(form.action).pathname}. No credentials were submitted.`,
        url: form.pageUrl,
        method: 'GET',
        requestEvidence: requestEvidence('GET', form.pageUrl, `observedFormMethod=${form.method} action=${form.action}`),
        responseEvidence: `Password form observed during discovery; fields=${form.passwordFields.join(',')}; formMethod=${form.method}. No authentication request was made.`,
        remediation: 'Protect authentication forms with TLS, CSRF defenses, rate limiting, secure session handling, and multifactor authentication for privileged accounts.',
        cwe: 'CWE-200',
        owasp: 'A07:2021-Identification and Authentication Failures',
      }, key));
    }

    const baselineUrl = new URL(`/__ssx_login_missing_${Math.random().toString(36).slice(2, 12) || '0'}__`, new URL(context.options.targetUrl).origin).toString();
    const baseline = await probeRequest(context, baselineUrl, {
      headers: { accept: 'text/html,application/xhtml+xml' },
      followRedirects: false,
    });
    const reportedPages = new Set<string>();
    for (const url of adminCandidates(context)) {
      const canonical = canonicalUrl(url);
      if (!canonical || formPages.has(canonical) || reportedPages.has(canonical)) continue;
      reportedPages.add(canonical);
      const response = await probeRequest(context, url, {
        headers: { accept: 'text/html,application/xhtml+xml' },
        followRedirects: false,
      });
      if (!response || response.status === 404 || response.status === 410 || response.status >= 500) continue;
      if (sameSoft404(response, baseline)) continue;
      const match = adminMatch(response);
      if (!match) continue;
      const responseUrl = canonicalUrl(response.url) ?? canonical;
      if (formPages.has(responseUrl)) continue;
      findings.push(createFinding({
        probe: 'login-admin-surface',
        severity: 'low',
        confidence: match.label === 'Protected administrative route' ? 'medium' : 'high',
        title: 'Administrative or login surface discovered',
        description: `The path ${new URL(url).pathname} exposes ${match.label.toLowerCase()}. This is an attack-surface inventory finding; no credential attempt was made.`,
        url: response.url,
        method: 'GET',
        requestEvidence: requestEvidence('GET', url, 'surfaceDiscoveryOnly=true'),
        responseEvidence: responseEvidence(response, match.evidence),
        remediation: 'Restrict unnecessary administrative interfaces, enforce strong centralized authentication and MFA, and monitor access to exposed login routes.',
        cwe: 'CWE-200',
        owasp: 'A07:2021-Identification and Authentication Failures',
      }, `admin:${new URL(url).pathname}`));
    }
    return findings;
  },
};
