import type { ActiveProbe, ActiveProbeContext, ActiveResponse } from '../types.js';
import {
  createFinding,
  getParameterTargets,
  probeRequest,
  requestEvidence,
  responseEvidence,
  withQueryValue,
} from '../probe.js';

const REDIRECT_URL = 'https://ssx-redirect.invalid/';
const REDIRECT_HOST = 'ssx-redirect.invalid';
const REDIRECT_PARAMETERS = [
  'redirect',
  'url',
  'next',
  'return',
  'continue',
  'dest',
  'target',
  'callback',
  'goto',
  'out',
] as const;

interface RedirectDetection {
  channel: 'Location header' | 'meta refresh';
  destination: string;
  excerpt: string;
}

function header(response: ActiveResponse, name: string): string | undefined {
  const entry = Object.entries(response.headers).find(([key]) => key.toLowerCase() === name);
  return entry?.[1];
}

function htmlAttribute(tag: string, name: string): string | null {
  const match = new RegExp(`\\b${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>]+))`, 'i').exec(tag);
  return match?.[1] ?? match?.[2] ?? match?.[3] ?? null;
}

function decodeHtmlAttribute(value: string): string {
  return value
    .replace(/&amp;/gi, '&')
    .replace(/&quot;/gi, '"')
    .replace(/&#0*39;|&apos;/gi, "'")
    .trim();
}

function isMarkerDestination(rawDestination: string, responseUrl: string): boolean {
  let destination = decodeHtmlAttribute(rawDestination);
  if (
    destination.length >= 2
    && ((destination.startsWith('"') && destination.endsWith('"'))
      || (destination.startsWith("'") && destination.endsWith("'")))
  ) {
    destination = destination.slice(1, -1).trim();
  }
  if (!destination) return false;
  try {
    return new URL(destination, responseUrl).hostname.toLowerCase() === REDIRECT_HOST;
  } catch {
    return false;
  }
}

function metaRefreshDestination(tag: string): string | null {
  if (htmlAttribute(tag, 'http-equiv')?.trim().toLowerCase() !== 'refresh') return null;
  const content = htmlAttribute(tag, 'content');
  if (!content) return null;
  const explicitUrl = /\burl\s*=\s*(.+)$/i.exec(content)?.[1];
  if (explicitUrl) return explicitUrl.trim().replace(/;$/, '').trim();
  const parts = content.split(';');
  if (parts.length >= 2 && /^\s*\d+(?:\.\d+)?\s*$/.test(parts[0] ?? '')) {
    return parts.slice(1).join(';').trim();
  }
  return null;
}

function detectRedirect(response: ActiveResponse): RedirectDetection | null {
  const location = header(response, 'location');
  if (location && isMarkerDestination(location, response.url)) {
    return {
      channel: 'Location header',
      destination: decodeHtmlAttribute(location),
      excerpt: `Location: ${location}`,
    };
  }

  for (const tag of response.body.match(/<meta\b[^>]*>/gi) ?? []) {
    const destination = metaRefreshDestination(tag);
    if (destination && isMarkerDestination(destination, response.url)) {
      return {
        channel: 'meta refresh',
        destination: decodeHtmlAttribute(destination),
        excerpt: tag,
      };
    }
  }
  return null;
}

function redirectFinding(
  requestUrl: string,
  response: ActiveResponse,
  detection: RedirectDetection,
  vector: string,
  discriminator: string,
) {
  return createFinding({
    probe: 'open-redirect',
    severity: 'medium',
    confidence: 'high',
    title: `Open redirect via ${vector}`,
    description: `The application directs the browser to the external marker ${REDIRECT_URL} through its ${detection.channel}. An attacker can supply a trusted-looking application link that redirects a victim to an arbitrary site.`,
    url: requestUrl,
    method: 'GET',
    requestEvidence: requestEvidence('GET', requestUrl, `redirect_destination=${REDIRECT_URL} followRedirects=false`),
    responseEvidence: responseEvidence(response, `${detection.channel}: ${detection.destination}\n${detection.excerpt}`),
    remediation: 'Avoid client-controlled redirect destinations. If redirects are required, use an allowlist of local paths or exact trusted destinations, reject scheme-relative and external URLs, and generate meta-refresh destinations only from validated values.',
    cwe: 'CWE-601',
    owasp: 'A01:2021-Broken Access Control',
  }, discriminator);
}

function parameterBases(context: ActiveProbeContext): string[] {
  const parameterTargets = getParameterTargets(context);
  const candidates = [
    context.options.targetUrl,
    ...parameterTargets.map((target) => target.url),
    ...context.discovery.urls,
    ...context.discovery.forms.filter((form) => form.method === 'GET').map((form) => form.action),
  ];
  const unique = new Map<string, { url: string; hasRedirectParameter: boolean }>();

  for (const candidate of candidates) {
    try {
      const url = new URL(candidate);
      if (!['http:', 'https:'].includes(url.protocol) || !context.client.scope.isInScope(url.toString())) continue;
      url.hash = '';
      const key = `${url.origin}${url.pathname}`;
      const hasRedirectParameter = REDIRECT_PARAMETERS.some((parameter) => url.searchParams.has(parameter));
      const previous = unique.get(key);
      if (!previous || (hasRedirectParameter && !previous.hasRedirectParameter)) {
        unique.set(key, { url: url.toString(), hasRedirectParameter });
      }
    } catch {
      continue;
    }
  }

  const limit = context.options.intensity === 'light' ? 3 : context.options.intensity === 'normal' ? 6 : 10;
  return [...unique.values()]
    .sort((left, right) => Number(right.hasRedirectParameter) - Number(left.hasRedirectParameter)
      || left.url.localeCompare(right.url))
    .slice(0, limit)
    .map((entry) => entry.url);
}

function pathBases(context: ActiveProbeContext, parameterTargets: string[]): string[] {
  const candidates = [
    context.options.targetUrl,
    ...context.discovery.directories,
    ...parameterTargets,
  ];
  const unique = new Map<string, string>();
  for (const candidate of candidates) {
    try {
      const url = new URL(candidate);
      if (!context.client.scope.isInScope(url.toString())) continue;
      let pathname = url.pathname.replace(/\/+$/, '');
      if (/\.[a-zA-Z0-9]{1,8}$/.test(pathname)) pathname = pathname.slice(0, pathname.lastIndexOf('/'));
      url.pathname = `${pathname}//${REDIRECT_HOST}/`;
      url.search = '';
      url.hash = '';
      const value = url.toString();
      unique.set(`${url.origin}${url.pathname}`, value);
    } catch {
      continue;
    }
  }
  const limit = context.options.intensity === 'light' ? 1 : context.options.intensity === 'normal' ? 3 : 5;
  return [...unique.values()].sort().slice(0, limit);
}

export const openRedirectProbe: ActiveProbe = {
  name: 'open-redirect',
  async run(context) {
    const findings = [];
    const bases = parameterBases(context);

    for (const base of bases) {
      const isolatedBase = new URL(base);
      // An existing earlier redirect parameter can otherwise take precedence and mask
      // the parameter under test (for example, next=1 hiding a vulnerable return value).
      for (const parameter of REDIRECT_PARAMETERS) isolatedBase.searchParams.delete(parameter);
      for (const parameter of REDIRECT_PARAMETERS) {
        const requestUrl = withQueryValue(isolatedBase.toString(), parameter, REDIRECT_URL);
        const response = await probeRequest(context, requestUrl, { followRedirects: false });
        context.report('open-redirect');
        if (!response) continue;
        const detection = detectRedirect(response);
        if (!detection) continue;
        findings.push(redirectFinding(
          requestUrl,
          response,
          detection,
          `the "${parameter}" parameter`,
          `parameter:${new URL(base).origin}${new URL(base).pathname}|${parameter}|${detection.channel}`,
        ));
      }
    }

    for (const requestUrl of pathBases(context, bases)) {
      const response = await probeRequest(context, requestUrl, { followRedirects: false });
      context.report('open-redirect');
      if (!response) continue;
      const detection = detectRedirect(response);
      if (!detection) continue;
      const path = new URL(requestUrl).pathname;
      findings.push(redirectFinding(
        requestUrl,
        response,
        detection,
        'a scheme-relative path marker',
        `path:${new URL(requestUrl).origin}${path}|${detection.channel}`,
      ));
    }

    return findings.sort((left, right) => left.id.localeCompare(right.id));
  },
};
