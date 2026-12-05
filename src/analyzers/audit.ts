import * as cheerio from 'cheerio';
import type { CheerioAPI } from 'cheerio';
import type { AnyNode, Element as DomElement } from 'domhandler';
import type {
  AssetInfo,
  IPageAnalyzer,
  LinkInfo,
  PageAnalysisInput,
  PageAnalysisOutput,
  PageMeta,
  SecurityFinding,
} from '../types/index.js';
import {
  evaluateCookies,
  evaluateHeaders,
  evaluateStandardPath,
  fingerprintTechnologies,
} from './security.js';
import { createFindingId, isInternalHost, lowercaseHeaders, resolveUrl } from './util.js';

/**
 * Decide whether the response body should be parsed as HTML.
 * Non-HTML responses (robots.txt, sitemap.xml, JS, binary placeholders) skip
 * DOM extraction but still receive header/cookie/tech evaluation.
 */
export function isHtmlContent(contentType: string, body: string): boolean {
  const essence = contentType.split(';', 1)[0]?.trim().toLowerCase() ?? '';
  if (essence === 'text/html' || essence === 'application/xhtml+xml') return true;
  if (essence !== '') return false;
  // Unknown/empty content type: sniff only an explicit HTML doctype/root prefix.
  const head = body.trimStart().slice(0, 200).toLowerCase();
  return head.startsWith('<!doctype html') || head.startsWith('<html');
}

/** Extract PageMeta: title, description, canonical, lang, robots meta, h1 list, h1~h6 counts. */
export function extractMeta($: CheerioAPI, finalUrl: string, resolutionBaseUrl = finalUrl): PageMeta {
  const metaContent = (name: string): string | undefined =>
    $('meta')
      .filter((_, el) => ($(el).attr('name') ?? '').toLowerCase() === name)
      .first()
      .attr('content')
      ?.trim();

  const title = $('title').first().text().trim();
  const description = metaContent('description') ?? '';
  const robotsMeta = metaContent('robots');

  const canonicalRaw = $('link')
    .filter((_, el) => ($(el).attr('rel') ?? '').toLowerCase().split(/\s+/).includes('canonical'))
    .first()
    .attr('href')
    ?.trim();
  const canonical =
    canonicalRaw !== undefined && canonicalRaw !== ''
      ? (resolveUrl(canonicalRaw, resolutionBaseUrl) ?? canonicalRaw)
      : undefined;

  const langRaw = $('html').attr('lang')?.trim();
  const lang = langRaw !== undefined && langRaw !== '' ? langRaw : undefined;

  const h1 = $('h1')
    .map((_, el) => $(el).text().replace(/\s+/g, ' ').trim())
    .get()
    .filter((text) => text !== '');

  const headingCounts: Record<string, number> = {};
  for (let level = 1; level <= 6; level += 1) {
    headingCounts[`h${level}`] = $(`h${level}`).length;
  }

  return { title, description, canonical, lang, robotsMeta, h1, headingCounts };
}

/** Resolve the first valid HTTP(S) <base href>, falling back to the fetched page URL. */
export function getDocumentBaseUrl($: CheerioAPI, finalUrl: string): string {
  const rawBase = $('base[href]').first().attr('href')?.trim();
  if (rawBase === undefined || rawBase === '') return finalUrl;
  const resolved = resolveUrl(rawBase, finalUrl);
  if (resolved === undefined || !/^https?:\/\//i.test(resolved)) return finalUrl;
  return resolved;
}

/**
 * Extract <a href> links resolved to absolute URLs against finalUrl.
 * Filters mailto:/javascript:/tel:/data: and same-document fragment-only hrefs;
 * marks isInternal from allowedHosts (or the page's own host).
 */
export function extractLinks(
  $: CheerioAPI,
  finalUrl: string,
  allowedHosts: string[],
  resolutionBaseUrl = finalUrl,
): LinkInfo[] {
  const links: LinkInfo[] = [];
  const seen = new Set<string>();

  $('a[href]').each((_, el) => {
    const node = $(el);
    const rawHref = node.attr('href')?.trim();
    if (rawHref === undefined || rawHref === '') return;
    const lower = rawHref.toLowerCase();
    if (
      lower.startsWith('mailto:') ||
      lower.startsWith('javascript:') ||
      lower.startsWith('tel:') ||
      lower.startsWith('data:')
    ) {
      return;
    }
    const targetUrl = resolveUrl(rawHref, resolutionBaseUrl);
    if (targetUrl === undefined) return; // malformed href — skipped as invalid input
    if (rawHref.startsWith('#') && withoutFragment(targetUrl) === withoutFragment(finalUrl)) return;

    const text = node.text().replace(/\s+/g, ' ').trim();
    const key = `${targetUrl}|${text}`;
    if (seen.has(key)) return;
    seen.add(key);

    const rel = node.attr('rel');
    links.push({
      sourceUrl: finalUrl,
      targetUrl,
      text,
      rel: rel !== undefined && rel !== '' ? rel : undefined,
      isInternal: isInternalHost(new URL(targetUrl).hostname, finalUrl, allowedHosts),
    });
  });

  return links;
}

/** Extract script/stylesheet/image assets as absolute URLs with scope flags (deduplicated). */
export function extractAssets(
  $: CheerioAPI,
  finalUrl: string,
  allowedHosts: string[],
  resolutionBaseUrl = finalUrl,
): AssetInfo[] {
  const assets: AssetInfo[] = [];
  const seen = new Set<string>();

  const add = (rawHref: string | undefined, type: AssetInfo['type']): void => {
    const href = rawHref?.trim();
    if (href === undefined || href === '' || href.toLowerCase().startsWith('data:')) return;
    const url = resolveUrl(href, resolutionBaseUrl);
    if (url === undefined) return;
    const key = `${type}|${url}`;
    if (seen.has(key)) return;
    seen.add(key);
    assets.push({
      url,
      type,
      isInternal: isInternalHost(new URL(url).hostname, finalUrl, allowedHosts),
    });
  };

  $('script[src]').each((_, el) => add($(el).attr('src'), 'script'));
  $('link[href]').each((_, el) => {
    const rel = ($(el).attr('rel') ?? '').toLowerCase().split(/\s+/);
    if (rel.includes('stylesheet')) add($(el).attr('href'), 'stylesheet');
  });
  $('img[src]').each((_, el) => add($(el).attr('src'), 'image'));

  return assets;
}

/** Extract non-empty inline <script> bodies (no src attribute) for JS analysis. */
export function extractInlineScripts($: CheerioAPI): string[] {
  const scripts: string[] = [];
  $('script').each((_, el) => {
    if ($(el).attr('src') !== undefined) return;
    const body = $(el).text().trim();
    if (body !== '') scripts.push(body);
  });
  return scripts;
}

/**
 * Quality diagnostics: HTTP >= 400 -> broken-link, redirect chain -> redirect,
 * missing title/h1 on successful HTML pages -> meta findings.
 */
export function buildQualityFindings(
  input: PageAnalysisInput,
  meta: PageMeta | undefined,
): SecurityFinding[] {
  const findings: SecurityFinding[] = [];
  const url = input.finalUrl;

  if (input.statusCode >= 400) {
    findings.push({
      id: createFindingId('broken-link', url, String(input.statusCode)),
      category: 'broken-link',
      severity: input.statusCode >= 500 ? 'high' : 'medium',
      title: `HTTP ${input.statusCode} error response`,
      description: `The page responded with status ${input.statusCode}; inbound links are broken or the server failed.`,
      url,
      evidence: `statusCode=${input.statusCode}`,
    });
  }

  if (input.redirectChain.length > 0) {
    const chain = [
      ...input.redirectChain.map((hop) => {
        const location = resolveUrl(hop.location, hop.url) ?? hop.location;
        return `${safeUrlEvidence(hop.url)} [${hop.statusCode}] -> ${safeUrlEvidence(location)}`;
      }),
      safeUrlEvidence(input.finalUrl),
    ].join(' -> ');
    findings.push({
      id: createFindingId('redirect', url, chain),
      category: 'redirect',
      severity: 'info',
      title: `Redirect chain (${input.redirectChain.length} hop${input.redirectChain.length === 1 ? '' : 's'})`,
      description:
        'The request was redirected before reaching the final URL; update inbound links to the canonical target.',
      url,
      evidence: chain,
    });
  }

  if (meta !== undefined && input.statusCode < 400) {
    if (meta.title === '') {
      findings.push({
        id: createFindingId('meta', url, 'title'),
        category: 'meta',
        severity: 'low',
        title: 'Missing <title> element',
        description: 'Pages should declare a unique, descriptive <title> for SEO and accessibility.',
        url,
        evidence: 'no <title> text found',
      });
    }
    if (meta.h1.length === 0) {
      findings.push({
        id: createFindingId('meta', url, 'h1'),
        category: 'meta',
        severity: 'low',
        title: 'Missing <h1> heading',
        description: 'Pages should contain a primary <h1> heading describing the content.',
        url,
        evidence: 'no <h1> element found',
      });
    }
  }

  return findings;
}

type HtmlFindingCategory = 'html-security' | 'html-quality';

const EVENT_HANDLER_ATTRIBUTES = new Set([
  'onabort',
  'onafterprint',
  'onanimationcancel',
  'onanimationend',
  'onanimationiteration',
  'onanimationstart',
  'onauxclick',
  'onbeforeinput',
  'onbeforematch',
  'onbeforeprint',
  'onbeforetoggle',
  'onbeforeunload',
  'onbeforexrselect',
  'onblur',
  'oncancel',
  'oncanplay',
  'oncanplaythrough',
  'onchange',
  'onclick',
  'onclose',
  'oncompositionend',
  'oncompositionstart',
  'oncompositionupdate',
  'oncontentvisibilityautostatechange',
  'oncontextlost',
  'oncontextmenu',
  'oncontextrestored',
  'oncopy',
  'oncuechange',
  'oncut',
  'ondblclick',
  'ondrag',
  'ondragend',
  'ondragenter',
  'ondragleave',
  'ondragover',
  'ondragstart',
  'ondrop',
  'ondurationchange',
  'onemptied',
  'onended',
  'onerror',
  'onfocus',
  'onformdata',
  'onfullscreenchange',
  'onfullscreenerror',
  'ongotpointercapture',
  'onhashchange',
  'oninput',
  'oninvalid',
  'onkeydown',
  'onkeypress',
  'onkeyup',
  'onlanguagechange',
  'onload',
  'onloadeddata',
  'onloadedmetadata',
  'onloadstart',
  'onlostpointercapture',
  'onmessage',
  'onmessageerror',
  'onmousedown',
  'onmouseenter',
  'onmouseleave',
  'onmousemove',
  'onmouseout',
  'onmouseover',
  'onmouseup',
  'onmousewheel',
  'onoffline',
  'ononline',
  'onpagehide',
  'onpageshow',
  'onpaste',
  'onpause',
  'onplay',
  'onplaying',
  'onpointercancel',
  'onpointerdown',
  'onpointerenter',
  'onpointerleave',
  'onpointermove',
  'onpointerout',
  'onpointerover',
  'onpointerrawupdate',
  'onpointerup',
  'onpopstate',
  'onprogress',
  'onratechange',
  'onrejectionhandled',
  'onreset',
  'onresize',
  'onscroll',
  'onscrollend',
  'onsecuritypolicyviolation',
  'onseeked',
  'onseeking',
  'onselect',
  'onselectionchange',
  'onselectstart',
  'onstalled',
  'onstorage',
  'onsubmit',
  'onsuspend',
  'ontimeupdate',
  'ontoggle',
  'ontouchcancel',
  'ontouchend',
  'ontouchmove',
  'ontouchstart',
  'ontransitioncancel',
  'ontransitionend',
  'ontransitionrun',
  'ontransitionstart',
  'onunhandledrejection',
  'onunload',
  'onvolumechange',
  'onwaiting',
  'onwebkitanimationend',
  'onwebkitanimationiteration',
  'onwebkitanimationstart',
  'onwebkittransitionend',
  'onwheel',
]);

function addHtmlFinding(
  findings: SecurityFinding[],
  url: string,
  category: HtmlFindingCategory,
  key: string,
  severity: SecurityFinding['severity'],
  title: string,
  description: string,
  evidence: string,
): void {
  findings.push({
    id: createFindingId(category, url, key),
    category,
    severity,
    title,
    description,
    url,
    evidence,
  });
}

function safeUrlEvidence(rawUrl: string): string {
  try {
    const url = new URL(rawUrl);
    url.username = '';
    url.password = '';
    url.hash = '';
    for (const name of [...url.searchParams.keys()]) {
      if (/(?:token|key|secret|auth|password|signature|credential|session|jwt|bearer|code)/i.test(name)) {
        url.searchParams.set(name, '***');
      }
    }
    return url.href;
  } catch {
    return rawUrl.replace(
      /([?&][^=&#]*(?:token|key|secret|auth|password|signature|credential|session|jwt|bearer|code)[^=&#]*=)[^&#\s]*/gi,
      '$1***',
    );
  }
}

function safeMetaRefreshEvidence(content: string, baseUrl: string): string {
  const match = /url\s*=\s*(?:"([^"]*)"|'([^']*)'|([^;]*))/i.exec(content);
  if (match === null) return safeUrlEvidence(content);

  const rawTarget = (match[1] ?? match[2] ?? match[3] ?? '').trim();
  const target = resolveUrl(rawTarget, baseUrl) ?? rawTarget;
  const safeTarget = safeUrlEvidence(target);
  const start = match.index ?? 0;
  return `${content.slice(0, start)}url=${safeTarget}`;
}

function withoutFragment(rawUrl: string): string {
  try {
    const url = new URL(rawUrl);
    url.hash = '';
    return url.href;
  } catch {
    return rawUrl;
  }
}

function urlOrigin(rawUrl: string): string | undefined {
  try {
    return new URL(rawUrl).origin;
  } catch {
    return undefined;
  }
}

function isDomElement(node: AnyNode): node is DomElement {
  return node.nodeType === 1;
}

function textEntropy(value: string): number {
  if (value.length === 0) return 0;
  const counts = new Map<string, number>();
  for (const character of value) counts.set(character, (counts.get(character) ?? 0) + 1);
  let entropy = 0;
  for (const count of counts.values()) {
    const probability = count / value.length;
    entropy -= probability * Math.log2(probability);
  }
  return entropy;
}

function buildHtmlAuditFindings(
  input: PageAnalysisInput,
  $: CheerioAPI,
  meta: PageMeta,
  documentBaseUrl: string,
): SecurityFinding[] {
  const findings: SecurityFinding[] = [];
  const url = input.finalUrl;
  const pageProtocol = URL.canParse(url) ? new URL(url).protocol : '';

  if (pageProtocol === 'https:') {
    const mixedContentElements: Array<{ selector: string; attribute: string; label: string }> = [
      { selector: 'script[src]', attribute: 'src', label: 'script' },
      { selector: 'link[href]', attribute: 'href', label: 'link' },
      { selector: 'img[src]', attribute: 'src', label: 'img' },
      { selector: 'iframe[src]', attribute: 'src', label: 'iframe' },
      { selector: 'form[action]', attribute: 'action', label: 'form action' },
    ];
    for (const item of mixedContentElements) {
      $(item.selector).each((_, element) => {
        const raw = $(element).attr(item.attribute)?.trim();
        if (raw === undefined || raw === '') return;
        const resolved = resolveUrl(raw, documentBaseUrl);
        if (resolved === undefined || !resolved.toLowerCase().startsWith('http://')) return;
        const evidenceUrl = safeUrlEvidence(resolved);
        addHtmlFinding(
          findings,
          url,
          'html-security',
          `mixed-content|${item.label}|${evidenceUrl}`,
          'high',
          'Mixed content loaded from HTTP',
          'Load page resources and form actions over HTTPS to prevent downgrade and content-injection risks.',
          `${item.label}: ${evidenceUrl}`,
        );
      });
    }
  }

  $('a[target], area[target]').each((_, element) => {
    const node = $(element);
    if ((node.attr('target') ?? '').trim().toLowerCase() !== '_blank') return;
    const rel = (node.attr('rel') ?? '').toLowerCase().split(/\s+/);
    if (rel.includes('noopener') || rel.includes('noreferrer')) return;
    const href = node.attr('href')?.trim() ?? '';
    addHtmlFinding(
      findings,
      url,
      'html-security',
      `target-blank|${safeUrlEvidence(resolveUrl(href, documentBaseUrl) ?? href)}`,
      'medium',
      'target="_blank" link is missing rel="noopener" or rel="noreferrer"',
      'Add noopener or noreferrer to prevent the opened page from controlling the originating window.',
      href === '' ? 'target="_blank" has no rel protection' : `href: ${safeUrlEvidence(resolveUrl(href, documentBaseUrl) ?? href)}`,
    );
  });

  $('form').each((_, element) => {
    const form = $(element);
    const passwordFields = form.find('input').filter(
      (_, input) => ($(input).attr('type') ?? '').trim().toLowerCase() === 'password',
    );
    if (passwordFields.length === 0) return;

    const rawAction = form.attr('action')?.trim() ?? '';
    const actionUrl = resolveUrl(rawAction === '' ? url : rawAction, documentBaseUrl);
    if (actionUrl !== undefined && actionUrl.toLowerCase().startsWith('http://')) {
      addHtmlFinding(
        findings,
        url,
        'html-security',
        `password-form-http|${safeUrlEvidence(actionUrl)}`,
        'high',
        'Password form submits over HTTP',
        'Submit password credentials only to an HTTPS endpoint.',
        `Password form action: ${safeUrlEvidence(actionUrl)}`,
      );
    }

    const formAutocomplete = (form.attr('autocomplete') ?? '').trim().toLowerCase();
    const invalidAutocomplete = passwordFields
      .map((_, input) => {
        const fieldAutocomplete = $(input).attr('autocomplete');
        return (fieldAutocomplete ?? formAutocomplete).trim().toLowerCase();
      })
      .get()
      .some((value) => !['off', 'new-password', 'current-password'].includes(value));
    if (invalidAutocomplete) {
      addHtmlFinding(
        findings,
        url,
        'html-security',
        `password-form-autocomplete|${rawAction}|${form.attr('method') ?? 'get'}`,
        'low',
        'Password form does not restrict autocomplete',
        'Set autocomplete="off" or autocomplete="new-password" on the form or password field where appropriate.',
        'Password form autocomplete is not off or new-password',
      );
    }

    const method = (form.attr('method') ?? 'get').trim().toLowerCase();
    if (method === 'get') {
      addHtmlFinding(
        findings,
        url,
        'html-security',
        `password-form-get|${safeUrlEvidence(actionUrl ?? rawAction)}`,
        'high',
        'GET form contains a password field',
        'Use POST for password submissions so credentials are not placed in the URL.',
        `Password form method=GET; action=${safeUrlEvidence(actionUrl ?? rawAction)}`,
      );
    }
  });

  const pageOrigin = urlOrigin(url);
  const checkedSRI = new Set<string>();
  const checkSriNode = (
    node: { attr: (name: string) => string | undefined },
    attribute: 'src' | 'href',
    label: 'script' | 'link',
  ): void => {
    const raw = node.attr(attribute)?.trim();
    if (raw === undefined || raw === '') return;
    const resolved = resolveUrl(raw, documentBaseUrl);
    if (resolved === undefined || pageOrigin === undefined || urlOrigin(resolved) === pageOrigin) return;
    if ((node.attr('integrity') ?? '').trim() !== '') return;
    const evidenceUrl = safeUrlEvidence(resolved);
    if (checkedSRI.has(evidenceUrl)) return;
    checkedSRI.add(evidenceUrl);
    addHtmlFinding(
      findings,
      url,
      'html-security',
      `missing-sri|${label}|${evidenceUrl}`,
      'medium',
      'Cross-origin script or stylesheet is missing SRI',
      'Add a valid integrity attribute to cross-origin scripts and stylesheets where the asset supports Subresource Integrity.',
      `${label}: ${evidenceUrl}`,
    );
  };
  $('script[src]').each((_, element) => checkSriNode($(element), 'src', 'script'));
  $('link[href]').each((_, element) => {
    const node = $(element);
    const rel = (node.attr('rel') ?? '').toLowerCase().split(/\s+/);
    if (rel.some((value) => value === 'stylesheet' || value === 'preload' || value === 'modulepreload')) {
      checkSriNode(node, 'href', 'link');
    }
  });

  $('iframe').each((_, element) => {
    const node = $(element);
    if (node.attr('sandbox') !== undefined) return;
    const src = node.attr('src')?.trim() ?? '';
    addHtmlFinding(
      findings,
      url,
      'html-security',
      `iframe-without-sandbox|${safeUrlEvidence(resolveUrl(src, documentBaseUrl) ?? src)}`,
      'medium',
      'Iframe is missing sandbox',
      'Use a restrictive sandbox attribute and grant only the iframe capabilities that are required.',
      src === '' ? 'iframe has no sandbox attribute' : `iframe: ${safeUrlEvidence(resolveUrl(src, documentBaseUrl) ?? src)}`,
    );
  });

  const rawBase = $('base[href]').first().attr('href')?.trim();
  if (rawBase !== undefined && rawBase !== '') {
    const resolvedBase = resolveUrl(rawBase, url);
    if (resolvedBase !== undefined && pageOrigin !== undefined && urlOrigin(resolvedBase) !== pageOrigin) {
      const evidenceUrl = safeUrlEvidence(resolvedBase);
      addHtmlFinding(
        findings,
        url,
        'html-security',
        `external-base|${evidenceUrl}`,
        'medium',
        'Document base URL points off-origin',
        'Keep the document base on the page origin unless cross-origin resolution of relative links is intentional.',
        `base href: ${evidenceUrl}`,
      );
    }
  }

  $('meta[http-equiv]').each((_, element) => {
    const node = $(element);
    if ((node.attr('http-equiv') ?? '').trim().toLowerCase() !== 'refresh') return;
    const content = node.attr('content')?.trim() ?? '';
    const safeContent = safeMetaRefreshEvidence(content, documentBaseUrl).slice(0, 160);
    addHtmlFinding(
      findings,
      url,
      'html-security',
      `meta-refresh|${safeContent.toLowerCase()}`,
      'medium',
      'Meta refresh can redirect visitors',
      'Use an HTTP redirect or a user-controlled link instead of an automatic meta refresh.',
      content === '' ? 'http-equiv="refresh" is present' : `refresh content: ${safeContent}`,
    );
  });

  const eventAttributes = new Set<string>();
  $('*').each((_, node) => {
    if (!isDomElement(node)) return;
    for (const attribute of Object.keys(node.attribs)) {
      const normalized = attribute.toLowerCase();
      if (EVENT_HANDLER_ATTRIBUTES.has(normalized)) {
        eventAttributes.add(normalized);
      }
    }
  });
  if (eventAttributes.size > 0) {
    const names = [...eventAttributes].sort();
    addHtmlFinding(
      findings,
      url,
      'html-security',
      `inline-event-handlers|${names.join('|')}`,
      'medium',
      'Inline event handlers are present',
      'Move event behavior into reviewed scripts and apply an appropriate Content Security Policy.',
      `Event handler attributes: ${names.join(', ')}`,
    );
  }

  for (const attribute of ['href', 'src', 'action', 'formaction']) {
    $(`[${attribute}]`).each((_, element) => {
      const value = $(element).attr(attribute)?.trim() ?? '';
      if (!/^javascript\s*:/i.test(value)) return;
      addHtmlFinding(
        findings,
        url,
        'html-security',
        `javascript-url|${attribute}|${value.slice(0, 80).toLowerCase()}`,
        'high',
        'javascript: URL is present',
        'Replace javascript: URLs with safe links or event handlers.',
        `${attribute} uses the javascript: scheme`,
      );
    });
  }

  let commentIndex = 0;
  for (const match of input.body.matchAll(/<!--([\s\S]*?)-->/g)) {
    commentIndex += 1;
    const comment = match[1] ?? '';
    const markers = [...new Set(
      [...comment.matchAll(/\b(credentials?|password|passwd|secret|api[_-]?key|token|todo|fixme)\b/gi)]
        .map((marker) => marker[1]?.toLowerCase())
        .filter((marker): marker is string => marker !== undefined),
    )].sort();
    if (markers.length === 0) continue;
    addHtmlFinding(
      findings,
      url,
      'html-security',
      `comment-marker|${commentIndex}|${markers.join('|')}`,
      'low',
      'HTML comment contains a credential or TODO marker',
      'Remove credential-related notes and completed TODO markers from production HTML.',
      `Comment marker(s): ${markers.join(', ')}`,
    );
  }

  $('input').filter((_, element) => ($(element).attr('type') ?? '').trim().toLowerCase() === 'hidden').each((_, element) => {
    const node = $(element);
    const name = node.attr('name')?.trim() ?? '';
    const value = node.attr('value') ?? '';
    if (value === '') return;
    const nameLooksSensitive = /(?:token|secret|api[_-]?key|auth|csrf|nonce|password)/i.test(name) && value.length >= 8;
    const valueLooksSensitive = value.length >= 24 && textEntropy(value) >= 3.3;
    if (!nameLooksSensitive && !valueLooksSensitive) return;
    const entropy = Math.round(textEntropy(value) * 1000);
    addHtmlFinding(
      findings,
      url,
      'html-security',
      `hidden-token|${name}|${value.length}|${entropy}`,
      'low',
      'Hidden input contains a token-like value',
      'Avoid embedding reusable credentials or long-lived secrets in HTML; use short-lived, scoped tokens where required.',
      `${name || 'hidden input'}=***`,
    );
  });

  const sourceMapRefs = new Set<string>();
  const sourceMapPattern = /(?:\/\/[#@]\s*sourceMappingURL\s*=\s*|\/\*[#@]\s*sourceMappingURL\s*=\s*)([^\s*]+)/gi;
  for (const match of input.body.matchAll(sourceMapPattern)) {
    const reference = match[1]?.trim();
    if (reference) sourceMapRefs.add(reference);
  }
  for (const reference of [...sourceMapRefs].sort()) {
    const evidence = /^data:/i.test(reference)
      ? 'data: inline source map'
      : safeUrlEvidence(resolveUrl(reference, documentBaseUrl) ?? reference).slice(0, 200);
    addHtmlFinding(
      findings,
      url,
      'html-quality',
      `source-map|${evidence}`,
      'low',
      'Source map reference is present',
      'Review whether source maps should be publicly available in the production deployment.',
      `sourceMappingURL: ${evidence}`,
    );
  }

  let jsonLdIndex = 0;
  $('script[type]').each((_, element) => {
    const node = $(element);
    if ((node.attr('type') ?? '').split(';')[0]?.trim().toLowerCase() !== 'application/ld+json') return;
    jsonLdIndex += 1;
    try {
      JSON.parse(node.text());
    } catch {
      addHtmlFinding(
        findings,
        url,
        'html-quality',
        `invalid-json-ld|${jsonLdIndex}`,
        'low',
        'JSON-LD block is invalid',
        'Correct the JSON syntax in the application/ld+json structured-data block.',
        `application/ld+json block ${jsonLdIndex} is not valid JSON`,
      );
    }
  });

  if (meta.description.trim() === '') {
    addHtmlFinding(
      findings,
      url,
      'html-quality',
      'missing-meta-description',
      'low',
      'Missing meta description',
      'Add a concise page-specific meta description for search previews.',
      'No non-empty meta name="description" was found',
    );
  }
  if (meta.lang === undefined) {
    addHtmlFinding(
      findings,
      url,
      'html-quality',
      'missing-html-lang',
      'low',
      'HTML language is missing',
      'Set a valid lang attribute on the html element for assistive technology and language detection.',
      'html[lang] is missing or empty',
    );
  }
  const metaNames = new Set<string>();
  const metaProperties = new Set<string>();
  $('meta').each((_, element) => {
    const node = $(element);
    const name = (node.attr('name') ?? '').trim().toLowerCase();
    const property = (node.attr('property') ?? '').trim().toLowerCase();
    const content = node.attr('content')?.trim() ?? '';
    if (content === '') return;
    if (name !== '') metaNames.add(name);
    if (property !== '') metaProperties.add(property);
  });
  if (!metaNames.has('viewport')) {
    addHtmlFinding(
      findings,
      url,
      'html-quality',
      'missing-meta-viewport',
      'low',
      'Missing viewport metadata',
      'Add a viewport meta element so the page is laid out correctly on mobile devices.',
      'No non-empty meta name="viewport" was found',
    );
  }
  if (meta.headingCounts.h1 !== undefined && meta.headingCounts.h1 > 1) {
    addHtmlFinding(
      findings,
      url,
      'html-quality',
      'multiple-h1',
      'low',
      'Page has multiple H1 headings',
      'Use a single primary H1 heading and structure secondary sections with lower-level headings.',
      `Found ${meta.headingCounts.h1} H1 headings`,
    );
  }
  if (meta.canonical !== undefined && pageOrigin !== undefined && urlOrigin(meta.canonical) !== pageOrigin) {
    addHtmlFinding(
      findings,
      url,
      'html-quality',
      `off-origin-canonical|${safeUrlEvidence(meta.canonical)}`,
      'low',
      'Canonical URL points off-origin',
      'Review cross-origin canonical URLs to ensure search engines should consolidate this page elsewhere.',
      `canonical: ${safeUrlEvidence(meta.canonical)}`,
    );
  }

  const missingOpenGraph = ['og:title', 'og:description', 'og:image'].filter(
    (property) => !metaProperties.has(property),
  );
  if (missingOpenGraph.length > 0) {
    addHtmlFinding(
      findings,
      url,
      'html-quality',
      `missing-open-graph|${missingOpenGraph.join('|')}`,
      'low',
      'Open Graph metadata is incomplete',
      'Provide Open Graph title, description, and image metadata for consistent link previews.',
      `Missing: ${missingOpenGraph.join(', ')}`,
    );
  }
  if (!metaNames.has('twitter:card')) {
    addHtmlFinding(
      findings,
      url,
      'html-quality',
      'missing-twitter-card',
      'low',
      'Twitter card metadata is missing',
      "Add a twitter:card value or confirm that Open Graph fallback is sufficient for the site's sharing requirements.",
      'No non-empty meta name="twitter:card" was found',
    );
  }

  return findings;
}

/**
 * Composite page analyzer: HTML quality audit (meta/links/assets/inline scripts)
 * plus passive security recon (headers, CORS, cookies, standard paths, tech stack).
 * Pure and synchronous — implements IPageAnalyzer exactly.
 */
export class PageAnalyzer implements IPageAnalyzer {
  analyze(input: PageAnalysisInput): PageAnalysisOutput {
    const features = input.features ?? {
      headers: true,
      cookies: true,
      html: true,
      quality: true,
      technologies: true,
    };
    const headers = lowercaseHeaders(input.headers);
    const $ = isHtmlContent(input.contentType, input.body) ? cheerio.load(input.body) : undefined;
    const documentBaseUrl = $ !== undefined ? getDocumentBaseUrl($, input.finalUrl) : input.finalUrl;

    const meta = $ !== undefined ? extractMeta($, input.finalUrl, documentBaseUrl) : undefined;
    const links =
      $ !== undefined ? extractLinks($, input.finalUrl, input.allowedHosts, documentBaseUrl) : [];
    const assets =
      $ !== undefined ? extractAssets($, input.finalUrl, input.allowedHosts, documentBaseUrl) : [];
    const inlineScripts = $ !== undefined ? extractInlineScripts($) : [];

    const headerEval = features.headers
      ? evaluateHeaders(input.finalUrl, headers)
      : { report: { present: {}, missing: [] }, findings: [] };
    const cookieEval = features.cookies
      ? evaluateCookies(input.finalUrl, input.setCookies)
      : { issues: [], findings: [] };
    const standardPath = features.quality ? evaluateStandardPath(input.finalUrl, input.statusCode) : undefined;
    const technologies = features.technologies ? fingerprintTechnologies(headers, $, input.setCookies) : [];
    const qualityFindings = features.quality ? buildQualityFindings(input, meta) : [];
    const htmlFindings =
      features.html && $ !== undefined && meta !== undefined
        ? buildHtmlAuditFindings(input, $, meta, documentBaseUrl)
        : [];

    const findings: SecurityFinding[] = [...headerEval.findings, ...cookieEval.findings];
    if (standardPath !== undefined) findings.push(standardPath);
    findings.push(...qualityFindings);
    findings.push(...htmlFindings);

    return {
      meta,
      links,
      assets,
      securityHeaders: headerEval.report,
      cookieIssues: cookieEval.issues,
      findings,
      technologies,
      inlineScripts,
    };
  }
}
