import * as cheerio from 'cheerio';
import type { CheerioAPI } from 'cheerio';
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
  const ct = contentType.toLowerCase();
  if (ct.includes('text/html') || ct.includes('application/xhtml+xml')) return true;
  if (ct !== '') return false;
  // Unknown/empty content type: sniff only an explicit HTML doctype/root prefix.
  const head = body.trimStart().slice(0, 200).toLowerCase();
  return head.startsWith('<!doctype html') || head.startsWith('<html');
}

/** Extract PageMeta: title, description, canonical, lang, robots meta, h1 list, h1~h6 counts. */
export function extractMeta($: CheerioAPI, finalUrl: string): PageMeta {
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
      ? (resolveUrl(canonicalRaw, finalUrl) ?? canonicalRaw)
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

/**
 * Extract <a href> links resolved to absolute URLs against finalUrl.
 * Filters mailto:/javascript:/tel:/data: and fragment-only hrefs; marks
 * isInternal from allowedHosts (or the page's own host).
 */
export function extractLinks(
  $: CheerioAPI,
  finalUrl: string,
  allowedHosts: string[],
): LinkInfo[] {
  const links: LinkInfo[] = [];
  const seen = new Set<string>();

  $('a[href]').each((_, el) => {
    const node = $(el);
    const rawHref = node.attr('href')?.trim();
    if (rawHref === undefined || rawHref === '') return;
    if (rawHref.startsWith('#')) return;
    const lower = rawHref.toLowerCase();
    if (
      lower.startsWith('mailto:') ||
      lower.startsWith('javascript:') ||
      lower.startsWith('tel:') ||
      lower.startsWith('data:')
    ) {
      return;
    }
    const targetUrl = resolveUrl(rawHref, finalUrl);
    if (targetUrl === undefined) return; // malformed href — skipped as invalid input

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
): AssetInfo[] {
  const assets: AssetInfo[] = [];
  const seen = new Set<string>();

  const add = (rawHref: string | undefined, type: AssetInfo['type']): void => {
    const href = rawHref?.trim();
    if (href === undefined || href === '' || href.toLowerCase().startsWith('data:')) return;
    const url = resolveUrl(href, finalUrl);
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
      ...input.redirectChain.map((hop) => `${hop.url} [${hop.statusCode}]`),
      input.finalUrl,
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

/**
 * Composite page analyzer: HTML quality audit (meta/links/assets/inline scripts)
 * plus passive security recon (headers, CORS, cookies, standard paths, tech stack).
 * Pure and synchronous — implements IPageAnalyzer exactly.
 */
export class PageAnalyzer implements IPageAnalyzer {
  analyze(input: PageAnalysisInput): PageAnalysisOutput {
    const headers = lowercaseHeaders(input.headers);
    const $ = isHtmlContent(input.contentType, input.body) ? cheerio.load(input.body) : undefined;

    const meta = $ !== undefined ? extractMeta($, input.finalUrl) : undefined;
    const links = $ !== undefined ? extractLinks($, input.finalUrl, input.allowedHosts) : [];
    const assets = $ !== undefined ? extractAssets($, input.finalUrl, input.allowedHosts) : [];
    const inlineScripts = $ !== undefined ? extractInlineScripts($) : [];

    const headerEval = evaluateHeaders(input.finalUrl, headers);
    const cookieEval = evaluateCookies(input.finalUrl, input.setCookies);
    const standardPath = evaluateStandardPath(input.finalUrl, input.statusCode);
    const technologies = fingerprintTechnologies(headers, $);
    const qualityFindings = buildQualityFindings(input, meta);

    const findings: SecurityFinding[] = [...headerEval.findings, ...cookieEval.findings];
    if (standardPath !== undefined) findings.push(standardPath);
    findings.push(...qualityFindings);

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
