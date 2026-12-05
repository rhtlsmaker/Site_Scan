import type {
  ActiveFinding,
  ActiveProbe,
  ActiveProbeContext,
  ActiveResponse,
} from '../types.js';
import {
  createFinding,
  probeRequest,
  requestEvidence,
  responseEvidence,
  uniqueInScopeUrls,
} from '../probe.js';

function asDirectory(rawUrl: string, baseUrl: string, forceDirectory: boolean): string | null {
  try {
    const url = new URL(rawUrl, baseUrl);
    if (!['http:', 'https:'].includes(url.protocol)) return null;
    url.search = '';
    url.hash = '';
    if (forceDirectory && !url.pathname.endsWith('/')) url.pathname += '/';
    return url.toString();
  } catch {
    return null;
  }
}

function parentDirectories(rawUrl: string, baseUrl: string): string[] {
  const normalized = asDirectory(rawUrl, baseUrl, false);
  if (!normalized) return [];
  const url = new URL(normalized);
  const directories: string[] = [];
  let pathname = url.pathname;
  if (!pathname.endsWith('/')) pathname = pathname.slice(0, pathname.lastIndexOf('/') + 1);
  while (pathname) {
    const directory = new URL(normalized);
    directory.pathname = pathname;
    directories.push(directory.toString());
    if (pathname === '/') break;
    pathname = pathname.slice(0, -1);
    pathname = pathname.slice(0, pathname.lastIndexOf('/') + 1);
  }
  return directories;
}

function discoveredDirectories(context: ActiveProbeContext): string[] {
  const target = context.options.targetUrl;
  const values: string[] = [];
  const targetPath = new URL(target).pathname;
  if (targetPath.endsWith('/')) {
    const seed = asDirectory(target, target, false);
    if (seed) values.push(seed);
  } else {
    values.push(...parentDirectories(target, target));
  }
  for (const discovered of context.discovery.directories) {
    const directory = asDirectory(discovered, target, true);
    if (directory) values.push(directory);
  }
  const discoveredUrls = [
    ...context.discovery.urls,
    ...context.discovery.responses.map((response) => response.url),
  ];
  for (const discovered of discoveredUrls) values.push(...parentDirectories(discovered, target));
  const limit = context.options.intensity === 'light' ? 12 : context.options.intensity === 'normal' ? 24 : 48;
  return uniqueInScopeUrls(context, values).slice(0, limit);
}

function listingSignature(response: ActiveResponse): string | null {
  if (response.status !== 200) return null;
  const type = response.headers['content-type'] ?? '';
  const looksHtml = /text\/html|application\/xhtml\+xml/i.test(type) || /<(?:html|title|h1|pre|table|ul)\b/i.test(response.body);
  if (!looksHtml) return null;

  const structured = /<(?:title|h1)\b[^>]*>\s*(?:Index of\s+\/|Directory listing for\s+\/)[^<]*/i.exec(response.body);
  if (structured) return structured[0].replace(/\s+/g, ' ').trim();
  const marker = /(?:Index of\s+\/|Directory listing for\s+\/)/i.exec(response.body);
  if (marker && /(?:<a\b[^>]*href\s*=|<pre\b|<table\b|<ul\b)/i.test(response.body)) {
    return `${marker[0]} (with directory entry markup)`;
  }
  return null;
}

export const directoryListingProbe: ActiveProbe = {
  name: 'directory-listing',
  async run(context: ActiveProbeContext): Promise<ActiveFinding[]> {
    context.report('directory-listing');
    const findings: ActiveFinding[] = [];
    const reported = new Set<string>();
    for (const url of discoveredDirectories(context)) {
      const response = await probeRequest(context, url, {
        headers: { accept: 'text/html,application/xhtml+xml' },
      });
      if (!response) continue;
      const signature = listingSignature(response);
      if (!signature) continue;
      const finalUrl = new URL(response.url);
      finalUrl.hash = '';
      const key = finalUrl.toString();
      if (reported.has(key)) continue;
      reported.add(key);
      findings.push(createFinding({
        probe: 'directory-listing',
        severity: 'medium',
        confidence: 'high',
        title: 'Directory listing exposed',
        description: `The directory ${new URL(url).pathname} returns an automatically generated file index, exposing names and potentially downloadable files.`,
        url: response.url,
        method: 'GET',
        requestEvidence: requestEvidence('GET', url),
        responseEvidence: responseEvidence(response, signature),
        remediation: 'Disable automatic directory indexes and serve only explicitly intended files; remove sensitive files from listed directories.',
        cwe: 'CWE-548',
        owasp: 'A05:2021-Security Misconfiguration',
      }, new URL(url).pathname));
    }
    return findings;
  },
};
