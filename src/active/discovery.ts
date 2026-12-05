import type { ActiveHttpClient } from './http-client.js';
import { RequestBudgetExceededError } from './http-client.js';
import { ScopeViolationError } from './scope.js';
import type {
  ActiveDiscovery,
  ActiveForm,
  ActiveFormInput,
  ActiveResponse,
  ResolvedActiveScanOptions,
} from './types.js';

const ATTRIBUTE_PATTERN = /\b(href|src)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/gi;
const INPUT_PATTERN = /<input\b[^>]*>/gi;

function attribute(tag: string, name: string): string | null {
  const match = new RegExp(`\\b${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>]+))`, 'i').exec(tag);
  return match?.[1] ?? match?.[2] ?? match?.[3] ?? null;
}

function decodeHtml(value: string): string {
  const named: Record<string, string> = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", '#39': "'" };
  return value.replace(/&(#x[0-9a-f]+|#\d+|[a-z0-9]+);/gi, (entity, code: string) => {
    if (code.startsWith('#x') || code.startsWith('#X')) {
      return String.fromCodePoint(Number.parseInt(code.slice(2), 16));
    }
    if (code.startsWith('#')) return String.fromCodePoint(Number.parseInt(code.slice(1), 10));
    return named[code.toLowerCase()] ?? entity;
  });
}

function inScopeUrl(client: ActiveHttpClient, raw: string | null, base: string): string | null {
  if (!raw || raw.startsWith('#') || /^(?:data|javascript|mailto|tel):/i.test(raw)) return null;
  try {
    const url = new URL(decodeHtml(raw), base);
    url.hash = '';
    return client.scope.isInScope(url.toString()) ? url.toString() : null;
  } catch {
    return null;
  }
}

function parseForms(pageUrl: string, body: string, client: ActiveHttpClient): ActiveForm[] {
  const forms: ActiveForm[] = [];
  for (const match of body.matchAll(/<form\b([^>]*)>([\s\S]*?)<\/form\s*>/gi)) {
    const opening = `<form ${match[1] ?? ''}>`;
    const method = (attribute(opening, 'method') ?? 'GET').toUpperCase() === 'POST' ? 'POST' : 'GET';
    const action = inScopeUrl(client, attribute(opening, 'action') ?? pageUrl, pageUrl);
    if (!action) continue;
    const inputs: ActiveFormInput[] = [];
    for (const inputMatch of (match[2] ?? '').matchAll(INPUT_PATTERN)) {
      const tag = inputMatch[0];
      const name = attribute(tag, 'name');
      if (!name) continue;
      inputs.push({
        name: decodeHtml(name),
        type: (attribute(tag, 'type') ?? 'text').toLowerCase(),
        value: decodeHtml(attribute(tag, 'value') ?? ''),
      });
    }
    forms.push({ pageUrl, action, method, inputs });
  }
  return forms;
}

function directoryFor(rawUrl: string): string | null {
  try {
    const url = new URL(rawUrl);
    url.search = '';
    url.hash = '';
    if (!url.pathname.endsWith('/')) {
      const index = url.pathname.lastIndexOf('/');
      url.pathname = index <= 0 ? '/' : url.pathname.slice(0, index + 1);
    }
    return url.toString();
  } catch {
    return null;
  }
}

async function fetchOptional(client: ActiveHttpClient, url: string): Promise<ActiveResponse | null> {
  try {
    return await client.request(url);
  } catch (error) {
    if (error instanceof RequestBudgetExceededError) throw error;
    if (error instanceof Error && error.name === 'AbortError') throw error;
    if (error instanceof ScopeViolationError) return null;
    return null;
  }
}

export async function discoverActiveSurface(
  client: ActiveHttpClient,
  options: ResolvedActiveScanOptions,
  report: () => void,
): Promise<ActiveDiscovery> {
  const discovery: ActiveDiscovery = { responses: [], urls: [], forms: [], scripts: [], directories: [] };
  const fetched = new Set<string>();
  const urlSet = new Set<string>();
  const scriptSet = new Set<string>();
  const directorySet = new Set<string>();
  const sitemapQueue: string[] = [];
  const auxiliaryPaths = ['/.well-known/security.txt', '/security.txt', '/robots.txt'];

  const fetchAndParse = async (url: string, parseBody = true): Promise<ActiveResponse | null> => {
    if (fetched.has(url)) return null;
    fetched.add(url);
    report();
    const response = await fetchOptional(client, url);
    if (!response) return null;
    discovery.responses.push(response);
    urlSet.add(response.url);
    const directory = directoryFor(response.url);
    if (directory) directorySet.add(directory);
    if (!parseBody || response.status >= 400) return response;

    for (const match of response.body.matchAll(ATTRIBUTE_PATTERN)) {
      const raw = match[2] ?? match[3] ?? match[4] ?? '';
      const linked = inScopeUrl(client, raw, response.url);
      if (!linked) continue;
      const tagStart = Math.max(0, match.index - 100);
      const surroundingTag = response.body.slice(tagStart, match.index + match[0].length + 1);
      if (/^src\s*=/i.test(match[0]) && /<script\b[^>]*$/i.test(surroundingTag)) {
        if (scriptSet.size < 12) scriptSet.add(linked);
      } else if (urlSet.size < 60) urlSet.add(linked);
      const linkedDirectory = directoryFor(linked);
      if (linkedDirectory) directorySet.add(linkedDirectory);
    }
    discovery.forms.push(...parseForms(response.url, response.body, client));
    return response;
  };

  const seed = await fetchAndParse(options.targetUrl);
  const origin = new URL(options.targetUrl).origin;
  for (const path of auxiliaryPaths) {
    const response = await fetchAndParse(`${origin}${path}`, false);
    if (!response || response.status >= 400) continue;
    if (path === '/robots.txt') {
      for (const line of response.body.split(/\r?\n/)) {
        const match = /^(Allow|Disallow|Sitemap)\s*:\s*(\S+)/i.exec(line.trim());
        if (!match) continue;
        const directive = match[1]?.toLowerCase();
        const value = match[2];
        if (!value) continue;
        if (directive === 'sitemap') {
          const sitemap = inScopeUrl(client, value, response.url);
          if (sitemap && sitemapQueue.length < 3) sitemapQueue.push(sitemap);
        } else if (value !== '/' && urlSet.size < 60) {
          const pathUrl = inScopeUrl(client, value, origin);
          if (pathUrl) urlSet.add(pathUrl);
        }
      }
    } else {
      for (const line of response.body.split(/\r?\n/)) {
        const match = /^(?:Canonical|Policy|Acknowledgments?)\s*:\s*(\S+)/i.exec(line.trim());
        const linked = match ? inScopeUrl(client, match[1] ?? '', response.url) : null;
        if (linked && urlSet.size < 60) urlSet.add(linked);
      }
    }
  }

  for (let index = 0; index < sitemapQueue.length && index < 3; index += 1) {
    const sitemapUrl = sitemapQueue[index];
    if (!sitemapUrl) continue;
    const response = await fetchAndParse(sitemapUrl, false);
    if (!response || response.status >= 400) continue;
    for (const match of response.body.matchAll(/<loc>\s*([^<]+?)\s*<\/loc>/gi)) {
      const linked = inScopeUrl(client, match[1] ?? '', response.url);
      if (linked && urlSet.size < 60) urlSet.add(linked);
    }
  }

  // JavaScript responses feed source-map and token analysis without executing code.
  for (const script of [...scriptSet].slice(0, 8)) await fetchAndParse(script, false);

  // Include default GET form targets as parameter seeds; POST forms remain unpolluted.
  for (const form of discovery.forms) {
    if (form.method !== 'GET') continue;
    const target = new URL(form.action);
    for (const input of form.inputs) {
      if (input.name && input.type !== 'password') target.searchParams.set(input.name, input.value || '1');
    }
    urlSet.add(target.toString());
  }

  if (seed) urlSet.add(seed.url);
  discovery.urls = [...urlSet].sort();
  discovery.forms.sort((a, b) => `${a.action}${a.pageUrl}`.localeCompare(`${b.action}${b.pageUrl}`));
  discovery.scripts = [...scriptSet].sort();
  discovery.directories = [...directorySet].sort();
  return discovery;
}
