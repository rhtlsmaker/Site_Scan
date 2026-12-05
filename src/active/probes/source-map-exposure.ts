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

interface SourceDocument {
  url: string;
  body: string;
}

interface MapReference {
  mapUrl: string;
  referencedBy: string;
}

interface ValidSourceMap {
  version: number;
  sources: string[];
  embeddedSources: boolean;
}

function normalizedUrl(rawUrl: string, baseUrl?: string): string | null {
  try {
    const url = new URL(rawUrl, baseUrl);
    if (!['http:', 'https:'].includes(url.protocol)) return null;
    url.hash = '';
    return url.toString();
  } catch {
    return null;
  }
}

function isHtml(response: ActiveResponse): boolean {
  return /text\/html|application\/xhtml\+xml/i.test(response.headers['content-type'] ?? '')
    || /^\s*(?:<!doctype\s+html|<html\b)/i.test(response.body);
}

function isJavaScript(response: ActiveResponse): boolean {
  return /(?:javascript|ecmascript)/i.test(response.headers['content-type'] ?? '')
    || /\.(?:m?js|cjs)(?:$|\?)/i.test(response.url);
}

function mappingReferences(document: SourceDocument, context: ActiveProbeContext): MapReference[] {
  const references: MapReference[] = [];
  const expression = /(?:\/\/[#@]|\/\*[#@]|<!--[#@])\s*sourceMappingURL\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s*]+))/gi;
  for (const match of document.body.matchAll(expression)) {
    const raw = (match[1] ?? match[2] ?? match[3] ?? '')
      .replace(/(?:-->|\/\*)$/g, '')
      .replace(/<\/script>.*$/i, '')
      .trim();
    if (!raw || /^data:/i.test(raw)) continue;
    const mapUrl = normalizedUrl(raw, document.url);
    if (!mapUrl || !context.client.scope.isInScope(mapUrl)) continue;
    references.push({ mapUrl, referencedBy: document.url });
  }
  return references;
}

function htmlScriptSources(document: SourceDocument): string[] {
  if (!/^\s*(?:<!doctype\s+html|<html\b)|<script\b/i.test(document.body)) return [];
  const sources: string[] = [];
  const scripts = /<script\b[^>]*>/gi;
  for (const script of document.body.matchAll(scripts)) {
    const src = /\bsrc\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s>]+))/i.exec(script[0]);
    const value = src?.[1] ?? src?.[2] ?? src?.[3];
    if (!value || /^(?:data|javascript):/i.test(value)) continue;
    const url = normalizedUrl(value, document.url);
    if (url) sources.push(url);
  }
  return sources;
}

function validateSourceMap(body: string): ValidSourceMap | null {
  let parsed: unknown;
  try {
    parsed = JSON.parse(body) as unknown;
  } catch {
    return null;
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) return null;
  const map = parsed as Record<string, unknown>;
  const version = typeof map.version === 'number' ? map.version : typeof map.version === 'string' ? Number(map.version) : Number.NaN;
  if (version !== 3 || !Array.isArray(map.sources)) return null;
  const sources = map.sources.filter((source): source is string => typeof source === 'string' && source.length > 0);
  if (sources.length === 0 || sources.length !== map.sources.length) return null;
  const embeddedSources = Array.isArray(map.sourcesContent)
    && map.sourcesContent.some((source) => typeof source === 'string' && source.length > 0);
  return { version, sources, embeddedSources };
}

function sourceNameEvidence(sources: string[]): string {
  const sample = sources.slice(0, 3).map((source) => source.replace(/[\r\n]/g, '').slice(0, 100));
  return `${sources.length} source${sources.length === 1 ? '' : 's'} (${sample.join(', ')}${sources.length > 3 ? ', …' : ''})`;
}

export const sourceMapExposureProbe: ActiveProbe = {
  name: 'source-map-exposure',
  async run(context: ActiveProbeContext): Promise<ActiveFinding[]> {
    context.report('source-map-exposure');
    const documents = new Map<string, SourceDocument>();
    const responses = [...context.discovery.responses].sort((left, right) => left.url.localeCompare(right.url));
    for (const response of responses) {
      const url = normalizedUrl(response.url);
      if (url) documents.set(url, { url, body: response.body });
    }

    const hasHtml = responses.some(isHtml);
    if (!hasHtml) {
      const target = normalizedUrl(context.options.targetUrl);
      if (target && !documents.has(target)) {
        const response = await probeRequest(context, target, {
          headers: { accept: 'text/html,application/xhtml+xml' },
        });
        if (response) {
          const url = normalizedUrl(response.url) ?? target;
          documents.set(url, { url, body: response.body });
        }
      }
    }

    const scriptCandidates: string[] = [...context.discovery.scripts];
    for (const response of responses) {
      if (isJavaScript(response)) scriptCandidates.push(response.url);
    }
    for (const document of documents.values()) scriptCandidates.push(...htmlScriptSources(document));
    const resolvedScripts = scriptCandidates
      .map((script) => normalizedUrl(script, context.options.targetUrl))
      .filter((script): script is string => script !== null);
    const scripts = uniqueInScopeUrls(context, resolvedScripts);
    const scriptLimit = context.options.intensity === 'light' ? 10 : context.options.intensity === 'normal' ? 20 : 40;
    let fetchedScripts = 0;
    for (const script of scripts) {
      if (documents.has(script) || fetchedScripts >= scriptLimit) continue;
      const response = await probeRequest(context, script, {
        headers: { accept: 'text/javascript, application/javascript, application/ecmascript, text/plain;q=0.5' },
      });
      fetchedScripts += 1;
      if (!response) continue;
      const url = normalizedUrl(response.url) ?? script;
      documents.set(url, { url, body: response.body });
    }

    const references = new Map<string, MapReference>();
    for (const document of [...documents.values()].sort((left, right) => left.url.localeCompare(right.url))) {
      for (const reference of mappingReferences(document, context)) {
        const key = `${reference.mapUrl}|${reference.referencedBy}`;
        if (!references.has(key)) references.set(key, reference);
      }
    }

    const findings: ActiveFinding[] = [];
    const reportedMaps = new Set<string>();
    const mapLimit = context.options.intensity === 'light' ? 10 : context.options.intensity === 'normal' ? 20 : 40;
    let fetchedMaps = 0;
    for (const reference of [...references.values()].sort((left, right) => `${left.mapUrl}|${left.referencedBy}`.localeCompare(`${right.mapUrl}|${right.referencedBy}`))) {
      if (reportedMaps.has(reference.mapUrl)) continue;
      if (fetchedMaps >= mapLimit) break;
      const response = await probeRequest(context, reference.mapUrl, {
        headers: { accept: 'application/json, application/octet-stream;q=0.8, */*;q=0.1' },
      });
      fetchedMaps += 1;
      if (!response || response.status !== 200) continue;
      const map = validateSourceMap(response.body);
      if (!map) continue;
      const responseUrl = normalizedUrl(response.url) ?? reference.mapUrl;
      if (reportedMaps.has(responseUrl)) continue;
      reportedMaps.add(reference.mapUrl);
      reportedMaps.add(responseUrl);
      const sourceEvidence = sourceNameEvidence(map.sources);
      findings.push(createFinding({
        probe: 'source-map-exposure',
        severity: map.embeddedSources ? 'medium' : 'low',
        confidence: 'high',
        title: map.embeddedSources ? 'Source map with embedded sources exposed' : 'JavaScript source map exposed',
        description: `A source map referenced by ${reference.referencedBy} is publicly downloadable and contains ${sourceEvidence}${map.embeddedSources ? ', including embedded source content' : ''}.`,
        url: response.url,
        method: 'GET',
        requestEvidence: requestEvidence('GET', reference.mapUrl, `referencedBy=${reference.referencedBy}`),
        responseEvidence: responseEvidence(response, `Valid source map: version=${map.version}, ${sourceEvidence}, sourcesContent=${map.embeddedSources ? 'present' : 'absent'}. Source code omitted.`),
        remediation: 'Do not publish production source maps unless intentionally required; otherwise restrict access and omit sourcesContent from publicly available maps.',
        cwe: 'CWE-200',
        owasp: 'A05:2021-Security Misconfiguration',
      }, reference.mapUrl));
    }
    return findings;
  },
};
