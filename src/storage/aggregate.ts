import type {
  JsEndpoint,
  LinkInfo,
  PageChange,
  PageRecord,
  ScanDiff,
  ScanResult,
  ScanSession,
  ScanSummary,
  SecurityFinding,
  Severity,
  TechFingerprint,
} from '../types/index.js';
import { toUrlMatchKey } from './url-key.js';

const SEVERITY_ORDER: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];

/** A page counts as OK when it was fetched without a transport error and answered with 2xx/3xx. */
export function isOkPage(page: PageRecord): boolean {
  return page.error === undefined && page.statusCode >= 200 && page.statusCode < 400;
}

export function countPageErrors(pages: PageRecord[]): number {
  return pages.filter((page) => !isOkPage(page)).length;
}

export interface BrokenLinkResult {
  pages: PageRecord[];
  brokenLinks: LinkInfo[];
}

/**
 * Cross-marks broken links.
 *
 * An internal link is broken when the page it points to was collected during the scan and
 * answered with a status >= 400 or carries an error (timeout, redirect loop, network error).
 * Links already flagged by the analyzer (e.g. checked external links) are kept as broken.
 * The flags are mirrored onto the returned page copies so every report stays consistent.
 */
export function markBrokenLinks(pages: PageRecord[]): BrokenLinkResult {
  const targets = new Map<string, PageRecord>();
  for (const page of pages) {
    const key = toUrlMatchKey(page.normalizedUrl) ?? toUrlMatchKey(page.url);
    if (key !== undefined && !targets.has(key)) {
      targets.set(key, page);
    }
  }

  const seen = new Set<string>();
  const brokenLinks: LinkInfo[] = [];
  const markedPages = pages.map((page) => {
    let changed = false;
    const links = page.links.map((link) => {
      const marked = markLink(link, page, targets);
      if (marked === undefined) {
        return link;
      }
      changed = true;
      const occurrence = `${page.url}\n${link.targetUrl}`;
      if (!seen.has(occurrence)) {
        seen.add(occurrence);
        brokenLinks.push(marked);
      }
      return marked;
    });
    return changed ? { ...page, links } : page;
  });
  return { pages: markedPages, brokenLinks };
}

function markLink(link: LinkInfo, page: PageRecord, targets: Map<string, PageRecord>): LinkInfo | undefined {
  let statusCode = link.statusCode;
  let broken = link.broken === true;
  if (link.isInternal) {
    const key = toUrlMatchKey(link.targetUrl, page.finalUrl || page.url);
    const target = key === undefined ? undefined : targets.get(key);
    if (target !== undefined && (target.statusCode >= 400 || target.error !== undefined)) {
      broken = true;
      if (statusCode === undefined && target.statusCode > 0) {
        statusCode = target.statusCode;
      }
    }
  }
  if (!broken) {
    return undefined;
  }
  const marked: LinkInfo = { ...link, broken: true };
  if (statusCode !== undefined) {
    marked.statusCode = statusCode;
  }
  return marked;
}

export function aggregateEndpoints(pages: PageRecord[]): JsEndpoint[] {
  const seen = new Set<string>();
  const endpoints: JsEndpoint[] = [];
  for (const page of pages) {
    for (const result of page.jsResults) {
      for (const endpoint of result.endpoints) {
        if (seen.has(endpoint.endpoint)) {
          continue;
        }
        seen.add(endpoint.endpoint);
        endpoints.push({ ...endpoint });
      }
    }
  }
  return endpoints;
}

export function aggregateTechnologies(pages: PageRecord[]): TechFingerprint[] {
  const seen = new Set<string>();
  const technologies: TechFingerprint[] = [];
  for (const page of pages) {
    for (const technology of page.technologies) {
      const name = technology.name.trim();
      const key = name.toLowerCase();
      if (key === '' || seen.has(key)) {
        continue;
      }
      seen.add(key);
      technologies.push({ ...technology, name });
    }
  }
  return technologies;
}

export function emptySeverityCounts(): Record<Severity, number> {
  return { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
}

export function buildSummary(
  session: ScanSession,
  pages: PageRecord[],
  brokenLinks: LinkInfo[],
  findings: SecurityFinding[],
  endpoints: JsEndpoint[],
  technologies: TechFingerprint[],
): ScanSummary {
  const findingsBySeverity = emptySeverityCounts();
  for (const finding of findings) {
    findingsBySeverity[finding.severity] += 1;
  }
  const okPages = pages.filter((page) => isOkPage(page)).length;
  const totalDuration = pages.reduce((sum, page) => sum + page.durationMs, 0);
  return {
    scanId: session.scanId,
    targetUrl: session.targetUrl,
    status: session.status,
    startedAt: session.startedAt,
    finishedAt: session.finishedAt,
    totalPages: pages.length,
    okPages,
    errorPages: pages.length - okPages,
    brokenLinksCount: brokenLinks.length,
    redirectPagesCount: pages.filter((page) => page.redirectChain.length > 0).length,
    avgDurationMs: pages.length === 0 ? 0 : Math.round(totalDuration / pages.length),
    findingsBySeverity,
    uniqueEndpointsCount: endpoints.length,
    technologies: technologies.map((technology) => technology.name),
  };
}

/** Orders findings from most to least severe while keeping the original order within a severity. */
export function sortBySeverity(findings: SecurityFinding[]): SecurityFinding[] {
  return findings
    .map((finding, index) => ({ finding, index, rank: SEVERITY_ORDER.indexOf(finding.severity) }))
    .sort((a, b) => (a.rank === b.rank ? a.index - b.index : a.rank - b.rank))
    .map((entry) => entry.finding);
}

export function findingSignature(finding: SecurityFinding): string {
  return `${finding.category}|${finding.severity}|${finding.url}|${finding.title}`;
}

function indexPagesByKey(pages: PageRecord[]): Map<string, PageRecord> {
  const byKey = new Map<string, PageRecord>();
  for (const page of pages) {
    const key = toUrlMatchKey(page.normalizedUrl) ?? page.normalizedUrl;
    if (!byKey.has(key)) {
      byKey.set(key, page);
    }
  }
  return byKey;
}

function isModified(before: PageRecord, after: PageRecord): boolean {
  if (before.statusCode !== after.statusCode) {
    return true;
  }
  const beforeHash = before.content?.contentHash;
  const afterHash = after.content?.contentHash;
  return beforeHash !== afterHash;
}

/** Computes the page and finding deltas between two scan results keyed by `normalizedUrl`. */
export function diffResults(base: ScanResult, target: ScanResult, generatedAt: string): ScanDiff {
  const baseByKey = indexPagesByKey(base.pages);
  const targetByKey = indexPagesByKey(target.pages);

  const addedPages: PageChange[] = [];
  const removedPages: PageChange[] = [];
  const modifiedPages: PageChange[] = [];
  let unchangedPagesCount = 0;

  for (const [key, page] of targetByKey) {
    const before = baseByKey.get(key);
    if (before === undefined) {
      addedPages.push({
        normalizedUrl: page.normalizedUrl,
        status: 'added',
        newStatusCode: page.statusCode,
        newContentHash: page.content?.contentHash,
      });
    } else if (isModified(before, page)) {
      modifiedPages.push({
        normalizedUrl: page.normalizedUrl,
        status: 'modified',
        oldStatusCode: before.statusCode,
        newStatusCode: page.statusCode,
        oldContentHash: before.content?.contentHash,
        newContentHash: page.content?.contentHash,
      });
    } else {
      unchangedPagesCount += 1;
    }
  }
  for (const [key, page] of baseByKey) {
    if (!targetByKey.has(key)) {
      removedPages.push({
        normalizedUrl: page.normalizedUrl,
        status: 'removed',
        oldStatusCode: page.statusCode,
        oldContentHash: page.content?.contentHash,
      });
    }
  }

  const baseSignatures = new Set(base.findings.map((finding) => findingSignature(finding)));
  const targetSignatures = new Set(target.findings.map((finding) => findingSignature(finding)));
  const newFindings = uniqueBySignature(target.findings.filter((finding) => !baseSignatures.has(findingSignature(finding))));
  const resolvedFindings = uniqueBySignature(base.findings.filter((finding) => !targetSignatures.has(findingSignature(finding))));

  return {
    baseScanId: base.session.scanId,
    targetScanId: target.session.scanId,
    generatedAt,
    addedPages,
    removedPages,
    modifiedPages,
    newFindings,
    resolvedFindings,
    unchangedPagesCount,
  };
}

function uniqueBySignature(findings: SecurityFinding[]): SecurityFinding[] {
  const seen = new Set<string>();
  return findings.filter((finding) => {
    const signature = findingSignature(finding);
    if (seen.has(signature)) {
      return false;
    }
    seen.add(signature);
    return true;
  });
}
