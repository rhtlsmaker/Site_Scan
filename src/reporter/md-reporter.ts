import type {
  PageChange,
  PageRecord,
  ScanDiff,
  ScanResult,
  SecurityFinding,
  Severity,
} from '../types/index.js';
import { escapeMarkdownText } from './escape.js';
import { gradeFindings } from './grade.js';

const SEVERITY_ORDER: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];

function cell(value: unknown): string {
  return escapeMarkdownText(value === undefined || value === '' ? '-' : value);
}

function table(headers: string[], rows: string[][]): string[] {
  return [
    `| ${headers.join(' | ')} |`,
    `| ${headers.map(() => '---').join(' | ')} |`,
    ...rows.map((row) => `| ${row.join(' | ')} |`),
  ];
}

function statusLabel(page: PageRecord): string {
  if (page.error !== undefined) {
    return page.statusCode > 0 ? `${page.statusCode} ${page.errorCode ?? 'error'}` : (page.errorCode ?? 'error');
  }
  if (page.redirectChain.length > 0) {
    return `${page.statusCode} (redirected)`;
  }
  return String(page.statusCode);
}

function sortBySeverity(findings: SecurityFinding[]): SecurityFinding[] {
  return findings
    .map((finding, index) => ({ finding, index, rank: SEVERITY_ORDER.indexOf(finding.severity) }))
    .sort((a, b) => (a.rank === b.rank ? a.index - b.index : a.rank - b.rank))
    .map((entry) => entry.finding);
}

/** Renders the full scan result as a standalone Markdown report. */
export function renderMarkdownReport(result: ScanResult): string {
  const { session, summary, pages, findings, brokenLinks, endpoints, technologies } = result;
  const lines: string[] = [];

  lines.push('# Site Scan Report', '');
  lines.push(`- **Scan ID:** ${escapeMarkdownText(session.scanId)}`);
  lines.push(`- **Target:** ${escapeMarkdownText(session.targetUrl)}`);
  lines.push(`- **Status:** ${escapeMarkdownText(session.status)}`);
  lines.push(`- **Started:** ${escapeMarkdownText(session.startedAt)}`);
  if (session.finishedAt !== undefined) {
    lines.push(`- **Finished:** ${escapeMarkdownText(session.finishedAt)}`);
  }
  lines.push('');

  lines.push('## Summary', '');
  lines.push(
    ...table(
      ['Metric', 'Value'],
      [
        ['Total pages', cell(summary.totalPages)],
        ['OK pages', cell(summary.okPages)],
        ['Error pages', cell(summary.errorPages)],
        ['Broken links', cell(summary.brokenLinksCount)],
        ['Redirected pages', cell(summary.redirectPagesCount)],
        ['Average response time (ms)', cell(summary.avgDurationMs)],
        ['JS endpoints', cell(summary.uniqueEndpointsCount)],
        ['Security grade', cell(gradeFindings(findings))],
        ['Technologies', cell(technologies.map((technology) => technology.name).join(', '))],
      ],
    ),
    '',
  );

  lines.push('### Findings by Severity', '');
  lines.push(
    ...table(
      ['Severity', 'Count'],
      SEVERITY_ORDER.map((severity) => [severity, cell(summary.findingsBySeverity[severity])]),
    ),
    '',
  );

  lines.push(`## Findings (${findings.length})`, '');
  if (findings.length === 0) {
    lines.push('No findings.', '');
  } else {
    const categories = [...new Set(findings.map((finding) => finding.category))].sort();
    for (const category of categories) {
      const categorized = findings.filter((finding) => finding.category === category);
      lines.push(`### ${escapeMarkdownText(category)} (${categorized.length})`, '');
      lines.push(
        ...table(
          ['Severity', 'Page', 'Title', 'Description'],
          sortBySeverity(categorized).map((finding) => [
            cell(finding.severity),
            cell(finding.url),
            cell(finding.title),
            cell(finding.description),
          ]),
        ),
        '',
      );
    }
  }

  lines.push(`## Broken Links (${brokenLinks.length})`, '');
  if (brokenLinks.length === 0) {
    lines.push('No broken links.', '');
  } else {
    lines.push(
      ...table(
        ['Source Page', 'Target', 'Status', 'Link Text'],
        brokenLinks.map((link) => [
          cell(link.sourceUrl),
          cell(link.targetUrl),
          cell(link.statusCode),
          cell(link.text),
        ]),
      ),
      '',
    );
  }

  lines.push(`## JS Endpoints (${endpoints.length})`, '');
  if (endpoints.length === 0) {
    lines.push('No JavaScript endpoints discovered.', '');
  } else {
    lines.push(
      ...table(
        ['Endpoint', 'Kind', 'Discovered In'],
        endpoints.map((endpoint) => [cell(endpoint.endpoint), cell(endpoint.kind), cell(endpoint.sourceUrl)]),
      ),
      '',
    );
  }

  lines.push(`## Sitemap: Discovered Pages (${pages.length})`, '');
  lines.push(
    ...table(
      ['#', 'Page', 'Depth', 'Status', 'Grade', 'Title', 'Words', 'Duration (ms)', 'Links'],
      pages.map((page, index) => [
        cell(index + 1),
        cell(page.url),
        cell(page.depth),
        cell(statusLabel(page)),
        cell(gradeFindings(page.findings)),
        cell(page.meta?.title),
        cell(page.content?.wordCount),
        cell(page.durationMs),
        cell(page.links.length),
      ]),
    ),
    '',
  );

  const redirected = pages.filter((page) => page.redirectChain.length > 0);
  lines.push(`### Redirect Chains (${redirected.length})`, '');
  if (redirected.length === 0) {
    lines.push('No redirected pages.', '');
  } else {
    for (const page of redirected) {
      const hops = page.redirectChain.map((hop) => `${hop.statusCode} ${hop.location}`).join(' -> ');
      lines.push(`- ${escapeMarkdownText(page.url)} -> ${hops} -> ${escapeMarkdownText(page.finalUrl)}`);
    }
    lines.push('');
  }

  return `${lines.join('\n')}\n`;
}

function describeChange(change: PageChange): string {
  const hash = change.status === 'removed' ? change.oldContentHash : change.newContentHash;
  return `${change.normalizedUrl} (status ${change.oldStatusCode ?? 'n/a'} -> ${change.newStatusCode ?? 'n/a'}, content ${hash ?? 'n/a'})`;
}

/** Renders a compact Markdown summary of the differences between two scans. */
export function renderDiffMarkdown(diff: ScanDiff): string {
  const lines: string[] = [];
  lines.push('# Scan Diff Report', '');
  lines.push(`- **Base scan:** ${escapeMarkdownText(diff.baseScanId)}`);
  lines.push(`- **Target scan:** ${escapeMarkdownText(diff.targetScanId)}`);
  lines.push(`- **Generated:** ${escapeMarkdownText(diff.generatedAt)}`);
  lines.push('');

  lines.push('## Summary', '');
  lines.push(
    ...table(
      ['Change', 'Count'],
      [
        ['Added pages', cell(diff.addedPages.length)],
        ['Removed pages', cell(diff.removedPages.length)],
        ['Modified pages', cell(diff.modifiedPages.length)],
        ['Unchanged pages', cell(diff.unchangedPagesCount)],
        ['New findings', cell(diff.newFindings.length)],
        ['Resolved findings', cell(diff.resolvedFindings.length)],
      ],
    ),
    '',
  );

  const section = (title: string, entries: string[]) => {
    lines.push(`## ${title} (${entries.length})`, '');
    if (entries.length === 0) {
      lines.push('None.', '');
    } else {
      lines.push(...entries.map((entry) => `- ${entry}`), '');
    }
  };
  section('Added Pages', diff.addedPages.map((change) => escapeMarkdownText(describeChange(change))));
  section('Removed Pages', diff.removedPages.map((change) => escapeMarkdownText(describeChange(change))));
  section('Modified Pages', diff.modifiedPages.map((change) => escapeMarkdownText(describeChange(change))));
  section('New Findings', diff.newFindings.map((finding) => describeFinding(finding)));
  section('Resolved Findings', diff.resolvedFindings.map((finding) => describeFinding(finding)));

  return `${lines.join('\n')}\n`;
}

function describeFinding(finding: SecurityFinding): string {
  return `${cell(finding.severity)} ${cell(finding.category)} on ${cell(finding.url)}: ${cell(finding.title)}`;
}

export const formatDiffMarkdown = renderDiffMarkdown;

export async function writeMarkdownReport(result: ScanResult, reportDir: string): Promise<string> {
  const { mkdir, writeFile } = await import('node:fs/promises');
  const { join } = await import('node:path');
  await mkdir(reportDir, { recursive: true });
  const filePath = join(reportDir, `report-${result.session.scanId}.md`);
  await writeFile(filePath, renderMarkdownReport(result), 'utf8');
  return filePath;
}
