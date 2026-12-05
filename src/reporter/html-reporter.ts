import type { PageRecord, ScanResult, SecurityFinding, Severity } from '../types/index.js';
import { escapeHtml, toSafeHref } from './escape.js';
import { gradeFindings } from './grade.js';

const SEVERITY_ORDER: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];

/**
 * Static stylesheet. The report must stay a single offline file, so nothing here references
 * an external font, image, or stylesheet.
 */
const STYLE = `
:root {
  color-scheme: light dark;
  --text: #1f2328;
  --muted: #59636e;
  --border: #d1d9e0;
  --surface: #f6f8fa;
  --stripe: #fafbfc;
  --accent: #0969da;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  font-family: system-ui, -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  font-size: 15px;
  line-height: 1.5;
  color: var(--text);
  background: #ffffff;
}
header, main { padding: 20px 28px; }
header { border-bottom: 1px solid var(--border); }
h1 { margin: 0 0 6px; font-size: 1.5rem; }
h2 { margin: 28px 0 10px; font-size: 1.15rem; }
h3 { margin: 22px 0 8px; font-size: 1rem; }
.meta { margin: 4px 0; color: var(--muted); font-size: 0.9rem; }
a { color: var(--accent); word-break: break-all; }
.cards { display: flex; flex-wrap: wrap; gap: 12px; margin: 16px 0 4px; }
.card {
  min-width: 130px;
  padding: 10px 14px;
  border: 1px solid var(--border);
  border-radius: 8px;
  background: var(--surface);
}
.card .label { color: var(--muted); font-size: 0.8rem; }
.card .value { font-size: 1.35rem; font-weight: 600; }
.grade-card .value { color: var(--accent); }
table { width: 100%; border-collapse: collapse; font-size: 0.86rem; }
th, td { padding: 6px 8px; border: 1px solid var(--border); text-align: left; vertical-align: top; word-break: break-word; }
th { background: var(--surface); }
tbody tr:nth-child(even) { background: var(--stripe); }
.filters { margin: 8px 0; }
.filters button {
  margin: 0 6px 6px 0;
  padding: 4px 10px;
  border: 1px solid var(--border);
  border-radius: 999px;
  background: #ffffff;
  color: var(--text);
  cursor: pointer;
}
.filters button.active { background: var(--accent); border-color: var(--accent); color: #ffffff; }
.status { display: inline-block; padding: 1px 8px; border-radius: 999px; border: 1px solid var(--border); }
.sev-critical { color: #cf222e; font-weight: 600; }
.sev-high { color: #bc4c00; font-weight: 600; }
.sev-medium { color: #9a6700; font-weight: 600; }
.sev-low { color: #57606a; }
.sev-info { color: #57606a; }
.empty { color: var(--muted); }
@media (prefers-color-scheme: dark) {
  :root {
    --text: #f0f6fc;
    --muted: #9198a1;
    --border: #3d444d;
    --surface: #151b23;
    --stripe: #1c2128;
    --accent: #4493f8;
  }
  body { background: #0d1117; }
  .filters button { background: #0d1117; color: var(--text); }
  .filters button.active { color: #0d1117; }
}
`;

/**
 * Static client-side filter script. It embeds no scan data; it only toggles row visibility
 * based on the `data-severity` attributes rendered in the findings table.
 */
const SCRIPT = `
document.addEventListener('click', function (event) {
  var button = event.target.closest('[data-filter]');
  if (!button) {
    return;
  }
  var severity = button.getAttribute('data-filter');
  document.querySelectorAll('[data-severity]').forEach(function (row) {
    row.hidden = severity !== 'all' && row.getAttribute('data-severity') !== severity;
  });
  document.querySelectorAll('[data-filter]').forEach(function (other) {
    other.classList.toggle('active', other === button);
  });
});
`;

interface TableRow {
  attributes?: string;
  cells: string[];
}

function text(value: unknown): string {
  return escapeHtml(value);
}

function textOrDash(value: unknown): string {
  return value === undefined || value === null || value === '' ? '-' : escapeHtml(value);
}

/** Renders a clickable link for http(s) URLs; anything else becomes inert text. */
function link(url: string): string {
  const href = toSafeHref(url);
  if (href === undefined) {
    return escapeHtml(url);
  }
  return `<a href="${href}" target="_blank" rel="noopener noreferrer">${escapeHtml(url)}</a>`;
}

function renderTable(headers: string[], rows: TableRow[]): string {
  const head = `<thead><tr>${headers.map((header) => `<th scope="col">${escapeHtml(header)}</th>`).join('')}</tr></thead>`;
  const body = `<tbody>${rows
    .map((row) => `<tr${row.attributes ? ` ${row.attributes}` : ''}>${row.cells.map((cellHtml) => `<td>${cellHtml}</td>`).join('')}</tr>`)
    .join('')}</tbody>`;
  return `<table>\n${head}\n${body}\n</table>`;
}

function card(label: string, value: number): string {
  return `<div class="card"><div class="label">${escapeHtml(label)}</div><div class="value">${escapeHtml(value)}</div></div>`;
}

function gradeCard(label: string, value: string): string {
  return `<div class="card grade-card"><div class="label">${escapeHtml(label)}</div><div class="value">${escapeHtml(value)}</div></div>`;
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

/** Renders the scan result as a single self-contained offline HTML page with every dynamic string escaped. */
export function renderHtmlReport(result: ScanResult): string {
  const { session, summary, pages, findings, brokenLinks, endpoints, technologies } = result;
  const orderedFindings = sortBySeverity(findings);
  const redirected = pages.filter((page) => page.redirectChain.length > 0);
  const securityGrade = gradeFindings(findings);

  const filterButtons = [
    `<button type="button" data-filter="all" class="active">All (${escapeHtml(findings.length)})</button>`,
    ...SEVERITY_ORDER.map(
      (severity) =>
        `<button type="button" data-filter="${escapeHtml(severity)}">${escapeHtml(severity)} (${escapeHtml(
          summary.findingsBySeverity[severity],
        )})</button>`,
    ),
  ].join('\n      ');

  const categoryNames = [...new Set(orderedFindings.map((finding) => finding.category))].sort();
  const findingsGroups =
    findings.length === 0
      ? '<p class="empty">No findings.</p>'
      : categoryNames
          .map((category) => {
            const categoryFindings = orderedFindings.filter((finding) => finding.category === category);
            const table = renderTable(
              ['Severity', 'Page', 'Title', 'Description', 'Evidence'],
              categoryFindings.map((finding) => ({
                attributes: `data-severity="${escapeHtml(finding.severity)}"`,
                cells: [
                  `<span class="sev-${escapeHtml(finding.severity)}">${text(finding.severity)}</span>`,
                  link(finding.url),
                  text(finding.title),
                  text(finding.description),
                  textOrDash(finding.evidence),
                ],
              })),
            );
            return `<section class="finding-category"><h3>${escapeHtml(category)} (${categoryFindings.length})</h3>${table}</section>`;
          })
          .join('\n');

  const brokenLinksTable =
    brokenLinks.length === 0
      ? '<p class="empty">No broken links.</p>'
      : renderTable(
          ['Source Page', 'Target', 'Status', 'Link Text'],
          brokenLinks.map((broken) => ({
            cells: [link(broken.sourceUrl), link(broken.targetUrl), textOrDash(broken.statusCode), text(broken.text)],
          })),
        );

  const endpointsTable =
    endpoints.length === 0
      ? '<p class="empty">No JavaScript endpoints discovered.</p>'
      : renderTable(
          ['Endpoint', 'Kind', 'Discovered In'],
          endpoints.map((endpoint) => ({ cells: [text(endpoint.endpoint), text(endpoint.kind), link(endpoint.sourceUrl)] })),
        );

  const pagesTable = renderTable(
    ['#', 'Page', 'Depth', 'Status', 'Grade', 'Title', 'Words', 'Duration (ms)', 'Links'],
    pages.map((page, index) => ({
      cells: [
        text(index + 1),
        link(page.url),
        text(page.depth),
        text(statusLabel(page)),
        text(gradeFindings(page.findings)),
        textOrDash(page.meta?.title),
        textOrDash(page.content?.wordCount),
        text(page.durationMs),
        text(page.links.length),
      ],
    })),
  );

  const redirectList =
    redirected.length === 0
      ? '<p class="empty">No redirected pages.</p>'
      : `<ul>${redirected
          .map((page) => {
            const hops = page.redirectChain
              .map((hop) => `${text(hop.statusCode)} ${link(hop.location)}`)
              .join(' &rarr; ');
            return `<li>${link(page.url)} &rarr; ${hops} &rarr; <strong>${link(page.finalUrl)}</strong></li>`;
          })
          .join('')}</ul>`;

  const technologyList = technologies.length === 0 ? '-' : technologies.map((technology) => text(technology.name)).join(', ');
  const finished = session.finishedAt === undefined ? '' : ` &middot; Finished ${text(session.finishedAt)}`;

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
  <title>Site Scan Report &mdash; ${text(session.targetUrl)}</title>
  <style>${STYLE}</style>
</head>
<body>
  <header>
    <h1>Site Scan Report</h1>
    <p class="meta">Target: ${link(session.targetUrl)}</p>
    <p class="meta">Scan ID: ${text(session.scanId)} &middot; Status: <span class="status status-${text(
      session.status,
    )}">${text(session.status)}</span> &middot; Started ${text(session.startedAt)}${finished}</p>
    <p class="meta">Technologies: ${technologyList}</p>
    <p class="meta">This report is self-contained and loads no external resources.</p>
  </header>
  <main>
    <section class="cards" aria-label="Summary">
      ${card('Total pages', summary.totalPages)}
      ${card('OK pages', summary.okPages)}
      ${card('Error pages', summary.errorPages)}
      ${card('Broken links', summary.brokenLinksCount)}
      ${card('Findings', findings.length)}
      ${card('JS endpoints', summary.uniqueEndpointsCount)}
      ${gradeCard('Security grade', securityGrade)}
    </section>

    <h2 id="findings">Findings (${text(findings.length)})</h2>
    <div class="filters" role="group" aria-label="Filter findings by severity">
      ${filterButtons}
    </div>
    ${findingsGroups}

    <h2 id="broken-links">Broken Links (${text(brokenLinks.length)})</h2>
    ${brokenLinksTable}

    <h2 id="endpoints">JS Endpoints (${text(endpoints.length)})</h2>
    ${endpointsTable}

    <h2 id="pages">Sitemap: Discovered Pages (${text(pages.length)})</h2>
    ${pagesTable}

    <h3 id="redirects">Redirect Chains (${text(redirected.length)})</h3>
    ${redirectList}
  </main>
  <script>${SCRIPT}</script>
</body>
</html>
`;
}
