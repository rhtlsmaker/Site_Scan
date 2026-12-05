import type { PageRecord, ScanResult, SecurityFinding, Severity } from '../types/index.js';
import { escapeHtml, toSafeHref } from './escape.js';
import { gradeFindings } from './grade.js';
import { localizeFinding, severityLabel } from './finding-i18n.js';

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
.table-scroll { width: 100%; overflow-x: auto; }
th, td { padding: 7px 9px; border: 1px solid var(--border); text-align: left; vertical-align: top; word-break: break-word; }
th { background: var(--surface); white-space: nowrap; }
tbody tr:nth-child(even) { background: var(--stripe); }
details.raw-details { margin: 10px 0; padding: 10px 12px; border: 1px solid var(--border); border-radius: 8px; background: var(--surface); }
details.raw-details summary { cursor: pointer; font-weight: 600; }
details.raw-details h4 { margin: 14px 0 6px; font-size: 0.9rem; }
pre { margin: 8px 0; padding: 10px; border-radius: 7px; background: #0f172a; color: #dbeafe; font: 12px/1.5 ui-monospace, SFMono-Regular, Consolas, monospace; white-space: pre-wrap; overflow-wrap: anywhere; max-height: 28rem; overflow: auto; }
@media (max-width: 760px) { header, main { padding: 16px; } table { font-size: 0.78rem; } }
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
  return `<div class="table-scroll"><table>\n${head}\n${body}\n</table></div>`;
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
    `<button type="button" data-filter="all" class="active">전체 (${escapeHtml(findings.length)})</button>`,
    ...SEVERITY_ORDER.map(
      (severity) =>
        `<button type="button" data-filter="${escapeHtml(severity)}">${escapeHtml(severityLabel(severity))} (${escapeHtml(
          summary.findingsBySeverity[severity],
        )})</button>`,
    ),
  ].join('\n      ');

  const categoryNames = [...new Set(orderedFindings.map((finding) => localizeFinding(finding).category))].sort();
  const findingsGroups =
    findings.length === 0
      ? '<p class="empty">점검 결과가 없습니다.</p>'
      : categoryNames
          .map((category) => {
            const categoryFindings = orderedFindings.filter((finding) => localizeFinding(finding).category === category);
            const table = renderTable(
              ['심각도', '페이지', '제목', '설명', '증거'],
              categoryFindings.map((finding) => {
                const localized = localizeFinding(finding);
                return {
                  attributes: `data-severity="${escapeHtml(finding.severity)}"`,
                  cells: [
                    `<span class="sev-${escapeHtml(finding.severity)}">${text(finding.severity)}</span>`,
                    link(finding.url),
                    text(localized.title),
                    text(localized.description),
                    textOrDash(finding.evidence),
                  ],
                };
              }),
            );
            return `<section class="finding-category"><h3>${escapeHtml(category)} (${categoryFindings.length})</h3>${table}</section>`;
          })
          .join('\n');

  const scripts = pages.flatMap((page) => page.jsResults);
  const scriptTable =
    scripts.length === 0
      ? '<p class="empty">수집된 JavaScript 데이터가 없습니다.</p>'
      : renderTable(
          ['소스', '구분', '크기', 'SHA-256', '엔드포인트', '시크릿 후보', '위험 sink'],
          scripts.map((script) => ({
            cells: [
              link(script.sourceUrl),
              text(script.inline ? '인라인' : '외부'),
              textOrDash(script.sizeBytes),
              textOrDash(script.contentHash ? `${script.contentHash.slice(0, 16)}…` : undefined),
              text(script.endpoints.length),
              text(script.secretCandidates.length),
              text(script.dangerousSinks?.reduce((total, sink) => total + sink.occurrences, 0) ?? 0),
            ],
          })),
        );

  const scriptDetails = scripts.length === 0 ? '' : scripts.map((script) => {
    const endpoints = script.endpoints.slice(0, 50).map((endpoint) => `<li><code>${text(endpoint.endpoint)}</code> <span class="muted">${text(endpoint.kind)}</span></li>`).join('');
    const secrets = script.secretCandidates.map((secret) => `<li><code>${text(secret.redactedMatch)}</code> <span class="muted">${text(secret.type)}</span></li>`).join('');
    const sinks = (script.dangerousSinks ?? []).map((sink) => `<li><code>${text(sink.type)}</code> <span class="muted">${text(sink.occurrences)}회</span></li>`).join('');
    return `<details class="raw-details"><summary>${link(script.sourceUrl)} <span class="status">${text(script.inline ? '인라인' : '외부')}</span> · ${textOrDash(script.sizeBytes)} bytes</summary><h4>스크립트 원문</h4><pre>${text(script.sourceCode ?? script.preview ?? '')}${!script.sourceCode && script.previewTruncated ? '\n… (preview truncated)' : ''}</pre>${endpoints ? `<h4>엔드포인트</h4><ul>${endpoints}</ul>` : ''}${secrets ? `<h4>시크릿 후보 (마스킹)</h4><ul>${secrets}</ul>` : ''}${sinks ? `<h4>위험 sink</h4><ul>${sinks}</ul>` : ''}</details>`;
  }).join('\n');

  const rawPages = pages.filter((page) => page.bodyPreview !== undefined || page.responseHeaders !== undefined);
  const rawResponseSections = rawPages.length === 0
    ? '<p class="empty">저장된 원본 응답 데이터가 없습니다.</p>'
    : rawPages.map((page) => {
        const headers = Object.entries(page.responseHeaders ?? {});
        const headerTable = headers.length === 0
          ? '<p class="empty">저장된 헤더가 없습니다.</p>'
          : renderTable(['헤더', '값'], headers.map(([name, value]) => ({ cells: [text(name), text(value)] })));
        return `<details class="raw-details"><summary>${link(page.finalUrl || page.url)} <span class="status">${text(page.statusCode)}</span> · ${text(page.bodyBytes)} bytes${page.bodyPreviewTruncated && page.rawBody === undefined ? ' · preview truncated' : ''}</summary><h4>응답 헤더</h4>${headerTable}<h4>본문</h4><pre>${text(page.rawBody ?? page.bodyPreview ?? '')}</pre></details>`;
      }).join('\n');

  const brokenLinksTable =
    brokenLinks.length === 0
      ? '<p class="empty">깨진 링크가 없습니다.</p>'
      : renderTable(
          ['출발 페이지', '대상 URL', '상태', '링크 텍스트'],
          brokenLinks.map((broken) => ({
            cells: [link(broken.sourceUrl), link(broken.targetUrl), textOrDash(broken.statusCode), text(broken.text)],
          })),
        );

  const endpointsTable =
    endpoints.length === 0
      ? '<p class="empty">탐지된 JavaScript 엔드포인트가 없습니다.</p>'
      : renderTable(
          ['엔드포인트', '종류', '발견 위치'],
          endpoints.map((endpoint) => ({ cells: [text(endpoint.endpoint), text(endpoint.kind), link(endpoint.sourceUrl)] })),
        );

  const pagesTable = renderTable(
    ['#', '페이지', '깊이', '상태', '등급', '제목', '단어 수', '응답(ms)', '링크'],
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
      ? '<p class="empty">리다이렉트된 페이지가 없습니다.</p>'
      : `<ul>${redirected
          .map((page) => {
            const hops = page.redirectChain
              .map((hop) => `${text(hop.statusCode)} ${link(hop.location)}`)
              .join(' &rarr; ');
            return `<li>${link(page.url)} &rarr; ${hops} &rarr; <strong>${link(page.finalUrl)}</strong></li>`;
          })
          .join('')}</ul>`;

  const technologyList = technologies.length === 0 ? '-' : technologies.map((technology) => text(technology.name)).join(', ');
  const finished = session.finishedAt === undefined ? '' : ` &middot; 완료 ${text(session.finishedAt)}`;

  return `<!doctype html>
<html lang="ko">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
  <title>SiteScan 패시브 스캔 리포트 &mdash; ${text(session.targetUrl)}</title>
  <style>${STYLE}</style>
</head>
<body>
  <header>
    <h1>SiteScan 패시브 스캔 리포트</h1>
    <p class="meta">대상: ${link(session.targetUrl)}</p>
    <p class="meta">스캔 ID: ${text(session.scanId)} &middot; 상태: <span class="status status-${text(
      session.status,
    )}">${text(session.status)}</span> &middot; 시작 ${text(session.startedAt)}${finished}</p>
    <p class="meta">기술 스택: ${technologyList}</p>
    <p class="meta">이 리포트는 단일 파일이며 외부 리소스를 불러오지 않습니다.</p>
  </header>
  <main>
    <section class="cards" aria-label="요약">
      ${card('전체 페이지', summary.totalPages)}
      ${card('정상 페이지', summary.okPages)}
      ${card('오류 페이지', summary.errorPages)}
      ${card('깨진 링크', summary.brokenLinksCount)}
      ${card('점검 이슈', findings.length)}
      ${card('JS 엔드포인트', summary.uniqueEndpointsCount)}
      ${gradeCard('보안 등급', securityGrade)}
    </section>

    <h2 id="findings">보안·품질 이슈 (${text(findings.length)})</h2>
    <div class="filters" role="group" aria-label="심각도 필터">
      ${filterButtons}
    </div>
    ${findingsGroups}

    <h2 id="scripts">JavaScript 스크립트 (${text(scripts.length)})</h2>
    ${scriptTable}
    ${scriptDetails}

    <h2 id="issues-broken">깨진 링크 (${text(brokenLinks.length)})</h2>
    ${brokenLinksTable}

    <h2 id="endpoints">JS 엔드포인트 (${text(endpoints.length)})</h2>
    ${endpointsTable}

    <h2 id="pages">발견된 페이지 (${text(pages.length)})</h2>
    ${pagesTable}

    <h3 id="redirects">리다이렉트 체인 (${text(redirected.length)})</h3>
    ${redirectList}

    <h2 id="raw">원본 응답 데이터 (${text(rawPages.length)})</h2>
    ${rawResponseSections}
  </main>
  <script>${SCRIPT}</script>
</body>
</html>
`;
}
