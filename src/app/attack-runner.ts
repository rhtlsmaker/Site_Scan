import { mkdir, writeFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { runActiveScan } from '../active/engine.js';
import { escapeHtml } from '../active/evidence.js';
import type { ActiveReportArtifacts, ActiveScanOptions, ActiveScanResult } from '../active/types.js';
import { localizeActiveFinding } from '../reporter/finding-i18n.js';

export interface AttackRunOptions extends ActiveScanOptions {
  reportDir?: string;
}

export interface AttackRunResult {
  result: ActiveScanResult;
  artifacts: ActiveReportArtifacts;
}

export interface AttackRunner {
  runAttack(options: AttackRunOptions): Promise<AttackRunResult>;
}

export function renderActiveMarkdown(result: ActiveScanResult): string {
  const lines = [
    '# SiteScan active security report',
    '',
    `- **Target:** ${result.targetUrl}`,
    `- **Intensity:** ${result.intensity}`,
    `- **Status:** ${result.status}${result.budgetExhausted ? ' (request budget exhausted)' : ''}`,
    `- **Started:** ${result.startedAt}`,
    `- **Completed:** ${result.completedAt}`,
    `- **Requests:** ${result.requestsUsed}`,
    `- **Duration:** ${result.summary.durationMs} ms`,
    '',
    '## Summary',
    '',
    '| Critical | High | Medium | Low | Info | Total |',
    '| ---: | ---: | ---: | ---: | ---: | ---: |',
    `| ${result.summary.critical} | ${result.summary.high} | ${result.summary.medium} | ${result.summary.low} | ${result.summary.info} | ${result.summary.total} |`,
    '',
    '## Findings',
    '',
  ];
  if (result.findings.length === 0) lines.push('No active findings were verified.', '');
  for (const finding of result.findings) {
    lines.push(
      `### ${finding.title}`,
      '',
      `- **ID:** \`${finding.id}\``,
      `- **Severity / confidence:** ${finding.severity} / ${finding.confidence}`,
      `- **Probe:** ${finding.probe}`,
      `- **Request:** ${finding.method} ${finding.url}`,
      ...(finding.cwe ? [`- **CWE:** ${finding.cwe}`] : []),
      ...(finding.owasp ? [`- **OWASP:** ${finding.owasp}`] : []),
      '',
      finding.description,
      '',
      `**Remediation:** ${finding.remediation}`,
      '',
      '**Request evidence**',
      '',
      '```text',
      finding.requestEvidence,
      '```',
      '',
      '**Response evidence**',
      '',
      '```text',
      finding.responseEvidence,
      '```',
      '',
    );
  }
  if (result.errors.length) {
    lines.push('## Scan errors', '');
    for (const error of result.errors) lines.push(`- **${error.probe}:** ${error.message}`);
    lines.push('');
  }
  return lines.join('\n');
}

const SEVERITY_RANK: Record<ActiveScanResult['findings'][number]['severity'], number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
};

export function renderActiveHtml(result: ActiveScanResult): string {
  const ordered = [...result.findings].sort((left, right) =>
    SEVERITY_RANK[left.severity] - SEVERITY_RANK[right.severity]
    || left.title.localeCompare(right.title),
  );
  const cards = ordered.map((finding) => {
    const localized = localizeActiveFinding(finding);
    const href = /^https?:\/\//i.test(finding.url) ? escapeHtml(finding.url) : undefined;
    const search = `${localized.title} ${localized.description} ${finding.url} ${finding.probe}`.toLowerCase();
    const evidence = [finding.requestEvidence, finding.responseEvidence].filter(Boolean);
    return `
    <article class="finding-card sev-${escapeHtml(finding.severity)}" data-severity="${escapeHtml(finding.severity)}" data-probe="${escapeHtml(finding.probe)}" data-search="${escapeHtml(search)}">
      <div class="finding-head">
        <div class="badges">
          <span class="badge badge-${escapeHtml(finding.severity)}">${escapeHtml(finding.severity)}</span>
          <span class="badge badge-muted">${escapeHtml(finding.confidence)} 신뢰도</span>
          <span class="badge badge-muted">${escapeHtml(localized.category)}</span>
        </div>
        <code class="finding-id">${escapeHtml(finding.id)}</code>
      </div>
      <h2>${escapeHtml(localized.title)}</h2>
      <p class="description">${escapeHtml(localized.description)}</p>
      <p class="target">${href ? `<a href="${href}" target="_blank" rel="noopener noreferrer">${escapeHtml(finding.url)}</a>` : `<code>${escapeHtml(finding.url)}</code>`}</p>
      ${finding.cwe || finding.owasp ? `<div class="chips">${finding.cwe ? `<span class="chip">CWE ${escapeHtml(finding.cwe)}</span>` : ''}${finding.owasp ? `<span class="chip">${escapeHtml(finding.owasp)}</span>` : ''}</div>` : ''}
      <div class="remediation"><strong>권장 조치</strong><p>${escapeHtml(localized.remediation)}</p></div>
      ${evidence.length ? `<details class="evidence"><summary>요청 · 응답 증거</summary>${evidence.map((item, index) => `<div class="evidence-block"><span>${index === 0 ? '요청 · 페이로드' : '응답 데이터'}</span><pre>${escapeHtml(item)}</pre></div>`).join('')}</details>` : ''}
    </article>`;
  }).join('\n');
  const errors = result.errors.map((error) => `<li><strong>${escapeHtml(error.probe)}</strong><span>${escapeHtml(error.message)}</span></li>`).join('');
  const counts = [
    ['전체', result.summary.total, 'total'],
    ['치명적', result.summary.critical, 'critical'],
    ['높음', result.summary.high, 'high'],
    ['중간', result.summary.medium, 'medium'],
    ['낮음', result.summary.low, 'low'],
    ['정보', result.summary.info, 'info'],
  ] as const;
  const severityLabels: Record<string, string> = {
    critical: '치명적',
    high: '높음',
    medium: '중간',
    low: '낮음',
    info: '정보',
  };

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>SiteScan 공격 스캔 리포트</title>
  <style>
    :root {
      color-scheme: light dark;
      --bg: #eef2f8;
      --panel: #ffffff;
      --text: #182235;
      --muted: #64748b;
      --line: #dbe4f0;
      --soft: #f5f8fc;
      --accent: #2563eb;
      --critical: #dc2626;
      --high: #ea580c;
      --medium: #d97706;
      --low: #0284c7;
      --info: #059669;
    }
    * { box-sizing: border-box; }
    body { margin: 0; background: var(--bg); color: var(--text); font: 15px/1.55 ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; }
    .shell { max-width: 1180px; margin: 0 auto; padding: 28px 22px 56px; }
    .hero { padding: 30px; border-radius: 18px; background: linear-gradient(135deg, #0f172a, #1e3a8a); color: #eff6ff; box-shadow: 0 18px 45px rgba(15, 23, 42, .16); }
    .brand { display: flex; align-items: center; gap: 10px; color: #bfdbfe; font-size: 12px; font-weight: 700; letter-spacing: .14em; text-transform: uppercase; }
    .brand::before { content: "◆"; color: #60a5fa; font-size: 16px; }
    .hero h1 { margin: 14px 0 6px; font-size: clamp(1.55rem, 3vw, 2.35rem); line-height: 1.15; letter-spacing: -.02em; }
    .hero .target-url { margin: 0 0 18px; color: #bfdbfe; word-break: break-all; }
    .hero-meta { display: flex; flex-wrap: wrap; gap: 8px 18px; color: #cbd5e1; font-size: 12px; }
    .hero-meta strong { color: #ffffff; font-weight: 600; }
    .summary { display: grid; grid-template-columns: repeat(6, minmax(0, 1fr)); gap: 10px; margin: 18px 0 0; }
    .summary-card { padding: 12px 14px; border-radius: 11px; background: rgba(255,255,255,.1); border: 1px solid rgba(255,255,255,.14); }
    .summary-card span { display: block; color: #bfdbfe; font-size: 10px; font-weight: 700; letter-spacing: .08em; text-transform: uppercase; }
    .summary-card strong { display: block; margin-top: 2px; color: #ffffff; font-size: 24px; line-height: 1.15; }
    .summary-card.critical { border-color: rgba(248,113,113,.65); }
    .summary-card.high { border-color: rgba(251,146,60,.65); }
    .summary-card.medium { border-color: rgba(251,191,36,.65); }
    .summary-card.low { border-color: rgba(56,189,248,.65); }
    .summary-card.info { border-color: rgba(52,211,153,.65); }
    .toolbar { position: sticky; top: 0; z-index: 5; display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 10px; margin: 22px 0 14px; padding: 10px 12px; border: 1px solid var(--line); border-radius: 12px; background: color-mix(in srgb, var(--panel) 92%, transparent); backdrop-filter: blur(10px); }
    .filters { display: flex; flex-wrap: wrap; gap: 6px; }
    .filter { padding: 6px 11px; border: 1px solid var(--line); border-radius: 999px; background: var(--panel); color: var(--muted); font: inherit; font-size: 12px; cursor: pointer; }
    .filter.active { border-color: var(--accent); background: var(--accent); color: #ffffff; }
    .search { min-width: 240px; flex: 1; max-width: 330px; padding: 8px 12px; border: 1px solid var(--line); border-radius: 9px; background: var(--panel); color: var(--text); font: inherit; font-size: 13px; }
    .search:focus { outline: 2px solid color-mix(in srgb, var(--accent) 35%, transparent); border-color: var(--accent); }
    .result-count { color: var(--muted); font-size: 12px; white-space: nowrap; }
    .findings { display: grid; gap: 12px; }
    .finding-card { padding: 18px 20px 16px; border: 1px solid var(--line); border-left: 6px solid var(--muted); border-radius: 14px; background: var(--panel); box-shadow: 0 2px 8px rgba(15, 23, 42, .04); }
    .finding-card.sev-critical { border-left-color: var(--critical); }
    .finding-card.sev-high { border-left-color: var(--high); }
    .finding-card.sev-medium { border-left-color: var(--medium); }
    .finding-card.sev-low { border-left-color: var(--low); }
    .finding-card.sev-info { border-left-color: var(--info); }
    .finding-head { display: flex; justify-content: space-between; align-items: flex-start; gap: 14px; }
    .badges { display: flex; flex-wrap: wrap; gap: 6px; }
    .badge { display: inline-flex; padding: 2px 9px; border-radius: 999px; font-size: 10px; font-weight: 800; letter-spacing: .06em; text-transform: uppercase; }
    .badge-critical { background: #fee2e2; color: #991b1b; }
    .badge-high { background: #ffedd5; color: #9a3412; }
    .badge-medium { background: #fef3c7; color: #92400e; }
    .badge-low { background: #e0f2fe; color: #075985; }
    .badge-info { background: #d1fae5; color: #065f46; }
    .badge-muted { background: var(--soft); color: var(--muted); }
    .finding-id { color: #94a3b8; font-size: 11px; }
    .finding-card h2 { margin: 12px 0 6px; font-size: 18px; line-height: 1.3; letter-spacing: -.01em; }
    .description { margin: 0 0 10px; color: #334155; }
    .target { margin: 0 0 10px; font-size: 12px; word-break: break-all; }
    .target a { color: var(--accent); text-decoration: none; }
    .target a:hover { text-decoration: underline; }
    .chips { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 10px; }
    .chip { padding: 2px 8px; border: 1px solid var(--line); border-radius: 6px; color: var(--muted); font-size: 11px; }
    .remediation { margin-top: 10px; padding: 11px 13px; border-radius: 9px; background: #f0fdf4; border: 1px solid #bbf7d0; }
    .remediation strong { display: block; margin-bottom: 3px; color: #166534; font-size: 11px; letter-spacing: .06em; text-transform: uppercase; }
    .remediation p { margin: 0; color: #14532d; }
    .evidence { margin-top: 12px; border: 1px solid var(--line); border-radius: 9px; background: var(--soft); }
    .evidence summary { padding: 10px 13px; color: var(--muted); font-size: 12px; font-weight: 600; cursor: pointer; }
    .evidence-block { padding: 0 12px 12px; }
    .evidence-block span { display: block; margin-bottom: 4px; color: var(--muted); font-size: 10px; font-weight: 700; letter-spacing: .08em; text-transform: uppercase; }
    pre { margin: 0; padding: 11px; border-radius: 7px; background: #0f172a; color: #dbeafe; font: 12px/1.5 ui-monospace, SFMono-Regular, Consolas, monospace; white-space: pre-wrap; overflow-wrap: anywhere; max-height: 26rem; overflow: auto; }
    .empty { padding: 36px; border: 1px dashed var(--line); border-radius: 14px; background: var(--panel); color: var(--muted); text-align: center; }
    .errors { margin-top: 22px; padding: 16px 18px; border: 1px solid #fecaca; border-radius: 12px; background: #fff1f2; }
    .errors h2 { margin: 0 0 8px; color: #991b1b; font-size: 15px; }
    .errors ul { margin: 0; padding-left: 18px; }
    .errors li { margin: 4px 0; color: #7f1d1d; font-size: 13px; }
    .errors li span { margin-left: 6px; }
    footer { margin-top: 24px; color: var(--muted); font-size: 11px; text-align: center; }
    [hidden] { display: none !important; }
    @media (max-width: 860px) { .summary { grid-template-columns: repeat(3, minmax(0, 1fr)); } .hero { padding: 22px; } }
    @media (max-width: 560px) { .summary { grid-template-columns: repeat(2, minmax(0, 1fr)); } .finding-head { flex-direction: column; } .toolbar { position: static; } .search { max-width: none; } }
    @media (prefers-color-scheme: dark) {
      :root { --bg: #0b1120; --panel: #111c2e; --text: #e2e8f0; --muted: #94a3b8; --line: #26364d; --soft: #0f1a2b; }
      .finding-card h2 { color: #f1f5f9; }
      .description { color: #cbd5e1; }
      .remediation { background: #052e1b; border-color: #14532d; }
      .remediation p { color: #bbf7d0; }
      .remediation strong { color: #86efac; }
      .errors { background: #2a1015; border-color: #7f1d1d; }
      .errors h2, .errors li { color: #fecaca; }
      .filter, .search { background: var(--panel); color: var(--text); }
      .badge-critical { background: #450a0a; color: #fecaca; }
      .badge-high { background: #431407; color: #fed7aa; }
      .badge-medium { background: #451a03; color: #fde68a; }
      .badge-low { background: #082f49; color: #bae6fd; }
      .badge-info { background: #052e16; color: #bbf7d0; }
    }
    @media print { body { background: #ffffff; } .shell { max-width: none; padding: 0; } .toolbar { display: none; } .hero { box-shadow: none; } .finding-card { break-inside: avoid; box-shadow: none; } details { display: none; } }
  </style>
</head>
<body>
  <div class="shell">
    <header class="hero">
      <div class="brand">SiteScan · 공격 스캔 리포트</div>
      <h1>${escapeHtml(result.targetUrl)}</h1>
      <p class="target-url">증거 기반 프로브로 검증한 결과</p>
      <div class="hero-meta">
        <span>강도 <strong>${escapeHtml(result.intensity)}</strong></span>
        <span>상태 <strong>${escapeHtml(result.status)}</strong></span>
        <span>요청 <strong>${escapeHtml(String(result.requestsUsed))}</strong></span>
        <span>소요 시간 <strong>${(result.summary.durationMs / 1000).toFixed(1)}s</strong></span>
        <span>시작 <strong>${escapeHtml(result.startedAt)}</strong></span>
        ${result.budgetExhausted ? '<span>예산 <strong>소진</strong></span>' : ''}
      </div>
      <div class="summary">
        ${counts.map(([label, value, key]) => `<div class="summary-card ${key}"><span>${label}</span><strong>${value}</strong></div>`).join('')}
      </div>
    </header>
    <main>
      <div class="toolbar">
        <div class="filters">
          <button type="button" class="filter active" data-filter="all">전체 (${result.summary.total})</button>
          ${(['critical', 'high', 'medium', 'low', 'info'] as const).map((severity) => `<button type="button" class="filter" data-filter="${severity}">${severityLabels[severity] ?? severity} (${result.summary[severity]})</button>`).join('')}
        </div>
        <input class="search" id="finding-search" type="search" placeholder="제목·프로브·URL 검색…" aria-label="결과 필터">
        <span class="result-count" id="result-count">${result.summary.total}건</span>
      </div>
      <section class="findings" id="findings">
        ${cards || '<div class="empty">검증된 공격 결과가 없습니다.</div>'}
      </section>
      ${errors ? `<section class="errors"><h2>스캔 오류</h2><ul>${errors}</ul></section>` : ''}
    </main>
    <footer>SiteScan 공격 스캐너 생성 · 증거는 길이 제한 및 마스킹 처리 · 외부 리소스 없음</footer>
  </div>
  <script>
    (function () {
      var severity = 'all';
      var search = document.getElementById('finding-search');
      var cards = Array.prototype.slice.call(document.querySelectorAll('.finding-card'));
      var count = document.getElementById('result-count');
      function apply() {
        var query = (search && search.value || '').trim().toLowerCase();
        var visible = 0;
        cards.forEach(function (card) {
          var matchesSeverity = severity === 'all' || card.getAttribute('data-severity') === severity;
          var matchesSearch = !query || (card.getAttribute('data-search') || '').indexOf(query) !== -1;
          var show = matchesSeverity && matchesSearch;
          card.hidden = !show;
          if (show) visible += 1;
        });
        if (count) count.textContent = visible + '건';
      }
      document.querySelectorAll('[data-filter]').forEach(function (button) {
        button.addEventListener('click', function () {
          severity = button.getAttribute('data-filter') || 'all';
          document.querySelectorAll('[data-filter]').forEach(function (other) {
            other.classList.toggle('active', other === button);
          });
          apply();
        });
      });
      if (search) search.addEventListener('input', apply);
    }());
  </script>
</body>
</html>`;
}

export function renderActiveJson(result: ActiveScanResult): string {
  return `${JSON.stringify(result, null, 2)}\n`;
}

export async function runAttack(options: AttackRunOptions): Promise<AttackRunResult> {
  const result = await runActiveScan(options);
  const reportDir = resolve(options.reportDir ?? './reports');
  await mkdir(reportDir, { recursive: true });
  const stamp = result.startedAt.replace(/[:.]/g, '-');
  const basename = `attack-${stamp}`;
  const artifacts: ActiveReportArtifacts = {
    jsonPath: join(reportDir, `${basename}.json`),
    markdownPath: join(reportDir, `${basename}.md`),
    htmlPath: join(reportDir, `${basename}.html`),
  };
  await Promise.all([
    writeFile(artifacts.jsonPath, renderActiveJson(result), 'utf8'),
    writeFile(artifacts.markdownPath, renderActiveMarkdown(result), 'utf8'),
    writeFile(artifacts.htmlPath, renderActiveHtml(result), 'utf8'),
  ]);
  return { result, artifacts };
}

export function createAttackRunner(): AttackRunner {
  return { runAttack };
}
