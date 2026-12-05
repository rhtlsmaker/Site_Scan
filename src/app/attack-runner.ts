import { mkdir, writeFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { runActiveScan } from '../active/engine.js';
import { escapeHtml } from '../active/evidence.js';
import type { ActiveReportArtifacts, ActiveScanOptions, ActiveScanResult } from '../active/types.js';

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

export function renderActiveHtml(result: ActiveScanResult): string {
  const findings = result.findings.map((finding) => `
    <article class="finding ${escapeHtml(finding.severity)}">
      <h2>${escapeHtml(finding.title)}</h2>
      <p class="meta"><strong>${escapeHtml(finding.severity.toUpperCase())}</strong> · ${escapeHtml(finding.confidence)} confidence · ${escapeHtml(finding.probe)} · <code>${escapeHtml(finding.id)}</code></p>
      <p><code>${escapeHtml(finding.method)} ${escapeHtml(finding.url)}</code></p>
      <p>${escapeHtml(finding.description)}</p>
      ${finding.cwe || finding.owasp ? `<p>${finding.cwe ? `CWE: ${escapeHtml(finding.cwe)}` : ''} ${finding.owasp ? `OWASP: ${escapeHtml(finding.owasp)}` : ''}</p>` : ''}
      <h3>Remediation</h3><p>${escapeHtml(finding.remediation)}</p>
      <h3>Request evidence</h3><pre>${escapeHtml(finding.requestEvidence)}</pre>
      <h3>Response evidence</h3><pre>${escapeHtml(finding.responseEvidence)}</pre>
    </article>`).join('\n');
  const errors = result.errors.map((error) => `<li><strong>${escapeHtml(error.probe)}</strong>: ${escapeHtml(error.message)}</li>`).join('');
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>SiteScan active security report</title>
  <style>
    :root{color-scheme:light dark;font-family:Inter,ui-sans-serif,system-ui,sans-serif;line-height:1.5}
    body{max-width:1080px;margin:0 auto;padding:2rem;background:#0b1120;color:#dbe5f5}
    header,.finding,.summary{background:#131e33;border:1px solid #293853;border-radius:12px;padding:1.25rem;margin:1rem 0}
    h1,h2{margin-top:0}.meta{color:#a9b8ce}.finding{border-left:5px solid #64748b}
    .critical,.high{border-left-color:#ef4444}.medium{border-left-color:#f59e0b}.low{border-left-color:#38bdf8}.info{border-left-color:#34d399}
    .summary{display:flex;gap:1.5rem;flex-wrap:wrap}.summary strong{display:block;font-size:1.5rem}
    code,pre{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;overflow-wrap:anywhere}
    pre{white-space:pre-wrap;background:#09101e;border-radius:8px;padding:1rem;max-height:24rem;overflow:auto}
    a{color:#7dd3fc}footer{color:#94a3b8;margin-top:2rem}
  </style>
</head>
<body>
  <header><h1>SiteScan active security report</h1><p>${escapeHtml(result.targetUrl)}</p>
    <p>${escapeHtml(result.intensity)} · ${escapeHtml(result.status)} · ${escapeHtml(result.startedAt)} · ${result.requestsUsed} requests · ${result.summary.durationMs} ms</p></header>
  <section class="summary"><span><strong>${result.summary.total}</strong>Total</span><span><strong>${result.summary.critical}</strong>Critical</span><span><strong>${result.summary.high}</strong>High</span><span><strong>${result.summary.medium}</strong>Medium</span><span><strong>${result.summary.low}</strong>Low</span><span><strong>${result.summary.info}</strong>Info</span></section>
  ${findings || '<section class="finding"><h2>No active findings were verified.</h2></section>'}
  ${errors ? `<section class="finding"><h2>Scan errors</h2><ul>${errors}</ul></section>` : ''}
  <footer>Generated by SiteScan active scanner. Evidence is bounded and redacted.</footer>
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
