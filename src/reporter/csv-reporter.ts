import type { ScanResult, SecurityFinding } from '../types/index.js';

const CSV_COLUMNS = ['id', 'category', 'severity', 'title', 'description', 'url', 'evidence'] as const;

function csvCell(value: unknown): string {
  let text = String(value ?? '');
  if (/^[\t\r ]*[=+\-@]/.test(text)) text = `'${text}`;
  return `"${text.replace(/"/g, '""')}"`;
}

/** Render findings as RFC 4180-style CSV with spreadsheet-formula neutralization. */
export function renderCsvFindings(input: ScanResult | readonly SecurityFinding[]): string {
  const findings = 'findings' in input ? input.findings : input;
  const ordered = [...findings].sort((left, right) =>
    left.id < right.id ? -1 : left.id > right.id ? 1 : 0,
  );
  const rows = [
    CSV_COLUMNS.map(csvCell).join(','),
    ...ordered.map((finding) =>
      [
        finding.id,
        finding.category,
        finding.severity,
        finding.title,
        finding.description,
        finding.url,
        finding.evidence ?? '',
      ]
        .map(csvCell)
        .join(','),
    ),
  ];
  return `${rows.join('\r\n')}\r\n`;
}
