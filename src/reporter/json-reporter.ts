import type { ScanResult } from '../types/index.js';
import { gradeFindings } from './grade.js';

/** Serializes the scan result and adds deterministic site/page grades to the summary. */
export function renderJsonReport(result: ScanResult): string {
  const pages = result.pages.map((page) => ({
    ...page,
    securityGrade: gradeFindings(page.findings),
  }));
  const pageSecurityGrades = Object.fromEntries(
    pages
      .map((page) => [page.normalizedUrl, page.securityGrade] as const)
      .sort(([left], [right]) => (left < right ? -1 : left > right ? 1 : 0)),
  );
  const enrichedResult: ScanResult = {
    ...result,
    summary: {
      ...result.summary,
      securityGrade: gradeFindings(result.findings),
      pageSecurityGrades,
    },
    pages,
  };
  return `${JSON.stringify(enrichedResult, null, 2)}\n`;
}
