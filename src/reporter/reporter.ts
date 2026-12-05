import { mkdir, writeFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import type { IReporter, ReportArtifacts, ScanDiff, ScanResult } from '../types/index.js';
import { archivePages } from './archiver.js';
import { renderHtmlReport } from './html-reporter.js';
import { renderJsonReport } from './json-reporter.js';
import { renderDiffMarkdown, renderMarkdownReport } from './md-reporter.js';
import { renderCsvFindings } from './csv-reporter.js';
import { renderSarifReport } from './sarif-reporter.js';

export type ReportFormat = 'json' | 'md' | 'html' | 'sarif' | 'csv';

export const REPORT_FORMATS: ReportFormat[] = ['json', 'md', 'html', 'sarif', 'csv'];

export const DEFAULT_REPORT_DIR = 'reports';

export function isReportFormat(value: unknown): value is ReportFormat {
  return value === 'json' || value === 'md' || value === 'html' || value === 'sarif' || value === 'csv';
}

function sanitizeFileToken(value: string): string {
  return value.replace(/[^A-Za-z0-9._-]+/g, '_');
}

function uniqueFormats(formats: ReportFormat[]): ReportFormat[] {
  return formats.filter((format, index) => formats.indexOf(format) === index);
}

/**
 * Writes reports only when a report directory is explicitly configured, plus the optional Markdown archive.
 *
 * Report files are named `report-<scanId>.<ext>` inside the report directory (created on
 * demand). Any write failure (unwritable path, etc.) propagates to the caller instead of
 * being reported as success.
 */
export class Reporter implements IReporter {
  async generateReports(
    result: ScanResult,
    options: { reportDir?: string; formats: ReportFormat[]; archiveDir?: string },
  ): Promise<ReportArtifacts> {
    const artifacts: ReportArtifacts = { archivedFiles: [] };
    const formats = uniqueFormats(options.formats);
    if (options.reportDir !== undefined && formats.length > 0) {
      const reportDir = resolve(options.reportDir);
      await mkdir(reportDir, { recursive: true });
      const baseName = `report-${sanitizeFileToken(result.session.scanId)}`;
      const writers: Array<{ format: ReportFormat; extension: string; render: (r: ScanResult) => string }> = [
        { format: 'json', extension: 'json', render: renderJsonReport },
        { format: 'md', extension: 'md', render: renderMarkdownReport },
        { format: 'html', extension: 'html', render: renderHtmlReport },
        { format: 'sarif', extension: 'sarif', render: renderSarifReport },
        { format: 'csv', extension: 'csv', render: (scan) => renderCsvFindings(scan.findings) },
      ];
      for (const writer of writers) {
        if (!formats.includes(writer.format)) {
          continue;
        }
        const filePath = join(reportDir, `${baseName}.${writer.extension}`);
        await writeFile(filePath, writer.render(result), 'utf8');
        if (writer.format === 'json') {
          artifacts.jsonPath = filePath;
        } else if (writer.format === 'md') {
          artifacts.markdownPath = filePath;
        } else if (writer.format === 'html') {
          artifacts.htmlPath = filePath;
        } else if (writer.format === 'sarif') {
          artifacts.sarifPath = filePath;
        } else {
          artifacts.csvPath = filePath;
        }
      }
    }
    if (options.archiveDir !== undefined) {
      artifacts.archivedFiles = archivePages(result.pages, resolve(options.archiveDir));
    }
    return artifacts;
  }

  formatDiffMarkdown(diff: ScanDiff): string {
    return renderDiffMarkdown(diff);
  }
}

export function createReporter(): IReporter {
  return new Reporter();
}
