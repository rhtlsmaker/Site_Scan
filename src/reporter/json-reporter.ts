import type { ScanResult } from '../types/index.js';

/** Serializes the scan result into pretty-printed JSON that strictly follows the `ScanResult` schema. */
export function renderJsonReport(result: ScanResult): string {
  return `${JSON.stringify(result, null, 2)}\n`;
}
