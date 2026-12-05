import type { ScanResult, SecurityFinding } from '../types/index.js';

type SarifLevel = 'error' | 'warning' | 'note';

function sarifLevel(finding: SecurityFinding): SarifLevel {
  if (finding.severity === 'critical' || finding.severity === 'high') return 'error';
  if (finding.severity === 'medium') return 'warning';
  return 'note';
}

function orderedUniqueFindings(findings: SecurityFinding[]): SecurityFinding[] {
  const byId = new Map<string, SecurityFinding>();
  for (const finding of findings) {
    if (!byId.has(finding.id)) byId.set(finding.id, finding);
  }
  return [...byId.values()].sort((left, right) =>
    left.id < right.id ? -1 : left.id > right.id ? 1 : 0,
  );
}

/** Render the scan findings as a SARIF 2.1.0 document. */
export function renderSarifReport(result: ScanResult): string {
  const findings = orderedUniqueFindings(result.findings);
  const ruleIndexes = new Map(findings.map((finding, index) => [finding.id, index]));
  const sarif = {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'SiteScan Studio',
            rules: findings.map((finding) => ({
              id: finding.id,
              shortDescription: { text: finding.title },
              fullDescription: { text: finding.description },
              defaultConfiguration: { level: sarifLevel(finding) },
              properties: { category: finding.category, severity: finding.severity },
            })),
          },
        },
        results: findings.map((finding) => ({
          ruleId: finding.id,
          ruleIndex: ruleIndexes.get(finding.id) ?? 0,
          level: sarifLevel(finding),
          message: { text: `${finding.title}: ${finding.description}` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: finding.url },
              },
            },
          ],
          properties: {
            category: finding.category,
            severity: finding.severity,
            ...(finding.evidence === undefined ? {} : { evidence: finding.evidence }),
          },
        })),
      },
    ],
  };
  return `${JSON.stringify(sarif, null, 2)}\n`;
}
