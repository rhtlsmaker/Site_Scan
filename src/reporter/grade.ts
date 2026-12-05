import type { SecurityFinding, SecurityGrade, Severity } from '../types/index.js';

const SEVERITIES: readonly Severity[] = ['critical', 'high', 'medium', 'low', 'info'];
const PENALTIES: Record<Severity, number> = {
  critical: 60,
  high: 25,
  medium: 8,
  low: 2,
  info: 0,
};

export function countFindingSeverities(findings: readonly SecurityFinding[]): Record<Severity, number> {
  const counts: Record<Severity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
  };
  for (const finding of findings) counts[finding.severity] += 1;
  return counts;
}

/** Maps finding counts to a stable A-F grade using a 100-point penalty score. */
export function calculateSecurityGrade(counts: Record<Severity, number>): SecurityGrade {
  const penalty = SEVERITIES.reduce(
    (total, severity) => total + Math.max(0, counts[severity]) * PENALTIES[severity],
    0,
  );
  const score = Math.max(0, 100 - penalty);
  if (score >= 95) return 'A';
  if (score >= 85) return 'B';
  if (score >= 70) return 'C';
  if (score >= 50) return 'D';
  return 'F';
}

export function gradeFindings(findings: readonly SecurityFinding[]): SecurityGrade {
  return calculateSecurityGrade(countFindingSeverities(findings));
}
