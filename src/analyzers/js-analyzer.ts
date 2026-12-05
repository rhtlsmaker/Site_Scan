import type {
  IJsAnalyzer,
  JsAnalysisInput,
  JsAnalysisResult,
  JsEndpoint,
  JsSecretCandidate,
  SecurityFinding,
} from '../types/index.js';
import { createFindingId } from './util.js';

/** Shannon entropy threshold (bits/char) for generic secret assignments. */
const ENTROPY_THRESHOLD = 3.3;

/**
 * Endpoint extraction patterns (all capture group 1 = URL/path):
 * quoted /api/... and /vN/... paths, fetch(), axios.<verb>()/axios(), XHR .open().
 */
const ENDPOINT_PATTERNS: readonly RegExp[] = [
  /["'](\/(?:api|v\d+)(?:\/[^"'\s<>]*)?)["']/g,
  /\bfetch\(\s*["'`]([^"'`]+)["'`]/g,
  /\baxios\s*\.\s*(?:get|post|put|patch|delete|head|options|request)\(\s*["'`]([^"'`]+)["'`]/g,
  /\baxios\(\s*["'`]([^"'`]+)["'`]/g,
  /\.open\(\s*["'`][A-Za-z]+["'`]\s*,\s*["'`]([^"'`]+)["'`]/g,
];

/** Structurally recognizable credential patterns (flagged regardless of entropy). */
const KNOWN_SECRET_PATTERNS: ReadonlyArray<{ type: string; pattern: RegExp }> = [
  { type: 'aws-access-key-id', pattern: /\bAKIA[0-9A-Z]{16}\b/g },
  { type: 'stripe-live-secret-key', pattern: /\bsk_live_[0-9a-zA-Z]{16,}\b/g },
  { type: 'stripe-test-secret-key', pattern: /\bsk_test_[0-9a-zA-Z]{16,}\b/g },
  { type: 'github-personal-access-token', pattern: /\bghp_[0-9A-Za-z]{36}\b/g },
  { type: 'google-api-key', pattern: /\bAIza[0-9A-Za-z_\-]{35}\b/g },
  { type: 'slack-token', pattern: /\bxox[baprs]-[0-9A-Za-z\-]{10,}\b/g },
];

/** Keyword assignments like api_key = "...", secret: '...', TOKEN = "..." (group 2 = value). */
const SECRET_ASSIGNMENT_PATTERN =
  /["']?(api[_-]?key|apikey|client[_-]?secret|secret|access[_-]?token|auth[_-]?token|token|password|passwd|private[_-]?key)["']?\s*[:=]\s*["']([^"'\n]{12,})["']/gi;

function classifyEndpointKind(endpoint: string): JsEndpoint['kind'] {
  if (/^https?:\/\//i.test(endpoint)) return 'absolute-url';
  if (/^\/(?:api|v\d+)(?:\/|$|\?)/i.test(endpoint)) return 'api-path';
  return 'relative-path';
}

function isMeaningfulEndpoint(value: string): boolean {
  if (value === '' || value.includes('${')) return false;
  const lower = value.toLowerCase();
  return !(
    lower.startsWith('#') ||
    lower.startsWith('data:') ||
    lower.startsWith('javascript:') ||
    lower.startsWith('mailto:') ||
    lower.startsWith('tel:')
  );
}

/** Shannon entropy in bits per character. */
function shannonEntropy(value: string): number {
  if (value.length === 0) return 0;
  const freq = new Map<string, number>();
  for (const ch of value) freq.set(ch, (freq.get(ch) ?? 0) + 1);
  let entropy = 0;
  for (const count of freq.values()) {
    const p = count / value.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

/**
 * Mandatory masking: first 4 chars + ***REDACTED*** + last 4 chars.
 * Short values are fully masked so no raw secret ever leaves the analyzer.
 */
function redactSecret(value: string): string {
  if (value.length <= 8) return '***REDACTED***';
  return `${value.slice(0, 4)}***REDACTED***${value.slice(-4)}`;
}

/**
 * Static JavaScript analyzer: extracts deduplicated API endpoints and detects
 * secret candidates with mandatory redaction. Raw secret values are confined to
 * local detection scope and never appear in results or findings.
 */
export class JsAnalyzer implements IJsAnalyzer {
  analyze(input: JsAnalysisInput): JsAnalysisResult {
    const { sourceUrl, code } = input;
    return {
      sourceUrl,
      endpoints: this.extractEndpoints(code, sourceUrl),
      secretCandidates: this.detectSecrets(code, sourceUrl),
    };
  }

  toFindings(result: JsAnalysisResult): SecurityFinding[] {
    const findings: SecurityFinding[] = [];

    for (const endpoint of result.endpoints) {
      findings.push({
        id: createFindingId('js-endpoint', result.sourceUrl, endpoint.endpoint),
        category: 'js-endpoint',
        severity: 'info',
        title: `JavaScript endpoint: ${endpoint.endpoint}`,
        description: `Statically extracted ${endpoint.kind} reference from ${result.sourceUrl}.`,
        url: result.sourceUrl,
        evidence: `${endpoint.kind} ${endpoint.endpoint}`,
      });
    }

    for (const candidate of result.secretCandidates) {
      findings.push({
        id: createFindingId('js-secret', result.sourceUrl, `${candidate.type}|${candidate.redactedMatch}`),
        category: 'js-secret',
        severity: 'high',
        title: `Potential secret exposed in JavaScript (${candidate.type})`,
        description:
          'Credential-like pattern detected in static JavaScript. The original value is redacted and never stored or reported.',
        url: result.sourceUrl,
        evidence: `${candidate.redactedMatch} (entropy ${candidate.entropy.toFixed(2)})`,
      });
    }

    return findings;
  }

  private extractEndpoints(code: string, sourceUrl: string): JsEndpoint[] {
    const matches: Array<{ endpoint: string; index: number }> = [];
    for (const pattern of ENDPOINT_PATTERNS) {
      for (const match of code.matchAll(pattern)) {
        const value = match[1]?.trim();
        if (value === undefined || !isMeaningfulEndpoint(value)) continue;
        matches.push({ endpoint: value, index: match.index ?? 0 });
      }
    }
    // Deterministic order: position of first occurrence in the source.
    matches.sort((a, b) => a.index - b.index);

    const seen = new Set<string>();
    const endpoints: JsEndpoint[] = [];
    for (const { endpoint } of matches) {
      if (seen.has(endpoint)) continue;
      seen.add(endpoint);
      endpoints.push({ endpoint, sourceUrl, kind: classifyEndpointKind(endpoint) });
    }
    return endpoints;
  }

  private detectSecrets(code: string, sourceUrl: string): JsSecretCandidate[] {
    const candidates: JsSecretCandidate[] = [];
    // Raw values live only in this local set for dedup — never returned or stored.
    const seenRaw = new Set<string>();

    const add = (type: string, raw: string): void => {
      if (seenRaw.has(raw)) return;
      seenRaw.add(raw);
      candidates.push({
        type,
        sourceUrl,
        redactedMatch: redactSecret(raw),
        entropy: Math.round(shannonEntropy(raw) * 1000) / 1000,
      });
    };

    for (const { type, pattern } of KNOWN_SECRET_PATTERNS) {
      for (const match of code.matchAll(pattern)) add(type, match[0]);
    }

    for (const match of code.matchAll(SECRET_ASSIGNMENT_PATTERN)) {
      const keyword = match[1];
      const value = match[2];
      if (keyword === undefined || value === undefined) continue;
      if (seenRaw.has(value)) continue;
      if (shannonEntropy(value) < ENTROPY_THRESHOLD) continue;
      add(`high-entropy-${keyword.toLowerCase()}`, value);
    }

    return candidates;
  }
}
