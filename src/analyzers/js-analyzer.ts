import type {
  IJsAnalyzer,
  JsAnalysisInput,
  JsAnalysisResult,
  JsDangerousSink,
  JsEndpoint,
  JsSecretCandidate,
  SecurityFinding,
} from '../types/index.js';
import { createFindingId } from './util.js';

/** Shannon entropy threshold (bits/char) for generic secret assignments. */
const ENTROPY_THRESHOLD = 3.3;

/** Every pattern captures its candidate URL/path in group 1. */
const ENDPOINT_PATTERNS: readonly RegExp[] = [
  /["'`](\/(?:api|v\d+|graphql)(?:\/[^"'`\s<>]*)?)["'`]/gi,
  /\bfetch\s*\(\s*["'`]([^"'`\n]{1,2048})["'`]/gi,
  /\baxios\s*\.\s*(?:get|post|put|patch|delete|head|options|request)\s*\(\s*["'`]([^"'`\n]{1,2048})["'`]/gi,
  /\baxios\s*\(\s*["'`]([^"'`\n]{1,2048})["'`]/gi,
  /\bnew\s+(?:EventSource|WebSocket|Request)\s*\(\s*["'`]([^"'`\n]{1,2048})["'`]/gi,
  /\bnew\s+URL\s*\(\s*["'`]([^"'`\n]{1,2048})["'`]/gi,
  /\.open\s*\(\s*["'`][A-Za-z]+["'`]\s*,\s*["'`]([^"'`\n]{1,2048})["'`]/gi,
  /\b(?:path|route|url|baseURL|baseUrl)\s*[:=]\s*["'`]([^"'`\n]{1,2048})["'`]/gi,
  /["'`]((?:https?|wss?):\/\/[^"'`\s<>]+)["'`]/gi,
  /["'`]((?:s3|gs):\/\/[^"'`\s<>]+)["'`]/gi,
  /["'`]((?:\/|\.\/|\.\.\/)[^"'`\s<>]*\/graphql(?:\/[^"'`\s<>]*)?)["'`]/gi,
];

/** Structurally recognizable credentials, independent of entropy. */
const KNOWN_SECRET_PATTERNS: ReadonlyArray<{ type: string; pattern: RegExp }> = [
  { type: 'aws-access-key-id', pattern: /\bAKIA[0-9A-Z]{16}\b/g },
  {
    type: 'aws-secret-access-key',
    pattern: /\baws_secret_access_key\s*[:=]\s*["'`]([A-Za-z0-9/+]{40})["'`]/gi,
  },
  { type: 'github-personal-access-token', pattern: /\bgh[pousr]_[0-9A-Za-z]{30,255}\b/g },
  { type: 'github-fine-grained-token', pattern: /\bgithub_pat_[0-9A-Za-z_]{20,255}\b/g },
  { type: 'gitlab-personal-access-token', pattern: /\bglpat-[0-9A-Za-z_-]{20,}\b/g },
  { type: 'slack-token', pattern: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/g },
  {
    type: 'slack-webhook',
    pattern: /https:\/\/hooks\.slack\.com\/services\/[A-Z0-9]{6,}\/[A-Z0-9]{6,}\/[A-Za-z0-9]{16,}/g,
  },
  { type: 'jwt', pattern: /\beyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g },
  {
    type: 'discord-bot-token',
    pattern:
      /(?<![A-Za-z0-9_-])(?:[A-Za-z0-9_-]{24}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27}|mfa\.[A-Za-z0-9_-]{84})(?![A-Za-z0-9_-])/g,
  },
  { type: 'google-api-key', pattern: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { type: 'google-oauth-client-secret', pattern: /\bGOCSPX-[A-Za-z0-9_-]{20,}\b/g },
  { type: 'firebase-messaging-server-key', pattern: /\bAAAA[A-Za-z0-9_-]{7}:[A-Za-z0-9_-]{120,}\b/g },
  { type: 'anthropic-api-key', pattern: /\bsk-ant-api\d{2}-[A-Za-z0-9_-]{30,}\b/g },
  { type: 'openai-api-key', pattern: /\bsk-(?:proj-)?(?!ant-api\d{2}-)[A-Za-z0-9_-]{20,}\b/g },
  { type: 'stripe-live-secret-key', pattern: /\bsk_live_[0-9a-zA-Z]{16,}\b/g },
  { type: 'stripe-test-secret-key', pattern: /\bsk_test_[0-9a-zA-Z]{16,}\b/g },
  { type: 'stripe-restricted-key', pattern: /\brk_(?:live|test)_[0-9a-zA-Z]{16,}\b/g },
  { type: 'twilio-api-key', pattern: /\bSK[0-9a-fA-F]{32}\b/g },
  { type: 'sendgrid-api-key', pattern: /\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b/g },
  { type: 'mailgun-api-key', pattern: /\bkey-[0-9a-f]{32}\b/gi },
  { type: 'npm-access-token', pattern: /\bnpm_[A-Za-z0-9]{30,}\b/g },
  { type: 'pypi-api-token', pattern: /\bpypi-[A-Za-z0-9_-]{40,}\b/g },
  { type: 'digitalocean-token', pattern: /\bdop_v1_[a-f0-9]{40,}\b/gi },
  { type: 'digitalocean-legacy-token', pattern: /\bdo[0-9a-f]{64}\b/gi },
  { type: 'cloudflare-api-token', pattern: /\bv1\.0-[A-Za-z0-9_-]{24,}\b/g },
  { type: 'cloudflare-api-token-assignment', pattern: /\b(?:CF_API_TOKEN|CLOUDFLARE_API_TOKEN)\s*[:=]\s*["'`]([A-Za-z0-9_-]{24,})["'`]/gi },
  { type: 'heroku-api-token', pattern: /\bheroku_[A-Za-z0-9_-]{20,}\b/gi },
  { type: 'heroku-api-key-assignment', pattern: /\bHEROKU_API_KEY\s*[:=]\s*["'`]([A-Za-z0-9_-]{20,})["'`]/gi },
  { type: 'vault-token', pattern: /\b(?:hvs|s)\.[A-Za-z0-9_-]{24,}\b/g },
  {
    type: 'private-key',
    pattern: /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]{1,16384}?-----END [A-Z ]*PRIVATE KEY-----/g,
  },
  {
    type: 'azure-storage-account-key',
    pattern: /\b(?:AccountKey|account_key)\s*=\s*([A-Za-z0-9+/]{40,}={0,2})/g,
  },
  {
    type: 'azure-shared-access-signature',
    pattern: /\bSharedAccessSignature\s+[^\s"'`]{20,}/gi,
  },
  {
    type: 'database-connection-uri',
    pattern: /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|mssql):\/\/[^:/@\s]+:[^@\s]+@[^/\s"'`]+/gi,
  },
];

/** Keyword assignments like api_key = "...", secret: '...', TOKEN = `...` (group 2 = value). */
const SECRET_ASSIGNMENT_PATTERN =
  /["'`]?(api[_-]?key|apikey|client[_-]?secret|secret|access[_-]?token|auth[_-]?token|token|password|passwd|private[_-]?key)["'`]?\s*[:=]\s*["'`]([^"'`\n]{12,})["'`]/gi;

const DANGEROUS_SINK_PATTERNS: ReadonlyArray<{ type: string; pattern: RegExp }> = [
  { type: 'innerHTML', pattern: /\.\s*innerHTML\s*=/g },
  { type: 'outerHTML', pattern: /\.\s*outerHTML\s*=/g },
  { type: 'insertAdjacentHTML', pattern: /\binsertAdjacentHTML\s*\(/g },
  { type: 'document.write', pattern: /\bdocument\.write(?:ln)?\s*\(/g },
  { type: 'eval', pattern: /\beval\s*\(/g },
  { type: 'new Function', pattern: /\bnew\s+Function\s*\(/g },
  { type: 'string setTimeout', pattern: /\bsetTimeout\s*\(\s*["'`]/g },
  {
    type: 'postMessage wildcard origin',
    pattern: /\bpostMessage\s*\(\s*[^,]*,\s*["'`]\*["'`]\s*\)/g,
  },
];

function classifyEndpointKind(endpoint: string): JsEndpoint['kind'] {
  if (/^(?:https?:|wss?:|s3:|gs:)\/\//i.test(endpoint)) return 'absolute-url';
  if (/^\/(?:api|v\d+|graphql)(?:\/|$|\?)/i.test(endpoint)) return 'api-path';
  return 'relative-path';
}

function normalizeTemplate(value: string): string {
  return value.replace(/\$\{[^}]*\}/g, '{dynamic}').trim();
}

function sanitizeEndpoint(value: string): string {
  let sanitized = normalizeTemplate(value)
    .replace(/[),;]+$/g, '')
    .replace(/((?:https?|wss?|s3|gs):\/\/)[^/\s@]+@/i, '$1')
    .replace(
      /([?&][^=&#]*(?:api[_-]?key|token|secret|auth|password|signature|credential|access[_-]?key)[^=&#]*=)[^&#]*/gi,
      '$1***REDACTED***',
    );
  for (const { pattern } of KNOWN_SECRET_PATTERNS) {
    sanitized = sanitized.replace(new RegExp(pattern.source, pattern.flags), '***REDACTED***');
  }
  const assignmentPattern = new RegExp(SECRET_ASSIGNMENT_PATTERN.source, SECRET_ASSIGNMENT_PATTERN.flags);
  sanitized = sanitized.replace(assignmentPattern, (_match, keyword: string) => `${keyword}=***REDACTED***`);
  return sanitized;
}

function isMeaningfulEndpoint(value: string): boolean {
  if (value === '') return false;
  const lower = value.toLowerCase();
  return !(
    lower.startsWith('#') ||
    lower.startsWith('data:') ||
    lower.startsWith('javascript:') ||
    lower.startsWith('mailto:') ||
    lower.startsWith('tel:') ||
    lower.startsWith('blob:')
  );
}

/** Shannon entropy in bits per character. */
function shannonEntropy(value: string): number {
  if (value.length === 0) return 0;
  const frequency = new Map<string, number>();
  for (const character of value) {
    frequency.set(character, (frequency.get(character) ?? 0) + 1);
  }
  let entropy = 0;
  for (const count of frequency.values()) {
    const probability = count / value.length;
    entropy -= probability * Math.log2(probability);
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

function hasOriginCheck(value: string): boolean {
  return /\b[A-Za-z_$][\w$]*\.origin\b|\borigin\s*(?:===|!==|==|!=)\s*/i.test(value);
}

function callbackBlockStart(code: string, start: number): number | undefined {
  const preview = code.slice(start, start + 500);
  const functionIndex = preview.indexOf('function');
  const arrowIndex = preview.indexOf('=>');

  if (functionIndex !== -1 && (arrowIndex === -1 || functionIndex < arrowIndex)) {
    const blockIndex = preview.indexOf('{', functionIndex);
    return blockIndex === -1 ? undefined : start + blockIndex;
  }
  if (arrowIndex !== -1) {
    let index = start + arrowIndex + 2;
    while (/\s/.test(code[index] ?? '')) index += 1;
    return code[index] === '{' ? index : undefined;
  }
  return undefined;
}

function readBalancedBlock(code: string, openBrace: number): string | undefined {
  let depth = 0;
  let quote = '';
  let escaped = false;
  let lineComment = false;
  let blockComment = false;

  for (let index = openBrace; index < code.length; index += 1) {
    const current = code[index] ?? '';
    const next = code[index + 1] ?? '';

    if (lineComment) {
      if (current === '\n') lineComment = false;
      continue;
    }
    if (blockComment) {
      if (current === '*' && next === '/') {
        blockComment = false;
        index += 1;
      }
      continue;
    }
    if (quote !== '') {
      if (escaped) {
        escaped = false;
      } else if (current === '\\') {
        escaped = true;
      } else if (current === quote) {
        quote = '';
      }
      continue;
    }
    if (current === '/' && next === '/') {
      lineComment = true;
      index += 1;
      continue;
    }
    if (current === '/' && next === '*') {
      blockComment = true;
      index += 1;
      continue;
    }
    if (current === '"' || current === "'" || current === '`') {
      quote = current;
      continue;
    }
    if (current === '{') depth += 1;
    if (current === '}') {
      depth -= 1;
      if (depth === 0) return code.slice(openBrace + 1, index);
    }
  }
  return undefined;
}

function messageListenersWithoutOriginChecks(code: string): number {
  const listenerPattern = /\baddEventListener\s*\(\s*["'`]message["'`]\s*,/gi;
  let count = 0;
  for (const match of code.matchAll(listenerPattern)) {
    const callbackStart = (match.index ?? 0) + match[0].length;
    const blockStart = callbackBlockStart(code, callbackStart);
    const inspected =
      blockStart === undefined
        ? code.slice(callbackStart, callbackStart + 500)
        : readBalancedBlock(code, blockStart) ?? code.slice(callbackStart, callbackStart + 500);
    if (!hasOriginCheck(inspected)) count += 1;
  }
  return count;
}

/**
 * Static JavaScript analyzer. Results contain source references and redacted
 * credentials only; input source and raw secret values are never retained.
 */
export class JsAnalyzer implements IJsAnalyzer {
  analyze(input: JsAnalysisInput): JsAnalysisResult {
    const { sourceUrl, code } = input;
    return {
      sourceUrl,
      endpoints: this.extractEndpoints(code, sourceUrl),
      secretCandidates: this.detectSecrets(code, sourceUrl),
      dangerousSinks: this.detectDangerousSinks(code),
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

    for (const sink of result.dangerousSinks ?? []) {
      const elevated =
        sink.type === 'postMessage wildcard origin' ||
        sink.type === 'message listener without origin check';
      findings.push({
        id: createFindingId('js-sink', result.sourceUrl, sink.type),
        category: 'js-sink',
        severity: elevated ? 'medium' : 'low',
        title: `Potentially unsafe JavaScript sink: ${sink.type}`,
        description:
          'The static analyzer inventories this API without executing scripts or determining whether input is attacker-controlled.',
        url: result.sourceUrl,
        evidence: `${sink.occurrences} occurrence(s) of ${sink.type}`,
      });
    }

    return findings;
  }

  private extractEndpoints(code: string, sourceUrl: string): JsEndpoint[] {
    const matches: Array<{ endpoint: string; index: number }> = [];
    for (const pattern of ENDPOINT_PATTERNS) {
      for (const match of code.matchAll(pattern)) {
        const rawValue = match[1]?.trim();
        if (rawValue === undefined) continue;
        const endpoint = sanitizeEndpoint(rawValue);
        if (!isMeaningfulEndpoint(endpoint)) continue;
        matches.push({ endpoint, index: match.index ?? 0 });
      }
    }
    matches.sort((left, right) =>
      left.index === right.index
        ? left.endpoint < right.endpoint
          ? -1
          : left.endpoint > right.endpoint
            ? 1
            : 0
        : left.index - right.index,
    );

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
    // Raw values live only in this local set for deduplication.
    const seenRaw = new Set<string>();

    const add = (type: string, raw: string): void => {
      if (raw === '' || seenRaw.has(raw)) return;
      seenRaw.add(raw);
      candidates.push({
        type,
        sourceUrl,
        redactedMatch: redactSecret(raw),
        entropy: Math.round(shannonEntropy(raw) * 1000) / 1000,
      });
    };

    for (const { type, pattern } of KNOWN_SECRET_PATTERNS) {
      for (const match of code.matchAll(pattern)) {
        add(type, match[1] ?? match[0]);
      }
    }

    for (const match of code.matchAll(SECRET_ASSIGNMENT_PATTERN)) {
      const keyword = match[1];
      const value = match[2];
      if (keyword === undefined || value === undefined || seenRaw.has(value)) continue;
      if (shannonEntropy(value) < ENTROPY_THRESHOLD) continue;
      add(`high-entropy-${keyword.toLowerCase()}`, value);
    }

    return candidates;
  }

  private detectDangerousSinks(code: string): JsDangerousSink[] {
    const occurrences = new Map<string, number>();
    for (const { type, pattern } of DANGEROUS_SINK_PATTERNS) {
      const count = [...code.matchAll(pattern)].length;
      if (count > 0) occurrences.set(type, count);
    }
    const uncheckedMessages = messageListenersWithoutOriginChecks(code);
    if (uncheckedMessages > 0) {
      occurrences.set('message listener without origin check', uncheckedMessages);
    }
    return [...occurrences.entries()]
      .sort(([left], [right]) => (left < right ? -1 : left > right ? 1 : 0))
      .map(([type, count]) => ({ type, occurrences: count }));
  }
}
