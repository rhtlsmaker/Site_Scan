import { createHash } from 'node:crypto';
import type { ActiveFinding, ActiveResponse } from './types.js';

const EVIDENCE_LIMIT = 500;
const JWT_PATTERN = /eyJ[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]*/g;
const SECRET_PATTERN = /(["']?(?:authorization|proxy-authorization|cookie|set-cookie|token|secret|password|passwd|api[_-]?key|access[_-]?key|session)["']?\s*[:=]\s*)("[^"]*"|'[^']*'|(?:(?:bearer|basic|digest|token|negotiate|aws4-hmac-sha256)\s+)+[^\s&,;<>]+|[^\s&,;<>]+)/gi;
const AUTH_SCHEME_PATTERN = /\b((?:Bearer|Basic)\s+)([^\s"',;<>]+)/gi;

export function sanitizeEvidence(value: string, limit = EVIDENCE_LIMIT): string {
  const redacted = value
    .replace(JWT_PATTERN, '[REDACTED_JWT]')
    .replace(SECRET_PATTERN, (_match, prefix: string, secretValue: string) => {
      const quote = secretValue.startsWith('"') ? '"' : secretValue.startsWith("'") ? "'" : '';
      return `${prefix}${quote}[REDACTED]${quote}`;
    })
    .replace(AUTH_SCHEME_PATTERN, '$1[REDACTED]')
    .replace(/\r/g, '\\r')
    .replace(/\n/g, '\\n')
    .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, '');
  if (redacted.length <= limit) return redacted;
  return `${redacted.slice(0, Math.max(0, limit - 1))}…`;
}

export function safeFindingUrl(rawUrl: string): string {
  try {
    const url = new URL(rawUrl);
    url.username = '';
    url.password = '';
    url.hash = '';
    const sensitive = /^(token|secret|password|passwd|api[_-]?key|access[_-]?key|session|authorization)$/i;
    for (const key of url.searchParams.keys()) {
      if (sensitive.test(key)) url.searchParams.set(key, '[REDACTED]');
    }
    return url.toString();
  } catch {
    return sanitizeEvidence(rawUrl, 300);
  }
}

function stableUrlKey(rawUrl: string): string {
  try {
    const url = new URL(rawUrl);
    const keys = [...new Set([...url.searchParams.keys()])].sort();
    return `${url.origin}${url.pathname}?${keys.join(',')}`;
  } catch {
    return rawUrl;
  }
}

export type FindingInput = Omit<ActiveFinding, 'id'>;

/** The discriminator must be stable (for example, a parameter name), never a random payload. */
export function createFinding(input: FindingInput, discriminator = ''): ActiveFinding {
  const url = safeFindingUrl(input.url);
  const idMaterial = [input.probe, input.method.toUpperCase(), stableUrlKey(url), input.title, discriminator].join('|');
  return {
    ...input,
    id: `act_${createHash('sha256').update(idMaterial).digest('hex').slice(0, 20)}`,
    url,
    title: sanitizeEvidence(input.title, 200),
    description: sanitizeEvidence(input.description, 500),
    requestEvidence: sanitizeEvidence(input.requestEvidence),
    responseEvidence: sanitizeEvidence(input.responseEvidence),
    remediation: sanitizeEvidence(input.remediation, 500),
  };
}

export function requestEvidence(method: string, url: string, details = ''): string {
  return `${method.toUpperCase()} ${safeFindingUrl(url)}${details ? ` ${details}` : ''}`;
}

export function responseEvidence(response: ActiveResponse, body = response.body): string {
  const location = response.headers.location ? ` location=${response.headers.location}` : '';
  return `status=${response.status}${location} body=${body.slice(0, 350)}`;
}

export function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}
