import { createHash } from 'node:crypto';
import { createFinding, probeRequest, requestEvidence } from '../probe.js';
import type {
  ActiveFinding,
  ActiveProbe,
  ActiveProbeContext,
  ActiveResponse,
} from '../types.js';

const FAR_FUTURE_SECONDS = 365 * 24 * 60 * 60;
const JWT_PATTERN = /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]*(?![A-Za-z0-9_-])/g;

type JsonObject = Record<string, unknown>;
type SourceKind = 'cookie' | 'html-js' | 'response';

interface JwtSource {
  kind: SourceKind;
  url: string;
  label: string;
  text: string;
}

interface DecodedJwt {
  token: string;
  fingerprint: string;
  source: JwtSource;
  header: JsonObject;
  payload: JsonObject;
}

interface PublicKeyMaterial {
  kind: 'PEM public key' | 'JSON Web Key' | 'X.509 certificate';
  source: JwtSource | null;
}

function sourceUrl(rawUrl: string): string {
  try {
    const url = new URL(rawUrl);
    url.username = '';
    url.password = '';
    url.search = '';
    url.hash = '';
    return url.toString();
  } catch {
    return 'invalid-source';
  }
}

function decodeJsonSegment(segment: string): JsonObject | null {
  if (!/^[A-Za-z0-9_-]+$/.test(segment) || segment.length % 4 === 1) return null;
  try {
    const base64 = segment.replace(/-/g, '+').replace(/_/g, '/');
    const padded = base64.padEnd(base64.length + ((4 - (base64.length % 4)) % 4), '=');
    const buffer = Buffer.from(padded, 'base64');
    if (buffer.byteLength === 0) return null;
    const canonical = buffer.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
    if (canonical !== segment) return null;
    const parsed: unknown = JSON.parse(buffer.toString('utf8'));
    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) return null;
    return parsed as JsonObject;
  } catch {
    return null;
  }
}

function responseSource(response: ActiveResponse): JwtSource {
  const headerText = Object.entries(response.headers)
    .map(([name, value]) => `${name}: ${value}`)
    .join('\n');
  return {
    kind: 'html-js',
    url: sourceUrl(response.url),
    label: response.headers['content-type']?.split(';')[0] || 'response-body',
    text: `${response.body}\n${response.setCookie.join('\n')}\n${headerText}`,
  };
}

async function collectSources(context: ActiveProbeContext): Promise<JwtSource[]> {
  const sources = new Map<string, JwtSource>();
  const addSource = (source: JwtSource): void => {
    const key = `${source.kind}|${source.url}|${source.label}`;
    if (!sources.has(key)) sources.set(key, source);
  };
  for (const response of context.discovery.responses) addSource(responseSource(response));

  const scriptUrls = [...new Set(context.discovery.scripts.map((script) => {
    try {
      return new URL(script, context.options.targetUrl).toString();
    } catch {
      return '';
    }
  }).filter((script) => script && context.client.scope.isInScope(script)))].sort();
  const discoveredResponseUrls = new Set(context.discovery.responses.map((response) => sourceUrl(response.url)));
  const missingScripts = scriptUrls.filter((script) => !discoveredResponseUrls.has(sourceUrl(script)));
  const limit = context.options.intensity === 'aggressive' ? 12 : 8;
  for (const script of missingScripts.slice(0, limit)) {
    const response = await probeRequest(context, script, {
      method: 'GET',
      headers: { accept: 'text/javascript,application/javascript,*/*;q=0.1' },
    });
    context.report('jwt-analysis');
    if (response) addSource(responseSource(response));
  }

  for (const cookie of context.client.jar.values()) {
    const separator = cookie.indexOf('=');
    const name = separator === -1 ? 'unnamed' : cookie.slice(0, separator);
    addSource({
      kind: 'cookie',
      url: sourceUrl(context.options.targetUrl),
      label: `cookie-name:${name}`,
      text: cookie,
    });
  }

  return [...sources.values()].sort((left, right) => (
    `${left.kind}|${left.url}|${left.label}`.localeCompare(`${right.kind}|${right.url}|${right.label}`)
  ));
}

function decodeTokens(sources: JwtSource[]): DecodedJwt[] {
  const decoded = new Map<string, DecodedJwt>();
  for (const source of sources) {
    const tokens = source.text.match(JWT_PATTERN) ?? [];
    for (const token of tokens) {
      if (decoded.has(token)) continue;
      const segments = token.split('.');
      if (segments.length !== 3) continue;
      const header = decodeJsonSegment(segments[0] ?? '');
      const payload = decodeJsonSegment(segments[1] ?? '');
      if (!header || !payload) continue;
      decoded.set(token, {
        token,
        fingerprint: createHash('sha256').update(token).digest('hex').slice(0, 20),
        source,
        header,
        payload,
      });
    }
  }
  return [...decoded.values()].sort((left, right) => left.fingerprint.localeCompare(right.fingerprint));
}

function algorithm(header: JsonObject): string {
  return typeof header.alg === 'string' ? header.alg.slice(0, 80) : '';
}

function publicKeyMaterialInText(text: string): PublicKeyMaterial['kind'] | null {
  if (/-----BEGIN (?:RSA |EC )?(?:PUBLIC KEY|CERTIFICATE)-----/.test(text)) return 'PEM public key';
  for (const match of text.matchAll(/\{[^{}]{1,4096}\}/g)) {
    const objectText = match[0];
    const hasKeyType = /"kty"\s*:\s*"(?:RSA|EC|OKP)"/i.test(objectText);
    const hasPublicParameters = /"(?:n|x)"\s*:\s*"[A-Za-z0-9_-]+"/i.test(objectText)
      && /"(?:e|y)"\s*:\s*"[A-Za-z0-9_-]+"/i.test(objectText);
    if (hasKeyType && hasPublicParameters) return 'JSON Web Key';
  }
  return null;
}

function publicKeyMaterial(jwt: DecodedJwt, sources: JwtSource[]): PublicKeyMaterial | null {
  const serializedHeader = JSON.stringify(jwt.header);
  if (Array.isArray(jwt.header.x5c) && jwt.header.x5c.some((entry) => typeof entry === 'string' && entry.length > 20)) {
    return { kind: 'X.509 certificate', source: jwt.source };
  }
  const local = publicKeyMaterialInText(`${jwt.source.text}\n${serializedHeader}`);
  if (local) return { kind: local, source: jwt.source };
  for (const source of sources) {
    const kind = publicKeyMaterialInText(source.text);
    if (kind) return { kind, source };
  }
  return null;
}

function expirationEvidence(exp: unknown, nowSeconds: number): { missing: boolean; farFuture: boolean; value: string } {
  if (typeof exp !== 'number' || !Number.isFinite(exp)) {
    return { missing: true, farFuture: false, value: 'missing-or-invalid' };
  }
  const milliseconds = exp * 1000;
  let formatted = `epochSeconds=${exp}`;
  if (Number.isFinite(milliseconds) && Math.abs(milliseconds) <= 8_640_000_000_000_000) {
    formatted += ` expiresAt=${new Date(milliseconds).toISOString()}`;
  }
  return {
    missing: false,
    farFuture: exp > nowSeconds + FAR_FUTURE_SECONDS,
    value: formatted,
  };
}

function authorizationClaims(payload: JsonObject): { roleClaims: string[]; privileged: string[] } {
  const roleClaims = new Set<string>();
  const privileged = new Set<string>();
  const privilegedValue = /(?:^|[\s,._:-])(admin|administrator|root|superuser|sudo)(?:$|[\s,._:-])/i;

  for (const [claim, value] of Object.entries(payload)) {
    const normalized = claim.toLowerCase().replace(/[^a-z0-9]/g, '');
    if (['role', 'roles', 'group', 'groups', 'scope', 'scopes', 'permission', 'permissions', 'admin', 'isadmin'].includes(normalized)) {
      roleClaims.add(claim.slice(0, 80));
    }
    if (['admin', 'isadmin'].includes(normalized) && (value === true || value === 1 || value === 'true')) {
      privileged.add(`${claim.slice(0, 80)}=true`);
    }
    const values = Array.isArray(value) ? value : [value];
    for (const entry of values) {
      if (typeof entry !== 'string') continue;
      const match = privilegedValue.exec(entry);
      if (match?.[1] && ['role', 'roles', 'group', 'groups', 'scope', 'scopes', 'permission', 'permissions'].includes(normalized)) {
        privileged.add(`${claim.slice(0, 80)}=${match[1].toLowerCase()}`);
      }
    }
  }
  return {
    roleClaims: [...roleClaims].sort(),
    privileged: [...privileged].sort(),
  };
}

function baseEvidence(jwt: DecodedJwt): { url: string; request: string; source: string } {
  const url = sourceUrl(jwt.source.url);
  return {
    url,
    request: requestEvidence('GET', url, `source=${jwt.source.kind} ${jwt.source.label}`),
    source: `jwt=[REDACTED_JWT] source=${jwt.source.kind} ${jwt.source.label}`,
  };
}

export const jwtAnalysisProbe: ActiveProbe = {
  name: 'jwt-analysis',
  async run(context) {
    const sources = await collectSources(context);
    const tokens = decodeTokens(sources);
    const findings: ActiveFinding[] = [];
    const nowSeconds = Date.now() / 1000;

    for (const jwt of tokens) {
      const evidence = baseEvidence(jwt);
      const alg = algorithm(jwt.header);
      if (alg.toLowerCase() === 'none') {
        findings.push(createFinding({
          probe: 'jwt-analysis',
          severity: 'high',
          confidence: 'medium',
          title: 'JWT declares the none algorithm',
          description: 'The decoded token header selects alg none, so the token is unsigned. No signature-bypass request was made; accepting this token would permit token forgery.',
          url: evidence.url,
          method: 'GET',
          requestEvidence: evidence.request,
          responseEvidence: `${evidence.source} decodedHeader={"alg":"none"}`,
          remediation: 'Reject unsigned JWTs and pin verification to the expected asymmetric or keyed algorithm with a strict algorithm allowlist.',
          cwe: 'CWE-347',
          owasp: 'A07:2021',
        }, `${jwt.fingerprint}:alg-none`));
      }

      if (alg.toUpperCase() === 'HS256') {
        const material = publicKeyMaterial(jwt, sources);
        if (material) {
          const materialUrl = material.source ? sourceUrl(material.source.url) : evidence.url;
          findings.push(createFinding({
            probe: 'jwt-analysis',
            severity: 'low',
            confidence: 'low',
            title: 'HS256 JWT observed with public key material',
            description: 'The token uses HMAC-SHA256 and public-key-looking material was observed in scanned content. This is algorithm-confusion evidence only; no key substitution or signature attack was attempted.',
            url: evidence.url,
            method: 'GET',
            requestEvidence: evidence.request,
            responseEvidence: `${evidence.source} decodedHeader={"alg":"HS256"} publicKeyMaterial=${material.kind} publicKeySource=${materialUrl}`,
            remediation: 'Use distinct keys for distinct algorithms, pin the expected JWT algorithm during verification, and never accept an HMAC key derived from public key material.',
            cwe: 'CWE-347',
            owasp: 'A07:2021',
          }, `${jwt.fingerprint}:hs256-public-key:${material.kind}`));
        }
      }

      const expiration = expirationEvidence(jwt.payload.exp, nowSeconds);
      if (expiration.missing) {
        findings.push(createFinding({
          probe: 'jwt-analysis',
          severity: 'low',
          confidence: 'high',
          title: 'JWT lacks a valid expiration claim',
          description: 'The decoded payload has no numeric exp claim, so the token does not define a standards-based expiration time.',
          url: evidence.url,
          method: 'GET',
          requestEvidence: evidence.request,
          responseEvidence: `${evidence.source} exp=missing-or-invalid`,
          remediation: 'Issue tokens with a short, validated exp lifetime and reject tokens without a valid expiration claim.',
          cwe: 'CWE-613',
          owasp: 'A07:2021',
        }, `${jwt.fingerprint}:missing-exp`));
      } else if (expiration.farFuture) {
        findings.push(createFinding({
          probe: 'jwt-analysis',
          severity: 'low',
          confidence: 'high',
          title: 'JWT expiration is far in the future',
          description: 'The exp claim is more than 365 days beyond the scan time, creating a long-lived credential if the token is accepted.',
          url: evidence.url,
          method: 'GET',
          requestEvidence: evidence.request,
          responseEvidence: `${evidence.source} ${expiration.value}`,
          remediation: 'Shorten token lifetimes, use refresh-token rotation where appropriate, and enforce exp on every protected request.',
          cwe: 'CWE-613',
          owasp: 'A07:2021',
        }, `${jwt.fingerprint}:far-future-exp`));
      }

      const claims = authorizationClaims(jwt.payload);
      if (claims.roleClaims.length > 0) {
        const privileged = claims.privileged.length > 0;
        findings.push(createFinding({
          probe: 'jwt-analysis',
          severity: privileged ? 'low' : 'info',
          confidence: 'high',
          title: privileged ? 'JWT contains privileged authorization claims' : 'JWT contains role or authorization claims',
          description: 'The token carries client-visible authorization claims. Their presence is not itself a bypass; the server must verify the token signature and derive authorization only from trusted claims.',
          url: evidence.url,
          method: 'GET',
          requestEvidence: evidence.request,
          responseEvidence: `${evidence.source} roleClaims=${claims.roleClaims.join(',')} privilegedClaims=${claims.privileged.join(',') || 'none'}`,
          remediation: 'Validate the signature, issuer, audience, and expiration before trusting role claims, and apply server-side object-level authorization.',
          owasp: 'A01:2021',
        }, `${jwt.fingerprint}:authorization-claims:${privileged ? 'privileged' : 'standard'}`));
      }
    }

    return findings.sort((left, right) => left.id.localeCompare(right.id));
  },
};
