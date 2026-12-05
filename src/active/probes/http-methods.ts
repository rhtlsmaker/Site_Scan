import { createFinding, probeRequest, requestEvidence, uniqueInScopeUrls } from '../probe.js';
import type {
  ActiveFinding,
  ActiveProbe,
  ActiveProbeContext,
} from '../types.js';

const TRACE_MARKER = 'ssx-trace-marker';
const DANGEROUS_METHODS = new Set([
  'PUT',
  'DELETE',
  'PATCH',
  'CONNECT',
  'MKCOL',
  'COPY',
  'MOVE',
]);
const STATE_CHANGING_METHODS = ['PUT', 'DELETE', 'PATCH'] as const;

function representativeTargets(context: ActiveProbeContext): string[] {
  const candidates = uniqueInScopeUrls(context, [
    context.options.targetUrl,
    ...context.discovery.directories,
    ...context.discovery.urls,
  ]);
  const byPath = new Map<string, string>();
  for (const candidate of candidates) {
    try {
      const url = new URL(candidate);
      url.search = '';
      url.hash = '';
      const key = `${url.origin}${url.pathname}`;
      if (!byPath.has(key)) byPath.set(key, url.toString());
    } catch {
      continue;
    }
  }

  const seed = new URL(context.options.targetUrl);
  seed.search = '';
  seed.hash = '';
  const seedUrl = seed.toString();
  const seedKey = `${seed.origin}${seed.pathname}`;
  byPath.delete(seedKey);
  const remaining = [...byPath.values()].sort((left, right) => left.localeCompare(right));
  const limit = context.options.intensity === 'light' ? 4 : context.options.intensity === 'normal' ? 6 : 8;
  return [seedUrl, ...remaining].slice(0, limit);
}

function parseAllowHeader(value: string | undefined): string[] {
  if (!value) return [];
  return [...new Set(value
    .split(',')
    .map((method) => method.trim().toUpperCase())
    .filter((method) => /^[A-Z][A-Z0-9_-]*$/.test(method)))]
    .sort((left, right) => left.localeCompare(right));
}

async function runTraceProbe(context: ActiveProbeContext, url: string): Promise<ActiveFinding | null> {
  const response = await probeRequest(context, url, {
    method: 'TRACE',
    headers: { 'x-ssx-trace': TRACE_MARKER },
    followRedirects: false,
  });
  context.report('http-methods');
  if (!response || response.status !== 200) return null;

  const echoedBody = response.body.toLowerCase();
  if (!echoedBody.includes(TRACE_MARKER) || !/x-ssx-trace\s*:/i.test(response.body)) return null;
  return createFinding({
    probe: 'http-methods',
    severity: 'medium',
    confidence: 'high',
    title: 'TRACE method echoes the request',
    description: 'The server returned HTTP 200 and echoed the TRACE marker header. TRACE can expose request metadata in cross-site tracing scenarios.',
    url,
    method: 'TRACE',
    requestEvidence: requestEvidence('TRACE', url, `X-SSX-Trace: ${TRACE_MARKER}`),
    responseEvidence: `status=200 echoedHeader=X-SSX-Trace marker=${TRACE_MARKER}`,
    remediation: 'Disable TRACE at the web server or application gateway and return 405 for TRACE requests.',
    cwe: 'CWE-200',
    owasp: 'A05:2021',
  }, 'trace-echo');
}

export const httpMethodsProbe: ActiveProbe = {
  name: 'http-methods',
  async run(context) {
    const findings: ActiveFinding[] = [];
    const targets = representativeTargets(context);

    for (const url of targets) {
      const response = await probeRequest(context, url, {
        method: 'OPTIONS',
        followRedirects: false,
      });
      context.report('http-methods');
      if (!response) continue;
      const allowed = parseAllowHeader(response.headers.allow);
      const dangerous = allowed.filter((method) => DANGEROUS_METHODS.has(method));
      if (dangerous.length === 0) continue;
      const hasWriteMethod = dangerous.some((method) => ['PUT', 'DELETE', 'PATCH', 'CONNECT'].includes(method));
      findings.push(createFinding({
        probe: 'http-methods',
        severity: hasWriteMethod ? 'high' : 'medium',
        confidence: 'medium',
        title: 'Dangerous HTTP methods advertised',
        description: `The Allow header advertises potentially dangerous methods: ${dangerous.join(', ')}. Advertisement alone does not prove that an unauthenticated state change will succeed.`,
        url,
        method: 'OPTIONS',
        requestEvidence: requestEvidence('OPTIONS', url),
        responseEvidence: `status=${response.status} Allow=${allowed.join(', ')}`,
        remediation: 'Restrict HTTP methods to those required by the application, enforce authorization on every method, and disable unused WebDAV or proxy methods.',
        cwe: 'CWE-749',
        owasp: 'A05:2021',
      }, `allow:${dangerous.join(',')}`));
    }

    if (context.options.intensity === 'aggressive') {
      const seed = new URL(context.options.targetUrl);
      seed.search = '';
      seed.hash = '';
      const traceFinding = await runTraceProbe(context, seed.toString());
      if (traceFinding) findings.push(traceFinding);
    }

    if (context.options.destructive) {
      const seed = new URL(context.options.targetUrl);
      seed.search = '';
      seed.hash = '';
      for (const method of STATE_CHANGING_METHODS) {
        const body = method === 'DELETE' ? undefined : '{"ssx":"active-method-probe"}';
        const response = await probeRequest(context, seed.toString(), {
          method,
          headers: body ? { 'content-type': 'application/json' } : undefined,
          body,
          followRedirects: false,
        });
        context.report('http-methods');
        if (!response) continue;
        const accepted = response.status >= 200 && response.status < 300;
        const routed = [400, 409, 415, 422].includes(response.status);
        if (!accepted && !routed) continue;
        findings.push(createFinding({
          probe: 'http-methods',
          severity: 'high',
          confidence: accepted ? 'high' : 'medium',
          title: `${method} method accepted by the application`,
          description: accepted
            ? `The destructive-mode ${method} request returned a successful status, indicating that the method is enabled.`
            : `The destructive-mode ${method} request reached application method handling rather than being rejected as unsupported.`,
          url: seed.toString(),
          method,
          requestEvidence: requestEvidence(method, seed.toString(), body ? 'content-type=application/json' : ''),
          responseEvidence: `status=${response.status} Allow=${parseAllowHeader(response.headers.allow).join(', ') || 'not-provided'}`,
          remediation: `Disable ${method} where it is not required and require authentication and object-level authorization before processing it.`,
          cwe: 'CWE-749',
          owasp: 'A05:2021',
        }, `destructive:${method}:${accepted ? 'accepted' : 'routed'}`));
      }
    }

    return findings.sort((left, right) => left.id.localeCompare(right.id));
  },
};
