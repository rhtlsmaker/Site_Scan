import { createFinding, probeRequest, requestEvidence, uniqueInScopeUrls } from '../probe.js';
import type { ActiveFinding, ActiveProbe, ActiveProbeContext } from '../types.js';

type OriginKind = 'untrusted' | 'null' | 'same-site';

interface CorsObservation {
  origin: string;
  kind: OriginKind;
  status: number;
  acao: string;
  credentials: boolean;
  allowHeadersWildcard: boolean;
  exposeHeadersWildcard: boolean;
}

function targets(context: ActiveProbeContext): string[] {
  const seed = new URL(context.options.targetUrl);
  seed.hash = '';
  const candidates = uniqueInScopeUrls(context, [seed.toString(), ...context.discovery.urls]);
  const limit = context.options.intensity === 'light' ? 2 : context.options.intensity === 'normal' ? 3 : 5;
  return [seed.toString(), ...candidates.filter((url) => url !== seed.toString())].slice(0, limit);
}

function sameSiteLookingOrigin(seed: URL): string {
  const hostname = seed.hostname.replace(/^\[|\]$/g, '').replace(/\.$/, '');
  if (hostname.includes(':')) {
    return `https://${hostname.replace(/:/g, '-')}.ssx-cors.invalid`;
  }
  return `https://ssx-cors.${hostname}`;
}

function hasWildcardHeader(value: string | undefined): boolean {
  return Boolean(value?.split(',').some((entry) => entry.trim() === '*'));
}

function reflectedTitle(observations: CorsObservation[]): string {
  if (observations.length > 1) return 'CORS policy reflects multiple untrusted origins';
  if (observations[0]?.kind === 'null') return 'CORS policy trusts the null origin';
  if (observations[0]?.kind === 'same-site') return 'CORS policy trusts a same-site-looking origin';
  return 'CORS policy reflects an untrusted origin';
}

export const corsProbe: ActiveProbe = {
  name: 'cors',
  async run(context) {
    const findings: ActiveFinding[] = [];
    for (const url of targets(context)) {
      const seed = new URL(url);
      const origins: Array<{ value: string; kind: OriginKind }> = [
        { value: 'https://ssx-cors.invalid', kind: 'untrusted' },
        { value: 'null', kind: 'null' },
        { value: sameSiteLookingOrigin(seed), kind: 'same-site' },
      ];
      const observations: CorsObservation[] = [];

      for (const origin of origins) {
        const response = await probeRequest(context, url, {
          method: 'GET',
          headers: {
            origin: origin.value,
            accept: 'text/html,application/json;q=0.9,*/*;q=0.8',
          },
          followRedirects: false,
        });
        context.report('cors');
        if (!response) continue;
        observations.push({
          origin: origin.value,
          kind: origin.kind,
          status: response.status,
          acao: response.headers['access-control-allow-origin']?.trim() ?? '',
          credentials: response.headers['access-control-allow-credentials']?.trim().toLowerCase() === 'true',
          allowHeadersWildcard: hasWildcardHeader(response.headers['access-control-allow-headers']),
          exposeHeadersWildcard: hasWildcardHeader(response.headers['access-control-expose-headers']),
        });
      }

      const reflected = observations.filter((observation) => (
        observation.acao.length > 0 && observation.acao.toLowerCase() === observation.origin.toLowerCase()
      ));
      if (reflected.length > 0) {
        const credentials = reflected.some((observation) => observation.credentials);
        findings.push(createFinding({
          probe: 'cors',
          severity: credentials ? 'high' : 'medium',
          confidence: 'high',
          title: reflectedTitle(reflected),
          description: credentials
            ? 'The response reflects a caller-supplied origin and permits credentials. A matching browser origin may be able to read authenticated responses cross-origin.'
            : 'The response reflects a caller-supplied origin. A matching browser origin may be able to read responses that do not require ambient credentials.',
          url,
          method: 'GET',
          requestEvidence: requestEvidence('GET', url, `testedOrigins=${reflected.map((observation) => observation.origin).join(' | ')}`),
          responseEvidence: reflected.map((observation) => (
            `status=${observation.status} Origin=${observation.origin} ACAO=${observation.acao} ACAC=${observation.credentials ? 'true' : 'false'}`
          )).join(' | '),
          remediation: 'Use an explicit allowlist of fully qualified trusted origins. Do not reflect arbitrary or null origins, and only enable credentials where strictly required.',
          cwe: 'CWE-942',
          owasp: 'A05:2021',
        }, `reflected:${reflected.map((observation) => observation.kind).sort().join(',')}`));
      }

      const wildcard = observations.filter((observation) => observation.acao === '*');
      if (wildcard.length > 0) {
        const credentials = wildcard.some((observation) => observation.credentials);
        findings.push(createFinding({
          probe: 'cors',
          severity: 'low',
          confidence: 'high',
          title: credentials ? 'Wildcard CORS origin is combined with credential support' : 'Wildcard CORS origin permitted',
          description: credentials
            ? 'The policy emits Access-Control-Allow-Origin: * with Access-Control-Allow-Credentials: true. Browsers reject credentialed reads with a wildcard origin, but the policy still permits broad unauthenticated access and should be narrowed.'
            : 'The policy permits every origin to read non-credentialed browser responses. This is primarily a concern for responses intended to be origin-restricted.',
          url,
          method: 'GET',
          requestEvidence: requestEvidence('GET', url, `Origin=${wildcard[0]?.origin ?? 'https://ssx-cors.invalid'}`),
          responseEvidence: `status=${wildcard[0]?.status ?? 0} ACAO=* ACAC=${credentials ? 'true' : 'false'}`,
          remediation: 'Replace the wildcard with an explicit origin allowlist for non-public resources. Avoid combining wildcard origins with credential-related CORS headers.',
          cwe: 'CWE-942',
          owasp: 'A05:2021',
        }, 'wildcard-origin'));
      }

      const wildcardHeaders = observations.filter((observation) => (
        observation.allowHeadersWildcard || observation.exposeHeadersWildcard
      ));
      if (wildcardHeaders.length > 0) {
        const allow = wildcardHeaders.some((observation) => observation.allowHeadersWildcard);
        const expose = wildcardHeaders.some((observation) => observation.exposeHeadersWildcard);
        findings.push(createFinding({
          probe: 'cors',
          severity: 'info',
          confidence: 'high',
          title: 'Wildcard CORS header policy',
          description: `The response uses a wildcard in ${[allow ? 'Access-Control-Allow-Headers' : '', expose ? 'Access-Control-Expose-Headers' : ''].filter(Boolean).join(' and ')}. Wildcard semantics vary for credentialed requests and do not replace an explicit header allowlist.`,
          url,
          method: 'GET',
          requestEvidence: requestEvidence('GET', url, `Origin=${wildcardHeaders[0]?.origin ?? 'https://ssx-cors.invalid'}`),
          responseEvidence: `status=${wildcardHeaders[0]?.status ?? 0} allowHeadersWildcard=${allow} exposeHeadersWildcard=${expose}`,
          remediation: 'List only request and response headers required by the application instead of using CORS header wildcards.',
          cwe: 'CWE-942',
          owasp: 'A05:2021',
        }, `wildcard-headers:${allow}:${expose}`));
      }
    }

    return findings.sort((left, right) => left.id.localeCompare(right.id));
  },
};
