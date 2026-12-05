import { createFinding, probeRequest, requestEvidence } from '../probe.js';
import type { ActiveFinding, ActiveProbe } from '../types.js';

const HOST_MARKER = 'ssx-host.invalid';
const HOST_HEADERS = [
  { name: 'X-Forwarded-Host', value: HOST_MARKER },
  { name: 'X-Host', value: HOST_MARKER },
  { name: 'Forwarded', value: `host=${HOST_MARKER}` },
] as const;

export const hostHeaderInjectionProbe: ActiveProbe = {
  name: 'host-header-injection',
  async run(context) {
    if (context.options.intensity !== 'aggressive') return [];
    const findings: ActiveFinding[] = [];

    for (const header of HOST_HEADERS) {
      const response = await probeRequest(context, context.options.targetUrl, {
        method: 'GET',
        headers: { [header.name]: header.value },
        followRedirects: false,
      });
      context.report('host-header-injection');
      if (!response) continue;

      const location = response.headers.location ?? '';
      const redirect = response.status >= 300 && response.status < 400;
      const locationReflection = location.toLowerCase().includes(HOST_MARKER);
      const bodyReflection = response.body.toLowerCase().includes(HOST_MARKER);
      if (!locationReflection && !bodyReflection) continue;

      const channels = [locationReflection ? 'Location' : '', bodyReflection ? 'body' : ''].filter(Boolean);
      findings.push(createFinding({
        probe: 'host-header-injection',
        severity: redirect && locationReflection ? 'high' : 'medium',
        confidence: 'high',
        title: `${header.name} host override reflected in ${channels.join(' and ')}`,
        description: redirect && locationReflection
          ? 'The server used the supplied host-override marker when constructing a redirect. This can enable host-header poisoning of generated links or redirects.'
          : 'The server reflected the supplied host-override marker in the response. Generated absolute links, redirect metadata, or cached content may be influenced where this value is trusted.',
        url: context.options.targetUrl,
        method: 'GET',
        requestEvidence: requestEvidence('GET', context.options.targetUrl, `${header.name}: ${header.value}`),
        responseEvidence: `status=${response.status} header=${header.name} reflectedIn=${channels.join(',')} marker=${HOST_MARKER}${locationReflection ? ' locationContainsMarker=true' : ''}${bodyReflection ? ' bodyContainsMarker=true' : ''}`,
        remediation: 'Ignore untrusted host-override headers or validate them against an explicit host allowlist. Build redirects and absolute URLs from trusted server configuration.',
        cwe: 'CWE-644',
        owasp: 'A05:2021',
      }, `header:${header.name}:reflection:${channels.join(',')}`));
    }

    return findings.sort((left, right) => left.id.localeCompare(right.id));
  },
};
