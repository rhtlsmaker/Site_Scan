import { randomBytes } from 'node:crypto';
import type { ActiveFinding, ActiveProbe, ActiveResponse } from '../types.js';
import {
  createFinding,
  getParameterTargets,
  probeRequest,
  requestEvidence,
  responseEvidence,
  withQueryValue,
} from '../probe.js';

interface InjectedHeader {
  name: string;
  value: string;
}

function injectedHeader(response: ActiveResponse): InjectedHeader | null {
  for (const [name, value] of Object.entries(response.headers)) {
    if (name.toLowerCase() === 'x-ssx') return { name, value };
  }
  return null;
}

function crlfFinding(
  targetUrl: string,
  requestUrl: string,
  parameter: string,
  technique: string,
  marker: string,
  response: ActiveResponse,
  injected: InjectedHeader,
): ActiveFinding {
  return createFinding({
    probe: 'crlf-injection',
    severity: 'high',
    confidence: 'high',
    title: `CRLF response-header injection in parameter "${parameter}"`,
    description: `The ${parameter} parameter accepted an encoded carriage-return/line-feed sequence that created a new X-SSX response header containing the unique marker ${marker}. Response splitting can enable arbitrary response headers, cache poisoning, and browser-side content injection.`,
    url: targetUrl,
    method: 'GET',
    requestEvidence: requestEvidence('GET', requestUrl, `parameter=${parameter} technique=${technique} injected_header=X-SSX marker=${marker}`),
    responseEvidence: responseEvidence(response, `injected_header=${injected.name}: ${injected.value}`),
    remediation: 'Reject carriage-return and line-feed characters in every value used in an HTTP header, including percent-decoded and repeatedly decoded forms. Use framework header APIs that validate names and values, avoid reflecting request data into headers or redirect locations, and normalize input before validation.',
    cwe: 'CWE-113',
    owasp: 'A03:2021-Injection',
  }, `parameter:${parameter}|header:x-ssx`);
}

export const crlfInjectionProbe: ActiveProbe = {
  name: 'crlf-injection',
  async run(context) {
    if (context.options.intensity !== 'aggressive') return [];
    const findings: ActiveFinding[] = [];

    for (const target of getParameterTargets(context)) {
      const marker = `ssx${randomBytes(8).toString('hex')}`;
      const payloads = [
        {
          technique: 'URL-encoded CRLF',
          // URLSearchParams emits these characters as %0D%0A on the wire.
          value: `\r\nX-SSX: ${marker}`,
        },
        {
          technique: 'double-decoded CRLF',
          value: `%0d%0aX-SSX:%20${marker}`,
        },
        {
          technique: 'CRLF with terminating line',
          value: `\r\nX-SSX:${marker}\r\n`,
        },
      ];

      let confirmed = false;
      for (const payload of payloads) {
        if (confirmed) continue;
        const requestUrl = withQueryValue(target.url, target.parameter, payload.value);
        const response = await probeRequest(context, requestUrl, { followRedirects: false });
        context.report('crlf-injection');
        if (!response) continue;
        const injected = injectedHeader(response);
        if (!injected) continue;
        findings.push(crlfFinding(
          target.url,
          requestUrl,
          target.parameter,
          payload.technique,
          marker,
          response,
          injected,
        ));
        confirmed = true;
      }
    }

    return findings.sort((left, right) => left.id.localeCompare(right.id));
  },
};
