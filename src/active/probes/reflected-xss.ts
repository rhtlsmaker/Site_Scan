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

type XssContext = 'HTML body' | 'HTML attribute' | 'script';

interface XssPayload {
  context: XssContext;
  technique: string;
  value: string;
}

function isInsideHtmlComment(body: string, index: number): boolean {
  return body.lastIndexOf('<!--', index) > body.lastIndexOf('-->', index);
}

function isInsideScript(body: string, index: number): boolean {
  let inside = false;
  const scriptTag = /<\/?script\b[^>]*>/gi;
  for (const match of body.slice(0, index).matchAll(scriptTag)) {
    inside = !match[0].startsWith('</');
  }
  return inside;
}

function contextAt(body: string, index: number): XssContext | null {
  if (index < 0 || isInsideHtmlComment(body, index)) return null;
  if (isInsideScript(body, index)) return 'script';
  const lastOpen = body.lastIndexOf('<', index);
  const lastClose = body.lastIndexOf('>', index);
  return lastOpen > lastClose ? 'HTML attribute' : 'HTML body';
}

function reflectedContexts(body: string, reflection: string, expected?: XssContext): XssContext[] {
  const contexts = new Set<XssContext>();
  let offset = 0;
  while (offset <= body.length - reflection.length && contexts.size < 8) {
    const index = body.indexOf(reflection, offset);
    if (index === -1) break;
    const context = contextAt(body, index);
    if (context && (!expected || context === expected)) contexts.add(context);
    offset = index + Math.max(1, reflection.length);
  }
  return [...contexts];
}

function payloadsFor(context: XssContext, canary: string, aggressive: boolean): XssPayload[] {
  if (context === 'HTML body') {
    const payloads: XssPayload[] = [{
      context,
      technique: 'HTML element injection',
      value: `${canary}</textarea></title><svg/onload=alert(1)>`,
    }];
    if (aggressive) {
      payloads.push({
        context,
        technique: 'event-handler element injection',
        value: `${canary}<img src=x onerror=alert(1)>`,
      });
    }
    return payloads;
  }

  if (context === 'HTML attribute') {
    const payloads: XssPayload[] = [
      {
        context,
        technique: 'double-quoted attribute breakout',
        value: `"${canary}" autofocus onfocus=alert(1) x="`,
      },
      {
        context,
        technique: 'single-quoted attribute breakout',
        value: `'${canary}' autofocus onfocus=alert(1) x='`,
      },
      {
        context,
        technique: 'unquoted attribute breakout',
        value: `${canary} autofocus onfocus=alert(1) x=`,
      },
    ];
    if (aggressive) {
      payloads.push(
        {
          context,
          technique: 'double-quoted tag breakout',
          value: `">${canary}<svg/onload=alert(1)>`,
        },
        {
          context,
          technique: 'single-quoted tag breakout',
          value: `'>${canary}<svg/onload=alert(1)>`,
        },
      );
    }
    return payloads;
  }

  const payloads: XssPayload[] = [{
    context,
    technique: 'script element breakout',
    value: `</script><script>alert(1)/*${canary}*/</script>`,
  }];
  if (aggressive) {
    payloads.push(
      {
        context,
        technique: 'single-quoted JavaScript string breakout',
        value: `';alert(1);//${canary}`,
      },
      {
        context,
        technique: 'double-quoted JavaScript string breakout',
        value: `";alert(1);//${canary}`,
      },
    );
  }
  return payloads;
}

function excerpt(body: string, reflection: string): string {
  const index = body.indexOf(reflection);
  if (index === -1) return body.slice(0, 350);
  return body.slice(Math.max(0, index - 100), Math.min(body.length, index + reflection.length + 100));
}

function xssFinding(
  requestUrl: string,
  parameter: string,
  response: ActiveResponse,
  payload: XssPayload,
): ActiveFinding {
  return createFinding({
    probe: 'reflected-xss',
    severity: 'high',
    confidence: 'high',
    title: `Reflected XSS in ${payload.context.toLowerCase()} parameter "${parameter}"`,
    description: `The ${parameter} parameter is reflected without output encoding in ${payload.context === 'script' ? 'a' : 'an'} ${payload.context} context. The ${payload.technique} payload was returned verbatim, allowing attacker-controlled markup or script to be interpreted by the browser.`,
    url: requestUrl,
    method: 'GET',
    requestEvidence: requestEvidence('GET', requestUrl, `parameter=${parameter} context=${payload.context} technique=${payload.technique}`),
    responseEvidence: responseEvidence(response, excerpt(response.body, payload.value)),
    remediation: 'Apply context-sensitive output encoding for HTML text, attributes, and JavaScript at every reflection point. Prefer safe DOM APIs and templating auto-escaping, avoid inserting untrusted data into executable contexts, validate expected input formats, and deploy a restrictive Content Security Policy as defense in depth.',
    cwe: 'CWE-79',
    owasp: 'A03:2021-Injection',
  }, `parameter:${parameter}|context:${payload.context}|technique:${payload.technique}`);
}

export const reflectedXssProbe: ActiveProbe = {
  name: 'reflected-xss',
  async run(context) {
    const findings: ActiveFinding[] = [];
    const aggressive = context.options.intensity === 'aggressive';

    for (const target of getParameterTargets(context)) {
      const canary = `ssx${randomBytes(8).toString('hex')}`;
      const canaryUrl = withQueryValue(target.url, target.parameter, canary);
      const canaryResponse = await probeRequest(context, canaryUrl, { followRedirects: false });
      context.report('reflected-xss');
      if (!canaryResponse) continue;

      const contexts = reflectedContexts(canaryResponse.body, canary);
      if (contexts.length === 0) continue;
      const confirmed = new Set<XssContext>();

      for (const reflectionContext of contexts) {
        for (const payload of payloadsFor(reflectionContext, canary, aggressive)) {
          if (confirmed.has(payload.context)) continue;
          const requestUrl = withQueryValue(target.url, target.parameter, payload.value);
          const response = await probeRequest(context, requestUrl, { followRedirects: false });
          context.report('reflected-xss');
          if (!response) continue;

          // Alphanumeric canaries survive encoders; requiring the complete context-breaking
          // sequence verbatim distinguishes executable reflection from encoded output.
          if (!response.body.includes(payload.value)) continue;
          const actualContexts = reflectedContexts(response.body, payload.value, payload.context);
          if (!actualContexts.includes(payload.context)) continue;

          findings.push(xssFinding(requestUrl, target.parameter, response, payload));
          confirmed.add(payload.context);
        }
      }
    }

    return findings.sort((left, right) => left.id.localeCompare(right.id));
  },
};
