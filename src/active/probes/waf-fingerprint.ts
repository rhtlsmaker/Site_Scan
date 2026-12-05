import { createFinding, probeRequest, requestEvidence } from '../probe.js';
import type { ActiveConfidence, ActiveFinding, ActiveProbe, ActiveResponse } from '../types.js';

type WafVendor = 'Cloudflare' | 'Akamai' | 'Imperva/Incapsula' | 'AWS WAF' | 'Sucuri' | 'F5 BIG-IP' | 'ModSecurity' | 'Wallarm' | 'Fastly';
type SignatureSource = 'header' | 'cookie' | 'body';

interface HeaderSignature {
  name: RegExp;
  value?: RegExp;
  confidence: ActiveConfidence;
  evidence: string;
}

interface PatternSignature {
  pattern: RegExp;
  confidence: ActiveConfidence;
  evidence: string;
}

interface VendorRule {
  vendor: WafVendor;
  headers: HeaderSignature[];
  cookies: PatternSignature[];
  body: PatternSignature[];
}

interface VendorMatch {
  confidence: ActiveConfidence;
  sources: Set<SignatureSource>;
  evidence: Set<string>;
}

function header(name: RegExp, value: RegExp | undefined, confidence: ActiveConfidence, evidence: string): HeaderSignature {
  return { name, value, confidence, evidence };
}

function pattern(patternValue: RegExp, confidence: ActiveConfidence, evidence: string): PatternSignature {
  return { pattern: patternValue, confidence, evidence };
}

const VENDOR_RULES: VendorRule[] = [
  {
    vendor: 'Cloudflare',
    headers: [
      header(/^server$/i, /\bcloudflare(?:-nginx)?\b/i, 'high', 'Cloudflare Server header'),
      header(/^cf-ray$/i, undefined, 'high', 'CF-Ray header'),
      header(/^cf-cache-status$/i, undefined, 'high', 'CF-Cache-Status header'),
      header(/^cf-request-id$/i, undefined, 'high', 'CF-Request-ID header'),
      header(/^cf-apo-via$/i, undefined, 'high', 'Cloudflare APO header'),
    ],
    cookies: [
      pattern(/^__cf_bm$/i, 'high', '__cf_bm cookie'),
      pattern(/^cf_clearance$/i, 'high', 'cf_clearance cookie'),
      pattern(/^__cflb$/i, 'high', '__cflb cookie'),
      pattern(/^__cfwaitingroom$/i, 'high', 'Cloudflare waiting-room cookie'),
    ],
    body: [
      pattern(/attention required!\s*\|\s*cloudflare/i, 'high', 'Cloudflare block page'),
      pattern(/cloudflare\s+ray\s+id/i, 'high', 'Cloudflare Ray ID page'),
      pattern(/cloudflare-nginx/i, 'high', 'cloudflare-nginx body marker'),
      pattern(/error\s*(?:code\s*)?1020[\s\S]{0,200}cloudflare/i, 'high', 'Cloudflare error 1020 page'),
    ],
  },
  {
    vendor: 'Akamai',
    headers: [
      header(/^server$/i, /\bakamaighost\b/i, 'high', 'AkamaiGHost Server header'),
      header(/^x-akamai-/i, undefined, 'high', 'X-Akamai header'),
      header(/^akamai-/i, undefined, 'high', 'Akamai metadata header'),
      header(/^x-cache$/i, /\bakamai/i, 'high', 'Akamai X-Cache header'),
    ],
    cookies: [
      pattern(/^ak_bmsc$/i, 'high', 'ak_bmsc cookie'),
      pattern(/^bm_sv$/i, 'high', 'bm_sv cookie'),
      pattern(/^bm_sz$/i, 'high', 'bm_sz cookie'),
      pattern(/^_abck$/i, 'high', 'Akamai _abck cookie'),
      pattern(/^bm_(?:mi|so)$/i, 'high', 'Akamai bot-manager cookie'),
    ],
    body: [
      pattern(/akamaighost/i, 'high', 'AkamaiGHost body marker'),
      pattern(/akamai\s+technologies/i, 'high', 'Akamai Technologies block page'),
      pattern(/access denied[\s\S]{0,300}reference\s*#[0-9a-f.]+/i, 'medium', 'Akamai-style access-denied reference'),
    ],
  },
  {
    vendor: 'Imperva/Incapsula',
    headers: [
      header(/^x-iinfo$/i, undefined, 'high', 'X-Iinfo header'),
      header(/^x-cdn$/i, /incapsula|imperva/i, 'high', 'Incapsula X-CDN header'),
      header(/^x-imperva-/i, undefined, 'high', 'Imperva header'),
      header(/^x-incap(?:sula)?-/i, undefined, 'high', 'Incapsula header'),
    ],
    cookies: [
      pattern(/^incap_ses_/i, 'high', 'incap_ses cookie'),
      pattern(/^visid_incap_/i, 'high', 'visid_incap cookie'),
      pattern(/^nlbi_\d+/i, 'high', 'Incapsula NLBI cookie'),
      pattern(/^reese84$/i, 'high', 'Imperva reese84 cookie'),
      pattern(/^utmvc$/i, 'medium', 'Imperva utmvc cookie'),
    ],
    body: [
      pattern(/_incapsula_resource/i, 'high', 'Incapsula resource script'),
      pattern(/incapsula\s+incident\s+id/i, 'high', 'Incapsula incident page'),
      pattern(/imperva\s+(?:inc\.|securesphere|waf)/i, 'high', 'Imperva block page'),
      pattern(/request\s+unsuccessful[\s\S]{0,200}incapsula/i, 'high', 'Incapsula unsuccessful-request page'),
    ],
  },
  {
    vendor: 'AWS WAF',
    headers: [
      header(/^x-amz(?:n)?-waf-/i, undefined, 'high', 'AWS WAF response header'),
    ],
    cookies: [
      pattern(/^aws-waf-token(?:$|-)/i, 'high', 'aws-waf-token cookie'),
    ],
    body: [
      pattern(/aws\s*waf/i, 'high', 'AWS WAF body marker'),
      pattern(/aws-waf-token/i, 'high', 'AWS WAF token challenge'),
      pattern(/awswafintegration/i, 'high', 'AWS WAF challenge integration'),
      pattern(/request\s+blocked[\s\S]{0,200}(?:amazon|aws)/i, 'medium', 'AWS request-blocked page'),
    ],
  },
  {
    vendor: 'Sucuri',
    headers: [
      header(/^server$/i, /sucuri|sucuri\/cloudproxy/i, 'high', 'Sucuri Server header'),
      header(/^x-sucuri-/i, undefined, 'high', 'X-Sucuri header'),
    ],
    cookies: [
      pattern(/^sucuri_cloudproxy_uuid/i, 'high', 'Sucuri cloudproxy cookie'),
      pattern(/^sucuri_/i, 'medium', 'Sucuri cookie'),
    ],
    body: [
      pattern(/sucuri\s+website\s+firewall/i, 'high', 'Sucuri Website Firewall page'),
      pattern(/sucuri_cloudproxy_uuid/i, 'high', 'Sucuri cloudproxy body marker'),
      pattern(/access\s+denied\s*-\s*sucuri/i, 'high', 'Sucuri access-denied page'),
      pattern(/questions@sucuri\.net/i, 'high', 'Sucuri block-page contact'),
    ],
  },
  {
    vendor: 'F5 BIG-IP',
    headers: [
      header(/^server$/i, /\bbig-?ip\b/i, 'high', 'BIG-IP Server header'),
      header(/^x-wa-info$/i, undefined, 'high', 'F5 ASM X-WA-Info header'),
      header(/^x-(?:bigip|big-ip|f5)-/i, undefined, 'high', 'F5 BIG-IP header'),
    ],
    cookies: [
      pattern(/^bigipserver/i, 'high', 'BIGipServer persistence cookie'),
      pattern(/^ts[0-9a-f]{3,}$/i, 'medium', 'F5 ASM TS cookie'),
      pattern(/^(?:mrhsession|lastmrh_session|f5_st|f5_ht)/i, 'high', 'F5 session cookie'),
    ],
    body: [
      pattern(/\bf5\s+networks\b/i, 'high', 'F5 Networks body marker'),
      pattern(/\bbig-ip\b/i, 'high', 'BIG-IP body marker'),
      pattern(/the\s+requested\s+url\s+was\s+rejected[\s\S]{0,250}support\s+id/i, 'high', 'F5 ASM rejected-URL page'),
    ],
  },
  {
    vendor: 'ModSecurity',
    headers: [
      header(/^server$/i, /mod_?security|modsecurity/i, 'high', 'ModSecurity Server header'),
      header(/^x-mod-?security/i, undefined, 'high', 'ModSecurity response header'),
      header(/^x-modsec-/i, undefined, 'high', 'ModSec response header'),
    ],
    cookies: [
      pattern(/^modsec(?:urity)?_/i, 'medium', 'ModSecurity cookie'),
    ],
    body: [
      pattern(/mod_?security|modsecurity/i, 'high', 'ModSecurity body marker'),
      pattern(/this\s+error\s+was\s+generated\s+by\s+mod_security/i, 'high', 'ModSecurity error page'),
      pattern(/owasp\s+(?:core\s+rule\s+set|crs)/i, 'medium', 'OWASP CRS block page'),
    ],
  },
  {
    vendor: 'Wallarm',
    headers: [
      header(/^server$/i, /\bwallarm\b/i, 'high', 'Wallarm Server header'),
      header(/^x-wallarm-/i, undefined, 'high', 'X-Wallarm header'),
    ],
    cookies: [
      pattern(/^wallarm(?:_|$)/i, 'high', 'Wallarm cookie'),
    ],
    body: [
      pattern(/blocked\s+by\s+wallarm/i, 'high', 'Wallarm block page'),
      pattern(/wallarm\s+(?:waf|node|request)/i, 'high', 'Wallarm response marker'),
      pattern(/\bwallarm\b/i, 'low', 'Wallarm body marker'),
    ],
  },
  {
    vendor: 'Fastly',
    headers: [
      header(/^server$/i, /\bfastly\b/i, 'high', 'Fastly Server header'),
      header(/^x-fastly-/i, undefined, 'high', 'X-Fastly header'),
      header(/^fastly-/i, undefined, 'high', 'Fastly metadata header'),
      header(/^x-served-by$/i, /\bcache-[a-z0-9-]+/i, 'medium', 'Fastly cache node header'),
      header(/^via$/i, /\bvarnish\b/i, 'low', 'Varnish Via header'),
    ],
    cookies: [
      pattern(/^fastly(?:_|$)/i, 'medium', 'Fastly cookie'),
    ],
    body: [
      pattern(/fastly\s+error:/i, 'high', 'Fastly error page'),
      pattern(/fastly\.com/i, 'medium', 'Fastly domain in response'),
      pattern(/\bfastly\b/i, 'low', 'Fastly body marker'),
    ],
  },
];

const CONFIDENCE_RANK: Record<ActiveConfidence, number> = { low: 1, medium: 2, high: 3 };

function cookieNames(response: ActiveResponse): string[] {
  return [...new Set(response.setCookie.map((cookie) => {
    const pair = cookie.split(';', 1)[0] ?? '';
    const separator = pair.indexOf('=');
    return (separator === -1 ? pair : pair.slice(0, separator)).trim();
  }).filter(Boolean))].sort();
}

function mergedConfidence(match: VendorMatch): ActiveConfidence {
  const highest = match.confidence;
  if (highest === 'medium' && match.sources.size >= 2) return 'high';
  if (highest === 'low' && match.sources.size >= 2) return 'medium';
  return highest;
}

function detect(response: ActiveResponse): Map<WafVendor, VendorMatch> {
  const matches = new Map<WafVendor, VendorMatch>();
  const addMatch = (rule: VendorRule, source: SignatureSource, confidence: ActiveConfidence, evidence: string): void => {
    const current = matches.get(rule.vendor) ?? {
      confidence: 'low' as ActiveConfidence,
      sources: new Set<SignatureSource>(),
      evidence: new Set<string>(),
    };
    if (CONFIDENCE_RANK[confidence] > CONFIDENCE_RANK[current.confidence]) current.confidence = confidence;
    current.sources.add(source);
    current.evidence.add(evidence);
    matches.set(rule.vendor, current);
  };

  const headers = Object.entries(response.headers).sort(([left], [right]) => left.localeCompare(right));
  const cookies = cookieNames(response);
  for (const rule of VENDOR_RULES) {
    for (const signature of rule.headers) {
      for (const [name, value] of headers) {
        if (!signature.name.test(name) || (signature.value && !signature.value.test(value))) continue;
        const safeValue = /token|secret|authorization|cookie/i.test(name) ? '[REDACTED]' : value.slice(0, 100);
        addMatch(rule, 'header', signature.confidence, `${signature.evidence}: ${name}=${safeValue}`);
      }
    }
    for (const signature of rule.cookies) {
      for (const name of cookies) {
        if (signature.pattern.test(name)) addMatch(rule, 'cookie', signature.confidence, `${signature.evidence}: ${name}=[REDACTED]`);
      }
    }
    if (response.status >= 400) {
      for (const signature of rule.body) {
        if (signature.pattern.test(response.body)) addMatch(rule, 'body', signature.confidence, signature.evidence);
      }
    }
  }
  return matches;
}

export const wafFingerprintProbe: ActiveProbe = {
  name: 'waf-fingerprint',
  async run(context) {
    const response = await probeRequest(context, context.options.targetUrl, {
      method: 'GET',
      headers: { accept: 'text/html,application/xhtml+xml,application/json;q=0.8,*/*;q=0.5' },
      followRedirects: false,
    });
    context.report('waf-fingerprint');
    if (!response) return [];

    const findings: ActiveFinding[] = [];
    const detected = detect(response);
    for (const rule of VENDOR_RULES) {
      const match = detected.get(rule.vendor);
      if (!match) continue;
      const confidence = mergedConfidence(match);
      findings.push(createFinding({
        probe: 'waf-fingerprint',
        severity: 'info',
        confidence,
        title: `WAF fingerprint: ${rule.vendor}`,
        description: `${rule.vendor} was fingerprinted from ${[...match.sources].sort().join(', ')} signatures. This identifies an edge security or delivery technology and does not by itself indicate a bypass.`,
        url: response.url,
        method: 'GET',
        requestEvidence: requestEvidence('GET', context.options.targetUrl, 'benign-fingerprint-request'),
        responseEvidence: `status=${response.status} ${[...match.evidence].sort().join(' | ')}`,
        remediation: 'Retain current WAF and CDN configuration, monitor block events, and do not rely on fingerprint obscurity as a security control.',
      }, `vendor:${rule.vendor}`));
    }
    return findings.sort((left, right) => left.id.localeCompare(right.id));
  },
};
