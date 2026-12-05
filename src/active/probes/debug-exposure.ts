import type {
  ActiveConfidence,
  ActiveFinding,
  ActiveProbe,
  ActiveProbeContext,
  ActiveResponse,
  ActiveSeverity,
} from '../types.js';
import {
  createFinding,
  probeRequest,
  requestEvidence,
  responseEvidence,
  uniqueInScopeUrls,
} from '../probe.js';

interface DebugMatch {
  kind: 'framework-debug' | 'sql-error' | 'stack-trace' | 'source-path';
  title: string;
  severity: ActiveSeverity;
  confidence: ActiveConfidence;
  evidence: string;
  description: string;
  remediation: string;
  cwe: string;
}

const SQL_SIGNATURES = [
  /SQL syntax.*MySQL/i,
  /Warning:\s*(?:mysql|mysqli|pg_|sqlite|oci|sqlsrv)_[\s\S]{0,160}/i,
  /mysqli_sql_exception/i,
  /PostgreSQL.*ERROR|pg_query\(\).*ERROR|PG::SyntaxError/i,
  /SQLite(?:3)?(?:::|Exception|Error)|SQLITE_ERROR/i,
  /ORA-\d{5}/i,
  /Microsoft OLE DB Provider for SQL Server|SqlException|Unclosed quotation mark after the character string/i,
  /SQLSTATE\[[0-9A-Z]{5}\]|PDOException/i,
] as const;

const FRAMEWORK_DEBUG_SIGNATURES = [
  /You're seeing this error because you have DEBUG\s*=\s*True/i,
  /The debugger caught an exception in your WSGI application|werkzeug\.debug|Werkzeug Debugger/i,
  /Whoops, looks like something went wrong|facade\\ignition|Ignition\s*\|/i,
  /Symfony\\Component\\(?:Debug|ErrorHandler)|_profiler\/[^"'\s<]+/i,
  /Action Controller: Exception caught|Rails\.root:\s*\S+/i,
  /Server Error in ['"]?\/['"]? Application|ASP\.NET.*Development Server|System\.Web\.HttpException/i,
  /Phalcon\\Debug|ThinkPHP.*Trace|Yii Debugger|Laravel Telescope/i,
] as const;

const STACK_SIGNATURES = [
  /Traceback \(most recent call last\):/i,
  /(?:^|\n)\s*File\s+["'][^"']+["'],\s+line\s+\d+/i,
  /(?:^|\n)\s*at\s+[\w.$]+\([^)\r\n]*\.(?:java|kt|scala):\d+\)/,
  /(?:^|\n)\s*at\s+(?:[\w$.<>]+\s+)?\(?[^\r\n)]*\.(?:js|mjs|cjs|ts):\d+:\d+\)?/,
  /(?:^|\n)\s*at\s+[\w.$]+\([^)]*\.cs:line\s+\d+\)/i,
  /PHP (?:Fatal error|Parse error|Warning|Notice|Deprecated):|Stack trace:\s*(?:\r?\n)#0/i,
  /(?:^|\n)\s*#\d+\s+[^\r\n]*(?:\.php|\.rb|\.py|\.js|\.cs)\(?\d*/i,
  /(?:NoMethodError|NameError|ActionView::Template::Error).*\.rb:\d+/i,
  /goroutine\s+\d+\s+\[[^\]]+\]:[\s\S]{0,500}\.go:\d+/i,
  /(?:NullReferenceException|NullPointerException|IndexOutOfBoundsException|RuntimeError|UnhandledPromiseRejection)/i,
] as const;

function sourcePath(body: string): string | null {
  const windows = /[A-Za-z]:\\(?:[^\s<>"'|:*?\\]+\\)+[^\s<>"'|:*?]+\.(?:php[0-9]?|phtml|jsp|java|py|rb|js|mjs|cjs|ts|cs|aspx?|config)(?::\d+|(?::line)?\s+\d+)?/i.exec(body);
  if (windows) return windows[0];
  const unix = /\/(?:var\/www|srv\/www|home\/[^\s/]+|Users\/[^\s/]+|usr\/(?:local\/)?(?:src|lib|share)|opt|app|srv)\/[^\s<>"']+?\.(?:php[0-9]?|phtml|jsp|java|py|rb|js|mjs|cjs|ts|cs|aspx?|go)(?::\d+(?::\d+)?|\s+on\s+line\s+\d+)?/i.exec(body);
  return unix?.[0] ?? null;
}

function matchDebug(response: ActiveResponse): DebugMatch | null {
  const body = response.body;
  if (!body.trim()) return null;
  if (FRAMEWORK_DEBUG_SIGNATURES.some((signature) => signature.test(body))) {
    return {
      kind: 'framework-debug',
      title: 'Framework debug output exposed',
      severity: 'high',
      confidence: 'high',
      evidence: 'Response contains an explicit framework development/debug mode or diagnostic interface signature.',
      description: 'A malformed request produced framework-specific debugging output intended for development environments.',
      remediation: 'Disable framework debug mode, interactive debuggers, profilers, and detailed error pages in production; use generic client errors and protected server-side logging.',
      cwe: 'CWE-489',
    };
  }
  if (SQL_SIGNATURES.some((signature) => signature.test(body))) {
    return {
      kind: 'sql-error',
      title: 'Database error details exposed',
      severity: 'medium',
      confidence: 'high',
      evidence: 'Response contains a database vendor, driver, SQLSTATE, or SQL syntax error signature; query details omitted.',
      description: 'The application returned database exception details in response to a malformed request.',
      remediation: 'Handle database exceptions at the application boundary, return generic errors, and keep detailed diagnostics in access-controlled logs.',
      cwe: 'CWE-209',
    };
  }
  if (STACK_SIGNATURES.some((signature) => signature.test(body))) {
    return {
      kind: 'stack-trace',
      title: 'Application stack trace exposed',
      severity: 'medium',
      confidence: 'high',
      evidence: 'Response contains language- or framework-specific stack frames, exception types, or source line numbers.',
      description: 'The server returned internal exception and call-stack details rather than a generic error response.',
      remediation: 'Disable stack traces in production responses and capture exception details only in protected server-side logs.',
      cwe: 'CWE-209',
    };
  }
  const path = sourcePath(body);
  if (path && (response.status >= 400 || /(?:error|exception|warning|failed|line\s+\d+)/i.test(body))) {
    return {
      kind: 'source-path',
      title: 'Server source path exposed',
      severity: 'low',
      confidence: 'medium',
      evidence: `Error response reveals a server-side source path: ${path.slice(0, 240)}`,
      description: 'An error response discloses the application filesystem layout and source-file location.',
      remediation: 'Use generic production error pages and prevent filesystem paths from being included in HTTP responses.',
      cwe: 'CWE-209',
    };
  }
  return null;
}

function withDebugQuery(rawUrl: string, parameter: string, value: string): string {
  const url = new URL(rawUrl);
  url.searchParams.set(parameter, value);
  return url.toString();
}

function rootUrl(targetUrl: string, pathname: string): string {
  return new URL(pathname, new URL(targetUrl).origin).toString();
}

function requestTargets(context: ActiveProbeContext): string[] {
  const target = context.options.targetUrl;
  const targets = [
    rootUrl(target, '/__ssx_missing_5f6b7c8d__/'),
    rootUrl(target, '/__ssx_missing_5f6b7c8d__/%00'),
    withDebugQuery(target, 'ssx_debug', '\u0000\'"<'),
    withDebugQuery(target, 'ssx_debug[]', '\u0000'),
    rootUrl(target, '/__ssx_missing_5f6b7c8d__/index.php'),
  ];
  const discovered = uniqueInScopeUrls(context, context.discovery.urls)
    .filter((url) => url !== target)
    .slice(0, context.options.intensity === 'aggressive' ? 3 : 1);
  for (const url of discovered) targets.push(withDebugQuery(url, 'ssx_debug[]', '\u0000'));
  if (context.options.intensity === 'aggressive') {
    targets.push(rootUrl(target, '/__ssx_missing_5f6b7c8d__/%2e%2e/%00'));
    targets.push(withDebugQuery(target, 'ssx_debug', '{{invalid:json}'));
  }
  return [...new Set(targets)];
}

function addFinding(
  findings: ActiveFinding[],
  reported: Set<string>,
  response: ActiveResponse,
  match: DebugMatch,
  requestedUrl: string,
): void {
  const canonical = new URL(response.url);
  canonical.hash = '';
  const key = `${canonical.toString()}|${match.kind}`;
  if (reported.has(key)) return;
  reported.add(key);
  findings.push(createFinding({
    probe: 'debug-exposure',
    severity: match.severity,
    confidence: match.confidence,
    title: match.title,
    description: match.description,
    url: response.url,
    method: 'GET',
    requestEvidence: requestEvidence('GET', requestedUrl),
    responseEvidence: responseEvidence(response, match.evidence),
    remediation: match.remediation,
    cwe: match.cwe,
    owasp: 'A05:2021-Security Misconfiguration',
  }, `${match.kind}:${canonical.pathname}`));
}

export const debugExposureProbe: ActiveProbe = {
  name: 'debug-exposure',
  async run(context: ActiveProbeContext): Promise<ActiveFinding[]> {
    context.report('debug-exposure');
    const findings: ActiveFinding[] = [];
    const reported = new Set<string>();
    const existingResponses = [...context.discovery.responses]
      .sort((left, right) => left.url.localeCompare(right.url))
      .slice(0, 24);
    for (const response of existingResponses) {
      const match = matchDebug(response);
      if (match) addFinding(findings, reported, response, match, response.url);
    }

    for (const url of requestTargets(context)) {
      const response = await probeRequest(context, url, {
        headers: { accept: 'text/html,application/xhtml+xml,application/json;q=0.8,text/plain;q=0.5' },
        followRedirects: false,
      });
      if (!response) continue;
      const match = matchDebug(response);
      if (match) addFinding(findings, reported, response, match, url);
    }
    return findings;
  },
};
