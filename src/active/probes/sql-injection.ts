import type { ActiveFinding, ActiveProbe, ActiveResponse } from '../types.js';
import {
  createFinding,
  getParameterTargets,
  normalizeBody,
  normalizedSimilarity,
  probeRequest,
  requestEvidence,
  responseEvidence,
  withQueryValue,
} from '../probe.js';

interface DatabaseErrorSignature {
  database: 'MySQL' | 'PostgreSQL' | 'Microsoft SQL Server' | 'Oracle' | 'SQLite';
  pattern: RegExp;
}

interface DatabaseErrorMatch {
  database: DatabaseErrorSignature['database'];
  text: string;
  index: number;
}

interface BooleanPair {
  name: string;
  trueValue: string;
  falseValue: string;
}

interface TimePayload {
  database: DatabaseErrorSignature['database'];
  value: string;
}

const DATABASE_ERROR_SIGNATURES: DatabaseErrorSignature[] = [
  { database: 'MySQL', pattern: /You have an error in your SQL syntax;?\s*check the manual that corresponds to your (?:MySQL|MariaDB) server version/i },
  { database: 'MySQL', pattern: /(?:MySQL Server|MySQLSyntaxErrorException|MySqlException|mysqli?_fetch|mysqli?_query|Warning:\s*mysqli?_)/i },
  { database: 'PostgreSQL', pattern: /(?:PostgreSQL[^\n]{0,100}ERROR|PSQLException|org\.postgresql\.util|pg_query\(\)|pg_exec\(\)|Warning:\s*pg_)/i },
  { database: 'PostgreSQL', pattern: /ERROR:\s*(?:syntax error at or near|unterminated quoted string at or near)/i },
  { database: 'Microsoft SQL Server', pattern: /(?:Microsoft SQL Server|SQL Server[^\n]{0,80}(?:Driver|error)|ODBC SQL Server Driver|System\.Data\.SqlClient|SqlException)/i },
  { database: 'Microsoft SQL Server', pattern: /(?:Unclosed quotation mark after the character string|Incorrect syntax near\s*(?:'|"|@|\w))/i },
  { database: 'Oracle', pattern: /(?:ORA-\d{4,5}|Oracle(?:\s+Database)?[^\n]{0,80}(?:Driver|Error)|OCIException|oci_execute\(\)|quoted string not properly terminated)/i },
  { database: 'SQLite', pattern: /(?:SQLite3?::|SQLite\.Exception|SQLiteException|sqlite3\.OperationalError|sqlite_error|SQLITE_ERROR|System\.Data\.SQLite)/i },
  { database: 'SQLite', pattern: /(?:unrecognized token:|near\s+"[^"\n]+":\s+syntax error|SQL logic error(?:\s+or missing database)?)/i },
];

const ERROR_PAYLOADS = [
  "'",
  '"',
  "')",
  "' OR '1'='1",
  "' OR '1'='1'-- ",
  "' OR '1'='1'#",
  '" OR "1"="1"-- ',
] as const;

const AGGRESSIVE_ERROR_PAYLOADS = [
  "') OR ('1'='1'-- ",
  "' OR '1'='1'/*",
] as const;

function errorInBody(body: string, baselineBody: string): DatabaseErrorMatch | null {
  for (const signature of DATABASE_ERROR_SIGNATURES) {
    const match = signature.pattern.exec(body);
    if (!match || match.index === undefined) continue;
    if (baselineBody.includes(match[0])) continue;
    return { database: signature.database, text: match[0], index: match.index };
  }
  return null;
}

function excerpt(body: string, index: number, length: number): string {
  return body.slice(Math.max(0, index - 100), Math.min(body.length, index + length + 180));
}

function sqlFinding(
  targetUrl: string,
  requestUrl: string,
  parameter: string,
  title: string,
  description: string,
  confidence: 'high' | 'medium',
  response: ActiveResponse,
  evidence: string,
  discriminator: string,
): ActiveFinding {
  return createFinding({
    probe: 'sql-injection',
    severity: 'high',
    confidence,
    title,
    description,
    url: targetUrl,
    method: 'GET',
    requestEvidence: requestEvidence('GET', requestUrl, `parameter=${parameter} non-destructive SQL probe`),
    responseEvidence: responseEvidence(response, evidence),
    remediation: 'Use parameterized queries or prepared statements with bound values for every SQL statement; do not concatenate request data into SQL. Apply allowlist validation for identifiers, use a least-privilege database account, and return generic errors without database details.',
    cwe: 'CWE-89',
    owasp: 'A03:2021-Injection',
  }, discriminator);
}

function parameterValue(url: string, parameter: string): string {
  return new URL(url).searchParams.get(parameter) ?? '1';
}

function booleanPairs(base: string, aggressive: boolean): BooleanPair[] {
  const pairs: BooleanPair[] = [
    {
      name: 'numeric AND predicate',
      trueValue: `${base} AND 1=1`,
      falseValue: `${base} AND 1=2`,
    },
    {
      name: 'single-quoted AND predicate',
      trueValue: `${base}' AND '1'='1'-- `,
      falseValue: `${base}' AND '1'='2'-- `,
    },
  ];
  if (aggressive) {
    pairs.push({
      name: 'double-quoted AND predicate',
      trueValue: `${base}" AND "1"="1"-- `,
      falseValue: `${base}" AND "1"="2"-- `,
    });
  }
  return pairs;
}

function comparableBody(body: string, injectedValues: string[]): string {
  let comparable = body;
  for (const value of [...injectedValues].sort((left, right) => right.length - left.length)) {
    if (!value) continue;
    comparable = comparable.split(value).join('<ssx-parameter>');
    const encoded = encodeURIComponent(value);
    if (encoded !== value) comparable = comparable.split(encoded).join('<ssx-parameter>');
    const htmlEncoded = value
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
    if (htmlEncoded !== value) comparable = comparable.split(htmlEncoded).join('<ssx-parameter>');
  }
  return normalizeBody(comparable);
}

function lengthDifference(left: string, right: string): number {
  const maximum = Math.max(left.length, right.length);
  return maximum === 0 ? 0 : Math.abs(left.length - right.length) / maximum;
}

function isBooleanDifferential(
  baseline: ActiveResponse,
  trueResponse: ActiveResponse,
  falseResponse: ActiveResponse,
  values: string[],
): { matched: boolean; baselineLength: number; trueLength: number; falseLength: number } {
  const baselineBody = comparableBody(baseline.body, values);
  const trueBody = comparableBody(trueResponse.body, values);
  const falseBody = comparableBody(falseResponse.body, values);
  const lengths = {
    baselineLength: baselineBody.length,
    trueLength: trueBody.length,
    falseLength: falseBody.length,
  };
  if (baseline.truncated || trueResponse.truncated || falseResponse.truncated) {
    return { matched: false, ...lengths };
  }
  if (baseline.status !== trueResponse.status || trueResponse.status !== falseResponse.status) {
    return { matched: false, ...lengths };
  }

  const trueMatchesBaseline = normalizedSimilarity(baselineBody, trueBody)
    && lengthDifference(baselineBody, trueBody) < 0.25;
  const branchesDiffer = !normalizedSimilarity(trueBody, falseBody);
  const falseDiffersFromBaseline = !normalizedSimilarity(baselineBody, falseBody);
  return {
    matched: trueMatchesBaseline && branchesDiffer && falseDiffersFromBaseline,
    ...lengths,
  };
}

function requiredDelayMs(baselineMs: number): number {
  return Math.max(250, baselineMs + 200, Math.ceil(baselineMs * 2.5));
}

function timePayloads(base: string): TimePayload[] {
  return [
    {
      database: 'MySQL',
      value: `${base} AND SLEEP(3)`,
    },
    {
      database: 'PostgreSQL',
      value: `${base} AND 1=(SELECT 1 FROM pg_sleep(3))`,
    },
    {
      database: 'Microsoft SQL Server',
      value: `${base};WAITFOR DELAY '0:0:3'-- `,
    },
    {
      database: 'Oracle',
      value: `${base} AND 1=DBMS_PIPE.RECEIVE_MESSAGE('SSX',3)`,
    },
  ];
}

export const sqlInjectionProbe: ActiveProbe = {
  name: 'sql-injection',
  async run(context) {
    const findings: ActiveFinding[] = [];
    const aggressive = context.options.intensity === 'aggressive';
    const errorPayloads = aggressive
      ? [...ERROR_PAYLOADS, ...AGGRESSIVE_ERROR_PAYLOADS]
      : ERROR_PAYLOADS;

    for (const target of getParameterTargets(context)) {
      const baseline = await probeRequest(context, target.url, { followRedirects: false });
      context.report('sql-injection');
      if (!baseline) continue;
      for (const payload of errorPayloads) {
        const requestUrl = withQueryValue(target.url, target.parameter, payload);
        const response = await probeRequest(context, requestUrl, { followRedirects: false });
        context.report('sql-injection');
        if (!response) continue;
        const databaseError = errorInBody(response.body, baseline.body);
        if (!databaseError) continue;
        findings.push(sqlFinding(
          target.url,
          requestUrl,
          target.parameter,
          `${databaseError.database} error-based SQL injection in parameter "${target.parameter}"`,
          `The ${target.parameter} parameter caused a new ${databaseError.database} error after a SQL metacharacter payload. Database syntax errors controlled by input indicate that the value reaches a SQL statement without safe parameter binding.`,
          'high',
          response,
          `database=${databaseError.database} signature=${databaseError.text}\n${excerpt(response.body, databaseError.index, databaseError.text.length)}`,
          `parameter:${target.parameter}|error:${databaseError.database}`,
        ));
        break;
      }

      const base = parameterValue(target.url, target.parameter);
      for (const pair of booleanPairs(base, aggressive)) {
        const trueUrl = withQueryValue(target.url, target.parameter, pair.trueValue);
        const falseUrl = withQueryValue(target.url, target.parameter, pair.falseValue);
        const trueResponse = await probeRequest(context, trueUrl, { followRedirects: false });
        context.report('sql-injection');
        if (!trueResponse) continue;
        const falseResponse = await probeRequest(context, falseUrl, { followRedirects: false });
        context.report('sql-injection');
        if (!falseResponse) continue;
        const comparison = isBooleanDifferential(
          baseline,
          trueResponse,
          falseResponse,
          [base, pair.trueValue, pair.falseValue],
        );
        if (!comparison.matched) continue;
        findings.push(sqlFinding(
          target.url,
          falseUrl,
          target.parameter,
          `Boolean-based SQL injection in parameter "${target.parameter}"`,
          `The ${pair.name} produced a true branch matching the baseline and a materially different false branch for the ${target.parameter} parameter after normalization. This consistent true/false differential indicates that injected SQL predicates alter query results.`,
          'medium',
          falseResponse,
          `true_request=${trueUrl}\ntrue_status=${trueResponse.status} false_status=${falseResponse.status} normalized_lengths=baseline:${comparison.baselineLength},true:${comparison.trueLength},false:${comparison.falseLength}\nfalse_branch=${falseResponse.body.slice(0, 240)}`,
          `parameter:${target.parameter}|boolean:${pair.name}`,
        ));
        break;
      }
      if (!aggressive) continue;

      for (const payload of timePayloads(base)) {
        const requestUrl = withQueryValue(target.url, target.parameter, payload.value);
        const response = await probeRequest(context, requestUrl, { followRedirects: false });
        context.report('sql-injection');
        if (!response) continue;
        const requiredDelay = requiredDelayMs(baseline.durationMs);
        if (response.durationMs < requiredDelay) continue;

        const confirmBaseline = await probeRequest(context, target.url, { followRedirects: false });
        context.report('sql-injection');
        if (!confirmBaseline) continue;
        const confirmResponse = await probeRequest(context, requestUrl, { followRedirects: false });
        context.report('sql-injection');
        if (!confirmResponse) continue;
        const confirmRequiredDelay = requiredDelayMs(Math.max(baseline.durationMs, confirmBaseline.durationMs));
        if (response.durationMs < confirmRequiredDelay || confirmResponse.durationMs < confirmRequiredDelay) continue;

        findings.push(sqlFinding(
          target.url,
          requestUrl,
          target.parameter,
          `Time-based SQL injection in parameter "${target.parameter}" (${payload.database})`,
          `The non-destructive ${payload.database} delay payload for ${target.parameter} took ${response.durationMs} ms and ${confirmResponse.durationMs} ms across two baseline-confirmed probes, compared with ${baseline.durationMs} ms and ${confirmBaseline.durationMs} ms baselines. The repeated database-controlled delay indicates that the input is evaluated as SQL.`,
          'medium',
          confirmResponse,
          `database=${payload.database} requested_delay_seconds=3 baseline_ms=${baseline.durationMs},${confirmBaseline.durationMs} observed_ms=${response.durationMs},${confirmResponse.durationMs} threshold_ms=${confirmRequiredDelay}`,
          `parameter:${target.parameter}|time:${payload.database}`,
        ));
        break;
      }
    }

    return findings.sort((left, right) => left.id.localeCompare(right.id));
  },
};
