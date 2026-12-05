import type {
  ActiveFinding,
  ActiveProbe,
  ActiveProbeContext,
  ActiveResponse,
} from '../types.js';
import {
  createFinding,
  probeRequest,
  requestEvidence,
  responseEvidence,
} from '../probe.js';

const DOCUMENT_PATHS = [
  '/openapi.json',
  '/swagger.json',
  '/v3/api-docs',
  '/v2/api-docs',
  '/api-docs',
  '/swagger-ui.html',
  '/swagger-ui/',
  '/swagger/',
  '/swagger',
  '/docs',
  '/redoc',
  '/openapi.yaml',
  '/swagger.yaml',
  '/api-docs/',
  '/swagger-ui',
  '/swagger/index.html',
  '/openapi.yml',
  '/swagger.yml',
] as const;

const GRAPHQL_PATHS = ['/graphql', '/api/graphql', '/v1/graphql'] as const;
const GRAPHIQL_PATHS = ['/graphiql', ...GRAPHQL_PATHS] as const;
const INTROSPECTION_BODY = JSON.stringify({
  query: 'query SiteScanIntrospection { __schema { queryType { name } mutationType { name } subscriptionType { name } } }',
  operationName: 'SiteScanIntrospection',
});

type DocumentKind = 'openapi-json' | 'openapi-yaml' | 'swagger-ui' | 'redoc';

interface DocumentMatch {
  kind: DocumentKind;
  evidence: string;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function parseJson(body: string): unknown {
  try {
    return JSON.parse(body) as unknown;
  } catch {
    return undefined;
  }
}

function isHtml(response: ActiveResponse): boolean {
  const type = response.headers['content-type'] ?? '';
  return /text\/html|application\/xhtml\+xml/i.test(type) || /^\s*(?:<!doctype\s+html|<html\b)/i.test(response.body);
}

function openApiDocument(body: string): DocumentMatch | null {
  const parsed = parseJson(body);
  if (isRecord(parsed)) {
    const version = (typeof parsed.openapi === 'string' && /^\d+\.\d+(?:\.\d+)?(?:[-+].*)?$/.test(parsed.openapi))
      || (typeof parsed.swagger === 'string' && /^2\.0(?:[-+].*)?$/.test(parsed.swagger));
    const schemaShape = isRecord(parsed.paths)
      || isRecord(parsed.components)
      || isRecord(parsed.webhooks)
      || isRecord(parsed.definitions);
    if (version && schemaShape) {
      return {
        kind: 'openapi-json',
        evidence: 'JSON parses successfully and contains an OpenAPI/Swagger version with schema, component, or path definitions.',
      };
    }
  }

  const yamlVersion = /^\s*(?:openapi\s*:\s*["']?\d+\.\d+(?:\.\d+)?|swagger\s*:\s*["']?2\.0)\s*(?:#.*)?$/im.test(body);
  const yamlShape = /^\s*(?:paths|components|webhooks|definitions)\s*:/im.test(body);
  if (yamlVersion && yamlShape && !/^\s*(?:<!doctype\s+html|<html\b)/i.test(body)) {
    return {
      kind: 'openapi-yaml',
      evidence: 'Document contains OpenAPI/Swagger version and path or component declarations in YAML form.',
    };
  }
  return null;
}

function documentationUi(response: ActiveResponse): DocumentMatch | null {
  if (response.status !== 200 || !isHtml(response)) return null;
  const body = response.body;
  if (/(?:SwaggerUIBundle|swagger-ui(?:\.min)?\.(?:js|css)|<title[^>]*>\s*Swagger UI|id=["']swagger-ui["']|data-url=["'][^"']*(?:openapi|swagger))/i.test(body)) {
    return { kind: 'swagger-ui', evidence: 'HTML contains Swagger UI renderer, stylesheet, mount-point, or schema configuration markers.' };
  }
  if (/(?:<redoc\b|redoc(?:\.min)?\.js|Redoc\.init\s*\(|<title[^>]*>[^<]*ReDoc)/i.test(body)) {
    return { kind: 'redoc', evidence: 'HTML contains ReDoc renderer, component, initialization, or title markers.' };
  }
  return null;
}

function graphiqlPage(response: ActiveResponse): boolean {
  if (response.status !== 200 || !isHtml(response)) return false;
  return /(?:<title[^>]*>[^<]*GraphiQL|graphiql(?:\.min)?\.(?:js|css)|id=["']graphiql["']|ReactDOM\.(?:render|createRoot)[\s\S]{0,300}GraphiQL|GraphiQL\s*\()/i.test(response.body);
}

function introspectionResult(body: string): { schemaDetails: string } | null {
  const parsed = parseJson(body);
  if (!isRecord(parsed) || !isRecord(parsed.data) || !isRecord(parsed.data.__schema)) return null;
  const schema = parsed.data.__schema;
  const details: string[] = [];
  for (const operation of ['queryType', 'mutationType', 'subscriptionType']) {
    const value = schema[operation];
    if (isRecord(value) && typeof value.name === 'string' && value.name) details.push(`${operation}=${value.name}`);
  }
  if (Array.isArray(schema.types)) details.push(`types=${schema.types.length}`);
  return { schemaDetails: details.length ? details.join(', ') : 'schema object present' };
}

function targetPath(targetUrl: string, path: string): string {
  const target = new URL(targetUrl);
  return new URL(path, target.origin).toString();
}

function documentTitle(kind: DocumentKind): string {
  if (kind === 'swagger-ui') return 'Swagger UI exposed';
  if (kind === 'redoc') return 'ReDoc API documentation exposed';
  return 'OpenAPI or Swagger schema exposed';
}

function findingKey(kind: string, response: ActiveResponse): string {
  const url = new URL(response.url);
  url.hash = '';
  url.pathname = url.pathname.replace(/\/+$/, '') || '/';
  return `${kind}|${url.toString()}`;
}

export const apiDocsGraphqlProbe: ActiveProbe = {
  name: 'api-docs-graphql',
  async run(context: ActiveProbeContext): Promise<ActiveFinding[]> {
    context.report('api-docs-graphql');
    const findings: ActiveFinding[] = [];
    const reported = new Set<string>();
    const documentLimit = context.options.intensity === 'light' ? 12 : context.options.intensity === 'normal' ? 16 : DOCUMENT_PATHS.length;

    for (const path of DOCUMENT_PATHS.slice(0, documentLimit)) {
      const url = targetPath(context.options.targetUrl, path);
      const response = await probeRequest(context, url, {
        headers: { accept: 'application/json, application/yaml, text/yaml, text/html;q=0.9, */*;q=0.1' },
      });
      if (!response || response.status !== 200) continue;
      const match = openApiDocument(response.body) ?? documentationUi(response);
      if (!match) continue;
      const key = findingKey(match.kind, response);
      if (reported.has(key)) continue;
      reported.add(key);
      findings.push(createFinding({
        probe: 'api-docs-graphql',
        severity: 'low',
        confidence: 'high',
        title: documentTitle(match.kind),
        description: `The API documentation endpoint ${path} returns a validated ${match.kind === 'swagger-ui' || match.kind === 'redoc' ? 'interactive documentation interface' : 'machine-readable API schema'}.`,
        url: response.url,
        method: 'GET',
        requestEvidence: requestEvidence('GET', url, `path=${path}`),
        responseEvidence: responseEvidence(response, match.evidence),
        remediation: 'Disable public schema and interactive documentation endpoints where they are not required, or protect them with authentication and authorization.',
        cwe: 'CWE-200',
        owasp: 'A05:2021-Security Misconfiguration',
      }, `${match.kind}:${path}`));
    }

    for (const path of GRAPHQL_PATHS) {
      const url = targetPath(context.options.targetUrl, path);
      const response = await probeRequest(context, url, {
        method: 'POST',
        headers: {
          accept: 'application/graphql-response+json, application/json',
          'content-type': 'application/json',
        },
        body: INTROSPECTION_BODY,
      });
      if (!response || response.status !== 200) continue;
      const introspection = introspectionResult(response.body);
      if (!introspection) continue;
      const key = findingKey('graphql-introspection', response);
      if (reported.has(key)) continue;
      reported.add(key);
      findings.push(createFinding({
        probe: 'api-docs-graphql',
        severity: 'medium',
        confidence: 'high',
        title: 'GraphQL introspection enabled',
        description: `The GraphQL endpoint ${path} accepted a bounded introspection query and returned the data.__schema object.`,
        url: response.url,
        method: 'POST',
        requestEvidence: requestEvidence('POST', url, 'operation=SiteScanIntrospection fields=__schema.queryType,mutationType,subscriptionType'),
        responseEvidence: responseEvidence(response, `GraphQL response contains data.__schema (${introspection.schemaDetails}).`),
        remediation: 'Disable GraphQL introspection in production unless explicitly required, and enforce authentication, authorization, query depth, and complexity limits.',
        cwe: 'CWE-200',
        owasp: 'A05:2021-Security Misconfiguration',
      }, `introspection:${path}`));
    }

    for (const path of GRAPHIQL_PATHS) {
      const url = targetPath(context.options.targetUrl, path);
      const response = await probeRequest(context, url, {
        headers: { accept: 'text/html,application/xhtml+xml' },
      });
      if (!response || !graphiqlPage(response)) continue;
      const key = findingKey('graphiql', response);
      if (reported.has(key)) continue;
      reported.add(key);
      findings.push(createFinding({
        probe: 'api-docs-graphql',
        severity: 'low',
        confidence: 'high',
        title: 'GraphiQL IDE exposed',
        description: `The endpoint ${path} serves a validated GraphiQL interactive development interface.`,
        url: response.url,
        method: 'GET',
        requestEvidence: requestEvidence('GET', url, 'accept=text/html'),
        responseEvidence: responseEvidence(response, 'HTML contains GraphiQL title, assets, mount point, or renderer initialization.'),
        remediation: 'Disable GraphiQL in production or restrict it to authenticated developers on trusted networks.',
        cwe: 'CWE-200',
        owasp: 'A05:2021-Security Misconfiguration',
      }, `graphiql:${path}`));
    }

    return findings;
  },
};
