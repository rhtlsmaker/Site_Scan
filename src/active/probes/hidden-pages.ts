import { randomBytes } from 'node:crypto';
import type { ActiveFinding, ActiveProbe, ActiveProbeContext, ActiveResponse } from '../types.js';
import {
  createFinding,
  normalizeBody,
  normalizedSimilarity,
  probeRequest,
  requestEvidence,
  responseEvidence,
} from '../probe.js';

interface HiddenPage {
  path: string;
  category: 'admin' | 'backup' | 'config' | 'api-docs' | 'debug' | 'uploads' | 'vcs' | 'generic';
  severity: 'high' | 'medium' | 'low' | 'info';
}

const HIDDEN_PAGES: HiddenPage[] = [
  ['admin', 'admin', 'medium'], ['administrator', 'admin', 'medium'], ['administration', 'admin', 'medium'],
  ['manage', 'admin', 'medium'], ['manager', 'admin', 'medium'], ['console', 'admin', 'medium'],
  ['dashboard', 'admin', 'medium'], ['portal', 'admin', 'medium'], ['internal', 'admin', 'medium'],
  ['intranet', 'admin', 'medium'], ['private', 'admin', 'medium'], ['staff', 'admin', 'medium'],
  ['backend', 'admin', 'medium'], ['cpanel', 'admin', 'medium'], ['webmail', 'admin', 'medium'],
  ['phpmyadmin', 'admin', 'medium'], ['pma', 'admin', 'medium'], ['adminer', 'admin', 'medium'],
  ['db', 'backup', 'high'], ['database', 'backup', 'high'], ['mysql', 'backup', 'high'],
  ['postgres', 'backup', 'high'], ['sql', 'backup', 'high'], ['backup', 'backup', 'high'],
  ['backups', 'backup', 'high'], ['archive', 'backup', 'high'], ['archives', 'backup', 'high'],
  ['old', 'backup', 'high'], ['old-site', 'backup', 'high'], ['legacy', 'backup', 'high'],
  ['temp', 'backup', 'medium'], ['tmp', 'backup', 'medium'], ['test', 'generic', 'low'],
  ['tests', 'generic', 'low'], ['testing', 'generic', 'low'], ['dev', 'generic', 'medium'],
  ['development', 'generic', 'medium'], ['staging', 'generic', 'medium'], ['stage', 'generic', 'medium'],
  ['demo', 'generic', 'low'], ['beta', 'generic', 'low'], ['uploads', 'uploads', 'low'],
  ['upload', 'uploads', 'low'], ['files', 'uploads', 'low'], ['file', 'uploads', 'low'],
  ['downloads', 'uploads', 'low'], ['download', 'uploads', 'low'], ['docs', 'api-docs', 'low'],
  ['documentation', 'api-docs', 'low'], ['api', 'api-docs', 'low'], ['api/v1', 'api-docs', 'low'],
  ['api/v2', 'api-docs', 'low'], ['v1', 'api-docs', 'low'], ['v2', 'api-docs', 'low'],
  ['graphql', 'api-docs', 'medium'], ['graphiql', 'api-docs', 'medium'], ['swagger', 'api-docs', 'medium'],
  ['swagger-ui', 'api-docs', 'medium'], ['openapi', 'api-docs', 'medium'], ['redoc', 'api-docs', 'low'],
  ['actuator', 'debug', 'medium'], ['metrics', 'debug', 'medium'], ['health', 'debug', 'low'],
  ['healthz', 'debug', 'low'], ['status', 'debug', 'medium'], ['debug', 'debug', 'medium'],
  ['trace', 'debug', 'medium'], ['config', 'config', 'high'], ['configuration', 'config', 'high'],
  ['settings', 'config', 'high'], ['setup', 'config', 'medium'], ['install', 'config', 'medium'],
  ['logs', 'debug', 'medium'], ['log', 'debug', 'medium'], ['data', 'backup', 'medium'],
  ['export', 'backup', 'medium'], ['imports', 'backup', 'medium'], ['assets', 'uploads', 'low'],
  ['static', 'uploads', 'low'], ['media', 'uploads', 'low'], ['images', 'uploads', 'low'],
  ['js', 'uploads', 'low'], ['css', 'uploads', 'low'], ['includes', 'generic', 'medium'],
  ['inc', 'generic', 'medium'], ['src', 'generic', 'medium'], ['source', 'generic', 'medium'],
  ['vendor', 'generic', 'low'], ['node_modules', 'generic', 'low'], ['.git', 'vcs', 'high'],
  ['.svn', 'vcs', 'high'], ['.hg', 'vcs', 'high'], ['.env', 'config', 'high'],
  ['.well-known', 'generic', 'low'], ['server-status', 'debug', 'medium'], ['server-info', 'debug', 'medium'],
  ['phpinfo.php', 'debug', 'high'], ['info.php', 'debug', 'high'], ['test.php', 'generic', 'low'],
  ['admin.php', 'admin', 'medium'], ['login.php', 'admin', 'medium'], ['wp-admin', 'admin', 'medium'],
  ['wp-login.php', 'admin', 'medium'], ['wp-content', 'uploads', 'low'], ['user', 'admin', 'low'],
  ['users', 'admin', 'low'], ['account', 'admin', 'low'], ['accounts', 'admin', 'low'],
  ['member', 'admin', 'low'], ['members', 'admin', 'low'], ['profile', 'admin', 'low'],
  ['billing', 'admin', 'medium'], ['invoice', 'backup', 'medium'], ['invoices', 'backup', 'medium'],
  ['order', 'backup', 'low'], ['orders', 'backup', 'low'], ['payment', 'backup', 'medium'],
  ['payments', 'backup', 'medium'], ['report', 'backup', 'low'], ['reports', 'backup', 'medium'],
  ['exports', 'backup', 'medium'], ['backup.zip', 'backup', 'high'], ['backup.sql', 'backup', 'high'],
  ['db.sql', 'backup', 'high'], ['dump.sql', 'backup', 'high'],
].map(([path, category, severity]) => ({
  path: path as string,
  category: category as HiddenPage['category'],
  severity: severity as HiddenPage['severity'],
}));

function normalizePath(path: string): string {
  return path.startsWith('/') ? path : `/${path}`;
}

function isSoftNotFound(response: ActiveResponse, baseline: ActiveResponse): boolean {
  if (response.truncated || baseline.truncated) return false;
  if (response.status !== baseline.status) return false;
  const body = normalizeBody(response.body);
  const base = normalizeBody(baseline.body);
  if (body === base) return true;
  return normalizedSimilarity(body, base)
    && Math.abs(body.length - base.length) / Math.max(body.length, base.length, 1) < 0.08;
}

function looksLikeDirectoryListing(body: string): boolean {
  return /\bIndex of \/|Directory listing for\b/i.test(body);
}

function looksLikeLogin(body: string): boolean {
  return /<input[^>]+type\s*=\s*["']?password/i.test(body)
    || /<form[^>]+(?:login|signin|sign-in)/i.test(body);
}

function looksLikeApiDocument(body: string): boolean {
  if (/"(?:openapi|swagger)"\s*:/i.test(body)) return true;
  return /swagger-ui|redoc|graphiql/i.test(body);
}

function categoryLabel(category: HiddenPage['category']): string {
  switch (category) {
    case 'admin': return 'administrative surface';
    case 'backup': return 'backup or data directory';
    case 'config': return 'configuration surface';
    case 'api-docs': return 'API documentation';
    case 'debug': return 'diagnostic surface';
    case 'uploads': return 'file or upload directory';
    case 'vcs': return 'version-control metadata';
    default: return 'hidden directory';
  }
}

function categoryRemediation(category: HiddenPage['category']): string {
  switch (category) {
    case 'admin': return 'Require authentication and network restrictions for administrative routes; avoid relying on obscurity.';
    case 'backup': return 'Remove backups and data exports from the public document root and rotate exposed credentials.';
    case 'config': return 'Move configuration outside the document root and block direct access to configuration files.';
    case 'api-docs': return 'Disable public API documentation where not required, or protect it with authentication and authorization.';
    case 'debug': return 'Disable diagnostic and management endpoints in production or restrict them to trusted operators.';
    case 'uploads': return 'Disable directory listing and enforce authorization checks on uploaded content.';
    case 'vcs': return 'Remove version-control metadata from the deployed document root and block VCS directories.';
    default: return 'Review whether this path should be public; require authentication or remove it.';
  }
}

function findingFor(
  targetUrl: string,
  page: HiddenPage,
  response: ActiveResponse,
): ActiveFinding {
  const path = normalizePath(page.path);
  const url = new URL(path, targetUrl).toString();
  const signature = looksLikeDirectoryListing(response.body)
    ? 'directory listing'
    : looksLikeLogin(response.body)
      ? 'login form'
      : looksLikeApiDocument(response.body)
        ? 'API documentation'
        : response.status === 401 || response.status === 403
          ? 'protected response'
          : 'accessible response';
  const severity = signature === 'directory listing' ? 'medium' : page.severity;
  return createFinding({
    probe: 'hidden-pages',
    severity,
    confidence: signature === 'accessible response' ? 'medium' : 'high',
    title: `Hidden ${categoryLabel(page.category)}: ${path}`,
    description: `The path ${path} is accessible (${signature}, HTTP ${response.status}). Hidden routes expand the attack surface and may expose administrative, backup, or diagnostic functionality.`,
    url,
    method: 'GET',
    requestEvidence: requestEvidence('GET', url),
    responseEvidence: responseEvidence(response),
    remediation: categoryRemediation(page.category),
    cwe: page.category === 'vcs' ? 'CWE-538' : 'CWE-200',
    owasp: 'A05:2021-Security Misconfiguration',
  }, `path:${path}|category:${page.category}|signature:${signature}`);
}

export const hiddenPagesProbe: ActiveProbe = {
  name: 'hidden-pages',
  async run(context: ActiveProbeContext): Promise<ActiveFinding[]> {
    const targetUrl = context.options.targetUrl;
    const limit = context.options.intensity === 'aggressive' ? HIDDEN_PAGES.length : 60;
    const baselineUrl = new URL(`/ssx-hidden-${randomBytes(6).toString('hex')}`, targetUrl).toString();
    const baseline = await probeRequest(context, baselineUrl, { followRedirects: false });
    context.report('hidden-pages');
    if (!baseline) return [];

    const findings: ActiveFinding[] = [];
    for (const page of HIDDEN_PAGES.slice(0, limit)) {
      const url = new URL(normalizePath(page.path), targetUrl).toString();
      const response = await probeRequest(context, url, { followRedirects: false });
      context.report('hidden-pages');
      if (!response) continue;
      if (response.status === 404 || response.status === 410) continue;
      if (response.status !== 200 && response.status !== 401 && response.status !== 403) continue;
      if (response.status === 200 && isSoftNotFound(response, baseline)) continue;
      const signature = looksLikeDirectoryListing(response.body)
        || looksLikeLogin(response.body)
        || looksLikeApiDocument(response.body)
        || response.status === 401
        || response.status === 403
        || page.severity === 'high'
        || page.category === 'admin';
      if (!signature) continue;
      findings.push(findingFor(targetUrl, page, response));
    }
    return findings.sort((left, right) => left.id.localeCompare(right.id));
  },
};
