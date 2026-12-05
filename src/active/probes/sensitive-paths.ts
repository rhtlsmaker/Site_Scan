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
  normalizeBody,
  normalizedSimilarity,
  probeRequest,
  requestEvidence,
  responseEvidence,
} from '../probe.js';
import {
  SENSITIVE_PATH_ENTRIES,
  type SensitivePathCategory,
  type SensitivePathEntry,
} from '../sensitive-wordlist.js';

interface SignatureMatch {
  label: string;
  evidence: string;
  confidence?: ActiveConfidence;
}

interface CategoryMetadata {
  title: string;
  severity: ActiveSeverity;
  remediation: string;
  cwe: string;
}

const CATEGORY_METADATA: Record<SensitivePathCategory, CategoryMetadata> = {
  vcs: {
    title: 'Exposed version-control metadata',
    severity: 'high',
    remediation: 'Remove version-control metadata from the deployed document root and block access to VCS directories.',
    cwe: 'CWE-538',
  },
  config: {
    title: 'Exposed application configuration',
    severity: 'high',
    remediation: 'Move configuration and secrets outside the public document root and rotate any credentials that were exposed.',
    cwe: 'CWE-200',
  },
  backup: {
    title: 'Exposed backup artifact',
    severity: 'high',
    remediation: 'Remove backup archives and source copies from public storage and invalidate secrets contained in them.',
    cwe: 'CWE-530',
  },
  admin: {
    title: 'Exposed administrative interface',
    severity: 'medium',
    remediation: 'Restrict administrative interfaces by network policy and require strong centralized authentication.',
    cwe: 'CWE-200',
  },
  'api-docs': {
    title: 'Exposed API documentation',
    severity: 'low',
    remediation: 'Disable public API documentation where it is not required, or protect it with authentication and authorization.',
    cwe: 'CWE-200',
  },
  spring: {
    title: 'Exposed Spring Actuator endpoint',
    severity: 'medium',
    remediation: 'Restrict Actuator exposure to required health endpoints and secure management endpoints on a separate protected port.',
    cwe: 'CWE-200',
  },
  debug: {
    title: 'Exposed diagnostic endpoint',
    severity: 'medium',
    remediation: 'Disable diagnostic, profiler, console, and server-status endpoints in production or restrict them to trusted operators.',
    cwe: 'CWE-489',
  },
  ci: {
    title: 'Exposed CI or deployment configuration',
    severity: 'medium',
    remediation: 'Exclude CI and deployment definitions from published artifacts and rotate any credentials they contain.',
    cwe: 'CWE-538',
  },
  database: {
    title: 'Exposed database artifact',
    severity: 'high',
    remediation: 'Remove database dumps and database files from public storage and rotate all credentials and sensitive data exposed by them.',
    cwe: 'CWE-312',
  },
  logs: {
    title: 'Exposed application log',
    severity: 'medium',
    remediation: 'Store logs outside the public document root and block direct download of log files.',
    cwe: 'CWE-532',
  },
  metadata: {
    title: 'Exposed platform metadata',
    severity: 'low',
    remediation: 'Remove development metadata and policy files that are not intentionally public, and review exposed policy permissions.',
    cwe: 'CWE-200',
  },
};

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

function hasMeaningfulJson(value: unknown): boolean {
  if (Array.isArray(value)) return value.length > 0;
  if (!isRecord(value)) return false;
  const keys = Object.keys(value);
  if (keys.length === 0) return false;
  return !keys.every((key) => ['error', 'errors', 'message', 'status', 'statusCode', 'timestamp', 'path'].includes(key));
}

function environmentAssignments(body: string): number {
  const expression = /(?:^|\r?\n)\s*(?:export\s+)?[A-Za-z_][A-Za-z0-9_]*\s*=\s*(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\r\n]*)/g;
  return [...body.matchAll(expression)].filter((match) => !match[0].trimStart().startsWith('#')).length;
}

function hasPasswordInput(body: string): boolean {
  return /<input\b[^>]*\btype\s*=\s*(?:"password"|'password'|password)(?:\s|>|\/)/i.test(body);
}

function contentType(response: ActiveResponse): string {
  return (response.headers['content-type'] ?? '').toLowerCase();
}

function isHtml(response: ActiveResponse): boolean {
  return /text\/html|application\/xhtml\+xml/.test(contentType(response))
    || /^\s*(?:<!doctype html|<html\b|<head\b|<body\b|<script\b|<div\b)/i.test(response.body);
}

function isSqlDump(body: string): boolean {
  return /(?:--\s*(?:MySQL|PostgreSQL|SQLite) dump|\/\*!40101|CREATE\s+(?:TABLE|DATABASE|SCHEMA)\s|INSERT\s+INTO\s|COPY\s+[\w".]+\s*\([^)]*\)\s*FROM\s+stdin|PRAGMA\s+foreign_keys)/i.test(body);
}

function isArchive(response: ActiveResponse, path: string): boolean {
  const body = response.body;
  const type = contentType(response);
  if (/\.(?:zip|jar)$/i.test(path)) {
    return body.startsWith('PK\u0003\u0004') || body.startsWith('PK\u0005\u0006') || /application\/zip|java-archive/.test(type);
  }
  if (/\.(?:tar\.gz|tgz)$/i.test(path)) {
    return (body.length > 0 && body.charCodeAt(0) === 0x1f) || /application\/(?:gzip|x-gzip|x-tar)/.test(type);
  }
  if (/\.tar$/i.test(path)) return body.slice(257, 262) === 'ustar' || /application\/x-tar/.test(type);
  if (/\.7z$/i.test(path)) return body.startsWith('7z') || /application\/x-7z-compressed/.test(type);
  if (/\.rar$/i.test(path)) return body.startsWith('Rar!') || /application\/(?:vnd\.rar|x-rar-compressed)/.test(type);
  return false;
}

function openApiSignature(body: string): SignatureMatch | null {
  const parsed = parseJson(body);
  if (isRecord(parsed)) {
    const openApi = typeof parsed.openapi === 'string' && /^\d+\.\d+/.test(parsed.openapi);
    const swagger = typeof parsed.swagger === 'string' && /^2\./.test(parsed.swagger);
    if ((openApi || swagger) && (isRecord(parsed.paths) || Array.isArray(parsed.paths))) {
      return { label: 'OpenAPI schema', evidence: 'JSON document contains an OpenAPI/Swagger version and a paths object.' };
    }
  }
  if (/^\s*(?:openapi|swagger)\s*:\s*["']?\d+\.\d+/im.test(body) && /^\s*paths\s*:/im.test(body)) {
    return { label: 'OpenAPI schema', evidence: 'YAML document contains OpenAPI/Swagger version and paths declarations.' };
  }
  if (/(?:SwaggerUIBundle|swagger-ui(?:\.min)?\.(?:js|css)|<title[^>]*>\s*Swagger UI|id=["']swagger-ui["'])/i.test(body)) {
    return { label: 'Swagger UI', evidence: 'HTML references the Swagger UI renderer.' };
  }
  if (/(?:<redoc\b|redoc(?:\.min)?\.js|Redoc\.init\s*\()/i.test(body)) {
    return { label: 'ReDoc UI', evidence: 'HTML references the ReDoc OpenAPI renderer.' };
  }
  if (/(?:GraphiQL|graphiql(?:\.min)?\.(?:js|css)|id=["']graphiql["'])/i.test(body)) {
    return { label: 'GraphiQL IDE', evidence: 'HTML references the GraphiQL interactive IDE.' };
  }
  return null;
}

function vcsSignature(entry: SensitivePathEntry, response: ActiveResponse): SignatureMatch | null {
  const { path } = entry;
  const body = response.body;
  if (path === '.git/HEAD' && /^(?:ref:\s+refs\/(?:heads|tags|remotes)\/[^\s]+|[0-9a-f]{40})\s*$/i.test(body.trim())) {
    return { label: 'Git HEAD reference', evidence: 'Git HEAD contains a ref: refs/ pointer or a detached commit hash.' };
  }
  if (path === '.git/config' && /\[core\]/i.test(body) && /(?:repositoryformatversion|\[remote\s+"[^"]+"\])/i.test(body)) {
    return { label: 'Git repository configuration', evidence: 'Git configuration contains repository core and remote/format declarations.' };
  }
  if (path === '.git/index' && body.startsWith('DIRC')) {
    return { label: 'Git index', evidence: 'Response starts with the Git index DIRC magic value.' };
  }
  if (path === '.git/logs/HEAD' && /[0-9a-f]{40}\s+[0-9a-f]{40}\s+[^\r\n]+/i.test(body)) {
    return { label: 'Git reflog', evidence: 'Response contains Git reflog records with old and new commit hashes.' };
  }
  if (path === '.git/packed-refs' && /(?:# pack-refs|[0-9a-f]{40}\s+refs\/)/i.test(body)) {
    return { label: 'Git packed references', evidence: 'Response contains Git packed reference records.' };
  }
  if (path === '.svn/entries' && /(?:<wc-entries|<entries|<\?xml[^>]*>[\s\S]*(?:svn|wc-entry))/i.test(body)) {
    return { label: 'Subversion entries', evidence: 'Response contains Subversion working-copy entries.' };
  }
  if (path === '.svn/wc.db' && body.startsWith('SQLite format 3')) {
    return { label: 'Subversion database', evidence: 'Response has the SQLite database signature used by Subversion working copies.' };
  }
  if (path === '.hg/requires' && /(?:^|\n)(?:revlogv1|store|fncache|dotencode|generaldelta|treemanifest|share-safe)(?:\n|$)/.test(body)) {
    return { label: 'Mercurial requirements', evidence: 'Response contains Mercurial repository requirement declarations.' };
  }
  if (path === '.hg/' && /(?:Index of\s+\/[^\s<]*\.hg|<a\s+[^>]*href=["'](?:requires|hgrc|store\/))/i.test(body)) {
    return { label: 'Mercurial directory', evidence: 'Directory response exposes Mercurial repository files.' };
  }
  if (path === '.bzr/branch/branch.conf' && /(?:\[.*branch.*\]|bound_location|push_location|parent_location)/i.test(body)) {
    return { label: 'Bazaar branch configuration', evidence: 'Response contains Bazaar branch location configuration.' };
  }
  return null;
}

function configSignature(entry: SensitivePathEntry, response: ActiveResponse): SignatureMatch | null {
  const { path } = entry;
  const body = response.body;
  if (/^\.env(?:\.|$)/i.test(path)) {
    const count = environmentAssignments(body);
    return count > 0 && !isHtml(response)
      ? { label: 'Environment assignments', evidence: `Detected ${count} KEY=VALUE environment assignment${count === 1 ? '' : 's'}; values omitted.` }
      : null;
  }
  const parsed = parseJson(body);
  if (/\.json$/i.test(path) && hasMeaningfulJson(parsed)) {
    if (path === 'package.json' && isRecord(parsed) && !['name', 'dependencies', 'devDependencies', 'scripts', 'version'].some((key) => key in parsed)) return null;
    if (path === 'composer.json' && isRecord(parsed) && !['name', 'require', 'require-dev', 'autoload'].some((key) => key in parsed)) return null;
    if (path === 'service-account.json' && isRecord(parsed) && !['private_key', 'client_email', 'project_id'].some((key) => key in parsed)) return null;
    return { label: 'JSON configuration', evidence: 'Response parses as non-empty JSON configuration; values omitted.' };
  }
  if (/(?:wp-config|config|settings)\.php(?:\.(?:bak|old))?$/i.test(path)) {
    if (/(?:<\?php|\bdefine\s*\(\s*['"](?:DB_|AUTH_|SECURE_AUTH)|\$[A-Za-z_]\w*\s*=)/.test(body)) {
      return { label: 'PHP configuration', evidence: 'Response contains PHP configuration assignments or framework constants.' };
    }
    return null;
  }
  if (/(?:application|database)\.ya?ml$/i.test(path) || path === 'config.yaml' || path === 'config.yml') {
    if (/^\s*[A-Za-z_][\w.-]*\s*:\s*(?:[^<>\r\n]+|$)/m.test(body) && !isHtml(response)) {
      return { label: 'YAML configuration', evidence: 'Response contains structured YAML application configuration.' };
    }
    return null;
  }
  if (path === 'application.properties' && !isHtml(response) && /^\s*[A-Za-z_][\w.-]*\s*[:=]\s*[^\r\n<]+/m.test(body)) {
    return { label: 'Properties configuration', evidence: 'Response contains Java-style application property assignments; values omitted.' };
  }
  if ((path === 'config.xml' || path === 'web.config') && /(?:<\?xml\b|<configuration\b|<appSettings\b|<connectionStrings\b)/i.test(body)) {
    return { label: 'XML configuration', evidence: 'Response contains application XML configuration elements.' };
  }
  return null;
}

function backupSignature(entry: SensitivePathEntry, response: ActiveResponse): SignatureMatch | null {
  const { path, body } = { path: entry.path, body: response.body };
  if (isArchive(response, path)) {
    return { label: 'Backup archive', evidence: 'Response has an archive signature or archive-specific Content-Type.' };
  }
  if (isSqlDump(body)) {
    return { label: 'Database backup', evidence: 'Backup response contains SQL schema or data export statements.' };
  }
  if (/\.(?:bak|old|~)$/i.test(path)) {
    if (/(?:<\?php|\bdefine\s*\(|\$[A-Za-z_]\w*\s*=)/.test(body)) {
      return { label: 'Source backup', evidence: 'Backup response contains executable PHP source or configuration assignments.' };
    }
    if (hasMeaningfulJson(parseJson(body)) || /<\?xml\b|<configuration\b/i.test(body) || environmentAssignments(body) > 0) {
      return { label: 'Configuration backup', evidence: 'Backup response contains structured configuration; values omitted.' };
    }
    if (body.length >= 16 && /application\/octet-stream/.test(contentType(response)) && !isHtml(response)) {
      return { label: 'Binary backup', evidence: 'Backup path returned a non-empty binary attachment.', confidence: 'medium' };
    }
  }
  return null;
}

function adminSignature(response: ActiveResponse): SignatureMatch | null {
  if (response.status >= 300 && response.status < 400) {
    const location = response.headers.location ?? '';
    if (/(?:\/(?:wp-)?login\b|\/signin\b|\/auth\/|\/admin\b|\/wp-admin\b|\/phpmyadmin\b|\/adminer\b|\/manager\/html\b|\/dashboard\b)/i.test(location)) {
      return { label: 'Administrative redirect', evidence: `Response redirects to an authentication or administrative route: ${location}` };
    }
    return null;
  }
  if (response.status === 401 && response.headers['www-authenticate']) {
    return { label: 'Protected administrative interface', evidence: `Administrative path requires authentication (${response.headers['www-authenticate'].split(' ')[0]}).` };
  }
  if (response.status !== 200) return null;
  if (hasPasswordInput(response.body)) {
    return { label: 'Authentication form', evidence: 'Administrative path returns a form containing a password input.' };
  }
  if (/(?:<title[^>]*>[^<]*(?:Admin|Administrator|Dashboard|phpMyAdmin|Adminer|WordPress|Tomcat|Manager)|<h1[^>]*>[^<]*(?:Admin|Dashboard|phpMyAdmin)|wp-admin|administrator\/index\.php|name=["']log["'][^>]*name=["']pwd["'])/i.test(response.body)) {
    return { label: 'Administrative page', evidence: 'Response contains a product-specific administrative title or interface marker.' };
  }
  return null;
}

function springSignature(entry: SensitivePathEntry, response: ActiveResponse): SignatureMatch | null {
  const body = response.body;
  const parsed = parseJson(body);
  if (entry.path === 'actuator/heapdump') {
    if (/JAVA PROFILE 1\.0/.test(body) || (body.length > 64 && /application\/octet-stream/.test(contentType(response)) && !isHtml(response))) {
      return { label: 'JVM heap dump', evidence: 'Endpoint returned a binary JVM heap-dump response.' };
    }
    return null;
  }
  if (!isRecord(parsed)) return null;
  const endpoint = entry.path.slice('actuator/'.length);
  const signatures: Record<string, boolean> = {
    '': '_links' in parsed,
    env: 'propertySources' in parsed || 'activeProfiles' in parsed,
    health: typeof parsed.status === 'string' && /^(?:UP|DOWN|OUT_OF_SERVICE|UNKNOWN)$/i.test(parsed.status),
    info: hasMeaningfulJson(parsed),
    beans: 'beans' in parsed || 'contexts' in parsed,
    configprops: 'configurationProperties' in parsed || 'contexts' in parsed,
    mappings: 'mappings' in parsed || 'dispatcherServlets' in parsed || 'contexts' in parsed,
    metrics: Array.isArray(parsed.names),
    loggers: Array.isArray(parsed.levels) && 'loggers' in parsed,
    threaddump: Array.isArray(parsed.threads) || 'threadName' in parsed,
    httptrace: Array.isArray(parsed.traces) || Array.isArray(parsed.httpTraces),
  };
  return signatures[endpoint]
    ? { label: `Actuator ${endpoint || 'index'} data`, evidence: `Endpoint returned the expected structured Actuator ${endpoint || 'index'} representation; values omitted.` }
    : null;
}

function debugSignature(entry: SensitivePathEntry, response: ActiveResponse): SignatureMatch | null {
  const body = response.body;
  if (/(?:<title[^>]*>\s*phpinfo\(\)|<h1[^>]*>\s*PHP Version|PHP Credits|phpinfo\(\)<\/title>)/i.test(body)) {
    return { label: 'PHP information page', evidence: 'Response contains phpinfo() version, configuration, or credits output.' };
  }
  if (entry.path === 'server-status' && /(?:Apache Server Status|Server Version:\s*Apache|Total accesses:|Scoreboard:)/i.test(body)) {
    return { label: 'Web server status', evidence: 'Response contains Apache server-status counters or scoreboard data.' };
  }
  if (entry.path === 'server-info' && /(?:Apache Server Information|Server Settings|Loaded Modules)/i.test(body)) {
    return { label: 'Web server information', evidence: 'Response contains Apache server configuration information.' };
  }
  if (/(?:Traceback \(most recent call last\)|DEBUG\s*=\s*True|Werkzeug Debugger|werkzeug\.debug|Whoops, looks like something went wrong|Ignition|Symfony\\Component\\Debug|Action Controller: Exception caught|Stack Trace:|System\.[A-Za-z]+Exception)/i.test(body)) {
    return { label: 'Framework debug output', evidence: 'Response contains framework debug or stack-trace markers.' };
  }
  if (entry.path === 'elmah.axd' && /(?:Error Log for|ELMAH|Error Detail)/i.test(body)) {
    return { label: 'ELMAH error log', evidence: 'Response contains ELMAH error-log interface markers.' };
  }
  if (entry.path === 'debug/pprof/' && /(?:Types of profiles available|full goroutine stack dump|\/debug\/pprof\/(?:profile|heap|goroutine))/i.test(body)) {
    return { label: 'Go profiler', evidence: 'Response exposes Go pprof profile links or runtime diagnostics.' };
  }
  if (entry.path === '_ignition/health-check' && /"(?:healthy|status)"\s*:\s*(?:true|"ok"|"healthy")/i.test(body)) {
    return { label: 'Ignition health endpoint', evidence: 'Response identifies the Laravel Ignition health endpoint.' };
  }
  if (/(?:<\?php|Index of\s+\/[^\s<]*(?:debug|console)|Rails\.root|Django Version|Laravel Telescope)/i.test(body)) {
    return { label: 'Diagnostic content', evidence: 'Response contains source, debug-directory, or framework diagnostic markers.' };
  }
  return null;
}

function ciSignature(entry: SensitivePathEntry, response: ActiveResponse): SignatureMatch | null {
  const body = response.body;
  switch (entry.path) {
    case '.github/workflows/':
      return /(?:Index of\s+\/|href=["'][^"']+\.ya?ml["'])/i.test(body)
        ? { label: 'Workflow directory', evidence: 'GitHub workflow directory listing exposes YAML workflow files.' }
        : null;
    case '.gitlab-ci.yml':
      return /^\s*(?:stages|workflow|include|variables|default)\s*:/m.test(body) || /^\s*[\w.-]+\s*:\s*\n(?:\s+(?:stage|script|image|only|rules)\s*:)/m.test(body)
        ? { label: 'GitLab CI configuration', evidence: 'Response contains GitLab CI stages, jobs, or pipeline declarations.' }
        : null;
    case 'Jenkinsfile':
      return /(?:\bpipeline\s*\{|\bnode\s*(?:\([^)]*\))?\s*\{|\bstage\s*\(['"][^'"]+['"]\)\s*\{)/.test(body)
        ? { label: 'Jenkins pipeline', evidence: 'Response contains Jenkins pipeline or node/stage declarations.' }
        : null;
    case '.travis.yml':
      return /^\s*language\s*:/m.test(body) && /^\s*(?:script|before_install|install|jobs)\s*:/m.test(body)
        ? { label: 'Travis CI configuration', evidence: 'Response contains Travis CI language and build-step declarations.' }
        : null;
    case 'azure-pipelines.yml':
      return /^\s*(?:trigger|pool|stages|jobs|steps)\s*:/m.test(body) && /^\s*(?:steps|jobs|stages)\s*:/m.test(body)
        ? { label: 'Azure Pipeline configuration', evidence: 'Response contains Azure Pipeline stage, job, or step declarations.' }
        : null;
    case 'bitbucket-pipelines.yml':
      return /^\s*pipelines\s*:/m.test(body)
        ? { label: 'Bitbucket Pipeline configuration', evidence: 'Response contains a Bitbucket pipelines declaration.' }
        : null;
    case '.circleci/config.yml':
      return /^\s*(?:jobs|workflows|orbs)\s*:/m.test(body) && /^\s*version\s*:/m.test(body)
        ? { label: 'CircleCI configuration', evidence: 'Response contains CircleCI version and job/workflow declarations.' }
        : null;
    case 'buildspec.yml':
      return /^\s*version\s*:/m.test(body) && /^\s*phases\s*:/m.test(body)
        ? { label: 'CodeBuild specification', evidence: 'Response contains CodeBuild version and build-phase declarations.' }
        : null;
    case 'Dockerfile':
      return /(?:^|\n)\s*FROM\s+\S+/i.test(body)
        ? { label: 'Container build definition', evidence: 'Response contains a Dockerfile FROM instruction and build definition.' }
        : null;
    case 'docker-compose.yml':
      return /^\s*services\s*:/m.test(body) && /^\s*(?:image|build)\s*:/m.test(body)
        ? { label: 'Container orchestration configuration', evidence: 'Response contains Compose services and image/build declarations.' }
        : null;
    default:
      return null;
  }
}

function databaseSignature(entry: SensitivePathEntry, response: ActiveResponse): SignatureMatch | null {
  const body = response.body;
  if (/\.sql$/i.test(entry.path) && isSqlDump(body)) {
    return { label: 'SQL database dump', evidence: 'Response contains SQL schema or data export statements; row data omitted.' };
  }
  if (/\.(?:sqlite|db)$/i.test(entry.path) && body.startsWith('SQLite format 3')) {
    return { label: 'SQLite database', evidence: 'Response starts with the SQLite format 3 database signature.' };
  }
  if (entry.path === 'data.mdb' && /Standard Jet DB/.test(body)) {
    return { label: 'Microsoft Access database', evidence: 'Response contains the Microsoft Access Jet database signature.' };
  }
  if (entry.path === 'mongodump/' && /(?:Index of\s+\/|<a\s+[^>]*href=["'][^"']+\.(?:bson|json|metadata\.json)["'])/i.test(body)) {
    return { label: 'MongoDB dump directory', evidence: 'Directory response exposes MongoDB BSON or metadata files.' };
  }
  return null;
}

function logSignature(response: ActiveResponse): SignatureMatch | null {
  const body = response.body;
  if (/(?:^|\n)\s*\[(?:\d{4}[-/]\d{2}[-/]\d{2}|\w{3}\s+\w{3}\s+\d{1,2}|error|warn|warning|info|debug|notice|crit|alert|emerg)\b[^\]]*\]/i.test(body)
    || /(?:^|\n)\s*\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\s+(?:ERROR|WARN|INFO|DEBUG|TRACE)\b/.test(body)
    || /(?:^|\n)\S+\s+\S+\s+\S+\s+\[[^\]]+\]\s+"(?:GET|POST|HEAD|PUT|DELETE|PATCH)\s+[^\"]+"\s+\d{3}\b/.test(body)
    || /(?:PHP (?:Fatal error|Warning|Notice|Deprecated)|Stack trace:|npm ERR!|yarn (?:error|ERR!)|\[Production\.[A-Za-z]+ ERROR\])/i.test(body)) {
    return { label: 'Log records', evidence: 'Response contains timestamped, leveled, HTTP-access, or runtime error log records.' };
  }
  return null;
}

function metadataSignature(entry: SensitivePathEntry, response: ActiveResponse): SignatureMatch | null {
  const body = response.body;
  const parsed = parseJson(body);
  if (entry.path === '.DS_Store' && /Bud1/.test(body.slice(0, 32))) {
    return { label: 'macOS directory metadata', evidence: 'Response contains the DS_Store Bud1 metadata signature.' };
  }
  if (entry.path === 'crossdomain.xml' && /<cross-domain-policy\b/i.test(body)) {
    return { label: 'Flash cross-domain policy', evidence: 'Response contains a cross-domain-policy XML document.' };
  }
  if (entry.path === 'clientaccesspolicy.xml' && /<access-policy\b|<cross-domain-access\b/i.test(body)) {
    return { label: 'Client access policy', evidence: 'Response contains a Silverlight client-access-policy XML document.' };
  }
  if (entry.path === 'security.xml' && /(?:<security\b|<policy\b|<security-constraint\b)/i.test(body)) {
    return { label: 'Security policy', evidence: 'Response contains application security-policy XML elements.' };
  }
  if (entry.path === 'WEB-INF/web.xml' && /<web-app\b/i.test(body)) {
    return { label: 'Java web deployment descriptor', evidence: 'Response contains a Java web-app deployment descriptor.' };
  }
  if (entry.path === 'WEB-INF/classes/application.properties' && !isHtml(response) && /^\s*[A-Za-z_][\w.-]*\s*[:=]\s*[^\r\n<]+/m.test(body)) {
    return { label: 'Java application properties', evidence: 'Response contains packaged Java application properties; values omitted.' };
  }
  if (entry.path === '.npmrc' && !isHtml(response) && /(?:^|\n)\s*(?:registry\s*=|\/\/[^\s/:]+\/[^\s:]+:_authToken\s*=|_auth\s*=|email\s*=)/i.test(body)) {
    return { label: 'npm registry configuration', evidence: 'Response contains npm registry or authentication settings; values omitted.' };
  }
  if (entry.path === '.docker/config.json' && isRecord(parsed) && ('auths' in parsed || 'credsStore' in parsed || 'credHelpers' in parsed)) {
    return { label: 'Docker registry configuration', evidence: 'Response contains Docker registry authentication configuration; values omitted.' };
  }
  if (entry.path === 'composer.lock' && isRecord(parsed) && Array.isArray(parsed.packages) && 'content-hash' in parsed) {
    return { label: 'PHP dependency lockfile', evidence: 'Response contains Composer packages and content-hash metadata.' };
  }
  if (entry.path === 'yarn.lock' && /(?:# yarn lockfile|# THIS IS AN AUTOGENERATED FILE[\s\S]*# yarn lockfile)/i.test(body)) {
    return { label: 'JavaScript dependency lockfile', evidence: 'Response contains a generated Yarn dependency lockfile.' };
  }
  return null;
}

function detectSignature(entry: SensitivePathEntry, response: ActiveResponse): SignatureMatch | null {
  if (response.status === 404 || response.status === 410 || response.status >= 500) return null;
  switch (entry.category) {
    case 'vcs': return vcsSignature(entry, response);
    case 'config': return configSignature(entry, response);
    case 'backup': return backupSignature(entry, response);
    case 'admin': return adminSignature(response);
    case 'api-docs': return response.status === 200 ? openApiSignature(response.body) : null;
    case 'spring': return response.status === 200 ? springSignature(entry, response) : null;
    case 'debug': return response.status === 200 ? debugSignature(entry, response) : null;
    case 'ci': return response.status === 200 ? ciSignature(entry, response) : null;
    case 'database': return response.status === 200 ? databaseSignature(entry, response) : null;
    case 'logs': return response.status === 200 ? logSignature(response) : null;
    case 'metadata': return response.status === 200 ? metadataSignature(entry, response) : null;
  }
}

function tokenOverlap(left: string, right: string): number {
  const leftTokens = new Set(left.split(/\s+/).filter(Boolean));
  const rightTokens = new Set(right.split(/\s+/).filter(Boolean));
  if (leftTokens.size === 0 || rightTokens.size === 0) return leftTokens.size === rightTokens.size ? 1 : 0;
  let shared = 0;
  for (const token of leftTokens) if (rightTokens.has(token)) shared += 1;
  return (2 * shared) / (leftTokens.size + rightTokens.size);
}

function matchesSoft404(response: ActiveResponse, baseline: ActiveResponse | null): boolean {
  if (!baseline) return false;
  const responseRedirect = response.status >= 300 && response.status < 400;
  const baselineRedirect = baseline.status >= 300 && baseline.status < 400;
  if (responseRedirect || baselineRedirect) {
    const location = response.headers.location;
    const baselineLocation = baseline.headers.location;
    if (!responseRedirect || !baselineRedirect || !location || !baselineLocation) return false;
    try {
      return new URL(location, response.url).toString() === new URL(baselineLocation, baseline.url).toString();
    } catch {
      return location === baselineLocation;
    }
  }
  const candidateBody = normalizeBody(response.body);
  const baselineBody = normalizeBody(baseline.body);
  if (candidateBody === baselineBody) return true;
  const baselineLooksMissing = baseline.status === 404
    || /(?:404|not\s+found|page\s+(?:could\s+not\s+be\s+found|does\s+not\s+exist)|unknown\s+(?:route|path)|no\s+such\s+file)/i.test(baseline.body);
  if (!baselineLooksMissing || !candidateBody || !baselineBody) return false;
  return normalizedSimilarity(candidateBody, baselineBody) && tokenOverlap(candidateBody, baselineBody) >= 0.92;
}

function severityFor(entry: SensitivePathEntry): ActiveSeverity {
  if (entry.category === 'spring') {
    if (['actuator/env', 'actuator/heapdump', 'actuator/httptrace', 'actuator/threaddump'].includes(entry.path)) return 'high';
    if (entry.path === 'actuator/health' || entry.path === 'actuator/info') return 'low';
  }
  if (entry.category === 'metadata' && ['.npmrc', '.docker/config.json', 'WEB-INF/classes/application.properties'].includes(entry.path)) return 'high';
  if (entry.category === 'config' && ['config.xml', 'composer.json', 'package.json'].includes(entry.path)) return 'medium';
  return CATEGORY_METADATA[entry.category].severity;
}

function titleFor(entry: SensitivePathEntry): string {
  if (entry.path.startsWith('.git/')) return 'Exposed Git metadata';
  if (entry.path.startsWith('.svn/')) return 'Exposed Subversion metadata';
  if (entry.path.startsWith('.hg/')) return 'Exposed Mercurial metadata';
  if (entry.path.startsWith('.env')) return 'Exposed environment file';
  if (entry.path === 'actuator/heapdump') return 'Exposed JVM heap dump';
  if (entry.path === 'crossdomain.xml' || entry.path === 'clientaccesspolicy.xml') return 'Exposed cross-domain policy';
  return CATEGORY_METADATA[entry.category].title;
}

function probeUrl(targetUrl: string, path: string): string {
  const target = new URL(targetUrl);
  return new URL(`/${path}`, target.origin).toString();
}

export const sensitivePathsProbe: ActiveProbe = {
  name: 'sensitive-paths',
  async run(context: ActiveProbeContext): Promise<ActiveFinding[]> {
    context.report('sensitive-paths');
    const baselineUrl = probeUrl(context.options.targetUrl, `__ssx_missing_${Math.random().toString(36).slice(2, 12) || '0'}__`);
    const baseline = await probeRequest(context, baselineUrl, {
      headers: { accept: '*/*' },
      followRedirects: false,
    });
    const entries = context.options.intensity === 'aggressive'
      ? SENSITIVE_PATH_ENTRIES
      : SENSITIVE_PATH_ENTRIES.filter((entry) => entry.normal);
    const findings: ActiveFinding[] = [];
    const reported = new Set<string>();

    for (const entry of entries) {
      const url = probeUrl(context.options.targetUrl, entry.path);
      const response = await probeRequest(context, url, {
        headers: { accept: '*/*' },
        followRedirects: false,
      });
      if (!response || matchesSoft404(response, baseline)) continue;
      const signature = detectSignature(entry, response);
      if (!signature) continue;
      const key = `${response.url}|${signature.label}`;
      if (reported.has(key)) continue;
      reported.add(key);
      const metadata = CATEGORY_METADATA[entry.category];
      findings.push(createFinding({
        probe: 'sensitive-paths',
        severity: severityFor(entry),
        confidence: signature.confidence ?? 'high',
        title: titleFor(entry),
        description: `${entry.path} is publicly reachable and returned ${signature.label.toLowerCase()} with content-specific validation.`,
        url: response.url,
        method: 'GET',
        requestEvidence: requestEvidence('GET', url),
        responseEvidence: responseEvidence(response, signature.evidence),
        remediation: metadata.remediation,
        cwe: metadata.cwe,
        owasp: 'A05:2021-Security Misconfiguration',
      }, entry.path));
    }
    return findings;
  },
};
