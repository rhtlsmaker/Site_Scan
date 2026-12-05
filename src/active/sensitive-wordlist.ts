export type SensitivePathCategory =
  | 'vcs'
  | 'config'
  | 'backup'
  | 'admin'
  | 'api-docs'
  | 'spring'
  | 'debug'
  | 'ci'
  | 'database'
  | 'logs'
  | 'metadata';

export interface SensitivePathEntry {
  path: string;
  category: SensitivePathCategory;
  normal: boolean;
}

/** Curated relative paths. The normal profile is a category-balanced subset. */
export const SENSITIVE_PATH_ENTRIES = [
  // Version-control metadata.
  { path: '.git/HEAD', category: 'vcs', normal: true },
  { path: '.git/config', category: 'vcs', normal: true },
  { path: '.git/index', category: 'vcs', normal: true },
  { path: '.git/logs/HEAD', category: 'vcs', normal: false },
  { path: '.git/packed-refs', category: 'vcs', normal: false },
  { path: '.svn/entries', category: 'vcs', normal: true },
  { path: '.svn/wc.db', category: 'vcs', normal: false },
  { path: '.hg/', category: 'vcs', normal: true },
  { path: '.hg/requires', category: 'vcs', normal: true },
  { path: '.bzr/branch/branch.conf', category: 'vcs', normal: false },

  // Environment and application configuration.
  { path: '.env', category: 'config', normal: true },
  { path: '.env.local', category: 'config', normal: true },
  { path: '.env.production', category: 'config', normal: true },
  { path: '.env.development', category: 'config', normal: false },
  { path: '.env.backup', category: 'config', normal: false },
  { path: '.env.old', category: 'config', normal: false },
  { path: 'config.json', category: 'config', normal: true },
  { path: 'config.yaml', category: 'config', normal: true },
  { path: 'config.yml', category: 'config', normal: false },
  { path: 'config.xml', category: 'config', normal: false },
  { path: 'config.php', category: 'config', normal: true },
  { path: 'wp-config.php.bak', category: 'config', normal: true },
  { path: 'wp-config.php.old', category: 'config', normal: false },
  { path: 'settings.php', category: 'config', normal: false },
  { path: 'appsettings.json', category: 'config', normal: true },
  { path: 'web.config', category: 'config', normal: true },
  { path: 'application.properties', category: 'config', normal: true },
  { path: 'application.yml', category: 'config', normal: false },
  { path: 'database.yml', category: 'config', normal: true },
  { path: 'secrets.json', category: 'config', normal: true },
  { path: 'credentials.json', category: 'config', normal: true },
  { path: 'service-account.json', category: 'config', normal: false },
  { path: 'composer.json', category: 'config', normal: true },
  { path: 'package.json', category: 'config', normal: false },

  // Source and site backups.
  { path: 'backup.zip', category: 'backup', normal: true },
  { path: 'site.zip', category: 'backup', normal: true },
  { path: 'www.zip', category: 'backup', normal: true },
  { path: 'public.zip', category: 'backup', normal: false },
  { path: 'app.zip', category: 'backup', normal: true },
  { path: 'source.zip', category: 'backup', normal: true },
  { path: 'src.zip', category: 'backup', normal: false },
  { path: 'backup.tar', category: 'backup', normal: false },
  { path: 'backup.tar.gz', category: 'backup', normal: true },
  { path: 'site.tar.gz', category: 'backup', normal: true },
  { path: 'www.tar.gz', category: 'backup', normal: false },
  { path: 'backup.tgz', category: 'backup', normal: false },
  { path: 'backup.7z', category: 'backup', normal: false },
  { path: 'backup.rar', category: 'backup', normal: false },
  { path: 'backup.bak', category: 'backup', normal: true },
  { path: 'backup.old', category: 'backup', normal: true },
  { path: 'index.php.bak', category: 'backup', normal: true },
  { path: 'index.php.old', category: 'backup', normal: false },
  { path: 'index.php~', category: 'backup', normal: true },
  { path: 'archive.zip', category: 'backup', normal: true },

  // Administrative and authentication interfaces.
  { path: 'admin', category: 'admin', normal: true },
  { path: 'admin/login', category: 'admin', normal: true },
  { path: 'administrator/', category: 'admin', normal: true },
  { path: 'admin.php', category: 'admin', normal: true },
  { path: 'admin/login.php', category: 'admin', normal: false },
  { path: 'wp-admin', category: 'admin', normal: true },
  { path: 'wp-login.php', category: 'admin', normal: true },
  { path: 'phpmyadmin', category: 'admin', normal: true },
  { path: 'pma/', category: 'admin', normal: false },
  { path: 'adminer.php', category: 'admin', normal: true },
  { path: 'cpanel/', category: 'admin', normal: false },
  { path: 'manager/html', category: 'admin', normal: true },
  { path: 'jmx-console/', category: 'admin', normal: false },
  { path: 'web-console/', category: 'admin', normal: false },
  { path: 'control/', category: 'admin', normal: false },
  { path: 'controlpanel/', category: 'admin', normal: false },
  { path: 'dashboard/', category: 'admin', normal: true },
  { path: 'manage/', category: 'admin', normal: false },

  // API schemas and interactive documentation.
  { path: 'swagger', category: 'api-docs', normal: true },
  { path: 'swagger-ui', category: 'api-docs', normal: true },
  { path: 'swagger-ui.html', category: 'api-docs', normal: true },
  { path: 'swagger/index.html', category: 'api-docs', normal: false },
  { path: 'api-docs', category: 'api-docs', normal: true },
  { path: 'v2/api-docs', category: 'api-docs', normal: false },
  { path: 'openapi.json', category: 'api-docs', normal: true },
  { path: 'openapi.yaml', category: 'api-docs', normal: false },
  { path: 'swagger.json', category: 'api-docs', normal: true },
  { path: 'swagger.yaml', category: 'api-docs', normal: false },
  { path: 'v3/api-docs', category: 'api-docs', normal: true },
  { path: 'graphiql', category: 'api-docs', normal: true },

  // Spring Boot Actuator endpoints.
  { path: 'actuator', category: 'spring', normal: true },
  { path: 'actuator/env', category: 'spring', normal: true },
  { path: 'actuator/health', category: 'spring', normal: true },
  { path: 'actuator/info', category: 'spring', normal: false },
  { path: 'actuator/beans', category: 'spring', normal: true },
  { path: 'actuator/configprops', category: 'spring', normal: false },
  { path: 'actuator/mappings', category: 'spring', normal: true },
  { path: 'actuator/metrics', category: 'spring', normal: false },
  { path: 'actuator/loggers', category: 'spring', normal: false },
  { path: 'actuator/threaddump', category: 'spring', normal: false },
  { path: 'actuator/heapdump', category: 'spring', normal: true },
  { path: 'actuator/httptrace', category: 'spring', normal: true },

  // Diagnostics, debuggers, and server status pages.
  { path: 'phpinfo.php', category: 'debug', normal: true },
  { path: 'info.php', category: 'debug', normal: true },
  { path: 'test.php', category: 'debug', normal: false },
  { path: 'server-status', category: 'debug', normal: true },
  { path: 'server-info', category: 'debug', normal: false },
  { path: 'debug', category: 'debug', normal: true },
  { path: 'debug/default/view', category: 'debug', normal: false },
  { path: 'console', category: 'debug', normal: true },
  { path: '_profiler/', category: 'debug', normal: false },
  { path: '_ignition/health-check', category: 'debug', normal: false },
  { path: '__debug__/', category: 'debug', normal: false },
  { path: 'elmah.axd', category: 'debug', normal: true },
  { path: 'debug/pprof/', category: 'debug', normal: true },
  { path: 'telescope/', category: 'debug', normal: false },

  // CI and deployment definitions.
  { path: '.github/workflows/', category: 'ci', normal: true },
  { path: '.gitlab-ci.yml', category: 'ci', normal: true },
  { path: 'Jenkinsfile', category: 'ci', normal: true },
  { path: '.travis.yml', category: 'ci', normal: false },
  { path: 'azure-pipelines.yml', category: 'ci', normal: false },
  { path: 'bitbucket-pipelines.yml', category: 'ci', normal: false },
  { path: '.circleci/config.yml', category: 'ci', normal: true },
  { path: 'buildspec.yml', category: 'ci', normal: false },
  { path: 'Dockerfile', category: 'ci', normal: true },
  { path: 'docker-compose.yml', category: 'ci', normal: false },

  // Database exports and local database files.
  { path: 'dump.sql', category: 'database', normal: true },
  { path: 'backup.sql', category: 'database', normal: true },
  { path: 'database.sql', category: 'database', normal: true },
  { path: 'db.sql', category: 'database', normal: true },
  { path: 'mysql.sql', category: 'database', normal: false },
  { path: 'postgres.sql', category: 'database', normal: false },
  { path: 'database.sqlite', category: 'database', normal: true },
  { path: 'database.db', category: 'database', normal: false },
  { path: 'data.mdb', category: 'database', normal: false },
  { path: 'mongodump/', category: 'database', normal: false },

  // Application and web-server logs.
  { path: 'error.log', category: 'logs', normal: true },
  { path: 'errors.log', category: 'logs', normal: false },
  { path: 'access.log', category: 'logs', normal: true },
  { path: 'debug.log', category: 'logs', normal: true },
  { path: 'application.log', category: 'logs', normal: false },
  { path: 'app.log', category: 'logs', normal: false },
  { path: 'storage/logs/laravel.log', category: 'logs', normal: true },
  { path: 'var/log/system.log', category: 'logs', normal: false },
  { path: 'npm-debug.log', category: 'logs', normal: false },
  { path: 'yarn-error.log', category: 'logs', normal: false },

  // Platform metadata and XML policy files.
  { path: '.DS_Store', category: 'metadata', normal: true },
  { path: 'crossdomain.xml', category: 'metadata', normal: true },
  { path: 'clientaccesspolicy.xml', category: 'metadata', normal: false },
  { path: 'security.xml', category: 'metadata', normal: false },
  { path: 'WEB-INF/web.xml', category: 'metadata', normal: false },
  { path: 'WEB-INF/classes/application.properties', category: 'metadata', normal: false },
  { path: '.npmrc', category: 'metadata', normal: false },
  { path: '.docker/config.json', category: 'metadata', normal: false },
  { path: 'composer.lock', category: 'metadata', normal: false },
  { path: 'yarn.lock', category: 'metadata', normal: false },
] as const satisfies readonly SensitivePathEntry[];

export const SENSITIVE_PATHS: readonly string[] = Object.freeze(
  SENSITIVE_PATH_ENTRIES.map((entry) => entry.path),
);

export const NORMAL_SENSITIVE_PATHS: readonly string[] = Object.freeze(
  SENSITIVE_PATH_ENTRIES.filter((entry) => entry.normal).map((entry) => entry.path),
);
