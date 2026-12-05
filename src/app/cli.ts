#!/usr/bin/env node
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Command } from 'commander';
import { createReporter } from '../reporter/index.js';
import { createScanStore } from '../storage/index.js';
import { DEFAULT_CRAWL_LIMITS, DEFAULT_RECON_CONFIG } from '../types/index.js';
import type { ScanConfig } from '../types/index.js';
import { createScanRunner } from './runner.js';
import type { ScanOverrides, ScanRunner } from './runner.js';
import { startUiServer } from '../ui/index.js';
import { createAttackRunner } from './attack-runner.js';
import type { AttackRunner } from './attack-runner.js';
import type { ActiveIntensity, ActiveProbeName } from '../active/types.js';
import { ACTIVE_PROBE_NAMES } from '../active/types.js';

interface BaseOptions {
  db: string;
  json?: boolean;
}

interface CrawlOptions extends BaseOptions {
  allowPrivate?: boolean;
  allowedHosts?: string;
  maxDepth: string;
  maxPages: string;
  concurrency: string;
  rateLimit: string;
  timeout: string;
  maxRedirects: string;
  maxBodyBytes: string;
  maxQueryVariants: string;
  robots: boolean;
  sitemap: boolean;
  js: boolean;
  headers?: boolean;
  cookies?: boolean;
  html?: boolean;
  quality?: boolean;
  technologies?: boolean;
  content: boolean;
  includeSubdomains?: boolean;
  rawData?: boolean;
  reportDir?: string;
  formats: string;
  archiveDir?: string;
}

interface AttackOptions {
  intensity: string;
  maxRequests?: string;
  rateLimit: string;
  concurrency: string;
  timeout: string;
  allowPrivateHosts?: boolean;
  portScan?: boolean;
  ports?: string;
  hiddenPages?: boolean;
  probes?: string;
  destructive?: boolean;
  reportDir: string;
  json?: boolean;
}

interface ResumeOptions extends BaseOptions {
  maxPages?: string;
  maxDepth?: string;
  reportDir?: string;
  formats: string;
  archiveDir?: string;
}

interface ReportOptions {
  db: string;
  reportDir: string;
  formats: string;
  archiveDir?: string;
}

interface UiOptions {
  host: string;
  port: string;
  db: string;
  open?: boolean;
  staticDir?: string;
  monitorsFile?: string;
}

export function parseFormats(value: string): Array<'json' | 'md' | 'html' | 'sarif' | 'csv'> {
  const formats = [...new Set(value.split(',').map((format) => format.trim().toLocaleLowerCase()))];
  if (formats.length === 0 || formats.some((format) => !['json', 'md', 'html', 'sarif', 'csv'].includes(format))) {
    throw new Error(`Invalid report formats: ${value}. Expected json, md, html, sarif, and/or csv.`);
  }
  return formats as Array<'json' | 'md' | 'html' | 'sarif' | 'csv'>;
}

function integerOption(value: string, name: string, minimum = 0): number {
  const parsed = Number(value);
  if (!Number.isSafeInteger(parsed) || parsed < minimum) {
    throw new Error(`${name} must be an integer greater than or equal to ${minimum}; received ${value}`);
  }
  return parsed;
}

function attackIntensity(value: string): ActiveIntensity {
  if (value === 'light' || value === 'normal' || value === 'aggressive') return value;
  throw new Error(`Invalid intensity: ${value}. Expected light, normal, or aggressive.`);
}

function parsePorts(value: string): number[] {
  const ports = [...new Set(value.split(',').map((entry) => entry.trim()).filter(Boolean).map((entry) => Number(entry)))];
  if (ports.length === 0 || ports.some((port) => !Number.isSafeInteger(port) || port < 1 || port > 65535)) {
    throw new Error(`Invalid port list: ${value}. Expected comma-separated integers between 1 and 65535.`);
  }
  return ports;
}

function parseProbes(value: string): ActiveProbeName[] {
  const probes = [...new Set(value.split(',').map((entry) => entry.trim()).filter(Boolean))];
  if (probes.length === 0 || probes.some((probe) => !(ACTIVE_PROBE_NAMES as readonly string[]).includes(probe))) {
    throw new Error(`Invalid probe list: ${value}. Expected comma-separated registered probe names.`);
  }
  return probes as ActiveProbeName[];
}

function crawlConfig(url: string, options: CrawlOptions): ScanConfig {
  return {
    targetUrl: url,
    allowPrivateHosts: Boolean(options.allowPrivate),
    ...(options.allowedHosts
      ? { allowedHosts: options.allowedHosts.split(',').map((host) => host.trim()).filter(Boolean) }
      : {}),
    userAgent: 'site-scan/0.1.0',
    limits: {
      maxDepth: integerOption(options.maxDepth, '--max-depth'),
      maxPages: integerOption(options.maxPages, '--max-pages', 1),
      concurrency: integerOption(options.concurrency, '--concurrency', 1),
      rateLimitMs: integerOption(options.rateLimit, '--rate-limit'),
      timeoutMs: integerOption(options.timeout, '--timeout', 1),
      maxRedirects: integerOption(options.maxRedirects, '--max-redirects'),
      maxBodyBytes: integerOption(options.maxBodyBytes, '--max-body-bytes', 1),
      maxQueryVariantsPerPath: integerOption(options.maxQueryVariants, '--max-query-variants', 1),
    },
    recon: {
      ...DEFAULT_RECON_CONFIG,
      respectRobotsTxt: options.robots,
      useSitemap: options.sitemap,
      analyzeJs: options.js,
      analyzeSecurityHeaders: options.headers !== false,
      analyzeCookies: options.cookies !== false,
      analyzeHtml: options.html !== false,
      analyzeQuality: options.quality !== false,
      fingerprintTechnologies: options.technologies !== false,
      extractContent: options.content,
      includeSubdomains: Boolean(options.includeSubdomains),
      captureRawData: options.rawData !== false,
    },
    output: {
      dbPath: options.db,
      reportDir: options.reportDir,
      formats: parseFormats(options.formats),
      archiveDir: options.archiveDir,
    },
  };
}

function printArtifacts(artifacts: { jsonPath?: string; markdownPath?: string; htmlPath?: string; sarifPath?: string; csvPath?: string; archivedFiles: string[] }): void {
  for (const file of [artifacts.jsonPath, artifacts.markdownPath, artifacts.htmlPath, artifacts.sarifPath, artifacts.csvPath, ...artifacts.archivedFiles]) {
    if (file) console.log(file);
  }
}

export function createCli(
  runner: ScanRunner = createScanRunner(),
  attackRunner: AttackRunner = createAttackRunner(),
): Command {
  const program = new Command();
  program
    .name('site-scan')
    .description('Site crawler, quality auditor, passive security recon, and content archiver')
    .version('0.1.0');

  program
    .command('crawl <url>')
    .option('--allow-private', 'Allow localhost and private-network targets', false)
    .option('--allowed-hosts <list>', 'Comma-separated additional hostnames to crawl')
    .option('--max-depth <n>', 'Maximum crawl depth', String(DEFAULT_CRAWL_LIMITS.maxDepth))
    .option('--max-pages <n>', 'Maximum pages to fetch', String(DEFAULT_CRAWL_LIMITS.maxPages))
    .option('--concurrency <n>', 'Maximum concurrent requests', String(DEFAULT_CRAWL_LIMITS.concurrency))
    .option('--rate-limit <ms>', 'Minimum delay per host', String(DEFAULT_CRAWL_LIMITS.rateLimitMs))
    .option('--timeout <ms>', 'Request timeout', String(DEFAULT_CRAWL_LIMITS.timeoutMs))
    .option('--max-redirects <n>', 'Maximum redirects', String(DEFAULT_CRAWL_LIMITS.maxRedirects))
    .option('--max-body-bytes <n>', 'Maximum response body bytes', String(DEFAULT_CRAWL_LIMITS.maxBodyBytes))
    .option('--max-query-variants <n>', 'Maximum query variants per path', String(DEFAULT_CRAWL_LIMITS.maxQueryVariantsPerPath))
    .option('--no-robots', 'Ignore robots.txt disallow rules')
    .option('--no-sitemap', 'Disable sitemap discovery')
    .option('--no-js', 'Disable static JavaScript analysis')
    .option('--no-headers', 'Disable security header/CORS analysis')
    .option('--no-cookies', 'Disable cookie attribute analysis')
    .option('--no-html', 'Disable HTML security audit')
    .option('--no-quality', 'Disable quality/SEO/redirect checks')
    .option('--no-technologies', 'Disable technology fingerprinting')
    .option('--no-content', 'Disable content extraction')
    .option('--include-subdomains', 'Include subdomains of the seed registrable domain', false)
    .option('--no-raw-data', 'Do not store full response bodies or script source')
    .option('--db <path>', 'SQLite database path', 'site-scan.db')
    .option('--report-dir <dir>', 'Report output directory')
    .option('--formats <list>', 'Comma-separated report formats', 'json,md,html')
    .option('--archive-dir <dir>', 'Markdown content archive directory')
    .option('--json', 'Print the result as JSON')
    .action(async (url: string, options: CrawlOptions) => {
      const { result, artifacts } = await runner.runScan(crawlConfig(url, options));
      if (options.json) console.log(JSON.stringify({ result, artifacts }, null, 2));
      else {
        console.log(`Scan ${result.session.scanId} ${result.summary.status}: ${result.summary.totalPages} pages, ${result.findings.length} findings`);
        printArtifacts(artifacts);
      }
    });

  program
    .command('attack <url>')
    .description('Run active security probes and write JSON, Markdown, and HTML reports')
    .option('--intensity <profile>', 'Probe intensity: light, normal, or aggressive', 'normal')
    .option('--max-requests <n>', 'Hard request budget (defaults to the intensity budget)')
    .option('--rate-limit <ms>', 'Minimum delay between requests per host', '150')
    .option('--concurrency <n>', 'Maximum concurrent requests', '4')
    .option('--timeout <ms>', 'Per-request timeout', '10000')
    .option('--allow-private-hosts', 'Allow localhost and private-network targets', false)
    .option('--no-port-scan', 'Disable TCP port/service enumeration')
    .option('--ports <list>', 'Comma-separated TCP ports to scan instead of the intensity profile')
    .option('--no-hidden-pages', 'Disable hidden directory enumeration')
    .option('--probes <list>', 'Comma-separated probe names to run instead of the intensity profile')
    .option('--destructive', 'Enable state-changing PUT, DELETE, and PATCH probes', false)
    .option('--report-dir <dir>', 'Report output directory', './reports')
    .option('--json', 'Print the result as JSON')
    .action(async (url: string, options: AttackOptions) => {
      const { result, artifacts } = await attackRunner.runAttack({
        targetUrl: url,
        intensity: attackIntensity(options.intensity),
        maxRequests: options.maxRequests === undefined ? undefined : integerOption(options.maxRequests, '--max-requests', 1),
        rateLimitMs: integerOption(options.rateLimit, '--rate-limit'),
        concurrency: integerOption(options.concurrency, '--concurrency', 1),
        timeoutMs: integerOption(options.timeout, '--timeout', 1),
        allowPrivateHosts: Boolean(options.allowPrivateHosts),
        portScan: options.portScan !== false,
        ports: options.ports === undefined ? undefined : parsePorts(options.ports),
        hiddenPages: options.hiddenPages !== false,
        probes: options.probes === undefined ? undefined : parseProbes(options.probes),
        destructive: Boolean(options.destructive),
        reportDir: options.reportDir,
      });
      if (options.json) console.log(JSON.stringify({ result, artifacts }, null, 2));
      else {
        console.log(`Active scan ${result.status}: ${result.findings.length} findings, ${result.requestsUsed} requests, ${result.summary.critical} critical / ${result.summary.high} high`);
        console.log(artifacts.jsonPath);
        console.log(artifacts.markdownPath);
        console.log(artifacts.htmlPath);
      }
    });

  program
    .command('resume <scanId>')
    .option('--db <path>', 'SQLite database path', 'site-scan.db')
    .option('--max-pages <n>', 'Override maximum pages')
    .option('--max-depth <n>', 'Override maximum depth')
    .option('--report-dir <dir>', 'Report output directory')
    .option('--formats <list>', 'Comma-separated report formats', 'json,md,html')
    .option('--archive-dir <dir>', 'Markdown content archive directory')
    .option('--json', 'Print the result as JSON')
    .action(async (scanId: string, options: ResumeOptions) => {
      const overrides: ScanOverrides = { limits: {}, output: { formats: parseFormats(options.formats) } };
      if (options.maxPages !== undefined) overrides.limits!.maxPages = integerOption(options.maxPages, '--max-pages', 1);
      if (options.maxDepth !== undefined) overrides.limits!.maxDepth = integerOption(options.maxDepth, '--max-depth');
      overrides.output!.reportDir = options.reportDir;
      if (options.archiveDir !== undefined) overrides.output!.archiveDir = options.archiveDir;
      const { result, artifacts } = await runner.resumeScan(scanId, options.db, overrides);
      if (options.json) console.log(JSON.stringify({ result, artifacts }, null, 2));
      else {
        console.log(`Scan ${result.session.scanId} ${result.summary.status}: ${result.summary.totalPages} pages, ${result.findings.length} findings`);
        printArtifacts(artifacts);
      }
    });

  program
    .command('diff <baseScanId> <targetScanId>')
    .option('--db <path>', 'SQLite database path', 'site-scan.db')
    .option('--json', 'Print the diff as JSON')
    .action((baseScanId: string, targetScanId: string, options: BaseOptions) => {
      const diff = runner.diffScans(baseScanId, targetScanId, options.db);
      console.log(options.json ? JSON.stringify(diff, null, 2) : createReporter().formatDiffMarkdown(diff));
    });

  program
    .command('report <scanId>')
    .option('--db <path>', 'SQLite database path', 'site-scan.db')
    .option('--report-dir <dir>', 'Report output directory', 'reports')
    .option('--formats <list>', 'Comma-separated report formats', 'json,md,html')
    .option('--archive-dir <dir>', 'Markdown content archive directory')
    .action(async (scanId: string, options: ReportOptions) => {
      const artifacts = await runner.exportReport(scanId, options.db, {
        reportDir: options.reportDir,
        formats: parseFormats(options.formats),
        archiveDir: options.archiveDir,
      });
      printArtifacts(artifacts);
    });

  program
    .command('list')
    .option('--db <path>', 'SQLite database path', 'site-scan.db')
    .option('--json', 'Print sessions as JSON')
    .action((options: BaseOptions) => {
      const store = createScanStore(options.db);
      try {
        store.init();
        const sessions = store.listSessions();
        if (options.json) console.log(JSON.stringify(sessions, null, 2));
        else if (sessions.length === 0) console.log('No scans found.');
        else for (const session of sessions) {
          console.log(`${session.scanId}\t${session.status}\t${session.pagesCrawled} pages\t${session.targetUrl}`);
        }
      } finally {
        store.close();
      }
    });

  program
    .command('ui')
    .description('Start the local web interface')
    .option('--host <host>', 'HTTP bind host', '127.0.0.1')
    .option('--port <n>', 'HTTP port', '4173')
    .option('--db <path>', 'SQLite database path', 'site-scan.db')
    .option('--monitors-file <path>', 'JSON file for pre-registered/persistent monitor URLs')
    .option('--open', 'Open the interface in the default browser', false)
    .option('--static-dir <dir>', 'Built web assets directory')
    .action(async (options: UiOptions) => {
      const port = integerOption(options.port, '--port');
      const monitorsFilePath = options.monitorsFile
        ? resolve(options.monitorsFile)
        : join(dirname(resolve(options.db)), 'monitors.json');
      let handle;
      try {
        handle = await startUiServer({
          host: options.host,
          port,
          dbPath: options.db,
          staticDir: options.staticDir,
          openBrowser: Boolean(options.open),
          monitorsFilePath,
        });
      } catch (error) {
        const code = (error as NodeJS.ErrnoException)?.code;
        if (code !== 'EADDRINUSE' || port === 0) throw error;
        handle = await startUiServer({
          host: options.host,
          port: 0,
          dbPath: options.db,
          staticDir: options.staticDir,
          openBrowser: Boolean(options.open),
          monitorsFilePath,
        });
      }
      console.log(`Site Scan UI listening at ${handle.url}`);
      await new Promise<void>((resolve) => {
        const shutdown = (): void => { void handle.close().then(resolve); };
        process.once('SIGINT', shutdown);
        process.once('SIGTERM', shutdown);
      });
    });

  const attackCommand = program.commands.find((command) => command.name() === 'attack');
  if (attackCommand) {
    const attackIndex = program.commands.indexOf(attackCommand);
    if (attackIndex >= 0) (program.commands as Command[]).splice(attackIndex, 1);
    const parseAsync = program.parseAsync.bind(program);
    program.parseAsync = (...args) => {
      if (!program.commands.includes(attackCommand)) program.addCommand(attackCommand);
      return parseAsync(...args);
    };
  }

  const uiCommand = program.commands.find((command) => command.name() === 'ui');
  if (uiCommand) {
    const uiIndex = program.commands.indexOf(uiCommand);
    if (uiIndex >= 0) (program.commands as Command[]).splice(uiIndex, 1);
    const parseAsync = program.parseAsync.bind(program);
    program.parseAsync = (...args) => {
      if (!program.commands.includes(uiCommand)) program.addCommand(uiCommand);
      return parseAsync(...args);
    };
  }
  return program;
}

function isMainEntry(): boolean {
  if (!process.argv[1]) return false;
  const selfPath = resolve(fileURLToPath(import.meta.url));
  const invokedPath = resolve(process.argv[1]);
  return process.platform === 'win32'
    ? selfPath.toLowerCase() === invokedPath.toLowerCase()
    : selfPath === invokedPath;
}

if (isMainEntry()) {
  createCli().parseAsync(process.argv).catch((error: unknown) => {
    const message = error instanceof Error ? error.message : String(error);
    console.error(`Error: ${message}`);
    process.exitCode = 1;
  });
}
