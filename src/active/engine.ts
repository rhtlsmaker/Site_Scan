import { discoverActiveSurface } from './discovery.js';
import { sanitizeEvidence, safeFindingUrl } from './evidence.js';
import { ActiveHttpClient, RequestBudgetExceededError } from './http-client.js';
import { activeProbeRegistry } from './probes/index.js';
import { ActiveScope } from './scope.js';
import type {
  ActiveDiscovery,
  ActiveFinding,
  ActiveIntensity,
  ActiveProgress,
  ActiveScanError,
  ActiveScanOptions,
  ActiveScanResult,
  ResolvedActiveScanOptions,
} from './types.js';

const PROFILE_BUDGETS: Record<ActiveIntensity, number> = { light: 80, normal: 500, aggressive: 1200 };
const LIGHT_PROBES = [
  'http-methods',
  'cors',
  'open-redirect',
  'reflected-xss',
  'api-docs-graphql',
  'waf-fingerprint',
  'tls-certificate',
] as const;
const NORMAL_ADDITIONS = [
  'sql-injection',
  'path-traversal',
  'sensitive-paths',
  'hidden-pages',
  'port-scan',
  'jwt-analysis',
  'directory-listing',
  'debug-exposure',
  'source-map-exposure',
  'login-admin-surface',
] as const;
const AGGRESSIVE_ADDITIONS = ['host-header-injection', 'crlf-injection'] as const;

function profileProbes(intensity: ActiveIntensity): ResolvedActiveScanOptions['probes'] {
  if (intensity === 'light') return [...LIGHT_PROBES];
  if (intensity === 'normal') return [...LIGHT_PROBES, ...NORMAL_ADDITIONS];
  return [...LIGHT_PROBES, ...NORMAL_ADDITIONS, ...AGGRESSIVE_ADDITIONS];
}

function numberOption(value: number | undefined, fallback: number, name: string, minimum: number): number {
  const resolved = value ?? fallback;
  if (!Number.isSafeInteger(resolved) || resolved < minimum) {
    throw new Error(`${name} must be an integer greater than or equal to ${minimum}; received ${String(value)}`);
  }
  return resolved;
}

export function resolveActiveScanOptions(options: ActiveScanOptions): ResolvedActiveScanOptions {
  const intensity = options.intensity ?? 'normal';
  if (!['light', 'normal', 'aggressive'].includes(intensity)) {
    throw new Error(`Invalid active scan intensity: ${String(intensity)}`);
  }
  let targetUrl: string;
  try {
    const parsed = new URL(options.targetUrl);
    if (!['http:', 'https:'].includes(parsed.protocol)) {
      throw new Error(`Unsupported active scan target protocol: ${parsed.protocol}`);
    }
    targetUrl = parsed.toString();
  } catch (error) {
    if (error instanceof Error && error.message.startsWith('Unsupported active scan')) throw error;
    throw new Error(`Invalid active scan target URL: ${options.targetUrl}`);
  }
  const requestedProbes = options.probes ?? profileProbes(intensity);
  const registryNames = new Set(activeProbeRegistry.map((probe) => probe.name));
  if (requestedProbes.some((probe) => !registryNames.has(probe))) {
    throw new Error('One or more requested active probes are not registered.');
  }
  const selected = new Set(requestedProbes);
  const portScan = options.portScan ?? true;
  const hiddenPages = options.hiddenPages ?? true;
  const ports = [...new Set(options.ports ?? [])];
  if (ports.some((port) => !Number.isSafeInteger(port) || port < 1 || port > 65535)) {
    throw new Error('ports must contain integers between 1 and 65535.');
  }
  if (!portScan) selected.delete('port-scan');
  if (!hiddenPages) selected.delete('hidden-pages');
  return {
    targetUrl,
    allowedHosts: [...new Set(options.allowedHosts ?? [])].sort(),
    allowPrivateHosts: options.allowPrivateHosts ?? false,
    intensity,
    maxRequests: numberOption(options.maxRequests, PROFILE_BUDGETS[intensity], 'maxRequests', 1),
    rateLimitMs: numberOption(options.rateLimitMs, 150, 'rateLimitMs', 0),
    concurrency: numberOption(options.concurrency, 4, 'concurrency', 1),
    timeoutMs: numberOption(options.timeoutMs, 10_000, 'timeoutMs', 1),
    maxBodyBytes: numberOption(options.maxBodyBytes, 2 * 1024 * 1024, 'maxBodyBytes', 1),
    portScan,
    ports,
    hiddenPages,
    destructive: options.destructive ?? false,
    signal: options.signal,
    onProgress: options.onProgress,
    probes: activeProbeRegistry.filter((probe) => selected.has(probe.name)).map((probe) => probe.name),
  };
}

function isAbort(error: unknown, signal?: AbortSignal): boolean {
  return Boolean(signal?.aborted) || (error instanceof Error && error.name === 'AbortError');
}

export async function runActiveScan(input: ActiveScanOptions): Promise<ActiveScanResult> {
  const options = resolveActiveScanOptions(input);
  const startedAtMs = Date.now();
  const startedAt = new Date(startedAtMs).toISOString();
  const scope = new ActiveScope(options.targetUrl, options.allowedHosts, options.allowPrivateHosts);
  await scope.assertResolvable(options.targetUrl);
  const client = new ActiveHttpClient(scope, options);
  const findings: ActiveFinding[] = [];
  const errors: ActiveScanError[] = [];
  let budgetExhausted = false;
  let status: ActiveScanResult['status'] = 'completed';
  let discovery: ActiveDiscovery = { responses: [], urls: [], forms: [], scripts: [], directories: [] };

  const emit = (phase: ActiveProgress['phase'], currentProbe: string): void => {
    options.onProgress?.({
      phase,
      currentProbe,
      requestsUsed: client.requestsUsed,
      findingsCount: findings.length,
    });
  };

  try {
    discovery = await discoverActiveSurface(client, options, () => emit('discovery', 'surface-discovery'));
  } catch (error) {
    if (error instanceof RequestBudgetExceededError) budgetExhausted = true;
    else if (isAbort(error, options.signal)) status = 'aborted';
    else errors.push({ probe: 'surface-discovery', message: sanitizeEvidence(error instanceof Error ? error.message : String(error)) });
  }

  if (!budgetExhausted && status !== 'aborted') {
    for (const probe of activeProbeRegistry) {
      if (!options.probes.includes(probe.name)) continue;
      if (options.signal?.aborted) {
        status = 'aborted';
        break;
      }
      emit('probing', probe.name);
      try {
        const produced = await probe.run({
          options,
          client,
          discovery,
          report: (currentProbe = probe.name) => emit('probing', currentProbe),
        });
        findings.push(...produced);
      } catch (error) {
        if (error instanceof RequestBudgetExceededError) {
          budgetExhausted = true;
          break;
        }
        if (isAbort(error, options.signal)) {
          status = 'aborted';
          break;
        }
        errors.push({ probe: probe.name, message: sanitizeEvidence(error instanceof Error ? error.message : String(error)) });
      }
    }
  }

  const deduplicated = new Map<string, ActiveFinding>();
  for (const finding of findings) if (!deduplicated.has(finding.id)) deduplicated.set(finding.id, finding);
  const ordered = [...deduplicated.values()].sort((a, b) =>
    a.probe.localeCompare(b.probe)
    || a.url.localeCompare(b.url)
    || a.method.localeCompare(b.method)
    || a.title.localeCompare(b.title)
    || a.id.localeCompare(b.id));
  const completedAtMs = Date.now();
  const summary = {
    total: ordered.length,
    critical: ordered.filter((finding) => finding.severity === 'critical').length,
    high: ordered.filter((finding) => finding.severity === 'high').length,
    medium: ordered.filter((finding) => finding.severity === 'medium').length,
    low: ordered.filter((finding) => finding.severity === 'low').length,
    info: ordered.filter((finding) => finding.severity === 'info').length,
    requestsUsed: client.requestsUsed,
    durationMs: completedAtMs - startedAtMs,
  };
  emit('complete', 'complete');
  return {
    targetUrl: safeFindingUrl(options.targetUrl),
    intensity: options.intensity,
    startedAt,
    completedAt: new Date(completedAtMs).toISOString(),
    status,
    budgetExhausted,
    requestsUsed: client.requestsUsed,
    findings: ordered,
    errors,
    summary,
  };
}
