import { describe, expect, it } from 'vitest';
import { resolveActiveScanOptions } from '../../src/active/engine.js';
import { activeProbeRegistry } from '../../src/active/probes/index.js';
import { NORMAL_SENSITIVE_PATHS, SENSITIVE_PATHS } from '../../src/active/sensitive-wordlist.js';
import { ACTIVE_PROBE_NAMES } from '../../src/active/types.js';

describe('active scan profiles and registry', () => {
  it('registers every public probe exactly once', () => {
    const names = activeProbeRegistry.map((probe) => probe.name);
    expect(new Set(names).size).toBe(names.length);
    expect([...names].sort()).toEqual([...ACTIVE_PROBE_NAMES].sort());
  });

  it('resolves light defaults and its focused probe set', () => {
    const options = resolveActiveScanOptions({ targetUrl: 'https://example.invalid/', intensity: 'light' });
    expect(options.maxRequests).toBe(80);
    expect(options.rateLimitMs).toBe(150);
    expect(options.concurrency).toBe(4);
    expect(options.timeoutMs).toBe(10000);
    expect(options.destructive).toBe(false);
    expect(options.probes).toEqual([
      'http-methods', 'cors', 'open-redirect', 'reflected-xss',
      'api-docs-graphql', 'waf-fingerprint', 'tls-certificate',
    ]);
  });

  it('expands normal and aggressive profiles without implicitly enabling destruction', () => {
    const normal = resolveActiveScanOptions({ targetUrl: 'https://example.invalid/' });
    expect(normal.maxRequests).toBe(500);
    expect(normal.probes).toContain('sensitive-paths');
    expect(normal.probes).toContain('hidden-pages');
    expect(normal.probes).toContain('port-scan');
    expect(normal.probes).toContain('sql-injection');
    expect(normal.probes).not.toContain('host-header-injection');
    expect(normal.destructive).toBe(false);

    const aggressive = resolveActiveScanOptions({ targetUrl: 'https://example.invalid/', intensity: 'aggressive' });
    expect(aggressive.maxRequests).toBe(1200);
    expect(aggressive.probes).toContain('host-header-injection');
    expect(aggressive.probes).toContain('crlf-injection');
    expect(aggressive.destructive).toBe(false);
  });

  it('validates limits and supports focused library scans', () => {
    const focused = resolveActiveScanOptions({
      targetUrl: 'https://example.invalid/',
      intensity: 'aggressive',
      probes: ['sql-injection'],
      maxRequests: 19,
      destructive: true,
    });
    expect(focused.probes).toEqual(['sql-injection']);
    expect(focused.maxRequests).toBe(19);
    expect(focused.destructive).toBe(true);
    expect(() => resolveActiveScanOptions({ targetUrl: 'https://example.invalid/', maxRequests: 0 })).toThrow(/maxRequests/);
    expect(() => resolveActiveScanOptions({ targetUrl: 'file:///etc/passwd' })).toThrow(/Invalid|protocol/i);
  });

  it('uses a curated unique 150/80 sensitive-path wordlist', () => {
    expect(SENSITIVE_PATHS).toHaveLength(150);
    expect(NORMAL_SENSITIVE_PATHS).toHaveLength(80);
    expect(new Set(SENSITIVE_PATHS).size).toBe(150);
    expect(new Set(NORMAL_SENSITIVE_PATHS).size).toBe(80);
  });
});
