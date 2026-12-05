import { lookup } from 'node:dns/promises';
import { isIP } from 'node:net';
import { isPrivateHost } from '../crawler/url-utils.js';

function isPrivateAddress(hostname: string): boolean {
  const host = hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
  if (isPrivateHost(host) || host === '::') return true;
  const mappedDotted = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/.exec(host)?.[1];
  if (mappedDotted) return isPrivateHost(mappedDotted);
  const mappedHex = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(host);
  if (mappedHex) {
    const high = Number.parseInt(mappedHex[1] ?? '0', 16);
    const low = Number.parseInt(mappedHex[2] ?? '0', 16);
    return isPrivateHost(`${high >>> 8}.${high & 255}.${low >>> 8}.${low & 255}`);
  }
  return false;
}

export class ScopeViolationError extends Error {
  override readonly name = 'ScopeViolationError';
}

function hostnameFromAllowedHost(entry: string): string | null {
  const candidate = entry.trim();
  if (!candidate) return null;
  try {
    if (candidate.includes('://')) return new URL(candidate).hostname.toLowerCase().replace(/\.$/, '');
    // Parse host:port and bracketed IPv6 without treating a path as part of the host.
    const parsed = new URL(`http://${candidate}`);
    return parsed.hostname.toLowerCase().replace(/\.$/, '');
  } catch {
    return null;
  }
}

export class ActiveScope {
  private readonly hosts: Set<string>;

  constructor(targetUrl: string, allowedHosts: string[] = [], private readonly allowPrivateHosts = false) {
    let target: URL;
    try {
      target = new URL(targetUrl);
    } catch {
      throw new ScopeViolationError(`Invalid target URL: ${targetUrl}`);
    }
    if (!['http:', 'https:'].includes(target.protocol)) {
      throw new ScopeViolationError(`Unsupported target protocol: ${target.protocol}`);
    }
    if (target.username || target.password) {
      throw new ScopeViolationError('Target URLs containing credentials are not supported.');
    }
    this.hosts = new Set<string>();
    this.hosts.add(target.hostname.toLowerCase().replace(/\.$/, ''));
    for (const entry of allowedHosts) {
      const hostname = hostnameFromAllowedHost(entry);
      if (hostname) this.hosts.add(hostname);
    }
  }

  parse(rawUrl: string, baseUrl?: string): URL {
    let url: URL;
    try {
      url = new URL(rawUrl, baseUrl);
    } catch {
      throw new ScopeViolationError(`Invalid request URL: ${rawUrl}`);
    }
    if (!['http:', 'https:'].includes(url.protocol)) {
      throw new ScopeViolationError(`Out-of-scope protocol: ${url.protocol}`);
    }
    if (url.username || url.password) {
      throw new ScopeViolationError('Requests containing URL credentials are blocked.');
    }
    const hostname = url.hostname.toLowerCase().replace(/\.$/, '');
    if (!this.hosts.has(hostname)) {
      throw new ScopeViolationError(`Out-of-scope host blocked: ${hostname}`);
    }
    if (!this.allowPrivateHosts && isPrivateAddress(hostname)) {
      throw new ScopeViolationError(`Private or loopback host blocked: ${hostname}`);
    }
    url.hash = '';
    return url;
  }

  async assertResolvable(rawUrl: string, baseUrl?: string): Promise<URL> {
    const url = this.parse(rawUrl, baseUrl);
    if (this.allowPrivateHosts) return url;
    // Literal addresses have already been checked. Resolve names to prevent public
    // hostnames from directing the scanner to loopback or private addresses.
    const literalHost = url.hostname.replace(/^\[|\]$/g, '').replace(/%.*$/, '');
    if (isIP(literalHost)) return url;
    let addresses: Array<{ address: string }>;
    try {
      addresses = await lookup(url.hostname, { all: true, verbatim: true });
    } catch (error) {
      throw new ScopeViolationError(`Unable to resolve target host ${url.hostname}: ${error instanceof Error ? error.message : String(error)}`);
    }
    if (addresses.length === 0 || addresses.some(({ address }) => isPrivateAddress(address))) {
      throw new ScopeViolationError(`Target host resolves to a private or unavailable address: ${url.hostname}`);
    }
    return url;
  }

  isInScope(rawUrl: string, baseUrl?: string): boolean {
    try {
      this.parse(rawUrl, baseUrl);
      return true;
    } catch {
      return false;
    }
  }
}
