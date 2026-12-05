import { lookup } from 'node:dns/promises';
import { isIP } from 'node:net';

export type HostResolver = (hostname: string) => Promise<string[]>;

export const SSRF_BLOCKED_CODE = 'SSRF_BLOCKED';

/** Validates the seed URL of a scan. Throws a descriptive error for anything but an absolute http(s) URL. */
export function parseSeedUrl(targetUrl: string): URL {
  let url: URL;
  try {
    url = new URL(targetUrl.trim());
  } catch {
    throw new Error(`Invalid target URL "${targetUrl}": expected an absolute http:// or https:// URL`);
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new Error(
      `Invalid target URL "${targetUrl}": unsupported protocol "${url.protocol}" (only http: and https: are allowed)`,
    );
  }
  if (url.hostname === '') {
    throw new Error(`Invalid target URL "${targetUrl}": missing host name`);
  }
  return url;
}

function isPrivateIpv4(address: string): boolean {
  const [first, second] = address.split('.').map(Number);
  if (first === undefined || second === undefined) {
    return false;
  }
  if (first === 0 || first === 10 || first === 127) {
    return true;
  }
  if (first === 100 && second >= 64 && second <= 127) {
    return true;
  }
  if (first === 169 && second === 254) {
    return true;
  }
  if (first === 172 && second >= 16 && second <= 31) {
    return true;
  }
  if (first === 192 && second === 168) {
    return true;
  }
  return first >= 224;
}

/** Expands an IPv6 address into its eight 16-bit groups, or returns `undefined` when it cannot be parsed. */
function expandIpv6(address: string): number[] | undefined {
  const parseGroups = (text: string): number[] | undefined => {
    if (text === '') {
      return [];
    }
    const groups: number[] = [];
    for (const part of text.split(':')) {
      if (part.includes('.')) {
        const octets = part.split('.').map(Number);
        const [first, second, third, fourth] = octets;
        const isOctet = (octet: number | undefined): boolean =>
          octet !== undefined && Number.isInteger(octet) && octet >= 0 && octet <= 255;
        if (octets.length !== 4 || ![first, second, third, fourth].every(isOctet)) {
          return undefined;
        }
        const toGroup = (high: number | undefined, low: number | undefined): number => (high ?? 0) * 256 + (low ?? 0);
        groups.push(toGroup(first, second), toGroup(third, fourth));
        continue;
      }
      if (!/^[0-9a-f]{1,4}$/i.test(part)) {
        return undefined;
      }
      groups.push(Number.parseInt(part, 16));
    }
    return groups;
  };

  const compressionIndex = address.indexOf('::');
  const head = parseGroups(compressionIndex === -1 ? address : address.slice(0, compressionIndex));
  const tail = parseGroups(compressionIndex === -1 ? '' : address.slice(compressionIndex + 2));
  if (head === undefined || tail === undefined) {
    return undefined;
  }
  if (compressionIndex === -1) {
    return head.length === 8 ? head : undefined;
  }
  const missing = 8 - head.length - tail.length;
  return missing < 1 ? undefined : [...head, ...new Array<number>(missing).fill(0), ...tail];
}

function isPrivateIpv6(address: string): boolean {
  const groups = expandIpv6(address);
  if (groups === undefined || groups.length !== 8) {
    return false;
  }
  const at = (index: number): number => groups[index] ?? 0;
  const allZero = (from: number, to: number): boolean => groups.slice(from, to).every((group) => group === 0);
  const embeddedIpv4 = (): string => `${at(6) >> 8}.${at(6) & 255}.${at(7) >> 8}.${at(7) & 255}`;

  if (allZero(0, 7) && (at(7) === 0 || at(7) === 1)) {
    return true;
  }
  if ((at(0) & 0xfe00) === 0xfc00) {
    return true;
  }
  if ((at(0) & 0xffc0) === 0xfe80) {
    return true;
  }
  if (allZero(0, 5) && at(5) === 0xffff) {
    return isPrivateIpv4(embeddedIpv4());
  }
  if (at(0) === 0x64 && at(1) === 0xff9b && allZero(2, 6)) {
    return isPrivateIpv4(embeddedIpv4());
  }
  return (at(0) & 0xff00) === 0xff00;
}

/** True for loopback, private, link-local, shared, multicast, and otherwise non-public IP addresses. */
export function isPrivateIp(address: string): boolean {
  const bare = address.replace(/^\[|\]$/g, '').split('%')[0]?.toLowerCase() ?? '';
  const family = isIP(bare);
  if (family === 4) {
    return isPrivateIpv4(bare);
  }
  if (family === 6) {
    return isPrivateIpv6(bare);
  }
  return false;
}

export function isPrivateHostname(hostname: string): boolean {
  const name = hostname.toLowerCase().replace(/\.$/, '');
  return (
    name === 'localhost' ||
    name.endsWith('.localhost') ||
    name === 'localhost.localdomain' ||
    name.endsWith('.localhost.localdomain')
  );
}

/** Resolves a host name through the operating system resolver, returning every address it maps to. */
export const lookupHostAddresses: HostResolver = async (hostname) => {
  const results = await lookup(hostname, { all: true, verbatim: true });
  return results.map((result) => result.address);
};

/**
 * Pre-flight SSRF guard for the seed URL.
 *
 * With `allowPrivateHosts` disabled the seed must not be a local/private literal address or
 * host name, and every address its host name resolves to must be public. An unresolvable host
 * is rejected as well, because it can neither be verified nor crawled.
 */
export async function assertSeedHostAllowed(
  url: URL,
  allowPrivateHosts: boolean,
  resolve: HostResolver = lookupHostAddresses,
): Promise<void> {
  if (allowPrivateHosts) {
    return;
  }
  const hostname = url.hostname.replace(/^\[|\]$/g, '');
  if (isPrivateHostname(hostname) || isPrivateIp(hostname)) {
    throw new Error(
      `${SSRF_BLOCKED_CODE}: Private or local target host is blocked: "${hostname}" is a local or private address. ` +
        'Pass allowPrivateHosts (--allow-private) to scan local targets.',
    );
  }
  let addresses: string[];
  try {
    addresses = await resolve(hostname);
  } catch (error) {
    throw new Error(`Cannot resolve target host "${hostname}": ${error instanceof Error ? error.message : String(error)}`);
  }
  const blocked = addresses.filter((address) => isPrivateIp(address));
  if (blocked.length > 0) {
    throw new Error(
      `${SSRF_BLOCKED_CODE}: target host "${hostname}" resolves to a private or local address (${blocked.join(', ')}). ` +
        'Pass allowPrivateHosts (--allow-private) to scan local targets.',
    );
  }
}
