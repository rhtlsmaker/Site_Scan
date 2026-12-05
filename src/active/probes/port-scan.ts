import { isIP, connect as netConnect, type Socket } from 'node:net';
import { connect as tlsConnect, type TLSSocket } from 'node:tls';
import type {
  ActiveFinding,
  ActiveProbe,
  ActiveProbeContext,
  ActiveSeverity,
} from '../types.js';
import { createFinding } from '../probe.js';

interface PortRisk {
  service: string;
  severity: ActiveSeverity;
  cwe: string;
  description: string;
  remediation: string;
}

interface PortObservation {
  port: number;
  open: boolean;
  service: string;
  banner: string;
  tls?: {
    protocol: string;
    cipher: string;
    issuer: string;
    subject: string;
  };
}

const NORMAL_PORTS = [
  21, 22, 23, 25, 53, 80, 81, 110, 111, 135, 139, 143, 443, 445,
  465, 587, 993, 995, 1433, 1521, 2049, 2375, 3000, 3306, 3389,
  5000, 5432, 5900, 6379, 6443, 7001, 8000, 8080, 8081, 8443,
  9000, 9090, 9200, 11211, 27017,
] as const;

const AGGRESSIVE_PORTS = [
  ...NORMAL_PORTS, 1080, 2082, 2083, 2181, 2376, 3001, 4000, 4443, 4848,
  5001, 5601, 5672, 5984, 6001, 7002, 8008, 8082, 8088, 8181, 8888,
  9001, 9042, 9092, 9443, 10000, 10250, 15672, 25565, 27018, 50000,
  61616,
] as const;

const TLS_PORTS = new Set([443, 465, 636, 993, 995, 6443, 8443, 9443, 10250]);
const HTTP_PORTS = new Set([80, 81, 3000, 5000, 7001, 8000, 8008, 8080, 8081, 8082, 8088, 8181, 8888, 9000, 9090, 10000, 15672]);
const HTTP_TLS_PORTS = new Set([443, 8443, 9443, 6443]);

const RISKS: Record<number, PortRisk> = {
  21: { service: 'ftp', severity: 'high', cwe: 'CWE-319', description: 'FTP exposes credentials and data in plaintext.', remediation: 'Disable plaintext FTP and use SFTP or FTPS with strong authentication.' },
  22: { service: 'ssh', severity: 'low', cwe: 'CWE-284', description: 'An SSH service is reachable from the network.', remediation: 'Restrict SSH to trusted networks, disable password authentication, and keep the daemon patched.' },
  23: { service: 'telnet', severity: 'high', cwe: 'CWE-319', description: 'Telnet transmits credentials and session data in plaintext.', remediation: 'Disable Telnet and replace it with SSH.' },
  25: { service: 'smtp', severity: 'low', cwe: 'CWE-284', description: 'An SMTP service is reachable from the network.', remediation: 'Require authentication and TLS, and restrict relay access.' },
  53: { service: 'dns', severity: 'low', cwe: 'CWE-284', description: 'A DNS service is reachable from the network.', remediation: 'Restrict recursive queries and zone transfers to trusted clients.' },
  445: { service: 'smb', severity: 'high', cwe: 'CWE-284', description: 'SMB file sharing is reachable and is a common lateral-movement target.', remediation: 'Block SMB at the network boundary, disable SMBv1, and require signing.' },
  1433: { service: 'mssql', severity: 'high', cwe: 'CWE-306', description: 'Microsoft SQL Server is reachable from the network.', remediation: 'Restrict database access to application hosts and require strong authentication.' },
  1521: { service: 'oracle', severity: 'high', cwe: 'CWE-306', description: 'Oracle Database listener is reachable from the network.', remediation: 'Restrict listener access and require strong authentication.' },
  2375: { service: 'docker', severity: 'high', cwe: 'CWE-306', description: 'The Docker daemon API is exposed without a network boundary.', remediation: 'Disable the TCP Docker API or protect it with mutual TLS and strict firewall rules.' },
  2376: { service: 'docker-tls', severity: 'medium', cwe: 'CWE-284', description: 'The Docker daemon TLS API is reachable from the network.', remediation: 'Restrict the Docker API to trusted management hosts and verify client certificates.' },
  3306: { service: 'mysql', severity: 'high', cwe: 'CWE-306', description: 'MySQL is reachable from the network.', remediation: 'Bind MySQL to trusted interfaces, restrict firewall access, and require strong authentication.' },
  3389: { service: 'rdp', severity: 'high', cwe: 'CWE-284', description: 'Remote Desktop is reachable from the network.', remediation: 'Place RDP behind a VPN or gateway, enable NLA, and enforce account lockout.' },
  5432: { service: 'postgresql', severity: 'high', cwe: 'CWE-306', description: 'PostgreSQL is reachable from the network.', remediation: 'Restrict database access to application hosts and require strong authentication.' },
  5900: { service: 'vnc', severity: 'high', cwe: 'CWE-306', description: 'VNC is reachable from the network.', remediation: 'Disable direct VNC exposure and tunnel it through an authenticated gateway.' },
  6379: { service: 'redis', severity: 'high', cwe: 'CWE-306', description: 'Redis is reachable from the network and commonly lacks authentication.', remediation: 'Bind Redis to trusted interfaces, enable authentication/ACLs, and block public access.' },
  6443: { service: 'kubernetes-api', severity: 'medium', cwe: 'CWE-284', description: 'The Kubernetes API server is reachable from the network.', remediation: 'Restrict the API server to trusted networks and enforce strong authentication and authorization.' },
  9200: { service: 'elasticsearch', severity: 'high', cwe: 'CWE-306', description: 'Elasticsearch is reachable from the network.', remediation: 'Enable security features and restrict the HTTP API to trusted hosts.' },
  10250: { service: 'kubelet', severity: 'high', cwe: 'CWE-306', description: 'The Kubernetes kubelet API is reachable from the network.', remediation: 'Restrict kubelet access, enable authentication/authorization, and disable anonymous access.' },
  11211: { service: 'memcached', severity: 'high', cwe: 'CWE-306', description: 'Memcached is reachable from the network.', remediation: 'Bind Memcached to localhost or trusted networks and block public access.' },
  27017: { service: 'mongodb', severity: 'high', cwe: 'CWE-306', description: 'MongoDB is reachable from the network and may allow unauthenticated access.', remediation: 'Enable authentication, bind to trusted interfaces, and block public access.' },
  27018: { service: 'mongodb', severity: 'high', cwe: 'CWE-306', description: 'MongoDB is reachable from the network.', remediation: 'Enable authentication, bind to trusted interfaces, and block public access.' },
};

const PORT_SERVICES: Record<number, string> = {
  21: 'ftp', 22: 'ssh', 23: 'telnet', 25: 'smtp', 53: 'dns',
  80: 'http', 81: 'http-alt', 110: 'pop3', 111: 'rpcbind', 135: 'msrpc',
  139: 'netbios-ssn', 143: 'imap', 443: 'https', 445: 'smb', 465: 'smtps',
  587: 'submission', 636: 'ldaps', 993: 'imaps', 995: 'pop3s', 1080: 'socks',
  1433: 'mssql', 1521: 'oracle', 2049: 'nfs', 2082: 'cpanel', 2083: 'cpanel-ssl',
  2181: 'zookeeper', 2375: 'docker', 2376: 'docker-tls', 3000: 'http-alt',
  3001: 'https-alt', 3306: 'mysql', 3389: 'rdp', 4000: 'http-alt', 4443: 'https-alt',
  4848: 'glassfish', 5000: 'http-alt', 5001: 'https-alt', 5432: 'postgresql',
  5601: 'kibana', 5672: 'amqp', 5900: 'vnc', 5984: 'couchdb', 6001: 'http-alt',
  6379: 'redis', 6443: 'kubernetes-api', 7001: 'weblogic', 7002: 'weblogic-ssl',
  8000: 'http-alt', 8008: 'http-alt', 8080: 'http-proxy', 8081: 'http-alt',
  8082: 'http-alt', 8088: 'http-alt', 8181: 'http-alt', 8443: 'https-alt',
  8888: 'http-alt', 9000: 'http-alt', 9001: 'http-alt', 9042: 'cassandra',
  9090: 'http-alt', 9092: 'kafka', 9200: 'elasticsearch', 9443: 'https-alt',
  10000: 'webmin', 10250: 'kubelet', 11211: 'memcached', 15672: 'rabbitmq-management',
  25565: 'minecraft', 27017: 'mongodb', 27018: 'mongodb', 50000: 'db2', 61616: 'activemq',
};

const HTTP_REQUEST = 'GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: SiteScan-Active/1.0\r\nAccept: */*\r\nConnection: close\r\n\r\n';

function safeBanner(value: string): string {
  return value.replace(/\r/g, '\\r').replace(/\n/g, '\\n').replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, '').slice(0, 220);
}

export function serviceNameForPort(port: number): string {
  return RISKS[port]?.service ?? PORT_SERVICES[port] ?? 'unknown';
}

function serviceFromBanner(port: number, banner: string, tls: boolean): string {
  const mapped = serviceNameForPort(port);
  if (mapped !== 'unknown') return mapped;
  if (tls) return 'tls';
  if (/^SSH-/i.test(banner)) return 'ssh';
  if (/^220[\s-]/.test(banner) && /ftp/i.test(banner)) return 'ftp';
  if (/^220[\s-]/.test(banner)) return 'smtp';
  if (/^HTTP\/\d/i.test(banner)) return 'http';
  if (/redis/i.test(banner) || /^\+PONG/i.test(banner)) return 'redis';
  if (/mysql|mariadb/i.test(banner)) return 'mysql';
  return 'unknown';
}

function httpStatusFromBanner(banner: string): string {
  return /^HTTP\/\d(?:\.\d)?\s+(\d{3}[^\r\n]*)/i.exec(banner)?.[1]?.trim() ?? '';
}

function httpServerFromBanner(banner: string): string {
  return /^server\s*:\s*([^\r\n]+)/im.exec(banner)?.[1]?.trim() ?? '';
}

function connectPlain(host: string, port: number, timeoutMs: number, payload?: string, fallbackPayload?: string): Promise<{ open: boolean; banner: string }> {
  return new Promise((resolve) => {
    let settled = false;
    let connected = false;
    let buffer = '';
    let timer: NodeJS.Timeout | undefined;
    let fallbackTimer: NodeJS.Timeout | undefined;
    const socket: Socket = netConnect({ host, port });
    const finish = (open: boolean): void => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      if (fallbackTimer) clearTimeout(fallbackTimer);
      socket.destroy();
      resolve({ open, banner: safeBanner(buffer) });
    };
    timer = setTimeout(() => finish(connected), timeoutMs);
    socket.once('connect', () => {
      connected = true;
      if (payload !== undefined) socket.write(payload);
      else if (fallbackPayload !== undefined) {
        fallbackTimer = setTimeout(() => {
          if (buffer.length === 0) socket.write(fallbackPayload);
        }, 350);
      }
    });
    socket.on('data', (chunk: Buffer) => {
      buffer += chunk.toString('latin1');
      if (buffer.length >= 4096) finish(true);
    });
    socket.once('end', () => finish(connected));
    socket.once('close', () => finish(connected));
    socket.once('error', () => finish(connected));
    socket.once('timeout', () => finish(connected));
    socket.setTimeout(timeoutMs);
  });
}

function certificateName(value: string | string[] | undefined): string {
  if (Array.isArray(value)) return value[0] ?? 'unavailable';
  return value ?? 'unavailable';
}

function connectTls(host: string, port: number, timeoutMs: number, payload?: string): Promise<{ open: boolean; banner: string; tls?: PortObservation['tls'] }> {
  return new Promise((resolve) => {
    let settled = false;
    let connected = false;
    let buffer = '';
    let timer: NodeJS.Timeout | undefined;
    let tlsInfo: PortObservation['tls'];
    const socket: TLSSocket = tlsConnect({
      host,
      port,
      servername: isIP(host) ? undefined : host,
      rejectUnauthorized: false,
      minVersion: 'TLSv1',
    });
    const finish = (open: boolean): void => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      socket.destroy();
      resolve({ open, banner: safeBanner(buffer), ...(tlsInfo ? { tls: tlsInfo } : {}) });
    };
    timer = setTimeout(() => finish(connected), timeoutMs);
    socket.once('secureConnect', () => {
      connected = true;
      const certificate = socket.getPeerCertificate();
      tlsInfo = {
        protocol: socket.getProtocol() ?? 'unknown',
        cipher: socket.getCipher()?.name ?? 'unknown',
        issuer: certificateName(certificate?.issuer?.O) !== 'unavailable'
          ? certificateName(certificate?.issuer?.O)
          : certificateName(certificate?.issuer?.CN),
        subject: certificateName(certificate?.subject?.CN),
      };
      if (payload !== undefined) socket.write(payload);
    });
    socket.on('data', (chunk: Buffer) => {
      buffer += chunk.toString('latin1');
      if (buffer.length >= 4096) finish(true);
    });
    socket.once('end', () => finish(connected));
    socket.once('close', () => finish(connected));
    socket.once('error', () => finish(connected));
    socket.once('timeout', () => finish(connected));
    socket.setTimeout(timeoutMs);
  });
}

export async function observePort(host: string, port: number, timeoutMs: number): Promise<PortObservation> {
  const tls = TLS_PORTS.has(port);
  const http = HTTP_PORTS.has(port) || HTTP_TLS_PORTS.has(port);
  const hostHeader = host.includes(':') ? `[${host}]` : host;
  const payload = http
    ? HTTP_REQUEST.replace('{host}', hostHeader)
    : port === 6379
      ? 'PING\r\n'
      : port === 11211
        ? 'version\r\n'
        : undefined;
  const result: { open: boolean; banner: string; tls?: PortObservation['tls'] } = tls
    ? await connectTls(host, port, timeoutMs, payload)
    : await connectPlain(
        host,
        port,
        timeoutMs,
        payload,
        payload === undefined ? HTTP_REQUEST.replace('{host}', hostHeader) : undefined,
      );
  const service = serviceFromBanner(port, result.banner, tls);
  return {
    port,
    open: result.open,
    service,
    banner: result.banner,
    ...(result.tls ? { tls: result.tls } : {}),
  };
}

function findingForPort(host: string, observation: PortObservation): ActiveFinding {
  const risk = RISKS[observation.port];
  const scheme = TLS_PORTS.has(observation.port) || HTTP_TLS_PORTS.has(observation.port)
    ? 'https'
    : HTTP_PORTS.has(observation.port)
      ? 'http'
      : 'tcp';
  const urlHost = host.includes(':') ? `[${host}]` : host;
  const url = `${scheme}://${urlHost}:${observation.port}/`;
  const serviceLabel = risk?.service ?? observation.service;
  const severity = risk?.severity ?? 'info';
  const server = httpServerFromBanner(observation.banner);
  const status = httpStatusFromBanner(observation.banner);
  const tlsText = observation.tls
    ? ` tls=${observation.tls.protocol} cipher=${observation.tls.cipher} subject=${observation.tls.subject} issuer=${observation.tls.issuer}`
    : '';
  const httpText = status ? ` http_status=${status}${server ? ` server=${server}` : ''}` : '';
  const evidence = `state=open service=${serviceLabel} port=${observation.port}${httpText}${tlsText}${observation.banner ? ` banner=${observation.banner}` : ''}`;

  return createFinding({
    probe: 'port-scan',
    severity,
    confidence: 'high',
    title: `Open TCP port ${observation.port} (${serviceLabel})`,
    description: risk?.description
      ?? `The host accepts TCP connections on port ${observation.port}${observation.service !== 'unknown' ? ` and identifies as ${observation.service}` : ''}.`,
    url,
    method: 'TCP',
    requestEvidence: `TCP CONNECT ${host}:${observation.port}`,
    responseEvidence: evidence,
    remediation: risk?.remediation ?? 'Restrict the service to trusted networks, require authentication, and close the port if it is not required.',
    cwe: risk?.cwe ?? 'CWE-284',
    owasp: 'A05:2021-Security Misconfiguration',
  }, `port:${observation.port}|service:${serviceLabel}`);
}

export const portScanProbe: ActiveProbe = {
  name: 'port-scan',
  async run(context: ActiveProbeContext): Promise<ActiveFinding[]> {
    const target = new URL(context.options.targetUrl);
    const host = target.hostname.replace(/^\[|\]$/g, '');
    const ports = context.options.ports.length > 0
      ? context.options.ports
      : [...new Set(context.options.intensity === 'aggressive' ? AGGRESSIVE_PORTS : NORMAL_PORTS)];
    const timeoutMs = Math.min(context.options.timeoutMs, 1800);
    const findings: ActiveFinding[] = [];

    for (const port of ports) {
      const observation = await context.client.runWithBudget(context.options.targetUrl, () => observePort(host, port, timeoutMs));
      context.report('port-scan');
      if (observation.open) findings.push(findingForPort(host, observation));
    }
    return findings.sort((left, right) => left.id.localeCompare(right.id));
  },
};
