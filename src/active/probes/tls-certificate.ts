import { isIP } from 'node:net';
import { checkServerIdentity, connect } from 'node:tls';
import type { ConnectionOptions, PeerCertificate, TLSSocket } from 'node:tls';
import { RequestBudgetExceededError } from '../http-client.js';
import { createFinding, requestEvidence } from '../probe.js';
import { ScopeViolationError } from '../scope.js';
import type {
  ActiveFinding,
  ActiveProbe,
  ActiveProbeContext,
  ActiveSeverity,
} from '../types.js';

const DAY_MS = 24 * 60 * 60 * 1000;

interface TlsObservation {
  protocol: string;
  cipher: string;
  cipherStandard: string;
  cipherVersion: string;
  issuer: string;
  subject: string;
  san: string;
  validFrom: string;
  validTo: string;
  daysRemaining: number | null;
  expired: boolean;
  expiringSoon: boolean;
  selfSigned: boolean;
  selfSignedCertain: boolean;
  hostnameMismatch: boolean;
  hostnameError: string;
  authorizationError: string;
}

function abortError(): Error {
  const error = new Error('The active scan was aborted.');
  error.name = 'AbortError';
  return error;
}

function formatCertificateName(name: PeerCertificate['subject']): string {
  const parts: string[] = [];
  for (const key of ['C', 'ST', 'L', 'O', 'OU', 'CN'] as const) {
    const value = name[key];
    if (typeof value === 'string' && value) parts.push(`${key}=${value}`);
  }
  return parts.join(', ') || 'unavailable';
}

function identityCheck(hostname: string, certificate: PeerCertificate): Error | undefined {
  try {
    return checkServerIdentity(hostname, certificate);
  } catch (error) {
    return error instanceof Error ? error : new Error(String(error));
  }
}

function errorText(error: unknown): string {
  if (error instanceof Error) return `${error.name}: ${error.message}`;
  return typeof error === 'string' ? error : String(error ?? '');
}

async function inspectCertificate(context: ActiveProbeContext, url: URL): Promise<TlsObservation> {
  return context.client.runWithBudget(url.toString(), (scopedUrl) => {
    if (context.options.signal?.aborted) throw abortError();
    const hostname = scopedUrl.hostname.replace(/^\[|\]$/g, '');
    const port = scopedUrl.port ? Number(scopedUrl.port) : 443;

    return new Promise<TlsObservation>((resolve, reject) => {
      let settled = false;
      let capturedIdentityError: Error | undefined;
      let socket: TLSSocket;
      const options: ConnectionOptions = {
        host: hostname,
        port,
        servername: isIP(hostname) ? undefined : hostname,
        rejectUnauthorized: false,
        minVersion: 'TLSv1',
        checkServerIdentity: (name, certificate) => {
          capturedIdentityError = identityCheck(name, certificate);
          return undefined;
        },
      };

      const cleanup = (): void => {
        context.options.signal?.removeEventListener('abort', onAbort);
        socket.removeListener('error', onError);
        socket.removeListener('timeout', onTimeout);
      };
      const succeed = (observation: TlsObservation): void => {
        if (settled) return;
        settled = true;
        cleanup();
        socket.destroy();
        resolve(observation);
      };
      const fail = (error: Error): void => {
        if (settled) return;
        settled = true;
        cleanup();
        socket.destroy();
        reject(error);
      };
      const onAbort = (): void => fail(abortError());
      const onError = (error: Error): void => {
        if (context.options.signal?.aborted) fail(abortError());
        else fail(error);
      };
      const onTimeout = (): void => {
        const error = new Error(`TLS connection timed out after ${context.options.timeoutMs} ms.`);
        error.name = 'TimeoutError';
        fail(error);
      };

      socket = connect(options);
      socket.setTimeout(context.options.timeoutMs);
      socket.once('secureConnect', () => {
        try {
          const certificate = socket.getPeerCertificate(true);
          if (!certificate || !certificate.valid_from || !certificate.valid_to) {
            fail(new Error('The TLS peer did not provide a complete certificate.'));
            return;
          }
          const now = Date.now();
          const validToMs = Date.parse(certificate.valid_to);
          const daysRemaining = Number.isNaN(validToMs) ? null : Math.floor((validToMs - now) / DAY_MS);
          const hostnameError = capturedIdentityError ?? identityCheck(hostname, certificate);
          const issuer = formatCertificateName(certificate.issuer);
          const subject = formatCertificateName(certificate.subject);
          const authorizationError = errorText(socket.authorizationError);
          const selfSignedByName = issuer !== 'unavailable' && issuer === subject;
          const selfSignedByValidation = /SELF_SIGNED/i.test(authorizationError);
          const cipher = socket.getCipher();
          succeed({
            protocol: socket.getProtocol() ?? 'unknown',
            cipher: cipher?.name ?? 'unknown',
            cipherStandard: cipher?.standardName ?? 'unknown',
            cipherVersion: cipher?.version ?? 'unknown',
            issuer,
            subject,
            san: certificate.subjectaltname ?? 'none',
            validFrom: certificate.valid_from,
            validTo: certificate.valid_to,
            daysRemaining,
            expired: !Number.isNaN(validToMs) && validToMs < now,
            expiringSoon: !Number.isNaN(validToMs) && validToMs >= now && validToMs - now < 14 * DAY_MS,
            selfSigned: selfSignedByName || selfSignedByValidation,
            selfSignedCertain: selfSignedByValidation,
            hostnameMismatch: hostnameError !== undefined,
            hostnameError: hostnameError?.message ?? '',
            authorizationError: authorizationError || 'none',
          });
        } catch (error) {
          fail(error instanceof Error ? error : new Error(String(error)));
        }
      });
      socket.once('error', onError);
      socket.on('timeout', onTimeout);
      context.options.signal?.addEventListener('abort', onAbort, { once: true });
      if (context.options.signal?.aborted) onAbort();
    });
  });
}

function details(observation: TlsObservation): string {
  return [
    `protocol=${observation.protocol}`,
    `cipher=${observation.cipher}`,
    `cipherStandard=${observation.cipherStandard}`,
    `cipherVersion=${observation.cipherVersion}`,
    `issuer=${observation.issuer}`,
    `subject=${observation.subject}`,
    `SAN=${observation.san}`,
    `validFrom=${observation.validFrom}`,
    `validTo=${observation.validTo}`,
    `daysRemaining=${observation.daysRemaining ?? 'unknown'}`,
    `authorizationError=${observation.authorizationError}`,
  ].join(' ');
}

function issueFinding(
  url: string,
  title: string,
  severity: ActiveSeverity,
  description: string,
  evidence: string,
  discriminator: string,
  cwe: string,
): ActiveFinding {
  return createFinding({
    probe: 'tls-certificate',
    severity,
    confidence: 'high',
    title,
    description,
    url,
    method: 'TLS',
    requestEvidence: requestEvidence('TLS', url, 'certificate-inspection'),
    responseEvidence: evidence,
    remediation: 'Deploy a valid certificate from a trusted CA with the correct hostnames, automate renewal, and require TLS 1.2 or newer.',
    cwe,
    owasp: 'A02:2021',
  }, discriminator);
}

export const tlsCertificateProbe: ActiveProbe = {
  name: 'tls-certificate',
  async run(context) {
    const seed = new URL(context.options.targetUrl);
    if (seed.protocol !== 'https:') return [];
    seed.username = '';
    seed.password = '';
    seed.search = '';
    seed.hash = '';

    let observation: TlsObservation;
    try {
      observation = await inspectCertificate(context, seed);
    } catch (error) {
      if (
        error instanceof RequestBudgetExceededError
        || error instanceof ScopeViolationError
        || context.options.signal?.aborted
        || (error instanceof Error && error.name === 'AbortError')
      ) {
        throw error;
      }
      context.report('tls-certificate');
      return [];
    }
    context.report('tls-certificate');

    const url = seed.toString();
    const findings: ActiveFinding[] = [createFinding({
      probe: 'tls-certificate',
      severity: 'info',
      confidence: 'high',
      title: 'TLS connection and certificate details',
      description: 'The HTTPS endpoint completed a TLS handshake and returned the certificate and negotiated connection metadata shown in the evidence.',
      url,
      method: 'TLS',
      requestEvidence: requestEvidence('TLS', url, `host=${seed.hostname} port=${seed.port || '443'}`),
      responseEvidence: details(observation),
      remediation: 'Retain a trusted, hostname-valid certificate, renew it before expiration, and prefer current TLS protocol versions and cipher suites.',
      owasp: 'A02:2021',
    }, 'connection-details')];

    if (observation.expired) {
      findings.push(issueFinding(
        url,
        'TLS certificate has expired',
        'high',
        'The certificate valid-to date is in the past, so clients performing normal certificate validation will reject it.',
        `validTo=${observation.validTo} daysRemaining=${observation.daysRemaining ?? 'unknown'} subject=${observation.subject}`,
        'expired',
        'CWE-298',
      ));
    } else if (observation.expiringSoon) {
      findings.push(issueFinding(
        url,
        'TLS certificate expires within 14 days',
        'medium',
        'The certificate has less than 14 days of validity remaining and requires prompt renewal.',
        `validTo=${observation.validTo} daysRemaining=${observation.daysRemaining ?? 'unknown'} subject=${observation.subject}`,
        'expiring-soon',
        'CWE-298',
      ));
    }

    if (observation.selfSigned) {
      const finding = issueFinding(
        url,
        'TLS certificate appears self-signed',
        'medium',
        'The certificate issuer matches its subject or TLS validation reported a self-signed certificate. It is not anchored in a publicly trusted issuer by default.',
        `issuer=${observation.issuer} subject=${observation.subject} authorizationError=${observation.authorizationError}`,
        'self-signed',
        'CWE-295',
      );
      finding.confidence = observation.selfSignedCertain ? 'high' : 'medium';
      findings.push(finding);
    }

    if (observation.hostnameMismatch) {
      findings.push(issueFinding(
        url,
        'TLS certificate hostname mismatch',
        'high',
        'The certificate subject or subject alternative names do not match the requested HTTPS hostname.',
        `hostname=${seed.hostname} SAN=${observation.san} subject=${observation.subject} checkServerIdentity=${observation.hostnameError}`,
        'hostname-mismatch',
        'CWE-295',
      ));
    }

    if (['SSLv3', 'TLSv1', 'TLSv1.1'].includes(observation.protocol)) {
      findings.push(issueFinding(
        url,
        `Deprecated ${observation.protocol} protocol negotiated`,
        'medium',
        `The endpoint negotiated ${observation.protocol}, which is older than TLS 1.2 and lacks current protocol security guarantees.`,
        `protocol=${observation.protocol} cipher=${observation.cipher} cipherStandard=${observation.cipherStandard}`,
        `protocol:${observation.protocol}`,
        'CWE-326',
      ));
    }

    return findings.sort((left, right) => left.id.localeCompare(right.id));
  },
};
