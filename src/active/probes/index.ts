import type { ActiveProbe } from '../types.js';
import { httpMethodsProbe } from './http-methods.js';
import { corsProbe } from './cors.js';
import { openRedirectProbe } from './open-redirect.js';
import { reflectedXssProbe } from './reflected-xss.js';
import { apiDocsGraphqlProbe } from './api-docs-graphql.js';
import { wafFingerprintProbe } from './waf-fingerprint.js';
import { portScanProbe } from './port-scan.js';
import { hiddenPagesProbe } from './hidden-pages.js';
import { tlsCertificateProbe } from './tls-certificate.js';
import { sqlInjectionProbe } from './sql-injection.js';
import { pathTraversalProbe } from './path-traversal.js';
import { sensitivePathsProbe } from './sensitive-paths.js';
import { jwtAnalysisProbe } from './jwt-analysis.js';
import { directoryListingProbe } from './directory-listing.js';
import { debugExposureProbe } from './debug-exposure.js';
import { sourceMapExposureProbe } from './source-map-exposure.js';
import { loginAdminSurfaceProbe } from './login-admin-surface.js';
import { hostHeaderInjectionProbe } from './host-header-injection.js';
import { crlfInjectionProbe } from './crlf-injection.js';

// Registry order is the stable light -> normal -> aggressive execution order.
export const activeProbeRegistry: ActiveProbe[] = [
  httpMethodsProbe,
  corsProbe,
  openRedirectProbe,
  reflectedXssProbe,
  apiDocsGraphqlProbe,
  wafFingerprintProbe,
  portScanProbe,
  tlsCertificateProbe,
  sqlInjectionProbe,
  pathTraversalProbe,
  sensitivePathsProbe,
  hiddenPagesProbe,
  jwtAnalysisProbe,
  directoryListingProbe,
  debugExposureProbe,
  sourceMapExposureProbe,
  loginAdminSurfaceProbe,
  hostHeaderInjectionProbe,
  crlfInjectionProbe,
];

export {
  httpMethodsProbe,
  corsProbe,
  openRedirectProbe,
  reflectedXssProbe,
  apiDocsGraphqlProbe,
  wafFingerprintProbe,
  portScanProbe,
  tlsCertificateProbe,
  sqlInjectionProbe,
  pathTraversalProbe,
  sensitivePathsProbe,
  hiddenPagesProbe,
  jwtAnalysisProbe,
  directoryListingProbe,
  debugExposureProbe,
  sourceMapExposureProbe,
  loginAdminSurfaceProbe,
  hostHeaderInjectionProbe,
  crlfInjectionProbe,
};
