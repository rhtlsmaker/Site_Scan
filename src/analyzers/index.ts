import type { IContentExtractor, IJsAnalyzer, IPageAnalyzer } from '../types/index.js';
import { PageAnalyzer } from './audit.js';
import { ContentExtractor } from './content.js';
import { JsAnalyzer } from './js-analyzer.js';

/** Factory for the composite HTML quality audit + passive security recon analyzer. */
export function createPageAnalyzer(): IPageAnalyzer {
  return new PageAnalyzer();
}

/** Factory for the static JS endpoint/secret analyzer (secrets always redacted). */
export function createJsAnalyzer(): IJsAnalyzer {
  return new JsAnalyzer();
}

/** Factory for the boilerplate-free text/Markdown extractor with SHA-256 hashing. */
export function createContentExtractor(): IContentExtractor {
  return new ContentExtractor();
}

export { PageAnalyzer } from './audit.js';
export { JsAnalyzer } from './js-analyzer.js';
export { ContentExtractor } from './content.js';
export {
  REQUIRED_SECURITY_HEADERS,
  STANDARD_PATHS,
  evaluateCookies,
  evaluateHeaders,
  evaluateStandardPath,
  fingerprintTechnologies,
} from './security.js';
