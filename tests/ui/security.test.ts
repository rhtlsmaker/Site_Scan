import { describe, expect, it } from 'vitest';
import { isAllowedOrigin, resolveSafeStaticPath } from '../../src/ui/security.js';

describe('UI security guards', () => {
  it('allows loopback origins and rejects unrelated origins', () => {
    expect(isAllowedOrigin(undefined, '127.0.0.1', 4173)).toBe(true);
    expect(isAllowedOrigin('http://localhost:4173', '127.0.0.1', 4173)).toBe(true);
    expect(isAllowedOrigin('https://evil.example', '127.0.0.1', 4173)).toBe(false);
  });

  it('keeps decoded static paths inside the asset root', () => {
    expect(resolveSafeStaticPath('dist/web', '/index.html')).toContain('dist');
    expect(resolveSafeStaticPath('dist/web', '/%2e%2e/package.json')).toBeNull();
    expect(resolveSafeStaticPath('dist/web', '/..\\package.json')).toBeNull();
  });
});
