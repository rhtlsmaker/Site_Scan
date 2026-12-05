import { resolve, relative, sep } from 'node:path';

export function isAllowedOrigin(origin: string | undefined, serverHost: string, serverPort: number): boolean {
  if (origin === undefined || origin === '') return true;
  const allowed = new Set([
    `http://${serverHost}:${serverPort}`,
    `http://127.0.0.1:${serverPort}`,
    `http://localhost:${serverPort}`,
    'http://127.0.0.1:5173',
    'http://localhost:5173',
  ]);
  return allowed.has(origin);
}

export function resolveSafeStaticPath(staticDir: string, reqPathname: string): string | null {
  let decoded: string;
  try {
    decoded = decodeURIComponent(reqPathname);
  } catch (error) {
    void error;
    return null;
  }
  if (decoded.includes('\\') || decoded.split('/').includes('..')) return null;
  const root = resolve(staticDir);
  const candidate = resolve(root, `.${decoded.startsWith('/') ? decoded : `/${decoded}`}`);
  const remainder = relative(root, candidate);
  if (remainder === '..' || remainder.startsWith(`..${sep}`) || remainder.includes(`..${sep}`)) return null;
  return candidate;
}
