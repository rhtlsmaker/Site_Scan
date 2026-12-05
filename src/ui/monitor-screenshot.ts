import { execFile } from 'node:child_process';
import { existsSync } from 'node:fs';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const BROWSER_CANDIDATES: readonly string[] = process.platform === 'win32'
  ? [
      'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe',
      'C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe',
      'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
      'C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe',
    ]
  : process.platform === 'darwin'
    ? [
        '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
        '/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge',
        '/Applications/Chromium.app/Contents/MacOS/Chromium',
      ]
    : [
        '/usr/bin/google-chrome',
        '/usr/bin/chromium',
        '/usr/bin/chromium-browser',
        '/usr/bin/microsoft-edge',
      ];

let cachedBrowserPath: string | null | undefined;

export function findHeadlessBrowserPath(): string | undefined {
  if (process.env.SITE_SCAN_BROWSER_PATH && existsSync(process.env.SITE_SCAN_BROWSER_PATH)) {
    return process.env.SITE_SCAN_BROWSER_PATH;
  }
  if (cachedBrowserPath !== undefined) return cachedBrowserPath ?? undefined;
  for (const candidate of BROWSER_CANDIDATES) {
    if (existsSync(candidate)) {
      cachedBrowserPath = candidate;
      return candidate;
    }
  }
  cachedBrowserPath = null;
  return undefined;
}

const DESKTOP_USER_AGENT =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';

export async function captureSiteScreenshot(
  url: string,
  signal?: AbortSignal,
  timeoutMs = 15_000,
): Promise<Buffer | undefined> {
  if (signal?.aborted) return undefined;
  const parsed = new URL(url);
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return undefined;

  const browserPath = findHeadlessBrowserPath();
  if (!browserPath) return undefined;

  const workDir = await mkdtemp(join(tmpdir(), 'sitescan-shot-'));
  const profileDir = join(workDir, 'profile');
  const outPath = join(workDir, 'capture.png');

  try {
    await new Promise<void>((resolve, reject) => {
      const args = [
        '--headless=new',
        '--disable-gpu',
        '--disable-extensions',
        '--disable-sync',
        '--disable-background-networking',
        '--disable-background-timer-throttling',
        '--disable-renderer-backgrounding',
        '--disable-features=Translate,MediaRouter,OptimizationHints',
        '--js-flags=--max-old-space-size=256',
        '--disable-blink-features=AutomationControlled',
        '--mute-audio',
        '--no-first-run',
        '--no-default-browser-check',
        '--hide-scrollbars',
        '--lang=ko-KR',
        '--window-size=1280,720',
        '--virtual-time-budget=6000',
        `--user-agent=${DESKTOP_USER_AGENT}`,
        `--user-data-dir=${profileDir}`,
        `--screenshot=${outPath}`,
        parsed.toString(),
      ];

      const child = execFile(
        browserPath,
        args,
        { timeout: timeoutMs, windowsHide: true },
        (error) => {
          if (error) reject(error);
          else resolve();
        },
      );

      const onAbort = (): void => {
        try { child.kill(); } catch { /* ignore */ }
      };
      signal?.addEventListener('abort', onAbort, { once: true });
      child.once('exit', () => {
        signal?.removeEventListener('abort', onAbort);
      });
    });

    if (!existsSync(outPath)) return undefined;
    const png = await readFile(outPath);
    return png.length > 0 ? png : undefined;
  } catch {
    return undefined;
  } finally {
    await rm(workDir, { recursive: true, force: true }).catch(() => undefined);
  }
}
