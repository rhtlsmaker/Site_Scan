import { createServer, type ServerResponse } from 'node:http';
import { readFile, stat } from 'node:fs/promises';
import { join, extname } from 'node:path';
import type { UiServerHandle, UiServerOptions } from '../types/index.js';
import { handleApiRequest } from './api.js';
import { AttackJobManager } from './attack-job-manager.js';
import { ScanJobManager } from './job-manager.js';
import { SiteMonitorManager } from './monitor-manager.js';
import { resolveSafeStaticPath } from './security.js';

const mime: Record<string, string> = {
  '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8', '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml', '.png': 'image/png', '.ico': 'image/x-icon',
};

function end(res: ServerResponse, status: number, body: string): void {
  res.writeHead(status, { 'Content-Type': 'text/plain; charset=utf-8' });
  res.end(body);
}

export async function createUiServer(options: UiServerOptions): Promise<UiServerHandle> {
  const staticDir = options.staticDir ?? join(process.cwd(), 'dist', 'web');
  const manager = new ScanJobManager(options.dbPath);
  const attackManager = new AttackJobManager();
  const monitorManager = new SiteMonitorManager(options.dbPath, options.monitorsFilePath);
  const sockets = new Set<{ destroy(): void }>();
  let boundPort = options.port;
  const server = createServer(async (req, res) => {
    if (req.socket) sockets.add(req.socket);
    res.on('close', () => { if (req.socket) sockets.delete(req.socket); });
    const requestUrl = req.url ?? '/';
    if (requestUrl.includes('..') || /%2e%2e/i.test(requestUrl) || requestUrl.includes('\\')) {
      end(res, 403, 'Forbidden');
      return;
    }
    if (await handleApiRequest(req, res, manager, monitorManager, options.host, boundPort, attackManager)) return;
    if (req.method !== 'GET' && req.method !== 'HEAD') { end(res, 405, 'Method not allowed'); return; }
    const pathname = (() => {
      try { return new URL(requestUrl, `http://${options.host}:${boundPort}`).pathname; }
      catch (error) { return `__invalid__${error instanceof Error ? error.message : String(error)}`; }
    })();
    if (pathname.startsWith('__invalid__') || pathname.includes('..') || pathname.includes('\\')) { end(res, 403, 'Forbidden'); return; }
    let filePath = resolveSafeStaticPath(staticDir, pathname);
    if (!filePath || pathname.startsWith('/assets/') && pathname.endsWith('/')) { end(res, 403, 'Forbidden'); return; }
    try {
      const info = await stat(filePath);
      if (!info.isFile()) {
        if (pathname.startsWith('/assets/') || extname(pathname) !== '') { end(res, 404, 'Not found'); return; }
        filePath = resolveSafeStaticPath(staticDir, '/index.html');
      }
    } catch (error) {
      if (pathname.startsWith('/assets/') || extname(pathname) !== '') { end(res, 404, 'Not found'); return; }
      filePath = resolveSafeStaticPath(staticDir, '/index.html');
    }
    if (!filePath) { end(res, 404, 'Not found'); return; }
    try {
      const body = await readFile(filePath);
      res.writeHead(200, { 'Content-Type': mime[extname(filePath)] ?? 'application/octet-stream' });
      if (req.method === 'HEAD') res.end(); else res.end(body);
    } catch (error) {
      end(res, 404, error instanceof Error ? error.message : String(error));
    }
  });
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(options.port, options.host, () => { server.removeListener('error', reject); resolve(); });
  });
  const address = server.address();
  const port = typeof address === 'object' && address !== null ? address.port : options.port;
  boundPort = port;
  const url = `http://${options.host}:${port}`;
  if (options.openBrowser) {
    const { execFile } = await import('node:child_process');
    if (process.platform === 'win32') execFile('cmd', ['/c', 'start', '', url]);
    else if (process.platform === 'darwin') execFile('open', [url]);
    else execFile('xdg-open', [url]);
  }
  return {
    url, host: options.host, port,
    close: async () => {
      await manager.close();
      await attackManager.close();
      await monitorManager.close();
      for (const socket of sockets) socket.destroy();
      await new Promise<void>((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
    },
  };
}
