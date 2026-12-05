import http from 'node:http';
import type { AddressInfo } from 'node:net';

export interface TestServerHandle {
  baseUrl: string;
  port: number;
  setMutationMode(enabled: boolean): void;
  getRequestLog(): string[];
  close(): Promise<void>;
}

export async function startTestServer(): Promise<TestServerHandle> {
  let mutated = false;
  const requestLog: string[] = [];

  const server = http.createServer((req, res) => {
    const rawUrl = req.url ?? '/';
    requestLog.push(rawUrl);
    const parsed = new URL(rawUrl, 'http://127.0.0.1');
    const pathname = parsed.pathname;
    const hostHeader = req.headers.host ?? '127.0.0.1';
    const origin = `http://${hostHeader}`;

    if (pathname === '/robots.txt') {
      res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end(`User-agent: *\nDisallow: /secret-disallowed\nSitemap: ${origin}/sitemap.xml\n`);
      return;
    }

    if (pathname === '/sitemap.xml') {
      res.writeHead(200, { 'Content-Type': 'application/xml; charset=utf-8' });
      res.end(
        `<?xml version="1.0" encoding="UTF-8"?>\n` +
          `<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n` +
          `  <url><loc>${origin}/sitemap-only</loc></url>\n` +
          (mutated ? `  <url><loc>${origin}/new-mutated-page</loc></url>\n` : '') +
          `</urlset>\n`,
      );
      return;
    }

    if (pathname === '/.well-known/security.txt') {
      res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Contact: mailto:security@example.local\nExpires: 2027-12-31T00:00:00Z\n');
      return;
    }

    if (pathname === '/') {
      res.setHeader('Content-Type', 'text/html; charset=utf-8');
      res.setHeader('Server', 'Apache/2.4.51');
      res.setHeader('X-Powered-By', 'Express');
      res.setHeader('Access-Control-Allow-Origin', '*');
      res.setHeader('Set-Cookie', [
        'session_id=abc12345; Path=/',
        'prefs=dark; Path=/; HttpOnly; Secure; SameSite=Lax',
      ]);
      res.writeHead(200);
      res.end(`<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>SiteScan Demo Home</title>
  <meta name="description" content="Deterministic test site for SiteScan verification">
  <link rel="canonical" href="${origin}/">
  <link rel="stylesheet" href="/static/style.css">
  <script src="/static/app.js"></script>
</head>
<body>
  <nav><a href="/">Home</a> | <a href="/about">About</a> | <a href="/blog">Blog</a></nav>
  <main>
    <h1>Welcome to SiteScan Test Target</h1>
    <p>This deterministic home page provides links for quality audit, recon, and content extraction.</p>
    <ul>
      <li><a href="/about">About Page</a></li>
      <li><a href="/old-page">Legacy Redirect</a></li>
      <li><a href="/missing-page">Broken 404 Link</a></li>
      <li><a href="/server-error">Broken 500 Link</a></li>
      <li><a href="/loop-a">Redirect Loop</a></li>
      <li><a href="/trap?p=1">Query Trap</a></li>
      <li><a href="/secret-disallowed">Robots Disallowed</a></li>
      <li><a href="/large.bin">Binary File</a></li>
      <li><a href="https://external.example.invalid/out">External Link</a></li>
      ${mutated ? '<li><a href="/new-mutated-page">New Page</a></li>' : ''}
    </ul>
  </main>
  <footer>Copyright Test Site</footer>
</body>
</html>`);
      return;
    }

    if (pathname === '/about') {
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'Content-Security-Policy': "default-src 'self'",
        'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
        'X-Frame-Options': 'DENY',
        'X-Content-Type-Options': 'nosniff',
        'Referrer-Policy': 'strict-origin-when-cross-origin',
      });
      res.end(`<!doctype html>
<html lang="en">
<head><title>About SiteScan Demo</title></head>
<body>
  <main>
    <h1>About Us</h1>
    <p>${
      mutated
        ? 'Updated mission statement version two with new architecture details.'
        : 'Original mission statement version one for baseline scan.'
    }</p>
    <a href="/blog">Read Blog</a>
  </main>
</body>
</html>`);
      return;
    }

    if (pathname === '/blog') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(`<!doctype html>
<html lang="en">
<head><title>Blog Index</title><meta name="generator" content="WordPress 6.5"></head>
<body>
  <main>
    <h1>Engineering Blog</h1>
    <article>
      <h2>Latest Post</h2>
      <p>Deep dive into web crawling architecture and rate limiting.</p>
      <a href="/blog/post-1">Post 1</a>
    </article>
  </main>
  <script>
    window.__API_BASE__ = "/api/v1/articles";
  </script>
</body>
</html>`);
      return;
    }

    if (pathname === '/blog/post-1') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(`<!doctype html>
<html lang="en">
<head><title>Post One</title></head>
<body>
  <main>
    <h1>Async Crawling Patterns</h1>
    <p>Bounded concurrency pools prevent target saturation while maintaining high throughput.</p>
  </main>
</body>
</html>`);
      return;
    }

    if (pathname === '/sitemap-only') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(`<!doctype html>
<html><head><title>Sitemap Discovered Page</title></head>
<body><main><h1>Discovered via Sitemap</h1><p>This page is only linked from sitemap.xml.</p></main></body></html>`);
      return;
    }

    if (pathname === '/new-mutated-page' && mutated) {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(`<!doctype html>
<html><head><title>New Mutated Page</title></head>
<body><main><h1>Newly Added</h1><p>Added after mutation toggle.</p></main></body></html>`);
      return;
    }

    if (pathname === '/secret-disallowed') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end('<html><head><title>Secret Area</title></head><body><h1>Should be skipped by robots.txt</h1></body></html>');
      return;
    }

    if (pathname === '/old-page') {
      res.writeHead(301, { Location: '/moved-page' });
      res.end();
      return;
    }

    if (pathname === '/moved-page') {
      res.writeHead(302, { Location: '/about' });
      res.end();
      return;
    }

    if (pathname === '/loop-a') {
      res.writeHead(302, { Location: '/loop-b' });
      res.end();
      return;
    }

    if (pathname === '/loop-b') {
      res.writeHead(302, { Location: '/loop-a' });
      res.end();
      return;
    }

    if (pathname === '/trap') {
      const p = Number(parsed.searchParams.get('p') ?? '1');
      const next = Number.isFinite(p) ? p + 1 : 2;
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(`<html><head><title>Trap ${p}</title></head><body><h1>Trap Page ${p}</h1><a href="/trap?p=${next}">Next</a></body></html>`);
      return;
    }

    if (pathname === '/static/app.js') {
      const dummyToken = ['sk', 'live', '9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c'].join('_');
      res.writeHead(200, { 'Content-Type': 'application/javascript; charset=utf-8' });
      res.end(`
        const API_USERS = "/api/v1/users";
        async function loadOrders() {
          return fetch("/api/v2/orders?limit=20");
        }
        const TEST_TOKEN = "${dummyToken}";
      `);
      return;
    }

    if (pathname === '/static/style.css') {
      res.writeHead(200, { 'Content-Type': 'text/css; charset=utf-8' });
      res.end('body { font-family: sans-serif; }');
      return;
    }

    if (pathname === '/large.bin') {
      res.writeHead(200, { 'Content-Type': 'application/octet-stream' });
      res.end(Buffer.alloc(1024 * 64, 0x41));
      return;
    }

    if (pathname === '/huge-html') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end('<html><body>' + 'A'.repeat(3 * 1024 * 1024) + '</body></html>');
      return;
    }

    if (pathname === '/slow') {
      setTimeout(() => {
        if (!res.writableEnded) {
          res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
          res.end('<html><head><title>Slow Page</title></head><body>Finally loaded</body></html>');
        }
      }, 2500);
      return;
    }

    if (pathname === '/server-error') {
      res.writeHead(500, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end('<html><head><title>500 Error</title></head><body>Internal Server Error</body></html>');
      return;
    }

    res.writeHead(404, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end('<html><head><title>404 Not Found</title></head><body>Not Found</body></html>');
  });

  await new Promise<void>((resolve) => {
    server.listen(0, '127.0.0.1', () => resolve());
  });
  const addr = server.address() as AddressInfo;

  return {
    baseUrl: `http://127.0.0.1:${addr.port}`,
    port: addr.port,
    setMutationMode(enabled: boolean) {
      mutated = enabled;
    },
    getRequestLog() {
      return [...requestLog];
    },
    async close() {
      await new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      });
    },
  };
}
