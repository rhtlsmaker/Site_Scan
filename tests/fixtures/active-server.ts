import http from 'node:http';
import type { AddressInfo } from 'node:net';

export interface ActiveFixtureHandle {
  baseUrl: string;
  port: number;
  requestLog: Array<{ method: string; url: string }>;
  close(): Promise<void>;
}

function base64url(value: object): string {
  return Buffer.from(JSON.stringify(value)).toString('base64url');
}

export const FIXTURE_JWT_NONE = `${base64url({ alg: 'none', typ: 'JWT' })}.${base64url({ sub: 'fixture-user', admin: true, role: 'administrator' })}.`;

function twiceDecoded(value: string): string {
  try {
    return decodeURIComponent(decodeURIComponent(value));
  } catch {
    return value;
  }
}

export async function startActiveFixture(): Promise<ActiveFixtureHandle> {
  const requestLog: Array<{ method: string; url: string }> = [];
  const server = http.createServer(async (req, res) => {
    const rawUrl = req.url ?? '/';
    const method = req.method ?? 'GET';
    requestLog.push({ method, url: rawUrl });
    let body = '';
    if (method === 'POST' || method === 'PUT' || method === 'PATCH') {
      for await (const chunk of req) body += String(chunk);
    }

    if (rawUrl.startsWith('//ssx-redirect.invalid/')) {
      res.writeHead(302, { Location: '//ssx-redirect.invalid/' });
      res.end();
      return;
    }

    if (/%0d%0aX-SSX%3a?/i.test(rawUrl) || /%0d%0aX-SSX:/i.test(rawUrl)) {
      res.writeHead(200, { 'Content-Type': 'text/plain', 'X-SSX': 'fixture-crlf' });
      res.end('CRLF fixture');
      return;
    }

    const parsed = new URL(rawUrl, 'http://127.0.0.1');
    const pathname = parsed.pathname;
    const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    const forwardedHost = req.headers['x-forwarded-host'] ?? req.headers['x-host'];
    const forwarded = req.headers.forwarded;
    if (forwardedHost || forwarded?.includes('ssx-host.invalid')) {
      const marker = forwardedHost ?? 'ssx-host.invalid';
      res.writeHead(200, { 'Content-Type': 'text/html', Location: `https://${String(marker)}/absolute` });
      res.end(`<link rel="canonical" href="https://${String(marker)}/">`);
      return;
    }

    if (req.headers.origin) {
      res.setHeader('Access-Control-Allow-Origin', req.headers.origin);
      res.setHeader('Access-Control-Allow-Credentials', 'true');
      res.setHeader('Access-Control-Allow-Headers', '*');
    }

    if (method === 'TRACE') {
      res.writeHead(200, { 'Content-Type': 'message/http' });
      res.end(`${method} ${rawUrl} HTTP/1.1\r\nX-SSX-Trace: ${String(req.headers['x-ssx-trace'] ?? '')}\r\n\r\n`);
      return;
    }

    if (method === 'OPTIONS') {
      res.writeHead(204, {
        Allow: 'GET, POST, OPTIONS, TRACE, PUT, DELETE, PATCH',
        'Access-Control-Allow-Origin': req.headers.origin ?? '*',
        'Access-Control-Allow-Headers': '*',
      });
      res.end();
      return;
    }

    if (['PUT', 'DELETE', 'PATCH'].includes(method)) {
      res.writeHead(200, { 'Content-Type': 'text/plain', Allow: method });
      res.end(`${method} accepted by fixture`);
      return;
    }

    if (pathname === '/external-redirect') {
      res.writeHead(302, { Location: 'http://outside.invalid/leak' });
      res.end();
      return;
    }

    if (pathname === '/robots.txt') {
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      res.end(`User-agent: *\nDisallow: /listing/\nAllow: /security-policy\nSitemap: ${origin}/sitemap.xml\n`);
      return;
    }
    if (pathname === '/sitemap.xml') {
      res.writeHead(200, { 'Content-Type': 'application/xml' });
      res.end(`<?xml version="1.0"?><urlset><url><loc>${origin}/security-policy</loc></url></urlset>`);
      return;
    }
    if (pathname === '/.well-known/security.txt' || pathname === '/security.txt') {
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      res.end(`Contact: mailto:security@example.invalid\nCanonical: ${origin}/.well-known/security.txt\nPolicy: ${origin}/security-policy\n`);
      return;
    }
    if (pathname === '/security-policy') {
      res.writeHead(200, { 'Content-Type': 'text/html' });
      res.end('<html><title>Security policy</title><body>Report vulnerabilities.</body></html>');
      return;
    }

    if (pathname === '/') {
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'CF-RAY': '8f00-fixture-IAD',
        Server: 'cloudflare',
        'Set-Cookie': [`fixture_session=abc123; Path=/; HttpOnly`, `auth_jwt=${FIXTURE_JWT_NONE}; Path=/`],
      });
      res.end(`<!doctype html><html><head><title>Active fixture</title><script src="/app.js"></script></head>
        <body><nav><a href="/xss?q=hello">XSS</a><a href="/sql?id=1">SQL</a><a href="/redirect?next=/">Redirect</a>
        <a href="/download?file=readme.txt">Download</a><a href="/listing/">Listing</a><a href="/admin">Admin</a></nav>
        <form action="/search" method="get"><input name="q" value="search"><input name="page" value="1"></form>
        <script>const anonymousToken = "${FIXTURE_JWT_NONE}";</script></body></html>`);
      return;
    }

    if (pathname === '/xss') {
      const q = parsed.searchParams.get('q') ?? '';
      res.writeHead(200, { 'Content-Type': 'text/html' });
      res.end(`<!doctype html><html><body><div data-value="${q}">${q}</div><script>const reflected = '${q}';</script></body></html>`);
      return;
    }
    if (pathname === '/search') {
      const q = parsed.searchParams.get('q') ?? '';
      const escaped = q.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
      res.writeHead(200, { 'Content-Type': 'text/html' });
      res.end(`<html><body><p>Results for ${escaped}</p></body></html>`);
      return;
    }

    if (pathname === '/sql') {
      const id = parsed.searchParams.get('id') ?? '';
      if (/SLEEP\s*\(|pg_sleep|WAITFOR\s+DELAY|dbms_pipe\.receive_message/i.test(id)) {
        await new Promise((resolve) => setTimeout(resolve, 3100));
      }
      if (/'\s*\)|^['"]$|OR\s+'1'='1|--|\/\*/i.test(id)) {
        res.writeHead(500, { 'Content-Type': 'text/plain' });
        res.end("You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version near '' OR '1'='1");
        return;
      }
      res.writeHead(200, { 'Content-Type': 'text/html' });
      res.end(/AND\s+1=2/i.test(id)
        ? '<html><body><h1>Account</h1><p>No account found.</p></body></html>'
        : '<html><body><h1>Account</h1><table><tr><td>Alice</td><td>alice@example.invalid</td></tr><tr><td>Bob</td></tr></table></body></html>');
      return;
    }

    if (pathname === '/redirect' || pathname === '/redirect-meta') {
      const destination = ['redirect', 'url', 'next', 'return', 'continue', 'dest', 'target', 'callback', 'goto', 'out']
        .map((name) => parsed.searchParams.get(name)).find((value) => Boolean(value)) ?? '/';
      if (pathname === '/redirect-meta') {
        res.writeHead(200, { 'Content-Type': 'text/html' });
        res.end(`<html><head><meta http-equiv="refresh" content="0;url=${destination}"></head></html>`);
      } else {
        res.writeHead(302, { Location: destination });
      }
      if (pathname !== '/redirect-meta') res.end();
      return;
    }

    if (pathname === '/download') {
      const file = twiceDecoded(parsed.searchParams.get('file') ?? '');
      if (/etc[\/\\]passwd/i.test(file)) {
        res.writeHead(200, { 'Content-Type': 'text/plain' });
        res.end('root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n');
        return;
      }
      if (/win\.ini/i.test(file)) {
        res.writeHead(200, { 'Content-Type': 'text/plain' });
        res.end('[extensions]\n[fonts]\n');
        return;
      }
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      res.end('fixture readme');
      return;
    }

    if (pathname === '/.env') {
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      res.end('APP_ENV=fixture\nSECRET_KEY=fixture-secret-value\n');
      return;
    }
    if (pathname === '/.git/HEAD') {
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      res.end('ref: refs/heads/main\n');
      return;
    }
    if (pathname === '/openapi.json') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ openapi: '3.0.3', info: { title: 'Fixture API', version: '1.0.0' }, paths: { '/sql': {} } }));
      return;
    }
    if (pathname === '/swagger-ui' || pathname === '/swagger-ui/') {
      res.writeHead(200, { 'Content-Type': 'text/html' });
      res.end('<html><title>Swagger UI</title><body><div id="swagger-ui"></div></body></html>');
      return;
    }
    if (['/graphql', '/api/graphql', '/v1/graphql'].includes(pathname)) {
      if (method === 'POST' && body.includes('__schema')) {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ data: { __schema: { queryType: { name: 'Query' }, types: [{ name: 'Query' }] } } }));
      } else {
        res.writeHead(200, { 'Content-Type': 'text/html' });
        res.end('<html><title>GraphiQL</title><body><div id="graphiql">GraphiQL</div></body></html>');
      }
      return;
    }

    if (pathname === '/listing/') {
      res.writeHead(200, { 'Content-Type': 'text/html' });
      res.end('<html><title>Index of /listing/</title><body><h1>Index of /listing/</h1><a href="secret.txt">secret.txt</a></body></html>');
      return;
    }
    if (pathname === '/admin' || pathname === '/login' || pathname === '/wp-admin') {
      res.writeHead(200, { 'Content-Type': 'text/html' });
      res.end(`<html><title>Administration login</title><body><form action="/session" method="post"><input name="username"><input type="password" name="password"><button>Sign in</button></form></body></html>`);
      return;
    }
    if (pathname === '/app.js') {
      res.writeHead(200, { 'Content-Type': 'application/javascript' });
      res.end(`const token = "${FIXTURE_JWT_NONE}";\n//# sourceMappingURL=app.js.map\n`);
      return;
    }
    if (pathname === '/app.js.map') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ version: 3, file: 'app.js', sources: ['../src/app.ts'], sourcesContent: ['const fixtureSecret = "source-map-secret";'] }));
      return;
    }

    if (pathname.includes('%') || pathname.includes('ssx-debug') || pathname.includes('trace-trigger')) {
      res.writeHead(500, { 'Content-Type': 'text/html' });
      res.end('<html><title>Express development error</title><body><h1>SyntaxError: Unexpected token</h1><pre>Error: fixture failure\n    at handler (/srv/fixture/src/routes.ts:42:11)\n    at Layer.handle (/srv/fixture/node_modules/express/lib/router/layer.js:95:5)</pre></body></html>');
      return;
    }

    res.writeHead(404, { 'Content-Type': 'text/html' });
    res.end('<html><head><title>Not found</title></head><body>Fixture route not found.</body></html>');
  });

  // Node's Fetch implementation rejects a set of "bad ports" (e.g. 6000) before
  // sending a request. Port 0 may randomly select one, so re-bind until the port is
  // usable by the active HTTP client.
  const badPorts = new Set([1, 7, 9, 11, 13, 15, 17, 19, 20, 21, 22, 23, 25, 37, 42, 43, 53, 69, 77, 79, 87, 95, 101, 102, 103, 104, 109, 110, 111, 113, 115, 117, 119, 123, 135, 137, 139, 143, 161, 179, 389, 427, 465, 512, 513, 514, 515, 526, 530, 531, 532, 540, 548, 554, 556, 563, 587, 601, 636, 989, 990, 993, 995, 1719, 1720, 1723, 2049, 3659, 4045, 4190, 5060, 5061, 6000, 6566, 6665, 6666, 6667, 6668, 6669, 6679, 6697, 10080]);
  for (let attempt = 0; attempt < 20; attempt += 1) {
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const candidate = server.address() as AddressInfo;
    if (!badPorts.has(candidate.port)) break;
    await new Promise<void>((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
  }
  const address = server.address() as AddressInfo;
  if (!address || typeof address === 'string') throw new Error('The active fixture did not bind a TCP port.');
  if (badPorts.has(address.port)) throw new Error(`The active fixture could not avoid a blocked port: ${address.port}`);
  return {
    baseUrl: `http://127.0.0.1:${address.port}`,
    port: address.port,
    requestLog,
    async close() {
      const closing = new Promise<void>((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
      server.closeAllConnections();
      await closing;
    },
  };
}
