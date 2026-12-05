# Active / offensive scanner

## Design intent

The active scanner is a separate engine for authorized security testing. It sends explicit probe payloads, verifies responses against probe-specific evidence, and produces its own finding and report model. It does not change or reuse the passive scanner's analysis pipeline. State-changing HTTP methods require a separate `destructive` opt-in; selecting an aggressive intensity alone never enables them.

The library entry point is `runActiveScan(options)` from `src/active/index.ts`. The CLI entry point is `site-scan attack <url>`. Each probe is also exported as an independent `ActiveProbe` module for focused testing and integration.

## Architecture

- **Scope guard** — permits HTTP(S) requests only to the seed hostname and explicitly configured `allowedHosts`. Redirect targets are validated before every follow. Literal private, loopback, link-local, and unique-local addresses are blocked by default, and DNS results are checked to prevent a hostname from resolving to those ranges. `allowPrivateHosts` enables local test environments.
- **HTTP client** — uses the global Fetch API with manual redirects, a session cookie jar, response charset decoding, bounded response bodies, and a five-redirect limit. A narrow `node:http`/`node:https` transport handles TRACE because Fetch rejects that method. The client enforces one shared hard request budget, a global concurrency cap, per-host start-rate limiting, per-request timeouts, and external abort signals.
- **Discovery** — retrieves the seed, `robots.txt`, both conventional `security.txt` locations, bounded in-scope sitemaps, and script resources. It extracts links, GET/POST forms, query parameters, directory paths, and script URLs. Robots and security.txt directives supply additional in-scope probe seeds.
- **Probe registry** — intensity selects independent probe modules. Probes execute in a stable order; findings are deduplicated and sorted deterministically. IDs are SHA-256-derived from stable probe/request/location/title properties and do not incorporate random canaries.
- **Reporting** — the attack runner writes equivalent JSON, Markdown, and self-contained HTML reports. No report requires external stylesheets, scripts, or web assets.

## Probe capabilities

| Probe | Verification and behavior |
| --- | --- |
| HTTP methods | Sends `OPTIONS` to the seed and representative discovered paths and parses `Allow`. Aggressive mode tests `TRACE` for a successful echoed request. `PUT`, `DELETE`, and `PATCH` are sent only with `destructive: true`; unsafe allowed or successful methods are reported. |
| CORS | Tests an invalid marker origin, `null`, and a same-site-looking origin. Checks reflected origins, credential support, wildcards, and wildcard allowed headers. |
| Open redirect | Tests common redirect parameters and path-based `//ssx-redirect.invalid/` variants without following the marker redirect. Verifies `Location` and HTML meta-refresh destinations. |
| Reflected XSS | Injects unique `ssx…` canaries with HTML/attribute/script context-breaking strings into every discovered GET query/form parameter. Requires unencoded reflection in the matching delimiter context and classifies the surrounding context. POST and stored tests are not run by default. |
| SQL injection | Uses quote/comment/boolean SELECT-only payloads and signatures for MySQL, PostgreSQL, MSSQL, Oracle, and SQLite. Boolean findings require a normalized differential. Aggressive mode adds MySQL, PostgreSQL, MSSQL, and Oracle time-delay payloads and verifies a repeated material delay. |
| Path traversal / LFI | Tests file-oriented parameters and paths with literal, URL-encoded, double-encoded, forward-slash, and backslash traversal. Requires signatures for `/etc/passwd`, Windows `win.ini`, `WEB-INF/web.xml`, or `boot.ini` that are absent from the baseline. |
| Sensitive paths | Uses a curated wordlist covering VCS metadata, environment/configuration, backups, admin interfaces, API documentation, Spring actuators, debug endpoints, CI metadata, SQL dumps, logs, desktop metadata, and cross-domain policy files. A random missing-path baseline plus content signatures and meaningful response differences suppress soft-404 results. Normal uses roughly the first 80 entries; aggressive uses the full list (roughly 150). |
| Hidden pages | Probes a separate curated directory list (admin, backup, config, API docs, debug, uploads, VCS) with a random soft-404 baseline. Flags protected (401/403), directory-listing, login, API-documentation, backup, and configuration surfaces. Normal uses 60 entries; aggressive uses the full list. |
| Port / service scan | TCP-connects to the normal or extended port profile, captures service banners, TLS metadata, and HTTP status/server headers. Flags exposed database, cache, remote-admin, Docker/Kubernetes, SMB, and plaintext services with severity by risk. The dial counts against the shared request budget. |
| API docs / GraphQL | Validates OpenAPI/Swagger JSON shapes and documentation UI HTML. Sends GraphQL introspection to conventional endpoints and requires `__schema`; also identifies GraphiQL. |
| JWT analysis | Collects compact JWTs from cookies, HTML, and JavaScript. Decodes header and claims without exposing the token. Reports `none`, symmetric/public-key confusion evidence, missing or far-future expiry, and privilege-related claims. It does not brute-force HMAC secrets. |
| TLS certificate | Connects to HTTPS targets with `node:tls`; records negotiated protocol/cipher and certificate subject, issuer, SANs, and validity. Checks expiration, expiry within 14 days, self-signing, hostname mismatch, and protocols older than TLS 1.2. |
| WAF fingerprint | Sends a benign request and correlates headers, cookies, and body signatures for Cloudflare, Akamai, Imperva/Incapsula, AWS WAF, Sucuri, F5 BIG-IP, ModSecurity, Wallarm, and Fastly. Findings identify vendor and confidence. |
| Host header injection | Aggressive mode only. Sends `X-Forwarded-Host`, `X-Host`, and `Forwarded` marker values and verifies body or redirect reflection. |
| CRLF injection | Aggressive mode only. Sends encoded CR/LF parameter payloads and verifies an injected `X-SSX` response header. |
| Directory listing | Checks discovered directory paths for Apache-style `Index of /` and Python-style `Directory listing for` pages. |
| Debug / stack traces | Requests malformed and nonexistent paths, then checks stack traces, framework debug pages, database errors, and local source-path disclosures. |
| Source maps | Resolves `sourceMappingURL` in HTML and fetched JavaScript, retrieves map resources, and validates JSON `version` and `sources`. |
| Login / admin surface | Reports password forms and responsive admin/login surfaces. It never submits credentials. |
| Security.txt / robots | Discovery parses bounded in-scope directives and sitemap URLs into probe seeds; this is part of surface discovery rather than a vulnerability finding. |

## Port / service map

The port probe resolves well-known ports before falling back to banner/HTTP/TLS detection.

| Port | Service | Default assessment |
| ---: | --- | --- |
| 21 | FTP | high: plaintext credentials/data |
| 22 | SSH | low: reachable remote shell |
| 23 | Telnet | high: plaintext session |
| 25 | SMTP | low: mail service exposure |
| 53 | DNS | low: resolver exposure |
| 80 | HTTP | info: web service |
| 110 | POP3 | low: mail service exposure |
| 135/139 | MSRPC/NetBIOS | medium: Windows RPC surface |
| 143 | IMAP | low: mail service exposure |
| 443 | HTTPS | info: TLS web service |
| 445 | SMB | high: lateral-movement target |
| 1433 | MSSQL | high: database exposure |
| 1521 | Oracle | high: database exposure |
| 2049 | NFS | medium: file-sharing surface |
| 2375/2376 | Docker API | high/medium: container control plane |
| 3306 | MySQL | high: database exposure |
| 3389 | RDP | high: remote desktop exposure |
| 5432 | PostgreSQL | high: database exposure |
| 5900 | VNC | high: remote desktop exposure |
| 6379 | Redis | high: often unauthenticated |
| 6443 | Kubernetes API | medium: control-plane exposure |
| 8080/8443 | HTTP/HTTPS alt | info/low: web admin surface |
| 9200 | Elasticsearch | high: data store exposure |
| 10250 | Kubelet | high: node control plane |
| 11211 | Memcached | high: cache exposure |
| 27017/27018 | MongoDB | high: database exposure |

Other open ports are reported as informational with a banner/HTTP/TLS-derived service label. Closed ports produce no finding; timeouts are not treated as open.

## Intensity profiles

| Profile | Probes | Default request budget |
| --- | --- | ---: |
| `light` | OPTIONS, CORS, open redirect, reflected XSS, API docs/GraphQL, WAF, TLS | 80 |
| `normal` | Light plus SQL error/boolean, traversal, about 80 sensitive paths, hidden pages, port/service scan, JWT, directory listing, debug, source maps, and login surface | 500 |
| `aggressive` | Normal plus TRACE, time-based SQL checks, the full sensitive-path list, the full hidden-page list, the extended port profile, host-header and CRLF probes, and expanded payloads | 1200 |

The shared budget includes discovery and every followed redirect. When it is exhausted, scanning stops cleanly and the result sets `budgetExhausted`. `destructive` is independent and defaults to `false`.

## Library options

```ts
await runActiveScan({
  targetUrl: 'https://target.example/',
  allowedHosts: ['api.target.example'],
  intensity: 'normal',
  maxRequests: 500,
  rateLimitMs: 150,
  concurrency: 4,
  timeoutMs: 10_000,
  allowPrivateHosts: false,
  portScan: true,
  hiddenPages: true,
  destructive: false,
  signal: abortController.signal,
  onProgress: ({ phase, currentProbe, requestsUsed, findingsCount }) => {
    // UI-ready progress snapshot
  },
});
```

Optional `maxBodyBytes` bounds decoded response storage (default 2 MiB). Integrations can set `probes` to an array of `ActiveProbeName` values to run a focused subset. The result contains timestamps, status, budget state, request count, nonfatal probe errors, severity totals, and the complete finding array.

## CLI

```text
attack <url> [--intensity light|normal|aggressive] [--max-requests N]
             [--rate-limit MS] [--concurrency N] [--timeout MS]
             [--allow-private-hosts] [--no-port-scan] [--ports 80,443,8080]
             [--no-hidden-pages] [--probes reflected-xss,sql-injection] [--destructive]
             [--report-dir DIR] [--json]
```

The default report directory is `./reports`. The command prints a concise summary and all three artifact paths. `--json` prints the structured result and artifact paths instead. Invalid numeric options and intensities are rejected before scanning.

## Web UI

The dashboard adds a **공격 스캔 (Attack Scan)** view next to the passive scanner. It streams phase, current probe, request count, and finding count over SSE. Completed results render severity summary cards, per-finding evidence/CWE/remediation, and JSON/Markdown/HTML downloads. Results are session-scoped and listed under both the Attack Scan view and the history view's active-scan panel. A completed result can be reopened with `?view=attack&attack=<attackId>` while the server process is alive.

## Evidence model

Each `ActiveFinding` contains:

```text
id, probe, severity, confidence, title, description, url, method,
requestEvidence, responseEvidence, remediation, cwe?, owasp?
```

Evidence is limited to approximately 500 characters per field. Compact JWTs and common credential, cookie, token, password, secret, session, and API-key values are redacted. Control characters and HTML-significant characters are escaped before storage. Finding URLs remove userinfo/fragments and redact sensitive query values. Reports additionally escape URL/output contexts as needed.

A finding is emitted only when its probe's response conditions are met; response status alone is generally insufficient. Confidence reflects whether verification uses a strong content signature, a differential, or a weaker fingerprint.

## Limitations

- Discovery is intentionally bounded and is not a JavaScript browser or full application crawler. Client-rendered routes and parameters may be missed.
- GET/query and discovered GET-form injection are covered by default. POST/stored XSS, credential attacks, authentication bypass attempts, and HMAC brute force are outside the engine.
- Boolean SQL differentials and time checks can be affected by dynamic pages, caching, network jitter, and server-side normalization; confidence and evidence should be reviewed.
- Content signatures reduce soft-404 noise but cannot prove that every exposed administrative or backup resource is exploitable.
- TLS checks apply to the HTTPS seed endpoint. They do not replace a full TLS configuration audit.
- Scope enforcement is hostname-based; `allowedHosts` should list only hosts intended for testing. Redirects outside that set stop rather than being followed.
- Request budgets can truncate later probes. Increase the budget or use focused `probes` when a complete deep test is required.
