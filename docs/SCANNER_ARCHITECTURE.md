# Dual scanner architecture

SiteScan runs two separate scanner pipelines. They share the target host and the local dashboard, but not their analysis logic or result models.

## Passive (Normal) scanner

Purpose: crawl a site and audit what it serves without sending exploit payloads.

Pipeline:

1. `CrawlerEngine` performs bounded BFS discovery with host scope, robots rules, sitemap traversal, query-variant limits, and checkpoints.
2. `HttpFetcher` performs ordinary page/asset GETs, manual redirect handling, per-hop SSRF/scope validation, charset decoding, and body limits.
3. `PageAnalyzer` evaluates headers, CSP/HSTS quality, cookies, CORS, HTML security/quality, metadata, assets, and technology signatures. Each stage (headers/CORS, cookies, HTML, quality, technologies) can be disabled independently through `recon` flags.
4. `JsAnalyzer` statically inspects inline and same-origin scripts for endpoints, redacted secret candidates, source maps, and dangerous sinks. Scripts are never executed.
5. Results are persisted in SQLite (`site_scan` tables) and exposed through `GET /api/scans/:id` and the scan explorer. Each page also stores response headers (minus `Set-Cookie`), a bounded body preview, body SHA-256, and per-script size/hash/preview metadata for inspection.

Finding identity is `SecurityFinding.id`, with a `category` such as `security-header`, `cookie`, `html-security`, `js-sink`, or `meta`. Severity is `critical|high|medium|low|info`. The passive scanner does not invent a vulnerability from a probe response; it reports evidence present in the fetched response.

## Active (Offensive) scanner

Purpose: send explicit probes and verify a weakness from the response itself.

Pipeline:

1. `ActiveScope` locks requests to the seed host / `allowedHosts`, rejects private address ranges unless explicitly allowed, and validates DNS results.
2. `ActiveHttpClient` provides manual redirects, a cookie jar, request budgets, rate limiting, concurrency, timeouts, charset decoding, and a TRACE-capable raw transport.
3. `discoverActiveSurface` retrieves the seed, robots.txt, security.txt, bounded sitemaps, and scripts, then extracts links, forms, parameters, and directories.
4. The requested probe list (explicit, or an intensity profile default) runs in a stable registry order. Each probe emits `ActiveFinding` records only after its own verification condition passes. The normal/aggressive profiles include a TCP port/service scan and hidden-directory discovery; the light profile stays focused on HTTP checks.
5. `AttackJobManager` keeps session results in memory, streams progress over SSE, and serves JSON/Markdown/HTML reports.

Finding identity is `ActiveFinding.id`, with `probe` as the classifier (`reflected-xss`, `sql-injection`, `sensitive-paths`, `port-scan`, `hidden-pages`, ...), a `confidence` value, and request/response evidence. IDs are SHA-256-derived from stable request/title properties, not random canaries. Evidence is redacted and bounded before storage.

## How the two are distinguished in results

| Field | Passive | Active |
|---|---|---|
| Result model | `ScanResult` | `ActiveScanResult` |
| Finding array | `findings: SecurityFinding[]` | `findings: ActiveFinding[]` |
| Classifier | `category` | `probe` |
| Confidence | not present | `high/medium/low` |
| Storage | SQLite, persistent | in-memory session, retained up to 20 |
| API | `/api/scans` | `/api/attacks` |
| UI | 새 스캔 → 분석 탐색기 | 공격 스캔 |
| Report formats | JSON/MD/HTML/SARIF/CSV | JSON/MD/HTML |
| Destructive actions | none | only with explicit `destructive: true` |

## Result display

The attack view connects to `GET /api/attacks/:id/events` for live phase/probe/request/finding counts. When a terminal event arrives it fetches `GET /api/attacks/:id`, stores `ActiveScanResult`, and renders:

- severity summary cards;
- finding cards with probe, severity, confidence, URL, CWE/OWASP, remediation, request evidence, and response evidence;
- JSON/Markdown/HTML report downloads.

Completed sessions also appear in the attack view's recent list and in the history view's session panel. They can be reopened with `?view=attack&attack=<attackId>` while the server process is alive. Passive history remains in SQLite across restarts; active history is deliberately session-scoped because active results are not mixed into the passive scan tables.
