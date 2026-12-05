# Normal (Passive) Scanner

SiteScan Normal Scan is a bounded crawler and quality/security auditor. It uses ordinary page and asset retrieval, does not submit exploit payloads, does not brute-force paths, and does not attempt authentication. When enabled, it applies the site's `robots.txt` disallow rules. It does not modify the target.

## Architecture

- `CrawlerEngine` performs breadth-first page discovery, applies host scope, robots rules, query-variant limits, and checkpoints.
- `HttpFetcher` follows redirects manually, applies private-host and host-scope checks on each hop, enforces time/body limits, skips binary bodies, and decodes text using the response charset, HTML meta charset, then UTF-8.
- `PageAnalyzer` audits response headers, cookies, HTML links/assets, security practices, page metadata, and technology signatures.
- `JsAnalyzer` inspects inline and same-origin JavaScript as text. It never evaluates scripts. Endpoint and sink records are deterministic; secret candidates are redacted before they leave the analyzer.
- `Reporter` writes JSON, Markdown, self-contained HTML, SARIF 2.1.0, and CSV findings reports.

## Coverage

- **Headers:** CSP directives and report-only policies; HSTS age, subdomain and preload signals; X-Frame-Options validity and CSP alignment; Referrer-Policy; Permissions-Policy; COOP, COEP and CORP gaps; CORS wildcard, credentials, null-origin, dynamic-origin and allowed-header signals; server, framework, proxy and debug-header disclosure.
- **Cookies:** existing HttpOnly/Secure/SameSite checks plus SameSite=None, `__Host-`/`__Secure-` prefixes, parent-domain sharing, long-lived session-like cookies and missing Path. Finding evidence and `CookieIssue.rawHeader` mask the cookie value as `name=***` while retaining attributes.
- **HTML:** mixed content, `target="_blank"` rel protection, password-form transport/autocomplete/method, external script/stylesheet SRI, iframe sandboxing, external base URLs, meta refresh, inline handlers, `javascript:` URLs, comment markers, token-like hidden inputs, source maps, JSON-LD validity, SEO metadata, and off-origin canonicals. Relative link, asset and Markdown URLs resolve against the first valid `<base href>`.
- **JavaScript:** endpoint references from fetch/axios/XHR/EventSource/WebSocket, GraphQL, `new URL`, route properties, templates, absolute URLs and common cloud-storage URLs. Secret patterns cover AWS, GitHub, GitLab, Slack, Discord, Google/Firebase, OpenAI, Anthropic, Stripe, Twilio, SendGrid, Mailgun, npm, PyPI, JWTs, private keys, Azure, Heroku, DigitalOcean, Cloudflare, Vault and credential-bearing database URIs. The sink inventory includes HTML insertion, document writing, eval/Function, string timers, wildcard `postMessage`, and message listeners without a visible origin check. Each analyzed script also stores its byte size, SHA-256, bounded source preview, and inline/external origin for inspection.
- **Raw response data:** each fetched page stores lowercased response headers (minus `Set-Cookie`), a bounded 8 KiB body preview with truncation flag, and a body SHA-256. These fields are available in the JSON result, the explorer's Raw Data tab, and the offline HTML report.
- **Technology fingerprints:** web servers/CDNs, CMSs, frontend frameworks/libraries, backend frameworks, analytics, Sentry and Stripe, using response headers, cookie names, HTML/meta and script/style paths. Results are deduplicated and sorted.
- **Robots and sitemaps:** user-agent groups and wildcard/terminal rules are retained. `Sitemap:` entries are collected across groups; sitemap indexes and multiple files are followed with deduplication and a 20-file limit. Sitemap page URLs are bounded by `maxPages`.
- **Related-URL expansion:** in-scope redirect destinations, JavaScript-extracted endpoints/URLs, and sitemap/robots paths are fed back into the crawler queue. Optional `includeSubdomains` expands the allowed host set to the seed's registrable domain; explicit `allowedHosts` can add other hosts. Every target remains bounded by depth, page, query-variant, robots, and scope limits.
- **Grades and reports:** each grade is based on severity counts: critical 60 points, high 25, medium 8, low 2 and info 0 are deducted from 100; A/B/C/D/F thresholds are 95/85/70/50. JSON includes a site grade and page-grade map, and page records include their grade. Markdown and HTML group findings by category; HTML is offline and self-contained. CSV neutralizes spreadsheet formulas.

## Configuration

`ScanConfig` groups settings into `limits`, `recon` and `output`.

| Setting | Default | Purpose |
|---|---:|---|
| `limits.maxDepth` | 3 | Maximum link depth from the seed |
| `limits.maxPages` | 100 | Maximum pages fetched and maximum sitemap page candidates |
| `limits.concurrency` | 4 | Concurrent page requests |
| `limits.rateLimitMs` | 100 | Minimum delay between requests to a host |
| `limits.timeoutMs` | 10000 | Per-request timeout |
| `limits.maxRedirects` | 5 | Redirect limit per request |
| `limits.maxBodyBytes` | 2 MiB | Buffered response body limit |
| `limits.maxQueryVariantsPerPath` | 5 | Query-variant crawl-trap bound |
| `recon.respectRobotsTxt` | `true` | Apply robots disallow rules |
| `recon.useSitemap` | `true` | Discover pages from robots and sitemap files |
| `recon.probeStandardPaths` | `true` | Fetch the whitelisted robots, sitemap and security.txt paths |
| `recon.analyzeJs` | `true` | Fetch and statically inspect same-origin JS assets |
| `recon.analyzeSecurityHeaders` | `true` | Evaluate security headers, CSP/HSTS quality, CORS |
| `recon.analyzeCookies` | `true` | Evaluate cookie attributes and prefix rules |
| `recon.analyzeHtml` | `true` | Run HTML security checks (mixed content, SRI, forms, etc.) |
| `recon.analyzeQuality` | `true` | Run metadata/SEO/redirect/response quality checks |
| `recon.fingerprintTechnologies` | `true` | Fingerprint server/framework/CDN signatures |
| `recon.extractContent` | `true` | Extract page text/Markdown and a content hash |
| `recon.checkExternalLinks` | `false` | Check external link status without crawling their pages |
| `output.formats` | caller-selected | Reporter API accepts `json`, `md`, `html`, `sarif`, `csv`; existing CLI selectors retain their original formats |

Private hosts are blocked unless `allowPrivateHosts` is enabled. The seed host is the default host scope; explicit `allowedHosts` can extend it.

## Limitations

- JavaScript inspection is pattern-based rather than AST- or runtime-based. It can miss obfuscated/dynamic values and can report benign patterns. A sink match alone does not establish that untrusted data reaches the sink.
- Technology fingerprints and reflected-origin CORS signals are heuristics. The scanner cannot determine server-side allowlist logic from a response alone.
- Broad cookie-domain detection uses the response host relationship and does not include a public-suffix database.
- Charset support depends on the Node.js ICU build. Unsupported charset labels fall back to HTML meta declarations or UTF-8.
- Sitemap traversal is intentionally bounded; sites with more than 20 sitemap files or more URL entries than `maxPages` are only partially represented.
- Cookie finding evidence and `CookieIssue.rawHeader` mask values, but the cookie name and attributes remain visible.
