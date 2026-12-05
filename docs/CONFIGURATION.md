# SiteScan 설정 레퍼런스

이 문서는 SiteScan에서 사용자가 수정할 수 있는 모든 설정의 **의미·기본값·허용 범위**를 정리한다.

## 1. `monitors.json` — URL 모니터링

프로젝트 루트의 `monitors.json`을 수정하거나 웹 UI의 `URL 모니터링`에서 변경한다. JSONC 한 줄(`//`)·블록(`/* */`) 주석을 지원한다.

| 필드 | 필수 | 기본값 | 허용 범위 | 설명 |
|---|---:|---:|---|---|
| `name` | O | — | 1~160자 | 화면에 표시할 사이트 이름 |
| `url` | O | — | `http://` 또는 `https://` | 점검 대상 URL |
| `intervalSec` | X | `5` | 1~86400초 | 자동 HTTP 점검 주기. 20개 사이트 기준 10초 = 분당 약 120회 요청 |
| `timeoutMs` | X | `5000` | 100~120000ms | 응답 제한시간 |
| `allowPrivateHosts` | X | `false` | `true`/`false` | `localhost`, `192.168.x.x` 등 사설 IP 허용 |
| `expectedKeyword` | X | 없음 | 문자열 | HTML 본문에 반드시 포함되어야 하는 문구. 없으면 `200 OK`여도 장애 |
| `paused` | X | `false` | `true`/`false` | 자동 점검만 일시정지하고 등록은 유지 |

예시:

```jsonc
[
  {
    "name": "사내 포털",
    "url": "http://192.168.0.10:8080/",
    "intervalSec": 30,          // 30초마다
    "timeoutMs": 3000,          // 3초 제한
    "allowPrivateHosts": true,  // 사설 IP 허용
    "expectedKeyword": "로그인",
    "paused": false
  }
]
```

### 모니터링 부하 조절

기본적으로 화면 캡처는 대상당 **5분마다 1개 브라우저**만 실행한다. HTTP 점검은 동시에 최대 4개다.

| 환경 변수 | 기본값 | 허용 범위 | 설명 |
|---|---:|---|---|
| `SITE_SCAN_DISABLE_SCREENSHOTS` | 설정 안 함 | `"1"` | `1`이면 자동 화면 캡처를 완전히 끔 |
| `SITE_SCAN_SCREENSHOT_INTERVAL_MS` | `300000` (5분) | 30000 이상 | 대상별 화면 캡처 최소 간격 |
| `SITE_SCAN_SCREENSHOT_INITIAL_DELAY_MS` | `30000` (30초) | 5000 이상 | 첫 캡처 전 대기 시간 |
| `SITE_SCAN_SCREENSHOT_CONCURRENCY` | `1` | 1 이상 | 동시에 실행할 headless 브라우저 수 |
| `SITE_SCAN_MONITOR_CONCURRENCY` | `4` | 1 이상 | 동시에 실행할 HTTP 모니터 점검 수 |
| `SITE_SCAN_BROWSER_PATH` | 자동 탐지 | 실행 파일 경로 | Edge/Chrome 경로를 직접 지정 |

```powershell
# 화면 캡처 끄기
$env:SITE_SCAN_DISABLE_SCREENSHOTS = "1"

# 10분마다 1개 브라우저
$env:SITE_SCAN_SCREENSHOT_INTERVAL_MS = "600000"
$env:SITE_SCAN_SCREENSHOT_CONCURRENCY = "1"

# HTTP 점검 동시성 낮추기
$env:SITE_SCAN_MONITOR_CONCURRENCY = "2"
```

## 2. 패시브 스캔 설정

`새 스캔` 화면 또는 CLI `crawl`에서 설정한다.

### 크롤 제한

| 설정 | 기본값 | 허용 범위 | 설명 |
|---|---:|---|---|
| `maxDepth` | `3` | 0 이상 | seed로부터 최대 링크 깊이 |
| `maxPages` | `100` | 1 이상 | 최대 수집 페이지 수 |
| `concurrency` | `4` | 1 이상 | 동시 HTTP 요청 수 |
| `rateLimitMs` | `100` | 0 이상 | 같은 호스트 요청 최소 간격 |
| `timeoutMs` | `10000` | 1 이상 | 요청 타임아웃 |
| `maxRedirects` | `5` | 0 이상 | URL당 최대 리다이렉트 수 |
| `maxBodyBytes` | `2097152` (2MiB) | 1 이상 | 응답 본문 최대 크기 |
| `maxQueryVariantsPerPath` | `5` | 1 이상 | 경로별 쿼리 변형 최대 개수 |

### 분석 항목 (`recon`)

| 설정 | 기본값 | 설명 |
|---|---:|---|
| `respectRobotsTxt` | `true` | robots.txt `Disallow` 준수 |
| `useSitemap` | `true` | robots/sitemap에서 URL 탐색 |
| `probeStandardPaths` | `true` | `robots.txt`, `sitemap.xml`, `.well-known/security.txt` |
| `analyzeJs` | `true` | 같은 스코프의 JS 정적 분석 |
| `analyzeSecurityHeaders` | `true` | CSP/HSTS/CORS/보안 헤더 분석 |
| `analyzeCookies` | `true` | 쿠키 속성·접두사 분석 |
| `analyzeHtml` | `true` | 혼합 콘텐츠·SRI·폼·iframe 등 HTML 보안 감사 |
| `analyzeQuality` | `true` | 메타·SEO·리다이렉트·품질 점검 |
| `fingerprintTechnologies` | `true` | 서버·프레임워크·CDN 탐지 |
| `extractContent` | `true` | 본문/Markdown·SHA-256 추출 |
| `checkExternalLinks` | `false` | 외부 링크 상태 점검 |
| `includeSubdomains` | `false` | seed의 등록 도메인 기준 서브도메인 포함 |
| `captureRawData` | `true` | 전체 응답 본문·스크립트 원문을 SQLite에 저장 |

### CLI `crawl`

```text
node dist/app/cli.js crawl <url>
  --allow-private                 # 기본 false
  --allowed-hosts a.com,b.com     # 추가 크롤 호스트
  --max-depth 3                   # 기본 3
  --max-pages 100                 # 기본 100
  --concurrency 4                 # 기본 4
  --rate-limit 100                # 기본 100ms
  --timeout 10000                 # 기본 10000ms
  --max-redirects 5               # 기본 5
  --max-body-bytes 2097152        # 기본 2MiB
  --max-query-variants 5          # 기본 5
  --no-robots / --no-sitemap
  --no-js / --no-headers / --no-cookies / --no-html
  --no-quality / --no-technologies / --no-content
  --include-subdomains
  --no-raw-data
  --db site-scan.db
  --report-dir reports
  --formats json,md,html,sarif,csv
  --archive-dir content
```

## 3. 공격 스캔 설정

`공격 스캔` 화면 또는 CLI `attack`에서 설정한다.

| 설정 | 기본값 | 허용 범위 | 설명 |
|---|---:|---|---|
| `intensity` | `normal` | `light` / `normal` / `aggressive` | 프로브 기본 세트와 예산 |
| `maxRequests` | light `80`, normal `500`, aggressive `1200` | 1 이상 | 전체 요청 하드 예산 |
| `rateLimitMs` | `150` | 0 이상 | 호스트별 요청 간격 |
| `concurrency` | `4` | 1 이상 | 동시 요청 수 |
| `timeoutMs` | `10000` | 1 이상 | 요청 타임아웃 |
| `maxBodyBytes` | `2097152` (2MiB) | 1 이상 | 응답 본문 제한 |
| `allowPrivateHosts` | `false` | `true`/`false` | 로컬/사설 IP 허용 |
| `portScan` | `true` | `true`/`false` | 포트/서비스 스캔 |
| `ports` | 강도별 프로필 | 1~65535 | 직접 지정할 TCP 포트 목록 |
| `hiddenPages` | `true` | `true`/`false` | 숨겨진 디렉터리 탐색 |
| `destructive` | `false` | `true`/`false` | `PUT`/`DELETE`/`PATCH` 활성화 |
| `probes` | 강도별 프로필 | 등록된 19개 프로브 이름 | 선택한 프로브만 실행 |

프로브 이름:

```text
http-methods, cors, open-redirect, reflected-xss, sql-injection,
path-traversal, sensitive-paths, hidden-pages, api-docs-graphql,
jwt-analysis, tls-certificate, waf-fingerprint, port-scan,
host-header-injection, crlf-injection, directory-listing,
debug-exposure, source-map-exposure, login-admin-surface
```

### CLI `attack`

```text
node dist/app/cli.js attack <url>
  --intensity normal             # light|normal|aggressive, 기본 normal
  --max-requests 500             # 생략 시 강도별 예산
  --rate-limit 150               # 기본 150ms
  --concurrency 4                # 기본 4
  --timeout 10000                # 기본 10000ms
  --allow-private-hosts          # 기본 false
  --no-port-scan                 # 포트 스캔 끄기
  --ports 80,443,8080            # 직접 포트 지정
  --no-hidden-pages              # 숨겨진 경로 끄기
  --probes reflected-xss,sql-injection
  --destructive                  # 기본 false
  --report-dir ./reports
```

## 4. 리포트 설정

| 항목 | 기본값 | 허용값 |
|---|---|---|
| 패시브 리포트 형식 | `json,md,html` | `json`, `md`, `html`, `sarif`, `csv` |
| 액티브 리포트 형식 | JSON/MD/HTML 고정 | `json`, `md`, `html` |
| 기본 리포트 폴더 | `./reports` (CLI attack), `reports` (report) | 경로 |
| DB 경로 | `site-scan.db` | SQLite 파일 경로 |
| 모니터 스냅샷 | SQLite | `site-scan.db` |
| 본문 아카이브 | 지정 시 | 디렉터리 경로 |

## 5. UI 서버 설정

| CLI 옵션 | 기본값 | 설명 |
|---|---:|---|
| `--host` | `127.0.0.1` | 바인딩 주소. 외부 노출 시 주의 |
| `--port` | `4173` | HTTP 포트 |
| `--db` | `site-scan.db` | SQLite DB 경로 |
| `--monitors-file` | `monitors.json` | 모니터 사전 등록 파일 |
| `--open` | `false` | 기본 브라우저 자동 열기 |
| `--static-dir` | `dist/web` | 빌드된 웹 자산 경로 |

## 6. 저장 위치

| 데이터 | 위치 |
|---|---|
| 패시브 스캔·모니터 로그·스냅샷·PNG | `site-scan.db` |
| 모니터 URL 사전 등록 | `monitors.json` |
| 리포트 | `--report-dir` 경로 |
| 본문 Markdown 아카이브 | `--archive-dir` 경로 |
| 빌드 결과 | `dist/` |

## 7. 문제 해결

- **스캔이 너무 빨리 끝남**: 정적 내부 링크가 없거나 sitemap이 없을 수 있다. `서브도메인 포함`, `추가 허용 호스트`, `maxPages`를 확인한다.
- **컴퓨터가 느려짐**: `monitors.json`의 10초 주기와 20개 사이트, headless 화면 캡처가 원인일 수 있다. `SITE_SCAN_DISABLE_SCREENSHOTS=1`, `intervalSec` 상향, `paused: true`를 사용한다.
- **finding이 많음**: 예전 스캔은 JS 엔드포인트를 finding으로 저장했다. 새 스캔부터는 `JS 스크립트`/`JS 엔드포인트` 인벤토리로 분리된다.
- **원본 응답/스크립트가 비어 있음**: `captureRawData`가 꺼졌거나 이전 포맷 스캔이다. 다시 스캔한다.
- **Finding 문구가 영어**: UI/HTML은 한국어 표시이며, raw JSON은 기계 판독용 원문을 유지한다.
