# SiteScan Studio

로컬 환경에서 동작하는 **다중 사이트 실시간 모니터링 · 라이브 월보드 · 웹사이트 크롤링/보안/품질 스캐너** 도구입니다.  
모든 스캔 데이터, 누적 점검 로그, 실제 화면 스크린샷은 외부 서버 전송 없이 이 PC의 **SQLite DB(`site-scan.db`)**에만 저장됩니다.

> 자세한 사용 방법과 화면별 안내는 [사용자 가이드 (docs/GUIDE.md)](./docs/GUIDE.md)를 참고하세요.
>
> 모든 설정의 기본값·허용 범위는 [설정 레퍼런스 (docs/CONFIGURATION.md)](./docs/CONFIGURATION.md)에 정리되어 있습니다.
>
> 두 스캐너의 구조·분류·결과 표시 방식은 [스캐너 아키텍처 (docs/SCANNER_ARCHITECTURE.md)](./docs/SCANNER_ARCHITECTURE.md)에 정리되어 있습니다.

---

## 주요 기능

### 1. URL 모니터링 (실시간 다중 사이트 관제)
- **URL 목록 (리스트 뷰 / 카드 뷰)**:
  - 상태코드 배지(`200`, `4xx`, `5xx`, `ERR`), 사이트 이름/클릭 가능한 URL, 소형 실제 화면 미리보기(`120×68`), **행별 실시간 응답시간 Area 그래프**를 한눈에 확인합니다.
  - 상태 필터(`전체`, `9XX`, `서버 오류`, `요청 오류`, `성공`), 이름/URL 검색, 정렬(`이름`, `상태코드`, `응답시간`), JSON 일괄 가져오기/내보내기를 지원합니다.
- **장애 구간 색상 구분**:
  - 정상(`2xx` 초록 / `3xx` 청록), 요청 오류(`4xx` 주황), 서버 오류·접속 불가(`5xx`·`ERR` 빨강)로 모든 그래프·배지·행·카드·오버레이 색상을 통일했습니다.
  - 응답 그래프에 접속 불가 구간이 생기면 **빨간 배경 밴드 + 빨간 세로선**으로 즉시 구분됩니다.
- **그래프 클릭 → SQLite DB 누적 점검 로그 조회**:
  - 행별 응답 그래프나 성능 막대그래프를 클릭하면 DB에 누적 저장된 실제 점검 로그 모달이 열립니다.
  - 기간 프리셋(`최근 1시간`, `오늘`, `24시간`, `7일`, `전체`), **정확한 시작/종료 날짜·시간 필터**, 상태 필터(`접속 불가(DOWN)`만 보기 등), 최근 장애 시각 요약, **CSV 내보내기**를 지원합니다.
- **점검 주기 일괄 설정 & 영구 저장 (`monitors.json`)**:
  - 상단 `점검 주기`(`2초 / 5초 / 10초 / 30초 / 60초마다`) 변경 시 전체 사이트 수집 간격이 즉시 반영됩니다.
  - 등록된 사이트는 `site-scan.db`와 프로젝트 루트의 `monitors.json`에 양방향 동기화되어 재실행 후에도 유지되며, `monitors.json`에 미리 URL을 적어두면 실행 시 자동 등록됩니다([monitors.example.json](./monitors.example.json) 및 [JSON 설정 항목 상세](./docs/GUIDE.md#monitorsjson-설정-항목-상세) 참고).
- **성능 · 사이트별 가용성 분석**:
  - **성능**: URL별 탭 전환 + 상태별 색상 세로 막대그래프(평균선 · 최근/평균/최소/P95/최대 ms) + 전체 URL 평균 응답 비교 바
  - **가용성**: 전체 HTTP 상태 코드 분포 바 + 가동률이 낮은 사이트가 상단에 정렬되는 **사이트별 가용성 리스트** (클릭 시 DB 로그 모달 연결)

### 2. 라이브 화면 (순차 자동 전환 월보드)
- 좌측 메뉴의 **`▶ 라이브 화면`** 전용 탭 또는 **`전용 창 열기 ↗` (`?view=live&standalone=1`)**로 사이드바 없이 라이브 화면만 별도 창/모니터에 띄울 수 있습니다.
- **실제 브라우저 렌더링 캡처 (`Real Render`)**:
  - Windows의 Microsoft Edge / Chrome 헤드리스 모드로 리다이렉트·SPA·CSS 로딩까지 완료된 최종 화면(`1280×720`)을 캡처해 SQLite에 저장하므로 `X-Frame-Options`가 걸린 네이버·구글 등도 실제 화면이 그대로 보입니다(60초 주기 자동 갱신 + 수동 즉시 캡처).
- **순차 자동 전환 & 상단 반투명 HUD 오버레이**:
  - 등록된 사이트를 `3초 / 5초 / 8초 / 15초 / 30초` 간격으로 자동 순환 표시하며, 화면 상단 중앙에 **반투명 글래스 오버레이**로 `상태코드 · 사이트 이름 · 클릭 가능한 최종 URL · 순번 · 응답시간`과 진행 바를 표시합니다.
  - **`전체 N개 모아보기`** 갤러리 뷰와 **`⛶ 전체 화면`(Fullscreen)** 모드를 지원합니다.

### 3. 일반 스캐너 (패시브 크롤링 · 품질 · 보안 감사)
- **새 스캔**: 깊이, 최대 페이지 수, 동시성, rate limit, 타임아웃을 설정하고 실시간 SSE 진행률·일시정지(체크포인트)·이어서 스캔을 지원합니다.
- **분석 항목 선택**: 보안 헤더·CORS, 쿠키, HTML 보안 감사, 품질·SEO, 기술 스택, JS 정적 분석, 본문 추출을 각각 켜고 끌 수 있습니다. `robots.txt`/sitemap/표준 경로 탐색도 개별 선택합니다.
- **연관 URL 수집**: 정적 링크뿐 아니라 리다이렉트 체인의 각 목적지, JavaScript에서 추출한 엔드포인트/URL, `sitemap.xml`·`robots.txt`에서 발견한 경로를 크롤 큐에 추가합니다. `서브도메인 포함` 또는 추가 허용 호스트를 켜면 같은 사이트의 다른 서브도메인도 수집합니다.
- **정확한 텍스트 디코딩**: 응답 `Content-Type` charset → HTML `<meta charset>` → UTF-8 순서로 디코딩하며 `euc-kr`/`cp949`, `shift_jis`, `gb18030`, `windows-1252` 등을 지원합니다.
- **스캔 결과 탐색기 (8개 분석 탭 + 리포트 다운로드)**:
  - **페이지**: 수집된 모든 URL, HTTP 상태코드, 응답시간, 리다이렉트 횟수, 오류
  - **보안·품질 이슈**: CSP/HSTS 품질, 쿠키 플래그·`__Host-`/`__Secure-` 접두사, CORS, HTML 혼합 콘텐츠·`target=_blank`·SRI·iframe sandbox·password form, SEO/메타 품질 이슈를 심각도·분류별로 필터링
  - **깨진 링크**: 접속 불가 내부/외부 링크 목록
  - **JS 스크립트**: 인라인·외부 스크립트의 URL, 크기, SHA-256, 원문 미리보기, 추출 엔드포인트, 마스킹된 시크릿 후보, 위험 sink
  - **JS 엔드포인트**: 정적 JavaScript 분석으로 탐지된 API 경로, 확장된 시크릿 후보(Entropy·마스킹), 위험 sink(`innerHTML`, `eval`, `postMessage` 등)
  - **원본 응답**: 저장된 응답 헤더와 본문 미리보기(최대 8KB), 본문 SHA-256
  - **추출 본문**: 가독성 높은 텍스트·Markdown 본문 미리보기 및 `SHA-256` 해시
  - **기술 스택**: 응답 헤더·쿠키·HTML 시그니처 기반 서버/CDN/프레임워크/CMS 탐지
  - **보안 등급**: 심각도 가중치 기반 A~F 등급과 페이지별 등급
  - **리포트 내보내기**: `JSON`, `Markdown`, 오프라인 단일 `HTML`, `SARIF 2.1.0`, `CSV` 다운로드

### 4. 공격 스캐너 (액티브 · 증거 기반 검증)
- **별도 엔진**: 패시브 파이프라인과 분리된 `src/active/**` 엔진. `공격 스캔` 메뉴 또는 CLI `attack` 명령으로 실행합니다.
- **19개 프로브**:
  - HTTP 메서드(`OPTIONS`/`TRACE`, 파괴적 모드에서 `PUT`/`DELETE`/`PATCH`)
  - CORS 반사·credentials·wildcard, 오픈 리다이렉트, 반사 XSS(HTML/속성/스크립트 컨텍스트)
  - SQL 인젝션(에러 기반·Boolean 차분·aggressive 시간 기반), 경로 traversal/LFI
  - 민감 경로 discovery(VCS·env·backup·admin·actuator·CI·DB dump), **숨겨진 디렉터리 탐색**(admin/backup/config/API docs/debug/uploads/VCS)
  - **포트/서비스 스캔**: FTP(21), SSH(22), Telnet(23), SMTP(25), DNS(53), HTTP(80), POP3(110), IMAP(143), HTTPS(443), SMB(445), MSSQL(1433), Oracle(1521), MySQL(3306), RDP(3389), PostgreSQL(5432), VNC(5900), Redis(6379), Kubernetes(6443), Elasticsearch(9200), Memcached(11211), MongoDB(27017) 등 포트별 서비스 매핑과 배너·TLS·HTTP 서버 헤더 식별
  - API 문서/GraphQL introspection, JWT 분석, TLS 인증서, WAF fingerprint, Host header/CRLF(aggressive)
  - 디렉터리 리스팅, 디버그/스택트레이스, 소스맵 노출, 로그인/관리자 surface
- **스캔 기능 선택**: 공격 스캔 화면에서 19개 프로브를 그룹별 체크박스로 개별 선택하거나 `Light`/`Normal`/`Aggressive` 프로필 기본값·전체 선택/해제를 사용합니다. 선택한 프로브만 실행되며, 요청 예산은 선택 항목과 무관하게 강제됩니다.
- **강도 프로필**: `light`(80 요청) / `normal`(500 요청) / `aggressive`(1,200 요청). 공유 요청 예산·호스트별 rate limit·동시성 상한·타임아웃을 강제합니다.
- **스코프 고정**: seed 호스트와 `allowedHosts` 밖으로 나가는 요청·리다이렉트를 차단하고, DNS 결과가 사설/루프백 대역이면 기본 차단합니다. `allowPrivateHosts`로 로컬 fixture 테스트가 가능합니다.
- **증거 모델**: 각 발견 항목에 `severity`, `confidence`, `probe`, 요청/응답 증거, CWE/OWASP, remediation을 포함합니다. 시크릿·JWT는 저장 전에 마스킹되고 증거 길이는 제한됩니다.
- **파괴적 프로브 분리**: `PUT`/`DELETE`/`PATCH`는 `destructive` 옵션을 명시해야만 전송합니다. `aggressive` 강도만으로는 활성화되지 않습니다.
- **리포트**: JSON / Markdown / 오프라인 HTML. UI에서 실시간 진행률(현재 프로브·요청 수·발견 수)과 결과를 확인하고 리포트를 다운로드합니다.

---

## 빠른 실행 (Windows)

### 요구 사항
- **Node.js 22.5+** (내장 `node:sqlite` 사용, Node.js 26 권장 — 별도 C++ 빌드 도구 불필요)
- **Microsoft Edge 또는 Google Chrome** (실제 사이트 화면 캡처용, Windows 기본 설치 Edge 자동 감지)

### 설치 및 실행 (다른 PC 포함)
1. **Node.js(v22.5 이상)** 만 설치되어 있으면 됩니다 (`https://nodejs.org` 또는 PowerShell에서 `winget install OpenJS.NodeJS.LTS`).
2. 저장소를 내려받거나(`git clone`) ZIP으로 압축을 푼 뒤 폴더 안의 **`SiteScan.bat`**을 더블클릭합니다.
   - 최초 실행 시 `node_modules` 설치(`npm install`)와 빌드(`npm run build:all`)를 **자동으로 처리**합니다.
   - 이전 구버전 `SiteScan` 로컬 서버가 실행 중이면 자동 정리 후 `http://127.0.0.1:4173`으로 최신 대시보드를 띄우고 브라우저를 엽니다.

> **회사망 / 폐쇄망(무설치·무다운로드) 배포 방법 (`npm run build:portable`)**  
> 외부 다운로드나 Node.js 설치가 불가능한 회사 PC에서는 개발 PC에서 `npm run build:portable`을 실행해 생성된 **`release/SiteScan-Portable/`** 폴더 하나만 복사해 가면 됩니다.  
> 이 폴더에는 `node_modules` 없이 **단일 번들 JS(`app/sitescan.mjs`, ~1.5MB) + 웹 파일(`web/`) + OpenJS 공식 디지털 서명 원본 `runtime/node.exe` + `SiteScan.bat`**만 들어있어, **추가 설치·외부 다운로드·미서명 `.exe` 백신 오탐 없이** 바로 더블클릭으로 실행됩니다.

> **종료 방법**: 브라우저 탭만 닫으면 백그라운드 모니터링과 DB 로그 수집이 계속 유지됩니다. 완전히 종료하려면 함께 열린 `SiteScan.bat` 콘솔 창을 닫거나 `Ctrl+C`를 누르세요.

---

## CLI 명령어

웹 GUI 외에 터미널 CLI로도 모든 스캔 기능을 실행할 수 있습니다.

```powershell
# 웹 GUI 실행
node dist/app/cli.js ui --open

# 사이트 크롤링 및 분석 + 리포트 생성 (패시브)
node dist/app/cli.js crawl https://example.com --max-pages 100 --report-dir ./reports

# 액티브 공격 스캔 + 리포트 생성
node dist/app/cli.js attack https://example.com --intensity normal --report-dir ./reports

# 일시정지된 스캔 이어서 실행
node dist/app/cli.js resume <scanId> --max-pages 200

# 두 스캔 결과 비교 (추가/삭제/변경 페이지 Diff)
node dist/app/cli.js diff <baseScanId> <targetScanId>

# 저장된 스캔 세션 목록 조회
node dist/app/cli.js list

# 기존 스캔 결과에서 리포트 다시 생성
node dist/app/cli.js report <scanId> --formats json,md,html --report-dir ./reports
```

---

## 개발 및 테스트

```powershell
npm run typecheck      # 백엔드 TypeScript 검사
npm run typecheck:web  # 프론트엔드 TypeScript 검사
npm run build:all      # 백엔드(tsc) + 웹 GUI(vite build)
npm test               # 전체 단위·통합·UI 테스트 (Vitest)
```

---

## 프로젝트 구조

```text
Site_Scan/
├── SiteScan.bat             # Windows 원클릭 실행/재시작 런처
├── monitors.example.json    # 모니터링 URL 사전 등록 예시 파일
├── docs/
│   ├── GUIDE.md             # 상세 사용자 가이드
│   ├── SCANNER_ARCHITECTURE.md
│   ├── SCANNER_PASSIVE.md
│   └── SCANNER_OFFENSIVE.md
├── src/
│   ├── crawler/             # HTTP Fetcher, Rate Limiter, robots.txt, 크롤러 엔진
│   ├── analyzers/           # 보안 헤더/쿠키, 품질 감사, JS 정적 분석, 본문 추출
│   ├── active/              # 액티브 스캐너 엔진, 스코프 가드, 19개 프로브
│   ├── storage/             # SQLite 스캔 세션·체크포인트·Diff 저장소
│   ├── reporter/            # JSON / Markdown / HTML / SARIF / CSV 리포터 & 아카이버
│   ├── app/                 # CLI 진입점, 스캔 러너, 공격 러너, SSRF 호스트 가드
│   └── ui/                  # 로컬 웹 서버, REST/SSE API, 모니터링·스캔·공격 매니저
├── web/                     # React 19 + Vite 6 웹 대시보드
└── tests/                   # 크롤러·분석기·스토리지·액티브·모니터링·웹 UI 테스트
```

---

## 성능 및 부하 조절

모니터링은 각 URL을 `intervalSec`마다 HTTP 점검하고, 건강한 HTML 페이지는 헤드리스 브라우저로 실제 화면을 캡처합니다. 사이트가 많거나 주기가 짧으면 CPU·메모리·디스크 사용량이 커집니다. 이번 버전의 기본값:

- 화면 캡처: 대상당 **5분마다**, 동시에 **1개** 브라우저
- 모니터 HTTP 점검: 동시에 최대 **4개**
- 같은 본문이면 스냅샷 재기록 생략
- `monitors.json`의 페이지 점검 주기는 사용자가 지정한 값을 따름

환경 변수로 조절할 수 있습니다.

```powershell
$env:SITE_SCAN_SCREENSHOT_INTERVAL_MS = "600000"  # 10분
$env:SITE_SCAN_SCREENSHOT_CONCURRENCY = "1"
$env:SITE_SCAN_DISABLE_SCREENSHOTS = "1"          # 화면 캡처 완전 비활성화
$env:SITE_SCAN_MONITOR_CONCURRENCY = "2"
```

`monitors.json`의 10초 주기는 20개 사이트 기준 분당 120회 HTTP 점검을 의미합니다. 사이트가 많으면 `intervalSec`를 30~60초로 올리거나 사용하지 않는 항목을 `paused: true`로 두는 것이 좋습니다.

---

## 보안 설계
- **로컬 바인딩 기본값**: 웹 UI 서버는 `127.0.0.1`에만 바인딩되며 `Origin` 검증으로 CSRF 요청을 차단합니다.
- **SSRF 방어**: 기본적으로 `localhost` 및 사설 IP 대역 접근을 차단하며, 명시적으로 허용 옵션을 켠 경우에만 접근합니다.
- **액티브 스캔 스코프**: 공격 스캔은 seed 호스트/`allowedHosts`와 DNS 결과를 매 요청 전에 검사하고, 리다이렉트도 스코프 안에서만 따라갑니다. 파괴적 메서드는 별도 옵션 없이는 전송하지 않습니다.
- **안전한 미리보기 & 이스케이프**: 모든 비신뢰 HTML/증거 문자열은 이스케이프 처리되며, HTML 스냅샷은 `sandbox=""` 및 엄격한 CSP 헤더로 격리됩니다.
