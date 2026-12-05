import type { ActiveFinding } from '../active/types.js';
import type { SecurityFinding, Severity } from '../types/index.js';

export interface LocalizedFinding {
  title: string;
  description: string;
  remediation: string;
  category: string;
}

const SEVERITY_KO: Record<Severity, string> = {
  critical: '치명적',
  high: '높음',
  medium: '중간',
  low: '낮음',
  info: '정보',
};

const CATEGORY_KO: Record<SecurityFinding['category'], string> = {
  'security-header': '보안 헤더',
  cookie: '쿠키',
  cors: 'CORS',
  'info-disclosure': '정보 노출',
  'exposed-path': '노출 경로',
  'js-secret': 'JS 시크릿',
  'js-endpoint': 'JS 엔드포인트',
  'broken-link': '깨진 링크',
  redirect: '리다이렉트',
  meta: '메타데이터',
  'security-header-info': '보안 헤더 정보',
  'html-security': 'HTML 보안',
  'html-quality': 'HTML 품질',
  'js-sink': 'JS 위험 sink',
};

function headerLabel(name: string): string {
  return name.toUpperCase();
}

function headerRemediation(name: string): string {
  switch (name.toLowerCase()) {
    case 'content-security-policy': return 'CSP를 추가해 스크립트·스타일·연결 출처를 제한하세요.';
    case 'strict-transport-security': return 'HSTS를 추가하고 max-age를 충분히 길게 설정하세요.';
    case 'x-frame-options': return 'X-Frame-Options를 DENY 또는 SAMEORIGIN으로 설정하세요.';
    case 'x-content-type-options': return 'X-Content-Type-Options: nosniff를 추가하세요.';
    case 'referrer-policy': return 'Referrer-Policy를 strict-origin-when-cross-origin 등으로 제한하세요.';
    case 'permissions-policy': return 'Permissions-Policy로 불필요한 브라우저 기능을 비활성화하세요.';
    default: return `${headerLabel(name)} 헤더를 추가하세요.`;
  }
}

function passiveTitle(finding: SecurityFinding): string {
  const title = finding.title;
  let match = /^Missing security header: (.+)$/i.exec(title);
  if (match) return `보안 헤더 누락: ${headerLabel(match[1] ?? '')}`;
  match = /^Cookie "(.*)" missing security flags$/i.exec(title);
  if (match) return `쿠키 "${match[1] ?? ''}" 보안 플래그 누락`;
  match = /^HTTP (\d+) error response$/i.exec(title);
  if (match) return `HTTP ${match[1] ?? ''} 오류 응답`;
  match = /^Redirect chain \((\d+) hop/i.exec(title);
  if (match) return `리다이렉트 체인 ${match[1] ?? ''}회`;
  match = /^JavaScript endpoint: (.+)$/i.exec(title);
  if (match) return `JavaScript 엔드포인트: ${match[1] ?? ''}`;
  match = /^Potential secret exposed in JavaScript \((.+)\)$/i.exec(title);
  if (match) return `JavaScript 시크릿 노출 의심 (${match[1] ?? ''})`;
  match = /^Standard metadata path present: (.+)$/i.exec(title);
  if (match) return `표준 메타데이터 경로 존재: ${match[1] ?? ''}`;

  const exact: Record<string, string> = {
    'Server technology information disclosure': '서버 기술 정보 노출',
    'Missing <title> element': '페이지 <title> 누락',
    'Missing <h1> heading': 'H1 제목 누락',
    'Wildcard CORS policy (Access-Control-Allow-Origin: *)': 'CORS 와일드카드 허용',
    'CORS permits the null origin': 'CORS null origin 허용',
    'CORS origin contains a wildcard pattern': 'CORS origin 와일드카드 허용',
    'CORS response varies by Origin': 'CORS Origin별 응답',
    'CORS allows wildcard request headers': 'CORS 요청 헤더 와일드카드 허용',
    'Referrer-Policy may disclose full URLs': 'Referrer-Policy가 전체 URL을 노출할 수 있음',
    'HSTS sent over plain HTTP': '평문 HTTP에서 HSTS 전송',
    'HSTS max-age is weak or missing': 'HSTS max-age가 약하거나 누락됨',
    'HSTS does not include subdomains': 'HSTS에 includeSubDomains 누락',
    'HSTS preload directive is enabled': 'HSTS preload 활성화',
    'Missing viewport metadata': 'viewport 메타태그 누락',
    'Missing meta description': '메타 description 누락',
    'HTML language is missing': 'HTML lang 속성 누락',
    'Open Graph metadata is incomplete': 'Open Graph 메타데이터 불완전',
    'Twitter card metadata is missing': 'Twitter 카드 메타데이터 누락',
    'Mixed content loaded from HTTP': 'HTTP 혼합 콘텐츠',
    'Cross-origin script or stylesheet is missing SRI': '외부 스크립트·스타일시트 SRI 속성 누락',
    'Password form submits over HTTP': '비밀번호 폼이 HTTP로 전송됨',
    'Inline event handlers are present': '인라인 이벤트 핸들러 존재',
    'Missing <title>': '페이지 <title> 누락',
    'Missing <h1>': 'H1 제목 누락',
  };
  if (exact[title]) return exact[title];
  if (/^target="_blank" link is missing rel="noopener"/i.test(title)) {
    return 'target="_blank" 링크에 rel="noopener/noreferrer" 누락';
  }
  if (/^Administrative or login surface/i.test(title)) return '관리자·로그인 화면 노출';
  if (/^Password authentication form/i.test(title)) return '비밀번호 인증 폼 발견';
  if (/^Exposed /i.test(title)) return title.replace(/^Exposed /i, '노출: ');
  return title;
}

function passiveDescription(finding: SecurityFinding, title: string): string {
  const header = /^보안 헤더 누락: (.+)$/i.exec(title)?.[1];
  if (header) return `${header} 헤더가 응답에 없습니다. ${headerRemediation(header)}`;
  const cookie = /^쿠키 "(.*)" 보안 플래그 누락$/i.exec(title)?.[1];
  if (cookie) return `쿠키 "${cookie}"에 HttpOnly·Secure·SameSite 중 일부가 없습니다. 쿠키 탈취와 CSRF 위험이 커집니다.`;
  if (/^HTTP \d+ 오류 응답$/i.test(title)) return '페이지가 오류 상태로 응답했습니다. 링크 또는 서버 상태를 확인하세요.';
  if (/^리다이렉트 체인/i.test(title)) return '요청이 여러 번 리다이렉트되었습니다. 최종 URL과 링크를 정리하세요.';
  if (/^JavaScript 엔드포인트: /i.test(title)) return title;
  if (/JavaScript 시크릿 노출 의심/i.test(title)) return '정적 JavaScript에서 시크릿으로 보이는 값이 발견되었습니다. 값은 마스킹되어 저장됩니다.';
  if (/^서버 기술 정보 노출$/i.test(title)) return 'Server 또는 X-Powered-By 헤더가 소프트웨어와 버전 정보를 노출합니다.';
  if (/CORS/i.test(title)) return 'CORS 정책이 의도한 출처보다 넓게 허용되어 있습니다. 신뢰할 출처만 허용하세요.';
  if (/^HSTS/i.test(title)) return 'HSTS 설정이 없거나 약합니다. HTTPS 강제와 max-age·includeSubDomains를 점검하세요.';
  if (/^페이지 <title>|^H1 제목/i.test(title)) return '페이지의 대표 제목이 없어 검색·접근성 품질이 떨어집니다.';
  if (/target="_blank"/i.test(title)) return '새 창으로 여는 링크에 rel="noopener" 또는 "noreferrer"가 없습니다.';
  if (/SRI/i.test(title)) return '외부 스크립트·스타일시트에 무결성(integrity) 속성이 없습니다.';
  if (/혼합 콘텐츠/i.test(title)) return 'HTTPS 페이지에서 HTTP 리소스를 불러와 다운그레이드·변조 위험이 있습니다.';
  if (/비밀번호 폼/i.test(title)) return '비밀번호 입력 폼이 HTTP로 전송되거나 자동완성 정책이 안전하지 않습니다.';
  if (/관리자|로그인 화면/i.test(title)) return '관리자 또는 로그인 화면이 외부에 노출되어 있습니다. 접근 제어를 확인하세요.';
  if (/^노출: /i.test(title)) return '공개되어서는 안 되는 파일·경로가 접근 가능한 상태입니다.';
  return `${title} 항목이 ${SEVERITY_KO[finding.severity]} 등급으로 확인되었습니다.`;
}

function passiveRemediation(finding: SecurityFinding): string {
  const header = /^보안 헤더 누락: (.+)$/i.exec(passiveTitle(finding))?.[1];
  if (header) return headerRemediation(header);
  switch (finding.category) {
    case 'cookie': return '쿠키에 HttpOnly·Secure·SameSite를 적용하고 민감한 값은 서버 측에 보관하세요.';
    case 'cors': return 'Access-Control-Allow-Origin을 신뢰할 출처로 제한하고 credentials와 와일드카드를 함께 쓰지 마세요.';
    case 'broken-link': return '깨진 링크를 수정하거나 301 리다이렉트로 정리하세요.';
    case 'js-secret': return '클라이언트 코드에 시크릿을 두지 말고 서버 측 비밀 저장소로 이동한 뒤 노출된 값을 교체하세요.';
    case 'html-security': return '출처 검증, SRI, HTTPS, 안전한 폼 전송, DOM API 사용으로 HTML 보안을 강화하세요.';
    case 'html-quality': return '메타데이터와 제목 구조를 보완해 검색·접근성 품질을 높이세요.';
    case 'meta': return '페이지 제목과 H1을 명확하게 작성하세요.';
    default: return '해당 점검 항목의 권장 설정을 적용하고 재스캔으로 확인하세요.';
  }
}

export function localizeFinding(finding: SecurityFinding): LocalizedFinding {
  const title = passiveTitle(finding);
  return {
    title,
    description: passiveDescription(finding, title),
    remediation: passiveRemediation(finding),
    category: CATEGORY_KO[finding.category] ?? finding.category,
  };
}

const ACTIVE_PROBE_KO: Record<ActiveFinding['probe'], string> = {
  'http-methods': 'HTTP 메서드',
  cors: 'CORS',
  'open-redirect': '오픈 리다이렉트',
  'reflected-xss': '반사 XSS',
  'sql-injection': 'SQL 인젝션',
  'path-traversal': '경로 traversal',
  'sensitive-paths': '민감 경로',
  'hidden-pages': '숨겨진 페이지',
  'api-docs-graphql': 'API 문서·GraphQL',
  'jwt-analysis': 'JWT',
  'tls-certificate': 'TLS 인증서',
  'waf-fingerprint': 'WAF',
  'port-scan': '포트·서비스',
  'host-header-injection': 'Host header injection',
  'crlf-injection': 'CRLF injection',
  'directory-listing': '디렉터리 리스팅',
  'debug-exposure': '디버그 노출',
  'source-map-exposure': '소스맵 노출',
  'login-admin-surface': '로그인·관리자 surface',
};

function activeTitle(finding: ActiveFinding): string {
  const title = finding.title;
  let match = /^Open TCP port (\d+) \((.+)\)$/i.exec(title);
  if (match) return `TCP 포트 ${match[1] ?? ''} (${match[2] ?? ''}) 열림`;
  match = /^Open redirect via the "(.*)" parameter$/i.exec(title);
  if (match) return `오픈 리다이렉트: "${match[1] ?? ''}" 파라미터`;
  match = /^Reflected XSS in (.+) parameter "(.*)"$/i.exec(title);
  if (match) return `반사 XSS: "${match[2] ?? ''}" 파라미터 (${match[1] ?? ''})`;
  match = /^(Boolean-based|Error-based|Time-based) SQL injection in parameter "(.*)"(?: \((.+)\))?$/i.exec(title);
  if (match) return `${match[1] ?? ''} SQL 인젝션: "${match[2] ?? ''}" 파라미터${match[3] ? ` (${match[3]})` : ''}`;
  match = /^Path traversal .+ via the "(.*)" parameter/i.exec(title);
  if (match) return `경로 traversal: "${match[1] ?? ''}" 파라미터`;
  match = /^Hidden (.+): (.+)$/i.exec(title);
  if (match) return `숨겨진 경로 접근 가능: ${match[2] ?? ''}`;
  match = /^Exposed (.+)$/i.exec(title);
  if (match) return `노출된 ${match[1] ?? ''}`;
  const exact: Record<string, string> = {
    'GraphQL introspection enabled': 'GraphQL introspection 활성화',
    'Password authentication form discovered': '비밀번호 인증 폼 발견',
    'Administrative or login surface discovered': '관리자·로그인 화면 발견',
    'Unsigned JWT (alg: none)': '서명 없는 JWT (alg: none)',
    'JWT missing expiration': 'JWT 만료 시간 누락',
  };
  return exact[title] ?? title;
}

function activeDescription(finding: ActiveFinding, title: string): string {
  switch (finding.probe) {
    case 'port-scan': return '대상 호스트에서 TCP 연결이 성공했습니다. 서비스 배너·TLS·HTTP 응답을 기준으로 서비스와 위험도를 판정했습니다.';
    case 'open-redirect': return '외부 도메인으로 이동하는 파라미터가 확인되었습니다. 리다이렉트 대상 검증이 필요합니다.';
    case 'reflected-xss': return '입력값이 출력 인코딩 없이 반사되어 브라우저에서 스크립트로 해석될 수 있습니다.';
    case 'sql-injection': return 'SQL 메타문자·Boolean 차분·시간 지연 응답으로 SQL 인젝션 가능성을 검증했습니다.';
    case 'path-traversal': return '파일 경로 파라미터가 상위 디렉터리로 이동해 시스템 파일을 노출했습니다.';
    case 'sensitive-paths': return '공개되어서는 안 되는 파일·설정·백업·진단 경로가 접근 가능합니다.';
    case 'hidden-pages': return '숨겨진 관리자·백업·설정·API 문서 경로가 응답했습니다. 인증·노출 정책을 확인하세요.';
    case 'api-docs-graphql': return 'API 문서 또는 GraphQL introspection이 외부에 노출되어 있습니다.';
    case 'jwt-analysis': return '쿠키·HTML·JavaScript에서 발견한 JWT의 헤더와 클레임을 분석했습니다. 토큰 값은 마스킹됩니다.';
    case 'tls-certificate': return '대상 HTTPS 엔드포인트의 TLS 프로토콜·암호 스위트·인증서 유효성을 확인했습니다.';
    case 'waf-fingerprint': return '응답 헤더·쿠키·차단 페이지 시그니처로 WAF 벤더를 추정했습니다.';
    case 'host-header-injection': return 'Host 계열 헤더가 응답이나 리다이렉트에 반영되는지 확인했습니다.';
    case 'crlf-injection': return 'CR/LF 문자가 응답 헤더에 주입되는지 확인했습니다.';
    case 'directory-listing': return '디렉터리 인덱스가 노출되어 파일 목록을 확인할 수 있습니다.';
    case 'debug-exposure': return '디버그 페이지·스택트레이스·프레임워크 오류가 외부에 노출되어 있습니다.';
    case 'source-map-exposure': return 'JavaScript 소스맵이 공개되어 원본 소스 구조가 노출됩니다.';
    case 'login-admin-surface': return '로그인·관리자 화면이 외부에서 접근 가능합니다. 인증·접근 제어를 확인하세요.';
    case 'cors': return 'CORS 정책이 임의 출처·null origin·credentials를 허용하는지 확인했습니다.';
    case 'http-methods': return '허용된 HTTP 메서드와 TRACE 응답을 확인했습니다.';
    default: return `${title} 항목이 ${SEVERITY_KO[finding.severity]} 등급으로 확인되었습니다.`;
  }
}

function activeRemediation(finding: ActiveFinding): string {
  switch (finding.probe) {
    case 'port-scan': return '업무에 필요하지 않은 포트를 닫고, 필요한 서비스는 인증·방화벽·사설 네트워크로 제한하세요.';
    case 'open-redirect': return '리다이렉트 대상을 허용 목록으로 검증하고 외부 URL을 그대로 사용하지 마세요.';
    case 'reflected-xss': return 'HTML·속성·JavaScript 컨텍스트에 맞는 출력 인코딩을 적용하고 CSP를 함께 사용하세요.';
    case 'sql-injection': return '파라미터 바인딩(prepared statement)을 사용하고 입력 검증과 최소 권한 DB 계정을 적용하세요.';
    case 'path-traversal': return '파일 경로를 정규화하고 허용된 디렉터리 밖의 접근을 차단하세요.';
    case 'sensitive-paths': return '민감 파일·백업·설정을 문서 루트 밖으로 이동하고 접근을 차단하세요.';
    case 'hidden-pages': return '숨겨진 경로를 인증·네트워크 정책으로 보호하고 불필요한 경로는 제거하세요.';
    case 'api-docs-graphql': return 'API 문서와 introspection을 인증 뒤로 이동하거나 운영 환경에서 비활성화하세요.';
    case 'jwt-analysis': return '서명 알고리즘을 고정하고 만료·권한 클레임을 검증하며 토큰을 안전하게 저장하세요.';
    case 'tls-certificate': return '인증서를 갱신하고 TLS 1.2 이상·강한 암호 스위트·올바른 호스트명을 사용하세요.';
    case 'waf-fingerprint': return 'WAF 정책과 차단 규칙을 점검하고 우회 가능한 경로를 검토하세요.';
    case 'host-header-injection': return 'Host·X-Forwarded-Host 값을 허용 목록으로 검증하고 절대 URL 생성에 사용하지 마세요.';
    case 'crlf-injection': return '헤더 값에서 CR/LF를 제거하고 프레임워크의 안전한 헤더 API를 사용하세요.';
    case 'directory-listing': return '디렉터리 인덱싱을 끄고 파일 접근 권한을 최소화하세요.';
    case 'debug-exposure': return '운영 환경에서 디버그·스택트레이스·진단 엔드포인트를 비활성화하세요.';
    case 'source-map-exposure': return '운영 빌드에서 소스맵 공개를 제거하거나 접근을 제한하세요.';
    case 'login-admin-surface': return '관리자·로그인 경로를 네트워크·인증 정책으로 제한하고 MFA를 적용하세요.';
    case 'cors': return '신뢰할 출처만 허용하고 credentials와 wildcard 조합을 제거하세요.';
    case 'http-methods': return '필요한 메서드만 허용하고 TRACE·불필요한 상태 변경 메서드를 비활성화하세요.';
    default: return '해당 프로브의 권장 보안 설정을 적용하고 재스캔으로 확인하세요.';
  }
}

export function localizeActiveFinding(finding: ActiveFinding): LocalizedFinding {
  const title = activeTitle(finding);
  return {
    title,
    description: activeDescription(finding, title),
    remediation: activeRemediation(finding),
    category: ACTIVE_PROBE_KO[finding.probe] ?? finding.probe,
  };
}

export function severityLabel(severity: Severity): string {
  return SEVERITY_KO[severity];
}
