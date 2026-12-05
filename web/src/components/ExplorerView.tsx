import * as React from 'react';
import { useEffect, useState } from 'react';
import type { ScanResult, Severity } from '../../../src/types/index.js';
import type { ScanDetailResponse } from '../../../src/types/ui.js';
import { gradeFindings } from '../../../src/reporter/grade.js';
import { localizeFinding } from '../../../src/reporter/finding-i18n.js';
import { fetchScanDetail, getReportDownloadUrl } from '../api/client.js';

export type ExplorerTab = 'Pages' | 'Findings' | 'Scripts' | 'Raw Data' | 'Broken Links' | 'Endpoints' | 'Content' | 'Technologies';

interface ExplorerViewProps {
  scanId: string | null;
  initialDetail?: ScanDetailResponse;
  initialTab?: ExplorerTab;
}

const tabs: ExplorerTab[] = ['Pages', 'Findings', 'Scripts', 'Raw Data', 'Broken Links', 'Endpoints', 'Content', 'Technologies'];
const tabLabels: Record<ExplorerTab, string> = {
  Pages: '페이지',
  Findings: '보안·품질 이슈',
  Scripts: 'JS 스크립트',
  'Raw Data': '원본 응답',
  'Broken Links': '깨진 링크',
  Endpoints: 'JS 엔드포인트',
  Content: '추출 본문',
  Technologies: '기술 스택',
};
const severities: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];

function formatDuration(value: number): string {
  return value >= 1000 ? `${(value / 1000).toFixed(2)}초` : `${value}ms`;
}

function PageTable({ result }: { result: ScanResult }) {
  const [query, setQuery] = useState('');
  const pages = result.pages.filter((page) => page.url.toLowerCase().includes(query.toLowerCase()));
  return (
    <div className="view-stack compact-stack">
      <div className="toolbar"><div><h3>수집 페이지 및 리다이렉트</h3><p className="muted">전체 {result.pages.length}개 중 {pages.length}개 표시</p></div><input aria-label="페이지 URL 검색" className="table-filter" placeholder="URL 필터…" value={query} onChange={(event) => setQuery(event.currentTarget.value)} /></div>
      <div className="table-scroll"><table><thead><tr><th>페이지 URL</th><th>상태</th><th>응답시간</th><th>리다이렉트</th><th>오류</th></tr></thead>
        <tbody>{pages.map((page) => <tr key={page.normalizedUrl}><td className="url-cell">{page.url}</td><td><span className={`http-code ${page.statusCode >= 400 ? 'http-error' : ''}`}>{page.statusCode || '—'}</span></td><td>{formatDuration(page.durationMs)}</td><td>{page.redirectChain.length ? <span className="count-badge">{page.redirectChain.length}회</span> : <span className="muted">—</span>}</td><td><span className="mono muted">{page.errorCode ?? page.error ?? '—'}</span></td></tr>)}</tbody>
      </table></div>
    </div>
  );
}

function FindingsPanel({ result }: { result: ScanResult }) {
  const [severity, setSeverity] = useState('all');
  const [category, setCategory] = useState('all');
  const categories = [...new Set(result.findings.map((item) => item.category))].sort();
  const findings = result.findings.filter((item) =>
    (severity === 'all' || item.severity === severity) && (category === 'all' || item.category === category),
  );
  return (
    <div className="view-stack compact-stack">
      <div className="toolbar"><div><h3>보안 및 품질 점검 이슈</h3><p className="muted">필터 일치 항목 {findings.length}건</p></div>
        <div className="filter-row"><label>심각도<select aria-label="심각도 필터" value={severity} onChange={(event) => setSeverity(event.currentTarget.value)}><option value="all">전체 심각도</option>{severities.map((item) => <option key={item} value={item}>{item}</option>)}</select></label>
          <label>분류<select aria-label="분류 필터" value={category} onChange={(event) => setCategory(event.currentTarget.value)}><option value="all">전체 분류</option>{categories.map((item) => <option key={item} value={item}>{item}</option>)}</select></label></div>
      </div>
      {findings.length ? <div className="finding-list">{findings.map((finding) => {
        const localized = localizeFinding(finding);
        return <article className="finding-card" key={finding.id}>
          <div className="finding-top"><span className={`severity-badge severity-${finding.severity}`}>{finding.severity}</span><span className="category-label">{localized.category}</span></div>
          <h4>{localized.title}</h4><p>{localized.description}</p><a className="target-link" href={finding.url} target="_blank" rel="noreferrer">{finding.url}</a>
          {finding.evidence && <pre className="evidence-box">{finding.evidence}</pre>}
        </article>;
      })}</div> : <p className="empty-state">조건에 해당하는 점검 이슈가 없습니다.</p>}
    </div>
  );
}

function formatBytes(value: number | undefined): string {
  if (value === undefined) return '—';
  if (value < 1024) return `${value} B`;
  if (value < 1024 * 1024) return `${(value / 1024).toFixed(1)} KB`;
  return `${(value / (1024 * 1024)).toFixed(2)} MB`;
}

function ScriptsPanel({ result }: { result: ScanResult }) {
  const scripts = result.pages.flatMap((page) => page.jsResults);
  return (
    <div className="view-stack compact-stack">
      <div className="toolbar">
        <div><h3>JavaScript 스크립트 데이터</h3><p className="muted">인라인·외부 스크립트 {scripts.length}개 · 엔드포인트·시크릿 후보·위험 sink 포함</p></div>
      </div>
      {scripts.length === 0 ? <p className="empty-state">수집된 JavaScript 데이터가 없습니다.</p> : (
        <div className="script-list">
          {scripts.map((script, index) => (
            <article className="script-card" key={`${script.sourceUrl}-${index}`}>
              <div className="script-head">
                <div>
                  <span className="category-label">{script.inline ? '인라인 스크립트' : '외부 스크립트'}</span>
                  <h4>{script.sourceUrl}</h4>
                </div>
                <div className="script-stats">
                  <span>{formatBytes(script.sizeBytes)}</span>
                  <span>엔드포인트 {script.endpoints.length}</span>
                  <span>시크릿 후보 {script.secretCandidates.length}</span>
                  <span>위험 sink {script.dangerousSinks?.reduce((total, sink) => total + sink.occurrences, 0) ?? 0}</span>
                </div>
              </div>
              {script.contentHash && <p className="muted mono">SHA-256 {script.contentHash}</p>}
              <details className="evidence-details">
                <summary>스크립트 원문·분석 데이터 보기</summary>
                {script.preview && <pre className="evidence-box">{script.sourceCode ?? script.preview}{!script.sourceCode && script.previewTruncated ? '\n… (preview truncated)' : ''}</pre>}
                {script.endpoints.length > 0 && (
                  <div className="script-section">
                    <h5>추출 엔드포인트</h5>
                    <ul className="compact-list">{script.endpoints.slice(0, 100).map((endpoint, endpointIndex) => <li key={`${endpoint.endpoint}-${endpointIndex}`}><code>{endpoint.endpoint}</code> <span className="muted">{endpoint.kind}</span></li>)}</ul>
                  </div>
                )}
                {script.secretCandidates.length > 0 && (
                  <div className="script-section">
                    <h5>시크릿 후보 (마스킹)</h5>
                    <ul className="compact-list">{script.secretCandidates.map((secret, secretIndex) => <li key={`${secret.type}-${secretIndex}`}><code>{secret.redactedMatch}</code> <span className="muted">{secret.type} · entropy {secret.entropy.toFixed(2)}</span></li>)}</ul>
                  </div>
                )}
                {script.dangerousSinks && script.dangerousSinks.length > 0 && (
                  <div className="script-section">
                    <h5>위험 sink</h5>
                    <ul className="compact-list">{script.dangerousSinks.map((sink, sinkIndex) => <li key={`${sink.type}-${sinkIndex}`}><code>{sink.type}</code> <span className="muted">{sink.occurrences}회</span></li>)}</ul>
                  </div>
                )}
              </details>
            </article>
          ))}
        </div>
      )}
    </div>
  );
}

function RawDataPanel({ result }: { result: ScanResult }) {
  const pages = result.pages.filter((page) => page.bodyPreview !== undefined || page.responseHeaders !== undefined || page.redirectChain.length > 0);
  const [selectedUrl, setSelectedUrl] = useState('');
  const page = pages.find((entry) => entry.url === selectedUrl) ?? pages[0];
  return (
    <div className="view-stack compact-stack">
      <div className="toolbar">
        <div><h3>원본 응답 데이터</h3><p className="muted">저장된 응답 헤더와 본문 미리보기 {pages.length}개</p></div>
        <label className="content-select">페이지 선택
          <select aria-label="원본 응답 페이지 선택" value={page?.url ?? ''} onChange={(event) => setSelectedUrl(event.currentTarget.value)}>
            {pages.map((entry) => <option key={entry.url} value={entry.url}>{entry.url}</option>)}
          </select>
        </label>
      </div>
      {!page ? <p className="empty-state">저장된 원본 응답 데이터가 없습니다.</p> : (
        <div className="raw-data">
          <div className="raw-meta">
            <span className="http-code">{page.statusCode || '—'}</span>
            <code>{page.finalUrl}</code>
            <span className="muted">{formatBytes(page.bodyBytes)}</span>
            {page.bodyHash && <span className="muted mono">SHA-256 {page.bodyHash}</span>}
          </div>
          <h4 className="subsection-title">리다이렉트 체인</h4>
          {page.redirectChain.length > 0 ? (
            <div className="table-scroll"><table><thead><tr><th>단계</th><th>URL</th><th>상태</th><th>Location</th></tr></thead><tbody>
              {page.redirectChain.map((hop, index) => <tr key={`${hop.url}-${index}`}><td>{index + 1}</td><td className="url-cell">{hop.url}</td><td>{hop.statusCode}</td><td className="url-cell">{hop.location}</td></tr>)}
            </tbody></table></div>
          ) : <p className="empty-note">리다이렉트 없음</p>}
          <h4 className="subsection-title">응답 헤더</h4>
          {page.responseHeaders && Object.keys(page.responseHeaders).length > 0 ? (
            <div className="table-scroll"><table><tbody>{Object.entries(page.responseHeaders).map(([name, value]) => <tr key={name}><th>{name}</th><td><code>{value}</code></td></tr>)}</tbody></table></div>
          ) : <p className="empty-note">저장된 응답 헤더가 없습니다.</p>}
          <h4 className="subsection-title">본문 {page.rawBody !== undefined ? '(전체)' : '미리보기'} {page.bodyPreviewTruncated && page.rawBody === undefined && <span className="muted">(일부)</span>}</h4>
          <pre className="raw-body">{page.rawBody ?? page.bodyPreview ?? '본문이 비어 있습니다.'}</pre>
        </div>
      )}
    </div>
  );
}

function BrokenLinksPanel({ result }: { result: ScanResult }) {
  return (
    <div className="view-stack compact-stack"><div className="toolbar"><div><h3>깨진 링크</h3><p className="muted">접속 불가 링크 {result.brokenLinks.length}건</p></div></div>
      {result.brokenLinks.length ? <div className="table-scroll"><table><thead><tr><th>출발 페이지</th><th>대상 URL</th><th>링크 텍스트</th><th>상태코드</th></tr></thead><tbody>
        {result.brokenLinks.map((link, index) => <tr key={`${link.sourceUrl}-${link.targetUrl}-${index}`}><td className="url-cell">{link.sourceUrl}</td><td className="url-cell">{link.targetUrl}</td><td>{link.text || '—'}</td><td><span className="http-code http-error">{link.statusCode ?? '응답 없음'}</span></td></tr>)}
      </tbody></table></div> : <p className="empty-state">깨진 링크가 발견되지 않았습니다.</p>}
    </div>
  );
}

function EndpointsPanel({ result }: { result: ScanResult }) {
  const secrets = result.pages.flatMap((page) => page.jsResults.flatMap((analysis) => analysis.secretCandidates));
  return (
    <div className="view-stack compact-stack"><div className="toolbar"><div><h3>JavaScript API 엔드포인트 및 마스킹된 시크릿 후보</h3><p className="muted">엔드포인트 {result.endpoints.length}건 · 시크릿 후보 {secrets.length}건</p></div></div>
      <h4 className="subsection-title">API 엔드포인트</h4>
      {result.endpoints.length ? <div className="endpoint-list">{result.endpoints.map((endpoint, index) => <article className="endpoint-card" key={`${endpoint.sourceUrl}-${endpoint.endpoint}-${index}`}><span className="endpoint-type">{endpoint.kind}</span><code>{endpoint.endpoint}</code><span className="muted">출처: {endpoint.sourceUrl}</span></article>)}</div> : <p className="empty-note">탐지된 JavaScript 엔드포인트가 없습니다.</p>}
      <h4 className="subsection-title">마스킹된 시크릿 후보</h4>
      {secrets.length ? <div className="table-scroll"><table><thead><tr><th>유형</th><th>마스킹 값</th><th>Entropy</th><th>출처 파일</th></tr></thead><tbody>{secrets.map((secret, index) => <tr key={`${secret.sourceUrl}-${secret.type}-${index}`}><td>{secret.type}</td><td><code className="redacted-value">{secret.redactedMatch}</code></td><td>{secret.entropy.toFixed(2)}</td><td className="url-cell">{secret.sourceUrl}</td></tr>)}</tbody></table></div> : <p className="empty-note">탐지된 시크릿 후보가 없습니다.</p>}
    </div>
  );
}

function ContentPanel({ result }: { result: ScanResult }) {
  const contentPages = result.pages.filter((page) => page.content);
  const [selectedUrl, setSelectedUrl] = useState('');
  const page = contentPages.find((item) => item.url === selectedUrl) ?? contentPages[0];
  return (
    <div className="view-stack compact-stack"><div className="toolbar"><div><h3>추출된 본문 콘텐츠</h3><p className="muted">본문이 추출된 페이지 {contentPages.length}개</p></div>
      <label className="content-select">페이지 선택<select aria-label="본문 페이지 선택" value={page?.url ?? ''} onChange={(event) => setSelectedUrl(event.currentTarget.value)}>{contentPages.map((item) => <option key={item.url} value={item.url}>{item.content?.title || item.url}</option>)}</select></label>
    </div>
      {page?.content ? <><div className="content-meta"><span>{page.content.wordCount.toLocaleString()}단어</span><span>SHA-256 <code>{page.content.contentHash}</code></span></div><div className="markdown-preview"><div className="preview-label">Markdown 미리보기</div><pre>{page.content.markdown || page.content.text}</pre></div></> : <p className="empty-state">이 스캔에는 추출된 본문이 없습니다.</p>}
    </div>
  );
}

function TechnologiesPanel({ result }: { result: ScanResult }) {
  return (
    <div className="view-stack compact-stack"><div className="toolbar"><div><h3>감지된 기술 스택</h3><p className="muted">총 {result.technologies.length}개 시그니처 탐지</p></div></div>
      {result.technologies.length ? <div className="technology-grid">{result.technologies.map((technology, index) => <article className="technology-card" key={`${technology.name}-${technology.category}-${index}`}><span className="technology-icon">{technology.name.slice(0, 1).toUpperCase()}</span><div><h4>{technology.name}</h4><span className="category-label">{technology.category}</span><p>{technology.evidence}</p></div></article>)}</div> : <p className="empty-state">감지된 기술 스택이 없습니다.</p>}
    </div>
  );
}

export function ExplorerView({ scanId, initialDetail, initialTab = 'Pages' }: ExplorerViewProps) {
  const [detail, setDetail] = useState<ScanDetailResponse | null>(initialDetail ?? null);
  const [selectedTab, setSelectedTab] = useState<ExplorerTab>(initialTab);
  const [loading, setLoading] = useState(Boolean(scanId && !initialDetail));
  const [error, setError] = useState('');

  useEffect(() => {
    if (initialDetail) {
      setDetail(initialDetail);
      setLoading(false);
      setError('');
      return;
    }
    if (!scanId) {
      setDetail(null);
      setLoading(false);
      return;
    }

    let mounted = true;
    setLoading(true);
    setError('');
    fetchScanDetail(scanId)
      .then((response) => {
        if (mounted) setDetail(response);
      })
      .catch((reason: unknown) => {
        if (mounted) setError(reason instanceof Error ? reason.message : '스캔 상세 결과를 불러오지 못했습니다.');
      })
      .finally(() => {
        if (mounted) setLoading(false);
      });
    return () => {
      mounted = false;
    };
  }, [scanId, initialDetail]);

  const result = detail?.result;
  const summary = result?.summary;
  const securityGrade = result ? gradeFindings(result.findings) : '—';
  let content = null;
  if (result) {
    switch (selectedTab) {
      case 'Pages': content = <PageTable result={result} />; break;
      case 'Findings': content = <FindingsPanel result={result} />; break;
      case 'Scripts': content = <ScriptsPanel result={result} />; break;
      case 'Raw Data': content = <RawDataPanel result={result} />; break;
      case 'Broken Links': content = <BrokenLinksPanel result={result} />; break;
      case 'Endpoints': content = <EndpointsPanel result={result} />; break;
      case 'Content': content = <ContentPanel result={result} />; break;
      case 'Technologies': content = <TechnologiesPanel result={result} />; break;
    }
  }

  return (
    <section className="view-stack" aria-labelledby="explorer-title">
      <div className="page-heading">
        <div><p className="eyebrow">분석 탐색기</p><h1 id="explorer-title">스캔 결과 탐색기</h1><p className="muted">{result?.session.targetUrl ?? '완료된 스캔의 페이지·보안·콘텐츠 분석 결과를 확인합니다.'}</p></div>
        {result && <div className="download-actions">
          <a className="button button-secondary" href={getReportDownloadUrl(result.session.scanId, 'json')}>JSON <span aria-hidden="true">↓</span></a>
          <a className="button button-secondary" href={getReportDownloadUrl(result.session.scanId, 'md')}>Markdown <span aria-hidden="true">↓</span></a>
          <a className="button button-secondary" href={getReportDownloadUrl(result.session.scanId, 'sarif')}>SARIF <span aria-hidden="true">↓</span></a>
          <a className="button button-secondary" href={getReportDownloadUrl(result.session.scanId, 'csv')}>CSV <span aria-hidden="true">↓</span></a>
          <a className="button button-primary" href={getReportDownloadUrl(result.session.scanId, 'html')}>HTML 리포트 <span aria-hidden="true">↓</span></a>
        </div>}
      </div>
      {error && <div className="alert alert-error" role="alert">{error}</div>}
      {loading ? <div className="panel empty-state">스캔 리포트를 불러오는 중…</div> : !result ? <div className="panel empty-state"><span className="empty-icon">⌕</span><strong>{scanId ? '스캔 결과를 불러올 수 없습니다' : '탐색할 스캔을 선택하세요'}</strong><span>{scanId ? '스캔이 아직 실행 중이거나 찾을 수 없습니다.' : '스캔 기록에서 완료된 항목을 열어 결과를 확인하세요.'}</span></div> : <>
        <div className="kpi-grid">
          <article className="kpi-card"><span className="kpi-icon kpi-blue">▤</span><span className="kpi-label">총 페이지</span><strong>{summary?.totalPages ?? result.pages.length}</strong><small>수집 완료</small></article>
          <article className="kpi-card"><span className="kpi-icon kpi-green">✓</span><span className="kpi-label">정상 / 오류</span><strong>{summary?.okPages ?? 0}<span className="kpi-divider">/</span><em>{summary?.errorPages ?? 0}</em></strong><small>HTTP 응답</small></article>
          <article className="kpi-card"><span className="kpi-icon kpi-orange">⚑</span><span className="kpi-label">보안·품질 이슈</span><strong>{result.findings.length}</strong><small>{severities.map((severity) => `${severity.slice(0, 1)} ${summary?.findingsBySeverity[severity] ?? 0}`).join(' · ')}</small></article>
          <article className="kpi-card"><span className="kpi-icon kpi-green">◎</span><span className="kpi-label">보안 등급</span><strong>{securityGrade}</strong><small>심각도 가중 점수</small></article>
          <article className="kpi-card"><span className="kpi-icon kpi-red">↗</span><span className="kpi-label">깨진 링크</span><strong>{summary?.brokenLinksCount ?? result.brokenLinks.length}</strong><small>접속 불가 대상</small></article>
          <article className="kpi-card"><span className="kpi-icon kpi-purple">⌘</span><span className="kpi-label">JS 엔드포인트</span><strong>{summary?.uniqueEndpointsCount ?? result.endpoints.length}</strong><small>고유 API 경로</small></article>
          <article className="kpi-card"><span className="kpi-icon kpi-teal">◷</span><span className="kpi-label">평균 응답시간</span><strong>{formatDuration(summary?.avgDurationMs ?? 0)}</strong><small>페이지당 평균</small></article>
        </div>
        <div className="panel explorer-panel">
          <div className="explorer-title-row"><div><p className="eyebrow">상세 분석</p><h2>항목별 분석 결과</h2></div><span className={`status-pill status-${result.session.status}`}><span className="status-dot" />{result.session.status}</span></div>
          <div className="tab-list" role="tablist" aria-label="스캔 분석 보기">{tabs.map((tab) => <button key={tab} type="button" role="tab" aria-selected={selectedTab === tab} className={`tab-button ${selectedTab === tab ? 'tab-active' : ''}`} onClick={() => setSelectedTab(tab)}>{tabLabels[tab]}{tab === 'Findings' && result.findings.length > 0 && <span className="tab-count">{result.findings.length}</span>}</button>)}</div>
          <div className="tab-content" role="tabpanel">{content}</div>
        </div>
      </>}
    </section>
  );
}
