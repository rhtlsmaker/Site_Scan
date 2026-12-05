import * as React from 'react';
import { useState } from 'react';
import type { FormEvent } from 'react';
import type { ActiveJobInfo, ScanProgressEvent, StartScanRequest } from '../../../src/types/ui.js';
import { startScan } from '../api/client.js';

interface NewScanViewProps {
  activeJob?: ActiveJobInfo | null;
  events?: ScanProgressEvent[];
  eventError?: string;
  onStarted?: (job: ActiveJobInfo) => void;
  onStop?: () => Promise<void>;
  onOpenExplorer?: (scanId: string) => void;
}

const initialForm = {
  targetUrl: '',
  allowedHosts: '',
  allowPrivateHosts: false,
  maxDepth: 3,
  maxPages: 100,
  concurrency: 4,
  rateLimitMs: 100,
  timeoutMs: 10000,
  respectRobotsTxt: true,
  useSitemap: true,
  probeStandardPaths: true,
  analyzeJs: true,
  analyzeSecurityHeaders: true,
  analyzeCookies: true,
  analyzeHtml: true,
  analyzeQuality: true,
  fingerprintTechnologies: true,
  extractContent: true,
  includeSubdomains: false,
  captureRawData: true,
  archiveDir: '',
};

function Toggle({
  checked,
  label,
  hint,
  onChange,
}: {
  checked: boolean;
  label: string;
  hint?: string;
  onChange: (checked: boolean) => void;
}) {
  return (
    <label className="toggle-row" title={hint}>
      <span>{label}</span>
      <input type="checkbox" checked={checked} onChange={(event) => onChange(event.currentTarget.checked)} />
    </label>
  );
}

export function NewScanView({
  activeJob = null,
  events = [],
  eventError = '',
  onStarted,
  onStop,
  onOpenExplorer,
}: NewScanViewProps) {
  const [form, setForm] = useState(initialForm);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const isActive = Boolean(activeJob?.active);
  const latestEvent = events.at(-1);
  const maxPages = latestEvent?.maxPages ?? activeJob?.maxPages ?? form.maxPages;
  const pagesCrawled = latestEvent?.pagesCrawled ?? activeJob?.pagesCrawled ?? 0;
  const progress = maxPages > 0 ? Math.min(100, Math.round((pagesCrawled / maxPages) * 100)) : 0;

  function update<K extends keyof typeof initialForm>(key: K, value: (typeof initialForm)[K]) {
    setForm((current) => ({ ...current, [key]: value }));
  }

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError('');
    setNotice('');
    setSubmitting(true);

    const request: StartScanRequest = {
      targetUrl: form.targetUrl.trim(),
      allowPrivateHosts: form.allowPrivateHosts,
      ...(form.allowedHosts.trim()
        ? { allowedHosts: form.allowedHosts.split(',').map((host) => host.trim()).filter(Boolean) }
        : {}),
      limits: {
        maxDepth: form.maxDepth,
        maxPages: form.maxPages,
        concurrency: form.concurrency,
        rateLimitMs: form.rateLimitMs,
        timeoutMs: form.timeoutMs,
      },
      recon: {
        respectRobotsTxt: form.respectRobotsTxt,
        useSitemap: form.useSitemap,
        probeStandardPaths: form.probeStandardPaths,
        analyzeJs: form.analyzeJs,
        analyzeSecurityHeaders: form.analyzeSecurityHeaders,
        analyzeCookies: form.analyzeCookies,
        analyzeHtml: form.analyzeHtml,
        analyzeQuality: form.analyzeQuality,
        fingerprintTechnologies: form.fingerprintTechnologies,
        extractContent: form.extractContent,
        includeSubdomains: form.includeSubdomains,
        captureRawData: form.captureRawData,
      },
      ...(form.archiveDir.trim() ? { archiveDir: form.archiveDir.trim() } : {}),
    };

    try {
      const job = await startScan(request);
      onStarted?.(job);
      setNotice(`스캔(${job.scanId})을 시작했습니다.`);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : '스캔을 시작하지 못했습니다.');
    } finally {
      setSubmitting(false);
    }
  }

  async function stopScan() {
    setError('');
    setNotice('');
    try {
      await onStop?.();
      setNotice('체크포인트 저장을 요청했습니다. 잠시 후 스캔 기록에서 일시정지 상태로 표시됩니다.');
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : '스캔을 일시정지하지 못했습니다.');
    }
  }

  return (
    <section className="view-stack" aria-labelledby="new-scan-title">
      <div className="page-heading">
        <div>
          <p className="eyebrow">사이트 스캐너</p>
          <h1 id="new-scan-title">새 사이트 스캔</h1>
          <p className="muted">페이지 구조 크롤링, 보안 헤더·쿠키·JS 정적 분석, 본문 추출을 로컬에서 안전하게 수행합니다.</p>
        </div>
        <span className="status-pill status-ready"><span className="status-dot" /> 로컬 스캐너</span>
      </div>

      {error && <div className="alert alert-error" role="alert">{error}</div>}
      {eventError && <div className="alert alert-warning" role="status">{eventError}</div>}
      {notice && <div className="alert alert-success" role="status">{notice}</div>}

      <form className="panel scan-form" onSubmit={handleSubmit}>
        <div className="panel-heading">
          <div>
            <p className="eyebrow">기본 설정</p>
            <h2>대상 URL 및 크롤링 제한</h2>
          </div>
          <span className="step-indicator">01 <span>/</span> 02</span>
        </div>
        <label className="field-label" htmlFor="target-url">대상 URL</label>
        <div className="url-field">
          <span aria-hidden="true">↗</span>
          <input
            id="target-url"
            type="url"
            placeholder="https://example.com"
            required
            value={form.targetUrl}
            onChange={(event) => update('targetUrl', event.currentTarget.value)}
          />
        </div>
        <div className="field-grid">
          <label className="field-label">추가 허용 호스트 <span className="optional-label">선택</span>
            <input type="text" placeholder="news.naver.com, blog.naver.com" value={form.allowedHosts} onChange={(event) => update('allowedHosts', event.currentTarget.value)} />
          </label>
          <label className="field-label">최대 탐색 깊이 (Depth)
            <input type="number" min="0" max="20" value={form.maxDepth} onChange={(event) => update('maxDepth', Number(event.currentTarget.value))} />
          </label>
          <label className="field-label">최대 페이지 수
            <input type="number" min="1" max="10000" value={form.maxPages} onChange={(event) => update('maxPages', Number(event.currentTarget.value))} />
          </label>
          <label className="field-label">동시 요청 수
            <input type="number" min="1" max="32" value={form.concurrency} onChange={(event) => update('concurrency', Number(event.currentTarget.value))} />
          </label>
          <label className="field-label">요청 간격 제한 (ms)
            <input type="number" min="0" value={form.rateLimitMs} onChange={(event) => update('rateLimitMs', Number(event.currentTarget.value))} />
          </label>
          <label className="field-label">타임아웃 (ms)
            <input type="number" min="100" value={form.timeoutMs} onChange={(event) => update('timeoutMs', Number(event.currentTarget.value))} />
          </label>
          <label className="field-label">본문 저장 폴더 <span className="optional-label">선택</span>
            <input type="text" placeholder="C:\reports\content" value={form.archiveDir} onChange={(event) => update('archiveDir', event.currentTarget.value)} />
          </label>
        </div>

        <div className="option-section">
          <div>
            <p className="eyebrow">분석 항목</p>
            <h3>수집 및 점검할 항목 선택</h3>
          </div>
          <div className="toggle-grid">
            <Toggle checked={form.allowPrivateHosts} label="로컬 / 사설 IP 허용" onChange={(value) => update('allowPrivateHosts', value)} />
            <Toggle checked={form.respectRobotsTxt} label="robots.txt 규칙 준수" onChange={(value) => update('respectRobotsTxt', value)} />
            <Toggle checked={form.useSitemap} label="sitemap.xml 탐색" onChange={(value) => update('useSitemap', value)} />
            <Toggle checked={form.probeStandardPaths} label="표준 경로 점검 (.well-known 등)" onChange={(value) => update('probeStandardPaths', value)} />
            <Toggle checked={form.analyzeJs} label="JavaScript 정적 분석" onChange={(value) => update('analyzeJs', value)} />
            <Toggle checked={form.analyzeSecurityHeaders} label="보안 헤더 · CORS 분석" onChange={(value) => update('analyzeSecurityHeaders', value)} />
            <Toggle checked={form.analyzeCookies} label="쿠키 보안 속성 분석" onChange={(value) => update('analyzeCookies', value)} />
            <Toggle checked={form.analyzeHtml} label="HTML 보안 감사 (혼합 콘텐츠 · SRI 등)" onChange={(value) => update('analyzeHtml', value)} />
            <Toggle checked={form.analyzeQuality} label="품질 · SEO · 리다이렉트 점검" onChange={(value) => update('analyzeQuality', value)} />
            <Toggle checked={form.fingerprintTechnologies} label="기술 스택 핑거프린트" onChange={(value) => update('fingerprintTechnologies', value)} />
            <Toggle checked={form.extractContent} label="페이지 본문·Markdown 추출" onChange={(value) => update('extractContent', value)} />
            <Toggle checked={form.includeSubdomains} label="서브도메인 포함 크롤링" hint="예: www.naver.com → *.naver.com" onChange={(value) => update('includeSubdomains', value)} />
            <Toggle checked={form.captureRawData} label="원본 본문·스크립트 코드 저장" hint="응답 본문과 스크립트 원문을 SQLite에 저장" onChange={(value) => update('captureRawData', value)} />
          </div>
        </div>
        <div className="form-footer">
          <p className="muted"><span className="safe-mark">✓</span> 스캔은 이 PC에서 직접 실행되며 기본적으로 사설 IP(SSRF) 접근을 차단합니다.</p>
          <button className="button button-primary" type="submit" disabled={submitting || isActive}>
            {submitting ? '시작 중…' : isActive ? '스캔 진행 중' : '스캔 시작'} <span aria-hidden="true">→</span>
          </button>
        </div>
      </form>

      {(activeJob || events.length > 0) && (
        <section className="panel live-panel" aria-label="실시간 스캔 진행 현황">
          <div className="panel-heading">
            <div>
              <p className="eyebrow">실시간 진행</p>
              <h2>{activeJob?.targetUrl ?? '스캔 진행 현황'}</h2>
              <p className="muted scan-id">Scan ID: {activeJob?.scanId ?? events[0]?.scanId ?? '—'}</p>
            </div>
            <span className={`status-pill status-${activeJob?.status ?? latestEvent?.type ?? 'running'}`}>
              <span className="status-dot" /> {activeJob?.status ?? latestEvent?.type ?? 'running'}
            </span>
          </div>
          <div className="progress-meta"><span>{pagesCrawled}개 페이지 수집</span><span>최대 {maxPages}페이지</span></div>
          <div className="progress-track" role="progressbar" aria-label="스캔 진행률" aria-valuenow={progress} aria-valuemin={0} aria-valuemax={100}>
            <span style={{ width: `${progress}%` }} />
          </div>
          <div className="activity-header"><h3>실시간 이벤트</h3><span>{events.length}건</span></div>
          <div className="event-list">
            {events.length === 0 && <p className="empty-note">첫 번째 스캔 이벤트를 기다리는 중…</p>}
            {[...events].reverse().map((item, index) => (
              <div className="event-row" key={`${item.timestamp}-${index}`}>
                <span className={`event-icon event-${item.type}`}>{item.type === 'page' ? '↗' : '•'}</span>
                <div className="event-copy">
                  <strong>{item.type === 'page' ? item.url : item.message ?? item.type}</strong>
                  <span>{item.type === 'page' ? `HTTP ${item.statusCode ?? '—'} · ${item.durationMs ?? 0}ms · 이슈 ${item.findingsCount ?? 0}건` : item.message ?? item.type}</span>
                </div>
                <time>{new Date(item.timestamp).toLocaleTimeString()}</time>
              </div>
            ))}
          </div>
          <div className="live-footer">
            <span className="muted">요청 오류 {latestEvent?.errorCount ?? activeJob?.errorCount ?? 0}건</span>
            <div className="button-row">
              {!isActive && activeJob?.status === 'completed' && (
                <button className="button button-secondary" type="button" onClick={() => onOpenExplorer?.(activeJob.scanId)}>분석 결과 보기</button>
              )}
              {isActive && <button className="button button-secondary" type="button" onClick={() => void stopScan()}>일시정지</button>}
              {isActive && <button className="button button-quiet" type="button" onClick={() => void stopScan()}>중단</button>}
            </div>
          </div>
        </section>
      )}
    </section>
  );
}
