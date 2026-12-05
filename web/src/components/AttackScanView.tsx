import * as React from 'react';
import { useEffect, useState } from 'react';
import type { FormEvent } from 'react';
import type { ActiveScanResult } from '../../../src/active/types.js';
import type { AttackJobInfo, AttackProgressEvent, AttackStartRequest } from '../../../src/types/ui.js';
import {
  cancelAttack,
  fetchAttackDetail,
  fetchAttacks,
  getAttackReportDownloadUrl,
  openAttackEvents,
  startAttack,
} from '../api/client.js';

const initialForm = {
  targetUrl: '',
  allowPrivateHosts: false,
  intensity: 'normal' as 'light' | 'normal' | 'aggressive',
  maxRequests: 300,
  rateLimitMs: 150,
  concurrency: 4,
  timeoutMs: 10000,
  destructive: false,
};

const intensityHelp: Record<(typeof initialForm)['intensity'], string> = {
  light: 'OPTIONS · CORS · 오픈 리다이렉트 · 반사 XSS · API 문서 · WAF · TLS',
  normal: 'Light + SQLi · 경로 traversal · 민감 경로 · JWT · 디렉터리 리스팅 · 디버그 · 소스맵',
  aggressive: 'Normal + TRACE · 시간 기반 SQLi · 전체 경로 목록 · Host header · CRLF',
};

const intensityBudgets: Record<(typeof initialForm)['intensity'], number> = {
  light: 80,
  normal: 300,
  aggressive: 800,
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

function launchRequest(form: typeof initialForm): AttackStartRequest {
  return {
    targetUrl: form.targetUrl.trim(),
    allowPrivateHosts: form.allowPrivateHosts,
    intensity: form.intensity,
    maxRequests: form.maxRequests,
    rateLimitMs: form.rateLimitMs,
    concurrency: form.concurrency,
    timeoutMs: form.timeoutMs,
    destructive: form.destructive,
  };
}

function SeveritySummary({ result }: { result: ActiveScanResult }) {
  const items: Array<['critical' | 'high' | 'medium' | 'low' | 'info', string]> = [
    ['critical', 'Critical'],
    ['high', 'High'],
    ['medium', 'Medium'],
    ['low', 'Low'],
    ['info', 'Info'],
  ];
  return (
    <div className="kpi-grid">
      <article className="kpi-card">
        <span className="kpi-label">총 발견</span>
        <strong>{result.summary.total}</strong>
        <small>{result.requestsUsed} requests · {(result.summary.durationMs / 1000).toFixed(1)}s</small>
      </article>
      {items.map(([key, label]) => (
        <article className="kpi-card" key={key}>
          <span className="kpi-label">{label}</span>
          <strong>{result.summary[key]}</strong>
          <small>{key === 'critical' || key === 'high' ? '즉시 확인' : '검토 항목'}</small>
        </article>
      ))}
    </div>
  );
}

function FindingList({ result }: { result: ActiveScanResult }) {
  const [severity, setSeverity] = useState('all');
  const [probe, setProbe] = useState('all');
  const probes = [...new Set(result.findings.map((finding) => finding.probe))].sort();
  const findings = result.findings.filter((finding) =>
    (severity === 'all' || finding.severity === severity) && (probe === 'all' || finding.probe === probe),
  );
  return (
    <section className="panel" aria-label="공격 스캔 결과">
      <div className="toolbar">
        <div>
          <p className="eyebrow">검증된 공격 결과</p>
          <h2>Active findings</h2>
          <p className="muted">{findings.length}건 표시 · 총 {result.findings.length}건</p>
        </div>
        <div className="filter-row">
          <label>심각도
            <select aria-label="심각도 필터" value={severity} onChange={(event) => setSeverity(event.currentTarget.value)}>
              <option value="all">전체 심각도</option>
              {['critical', 'high', 'medium', 'low', 'info'].map((item) => <option key={item} value={item}>{item}</option>)}
            </select>
          </label>
          <label>프로브
            <select aria-label="프로브 필터" value={probe} onChange={(event) => setProbe(event.currentTarget.value)}>
              <option value="all">전체 프로브</option>
              {probes.map((item) => <option key={item} value={item}>{item}</option>)}
            </select>
          </label>
        </div>
      </div>
      {findings.length === 0 && <p className="empty-state">조건에 해당하는 결과가 없습니다.</p>}
      <div className="finding-list">
        {findings.map((finding) => (
          <article className="finding-card" key={finding.id}>
            <div className="finding-top">
              <span className={`severity-badge severity-${finding.severity}`}>{finding.severity}</span>
              <span className="category-label">{finding.probe}</span>
              <span className="category-label">{finding.confidence} confidence</span>
            </div>
            <h4>{finding.title}</h4>
            <p>{finding.description}</p>
            <a className="target-link" href={finding.url} target="_blank" rel="noreferrer">{finding.url}</a>
            {(finding.cwe || finding.owasp) && (
              <p className="muted">
                {finding.cwe && <span>CWE {finding.cwe}</span>}
                {finding.cwe && finding.owasp && <span> · </span>}
                {finding.owasp && <span>{finding.owasp}</span>}
              </p>
            )}
            <p className="muted">{finding.remediation}</p>
            {finding.requestEvidence && <pre className="evidence-box">{finding.requestEvidence}</pre>}
            {finding.responseEvidence && <pre className="evidence-box">{finding.responseEvidence}</pre>}
          </article>
        ))}
      </div>
    </section>
  );
}

function RecentAttacks({
  attacks,
  activeId,
  onOpen,
}: {
  attacks: AttackJobInfo[];
  activeId?: string;
  onOpen: (attack: AttackJobInfo) => void;
}) {
  if (attacks.length === 0) return null;
  return (
    <section className="panel" aria-label="최근 공격 스캔">
      <div className="panel-heading">
        <div>
          <p className="eyebrow">세션 기록</p>
          <h2>최근 공격 스캔</h2>
          <p className="muted">서버가 실행되는 동안 완료된 공격 스캔을 다시 열 수 있습니다.</p>
        </div>
        <span className="muted">{attacks.length}건</span>
      </div>
      <div className="table-scroll">
        <table>
          <thead><tr><th>대상</th><th>강도</th><th>상태</th><th>발견</th><th>요청</th><th>시작</th><th /></tr></thead>
          <tbody>
            {attacks.slice(0, 10).map((attack) => (
              <tr key={attack.attackId} className={attack.attackId === activeId ? 'row-active' : ''}>
                <td className="url-cell">{attack.targetUrl}</td>
                <td>{attack.intensity}</td>
                <td><span className={`status-pill status-${attack.status}`}><span className="status-dot" />{attack.status}</span></td>
                <td>{attack.findingsCount}</td>
                <td>{attack.requestsUsed}/{attack.maxRequests}</td>
                <td className="muted">{new Date(attack.startedAt).toLocaleString()}</td>
                <td><button type="button" className="button button-quiet" onClick={() => onOpen(attack)}>열기</button></td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}

export function AttackScanView({ initialAttackId }: { initialAttackId?: string }) {
  const [form, setForm] = useState(initialForm);
  const [submitting, setSubmitting] = useState(false);
  const [job, setJob] = useState<AttackJobInfo | null>(null);
  const [events, setEvents] = useState<AttackProgressEvent[]>([]);
  const [result, setResult] = useState<ActiveScanResult | null>(null);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [streamError, setStreamError] = useState('');
  const [recent, setRecent] = useState<AttackJobInfo[]>([]);

  async function refreshRecent() {
    try {
      const response = await fetchAttacks();
      setRecent(response.attacks);
    } catch {
      // The session list is non-critical; keep the current view usable.
    }
  }

  useEffect(() => {
    void refreshRecent();
    if (initialAttackId) void loadAttack(initialAttackId);
    // The initial attack deep-link is resolved once for this view instance.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const isActive = Boolean(job?.active);
  const latest = events.at(-1);
  const requestsUsed = latest?.requestsUsed ?? job?.requestsUsed ?? 0;
  const findingsCount = latest?.findingsCount ?? job?.findingsCount ?? 0;
  const maxRequests = job?.maxRequests ?? form.maxRequests;
  const progress = maxRequests > 0 ? Math.min(100, Math.round((requestsUsed / maxRequests) * 100)) : 0;

  function update<K extends keyof typeof initialForm>(key: K, value: (typeof initialForm)[K]) {
    setForm((current) => ({ ...current, [key]: value }));
  }

  useEffect(() => {
    if (!job?.active) return undefined;
    setStreamError('');
    let disposed = false;
    let terminal = false;
    const close = openAttackEvents(
      job.attackId,
      (event) => {
        if (disposed) return;
        setEvents((current) => [...current.slice(-199), event]);
        if (event.type === 'completed' || event.type === 'failed' || event.type === 'cancelled') {
          terminal = true;
          setJob((current) => current?.attackId === event.attackId
            ? {
                ...current,
                active: false,
                status: event.type === 'completed' ? 'completed' : event.type === 'cancelled' ? 'cancelled' : 'failed',
                requestsUsed: event.requestsUsed,
                findingsCount: event.findingsCount,
                finishedAt: event.timestamp,
              }
            : current);
          void refreshRecent();
          void refreshResult(event.attackId);
        }
      },
      () => {
        if (!disposed && !terminal) setStreamError('실시간 스트림 연결이 끊어졌습니다. 결과 조회로 상태를 확인하세요.');
      },
    );
    return () => {
      disposed = true;
      close();
    };
  }, [job?.active, job?.attackId]);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError('');
    setNotice('');
    setResult(null);
    setEvents([]);
    setStreamError('');
    setSubmitting(true);
    try {
      const started = await startAttack(launchRequest(form));
      setJob(started);
      setNotice(`공격 스캔(${started.attackId})을 시작했습니다.`);
      void refreshRecent();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : '공격 스캔을 시작하지 못했습니다.');
    } finally {
      setSubmitting(false);
    }
  }

  async function stop() {
    if (!job) return;
    setError('');
    setNotice('');
    try {
      await cancelAttack(job.attackId);
      setNotice('중단 요청을 보냈습니다. 현재 요청이 끝나는 대로 취소됩니다.');
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : '스캔을 중단하지 못했습니다.');
    }
  }

  useEffect(() => {
    if (!result) return;
    const target = document.getElementById('attack-results');
    target?.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }, [result]);

  async function refreshResult(attackId: string) {
    try {
      const detail = await fetchAttackDetail(attackId);
      setJob(detail.job);
      if (detail.result) setResult(detail.result);
      if (detail.error) setError(detail.error);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : '공격 스캔 결과를 불러오지 못했습니다.');
    }
  }

  async function loadAttack(attackId: string) {
    setError('');
    setNotice('');
    setStreamError('');
    setEvents([]);
    setResult(null);
    try {
      const detail = await fetchAttackDetail(attackId);
      setJob(detail.job);
      if (detail.result) setResult(detail.result);
      if (detail.error) setError(detail.error);
      setEvents(
        detail.job.active
          ? []
          : [{
              type: detail.job.status === 'completed' ? 'completed' : detail.job.status === 'cancelled' ? 'cancelled' : 'failed',
              attackId: detail.job.attackId,
              timestamp: detail.job.finishedAt ?? new Date().toISOString(),
              requestsUsed: detail.job.requestsUsed,
              findingsCount: detail.job.findingsCount,
              maxRequests: detail.job.maxRequests,
            }],
      );
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : '공격 스캔 결과를 불러오지 못했습니다.');
    }
  }

  async function openRecent(attack: AttackJobInfo) {
    await loadAttack(attack.attackId);
  }

  return (
    <section className="view-stack" aria-labelledby="attack-scan-title">
      <div className="page-heading">
        <div>
          <p className="eyebrow">오펜시브 스캐너</p>
          <h1 id="attack-scan-title">공격 스캔</h1>
          <p className="muted">
            대상 호스트 범위 안에서 실제 프로브를 보내고 응답 증거로 취약점을 검증합니다. 발견 항목은 증거·신뢰도·CWE와 함께 표시됩니다.
          </p>
        </div>
        <span className={`status-pill status-${job?.status ?? 'ready'}`}>
          <span className="status-dot" /> {job?.status ?? '준비됨'}
        </span>
      </div>

      {error && <div className="alert alert-error" role="alert">{error}</div>}
      {streamError && <div className="alert alert-warning" role="status">{streamError}</div>}
      {notice && <div className="alert alert-success" role="status">{notice}</div>}

      <form className="panel scan-form" onSubmit={handleSubmit}>
        <div className="panel-heading">
          <div>
            <p className="eyebrow">Active scan</p>
            <h2>대상 및 프로브 강도</h2>
          </div>
          <span className="step-indicator">01 <span>/</span> 02</span>
        </div>
        <label className="field-label" htmlFor="attack-target-url">대상 URL</label>
        <div className="url-field">
          <span aria-hidden="true">↗</span>
          <input
            id="attack-target-url"
            type="url"
            placeholder="https://target.example"
            required
            value={form.targetUrl}
            onChange={(event) => update('targetUrl', event.currentTarget.value)}
          />
        </div>

        <div className="field-grid">
          <label className="field-label">강도
            <select
              value={form.intensity}
              onChange={(event) => {
                const intensity = event.currentTarget.value as typeof form.intensity;
                update('intensity', intensity);
                update('maxRequests', intensityBudgets[intensity]);
              }}
            >
              <option value="light">Light</option>
              <option value="normal">Normal</option>
              <option value="aggressive">Aggressive</option>
            </select>
          </label>
          <label className="field-label">최대 요청 수
            <input type="number" min="1" max="5000" value={form.maxRequests} onChange={(event) => update('maxRequests', Number(event.currentTarget.value))} />
          </label>
          <label className="field-label">요청 간격 (ms)
            <input type="number" min="0" value={form.rateLimitMs} onChange={(event) => update('rateLimitMs', Number(event.currentTarget.value))} />
          </label>
          <label className="field-label">동시 요청 수
            <input type="number" min="1" max="16" value={form.concurrency} onChange={(event) => update('concurrency', Number(event.currentTarget.value))} />
          </label>
          <label className="field-label">타임아웃 (ms)
            <input type="number" min="100" value={form.timeoutMs} onChange={(event) => update('timeoutMs', Number(event.currentTarget.value))} />
          </label>
        </div>
        <p className="muted field-help">{intensityHelp[form.intensity]}</p>

        <div className="option-section">
          <div>
            <p className="eyebrow">스코프 · 파괴성</p>
            <h3>프로브 동작 제어</h3>
          </div>
          <div className="toggle-grid">
            <Toggle checked={form.allowPrivateHosts} label="로컬 / 사설 IP 허용" hint="로컬 fixture 테스트용" onChange={(value) => update('allowPrivateHosts', value)} />
            <Toggle checked={form.destructive} label="파괴적 메서드 허용 (PUT/DELETE/PATCH)" hint="상태 변경 요청을 실제로 전송" onChange={(value) => update('destructive', value)} />
          </div>
        </div>

        <div className="form-footer">
          <p className="muted">리다이렉트·DNS 결과까지 대상 스코프로 검사하며, 예산을 초과하면 안전하게 중단합니다.</p>
          <button className="button button-primary" type="submit" disabled={submitting || isActive}>
            {submitting ? '시작 중…' : isActive ? '스캔 진행 중' : '공격 스캔 시작'} <span aria-hidden="true">→</span>
          </button>
        </div>
      </form>

      <RecentAttacks attacks={recent} activeId={job?.attackId} onOpen={(attack) => void openRecent(attack)} />

      {(job || events.length > 0) && (
        <section className="panel live-panel" aria-label="공격 스캔 진행 현황">
          <div className="panel-heading">
            <div>
              <p className="eyebrow">실시간 진행</p>
              <h2>{job?.targetUrl ?? '공격 스캔'}</h2>
              <p className="muted scan-id">Attack ID: {job?.attackId ?? '—'}</p>
            </div>
            <span className={`status-pill status-${job?.status ?? latest?.type ?? 'running'}`}>
              <span className="status-dot" /> {job?.status ?? latest?.type ?? 'running'}
            </span>
          </div>
          <div className="progress-meta">
            <span>{latest?.currentProbe ?? latest?.phase ?? 'discovery'} · {requestsUsed}/{maxRequests} requests</span>
            <span>{findingsCount} findings</span>
          </div>
          <div className="progress-track" role="progressbar" aria-label="공격 스캔 진행률" aria-valuenow={progress} aria-valuemin={0} aria-valuemax={100}>
            <span style={{ width: `${progress}%` }} />
          </div>
          <div className="activity-header"><h3>실시간 이벤트</h3><span>{events.length}건</span></div>
          <div className="event-list">
            {events.length === 0 && <p className="empty-note">첫 번째 프로브 이벤트를 기다리는 중…</p>}
            {[...events].reverse().slice(0, 40).map((item, index) => (
              <div className="event-row" key={`${item.timestamp}-${index}`}>
                <span className={`event-icon event-${item.type}`}>{item.type === 'progress' ? '⌁' : '•'}</span>
                <div className="event-copy">
                  <strong>{item.currentProbe ?? item.message ?? item.type}</strong>
                  <span>{item.phase ?? item.type} · {item.requestsUsed} requests · {item.findingsCount} findings</span>
                </div>
                <time>{new Date(item.timestamp).toLocaleTimeString()}</time>
              </div>
            ))}
          </div>
          <div className="live-footer">
            <span className="muted">{latest?.message ?? `최대 ${maxRequests} requests`}</span>
            <div className="button-row">
              {isActive && <button className="button button-secondary" type="button" onClick={() => void stop()}>중단</button>}
              {result && job && ['json', 'md', 'html'].map((format) => (
                <a className="button button-secondary" key={format} href={getAttackReportDownloadUrl(job.attackId, format as 'json' | 'md' | 'html')}>
                  {format.toUpperCase()} <span aria-hidden="true">↓</span>
                </a>
              ))}
            </div>
          </div>
        </section>
      )}

      {result && <div id="attack-results">
        {job && (
          <div className="download-actions" aria-label="공격 스캔 리포트 내보내기">
            <a className="button button-secondary" href={getAttackReportDownloadUrl(job.attackId, 'json')}>JSON 파일 <span aria-hidden="true">↓</span></a>
            <a className="button button-secondary" href={getAttackReportDownloadUrl(job.attackId, 'md')}>Markdown <span aria-hidden="true">↓</span></a>
            <a className="button button-primary" href={getAttackReportDownloadUrl(job.attackId, 'html')}>HTML 리포트 <span aria-hidden="true">↓</span></a>
          </div>
        )}
        <SeveritySummary result={result} />
        <FindingList result={result} />
      </div>}
    </section>
  );
}
