import * as React from 'react';
import { useEffect, useState } from 'react';
import type { ScanSession } from '../../../src/types/index.js';
import type { AttackJobInfo, ResumeScanRequest, ScanListResponse } from '../../../src/types/ui.js';
import { fetchAttacks, fetchScans } from '../api/client.js';

type HistoryScan = ScanListResponse['scans'][number];

interface HistoryViewProps {
  refreshToken?: number;
  scans?: HistoryScan[];
  onResume?: (scanId: string, request: ResumeScanRequest) => Promise<void>;
  onExplore?: (scanId: string) => void;
  onOpenAttack?: (attackId: string) => void;
}

function formatDate(value: string): string {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
}

function statusOf(scan: HistoryScan): ScanSession['status'] {
  return scan.active ? 'running' : scan.status;
}

function statusLabel(status: ScanSession['status']): string {
  switch (status) {
    case 'running': return '실행 중';
    case 'completed': return '완료';
    case 'paused': return '일시정지';
    case 'failed': return '실패';
    default: return status;
  }
}

export function HistoryView({ refreshToken = 0, scans: providedScans, onResume, onExplore, onOpenAttack }: HistoryViewProps) {
  const [scans, setScans] = useState<HistoryScan[]>(providedScans ?? []);
  const [attacks, setAttacks] = useState<AttackJobInfo[]>([]);
  const [loading, setLoading] = useState(providedScans === undefined);
  const [error, setError] = useState('');
  const [refresh, setRefresh] = useState(0);
  const [resumeLimits, setResumeLimits] = useState<Record<string, number>>({});
  const [resumingId, setResumingId] = useState('');

  useEffect(() => {
    if (providedScans !== undefined) {
      setScans(providedScans);
      setLoading(false);
      return;
    }

    let mounted = true;
    setLoading(true);
    setError('');
    fetchScans()
      .then((response) => {
        if (mounted) setScans(response.scans);
      })
      .catch((reason: unknown) => {
        if (mounted) setError(reason instanceof Error ? reason.message : '스캔 기록을 불러오지 못했습니다.');
      })
      .finally(() => {
        if (mounted) setLoading(false);
      });

    return () => {
      mounted = false;
    };
  }, [providedScans, refreshToken, refresh]);

  useEffect(() => {
    if (providedScans !== undefined) return undefined;
    let mounted = true;
    fetchAttacks()
      .then((response) => {
        if (mounted) setAttacks(response.attacks);
      })
      .catch(() => {
        // Active scan history is session-scoped; a failure must not hide passive history.
      });
    return () => {
      mounted = false;
    };
  }, [providedScans, refreshToken, refresh]);

  async function resume(scanId: string) {
    setError('');
    setResumingId(scanId);
    const request: ResumeScanRequest = { maxPages: resumeLimits[scanId] || undefined };
    try {
      await onResume?.(scanId, request);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : '스캔을 재개하지 못했습니다.');
    } finally {
      setResumingId('');
    }
  }

  return (
    <section className="view-stack" aria-labelledby="history-title">
      <div className="page-heading">
        <div>
          <p className="eyebrow">스캔 이력</p>
          <h1 id="history-title">스캔 기록 및 재개</h1>
          <p className="muted">이전 스캔 결과를 다시 열거나 일시정지된 체크포인트부터 이어서 실행합니다.</p>
        </div>
        <button className="button button-secondary" type="button" onClick={() => setRefresh((current) => current + 1)}>
          <span aria-hidden="true">↻</span> 새로고침
        </button>
      </div>
      {error && <div className="alert alert-error" role="alert">{error}</div>}
      <div className="panel history-panel">
        <div className="table-heading">
          <div><h2>최근 스캔</h2><p className="muted">로컬 DB에 {scans.length}건 저장됨</p></div>
          <span className="table-label">SQLite DB</span>
        </div>
        {loading ? <p className="empty-state">스캔 기록을 불러오는 중…</p> : scans.length === 0 ? (
          <div className="empty-state"><span className="empty-icon">◷</span><strong>아직 스캔 기록이 없습니다</strong><span>새 스캔을 실행하면 이곳에 이력이 저장됩니다.</span></div>
        ) : (
          <div className="table-scroll">
            <table>
              <thead><tr><th>스캔 ID / 대상 URL</th><th>상태</th><th>페이지</th><th>오류</th><th>시작 시각</th><th>작업</th></tr></thead>
              <tbody>
                {scans.map((scan) => {
                  const status = statusOf(scan);
                  return (
                    <tr key={scan.scanId}>
                      <td><strong className="mono">{scan.scanId.slice(0, 12)}</strong><a className="target-link" href={scan.targetUrl} target="_blank" rel="noreferrer">{scan.targetUrl}</a></td>
                      <td><span className={`status-pill status-${status}`}><span className="status-dot" />{statusLabel(status)}</span></td>
                      <td>{scan.pagesCrawled}</td>
                      <td>{scan.errorCount}</td>
                      <td>{formatDate(scan.startedAt)}</td>
                      <td>
                        <div className="history-actions">
                          <button className="button button-small button-secondary" type="button" onClick={() => onExplore?.(scan.scanId)}>분석 결과 보기</button>
                          {status === 'paused' && (
                            <div className="resume-control">
                              <label className="sr-only" htmlFor={`resume-pages-${scan.scanId}`}>{scan.scanId} 추가 최대 페이지 수</label>
                              <input id={`resume-pages-${scan.scanId}`} type="number" min="1" placeholder="최대 페이지" value={resumeLimits[scan.scanId] ?? ''} onChange={(event) => setResumeLimits((current) => ({ ...current, [scan.scanId]: Number(event.currentTarget.value) }))} />
                              <button className="button button-small button-primary" type="button" disabled={resumingId === scan.scanId} onClick={() => void resume(scan.scanId)}>{resumingId === scan.scanId ? '재개 중…' : '이어서 스캔'}</button>
                            </div>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
      <div className="panel history-panel">
        <div className="table-heading">
          <div><h2>공격 스캔 (세션)</h2><p className="muted">현재 서버 세션에서 실행한 액티브 스캔 {attacks.length}건</p></div>
          <span className="table-label">Active engine</span>
        </div>
        {attacks.length === 0 ? (
          <div className="empty-state"><span className="empty-icon">⚔</span><strong>아직 공격 스캔 기록이 없습니다</strong><span>공격 스캔 메뉴에서 첫 스캔을 실행하세요.</span></div>
        ) : (
          <div className="table-scroll">
            <table>
              <thead><tr><th>대상 URL</th><th>강도</th><th>상태</th><th>발견</th><th>요청</th><th>시작 시각</th><th>작업</th></tr></thead>
              <tbody>
                {attacks.map((attack) => (
                  <tr key={attack.attackId}>
                    <td className="url-cell">{attack.targetUrl}</td>
                    <td>{attack.intensity}</td>
                    <td><span className={`status-pill status-${attack.status}`}><span className="status-dot" />{attack.status}</span></td>
                    <td>{attack.findingsCount}</td>
                    <td>{attack.requestsUsed}/{attack.maxRequests}</td>
                    <td>{formatDate(attack.startedAt)}</td>
                    <td><button className="button button-small button-secondary" type="button" onClick={() => onOpenAttack?.(attack.attackId)}>결과 보기</button></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
      <p className="privacy-note"><span className="safe-mark">⌂</span> 모든 스캔 데이터는 이 PC의 로컬 SQLite DB에만 저장됩니다. 공격 스캔 결과는 현재 서버 세션에 보관됩니다.</p>
    </section>
  );
}
