import * as React from 'react';
import { useEffect, useMemo, useRef, useState } from 'react';
import type {
  MonitorCheckRecord,
  MonitorListResponse,
  MonitorLogStatusFilter,
  MonitorLogsResponse,
  MonitorStatusCounts,
  MonitorTarget,
  MonitorTargetSummary,
} from '../../../src/ui/monitor-types.js';
import {
  addMonitor,
  checkAllMonitors,
  checkMonitor,
  deleteMonitor,
  fetchMonitorLogs,
  fetchMonitors,
  getMonitorScreenshotUrl,
  getMonitorSnapshotUrl,
  openMonitorEvents,
  refreshAllMonitorScreenshots,
  refreshMonitorScreenshot,
  toggleMonitor,
  updateAllMonitorIntervals,
} from '../api/client.js';

interface MonitorViewProps {
  initialData?: MonitorListResponse;
  onOpenLive?: (targetId?: string) => void;
}

export interface LiveWallboardViewProps {
  initialData?: MonitorListResponse;
  initialTargetId?: string;
  standalone?: boolean;
}

type StatusFilter = 'all' | 'err' | '5xx' | '4xx' | 'ok';
type SortMode = 'name' | 'status' | 'latency';
type ViewMode = 'list' | 'card';

const emptyCounts = (): MonitorStatusCounts => ({ s2xx: 0, s3xx: 0, s4xx: 0, s5xx: 0, err: 0 });

const emptyData: MonitorListResponse = {
  monitors: [],
  overview: {
    totalSites: 0,
    healthySites: 0,
    degradedSites: 0,
    avgDurationMs: 0,
    overallUptimePercent: 0,
    statusCounts: emptyCounts(),
  },
};

function statusColor(check: MonitorCheckRecord): string {
  if (check.statusCode === 0 || Boolean(check.error)) return '#dc2626';
  if (check.statusCode >= 500) return '#ef4444';
  if (check.statusCode >= 400) return '#f59e0b';
  if (!check.healthy) return '#ef4444';
  if (check.statusCode >= 300) return '#06b6d4';
  return '#22c55e';
}

function isDownCheck(check: MonitorCheckRecord): boolean {
  return !check.healthy || check.statusCode === 0 || check.statusCode >= 500 || Boolean(check.error);
}

function isWarnCheck(check: MonitorCheckRecord): boolean {
  return check.statusCode >= 400 && check.statusCode < 500;
}

function statusBucket(summary: MonitorTargetSummary): Exclude<StatusFilter, 'all'> {
  const code = summary.latestCheck?.statusCode ?? 0;
  if (!summary.latestCheck || code === 0 || Boolean(summary.latestCheck.error)) return 'err';
  if (code >= 500) return '5xx';
  if (code >= 400) return '4xx';
  return 'ok';
}

function badgeClass(summary: MonitorTargetSummary): string {
  const bucket = statusBucket(summary);
  if (bucket === 'ok') return 'wt-code wt-code-ok';
  if (bucket === '4xx') return 'wt-code wt-code-4xx';
  if (bucket === '5xx') return 'wt-code wt-code-5xx';
  return 'wt-code wt-code-err';
}

function timeLabel(value: string): string {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleTimeString();
}

function formatDateTime(value: string): string {
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return value;
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

function toDatetimeLocalValue(date: Date): string {
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`;
}

function fromDatetimeLocalToIso(value: string): string | undefined {
  if (!value.trim()) return undefined;
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) ? undefined : parsed.toISOString();
}

function checkBadgeClass(check: MonitorCheckRecord): string {
  if (check.statusCode === 0 || Boolean(check.error)) return 'wt-code wt-code-err';
  if (check.statusCode >= 500) return 'wt-code wt-code-5xx';
  if (check.statusCode >= 400) return 'wt-code wt-code-4xx';
  return 'wt-code wt-code-ok';
}

function formatStatus(check: MonitorCheckRecord | undefined): string {
  if (!check) return 'WAIT';
  return check.statusCode > 0 ? String(check.statusCode) : 'ERR';
}

function siteState(summary: MonitorTargetSummary): 'UP' | 'DOWN' | 'PAUSED' {
  if (summary.target.paused) return 'PAUSED';
  return summary.latestCheck?.healthy ? 'UP' : 'DOWN';
}

function countStatus(counts: MonitorStatusCounts, status: 's2xx' | 's3xx' | 's4xx' | 's5xx' | 'err'): number {
  return counts[status];
}

function siteStateLabel(state: 'UP' | 'DOWN' | 'PAUSED'): string {
  if (state === 'UP') return '정상';
  if (state === 'DOWN') return '접속 불가';
  return '일시정지';
}

function HistoryStrip({ summary }: { summary: MonitorTargetSummary }) {
  const checks = [...summary.recentChecks].reverse();
  return (
    <div className="monitor-history-strip wt-mini-strip" aria-label={`${summary.target.name} 최근 점검 이력`}>
      {checks.length === 0
        ? <span className="monitor-history-empty">이력 없음</span>
        : checks.slice(-24).map((check) => (
          <span
            key={check.id}
            className="monitor-history-tick"
            style={{ backgroundColor: statusColor(check) }}
            title={`${timeLabel(check.checkedAt)} · ${formatStatus(check)} · ${check.durationMs} ms`}
          />
        ))}
    </div>
  );
}

function MiniSitePreview({ summary }: { summary: MonitorTargetSummary }) {
  const latest = summary.latestCheck;
  const canRender = Boolean(latest && latest.statusCode >= 200 && latest.statusCode < 500 && !latest.error);

  if (!canRender) {
    return (
      <div className="wt-thumb wt-thumb-down" aria-label={`${summary.target.name} preview unavailable`}>
        <strong>{formatStatus(latest)}</strong>
        <span>{latest?.errorCode ?? (latest ? '응답 오류' : '대기 중')}</span>
      </div>
    );
  }

  if (summary.screenshotUpdatedAt) {
    return (
      <div
        className="wt-thumb"
        aria-label={`${summary.target.name} real rendered preview`}
        title={`마지막 화면 캡처: ${formatDateTime(summary.screenshotUpdatedAt)} (60초마다 자동 갱신)`}
      >
        <img
          className="wt-thumb-img"
          src={getMonitorScreenshotUrl(summary.target.id, summary.screenshotUpdatedAt)}
          alt={`${summary.target.name} 실제 화면 미리보기`}
          loading="lazy"
        />
        <span className="wt-thumb-badge wt-thumb-badge-real">실제</span>
      </div>
    );
  }

  if (latest?.frameBlocked) {
    return (
      <div className="wt-thumb wt-thumb-loading" aria-label={`${summary.target.name} capturing preview`}>
        <span>실제 화면</span>
        <small>캡처 중…</small>
      </div>
    );
  }

  return (
    <div className="wt-thumb" aria-label={`${summary.target.name} compact preview`}>
      <iframe
        key={`${summary.target.id}-live`}
        className="wt-thumb-frame"
        title={`${summary.target.name} mini preview`}
        src={summary.target.url}
        loading="lazy"
        tabIndex={-1}
        sandbox="allow-scripts allow-same-origin allow-forms"
      />
      <span className="wt-thumb-badge">LIVE</span>
    </div>
  );
}

/**
 * WhaTap-style per-row latency sparkline area chart (hero element):
 * - Clicking opens the persistent SQLite DB check log modal for this site
 * - Light blue area fill + crisp blue line along the recent check timeline
 * - Peak response time label (e.g. "181ms") + small blue triangle marker above the highest point
 * - Red vertical marker bars wherever a 5xx or network error occurred
 */
function RowLatencyChart({
  summary,
  onOpenLogs,
}: {
  summary: MonitorTargetSummary;
  onOpenLogs: () => void;
}) {
  const checks = useMemo(
    () => [...summary.recentChecks].sort((a, b) => a.checkedAt.localeCompare(b.checkedAt)).slice(-40),
    [summary.recentChecks],
  );
  const width = 620;
  const height = 68;
  const topPad = 20;
  const bottomY = 60;
  const plotH = bottomY - topPad;

  const latestMs = summary.latestCheck ? `${summary.latestCheck.durationMs}ms` : '—';
  const downInWindow = checks.filter((c) => !c.healthy).length;

  if (checks.length === 0) {
    return (
      <button
        type="button"
        className="wt-spark-btn"
        onClick={onOpenLogs}
        title="클릭하여 DB 점검 로그 보기"
      >
        <div className="wt-spark-head">
          <span className="wt-spark-latest">최근 {latestMs}</span>
          <span className="wt-spark-cta">DB 로그 보기 ▸</span>
        </div>
        <svg className="wt-spark-svg" viewBox={`0 0 ${width} ${height}`} role="img" aria-label={`Latency timeline for ${summary.target.name}`}>
          <line x1="2" x2={width - 2} y1={bottomY} y2={bottomY} className="wt-spark-base" />
          <text x={width / 2} y={bottomY - 16} textAnchor="middle" className="wt-spark-empty">수집 대기 중…</text>
        </svg>
      </button>
    );
  }

  const maxMs = Math.max(1, ...checks.map((c) => c.durationMs));
  const coords = checks.map((check, idx) => {
    const x = checks.length === 1 ? width - 28 : 8 + (idx / (checks.length - 1)) * (width - 16);
    const ratio = check.durationMs / maxMs;
    const y = bottomY - Math.max(3, ratio * plotH);
    return { check, x, y };
  });

  let peak = coords[0]!;
  for (const pt of coords) {
    if (pt.check.durationMs >= peak.check.durationMs) peak = pt;
  }

  const linePoints = coords.map((p) => `${p.x.toFixed(1)},${p.y.toFixed(1)}`).join(' ');
  const firstPt = coords[0]!;
  const lastPt = coords[coords.length - 1]!;
  const areaPath =
    coords.length === 1
      ? `M 8 ${bottomY} L 8 ${firstPt.y.toFixed(1)} L ${lastPt.x.toFixed(1)} ${lastPt.y.toFixed(1)} L ${lastPt.x.toFixed(1)} ${bottomY} Z`
      : `M ${firstPt.x.toFixed(1)} ${bottomY} ` +
        coords.map((p) => `L ${p.x.toFixed(1)} ${p.y.toFixed(1)}`).join(' ') +
        ` L ${lastPt.x.toFixed(1)} ${bottomY} Z`;

  const labelX = Math.min(width - 32, Math.max(32, peak.x));
  const triY = Math.max(15, peak.y - 4);
  const slotStep = coords.length > 1 ? (width - 16) / (coords.length - 1) : 28;
  const latestDown = Boolean(summary.latestCheck && isDownCheck(summary.latestCheck));

  return (
    <button
      type="button"
      className={`wt-spark-btn ${latestDown ? 'is-down-now' : downInWindow > 0 ? 'has-errors' : ''}`}
      onClick={onOpenLogs}
      title="그래프를 클릭하면 날짜·시간별 DB 점검 로그와 장애 시각을 확인할 수 있습니다"
    >
      <div className="wt-spark-head">
        <span className="wt-spark-latest">
          최근 <strong>{latestMs}</strong>
          <small> · 평균 {summary.avgDurationMs}ms</small>
          {downInWindow > 0 && <em className="wt-spark-err-pill">접속불가 {downInWindow}</em>}
        </span>
        <span className="wt-spark-cta">DB 로그 보기 ▸</span>
      </div>
      <svg className="wt-spark-svg" viewBox={`0 0 ${width} ${height}`} role="img" aria-label={`Latency sparkline for ${summary.target.name}`}>
        {coords.map((pt) => {
          const bandX = Math.max(2, pt.x - slotStep / 2);
          const bandW = Math.min(width - 2 - bandX, Math.max(6, slotStep));
          if (isDownCheck(pt.check)) {
            return (
              <rect
                key={`band-err-${pt.check.id}`}
                x={bandX}
                y="12"
                width={bandW}
                height={bottomY - 12}
                className="wt-spark-down-band"
              >
                <title>{`[접속 불가] ${formatDateTime(pt.check.checkedAt)} · ${formatStatus(pt.check)} · ${pt.check.durationMs}ms${pt.check.error ? ` (${pt.check.error})` : ''}`}</title>
              </rect>
            );
          }
          if (isWarnCheck(pt.check)) {
            return (
              <rect
                key={`band-warn-${pt.check.id}`}
                x={bandX}
                y="12"
                width={bandW}
                height={bottomY - 12}
                className="wt-spark-warn-band"
              >
                <title>{`[요청 오류] ${formatDateTime(pt.check.checkedAt)} · ${formatStatus(pt.check)} · ${pt.check.durationMs}ms`}</title>
              </rect>
            );
          }
          return null;
        })}
        <line x1="2" x2="2" y1="8" y2={bottomY} className="wt-spark-axis" />
        <line x1="2" x2={width - 2} y1={bottomY} y2={bottomY} className="wt-spark-base" />
        <path d={areaPath} className={latestDown ? 'wt-spark-area is-down' : 'wt-spark-area'} />
        {coords.length > 1 ? (
          <polyline points={linePoints} fill="none" className={latestDown ? 'wt-spark-line is-down' : 'wt-spark-line'} />
        ) : (
          <line x1="8" x2={lastPt.x} y1={lastPt.y} y2={lastPt.y} className={latestDown ? 'wt-spark-line is-down' : 'wt-spark-line'} />
        )}
        {coords.map((pt) => {
          if (isDownCheck(pt.check)) {
            return (
              <g key={`err-${pt.check.id}`}>
                <line x1={pt.x} x2={pt.x} y1="12" y2={bottomY} className="wt-spark-error-bar">
                  <title>{`[접속 불가] ${formatDateTime(pt.check.checkedAt)} · ${formatStatus(pt.check)} · ${pt.check.durationMs}ms${pt.check.error ? ` (${pt.check.error})` : ''}`}</title>
                </line>
                <circle cx={pt.x} cy="14" r="3" className="wt-spark-error-cap" />
              </g>
            );
          }
          if (isWarnCheck(pt.check)) {
            return (
              <line key={`warn-${pt.check.id}`} x1={pt.x} x2={pt.x} y1="16" y2={bottomY} className="wt-spark-warn-bar">
                <title>{`[요청 오류] ${formatDateTime(pt.check.checkedAt)} · ${formatStatus(pt.check)} · ${pt.check.durationMs}ms`}</title>
              </line>
            );
          }
          return (
            <circle key={`pt-${pt.check.id}`} cx={pt.x} cy={pt.y} r="2.4" fill={statusColor(pt.check)}>
              <title>{`${formatDateTime(pt.check.checkedAt)} · ${formatStatus(pt.check)} · ${pt.check.durationMs}ms`}</title>
            </circle>
          );
        })}
        <polygon
          points={`${peak.x.toFixed(1)},${triY.toFixed(1)} ${(peak.x - 3.5).toFixed(1)},${(triY - 4.5).toFixed(1)} ${(peak.x + 3.5).toFixed(1)},${(triY - 4.5).toFixed(1)}`}
          className={isDownCheck(peak.check) ? 'wt-spark-peak-tri is-down' : 'wt-spark-peak-tri'}
        />
        <text x={labelX} y="11" textAnchor="middle" className="wt-spark-peak-text">
          {peak.check.durationMs}ms
        </text>
      </svg>
    </button>
  );
}

function MonitorLogModal({
  summary,
  onClose,
}: {
  summary: MonitorTargetSummary;
  onClose: () => void;
}) {
  const [status, setStatus] = useState<MonitorLogStatusFilter>('all');
  const [fromLocal, setFromLocal] = useState('');
  const [toLocal, setToLocal] = useState('');
  const [rangePreset, setRangePreset] = useState<'all' | '1h' | 'today' | '24h' | '7d' | 'custom'>('all');
  const [limit, setLimit] = useState(200);
  const [result, setResult] = useState<MonitorLogsResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [reloadTick, setReloadTick] = useState(0);

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent): void => {
      if (event.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [onClose]);

  useEffect(() => {
    let active = true;
    setLoading(true);
    setError('');
    const fromIso = fromDatetimeLocalToIso(fromLocal);
    const toIso = fromDatetimeLocalToIso(toLocal);
    void fetchMonitorLogs(summary.target.id, {
      ...(fromIso ? { from: fromIso } : {}),
      ...(toIso ? { to: toIso } : {}),
      status,
      limit,
      offset: 0,
    })
      .then((response) => {
        if (active) setResult(response);
      })
      .catch((reason: unknown) => {
        if (active) setError(reason instanceof Error ? reason.message : '로그를 불러오지 못했습니다.');
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => { active = false; };
  }, [summary.target.id, status, fromLocal, toLocal, limit, reloadTick]);

  function applyPreset(preset: 'all' | '1h' | 'today' | '24h' | '7d'): void {
    setRangePreset(preset);
    setLimit(200);
    if (preset === 'all') {
      setFromLocal('');
      setToLocal('');
      return;
    }
    const now = new Date();
    const start = new Date(now.getTime());
    if (preset === '1h') start.setHours(start.getHours() - 1);
    else if (preset === 'today') start.setHours(0, 0, 0, 0);
    else if (preset === '24h') start.setHours(start.getHours() - 24);
    else if (preset === '7d') start.setDate(start.getDate() - 7);
    setFromLocal(toDatetimeLocalValue(start));
    setToLocal(toDatetimeLocalValue(now));
  }

  function exportCsv(): void {
    if (!result) return;
    const esc = (v: string) => `"${v.replace(/"/g, '""')}"`;
    const header = ['checked_at', 'status_code', 'healthy', 'duration_ms', 'error_code', 'error', 'final_url'];
    const rows = result.logs.map((log) => [
      esc(formatDateTime(log.checkedAt)),
      String(log.statusCode),
      log.healthy ? 'UP' : 'DOWN',
      String(log.durationMs),
      esc(log.errorCode ?? ''),
      esc(log.error ?? ''),
      esc(log.finalUrl),
    ].join(','));
    const csv = `\uFEFF${[header.join(','), ...rows].join('\r\n')}`;
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const href = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = href;
    link.download = `monitor-logs-${summary.target.name.replace(/[^a-zA-Z0-9가-힣_-]+/g, '_')}.csv`;
    link.click();
    URL.revokeObjectURL(href);
  }

  const latestDownLog = result?.logs.find((l) => !l.healthy);

  return (
    <div
      className="wt-log-backdrop"
      role="dialog"
      aria-modal="true"
      aria-labelledby="wt-log-modal-title"
      onClick={onClose}
    >
      <div className="wt-log-modal panel" onClick={(e) => e.stopPropagation()}>
        <div className="wt-log-header">
          <div className="wt-log-title-wrap">
            <p className="eyebrow">SQLite DB 누적 점검 로그</p>
            <h2 id="wt-log-modal-title">{summary.target.name} 점검 로그</h2>
            <a className="wt-site-url" href={summary.target.url} target="_blank" rel="noopener noreferrer">
              {summary.target.url} ↗
            </a>
          </div>
          <div className="wt-log-header-actions">
            <button type="button" className="button button-small button-secondary" onClick={() => setReloadTick((n) => n + 1)}>
              ↻ 새로고침
            </button>
            <button type="button" className="button button-small button-secondary" disabled={!result || result.logs.length === 0} onClick={exportCsv}>
              CSV 저장
            </button>
            <button type="button" className="button button-small button-secondary" onClick={onClose}>
              ✕ 닫기
            </button>
          </div>
        </div>

        <div className="wt-log-filters">
          <div className="wt-log-filter-group">
            <span className="wt-log-filter-label">기간</span>
            <div className="wt-log-pills">
              {([
                ['1h', '최근 1시간'],
                ['today', '오늘'],
                ['24h', '24시간'],
                ['7d', '7일'],
                ['all', '전체'],
              ] as const).map(([key, label]) => (
                <button
                  key={key}
                  type="button"
                  className={`wt-preset-btn ${rangePreset === key ? 'active' : ''}`}
                  onClick={() => applyPreset(key)}
                >
                  {label}
                </button>
              ))}
            </div>
            <div className="wt-log-dates">
              <input
                type="datetime-local"
                aria-label="시작 날짜 및 시간"
                value={fromLocal}
                onChange={(e) => {
                  setRangePreset('custom');
                  setFromLocal(e.currentTarget.value);
                }}
              />
              <span>~</span>
              <input
                type="datetime-local"
                aria-label="종료 날짜 및 시간"
                value={toLocal}
                onChange={(e) => {
                  setRangePreset('custom');
                  setToLocal(e.currentTarget.value);
                }}
              />
              {(fromLocal || toLocal) && (
                <button type="button" className="wt-preset-btn" onClick={() => applyPreset('all')}>초기화</button>
              )}
            </div>
          </div>

          <div className="wt-log-filter-group">
            <span className="wt-log-filter-label">상태</span>
            <div className="wt-log-pills">
              {([
                ['all', '전체'],
                ['down', '접속 불가 (DOWN)'],
                ['ok', '정상 (OK)'],
                ['4xx', '4xx'],
                ['5xx', '5xx'],
                ['err', '네트워크 오류 (ERR)'],
              ] as const).map(([key, label]) => (
                <button
                  key={key}
                  type="button"
                  className={`wt-preset-btn ${status === key ? 'active' : ''} ${key === 'down' ? 'is-danger' : ''}`}
                  onClick={() => {
                    setStatus(key);
                    setLimit(200);
                  }}
                >
                  {label}
                </button>
              ))}
            </div>
          </div>
        </div>

        <div className="wt-log-summary">
          <div>
            <small>조회 로그</small>
            <strong>{result ? `${result.totalCount.toLocaleString()}건` : '—'}</strong>
          </div>
          <div className={result && result.downCount > 0 ? 'is-alert' : ''}>
            <small>접속 불가(장애)</small>
            <strong>{result ? `${result.downCount.toLocaleString()}건` : '—'}</strong>
          </div>
          <div>
            <small>평균 응답시간</small>
            <strong>{result ? `${result.avgDurationMs}ms` : '—'}</strong>
          </div>
          <div className="wt-log-summary-wide">
            <small>최근 장애 시각</small>
            <strong>{latestDownLog ? formatDateTime(latestDownLog.checkedAt) : '조회 범위 내 장애 없음'}</strong>
          </div>
        </div>

        {error && <div className="alert alert-error" role="alert">{error}</div>}

        <div className="wt-log-table-wrap">
          <table className="wt-log-table">
            <thead>
              <tr>
                <th className="wt-log-col-time">날짜 / 시각</th>
                <th className="wt-log-col-code">상태코드</th>
                <th className="wt-log-col-health">판정</th>
                <th className="wt-log-col-ms">응답시간</th>
                <th>상세 / 오류 원인</th>
              </tr>
            </thead>
            <tbody>
              {loading && !result ? (
                <tr><td colSpan={5} className="wt-log-empty">DB에서 로그를 조회하는 중…</td></tr>
              ) : !result || result.logs.length === 0 ? (
                <tr><td colSpan={5} className="wt-log-empty">선택한 날짜·시간 및 상태 조건에 해당하는 로그가 없습니다.</td></tr>
              ) : (
                result.logs.map((log) => (
                  <tr key={log.id} className={log.healthy ? 'wt-log-row' : 'wt-log-row is-down'}>
                    <td className="wt-log-col-time mono">{formatDateTime(log.checkedAt)}</td>
                    <td className="wt-log-col-code">
                      <span className={checkBadgeClass(log)}>{formatStatus(log)}</span>
                    </td>
                    <td className="wt-log-col-health">
                      <span className={`wt-log-state ${log.healthy ? 'ok' : 'down'}`}>
                        {log.healthy ? '정상' : '접속 불가'}
                      </span>
                    </td>
                    <td className="wt-log-col-ms mono">{log.durationMs}ms</td>
                    <td className="wt-log-col-detail">
                      {log.error ? (
                        <span className="wt-log-error-text">{log.errorCode ? `[${log.errorCode}] ` : ''}{log.error}</span>
                      ) : log.keywordMatched === false ? (
                        <span className="wt-log-error-text">키워드 불일치 ({summary.target.expectedKeyword})</span>
                      ) : (
                        <span className="muted">{log.title ?? log.finalUrl}</span>
                      )}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

        {result && result.logs.length < result.totalCount && (
          <div className="wt-log-footer">
            <span className="muted">{result.logs.length.toLocaleString()} / {result.totalCount.toLocaleString()}건 표시 중</span>
            <button type="button" className="button button-small button-secondary" onClick={() => setLimit((prev) => Math.min(2000, prev + 200))}>
              200건 더 보기
            </button>
          </div>
        )}
      </div>
    </div>
  );
}

function ResponseTimeGraph({
  monitors,
  onOpenLogs,
}: {
  monitors: MonitorTargetSummary[];
  onOpenLogs: (targetId: string) => void;
}) {
  const [activeId, setActiveId] = useState('');
  const activeMonitor = monitors.find((m) => m.target.id === activeId) ?? monitors[0];
  const checks = useMemo(
    () => (activeMonitor
      ? [...activeMonitor.recentChecks].sort((a, b) => a.checkedAt.localeCompare(b.checkedAt)).slice(-40)
      : []),
    [activeMonitor],
  );

  const durations = checks.map((c) => c.durationMs);
  const maxDuration = Math.max(100, ...durations);
  const minDuration = durations.length ? Math.min(...durations) : 0;
  const avgDuration = activeMonitor?.avgDurationMs ?? 0;
  const sortedDurations = [...durations].sort((a, b) => a - b);
  const p95Duration = sortedDurations.length
    ? sortedDurations[Math.min(sortedDurations.length - 1, Math.floor(sortedDurations.length * 0.95))]!
    : 0;
  const fleetMaxAvg = Math.max(1, ...monitors.map((m) => m.avgDurationMs));
  const avgY = 157 - (avgDuration / maxDuration) * 125;

  return (
    <section className="monitor-panel panel" aria-labelledby="response-graph-title">
      <div className="monitor-panel-heading">
        <div>
          <p className="eyebrow">성능</p>
          <h2 id="response-graph-title">응답 시간 및 HTTP 상태</h2>
        </div>
        {activeMonitor && (
          <button
            type="button"
            className="button button-small button-secondary"
            onClick={() => onOpenLogs(activeMonitor.target.id)}
          >
            {activeMonitor.target.name} DB 로그 ▸
          </button>
        )}
      </div>

      {monitors.length > 0 && (
        <div className="wt-perf-tabs" role="tablist" aria-label="URL별 성능 선택">
          {monitors.map((monitor) => {
            const isActive = activeMonitor?.target.id === monitor.target.id;
            const ok = monitor.latestCheck?.healthy ?? false;
            return (
              <button
                key={monitor.target.id}
                type="button"
                role="tab"
                aria-selected={isActive}
                className={`wt-perf-tab ${isActive ? 'active' : ''}`}
                onClick={() => setActiveId(monitor.target.id)}
              >
                <span className={`wt-perf-dot ${ok ? 'ok' : 'down'}`} />
                <span className="wt-perf-tab-name">{monitor.target.name}</span>
                <small>{monitor.avgDurationMs}ms</small>
              </button>
            );
          })}
        </div>
      )}

      {activeMonitor && (
        <div className="wt-perf-stats">
          <span>최근 <strong>{activeMonitor.latestCheck ? `${activeMonitor.latestCheck.durationMs}ms` : '—'}</strong></span>
          <span>평균 <strong>{avgDuration}ms</strong></span>
          <span>최소 <strong>{minDuration}ms</strong></span>
          <span>P95 <strong>{p95Duration}ms</strong></span>
          <span>최대 <strong>{durations.length ? `${Math.max(...durations)}ms` : '—'}</strong></span>
        </div>
      )}

      <div className="monitor-chart-scroll">
        <svg className="monitor-response-chart" viewBox="0 0 640 200" role="img" aria-label="Response time bar chart with HTTP status colors">
          {[0, 1, 2, 3].map((line) => {
            const y = 32 + line * 41;
            const value = Math.round(maxDuration * (1 - line / 3));
            return (
              <g key={line}>
                <line x1="48" x2="612" y1={y} y2={y} className="monitor-grid-line" />
                <text x="42" y={y + 3} textAnchor="end" className="monitor-axis-label">{value}ms</text>
              </g>
            );
          })}
          <line x1="48" x2="612" y1="157" y2="157" className="monitor-axis-line" />
          {checks.length > 0 && avgDuration > 0 && (
            <g>
              <line x1="48" x2="612" y1={avgY} y2={avgY} className="wt-perf-avg-line" />
              <text x="610" y={Math.max(14, avgY - 4)} textAnchor="end" className="wt-perf-avg-label">평균 {avgDuration}ms</text>
            </g>
          )}
          {checks.length === 0 ? (
            <text x="330" y="100" textAnchor="middle" className="wt-spark-empty">점검 이력이 아직 없습니다.</text>
          ) : (
            checks.map((check, index) => {
              const slotW = 556 / Math.max(1, checks.length);
              const barW = Math.min(18, Math.max(4, slotW - 3));
              const slotX = 52 + index * slotW;
              const x = slotX + (slotW - barW) / 2;
              const isErr = isDownCheck(check);
              const isWarn = isWarnCheck(check);
              const rawH = Math.max(4, (check.durationMs / maxDuration) * 125);
              const barH = isErr ? Math.max(28, rawH) : rawH;
              const y = 157 - barH;
              return (
                <g key={check.id}>
                  {(isErr || isWarn) && (
                    <rect
                      x={slotX}
                      y="30"
                      width={Math.max(4, slotW)}
                      height="127"
                      className={isErr ? 'wt-perf-down-band' : 'wt-perf-warn-band'}
                    />
                  )}
                  <rect
                    x={x}
                    y={y}
                    width={barW}
                    height={barH}
                    rx="2"
                    fill={statusColor(check)}
                    className="wt-perf-bar"
                    onClick={() => activeMonitor && onOpenLogs(activeMonitor.target.id)}
                  >
                    <title>{`${isErr ? '[접속 불가] ' : ''}${activeMonitor?.target.name ?? ''} · ${formatDateTime(check.checkedAt)} · ${formatStatus(check)} · ${check.durationMs}ms${check.error ? ` (${check.error})` : ''}`}</title>
                  </rect>
                </g>
              );
            })
          )}
          <text x="48" y="178" className="monitor-axis-label">
            {checks.length ? timeLabel(checks[0]!.checkedAt) : ''}
          </text>
          <text x="612" y="178" textAnchor="end" className="monitor-axis-label">
            {checks.length ? timeLabel(checks[checks.length - 1]!.checkedAt) : ''}
          </text>
        </svg>
      </div>

      {monitors.length > 1 && (
        <div className="wt-perf-compare">
          {monitors.map((monitor) => {
            const isActive = activeMonitor?.target.id === monitor.target.id;
            const pct = Math.max(4, Math.round((monitor.avgDurationMs / fleetMaxAvg) * 100));
            const isDown = Boolean(monitor.latestCheck && isDownCheck(monitor.latestCheck));
            const isDegraded = !isDown && monitor.uptimePercent < 100;
            const barState = isDown ? 'is-down' : isDegraded ? 'is-warn' : 'is-ok';
            return (
              <button
                key={monitor.target.id}
                type="button"
                className={`wt-perf-compare-row ${isActive ? 'active' : ''}`}
                onClick={() => setActiveId(monitor.target.id)}
              >
                <span className="wt-perf-compare-name">{monitor.target.name}</span>
                <span className="wt-perf-compare-track">
                  <i className={barState} style={{ width: `${pct}%` }} />
                </span>
                <span className={`wt-perf-compare-val mono ${barState}`}>{monitor.avgDurationMs}ms · {monitor.uptimePercent.toFixed(0)}%</span>
              </button>
            );
          })}
        </div>
      )}

      <div className="monitor-status-legend" aria-label="Status point colors">
        <span><i className="status-2xx" />2xx</span>
        <span><i className="status-3xx" />3xx</span>
        <span><i className="status-4xx" />4xx</span>
        <span><i className="status-5xx" />5xx</span>
        <span><i className="status-err" />ERR</span>
      </div>
    </section>
  );
}

function StatusDistribution({
  counts,
  monitors,
  onOpenLogs,
}: {
  counts: MonitorStatusCounts;
  monitors: MonitorTargetSummary[];
  onOpenLogs: (targetId: string) => void;
}) {
  const items = [
    { key: 's2xx' as const, label: '2xx', className: 'status-2xx' },
    { key: 's3xx' as const, label: '3xx', className: 'status-3xx' },
    { key: 's4xx' as const, label: '4xx', className: 'status-4xx' },
    { key: 's5xx' as const, label: '5xx', className: 'status-5xx' },
    { key: 'err' as const, label: 'ERR', className: 'status-err' },
  ];
  const total = items.reduce((sum, item) => sum + counts[item.key], 0);
  const sortedSites = useMemo(
    () => [...monitors].sort((a, b) => a.uptimePercent - b.uptimePercent || a.target.name.localeCompare(b.target.name)),
    [monitors],
  );

  return (
    <section className="monitor-panel panel" aria-labelledby="status-distribution-title">
      <div className="monitor-panel-heading">
        <div><p className="eyebrow">가용성</p><h2 id="status-distribution-title">사이트별 가용성 및 HTTP 상태 코드 분포</h2></div>
        <span className="monitor-chart-caption">최근 점검 {total}건</span>
      </div>
      <div className="monitor-distribution-bar" role="img" aria-label="Distribution of HTTP response status groups">
        {items.map((item) => (
          <span
            key={item.key}
            className={item.className}
            style={{ width: total ? `${(counts[item.key] / total) * 100}%` : '0%' }}
          />
        ))}
      </div>
      <div className="monitor-distribution-legend">
        {items.map((item) => (
          <span key={item.key}>
            <i className={item.className} />
            <strong>{item.label}</strong>
            <small>{countStatus(counts, item.key)}</small>
          </span>
        ))}
      </div>

      {sortedSites.length > 0 && (
        <div className="wt-avail-list" aria-label="사이트별 가용성 목록">
          {sortedSites.map((site) => {
            const siteTotal = site.recentChecks.length;
            const okCount = site.recentChecks.filter((c) => c.healthy).length;
            const downCount = siteTotal - okCount;
            const latestDown = Boolean(site.latestCheck && isDownCheck(site.latestCheck));
            const uptimeClass = latestDown || site.uptimePercent < 95
              ? 'is-down'
              : site.uptimePercent < 100
                ? 'is-warn'
                : 'is-ok';
            return (
              <button
                key={site.target.id}
                type="button"
                className={`wt-avail-row ${latestDown ? 'is-down' : ''}`}
                onClick={() => onOpenLogs(site.target.id)}
                title="클릭하여 이 사이트의 DB 점검 로그 조회"
              >
                <div className="wt-avail-head">
                  <span className="wt-avail-name">
                    <i className={`wt-perf-dot ${latestDown ? 'down' : 'ok'}`} />
                    <strong>{site.target.name}</strong>
                  </span>
                  <span className={`wt-avail-pct mono ${uptimeClass}`}>
                    {site.uptimePercent.toFixed(1)}%
                    <small> (정상 {okCount}{downCount > 0 ? ` · 장애 ${downCount}` : ''})</small>
                  </span>
                </div>
                <div className="wt-avail-bar">
                  {items.map((item) => {
                    const count = site.statusCounts[item.key];
                    if (count === 0) return null;
                    return (
                      <span
                        key={item.key}
                        className={item.className}
                        style={{ width: `${(count / Math.max(1, siteTotal)) * 100}%` }}
                      />
                    );
                  })}
                </div>
              </button>
            );
          })}
        </div>
      )}
    </section>
  );
}

export function LiveWallboardView({
  initialData,
  initialTargetId,
  standalone = false,
}: LiveWallboardViewProps) {
  const [data, setData] = useState<MonitorListResponse>(initialData ?? emptyData);
  const [loading, setLoading] = useState(initialData === undefined);
  const [selectedId, setSelectedId] = useState(initialTargetId ?? '');
  const [streamConnected, setStreamConnected] = useState(true);
  const [error, setError] = useState('');
  const stageRef = useRef<HTMLDivElement | null>(null);

  async function refreshMonitors(): Promise<void> {
    const response = await fetchMonitors();
    setData(response);
  }

  useEffect(() => {
    if (initialTargetId) setSelectedId(initialTargetId);
  }, [initialTargetId]);

  useEffect(() => {
    if (initialData) {
      setData(initialData);
      setLoading(false);
      return undefined;
    }
    let active = true;
    const refresh = (): void => {
      void fetchMonitors()
        .then((response) => {
          if (active) setData(response);
        })
        .catch((reason: unknown) => {
          if (active) setError(reason instanceof Error ? reason.message : '라이브 데이터를 불러오지 못했습니다.');
        })
        .finally(() => { if (active) setLoading(false); });
    };
    refresh();
    const dispose = openMonitorEvents(() => {
      if (!active) return;
      setStreamConnected(true);
      setError('');
      refresh();
    }, () => {
      if (active) setStreamConnected(false);
    });
    const fallbackPoll = window.setInterval(() => {
      if (active) refresh();
    }, 8000);
    return () => {
      active = false;
      window.clearInterval(fallbackPoll);
      dispose();
    };
  }, [initialData]);

  const monitors = data.monitors;
  const activeSummary = monitors.find((m) => m.target.id === selectedId) ?? monitors[0];

  function toggleFullscreen(): void {
    const el = stageRef.current;
    if (!el) return;
    if (document.fullscreenElement) {
      void document.exitFullscreen().catch(() => undefined);
    } else {
      void el.requestFullscreen?.().catch(() => undefined);
    }
  }

  if (!activeSummary) {
    return (
      <section className="view-stack wt-live-page">
        <div className="panel monitor-empty-state">
          <span aria-hidden="true">◉</span>
          <strong>{loading ? '등록된 사이트를 불러오는 중…' : '등록된 모니터링 사이트가 없습니다'}</strong>
          <p><strong>URL 모니터링</strong> 탭에서 사이트를 등록하면 이곳에서 순차 라이브 화면을 볼 수 있습니다.</p>
        </div>
      </section>
    );
  }

  return (
    <section className={`view-stack wt-live-page ${standalone ? 'is-standalone' : ''}`} ref={stageRef}>
      {error && <div className="alert alert-error" role="alert">{error}</div>}
      <LivePreview
        summary={activeSummary}
        monitors={monitors}
        onSelectSite={(id) => setSelectedId(id)}
        onRefreshMonitors={refreshMonitors}
        fullHeight
        streamConnected={streamConnected}
        standalone={standalone}
        onToggleFullscreen={toggleFullscreen}
      />
    </section>
  );
}

function LivePreview({
  summary,
  monitors,
  onSelectSite,
  onRefreshMonitors,
  fullHeight = false,
  streamConnected = true,
  standalone = false,
  onToggleFullscreen,
}: {
  summary: MonitorTargetSummary;
  monitors: MonitorTargetSummary[];
  onSelectSite: (targetId: string) => void;
  onRefreshMonitors: () => Promise<void>;
  fullHeight?: boolean;
  streamConnected?: boolean;
  standalone?: boolean;
  onToggleFullscreen?: () => void;
}) {
  const defaultMode = (): 'screenshot' | 'live' | 'snapshot' => {
    if (summary.screenshotUpdatedAt) return 'screenshot';
    return summary.latestCheck?.frameBlocked ? 'snapshot' : 'live';
  };
  const [mode, setMode] = useState<'screenshot' | 'live' | 'snapshot'>(defaultMode);
  const [galleryMode, setGalleryMode] = useState(false);
  const [autoRotate, setAutoRotate] = useState(true);
  const [rotateSec, setRotateSec] = useState(5);
  const [rotateResetTick, setRotateResetTick] = useState(0);
  const [capturing, setCapturing] = useState(false);
  const snapshotUrl = getMonitorSnapshotUrl(summary.target.id);
  const screenshotUrl = summary.screenshotUpdatedAt
    ? getMonitorScreenshotUrl(summary.target.id, summary.screenshotUpdatedAt)
    : undefined;
  const finalUrl = summary.latestCheck?.finalUrl ?? summary.target.url;
  const previewUrl = mode === 'snapshot' ? snapshotUrl : finalUrl;
  const currentIndex = Math.max(0, monitors.findIndex((m) => m.target.id === summary.target.id));

  const monitorsRef = useRef(monitors);
  const currentIdRef = useRef(summary.target.id);
  const onSelectSiteRef = useRef(onSelectSite);
  monitorsRef.current = monitors;
  currentIdRef.current = summary.target.id;
  onSelectSiteRef.current = onSelectSite;
  const hasMultiple = monitors.length > 1;

  useEffect(() => {
    setMode(defaultMode());
  }, [summary.target.id, summary.latestCheck?.frameBlocked, Boolean(summary.screenshotUpdatedAt)]);

  useEffect(() => {
    if (!autoRotate || galleryMode || !hasMultiple) return undefined;
    const timer = window.setInterval(() => {
      const list = monitorsRef.current;
      if (list.length <= 1) return;
      const idx = list.findIndex((m) => m.target.id === currentIdRef.current);
      const next = list[(idx + 1) % list.length];
      if (next) onSelectSiteRef.current(next.target.id);
    }, rotateSec * 1000);
    return () => window.clearInterval(timer);
  }, [autoRotate, galleryMode, hasMultiple, rotateSec, rotateResetTick]);

  function stepSite(delta: number): void {
    const list = monitorsRef.current;
    if (list.length <= 1) return;
    const idx = Math.max(0, list.findIndex((m) => m.target.id === currentIdRef.current));
    const nextIdx = (idx + delta + list.length) % list.length;
    const next = list[nextIdx];
    if (next) {
      setRotateResetTick((n) => n + 1);
      onSelectSiteRef.current(next.target.id);
    }
  }

  async function handleRecapture(): Promise<void> {
    setCapturing(true);
    try {
      await refreshMonitorScreenshot(summary.target.id);
      await onRefreshMonitors();
      setMode('screenshot');
    } catch {
      /* ignore transient capture error */
    } finally {
      setCapturing(false);
    }
  }

  return (
    <section className="monitor-preview panel" aria-labelledby="live-preview-title">
      <div className="monitor-panel-heading monitor-preview-heading">
        <div>
          <p className="eyebrow">사이트 화면 점검 · {galleryMode ? `전체 ${monitors.length}개 사이트` : summary.target.name}</p>
          <h2 id="live-preview-title">실시간 화면 미리보기</h2>
        </div>
        <div className="wt-preview-header-actions">
          {monitors.length > 1 && !galleryMode && (
            <div className="wt-rotate-controls" role="group" aria-label="순차 재생 제어">
              <button type="button" className="wt-icon-btn" title="이전 사이트" onClick={() => stepSite(-1)}>◀</button>
              <button
                type="button"
                className={`button button-small ${autoRotate ? 'button-primary' : 'button-secondary'}`}
                onClick={() => setAutoRotate((prev) => !prev)}
                title="등록된 사이트 순차 자동 전환"
              >
                {autoRotate ? `▶ 순차 ${currentIndex + 1}/${monitors.length}` : `⏸ 정지 ${currentIndex + 1}/${monitors.length}`}
              </button>
              <select
                className="wt-rotate-select"
                aria-label="순차 전환 간격"
                value={String(rotateSec)}
                onChange={(e) => setRotateSec(Number(e.currentTarget.value))}
              >
                <option value="3">3초</option>
                <option value="5">5초</option>
                <option value="8">8초</option>
                <option value="15">15초</option>
                <option value="30">30초</option>
              </select>
              <button type="button" className="wt-icon-btn" title="다음 사이트" onClick={() => stepSite(1)}>▶</button>
            </div>
          )}
          <button
            type="button"
            className="button button-small button-secondary"
            disabled={capturing}
            onClick={() => void handleRecapture()}
          >
            {capturing ? '캡처 중…' : '↻ 화면 새로 캡처'}
          </button>
          {monitors.length > 1 && (
            <button
              type="button"
              className={`button button-small ${galleryMode ? 'button-primary' : 'button-secondary'}`}
              onClick={() => setGalleryMode((prev) => !prev)}
            >
              {galleryMode ? '단일 순차 보기' : `전체 ${monitors.length}개 모아보기`}
            </button>
          )}
          {onToggleFullscreen && (
            <button type="button" className="button button-small button-secondary" onClick={onToggleFullscreen}>
              ⛶ 전체 화면
            </button>
          )}
          {!standalone && (
            <a className="button button-small button-secondary" href="?view=live&standalone=1" target="_blank" rel="noopener noreferrer">
              전용 창 열기 ↗
            </a>
          )}
          <a className="button button-small button-secondary" href={finalUrl} target="_blank" rel="noopener noreferrer">새 탭에서 열기 ↗</a>
          {!streamConnected && <span className="wt-spark-err-pill">재연결 중</span>}
        </div>
      </div>

      {monitors.length > 1 && (
        <div className="wt-perf-tabs wt-preview-site-tabs" role="tablist" aria-label="미리보기 사이트 선택">
          {monitors.map((item) => {
            const isSelected = !galleryMode && item.target.id === summary.target.id;
            const ok = item.latestCheck?.healthy ?? false;
            return (
              <button
                key={item.target.id}
                type="button"
                role="tab"
                aria-selected={isSelected}
                className={`wt-perf-tab ${isSelected ? 'active' : ''}`}
                onClick={() => {
                  setGalleryMode(false);
                  setRotateResetTick((n) => n + 1);
                  onSelectSite(item.target.id);
                }}
              >
                <span className={`wt-perf-dot ${ok ? 'ok' : 'down'}`} />
                <span className="wt-perf-tab-name">{item.target.name}</span>
                <small>{formatStatus(item.latestCheck)}</small>
              </button>
            );
          })}
        </div>
      )}

      {galleryMode ? (
        <div className="wt-gallery-grid">
          {monitors.map((item) => {
            const shot = item.screenshotUpdatedAt
              ? getMonitorScreenshotUrl(item.target.id, item.screenshotUpdatedAt)
              : undefined;
            const healthy = item.latestCheck?.healthy ?? false;
            return (
              <article key={item.target.id} className="wt-gallery-card">
                <div className="wt-gallery-head">
                  <span className={badgeClass(item)}>{formatStatus(item.latestCheck)}</span>
                  <div className="wt-gallery-title">
                    <strong>{item.target.name}</strong>
                    <a className="wt-site-url" href={item.target.url} target="_blank" rel="noopener noreferrer">{item.target.url} ↗</a>
                  </div>
                  <button
                    type="button"
                    className="button button-small button-secondary"
                    onClick={() => {
                      onSelectSite(item.target.id);
                      setGalleryMode(false);
                    }}
                  >
                    확대
                  </button>
                </div>
                <div className="wt-gallery-viewport">
                  {!healthy ? (
                    <div className="wt-gallery-empty">접속 불가 ({formatStatus(item.latestCheck)})</div>
                  ) : shot ? (
                    <img src={shot} alt={`${item.target.name} 실제 렌더링 화면`} />
                  ) : item.latestCheck?.frameBlocked ? (
                    <div className="wt-gallery-empty">실제 화면 캡처 중…</div>
                  ) : (
                    <iframe
                      title={`${item.target.name} gallery preview`}
                      src={item.target.url}
                      loading="lazy"
                      sandbox="allow-scripts allow-same-origin allow-forms"
                    />
                  )}
                </div>
              </article>
            );
          })}
        </div>
      ) : (
        <>
          {summary.latestCheck?.frameBlocked && mode !== 'screenshot' && (
            <div className="alert alert-warning monitor-frame-warning">
              이 사이트는 보안 정책(X-Frame-Options)으로 iframe 삽입이 차단되어 있습니다. {screenshotUrl ? '실제 화면 탭에서 정상 렌더링된 최종 페이지를 확인할 수 있습니다.' : '실제 화면 캡처가 완료되면 자동으로 표시됩니다.'}
            </div>
          )}
          <div className="monitor-preview-toolbar">
            <div className="tab-list" role="tablist" aria-label="미리보기 모드">
              {screenshotUrl && (
                <button type="button" role="tab" aria-selected={mode === 'screenshot'} className={`tab-button ${mode === 'screenshot' ? 'tab-active' : ''}`} onClick={() => setMode('screenshot')}>실제 화면</button>
              )}
              <button type="button" role="tab" aria-selected={mode === 'live'} className={`tab-button ${mode === 'live' ? 'tab-active' : ''}`} onClick={() => setMode('live')}>직접 iframe</button>
              <button type="button" role="tab" aria-selected={mode === 'snapshot'} className={`tab-button ${mode === 'snapshot' ? 'tab-active' : ''}`} onClick={() => setMode('snapshot')}>HTML 스냅샷</button>
            </div>
            <span className="monitor-preview-url mono">
              {mode === 'screenshot'
                ? `캡처 시각: ${summary.screenshotUpdatedAt ? formatDateTime(summary.screenshotUpdatedAt) : ''}`
                : mode === 'snapshot'
                  ? snapshotUrl
                  : summary.latestCheck?.finalUrl ?? summary.target.url}
            </span>
          </div>
          <div className={`wt-preview-stage ${fullHeight ? 'is-full-height' : ''}`}>
            <div
              className={`wt-preview-hud ${summary.latestCheck && isDownCheck(summary.latestCheck) ? 'is-down' : summary.latestCheck && isWarnCheck(summary.latestCheck) ? 'is-warn' : ''}`}
              aria-label="현재 표시 중인 사이트 정보"
            >
              <div className="wt-preview-hud-main">
                <span className={badgeClass(summary)}>{formatStatus(summary.latestCheck)}</span>
                <strong className="wt-preview-hud-name">{summary.target.name}</strong>
                <span className="wt-preview-hud-sep" aria-hidden="true">·</span>
                <a
                  className="wt-preview-hud-url"
                  href={finalUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                  title="새 탭에서 사이트 열기"
                >
                  {finalUrl} ↗
                </a>
                {monitors.length > 1 && (
                  <span className="wt-preview-hud-index mono">{currentIndex + 1}/{monitors.length}</span>
                )}
                {summary.latestCheck && (
                  <span className="wt-preview-hud-ms mono">{summary.latestCheck.durationMs}ms</span>
                )}
              </div>
              {autoRotate && monitors.length > 1 && (
                <div className="wt-preview-hud-bar" aria-hidden="true">
                  <i key={`${summary.target.id}-${rotateSec}-${rotateResetTick}`} style={{ animationDuration: `${rotateSec}s` }} />
                </div>
              )}
            </div>
            {mode === 'screenshot' && screenshotUrl ? (
              <div className="monitor-preview-shot-wrap">
                <img
                  className="monitor-preview-shot"
                  src={screenshotUrl}
                  alt={`${summary.target.name} real rendered browser preview`}
                />
              </div>
            ) : (
              <iframe
                key={`${summary.target.id}-${mode}`}
                className="monitor-preview-frame"
                title={`${summary.target.name} ${mode === 'snapshot' ? 'sandboxed snapshot' : 'live site preview'}`}
                src={previewUrl}
                sandbox={mode === 'snapshot' ? '' : 'allow-scripts allow-same-origin allow-forms'}
              />
            )}
          </div>
          <div className="monitor-preview-meta">
            <div><small>제목</small><strong>{summary.latestCheck?.title ?? '—'}</strong></div>
            <div><small>H1</small><strong>{summary.latestCheck?.h1 ?? '—'}</strong></div>
            <div><small>본문 크기</small><strong>{summary.latestCheck ? `${summary.latestCheck.bodyBytes.toLocaleString()} bytes` : '—'}</strong></div>
            <div><small>키워드</small><strong>{summary.latestCheck?.keywordMatched === undefined ? '미설정' : summary.latestCheck.keywordMatched ? '일치' : '불일치'}</strong></div>
            <div className="monitor-preview-text"><small>본문 요약</small><p>{summary.latestCheck?.previewText ?? '아직 수집된 HTML 본문이 없습니다.'}</p></div>
            <div className="monitor-preview-final"><small>최종 URL</small><a href={summary.latestCheck?.finalUrl ?? summary.target.url} target="_blank" rel="noreferrer">{summary.latestCheck?.finalUrl ?? summary.target.url}</a></div>
          </div>
        </>
      )}
    </section>
  );
}

export function MonitorView({ initialData, onOpenLive }: MonitorViewProps) {
  const [data, setData] = useState<MonitorListResponse>(initialData ?? emptyData);
  const [loading, setLoading] = useState(initialData === undefined);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [busyTargetId, setBusyTargetId] = useState('');
  const [selectedId, setSelectedId] = useState('');
  const [logTargetId, setLogTargetId] = useState('');
  const [viewMode, setViewMode] = useState<ViewMode>('list');
  const [searchQuery, setSearchQuery] = useState('');
  const [statusFilter, setStatusFilter] = useState<StatusFilter>('all');
  const [sortMode, setSortMode] = useState<SortMode>('name');
  const [liveEnabled, setLiveEnabled] = useState(true);
  const [showAddForm, setShowAddForm] = useState(initialData ? initialData.monitors.length === 0 : false);
  const [name, setName] = useState('');
  const [url, setUrl] = useState('');
  const [intervalSec, setIntervalSec] = useState('5');
  const [timeoutMs, setTimeoutMs] = useState('5000');
  const [expectedKeyword, setExpectedKeyword] = useState('');
  const [allowPrivateHosts, setAllowPrivateHosts] = useState(false);
  const [streamConnected, setStreamConnected] = useState(true);
  const [lastUpdatedAt, setLastUpdatedAt] = useState('');
  const importInputRef = useRef<HTMLInputElement | null>(null);

  async function refreshMonitors(): Promise<void> {
    const response = await fetchMonitors();
    setData(response);
    setLastUpdatedAt(new Date().toLocaleTimeString());
    if (selectedId && !response.monitors.some((monitor) => monitor.target.id === selectedId)) setSelectedId('');
  }

  useEffect(() => {
    if (initialData) {
      setData(initialData);
      setLoading(false);
      return undefined;
    }
    let active = true;
    const refresh = (): void => {
      void fetchMonitors()
        .then((response) => {
          if (!active) return;
          setData(response);
          setLastUpdatedAt(new Date().toLocaleTimeString());
          if (response.monitors.length === 0) setShowAddForm(true);
        })
        .catch((reason: unknown) => {
          if (active) setError(reason instanceof Error ? reason.message : '모니터링 데이터를 불러오지 못했습니다.');
        })
        .finally(() => { if (active) setLoading(false); });
    };
    refresh();
    if (!liveEnabled) return () => { active = false; };
    const dispose = openMonitorEvents(() => {
      if (!active) return;
      setStreamConnected(true);
      setError('');
      refresh();
    }, () => {
      if (active) setStreamConnected(false);
    });
    const fallbackPoll = window.setInterval(() => {
      if (active) refresh();
    }, 5000);
    return () => {
      active = false;
      window.clearInterval(fallbackPoll);
      dispose();
    };
  }, [initialData, liveEnabled]);

  const bucketCounts = useMemo(() => {
    const c = { all: data.monitors.length, err: 0, '5xx': 0, '4xx': 0, ok: 0 };
    for (const m of data.monitors) c[statusBucket(m)] += 1;
    return c;
  }, [data.monitors]);

  const filteredMonitors = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    const list = data.monitors.filter((m) => {
      if (statusFilter !== 'all' && statusBucket(m) !== statusFilter) return false;
      if (q && !m.target.name.toLowerCase().includes(q) && !m.target.url.toLowerCase().includes(q)) return false;
      return true;
    });
    return [...list].sort((a, b) => {
      if (sortMode === 'latency') return (b.latestCheck?.durationMs ?? -1) - (a.latestCheck?.durationMs ?? -1);
      if (sortMode === 'status') return (b.latestCheck?.statusCode ?? 999) - (a.latestCheck?.statusCode ?? 999);
      return a.target.name.localeCompare(b.target.name);
    });
  }, [data.monitors, searchQuery, statusFilter, sortMode]);

  const selectedSummary = data.monitors.find((monitor) => monitor.target.id === selectedId) ?? filteredMonitors[0] ?? data.monitors[0];
  const logSummary = logTargetId ? data.monitors.find((monitor) => monitor.target.id === logTargetId) : undefined;

  async function submitTarget(event: React.FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    setBusy(true);
    setError('');
    try {
      const created = await addMonitor({
        name,
        url,
        intervalSec: Number(intervalSec),
        timeoutMs: Number(timeoutMs),
        allowPrivateHosts,
        ...(expectedKeyword.trim() ? { expectedKeyword: expectedKeyword.trim() } : {}),
      });
      setName('');
      setUrl('');
      setExpectedKeyword('');
      setSelectedId(created.id);
      setShowAddForm(false);
      await refreshMonitors();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'URL을 등록하지 못했습니다.');
    } finally {
      setBusy(false);
    }
  }

  async function runCheckAll(): Promise<void> {
    setBusy(true);
    setError('');
    try {
      setData(await checkAllMonitors());
      setLastUpdatedAt(new Date().toLocaleTimeString());
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : '전체 점검을 완료하지 못했습니다.');
    } finally {
      setBusy(false);
    }
  }

  async function runCheck(id: string): Promise<void> {
    setBusyTargetId(id);
    setError('');
    try {
      await checkMonitor(id);
      await refreshMonitors();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : '사이트 점검에 실패했습니다.');
    } finally {
      setBusyTargetId('');
    }
  }

  async function changePaused(id: string): Promise<void> {
    setBusyTargetId(id);
    setError('');
    try {
      await toggleMonitor(id);
      await refreshMonitors();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : '모니터 상태를 변경하지 못했습니다.');
    } finally {
      setBusyTargetId('');
    }
  }

  async function removeTarget(target: MonitorTarget): Promise<void> {
    setBusyTargetId(target.id);
    setError('');
    try {
      await deleteMonitor(target.id);
      if (selectedId === target.id) setSelectedId('');
      await refreshMonitors();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'URL을 삭제하지 못했습니다.');
    } finally {
      setBusyTargetId('');
    }
  }

  function exportTargetsJson(): void {
    const payload = data.monitors.map((m) => ({
      name: m.target.name,
      url: m.target.url,
      intervalSec: m.target.intervalSec,
      timeoutMs: m.target.timeoutMs,
      allowPrivateHosts: m.target.allowPrivateHosts,
      ...(m.target.expectedKeyword ? { expectedKeyword: m.target.expectedKeyword } : {}),
    }));
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
    const href = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = href;
    link.download = 'site-scan-monitors.json';
    link.click();
    URL.revokeObjectURL(href);
  }

  function stripJsonComments(input: string): string {
    let out = '';
    let inString = false;
    let escaped = false;
    for (let i = 0; i < input.length; i += 1) {
      const ch = input[i]!;
      const next = input[i + 1];
      if (inString) {
        out += ch;
        if (escaped) escaped = false;
        else if (ch === '\\') escaped = true;
        else if (ch === '"') inString = false;
        continue;
      }
      if (ch === '"') {
        inString = true;
        out += ch;
        continue;
      }
      if (ch === '/' && next === '/') {
        i += 1;
        while (i + 1 < input.length && input[i + 1] !== '\n') i += 1;
        continue;
      }
      if (ch === '/' && next === '*') {
        i += 2;
        while (i < input.length && !(input[i] === '*' && input[i + 1] === '/')) i += 1;
        i += 1;
        continue;
      }
      out += ch;
    }
    return out;
  }

  async function handleImportFile(event: React.ChangeEvent<HTMLInputElement>): Promise<void> {
    const file = event.target.files?.[0];
    event.target.value = '';
    if (!file) return;
    setBusy(true);
    setError('');
    try {
      const parsed = JSON.parse(stripJsonComments(await file.text())) as unknown;
      if (!Array.isArray(parsed)) throw new Error('JSON 파일은 URL 항목 배열 형식이어야 합니다.');
      for (const item of parsed) {
        if (!item || typeof item !== 'object') continue;
        const row = item as Record<string, unknown>;
        if (typeof row.name !== 'string' || typeof row.url !== 'string') continue;
        await addMonitor({
          name: row.name,
          url: row.url,
          intervalSec: typeof row.intervalSec === 'number' ? row.intervalSec : 5,
          timeoutMs: typeof row.timeoutMs === 'number' ? row.timeoutMs : 5000,
          allowPrivateHosts: Boolean(row.allowPrivateHosts),
          ...(typeof row.expectedKeyword === 'string' && row.expectedKeyword.trim() ? { expectedKeyword: row.expectedKeyword.trim() } : {}),
        });
      }
      await refreshMonitors();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : '가져오기에 실패했습니다.');
    } finally {
      setBusy(false);
    }
  }

  function showPreview(summary: MonitorTargetSummary): void {
    setSelectedId(summary.target.id);
    if (onOpenLive) {
      onOpenLive(summary.target.id);
    } else {
      window.open(`?view=live&target=${encodeURIComponent(summary.target.id)}`, '_blank', 'noopener,noreferrer');
    }
  }

  const activeIntervalSec = useMemo(() => {
    if (data.monitors.length === 0) return 10;
    return data.monitors[0]?.target.intervalSec ?? 10;
  }, [data.monitors]);

  async function changeGlobalInterval(nextSec: number): Promise<void> {
    setBusy(true);
    setError('');
    try {
      setData(await updateAllMonitorIntervals(nextSec));
      setLastUpdatedAt(new Date().toLocaleTimeString());
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : '점검 주기를 변경하지 못했습니다.');
    } finally {
      setBusy(false);
    }
  }

  async function refreshScreenshotsNow(): Promise<void> {
    setBusy(true);
    setError('');
    try {
      await refreshAllMonitorScreenshots();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : '미리보기 갱신 요청에 실패했습니다.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="view-stack monitor-view" aria-labelledby="monitor-page-title">
      <div className="wt-shell panel">
        <div className="wt-header-row">
          <div>
            <p className="eyebrow">URL 모니터링</p>
            <h1 id="monitor-page-title">URL 목록</h1>
          </div>
          <div className="wt-header-right">
            <label className="wt-interval-control" title="전체 사이트 응답 그래프 점검 주기">
              <span>점검 주기</span>
              <select
                className="wt-sort-select"
                aria-label="전체 사이트 응답 점검 주기"
                disabled={busy || data.monitors.length === 0}
                value={String(activeIntervalSec)}
                onChange={(e) => void changeGlobalInterval(Number(e.currentTarget.value))}
              >
                {[2, 5, 10, 30, 60].map((sec) => (
                  <option key={sec} value={String(sec)}>{sec}초마다</option>
                ))}
                {![2, 5, 10, 30, 60].includes(activeIntervalSec) && (
                  <option value={String(activeIntervalSec)}>{activeIntervalSec}초마다</option>
                )}
              </select>
            </label>
            <button
              type="button"
              className={`wt-live-btn ${liveEnabled && streamConnected ? 'is-live' : ''}`}
              onClick={() => setLiveEnabled((prev) => !prev)}
              title="실시간 SSE 스트리밍 전환"
            >
              <span className="wt-live-dot" aria-hidden="true" />
              {liveEnabled ? (streamConnected ? '실시간' : '재연결 중') : '일시정지'}
              {lastUpdatedAt ? <small>{lastUpdatedAt}</small> : null}
            </button>
            <button className="button button-small button-secondary" type="button" disabled={busy || data.monitors.length === 0} onClick={() => void runCheckAll()}>
              ↻ 전체 점검
            </button>
            <button className="button button-small button-secondary" type="button" disabled={busy || data.monitors.length === 0} onClick={() => void refreshScreenshotsNow()} title="모든 사이트 썸네일 실제 화면을 즉시 다시 캡처합니다 (기본 60초마다 자동 갱신)">
              ▣ 화면 갱신
            </button>
            {onOpenLive && (
              <button className="button button-small button-primary" type="button" disabled={data.monitors.length === 0} onClick={() => onOpenLive()}>
                ◉ 라이브 화면
              </button>
            )}
          </div>
        </div>

        <div className="wt-toolbar-row">
          <div className="wt-toolbar-left">
            <div className="wt-view-switch" role="group" aria-label="View layout">
              <button type="button" className={viewMode === 'list' ? 'active' : ''} onClick={() => setViewMode('list')}>≡ 리스트 뷰</button>
              <button type="button" className={viewMode === 'card' ? 'active' : ''} onClick={() => setViewMode('card')}>⊞ 카드 뷰</button>
            </div>
            <input
              type="search"
              className="wt-search-input"
              placeholder="이름 또는 URL 검색…"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.currentTarget.value)}
            />
            <select className="wt-sort-select" aria-label="정렬 기준" value={sortMode} onChange={(e) => setSortMode(e.currentTarget.value as SortMode)}>
              <option value="name">정렬: 이름</option>
              <option value="status">정렬: 상태코드</option>
              <option value="latency">정렬: 응답시간</option>
            </select>
          </div>
        </div>

        <div className="wt-filter-row">
          <div className="wt-filter-chips" role="group" aria-label="HTTP 상태 필터">
            <button type="button" className={`wt-chip ${statusFilter === 'all' ? 'active' : ''}`} onClick={() => setStatusFilter('all')}>
              <span className="wt-chip-tag tag-all">전체</span><strong>{bucketCounts.all}</strong>
            </button>
            <button type="button" className={`wt-chip ${statusFilter === 'err' ? 'active' : ''}`} onClick={() => setStatusFilter('err')}>
              <span className="wt-chip-tag tag-err">9XX</span><strong>{bucketCounts.err}</strong>
            </button>
            <button type="button" className={`wt-chip ${statusFilter === '5xx' ? 'active' : ''}`} onClick={() => setStatusFilter('5xx')}>
              <span className="wt-chip-tag tag-5xx">서버 오류</span><strong>{bucketCounts['5xx']}</strong>
            </button>
            <button type="button" className={`wt-chip ${statusFilter === '4xx' ? 'active' : ''}`} onClick={() => setStatusFilter('4xx')}>
              <span className="wt-chip-tag tag-4xx">요청 오류</span><strong>{bucketCounts['4xx']}</strong>
            </button>
            <button type="button" className={`wt-chip ${statusFilter === 'ok' ? 'active' : ''}`} onClick={() => setStatusFilter('ok')}>
              <span className="wt-chip-tag tag-ok">성공</span><strong>{bucketCounts.ok}</strong>
            </button>
          </div>

          <div className="wt-filter-actions">
            <input ref={importInputRef} type="file" accept="application/json" style={{ display: 'none' }} onChange={(e) => void handleImportFile(e)} />
            <button type="button" className="button button-small button-secondary" disabled={busy} onClick={() => importInputRef.current?.click()}>가져오기</button>
            <button type="button" className="button button-small button-secondary" disabled={data.monitors.length === 0} onClick={exportTargetsJson}>내보내기</button>
            <button type="button" className="button button-small button-primary wt-add-btn" onClick={() => setShowAddForm((prev) => !prev)}>
              {showAddForm ? '닫기' : '+ URL 추가하기'}
            </button>
          </div>
        </div>

        {error && <div className="alert alert-error" role="alert">{error}</div>}

        {showAddForm && (
          <section className="wt-add-drawer" aria-labelledby="add-monitor-title">
            <div className="monitor-panel-heading">
              <div><p className="eyebrow">신규 등록</p><h2 id="add-monitor-title">URL 추가하기</h2></div>
              <span className="monitor-chart-caption">등록 즉시 실시간 점검 시작</span>
            </div>
            <form className="monitor-add-form" onSubmit={(event) => void submitTarget(event)}>
              <label className="field-label">사이트 이름<input required maxLength={160} value={name} onChange={(event) => setName(event.currentTarget.value)} placeholder="예: 네이버 메인" /></label>
              <label className="field-label monitor-url-field">URL<input required type="url" value={url} onChange={(event) => setUrl(event.currentTarget.value)} placeholder="https://www.naver.com" /></label>
              <label className="field-label">
                점검 주기 (초)
                <input required type="number" min="1" max="86400" value={intervalSec} onChange={(event) => setIntervalSec(event.currentTarget.value)} />
                <span className="wt-interval-presets">
                  {['2', '5', '10', '30', '60'].map((sec) => (
                    <button key={sec} type="button" className={`wt-preset-btn ${intervalSec === sec ? 'active' : ''}`} onClick={() => setIntervalSec(sec)}>
                      {sec}s
                    </button>
                  ))}
                </span>
              </label>
              <label className="field-label">타임아웃 (ms)<input required type="number" min="100" max="120000" value={timeoutMs} onChange={(event) => setTimeoutMs(event.currentTarget.value)} /></label>
              <label className="field-label">정상 표출 키워드 <span className="optional-label">선택</span><input value={expectedKeyword} onChange={(event) => setExpectedKeyword(event.currentTarget.value)} placeholder="페이지에 포함될 단어" /></label>
              <label className="monitor-private-option"><input type="checkbox" checked={allowPrivateHosts} onChange={(event) => setAllowPrivateHosts(event.currentTarget.checked)} /><span>로컬 / 사설 IP 허용</span></label>
              <div className="monitor-add-footer">
                <p className="muted">등록한 모든 사이트가 설정 주기로 병렬 실시간 모니터링됩니다.</p>
                <button className="button button-primary" type="submit" disabled={busy}>{busy ? '등록 중…' : 'URL 등록'}</button>
              </div>
            </form>
          </section>
        )}

        {filteredMonitors.length === 0 ? (
          <div className="monitor-empty-state">
            <span aria-hidden="true">◎</span>
            <strong>{loading ? '모니터링 목록을 불러오는 중…' : data.monitors.length === 0 ? '등록된 URL이 없습니다' : '필터 조건에 맞는 URL이 없습니다'}</strong>
            <p>우측 상단 <strong>+ URL 추가하기</strong> 버튼으로 사이트를 등록하면 실시간 경과 시간 그래프가 표시됩니다.</p>
          </div>
        ) : viewMode === 'list' ? (
          <div className="wt-table-wrap">
            <table className="wt-table">
              <thead>
                <tr>
                  <th className="wt-col-status">상태</th>
                  <th className="wt-col-name">이름 / URL</th>
                  <th className="wt-col-thumb">미리보기</th>
                  <th className="wt-col-chart">경과 시간 · 실시간 응답 그래프 <span className="wt-col-hint">(클릭 시 DB 로그 조회)</span></th>
                  <th className="wt-col-actions">관리</th>
                </tr>
              </thead>
              <tbody>
                {filteredMonitors.map((summary) => {
                  const state = siteState(summary);
                  const isBusy = busy || busyTargetId === summary.target.id;
                  const isSelected = selectedSummary?.target.id === summary.target.id;
                  const rowAlert = state === 'DOWN' ? 'is-down' : summary.latestCheck && isWarnCheck(summary.latestCheck) ? 'is-warn' : '';
                  return (
                    <tr
                      key={summary.target.id}
                      className={`wt-row ${isSelected ? 'is-selected' : ''} ${rowAlert}`}
                    >
                      <td className="wt-col-status">
                        <span className={badgeClass(summary)}>{formatStatus(summary.latestCheck)}</span>
                      </td>
                      <td className="wt-col-name">
                        <div className="wt-name-top">
                          <span className="wt-site-name">{summary.target.name}</span>
                          <span className={`monitor-site-state state-${state.toLowerCase()}`}><i />{siteStateLabel(state)}</span>
                        </div>
                        <a
                          className="wt-site-url"
                          href={summary.target.url}
                          target="_blank"
                          rel="noopener noreferrer"
                          title="새 탭에서 사이트 열기"
                        >
                          {summary.target.url} ↗
                        </a>
                        {summary.latestCheck?.error && (
                          <div className="wt-site-error">{summary.latestCheck.errorCode ?? 'ERROR'}: {summary.latestCheck.error}</div>
                        )}
                        <div className="wt-meta-inline">
                          <span className="wt-meta-sub">{summary.target.intervalSec}s · {summary.uptimePercent.toFixed(1)}%</span>
                          <HistoryStrip summary={summary} />
                        </div>
                      </td>
                      <td className="wt-col-thumb">
                        <MiniSitePreview summary={summary} />
                      </td>
                      <td className="wt-col-chart">
                        <RowLatencyChart summary={summary} onOpenLogs={() => setLogTargetId(summary.target.id)} />
                      </td>
                      <td className="wt-col-actions">
                        <button type="button" className="wt-icon-btn" title="즉시 점검" disabled={isBusy} onClick={() => void runCheck(summary.target.id)}>↻</button>
                        <button type="button" className="wt-icon-btn" title="크게 보기" onClick={() => showPreview(summary)}>👁</button>
                        <button type="button" className="wt-icon-btn" title={summary.target.paused ? '재개' : '일시정지'} disabled={isBusy} onClick={() => void changePaused(summary.target.id)}>
                          {summary.target.paused ? '▶' : '⏸'}
                        </button>
                        <button type="button" className="wt-icon-btn wt-icon-danger" title="삭제" disabled={isBusy} onClick={() => void removeTarget(summary.target)}>✕</button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="wt-card-grid">
            {filteredMonitors.map((summary) => {
              const state = siteState(summary);
              const isBusy = busy || busyTargetId === summary.target.id;
              const cardAlert = state === 'DOWN' ? 'is-down' : summary.latestCheck && isWarnCheck(summary.latestCheck) ? 'is-warn' : '';
              return (
                <article key={summary.target.id} className={`wt-card ${cardAlert}`}>
                  <div className="wt-card-top">
                    <span className={badgeClass(summary)}>{formatStatus(summary.latestCheck)}</span>
                    <div className="wt-card-id">
                      <h3>{summary.target.name}</h3>
                      <a className="wt-site-url" href={summary.target.url} target="_blank" rel="noopener noreferrer" title="새 탭에서 사이트 열기">{summary.target.url} ↗</a>
                    </div>
                    <span className={`monitor-site-state state-${state.toLowerCase()}`}><i />{siteStateLabel(state)}</span>
                  </div>
                  <div className="wt-card-body">
                    <MiniSitePreview summary={summary} />
                    <RowLatencyChart summary={summary} onOpenLogs={() => setLogTargetId(summary.target.id)} />
                  </div>
                  <HistoryStrip summary={summary} />
                  <div className="wt-card-bottom">
                    <span className="wt-meta-sub">{summary.target.intervalSec}초 · 가동률 {summary.uptimePercent.toFixed(1)}% · 평균 {summary.avgDurationMs}ms</span>
                    <div className="wt-card-btns">
                      <button type="button" className="wt-icon-btn" title="즉시 점검" disabled={isBusy} onClick={() => void runCheck(summary.target.id)}>↻</button>
                      <button type="button" className="wt-icon-btn" title="크게 보기" onClick={() => showPreview(summary)}>👁</button>
                      <button type="button" className="wt-icon-btn" title={summary.target.paused ? '재개' : '일시정지'} disabled={isBusy} onClick={() => void changePaused(summary.target.id)}>
                        {summary.target.paused ? '▶' : '⏸'}
                      </button>
                      <button type="button" className="wt-icon-btn wt-icon-danger" title="삭제" disabled={isBusy} onClick={() => void removeTarget(summary.target)}>✕</button>
                    </div>
                  </div>
                </article>
              );
            })}
          </div>
        )}
      </div>

      <div className="monitor-graph-grid">
        <ResponseTimeGraph monitors={filteredMonitors} onOpenLogs={(id) => setLogTargetId(id)} />
        <StatusDistribution
          counts={data.overview.statusCounts}
          monitors={filteredMonitors}
          onOpenLogs={(id) => setLogTargetId(id)}
        />
      </div>

      {logSummary && (
        <MonitorLogModal summary={logSummary} onClose={() => setLogTargetId('')} />
      )}
    </section>
  );
}
