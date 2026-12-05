import type {
  ActiveJobInfo,
  ApiErrorResponse,
  AttackDetailResponse,
  AttackJobInfo,
  AttackProgressEvent,
  AttackStartRequest,
  ResumeScanRequest,
  ScanDetailResponse,
  ScanListResponse,
  ScanProgressEvent,
  StartScanRequest,
} from '../../../src/types/ui.js';
import type {
  MonitorCheckRecord,
  MonitorEvent,
  MonitorListResponse,
  MonitorLogQuery,
  MonitorLogsResponse,
  MonitorTarget,
  MonitorTargetInput,
} from '../../../src/ui/monitor-types.js';

async function requestJson<T>(url: string, init?: RequestInit): Promise<T> {
  const response = await fetch(url, {
    ...init,
    headers: {
      Accept: 'application/json',
      ...(init?.body ? { 'Content-Type': 'application/json' } : {}),
      ...init?.headers,
    },
  });

  if (!response.ok) {
    let message = `Request failed (${response.status})`;
    try {
      const body = (await response.json()) as Partial<ApiErrorResponse>;
      if (typeof body.error === 'string' && body.error.length > 0) message = body.error;
    } catch (error) {
      if (!(error instanceof SyntaxError)) throw error;
    }
    throw new Error(message);
  }

  return (await response.json()) as T;
}

export function fetchScans(): Promise<ScanListResponse> {
  return requestJson<ScanListResponse>('/api/scans');
}

export function startScan(req: StartScanRequest): Promise<ActiveJobInfo> {
  return requestJson<ActiveJobInfo>('/api/scans', {
    method: 'POST',
    body: JSON.stringify(req),
  });
}

export function fetchScanDetail(scanId: string): Promise<ScanDetailResponse> {
  return requestJson<ScanDetailResponse>(`/api/scans/${encodeURIComponent(scanId)}`);
}

export async function cancelScan(scanId: string): Promise<void> {
  const response = await fetch(`/api/scans/${encodeURIComponent(scanId)}/cancel`, {
    method: 'POST',
    headers: { Accept: 'application/json' },
  });
  if (response.ok) return;

  let message = `Request failed (${response.status})`;
  try {
    const body = (await response.json()) as Partial<ApiErrorResponse>;
    if (typeof body.error === 'string' && body.error.length > 0) message = body.error;
  } catch (error) {
    if (!(error instanceof SyntaxError)) throw error;
  }
  throw new Error(message);
}

export function resumeScan(scanId: string, req?: ResumeScanRequest): Promise<ActiveJobInfo> {
  return requestJson<ActiveJobInfo>(`/api/scans/${encodeURIComponent(scanId)}/resume`, {
    method: 'POST',
    body: JSON.stringify(req ?? {}),
  });
}

export function openScanEvents(
  scanId: string,
  onEvent: (event: ScanProgressEvent) => void,
  onError?: () => void,
): () => void {
  const source = new EventSource(`/api/scans/${encodeURIComponent(scanId)}/events`);
  source.onmessage = (message) => {
    try {
      onEvent(JSON.parse(message.data) as ScanProgressEvent);
    } catch {
      onError?.();
    }
  };
  source.onerror = () => onError?.();
  return () => source.close();
}

export function getReportDownloadUrl(
  scanId: string,
  format: 'json' | 'md' | 'html' | 'sarif' | 'csv',
): string {
  return `/api/scans/${encodeURIComponent(scanId)}/report?format=${format}`;
}

export function startAttack(req: AttackStartRequest): Promise<AttackJobInfo> {
  return requestJson<AttackJobInfo>('/api/attacks', {
    method: 'POST',
    body: JSON.stringify(req),
  });
}

export function fetchAttackDetail(attackId: string): Promise<AttackDetailResponse> {
  return requestJson<AttackDetailResponse>(`/api/attacks/${encodeURIComponent(attackId)}`);
}

export function fetchAttacks(): Promise<{ attacks: AttackJobInfo[] }> {
  return requestJson<{ attacks: AttackJobInfo[] }>('/api/attacks');
}

export async function cancelAttack(attackId: string): Promise<void> {
  await requestJson<AttackJobInfo>(`/api/attacks/${encodeURIComponent(attackId)}/cancel`, {
    method: 'POST',
  });
}

export function openAttackEvents(
  attackId: string,
  onEvent: (event: AttackProgressEvent) => void,
  onError?: () => void,
): () => void {
  const source = new EventSource(`/api/attacks/${encodeURIComponent(attackId)}/events`);
  source.onmessage = (message) => {
    try {
      onEvent(JSON.parse(message.data) as AttackProgressEvent);
    } catch {
      onError?.();
    }
  };
  source.onerror = () => onError?.();
  return () => source.close();
}

export function getAttackReportDownloadUrl(
  attackId: string,
  format: 'json' | 'md' | 'html',
): string {
  return `/api/attacks/${encodeURIComponent(attackId)}/report?format=${format}`;
}

export function fetchMonitors(): Promise<MonitorListResponse> {
  return requestJson<MonitorListResponse>('/api/monitors');
}

export function addMonitor(input: MonitorTargetInput): Promise<MonitorTarget> {
  return requestJson<MonitorTarget>('/api/monitors', {
    method: 'POST',
    body: JSON.stringify(input),
  });
}

export async function deleteMonitor(id: string): Promise<void> {
  await requestJson<{ deleted: boolean; id: string }>(`/api/monitors/${encodeURIComponent(id)}`, {
    method: 'DELETE',
  });
}

export async function toggleMonitor(id: string): Promise<MonitorTarget> {
  const response = await requestJson<{ target: MonitorTarget }>(
    `/api/monitors/${encodeURIComponent(id)}/toggle`,
    { method: 'POST' },
  );
  return response.target;
}

export async function checkMonitor(id: string): Promise<MonitorCheckRecord> {
  const response = await requestJson<{ check: MonitorCheckRecord }>(
    `/api/monitors/${encodeURIComponent(id)}/check`,
    { method: 'POST' },
  );
  return response.check;
}

export function checkAllMonitors(): Promise<MonitorListResponse> {
  return requestJson<MonitorListResponse>('/api/monitors/check-all', { method: 'POST' });
}

export function openMonitorEvents(
  onEvent: (event: MonitorEvent) => void,
  onError?: () => void,
): () => void {
  const source = new EventSource('/api/monitors/events');
  source.onmessage = (message) => {
    try {
      onEvent(JSON.parse(message.data) as MonitorEvent);
    } catch {
      onError?.();
    }
  };
  source.onerror = () => onError?.();
  return () => source.close();
}

export function getMonitorSnapshotUrl(id: string): string {
  return `/api/monitors/${encodeURIComponent(id)}/snapshot`;
}

export function getMonitorScreenshotUrl(id: string, version?: string): string {
  const base = `/api/monitors/${encodeURIComponent(id)}/screenshot`;
  return version ? `${base}?v=${encodeURIComponent(version)}` : base;
}

export function refreshMonitorScreenshot(id: string): Promise<{ updatedAt: string }> {
  return requestJson<{ updatedAt: string }>(
    `/api/monitors/${encodeURIComponent(id)}/screenshot`,
    { method: 'POST' },
  );
}

export function refreshAllMonitorScreenshots(): Promise<{ queued: number }> {
  return requestJson<{ queued: number }>('/api/monitors/screenshots/refresh', {
    method: 'POST',
  });
}

export function updateAllMonitorIntervals(intervalSec: number): Promise<MonitorListResponse> {
  return requestJson<MonitorListResponse>('/api/monitors/interval', {
    method: 'POST',
    body: JSON.stringify({ intervalSec }),
  });
}

export async function updateMonitorInterval(id: string, intervalSec: number): Promise<MonitorTarget> {
  const response = await requestJson<{ target: MonitorTarget }>(
    `/api/monitors/${encodeURIComponent(id)}/interval`,
    {
      method: 'POST',
      body: JSON.stringify({ intervalSec }),
    },
  );
  return response.target;
}

export function fetchMonitorLogs(id: string, query: MonitorLogQuery = {}): Promise<MonitorLogsResponse> {
  const params = new URLSearchParams();
  if (query.from) params.set('from', query.from);
  if (query.to) params.set('to', query.to);
  if (query.status && query.status !== 'all') params.set('status', query.status);
  if (query.limit !== undefined) params.set('limit', String(query.limit));
  if (query.offset !== undefined) params.set('offset', String(query.offset));
  const qs = params.toString();
  return requestJson<MonitorLogsResponse>(`/api/monitors/${encodeURIComponent(id)}/logs${qs ? `?${qs}` : ''}`);
}
