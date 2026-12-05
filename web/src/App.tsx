import * as React from 'react';
import { useEffect, useState } from 'react';
import type { ActiveJobInfo, ResumeScanRequest, ScanProgressEvent } from '../../src/types/ui.js';
import { cancelScan, openScanEvents, resumeScan } from './api/client.js';
import { ExplorerView } from './components/ExplorerView.js';
import { AttackScanView } from './components/AttackScanView.js';
import { HistoryView } from './components/HistoryView.js';
import { LiveWallboardView, MonitorView } from './components/MonitorView.js';
import { NewScanView } from './components/NewScanView.js';

type MainView = 'New Scan' | 'Attack Scan' | 'History' | 'Explorer' | 'Monitor' | 'Live';

const viewLabels: Record<MainView, string> = {
  'New Scan': '새 스캔',
  'Attack Scan': '공격 스캔',
  History: '스캔 기록',
  Explorer: '분석 탐색기',
  Monitor: 'URL 모니터링',
  Live: '라이브 화면',
};

function readInitialRoute(): { view: MainView; targetId: string; standalone: boolean } {
  if (typeof window === 'undefined') return { view: 'New Scan', targetId: '', standalone: false };
  const params = new URLSearchParams(window.location.search);
  const rawView = params.get('view');
  const targetId = params.get('target') ?? '';
  const standalone = params.get('standalone') === '1';
  if (rawView === 'live') return { view: 'Live', targetId, standalone };
  if (rawView === 'monitor') return { view: 'Monitor', targetId, standalone: false };
  if (rawView === 'attack') return { view: 'Attack Scan', targetId: params.get('attack') ?? targetId, standalone: false };
  if (rawView === 'history') return { view: 'History', targetId: '', standalone: false };
  return { view: 'New Scan', targetId: '', standalone: false };
}

export function App() {
  const initialRoute = readInitialRoute();
  const [view, setView] = useState<MainView>(initialRoute.view);
  const [standaloneLive] = useState(initialRoute.standalone);
  const [liveTargetId, setLiveTargetId] = useState(initialRoute.targetId);
  const [attackTargetId, setAttackTargetId] = useState(initialRoute.view === 'Attack Scan' ? initialRoute.targetId : '');
  const [theme, setTheme] = useState<'dark' | 'light'>('dark');
  const [activeJob, setActiveJob] = useState<ActiveJobInfo | null>(null);
  const [events, setEvents] = useState<ScanProgressEvent[]>([]);
  const [streamError, setStreamError] = useState('');
  const [historyVersion, setHistoryVersion] = useState(0);
  const [selectedScanId, setSelectedScanId] = useState<string | null>(null);

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
  }, [theme]);

  useEffect(() => {
    if (!activeJob?.active) return undefined;
    setStreamError('');
    return openScanEvents(
      activeJob.scanId,
      (event) => {
        setEvents((current) => [...current.slice(-99), event]);
        if (event.type === 'completed' || event.type === 'paused' || event.type === 'failed') {
          const status: ActiveJobInfo['status'] = event.type === 'completed'
            ? 'completed'
            : event.type === 'paused' ? 'paused' : 'failed';
          setActiveJob((current) => current?.scanId === event.scanId
            ? {
                ...current,
                active: false,
                status,
                pagesCrawled: event.pagesCrawled,
                errorCount: event.errorCount,
              }
            : current);
          setHistoryVersion((current) => current + 1);
          if (event.type === 'completed') {
            setSelectedScanId(event.scanId);
            setView('Explorer');
          }
        }
      },
      () => setStreamError('실시간 스트림 연결이 끊어졌습니다. 스캔 기록에서 최신 상태를 확인하세요.'),
    );
  }, [activeJob?.active, activeJob?.scanId]);

  function handleStarted(job: ActiveJobInfo) {
    setEvents([]);
    setStreamError('');
    setActiveJob(job);
    setSelectedScanId(job.scanId);
    setHistoryVersion((current) => current + 1);
  }

  async function handleResume(scanId: string, request: ResumeScanRequest) {
    const job = await resumeScan(scanId, request);
    setEvents([]);
    setStreamError('');
    setActiveJob(job);
    setSelectedScanId(scanId);
    setHistoryVersion((current) => current + 1);
    setView('New Scan');
  }

  async function handleStop() {
    if (!activeJob) return;
    await cancelScan(activeJob.scanId);
  }

  function handleExplore(scanId: string) {
    setSelectedScanId(scanId);
    setView('Explorer');
  }

  function handleOpenAttack(attackId: string) {
    setAttackTargetId(attackId);
    setView('Attack Scan');
  }

  if (standaloneLive && view === 'Live') {
    return (
      <div className="wt-standalone-shell">
        <LiveWallboardView initialTargetId={liveTargetId || undefined} standalone />
      </div>
    );
  }

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <a className="brand" href="#" onClick={(event) => { event.preventDefault(); setView('New Scan'); }}>
          <span className="brand-mark"><span /></span>
          <span>site<span className="brand-accent">scan</span><small>STUDIO</small></span>
        </a>
        <div className="workspace-label">메뉴</div>
        <nav className="main-nav" aria-label="주 메뉴">
          <button type="button" className={`nav-item ${view === 'New Scan' ? 'nav-active' : ''}`} onClick={() => setView('New Scan')}><span className="nav-icon">⌕</span><span>새 스캔</span><span className="nav-arrow">›</span></button>
          <button type="button" className={`nav-item ${view === 'Attack Scan' ? 'nav-active' : ''}`} onClick={() => setView('Attack Scan')}><span className="nav-icon">⚔</span><span>공격 스캔</span></button>
          <button type="button" className={`nav-item ${view === 'History' ? 'nav-active' : ''}`} onClick={() => setView('History')}><span className="nav-icon">◷</span><span>스캔 기록</span></button>
          <button type="button" className={`nav-item ${view === 'Explorer' ? 'nav-active' : ''}`} onClick={() => setView('Explorer')}><span className="nav-icon">▦</span><span>분석 탐색기</span></button>
          <button type="button" className={`nav-item ${view === 'Monitor' ? 'nav-active' : ''}`} onClick={() => setView('Monitor')}><span className="nav-icon">◉</span><span>URL 모니터링</span></button>
          <button type="button" className={`nav-item ${view === 'Live' ? 'nav-active' : ''}`} onClick={() => setView('Live')}><span className="nav-icon">▶</span><span>라이브 화면</span></button>
        </nav>
        <div className="sidebar-spacer" />
        <div className="sidebar-card">
          <span className="local-icon">⌂</span>
          <strong>로컬 전용 실행</strong>
          <p>모든 스캔과 모니터링 로그가 이 PC의 SQLite DB에 저장됩니다.</p>
        </div>
        <div className="sidebar-footer"><span className="connection-dot" /> 로컬 엔진 준비됨 <span>v0.1</span></div>
      </aside>
      <main className="main-area">
        <header className="topbar">
          <div className="breadcrumb"><span>SiteScan</span><span className="breadcrumb-separator">/</span><strong>{viewLabels[view]}</strong></div>
          <div className="topbar-actions"><span className="topbar-local"><span className="connection-dot" /> 로컬 실행 중</span>
            <button type="button" className="theme-toggle" aria-label={`${theme === 'dark' ? '라이트' : '다크'} 테마로 전환`} onClick={() => setTheme((current) => current === 'dark' ? 'light' : 'dark')}><span>{theme === 'dark' ? '☼' : '☾'}</span><span>{theme === 'dark' ? '다크' : '라이트'}</span></button>
            <span className="avatar">SS</span>
          </div>
        </header>
        <div className="content-area">
          {view === 'New Scan' && <NewScanView activeJob={activeJob} events={events} eventError={streamError} onStarted={handleStarted} onStop={handleStop} onOpenExplorer={handleExplore} />}
          {view === 'Attack Scan' && <AttackScanView key={attackTargetId || 'attack'} initialAttackId={attackTargetId || undefined} />}
          {view === 'History' && <HistoryView refreshToken={historyVersion} onResume={handleResume} onExplore={handleExplore} onOpenAttack={handleOpenAttack} />}
          {view === 'Explorer' && <ExplorerView key={selectedScanId ?? 'no-scan'} scanId={selectedScanId} />}
          {view === 'Monitor' && (
            <MonitorView
              onOpenLive={(targetId) => {
                setLiveTargetId(targetId ?? '');
                setView('Live');
              }}
            />
          )}
          {view === 'Live' && <LiveWallboardView initialTargetId={liveTargetId || undefined} />}
        </div>
      </main>
    </div>
  );
}
