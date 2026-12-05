import { mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import { DatabaseSync, type SQLOutputValue } from 'node:sqlite';
import type { MonitorCheckRecord, MonitorLogQuery, MonitorTarget } from './monitor-types.js';

const SCHEMA = `
CREATE TABLE IF NOT EXISTS monitor_targets (
  id                 TEXT PRIMARY KEY,
  name               TEXT NOT NULL,
  url                TEXT NOT NULL,
  interval_sec       INTEGER NOT NULL,
  timeout_ms         INTEGER NOT NULL,
  allow_private_hosts INTEGER NOT NULL,
  expected_keyword   TEXT,
  paused             INTEGER NOT NULL DEFAULT 0,
  created_at         TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS monitor_checks (
  id              TEXT PRIMARY KEY,
  target_id       TEXT NOT NULL REFERENCES monitor_targets(id) ON DELETE CASCADE,
  checked_at      TEXT NOT NULL,
  status_code     INTEGER NOT NULL,
  healthy         INTEGER NOT NULL,
  duration_ms     INTEGER NOT NULL,
  final_url       TEXT NOT NULL,
  title           TEXT,
  h1              TEXT,
  preview_text    TEXT,
  body_bytes      INTEGER NOT NULL,
  frame_blocked   INTEGER NOT NULL,
  keyword_matched INTEGER,
  error           TEXT,
  error_code      TEXT
);
CREATE INDEX IF NOT EXISTS monitor_checks_target_time
  ON monitor_checks(target_id, checked_at DESC);
CREATE INDEX IF NOT EXISTS monitor_checks_target_health_time
  ON monitor_checks(target_id, healthy, checked_at DESC);

CREATE TABLE IF NOT EXISTS monitor_snapshots (
  target_id  TEXT PRIMARY KEY REFERENCES monitor_targets(id) ON DELETE CASCADE,
  html       TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS monitor_screenshots (
  target_id  TEXT PRIMARY KEY REFERENCES monitor_targets(id) ON DELETE CASCADE,
  png        BLOB NOT NULL,
  updated_at TEXT NOT NULL
);
`;

type SqlRow = Record<string, SQLOutputValue>;

function text(row: SqlRow, column: string): string {
  const value = row[column];
  if (typeof value !== 'string') throw new Error(`Corrupt monitor row: "${column}" is not text`);
  return value;
}

function number(row: SqlRow, column: string): number {
  const value = row[column];
  if (typeof value !== 'number') throw new Error(`Corrupt monitor row: "${column}" is not a number`);
  return value;
}

function optionalText(row: SqlRow, column: string): string | undefined {
  const value = row[column];
  if (value === null) return undefined;
  if (typeof value !== 'string') throw new Error(`Corrupt monitor row: "${column}" is not text`);
  return value;
}

function optionalBoolean(row: SqlRow, column: string): boolean | undefined {
  const value = row[column];
  if (value === null) return undefined;
  if (typeof value !== 'number') throw new Error(`Corrupt monitor row: "${column}" is not a number`);
  return value !== 0;
}

function mapTarget(row: SqlRow): MonitorTarget {
  const expectedKeyword = optionalText(row, 'expected_keyword');
  return {
    id: text(row, 'id'),
    name: text(row, 'name'),
    url: text(row, 'url'),
    intervalSec: number(row, 'interval_sec'),
    timeoutMs: number(row, 'timeout_ms'),
    allowPrivateHosts: number(row, 'allow_private_hosts') !== 0,
    ...(expectedKeyword === undefined ? {} : { expectedKeyword }),
    paused: number(row, 'paused') !== 0,
    createdAt: text(row, 'created_at'),
  };
}

function mapCheck(row: SqlRow): MonitorCheckRecord {
  const title = optionalText(row, 'title');
  const h1 = optionalText(row, 'h1');
  const previewText = optionalText(row, 'preview_text');
  const keywordMatched = optionalBoolean(row, 'keyword_matched');
  const error = optionalText(row, 'error');
  const errorCode = optionalText(row, 'error_code');
  return {
    id: text(row, 'id'),
    targetId: text(row, 'target_id'),
    checkedAt: text(row, 'checked_at'),
    statusCode: number(row, 'status_code'),
    healthy: number(row, 'healthy') !== 0,
    durationMs: number(row, 'duration_ms'),
    finalUrl: text(row, 'final_url'),
    ...(title === undefined ? {} : { title }),
    ...(h1 === undefined ? {} : { h1 }),
    ...(previewText === undefined ? {} : { previewText }),
    bodyBytes: number(row, 'body_bytes'),
    frameBlocked: number(row, 'frame_blocked') !== 0,
    ...(keywordMatched === undefined ? {} : { keywordMatched }),
    ...(error === undefined ? {} : { error }),
    ...(errorCode === undefined ? {} : { errorCode }),
  };
}

export class MonitorStore {
  private db: DatabaseSync | undefined;

  constructor(dbPath: string) {
    if (dbPath !== ':memory:' && dbPath !== '') mkdirSync(dirname(dbPath), { recursive: true });
    const db = new DatabaseSync(dbPath);
    try {
      db.exec('PRAGMA journal_mode = DELETE;');
      db.exec('PRAGMA synchronous = NORMAL;');
      db.exec('PRAGMA foreign_keys = ON;');
      db.exec(SCHEMA);
    } catch (error) {
      db.close();
      throw error;
    }
    this.db = db;
  }

  private database(): DatabaseSync {
    if (!this.db) throw new Error('MonitorStore is closed');
    return this.db;
  }

  addTarget(target: MonitorTarget): void {
    this.database().prepare(
      `INSERT INTO monitor_targets
        (id, name, url, interval_sec, timeout_ms, allow_private_hosts, expected_keyword, paused, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(
      target.id,
      target.name,
      target.url,
      target.intervalSec,
      target.timeoutMs,
      target.allowPrivateHosts ? 1 : 0,
      target.expectedKeyword ?? null,
      target.paused ? 1 : 0,
      target.createdAt,
    );
  }

  getTarget(id: string): MonitorTarget | undefined {
    const row = this.database().prepare('SELECT * FROM monitor_targets WHERE id = ?').get(id);
    return row === undefined ? undefined : mapTarget(row);
  }

  listTargets(): MonitorTarget[] {
    return this.database().prepare('SELECT * FROM monitor_targets ORDER BY created_at, rowid').all().map(mapTarget);
  }

  setPaused(id: string, paused: boolean): MonitorTarget | undefined {
    const result = this.database().prepare('UPDATE monitor_targets SET paused = ? WHERE id = ?')
      .run(paused ? 1 : 0, id);
    if (result.changes === 0 || result.changes === 0n) return undefined;
    return this.getTarget(id);
  }

  setIntervalSec(id: string, intervalSec: number): MonitorTarget | undefined {
    const result = this.database().prepare('UPDATE monitor_targets SET interval_sec = ? WHERE id = ?')
      .run(intervalSec, id);
    if (result.changes === 0 || result.changes === 0n) return undefined;
    return this.getTarget(id);
  }

  setAllIntervalSec(intervalSec: number): number {
    const result = this.database().prepare('UPDATE monitor_targets SET interval_sec = ?').run(intervalSec);
    return Number(result.changes);
  }

  deleteTarget(id: string): boolean {
    const result = this.database().prepare('DELETE FROM monitor_targets WHERE id = ?').run(id);
    return result.changes !== 0 && result.changes !== 0n;
  }

  saveCheck(check: MonitorCheckRecord): void {
    const db = this.database();
    db.prepare(
      `INSERT INTO monitor_checks
        (id, target_id, checked_at, status_code, healthy, duration_ms, final_url, title, h1,
         preview_text, body_bytes, frame_blocked, keyword_matched, error, error_code)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(
      check.id,
      check.targetId,
      check.checkedAt,
      check.statusCode,
      check.healthy ? 1 : 0,
      check.durationMs,
      check.finalUrl,
      check.title ?? null,
      check.h1 ?? null,
      check.previewText ?? null,
      check.bodyBytes,
      check.frameBlocked ? 1 : 0,
      check.keywordMatched === undefined ? null : check.keywordMatched ? 1 : 0,
      check.error ?? null,
      check.errorCode ?? null,
    );
  }

  listRecentChecks(targetId: string): MonitorCheckRecord[] {
    return this.database().prepare(
      'SELECT * FROM monitor_checks WHERE target_id = ? ORDER BY checked_at DESC, rowid DESC LIMIT 60',
    ).all(targetId).map(mapCheck);
  }

  queryChecks(targetId: string, query: MonitorLogQuery = {}): {
    totalCount: number;
    downCount: number;
    avgDurationMs: number;
    logs: MonitorCheckRecord[];
  } {
    const db = this.database();
    const clauses: string[] = ['target_id = ?'];
    const params: Array<string | number> = [targetId];

    if (query.from) {
      clauses.push('checked_at >= ?');
      params.push(query.from);
    }
    if (query.to) {
      clauses.push('checked_at <= ?');
      params.push(query.to);
    }
    switch (query.status) {
      case 'down':
        clauses.push('healthy = 0');
        break;
      case 'ok':
        clauses.push('healthy = 1');
        break;
      case '4xx':
        clauses.push('status_code >= 400 AND status_code < 500');
        break;
      case '5xx':
        clauses.push('status_code >= 500 AND status_code < 600');
        break;
      case 'err':
        clauses.push('(status_code = 0 OR error IS NOT NULL)');
        break;
      default:
        break;
    }

    const where = clauses.join(' AND ');
    const summaryRow = db.prepare(
      `SELECT
         COUNT(*) AS total_count,
         SUM(CASE WHEN healthy = 0 THEN 1 ELSE 0 END) AS down_count,
         AVG(duration_ms) AS avg_duration
       FROM monitor_checks
       WHERE ${where}`,
    ).get(...params) as SqlRow | undefined;

    const totalCount = typeof summaryRow?.total_count === 'number' ? summaryRow.total_count : 0;
    const downCount = typeof summaryRow?.down_count === 'number' ? summaryRow.down_count : 0;
    const avgDurationMs = typeof summaryRow?.avg_duration === 'number' ? Math.round(summaryRow.avg_duration) : 0;

    const limit = Math.min(2000, Math.max(1, Math.trunc(query.limit ?? 200)));
    const offset = Math.max(0, Math.trunc(query.offset ?? 0));
    const logs = db.prepare(
      `SELECT * FROM monitor_checks
       WHERE ${where}
       ORDER BY checked_at DESC, rowid DESC
       LIMIT ? OFFSET ?`,
    ).all(...params, limit, offset).map(mapCheck);

    return { totalCount, downCount, avgDurationMs, logs };
  }

  saveSnapshot(targetId: string, html: string, updatedAt: string): void {
    this.database().prepare(
      `INSERT INTO monitor_snapshots (target_id, html, updated_at) VALUES (?, ?, ?)
       ON CONFLICT(target_id) DO UPDATE SET html = excluded.html, updated_at = excluded.updated_at`,
    ).run(targetId, html, updatedAt);
  }

  getSnapshot(targetId: string): string | undefined {
    const row = this.database().prepare('SELECT html FROM monitor_snapshots WHERE target_id = ?').get(targetId);
    if (row === undefined) return undefined;
    return text(row, 'html');
  }

  saveScreenshot(targetId: string, png: Buffer, updatedAt: string): void {
    this.database().prepare(
      `INSERT INTO monitor_screenshots (target_id, png, updated_at) VALUES (?, ?, ?)
       ON CONFLICT(target_id) DO UPDATE SET png = excluded.png, updated_at = excluded.updated_at`,
    ).run(targetId, png, updatedAt);
  }

  getScreenshot(targetId: string): { png: Buffer; updatedAt: string } | undefined {
    const row = this.database().prepare('SELECT png, updated_at FROM monitor_screenshots WHERE target_id = ?').get(targetId);
    if (row === undefined) return undefined;
    const raw = row.png;
    if (!(raw instanceof Uint8Array)) return undefined;
    return {
      png: Buffer.from(raw.buffer, raw.byteOffset, raw.byteLength),
      updatedAt: text(row, 'updated_at'),
    };
  }

  getScreenshotUpdatedAt(targetId: string): string | undefined {
    const row = this.database().prepare('SELECT updated_at FROM monitor_screenshots WHERE target_id = ?').get(targetId);
    if (row === undefined) return undefined;
    return text(row, 'updated_at');
  }

  close(): void {
    const db = this.db;
    this.db = undefined;
    db?.close();
  }
}
