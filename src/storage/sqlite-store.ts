import { mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import type { SQLOutputValue } from 'node:sqlite';
import type {
  CrawlCheckpoint,
  IScanStore,
  PageRecord,
  ScanDiff,
  ScanResult,
  ScanSession,
  ScanStatus,
} from '../types/index.js';
import {
  aggregateEndpoints,
  aggregateTechnologies,
  buildSummary,
  countPageErrors,
  diffResults,
  markBrokenLinks,
} from './aggregate.js';

const SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS sessions (
  scan_id       TEXT PRIMARY KEY,
  target_url    TEXT NOT NULL,
  status        TEXT NOT NULL,
  started_at    TEXT NOT NULL,
  finished_at   TEXT,
  config_json   TEXT NOT NULL,
  pages_crawled INTEGER NOT NULL DEFAULT 0,
  error_count   INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS pages (
  scan_id        TEXT NOT NULL,
  normalized_url TEXT NOT NULL,
  url            TEXT NOT NULL,
  depth          INTEGER NOT NULL,
  status_code    INTEGER NOT NULL,
  fetched_at     TEXT NOT NULL,
  seq            INTEGER NOT NULL,
  record_json    TEXT NOT NULL,
  PRIMARY KEY (scan_id, normalized_url)
);

CREATE TABLE IF NOT EXISTS checkpoints (
  scan_id         TEXT PRIMARY KEY,
  checkpoint_json TEXT NOT NULL,
  updated_at      TEXT NOT NULL
);
`;

type SqlRow = Record<string, SQLOutputValue>;

function readText(row: SqlRow, column: string): string {
  const value = row[column];
  if (typeof value !== 'string') {
    throw new Error(`Corrupt database row: column "${column}" is not text`);
  }
  return value;
}

function readNumber(row: SqlRow, column: string): number {
  const value = row[column];
  if (typeof value !== 'number') {
    throw new Error(`Corrupt database row: column "${column}" is not a number`);
  }
  return value;
}

function readOptionalText(row: SqlRow, column: string): string | undefined {
  const value = row[column];
  if (value === null) {
    return undefined;
  }
  if (typeof value !== 'string') {
    throw new Error(`Corrupt database row: column "${column}" is not text`);
  }
  return value;
}

/**
 * SQLite-backed implementation of `IScanStore` built on Node's built-in `node:sqlite`.
 *
 * The database is opened lazily by `init()` and must be released with `close()` so the
 * file handle is freed on Windows. Every method that touches the database throws an
 * explicit error when the store is closed or the referenced scan does not exist.
 */
export class SqliteScanStore implements IScanStore {
  private readonly dbPath: string;
  private db: DatabaseSync | undefined;

  constructor(dbPath: string) {
    this.dbPath = dbPath;
  }

  init(): void {
    if (this.db) {
      return;
    }
    if (this.dbPath !== ':memory:' && this.dbPath !== '') {
      mkdirSync(dirname(this.dbPath), { recursive: true });
    }
    const db = new DatabaseSync(this.dbPath);
    try {
      // DELETE keeps the journal short-lived so no -wal/-shm sidecar files linger next to
      // the database file after the process exits.
      db.exec('PRAGMA journal_mode = DELETE;');
      db.exec('PRAGMA synchronous = NORMAL;');
      db.exec(SCHEMA_SQL);
    } catch (error) {
      db.close();
      throw error;
    }
    this.db = db;
  }

  private database(): DatabaseSync {
    if (!this.db) {
      throw new Error('SqliteScanStore is not open: call init() before using the store');
    }
    return this.db;
  }

  createSession(session: ScanSession): void {
    const db = this.database();
    if (this.getSession(session.scanId) !== undefined) {
      throw new Error(`Scan already exists: ${session.scanId}`);
    }
    db.prepare(
      `INSERT INTO sessions (scan_id, target_url, status, started_at, finished_at, config_json, pages_crawled, error_count)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(
      session.scanId,
      session.targetUrl,
      session.status,
      session.startedAt,
      session.finishedAt ?? null,
      session.configJson,
      session.pagesCrawled,
      session.errorCount,
    );
  }

  updateSessionStatus(
    scanId: string,
    status: ScanStatus,
    pagesCrawled: number,
    errorCount: number,
    finishedAt?: string,
  ): void {
    const changes = this.database()
      .prepare(
        `UPDATE sessions
         SET status = ?, pages_crawled = ?, error_count = ?, finished_at = ?
         WHERE scan_id = ?`,
      )
      .run(status, pagesCrawled, errorCount, finishedAt ?? null, scanId).changes;
    if (changes === 0 || changes === 0n) {
      throw new Error(`Scan not found: ${scanId}`);
    }
  }

  getSession(scanId: string): ScanSession | undefined {
    const row = this.database()
      .prepare(
        `SELECT scan_id, target_url, status, started_at, finished_at, config_json, pages_crawled, error_count
         FROM sessions WHERE scan_id = ?`,
      )
      .get(scanId);
    return row === undefined ? undefined : toSession(row);
  }

  listSessions(): ScanSession[] {
    const rows = this.database()
      .prepare(
        `SELECT scan_id, target_url, status, started_at, finished_at, config_json, pages_crawled, error_count
         FROM sessions ORDER BY started_at DESC, rowid DESC`,
      )
      .all();
    return rows.map(toSession);
  }

  savePage(scanId: string, page: PageRecord): void {
    const db = this.database();
    this.requireSession(scanId);
    const seqRow = db.prepare('SELECT COALESCE(MAX(seq), 0) + 1 AS next_seq FROM pages WHERE scan_id = ?').get(scanId);
    const seq = seqRow === undefined ? 1 : readNumber(seqRow, 'next_seq');
    db.prepare(
      `INSERT OR REPLACE INTO pages (scan_id, normalized_url, url, depth, status_code, fetched_at, seq, record_json)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(scanId, page.normalizedUrl, page.url, page.depth, page.statusCode, page.fetchedAt, seq, JSON.stringify(page));
  }

  getPages(scanId: string): PageRecord[] {
    const rows = this.database()
      .prepare('SELECT record_json FROM pages WHERE scan_id = ? ORDER BY seq ASC')
      .all(scanId);
    return rows.map((row) => parseJson<PageRecord>(readText(row, 'record_json'), `page of scan ${scanId}`));
  }

  saveCheckpoint(scanId: string, checkpoint: CrawlCheckpoint): void {
    this.requireSession(scanId);
    this.database()
      .prepare(
        `INSERT OR REPLACE INTO checkpoints (scan_id, checkpoint_json, updated_at)
         VALUES (?, ?, ?)`,
      )
      .run(scanId, JSON.stringify(checkpoint), new Date().toISOString());
  }

  loadCheckpoint(scanId: string): CrawlCheckpoint | undefined {
    const row = this.database()
      .prepare('SELECT checkpoint_json FROM checkpoints WHERE scan_id = ?')
      .get(scanId);
    if (row === undefined) {
      return undefined;
    }
    const checkpoint = parseJson<CrawlCheckpoint>(readText(row, 'checkpoint_json'), `checkpoint of scan ${scanId}`);
    if (!Array.isArray(checkpoint.visited) || !Array.isArray(checkpoint.queue)) {
      throw new Error(`Corrupt checkpoint of scan ${scanId}: expected "visited" and "queue" arrays`);
    }
    return checkpoint;
  }

  buildScanResult(scanId: string): ScanResult {
    const session = this.getSession(scanId);
    if (session === undefined) {
      throw new Error(`Scan not found: ${scanId}`);
    }
    const { pages, brokenLinks } = markBrokenLinks(this.getPages(scanId));
    const findings = pages.flatMap((page) => page.findings);
    const endpoints = aggregateEndpoints(pages);
    const technologies = aggregateTechnologies(pages);
    return {
      session,
      summary: buildSummary(session, pages, brokenLinks, findings, endpoints, technologies),
      pages,
      findings,
      brokenLinks,
      endpoints,
      technologies,
    };
  }

  diffScans(baseScanId: string, targetScanId: string): ScanDiff {
    return diffResults(this.buildScanResult(baseScanId), this.buildScanResult(targetScanId), new Date().toISOString());
  }

  close(): void {
    const db = this.db;
    this.db = undefined;
    if (db) {
      db.close();
    }
  }

  private requireSession(scanId: string): void {
    const row = this.database().prepare('SELECT 1 AS present FROM sessions WHERE scan_id = ?').get(scanId);
    if (row === undefined) {
      throw new Error(`Scan not found: ${scanId}`);
    }
  }
}

function toSession(row: SqlRow): ScanSession {
  return {
    scanId: readText(row, 'scan_id'),
    targetUrl: readText(row, 'target_url'),
    status: readText(row, 'status') as ScanStatus,
    startedAt: readText(row, 'started_at'),
    finishedAt: readOptionalText(row, 'finished_at'),
    configJson: readText(row, 'config_json'),
    pagesCrawled: readNumber(row, 'pages_crawled'),
    errorCount: readNumber(row, 'error_count'),
  };
}

function parseJson<T>(text: string, description: string): T {
  try {
    return JSON.parse(text) as T;
  } catch (error) {
    throw new Error(`Corrupt stored JSON for ${description}: ${error instanceof Error ? error.message : String(error)}`);
  }
}

/** Creates a SQLite-backed scan store for the given database file (`':memory:'` for an in-memory database). */
export function createScanStore(dbPath: string): IScanStore {
  return new SqliteScanStore(dbPath);
}
