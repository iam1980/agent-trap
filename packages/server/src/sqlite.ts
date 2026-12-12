/**
 * SQLite storage using Node's built-in `node:sqlite` (no native addon, so the
 * image stays distroless and multi-arch).
 */
import { mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import { DatabaseSync, type StatementSync } from 'node:sqlite';
import {
  summarize,
  type CanaryRecord,
  type SessionRecord,
  type SessionSummary,
  type TrapStorage,
} from '@agent-trap/core';

const SCHEMA = `
CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY,
  tag TEXT NOT NULL,
  last_seen INTEGER NOT NULL,
  score INTEGER NOT NULL,
  data TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS sessions_tag ON sessions(tag);
CREATE INDEX IF NOT EXISTS sessions_last_seen ON sessions(last_seen);
CREATE TABLE IF NOT EXISTS canaries (
  core TEXT PRIMARY KEY,
  session_id TEXT NOT NULL,
  issued_at INTEGER NOT NULL,
  data TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS canaries_session ON canaries(session_id);
CREATE INDEX IF NOT EXISTS canaries_issued ON canaries(issued_at);
`;

export class SqliteStorage implements TrapStorage {
  private readonly db: DatabaseSync;
  private readonly st: Record<string, StatementSync>;

  constructor(path: string) {
    if (path !== ':memory:') mkdirSync(dirname(path), { recursive: true });
    this.db = new DatabaseSync(path);
    this.db.exec(
      'PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA busy_timeout = 5000;',
    );
    this.db.exec(SCHEMA);
    this.st = {
      getSession: this.db.prepare('SELECT data FROM sessions WHERE id = ?'),
      putSession: this.db.prepare(
        'INSERT INTO sessions (id, tag, last_seen, score, data) VALUES (?, ?, ?, ?, ?) ' +
          'ON CONFLICT(id) DO UPDATE SET tag = excluded.tag, last_seen = excluded.last_seen, score = excluded.score, data = excluded.data',
      ),
      byTag: this.db.prepare(
        'SELECT id FROM sessions WHERE tag = ? ORDER BY last_seen DESC LIMIT 1',
      ),
      list: this.db.prepare(
        'SELECT data FROM sessions WHERE score >= ? ORDER BY last_seen DESC LIMIT ? OFFSET ?',
      ),
      putCanary: this.db.prepare(
        'INSERT INTO canaries (core, session_id, issued_at, data) VALUES (?, ?, ?, ?) ' +
          'ON CONFLICT(core) DO UPDATE SET data = excluded.data',
      ),
      getCanary: this.db.prepare('SELECT data FROM canaries WHERE core = ?'),
      listCanaries: this.db.prepare(
        'SELECT data FROM canaries WHERE session_id = ? ORDER BY issued_at',
      ),
      count: this.db.prepare('SELECT COUNT(*) AS n FROM sessions'),
    };
  }

  async getSession(id: string): Promise<SessionRecord | undefined> {
    const row = this.st.getSession!.get(id) as { data: string } | undefined;
    return row ? (JSON.parse(row.data) as SessionRecord) : undefined;
  }

  async putSession(s: SessionRecord): Promise<void> {
    this.st.putSession!.run(s.id, s.tag, s.lastSeenAt, s.score.value, JSON.stringify(s));
  }

  async findSessionByTag(tag: string): Promise<string | undefined> {
    const row = this.st.byTag!.get(tag) as { id: string } | undefined;
    return row?.id;
  }

  async listSessions(
    opts: { limit?: number; offset?: number; minScore?: number } = {},
  ): Promise<SessionSummary[]> {
    const { limit = 100, offset = 0, minScore = 0 } = opts;
    const rows = this.st.list!.all(minScore, Math.min(limit, 1000), offset) as { data: string }[];
    return rows.map((r) => summarize(JSON.parse(r.data) as SessionRecord));
  }

  async putCanary(c: CanaryRecord): Promise<void> {
    this.st.putCanary!.run(c.core, c.sessionId, c.issuedAt, JSON.stringify(c));
  }

  async getCanary(core: string): Promise<CanaryRecord | undefined> {
    const row = this.st.getCanary!.get(core) as { data: string } | undefined;
    return row ? (JSON.parse(row.data) as CanaryRecord) : undefined;
  }

  async listCanaries(sessionId: string): Promise<CanaryRecord[]> {
    const rows = this.st.listCanaries!.all(sessionId) as { data: string }[];
    return rows.map((r) => JSON.parse(r.data) as CanaryRecord);
  }

  sessionCount(): number {
    return Number((this.st.count!.get() as { n: number }).n);
  }

  /** Drop data older than the retention window and cap the session count. */
  prune(
    now: number,
    retentionMs: number,
    maxSessions: number,
  ): { sessions: number; canaries: number } {
    const cutoff = now - retentionMs;
    const s1 = this.db.prepare('DELETE FROM sessions WHERE last_seen < ?').run(cutoff).changes;
    const s2 = this.db
      .prepare(
        'DELETE FROM sessions WHERE id IN (SELECT id FROM sessions ORDER BY last_seen DESC LIMIT -1 OFFSET ?)',
      )
      .run(maxSessions).changes;
    const c = this.db.prepare('DELETE FROM canaries WHERE issued_at < ?').run(cutoff).changes;
    return { sessions: Number(s1) + Number(s2), canaries: Number(c) };
  }

  close(): void {
    this.db.close();
  }
}
