/**
 * Cloudflare storage backends. The binding interfaces are declared structurally
 * so this package does not depend on @cloudflare/workers-types.
 */
import {
  newEpoch,
  summarize,
  type ChangeFeedPage,
  type CanaryRecord,
  type SessionRecord,
  type SessionSummary,
  type TrapStorage,
} from '@agent-trap/core';

// --- D1 ---------------------------------------------------------------------------

export interface D1PreparedStatementLike {
  bind(...values: unknown[]): D1PreparedStatementLike;
  first<T = Record<string, unknown>>(): Promise<T | null>;
  all<T = Record<string, unknown>>(): Promise<{ results: T[] }>;
  run(): Promise<unknown>;
}
export interface D1DatabaseLike {
  prepare(sql: string): D1PreparedStatementLike;
  batch(statements: D1PreparedStatementLike[]): Promise<unknown[]>;
}

const D1_SCHEMA = [
  'CREATE TABLE IF NOT EXISTS at_sessions (id TEXT PRIMARY KEY, tag TEXT NOT NULL, last_seen INTEGER NOT NULL, score INTEGER NOT NULL, data TEXT NOT NULL, rev INTEGER NOT NULL DEFAULT 0)',
  'CREATE INDEX IF NOT EXISTS at_sessions_tag ON at_sessions(tag)',
  'CREATE INDEX IF NOT EXISTS at_sessions_last_seen ON at_sessions(last_seen)',
  'CREATE TABLE IF NOT EXISTS at_canaries (core TEXT PRIMARY KEY, session_id TEXT NOT NULL, issued_at INTEGER NOT NULL, data TEXT NOT NULL)',
  'CREATE INDEX IF NOT EXISTS at_canaries_session ON at_canaries(session_id)',
  // Change feed: `rev` counter and the store's epoch (a new database is a new epoch).
  'CREATE TABLE IF NOT EXISTS at_meta (k TEXT PRIMARY KEY, v TEXT NOT NULL)',
];

/** Tables created before the change feed get the `rev` column; existing rows join the feed. */
const D1_FEED = [
  'CREATE INDEX IF NOT EXISTS at_sessions_rev ON at_sessions(rev)',
  "INSERT OR IGNORE INTO at_meta (k, v) VALUES ('epoch', ?)",
  "INSERT OR IGNORE INTO at_meta (k, v) VALUES ('rev', '0')",
  "UPDATE at_sessions SET rev = rowid + CAST((SELECT v FROM at_meta WHERE k = 'rev') AS INTEGER) WHERE rev = 0",
  "UPDATE at_meta SET v = CAST(MAX(CAST(v AS INTEGER), (SELECT COALESCE(MAX(rev), 0) FROM at_sessions)) AS TEXT) WHERE k = 'rev'",
];

/** Recommended Worker storage: strongly consistent, SQL, cheap writes. */
export class D1Storage implements TrapStorage {
  private ready?: Promise<unknown>;
  constructor(private readonly db: D1DatabaseLike) {}

  private init(): Promise<unknown> {
    this.ready ??= (async () => {
      await this.db.batch(D1_SCHEMA.map((s) => this.db.prepare(s)));
      try {
        await this.db
          .prepare('ALTER TABLE at_sessions ADD COLUMN rev INTEGER NOT NULL DEFAULT 0')
          .run();
      } catch {
        /* already there */
      }
      await this.db.batch(
        D1_FEED.map((s) =>
          s.includes('?') ? this.db.prepare(s).bind(newEpoch()) : this.db.prepare(s),
        ),
      );
    })().catch((e: unknown) => {
      this.ready = undefined;
      throw e;
    });
    return this.ready;
  }

  async getSession(id: string) {
    await this.init();
    const row = await this.db
      .prepare('SELECT data FROM at_sessions WHERE id = ?')
      .bind(id)
      .first<{ data: string }>();
    return row ? (JSON.parse(row.data) as SessionRecord) : undefined;
  }

  async putSession(s: SessionRecord) {
    await this.init();
    // A batch is one transaction: every write gets the next revision, in commit order.
    await this.db.batch([
      this.db.prepare(
        "UPDATE at_meta SET v = CAST(CAST(v AS INTEGER) + 1 AS TEXT) WHERE k = 'rev'",
      ),
      this.db
        .prepare(
          "INSERT INTO at_sessions (id, tag, last_seen, score, data, rev) VALUES (?, ?, ?, ?, ?, (SELECT CAST(v AS INTEGER) FROM at_meta WHERE k = 'rev')) ON CONFLICT(id) DO UPDATE SET tag = excluded.tag, last_seen = excluded.last_seen, score = excluded.score, data = excluded.data, rev = excluded.rev",
        )
        .bind(s.id, s.tag, s.lastSeenAt, s.score.value, JSON.stringify(s)),
    ]);
  }

  /** Sessions written after revision `after`, oldest change first (the fleet hub reads this). */
  async listChanges(after: number, limit: number): Promise<ChangeFeedPage> {
    await this.init();
    const n = Math.min(Math.max(1, Math.floor(limit)), 1000);
    const from = Math.max(0, after);
    const [meta, rows] = await Promise.all([
      this.db.prepare("SELECT v FROM at_meta WHERE k = 'epoch'").first<{ v: string }>(),
      this.db
        .prepare('SELECT rev, data FROM at_sessions WHERE rev > ? ORDER BY rev LIMIT ?')
        .bind(from, n + 1)
        .all<{ rev: number; data: string }>(),
    ]);
    const page = rows.results.slice(0, n);
    const changes = page.map((r) => ({
      ...summarize(JSON.parse(r.data) as SessionRecord),
      rev: Number(r.rev),
    }));
    const cursor = changes.length ? changes[changes.length - 1]!.rev : from;
    const more = rows.results.length > n;
    const remaining = more
      ? Number(
          (
            await this.db
              .prepare('SELECT COUNT(*) AS n FROM at_sessions WHERE rev > ?')
              .bind(cursor)
              .first<{ n: number }>()
          )?.n ?? 0,
        )
      : 0;
    return { epoch: meta?.v ?? '', cursor, changes, more, remaining };
  }

  /** The epoch is random, made with the database and kept in it. */
  async installId(): Promise<string> {
    await this.init();
    const row = await this.db
      .prepare("SELECT v FROM at_meta WHERE k = 'epoch'")
      .first<{ v: string }>();
    return row?.v ?? '';
  }

  async findSessionByTag(tag: string) {
    await this.init();
    const row = await this.db
      .prepare('SELECT id FROM at_sessions WHERE tag = ? ORDER BY last_seen DESC LIMIT 1')
      .bind(tag)
      .first<{ id: string }>();
    return row?.id;
  }

  async listSessions(
    opts: { limit?: number; offset?: number; minScore?: number } = {},
  ): Promise<SessionSummary[]> {
    await this.init();
    const { limit = 100, offset = 0, minScore = 0 } = opts;
    const { results } = await this.db
      .prepare(
        'SELECT data FROM at_sessions WHERE score >= ? ORDER BY last_seen DESC LIMIT ? OFFSET ?',
      )
      .bind(minScore, Math.min(limit, 1000), offset)
      .all<{ data: string }>();
    return results.map((r) => summarize(JSON.parse(r.data) as SessionRecord));
  }

  async putCanary(c: CanaryRecord) {
    await this.init();
    await this.db
      .prepare(
        'INSERT INTO at_canaries (core, session_id, issued_at, data) VALUES (?, ?, ?, ?) ON CONFLICT(core) DO UPDATE SET data = excluded.data',
      )
      .bind(c.core, c.sessionId, c.issuedAt, JSON.stringify(c))
      .run();
  }

  async getCanary(core: string) {
    await this.init();
    const row = await this.db
      .prepare('SELECT data FROM at_canaries WHERE core = ?')
      .bind(core)
      .first<{ data: string }>();
    return row ? (JSON.parse(row.data) as CanaryRecord) : undefined;
  }

  async listCanaries(sessionId: string) {
    await this.init();
    const { results } = await this.db
      .prepare('SELECT data FROM at_canaries WHERE session_id = ? ORDER BY issued_at')
      .bind(sessionId)
      .all<{ data: string }>();
    return results.map((r) => JSON.parse(r.data) as CanaryRecord);
  }

  /** Delete data older than the retention window (call from a cron trigger). */
  async prune(now: number, retentionMs: number): Promise<void> {
    await this.init();
    const cutoff = now - retentionMs;
    await this.db.batch([
      this.db.prepare('DELETE FROM at_sessions WHERE last_seen < ?').bind(cutoff),
      this.db.prepare('DELETE FROM at_canaries WHERE issued_at < ?').bind(cutoff),
    ]);
  }
}

// --- KV ---------------------------------------------------------------------------

export interface KVNamespaceLike {
  get(key: string, type: 'text'): Promise<string | null>;
  put(
    key: string,
    value: string,
    opts?: { expirationTtl?: number; metadata?: unknown },
  ): Promise<void>;
  list(opts?: { prefix?: string; cursor?: string; limit?: number }): Promise<{
    keys: { name: string; metadata?: unknown }[];
    list_complete: boolean;
    cursor?: string;
  }>;
}

/**
 * KV storage. Works, but KV is eventually consistent and limits writes to the
 * same key (~1/s), so fast bursts may drop session updates. Prefer D1.
 */
export class KVStorage implements TrapStorage {
  private readonly ttl: number;
  constructor(
    private readonly kv: KVNamespaceLike,
    opts: { retentionDays?: number; onError?: (e: unknown) => void } = {},
  ) {
    this.ttl = Math.max(60, Math.round((opts.retentionDays ?? 30) * 86_400));
    this.onError = opts.onError ?? ((e) => console.error('agent-trap KV:', e));
  }
  private readonly onError: (e: unknown) => void;

  private async json<T>(key: string): Promise<T | undefined> {
    const v = await this.kv.get(key, 'text');
    return v ? (JSON.parse(v) as T) : undefined;
  }

  private async put(key: string, value: string, metadata?: unknown) {
    try {
      await this.kv.put(key, value, { expirationTtl: this.ttl, ...(metadata ? { metadata } : {}) });
    } catch (e) {
      this.onError(e); // e.g. 429 on rapid writes to one key: drop, never fail the request
    }
  }

  getSession(id: string) {
    return this.json<SessionRecord>(`s:${id}`);
  }

  async putSession(s: SessionRecord) {
    const summary = summarize(s);
    summary.userAgent = summary.userAgent.slice(0, 200);
    await this.put(`s:${s.id}`, JSON.stringify(s), summary);
    await this.put(`t:${s.tag}`, s.id);
  }

  /** KV has no atomic create: isolates racing on the very first request may briefly differ. */
  async installId(): Promise<string> {
    const found = await this.kv.get('install', 'text');
    if (found) return found;
    const id = newEpoch();
    await this.kv.put('install', id); // no expiry: it outlives the retention window
    return id;
  }

  async findSessionByTag(tag: string) {
    return (await this.kv.get(`t:${tag}`, 'text')) ?? undefined;
  }

  async listSessions(opts: { limit?: number; offset?: number; minScore?: number } = {}) {
    const { limit = 100, offset = 0, minScore = 0 } = opts;
    const all: SessionSummary[] = [];
    let cursor: string | undefined;
    for (let page = 0; page < 5; page++) {
      const res = await this.kv.list({ prefix: 's:', limit: 1000, ...(cursor ? { cursor } : {}) });
      for (const k of res.keys) if (k.metadata) all.push(k.metadata as SessionSummary);
      if (res.list_complete || !res.cursor) break;
      cursor = res.cursor;
    }
    return all
      .filter((s) => s.score >= minScore)
      .sort((a, b) => b.lastSeenAt - a.lastSeenAt)
      .slice(offset, offset + limit);
  }

  async putCanary(c: CanaryRecord) {
    await this.put(`c:${c.core}`, JSON.stringify(c));
    await this.put(`cs:${c.sessionId}:${String(c.issuedAt).padStart(15, '0')}:${c.core}`, c.core);
  }

  getCanary(core: string) {
    return this.json<CanaryRecord>(`c:${core}`);
  }

  async listCanaries(sessionId: string) {
    const res = await this.kv.list({ prefix: `cs:${sessionId}:`, limit: 1000 });
    const out: CanaryRecord[] = [];
    for (const k of res.keys) {
      const c = await this.getCanary(k.name.slice(k.name.lastIndexOf(':') + 1));
      if (c) out.push(c);
    }
    return out;
  }
}
