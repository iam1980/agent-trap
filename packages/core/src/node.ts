/**
 * Zero-config persistence for Node.js hosts (container, Express, `next start`).
 *
 * Node built-ins are looked up at runtime with `process.getBuiltinModule`, never
 * imported statically, so bundles for Workers / Edge stay clean: there these
 * helpers simply report that persistence is unavailable.
 */
import { newEpoch, summarize, type TrapStorage } from './storage.js';
import type {
  CanaryRecord,
  ChangeFeedPage,
  SessionChange,
  SessionRecord,
  SessionSummary,
} from './types.js';

// --- minimal structural types for the built-ins we use ----------------------

interface FsLike {
  existsSync(p: string): boolean;
  mkdirSync(p: string, o?: { recursive?: boolean; mode?: number }): unknown;
  readFileSync(p: string, enc: 'utf8'): string;
  writeFileSync(p: string, data: string, o?: { mode?: number; flag?: string }): void;
  chmodSync(p: string, mode: number): void;
  closeSync(fd: number): void;
  openSync(p: string, flags: string, mode?: number): number;
  statfsSync?(p: string): { bsize: number; blocks: number; bavail: number };
}
interface PathLike {
  join(...p: string[]): string;
  resolve(...p: string[]): string;
  dirname(p: string): string;
}
interface CryptoLike {
  randomBytes(n: number): { toString(enc: 'hex' | 'base64url'): string };
}
interface Stmt {
  get(...a: unknown[]): unknown;
  all(...a: unknown[]): unknown[];
  run(...a: unknown[]): { changes: number | bigint };
}
interface SqlDb {
  exec(sql: string): void;
  prepare(sql: string): Stmt;
  close(): void;
}
interface SqliteModule {
  DatabaseSync: new (path: string) => SqlDb;
}

/** A Node built-in, or undefined outside Node (Workers, Edge, browsers). */
export function nodeBuiltin<T>(name: string): T | undefined {
  const p = (globalThis as { process?: { getBuiltinModule?: (n: string) => unknown } }).process;
  try {
    return p?.getBuiltinModule?.(name) as T | undefined;
  } catch {
    return undefined;
  }
}

// --- SQLite storage ------------------------------------------------------------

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
CREATE TABLE IF NOT EXISTS meta (
  k TEXT PRIMARY KEY,
  v
);
`;

/** SQLite storage on Node's built-in `node:sqlite` (Node ≥ 22.13): no native addon. */
export class SqliteStorage implements TrapStorage {
  private readonly db: SqlDb;
  private readonly st: Record<string, Stmt>;
  private readonly epoch: string;

  constructor(path: string) {
    const sqlite = nodeBuiltin<SqliteModule>('node:sqlite');
    if (!sqlite)
      throw new Error('node:sqlite is not available in this runtime (needs Node >= 22.13)');
    if (path !== ':memory:') {
      const fs = nodeBuiltin<FsLike>('node:fs')!;
      const pathMod = nodeBuiltin<PathLike>('node:path')!;
      fs.mkdirSync(pathMod.dirname(path), { recursive: true, mode: 0o700 });
      // Create the file owner-only first: SQLite gives -wal/-shm the same mode.
      if (!fs.existsSync(path)) fs.closeSync(fs.openSync(path, 'a', 0o600));
      fs.chmodSync(path, 0o600);
    }
    this.db = new sqlite.DatabaseSync(path);
    this.db.exec(
      'PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA busy_timeout = 5000;',
    );
    this.db.exec(SCHEMA);
    this.migrate();
    this.epoch = (this.db.prepare("SELECT v FROM meta WHERE k = 'epoch'").get() as { v: string }).v;
    this.st = {
      getSession: this.db.prepare('SELECT data FROM sessions WHERE id = ?'),
      putSession: this.db.prepare(
        'INSERT INTO sessions (id, tag, last_seen, score, data, rev) VALUES (?, ?, ?, ?, ?, ?) ' +
          'ON CONFLICT(id) DO UPDATE SET tag = excluded.tag, last_seen = excluded.last_seen, score = excluded.score, data = excluded.data, rev = excluded.rev',
      ),
      nextRev: this.db.prepare(
        "UPDATE meta SET v = CAST(v AS INTEGER) + 1 WHERE k = 'rev' RETURNING v",
      ),
      changes: this.db.prepare('SELECT rev, data FROM sessions WHERE rev > ? ORDER BY rev LIMIT ?'),
      changesAfter: this.db.prepare('SELECT COUNT(*) AS n FROM sessions WHERE rev > ?'),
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

  /** Add what newer versions need to a database made by an older one. */
  private migrate(): void {
    const cols = this.db.prepare('PRAGMA table_info(sessions)').all() as { name: string }[];
    if (!cols.some((c) => c.name === 'rev')) {
      this.db.exec(
        'ALTER TABLE sessions ADD COLUMN rev INTEGER NOT NULL DEFAULT 0; UPDATE sessions SET rev = rowid;',
      );
    }
    this.db.exec('CREATE INDEX IF NOT EXISTS sessions_rev ON sessions(rev);');
    this.db.prepare("INSERT OR IGNORE INTO meta (k, v) VALUES ('epoch', ?)").run(newEpoch());
    this.db.exec(
      "INSERT OR IGNORE INTO meta (k, v) VALUES ('rev', (SELECT COALESCE(MAX(rev), 0) FROM sessions));",
    );
  }

  async putSession(s: SessionRecord): Promise<void> {
    // One transaction, so the revision order is the commit order even with
    // several processes on the same file.
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const rev = Number((this.st.nextRev!.get() as { v: number }).v);
      this.st.putSession!.run(s.id, s.tag, s.lastSeenAt, s.score.value, JSON.stringify(s), rev);
      this.db.exec('COMMIT');
    } catch (e) {
      this.db.exec('ROLLBACK');
      throw e;
    }
  }

  async listChanges(after: number, limit: number): Promise<ChangeFeedPage> {
    const n = Math.min(Math.max(1, Math.floor(limit)), 1000);
    const rows = this.st.changes!.all(Math.max(0, after), n + 1) as {
      rev: number;
      data: string;
    }[];
    const page = rows.slice(0, n);
    const changes: SessionChange[] = page.map((r) => ({
      ...summarize(JSON.parse(r.data) as SessionRecord),
      rev: Number(r.rev),
    }));
    const cursor = changes.length ? changes[changes.length - 1]!.rev : Math.max(after, 0);
    const more = rows.length > n;
    const remaining = more ? Number((this.st.changesAfter!.get(cursor) as { n: number }).n) : 0;
    return { epoch: this.epoch, cursor, changes, more, remaining };
  }

  /** The epoch is random, made with the database and kept in it. */
  async installId(): Promise<string> {
    return this.epoch;
  }

  async findSessionByTag(tag: string): Promise<string | undefined> {
    const row = this.st.byTag!.get(tag) as { id: string } | undefined;
    return row?.id;
  }

  async listSessions(
    opts: { limit?: number; offset?: number; minScore?: number } = {},
  ): Promise<SessionSummary[]> {
    const limit = Math.min(Math.max(1, Math.floor(opts.limit ?? 100)), 1000);
    const offset = Math.max(0, Math.floor(opts.offset ?? 0));
    const rows = this.st.list!.all(opts.minScore ?? 0, limit, offset) as { data: string }[];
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

// --- disk -------------------------------------------------------------------------

export interface DiskUsage {
  totalBytes: number;
  freeBytes: number;
  /** Free space as a whole percentage of the filesystem. */
  freePct: number;
}

/** Size and free space of the filesystem holding `path`, or undefined where it cannot be read. */
export function diskUsage(path: string): DiskUsage | undefined {
  const fs = nodeBuiltin<FsLike>('node:fs');
  try {
    const s = fs?.statfsSync?.(path);
    if (!s || !s.blocks) return undefined;
    const totalBytes = s.blocks * s.bsize;
    const freeBytes = s.bavail * s.bsize;
    return { totalBytes, freeBytes, freePct: Math.round((freeBytes / totalBytes) * 100) };
  } catch {
    return undefined;
  }
}

// --- persisted secrets ------------------------------------------------------------

export interface PersistedState {
  /** Directory used, or undefined if nothing could be persisted. */
  dir?: string;
  secret?: string;
  adminToken?: string;
  /** Read-only API token for the optional fleet hub. */
  hubToken?: string;
  storage?: SqliteStorage;
  /** Values created on this start (first run), e.g. to print the admin token once. */
  created: ('secret' | 'adminToken' | 'hubToken')[];
}

/**
 * Read or create `<dir>/secret`, `<dir>/admin-token`, `<dir>/hub-token` (read-only
 * API access for the optional fleet hub) and `<dir>/agent-trap.db`.
 * Everything is owner-only; the directory gets a `.gitignore` so it is never
 * committed by accident. Any part that cannot be created is left undefined.
 */
export function loadPersistedState(dir: string, want: { storage?: boolean } = {}): PersistedState {
  const fs = nodeBuiltin<FsLike>('node:fs');
  const path = nodeBuiltin<PathLike>('node:path');
  const crypto = nodeBuiltin<CryptoLike>('node:crypto');
  const state: PersistedState = { created: [] };
  if (!fs || !path || !crypto) return state;
  const abs = path.resolve(dir);
  try {
    fs.mkdirSync(abs, { recursive: true, mode: 0o700 });
    const gi = path.join(abs, '.gitignore');
    if (!fs.existsSync(gi))
      fs.writeFileSync(gi, '# agent-trap runtime data (secrets, database): never commit\n*\n');
  } catch {
    return state; // read-only filesystem (e.g. serverless): fall back to memory
  }
  state.dir = abs;
  const value = (
    file: string,
    make: () => string,
    kind: 'secret' | 'adminToken' | 'hubToken',
  ): string | undefined => {
    const p = path.join(abs, file);
    try {
      if (fs.existsSync(p)) {
        const v = fs.readFileSync(p, 'utf8').trim();
        if (v.length >= 16) return v;
      }
      const v = make();
      fs.writeFileSync(p, `${v}\n`, { mode: 0o600 });
      state.created.push(kind);
      return v;
    } catch {
      return undefined;
    }
  };
  const secret = value('secret', () => crypto.randomBytes(32).toString('hex'), 'secret');
  if (secret) state.secret = secret;
  const token = value(
    'admin-token',
    () => crypto.randomBytes(24).toString('base64url'),
    'adminToken',
  );
  if (token) state.adminToken = token;
  const hub = value('hub-token', () => crypto.randomBytes(24).toString('base64url'), 'hubToken');
  if (hub) state.hubToken = hub;
  if (want.storage) {
    try {
      state.storage = new SqliteStorage(path.join(abs, 'agent-trap.db'));
    } catch {
      /* node:sqlite unavailable: caller falls back to memory */
    }
  }
  return state;
}
