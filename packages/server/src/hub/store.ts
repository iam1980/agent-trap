/**
 * The hub's own SQLite store: what it has read from every sensor (session
 * summaries, recent requests, issued canaries, markers seen), the live event
 * feed, and per-sensor sync state (change-feed epoch and cursor, health).
 */
import { chmodSync, closeSync, existsSync, mkdirSync, openSync, statSync } from 'node:fs';
import { dirname } from 'node:path';
import { DatabaseSync, type StatementSync } from 'node:sqlite';
import type { IntelSource } from './intel.js';

/** Requests kept per session (newest). */
export const MAX_REQUESTS_PER_SESSION = 500;
/** Events kept in the live feed (newest). */
export const MAX_EVENTS = 50_000;

const SCHEMA = `
CREATE TABLE IF NOT EXISTS sensor_state (
  name TEXT PRIMARY KEY,
  epoch TEXT,
  cursor INTEGER NOT NULL DEFAULT 0,
  health TEXT,
  last_ok INTEGER,
  last_error TEXT,
  last_error_at INTEGER,
  last_contact INTEGER
);
-- Disk samples, at most one per sensor every SAMPLE_EVERY_MS, for the time-left estimate.
CREATE TABLE IF NOT EXISTS health_samples (
  sensor TEXT NOT NULL,
  ts INTEGER NOT NULL,
  free_bytes INTEGER NOT NULL,
  total_bytes INTEGER NOT NULL,
  PRIMARY KEY (sensor, ts)
);
-- Every "needs your eyes" condition the hub has raised, kept after it clears.
CREATE TABLE IF NOT EXISTS alerts (
  key TEXT PRIMARY KEY,
  type TEXT NOT NULL,
  sensor TEXT,
  title TEXT NOT NULL,
  body TEXT NOT NULL,
  data TEXT NOT NULL,
  first_at INTEGER NOT NULL,
  last_at INTEGER NOT NULL,
  cleared_at INTEGER
);
CREATE TABLE IF NOT EXISTS sessions (
  sensor TEXT NOT NULL,
  id TEXT NOT NULL,
  summary TEXT NOT NULL,
  extra TEXT,
  category TEXT NOT NULL,
  ip TEXT,
  created_at INTEGER NOT NULL,
  last_seen INTEGER NOT NULL,
  tokens INTEGER NOT NULL DEFAULT 0,
  req_next INTEGER NOT NULL DEFAULT 0,
  canary_reuse INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (sensor, id)
);
CREATE INDEX IF NOT EXISTS sessions_last_seen ON sessions(last_seen);
CREATE INDEX IF NOT EXISTS sessions_created ON sessions(created_at);
-- Tokens each sensor's sessions gained, per minute of the session's last activity: the
-- "tokens per hour" rate without asking the traps for anything new.
CREATE TABLE IF NOT EXISTS token_ticks (
  sensor TEXT NOT NULL,
  minute INTEGER NOT NULL,
  tokens INTEGER NOT NULL,
  PRIMARY KEY (sensor, minute)
);
CREATE TABLE IF NOT EXISTS requests (
  sensor TEXT NOT NULL,
  session TEXT NOT NULL,
  idx INTEGER NOT NULL,
  ts INTEGER NOT NULL,
  data TEXT NOT NULL,
  PRIMARY KEY (sensor, session, idx)
);
CREATE INDEX IF NOT EXISTS requests_ts ON requests(ts);
CREATE TABLE IF NOT EXISTS events (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  ts INTEGER NOT NULL,
  sensor TEXT NOT NULL,
  session TEXT,
  type TEXT NOT NULL,
  category TEXT,
  data TEXT NOT NULL
);
-- Keyed by sensor too: traps before 0.6.5 with a shared secret gave one visitor (same IP
-- and user agent) the same session id, and so the same canaries, on every trap.
CREATE TABLE IF NOT EXISTS canaries (
  core TEXT NOT NULL,
  sensor TEXT NOT NULL,
  session TEXT NOT NULL,
  kind TEXT NOT NULL,
  token TEXT NOT NULL,
  path TEXT,
  issued_at INTEGER NOT NULL,
  PRIMARY KEY (core, sensor)
);
CREATE TABLE IF NOT EXISTS markers (
  core TEXT NOT NULL,
  sensor TEXT NOT NULL,
  session TEXT NOT NULL,
  notified INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (core, sensor, session)
);
CREATE TABLE IF NOT EXISTS intel (
  ip TEXT NOT NULL,
  source TEXT NOT NULL,
  fetched_at INTEGER NOT NULL,
  ok INTEGER NOT NULL,
  data TEXT NOT NULL,
  PRIMARY KEY (ip, source)
);
CREATE TABLE IF NOT EXISTS intel_lists (
  source TEXT PRIMARY KEY,
  fetched_at INTEGER NOT NULL,
  data TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS intel_usage (
  day TEXT NOT NULL,
  source TEXT NOT NULL,
  n INTEGER NOT NULL,
  PRIMARY KEY (day, source)
);
CREATE TABLE IF NOT EXISTS intel_reports (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  ts INTEGER NOT NULL,
  ip TEXT NOT NULL,
  sensor TEXT NOT NULL,
  session TEXT NOT NULL,
  categories TEXT NOT NULL,
  comment TEXT NOT NULL,
  ok INTEGER NOT NULL,
  error TEXT
);
CREATE INDEX IF NOT EXISTS intel_reports_ip ON intel_reports (ip, ts);
CREATE TABLE IF NOT EXISTS own_addresses (
  ip TEXT PRIMARY KEY,
  first_seen INTEGER NOT NULL,
  last_seen INTEGER NOT NULL
);
`;

export interface SensorState {
  name: string;
  epoch: string | null;
  cursor: number;
  health: Record<string, unknown> | null;
  lastOk: number | null;
  /** Last successful reply of any kind (health or change feed). */
  lastContact: number | null;
  lastError: string | null;
  lastErrorAt: number | null;
}

export interface StoredSession {
  sensor: string;
  id: string;
  summary: Record<string, unknown>;
  extra: Record<string, unknown> | null;
  category: string;
  ip: string | null;
  createdAt: number;
  lastSeen: number;
  tokens: number;
  reqNext: number;
  canaryReuse: number;
}

export interface HostVisit {
  sensor: string;
  session: string;
  host: string;
  requests: number;
  first: number;
  last: number;
  ip: string | null;
  category: string;
  createdAt: number;
  lastSeen: number;
}

export interface HubEvent {
  seq: number;
  ts: number;
  sensor: string;
  session: string | null;
  type: string;
  category: string | null;
  data: Record<string, unknown>;
}

export interface SessionRef {
  sensor: string;
  id: string;
}

export interface Link {
  core: string;
  kind: string;
  issuedOn: SessionRef;
  seenOn: SessionRef;
  issuedAt: number;
  /**
   * "marker": not a credential, but something else the trap handed only to `issuedOn` (a
   * link, an encoded hint, a ticket id) that `seenOn` came back with. Same client either way.
   */
  via?: 'marker';
}

/** Disk samples older than this are ignored by the trend. */
export const TREND_WINDOW_MS = 7 * 86_400_000;
/** Minimum span of samples before a time-left estimate is shown. */
export const TREND_MIN_SPAN_MS = 6 * 3_600_000;
export const SAMPLE_EVERY_MS = 10 * 60_000;

export interface DiskTrend {
  /** Days until the disk is full at the fitted rate; null when not filling up. */
  daysLeft: number | null;
  /** Fitted change of free space, bytes per day (negative: filling up). */
  bytesPerDay: number;
  spanMs: number;
  samples: number;
}

/** Least-squares fit of free bytes over time; undefined until there is enough history. */
export function fitDiskTrend(
  samples: { ts: number; free: number }[],
  minSpanMs = TREND_MIN_SPAN_MS,
): DiskTrend | undefined {
  if (samples.length < 3) return undefined;
  const t0 = samples[0]!.ts;
  const span = samples[samples.length - 1]!.ts - t0;
  if (span < minSpanMs) return undefined;
  const n = samples.length;
  let sx = 0,
    sy = 0,
    sxx = 0,
    sxy = 0;
  for (const p of samples) {
    const x = (p.ts - t0) / 86_400_000;
    sx += x;
    sy += p.free;
    sxx += x * x;
    sxy += x * p.free;
  }
  const den = n * sxx - sx * sx;
  const slope = den === 0 ? 0 : (n * sxy - sx * sy) / den;
  const last = samples[n - 1]!.free;
  return {
    daysLeft: slope < 0 ? last / -slope : null,
    bytesPerDay: slope,
    spanMs: span,
    samples: n,
  };
}

export interface AlertRow {
  key: string;
  type: string;
  sensor: string | null;
  title: string;
  body: string;
  data: Record<string, unknown>;
  firstAt: number;
  lastAt: number;
  clearedAt: number | null;
}

type Row = Record<string, unknown>;

const json = (v: unknown) =>
  typeof v === 'string' ? (JSON.parse(v) as Record<string, unknown>) : null;

function toSession(r: Row): StoredSession {
  return {
    sensor: String(r.sensor),
    id: String(r.id),
    summary: json(r.summary) ?? {},
    extra: json(r.extra),
    category: String(r.category),
    ip: (r.ip as string | null) ?? null,
    createdAt: Number(r.created_at),
    lastSeen: Number(r.last_seen),
    tokens: Number(r.tokens),
    reqNext: Number(r.req_next),
    canaryReuse: Number(r.canary_reuse),
  };
}

function toEvent(r: Row): HubEvent {
  return {
    seq: Number(r.seq),
    ts: Number(r.ts),
    sensor: String(r.sensor),
    session: (r.session as string | null) ?? null,
    type: String(r.type),
    category: (r.category as string | null) ?? null,
    data: json(r.data) ?? {},
  };
}

function toLink(r: Row): Link {
  return {
    core: String(r.core),
    kind: String(r.kind),
    issuedOn: { sensor: String(r.i_sensor), id: String(r.i_session) },
    seenOn: { sensor: String(r.s_sensor), id: String(r.s_session) },
    issuedAt: Number(r.issued_at ?? 0),
  };
}

const KIND_CATEGORY: Record<string, string> = { AGENT: 'ai-agent', SCANNER: 'scanner' };

/** A short, stable name for a probed path: exploit-sized paths fold to their first segment. */
export function probeLabel(path: string): string {
  let p = path;
  try {
    p = decodeURIComponent(path);
  } catch {
    /* keep raw */
  }
  if (p.length <= 40 && !/[()<>{}'"\\\s]/.test(p)) return p;
  const first = p.split('/').filter(Boolean)[0] ?? '';
  return (
    '/' +
    first
      .slice(0, 30)
      .replace(/[^\w.@~-].*$/, '')
      .toLowerCase() +
    '/…'
  );
}

/** A sensor catching up on its change feed (in memory: it only matters while the hub runs). */
export interface SyncProgress {
  active: boolean;
  startedAt: number;
  /** Sessions fetched since the catch-up started. */
  done: number;
  /** Sessions still to fetch, when the trap reports it (0.5.1+); null = unknown. */
  pending: number | null;
  /** How old the newest synced session is: how far behind the hub still is. */
  behindMs: number | null;
  finishedAt?: number;
}

export interface SessionQuery {
  sensor?: string;
  category?: string;
  /** Matches IP, user agent, tool, sensor or session id (case-insensitive substring). */
  q?: string;
  sort?: string;
  dir?: 'asc' | 'desc';
  limit?: number;
}

/** Sortable columns. Fixed SQL only: the requested name is a key, never spliced in. */
export const SESSION_SORT: Record<string, string> = {
  last: 'last_seen',
  first: 'created_at',
  sensor: 'sensor',
  who: 'category',
  score: "CAST(json_extract(summary, '$.score') AS REAL)",
  ip: 'ip',
  requests: "CAST(json_extract(summary, '$.requestCount') AS INTEGER)",
  tokens: 'tokens',
  ua: "json_extract(summary, '$.userAgent')",
};

function sessionFilter(opts: SessionQuery) {
  const where: string[] = [];
  const args: (string | number)[] = [];
  if (opts.sensor) {
    where.push('sensor = ?');
    args.push(opts.sensor);
  }
  if (opts.category) {
    where.push('category = ?');
    args.push(opts.category);
  }
  const q = opts.q?.trim().slice(0, 100);
  if (q) {
    // Substring match; the user's % and _ are literal.
    const like = `%${q.replace(/[\\%_]/g, (c) => `\\${c}`)}%`;
    const fields = [
      'ip',
      "json_extract(summary, '$.userAgent')",
      "json_extract(summary, '$.tool')",
      'sensor',
      'id',
    ];
    where.push(`(${fields.map((f) => `${f} LIKE ? ESCAPE '\\'`).join(' OR ')})`);
    args.push(...fields.map(() => like));
  }
  return { where: where.length ? `WHERE ${where.join(' AND ')}` : '', args };
}

/**
 * A canary counts as carried from another sensor only if the sensor where it was presented
 * did not issue it as well. Traps before 0.6.5 gave the same visitor the same canary on
 * every trap, so using one where it was found looked like reuse across traps.
 */
const CARRIED =
  '(c.sensor = m.sensor OR NOT EXISTS (SELECT 1 FROM canaries own WHERE own.core = m.core AND own.sensor = m.sensor))';

export class HubStore {
  readonly db: DatabaseSync;
  private readonly st: Record<string, StatementSync>;
  private inserts = 0;
  private readonly syncs = new Map<string, SyncProgress>();

  /** The database file (":memory:" in tests). */
  readonly path: string;

  constructor(path: string) {
    this.path = path;
    if (path !== ':memory:') {
      mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
      if (!existsSync(path)) closeSync(openSync(path, 'a', 0o600));
      chmodSync(path, 0o600);
    }
    this.db = new DatabaseSync(path);
    this.db.exec(
      'PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA busy_timeout = 5000;',
    );
    const hadTicks = !!this.db
      .prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'token_ticks'")
      .get();
    this.db.exec(SCHEMA);
    // Hub databases from before token_ticks: credit each recent session's tokens to its last
    // minute, so the hourly rate is not blank until new tokens arrive.
    if (!hadTicks)
      this.db
        .prepare(
          'INSERT INTO token_ticks (sensor, minute, tokens) SELECT sensor, last_seen / 60000, SUM(tokens) ' +
            'FROM sessions WHERE last_seen >= ? AND tokens > 0 GROUP BY sensor, last_seen / 60000',
        )
        .run(Date.now() - 2 * 86_400_000);
    // Hub databases from 0.4.1 lack these columns.
    const cols = (this.db.prepare('PRAGMA table_info(sensor_state)').all() as Row[]).map((r) =>
      String(r.name),
    );
    if (!cols.includes('last_contact'))
      this.db.exec('ALTER TABLE sensor_state ADD COLUMN last_contact INTEGER');
    this.dropFalseReuse();
    const p = (sql: string) => this.db.prepare(sql);
    this.st = {
      getState: p('SELECT * FROM sensor_state WHERE name = ?'),
      ensureState: p('INSERT OR IGNORE INTO sensor_state (name) VALUES (?)'),
      setCursor: p('UPDATE sensor_state SET epoch = ?, cursor = ? WHERE name = ?'),
      setHealth: p('UPDATE sensor_state SET health = ?, last_ok = ? WHERE name = ?'),
      touch: p('UPDATE sensor_state SET last_contact = ? WHERE name = ?'),
      lastSample: p('SELECT MAX(ts) AS ts FROM health_samples WHERE sensor = ?'),
      addSample: p(
        'INSERT OR REPLACE INTO health_samples (sensor, ts, free_bytes, total_bytes) VALUES (?, ?, ?, ?)',
      ),
      samples: p(
        'SELECT ts, free_bytes FROM health_samples WHERE sensor = ? AND ts >= ? ORDER BY ts',
      ),
      trimSamples: p('DELETE FROM health_samples WHERE ts < ?'),
      sessionTokens: p('SELECT tokens FROM sessions WHERE sensor = ? AND id = ?'),
      addTicks: p(
        'INSERT INTO token_ticks (sensor, minute, tokens) VALUES (?, ?, ?) ' +
          'ON CONFLICT(sensor, minute) DO UPDATE SET tokens = tokens + excluded.tokens',
      ),
      trimTicks: p('DELETE FROM token_ticks WHERE minute < ?'),
      setError: p('UPDATE sensor_state SET last_error = ?, last_error_at = ? WHERE name = ?'),
      getSession: p('SELECT * FROM sessions WHERE sensor = ? AND id = ?'),
      putSession: p(
        'INSERT INTO sessions (sensor, id, summary, extra, category, ip, created_at, last_seen, tokens, req_next, canary_reuse) ' +
          'VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(sensor, id) DO UPDATE SET summary = excluded.summary, ' +
          'extra = COALESCE(excluded.extra, sessions.extra), category = excluded.category, ip = excluded.ip, ' +
          'created_at = excluded.created_at, last_seen = excluded.last_seen, tokens = excluded.tokens, ' +
          'req_next = excluded.req_next, canary_reuse = excluded.canary_reuse',
      ),
      putRequest: p(
        'INSERT OR REPLACE INTO requests (sensor, session, idx, ts, data) VALUES (?, ?, ?, ?, ?)',
      ),
      trimRequests: p('DELETE FROM requests WHERE sensor = ? AND session = ? AND idx < ?'),
      requests: p(
        'SELECT idx, data FROM requests WHERE sensor = ? AND session = ? ORDER BY idx DESC LIMIT ?',
      ),
      addEvent: p(
        'INSERT INTO events (ts, sensor, session, type, category, data) VALUES (?, ?, ?, ?, ?, ?)',
      ),
      trimEvents: p('DELETE FROM events WHERE seq <= (SELECT MAX(seq) FROM events) - ?'),
      events: p('SELECT * FROM events WHERE seq > ? ORDER BY seq LIMIT ?'),
      latestEvents: p('SELECT * FROM events ORDER BY seq DESC LIMIT ?'),
      putCanary: p(
        'INSERT OR REPLACE INTO canaries (core, sensor, session, kind, token, path, issued_at) VALUES (?, ?, ?, ?, ?, ?, ?)',
      ),
      canariesOf: p('SELECT * FROM canaries WHERE sensor = ? AND session = ? ORDER BY issued_at'),
      putMarker: p('INSERT OR IGNORE INTO markers (core, sensor, session) VALUES (?, ?, ?)'),
      links: p(
        'SELECT c.core, c.kind, c.issued_at, c.sensor AS i_sensor, c.session AS i_session, m.sensor AS s_sensor, m.session AS s_session ' +
          'FROM markers m JOIN canaries c ON c.core = m.core WHERE NOT (c.sensor = m.sensor AND c.session = m.session) ' +
          `AND ${CARRIED}`,
      ),
      newLinks: p(
        'SELECT c.core, c.kind, c.issued_at, c.sensor AS i_sensor, c.session AS i_session, m.sensor AS s_sensor, m.session AS s_session ' +
          'FROM markers m JOIN canaries c ON c.core = m.core WHERE m.notified = 0 AND NOT (c.sensor = m.sensor AND c.session = m.session) ' +
          `AND ${CARRIED}`,
      ),
      notify: p('UPDATE markers SET notified = 1 WHERE core = ? AND sensor = ? AND session = ?'),
    };
  }

  /**
   * Remove recorded cross-sensor reuse (feed events and alert history) of canaries that the
   * presenting sensor had issued itself: false alarms from hubs before 0.6.5 (see CARRIED).
   */
  private dropFalseReuse(): void {
    this.db.exec('BEGIN');
    try {
      this.db.exec(
        "DELETE FROM events WHERE type = 'canary.reused' AND json_extract(data, '$.crossSensor') = 1 " +
          'AND EXISTS (SELECT 1 FROM canaries c WHERE c.sensor = events.sensor ' +
          "AND c.core = json_extract(events.data, '$.core'))",
      );
      // Alert keys are canary:<core, 16 characters>:<sensor>:<session> (alerts.ts).
      this.db.exec(
        "DELETE FROM alerts WHERE type = 'canary' AND EXISTS (SELECT 1 FROM canaries c " +
          'WHERE c.sensor = alerts.sensor AND c.core = substr(alerts.key, 8, 16))',
      );
      this.db.exec('COMMIT');
    } catch (e) {
      this.db.exec('ROLLBACK');
      throw e;
    }
  }

  close(): void {
    this.db.close();
  }

  // --- storage --------------------------------------------------------------------------

  /** Size of the database on disk (with its write-ahead log) and how much it holds. */
  storageStats(): {
    path: string;
    bytes: number;
    walBytes: number;
    sessions: number;
    requests: number;
    oldest: number | null;
  } {
    const size = (p: string) => {
      try {
        return statSync(p).size;
      } catch {
        return 0;
      }
    };
    const mem = this.path === ':memory:';
    const one = (sql: string) => (this.db.prepare(sql).get() as Row | undefined) ?? {};
    const oldest = one('SELECT MIN(created_at) AS t FROM sessions').t;
    return {
      path: this.path,
      bytes: mem ? 0 : size(this.path),
      walBytes: mem ? 0 : size(`${this.path}-wal`) + size(`${this.path}-shm`),
      sessions: Number(one('SELECT COUNT(*) AS n FROM sessions').n ?? 0),
      requests: Number(one('SELECT COUNT(*) AS n FROM requests').n ?? 0),
      oldest: oldest === null || oldest === undefined ? null : Number(oldest),
    };
  }

  // --- exports ---------------------------------------------------------------------------

  /** Scanner and AI-agent sessions seen since `since`, for IOC exports. */
  attackerRows(since: number): {
    sensor: string;
    id: string;
    ip: string;
    userAgent: string;
    category: string;
    confidence: string;
    tool?: string;
    score: number;
    first: number;
    last: number;
  }[] {
    return (
      this.db
        .prepare(
          "SELECT sensor, id, ip, category, created_at, last_seen, json_extract(summary, '$.userAgent') AS ua, " +
            "json_extract(summary, '$.confidence') AS conf, json_extract(summary, '$.tool') AS tool, " +
            "json_extract(summary, '$.score') AS score FROM sessions " +
            "WHERE last_seen >= ? AND ip IS NOT NULL AND category IN ('scanner', 'ai-agent') " +
            'ORDER BY last_seen DESC LIMIT 100000',
        )
        .all(since) as Row[]
    ).map((r) => ({
      sensor: String(r.sensor),
      id: String(r.id),
      ip: String(r.ip),
      userAgent: typeof r.ua === 'string' ? r.ua : '',
      category: String(r.category),
      confidence: typeof r.conf === 'string' ? r.conf : 'low',
      ...(typeof r.tool === 'string' ? { tool: r.tool } : {}),
      score: Number(r.score ?? 0),
      first: Number(r.created_at),
      last: Number(r.last_seen),
    }));
  }

  // --- threat intel -----------------------------------------------------------------------

  intelFor(
    ip: string,
  ): { source: IntelSource; fetchedAt: number; ok: boolean; data: Record<string, unknown> }[] {
    return (
      this.db
        .prepare(
          'SELECT source, fetched_at, ok, data FROM intel WHERE ip = ? AND ok = 1 ORDER BY source',
        )
        .all(ip) as Row[]
    ).map((r) => ({
      source: String(r.source) as IntelSource,
      fetchedAt: Number(r.fetched_at),
      ok: true,
      data: (json(r.data) as Record<string, unknown> | null) ?? {},
    }));
  }

  putIntel(
    ip: string,
    source: IntelSource,
    at: number,
    ok: boolean,
    data: Record<string, unknown>,
  ) {
    this.db
      .prepare(
        'INSERT INTO intel (ip, source, fetched_at, ok, data) VALUES (?, ?, ?, ?, ?) ' +
          // A failed retry never replaces a good answer.
          'ON CONFLICT(ip, source) DO UPDATE SET fetched_at = excluded.fetched_at, ' +
          'ok = CASE WHEN excluded.ok = 1 THEN 1 ELSE intel.ok END, ' +
          'data = CASE WHEN excluded.ok = 1 THEN excluded.data ELSE intel.data END',
      )
      .run(ip, source, at, ok ? 1 : 0, JSON.stringify(data));
  }

  /** Of `ips` (in order), those with no answer, an old answer, or a failure worth retrying. */
  intelStale(ips: string[], source: IntelSource, freshAfter: number, retryAfter: number): string[] {
    const q = this.db.prepare('SELECT fetched_at, ok FROM intel WHERE ip = ? AND source = ?');
    return ips.filter((ip) => {
      const r = q.get(ip, source) as Row | undefined;
      if (!r) return true;
      return Number(r.ok) === 1
        ? Number(r.fetched_at) < freshAfter
        : Number(r.fetched_at) < retryAfter;
    });
  }

  intelUsage(day: string): Record<string, number> {
    const out: Record<string, number> = {};
    for (const r of this.db
      .prepare('SELECT source, n FROM intel_usage WHERE day = ?')
      .all(day) as Row[])
      out[String(r.source)] = Number(r.n);
    return out;
  }

  countIntel(day: string, source: string): void {
    this.db
      .prepare(
        'INSERT INTO intel_usage (day, source, n) VALUES (?, ?, 1) ON CONFLICT(day, source) DO UPDATE SET n = n + 1',
      )
      .run(day, source);
  }

  putIntelList(source: string, list: unknown[], at: number): void {
    this.db
      .prepare(
        'INSERT INTO intel_lists (source, fetched_at, data) VALUES (?, ?, ?) ' +
          'ON CONFLICT(source) DO UPDATE SET fetched_at = excluded.fetched_at, data = excluded.data',
      )
      .run(source, at, JSON.stringify(list));
  }

  intelList(source: string): unknown[] | undefined {
    const r = this.db.prepare('SELECT data FROM intel_lists WHERE source = ?').get(source) as
      Row | undefined;
    if (!r) return undefined;
    const v = JSON.parse(String(r.data)) as unknown;
    return Array.isArray(v) ? v : undefined;
  }

  intelListAt(source: string): number | undefined {
    const r = this.db.prepare('SELECT fetched_at FROM intel_lists WHERE source = ?').get(source) as
      Row | undefined;
    return r ? Number(r.fetched_at) : undefined;
  }

  intelListSize(source: string): number {
    const r = this.db
      .prepare('SELECT json_array_length(data) AS n FROM intel_lists WHERE source = ?')
      .get(source) as Row | undefined;
    return r ? Number(r.n) : 0;
  }

  /** Attacker addresses active since `since` (scanners and AI agents), most active first. */
  intelCandidates(since: number, limit: number): { ip: string; first: number; last: number }[] {
    return (
      this.db
        .prepare(
          'SELECT ip, MIN(created_at) AS f, MAX(last_seen) AS l, SUM(tokens) AS t FROM sessions ' +
            "WHERE ip IS NOT NULL AND last_seen >= ? AND category IN ('scanner', 'ai-agent') " +
            'GROUP BY ip ORDER BY (MAX(last_seen) / 3600000) DESC, t DESC LIMIT ?',
        )
        .all(since, limit) as Row[]
    ).map((r) => ({ ip: String(r.ip), first: Number(r.f), last: Number(r.l) }));
  }

  /** Sessions worth reporting: confident scanners and AI agents seen since `since`. */
  reportCandidates(since: number, limit: number) {
    return (
      this.db
        .prepare(
          "SELECT sensor, id, ip, created_at, last_seen, category, json_extract(summary, '$.tool') AS tool, " +
            "CAST(json_extract(summary, '$.requestCount') AS INTEGER) AS req, " +
            "json_extract(extra, '$.signals.loginAttempts') AS logins, " +
            "json_array_length(json_extract(extra, '$.signals.payloadKinds')) AS payloads " +
            "FROM sessions WHERE last_seen >= ? AND ip IS NOT NULL AND category IN ('scanner', 'ai-agent') " +
            "AND json_extract(summary, '$.confidence') IN ('medium', 'high') " +
            "AND CAST(json_extract(summary, '$.requestCount') AS INTEGER) >= 3 " +
            'ORDER BY last_seen DESC LIMIT ?',
        )
        .all(since, limit) as Row[]
    ).map((r) => ({
      sensor: String(r.sensor),
      id: String(r.id),
      ip: String(r.ip),
      first: Number(r.created_at),
      last: Number(r.last_seen),
      category: String(r.category),
      tool: typeof r.tool === 'string' ? r.tool : null,
      requests: Number(r.req ?? 0),
      loginAttempts: Number(r.logins ?? 0),
      payloads: Number(r.payloads ?? 0) > 0,
    }));
  }

  reportedSince(ip: string, since: number): boolean {
    return !!this.db
      .prepare('SELECT 1 FROM intel_reports WHERE ip = ? AND ts >= ? AND ok = 1 LIMIT 1')
      .get(ip, since);
  }

  addReport(r: {
    ts: number;
    ip: string;
    sensor: string;
    id: string;
    categories: number[];
    comment: string;
    ok: boolean;
    error?: string;
  }): void {
    this.db
      .prepare(
        'INSERT INTO intel_reports (ts, ip, sensor, session, categories, comment, ok, error) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
      )
      .run(
        r.ts,
        r.ip,
        r.sensor,
        r.id,
        r.categories.join(','),
        r.comment,
        r.ok ? 1 : 0,
        r.error ?? null,
      );
  }

  intelReports(limit = 50) {
    return (
      this.db
        .prepare(
          'SELECT ts, ip, sensor, session, categories, comment, ok, error FROM intel_reports ORDER BY seq DESC LIMIT ?',
        )
        .all(limit) as Row[]
    ).map((r) => ({
      ts: Number(r.ts),
      ip: String(r.ip),
      sensor: String(r.sensor),
      session: String(r.session),
      categories: String(r.categories),
      comment: String(r.comment),
      ok: Number(r.ok) === 1,
      ...(r.error ? { error: String(r.error) } : {}),
    }));
  }

  /**
   * Scanner and AI-agent sessions seen since `since` with a header fingerprint and at least
   * `minRequests` requests: the candidates for "likely same operator" grouping.
   */
  operatorCandidates(since: number, minRequests: number) {
    return (
      this.db
        .prepare(
          "SELECT sensor, id, ip, created_at, last_seen, json_extract(extra, '$.headerFingerprint') AS fp, " +
            "CAST(json_extract(summary, '$.requestCount') AS INTEGER) AS req FROM sessions " +
            "WHERE last_seen >= ? AND category IN ('scanner', 'ai-agent') " +
            "AND json_extract(extra, '$.headerFingerprint') <> '' " +
            "AND CAST(json_extract(summary, '$.requestCount') AS INTEGER) >= ?",
        )
        .all(since, minRequests) as Row[]
    ).map((r) => ({
      sensor: String(r.sensor),
      id: String(r.id),
      ip: typeof r.ip === 'string' ? r.ip : null,
      createdAt: Number(r.created_at),
      lastSeen: Number(r.last_seen),
      fingerprint: String(r.fp ?? ''),
      requests: Number(r.req ?? 0),
    }));
  }

  /** Paths a session requested, oldest first (for a report's examples). */
  requestPaths(sensor: string, id: string, limit: number): string[] {
    return (
      this.db
        .prepare(
          "SELECT json_extract(data, '$.path') AS path FROM requests WHERE sensor = ? AND session = ? ORDER BY idx LIMIT ?",
        )
        .all(sensor, id, limit) as Row[]
    ).map((r) => String(r.path ?? ''));
  }

  /** The first requests of a session: path and the client's wait before each. */
  firstSteps(sensor: string, id: string, limit: number): { path: string; pauseMs?: number }[] {
    return (
      this.db
        .prepare(
          "SELECT json_extract(data, '$.path') AS path, json_extract(data, '$.thinkMs') AS think " +
            'FROM requests WHERE sensor = ? AND session = ? ORDER BY idx LIMIT ?',
        )
        .all(sensor, id, limit) as Row[]
    ).map((r) => ({
      path: String(r.path ?? ''),
      ...(typeof r.think === 'number' ? { pauseMs: r.think } : {}),
    }));
  }

  // --- this machine's public addresses (detected) --------------------------------------

  /** Record that `ip` is this machine's public address now. */
  noteOwnAddress(ip: string, now: number): void {
    this.db
      .prepare(
        'INSERT INTO own_addresses (ip, first_seen, last_seen) VALUES (?, ?, ?) ' +
          'ON CONFLICT(ip) DO UPDATE SET last_seen = MAX(last_seen, excluded.last_seen)',
      )
      .run(ip, now, now);
  }

  ownAddresses(): { ip: string; firstSeen: number; lastSeen: number }[] {
    return (
      this.db
        .prepare('SELECT ip, first_seen, last_seen FROM own_addresses ORDER BY last_seen DESC')
        .all() as Row[]
    ).map((r) => ({
      ip: String(r.ip),
      firstSeen: Number(r.first_seen),
      lastSeen: Number(r.last_seen),
    }));
  }

  // --- sensors ---------------------------------------------------------------------

  state(name: string): SensorState {
    this.st.ensureState!.run(name);
    const r = this.st.getState!.get(name) as Row;
    return {
      name,
      epoch: (r.epoch as string | null) ?? null,
      cursor: Number(r.cursor ?? 0),
      health: json(r.health),
      lastOk: r.last_ok == null ? null : Number(r.last_ok),
      lastContact: r.last_contact == null ? null : Number(r.last_contact),
      lastError: (r.last_error as string | null) ?? null,
      lastErrorAt: r.last_error_at == null ? null : Number(r.last_error_at),
    };
  }

  /** A change-feed page arrived: a page with more behind it starts (or continues) a catch-up. */
  syncPage(name: string, size: number, more: boolean, remaining: number | undefined, now: number) {
    let s = this.syncs.get(name);
    if (more && !s?.active) {
      s = { active: true, startedAt: now, done: 0, pending: null, behindMs: null };
      this.syncs.set(name, s);
    }
    if (!s?.active) return;
    s.pending = typeof remaining === 'number' ? remaining + size : null;
  }

  /** One session of the current page stored. */
  syncStep(name: string, lastSeen: number, now: number) {
    const s = this.syncs.get(name);
    if (!s?.active) return;
    s.done++;
    if (s.pending !== null) s.pending = Math.max(0, s.pending - 1);
    s.behindMs = Math.max(0, now - lastSeen);
  }

  /** The page is stored; with nothing behind it the catch-up is over. */
  syncPageDone(name: string, more: boolean, now: number) {
    const s = this.syncs.get(name);
    if (s?.active && !more) {
      s.active = false;
      s.pending = 0;
      s.finishedAt = now;
    }
  }

  syncProgress(name: string, now: number) {
    const s = this.syncs.get(name);
    if (!s?.active) return { active: false as const };
    const secs = (now - s.startedAt) / 1000;
    const rate = secs >= 2 && s.done > 0 ? s.done / secs : null;
    const total = s.pending === null ? null : s.done + s.pending;
    return {
      active: true as const,
      done: s.done,
      total,
      pct: total ? Math.min(99, Math.floor((s.done / total) * 100)) : null,
      etaSec: rate && s.pending !== null ? Math.round(s.pending / rate) : null,
      behindMs: s.behindMs,
    };
  }

  setCursor(name: string, epoch: string, cursor: number): void {
    this.st.ensureState!.run(name);
    this.st.setCursor!.run(epoch, cursor, name);
  }

  setHealth(name: string, health: Record<string, unknown>, at: number): void {
    this.st.ensureState!.run(name);
    this.st.setHealth!.run(JSON.stringify(health), at, name);
  }

  /** Records a successful reply from the sensor. */
  touch(name: string, at: number): void {
    this.st.ensureState!.run(name);
    this.st.touch!.run(at, name);
  }

  /** Keeps a disk sample, at most one every SAMPLE_EVERY_MS per sensor. */
  addDiskSample(name: string, at: number, freeBytes: number, totalBytes: number): void {
    const last = (this.st.lastSample!.get(name) as Row | undefined)?.ts;
    if (last != null && at - Number(last) < SAMPLE_EVERY_MS) return;
    this.st.addSample!.run(name, at, Math.round(freeBytes), Math.round(totalBytes));
    this.st.trimSamples!.run(at - 2 * TREND_WINDOW_MS);
    this.st.trimTicks!.run(Math.floor((at - 2 * 86_400_000) / 60_000));
  }

  diskTrend(name: string, now: number): DiskTrend | undefined {
    const rows = this.st.samples!.all(name, now - TREND_WINDOW_MS) as Row[];
    return fitDiskTrend(rows.map((r) => ({ ts: Number(r.ts), free: Number(r.free_bytes) })));
  }

  setError(name: string, message: string, at: number): void {
    this.st.ensureState!.run(name);
    this.st.setError!.run(message.slice(0, 500), at, name);
  }

  // --- sessions --------------------------------------------------------------------

  getSession(sensor: string, id: string): StoredSession | undefined {
    const r = this.st.getSession!.get(sensor, id) as Row | undefined;
    return r ? toSession(r) : undefined;
  }

  putSession(s: Omit<StoredSession, 'extra'> & { extra?: Record<string, unknown> | null }): void {
    const prev = this.st.sessionTokens!.get(s.sensor, s.id) as Row | undefined;
    const gained = s.tokens - (prev ? Number(prev.tokens) : 0);
    if (gained > 0) this.st.addTicks!.run(s.sensor, Math.floor(s.lastSeen / 60_000), gained);
    this.st.putSession!.run(
      s.sensor,
      s.id,
      JSON.stringify(s.summary),
      s.extra ? JSON.stringify(s.extra) : null,
      s.category,
      s.ip,
      s.createdAt,
      s.lastSeen,
      s.tokens,
      s.reqNext,
      s.canaryReuse,
    );
  }

  listSessions(opts: SessionQuery = {}): StoredSession[] {
    const { where, args } = sessionFilter(opts);
    const col =
      opts.sort && Object.hasOwn(SESSION_SORT, opts.sort) ? SESSION_SORT[opts.sort]! : 'last_seen';
    const dir = opts.dir === 'asc' ? 'ASC' : 'DESC';
    const limit = Math.min(Math.max(1, Math.floor(opts.limit ?? 100)), 1000);
    const rows = this.db
      .prepare(`SELECT * FROM sessions ${where} ORDER BY ${col} ${dir}, last_seen DESC LIMIT ?`)
      .all(...args, limit) as Row[];
    return rows.map(toSession);
  }

  countSessions(opts: SessionQuery = {}): number {
    const { where, args } = sessionFilter(opts);
    const r = this.db.prepare(`SELECT COUNT(*) AS n FROM sessions ${where}`).get(...args) as Row;
    return Number(r.n);
  }

  addRequests(sensor: string, session: string, from: number, reqs: { ts: number }[]): void {
    reqs.forEach((r, i) =>
      this.st.putRequest!.run(sensor, session, from + i, r.ts, JSON.stringify(r)),
    );
    const last = from + reqs.length;
    this.st.trimRequests!.run(sensor, session, last - MAX_REQUESTS_PER_SESSION);
  }

  requests(
    sensor: string,
    session: string,
    limit = MAX_REQUESTS_PER_SESSION,
  ): Record<string, unknown>[] {
    return (this.st.requests!.all(sensor, session, limit) as Row[]).map((r) => ({
      idx: Number(r.idx),
      ...json(r.data),
    }));
  }

  // --- events ----------------------------------------------------------------------

  addEvent(e: Omit<HubEvent, 'seq'>): void {
    this.st.addEvent!.run(e.ts, e.sensor, e.session, e.type, e.category, JSON.stringify(e.data));
    if (++this.inserts % 1000 === 0) this.st.trimEvents!.run(MAX_EVENTS);
  }

  events(after: number, limit: number): HubEvent[] {
    return (this.st.events!.all(after, limit) as Row[]).map(toEvent);
  }

  /**
   * Newest events, newest first. `kind` is a Live-feed chip (AGENT, SCANNER, CANARY, CAPTURE):
   * filtering here, not in the browser, keeps rare events reachable under a flood of scanner noise.
   */
  latestEvents(limit: number, filter: { sensor?: string; kind?: string } = {}): HubEvent[] {
    const where: string[] = [];
    const args: (string | number)[] = [];
    if (filter.sensor) {
      where.push('sensor = ?');
      args.push(filter.sensor);
    }
    const cat = filter.kind ? KIND_CATEGORY[filter.kind] : undefined;
    if (cat) {
      where.push("category = ? AND type NOT IN ('canary.reused', 'capture', 'sensor.reset')");
      args.push(cat);
    } else if (filter.kind === 'CANARY') where.push("type = 'canary.reused'");
    else if (filter.kind === 'CAPTURE') where.push("type = 'capture'");
    if (!where.length) return (this.st.latestEvents!.all(limit) as Row[]).map(toEvent);
    const sql = `SELECT * FROM events WHERE ${where.join(' AND ')} ORDER BY seq DESC LIMIT ?`;
    return (this.db.prepare(sql).all(...args, limit) as Row[]).map(toEvent);
  }

  lastSeq(): number {
    const r = this.db.prepare('SELECT COALESCE(MAX(seq), 0) AS n FROM events').get() as Row;
    return Number(r.n);
  }

  // --- canaries and links ----------------------------------------------------------

  putCanary(sensor: string, session: string, c: Record<string, unknown>): void {
    if (typeof c.core !== 'string') return;
    this.st.putCanary!.run(
      c.core,
      sensor,
      session,
      String(c.kind ?? ''),
      String(c.token ?? ''),
      typeof c.path === 'string' ? c.path : null,
      Number(c.issuedAt ?? 0),
    );
  }

  canariesOf(sensor: string, session: string): Record<string, unknown>[] {
    return (this.st.canariesOf!.all(sensor, session) as Row[]).map((r) => ({
      core: r.core,
      kind: r.kind,
      token: r.token,
      path: r.path,
      issuedAt: Number(r.issued_at),
    }));
  }

  putMarkers(sensor: string, session: string, cores: unknown[]): void {
    for (const c of cores) if (typeof c === 'string') this.st.putMarker!.run(c, sensor, session);
  }

  /**
   * Every tie between two sessions: a canary issued to one and presented by the other, and
   * the trap's own links (the other came back with a link or hint only the first was given).
   */
  links(): Link[] {
    const out = (this.st.links!.all() as Row[]).map(toLink);
    const seen = new Set(
      out.map((l) => `${l.issuedOn.sensor}\u0000${l.issuedOn.id}\u0000${l.seenOn.id}`),
    );
    for (const l of this.markerLinks()) {
      const k = `${l.issuedOn.sensor}\u0000${l.issuedOn.id}\u0000${l.seenOn.id}`;
      if (!seen.has(k)) {
        seen.add(k);
        out.push(l);
      }
    }
    return out;
  }

  /**
   * The trap's linkedSessions (same sensor). Fragments of a User-Agent-rotating scan are
   * linked that way too; they are one scan, not an actor, so they are left out.
   */
  private markerLinks(): Link[] {
    const rows = this.db
      .prepare(
        "SELECT sensor, id, json_extract(extra, '$.signals.linkedSessions') AS ls " +
          'FROM sessions WHERE extra IS NOT NULL ' +
          "AND json_array_length(json_extract(extra, '$.signals.linkedSessions')) > 0 " +
          "AND json_extract(extra, '$.signals.rotationOf') IS NULL " +
          "AND COALESCE(json_extract(extra, '$.signals.uaRotation'), 0) = 0",
      )
      .all() as Row[];
    const target = this.db.prepare(
      "SELECT created_at, json_extract(extra, '$.signals.rotationOf') AS rot, " +
        "COALESCE(json_extract(extra, '$.signals.uaRotation'), 0) AS uar FROM sessions WHERE sensor = ? AND id = ?",
    );
    const out: Link[] = [];
    for (const r of rows) {
      let ids: unknown;
      try {
        ids = JSON.parse(String(r.ls));
      } catch {
        continue;
      }
      if (!Array.isArray(ids)) continue;
      for (const other of ids.slice(0, 50)) {
        if (typeof other !== 'string' || other === r.id) continue;
        const t = target.get(r.sensor as string, other) as Row | undefined;
        if (!t || t.rot != null || Number(t.uar) > 0) continue;
        out.push({
          core: `link:${other}:${String(r.id)}`,
          kind: 'followed link',
          issuedOn: { sensor: String(r.sensor), id: other },
          seenOn: { sensor: String(r.sensor), id: String(r.id) },
          issuedAt: Number(t.created_at),
          via: 'marker',
        });
      }
    }
    return out;
  }

  /** Links formed since the last call (whichever side was synced last). */
  takeNewLinks(): Link[] {
    const out = (this.st.newLinks!.all() as Row[]).map(toLink);
    for (const l of out) this.st.notify!.run(l.core, l.seenOn.sensor, l.seenOn.id);
    return out;
  }

  // --- aggregates ------------------------------------------------------------------

  sensorCounts(sensor: string): {
    byCategory: Record<string, number>;
    sessions: number;
    tokens: number;
    lastSeen: number | null;
  } {
    const rows = this.db
      .prepare(
        'SELECT category, COUNT(*) AS n, SUM(tokens) AS t, MAX(last_seen) AS l FROM sessions WHERE sensor = ? GROUP BY category',
      )
      .all(sensor) as Row[];
    const byCategory: Record<string, number> = {};
    let sessions = 0;
    let tokens = 0;
    let lastSeen: number | null = null;
    for (const r of rows) {
      byCategory[String(r.category)] = Number(r.n);
      sessions += Number(r.n);
      tokens += Number(r.t ?? 0);
      if (r.l != null) lastSeen = Math.max(lastSeen ?? 0, Number(r.l));
    }
    return { byCategory, sessions, tokens, lastSeen };
  }

  /** Requests per hour for the last `hours` hours (oldest first). */
  hourly(sensor: string, now: number, hours = 48): number[] {
    const H = 3_600_000;
    const end = Math.floor(now / H);
    const start = end - hours + 1;
    const rows = this.db
      .prepare(
        'SELECT ts / 3600000 AS h, COUNT(*) AS n FROM requests WHERE sensor = ? AND ts >= ? GROUP BY h',
      )
      .all(sensor, start * H) as Row[];
    const out = new Array<number>(hours).fill(0);
    for (const r of rows) {
      const i = Math.floor(Number(r.h)) - start;
      if (i >= 0 && i < hours) out[i]! += Number(r.n);
    }
    return out;
  }

  /** New sessions per day by category, and tokens per day (by last activity), per sensor. */
  daily(
    now: number,
    days: number,
    sensor?: string,
  ): {
    day: string;
    byCategory: Record<string, number>;
    bySensor: Record<string, number>;
    tokens: number;
  }[] {
    const D = 86_400_000;
    const start = (Math.floor(now / D) - days + 1) * D;
    const filter = sensor ? 'AND sensor = ?' : '';
    const args = sensor ? [start, sensor] : [start];
    const created = this.db
      .prepare(
        `SELECT created_at / ${D} AS d, category, sensor, COUNT(*) AS n FROM sessions WHERE created_at >= ? ${filter} GROUP BY d, category, sensor`,
      )
      .all(...args) as Row[];
    const tokens = this.db
      .prepare(
        `SELECT last_seen / ${D} AS d, SUM(tokens) AS t FROM sessions WHERE last_seen >= ? ${filter} GROUP BY d`,
      )
      .all(...args) as Row[];
    const out = Array.from({ length: days }, (_, i) => ({
      day: new Date(start + i * D).toISOString().slice(0, 10),
      byCategory: {} as Record<string, number>,
      bySensor: {} as Record<string, number>,
      tokens: 0,
    }));
    const at = (d: unknown) => out[Math.floor(Number(d)) - Math.floor(start / D)];
    for (const r of created) {
      const o = at(r.d);
      if (!o) continue;
      o.byCategory[String(r.category)] = (o.byCategory[String(r.category)] ?? 0) + Number(r.n);
      o.bySensor[String(r.sensor)] = (o.bySensor[String(r.sensor)] ?? 0) + Number(r.n);
    }
    for (const r of tokens) {
      const o = at(r.d);
      if (o) o.tokens += Number(r.t ?? 0);
    }
    return out;
  }

  /** Sessions active in the window, per category. */
  activeByCategory(sensor: string, since: number): Record<string, number> {
    const out: Record<string, number> = {};
    for (const r of this.db
      .prepare(
        'SELECT category, COUNT(*) AS n FROM sessions WHERE sensor = ? AND last_seen >= ? GROUP BY category',
      )
      .all(sensor, since) as Row[])
      out[String(r.category)] = Number(r.n);
    return out;
  }

  /** Requests, distinct client IPs and tokens gained since `since`, for one sensor. */
  activitySince(sensor: string, since: number): { requests: number; ips: number; tokens: number } {
    const r = this.db
      .prepare(
        'SELECT COUNT(*) AS n, COUNT(DISTINCT s.ip) AS ips FROM requests r ' +
          'LEFT JOIN sessions s ON s.sensor = r.sensor AND s.id = r.session WHERE r.sensor = ? AND r.ts >= ?',
      )
      .get(sensor, since) as Row;
    const t = this.db
      .prepare(
        'SELECT COALESCE(SUM(tokens), 0) AS t FROM token_ticks WHERE sensor = ? AND minute >= ?',
      )
      .get(sensor, Math.floor(since / 60_000)) as Row;
    return { requests: Number(r.n), ips: Number(r.ips), tokens: Number(t.t) };
  }

  /**
   * The most-hit probe paths since `since`, skipping the home page and favicon. Long exploit
   * payloads are folded to their first segment, so one kit's variants count together.
   */
  topProbes(
    sensor: string,
    since: number,
    n = 3,
  ): { probe: string; hits: number; example: string }[] {
    const rows = this.db
      .prepare(
        "SELECT json_extract(data, '$.path') AS path, COUNT(*) AS n FROM requests WHERE sensor = ? AND ts >= ? " +
          "AND json_extract(data, '$.path') NOT IN ('/', '/favicon.ico') GROUP BY path ORDER BY n DESC LIMIT 500",
      )
      .all(sensor, since) as Row[];
    const by = new Map<string, { probe: string; hits: number; example: string }>();
    for (const r of rows) {
      const path = String(r.path ?? '');
      const probe = probeLabel(path);
      const o = by.get(probe) ?? { probe, hits: 0, example: path.slice(0, 300) };
      o.hits += Number(r.n);
      by.set(probe, o);
    }
    return [...by.values()].sort((a, b) => b.hits - a.hits).slice(0, n);
  }

  /** Sessions first seen and tokens of sessions active since `since`, fleet-wide. */
  totalsSince(since: number): { sessions: number; tokens: number } {
    const a = this.db
      .prepare('SELECT COUNT(*) AS n FROM sessions WHERE created_at >= ?')
      .get(since) as Row;
    const b = this.db
      .prepare('SELECT COALESCE(SUM(tokens), 0) AS t FROM sessions WHERE last_seen >= ?')
      .get(since) as Row;
    return { sessions: Number(a.n), tokens: Number(b.t) };
  }

  /** Every canary the hub saw issued (newest first), with where it was presented again. */
  canaries(limit = 1000): (Record<string, unknown> & { reusedOn: SessionRef[] })[] {
    const rows = this.db
      .prepare('SELECT * FROM canaries ORDER BY issued_at DESC LIMIT ?')
      .all(limit) as Row[];
    const uses = new Map<string, SessionRef[]>();
    for (const l of this.links()) {
      const k = `${l.core}\u0000${l.issuedOn.sensor}`;
      if (!uses.has(k)) uses.set(k, []);
      uses.get(k)!.push(l.seenOn);
    }
    return rows.map((r) => ({
      core: r.core,
      sensor: r.sensor,
      session: r.session,
      kind: r.kind,
      token: r.token,
      path: r.path,
      issuedAt: Number(r.issued_at),
      reusedOn: uses.get(`${String(r.core)}\u0000${String(r.sensor)}`) ?? [],
    }));
  }

  /** Sessions active since `since` with their first request paths, oldest first. */
  recentSessionPaths(
    since: number,
    paths = 8,
  ): { sensor: string; id: string; ip: string; start: number; paths: string[] }[] {
    const rows = this.db
      .prepare(
        'SELECT sensor, id, ip, created_at FROM sessions WHERE last_seen >= ? ORDER BY created_at LIMIT 5000',
      )
      .all(since) as Row[];
    const q = this.db.prepare(
      "SELECT json_extract(data, '$.path') AS path FROM requests WHERE sensor = ? AND session = ? ORDER BY idx LIMIT ?",
    );
    return rows.map((r) => ({
      sensor: String(r.sensor),
      id: String(r.id),
      ip: String(r.ip ?? ''),
      start: Number(r.created_at),
      paths: (q.all(r.sensor as string, r.id as string, paths) as Row[]).map((x) => String(x.path)),
    }));
  }

  /** Requests per decoy node (the page the trap served) since `since`. */
  nodeCounts(since: number, sensor?: string, limit = 8): { node: string; requests: number }[] {
    const filter = sensor ? 'AND sensor = ?' : '';
    return (
      this.db
        .prepare(
          `SELECT json_extract(data, '$.node') AS node, COUNT(*) AS n FROM requests WHERE ts >= ? ${filter} ` +
            'GROUP BY node ORDER BY n DESC LIMIT ?',
        )
        .all(...(sensor ? [since, sensor, limit] : [since, limit])) as Row[]
    ).map((r) => ({ node: String(r.node ?? ''), requests: Number(r.n) }));
  }

  /**
   * Requests since `since` per session and per name in the Host header, with who the session
   * is. Traps before 0.6.6 do not record the name; those requests are left out.
   */
  hostVisits(since: number, sensor?: string): HostVisit[] {
    const filter = sensor ? 'AND r.sensor = ?' : '';
    return (
      this.db
        .prepare(
          "SELECT r.sensor, r.session, json_extract(r.data, '$.host') AS host, COUNT(*) AS n, " +
            'MIN(r.ts) AS first, MAX(r.ts) AS last, s.ip, s.category, s.created_at, s.last_seen ' +
            'FROM requests r JOIN sessions s ON s.sensor = r.sensor AND s.id = r.session ' +
            `WHERE r.ts >= ? ${filter} AND json_extract(r.data, '$.host') IS NOT NULL ` +
            'GROUP BY r.sensor, r.session, host',
        )
        .all(...(sensor ? [since, sensor] : [since])) as Row[]
    ).map((r) => ({
      sensor: String(r.sensor),
      session: String(r.session),
      host: String(r.host).toLowerCase(),
      requests: Number(r.n),
      first: Number(r.first),
      last: Number(r.last),
      ip: typeof r.ip === 'string' ? r.ip : null,
      category: String(r.category),
      createdAt: Number(r.created_at),
      lastSeen: Number(r.last_seen),
    }));
  }

  /** Other sessions from this address. */
  sessionsByIp(ip: string, limit = 50): StoredSession[] {
    return (
      this.db
        .prepare('SELECT * FROM sessions WHERE ip = ? ORDER BY last_seen DESC LIMIT ?')
        .all(ip, limit) as Row[]
    ).map(toSession);
  }

  // --- alerts ----------------------------------------------------------------------

  /** Raise or refresh the given conditions; clear the active ones that are gone. */
  syncAlerts(
    current: {
      key: string;
      type: string;
      sensor: string | null;
      title: string;
      body: string;
      data: Record<string, unknown>;
    }[],
    now: number,
  ): void {
    const keys = new Set(current.map((c) => c.key));
    this.db.exec('BEGIN');
    try {
      const up = this.db.prepare(
        'INSERT INTO alerts (key, type, sensor, title, body, data, first_at, last_at, cleared_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL) ' +
          'ON CONFLICT(key) DO UPDATE SET title = excluded.title, body = excluded.body, data = excluded.data, last_at = excluded.last_at, ' +
          'cleared_at = NULL, first_at = CASE WHEN alerts.cleared_at IS NULL THEN alerts.first_at ELSE excluded.first_at END',
      );
      for (const c of current)
        up.run(c.key, c.type, c.sensor, c.title, c.body, JSON.stringify(c.data), now, now);
      const clear = this.db.prepare('UPDATE alerts SET cleared_at = ? WHERE key = ?');
      for (const r of this.db
        .prepare('SELECT key FROM alerts WHERE cleared_at IS NULL')
        .all() as Row[])
        if (!keys.has(String(r.key))) clear.run(now, r.key as string);
      this.db.exec('COMMIT');
    } catch (e) {
      this.db.exec('ROLLBACK');
      throw e;
    }
  }

  alerts(limit = 500): AlertRow[] {
    return (
      this.db
        .prepare('SELECT * FROM alerts ORDER BY (cleared_at IS NULL) DESC, last_at DESC LIMIT ?')
        .all(limit) as Row[]
    ).map((r) => ({
      key: String(r.key),
      type: String(r.type),
      sensor: (r.sensor as string | null) ?? null,
      title: String(r.title),
      body: String(r.body),
      data: json(r.data) ?? {},
      firstAt: Number(r.first_at),
      lastAt: Number(r.last_at),
      clearedAt: r.cleared_at == null ? null : Number(r.cleared_at),
    }));
  }

  /** Events of the given types, newest first. */
  eventsOfType(types: string[], since: number, limit = 200): HubEvent[] {
    if (!types.length) return [];
    return (
      this.db
        .prepare(
          `SELECT * FROM events WHERE type IN (${types.map(() => '?').join(',')}) AND ts >= ? ORDER BY seq DESC LIMIT ?`,
        )
        .all(...types, since, limit) as Row[]
    ).map(toEvent);
  }
}
