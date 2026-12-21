/**
 * Reads one sensor: health every 30 s, and the change feed (List + Watch) in a
 * long-poll loop. Every changed session is fetched with only the requests the
 * hub has not seen yet. Errors back off and are recorded; they never escape.
 */
import type { SensorConfig } from './sensors.js';
import type { HubStore, StoredSession } from './store.js';

export interface PollerOptions {
  /** Seconds a change-feed request may wait for news (trap max 30). */
  waitSec?: number;
  healthIntervalMs?: number;
  maxBackoffMs?: number;
  fetch?: typeof fetch;
  log?: (m: string) => void;
}

interface Change {
  id: string;
  rev: number;
  category?: string;
  ip?: string;
  createdAt: number;
  lastSeenAt: number;
  tokens?: number;
  requestCount: number;
  [k: string]: unknown;
}
interface ChangePage {
  epoch: string;
  cursor: number;
  changes: Change[];
  more: boolean;
  /** Sessions changed after this page (traps 0.5.1+). */
  remaining?: number;
}
interface Detail {
  session: {
    requests: { ts: number }[];
    markersSeen?: string[];
    foreignCores?: string[];
    signals?: Record<string, unknown>;
    score?: Record<string, unknown>;
    ips?: string[];
    userAgents?: string[];
    headerFingerprint?: string;
    captures?: unknown[];
    identifiedBy?: string;
  };
  requestsOffset: number;
  canaries: Record<string, unknown>[];
}

class HttpError extends Error {
  constructor(readonly status: number) {
    super(`HTTP ${status}`);
  }
}

const sleep = (ms: number, signal: AbortSignal) =>
  new Promise<void>((ok) => {
    if (signal.aborted) return ok();
    const t = setTimeout(ok, ms);
    signal.addEventListener('abort', () => (clearTimeout(t), ok()), { once: true });
  });

export class SensorPoller {
  private readonly ctl = new AbortController();
  private readonly wait: number;
  private readonly fetch: typeof fetch;
  private healthTimer?: ReturnType<typeof setInterval>;
  private loop?: Promise<void>;

  constructor(
    readonly sensor: SensorConfig,
    private readonly store: HubStore,
    private readonly opts: PollerOptions = {},
  ) {
    this.wait = Math.min(Math.max(opts.waitSec ?? 25, 0), 30);
    this.fetch = opts.fetch ?? fetch;
  }

  start(): void {
    void this.health();
    this.healthTimer = setInterval(() => void this.health(), this.opts.healthIntervalMs ?? 30_000);
    this.healthTimer.unref?.();
    this.loop = this.run();
  }

  async stop(): Promise<void> {
    this.ctl.abort();
    clearInterval(this.healthTimer);
    await this.loop?.catch(() => undefined);
  }

  private async get<T>(path: string, timeoutMs: number): Promise<T> {
    const res = await this.fetch(this.sensor.url + path, {
      headers: {
        accept: 'application/json',
        ...(this.sensor.token ? { authorization: `Bearer ${this.sensor.token}` } : {}),
      },
      signal: AbortSignal.any([this.ctl.signal, AbortSignal.timeout(timeoutMs)]),
    });
    if (!res.ok) {
      await res.body?.cancel();
      throw new HttpError(res.status);
    }
    const body = (await res.json()) as T;
    this.store.touch(this.sensor.name, Date.now());
    return body;
  }

  private fail(e: unknown): void {
    if (this.ctl.signal.aborted) return;
    const msg =
      e instanceof HttpError && e.status === 401
        ? 'unauthorized: check the hub token'
        : (e as Error).message || String(e);
    this.store.setError(this.sensor.name, msg, Date.now());
  }

  async health(): Promise<void> {
    try {
      const h = await this.get<Record<string, unknown>>('/api/health', 10_000);
      const now = Date.now();
      this.store.setHealth(this.sensor.name, h, now);
      const d = h.disk as { freeBytes?: unknown; totalBytes?: unknown } | undefined;
      if (d && typeof d.freeBytes === 'number' && typeof d.totalBytes === 'number')
        this.store.addDiskSample(this.sensor.name, now, d.freeBytes, d.totalBytes);
    } catch (e) {
      this.fail(e);
    }
  }

  private async run(): Promise<void> {
    let backoff = 1000;
    const max = this.opts.maxBackoffMs ?? 60_000;
    while (!this.ctl.signal.aborted) {
      try {
        await this.syncOnce();
        backoff = 1000;
      } catch (e) {
        this.fail(e);
        await sleep(backoff, this.ctl.signal);
        backoff = Math.min(backoff * 2, max);
      }
    }
  }

  /** One change-feed page (waits up to `waitSec` when there is nothing new). */
  async syncOnce(): Promise<number> {
    const name = this.sensor.name;
    const state = this.store.state(name);
    const page = await this.get<ChangePage>(
      `/api/changes?after=${state.cursor}&limit=200&wait=${this.wait}`,
      (this.wait + 15) * 1000,
    );
    if (state.epoch && page.epoch !== state.epoch) {
      // The trap's store was reset: start over from the beginning of the new one.
      this.store.setCursor(name, page.epoch, 0);
      this.store.addEvent({
        ts: Date.now(),
        sensor: name,
        session: null,
        type: 'sensor.reset',
        category: null,
        data: { from: state.epoch, to: page.epoch },
      });
      return 0;
    }
    // A sensor seen for the first time is backfilled quietly (no per-request events).
    const backfill = state.cursor === 0;
    this.store.syncPage(name, page.changes.length, page.more, page.remaining, Date.now());
    for (const c of page.changes) {
      if (this.ctl.signal.aborted) return 0;
      await this.syncSession(c, backfill);
      this.store.syncStep(name, Number(c.lastSeenAt) || 0, Date.now());
    }
    this.store.setCursor(name, page.epoch, page.cursor);
    this.store.syncPageDone(name, page.more, Date.now());
    if (!this.store.state(name).lastOk) void this.health();
    return page.changes.length;
  }

  private async syncSession(c: Change, backfill: boolean): Promise<void> {
    const name = this.sensor.name;
    const prev = this.store.getSession(name, c.id);
    let detail: Detail | undefined;
    try {
      detail = await this.get<Detail>(
        `/api/sessions/${encodeURIComponent(c.id)}?requestsAfter=${prev?.reqNext ?? 0}`,
        15_000,
      );
    } catch (e) {
      if (!(e instanceof HttpError && e.status === 404)) throw e; // pruned meanwhile: keep the summary
    }
    const category = String(c.category ?? 'unclassified');
    const s = detail?.session;
    const reqs = s?.requests ?? [];
    const offset = detail?.requestsOffset ?? prev?.reqNext ?? 0;
    const canaryReuse = Number(s?.signals?.canaryReuse ?? prev?.canaryReuse ?? 0);
    const row: StoredSession = {
      sensor: name,
      id: c.id,
      summary: c,
      extra: s
        ? {
            ips: s.ips ?? [],
            userAgents: s.userAgents ?? [],
            headerFingerprint: s.headerFingerprint ?? '',
            identifiedBy: s.identifiedBy ?? '',
            score: s.score ?? {},
            signals: s.signals ?? {},
            captures: (s.captures ?? []).slice(-20),
          }
        : null,
      category,
      ip: typeof c.ip === 'string' ? c.ip : null,
      createdAt: Number(c.createdAt),
      lastSeen: Number(c.lastSeenAt),
      tokens: Number(c.tokens ?? 0),
      reqNext: reqs.length ? offset + reqs.length : (prev?.reqNext ?? 0),
      canaryReuse,
    };
    const ev = (ts: number, type: string, data: Record<string, unknown>) =>
      this.store.addEvent({ ts, sensor: name, session: c.id, type, category, data });

    this.store.db.exec('BEGIN');
    try {
      this.store.putSession(row);
      if (reqs.length) this.store.addRequests(name, c.id, offset, reqs);
      for (const k of detail?.canaries ?? []) this.store.putCanary(name, c.id, k);
      this.store.putMarkers(name, c.id, [...(s?.markersSeen ?? []), ...(s?.foreignCores ?? [])]);
      if (!prev)
        ev(row.createdAt, 'session.new', {
          ip: row.ip,
          userAgent: c.userAgent,
          tool: c.tool,
        });
      else if (prev.category !== category)
        ev(row.lastSeen, 'reclassified', { from: prev.category, to: category });
      if (!backfill) {
        // Captured form/JSON fields newer than what the hub already had.
        const seenUpTo = Math.max(
          0,
          ...((prev?.extra?.captures as { ts?: number }[] | undefined) ?? []).map((x) =>
            Number(x.ts ?? 0),
          ),
        );
        for (const cap of (s?.captures ?? []) as Record<string, unknown>[])
          if (Number(cap.ts) > seenUpTo)
            ev(Number(cap.ts), 'capture', {
              path: cap.path,
              via: cap.via,
              fields: cap.fields,
              ip: row.ip,
            });
      }
      if (!backfill)
        for (const r of reqs as Record<string, unknown>[])
          ev(Number(r.ts), 'request', {
            method: r.method,
            path: r.path,
            query: r.query,
            status: r.status,
            node: r.node,
            markers: r.markers,
            ip: row.ip,
          });
      // A link forms when both sides are known, whichever sensor was read last.
      for (const l of this.store.takeNewLinks()) {
        const user = this.store.getSession(l.seenOn.sensor, l.seenOn.id);
        this.store.addEvent({
          ts: user?.lastSeen ?? row.lastSeen,
          sensor: l.seenOn.sensor,
          session: l.seenOn.id,
          type: 'canary.reused',
          category: user?.category ?? null,
          data: {
            count: 1,
            kind: l.kind,
            core: l.core,
            issuedOn: l.issuedOn,
            issuedAt: l.issuedAt,
            crossSensor: l.issuedOn.sensor !== l.seenOn.sensor,
          },
        });
      }
      this.store.db.exec('COMMIT');
    } catch (e) {
      this.store.db.exec('ROLLBACK');
      throw e;
    }
  }
}
