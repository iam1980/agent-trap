/**
 * Hub HTTP API and console, as a Web Fetch handler. Same-origin JSON for the
 * console; everything is read-only.
 */
import { DASHBOARD_HEADERS, authorized } from '@agent-trap/core';
import { HUB_ASSETS } from './ui/assets.generated.js';
import type { SensorConfig } from './sensors.js';
import type { HubStore, Link, SessionRef, StoredSession } from './store.js';

/** A sensor counts as online if its health answered within this window. */
export const ONLINE_MS = 90_000;
const MAX_WAIT_MS = 30_000;

export interface HubApiOptions {
  store: HubStore;
  sensors: () => SensorConfig[];
  /** Required on every request when set (Bearer, or Basic with any user). */
  token?: string;
  now?: () => number;
  info?: { host: string; port: number; version: string };
}

const ASSET_TYPES: Record<string, string> = {
  'index.html': 'text/html; charset=utf-8',
  'hub.js': 'text/javascript; charset=utf-8',
  'hub.css': 'text/css; charset=utf-8',
};

function respond(status: number, body: unknown, extra: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store',
      'x-content-type-options': 'nosniff',
      ...extra,
    },
  });
}

const sleep = (ms: number) => new Promise((ok) => setTimeout(ok, ms));

function key(r: SessionRef): string {
  return `${r.sensor}\u0000${r.id}`;
}

/** Group sessions joined by canary links (union-find). */
export function actorGroups(links: Link[]): { members: SessionRef[]; links: Link[] }[] {
  const parent = new Map<string, string>();
  const refs = new Map<string, SessionRef>();
  const find = (k: string): string => {
    let r = k;
    while (parent.get(r) !== r) r = parent.get(r)!;
    parent.set(k, r);
    return r;
  };
  const add = (r: SessionRef) => {
    const k = key(r);
    if (!parent.has(k)) {
      parent.set(k, k);
      refs.set(k, r);
    }
    return k;
  };
  for (const l of links) {
    const a = find(add(l.issuedOn));
    const b = find(add(l.seenOn));
    if (a !== b) parent.set(a, b);
  }
  const groups = new Map<string, { members: SessionRef[]; links: Link[] }>();
  for (const k of parent.keys()) {
    const root = find(k);
    if (!groups.has(root)) groups.set(root, { members: [], links: [] });
    groups.get(root)!.members.push(refs.get(k)!);
  }
  for (const l of links) groups.get(find(key(l.issuedOn)))!.links.push(l);
  return [...groups.values()];
}

function sessionOut(s: StoredSession) {
  return { sensor: s.sensor, ...s.summary, category: s.category };
}

export function createHubHandler(opts: HubApiOptions) {
  const { store } = opts;
  const now = opts.now ?? Date.now;

  function sensorStatus(cfg: SensorConfig) {
    const st = store.state(cfg.name);
    const t = now();
    const online =
      st.lastOk != null &&
      t - st.lastOk < ONLINE_MS &&
      !(st.lastErrorAt != null && st.lastErrorAt > st.lastOk);
    const counts = store.sensorCounts(cfg.name);
    return {
      name: cfg.name,
      url: cfg.url,
      region: cfg.region ?? null,
      status: online
        ? 'online'
        : st.lastOk == null && st.lastError == null
          ? 'connecting'
          : 'offline',
      lastOk: st.lastOk,
      lastError: st.lastError,
      lastErrorAt: st.lastErrorAt,
      health: st.health,
      epoch: st.epoch,
      cursor: st.cursor,
      ...counts,
      hourly: store.hourly(cfg.name, t, 48),
    };
  }

  function actors() {
    return actorGroups(store.links())
      .map((g) => {
        const members = g.members
          .map((m) => store.getSession(m.sensor, m.id))
          .filter((s): s is StoredSession => !!s);
        const sensors = [...new Set(g.members.map((m) => m.sensor))];
        return {
          id: members.length
            ? `A-${members
                .map((m) => m.id)
                .sort()[0]!
                .slice(1, 7)}`
            : 'A-?',
          sensors,
          crossSensor: sensors.length > 1,
          firstSeen: Math.min(...members.map((m) => m.createdAt)),
          lastSeen: Math.max(...members.map((m) => m.lastSeen)),
          tokens: members.reduce((a, m) => a + m.tokens, 0),
          members: members.map(sessionOut),
          links: g.links,
        };
      })
      .sort((a, b) => b.lastSeen - a.lastSeen);
  }

  return async (request: Request): Promise<Response> => {
    const url = new URL(request.url);
    const path = url.pathname;
    if (path === '/healthz') return respond(200, { ok: true });
    if (opts.token && !authorized(request.headers.get('authorization'), opts.token))
      return respond(
        401,
        { error: 'unauthorized' },
        {
          'www-authenticate': 'Basic realm="agent-trap hub", charset="UTF-8"',
        },
      );
    if (request.method !== 'GET') return respond(405, { error: 'read-only' });

    const asset = path === '/' ? 'index.html' : path.slice(1);
    if (ASSET_TYPES[asset] && HUB_ASSETS[asset] !== undefined)
      return new Response(HUB_ASSETS[asset], {
        headers: { 'content-type': ASSET_TYPES[asset]!, ...DASHBOARD_HEADERS },
      });

    const num = (k: string, d: number, max: number) => {
      const v = Math.floor(Number(url.searchParams.get(k) ?? d));
      return Number.isFinite(v) && v >= 0 ? Math.min(v, max) : d;
    };

    if (path === '/api/fleet') {
      const sensors = opts.sensors().map(sensorStatus);
      const latest = store.latestEvents(1)[0];
      return respond(200, {
        now: now(),
        hub: opts.info ?? null,
        sensors,
        totals: {
          sensors: sensors.length,
          online: sensors.filter((s) => s.status === 'online').length,
          sessions: sensors.reduce((a, s) => a + s.sessions, 0),
          tokens: sensors.reduce((a, s) => a + s.tokens, 0),
          byCategory: sensors.reduce<Record<string, number>>((a, s) => {
            for (const [k, v] of Object.entries(s.byCategory)) a[k] = (a[k] ?? 0) + v;
            return a;
          }, {}),
        },
        lastEvent: latest ? latest.ts : null,
        lastSeq: store.lastSeq(),
      });
    }
    if (path === '/api/events') {
      const limit = Math.max(1, num('limit', 100, 1000));
      const latest = url.searchParams.get('after') === null;
      if (latest)
        return respond(200, {
          events: store.latestEvents(limit).reverse(),
          lastSeq: store.lastSeq(),
        });
      const after = num('after', 0, Number.MAX_SAFE_INTEGER);
      const until = Date.now() + Math.min(num('wait', 0, 30) * 1000, MAX_WAIT_MS);
      let events = store.events(after, limit);
      while (!events.length && Date.now() < until && !request.signal?.aborted) {
        await sleep(500);
        events = store.events(after, limit);
      }
      return respond(200, {
        events,
        lastSeq: events.length ? events[events.length - 1]!.seq : after,
      });
    }
    if (path === '/api/sessions') {
      const sensor = url.searchParams.get('sensor') ?? undefined;
      const category = url.searchParams.get('category') ?? undefined;
      const list = store.listSessions({
        ...(sensor ? { sensor } : {}),
        ...(category ? { category } : {}),
        limit: Math.max(1, num('limit', 100, 1000)),
      });
      return respond(200, list.map(sessionOut));
    }
    const m = /^\/api\/sessions\/([A-Za-z0-9._-]{1,40})\/([\w-]{1,64})$/.exec(path);
    if (m) {
      const s = store.getSession(m[1]!, m[2]!);
      if (!s) return respond(404, { error: 'not found' });
      const me = { sensor: s.sensor, id: s.id };
      const group = actorGroups(store.links()).find((g) =>
        g.members.some((x) => key(x) === key(me)),
      );
      const linked = (group?.members ?? [])
        .filter((x) => key(x) !== key(me))
        .map((x) => store.getSession(x.sensor, x.id))
        .filter((x): x is StoredSession => !!x)
        .map(sessionOut);
      return respond(200, {
        session: { ...sessionOut(s), extra: s.extra },
        requests: store.requests(s.sensor, s.id),
        canaries: store.canariesOf(s.sensor, s.id),
        linked,
        links: group?.links ?? [],
      });
    }
    if (path === '/api/traffic') {
      const days = Math.max(1, num('days', 30, 365));
      const sensor = url.searchParams.get('sensor') || undefined;
      return respond(200, { days: store.daily(now(), days, sensor), sensor: sensor ?? null });
    }
    if (path === '/api/actors') return respond(200, actors());
    return respond(404, { error: 'not found' });
  };
}
