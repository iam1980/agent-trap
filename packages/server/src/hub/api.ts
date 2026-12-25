/**
 * Hub HTTP API and console, as a Web Fetch handler. Same-origin JSON for the
 * console; everything is read-only. Sensor tokens never leave the hub.
 */
import { dirname } from 'node:path';
import { DASHBOARD_HEADERS, authorized, diskUsage, fromBase64 } from '@agent-trap/core';
import { buildIocs, canariesCsv, iocsCsv, ipsText, stixBundle } from './export.js';
import { HUB_ASSETS } from './ui/assets.generated.js';
import { actorGroups, actorId, actorLead, refKey } from './actors.js';
import { hostRows } from './hosts.js';
import {
  MIN_REQUESTS,
  SEQ_LEN,
  normalizePath,
  operatorGroups,
  operatorId,
  operatorStrength,
  sharedRoute,
  type OperatorGroup,
} from './operators.js';
import { AlertMonitor, compareVersions, newestVersion, SILENT_MS } from './alerts.js';
import type { IgnoreEntry, OwnMatcher, SensorConfig } from './sensors.js';
import type { IntelWorker } from './intel.js';
import { SESSION_SORT, type HubStore, type StoredSession } from './store.js';

export { actorGroups } from './actors.js';

/** A sensor counts as online if its health answered within this window. */
export const ONLINE_MS = 90_000;
const MAX_WAIT_MS = 30_000;
const HOUR = 3_600_000;
const DAY = 86_400_000;

export interface HubApiOptions {
  store: HubStore;
  sensors: () => SensorConfig[];
  /** Your own addresses (hub ignore list): marked "yours", left out of alerts. */
  own?: () => OwnMatcher;
  /** Threat intel: cached lookups per address, and reporting status. */
  intel?: IntelWorker;
  ignore?: () => IgnoreEntry[];
  /** Required on every request when set (Bearer, or Basic with any user). */
  token?: string;
  now?: () => number;
  info?: { host: string; port: number; version: string; dir?: string };
  alerts?: AlertMonitor;
}

const ASSET_TYPES: Record<string, string> = {
  'index.html': 'text/html; charset=utf-8',
  'hub.js': 'text/javascript; charset=utf-8',
  'hub.css': 'text/css; charset=utf-8',
  'logo.png': 'image/png',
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

function text(body: string, type: string, filename?: string): Response {
  return new Response(body, {
    headers: {
      'content-type': `${type}; charset=utf-8`,
      'cache-control': 'no-store',
      'x-content-type-options': 'nosniff',
      ...(filename ? { 'content-disposition': `attachment; filename="${filename}"` } : {}),
    },
  });
}

const DAY_MS = 86_400_000;

function sessionOut(s: StoredSession, own?: OwnMatcher) {
  const mine = own?.(s.ip, [s.createdAt, s.lastSeen]);
  return {
    sensor: s.sensor,
    ...s.summary,
    category: s.category,
    ...(mine ? { yours: { cidr: mine.cidr, ...(mine.note ? { note: mine.note } : {}) } } : {}),
  };
}

const versionOf = (h: Record<string, unknown> | null) =>
  h && typeof h.version === 'string' ? h.version : undefined;

export function createHubHandler(opts: HubApiOptions) {
  const { store } = opts;
  const now = opts.now ?? Date.now;
  const ownOf = opts.own ?? (() => () => undefined);
  const monitor = opts.alerts ?? new AlertMonitor(store, opts.sensors, undefined, ownOf);
  const out = (s: StoredSession) => sessionOut(s, ownOf());

  /** The trap's public address(es): the configured one, else the DNS names it reports. */
  function publicUrls(
    cfg: SensorConfig,
    health: Record<string, unknown> | null | undefined,
  ): string[] {
    if (cfg.public) return [cfg.public];
    const hosts = Array.isArray(health?.publicHosts) ? health.publicHosts : [];
    return hosts
      .filter(
        (h): h is string => typeof h === 'string' && /^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$/.test(h),
      )
      .slice(0, 8)
      .map((h) => `https://${h}`);
  }

  /** Visits per hostname: known names, by address, and names nobody gave the trap. */
  function hostsOut(days: number, sensor?: string) {
    const known = new Map<string, Set<string>>();
    for (const cfg of opts.sensors()) {
      if (sensor && cfg.name !== sensor) continue;
      const health = store.state(cfg.name).health;
      const names = Array.isArray(health?.publicHosts) ? health.publicHosts : [];
      const set = new Set(names.filter((n): n is string => typeof n === 'string'));
      try {
        if (cfg.public) set.add(new URL(cfg.public).hostname);
      } catch {
        /* not a URL */
      }
      for (const n of set) if (/^[\d.]+$/.test(n) || n.startsWith('[')) set.delete(n);
      known.set(cfg.name, set);
    }
    const own = ownOf();
    const all = store.hostVisits(now() - days * DAY, sensor);
    return {
      // When names started being recorded (within the range): older requests have none.
      hostsSince: all.length ? Math.min(...all.map((v) => v.first)) : null,
      hosts: hostRows(
        all.filter((v) => !own(v.ip, [v.createdAt, v.lastSeen])),
        known,
      ),
    };
  }

  function sensorStatus(cfg: SensorConfig, newest: string | undefined) {
    const st = store.state(cfg.name);
    const t = now();
    const online =
      st.lastOk != null &&
      t - st.lastOk < ONLINE_MS &&
      !(st.lastErrorAt != null && st.lastErrorAt > st.lastOk);
    const counts = store.sensorCounts(cfg.name);
    const version = versionOf(st.health);
    const trend = store.diskTrend(cfg.name, t);
    const contact = st.lastContact ?? st.lastOk;
    return {
      name: cfg.name,
      url: cfg.url,
      region: cfg.region ?? null,
      publicUrls: publicUrls(cfg, st.health),
      tokenSet: !!cfg.token,
      status: online
        ? 'online'
        : st.lastOk == null && st.lastError == null
          ? 'connecting'
          : 'offline',
      silent: contact != null && t - contact > SILENT_MS,
      lastOk: st.lastOk,
      lastContact: contact,
      lastError: st.lastError,
      lastErrorAt: st.lastErrorAt,
      version: version ?? null,
      outdated: !!(version && newest && compareVersions(version, newest) < 0),
      health: st.health,
      disk: {
        ...((st.health?.disk as Record<string, unknown> | undefined) ?? {}),
        trend: trend ? { daysLeft: trend.daysLeft, bytesPerDay: trend.bytesPerDay } : null,
      },
      epoch: st.epoch,
      cursor: st.cursor,
      ...counts,
      who24: store.activeByCategory(cfg.name, t - DAY),
      sync: store.syncProgress(cfg.name, t),
      lastHour: store.activitySince(cfg.name, t - HOUR),
      probes24: store.topProbes(cfg.name, t - DAY, 3),
      hourly: store.hourly(cfg.name, t, 48),
    };
  }

  /** The newest cross-sensor canary reuse of the last 24 h, for the banner. */
  function bannerEvent() {
    const links = store.links();
    for (const e of store.eventsOfType(['canary.reused'], now() - DAY, 20)) {
      const d = e.data as { crossSensor?: boolean; kind?: string; issuedOn?: { sensor: string } };
      if (!d.crossSensor || !e.session) continue;
      const who = store.getSession(e.sensor, e.session);
      if (who && ownOf()(who.ip, [who.createdAt, who.lastSeen])) continue;
      const g = actorGroups(links).find((x) =>
        x.members.some((m) => refKey(m) === refKey({ sensor: e.sensor, id: e.session! })),
      );
      return {
        seq: e.seq,
        ts: e.ts,
        kind: d.kind ?? null,
        issuedOn: d.issuedOn?.sensor ?? null,
        seenOn: e.sensor,
        actor: g ? actorId(g.members) : null,
      };
    }
    return null;
  }

  function actorSummaries() {
    return actorGroups(store.links())
      .map((g) => {
        const members = g.members
          .map((m) => store.getSession(m.sensor, m.id))
          .filter((s): s is StoredSession => !!s);
        const sensors = [...new Set(g.members.map((m) => m.sensor))];
        return {
          id: actorId(g.members),
          sensors,
          crossSensor: sensors.length > 1,
          firstSeen: Math.min(...members.map((m) => m.createdAt)),
          lastSeen: Math.max(...members.map((m) => m.lastSeen)),
          tokens: members.reduce((a, m) => a + m.tokens, 0),
          requests: members.reduce((a, m) => a + Number(m.summary.requestCount ?? 0), 0),
          ...actorLead(members),
          disclosed: members.reduce((a, m) => a + Number(m.summary.disclosed ?? 0), 0),
          yours: members.some((m) => !!ownOf()(m.ip, [m.createdAt, m.lastSeen])),
          members: members.map(out),
          links: g.links,
        };
      })
      .sort((a, b) => b.lastSeen - a.lastSeen);
  }

  /** Reputation of a page's attacker addresses; opening the page looks them up next. */
  function intelOf(attackers: ReadonlyMap<string, boolean>) {
    return opts.intel
      ? Object.fromEntries(
          [...attackers]
            .slice(0, 20)
            .map(([ip, bad]) => [ip, opts.intel!.lookup(ip, bad && attackers.size <= 8)]),
        )
      : {};
  }

  function actorDetail(id: string) {
    const g = actorGroups(store.links()).find((x) => actorId(x.members) === id);
    if (!g) return undefined;
    const summary = actorSummaries().find((a) => a.id === id)!;
    const members = g.members
      .map((m) => store.getSession(m.sensor, m.id))
      .filter((s): s is StoredSession => !!s)
      .map((s) => ({
        ...out(s),
        extra: s.extra,
        requests: store.requests(s.sensor, s.id, 300).reverse(),
        canaries: store.canariesOf(s.sensor, s.id),
      }));
    // Attacker addresses of the actor; opening its page looks them up next.
    const attackers = new Map<string, boolean>();
    for (const m of g.members) {
      const st = store.getSession(m.sensor, m.id);
      if (!st?.ip) continue;
      const bad = st.category === 'scanner' || st.category === 'ai-agent';
      attackers.set(st.ip, (attackers.get(st.ip) ?? false) || bad);
    }
    return { ...summary, members, intel: intelOf(attackers) };
  }

  /** How far back "likely same operator" looks, and how long one computation is reused. */
  const OPERATOR_WINDOW_MS = 30 * DAY;
  const OPERATOR_CACHE_MS = 60_000;
  let operatorCache: { at: number; groups: OperatorGroup[] } | undefined;

  /**
   * Sessions that behaved identically (same headers, same walk through the trap, similar
   * size, started close together), grouped. Inferred, never proof: see operators.ts. Your
   * own addresses are left out, so your tests never join an attacker's group.
   */
  function operators(t: number): OperatorGroup[] {
    if (operatorCache && t - operatorCache.at < OPERATOR_CACHE_MS) return operatorCache.groups;
    const own = ownOf();
    const base = store
      .operatorCandidates(t - OPERATOR_WINDOW_MS, MIN_REQUESTS)
      .filter((c) => !own(c.ip, [c.createdAt, c.lastSeen]));
    // Only fingerprints seen at least twice need their paths read.
    const seen = new Map<string, number>();
    for (const c of base) seen.set(c.fingerprint, (seen.get(c.fingerprint) ?? 0) + 1);
    const cands = base
      .filter((c) => (seen.get(c.fingerprint) ?? 0) > 1)
      .map((c) => ({
        ...c,
        sequence: store.requestPaths(c.sensor, c.id, SEQ_LEN).map(normalizePath),
      }));
    const groups = operatorGroups(cands);
    operatorCache = { at: t, groups };
    return groups;
  }

  /** ISP or network of an address, from intel already fetched (never triggers a lookup). */
  function networkOf(ip: string): string | null {
    for (const r of store.intelFor(ip)) {
      const d = r.data;
      if (typeof d.isp === 'string' && d.isp) return d.isp;
      if (typeof d.asName === 'string' && d.asName) return d.asName;
    }
    return null;
  }

  function operatorOut(g: OperatorGroup) {
    const members = g.members
      .map((m) => store.getSession(m.sensor, m.id))
      .filter((s): s is StoredSession => !!s);
    const ips = [...new Set(members.map((m) => m.ip).filter((x): x is string => !!x))];
    const networks = [
      ...new Set(
        ips
          .slice(0, 20)
          .map(networkOf)
          .filter((x): x is string => !!x),
      ),
    ];
    return {
      id: g.id,
      basis: 'behaviour' as const,
      ...operatorStrength(
        members.map((m) => ({
          category: m.category,
          ip: m.ip,
          userAgent: typeof m.summary.userAgent === 'string' ? m.summary.userAgent : '',
          createdAt: m.createdAt,
        })),
      ),
      fingerprint: g.fingerprint,
      similarity: g.similarity,
      firstStart: g.firstStart,
      lastStart: g.lastStart,
      lastSeen: Math.max(...members.map((m) => m.lastSeen)),
      sensors: [...new Set(members.map((m) => m.sensor))],
      ips: ips.length,
      networks,
      tokens: members.reduce((a, m) => a + m.tokens, 0),
      ...actorLead(members),
      members: members.sort((a, b) => a.createdAt - b.createdAt).map(out),
    };
  }

  /**
   * Everything about one group. Its id comes from its smallest member, so it can change
   * when another session joins; an old link still finds the group through that session.
   */
  function operatorDetail(id: string) {
    const all = operators(now());
    const g =
      all.find((x) => x.id === id) ??
      all.find((x) => x.members.some((m) => operatorId([m]) === id));
    if (!g) return undefined;
    const base = operatorOut(g);
    // Same order as base.members.
    const refs = g.members
      .map((m) => store.getSession(m.sensor, m.id))
      .filter((x): x is StoredSession => !!x)
      .sort((a, b) => a.createdAt - b.createdAt);
    const route = sharedRoute(
      refs.map((r) =>
        store
          .firstSteps(r.sensor, r.id, SEQ_LEN)
          .map((s) => ({ ...s, path: normalizePath(s.path) })),
      ),
    );
    const count = (xs: string[]) => {
      const n = new Map<string, number>();
      for (const x of xs) n.set(x, (n.get(x) ?? 0) + 1);
      return [...n].sort((a, b) => b[1] - a[1]);
    };
    const inGroup = new Set(refs.map(refKey));
    const attackers = new Map(refs.flatMap((r) => (r.ip ? [[r.ip, true] as const] : [])));
    return {
      ...base,
      window: SEQ_LEN,
      members: base.members.map((m, i) => ({ ...m, similarity: route.similarity[i] })),
      reference:
        route.reference < 0
          ? null
          : { sensor: refs[route.reference]!.sensor, id: refs[route.reference]!.id },
      route: route.steps,
      requests: refs.reduce((a, r) => a + Number(r.summary.requestCount ?? 0), 0),
      canaryReuse: refs.reduce((a, r) => a + r.canaryReuse, 0),
      userAgents: count(refs.map((r) => String(r.summary.userAgent ?? ''))).map(([ua, n]) => ({
        ua,
        sessions: n,
      })),
      addresses: count(refs.flatMap((r) => (r.ip ? [r.ip] : []))).map(([ip, n]) => ({
        ip,
        sessions: n,
        network: networkOf(ip),
      })),
      // Proven ties, where some of these sessions also have them.
      actors: actorGroups(store.links())
        .filter((a) => a.members.some((m) => inGroup.has(refKey(m))))
        .map((a) => actorId(a.members)),
      intel: intelOf(attackers),
    };
  }

  /**
   * The hub database: its size, how fast it grows (size over the days of data it holds) and
   * how long the disk lasts at that rate. The hub keeps everything, so this only goes up.
   */
  function storageOut(t: number) {
    const st = store.storageStats();
    if (st.path === ':memory:') return null;
    const total = st.bytes + st.walBytes;
    const spanDays = st.oldest ? Math.max(1, (t - st.oldest) / DAY_MS) : 0;
    const perDay = spanDays ? Math.round(total / spanDays) : 0;
    const disk = diskUsage(dirname(st.path));
    return {
      path: st.path,
      bytes: total,
      walBytes: st.walBytes,
      sessions: st.sessions,
      requests: st.requests,
      oldest: st.oldest,
      perDay,
      ...(disk
        ? {
            disk,
            daysLeft: perDay > 0 ? Math.floor(disk.freeBytes / perDay) : null,
          }
        : {}),
    };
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
      return new Response(
        ASSET_TYPES[asset]!.startsWith('image/')
          ? (fromBase64(HUB_ASSETS[asset]!) as BodyInit)
          : HUB_ASSETS[asset],
        {
          headers: { 'content-type': ASSET_TYPES[asset]!, ...DASHBOARD_HEADERS },
        },
      );

    const num = (k: string, d: number, max: number) => {
      const v = Math.floor(Number(url.searchParams.get(k) ?? d));
      return Number.isFinite(v) && v >= 0 ? Math.min(v, max) : d;
    };

    // Small and cheap: the console polls it every few seconds for the sidebar sync monitor.
    if (path === '/api/sync') {
      const t = now();
      return respond(200, {
        now: t,
        sensors: opts.sensors().map((cfg) => {
          const st = store.state(cfg.name);
          const online =
            st.lastOk != null &&
            t - st.lastOk < ONLINE_MS &&
            !(st.lastErrorAt != null && st.lastErrorAt > st.lastOk);
          const contact = st.lastContact ?? st.lastOk;
          return {
            name: cfg.name,
            status: online
              ? 'online'
              : st.lastOk == null && st.lastError == null
                ? 'connecting'
                : 'offline',
            silent: contact != null && t - contact > SILENT_MS,
            lastContact: contact,
            lastError: st.lastError,
            sync: store.syncProgress(cfg.name, t),
          };
        }),
      });
    }
    // --- exports for firewalls, SIEMs and threat-intel platforms -------------------------
    if (path.startsWith('/api/export/')) {
      const t = now();
      const what = path.slice('/api/export/'.length);
      if (what === 'canaries.csv') {
        const rows = store.canaries(100_000).map((c) => ({
          core: String(c.core),
          token: String(c.token),
          kind: String(c.kind),
          sensor: String(c.sensor),
          session: String(c.session),
          path: c.path === null || c.path === undefined ? null : String(c.path),
          issuedAt: Number(c.issuedAt),
          reused: c.reusedOn.length,
        }));
        return text(canariesCsv(rows), 'text/csv', 'agent-trap-canaries.csv');
      }
      const days = num('days', 30, 365);
      const minQ = url.searchParams.get('min');
      const catQ = url.searchParams.get('category');
      const groups = actorGroups(store.links());
      const actorBy = new Map<string, string>();
      for (const g of groups) {
        const id = actorId(g.members);
        for (const m of g.members) actorBy.set(refKey(m), id);
      }
      const iocs = buildIocs(store.attackerRows(t - days * DAY_MS), {
        ...(minQ === 'low' || minQ === 'medium' || minQ === 'high' ? { minConfidence: minQ } : {}),
        ...(catQ === 'ai-agent' || catQ === 'scanner' ? { category: catQ } : {}),
        own: ownOf(),
        actorOf: (sensor, id) => actorBy.get(refKey({ sensor, id })),
      });
      if (what === 'ips.txt') return text(ipsText(iocs), 'text/plain');
      if (what === 'iocs.csv') return text(iocsCsv(iocs), 'text/csv', 'agent-trap-iocs.csv');
      if (what === 'stix.json')
        return new Response(JSON.stringify(stixBundle(iocs, { now: t }), null, 1), {
          headers: {
            'content-type': 'application/stix+json; version=2.1; charset=utf-8',
            'cache-control': 'no-store',
            'x-content-type-options': 'nosniff',
          },
        });
      return respond(404, { error: 'unknown export' });
    }

    if (path === '/api/fleet') {
      const t = now();
      const cfgs = opts.sensors();
      const newest = newestVersion(cfgs.map((c) => versionOf(store.state(c.name).health)));
      const sensors = cfgs.map((c) => sensorStatus(c, newest));
      const latest = store.latestEvents(1)[0];
      const last30 = store.totalsSince(t - 30 * DAY);
      return respond(200, {
        now: t,
        hub: opts.info ? { ...opts.info, storage: 'sqlite' } : null,
        ignore: opts.ignore?.() ?? [],
        intel: opts.intel ? opts.intel.status() : null,
        storage: storageOut(t),
        newestVersion: newest ?? null,
        sensors,
        totals: {
          sensors: sensors.length,
          online: sensors.filter((s) => s.status === 'online').length,
          sessions: sensors.reduce((a, s) => a + s.sessions, 0),
          tokens: sensors.reduce((a, s) => a + s.tokens, 0),
          sessions30: last30.sessions,
          tokens30: last30.tokens,
          regions: [...new Set(cfgs.map((c) => c.region).filter(Boolean))],
          byCategory: sensors.reduce<Record<string, number>>((a, s) => {
            for (const [k, v] of Object.entries(s.byCategory)) a[k] = (a[k] ?? 0) + v;
            return a;
          }, {}),
        },
        attention: monitor.current(t),
        banner: bannerEvent(),
        daily: store.daily(t, 30).map((d) => ({
          day: d.day,
          sessions: Object.values(d.byCategory).reduce((a, b) => a + b, 0),
        })),
        lastEvent: latest ? latest.ts : null,
        lastSeq: store.lastSeq(),
      });
    }
    if (path === '/api/events') {
      const limit = Math.max(1, num('limit', 100, 1000));
      const latest = url.searchParams.get('after') === null;
      if (latest)
        return respond(200, {
          events: store
            .latestEvents(limit, {
              sensor: (url.searchParams.get('sensor') ?? '').slice(0, 64),
              kind: (url.searchParams.get('kind') ?? '').slice(0, 16),
            })
            .reverse(),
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
      const ip = url.searchParams.get('ip');
      const sensor = url.searchParams.get('sensor') ?? undefined;
      if (ip)
        return respond(
          200,
          store
            .sessionsByIp(ip.slice(0, 64))
            .filter((s) => !sensor || s.sensor === sensor)
            .map(out),
        );
      const category = url.searchParams.get('category') ?? undefined;
      const q = url.searchParams.get('q') ?? undefined;
      const sort = url.searchParams.get('sort') ?? undefined;
      const query = {
        ...(sensor ? { sensor } : {}),
        ...(category ? { category } : {}),
        ...(q ? { q } : {}),
        ...(sort && Object.hasOwn(SESSION_SORT, sort) ? { sort } : {}),
        dir: url.searchParams.get('dir') === 'asc' ? ('asc' as const) : ('desc' as const),
      };
      const list = store
        .listSessions({ ...query, limit: Math.max(1, num('limit', 100, 1000)) })
        .map(out);
      // The console asks for the total so it can say "300 of 4,210".
      if (url.searchParams.get('total') === '1')
        return respond(200, { sessions: list, total: store.countSessions(query) });
      return respond(200, list);
    }
    const m = /^\/api\/sessions\/([A-Za-z0-9._-]{1,40})\/([\w-]{1,64})$/.exec(path);
    if (m) {
      const s = store.getSession(m[1]!, m[2]!);
      if (!s) return respond(404, { error: 'not found' });
      const me = { sensor: s.sensor, id: s.id };
      const group = actorGroups(store.links()).find((g) =>
        g.members.some((x) => refKey(x) === refKey(me)),
      );
      const linked = (group?.members ?? [])
        .filter((x) => refKey(x) !== refKey(me))
        .map((x) => store.getSession(x.sensor, x.id))
        .filter((x): x is StoredSession => !!x)
        .map(out);
      return respond(200, {
        session: { ...out(s), extra: s.extra },
        requests: store.requests(s.sensor, s.id),
        canaries: store.canariesOf(s.sensor, s.id),
        actor: group ? actorId(group.members) : null,
        actorLead: group
          ? actorLead(
              group.members
                .map((x) => store.getSession(x.sensor, x.id))
                .filter((x): x is StoredSession => !!x),
            )
          : null,
        linked,
        links: group?.links ?? [],
        operator: (() => {
          const g = operators(now()).find((x) => x.members.some((y) => refKey(y) === refKey(me)));
          if (!g) return null;
          const ms = g.members
            .map((x) => store.getSession(x.sensor, x.id))
            .filter((x): x is StoredSession => !!x)
            .map((x) => ({
              category: x.category,
              ip: x.ip,
              userAgent: typeof x.summary.userAgent === 'string' ? x.summary.userAgent : '',
              createdAt: x.createdAt,
            }));
          return {
            id: g.id,
            size: g.members.length,
            similarity: g.similarity,
            basis: 'behaviour',
            ...operatorStrength(ms),
          };
        })(),
        // Someone is looking at this attacker: its address is looked up next.
        intel:
          s.ip && opts.intel
            ? opts.intel.lookup(s.ip, s.category === 'scanner' || s.category === 'ai-agent')
            : [],
      });
    }
    if (path === '/api/traffic') {
      const days = Math.max(1, num('days', 30, 365));
      const sensor = url.searchParams.get('sensor') || undefined;
      return respond(200, {
        days: store.daily(now(), days, sensor),
        nodes: store.nodeCounts(now() - days * DAY, sensor),
        ...hostsOut(days, sensor),
        sensor: sensor ?? null,
      });
    }
    if (path === '/api/actors') return respond(200, actorSummaries());
    if (path === '/api/operators') return respond(200, operators(now()).map(operatorOut));
    const o = /^\/api\/operators\/(O-[\w-]{1,16})$/.exec(path);
    if (o) {
      const d = operatorDetail(o[1]!);
      return d ? respond(200, d) : respond(404, { error: 'not found' });
    }
    const a = /^\/api\/actors\/(A-[\w-]{1,16})$/.exec(path);
    if (a) {
      const d = actorDetail(a[1]!);
      return d ? respond(200, d) : respond(404, { error: 'not found' });
    }
    if (path === '/api/canaries') return respond(200, store.canaries(1000));
    if (path === '/api/intel/reports') return respond(200, store.intelReports(100));
    if (path === '/api/alerts') {
      const t = now();
      return respond(200, {
        active: monitor.current(t),
        history: store.alerts(500),
        events: store.eventsOfType(['canary.reused', 'sensor.reset'], t - 30 * DAY, 200),
      });
    }
    return respond(404, { error: 'not found' });
  };
}
