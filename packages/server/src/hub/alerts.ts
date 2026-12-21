/**
 * "Needs your eyes": conditions worth a look, computed from what the hub holds.
 * Each has a stable key so the hub can keep a history of when it started and cleared.
 */
import { actorGroups, actorId, refKey } from './actors.js';
import type { OwnMatcher, SensorConfig } from './sensors.js';
import type { HubStore } from './store.js';

export interface Condition {
  key: string;
  type: 'canary' | 'campaign' | 'silent' | 'disk' | 'version';
  sensor: string | null;
  title: string;
  body: string;
  data: Record<string, unknown>;
}

/** No reply for this long and a sensor needs your eyes. */
export const SILENT_MS = 10 * 60_000;
/** Disk projected to fill within this many days needs your eyes (or under 15% free). */
export const DISK_DAYS = 30;
export const LOW_DISK_PCT = 15;

const ORDER: Condition['type'][] = ['canary', 'campaign', 'silent', 'disk', 'version'];

/** Compare dotted versions numerically: <0 when a is older. */
export function compareVersions(a: string, b: string): number {
  const pa = a.split(/[.-]/).map((x) => parseInt(x, 10) || 0);
  const pb = b.split(/[.-]/).map((x) => parseInt(x, 10) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const d = (pa[i] ?? 0) - (pb[i] ?? 0);
    if (d) return d;
  }
  return 0;
}

export function newestVersion(versions: (string | undefined)[]): string | undefined {
  return versions
    .filter((v): v is string => typeof v === 'string' && /^\d/.test(v))
    .sort(compareVersions)
    .pop();
}

export function span(ms: number): string {
  const m = Math.max(1, Math.round(ms / 60_000));
  if (m < 60) return `${m} min`;
  const h = Math.floor(m / 60);
  if (h < 48) return m % 60 ? `${h} h ${m % 60} min` : `${h} h`;
  return `${Math.round(h / 24)} days`;
}

const hhmm = (ts: number) => new Date(ts).toISOString().slice(11, 16) + ' UTC';
const gb = (b: number) => `${(b / 1e9).toFixed(b >= 1e10 ? 0 : 1)} GB`;
const kindName = (k: string) => k.replace(/_/g, ' ');

export interface CampaignInput {
  sensor: string;
  id: string;
  ip: string;
  start: number;
  paths: string[];
}

export interface Campaign {
  kind: 'paths' | 'net16';
  key: string;
  sensors: string[];
  addresses: number;
  from: number;
  to: number;
  /** The shared path sequence (kind "paths"). */
  paths?: string[];
  /** The shared /16, e.g. "203.0.0.0/16" (kind "net16"), or the one all addresses share. */
  net16?: string;
  /** The address, when there is only one. */
  ip?: string;
}

function net16(ip: string): string | undefined {
  const m = /^(\d{1,3})\.(\d{1,3})\.\d{1,3}\.\d{1,3}$/.exec(ip);
  return m ? `${m[1]}.${m[2]}.0.0/16` : undefined;
}

/**
 * Scanner campaigns seen across sensors: sessions that share an IPv4 /16, or the same
 * first `minPaths` request paths (in order, at least 3 distinct), on at least `minSensors`
 * sensors within `windowMs` of each other.
 */
export function findCampaigns(
  sessions: CampaignInput[],
  opts: { windowMs?: number; minSensors?: number; minPaths?: number } = {},
): Campaign[] {
  const windowMs = opts.windowMs ?? 3_600_000;
  const minSensors = opts.minSensors ?? 3;
  const minPaths = opts.minPaths ?? 5;
  const groups = new Map<string, { kind: Campaign['kind']; items: CampaignInput[] }>();
  const add = (k: string, kind: Campaign['kind'], s: CampaignInput) => {
    if (!groups.has(k)) groups.set(k, { kind, items: [] });
    groups.get(k)!.items.push(s);
  };
  for (const s of sessions) {
    const n = net16(s.ip);
    if (n) add(`net16:${n}`, 'net16', s);
    if (s.paths.length >= minPaths) {
      const seq = s.paths.slice(0, minPaths);
      if (new Set(seq).size >= 3) add(`paths:${seq.join('\n')}`, 'paths', s);
    }
  }
  const out: Campaign[] = [];
  for (const [k, g] of groups) {
    const items = [...g.items].sort((a, b) => a.start - b.start);
    let best: CampaignInput[] | undefined;
    let bestSensors = 0;
    let j = 0;
    for (let i = 0; i < items.length; i++) {
      if (j < i) j = i;
      while (j + 1 < items.length && items[j + 1]!.start - items[i]!.start <= windowMs) j++;
      const win = items.slice(i, j + 1);
      const n = new Set(win.map((x) => x.sensor)).size;
      if (n > bestSensors || (n === bestSensors && best && win.length > best.length)) {
        best = win;
        bestSensors = n;
      }
    }
    if (!best || bestSensors < minSensors) continue;
    const ips = new Set(best.map((x) => x.ip));
    const nets = new Set(best.map((x) => net16(x.ip)));
    const c: Campaign = {
      kind: g.kind,
      key: k,
      sensors: [...new Set(best.map((x) => x.sensor))].sort(),
      addresses: ips.size,
      from: best[0]!.start,
      to: best[best.length - 1]!.start,
    };
    if (g.kind === 'paths') c.paths = k.slice(6).split('\n');
    if (nets.size === 1 && [...nets][0]) c.net16 = [...nets][0];
    if (ips.size === 1) c.ip = [...ips][0];
    out.push(c);
  }
  // A path campaign already explains its /16: keep the more specific one.
  return out.filter(
    (c) =>
      c.kind === 'paths' ||
      !out.some(
        (p) => p.kind === 'paths' && p.net16 === c.net16 && p.sensors.length >= c.sensors.length,
      ),
  );
}

export function campaignText(c: Campaign): { title: string; body: string } {
  const mins = span(Math.max(60_000, c.to - c.from));
  const n = c.sensors.length;
  const addr =
    c.addresses === 1
      ? `one address (${c.ip})`
      : `${c.addresses} addresses${c.net16 ? ` in ${c.net16}` : ''}`;
  if (c.kind === 'paths')
    return {
      title: `One scanner campaign, ${n} sensors`,
      body: `The same ${c.paths!.length}-path sequence (${c.paths!.slice(0, 3).join(', ')}, …) arrived on ${c.sensors.join(', ')} within ${mins}, from ${addr}.`,
    };
  if (c.addresses === 1)
    return {
      title: `One address, ${n} sensors`,
      body: `${c.ip} hit ${c.sensors.join(', ')} within ${mins}.`,
    };
  return {
    title: `One network, ${n} sensors`,
    body: `${c.addresses} addresses in ${c.net16} hit ${c.sensors.join(', ')} within ${mins}.`,
  };
}

/** Every condition that applies now, most important first. */
export function evaluate(
  store: HubStore,
  sensors: SensorConfig[],
  now: number,
  own: OwnMatcher = () => undefined,
): Condition[] {
  const out: Condition[] = [];
  const day = now - 86_400_000;
  const links = store.links();
  const groups = actorGroups(links);
  const actorFor = (sensor: string, id: string) => {
    const g = groups.find((x) => x.members.some((m) => refKey(m) === refKey({ sensor, id })));
    return g ? actorId(g.members) : undefined;
  };

  // 1. Canary issued on one sensor, presented on another (last 24 h).
  for (const e of store.eventsOfType(['canary.reused'], day, 50)) {
    const d = e.data as {
      crossSensor?: boolean;
      kind?: string;
      core?: string;
      issuedOn?: { sensor: string; id: string };
      issuedAt?: number;
    };
    if (!d.crossSensor || !d.issuedOn || !e.session) continue;
    const issuer = store.getSession(d.issuedOn.sensor, d.issuedOn.id);
    const user = store.getSession(e.sensor, e.session);
    // Your own tests reusing what the trap gave them are not news.
    const mine = (s: typeof user) => !!s && !!own(s.ip, [s.createdAt, s.lastSeen]);
    if (mine(user) || mine(issuer)) continue;
    const issuedAt = d.issuedAt || issuer?.createdAt;
    const newAddr = issuer && user && issuer.ip !== user.ip;
    const actor = actorFor(e.sensor, e.session);
    out.push({
      key: `canary:${d.core ?? ''}:${e.sensor}:${e.session}`,
      type: 'canary',
      sensor: e.sensor,
      title: 'Canary reused on another sensor',
      body:
        `A ${kindName(d.kind ?? 'credential')} issued on ${d.issuedOn.sensor}` +
        (issuedAt ? ` at ${hhmm(issuedAt)}` : '') +
        ` was used on ${e.sensor}` +
        (issuedAt && e.ts > issuedAt ? ` ${span(e.ts - issuedAt)} later` : '') +
        (newAddr ? ', from a new address.' : '.'),
      data: {
        at: e.ts,
        actor,
        kind: d.kind,
        issuedOn: d.issuedOn.sensor,
        seenOn: e.sensor,
        seq: e.seq,
      },
    });
  }

  // 2. Scanner campaigns across sensors (sessions active in the last 24 h).
  for (const c of findCampaigns(
    store.recentSessionPaths(day).filter((s) => !own(s.ip, [s.start, s.start])),
  )) {
    const t = campaignText(c);
    out.push({
      key: `campaign:${c.key}`,
      type: 'campaign',
      sensor: null,
      ...t,
      data: { sensors: c.sensors, addresses: c.addresses, from: c.from, to: c.to },
    });
  }

  const states = sensors.map((s) => ({ cfg: s, st: store.state(s.name) }));
  const version = (h: Record<string, unknown> | null) =>
    h && typeof h.version === 'string' ? h.version : undefined;
  const newest = newestVersion(states.map((x) => version(x.st.health)));

  for (const { cfg, st } of states) {
    const v = version(st.health);
    const old = newest && v && compareVersions(v, newest) < 0;
    // 3. Silent.
    const last = st.lastContact ?? st.lastOk;
    if (last != null && now - last > SILENT_MS)
      out.push({
        key: `silent:${cfg.name}`,
        type: 'silent',
        sensor: cfg.name,
        title: `${cfg.name} went quiet`,
        body:
          `No reply for ${span(now - last)}. New events stay on the sensor and will sync when it is back.` +
          (old ? ` It also runs ${v}.` : '') +
          (st.lastError ? ` Last error: ${st.lastError}.` : ''),
        data: { since: last },
      });
    else if (last == null && st.lastError)
      out.push({
        key: `silent:${cfg.name}`,
        type: 'silent',
        sensor: cfg.name,
        title: `${cfg.name} has not answered yet`,
        body: `The hub could not reach it: ${st.lastError}. Check its SSH tunnel and hub token.`,
        data: {},
      });
    // 4. Disk.
    const disk = st.health?.disk as
      { freePct?: number; freeBytes?: number; totalBytes?: number } | undefined;
    if (disk && typeof disk.freePct === 'number') {
      const trend = store.diskTrend(cfg.name, now);
      const days = trend?.daysLeft ?? null;
      const low = disk.freePct < LOW_DISK_PCT;
      if (low || (days != null && days < DISK_DAYS))
        out.push({
          key: `disk:${cfg.name}`,
          type: 'disk',
          sensor: cfg.name,
          title: low ? `${cfg.name} is low on disk` : `${cfg.name} will run out of disk`,
          body:
            `${disk.freePct}% free: ${gb(disk.freeBytes ?? 0)} of its ${gb(disk.totalBytes ?? 0)}.` +
            (days != null
              ? ` At the current rate it fills up in about ${span(days * 86_400_000)}.`
              : '') +
            ' Prune old sessions or lower the retention limit.',
          data: { freePct: disk.freePct, daysLeft: days },
        });
    }
    // 5. Older version.
    if (old)
      out.push({
        key: `version:${cfg.name}:${v}`,
        type: 'version',
        sensor: cfg.name,
        title: `${cfg.name} runs ${v}`,
        body: `Newest in the fleet is ${newest}. Re-run setup-ubuntu.sh on it to update; it keeps its data.`,
        data: { version: v, newest },
      });
  }
  return out.sort((a, b) => ORDER.indexOf(a.type) - ORDER.indexOf(b.type));
}

/** Evaluates at most every `everyMs` and records the history in the store. */
export class AlertMonitor {
  private cache: { at: number; list: Condition[] } | undefined;
  constructor(
    private readonly store: HubStore,
    private readonly sensors: () => SensorConfig[],
    private readonly everyMs = 30_000,
    private readonly own: () => OwnMatcher = () => () => undefined,
  ) {}

  current(now = Date.now()): Condition[] {
    if (this.cache && now - this.cache.at < this.everyMs) return this.cache.list;
    const list = evaluate(this.store, this.sensors(), now, this.own());
    this.store.syncAlerts(list, now);
    this.cache = { at: now, list };
    return list;
  }

  invalidate(): void {
    this.cache = undefined;
  }
}
