/**
 * Threat intel for the hub: what the rest of the internet knows about the addresses that
 * attack your traps (lookups), and, if you turn it on, telling AbuseIPDB about them (reports).
 *
 * Lookups need nothing configured: Shodan InternetDB, the SANS ISC / DShield IP API and the
 * Spamhaus DROP lists answer without a key. AbuseIPDB is used too when a key is in the
 * environment. Only attackers are looked up (scanners and AI agents), never your own
 * addresses, and every answer is cached for a week. Reporting is off unless asked for.
 */
import { BlockList, isIP } from 'node:net';
import type { OwnMatcher } from './sensors.js';
import type { HubStore } from './store.js';

export type IntelSource = 'internetdb' | 'isc' | 'abuseipdb' | 'spamhaus';

export interface IntelOptions {
  /** AbuseIPDB API key: enables AbuseIPDB lookups (and reports, with `report`). */
  abuseipdbKey?: string;
  /** Report attackers to AbuseIPDB (needs the key). Off by default. */
  report?: boolean;
  /** Replaces fetch (tests). */
  fetch?: (url: string, init: RequestInit) => Promise<Response>;
  /** How often the worker runs. */
  tickMs?: number;
  now?: () => number;
  userAgent?: string;
  log?: (m: string) => void;
}

const DAY = 86_400_000;
/** Answers are kept this long before an address is looked up again. */
export const INTEL_TTL_MS = 7 * DAY;
/** Only addresses active this recently are looked up. */
const RECENT_MS = 7 * DAY;
/** Per source: minimum gap between calls, and a daily budget (free tiers). */
const PACE: Record<Exclude<IntelSource, 'spamhaus'>, { gapMs: number; perDay: number }> = {
  internetdb: { gapMs: 1_000, perDay: 5_000 },
  // ISC asks API users to go slowly; a rate-limited client gets locked out for a while.
  isc: { gapMs: 10_000, perDay: 2_000 },
  // Free AbuseIPDB: 1,000 checks a day. Keep some for manual use.
  abuseipdb: { gapMs: 3_000, perDay: 800 },
};
const REPORT_PER_DAY = 800;
const SPAMHAUS_LISTS = [
  'https://www.spamhaus.org/drop/drop_v4.json',
  'https://www.spamhaus.org/drop/drop_v6.json',
];

/** Normalised result per source, as shown in the console. */
export interface IntelResult {
  source: IntelSource;
  fetchedAt: number;
  /** false: the lookup failed (kept briefly so a broken source is not hammered). */
  ok: boolean;
  data: Record<string, unknown>;
}

// --- parsing --------------------------------------------------------------------------------

export function parseInternetDb(status: number, body: unknown): Record<string, unknown> {
  if (status === 404) return { known: false };
  const b = (body ?? {}) as Record<string, unknown>;
  const list = (v: unknown, n: number) =>
    Array.isArray(v)
      ? v.filter((x) => typeof x === 'string' || typeof x === 'number').slice(0, n)
      : [];
  return {
    known: true,
    ports: list(b.ports, 30),
    tags: list(b.tags, 10),
    vulns: list(b.vulns, 50),
    hostnames: list(b.hostnames, 5),
  };
}

export function parseIsc(body: unknown): Record<string, unknown> {
  const ip = ((body ?? {}) as { ip?: Record<string, unknown> }).ip ?? {};
  const num = (v: unknown) => (typeof v === 'number' ? v : Number(v) || 0);
  const s = (v: unknown) => (typeof v === 'string' ? v.slice(0, 80) : undefined);
  const web = (ip.weblogs ?? {}) as Record<string, unknown>;
  return {
    reports: num(ip.count),
    attacks: num(ip.attacks),
    firstSeen: s(ip.mindate) ?? null,
    lastSeen: s(ip.maxdate) ?? null,
    asName: s(ip.asname) ?? null,
    country: s(ip.ascountry) ?? null,
    cloud: s(ip.clouddetails) ?? s(ip.cloud) ?? null,
    // Seen by other web honeypots (DShield's web log sensors).
    webHoneypots: num(web.avgauthors),
    webReports: num(web.count),
    webFirstSeen: s(web.firstseen) ?? null,
    webLastSeen: s(web.lastseen) ?? null,
  };
}

export function parseAbuseIpdb(body: unknown): Record<string, unknown> {
  const d = ((body ?? {}) as { data?: Record<string, unknown> }).data ?? {};
  const s = (v: unknown) => (typeof v === 'string' ? v.slice(0, 80) : null);
  return {
    score: Number(d.abuseConfidenceScore) || 0,
    reports: Number(d.totalReports) || 0,
    reporters: Number(d.numDistinctUsers) || 0,
    lastReported: s(d.lastReportedAt),
    isp: s(d.isp),
    usage: s(d.usageType),
    country: s(d.countryCode),
    tor: d.isTor === true,
  };
}

/** Spamhaus DROP JSON lines: {"cidr": "1.10.16.0/20", "sblid": "SBL256894", ...}. */
export function parseDrop(text: string): { cidr: string; sblid: string }[] {
  const out: { cidr: string; sblid: string }[] = [];
  for (const line of text.split('\n')) {
    if (!line.trim()) continue;
    try {
      const o = JSON.parse(line) as { cidr?: unknown; sblid?: unknown };
      if (typeof o.cidr === 'string' && /^[\da-f.:]+\/\d{1,3}$/i.test(o.cidr))
        out.push({ cidr: o.cidr, sblid: typeof o.sblid === 'string' ? o.sblid : '' });
    } catch {
      // metadata or junk line
    }
  }
  return out;
}

export function dropMatcher(
  list: { cidr: string; sblid: string }[],
): (ip: string) => string | undefined {
  const entries = list.map((e) => {
    const [net = '', pre = ''] = e.cidr.split('/');
    const v = isIP(net);
    const b = new BlockList();
    if (v) b.addSubnet(net, Number(pre), v === 4 ? 'ipv4' : 'ipv6');
    return { b, v, sblid: e.sblid || e.cidr };
  });
  return (ip) => {
    const v = isIP(ip);
    if (!v) return undefined;
    return entries.find((e) => e.v === v && e.b.check(ip, v === 4 ? 'ipv4' : 'ipv6'))?.sblid;
  };
}

// --- reporting ------------------------------------------------------------------------------

/** AbuseIPDB categories: https://www.abuseipdb.com/categories */
const CAT = { hacking: 15, sqli: 16, bruteForce: 18, badBot: 19, webAttack: 21, scan: 14 };

/**
 * A path safe to publish: no query string, no token-looking segment (canaries and markers
 * must never leave the hub), short. Anything else is dropped.
 */
export function publishablePath(p: string): string | undefined {
  const path = p.split(/[?#]/)[0] ?? '';
  if (!path.startsWith('/') || path.length > 48) return undefined;
  for (const seg of path.split('/'))
    if (/[A-Za-z0-9_-]{16,}/.test(seg) || /[0-9a-f]{10,}/i.test(seg) || /%[0-9a-f]{2}/i.test(seg))
      return undefined;
  return path;
}

/** Categories and a plain comment for one attacker. Never names the trap or its tokens. */
export function reportFor(s: {
  category: string;
  tool?: string | null;
  requests: number;
  paths: string[];
  loginAttempts?: number;
  payloads?: boolean;
}): { categories: number[]; comment: string } {
  const cats = new Set<number>([CAT.webAttack]);
  if (s.category === 'ai-agent') cats.add(CAT.hacking);
  else cats.add(CAT.badBot);
  if ((s.loginAttempts ?? 0) >= 3) cats.add(CAT.bruteForce);
  if (s.payloads) cats.add(CAT.sqli);
  const paths = [...new Set(s.paths.map(publishablePath).filter((x): x is string => !!x))].slice(
    0,
    6,
  );
  const who =
    s.category === 'ai-agent'
      ? 'Automated attack driven by an AI agent'
      : `Web vulnerability scanning${s.tool ? ` (${s.tool.slice(0, 30)})` : ''}`;
  const comment =
    `${who}: ${s.requests} requests probing for exposed secrets and admin endpoints` +
    (paths.length ? `, e.g. ${paths.join(', ')}` : '') +
    '.';
  return { categories: [...cats].sort((a, b) => a - b), comment: comment.slice(0, 1000) };
}

// --- the worker -----------------------------------------------------------------------------

export class IntelWorker {
  private timer: ReturnType<typeof setInterval> | undefined;
  private running = false;
  private lastCall: Partial<Record<IntelSource, number>> = {};
  private pausedUntil: Partial<Record<IntelSource | 'report', number>> = {};
  private drop: ((ip: string) => string | undefined) | undefined;
  private readonly fetchFn: (url: string, init: RequestInit) => Promise<Response>;
  private readonly now: () => number;
  private readonly ua: string;
  private readonly log: (m: string) => void;

  constructor(
    private readonly store: HubStore,
    private readonly own: () => OwnMatcher,
    private readonly opts: IntelOptions = {},
  ) {
    this.fetchFn = opts.fetch ?? ((u, i) => fetch(u, i));
    this.now = opts.now ?? Date.now;
    this.ua = opts.userAgent ?? 'agent-trap-hub';
    this.log = opts.log ?? (() => undefined);
  }

  /** Which sources are on, for the settings page. */
  status() {
    const day = new Date(this.now()).toISOString().slice(0, 10);
    const used = this.store.intelUsage(day);
    return {
      sources: [
        { source: 'internetdb', on: true, key: false, usedToday: used.internetdb ?? 0 },
        { source: 'isc', on: true, key: false, usedToday: used.isc ?? 0 },
        { source: 'spamhaus', on: true, key: false, listed: this.store.intelListSize('spamhaus') },
        {
          source: 'abuseipdb',
          on: !!this.opts.abuseipdbKey,
          key: true,
          usedToday: used.abuseipdb ?? 0,
          limit: PACE.abuseipdb.perDay,
        },
      ],
      reporting: {
        on: !!(this.opts.report && this.opts.abuseipdbKey),
        asked: !!this.opts.report,
        today: used.report ?? 0,
        limit: REPORT_PER_DAY,
      },
    };
  }

  /** Cached answers for an address, plus the Spamhaus DROP check (local). */
  lookup(ip: string): IntelResult[] {
    const out = this.store.intelFor(ip);
    const sbl = this.dropOf(ip);
    if (this.drop || this.store.intelListSize('spamhaus'))
      out.push({
        source: 'spamhaus',
        fetchedAt: this.store.intelListAt('spamhaus') ?? 0,
        ok: true,
        data: sbl ? { listed: true, sblid: sbl } : { listed: false },
      });
    return out;
  }

  start(): void {
    if (this.timer) return;
    this.timer = setInterval(() => void this.tick(), this.opts.tickMs ?? 15_000);
    this.timer.unref();
    void this.tick();
  }

  stop(): void {
    if (this.timer) clearInterval(this.timer);
    this.timer = undefined;
  }

  /** One round: refresh the DROP lists if stale, look a few addresses up, report a few. */
  async tick(): Promise<void> {
    if (this.running) return;
    this.running = true;
    try {
      await this.refreshDrop();
      await this.lookups();
      if (this.opts.report && this.opts.abuseipdbKey) await this.reports();
    } catch (e) {
      this.log(`agent-trap hub: threat intel: ${(e as Error).message}`);
    } finally {
      this.running = false;
    }
  }

  private dropOf(ip: string): string | undefined {
    if (!this.drop) {
      const list = this.store.intelList('spamhaus');
      if (!list) return undefined;
      this.drop = dropMatcher(list as { cidr: string; sblid: string }[]);
    }
    return this.drop(ip);
  }

  private async get(url: string, headers: Record<string, string> = {}) {
    return this.fetchFn(url, {
      headers: { 'user-agent': this.ua, accept: 'application/json', ...headers },
      signal: AbortSignal.timeout(15_000),
    });
  }

  private async refreshDrop() {
    const at = this.store.intelListAt('spamhaus');
    if (at && this.now() - at < DAY) return;
    if ((this.pausedUntil.spamhaus ?? 0) > this.now()) return;
    const all: { cidr: string; sblid: string }[] = [];
    for (const url of SPAMHAUS_LISTS) {
      const r = await this.get(url).catch(() => undefined);
      if (!r?.ok) {
        this.pausedUntil.spamhaus = this.now() + 3_600_000;
        return;
      }
      all.push(...parseDrop(await r.text()));
    }
    if (!all.length) return;
    this.store.putIntelList('spamhaus', all, this.now());
    this.drop = dropMatcher(all);
  }

  /** Attackers worth looking up: recent scanners and AI agents that are not yours. */
  private candidates(): string[] {
    const own = this.own();
    return this.store
      .intelCandidates(this.now() - RECENT_MS, 300)
      .filter((c) => isIP(c.ip) && !isPrivateIp(c.ip) && !own(c.ip, [c.first, c.last]))
      .map((c) => c.ip);
  }

  private async lookups() {
    const ips = this.candidates();
    if (!ips.length) return;
    const t = this.now();
    const day = new Date(t).toISOString().slice(0, 10);
    const used = this.store.intelUsage(day);
    const sources: Exclude<IntelSource, 'spamhaus'>[] = ['internetdb', 'isc'];
    if (this.opts.abuseipdbKey) sources.push('abuseipdb');
    for (const source of sources) {
      if ((this.pausedUntil[source] ?? 0) > t) continue;
      const pace = PACE[source];
      // A few calls per tick, spaced; the budget is per day.
      let budget = Math.max(
        0,
        Math.min(
          Math.floor((this.opts.tickMs ?? 15_000) / pace.gapMs),
          pace.perDay - (used[source] ?? 0),
        ),
      );
      if (budget === 0) continue;
      const stale = this.store.intelStale(ips, source, t - INTEL_TTL_MS, t - 6 * 3_600_000);
      for (const ip of stale) {
        if (budget-- <= 0) break;
        const wait = (this.lastCall[source] ?? 0) + pace.gapMs - this.now();
        if (wait > 0 && !this.opts.fetch) await new Promise((r) => setTimeout(r, wait));
        this.lastCall[source] = this.now();
        this.store.countIntel(day, source);
        try {
          const res = await this.fetchOne(source, ip);
          this.store.putIntel(ip, source, this.now(), res !== undefined, res ?? {});
        } catch (e) {
          if ((e as Error).message === 'rate-limited') {
            this.pausedUntil[source] = this.now() + 3_600_000;
            this.log(`agent-trap hub: ${source} asked us to slow down; pausing it for an hour`);
            break;
          }
          this.store.putIntel(ip, source, this.now(), false, {});
        }
      }
    }
  }

  private async fetchOne(
    source: Exclude<IntelSource, 'spamhaus'>,
    ip: string,
  ): Promise<Record<string, unknown> | undefined> {
    const enc = encodeURIComponent(ip);
    if (source === 'internetdb') {
      const r = await this.get(`https://internetdb.shodan.io/${enc}`);
      if (r.status === 429) throw new Error('rate-limited');
      if (r.status !== 404 && !r.ok) return undefined;
      return parseInternetDb(r.status, r.status === 404 ? null : await r.json());
    }
    if (source === 'isc') {
      const r = await this.get(`https://isc.sans.edu/api/ip/${enc}?json`);
      if (r.status === 429) throw new Error('rate-limited');
      if (!r.ok) return undefined;
      return parseIsc(await r.json());
    }
    const r = await this.get(
      `https://api.abuseipdb.com/api/v2/check?ipAddress=${enc}&maxAgeInDays=90`,
      { key: this.opts.abuseipdbKey! },
    );
    if (r.status === 429) throw new Error('rate-limited');
    if (!r.ok) return undefined;
    return parseAbuseIpdb(await r.json());
  }

  /**
   * Report recent attackers to AbuseIPDB: scanners and AI agents classified with medium or
   * high confidence, seen in the last day, at least 3 requests, not yours, at most once a
   * day per address. The comment never names the trap or contains anything it handed out.
   */
  private async reports() {
    const t = this.now();
    if ((this.pausedUntil.report ?? 0) > t) return;
    const day = new Date(t).toISOString().slice(0, 10);
    let left = Math.min(5, REPORT_PER_DAY - (this.store.intelUsage(day).report ?? 0));
    if (left <= 0) return;
    const own = this.own();
    for (const c of this.store.reportCandidates(t - DAY, 50)) {
      if (left <= 0) break;
      if (!isIP(c.ip) || isPrivateIp(c.ip) || own(c.ip, [c.first, c.last])) continue;
      if (this.store.reportedSince(c.ip, t - DAY)) continue;
      const rep = reportFor({
        category: c.category,
        tool: c.tool,
        requests: c.requests,
        paths: this.store.requestPaths(c.sensor, c.id, 40),
        loginAttempts: c.loginAttempts,
        payloads: c.payloads,
      });
      left--;
      this.store.countIntel(day, 'report');
      const body = new URLSearchParams({
        ip: c.ip,
        categories: rep.categories.join(','),
        comment: rep.comment,
        timestamp: new Date(c.last).toISOString(),
      });
      try {
        const r = await this.fetchFn('https://api.abuseipdb.com/api/v2/report', {
          method: 'POST',
          headers: {
            'user-agent': this.ua,
            accept: 'application/json',
            'content-type': 'application/x-www-form-urlencoded',
            key: this.opts.abuseipdbKey!,
          },
          body: body.toString(),
          signal: AbortSignal.timeout(15_000),
        });
        if (r.status === 429) {
          this.pausedUntil.report = this.now() + 3_600_000;
          this.store.addReport({ ...c, ...rep, ts: this.now(), ok: false, error: 'rate limited' });
          break;
        }
        const err = r.ok ? undefined : `HTTP ${r.status}`;
        this.store.addReport({
          ...c,
          ...rep,
          ts: this.now(),
          ok: r.ok,
          ...(err ? { error: err } : {}),
        });
      } catch (e) {
        this.store.addReport({
          ...c,
          ...rep,
          ts: this.now(),
          ok: false,
          error: (e as Error).message,
        });
      }
    }
  }
}

/** Private, loopback, link-local and documentation-free ranges: never sent anywhere. */
export function isPrivateIp(ip: string): boolean {
  return (
    /^(10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|0\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)/.test(
      ip,
    ) || /^(::1$|::$|fe80:|f[cd])/i.test(ip)
  );
}
