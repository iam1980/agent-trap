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

/** Looked up per address (the address is sent to the service). */
export type LookupSource = 'internetdb' | 'isc' | 'abuseipdb';
/** Downloaded whole once a day and checked here: no address leaves the hub. */
export type ListSource = 'spamhaus' | 'cins' | 'blocklistde' | 'etcompromised';
export type IntelSource = LookupSource | ListSource;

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
const PACE: Record<LookupSource, { gapMs: number; perDay: number }> = {
  internetdb: { gapMs: 1_000, perDay: 5_000 },
  // ISC asks API users to go slowly and does not publish its limit; around 100 an hour
  // draws 429s. One every 40 s (90 an hour), slower after each 429.
  isc: { gapMs: 40_000, perDay: 1_500 },
  // Free AbuseIPDB: 1,000 checks a day. Keep some for manual use.
  abuseipdb: { gapMs: 3_000, perDay: 800 },
};
const REPORT_PER_DAY = 800;
const SOURCE_NAME: Record<LookupSource, string> = {
  internetdb: 'Shodan InternetDB',
  isc: 'DShield (isc.sans.edu)',
  abuseipdb: 'AbuseIPDB',
};
/** Free blocklists, no key or sign-up. Each is fetched at most once a day. */
const LISTS: Record<ListSource, { urls: string[]; parse: (t: string) => ListEntry[] }> = {
  // Networks run by spammers and cybercriminals (hijacked or rented for abuse).
  spamhaus: {
    urls: [
      'https://www.spamhaus.org/drop/drop_v4.json',
      'https://www.spamhaus.org/drop/drop_v6.json',
    ],
    parse: (t) => parseDrop(t),
  },
  // CINS Army: addresses its sensors saw attacking, not on other lists yet (15,000).
  cins: { urls: ['https://cinsscore.com/list/ci-badguys.txt'], parse: (t) => parsePlainList(t) },
  // blocklist.de: addresses reported by fail2ban users for attacks in the last 48 hours.
  blocklistde: {
    urls: ['https://lists.blocklist.de/lists/all.txt'],
    parse: (t) => parsePlainList(t),
  },
  // Proofpoint Emerging Threats: known compromised hosts.
  etcompromised: {
    urls: ['https://rules.emergingthreats.net/blockrules/compromised-ips.txt'],
    parse: (t) => parsePlainList(t),
  },
};
export const LIST_SOURCES = Object.keys(LISTS) as ListSource[];

/** One blocklist entry: an address or network, and the list's own id for it, if any. */
export interface ListEntry {
  cidr: string;
  sblid: string;
}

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

/** One address or network per line; comments (#, ;) and junk skipped. */
export function parsePlainList(text: string): ListEntry[] {
  const out: ListEntry[] = [];
  for (const raw of text.split('\n')) {
    const line = raw.replace(/[#;].*$/, '').trim();
    if (!line) continue;
    const [net = '', pre] = line.split('/');
    if (!isIP(net) || (pre !== undefined && !/^\d{1,3}$/.test(pre))) continue;
    out.push({ cidr: line, sblid: '' });
  }
  return out;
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

export function dropMatcher(list: ListEntry[]): (ip: string) => string | undefined {
  // Single addresses in a map (most lists are those), networks in one block list each.
  const exact = new Map<string, string>();
  const nets: { b: BlockList; v: number; id: string }[] = [];
  for (const e of list) {
    const [net = '', pre = ''] = e.cidr.split('/');
    const v = isIP(net);
    if (!v) continue;
    const full = v === 4 ? 32 : 128;
    if (pre === '' || Number(pre) === full) {
      exact.set(norm(net), e.sblid || net);
      continue;
    }
    const b = new BlockList();
    b.addSubnet(net, Number(pre), v === 4 ? 'ipv4' : 'ipv6');
    nets.push({ b, v, id: e.sblid || e.cidr });
  }
  return (ip) => {
    const v = isIP(ip);
    if (!v) return undefined;
    const hit = exact.get(norm(ip));
    if (hit) return hit;
    return nets.find((e) => e.v === v && e.b.check(ip, v === 4 ? 'ipv4' : 'ipv6'))?.id;
  };
}

const norm = (ip: string) => ip.toLowerCase();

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
  /** Spacing multiplier per source: doubles after each 429 (up to 8x) for this run. */
  private slower: Partial<Record<IntelSource, number>> = {};
  private pausedUntil: Partial<Record<IntelSource | 'report', number>> = {};
  private readonly matchers = new Map<ListSource, (ip: string) => string | undefined>();
  /** Addresses someone opened in the console: looked up before the rest. */
  private readonly wanted = new Set<string>();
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
        ...LIST_SOURCES.map((source) => ({
          source,
          on: true,
          key: false,
          listed: this.store.intelListSize(source),
        })),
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

  private lookupSources(): LookupSource[] {
    return this.opts.abuseipdbKey ? ['internetdb', 'isc', 'abuseipdb'] : ['internetdb', 'isc'];
  }

  /**
   * What is known about an address: cached lookups, each blocklist (checked here), and
   * `pending` for lookups not done yet. `want`: someone is looking at this attacker now, so
   * look it up next (only pass it for scanners and AI agents).
   */
  lookup(ip: string, want = false): IntelResult[] {
    const out = this.store.intelFor(ip);
    for (const source of LIST_SOURCES) {
      const m = this.listMatcher(source);
      if (!m) continue;
      const id = m(ip);
      out.push({
        source,
        fetchedAt: this.store.intelListAt(source) ?? 0,
        ok: true,
        data: id ? { listed: true, ...(id !== ip ? { sblid: id } : {}) } : { listed: false },
      });
    }
    const have = new Set(out.map((r) => r.source));
    const missing = this.lookupSources().filter((x) => !have.has(x));
    for (const source of missing)
      out.push({ source, fetchedAt: 0, ok: false, data: { pending: true } });
    if (want && missing.length && isIP(ip) && !isPrivateIp(ip) && !this.own()(ip)) {
      this.wanted.delete(ip);
      this.wanted.add(ip);
      while (this.wanted.size > 50) this.wanted.delete(this.wanted.values().next().value!);
      void this.tick();
    }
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

  /** One round: refresh the blocklists if stale, look a few addresses up, report a few. */
  async tick(): Promise<void> {
    if (this.running) return;
    this.running = true;
    try {
      await this.refreshLists();
      await this.lookups();
      if (this.opts.report && this.opts.abuseipdbKey) await this.reports();
    } catch (e) {
      this.log(`agent-trap hub: threat intel: ${(e as Error).message}`);
    } finally {
      this.running = false;
    }
  }

  private listMatcher(source: ListSource): ((ip: string) => string | undefined) | undefined {
    let m = this.matchers.get(source);
    if (!m) {
      const list = this.store.intelList(source);
      if (!list) return undefined;
      m = dropMatcher(list as ListEntry[]);
      this.matchers.set(source, m);
    }
    return m;
  }

  private async get(url: string, headers: Record<string, string> = {}) {
    return this.fetchFn(url, {
      headers: { 'user-agent': this.ua, accept: 'application/json', ...headers },
      signal: AbortSignal.timeout(15_000),
    });
  }

  private async refreshLists() {
    for (const source of LIST_SOURCES) {
      const at = this.store.intelListAt(source);
      if (at && this.now() - at < DAY) continue;
      if ((this.pausedUntil[source] ?? 0) > this.now()) continue;
      const all: ListEntry[] = [];
      let failed = false;
      for (const url of LISTS[source].urls) {
        const r = await this.get(url, { accept: '*/*' }).catch(() => undefined);
        if (!r?.ok) {
          failed = true;
          break;
        }
        all.push(...LISTS[source].parse(await r.text()));
      }
      if (failed || !all.length) {
        this.pausedUntil[source] = this.now() + 3_600_000;
        continue;
      }
      this.store.putIntelList(source, all, this.now());
      this.matchers.set(source, dropMatcher(all));
    }
  }

  /**
   * Attackers worth looking up: those someone is looking at first, then recent scanners and
   * AI agents, never yours and never private.
   */
  private candidates(): string[] {
    const own = this.own();
    const recent = this.store
      .intelCandidates(this.now() - RECENT_MS, 300)
      .filter((c) => !own(c.ip, [c.first, c.last]))
      .map((c) => c.ip);
    return [...new Set([...[...this.wanted].reverse(), ...recent])].filter(
      (ip) => isIP(ip) && !isPrivateIp(ip),
    );
  }

  private async lookups() {
    const ips = this.candidates();
    if (!ips.length) return;
    const t = this.now();
    const day = new Date(t).toISOString().slice(0, 10);
    const used = this.store.intelUsage(day);
    const sources = this.lookupSources();
    for (const source of sources) {
      if ((this.pausedUntil[source] ?? 0) > t) continue;
      const pace = PACE[source];
      // A few calls per tick, spaced; the budget is per day.
      let budget = Math.max(
        0,
        Math.min(
          Math.max(1, Math.floor((this.opts.tickMs ?? 15_000) / pace.gapMs)),
          pace.perDay - (used[source] ?? 0),
        ),
      );
      if (budget === 0) continue;
      const stale = this.store.intelStale(ips, source, t - INTEL_TTL_MS, t - 6 * 3_600_000);
      for (const ip of stale) {
        if (budget-- <= 0) break;
        const gap = pace.gapMs * (this.slower[source] ?? 1);
        const wait = (this.lastCall[source] ?? 0) + gap - this.now();
        // A short wait is slept; a long one waits for a later round, not holding up the rest.
        if (wait > 2_000) break;
        if (wait > 0 && !this.opts.fetch) await new Promise((r) => setTimeout(r, wait));
        this.lastCall[source] = this.now();
        this.store.countIntel(day, source);
        try {
          const res = await this.fetchOne(source, ip);
          this.store.putIntel(ip, source, this.now(), res !== undefined, res ?? {});
        } catch (e) {
          if ((e as Error).message === 'rate-limited') {
            this.pausedUntil[source] = this.now() + 3_600_000;
            const x = Math.min(8, (this.slower[source] ?? 1) * 2);
            this.slower[source] = x;
            this.log(
              `agent-trap hub: threat intel: ${SOURCE_NAME[source]} rate-limited us (HTTP 429); ` +
                `pausing it for an hour, then one lookup every ${Math.round((pace.gapMs * x) / 1000)} s`,
            );
            break;
          }
          this.store.putIntel(ip, source, this.now(), false, {});
        }
      }
    } // Done with an address someone opened once every source has answered (or failed).
    for (const ip of [...this.wanted])
      if (
        sources.every(
          (x) => !this.store.intelStale([ip], x, t - INTEL_TTL_MS, t - 6 * 3_600_000).length,
        )
      )
        this.wanted.delete(ip);
  }

  private async fetchOne(
    source: LookupSource,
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
