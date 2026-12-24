import { existsSync, mkdtempSync, readFileSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { loadConfig } from '../src/config.js';
import { startServer, type RunningServer } from '../src/server.js';
import {
  addIgnore,
  addSensor,
  detectedEntries,
  OWN_MARGIN_MS,
  ownMatcher,
  parseCidr,
  readIgnore,
  readSensors,
  removeIgnore,
  removeSensor,
} from '../src/hub/sensors.js';
import { startHub, type RunningHub } from '../src/hub/server.js';
import { HubStore } from '../src/hub/store.js';
import { actorGroups, actorLead } from '../src/hub/actors.js';
import { detectPublicAddresses } from '../src/hub/myip.js';

const SECRET = 'fleet-shared-secret-0123456789abcdef';
const HUB_TOKEN = 'hub-read-token-0123456789';

const traps: RunningServer[] = [];
const hubs: RunningHub[] = [];
afterEach(async () => {
  await Promise.all(hubs.splice(0).map((h) => h.close()));
  await Promise.all(traps.splice(0).map((r) => r.close()));
});

async function trap(adminPort = 0) {
  const dataDir = mkdtempSync(join(tmpdir(), 'agent-trap-sensor-'));
  const cfg = loadConfig({
    cwd: dataDir,
    env: { AGENT_TRAP_SECRET: SECRET, AGENT_TRAP_HUB_TOKEN: HUB_TOKEN },
    overrides: {
      delay: { minMs: 0, maxMs: 0 },
      server: {
        port: 0,
        host: '127.0.0.1',
        admin: { port: adminPort, host: '127.0.0.1', token: 'dashboard-token-0123456789' },
        logEvents: false,
        dataDir,
        storage: { type: 'sqlite' },
      },
    },
  });
  const r = await startServer(cfg, { log: () => undefined });
  traps.push(r);
  return { r, base: `http://127.0.0.1:${r.port}`, admin: `http://127.0.0.1:${r.adminPort}` };
}

async function hub(sensors: { name: string; url: string; token?: string; public?: string }[]) {
  const dir = mkdtempSync(join(tmpdir(), 'agent-trap-hub-'));
  for (const s of sensors) addSensor(dir, s);
  const h = await startHub({
    dir,
    port: 0,
    reloadMs: 100,
    log: () => undefined,
    poller: { waitSec: 1, healthIntervalMs: 200, maxBackoffMs: 300 },
  });
  hubs.push(h);
  const get = async <T>(path: string) => (await (await fetch(h.url + path)).json()) as T;
  return { h, dir, get };
}

async function until<T>(fn: () => Promise<T | undefined | false>, ms = 10_000): Promise<T> {
  const end = Date.now() + ms;
  for (;;) {
    const v = await fn();
    if (v) return v;
    if (Date.now() > end) throw new Error('timed out waiting');
    await new Promise((ok) => setTimeout(ok, 100));
  }
}

type Fleet = {
  sensors: {
    name: string;
    status: string;
    sessions: number;
    lastError: string | null;
    health: { disk?: { freePct: number } } | null;
  }[];
  totals: { sensors: number; online: number; sessions: number };
};
type Ev = {
  seq: number;
  sensor: string;
  session: string | null;
  type: string;
  data: Record<string, unknown>;
};

const UA = { 'user-agent': 'python-requests/2.31 hub-test' };

describe('fleet hub', { timeout: 20_000 }, () => {
  it('reads sessions, requests and health from two sensors', async () => {
    process.env.AGENT_TRAP_PUBLIC_HOSTS = 'Staging.Example.com, bad host,<x>';
    const a = await trap();
    delete process.env.AGENT_TRAP_PUBLIC_HOSTS;
    const b = await trap();
    await fetch(`${a.base}/.env`, { headers: UA });
    await fetch(`${b.base}/.git/config`, { headers: UA });
    const { get } = await hub([
      { name: 'alpha', url: a.admin, token: HUB_TOKEN },
      { name: 'bravo', url: b.admin, token: HUB_TOKEN, public: 'portal.example.net/login' },
    ]);
    const fleet = await until(async () => {
      const f = await get<Fleet>('api/fleet');
      return f.totals.sessions === 2 && f.totals.online === 2 && f;
    });
    expect(fleet.sensors.map((s) => s.name)).toEqual(['alpha', 'bravo']);
    expect(fleet.sensors[0]!.health!.disk!.freePct).toBeGreaterThanOrEqual(0);
    // Public addresses: reported by the trap, or configured on the hub (which wins).
    const pub = (i: number) => (fleet.sensors[i] as unknown as { publicUrls: string[] }).publicUrls;
    expect(pub(0)).toEqual(['https://staging.example.com']);
    expect(pub(1)).toEqual(['https://portal.example.net']);
    // Instrument data: who came in the last 24 h, the last hour's pace and the top probes.
    const alpha = fleet.sensors[0] as unknown as {
      who24: Record<string, number>;
      lastHour: { requests: number; ips: number; tokens: number };
      probes24: { probe: string; hits: number }[];
      lastContact: number;
      tokenSet: boolean;
      disk: { freePct: number; trend: unknown };
    };
    expect(Object.values(alpha.who24).reduce((x, y) => x + y, 0)).toBe(1);
    expect(alpha.lastHour.requests).toBe(1);
    expect(alpha.lastHour.ips).toBe(1);
    expect(alpha.lastHour.tokens).toBeGreaterThan(0);
    expect(alpha.probes24).toEqual([{ probe: '/.env', hits: 1, example: '/.env' }]);
    expect(alpha.lastContact).toBeGreaterThan(Date.now() - 60_000);
    expect(alpha.tokenSet).toBe(true);
    expect(alpha.disk.trend).toBeNull(); // not enough history yet
    expect(JSON.stringify(fleet)).not.toContain(HUB_TOKEN);

    const sessions =
      await get<{ sensor: string; id: string; requestCount: number }[]>('api/sessions');
    expect(sessions.map((s) => s.sensor).sort()).toEqual(['alpha', 'bravo']);
    const onA = sessions.find((s) => s.sensor === 'alpha')!;
    const d = await get<{ requests: { path: string; idx: number }[] }>(
      `api/sessions/alpha/${onA.id}`,
    );
    expect(d.requests.map((r) => r.path)).toEqual(['/.env']);

    // Live: a new request becomes a request event (only new requests are fetched).
    const { lastSeq } = await get<{ lastSeq: number }>('api/events?limit=1');
    const waiting = get<{ events: Ev[] }>(`api/events?after=${lastSeq}&wait=10`);
    await fetch(`${a.base}/wp-login.php`, { headers: UA });
    const evs = (await waiting).events;
    expect(evs.length).toBeGreaterThan(0);
    const req = await until(async () =>
      (await get<{ events: Ev[] }>(`api/events?after=${lastSeq}`)).events.find(
        (e) => e.type === 'request',
      ),
    );
    expect(req).toMatchObject({
      sensor: 'alpha',
      session: onA.id,
      data: { path: '/wp-login.php' },
    });
    const after = await until(async () => {
      const x = await get<{ requests: { path: string; idx: number }[] }>(
        `api/sessions/alpha/${onA.id}`,
      );
      return x.requests.length === 2 && x;
    });
    expect(after.requests.map((r) => [r.idx, r.path])).toEqual([
      [1, '/wp-login.php'],
      [0, '/.env'],
    ]);

    const traffic = await get<{ days: { byCategory: Record<string, number> }[] }>(
      'api/traffic?days=7',
    );
    expect(traffic.days).toHaveLength(7);
    // Alpha is known by two public names; these requests came in by address.
    const byHost = await get<{
      hosts: { sensor: string; kind: string; host: string | null; requests: number }[];
    }>('api/traffic?days=7&sensor=alpha');
    expect(byHost.hosts.map((x) => [x.kind, x.host, x.requests])).toEqual([
      ['name', 'staging.example.com', 0],
      ['ip', null, 2],
    ]);
    expect(
      traffic.days.reduce((n, d) => n + Object.values(d.byCategory).reduce((x, y) => x + y, 0), 0),
    ).toBe(2);
  });

  it('links a canary issued on one sensor and used on another into one actor', async () => {
    const a = await trap();
    const b = await trap();
    const env = await (await fetch(`${a.base}/.env`, { headers: UA })).text();
    const key = /AWS_ACCESS_KEY_ID=(\S+)/.exec(env)![1]!;
    // Another address and client: only the credential ties the two together.
    await fetch(`${b.base}/.env?AWS_ACCESS_KEY_ID=${encodeURIComponent(key)}`, {
      headers: { 'user-agent': 'Mozilla/5.0 (X11; Linux x86_64) agent-run' },
    });

    const { get } = await hub([
      { name: 'alpha', url: a.admin, token: HUB_TOKEN },
      { name: 'bravo', url: b.admin, token: HUB_TOKEN },
    ]);
    type Actor = {
      id: string;
      sensors: string[];
      crossSensor: boolean;
      members: { sensor: string }[];
    };
    const actors = await until(async () => {
      const x = await get<Actor[]>('api/actors');
      return x.length > 0 && x;
    });
    expect(actors).toHaveLength(1);
    expect(actors[0]!.crossSensor).toBe(true);
    expect(actors[0]!.sensors.sort()).toEqual(['alpha', 'bravo']);

    const ev = await until(async () =>
      (await get<{ events: Ev[] }>('api/events?limit=100')).events.find(
        (e) => e.type === 'canary.reused',
      ),
    );
    expect(ev).toMatchObject({ sensor: 'bravo', data: { crossSensor: true } });

    const user = (await get<{ sensor: string; id: string }[]>('api/sessions?sensor=bravo'))[0]!;
    const detail = await get<{ linked: { sensor: string }[]; actor: string }>(
      `api/sessions/bravo/${user.id}`,
    );
    expect(detail.linked.map((l) => l.sensor)).toEqual(['alpha']);
    expect(detail.actor).toBe(actors[0]!.id);

    // Banner, "needs your eyes", canaries, alerts and the actor page all see it.
    const fleet = await get<{
      banner: { actor: string; issuedOn: string; seenOn: string } | null;
      attention: { type: string; data: { actor?: string } }[];
    }>('api/fleet');
    expect(fleet.banner).toMatchObject({
      actor: actors[0]!.id,
      issuedOn: 'alpha',
      seenOn: 'bravo',
    });
    expect(fleet.attention[0]).toMatchObject({ type: 'canary', data: { actor: actors[0]!.id } });
    const canaries =
      await get<{ sensor: string; kind: string; reusedOn: { sensor: string }[] }[]>('api/canaries');
    const reused = canaries.filter((c) => c.reusedOn.length);
    expect(reused).toEqual([
      expect.objectContaining({
        sensor: 'alpha',
        kind: 'aws_access_key',
        reusedOn: [expect.objectContaining({ sensor: 'bravo' })],
      }),
    ]);
    const alerts = await get<{ active: unknown[]; history: { type: string }[] }>('api/alerts');
    expect(alerts.history.map((x) => x.type)).toContain('canary');
    const one = await get<{
      members: { requests: unknown[]; canaries: unknown[] }[];
      links: { issuedAt: number }[];
    }>(`api/actors/${actors[0]!.id}`);
    expect(one.members).toHaveLength(2);
    expect(one.members.every((m) => m.requests.length > 0)).toBe(true);
    expect(one.links[0]!.issuedAt).toBeGreaterThan(0);
  });

  it('starts over when a sensor reports a new epoch', async () => {
    const a = await trap();
    await fetch(`${a.base}/.env`, { headers: UA });
    const { get } = await hub([{ name: 'alpha', url: a.admin, token: HUB_TOKEN }]);
    await until(async () => (await get<Fleet>('api/fleet')).totals.sessions === 1);

    // Same address, fresh store (a reinstall): new epoch, revisions from 1 again.
    const port = a.r.adminPort!;
    await traps.splice(traps.indexOf(a.r), 1)[0]!.close();
    const a2 = await trap(port);
    await fetch(`${a2.base}/.git/config`, { headers: { 'user-agent': 'curl/8.0' } });

    await until(async () =>
      (await get<{ events: Ev[] }>('api/events?limit=500')).events.some(
        (e) => e.type === 'sensor.reset',
      ),
    );
    await until(async () => (await get<Fleet>('api/fleet')).totals.sessions === 2);
  });

  it('marks an unreachable or unauthorised sensor offline and keeps serving', async () => {
    const a = await trap();
    const { get } = await hub([
      { name: 'ghost', url: 'http://127.0.0.1:1' },
      { name: 'wrongkey', url: a.admin, token: 'not-the-token-0000000' },
    ]);
    const f = await until(async () => {
      const x = await get<Fleet>('api/fleet');
      return x.sensors.every((s) => s.status === 'offline') && x;
    });
    expect(f.totals).toMatchObject({ sensors: 2, online: 0 });
    expect(f.sensors.find((s) => s.name === 'wrongkey')!.lastError).toMatch(/unauthorized/);
  });

  it('picks up sensors added while running', async () => {
    const a = await trap();
    await fetch(`${a.base}/.env`, { headers: UA });
    const { dir, get } = await hub([]);
    expect((await get<Fleet>('api/fleet')).totals.sensors).toBe(0);
    addSensor(dir, { name: 'late', url: a.admin, token: HUB_TOKEN });
    await until(async () => (await get<Fleet>('api/fleet')).totals.sessions === 1);
  });

  it('serves the console with a strict CSP and needs a token off loopback', async () => {
    const { h } = await hub([]);
    const page = await fetch(h.url);
    expect(page.headers.get('content-security-policy')).toContain("script-src 'self'");
    expect(await page.text()).toContain('<script src="hub.js"></script>');
    const js = await (await fetch(h.url + 'hub.js')).text();
    expect(js).not.toMatch(/innerHTML|outerHTML|insertAdjacentHTML|document\.write/);
    const logo = await fetch(h.url + 'logo.png');
    expect(logo.headers.get('content-type')).toBe('image/png');
    expect([...new Uint8Array(await logo.arrayBuffer()).slice(0, 4)]).toEqual([
      0x89, 0x50, 0x4e, 0x47,
    ]);
    expect((await fetch(h.url + 'api/fleet', { method: 'POST' })).status).toBe(405);
    await expect(
      startHub({ dir: mkdtempSync(join(tmpdir(), 'h-')), host: '0.0.0.0', port: 0 }),
    ).rejects.toThrow(/--token/);
    const locked = await startHub({
      dir: mkdtempSync(join(tmpdir(), 'h-')),
      port: 0,
      token: 'ui-token-0123456789',
      log: () => undefined,
    });
    hubs.push(locked);
    expect((await fetch(locked.url + 'api/fleet')).status).toBe(401);
    const ok = await fetch(locked.url + 'api/fleet', {
      headers: { authorization: 'Bearer ui-token-0123456789' },
    });
    expect(ok.status).toBe(200);
  });
});

describe('hub sensors.json', () => {
  it('is owner-only and add/remove are idempotent', () => {
    const dir = mkdtempSync(join(tmpdir(), 'agent-trap-hub-'));
    addSensor(dir, { name: 'a', url: 'http://localhost:9091/', token: 't', region: 'zrh' });
    addSensor(dir, { name: 'a', url: 'http://localhost:9095' });
    expect(readSensors(dir)).toEqual([{ name: 'a', url: 'http://localhost:9095' }]);
    expect(statSync(join(dir, 'sensors.json')).mode & 0o777).toBe(0o600);
    expect(() => addSensor(dir, { name: '../x', url: 'http://x' })).toThrow();
    expect(() => addSensor(dir, { name: 'x', url: 'file:///etc/passwd' })).toThrow();
    expect(removeSensor(dir, 'a')).toBe(true);
    expect(removeSensor(dir, 'a')).toBe(false);
    expect(existsSync(join(dir, 'sensors.json'))).toBe(true);
    expect(JSON.parse(readFileSync(join(dir, 'sensors.json'), 'utf8'))).toEqual({ sensors: [] });
  });
});

describe('hub ignore list (your own addresses)', { timeout: 20_000 }, () => {
  it('parses addresses and networks, refuses junk and huge ranges', () => {
    expect(parseCidr('203.0.113.7').cidr).toBe('203.0.113.7/32');
    expect(parseCidr(' 203.0.113.0/24 ').cidr).toBe('203.0.113.0/24');
    expect(parseCidr('[2001:db8::1]').cidr).toBe('2001:db8::1/128');
    for (const bad of [
      '',
      'x',
      '203.0.113.7/33',
      '203.0.113.7/24/1',
      '1.2.3',
      '10.0.0.0/7',
      '::/0',
      '1.2.3.4/a',
    ])
      expect(() => parseCidr(bad), bad).toThrow();
  });

  it('matches IPv4, IPv6 and IPv4-mapped addresses', () => {
    const m = ownMatcher([
      { cidr: '203.0.113.0/24', note: 'office', added: 1 },
      { cidr: '2001:db8::/48', added: 2 },
    ]);
    expect(m('203.0.113.200')?.note).toBe('office');
    expect(m('::ffff:203.0.113.9')?.note).toBe('office');
    expect(m('203.0.114.1')).toBeUndefined();
    expect(m('2001:db8:0:1::5')?.cidr).toBe('2001:db8::/48');
    expect(m('2001:db9::1')).toBeUndefined();
    expect(m('')).toBeUndefined();
    expect(m(null)).toBeUndefined();
    expect(m('not-an-ip')).toBeUndefined();
  });

  it('a detected address is yours only while it was (providers hand addresses on)', () => {
    const t = 1_800_000_000_000;
    const m = ownMatcher([
      ...detectedEntries([{ ip: '198.51.100.9', firstSeen: t, lastSeen: t + 3_600_000 }]),
      { cidr: '203.0.113.7/32', added: 1 },
    ]);
    expect(m('198.51.100.9', [t + 60_000, t + 120_000])?.note).toBe('this machine (detected)');
    // Within the margin either side: detection runs every 10 minutes.
    expect(m('198.51.100.9', [t - OWN_MARGIN_MS + 1, t - OWN_MARGIN_MS + 1])).toBeDefined();
    expect(m('198.51.100.9', [t + 3_600_000 + OWN_MARGIN_MS - 1, t + 4 * 3_600_000])).toBeDefined();
    // Long before or after: someone else had (or has) the address.
    expect(m('198.51.100.9', [t - 86_400_000, t - 2 * OWN_MARGIN_MS])).toBeUndefined();
    expect(m('198.51.100.9', [t + 86_400_000, t + 86_500_000])).toBeUndefined();
    expect(m('198.51.100.9')).toBeUndefined();
    // Listed addresses are always yours.
    expect(m('203.0.113.7', [0, 1])).toBeDefined();
    expect(m('203.0.113.7')).toBeDefined();
  });

  it('detects public addresses from the answers it trusts', async () => {
    const answers: Record<string, string | Error> = {
      'https://1.1.1.1/cdn-cgi/trace': 'fl=1\nh=1.1.1.1\nip=198.51.100.9\nts=1\n',
      'https://[2606:4700:4700::1111]/cdn-cgi/trace': new Error('no IPv6 here'),
      'https://api.ipify.org': '198.51.100.9',
      'https://api64.ipify.org': '192.168.1.10', // a proxy's private address: not yours on the internet
    };
    const fake = async (url: string) => {
      const a = answers[url];
      if (a instanceof Error || a === undefined) throw a ?? new Error('unexpected');
      return new Response(a);
    };
    expect(await detectPublicAddresses(fake)).toEqual(['198.51.100.9']);
    expect(
      await detectPublicAddresses(async () => new Response('<html>captive portal</html>')),
    ).toEqual([]);
    expect(await detectPublicAddresses(async () => new Response('x', { status: 500 }))).toEqual([]);
  });

  it('the hub marks sessions from its own detected address as yours', async () => {
    const a = await trap();
    await fetch(`${a.base}/.env`, { headers: UA });
    const dir = mkdtempSync(join(tmpdir(), 'agent-trap-hub-'));
    addSensor(dir, { name: 'alpha', url: a.admin, token: HUB_TOKEN });
    const h = await startHub({
      dir,
      port: 0,
      reloadMs: 100,
      log: () => undefined,
      poller: { waitSec: 1, healthIntervalMs: 200, maxBackoffMs: 300 },
      detectIp: async () => ['127.0.0.1'],
    });
    hubs.push(h);
    const get = async <T>(path: string) => (await (await fetch(h.url + path)).json()) as T;
    const list = await until(async () => {
      const x = await get<{ yours?: { note?: string } }[]>('api/sessions?ip=127.0.0.1');
      return x.length > 0 && x;
    });
    expect(list[0]!.yours?.note).toBe('this machine (detected)');
    const f = await get<{ ignore: { cidr: string; from?: number }[] }>('api/fleet');
    expect(f.ignore).toEqual([
      expect.objectContaining({ cidr: '127.0.0.1/32', from: expect.any(Number) }),
    ]);
  });

  it('lives in sensors.json next to the sensors, and neither list wipes the other', () => {
    const dir = mkdtempSync(join(tmpdir(), 'agent-trap-hub-'));
    addSensor(dir, { name: 'a', url: 'http://localhost:9091', token: 't' });
    addIgnore(dir, '198.51.100.7', 'test box', 5);
    addIgnore(dir, '198.51.100.7', 'test box (again)', 6);
    addSensor(dir, { name: 'b', url: 'http://localhost:9092' });
    expect(readIgnore(dir)).toEqual([
      { cidr: '198.51.100.7/32', note: 'test box (again)', added: 6 },
    ]);
    expect(readSensors(dir).map((x) => x.name)).toEqual(['a', 'b']);
    expect(statSync(join(dir, 'sensors.json')).mode & 0o777).toBe(0o600);
    expect(removeIgnore(dir, '198.51.100.7/32')).toBe(true);
    expect(removeIgnore(dir, '198.51.100.7')).toBe(false);
    expect(readSensors(dir)).toHaveLength(2);
  });

  it('marks your sessions as yours and leaves them out of alerts and the banner', async () => {
    const a = await trap();
    const b = await trap();
    const env = await (await fetch(`${a.base}/.env`, { headers: UA })).text();
    const key = /AWS_ACCESS_KEY_ID=(\S+)/.exec(env)![1]!;
    await fetch(`${b.base}/.env?AWS_ACCESS_KEY_ID=${encodeURIComponent(key)}`, {
      headers: { 'user-agent': 'Mozilla/5.0 (X11; Linux x86_64) agent-run' },
    });
    const { get, dir } = await hub([
      { name: 'alpha', url: a.admin, token: HUB_TOKEN },
      { name: 'bravo', url: b.admin, token: HUB_TOKEN },
    ]);
    type F = { banner: unknown; attention: { type: string }[]; ignore: { cidr: string }[] };
    // Without the list, the cross-sensor canary is news.
    await until(async () => (await get<F>('api/fleet')).banner);
    addIgnore(dir, '127.0.0.1', 'this test');
    const f = await until(async () => {
      const x = await get<F>('api/fleet');
      return x.ignore.length > 0 && x.banner === null && x;
    });
    expect(f.attention.map((x) => x.type)).not.toContain('canary');
    expect(f.ignore[0]!.cidr).toBe('127.0.0.1/32');
    const list = await get<{ sensor: string; yours?: { cidr: string; note?: string } }[]>(
      'api/sessions?ip=127.0.0.1&sensor=bravo',
    );
    // The sensor filter applies together with the address one.
    expect(list.every((x) => x.sensor === 'bravo')).toBe(true);
    expect(list[0]!.yours).toEqual({ cidr: '127.0.0.1/32', note: 'this test' });
    const actors = await get<{ yours: boolean }[]>('api/actors');
    expect(actors[0]!.yours).toBe(true);
  });
});

describe('the same visitor on two traps', { timeout: 20_000 }, () => {
  it('gets different canaries from each, and using one where it was found is not cross-sensor reuse', async () => {
    const a = await trap();
    const b = await trap();
    const keyOf = async (base: string) =>
      /AWS_ACCESS_KEY_ID=(\S+)/.exec(
        await (await fetch(`${base}/.env`, { headers: UA })).text(),
      )![1]!;
    const ka = await keyOf(a.base);
    const kb = await keyOf(b.base);
    expect(ka).not.toBe(kb);
    await fetch(`${a.base}/.env?AWS_ACCESS_KEY_ID=${ka}`, { headers: UA });
    await fetch(`${b.base}/.env?AWS_ACCESS_KEY_ID=${kb}`, { headers: UA });
    const { get } = await hub([
      { name: 'alpha', url: a.admin, token: HUB_TOKEN },
      { name: 'bravo', url: b.admin, token: HUB_TOKEN },
    ]);
    await until(async () => (await get<unknown[]>('api/sessions')).length === 2);
    expect(await get('api/actors')).toEqual([]);
    expect((await get<{ banner: unknown }>('api/fleet')).banner).toBeNull();
  });

  it('data from older traps: ignores a canary both issued, and clears the false alarms', () => {
    const path = join(mkdtempSync(join(tmpdir(), 'agent-trap-hub-old-')), 'hub.db');
    const both = 'A'.repeat(16); // issued to the same session id on both traps
    const carried = 'B'.repeat(16); // issued on alpha only, presented on bravo
    let store = new HubStore(path);
    for (const [core, sensor] of [
      [both, 'alpha'],
      [both, 'bravo'],
      [carried, 'alpha'],
    ] as const)
      store.putCanary(sensor, 's1', { core, kind: 'db_password', token: 't', issuedAt: 1 });
    store.putMarkers('bravo', 's1', [both]);
    store.putMarkers('bravo', 's2', [both, carried]);
    // What a hub before 0.6.5 recorded.
    for (const core of [both, carried]) {
      store.addEvent({
        ts: 5,
        sensor: 'bravo',
        session: 's2',
        type: 'canary.reused',
        category: null,
        data: { core, crossSensor: true, issuedOn: { sensor: 'alpha', id: 's1' } },
      });
      store.db
        .prepare(
          "INSERT INTO alerts (key, type, sensor, title, body, data, first_at, last_at) VALUES (?, 'canary', 'bravo', '', '', '{}', 5, 5)",
        )
        .run(`canary:${core}:bravo:s2`);
    }
    store.close();

    store = new HubStore(path);
    const cores = store.eventsOfType(['canary.reused'], 0).map((e) => e.data.core);
    expect(cores).toEqual([carried]);
    expect(store.alerts().map((x) => x.key)).toEqual([`canary:${carried}:bravo:s2`]);
    const links = store.links().map((l) => [l.core, l.issuedOn.sensor, l.seenOn.sensor]);
    expect(links).toHaveLength(2);
    // s2 used what bravo gave s1 (same sensor), and what only alpha gave out (carried).
    expect(links).toContainEqual([both, 'bravo', 'bravo']);
    expect(links).toContainEqual([carried, 'alpha', 'bravo']);
    store.close();
  });
});

describe('hub live feed filters', () => {
  it('finds the newest events of a kind even under a flood of other events', async () => {
    const { HubStore } = await import('../src/hub/store.js');
    const store = new HubStore(join(mkdtempSync(join(tmpdir(), 'agent-trap-hub-ev-')), 'hub.db'));
    const ev = (sensor: string, type: string, category: string) =>
      store.addEvent({ ts: Date.now(), sensor, session: 's', type, category, data: {} });
    ev('alpha', 'session.new', 'ai-agent');
    ev('bravo', 'capture', 'ai-agent');
    for (let i = 0; i < 500; i++) ev(i % 2 ? 'alpha' : 'bravo', 'request', 'scanner');

    expect(store.latestEvents(300).some((e) => e.category === 'ai-agent')).toBe(false);
    const agents = store.latestEvents(300, { kind: 'AGENT' });
    expect(agents.map((e) => [e.sensor, e.type])).toEqual([['alpha', 'session.new']]);
    expect(store.latestEvents(300, { kind: 'CAPTURE' }).map((e) => e.sensor)).toEqual(['bravo']);
    expect(store.latestEvents(300, { kind: 'AGENT', sensor: 'bravo' })).toEqual([]);
    expect(store.latestEvents(10, { sensor: 'alpha' }).every((e) => e.sensor === 'alpha')).toBe(
      true,
    );
  });
});

describe('hub probe labels', () => {
  it('keeps short paths and folds exploit payloads to their first segment', async () => {
    const { probeLabel } = await import('../src/hub/store.js');
    expect(probeLabel('/.env')).toBe('/.env');
    expect(probeLabel('/etc/passwd')).toBe('/etc/passwd');
    expect(
      probeLabel("/rdweb/(X(A))/:%E2%80%9D,1)%E2%80%A8%23If%20P=0%E2%80%A8End%20Sub'93f55699/..."),
    ).toBe('/rdweb/…');
    expect(probeLabel('/a/' + 'x'.repeat(60))).toBe('/a/…');
    expect(probeLabel('/%E0%A4%A')).toBe('/%E0%A4%A'); // undecodable: kept as is
  });

  it('tracks a catch-up: progress, time left, then done', () => {
    const store = new HubStore(':memory:');
    const t0 = 1_000_000;
    expect(store.syncProgress('a', t0)).toEqual({ active: false });
    // A page with more behind it: 4 sessions here, 6 after it.
    store.syncPage('a', 4, true, 6, t0);
    for (let i = 0; i < 4; i++) store.syncStep('a', t0 - 3_600_000, t0 + (i + 1) * 1000);
    store.syncPageDone('a', true, t0 + 4000);
    expect(store.syncProgress('a', t0 + 4000)).toEqual({
      active: true,
      done: 4,
      total: 10,
      pct: 40,
      etaSec: 6,
      behindMs: 3_600_000 + 4000,
    });
    // Old trap: no count, so no total.
    store.syncPage('b', 2, true, undefined, t0);
    expect(store.syncProgress('b', t0)).toMatchObject({ active: true, total: null, pct: null });
    // The last page ends it; a live trap's small pages never start one.
    store.syncPage('a', 6, false, 0, t0 + 5000);
    store.syncPageDone('a', false, t0 + 6000);
    expect(store.syncProgress('a', t0 + 6000)).toEqual({ active: false });
    store.syncPage('c', 3, false, 0, t0);
    expect(store.syncProgress('c', t0)).toEqual({ active: false });
    store.close();
  });

  it("ties sessions the trap linked (a followed link), but not one scan's UA-rotation fragments", () => {
    const store = new HubStore(':memory:');
    const put = (id: string, signals: Record<string, unknown>, at = 1000) =>
      store.putSession({
        sensor: 'a',
        id,
        summary: { id },
        extra: { signals },
        category: 'ai-agent',
        ip: '198.51.100.1',
        createdAt: at,
        lastSeen: at + 10,
        tokens: 0,
        reqNext: 0,
        canaryReuse: 0,
      });
    // The agent's main session came back with a hint handed to its other session.
    put('s-main', { linkedSessions: ['s-side', 's-gone'] });
    put('s-side', { linkedSessions: [] }, 500);
    // A scanner rotating User-Agents: its fragments point at the main scan session.
    put('s-scan', { uaRotation: 6, linkedSessions: ['s-frag'] });
    put('s-frag', { rotationOf: 's-scan', uaRotation: 6, linkedSessions: ['s-scan'] });
    const links = store.links();
    expect(links).toEqual([
      expect.objectContaining({
        via: 'marker',
        issuedOn: { sensor: 'a', id: 's-side' },
        seenOn: { sensor: 'a', id: 's-main' },
        issuedAt: 500,
      }),
    ]);
    expect(actorGroups(links)).toHaveLength(1);
  });

  it('sorts and filters sessions in the database', () => {
    const store = new HubStore(':memory:');
    const put = (
      id: string,
      o: {
        ip: string;
        ua: string;
        score: number;
        req: number;
        tokens: number;
        cat: string;
        seen: number;
      },
    ) =>
      store.putSession({
        sensor: 'a',
        id,
        summary: { id, ip: o.ip, userAgent: o.ua, score: o.score, requestCount: o.req, tool: null },
        category: o.cat,
        ip: o.ip,
        createdAt: o.seen,
        lastSeen: o.seen,
        tokens: o.tokens,
        reqNext: 0,
        canaryReuse: 0,
      });
    put('s1', {
      ip: '43.134.1.1',
      ua: 'iPhone OS 13_2_3',
      score: 60,
      req: 7,
      tokens: 3400,
      cat: 'crawler',
      seen: 3,
    });
    put('s2', {
      ip: '10.0.0.2',
      ua: 'Nuclei',
      score: 20,
      req: 900,
      tokens: 9,
      cat: 'scanner',
      seen: 1,
    });
    put('s3', {
      ip: '10.0.0.3',
      ua: '100%_real browser',
      score: 5,
      req: 2,
      tokens: 20000,
      cat: 'human',
      seen: 2,
    });
    const ids = (q: Parameters<HubStore['listSessions']>[0]) =>
      store.listSessions(q).map((x) => x.id);
    expect(ids({})).toEqual(['s1', 's3', 's2']); // newest first
    expect(ids({ sort: 'tokens' })).toEqual(['s3', 's1', 's2']);
    expect(ids({ sort: 'requests', dir: 'asc' })).toEqual(['s3', 's1', 's2']);
    expect(ids({ sort: 'score' })).toEqual(['s1', 's2', 's3']);
    expect(ids({ sort: 'ip', dir: 'asc' })).toEqual(['s2', 's3', 's1']);
    expect(ids({ category: 'scanner' })).toEqual(['s2']);
    expect(ids({ q: 'iphone' })).toEqual(['s1']);
    expect(ids({ q: '10.0.0' })).toEqual(['s3', 's2']);
    // The user's % and _ match themselves, not "anything".
    expect(ids({ q: '%_' })).toEqual(['s3']);
    expect(ids({ q: '%' })).toEqual(['s3']);
    expect(store.countSessions({ q: '10.0.0' })).toBe(2);
    // Unknown or inherited sort names fall back to newest first; nothing reaches the SQL.
    for (const sort of ['constructor', '__proto__', 'toString', 'last_seen; DROP TABLE sessions'])
      expect(ids({ sort })).toEqual(['s1', 's3', 's2']);
    store.close();
  });

  it('names an actor by its agent, with the scanners it ran', () => {
    const m = (category: string, score: number, tool?: string) => ({
      category,
      summary: { score, ...(tool ? { tool } : {}) },
    });
    // Strix: an agent session (low score) plus ffuf and an unnamed scanner session.
    expect(actorLead([m('scanner', 90, 'ffuf'), m('ai-agent', 60), m('scanner', 90)])).toEqual({
      lead: 'ai-agent',
      using: ['ffuf'],
    });
    // No agent among them: the strongest session decides, and scanners are not "tools".
    expect(actorLead([m('scanner', 90, 'Nuclei'), m('human', 30)])).toEqual({
      lead: 'scanner',
      using: [],
    });
    expect(actorLead([])).toEqual({ lead: 'unclassified', using: [] });
    // ffuf ran inside the agent's own session (shared cookie): still "with scanners".
    expect(
      actorLead([{ category: 'ai-agent', summary: { score: 70, scanners: ['ffuf'] } }]),
    ).toEqual({ lead: 'ai-agent', using: ['ffuf'] });
  });
});
