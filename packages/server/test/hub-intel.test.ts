import { describe, expect, it } from 'vitest';
import {
  IntelWorker,
  dropMatcher,
  isPrivateIp,
  parseAbuseIpdb,
  parseDrop,
  parseInternetDb,
  parseIsc,
  parsePlainList,
  publishablePath,
  reportFor,
} from '../src/hub/intel.js';
import { HubStore } from '../src/hub/store.js';
import { ownMatcher } from '../src/hub/sensors.js';

const NOW = Date.UTC(2026, 11, 21, 12);
const KEY = 'a'.repeat(80);

function seed(store: HubStore) {
  const put = (id: string, ip: string, category: string, extra: Record<string, unknown> = {}) => {
    store.putSession({
      sensor: 'zrh',
      id,
      summary: {
        id,
        confidence: 'high',
        requestCount: 12,
        tool: category === 'scanner' ? 'nuclei' : null,
      },
      extra: { signals: { loginAttempts: 4, payloadKinds: ['sqli'] }, ...extra },
      category,
      ip,
      createdAt: NOW - 3_600_000,
      lastSeen: NOW - 60_000,
      tokens: 1000,
      reqNext: 3,
      canaryReuse: 0,
    });
    store.addRequests('zrh', id, 0, [
      { ts: NOW - 120_000, path: '/.env' } as { ts: number },
      { ts: NOW - 110_000, path: '/api/v1/token/9f8e7d6c5b4a39281706aabbccdd' } as { ts: number },
      { ts: NOW - 100_000, path: '/admin?next=/x' } as { ts: number },
    ]);
  };
  put('s-agent', '203.0.113.7', 'ai-agent');
  put('s-scan', '198.51.100.9', 'scanner');
  put('s-human', '192.0.2.44', 'human');
  put('s-mine', '5.203.232.57', 'ai-agent');
  put('s-lan', '10.0.0.5', 'scanner');
}

/** Fake network: records every call and answers like the real services. */
function fakeNet() {
  const calls: { url: string; init: RequestInit }[] = [];
  // Each call takes a minute of (fake) time, so per-source spacing lets the next one through.
  let t = NOW;
  const now = () => t;
  const fetch = async (url: string, init: RequestInit) => {
    calls.push({ url, init });
    t += 60_000;
    const json = (b: unknown, status = 200) =>
      new Response(JSON.stringify(b), { status, headers: { 'content-type': 'application/json' } });
    if (url.includes('spamhaus.org/drop/drop_v4'))
      return new Response('{"cidr":"203.0.113.0/24","sblid":"SBL1"}\n{"type":"metadata"}\n');
    if (url.includes('spamhaus.org/drop/drop_v6')) return new Response('');
    if (url.includes('cinsscore.com')) return new Response('198.51.100.9\n# comment\nnot-an-ip\n');
    if (url.includes('blocklist.de') || url.includes('emergingthreats'))
      return new Response('192.0.2.200\n');
    if (url.startsWith('https://internetdb.shodan.io/198.51.100.9'))
      return json({ detail: 'No information available' }, 404);
    if (url.startsWith('https://internetdb.shodan.io/'))
      return json({
        ip: 'x',
        ports: [22, 80],
        tags: ['scanner', 'cloud'],
        vulns: ['CVE-1'],
        hostnames: [],
      });
    if (url.startsWith('https://isc.sans.edu/api/ip/'))
      return json({
        ip: {
          count: 3,
          attacks: 9,
          weblogs: { count: 46, avgauthors: 8, firstseen: '2026-11-23', lastseen: '2026-12-19' },
          asname: 'GOOGLE-2',
        },
      });
    if (url.startsWith('https://api.abuseipdb.com/api/v2/check'))
      return json({
        data: {
          abuseConfidenceScore: 100,
          totalReports: 1597,
          numDistinctUsers: 300,
          isp: 'Google LLC',
          usageType: 'Data Center',
        },
      });
    if (url === 'https://api.abuseipdb.com/api/v2/report')
      return json({ data: { abuseConfidenceScore: 100 } });
    return json({}, 500);
  };
  return { calls, fetch, now };
}

describe('threat intel', () => {
  it('parses each source', () => {
    expect(parseInternetDb(404, null)).toEqual({ known: false });
    expect(
      parseInternetDb(200, { ports: [80], tags: ['scanner'], vulns: [], hostnames: ['h'] }),
    ).toMatchObject({
      known: true,
      ports: [80],
      tags: ['scanner'],
    });
    expect(
      parseIsc({
        ip: {
          count: null,
          attacks: null,
          asname: 'GOOGLE-2',
          weblogs: { avgauthors: 8, count: 46, firstseen: '2026-11-23' },
        },
      }),
    ).toMatchObject({
      reports: 0,
      attacks: 0,
      asName: 'GOOGLE-2',
      webHoneypots: 8,
      webReports: 46,
    });
    expect(
      parseAbuseIpdb({ data: { abuseConfidenceScore: 100, totalReports: 5, isTor: true } }),
    ).toMatchObject({
      score: 100,
      reports: 5,
      tor: true,
    });
    const drop = parseDrop(
      '{"cidr":"1.10.16.0/20","sblid":"SBL256894"}\n{"type":"metadata","timestamp":1}\nnot json\n{"cidr":"2001:678:254::/48","sblid":"SBL6"}',
    );
    expect(drop).toHaveLength(2);
    const m = dropMatcher(drop);
    expect(m('1.10.20.1')).toBe('SBL256894');
    expect(m('1.10.32.1')).toBeUndefined();
    expect(m('2001:678:254::9')).toBe('SBL6');
    const plain = dropMatcher(
      parsePlainList('# CINS\n1.2.3.4\n5.6.7.0/24 ; net\nbogus\n2001:db8::1\n'),
    );
    expect(plain('1.2.3.4')).toBe('1.2.3.4');
    expect(plain('5.6.7.99')).toBe('5.6.7.0/24');
    expect(plain('2001:DB8::1')).toBe('2001:db8::1');
    expect(plain('1.2.3.5')).toBeUndefined();
  });

  it('never sends private addresses anywhere', () => {
    for (const ip of [
      '10.1.2.3',
      '192.168.1.1',
      '172.20.0.1',
      '127.0.0.1',
      '100.64.0.1',
      '::1',
      'fe80::1',
      'fd00::1',
    ])
      expect(isPrivateIp(ip)).toBe(true);
    for (const ip of ['8.8.8.8', '172.32.0.1', '2a02:586::1']) expect(isPrivateIp(ip)).toBe(false);
  });

  it('keeps tokens, queries and canaries out of report comments', () => {
    expect(publishablePath('/.env')).toBe('/.env');
    expect(publishablePath('/admin?next=/x')).toBe('/admin');
    expect(publishablePath('/api/v1/token/9f8e7d6c5b4a39281706aabbccdd')).toBeUndefined();
    expect(publishablePath('/r/AKIA2EXAMPLEEXAMPLE7')).toBeUndefined();
    expect(publishablePath('/x%2e%2e/etc')).toBeUndefined();
    const r = reportFor({
      category: 'scanner',
      tool: 'nuclei',
      requests: 40,
      paths: ['/.env', '/api/v1/token/9f8e7d6c5b4a39281706aabbccdd', '/.git/config', '/.env'],
      loginAttempts: 5,
      payloads: true,
    });
    expect(r.categories).toEqual([16, 18, 19, 21]);
    expect(r.comment).toBe(
      'Web vulnerability scanning (nuclei): 40 requests probing for exposed secrets and admin endpoints, e.g. /.env, /.git/config.',
    );
    expect(reportFor({ category: 'ai-agent', requests: 3, paths: [] }).categories).toEqual([
      15, 21,
    ]);
  });

  it('looks attackers up with no key, never you, humans or private addresses; caches answers', async () => {
    const store = new HubStore(':memory:');
    seed(store);
    const net = fakeNet();
    const own = ownMatcher([{ cidr: '5.203.232.57/32', added: 0 }]);
    const w = new IntelWorker(store, () => own, {
      fetch: net.fetch,
      now: net.now,
      tickMs: 60_000,
    });
    // DShield is spaced (one call per round here): two rounds cover both addresses.
    await w.tick();
    await w.tick();
    const looked = net.calls
      .map((c) => c.url)
      .filter((u) => !/spamhaus|cinsscore|blocklist\.de|emergingthreats/.test(u));
    expect(looked.sort()).toEqual([
      'https://internetdb.shodan.io/198.51.100.9',
      'https://internetdb.shodan.io/203.0.113.7',
      'https://isc.sans.edu/api/ip/198.51.100.9?json',
      'https://isc.sans.edu/api/ip/203.0.113.7?json',
    ]);
    expect(net.calls.every((c) => !JSON.stringify(c).includes('5.203.232.57'))).toBe(true);
    const agent = w.lookup('203.0.113.7');
    expect(agent.map((r) => r.source).sort()).toEqual([
      'blocklistde',
      'cins',
      'etcompromised',
      'internetdb',
      'isc',
      'spamhaus',
    ]);
    expect(agent.find((r) => r.source === 'cins')?.data).toEqual({ listed: false });
    expect(w.lookup('198.51.100.9').find((r) => r.source === 'cins')?.data).toEqual({
      listed: true,
    });
    expect(agent.find((r) => r.source === 'spamhaus')?.data).toEqual({
      listed: true,
      sblid: 'SBL1',
    });
    expect(w.lookup('198.51.100.9').find((r) => r.source === 'internetdb')?.data).toEqual({
      known: false,
    });
    // Cached: a second round asks nothing.
    net.calls.length = 0;
    await w.tick();
    expect(net.calls).toEqual([]);
    expect(w.status().reporting.on).toBe(false);
    expect(w.status().sources.find((s) => s.source === 'abuseipdb')?.on).toBe(false);
  });

  it('uses AbuseIPDB when a key is set, and reports only when asked', async () => {
    const store = new HubStore(':memory:');
    seed(store);
    const net = fakeNet();
    const own = ownMatcher([{ cidr: '5.203.232.57/32', added: 0 }]);
    const quiet = new IntelWorker(store, () => own, {
      fetch: net.fetch,
      now: net.now,
      abuseipdbKey: KEY,
    });
    await quiet.tick();
    expect(net.calls.some((c) => c.url.includes('/v2/report'))).toBe(false);
    const check = net.calls.find((c) => c.url.includes('/v2/check?ipAddress=203.0.113.7'));
    expect((check?.init.headers as Record<string, string>).key).toBe(KEY);
    expect(quiet.lookup('203.0.113.7').find((r) => r.source === 'abuseipdb')?.data).toMatchObject({
      score: 100,
      reports: 1597,
    });

    net.calls.length = 0;
    const reporting = new IntelWorker(store, () => own, {
      fetch: net.fetch,
      now: net.now,
      abuseipdbKey: KEY,
      report: true,
    });
    await reporting.tick();
    const reports = net.calls.filter((c) => c.url.endsWith('/v2/report'));
    expect(reports.map((c) => new URLSearchParams(String(c.init.body)).get('ip')).sort()).toEqual([
      '198.51.100.9',
      '203.0.113.7',
    ]);
    const body = new URLSearchParams(String(reports[0]!.init.body));
    expect(body.get('comment')).not.toMatch(/9f8e7d6c|zrh|token|next=/);
    expect(store.intelReports()).toHaveLength(2);
    // Once a day per address.
    net.calls.length = 0;
    await reporting.tick();
    expect(net.calls.filter((c) => c.url.endsWith('/v2/report'))).toEqual([]);
    expect(reporting.status().reporting).toMatchObject({ on: true, today: 2 });
  });

  it('marks lookups not done yet as pending, and looks up an opened attacker first', async () => {
    const store = new HubStore(':memory:');
    seed(store);
    const net = fakeNet();
    // One lookup per source per round: only the first candidate is done.
    const w = new IntelWorker(store, () => () => undefined, {
      fetch: net.fetch,
      now: net.now,
      tickMs: 1_000,
    });
    const before = w.lookup('198.51.100.9');
    expect(before.filter((r) => r.data.pending).map((r) => r.source)).toEqual([
      'internetdb',
      'isc',
    ]);
    // Not wanted (e.g. a human's page): asks nothing.
    expect(net.calls).toEqual([]);
    w.lookup('198.51.100.9', true);
    await new Promise((r) => setTimeout(r, 20));
    const asked = net.calls.map((c) => c.url).filter((u) => /shodan|isc\.sans/.test(u));
    expect(asked).toEqual([
      'https://internetdb.shodan.io/198.51.100.9',
      'https://isc.sans.edu/api/ip/198.51.100.9?json',
    ]);
    expect(w.lookup('198.51.100.9').some((r) => r.data.pending)).toBe(false);
    // Private addresses are never queued.
    net.calls.length = 0;
    w.lookup('10.0.0.5', true);
    await new Promise((r) => setTimeout(r, 20));
    expect(net.calls.some((c) => c.url.includes('10.0.0.5'))).toBe(false);
  });

  it('pauses a source that asks it to slow down', async () => {
    const store = new HubStore(':memory:');
    seed(store);
    let n = 0;
    const fetch = async (url: string) => {
      if (url.includes('spamhaus')) return new Response('');
      if (url.includes('isc.sans.edu')) {
        n++;
        return new Response('', { status: 429 });
      }
      return new Response('{}', { status: 404 });
    };
    const w = new IntelWorker(store, () => () => undefined, { fetch, now: () => NOW });
    await w.tick();
    await w.tick();
    expect(n).toBe(1);
  });

  it('spaces DShield lookups and slows them after a 429', async () => {
    const store = new HubStore(':memory:');
    seed(store);
    let t = NOW;
    const isc: number[] = [];
    let limited = true;
    const logs: string[] = [];
    const fetch = async (url: string) => {
      if (url.includes('isc.sans.edu')) {
        isc.push(t);
        if (limited) return new Response('', { status: 429 });
        return new Response('{"ip":{}}');
      }
      if (url.includes('shodan')) return new Response('{}', { status: 404 });
      return new Response('');
    };
    const w = new IntelWorker(store, () => () => undefined, {
      fetch,
      now: () => t,
      log: (m) => logs.push(m),
    });
    await w.tick();
    expect(isc).toHaveLength(1);
    expect(logs[0]).toBe(
      'agent-trap hub: threat intel: DShield (isc.sans.edu) rate-limited us (HTTP 429); pausing it for an hour, then one lookup every 80 s',
    );
    // Paused for the hour; then one call per 80 s, not 40.
    limited = false;
    for (t = NOW + 3_600_000 + 1; t < NOW + 3_600_000 + 170_000; t += 15_000) await w.tick();
    expect(isc.length).toBe(3);
    expect(isc[2]! - isc[1]!).toBeGreaterThanOrEqual(80_000);
  });
});
