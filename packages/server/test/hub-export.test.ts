import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { createHubHandler } from '../src/hub/api.js';
import { buildIocs, csvField, stableUuid, stixBundle } from '../src/hub/export.js';
import { ownMatcher } from '../src/hub/sensors.js';
import { HubStore } from '../src/hub/store.js';

const NOW = Date.UTC(2026, 11, 22, 12);
const H = 3_600_000;

function seed(store: HubStore) {
  const put = (
    sensor: string,
    id: string,
    ip: string,
    category: string,
    confidence: string,
    o: { ua?: string; tool?: string; at?: number } = {},
  ) =>
    store.putSession({
      sensor,
      id,
      summary: {
        id,
        userAgent: o.ua ?? 'python-httpx/0.27',
        confidence,
        score: 80,
        ...(o.tool ? { tool: o.tool } : {}),
      },
      extra: { signals: {} },
      category,
      ip,
      createdAt: (o.at ?? NOW) - 2 * H,
      lastSeen: o.at ?? NOW - H,
      tokens: 100,
      reqNext: 1,
      canaryReuse: 0,
    });
  put('zrh', 's-agent1', '203.0.113.7', 'ai-agent', 'high');
  put('nyc', 's-agent2', '203.0.113.7', 'scanner', 'medium', {
    tool: 'nuclei',
    ua: '=HYPERLINK("x")',
  });
  put('zrh', 's-scan', '198.51.100.9', 'scanner', 'medium', { tool: 'ffuf' });
  put('zrh', 's-weak', '198.51.100.10', 'scanner', 'low');
  put('zrh', 's-human', '192.0.2.44', 'human', 'high');
  put('zrh', 's-mine', '5.203.232.57', 'ai-agent', 'high');
  put('zrh', 's-lan', '10.0.0.5', 'scanner', 'high');
  put('zrh', 's-old', '198.51.100.11', 'scanner', 'high', { at: NOW - 40 * 24 * H });
  put('zrh', 's-v6', '2001:db8:1::5', 'scanner', 'high');
  store.putCanary('zrh', 's-agent1', {
    core: 'AKIA2TRAPEXAMPLE0001',
    kind: 'aws_access_key',
    token: 'AKIA2TRAPEXAMPLE0001',
    path: '/.env',
    issuedAt: NOW - 3 * H,
  });
}

function hub(token?: string) {
  const dir = mkdtempSync(join(tmpdir(), 'agent-trap-hub-export-'));
  const store = new HubStore(join(dir, 'hub.db'));
  seed(store);
  const handler = createHubHandler({
    store,
    sensors: () => [],
    own: () => ownMatcher([{ cidr: '5.203.232.57/32', added: 0 }]),
    now: () => NOW,
    ...(token ? { token } : {}),
  });
  const get = (path: string, auth?: string) =>
    handler(new Request(`http://hub${path}`, auth ? { headers: { authorization: auth } } : {}));
  return { store, get };
}

describe('hub exports', () => {
  it('one IOC per attacker address: medium+ by default, never yours, private or humans', () => {
    const { store } = hub();
    const iocs = buildIocs(store.attackerRows(NOW - 30 * 24 * H), {
      own: ownMatcher([{ cidr: '5.203.232.57/32', added: 0 }]),
    });
    expect(iocs.map((i) => i.ip).sort()).toEqual(['198.51.100.9', '2001:db8:1::5', '203.0.113.7']);
    const a = iocs.find((i) => i.ip === '203.0.113.7')!;
    expect(a).toMatchObject({
      category: 'ai-agent',
      confidence: 'high',
      sessions: 2,
      sensors: ['nyc', 'zrh'],
      tools: ['nuclei'],
    });
    expect(buildIocs(store.attackerRows(0), { minConfidence: 'low' }).map((i) => i.ip)).toContain(
      '198.51.100.10',
    );
  });

  it('serves a blocklist, CSV, STIX and the canary watchlist', async () => {
    const { get } = hub();
    const ips = await get('/api/export/ips.txt');
    expect(ips.headers.get('content-type')).toBe('text/plain; charset=utf-8');
    expect((await ips.text()).trim().split('\n').sort()).toEqual([
      '198.51.100.9',
      '2001:db8:1::5',
      '203.0.113.7',
    ]);
    expect(await (await get('/api/export/ips.txt?category=ai-agent')).text()).toBe('203.0.113.7\n');
    expect(await (await get('/api/export/ips.txt?days=60&min=high')).text()).toContain(
      '198.51.100.11',
    );

    const csv = await (await get('/api/export/iocs.csv')).text();
    const lines = csv.trim().split('\r\n');
    expect(lines[0]).toBe(
      'type,value,category,confidence,score,first_seen,last_seen,sensors,sessions,actors,tools,user_agents',
    );
    const row = lines.find((l) => l.includes('"203.0.113.7"'))!;
    expect(row.startsWith('"ipv4","203.0.113.7","ai-agent","high"')).toBe(true);
    // An attacker's User-Agent cannot become a spreadsheet formula.
    expect(row).toContain(`'=HYPERLINK(""x"")`);
    expect(lines.find((l) => l.includes('2001:db8'))!.startsWith('"ipv6"')).toBe(true);

    const stix = (await (await get('/api/export/stix.json')).json()) as {
      type: string;
      objects: Record<string, unknown>[];
    };
    expect(stix.type).toBe('bundle');
    expect(stix.objects[0]).toMatchObject({ type: 'identity', spec_version: '2.1' });
    const ind = stix.objects.find((o) => String(o.pattern).includes('203.0.113.7'))!;
    expect(ind).toMatchObject({
      type: 'indicator',
      spec_version: '2.1',
      pattern: "[ipv4-addr:value = '203.0.113.7']",
      pattern_type: 'stix',
      indicator_types: ['malicious-activity'],
      confidence: 85,
      created_by_ref: stix.objects[0]!.id,
    });
    expect(String(ind.id)).toMatch(
      /^indicator--[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/,
    );
    expect(stix.objects.find((o) => String(o.pattern).includes('2001:db8'))!.pattern).toBe(
      "[ipv6-addr:value = '2001:db8:1::5']",
    );

    const can = await get('/api/export/canaries.csv');
    expect(can.headers.get('content-disposition')).toContain('agent-trap-canaries.csv');
    const cl = (await can.text()).trim().split('\r\n');
    expect(cl[0]).toBe('kind,search,value,sensor,session,path,issued_at,reused');
    expect(cl[1]).toBe(
      '"aws_access_key","AKIA2TRAPEXAMPLE0001","AKIA2TRAPEXAMPLE0001","zrh","s-agent1","/.env","2026-12-22T09:00:00.000Z","0"',
    );
    expect((await get('/api/export/nope')).status).toBe(404);
  });

  it('exports need the hub token when one is set (Basic auth works for firewalls)', async () => {
    const { get } = hub('hub-secret-token-123456');
    expect((await get('/api/export/ips.txt')).status).toBe(401);
    const basic = 'Basic ' + Buffer.from('fw:hub-secret-token-123456').toString('base64');
    expect((await get('/api/export/ips.txt', basic)).status).toBe(200);
  });

  it('stable STIX ids, safe CSV fields', () => {
    expect(stableUuid('ip', '1.2.3.4')).toBe(stableUuid('ip', '1.2.3.4'));
    expect(stableUuid('ip', '1.2.3.4')).not.toBe(stableUuid('ip', '1.2.3.5'));
    expect(csvField('+cmd')).toBe(`"'+cmd"`);
    expect(csvField('a"b')).toBe('"a""b"');
    expect(stixBundle([], { now: NOW }).objects).toHaveLength(1);
  });

  it('reports the database size, growth and disk', async () => {
    const { get } = hub();
    const f = (await (await get('/api/fleet')).json()) as { storage: Record<string, unknown> };
    expect(f.storage).toMatchObject({ sessions: 9, requests: 0 });
    expect(Number(f.storage.bytes)).toBeGreaterThan(0);
    expect(String(f.storage.path)).toMatch(/hub\.db$/);
    // 40 days of data: growth is size over those days.
    expect(Number(f.storage.perDay)).toBe(
      Math.round(Number(f.storage.bytes) / ((NOW - (NOW - 40 * 24 * H - 2 * H)) / (24 * H))),
    );
    expect(f.storage.disk).toMatchObject({ freePct: expect.any(Number) });
    expect(typeof f.storage.daysLeft).toBe('number');
  });
});
