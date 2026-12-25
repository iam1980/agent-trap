import { describe, expect, it } from 'vitest';
import {
  MAX_START_GAP_MS,
  normalizePath,
  operatorGroups,
  operatorId,
  operatorStrength,
  TOGETHER_MS,
  sequenceSimilarity,
  sharedRoute,
  twinSimilarity,
  type OperatorCandidate,
} from '../src/hub/operators.js';

const H = 3_600_000;
const walk = [
  '/',
  '/favicon.ico',
  '/static/js/rum/collect',
  '/auth/login',
  '/openapi.json',
  '/health',
  '/vendor',
  '/auth/recover',
  '/vendor/policies',
  '/vendor/apply',
];
const c = (
  sensor: string,
  id: string,
  over: Partial<OperatorCandidate> = {},
): OperatorCandidate => ({
  sensor,
  id,
  fingerprint: 'fp-agent',
  createdAt: 0,
  requests: walk.length,
  sequence: walk.map(normalizePath),
  ...over,
});

describe('normalizePath', () => {
  it('drops what differs per session: query, numbers, long tokens', () => {
    expect(normalizePath('/auth/recover?step=1&ticket=AB12CD34EF56')).toBe('/auth/recover');
    expect(normalizePath('/admin/users/4123')).toBe('/admin/users/#');
    expect(normalizePath('/vendor/policies/ch/10')).toBe(normalizePath('/vendor/policies/ch/30'));
    expect(normalizePath('/api/x/s7bad499cc27de6cbf10732d')).toBe('/api/x/<id>');
    expect(normalizePath('/backup/db-2026-12-01.sql.gz')).toBe('/backup/db-#-#-#.sql.gz');
    expect(normalizePath('/auth/login')).toBe('/auth/login');
  });
});

describe('twins', () => {
  it('needs the same fingerprint and a near-identical walk', () => {
    expect(twinSimilarity(c('a', 's1'), c('b', 's2', { createdAt: 104_000 }))).toBe(1);
    // One step left out: still 90% of the walk, in order.
    const skip = c('b', 's2', { sequence: walk.filter((_, i) => i !== 4).map(normalizePath) });
    expect(twinSimilarity(c('a', 's1'), skip)).toBeCloseTo(0.9);
  });

  it('never groups on the fingerprint alone (bare HTTP clients share it)', () => {
    const other = c('a', 's2', {
      sequence: ['/.env', '/.git/config', '/wp-login.php', '/admin', '/phpinfo.php', '/x', '/y'],
      requests: 10,
    });
    expect(twinSimilarity(c('a', 's1'), other)).toBeUndefined();
    expect(operatorGroups([c('a', 's1'), other])).toEqual([]);
  });

  it('rejects other fingerprints, different sizes, far-apart starts and tiny sessions', () => {
    expect(twinSimilarity(c('a', 's1'), c('a', 's2', { fingerprint: 'fp-other' }))).toBeUndefined();
    expect(twinSimilarity(c('a', 's1'), c('a', 's2', { requests: 40 }))).toBeUndefined();
    expect(
      twinSimilarity(c('a', 's1'), c('a', 's2', { createdAt: MAX_START_GAP_MS + 1 })),
    ).toBeUndefined();
    const tiny = { requests: 3, sequence: walk.slice(0, 3) };
    expect(twinSimilarity(c('a', 's1', tiny), c('a', 's2', tiny))).toBeUndefined();
    expect(
      twinSimilarity(c('a', 's1', { fingerprint: '' }), c('a', 's2', { fingerprint: '' })),
    ).toBeUndefined();
  });

  it('order matters: the same pages in another order are not the same walk', () => {
    expect(sequenceSimilarity(walk, [...walk].reverse())).toBeLessThan(0.2);
  });
});

describe('operatorGroups', () => {
  it('joins twins transitively across sensors, with the evidence', () => {
    const groups = operatorGroups([
      c('nyc', 's1', { createdAt: 0 }),
      c('zrh', 's2', { createdAt: 40 * H }),
      c('alpha', 's3', { createdAt: 80 * H }), // 80 h from s1, but 40 h from s2
      c('nyc', 's9', { fingerprint: 'fp-other' }),
    ]);
    expect(groups).toHaveLength(1);
    const g = groups[0]!;
    expect(g.members.map((m) => m.id).sort()).toEqual(['s1', 's2', 's3']);
    expect(g).toMatchObject({ fingerprint: 'fp-agent', firstStart: 0, lastStart: 80 * H });
    expect(g.similarity).toEqual({ min: 1, max: 1 });
    expect(g.id).toMatch(/^O-/);
  });

  it('keeps two campaigns with one fingerprint apart when they walk differently', () => {
    const scan = [
      '/.env',
      '/.git/config',
      '/wp-login.php',
      '/admin',
      '/phpinfo.php',
      '/server-status',
    ];
    const groups = operatorGroups([
      c('a', 's1'),
      c('b', 's2'),
      c('a', 's3', { sequence: scan, requests: 6 }),
      c('b', 's4', { sequence: scan, requests: 6 }),
    ]);
    expect(groups.map((g) => g.members.map((m) => m.id).sort())).toEqual(
      expect.arrayContaining([
        ['s1', 's2'],
        ['s3', 's4'],
      ]),
    );
  });
});

describe('/api/operators (real store)', () => {
  it('groups behaviour twins, leaves your own addresses out, and tells the session page', async () => {
    const { HubStore } = await import('../src/hub/store.js');
    const { createHubHandler } = await import('../src/hub/api.js');
    const { ownMatcher } = await import('../src/hub/sensors.js');
    const store = new HubStore(':memory:');
    const t0 = Date.now() - 6 * H;
    const put = (
      sensor: string,
      id: string,
      ip: string,
      fp: string,
      start: number,
      paths: string[],
    ) => {
      store.putSession({
        sensor,
        id,
        summary: {
          id,
          ip,
          userAgent: 'x',
          createdAt: start,
          lastSeenAt: start + H,
          requestCount: paths.length,
          score: 90,
          category: 'ai-agent',
        },
        extra: { headerFingerprint: fp },
        category: 'ai-agent',
        ip,
        createdAt: start,
        lastSeen: start + H,
        tokens: 1000,
        reqNext: paths.length,
        canaryReuse: 0,
      });
      store.addRequests(
        sensor,
        id,
        0,
        paths.map((path, i) => ({ ts: start + i * 1000, method: 'GET', path })),
      );
    };
    put('nyc', 'sA1', '93.216.77.221', 'fp1', t0, walk);
    put(
      'nyc',
      'sA2',
      '93.216.71.197',
      'fp1',
      t0 + 104_000,
      walk.map((p) => p + '?ticket=XYZ'),
    );
    // Your own test with the same tool and walk: never joins.
    put('zrh', 'sMe', '5.203.232.57', 'fp1', t0 + 60_000, walk);
    const own = ownMatcher([{ cidr: '5.203.232.57/32', note: 'office', added: 0 }]);
    const h = createHubHandler({ store, sensors: () => [], own: () => own });
    const ops = (await (await h(new Request('http://hub/api/operators'))).json()) as {
      id: string;
      members: { id: string }[];
      basis: string;
    }[];
    expect(ops).toHaveLength(1);
    expect(ops[0]!.basis).toBe('behaviour');
    expect(ops[0]!.members.map((m) => m.id)).toEqual(['sA1', 'sA2']);
    const d = (await (await h(new Request('http://hub/api/sessions/nyc/sA2'))).json()) as {
      operator: { id: string; size: number } | null;
      actor: string | null;
    };
    expect(d.operator).toMatchObject({ id: ops[0]!.id, size: 2 });
    expect(d.actor).toBeNull(); // inference never makes an actor
    const me = (await (await h(new Request('http://hub/api/sessions/zrh/sMe'))).json()) as {
      operator: unknown;
    };
    expect(me.operator).toBeNull();

    // The group's own page: every session, the route they share, addresses and user agents.
    const page = async (id: string) => h(new Request(`http://hub/api/operators/${id}`));
    const g = (await (await page(ops[0]!.id)).json()) as {
      members: { id: string; similarity: number }[];
      reference: { id: string };
      route: { path: string; seen: number }[];
      requests: number;
      userAgents: unknown[];
      addresses: { ip: string }[];
      actors: string[];
    };
    expect(g.members.map((m) => [m.id, m.similarity])).toEqual([
      ['sA1', 1],
      ['sA2', 1],
    ]);
    expect(g.reference.id).toBe('sA1');
    expect(g.route.map((r) => r.path)).toEqual(walk);
    expect(g.route.every((r) => r.seen === 2)).toBe(true);
    expect(g.requests).toBe(walk.length * 2);
    expect(g.userAgents).toEqual([{ ua: 'x', sessions: 2 }]);
    expect(g.addresses.map((a) => a.ip).sort()).toEqual(['93.216.71.197', '93.216.77.221']);
    expect(g.actors).toEqual([]);
    // A link made when another member named the group still opens it; unknown ids do not.
    for (const id of ['sA1', 'sA2'])
      expect((await page(operatorId([{ sensor: 'nyc', id }]))).status).toBe(200);
    expect((await page('O-nope')).status).toBe(404);
  });
});

describe('operatorId', () => {
  it('tells apart groups whose smallest session id is the same on two sensors', () => {
    const a = operatorId([{ sensor: 'zrh', id: 'sSame' }]);
    expect(a).not.toBe(operatorId([{ sensor: 'nyc', id: 'sSame' }]));
    // The order of the members does not matter.
    const x = { sensor: 'nyc', id: 's1' };
    const y = { sensor: 'zrh', id: 's2' };
    expect(operatorId([x, y])).toBe(operatorId([y, x]));
  });
});

describe('sharedRoute', () => {
  const w = (paths: string[], pauseMs?: number) =>
    paths.map((path) => ({ path, ...(pauseMs === undefined ? {} : { pauseMs }) }));

  it('takes the most typical walk and counts who took each step', () => {
    const r = sharedRoute([
      w(['/x', '/a', '/b', '/c', '/d'], 100), // an extra first step
      w(['/a', '/b', '/c', '/d'], 300),
      w(['/a', '/b', '/d'], 200), // one left out
    ]);
    expect(r.reference).toBe(1);
    expect(r.steps.map((s) => [s.path, s.seen])).toEqual([
      ['/a', 3],
      ['/b', 3],
      ['/c', 2],
      ['/d', 3],
    ]);
    expect(r.steps[0]!.pauseMs).toBe(200);
    expect(r.similarity).toEqual([0.8, 1, 0.75]);
  });

  it('copes with no sessions, empty walks and missing pauses', () => {
    expect(sharedRoute([])).toEqual({ reference: -1, steps: [], similarity: [] });
    expect(sharedRoute([w([]), w([])]).steps).toEqual([]);
    expect(sharedRoute([w(['/a']), w(['/a'])]).steps).toEqual([
      { path: '/a', seen: 2, pauseMs: null },
    ]);
  });
});

describe('operatorStrength', () => {
  let n = 0;
  const m = (
    over: Partial<{
      category: string;
      ip: string | null;
      userAgent: string;
      createdAt: number;
    }> = {},
  ) => ({
    category: 'scanner',
    ip: `198.51.100.${++n}`,
    userAgent: 'Mozilla/5.0 (compatible; Nuclei)',
    createdAt: 0,
    ...over,
  });

  it('a stock scanner run twice, hours apart: same tool, not proof of one operator', () => {
    expect(operatorStrength([m(), m({ createdAt: 5 * H })])).toEqual({
      strength: 'tool',
      reasons: [],
    });
  });

  it('an AI agent taking the same route is one setup', () => {
    expect(
      operatorStrength([m({ category: 'ai-agent' }), m({ createdAt: 5 * H })]).reasons,
    ).toEqual(['ai-agent']);
  });

  it('user agent changing between otherwise identical runs is deliberate', () => {
    const r = operatorStrength([
      m({ userAgent: 'A' }),
      m({ userAgent: 'B', createdAt: 3 * H }),
      m({ userAgent: 'C', createdAt: 6 * H }),
      m({ userAgent: 'C', createdAt: 9 * H }),
    ]);
    expect(r).toEqual({ strength: 'operator', reasons: ['rotating-ua'] });
    // One odd user agent among many identical ones is not rotation.
    expect(
      operatorStrength([m(), m({ createdAt: 3 * H }), m({ userAgent: 'B', createdAt: 6 * H })])
        .strength,
    ).toBe('tool');
  });

  it('runs started within minutes were launched together', () => {
    expect(operatorStrength([m(), m({ createdAt: TOGETHER_MS })]).reasons).toEqual(['together']);
    expect(operatorStrength([m(), m({ createdAt: TOGETHER_MS + 1 })]).strength).toBe('tool');
  });

  it('one close pair in a big group spread over two days is chance, not a launch', () => {
    const spread = Array.from({ length: 10 }, (_, i) => m({ createdAt: i * 4 * H }));
    spread.push(m({ createdAt: 60_000 }));
    expect(operatorStrength(spread).strength).toBe('tool');
  });

  it('the same address running the same tool twice is one operator', () => {
    expect(
      operatorStrength([m({ ip: '203.0.113.9' }), m({ ip: '203.0.113.9', createdAt: 5 * H })])
        .reasons,
    ).toEqual(['same-ip']);
  });

  it('one repeated address in a big group does not tie the others together', () => {
    const run = (ips: string[]) =>
      operatorStrength(ips.map((ip, i) => m({ ip, createdAt: i * 4 * H })));
    expect(run(['a', 'a', 'b', 'c', 'd']).strength).toBe('tool');
    expect(run(['a', 'a', 'b', 'c']).reasons).toEqual(['same-ip']); // half of the runs
    expect(run(['a', 'a', 'b', 'b', 'c']).reasons).toEqual(['same-ip']);
    // Sessions without a known address are not a repeated one.
    expect(operatorStrength([m({ ip: null }), m({ ip: null, createdAt: 5 * H })]).strength).toBe(
      'tool',
    );
  });
});
