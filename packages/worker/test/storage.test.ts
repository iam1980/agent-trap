import { Miniflare } from 'miniflare';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { SessionRecord, TrapStorage } from '@agent-trap/core';
import { D1Storage, KVStorage, type D1DatabaseLike, type KVNamespaceLike } from '../src/storage.js';

function rec(id: string, tag: string, lastSeenAt: number, score: number): SessionRecord {
  return {
    id,
    tag,
    seed: 's',
    createdAt: lastSeenAt,
    lastSeenAt,
    ip: '192.0.2.1',
    ips: [],
    userAgent: 'ua',
    userAgents: [],
    headerNames: [],
    headerFingerprint: '',
    identifiedBy: 'cookie',
    requestCount: 1,
    requests: [],
    thinkTimes: [],
    paths: [],
    signals: {
      robotsViolations: 0,
      hiddenLinkFollowed: false,
      proseLinkFollowed: 0,
      b64HintFollowed: 0,
      commitHintFollowed: 0,
      ticketsFollowed: 0,
      jsBeacon: false,
      canaryReuse: 0,
      injectionShown: 0,
      injectionFollowed: 0,
      injectionKindsFollowed: [],
      loginAttempts: 0,
      flowStep: 0,
      sqliProbes: 0,
      distinctPaths: 0,
      linkedSessions: [],
    },
    canaries: [],
    markersSeen: [],
    captures: [],
    score: { value: score, label: 'low', classification: 'unknown', reasons: [] },
    alerts: [],
  };
}

let mf: Miniflare;
let db: D1DatabaseLike;
let kv: KVNamespaceLike;
beforeAll(async () => {
  mf = new Miniflare({
    modules: true,
    script: 'export default { fetch: () => new Response() }',
    d1Databases: ['DB'],
    kvNamespaces: ['KV'],
    compatibilityDate: '2025-09-01',
  });
  db = (await mf.getD1Database('DB')) as unknown as D1DatabaseLike;
  kv = (await mf.getKVNamespace('KV')) as unknown as KVNamespaceLike;
});
afterAll(() => mf.dispose());

describe.each<[string, () => TrapStorage]>([
  ['D1Storage', () => new D1Storage(db)],
  ['KVStorage', () => new KVStorage(kv)],
])('%s conformance (real Miniflare bindings)', (name, make) => {
  const p = name; // unique ids per backend
  it('stores, updates and finds sessions by id and tag', async () => {
    const s = make();
    await s.putSession(rec(`${p}a`, `${p}TAG`.slice(0, 8), 1, 10));
    await s.putSession({ ...rec(`${p}a`, `${p}TAG`.slice(0, 8), 5, 80), requestCount: 7 });
    expect((await s.getSession(`${p}a`))?.requestCount).toBe(7);
    expect(await s.findSessionByTag(`${p}TAG`.slice(0, 8))).toBe(`${p}a`);
    expect(await s.getSession('missing')).toBeUndefined();
  });

  it('lists newest first with a score filter', async () => {
    const s = make();
    await s.putSession(rec(`${p}x`, 'XXXXXXXX', 100, 10));
    await s.putSession(rec(`${p}y`, 'YYYYYYYY', 300, 90));
    await s.putSession(rec(`${p}z`, 'ZZZZZZZZ', 200, 75));
    const ids = (await s.listSessions({ minScore: 70 })).map((x) => x.id);
    expect(ids.slice(0, 2)).toEqual([`${p}y`, `${p}z`]);
    expect(ids).not.toContain(`${p}x`);
  });

  it('keeps one install id, shared by every instance on the same store', async () => {
    const id = await make().installId!();
    expect(id).toMatch(/^[0-9a-f]{16}$/);
    expect(await make().installId!()).toBe(id);
  });

  it('stores canaries and lists them per session', async () => {
    const s = make();
    await s.putCanary({
      core: `${p}C1`,
      kind: 'api_key',
      token: 't1',
      sessionId: `${p}a`,
      tag: 'AAAAAAAA',
      issuedAt: 1,
      path: '/.env',
    });
    await s.putCanary({
      core: `${p}C2`,
      kind: 'jwt',
      token: 't2',
      sessionId: `${p}a`,
      tag: 'AAAAAAAA',
      issuedAt: 2,
      path: '/x',
    });
    expect((await s.getCanary(`${p}C1`))?.kind).toBe('api_key');
    expect((await s.listCanaries(`${p}a`)).map((c) => c.core)).toEqual([`${p}C1`, `${p}C2`]);
  });
});

describe('D1Storage change feed (the fleet hub follows it)', () => {
  it('gives every write the next revision and pages with a cursor', async () => {
    const mf2 = new Miniflare({
      modules: true,
      script: 'export default { fetch: () => new Response() }',
      d1Databases: ['FEED'],
      compatibilityDate: '2025-09-01',
    });
    try {
      const s = new D1Storage((await mf2.getD1Database('FEED')) as unknown as D1DatabaseLike);
      expect((await s.listChanges(0, 10)).changes).toEqual([]);
      await s.putSession(rec('f1', 'F1F1F1F1', 1, 10));
      await s.putSession(rec('f2', 'F2F2F2F2', 2, 20));
      await s.putSession(rec('f3', 'F3F3F3F3', 3, 30));
      await s.putSession({ ...rec('f1', 'F1F1F1F1', 4, 40), requestCount: 2 }); // update moves to the end
      const first = await s.listChanges(0, 2);
      expect(first.changes.map((c) => c.id)).toEqual(['f2', 'f3']);
      expect(first).toMatchObject({ more: true, remaining: 1 });
      const second = await s.listChanges(first.cursor, 2);
      expect(second.changes.map((c) => [c.id, c.requestCount])).toEqual([['f1', 2]]);
      expect(second.more).toBe(false);
      expect(second.epoch).toBe(first.epoch);
      expect(first.epoch).toMatch(/^[0-9a-f]{16}$/);
      expect((await s.listChanges(second.cursor, 10)).changes).toEqual([]);
      // A second isolate on the same database keeps the epoch and the counter.
      const again = new D1Storage((await mf2.getD1Database('FEED')) as unknown as D1DatabaseLike);
      await again.putSession(rec('f4', 'F4F4F4F4', 5, 50));
      const third = await again.listChanges(second.cursor, 10);
      expect(third.epoch).toBe(first.epoch);
      expect(third.changes.map((c) => c.id)).toEqual(['f4']);
    } finally {
      await mf2.dispose();
    }
  });

  it('adds the feed to a database created by an older version, keeping its sessions', async () => {
    const mf2 = new Miniflare({
      modules: true,
      script: 'export default { fetch: () => new Response() }',
      d1Databases: ['OLD'],
      compatibilityDate: '2025-09-01',
    });
    try {
      const raw = (await mf2.getD1Database('OLD')) as unknown as D1DatabaseLike;
      await raw
        .prepare(
          'CREATE TABLE at_sessions (id TEXT PRIMARY KEY, tag TEXT NOT NULL, last_seen INTEGER NOT NULL, score INTEGER NOT NULL, data TEXT NOT NULL)',
        )
        .run();
      for (const [id, t] of [
        ['o1', 1],
        ['o2', 2],
      ] as const)
        await raw
          .prepare('INSERT INTO at_sessions VALUES (?, ?, ?, ?, ?)')
          .bind(
            id,
            id.toUpperCase().padEnd(8, 'X'),
            t,
            5,
            JSON.stringify(rec(id, 'OOOOOOOO', t, 5)),
          )
          .run();
      const s = new D1Storage(raw);
      const page = await s.listChanges(0, 10);
      expect(page.changes.map((c) => c.id).sort()).toEqual(['o1', 'o2']);
      await s.putSession(rec('o3', 'O3O3O3O3', 3, 5));
      const next = await s.listChanges(page.cursor, 10);
      expect(next.changes.map((c) => c.id)).toEqual(['o3']);
    } finally {
      await mf2.dispose();
    }
  });
});
