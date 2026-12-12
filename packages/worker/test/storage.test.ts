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
