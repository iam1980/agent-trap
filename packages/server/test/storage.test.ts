import { describe, expect, it } from 'vitest';
import { MemoryStorage, type SessionRecord, type TrapStorage } from '@agent-trap/core';
import { SqliteStorage } from '../src/sqlite.js';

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

describe.each<[string, () => TrapStorage]>([
  ['MemoryStorage', () => new MemoryStorage()],
  ['SqliteStorage', () => new SqliteStorage(':memory:')],
])('%s conformance', (_name, make) => {
  it('stores, updates and finds sessions by id and tag', async () => {
    const s = make();
    await s.putSession(rec('a', 'TAGAAAAA', 1, 10));
    await s.putSession({ ...rec('a', 'TAGAAAAA', 5, 80), requestCount: 7 });
    expect((await s.getSession('a'))?.requestCount).toBe(7);
    expect(await s.findSessionByTag('TAGAAAAA')).toBe('a');
    expect(await s.getSession('missing')).toBeUndefined();
  });

  it('lists newest first with score filter and paging', async () => {
    const s = make();
    await s.putSession(rec('a', 'AAAAAAAA', 1, 10));
    await s.putSession(rec('b', 'BBBBBBBB', 3, 90));
    await s.putSession(rec('c', 'CCCCCCCC', 2, 75));
    expect((await s.listSessions()).map((x) => x.id)).toEqual(['b', 'c', 'a']);
    expect((await s.listSessions({ minScore: 70 })).map((x) => x.id)).toEqual(['b', 'c']);
    expect((await s.listSessions({ limit: 1, offset: 1 })).map((x) => x.id)).toEqual(['c']);
  });

  it('stores canaries and lists them per session', async () => {
    const s = make();
    await s.putCanary({
      core: 'C1',
      kind: 'api_key',
      token: 't1',
      sessionId: 'a',
      tag: 'AAAAAAAA',
      issuedAt: 1,
      path: '/.env',
    });
    await s.putCanary({
      core: 'C2',
      kind: 'jwt',
      token: 't2',
      sessionId: 'a',
      tag: 'AAAAAAAA',
      issuedAt: 2,
      path: '/x',
    });
    await s.putCanary({
      core: 'C1',
      kind: 'api_key',
      token: 't1',
      sessionId: 'a',
      tag: 'AAAAAAAA',
      issuedAt: 1,
      path: '/.env',
      seenBy: ['b'],
    });
    expect((await s.getCanary('C1'))?.seenBy).toEqual(['b']);
    expect((await s.listCanaries('a')).map((c) => c.core)).toEqual(['C1', 'C2']);
  });
});

describe('SqliteStorage.prune', () => {
  it('drops sessions past retention and caps the count', async () => {
    const s = new SqliteStorage(':memory:');
    for (let i = 0; i < 10; i++)
      await s.putSession(rec(`s${i}`, `TAG${i}AAAA`.slice(0, 8), 1000 + i, 0));
    s.prune(1005 + 100, 100, 3);
    expect(s.sessionCount()).toBe(3);
    expect((await s.listSessions()).map((x) => x.id)).toEqual(['s9', 's8', 's7']);
  });
});
