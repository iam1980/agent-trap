import { mkdtempSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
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

  it('change feed: every write gets a later revision, in write order, paged by cursor', async () => {
    const s = make();
    await s.putSession(rec('a', 'AAAAAAAA', 1, 10));
    await s.putSession(rec('b', 'BBBBBBBB', 2, 10));
    await s.putSession(rec('c', 'CCCCCCCC', 3, 10));
    await s.putSession({ ...rec('a', 'AAAAAAAA', 4, 50), requestCount: 2 }); // a moves to the end
    const p1 = await s.listChanges!(0, 2);
    expect(p1.changes.map((c) => c.id)).toEqual(['b', 'c']);
    expect(p1.more).toBe(true);
    // How much a catching-up reader still has to fetch (the hub's progress bar).
    expect(p1.remaining).toBe(1);
    const p2 = await s.listChanges!(p1.cursor, 2);
    expect(p2.remaining).toBe(0);
    expect(p2.changes.map((c) => [c.id, c.requestCount])).toEqual([['a', 2]]);
    expect(p2.more).toBe(false);
    expect(p2.epoch).toBe(p1.epoch);
    const idle = await s.listChanges!(p2.cursor, 2);
    expect(idle).toMatchObject({ changes: [], cursor: p2.cursor, more: false });
    const revs = [...p1.changes, ...p2.changes].map((c) => c.rev);
    expect([...revs].sort((x, y) => x - y)).toEqual(revs);
  });
});

describe('SqliteStorage change feed persistence', () => {
  it('keeps epoch and revisions across reopen, and upgrades a database without revisions', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'agent-trap-feed-'));
    const file = join(dir, 'old.db');
    // A database as 0.3.0 wrote it: no rev column, no meta table.
    const old = new DatabaseSync(file);
    old.exec(
      'CREATE TABLE sessions (id TEXT PRIMARY KEY, tag TEXT NOT NULL, last_seen INTEGER NOT NULL, score INTEGER NOT NULL, data TEXT NOT NULL);',
    );
    for (const id of ['x', 'y'])
      old
        .prepare('INSERT INTO sessions VALUES (?, ?, ?, ?, ?)')
        .run(id, id.repeat(8), 1, 0, JSON.stringify(rec(id, id.repeat(8), 1, 0)));
    old.close();

    const s1 = new SqliteStorage(file);
    const first = await s1.listChanges!(0, 10);
    expect(first.changes.map((c) => c.id)).toEqual(['x', 'y']);
    await s1.putSession(rec('z', 'ZZZZZZZZ', 2, 0));
    const after = await s1.listChanges!(first.cursor, 10);
    expect(after.changes.map((c) => c.id)).toEqual(['z']);
    s1.close();

    const s2 = new SqliteStorage(file);
    await s2.putSession(rec('x', 'xxxxxxxx', 3, 0));
    const again = await s2.listChanges!(after.cursor, 10);
    expect(again.epoch).toBe(first.epoch);
    expect(await s2.installId!()).toBe(first.epoch); // session ids stay stable across restarts
    expect(again.changes.map((c) => c.id)).toEqual(['x']);
    expect(again.changes[0]!.rev).toBeGreaterThan(after.cursor);
    s2.close();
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
