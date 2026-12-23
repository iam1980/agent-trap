import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { SessionRecord } from '@agent-trap/core';
import { agentTrapProxy } from '../src/index.js';
import { RedisRestStorage } from '../src/redis.js';

/** Minimal in-memory server speaking the Upstash REST pipeline protocol. */
function fakeUpstash(token: string) {
  const kv = new Map<string, string>();
  const z = new Map<string, Map<string, number>>();
  const zset = (k: string) => z.get(k) ?? (z.set(k, new Map()), z.get(k)!);
  const exec = (c: (string | number)[]): unknown => {
    const [cmd, ...a] = c.map(String);
    switch (cmd!.toUpperCase()) {
      case 'GET':
        return kv.get(a[0]!) ?? null;
      case 'SET':
        if (a.includes('NX') && kv.has(a[0]!)) return null;
        kv.set(a[0]!, a[1]!);
        return 'OK';
      case 'MGET':
        return a.map((k) => kv.get(k) ?? null);
      case 'EXPIRE':
        return 1;
      case 'ZADD':
        zset(a[0]!).set(a[2]!, Number(a[1]));
        return 1;
      case 'ZREMRANGEBYSCORE': {
        const s = zset(a[0]!);
        for (const [m, v] of s) if (v <= Number(a[2])) s.delete(m);
        return 0;
      }
      case 'ZRANGE': {
        const entries = [...zset(a[0]!)].sort((x, y) => x[1] - y[1]).map(([m]) => m);
        if (a.includes('REV')) entries.reverse();
        const start = Number(a[1]);
        const stop = Number(a[2]);
        return entries.slice(start, stop === -1 ? undefined : stop + 1);
      }
      default:
        throw new Error(`ERR unknown command ${cmd}`);
    }
  };
  return http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => (body += c));
    req.on('end', () => {
      if (req.headers.authorization !== `Bearer ${token}`) {
        res.writeHead(401).end('{"error":"unauthorized"}');
        return;
      }
      const cmds = JSON.parse(body) as (string | number)[][];
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(
        JSON.stringify(
          cmds.map((c) => {
            try {
              return { result: exec(c) };
            } catch (e) {
              return { error: (e as Error).message };
            }
          }),
        ),
      );
    });
  });
}

const server = fakeUpstash('tok');
let url = '';
beforeAll(async () => {
  await new Promise<void>((ok) => server.listen(0, '127.0.0.1', ok));
  url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});
afterAll(() => new Promise((ok) => server.close(ok)));

function rec(id: string, tag: string, lastSeenAt: number, score: number) {
  return {
    id,
    tag,
    lastSeenAt,
    createdAt: lastSeenAt,
    ip: '192.0.2.1',
    userAgent: 'ua',
    requestCount: 1,
    score: { value: score, label: 'low', classification: 'unknown', reasons: [] },
  } as unknown as SessionRecord;
}

describe('RedisRestStorage', () => {
  it('passes the storage contract against an Upstash-protocol server', async () => {
    const s = new RedisRestStorage({ url, token: 'tok', prefix: 't1:' });
    await s.putSession(rec('a', 'AAAAAAAA', 1, 10));
    await s.putSession(rec('b', 'BBBBBBBB', 3, 90));
    await s.putSession({ ...rec('c', 'CCCCCCCC', 2, 75), requestCount: 4 } as SessionRecord);
    expect((await s.getSession('c'))?.requestCount).toBe(4);
    expect(await s.findSessionByTag('BBBBBBBB')).toBe('b');
    expect((await s.listSessions()).map((x) => x.id)).toEqual(['b', 'c', 'a']);
    expect((await s.listSessions({ minScore: 70 })).map((x) => x.id)).toEqual(['b', 'c']);
    await s.putCanary({
      core: 'C1',
      kind: 'api_key',
      token: 't',
      sessionId: 'a',
      tag: 'AAAAAAAA',
      issuedAt: 1,
      path: '/',
    });
    await s.putCanary({
      core: 'C2',
      kind: 'jwt',
      token: 't',
      sessionId: 'a',
      tag: 'AAAAAAAA',
      issuedAt: 2,
      path: '/',
    });
    expect((await s.getCanary('C1'))?.kind).toBe('api_key');
    expect((await s.listCanaries('a')).map((c) => c.core)).toEqual(['C1', 'C2']);
  });

  it('keeps one install id for every instance on the same database and prefix', async () => {
    const id = (prefix: string) => new RedisRestStorage({ url, token: 'tok', prefix }).installId();
    const first = await id('i1:');
    expect(first).toMatch(/^[0-9a-f]{16}$/);
    expect(await id('i1:')).toBe(first);
    expect(await id('i2:')).not.toBe(first);
  });

  it('surfaces auth errors', async () => {
    await expect(new RedisRestStorage({ url, token: 'wrong' }).getSession('x')).rejects.toThrow(
      /401/,
    );
  });

  it('keeps sessions consistent across separate "serverless instances"', async () => {
    const make = () =>
      agentTrapProxy(
        { secret: 'redis-e2e-secret-0123', delay: { minMs: 0, maxMs: 0 } },
        {
          dataDir: false,
          log: false,
          sinks: [],
          storage: new RedisRestStorage({ url, token: 'tok', prefix: 't2:' }),
        },
      );
    const a = make();
    const b = make(); // a different instance, as on Vercel
    const h = { 'x-forwarded-for': '198.51.100.50' };
    const first = await a(new Request('https://app.test/.env', { headers: h }));
    const cookie = first!.headers.get('set-cookie')!.split(';')[0]!;
    await b(new Request('https://app.test/.git/config', { headers: { ...h, cookie } }));
    const s = await b.trap.storage.listSessions();
    expect(s).toHaveLength(1);
    expect(s[0]!.requestCount).toBe(2);
  });
});
