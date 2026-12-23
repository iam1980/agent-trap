/**
 * Redis storage over the Upstash-compatible REST API (plain fetch). It works in
 * the Edge runtime, Vercel Functions, Workers, Deno and Bun.
 *
 *   new RedisRestStorage({ url: process.env.UPSTASH_REDIS_REST_URL!, token: process.env.UPSTASH_REDIS_REST_TOKEN! })
 */
import {
  newEpoch,
  summarize,
  type CanaryRecord,
  type SessionRecord,
  type SessionSummary,
  type TrapStorage,
} from '@agent-trap/core';

export interface RedisRestOptions {
  url: string;
  token: string;
  /** Key prefix (default "at:"). */
  prefix?: string;
  retentionDays?: number;
  fetch?: typeof fetch;
}

type Cmd = (string | number)[];

export class RedisRestStorage implements TrapStorage {
  private readonly url: string;
  private readonly p: string;
  private readonly ttl: number;
  private readonly f: typeof fetch;

  constructor(private readonly opts: RedisRestOptions) {
    this.url = opts.url.replace(/\/+$/, '');
    this.p = opts.prefix ?? 'at:';
    this.ttl = Math.max(60, Math.round((opts.retentionDays ?? 30) * 86_400));
    this.f = opts.fetch ?? fetch;
  }

  private async pipeline(cmds: Cmd[]): Promise<unknown[]> {
    const res = await this.f(`${this.url}/pipeline`, {
      method: 'POST',
      headers: { authorization: `Bearer ${this.opts.token}`, 'content-type': 'application/json' },
      body: JSON.stringify(cmds),
    });
    if (!res.ok) throw new Error(`redis REST ${res.status}: ${(await res.text()).slice(0, 200)}`);
    const out = (await res.json()) as { result?: unknown; error?: string }[];
    return out.map((r) => {
      if (r.error) throw new Error(`redis: ${r.error}`);
      return r.result;
    });
  }

  private async one(cmd: Cmd): Promise<unknown> {
    return (await this.pipeline([cmd]))[0];
  }

  async getSession(id: string) {
    const v = (await this.one(['GET', `${this.p}s:${id}`])) as string | null;
    return v ? (JSON.parse(v) as SessionRecord) : undefined;
  }

  async putSession(s: SessionRecord) {
    const cmds: Cmd[] = [
      ['SET', `${this.p}s:${s.id}`, JSON.stringify(s), 'EX', this.ttl],
      ['SET', `${this.p}t:${s.tag}`, s.id, 'EX', this.ttl],
      ['ZADD', `${this.p}idx`, s.lastSeenAt, s.id],
    ];
    // Occasionally trim the index of sessions past retention.
    if (Math.random() < 0.02)
      cmds.push(['ZREMRANGEBYSCORE', `${this.p}idx`, '-inf', s.lastSeenAt - this.ttl * 1000]);
    await this.pipeline(cmds);
  }

  async installId(): Promise<string> {
    const key = `${this.p}install`;
    // NX: the first instance wins, every other one reads its id. No expiry.
    const [, id] = await this.pipeline([
      ['SET', key, newEpoch(), 'NX'],
      ['GET', key],
    ]);
    return String(id ?? '');
  }

  async findSessionByTag(tag: string) {
    return ((await this.one(['GET', `${this.p}t:${tag}`])) as string | null) ?? undefined;
  }

  async listSessions(
    opts: { limit?: number; offset?: number; minScore?: number } = {},
  ): Promise<SessionSummary[]> {
    const { limit = 100, offset = 0, minScore = 0 } = opts;
    const window = minScore > 0 ? 1000 : Math.min(offset + limit, 1000);
    const ids = (await this.one(['ZRANGE', `${this.p}idx`, 0, window - 1, 'REV'])) as string[];
    if (!ids.length) return [];
    const raw = (await this.one(['MGET', ...ids.map((id) => `${this.p}s:${id}`)])) as (
      string | null
    )[];
    return raw
      .filter((v): v is string => !!v)
      .map((v) => summarize(JSON.parse(v) as SessionRecord))
      .filter((s) => s.score >= minScore)
      .slice(offset, offset + limit);
  }

  async putCanary(c: CanaryRecord) {
    await this.pipeline([
      ['SET', `${this.p}c:${c.core}`, JSON.stringify(c), 'EX', this.ttl],
      ['ZADD', `${this.p}cs:${c.sessionId}`, c.issuedAt, c.core],
      ['EXPIRE', `${this.p}cs:${c.sessionId}`, this.ttl],
    ]);
  }

  async getCanary(core: string) {
    const v = (await this.one(['GET', `${this.p}c:${core}`])) as string | null;
    return v ? (JSON.parse(v) as CanaryRecord) : undefined;
  }

  async listCanaries(sessionId: string) {
    const cores = (await this.one(['ZRANGE', `${this.p}cs:${sessionId}`, 0, -1])) as string[];
    if (!cores.length) return [];
    const raw = (await this.one(['MGET', ...cores.map((c) => `${this.p}c:${c}`)])) as (
      string | null
    )[];
    return raw.filter((v): v is string => !!v).map((v) => JSON.parse(v) as CanaryRecord);
  }
}
