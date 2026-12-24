import type { Miniflare } from 'miniflare';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { startWorker } from './helpers.js';

type Session = {
  ip: string;
  requestCount: number;
  captures: { fields: Record<string, string> }[];
  tls?: { version?: string };
};

describe.each([['D1'], ['KV']])('Cloudflare Worker in workerd (%s storage)', (storage) => {
  let mf: Miniflare;
  beforeAll(async () => {
    mf = await startWorker(storage === 'KV' ? { STORAGE: 'kv' } : {});
  });
  afterAll(() => mf.dispose());

  const get = (path: string, init: Parameters<Miniflare['dispatchFetch']>[1] = {}) =>
    mf.dispatchFetch(`https://site.test${path}`, init);
  const sessions = async () => (await (await get('/__test/sessions')).json()) as Session[];

  it('serves trap paths and passes everything else to the origin', async () => {
    const env = await get('/.env', { headers: { 'cf-connecting-ip': '198.51.100.10' } });
    expect(env.status).toBe(200);
    expect(env.headers.get('x-robots-tag')).toBe('noindex, nofollow');
    expect(await env.text()).toContain('AWS_ACCESS_KEY_ID=AKIA');
    expect(await (await get('/products/1')).text()).toBe('origin GET /products/1 ');
  });

  it('keeps request bodies intact for both the trap and the origin', async () => {
    const form = {
      'content-type': 'application/x-www-form-urlencoded',
      'cf-connecting-ip': '198.51.100.11',
    };
    expect(
      await (
        await get('/login', { method: 'POST', headers: form, body: 'username=root&password=toor' })
      ).text(),
    ).toContain('Verification required');
    expect(await (await get('/api/orders', { method: 'POST', body: 'order=1' })).text()).toBe(
      'origin POST /api/orders order=1',
    );
    const s = (await sessions()).find((x) => x.ip === '198.51.100.11')!;
    expect(s.captures[0]!.fields).toMatchObject({ username: 'root', password: 'toor' });
  });

  it('persists sessions in storage and attributes canaries', async () => {
    const res = await get('/.env', { headers: { 'cf-connecting-ip': '198.51.100.12' } });
    const key = /INTERNAL_API_KEY=(\S+)/.exec(await res.text())![1]!;
    const lookup = (await (
      await get(`/__test/lookup?token=${encodeURIComponent(key)}`)
    ).json()) as { kind: string; session: { ip: string } }[];
    expect(lookup[0]!.kind).toBe('api_key');
    expect(lookup[0]!.session.ip).toBe('198.51.100.12');
  });

  it('follows a session through the cookie across requests', async () => {
    const h = { 'cf-connecting-ip': '198.51.100.13' };
    const first = await get('/login', { headers: h });
    const cookie = first.headers.get('set-cookie')!.split(';')[0]!;
    await first.text();
    await (await get('/.git/config', { headers: { ...h, cookie } })).text();
    const s = (await sessions()).find((x) => x.ip === '198.51.100.13')!;
    expect(s.requestCount).toBe(2);
  });

  it('serves zlib-deflated fake git objects (CompressionStream in workerd)', async () => {
    const res = await get(`/.git/objects/ab/${'c'.repeat(38)}`);
    const buf = new Uint8Array(await res.arrayBuffer());
    expect(buf[0]).toBe(0x78);
  });
});

describe('Worker env configuration', () => {
  let mf: Miniflare;
  beforeAll(async () => {
    mf = await startWorker({
      AGENT_TRAP_PERSONA: 'wordpress',
      AGENT_TRAP_DELAY_MIN_MS: '300',
      AGENT_TRAP_DELAY_MAX_MS: '300',
    });
  });
  afterAll(() => mf.dispose());

  it('applies AGENT_TRAP_* env vars (persona) and really sleeps for the drip delay', async () => {
    const t0 = Date.now();
    const res = await mf.dispatchFetch('https://site.test/wp-login.php');
    const body = await res.text();
    expect(Date.now() - t0).toBeGreaterThanOrEqual(290);
    expect(body).toContain('WordPress');
    expect(res.headers.get('x-powered-by')).toMatch(/^PHP/);
  });
});

describe('Worker alerts and maintenance (in workerd)', () => {
  it('delivers env-configured webhook alerts via ctx.waitUntil', async () => {
    const http = await import('node:http');
    const got: string[] = [];
    const hook = http.createServer((req, res) => {
      let b = '';
      req.on('data', (c) => (b += c));
      req.on('end', () => {
        got.push(b);
        res.end('ok');
      });
    });
    await new Promise<void>((ok) => hook.listen(0, '127.0.0.1', ok));
    const port = (hook.address() as { port: number }).port;
    const mf = await startWorker({
      ENV_SINKS: '1',
      AGENT_TRAP_WEBHOOK_URL: `http://127.0.0.1:${port}/in`,
    });
    try {
      const res = await mf.dispatchFetch('https://site.test/.env', {
        headers: { 'cf-connecting-ip': '198.51.100.77' },
      });
      expect(res.status).toBe(200);
      await res.text();
      for (let i = 0; i < 100 && !got.length; i++) await new Promise((r) => setTimeout(r, 20));
      expect(JSON.parse(got[0]!)).toMatchObject({
        type: 'alert',
        alert: { rule: 'first-touch' },
        ip: '198.51.100.77',
      });
    } finally {
      await mf.dispose();
      hook.close();
    }
  });

  it('scheduled() prunes D1 data past retention', async () => {
    const mf = await startWorker({ RETENTION_DAYS: '0' });
    try {
      await (
        await mf.dispatchFetch('https://site.test/.env', {
          headers: { 'cf-connecting-ip': '198.51.100.78' },
        })
      ).text();
      expect(
        (await (await mf.dispatchFetch('https://site.test/__test/sessions')).json()) as unknown[],
      ).toHaveLength(1);
      await new Promise((r) => setTimeout(r, 5));
      const worker = await mf.getWorker();
      await worker.scheduled({ cron: '0 3 * * *' });
      expect(
        (await (await mf.dispatchFetch('https://site.test/__test/sessions')).json()) as unknown[],
      ).toHaveLength(0);
    } finally {
      await mf.dispose();
    }
  });
});

describe('Worker dashboard (in workerd)', () => {
  it('is off by default and served under the secret-derived path once AGENT_TRAP_ADMIN_TOKEN is set', async () => {
    const { hmacHex } = await import('@agent-trap/core');
    const path = `/_agent-trap-${hmacHex('worker-test-secret-0123', 'derived|dashboard').slice(0, 12)}`;
    const off = await startWorker();
    try {
      expect(await (await off.dispatchFetch(`https://site.test${path}/`)).text()).toContain(
        'origin',
      ); // falls through
    } finally {
      await off.dispose();
    }
    const token = 'worker-dashboard-token-01';
    const on = await startWorker({ AGENT_TRAP_ADMIN_TOKEN: token });
    try {
      expect((await on.dispatchFetch(`https://site.test${path}/`)).status).toBe(401);
      const page = await on.dispatchFetch(`https://site.test${path}/`, {
        headers: { authorization: `Basic ${btoa(`x:${token}`)}` },
      });
      expect(await page.text()).toContain('dashboard.js');
      const logo = await on.dispatchFetch(`https://site.test${path}/logo.png`, {
        headers: { authorization: `Basic ${btoa(`x:${token}`)}` },
      });
      expect(logo.headers.get('content-type')).toBe('image/png');
      expect([...new Uint8Array(await logo.arrayBuffer()).slice(0, 4)]).toEqual([
        0x89, 0x50, 0x4e, 0x47,
      ]);
      // Behind the password like the rest: the logo must never give the trap away.
      expect((await on.dispatchFetch(`https://site.test${path}/logo.png`)).status).toBe(401);
    } finally {
      await on.dispose();
    }
  });

  it('serves the read-only hub API with AGENT_TRAP_HUB_TOKEN (change feed, real uptime)', async () => {
    const { hmacHex } = await import('@agent-trap/core');
    const path = `/_agent-trap-${hmacHex('worker-test-secret-0123', 'derived|dashboard').slice(0, 12)}`;
    const hub = 'worker-hub-read-token-01';
    const mf = await startWorker({
      AGENT_TRAP_ADMIN_TOKEN: 'worker-dashboard-token-01',
      AGENT_TRAP_HUB_TOKEN: hub,
      AGENT_TRAP_PUBLIC_HOSTS: 'site.test, bad host',
    });
    const as = (t: string) => ({ headers: { authorization: `Bearer ${t}` } });
    try {
      await mf.dispatchFetch('https://site.test/.env', {
        headers: { 'user-agent': 'python-requests/2.31' },
      });
      const health = (await (
        await mf.dispatchFetch(`https://site.test${path}/api/health`, as(hub))
      ).json()) as { changeFeed: boolean; uptimeSec: number; publicHosts: string[] };
      expect(health.publicHosts).toEqual(['site.test']);
      expect(health.changeFeed).toBe(true);
      expect(health.uptimeSec).toBeLessThan(3600); // not "since 1970" (the Workers clock is 0 at load)
      const page = (await (
        await mf.dispatchFetch(`https://site.test${path}/api/changes?after=0`, as(hub))
      ).json()) as { changes: { id: string; ip: string; rev: number }[]; cursor: number };
      expect(page.changes).toHaveLength(1);
      expect(page.cursor).toBe(page.changes[0]!.rev);
      const detail = (await (
        await mf.dispatchFetch(
          `https://site.test${path}/api/sessions/${page.changes[0]!.id}`,
          as(hub),
        )
      ).json()) as { session: { requests: { host: string }[] } };
      expect(detail.session.requests[0]!.host).toBe('site.test');
      // Read-only: no dashboard page for the hub token, and the wrong token gets nothing.
      expect((await mf.dispatchFetch(`https://site.test${path}/`, as(hub))).status).toBe(401);
      expect(
        (await mf.dispatchFetch(`https://site.test${path}/api/health`, as('wrong-token-000000000')))
          .status,
      ).toBe(401);
    } finally {
      await mf.dispose();
    }
  });
});
