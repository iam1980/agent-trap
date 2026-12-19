import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { authorized } from '../src/admin.js';
import { loadConfig } from '../src/config.js';
import { startServer, type RunningServer } from '../src/server.js';

const running: RunningServer[] = [];
afterEach(async () => {
  await Promise.all(running.splice(0).map((r) => r.close()));
});

async function start(env: Record<string, string> = {}, server: Record<string, unknown> = {}) {
  const dataDir = mkdtempSync(join(tmpdir(), 'agent-trap-dash-'));
  const cfg = loadConfig({
    cwd: dataDir,
    env,
    overrides: {
      delay: { minMs: 0, maxMs: 0 },
      server: {
        port: 0,
        host: '127.0.0.1',
        admin: { port: 0, host: '127.0.0.1', token: 'dashboard-token-0123456789' },
        logEvents: false,
        dataDir,
        storage: { type: 'memory' },
        ...server,
      },
    },
  });
  const r = await startServer(cfg, { log: () => undefined });
  running.push(r);
  return { base: `http://127.0.0.1:${r.port}`, admin: `http://127.0.0.1:${r.adminPort}`, dataDir };
}

const basic = (pw: string) => ({
  authorization: `Basic ${Buffer.from(`anyone:${pw}`).toString('base64')}`,
});

describe('dashboard', () => {
  it('asks browsers for credentials and accepts the token as a Basic password', async () => {
    const { admin } = await start();
    const anon = await fetch(`${admin}/`);
    expect(anon.status).toBe(401);
    expect(anon.headers.get('www-authenticate')).toMatch(/^Basic/);
    expect((await fetch(`${admin}/`, { headers: basic('wrong') })).status).toBe(401);
    const page = await fetch(`${admin}/`, { headers: basic('dashboard-token-0123456789') });
    expect(page.status).toBe(200);
    expect(await page.text()).toContain('<script src="dashboard.js"></script>');
  });

  it('serves assets with a strict CSP and no inline script', async () => {
    const { admin } = await start();
    const h = basic('dashboard-token-0123456789');
    const page = await fetch(`${admin}/`, { headers: h });
    const csp = page.headers.get('content-security-policy')!;
    expect(csp).toContain("script-src 'self'");
    expect(csp).toContain("frame-ancestors 'none'");
    expect(csp).not.toContain('unsafe');
    expect(await page.text()).not.toMatch(/<script>(?!<\/)/);
    const js = await fetch(`${admin}/dashboard.js`, { headers: h });
    expect(js.headers.get('content-type')).toMatch(/javascript/);
    expect(await js.text()).not.toMatch(/innerHTML|outerHTML|insertAdjacentHTML|document\.write/);
  });

  it('stats summarise stored sessions', async () => {
    const { base, admin } = await start();
    await fetch(`${base}/.env`);
    const stats = (await (
      await fetch(`${admin}/api/stats`, {
        headers: { authorization: 'Bearer dashboard-token-0123456789' },
      })
    ).json()) as { sessions: number; last24h: number };
    expect(stats).toMatchObject({ sessions: 1, last24h: 1 });
  });

  it('can be disabled', async () => {
    const { admin } = await start({ AGENT_TRAP_DASHBOARD: 'false' });
    expect(
      (await fetch(`${admin}/`, { headers: basic('dashboard-token-0123456789') })).status,
    ).toBe(404);
  });

  it('authorized() accepts Bearer or Basic, rejects everything else', () => {
    expect(authorized('Bearer t0k', 't0k')).toBe(true);
    expect(authorized(`Basic ${Buffer.from('u:t0k').toString('base64')}`, 't0k')).toBe(true);
    expect(authorized(`Basic ${Buffer.from('t0k').toString('base64')}`, 't0k')).toBe(false);
    expect(authorized('Token t0k', 't0k')).toBe(false);
    expect(authorized(undefined, undefined)).toBe(false); // no token: closed by default
    expect(authorized(undefined, undefined, true)).toBe(true); // only when explicitly anonymous
  });
});

describe('fleet hub API', () => {
  type Page = {
    epoch: string;
    cursor: number;
    more: boolean;
    changes: { id: string; rev: number; requestCount: number }[];
  };

  async function hubSetup() {
    const s = await start({}, { storage: { type: 'sqlite' } });
    const hub = {
      authorization: `Bearer ${readFileSync(join(s.dataDir, 'hub-token'), 'utf8').trim()}`,
    };
    const get = (path: string) => fetch(`${s.admin}${path}`, { headers: hub });
    return { ...s, hub, get };
  }

  it('the read-only hub token reads the JSON API and nothing else', async () => {
    const { admin, hub, get } = await hubSetup();
    expect((await get('/api/health')).status).toBe(200);
    expect((await get('/api/stats')).status).toBe(200);
    expect((await get('/api/changes')).status).toBe(200);
    expect((await get('/')).status).toBe(401);
    expect((await get('/metrics')).status).toBe(401);
    expect((await get('/canary/check?token=x')).status).toBe(401);
    expect((await fetch(`${admin}/api/stats`, { method: 'POST', headers: hub })).status).toBe(401);
  });

  it('health reports version, storage and free disk', async () => {
    const { get } = await hubSetup();
    const h = (await (await get('/api/health')).json()) as Record<string, unknown>;
    expect(h).toMatchObject({ storage: 'sqlite', changeFeed: true, retentionDays: 30 });
    expect(h.version).toMatch(/^\d+\.\d+\.\d+/);
    const disk = h.disk as { totalBytes: number; freeBytes: number; freePct: number };
    expect(disk.totalBytes).toBeGreaterThan(disk.freeBytes);
    expect(disk.freePct).toBeGreaterThanOrEqual(0);
    expect(disk.freePct).toBeLessThanOrEqual(100);
  });

  it('change feed pages by cursor and long-polls until something happens', async () => {
    const { base, get } = await hubSetup();
    await fetch(`${base}/.env`);
    const first = (await (await get('/api/changes?after=0')).json()) as Page;
    expect(first.changes).toHaveLength(1);
    const id = first.changes[0]!.id;

    const t0 = Date.now();
    const waiting = get(`/api/changes?after=${first.cursor}&wait=10`);
    await new Promise((ok) => setTimeout(ok, 300));
    await fetch(`${base}/.git/config`); // same visitor: same session, new revision
    const next = (await (await waiting).json()) as Page;
    expect(Date.now() - t0).toBeLessThan(5_000);
    expect(next.changes.map((c) => c.id)).toEqual([id]);
    expect(next.changes[0]!.rev).toBeGreaterThan(first.cursor);
    expect(next.epoch).toBe(first.epoch);

    // Only the requests the hub has not seen yet.
    const detail = (await (await get(`/api/sessions/${id}?requestsAfter=1`)).json()) as {
      requestsOffset: number;
      session: { requestCount: number; requests: { path: string }[] };
    };
    expect(detail.session.requestCount).toBe(2);
    expect(detail.requestsOffset).toBe(1);
    expect(detail.session.requests.map((r) => r.path)).toEqual(['/.git/config']);
  });
});

describe('request port behind a TLS proxy', () => {
  it('logs 443 when a trusted proxy says the client used https, 80 otherwise', async () => {
    const { base, admin } = await start({ AGENT_TRAP_TRUST_PROXY: '127.0.0.1/32' });
    // Caddy passes the client's Host through unchanged: a bare name, no port.
    const send = (headers: Record<string, string>) =>
      new Promise<void>((ok, bad) =>
        http
          .get(`${base}/.env`, { headers: { host: 'staging.example.net', ...headers } }, (res) => {
            res.resume();
            res.on('end', ok);
          })
          .on('error', bad),
      );
    await send({ 'x-forwarded-proto': 'https', 'x-forwarded-for': '198.51.100.9' });
    await send({ 'x-forwarded-for': '198.51.100.10' });
    const h = { authorization: 'Bearer dashboard-token-0123456789' };
    const list = (await (await fetch(`${admin}/api/sessions`, { headers: h })).json()) as {
      id: string;
      ip: string;
    }[];
    const portOf = async (ip: string) => {
      const id = list.find((s) => s.ip === ip)!.id;
      const d = (await (await fetch(`${admin}/api/sessions/${id}`, { headers: h })).json()) as {
        session: { requests: { port?: number }[] };
      };
      return d.session.requests[0]!.port;
    };
    expect(await portOf('198.51.100.9')).toBe(443);
    expect(await portOf('198.51.100.10')).toBe(80);
  });
});

describe('sinks wired from env', () => {
  it('delivers a signed webhook alert with a dashboard link when the trap is hit', async () => {
    const got: { headers: http.IncomingHttpHeaders; body: string }[] = [];
    const hook = http.createServer((req, res) => {
      let body = '';
      req.on('data', (c) => (body += c));
      req.on('end', () => {
        got.push({ headers: req.headers, body });
        res.end('ok');
      });
    });
    await new Promise<void>((ok) => hook.listen(0, '127.0.0.1', ok));
    const url = `http://127.0.0.1:${(hook.address() as AddressInfo).port}/in`;
    const { base } = await start({
      AGENT_TRAP_WEBHOOK_URL: url,
      AGENT_TRAP_WEBHOOK_SECRET: 'whsec',
    });
    await fetch(`${base}/.env`);
    for (let i = 0; i < 50 && !got.length; i++) await new Promise((r) => setTimeout(r, 20));
    hook.close();
    const ev = JSON.parse(got[0]!.body) as { type: string; alert: { rule: string } };
    expect(ev.type).toBe('alert');
    expect(ev.alert.rule).toBe('first-touch');
    expect(got[0]!.headers['x-agent-trap-signature']).toMatch(/^v1=[0-9a-f]{64}$/);
  });

  it('rejects invalid sink config at startup', () => {
    expect(() => loadConfig({ cwd: tmpdir(), env: { AGENT_TRAP_SYSLOG_URL: 'nope' } })).toThrow();
  });
});
