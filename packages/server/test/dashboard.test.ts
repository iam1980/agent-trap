import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { mkdtempSync } from 'node:fs';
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
  return { base: `http://127.0.0.1:${r.port}`, admin: `http://127.0.0.1:${r.adminPort}` };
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
