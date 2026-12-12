import { describe, expect, it } from 'vitest';
import { agentTrapProxy, withAgentTrap } from '../src/index.js';

const cfg = { secret: 'next-test-secret-0123', delay: { minMs: 0, maxMs: 0 } };
const req = (path: string, init: RequestInit & { ip?: string } = {}) =>
  new Request(`https://app.test${path}`, {
    ...init,
    headers: { 'x-forwarded-for': init.ip ?? '198.51.100.7', ...(init.headers ?? {}) },
  });

describe('agentTrapProxy', () => {
  it('answers trap paths and returns undefined for everything else', async () => {
    const proxy = agentTrapProxy(cfg, { dataDir: false, log: false, sinks: [] });
    const env = await proxy(req('/.env'));
    expect(env?.status).toBe(200);
    expect(await env!.text()).toContain('AWS_ACCESS_KEY_ID=AKIA');
    expect(await proxy(req('/'))).toBeUndefined();
    expect(await proxy(req('/blog/hello'))).toBeUndefined();
  });

  it('safe defaults leave common app routes alone and move the maze under /_', async () => {
    const proxy = agentTrapProxy(cfg, { dataDir: false, log: false, sinks: [] });
    for (const p of [
      '/login',
      '/admin',
      '/admin/users',
      '/console',
      '/graphql',
      '/config.json',
      '/internal/reports',
    ])
      expect(await proxy(req(p)), p).toBeUndefined();
    const login = await (await proxy(req('/wp-login.php')))!.text();
    expect(login).toContain('action="/_auth/login"');
    const submit = await proxy(
      req('/_auth/login', {
        method: 'POST',
        body: 'username=a&password=b',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
      }),
    );
    expect(await submit!.text()).toContain('href="/_auth/mfa?ticket=');
  });

  it('full path set when safeDefaults is off', async () => {
    const proxy = agentTrapProxy(cfg, {
      dataDir: false,
      log: false,
      sinks: [],
      safeDefaults: false,
    });
    expect((await proxy(req('/admin')))?.status).toBe(200);
  });

  it('uses X-Forwarded-For as the client IP', async () => {
    const proxy = agentTrapProxy(cfg, { dataDir: false, log: false, sinks: [] });
    await proxy(req('/.env', { ip: '203.0.113.99, 10.0.0.1' }));
    expect((await proxy.trap.storage.listSessions())[0]!.ip).toBe('203.0.113.99');
  });

  it('leaves the original request body readable for the app', async () => {
    const proxy = agentTrapProxy(cfg, { dataDir: false, log: false, sinks: [] });
    const r = req('/wp-login.php', {
      method: 'POST',
      body: 'log=a&pwd=b',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
    });
    await proxy(r);
    expect(await r.text()).toBe('log=a&pwd=b');
  });

  it('composes with existing middleware and fails open', async () => {
    const composed = withAgentTrap(() => new Response('app middleware'), cfg, {
      dataDir: false,
      log: false,
      sinks: [],
    });
    expect(await ((await composed(req('/.git/config'))) as Response).text()).toContain('[core]');
    expect(await ((await composed(req('/pricing'))) as Response).text()).toBe('app middleware');

    const broken = agentTrapProxy(cfg, {
      dataDir: false,
      log: false,
      sinks: [],
      onError: () => undefined,
      storage: {
        getSession: () => Promise.reject(new Error('down')),
        putSession: async () => undefined,
        findSessionByTag: async () => undefined,
        listSessions: async () => [],
        putCanary: async () => undefined,
        getCanary: async () => undefined,
        listCanaries: async () => [],
      },
    });
    expect(
      await broken(req('/.env', { headers: { cookie: '_sess_v2=sabcdefabcdef' } })),
    ).toBeUndefined();
  });
});

describe('dashboard', () => {
  it('is served by the proxy itself under an unguessable path when a token is set', async () => {
    const token = 'next-dashboard-token-0123';
    const proxy = agentTrapProxy(cfg, {
      dataDir: false,
      log: false,
      sinks: [],
      dashboard: { token },
    });
    const path = proxy.dashboardPath!;
    expect(path).toMatch(/^\/_agent-trap-[0-9a-f]{12}$/);
    expect((await proxy(req(`${path}/`)))?.status).toBe(401);
    const ok = await proxy(
      req(`${path}/api/stats`, { headers: { authorization: `Bearer ${token}` } }),
    );
    expect(ok?.status).toBe(200);
  });

  it('stays off without a token (nothing to reveal on the public site)', async () => {
    const proxy = agentTrapProxy(cfg, { dataDir: false, log: false, sinks: [] });
    expect(proxy.dashboardPath).toBeUndefined();
  });
});
