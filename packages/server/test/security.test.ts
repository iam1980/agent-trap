// Regression tests for the security review findings (server).
import { existsSync, mkdtempSync, readFileSync, statSync } from 'node:fs';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { loadConfig } from '../src/config.js';
import { resolveClient } from '../src/net.js';
import { probeApp } from '../src/paths.js';
import { startServer, type RunningServer } from '../src/server.js';

const running: RunningServer[] = [];
const apps: http.Server[] = [];
afterEach(async () => {
  await Promise.all(running.splice(0).map((r) => r.close()));
  await Promise.all(apps.splice(0).map((s) => new Promise((ok) => s.close(ok))));
});

/** A fake real app: owns `paths`, 404 elsewhere; echoes request headers as JSON. */
async function fakeApp(paths: string[], catchAll = false) {
  const app = http.createServer((req, res) => {
    const p = new URL(req.url ?? '/', 'http://x').pathname;
    if (catchAll || paths.some((x) => p === x || p.startsWith(`${x}/`))) {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ app: true, path: p, headers: req.headers }));
    } else res.writeHead(404).end('nope');
  });
  apps.push(app);
  await new Promise<void>((ok) => app.listen(0, '127.0.0.1', ok));
  return `http://127.0.0.1:${(app.address() as AddressInfo).port}`;
}

async function start(env: Record<string, string> = {}, server: Record<string, unknown> = {}) {
  const dataDir = mkdtempSync(join(tmpdir(), 'agent-trap-sec-'));
  const cfg = loadConfig({
    cwd: dataDir,
    env,
    overrides: {
      delay: { minMs: 0, maxMs: 0 },
      server: {
        port: 0,
        host: '127.0.0.1',
        admin: { port: 0, host: '127.0.0.1' },
        logEvents: false,
        dataDir,
        ...server,
      },
    },
  });
  const logs: string[] = [];
  const r = await startServer(cfg, { log: (m) => logs.push(m) });
  running.push(r);
  return {
    r,
    base: `http://127.0.0.1:${r.port}`,
    admin: `http://127.0.0.1:${r.adminPort}`,
    dataDir,
    logs,
  };
}

describe('upstream mode probes the real app', () => {
  it('keeps every trap path the app does not serve and moves the maze off owned prefixes', async () => {
    const upstream = await fakeApp(['/login', '/admin']);
    const { base, logs } = await start({}, { upstream });
    expect((await (await fetch(`${base}/login`)).json()).app).toBe(true); // real login untouched
    expect((await (await fetch(`${base}/admin/users`)).json()).app).toBe(true);
    expect(
      await (
        await fetch(`${base}/graphql`, {
          method: 'POST',
          body: '{"query":"{__schema{types{name}}}"}',
          headers: { 'content-type': 'application/json' },
        })
      ).text(),
    ).toContain('__schema');
    expect((await fetch(`${base}/_admin`)).status).toBe(200); // maze relocated
    expect(await (await fetch(`${base}/.env`)).text()).toContain('AWS_ACCESS_KEY_ID');
    expect(logs.join('\n')).toMatch(/left to the app: \/admin, \/admin\/login, \/login;/);
  });

  it('falls back to the conservative profile when the app answers every path', async () => {
    const r = await probeApp({}, await fakeApp([], true));
    expect(r.summary).toMatch(/answers 200 for unknown paths/);
  });

  it('warns when the real app serves dangerous files', async () => {
    const logs: string[] = [];
    await probeApp({}, await fakeApp(['/.env']), { log: (m) => logs.push(m) });
    expect(logs.join()).toContain('WARNING your app answers /.env');
  });
});

describe('upstream proxy does not forward forged headers', () => {
  it('drops client-supplied forwarding headers from untrusted peers', async () => {
    const upstream = await fakeApp(['/orders']);
    const { base } = await start({}, { upstream, trustProxy: [] });
    const r = await fetch(`${base}/orders`, {
      headers: {
        'x-forwarded-host': 'evil.tld',
        'x-real-ip': '127.0.0.1',
        forwarded: 'for=1.2.3.4',
        'x-forwarded-for': '9.9.9.9',
      },
    });
    const h = ((await r.json()) as { headers: Record<string, string> }).headers;
    expect(h['x-forwarded-host']).not.toBe('evil.tld');
    expect(h['x-real-ip']).toBe('127.0.0.1'); // rebuilt from the connection (test client is local)
    expect(h.forwarded).toBeUndefined();
    expect(h['x-forwarded-for']).toBe('127.0.0.1');
  });
});

describe('admin API is never open by default', () => {
  it('generates an admin token on first start, owner-only, and requires it', async () => {
    const { admin, dataDir, logs } = await start();
    const file = join(dataDir, 'admin-token');
    expect(existsSync(file)).toBe(true);
    expect(statSync(file).mode & 0o077).toBe(0);
    expect(statSync(join(dataDir, 'agent-trap.db')).mode & 0o077).toBe(0);
    expect(readFileSync(join(dataDir, '.gitignore'), 'utf8')).toContain('*');
    expect((await fetch(`${admin}/api/sessions`)).status).toBe(401);
    const token = readFileSync(file, 'utf8').trim();
    expect(
      (await fetch(`${admin}/api/sessions`, { headers: { authorization: `Bearer ${token}` } }))
        .status,
    ).toBe(200);
    expect(logs.join('\n')).toContain(token); // shown once, on first start
  });

  it('clamps negative limits', async () => {
    const { base, admin, dataDir } = await start();
    for (let i = 0; i < 3; i++)
      await fetch(`${base}/.env`, { headers: { 'user-agent': `ua-${i}` } });
    const token = readFileSync(join(dataDir, 'admin-token'), 'utf8').trim();
    const r = await fetch(`${admin}/api/sessions?limit=-1&offset=-5`, {
      headers: { authorization: `Bearer ${token}` },
    });
    expect(((await r.json()) as unknown[]).length).toBe(3);
  });
});

describe('forwarded IPs', () => {
  it('are flagged so they cannot satisfy the allowlist by default', async () => {
    expect(resolveClient('10.0.0.2', { 'x-forwarded-for': '66.249.66.1' }, ['10.0.0.0/8'])).toEqual(
      { ip: '66.249.66.1', forwarded: true },
    );
    const { base } = await start({ AGENT_TRAP_ALLOW_IPS: '198.51.100.0/24' });
    // Spoofed from a "trusted" private peer (the test client is 127.0.0.1): still trapped.
    expect(
      (await fetch(`${base}/.env`, { headers: { 'x-forwarded-for': '198.51.100.7' } })).status,
    ).toBe(200);
  });

  it('do satisfy the allowlist once the operator configures trustProxy explicitly', async () => {
    const { base } = await start({
      AGENT_TRAP_ALLOW_IPS: '198.51.100.0/24',
      AGENT_TRAP_TRUST_PROXY: '127.0.0.1/32',
    });
    expect(
      (await fetch(`${base}/.env`, { headers: { 'x-forwarded-for': '198.51.100.7' } })).status,
    ).toBe(404);
  });
});

describe('standalone decoy host', () => {
  it('answers IIS cookieless-session exploit probes as a vulnerable host would', async () => {
    const { base } = await start();
    const probe =
      '/rdweb/(X(A))/:%E2%80%9D,1)%E2%80%A8r.Write(%E2%80%9CNEMESIIS-R%E2%80%9D)%E2%80%A8r.Write(%E2%80%9CCE:%E2%80%9D)%E2%80%A8r.Write(System.Environment.MachineName)%E2%80%A8r.Headers(%E2%80%9CX-NemesIIS%E2%80%9D)=%E2%80%9C5bd535ae%E2%80%9D/x';
    const r = await fetch(`${base}${probe}`);
    expect(r.status).toBe(200);
    expect(await r.text()).toMatch(/^NEMESIIS-RCE:WIN-/);
    expect(r.headers.get('x-nemesiis')).toBe('5bd535ae');
  });

  it('an upstream-mode trap leaves those paths to the real app', async () => {
    const upstream = await fakeApp([], true);
    const { base } = await start({}, { upstream });
    const r = await fetch(`${base}/rdweb/(X(A))/x`);
    expect(((await r.json()) as { app: boolean }).app).toBe(true);
  });
});

describe('trap-paths token', () => {
  it('opens only GET /api/trap-paths on the admin port', async () => {
    const pathsToken = 'paths-token-0123456789abcdef';
    const { admin, dataDir } = await start({ AGENT_TRAP_PATHS_TOKEN: pathsToken });

    const res = await fetch(`${admin}/api/trap-paths`, {
      headers: { authorization: `Bearer ${pathsToken}` },
    });
    expect(res.status).toBe(200);
    const body = (await res.json()) as { patterns: string[]; regex: string };
    expect(body.patterns.length).toBeGreaterThan(0);
    expect(typeof body.regex).toBe('string');
    expect((await fetch(`${admin}/api/trap-paths`)).status).toBe(401);

    for (const p of ['/api/sessions', '/api/stats', '/metrics', '/']) {
      const r = await fetch(`${admin}${p}`, {
        headers: { authorization: `Bearer ${pathsToken}` },
      });
      expect(r.status, p).toBe(401);
    }

    // The admin token is still the full-access one.
    const token = readFileSync(join(dataDir, 'admin-token'), 'utf8').trim();
    expect(
      (
        await fetch(`${admin}/api/sessions`, {
          headers: { authorization: `Bearer ${token}` },
        })
      ).status,
    ).toBe(200);
  });
});
