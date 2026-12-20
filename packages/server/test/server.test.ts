import { mkdtempSync } from 'node:fs';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { loadConfig } from '../src/config.js';
import { startServer, type RunningServer } from '../src/server.js';

const running: RunningServer[] = [];
const servers: http.Server[] = [];
afterEach(async () => {
  await Promise.all(running.splice(0).map((r) => r.close()));
  await Promise.all(servers.splice(0).map((s) => new Promise((ok) => s.close(ok))));
});

async function start(
  overrides: Record<string, unknown> = {},
  dataDir = mkdtempSync(join(tmpdir(), 'agent-trap-srv-')),
) {
  const server = {
    port: 0,
    admin: { port: 0, host: '127.0.0.1' },
    host: '127.0.0.1',
    logEvents: false,
    dataDir,
    ...((overrides.server as object) ?? {}),
  };
  const cfg = loadConfig({
    cwd: dataDir,
    env: {},
    overrides: { delay: { minMs: 0, maxMs: 0 }, ...overrides, server },
  });
  const r = await startServer(cfg, { log: () => undefined });
  running.push(r);
  return {
    r,
    base: `http://127.0.0.1:${r.port}`,
    admin: `http://127.0.0.1:${r.adminPort}`,
    dataDir,
  };
}

describe('standalone server', () => {
  it('serves trap paths with protective headers and a session cookie, 404s unknown paths', async () => {
    const { base } = await start();
    const env = await fetch(`${base}/.env`, { headers: { 'user-agent': 'python-requests/2.32' } });
    expect(env.status).toBe(200);
    expect(env.headers.get('x-robots-tag')).toBe('noindex, nofollow');
    expect(env.headers.get('set-cookie')).toMatch(/^_sess_v2=/);
    expect(await env.text()).toContain('AWS_ACCESS_KEY_ID=AKIA');
    // A decoy host has a home page, but a made-up path is still a real 404 (scanners check).
    const home = await fetch(`${base}/`);
    expect(home.status).toBe(200);
    expect(await home.text()).toContain('Sign in');
    const nonsense = await fetch(`${base}/q8zt3k1-does-not-exist`);
    expect(nonsense.status).toBe(404);
  });

  it('reads POST bodies on trap paths', async () => {
    const { base, r } = await start();
    const res = await fetch(`${base}/login`, {
      method: 'POST',
      body: 'username=root&password=toor',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
    });
    expect(await res.text()).toContain('Verification required');
    const [s] = await r.storage.listSessions();
    const rec = await r.trap.getSession(s!.id);
    expect(rec?.captures[0]?.fields).toMatchObject({ username: 'root', password: 'toor' });
  });

  it('proxies non-trap requests to the upstream app (body + status + headers)', async () => {
    const app = http.createServer((req, res) => {
      let body = '';
      req.on('data', (c) => (body += c));
      req.on('end', () => {
        res.writeHead(201, { 'x-app': 'yes', 'content-type': 'application/json' });
        res.end(
          JSON.stringify({
            path: req.url,
            method: req.method,
            body,
            xff: req.headers['x-forwarded-for'],
          }),
        );
      });
    });
    servers.push(app);
    await new Promise<void>((ok) => app.listen(0, '127.0.0.1', ok));
    const upstream = `http://127.0.0.1:${(app.address() as AddressInfo).port}`;
    const { base } = await start({ server: { upstream } });

    const res = await fetch(`${base}/api/orders?x=1`, { method: 'POST', body: 'hello' });
    expect(res.status).toBe(201);
    expect(res.headers.get('x-app')).toBe('yes');
    expect(await res.json()).toMatchObject({
      path: '/api/orders?x=1',
      method: 'POST',
      body: 'hello',
      xff: '127.0.0.1',
    });
    // trap paths are still served by the trap
    expect((await fetch(`${base}/.git/config`)).headers.get('x-app')).toBeNull();
  });

  it('attributes requests to the forwarded client IP behind a trusted proxy', async () => {
    const { base, r } = await start();
    await fetch(`${base}/.env`, {
      headers: { 'x-forwarded-for': '198.51.100.23', 'x-forwarded-proto': 'https' },
    });
    expect((await r.storage.listSessions())[0]!.ip).toBe('198.51.100.23');
  });

  it('ignores X-Forwarded-For without X-Forwarded-Proto from a default-trusted peer, as forged', async () => {
    const { base, r } = await start();
    await fetch(`${base}/.env`, { headers: { 'x-forwarded-for': '1.1.1.173' } });
    const [summary] = await r.storage.listSessions();
    expect(summary!.ip).toBe('127.0.0.1');
    expect((await r.storage.getSession(summary!.id))!.signals.forgedForwarding).toBe(1);
  });

  it('survives Host-header injection probes (credentials in the URL)', async () => {
    const { base, r } = await start();
    const u = new URL(`${base}/.env`);
    const status = await new Promise<number>((resolve, reject) => {
      http
        .request(
          { host: u.hostname, port: u.port, path: '/.env', headers: { host: '\\@oast.me' } },
          (res) => {
            res.resume();
            resolve(res.statusCode ?? 0);
          },
        )
        .on('error', reject)
        .end();
    });
    expect(status).toBe(200);
    expect((await r.storage.listSessions()).length).toBe(1);
  });

  it('answers TRACE with 405 and records it as a scanner probe', async () => {
    const { base, r } = await start();
    const status = await new Promise<number>((resolve, reject) => {
      const u = new URL(`${base}/`);
      http
        .request({ host: u.hostname, port: u.port, path: '/', method: 'TRACE' }, (res) => {
          res.resume();
          resolve(res.statusCode ?? 0);
        })
        .on('error', reject)
        .end();
    });
    expect(status).toBe(405);
    const [summary] = await r.storage.listSessions();
    const s = (await r.storage.getSession(summary!.id))!;
    expect(s.requests[0]!.method).toBe('TRACE');
    expect(s.signals.payloadKinds).toContain('HTTP TRACE (cross-site tracing)');
  });

  it('groups a scanner rotating its User-Agent into one session', async () => {
    const { base, r } = await start();
    for (let i = 0; i < 12; i++)
      await fetch(`${base}/.env`, {
        headers: { 'user-agent': `Mozilla/5.0 (rot ${i}) Chrome/1${i}0` },
      });
    const sessions = await r.storage.listSessions();
    expect(sessions.length).toBe(4); // 3 before the rotation is recognised, then one
    const main = sessions.find((x) => x.requestCount === 9)!;
    const s = (await r.storage.getSession(main.id))!;
    expect(s.signals.uaRotation).toBe(12);
    expect(s.signals.linkedSessions.length).toBe(3);
    expect(s.score.categoryReasons?.scanner?.some((x) => /Rotated through 12/.test(x.detail))).toBe(
      true,
    );
    // The fragments from before the rotation was recognised are part of the scan.
    for (const id of s.signals.linkedSessions) {
      const frag = (await r.storage.getSession(id))!;
      expect(frag.signals.rotationOf).toBe(s.id);
      expect(frag.score.category).toBe('scanner');
    }
  });

  it('admin API: health, auth, metrics, sessions, canary check', async () => {
    const token = 'admintoken-0123456789';
    const { base, admin } = await start({
      server: { admin: { port: 0, host: '127.0.0.1', token } },
    });
    const auth = { authorization: `Bearer ${token}` };
    expect((await fetch(`${admin}/healthz`)).status).toBe(200);
    expect((await fetch(`${admin}/api/sessions`)).status).toBe(401);

    const env = await (await fetch(`${base}/.env`)).text();
    const key = /INTERNAL_API_KEY=(\S+)/.exec(env)![1]!;

    const metrics = await (await fetch(`${admin}/metrics`, { headers: auth })).text();
    expect(metrics).toContain('agent_trap_requests_total{node="dotenv"} 1');
    expect(metrics).toContain('agent_trap_sessions_total 1');
    expect(metrics).toMatch(/agent_trap_canaries_issued_total\{kind="api_key"\} 1/);

    const sessions = (await (await fetch(`${admin}/api/sessions`, { headers: auth })).json()) as {
      id: string;
    }[];
    expect(sessions).toHaveLength(1);
    const detail = (await (
      await fetch(`${admin}/api/sessions/${sessions[0]!.id}`, { headers: auth })
    ).json()) as { canaries: unknown[] };
    expect(detail.canaries.length).toBeGreaterThan(5);

    const byGet = (await (
      await fetch(`${admin}/canary/check?token=${encodeURIComponent(key)}`, { headers: auth })
    ).json()) as { found: number; results: { kind: string; session: { id: string } }[] };
    expect(byGet.found).toBe(1);
    expect(byGet.results[0]!.kind).toBe('api_key');
    expect(byGet.results[0]!.session.id).toBe(sessions[0]!.id);

    const byPost = (await (
      await fetch(`${admin}/canary/check`, {
        method: 'POST',
        headers: auth,
        body: `pasted log line ... key=${key} ...`,
      })
    ).json()) as { found: number };
    expect(byPost.found).toBe(1);
  });

  it('persists sessions and the generated secret across restarts (SQLite)', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'agent-trap-persist-'));
    const first = await start({}, dir);
    const env = await (await fetch(`${first.base}/.env`)).text();
    const key = /INTERNAL_API_KEY=(\S+)/.exec(env)![1]!;
    await first.r.close();
    running.splice(running.indexOf(first.r), 1);

    const second = await start({}, dir);
    const found = await second.r.trap.lookup(key);
    expect(found).toHaveLength(1);
    expect(found[0]!.session?.requestCount).toBe(1);
  });
});
