import http from 'node:http';
import express5 from 'express';
import express4 from 'express4';
import request from 'supertest';
import { describe, expect, it } from 'vitest';
import type { TrapEvent } from '@agent-trap/core';
import { agentTrap } from '../src/index.js';

const SECRET = 'express-test-secret-123';

function setup(
  express: typeof express5,
  opts: { parseBodyFirst?: boolean; trustProxy?: boolean; spa?: boolean } = {},
) {
  const events: TrapEvent[] = [];
  const app = express();
  if (opts.trustProxy) app.set('trust proxy', true);
  if (opts.parseBodyFirst) app.use(express.urlencoded({ extended: false }));
  const mw = agentTrap(
    { secret: SECRET, delay: { minMs: 0, maxMs: 0 } },
    { dataDir: false, log: false, sinks: [{ name: 't', emit: (e) => void events.push(e) }] },
  );
  app.use(mw);
  app.get('/', (_req, res) => void res.send('home'));
  app.get('/admin/health', (_req, res) => void res.send('real admin health'));
  app.get('/api/orders', (_req, res) => void res.json({ orders: [] }));
  const router = express.Router();
  router.get('/status', (_req, res) => void res.send('real internal status'));
  app.use('/api/internal', router);
  if (opts.spa)
    app.get(express === express5 ? '/{*splat}' : '*', (_req, res) => void res.send('spa index'));
  return { app, events, trap: mw.trap };
}

describe.each([
  ['express 5', express5],
  ['express 4', express4 as unknown as typeof express5],
])('%s', (_name, express) => {
  it('serves trap paths and passes everything else to the app', async () => {
    const { app } = setup(express);
    const env = await request(app).get('/.env');
    expect(env.status).toBe(200);
    expect(env.text).toContain('AWS_ACCESS_KEY_ID=AKIA');
    expect(env.headers['x-robots-tag']).toBe('noindex, nofollow');
    expect(env.headers['set-cookie']?.[0]).toMatch(/^_sess_v2=/);
    expect((await request(app).get('/')).text).toBe('home');
    expect((await request(app).get('/api/orders')).body).toEqual({ orders: [] });
  });

  it('never shadows real routes, even when a trap pattern overlaps them', async () => {
    const { app } = setup(express);
    expect((await request(app).get('/admin/health')).text).toBe('real admin health');
    expect((await request(app).get('/api/internal/status')).text).toBe('real internal status');
    // neighbouring paths that the app does not route are still trapped
    expect((await request(app).get('/admin/settings')).text).toContain('<form method="post"');
    expect((await request(app).get('/api/internal/v1/users')).body.data).toHaveLength(20);
  });

  it('ignores catch-all SPA routes when deciding what the app handles', async () => {
    const { app } = setup(express, { spa: true });
    expect((await request(app).get('/.env')).text).toContain('AWS_ACCESS_KEY_ID');
    expect((await request(app).get('/some/page')).text).toBe('spa index');
  });

  it.each([false, true])(
    'captures login form bodies (body parser before middleware: %s)',
    async (parseBodyFirst) => {
      const { app, trap } = setup(express, { parseBodyFirst });
      const res = await request(app)
        .post('/login')
        .type('form')
        .send({ username: 'root', password: 'toor' });
      expect(res.text).toContain('Verification required');
      const [s] = await trap.storage.listSessions();
      const rec = await trap.getSession(s!.id);
      expect(rec?.captures[0]?.fields).toMatchObject({ username: 'root', password: 'toor' });
    },
  );

  it('uses req.ip, so Express "trust proxy" decides the client address', async () => {
    const { app, trap } = setup(express, { trustProxy: true });
    await request(app).get('/.env').set('X-Forwarded-For', '198.51.100.44');
    expect((await trap.storage.listSessions())[0]!.ip).toBe('198.51.100.44');
  });

  it('alerts when a trap-issued credential is used against a real route', async () => {
    const { app, events } = setup(express);
    const env = await request(app).get('/.env');
    const key = /INTERNAL_API_KEY=(\S+)/.exec(env.text)![1]!;
    const res = await request(app).get('/api/orders').set('Authorization', `Bearer ${key}`);
    expect(res.body).toEqual({ orders: [] });
    expect(events.some((e) => e.type === 'canary.reuse' && e.data?.onAppRoute)).toBe(true);
  });
});

describe('robustness', () => {
  it('falls through to the app if the trap throws', async () => {
    const errors: unknown[] = [];
    const app = express5();
    const broken = {
      getSession: async () => {
        throw new Error('db down');
      },
      putSession: async () => undefined,
      findSessionByTag: async () => undefined,
      listSessions: async () => [],
      putCanary: async () => undefined,
      getCanary: async () => undefined,
      listCanaries: async () => [],
    };
    app.use(
      agentTrap(
        { secret: SECRET, delay: { minMs: 0, maxMs: 0 } },
        { dataDir: false, log: false, storage: broken, sinks: [], onError: (e) => errors.push(e) },
      ),
    );
    app.use((_req, res) => void res.status(404).send('app 404'));
    const res = await request(app).get('/.env').set('Cookie', '_sess_v2=sabcdefabcdef');
    expect(res.text).toBe('app 404');
    expect(errors).toHaveLength(1);
  });

  it('works as plain Connect/Node middleware', async () => {
    const mw = agentTrap(
      { secret: SECRET, delay: { minMs: 0, maxMs: 0 } },
      { dataDir: false, log: false, sinks: [] },
    );
    const server = http.createServer((req, res) => mw(req, res, () => res.end('next')));
    expect((await request(server).get('/.git/config')).text).toContain('[remote "origin"]');
    expect((await request(server).get('/hello')).text).toBe('next');
  });

  it('fails fast when configured appRoutes collide with trap paths', () => {
    expect(() =>
      agentTrap(
        { secret: SECRET, appRoutes: ['/login'] },
        { dataDir: false, log: false, sinks: [] },
      ),
    ).toThrow(/collide/);
  });
});

describe('security review regressions', () => {
  it.each([
    ['express 5', express5],
    ['express 4', express4 as unknown as typeof express5],
  ])(
    '%s: handlers mounted with app.use own their path (Apollo-style /graphql)',
    async (_n, express) => {
      const app = express();
      app.use(
        agentTrap(
          { secret: SECRET, delay: { minMs: 0, maxMs: 0 } },
          { dataDir: false, log: false, sinks: [] },
        ),
      );
      app.use(
        '/graphql',
        express.json(),
        (req, res) => void res.json({ real: true, body: req.body }),
      );
      const r = await request(app).post('/graphql').send({ query: '{ x }' });
      expect(r.body).toEqual({ real: true, body: { query: '{ x }' } });
      expect((await request(app).get('/.env')).text).toContain('AWS_ACCESS_KEY_ID');
    },
  );

  it('an allowlisted POST to a trap path still reaches the app with its full body', async () => {
    const app = express5();
    app.use(
      agentTrap(
        {
          secret: SECRET,
          delay: { minMs: 0, maxMs: 0 },
          allowlist: { userAgents: ['^MyMonitor'] },
        },
        { dataDir: false, log: false, sinks: [] },
      ),
    );
    app.use(express5.text({ limit: '2mb', type: '*/*' }));
    app.post(
      '/wp-login.php',
      (req, res) => void res.send(`app got ${(req.body as string).length} bytes`),
    );
    const big = 'x'.repeat(1_000_000);
    const r = await request(app)
      .post('/wp-login.php')
      .set('User-Agent', 'MyMonitor/1')
      .set('Content-Type', 'text/plain')
      .send(big);
    expect(r.text).toBe('app got 1000000 bytes');
  });

  it('a malformed Host header falls through to the app instead of a 500', async () => {
    const mw = agentTrap(
      { secret: SECRET, delay: { minMs: 0, maxMs: 0 } },
      { dataDir: false, log: false, sinks: [] },
    );
    const server = http.createServer((req, res) => {
      req.headers.host = 'x:99999';
      mw(req, res, () => res.end('app'));
    });
    expect((await request(server).get('/.env')).text).toBe('app');
  });
});

describe('zero-config install', () => {
  it('persists secret, token and sessions in .agent-trap and serves the dashboard on the app', async () => {
    const { mkdtempSync, readFileSync } = await import('node:fs');
    const { tmpdir } = await import('node:os');
    const { join } = await import('node:path');
    const dir = join(mkdtempSync(join(tmpdir(), 'at-express-')), '.agent-trap');
    const lines: string[] = [];
    const make = () => {
      const app = express5();
      const mw = agentTrap(
        { delay: { minMs: 0, maxMs: 0 } },
        { dataDir: dir, sinks: [], log: (l) => lines.push(l) },
      );
      app.use(mw);
      app.get('/', (_q, r) => void r.send('home'));
      return { app, mw };
    };
    const first = make();
    const env = await request(first.app).get('/.env');
    const key = /INTERNAL_API_KEY=(\S+)/.exec(env.text)![1]!;
    const token = readFileSync(join(dir, 'admin-token'), 'utf8').trim();
    expect(lines.join('\n')).toContain(`password: ${token}`);
    const path = first.mw.dashboardPath!;
    expect(path).toMatch(/^\/_agent-trap-[0-9a-f]{12}$/);

    // Dashboard: hidden behind auth, served by the app itself.
    expect((await request(first.app).get(`${path}/`)).status).toBe(401);
    const page = await request(first.app).get(`${path}/`).auth('x', token);
    expect(page.text).toContain('dashboard.js');
    expect(page.headers['content-security-policy']).toContain("script-src 'self'");

    // "Restart": a new middleware with the same data dir still knows the session and the canary.
    const second = make();
    expect(second.mw.dashboardPath).toBe(path);
    const lookup = await request(second.app)
      .post(`${path}/canary/check`)
      .auth('x', token)
      .send(key);
    expect(lookup.body.found).toBe(1);
    expect(lookup.body.results[0].session.requestCount).toBe(1);
    expect(lines.join('\n')).toContain(`password in ${dir}/admin-token`);
    expect((await request(second.app).get('/')).text).toBe('home');
  });
});

describe('apps that own trap paths', () => {
  it('the maze moves off routes the app owns, so its login form never posts to the real /login', async () => {
    const lines: string[] = [];
    const app = express5();
    app.use(
      agentTrap(
        { secret: SECRET, delay: { minMs: 0, maxMs: 0 } },
        { dataDir: false, sinks: [], log: (l) => lines.push(l) },
      ),
    );
    app.get('/login', (_q, r) => void r.send('real login page'));
    app.post('/login', (_q, r) => void r.send('real login handler'));
    expect((await request(app).get('/login')).text).toBe('real login page');
    const page = await request(app).get('/wp-login.php');
    expect(page.text).toContain('action="/auth/login"');
    const submit = await request(app)
      .post('/auth/login')
      .type('form')
      .send({ username: 'a', password: 'b' });
    expect(submit.text).toContain('Verification required');
    expect(lines.join('\n')).toMatch(/left to your app: .*\/login/);
  });

  it('an app-owned /admin moves the whole maze admin area to /_admin', async () => {
    const app = express5();
    const mw = agentTrap(
      { secret: SECRET, delay: { minMs: 0, maxMs: 0 } },
      { dataDir: false, sinks: [], log: false },
    );
    app.use(mw);
    app.get('/admin', (_q, r) => void r.send('real admin'));
    expect((await request(app).get('/admin')).text).toBe('real admin');
    expect(mw.trap.isTrapPath('/_admin/settings')).toBe(true);
    expect(mw.trap.isTrapPath('/admin/settings')).toBe(false);
  });
});
