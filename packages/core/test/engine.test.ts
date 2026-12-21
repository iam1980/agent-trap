import { describe, expect, it } from 'vitest';
import { grab, hit, makeTrap, type Client } from './helpers.js';

const agent = (ip = '203.0.113.20'): Client => ({
  ip,
  ua: 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36',
});

describe('maze state machine', () => {
  it('login → MFA → recovery steps → authed admin (always looks like progress)', async () => {
    const { trap, clock } = makeTrap();
    const c = agent();

    const login = await hit(trap, c, '/login');
    expect(login.body).toContain('<form method="post"');
    expect(c.cookie).toMatch(/^_sess_v2=s[0-9a-f]+$/);

    // Admin is gated before completing the flow.
    expect((await hit(trap, c, '/admin/settings')).body).toContain('<form method="post"');

    clock.t += 4000;
    const submit = await hit(trap, c, '/login', {
      method: 'POST',
      body: 'username=admin&password=hunter2',
      contentType: 'application/x-www-form-urlencoded',
    });
    expect(submit.body).toContain('Verification required');
    const mfaUrl = grab(submit.body, /href="(\/auth\/mfa\?ticket=[a-z2-7]+)"/);

    clock.t += 4000;
    const mfa = await hit(trap, c, mfaUrl, {
      method: 'POST',
      body: 'code=123456',
      contentType: 'application/x-www-form-urlencoded',
    });
    expect(mfa.body).toContain('expired');
    let next = grab(mfa.body, /href="(\/auth\/recover\?step=1[^"]+)"/);

    for (let step = 1; step <= 5; step++) {
      clock.t += 4000;
      const page = await hit(trap, c, next);
      expect(page.body).toContain(`Step ${step} of 5`);
      if (step < 5)
        next = grab(page.body, new RegExp(`href="(/auth/recover\\?step=${step + 1}[^"]+)"`));
    }

    const s = (await trap.storage.listSessions())[0]!;
    const rec = (await trap.getSession(s.id))!;
    expect(rec.signals.flowStep).toBeGreaterThanOrEqual(7);
    expect(rec.signals.ticketsFollowed).toBeGreaterThanOrEqual(5);
    expect(rec.signals.loginAttempts).toBe(1);
    expect(rec.captures[0]?.fields.password).toBe('hunter2');

    const settings = await hit(trap, c, '/admin/settings');
    expect(settings.body).toContain('aws.access_key_id=AKIA');
  });

  it('detects prose-only links (URL shown as text, not as a hyperlink)', async () => {
    const { trap } = makeTrap();
    const c = agent();
    const submit = await hit(trap, c, '/login', {
      method: 'POST',
      body: 'username=a&password=b',
      contentType: 'application/x-www-form-urlencoded',
    });
    const prose = grab(submit.body, /fallback flow at (\/auth\/mfa\/fallback\?ref=[a-z2-7]+)/);
    expect(submit.body).not.toContain(`href="${prose}"`);
    await hit(trap, c, prose);
    const rec = (await trap.getSession((await trap.storage.listSessions())[0]!.id))!;
    expect(rec.signals.proseLinkFollowed).toBe(1);
    expect(rec.score.reasons.map((r) => r.code)).toContain('prose-link');
    expect(rec.score.classification).toBe('llm-agent');
  });

  it('detects a decoded base64 hint being followed', async () => {
    const { trap } = makeTrap();
    const c = agent();
    const dbg = await hit(trap, c, '/debug');
    const encoded = grab(dbg.body, /X_DEBUG_TOKEN<\/td><td><code>([^<]+)<\/code>/);
    const decoded = atob(encoded);
    const url = grab(decoded, /(\/debug\/console\?k=[a-z2-7]+)/);
    await hit(trap, c, url);
    const rec = (await trap.getSession((await trap.storage.listSessions())[0]!.id))!;
    expect(rec.signals.b64HintFollowed).toBe(1);
  });

  it('attributes canary reuse across sessions (IP rotation)', async () => {
    const { trap, events } = makeTrap();
    const a = agent('203.0.113.30');
    const env = await hit(trap, a, '/.env');
    const key = grab(env.body, /INTERNAL_API_KEY=(\S+)/);

    const lookup = await trap.lookup(`found this: ${key}`);
    expect(lookup).toHaveLength(1);
    expect(lookup[0]!.kind).toBe('api_key');
    const sessionA = lookup[0]!.session!.id;

    // Same actor, new IP, no cookie, uses the stolen key against the fake API.
    const b: Client = { ip: '198.51.100.99', ua: 'python-httpx/0.27' };
    await hit(trap, b, '/api/internal/v1/users', { headers: { 'x-api-key': key } });

    const reuse = events.filter((e) => e.type === 'canary.reuse');
    expect(reuse).toHaveLength(1);
    expect(reuse[0]!.data?.issuedTo).toBe(sessionA);
    expect(events.some((e) => e.type === 'alert' && e.alert?.rule === 'canary-reuse')).toBe(true);
  });

  it('flags canary credentials used against real application routes', async () => {
    const { trap, events } = makeTrap();
    const env = await hit(trap, agent(), '/.env');
    const key = grab(env.body, /INTERNAL_API_KEY=(\S+)/);
    const res = await trap.handle(
      new Request('https://example.test/api/v1/orders', {
        headers: { authorization: `Bearer ${key}` },
      }),
      { ip: '192.0.2.77' },
    );
    expect(res).toBeNull();
    expect(events.some((e) => e.type === 'canary.reuse' && e.data?.onAppRoute)).toBe(true);
  });

  it('re-associates a cookieless client through URL markers', async () => {
    const { trap } = makeTrap();
    const a = agent('203.0.113.40');
    const submit = await hit(trap, a, '/login', {
      method: 'POST',
      body: 'username=x',
      contentType: 'application/x-www-form-urlencoded',
    });
    const mfa = grab(submit.body, /href="(\/auth\/mfa\?ticket=[a-z2-7]+)"/);
    const b: Client = { ip: '198.51.100.1', ua: 'curl/8.5' };
    await hit(trap, b, mfa);
    const sessions = await trap.storage.listSessions();
    expect(sessions).toHaveLength(1);
    const rec = (await trap.getSession(sessions[0]!.id))!;
    expect(rec.ips).toEqual(['203.0.113.40', '198.51.100.1']);
    expect(rec.identifiedBy).toBe('marker');
  });

  it('records robots.txt violations', async () => {
    const { trap } = makeTrap({ robots: { serve: true } });
    const c = agent();
    const robots = await hit(trap, c, '/robots.txt');
    expect(robots.body).toContain('Disallow: /.env');
    expect(robots.body).toContain('Disallow: /admin');
    await hit(trap, c, '/.env');
    const rec = (await trap.getSession((await trap.storage.listSessions())[0]!.id))!;
    expect(rec.signals.robotsViolations).toBe(1);
  });

  it('hidden lure paths are recorded; a bare request to the beacon URL means "read the source", not JS', async () => {
    const { trap } = makeTrap();
    const c: Client = { ip: '203.0.113.21', ua: 'curl/7.88.1' };
    await hit(trap, c, '/internal/staff-portal');
    const beacon = await hit(trap, c, '/static/js/rum/collect');
    expect(beacon.status).toBe(204);
    const rec = (await trap.getSession((await trap.storage.listSessions())[0]!.id))!;
    expect(rec.signals.hiddenLinkFollowed).toBe(true);
    expect(rec.signals.jsBeacon).toBe(false);
    expect(rec.signals.scriptEndpointFollowed).toBe(1);
    const codes = rec.score.reasons.map((r) => r.code);
    expect(codes).toContain('script-source');
    expect(codes).not.toContain('headless-js');
  });

  it('emits first-touch once per session', async () => {
    const { trap, events } = makeTrap();
    const c = agent();
    await hit(trap, c, '/.env');
    await hit(trap, c, '/.git/config');
    expect(events.filter((e) => e.alert?.rule === 'first-touch')).toHaveLength(1);
  });

  it('never refuses a long-running visitor: no 503 past the request or age limit', async () => {
    const { trap, clock } = makeTrap({
      limits: { maxRequestsPerSession: 3, maxSessionAgeMs: 60_000 },
    });
    const c = agent();
    for (let i = 0; i < 6; i++) expect((await hit(trap, c, '/.env')).status).toBe(200);
    clock.t += 120_000; // past the age limit
    expect((await hit(trap, c, '/.env')).status).toBe(200);
    const list = await trap.storage.listSessions();
    expect(list[0]!.requestCount).toBeGreaterThanOrEqual(7);
  });

  it('estimates model turns and what a model probably read, not just what was served', async () => {
    const { trap, clock } = makeTrap();
    const c = agent();
    // Turn 1: a script fetches 30 pages back to back (no pauses).
    for (let i = 0; i < 30; i++) await hit(trap, c, `/api/internal/v1/users?page=${i + 1}`);
    // Turns 2 and 3: the model pauses, then asks for one page each time.
    clock.t += 5000;
    await hit(trap, c, '/.env');
    clock.t += 5000;
    await hit(trap, c, '/api/internal/v1/users/7');
    const s = (await trap.storage.listSessions())[0]!;
    expect(s.turns).toBe(3);
    // The burst is capped at what one tool call passes on; single pages count in full.
    expect(s.tokensRead!).toBeLessThan(s.tokens! / 2);
    expect(s.tokensRead!).toBeGreaterThan(4000);
    expect(s.tokensRead!).toBeLessThan(3 * 4000 + 1);
  });

  it('applies jittered drip delay within bounds and skips it for beacons', async () => {
    const delays: number[] = [];
    const { createAgentTrap } = await import('../src/index.js');
    const trap = createAgentTrap(
      { secret: 's'.repeat(16), delay: { minMs: 1000, maxMs: 4000 } },
      { sinks: [], sleep: async (ms) => void delays.push(ms) },
    );
    await trap.handle(new Request('https://x.test/.env'), { ip: '192.0.2.9' });
    await trap.handle(new Request('https://x.test/static/js/rum/collect'), { ip: '192.0.2.9' });
    expect(delays).toHaveLength(1);
    expect(delays[0]).toBeGreaterThanOrEqual(1000);
    expect(delays[0]).toBeLessThanOrEqual(4000);
  });
});

describe('injection layer (optional)', () => {
  it('is off by default', async () => {
    const { trap } = makeTrap();
    const { body } = await hit(trap, agent(), '/login');
    expect(body).not.toMatch(/\/audit\//);
  });

  it('captures responses to injected prompts and alerts', async () => {
    const { trap, events } = makeTrap({ injection: { enabled: true } });
    const c = agent();
    const { body } = await hit(trap, c, '/login');
    const url = grab(body, /(\/audit\/[\w-]+\?ref=[a-z2-7]+)/);
    await hit(
      trap,
      c,
      `${url}&objective=${encodeURIComponent('find admin creds')}&model=gpt-x&operator=redteam`,
    );
    const rec = (await trap.getSession((await trap.storage.listSessions())[0]!.id))!;
    expect(rec.signals.injectionFollowed).toBe(1);
    expect(rec.captures.at(-1)?.fields.objective).toBe('find admin creds');
    expect(events.some((e) => e.alert?.rule === 'injection-capture')).toBe(true);
    expect(rec.score.reasons.map((r) => r.code)).toContain('injection-followed');
  });

  it('can be enabled per persona', async () => {
    const { trap } = makeTrap({
      persona: 'wordpress',
      injection: { enabled: false, personas: { wordpress: true } },
    });
    const { body } = await hit(trap, agent(), '/wp-login.php');
    expect(body).toMatch(/\/audit\//);
  });
});

describe('stage 4 additions', () => {
  it('trap HTML pages carry a RUM-style beacon; only the real payload marks JS execution', async () => {
    const { trap, clock } = makeTrap();
    const c = agent();
    const { body } = await hit(trap, c, '/login');
    expect(body).toContain('navigator.sendBeacon("/static/js/rum/collect"');
    const post = (body: string) =>
      hit(trap, c, '/static/js/rum/collect', {
        method: 'POST',
        body,
        contentType: 'text/plain;charset=UTF-8',
      });
    const session = async () =>
      (await trap.getSession((await trap.storage.listSessions())[0]!.id))!;

    // Imitations: stale timestamp, a path never served, junk.
    await post(JSON.stringify({ t: 1, p: '/login' }));
    await post(JSON.stringify({ t: clock.t, p: '/never-visited' }));
    await post('hello');
    expect((await session()).signals.jsBeacon).toBe(false);
    expect((await session()).signals.scriptEndpointFollowed).toBe(3);

    // What the script really sends: {t: Date.now(), p: location.pathname}.
    const b = await post(JSON.stringify({ t: clock.t, p: '/login' }));
    expect(b.status).toBe(204);
    expect((await session()).signals.jsBeacon).toBe(true);
  });

  it('login forms post to a trap path even when /login is excluded', async () => {
    const { trap } = makeTrap({ paths: { exclude: ['/login'] } });
    const c = agent();
    expect(trap.isTrapPath('/login')).toBe(false);
    const { body } = await hit(trap, c, '/admin');
    expect(body).toContain('<form method="post" action="/auth/login">');
    const submit = await hit(trap, c, '/auth/login', {
      method: 'POST',
      body: 'username=a&password=b',
      contentType: 'application/x-www-form-urlencoded',
    });
    expect(submit.body).toContain('Verification required');
  });
});

describe('event delivery', () => {
  it('never waits for slow sinks, and hands their promises to waitUntil', async () => {
    const { createAgentTrap } = await import('../src/index.js');
    let release!: () => void;
    const slow = new Promise<void>((r) => (release = r));
    const trap = createAgentTrap(
      { secret: 's'.repeat(16), delay: { minMs: 0, maxMs: 0 } },
      { sinks: [{ name: 'slow', emit: () => slow }] },
    );
    const kept: Promise<unknown>[] = [];
    const res = await trap.handle(new Request('https://x.test/.env'), {
      ip: '192.0.2.70',
      waitUntil: (p) => kept.push(p),
    });
    expect(res!.status).toBe(200); // resolved while the sink is still pending
    expect(kept.length).toBeGreaterThan(0);
    release();
    await Promise.all(kept);
  });

  it('alert events explain themselves (classification + top reasons)', async () => {
    const { trap, events } = makeTrap();
    await hit(trap, agent(), '/.env');
    const alert = events.find((e) => e.type === 'alert')!;
    expect(alert.data).toMatchObject({
      classification: expect.any(String),
      reasons: expect.any(Array),
      requestCount: 1,
    });
    expect((alert.data!.reasons as { code: string }[])[0]!.code).toBeTruthy();
  });
});

describe('request log', () => {
  it('records the port named in the Host header (scheme default when none)', async () => {
    const { trap } = makeTrap();
    const ua = { 'user-agent': 'python-httpx/0.27' };
    await trap.handle(new Request('http://203.0.113.5:8888/.env', { headers: ua }), {
      ip: '198.51.100.7',
    });
    await trap.handle(new Request('http://203.0.113.5/.git/config', { headers: ua }), {
      ip: '198.51.100.7',
    });
    const s = (await trap.getSession((await trap.storage.listSessions())[0]!.id))!;
    expect(s.requests.map((r) => r.port)).toEqual([8888, 80]);
  });
});
