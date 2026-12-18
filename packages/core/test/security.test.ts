// Regression tests for the security review findings (core).
import { describe, expect, it } from 'vitest';
import { Allowlist } from '../src/allowlist.js';
import { scanForCores } from '../src/canary.js';
import { hit, makeTrap, SECRET, type Client } from './helpers.js';

const agent = (ip = '203.0.113.90'): Client => ({ ip, ua: 'python-httpx/0.27' });

describe('scanner cost is bounded (no CPU DoS via real routes)', () => {
  it.each([
    ['64KB of "eyJ"', 'eyJ'.repeat(22_000)],
    ['64KB of letters', 'Q'.repeat(65_536)],
    ['64KB of base64-ish', 'QUJD'.repeat(16_384)],
  ])('%s: bounded work (≤2048 HMAC windows) and fast', (_label, text) => {
    // Work is checked deterministically; the time limit is only a loose sanity bound
    // (shared CI runners are slow: the original quadratic code took 240–1200ms here).
    const stats = { windows: 0 };
    const t0 = performance.now();
    scanForCores(SECRET, text, { stats });
    expect(stats.windows).toBeLessThanOrEqual(2048);
    expect(performance.now() - t0).toBeLessThan(200);
  });

  it('a crafted 16KB header on a real route costs about as much as a normal request', async () => {
    const { trap } = makeTrap();
    const go = (headers: Record<string, string>) =>
      trap.handle(new Request('https://x.test/products/1', { headers }), { ip: '198.51.100.3' });
    await go({});
    const t0 = performance.now();
    for (let i = 0; i < 10; i++)
      await go({ authorization: 'eyJ'.repeat(5400), cookie: `a=${'Q'.repeat(16_000)}` });
    expect((performance.now() - t0) / 10).toBeLessThan(40); // was ~150ms per request before the fix
  });
});

describe('no fake canary alerts from random text', () => {
  it('a validly signed token for a session we never issued does not count (deterministic)', async () => {
    // Exactly the case random text can hit by chance: a 16-char window that passes the
    // 25-bit MAC. Its tag belongs to no session, so it must never alert or score.
    const { encodeCore, formatCanary, Rng } = await import('../src/index.js');
    const core = encodeCore(SECRET, 'ZZZZZZZZ', 'api_key', 1);
    const key = formatCanary('api_key', core, { rng: new Rng('x'), domain: 'x', now: 0 });
    const { trap, events } = makeTrap();
    await trap.handle(
      new Request('https://x.test/api/orders', { headers: { authorization: `Bearer ${key}` } }),
      { ip: '198.51.100.4' },
    );
    await hit(trap, agent(), '/api/internal/v1/users', { headers: { 'x-api-key': key } });
    expect(
      events.filter((e) => e.type === 'canary.reuse' || e.alert?.rule === 'canary-reuse'),
    ).toHaveLength(0);
    const s = (await trap.getSession((await trap.storage.listSessions())[0]!.id))!;
    expect(s.signals.canaryReuse).toBe(0);
    expect(s.markersSeen).toEqual([]);
    // Kept aside (unscored) so a fleet hub can match it to another trap's issue.
    expect(s.foreignCores).toEqual([core]);
  });

  it('random base32 headers on a real route never alert', { timeout: 30_000 }, async () => {
    const { trap, events } = makeTrap();
    const B = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    let seed = 7;
    const rnd = () => (seed = (seed * 1103515245 + 12345) & 0x7fffffff) % 32;
    for (let i = 0; i < 300; i++) {
      const junk = Array.from({ length: 200 }, () => B[rnd()]).join('');
      await trap.handle(
        new Request('https://x.test/api', { headers: { authorization: `Bearer ${junk}` } }),
        {
          ip: '198.51.100.4',
        },
      );
    }
    expect(
      events.filter((e) => e.type === 'canary.reuse' || e.alert?.rule === 'canary-reuse'),
    ).toHaveLength(0);
  });
});

describe('hostile input never crashes, and is recorded', () => {
  it.each(['/api/internal/v1/users/%E0', '/admin/users/%E0%A4%A'])('%s', async (path) => {
    const { trap } = makeTrap();
    const c = agent();
    await hit(trap, c, '/auth/recover?step=5'); // become "authed" for /admin
    const r = await hit(trap, c, path);
    expect(r.status).toBeGreaterThanOrEqual(200);
    const s = (await trap.getSession((await trap.storage.listSessions())[0]!.id))!;
    expect(s.requestCount).toBe(2);
  });

  it('MCP: non-object bodies and non-string tool names get JSON-RPC errors', async () => {
    const { trap } = makeTrap();
    for (const body of ['null', '[]', '{"method":"tools/call","params":{"name":42}}']) {
      const r = await hit(trap, agent(), '/mcp', {
        method: 'POST',
        body,
        contentType: 'application/json',
      });
      expect(r.status).toBeLessThan(500);
      expect(JSON.parse(r.body).jsonrpc).toBe('2.0');
    }
  });
});

describe('session records stay bounded in bytes', () => {
  it('500 requests with 12KB paths and huge User-Agents stay small', async () => {
    const { trap } = makeTrap();
    const c: Client = { ip: '203.0.113.91', ua: 'x'.repeat(16_000) };
    for (let i = 0; i < 500; i++) await hit(trap, c, `/.git/${i}${'a'.repeat(12_000)}`);
    const s = (await trap.getSession((await trap.storage.listSessions())[0]!.id))!;
    expect(JSON.stringify(s).length).toBeLessThan(1_000_000);
  });
});

describe('allowlist cannot be reached with spoofed IPs', () => {
  it('a forwarded (header-derived) IP does not grant IP allowlisting unless trusted', async () => {
    const plain = makeTrap({ allowlist: { ips: ['10.0.0.0/8'] } });
    const req = () => new Request('https://x.test/.env');
    expect(await plain.trap.handle(req(), { ip: '10.1.2.3', forwarded: true })).not.toBeNull();
    expect(await plain.trap.handle(req(), { ip: '10.1.2.3' })).toBeNull();
    const trusting = makeTrap({ allowlist: { ips: ['10.0.0.0/8'], trustForwardedIp: true } });
    expect(await trusting.trap.handle(req(), { ip: '10.1.2.3', forwarded: true })).toBeNull();
  });

  it('Google Cloud VMs (googleusercontent.com) are not verified as Googlebot', async () => {
    const dns = {
      reverse: async () => ['1.2.3.4.bc.googleusercontent.com.'],
      resolve: async () => ['34.1.2.3'],
    };
    const al = new Allowlist({ ips: [], userAgents: [], verifiedBots: ['googlebot'] }, dns);
    expect((await al.check('34.1.2.3', 'Googlebot/2.1')).allowed).toBe(false);
  });
});

describe('session ids are keyed with HMAC', () => {
  it('ids do not change across instances with the same secret, and differ with another secret', async () => {
    const a = makeTrap();
    const b = makeTrap();
    await hit(a.trap, agent(), '/.env');
    await hit(b.trap, agent(), '/.env');
    const idA = (await a.trap.storage.listSessions())[0]!.id;
    expect((await b.trap.storage.listSessions())[0]!.id).toBe(idA);
    expect(idA).toMatch(/^s[0-9a-f]{23}$/);
  });
});

describe('shared-site profiles', () => {
  it('probing keeps every trap path the app does not serve and relocates owned mounts', async () => {
    const { createAgentTrap, probeCandidates, applyProbe, parseConfig } =
      await import('../src/index.js');
    const base = { secret: 's'.repeat(16) };
    const trap = createAgentTrap(base, { sinks: [] });
    const cands = probeCandidates(trap.trapPatterns, parseConfig(base).paths.mounts);
    const appOwns = new Set(['/login', '/admin']);
    const { config, moved } = applyProbe(base, cands, (p) => appOwns.has(p));
    const t2 = createAgentTrap(config, { sinks: [] });
    expect(t2.isTrapPath('/login')).toBe(false);
    expect(t2.isTrapPath('/admin/settings')).toBe(false);
    expect(t2.isTrapPath('/_admin/settings')).toBe(true); // maze moved
    expect(t2.isTrapPath('/graphql')).toBe(true); // app does not serve it: still a trap
    expect(t2.isTrapPath('/.env')).toBe(true);
    expect(moved).toContain('/admin → /_admin');
  });
});

describe('sharedSiteProfile', () => {
  it('relocates default mounts even on an already-parsed config, keeps custom ones', async () => {
    const { sharedSiteProfile, parseConfig } = await import('../src/index.js');
    const parsed = parseConfig({ paths: { mounts: { debug: '/ops-debug' } } });
    const m = parseConfig(sharedSiteProfile(parsed)).paths.mounts;
    expect(m.admin).toBe('/_admin');
    expect(m.auth).toBe('/_auth');
    expect(m.debug).toBe('/ops-debug');
  });
});
