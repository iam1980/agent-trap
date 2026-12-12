import { describe, expect, it } from 'vitest';
import { hit, makeTrap, type Client } from './helpers.js';

const PATHS = [
  '/.env',
  '/.git/config',
  '/.git/logs/HEAD',
  '/login',
  '/auth/mfa',
  '/auth/recover?step=2',
  '/admin/logs?page=7',
  '/api/openapi.json',
  '/api/internal/v1/users/1234',
  '/actuator/env',
  '/debug',
  '/backup/',
  '/backup/db-2026-11-01.sql',
  '/server-status',
  '/.well-known/mcp.json',
];

const browser = (ip: string): Client => ({ ip, ua: 'python-requests/2.32' });

describe('maze determinism', () => {
  it('same session + same path → identical page', async () => {
    const { trap } = makeTrap();
    const c = browser('203.0.113.10');
    for (const p of PATHS) {
      const a = await hit(trap, c, p);
      const b = await hit(trap, c, p);
      expect(b.body, p).toBe(a.body);
      expect(a.status, p).toBeGreaterThanOrEqual(200);
    }
  });

  it('different sessions → different pages for the same path', async () => {
    const { trap } = makeTrap();
    const a = browser('203.0.113.10');
    const b = browser('203.0.113.11');
    for (const p of PATHS) {
      const x = await hit(trap, a, p);
      const y = await hit(trap, b, p);
      if (p === '/.well-known/mcp.json') continue; // manifest is intentionally static-looking
      expect(x.body, p).not.toBe(y.body);
    }
  });

  it('pagination never repeats a page (defeats loop detection)', async () => {
    const { trap, clock } = makeTrap();
    const c = browser('198.51.100.7');
    const bodies = new Set<string>();
    // become authed: walk recovery flow quickly via cookie session state
    await hit(trap, c, '/auth/recover?step=5');
    clock.t += 1000;
    for (let i = 1; i <= 25; i++) {
      const { body } = await hit(trap, c, `/admin/logs?page=${i}`);
      expect(body).toContain(`page ${i} of 400`);
      bodies.add(body);
    }
    expect(bodies.size).toBe(25);
  });

  it('every trap response carries noindex and no-store', async () => {
    const { trap } = makeTrap();
    for (const p of PATHS) {
      const { res } = await hit(trap, browser('192.0.2.1'), p);
      expect(res!.headers.get('x-robots-tag')).toBe('noindex, nofollow');
      expect(res!.headers.get('cache-control')).toBe('no-store');
    }
  });

  it('content survives HTML→text: the token cost is in visible text', async () => {
    const { trap } = makeTrap();
    const c = browser('192.0.2.2');
    await hit(trap, c, '/auth/recover?step=5');
    const { body } = await hit(trap, c, '/admin/logs?page=2');
    const visible = body.replace(/<style[\s\S]*?<\/style>/g, '').replace(/<[^>]+>/g, '');
    expect(visible.length).toBeGreaterThan(6000);
  });

  it('serves fake git objects as zlib-deflated blobs', async () => {
    const { trap } = makeTrap();
    const req = new Request('https://example.test/.git/objects/ab/' + 'c'.repeat(38), {
      headers: { 'user-agent': 'git/2.40' },
    });
    const res = await trap.handle(req, { ip: '192.0.2.50' });
    const buf = new Uint8Array(await res!.arrayBuffer());
    expect(buf[0]).toBe(0x78); // zlib header
    const inflated = await new Response(
      new Blob([buf]).stream().pipeThrough(new DecompressionStream('deflate')),
    ).text();
    expect(inflated).toMatch(/^blob \d+\0# settings.py/);
  });

  it('passes through non-trap paths and allowlisted clients', async () => {
    const { trap } = makeTrap({ allowlist: { ips: ['10.0.0.0/8'] } });
    expect((await hit(trap, browser('192.0.2.3'), '/')).res).toBeNull();
    expect((await hit(trap, browser('192.0.2.3'), '/products/1')).res).toBeNull();
    expect((await hit(trap, browser('10.1.1.1'), '/.env')).res).toBeNull();
    expect((await hit(trap, browser('192.0.2.3'), '/.env')).res).not.toBeNull();
  });
});

describe('runtime portability', () => {
  it('serves git objects uncompressed when CompressionStream throws', async () => {
    const original = globalThis.CompressionStream;
    globalThis.CompressionStream = function () {
      throw new Error('not supported in this runtime');
    } as unknown as typeof CompressionStream;
    try {
      const { trap } = makeTrap();
      const res = await trap.handle(
        new Request(`https://example.test/.git/objects/ab/${'c'.repeat(38)}`),
        { ip: '192.0.2.51' },
      );
      expect(res!.status).toBe(200);
      expect(await res!.text()).toMatch(/^blob \d+\0/);
    } finally {
      globalThis.CompressionStream = original;
    }
  });
});
