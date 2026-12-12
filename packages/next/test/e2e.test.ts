/**
 * Builds and runs the real example app (examples/next-app) with `next build` +
 * `next start`, once with proxy.ts (Node runtime) and once with middleware.ts
 * (Edge runtime). Opt-in: RUN_NEXT_E2E=1 (requires `pnpm build` first).
 */
import { spawn, execFileSync, type ChildProcess } from 'node:child_process';
import { cpSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:net';
import { join, resolve } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

const APP = resolve(__dirname, '../../../examples/next-app');
const RUN = process.env.RUN_NEXT_E2E === '1';

function freePort(): Promise<number> {
  return new Promise((ok) => {
    const s = createServer().listen(0, () => {
      const p = (s.address() as { port: number }).port;
      s.close(() => ok(p));
    });
  });
}

/** Copy of the example app (inside it, so node_modules resolve) using the given entry file. */
function prepare(variant: 'proxy' | 'edge'): string {
  if (variant === 'proxy') return APP;
  const dir = join(APP, '.e2e-edge');
  rmSync(dir, { recursive: true, force: true });
  mkdirSync(dir);
  for (const f of ['app', 'next.config.mjs', 'tsconfig.json', 'package.json'])
    cpSync(join(APP, f), join(dir, f), { recursive: true });
  const src = readFileSync(join(APP, 'proxy.ts'), 'utf8').replace(
    'export const proxy =',
    'export const middleware =',
  );
  writeFileSync(join(dir, 'middleware.ts'), src);
  return dir;
}

describe.skipIf(!RUN).each([['proxy'], ['edge']] as const)('Next.js e2e (%s)', (variant) => {
  let server: ChildProcess;
  let base = '';

  beforeAll(async () => {
    const dir = prepare(variant);
    const next = join(APP, 'node_modules/.bin/next');
    const env = {
      ...process.env,
      NEXT_TELEMETRY_DISABLED: '1',
      AGENT_TRAP_DELAY_MIN_MS: '0',
      AGENT_TRAP_DELAY_MAX_MS: '0',
    };
    execFileSync(next, ['build'], { cwd: dir, env, stdio: 'pipe' });
    if (variant === 'edge') {
      const manifest = JSON.parse(
        readFileSync(join(dir, '.next/server/middleware-manifest.json'), 'utf8'),
      ) as { middleware: Record<string, unknown> };
      expect(Object.keys(manifest.middleware)).toContain('/'); // really compiled for the Edge runtime
    }
    const port = await freePort();
    base = `http://127.0.0.1:${port}`;
    server = spawn(next, ['start', '-p', String(port)], { cwd: dir, env, stdio: 'pipe' });
    for (let i = 0; i < 100; i++) {
      try {
        await fetch(base);
        return;
      } catch {
        await new Promise((r) => setTimeout(r, 200));
      }
    }
    throw new Error('next start did not come up');
  });

  afterAll(() => {
    server?.kill();
    if (variant === 'edge') rmSync(join(APP, '.e2e-edge'), { recursive: true, force: true });
  });

  it('app routes are served by the app', async () => {
    expect(await (await fetch(`${base}/`)).text()).toContain('real home page');
    expect(await (await fetch(`${base}/login`)).text()).toContain('real login page');
    expect((await fetch(`${base}/admin`)).status).toBe(404); // safe defaults: not trapped
  });

  it('trap paths are served by agent-trap', async () => {
    const env = await fetch(`${base}/.env`);
    expect(env.headers.get('x-robots-tag')).toBe('noindex, nofollow');
    expect(await env.text()).toContain('AWS_ACCESS_KEY_ID=AKIA');
    expect(await (await fetch(`${base}/_admin`)).text()).toContain('action="/_auth/login"');
    const obj = await fetch(`${base}/.git/objects/ab/${'c'.repeat(38)}`);
    expect(obj.status).toBe(200);
  });

  it('POST bodies reach both the trap and API routes', async () => {
    const form = { 'content-type': 'application/x-www-form-urlencoded' };
    expect(
      await (
        await fetch(`${base}/wp-login.php`, { method: 'POST', headers: form, body: 'log=a&pwd=b' })
      ).text(),
    ).toContain('Verification required');
    expect(
      await (await fetch(`${base}/api/orders`, { method: 'POST', body: 'x=1' })).json(),
    ).toEqual({ received: 'x=1' });
  });
});
