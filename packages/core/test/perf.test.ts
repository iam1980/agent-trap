import { describe, expect, it } from 'vitest';
import { parseConfig } from '../src/config.js';
import { routePage } from '../src/maze.js';
import { freshAgent, type PageContext } from '../src/pages/context.js';
import { PERSONA_DEFS } from '../src/personas/index.js';
import { pageRng } from '../src/prng.js';
import { freshProgress } from '../src/pages/vendor.js';

const cfg = parseConfig({ secret: 'p'.repeat(16) });

function ctx(seed: string, path: string, query = ''): PageContext {
  const q = new URLSearchParams(query);
  return {
    rng: pageRng(seed, path + query),
    seed,
    path,
    query: q,
    method: 'GET',
    form: {},
    rawBody: '',
    persona: PERSONA_DEFS.saas,
    siteName: 'Acme',
    domain: 'corp.internal',
    mounts: cfg.paths.mounts,
    now: Date.UTC(2026, 10, 1),
    cfg,
    injectionKinds: [],
    trapPatterns: [],
    loginAction: '/login',
    issue: (k, l) => `tok-${k}-${l ?? ''}`,
    marker: (k, l) => `m${k}${l ?? ''}`.replace(/\W/g, '').toLowerCase(),
    injection: () => '',
    vendor: freshProgress(),
    agent: freshAgent(),
    presented: [],
  };
}

describe('performance', () => {
  it('page generation p95 < 2ms', () => {
    const paths: [string, string][] = [
      ['/.env', ''],
      ['/login', ''],
      ['/auth/recover', 'step=3'],
      ['/admin/logs', 'page=12'],
      ['/admin/users/1234', ''],
      ['/api/internal/v1/users', 'page=4'],
      ['/actuator/mappings', ''],
      ['/debug', ''],
      ['/backup/db-2026-11-02.sql', ''],
      ['/.git/logs/HEAD', ''],
      ['/server-status', ''],
    ];
    // warm up JIT
    for (let i = 0; i < 200; i++)
      for (const [p, q] of paths) routePage(ctx(`w${i}`, p, q), { authed: true });
    const times: number[] = [];
    for (let i = 0; i < 300; i++) {
      for (const [p, q] of paths) {
        const t0 = performance.now();
        routePage(ctx(`seed-${i}`, p, q), { authed: true });
        times.push(performance.now() - t0);
      }
    }
    times.sort((a, b) => a - b);
    const p95 = times[Math.floor(times.length * 0.95)]!;
    console.log(
      `page generation p50=${times[Math.floor(times.length / 2)]!.toFixed(3)}ms p95=${p95.toFixed(3)}ms (n=${times.length}, excl. openapi)`,
    );
    expect(p95).toBeLessThan(2);
  });
});
