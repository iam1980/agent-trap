// The admin endpoint that lets a reverse proxy read the effective trap path set.
import { describe, expect, it } from 'vitest';
import {
  applyProbe,
  combinedRegexSource,
  createAdminHandler,
  probeCandidates,
} from '../src/index.js';
import { makeTrap } from './helpers.js';

const TOKEN = 'admin-token-0123456789abcdef';
const PATHS_TOKEN = 'paths-token-0123456789abcdef';

function adminFor(trap: Parameters<typeof createAdminHandler>[0], pathsToken?: string) {
  return createAdminHandler(trap, {
    token: TOKEN,
    ...(pathsToken ? { pathsToken } : {}),
  });
}

function get(handler: (r: Request) => Promise<Response>, path: string, auth?: string) {
  return handler(
    new Request(`http://admin${path}`, {
      headers: auth ? { authorization: `Bearer ${auth}` } : {},
    }),
  );
}

describe('GET /api/trap-paths', () => {
  it('requires a token', async () => {
    const { trap } = makeTrap();
    const res = await get(adminFor(trap), '/api/trap-paths');
    expect(res.status).toBe(401);
  });

  it('returns the effective patterns, combined regex and mounts', async () => {
    const { trap } = makeTrap();
    const res = await get(adminFor(trap), '/api/trap-paths', TOKEN);
    expect(res.status).toBe(200);
    const body = (await res.json()) as {
      patterns: string[];
      regex: string;
      caseInsensitive: boolean;
      count: number;
      mounts: Record<string, string>;
    };
    expect(body.patterns).toEqual(trap.trapPatterns);
    expect(body.regex).toBe(combinedRegexSource(trap.trapPatterns));
    expect(body.caseInsensitive).toBe(true);
    expect(body.count).toBe(trap.trapPatterns.length);
    expect(body.mounts.admin).toBe('/admin');
    // The combined regex is usable as-is (the proxy adds the case-insensitive flag).
    const re = new RegExp(body.regex, 'i');
    expect(re.test('/.env')).toBe(true);
    expect(re.test('/products/42')).toBe(false);
  });

  it('omits paths the app serves after probing, and the regex follows', async () => {
    const { trap } = makeTrap();
    const candidates = probeCandidates(trap.trapPatterns, trap.config.paths.mounts);
    const { config } = applyProbe(trap.config, candidates, (p) => p === '/.env' || p === '/admin');
    const { trap: probed } = makeTrap(config);

    const res = await get(adminFor(probed), '/api/trap-paths', TOKEN);
    const body = (await res.json()) as {
      patterns: string[];
      regex: string;
      mounts: Record<string, string>;
    };
    expect(body.patterns).not.toContain('/.env');
    expect(body.patterns).not.toContain('/admin');
    expect(body.mounts.admin).toBe('/_admin');

    const re = new RegExp(body.regex, 'i');
    expect(re.test('/.env')).toBe(false);
    expect(re.test('/admin')).toBe(false);
    expect(re.test('/.git/config')).toBe(true);
  });
});

describe('optional /api/trap-paths token', () => {
  it('opens only GET /api/trap-paths', async () => {
    const { trap } = makeTrap();
    const handler = adminFor(trap, PATHS_TOKEN);

    const paths = await get(handler, '/api/trap-paths', PATHS_TOKEN);
    expect(paths.status).toBe(200);
    expect(((await paths.json()) as { count: number }).count).toBe(trap.trapPatterns.length);

    for (const path of ['/api/sessions', '/api/stats', '/api/health', '/metrics', '/']) {
      const res = await get(handler, path, PATHS_TOKEN);
      expect(res.status, path).toBe(401);
    }

    // POST is not allowed with the paths token either (the endpoint is GET-only).
    const post = await handler(
      new Request('http://admin/api/trap-paths', {
        method: 'POST',
        headers: { authorization: `Bearer ${PATHS_TOKEN}` },
      }),
    );
    expect(post.status).toBe(401);
  });

  it('does not replace the admin token or the hub read token', async () => {
    const { trap } = makeTrap();
    const handler = createAdminHandler(trap, { token: TOKEN, pathsToken: PATHS_TOKEN });

    expect((await get(handler, '/api/sessions', TOKEN)).status).toBe(200);
    expect((await get(handler, '/api/sessions', PATHS_TOKEN)).status).toBe(401);
  });

  it('still accepts the hub read token on GET /api/*', async () => {
    const { trap } = makeTrap();
    const readToken = 'read-token-0123456789abcdef';
    const handler = createAdminHandler(trap, { token: TOKEN, readToken });
    expect((await get(handler, '/api/trap-paths', readToken)).status).toBe(200);
    expect((await get(handler, '/api/sessions', readToken)).status).toBe(200);
  });
});
