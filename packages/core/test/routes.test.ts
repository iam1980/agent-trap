import { describe, expect, it } from 'vitest';
import {
  PathMatcher,
  RouteCollisionError,
  createAgentTrap,
  findCollisions,
  patternsOverlap,
} from '../src/index.js';

describe('path matching', () => {
  const m = new PathMatcher(['/admin', '/admin/*', '/.env*', '/wp-login.php', '/.git/*']);
  it.each([
    ['/admin', '/admin'],
    ['/admin/', '/admin'],
    ['/admin/users/1', '/admin/*'],
    ['/.env', '/.env*'],
    ['/.env.production', '/.env*'],
    ['/WP-LOGIN.PHP', '/wp-login.php'],
    ['/.git/config', '/.git/*'],
  ])('%s matches %s', (path, pattern) => {
    expect(m.match(path)).toBe(pattern);
  });
  it.each(['/', '/administrator', '/about', '/.envy/x', '/git/config'])(
    '%s does not match',
    (p) => {
      expect(m.match(p)).toBeNull();
    },
  );
});

describe('route collision check', () => {
  it.each([
    ['/admin/*', '/admin', true],
    ['/admin/*', '/admin/users/:id', true],
    ['/admin', '/admin/*', true],
    ['/api/internal/*', '/api/:version/users', true],
    ['/login', '/login', true],
    ['/.env*', '/.env.local', true],
    ['/admin/*', '/administrator', false],
    ['/login', '/logout', false],
    ['/api/internal/*', '/api/public/*', false],
    ['/debug', '/debug/x', false],
  ])('%s vs %s → %s', (a, b, expected) => {
    expect(patternsOverlap(a, b)).toBe(expected);
  });

  it('fails fast at startup when trap paths collide with app routes', () => {
    expect(() =>
      createAgentTrap({ secret: 'x'.repeat(16), appRoutes: ['/login', '/admin/*'] }, { sinks: [] }),
    ).toThrow(RouteCollisionError);
    try {
      createAgentTrap({ secret: 'x'.repeat(16), appRoutes: ['/login'] }, { sinks: [] });
    } catch (e) {
      expect((e as RouteCollisionError).collisions.some((c) => c.app === '/login')).toBe(true);
    }
  });

  it('starts when colliding defaults are excluded and mounts moved', () => {
    const trap = createAgentTrap(
      {
        secret: 'x'.repeat(16),
        appRoutes: ['/login', '/admin/*', '/auth/*'],
        persona: 'spring',
        paths: {
          exclude: ['/login', '/admin', '/admin/*', '/admin/login'],
          mounts: { admin: '/ops-console', auth: '/sso' },
        },
      },
      { sinks: [] },
    );
    expect(trap.isTrapPath('/ops-console/users')).toBe(true);
    expect(trap.isTrapPath('/admin/users')).toBe(false);
    expect(trap.isTrapPath('/login')).toBe(false);
  });

  it('findCollisions reports nothing for disjoint sets', () => {
    expect(findCollisions(['/.env*', '/backup/*'], ['/', '/products/:id', '/cart'])).toEqual([]);
  });
});

describe('combinedRegexSource', () => {
  it('matches exactly what the PathMatcher matches', async () => {
    const { combinedRegexSource } = await import('../src/index.js');
    const trap = createAgentTrap({ secret: 'x'.repeat(16), persona: 'wordpress' }, { sinks: [] });
    const re = new RegExp(combinedRegexSource(trap.trapPatterns), 'i');
    const samples = [
      '/.env',
      '/.env.prod',
      '/.git/config',
      '/admin',
      '/admin/users/3',
      '/wp-login.php',
      '/actuator/env',
      '/internal/staff-portal',
      '/',
      '/about',
      '/administrator',
      '/products/1',
      '/api/openapi.json',
      '/api/v2/orders',
      '/xmlrpc.php',
    ];
    for (const p of samples) expect(re.test(p), p).toBe(trap.isTrapPath(p));
  });
});
