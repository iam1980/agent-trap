/**
 * Path patterns, trap-path matching and the startup route-collision check.
 *
 * Pattern syntax:
 *   /exact          exact match (a trailing slash is ignored)
 *   /prefix/*       the prefix itself and anything below it
 *   /file*          "*" inside a segment matches any characters except "/"
 *   /users/:id      ":param" matches exactly one segment (for app routes)
 */

export interface CompiledPattern {
  source: string;
  regex: RegExp;
}

function escapeRe(s: string): string {
  return s.replace(/[.+?^${}()|[\]\\]/g, '\\$&');
}

export function normalizePath(p: string): string {
  if (p.length > 1 && p.endsWith('/')) return p.replace(/\/+$/, '') || '/';
  return p;
}

function patternBody(source: string): string {
  const src = normalizePath(source);
  if (src.endsWith('/*')) return `${compileSegments(src.slice(0, -2))}(?:/.*)?`;
  return compileSegments(src);
}

export function compilePattern(source: string): CompiledPattern {
  return { source, regex: new RegExp(`^${patternBody(source)}/?$`, 'i') };
}

/**
 * One anchored regex (no flags) matching every pattern. Uses only syntax shared
 * by JS, PCRE (nginx) and RE2 (Caddy, Traefik); callers add case-insensitivity
 * (`~*` in nginx, `(?i)` in RE2).
 */
export function combinedRegexSource(patterns: readonly string[]): string {
  const bodies = [...new Set(patterns.map(patternBody))].sort();
  return `^(?:${bodies.join('|')})/?$`;
}

function compileSegments(p: string): string {
  return p
    .split('/')
    .map((seg) => {
      if (seg.startsWith(':')) return '[^/]+';
      return seg.split('*').map(escapeRe).join('[^/]*');
    })
    .join('/');
}

export class PathMatcher {
  private readonly compiled: CompiledPattern[];
  constructor(patterns: readonly string[]) {
    this.compiled = [...new Set(patterns)].map(compilePattern);
  }
  match(pathname: string): string | null {
    for (const c of this.compiled) if (c.regex.test(pathname)) return c.source;
    return null;
  }
  get patterns(): string[] {
    return this.compiled.map((c) => c.source);
  }
}

type Seg = { kind: 'lit'; value: string } | { kind: 'param' } | { kind: 'glob'; re: RegExp };

function toSegments(pattern: string): { segs: Seg[]; rest: boolean } {
  let p = normalizePath(pattern);
  let rest = false;
  if (p.endsWith('/*')) {
    rest = true;
    p = p.slice(0, -2);
  }
  const segs: Seg[] = p
    .split('/')
    .filter((s) => s !== '')
    .map((s): Seg => {
      if (s.startsWith(':')) return { kind: 'param' };
      if (s.includes('*'))
        return { kind: 'glob', re: new RegExp(`^${s.split('*').map(escapeRe).join('.*')}$`, 'i') };
      return { kind: 'lit', value: s.toLowerCase() };
    });
  return { segs, rest };
}

function segOverlap(a: Seg, b: Seg): boolean {
  if (a.kind === 'param' || b.kind === 'param') return true;
  if (a.kind === 'lit' && b.kind === 'lit') return a.value === b.value;
  if (a.kind === 'glob' && b.kind === 'lit') return a.re.test(b.value);
  if (a.kind === 'lit' && b.kind === 'glob') return b.re.test(a.value);
  return true; // glob vs glob: assume overlap (conservative)
}

/** True if some concrete path could match both patterns. */
export function patternsOverlap(a: string, b: string): boolean {
  const A = toSegments(a);
  const B = toSegments(b);
  const n = Math.min(A.segs.length, B.segs.length);
  for (let i = 0; i < n; i++) if (!segOverlap(A.segs[i]!, B.segs[i]!)) return false;
  if (A.segs.length === B.segs.length) return true;
  // Different lengths: overlap only if the shorter one has a rest-wildcard.
  return A.segs.length < B.segs.length ? A.rest : B.rest;
}

export interface RouteCollision {
  trap: string;
  app: string;
}

export function findCollisions(
  trapPatterns: readonly string[],
  appRoutes: readonly string[],
): RouteCollision[] {
  const out: RouteCollision[] = [];
  for (const t of trapPatterns)
    for (const a of appRoutes) if (patternsOverlap(t, a)) out.push({ trap: t, app: a });
  return out;
}

export class RouteCollisionError extends Error {
  constructor(public readonly collisions: RouteCollision[]) {
    super(
      'agent-trap: trap paths collide with application routes — refusing to start.\n' +
        collisions.map((c) => `  trap "${c.trap}" overlaps app route "${c.app}"`).join('\n') +
        '\nFix: add the trap pattern to paths.exclude, or move the maze via paths.mounts.',
    );
    this.name = 'RouteCollisionError';
  }
}

export function assertNoCollisions(
  trapPatterns: readonly string[],
  appRoutes: readonly string[],
): void {
  const c = findCollisions(trapPatterns, appRoutes);
  if (c.length) throw new RouteCollisionError(c);
}
