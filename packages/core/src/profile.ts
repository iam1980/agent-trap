/**
 * Path profiles for when the trap shares a domain with a real application.
 *
 * - Decoy host (nothing else on the domain): use the full default path set.
 * - Shared site, app routes unknown (Next.js, proxy snippets): `sharedSiteProfile`
 *   moves the maze under "/_" prefixes and drops entry paths real apps often use.
 * - Shared site, app reachable (upstream mode, `snippet --app-url`): probe the app
 *   and keep every trap path it does not serve (`probeCandidates` + `applyProbe`).
 */
import type { AgentTrapConfigInput } from './config.js';
import { normalizePath } from './routes.js';

export const SHARED_SITE_MOUNTS = {
  auth: '/_auth',
  admin: '/_admin',
  api: '/_api/internal',
  backup: '/_backup',
  debug: '/_debug',
  audit: '/_audit',
  vendor: '/_vendor',
} as const;

/** Entry paths a real app commonly owns. */
export const SHARED_SITE_EXCLUDES = [
  '/login',
  '/admin',
  '/admin/*',
  '/admin/login',
  '/console',
  '/console/*',
  '/internal/*',
  '/graphql',
  '/mcp',
  '/config.json',
];

type Mounts = Record<keyof typeof SHARED_SITE_MOUNTS, string>;

/** Default mounts (see config.ts): only these are relocated; custom mounts are kept. */
const DEFAULT_MOUNTS: Mounts = {
  auth: '/auth',
  admin: '/admin',
  api: '/api/internal',
  backup: '/backup',
  debug: '/debug',
  audit: '/audit',
  vendor: '/vendor',
};

export function sharedSiteProfile(config: AgentTrapConfigInput): AgentTrapConfigInput {
  const given = (config.paths?.mounts ?? {}) as Partial<Mounts>;
  const mounts = Object.fromEntries(
    (Object.keys(SHARED_SITE_MOUNTS) as (keyof Mounts)[]).map((k) => {
      const v = given[k];
      return [k, v === undefined || v === DEFAULT_MOUNTS[k] ? SHARED_SITE_MOUNTS[k] : v];
    }),
  ) as Mounts;
  return {
    ...config,
    paths: {
      ...(config.paths ?? {}),
      mounts,
      exclude: [...SHARED_SITE_EXCLUDES, ...(config.paths?.exclude ?? [])],
    },
  };
}

export interface ProbeCandidate {
  /** Path to request on the real app. */
  probe: string;
  /** Trap patterns that are dropped if the app serves `probe`. */
  patterns: string[];
  /** Maze mount that must move if the app serves `probe`. */
  mount?: keyof Mounts;
}

/** One probe per trap pattern root (globs inside a segment are skipped). */
export function probeCandidates(trapPatterns: readonly string[], mounts: Mounts): ProbeCandidate[] {
  const byProbe = new Map<string, ProbeCandidate>();
  for (const p of trapPatterns) {
    const root = normalizePath(p.endsWith('/*') ? p.slice(0, -2) : p);
    if (root.includes('*') || root === '/') continue;
    const c = byProbe.get(root) ?? { probe: root, patterns: [] };
    c.patterns.push(p);
    byProbe.set(root, c);
  }
  for (const [name, m] of Object.entries(mounts) as [keyof Mounts, string][]) {
    const c = byProbe.get(normalizePath(m));
    if (c) c.mount = name;
  }
  return [...byProbe.values()];
}

/**
 * Adjust a config after probing: drop every pattern the app serves, and move
 * a maze mount the app owns to its "/_" counterpart. Returns the new config
 * and what changed (for logging).
 */
export function applyProbe(
  config: AgentTrapConfigInput,
  candidates: readonly ProbeCandidate[],
  appServes: (probe: string) => boolean,
): { config: AgentTrapConfigInput; excluded: string[]; moved: string[] } {
  const excluded: string[] = [];
  const moved: string[] = [];
  const mounts: Partial<Mounts> = { ...(config.paths?.mounts ?? {}) };
  for (const c of candidates) {
    if (!appServes(c.probe)) continue;
    excluded.push(...c.patterns);
    if (c.mount) {
      mounts[c.mount] = SHARED_SITE_MOUNTS[c.mount];
      moved.push(`${c.probe} → ${SHARED_SITE_MOUNTS[c.mount]}`);
    }
  }
  return {
    config: {
      ...config,
      paths: {
        ...(config.paths ?? {}),
        mounts,
        exclude: [...(config.paths?.exclude ?? []), ...excluded],
      },
    },
    excluded,
    moved,
  };
}
