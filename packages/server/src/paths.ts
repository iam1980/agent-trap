/**
 * Which trap paths to use when sharing a domain with a real app.
 *
 *   pathProfile "full"   : every trap path (decoy host: nothing else on the domain)
 *   pathProfile "shared" : conservative set, maze under "/_" (app routes unknown)
 *   pathProfile "auto"   : probe the app (server.appUrl or server.upstream) and keep
 *                          every trap path it does not serve; "full" without an app URL
 */
import {
  applyProbe,
  createAgentTrap,
  parseConfig,
  probeCandidates,
  sharedSiteProfile,
  type AgentTrapConfig,
  type AgentTrapConfigInput,
} from '@agent-trap/core';

export interface ProbeOptions {
  fetch?: typeof fetch;
  timeoutMs?: number;
  log?: (msg: string) => void;
}

/** Paths whose presence on the real app is itself a security problem worth flagging. */
const DANGEROUS = ['/.env', '/.git', '/.git/config', '/phpinfo.php', '/server-status', '/actuator'];

async function status(url: string, f: typeof fetch, timeoutMs: number): Promise<number> {
  const res = await f(url, {
    method: 'GET',
    redirect: 'manual',
    headers: { 'user-agent': 'agent-trap-probe/1', 'x-agent-trap-probe': '1' },
    signal: AbortSignal.timeout(timeoutMs),
  });
  await res.body?.cancel();
  return res.status;
}

/** Probe the real app; returns the adjusted config, or the shared profile if probing is impossible. */
export async function probeApp(
  core: AgentTrapConfigInput,
  appUrl: string,
  opts: ProbeOptions = {},
): Promise<{ config: AgentTrapConfigInput; summary: string }> {
  const f = opts.fetch ?? fetch;
  const timeoutMs = opts.timeoutMs ?? 5000;
  const base = appUrl.replace(/\/+$/, '');
  const fallback = (why: string) => ({
    config: sharedSiteProfile(core),
    summary: `could not probe ${new URL(base).origin} (${why}); using the conservative shared-site path set`,
  });
  try {
    // An app that answers everything (SPA fallback, catch-all) cannot be probed.
    const nonsense = await status(
      `${base}/__agent_trap_probe_${Math.random().toString(36).slice(2)}`,
      f,
      timeoutMs,
    );
    if (nonsense !== 404 && nonsense !== 410)
      return fallback(`it answers ${nonsense} for unknown paths`);
    const probeCore = parseConfig({ ...core, secret: 'probe-only-secret-xxxxxxxx' });
    const trap = createAgentTrap(probeCore, { sinks: [], warn: () => undefined });
    const cands = probeCandidates(trap.trapPatterns, probeCore.paths.mounts);
    const owned = new Set<string>();
    await Promise.all(
      cands.map(async (c) => {
        const s = await status(`${base}${c.probe}`, f, timeoutMs);
        if (s !== 404 && s !== 410) owned.add(c.probe);
      }),
    );
    const { config, excluded, moved } = applyProbe(core, cands, (p) => owned.has(p));
    for (const p of DANGEROUS)
      if (owned.has(p))
        opts.log?.(
          `agent-trap: WARNING your app answers ${p} — check it is not exposing something real`,
        );
    const parts = [`probed ${cands.length} paths on ${new URL(base).origin}`];
    parts.push(
      excluded.length
        ? `left to the app: ${[...owned].sort().join(', ')}`
        : 'the app serves none of them: full trap surface',
    );
    if (moved.length) parts.push(`maze moved: ${moved.join(', ')}`);
    return { config, summary: parts.join('; ') };
  } catch (e) {
    return fallback((e as Error).message);
  }
}

export type PathProfile = 'auto' | 'full' | 'shared';

/** Resolve the core config for the chosen profile (see module comment). */
export async function resolvePaths(
  core: AgentTrapConfig,
  profile: PathProfile,
  appUrl: string | undefined,
  opts: ProbeOptions = {},
): Promise<{ config: AgentTrapConfigInput; summary: string }> {
  if (profile === 'full') return { config: core, summary: 'full trap path set' };
  if (profile === 'shared')
    return { config: sharedSiteProfile(core), summary: 'conservative shared-site path set' };
  if (!appUrl) return { config: core, summary: 'full trap path set (decoy host)' };
  return probeApp(core, appUrl, opts);
}
