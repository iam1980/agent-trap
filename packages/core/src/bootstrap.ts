/**
 * One-call setup shared by the framework adapters (Express, Next.js, Workers):
 * env overrides, zero-config persistence (Node), metrics, and the dashboard.
 *
 * The goal is that `app.use(agentTrap())` with no options is a complete,
 * durable install: sessions and canaries survive restarts, and the owner gets
 * a dashboard URL and password on first start.
 */
import { createAdminHandler, defaultDashboardPath, type AdminHandler } from './admin/handler.js';
import { Metrics } from './admin/metrics.js';
import { applyEnvOverrides, type AgentTrapConfigInput } from './config.js';
import { createAgentTrap, type AgentTrap, type AgentTrapDeps } from './engine.js';
import { loadPersistedState } from './node.js';
import type { EventSink } from './types.js';

export interface BootstrapOptions extends Omit<AgentTrapDeps, 'sinks'> {
  /**
   * Where to keep the secret, admin token and SQLite database (Node only).
   * Default ".agent-trap" in the working directory; false = memory only.
   * Silently falls back to memory where there is no writable disk (serverless, Workers).
   */
  dataDir?: string | false;
  /** Dashboard on the site itself: true (default), false, or a custom path/token. */
  dashboard?: boolean | { path?: string; token?: string };
  /** AGENT_TRAP_* variables (secret, persona, admin token, hub token...). */
  env?: Record<string, string | undefined>;
  /** Event sinks (adapters pass stdout + env-configured sinks). */
  sinks?: EventSink[];
}

export interface Bootstrapped {
  trap: AgentTrap;
  metrics: Metrics;
  /** Serves the dashboard/API under `dashboardPath`; undefined when disabled (no token). */
  admin?: AdminHandler;
  dashboardPath?: string;
  /** True for the dashboard path and everything below it. */
  isDashboardPath(pathname: string): boolean;
  /** Human-readable startup lines (secret/token locations, dashboard URL). */
  banner: string[];
  /** The effective config (env overrides applied, secret not included). */
  config: AgentTrapConfigInput;
  /** Rebuild the trap with a changed config, keeping secret, storage, sinks and dashboard. */
  reconfigure(transform: (config: AgentTrapConfigInput) => AgentTrapConfigInput): Bootstrapped;
}

/** The DNS names a trap is served at (AGENT_TRAP_PUBLIC_HOSTS, comma-separated), for the hub. */
export function publicHostsOf(value: string | undefined): string[] {
  return (value ?? '')
    .split(',')
    .map((h) => h.trim().toLowerCase())
    .filter((h) => /^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$/.test(h))
    .slice(0, 32);
}

export function bootstrap(
  config: AgentTrapConfigInput = {},
  opts: BootstrapOptions = {},
): Bootstrapped {
  const { dataDir = '.agent-trap', dashboard = true, env = {}, sinks, ...deps } = opts;
  const cfg = applyEnvOverrides(config as Record<string, unknown>, env) as AgentTrapConfigInput;
  const banner: string[] = [];

  const state =
    dataDir === false
      ? { created: [] as string[] }
      : loadPersistedState(dataDir, { storage: !deps.storage });
  const persisted = 'dir' in state && state.dir ? state : undefined;
  const secret = cfg.secret ?? persisted?.secret;
  const storage = deps.storage ?? persisted?.storage;

  const metrics = new Metrics();
  const allSinks = sinks ? [metrics.sink(), ...sinks] : undefined;
  const makeTrap = (c: AgentTrapConfigInput) =>
    createAgentTrap(
      { ...c, ...(secret ? { secret } : {}) },
      {
        ...deps,
        ...(storage ? { storage } : {}),
        ...(allSinks ? { sinks: allSinks } : {}),
        warn: deps.warn ?? ((m) => banner.push(m)),
      },
    );
  const trap = makeTrap(cfg);

  const dash = typeof dashboard === 'object' ? dashboard : {};
  const token = dash.token ?? env.AGENT_TRAP_ADMIN_TOKEN ?? persisted?.adminToken;
  const enabled = dashboard !== false && !!token;
  const dashboardPath = enabled
    ? (dash.path ?? env.AGENT_TRAP_DASHBOARD_PATH ?? defaultDashboardPath(trap)).replace(/\/+$/, '')
    : undefined;
  // Read-only API token for the optional fleet hub (GET /api/* only).
  const readToken = env.AGENT_TRAP_HUB_TOKEN ?? persisted?.hubToken;
  const publicHosts = publicHostsOf(env.AGENT_TRAP_PUBLIC_HOSTS);
  const makeAdmin = (t: AgentTrap) =>
    enabled
      ? createAdminHandler(t, {
          token: token!,
          metrics,
          basePath: dashboardPath!,
          ...(publicHosts.length ? { health: () => ({ publicHosts }) } : {}),
          ...(readToken && readToken.length >= 16 ? { readToken } : {}),
        })
      : undefined;
  const admin = makeAdmin(trap);

  const where = persisted
    ? `${persisted.dir}`
    : 'memory (no writable data dir: sessions reset on restart)';
  banner.unshift(
    `agent-trap: active — persona=${trap.config.persona}, ${trap.trapPatterns.length} trap paths, data in ${where}`,
  );
  if (dashboardPath) {
    const pw =
      persisted?.created.includes('adminToken') && !dash.token && !env.AGENT_TRAP_ADMIN_TOKEN
        ? `password: ${token} (shown once; saved in ${persisted.dir}/admin-token)`
        : persisted && !dash.token && !env.AGENT_TRAP_ADMIN_TOKEN
          ? `password in ${persisted.dir}/admin-token`
          : 'password: your AGENT_TRAP_ADMIN_TOKEN';
    banner.push(`agent-trap: dashboard → ${dashboardPath}/  (user: anything, ${pw})`);
  } else if (dashboard !== false) {
    banner.push('agent-trap: dashboard disabled — set AGENT_TRAP_ADMIN_TOKEN to enable it');
  }

  const isDashboardPath = (p: string) =>
    !!dashboardPath && (p === dashboardPath || p.startsWith(`${dashboardPath}/`));
  const assemble = (t: AgentTrap, c: AgentTrapConfigInput): Bootstrapped => {
    const a = makeAdmin(t);
    return {
      trap: t,
      metrics,
      config: c,
      ...(a ? { admin: a } : {}),
      ...(dashboardPath ? { dashboardPath } : {}),
      isDashboardPath,
      banner,
      // Same secret, storage, sinks, metrics and dashboard: only the trap paths change.
      reconfigure: (transform) => {
        const next = transform(c);
        return assemble(makeTrap(next), next);
      },
    };
  };
  void admin;
  return assemble(trap, cfg);
}
