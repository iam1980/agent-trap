/**
 * Server configuration: one file (`agent-trap.config.json|yaml|yml`) holding
 * the core config plus a `server:` section, with env-var overrides.
 */
import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { applyEnvOverrides, parseConfig, type AgentTrapConfig } from '@agent-trap/core';
import { parse as parseYaml } from 'yaml';
import { sinkSpecSchema, specsFromEnv } from '@agent-trap/sinks';
import { z } from 'zod';

/** Loopback + RFC 1918 + ULA: typical reverse-proxy / container-network peers. */
export const DEFAULT_TRUSTED_PROXIES = [
  '127.0.0.0/8',
  '::1/128',
  '10.0.0.0/8',
  '172.16.0.0/12',
  '192.168.0.0/16',
  'fc00::/7',
];

export const serverSchema = z
  .object({
    port: z.number().int().min(0).max(65535).default(8080),
    host: z.string().default('0.0.0.0'),
    /** Max concurrent connections on the trap port (slow drip holds sockets). */
    maxConnections: z.number().int().positive().default(5000),
    admin: z
      .object({
        enabled: z.boolean().default(true),
        port: z.number().int().min(0).max(65535).default(9090),
        host: z.string().default('0.0.0.0'),
        /** Bearer token for the admin API. Strongly recommended. */
        token: z.string().min(16).optional(),
        /** Read-only token for the optional fleet hub (GET /api/* only). Generated if unset. */
        hubToken: z.string().min(16).optional(),
        /** Token that may only GET /api/trap-paths (for a reverse proxy). */
        pathsToken: z.string().min(16).optional(),
      })
      .strict()
      .default({}),
    /**
     * Optional real application. When set, non-trap requests are proxied to it,
     * so agent-trap can sit in front of the app instead of behind a proxy.
     */
    upstream: z.string().url().optional(),
    /**
     * Which trap paths to serve. "auto" (default): probe the real app at
     * `appUrl`/`upstream` and keep every trap path it does not serve, or the full
     * set when there is no app (decoy host). "shared": conservative set for an app
     * that cannot be probed. "full": everything.
     */
    pathProfile: z.enum(['auto', 'full', 'shared']).default('auto'),
    /** The real app's URL, for probing only (when a reverse proxy does the routing). */
    appUrl: z.string().url().optional(),
    /** Peers whose X-Forwarded-For / X-Real-IP / TLS headers are believed. */
    trustProxy: z.array(z.string()).default(DEFAULT_TRUSTED_PROXIES),
    storage: z
      .object({
        type: z.enum(['sqlite', 'memory']).default('sqlite'),
        /** Defaults to <dataDir>/agent-trap.db */
        path: z.string().optional(),
        retentionDays: z.number().positive().default(30),
      })
      .strict()
      .default({}),
    /** Directory for the database and the generated secret. */
    dataDir: z.string().default('./data'),
    /** Log every event as JSON to stdout. */
    logEvents: z.boolean().default(true),
    /** This sensor's name in SIEM records (default: the machine's hostname). */
    sensorName: z.string().min(1).max(100).optional(),
    /** Alert/event sinks (also configurable with AGENT_TRAP_*_WEBHOOK_URL etc.). */
    sinks: z.array(sinkSpecSchema).default([]),
    dashboard: z
      .object({
        /** Serve the read-only dashboard on the admin port. */
        enabled: z.boolean().default(true),
        /** Public URL of the dashboard, used for links in alerts. */
        url: z.string().url().optional(),
      })
      .strict()
      .default({}),
  })
  .strict();

export type ServerConfig = z.output<typeof serverSchema>;

export interface LoadedConfig {
  core: AgentTrapConfig;
  server: ServerConfig;
  /** True when trustProxy was set explicitly (file or env), not left at its default. */
  trustProxyExplicit: boolean;
  /** Config file used, if any. */
  file?: string;
}

const CANDIDATES = ['agent-trap.config.json', 'agent-trap.config.yaml', 'agent-trap.config.yml'];

export function findConfigFile(cwd: string, explicit?: string): string | undefined {
  if (explicit) {
    const p = resolve(cwd, explicit);
    if (!existsSync(p)) throw new Error(`agent-trap: config file not found: ${p}`);
    return p;
  }
  for (const c of CANDIDATES) {
    const p = resolve(cwd, c);
    if (existsSync(p)) return p;
  }
  return undefined;
}

export function readConfigFile(path: string): Record<string, unknown> {
  const text = readFileSync(path, 'utf8');
  if (path.endsWith('.ts') || path.endsWith('.js'))
    throw new Error(
      'agent-trap: the standalone server reads JSON or YAML config; export your TS config to JSON.',
    );
  const data: unknown = path.endsWith('.json') ? JSON.parse(text) : parseYaml(text);
  if (data === null || data === undefined) return {};
  if (typeof data !== 'object' || Array.isArray(data))
    throw new Error(`agent-trap: ${path} must contain an object`);
  return data as Record<string, unknown>;
}

export function loadConfig(
  opts: {
    cwd?: string;
    file?: string;
    env?: Record<string, string | undefined>;
    overrides?: Record<string, unknown>;
  } = {},
): LoadedConfig {
  const env = opts.env ?? process.env;
  const cwd = opts.cwd ?? process.cwd();
  const file = findConfigFile(cwd, opts.file ?? env.AGENT_TRAP_CONFIG);
  const raw = { ...(file ? readConfigFile(file) : {}), ...(opts.overrides ?? {}) };
  const merged = applyEnvOverrides(raw, env);
  const { server: serverRaw = {}, ...coreRaw } = merged as { server?: Record<string, unknown> };
  const s = structuredClone(serverRaw) as Record<string, unknown>;
  const sub = (k: string) => (s[k] ??= {}) as Record<string, unknown>;
  const num = (v: string) => Number(v);
  const csv = (v: string) =>
    v
      .split(',')
      .map((x) => x.trim())
      .filter(Boolean);
  const set = (name: string, apply: (v: string) => void) => {
    const v = env[name];
    if (v !== undefined && v !== '') apply(v);
  };
  set('AGENT_TRAP_PORT', (v) => (s.port = num(v)));
  set('PORT', (v) => (s.port ??= num(v)));
  set('AGENT_TRAP_HOST', (v) => (s.host = v));
  set('AGENT_TRAP_ADMIN_PORT', (v) => (sub('admin').port = num(v)));
  set('AGENT_TRAP_ADMIN_TOKEN', (v) => (sub('admin').token = v));
  set('AGENT_TRAP_HUB_TOKEN', (v) => (sub('admin').hubToken = v));
  set('AGENT_TRAP_PATHS_TOKEN', (v) => (sub('admin').pathsToken = v));
  set('AGENT_TRAP_ADMIN_ENABLED', (v) => (sub('admin').enabled = /^(1|true|yes|on)$/i.test(v)));
  set('AGENT_TRAP_UPSTREAM', (v) => (s.upstream = v));
  set('AGENT_TRAP_APP_URL', (v) => (s.appUrl = v));
  set('AGENT_TRAP_PATH_PROFILE', (v) => (s.pathProfile = v));
  set('AGENT_TRAP_TRUST_PROXY', (v) => (s.trustProxy = csv(v)));
  set('AGENT_TRAP_STORAGE', (v) => (sub('storage').type = v));
  set('AGENT_TRAP_DB_PATH', (v) => (sub('storage').path = v));
  set('AGENT_TRAP_RETENTION_DAYS', (v) => (sub('storage').retentionDays = num(v)));
  set('AGENT_TRAP_DATA_DIR', (v) => (s.dataDir = v));
  set('AGENT_TRAP_DASHBOARD_URL', (v) => (sub('dashboard').url = v));
  set('AGENT_TRAP_DASHBOARD', (v) => (sub('dashboard').enabled = /^(1|true|yes|on)$/i.test(v)));
  set('AGENT_TRAP_LOG_EVENTS', (v) => (s.logEvents = /^(1|true|yes|on)$/i.test(v)));
  set('AGENT_TRAP_SENSOR_NAME', (v) => (s.sensorName = v));

  // Sinks from env vars are appended to the ones in the config file.
  s.sinks = [...((s.sinks as unknown[] | undefined) ?? []), ...specsFromEnv(env)];
  // Explicitly configured proxies are trusted for allowlisting too (see allowlist.trustForwardedIp).
  const trustProxyExplicit = s.trustProxy !== undefined;
  const server = serverSchema.parse(s);
  const core = parseConfig(coreRaw);
  return { core, server, trustProxyExplicit, ...(file ? { file } : {}) };
}
