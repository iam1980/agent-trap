/**
 * agent-trap for Cloudflare Workers and other fetch-handler runtimes.
 *
 * Cloudflare (route in front of your origin):
 *
 *   import { agentTrapWorker, D1Storage } from '@agent-trap/worker';
 *   export default agentTrapWorker({ storage: (env) => new D1Storage(env.AGENT_TRAP_DB) });
 *
 * Non-trap requests go to `fallback` (default: `fetch(request)`, i.e. your origin).
 * Worker env vars such as AGENT_TRAP_SECRET or AGENT_TRAP_PERSONA override the config.
 */
import { sinksFromEnv } from '@agent-trap/sinks';
import {
  bootstrap,
  consoleJsonSink,
  type Bootstrapped,
  createAgentTrap,
  type AgentTrap,
  type AgentTrapConfigInput,
  type AgentTrapDeps,
  type EventSink,
  type RequestMeta,
  type TrapStorage,
} from '@agent-trap/core';

export { D1Storage, KVStorage } from './storage.js';
export type { D1DatabaseLike, KVNamespaceLike } from './storage.js';

export interface ExecutionContextLike {
  waitUntil(p: Promise<unknown>): void;
}

export interface AgentTrapWorkerOptions<Env> {
  /** Config object, or a function of the Worker env. String env vars are applied on top. */
  config?: AgentTrapConfigInput | ((env: Env) => AgentTrapConfigInput);
  /** Data older than this is deleted by the `scheduled` handler (default 30). */
  retentionDays?: number;
  /** Storage factory. Default: in-memory (per isolate — use D1 in production). */
  storage?: (env: Env) => TrapStorage;
  sinks?: (env: Env) => EventSink[];
  /** Client IP + TLS hints. Default: Cloudflare's cf-connecting-ip and request.cf. */
  getClientInfo?: (request: Request, env: Env) => RequestMeta;
  /** Handles non-trap requests. Default: fetch(request) (pass through to origin). */
  fallback?: (
    request: Request,
    env: Env,
    ctx?: ExecutionContextLike,
  ) => Response | Promise<Response>;
  /** Extra engine deps (clock, sleep, DNS resolver…). */
  deps?: Omit<AgentTrapDeps, 'storage' | 'sinks'>;
}

interface CfProperties {
  tlsVersion?: string;
  tlsCipher?: string;
  asn?: number;
  asOrganization?: string;
  country?: string;
  botManagement?: { ja3Hash?: string; ja4?: string; score?: number; verifiedBot?: boolean };
}

/** Cloudflare: cf-connecting-ip is set by the edge and cannot be spoofed by the client. */
export function cloudflareClientInfo(request: Request): RequestMeta {
  const cf = (request as Request & { cf?: CfProperties }).cf;
  const ip = request.headers.get('cf-connecting-ip') ?? '0.0.0.0';
  const meta: RequestMeta = { ip };
  if (cf) {
    const tls: NonNullable<RequestMeta['tls']> = {};
    if (cf.tlsVersion) tls.version = cf.tlsVersion;
    if (cf.tlsCipher) tls.cipher = cf.tlsCipher;
    if (cf.botManagement?.ja3Hash) tls.ja3 = cf.botManagement.ja3Hash;
    if (cf.botManagement?.ja4) tls.ja4 = cf.botManagement.ja4;
    if (Object.keys(tls).length) meta.tls = tls;
    meta.extra = {
      asn: cf.asn,
      asOrganization: cf.asOrganization,
      country: cf.country,
      cfBotScore: cf.botManagement?.score,
    };
  }
  return meta;
}

function stringEnv(env: unknown, prefix = 'AGENT_TRAP'): Record<string, string> {
  const out: Record<string, string> = {};
  if (env && typeof env === 'object')
    for (const [k, v] of Object.entries(env))
      if (typeof v === 'string' && k.startsWith(prefix)) out[k] = v;
  return out;
}

export interface AgentTrapWorker<Env> {
  fetch(request: Request, env: Env, ctx?: ExecutionContextLike): Promise<Response>;
  /** Cron trigger handler: prunes storage that supports it (D1Storage). */
  scheduled(event: unknown, env: Env, ctx?: ExecutionContextLike): Promise<void>;
  /** The engine for this env (created on first use), e.g. for lookups. */
  getTrap(env: Env): AgentTrap;
}

export function agentTrapWorker<Env = Record<string, unknown>>(
  options: AgentTrapWorkerOptions<Env> = {},
): AgentTrapWorker<Env> {
  let boot: Bootstrapped | undefined;
  const getBoot = (env: Env): Bootstrapped => {
    if (boot) return boot;
    const base =
      typeof options.config === 'function' ? options.config(env) : (options.config ?? {});
    boot = bootstrap(base, {
      ...(options.deps ?? {}),
      dataDir: false, // no disk on Workers: use D1/KV via `storage`
      env: stringEnv(env), // AGENT_TRAP_* (secret, persona, AGENT_TRAP_ADMIN_TOKEN enables the dashboard)
      ...(options.storage ? { storage: options.storage(env) } : {}),
      // Default sinks: Workers logs plus any configured by env (AGENT_TRAP_*_WEBHOOK_URL, OTEL_*).
      sinks: options.sinks
        ? options.sinks(env)
        : [consoleJsonSink(), ...sinksFromEnv({ ...stringEnv(env, 'OTEL_'), ...stringEnv(env) })],
    });
    return boot;
  };
  const getTrap = (env: Env): AgentTrap => getBoot(env).trap;
  const fallback = options.fallback ?? ((request: Request) => fetch(request));
  const clientInfo = options.getClientInfo ?? cloudflareClientInfo;

  return {
    getTrap,
    async scheduled(_event, env) {
      const storage = getTrap(env).storage as Partial<{
        prune(now: number, retentionMs: number): Promise<void>;
      }>;
      if (typeof storage.prune === 'function')
        await storage.prune(Date.now(), (options.retentionDays ?? 30) * 86_400_000);
    },
    async fetch(request, env, ctx) {
      let out: Response | null = null;
      try {
        const meta = clientInfo(request, env);
        // Alert deliveries continue after the response instead of delaying it.
        if (ctx) meta.waitUntil = (p) => ctx.waitUntil(p);
        const b = getBoot(env);
        if (b.admin && b.isDashboardPath(new URL(request.url).pathname))
          return await b.admin(request);
        out = await b.trap.handle(b.trap.requestForTrap(request), meta);
      } catch (e) {
        console.error('agent-trap:', e); // fail open: never break the site
      }
      return out ?? fallback(request, env, ctx);
    },
  };
}

/**
 * Generic fetch handler for Deno, Bun, Lambda@Edge-style runtimes. You must
 * supply the client IP: the runtime knows it, request headers can be spoofed.
 *
 *   Deno.serve((req, info) => handler(req, { ip: info.remoteAddr.hostname }));
 *   Bun.serve({ fetch: (req, server) => handler(req, { ip: server.requestIP(req)?.address ?? '' }) });
 */
export function createFetchHandler(
  options: Omit<
    AgentTrapWorkerOptions<undefined>,
    'getClientInfo' | 'config' | 'storage' | 'sinks'
  > & {
    config?: AgentTrapConfigInput;
    storage?: TrapStorage;
    sinks?: EventSink[];
  } = {},
): ((request: Request, meta: RequestMeta) => Promise<Response>) & { trap: AgentTrap } {
  const trap = createAgentTrap(options.config ?? {}, {
    ...(options.deps ?? {}),
    ...(options.storage ? { storage: options.storage } : {}),
    ...(options.sinks ? { sinks: options.sinks } : {}),
  });
  const fallback = options.fallback ?? (() => new Response('Not Found\n', { status: 404 }));
  const handler = async (request: Request, meta: RequestMeta) => {
    let out: Response | null = null;
    try {
      out = await trap.handle(trap.requestForTrap(request), meta);
    } catch (e) {
      console.error('agent-trap:', e);
    }
    return out ?? fallback(request, undefined);
  };
  return Object.assign(handler, { trap });
}
