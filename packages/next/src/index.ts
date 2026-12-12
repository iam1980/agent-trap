/**
 * agent-trap for Next.js.
 *
 *   // proxy.ts (Next 16+) — or middleware.ts on older versions / Edge runtime
 *   import { agentTrapProxy } from '@agent-trap/next';
 *   export const proxy = agentTrapProxy({ secret: process.env.AGENT_TRAP_SECRET });
 *   export const config = { matcher: ['/((?!_next/static|_next/image|favicon.ico).*)'] };
 *
 * Trap paths get a Response; for everything else the handler returns undefined
 * and Next continues to your routes.
 */
import { sinksFromEnv } from '@agent-trap/sinks';
import {
  consoleJsonSink,
  createAgentTrap,
  type AgentTrap,
  type AgentTrapConfigInput,
  type AgentTrapDeps,
  type RequestMeta,
} from '@agent-trap/core';

export { RedisRestStorage } from './redis.js';
export type { RedisRestOptions } from './redis.js';

/**
 * Next cannot tell the trap which routes the app owns, so by default the maze
 * lives under "/_" prefixes (App Router folders starting with "_" are private
 * and can never be routes) and entry paths that apps commonly use are off.
 */
export const NEXT_SAFE_MOUNTS = {
  auth: '/_auth',
  admin: '/_admin',
  api: '/_api/internal',
  backup: '/_backup',
  debug: '/_debug',
  audit: '/_audit',
} as const;

export const NEXT_SAFE_EXCLUDES = [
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

export interface AgentTrapNextOptions extends AgentTrapDeps {
  /** Use the conservative path set described above (default true). */
  safeDefaults?: boolean;
  /**
   * Client IP. Default: first X-Forwarded-For entry, then X-Real-IP. That is
   * correct on Vercel and behind a proxy you control. If `next start` is
   * exposed directly, provide your own.
   */
  getClientIp?: (request: Request) => string;
  /** Return true to skip the trap entirely for a request. */
  skip?: (request: Request) => boolean;
  onError?: (err: unknown) => void;
}

export type NextLikeHandler = (request: Request, event?: unknown) => unknown;
export type AgentTrapProxy = ((request: Request) => Promise<Response | undefined>) & {
  trap: AgentTrap;
};

export function withSafeDefaults(config: AgentTrapConfigInput): AgentTrapConfigInput {
  return {
    ...config,
    paths: {
      ...(config.paths ?? {}),
      mounts: { ...NEXT_SAFE_MOUNTS, ...(config.paths?.mounts ?? {}) },
      exclude: [...NEXT_SAFE_EXCLUDES, ...(config.paths?.exclude ?? [])],
    },
  };
}

export function defaultClientIp(request: Request): string {
  const xff = request.headers.get('x-forwarded-for');
  if (xff) return xff.split(',')[0]!.trim();
  return request.headers.get('x-real-ip')?.trim() || '0.0.0.0';
}

export function agentTrapProxy(
  config: AgentTrapConfigInput = {},
  options: AgentTrapNextOptions = {},
): AgentTrapProxy {
  const { safeDefaults = true, getClientIp = defaultClientIp, skip, onError, ...deps } = options;
  // Read through globalThis: works in Node and Edge runtimes without Node typings.
  const env =
    (globalThis as { process?: { env?: Record<string, string | undefined> } }).process?.env ?? {};
  const trap = createAgentTrap(safeDefaults ? withSafeDefaults(config) : config, {
    ...deps,
    sinks: deps.sinks ?? [consoleJsonSink(), ...sinksFromEnv(env)],
  });
  const report = onError ?? ((e: unknown) => console.error('agent-trap:', e));

  const handler = async (request: Request): Promise<Response | undefined> => {
    if (skip?.(request)) return undefined;
    try {
      const meta: RequestMeta = { ip: getClientIp(request) };
      const out = await trap.handle(request.clone(), meta);
      return out ?? undefined;
    } catch (e) {
      report(e); // fail open
      return undefined;
    }
  };
  return Object.assign(handler, { trap });
}

/** Compose with an existing middleware/proxy function: the trap answers first. */
export function withAgentTrap<H extends NextLikeHandler>(
  next: H,
  config: AgentTrapConfigInput = {},
  options: AgentTrapNextOptions = {},
): ((request: Request, event?: unknown) => Promise<unknown>) & { trap: AgentTrap } {
  const trapHandler = agentTrapProxy(config, options);
  const composed = async (request: Request, event?: unknown) =>
    (await trapHandler(request)) ?? next(request, event);
  return Object.assign(composed, { trap: trapHandler.trap });
}

/** Alias for Next ≤15 naming. */
export const agentTrapMiddleware = agentTrapProxy;
