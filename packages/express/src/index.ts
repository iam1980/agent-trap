/**
 * agent-trap middleware for Express 4/5 and Connect.
 *
 *   app.use(agentTrap({ secret: process.env.AGENT_TRAP_SECRET }));
 *
 * Mount it early. Trap paths are answered by the trap, everything else falls
 * through with next(). Before answering, the middleware asks the app's own
 * router whether a real route matches the path, and steps aside if one does.
 * A real route is never shadowed, even when a trap pattern overlaps it.
 */
import type { IncomingMessage, ServerResponse } from 'node:http';
import type { TLSSocket } from 'node:tls';
import { sinksFromEnv } from '@agent-trap/sinks';
import {
  applyProbe,
  bootstrap,
  parseConfig,
  probeCandidates,
  consoleJsonSink,
  type BootstrapOptions,
  type AgentTrap,
  type AgentTrapConfigInput,
  type RequestMeta,
} from '@agent-trap/core';

export interface AgentTrapMiddlewareOptions extends Omit<BootstrapOptions, 'env'> {
  /** Client IP. Default: req.ip (honours Express "trust proxy"), else the socket peer. */
  getClientIp?: (req: IncomingMessage) => string;
  /**
   * Skip trap paths that one of the app's routes would handle (Express only).
   * Default true.
   */
  respectAppRoutes?: boolean;
  /** Called when a trap error is swallowed (requests then fall through to the app). */
  onError?: (err: unknown) => void;
  /** Where startup lines go (dashboard URL, data dir). Default console.log; false = silent. */
  log?: ((msg: string) => void) | false;
}

type Next = (err?: unknown) => void;

export type AgentTrapMiddleware = {
  /** Where the dashboard is served on this app (when enabled). */
  dashboardPath?: string;
} & ((req: IncomingMessage, res: ServerResponse, next: Next) => void) & {
    trap: AgentTrap;
  };

const HOP_BY_HOP = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-connection',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
]);

/** Express/Connect request with the optional fields we use. */
interface ExpressLikeRequest extends IncomingMessage {
  ip?: string;
  protocol?: string;
  originalUrl?: string;
  body?: unknown;
  _body?: boolean;
  app?: unknown;
}

// --- route discovery --------------------------------------------------------

interface Layer {
  /** Express 4: returns boolean and sets layer.path. Express 5: returns a match object or false. */
  match?: (path: string) => boolean | { path?: string } | null | undefined;
  path?: string;
  route?: unknown;
  handle?: unknown;
}

type StackOwner = { stack?: unknown; _router?: { stack?: unknown } };

function stackOf(v: unknown): Layer[] | undefined {
  return Array.isArray(v) ? (v as Layer[]) : undefined;
}

/** Router stack of an app or sub-app. Express 4: app._router; Express 5: app.router (a function). */
function routerStack(app: unknown): Layer[] | undefined {
  if (!app || (typeof app !== 'object' && typeof app !== 'function')) return undefined;
  const a = app as StackOwner;
  const v4 = stackOf(a._router?.stack);
  if (v4) return v4;
  try {
    // Express 4 throws on app.router access; Express 5 exposes the Router here.
    const r = (app as { router?: StackOwner }).router;
    return r ? stackOf(r.stack) : undefined;
  } catch {
    return undefined;
  }
}

function childStack(layer: Layer): Layer[] | undefined {
  const h = layer.handle as StackOwner | undefined;
  if (!h) return undefined;
  return stackOf(h.stack) ?? routerStack(h);
}

/** True if some route in the stack (recursing into routers) matches the path. */
export function routeMatches(stack: Layer[], path: string, depth = 0): boolean {
  if (depth > 10) return false;
  for (const layer of stack) {
    if (typeof layer.match !== 'function') continue;
    let m: ReturnType<NonNullable<Layer['match']>>;
    try {
      m = layer.match(path);
    } catch {
      continue;
    }
    if (!m) continue;
    if (layer.route) return true;
    const prefix =
      typeof m === 'object' && typeof m.path === 'string' ? m.path : (layer.path ?? '');
    const child = childStack(layer);
    if (child) {
      const rest = path.slice(prefix.length) || '/';
      if (routeMatches(child, rest.startsWith('/') ? rest : `/${rest}`, depth + 1)) return true;
    } else if (prefix && prefix !== '/') {
      // A handler mounted on a path, e.g. app.use('/graphql', apolloMiddleware) or
      // app.use('/assets', express.static(...)): the app owns everything below it.
      return true;
    }
  }
  return false;
}

const PROBE = `/__agent_trap_probe_${Math.random().toString(36).slice(2)}/x/y`;

/**
 * True if the app routes this path to a real handler. Catch-all routes (SPA
 * fallbacks such as `app.get('*')`) match everything, so they are detected
 * with a random probe path and ignored.
 */
export function appHandles(app: unknown, path: string): boolean {
  const stack = routerStack(app);
  if (!stack) return false;
  if (!routeMatches(stack, path)) return false;
  return !routeMatches(stack, PROBE);
}

// --- conversion -----------------------------------------------------------------

function defaultIp(req: ExpressLikeRequest): string {
  const ip = req.ip ?? req.socket.remoteAddress ?? '0.0.0.0';
  return ip.startsWith('::ffff:') && ip.includes('.') ? ip.slice(7) : ip;
}

function tlsMeta(req: IncomingMessage): RequestMeta['tls'] | undefined {
  const sock = req.socket as Partial<TLSSocket>;
  if (!sock.encrypted || typeof sock.getCipher !== 'function') return undefined;
  const c = sock.getCipher();
  const version = sock.getProtocol?.() ?? undefined;
  return { ...(c?.name ? { cipher: c.name } : {}), ...(version ? { version } : {}) };
}

function rebuildParsedBody(req: ExpressLikeRequest): string | undefined {
  const b = req.body;
  if (b === undefined || b === null) return undefined;
  if (typeof b === 'string') return b;
  if (Buffer.isBuffer(b)) return b.toString('utf8');
  const ct = req.headers['content-type'] ?? '';
  if (ct.includes('application/x-www-form-urlencoded') && typeof b === 'object') {
    const p = new URLSearchParams();
    for (const [k, v] of Object.entries(b as Record<string, unknown>))
      p.append(k, typeof v === 'string' ? v : JSON.stringify(v));
    return p.toString();
  }
  return JSON.stringify(b);
}

function lazyBody(req: IncomingMessage): ReadableStream<Uint8Array> {
  let it: AsyncIterator<Buffer> | undefined;
  return new ReadableStream<Uint8Array>({
    async pull(controller) {
      it ??= req[Symbol.asyncIterator]() as AsyncIterator<Buffer>;
      const { value, done } = await it.next();
      if (done) controller.close();
      else controller.enqueue(new Uint8Array(value));
    },
    async cancel() {
      await it?.return?.();
    },
  });
}

export function toFetchRequest(req: ExpressLikeRequest, withBody: boolean): Request {
  const host = req.headers.host ?? 'localhost';
  const proto = req.protocol ?? ((req.socket as Partial<TLSSocket>).encrypted ? 'https' : 'http');
  const url = new URL(req.originalUrl ?? req.url ?? '/', `${proto}://${host}`);
  url.username = ''; // Host-header injection ("Host: x@evil") must not break Request
  url.password = '';
  const headers = new Headers();
  for (const [k, v] of Object.entries(req.headers)) {
    if (v === undefined || HOP_BY_HOP.has(k)) continue;
    if (Array.isArray(v)) for (const x of v) headers.append(k, x);
    else headers.set(k, v);
  }
  const method = req.method ?? 'GET';
  const init: RequestInit & { duplex?: 'half' } = { method, headers };
  if (withBody && method !== 'GET' && method !== 'HEAD') {
    const parsed = req._body || req.readableEnded ? rebuildParsedBody(req) : undefined;
    if (parsed !== undefined) {
      headers.delete('content-length');
      init.body = parsed;
    } else if (!req.readableEnded) {
      // Lazy: nothing is read from the socket unless the trap actually reads the body
      // (Readable.toWeb starts consuming immediately, which would starve the app when
      // the trap steps aside, e.g. for an allowlisted client).
      init.body = lazyBody(req);
      init.duplex = 'half';
    }
  }
  return new Request(url, init);
}

export async function sendFetchResponse(res: ServerResponse, out: Response): Promise<void> {
  if (res.headersSent || res.destroyed) return;
  res.statusCode = out.status;
  out.headers.forEach((v, k) => {
    if (k !== 'set-cookie') res.setHeader(k, v);
  });
  const cookies = out.headers.getSetCookie();
  if (cookies.length) res.setHeader('set-cookie', cookies);
  res.end(out.body ? Buffer.from(await out.arrayBuffer()) : undefined);
}

// --- middleware -----------------------------------------------------------------

export function agentTrap(
  config: AgentTrapConfigInput = {},
  options: AgentTrapMiddlewareOptions = {},
): AgentTrapMiddleware {
  const { getClientIp, respectAppRoutes = true, onError, log, ...rest } = options;
  // Zero config: secret, admin token and sessions persist in ./.agent-trap; stdout + env sinks.
  const boot = bootstrap(config, {
    ...rest,
    env: process.env,
    sinks: rest.sinks ?? [consoleJsonSink(), ...sinksFromEnv(process.env)],
  });
  const say = (line: string) => {
    if (log !== false) (log ?? console.log)(line);
  };
  for (const line of boot.banner) say(line);
  let active = boot;

  // On the first request the app's routes are known: give the app every trap path it owns
  // and move the maze off them (so e.g. the fake login form never posts to the real /login).
  let routesChecked = !respectAppRoutes;
  const checkAppRoutes = (app: unknown) => {
    if (routesChecked || !app) return;
    routesChecked = true;
    const mounts = parseConfig({ ...active.config, secret: 'route-check-only-xxxx' }).paths.mounts;
    const cands = probeCandidates(active.trap.trapPatterns, mounts);
    const owned = new Set(cands.filter((c) => appHandles(app, c.probe)).map((c) => c.probe));
    if (!owned.size) return;
    let moved: string[] = [];
    active = active.reconfigure((c) => {
      const r = applyProbe(c, cands, (p) => owned.has(p));
      moved = r.moved;
      return r.config;
    });
    say(
      `agent-trap: left to your app: ${[...owned].sort().join(', ')}${moved.length ? `; maze moved: ${moved.join(', ')}` : ''}`,
    );
  };
  const reportError = onError ?? ((e: unknown) => console.error('agent-trap:', e));

  const middleware = ((req: ExpressLikeRequest, res: ServerResponse, next: Next) => {
    let path: string;
    let request: Request;
    try {
      path = new URL(req.originalUrl ?? req.url ?? '/', 'http://x').pathname;
    } catch {
      return next(); // unparseable URL: leave it to the app
    }
    checkAppRoutes(req.app);
    const { trap } = active;
    if (active.admin && active.isDashboardPath(path)) {
      active.admin(toFetchRequest(req, true)).then(
        (out) => sendFetchResponse(res, out),
        (err: unknown) => {
          reportError(err);
          if (!res.headersSent) next();
        },
      );
      return;
    }
    const isTrap = trap.isTrapPath(path);
    const shadowed = isTrap && respectAppRoutes && appHandles(req.app, path);
    const meta: RequestMeta = { ip: getClientIp ? getClientIp(req) : defaultIp(req) };
    const tls = tlsMeta(req);
    if (tls) meta.tls = tls;

    // For non-trap (or shadowed) paths we still let the engine observe headers
    // (robots.txt fetches, canary credentials used against real routes).
    try {
      request = toFetchRequest(req, isTrap && !shadowed);
    } catch {
      return next(); // e.g. a malformed Host header: never turn this into a 500 for the app
    }
    const run = shadowed
      ? trap.observe(request, meta).then(() => null)
      : trap.handle(request, meta);

    run.then(
      (out) => (out ? sendFetchResponse(res, out) : next()),
      (err: unknown) => {
        reportError(err);
        if (!res.headersSent) next();
      },
    );
  }) as AgentTrapMiddleware;
  Object.defineProperty(middleware, 'trap', { get: () => active.trap, enumerable: true });
  if (boot.dashboardPath) middleware.dashboardPath = boot.dashboardPath;
  return middleware;
}

export default agentTrap;
