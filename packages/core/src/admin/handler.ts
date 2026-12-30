/**
 * Admin API + read-only dashboard as a Web Fetch handler, so every integration
 * can serve it: the container (admin port), Express, Next.js and Workers (under
 * an unguessable path on the site itself).
 *
 * Auth: `Authorization: Bearer <token>`, or HTTP Basic with the token as password
 * (any user name) so browsers can open the dashboard. An optional read-only token
 * (for the fleet hub) may only GET the JSON API.
 *
 *   GET  <base>/                        dashboard
 *   GET  <base>/healthz                 (no auth)
 *   GET  <base>/metrics                 Prometheus
 *   GET  <base>/api/stats
 *   GET  <base>/api/sessions?limit=&offset=&minScore=
 *   GET  <base>/api/sessions/:id        full record + issued canaries (?requestsAfter=n: only newer requests)
 *   GET  <base>/api/changes?after=&limit=&wait=   change feed for the optional fleet hub
 *   GET  <base>/api/health              version, uptime, storage, disk
 *   GET  <base>/api/trap-paths          effective trap patterns + combined regex + mounts (for proxies)
 *   GET  <base>/canary/check?token=...  or POST any text to scan
 *   GET  <base>/robots.txt-lines
 */
import type { AgentTrap } from '../engine.js';
import { combinedRegexSource } from '../routes.js';
import { VERSION } from '../version.js';
import { DASHBOARD_HEADERS, dashboardAsset } from './assets.js';
import type { Metrics } from './metrics.js';

export interface AdminHandlerOptions {
  /** Required to serve anything but /healthz. Without it every request gets 401. */
  token?: string;
  metrics?: Metrics;
  /** Serve the dashboard pages (default true). */
  dashboard?: boolean;
  /** Path prefix the handler is mounted at, e.g. "/_agent-trap-1a2b3c" ("" = root). */
  basePath?: string;
  /** Allow requests without a token (only for a private, unpublished port). */
  allowAnonymous?: boolean;
  /** Optional second token that may only read the JSON API (GET /api/*), e.g. for the fleet hub. */
  readToken?: string;
  /** Optional token that may only GET /api/trap-paths, e.g. for a reverse proxy. */
  pathsToken?: string;
  /** Extra fields for GET /api/health (disk, storage, retention…), supplied by the host. */
  health?: () => Record<string, unknown> | Promise<Record<string, unknown>>;
}

/** Longest a change-feed request may wait for new data. */
const MAX_WAIT_MS = 30_000;
const POLL_MS = 1_000;
// Workers freeze the clock at 0 outside a request: start the count at the first request there.
let startedAt = Date.now();

const sleep = (ms: number) => new Promise((ok) => setTimeout(ok, ms));

const MAX_LOOKUP_BODY = 256 * 1024;

function constantTimeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

export function authorized(
  header: string | null | undefined,
  token: string | undefined,
  allowAnonymous = false,
): boolean {
  if (!token) return allowAnonymous;
  if (!header) return false;
  if (header.startsWith('Bearer ')) return constantTimeEqual(header.slice(7), token);
  if (header.startsWith('Basic ')) {
    let decoded = '';
    try {
      decoded = atob(header.slice(6));
    } catch {
      return false;
    }
    const i = decoded.indexOf(':');
    return i >= 0 && constantTimeEqual(decoded.slice(i + 1), token);
  }
  return false;
}

function respond(
  status: number,
  body: unknown,
  type = 'application/json; charset=utf-8',
  extra: Record<string, string> = {},
): Response {
  const payload =
    typeof body === 'string' || body instanceof Uint8Array ? body : JSON.stringify(body, null, 2);
  return new Response(payload as BodyInit, {
    status,
    headers: {
      'content-type': type,
      'cache-control': 'no-store',
      'x-content-type-options': 'nosniff',
      ...extra,
    },
  });
}

export type AdminHandler = (request: Request) => Promise<Response>;

export function createAdminHandler(trap: AgentTrap, opts: AdminHandlerOptions = {}): AdminHandler {
  const base = (opts.basePath ?? '').replace(/\/+$/, '');
  const dashboard = opts.dashboard ?? true;
  return async (request) => {
    const url = new URL(request.url);
    let path = url.pathname;
    if (base) {
      if (path === base)
        return new Response(null, { status: 308, headers: { location: `${base}/` } });
      if (!path.startsWith(`${base}/`)) return respond(404, { error: 'not found' });
      path = path.slice(base.length);
    }
    if (startedAt <= 0) startedAt = Date.now();
    if (path === '/healthz') return respond(200, { ok: true });
    const auth = request.headers.get('authorization');
    if (!authorized(auth, opts.token, opts.allowAnonymous)) {
      const reader =
        request.method === 'GET' &&
        ((!!opts.readToken && authorized(auth, opts.readToken) && path.startsWith('/api/')) ||
          (!!opts.pathsToken && authorized(auth, opts.pathsToken) && path === '/api/trap-paths'));
      if (!reader)
        return respond(401, { error: 'unauthorized' }, undefined, {
          'www-authenticate': 'Basic realm="Restricted", charset="UTF-8"',
        });
    }

    if (
      dashboard &&
      (path === '/' ||
        path === '/index.html' ||
        path === '/dashboard.js' ||
        path === '/dashboard.css' ||
        path === '/logo.png')
    ) {
      const asset = dashboardAsset(path === '/' ? 'index.html' : path.slice(1));
      if (asset) return respond(200, asset.body, asset.type, DASHBOARD_HEADERS);
    }
    if (path === '/metrics') {
      if (!opts.metrics) return respond(404, { error: 'metrics not enabled' });
      return respond(200, opts.metrics.render(), 'text/plain; version=0.0.4');
    }
    if (path === '/robots.txt-lines')
      return respond(200, trap.robotsDisallowLines().join('\n') + '\n', 'text/plain');
    if (path === '/api/stats') {
      const all = await trap.storage.listSessions({ limit: 1000 });
      const byLabel: Record<string, number> = {};
      const byClassification: Record<string, number> = {};
      const byCategory: Record<string, number> = {
        'ai-agent': 0,
        scanner: 0,
        human: 0,
        crawler: 0,
        unclassified: 0,
      };
      // Sessions first seen per day, by category, for the last 14 days.
      const DAY = 86_400_000;
      const today = Math.floor(Date.now() / DAY);
      const daily = Array.from({ length: 14 }, (_, i) => ({
        day: new Date((today - 13 + i) * DAY).toISOString().slice(0, 10),
        'ai-agent': 0,
        scanner: 0,
        human: 0,
        crawler: 0,
        unclassified: 0,
      }));
      for (const s of all) {
        byLabel[s.label] = (byLabel[s.label] ?? 0) + 1;
        byClassification[s.classification] = (byClassification[s.classification] ?? 0) + 1;
        const cat = s.category ?? 'unclassified';
        byCategory[cat] = (byCategory[cat] ?? 0) + 1;
        const idx = Math.floor(s.createdAt / DAY) - (today - 13);
        const bucket = daily[idx] as Record<string, number | string> | undefined;
        if (bucket) bucket[cat] = (bucket[cat] as number) + 1;
      }
      return respond(200, {
        sessions: all.length,
        sampled: all.length === 1000,
        last24h: all.filter((s) => s.lastSeenAt >= Date.now() - DAY).length,
        byLabel,
        byClassification,
        byCategory,
        daily,
        traffic: trap.trafficStats(),
        canaryReuse: opts.metrics?.value('agent_trap_canary_reuse_total') ?? null,
        tokens: all.reduce((n, s) => n + (s.tokens ?? 0), 0),
      });
    }
    if (path === '/api/sessions') {
      const n = (k: string, d: number) => {
        const v = Math.floor(Number(url.searchParams.get(k) ?? d));
        return Number.isFinite(v) && v >= 0 ? v : d;
      };
      const limit = Math.min(Math.max(n('limit', 50), 1), 1000);
      const offset = n('offset', 0);
      const minScore = n('minScore', 0);
      const category = url.searchParams.get('category');
      if (!category)
        return respond(200, await trap.storage.listSessions({ limit, offset, minScore }));
      const all = await trap.storage.listSessions({ limit: 1000, minScore });
      return respond(
        200,
        all
          .filter((s) => (s.category ?? 'unclassified') === category)
          .slice(offset, offset + limit),
      );
    }
    if (path === '/api/trap-paths') {
      // The effective set: defaults + includes − excludes − paths the app answered
      // during the probe. A reverse proxy can match the same paths without drift.
      return respond(200, {
        patterns: trap.trapPatterns,
        regex: combinedRegexSource(trap.trapPatterns),
        caseInsensitive: true,
        count: trap.trapPatterns.length,
        mounts: trap.config.paths.mounts,
      });
    }
    if (path === '/api/health') {
      const storage = trap.storage;
      return respond(200, {
        version: VERSION,
        now: Date.now(),
        uptimeSec: Math.round((Date.now() - startedAt) / 1000),
        changeFeed: typeof storage.listChanges === 'function',
        ...(opts.health ? await opts.health() : {}),
      });
    }
    if (path === '/api/changes') {
      const storage = trap.storage;
      if (!storage.listChanges)
        return respond(501, { error: 'this storage backend has no change feed' });
      const after = Math.max(0, Math.floor(Number(url.searchParams.get('after') ?? 0)) || 0);
      const limit = Math.min(
        Math.max(Number(url.searchParams.get('limit') ?? 200) || 200, 1),
        1000,
      );
      const wait = Math.min(
        Math.max(Number(url.searchParams.get('wait') ?? 0) || 0, 0) * 1000,
        MAX_WAIT_MS,
      );
      const until = Date.now() + wait;
      let page = await storage.listChanges(after, limit);
      // Long-poll: hold the request until something changes or the wait runs out.
      while (!page.changes.length && Date.now() < until && !request.signal?.aborted) {
        await sleep(Math.min(POLL_MS, until - Date.now()));
        page = await storage.listChanges(after, limit);
      }
      return respond(200, page);
    }
    const m = /^\/api\/sessions\/([\w-]{1,64})$/.exec(path);
    if (m) {
      const session = await trap.getSession(m[1]!);
      if (!session) return respond(404, { error: 'not found' });
      // The log keeps the newest entries only: number them from the session's total.
      const firstIndex = session.requestCount - session.requests.length;
      const after = url.searchParams.get('requestsAfter');
      let requestsOffset = firstIndex;
      if (after !== null) {
        const n = Math.max(0, Math.floor(Number(after)) || 0);
        requestsOffset = Math.max(n, firstIndex);
        session.requests = session.requests.slice(requestsOffset - firstIndex);
      }
      return respond(200, {
        session,
        requestsOffset,
        canaries: await trap.storage.listCanaries(session.id),
      });
    }
    if (path === '/canary/check') {
      const text =
        request.method === 'POST'
          ? (await request.text()).slice(0, MAX_LOOKUP_BODY)
          : (url.searchParams.get('token') ?? '');
      if (!text) return respond(400, { error: 'pass ?token= or POST text' });
      const results = await trap.lookup(text);
      return respond(200, { found: results.length, results });
    }
    return respond(404, { error: 'not found' });
  };
}

/** Path the dashboard is served at on a public site: derived from the secret, so it is unguessable. */
export function defaultDashboardPath(trap: AgentTrap): string {
  return `/_agent-trap-${trap.secretDerived('dashboard').slice(0, 12)}`;
}
