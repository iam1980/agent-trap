/**
 * Admin port (never expose publicly). Auth: `Authorization: Bearer <token>`, or
 * HTTP Basic with the token as password (any user name) so browsers can open the
 * dashboard.
 *
 *   GET  /                             read-only dashboard
 *   GET  /healthz                      (no auth)
 *   GET  /metrics                      Prometheus
 *   GET  /api/stats
 *   GET  /api/sessions?limit=&offset=&minScore=
 *   GET  /api/sessions/:id             full record + issued canaries
 *   GET  /canary/check?token=...       or POST any text (body) to scan
 *   GET  /robots.txt-lines             Disallow lines to merge into your robots.txt
 */
import { timingSafeEqual } from 'node:crypto';
import type { IncomingMessage, ServerResponse } from 'node:http';
import type { AgentTrap } from '@agent-trap/core';
import { DASHBOARD_HEADERS, dashboardAsset } from './dashboard.js';
import type { Metrics } from './metrics.js';

function send(
  res: ServerResponse,
  status: number,
  body: unknown,
  type = 'application/json; charset=utf-8',
  extra: Record<string, string> = {},
) {
  res.writeHead(status, {
    'content-type': type,
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
    ...extra,
  });
  res.end(typeof body === 'string' ? body : JSON.stringify(body, null, 2));
}

async function readBody(req: IncomingMessage, max = 256 * 1024): Promise<string> {
  let size = 0;
  const chunks: Buffer[] = [];
  for await (const c of req) {
    size += (c as Buffer).length;
    if (size > max) break;
    chunks.push(c as Buffer);
  }
  return Buffer.concat(chunks).toString('utf8');
}

function safeEqual(a: string, b: string): boolean {
  const x = Buffer.from(a);
  const y = Buffer.from(b);
  return x.length === y.length && timingSafeEqual(x, y);
}

export function authorized(header: string | undefined, token: string | undefined): boolean {
  if (!token) return true;
  if (!header) return false;
  if (header.startsWith('Bearer ')) return safeEqual(header.slice(7), token);
  if (header.startsWith('Basic ')) {
    const decoded = Buffer.from(header.slice(6), 'base64').toString('utf8');
    const i = decoded.indexOf(':');
    return i >= 0 && safeEqual(decoded.slice(i + 1), token);
  }
  return false;
}

export function adminHandler(
  trap: AgentTrap,
  metrics: Metrics,
  token: string | undefined,
  opts: { dashboard?: boolean } = {},
) {
  const dashboard = opts.dashboard ?? true;
  return async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    const url = new URL(req.url ?? '/', 'http://admin');
    const path = url.pathname;
    if (path === '/healthz') return send(res, 200, { ok: true });
    if (!authorized(req.headers.authorization, token))
      return send(res, 401, { error: 'unauthorized' }, undefined, {
        'www-authenticate': 'Basic realm="agent-trap", charset="UTF-8"',
      });

    if (
      dashboard &&
      (path === '/' ||
        path === '/index.html' ||
        path === '/dashboard.js' ||
        path === '/dashboard.css')
    ) {
      const asset = dashboardAsset(path === '/' ? 'index.html' : path.slice(1));
      if (asset) return send(res, 200, asset.body, asset.type, DASHBOARD_HEADERS);
    }
    if (path === '/metrics') return send(res, 200, metrics.render(), 'text/plain; version=0.0.4');
    if (path === '/robots.txt-lines')
      return send(res, 200, trap.robotsDisallowLines().join('\n') + '\n', 'text/plain');
    if (path === '/api/stats') {
      const all = await trap.storage.listSessions({ limit: 1000 });
      const byLabel: Record<string, number> = {};
      const byClassification: Record<string, number> = {};
      for (const s of all) {
        byLabel[s.label] = (byLabel[s.label] ?? 0) + 1;
        byClassification[s.classification] = (byClassification[s.classification] ?? 0) + 1;
      }
      const dayAgo = Date.now() - 86_400_000;
      return send(res, 200, {
        sessions: all.length,
        sampled: all.length === 1000,
        last24h: all.filter((s) => s.lastSeenAt >= dayAgo).length,
        byLabel,
        byClassification,
        canaryReuse: metrics.value('agent_trap_canary_reuse_total'),
      });
    }
    if (path === '/api/sessions') {
      const n = (k: string, d: number) => {
        const v = Math.floor(Number(url.searchParams.get(k) ?? d));
        return Number.isFinite(v) && v >= 0 ? v : d;
      };
      return send(
        res,
        200,
        await trap.storage.listSessions({
          limit: Math.min(Math.max(n('limit', 50), 1), 1000),
          offset: n('offset', 0),
          minScore: n('minScore', 0),
        }),
      );
    }
    const m = /^\/api\/sessions\/([\w-]{1,64})$/.exec(path);
    if (m) {
      const session = await trap.getSession(m[1]!);
      if (!session) return send(res, 404, { error: 'not found' });
      return send(res, 200, { session, canaries: await trap.storage.listCanaries(session.id) });
    }
    if (path === '/canary/check') {
      const text =
        req.method === 'POST' ? await readBody(req) : (url.searchParams.get('token') ?? '');
      if (!text) return send(res, 400, { error: 'pass ?token= or POST text' });
      const results = await trap.lookup(text);
      return send(res, 200, { found: results.length, results });
    }
    send(res, 404, { error: 'not found' });
  };
}
