/**
 * Admin port: the runtime-agnostic admin handler from core (dashboard, API,
 * metrics), served over node:http.
 */
import type { IncomingMessage, ServerResponse } from 'node:http';
import {
  authorized,
  createAdminHandler,
  type AdminHandlerOptions,
  type AgentTrap,
  type Metrics,
} from '@agent-trap/core';

export { authorized };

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

export function adminHandler(
  trap: AgentTrap,
  metrics: Metrics,
  token: string | undefined,
  opts: Pick<AdminHandlerOptions, 'dashboard' | 'readToken' | 'pathsToken' | 'health'> = {},
) {
  const handle = createAdminHandler(trap, {
    metrics,
    dashboard: opts.dashboard ?? true,
    ...(opts.readToken ? { readToken: opts.readToken } : {}),
    ...(opts.pathsToken ? { pathsToken: opts.pathsToken } : {}),
    ...(opts.health ? { health: opts.health } : {}),
    // The admin port is private: without any token (data dir not writable) it stays usable.
    ...(token ? { token } : { allowAnonymous: true }),
  });
  return async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    const headers = new Headers();
    for (const [k, v] of Object.entries(req.headers)) if (typeof v === 'string') headers.set(k, v);
    const method = req.method ?? 'GET';
    const body = method === 'POST' ? await readBody(req) : undefined;
    const out = await handle(
      new Request(new URL(req.url ?? '/', 'http://admin'), {
        method,
        headers,
        ...(body !== undefined ? { body } : {}),
      }),
    );
    const h: Record<string, string> = {};
    out.headers.forEach((v, k) => (h[k] = v));
    res.writeHead(out.status, h);
    res.end(Buffer.from(await out.arrayBuffer()));
  };
}
