/** Minimal streaming reverse proxy for non-trap requests (upstream mode). */
import http, { type IncomingMessage, type ServerResponse } from 'node:http';
import https from 'node:https';
import { HOP_BY_HOP } from './net.js';

export function proxyRequest(
  upstream: URL,
  req: IncomingMessage,
  res: ServerResponse,
  clientIp: string,
): void {
  const headers: http.OutgoingHttpHeaders = {};
  for (const [k, v] of Object.entries(req.headers))
    if (v !== undefined && !HOP_BY_HOP.has(k)) headers[k] = v;
  const prior = req.headers['x-forwarded-for'];
  headers['x-forwarded-for'] = prior
    ? `${Array.isArray(prior) ? prior.join(', ') : prior}, ${clientIp}`
    : clientIp;
  headers['x-forwarded-proto'] ??=
    'encrypted' in req.socket && req.socket.encrypted ? 'https' : 'http';
  if (req.headers.host) headers['x-forwarded-host'] ??= req.headers.host;

  const basePath = upstream.pathname.replace(/\/$/, '');
  const mod = upstream.protocol === 'https:' ? https : http;
  const out = mod.request(
    {
      protocol: upstream.protocol,
      hostname: upstream.hostname,
      port: upstream.port || undefined,
      method: req.method,
      path: basePath + (req.url ?? '/'),
      headers,
    },
    (up) => {
      const resHeaders: http.OutgoingHttpHeaders = {};
      for (const [k, v] of Object.entries(up.headers))
        if (v !== undefined && !HOP_BY_HOP.has(k)) resHeaders[k] = v;
      res.writeHead(up.statusCode ?? 502, resHeaders);
      up.pipe(res);
    },
  );
  out.on('error', () => {
    if (!res.headersSent) res.writeHead(502, { 'content-type': 'text/plain' });
    res.end('Bad Gateway\n');
  });
  req.pipe(out);
}
