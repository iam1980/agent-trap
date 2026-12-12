/** Minimal streaming reverse proxy for non-trap requests (upstream mode). */
import http, { type IncomingMessage, type ServerResponse } from 'node:http';
import https from 'node:https';
import { HOP_BY_HOP } from './net.js';

/** Forwarding headers a client could forge to fool the app behind us. */
const FORWARDING = [
  'x-forwarded-for',
  'x-forwarded-host',
  'x-forwarded-proto',
  'x-forwarded-port',
  'x-real-ip',
  'forwarded',
];

/**
 * @param peerTrusted true when the direct peer is a trusted proxy: its forwarding
 *   headers are kept and extended. Otherwise every client-supplied forwarding
 *   header is dropped and rebuilt from the connection, so the app cannot be
 *   tricked (password-reset host poisoning, spoofed IPs for rate limits).
 */
export function proxyRequest(
  upstream: URL,
  req: IncomingMessage,
  res: ServerResponse,
  clientIp: string,
  peerTrusted = false,
  timeoutMs = 120_000,
): void {
  const connectionListed = new Set(
    String(req.headers.connection ?? '')
      .split(',')
      .map((h) => h.trim().toLowerCase())
      .filter(Boolean),
  );
  const headers: http.OutgoingHttpHeaders = {};
  for (const [k, v] of Object.entries(req.headers)) {
    if (v === undefined || HOP_BY_HOP.has(k) || connectionListed.has(k)) continue;
    if (!peerTrusted && FORWARDING.includes(k)) continue;
    headers[k] = v;
  }
  const prior = peerTrusted ? req.headers['x-forwarded-for'] : undefined;
  headers['x-forwarded-for'] = prior
    ? `${Array.isArray(prior) ? prior.join(', ') : prior}, ${clientIp}`
    : clientIp;
  headers['x-real-ip'] ??= clientIp;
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
      timeout: timeoutMs,
    },
    (up) => {
      const resHeaders: http.OutgoingHttpHeaders = {};
      for (const [k, v] of Object.entries(up.headers))
        if (v !== undefined && !HOP_BY_HOP.has(k)) resHeaders[k] = v;
      res.writeHead(up.statusCode ?? 502, resHeaders);
      up.pipe(res);
    },
  );
  const fail = (status: number, msg: string) => {
    if (!res.headersSent) res.writeHead(status, { 'content-type': 'text/plain' });
    res.end(msg);
  };
  out.on('timeout', () => {
    out.destroy();
    fail(504, 'Gateway Timeout\n');
  });
  out.on('error', () => fail(502, 'Bad Gateway\n'));
  // Client went away: stop the upstream request too.
  res.on('close', () => {
    if (!res.writableFinished) out.destroy();
  });
  req.pipe(out);
}
