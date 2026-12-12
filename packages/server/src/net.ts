/** Client IP / TLS metadata from trusted reverse proxies, and header hygiene. */
import type { IncomingHttpHeaders } from 'node:http';
import { ipInCidr, type RequestMeta } from '@agent-trap/core';

export const HOP_BY_HOP = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-connection',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
]);

/** Headers added by our own proxy layer: stripped before fingerprinting. */
const PROXY_ADDED = /^(x-forwarded-.*|x-real-ip|forwarded|via|x-tls-.*|x-ja3.*|x-ja4.*|cdn-loop)$/;

function first(v: string | string[] | undefined): string | undefined {
  return Array.isArray(v) ? v[0] : v;
}

export function stripMappedPrefix(ip: string): string {
  return ip.startsWith('::ffff:') && ip.includes('.') ? ip.slice(7) : ip;
}

export function isTrusted(ip: string, trusted: readonly string[]): boolean {
  return trusted.some((c) => ipInCidr(ip, c));
}

/**
 * Resolve the real client. Forwarding headers are only believed when the
 * direct peer is a trusted proxy; X-Forwarded-For is walked right-to-left,
 * skipping trusted hops, so a client cannot spoof its address.
 */
export function resolveClient(
  peer: string | undefined,
  headers: IncomingHttpHeaders,
  trusted: readonly string[],
): RequestMeta {
  const direct = stripMappedPrefix(peer ?? '');
  if (!direct || !isTrusted(direct, trusted)) return { ip: direct || '0.0.0.0' };

  let ip = direct;
  const xff = headers['x-forwarded-for'];
  const chain = (Array.isArray(xff) ? xff.join(',') : (xff ?? ''))
    .split(',')
    .map((s) => stripMappedPrefix(s.trim()))
    .filter(Boolean);
  if (chain.length) {
    ip = chain[0]!;
    for (let i = chain.length - 1; i >= 0; i--) {
      if (!isTrusted(chain[i]!, trusted)) {
        ip = chain[i]!;
        break;
      }
    }
  } else {
    const real = first(headers['x-real-ip'])?.trim();
    if (real) ip = stripMappedPrefix(real);
  }

  const tls: NonNullable<RequestMeta['tls']> = {};
  const ja3 = first(headers['x-ja3-hash']) ?? first(headers['x-ja3']);
  const ja4 = first(headers['x-ja4']);
  const version = first(headers['x-tls-version']);
  const cipher = first(headers['x-tls-cipher']);
  if (ja3) tls.ja3 = ja3.slice(0, 128);
  if (ja4) tls.ja4 = ja4.slice(0, 128);
  if (version) tls.version = version.slice(0, 32);
  if (cipher) tls.cipher = cipher.slice(0, 128);
  const meta: RequestMeta = ip !== direct ? { ip, forwarded: true } : { ip };
  if (Object.keys(tls).length) meta.tls = tls;
  return meta;
}

/** Node headers → Fetch Headers, minus hop-by-hop and proxy-added headers. */
export function toFetchHeaders(h: IncomingHttpHeaders): Headers {
  const out = new Headers();
  for (const [k, v] of Object.entries(h)) {
    if (v === undefined || HOP_BY_HOP.has(k) || PROXY_ADDED.test(k)) continue;
    if (Array.isArray(v)) for (const x of v) out.append(k, x);
    else out.set(k, v);
  }
  return out;
}
