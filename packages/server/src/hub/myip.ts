/**
 * This machine's public addresses, so the hub can tell your own test traffic from attacks
 * without you listing a home address that changes. Asks Cloudflare's trace endpoint (over
 * IPv4 and IPv6), falling back to ipify; nothing about the hub or its sensors is sent.
 */
import { isIP } from 'node:net';

const SOURCES: { url: string; parse: (body: string) => string | undefined }[] = [
  { url: 'https://1.1.1.1/cdn-cgi/trace', parse: (b) => /^ip=(.+)$/m.exec(b)?.[1] },
  {
    url: 'https://[2606:4700:4700::1111]/cdn-cgi/trace',
    parse: (b) => /^ip=(.+)$/m.exec(b)?.[1],
  },
  { url: 'https://api.ipify.org', parse: (b) => b },
  { url: 'https://api64.ipify.org', parse: (b) => b },
];

export type Fetch = (url: string, init: { signal: AbortSignal }) => Promise<Response>;

/** Distinct public addresses this machine reaches the internet from (IPv4 and/or IPv6). */
export async function detectPublicAddresses(
  fetchFn: Fetch = (u, i) => fetch(u, i),
  timeoutMs = 5000,
): Promise<string[]> {
  const found = await Promise.all(
    SOURCES.map(async (s) => {
      try {
        const r = await fetchFn(s.url, { signal: AbortSignal.timeout(timeoutMs) });
        if (!r.ok) return undefined;
        const ip = s.parse((await r.text()).slice(0, 4096))?.trim();
        return ip && isIP(ip) && !isPrivate(ip) ? ip : undefined;
      } catch {
        return undefined; // offline, no IPv6, blocked: fine
      }
    }),
  );
  return [...new Set(found.filter((x): x is string => !!x))];
}

/** Loopback, private and link-local answers mean a proxy in the way, not a public address. */
function isPrivate(ip: string): boolean {
  return (
    /^(10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|0\.)/.test(ip) ||
    /^(::1$|fe80:|fc|fd)/i.test(ip)
  );
}
