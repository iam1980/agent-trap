/**
 * Allowlist: IPs/CIDRs, User-Agent regexes and DNS-verified search engines
 * are never trapped. DNS is injected so core stays I/O-free.
 */

export interface DnsResolver {
  /** PTR lookup: IP → hostnames. */
  reverse(ip: string): Promise<string[]>;
  /** A/AAAA lookup: hostname → IPs. */
  resolve(hostname: string): Promise<string[]>;
}

export const VERIFIED_BOTS = {
  googlebot: {
    ua: /Googlebot|Google-InspectionTool|GoogleOther/i,
    suffixes: ['.googlebot.com', '.google.com'],
  },
  bingbot: { ua: /bingbot|BingPreview/i, suffixes: ['.search.msn.com'] },
  applebot: { ua: /Applebot/i, suffixes: ['.applebot.apple.com'] },
} as const;
export type VerifiedBotName = keyof typeof VERIFIED_BOTS;

// --- IP parsing ------------------------------------------------------------

function parseIPv4(ip: string): bigint | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let n = 0n;
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return null;
    const v = Number(p);
    if (v > 255) return null;
    n = (n << 8n) | BigInt(v);
  }
  return n;
}

function parseIPv6(ip: string): bigint | null {
  let addr = ip.toLowerCase();
  const zone = addr.indexOf('%');
  if (zone >= 0) addr = addr.slice(0, zone);
  // embedded IPv4 tail
  const v4tail = addr.match(/^(.*:)(\d+\.\d+\.\d+\.\d+)$/);
  if (v4tail) {
    const v4 = parseIPv4(v4tail[2]!);
    if (v4 === null) return null;
    addr = `${v4tail[1]}${(v4 >> 16n).toString(16)}:${(v4 & 0xffffn).toString(16)}`;
  }
  const halves = addr.split('::');
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(':') : [];
  const tail = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const missing = 8 - head.length - tail.length;
  if (halves.length === 1 && missing !== 0) return null;
  if (missing < 0) return null;
  const groups = [...head, ...Array<string>(halves.length === 2 ? missing : 0).fill('0'), ...tail];
  let n = 0n;
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
    n = (n << 16n) | BigInt(parseInt(g, 16));
  }
  return n;
}

export interface ParsedIp {
  v: 4 | 6;
  n: bigint;
}

export function parseIp(ip: string): ParsedIp | null {
  const trimmed = ip.trim().replace(/^\[|\]$/g, '');
  const v4 = parseIPv4(trimmed);
  if (v4 !== null) return { v: 4, n: v4 };
  const v6 = parseIPv6(trimmed);
  if (v6 === null) return null;
  // IPv4-mapped IPv6 (::ffff:a.b.c.d) → treat as IPv4
  if (v6 >> 32n === 0xffffn) return { v: 4, n: v6 & 0xffffffffn };
  return { v: 6, n: v6 };
}

export function ipInCidr(ip: string, cidr: string): boolean {
  const a = parseIp(ip);
  const [base, bitsStr] = cidr.split('/');
  const b = parseIp(base ?? '');
  if (!a || !b || a.v !== b.v) return false;
  const width = a.v === 4 ? 32 : 128;
  const bits = bitsStr === undefined ? width : Number(bitsStr);
  if (!Number.isInteger(bits) || bits < 0 || bits > width) return false;
  if (bits === 0) return true;
  const shift = BigInt(width - bits);
  return a.n >> shift === b.n >> shift;
}

// --- Allowlist ---------------------------------------------------------------

export interface AllowlistConfig {
  ips: string[];
  userAgents: string[];
  verifiedBots: string[];
}

export interface AllowDecision {
  allowed: boolean;
  reason?: string;
  /** Set when the UA claims to be a search engine that failed verification. */
  spoofedBot?: string;
}

export class Allowlist {
  private readonly uaRes: RegExp[];
  private readonly cache = new Map<string, { ok: boolean; at: number }>();

  constructor(
    private readonly cfg: AllowlistConfig,
    private readonly dns?: DnsResolver,
    private readonly cacheTtlMs = 6 * 60 * 60 * 1000,
  ) {
    for (const c of cfg.ips) {
      if (!parseIp(c.split('/')[0] ?? '')) throw new Error(`allowlist: invalid IP/CIDR "${c}"`);
    }
    this.uaRes = cfg.userAgents.map((s) => new RegExp(s, 'i'));
  }

  /**
   * @param ipTrusted false when the IP came from a spoofable forwarding header:
   *   then only User-Agent rules apply (IP and verified-bot rules are skipped).
   */
  async check(
    ip: string,
    userAgent: string,
    now = Date.now(),
    ipTrusted = true,
  ): Promise<AllowDecision> {
    if (ipTrusted)
      for (const c of this.cfg.ips)
        if (ipInCidr(ip, c)) return { allowed: true, reason: `ip:${c}` };
    for (const re of this.uaRes)
      if (re.test(userAgent)) return { allowed: true, reason: `ua:${re.source}` };
    if (!ipTrusted) return { allowed: false };
    for (const name of this.cfg.verifiedBots as VerifiedBotName[]) {
      const bot = VERIFIED_BOTS[name];
      if (!bot || !bot.ua.test(userAgent)) continue;
      const ok = await this.verifyBot(name, ip, now);
      return ok
        ? { allowed: true, reason: `verified-bot:${name}` }
        : { allowed: false, spoofedBot: name };
    }
    return { allowed: false };
  }

  /** Reverse DNS → suffix check → forward DNS must contain the IP. */
  async verifyBot(name: VerifiedBotName, ip: string, now = Date.now()): Promise<boolean> {
    if (!this.dns) return false;
    const key = `${name}|${ip}`;
    const hit = this.cache.get(key);
    if (hit && now - hit.at < this.cacheTtlMs) return hit.ok;
    let ok = false;
    try {
      const target = parseIp(ip);
      const names = await this.dns.reverse(ip);
      for (const h of names) {
        const host = h.replace(/\.$/, '').toLowerCase();
        if (!VERIFIED_BOTS[name].suffixes.some((s) => host.endsWith(s))) continue;
        const addrs = await this.dns.resolve(host);
        if (
          addrs.some((a) => {
            const p = parseIp(a);
            return !!p && !!target && p.v === target.v && p.n === target.n;
          })
        ) {
          ok = true;
          break;
        }
      }
    } catch {
      ok = false;
    }
    this.cache.set(key, { ok, at: now });
    if (this.cache.size > 50_000) this.cache.clear();
    return ok;
  }
}
