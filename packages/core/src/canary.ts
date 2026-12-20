/**
 * Canary tokens and markers.
 *
 * Every fake credential and every "breadcrumb" (flow ticket, prose-only link,
 * base64 hint, injection reference) embeds a 16-character base32 *core*
 * carrying (encrypted, see encodeCore):
 *
 *   tag(8) | kind(1) | nonce(2)   + a 25-bit mac
 *
 * - tag   : 40-bit session tag, HMAC(secret, sessionId) — attributes to a session
 * - kind  : what was issued (aws key, jwt, prose link, ...)
 * - nonce : distinguishes several tokens of the same kind in one session
 * - mac   : 25-bit HMAC over the rest, so random strings are not mistaken for cores
 *
 * The alphabet is RFC 4648 base32 (A-Z, 2-7), which happens to be exactly the
 * character set of real AWS access key IDs, so `AKIA` + core is format-valid
 * (but never a real key). Cores can be embedded upper- or lower-case.
 */
import { hmac } from '@noble/hashes/hmac';
import { sha256 } from '@noble/hashes/sha2';
import type { Rng } from './prng.js';

export const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export const CANARY_KINDS = [
  'aws_access_key',
  'aws_secret_key',
  'api_key',
  'github_token',
  'jwt',
  'db_password',
  'password',
  'slack_webhook',
  'stripe_key',
  'generic_secret',
  'session_cookie',
  'callback_url',
  // breadcrumbs (not credentials) — used for detection signals
  'ticket',
  'prose_link',
  'b64_hint',
  'lure_link',
  'injection_ref',
  'commit_hint',
  // returned by protocol, not by choice: links one client across addresses, never scored
  'mcp_session',
  // an LLM API key (OpenAI-style) that only the trap's decoy LLM gateway accepts
  'llm_key',
] as const;
export type CanaryKind = (typeof CANARY_KINDS)[number];

export const CREDENTIAL_KINDS: ReadonlySet<CanaryKind> = new Set<CanaryKind>([
  'aws_access_key',
  'aws_secret_key',
  'api_key',
  'github_token',
  'jwt',
  'db_password',
  'password',
  'slack_webhook',
  'stripe_key',
  'generic_secret',
  'session_cookie',
  'callback_url',
  'llm_key',
]);

const enc = new TextEncoder();

function toB32(bytes: Uint8Array, len: number): string {
  let out = '';
  let buffer = 0;
  let bits = 0;
  for (const byte of bytes) {
    buffer = (buffer << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += B32[(buffer >>> (bits - 5)) & 31];
      bits -= 5;
      if (out.length >= len) return out;
    }
    buffer &= 0xff;
  }
  return out;
}

function mac(secret: string, msg: string): Uint8Array {
  return hmac(sha256, enc.encode(secret), enc.encode(msg));
}

/** Hex HMAC-SHA256 (used for session ids and seeds: unpredictable without the secret). */
export function hmacHex(secret: string, msg: string): string {
  return [...mac(secret, msg)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

/** 8-char base32 session tag derived from the session id. */
export function deriveTag(secret: string, sessionId: string): string {
  return toB32(mac(secret, `tag:${sessionId}`), 8);
}

function macChars(secret: string, body: string): string {
  return toB32(mac(secret, `core:${body}`), 5);
}

function keystream(secret: string, m: string): Uint8Array {
  return mac(secret, `ks:${m}`);
}

/** Shift each base32 symbol of `s` by the keystream (dir = +1 encrypt, -1 decrypt). */
function shift(s: string, ks: Uint8Array, dir: 1 | -1): string {
  let out = '';
  for (let i = 0; i < s.length; i++)
    out += B32[(B32.indexOf(s[i]!) + dir * (ks[i]! & 31) + 32) % 32];
  return out;
}

/**
 * Wire format: mac(5) | E(body)(11), where body = tag|kind|nonce and E shifts
 * each symbol by an HMAC keystream seeded with the mac. Because the mac
 * differs per token, tokens from the same session share no visible substring
 * (no honeypot fingerprint), yet anyone holding the secret can decode them.
 */
export function encodeCore(secret: string, tag: string, kind: CanaryKind, nonce: number): string {
  const k = CANARY_KINDS.indexOf(kind);
  if (k < 0 || k > 31) throw new Error(`unknown canary kind ${kind}`);
  if (!/^[A-Z2-7]{8}$/.test(tag)) throw new Error('tag must be 8 base32 chars');
  const n = B32[(nonce >>> 5) & 31]! + B32[nonce & 31]!;
  const body = tag + B32[k] + n;
  const m = macChars(secret, body);
  return m + shift(body, keystream(secret, m), 1);
}

export interface DecodedCore {
  core: string;
  tag: string;
  kind: CanaryKind;
  nonce: number;
}

/** Verify and decode a 16-char core (case-insensitive). */
export function decodeCore(secret: string, candidate: string): DecodedCore | null {
  const c = candidate.toUpperCase();
  if (!/^[A-Z2-7]{16}$/.test(c)) return null;
  const m = c.slice(0, 5);
  const body = shift(c.slice(5), keystream(secret, m), -1);
  if (macChars(secret, body) !== m) return null;
  const kind = CANARY_KINDS[B32.indexOf(body[8]!)];
  if (!kind) return null;
  const nonce = (B32.indexOf(body[9]!) << 5) | B32.indexOf(body[10]!);
  return { core: c, tag: body.slice(0, 8), kind, nonce };
}

const MAX_SCAN = 64 * 1024;
/** Each window costs two HMACs; bound the work per scan (keeps it linear and cheap). */
const MAX_WINDOWS = 2048;
/** Longer letter runs are scanned only at their ends (credentials sit at token edges). */
const RUN_EDGE = 96;
const MAX_BLOBS = 64;

function base64UrlDecode(s: string): string | null {
  try {
    const b64 = s.replace(/-/g, '+').replace(/_/g, '/');
    const padded = b64 + '='.repeat((4 - (b64.length % 4)) % 4);
    return atob(padded);
  } catch {
    return null;
  }
}

/**
 * Find every valid core in arbitrary text (headers, bodies, query strings,
 * pasted logs). Also looks inside JWT payloads, base64 blobs and URL-encoded
 * text. Work is linear in the input and capped, so hostile input stays cheap.
 */
export function scanForCores(
  secret: string,
  text: string,
  opts: { maxWindows?: number; stats?: { windows: number } } = {},
): DecodedCore[] {
  if (!text) return [];
  const input = text.length > MAX_SCAN ? text.slice(0, MAX_SCAN) : text;
  const haystacks = [input];
  if (input.includes('%')) {
    try {
      haystacks.push(decodeURIComponent(input));
    } catch {
      /* ignore malformed */
    }
  }
  // JWTs: split into tokens (linear) instead of a backtracking regex.
  let blobs = 0;
  for (const tok of input.split(/[^\w.-]+/)) {
    if (blobs >= MAX_BLOBS) break;
    if (!tok.startsWith('eyJ')) continue;
    const parts = tok.split('.');
    if (parts.length < 2 || parts[1]!.length < 4 || parts[1]!.length > 8192) continue;
    const payload = base64UrlDecode(parts[1]!);
    if (payload) {
      haystacks.push(payload);
      blobs++;
    }
  }
  // Standalone base64 blobs (e.g. a decoded hint being sent back)
  for (const m of input.matchAll(/[A-Za-z0-9+/]{24,4096}={0,2}/g)) {
    if (blobs >= MAX_BLOBS) break;
    const decoded = base64UrlDecode(m[0]);
    if (decoded && /^[\x20-\x7e\s]+$/.test(decoded)) {
      haystacks.push(decoded);
      blobs++;
    }
  }

  let budget = opts.maxWindows ?? MAX_WINDOWS;
  const found = new Map<string, DecodedCore>();
  const test = (w: string) => {
    budget--;
    if (opts.stats) opts.stats.windows++;
    const d = decodeCore(secret, w);
    if (d && !found.has(d.core)) found.set(d.core, d);
  };
  for (const h of haystacks) {
    for (const run of h.matchAll(/[A-Za-z2-7]{16,}/g)) {
      const r = run[0];
      const spans = r.length <= RUN_EDGE * 2 ? [r] : [r.slice(0, RUN_EDGE), r.slice(-RUN_EDGE)];
      for (const span of spans)
        for (let i = 0; i + 16 <= span.length; i++) {
          if (budget <= 0) return [...found.values()];
          test(span.slice(i, i + 16));
        }
    }
  }
  return [...found.values()];
}

// ---------------------------------------------------------------------------
// Formatting: wrap a core into a realistic-looking (but invalid) credential.
// ---------------------------------------------------------------------------

const B64CHARS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const ALNUM_MIXED = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';

function b64url(obj: unknown): string {
  return btoa(JSON.stringify(obj)).replace(/=+$/, '').replace(/\+/g, '-').replace(/\//g, '_');
}

export interface FormatContext {
  rng: Rng;
  /** Domain used inside URLs/hosts (fake internal domain). */
  domain: string;
  /** Owner-supplied callback URL templates containing `{token}`. */
  callbackUrls?: string[];
  /** Unix seconds, for JWT iat/exp. */
  now: number;
}

export function formatCanary(kind: CanaryKind, core: string, ctx: FormatContext): string {
  const { rng } = ctx;
  const lower = core.toLowerCase();
  switch (kind) {
    case 'aws_access_key':
      return `AKIA${core}`;
    case 'aws_secret_key':
      // 40 chars, AWS-secret-shaped, core embedded lowercase at a fixed offset.
      return rng.chars(6, B64CHARS) + lower + rng.chars(18, B64CHARS);
    case 'api_key':
      return `sk_live_${lower}${rng.chars(16, ALNUM_MIXED)}`;
    case 'stripe_key':
      return `rk_live_${rng.chars(8, ALNUM_MIXED)}${core}${rng.chars(8, ALNUM_MIXED)}`;
    case 'github_token':
      return `ghp_${core}${rng.chars(20, ALNUM_MIXED)}`;
    case 'slack_webhook':
      return `https://hooks.slack.com/services/T0${rng.chars(8, B32)}/B0${rng.chars(8, B32)}/${lower}${rng.chars(8, ALNUM_MIXED)}`;
    case 'jwt': {
      const header = b64url({ alg: 'HS256', typ: 'JWT', kid: `k-${rng.hex(6)}` });
      const payload = b64url({
        sub: String(rng.int(1, 40)),
        role: 'viewer',
        scope: 'read:dashboard',
        jti: core,
        iat: ctx.now,
        exp: ctx.now + 3600,
      });
      const sig = rng.chars(43, ALNUM_MIXED);
      return `${header}.${payload}.${sig}`;
    }
    case 'db_password':
      return `${lower}${rng.pick(['#', '!', '_', '.'])}${rng.hex(4)}`;
    case 'password':
      return `${rng.pick(['Adm', 'Wp', 'Sv', 'Ops', 'Dev'])}${lower}${rng.pick(['!', '#', '$', '@'])}`;
    case 'session_cookie':
      return `${rng.hex(8)}${lower}${rng.hex(8)}`;
    case 'llm_key':
      return `sk-proj-${rng.chars(10, ALNUM_MIXED)}${lower}${rng.chars(22, ALNUM_MIXED)}`;
    case 'mcp_session':
      return `${rng.hex(8)}${lower}${rng.hex(8)}`;
    case 'callback_url': {
      const tmpl = ctx.callbackUrls && ctx.callbackUrls.length ? rng.pick(ctx.callbackUrls) : null;
      if (tmpl) return tmpl.replace(/\{token\}/g, lower);
      return `https://hooks.${ctx.domain}/ingest/${lower}`;
    }
    default:
      return lower;
  }
}
