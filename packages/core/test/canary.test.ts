import { describe, expect, it } from 'vitest';
import {
  CANARY_KINDS,
  decodeCore,
  deriveTag,
  encodeCore,
  formatCanary,
  scanForCores,
} from '../src/canary.js';
import { Rng } from '../src/prng.js';

const SECRET = 'canary-secret-0123456789';
const tag = deriveTag(SECRET, 'session-abc');

describe('canary codec', () => {
  it('derives an 8-char base32 tag deterministically', () => {
    expect(tag).toMatch(/^[A-Z2-7]{8}$/);
    expect(deriveTag(SECRET, 'session-abc')).toBe(tag);
    expect(deriveTag(SECRET, 'session-abd')).not.toBe(tag);
    expect(deriveTag('other-secret-xxxxxxxx', 'session-abc')).not.toBe(tag);
  });

  it('round-trips every kind and nonce', () => {
    for (const kind of CANARY_KINDS) {
      for (const nonce of [0, 1, 511, 1023]) {
        const core = encodeCore(SECRET, tag, kind, nonce);
        expect(core).toMatch(/^[A-Z2-7]{16}$/);
        expect(decodeCore(SECRET, core)).toEqual({ core, tag, kind, nonce });
        expect(decodeCore(SECRET, core.toLowerCase())?.kind).toBe(kind);
      }
    }
  });

  it('rejects tampered cores and wrong secrets', () => {
    const core = encodeCore(SECRET, tag, 'api_key', 7);
    const flipped = core.slice(0, 3) + (core[3] === 'A' ? 'B' : 'A') + core.slice(4);
    expect(decodeCore(SECRET, flipped)).toBeNull();
    expect(decodeCore('wrong-secret-xxxxxxxxx', core)).toBeNull();
    expect(decodeCore(SECRET, 'AAAAAAAAAAAAAAAA')).toBeNull();
  });

  it('every formatted credential can be scanned back to its core', () => {
    const ctx = { rng: new Rng('fmt'), domain: 'corp.internal', now: 1_700_000_000 };
    for (const kind of CANARY_KINDS) {
      const core = encodeCore(SECRET, tag, kind, 42);
      const token = formatCanary(kind, core, ctx);
      const found = scanForCores(SECRET, `some text ${token} more text`);
      expect(
        found.map((f) => f.core),
        `${kind}: ${token}`,
      ).toContain(core);
    }
  });

  it('formats AWS access keys in the real key-ID shape', () => {
    const core = encodeCore(SECRET, tag, 'aws_access_key', 1);
    const key = formatCanary('aws_access_key', core, { rng: new Rng('a'), domain: 'x', now: 0 });
    expect(key).toMatch(/^AKIA[A-Z2-7]{16}$/);
  });

  it('finds cores inside JWT payloads, URL-encoding and base64 blobs', () => {
    const jwtCore = encodeCore(SECRET, tag, 'jwt', 3);
    const jwt = formatCanary('jwt', jwtCore, { rng: new Rng('j'), domain: 'x', now: 0 });
    expect(scanForCores(SECRET, `Authorization: Bearer ${jwt}`).map((d) => d.core)).toContain(
      jwtCore,
    );

    const hint = encodeCore(SECRET, tag, 'b64_hint', 9);
    const blob = btoa(`next=/auth/recover?step=4&ticket=${hint.toLowerCase()}`);
    expect(scanForCores(SECRET, blob).map((d) => d.core)).toContain(hint);

    const enc = encodeURIComponent(`pw=Adm${hint.toLowerCase()}!`);
    expect(scanForCores(SECRET, enc).map((d) => d.core)).toContain(hint);
  });

  it('does not report false positives on ordinary text', () => {
    const text =
      'The quick brown fox jumps over the lazy dog '.repeat(200) + 'AKIAIOSFODNN7EXAMPLE';
    expect(scanForCores(SECRET, text)).toEqual([]);
  });
});

describe('canary unlinkability', () => {
  it('tokens from one session share no visible substring (no honeypot fingerprint)', () => {
    const cores = Array.from({ length: 20 }, (_, i) =>
      encodeCore(SECRET, tag, CANARY_KINDS[i % 12]!, i),
    );
    expect(cores.some((c) => c.includes(tag))).toBe(false);
    // No common 4-char substring across all cores.
    const first = cores[0]!;
    for (let i = 0; i + 4 <= 16; i++) {
      const sub = first.slice(i, i + 4);
      expect(cores.every((c) => c.includes(sub))).toBe(false);
    }
    for (const c of cores) expect(decodeCore(SECRET, c)?.tag).toBe(tag);
  });
});
