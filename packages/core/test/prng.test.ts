import { describe, expect, it } from 'vitest';
import { Rng, hash128, hashHex, pageRng } from '../src/prng.js';

describe('prng', () => {
  it('is deterministic for the same seed', () => {
    const a = new Rng('seed-1');
    const b = new Rng('seed-1');
    for (let i = 0; i < 100; i++) expect(a.next()).toBe(b.next());
  });

  it('diverges for different seeds', () => {
    const a = new Rng('seed-1');
    const b = new Rng('seed-2');
    const same = Array.from({ length: 50 }, () => a.next() === b.next()).filter(Boolean).length;
    expect(same).toBeLessThan(2);
  });

  it('produces values in range with a sane distribution', () => {
    const r = new Rng('dist');
    const buckets = new Array(10).fill(0);
    for (let i = 0; i < 10_000; i++) {
      const v = r.next();
      expect(v).toBeGreaterThanOrEqual(0);
      expect(v).toBeLessThan(1);
      buckets[Math.floor(v * 10)]++;
    }
    for (const b of buckets) expect(b).toBeGreaterThan(800);
  });

  it('int() is inclusive and sample() returns distinct items', () => {
    const r = new Rng('x');
    const seen = new Set<number>();
    for (let i = 0; i < 500; i++) seen.add(r.int(1, 3));
    expect([...seen].sort()).toEqual([1, 2, 3]);
    const s = r.sample([1, 2, 3, 4, 5], 5);
    expect(new Set(s).size).toBe(5);
  });

  it('pageRng depends on both seed and key', () => {
    expect(pageRng('s', '/a').next()).toBe(pageRng('s', '/a').next());
    expect(pageRng('s', '/a').next()).not.toBe(pageRng('s', '/b').next());
    expect(pageRng('s1', '/a').next()).not.toBe(pageRng('s2', '/a').next());
  });

  it('hashes are stable', () => {
    expect(hash128('abc')).toEqual(hash128('abc'));
    expect(hashHex('abc')).toMatch(/^[0-9a-f]{32}$/);
    expect(hashHex('abc')).not.toBe(hashHex('abd'));
  });
});
