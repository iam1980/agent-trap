/**
 * "Likely same operator": sessions that behaved identically, grouped as an inference.
 *
 * Actors (actors.ts) are proof: one session came back with something the trap handed only
 * to another. Operator groups are weaker and kept apart: two sessions count as twins when
 * they sent the same set of headers (fingerprint) AND walked the trap in nearly the same
 * order AND made a similar number of requests AND started within a couple of days of each
 * other. The fingerprint alone is never enough: every bare HTTP library sends the same few
 * headers, so unrelated tools share it. Identical multi-step paths through a maze that
 * differs per session are what make chance unlikely.
 */
import { createHash } from 'node:crypto';
import { refKey } from './actors.js';
import type { SessionRef } from './store.js';

/** Requests compared from the start of each session. */
export const SEQ_LEN = 40;
/** Order-aware similarity (LCS over the longer sequence) needed to be twins. */
export const MIN_SIMILARITY = 0.8;
/** Smaller request count over the larger. */
export const MIN_COUNT_RATIO = 0.8;
/** Sessions with fewer requests say too little about how they move. */
export const MIN_REQUESTS = 5;
/** Twins must have started this close together. */
export const MAX_START_GAP_MS = 48 * 3_600_000;

export interface OperatorCandidate extends SessionRef {
  fingerprint: string;
  createdAt: number;
  requests: number;
  /** Normalized paths, oldest first (at most SEQ_LEN). */
  sequence: string[];
}

export interface OperatorEdge {
  a: SessionRef;
  b: SessionRef;
  similarity: number;
}

export interface OperatorGroup {
  id: string;
  fingerprint: string;
  members: SessionRef[];
  /** Lowest and highest similarity among the pairs that joined the group. */
  similarity: { min: number; max: number };
  firstStart: number;
  lastStart: number;
}

/**
 * A path with what differs per session or per run taken out: the query string (tickets,
 * refs), numbers (seeded user ids, chapters, dates in file names) and long tokens.
 */
export function normalizePath(path: string): string {
  const p = path.split('?')[0]!.split('#')[0]!;
  return p
    .split('/')
    .map((seg) => {
      if (/^[A-Za-z0-9_-]{12,}$/.test(seg)) return '<id>';
      const s = seg.replace(/\d+/g, '#');
      // Mixed letters and digits, 8+ long: a token, not a word.
      if (s !== seg && /^[A-Za-z0-9_#-]{8,}$/.test(s) && /[A-Za-z]/.test(seg)) return '<id>';
      return s;
    })
    .join('/');
}

/** Longest common subsequence length (order-aware, gaps allowed). */
export function lcs(a: readonly string[], b: readonly string[]): number {
  if (!a.length || !b.length) return 0;
  let prev = new Array<number>(b.length + 1).fill(0);
  for (let i = 1; i <= a.length; i++) {
    const cur = new Array<number>(b.length + 1).fill(0);
    for (let j = 1; j <= b.length; j++)
      cur[j] = a[i - 1] === b[j - 1] ? prev[j - 1]! + 1 : Math.max(prev[j]!, cur[j - 1]!);
    prev = cur;
  }
  return prev[b.length]!;
}

/** 0..1: how much of the longer sequence the other one follows, in order. */
export function sequenceSimilarity(a: readonly string[], b: readonly string[]): number {
  const n = Math.max(a.length, b.length);
  return n ? lcs(a, b) / n : 0;
}

/** Similarity if `a` and `b` are twins, else undefined. */
export function twinSimilarity(a: OperatorCandidate, b: OperatorCandidate): number | undefined {
  if (!a.fingerprint || a.fingerprint !== b.fingerprint) return undefined;
  if (Math.min(a.requests, b.requests) < MIN_REQUESTS) return undefined;
  if (Math.min(a.requests, b.requests) / Math.max(a.requests, b.requests) < MIN_COUNT_RATIO)
    return undefined;
  if (Math.abs(a.createdAt - b.createdAt) > MAX_START_GAP_MS) return undefined;
  const sim = sequenceSimilarity(a.sequence, b.sequence);
  return sim >= MIN_SIMILARITY ? sim : undefined;
}

/**
 * Stable, short id for a group, from its smallest member. The sensor counts too: traps before
 * 0.6.5 could give one visitor the same session id, so two groups can share a session id.
 */
export function operatorId(members: SessionRef[]): string {
  const keys = members.map(refKey).sort();
  return keys.length
    ? `O-${createHash('sha256').update(keys[0]!).digest('hex').slice(0, 8)}`
    : 'O-?';
}

/** Twin pairs joined transitively (union-find). Only sessions with a twin are returned. */
export function operatorGroups(cands: OperatorCandidate[]): OperatorGroup[] {
  const byFp = new Map<string, OperatorCandidate[]>();
  for (const c of cands) {
    if (!c.fingerprint || c.requests < MIN_REQUESTS) continue;
    const list = byFp.get(c.fingerprint) ?? [];
    list.push(c);
    byFp.set(c.fingerprint, list);
  }
  const parent = new Map<string, string>();
  const find = (k: string): string => {
    let r = k;
    while (parent.get(r) !== r) r = parent.get(r)!;
    parent.set(k, r);
    return r;
  };
  const edges: OperatorEdge[] = [];
  const byKey = new Map<string, OperatorCandidate>();
  for (const list of byFp.values()) {
    if (list.length < 2) continue;
    list.sort((x, y) => x.createdAt - y.createdAt);
    for (let i = 0; i < list.length; i++)
      for (let j = i + 1; j < list.length; j++) {
        const a = list[i]!;
        const b = list[j]!;
        if (b.createdAt - a.createdAt > MAX_START_GAP_MS) break; // sorted: none later fit
        const sim = twinSimilarity(a, b);
        if (sim === undefined) continue;
        const ka = refKey(a);
        const kb = refKey(b);
        for (const [k, c] of [
          [ka, a],
          [kb, b],
        ] as const) {
          if (!parent.has(k)) parent.set(k, k);
          byKey.set(k, c);
        }
        const ra = find(ka);
        const rb = find(kb);
        if (ra !== rb) parent.set(ra, rb);
        edges.push({
          a: { sensor: a.sensor, id: a.id },
          b: { sensor: b.sensor, id: b.id },
          similarity: sim,
        });
      }
  }
  const groups = new Map<string, { members: OperatorCandidate[]; sims: number[] }>();
  for (const k of parent.keys()) {
    const root = find(k);
    const g = groups.get(root) ?? { members: [], sims: [] };
    g.members.push(byKey.get(k)!);
    groups.set(root, g);
  }
  for (const e of edges) groups.get(find(refKey(e.a)))!.sims.push(e.similarity);
  return [...groups.values()]
    .map((g) => {
      const members = g.members.map((m) => ({ sensor: m.sensor, id: m.id }));
      const starts = g.members.map((m) => m.createdAt);
      return {
        id: operatorId(members),
        fingerprint: g.members[0]!.fingerprint,
        members,
        similarity: { min: Math.min(...g.sims), max: Math.max(...g.sims) },
        firstStart: Math.min(...starts),
        lastStart: Math.max(...starts),
      };
    })
    .sort((a, b) => b.lastStart - a.lastStart);
}

/** Two twins that started this close together were launched together, not by chance. */
export const TOGETHER_MS = 10 * 60_000;

export interface StrengthMember {
  category: string;
  ip: string | null;
  userAgent: string;
  createdAt: number;
}

export type OperatorReason = 'ai-agent' | 'same-ip' | 'rotating-ua' | 'together';

/**
 * How far a group's own evidence goes. Matching headers and walk prove the same tool with
 * the same configuration; two unrelated people running a stock scanner's default wordlist
 * match too. It reads as one operator only with something a stock tool does not explain:
 *  - ai-agent: an LLM picks its own route through a maze that differs per session, so two
 *    runs taking the same steps in the same order are one prompt and one setup;
 *  - same-ip: at least half of the runs came from an address that ran it more than once. One
 *    repeated address in a big group says nothing about the others (your own are left out);
 *  - rotating-ua: the user agent changes between runs while headers and walk stay the same,
 *    which is deliberate, per-run disguise (a stock tool sends the same default);
 *  - together: most runs started within minutes of another one, i.e. launched together. A
 *    single close pair is not enough: in a big group spread over two days one happens by
 *    chance.
 */
export function operatorStrength(members: StrengthMember[]): {
  strength: 'operator' | 'tool';
  reasons: OperatorReason[];
} {
  const reasons: OperatorReason[] = [];
  if (members.some((m) => m.category === 'ai-agent')) reasons.push('ai-agent');
  const ipCount = new Map<string, number>();
  for (const m of members) if (m.ip) ipCount.set(m.ip, (ipCount.get(m.ip) ?? 0) + 1);
  const repeated = [...ipCount.values()].filter((n) => n > 1).reduce((a, n) => a + n, 0);
  if (repeated > 0 && repeated >= members.length / 2) reasons.push('same-ip');
  // Rotation: most runs have a user agent of their own (no one value covers over half).
  const uaCount = new Map<string, number>();
  for (const m of members) uaCount.set(m.userAgent, (uaCount.get(m.userAgent) ?? 0) + 1);
  if (members.length >= 2 && Math.max(...uaCount.values()) <= members.length / 2)
    reasons.push('rotating-ua');
  const starts = members.map((m) => m.createdAt).sort((a, b) => a - b);
  const close = starts.filter(
    (s, i) =>
      (i > 0 && s - starts[i - 1]! <= TOGETHER_MS) ||
      (i < starts.length - 1 && starts[i + 1]! - s <= TOGETHER_MS),
  ).length;
  if (members.length >= 2 && close >= members.length / 2) reasons.push('together');
  return { strength: reasons.length ? 'operator' : 'tool', reasons };
}

export interface RouteStep {
  /** Normalized path (see normalizePath). */
  path: string;
  /** Sessions that took this step in this order, the reference session included. */
  seen: number;
  /** Median wait before this request, where the sessions recorded one. */
  pauseMs: number | null;
}

/** For each position in `a`, the position in `b` it lines up with (-1: none). */
export function align(a: readonly string[], b: readonly string[]): number[] {
  const w = b.length + 1;
  const t = new Uint16Array((a.length + 1) * w);
  for (let i = 1; i <= a.length; i++)
    for (let j = 1; j <= b.length; j++)
      t[i * w + j] =
        a[i - 1] === b[j - 1]
          ? t[(i - 1) * w + j - 1]! + 1
          : Math.max(t[(i - 1) * w + j]!, t[i * w + j - 1]!);
  const out = new Array<number>(a.length).fill(-1);
  for (let i = a.length, j = b.length; i > 0 && j > 0;) {
    if (a[i - 1] === b[j - 1]) out[--i] = --j;
    else if (t[(i - 1) * w + j]! >= t[i * w + j - 1]!) i--;
    else j--;
  }
  return out;
}

/** Sessions tried as the reference: enough to find a typical one in a very large group. */
const MAX_REFERENCES = 40;

/**
 * The route a group shares: the walk of its most typical session (closest to all others),
 * with how many sessions took each step, and how close each session is to it.
 */
export function sharedRoute(walks: { path: string; pauseMs?: number }[][]): {
  reference: number;
  steps: RouteStep[];
  similarity: number[];
} {
  const seqs = walks.map((w) => w.map((s) => s.path));
  if (!seqs.length) return { reference: -1, steps: [], similarity: [] };
  let reference = 0;
  let similarity: number[] = [];
  let best = -1;
  for (let i = 0; i < Math.min(seqs.length, MAX_REFERENCES); i++) {
    const sims = seqs.map((s) => sequenceSimilarity(seqs[i]!, s));
    const total = sims.reduce((x, y) => x + y, 0);
    if (total > best) {
      best = total;
      reference = i;
      similarity = sims;
    }
  }
  const ref = seqs[reference]!;
  const seen = new Array<number>(ref.length).fill(0);
  const pauses = ref.map(() => [] as number[]);
  walks.forEach((walk, k) => {
    align(ref, seqs[k]!).forEach((j, i) => {
      if (j < 0) return;
      seen[i]!++;
      const p = walk[j]!.pauseMs;
      if (p !== undefined) pauses[i]!.push(p);
    });
  });
  return {
    reference,
    similarity,
    steps: ref.map((path, i) => {
      const p = pauses[i]!.sort((x, y) => x - y);
      return { path, seen: seen[i]!, pauseMs: p.length ? p[p.length >> 1]! : null };
    }),
  };
}
