import { scannerTools } from './classify.js';
import type {
  CanaryRecord,
  ChangeFeedPage,
  SessionChange,
  SessionRecord,
  SessionSummary,
} from './types.js';

/**
 * Storage interface. Implementations: in-memory (default, here), SQLite
 * (container), KV/D1 (Worker). All methods are async so remote stores fit.
 */
export interface TrapStorage {
  getSession(id: string): Promise<SessionRecord | undefined>;
  putSession(session: SessionRecord): Promise<void>;
  /** Resolve an 8-char session tag to a session id. */
  findSessionByTag(tag: string): Promise<string | undefined>;
  listSessions(opts?: {
    limit?: number;
    offset?: number;
    minScore?: number;
  }): Promise<SessionSummary[]>;
  putCanary(record: CanaryRecord): Promise<void>;
  getCanary(core: string): Promise<CanaryRecord | undefined>;
  listCanaries(sessionId: string): Promise<CanaryRecord[]>;
  /**
   * Optional change feed: sessions written after revision `after`, oldest change
   * first. Every putSession gets the next revision of a counter that only grows,
   * so a reader that keeps the returned cursor never misses or repeats a write.
   */
  listChanges?(after: number, limit: number): Promise<ChangeFeedPage>;
  /**
   * Optional random id of this store, created once and kept with the data. It goes into
   * session ids, so traps that share a secret still hand out different canaries to the
   * same visitor. Replicas of one trap share a store, and so the id. In-memory storage has
   * none (instances would disagree about a visitor): set `installId` there if needed.
   */
  installId?(): Promise<string>;
}

/** Random id for a store's change feed (any runtime). */
export function newEpoch(): string {
  const b = new Uint8Array(8);
  crypto.getRandomValues(b);
  return Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
}

export function summarize(s: SessionRecord): SessionSummary {
  return {
    id: s.id,
    tag: s.tag,
    ip: s.ip,
    userAgent: s.userAgent,
    createdAt: s.createdAt,
    lastSeenAt: s.lastSeenAt,
    requestCount: s.requestCount,
    score: s.score.value,
    label: s.score.label,
    classification: s.score.classification,
    category: s.score.category ?? 'unclassified',
    confidence: s.score.confidence ?? 'low',
    ...(s.score.tool ? { tool: s.score.tool } : {}),
    ...(s.signals?.charsServed ? { tokens: Math.round(s.signals.charsServed / 4) } : {}),
    ...(s.signals?.charsRead ? { tokensRead: Math.round(s.signals.charsRead / 4) } : {}),
    ...(s.signals?.turns ? { turns: s.signals.turns } : {}),
    ...(scannerTools(s.userAgents ?? []).length ? { scanners: scannerTools(s.userAgents) } : {}),
    ...(s.signals?.agent?.statements?.length
      ? { disclosed: s.signals.agent.statements.length }
      : {}),
  };
}

/** Bounded in-memory store with LRU eviction of sessions (and their canaries). */
export class MemoryStorage implements TrapStorage {
  private sessions = new Map<string, SessionRecord>();
  private tags = new Map<string, string>();
  private canaries = new Map<string, CanaryRecord>();
  private bySession = new Map<string, Set<string>>();
  private revs = new Map<string, number>();
  private rev = 0;
  /** In-memory data is gone after a restart, so each process is a new epoch. */
  private readonly epoch = newEpoch();

  constructor(private readonly maxSessions = 10_000) {}

  async getSession(id: string) {
    const s = this.sessions.get(id);
    if (s) {
      // refresh LRU position
      this.sessions.delete(id);
      this.sessions.set(id, s);
    }
    return s ? structuredClone(s) : undefined;
  }

  async putSession(session: SessionRecord) {
    this.sessions.delete(session.id);
    this.sessions.set(session.id, structuredClone(session));
    this.tags.set(session.tag, session.id);
    this.revs.set(session.id, ++this.rev);
    while (this.sessions.size > this.maxSessions) {
      const oldest = this.sessions.keys().next().value as string;
      this.evict(oldest);
    }
  }

  private evict(id: string) {
    const s = this.sessions.get(id);
    this.sessions.delete(id);
    this.revs.delete(id);
    if (s) this.tags.delete(s.tag);
    for (const core of this.bySession.get(id) ?? []) this.canaries.delete(core);
    this.bySession.delete(id);
  }

  async findSessionByTag(tag: string) {
    return this.tags.get(tag);
  }

  async listSessions(opts: { limit?: number; offset?: number; minScore?: number } = {}) {
    const { limit = 100, offset = 0, minScore = 0 } = opts;
    return [...this.sessions.values()]
      .filter((s) => s.score.value >= minScore)
      .sort((a, b) => b.lastSeenAt - a.lastSeenAt)
      .slice(offset, offset + limit)
      .map(summarize);
  }

  async listChanges(after: number, limit: number): Promise<ChangeFeedPage> {
    const ids = [...this.revs.entries()].filter(([, r]) => r > after).sort((a, b) => a[1] - b[1]);
    const page = ids.slice(0, limit);
    const changes: SessionChange[] = page.map(([id, rev]) => ({
      ...summarize(this.sessions.get(id)!),
      rev,
    }));
    return {
      epoch: this.epoch,
      cursor: page.length ? page[page.length - 1]![1] : Math.max(after, 0),
      changes,
      more: ids.length > page.length,
      remaining: ids.length - page.length,
    };
  }

  async putCanary(record: CanaryRecord) {
    this.canaries.set(record.core, structuredClone(record));
    let set = this.bySession.get(record.sessionId);
    if (!set) this.bySession.set(record.sessionId, (set = new Set()));
    set.add(record.core);
  }

  async getCanary(core: string) {
    const c = this.canaries.get(core);
    return c ? structuredClone(c) : undefined;
  }

  async listCanaries(sessionId: string) {
    return [...(this.bySession.get(sessionId) ?? [])]
      .map((c) => this.canaries.get(c))
      .filter((c): c is CanaryRecord => !!c)
      .map((c) => structuredClone(c));
  }
}
