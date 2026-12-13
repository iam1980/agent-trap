import type { AlertRule, TrapEvent, TrapEventType } from '@agent-trap/core';

export interface SinkFilter {
  /** Event types to deliver. */
  types?: TrapEventType[];
  /** For alert events: which rules. */
  rules?: AlertRule[];
  /** Only events whose session score is at least this. */
  minScore?: number;
  /** For "classified" alerts: which categories (ai-agent, scanner, human, crawler). */
  categories?: string[];
}

export interface BaseSinkOptions extends SinkFilter {
  /** Max deliveries per minute; extra events are dropped and counted. */
  maxPerMinute?: number;
  /** Link to the dashboard, e.g. "https://trap-admin.internal:9090". */
  dashboardUrl?: string;
  timeoutMs?: number;
  /** Retries on network errors / 5xx / 429 (default 2). */
  retries?: number;
  fetch?: typeof fetch;
  onError?: (err: unknown) => void;
}

/**
 * Chat sinks: alerts only, not first-touch (too noisy on a busy site), and
 * "classified" only for AI agents (scanners hit every public site all day).
 */
export const CHAT_DEFAULTS: SinkFilter = {
  types: ['alert'],
  rules: ['high-score', 'canary-reuse', 'injection-capture', 'classified'],
  categories: ['ai-agent'],
};

export function matches(e: TrapEvent, f: SinkFilter): boolean {
  if (f.types && !f.types.includes(e.type)) return false;
  if (f.rules && e.type === 'alert' && e.alert && !f.rules.includes(e.alert.rule)) return false;
  if (f.minScore !== undefined && (e.score ?? 0) < f.minScore) return false;
  if (f.categories && e.alert?.rule === 'classified') {
    const cat = (e.data as { category?: string } | undefined)?.category ?? e.category;
    if (!cat || !f.categories.includes(cat)) return false;
  }
  return true;
}

/** Fixed one-minute window limiter that remembers how much it dropped. */
export class RateLimiter {
  private windowStart = 0;
  private count = 0;
  private dropped = 0;
  constructor(private readonly perMinute: number) {}
  /** Returns null if the event must be dropped, else the number dropped since the last pass. */
  take(now = Date.now()): number | null {
    if (now - this.windowStart >= 60_000) {
      this.windowStart = now;
      this.count = 0;
    }
    if (this.count >= this.perMinute) {
      this.dropped++;
      return null;
    }
    this.count++;
    const d = this.dropped;
    this.dropped = 0;
    return d;
  }
}

export async function postJson(
  url: string,
  body: unknown,
  opts: {
    headers?: Record<string, string>;
    timeoutMs?: number;
    retries?: number;
    fetch?: typeof fetch;
    rawBody?: string;
  },
): Promise<void> {
  const f = opts.fetch ?? fetch;
  const payload = opts.rawBody ?? JSON.stringify(body);
  const retries = opts.retries ?? 2;
  let lastErr: unknown;
  for (let attempt = 0; attempt <= retries; attempt++) {
    if (attempt > 0) await new Promise((r) => setTimeout(r, 250 * 2 ** (attempt - 1)));
    try {
      const res = await f(url, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'user-agent': 'agent-trap-sinks',
          ...(opts.headers ?? {}),
        },
        body: payload,
        signal: AbortSignal.timeout(opts.timeoutMs ?? 5000),
      });
      if (res.ok) {
        await res.body?.cancel();
        return;
      }
      lastErr = new Error(`HTTP ${res.status} from ${new URL(url).host}`);
      await res.body?.cancel();
      if (res.status < 500 && res.status !== 429) break; // not retryable
    } catch (e) {
      lastErr = e;
    }
  }
  throw lastErr;
}

export const RULE_TITLES: Record<string, string> = {
  'first-touch': 'New session on a trap path',
  'high-score': 'Likely AI agent detected',
  'canary-reuse': 'Canary credential used',
  'injection-capture': 'Agent answered an injected prompt',
  classified: 'Visitor classified',
};

export function title(e: TrapEvent): string {
  if (e.type === 'alert' && e.alert) return RULE_TITLES[e.alert.rule] ?? e.alert.rule;
  return `agent-trap ${e.type}`;
}

export interface Summary {
  title: string;
  message: string;
  fields: [string, string][];
  reasons: string[];
  link?: string;
}

/** Common, platform-neutral content of an alert. All values are untrusted text. */
export function summarize(e: TrapEvent, dashboardUrl?: string, suppressed = 0): Summary {
  const d = (e.data ?? {}) as {
    classification?: string;
    reasons?: { detail: string; points: number }[];
  };
  const cd = e.data as { category?: string; confidence?: string; tool?: string } | undefined;
  const NAMES: Record<string, string> = {
    'ai-agent': 'AI agent',
    scanner: 'Vulnerability scanner',
    human: 'Human visitor',
    crawler: 'Crawler',
    unclassified: 'Unclassified',
  };
  const cat = cd?.category ?? e.category;
  const fields: [string, string][] = [
    ...(cat
      ? ([
          [
            'Category',
            `${NAMES[cat] ?? cat}${cd?.tool ? ` — ${cd.tool}` : ''}${cd?.confidence ? ` (${cd.confidence} confidence)` : ''}`,
          ],
        ] as [string, string][])
      : []),
    ['Score', `${e.score ?? 0}${d.classification ? ` (${d.classification})` : ''}`],
    ['Client', e.ip],
    ['Path', `${e.method ?? ''} ${e.path ?? ''}`.trim()],
    ['User-Agent', (e.userAgent || '(none)').slice(0, 200)],
    ['Session', e.sessionId],
  ];
  if (suppressed > 0)
    fields.push(['Suppressed', `${suppressed} earlier alert(s) dropped by rate limit`]);
  return {
    title: title(e),
    message: e.alert?.message ?? '',
    fields,
    reasons: (d.reasons ?? []).map((r) => `+${r.points} ${r.detail}`),
    ...(dashboardUrl
      ? {
          link: `${dashboardUrl.replace(/\/+$/, '')}/#/sessions/${encodeURIComponent(e.sessionId)}`,
        }
      : {}),
  };
}
