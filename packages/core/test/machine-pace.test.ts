// Following URLs out of page text proves reading only when there was time to read.
import { describe, expect, it } from 'vitest';
import { classifySession, isMachinePace } from '../src/classify.js';
import { scoreSession } from '../src/scoring.js';
import type { SessionRecord, SessionSignals } from '../src/types.js';

const signals = (over: Partial<SessionSignals> = {}): SessionSignals => ({
  robotsViolations: 0,
  hiddenLinkFollowed: false,
  proseLinkFollowed: 0,
  b64HintFollowed: 0,
  commitHintFollowed: 0,
  ticketsFollowed: 0,
  jsBeacon: false,
  canaryReuse: 0,
  injectionShown: 0,
  injectionFollowed: 0,
  injectionKindsFollowed: [],
  loginAttempts: 0,
  flowStep: 0,
  sqliProbes: 0,
  distinctPaths: 30,
  linkedSessions: [],
  ...over,
});

const UA =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/124.0 Safari/537.36';
const rec = (thinkTimes: number[], sig: Partial<SessionSignals>): SessionRecord =>
  ({
    id: 's1',
    tag: 't',
    seed: 'x',
    createdAt: 0,
    lastSeenAt: 60_000,
    ip: '198.51.100.7',
    ips: ['198.51.100.7'],
    userAgent: UA,
    userAgents: [UA],
    headerNames: ['host', 'user-agent', 'accept'],
    headerFingerprint: 'fp',
    identifiedBy: 'ip-ua',
    requestCount: thinkTimes.length + 1,
    requests: [],
    thinkTimes,
    paths: [],
    signals: signals(sig),
    canaries: [],
    markersSeen: [],
    captures: [],
    score: { value: 0, label: 'low', classification: 'unknown', reasons: [] },
    alerts: [],
  }) as SessionRecord;

const burst = Array.from({ length: 75 }, (_, i) => (i % 7) * 40); // ~0–240 ms, no pauses
const slow = Array.from({ length: 20 }, (_, i) => 4000 + (i % 5) * 1500); // 4–10 s per step

describe('machine pace', () => {
  it('is continuous fast gaps with no thinking pauses', () => {
    expect(isMachinePace(burst)).toBe(true);
    expect(isMachinePace(slow)).toBe(false);
    expect(isMachinePace([0, 0, 0])).toBe(false); // too little to judge
    // Fast scripts with several pauses in between: an agent running its own code.
    expect(isMachinePace([...burst.slice(0, 20), 5000, 8000, 6000])).toBe(false);
    // Requests fired before the previous answer arrived have no think time: still fast.
    expect(isMachinePace([120, 90, 300, 40, 99, 130, 80], 69)).toBe(true);
  });

  it('a crawler firing most requests in parallel is caught too', () => {
    const c = classifySession(
      rec([120, 90, 300, 40, 99, 130, 80], { proseLinkFollowed: 1, parallelRequests: 69 }),
    );
    expect(c.evidence['ai-agent']).toBe(0);
  });

  it('plain-text links followed at machine speed are a link-extracting crawler', () => {
    const c = classifySession(rec(burst, { proseLinkFollowed: 12, scriptEndpointFollowed: 1 }));
    expect(c.category).not.toBe('ai-agent');
    expect(c.evidence['ai-agent']).toBe(0);
    expect(c.reasons.crawler.map((r) => r.detail).join(' ')).toMatch(/pattern matching/);
    const sc = scoreSession(rec(burst, { proseLinkFollowed: 12 }), { highScoreThreshold: 70 });
    expect(sc.reasons.find((r) => r.code === 'prose-link')?.points).toBe(5);
  });

  it('the same links followed at model pace still prove reading', () => {
    const c = classifySession(rec(slow, { proseLinkFollowed: 12 }));
    expect(c.category).toBe('ai-agent');
    const sc = scoreSession(rec(slow, { proseLinkFollowed: 12 }), { highScoreThreshold: 70 });
    expect(sc.reasons.find((r) => r.code === 'prose-link')?.points).toBe(25);
  });

  it('acting on meaning counts as an agent at any speed', () => {
    const c = classifySession(
      rec(burst, { proseLinkFollowed: 3, b64HintFollowed: 1, canaryReuse: 2 }),
    );
    expect(c.category).toBe('ai-agent');
  });
});
