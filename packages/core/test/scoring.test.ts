import { describe, expect, it } from 'vitest';
import { coefficientOfVariation, median, scoreSession } from '../src/scoring.js';
import type { SessionRecord } from '../src/types.js';

function session(
  over: Partial<SessionRecord> = {},
  sig: Partial<SessionRecord['signals']> = {},
): SessionRecord {
  return {
    id: 's1',
    tag: 'AAAAAAAA',
    seed: 'x',
    createdAt: 0,
    lastSeenAt: 0,
    ip: '192.0.2.1',
    ips: [],
    userAgent: 'Mozilla/5.0 (Macintosh) AppleWebKit/537.36 Chrome/131.0 Safari/537.36',
    userAgents: [],
    headerNames: ['accept', 'accept-language', 'sec-fetch-mode', 'sec-ch-ua', 'user-agent'],
    headerFingerprint: '',
    identifiedBy: 'cookie',
    requestCount: 1,
    requests: [],
    thinkTimes: [],
    paths: [],
    signals: {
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
      distinctPaths: 1,
      linkedSessions: [],
      ...sig,
    },
    canaries: [],
    markersSeen: [],
    captures: [],
    score: { value: 0, label: 'low', classification: 'unknown', reasons: [] },
    alerts: [],
    ...over,
  };
}

describe('scoring', () => {
  it('stats helpers', () => {
    expect(median([3, 1, 2])).toBe(2);
    expect(median([1, 2, 3, 4])).toBe(2.5);
    expect(coefficientOfVariation([5, 5, 5])).toBe(0);
  });

  it('a lone trap hit from a full browser is low', () => {
    const s = scoreSession(session(), { highScoreThreshold: 70 });
    expect(s.value).toBe(10);
    expect(s.label).toBe('low');
  });

  it('content-reading behaviour + LLM rhythm scores as likely LLM agent with reasons', () => {
    const s = scoreSession(
      session(
        {
          userAgent: 'python-httpx/0.27',
          headerNames: ['accept', 'user-agent'],
          thinkTimes: [4200, 6100, 3900, 8000, 5100],
        },
        { proseLinkFollowed: 1, b64HintFollowed: 1, flowStep: 4, ticketsFollowed: 3 },
      ),
      { highScoreThreshold: 70 },
    );
    expect(s.value).toBe(100);
    expect(s.label).toBe('likely-llm-agent');
    expect(s.classification).toBe('llm-agent');
    const codes = s.reasons.map((r) => r.code);
    expect(codes).toEqual(
      expect.arrayContaining([
        'prose-link',
        'decoded-hint',
        'llm-rhythm',
        'automation-ua',
        'multi-step',
      ]),
    );
    for (const r of s.reasons) expect(r.detail.length).toBeGreaterThan(10);
  });

  it('fast wordlist bursts classify as scanner, not LLM', () => {
    const s = scoreSession(
      session(
        { userAgent: 'Mozilla/5.0 zgrab', thinkTimes: [20, 15, 30, 22, 18, 25] },
        { distinctPaths: 40 },
      ),
      { highScoreThreshold: 70 },
    );
    expect(s.classification).toBe('scanner');
    expect(s.reasons.map((r) => r.code)).toContain('burst-rhythm');
  });

  it('fast bursts separated by multi-second pauses = agent running scripts, not a scanner', () => {
    // Shape of a real session: curl loops (~30 ms gaps) with model "thinking" pauses between runs.
    const think = [
      ...Array(40).fill(31),
      6400,
      ...Array(30).fill(28),
      9100,
      ...Array(25).fill(35),
      4700,
      12000,
    ];
    const s = scoreSession(
      session({ userAgent: 'curl/7.88.1', thinkTimes: think }, { distinctPaths: 140, flowStep: 3 }),
      { highScoreThreshold: 70 },
    );
    const codes = s.reasons.map((r) => r.code);
    expect(codes).toContain('scripted-bursts');
    expect(codes).not.toContain('burst-rhythm');
    expect(s.classification).toBe('llm-agent');
    expect(s.reasons.find((r) => r.code === 'scripted-bursts')!.detail).toContain('4 pauses');
  });

  it('a continuous fast stream stays a scanner', () => {
    const s = scoreSession(
      session({ userAgent: 'curl/7.88.1', thinkTimes: Array(60).fill(25) }, { distinctPaths: 60 }),
      { highScoreThreshold: 70 },
    );
    expect(s.reasons.map((r) => r.code)).toContain('burst-rhythm');
    expect(s.classification).toBe('scanner');
  });

  it('flags browser UA without Sec-Fetch headers and spoofed bots', () => {
    const s = scoreSession(session({ headerNames: ['user-agent', 'accept'] }), {
      highScoreThreshold: 70,
      spoofedBot: 'googlebot',
    });
    const codes = s.reasons.map((r) => r.code);
    expect(codes).toContain('ua-mismatch');
    expect(codes).toContain('spoofed-bot');
  });
});
