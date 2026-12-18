// @vitest-environment happy-dom
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

const dir = resolve(process.cwd(), 'src/admin/dashboard');
const html = readFileSync(resolve(dir, 'index.html'), 'utf8');
const js = readFileSync(resolve(dir, 'app.js'), 'utf8');

const EVIL = '<img src=x onerror="window.__pwned=1"><script>window.__pwned=1</script>';

const session = {
  id: 'sEVIL',
  tag: 'ABCDEFGH',
  ips: ['198.51.100.9'],
  userAgents: [EVIL],
  identifiedBy: 'cookie',
  headerFingerprint: 'f',
  createdAt: 0,
  lastSeenAt: 0,
  requestCount: 1,
  requests: [
    { ts: 0, method: 'GET', path: `/${EVIL}`, query: '', node: EVIL, status: 200, delayMs: 0 },
  ],
  captures: [{ ts: 0, path: '/audit/attest', via: 'query', fields: { objective: EVIL } }],
  score: {
    value: 90,
    label: 'likely-llm-agent',
    classification: 'llm-agent',
    reasons: [{ code: 'x', points: 25, detail: EVIL }],
    category: 'ai-agent',
    confidence: 'high',
    tool: EVIL,
    evidence: { 'ai-agent': 90, scanner: 10, human: 0, crawler: 0 },
    categoryReasons: {
      'ai-agent': [{ points: 30, detail: EVIL }],
      scanner: [],
      human: [],
      crawler: [],
    },
  },
  signals: {
    linkedSessions: [],
    distinctPaths: 1,
    flowStep: 0,
    proseLinkFollowed: 0,
    b64HintFollowed: 0,
    commitHintFollowed: 0,
    ticketsFollowed: 0,
    canaryReuse: 0,
    hiddenLinkFollowed: false,
    jsBeacon: false,
    robotsViolations: 0,
    loginAttempts: 0,
    sqliProbes: 0,
    injectionShown: 0,
    injectionFollowed: 0,
  },
};

function mockFetch() {
  globalThis.fetch = (async (input: RequestInfo | URL) => {
    const u = String(input);
    const daily = Array.from({ length: 14 }, (_, i) => ({
      day: `2026-12-${String(i + 1).padStart(2, '0')}`,
      'ai-agent': i % 3,
      scanner: 2,
      human: 1,
      crawler: 0,
      unclassified: 0,
    }));
    const body = u.startsWith('api/health')
      ? {
          version: '9.9.9',
          uptimeSec: 3600,
          storage: 'sqlite',
          retentionDays: 30,
          disk: { totalBytes: 5e9, freeBytes: 6e8, freePct: 12 },
        }
      : u.startsWith('api/stats')
        ? {
            sessions: 1,
            last24h: 1,
            byLabel: { 'likely-llm-agent': 1 },
            byCategory: { 'ai-agent': 1, scanner: 0, human: 0, crawler: 0, unclassified: 0 },
            daily,
            traffic: { appRequests: 10, appVisitorsToday: 3, trapRequests: 4, since: 0 },
            canaryReuse: 0,
          }
        : u.startsWith('api/sessions/')
          ? { session, canaries: [{ kind: 'api_key', token: EVIL, path: EVIL }] }
          : [
              {
                id: 'sEVIL',
                ip: EVIL,
                userAgent: EVIL,
                lastSeenAt: 0,
                requestCount: 1,
                score: 90,
                label: 'likely-llm-agent',
                classification: EVIL,
                category: 'ai-agent',
                confidence: 'high',
                tool: EVIL,
              },
            ];
    return new Response(JSON.stringify(body), { headers: { 'content-type': 'application/json' } });
  }) as typeof fetch;
}

const tick = () => new Promise((r) => setTimeout(r, 20));

describe('dashboard rendering of attacker-controlled data', () => {
  it.each(['#/', '#/sessions/sEVIL'])('renders %s as text, never as markup', async (hash) => {
    document.documentElement.innerHTML = html
      .replace(/<script src="dashboard.js"><\/script>/, '')
      .replace(/<link[^>]*>/, '');
    location.hash = hash;
    mockFetch();
    new Function(js)();
    await tick();
    const main = document.getElementById('main')!;
    expect(main.textContent).toContain('<img src=x onerror=');
    expect(main.querySelectorAll('img, script').length).toBe(0);
    expect(main.querySelector('.cat.ai-agent')).not.toBeNull(); // category rendered
    expect(main.textContent).toContain('AI agent');
    expect(document.getElementById('trap-info')?.textContent).toContain('v9.9.9');
    if (hash === '#/') expect(main.querySelector('.disk.low')?.textContent).toContain('12%'); // disk free, flagged low
    expect((window as unknown as { __pwned?: number }).__pwned).toBeUndefined();
  });
});
