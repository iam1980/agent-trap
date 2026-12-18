// @vitest-environment happy-dom
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

const dir = resolve(process.cwd(), 'src/hub/ui');
const html = readFileSync(resolve(dir, 'index.html'), 'utf8');
const js = readFileSync(resolve(dir, 'app.js'), 'utf8');

const EVIL = '<img src=x onerror="window.__pwned=1"><script>window.__pwned=1</script>';
const now = Date.now();

const session = {
  sensor: EVIL,
  id: 'sEVIL',
  ip: EVIL,
  userAgent: EVIL,
  createdAt: now - 60_000,
  lastSeenAt: now,
  requestCount: 2,
  tokens: 1234,
  score: 90,
  label: 'likely-llm-agent',
  classification: EVIL,
  category: 'ai-agent',
  confidence: EVIL,
  tool: EVIL,
};
const link = {
  core: EVIL,
  kind: EVIL,
  issuedOn: { sensor: EVIL, id: 'sA' },
  seenOn: { sensor: EVIL, id: 'sEVIL' },
};

function body(path: string): unknown {
  if (path.startsWith('api/fleet'))
    return {
      now,
      hub: { host: '127.0.0.1', port: 9000, version: EVIL },
      sensors: [
        {
          name: EVIL,
          url: EVIL,
          region: EVIL,
          status: EVIL,
          lastOk: now,
          lastError: EVIL,
          health: {
            version: EVIL,
            uptimeSec: 100,
            disk: { freePct: 12, freeBytes: 1e9, totalBytes: 9e9 },
          },
          byCategory: { 'ai-agent': 1, [EVIL]: 3 },
          sessions: 4,
          tokens: 99,
          lastSeen: now,
          hourly: [0, 1, 2],
        },
      ],
      totals: { sensors: 1, online: 0, sessions: 4, tokens: 99, byCategory: { 'ai-agent': 1 } },
      lastEvent: now,
      lastSeq: 3,
    };
  if (path.startsWith('api/events'))
    return {
      events: [
        {
          seq: 1,
          ts: now,
          sensor: EVIL,
          session: 'sEVIL',
          type: 'request',
          category: EVIL,
          data: { method: EVIL, path: EVIL, query: EVIL, status: EVIL },
        },
        {
          seq: 2,
          ts: now,
          sensor: EVIL,
          session: 'sEVIL',
          type: EVIL,
          category: 'ai-agent',
          data: { x: EVIL },
        },
        {
          seq: 3,
          ts: now,
          sensor: EVIL,
          session: 'sEVIL',
          type: 'session.new',
          category: 'ai-agent',
          data: { ip: EVIL, userAgent: EVIL },
        },
      ],
      lastSeq: 3,
    };
  if (path.startsWith('api/traffic'))
    return {
      days: [
        { day: EVIL, byCategory: { 'ai-agent': 1, [EVIL]: 2 }, bySensor: { [EVIL]: 3 }, tokens: 5 },
      ],
    };
  if (path.startsWith('api/actors'))
    return [
      {
        id: 'A-EVIL',
        sensors: [EVIL, 'b'],
        crossSensor: true,
        firstSeen: now,
        lastSeen: now,
        tokens: 5,
        members: [session],
        links: [link],
      },
    ];
  if (/^api\/sessions\/[^/]+\/[^/]+$/.test(path))
    return {
      session: {
        ...session,
        extra: {
          ips: [EVIL],
          headerFingerprint: EVIL,
          identifiedBy: EVIL,
          score: { reasons: [{ code: EVIL, points: 5, detail: EVIL }, EVIL] },
        },
      },
      requests: [
        {
          idx: 0,
          ts: now,
          method: EVIL,
          path: EVIL,
          query: EVIL,
          status: EVIL,
          node: EVIL,
          markers: [EVIL],
        },
      ],
      canaries: [{ core: EVIL, kind: EVIL, token: EVIL, path: EVIL, issuedAt: now }],
      linked: [session],
      links: [link],
    };
  if (path.startsWith('api/sessions')) return [session];
  return {};
}

const tick = () => new Promise((r) => setTimeout(r, 30));

describe('hub console rendering of attacker-controlled data', () => {
  it.each([
    '#/',
    '#/live',
    '#/traffic',
    '#/actors',
    '#/actors/A-EVIL',
    '#/sensor/x',
    '#/sessions/ai-agent',
    '#/s/x/sEVIL',
  ])('renders %s as text, never as markup', async (hash) => {
    document.documentElement.innerHTML = html
      .replace(/<script src="hub.js"><\/script>/, '')
      .replace(/<link[^>]*>/, '');
    location.hash = hash;
    globalThis.fetch = (async (input: string) => {
      const path = String(input);
      // Long-polls never answer in this test.
      if (/after=/.test(path)) return new Promise(() => undefined);
      return new Response(JSON.stringify(body(path)), {
        headers: { 'content-type': 'application/json' },
      });
    }) as typeof fetch;
    new Function(js)();
    await tick();
    const main = document.getElementById('main')!;
    expect(main.querySelector('.error')?.textContent ?? '').not.toMatch(/Could not load/);
    expect(document.body.textContent).toContain('<img src=x onerror=');
    expect(document.querySelectorAll('img, script').length).toBe(0);
    expect((window as unknown as { __pwned?: number }).__pwned).toBeUndefined();
    // Class names never come from data.
    for (const el of Array.from(document.querySelectorAll('[class]')))
      expect(el.getAttribute('class')).not.toMatch(/[<>"=]/);
  });

  it('shows disk free per sensor and flags it when low', async () => {
    document.documentElement.innerHTML = html
      .replace(/<script src="hub.js"><\/script>/, '')
      .replace(/<link[^>]*>/, '');
    location.hash = '#/';
    new Function(js)();
    await tick();
    expect(document.querySelector('.sensor .disk.low')?.textContent).toContain('12%');
    expect(document.getElementById('banner')!.hidden).toBe(false);
  });
});
