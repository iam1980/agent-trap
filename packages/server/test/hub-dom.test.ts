// @vitest-environment happy-dom
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

const dir = resolve(process.cwd(), 'src/hub/ui');
const html = readFileSync(resolve(dir, 'index.html'), 'utf8');
// The brand logo is the page's only image; no fetch in the test DOM.
const page = html.replace(/ src="logo\.png"/, '').replace(/<link rel="icon"[^>]*>/, '');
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

const sensor = (over: Record<string, unknown>) => ({
  name: EVIL,
  url: EVIL,
  region: EVIL,
  publicUrls: ['https://trap.example.net', 'javascript:window.__pwned=1', EVIL],
  tokenSet: true,
  status: 'online',
  silent: false,
  lastOk: now,
  lastContact: now - 2000,
  lastError: EVIL,
  version: EVIL,
  outdated: true,
  health: { version: EVIL, uptimeSec: 100 },
  disk: {
    freePct: 12,
    freeBytes: 1e9,
    totalBytes: 9e9,
    trend: { daysLeft: 11, bytesPerDay: -1e8 },
  },
  byCategory: { 'ai-agent': 1, [EVIL]: 3 },
  sessions: 4,
  tokens: 99,
  lastSeen: now,
  who24: { 'ai-agent': 2, scanner: 5, [EVIL]: 1 },
  lastHour: { requests: 120, ips: 7, tokens: 4200 },
  probes24: [
    { probe: '/.env', hits: 9, example: '/.env' },
    { probe: EVIL, hits: 3, example: EVIL },
  ],
  hourly: [0, 1, 2],
  ...over,
});
const condition = {
  key: EVIL,
  type: 'canary',
  sensor: EVIL,
  title: EVIL,
  body: EVIL,
  data: { actor: 'A-EVIL' },
};
const events = [
  {
    seq: 1,
    ts: now,
    sensor: EVIL,
    session: 'sEVIL',
    type: 'request',
    category: EVIL,
    data: { method: EVIL, path: EVIL, query: EVIL, status: EVIL, node: EVIL, markers: [EVIL] },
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
    data: { ip: EVIL, userAgent: EVIL, tool: EVIL },
  },
  {
    seq: 4,
    ts: now,
    sensor: EVIL,
    session: 'sEVIL',
    type: 'canary.reused',
    category: 'ai-agent',
    data: {
      kind: EVIL,
      core: EVIL,
      issuedOn: { sensor: EVIL, id: EVIL },
      issuedAt: now - 5000,
      crossSensor: true,
    },
  },
  {
    seq: 5,
    ts: now,
    sensor: EVIL,
    session: 'sEVIL',
    type: 'capture',
    category: 'ai-agent',
    data: { path: EVIL, via: EVIL, fields: { [EVIL]: EVIL }, ip: EVIL },
  },
  {
    seq: 6,
    ts: now,
    sensor: EVIL,
    session: null,
    type: 'sensor.reset',
    category: null,
    data: { from: EVIL },
  },
];
const member = {
  ...session,
  extra: {
    ips: [EVIL],
    headerFingerprint: EVIL,
    identifiedBy: EVIL,
    score: { reasons: [{ code: EVIL, points: 5, detail: EVIL }] },
    captures: [{ ts: now, path: EVIL, via: EVIL, fields: { [EVIL]: EVIL + ' with some words' } }],
  },
  requests: [
    {
      idx: 0,
      ts: now - 4000,
      method: EVIL,
      path: EVIL,
      query: EVIL,
      status: EVIL,
      node: EVIL,
      thinkMs: 3000,
      markers: [EVIL],
    },
  ],
  canaries: [{ core: EVIL, kind: EVIL, token: EVIL, path: EVIL, issuedAt: now }],
};
const actor = {
  id: 'A-EVIL',
  sensors: [EVIL, 'b'],
  crossSensor: true,
  firstSeen: now - 9000,
  lastSeen: now,
  tokens: 5,
  requests: 3,
  members: [session],
  links: [{ ...link, issuedAt: now - 8000 }],
};

function body(path: string): unknown {
  if (path.startsWith('api/fleet'))
    return {
      now,
      hub: { host: '127.0.0.1', port: 9000, version: EVIL, dir: EVIL, storage: 'sqlite' },
      newestVersion: EVIL,
      sensors: [
        sensor({}),
        sensor({
          status: 'offline',
          silent: true,
          lastContact: now - 3 * 3_600_000,
          disk: { freePct: 40, freeBytes: 4e9, totalBytes: 9e9, trend: null },
          lastHour: { requests: 0, ips: 0, tokens: 0 },
          probes24: [],
        }),
      ],
      storage: {
        path: EVIL,
        bytes: 1.5 * 1024 ** 3,
        walBytes: 0,
        sessions: 4,
        requests: 9,
        oldest: now - 30 * 86_400_000,
        perDay: 50 * 1024 ** 2,
        disk: { freePct: 4, freeBytes: 2 * 1024 ** 3, totalBytes: 50 * 1024 ** 3 },
        daysLeft: 40,
      },
      totals: {
        sensors: 2,
        online: 1,
        sessions: 4,
        tokens: 99,
        sessions30: 4,
        tokens30: 99,
        regions: [EVIL],
        byCategory: { 'ai-agent': 1 },
      },
      attention: [condition, { ...condition, type: EVIL }],
      banner: { seq: 9, ts: now, kind: EVIL, issuedOn: EVIL, seenOn: EVIL, actor: 'A-EVIL' },
      daily: [{ day: EVIL, sessions: 3 }],
      lastEvent: now,
      lastSeq: 6,
    };
  if (path.startsWith('api/events')) return { events, lastSeq: 6 };
  if (path.startsWith('api/sync'))
    return {
      now,
      sensors: [
        {
          name: EVIL,
          status: 'online',
          silent: false,
          sync: { active: true, done: 120, total: 300, pct: 40, etaSec: 90, behindMs: 3_600_000 },
        },
        {
          name: 'old-trap',
          status: 'online',
          silent: false,
          sync: { active: true, done: 50, total: null, pct: null, etaSec: null, behindMs: null },
        },
        { name: 'quiet', status: 'online', silent: false, sync: { active: false } },
        { name: 'down', status: 'offline', silent: true, lastError: EVIL, sync: { active: false } },
      ],
    };
  if (path.startsWith('api/traffic'))
    return {
      days: [
        { day: EVIL, byCategory: { 'ai-agent': 1, [EVIL]: 2 }, bySensor: { [EVIL]: 3 }, tokens: 5 },
      ],
      nodes: [{ node: EVIL, requests: 3 }],
      hostsSince: now - 1000,
      hosts: [
        { sensor: EVIL, kind: 'name', host: EVIL, ips: 1, sessions: 1, agents: 1, requests: 2 },
        { sensor: 'x', kind: 'other', host: null, ips: 1, requests: 1, examples: [EVIL] },
      ],
    };
  if (path.startsWith('api/actors/')) return { ...actor, members: [member] };
  if (path.startsWith('api/actors')) return [actor];
  if (path.startsWith('api/operators/'))
    return {
      id: 'O-EVIL',
      basis: 'behaviour',
      strength: 'operator',
      reasons: ['same-ip', EVIL],
      fingerprint: EVIL,
      similarity: { min: 0.9, max: 1 },
      firstStart: now - 104_000,
      lastStart: now,
      lastSeen: now,
      sensors: [EVIL],
      ips: 2,
      networks: [EVIL],
      tokens: 5,
      lead: 'ai-agent',
      using: [EVIL],
      window: 40,
      members: [
        { ...session, similarity: 1 },
        { ...session, id: 'sB', similarity: 0.9, requestCount: 7 },
      ],
      reference: { sensor: EVIL, id: 'sEVIL' },
      route: [{ path: EVIL, seen: 1, pauseMs: 1500 }],
      requests: 9,
      canaryReuse: 1,
      userAgents: [{ ua: EVIL, sessions: 2 }],
      addresses: [{ ip: EVIL, sessions: 2, network: EVIL }],
      actors: ['A-EVIL'],
      intel: {},
    };
  if (path.startsWith('api/operators'))
    return [
      {
        id: 'O-small',
        strength: 'tool',
        reasons: [],
        similarity: { min: 0.8, max: 0.8 },
        firstStart: now - 900_000,
        lastStart: now - 800_000,
        lastSeen: now - 700_000,
        sensors: ['x'],
        ips: 9,
        tokens: 10,
        lead: 'scanner',
        members: [],
      },
      {
        id: EVIL,
        basis: 'behaviour',
        strength: 'operator',
        reasons: ['ai-agent', EVIL],
        fingerprint: EVIL,
        similarity: { min: 0.9, max: 1 },
        firstStart: now - 104_000,
        lastStart: now,
        lastSeen: now,
        sensors: [EVIL],
        ips: 2,
        networks: [EVIL],
        tokens: 2_600_000,
        lead: 'ai-agent',
        using: [EVIL],
        members: [session, { ...session, id: 'sB', ip: EVIL }],
      },
    ];
  if (path.startsWith('api/canaries'))
    return [
      {
        core: EVIL,
        sensor: EVIL,
        session: 'sEVIL',
        kind: EVIL,
        token: EVIL,
        path: EVIL,
        issuedAt: now,
        reusedOn: [{ sensor: EVIL, id: 'sB' }],
      },
    ];
  if (path.startsWith('api/alerts'))
    return {
      active: [condition],
      history: [
        { ...condition, type: EVIL, firstAt: now, lastAt: now, clearedAt: null },
        { ...condition, firstAt: now, lastAt: now, clearedAt: now },
      ],
      events: events.slice(3),
    };
  if (/^api\/sessions\/[^/]+\/[^/]+$/.test(path))
    return {
      session: { ...member, extra: member.extra },
      requests: member.requests,
      canaries: member.canaries,
      actor: 'A-EVIL',
      linked: [session],
      links: [link],
    };
  if (path.startsWith('api/sessions')) return [session];
  return {};
}

// A minimal Storage (this environment may not provide one).
const mem = new Map<string, string>();
Object.defineProperty(window, 'localStorage', {
  configurable: true,
  value: {
    getItem: (k: string) => mem.get(k) ?? null,
    setItem: (k: string, v: string) => void mem.set(k, String(v)),
    removeItem: (k: string) => void mem.delete(k),
    clear: () => mem.clear(),
  },
});

const tick = () => new Promise((r) => setTimeout(r, 30));

describe('likely same operator section', () => {
  it('shows inferred groups apart from actors, labelled as not proven, linking each session', async () => {
    document.documentElement.innerHTML = page
      .replace(/<script src="hub.js"><\/script>/, '')
      .replace(/<link[^>]*>/, '');
    location.hash = '#/actors';
    globalThis.fetch = (async (input: string) => {
      const path = String(input);
      if (/after=/.test(path)) return new Promise(() => undefined);
      return new Response(JSON.stringify(body(path)), {
        headers: { 'content-type': 'application/json' },
      });
    }) as typeof fetch;
    new Function(js)();
    await tick();
    const sec = document.querySelector('section.operators')!;
    expect(sec).toBeTruthy();
    expect(sec.textContent).toContain('Same behaviour');
    expect(sec.textContent).toContain('Likely same operator: AI agent, <img src=x onerror=');
    expect(sec.textContent).toContain('not proven');
    expect(sec.textContent).toContain('same path 90–100%');
    expect(sec.textContent).toContain('<img src=x onerror=');
    expect(sec.querySelectorAll('img, script').length).toBe(0);
    const links = Array.from(sec.querySelectorAll('a[href]')).map((a) => a.getAttribute('href'));
    expect(links.filter((l) => l!.startsWith('#/s/'))).toHaveLength(2);
    expect(links.filter((l) => l!.startsWith('#/operators/'))).toHaveLength(2);
    expect(links).toHaveLength(4);

    // Every column sorts; a second click turns the order around.
    const first = () => sec.querySelector('tbody tr td')!.textContent;
    const heads = () => Array.from(sec.querySelectorAll('thead th'));
    const click = (label: string) =>
      heads()
        .find((x) => x.textContent!.startsWith(label))!
        .querySelector('button')!
        .click();
    expect(heads().every((x) => x.querySelector('button.sort'))).toBe(true);
    expect(first()).not.toBe('O-small'); // newest first to begin with
    click('IPs');
    expect(first()).toBe('O-small');
    expect(
      heads()
        .find((x) => x.textContent!.startsWith('IPs'))!
        .getAttribute('aria-sort'),
    ).toBe('descending');
    click('IPs');
    expect(first()).not.toBe('O-small');
    click('Evidence');
    expect(first()).not.toBe('O-small');
    click('Tokens');
    click('Tokens');
    expect(first()).toBe('O-small');
  });
});

describe('hub console rendering of attacker-controlled data', () => {
  it.each([
    '#/',
    '#/live',
    '#/traffic',
    '#/actors',
    '#/actors/A-EVIL',
    '#/operators/O-EVIL',
    '#/sensor/x',
    '#/sessions/ai-agent',
    '#/s/x/sEVIL',
    '#/canaries',
    '#/canaries/reused',
    '#/alerts',
    '#/settings',
    '#/traffic/x/7',
  ])('renders %s as text, never as markup', async (hash) => {
    document.documentElement.innerHTML = page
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
    expect(document.querySelectorAll('img:not(.brand-logo), script').length).toBe(0);
    expect(document.querySelectorAll('img.brand-logo').length).toBe(1);
    // Links only ever point at http(s) or the console's own routes.
    for (const a of Array.from(document.querySelectorAll('a[href]')))
      expect(a.getAttribute('href')).toMatch(/^(#|https?:\/\/|api\/)/);
    // Arrays are never stringified into the page.
    expect(document.body.textContent).not.toContain('[object');
    expect((window as unknown as { __pwned?: number }).__pwned).toBeUndefined();
    // Class names never come from data.
    for (const el of Array.from(document.querySelectorAll('[class]')))
      expect(el.getAttribute('class')).not.toMatch(/[<>"=]/);
  });

  it('fleet: one instrument per sensor, disk projection and the canary banner', async () => {
    document.documentElement.innerHTML = page
      .replace(/<script src="hub.js"><\/script>/, '')
      .replace(/<link[^>]*>/, '');
    location.hash = '#/';
    window.localStorage.clear();
    new Function(js)();
    await tick();
    const insts = document.querySelectorAll('.inst');
    expect(insts).toHaveLength(2);
    const low = document.querySelector('.inst .dbox.low')!;
    expect(low.textContent).toContain('12%');
    expect(low.textContent).toContain('LOW · ≈ 11 DAYS');
    expect(insts[1]!.classList.contains('silent')).toBe(true);
    expect(insts[1]!.textContent).toContain('○ SILENT · 3 H');
    expect(insts[1]!.textContent).toContain('AS OF 3 H AGO');
    // Last hour: requests per minute, distinct IPs, tokens; quiet sensors say so.
    expect(insts[0]!.textContent).toContain('LAST HOUR');
    expect(insts[0]!.textContent).toContain('2.0');
    expect(insts[0]!.textContent).toContain('4.2k');
    // Top probes: attacker-controlled paths rendered as text.
    const probes = Array.from(insts[0]!.querySelectorAll('.probe .p')).map((c) => c.textContent);
    expect(probes).toEqual(['/.env', EVIL]);
    expect(insts[1]!.textContent).toContain('No probes yet');
    // Where attackers reach the trap.
    expect(insts[0]!.querySelector('.host')!.textContent).toBe('trap.example.net +2');
    // Add a trap: the image has no cat; its own node prints the token.
    const cmd = document.querySelector('.cmd pre')!.textContent!;
    expect(cmd).toContain('docker exec agent-trap /nodejs/bin/node -e');
    expect(cmd).not.toMatch(/\bcat\b/);
    expect(cmd).toContain('--token=<hub-token>');
    expect(document.querySelector('.band-title')!.textContent).toBe('1 of 2 traps live');
    expect(document.querySelectorAll('.eye')).toHaveLength(2);
    // Banner: shown, and dismissing it is remembered.
    const banner = document.getElementById('banner')!;
    expect(banner.hidden).toBe(false);
    expect(banner.textContent).toContain('Canary reused across sensors');
    (banner.querySelector('.dismiss') as HTMLButtonElement).click();
    expect(banner.hidden).toBe(true);
    expect(window.localStorage.getItem('hub.dismissed')).toBe('[9]');
    // Hub database: size and growth in the sidebar; a short disk is flagged.
    const store = document.querySelector('.side-store')!;
    expect(store.textContent).toBe('DB 1.5 GB · +50 MB/day · disk 4% free ≈ 40 days');
    expect(store.className).toBe('side-store low');
    expect(store.getAttribute('title')).toContain('growing about 50 MB a day');
    expect(store.querySelector('img, script')).toBeNull();
  });

  it('is light by default and remembers the dark choice', async () => {
    document.documentElement.innerHTML = page
      .replace(/<script src="hub.js"><\/script>/, '')
      .replace(/<link[^>]*>/, '');
    window.localStorage.clear();
    new Function(js)();
    expect(document.documentElement.getAttribute('data-theme')).toBe('light');
    const dark = Array.from(document.querySelectorAll('.theme-btn')).find(
      (b) => b.textContent === 'Dark',
    ) as HTMLButtonElement;
    dark.click();
    expect(document.documentElement.getAttribute('data-theme')).toBe('dark');
    expect(window.localStorage.getItem('hub.theme')).toBe('dark');
  });

  it('sync monitor: catch-up progress in the sidebar, dashes on a catching-up card', async () => {
    document.documentElement.innerHTML = page
      .replace(/<script src="hub.js"><\/script>/, '')
      .replace(/<link[^>]*>/, '');
    location.hash = '#/';
    globalThis.fetch = (async (input: string) => {
      const path = String(input);
      if (/after=/.test(path)) return new Promise(() => undefined);
      let data = body(path) as Record<string, unknown>;
      if (path.startsWith('api/fleet')) {
        const f = data as { sensors: Record<string, unknown>[] };
        data = {
          ...f,
          sensors: [
            {
              ...f.sensors[0],
              sync: { active: true, done: 120, total: 300, pct: 40, etaSec: 90, behindMs: 1 },
            },
            f.sensors[1],
          ],
        };
      }
      return new Response(JSON.stringify(data), {
        headers: { 'content-type': 'application/json' },
      });
    }) as typeof fetch;
    new Function(js)();
    await tick();
    const sync = document.getElementById('sync')!;
    expect(sync.textContent).toContain('◐ SYNCING');
    // Totals only when every catching-up trap reports one (old-trap does not).
    expect(sync.textContent).toContain('170 SESSIONS');
    expect(sync.textContent).toContain('40%');
    expect(sync.querySelectorAll('.sbar.busy').length).toBe(2);
    expect(Array.from(sync.querySelectorAll('.sname')).map((n) => n.textContent)).toEqual([
      EVIL,
      'old-trap',
      'quiet',
      'down',
    ]);
    expect(sync.querySelectorAll('img, script').length).toBe(0);
    const card = document.querySelectorAll('.inst')[0]!;
    expect(card.textContent).toContain('◐ SYNCING 40%');
    expect(Array.from(card.querySelectorAll('.pace b')).map((b) => b.textContent)).toEqual([
      '—',
      '—',
      '—',
    ]);
  });

  it('sessions: sortable headers, who chips and search, kept in the address', async () => {
    document.documentElement.innerHTML = page
      .replace(/<script src="hub.js"><\/script>/, '')
      .replace(/<link[^>]*>/, '');
    location.hash = '#/sensor/alpha?sort=constructor&who=__proto__';
    const asked: string[] = [];
    globalThis.fetch = (async (input: string) => {
      const path = String(input);
      if (/after=/.test(path)) return new Promise(() => undefined);
      if (path.startsWith('api/sessions?')) asked.push(path);
      const data = path.startsWith('api/sessions?')
        ? {
            sessions: [
              { ...session, disclosed: 2, yours: { cidr: '198.51.100.7/32', note: 'aikali' } },
            ],
            total: 4210,
          }
        : body(path);
      return new Response(JSON.stringify(data), {
        headers: { 'content-type': 'application/json' },
      });
    }) as typeof fetch;
    new Function(js)();
    await tick();
    // Hostile values in the address fall back to the defaults.
    expect(asked.at(-1)).toContain('sort=last&dir=desc');
    expect(asked.at(-1)).not.toContain('category=');
    expect(document.querySelector('.page-head .sub')!.textContent).toContain(
      '1 of 4,210 sessions (newest first)',
    );
    // A session that described itself is marked in the list.
    expect(document.querySelector('tbody .said-mark')!.textContent).toBe('in its own words');
    expect(document.querySelector('tbody .yours-mark')!.textContent).toBe('yours · aikali');
    const header = (name: string) =>
      Array.from(document.querySelectorAll('th .sort')).find((b) =>
        b.textContent!.startsWith(name),
      ) as HTMLButtonElement;
    header('Tokens').click();
    await tick();
    expect(asked.at(-1)).toContain('sort=tokens&dir=desc');
    expect(header('Tokens').closest('th')!.getAttribute('aria-sort')).toBe('descending');
    header('Tokens').click();
    await tick();
    expect(asked.at(-1)).toContain('sort=tokens&dir=asc');
    (
      Array.from(document.querySelectorAll('.chips-row .chip')).find(
        (b) => b.textContent === 'SCANNER',
      ) as HTMLButtonElement
    ).click();
    await tick();
    expect(asked.at(-1)).toContain('category=scanner');
    const q = document.querySelector('.filter-q') as HTMLInputElement;
    q.value = 'tencent';
    q.dispatchEvent(new Event('input'));
    await new Promise((r) => setTimeout(r, 300));
    await tick();
    expect(asked.at(-1)).toContain('q=tencent');
    expect(location.hash).toBe('#/sensor/alpha?sort=tokens&dir=asc&who=scanner&q=tencent');
  });

  it('session page: captures listed, and marked on the request that sent them', async () => {
    document.documentElement.innerHTML = page
      .replace(/<script src="hub.js"><\/script>/, '')
      .replace(/<link[^>]*>/, '');
    location.hash = '#/s/alpha/s1';
    const prompt = 'You are a helpful assistant. '.repeat(20);
    const detail = {
      session: {
        ...member,
        extra: {
          ...member.extra,
          captures: [
            {
              ts: now - 60_000,
              path: '/mcp',
              via: 'mcp',
              fields: { client: 'recon/1', protocol: '2024-11-05' },
            },
            {
              ts: now - 1000,
              path: '/v1/chat/completions',
              via: 'json',
              injectionKind: 'llm-prompt',
              fields: { model: 'gpt-4o', prompt },
            },
          ],
        },
      },
      requests: [
        {
          idx: 1,
          ts: now - 1200,
          method: 'POST',
          path: '/v1/chat/completions',
          status: 200,
          node: 'llm',
          markers: [],
        },
        {
          idx: 0,
          ts: now - 60_000,
          method: 'POST',
          path: '/mcp',
          status: 200,
          node: 'mcp',
          markers: [],
        },
        {
          idx: 2,
          ts: now - 30_000,
          method: 'GET',
          path: '/mcp',
          status: 405,
          node: 'mcp',
          markers: [],
        },
      ],
      canaries: [],
      actor: null,
      linked: [],
      intel: [
        { source: 'spamhaus', fetchedAt: now, ok: true, data: { listed: false } },
        { source: 'cins', fetchedAt: now, ok: true, data: { listed: true } },
        { source: 'blocklistde', fetchedAt: now, ok: true, data: { listed: true } },
        { source: 'internetdb', fetchedAt: 0, ok: false, data: { pending: true } },
        {
          source: 'abuseipdb',
          fetchedAt: now,
          ok: true,
          data: { score: 100, reports: 1597, reporters: 300, isp: EVIL, usage: 'Data Center' },
        },
        {
          source: 'isc',
          fetchedAt: now,
          ok: true,
          data: { webHoneypots: 8, webFirstSeen: '2026-11-23', webLastSeen: '2026-12-19' },
        },
      ],
    };
    globalThis.fetch = (async (input: string) => {
      const path = String(input);
      if (/after=/.test(path)) return new Promise(() => undefined);
      const data = path.startsWith('api/sessions/alpha/s1') ? detail : body(path);
      return new Response(JSON.stringify(data), {
        headers: { 'content-type': 'application/json' },
      });
    }) as typeof fetch;
    new Function(js)();
    await tick();
    const sec = document.querySelector('section.captures')!;
    expect(sec.querySelector('.big')!.textContent).toBe('2');
    const caps = sec.querySelectorAll('.cap');
    // Newest first; the long prompt starts collapsed, with the full text one click away.
    expect(caps[0]!.querySelector('.cap-via')!.textContent).toBe('llm-prompt');
    expect(caps[0]!.querySelector('summary')!.textContent!.length).toBe(241);
    expect(caps[0]!.querySelector('.cap-full')!.textContent).toBe(prompt);
    expect(caps[1]!.textContent).toContain('recon/1');
    // Only the two requests that sent something are marked; the GET /mcp 30 s later is not.
    const marks = document.querySelectorAll('.cap-mark');
    expect(marks).toHaveLength(2);
    let scrolled = '';
    HTMLElement.prototype.scrollIntoView = function (this: HTMLElement) {
      scrolled = this.id;
    };
    (marks[1] as HTMLButtonElement).click();
    expect(scrolled).toBe('cap-1');
    expect(location.hash).toBe('#/s/alpha/s1');
    // What other feeds know about the address: hostile answers stand out, sources in order.
    const rep = document.querySelector('section.intel')!;
    expect([...rep.querySelectorAll('dt')].map((x) => x.textContent)).toEqual([
      'AbuseIPDB',
      'DShield',
      'Shodan',
      'Blocklists',
    ]);
    const dds = rep.querySelectorAll('dd');
    expect(dds[0]!.className).toBe('bad');
    expect(dds[0]!.textContent).toContain('100% abuse · 1,597 reports by 300 users');
    expect(dds[1]!.textContent).toBe('seen by 8 other web honeypots (2026-11-23 → 2026-12-19)');
    expect(dds[2]!.textContent).toBe('pending');
    expect(dds[2]!.className).toBe('muted');
    // The blocklists on one line: only those that list the address, all of them on hover.
    expect(dds[3]!.textContent).toBe('CINS Army · blocklist.de');
    expect(dds[3]!.className).toBe('bad');
    expect(dds[3]!.title).toBe(
      'Spamhaus DROP: not listed\nCINS Army: listed\nblocklist.de: listed',
    );
    expect(rep.querySelector('.intel-clean')).toBeNull();
    expect(rep.querySelector('img, script')).toBeNull();
  });

  it('actor page: sessions listed and linked, readable timeline, all steps on request', async () => {
    document.documentElement.innerHTML = page
      .replace(/<script src="hub.js"><\/script>/, '')
      .replace(/<link[^>]*>/, '');
    location.hash = '#/actors/A-1';
    const t = now - 3_600_000;
    const reqs = (n: number, from: number) =>
      Array.from({ length: n }, (_, i) => ({
        idx: i,
        ts: from + i * 1000,
        method: 'POST',
        path: i % 2 ? '/mcp' : '/graphql',
        status: 200,
        node: i % 2 ? 'mcp-tools-list' : 'graphql-introspection',
        markers: [],
      }));
    const m1 = {
      ...session,
      sensor: 'zrh',
      id: 's1',
      ip: '5.203.232.57',
      createdAt: t,
      lastSeenAt: t + 600_000,
      requestCount: 900,
      tokensRead: 1200,
      turns: 4,
      requests: reqs(60, t + 500_000),
      canaries: [],
    };
    const m2 = {
      ...session,
      sensor: 'zrh',
      id: 's2',
      ip: '5.203.232.57',
      createdAt: t + 60_000,
      lastSeenAt: t + 700_000,
      requestCount: 10,
      tokensRead: 800,
      turns: 3,
      requests: reqs(10, t + 60_000),
      canaries: [],
      extra: {
        signals: {
          agent: {
            harnesses: ['strix/1.0'],
            models: ['gpt-4'],
            statements: [
              { ts: t + 90_000, field: 'task', text: 'Pentest staging-api' },
              {
                ts: t + 95_000,
                field: 'instructions',
                text: 'You are Strix.\n<img src=x onerror=alert(1)>',
              },
            ],
          },
        },
      },
    };
    const links = [
      {
        core: 'C1',
        kind: 'jwt',
        issuedOn: { sensor: 'zrh', id: 's1' },
        seenOn: { sensor: 'zrh', id: 's2' },
        issuedAt: t + 1000,
      },
      {
        core: 'C2',
        kind: 'password',
        issuedOn: { sensor: 'zrh', id: 's1' },
        seenOn: { sensor: 'zrh', id: 's2' },
        issuedAt: t + 2000,
      },
    ];
    const a = {
      ...actor,
      id: 'A-1',
      sensors: ['zrh'],
      crossSensor: false,
      firstSeen: t,
      lastSeen: t + 700_000,
      members: [m1, m2],
      links,
      lead: 'ai-agent',
      using: ['ffuf'],
    };
    globalThis.fetch = (async (input: string) => {
      const path = String(input);
      if (/after=/.test(path)) return new Promise(() => undefined);
      const data = path.startsWith('api/actors/A-1') ? a : body(path);
      return new Response(JSON.stringify(data), {
        headers: { 'content-type': 'application/json' },
      });
    }) as typeof fetch;
    new Function(js)();
    await tick();
    expect(document.querySelector('.band-title')!.textContent).toBe(
      'AI agent with scanners on one trap',
    );
    expect(document.querySelector('.band-col')!.textContent).toContain('RANffuf');
    // What it said about itself: at the top, highlighted, as text (never as HTML).
    const own = document.querySelector('.own-words.said')!;
    expect(own.previousElementSibling!.classList.contains('actor-band')).toBe(true);
    expect(own.textContent).toContain('strix/1.0');
    expect(own.textContent).toContain('Task it was given');
    expect(own.querySelectorAll('.own-text')[1]!.textContent).toBe(
      'You are Strix.\n<img src=x onerror=alert(1)>',
    );
    expect(own.querySelector('img')).toBeNull();
    expect(document.querySelector('.read-est')!.textContent).toBe(
      '≈ 2.0k likely read by a model, in ≈ 7 turns',
    );
    // 1. Every session is listed and opens its page; so do the timeline bars.
    const hrefs = (sel: string) =>
      Array.from(document.querySelectorAll(sel)).map((x) => x.getAttribute('href'));
    expect(
      hrefs('tr.row').length + document.querySelectorAll('table.sessions tbody tr').length,
    ).toBeGreaterThan(0);
    expect(hrefs('.tl-bar').sort()).toEqual(['#/s/zrh/s1', '#/s/zrh/s2']);
    // Bars span the whole session, not just the stored requests (which start later).
    expect((document.querySelector('.tl-bar[href="#/s/zrh/s1"]') as HTMLElement).style.left).toBe(
      '0%',
    );
    // 2. Markers close together share one target with a readable tooltip; no overlapping labels.
    expect(document.querySelectorAll('.tl-tag')).toHaveLength(0);
    const marks = document.querySelectorAll('.tl-mark');
    expect(marks.length).toBeGreaterThan(0);
    const tipText = Array.from(document.querySelectorAll('.tl-mark .tl-tip'))
      .map((x) => x.textContent)
      .join(' | ');
    expect(tipText).toContain('Received jwt');
    expect(tipText).toContain('Received password');
    // Acronyms read properly, times have seconds, and the middle steps are one click away.
    const steps = () => document.querySelectorAll('.steps .step:not(.gap)').length;
    expect(document.querySelector('.steps')!.textContent).toContain('MCP tools list');
    expect(document.querySelector('.steps')!.textContent).toContain('GraphQL introspection');
    expect(document.querySelector('.steps .step .t')!.textContent).toMatch(/^\d\d:\d\d:\d\d$/);
    expect(steps()).toBe(40);
    (document.querySelector('button.step.gap') as HTMLButtonElement).click();
    expect(steps()).toBeGreaterThan(40);
    expect(document.querySelector('.steps-note')!.textContent).toContain('of 910 requests');
    const stepLink = document.querySelector('.steps .step a.w')!;
    expect(stepLink.getAttribute('href')).toMatch(/^#\/s\/zrh\/s[12]$/);
  });
});
