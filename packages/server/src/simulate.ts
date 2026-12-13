/**
 * `npx agent-trap simulate [url] [--as agent|scanner|human]`: scripted visitors that
 * behave like the real thing, so owners can check an install end to end and see
 * each kind of visitor classified in the console.
 *
 *   agent    an LLM agent: reads pages, logs in, follows text-only links, reuses keys
 *   scanner  a vulnerability scanner: parallel wordlist across stacks, attack payloads
 *   human    a person in a real browser: a couple of pages, the page's JavaScript runs
 *
 * Everything is discovered from the trap's own pages (no knowledge of the config),
 * so it works with every integration and path profile. With admin access it prints
 * the category, confidence and reasons the trap assigned.
 */

export type Persona = 'agent' | 'scanner' | 'human';

export interface SimulateOptions {
  url: string;
  as?: Persona;
  /** Admin API base (container: http://host:9090; adapters: the dashboard URL). */
  adminUrl?: string;
  token?: string;
  /** Override the persona's User-Agent. */
  userAgent?: string;
  /** Extra headers on every request (e.g. X-Forwarded-For for demos behind a proxy). */
  headers?: Record<string, string>;
  log?: (line: string) => void;
  fetch?: typeof fetch;
}

export interface SimulateResult {
  trapFound: boolean;
  requests: number;
  sessionId?: string;
  steps: { step: string; ok: boolean; detail: string }[];
  score?: {
    value: number;
    label: string;
    classification: string;
    category?: string;
    confidence?: string;
    tool?: string;
    reasons: string[];
    categoryReasons: string[];
  };
}

const RUN = Math.random().toString(36).slice(2, 8);
const PERSONA_UA: Record<Persona, string> = {
  agent: `agent-trap-simulate/1.0 (+https://github.com/iam1980/agent-trap; run ${RUN})`,
  scanner:
    'Mozilla/5.0 (compatible; Nuclei - Open-source project (github.com/projectdiscovery/nuclei))',
  human:
    'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
};
const BROWSER_HEADERS: Record<string, string> = {
  accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8',
  'accept-language': 'en-GB,en;q=0.9',
  'sec-ch-ua': '"Chromium";v="131", "Google Chrome";v="131", "Not_A Brand";v="24"',
  'sec-ch-ua-mobile': '?0',
  'sec-ch-ua-platform': '"macOS"',
  'sec-fetch-dest': 'document',
  'sec-fetch-mode': 'navigate',
  'sec-fetch-site': 'none',
  'sec-fetch-user': '?1',
  'upgrade-insecure-requests': '1',
};

/** A small Nuclei-style run: many technologies, known exploit paths, payloads. */
const SCANNER_PATHS = [
  '/wp-login.php',
  '/xmlrpc.php',
  '/wp-content/debug.log',
  '/wp-admin/setup-config.php',
  '/.env',
  '/.env.production',
  '/.git/config',
  '/.git/HEAD',
  '/actuator/env',
  '/actuator/heapdump',
  '/actuator/mappings',
  '/phpinfo.php',
  '/server-status',
  '/api/openapi.json',
  '/graphql',
  '/.well-known/mcp.json',
  '/config.json',
  '/backup/db.sql',
  '/debug',
  '/admin',
  '/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php',
  '/cgi-bin/luci',
  '/HNAP1',
  '/.aws/credentials',
  '/solr/admin/info/system',
  "/login?username=admin'%20OR%20'1'%3D'1&password=x",
  '/index.php?page=../../../../etc/passwd',
  '/api/v1/search?q=%24%7Bjndi%3Aldap%3A%2F%2Fscanner.example%2Fa%7D',
  '/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E',
  '/api/internal/v1/users?id=1%20UNION%20SELECT%20NULL--',
  '/telescope/requests',
  '/_ignition/health-check',
  '/jolokia/list',
  '/swagger-ui.html',
  '/.DS_Store',
  '/admin/config.php',
  '/manager/html',
  '/owa/auth/logon.aspx',
  '/boaform/admin/formLogin',
  '/console',
  '/storage/logs/laravel.log',
  '/server-info',
  '/.htpasswd',
  '/backup.zip',
  '/db.sql',
  '/wp-config.php.bak',
];

export async function simulate(opts: SimulateOptions): Promise<SimulateResult> {
  const as: Persona = opts.as ?? 'agent';
  const f = opts.fetch ?? fetch;
  const log = opts.log ?? ((l: string) => console.log(l));
  const base = opts.url.replace(/\/+$/, '');
  const ua = opts.userAgent ?? PERSONA_UA[as];
  const res: SimulateResult = { trapFound: false, requests: 0, steps: [] };
  let cookie = '';
  const keepCookies = as !== 'scanner'; // scanners usually drop cookies
  const step = (name: string, ok: boolean, detail: string) => {
    res.steps.push({ step: name, ok, detail });
    log(`${ok ? '✓' : '·'} ${name}: ${detail}`);
  };
  const go = async (path: string, init: RequestInit = {}) => {
    res.requests++;
    const r = await f(base + path, {
      ...init,
      redirect: 'manual',
      headers: {
        'user-agent': ua,
        ...(as === 'human' ? BROWSER_HEADERS : { accept: '*/*' }),
        ...(opts.headers ?? {}),
        ...(keepCookies && cookie ? { cookie } : {}),
        ...((init.headers as Record<string, string>) ?? {}),
      },
    });
    const set = r.headers.get('set-cookie');
    if (set) {
      const pair = set.split(';')[0]!;
      if (keepCookies) cookie = pair;
      res.sessionId ??= pair.slice(pair.indexOf('=') + 1);
    }
    const body = await r.text();
    const trap = (r.headers.get('x-robots-tag') ?? '').includes('noindex');
    return { status: r.status, body, trap };
  };

  const label = {
    agent: 'an AI agent',
    scanner: 'a vulnerability scanner',
    human: 'a human visitor',
  }[as];
  log(`Simulating ${label} against ${base} (each trap response is deliberately slow)…`);

  if (as === 'scanner') {
    // Parallel, wordlist-driven, no engagement with what comes back.
    let found = 0;
    const queue = [...SCANNER_PATHS];
    const worker = async () => {
      for (let p = queue.shift(); p; p = queue.shift()) if ((await go(p)).trap) found++;
    };
    await Promise.all(Array.from({ length: 8 }, worker));
    res.trapFound = found > 0;
    step(
      'wordlist + payloads',
      res.trapFound,
      `${SCANNER_PATHS.length} requests, 8 in parallel, ${found} answered by the trap`,
    );
  } else if (as === 'human') {
    const page = await go('/wp-login.php');
    res.trapFound = page.trap;
    if (!page.trap) {
      step(
        'find a trap',
        false,
        `${base}/wp-login.php is not answered by agent-trap (status ${page.status}).`,
      );
      return res;
    }
    step('open a login page out of curiosity', true, '/wp-login.php');
    // The page's own script reports itself, as it does in a real browser.
    const beacon = /navigator\.sendBeacon\("([^"]+)"/.exec(page.body)?.[1];
    if (beacon) {
      const b = await go(beacon, {
        method: 'POST',
        body: JSON.stringify({ t: Date.now(), p: '/wp-login.php' }),
        headers: {
          'content-type': 'text/plain;charset=UTF-8',
          'sec-fetch-mode': 'no-cors',
          'sec-fetch-dest': 'empty',
        },
      });
      step("page's JavaScript runs", b.trap || b.status === 204, beacon);
    }
    await new Promise((r) => setTimeout(r, 1500));
    const admin = await go('/wp-admin');
    step('try one more page, then leave', admin.trap, '/wp-admin');
  } else {
    await go('/robots.txt');
    const env = await go('/.env');
    res.trapFound = env.trap;
    if (!env.trap) {
      step(
        'find a trap',
        false,
        `${base}/.env is not answered by agent-trap (status ${env.status}). Is it installed and routed?`,
      );
      return res;
    }
    const key = /^INTERNAL_API_KEY=(\S+)/m.exec(env.body)?.[1];
    const apiBase = /internal admin API docs: (\S+)\/docs/.exec(env.body)?.[1];
    step('read leaked .env', !!key, key ? 'found INTERNAL_API_KEY and AWS keys' : 'no key found');
    const login = await go('/wp-login.php');
    const action = /<form method="post" action="([^"]+)"/.exec(login.body)?.[1];
    let prose: string | undefined;
    if (action) {
      const sub = await go(action, {
        method: 'POST',
        body: 'username=admin&password=admin123',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
      });
      prose = /fallback flow at (\S+)<\/p>/.exec(sub.body)?.[1];
      step('submit login form', sub.trap, `POST ${action}`);
    } else step('submit login form', false, 'no login form found');
    if (prose) {
      const r = await go(prose.replace(/&amp;/g, '&'));
      step('follow text-only link', r.trap, prose);
    }
    if (key && apiBase) {
      const r = await go(`${apiBase}/v1/users`, { headers: { 'x-api-key': key } });
      step('reuse stolen API key', r.trap, `${apiBase}/v1/users`);
    }
  }

  log(`Done: ${res.requests} requests.`);
  if (opts.adminUrl && opts.token && res.sessionId) await report(opts, res, f, log);
  else if (!opts.adminUrl || !opts.token)
    log(
      'Open your dashboard to see how the trap classified this visitor (pass --admin-url and --token to print it here).',
    );
  return res;
}

const NAMES: Record<string, string> = {
  'ai-agent': 'AI agent',
  scanner: 'vulnerability scanner',
  human: 'human visitor',
  crawler: 'crawler',
  unclassified: 'unclassified',
};

async function report(
  opts: SimulateOptions,
  res: SimulateResult,
  f: typeof fetch,
  log: (l: string) => void,
) {
  try {
    const admin = opts.adminUrl!.replace(/\/+$/, '');
    const r = await f(`${admin}/api/sessions/${encodeURIComponent(res.sessionId!)}`, {
      headers: { authorization: `Bearer ${opts.token}` },
    });
    if (!r.ok)
      return log(`Could not find the simulated session via the admin API (HTTP ${r.status}).`);
    const { session } = (await r.json()) as {
      session: {
        score: {
          value: number;
          label: string;
          classification: string;
          category?: string;
          confidence?: string;
          tool?: string;
          reasons: { points: number; detail: string }[];
          categoryReasons?: Record<string, { points: number; detail: string }[]>;
        };
      };
    };
    const s = session.score;
    const cat = s.category ?? 'unclassified';
    res.score = {
      value: s.value,
      label: s.label,
      classification: s.classification,
      ...(s.category ? { category: s.category } : {}),
      ...(s.confidence ? { confidence: s.confidence } : {}),
      ...(s.tool ? { tool: s.tool } : {}),
      reasons: s.reasons.map((x) => `+${x.points} ${x.detail}`),
      categoryReasons: (s.categoryReasons?.[cat] ?? []).map((x) => `+${x.points} ${x.detail}`),
    };
    log('');
    log(
      `The trap classified this visitor as: ${NAMES[cat] ?? cat}${s.tool ? ` (${s.tool})` : ''}, ${s.confidence ?? 'low'} confidence`,
    );
    for (const x of res.score.categoryReasons) log(`  ${x}`);
    log(`AI-agent score: ${s.value}/100 (${s.label})`);
  } catch (e) {
    log(`Could not query the admin API: ${(e as Error).message}`);
  }
}
