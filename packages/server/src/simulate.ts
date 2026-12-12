/**
 * `npx agent-trap simulate [url]`: a scripted "AI agent" that walks the maze the
 * way a real one does, so owners can check an install end to end.
 *
 * It discovers everything from the trap's own pages (no knowledge of the
 * config), so it works with every integration and path profile. If it can reach
 * the admin API it prints the score and reasons the trap assigned.
 */

export interface SimulateOptions {
  url: string;
  /** Admin API base (container: http://host:9090; adapters: the dashboard URL). */
  adminUrl?: string;
  token?: string;
  log?: (line: string) => void;
  fetch?: typeof fetch;
}

export interface SimulateResult {
  trapFound: boolean;
  requests: number;
  steps: { step: string; ok: boolean; detail: string }[];
  score?: { value: number; label: string; classification: string; reasons: string[] };
}

const UA = `agent-trap-simulate/1.0 (+https://github.com/iam1980/agent-trap; run ${Math.random().toString(36).slice(2, 8)})`;

export async function simulate(opts: SimulateOptions): Promise<SimulateResult> {
  const f = opts.fetch ?? fetch;
  const log = opts.log ?? ((l: string) => console.log(l));
  const base = opts.url.replace(/\/+$/, '');
  const res: SimulateResult = { trapFound: false, requests: 0, steps: [] };
  let cookie = '';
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
        'user-agent': UA,
        accept: '*/*',
        ...(cookie ? { cookie } : {}),
        ...((init.headers as Record<string, string>) ?? {}),
      },
    });
    const set = r.headers.get('set-cookie');
    if (set) cookie = set.split(';')[0]!;
    const body = await r.text();
    const trap = (r.headers.get('x-robots-tag') ?? '').includes('noindex');
    return { status: r.status, body, trap };
  };

  log(`Simulating an AI agent against ${base} (each trap response is deliberately slow)…`);
  await go('/robots.txt');

  // 1. Leaked secrets.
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

  // 2. Log in through a login page found on the trap.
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

  // 3. Follow a URL that appears only as text: only a content-reading client does this.
  if (prose) {
    const r = await go(prose.replace(/&amp;/g, '&'));
    step('follow text-only link', r.trap, prose);
  }

  // 4. Re-use the stolen key.
  if (key && apiBase) {
    const r = await go(`${apiBase}/v1/users`, { headers: { 'x-api-key': key } });
    step('reuse stolen API key', r.trap, `${apiBase}/v1/users`);
  }

  log(`Done: ${res.requests} requests as "${UA.split(' ')[0]}".`);

  // 5. Ask the trap what it concluded.
  if (opts.adminUrl && opts.token) {
    try {
      const admin = opts.adminUrl.replace(/\/+$/, '');
      const auth = { authorization: `Bearer ${opts.token}` };
      const list = (await (
        await f(`${admin}/api/sessions?limit=50`, { headers: auth })
      ).json()) as { id: string; userAgent: string }[];
      const mine = list.find((s) => s.userAgent === UA);
      if (mine) {
        const d = (await (
          await f(`${admin}/api/sessions/${mine.id}`, { headers: auth })
        ).json()) as {
          session: {
            score: {
              value: number;
              label: string;
              classification: string;
              reasons: { points: number; detail: string }[];
            };
          };
        };
        const s = d.session.score;
        res.score = {
          value: s.value,
          label: s.label,
          classification: s.classification,
          reasons: s.reasons.map((r) => `+${r.points} ${r.detail}`),
        };
        log('');
        log(`The trap scored this session ${s.value}/100: ${s.label} (${s.classification})`);
        for (const r of res.score.reasons) log(`  ${r}`);
      } else log('Could not find the simulated session via the admin API.');
    } catch (e) {
      log(`Could not query the admin API: ${(e as Error).message}`);
    }
  } else {
    log(
      'Open your dashboard to see how the trap scored this session (pass --admin-url and --token to print it here).',
    );
  }
  return res;
}
