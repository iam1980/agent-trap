import { createAgentTrap, type AgentTrapConfigInput, type TrapEvent } from '../src/index.js';

export const SECRET = 'test-secret-0123456789abcdef';

export function makeTrap(cfg: AgentTrapConfigInput = {}) {
  const clock = { t: Date.UTC(2026, 11, 1, 12, 0, 0) };
  const events: TrapEvent[] = [];
  const trap = createAgentTrap(
    { secret: SECRET, ...cfg },
    {
      now: () => clock.t,
      sleep: async () => undefined,
      random: () => 0.5,
      sinks: [{ name: 'test', emit: (e) => void events.push(e) }],
    },
  );
  return { trap, clock, events };
}

export interface Client {
  ip: string;
  ua: string;
  cookie?: string;
  headers?: Record<string, string>;
}

export async function hit(
  trap: ReturnType<typeof makeTrap>['trap'],
  client: Client,
  path: string,
  init: {
    method?: string;
    body?: string;
    contentType?: string;
    headers?: Record<string, string>;
  } = {},
) {
  const headers: Record<string, string> = {
    'user-agent': client.ua,
    ...(client.headers ?? {}),
    ...(init.headers ?? {}),
  };
  if (client.cookie) headers.cookie = client.cookie;
  if (init.contentType) headers['content-type'] = init.contentType;
  const req = new Request(`https://example.test${path}`, {
    method: init.method ?? 'GET',
    headers,
    ...(init.body !== undefined ? { body: init.body } : {}),
  });
  const res = await trap.handle(req, { ip: client.ip });
  if (!res) return { res: null, body: '', status: 0 };
  const setCookie = res.headers.get('set-cookie');
  if (setCookie) client.cookie = setCookie.split(';')[0];
  const body = await res.text();
  return { res, body, status: res.status };
}

/** Extract first match of a regex group from a body. */
export function grab(body: string, re: RegExp): string {
  const m = re.exec(body);
  if (!m) throw new Error(`pattern ${re} not found in body:\n${body.slice(0, 2000)}`);
  return (m[1] ?? m[0]).replace(/&amp;/g, '&');
}
