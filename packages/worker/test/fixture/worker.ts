// Test worker: the "origin" is simulated by the fallback.
import {
  D1Storage,
  KVStorage,
  agentTrapWorker,
  type D1DatabaseLike,
  type KVNamespaceLike,
} from '../../src/index.js';

interface Env {
  DB: D1DatabaseLike;
  KV: KVNamespaceLike;
  STORAGE?: string;
  /** Test switch: "1" uses the default, env-configured sinks. */
  ENV_SINKS?: string;
  RETENTION_DAYS?: string;
  AGENT_TRAP_SECRET: string;
}

const make = (env: Env) =>
  agentTrapWorker<Env>({
    config: { delay: { minMs: 0, maxMs: 0 } },
    storage: (e) => (e.STORAGE === 'kv' ? new KVStorage(e.KV) : new D1Storage(e.DB)),
    retentionDays: Number(env.RETENTION_DAYS ?? 30),
    ...(env.ENV_SINKS ? {} : { sinks: () => [] }),
    fallback: async (req) =>
      new Response(
        `origin ${req.method} ${new URL(req.url).pathname} ${req.method === 'POST' ? await req.text() : ''}`,
      ),
  });

let cached: ReturnType<typeof make> | undefined;
const workerFor = (env: Env) => (cached ??= make(env));

export default {
  async scheduled(event: unknown, env: Env) {
    await workerFor(env).scheduled(event, env);
  },
  async fetch(request: Request, env: Env, ctx: { waitUntil(p: Promise<unknown>): void }) {
    const worker = workerFor(env);
    const url = new URL(request.url);
    if (url.pathname === '/__test/lookup') {
      return Response.json(await worker.getTrap(env).lookup(url.searchParams.get('token') ?? ''));
    }
    if (url.pathname === '/__test/sessions') {
      const trap = worker.getTrap(env);
      const list = await trap.storage.listSessions();
      return Response.json(await Promise.all(list.map((s) => trap.getSession(s.id))));
    }
    return worker.fetch(request, env, ctx);
  },
};
