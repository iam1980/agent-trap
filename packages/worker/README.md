# @agent-trap/worker

Part of [agent-trap](https://github.com/iam1980/agent-trap), the honeypot for AI agents. It traps autonomous AI pentesting agents (ARTEX, AntiFox, PentAGI…) at the edge on Cloudflare, before they reach your server.

agent-trap for Cloudflare Workers, plus a generic fetch handler for Deno, Bun and similar runtimes.

```bash
npm install @agent-trap/worker
```

**Cloudflare Workers** (on a route in front of your origin):

```ts
import { agentTrapWorker, D1Storage } from '@agent-trap/worker';

export default agentTrapWorker({ storage: (env) => new D1Storage(env.AGENT_TRAP_DB) });
```

```toml
# wrangler.toml
[[d1_databases]]
binding = "AGENT_TRAP_DB"
database_name = "agent-trap"
database_id = "<id>"
```

Set `AGENT_TRAP_SECRET` with `wrangler secret put AGENT_TRAP_SECRET`. Also set
`AGENT_TRAP_ADMIN_TOKEN` to serve the dashboard at `/_agent-trap-<id>/` on your site; the id is
derived from the secret, and `npx agent-trap simulate` prints the score. Add a cron trigger and
export `scheduled` to prune old data. Any `AGENT_TRAP_*` variable
overrides the config. Non-trap requests go to your origin (`fetch(request)`), or to the
`fallback` option. The client IP comes from `cf-connecting-ip`, and TLS/JA3/JA4/ASN details come
from `request.cf`. Use D1 for storage: `KVStorage` works, but it is eventually consistent and
rate-limits writes to a single key.

**Deno / Bun**:

```ts
import { createFetchHandler } from '@agent-trap/worker';
const handler = createFetchHandler({ config: { secret: Deno.env.get('AGENT_TRAP_SECRET') } });
Deno.serve((req, info) => handler(req, { ip: info.remoteAddr.hostname }));
```
