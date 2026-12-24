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
export `scheduled` to prune old data (Cloudflare only accepts cron triggers once the account has a
workers.dev subdomain: open Workers & Pages in the dashboard once). Any `AGENT_TRAP_*` variable
overrides the config. Non-trap requests go to your origin (`fetch(request)`), or to the
`fallback` option. The client IP comes from `cf-connecting-ip`, and TLS/JA3/JA4/ASN details come
from `request.cf`. Use D1 for storage: `KVStorage` works, but it is eventually consistent and
rate-limits writes to a single key.

**Let attackers reach the trap**: Cloudflare's Browser Integrity Check blocks some clients
(Python's `urllib`, for one) and the default security level challenges IPs with a bad
reputation, so those visitors never reach the Worker. On a zone that only serves the trap, turn
Browser Integrity Check off and set the security level to "Essentially off".

**Fleet hub**: with D1 the Worker keeps a change feed, so the optional hub
(`npx agent-trap hub`) can follow it like any other trap. Set a read-only token with
`wrangler secret put AGENT_TRAP_HUB_TOKEN` (16+ characters; it only reads `GET /api/*`), then
add the dashboard URL as a sensor:

```bash
npx agent-trap hub add edge https://www.example.com/_agent-trap-<id> --token=<AGENT_TRAP_HUB_TOKEN>
```

If the Worker answers on several hostnames, list them in the variable `AGENT_TRAP_PUBLIC_HOSTS`
(comma-separated): the hub's Traffic page then shows visits for each.

**Deno / Bun**:

```ts
import { createFetchHandler } from '@agent-trap/worker';
const handler = createFetchHandler({ config: { secret: Deno.env.get('AGENT_TRAP_SECRET') } });
Deno.serve((req, info) => handler(req, { ip: info.remoteAddr.hostname }));
```
