# @agent-trap/next

Part of [agent-trap](https://github.com/iam1980/agent-trap), the honeypot for AI agents. It catches autonomous AI pentesting agents (ARTEX, AntiFox, PentAGI…) probing your Next.js app, and wastes their time in a fake admin maze.

agent-trap for Next.js. Works as `proxy.ts` (Next 16+, Node runtime) or `middleware.ts` (Edge
runtime). Both are tested end-to-end against a real `next build`.

```bash
npx agent-trap init          # installs this package and creates proxy.ts
```

```ts
// proxy.ts
import { agentTrapProxy } from '@agent-trap/next';

export const proxy = agentTrapProxy();
export const config = { matcher: ['/((?!_next/static|_next/image|favicon.ico).*)'] };
```

Already have a middleware? Use `export const proxy = withAgentTrap(yourMiddleware, config)`.

**Safe defaults.** Next cannot tell the trap which routes your app owns. By default the maze
therefore lives under `/_auth`, `/_admin`, `/_api/internal` and similar paths: App Router folders
starting with `_` are private and never become routes. Common app paths (`/login`, `/admin`,
`/console`, `/graphql`, `/config.json`, `/internal/*`, `/mcp`) are not trapped. Leak and entry
paths (`/.env`, `/.git`, `/wp-login.php`, `/actuator`, `/api/openapi.json`, …) are. Pass
`{ safeDefaults: false }` as the second argument to use the full path set, and list your routes
in `appRoutes` to fail fast on overlaps.

**Storage and dashboard.** On a Node server (`next start`), the secret, admin token and
sessions persist in `.agent-trap/`. The dashboard is served at an unguessable path printed on
first start. On Vercel/serverless/Edge there is no disk:

- set `AGENT_TRAP_SECRET`, so canaries verify across instances;
- set `AGENT_TRAP_ADMIN_TOKEN` to enable the dashboard;
- use Redis over REST for sessions:

```ts
import { agentTrapProxy, RedisRestStorage } from '@agent-trap/next';

export const proxy = agentTrapProxy(
  {},
  {
    storage: new RedisRestStorage({
      url: process.env.UPSTASH_REDIS_REST_URL!,
      token: process.env.UPSTASH_REDIS_REST_TOKEN!,
    }),
  },
);
```

The client IP is the first `X-Forwarded-For` entry, which is correct on Vercel and behind a proxy
you control. Pass `getClientIp` if `next start` is exposed directly.
