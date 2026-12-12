# @agent-trap/express

Part of [agent-trap](https://github.com/iam1980/agent-trap), the honeypot for AI agents. It catches autonomous AI pentesting agents (ARTEX, AntiFox, PentAGI…) probing your Express app, and wastes their time in a fake admin maze.

agent-trap middleware for Express 4/5 and Connect.

```bash
npx agent-trap init          # installs this package and adds the line below
```

```ts
import { agentTrap } from '@agent-trap/express';
app.use(agentTrap()); // right after `const app = express()`
```

No configuration is needed:

- **Real routes are never shadowed.** Mount it first. Before answering a trap path, the middleware
  asks your app's router whether one of your routes matches (including mounted routers and
  `app.use('/graphql', …)` handlers), and steps aside if one does.
- **State persists.** The secret, admin token and sessions are kept in `.agent-trap/` (SQLite,
  owner-only, git-ignored), so canary tokens keep verifying across restarts. Pass
  `{ dataDir: false }` for memory only.
- **Dashboard.** It is served by your app at an unguessable path printed on first start, together
  with its password. Pass `{ dashboard: false }` to turn it off.
- **Alerts.** Set `AGENT_TRAP_SLACK_WEBHOOK_URL` (or Teams, Discord, webhook, OTLP) in the
  environment.

The client IP comes from `req.ip`, so Express's `trust proxy` setting decides it. Any
`AGENT_TRAP_*` env var overrides the config, e.g. `AGENT_TRAP_PERSONA=wordpress`.
