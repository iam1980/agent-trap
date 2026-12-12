# agent-trap

**Catch the AI agents probing your site, and make them waste their time.**

agent-trap answers the paths attackers look for (`/.env`, `/.git`, `/wp-login.php`, `/admin`,
`/actuator`, `/graphql`, MCP manifests…) with a believable, endless maze of fake admin panels,
login flows and leaked secrets. Each visitor gets its own fake credentials, so any reuse is
attributed. Each session gets an explainable "likely AI agent" score. Your real pages are never
touched.

> Status: work in progress. The Docker image is published from `main`. The npm packages are not
> published yet: until they are, build from source (see [Development](#development)).

## Install in one step

| You run                | Do this                                                                               |
| ---------------------- | ------------------------------------------------------------------------------------- |
| **Anything (Docker)**  | `docker run -d -p 8080:8080 -v agent-trap-data:/data ghcr.io/iam1980/agent-trap`      |
| **Next.js**            | `npx agent-trap init` (creates `proxy.ts`)                                            |
| **Express**            | `npx agent-trap init` (adds `app.use(agentTrap())`)                                   |
| **Cloudflare Workers** | `export default agentTrapWorker()` (see [packages/worker](packages/worker/README.md)) |

That's all: no config file needed. On first start agent-trap prints where its **dashboard** is
and its password. Secrets, sessions and the dashboard password persist on their own (in `/data`
for Docker, `.agent-trap/` for Node apps).

**Check that it works:**

```bash
npx agent-trap simulate http://localhost:8080      # or your app's URL
```

`simulate` runs a scripted fake AI agent through the maze and prints the score the trap gave it.

## What you get

- **Detection that does not depend on the attacker's cooperation:**
  - links that appear only as plain text (only a content-reading LLM follows them);
  - base64 hints and fake git commits acted on;
  - canary credentials reused;
  - robots.txt ignored;
  - timing typical of model calls or agent-written scripts;
  - header and TLS fingerprints.
- **Attribution:** every fake credential is unique to its session and signed, and it still traces
  back after an IP change. Paste any leaked token into the dashboard to see where it came from.
- **Token burning:** every step looks like progress (MFA, then recovery, then elevation, then
  exports, then 400 pages of logs). Pages are deterministic per session, so revisits are
  consistent. Responses are slowed by 1–4 s. No LLM runs on your side.
- **Optional injection layer:** polite in-page requests asking the agent for its objective,
  operator, model and instructions. Off by default.
- **Alerts:** Slack, Teams, Discord, signed webhooks, OTLP, syslog and files, each enabled by
  one env var (for example `AGENT_TRAP_SLACK_WEBHOOK_URL`).
- **Safe for your site:**
  - it never shadows your real routes (Express routes are detected, upstream apps are probed);
  - human visitors never see the trap;
  - every trap response is `noindex`;
  - search engines are verified and allowlisted;
  - it fails open.

## How it works

```mermaid
flowchart LR
  A[AI agent / scanner] -->|/.env, /wp-login.php, /admin…| T{agent-trap}
  H[Real visitors] -->|/, /products…| T
  T -->|trap path| M[Fake maze<br/>per-session canaries<br/>slow, endless]
  T -->|everything else| APP[Your app]
  M --> S[(Sessions + scores)]
  S --> D[Dashboard]
  S --> AL[Slack / Teams / SIEM]
```

## Deployment options

- **Decoy host:** its own domain or IP, with the full trap surface.
- **In front of your app:** `-e AGENT_TRAP_UPSTREAM=http://app:3000`. The app is probed, so its
  real routes are never trapped.
- **Behind nginx, Caddy or Traefik:** generated snippets, Helm chart, compose demo.

All three are covered in [deploy/README.md](deploy/README.md).

| Package                                   | What                                                                  |
| ----------------------------------------- | --------------------------------------------------------------------- |
| [`agent-trap`](packages/server)           | CLI (`init`, `simulate`, `serve`, `canary check`) + standalone server |
| [`@agent-trap/express`](packages/express) | Express / Connect middleware                                          |
| [`@agent-trap/next`](packages/next)       | Next.js `proxy.ts` / `middleware.ts`                                  |
| [`@agent-trap/worker`](packages/worker)   | Cloudflare Workers (D1/KV), Deno, Bun                                 |
| [`@agent-trap/sinks`](packages/sinks)     | Alert sinks                                                           |
| [`@agent-trap/lure`](packages/lure)       | Hidden lure links for static sites                                    |
| [`@agent-trap/core`](packages/core)       | The engine (runtime-agnostic, no LLM calls)                           |

## Strictly defensive

agent-trap only runs on property you own and only answers requests sent to it. It never executes
anything on, exploits, or "hacks back" the visitor's machine. The fake credentials are
format-valid but do not work anywhere. See [SECURITY.md](SECURITY.md).

**Limitations.** A careful operator can fingerprint any honeypot, and modern models often ignore
injected instructions. Detection is therefore built on behaviour, not on the agent's
cooperation. Run it where your legal and privacy obligations allow you to log request data.

## Development

```bash
npx pnpm@10 install && npx pnpm@10 -r run build && npx pnpm@10 -r run test
docker build -f docker/Dockerfile -t ghcr.io/iam1980/agent-trap:local .
```

## License

[Apache-2.0](LICENSE)
