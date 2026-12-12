# agent-trap

**agent-trap catches the AI agents probing your site and makes them waste their time.** It answers
the paths attackers look for (`/.env`, `/.git`, `/wp-login.php`, `/admin`…) with an endless fake
admin maze full of fake credentials. Then it shows you who took the bait and how sure it is that
they're an AI agent.

**Run it (one command, no config):**

```bash
docker run -d --name agent-trap -p 8080:8080 -p 127.0.0.1:9090:9090 \
  -v agent-trap-data:/data ghcr.io/iam1980/agent-trap
```

**See it:** `docker logs agent-trap` prints the dashboard address (http://localhost:9090) and its
password.
**Test it:** this sends a fake AI agent through the trap and prints the score it got:

```bash
docker exec agent-trap /nodejs/bin/node /app/agent-trap.mjs simulate http://localhost:8080
```

That's a complete install: a **decoy host**. Point a hostname such as `admin-old.example.com` at
port 8080 and every visitor is a suspect. To protect an existing site instead, pick the matching
option [below](#which-install-is-right-for-you).

> Work in progress. Until the image is made public, run `docker login ghcr.io` first. The npm
> packages (Express, Next.js, Workers, `npx agent-trap`) are not published yet.

---

## Which install is right for you?

All four options run the same engine, with the same maze, fake credentials, scoring, dashboard and
alerts. They differ only in **where the trap sits**. Pick the one that matches how your site is
hosted.

| Your site is…                                                   | Use                    | Where the trap sits                                                                       |
| --------------------------------------------------------------- | ---------------------- | ----------------------------------------------------------------------------------------- |
| Anything (PHP, WordPress, Java, Python, static), or nothing yet | **Docker**             | A separate container: on its own domain, in front of your app, or behind your nginx/Caddy |
| Behind **Cloudflare**                                           | **Cloudflare Workers** | On Cloudflare's network, before traffic reaches your server                               |
| A **Next.js** app (also on Vercel)                              | **Next.js**            | Inside your app, in `proxy.ts`                                                            |
| A Node.js **Express** app                                       | **Express**            | Inside your app, as middleware                                                            |

### Docker: works with any site

One container, three ways to wire it in. The first start always prints the dashboard password
(`docker logs`).

- **Decoy host.** The command above: its own domain or IP, with every trap path live.
- **In front of your app.** Add `-e AGENT_TRAP_UPSTREAM=http://your-app:3000`. Trap paths are
  answered and everything else goes to your app. agent-trap first asks your app which paths it
  serves, and never traps those.
- **Behind your existing nginx / Caddy / Traefik.** The proxy sends only trap paths to the
  container. Ready-made snippets, a docker-compose demo and a Helm chart are in
  [deploy/](deploy/README.md).

### Cloudflare Workers: no server to install anything on

If your domain already runs through Cloudflare, a small script on Cloudflare's network answers
trap paths **before they ever reach your server**. It works whatever your backend is, there's
nothing to host, and attackers never touch your server.

```
visitor ──▶ Cloudflare Worker (agent-trap) ──▶ your server
                     └─ trap paths answered here
```

```ts
import { agentTrapWorker, D1Storage } from '@agent-trap/worker';
export default agentTrapWorker({ storage: (env) => new D1Storage(env.AGENT_TRAP_DB) });
```

Setup (D1 database, secrets, dashboard): [packages/worker](packages/worker/README.md).

### Next.js

```bash
npx agent-trap init        # installs @agent-trap/next and creates proxy.ts
```

It runs before every request: trap paths get the maze, everything else continues to your app.
Details: [packages/next](packages/next/README.md).

### Express

```bash
npx agent-trap init        # installs @agent-trap/express and adds app.use(agentTrap())
```

The middleware checks your app's own routes first and never traps them. Details:
[packages/express](packages/express/README.md).

For Next.js and Express, the first start prints the dashboard path and password. State persists
in `.agent-trap/`. Check the install with `npx agent-trap simulate http://localhost:3000`.

---

## What you get

- **Detection that doesn't rely on the attacker cooperating:**
  - links that appear only as plain text (only a content-reading LLM follows them);
  - base64 hints and fake git commits acted on;
  - fake credentials reused;
  - robots.txt ignored;
  - timing typical of model calls or agent-written scripts;
  - header and TLS fingerprints.

  Every session gets a 0–100 score with the reasons listed.

- **Attribution:** every fake credential is unique to its visitor and signed, so it still traces
  back after an IP change. Paste any leaked token into the dashboard to see where it came from.
- **Time and token burning:** every step looks like progress (MFA, then recovery, then
  elevation, then exports, then 400 pages of logs). Responses are slowed by 1–4 s. Nothing on
  your side calls an LLM.
- **Optional injection layer** (off by default): polite in-page requests asking the agent for its
  objective, operator, model and instructions. Turn it on with `AGENT_TRAP_INJECTION=true`.
- **Alerts:** Slack, Teams, Discord, signed webhooks, OTLP, syslog and files, each enabled by one
  env var, e.g. `-e AGENT_TRAP_SLACK_WEBHOOK_URL=…`.
- **Safe for your site:**
  - your real routes are never trapped;
  - human visitors never see the trap;
  - every trap response is `noindex`;
  - search engines are verified and let through;
  - on any error it gets out of the way.

## How it works

```mermaid
flowchart LR
  A[AI agent / scanner] -->|/.env, /wp-login.php, /admin…| T{agent-trap}
  H[Real visitors] -->|/, /products…| T
  T -->|trap path| M[Fake maze<br/>per-visitor fake credentials<br/>slow, endless]
  T -->|everything else| APP[Your site]
  M --> S[(Sessions + scores)]
  S --> D[Dashboard]
  S --> AL[Slack / Teams / SIEM]
```

## Packages

| Package                                   | What                                                                                       |
| ----------------------------------------- | ------------------------------------------------------------------------------------------ |
| [`agent-trap`](packages/server)           | Docker image / standalone server, plus CLI (`init`, `simulate`, `snippet`, `canary check`) |
| [`@agent-trap/worker`](packages/worker)   | Cloudflare Workers (D1/KV storage); also Deno and Bun                                      |
| [`@agent-trap/next`](packages/next)       | Next.js `proxy.ts` / `middleware.ts`                                                       |
| [`@agent-trap/express`](packages/express) | Express / Connect middleware                                                               |
| [`@agent-trap/sinks`](packages/sinks)     | Alert destinations                                                                         |
| [`@agent-trap/lure`](packages/lure)       | Hidden links that lead agents from a static site to your decoy host                        |
| [`@agent-trap/core`](packages/core)       | The engine shared by all of the above                                                      |

## Strictly defensive

agent-trap only runs on property you own and only answers requests sent to it. It never executes
anything on, exploits, or "hacks back" the visitor's machine. The fake credentials look real but
work nowhere. See [SECURITY.md](SECURITY.md).

**Limitations:** a careful operator can fingerprint any honeypot, and modern models often ignore
injected instructions. That's why detection is built on behaviour, not on the agent's
cooperation. Only run it where your legal and privacy obligations allow you to log request data.

## Development

```bash
npx pnpm@10 install && npx pnpm@10 -r run build && npx pnpm@10 -r run test
docker build -f docker/Dockerfile -t ghcr.io/iam1980/agent-trap:local .
```

## License

[Apache-2.0](LICENSE)
