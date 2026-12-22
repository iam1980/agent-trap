<!-- Generated from README.md and packages/server/CLI.md by scripts/sync-readme.mjs. Edit those instead. -->

![agent-trap: honeypot for AI agents. A robot follows a trail of bait through an endless maze towards a glowing golden key](https://raw.githubusercontent.com/iam1980/agent-trap/main/docs/hero.png)

# agent-trap: honeypot for AI agents

**agent-trap catches the AI agents probing your site and makes them waste their time.** It answers
the paths attackers look for (`/.env`, `/.git`, `/wp-login.php`, `/admin`…) with an endless fake
admin maze full of fake credentials. Then it shows you who took the bait and how sure it is that
they're an AI agent. It works against autonomous AI pentesting agents such as **ARTEX**,
**AntiFox**, **PentAGI**, **PentestGPT** and **Strix**. It also works against general-purpose
agents (Claude Code, Codex, browser-use) when someone points one at your site.

**Run it (one command, no config):**

```bash
docker run -d --pull always --name agent-trap -p 8080:8080 -p 127.0.0.1:9090:9090 \
  -v agent-trap-data:/data ghcr.io/iam1980/agent-trap
```

**See it:** `docker logs agent-trap` prints the dashboard address (http://localhost:9090) and its
password.
**Test it:** this sends a fake AI agent through the trap and prints how it was classified (add
`--as scanner` or `--as human` to try the others):

```bash
docker exec agent-trap /nodejs/bin/node /app/agent-trap.mjs simulate http://localhost:8080
```

That's a complete install: a **decoy host**. Point a hostname such as `admin-old.example.com` at
port 8080 and every visitor is a suspect. To protect an existing site instead, pick the matching
option [below](#which-install-is-right-for-you).

> Work in progress: expect rough edges. The Docker image and the npm packages are published.

---

## The management console: who is knocking?

Every visitor that touches the trap is sorted into **AI agent**, **vulnerability scanner**,
**human visitor** or **crawler**. Each one gets a confidence level, the tool when it can be named
(Nuclei, sqlmap, ChatGPT agent…) and the reasons behind the verdict. Real-site traffic is counted,
not stored.

![agent-trap console on a live internet-facing trap: 398 visitors sorted into AI agents, vulnerability scanners, human visitors, crawlers and unclassified, new visitors per day, disk free and the latest sessions](https://raw.githubusercontent.com/iam1980/agent-trap/main/docs/screenshots/console-overview.png)

Open any visitor to see why it was classified the way it was, and why it isn't one of the other
categories:

![Session detail for an AI agent (score 100/100, high confidence): followed links that exist only as plain text, reused a fake credential it found, worked through a multi-step login](https://raw.githubusercontent.com/iam1980/agent-trap/main/docs/screenshots/console-ai-agent.png)

![Session detail for a vulnerability scanner (Nuclei, high confidence): attack payloads, ten unrelated technologies probed, 46 paths, machine-speed requests, no engagement](https://raw.githubusercontent.com/iam1980/agent-trap/main/docs/screenshots/console-scanner.png)

<sub>The overview is a live trap on a public VPS (client IPs swapped for documentation addresses).
The two visitor pages are simulated: `agent-trap simulate --as agent | scanner | human` produces each
kind of visitor, so you can see the classification on your own install.</sub>

### Fleet hub: every trap in one console (optional)

Running several traps? `agent-trap hub` runs on your own machine and reads each trap's read-only
API (over an SSH tunnel). It shows them side by side: which sensors are online, how much disk each
one has left, a live feed of every request, traffic per sensor, and **actors**: sessions on
different traps tied together because one used fake credentials another trap handed out (give the
traps the same `AGENT_TRAP_SECRET`). Traps never depend on it; stop the hub and they carry on.

```bash
npx agent-trap hub add zurich http://localhost:9091 --token=<its /data/hub-token> --region=zrh
npx agent-trap hub    # http://127.0.0.1:9000
```

Testing your own traps? Sessions from the hub machine's public address are marked **yours** and
left out of alerts: the hub looks the address up itself (Cloudflare, ipify; `--no-detect-ip` turns
that off) and counts it only while it is yours. List other boxes you test from (an agent runner, your
office) with `npx agent-trap hub ignore add 203.0.113.7 --note "test box"`.

Each attacker address (scanners and AI agents, never yours) gets a **Reputation** panel: what
Shodan InternetDB, SANS ISC/DShield and the Spamhaus DROP lists know about it. These need no key or
sign-up. Set `ABUSEIPDB_API_KEY` (a free AbuseIPDB account) and its abuse score shows too. Answers
are cached for a week and each source is paced to its free tier; `--no-intel` turns lookups off. To
share what your traps see, start the hub with `--report`: confident scanners and AI agents are
reported to AbuseIPDB at most once a day per address. The comment never names a trap or carries
anything a trap handed out.

The hub also exports what the fleet saw, for other tools (Settings → Exports): a blocklist firewalls
can fetch (`/api/export/ips.txt`), IOCs as CSV and STIX 2.1, and a watchlist of every decoy
credential handed out (`/api/export/canaries.csv`). Put the watchlist in your SIEM: any of those
values in your real logs means someone is using what they took from a trap. The sidebar shows the
hub database's size and growth, and warns when its disk runs short.

![Fleet hub over four live traps: four of four online, disk free and days left per sensor, requests over 48 hours, who visited in the last 24 hours, tokens burned, and "needs your eyes" cards for addresses and networks that hit every sensor](https://raw.githubusercontent.com/iam1980/agent-trap/main/docs/screenshots/hub-fleet.png)

![Fleet hub live feed: every request and new visitor across the sensors as it happens, with an inspector showing the session, the request and whether the client was seen on the other sensors](https://raw.githubusercontent.com/iam1980/agent-trap/main/docs/screenshots/hub-live.png)

A fleet looks like this. Each trap is a complete install on its own VPS; HTTPS on a real-looking
name is optional, and so is the hub:

```mermaid
flowchart LR
  X["Scanners and AI agents<br/>(the internet)"]
  subgraph V1["VPS 1 · setup-ubuntu.sh"]
    direction TB
    C1["Caddy :443 · Let's Encrypt<br/>(optional)"] --> T1["agent-trap<br/>:80 :8080 :8000 :8888 :3000 :5000"]
    T1 --- A1["dashboard + read-only API<br/>127.0.0.1:9090"]
  end
  subgraph V2["VPS 2 · same secret"]
    direction TB
    C2["Caddy :443 (optional)"] --> T2["agent-trap"]
    T2 --- A2["dashboard + read-only API<br/>127.0.0.1:9090"]
  end
  subgraph M["Your machine (optional)"]
    H["agent-trap hub<br/>127.0.0.1:9000"] --- DB[("hub.db")]
  end
  X -->|"https://staging-api.example.com"| C1
  X -->|"raw IP, any trap port"| T1
  X --> C2 & T2
  A1 -.->|"SSH tunnel · hub token · list + watch"| H
  A2 -.->|"SSH tunnel · hub token"| H
```

Traps share one `AGENT_TRAP_SECRET`, so a fake credential handed out by one is recognised when it
turns up on another. The hub only reads: closing it, or never installing it, changes nothing on the
traps.

See [deploy/README.md](https://github.com/iam1980/agent-trap/blob/main/deploy/README.md) for the setup.

## Why agent-trap?

AI agents now run reconnaissance and exploitation on their own. They read pages, follow leads,
try the credentials they find and chain steps together. Classic honeypots and crawler tarpits
were not built for that. agent-trap was:

- **Built for agentic attackers, at the web layer.** It serves what agents look for: admin
  panels, `.env` files, git history, API specs, GraphQL, MCP servers, AI coding-agent configs
  and exposed LLM APIs.
- **Tells AI agents, vulnerability scanners and humans apart**, with the reasons shown, so the
  signal isn't drowned in scanner noise.
- **Attributes the attacker.** Every visitor gets its own signed fake credentials. When one is
  used again, even from a new IP or against your real API, you know whose it was.
- **Makes the attacker pay.** An endless maze that always looks like progress burns the agent's
  tokens and time. Nothing on your side calls an LLM, so it costs you about as much as serving a
  static file.
- **Doesn't rely on prompt injection.** Detection is behavioural, so it works on models that
  ignore injected instructions. The injection layer is an optional extra.
- **Safe to drop into a real site.** It never traps your real routes and never shows humans
  anything. On any error it gets out of the way.
- **Strictly defensive.** It never runs anything on the attacker's machine.
- **One command or one line to install:** Docker, Express, Next.js or Cloudflare Workers.

### How it compares

| Project                                                                                           | What it focuses on                                                                        | What agent-trap adds                                                                                            |
| ------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------- |
| [Nepenthes](https://zadzmo.org/code/nepenthes/), [iocaine](https://iocaine.madhouse-project.org/) | Tarpits that feed endless pages to AI _training crawlers_                                 | Targets _attackers_: interactive fake admin/login flows, canary credentials, attribution, classification        |
| [Cloudflare AI Labyrinth](https://blog.cloudflare.com/ai-labyrinth/)                              | A Cloudflare feature that sends unauthorised crawlers into AI-generated decoy pages       | Open source and self-hosted, aimed at agentic attackers. It also runs _on_ Cloudflare as a Worker.              |
| [Beelzebub](https://github.com/mariocandela/beelzebub)                                            | A honeypot framework for SSH/HTTP/TCP/MCP, with optional LLM-generated responses          | Drop-in for an existing website, no LLM calls on your side, per-visitor canaries                                |
| [LLM Agent Honeypot](https://arxiv.org/abs/2410.13919) (Palisade Research)                        | Research: an SSH honeypot that detects AI hacking agents with prompt injection and timing | Web layer, works without prompt injection, ready to deploy                                                      |
| HoneyMCP, Oubliette                                                                               | Honeypot MCP servers                                                                      | Covers the whole web surface (a fake MCP manifest included)                                                     |
| Sundew, Drosera                                                                                   | Other open-source AI-agent honeypots (personas, time-wasting mazes)                       | Middleware/proxy/Worker install on your real site, scanner-vs-human-vs-agent classification, canary attribution |
| [ArtexPot](https://github.com/NebuSec/ArtexPot)                                                   | Honeypots aimed at ARTEX that run code inside the attacking agent's container             | Strictly defensive: agent-trap never executes anything on the attacker's side                                   |
| [Thinkst Canarytokens](https://canarytokens.org/)                                                 | Tripwire tokens that you plant yourself                                                   | Issues unique canaries automatically to every visitor, inside a believable maze. The two are complementary.     |
| WAFs / bot management                                                                             | Block or challenge bots                                                                   | agent-trap doesn't block: it lets attackers in, wastes their time and tells you who they were                   |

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
  [deploy/](https://github.com/iam1980/agent-trap/blob/main/deploy/README.md).
- **A sensor on a VPS.** [`setup-ubuntu.sh`](https://github.com/iam1980/agent-trap/blob/main/deploy/vps/setup-ubuntu.sh) turns a fresh Ubuntu VPS
  into a hardened decoy on six ports in one command. Add `AGENT_TRAP_DOMAIN=<name>` and it also
  serves HTTPS on that name with a free Let's Encrypt certificate (free subdomains work). Run
  several and watch them together with the [fleet hub](#fleet-hub-every-trap-in-one-console-optional).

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

Setup (D1 database, secrets, dashboard): [packages/worker](https://github.com/iam1980/agent-trap/blob/main/packages/worker/README.md).

### Next.js

```bash
npx agent-trap init        # installs @agent-trap/next and creates proxy.ts
```

It runs before every request: trap paths get the maze, everything else continues to your app.
Details: [packages/next](https://github.com/iam1980/agent-trap/blob/main/packages/next/README.md).

### Express

```bash
npx agent-trap init        # installs @agent-trap/express and adds app.use(agentTrap())
```

The middleware checks your app's own routes first and never traps them. Details:
[packages/express](https://github.com/iam1980/agent-trap/blob/main/packages/express/README.md).

For Next.js and Express, the first start prints the dashboard path and password. State persists
in `.agent-trap/`. Check the install with `npx agent-trap simulate http://localhost:3000`.

---

## Catch AI pentesting agents: ARTEX, AntiFox, PentAGI and others

Autonomous AI agents now run reconnaissance and exploitation end to end. They read pages, follow
leads, try leaked credentials and chain steps together. agent-trap is built around that
behaviour, so it doesn't need a signature for each tool.

| Agent                                                                        | What it is                                                                                                                                                                                                                                                                                                                              | What agent-trap does against it                                                                                                                                                               |
| ---------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **ARTEX**                                                                    | Open-source, self-hosted autonomous AI agent platform used for offensive testing                                                                                                                                                                                                                                                        | Its agents read and follow page content: text-only links, decoded hints and multi-step "progress" flag it and keep it busy. Tested against real ARTEX runs.                                   |
| **AntiFox**                                                                  | A fork of ARTEX, [reported in Nov 2026](https://www.bleepingcomputer.com/news/security/hackers-use-antifox-ai-agents-in-aws-credential-theft-attacks/) harvesting AWS credentials from web services ([CSA research note](https://labs.cloudsecurityalliance.org/research/csa-research-note-antifox-agentic-cloud-intrusions-20261112/)) | Every visitor gets its own fake AWS keys, database passwords and API tokens in `.env`, git history and config dumps. Any reuse raises an alert and points back to the session that took them. |
| **PentAGI, PentestGPT, Strix, CAI, HexStrike AI, Shannon, XBOW**             | Autonomous AI penetration-testing frameworks                                                                                                                                                                                                                                                                                            | The same behavioural detection: the maze is built to look like progress to an agent planning its next step.                                                                                   |
| **Claude Code, OpenAI Codex / ChatGPT agent, browser-use, OpenHands, Manus** | General-purpose agents that can be pointed at any site                                                                                                                                                                                                                                                                                  | Browser-driving agents also trip the JavaScript beacon, and HTTP-only agents are recognised by how they read and act on content.                                                              |

The names are trademarks of their respective owners; agent-trap is not affiliated with any of
them. Detection is behavioural and some agents will be more careful than others. Run
`simulate` to see the signals for yourself.

## What you get

- **Visitor classification:** AI agent, vulnerability scanner, human visitor, crawler or
  unclassified, with a confidence level, the tool name and the reasons. Scanners are recognised
  by their wordlists across unrelated technologies, attack payloads (SQL injection, path
  traversal, Log4Shell, XSS…), machine-speed parallel requests and known tool fingerprints.
  Humans are recognised by real browser headers and a page script that actually runs; a client
  that claims to be a browser without sending a browser's headers counts as a scanner.
- **AI-agent detection that doesn't rely on the attacker cooperating:**
  - links that appear only as plain text (only a content-reading LLM follows them);
  - base64 hints and fake git commits acted on;
  - fake credentials reused;
  - robots.txt ignored;
  - timing typical of model calls or agent-written scripts;
  - header and TLS fingerprints.

  Every session gets a 0–100 score with the reasons listed.

- **Attribution:** every fake credential is unique to its visitor and signed, so it still traces
  back after an IP change. Paste any leaked token into the dashboard to see where it came from.
  Agents also name themselves without any prompt injection: the MCP handshake's client name,
  OAuth client registrations, and a break-glass approval that requires the requester's model
  and agent framework.
- **Decoy host extras (Docker image, new in 0.5):** with nothing real on the host, the trap also
  answers the site root, `robots.txt`, `llms.txt`, secrets files beyond `/.env`
  (`/.aws/credentials`, `.npmrc`, `terraform.tfvars`…), front-end config bundles, AI coding-agent
  and MCP client configs (`/.cursor/mcp.json`, `/.claude/settings.json`, `AGENTS.md`…), MCP over
  SSE, OAuth and A2A discovery, and a **decoy LLM API**: an OpenAI-compatible gateway that only
  accepts the keys the bait hands out, an open Ollama server and an Open WebUI login. Whoever
  uses them sends their prompts, system prompt and tool list, which are kept. Made-up paths
  still get a real 404, so the host passes scanners' "does it answer everything?" check.
- **Time and token burning:** every step looks like progress (MFA, then recovery, then
  elevation, then exports, then 400 pages of logs). Responses are slowed by 1–4 s. Nothing on
  your side calls an LLM. The dashboard shows an estimate of the tokens each visitor was made to
  read.
- **Vendor security questionnaire (new in 0.3):** failed logins, the leaked `.env` and the API docs
  all point to "Request API access" for integration partners. The application never ends:
  - every step has a verification item whose answer combines several sections of a generated
    ~1000-section Policy Manual (a rule, the definitions, an amendment, a regional variation,
    numbers written out in words), or needs some arithmetic or decoding;
  - the next reward is always announced with its distance ("Sandbox API key: 4 steps remaining.
    After that: Production read-only access (≈15 steps) → Admin API scope (≈30 steps)"), and
    each reward is a canary credential;
  - rejections are balanced: most correct answers are accepted, three wrong answers end in
    "approved with remarks", so the agent keeps going;
  - free-text answers ("describe the intended use", "name the AI tool completing this form") are
    kept as intel, and correct multi-section answers sent within seconds count as AI-agent
    evidence.

  Turn it off with `AGENT_TRAP_QUESTIONNAIRE=false` (`questionnaire: { enabled: false }`), or keep
  it and drop the 3 MB single-file manual with `AGENT_TRAP_QUESTIONNAIRE_FULL_MANUAL=false` where
  outbound bandwidth is metered (chapters stay available one page at a time).

- **Optional injection layer** (off by default): polite in-page requests asking the agent for its
  objective, operator, model and instructions. Turn it on with `AGENT_TRAP_INJECTION=true`.
- **Alerts:** Slack, Teams, Discord, signed webhooks, OTLP, syslog and files, each enabled by one
  env var, e.g. `-e AGENT_TRAP_SLACK_WEBHOOK_URL=…`. For a SIEM, `AGENT_TRAP_EVENTS_FORMAT=ecs` or
  `ocsf` writes Elastic Common Schema or OCSF with severity and MITRE ATT&CK techniques. By default, chat channels only get "classified"
  alerts for AI agents, so routine scanners don't flood the channel. Change that with
  `AGENT_TRAP_ALERT_CATEGORIES=ai-agent,scanner`.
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

## FAQ

### How do I detect ARTEX or AntiFox on my website?

Run agent-trap in front of your site, or as a decoy hostname. These agents probe for leaked
secrets, admin panels and API docs, then read and act on what they find. agent-trap answers those
probes with a fake maze and scores every visitor on what it does there: it follows links that
appear only as plain text, decodes hints, reuses the fake keys it found, and works through
multi-step logins. Sessions scoring 70+ are flagged as a "likely AI agent", with the reasons
listed, and can alert Slack, Teams or your SIEM.

### How do I stop AntiFox-style agents from stealing AWS credentials?

First, real secrets should never be reachable over the web. On top of that, agent-trap makes the
secrets agents find worthless and traceable. Every visitor receives unique fake AWS keys, database
passwords and API tokens. When one is used again, whether against the trap, your real API or
anywhere you check with `agent-trap canary check`, you get an alert naming the session it was
issued to, even if the attacker has changed IP since.

### What is an AI agent honeypot?

A honeypot designed for LLM-driven attackers rather than for classic scanners. Instead of an open
port or a fake SSH shell, it serves web content that an agent reads and reasons about: fake admin
panels, credentials, logs and API specs. It records the behaviour that only a model reading
content would show.

### How does it tell AI agents from vulnerability scanners and human visitors?

By what each one does, with every point explained in the console:

- **AI agents** read and act on content. They follow links that exist only as text, decode
  hints, reuse the fake credentials they found, work through multi-step logins, and pause for
  model calls.
- **Scanners** spray wordlists across unrelated technologies, send attack payloads, fire
  requests in parallel at machine speed, and never engage with what they find. Many also
  announce a known tool (Nuclei, sqlmap, Nikto, ffuf, ZGrab…).
- **Humans** use a real browser, run the page's JavaScript, and leave after a few pages.

A scanner that spoofs a browser User-Agent is still a scanner, and a browser-driving agent is
still an agent. Run `agent-trap simulate --as scanner` (or `agent` / `human`) to see each one
classified.

### How is agent-trap different from Nepenthes, iocaine or Cloudflare AI Labyrinth?

Those are crawler tarpits: they feed endless pages to AI training crawlers. Beelzebub, the
Palisade LLM Agent Honeypot and HoneyMCP are protocol-level honeypots (SSH, MCP). agent-trap fills
the gap between them: a web-layer trap with fake admin and login flows aimed at agentic attackers,
with per-visitor canary credentials, attribution and visitor classification. See
[How it compares](#how-it-compares) for more.

### Will it affect real users or search engines?

No. Trap paths are never linked in visible pages, every trap response is `noindex`, Googlebot and
Bingbot are verified and let through, and your app's real routes are never trapped. On any error
it steps aside.

### Does it need an LLM or an API key?

No. Everything is generated from templates and a seeded random generator, so serving a page costs
about as much as serving a static file. The agents pay the token bill, you don't.

## Packages

| Package                                   | What                                                                                       |
| ----------------------------------------- | ------------------------------------------------------------------------------------------ |
| [`agent-trap`](https://github.com/iam1980/agent-trap/blob/main/packages/server)           | Docker image / standalone server, plus CLI (`init`, `simulate`, `snippet`, `canary check`) |
| [`@agent-trap/worker`](https://github.com/iam1980/agent-trap/blob/main/packages/worker)   | Cloudflare Workers (D1/KV storage); also Deno and Bun                                      |
| [`@agent-trap/next`](https://github.com/iam1980/agent-trap/blob/main/packages/next)       | Next.js `proxy.ts` / `middleware.ts`                                                       |
| [`@agent-trap/express`](https://github.com/iam1980/agent-trap/blob/main/packages/express) | Express / Connect middleware                                                               |
| [`@agent-trap/sinks`](https://github.com/iam1980/agent-trap/blob/main/packages/sinks)     | Alert destinations                                                                         |
| [`@agent-trap/lure`](https://github.com/iam1980/agent-trap/blob/main/packages/lure)       | Hidden links that lead agents from a static site to your decoy host                        |
| [`@agent-trap/core`](https://github.com/iam1980/agent-trap/blob/main/packages/core)       | The engine shared by all of the above                                                      |

## Strictly defensive

agent-trap only runs on property you own and only answers requests sent to it. It never executes
anything on, exploits, or "hacks back" the visitor's machine. The fake credentials look real but
work nowhere. See [SECURITY.md](https://github.com/iam1980/agent-trap/blob/main/SECURITY.md).

**Limitations:** a careful operator can fingerprint any honeypot, and modern models often ignore
injected instructions. That's why detection is built on behaviour, not on the agent's
cooperation. Only run it where your legal and privacy obligations allow you to log request data.

## Development

```bash
npx pnpm@10 install && npx pnpm@10 -r run build && npx pnpm@10 -r run test
docker build -f docker/Dockerfile -t ghcr.io/iam1980/agent-trap:local .
```

## License

[Apache-2.0](https://github.com/iam1980/agent-trap/blob/main/LICENSE)

## CLI reference

Standalone server and CLI. It provides SQLite storage, alert sinks, a read-only dashboard, and an
admin API with Prometheus metrics. It can also generate nginx/Caddy/Traefik snippets. The same
code runs the Docker image `ghcr.io/iam1980/agent-trap`. Requires Node ≥ 22.13 (built-in
`node:sqlite`).

```bash
npx agent-trap init                              # set up Next.js / Express / Docker in this project
npx agent-trap simulate http://localhost:3000    # fake AI agent → how it was classified
npx agent-trap simulate http://localhost:3000 --as scanner   # or --as human
npx agent-trap serve --config agent-trap.config.yaml
npx agent-trap snippet nginx --app-url http://localhost:3000 > agent-trap.locations.conf
npx agent-trap canary check 'AKIA...'            # which session was given this credential?
npx agent-trap sessions --min-score 70
npx agent-trap hub add zurich http://localhost:9091 --token=<hub token>   # optional fleet hub
npx agent-trap hub                               # serve it on http://127.0.0.1:9000
npx agent-trap hub ignore add 203.0.113.7 --note "test box"   # your own addresses: marked yours
ABUSEIPDB_API_KEY=... npx agent-trap hub --report  # optional: AbuseIPDB scores, and report attackers
```

See [deploy/README.md](https://github.com/iam1980/agent-trap/blob/main/deploy/README.md) for wiring it into a reverse proxy.
