# @agent-trap/sinks

Part of [agent-trap](https://github.com/iam1980/agent-trap), the honeypot for AI agents (ARTEX, AntiFox, PentAGI…). It sends alerts when an AI agent is caught.

Alert and event sinks for agent-trap. The HTTP-based sinks use `fetch` and run anywhere (Node,
Workers, Deno, Bun, Edge). Syslog and file are Node-only (`@agent-trap/sinks/node`).

| Sink                                           | Default events                                                           | Env var                                                                                      |
| ---------------------------------------------- | ------------------------------------------------------------------------ | -------------------------------------------------------------------------------------------- |
| `webhookSink`                                  | all alerts, HMAC-signed                                                  | `AGENT_TRAP_WEBHOOK_URL`, `AGENT_TRAP_WEBHOOK_SECRET`                                        |
| `slackSink`                                    | high-score, canary-reuse, injection-capture, classified (AI agents only) | `AGENT_TRAP_SLACK_WEBHOOK_URL`                                                               |
| `teamsSink` (Workflows webhook, Adaptive Card) | same                                                                     | `AGENT_TRAP_TEAMS_WEBHOOK_URL`                                                               |
| `discordSink`                                  | same                                                                     | `AGENT_TRAP_DISCORD_WEBHOOK_URL`                                                             |
| `otlpSink` (OTLP/HTTP JSON logs)               | every event                                                              | `AGENT_TRAP_OTLP_ENDPOINT` or `OTEL_EXPORTER_OTLP_ENDPOINT` (+ `OTEL_EXPORTER_OTLP_HEADERS`) |
| `syslogSink` (RFC 5424, UDP/TCP)               | every event                                                              | `AGENT_TRAP_SYSLOG_URL=udp://host:514`                                                       |
| `fileSink` (JSON lines, rotation)              | every event                                                              | `AGENT_TRAP_EVENTS_FILE=/data/events.jsonl`                                                  |

Chat sinks skip `first-touch` by default: on a public site every scanner triggers it. Override with
`rules` or `AGENT_TRAP_ALERT_RULES=high-score,first-touch`. The `classified` alert (a visitor reached a category with medium or high confidence) goes to chat only for AI agents by default; set `categories` or `AGENT_TRAP_ALERT_CATEGORIES=ai-agent,scanner` to include others. Every sink accepts `types`, `rules`,
`minScore` and `maxPerMinute` (chat defaults to 20/min and reports how many alerts it dropped).
Set `AGENT_TRAP_DASHBOARD_URL` to add "Open in dashboard" links.

Chat payloads escape attacker-controlled text (user agents, paths). Slack control sequences,
Discord mentions and Teams markdown cannot ping anyone or inject links.

```ts
import { slackSink, webhookSink } from '@agent-trap/sinks';
createAgentTrap(config, { sinks: [slackSink({ url }), webhookSink({ url, secret })] });
```

The Express, Next, Worker and container integrations read the env vars automatically.

Verify signed webhooks on the receiving side:

```ts
import { verifyWebhookSignature } from '@agent-trap/sinks';
const ok = await verifyWebhookSignature(
  secret,
  req.headers['x-agent-trap-timestamp'],
  rawBody,
  req.headers['x-agent-trap-signature'],
);
```
