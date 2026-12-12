# @agent-trap/core

The engine of [agent-trap](https://github.com/iam1980/agent-trap), the honeypot for AI agents. It detects, fingerprints and traps autonomous AI pentesting agents (ARTEX, AntiFox, PentAGI, PentestGPT, Strix…) with a fake admin maze and per-visitor canary credentials.

Framework-agnostic engine for agent-trap: deterministic deception maze, per-session canary
credentials, fingerprinting, and an explainable "likely LLM agent" score. Built on Web Fetch
`Request`/`Response`, so it runs anywhere: Node 20+, Workers, Deno, Bun. It makes no LLM calls
and does no I/O of its own. Storage, DNS and alert sinks are injected.

```ts
import { createAgentTrap } from '@agent-trap/core';

const trap = createAgentTrap({ secret: process.env.AGENT_TRAP_SECRET, persona: 'wordpress' });
const res = await trap.handle(request, { ip: clientIp }); // Response for trap paths, null otherwise
if (res) return res; // else continue to your app
```

Look up where a leaked token came from: `await trap.lookup(text)`.

For framework integrations, see `@agent-trap/express`, `@agent-trap/next` and `@agent-trap/worker`.
