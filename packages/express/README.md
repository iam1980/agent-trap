# @agent-trap/express

agent-trap middleware for Express 4/5 and Connect.

```bash
npm install @agent-trap/express
```

```ts
import express from 'express';
import { agentTrap } from '@agent-trap/express';

const app = express();
app.set('trust proxy', 'loopback'); // if behind a proxy: req.ip is used as the client IP
app.use(agentTrap({ secret: process.env.AGENT_TRAP_SECRET, persona: 'wordpress' }));
```

Mount it early. Trap paths are answered by the trap and everything else falls through. Before
answering, the middleware checks your app's router: if one of your routes matches the path
(including routes in mounted routers), your app gets the request. Catch-all SPA routes are
ignored for this check. `agentTrap(...).trap` exposes the engine, e.g. `trap.lookup(token)`.

Storage defaults to in-memory. Pass `{ storage }` (any `TrapStorage`) as the second argument to
persist sessions.
