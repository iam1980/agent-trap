// Next 16+: proxy.ts (Node.js runtime). On Next ≤15 name this file middleware.ts
// and export `middleware` instead of `proxy`.
import { agentTrapProxy } from '@agent-trap/next';

export const proxy = agentTrapProxy({
  secret: process.env.AGENT_TRAP_SECRET ?? 'example-only-secret-change-me',
  delay: {
    minMs: Number(process.env.AGENT_TRAP_DELAY_MIN_MS ?? 1000),
    maxMs: Number(process.env.AGENT_TRAP_DELAY_MAX_MS ?? 4000),
  },
});

export const config = {
  matcher: ['/((?!_next/static|_next/image|favicon.ico).*)'],
};
