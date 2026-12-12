// Next 16+: proxy.ts (Node.js runtime). On Next ≤15 name this file middleware.ts
// and export `middleware` instead of `proxy`.
import { agentTrapProxy } from '@agent-trap/next';

export const proxy = agentTrapProxy({
  // Never hard-code this: anyone who knows it can recognise and forge canary tokens.
  // Unset = a random secret per process (with a warning); canaries then stop verifying on restart.
  secret: process.env.AGENT_TRAP_SECRET,
  delay: {
    minMs: Number(process.env.AGENT_TRAP_DELAY_MIN_MS ?? 1000),
    maxMs: Number(process.env.AGENT_TRAP_DELAY_MAX_MS ?? 4000),
  },
});

export const config = {
  matcher: ['/((?!_next/static|_next/image|favicon.ico).*)'],
};
