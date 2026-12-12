import { defineConfig } from 'vitest/config';

export default defineConfig({
  resolve: {
    // Test against core sources, no build step needed.
    alias: {
      '@agent-trap/core': new URL('../core/src/index.ts', import.meta.url).pathname,
      '@agent-trap/express': new URL('../express/src/index.ts', import.meta.url).pathname,
      '@agent-trap/sinks/node': new URL('../sinks/src/node.ts', import.meta.url).pathname,
      '@agent-trap/sinks': new URL('../sinks/src/index.ts', import.meta.url).pathname,
    },
  },
  test: { include: ['test/**/*.test.ts'] },
});
