import { defineConfig } from 'vitest/config';

export default defineConfig({
  resolve: {
    alias: {
      '@agent-trap/core': new URL('../core/src/index.ts', import.meta.url).pathname,
      '@agent-trap/sinks': new URL('../sinks/src/index.ts', import.meta.url).pathname,
    },
  },
  test: { include: ['test/**/*.test.ts'], testTimeout: 240_000 },
});
