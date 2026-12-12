import { build } from 'esbuild';
import { Miniflare } from 'miniflare';

let bundled: string | undefined;

export async function workerScript(): Promise<string> {
  if (bundled) return bundled;
  const out = await build({
    entryPoints: [new URL('./fixture/worker.ts', import.meta.url).pathname],
    bundle: true,
    format: 'esm',
    platform: 'neutral',
    mainFields: ['module', 'main'],
    target: 'es2022',
    write: false,
    alias: {
      '@agent-trap/core': new URL('../../core/src/index.ts', import.meta.url).pathname,
      '@agent-trap/sinks': new URL('../../sinks/src/index.ts', import.meta.url).pathname,
    },
  });
  bundled = out.outputFiles[0]!.text;
  return bundled;
}

export async function startWorker(bindings: Record<string, string> = {}) {
  return new Miniflare({
    modules: true,
    script: await workerScript(),
    compatibilityDate: '2025-09-01',
    d1Databases: ['DB'],
    kvNamespaces: ['KV'],
    bindings: { AGENT_TRAP_SECRET: 'worker-test-secret-0123', ...bindings },
  });
}
