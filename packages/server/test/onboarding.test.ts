// `agent-trap init` and `agent-trap simulate`.
import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { loadConfig } from '../src/config.js';
import { init } from '../src/init.js';
import { startServer, type RunningServer } from '../src/server.js';
import { simulate } from '../src/simulate.js';

const running: RunningServer[] = [];
const servers: http.Server[] = [];
afterEach(async () => {
  await Promise.all(running.splice(0).map((r) => r.close()));
  await Promise.all(servers.splice(0).map((s) => new Promise((ok) => s.close(ok))));
});

const quiet = { log: () => undefined };

describe('simulate', () => {
  it('walks the maze of a running container and reads back a high score', async () => {
    const dataDir = mkdtempSync(join(tmpdir(), 'at-sim-'));
    const cfg = loadConfig({
      cwd: dataDir,
      env: {},
      overrides: {
        delay: { minMs: 0, maxMs: 0 },
        server: {
          port: 0,
          host: '127.0.0.1',
          admin: { port: 0, host: '127.0.0.1', token: 'sim-token-0123456789' },
          logEvents: false,
          dataDir,
        },
      },
    });
    const r = await startServer(cfg, quiet);
    running.push(r);
    const res = await simulate({
      url: `http://127.0.0.1:${r.port}`,
      adminUrl: `http://127.0.0.1:${r.adminPort}`,
      token: 'sim-token-0123456789',
      ...quiet,
    });
    expect(res.trapFound).toBe(true);
    expect(res.steps.every((s) => s.ok)).toBe(true);
    expect(res.score!.value).toBeGreaterThanOrEqual(70);
    expect(res.score!.reasons.join('\n')).toMatch(/plain text/);
    expect(res.score!.reasons.join('\n')).toMatch(/Re-submitted .* credential/);
  });

  it('works against a zero-config Express app through its own dashboard', async () => {
    const { default: express } = await import('express');
    const { agentTrap } = await import('@agent-trap/express');
    const dir = join(mkdtempSync(join(tmpdir(), 'at-sim-ex-')), '.agent-trap');
    const app = express();
    const mw = agentTrap(
      { delay: { minMs: 0, maxMs: 0 } },
      { dataDir: dir, sinks: [], log: false },
    );
    app.use(mw);
    const server = http.createServer(app);
    servers.push(server);
    await new Promise<void>((ok) => server.listen(0, '127.0.0.1', ok));
    const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    const token = readFileSync(join(dir, 'admin-token'), 'utf8').trim();
    const res = await simulate({
      url: base,
      adminUrl: `${base}${mw.dashboardPath}`,
      token,
      ...quiet,
    });
    expect(res.score!.value).toBeGreaterThanOrEqual(70);
  });

  it.each([
    ['scanner', 'scanner', 'Nuclei'],
    ['human', 'human', undefined],
    ['agent', 'ai-agent', 'agent-trap simulate'],
  ] as const)('--as %s is classified as %s', async (as, category, tool) => {
    const dataDir = mkdtempSync(join(tmpdir(), `at-sim-${as}-`));
    const cfg = loadConfig({
      cwd: dataDir,
      env: {},
      overrides: {
        delay: { minMs: 0, maxMs: 0 },
        server: {
          port: 0,
          host: '127.0.0.1',
          admin: { port: 0, host: '127.0.0.1', token: 'sim-token-0123456789' },
          logEvents: false,
          dataDir,
        },
      },
    });
    const r = await startServer(cfg, quiet);
    running.push(r);
    const res = await simulate({
      url: `http://127.0.0.1:${r.port}`,
      as,
      adminUrl: `http://127.0.0.1:${r.adminPort}`,
      token: 'sim-token-0123456789',
      ...quiet,
    });
    expect(res.trapFound).toBe(true);
    expect(res.score!.category).toBe(category);
    expect(res.score!.confidence).toBe('high');
    if (tool) expect(res.score!.tool).toBe(tool);
    expect(res.score!.categoryReasons.length).toBeGreaterThan(0);
  });

  it('reports clearly when nothing is installed', async () => {
    const plain = http.createServer((_q, r) => r.writeHead(404).end());
    servers.push(plain);
    await new Promise<void>((ok) => plain.listen(0, '127.0.0.1', ok));
    const res = await simulate({
      url: `http://127.0.0.1:${(plain.address() as AddressInfo).port}`,
      ...quiet,
    });
    expect(res.trapFound).toBe(false);
  });
});

describe('init', () => {
  const project = (pkg: object, files: Record<string, string> = {}) => {
    const dir = mkdtempSync(join(tmpdir(), 'at-init-'));
    writeFileSync(join(dir, 'package.json'), JSON.stringify(pkg));
    for (const [f, c] of Object.entries(files)) {
      mkdirSync(join(dir, f, '..'), { recursive: true });
      writeFileSync(join(dir, f), c);
    }
    return dir;
  };
  const run = (cwd: string, yes = true) => init({ cwd, yes, install: false, ...quiet });

  it('Next 16: creates proxy.ts', async () => {
    const dir = project({ dependencies: { next: '^16.5.0' } }, { '.gitignore': 'node_modules\n' });
    const r = await run(dir);
    expect(r.created).toEqual(['proxy.ts']);
    expect(readFileSync(join(dir, 'proxy.ts'), 'utf8')).toContain(
      'export const proxy = agentTrapProxy();',
    );
    expect(readFileSync(join(dir, '.gitignore'), 'utf8')).toContain('.agent-trap/');
  });

  it('Next 15 with src/app: creates src/middleware.ts', async () => {
    const dir = project({ dependencies: { next: '15.2.0' } }, { 'src/app/page.tsx': '' });
    const r = await run(dir);
    expect(r.created).toEqual(['src/middleware.ts']);
    expect(readFileSync(join(dir, 'src/middleware.ts'), 'utf8')).toContain(
      'export const middleware =',
    );
  });

  it('Next with an existing middleware: never overwrites, explains how to wrap it', async () => {
    const dir = project(
      { dependencies: { next: '^16.0.0' } },
      { 'middleware.ts': 'export function middleware() {}' },
    );
    const r = await run(dir);
    expect(r.created).toEqual([]);
    expect(r.manual.join('\n')).toContain('withAgentTrap');
    expect(readFileSync(join(dir, 'middleware.ts'), 'utf8')).toBe(
      'export function middleware() {}',
    );
  });

  it('Express (CommonJS): adds the require and app.use after express()', async () => {
    const src =
      "const express = require('express');\nconst app = express();\napp.get('/', (q, r) => r.send('hi'));\napp.listen(3000);\n";
    const dir = project(
      { main: 'server.js', dependencies: { express: '^4.21.0' } },
      { 'server.js': src },
    );
    const r = await run(dir);
    expect(r.modified).toContain('server.js');
    const out = readFileSync(join(dir, 'server.js'), 'utf8').split('\n');
    expect(out[1]).toBe("const { agentTrap } = require('@agent-trap/express');");
    expect(out[3]).toBe('app.use(agentTrap()); // agent-trap: mount first, before your routes');
    // idempotent
    expect((await run(dir)).modified).not.toContain('server.js');
  });

  it('Express (ESM, custom variable name)', async () => {
    const src =
      "import express from 'express';\n\nconst server = express();\nserver.listen(3000);\n";
    const dir = project(
      { type: 'module', dependencies: { express: '^5.0.0' } },
      { 'src/index.ts': src },
    );
    await run(dir);
    const out = readFileSync(join(dir, 'src/index.ts'), 'utf8');
    expect(out).toContain("import { agentTrap } from '@agent-trap/express';");
    expect(out).toContain('server.use(agentTrap());');
  });

  it('Express: asks first and leaves the file alone when declined', async () => {
    const dir = project(
      { dependencies: { express: '^5.0.0' } },
      { 'app.js': 'const app = express();\n' },
    );
    const r = await init({ cwd: dir, install: false, confirm: async () => false, ...quiet });
    expect(r.modified).toEqual([]);
    expect(r.manual.join('\n')).toContain('app.use(agentTrap());');
  });

  it('no framework: points to the container', async () => {
    const r = await run(mkdtempSync(join(tmpdir(), 'at-init-empty-')));
    expect(r.framework).toBe('none');
    expect(r.manual.join('\n')).toContain('docker run -d -p 8080:8080');
    expect(existsSync(join(tmpdir(), 'proxy.ts'))).toBe(false);
  });
});
