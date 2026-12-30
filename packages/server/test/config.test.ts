import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { loadConfig } from '../src/config.js';

const tmp = () => mkdtempSync(join(tmpdir(), 'agent-trap-cfg-'));

describe('loadConfig', () => {
  it('works with zero config', () => {
    const c = loadConfig({ cwd: tmp(), env: {} });
    expect(c.server.port).toBe(8080);
    expect(c.server.storage.type).toBe('sqlite');
    expect(c.core.persona).toBe('saas');
    expect(c.file).toBeUndefined();
  });

  it('reads YAML with a server section and applies env overrides', () => {
    const dir = tmp();
    writeFileSync(
      join(dir, 'agent-trap.config.yaml'),
      'persona: django\ndelay:\n  maxMs: 2000\nserver:\n  port: 9000\n  upstream: http://app:3000\n',
    );
    const c = loadConfig({
      cwd: dir,
      env: {
        AGENT_TRAP_ADMIN_TOKEN: 't'.repeat(20),
        AGENT_TRAP_STORAGE: 'memory',
        AGENT_TRAP_DELAY_MIN_MS: '0',
      },
    });
    expect(c.core.persona).toBe('django');
    expect(c.core.delay).toEqual({ minMs: 0, maxMs: 2000 });
    expect(c.server.port).toBe(9000);
    expect(c.server.upstream).toBe('http://app:3000');
    expect(c.server.admin.token).toBe('t'.repeat(20));
    expect(c.server.storage.type).toBe('memory');
    expect(c.file).toMatch(/agent-trap\.config\.yaml$/);
  });

  it('reads JSON and rejects unknown keys', () => {
    const dir = tmp();
    writeFileSync(join(dir, 'agent-trap.config.json'), JSON.stringify({ server: { prot: 1 } }));
    expect(() => loadConfig({ cwd: dir, env: {} })).toThrow();
  });

  it('errors on a missing explicit file', () => {
    expect(() => loadConfig({ cwd: tmp(), file: 'nope.yaml', env: {} })).toThrow(/not found/);
  });

  it('reads a separate trap-paths token from the environment and validates its length', () => {
    const c = loadConfig({
      cwd: tmp(),
      env: { AGENT_TRAP_PATHS_TOKEN: 'p'.repeat(20) },
    });
    expect(c.server.admin.pathsToken).toBe('p'.repeat(20));
    expect(() => loadConfig({ cwd: tmp(), env: { AGENT_TRAP_PATHS_TOKEN: 'short' } })).toThrow();
  });
});
