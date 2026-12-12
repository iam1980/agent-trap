import { describe, expect, it } from 'vitest';
import { applyEnvOverrides, parseConfig } from '../src/config.js';

describe('config', () => {
  it('has working zero-config defaults', () => {
    const c = parseConfig({});
    expect(c.persona).toBe('saas');
    expect(c.delay).toEqual({ minMs: 1000, maxMs: 4000 });
    expect(c.injection.enabled).toBe(false);
    expect(c.paths.mounts.admin).toBe('/admin');
  });

  it('enforces the delay hard cap and ordering', () => {
    expect(() => parseConfig({ delay: { minMs: 0, maxMs: 30_000 } })).toThrow();
    expect(() => parseConfig({ delay: { minMs: 5000, maxMs: 1000 } })).toThrow();
  });

  it('rejects unknown keys', () => {
    expect(() => parseConfig({ nope: true })).toThrow();
  });

  it('applies env overrides (aliases and generic paths)', () => {
    const raw = applyEnvOverrides(
      {},
      {
        AGENT_TRAP_PERSONA: 'wordpress',
        AGENT_TRAP_INJECTION: 'true',
        AGENT_TRAP_ALLOW_IPS: '10.0.0.0/8, 192.168.0.0/16',
        AGENT_TRAP__DELAY__MAXMS: '8000',
        AGENT_TRAP__paths__mounts__admin: '/ops',
      },
    );
    const c = parseConfig(raw);
    expect(c.persona).toBe('wordpress');
    expect(c.injection.enabled).toBe(true);
    expect(c.allowlist.ips).toEqual(['10.0.0.0/8', '192.168.0.0/16']);
    expect(c.delay.maxMs).toBe(8000);
    expect(c.paths.mounts.admin).toBe('/ops');
  });
});
