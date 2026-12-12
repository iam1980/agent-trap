import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { combinedRegexSource, createAgentTrap, sharedSiteProfile } from '@agent-trap/core';
import { parse as parseYaml } from 'yaml';
import { SHARED_NOTE, snippet } from '../src/snippets.js';

const deploy = (p: string) =>
  readFileSync(new URL(`../../../deploy/${p}`, import.meta.url), 'utf8');
const trap = createAgentTrap(sharedSiteProfile({ secret: 'x'.repeat(16) }), { sinks: [] });

describe('proxy snippets', () => {
  it('committed deploy snippets match the default config (regenerate with `pnpm snippets`)', () => {
    expect(deploy('nginx/agent-trap.locations.conf')).toBe(
      snippet('nginx', trap, undefined, SHARED_NOTE),
    );
    expect(deploy('caddy/agent-trap.caddy')).toBe(snippet('caddy', trap, undefined, SHARED_NOTE));
    expect(deploy('traefik/agent-trap.yml')).toBe(snippet('traefik', trap, undefined, SHARED_NOTE));
  });

  it('every snippet embeds the exact engine regex', () => {
    const re = combinedRegexSource(trap.trapPatterns);
    expect(snippet('nginx', trap)).toContain(`location ~* "${re}"`);
    expect(snippet('caddy', trap)).toContain(`path_regexp agenttrap (?i)${re}`);
    expect(snippet('traefik', trap)).toContain(`PathRegexp(\`(?i)${re}\`)`);
  });

  it('regex has no characters that break nginx quoting or Go RE2', () => {
    const re = combinedRegexSource(trap.trapPatterns);
    expect(re).not.toMatch(/["{}]/);
    expect(re).not.toMatch(/\(\?[=!<]/); // no lookarounds (RE2)
  });

  it('traefik snippet is valid YAML whose rule keeps the regex unescaped', () => {
    const doc = parseYaml(snippet('traefik', trap)) as {
      http: { routers: { 'agent-trap': { rule: string } } };
    };
    const re = combinedRegexSource(trap.trapPatterns);
    expect(doc.http.routers['agent-trap'].rule).toBe(`PathRegexp(\`(?i)${re}\`)`);
  });

  it('honours --upstream', () => {
    expect(snippet('nginx', trap, 'http://10.0.0.5:8080/')).toContain(
      'proxy_pass http://10.0.0.5:8080;',
    );
    expect(snippet('caddy', trap, 'http://10.0.0.5:8080')).toContain(
      'reverse_proxy 10.0.0.5:8080 {',
    );
  });
});
