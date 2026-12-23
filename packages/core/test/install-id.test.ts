// Traps that share a secret must still give the same visitor different canaries.
import { describe, expect, it } from 'vitest';
import { createAgentTrap, MemoryStorage } from '../src/index.js';
import { grab, SECRET } from './helpers.js';

const at = Date.UTC(2026, 11, 1, 12);
const make = (installId?: string, cfg = {}) => {
  const storage = Object.assign(
    new MemoryStorage(),
    installId ? { installId: async () => installId } : {},
  );
  return createAgentTrap(
    { secret: SECRET, ...cfg },
    { storage, now: () => at, sleep: async () => undefined, random: () => 0.5, sinks: [] },
  );
};
const env = async (trap: ReturnType<typeof make>) => {
  const res = await trap.handle(
    new Request('https://example.test/.env', { headers: { 'user-agent': 'curl/8.5' } }),
    { ip: '203.0.113.9' },
  );
  const key = grab(await res!.text(), /AWS_ACCESS_KEY_ID=(\S+)/);
  return { key, id: (await trap.storage.listSessions())[0]!.id };
};

describe('install id', () => {
  it('same visitor, same secret, other trap: another session id and other canaries', async () => {
    const a = await env(make('trap-a'));
    const b = await env(make('trap-b'));
    expect(a.id).not.toBe(b.id);
    expect(a.key).not.toBe(b.key);
  });

  it('is stable for one trap, and can be set in the config', async () => {
    expect(await env(make('trap-a'))).toEqual(await env(make('trap-a')));
    expect(await env(make('x', { installId: 'trap-a' }))).toEqual(await env(make('trap-a')));
  });

  it('a trap still recognises a canary another one issued (shared secret)', async () => {
    const { key } = await env(make('trap-a'));
    const b = make('trap-b');
    await b.handle(new Request(`https://example.test/.env?k=${key}`), { ip: '198.51.100.4' });
    const s = (await b.getSession((await b.storage.listSessions())[0]!.id))!;
    expect(s.foreignCores).toHaveLength(1);
  });
});
