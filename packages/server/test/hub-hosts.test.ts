import { describe, expect, it } from 'vitest';
import { hostRows } from '../src/hub/hosts.js';
import type { HostVisit } from '../src/hub/store.js';

const v = (host: string, over: Partial<HostVisit> = {}): HostVisit => ({
  sensor: 'a',
  session: 's1',
  host,
  requests: 1,
  first: 1,
  last: 10,
  ip: '198.51.100.1',
  category: 'scanner',
  createdAt: 1,
  lastSeen: 10,
  ...over,
});
const known = new Map([['a', new Set(['git.example.test', 'vpn.example.test'])]]);

describe('visits per hostname', () => {
  it('counts sessions, addresses and agents per name, and lists unvisited names', () => {
    const rows = hostRows(
      [
        v('git.example.test', { requests: 3 }),
        v('git.example.test', {
          session: 's2',
          ip: '198.51.100.2',
          category: 'ai-agent',
          last: 20,
        }),
      ],
      known,
    );
    expect(rows).toEqual([
      expect.objectContaining({
        host: 'git.example.test',
        sessions: 2,
        ips: 2,
        agents: 1,
        requests: 4,
        lastSeen: 20,
      }),
      expect.objectContaining({ host: 'vpn.example.test', sessions: 0, lastSeen: null }),
    ]);
  });

  it('a made-up Host header never gets a row of its own, on any sensor', () => {
    const rows = hostRows(
      [
        ...Array.from({ length: 50 }, (_, i) => v(`fake${i}.test`)),
        v('203.0.113.4'),
        v('[2001:db8::1]'),
        v('git.example.test', { sensor: 'b' }), // a's name, sent to b
      ],
      known,
    );
    const seen = rows.filter((r) => r.requests);
    expect(seen.map((r) => [r.sensor, r.kind, r.host, r.requests])).toEqual([
      ['a', 'ip', null, 2],
      ['a', 'other', null, 50],
      ['b', 'other', null, 1],
    ]);
    expect(seen[1]!.examples).toHaveLength(3);
  });
});
