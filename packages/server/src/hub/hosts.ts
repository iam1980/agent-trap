/**
 * Which hostname visitors used. The Host header is the client's choice, so only names the
 * sensor is known to be served at get a row of their own; made-up ones are counted together
 * and can never pass for a trap's name.
 */
import type { HostVisit } from './store.js';

export type HostKind = 'name' | 'ip' | 'other';

export interface HostRow {
  sensor: string;
  kind: HostKind;
  /** The hostname, for kind "name". */
  host: string | null;
  sessions: number;
  ips: number;
  requests: number;
  agents: number;
  lastSeen: number | null;
  /** kind "other": the names seen most, by requests. */
  examples?: string[];
}

export function hostKind(host: string, known: ReadonlySet<string>): HostKind {
  if (known.has(host)) return 'name';
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.startsWith('[') ? 'ip' : 'other';
}

/** One row per known name (unvisited ones too), then by address and other names per sensor. */
export function hostRows(
  visits: readonly HostVisit[],
  known: ReadonlyMap<string, ReadonlySet<string>>,
): HostRow[] {
  interface Acc {
    row: HostRow;
    sessions: Set<string>;
    agents: Set<string>;
    ips: Set<string>;
    names: Map<string, number>;
  }
  const acc = new Map<string, Acc>();
  const get = (sensor: string, kind: HostKind, host: string | null) => {
    const key = `${sensor}\u0000${kind}\u0000${host ?? ''}`;
    let a = acc.get(key);
    if (!a) {
      a = {
        row: { sensor, kind, host, sessions: 0, ips: 0, requests: 0, agents: 0, lastSeen: null },
        sessions: new Set(),
        agents: new Set(),
        ips: new Set(),
        names: new Map(),
      };
      acc.set(key, a);
    }
    return a;
  };
  for (const [sensor, names] of known) for (const n of names) get(sensor, 'name', n);
  const none: ReadonlySet<string> = new Set();
  for (const v of visits) {
    const kind = hostKind(v.host, known.get(v.sensor) ?? none);
    const a = get(v.sensor, kind, kind === 'name' ? v.host : null);
    a.sessions.add(v.session);
    if (v.category === 'ai-agent') a.agents.add(v.session);
    if (v.ip) a.ips.add(v.ip);
    a.row.requests += v.requests;
    a.row.lastSeen = Math.max(a.row.lastSeen ?? 0, v.last);
    if (kind === 'other') a.names.set(v.host, (a.names.get(v.host) ?? 0) + v.requests);
  }
  const order: Record<HostKind, number> = { name: 0, ip: 1, other: 2 };
  return [...acc.values()]
    .map((a) => ({
      ...a.row,
      sessions: a.sessions.size,
      ips: a.ips.size,
      agents: a.agents.size,
      ...(a.row.kind === 'other'
        ? {
            examples: [...a.names]
              .sort((x, y) => y[1] - x[1])
              .slice(0, 3)
              .map(([n]) => n.slice(0, 80)),
          }
        : {}),
    }))
    .sort(
      (a, b) =>
        order[a.kind] - order[b.kind] ||
        b.ips - a.ips ||
        b.requests - a.requests ||
        a.sensor.localeCompare(b.sensor) ||
        (a.host ?? '').localeCompare(b.host ?? ''),
    );
}
