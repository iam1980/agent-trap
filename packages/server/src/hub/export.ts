/**
 * Exports for other tools, built from what the fleet saw:
 *
 * - ips.txt: attacker addresses, one per line: a firewall "external dynamic list" / threat feed.
 * - iocs.csv: the same addresses with context (category, confidence, sensors, actor, tool).
 * - stix.json: a STIX 2.1 bundle of indicators for threat-intel platforms, XDR and SIEMs.
 * - canaries.csv: every decoy credential the traps handed out: a SIEM watchlist. Any of these
 *   values in your real logs (cloud audit, IdP, VCS) is someone using what they took from a trap.
 *
 * Only attackers (scanners and AI agents) are exported, never your own addresses and never
 * private ones, and by default only medium or high confidence.
 */
import { createHash } from 'node:crypto';
import { isIP } from 'node:net';
import { isPrivateIp } from './intel.js';
import type { OwnMatcher } from './sensors.js';

export interface AttackerRow {
  sensor: string;
  id: string;
  ip: string;
  userAgent: string;
  category: string;
  confidence: string;
  tool?: string;
  score: number;
  first: number;
  last: number;
}

export interface Ioc {
  ip: string;
  category: 'ai-agent' | 'scanner';
  confidence: 'low' | 'medium' | 'high';
  score: number;
  first: number;
  last: number;
  sensors: string[];
  sessions: number;
  tools: string[];
  userAgents: string[];
  actors: string[];
}

const RANK: Record<string, number> = { low: 0, medium: 1, high: 2 };

export interface IocOptions {
  /** Lowest confidence to include (default medium). */
  minConfidence?: 'low' | 'medium' | 'high';
  /** Only this category. */
  category?: 'ai-agent' | 'scanner';
  own?: OwnMatcher;
  /** Actor id of a session, if it belongs to one. */
  actorOf?: (sensor: string, id: string) => string | undefined;
}

/** One indicator per attacker address. */
export function buildIocs(rows: AttackerRow[], o: IocOptions = {}): Ioc[] {
  const min = RANK[o.minConfidence ?? 'medium'] ?? 1;
  const by = new Map<string, Ioc>();
  for (const r of rows) {
    if (r.category !== 'ai-agent' && r.category !== 'scanner') continue;
    if (o.category && r.category !== o.category) continue;
    if ((RANK[r.confidence] ?? 0) < min) continue;
    if (!isIP(r.ip) || isPrivateIp(r.ip)) continue;
    if (o.own?.(r.ip, [r.first, r.last])) continue;
    let x = by.get(r.ip);
    if (!x) {
      x = {
        ip: r.ip,
        category: r.category,
        confidence: r.confidence as Ioc['confidence'],
        score: r.score,
        first: r.first,
        last: r.last,
        sensors: [],
        sessions: 0,
        tools: [],
        userAgents: [],
        actors: [],
      };
      by.set(r.ip, x);
    }
    // An AI agent outranks a scanner from the same address.
    if (r.category === 'ai-agent') x.category = 'ai-agent';
    if ((RANK[r.confidence] ?? 0) > (RANK[x.confidence] ?? 0))
      x.confidence = r.confidence as Ioc['confidence'];
    x.score = Math.max(x.score, r.score);
    x.first = Math.min(x.first, r.first);
    x.last = Math.max(x.last, r.last);
    x.sessions++;
    if (!x.sensors.includes(r.sensor)) x.sensors.push(r.sensor);
    if (r.tool && !x.tools.includes(r.tool)) x.tools.push(r.tool);
    if (r.userAgent && x.userAgents.length < 5 && !x.userAgents.includes(r.userAgent))
      x.userAgents.push(r.userAgent);
    const a = o.actorOf?.(r.sensor, r.id);
    if (a && !x.actors.includes(a)) x.actors.push(a);
  }
  for (const x of by.values()) x.sensors.sort();
  return [...by.values()].sort((a, b) => b.last - a.last || (a.ip < b.ip ? -1 : 1));
}

/** Plain list, one address per line: what firewalls fetch as a blocklist. */
export function ipsText(iocs: Ioc[]): string {
  return iocs.map((i) => i.ip).join('\n') + (iocs.length ? '\n' : '');
}

/** RFC 4180 field: quoted, and safe to open in a spreadsheet (no formula injection). */
export function csvField(v: unknown): string {
  let s = v === undefined || v === null ? '' : String(v);
  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
  return `"${s.replace(/"/g, '""')}"`;
}

const iso = (t: number) => new Date(t).toISOString();

export function iocsCsv(iocs: Ioc[]): string {
  const head = [
    'type',
    'value',
    'category',
    'confidence',
    'score',
    'first_seen',
    'last_seen',
    'sensors',
    'sessions',
    'actors',
    'tools',
    'user_agents',
  ];
  const lines = iocs.map((i) =>
    [
      isIP(i.ip) === 6 ? 'ipv6' : 'ipv4',
      i.ip,
      i.category,
      i.confidence,
      i.score,
      iso(i.first),
      iso(i.last),
      i.sensors.join(' '),
      i.sessions,
      i.actors.join(' '),
      i.tools.join(' | '),
      i.userAgents.join(' | '),
    ]
      .map(csvField)
      .join(','),
  );
  return [head.join(','), ...lines].join('\r\n') + '\r\n';
}

/** A deterministic UUID (v5-shaped) so re-exports update the same STIX objects. */
export function stableUuid(...parts: string[]): string {
  const h = createHash('sha256').update(parts.join('\u0000')).digest('hex');
  const v = ((parseInt(h[16]!, 16) & 0x3) | 0x8).toString(16);
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-5${h.slice(13, 16)}-${v}${h.slice(17, 20)}-${h.slice(20, 32)}`;
}

/** STIX 2.1 bundle: the hub as identity, one indicator per address, valid for `validDays`. */
export function stixBundle(
  iocs: Ioc[],
  o: { now: number; validDays?: number; hubName?: string },
): Record<string, unknown> {
  const created = iso(o.now);
  const identity = {
    type: 'identity',
    spec_version: '2.1',
    id: `identity--${stableUuid('agent-trap-hub', o.hubName ?? '')}`,
    created: iso(0),
    modified: iso(0),
    name: o.hubName ?? 'agent-trap hub',
    identity_class: 'system',
  };
  const conf = { low: 30, medium: 60, high: 85 };
  const indicators = iocs.map((i) => {
    const v6 = isIP(i.ip) === 6;
    return {
      type: 'indicator',
      spec_version: '2.1',
      id: `indicator--${stableUuid('ip', i.ip)}`,
      created_by_ref: identity.id,
      created: iso(i.first),
      modified: created,
      name: `${i.category === 'ai-agent' ? 'AI agent' : 'Scanner'} attacking web decoys: ${i.ip}`,
      description:
        `Seen by agent-trap on ${i.sensors.length} sensor(s), ${i.sessions} session(s)` +
        (i.tools.length ? `; tools: ${i.tools.join(', ')}` : '') +
        '.',
      indicator_types: ['malicious-activity'],
      pattern: `[${v6 ? 'ipv6-addr' : 'ipv4-addr'}:value = '${i.ip}']`,
      pattern_type: 'stix',
      pattern_version: '2.1',
      valid_from: iso(i.first),
      valid_until: iso(i.last + (o.validDays ?? 30) * 86_400_000),
      confidence: conf[i.confidence],
      labels: [i.category, ...i.tools.map((t) => `tool:${t}`)].slice(0, 10),
      x_agent_trap_sensors: i.sensors,
      x_agent_trap_actors: i.actors,
      x_agent_trap_last_seen: iso(i.last),
    };
  });
  return {
    type: 'bundle',
    id: `bundle--${stableUuid('bundle', created, String(iocs.length))}`,
    objects: [identity, ...indicators],
  };
}

export interface CanaryRow {
  core: string;
  token: string;
  kind: string;
  sensor: string;
  session: string;
  path?: string | null;
  issuedAt: number;
  reused: number;
}

/**
 * Watchlist of decoy credentials. `value` is what was handed out; `search` is the part that
 * identifies it in logs (e.g. the AWS access key id), which is what a SIEM rule should match.
 */
export function canariesCsv(rows: CanaryRow[]): string {
  const head = ['kind', 'search', 'value', 'sensor', 'session', 'path', 'issued_at', 'reused'];
  const lines = rows.map((r) =>
    [r.kind, r.core, r.token, r.sensor, r.session, r.path ?? '', iso(r.issuedAt), r.reused]
      .map(csvField)
      .join(','),
  );
  return [head.join(','), ...lines].join('\r\n') + '\r\n';
}
