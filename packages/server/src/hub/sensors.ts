/** The hub's list of sensors: `<hub dir>/sensors.json`, owner-only (it holds read tokens). */
import { chmodSync, existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { BlockList, isIP } from 'node:net';
import { homedir } from 'node:os';
import { join, resolve } from 'node:path';

export interface SensorConfig {
  name: string;
  /** Admin API base of the trap, e.g. http://localhost:9091 (an SSH tunnel to its port 9090). */
  url: string;
  /** The trap's hub token (/data/hub-token) or admin token. */
  token?: string;
  region?: string;
  /** Where attackers reach the trap, e.g. https://staging-api.example.com. Overrides what the trap reports. */
  public?: string;
}

export function hubDir(dir?: string): string {
  return resolve(dir ?? process.env.AGENT_TRAP_HUB_DIR ?? join(homedir(), '.agent-trap-hub'));
}

const file = (dir: string) => join(dir, 'sensors.json');

export function sensorsMtime(dir: string): number {
  try {
    return statSync(file(dir)).mtimeMs;
  } catch {
    return 0;
  }
}

export function readSensors(dir: string): SensorConfig[] {
  const p = file(dir);
  if (!existsSync(p)) return [];
  const raw = JSON.parse(readFileSync(p, 'utf8')) as { sensors?: SensorConfig[] };
  return (Array.isArray(raw.sensors) ? raw.sensors : []).filter(
    (s) => s && typeof s.name === 'string' && typeof s.url === 'string',
  );
}

/** The whole file, keeping whatever else is in it (sensors and the ignore list). */
function readRaw(dir: string): Record<string, unknown> {
  const p = file(dir);
  if (!existsSync(p)) return {};
  const raw = JSON.parse(readFileSync(p, 'utf8')) as unknown;
  return raw && typeof raw === 'object' && !Array.isArray(raw)
    ? (raw as Record<string, unknown>)
    : {};
}

function writeRaw(dir: string, raw: Record<string, unknown>): void {
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const p = file(dir);
  writeFileSync(p, JSON.stringify(raw, null, 2) + '\n', { mode: 0o600 });
  chmodSync(p, 0o600);
}

export function writeSensors(dir: string, sensors: SensorConfig[]): void {
  writeRaw(dir, { ...readRaw(dir), sensors });
}

export const NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,39}$/;

export function addSensor(dir: string, s: SensorConfig): SensorConfig[] {
  if (!NAME_RE.test(s.name))
    throw new Error('sensor name: letters, digits, ".", "_" or "-", up to 40 characters');
  const u = new URL(s.url);
  if (u.protocol !== 'http:' && u.protocol !== 'https:')
    throw new Error('sensor url must be http(s)');
  const url = u.origin + u.pathname.replace(/\/+$/, '');
  let pub: string | undefined;
  if (s.public) {
    const p = new URL(/^[a-z]+:\/\//i.test(s.public) ? s.public : `https://${s.public}`);
    if (p.protocol !== 'http:' && p.protocol !== 'https:')
      throw new Error('sensor public url must be http(s)');
    pub = p.origin;
  }
  const list = readSensors(dir).filter((x) => x.name !== s.name);
  list.push({
    name: s.name,
    url,
    ...(s.token ? { token: s.token } : {}),
    ...(s.region ? { region: s.region } : {}),
    ...(pub ? { public: pub } : {}),
  });
  writeSensors(dir, list);
  return list;
}

export function removeSensor(dir: string, name: string): boolean {
  const list = readSensors(dir);
  const next = list.filter((x) => x.name !== name);
  if (next.length === list.length) return false;
  writeSensors(dir, next);
  return true;
}

// --- your own addresses ---------------------------------------------------------------------

/**
 * An address or network that is yours (a test box, your office): its sessions are marked
 * "yours", left out of alerts, and never looked up or reported to outside services.
 */
export interface IgnoreEntry {
  /** Normalised "address/prefix", e.g. "203.0.113.7/32" or "2001:db8::/48". */
  cidr: string;
  note?: string;
  added: number;
  /** Detected (not listed): yours only from `from` to `until`. */
  from?: number;
  until?: number;
}

/** "203.0.113.7" or "203.0.113.0/24" (IPv4 or IPv6) → "203.0.113.0/24"-style, or an error. */
export function parseCidr(input: string): { cidr: string; ip: string; prefix: number; v: 4 | 6 } {
  const [ipRaw = '', pre, extra] = input.trim().split('/');
  const ip = ipRaw.replace(/^\[|\]$/g, '');
  const v = isIP(ip);
  if ((v !== 4 && v !== 6) || extra !== undefined)
    throw new Error(`not an IP address or network: ${input}`);
  const max = v === 4 ? 32 : 128;
  const prefix = pre === undefined ? max : Number(pre);
  if (!/^\d{1,3}$/.test(pre ?? String(max)) || prefix < 0 || prefix > max)
    throw new Error(`prefix must be 0-${max}: ${input}`);
  if (prefix < (v === 4 ? 8 : 16))
    throw new Error(`refusing a network wider than /${v === 4 ? 8 : 16}: ${input}`);
  return { cidr: `${ip}/${prefix}`, ip, prefix, v };
}

export function readIgnore(dir: string): IgnoreEntry[] {
  const list = readRaw(dir).ignore;
  if (!Array.isArray(list)) return [];
  const out: IgnoreEntry[] = [];
  for (const x of list as Partial<IgnoreEntry>[]) {
    try {
      if (!x || typeof x.cidr !== 'string') continue;
      out.push({
        cidr: parseCidr(x.cidr).cidr,
        ...(typeof x.note === 'string' && x.note ? { note: x.note.slice(0, 80) } : {}),
        added: Number(x.added) || 0,
      });
    } catch {
      // A hand-edited bad entry is skipped, not fatal.
    }
  }
  return out;
}

export function addIgnore(
  dir: string,
  value: string,
  note?: string,
  now = Date.now(),
): IgnoreEntry {
  const { cidr } = parseCidr(value);
  const entry: IgnoreEntry = {
    cidr,
    ...(note?.trim() ? { note: note.trim().slice(0, 80) } : {}),
    added: now,
  };
  const list = readIgnore(dir).filter((x) => x.cidr !== cidr);
  writeRaw(dir, { ...readRaw(dir), ignore: [...list, entry] });
  return entry;
}

export function removeIgnore(dir: string, value: string): boolean {
  const { cidr } = parseCidr(value);
  const list = readIgnore(dir);
  const next = list.filter((x) => x.cidr !== cidr);
  if (next.length === list.length) return false;
  writeRaw(dir, { ...readRaw(dir), ignore: next });
  return true;
}

/**
 * Which entry, if any, covers an address. `when` is the session's [first, last] activity:
 * a detected address (one with `from`/`until`) only counts while it was yours, because
 * providers hand addresses on. Listed addresses always count.
 */
export type OwnMatcher = (
  ip: string | null | undefined,
  when?: [number, number],
) => IgnoreEntry | undefined;

/** Slack around a detected address's known period (detection runs every few minutes). */
export const OWN_MARGIN_MS = 30 * 60_000;

export function ownMatcher(list: IgnoreEntry[]): OwnMatcher {
  const blocks = list.map((e) => {
    const { ip, prefix, v } = parseCidr(e.cidr);
    const b = new BlockList();
    b.addSubnet(ip, prefix, v === 4 ? 'ipv4' : 'ipv6');
    return { e, b, v };
  });
  return (addr, when) => {
    if (!addr) return undefined;
    const ip = addr.replace(/^::ffff:(?=\d+\.)/i, '');
    const v = isIP(ip);
    if (!v) return undefined;
    return blocks.find((x) => {
      if (x.v !== v || !x.b.check(ip, v === 4 ? 'ipv4' : 'ipv6')) return false;
      if (x.e.from === undefined) return true;
      if (!when) return false;
      return (
        when[1] >= x.e.from - OWN_MARGIN_MS && when[0] <= (x.e.until ?? x.e.from) + OWN_MARGIN_MS
      );
    })?.e;
  };
}

/** Detected addresses as entries: yours only between first and last detection. */
export function detectedEntries(
  rows: { ip: string; firstSeen: number; lastSeen: number }[],
): IgnoreEntry[] {
  const out: IgnoreEntry[] = [];
  for (const r of rows)
    try {
      out.push({
        cidr: parseCidr(r.ip).cidr,
        note: 'this machine (detected)',
        added: r.firstSeen,
        from: r.firstSeen,
        until: r.lastSeen,
      });
    } catch {
      // not an address: skip
    }
  return out;
}
