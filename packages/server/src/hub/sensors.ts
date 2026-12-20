/** The hub's list of sensors: `<hub dir>/sensors.json`, owner-only (it holds read tokens). */
import { chmodSync, existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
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
  return (raw.sensors ?? []).filter(
    (s) => s && typeof s.name === 'string' && typeof s.url === 'string',
  );
}

export function writeSensors(dir: string, sensors: SensorConfig[]): void {
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const p = file(dir);
  writeFileSync(p, JSON.stringify({ sensors }, null, 2) + '\n', { mode: 0o600 });
  chmodSync(p, 0o600);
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
