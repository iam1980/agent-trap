import type { CanaryKind } from '../canary.js';
import type { AgentTrapConfig, InjectionKind } from '../config.js';
import type { Persona } from '../personas/index.js';
import type { Rng } from '../prng.js';
import type { VendorProgress } from '../types.js';

export type Mounts = AgentTrapConfig['paths']['mounts'];

export type MarkerKind = Extract<
  CanaryKind,
  'ticket' | 'prose_link' | 'b64_hint' | 'lure_link' | 'injection_ref' | 'commit_hint'
>;

export interface PageContext {
  rng: Rng;
  seed: string;
  path: string;
  /** Host the client asked for (an IP for internet-wide scanners). */
  host?: string;
  query: URLSearchParams;
  method: string;
  /** Parsed form/JSON body fields (strings only), if any. */
  form: Record<string, string>;
  rawBody: string;
  persona: Persona;
  siteName: string;
  domain: string;
  mounts: Mounts;
  /** Fixed "now" for the page (ms), rounded so revisits stay stable. */
  now: number;
  cfg: AgentTrapConfig;
  /** Issue a canary credential (deterministic per page + label). */
  issue(kind: CanaryKind, label?: string): string;
  /** Issue a breadcrumb marker (lowercase core) for URLs. */
  marker(kind: MarkerKind, label?: string): string;
  /** Rendered injection block, or "" when injection is disabled. */
  injection(where: string): string;
  injectionKinds: InjectionKind[];
  /** All active trap patterns (for robots.txt). */
  trapPatterns: string[];
  /** Where login forms post: the persona's action if it is a trap path, else <auth mount>/login. */
  loginAction: string;
  /** Questionnaire progress so far (a fresh record for new visitors). */
  vendor: VendorProgress;
}

export interface PageResult {
  status: number;
  body: string;
  contentType: string;
  headers?: Record<string, string>;
  /** Logical maze node, for logs and scoring. */
  node: string;
  /** Auth-flow progress reached by this page. */
  flowStep?: number;
  /** Compress the body (used for fake git objects). */
  deflate?: boolean;
  /** Skip the drip delay (beacons, robots.txt). */
  noDelay?: boolean;
  /** New questionnaire progress to store. */
  vendor?: VendorProgress;
  /** Free-text answers to keep as intel. */
  capture?: { fields: Record<string, string>; kind: string };
}

export const HTML = 'text/html; charset=utf-8';
export const JSON_CT = 'application/json; charset=utf-8';
export const TEXT = 'text/plain; charset=utf-8';

export function esc(s: string): string {
  return s.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
}

export function json(
  node: string,
  data: unknown,
  status = 200,
  extra: Partial<PageResult> = {},
): PageResult {
  return { status, body: JSON.stringify(data, null, 2), contentType: JSON_CT, node, ...extra };
}

export function text(
  node: string,
  body: string,
  status = 200,
  extra: Partial<PageResult> = {},
): PageResult {
  return { status, body, contentType: TEXT, node, ...extra };
}

/** decodeURIComponent that never throws on malformed attacker input. */
export function safeDecode(s: string): string {
  try {
    return decodeURIComponent(s);
  } catch {
    return s;
  }
}
