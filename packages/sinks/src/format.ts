/**
 * Event formats for SIEM / XDR ingestion.
 *
 * - raw: agent-trap's own JSON (the default; unchanged apart from added fields).
 * - ecs: Elastic Common Schema 8.x (Elastic, and most SIEMs map it out of the box).
 * - ocsf: Open Cybersecurity Schema Framework 1.3 (AWS Security Lake, Splunk, CrowdStrike,
 *   Sentinel via ASIM transforms): HTTP Activity for traffic, Detection Finding for findings.
 *
 * Every format carries the same event id, severity and ATT&CK techniques, so a rule written
 * against one is a field rename away from the others.
 */
import type { TrapEvent } from '@agent-trap/core';

export type EventFormat = 'raw' | 'ecs' | 'ocsf';
export const EVENT_FORMATS: EventFormat[] = ['raw', 'ecs', 'ocsf'];
export const RAW_SCHEMA = 'agent-trap/1';

export interface FormatContext {
  /** This sensor's name (observer), e.g. "zrh-oci-1". */
  sensor?: string;
  /** Product version, for the schema's product fields. */
  version?: string;
}

/** OCSF severity ids; ECS uses the same number in event.severity. */
export type Severity = 'informational' | 'low' | 'medium' | 'high' | 'critical';
const SEVERITY_ID: Record<Severity, number> = {
  informational: 1,
  low: 2,
  medium: 3,
  high: 4,
  critical: 5,
};

export interface Technique {
  /** e.g. "T1595.002" */
  id: string;
  name: string;
  tactic: string;
}

/** Only techniques the event is direct evidence of. */
const T = {
  activeScanning: { id: 'T1595', name: 'Active Scanning', tactic: 'Reconnaissance' },
  vulnScanning: {
    id: 'T1595.002',
    name: 'Active Scanning: Vulnerability Scanning',
    tactic: 'Reconnaissance',
  },
  credsInFiles: {
    id: 'T1552.001',
    name: 'Unsecured Credentials: Credentials In Files',
    tactic: 'Credential Access',
  },
  validAccounts: { id: 'T1078', name: 'Valid Accounts', tactic: 'Initial Access' },
  cloudHijack: {
    id: 'T1496.004',
    name: 'Resource Hijacking: Cloud Service Hijacking',
    tactic: 'Impact',
  },
} satisfies Record<string, Technique>;

export interface EventMeta {
  severity: Severity;
  severityId: number;
  techniques: Technique[];
  /** A finding (alert-like) rather than plain activity. */
  finding: boolean;
  /** Short human title. */
  title: string;
}

const categoryOf = (e: TrapEvent) =>
  ((e.data as { category?: string } | undefined)?.category ?? e.category) as string | undefined;

/** Severity, ATT&CK techniques and a title for an event. */
export function eventMeta(e: TrapEvent): EventMeta {
  const cat = categoryOf(e);
  const recon = cat === 'scanner' ? [T.vulnScanning] : cat === 'ai-agent' ? [T.activeScanning] : [];
  let severity: Severity = 'informational';
  let techniques: Technique[] = recon;
  let finding = false;
  let title: string;
  switch (e.type) {
    case 'request':
      title = `${e.method ?? 'GET'} ${e.path ?? '/'}`;
      break;
    case 'session.new':
      title = 'New visitor on the trap';
      break;
    case 'canary.issued': {
      // A decoy credential was handed out: it is in the attacker's hands now.
      severity = 'low';
      finding = true;
      techniques = [...recon, T.credsInFiles];
      const kind = (e.data as { kind?: string } | undefined)?.kind;
      title = `Decoy credential taken${kind ? ` (${kind})` : ''}`;
      break;
    }
    case 'canary.reuse':
      // Someone used a credential only the trap ever handed out.
      severity = 'high';
      finding = true;
      techniques = [T.validAccounts];
      title = 'Decoy credential used';
      break;
    case 'capture':
      severity = 'medium';
      finding = true;
      techniques = e.node === 'llm' ? [T.cloudHijack] : recon;
      title = 'Attacker input captured';
      break;
    case 'alert': {
      finding = true;
      const rule = e.alert?.rule;
      title = e.alert?.message ?? 'agent-trap alert';
      if (rule === 'canary-reuse') {
        severity = 'high';
        techniques = [T.validAccounts];
      } else if (rule === 'injection-capture') {
        severity = 'medium';
        techniques = e.node === 'llm' ? [T.cloudHijack] : recon;
      } else if (rule === 'high-score') severity = 'medium';
      else if (rule === 'classified') severity = cat === 'ai-agent' ? 'medium' : 'low';
      else severity = 'low'; // first-touch
      break;
    }
    default:
      title = String(e.type);
  }
  return { severity, severityId: SEVERITY_ID[severity], techniques, finding, title };
}

const status = (e: TrapEvent) => {
  const s = (e.data as { status?: unknown } | undefined)?.status;
  return typeof s === 'number' ? s : undefined;
};

/** Drops undefined values (and empty objects) so records stay clean. */
function clean<T>(v: T): T {
  if (Array.isArray(v)) return v.map(clean) as T;
  if (v && typeof v === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, x] of Object.entries(v)) {
      if (x === undefined) continue;
      const c = clean(x);
      if (c && typeof c === 'object' && !Array.isArray(c) && !Object.keys(c).length) continue;
      out[k] = c;
    }
    return out as T;
  }
  return v;
}

/** agent-trap's own JSON, plus schema, sensor, severity and techniques. */
export function rawRecord(e: TrapEvent, ctx: FormatContext = {}): Record<string, unknown> {
  const m = eventMeta(e);
  return clean({
    source: 'agent-trap',
    schema: RAW_SCHEMA,
    ...e,
    ...(ctx.sensor ? { sensor: ctx.sensor } : {}),
    severity: m.severity,
    attack: m.techniques.map((t) => t.id),
  });
}

/** Elastic Common Schema 8.x. */
export function ecsRecord(e: TrapEvent, ctx: FormatContext = {}): Record<string, unknown> {
  const m = eventMeta(e);
  const parents = [...new Set(m.techniques.map((t) => t.id.split('.')[0]!))];
  const subs = m.techniques.filter((t) => t.id.includes('.'));
  return clean({
    '@timestamp': new Date(e.ts).toISOString(),
    ecs: { version: '8.11.0' },
    message: m.title,
    event: {
      id: e.id,
      kind: m.finding ? 'alert' : 'event',
      category: m.finding ? ['intrusion_detection', 'web'] : ['web', 'network'],
      type: m.finding ? ['indicator'] : ['access'],
      action: e.type,
      dataset: `agent_trap.${e.type.replace(/[^a-z]/g, '_')}`,
      module: 'agent_trap',
      provider: 'agent-trap',
      severity: m.severityId,
      risk_score: e.score,
      reason: e.alert?.message,
    },
    log: { level: m.severity === 'informational' ? 'info' : 'warning' },
    observer: {
      type: 'honeypot',
      vendor: 'agent-trap',
      product: 'agent-trap',
      version: ctx.version,
      name: ctx.sensor,
    },
    source: { ip: e.ip, address: e.ip },
    destination: e.host ? { domain: e.host.replace(/:\d+$/, '') } : undefined,
    user_agent: { original: e.userAgent || undefined },
    url: { path: e.path, domain: e.host?.replace(/:\d+$/, '') },
    http: { request: { method: e.method }, response: { status_code: status(e) } },
    rule: e.alert ? { name: e.alert.rule, description: e.alert.message } : undefined,
    threat: m.techniques.length
      ? {
          framework: 'MITRE ATT&CK',
          tactic: { name: [...new Set(m.techniques.map((t) => t.tactic))] },
          technique: {
            id: parents,
            name: parents.map(
              (p) =>
                m.techniques.find((t) => t.id === p)?.name ??
                m.techniques.find((t) => t.id.startsWith(p))!.name.split(':')[0],
            ),
            ...(subs.length
              ? { subtechnique: { id: subs.map((t) => t.id), name: subs.map((t) => t.name) } }
              : {}),
          },
        }
      : undefined,
    agent_trap: {
      session_id: e.sessionId,
      tag: e.tag,
      node: e.node,
      category: categoryOf(e),
      score: e.score,
      data: e.data,
    },
  });
}

const OCSF_METHOD: Record<string, number> = {
  CONNECT: 1,
  DELETE: 2,
  GET: 3,
  HEAD: 4,
  OPTIONS: 5,
  POST: 6,
  PUT: 7,
  TRACE: 8,
};

/** OCSF 1.3: HTTP Activity (4002) for traffic, Detection Finding (2004) for findings. */
export function ocsfRecord(e: TrapEvent, ctx: FormatContext = {}): Record<string, unknown> {
  const m = eventMeta(e);
  const metadata = {
    version: '1.3.0',
    uid: e.id,
    log_name: e.type,
    product: { name: 'agent-trap', vendor_name: 'agent-trap', version: ctx.version },
    labels: ['honeypot', 'deception'],
  };
  const src_endpoint = { ip: e.ip };
  const observables = [
    { name: 'src_endpoint.ip', type_id: 2, type: 'IP Address', value: e.ip },
    ...(e.userAgent
      ? [
          {
            name: 'http_request.user_agent',
            type_id: 16,
            type: 'HTTP User-Agent',
            value: e.userAgent,
          },
        ]
      : []),
  ];
  const unmapped = {
    agent_trap: {
      sensor: ctx.sensor,
      session_id: e.sessionId,
      tag: e.tag,
      node: e.node,
      category: categoryOf(e),
      data: e.data,
    },
  };
  const http_request = {
    http_method: e.method,
    url: { path: e.path, hostname: e.host?.replace(/:\d+$/, '') },
    user_agent: e.userAgent || undefined,
  };
  if (!m.finding) {
    const activity = OCSF_METHOD[(e.method ?? '').toUpperCase()] ?? 99;
    return clean({
      class_uid: 4002,
      class_name: 'HTTP Activity',
      category_uid: 4,
      category_name: 'Network Activity',
      activity_id: activity,
      type_uid: 4002 * 100 + activity,
      time: e.ts,
      severity_id: m.severityId,
      severity: 'Informational',
      message: m.title,
      metadata,
      src_endpoint,
      dst_endpoint: ctx.sensor || e.host ? { name: ctx.sensor, hostname: e.host } : undefined,
      http_request,
      http_response: status(e) !== undefined ? { code: status(e) } : undefined,
      observables,
      unmapped,
    });
  }
  return clean({
    class_uid: 2004,
    class_name: 'Detection Finding',
    category_uid: 2,
    category_name: 'Findings',
    activity_id: 1,
    activity_name: 'Create',
    type_uid: 200401,
    time: e.ts,
    severity_id: m.severityId,
    severity: m.severity[0]!.toUpperCase() + m.severity.slice(1),
    status_id: 1,
    status: 'New',
    message: e.alert?.message ?? m.title,
    risk_score: e.score,
    metadata,
    finding_info: {
      uid: e.id,
      title: m.title,
      types: [e.alert?.rule ?? e.type],
      analytic: { name: e.alert?.rule ?? e.type, type_id: 1, type: 'Rule' },
      attacks: m.techniques.map((t) => ({
        version: '16',
        technique: { uid: t.id.split('.')[0], name: t.name.split(':')[0] },
        ...(t.id.includes('.') ? { sub_technique: { uid: t.id, name: t.name } } : {}),
        tactic: { name: t.tactic },
      })),
    },
    src_endpoint,
    evidences: [{ src_endpoint, http_request }],
    observables,
    unmapped,
  });
}

export function formatEvent(
  e: TrapEvent,
  format: EventFormat = 'raw',
  ctx: FormatContext = {},
): Record<string, unknown> {
  if (format === 'ecs') return ecsRecord(e, ctx);
  if (format === 'ocsf') return ocsfRecord(e, ctx);
  return rawRecord(e, ctx);
}
