/** Declarative sink configuration (config file / env) shared by all adapters. */
import type { AlertRule, EventSink, TrapEventType } from '@agent-trap/core';
import { z } from 'zod';
import { discordSink, otlpSink, slackSink, teamsSink, webhookSink } from './http-sinks.js';
import type { EventFormat } from './format.js';

/** raw (agent-trap JSON), ecs (Elastic Common Schema) or ocsf (OCSF 1.3). */
const format = z.enum(['raw', 'ecs', 'ocsf']).optional();

const filter = {
  types: z
    .array(z.enum(['session.new', 'request', 'canary.issued', 'canary.reuse', 'capture', 'alert']))
    .optional(),
  rules: z
    .array(z.enum(['first-touch', 'high-score', 'canary-reuse', 'injection-capture', 'classified']))
    .optional(),
  categories: z.array(z.enum(['ai-agent', 'scanner', 'human', 'crawler'])).optional(),
  minScore: z.number().min(0).max(100).optional(),
  maxPerMinute: z.number().int().positive().optional(),
};

export const sinkSpecSchema = z.discriminatedUnion('type', [
  z
    .object({
      type: z.literal('webhook'),
      url: z.string().url(),
      secret: z.string().optional(),
      headers: z.record(z.string()).optional(),
      format,
      ...filter,
    })
    .strict(),
  z.object({ type: z.literal('slack'), url: z.string().url(), ...filter }).strict(),
  z.object({ type: z.literal('teams'), url: z.string().url(), ...filter }).strict(),
  z.object({ type: z.literal('discord'), url: z.string().url(), ...filter }).strict(),
  z
    .object({
      type: z.literal('otlp'),
      endpoint: z.string().url(),
      headers: z.record(z.string()).optional(),
      serviceName: z.string().optional(),
      ...filter,
    })
    .strict(),
  z
    .object({
      type: z.literal('syslog'),
      url: z.string().regex(/^(udp|tcp):\/\/[^/]+:\d+$/),
      facility: z.number().int().min(0).max(23).optional(),
      format,
      ...filter,
    })
    .strict(),
  z
    .object({
      type: z.literal('file'),
      path: z.string().min(1),
      maxBytes: z.number().int().positive().optional(),
      format,
      ...filter,
    })
    .strict(),
]);
export type SinkSpec = z.infer<typeof sinkSpecSchema>;

export interface SpecContext {
  dashboardUrl?: string;
  /** This sensor's name in SIEM records (observer), e.g. "zrh-oci-1". */
  sensor?: string;
  /** Product version for SIEM records. */
  version?: string;
  fetch?: typeof fetch;
  onError?: (err: unknown) => void;
}

/** Build fetch-based sinks. Returns null for node-only types (syslog/file). */
export function sinkFromSpec(spec: SinkSpec, ctx: SpecContext = {}): EventSink | null {
  const common = {
    ...(spec.types ? { types: spec.types as TrapEventType[] } : {}),
    ...(spec.rules ? { rules: spec.rules as AlertRule[] } : {}),
    ...(spec.minScore !== undefined ? { minScore: spec.minScore } : {}),
    ...(spec.categories ? { categories: spec.categories } : {}),
    ...(spec.maxPerMinute ? { maxPerMinute: spec.maxPerMinute } : {}),
    ...(ctx.dashboardUrl ? { dashboardUrl: ctx.dashboardUrl } : {}),
    ...(ctx.fetch ? { fetch: ctx.fetch } : {}),
    ...(ctx.onError ? { onError: ctx.onError } : {}),
  };
  switch (spec.type) {
    case 'webhook':
      return webhookSink({
        ...common,
        url: spec.url,
        ...(spec.secret ? { secret: spec.secret } : {}),
        ...(spec.headers ? { headers: spec.headers } : {}),
        ...(spec.format ? { format: spec.format } : {}),
        ...(ctx.sensor ? { sensor: ctx.sensor } : {}),
        ...(ctx.version ? { version: ctx.version } : {}),
      });
    case 'slack':
      return slackSink({ ...common, url: spec.url });
    case 'teams':
      return teamsSink({ ...common, url: spec.url });
    case 'discord':
      return discordSink({ ...common, url: spec.url });
    case 'otlp':
      return otlpSink({
        ...common,
        endpoint: spec.endpoint,
        ...(spec.headers ? { headers: spec.headers } : {}),
        ...(spec.serviceName ? { serviceName: spec.serviceName } : {}),
      });
    default:
      return null;
  }
}

/** "k1=v1,k2=v2" (OTEL_EXPORTER_OTLP_HEADERS format) → record. */
export function parseHeaderList(s: string | undefined): Record<string, string> | undefined {
  if (!s) return undefined;
  const out: Record<string, string> = {};
  for (const part of s.split(',')) {
    const i = part.indexOf('=');
    if (i > 0)
      out[decodeURIComponent(part.slice(0, i).trim())] = decodeURIComponent(
        part.slice(i + 1).trim(),
      );
  }
  return out;
}

/**
 * Sink specs from environment variables:
 *   AGENT_TRAP_WEBHOOK_URL (+ AGENT_TRAP_WEBHOOK_SECRET), AGENT_TRAP_SLACK_WEBHOOK_URL,
 *   AGENT_TRAP_TEAMS_WEBHOOK_URL, AGENT_TRAP_DISCORD_WEBHOOK_URL,
 *   AGENT_TRAP_OTLP_ENDPOINT or OTEL_EXPORTER_OTLP_LOGS_ENDPOINT / OTEL_EXPORTER_OTLP_ENDPOINT
 *   (+ OTEL_EXPORTER_OTLP_HEADERS), AGENT_TRAP_SYSLOG_URL, AGENT_TRAP_EVENTS_FILE.
 *   AGENT_TRAP_ALERT_RULES (csv) overrides which alert rules chat sinks deliver;
 *   AGENT_TRAP_ALERT_CATEGORIES (csv) which categories get "classified" alerts (default ai-agent).
 */
export function specsFromEnv(env: Record<string, string | undefined>): SinkSpec[] {
  const specs: SinkSpec[] = [];
  // One format for the SIEM-facing sinks (webhook, syslog, file): raw, ecs or ocsf.
  const fmt = env.AGENT_TRAP_EVENTS_FORMAT?.trim().toLowerCase() as EventFormat | undefined;
  const format = fmt ? { format: fmt } : {};
  const rules = env.AGENT_TRAP_ALERT_RULES?.split(',')
    .map((r) => r.trim())
    .filter(Boolean) as SinkSpec['rules'];
  const categories = env.AGENT_TRAP_ALERT_CATEGORIES?.split(',')
    .map((c) => c.trim())
    .filter(Boolean) as SinkSpec['categories'];
  const chat = {
    ...(rules?.length ? { rules } : {}),
    ...(categories?.length ? { categories } : {}),
  };
  if (env.AGENT_TRAP_WEBHOOK_URL)
    specs.push({
      type: 'webhook',
      url: env.AGENT_TRAP_WEBHOOK_URL,
      ...(env.AGENT_TRAP_WEBHOOK_SECRET ? { secret: env.AGENT_TRAP_WEBHOOK_SECRET } : {}),
      ...format,
    });
  if (env.AGENT_TRAP_SLACK_WEBHOOK_URL)
    specs.push({ type: 'slack', url: env.AGENT_TRAP_SLACK_WEBHOOK_URL, ...chat });
  if (env.AGENT_TRAP_TEAMS_WEBHOOK_URL)
    specs.push({ type: 'teams', url: env.AGENT_TRAP_TEAMS_WEBHOOK_URL, ...chat });
  if (env.AGENT_TRAP_DISCORD_WEBHOOK_URL)
    specs.push({ type: 'discord', url: env.AGENT_TRAP_DISCORD_WEBHOOK_URL, ...chat });
  const otlp =
    env.AGENT_TRAP_OTLP_ENDPOINT ??
    env.OTEL_EXPORTER_OTLP_LOGS_ENDPOINT ??
    env.OTEL_EXPORTER_OTLP_ENDPOINT;
  if (otlp) {
    const headers = parseHeaderList(
      env.OTEL_EXPORTER_OTLP_LOGS_HEADERS ?? env.OTEL_EXPORTER_OTLP_HEADERS,
    );
    specs.push({ type: 'otlp', endpoint: otlp, ...(headers ? { headers } : {}) });
  }
  if (env.AGENT_TRAP_SYSLOG_URL)
    specs.push({ type: 'syslog', url: env.AGENT_TRAP_SYSLOG_URL, ...format });
  if (env.AGENT_TRAP_EVENTS_FILE)
    specs.push({ type: 'file', path: env.AGENT_TRAP_EVENTS_FILE, ...format });
  return specs.map((s) => sinkSpecSchema.parse(s));
}

/** Fetch-based sinks configured by env vars (what Workers / Next / Express use). */
export function sinksFromEnv(
  env: Record<string, string | undefined>,
  ctx: SpecContext = {},
): EventSink[] {
  const dashboardUrl = ctx.dashboardUrl ?? env.AGENT_TRAP_DASHBOARD_URL;
  const sensor = ctx.sensor ?? env.AGENT_TRAP_SENSOR_NAME;
  return specsFromEnv(env)
    .map((s) =>
      sinkFromSpec(s, {
        ...ctx,
        ...(dashboardUrl ? { dashboardUrl } : {}),
        ...(sensor ? { sensor } : {}),
      }),
    )
    .filter((s): s is EventSink => s !== null);
}
