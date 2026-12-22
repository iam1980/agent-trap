/** Sinks built on fetch: they run in Node, Workers, Deno, Bun and Edge. */
import type { EventSink, TrapEvent } from '@agent-trap/core';
import { formatEvent, type EventFormat } from './format.js';
import {
  CHAT_DEFAULTS,
  RateLimiter,
  matches,
  postJson,
  summarize,
  type BaseSinkOptions,
  type Summary,
} from './common.js';

function httpSink(
  name: string,
  url: string,
  opts: BaseSinkOptions,
  defaults: { maxPerMinute: number; filter: BaseSinkOptions },
  build: (
    e: TrapEvent,
    suppressed: number,
  ) => Promise<{ body?: unknown; rawBody?: string; headers?: Record<string, string> }>,
): EventSink {
  const filter = { ...defaults.filter, ...pick(opts) };
  const limiter = new RateLimiter(opts.maxPerMinute ?? defaults.maxPerMinute);
  const onError =
    opts.onError ??
    ((e: unknown) => console.error(`agent-trap ${name} sink:`, e instanceof Error ? e.message : e));
  return {
    name,
    async emit(e) {
      if (!matches(e, filter)) return;
      const suppressed = limiter.take();
      if (suppressed === null) return;
      try {
        const req = await build(e, suppressed);
        await postJson(url, req.body, {
          ...req,
          timeoutMs: opts.timeoutMs,
          retries: opts.retries,
          fetch: opts.fetch,
        } as Parameters<typeof postJson>[2]);
      } catch (err) {
        onError(err);
      }
    },
  };
}

function pick(o: BaseSinkOptions): BaseSinkOptions {
  const out: BaseSinkOptions = {};
  if (o.types) out.types = o.types;
  if (o.rules) out.rules = o.rules;
  if (o.minScore !== undefined) out.minScore = o.minScore;
  if (o.categories) out.categories = o.categories;
  return out;
}

// --- generic webhook (signed) ------------------------------------------------------

const enc = new TextEncoder();

async function hmacHex(secret: string, msg: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    'raw',
    enc.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sig = new Uint8Array(await crypto.subtle.sign('HMAC', key, enc.encode(msg)));
  return [...sig].map((b) => b.toString(16).padStart(2, '0')).join('');
}

/**
 * Verify a webhook delivery on the receiving end. Signature header:
 * `X-Agent-Trap-Signature: v1=<hex HMAC-SHA256(secret, "<timestamp>.<body>")>`.
 */
export async function verifyWebhookSignature(
  secret: string,
  timestamp: string,
  rawBody: string,
  signatureHeader: string,
  toleranceSec = 300,
): Promise<boolean> {
  const ts = Number(timestamp);
  if (!Number.isFinite(ts) || Math.abs(Date.now() / 1000 - ts) > toleranceSec) return false;
  const expected = `v1=${await hmacHex(secret, `${timestamp}.${rawBody}`)}`;
  if (expected.length !== signatureHeader.length) return false;
  let diff = 0;
  for (let i = 0; i < expected.length; i++)
    diff |= expected.charCodeAt(i) ^ signatureHeader.charCodeAt(i);
  return diff === 0;
}

export interface WebhookSinkOptions extends BaseSinkOptions {
  url: string;
  /** Sign deliveries with HMAC-SHA256 (recommended). */
  secret?: string;
  headers?: Record<string, string>;
  /** raw (default), ecs or ocsf. */
  format?: EventFormat;
  /** This sensor's name in the record (observer). */
  sensor?: string;
  version?: string;
}

/** POSTs the event as JSON (raw, ECS or OCSF). Default: all alert events. */
export function webhookSink(opts: WebhookSinkOptions): EventSink {
  return httpSink(
    'webhook',
    opts.url,
    opts,
    { maxPerMinute: 600, filter: { types: ['alert'] } },
    async (e) => {
      const rawBody = JSON.stringify(
        formatEvent(e, opts.format, {
          ...(opts.sensor ? { sensor: opts.sensor } : {}),
          ...(opts.version ? { version: opts.version } : {}),
        }),
      );
      const headers: Record<string, string> = { ...(opts.headers ?? {}) };
      if (opts.secret) {
        const ts = String(Math.floor(Date.now() / 1000));
        headers['x-agent-trap-timestamp'] = ts;
        headers['x-agent-trap-signature'] = `v1=${await hmacHex(opts.secret, `${ts}.${rawBody}`)}`;
      }
      return { rawBody, headers };
    },
  );
}

// --- Slack ---------------------------------------------------------------------------

/** Slack mrkdwn: escape control characters so attacker text cannot ping or link. */
export function slackEscape(s: string): string {
  return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}
const code = (s: string) => `\`${slackEscape(s).replace(/`/g, "'")}\``;

export function slackPayload(s: Summary): unknown {
  const lines = [
    `*:rotating_light: ${slackEscape(s.title)}*`,
    s.message ? slackEscape(s.message) : '',
    ...s.fields.map(([k, v]) => `*${k}:* ${code(v)}`),
    ...(s.reasons.length ? ['*Why:*', ...s.reasons.map((r) => `• ${slackEscape(r)}`)] : []),
    s.link ? `<${s.link}|Open in dashboard>` : '',
  ].filter(Boolean);
  const text = lines.join('\n');
  return {
    text,
    blocks: [{ type: 'section', text: { type: 'mrkdwn', text: text.slice(0, 2900) } }],
    unfurl_links: false,
  };
}

export interface ChatSinkOptions extends BaseSinkOptions {
  url: string;
}

export function slackSink(opts: ChatSinkOptions): EventSink {
  return httpSink(
    'slack',
    opts.url,
    opts,
    { maxPerMinute: 20, filter: CHAT_DEFAULTS },
    async (e, sup) => ({
      body: slackPayload(summarize(e, opts.dashboardUrl, sup)),
    }),
  );
}

// --- Microsoft Teams (Workflows webhook, Adaptive Card) -----------------------------

/** Adaptive Card TextBlocks render markdown: escape it. */
export function teamsEscape(s: string): string {
  return s.replace(/([\\`*_{}[\]()#+\-.!|<>~])/g, '\\$1');
}

export function teamsPayload(s: Summary): unknown {
  const card = {
    $schema: 'http://adaptivecards.io/schemas/adaptive-card.json',
    type: 'AdaptiveCard',
    version: '1.4',
    body: [
      {
        type: 'TextBlock',
        size: 'Medium',
        weight: 'Bolder',
        text: teamsEscape(s.title),
        color: 'Attention',
        wrap: true,
      },
      ...(s.message ? [{ type: 'TextBlock', text: teamsEscape(s.message), wrap: true }] : []),
      {
        type: 'FactSet',
        facts: s.fields.map(([title, value]) => ({ title, value: teamsEscape(value) })),
      },
      ...(s.reasons.length
        ? [
            {
              type: 'TextBlock',
              text: s.reasons.map((r) => `- ${teamsEscape(r)}`).join('\n'),
              wrap: true,
              isSubtle: true,
            },
          ]
        : []),
    ],
    ...(s.link
      ? { actions: [{ type: 'Action.OpenUrl', title: 'Open in dashboard', url: s.link }] }
      : {}),
  };
  return {
    type: 'message',
    attachments: [
      { contentType: 'application/vnd.microsoft.card.adaptive', contentUrl: null, content: card },
    ],
  };
}

/** Teams "Workflows" incoming webhook (the successor of O365 connectors). */
export function teamsSink(opts: ChatSinkOptions): EventSink {
  return httpSink(
    'teams',
    opts.url,
    opts,
    { maxPerMinute: 20, filter: CHAT_DEFAULTS },
    async (e, sup) => ({
      body: teamsPayload(summarize(e, opts.dashboardUrl, sup)),
    }),
  );
}

// --- Discord ---------------------------------------------------------------------------

export function discordEscape(s: string): string {
  return s.replace(/([\\`*_~|>[\]()])/g, '\\$1').replace(/@/g, '@\u200b');
}

export function discordPayload(s: Summary): unknown {
  return {
    username: 'agent-trap',
    allowed_mentions: { parse: [] },
    embeds: [
      {
        title: s.title.slice(0, 256),
        description: [
          s.message ? discordEscape(s.message) : '',
          ...s.reasons.map((r) => `• ${discordEscape(r)}`),
        ]
          .filter(Boolean)
          .join('\n')
          .slice(0, 4000),
        color: 0xd9480f,
        fields: s.fields.map(([name, value]) => ({
          name,
          value: discordEscape(value).slice(0, 1024) || '-',
          inline: name !== 'User-Agent',
        })),
        ...(s.link ? { url: s.link } : {}),
      },
    ],
  };
}

export function discordSink(opts: ChatSinkOptions): EventSink {
  return httpSink(
    'discord',
    opts.url,
    opts,
    { maxPerMinute: 20, filter: CHAT_DEFAULTS },
    async (e, sup) => ({
      body: discordPayload(summarize(e, opts.dashboardUrl, sup)),
    }),
  );
}

// --- OpenTelemetry (OTLP/HTTP JSON logs) ------------------------------------------

export interface OtlpSinkOptions extends BaseSinkOptions {
  /** Collector base URL (e.g. http://otel-collector:4318) or full /v1/logs URL. */
  endpoint: string;
  headers?: Record<string, string>;
  serviceName?: string;
}

type AnyValue =
  { stringValue: string } | { intValue: string } | { boolValue: boolean } | { doubleValue: number };

function anyValue(v: unknown): AnyValue {
  if (typeof v === 'boolean') return { boolValue: v };
  if (typeof v === 'number')
    return Number.isInteger(v) ? { intValue: String(v) } : { doubleValue: v };
  return { stringValue: typeof v === 'string' ? v : JSON.stringify(v) };
}

export function otlpPayload(e: TrapEvent, serviceName = 'agent-trap'): unknown {
  const attrs: Record<string, unknown> = {
    'event.name': `agent_trap.${e.type}`,
    'session.id': e.sessionId,
    'session.tag': e.tag,
    'client.address': e.ip,
    'user_agent.original': e.userAgent,
    'url.path': e.path,
    'http.request.method': e.method,
    'agent_trap.node': e.node,
    'agent_trap.score': e.score,
    'agent_trap.alert.rule': e.alert?.rule,
  };
  if (e.data) attrs['agent_trap.data'] = e.data;
  const alert = e.type === 'alert' || e.type === 'canary.reuse';
  return {
    resourceLogs: [
      {
        resource: { attributes: [{ key: 'service.name', value: { stringValue: serviceName } }] },
        scopeLogs: [
          {
            scope: { name: 'agent-trap' },
            logRecords: [
              {
                timeUnixNano: `${e.ts}000000`,
                severityNumber: alert ? 13 : 9,
                severityText: alert ? 'WARN' : 'INFO',
                body: { stringValue: e.alert?.message ?? `${e.type} ${e.path ?? ''}`.trim() },
                attributes: Object.entries(attrs)
                  .filter(([, v]) => v !== undefined && v !== null)
                  .map(([key, v]) => ({ key, value: anyValue(v) })),
              },
            ],
          },
        ],
      },
    ],
  };
}

/** Sends every event (default) as an OTLP log record. */
export function otlpSink(opts: OtlpSinkOptions): EventSink {
  const url = /\/v1\/logs\/?$/.test(opts.endpoint)
    ? opts.endpoint
    : `${opts.endpoint.replace(/\/+$/, '')}/v1/logs`;
  return httpSink('otlp', url, opts, { maxPerMinute: 6000, filter: {} }, async (e) => ({
    body: otlpPayload(e, opts.serviceName),
    ...(opts.headers ? { headers: opts.headers } : {}),
  }));
}
