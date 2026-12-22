export {
  webhookSink,
  slackSink,
  teamsSink,
  discordSink,
  otlpSink,
  verifyWebhookSignature,
  slackPayload,
  teamsPayload,
  discordPayload,
  otlpPayload,
  slackEscape,
  teamsEscape,
  discordEscape,
} from './http-sinks.js';
export type { WebhookSinkOptions, ChatSinkOptions, OtlpSinkOptions } from './http-sinks.js';
export { matches, summarize, RateLimiter, CHAT_DEFAULTS, RULE_TITLES } from './common.js';
export type { SinkFilter, BaseSinkOptions, Summary } from './common.js';
export {
  sinkSpecSchema,
  sinkFromSpec,
  specsFromEnv,
  sinksFromEnv,
  parseHeaderList,
} from './spec.js';
export type { SinkSpec, SpecContext } from './spec.js';
export {
  formatEvent,
  eventMeta,
  rawRecord,
  ecsRecord,
  ocsfRecord,
  EVENT_FORMATS,
  RAW_SCHEMA,
} from './format.js';
export type { EventFormat, FormatContext, EventMeta, Severity, Technique } from './format.js';
