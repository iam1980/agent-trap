/** Node-only sinks: syslog (RFC 5424 over UDP/TCP) and JSON-lines file. */
import { createSocket, type Socket as UdpSocket } from 'node:dgram';
import { appendFileSync, mkdirSync, renameSync, statSync } from 'node:fs';
import { hostname } from 'node:os';
import { dirname } from 'node:path';
import { connect, type Socket } from 'node:net';
import type { EventSink, TrapEvent } from '@agent-trap/core';
import { RateLimiter, matches, type SinkFilter } from './common.js';
import { sinkFromSpec, type SinkSpec, type SpecContext } from './spec.js';
import { eventMeta, formatEvent, type EventFormat, type FormatContext } from './format.js';

export interface SyslogSinkOptions extends SinkFilter {
  /** udp://host:514 or tcp://host:601 */
  url: string;
  /** Max events per minute (extra events are dropped). */
  maxPerMinute?: number;
  /** TCP: drop events while more than this many bytes are waiting (default 1 MB). */
  maxQueuedBytes?: number;
  /** Default 16 (local0). */
  facility?: number;
  appName?: string;
  /** raw (default), ecs or ocsf. */
  format?: EventFormat;
  /** This sensor's name in the record (observer); the syslog HOSTNAME too. */
  sensor?: string;
  version?: string;
  onError?: (err: unknown) => void;
}

/** Syslog severity from the event's: high 3 (error), medium 4, low 5, informational 6. */
function severity(e: TrapEvent): number {
  if (e.type === 'request') return 7; // debug: the bulk of the traffic
  return { critical: 2, high: 3, medium: 4, low: 5, informational: 6 }[eventMeta(e).severity];
}

/** RFC 5424 line: <PRI>1 TIMESTAMP HOST APP - MSGID - JSON */
export function syslogLine(
  e: TrapEvent,
  facility = 16,
  appName = 'agent-trap',
  host = hostname(),
  format: EventFormat = 'raw',
  ctx: FormatContext = {},
): string {
  const pri = facility * 8 + severity(e);
  const msgid = e.type.replace(/[^\w.-]/g, '').slice(0, 32) || '-';
  const msg = JSON.stringify(formatEvent(e, format, ctx));
  return `<${pri}>1 ${new Date(e.ts).toISOString()} ${host.replace(/\s/g, '') || '-'} ${appName} - ${msgid} - ${msg}`;
}

export function syslogSink(
  opts: SyslogSinkOptions,
): EventSink & { close(): void; stats(): { queuedBytes: number; dropped: number } } {
  const u = new URL(opts.url);
  const port = Number(u.port);
  const host = u.hostname.replace(/^\[|\]$/g, '');
  const onError =
    opts.onError ??
    ((e: unknown) => console.error('agent-trap syslog sink:', e instanceof Error ? e.message : e));
  const limiter = opts.maxPerMinute ? new RateLimiter(opts.maxPerMinute) : undefined;
  const maxQueued = opts.maxQueuedBytes ?? 1024 * 1024;
  const ctx: FormatContext = {
    ...(opts.sensor ? { sensor: opts.sensor } : {}),
    ...(opts.version ? { version: opts.version } : {}),
  };
  let udp: UdpSocket | undefined;
  let tcp: Socket | undefined;
  let nextConnectAt = 0;
  let backoff = 1000;
  let dropped = 0;
  const send = (line: string) => {
    if (u.protocol === 'udp:') {
      udp ??= createSocket(host.includes(':') ? 'udp6' : 'udp4').on('error', onError);
      udp.unref();
      // Large datagrams fail outright (macOS caps them at ~9 KB): send at most 8 KB.
      const bytes = Buffer.from(line);
      const msg =
        bytes.length > 8000
          ? Buffer.concat([bytes.subarray(0, 7990), Buffer.from('…[cut]')])
          : bytes;
      udp.send(msg, port, host, (err) => err && onError(err));
      return;
    }
    if (!tcp || tcp.destroyed) {
      // Collector down: retry with backoff instead of a new socket per event.
      if (Date.now() < nextConnectAt) return void dropped++;
      tcp = connect({ host, port })
        .on('connect', () => {
          backoff = 1000;
          if (dropped) onError(new Error(`syslog: dropped ${dropped} event(s) while disconnected`));
          dropped = 0;
        })
        .on('error', (err) => {
          onError(err);
          nextConnectAt = Date.now() + backoff;
          backoff = Math.min(backoff * 2, 60_000);
          tcp?.destroy();
        });
      tcp.unref();
    }
    // Slow or hung collector: never buffer without limit.
    if (tcp.writableLength > maxQueued) return void dropped++;
    // RFC 6587 octet-counting framing
    tcp.write(`${Buffer.byteLength(line)} ${line}`);
  };
  return {
    name: 'syslog',
    emit(e) {
      if (!matches(e, opts)) return;
      if (limiter && limiter.take() === null) return;
      try {
        send(
          syslogLine(e, opts.facility, opts.appName, opts.sensor ?? hostname(), opts.format, ctx),
        );
      } catch (err) {
        onError(err);
      }
    },
    close() {
      udp?.close();
      tcp?.end();
    },
    stats() {
      return { queuedBytes: tcp?.writableLength ?? 0, dropped };
    },
  };
}

export interface FileSinkOptions extends SinkFilter {
  path: string;
  /** Rotate to <path>.1 when the file exceeds this size (default 100 MB). */
  maxBytes?: number;
  maxPerMinute?: number;
  /** raw (default), ecs or ocsf. */
  format?: EventFormat;
  sensor?: string;
  version?: string;
  onError?: (err: unknown) => void;
}

/** Appends one JSON object per line (raw, ECS or OCSF). Default: every event. */
export function fileSink(opts: FileSinkOptions): EventSink {
  const max = opts.maxBytes ?? 100 * 1024 * 1024;
  const limiter = opts.maxPerMinute ? new RateLimiter(opts.maxPerMinute) : undefined;
  const onError =
    opts.onError ??
    ((e: unknown) => console.error('agent-trap file sink:', e instanceof Error ? e.message : e));
  mkdirSync(dirname(opts.path), { recursive: true });
  const ctx: FormatContext = {
    ...(opts.sensor ? { sensor: opts.sensor } : {}),
    ...(opts.version ? { version: opts.version } : {}),
  };
  let size = 0;
  try {
    size = statSync(opts.path).size;
  } catch {
    size = 0;
  }
  return {
    name: 'file',
    emit(e) {
      if (!matches(e, opts)) return;
      if (limiter && limiter.take() === null) return;
      try {
        const line = JSON.stringify(formatEvent(e, opts.format, ctx)) + '\n';
        if (size + line.length > max && size > 0) {
          renameSync(opts.path, `${opts.path}.1`);
          size = 0;
        }
        appendFileSync(opts.path, line, { mode: 0o600 }); // owner-only (mode applies on create)
        size += Buffer.byteLength(line);
      } catch (err) {
        onError(err);
      }
    },
  };
}

/** Like sinkFromSpec, but also builds the Node-only sink types. */
export function nodeSinkFromSpec(spec: SinkSpec, ctx: SpecContext = {}): EventSink | null {
  const filter: SinkFilter = {
    ...(spec.types ? { types: spec.types } : {}),
    ...(spec.rules ? { rules: spec.rules } : {}),
    ...(spec.minScore !== undefined ? { minScore: spec.minScore } : {}),
    ...(spec.categories ? { categories: spec.categories } : {}),
    ...(spec.maxPerMinute ? { maxPerMinute: spec.maxPerMinute } : {}),
  };
  const fmt = {
    ...(spec.type !== 'syslog' && spec.type !== 'file'
      ? {}
      : spec.format
        ? { format: spec.format }
        : {}),
    ...(ctx.sensor ? { sensor: ctx.sensor } : {}),
    ...(ctx.version ? { version: ctx.version } : {}),
  };
  if (spec.type === 'syslog')
    return syslogSink({
      ...filter,
      url: spec.url,
      ...(spec.facility !== undefined ? { facility: spec.facility } : {}),
      ...fmt,
    });
  if (spec.type === 'file')
    return fileSink({
      ...filter,
      path: spec.path,
      ...(spec.maxBytes ? { maxBytes: spec.maxBytes } : {}),
      ...fmt,
    });
  return sinkFromSpec(spec, ctx);
}
