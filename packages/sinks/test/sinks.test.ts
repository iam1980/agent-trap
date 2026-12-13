import { createSocket } from 'node:dgram';
import { mkdtempSync, readFileSync, existsSync } from 'node:fs';
import http from 'node:http';
import { createServer as createTcpServer, type Socket } from 'node:net';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import type { TrapEvent } from '@agent-trap/core';
import {
  RateLimiter,
  discordSink,
  otlpSink,
  sinksFromEnv,
  slackSink,
  specsFromEnv,
  teamsSink,
  verifyWebhookSignature,
  webhookSink,
} from '../src/index.js';
import { fileSink, nodeSinkFromSpec, syslogLine, syslogSink } from '../src/node.js';

type Hit = { path: string; headers: http.IncomingHttpHeaders; body: string };
const hits: Hit[] = [];
let failNext = 0;
const server = http.createServer((req, res) => {
  let body = '';
  req.on('data', (c) => (body += c));
  req.on('end', () => {
    if (failNext > 0) {
      failNext--;
      res.writeHead(503).end();
      return;
    }
    hits.push({ path: req.url ?? '', headers: req.headers, body });
    res.writeHead(200).end('ok');
  });
});
let base = '';
beforeAll(async () => {
  await new Promise<void>((ok) => server.listen(0, '127.0.0.1', ok));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});
afterAll(() => new Promise((ok) => server.close(ok)));
beforeEach(() => {
  hits.length = 0;
  failNext = 0;
});

const alert = (over: Partial<TrapEvent> = {}): TrapEvent => ({
  ts: Date.UTC(2026, 11, 1),
  type: 'alert',
  sessionId: 's123',
  tag: 'ABCDEFGH',
  ip: '198.51.100.7',
  userAgent: 'python-httpx/0.27',
  path: '/.env',
  method: 'GET',
  score: 85,
  alert: { rule: 'high-score', message: 'Session scored 85 (llm-agent)' },
  data: {
    classification: 'llm-agent',
    reasons: [{ code: 'prose-link', points: 25, detail: 'Followed a prose-only URL' }],
  },
  ...over,
});

describe('generic webhook', () => {
  it('posts the event with a verifiable HMAC signature', async () => {
    await webhookSink({ url: `${base}/hook`, secret: 'shh' }).emit(alert());
    const h = hits[0]!;
    expect(JSON.parse(h.body)).toMatchObject({
      source: 'agent-trap',
      type: 'alert',
      sessionId: 's123',
    });
    const ts = h.headers['x-agent-trap-timestamp'] as string;
    const sig = h.headers['x-agent-trap-signature'] as string;
    expect(await verifyWebhookSignature('shh', ts, h.body, sig)).toBe(true);
    expect(await verifyWebhookSignature('wrong', ts, h.body, sig)).toBe(false);
    expect(await verifyWebhookSignature('shh', ts, h.body + ' ', sig)).toBe(false);
  });

  it('retries 5xx and reports permanent failures without throwing', async () => {
    failNext = 1;
    await webhookSink({ url: `${base}/hook`, retries: 2 }).emit(alert());
    expect(hits).toHaveLength(1);
    const errors: unknown[] = [];
    failNext = 5;
    await webhookSink({ url: `${base}/hook`, retries: 1, onError: (e) => errors.push(e) }).emit(
      alert(),
    );
    expect(errors).toHaveLength(1);
  });

  it('delivers only alerts by default', async () => {
    const s = webhookSink({ url: `${base}/hook` });
    await s.emit(alert({ type: 'request', alert: undefined }));
    expect(hits).toHaveLength(0);
  });
});

describe('chat sinks', () => {
  const hostile = alert({
    userAgent: '<!channel> <https://evil.test|click> @everyone [x](https://evil.test)',
    path: '/a`b',
  });

  it('Slack: escapes control sequences so attacker text cannot ping or link', async () => {
    await slackSink({ url: `${base}/slack`, dashboardUrl: 'https://trap-admin.internal' }).emit(
      hostile,
    );
    const body = JSON.parse(hits[0]!.body) as { text: string };
    expect(body.text).toContain('Likely AI agent detected');
    expect(body.text).not.toContain('<!channel>');
    expect(body.text).toContain('&lt;!channel&gt;');
    expect(body.text).toContain('<https://trap-admin.internal/#/sessions/s123|Open in dashboard>');
    expect(body.text).toContain('+25 Followed a prose-only URL');
  });

  it('Teams: posts an Adaptive Card with escaped markdown', async () => {
    await teamsSink({ url: `${base}/teams` }).emit(hostile);
    const body = JSON.parse(hits[0]!.body) as {
      attachments: {
        contentType: string;
        content: {
          type: string;
          body: { type: string; facts?: { title: string; value: string }[] }[];
        };
      }[];
    };
    const card = body.attachments[0]!;
    expect(card.contentType).toBe('application/vnd.microsoft.card.adaptive');
    const facts = card.content.body.find((b) => b.type === 'FactSet')!.facts!;
    expect(facts.find((f) => f.title === 'User-Agent')!.value).toContain(
      '\\[x\\]\\(https://evil\\.test\\)',
    );
  });

  it('Discord: disables all mentions', async () => {
    await discordSink({ url: `${base}/discord` }).emit(hostile);
    const body = JSON.parse(hits[0]!.body) as {
      allowed_mentions: unknown;
      embeds: { fields: { name: string; value: string }[] }[];
    };
    expect(body.allowed_mentions).toEqual({ parse: [] });
    expect(body.embeds[0]!.fields.find((f) => f.name === 'User-Agent')!.value).not.toContain(
      '@everyone',
    );
  });

  it('skip first-touch by default (noise), but deliver it when asked', async () => {
    const ft = alert({ alert: { rule: 'first-touch', message: 'new' } });
    await slackSink({ url: `${base}/slack` }).emit(ft);
    expect(hits).toHaveLength(0);
    await slackSink({ url: `${base}/slack`, rules: ['first-touch'] }).emit(ft);
    expect(hits).toHaveLength(1);
  });

  it('rate-limits and reports how much was suppressed', async () => {
    const s = slackSink({ url: `${base}/slack`, maxPerMinute: 2 });
    for (let i = 0; i < 5; i++) await s.emit(alert());
    expect(hits).toHaveLength(2);
    const l = new RateLimiter(1);
    expect(l.take(0)).toBe(0);
    expect(l.take(1)).toBeNull();
    expect(l.take(2)).toBeNull();
    expect(l.take(60_001)).toBe(2);
  });
});

describe('OTLP', () => {
  it('posts OTLP/HTTP JSON log records with semantic attributes', async () => {
    await otlpSink({ endpoint: base, headers: { authorization: 'Bearer x' } }).emit(alert());
    const h = hits[0]!;
    expect(h.path).toBe('/v1/logs');
    expect(h.headers.authorization).toBe('Bearer x');
    const rec = (
      JSON.parse(h.body) as {
        resourceLogs: {
          scopeLogs: {
            logRecords: {
              severityText: string;
              timeUnixNano: string;
              attributes: { key: string; value: Record<string, unknown> }[];
            }[];
          }[];
        }[];
      }
    ).resourceLogs[0]!.scopeLogs[0]!.logRecords[0]!;
    expect(rec.severityText).toBe('WARN');
    expect(rec.timeUnixNano).toBe(`${Date.UTC(2026, 11, 1)}000000`);
    const attr = Object.fromEntries(rec.attributes.map((a) => [a.key, Object.values(a.value)[0]]));
    expect(attr).toMatchObject({
      'client.address': '198.51.100.7',
      'agent_trap.score': '85',
      'agent_trap.alert.rule': 'high-score',
    });
  });
});

describe('node sinks', () => {
  it('syslog over UDP (RFC 5424)', async () => {
    const sock = createSocket('udp4');
    await new Promise<void>((ok) => sock.bind(0, '127.0.0.1', ok));
    const got = new Promise<string>((ok) => sock.once('message', (m) => ok(m.toString())));
    const sink = syslogSink({ url: `udp://127.0.0.1:${sock.address().port}` });
    sink.emit(alert());
    const line = await got;
    expect(line).toMatch(/^<132>1 2026-12-01T00:00:00\.000Z \S+ agent-trap - alert - \{/);
    sink.close();
    sock.close();
  });

  it('syslog over TCP uses octet-counting framing', async () => {
    let data = '';
    const srv = createTcpServer((c) => c.on('data', (d) => (data += d)));
    await new Promise<void>((ok) => srv.listen(0, '127.0.0.1', ok));
    const sink = syslogSink({ url: `tcp://127.0.0.1:${(srv.address() as AddressInfo).port}` });
    sink.emit(alert());
    for (let i = 0; i < 50 && !data; i++) await new Promise((r) => setTimeout(r, 20));
    const [len, ...rest] = data.split(' ');
    expect(Number(len)).toBe(Buffer.byteLength(rest.join(' ')));
    sink.close();
    srv.close();
  });

  it('syslog severity follows the event type', () => {
    expect(syslogLine(alert({ type: 'request', alert: undefined }), 16, 'x', 'h')).toMatch(
      /^<135>/,
    );
  });

  it('file sink writes JSON lines and rotates', () => {
    const path = join(mkdtempSync(join(tmpdir(), 'at-file-')), 'events', 'events.jsonl');
    const s = fileSink({ path, maxBytes: 600 });
    s.emit(alert());
    s.emit(alert());
    s.emit(alert());
    expect(existsSync(`${path}.1`)).toBe(true);
    for (const line of readFileSync(path, 'utf8').trim().split('\n'))
      expect(JSON.parse(line).type).toBe('alert');
  });
});

describe('configuration from env', () => {
  it('builds specs from env vars, including standard OTEL variables', () => {
    const specs = specsFromEnv({
      AGENT_TRAP_SLACK_WEBHOOK_URL: 'https://hooks.slack.com/services/T/B/x',
      AGENT_TRAP_WEBHOOK_URL: 'https://siem.example.com/in',
      AGENT_TRAP_WEBHOOK_SECRET: 'k',
      OTEL_EXPORTER_OTLP_ENDPOINT: 'http://collector:4318',
      OTEL_EXPORTER_OTLP_HEADERS: 'api-key=abc,x-tenant=t1',
      AGENT_TRAP_SYSLOG_URL: 'udp://10.0.0.5:514',
      AGENT_TRAP_ALERT_RULES: 'high-score,first-touch',
    });
    expect(specs.map((s) => s.type)).toEqual(['webhook', 'slack', 'otlp', 'syslog']);
    expect(specs.find((s) => s.type === 'slack')!.rules).toEqual(['high-score', 'first-touch']);
    expect(specs.find((s) => s.type === 'otlp')).toMatchObject({
      headers: { 'api-key': 'abc', 'x-tenant': 't1' },
    });
  });

  it('sinksFromEnv builds only runtime-agnostic sinks; nodeSinkFromSpec builds the rest', () => {
    const env = {
      AGENT_TRAP_DISCORD_WEBHOOK_URL: 'https://discord.com/api/webhooks/1/x',
      AGENT_TRAP_EVENTS_FILE: join(tmpdir(), 'at-env.jsonl'),
    };
    expect(sinksFromEnv(env).map((s) => s.name)).toEqual(['discord']);
    expect(specsFromEnv(env).map((s) => nodeSinkFromSpec(s)?.name)).toEqual(['discord', 'file']);
  });

  it('rejects malformed specs', () => {
    expect(() => specsFromEnv({ AGENT_TRAP_SYSLOG_URL: 'http://nope' })).toThrow();
  });
});

describe('security review regressions (node sinks)', () => {
  it('syslog TCP never buffers without limit when the collector stops reading', async () => {
    const sockets: Socket[] = [];
    const srv = createTcpServer((c) => {
      c.pause(); // accepts, never reads: a hung collector
      sockets.push(c);
    });
    await new Promise<void>((ok) => srv.listen(0, '127.0.0.1', ok));
    const sink = syslogSink({
      url: `tcp://127.0.0.1:${(srv.address() as AddressInfo).port}`,
      maxQueuedBytes: 200_000,
    });
    const big = alert({ userAgent: 'x'.repeat(4000) });
    sink.emit(big);
    await new Promise((r) => setTimeout(r, 100)); // connected
    for (let i = 0; i < 15_000; i++) sink.emit(big); // ~60 MB offered, far more than OS buffers
    const { queuedBytes, dropped } = sink.stats();
    expect(queuedBytes).toBeLessThan(200_000 + 10_000);
    expect(dropped).toBeGreaterThan(0);
    sink.close();
    for (const s of sockets) s.destroy();
    srv.close();
  });

  it('honours maxPerMinute for file sinks, and creates files owner-only', async () => {
    const { statSync } = await import('node:fs');
    const path = join(mkdtempSync(join(tmpdir(), 'at-file-')), 'e.jsonl');
    const s = fileSink({ path, maxPerMinute: 3 });
    for (let i = 0; i < 10; i++) s.emit(alert());
    expect(readFileSync(path, 'utf8').trim().split('\n')).toHaveLength(3);
    expect(statSync(path).mode & 0o077).toBe(0);
  });

  it('syslog UDP truncates oversized events instead of failing', async () => {
    const sock = createSocket('udp4');
    await new Promise<void>((ok) => sock.bind(0, '127.0.0.1', ok));
    const got = new Promise<number>((ok) => sock.once('message', (m) => ok(m.length)));
    const errors: unknown[] = [];
    const sink = syslogSink({
      url: `udp://127.0.0.1:${sock.address().port}`,
      onError: (e) => errors.push(e),
    });
    sink.emit(alert({ userAgent: 'y'.repeat(100_000) }));
    expect(await got).toBeLessThanOrEqual(8000);
    expect(errors).toHaveLength(0);
    sink.close();
    sock.close();
  });
});

describe('classified alerts', () => {
  const classified = (category: string, tool?: string) =>
    alert({
      alert: { rule: 'classified', message: `Session classified as ${category}` },
      category: category as never,
      data: { category, confidence: 'high', ...(tool ? { tool } : {}) },
    });

  it('chat sinks deliver "classified" for AI agents only by default', async () => {
    const s = slackSink({ url: `${base}/slack` });
    await s.emit(classified('scanner', 'Nuclei'));
    await s.emit(classified('human'));
    expect(hits).toHaveLength(0);
    await s.emit(classified('ai-agent'));
    expect(hits).toHaveLength(1);
    expect(JSON.parse(hits[0]!.body).text).toContain('AI agent');
  });

  it('categories are configurable, e.g. scanners too, and the tool is shown', async () => {
    await slackSink({ url: `${base}/slack`, categories: ['ai-agent', 'scanner'] }).emit(
      classified('scanner', 'Nuclei'),
    );
    expect(JSON.parse(hits[0]!.body).text).toContain(
      'Vulnerability scanner — Nuclei (high confidence)',
    );
    expect(
      specsFromEnv({
        AGENT_TRAP_SLACK_WEBHOOK_URL: 'https://hooks.slack.com/x',
        AGENT_TRAP_ALERT_CATEGORIES: 'scanner,ai-agent',
      })[0],
    ).toMatchObject({ categories: ['scanner', 'ai-agent'] });
  });
});
