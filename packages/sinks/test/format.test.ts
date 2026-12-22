import { mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import type { TrapEvent } from '@agent-trap/core';
import {
  ecsRecord,
  eventMeta,
  formatEvent,
  ocsfRecord,
  rawRecord,
  specsFromEnv,
} from '../src/index.js';
import { fileSink, nodeSinkFromSpec, syslogLine } from '../src/node.js';

const base: TrapEvent = {
  id: '0b8c6c1e-5b0e-4d8a-9f1e-0c7a2f6d1a11',
  ts: Date.UTC(2026, 11, 22, 9, 30),
  type: 'request',
  sessionId: 's1',
  tag: 'tag1',
  ip: '203.0.113.7',
  userAgent: 'python-httpx/0.27',
  path: '/.env',
  host: 'staging-api.example.com',
  method: 'GET',
  node: 'env',
  score: 72,
  category: 'scanner',
  data: { status: 200, delayMs: 0 },
};
const ev = (o: Partial<TrapEvent>): TrapEvent => ({ ...base, ...o });
const ctx = { sensor: 'zrh-1', version: '9.9.9' };

describe('SIEM formats', () => {
  it('rates events and tags only the techniques they show', () => {
    expect(eventMeta(base)).toMatchObject({ severity: 'informational', finding: false });
    expect(eventMeta(base).techniques.map((t) => t.id)).toEqual(['T1595.002']);
    expect(eventMeta(ev({ category: 'human' })).techniques).toEqual([]);
    const taken = eventMeta(ev({ type: 'canary.issued', data: { kind: 'aws', core: 'AKIA' } }));
    expect(taken).toMatchObject({
      severity: 'low',
      finding: true,
      title: 'Decoy credential taken (aws)',
    });
    expect(taken.techniques.map((t) => t.id)).toEqual(['T1595.002', 'T1552.001']);
    expect(eventMeta(ev({ type: 'canary.reuse' }))).toMatchObject({ severity: 'high' });
    expect(eventMeta(ev({ type: 'canary.reuse' })).techniques.map((t) => t.id)).toEqual(['T1078']);
    expect(eventMeta(ev({ type: 'capture', node: 'llm' })).techniques.map((t) => t.id)).toEqual([
      'T1496.004',
    ]);
    const alert = (rule: string, category = 'scanner') =>
      eventMeta(
        ev({
          type: 'alert',
          category: category as 'scanner',
          alert: { rule: rule as 'classified', message: 'm' },
        }),
      ).severity;
    expect(alert('first-touch')).toBe('low');
    expect(alert('classified')).toBe('low');
    expect(alert('classified', 'ai-agent')).toBe('medium');
    expect(alert('high-score')).toBe('medium');
    expect(alert('canary-reuse')).toBe('high');
  });

  it('raw keeps every existing field and adds schema, sensor, severity and techniques', () => {
    const r = rawRecord(base, ctx);
    expect(r).toMatchObject({
      ...base,
      source: 'agent-trap',
      schema: 'agent-trap/1',
      sensor: 'zrh-1',
    });
    expect(r).toMatchObject({ severity: 'informational', attack: ['T1595.002'] });
    expect(formatEvent(base)).toEqual(rawRecord(base));
  });

  it('ECS: standard fields a SIEM maps without a parser', () => {
    const r = ecsRecord(ev({ type: 'canary.reuse', data: { status: 401 } }), ctx);
    expect(r).toMatchObject({
      '@timestamp': '2026-12-22T09:30:00.000Z',
      ecs: { version: '8.11.0' },
      event: {
        id: base.id,
        kind: 'alert',
        action: 'canary.reuse',
        dataset: 'agent_trap.canary_reuse',
        severity: 4,
        risk_score: 72,
      },
      observer: { type: 'honeypot', name: 'zrh-1', product: 'agent-trap', version: '9.9.9' },
      source: { ip: '203.0.113.7' },
      user_agent: { original: 'python-httpx/0.27' },
      url: { path: '/.env', domain: 'staging-api.example.com' },
      http: { request: { method: 'GET' }, response: { status_code: 401 } },
      threat: {
        framework: 'MITRE ATT&CK',
        technique: { id: ['T1078'], name: ['Valid Accounts'] },
      },
      agent_trap: { session_id: 's1', category: 'scanner' },
    });
    const scan = ecsRecord(base, ctx) as { event: { kind: string }; threat: unknown };
    expect(scan.event.kind).toBe('event');
    expect(scan.threat).toMatchObject({
      technique: {
        id: ['T1595'],
        name: ['Active Scanning'],
        subtechnique: { id: ['T1595.002'] },
      },
    });
    // No empty objects or undefined values.
    expect(
      JSON.stringify(ecsRecord(ev({ host: undefined, userAgent: '', data: undefined }))),
    ).not.toMatch(/:\{\}|null|undefined/);
  });

  it('OCSF: HTTP Activity for traffic, Detection Finding for findings', () => {
    const http = ocsfRecord(ev({ method: 'POST' }), ctx);
    expect(http).toMatchObject({
      class_uid: 4002,
      category_uid: 4,
      activity_id: 6,
      type_uid: 400206,
      time: base.ts,
      severity_id: 1,
      metadata: { version: '1.3.0', uid: base.id, product: { name: 'agent-trap' } },
      src_endpoint: { ip: '203.0.113.7' },
      http_request: {
        http_method: 'POST',
        url: { path: '/.env', hostname: 'staging-api.example.com' },
      },
      http_response: { code: 200 },
    });
    expect(http.observables).toEqual([
      { name: 'src_endpoint.ip', type_id: 2, type: 'IP Address', value: '203.0.113.7' },
      {
        name: 'http_request.user_agent',
        type_id: 16,
        type: 'HTTP User-Agent',
        value: 'python-httpx/0.27',
      },
    ]);
    const f = ocsfRecord(
      ev({ type: 'alert', alert: { rule: 'canary-reuse', message: 'Canary reused' } }),
      ctx,
    );
    expect(f).toMatchObject({
      class_uid: 2004,
      type_uid: 200401,
      severity_id: 4,
      severity: 'High',
      message: 'Canary reused',
      finding_info: {
        uid: base.id,
        types: ['canary-reuse'],
        attacks: [
          {
            technique: { uid: 'T1078', name: 'Valid Accounts' },
            tactic: { name: 'Initial Access' },
          },
        ],
      },
      unmapped: { agent_trap: { sensor: 'zrh-1', session_id: 's1' } },
    });
    const sub = ocsfRecord(ev({ type: 'canary.issued', data: { kind: 'aws' } })) as {
      finding_info: { attacks: unknown[] };
    };
    expect(sub.finding_info.attacks[1]).toMatchObject({
      technique: { uid: 'T1552' },
      sub_technique: { uid: 'T1552.001' },
    });
  });

  it('file and syslog sinks write the chosen format; env picks it for all SIEM sinks', () => {
    const dir = mkdtempSync(join(tmpdir(), 'agent-trap-fmt-'));
    const path = join(dir, 'events.jsonl');
    void fileSink({ path, format: 'ecs', sensor: 'zrh-1' }).emit(base);
    const line = JSON.parse(readFileSync(path, 'utf8').trim()) as Record<string, unknown>;
    expect(line['@timestamp']).toBe('2026-12-22T09:30:00.000Z');
    expect((line.observer as { name: string }).name).toBe('zrh-1');

    const sys = syslogLine(ev({ type: 'canary.reuse' }), 16, 'agent-trap', 'zrh-1', 'ocsf');
    // local0 (16) * 8 + error (3): high severity.
    expect(
      sys.startsWith('<131>1 2026-12-22T09:30:00.000Z zrh-1 agent-trap - canary.reuse - {'),
    ).toBe(true);
    expect(JSON.parse(sys.slice(sys.indexOf('{'))).class_uid).toBe(2004);

    const specs = specsFromEnv({
      AGENT_TRAP_EVENTS_FORMAT: 'OCSF',
      AGENT_TRAP_EVENTS_FILE: path,
      AGENT_TRAP_SYSLOG_URL: 'udp://127.0.0.1:5514',
      AGENT_TRAP_WEBHOOK_URL: 'https://siem.example.com/in',
      AGENT_TRAP_SLACK_WEBHOOK_URL: 'https://hooks.slack.com/x',
    });
    expect(specs.map((s) => [s.type, 'format' in s ? s.format : undefined])).toEqual([
      ['webhook', 'ocsf'],
      ['slack', undefined],
      ['syslog', 'ocsf'],
      ['file', 'ocsf'],
    ]);
    expect(() =>
      specsFromEnv({ AGENT_TRAP_EVENTS_FORMAT: 'cef', AGENT_TRAP_EVENTS_FILE: path }),
    ).toThrow();
    const s = nodeSinkFromSpec({ type: 'file', path, format: 'ocsf' }, { sensor: 'n1' });
    expect(s?.name).toBe('file');
  });
});
