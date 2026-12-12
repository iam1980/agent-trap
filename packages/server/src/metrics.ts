/** Prometheus metrics fed by trap events. */
import type { EventSink, TrapEvent } from '@agent-trap/core';

const MAX_LABEL_VALUES = 200;

type Counter = { help: string; label?: string; values: Map<string, number> };

export class Metrics {
  private readonly counters: Record<string, Counter> = {
    agent_trap_requests_total: {
      help: 'Requests served by the trap, by maze node.',
      label: 'node',
      values: new Map(),
    },
    agent_trap_sessions_total: { help: 'New trap sessions.', values: new Map() },
    agent_trap_alerts_total: { help: 'Alerts raised, by rule.', label: 'rule', values: new Map() },
    agent_trap_canaries_issued_total: {
      help: 'Canary tokens issued, by kind.',
      label: 'kind',
      values: new Map(),
    },
    agent_trap_canary_reuse_total: {
      help: 'Canary tokens presented back to us.',
      values: new Map(),
    },
    agent_trap_captures_total: { help: 'Injection responses captured.', values: new Map() },
    agent_trap_proxied_total: {
      help: 'Non-trap requests proxied to the upstream app.',
      values: new Map(),
    },
  };
  private readonly started = Date.now();
  constructor(private readonly gauges: () => Record<string, number> = () => ({})) {}

  inc(name: string, label?: string, by = 1): void {
    const c = this.counters[name];
    if (!c) return;
    let key = label ?? '';
    if (c.label && !c.values.has(key) && c.values.size >= MAX_LABEL_VALUES) key = 'other';
    c.values.set(key, (c.values.get(key) ?? 0) + by);
  }

  /** Sum of a counter over all label values. */
  value(name: string): number {
    let total = 0;
    for (const v of this.counters[name]?.values.values() ?? []) total += v;
    return total;
  }

  sink(): EventSink {
    return {
      name: 'metrics',
      emit: (e: TrapEvent) => {
        switch (e.type) {
          case 'request':
            this.inc('agent_trap_requests_total', e.node ?? 'unknown');
            break;
          case 'session.new':
            this.inc('agent_trap_sessions_total');
            break;
          case 'alert':
            this.inc('agent_trap_alerts_total', e.alert?.rule ?? 'unknown');
            break;
          case 'canary.issued':
            this.inc('agent_trap_canaries_issued_total', String(e.data?.kind ?? 'unknown'));
            break;
          case 'canary.reuse':
            this.inc('agent_trap_canary_reuse_total');
            break;
          case 'capture':
            this.inc('agent_trap_captures_total');
            break;
        }
      },
    };
  }

  render(): string {
    const esc = (v: string) => v.replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/\n/g, '\\n');
    const lines: string[] = [];
    for (const [name, c] of Object.entries(this.counters)) {
      lines.push(`# HELP ${name} ${c.help}`, `# TYPE ${name} counter`);
      if (!c.label) lines.push(`${name} ${c.values.get('') ?? 0}`);
      else for (const [k, v] of c.values) lines.push(`${name}{${c.label}="${esc(k)}"} ${v}`);
    }
    const gauges = {
      agent_trap_uptime_seconds: Math.floor((Date.now() - this.started) / 1000),
      ...this.gauges(),
    };
    for (const [name, v] of Object.entries(gauges))
      lines.push(`# TYPE ${name} gauge`, `${name} ${v}`);
    return lines.join('\n') + '\n';
  }
}
