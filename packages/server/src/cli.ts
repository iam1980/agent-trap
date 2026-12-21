#!/usr/bin/env node
import { existsSync, readFileSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { MemoryStorage, createAgentTrap, hmacHex } from '@agent-trap/core';
import { init } from './init.js';
import { simulate } from './simulate.js';
import { loadConfig } from './config.js';
import { openStorage, resolveSecret, startServer } from './server.js';
import { resolvePaths } from './paths.js';
import { SHARED_NOTE, snippet, type SnippetKind } from './snippets.js';
import {
  addIgnore,
  addSensor,
  hubDir,
  readIgnore,
  readSensors,
  removeIgnore,
  removeSensor,
} from './hub/sensors.js';
import { startHub } from './hub/server.js';

const HELP = `agent-trap — deception kit for AI-agent attackers

Usage:
  agent-trap init                         set up agent-trap in this project (Next.js, Express or Docker)
  agent-trap simulate [url] [--as agent|scanner|human]
                                          send a scripted visitor (default: an AI agent) and show how it was classified
                                          (default url http://localhost:8080; --admin-url / --token to read the result)
  agent-trap [serve]                      start the trap server (default)
  agent-trap snippet <nginx|caddy|traefik> [--app-url URL] [--upstream URL]
                                          print a reverse-proxy snippet for the trap paths
                                          (--app-url: probe your app and keep every free path)
  agent-trap paths                        list active trap path patterns
  agent-trap robots                       print Disallow lines to merge into robots.txt
  agent-trap canary check <token|text|->  find which session a token was issued to ("-" reads stdin)
  agent-trap sessions [--min-score N] [--limit N]
  agent-trap session <id>                 print a full session record
  agent-trap healthcheck                  exit 0 if the local server answers (for Docker HEALTHCHECK)

Fleet hub (optional; runs on your own machine and reads your traps' read-only API):
  agent-trap hub [--port 9000] [--host 127.0.0.1] [--token T] [--no-detect-ip] [--no-intel] [--report]
                                          serve the fleet console (a non-loopback --host needs --token);
                                          this machine's public address is detected (Cloudflare,
                                          ipify) and its sessions count as yours while it is.
                                          Attacker addresses are looked up (Shodan InternetDB, SANS
                                          ISC/DShield, Spamhaus DROP; AbuseIPDB if ABUSEIPDB_API_KEY
                                          is set); --report also reports them to AbuseIPDB
  agent-trap hub add <name> <url> [--token T] [--region R] [--public URL]
                                          add or replace a sensor; url is its admin API (e.g. an SSH
                                          tunnel http://localhost:9091), token its /data/hub-token
  agent-trap hub list                     list sensors
  agent-trap hub remove <name>            remove a sensor (its stored data stays in hub.db)
  agent-trap hub ignore add <ip|cidr> [--note TEXT]
                                          mark an address of yours (a test box, your office): its
                                          sessions show as "yours" and are left out of alerts
  agent-trap hub ignore [list] | ignore remove <ip|cidr>
  (hub data lives in ~/.agent-trap-hub, or --dir / $AGENT_TRAP_HUB_DIR)

Options:
  -c, --config FILE   config file (default: ./agent-trap.config.{json,yaml,yml} or $AGENT_TRAP_CONFIG)
  -h, --help
`;

/**
 * Local convenience: find admin credentials for an install on this machine
 * (container data dir, or an Express/Next app's .agent-trap/).
 */
function findLocalAdmin(url: string): { adminUrl?: string; token?: string } {
  const read = (p: string) => (existsSync(p) ? readFileSync(p, 'utf8').trim() : undefined);
  const u = new URL(url);
  if (!/^(localhost|127\.0\.0\.1|\[::1\])$/.test(u.hostname)) return {};
  const appToken = read('.agent-trap/admin-token');
  const appSecret = read('.agent-trap/secret');
  if (appToken && appSecret)
    return {
      adminUrl: `${u.origin}/_agent-trap-${hmacHex(appSecret, 'derived|dashboard').slice(0, 12)}`,
      token: appToken,
    };
  const token =
    process.env.AGENT_TRAP_ADMIN_TOKEN ??
    read(`${process.env.AGENT_TRAP_DATA_DIR ?? 'data'}/admin-token`);
  return token ? { adminUrl: `${u.protocol}//${u.hostname}:9090`, token } : {};
}

/** Config validation errors as readable lines instead of raw JSON. */
export function formatError(e: unknown): string {
  const issues = (e as { issues?: { path: (string | number)[]; message: string }[] }).issues;
  if (Array.isArray(issues) && issues.length)
    return [
      'agent-trap: invalid configuration:',
      ...issues.map((i) => `  - ${i.path.join('.') || '(root)'}: ${i.message}`),
      'See deploy/compose/agent-trap.config.yaml for the options and their defaults.',
    ].join('\n');
  return `agent-trap: ${(e as Error).message ?? String(e)}`;
}

async function main(argv: string[]): Promise<number> {
  const { values, positionals } = parseArgs({
    args: argv,
    allowPositionals: true,
    options: {
      config: { type: 'string', short: 'c' },
      upstream: { type: 'string' },
      'app-url': { type: 'string' },
      'admin-url': { type: 'string' },
      token: { type: 'string' },
      yes: { type: 'boolean', short: 'y' },
      'no-install': { type: 'boolean' },
      as: { type: 'string' },
      'min-score': { type: 'string' },
      limit: { type: 'string' },
      dir: { type: 'string' },
      port: { type: 'string' },
      host: { type: 'string' },
      region: { type: 'string' },
      public: { type: 'string' },
      note: { type: 'string' },
      'no-detect-ip': { type: 'boolean' },
      'no-intel': { type: 'boolean' },
      report: { type: 'boolean' },
      help: { type: 'boolean', short: 'h' },
    },
  });
  if (values.help) {
    process.stdout.write(HELP);
    return 0;
  }
  const [cmd = 'serve', ...rest] = positionals;
  // These two do not need (or want) a trap config.
  if (cmd === 'init') {
    await init({ cwd: process.cwd(), yes: !!values.yes, install: !values['no-install'] });
    return 0;
  }
  if (cmd === 'simulate') {
    const url = rest[0] ?? 'http://localhost:8080';
    const admin =
      values['admin-url'] && values.token
        ? { adminUrl: values['admin-url'], token: values.token }
        : findLocalAdmin(url);
    const as = (values.as ?? 'agent') as 'agent' | 'scanner' | 'human';
    if (!['agent', 'scanner', 'human'].includes(as)) {
      console.error('usage: agent-trap simulate [url] [--as agent|scanner|human]');
      return 2;
    }
    const r = await simulate({ url, as, ...admin });
    return r.trapFound ? 0 : 1;
  }
  if (cmd === 'hub') return hub(rest, values);
  const cfg = loadConfig(values.config ? { file: values.config } : {});
  const quiet = () => undefined;

  // Offline commands build an engine without network listeners.
  const offline = (persistent: boolean) => {
    const storage = persistent ? openStorage(cfg, (m) => console.error(m)) : new MemoryStorage();
    const secret = resolveSecret(cfg);
    return createAgentTrap(
      { ...cfg.core, ...(secret ? { secret } : {}) },
      { storage, sinks: [], warn: quiet },
    );
  };

  switch (cmd) {
    case 'serve': {
      const running = await startServer(cfg);
      const stop = () => {
        running.close().finally(() => process.exit(0));
      };
      process.once('SIGTERM', stop);
      process.once('SIGINT', stop);
      return -1; // keep running
    }
    case 'snippet': {
      const kind = rest[0] as SnippetKind | undefined;
      if (!kind || !['nginx', 'caddy', 'traefik'].includes(kind)) {
        console.error(
          'usage: agent-trap snippet <nginx|caddy|traefik> [--app-url http://my-app:3000] [--upstream http://agent-trap:8080]',
        );
        return 2;
      }
      // Snippets serve a domain shared with a real app: probe it if we can, else be conservative.
      const appUrl = values['app-url'];
      const profile = appUrl ? 'auto' : cfg.server.pathProfile === 'full' ? 'full' : 'shared';
      const { config, summary } = await resolvePaths(cfg.core, profile, appUrl, {
        log: (m) => console.error(m),
      });
      console.error(`agent-trap: ${summary}`);
      const trap = createAgentTrap(
        { ...config, secret: 'snippet-only-secret-xxxxx' },
        { sinks: [], warn: quiet },
      );
      const note = appUrl
        ? `Paths: probed from ${new URL(appUrl).origin}. Run the container with AGENT_TRAP_APP_URL=${appUrl} so it makes the same choice.`
        : profile === 'shared'
          ? SHARED_NOTE
          : 'Paths: full set (pathProfile: full).';
      process.stdout.write(snippet(kind, trap, values.upstream, note));
      return 0;
    }
    case 'paths':
      process.stdout.write(offline(false).trapPatterns.join('\n') + '\n');
      return 0;
    case 'robots':
      process.stdout.write(
        ['User-agent: *', ...offline(false).robotsDisallowLines()].join('\n') + '\n',
      );
      return 0;
    case 'canary': {
      if (rest[0] !== 'check' || !rest[1]) {
        console.error('usage: agent-trap canary check <token|text|->');
        return 2;
      }
      const text = rest[1] === '-' ? readFileSync(0, 'utf8') : rest.slice(1).join(' ');
      const results = await offline(true).lookup(text);
      process.stdout.write(JSON.stringify({ found: results.length, results }, null, 2) + '\n');
      return results.length ? 0 : 1;
    }
    case 'sessions': {
      const list = await offline(true).storage.listSessions({
        minScore: Number(values['min-score'] ?? 0),
        limit: Number(values.limit ?? 50),
      });
      for (const s of list)
        console.log(
          `${new Date(s.lastSeenAt).toISOString()}  ${s.id}  score=${String(s.score).padStart(3)}  ${s.classification.padEnd(18)} ${s.ip.padEnd(15)} reqs=${s.requestCount}  ${s.userAgent.slice(0, 60)}`,
        );
      return 0;
    }
    case 'session': {
      const trap = offline(true);
      const s = rest[0] ? await trap.getSession(rest[0]) : undefined;
      if (!s) {
        console.error('session not found');
        return 1;
      }
      process.stdout.write(
        JSON.stringify({ session: s, canaries: await trap.storage.listCanaries(s.id) }, null, 2) +
          '\n',
      );
      return 0;
    }
    case 'healthcheck': {
      const port = cfg.server.admin.enabled ? cfg.server.admin.port : cfg.server.port;
      const path = cfg.server.admin.enabled ? '/healthz' : '/__agent-trap-healthcheck';
      try {
        const res = await fetch(`http://127.0.0.1:${port}${path}`, {
          signal: AbortSignal.timeout(3000),
        });
        return cfg.server.admin.enabled ? (res.ok ? 0 : 1) : 0;
      } catch {
        return 1;
      }
    }
    default:
      process.stderr.write(HELP);
      return 2;
  }
}

/** An AbuseIPDB key from the environment, under its usual names. */
function abuseKey(): string | undefined {
  const k = (
    process.env.ABUSEIPDB_API_KEY ??
    process.env.ABUSEIPDB_KEY ??
    process.env.ABUSE_IPDB ??
    ''
  ).trim();
  return /^[A-Za-z0-9]{40,128}$/.test(k) ? k : undefined;
}

async function hub(
  rest: string[],
  values: {
    dir?: string;
    port?: string;
    host?: string;
    token?: string;
    region?: string;
    public?: string;
    note?: string;
    'no-detect-ip'?: boolean;
    'no-intel'?: boolean;
    report?: boolean;
  },
): Promise<number> {
  const dir = hubDir(values.dir);
  const [sub, ...args] = rest;
  switch (sub) {
    case undefined:
    case 'serve': {
      const port = Number(values.port ?? process.env.AGENT_TRAP_HUB_PORT ?? 9000);
      if (!Number.isInteger(port) || port < 0 || port > 65535) {
        console.error('agent-trap hub: --port must be 0-65535');
        return 2;
      }
      const running = await startHub({
        dir,
        port,
        host: values.host ?? process.env.AGENT_TRAP_HUB_HOST ?? '127.0.0.1',
        // This machine's public address counts as yours (it is how you test your traps).
        detectIp: !values['no-detect-ip'] && process.env.AGENT_TRAP_HUB_DETECT_IP !== '0',
        // Lookups of attacker addresses need no key; AbuseIPDB joins when one is set.
        // Reporting to AbuseIPDB only with --report (it publishes what your traps saw).
        ...(values['no-intel'] || process.env.AGENT_TRAP_HUB_INTEL === '0'
          ? {}
          : {
              intel: {
                ...(abuseKey() ? { abuseipdbKey: abuseKey() } : {}),
                report: !!values.report || process.env.AGENT_TRAP_HUB_REPORT === '1',
              },
            }),
        ...((values.token ?? process.env.AGENT_TRAP_HUB_UI_TOKEN)
          ? { token: values.token ?? process.env.AGENT_TRAP_HUB_UI_TOKEN }
          : {}),
      });
      const stop = () => {
        running.close().finally(() => process.exit(0));
      };
      process.once('SIGTERM', stop);
      process.once('SIGINT', stop);
      return -1;
    }
    case 'add': {
      const [name, url] = args;
      if (!name || !url) {
        console.error(
          'usage: agent-trap hub add <name> <url> [--token T] [--region R] [--public URL]',
        );
        return 2;
      }
      const list = addSensor(dir, {
        name,
        url,
        ...(values.token ? { token: values.token } : {}),
        ...(values.region ? { region: values.region } : {}),
        ...(values.public ? { public: values.public } : {}),
      });
      console.log(`added ${name} (${list.length} sensor${list.length === 1 ? '' : 's'} in ${dir})`);
      if (!values.token)
        console.error(
          'note: no --token given; the trap will refuse unless its admin API needs no auth.',
        );
      return 0;
    }
    case 'list': {
      const list = readSensors(dir);
      if (!list.length) console.log(`no sensors (${dir}/sensors.json)`);
      for (const s of list)
        console.log(
          `${s.name.padEnd(16)} ${s.url.padEnd(32)} ${(s.region ?? '').padEnd(12)} ${s.token ? 'token set' : 'no token'}`,
        );
      return 0;
    }
    case 'remove': {
      if (!args[0]) {
        console.error('usage: agent-trap hub remove <name>');
        return 2;
      }
      if (!removeSensor(dir, args[0])) {
        console.error(`no sensor named ${args[0]}`);
        return 1;
      }
      console.log(`removed ${args[0]}`);
      return 0;
    }
    case 'ignore': {
      // Your own addresses: their sessions are marked "yours" and left out of alerts.
      const [op, value] = args;
      if (op === 'add' && value) {
        const e = addIgnore(dir, value, values.note);
        console.log(
          `ignoring ${e.cidr}${e.note ? ` (${e.note})` : ''}: its sessions are marked yours`,
        );
        return 0;
      }
      if (op === 'remove' && value) {
        if (!removeIgnore(dir, value)) {
          console.error(`${value} is not on the list`);
          return 1;
        }
        console.log(`removed ${value}`);
        return 0;
      }
      if (op === 'list' || op === undefined) {
        const list = readIgnore(dir);
        if (!list.length)
          console.log('no addresses of yours (agent-trap hub ignore add <ip|cidr>)');
        for (const e of list) console.log(`${e.cidr.padEnd(24)} ${e.note ?? ''}`);
        return 0;
      }
      console.error(
        'usage: agent-trap hub ignore [list | add <ip|cidr> [--note TEXT] | remove <ip|cidr>]',
      );
      return 2;
    }
    default:
      console.error('usage: agent-trap hub [serve|add|list|remove|ignore]');
      return 2;
  }
}

main(process.argv.slice(2)).then(
  (code) => {
    if (code >= 0) process.exitCode = code;
  },
  (e: unknown) => {
    console.error(formatError(e));
    process.exit(1);
  },
);
