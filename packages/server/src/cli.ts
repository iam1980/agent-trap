#!/usr/bin/env node
import { readFileSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { MemoryStorage, createAgentTrap } from '@agent-trap/core';
import { loadConfig } from './config.js';
import { openStorage, resolveSecret, startServer } from './server.js';
import { resolvePaths } from './paths.js';
import { SHARED_NOTE, snippet, type SnippetKind } from './snippets.js';

const HELP = `agent-trap — deception kit for AI-agent attackers

Usage:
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

Options:
  -c, --config FILE   config file (default: ./agent-trap.config.{json,yaml,yml} or $AGENT_TRAP_CONFIG)
  -h, --help
`;

async function main(argv: string[]): Promise<number> {
  const { values, positionals } = parseArgs({
    args: argv,
    allowPositionals: true,
    options: {
      config: { type: 'string', short: 'c' },
      upstream: { type: 'string' },
      'app-url': { type: 'string' },
      'min-score': { type: 'string' },
      limit: { type: 'string' },
      help: { type: 'boolean', short: 'h' },
    },
  });
  if (values.help) {
    process.stdout.write(HELP);
    return 0;
  }
  const [cmd = 'serve', ...rest] = positionals;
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

main(process.argv.slice(2)).then(
  (code) => {
    if (code >= 0) process.exitCode = code;
  },
  (e: unknown) => {
    console.error((e as Error).message ?? e);
    process.exit(1);
  },
);
