import { randomBytes } from 'node:crypto';
import dns from 'node:dns/promises';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import http, { type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { join, resolve } from 'node:path';
import { Readable } from 'node:stream';
import {
  MemoryStorage,
  consoleJsonSink,
  createAgentTrap,
  type AgentTrap,
  type DnsResolver,
  type EventSink,
  type TrapStorage,
} from '@agent-trap/core';
import { nodeSinkFromSpec } from '@agent-trap/sinks/node';
import { adminHandler } from './admin.js';
import type { LoadedConfig } from './config.js';
import { Metrics } from './metrics.js';
import { resolveClient, toFetchHeaders } from './net.js';
import { proxyRequest } from './proxy.js';
import { SqliteStorage } from './sqlite.js';

export interface RunningServer {
  trap: AgentTrap;
  storage: TrapStorage;
  metrics: Metrics;
  /** Bound trap-port address. */
  port: number;
  adminPort?: number;
  close(): Promise<void>;
}

export interface StartOptions {
  log?: (msg: string) => void;
  extraSinks?: EventSink[];
  dns?: DnsResolver;
  /** Override the clock/sleep (tests). */
  sleep?: (ms: number) => Promise<void>;
}

export const nodeDns: DnsResolver = {
  reverse: (ip) => dns.reverse(ip),
  resolve: async (host) => {
    const [v4, v6] = await Promise.allSettled([dns.resolve4(host), dns.resolve6(host)]);
    return [
      ...(v4.status === 'fulfilled' ? v4.value : []),
      ...(v6.status === 'fulfilled' ? v6.value : []),
    ];
  },
};

/** Use the configured secret, else persist a generated one in the data dir. */
export function resolveSecret(cfg: LoadedConfig, log: (m: string) => void): string | undefined {
  if (cfg.core.secret) return cfg.core.secret;
  const dir = resolve(cfg.server.dataDir);
  const file = join(dir, 'secret');
  try {
    if (existsSync(file)) {
      const s = readFileSync(file, 'utf8').trim();
      if (s.length >= 16) return s;
    }
    mkdirSync(dir, { recursive: true });
    const s = randomBytes(32).toString('hex');
    writeFileSync(file, s + '\n', { mode: 0o600 });
    log(
      `agent-trap: generated a secret and stored it in ${file} (set AGENT_TRAP_SECRET to manage it yourself)`,
    );
    return s;
  } catch {
    return undefined;
  }
}

export function openStorage(cfg: LoadedConfig, log: (m: string) => void): TrapStorage {
  if (cfg.server.storage.type === 'memory') return new MemoryStorage();
  const path = resolve(cfg.server.storage.path ?? join(cfg.server.dataDir, 'agent-trap.db'));
  try {
    return new SqliteStorage(path);
  } catch (e) {
    log(
      `agent-trap: cannot open SQLite at ${path} (${(e as Error).message}); falling back to in-memory storage`,
    );
    return new MemoryStorage();
  }
}

function listen(server: Server, port: number, host: string): Promise<number> {
  return new Promise((ok, fail) => {
    server.once('error', fail);
    server.listen(port, host, () => ok((server.address() as AddressInfo).port));
  });
}

async function writeResponse(res: ServerResponse, out: Response): Promise<void> {
  if (res.destroyed) return;
  const headers: Record<string, string | string[]> = {};
  out.headers.forEach((v, k) => {
    if (k !== 'set-cookie') headers[k] = v;
  });
  const cookies = out.headers.getSetCookie();
  if (cookies.length) headers['set-cookie'] = cookies;
  res.writeHead(out.status, headers);
  if (!out.body) return void res.end();
  res.end(Buffer.from(await out.arrayBuffer()));
}

export async function startServer(
  cfg: LoadedConfig,
  opts: StartOptions = {},
): Promise<RunningServer> {
  const log = opts.log ?? ((m: string) => console.error(m));
  const storage = openStorage(cfg, log);
  const secret = resolveSecret(cfg, log);
  const sqlite = storage instanceof SqliteStorage ? storage : undefined;
  const metrics = new Metrics((): Record<string, number> =>
    sqlite ? { agent_trap_sessions_stored: sqlite.sessionCount() } : {},
  );
  const dashboardUrl = cfg.server.dashboard.url;
  const configured = cfg.server.sinks
    .map((spec) =>
      nodeSinkFromSpec(spec, {
        ...(dashboardUrl ? { dashboardUrl } : {}),
        onError: (e) => log(`agent-trap sink error: ${(e as Error).message ?? e}`),
      }),
    )
    .filter((x): x is EventSink => x !== null);
  const sinks: EventSink[] = [
    metrics.sink(),
    ...(cfg.server.logEvents ? [consoleJsonSink()] : []),
    ...configured,
    ...(opts.extraSinks ?? []),
  ];

  const trap = createAgentTrap(
    { ...cfg.core, ...(secret ? { secret } : {}) },
    {
      storage,
      sinks,
      dns: opts.dns ?? nodeDns,
      warn: log,
      ...(opts.sleep ? { sleep: opts.sleep } : {}),
    },
  );
  const upstream = cfg.server.upstream ? new URL(cfg.server.upstream) : undefined;
  const trusted = cfg.server.trustProxy;

  const onRequest = async (req: IncomingMessage, res: ServerResponse) => {
    const meta = resolveClient(req.socket.remoteAddress, req.headers, trusted);
    let url: URL;
    try {
      url = new URL(req.url ?? '/', `http://${req.headers.host ?? 'localhost'}`);
    } catch {
      res.writeHead(400).end();
      return;
    }
    const isTrap = trap.isTrapPath(url.pathname);
    const method = req.method ?? 'GET';
    const hasBody = isTrap && method !== 'GET' && method !== 'HEAD';
    const request = new Request(url, {
      method,
      headers: toFetchHeaders(req.headers),
      ...(hasBody ? { body: Readable.toWeb(req) as ReadableStream, duplex: 'half' } : {}),
    } as RequestInit);

    const out = await trap.handle(request, meta);
    if (out) return writeResponse(res, out);
    if (upstream) {
      metrics.inc('agent_trap_proxied_total');
      return proxyRequest(upstream, req, res, meta.ip);
    }
    res.writeHead(404, { 'content-type': 'text/plain; charset=utf-8' }).end('Not Found\n');
  };

  const server = http.createServer((req, res) => {
    onRequest(req, res).catch((e: unknown) => {
      log(`agent-trap: request error: ${(e as Error).stack ?? String(e)}`);
      if (!res.headersSent) res.writeHead(500, { 'content-type': 'text/plain' });
      res.end();
    });
  });
  server.maxConnections = cfg.server.maxConnections;
  server.headersTimeout = 20_000;
  const port = await listen(server, cfg.server.port, cfg.server.host);

  let admin: Server | undefined;
  let adminPort: number | undefined;
  if (cfg.server.admin.enabled) {
    const handler = adminHandler(trap, metrics, cfg.server.admin.token, {
      dashboard: cfg.server.dashboard.enabled,
    });
    admin = http.createServer((req, res) => {
      handler(req, res).catch(() => {
        if (!res.headersSent) res.writeHead(500);
        res.end();
      });
    });
    adminPort = await listen(admin, cfg.server.admin.port, cfg.server.admin.host);
    if (!cfg.server.admin.token)
      log(
        `agent-trap: admin API on :${adminPort} has no token — do not publish this port (set AGENT_TRAP_ADMIN_TOKEN)`,
      );
  }

  const prune = sqlite
    ? setInterval(() => {
        try {
          sqlite.prune(Date.now(), cfg.server.storage.retentionDays * 86_400_000, 100_000);
        } catch (e) {
          log(`agent-trap: prune failed: ${(e as Error).message}`);
        }
      }, 10 * 60_000)
    : undefined;
  prune?.unref();

  log(
    `agent-trap: listening on :${port} (persona=${cfg.core.persona}, storage=${sqlite ? 'sqlite' : 'memory'}, ${
      upstream ? `upstream=${upstream.origin}` : 'no upstream'
    }, ${trap.trapPatterns.length} trap patterns, sinks=${configured.map((x) => x.name).join(',') || 'none'})${cfg.file ? ` config=${cfg.file}` : ''}`,
  );

  const close = async () => {
    if (prune) clearInterval(prune);
    const stop = (s?: Server) =>
      new Promise<void>((ok) => {
        if (!s) return ok();
        s.close(() => ok());
        s.closeAllConnections();
      });
    await Promise.all([stop(server), stop(admin)]);
    sqlite?.close();
  };
  return { trap, storage, metrics, port, ...(adminPort !== undefined ? { adminPort } : {}), close };
}
