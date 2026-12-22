import dns from 'node:dns/promises';
import http, { type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { hostname } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { Readable } from 'node:stream';
import {
  Metrics,
  diskUsage,
  loadPersistedState,
  MemoryStorage,
  type PersistedState,
  consoleJsonSink,
  createAgentTrap,
  type AgentTrap,
  type DnsResolver,
  type EventSink,
  type TrapStorage,
  VERSION,
} from '@agent-trap/core';
import { nodeSinkFromSpec } from '@agent-trap/sinks/node';
import { adminHandler } from './admin.js';
import type { LoadedConfig } from './config.js';
import { forwardingTrusted, resolveClient, toFetchHeaders } from './net.js';
import { resolvePaths } from './paths.js';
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
  /** fetch used to probe the real app (tests). */
  probeFetch?: typeof fetch;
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

/** Secret + admin token: configured values win, else generated once and kept in the data dir. */
export function resolveSecrets(
  cfg: LoadedConfig,
): PersistedState & { secret?: string; adminToken?: string; hubToken?: string } {
  const state = loadPersistedState(cfg.server.dataDir);
  const configured = {
    secret: cfg.core.secret,
    adminToken: cfg.server.admin.token,
    hubToken: cfg.server.admin.hubToken,
  };
  return {
    ...state,
    ...(configured.secret ? { secret: configured.secret } : {}),
    ...(configured.adminToken ? { adminToken: configured.adminToken } : {}),
    ...(configured.hubToken ? { hubToken: configured.hubToken } : {}),
    created: state.created.filter((c) => !configured[c]),
  };
}

/** Back-compat helper used by the CLI. */
export function resolveSecret(cfg: LoadedConfig): string | undefined {
  return resolveSecrets(cfg).secret;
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
  const secrets = resolveSecrets(cfg);
  const secret = secrets.secret;
  const adminToken = secrets.adminToken;
  if (secrets.created.includes('secret'))
    log(
      `agent-trap: generated a secret in ${secrets.dir}/secret (set AGENT_TRAP_SECRET to manage it yourself)`,
    );
  const sqlite = storage instanceof SqliteStorage ? storage : undefined;
  const metrics = new Metrics((): Record<string, number> =>
    sqlite ? { agent_trap_sessions_stored: sqlite.sessionCount() } : {},
  );
  const dashboardUrl = cfg.server.dashboard.url;
  const configured = cfg.server.sinks
    .map((spec) =>
      nodeSinkFromSpec(spec, {
        ...(dashboardUrl ? { dashboardUrl } : {}),
        sensor: cfg.server.sensorName ?? hostname(),
        version: VERSION,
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

  const coreForTrap = {
    ...cfg.core,
    allowlist: {
      ...cfg.core.allowlist,
      trustForwardedIp: cfg.core.allowlist.trustForwardedIp || cfg.trustProxyExplicit,
    },
  };
  const paths = await resolvePaths(
    coreForTrap,
    cfg.server.pathProfile,
    cfg.server.appUrl ?? cfg.server.upstream,
    {
      log,
      ...(opts.probeFetch ? { fetch: opts.probeFetch } : {}),
    },
  );
  log(`agent-trap: paths: ${paths.summary}`);
  // A decoy host has no app to collide with: also answer the site root, robots.txt, AI-tool
  // configs, the decoy LLM API, IIS cookieless-session exploit probes and the like.
  const standalone = !cfg.server.upstream && !cfg.server.appUrl;
  const trapConfig = standalone ? { ...paths.config, decoyHost: true } : paths.config;
  const trap = createAgentTrap(
    { ...trapConfig, ...(secret ? { secret } : {}) },
    {
      storage,
      sinks,
      dns: opts.dns ?? nodeDns,
      // Decoy host: there is no real site, so non-trap requests are not "visitors".
      countAppTraffic: !!(cfg.server.upstream || cfg.server.appUrl),
      warn: log,
      ...(opts.sleep ? { sleep: opts.sleep } : {}),
    },
  );
  const upstream = cfg.server.upstream ? new URL(cfg.server.upstream) : undefined;
  const trusted = cfg.server.trustProxy;
  const explicitProxy = cfg.trustProxyExplicit;
  const decoyHost = standalone;

  const onRequest = async (req: IncomingMessage, res: ServerResponse) => {
    const meta = resolveClient(req.socket.remoteAddress, req.headers, trusted, explicitProxy);
    let url: URL;
    try {
      url = new URL(req.url ?? '/', `http://${req.headers.host ?? 'localhost'}`);
      // Host-header injection probes ("Host: x@evil") would put credentials in the URL,
      // which a Fetch Request rejects.
      url.username = '';
      url.password = '';
      // Behind a trusted TLS terminator (the VPS Caddy), keep the scheme the client used so
      // the request is logged on 443, not on the proxy's plain-HTTP hop.
      const proto = String(req.headers['x-forwarded-proto'] ?? '')
        .split(',')[0]
        ?.trim()
        .toLowerCase();
      if (
        proto === 'https' &&
        forwardingTrusted(req.socket.remoteAddress, req.headers, trusted, explicitProxy)
      ) {
        url.protocol = 'https:';
      }
    } catch {
      res.writeHead(400).end();
      return;
    }
    const isTrap = trap.isTrapPath(url.pathname);
    const method = req.method ?? 'GET';
    // TRACE/TRACK cannot be represented as a Fetch Request: a classic scanner probe.
    if (/^(TRACE|TRACK)$/i.test(method) && (isTrap || !upstream)) {
      await trap.recordMiss(new Request(url, { headers: toFetchHeaders(req.headers) }), {
        ...meta,
        originalMethod: method.toUpperCase(),
      });
      res.writeHead(405, { allow: 'GET, HEAD, POST', 'content-type': 'text/plain' });
      res.end('Method Not Allowed\n');
      return;
    }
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
      return proxyRequest(
        upstream,
        req,
        res,
        meta.ip,
        forwardingTrusted(req.socket.remoteAddress, req.headers, trusted, explicitProxy),
      );
    }
    // Decoy host (no real app behind us): an unknown path is a wordlist miss worth recording.
    if (decoyHost) await trap.recordMiss(request, meta);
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
  // The DNS names the trap is served at (set by deploy/vps/setup-ubuntu.sh), so the hub can show them.
  const publicHosts = String(process.env.AGENT_TRAP_PUBLIC_HOSTS ?? '')
    .split(',')
    .map((h) => h.trim().toLowerCase())
    .filter((h) => /^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$/.test(h))
    .slice(0, 8);
  if (cfg.server.admin.enabled) {
    const handler = adminHandler(trap, metrics, adminToken, {
      dashboard: cfg.server.dashboard.enabled,
      ...(secrets.hubToken ? { readToken: secrets.hubToken } : {}),
      health: () => {
        const disk = diskUsage(
          sqlite
            ? dirname(resolve(cfg.server.storage.path ?? join(cfg.server.dataDir, 'agent-trap.db')))
            : cfg.server.dataDir,
        );
        return {
          ...(publicHosts.length ? { publicHosts } : {}),
          storage: sqlite ? 'sqlite' : 'memory',
          retentionDays: cfg.server.storage.retentionDays,
          ...(sqlite ? { sessionsStored: sqlite.sessionCount() } : {}),
          ...(disk ? { disk } : {}),
        };
      },
    });
    admin = http.createServer((req, res) => {
      handler(req, res).catch(() => {
        if (!res.headersSent) res.writeHead(500);
        res.end();
      });
    });
    adminPort = await listen(admin, cfg.server.admin.port, cfg.server.admin.host);
    if (!adminToken)
      log(
        `agent-trap: admin API on :${adminPort} has NO token (data dir not writable) — do not publish this port; set AGENT_TRAP_ADMIN_TOKEN`,
      );
    else if (secrets.created.includes('adminToken'))
      // Shown once, on the first start only; it stays in the data dir.
      log(
        `agent-trap: dashboard → http://localhost:${adminPort}/  (user: anything, password: ${adminToken})  saved in ${secrets.dir}/admin-token`,
      );
    else if (!cfg.server.admin.token)
      log(
        `agent-trap: dashboard → http://localhost:${adminPort}/  (password in ${secrets.dir}/admin-token)`,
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
