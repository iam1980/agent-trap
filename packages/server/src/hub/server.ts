/**
 * `agent-trap hub`: an optional console on your own machine that reads every
 * trap's read-only API and shows the fleet in one place. Traps never depend on it.
 */
import http, { type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { join } from 'node:path';
import { VERSION } from '@agent-trap/core';
import { createHubHandler } from './api.js';
import { AlertMonitor } from './alerts.js';
import { SensorPoller, type PollerOptions } from './poller.js';
import {
  hubDir,
  ownMatcher,
  readIgnore,
  readSensors,
  sensorsMtime,
  type IgnoreEntry,
  type SensorConfig,
} from './sensors.js';
import { HubStore } from './store.js';

export interface HubOptions {
  dir?: string;
  host?: string;
  port?: number;
  /** Required for any host other than loopback. */
  token?: string;
  poller?: PollerOptions;
  /** How often sensors.json is re-read for added/removed sensors. */
  reloadMs?: number;
  log?: (m: string) => void;
}

export interface RunningHub {
  port: number;
  url: string;
  store: HubStore;
  /** Re-read sensors.json now (otherwise every `reloadMs`). */
  reload(): Promise<void>;
  close(): Promise<void>;
}

export function isLoopback(host: string): boolean {
  return host === 'localhost' || host === '::1' || /^127\.\d+\.\d+\.\d+$/.test(host);
}

export async function startHub(opts: HubOptions = {}): Promise<RunningHub> {
  const log = opts.log ?? ((m: string) => console.error(m));
  const dir = hubDir(opts.dir);
  const host = opts.host ?? '127.0.0.1';
  if (!isLoopback(host) && !opts.token)
    throw new Error(
      `refusing to serve the hub on ${host} without --token: it shows every sensor's data. Use 127.0.0.1 (default) or set a token.`,
    );
  const store = new HubStore(join(dir, 'hub.db'));
  const pollers = new Map<string, { cfg: SensorConfig; poller: SensorPoller }>();
  let sensors: SensorConfig[] = [];
  let ignore: IgnoreEntry[] = [];
  let own = ownMatcher([]);
  let mtime = -1;
  // Conditions are evaluated on a timer too (below), so their history is kept with no console open.
  const alerts = new AlertMonitor(
    store,
    () => sensors,
    undefined,
    () => own,
  );

  const reload = async () => {
    const m = sensorsMtime(dir);
    if (m === mtime) return;
    mtime = m;
    try {
      sensors = readSensors(dir);
      ignore = readIgnore(dir);
      own = ownMatcher(ignore);
      alerts.invalidate();
    } catch (e) {
      log(`agent-trap hub: cannot read sensors.json: ${(e as Error).message}`);
      return;
    }
    const wanted = new Map(sensors.map((s) => [s.name, s]));
    for (const [name, p] of pollers) {
      const next = wanted.get(name);
      if (!next || JSON.stringify(next) !== JSON.stringify(p.cfg)) {
        await p.poller.stop();
        pollers.delete(name);
      }
    }
    for (const s of sensors)
      if (!pollers.has(s.name)) {
        const poller = new SensorPoller(s, store, opts.poller);
        pollers.set(s.name, { cfg: s, poller });
        poller.start();
      }
  };
  await reload();
  const timer = setInterval(() => void reload(), opts.reloadMs ?? 5000);
  timer.unref();

  const alertTimer = setInterval(() => {
    try {
      alerts.current();
    } catch (e) {
      log(`agent-trap hub: alert check failed: ${(e as Error).message}`);
    }
  }, 60_000);
  alertTimer.unref();

  let port = opts.port ?? 9000;
  const handler = createHubHandler({
    store,
    sensors: () => sensors,
    own: () => own,
    ignore: () => ignore,
    ...(opts.token ? { token: opts.token } : {}),
    alerts,
    info: {
      dir,
      host,
      get port() {
        return port;
      },
      version: VERSION,
    },
  });
  const server: Server = http.createServer((req, res) => {
    const ctl = new AbortController();
    res.on('close', () => ctl.abort());
    const headers = new Headers();
    for (const [k, v] of Object.entries(req.headers)) if (typeof v === 'string') headers.set(k, v);
    handler(
      new Request(new URL(req.url ?? '/', 'http://hub'), {
        method: req.method ?? 'GET',
        headers,
        signal: ctl.signal,
      }),
    )
      .then(async (out) => {
        if (res.destroyed) return;
        const h: Record<string, string> = {};
        out.headers.forEach((v, k) => (h[k] = v));
        res.writeHead(out.status, h);
        res.end(Buffer.from(await out.arrayBuffer()));
      })
      .catch((e: unknown) => {
        log(`agent-trap hub: request error: ${(e as Error).message}`);
        if (!res.headersSent) res.writeHead(500);
        res.end();
      });
  });
  await new Promise<void>((ok, fail) => {
    server.once('error', fail);
    server.listen(port, host, () => ok());
  });
  port = (server.address() as AddressInfo).port;
  const url = `http://${host.includes(':') ? `[${host}]` : host}:${port}/`;
  log(
    `agent-trap hub: ${url}  (${sensors.length} sensor${sensors.length === 1 ? '' : 's'}, data in ${dir})`,
  );

  return {
    port,
    url,
    store,
    reload: async () => {
      mtime = -1;
      await reload();
    },
    close: async () => {
      clearInterval(timer);
      clearInterval(alertTimer);
      await Promise.all([...pollers.values()].map((p) => p.poller.stop()));
      await new Promise<void>((ok) => {
        server.close(() => ok());
        server.closeAllConnections();
      });
      store.close();
    },
  };
}
