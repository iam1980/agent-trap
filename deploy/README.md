# Deploying agent-trap

The container (`docker/Dockerfile`) serves the whole trap. The only question is how requests
reach it. Pick one of three setups:

| Setup                                                                  | When to use it                                           | Extra software             |
| ---------------------------------------------------------------------- | -------------------------------------------------------- | -------------------------- |
| [1. Decoy host](#1-decoy-host)                                         | A separate domain/IP that exists only to catch agents    | None                       |
| [2. In front of your app](#2-in-front-of-your-app)                     | You want trap paths on your real site, with no proxy     | None                       |
| [3. Behind your existing proxy](#3-behind-your-existing-reverse-proxy) | You already run nginx, Caddy, Traefik or a load balancer | The proxy you already have |

The container speaks plain HTTP. For HTTPS, terminate TLS in front of it (CDN, cloud load
balancer, or your proxy), like any other container.

## 1. Decoy host

```bash
docker run -d --pull always -p 8080:8080 -v agent-trap-data:/data ghcr.io/iam1980/agent-trap
```

Point a DNS name at it, for example `admin-old.example.com` or `staging-api.example.com`. Every
trap path is live and everything else returns 404. No legitimate user has a reason to be there,
so every session is signal.

### On a VPS (internet-wide scanners)

To study what hits raw IP addresses, rent a small VPS (1 vCPU, 512 MB–1 GB RAM is enough), point
nothing at it, and run [`vps/setup-ubuntu.sh`](vps/setup-ubuntu.sh) as root on Ubuntu 24.04 or
later:

```bash
scp deploy/vps/setup-ubuntu.sh root@IP: && ssh root@IP 'bash setup-ubuntu.sh'
```

Or, on the VPS itself:

```bash
curl -fsSLO https://raw.githubusercontent.com/iam1980/agent-trap/main/deploy/vps/setup-ubuntu.sh && sudo bash setup-ubuntu.sh
```

It applies OS updates (and turns on unattended security upgrades), adds swap on small machines,
opens the trap ports in the host firewall where one blocks them (Oracle Cloud images do), installs
Docker and runs the trap on ports 80, 8080, 8000, 8888, 3000 and 5000, with the dashboard bound to
`127.0.0.1:9090` (use `ssh -L 9090:localhost:9090 root@IP`). Cloud firewalls (security lists,
security groups) must allow those ports too. Re-running it updates the trap.

Running several sensors? Give them the same secret, so a fake credential collected on one is
recognised on the others: `ssh root@IP 'AGENT_TRAP_SECRET=$(cat) bash setup-ubuntu.sh' < secret.txt`.

**HTTPS on a real-looking name (optional).** Point one or more DNS names at the VPS (free
subdomains from [FreeDNS](https://freedns.afraid.org/domain/registry/) work), then run
`AGENT_TRAP_DOMAIN=staging-api.example.com,portal.example.net bash setup-ubuntu.sh`. Caddy serves
them on 443 with a free Let's Encrypt certificate and forwards to the trap; port 80 and the other
ports stay as they are. The certificate challenge runs over 443 (TLS-ALPN), so open 443 in the
cloud firewall first. Every certificate is published in Certificate Transparency logs, which
scanners watch: a new name usually draws its first probes within minutes. Pick fictional company
names, not real brands. Popular shared domains can hit Let's Encrypt's limit of 50 certificates
per domain per week; Caddy keeps retrying, and the name still works over plain HTTP meanwhile.

## 2. In front of your app

```bash
docker run -d --pull always -p 80:8080 -v agent-trap-data:/data \
  -e AGENT_TRAP_UPSTREAM=http://your-app:3000 ghcr.io/iam1980/agent-trap
```

agent-trap answers trap paths and streams every other request to your app unchanged. It also
spots trap-issued credentials that get used against your real routes. Limitations: no WebSocket
upgrades and no HTTP/2 towards the app. If you need those, use setup 3.

## 3. Behind your existing reverse proxy

Your proxy sends only trap paths to agent-trap (port 8080) and everything else to your app as
before. Paste one generated snippet:

| File                              | Use it with                                                                    |
| --------------------------------- | ------------------------------------------------------------------------------ |
| `nginx/agent-trap.locations.conf` | `include` it in your `server {}` (complete example: `nginx/example-site.conf`) |
| `caddy/agent-trap.caddy`          | `import` it in your site block                                                 |
| `traefik/agent-trap.yml`          | Traefik v3 file provider                                                       |

The snippets are generated from the config, so the proxy and the engine always agree on what
counts as a trap path. **If you change `persona` or `paths`, regenerate them:**

```bash
docker run --rm -v "$PWD/agent-trap.config.yaml:/app/agent-trap.config.yaml:ro" \
  ghcr.io/iam1980/agent-trap snippet nginx > agent-trap.locations.conf
# or: snippet caddy | snippet traefik   (--upstream http://host:8080 to change the target)
```

**Traefik plugin (community):** [agent-trap-traefik](https://github.com/tilllt/agent-trap-traefik)
is a Traefik 3.8+ middleware that reads the trap paths from the running engine, so the list never
goes stale. It needs `AGENT_TRAP_PATHS_TOKEN` and an agent-trap release newer than 0.6.7. It's
maintained by its author, not by this project.

`compose/` is a runnable demo of this setup: a stand-in app behind Caddy (port 8080), plus nginx
on port 8081 with `--profile nginx`.

## Configuration

Mount `agent-trap.config.yaml` at `/app/agent-trap.config.yaml` (sample:
`compose/agent-trap.config.yaml`) or use environment variables such as `AGENT_TRAP_PERSONA`,
`AGENT_TRAP_UPSTREAM`, `AGENT_TRAP_SECRET` and `AGENT_TRAP_ADMIN_TOKEN`. Zero config works.

## Ports

- **8080**: trap traffic.
- **9090**: admin API (`/healthz`, `/metrics`, `/api/sessions`, `/canary/check`). Keep it private
  and set `AGENT_TRAP_ADMIN_TOKEN`.

### Fleet hub API (optional)

Each trap works on its own. For a central view of several traps, the admin port also serves a
read-only API:

- `GET /api/trap-paths`: the effective trap patterns (after `paths.exclude` and the app
  probe), a combined regular expression matching the same paths, and the active maze mounts.
  A reverse proxy can use this instead of keeping its own copy of the path list.
- `GET /api/health`: version, uptime, storage, retention, and disk (`totalBytes`, `freeBytes`,
  `freePct`) for the data volume.
- `GET /api/changes?after=<cursor>&limit=200&wait=25`: sessions written after `cursor`, oldest
  first, as `{epoch, cursor, changes, more}`. Keep the returned `cursor` and pass it back. With
  `wait`, the request is held for up to 25 s (30 s at most) until something changes. If `epoch`
  differs from the last one you saw, the store was reset: start again from `after=0`.
- `GET /api/sessions/<id>?requestsAfter=<n>`: the session with only its requests after number
  `n`. `requestsOffset` in the reply is the number of the first one returned.

These accept the admin token or the separate **hub token** (`/data/hub-token`, or set
`AGENT_TRAP_HUB_TOKEN`). The hub token can only `GET /api/*`: no dashboard, metrics or canary
lookups. The change feed needs SQLite storage, the default in the container.

`AGENT_TRAP_PATHS_TOKEN` adds a third token that works for `GET /api/trap-paths` only: no
sessions, stats, dashboard, metrics or canary lookups. Use it for a reverse proxy so that the
proxy credential cannot read captured traffic. `GET /api/trap-paths` also accepts the hub and
admin tokens.

### Fleet hub (optional)

`agent-trap hub` is a console for all your traps that runs on your own machine. It keeps its own
copy of what each trap reports (`~/.agent-trap-hub/hub.db`), so it keeps working when a trap is
offline or pruned. Traps don't know it exists: nothing is pushed, and a trap with no hub works
exactly the same.

1. Reach each trap's admin port (it listens on 127.0.0.1 only) through an SSH tunnel, one local
   port per trap:

   ```bash
   ssh -N -L 9091:127.0.0.1:9090 root@trap-1 &
   ssh -N -L 9092:127.0.0.1:9090 root@trap-2 &
   ```

2. Read each trap's hub token (read-only: it cannot open the dashboard or check canaries):

   ```bash
   ssh root@trap-1 "sudo docker exec agent-trap /nodejs/bin/node -e \"process.stdout.write(require('fs').readFileSync('/data/hub-token','utf8'))\""
   ```

3. Add the traps and start the hub:

   ```bash
   npx agent-trap hub add trap-1 http://localhost:9091 --token=<token> --region=zrh
   npx agent-trap hub add trap-2 http://localhost:9092 --token=<token> --region=nyc
   npx agent-trap hub list
   npx agent-trap hub             # http://127.0.0.1:9000
   ```

Write the token as `--token=<token>`: hub tokens can start with `-`, which a separate argument
would read as an option. Sensors added or removed while the hub runs are picked up within a few
seconds. The list, with its tokens, is in `~/.agent-trap-hub/sensors.json` (readable by you only). `--dir` or
`AGENT_TRAP_HUB_DIR` moves it.

The hub listens on 127.0.0.1 and needs no login there. To serve it on another address, set a
token: `agent-trap hub --host 0.0.0.0 --token <long random string>` (the browser asks for it as
the password). It refuses to start on a non-loopback address without one.

To link actors across traps, give every trap the same `AGENT_TRAP_SECRET`. A trap that sees a
credential issued by another one keeps it aside (it is not scored locally), and the hub joins the
two sessions when it has seen both sides. The secret is shared, the credentials are not: each trap
keeps a random install id with its data, so the same visitor gets different ones on each trap.
Traps without persistent storage have no such id: set a different `AGENT_TRAP_INSTALL_ID` on each.

## Client IPs

agent-trap only trusts `X-Forwarded-For` / `X-Real-IP` / `X-TLS-*` headers when the direct peer is
a trusted proxy. With no configuration, a peer on loopback or a private range is trusted only when
the request also carries `X-Forwarded-Proto` (or `Forwarded`). Real proxies add it: the nginx
snippet sets it, and Caddy, Traefik and Kubernetes ingress controllers add it on their own.
Scanners that forge `X-Forwarded-For` to hide their address usually don't, so their forged value is
ignored and counted as scanner evidence. Forwarding values that are not IP addresses are always
ignored.

To trust a proxy unconditionally, or one that reaches agent-trap over a public address, list it:
`AGENT_TRAP_TRUST_PROXY=10.0.0.5,192.168.1.0/24` (or `server.trustProxy` in the config file).

## robots.txt

In setups 2 and 3 your app still serves `/robots.txt`. Merge the trap's Disallow lines into it
(`agent-trap robots`, or `GET :9090/robots.txt-lines`). Well-behaved crawlers then stay out, and
anything that hits a trap path has ignored them. In setup 1, set `AGENT_TRAP_SERVE_ROBOTS=true`.

## Data

The SQLite database and the generated secret live in `/data` (mount a volume). Sessions and
canaries older than `server.storage.retentionDays` (default 30) are pruned. Look up a leaked
token:

```bash
docker exec <container> /nodejs/bin/node /app/agent-trap.mjs canary check 'AKIA...'
curl -H "Authorization: Bearer $TOKEN" "localhost:9090/canary/check?token=AKIA..."
```

## Alerts

Set any of these on the container (or in `server.sinks` in the config file):

```bash
AGENT_TRAP_SLACK_WEBHOOK_URL=https://hooks.slack.com/services/...
AGENT_TRAP_TEAMS_WEBHOOK_URL=https://...logic.azure.com/...      # Teams "Workflows" webhook
AGENT_TRAP_DISCORD_WEBHOOK_URL=https://discord.com/api/webhooks/...
AGENT_TRAP_WEBHOOK_URL=https://siem.example.com/in  AGENT_TRAP_WEBHOOK_SECRET=...
OTEL_EXPORTER_OTLP_ENDPOINT=http://otel-collector:4318
AGENT_TRAP_SYSLOG_URL=udp://syslog.internal:514
AGENT_TRAP_EVENTS_FILE=/data/events.jsonl
AGENT_TRAP_DASHBOARD_URL=https://agent-trap-admin.internal    # adds links to chat alerts
AGENT_TRAP_EVENTS_FORMAT=ecs        # webhook, syslog and file in ECS or OCSF (default raw)
AGENT_TRAP_SENSOR_NAME=zrh-1        # the sensor's name in SIEM records (default: hostname)
```

Alert rules are `first-touch`, `high-score`, `canary-reuse`, `injection-capture` and `classified` (AI agent, scanner, human or crawler, with the tool when known). Chat channels only get `classified` for AI agents unless you set `AGENT_TRAP_ALERT_CATEGORIES=ai-agent,scanner`. Chat channels
skip `first-touch` by default. Details: [`packages/sinks`](../packages/sinks/README.md).

## Dashboard

Open `http://<host>:9090/`. Log in with any user name and the admin token as the password. It is
read-only: sessions ranked by score, the reasons behind each score, the request timeline,
captured submissions, issued canaries, and a box to trace any pasted token.

## Kubernetes (Helm)

```bash
helm install agent-trap deploy/helm/agent-trap \
  --set-string secret.values.AGENT_TRAP_SLACK_WEBHOOK_URL=https://hooks.slack.com/services/...
```

The chart runs one replica (SQLite, `Recreate` strategy) as non-root with a read-only root
filesystem. It generates the secret and admin token once and keeps them across upgrades. It
exposes the trap and admin ports as separate Services. Options include an Ingress for decoy-host
mode (`ingress.enabled`) and a Prometheus `ServiceMonitor` (`serviceMonitor.enabled`).
`helm status` prints how to reach the dashboard.
