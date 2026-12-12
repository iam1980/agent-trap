# @agent-trap/server

Standalone agent-trap server and CLI: SQLite storage, alert sinks, a read-only dashboard and an
admin API with Prometheus metrics, plus generated nginx/Caddy/Traefik snippets. It is also
published as the Docker image `agenttrap/agent-trap`.

```bash
docker run -p 8080:8080 -v agent-trap-data:/data agenttrap/agent-trap
# or
npx @agent-trap/server serve --config agent-trap.config.yaml
npx @agent-trap/server snippet nginx > agent-trap.locations.conf
npx @agent-trap/server canary check 'AKIA...'
```

See [`deploy/README.md`](../../deploy/README.md) for wiring it into a reverse proxy.
Requires Node ≥ 22.13 (built-in `node:sqlite`).
