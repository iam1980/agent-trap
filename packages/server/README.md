# agent-trap

Standalone agent-trap server and CLI: SQLite storage, alert sinks, a read-only dashboard and an
admin API with Prometheus metrics, plus generated nginx/Caddy/Traefik snippets. It is also
published as the Docker image `ghcr.io/iam1980/agent-trap`.

```bash
docker run -p 8080:8080 -v agent-trap-data:/data ghcr.io/iam1980/agent-trap
# or
npx agent-trap init                       # set up Next.js / Express / Docker
npx agent-trap simulate http://localhost:3000   # fake AI agent → prints its score
npx agent-trap serve --config agent-trap.config.yaml
npx agent-trap snippet nginx --app-url http://localhost:3000 > agent-trap.locations.conf
npx agent-trap canary check 'AKIA...'
```

See [`deploy/README.md`](../../deploy/README.md) for wiring it into a reverse proxy.
Requires Node ≥ 22.13 (built-in `node:sqlite`).
