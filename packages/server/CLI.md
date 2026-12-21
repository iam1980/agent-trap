# CLI reference

Standalone server and CLI. It provides SQLite storage, alert sinks, a read-only dashboard, and an
admin API with Prometheus metrics. It can also generate nginx/Caddy/Traefik snippets. The same
code runs the Docker image `ghcr.io/iam1980/agent-trap`. Requires Node ≥ 22.13 (built-in
`node:sqlite`).

```bash
npx agent-trap init                              # set up Next.js / Express / Docker in this project
npx agent-trap simulate http://localhost:3000    # fake AI agent → how it was classified
npx agent-trap simulate http://localhost:3000 --as scanner   # or --as human
npx agent-trap serve --config agent-trap.config.yaml
npx agent-trap snippet nginx --app-url http://localhost:3000 > agent-trap.locations.conf
npx agent-trap canary check 'AKIA...'            # which session was given this credential?
npx agent-trap sessions --min-score 70
npx agent-trap hub add zurich http://localhost:9091 --token=<hub token>   # optional fleet hub
npx agent-trap hub                               # serve it on http://127.0.0.1:9000
npx agent-trap hub ignore add 203.0.113.7 --note "test box"   # your own addresses: marked yours
ABUSEIPDB_API_KEY=... npx agent-trap hub --report  # optional: AbuseIPDB scores, and report attackers
```

See [deploy/README.md](../../deploy/README.md) for wiring it into a reverse proxy.
