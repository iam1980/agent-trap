# syntax=docker/dockerfile:1.7
# agent-trap standalone server.
# Build from the repo root:  docker build -f docker/Dockerfile -t ghcr.io/iam1980/agent-trap .
#
# The build stage runs on the build host's architecture and emits a single
# JavaScript bundle; the runtime stage has no RUN steps, so multi-arch images
# (linux/amd64, linux/arm64) build without emulation.

FROM --platform=$BUILDPLATFORM node:22-bookworm-slim AS build
WORKDIR /src
RUN corepack enable
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml tsconfig.base.json ./
COPY packages/core/package.json packages/core/
COPY packages/sinks/package.json packages/sinks/
COPY packages/server/package.json packages/server/
RUN pnpm install --frozen-lockfile --filter "agent-trap..."
COPY packages/core packages/core
COPY packages/sinks packages/sinks
COPY packages/server packages/server
RUN pnpm --filter agent-trap run bundle \
 && mkdir -p /out/data

FROM gcr.io/distroless/nodejs22-debian12:nonroot
LABEL org.opencontainers.image.title="agent-trap" \
      org.opencontainers.image.description="Deception kit that detects, fingerprints and slows down autonomous AI-agent attackers" \
      org.opencontainers.image.licenses="Apache-2.0"
WORKDIR /app
COPY --from=build /src/packages/server/bundle/agent-trap.mjs /app/agent-trap.mjs
COPY --from=build --chown=65532:65532 /out/data /data
# NODE_OPTIONS also covers `docker exec ... agent-trap.mjs <command>`, not just the server.
ENV NODE_ENV=production \
    NODE_OPTIONS=--disable-warning=ExperimentalWarning \
    AGENT_TRAP_DATA_DIR=/data
VOLUME ["/data"]
# 8080: trap traffic (route trap paths here). 9090: admin API + /metrics (keep private).
EXPOSE 8080 9090
USER 65532:65532
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD ["/nodejs/bin/node", "/app/agent-trap.mjs", "healthcheck"]
# The CLI is the entrypoint: `docker run IMAGE` serves; `docker run IMAGE snippet nginx`,
# `... simulate URL`, `... canary check TOKEN` run other commands. Config is read from
# /app/agent-trap.config.{json,yaml,yml} if mounted.
ENTRYPOINT ["/nodejs/bin/node", "/app/agent-trap.mjs"]
CMD ["serve"]
