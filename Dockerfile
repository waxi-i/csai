# syntax=docker/dockerfile:1.7
# CSAI server image.
#   build:  docker compose build        run:  docker compose up -d
# Stages: pi-runtime (Node worker) -> go-builder (server) -> runtime.
ARG GO_IMAGE=golang:1.26-bookworm
ARG NODE_IMAGE=node:22-bookworm-slim
ARG RUNTIME_IMAGE=debian:bookworm-slim

# ---- Pi agent worker: build once, ship dist + production node_modules ----
FROM ${NODE_IMAGE} AS pi-runtime
ARG NPM_REGISTRY=https://registry.npmjs.org
WORKDIR /src/runtime/pi
COPY runtime/pi/package.json runtime/pi/package-lock.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund --registry=${NPM_REGISTRY}
COPY runtime/pi/ ./
RUN npm run build && npm prune --omit=dev && npm cache clean --force

# ---- Go server ----
FROM ${GO_IMAGE} AS go-builder
ARG GOPROXY=https://proxy.golang.org,direct
WORKDIR /src
ENV CGO_ENABLED=1 GOPROXY=${GOPROXY}
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN go build -trimpath -ldflags="-s -w" -o /out/csai ./cmd/server

# ---- Runtime ----
FROM ${RUNTIME_IMAGE}
ARG PIP_INDEX_URL=https://pypi.org/simple
ENV DEBIAN_FRONTEND=noninteractive \
    TZ=Asia/Shanghai \
    GIN_MODE=release \
    CSAI_ROOT=/app \
    VIRTUAL_ENV=/opt/venv \
    PATH="/opt/venv/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
RUN apt-get update && apt-get install -y --no-install-recommends \
        bash ca-certificates curl dnsutils file git iputils-ping jq \
        libatomic1 libstdc++6 netcat-openbsd nmap openssh-client openssl \
        procps python3-pip python3-venv ripgrep sqlite3 tini tzdata unzip wget whois \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --create-home --shell /bin/bash csai
# Python helpers used by tools/*.yaml live in a venv that is first on PATH.
COPY requirements.txt /tmp/requirements.txt
RUN python3 -m venv /opt/venv \
    && /opt/venv/bin/pip install --no-cache-dir --index-url ${PIP_INDEX_URL} -r /tmp/requirements.txt \
    && chown -R csai:csai /opt/venv

COPY --from=go-builder /out/csai /usr/local/bin/csai
COPY --from=pi-runtime /usr/local/bin/node /usr/local/bin/node
WORKDIR /app
COPY --from=pi-runtime /src/runtime/pi/node_modules ./runtime/pi/node_modules
COPY --from=pi-runtime /src/runtime/pi/package.json ./runtime/pi/package.json
COPY --from=pi-runtime /src/runtime/pi/dist ./runtime/pi/dist
COPY web ./web
COPY --chown=csai:csai tools ./tools
COPY --chown=csai:csai agents ./agents
COPY --chown=csai:csai roles ./roles
COPY --chown=csai:csai skills ./skills
COPY --chown=csai:csai knowledge_base ./knowledge_base
COPY --chown=csai:csai mcp-servers ./mcp-servers
COPY config.example.yaml ./config.example.yaml
COPY docker/entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod 755 /usr/local/bin/entrypoint.sh \
    && mkdir -p config data chat_uploads log tmp \
    && chown -R csai:csai /app
USER csai
VOLUME ["/app/config", "/app/data", "/app/chat_uploads", "/app/log", "/app/tmp"]
EXPOSE 8080 8081
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
    CMD curl -ksfo /dev/null https://127.0.0.1:8080/ || curl -sfo /dev/null http://127.0.0.1:8080/
ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/entrypoint.sh"]
