<p align="center">
  <img src="assets/ferrum_edge.png" alt="Ferrum Edge" width="300">
</p>

<h1 align="center">Ferrum Edge</h1>

<p align="center">A high-performance edge proxy built in Rust</p>

<p align="center">
  <a href="https://github.com/ferrum-edge/ferrum-edge/actions/workflows/ci.yml"><img src="https://github.com/ferrum-edge/ferrum-edge/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
  <a href="https://github.com/ferrum-edge/ferrum-edge/actions/workflows/coverage.yml"><img src="https://github.com/ferrum-edge/ferrum-edge/actions/workflows/coverage.yml/badge.svg?branch=main" alt="Coverage"></a>
  <a href="https://github.com/ferrum-edge/ferrum-edge/releases"><img src="https://img.shields.io/github/v/release/ferrum-edge/ferrum-edge?include_prereleases" alt="Release"></a>
  <a href="https://github.com/ferrum-edge/ferrum-edge/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-PolyForm%20Noncommercial-blue" alt="License"></a>
  <a href="https://hub.docker.com/r/ferrumedge/ferrum-edge"><img src="https://img.shields.io/docker/pulls/ferrumedge/ferrum-edge" alt="Docker Pulls"></a>
</p>

> **Compatibility:** Releases before 1.0.0 are build-out releases: breaking
> changes are expected between them, and core database changes are folded into
> the initial schema (recreate development databases when it changes; see the
> [migrations guide](docs/migrations.md)). From 1.0.0 onward, the
> [support policy](docs/support_policy.md) applies: semantic versioning,
> deprecation periods, support for the newest release, and forward-only schema migrations.
> Current gaps are listed in [known limitations](docs/known_limitations.md).

## Overview

Ferrum Edge is a lightweight, extensible edge proxy designed for modern microservice architectures. It provides dynamic routing, multi-protocol support, a robust plugin system, and multiple deployment topologies — from single-node file-based setups to distributed Control Plane / Data Plane architectures.

**Key highlights:**

- **Multi-protocol**: HTTP/1.1, HTTP/2, HTTP/3 (QUIC), WebSocket, gRPC, raw TCP/UDP with TLS/DTLS
- **Built-in plugin system**: Authentication, authorization, OPA policy decisions, adaptive concurrency, WAF content threat detection, OpenAPI contract validation, rate limiting, fault injection, compression, response security headers, SSE stream handling, transformation, response mocking, spec exposure, serverless functions, AI/LLM-specific plugins (including AI federation for multi-provider routing), MCP / Agent Tool Gateway routing, A2A agent gateway observability/policy, load testing, API chargeback, and observability
- **Eight operating modes**: Database, File, Control Plane, Data Plane, Mesh, Injector, Node Agent, and Migrate
- **Lock-free cached reads**: Configuration snapshots and cached request-path lookups use `ArcSwap` or `DashMap` without a mutex; on a cache miss, request-driven connection creation may briefly coalesce on a creation lock so concurrent misses share one dial
- **Zero-downtime config reloads**: Atomic config swap via DB polling (database/cp), CP push (dp), or SIGHUP (file mode, and mesh with a local file/xDS config source — other modes log and ignore SIGHUP)
- **Service mesh**: Six topologies (sidecar, ambient, **Experimental** node waypoint, service waypoint, east-west gateway, egress), native MeshSubscribe, xDS ADS, or localized file config consumption, SPIFFE identity, HBONE, transparent DNS proxy (you provide the port 53 redirect), mesh authorization, REGISTRY_ONLY outbound policy, and Istio/GAMMA RED metrics. See [docs/mesh.md](docs/mesh.md)
- **Runtime observability**: JWT-gated `/metrics/runtime` JSON snapshot with system/process state, HTTP status windows, error classes, DNS outcomes, backend pool churn, TCP resets, log counters, and overload state
- **Operable alerts**: the `ferrum-gateway` chart ships Prometheus alerts and Grafana dashboards, and every alert links a first-response procedure in [docs/runbooks/gateway.md](docs/runbooks/gateway.md)
- **Kubernetes mesh translation**: Gateway API and Istio VirtualService route splits (on gateways and the Sidecar, NodeWaypoint and ServiceWaypoint data planes; Ambient data planes do not apply VirtualService `http[]` routes), Istio AuthorizationPolicy/RequestAuthentication/PeerAuthentication, and sidecar injection webhook

For the full feature list, see [FEATURES.md](FEATURES.md).

## Operating Modes

| Mode | Env Var | Description | Admin API | Proxy |
|------|---------|-------------|-----------|-------|
| **Database** | `FERRUM_MODE=database` | Single-instance, DB-backed (PostgreSQL/MySQL/SQLite/MongoDB) | Read/Write | Yes |
| **File** | `FERRUM_MODE=file` | Single-instance, YAML/JSON config, SIGHUP reload | Read-only | Yes |
| **Control Plane** | `FERRUM_MODE=cp` | Centralized config authority, gRPC distribution to DPs | Read/Write | No |
| **Data Plane** | `FERRUM_MODE=dp` | Horizontally scalable traffic processing nodes | Read-only | Yes |
| **Mesh** | `FERRUM_MODE=mesh` | Service-mesh data plane consuming native MeshSubscribe, xDS ADS, or a localized config file with six topologies | Read-only | Yes |
| **Injector** | `FERRUM_MODE=injector` | Kubernetes admission webhook that injects Ferrum mesh sidecars/init capture | No | No |
| **Node Agent** | `FERRUM_MODE=node_agent` | Per-node eBPF capture manager for ambient mesh; no proxy listeners. See [docs/node_agent.md](docs/node_agent.md) | Optional (read-only) | No |
| **Migrate** | `FERRUM_MODE=migrate` | Runs DB schema migrations then exits (explicit CLI / external K8s Job; not a Helm chart mode) | No | No |

See [docs/cp_dp_mode.md](docs/cp_dp_mode.md) for distributed deployment details.
On Kubernetes, map each mode to its chart or external contract in
[docs/kubernetes_deployment.md](docs/kubernetes_deployment.md#binary-operating-mode-kubernetes-contract).

## Prerequisites

- **Rust** toolchain — latest stable (the repo pins `channel = "stable"` via `rust-toolchain.toml`; rustup will auto-install on first `cargo` invocation). CI runs clippy with `-D warnings` against the current stable, so local toolchains MUST be at parity.
- **protoc** (Protocol Buffers compiler) for gRPC code generation — install `protobuf-compiler` or set `PROTOC` to the executable path
- **Platform linker tools** — required by `.cargo/config.toml`; complete the
  [one-time bootstrap](CONTRIBUTING.md#one-time-local-bootstrap) before building. The
  bootstrap also installs **sccache** and enables it as your user-level rustc wrapper
  (recommended, not required).
- **cmake** — required by `rdkafka-sys` to compile librdkafka from source
  (`kafka_logging` vendored TLS). The bootstrap script installs `cmake` on
  macOS and Debian/Ubuntu/Fedora/RHEL Linux.
- **Database** (optional): PostgreSQL, MySQL, SQLite, or MongoDB (for database and CP modes)

A full-debuginfo `dev` build can OOM rustc on a 15 GiB host with no swap
(`[profile.dev]` already sets `codegen-units = 256`). If rustc is killed for
memory, retry with `CARGO_PROFILE_DEV_DEBUG=0` and/or a lower
`CARGO_BUILD_JOBS` (for example `CARGO_BUILD_JOBS=2`). That is host sizing, not
a missing package; do not change `[profile.dev]` for it.

## Installation

### Install with Homebrew

The [Ferrum Edge Homebrew tap](https://github.com/ferrum-edge/homebrew-tap) installs the release binary on macOS
(Apple Silicon and Intel) and Linux (x86_64 and ARM64):

```bash
brew install ferrum-edge/tap/ferrum-edge
```

Use the fully qualified name the first time; it trusts just that formula. Nothing
starts automatically: the formula installs a loopback-only development configuration
in `$(brew --prefix)/etc/ferrum-edge/`, and `brew services start ferrum-edge` runs it
as a background service. The tap pins an exact release (`brew info
ferrum-edge/tap/ferrum-edge` shows it) and verifies it against a SHA-256 digest; that
is not Apple Developer ID signing or notarization. Linux-only capabilities (eBPF
capture, the CNI plugin, the node agent, kTLS) are not available on macOS. Installing through Homebrew does not change the
terms: PolyForm Noncommercial 1.0.0, with commercial use under a separate commercial
license (see [License](#license)).

### From Source

The bootstrap below requires Homebrew on macOS or apt- or dnf-based Linux. The
fast-linker configuration covers x86_64 and ARM64 GNU/Linux and macOS. For other
platforms, manual installation, or building without sccache and fast linkers,
follow the [platform limits and fallback instructions](CONTRIBUTING.md#one-time-local-bootstrap).

```bash
git clone https://github.com/ferrum-edge/ferrum-edge.git
cd ferrum-edge
./scripts/install-build-deps.sh
cargo build --release

# Install to PATH
sudo cp target/release/ferrum-edge /usr/local/bin/
ferrum-edge version
```

### Pre-built Binaries

Download from [GitHub Releases](https://github.com/ferrum-edge/ferrum-edge/releases) for Linux x86_64/ARM64, macOS x86_64/ARM64, and Windows x86_64. Releases ship raw platform binaries plus adjacent `.sha256` checksum files (for example `ferrum-edge-linux-x86_64` and `ferrum-edge-linux-x86_64.sha256`).

Pin an explicit release tag in download URLs. Binaries are published only for version tags; main does not publish a moving `latest` binary release. GitHub's `/releases/latest` endpoint skips prereleases. Use `/releases/download/<tag>/…` or `gh release download <tag>` instead. Pick the current immutable `vX.Y.Z` semver tag from the [Releases](https://github.com/ferrum-edge/ferrum-edge/releases) page, and pin deployments to that version.

```bash
# Example: Linux x86_64
set -euo pipefail
TAG='<published-tag>'  # from GitHub Releases / container registry (not a chart default)
BASE="https://github.com/ferrum-edge/ferrum-edge/releases/download/${TAG}"
curl -fsSLO "${BASE}/ferrum-edge-linux-x86_64"
curl -fsSLO "${BASE}/ferrum-edge-linux-x86_64.sha256"
sha256sum -c ferrum-edge-linux-x86_64.sha256
chmod +x ferrum-edge-linux-x86_64
sudo install -m 0755 ferrum-edge-linux-x86_64 /usr/local/bin/ferrum-edge
ferrum-edge version
```

Published Linux GNU artifacts (`ferrum-edge-linux-x86_64`, `ferrum-cni-linux-x86_64`, and the ARM64 pair) are dynamically linked against glibc. The declared runtime floor is **GLIBC_2.34** (RHEL 9 / Rocky Linux 9 / AlmaLinux 9, which also covers Ubuntu 22.04 and Debian 12). Beyond glibc, the remaining dynamic libraries are `libgcc_s.so.1` and, when the Kafka stack does not static-link zlib, `libz.so.1`. The x86_64 GNU binaries are built in an **AlmaLinux 8.10** sysroot; see [docs/ci_cd.md](docs/ci_cd.md) for the release producer and ABI verification gates.

### Docker

Choose a completed published version, not a source tag or chart `appVersion`
that is still in release preparation. The container tag `latest` moves forward
to the newest `main` commit that passed CI and was built and signed (each built
commit also gets a `main-<sha>` tag; intermediate commits may be skipped): a
moving development channel for evaluation, not a release. Omitting a tag
also selects `latest`, so for production always specify a published version or
image digest.

Versioned releases publish `vX.Y.Z`, `X.Y.Z`, and the moving `X.Y` series alias
(for example, `1.0`). Pin the full version or digest for reproducible deployments;
the series alias can change when another release in that series is published.

Images are published to Docker Hub (`docker.io/ferrumedge/ferrum-edge`) and to GitHub
Container Registry (`ghcr.io/ferrum-edge/ferrum-edge`). Both are public and anonymously
pullable. After publishing its version manifests, each release workflow checks an
anonymous pull from both registries and fails if either refuses.

```bash
# Replace with a version whose image has completed publication.
TAG='<published-tag>'
docker pull "docker.io/ferrumedge/ferrum-edge:${TAG}"

docker run -d --name ferrum-edge \
  -p 8000:8000 \
  -e FERRUM_MODE=database \
  -e FERRUM_DB_TYPE=sqlite \
  -e FERRUM_DB_URL="sqlite:////data/ferrum.db?mode=rwc" \
  -e FERRUM_ADMIN_JWT_SECRET="please-change-me-to-a-32+character-secret" \
  -e FERRUM_ADMIN_BIND_ADDRESS=127.0.0.1 \
  -v ferrum_data:/data \
  "docker.io/ferrumedge/ferrum-edge:${TAG}"
```

> **Admin API exposure.** The admin API is a management plane. Both admin
> listeners (HTTP and HTTPS) bind to loopback (`127.0.0.1`) by default, so the
> example does **not** publish port 9000 and admin is not reachable from the
> network. In the writable `database`/`cp` modes the gateway **refuses to start**
> if the plaintext admin listener is bound to a non-loopback address (`0.0.0.0`,
> a public IP, or a private/VPC interface IP) with no `FERRUM_ADMIN_ALLOWED_CIDRS`
> allowlist. To make admin reachable from outside the container you must set
> `FERRUM_ADMIN_BIND_ADDRESS=0.0.0.0` (or `::`) — loopback alone is not reachable
> through a published port. Then either: (a) serve it over TLS
> (`FERRUM_ADMIN_TLS_CERT_PATH`/`FERRUM_ADMIN_TLS_KEY_PATH`, publish `9443`, set
> `FERRUM_ADMIN_HTTP_PORT=0` to disable plaintext) and/or set
> `FERRUM_ADMIN_ALLOWED_CIDRS`; or (b) for throwaway local testing only, set
> `FERRUM_ALLOW_INSECURE_ADMIN_HTTP=true` and publish `127.0.0.1:9000:9000`.
> For that `database`/`cp` startup check, an allowlist that covers a whole
> address family (`0.0.0.0/0`, `::/0`, or a union such as
> `0.0.0.0/1,128.0.0.0/1`) does not count, so a non-loopback plaintext admin
> listener with one is refused as if no allowlist were set (unless
> `FERRUM_ALLOW_INSECURE_ADMIN_HTTP=true`). **Include loopback in the
> allowlist** (`127.0.0.1/32` with a `0.0.0.0` bind, `::1/128` with a `::`
> bind): the image's built-in `HEALTHCHECK` runs `ferrum-edge health`, which
> connects from loopback, and the allowlist is enforced on every connection, so
> without it the container stays `unhealthy` while the gateway serves normally.

See [docs/docker.md](docs/docker.md) for Docker Compose examples and production deployment.

## Getting Started

### File Mode (quickest start)

```bash
# Using the CLI (recommended)
ferrum-edge run --spec tests/config.yaml -v

# Using environment variables
FERRUM_MODE=file \
FERRUM_FILE_CONFIG_PATH=tests/config.yaml \
FERRUM_LOG_LEVEL=info \
cargo run --release --bin ferrum-edge -- run
```

With smart defaults, if `./ferrum.conf` and `./resources.yaml` exist in the current directory:

```bash
ferrum-edge run
```

See [docs/cli.md](docs/cli.md) for the full CLI reference.

### Database Mode (SQLite)

```bash
FERRUM_MODE=database \
FERRUM_DB_TYPE=sqlite \
FERRUM_DB_URL="sqlite://ferrum.db?mode=rwc" \
FERRUM_ADMIN_JWT_SECRET="change-me-dev-admin-secret-min-32-chars" \
FERRUM_ADMIN_BIND_ADDRESS=127.0.0.1 \
FERRUM_LOG_LEVEL=info \
cargo run --release --bin ferrum-edge -- run
```

### Database Mode (PostgreSQL)

```bash
FERRUM_MODE=database \
FERRUM_DB_TYPE=postgres \
FERRUM_DB_URL="postgres://user:pass@localhost/ferrum" \
FERRUM_ADMIN_JWT_SECRET="change-me-dev-admin-secret-min-32-chars" \
FERRUM_ADMIN_BIND_ADDRESS=127.0.0.1 \
cargo run --release --bin ferrum-edge -- run
```

### Database Mode (MongoDB)

```bash
FERRUM_MODE=database \
FERRUM_DB_TYPE=mongodb \
FERRUM_DB_URL="mongodb://user:pass@localhost:27017/ferrum?authSource=admin" \
FERRUM_MONGO_DATABASE=ferrum \
FERRUM_ADMIN_JWT_SECRET="change-me-dev-admin-secret-min-32-chars" \
FERRUM_ADMIN_BIND_ADDRESS=127.0.0.1 \
cargo run --release --bin ferrum-edge -- run
```

### Control Plane + Data Plane (local development)

The CP→DP gRPC channel carries Data Plane authentication JWTs and the full
gateway configuration, so it is **TLS-first and secure-by-default**: the CP
refuses to bind a plaintext gRPC listener on a non-loopback address, and the DP
refuses a non-loopback `http://` CP URL, unless TLS is configured (or plaintext
is explicitly permitted — see below). The loopback quickstart below runs as-is;
any networked deployment must use TLS.

```bash
# Control Plane (loopback + plaintext — local development only; secrets must be 32+ chars)
FERRUM_MODE=cp \
FERRUM_DB_TYPE=sqlite \
FERRUM_DB_URL="sqlite://ferrum.db?mode=rwc" \
FERRUM_ADMIN_JWT_SECRET="change-me-dev-admin-secret-min-32-chars" \
FERRUM_CP_GRPC_LISTEN_ADDR="127.0.0.1:50051" \
FERRUM_CP_DP_GRPC_JWT_SECRET="change-me-dev-cp-dp-secret-min-32-chars" \
cargo run --release --bin ferrum-edge -- run

# Data Plane (single CP, loopback — local development only; its read-only
# Admin API is on http://127.0.0.1:9001 so it does not collide with the CP's
# admin listener on 9000 on the same host). No FERRUM_ADMIN_JWT_SECRET: never
# give a DP the CP's admin signing secret.
FERRUM_MODE=dp \
FERRUM_DP_CP_GRPC_URLS="http://localhost:50051" \
FERRUM_ADMIN_HTTP_PORT=9001 \
FERRUM_CP_DP_GRPC_JWT_SECRET="change-me-dev-cp-dp-secret-min-32-chars" \
cargo run --release --bin ferrum-edge -- run

# Data Plane (multi-CP failover over TLS — production shape)
FERRUM_MODE=dp \
FERRUM_DP_CP_GRPC_URLS="https://cp1:50051,https://cp2:50051,https://cp3:50051" \
FERRUM_DP_GRPC_TLS_CA_CERT_PATH="/certs/ca.pem" \
FERRUM_CP_DP_GRPC_JWT_SECRET="change-me-dev-cp-dp-secret-min-32-chars" \
cargo run --release --bin ferrum-edge -- run
```

A data plane does not need `FERRUM_ADMIN_JWT_SECRET`, and must **never** hold a
control plane's: that secret can mint fleet-global admin tokens the CP accepts.
Without it the DP's read-only Admin API generates a random primary key at
startup; to query it, set `FERRUM_ADMIN_JWT_VIEWER_SECRET` on the DP to a value
that no control plane uses.

For production CP/DP with TLS/mTLS, see [docs/cp_dp_mode.md](docs/cp_dp_mode.md#transport-security-tlsmtls). To intentionally run plaintext config sync on a networked address (trusted network, with compensating controls), set `FERRUM_CP_DP_GRPC_ALLOW_PLAINTEXT=true` on both the CP and the DP. For multi-region high availability, see [docs/multi_region_ha.md](docs/multi_region_ha.md).

## Default Ports

| Port | Protocol | Purpose |
|------|----------|---------|
| `8000` | HTTP | Proxy traffic |
| `8443` | HTTPS | Proxy traffic (TLS) |
| `9000` | HTTP | Admin API |
| `9443` | HTTPS | Admin API (TLS) |
| `50051` | gRPC | Control Plane → Data Plane sync |

All ports are configurable via environment variables (`FERRUM_PROXY_HTTP_PORT`, `FERRUM_PROXY_HTTPS_PORT`, `FERRUM_ADMIN_HTTP_PORT`, `FERRUM_ADMIN_HTTPS_PORT`, `FERRUM_CP_GRPC_LISTEN_ADDR`). Set any plaintext port to `0` to disable its listener entirely for TLS-only deployments.

## Configuration

Ferrum Edge is configured through environment variables, with an optional `ferrum.conf` file for defaults. Environment variables take precedence.

### Essential Variables

| Variable | Required | Default | Description |
|---|---|---|---|
| `FERRUM_MODE` | **Yes** | — | `database`, `file`, `cp`, `dp`, `mesh`, `injector`, `node_agent`, `migrate` |
| `FERRUM_LOG_LEVEL` | No | `warn` | `error`, `warn`, `info`, `debug`, `trace`; replaced by a valid `RUST_LOG` |
| `FERRUM_LOG_BUFFER_CAPACITY` | No | `4096` | Per-sink hard record limit; aggregate bytes are separately bounded by `FERRUM_LOG_BUFFER_BYTES` |
| `FERRUM_PROXY_HTTP_PORT` | No | `8000` | HTTP proxy port (`0` = disabled) |
| `FERRUM_PROXY_HTTPS_PORT` | No | `8443` | HTTPS proxy port |
| `FERRUM_ACCEPT_THREADS` | No | `0` (auto-detect) | Parallel accept loops on duplicated fds of one exclusive listen socket (0 = CPU cores; Unix only, non-Unix falls back to one loop) |
| `FERRUM_ADMIN_HTTP_PORT` | No | `9000` | Admin API HTTP port (`0` = disabled) |
| `FERRUM_ADMIN_JWT_SECRET` | DB/CP | — | HS256 secret for Admin API (min 32 chars). Optional in DP mode; a DP must never hold a CP's value |
| `FERRUM_DB_TYPE` | DB/CP | — | `postgres`, `mysql`, `sqlite`, `mongodb` |
| `FERRUM_DB_URL` | DB/CP | — | Database connection string |
| `FERRUM_FILE_CONFIG_PATH` | File mode | — | Path to YAML/JSON config file |

For the full list of environment variables, see [docs/configuration.md](docs/configuration.md).

Operational note: all logging flows through bounded **non-blocking writers** (fixed record and byte admission → dedicated background threads → stdout/stderr), so log calls never block request-processing threads. Keep application logs on `stdout`/`stderr` by default. In containers, let the container runtime or platform collect and rotate the stream. On VMs, prefer running Ferrum Edge under `systemd` or another supervisor and let `journald`, `rsyslog`, `logrotate`, or a host log agent handle retention and rotation. Only add application-level file logging if you have a specific requirement for local log files. Under extreme throughput, size `FERRUM_LOG_BUFFER_CAPACITY` and `FERRUM_LOG_BUFFER_BYTES` together; increasing the record limit alone cannot increase admission when the byte budget is already full. New events are dropped and counted when either bound is reached so collector backpressure cannot stall the gateway.

### File Mode Config Format

```yaml
version: "1"
proxies:
  - id: "my-api"
    listen_path: "/api/v1"
    backend_scheme: http
    backend_host: "backend-service"
    backend_port: 3000
    strip_listen_path: true

consumers:
  - id: "user-1"
    username: "alice"
    credentials:
      keyauth:
        - key: "alice-api-key-0123456789"
    acl_groups:
      - "engineering"

plugin_configs:
  - id: "log-plugin"
    plugin_name: "stdout_logging"
    config: {}
    scope: global
    enabled: true
```

See [docs/configuration.md](docs/configuration.md) for stream proxy config, service discovery, and the `ferrum.conf` reference.

## Admin API

JWT-protected REST API for managing proxies, consumers, plugins, and upstreams at runtime.

> The examples below use `http://localhost:9000`, matching the local quick-start
> (admin bound to loopback, plaintext). In production, serve the admin API over
> **HTTPS** (`FERRUM_ADMIN_TLS_CERT_PATH`/`FERRUM_ADMIN_TLS_KEY_PATH`, then
> `https://host:9443`) and disable plaintext with `FERRUM_ADMIN_HTTP_PORT=0`, or
> restrict callers with `FERRUM_ADMIN_ALLOWED_CIDRS`. Bearer tokens sent over
> plaintext `http://` traverse the network in the clear. In `database`/`cp`
> modes the gateway refuses to start a public plaintext admin listener without
> an allowlist (see [docs/configuration.md](docs/configuration.md#admin-api)).

```bash
# Liveness probe (no auth) — always {"status":"ok"}
curl http://localhost:9000/live

# Readiness/health (no auth returns status+ready; full diagnostics need auth)
curl http://localhost:9000/health

# List proxies
curl -H "Authorization: Bearer $TOKEN" http://localhost:9000/proxies

# Create a proxy
curl -X POST -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"listen_path": "/api", "backend_scheme": "http", "backend_host": "backend", "backend_port": 3000}' \
  http://localhost:9000/proxies

# Backup / Restore
curl -H "Authorization: Bearer $TOKEN" http://localhost:9000/backup > backup.json
curl -X POST -H "Authorization: Bearer $TOKEN" -d @backup.json "http://localhost:9000/restore?confirm=true"
```

Submit an OpenAPI/Swagger spec to atomically provision a proxy, upstream, and plugins in one call — see [docs/api_specs.md](docs/api_specs.md).

See [docs/admin_api.md](docs/admin_api.md) for the full endpoint reference, including [first-create minimal requests](docs/admin_api.md#admin-api-first-create--minimal-working-requests), and [openapi.yaml](openapi.yaml) for the OpenAPI specification.

## Plugin System

Ferrum ships a large built-in plugin set for request preflight, authentication,
authorization and backend admission, request/response transformation, AI/agent
gateway policy, protocol bridging, stream/WebSocket/UDP handling, and
observability. Plugins execute in a deterministic priority pipeline (lower
priority runs first) and are protocol-aware, so the gateway skips plugins that
do not apply to the current protocol.

The canonical plugin registry and ordering live outside the README to avoid
drift: see [docs/plugins.md](docs/plugins.md) for detailed configuration of each
plugin, and [docs/plugin_execution_order.md](docs/plugin_execution_order.md) for
the full execution order and protocol support matrix.


### AI / LLM Plugins

Plugins for AI and agent gateway use cases — transcript audit, cost visibility, budget enforcement, semantic policy, request policy, PII protection, output guardrails, prompt compression, streaming and non-streaming provider routing, MCP tool routing, and response caching:

- **`ai_token_metrics`** — Extract token usage from LLM responses for observability only (streamed SSE / AWS event-stream responses are metered incrementally without buffering; optional per-model pricing)
- **`ai_request_guard`** — Enforce model whitelists, token limits, and request policy
- **`ai_rate_limiter`** — Enforce token budgets with pre-request reservation and response reconciliation (HTTP-only; native gRPC is unsupported) (supports centralized Redis mode; compatible with any RESP-protocol server: Redis, Valkey, DragonflyDB, KeyDB, Garnet)
- **`ai_prompt_shield`** — Scan for PII and reject, redact, or warn
- **`ai_prompt_compressor`** — Bounded model-free compression for admitted OpenAI Chat/Text Completions requests, plus opt-in OpenAI Responses and Anthropic Messages families, with aggregate token budgets, observe mode, and sampling (no external models or services); preserves matching-backtick code, URLs, Unicode numbers, common identifiers, and negations, with bounded fail-safe `preserve_tag` marker cleanup
- **`ai_semantic_firewall`** — Semantic prompt/response firewall for prompt injection, jailbreaks, data exfiltration intent, tool abuse, and topic allow/deny policy
- **`ai_semantic_cache`** — LLM response caching with normalized exact-match keys, optional embedding-based semantic similarity, and local or Redis exact-response storage
- **`ai_response_guard`** — Output-side content guardrails: PII detection, blocked phrases, response format validation, and descriptor-based native gRPC response inspection for explicitly enrolled methods
- **`ai_tool_governor`** — Deterministic allow/deny/redact/approval policy for AI tool/function calls by name, arguments, JSON Schema, regex, risk, and identity; screens request tool definitions, buffered and streaming response tool calls (held until cleared, then released or cut), and optional MCP/A2A methods, with an optional approval webhook
- **`ai_transcript_audit`** — Controlled AI payload capture for compliance: redacted request/response excerpts, keyed HMAC-SHA256 hashes of the exact observed body bytes (never unkeyed or canonicalized), model/provider, token/guardrail/tool/cache metadata, sampling, and async batched HTTP export; never blocks the hot path unless configured fail-closed
- **`ai_stream_router`** — Streaming counterpart to `ai_federation`: claims `"stream": true` OpenAI Chat Completions, route-overrides to the matched provider, and normalizes provider-native SSE (e.g. Anthropic) to OpenAI `chat.completion.chunk` SSE without buffering
- **`ai_federation`** — HTTP-only AI gateway routing final transformed Chat Completions JSON to supported providers with bounded responses, replay-safe fallback, strict endpoint policy, and provider-native tool/content normalization; the opt-in `streaming` block adds a non-buffering path that commits ONE provider pre-first-byte and relays OpenAI-contract provider SSE incrementally (fallback only before commit, never a spliced second provider), while ineligible providers and disabled streaming keep returning `501`
- **`mcp_gateway`** — MCP / Agent Tool Gateway for HTTP JSON-RPC MCP traffic: transparent proxying, aggregate discovery, namespaced tool/resource/prompt routing, session mediation, tool argument validation, and `mcp.*` metadata for downstream Ferrum plugins
- **`a2a_gateway`** — Transparent Agent-to-Agent gateway for HTTP/HTTPS JSON-RPC, HTTP+JSON/REST, and gRPC/grpcs traffic: method detection, lightweight method policy, HTTP Agent Card URL rewriting, streaming-safe pass-through, and `a2a.*` metadata

Auto-detects OpenAI, Anthropic, Google Gemini, Cohere, Mistral, and AWS Bedrock response formats. See [docs/plugins.md](docs/plugins.md#ai--llm-plugins) for configuration and a composition example.

### Centralized Rate Limiting

`rate_limiting` and `ai_rate_limiter` support centralized mode via `sync_mode: "redis"` for coordinated limits across multiple gateway instances. When the centralized store cannot be consulted, `redis_failure_policy` decides: for `rate_limiting` the default `local_fallback` keeps enforcing the configured quota in each pod's memory, while explicit `fail_closed` refuses with `503`; the other rate-limit plugins default to `fail_closed`. Redis Cluster is not supported and is screened at connect — see [docs/plugins.md](docs/plugins.md#rate_limiting). `ws_rate_limiting` also supports `sync_mode: "redis"`; in its default per-connection mode this only serves to externalize per-connection frame counters under a per-plugin/gateway-instance Redis namespace — those budgets are not shared across instances or portable across reconnects/rebuilds. Its aggregate `limit_by` budgets (`consumer`, `ip`, `service`) are keyed by that identity and shared by every replica of the policy. Compatible with any RESP-protocol server (Redis, Valkey, DragonflyDB, KeyDB, Garnet). Redis TLS uses gateway-level `FERRUM_TLS_CA_BUNDLE_PATH` and `FERRUM_TLS_NO_VERIFY` settings.

### Custom Plugins

Drop-in custom plugins via `custom_plugins/` directory — auto-discovered at build time. Custom plugins can declare their own database migrations via `plugin_migrations()` for creating and managing private tables, tracked independently from core migrations. See [CUSTOM_PLUGINS.md](CUSTOM_PLUGINS.md).

## Routing

- **Longest prefix match** on `listen_path` with unique path enforcement
- **Host-based routing** with exact and wildcard prefix support (`*.example.com`)
- **Host-only routing** — omit `listen_path` on HTTP proxies to match any path under the specified hosts
- **Regex routes** with auto-anchored full-path matching (prefix with `~`)
- **Method filtering** via `allowed_methods` per-proxy (405 on mismatch)
- **Path forwarding**: `strip_listen_path` (default: true; no-op on host-only proxies), optional `backend_path` prefix

See [docs/routing.md](docs/routing.md) for detailed routing behavior.

### Protocol-Specific Proxying

| Protocol | Config | Notes |
|----------|--------|-------|
| **HTTP/1.1** | `backend_scheme: http` / `https` | Default, with connection pooling |
| **HTTP/2** | ALPN-negotiated on `https` | Automatic via `pool_enable_http2: true`; startup capability classification decides when the direct H2 pool is used; body-size limits are enforced in-path on that pool |
| **HTTP/3** | `backend_scheme: https` | Startup capability classification probes HTTPS backends for H3 support; ordinary (non-gRPC, non-WebSocket) requests to targets classified as H3-capable use QUIC automatically |
| **WebSocket** | Runtime-detected from `Upgrade: websocket` (H1.1) or `:protocol=websocket` Extended CONNECT (H2 RFC 8441, H3 RFC 9220) on any HTTP-family proxy | `backend_scheme: http` → `ws://` upstream; `https` → `wss://`. Same plugin pipeline across all three frontends; H3 sessions controlled by `FERRUM_HTTP3_WEBSOCKET_ENABLED` (default on) |
| **gRPC** | Runtime-detected from `content-type: application/grpc` or `application/grpc+…` on any HTTP-family proxy | HTTP/2 with trailer support on both `http` (h2c) and `https` (ALPN) schemes |
| **TCP** | `backend_scheme: tcp` / `tcps` | Dedicated-port stream proxy (plaintext or TLS) |
| **UDP** | `backend_scheme: udp` / `dtls` | Datagram proxy with session tracking (plaintext or DTLS) |

See [docs/tcp_udp_proxy.md](docs/tcp_udp_proxy.md) for TCP/UDP/DTLS proxy configuration.

## Load Balancing & Resilience

- **Seven algorithms**: Round Robin, Weighted Round Robin, Least Connections, Least Latency, Consistent Hashing, Random, and Passthrough (mesh original-destination; falls back to Round Robin elsewhere)
- **Health checks**: Active probes (HTTP, TCP connect, UDP, gRPC health) and passive monitoring
- **Circuit breaker**: Three-state pattern (Closed/Open/Half-Open)
- **Retry**: Connection and HTTP-level retries with fixed/exponential backoff
- **Service discovery**: DNS-SD, Kubernetes, and Consul providers
- **Config caching**: All modes maintain in-memory config cache for resilience during source outages
- **DP stale-config fence**: In `dp` mode, a data plane serves its last applied CP snapshot during outages, but when **every** control plane is unreachable and that snapshot ages past `FERRUM_DP_CONFIG_MAX_STALE_SECONDS` (default 3600), the pod becomes unready and, by default (`FERRUM_DP_CONFIG_STALE_ACTION=fail_closed`), refuses new traffic on every protocol while existing connections drain. Partial CP loss and successful failover do not trigger the fence. See [docs/cp_dp_mode.md](docs/cp_dp_mode.md#bounded-last-known-good-configuration-age)
- **Startup failover**: `FERRUM_DB_CONFIG_BACKUP_PATH` for DB outage recovery in Kubernetes
- **Multi-URL failover**: `FERRUM_DB_FAILOVER_URLS` for database high availability

See [docs/load_balancing.md](docs/load_balancing.md), [docs/retry.md](docs/retry.md), and [docs/error_classification.md](docs/error_classification.md).

## Connection Pooling

Lock-free connection reuse with per-proxy pool keys and HTTP/2 flow control tuning. Hybrid configuration with global defaults and per-proxy overrides. Startup pool warmup pre-establishes backend connections after DNS warmup to eliminate first-request cold-start latency.

See [docs/connection_pooling.md](docs/connection_pooling.md) for sizing guidance, pool warmup, and configuration.

## Security

### TLS

- **Frontend TLS/mTLS**: Proxy and admin HTTPS with optional client certificate verification — [docs/frontend_tls.md](docs/frontend_tls.md)
- **Backend mTLS**: Per-proxy client certificates for backend authentication — [docs/backend_mtls.md](docs/backend_mtls.md)
- **Database TLS**: PostgreSQL and MySQL TLS/mTLS connections — [docs/database_tls.md](docs/database_tls.md)
- **TLS hardening**: Configurable cipher suites, key exchange groups, and protocol versions — [docs/frontend_tls.md](docs/frontend_tls.md#tls-policy-hardening)

### Client IP Resolution

Secure originating IP detection via trusted proxy configuration with `X-Forwarded-For` right-to-left walk. See [docs/client_ip_resolution.md](docs/client_ip_resolution.md).

### DNS

In-memory async DNS cache with startup warmup, stale-while-revalidate, per-proxy TTL overrides, and static overrides. See [docs/dns_resolver.md](docs/dns_resolver.md).

## Performance

**Adaptive buffer sizing** (enabled by default) dynamically tunes TCP/WebSocket tunnel copy buffers and UDP batch limits per proxy based on observed traffic patterns. Small-message proxies get smaller buffers (saves memory), bulk transfer proxies get larger buffers (reduces syscalls). See `FERRUM_ADAPTIVE_BUFFER_*` env vars for tuning.

**Linux socket tuning**: (`TCP_FASTOPEN`, `IP_BIND_ADDRESS_NO_PORT`), lazy timeout initialization, frequency-aware router cache eviction (Count-Min Sketch), RED-style adaptive load shedding, and a cacheability predictor for the response cache plugin. See [FEATURES.md](FEATURES.md) for details.

For current suite methodology and dated result tables, see
[`tests/performance/`](tests/performance/) and
[`tests/performance/multi_protocol/README.md`](tests/performance/multi_protocol/README.md).

### Production tuning

**File descriptor limit**. On Unix, Ferrum Edge calls `setrlimit(RLIMIT_NOFILE, rlim_cur=rlim_max)` once at startup, raising the soft cap to whatever the hard cap allows. The call never asks for privileges the process does not already have, so a sandboxed/seccomp-restricted run is a silent no-op rather than a failure. The *hard* cap must be set externally — Ferrum Edge cannot raise it. Recommended floor for production: **65,536**.

| Environment | How to raise the hard cap |
|---|---|
| systemd unit | `LimitNOFILE=1048576` in the `[Service]` section |
| Docker / Podman | `--ulimit nofile=1048576:1048576` |
| Kubernetes | Configure nofile on the node/container runtime (for example containerd/runc or the kubelet/systemd service); Pod `securityContext` does not expose ulimit/nofile. |
| Bare shell (dev) | `ulimit -n 1048576` before launching the binary |
| `/etc/security/limits.conf` | `* hard nofile 1048576` (and matching soft line) |

When the effective soft cap after startup is below 65,536, Ferrum Edge emits one structured `warn!` line at startup (greppable as `"soft FD limit"`) and continues. Below the floor, the gateway will still serve, but its 95% FD-critical threshold will trigger earlier under load.

**Concurrency planning**. Each inbound TCP/TLS connection consumes ~1 FD; HTTP/2 multiplexes many requests onto one. Linux `splice(2)` adds 2 pipe FDs per TCP relay. Plan for ~2–4× the target concurrent-connection count when sizing `nofile`.

### Gateway Comparison

See [`comparison/README.md`](comparison/README.md) and [`comparison/run_comparison.sh`](comparison/run_comparison.sh) for the reproducible Docker gateway comparison harness, which checks for port and Docker name conflicts and cleans up only resources it creates, and [`tests/performance/README.md`](tests/performance/README.md) for the benchmark provenance checklist.

## Troubleshooting

| Issue | Solution |
|---|---|
| `FERRUM_MODE is not set` | Set `FERRUM_MODE` (or pass `--mode`). File mode is inferred only when a spec path is available; see [docs/cli.md](docs/cli.md) |
| `route conflict(s) found` | The log lines above the summary give the kind of each conflict, without proxy IDs or paths. Find the pair in your configuration and change the `hosts`, `listen_path`, or `listen_port` of one of them; see [docs/routing.md](docs/routing.md) |
| Startup fails with a database error | Verify `FERRUM_DB_TYPE` and `FERRUM_DB_URL` |
| `401 on Admin API` | Check JWT is signed with `FERRUM_ADMIN_JWT_SECRET` |
| `404 on proxy request` | Verify request path matches a configured `listen_path` |
| `502 Bad Gateway` | Backend unreachable or returned an invalid response — check `X-Gateway-Error` header for details |
| `503 Service Unavailable` | Gateway-side capacity refusal (overload, open circuit breaker, DestinationRule `maxConnections`) — check `X-Gateway-Error` |
| `504 Gateway Timeout` | Backend did not answer in time: `X-Gateway-Error: backend_timeout` → raise `backend_read_timeout_ms`; `connection_failure` → the connect timed out (`backend_connect_timeout_ms`) |
| `429 Too Many Requests` | Rate limit exceeded — check plugin config |
| DP not receiving config | Verify `FERRUM_CP_DP_GRPC_JWT_SECRET` matches on both CP and DP |

## Documentation

Start at the [documentation index](docs/README.md) — every document under
`docs/`, grouped by audience.

| Topic | Link |
|-------|------|
| Documentation index | [docs/README.md](docs/README.md) |
| Production hardening checklist | [docs/hardening.md](docs/hardening.md) |
| Threat model | [docs/threat_model.md](docs/threat_model.md) |
| Support, versioning & deprecation policy | [docs/support_policy.md](docs/support_policy.md) |
| Known limitations | [docs/known_limitations.md](docs/known_limitations.md) |
| Full configuration reference | [docs/configuration.md](docs/configuration.md) |
| Plugin reference | [docs/plugins.md](docs/plugins.md) |
| Transaction log schema customization | [docs/log_schema.md](docs/log_schema.md) |
| Admin API | [docs/admin_api.md](docs/admin_api.md) |
| Connection pooling | [docs/connection_pooling.md](docs/connection_pooling.md) |
| Load balancing | [docs/load_balancing.md](docs/load_balancing.md) |
| CP/DP distributed mode | [docs/cp_dp_mode.md](docs/cp_dp_mode.md) |
| Kubernetes deployment | [docs/kubernetes_deployment.md](docs/kubernetes_deployment.md) |
| SPIRE deployment for mesh identity | [docs/spire_deployment.md](docs/spire_deployment.md) |
| TCP/UDP/DTLS proxy | [docs/tcp_udp_proxy.md](docs/tcp_udp_proxy.md) |
| Frontend TLS/mTLS | [docs/frontend_tls.md](docs/frontend_tls.md) |
| Backend mTLS | [docs/backend_mtls.md](docs/backend_mtls.md) |
| Database TLS | [docs/database_tls.md](docs/database_tls.md) |
| DNS resolver | [docs/dns_resolver.md](docs/dns_resolver.md) |
| Routing | [docs/routing.md](docs/routing.md) |
| Request path canonicalization | [docs/request_path_canonicalization.md](docs/request_path_canonicalization.md) |
| Retry logic | [docs/retry.md](docs/retry.md) |
| Response streaming | [docs/response_body_streaming.md](docs/response_body_streaming.md) |
| Plugin execution order | [docs/plugin_execution_order.md](docs/plugin_execution_order.md) |
| Infrastructure sizing | [docs/infrastructure_sizing.md](docs/infrastructure_sizing.md) |
| Docker deployment | [docs/docker.md](docs/docker.md) |
| CI/CD pipeline | [docs/ci_cd.md](docs/ci_cd.md) |
| Database migrations | [docs/migrations.md](docs/migrations.md) |
| Upgrade procedure | [docs/upgrade_guide.md](docs/upgrade_guide.md) |
| Custom plugins | [CUSTOM_PLUGINS.md](CUSTOM_PLUGINS.md) |
| Feature list | [FEATURES.md](FEATURES.md) |
| OpenAPI spec | [openapi.yaml](openapi.yaml) |
| Gateway API conformance | [docs/gateway_api_conformance.md](docs/gateway_api_conformance.md) (canonical) — indexed from [CONFORMANCE.md](CONFORMANCE.md) |
| Istio + xDS conformance matrix | [CONFORMANCE.md](CONFORMANCE.md) (run `cargo test --test conformance_tests` to refresh `target/conformance/coverage.md`) |

## Contracts

Ferrum Edge owns the shared contracts in the table below and publishes them in
[ferrum-edge/ferrum-contracts](https://github.com/ferrum-edge/ferrum-contracts).
Consumers (Nexus, Foundry, Anvil, Alloy, GitForgeOps) pin the
`contracts-edge-<edge-version>` tags from that repository rather than reading
Edge source. For the current Edge release and its Contracts tag, see the Edge
[Releases page](https://github.com/ferrum-edge/ferrum-edge/releases) and the
[Contracts releases](https://github.com/ferrum-edge/ferrum-contracts/releases).
Verify signed Contracts tags as described in the Contracts
[release signing](https://github.com/ferrum-edge/ferrum-contracts/blob/main/docs/release-signing.md)
guide.

**v1.7.0** is the current release of Ferrum Edge, a minor release on the 1.x
line: the [support policy](docs/support_policy.md) applies from 1.0.0 onward,
and the core database schema stays frozen with forward-only migrations. 1.7.0
adds none. Its AI plugins check more of a request and an answer, so review their
rules before you upgrade. From 1.5.0 or earlier, check your configuration too:
since 1.6.0, settings are refused that 1.5.0 accepted without enforcing them. From
1.4.0 or earlier, back up the database first: 1.5.0 added the first migration. Once
published, consumers pair Edge `v1.7.0` with `contracts-edge-1.7.0`. See the upgrade
guide for [1.7.0](docs/upgrade_guide.md#upgrading-to-170),
[1.6.0](docs/upgrade_guide.md#upgrading-to-160),
[1.5.0](docs/upgrade_guide.md#upgrading-to-150),
[1.4.0](docs/upgrade_guide.md#upgrading-to-140),
[1.3.0](docs/upgrade_guide.md#upgrading-to-130),
[1.2.1](docs/upgrade_guide.md#upgrading-to-121) and
[1.2.0](docs/upgrade_guide.md#upgrading-to-120) for the behavior changes to
review before upgrading, and the
[1.0.0 section](docs/upgrade_guide.md#upgrading-to-100) for upgrading from
`0.x`.

A change to one of these contracts in the Edge sources below requires a matching
ferrum-contracts PR that refreshes the contract from the new release tag:

| Contract | Edge sources |
|----------|--------------|
| `gateway-errors` | `src/retry.rs` (`ErrorClass`, `OBS_*`, `x_gateway_error_token_for_class`, `token_for_rejection_phase`), `docs/error_classification.md` |
| `gateway-headers` | `src/proxy/headers.rs`, `src/proxy/mod.rs`, `src/plugins/mod.rs` (`RequestContext` identity accessors), `src/plugins/mesh/{spiffe_identity,ext_authz}.rs`, `docs/plugins.md`, `docs/admin_api.md`, `openapi.yaml` |
| `provisioned-by` | `src/admin/provisioning.rs`, `docs/admin_api.md` |
| `plugin-catalog` | `src/plugins/mod.rs` (`BUILTIN_PLUGIN_REGISTRATIONS`, `REMOVED_PLUGIN_REGISTRATIONS`), `src/plugins/builtin_parity.rs`, and the `PluginConfigBase` `if`/`then` blocks in `openapi.yaml` |
| `diagnostic-ref` | `src/diagnostic_ref.rs`, `openapi.yaml` (`DiagnosticRefLookup` family of component schemas) |
| `plugin-config-sensitivity` | `src/admin/plugin_config_projection.rs` (`PLUGIN_SENSITIVITY_SCHEMAS`, `KAFKA_SAFE_PRODUCER_PROPERTIES`), `src/plugins/utils/metadata_redaction.rs` (placeholders) |
| `reserved-header-names` | `src/plugins/correlation_id.rs` (`RESERVED_HEADER_NAMES`) |
| `mcp-openapi-bridge` | `src/admin/api_specs/extractor.rs` (`X_FERRUM_MCP_*`), `src/plugins/mcp_openapi_bridge.rs` (bounds, `ANNOTATION_KEYS`, `RESERVED_BRIDGE_HEADER_*`) |
| `admin-conditional-snapshot` | `src/admin/conditional_snapshots.rs`, `src/admin/preconditions.rs`, `src/admin/backup.rs`, `openapi.yaml` (`ConditionalBackupMetadata`, `ResourceETagMap`) |
| `backend-egress-policy` | `src/admin/backend_egress_policy.rs`, `src/grpc/backend_egress_attestation.rs`, `src/config/env_config.rs`, `openapi.yaml` (`BackendEgressPolicyResponse`, `DataPlaneEgressAttestation`) |
| `admin-deployment-snapshot` | `src/admin/deployment_mutations.rs`, `src/config/deployment_mutation.rs`, `src/config/{db_backend,db_loader,mongo_store}.rs`, `openapi.yaml` (`DeploymentSnapshot`, `StoredContentDigest`) |
| `admin-deployment-mutation-acknowledgement` | `src/admin/deployment_mutations.rs`, `src/config/deployment_mutation.rs`, `openapi.yaml` (`DeploymentMutationAcknowledgement`, `NamespaceSnapshotTooLarge`) |

The [ownership table](https://github.com/ferrum-edge/ferrum-contracts/blob/main/docs/ownership.md)
in ferrum-contracts is the full list of contracts, owners, and sources.

## CI/CD

On every push to `main`: format check, clippy, and unit, integration, and functional (E2E) tests. Pull requests run the validation selected by their diff — the full Rust checks in the selected Rust lane, and light CI for ordinary documentation-only changes. Performance regression suites run on a schedule rather than per PR. Version tags trigger multi-platform release builds with Docker images.

See [docs/ci_cd.md](docs/ci_cd.md) for pipeline details.

## Contributing

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/my-feature`)
3. Write tests for new functionality
4. Ensure tests pass (`cargo test`, plus `cargo test -- --ignored` for functional tests)
5. Run `cargo clippy --all-targets -- -D warnings` and `cargo fmt --all`
6. Submit a pull request

Do not use `--all-features`: the `crypto-ring` and `fips` features are mutually
exclusive. See [CONTRIBUTING.md](CONTRIBUTING.md) for the full workflow.

## License

Copyright (c) 2026 Ferrum Edge LLC

Licensed under the [PolyForm Noncommercial License 1.0.0](LICENSE).

**TL;DR**: Permitted noncommercial use is defined by [LICENSE](LICENSE) (PolyForm Noncommercial 1.0.0). For-profit infrastructure use and evaluation with anticipated commercial application require a [commercial license](LICENSE-COMMERCIAL.md). See [LICENSE](LICENSE) and [LICENSE-COMMERCIAL.md](LICENSE-COMMERCIAL.md) for the controlling terms and use-case table.
