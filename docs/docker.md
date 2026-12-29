# Docker Deployment Guide

This guide covers building and running Ferrum Edge using Docker and Docker Compose.

## Table of Contents

- [Published Images and Tags](#published-images-and-tags)
- [Building the Docker Image](#building-the-docker-image)
- [Running with Docker](#running-with-docker)
- [Running with Docker Compose](#running-with-docker-compose)
- [Configuration via Environment Variables](#configuration-via-environment-variables)
- [Production Deployment Tips](#production-deployment-tips)

## Published Images and Tags

Images are published to Docker Hub (`ferrumedge/ferrum-edge`) and GHCR
(`ghcr.io/ferrum-edge/ferrum-edge`) as `linux/amd64` + `linux/arm64` manifests,
keylessly signed with Cosign and attested with SLSA provenance and SPDX SBOMs.

| Tag | Moves? | Published by | Use for |
| --- | --- | --- | --- |
| `vX.Y.Z`, `X.Y.Z` | No* | `release.yml` on a version tag | Production (or pin the digest) |
| `X.Y` | Within the release series | `release.yml` on a version tag | Tracking patch releases of one series |
| `vX.Y.Z-ebpf`, `vX.Y.Z-ebpf-tools` (and `X.Y.Z` / `X.Y` forms) | As above* | `release.yml` on a version tag | Mesh node-agent / NodeWaypoint / Ambient UDP capture |
| `latest` | Forward only, to the newest `main` commit whose CI passed and whose image was built and signed; may skip intermediate commits | `main-latest-image.yml` | Evaluation and development only |
| `main-<40-character-sha>` | No: built once for each `main` commit that the publisher builds (not every commit); re-runs reuse the signed image | `main-latest-image.yml` | Reproducing a specific `main` build |

\* Version-tag immutability is the **intended release policy**, not a mechanism
`release.yml` itself enforces on an authorized rerun: the manifest jobs assign
the version / `-ebpf` / `-ebpf-tools` tags to the freshly built digests after
their builds, with no prior-version-digest comparison or already-signed-version
reuse guard, and the builds still consume floating inputs: distribution packages
and, for the default image's binaries, the current stable Rust toolchain.
The "No" reflects the release contract that a version tag is published once for
a semver release and is never re-pointed at a different image; a rerun can only
keep it stable by rebuilding the identical digest (or being refused reassignment
by registry policy). Pin the digest when the exact image matters.

`latest` is a moving development channel, not a release: it moves forward to
the newest `main` commit whose push CI succeeded and whose image was then built,
signed, and verified, never backwards, and trails `main` by at least one image
build. Publisher runs are serialized and only the newest waiting commit is
built, so `latest` may skip intermediate commits, and `main-<sha>` exists only
for commits that were built. It can carry unreleased or breaking changes and is
not a security-update channel. A run that fails before signing can leave an
unsigned `main-<sha>` tag
until a re-run replaces it, so verify the signature of any `latest` or
`main-<sha>` digest you pull. An image reference without a tag
selects `latest`, so production deployments should always pin a published
`vX.Y.Z` tag or an image digest. The `-ebpf` / `-ebpf-tools` variants are
published only for releases. The mesh injector still refuses `latest` and
untagged references in `FERRUM_INJECTOR_SIDECAR_IMAGE`. Build details and
signature verification: [ci_cd.md → Main latest image](ci_cd.md#main-latest-image).

## Building the Docker Image

### Prerequisites

- Docker 20.10+ or compatible container runtime
- Docker Compose 1.29+ (for docker-compose examples)

### Building Locally

```bash
# Build the image
docker build -t ferrum-edge:latest .

# Build with specific tag
docker build -t ferrum-edge:v0.1.0 .

# Build with custom name and registry
docker build -t myregistry.azurecr.io/ferrum-edge:latest .
```

### Base Image Pinning

Every image reference in `Dockerfile`, `Dockerfile.release`,
`Dockerfile.ebpf-tools-layer`, and `Dockerfile.iproute2-layer` — `FROM` lines and
the `ARG <NAME>=<image>` defaults their `FROM ${VAR}` stages expand — is pinned
by `@sha256:` digest, fixing the base image bytes independently of the tag.
Two CI gates enforce it and two automations refresh it; see
[dependency-policy.md → Container build inputs](dependency-policy.md#container-build-inputs-enforcement-and-refresh).
Never drop a digest to pick up a base-image fix by tag — bump the digest instead.

### Image Details

The Dockerfile uses a **multi-stage build** for optimal size:

1. **Builder Stage**: Compiles the Ferrum Edge binaries with all build dependencies (`rust:latest`)
2. **Common Runtime Stage**: Produces the ordinary Google distroless runtime (`gcr.io/distroless/cc-debian13:nonroot`) with neither an eBPF ELF nor `ip`
3. **eBPF Builder Stage**: Only the explicit `runtime-ebpf` / `runtime-ebpf-tools` targets compile `ebpf/ferrum-ebpf` to a BPF ELF with the architecture-specific upstream `bpf-linker` 0.11.0 static release (verified against repository-pinned SHA-256 digests), nightly Rust, `rust-src`, and `-Z build-std=core`. The linker is not rebuilt against mutable base-image LLVM packages
4. **Runtime Tool Stage**: For `runtime-ebpf`, extracts the `ip` executable and only its non-base resolved shared-library closure from a digest-pinned Debian 13 image with an exact `iproute2` package version. The shared staging helper excludes glibc, the dynamic loader, libgcc, and libstdc++, which remain owned by the distroless base ABI
5. **eBPF Runtime Stage**: Adds that bounded `ip` closure and the BPF ELF to the common runtime — no shell, package manager, or iptables fallback tools
6. **Capture Tool Base Stage** (`capture-tools-base`): A digest-pinned Debian 13 root with the same pinned `iproute2` plus `iptables` and `ca-certificates` (Debian platform trust store for plugin `reqwest` TLS verification), asserting at build time that `/bin/sh`, `/etc/ssl/certs/ca-certificates.crt`, `ip`, `iptables`, `ip6tables`, `iptables-save`, and `ip6tables-save` are all present
7. **Ambient UDP Lifecycle Runtime Stage** (`runtime-ebpf-tools`): The published `-ebpf-tools` variant. A strict superset of `runtime-ebpf` — same binaries, same BPF ELF — built on the tool base because the Ambient UDP capture lifecycle and NodeWaypoint UDP/DTLS Service-path steering execute generated `sh -c` `iptables`/`ip6tables` scripts that a distroless image cannot run at all

**Image Targets And Their Contracts**:

| Target | Published tag | Base | Shell / iptables | Selected for |
|---|---|---|---|---|
| `runtime` (default) | `:<tag>` | distroless | no (also no `ip`) | ordinary gateway |
| `runtime-ebpf` | `:<tag>-ebpf` | distroless | no (`ip` only) | node-agent eBPF capture, TCP-only NodeWaypoint |
| `runtime-ebpf-tools` | `:<tag>-ebpf-tools` | Debian 13 slim | **yes** | Ambient UDP capture lifecycle, NodeWaypoint UDP/DTLS Service-path steering, injector iptables capture, stale-rule removal of the deprecated `FERRUM_NODE_AGENT_FALLBACK_MODE=iptables` |

**Image Features**:
- **Distroless**: The ordinary target omits `ip`; the source-build `runtime-ebpf` target adds only `ip` and non-base resolved shared objects. Both contain no shell, package manager, `iptables`, or `ip6tables`. PR CI builds both targets, runs their expected entrypoints, and inspects normalized exported filesystems for forbidden runtime tools
- **`runtime-ebpf-tools` is deliberately NOT distroless.** It carries a full Debian userland (shell, package manager, netfilter tooling) and runs as **root**, so its attack surface is materially larger than the other two. It exists because the Ambient UDP lifecycle and NodeWaypoint UDP/DTLS Service-path steering shell out; use it only where that contract is required. The required `Ambient Host UDP Live` gate builds this exact target, proves it can execute the full tool set, and independently proves `runtime-ebpf` has **not** gained a shell or iptables
- Non-root user execution by default (UID 65532, distroless `nonroot`; the node-agent chart overrides this for kernel capture, and `runtime-ebpf-tools` runs as UID 0 by construction)
- Built-in health check via `ferrum-edge health` CLI subcommand
- Multi-platform support (x86_64, ARM64)
- OpenSSL is vendored (statically linked) — no runtime `libssl` dependency
- Comprehensive labels for container metadata

Image size varies by platform and image variant; the prebuilt default release image is smaller than the source-built eBPF runtime.

## Running with Docker

### Basic Usage

Single-node database mode with SQLite:

```bash
docker run -d \
  --name ferrum-edge \
  -p 8000:8000 \
  -p 8443:8443 \
  -p 127.0.0.1:9000:9000 \
  -e FERRUM_MODE=database \
  -e FERRUM_DB_TYPE=sqlite \
  -e FERRUM_DB_URL="sqlite:////data/ferrum.db?mode=rwc" \
  -e FERRUM_ADMIN_JWT_SECRET="change-me-to-a-32-character-admin-secret" \
  -e FERRUM_ADMIN_BIND_ADDRESS=0.0.0.0 \
  -e FERRUM_ALLOW_INSECURE_ADMIN_HTTP=true \
  -v ferrum_data:/data \
  ferrum-edge:latest
```

> **Admin API exposure.** The admin listeners bind to loopback (`127.0.0.1`)
> inside the container by default — Docker port publishing forwards to the
> container's network interface, not its loopback, so a published admin port is
> unreachable until you set `FERRUM_ADMIN_BIND_ADDRESS=0.0.0.0`. The example
> above does that and publishes admin to **host loopback only**
> (`127.0.0.1:9000`); because that is a non-loopback **plaintext** admin bind, in
> `database`/`cp` modes it also requires an opt-in — here the dev-only
> `FERRUM_ALLOW_INSECURE_ADMIN_HTTP=true`. **For production**, drop the opt-in and
> instead serve admin over TLS (`FERRUM_ADMIN_TLS_CERT_PATH`/`KEY_PATH`, publish
> `9443`, set `FERRUM_ADMIN_HTTP_PORT=0`) and/or restrict with
> `FERRUM_ADMIN_ALLOWED_CIDRS`. Use a 32+ character `FERRUM_ADMIN_JWT_SECRET`.
> When you set `FERRUM_ADMIN_ALLOWED_CIDRS`, include loopback in it
> (`127.0.0.1/32` for a `0.0.0.0` bind, `::1/128` for a `::` bind) or the
> built-in health check fails; see [Health Check](#health-check). For the
> `database`/`cp` plaintext-admin startup check, an allowlist that covers a
> whole address family (`0.0.0.0/0`, `::/0`, `0.0.0.0/1,128.0.0.0/1`) does not
> count: a non-loopback plaintext listener with one is refused as if no
> allowlist were set, unless `FERRUM_ALLOW_INSECURE_ADMIN_HTTP=true`.

### Port Mappings

| Container Port | Purpose | Protocol |
|---|---|---|
| 8000 | HTTP proxy traffic | HTTP |
| 8443 | HTTPS proxy traffic | HTTPS |
| 9000 | Admin API (HTTP) | HTTP |
| 9443 | Admin API (HTTPS) | HTTPS |
| 50051 | gRPC (CP/DP communication) | gRPC |

### Volume Mounts

Both the source-built default image (`Dockerfile`) and the prebuilt release
image (`Dockerfile.release`) provide `/data` owned by UID/GID `65532:65532`.
Docker copies that ownership into a fresh named or anonymous volume mounted
there, so the SQLite quickstart can create its database as the default non-root
user. Existing volumes retain their existing permissions.

Mount storage explicitly, as in the SQLite quickstart above. The images do not
declare `VOLUME`, preserving the existing contract that commands such as
`version` and non-SQLite deployments do not allocate anonymous data volumes.
For persistent data, create and mount a named volume:

```bash
# Create a named volume
docker volume create ferrum_data

# Mount volume in container
docker run -v ferrum_data:/data ferrum-edge:latest
```

This mount-only example still needs the database environment variables shown
in Basic Usage. **Bind mounts** do not inherit image directory ownership: the
operator must create the host directory and chown it to `65532:65532` before
mounting it at `/data`. See [Permission Denied](#permission-denied).

**Admin audit spool.** With `FERRUM_ADMIN_AUDIT_ENABLED=true`, the gateway
writes its durable audit spool to `FERRUM_ADMIN_AUDIT_SPOOL_DIR` (default
`/var/lib/ferrum/audit-spool`). Both images pre-create that directory owned by
`65532:65532` with mode `0700`, so the default works on a writable root
filesystem and a fresh named volume mounted there inherits the non-root owner.
The spool must survive a restart to keep its backlog, so mount a volume:

```bash
docker volume create ferrum_audit_spool
docker run -e FERRUM_ADMIN_AUDIT_ENABLED=true \
  -v ferrum_audit_spool:/var/lib/ferrum/audit-spool ferrum-edge:latest
```

Like the `/data` example above, this shows only the audit settings and the
mount: add the database and admin settings from Basic Usage
(`FERRUM_DB_TYPE`, `FERRUM_DB_URL`, `FERRUM_ADMIN_JWT_SECRET`, ...).

A volume created by an older image at that path, or a bind mount, keeps its
own ownership: chown it to `65532:65532` first. Alternatively keep the spool
on the existing `/data` volume with
`FERRUM_ADMIN_AUDIT_SPOOL_DIR=/data/audit-spool`. Confirm with the credentialed
`GET /health`: `audit_pipeline.durability` is `"spool"` when the spool opened at
startup and `"memory"` (with `status: "degraded"`) when it did not. It does not
change if the spool later fills up or becomes unwritable; that shows as
`audit_pipeline.available: false` with a `last_unavailable_reason`, so check
both.

Kubernetes volumes also rely on storage permissions rather than Docker's volume
copy-up. The gateway Helm chart already sets UID/GID and `fsGroup` to `65532`;
SQLite needs a writable PVC mounted at `/data` because the container root
filesystem is read-only. See the
[SQLite storage example](kubernetes_deployment.md#sqlite-storage).

### SQLite Volume Smoke Test

On a Docker-capable CI runner with Bash and Python 3 (including `sqlite3`), run
the standalone check against each built image or a published image digest:

```bash
bash scripts/smoke_sqlite_volume.sh ferrum-edge:source-smoke
bash scripts/smoke_sqlite_volume.sh ferrum-edge:release-smoke
bash scripts/smoke_sqlite_volume.sh docker.io/ferrumedge/ferrum-edge@sha256:<published-digest>
```

The script creates a fresh anonymous `/data` volume, runs SQLite migration as
the image's default non-root user, verifies the database file, starts database
mode, probes `/live` and readiness, restarts the gateway, and checks that the
original migration records persist in a valid SQLite database. It removes its
containers, volume, and temporary snapshots on exit.

The release workflow runs it against every published `docker.io` image tag
(`release.yml`, job `anonymous-pull-smoke`), so a release whose image cannot
use a fresh `/data` volume turns the release run red.

### Health Check

The container includes a built-in `HEALTHCHECK` that runs the `ferrum-edge health` CLI subcommand (no curl needed). The image entrypoint is `ferrum-edge` with default command `run`; pass another subcommand such as `validate`, `health`, or `version` to override it.

```bash
# Check container health
docker ps
# Shows health status (healthy/starting/unhealthy)

# Test from the host (only when admin is bound non-loopback and its port is
# published, as in Basic Usage above; admin binds loopback by default)
curl -f http://localhost:9000/health
```

With a wildcard admin bind, `ferrum-edge health` connects to loopback: `127.0.0.1` for `FERRUM_ADMIN_BIND_ADDRESS=0.0.0.0` (or `::ffff:0.0.0.0`), `::1` for `::`. With a specific bind address it connects to that address and the OS picks the source, normally that same address. `FERRUM_ADMIN_ALLOWED_CIDRS` is enforced on every admin connection, loopback included, so an allowlist that omits that address resets the health check and the container stays `unhealthy` (and anything gated on it, such as `depends_on: condition: service_healthy`, never starts) even though the gateway is serving. Add the probe's source to the list: for a wildcard bind, the loopback address, for example:

```bash
-e FERRUM_ADMIN_BIND_ADDRESS=0.0.0.0 \
-e FERRUM_ADMIN_ALLOWED_CIDRS=10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,127.0.0.1/32
```

For a wildcard bind the gateway logs a startup warning when the allowlist does not admit the loopback address the health command uses. The built-in health check is a separate `ferrum-edge health` process: it reads the container environment and `FERRUM_CONF_PATH` (or the default `ferrum.conf` locations), not a settings file passed to `run -s`. If you configure the admin bind or allowlist in a settings file, point `FERRUM_CONF_PATH` at it instead of using `-s`, so the probe and the gateway agree. The images do not preset the admin ports, so a port set in the `FERRUM_CONF_PATH` file is seen by both the probe and the gateway. Container environment variables still take precedence over file values for both.

When the plaintext admin listener is disabled (`FERRUM_ADMIN_HTTP_PORT=0`), the health command automatically detects this and connects via TLS instead. For self-signed certificates, add `--tls-no-verify`:

```bash
# TLS-only admin API health check (in Dockerfile or docker-compose)
HEALTHCHECK CMD ["/app/ferrum-edge", "health", "--tls", "--tls-no-verify"]
```

> **Note**: The distroless images have no shell or curl. Use the built-in `ferrum-edge health` exec check. Kubernetes `httpGet` probes work only when admin is bound to a reachable non-loopback address; see [Kubernetes probe guidance](kubernetes_deployment.md#default-probe-strategy).

## Running with Docker Compose

Ferrum Edge includes a comprehensive `docker-compose.yml` with multiple deployment configurations.
Each configuration is a Compose profile (`sqlite`, `postgres`, `mongodb`, `cp-dp`), so a
command starts only the services it names and needs only the variables its section exports.
Every database-mode and control-plane service requires `FERRUM_ADMIN_JWT_SECRET` (at least
32 characters); Compose refuses to render the file without it. The data-plane services
deliberately do not receive it: a DP must never hold the CP's admin signing secret, and its
read-only admin API generates a random key instead. Profile-specific secrets (`POSTGRES_PASSWORD`,
`MONGO_PASSWORD`, `FERRUM_CP_DP_GRPC_JWT_SECRET`) are checked at startup by the service that
uses them.

### 1. SQLite Single-Node (Development/Testing)

Simplest setup - no external dependencies:

```bash
# Required: compose refuses to start without it
export FERRUM_ADMIN_JWT_SECRET="change-me-to-a-32-character-admin-secret"

# Start the single SQLite-backed gateway (naming the service enables its `sqlite` profile)
docker-compose up ferrum-sqlite
```

**Environment**:
- HTTP: http://localhost:8000
- Admin API: bound to loopback inside the container and **not published** by default, so it is not reachable from the host. To enable host access (dev) or serve it over TLS (prod), follow the admin-exposure note at the top of `docker-compose.yml`.

**Data**:
- SQLite database stored in `ferrum_data` volume
- Persists between container restarts

### 2. PostgreSQL Single-Node (Production-Ready)

Production-grade setup with managed PostgreSQL:

```bash
# Required: the stack refuses to start without these
export POSTGRES_PASSWORD="secure-password"
export FERRUM_ADMIN_JWT_SECRET="change-me-to-a-32-character-admin-secret"

# Start PostgreSQL + Ferrum Edge
docker-compose --profile postgres up ferrum-postgres
```

**Services Started**:
- `postgres` - PostgreSQL 16 database
- `ferrum-postgres` - Ferrum Edge instance

**Environment**:
- HTTP: http://localhost:8001
- Admin API: bound to loopback inside the container and **not published** by default (see the admin-exposure note at the top of `docker-compose.yml` to enable host access)
- PostgreSQL: reachable as `postgres:5432` on the compose network only (not published to the host)

**Database Initialization**:
- Tables auto-created on first startup
- Automatic fresh-database initialization from the frozen `V001` baseline; from 1.0.0 onward schema changes ship as forward migrations, and a database created by a 0.x release is rebuilt (see [database baselines and migrations](migrations.md))

### 3. MongoDB Single-Node (NoSQL Alternative)

```bash
# Required: there is no default MongoDB password. Use at least 32 characters from
# A-Z a-z 0-9 . _ ~ - (the gateway embeds it in its mongodb:// URL unescaped).
export MONGO_PASSWORD="$(openssl rand -hex 32)"
export FERRUM_ADMIN_JWT_SECRET="change-me-to-a-32-character-admin-secret"

# Start only the MongoDB services (they are not part of default startup)
docker-compose --profile mongodb up -d mongodb ferrum-mongodb

# Verify (the container's built-in HEALTHCHECK runs `ferrum-edge health` on
# loopback inside the pod; the admin port is not published to the host by default)
docker-compose --profile mongodb ps   # STATUS column shows healthy/unhealthy
```

**Environment**:
- HTTP: http://localhost:8004 (HTTPS 8447, admin 9446 when served; these do not collide with the CP/DP profile, so both profiles can run together)
- Admin API: bound to loopback inside the container and **not published** by default (see the admin-exposure note at the top of `docker-compose.yml` to enable host access)

Uses the `mongodb` and `ferrum-mongodb` services defined in `docker-compose.yml`. The Mongo container refuses to start with a missing, short, or non-URL-safe `MONGO_PASSWORD`, and port `27017` is not published to the host. `MONGO_PASSWORD` only seeds a new volume; to change the password of an existing volume (including one created with the old `dev-password-change-in-production` default), follow [the upgrade guide](upgrade_guide.md#development-compose-fixtures). See [docs/mongodb.md](mongodb.md) for the full MongoDB deployment guide including replica sets, primary-consistent reads, and managed service configuration.

**Key differences from SQL**:
- Indexes created automatically instead of SQL migrations
- Runtime config reads are primary-consistent; MongoDB `readPreference` is ignored by Ferrum's config store
- `FERRUM_DB_POOL_*` settings are ignored — MongoDB driver manages its own pool

### 4. CP/DP Distributed Mode (Horizontal Scaling)

Multi-node architecture with separate Control Plane and Data Planes:

```bash
# Set environment variables
export POSTGRES_PASSWORD="secure-password"
export FERRUM_ADMIN_JWT_SECRET="change-me-to-a-32-character-admin-secret"
export FERRUM_CP_DP_GRPC_JWT_SECRET="change-me-to-a-32-character-grpc-secret"

# Start the CP/DP services
docker-compose --profile cp-dp up
```

**Services Started**:
- `postgres` - Shared PostgreSQL database
- `ferrum-cp` - Control Plane (configuration authority)
- `ferrum-dp-1` - Data Plane node 1 (traffic handling)
- `ferrum-dp-2` - Data Plane node 2 (traffic handling)

**Port Mappings**:
- **Control Plane**:
  - Admin API: bound to loopback inside the container and **not published** by default (see the admin-exposure note at the top of `docker-compose.yml` to enable host access)
  - gRPC: localhost:50051 (published on host loopback only, because the demo runs it in plaintext; the data planes use the compose network)

- **Data Plane 1**: HTTP http://localhost:8002
- **Data Plane 2**: HTTP http://localhost:8003

The DPs' read-only Admin API binds to loopback inside each container and is not published.

**Architecture**:
```
┌─────────────────────────────────────┐
│         PostgreSQL Database         │
└──────────────┬──────────────────────┘
               │
        ┌──────▼──────┐
        │Control Plane│
        │ (CP gRPC)   │
        └──────┬──────┘
      ┌────────┴────────┐
      │                 │
  ┌───▼────┐       ┌───▼────┐
  │DP Node1│       │DP Node2│
  │(proxy) │       │(proxy) │
  └────────┘       └────────┘
```

**Traffic Flow**:
1. Client connects to DP node (load balanced)
2. DP requests config from CP
3. CP manages all proxies/consumers in PostgreSQL
4. Config changes reach the DPs after the CP's next database poll, not instantly: the CP polls soon after an admin write that it took itself, and every `FERRUM_DB_POLL_INTERVAL` seconds (default 30) for all other changes, and then broadcasts the accepted changes from that poll to the connected DPs of each affected namespace (see [Config Sync Flow](cp_dp_mode.md#config-sync-flow))
5. If CP unavailable, DPs continue with cached config

**Multi-CP failover**: For high availability, DPs can be configured with multiple CP URLs. Set `FERRUM_DP_CP_GRPC_URLS` to a comma-separated, priority-ordered list in the DP service environment. The DP automatically fails over to the next CP when the primary is unreachable. See [multi_region_ha.md](multi_region_ha.md) for multi-region deployment patterns.

## Configuration via Environment Variables

All Ferrum Edge configuration uses environment variables. See [configuration.md](configuration.md) for the complete environment variable reference.

### Essential Variables

```bash
# Operating mode (required)
FERRUM_MODE=database              # database, file, cp, dp, mesh, ...

# Logging
FERRUM_LOG_LEVEL=info            # error, warn, info, debug, trace

# Proxy listeners
FERRUM_PROXY_HTTP_PORT=8000
FERRUM_PROXY_HTTPS_PORT=8443
FERRUM_FRONTEND_TLS_CERT_PATH=/path/to/cert.pem
FERRUM_FRONTEND_TLS_KEY_PATH=/path/to/key.pem

# Admin API
FERRUM_ADMIN_HTTP_PORT=9000
FERRUM_ADMIN_HTTPS_PORT=9443
FERRUM_ADMIN_JWT_SECRET=change-me-to-a-32-character-admin-secret

# Database (for database/cp modes)
FERRUM_DB_TYPE=postgres           # postgres, mysql, sqlite, mongodb
FERRUM_DB_URL=postgres://user:pass@host/db
# For MongoDB: FERRUM_DB_URL=mongodb://user:pass@host:27017/ferrum
FERRUM_DB_POLL_INTERVAL=30

# Control Plane (for cp mode)
# Local demo plaintext on a Docker network. Production should use CP gRPC TLS
# and `https://` DP URLs instead.
FERRUM_CP_GRPC_LISTEN_ADDR=0.0.0.0:50051
FERRUM_CP_DP_GRPC_ALLOW_PLAINTEXT=true
FERRUM_CP_DP_GRPC_JWT_SECRET=change-me-to-a-32-character-grpc-secret

# Data Plane (for dp mode)
# Local demo plaintext on a Docker network. Production should use `https://`
# URLs plus CP gRPC TLS/CA settings.
FERRUM_DP_CP_GRPC_URLS=http://cp:50051
FERRUM_CP_DP_GRPC_ALLOW_PLAINTEXT=true
# For multi-CP failover:
# FERRUM_DP_CP_GRPC_URLS=https://cp1:50051,https://cp2:50051,https://cp3:50051
# FERRUM_DP_CP_FAILOVER_PRIMARY_RETRY_SECS=300
FERRUM_CP_DP_GRPC_JWT_SECRET=change-me-to-a-32-character-grpc-secret
```

> **Note**: Every published image family bakes `FERRUM_LOG_LEVEL=warn` as its
> default — the standard image built from `Dockerfile.release` and the `-ebpf` /
> `-ebpf-tools` images built from the root `Dockerfile` — so that startup
> operability warnings (FD soft-cap floor, plaintext-admin guard, pending plugin
> migrations, TLS expiry, capture degradation) are visible out of the box. A local
> `docker build -f Dockerfile .` therefore reproduces the published default.
> Override with `-e FERRUM_LOG_LEVEL=<level>` for quieter (`error`) or more
> verbose (`info`/`debug`/`trace`) logging.

### Variables the image presets

Every published image family presets two Ferrum settings in its environment:
`FERRUM_MODE=database` and `FERRUM_LOG_LEVEL=warn`. (The `-ebpf` images also set
`FERRUM_NODE_AGENT_BPF_ELF_PATH`.) Listener ports are not preset. They take the
binary defaults (`8000`, `8443`, `9000`, `9443`), so a port in `ferrum.conf`, a
`FERRUM_<PORT>_FILE` source and the node-agent rule for an inherited
`FERRUM_ADMIN_HTTPS_PORT` behave as documented.

**Upgrade note.** Images up to 1.1.1 preset `FERRUM_PROXY_HTTP_PORT`,
`FERRUM_PROXY_HTTPS_PORT`, `FERRUM_ADMIN_HTTP_PORT` and
`FERRUM_ADMIN_HTTPS_PORT`, which outranked a mounted settings file, so a port
key in that file was ignored. It now takes effect unless the container
environment sets the same key (`-e` still outranks the file). Before upgrading
a container whose settings file sets a port, make published ports (`-p`),
Service `targetPort`s and probes match the port the gateway will use; a `0` in
the file now disables that listener. The built-in `HEALTHCHECK` runs
`ferrum-edge health`, which reads `FERRUM_CONF_PATH` (or a default location:
`/app/ferrum.conf`, `/app/config/ferrum.conf`, `/etc/ferrum/ferrum.conf`) but
not a file passed to `run -s`. Select the settings file with `FERRUM_CONF_PATH`
instead of `run -s`, so the probe checks the same admin port the gateway
listens on.

A preset is a process-environment variable. It conflicts with a suffixed
source for the same key, and it outranks the same key in `ferrum.conf`:

| What you want | What happens with the preset | Do this instead |
|---|---|---|
| `FERRUM_MODE_FILE` / `FERRUM_LOG_LEVEL_FILE` (or `_VAULT` / `_AWS` / `_AZURE` / `_GCP`) | `Multiple secret sources configured for FERRUM_<KEY>` | Also pass `-e FERRUM_<KEY>=` (empty), which the resolver treats as unset |
| `FERRUM_MODE` or `FERRUM_LOG_LEVEL` in a mounted `ferrum.conf` | Ignored: the environment outranks the settings file | Pass `-e FERRUM_MODE=<mode>` (or `run --mode <mode>`, or an empty `-e FERRUM_MODE=` so the file's mode applies) and `-e FERRUM_LOG_LEVEL=<level>` |
| [File-mode inference](cli.md#mode-inference) from a spec path alone | Never happens: the container stays in `database` mode | Pass `-e FERRUM_MODE=file`, `run --mode file`, or an empty `-e FERRUM_MODE=` |

An empty `-e FERRUM_MODE=` configures no mode: it clears the conflict with a
suffixed source and lets the mode in `ferrum.conf` or
[file-mode inference](cli.md#mode-inference) apply. A whitespace-only value
also configures no mode but is still refused next to a suffixed source as two
sources. The same applies to `ferrum-edge validate` inside the image, for
example the [deployment check](hardening.md#verifying-a-deployment).

### Setting Variables in Docker

**Via `-e` flag**:
```bash
docker run -e FERRUM_LOG_LEVEL=debug ferrum-edge:latest
```

**Via `.env` file** (docker-compose):
```bash
# Create .env file
cat > .env << EOF
FERRUM_ADMIN_JWT_SECRET=change-me-to-a-32-character-admin-secret
POSTGRES_PASSWORD=pg-secret
EOF

docker-compose --profile postgres up ferrum-postgres
```

**Via environment substitution**:
```bash
export FERRUM_ADMIN_JWT_SECRET="change-me-to-a-32-character-admin-secret"
docker-compose up ferrum-sqlite
```

## Production Deployment Tips

### 1. Security

**Use Strong Secrets**:
```bash
# Generate secure random secrets
openssl rand -base64 32  # JWT secret
openssl rand -base64 32  # gRPC secret
```

**Use Docker Secrets** (Swarm/Kubernetes):
```yaml
services:
  ferrum-edge:
    secrets:
      - admin_jwt_secret
    environment:
      FERRUM_MODE: database
      FERRUM_DB_TYPE: postgres
      FERRUM_DB_URL: postgres://user:pass@postgres/ferrum
      FERRUM_ADMIN_JWT_SECRET_FILE: /run/secrets/admin_jwt_secret
secrets:
  admin_jwt_secret:
    external: true
```

Docker mounts an external `admin_jwt_secret` at `/run/secrets/admin_jwt_secret`,
but it does not populate `FERRUM_ADMIN_JWT_SECRET` from it. Point Ferrum at the
mounted file with `FERRUM_ADMIN_JWT_SECRET_FILE`, which resolves the
`FERRUM_ADMIN_JWT_SECRET` base key through the file secret backend. Do **not**
also set `FERRUM_ADMIN_JWT_SECRET` directly: the startup secret resolver accepts
only one source per base key and fails with a
`Multiple secret sources configured` error when both the `_FILE` reference and
the direct variable are present. In database mode the admin secret is required,
so the `_FILE` wiring above is what actually supplies it.

**Enable TLS**:
```bash
docker run \
  -e FERRUM_FRONTEND_TLS_CERT_PATH=/etc/ferrum/cert.pem \
  -e FERRUM_FRONTEND_TLS_KEY_PATH=/etc/ferrum/key.pem \
  -v /etc/ferrum:/etc/ferrum:ro \
  ferrum-edge:latest
```

### 2. Persistent Data

**Backup Volumes**:
```bash
# Backup database volume
docker run --rm -v ferrum_data:/data -v $(pwd):/backup \
  alpine tar czf /backup/ferrum_backup.tar.gz /data

# Restore from backup
docker run --rm -v ferrum_data:/data -v $(pwd):/backup \
  alpine tar xzf /backup/ferrum_backup.tar.gz -C /
```

**External Database**:
```bash
# Use managed database (AWS RDS, Azure Database, etc.)
FERRUM_DB_URL=postgres://user:pass@rds-endpoint.amazonaws.com/ferrum
```

### 3. Logging and Monitoring

**Structured JSON logs** are emitted on both streams, split by severity:
`WARN` and `ERROR` go to **stderr**, while `INFO`, `DEBUG`, and `TRACE` go to
**stdout**. Docker's log collection combines both streams, so ingest either or
both. The image defaults `FERRUM_LOG_LEVEL` to `warn`, so under the default
ordinary `INFO` diagnostics are filtered out and visible output appears only on
stderr. Bootstrap startup errors also write JSON to stderr. The `stdout_logging`
plugin writes JSON access records to stdout independently of `FERRUM_LOG_LEVEL`
(subject to the plugin being enabled and its configured access-log filters). Its
records are separate from the severity split above. Other plugins' destinations
and filtering depend on their implementation and configuration: for example,
`http_logging` posts transaction summaries to its configured endpoint, while
`transaction_debugger` emits DEBUG tracing that is gated by the active log
level.

```bash
# Raise verbosity from the image default (warn)
docker run -e FERRUM_LOG_LEVEL=info ferrum-edge:latest

# Ship logs to aggregator
docker run \
  --log-driver json-file \
  --log-opt max-size=10m \
  --log-opt max-file=10 \
  ferrum-edge:latest
```

**Prometheus Metrics**:
```bash
# Metrics available at Admin API (requires observability auth; from the host only
# when admin is bound non-loopback and its port is published — admin binds
# loopback by default, see the admin-exposure note in docker-compose.yml)
curl -H "Authorization: Bearer $TOKEN" http://localhost:9000/metrics
```

**Health Monitoring**:
```bash
# Container health check (automatic via ferrum-edge health subcommand)
docker ps
# HEALTHCHECK shows status

# Manual health endpoint (only when the admin port is published to the host;
# admin binds loopback by default — see the admin-exposure note in docker-compose.yml)
curl http://localhost:9000/health
# {"status": "ok"}
```

### 4. Resource Limits

**CPU and Memory**:
```bash
docker run \
  --cpus="2" \
  --memory="2g" \
  --memory-swap="2g" \
  ferrum-edge:latest
```

**In docker-compose.yml**:
```yaml
services:
  ferrum-edge:
    deploy:
      resources:
        limits:
          cpus: '2'
          memory: 2G
        reservations:
          cpus: '1'
          memory: 1G
```

### 5. Scaling

**Horizontal Scaling** (CP/DP Mode): the bundled `docker-compose.yml` defines two fixed DP services (`ferrum-dp-1`, `ferrum-dp-2`) with container names and host ports, so `--scale` does not apply to them. Add more DP services, or run DPs under an orchestrator such as Kubernetes.

**Load Balancing**:
```bash
# Using nginx as load balancer. nginx must join the Compose network that
# hosts ferrum-dp-1/ferrum-dp-2 so the upstream names below resolve (then
# port 8000 is the containers' in-network proxy port). The bundled
# docker-compose.yml declares `ferrum-network` without an explicit name, so
# Docker creates it as `<project>_ferrum-network`; find yours with
# `docker network ls | grep ferrum-network`.
docker run -d \
  --network <project>_ferrum-network \
  -p 80:80 \
  -v /path/to/nginx.conf:/etc/nginx/nginx.conf:ro \
  nginx:latest
```

**nginx.conf Example**: this is a complete file, not a fragment, because the
command above mounts it over the image's main `/etc/nginx/nginx.conf`, where
`upstream` and `server` must sit inside an `http` block. Check it with
`nginx -t` before starting the load balancer. The check resolves the upstream
names, so run it on the Compose network while the DP containers are up:
`docker run --rm --network <project>_ferrum-network -v /path/to/nginx.conf:/etc/nginx/nginx.conf:ro nginx:latest nginx -t`.

```nginx
events {}

http {
    upstream ferrum {
        server ferrum-dp-1:8000;
        server ferrum-dp-2:8000;
    }

    server {
        listen 80;
        location / {
            proxy_pass http://ferrum;
        }
    }
}
```

### 6. Graceful Shutdown

Docker sends SIGTERM to graceful shutdown:

```bash
# Attempts a bounded drain, then runs the rest of the shutdown sequence
# (transport pools, background tasks, audit/observability delivery, plugin
# finalizers). 80s covers the default worst-case budget (78s); adjust for
# your drain/pre-drain, observability, and finalizer settings — see
# graceful_shutdown.md#worst-case-budget-defaults.
docker stop --time=80 ferrum-edge
```

**In orchestration** (Kubernetes):

> **Note**: The distroless images have no shell, so a shell-based `preStop` sleep is not an option. Kubernetes 1.29+ ships a native `SleepAction` that needs no shell and works on distroless; it delays SIGTERM so Service endpoint removal can propagate before the accept loops close. `terminationGracePeriodSeconds` is measured from pod deletion and must cover the `preStop` sleep *plus* the full post-SIGTERM shutdown budget — see [graceful_shutdown.md](graceful_shutdown.md).

```yaml
terminationGracePeriodSeconds: 110
lifecycle:
  preStop:
    sleep:
      seconds: 30
```

### 7. Upgrade Strategy

**Rolling Updates** (docker-compose):
```bash
# Rebuild the gateway image from the updated source and pull the database image
docker-compose --profile cp-dp build
docker-compose --profile cp-dp pull postgres

# Restart one service with the new image (repeat per service)
docker-compose --profile cp-dp up -d --no-deps ferrum-dp-1
```

**Blue-Green Deployment**:
```bash
# Keep old and new versions running
docker-compose up -d ferrum-edge-v1
docker-compose up -d ferrum-edge-v2

# Switch load balancer when ready
# Remove old version
docker-compose rm ferrum-edge-v1
```

### 8. Backup and Recovery

**Automated Backups**:
```bash
#!/bin/bash
# backup.sh
docker exec ferrum-postgres-db pg_dump -U ferrum ferrum > backup.sql
gzip backup.sql
aws s3 cp backup.sql.gz s3://my-backups/$(date +%Y%m%d).sql.gz
```

**Restore from a Dump**:
```bash
# Restore PostgreSQL from backup.sql (gunzip it first if compressed).
# Compose prefixes volume names with the project name (by default the
# directory name); check `docker volume ls` for the exact name.
docker-compose --profile postgres down
docker volume rm <project>_postgres_data
docker-compose --profile postgres up -d postgres
docker exec -i ferrum-postgres-db psql -U ferrum ferrum < backup.sql
docker-compose --profile postgres up -d ferrum-postgres
```

## Docker Compose Commands

Every service belongs to a profile, so `up` needs the profile or the service
name; a bare `up` selects no services. To stop or remove one stack, name its
services: depending on the Compose version, `down` (with or without `--profile`)
can stop every stack in the project and `down -v` can delete every stack's
volumes. The SQLite stack is shown; for the others use their profile
(`postgres`, `mongodb`, `cp-dp`) and service names.

```bash
# Start services
docker-compose --profile sqlite up -d

# View logs
docker-compose logs -f ferrum-sqlite

# Stop services (containers and data are kept; start again with `up`)
docker-compose stop ferrum-sqlite

# Remove the containers, then the SQLite data volume by name
# (check `docker volume ls` for the project-prefixed name)
docker-compose rm -sf ferrum-sqlite
docker volume rm <project>_ferrum_data

# Restart a service
docker-compose restart ferrum-sqlite

# Check health (container HEALTHCHECK; admin port is not published by default)
docker-compose ps

# View resource usage
docker stats
```

## Troubleshooting

### Container Won't Start

**Check logs**:
```bash
docker logs ferrum-edge
```

**Common Issues**:
- Port already in use: Change `FERRUM_PROXY_HTTP_PORT` or stop conflicting service
- Database connection failed: Verify `FERRUM_DB_URL` and database accessibility
- Missing environment variables: Ensure required vars are set

### Permission Denied

The default gateway container runs as numeric UID/GID 65532. Fresh Docker
volumes mounted at `/data` inherit the correct ownership from the image. For
bind mounts, or existing volumes created with incompatible ownership, the
operator must repair storage permissions before starting the gateway:

```bash
# For a bind mount, create and fix the host directory before starting the container
sudo mkdir -p /path/to/volume
sudo chown -R 65532:65532 /path/to/volume
```

> **Note**: `docker exec` with shell commands is not available in distroless images. Fix permissions from the host or use an init container.

### Health Check Failing

```bash
# Debug health endpoint (only when the admin port is published to the host —
# admin binds loopback by default; distroless has no in-container curl, so use
# `docker compose ps` / the built-in HEALTHCHECK to check health otherwise)
curl -v http://localhost:9000/health

# Check Admin API JWT (only when the admin port is published to the host)
curl -H "Authorization: Bearer $TOKEN" http://localhost:9000/health

# Check Docker health status
docker inspect --format='{{.State.Health.Status}}' ferrum-edge
```

## See Also

- [Main README](../README.md) - Configuration and usage
- [CI/CD Documentation](ci_cd.md) - Automated releases
- [CP/DP Mode](cp_dp_mode.md) - Distributed architecture
