# Ferrum Edge Architecture

An overview of how the Ferrum Edge codebase is organized, for developers getting oriented before contributing.

## High-Level Architecture

Ferrum Edge is a high-performance edge proxy built in Rust that follows a modular, plugin-based architecture. It supports multiple operating modes and provides dynamic routing, authentication, authorization, and protocol translation capabilities.

```
┌─────────────────┐    ┌─────────────────┐    ┌─────────────────┐
│   Client Apps   │───▶│  Ferrum Edge │───▶│  Backend Services│
└─────────────────┘    └─────────────────┘    └─────────────────┘
                       │
                       ▼
              ┌─────────────────┐
              │   Admin API     │
              │   (Management)  │
              └─────────────────┘
```

## Project Structure

The directory trees below are representative excerpts; see the cited paths for the complete layout.

### **Core Application (`src/`)**

```
src/
├── main.rs                    # Binary entry point (jemalloc; includes gateway_entry.rs)
├── gateway_entry.rs           # Startup pipeline and mode dispatch (`run_gateway_cli()`)
├── cli.rs                     # CLI subcommands and flag → env overrides
├── startup.rs                 # Startup helpers (diagnostic sanitizing, start signals, SIGHUP disposition)
├── lib.rs                     # Library root with public API exports
├── overload.rs                # Overload manager and load shedding
├── circuit_breaker.rs         # Three-state circuit breaker (Closed/Open/Half-Open)
├── config_delta.rs            # Incremental config updates for CP/DP
├── connection_pool.rs         # HTTP client connection pooling with mTLS support
├── consumer_index.rs          # Consumer lookup index for auth plugins
├── health_check.rs            # Active and passive backend health checking
├── load_balancer.rs           # Load balancing (seven algorithms; see docs/load_balancing.md)
├── plugin_cache.rs            # Plugin configuration cache with atomic updates
├── retry.rs                   # Retry logic with backoff strategies
├── router_cache.rs            # Pre-sorted route table with bounded path cache
├── admin/                     # Admin API for configuration management
│   ├── mod.rs                 # Admin API routes and handlers
│   └── jwt_auth.rs            # JWT authentication for Admin API
├── config/                    # Configuration management
│   ├── mod.rs                 # Configuration module exports
│   ├── conf_file.rs           # File configuration helpers
│   ├── config_backup.rs       # Config backup support for startup failover
│   ├── config_migration.rs    # Config version migrations
│   ├── db_loader.rs           # Database configuration loading and polling
│   ├── env_config.rs          # Environment variable configuration
│   ├── file_loader.rs         # YAML/JSON file configuration loading
│   ├── pool_config.rs         # Connection pool configuration
│   ├── types.rs               # Core data structures (Proxy, Consumer, Plugin)
│   └── migrations/            # SQL schema migrations
│       ├── mod.rs             # Migration registry
│       └── v001_initial_schema.rs  # Initial database schema
├── dns/                       # DNS resolution and caching
│   └── mod.rs                 # DnsCache (TTL, stale-while-revalidate, background refresh) and DnsCacheResolver
├── dtls/                      # DTLS support (frontend termination, backend origination)
│   └── mod.rs                 # DTLS certificate helpers
├── grpc/                      # gRPC CP/DP communication
│   ├── mod.rs
│   ├── cp_server.rs           # Control Plane gRPC server
│   └── dp_client.rs           # Data Plane gRPC client
├── http3/                     # HTTP/3 (QUIC) support
│   ├── mod.rs
│   ├── client.rs              # HTTP/3 client connections
│   ├── config.rs              # HTTP/3 configuration
│   └── server.rs              # HTTP/3 server listener
├── modes/                     # Operating modes
│   ├── mod.rs
│   ├── control_plane.rs       # Control Plane mode
│   ├── data_plane.rs          # Data Plane mode
│   ├── database.rs            # Database mode
│   ├── file.rs                # File mode
│   ├── injector.rs            # Kubernetes sidecar injector webhook
│   ├── mesh/                  # Service-mesh data plane
│   ├── migrate.rs             # Database migration mode
│   └── node_agent.rs          # Per-node eBPF capture manager
├── plugins/                   # Plugin system (80+ built-in plugins)
│   ├── mod.rs                 # Plugin framework, registry, and priority constants
│   ├── access_control.rs      # Consumer-based authorization
│   ├── basic_auth.rs          # HTTP Basic auth with HMAC-SHA256 password hashes
│   ├── body_validator.rs      # JSON/XML request body validation
│   ├── bot_detection.rs       # Bot detection and mitigation
│   ├── correlation_id.rs      # Correlation ID generation and propagation
│   ├── cors.rs                # Cross-Origin Resource Sharing
│   ├── graphql.rs             # GraphQL query validation and rate limiting
│   ├── hmac_auth.rs           # HMAC authentication
│   ├── http_logging.rs        # HTTP endpoint logging
│   ├── ip_restriction.rs      # IP-based access control
│   ├── jwks_auth.rs           # JWKS multi-provider JWT validation
│   ├── jwt_auth.rs            # HS256 JWT authentication
│   ├── key_auth.rs            # API key authentication
│   ├── loki_logging.rs        # Loki push API logging with batched label-based streams
│   ├── mtls_auth.rs           # Mutual TLS client certificate authentication
│   ├── otel_tracing.rs        # OpenTelemetry distributed tracing
│   ├── prometheus_metrics.rs  # Prometheus metrics export
│   ├── rate_limiting.rs       # Local and Redis-backed rate limiting
│   ├── request_termination.rs # Early response / request termination
│   ├── request_transformer.rs # Header/query modification
│   ├── response_caching.rs    # Response caching
│   ├── response_transformer.rs # Response header modification
│   ├── stdout_logging.rs      # JSON transaction logging to stdout via the non-blocking writer
│   ├── transaction_debugger.rs # Verbose request/response diagnostics (tracing::debug on transaction_debug target)
│   └── utils/                 # Shared plugin helpers
│       ├── mod.rs
│       ├── body_transform.rs  # Request/response body transformation
│       ├── http_client.rs     # Shared HTTP client for plugin outbound calls
│       ├── jwks_cache.rs      # Global shared JWKS key store cache
│       └── jwks_store.rs      # JWKS key store with background refresh
├── proxy/                     # Proxy request handling
│   ├── mod.rs                 # ProxyState, handle_proxy_request, URL building
│   ├── body.rs                # ProxyBody sum type (Full/Tracked) for response streaming
│   ├── client_ip.rs           # Trusted proxy / X-Forwarded-For client IP resolution
│   ├── grpc_proxy.rs          # gRPC reverse proxy with HTTP/2 and trailer support
│   ├── http2_pool.rs          # HTTP/2 connection pooling
│   ├── stream_listener.rs     # Stream listener lifecycle manager (reconcile on config reload)
│   ├── tcp_proxy.rs           # Raw TCP stream proxy with TLS termination/origination
│   └── udp_proxy.rs           # UDP datagram proxy with per-client session tracking, DTLS
├── secrets/                   # Secret management providers
│   ├── mod.rs                 # Secret resolution orchestration
│   ├── aws.rs                 # AWS Secrets Manager provider
│   ├── azure.rs               # Azure Key Vault provider
│   ├── file.rs                # File-based secret provider
│   ├── gcp.rs                 # GCP Secret Manager provider
│   ├── registry.rs            # Suffix matching, conflict detection, startup ordering
│   └── vault.rs               # HashiCorp Vault provider
├── service_discovery/         # Dynamic upstream discovery
│   ├── mod.rs                 # Service discovery orchestrator
│   ├── consul.rs              # Consul provider
│   ├── dns_sd.rs              # DNS-SD provider
│   ├── kubernetes.rs          # Kubernetes provider
│   └── mesh.rs                # Ferrum mesh provider
└── tls/
    └── mod.rs                 # TLS configuration with advanced hardening
```

### **Tests (`tests/`)**

```
tests/
├── README.md                           # Test suite documentation
├── config.yaml                         # Test configuration fixture
├── certs/                              # TLS certificates for testing
├── fixtures/                           # RSA key fixtures for auth plugin tests
├── scripts/                            # Test setup scripts (e.g., DB TLS)
│
├── unit_tests.rs                       # Unit target: config, admin, TLS, identity, secrets, CLI
├── unit_plugins_a_tests.rs             # Unit target: plugin tests a–j
├── unit_plugins_b_tests.rs             # Unit target: plugin tests k–z
├── unit_gateway_core_tests.rs          # Unit target: core runtime
├── unit/                               # Unit tests by component
│   ├── plugins/                        # Plugin tests
│   ├── config/                         # Configuration parsing tests
│   ├── admin/                          # Admin API tests
│   ├── gateway_core/                   # Core data structure tests
│   └── secrets/                        # Secret provider tests
│
├── integration_tests.rs                # Entry point: integration test crate
├── integration/                        # Integration tests (mTLS, connection pool, gRPC, HTTP/3, admin API)
│
├── functional_tests.rs                 # Entry point: functional test crate
├── functional/                         # End-to-end functional tests
│
├── conformance_tests.rs                # Entry point: Istio/xDS/Gateway API conformance
├── conformance/
│
└── performance/                        # Performance/load testing (separate crate)
    └── multi_protocol/                 # Multi-protocol benchmark suite
```

### **Documentation (`docs/`)**

See the [documentation index](docs/README.md), which lists every document under `docs/` grouped by audience.

## Core Components

### **1. Configuration System (`src/config/`)**

The configuration system provides flexible configuration management through multiple sources:

- **`env_config.rs`**: Environment variable parsing and validation
- **`pool_config.rs`**: Connection pool settings with global defaults and proxy overrides
- **`types.rs`**: Core data structures including `Proxy`, `Consumer`, and `Plugin` definitions
- **`conf_file.rs`**: File configuration helpers
- **`config_backup.rs`**: Config backup support for startup failover when the data source is unreachable
- **`config_migration.rs`**: Config version migrations for schema evolution
- **`db_loader.rs`**: Database configuration loading with incremental polling

**Key Features**:
- Environment variable configuration for all settings
- YAML/JSON file configuration support
- Per-proxy configuration overrides
- Configuration validation and defaults
- Config backup for startup failover (`FERRUM_DB_CONFIG_BACKUP_PATH`)

### **2. Proxy Engine (`src/proxy/` + `src/router_cache.rs` + `src/plugin_cache.rs` + `src/consumer_index.rs`)**

The proxy engine handles all request routing and processing with **consistent security for HTTP and WebSocket**:

**Key Features**:
- **Router cache** with pre-sorted route table and bounded path lookup cache with frequency-aware (Count-Min Sketch) sampled eviction (`src/router_cache.rs`)
- Longest prefix match routing with O(1) cache hits for repeated paths
- Route table rebuilt atomically via ArcSwap on config changes — never on the hot request path
- **Plugin cache** returns `Arc<Vec<...>>` for zero-allocation per-request plugin retrieval; pre-computes response body buffering requirements per proxy to avoid per-request iteration (`src/plugin_cache.rs`)
- **Consumer index** with separate per-credential-type HashMaps for allocation-free O(1) auth lookups (`src/consumer_index.rs`)
- **Load balancer cache** with pre-computed target keys and O(1) upstream index (`src/load_balancer.rs`)
- Protocol translation (HTTP ↔ WebSocket)
- HTTP/1.1 and HTTP/2 inbound support (auto-negotiated via ALPN on TLS connections)
- Request/response transformation
- **Unified plugin pipeline** for HTTP and WebSocket requests
- **Full authentication and authorization** for WebSocket connections
- **Rate limiting** applies to WebSocket connections
- **Complete logging** of WebSocket connections
- **TCP keepalive** on inbound connections (60s interval) for stale client detection
- **Configurable response body mode** — per-proxy `response_body_mode` (stream/buffer); plugins can force buffering via `requires_response_body_buffering()`
- **TCP/UDP stream proxying** with TLS termination/origination and DTLS support (`src/proxy/tcp_proxy.rs`, `src/proxy/udp_proxy.rs`)
- **Stream listener lifecycle management** — reconciles TCP/UDP listeners on config reload (`src/proxy/stream_listener.rs`)
- **HTTP/2 connection pooling** for dedicated HTTP/2 backend connections (`src/proxy/http2_pool.rs`)

**Security Model**:
- **WebSocket requests** go through the same plugin pipeline as HTTP requests
- **Authentication plugins** (key_auth, jwt_auth, mtls_auth, etc.) protect WebSocket endpoints
- **Authorization plugins** (`access_control`) enforce consumer authorization on WebSocket connections
- **Pre-auth IP plugins** (`ip_restriction`) enforce IP/CIDR restrictions on WebSocket connections
- **Rate limiting plugins** prevent WebSocket connection abuse
- **Logging plugins** provide complete audit trail for WebSocket connections

### **3. Frontend TLS (`src/tls/mod.rs`)**

TLS configuration for client connections with optional mutual authentication:

**Key Features**:
- HTTP/HTTPS dual-mode operation
- **ALPN protocol advertisement** (`h2` and `http/1.1`) enabling HTTP/2 on TLS connections
- Server certificate presentation for HTTPS
- Optional client certificate verification for mTLS
- Global environment variable configuration
- Support for all operating modes

**TLS Modes**:
- **HTTP**: Plain text connections on dedicated port (default 8000)
- **HTTPS**: Encrypted connections with server authentication on dedicated port (default 8443)
- **mTLS**: Encrypted connections with mutual authentication on HTTPS port
- **No-Verify Mode**: Testing mode with disabled certificate verification

**Listener Architecture**:
- **Separate HTTP and HTTPS listeners** for clear protocol separation
- **HTTP listener**: Enabled by default; `FERRUM_PROXY_HTTP_PORT=0` disables plaintext proxy traffic
- **HTTPS listener**: Enabled only when TLS certificates are configured and `FERRUM_PROXY_HTTPS_PORT` is non-zero
- **No protocol conflicts**: Each listener handles its protocol exclusively
- **Standard port conventions**: HTTP (8000), HTTPS (8443), both configurable

### **3.1 Admin API Listeners (`src/admin/mod.rs`)**

Separate HTTP and HTTPS listeners for the Admin API with enhanced TLS support:

**Key Features**:
- **Separate Admin Listeners**: Independent from proxy listeners
- **Admin HTTP**: Enabled by default on loopback (`FERRUM_ADMIN_BIND_ADDRESS`, default `127.0.0.1`) port 9000 (`FERRUM_ADMIN_HTTP_PORT`); set port `0` to disable plaintext admin
- **Admin HTTPS**: Enabled when admin TLS certificates are configured on port 9443 (configurable)
- **Safe-by-default bind**: In writable `database`/`cp` modes, a non-loopback plaintext admin bind without `FERRUM_ADMIN_ALLOWED_CIDRS` is a hard startup error unless `FERRUM_ALLOW_INSECURE_ADMIN_HTTP=true` (dev only)
- **Admin mTLS**: Client certificate verification for admin access
- **JWT Authentication**: Required for management routes on both HTTP and HTTPS. `/live` is minimal and unauthenticated; `/health`, `/status`, and `/overload` expose only coarse unauthenticated state, while `/metrics` and detailed diagnostics require observability authorization
- **No-Verify Mode**: Testing mode for admin API TLS

**Admin Listener Architecture**:
- **Admin bind address**: `FERRUM_ADMIN_BIND_ADDRESS` (default `127.0.0.1`)
- **Admin HTTP Listener**: `FERRUM_ADMIN_HTTP_PORT` (default 9000; `0` disables plaintext)
- **Admin HTTPS Listener**: `FERRUM_ADMIN_HTTPS_PORT` (default 9443)
- **Admin TLS Certificates**: `FERRUM_ADMIN_TLS_CERT_PATH`, `FERRUM_ADMIN_TLS_KEY_PATH`
- **Admin Client CA Bundle**: `FERRUM_ADMIN_TLS_CLIENT_CA_BUNDLE_PATH` for mTLS
- **Admin No-Verify**: `FERRUM_ADMIN_TLS_NO_VERIFY` for testing

**Operating Mode Support**:
- **Database Mode**: Full admin API with HTTP/HTTPS/mTLS (reads fall back to cached config if DB is offline)
- **Control Plane Mode**: Full admin API with HTTP/HTTPS/mTLS (reads fall back to cached config if DB is offline)
- **File Mode**: Read-only admin API served from cached config
- **Data Plane Mode**: Read-only admin API served from cached config (writes return 403)

### **3.2 HTTP/3 (QUIC) (`src/http3/`)**

Optional HTTP/3 listener using QUIC transport, enabled via `FERRUM_ENABLE_HTTP3=true`:

**Key Features**:
- QUIC-based transport with TLS 1.3 (mandatory per spec)
- Shares the HTTPS port with HTTP/1.1 and HTTP/2 listeners
- Configurable idle timeout and max concurrent streams
- **0-RTT early data** — disabled by default. HTTP/3 can opt in via `FERRUM_TLS_EARLY_DATA_METHODS` (method allowlist; non-GET methods log replay-risk warnings). The allowlist is enforced when each request is admitted: disallowed early requests receive `425 Too Early`, while allowed 0-RTT requests forward `Early-Data: 1` to backends. HTTPS/HTTP/1.1 and HTTP/2 frontends keep 0-RTT disabled even when the env var is set (tokio-rustls cannot expose per-request early-data state)

### **4. Load Balancer & Health Checks (`src/load_balancer.rs`, `src/health_check.rs`)**

Distributes traffic across multiple backend targets within an upstream group:

**Key Features**:
- Seven algorithms: round robin, weighted round robin (smooth WRR), least connections, least latency, consistent hashing (150 vnodes), random, and passthrough (mesh original-destination; falls back to round robin elsewhere)
- Atomic rebuild on config changes — no requests dropped during reconfiguration
- Active health checks (periodic HTTP, TCP, UDP, or gRPC probes) and passive health checks (response monitoring)
- Passive recovery timer (`healthy_after_seconds`) for automatic target restoration
- Connection errors always count as passive health check failures
- All-unhealthy fallback: routes to all targets rather than returning errors
- `TargetSelection` carries `is_fallback` flag for downstream observability
- Client-facing headers: `X-Gateway-Error` (connection_failure | backend_timeout | request_timeout | backend_error | circuit_breaker_open | overload | config_stale | concurrency_limit | loop_detected) and `X-Gateway-Upstream-Status: degraded`
- See [docs/load_balancing.md](docs/load_balancing.md) for full configuration reference

### **4.1 Connection Pool (`src/connection_pool.rs`)**

High-performance HTTP client connection pooling with backend mTLS support:

**Key Features**:
- Connection reuse and keep-alive with per-proxy pool keys
- Lock-free cleanup using `AtomicU64` epoch timestamps (avoids deadlock with DashMap)
- HTTP/2 negotiated via ALPN on HTTPS (no forced h2c cleartext mode)
- TCP keepalive only when `enable_http_keep_alive` is true
- Backend mTLS authentication with client certificates
- Custom CA bundle support for server certificate verification
- No-Verify mode for testing environments (`FERRUM_TLS_NO_VERIFY`)
- Per-proxy connection configuration overrides
- Transparent DNS cache integration via `DnsCacheResolver` — cached and stale-while-revalidate hits avoid DNS on the request path; a cache miss is resolved in the foreground (awaited) before dispatch
- Connection statistics and monitoring

### **5. Plugin System (`src/plugins/`)**

Extensible plugin architecture for authentication, authorization, and transformations:

**Plugin categories** (representative — see [docs/plugins.md](docs/plugins.md) for the full set of 80+ built-in plugins):
- **Authentication**: `jwks_auth`, `jwt_auth`, `key_auth`, `basic_auth`, `hmac_auth`, `mtls_auth`, `ldap_auth`, `oauth2_introspection`, `oidc_relying_party`
- **Authorization**: `access_control`, `ip_restriction`
- **Security**: `cors`, `bot_detection`
- **Rate Limiting**: `rate_limiting`
- **Transformation**: `request_transformer`, `response_transformer`, `request_termination`, `body_validator`, `graphql`
- **Caching**: `response_caching`
- **Observability**: `stdout_logging`, `http_logging`, `tcp_logging`, `loki_logging`, `transaction_debugger`, `correlation_id`, `prometheus_metrics`, `otel_tracing`

**Plugin Lifecycle** (HTTP family; each phase runs matching plugins in priority order, lower number first):
1. **Request phase**: `on_request_received` → `authenticate` → `authorize` → `before_proxy` (plus request-body hooks and backend admission)
2. **Response phase**: `after_proxy` → response-body hooks (`on_response_body`, `on_final_response_body`)
3. **Logging**: `log` with the completed transaction summary

Stream, WebSocket, and UDP traffic use their own hooks (`on_stream_connect` / `on_stream_disconnect`, `on_ws_frame`, `on_udp_datagram`). See [docs/plugin_execution_order.md](docs/plugin_execution_order.md).

### **6. Admin API (`src/admin/`)**

RESTful API for dynamic configuration management:

**Endpoints** (representative — see [docs/admin_api.md](docs/admin_api.md) and [openapi.yaml](openapi.yaml)):
- `/proxies`, `/consumers`, `/upstreams` - CRUD
- `/plugins` (available plugin names) and `/plugins/config` - plugin configuration CRUD
- `/live`, `/health`, `/status`, `/overload`, `/metrics` - probes and observability
- `/backup`, `/restore`, `/batch` - backup/restore and batch operations
- JWT-based authentication and authorization

### **7. Operating Modes (`src/modes/`)**

Ferrum supports eight operating modes. The five core modes (Database, File, Control Plane, Data Plane, Migrate) are detailed below; the mesh-family modes — Mesh, Injector, Node Agent — are documented in `docs/mesh.md` and `docs/node_agent.md`:

#### **Database Mode (`database.rs`)**
- Single gateway instance with database storage
- Periodic configuration polling with incremental updates
- Full admin API included
- **Use Case**: Small to medium deployments

#### **File Mode (`file.rs`)**
- Configuration from local YAML/JSON files
- SIGHUP-based reloading (Unix only)
- Read-only admin API
- **Use Case**: Development, immutable infrastructure

#### **Control Plane Mode (`control_plane.rs`)**
- Centralized configuration management
- Database integration with incremental polling
- gRPC configuration distribution to Data Planes
- No proxy traffic handling
- **Use Case**: Distributed deployments

#### **Data Plane Mode (`data_plane.rs`)**
- Proxy traffic only
- gRPC configuration from Control Plane
- Read-only admin API served from cached config
- **Use Case**: Scalable traffic processing

#### **Migrate Mode (`migrate.rs`)**
- Runs database schema migrations then exits
- **Use Case**: CI/CD deployment pipelines

### **7.1 Data Source Resiliency**

The gateway keeps serving from an in-memory configuration cache when its data source is temporarily unavailable. Database, file, and Control Plane modes can continue indefinitely with last-known-good config; **Data Plane mode is bounded** — once every Control Plane is lost and the last applied snapshot ages past `FERRUM_DP_CONFIG_MAX_STALE_SECONDS` (default 3600), the DP becomes unready and refuses new traffic by default. Configuration is loaded into memory once and all request-path operations use that cache — no per-request database or file access.

#### **How It Works**

All modes store the active configuration in an `ArcSwap<GatewayConfig>` — a lock-free, atomically-swappable smart pointer. Every proxy request reads from this in-memory cache, never from the data source directly. Background tasks periodically attempt to refresh the config from the source. In database, file, and CP modes a refresh failure only produces a log warning and never affects request handling; in DP mode reconnects and CP failover preserve serving until total CP authority loss reaches the configured stale bound (see [docs/cp_dp_mode.md](docs/cp_dp_mode.md#bounded-last-known-good-configuration-age)).

#### **Failure Behavior by Mode**

| Mode | Data Source | On Source Failure |
|------|------------|-------------------|
| **File** | YAML/JSON file | Config loaded once at startup. File can be deleted/corrupted afterward with zero impact. SIGHUP reload gracefully falls back to previous config on parse errors. |
| **Database** | SQL database | Polling loop logs a warning and continues with cached config. Gateway serves traffic indefinitely with stale config until DB recovers. If `FERRUM_DB_FAILOVER_URLS` is configured, failover URLs are tried in order before marking the DB as unavailable. If `FERRUM_DB_READ_REPLICA_URL` is configured, eligible admin-only reads are offloaded to the replica (falling back to primary if the replica is unreachable); runtime config polling always uses the primary. |
| **Control Plane** | SQL database | Polling loop logs a warning. Does not broadcast stale updates to Data Planes. DPs retain their last known config. Admin API reads fall back to the in-memory cached config. |
| **Data Plane** | Control Plane (gRPC) | Priority-ordered multi-CP failover (`FERRUM_DP_CP_GRPC_URLS`) with jittered exponential backoff (1s → 30s cap, ±25% jitter) between reconnect attempts. Serves the last **applied** snapshot while at least one CP remains authoritative or during intentional failover/reconnect handoffs. When **every** CP is lost and that snapshot reaches `FERRUM_DP_CONFIG_MAX_STALE_SECONDS` (default 3600; `0` disables the bound as an explicit unsafe opt-in), readiness degrades (`/health` `ready: false`) and, under the default `FERRUM_DP_CONFIG_STALE_ACTION=fail_closed`, new HTTP/TCP/UDP/DTLS admissions are refused while in-flight work drains. `readiness_only` degrades readiness without blocking new traffic. Admin API reads served from cached config with `X-Data-Source: cached` header. See [docs/cp_dp_mode.md](docs/cp_dp_mode.md#bounded-last-known-good-configuration-age). |

#### **Admin API Resilience**

Admin API read endpoints (GET proxies, consumers, plugin configs) use a two-tier strategy:
1. **Primary**: Query the database for fresh data
2. **Fallback**: If the database is unavailable (or not configured, as in DP mode), serve from the in-memory cached config

Fallback responses include an `X-Data-Source: cached` header so callers can detect stale data. Write operations (POST/PUT/DELETE) require a live database and will return `503 Service Unavailable` if the database is offline — there is no way to safely write without a data store.

Authenticated `/health` detail reports `cached_config` status including availability, `loaded_at` timestamp, and proxy/consumer counts, providing operational visibility during outages. Unauthenticated probes receive only `status` and `ready`.

### **8. DNS System (`src/dns/`)**

Async DNS resolution with caching designed to keep lookups off the hot request path:

**Key Features**:
- In-memory `DashMap` caching with configurable TTL
- **Startup warmup** — resolves all proxy backend, upstream target, and plugin endpoint hostnames (deduplicated) before accepting requests
- **Background refresh** — proactively re-resolves entries at a configurable TTL threshold (default 90%, `FERRUM_DNS_REFRESH_THRESHOLD_PERCENT`) before expiration
- **`DnsCacheResolver`** — custom `reqwest::dns::Resolve` implementation that routes all HTTP client DNS lookups (proxy backends, health checks, and plugin outbound calls) through the cache, keeping DNS off the hot request path
- Static DNS overrides (global and per-proxy)
- Per-proxy DNS configuration and TTL overrides
- Graceful degradation on resolution failures

### **9. Service Discovery (`src/service_discovery/`)**

Dynamic upstream target discovery from external registries:

- **DNS-SD** (`dns_sd.rs`) — SRV record-based discovery; retains up to the eight lowest admissible RFC 2782 priority tiers (after discarding `.` / port 0 and deduplicating), subject to the per-upstream target cap, and the load balancer selects the lowest HEALTHY tier among retained targets at request time
- **Kubernetes** (`kubernetes.rs`) — Kubernetes API-based endpoint discovery
- **Consul** (`consul.rs`) — Consul service catalog discovery
- **Ferrum Mesh** (`mesh.rs`) — CP-delivered mesh service/workload discovery

Discovered targets are merged with static upstream targets and fed into the load balancer.

### **10. Secrets Management (`src/secrets/`)**

Pluggable secret resolution for configuration values. The registry (`registry.rs`) matches the variable suffix (such as `_FILE` or `_VAULT`) to a provider and rejects conflicting sources; a plain environment variable needs no provider:

- **File** (`file.rs`) — resolve secrets from files on disk
- **AWS Secrets Manager** (`aws.rs`) — resolve secrets from AWS
- **Azure Key Vault** (`azure.rs`) — resolve secrets from Azure
- **GCP Secret Manager** (`gcp.rs`) — resolve secrets from GCP
- **HashiCorp Vault** (`vault.rs`) — resolve secrets from Vault

### **11. Circuit Breaker (`src/circuit_breaker.rs`)**

Three-state circuit breaker pattern (Closed/Open/Half-Open) to prevent cascading failures. Configurable failure and success thresholds, timeout for Open-to-Half-Open transitions, and max probe requests in Half-Open state.

### **12. Retry Logic (`src/retry.rs`)**

Configurable retry logic with backoff strategies:

- Distinguishes TCP/connection-level failures from HTTP status failures
- Fixed and exponential backoff strategies
- Configurable retryable methods and status codes

## Performance & Scalability

The gateway is designed to scale to **10,000+ proxy/consumer resources** and **30,000+ plugin configurations** with minimal per-request overhead. All hot-path data structures use lock-free reads and pre-computed indexes.

### **Per-Request Data Structure Complexity**

| Component | Lookup | Lock Type | Notes |
|-----------|--------|-----------|-------|
| Route matching | O(1) cache hit / O(routes) fallback | Lock-free ArcSwap | DashMap path cache with frequency-aware sampled eviction |
| Plugin lookup | O(1) HashMap | Lock-free ArcSwap | Returns `Arc<Vec<...>>` — zero Vec allocation per request; buffering flag pre-computed |
| Consumer auth | O(1) per credential type | Lock-free ArcSwap | Separate indexes per type (no format!() allocation) |
| Upstream lookup | O(1) HashMap | Lock-free ArcSwap | Pre-built index avoids linear scan |
| Load balancer | O(1) round-robin / O(log n) consistent hash | Lock-free ArcSwap | Pre-computed target keys avoid format!() per request |
| Circuit breaker | O(1) atomic loads | Lock-free DashMap | |
| Health check state | O(1) DashMap | Lock-free DashMap | |

### **Key Design Decisions for Scale**

- **ArcSwap everywhere**: Config updates are atomic pointer swaps. Readers never block, even during config reload with 10k+ resources.
- **Pre-computed indexes**: Plugin configs are indexed by `proxy_id` at build time (O(P+C) rebuild instead of O(P×C)). Consumer credentials are split into separate HashMaps per type. Load balancer target keys are pre-computed strings.
- **Zero per-request allocation in plugin lookup**: `PluginCache::get_plugins()` returns `Arc<Vec<Arc<dyn Plugin>>>` — a single Arc clone, not N Arc clones + Vec allocation. Response body buffering requirements and Alt-Svc headers are pre-computed at config load time to eliminate per-request `format!()` and `.any()` iterator overhead.
- **Bounded sampled cache eviction**: when full, RouterCache samples a bounded set of candidates and evicts the least frequently used (Count-Min Sketch) instead of clearing the whole cache, so eviction stays O(sample size) and avoids thundering-herd O(routes) rescans.
- **No locks on the hot path**: All request-path reads use `ArcSwap::load()` (lock-free) or `DashMap` (per-bucket sharded locks). No `Mutex` or `RwLock` in the request pipeline.

### **Config Rebuild Performance**

When configuration changes (database poll, SIGHUP, or gRPC push), all caches are rebuilt atomically off the hot path:

| Cache | Rebuild Complexity | Notes |
|-------|-------------------|-------|
| RouterCache | O(n log n) sort | Pre-sorted by listen_path length |
| PluginCache | O(P + C) | Plugin configs pre-indexed by proxy_id |
| ConsumerIndex | O(consumers × credentials) | ~3-5 index entries per consumer |
| LoadBalancerCache | O(upstreams × targets) | Pre-computes target keys and hash rings |

In-flight requests continue using the previous config snapshot via Arc reference counting — zero disruption during reload.

## Request Flow

### **HTTP Request Processing**

```
1. Client Request (TCP keepalive set on accept)
   ↓
2. TLS Termination + ALPN negotiation (HTTP/1.1 or HTTP/2)
   ↓
3. Router Cache Lookup (O(1) cache hit or pre-sorted prefix scan)
   ↓
4. Request Plugin Phases (on_request_received → authenticate → authorize → before_proxy)
   ↓
5. Load Balancer Target Selection (if upstream configured)
   ↓
6. Connection Pool (get/create client per proxy key, DNS via cache)
   ↓
7. Backend Request (with mTLS if configured, retry on failure)
   ↓
8. Health Check Reporting (passive: record success/failure)
   ↓
9. Response Processing (stream or buffer based on response_body_mode)
   ↓
10. Response Plugin Phases (after_proxy → response-body hooks), then log
   ↓
11. Client Response
```

### **WebSocket Request Processing**

All WebSocket connections go through the configured, protocol-applicable request admission phases — there is no unauthenticated bypass path. Rate limiting is phase-dependent: IP limits charge in `on_request_received` (before authentication), while consumer/SPIFFE limits charge in authorization. The backend upgrade is performed only after those admission phases have executed successfully, and the successful handshake summary is logged only after the backend is verified and its status recorded.

```
1. WebSocket Upgrade Request
   ↓
2. Route Matching
   ↓
3. Configured, protocol-applicable request admission phases
   (on_request_received, incl. IP rate limit → auth → authz,
    incl. consumer/SPIFFE rate limit)
   ↓
4. Connection Pool (with mTLS)
   ↓
5. Backend WebSocket Upgrade and verification (status recorded)
   ↓
6. Successful handshake logging
   ↓
7. Bidirectional Proxying
```

## Configuration Hierarchy

Configuration follows a clear priority order:

1. **Proxy-specific configuration** (highest priority)
2. **Global environment variables**
3. **Default values** (lowest priority)

Example for mTLS:
```yaml
# Proxy-specific (highest priority)
proxies:
  - id: "api"
    backend_tls_client_cert_path: "/path/to/proxy-cert.pem"
    backend_tls_client_key_path: "/path/to/proxy-key.pem"
```

```bash
# Global environment variables (fallback)
export FERRUM_TLS_CA_BUNDLE_PATH="/path/to/ca-bundle.pem"
export FERRUM_BACKEND_TLS_CLIENT_CERT_PATH="/path/to/global-cert.pem"
export FERRUM_BACKEND_TLS_CLIENT_KEY_PATH="/path/to/global-key.pem"
```

## Testing Strategy

The project uses comprehensive testing at multiple levels:

### **Unit Tests**
- Primary test suites live under `tests/` (unit, integration, functional, conformance, performance)
- Some `src/` modules also include inline `#[cfg(test)]` modules (e.g. `overload.rs`, `load_balancer.rs`, `cli.rs`); new coverage should prefer external tests under `tests/` per project policy
- Test individual functions and modules
- Fast execution with minimal dependencies

### **Integration Tests**
- Located in `tests/` directory alongside unit tests
- Test component interactions
- Include end-to-end scenarios (e.g., router cache → URL mapping → backend URL)

### **Plugin Testing**
- `tests/unit/plugins/plugin_utils.rs` provides shared test utilities
- Each plugin has dedicated test files
- Test plugin lifecycle and configuration

### **Performance Testing**
- `tests/performance/` directory contains CI overhead benchmarks (`ci_overhead_bench.py`)
- `tests/performance/multi_protocol/` contains multi-protocol benchmark suite (HTTP/1.1, HTTP/2, HTTP/3, gRPC, TCP, UDP, WebSocket)
- Scheduled self-relative performance regression workflow (`.github/workflows/performance-regression.yml`, gateway vs direct backend overhead ratio)

## Getting Started for New Developers

### **1. Development Setup**

```bash
# Clone and build
git clone https://github.com/ferrum-edge/ferrum-edge.git
cd ferrum-edge
cargo build

# Run tests (do not use --all-features: `crypto-ring` and `fips` are mutually exclusive)
cargo test

# Start with example config
FERRUM_MODE=file \
FERRUM_FILE_CONFIG_PATH=tests/config.yaml \
cargo run --bin ferrum-edge -- run
```

### **2. Understanding the Codebase**

1. **Start with `src/gateway_entry.rs`** (`run_gateway_cli()`, included by `src/main.rs`) - Understand application startup
2. **Read `src/config/types.rs`** - Learn core data structures
3. **Study `src/proxy/mod.rs`** - Understand proxy state management
4. **Explore `src/plugins/mod.rs`** - Learn plugin system
5. **Review operating modes** - Choose a mode to understand deeply

### **3. Adding New Features**

#### **New Plugin**
1. Create plugin file in `src/plugins/`
2. Implement `Plugin` trait
3. Add a priority constant in the `priority` module of `src/plugins/mod.rs`
4. Override `supported_protocols()` to declare protocol support
5. Register the constructor in `create_plugin_with_http_client_and_config_id()` and add a `BUILTIN_PLUGIN_REGISTRATIONS` entry (which feeds `available_plugins()`)
6. Add unit tests in `tests/unit/plugins/`
7. Update `FEATURES.md`, `README.md`, `docs/plugins.md`, `docs/plugin_execution_order.md`, `BUILTIN_PLUGIN_PARITY_META` in `src/plugins/builtin_parity.rs`, and `openapi.yaml` (CI checks registry/doc parity)

#### **New Configuration Option**
1. Add field to appropriate struct in `src/config/types.rs` with `#[serde(default)]`
2. Add environment variable parsing in `src/config/env_config.rs`
3. If database-stored: update the schema as [docs/migrations.md](docs/migrations.md) directs (before 1.0.0, fold the column into the baseline in `src/config/migrations/sql_dialect.rs` and MongoDB `mongo_index_plan.rs`; from 1.0.0 onward, add a forward-only migration) and update `db_loader.rs`
4. For a new `FERRUM_*` variable, document it in `docs/configuration.md` and `ferrum.conf`
5. Update `openapi.yaml` if the Admin API exposes it
6. Add tests

#### **New Admin API Endpoint**
1. Add handler in `src/admin/mod.rs`
2. Register route in admin router
3. Add authentication/authorization as needed
4. Write integration tests

### **4. Code Style Guidelines**

- Follow Rust idioms and `rustfmt` formatting
- Use `tracing` for structured logging
- Write comprehensive tests for new features
- Update documentation for API changes
- Use `anyhow` for error handling
- Prefer async/await for I/O operations
- No `.unwrap()` or `.expect()` in production code

### **5. Common Patterns**

#### **Error Handling**
```rust
use anyhow::{Result, Context};

fn example_function() -> Result<String> {
    let value = some_operation()
        .context("Failed to perform operation")?;
    Ok(value)
}
```

#### **Logging**
```rust
use tracing::{info, warn, error, debug};

info!("Gateway starting up");
warn!("Configuration issue detected");
error!("Failed to process request: {}", error);
debug!("Processing request for path: {}", path);
```

#### **Configuration**
```rust
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MyConfig {
    #[serde(default)]
    pub my_field: String,
    #[serde(default = "default_value")]
    pub my_number: u32,
}
```

## Development Workflow

### **1. Feature Development**
1. Create feature branch from `main`
2. Implement changes with tests
3. Run full test suite
4. Update documentation
5. Submit pull request

### **2. Testing**
```bash
# Unit tests (four targets)
cargo test --test unit_tests
cargo test --test unit_plugins_a_tests
cargo test --test unit_plugins_b_tests
cargo test --test unit_gateway_core_tests

# Integration tests
cargo test --test integration_tests

# Functional / E2E tests (requires binary build)
cargo build --bin ferrum-edge
cargo test --test functional_tests -- --ignored

# All tests
cargo test
```

### **3. Building**
```bash
# Development build
cargo build

# Release build
cargo build --release
```

## Additional Resources

- **`docs/`** - Feature-specific documentation (TLS, DNS, CORS, Docker, CI/CD, etc.)
- **`tests/README.md`** - Test suite documentation
- **`tests/performance/README.md`** - Performance testing guide
- **`comparison/README.md`** - API gateway comparison benchmarks
