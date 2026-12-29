# Admin API: Runtime Metrics

`GET /admin/metrics` returns a JSON snapshot of the gateway's internal runtime state for dashboards and monitoring integrations. This page also summarizes the related `/metrics`, `/live`, and `/health` endpoints.

For the full Prometheus family reference (exact names, types, HELP text, label keys, owning subsystem, and bundled alert/dashboard coverage) see [prometheus_metrics.md](prometheus_metrics.md) and the machine-readable inventory [`prometheus_metric_contract.json`](prometheus_metric_contract.json).

## Overview

| Endpoint | Method | Auth | Cache | Description |
|----------|--------|------|-------|-------------|
| `/live` | GET | None | None | Liveness probe — always `{"status":"ok"}`, no internals |
| `/admin/metrics` | GET | JWT required | 5-second TTL | Runtime state snapshot (JSON) |
| `/metrics` | GET | JWT / metrics token / allowed CIDR | 5-second TTL (configurable via `render_cache_ttl_seconds`); process-static families are exempt — see below | Prometheus exposition format, including request, AI token/cost, and TLS certificate metrics |
| `/health` | GET | None (tiered) | None | `status`+`ready` unauthenticated; full diagnostics require auth |

`/metrics` "Auth" means a valid admin JWT, a matching `FERRUM_METRICS_BEARER_TOKEN`, or a source IP within `FERRUM_METRICS_ALLOWED_CIDRS`; otherwise it returns `401`. A namespace-bounded JWT receives `403` from `/metrics`, `/admin/metrics`, and `/metrics/runtime`, even from an allowlisted source IP; the detailed `/health` / `/overload` views and the tenant tier follow [admin_api.md](admin_api.md#authentication).

#### What `render_cache_ttl_seconds` does and does not cover

The render cache memoizes only the families the `prometheus_metrics` registry
owns, because only those producers invalidate it when they change. Families
sourced from process-static state outside the registry are rendered fresh on
every scrape and are unaffected by the TTL:

- the mesh observability block — mesh identity/CA (`ferrum_mesh_cert_*`,
  `ferrum_mesh_ca_health`, `ferrum_mesh_trust_bundle_version`), mesh config
  intake (`ferrum_mesh_config_*`, `ferrum_mesh_subscribe_audience_rejections_total`),
  inbound posture (`ferrum_mesh_inbound_plaintext_allowed`,
  `ferrum_mesh_mtls_handshake_failures_total`), SPIFFE federation
  (`ferrum_mesh_federation_*`), remote-cluster discovery
  (`ferrum_mesh_remote_discovery_*`), and xDS intake (`ferrum_xds_*`)
- the NodeWaypoint ADR series (`ferrum_mesh_node_waypoint_*`)
- the shared JWKS trust/failure families (`ferrum_jwks_*`)
- service-discovery task health (`ferrum_service_discovery_tasks*` gauges and
  the wall-clock `ferrum_service_discovery_last_success_age_seconds_max`),
  compression codec admission (`ferrum_compression_codec_*`,
  `ferrum_compression_response_buffer_*`), the admin audit pipeline
  (`ferrum_admin_audit_*`, including `ferrum_admin_audit_available` and
  `ferrum_admin_audit_degraded`), UDP response amplification
  (`ferrum_udp_amplification_*`), gateway trust bundles
  (`ferrum_gateway_trust_bundle_*`), the admin and CP gRPC connection limiters
  (`ferrum_admin_*_connections*`, `ferrum_cp_grpc_*_connections*`), and the node
  agent (`ferrum_node_agent_*`, `ferrum_mesh_node_topology_degraded`)

Keeping these off the cache is load-bearing rather than incidental. Their
counters would otherwise appear frozen to any scrape landing inside the TTL of a
previous one, so a short-lived fault could come and go without ever being
counted on `/metrics`. The mesh block also carries wall-clock freshness gauges
(`ferrum_mesh_federation_bundle_age_seconds`,
`ferrum_mesh_remote_discovery_endpoint_age_seconds`,
`ferrum_mesh_cert_expiry_seconds`); nothing increments when time merely passes,
so no invalidation hook could keep a memoized age honest — a cached age is
simply wrong by however long the cache has been held. The same applies to
`ferrum_jwks_trust_age_seconds` and its automatic fresh/grace/expired
transition.

### Metrics vs Prometheus vs Health

- **`/admin/metrics`** — JSON with connection pools, circuit breakers, health checks, cache stats, load-balancer state, consumer index breakdown, rate-limiter counters, and (in `database` and `cp` modes) database polling state. Use it for custom dashboards.
- **`/metrics`** — Prometheus text format, built into the admin API and **gated by default** (see the auth note above); configure a metrics bearer token or an allowed scrape CIDR for Prometheus/Grafana. The endpoint always renders the process registry: process-wide families below are recorded by their own subsystems whether or not a `prometheus_metrics` plugin is configured. The per-proxy request/stream/WebSocket RED families are recorded only while one globally scoped `prometheus_metrics` plugin is enabled, and that plugin owns the render-cache, retention, mesh-budget, and duration-bucket tunables (removing it leaves the last committed values in place). Families include:
  - Per-proxy request counters (bounded standard-method/`OTHER` method labels; terminal `grpc_status` for gRPC), latency histograms (request- and session-scoped bucket layouts, configurable via `request_duration_buckets_ms` / `session_duration_buckets_ms`), HTTP body-byte counters (`ferrum_request_body_bytes_total`, `ferrum_response_body_bytes_total`), and WebSocket session/duration/traffic families (plugin-recorded).
  - Pre-routing rejections: `ferrum_unmatched_requests_total{reason,status_code}` counts unmatched-route `404`s and mesh `REGISTRY_ONLY` refusals, which never reach a plugin (always recorded).
  - AI usage: `ferrum_ai_prompt_tokens_total`, `ferrum_ai_completion_tokens_total`, `ferrum_ai_tokens_total`, `ferrum_ai_estimated_cost_currency_units_total`. Labels are limited to `proxy_id`, a bounded provider family, and the configured namespace. Cost keeps sub-micro precision while accumulating and is published rounded to six decimal places.
  - JWKS trust: `ferrum_jwks_trust_stores`, `ferrum_jwks_trust_age_seconds`, `ferrum_jwks_refresh_failures_total`, `ferrum_jwks_consecutive_failures`, labeled only by closed trust state or failure class (never URL, `kid`, token, claim, or key data).
  - The aggregate built-in rate-limit rejection counter.
  - `request_mirror` lifecycle counters: `ferrum_request_mirror_{dispatched,completed,request_timeouts,request_failures,drain_timeouts,drain_failures,drain_truncations,cancellations,concurrency_drops,budget_drops}_total` (no URLs, header names, or plugin IDs).
  - Notification delivery: `ferrum_notification_delivery_{attempted,succeeded,failed_transient,failed_permanent,backpressure_dropped,abandoned_at_deadline}_total` and `ferrum_notification_delivery_in_flight`, labeled only by `channel_type` (`slack`, `teams`, `discord`, `webhook`, `email`); `ferrum_notification_delivery_rejected_total` and `ferrum_notification_delivery_abandoned_total` add a fixed `reason` label. Channel names, endpoint URLs, and peer-supplied strings never become labels.
  - TLS certificates: inventory gauges `ferrum_tls_cert_expiry_seconds` and `ferrum_tls_cert_not_before_seconds`, served from a cached, non-secret snapshot with freshness gauges `ferrum_tls_inventory_snapshot_timestamp_seconds` and `ferrum_tls_inventory_snapshot_max_age_seconds`. A scrape performs no certificate, private-key, Kubernetes, HSM, or cloud-secret I/O; a bounded single-flight background task refreshes the snapshot per `FERRUM_TLS_INVENTORY_SNAPSHOT_TTL_SECONDS`. Also `ferrum_tls_cert_rotations_total`, `ferrum_tls_source_refresh_total`, `ferrum_tls_source_fetch_duration_seconds`, and `ferrum_tls_source_fetch_failures_total`.
  - Database polling: rejected-delta metrics (`ferrum_database_delta_rejections_total`, `ferrum_database_delta_backoff_bucket`, `ferrum_database_delta_forced_full_reloads_total`, `ferrum_database_delta_recoveries_total`); poll-task freshness `ferrum_database_poll_last_completed_timestamp_seconds` (advances on every normally completed poll, including a handled error, so it detects a dead poll task, not a database outage); and the outage signals `ferrum_database_config_source_connected` and `ferrum_database_poll_failures_total{reason}` with `reason` in `connectivity`, `validation_rejected`, `migration_gate` (fed from the same flag the Admin API uses to gate writes).
  - MongoDB config-change watcher (when enabled): `ferrum_database_change_stream_connected`, `ferrum_database_change_stream_degraded_reason{reason}`, `ferrum_database_change_stream_events_total`, `ferrum_database_change_stream_reconnects_total`, `ferrum_database_change_stream_invalidations_total`, `ferrum_database_change_stream_history_losses_total`.
  - DP ConfigSync lifecycle: `ferrum_configsync_delta_rejections_total`, `ferrum_configsync_divergence_recoveries_total`, `ferrum_configsync_diverged`, `ferrum_configsync_fenced_full_snapshots_total`.
  - Connection limiters: admin (`ferrum_admin_active_connections`, `ferrum_admin_max_connections`, `ferrum_admin_rejected_connections_total{reason}`) and, in `cp` mode only, CP gRPC pre-authentication (`ferrum_cp_grpc_active_connections`, `ferrum_cp_grpc_max_connections`, `ferrum_cp_grpc_max_connections_per_ip`, `ferrum_cp_grpc_rejected_connections_total{reason}`).
  - Process log-sink health, queue, loss, and I/O counters (see [Process log-sink policy](#process-log-sink-policy)).
  - Mesh BPF families, when the published configuration includes an active `__mesh_bpf_metrics` instance (NodeWaypoint auto-inject): emitted under the plugin's configured prefix (default `ferrum_mesh_bpf_*`), including fixed-bucket SRTT, SYN-to-ACK, and accept-to-first-application-byte latency histograms. Series report stable zeros when no BPF consumer is attached.
- **`/live`** / **`/health`** — Liveness and readiness probes for load balancers and orchestrators. Point Kubernetes **liveness** at `/live` (always minimal+unauthenticated) and **readiness** at `/health` (returns `status`+`ready` unauthenticated). The database check behind `/health` is cached for 15 s and never delays the answer once it has a result: an expired result is served while one background probe (bounded at 5 s) refreshes it, so a hung database does not push probes past a short readiness timeout. Only the first `/health` after startup waits for that probe. Detailed diagnostics — DB connectivity/pool, cached-config counts, `database_polling.status: "degraded"` (a repeatedly rejected incremental delta while serving last known-good config), `database_polling.last_poll_completed_at` (poll-task freshness in database/cp modes), `database_polling.change_stream` (bounded MongoDB change-stream watcher state when enabled — a reload-latency signal that never forces `degraded`), and independent stdout/access-log versus stderr sink health/loss/last-failure state — are returned only to authenticated callers.

### Process log-sink policy

Stdout runtime events and `stdout_logging` access records intentionally share
one bounded sink and therefore one set of counters; stderr diagnostics use a
separate sink and counter set. `ferrum_log_sink_dropped_records_total` separates
`saturation`, `record_too_large`, and `closed` reasons (an access record that is
too large is [shortened](plugins.md#long-records), so `record_too_large` counts
runtime events), while
`ferrum_log_sink_io_failures_total` separates `write` and `flush`.
`ferrum_log_sink_shutdown_timeouts_total` counts bounded drain deadlines and
`ferrum_log_sink_shutdown_incomplete_records_total` counts records still
outstanding at those deadlines without claiming they were ultimately dropped.
Writer failure does not change request handling and is never reported
recursively to stdout. Ferrum may enqueue one constant stderr notice per
minute; stderr failure never reports into stderr.

Alert on any increase in a dropped-record, I/O-failure, or shutdown-timeout
counter, or on `ferrum_log_sink_healthy == 0`. Increase record/byte capacity only after
checking collector throughput and memory headroom: retained serialized payload
memory is bounded by `FERRUM_LOG_BUFFER_BYTES` per sink, and larger records
still obey
`FERRUM_LOG_MAX_RECORD_BYTES`. `queue_capacity_records` is the hard record-slot
limit, not a promise that the byte budget can hold that many records. Before
serialization, each producer provisionally reserves the maximum record size;
after serialization, `reserved_bytes` shrinks to the actual record length until
write completion. Raising record capacity is therefore a no-op when the byte
budget is already limiting; leave at least one maximum-record allocation of byte
headroom for the next admission. Shutdown waits no longer than
`FERRUM_LOG_SHUTDOWN_DRAIN_TIMEOUT_MS` per sink and accounts the remaining
records when that deadline expires.

## Endpoint: `GET /admin/metrics`

### Authentication

Requires a valid JWT in the `Authorization: Bearer <token>` header. This endpoint is behind the same JWT auth gate as all other admin CRUD operations.

### Caching

The response is cached process-wide for **5 seconds**. The `X-Cache` response header shows whether it came from the cache:

- `X-Cache: hit` — Served from the cache
- `X-Cache: miss` — Freshly computed (first request or cache expired)

Polling more often than every 5 seconds returns the same data.

### Example Request

```bash
curl -s -H "Authorization: Bearer $TOKEN" \
  http://localhost:9000/admin/metrics | jq .
```

### Response Format

```json
{
  "gateway": {
    "mode": "database",
    "ferrum_version": "1.0.0",
    "uptime_seconds": 86472,
    "total_requests": 2594832,
    "status_codes_total": {
      "200": 2135000,
      "201": 81200,
      "204": 34800,
      "301": 29000,
      "400": 44500,
      "401": 91000,
      "403": 23200,
      "404": 73500,
      "429": 60000,
      "500": 11600,
      "502": 5800,
      "503": 3870
    },
    "requests_per_second": 1342,
    "status_codes_per_second": {
      "200": 1105,
      "201": 42,
      "204": 18,
      "301": 15,
      "400": 23,
      "401": 47,
      "403": 12,
      "404": 38,
      "429": 31,
      "500": 6,
      "502": 3,
      "503": 2
    },
    "metrics_window_seconds": 30,
    "config_last_updated_at": "2026-03-29T14:23:07.482Z",
    "config_source_status": "online",
    "proxy_count": 47,
    "consumer_count": 215,
    "upstream_count": 12,
    "plugin_config_count": 83
  },
  "connection_pools": {
    "http": {
      "total_pools": 23,
      "max_idle_per_host": 32,
      "idle_timeout_seconds": 90,
      "entries_per_host": {
        "d=api-users.internal:8080|0||||…|rcfg=…": 1,
        "d=api-users.internal:8443|1||||…|rcfg=…": 1,
        "u=orders-upstream|1||||…|rcfg=…": 1,
        "u=payments-upstream|1|h1|||…|rcfg=…": 1
      }
    },
    "grpc": {
      "total_connections": 6
    },
    "http2": {
      "total_connections": 14
    },
    "http3": {
      "total_connections": 0
    }
  },
  "circuit_breakers": [
    {
      "namespace": "ferrum",
      "proxy_id": "proxy-payments-v2",
      "state": "closed",
      "failure_count": 0,
      "success_count": 0
    },
    {
      "namespace": "ferrum",
      "proxy_id": "proxy-legacy-billing",
      "target": "10.0.2.1:8080",
      "state": "open",
      "failure_count": 5,
      "success_count": 0
    },
    {
      "namespace": "ferrum",
      "proxy_id": "proxy-legacy-billing",
      "target": "10.0.2.2:8080",
      "state": "closed",
      "failure_count": 0,
      "success_count": 0
    },
    {
      "namespace": "ferrum",
      "proxy_id": "proxy-search",
      "state": "half_open",
      "failure_count": 3,
      "success_count": 1
    }
  ],
  "health_check": {
    "unhealthy_target_count": 2,
    "unhealthy_targets": [
      {
        "namespace": "ferrum",
        "upstream_id": "upstream-payments",
        "target": "10.0.3.12:8080",
        "type": "active",
        "since_epoch_ms": 1711720800000
      },
      {
        "namespace": "ferrum",
        "proxy_id": "proxy-legacy-billing",
        "target": "10.0.5.7:8080",
        "type": "passive",
        "since_epoch_ms": 1711720920000
      }
    ]
  },
  "load_balancers": {
    "active_connections": [
      {
        "namespace": "ferrum",
        "upstream_id": "upstream-users",
        "targets": {
          "10.0.1.1:8080": 24,
          "10.0.1.2:8080": 19,
          "10.0.1.3:8080": 22
        }
      },
      {
        "namespace": "ferrum",
        "upstream_id": "upstream-orders",
        "targets": {
          "10.0.2.1:8080": 8,
          "10.0.2.2:8080": 11
        }
      }
    ]
  },
  "caches": {
    "router": {
      "prefix_cache_entries": 312,
      "regex_cache_entries": 47,
      "prefix_eviction_count": 0,
      "regex_eviction_count": 0,
      "max_cache_entries": 10000
    },
    "dns": {
      "cache_entries": 19
    }
  },
  "consumer_index": {
    "total_consumers": 215,
    "key_auth_credentials": 142,
    "basic_auth_credentials": 38,
    "mtls_credentials": 9,
    "jwt_credentials": 52,
    "hmac_credentials": 14,
    "identity_credentials": 645
  },
  "rate_limiting": {
    "tracked_key_count": 4217
  },
  "adaptive_concurrency": {
    "policy_count": 2,
    "tracked_target_count": 3,
    "limit_total": 96,
    "in_flight_total": 7
  },
  "tcp_connection_throttle": {
    "enforcement_scope": "process_local",
    "replica_limit_behavior": "configured_limit_per_replica",
    "active_connections": 37
  }
}
```

## Field Reference

### `gateway`

Top-level gateway info and throughput counters.

| Field | Type | Description |
|-------|------|-------------|
| `mode` | string | Operating mode that constructed this AdminState: `database`, `file`, `cp`, `dp`, `mesh`, or `node_agent` |
| `ferrum_version` | string | Ferrum Edge binary version |
| `uptime_seconds` | integer | Seconds since the gateway process started |
| `total_requests` | integer | Total requests processed since the gateway started (cumulative counter) |
| `status_codes_total` | object | Cumulative map of HTTP status code (string key) to total count since startup |
| `requests_per_second` | integer | Average requests per second over the last metrics window |
| `status_codes_per_second` | object | Average per-second rate of each HTTP status code over the last metrics window |
| `metrics_window_seconds` | integer | Window size in seconds used for per-second rate calculations (configurable via `FERRUM_STATUS_METRICS_WINDOW_SECONDS`, default 30) |
| `config_last_updated_at` | string (RFC 3339) | The active config snapshot's `loaded_at` value, serialized as RFC 3339. It is not necessarily the completion time of a successful load: file config can supply a valid timestamp (or default it during deserialization), while SQL/Mongo full loaders sample before their queries. `null` in `cp` and `node_agent` modes (no proxy state) |
| `config_source_status` | string | Lock-free snapshot of the DB config source: `"online"` when a DB-backed mode reports `db_available=true` (configured and dynamically reachable), `"offline"` when a configured DB is unavailable (`db_available=false`), and `"n/a"` when the mode has no DB-backed config source (`file`, `dp`, `mesh`, `node_agent`). Control-plane (`cp`) reports `online`/`offline` even though `proxy_state` is absent. Never derived from a per-request database probe. |
| `proxy_count` | integer | Number of proxy routes in the active config |
| `consumer_count` | integer | Number of consumers in the active config |
| `upstream_count` | integer | Number of upstreams (load-balanced target groups) |
| `plugin_config_count` | integer | Number of plugin configurations |

### `connection_pools`

Sizes of the backend client and connection pools. Each pool reuses clients or connections to avoid TCP/TLS handshake overhead per request. The four entries are not one complete count of backend connections: `http` counts cached client entries rather than sockets, and some transports (the direct HTTP/1.1 pool, HBONE inner pools, Unix-socket backends) are not reported here at all.

| Pool | Description |
|------|-------------|
| `http` | The shared reqwest **client cache** used for HTTP-family backends that are not dispatched on a dedicated pool. Each entry is one cached `reqwest::Client`, which owns its own internal socket pool; the live socket count inside each client is not exposed. With `FERRUM_POOL_HTTP1_DIRECT=true` (the default), eligible HTTP/1.1 requests go to the separate direct HTTP/1.1 pool instead, so this map does not describe all HTTP/1.1 connections |
| `grpc` | gRPC HTTP/2 connection pool with trailer support. Uses sharded connections per backend for concurrency |
| `http2` | HTTP/2 connection pool for HTTPS backends with proper stream multiplexing |
| `http3` | HTTP/3 (QUIC) connection pool. Distributes across multiple QUIC connections per backend |

The `http` pool has additional detail fields:

| Field | Description |
|-------|-------------|
| `total_pools` | Number of resident cached client entries (one per distinct pool key) |
| `max_idle_per_host` | Max idle connections each cached client keeps per host (`FERRUM_POOL_MAX_IDLE_PER_HOST`) |
| `idle_timeout_seconds` | Seconds before idle connections are evicted (`FERRUM_POOL_IDLE_TIMEOUT_SECONDS`) |
| `entries_per_host` | Map of pool key to `1` for every resident client entry. The value is always `1`: it marks that the entry exists and is **not** a connection count. Keys are pipe-separated and start with `d=<host>:<port>` (direct backend) or `u=<upstream_id>` (upstream); the remaining fields carry the backend scheme, a forced-HTTP/1.1 marker, DNS override, upstream subset, backend TLS identity and an `rcfg=` client-behavior suffix. Several keys can share one destination when those settings differ. The key layout is internal and can change between releases, so do not parse it in dashboards |

### `circuit_breakers`

Array of circuit breaker states. For proxies with upstream targets, each target has its own independent breaker (per-target). A direct-backend HTTP-family proxy (no upstream; `backend_scheme` `http` or `https`, including its gRPC and WebSocket traffic) is keyed by the backend `host:port` it dispatched to (normally `backend_host:backend_port`), and that value is reported as `target`, so its entry has the same shape as a per-target upstream breaker. A breaker without `target` is per-proxy: a direct-backend stream proxy (`tcp`, `tcps`, `udp`, `dtls` without an upstream), or an upstream-backed proxy for a request where no upstream target was selected (for example a service-discovered upstream with no endpoints). Only proxies that have a `circuit_breaker` config and have been accessed appear in this list.

Runtime cache keys are namespace-qualified (`namespace|proxy_id::host:port`, or `namespace|proxy_id` for a per-proxy breaker). Authenticated admin output keeps the original resource id in `proxy_id` and exposes `namespace` separately so same-id tenants remain distinguishable.

| Field | Type | Description |
|-------|------|-------------|
| `namespace` | string | Namespace that owns this proxy |
| `proxy_id` | string | ID of the proxy this circuit breaker protects (not namespace-qualified) |
| `target` | string | *(optional)* Target `host:port` this breaker is scoped to: the upstream target, or the dispatched backend (normally `backend_host:backend_port`) for a direct-backend HTTP-family proxy. Omitted for a per-proxy breaker: a direct-backend stream proxy (`tcp`, `tcps`, `udp`, `dtls`), or an upstream-backed proxy when no upstream target was selected. Its presence does not tell an upstream breaker from a direct-backend one |
| `state` | string | Current state: `closed` (normal), `open` (rejecting with 503), or `half_open` (probing for recovery) |
| `failure_count` | integer | Consecutive failures in the current state. In `closed`, this increments toward the failure threshold. In `open`, it reflects the count that triggered the opening |
| `success_count` | integer | Consecutive successes during `half_open`. When this reaches `success_threshold`, the circuit closes and the proxy recovers |

**Reading circuit breaker state:**

- **`closed` with `failure_count: 0`** — Healthy, no recent failures
- **`closed` with `failure_count: 3`** — Working but accumulating failures (watch this)
- **`open`** — Backend is failing. Requests are short-circuited with 503 to prevent cascading failures. Will transition to `half_open` after `timeout_seconds`
- **`half_open` with `success_count: 1`** — Recovery in progress. Probe requests are being sent to test the backend. Once `success_threshold` successes are seen, the circuit closes

### `health_check`

Health check state showing which upstream targets are currently marked unhealthy and excluded from load balancing.

| Field | Type | Description |
|-------|------|-------------|
| `unhealthy_target_count` | integer | Number of targets currently unhealthy |
| `unhealthy_targets[].namespace` | string | Namespace that owns this health entry |
| `unhealthy_targets[].target` | string | Target in `host:port` format |
| `unhealthy_targets[].type` | string | `active` for periodic probe failures; `passive` for failures observed on proxied requests |
| `unhealthy_targets[].proxy_id` | string | *(conditional)* Proxy that owns a passive entry. Required when `type` is `passive`; omitted when `type` is `active` |
| `unhealthy_targets[].upstream_id` | string | *(conditional)* Upstream that owns an active entry. Required when `type` is `active`; omitted when `type` is `passive` |
| `unhealthy_targets[].since_epoch_ms` | integer | Unix epoch milliseconds when the target was marked unhealthy |

Targets are marked unhealthy by either **passive** health checks (monitoring proxied request failures; always include `proxy_id`) or **active** health checks (periodic HTTP/TCP/UDP probes; upstream-scoped with `upstream_id`, no `proxy_id`). Once healthy again, they are removed from this list and re-included in load balancing.

### `load_balancers`

Active connection counts per upstream target. Only useful when using the `least_connections` load balancing algorithm, but tracked for all algorithms.

| Field | Type | Description |
|-------|------|-------------|
| `active_connections` | array | One object per upstream with active connections. Each entry has `namespace`, `upstream_id`, and `targets` (`host:port` → count). Only targets with `count > 0` are included. Empty upstreams (no active requests) are omitted. A target's count carries across service-discovery updates and config reloads while the target stays in the upstream ([details](load_balancing.md#runtime-state-across-rebuilds)) |

**What to look for:**

- Even distribution across targets indicates healthy load balancing
- One target with significantly more connections may indicate a hot target or slow backend (requests pile up)
- A target appearing here but also in `unhealthy_targets` means it was recently marked unhealthy — existing connections are draining

### `caches`

#### `caches.router`

The router cache stores `(host, path) → proxy` lookups in bounded DashMaps for O(1) repeated hits. Prefix routes and regex routes use separate cache partitions to prevent high-cardinality regex paths from evicting frequently-hit prefix entries.

| Field | Type | Description |
|-------|------|-------------|
| `prefix_cache_entries` | integer | Current entries in the prefix route cache |
| `regex_cache_entries` | integer | Current entries in the regex route cache |
| `prefix_eviction_count` | integer | Total eviction sweeps for the prefix cache since startup |
| `regex_eviction_count` | integer | Total eviction sweeps for the regex cache since startup |
| `max_cache_entries` | integer | Maximum entries per partition before random-sample eviction triggers (`FERRUM_ROUTER_CACHE_MAX_ENTRIES`; default auto-sizes to proxies × 3, clamped to 10,000–1,000,000) |

**What to look for:**

- `prefix_cache_entries` near `max_cache_entries` with rising `prefix_eviction_count` indicates the cache is under pressure — many unique paths are being requested. This is normal for APIs with path parameters but may indicate scanner traffic if unexpected
- `regex_cache_entries` growing rapidly suggests high-cardinality regex routes (e.g., UUID path segments)

#### `caches.dns`

| Field | Type | Description |
|-------|------|-------------|
| `cache_entries` | integer | Number of hostname entries currently cached. Includes both fresh and stale-while-revalidate entries |

### `consumer_index`

Pre-built hash map indexes for O(1) credential lookup during authentication. The counts show how many credential entries are indexed per authentication type. When consumers use multi-credential arrays for rotation, these counts reflect total entries (e.g., a consumer with two API keys contributes 2 to `key_auth_credentials`).

| Field | Type | Description |
|-------|------|-------------|
| `total_consumers` | integer | Total consumers loaded |
| `key_auth_credentials` | integer | API key credential entries indexed (for `key_auth` plugin). May exceed `total_consumers` when consumers have multiple keys for rotation |
| `basic_auth_credentials` | integer | Username credentials indexed (for `basic_auth` plugin) |
| `mtls_credentials` | integer | mTLS identity credential entries indexed (for `mtls_auth` plugin). May exceed `total_consumers` when consumers have multiple identities for rotation |
| `jwt_credentials` | integer | JWT credential entries across all consumers (for `jwt_auth` plugin). May exceed `total_consumers` when consumers have multiple JWT secrets for rotation |
| `hmac_credentials` | integer | HMAC credential entries across all consumers (for `hmac_auth` plugin). May exceed `total_consumers` when consumers have multiple HMAC secrets for rotation |
| `identity_credentials` | integer | Identity index entries (for `jwt_auth` plugin, and for custom plugins that call `find_by_identity`). Each consumer contributes up to 3 entries (username, id, custom_id). `hmac_auth` uses its own index per namespace, which is not counted here; `jwks_auth` and `ldap_auth` never look up a consumer |

### `rate_limiting`

| Field | Type | Description |
|-------|------|-------------|
| `tracked_key_count` | integer | Total keys currently tracked across deduplicated plugin instances that report a tracked-key count: rate limiters (`rate_limiting` and the other rate-limiting plugins) plus other state/cache plugins such as `request_deduplication`, `ai_semantic_cache`, and `adaptive_concurrency`. For `rate_limiting`, each key is one rate-limit budget, for example that of one client IP or consumer. Idle keys count until they are evicted; with Redis, only local fallback keys count. Capacity depends on each contributing plugin; a `rate_limiting` instance admits no new local or Redis-fallback key at its `max_state_entries` (default 100,000) |

**What to look for:**

- Interpret `tracked_key_count` growth against the configured capacity of the contributing plugins and the observed client cardinality; unexpected growth well beyond the normal client count may indicate a DDoS or scanner generating many unique source IPs
- For limiters that count per client without Redis, this count should correlate with the number of recently active clients under normal traffic

### `adaptive_concurrency`

Live state of every `adaptive_concurrency` policy, summed when the snapshot is built. Per-target values are not listed, so the response size does not grow with `max_tracked_keys`.

| Field | Type | Description |
|-------|------|-------------|
| `policy_count` | integer | Live `adaptive_concurrency` policies (one per namespace + plugin-config id) |
| `tracked_target_count` | integer | Backend target keys tracked across those policies |
| `limit_total` | integer | Sum of the tracked targets' current adaptive limits |
| `in_flight_total` | integer | Sum of the tracked targets' current in-flight admissions |

Untracked admissions beyond `max_tracked_keys` and permits still finishing against a structurally retired tracking space are not included. Shed, shadow-mode would-reject, and key-cap bypass decisions are counted per proxy by the `ferrum_adaptive_concurrency_decisions_total` Prometheus counter (see [`prometheus_metrics.md`](prometheus_metrics.md)).

**What to look for:**

- `in_flight_total` close to `limit_total` means the tracked targets are running at their learned limits and new requests are likely being shed
- A falling `limit_total` with a steady `tracked_target_count` means backends are reporting higher latency or failures

### `tcp_connection_throttle`

How the `tcp_connection_throttle` plugin enforces limits, plus its live occupancy.

| Field | Type | Description |
|-------|------|-------------|
| `enforcement_scope` | string | Always `process_local`: connection counters live only in this process |
| `replica_limit_behavior` | string | Always `configured_limit_per_replica`: each replica enforces the configured limit independently, so the deployment-wide allowance can reach the limit multiplied by the number of replicas receiving that client's connections |
| `active_connections` | integer | Live TCP connections this process currently holds under every configured `tcp_connection_throttle` policy, summed across all Consumer/IP keys (`0` when none is configured). Computed when the endpoint is read; connections still held by a policy that was since removed are not counted. Per-proxy refusals are the Prometheus counter `ferrum_tcp_connection_throttle_rejections_total` |

### `database_polling`

Present only in `database` and `cp` modes, once the database poll loop has registered its metrics. Omitted in every other mode. The field shapes are defined by the `DatabaseDeltaPollingMetrics` schema in [`openapi.yaml`](../openapi.yaml).

| Field | Type | Description |
|-------|------|-------------|
| `config_source_connected` | boolean | Whether the config database is currently reachable. Not the `/health` `database.status` probe (a separate 15 s cached check); same flag as the `ferrum_database_config_source_connected` gauge |
| `poll_failures_by_reason` | object | Poll failure counts keyed by `connectivity`, `validation_rejected`, `migration_gate` (every key always present) |
| `rejected_deltas_total` | integer | Incremental config deltas rejected by validation |
| `rejected_deltas_by_resource_category` | object | Rejections keyed by `none`, `proxy`, `consumer`, `plugin_config`, `upstream`, `mixed` |
| `consecutive_identical_rejections` | integer | Consecutive rejections of the same delta |
| `current_backoff_bucket` | string | One of `none`, `lt_5s`, `lt_30s`, `lt_5m`, `gte_5m`, `max` |
| `current_backoff_seconds` | integer | Current retry backoff after a rejected delta |
| `forced_full_reloads_total` | integer | Full config reloads forced after delta rejections |
| `recoveries_total` | integer | Times polling left the `degraded` state |
| `last_resource_category` | string | Resource category of the most recent rejection |
| `last_poll_completed_at` | string (RFC 3339) | *(optional)* Last normally completed poll, including handled errors. Absent until the first poll finishes |
| `degraded` | object or null | Set while a rejected delta keeps the gateway on its last known-good config; `null` otherwise |
| `change_stream` | object | *(optional)* MongoDB config-change watcher status; present after the watcher has started, including after it stops. `enabled` means started-ever, not currently running. Use `connected` and `degraded_reason` for current watch status; `degraded_reason: "stopped"` means the task has ended. Periodic polling remains authoritative. |

## Dashboard Tips

### Key Indicators to Monitor

1. **`gateway.requests_per_second`** — Primary throughput gauge (averaged over `metrics_window_seconds`). Sudden drops may indicate upstream failures or config issues. For precise calculations, use `total_requests` (cumulative counter) and compute your own rate.

2. **`gateway.status_codes_per_second`** — Watch the ratio of 5xx to 2xx. A spike in 429s means rate limiting is actively protecting your backends. A spike in 503s combined with open circuit breakers indicates a backend outage. Cumulative totals are available in `status_codes_total`.

3. **`circuit_breakers[].state`** — Any circuit breaker in `open` state is actively rejecting traffic. Alert on this.

4. **`health_check.unhealthy_target_count`** — Alert when this rises above zero. Cross-reference with `unhealthy_targets` to identify which backends are down.

5. **`connection_pools.http.total_pools`** — Should be stable. Rapid growth may indicate pool key fragmentation or misconfigured backends. It counts cached clients, not open connections.

6. **`caches.router.prefix_eviction_count`** — Should stay low. Rapid increase indicates cache thrashing from high-cardinality traffic.

### Polling Interval

Because responses are cached for 5 seconds, a **10-second interval** is a good default for dashboards.

### Modes without proxy state

Control Plane (`cp`) and node-agent (`node_agent`) processes have no proxy state. Their response zeroes the runtime counters (including `uptime_seconds` and `metrics_window_seconds`), returns empty `connection_pools` and `caches` objects, sets `config_last_updated_at` to `null`, and still reports `gateway.mode` and `ferrum_version`. `cp` still reports `config_source_status` as `online`/`offline` and includes `database_polling`. Mesh mode serves the full proxy-backed payload with `gateway.mode` set to `mesh`.

### Pool profiling build

Builds with the default-off `bench-pool-profile` Cargo feature add the fixed, integer-only
`ferrum_pool_profile_*` families to the same authenticated `/metrics` response.
See [pool profiling coverage and completeness](pool_internal_profile.md) and
`tests/performance/multi_protocol/pool_profile_schema.json` for what each
phase, outcome, sampling, loss, and tail field means. Poll duration is elapsed
execution time, not CPU time or stream-credit wait.
