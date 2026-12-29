# Cache Management

Ferrum Edge uses several in-memory caches to achieve lock-free, zero-allocation request processing. All caches are bounded to prevent unbounded memory growth under adversarial or high-cardinality traffic patterns.

## Table of Contents

- [Overview](#overview)
- [Gateway Core Caches](#gateway-core-caches)
  - [Router Cache](#router-cache)
  - [DNS Cache](#dns-cache)
  - [Status Code Counters](#status-code-counters)
  - [Per-IP Request Counters](#per-ip-request-counters)
  - [Per-IP WebSocket Session Counters](#per-ip-websocket-session-counters)
  - [Circuit Breaker Cache](#circuit-breaker-cache)
  - [Health Check State](#health-check-state)
- [Plugin Caches](#plugin-caches)
  - [Rate Limiting](#rate-limiting)
  - [AI Rate Limiter](#ai-rate-limiter)
  - [WebSocket Rate Limiting](#websocket-rate-limiting)
  - [UDP Rate Limiting](#udp-rate-limiting)
  - [GraphQL Rate Limiting](#graphql-rate-limiting)
  - [gRPC Method Router Rate Limiting](#grpc-method-router-rate-limiting)
  - [Response Caching](#response-caching)
  - [AI Semantic Cache](#ai-semantic-cache)
  - [Request Deduplication](#request-deduplication)
  - [SOAP WS-Security Nonce Cache](#soap-ws-security-nonce-cache)
  - [LDAP Auth Cache](#ldap-auth-cache)
  - [OAuth2 Introspection Cache](#oauth2-introspection-cache)
  - [JWKS Cache](#jwks-cache)
  - [JWKS Verified-Token Cache](#jwks-verified-token-cache)
  - [TCP Connection Throttle](#tcp-connection-throttle)
  - [API Chargeback](#api-chargeback)
  - [Prometheus Metrics](#prometheus-metrics)
- [Environment Variable Summary](#environment-variable-summary)
- [Plugin Config Field Summary](#plugin-config-field-summary)

## Overview

Every in-memory cache in the gateway has at least one of the following protections:

1. **Hard cap** -- a maximum entry count that rejects or evicts entries when reached.
2. **TTL-based expiration** -- entries expire after a configured duration.
3. **Periodic cleanup** -- a background task or piggyback sweep removes stale entries.
4. **Config-reload pruning** -- entries for removed proxies/upstreams/targets are pruned when the gateway reloads configuration.

Caches are divided into two categories: **gateway core caches** (controlled by `FERRUM_*` environment variables) and **plugin caches** (controlled by per-plugin JSON config fields).

## Gateway Core Caches

### Router Cache

**What it stores:** Resolved `(host, path) -> proxy` lookup results, including negative lookups (no route matched). Separate partitions for prefix and regex/exact-path matches. See [Request Routing](routing.md#cache-architecture).

**Default limit:** Auto-scales as `proxies x 3`, clamped to `[10_000, 1_000_000]`.

**Env var:** `FERRUM_ROUTER_CACHE_MAX_ENTRIES` (set to 0 for auto-scaling, or an explicit value to cap memory).

**Cleanup mechanism:** When a partition reaches the max, frequency-aware sample eviction removes the least-frequently-used entry from a bounded sample. Entries are tagged with the route-table generation, so a config reload invalidates every cached result.

### DNS Cache

**What it stores:** Resolved IP addresses for backend hostnames, upstream targets, and plugin endpoints.

**Default limit:** 10,000 entries.

**Env var:** `FERRUM_DNS_CACHE_MAX_SIZE`.

**Cleanup mechanism:** TTL-based expiration (each record's native TTL by default, or `FERRUM_DNS_TTL_OVERRIDE_SECONDS` when set), stale-while-revalidate (serves old IP while refreshing in background), a background refresh task that keeps entries warm with a per-cycle soonest-expiry cap, 15s per-lookup timeout on both SWR and proactive refresh, and `Delay` ticks, a failed DNS retry task that re-attempts resolution of error-cached entries with exponential error-TTL backoff, age eviction at `FERRUM_DNS_STALE_TTL`, a shared concurrency bound (`FERRUM_DNS_MAX_CONCURRENT_REFRESHES`) for SWR and proactive refresh plus the same per-cycle selection/concurrency cap for failed retries, generation-safe SWR and proactive publication so a stale in-flight result cannot overwrite a newer winner or resurrect an evicted hostname, independent 5s capacity eviction so a slow resolver cannot starve `FERRUM_DNS_CACHE_MAX_SIZE`, and over-capacity eviction that prefers error entries over live success entries.

### Status Code Counters

**What it stores:** Per-status-code request counters exposed via `GET /admin/metrics` (`gateway.status_codes_total`) and `GET /metrics/runtime`. Common HTTP status codes (200, 201, 204, 301, 302, 304, 400, 401, 403, 404, 405, 408, 429, 500, 502, 503, 504) are pre-populated at startup so the hot path uses DashMap read locks.

**Default limit:** 200 entries.

**Env var:** `FERRUM_STATUS_COUNTS_MAX_ENTRIES`.

**Cleanup mechanism:** Rare status codes create entries on first occurrence, and a previously-unseen code is admitted only while the map length is below the configured cap — otherwise it is silently dropped from the counter map (the request is still proxied normally). Admission is **best-effort, not a strict hard cap**: each admission does an independent length check for its own key without a shared capacity reservation, so under concurrent first occurrences of several distinct status codes the map can end up holding more than the configured maximum (the pre-populated common codes already count toward the length). There is no status-counter eviction or pruning: once admitted, every entry (including any over-cap overshoot) persists for the lifetime of the counter map, so the excess is not reclaimed until restart.

### Per-IP Request Counters

**What it stores:** Active concurrent request count per resolved client IP address. Only active when `FERRUM_MAX_CONCURRENT_REQUESTS_PER_IP > 0`.

**Default limit:** No hard entry cap -- bounded by the number of unique client IPs with active requests.

**Env var:** `FERRUM_PER_IP_CLEANUP_INTERVAL_SECONDS` (default 60s).

**Cleanup mechanism:** A periodic background sweep removes entries where the counter has reached zero (client has no active requests). The RAII `Drop` guard on each request ensures counters are always decremented, even across early returns and error paths.

### Per-IP WebSocket Session Counters

**What it stores:** Active upgraded WebSocket session count per resolved client IP address. Only active when `FERRUM_WEBSOCKET_MAX_CONNECTIONS_PER_IP > 0`. Independent of the per-IP request counters: the request guard is released at the upgrade boundary.

**Default limit:** No hard entry cap -- bounded by the number of unique client IPs with active WebSocket sessions.

**Env var:** `FERRUM_WEBSOCKET_MAX_CONNECTIONS_PER_IP` (default `0` = disabled) and `FERRUM_PER_IP_CLEANUP_INTERVAL_SECONDS` (default 60s).

**Cleanup mechanism:** The same periodic sweep that reclaims zero-count request entries also reclaims zero-count WebSocket session entries. The RAII `PerIpWebSocketGuard` is moved into the upgraded session so every disconnect path (relay exit, upgrade failure, cancellation) decrements the counter.

### Circuit Breaker Cache

**What it stores:** Circuit breaker state (Closed/Open/Half-Open) per [breaker key](load_balancing.md#breaker-keys). Tracks connection errors and status code failures independently.

**Default limit:** 10,000 entries.

**Env var:** `FERRUM_CIRCUIT_BREAKER_CACHE_MAX_ENTRIES`.

**Cleanup mechanism:** Stale entries are reclaimed on two axes. On every config reload, breakers for removed proxies and for targets that no longer exist in the configuration are pruned. On every **service-discovery publication** (including a bounded-staleness withdrawal), the breakers for targets that the provider retired are released for each proxy routing to the discovered upstream, in the same pass that reclaims that proxy's passive health state -- so Kubernetes / Consul / DNS-SD pod churn does not accumulate dead entries while `GatewayConfig` is unchanged.

When the cache reaches the max entry count, new circuit breaker entries for previously-unseen targets are not created (the request proceeds on a transient breaker that accumulates no failures, so it can never open for that target). `ferrum_circuit_breaker_cache_admission_refused_total` counts each such request; alert on it rising and raise `FERRUM_CIRCUIT_BREAKER_CACHE_MAX_ENTRIES`.

### Health Check State

**What it stores:** Active probe results (shared per-upstream) and passive failure counters (isolated per-proxy). See [Health Checks](load_balancing.md#health-checks) for the full two-layer design.

**Default limit:** No hard entry cap -- bounded by the number of configured upstreams and proxies.

**Cleanup mechanism:** `remove_stale_targets()` runs on config reload and removes entries for targets that no longer appear in any upstream. The passive recovery timer iterates all proxies' inner maps in a background task.

## Plugin Caches

### Rate Limiting

**What it stores:** Per-key (IP or consumer) rate counters with sliding window timestamps or token bucket state. The local (and Redis-fallback) DashMap uses the normalized `FERRUM_POOL_SHARD_AMOUNT`.

**Default limit:** 100,000 entries (`DEFAULT_MAX_STATE_ENTRIES`).

**Config field:** `max_state_entries` (default `100000`, range `1..=10000000`). It is read on every admission and is not part of the local-state compatibility fingerprint, so resizing it on a live policy keeps consumed budgets.

**Cleanup mechanism:** Sampled piggyback sweeps during normal request processing (every 1,024 requests, cooldown-gated to at most once per second) prune idle keys even while the map is below the `max_state_entries` hard cap. Hard cardinality is enforced by atomic reservation on admission: existing keys continue at capacity, and previously unseen local/fallback keys are denied fail-closed. Cleanup never force-evicts still-active budgets (that would reset consumed windows). When using `sync_mode: "redis"`, counters are stored in Redis with TTL-based key expiration and the local DashMap is only used as a fallback (subject to the same below-cap stale prune and atomic admission rules). `sync_mode` supports only `local` and `redis`; database-backed counters are intentionally unsupported.

### AI Rate Limiter

**What it stores:** Per-key token usage counters for AI/LLM rate limiting. The local (and Redis-fallback) DashMap uses the normalized `FERRUM_POOL_SHARD_AMOUNT`.

**Default limit:** 100,000 entries (hardcoded `MAX_STATE_ENTRIES`).

**Config field:** N/A (hardcoded constant).

**Cleanup mechanism:** Same as rate limiting — sampled below-cap stale pruning (every 1,024 requests, cooldown-gated to at most once per second) plus atomic admission that denies previously unseen local/fallback keys at the hard cap without deleting active budgets. When using `sync_mode: "redis"`, token counters are stored in Redis and the local DashMap is only used as a fallback.

### WebSocket Rate Limiting

**What it stores:** Per-connection frame rate counters using token bucket algorithm. The local (and Redis-fallback) DashMap uses the normalized `FERRUM_POOL_SHARD_AMOUNT`.

**Default limit:** 50,000 entries (hardcoded `MAX_STATE_ENTRIES`).

**Config field:** N/A (hardcoded constant).

**Cleanup mechanism:** Sampled periodic sweeps (every 100,000 frame hooks, cooldown-gated to at most once per second) prune idle connection state below the 50,000 hard cap. Hard cardinality is enforced by atomic reservation on admission: existing connections continue at capacity, and previously unseen local/fallback connection keys are denied fail-closed (policy close) without deleting active budgets. When using `sync_mode: "redis"`, frame counters are stored in Redis and the local DashMap is only used as a fallback.

### UDP Rate Limiting

**What it stores:** Per-client-IP datagram and byte rate counters. The local (and Redis-fallback) DashMap uses the normalized `FERRUM_POOL_SHARD_AMOUNT`.

**Default limit:** 100,000 entries (hardcoded `MAX_STATE_ENTRIES`).

**Config field:** N/A (hardcoded constant).

**Cleanup mechanism:** Sampled periodic sweeps (every 100,000 datagram hooks, cooldown-gated to once per second) prune idle client state below the 100,000 hard cap. Hard cardinality is enforced by atomic reservation on admission: existing client IPs continue at capacity, and previously unseen local/fallback IPs are dropped fail-closed. An over-cap observation keeps new-IP admission closed and may reclaim idle keys, but the shared atomic gate permits at most one full-map scan per second and never deletes still-active budgets. When using `sync_mode: "redis"`, datagram and byte counters are stored in Redis and the local DashMap is only used as a fallback.

### GraphQL Rate Limiting

**What it stores:** Per-key rate counters for GraphQL per-operation rate limiting. The local (and Redis-fallback) DashMap uses the normalized `FERRUM_POOL_SHARD_AMOUNT`.

**Default limit:** 100,000 entries (hardcoded `MAX_STATE_ENTRIES`).

**Config field:** N/A (hardcoded constant).

**Cleanup mechanism:** Sampled piggyback sweeps (every 1,024 rate checks, cooldown-gated to at most once per second) prune idle keys below the hard cap. Hard cardinality is enforced by atomic reservation on admission: existing keys continue at capacity, and previously unseen local/fallback keys are denied fail-closed without deleting active budgets. When using `sync_mode: "redis"`, counters are stored in Redis with TTL-based key expiration and the local DashMap is only used as a fallback.

### gRPC Method Router Rate Limiting

**What it stores:** Per-key rate counters for gRPC per-method rate limiting. The local (and Redis-fallback) DashMap uses the normalized `FERRUM_POOL_SHARD_AMOUNT`.

**Default limit:** 100,000 entries (hardcoded `MAX_STATE_ENTRIES`).

**Config field:** N/A (hardcoded constant).

**Cleanup mechanism:** Sampled piggyback sweeps (every 1,024 rate checks, cooldown-gated to at most once per second) prune idle keys below the hard cap. Hard cardinality is enforced by atomic reservation on admission: existing keys continue at capacity, and previously unseen local/fallback keys are denied fail-closed without deleting active budgets. When using `sync_mode: "redis"`, counters are stored in Redis with TTL-based key expiration and the local DashMap is only used as a fallback.

### Response Caching

**What it stores:** Cached backend response bodies with headers, keyed by request path and cache key rules. The cache, Vary-index, and uncacheable-predictor DashMaps use the normalized `FERRUM_POOL_SHARD_AMOUNT`.

**Default limit:** 10,000 entries and 100 MiB retained response-entry bytes.

**Config fields:** `max_entries`, `max_entry_size_bytes`, and `max_total_size_bytes` (in plugin config JSON).

**Cleanup mechanism:** Freshness-based expiration (`ttl_seconds` fallback plus backend `Cache-Control`, `Age`, and `Date`). Cache hits emit a current `Age` header. Stores hold a narrow admission/accounting lock so `max_total_size_bytes` is an exact upper bound on the plugin's accounted approximate entry footprints across concurrent stores and replacements. When a store would exceed `max_total_size_bytes`, expired entries are reclaimed through an expiration-ordered live index and the store is skipped only if it still does not fit; fresh entries are never displaced for byte admission. When the cache exceeds `max_entries`, oldest entries are removed from the insertion-ordered eviction queue to bring the count below the limit.

### AI Semantic Cache

**Replay contract:** Entries retain finalized application JSON, decoded from
transport encoding. Ordinary application body rewrites run once; current response
inspection, mandatory redaction, live header rules, and negotiated compression
still apply on hits. Provider-managed Responses conversations and Gemini retained
contexts bypass replay. Other unmodeled root context and Cohere SYSTEM history
remain exact scope dimensions; see the [plugin contract](plugins.md#ai_semantic_cache).

**What it stores:** Cached LLM responses keyed by family-correct prompt text (exact keys preserve LLM-significant case and whitespace; structural canonicalization remains for JSON key order and numeric sampling params). Lookup runs at priority 4057 in the final-request-body hook, so the prompt bytes and the backend-visible header/query/destination partition are the fully transformed ones the provider would receive, not the pre-transform request. When `semantic_similarity_enabled` is true, local cache entries can also carry prompt embeddings and are indexed in a local HNSW vector snapshot for semantic lookup after exact misses.

**Default limit:** 10,000 entries. In semantic mode, HNSW snapshot memory and periodic full-index rebuild CPU also scale with this count and are charged against `max_total_size_bytes`.

**Config fields:** `ttl_seconds`, `max_entries`, `max_entry_size_bytes`, `max_total_size_bytes`, `include_model_in_key`, `include_params_in_key`, `scope_by_consumer`, `anonymous_caller_scope`, and the optional semantic/Redis settings documented in [Plugins](plugins.md#ai_semantic_cache).

Retention counts, sizes, and timeouts must be positive. Entry size must not exceed
the total budget; their hard ceilings are 16 MiB and 1 GiB respectively. Embedding
dimensions are capped at 16,384 and candidate count at 1,024. Redis mode requires
an endpoint and an integrity key of at least 32 UTF-8 bytes. Semantic mode requires
an admitted HTTP(S) embedding endpoint; authentication header values are validated
at construction without disclosing credentials.

**Cleanup mechanism:** TTL-based expiration (`ttl_seconds` config field). Expired-entry sweep and max-entries eviction (oldest-first) run off the request hot path in throttled, non-overlapping lifecycle-owned workers (at most once every 30 seconds), so no single request pays the full-map scan or oldest-entry selection. The optional semantic vector snapshot is rebuilt by the same lifecycle owner after local semantic entries are inserted or evicted, at most once every 30 seconds after the first indexed semantic entry. Generation drop/reload cooperatively cancels these workers; blocking-pool work already scheduled may finish before releasing its bounded reservation. `max_total_size_bytes` is a hard retained-byte budget covering response bodies, headers, scope keys, embeddings, published HNSW generations, and in-flight rebuild workspace via lock-free leases, enforced synchronously on the store path (independent of the background eviction); failed/superseded/cancelled rebuilds release candidate reservations promptly. Concurrent stores that cannot reserve are skipped; same-key replacement drops the displaced entry's lease so overwritten bytes release immediately. In Redis mode, `redis_local_copy_max_bytes` adds a separate memory limit for copies of entries read from Redis; it is not part of `max_total_size_bytes`, so each plugin instance can hold up to the sum of the two, plus one entry. An answer still being sent to a client after its entry was removed is not counted in either. Redis is treated as an untrusted trust boundary: every hit is byte-bounded before allocation, schema-versioned, authenticated with a seal timestamp, and re-validated against the same TTL/status/content-type/size/JSON/header admission contract as a local store, with invalid or cross-version entries quarantined rather than served. An authentic but expired entry is a plain miss and is never quarantined. Failed quarantine deletes are rate-limited and counted without logging key/payload material, and a bounded per-instance local suppressor (fingerprint + 30s TTL, constant-work capacity eviction) prevents immediate re-download/parse/delete amplification of the same poisoned remote value while still reconsidering repaired replacements within that bound. The same marker is claimed before a compare-and-delete dials, so concurrent requests on one poisoned key collapse to a single quarantine, and each instance runs at most 4 dedicated quarantine connections at once without making requests wait for one. Quarantine fingerprints are computed only for inadmissible Redis values, not on every valid hit.

### Request Deduplication

**What it stores:** Idempotency keys with cached responses for POST/PUT/PATCH deduplication.

**Default limit:** 10,000 entries, 1 MiB per completed response entry, and 100 MiB retained completed response-entry bytes.

**Config fields:** `max_entries`, `max_entry_size_bytes`, and `max_total_size_bytes` (in plugin config JSON).

**Cleanup mechanism:** TTL-based expiration (`ttl_seconds` config field). Completed-response retention is bounded by `max_entry_size_bytes` and exact local `max_total_size_bytes` accounting; oversized or over-cap responses return normally and are not retained. In local mode, skipped responses clear their local in-flight marker immediately. Streamed non-buffered responses are not retained; their in-flight marker is released on a clean stream completion and is otherwise retained until `inflight_ttl_seconds` when the stream is interrupted (client disconnect or backend error). When the local cache exceeds `max_entries`, expired entries are evicted first, then oldest completed entries are removed. Active in-flight markers are not evicted while live. When using `sync_mode: "redis"`, completed responses are stored in Redis with TTL-based key expiration only after retained-response and serialized-payload per-entry size admission; oversized responses are not written. Responses skipped only by the local total cap still attempt Redis publication, and local plus distributed in-flight locks are released only when that publication succeeds, is skipped by per-entry admission, or a streamed non-buffered response completes cleanly; an interrupted streamed response leaves its locks to expire under `inflight_ttl_seconds`.

### SOAP WS-Security Nonce Cache

**What it stores:** Used nonces for replay protection in WS-Security authentication.

**Default limit:** 100,000 entries and 64 MiB total retained nonce-key UTF-8 payload bytes, with each encoded nonce capped at 512 characters. Claims are retained for a fixed 93,601 seconds (~26 h), so those caps sustain roughly 1 authenticated PasswordDigest request per second; the 1,000,000-entry ceiling sustains roughly 10 per second, and higher rates need `nonce.replay_scope: shared`. The byte counter counts each canonical encoded nonce's one shared immutable string allocation once; it does not claim to include hash/tree node or reference-count control-block overhead, which remains bounded by the entry cap.

**Config fields:** `nonce.max_cache_size` (default 100,000), `nonce.max_encoded_length` (default 512), and `nonce.max_total_cache_bytes` (default 67,108,864). Retention itself is **not configurable**: every claim is held for the fixed 93,601-second horizon on both the process and the shared (Redis) path, because replay state outlives the generation that wrote it and a later reload may widen the acceptance window after a shorter retention has already elapsed — see [`soap_ws_security`](plugins.md#the-claim-must-outlive-the-token). There is no `nonce.cache_ttl_seconds` key; supplying it fails admission as an unknown key, as does the `nonce_replay_protection` alias.

**Cleanup mechanism:** TTL-based expiration through an exact `BTreeMap` age index. The lookup map and age index share the same immutable nonce allocation, so the index does not retain a second nonce string and cannot accumulate stale queue records. A nonce is retained only after its PasswordDigest verifies, and its encoded length is checked before Base64 decoding. When either the entry cap or retained-key-byte cap is reached, the age index is walked from its oldest end and **only entries already past the fixed 93,601-second retention horizon are reclaimed**; the walk stops at the first still-live entry. There is no forced eviction of live entries — a nonce claimed inside its window keeps replay protection for the whole window, and because that horizon is a schema-wide constant rather than a per-generation value, no reload — narrowing or widening, and however long after the claim was made — can expire, refresh, or under-protect a claim another generation made. One request reclaims at most 64 indexed entries and every examined/removed entry costs O(log n); no request scans the lookup map or constructs candidates proportional to `max_cache_size`. If that bounded reclamation cannot free entry *and* byte room — or state is inconsistent/poisoned, or checked accounting fails — the request fails closed (HTTP 401) and the nonce is not recorded. A rejected claim never removes a live entry; any bounded expired-entry reclamation remains committed, so retries converge safely after enough state has expired. Size the two caps for peak authenticated PasswordDigest rate × 93,601 s: under-provisioning surfaces as `401` rejections rather than as a silent replay window. Admission, reclamation, and retained-byte accounting share one narrow mutex so concurrent claims cannot overshoot either hard cap (same-key races resolve as replay or in-place refresh without a new reservation).

### LDAP Auth Cache

**What it stores:** Successful LDAP bind results (a process-random HMAC over the exact presented username and password -> canonical identity, entry DN, expiry timestamp and last group-check time) to avoid repeated LDAP round-trips. When enabled, two further maps share `max_cache_entries` as their cap: rejected credentials (`negative_cache_ttl_seconds`, an HMAC digest -> expiry) and per-username failure runs (`max_failed_attempts_per_user`, an HMAC digest of the case-folded username -> consecutive-failure count and backoff deadline). Those two are retained across compatible reloads of the same plugin config and never evict a live failure run; a full tracker refuses untracked usernames with `500`. The HMAC prevents a cache-only disclosure from exposing a reusable fast password verifier; a full process-memory compromise can still recover the in-process HMAC key.

**Default limit:** 10,000 entries. Caching is disabled by default.

**Config field:** `cache_ttl_seconds` (default `0`, disabled; maximum `86,400` seconds / 24 hours), `group_cache_ttl_seconds` (default `60`; maximum `86,400`) and `max_cache_entries` (default `10,000`; maximum `1,000,000`).

**Revocation lag:** a hit skips the bind, so a password change or account disablement takes effect only when the entry expires (`cache_ttl_seconds`; values above 900 seconds log a warning). With `required_groups`, a hit older than `group_cache_ttl_seconds` since its last group check re-runs the group search first; a user removed from every required group is refused and evicted.

**Cleanup mechanism:** TTL-based expiration is checked on lookup. Admission uses atomic entry accounting to preserve the hard cap during concurrent authentication. At capacity, one existing entry is replaced for each new admission; the request path never performs a full-cache scan.

### OAuth2 Introspection Cache

**What it stores:** Per-provider SHA-256 token keys and bounded normalized authorization results. Active entries contain only the authorization outcome, canonical identity/display values, and rendered configured claim-header values; Ferrum does not retain the provider's arbitrary full JSON response. Negative entries record only an inactive decision and expiry.

**Default limits:** 10,000 entries, 16 KiB of normalized data per active entry, and 16 MiB total retained bytes per provider. Active entries receive 75% of the entry slots and negative entries receive 25%, so inactive-token churn cannot evict active decisions and active traffic cannot consume the negative partition. The negative byte partition covers that class's fixed key/entry footprint; active results receive the remaining retained-byte capacity. Up to 16 providers may be configured, so multiply the per-provider total budget when sizing a process.

**Config fields:** `providers[].max_cache_entries` (default `10000`, range `100..=100000`), `providers[].max_cache_entry_bytes` (default `16384`, range `256..=65536`), and `providers[].max_cache_total_bytes` (default `16777216`, range `1048576..=67108864`). The total must cover the configured entry ceiling's minimum token-key, entry-state, and fixed eviction-index footprint plus one maximum-sized normalized result. Invalid combinations reject configuration rather than silently reducing a limit.

**Cleanup mechanism:** Expiry is removed on lookup. Saturated admission examines at most 16 deterministic second-chance tickets at a time, reclaiming expired entries before cold live entries and giving recently hit entries one protected pass. It never scans the complete map or allocates workspace proportional to cache size. Count and retained bytes are reserved before map publication and released by the owning entry on eviction, expiry, a superseded/raced admission, reload, or generation drop. Each class uses an independent non-blocking atomic admission guard; contention, an oversized normalized result, or unavailable room skips caching without changing the valid provider authorization result.

### JWKS Cache

**What it stores:** JWKS key sets fetched from remote JWKS endpoints, or read from admin-managed JWKS records (`jwks_source: managed://jwks/<id>#jwks`, keyed by that canonical reference), shared across all `jwks_auth` and `oidc_relying_party` plugin instances. A managed entry re-reads its record at the same refresh interval and immediately after a local `/admin/tls/jwks` write; it is fresh while the record is present and drops every key once the record is withdrawn (see [plugins.md](plugins.md#managed-jwks-records)).

**Default limit:** No hard entry cap -- bounded by the number of configured JWKS provider URLs (typically 1-3 per plugin instance).

**Config fields:** Entry count equals configured provider count. Trust retention is controlled by `jwks_max_stale_seconds` (default `3600` seconds / 1 hour, maximum `86400` seconds / 24 hours); `0` is invalid and cannot disable expiry. A remote provider may set a provider-specific override.

**Cleanup mechanism:** Periodic background refresh (`jwks_refresh_interval_secs`, default `900` seconds). The global JWKS store is keyed by provider URL, so duplicate URLs across plugin instances share a single cache entry and deterministically use the minimum refresh interval and minimum maximum-stale requirement of active consumers. The store records monotonic last-success and last-attempt times plus a bounded failure class/count. Failed, empty, malformed, oversized, or non-2xx refreshes preserve the key map for diagnostics and a finite grace interval without advancing trust; verification fails closed after the deadline. Empty and failed refreshes use a 5s/15s/30s capped retry sequence (or the shorter configured refresh interval). A later valid non-empty response atomically replaces keys and restores trust. Discovery success alone does not refresh key age. A `discovery_url` provider re-runs OIDC discovery every `jwks_refresh_interval_secs` after its first resolution; a changed `jwks_uri` is adopted only once its key set has usable keys, and the superseded store is retired when nothing else references it. Independently of the periodic cadence, a token naming a non-empty `kid` the trusted key set does not contain asks the store for one out-of-band fetch, rate-limited to at most one per `kid_miss_refresh_cooldown_seconds` (default `30`, `0` disables) so a key rotation does not cost a full refresh interval of blanket 401s; the triggering request still fails closed and the periodic deadline and retry backoff are left unchanged. Authenticated metrics and `/health`/`/status` detail aggregate **active remote** stores only by `fresh`/`grace`/`expired` and fixed failure class, never by URL or key/token data. "Active" means claimed by a committed plugin generation: a store an OIDC discovery task resolves after that generation was published becomes active immediately, without waiting for another reload, while a staged or rejected generation never contributes. Unauthenticated `/health`/`/status` keep the coarse `status`+`ready` shape: grace degrades while remaining ready, expiry makes the gateway not-ready/`unavailable`, and no active remote JWKS stays neutral — all from an O(1) precomputed aggregate with monotonic deadlines. See the [`jwks_auth` plugin reference](plugins.md#jwks_auth).

### JWKS Verified-Token Cache

**What it stores:** The verified claims of tokens that `jwks_auth` providers verified before, in one cache for the whole process. A provider stores a token when it verifies it and a table of token fingerprints shows that the token was verified shortly before. That table is shared by all providers and approximate, so the earlier check can also have been by another provider. An entry is keyed by the provider instance and the SHA-256 of the whole token, so providers and configuration generations never share one. It skips only the repeated signature check; [plugins.md](plugins.md#jwks_auth) (**Repeated tokens**) lists what every request still evaluates, and which refused requests can leave claims behind. A token that fails verification is never stored, so a caller without a validly signed token cannot fill the cache.

**What it saves:** A token that only one provider sees is verified in full on its first two requests, and at least once more after anything that ends its entry: the 15-minute limit, a JWKS refresh that returns another document, a withdrawn managed record, eviction, or a configuration change that rebuilds the plugin. A refresh that returns the same document, byte for byte, ends nothing. The share of requests that skip the check therefore depends on how often each token is used. By calculation, with default settings, even use, and an unchanged JWKS document, 512 tokens that live for one hour skip about 93% of the checks at 10 requests per second in total and 52% at 1 request per second. An identity provider whose response differs each time, for example in the order of its keys, lowers this to about 92% and 42%, and to 24% at 10 requests per second while clients with unknown `kid` values cause a refetch every 30 seconds (`kid_miss_refresh_cooldown_seconds`).

**Default limits:** 64 MiB for the process, 32 KiB per entry, and tokens up to 8 KiB. The process limit covers the sum of an estimate for each entry: 512 bytes plus the size of its parsed claims, which take several times the space of the token text. It is not an exact limit on memory: new entries count only at the next cleanup, so a burst can exceed it by a few MiB for up to a minute; the allocator can round each allocation up, and a fixed 256 KiB table of token fingerprints, which recognizes a token's second use, comes on top. In a test with typical access tokens of 15 claims, a full cache held about 11,000 tokens in 58 MiB of allocated memory.

**Env var:** `FERRUM_JWKS_VERIFIED_TOKEN_CACHE_MAX_BYTES` (default `67108864`, from `32768` to `1073741824`) sets the process limit. `0` turns the cache off for every `jwks_auth` instance, including the one that mesh mode generates, and wins over `cache_verified_tokens: true`.

**Config fields:** `cache_verified_tokens` (default `true`). `false` keeps this plugin instance out of the cache.

**Cleanup mechanism:** An entry can be used until the token's `exp` plus the clock skew, and for at most 15 minutes after the signature was last checked. Its memory is freed soon after that while the cache is being used, and by a sweep every minute when it is not. When the cache is full, tokens that are used more often are preferred, so a token can stay out of the cache and is then verified on every request. Entries of a replaced key set or of a replaced plugin instance can no longer be used; they are freed at the same deadlines. Looking a token up or storing one can make that request wait briefly when many entries expire or are stored at once.

### TCP Connection Throttle

**What it stores:** Active TCP/TCP+TLS connection counts per consumer or canonical client IP. Accounting is process-local, and the map uses the normalized `FERRUM_POOL_SHARD_AMOUNT`. Every replica has an independent map, so aggregate deployment capacity is the configured per-key limit multiplied by the number of replicas receiving that key's connections.

**Default limit:** No hard entry cap -- bounded by unique clients with active connections.

**Config fields:** `max_connections_per_key` (required, controls the per-key connection limit, not the map size) and `ipv6_prefix`.

**Cleanup mechanism:** Each admission owns an opaque permit bound to the exact counter entry it incremented. An entry is created at one connection, and the permit release that takes it to zero removes it inline while holding the same DashMap entry guard used by admission, so the map never holds a zero-count entry and there is no background sweep. Accounting state is shared across compatible cache generations by plugin namespace/config ID. Removing the policy removes the state from the cache registry; old connection permits retain only that retired state until they release.

### API Chargeback

**What it stores:** Per-consumer charge accumulators with nanosecond-precision timestamps for staleness detection.

**Default limit:** Hard budgets on retained billing rows and bytes. `max_entries` defaults to `100000` and `max_retained_bytes` defaults to `67108864` (64 MiB). When the retained-entry budget is exhausted, new identities fold into a single internal `__cardinality_overflow__~sha256:ferrum-edge/api-chargeback/overflow/v1` aggregate row (per-identity attribution is lost; invoice totals are preserved).

**Config fields:** `max_entries`, `max_retained_bytes` (process-global — every enabled instance must use the same values), and `render_cache_ttl_seconds` (default `5`).

**Cleanup mechanism:** A background eviction task runs periodically and removes entries that have not been updated within the configured staleness window **and** whose current counters two delivered `GET /charges` responses to a collector whose admin JWT grants the `charges:collect` scope have already collected. Other authenticated reads (dashboards, operator `curl`, every `FERRUM_ADMIN_JWT_VIEWER_SECRET` token) collect nothing (GHSA-jjvr-vvwv-8qmh), so the billing collector's token must carry that scope. Idle age alone never deletes uncollected billing state; rows held past the TTL awaiting collection are reported by `ferrum_api_chargeback_uncollected_retained_entries` and by the JSON `registry.uncollected_retained_entries` field, and remain bounded by `max_entries` / `max_retained_bytes` (see [plugins.md](plugins.md#api_chargeback) → collection contract). The rendered Prometheus/JSON output is cached with a configurable TTL (`render_cache_ttl_seconds`, default 5s); `cache_invalidation_min_age_ms` is evaluated per format against that document's own timestamp. Registry saturation is exported via `ferrum_api_chargeback_registry_entries`, `ferrum_api_chargeback_registry_max_entries`, `ferrum_api_chargeback_registry_retained_bytes`, `ferrum_api_chargeback_registry_max_retained_bytes`, `ferrum_api_chargeback_identity_overflow_total`, `ferrum_api_chargeback_dropped_charges_total`, and `ferrum_api_chargeback_uncollected_retained_entries`.

### Prometheus Metrics

**What it stores:** Per-proxy, per-status-code metric counters and a cached rendered output string.

**Default limit:** Per-proxy families have no hard entry cap -- bounded by proxy count multiplied by observed status codes. Mesh request families are capped at `mesh_series_budget_per_family` (default 10,000 live series per family).

**Config fields:** `render_cache_ttl_seconds` (default `5`), `stale_entry_ttl_seconds` (default `3600`), `mesh_series_budget_per_family` (default `10000`).

**Cleanup mechanism:** Piggyback eviction on a render-cache miss (at most once per `render_cache_ttl_seconds`): every series not updated within `stale_entry_ttl_seconds` is removed, which is how series for removed proxies age out.

## Environment Variable Summary

| Variable | Default | Description |
|----------|---------|-------------|
| `FERRUM_ROUTER_CACHE_MAX_ENTRIES` | `0` (auto) | Router lookup cache size. `0` = auto-scale as `proxies x 3`, clamped to `[10_000, 1_000_000]`; explicit values are clamped to `[1_000, 10_000_000]` |
| `FERRUM_DNS_CACHE_MAX_SIZE` | `10000` | Maximum DNS cache entries |
| `FERRUM_DNS_TTL_OVERRIDE_SECONDS` | Disabled | Global DNS TTL override (native record TTL used by default) |
| `FERRUM_DNS_MIN_TTL_SECONDS` | `5` | Minimum TTL floor for DNS records |
| `FERRUM_DNS_FAILED_RETRY_INTERVAL_SECONDS` | `10` | Failed DNS retry interval (`0` = disabled) |
| `FERRUM_STATUS_COUNTS_MAX_ENTRIES` | `200` | Maximum HTTP status code counter entries |
| `FERRUM_MAX_CONCURRENT_REQUESTS_PER_IP` | `0` | Per-IP concurrent request limit (`0` = disabled) |
| `FERRUM_WEBSOCKET_MAX_CONNECTIONS_PER_IP` | `0` | Per-IP upgraded WebSocket session limit (`0` = disabled) |
| `FERRUM_PER_IP_CLEANUP_INTERVAL_SECONDS` | `60` | Cleanup interval for per-IP zero-count entries |
| `FERRUM_CIRCUIT_BREAKER_CACHE_MAX_ENTRIES` | `10000` | Maximum circuit breaker state entries |
| `FERRUM_JWKS_VERIFIED_TOKEN_CACHE_MAX_BYTES` | `67108864` | Memory limit of the `jwks_auth` verified-token cache (`0` = disabled) |
| `FERRUM_POOL_CLEANUP_INTERVAL_SECONDS` | `30` | Connection pool cleanup sweep interval |
| `FERRUM_UDP_CLEANUP_INTERVAL_SECONDS` | `10` | UDP session cleanup sweep interval |
| `FERRUM_UDP_MAX_SESSIONS` | `10000` | Maximum concurrent UDP sessions per proxy |

## Plugin Config Field Summary

| Plugin | Config Field | Default | Description |
|--------|-------------|---------|-------------|
| `response_caching` | `max_entries` | `10000` | Maximum cached responses |
| `response_caching` | `max_entry_size_bytes` | `1048576` | Maximum single cached response body |
| `response_caching` | `max_total_size_bytes` | `104857600` | Maximum accounted approximate retained response-entry footprint |
| `ai_semantic_cache` | `max_entries` | `10000` | Maximum cached LLM responses |
| `ai_semantic_cache` | `redis_local_copy_max_bytes` | `0` | Memory limit for in-memory copies of entries read from Redis, on top of `max_total_size_bytes`; `0` keeps none, maximum 1 GiB |
| `request_deduplication` | `max_entries` | `10000` | Maximum tracked idempotency keys |
| `request_deduplication` | `max_inflight_entries` | `max_entries` | Hard ceiling on live in-flight markers (executing plus interrupted requests retained until `inflight_ttl_seconds`); a new key past it gets `503` |
| `request_deduplication` | `max_entry_size_bytes` | `1048576` | Maximum retained completed response entry |
| `request_deduplication` | `max_total_size_bytes` | `104857600` | Exact maximum retained local completed response-entry bytes |
| `rate_limiting` | `max_state_entries` | `100000` | Hard ceiling on distinct local/Redis-fallback rate-limit keys (1–10,000,000); unseen keys are refused at the cap |
| `soap_ws_security` | `nonce.max_cache_size` | `100000` | Maximum tracked nonces |
| `soap_ws_security` | *(fixed, not configurable)* | `93601`s | Nonce claim retention — `max created_max_age_seconds + 2 x max created_clock_skew_seconds + 1`, the widest window the schema admits, so a later reload cannot outlive a claim |
| `soap_ws_security` | `nonce.max_encoded_length` | `512` | Maximum encoded `wsse:Nonce` length |
| `soap_ws_security` | `nonce.max_total_cache_bytes` | `67108864` | Maximum retained nonce-key UTF-8 payload bytes (one count per shared key allocation) |
| `ldap_auth` | `max_cache_entries` | `10000` | Maximum cached LDAP bind results (1–1,000,000) |
| `ldap_auth` | `cache_ttl_seconds` | `0` | LDAP cache entry TTL (`0` = disabled; maximum `86400`) |
| `ldap_auth` | `group_cache_ttl_seconds` | `60` | Longest a cached entry is admitted without re-checking `required_groups` (`0` = every hit; maximum `86400`) |
| `ldap_auth` | `negative_cache_ttl_seconds` | `0` | How long an exact rejected username/password pair is refused without a directory round trip (`0` = disabled; maximum `300`) |
| `ldap_auth` | `max_failed_attempts_per_user` | `0` | Consecutive directory rejections after which a username is refused for `failed_attempt_backoff_seconds` (default `60`, 1–3,600) without a directory round trip (`0` = disabled; maximum `1000`) |
| `oauth2_introspection` | `providers[].max_cache_entries` | `10000` | Per-provider hard entry ceiling, split 75/25 between active and negative results |
| `oauth2_introspection` | `providers[].max_cache_entry_bytes` | `16384` | Maximum normalized active authorization-result bytes retained per token |
| `oauth2_introspection` | `providers[].max_cache_total_bytes` | `16777216` | Per-provider total retained bytes, including fixed eviction indexes and entry/key state |
| `jwks_auth` | `jwks_refresh_interval_secs` | `900` | JWKS key set refresh interval (`1`–`86400`; no greater than effective maximum stale) |
| `jwks_auth` | `jwks_max_stale_seconds` | `3600` | Maximum trust age for the last validated non-empty remote JWKS (`0` invalid; maximum `86400`) |
| `jwks_auth` | `cache_verified_tokens` | `true` | Whether repeated tokens skip the signature check (one cache for the process, limited by `FERRUM_JWKS_VERIFIED_TOKEN_CACHE_MAX_BYTES`) |
| `jwks_auth` | `kid_miss_refresh_cooldown_seconds` | `30` | Minimum spacing between out-of-band JWKS refetches triggered by an unknown JWT `kid` (`0` disables; maximum `3600`) |
| `api_chargeback` | `max_entries` | `100000` | Hard ceiling on retained billing rows (complete registry entry keys) |
| `api_chargeback` | `max_retained_bytes` | `67108864` | Hard ceiling on retained billing-row bytes |
| `api_chargeback` | `render_cache_ttl_seconds` | `5` | Rendered output cache TTL |
| `prometheus_metrics` | `render_cache_ttl_seconds` | `5` | Rendered output cache TTL |
| `prometheus_metrics` | `stale_entry_ttl_seconds` | `3600` | Idle metric-series TTL |
| `prometheus_metrics` | `mesh_series_budget_per_family` | `10000` | Hard ceiling on live mesh series per family |

Rate limiting plugins (`ai_rate_limiter`, `ws_rate_limiting`, `udp_rate_limiting`, `graphql`, `grpc_method_router`) use hardcoded maximum entry constants (50,000-100,000) and are not configurable via plugin config; `rate_limiting` alone exposes its cap as `max_state_entries` (default 100,000). These limits are intentionally high to avoid false rejections under normal traffic patterns while still preventing unbounded growth from IP/key churn. Counter storage supports only local memory and Redis; there is no database-backed counter policy.
