# Connection Pooling

Ferrum Edge includes enterprise-grade connection pooling that significantly improves performance by reusing HTTP/HTTPS/WebSocket connections. Pool key generation uses thread-local `String` buffers so that cache hits (99%+ of requests) incur zero heap allocation — only the cold path (first request per unique proxy config) allocates for DashMap insertion.

## Hybrid Configuration

Connection pooling uses a **hybrid configuration** with global defaults and per-proxy overrides.

### Global Environment Variables

```bash
# Set global defaults (optional - shown with defaults)
FERRUM_POOL_MAX_IDLE_PER_HOST=256
FERRUM_POOL_IDLE_TIMEOUT_SECONDS=90
FERRUM_POOL_ENABLE_HTTP_KEEP_ALIVE=true
FERRUM_POOL_ENABLE_HTTP2=true
FERRUM_POOL_TCP_KEEPALIVE_SECONDS=60
FERRUM_POOL_HTTP2_KEEP_ALIVE_INTERVAL_SECONDS=30
FERRUM_POOL_HTTP2_KEEP_ALIVE_TIMEOUT_SECONDS=45
# HTTP/2 flow control tuning
FERRUM_POOL_HTTP2_INITIAL_STREAM_WINDOW_SIZE=8388608       # 8 MiB
FERRUM_POOL_HTTP2_INITIAL_CONNECTION_WINDOW_SIZE=33554432   # 32 MiB
FERRUM_POOL_HTTP2_ADAPTIVE_WINDOW=false                 # default (issue #5464)
FERRUM_POOL_HTTP2_MAX_FRAME_SIZE=1048576                # default: 1 MiB
FERRUM_POOL_HTTP2_MAX_CONCURRENT_STREAMS=1000
```

### Per-Proxy Overrides

```yaml
proxies:
  - id: "high-traffic-api"
    pool_enable_http2: false
    pool_tcp_keepalive_seconds: 30
    pool_http2_keep_alive_interval_seconds: 15
    pool_http2_keep_alive_timeout_seconds: 5
    pool_http2_initial_stream_window_size: 16777216   # 16 MiB
    pool_http2_initial_connection_window_size: 67108864  # 64 MiB
    # Adaptive is off by default (issue #5464). Enabling it can deadlock a
    # connection under concurrent large bidirectional streams, especially
    # when both peers enable adaptive windowing (issue #6073,
    # https://github.com/hyperium/h2/issues/975). An explicit window override
    # without an explicit adaptive setting auto-disables adaptive.
    pool_http2_adaptive_window: false
```

**Adaptive vs fixed window precedence:** shipped default is adaptive off (`false`, issue #5464), so the fixed 8 MiB / 32 MiB windows apply. When adaptive is enabled, hyper/reqwest adaptive windowing **replaces** `initial_stream_window_size` / `initial_connection_window_size`: both restart at 65535 bytes and the connection window grows only as the link is measured, which fragments hundreds of concurrent streams into sub-256-byte DATA frames and can trip h2's small-frame flood budget (`GOAWAY ENHANCE_YOUR_CALM too_many_data_frames`). Its BDP PING/SETTINGS traffic can also permanently deadlock a connection under concurrent large streams sending bodies in both directions, especially when both peers enable adaptive windowing and stop reading while a control-frame write waits for socket capacity (issue #6073, [hyperium/h2#975](https://github.com/hyperium/h2/issues/975)). Keep this option off unless its throughput benefit is needed and the connection workload is understood. Setting an explicit stream or connection window (global env/`ferrum.conf` or per-proxy `pool_http2_initial_*_window_size`) without also setting adaptive explicitly auto-disables adaptive at that config layer so the fixed windows take effect. Setting adaptive explicitly (including `true` alongside window overrides) remains authoritative. Direct `PoolConfig` construction for tests/code paths is unchanged — precedence applies only during env and per-proxy resolution.

The adaptive setting controls the hyper/reqwest backend HTTP/2 pools. HBONE uses a separate raw-`h2` window policy: when adaptive is enabled, it raises its initial stream and connection windows to at least 16 MiB and 64 MiB respectively; it does not enable hyper/reqwest BDP probing or its PING/SETTINGS behavior.

Ferrum has no per-connection request cap (close-after-N-requests): the shared reqwest/hyper HTTP client pool does not expose a stable knob for it, so no proxy field carries one. DestinationRule `connectionPool.http.maxRequestsPerConnection` is reported as deferred in Istio status.

## Configuration Reference

| Setting | Global Default | Description |
|---------|----------------|-------------|
| `FERRUM_POOL_MAX_IDLE_PER_HOST` | `256` | Maximum idle connections per backend host. Must be between 4 and 1024 |
| `FERRUM_POOL_IDLE_TIMEOUT_SECONDS` | `90` | Seconds before idle connections are closed. Any `u64`, including `0` |
| `FERRUM_POOL_ENABLE_HTTP_KEEP_ALIVE` | `true` | Mainly a TCP keepalive switch; it does **not** disable HTTP connection reuse on TCP backends. While `true`, pooled TCP backend sockets (reqwest client, direct HTTP/1.1, HTTP/2, gRPC, mesh mTLS, HBONE) get TCP keepalive with idle time `FERRUM_POOL_TCP_KEEPALIVE_SECONDS`. With `false` they get none, except that the reqwest client keeps its built-in 15 s keepalive. A per-port DestinationRule keepalive, where a pool honours one, applies either way. The flag gates connection reuse only for HTTP/1.1 to sidecar-ingress Unix backends and for HBONE inner connections (`false` dials a fresh inner connection per request); Unix h2c and gRPC still multiplex. See [configuration.md](configuration.md#connection-pooling). Accepted: `true`/`false`/`1`/`0` |
| `FERRUM_POOL_ENABLE_HTTP2` | `true` | Enable HTTP/2 multiplexing when supported. Accepted: `true`/`false`/`1`/`0` |
| `FERRUM_POOL_TCP_KEEPALIVE_SECONDS` | `60` | TCP keep-alive interval in seconds. Any `u64`, including `0` |
| `FERRUM_POOL_HTTP2_KEEP_ALIVE_INTERVAL_SECONDS` | `30` | HTTP/2 keep-alive ping interval in seconds, on active and idle connections (see [HTTP/2 Keep-Alive](#http2-keep-alive-application-layer)). Any `u64`, including `0`, which never pings an idle connection |
| `FERRUM_POOL_HTTP2_KEEP_ALIVE_TIMEOUT_SECONDS` | `45` | HTTP/2 keep-alive timeout in seconds. Any `u64`, including `0`; values below 10 warn |
| `FERRUM_POOL_HTTP2_INITIAL_STREAM_WINDOW_SIZE` | `8388608` | Backend HTTP/2 per-stream flow-control window (bytes). Default: 8 MiB. Must be between 65535 and 134217728 (128 MiB). Applies while adaptive windowing is off (the default); enabling adaptive replaces it with BDP probing that starts at 65535 bytes |
| `FERRUM_POOL_HTTP2_INITIAL_CONNECTION_WINDOW_SIZE` | `33554432` | Backend HTTP/2 connection-level flow-control window (bytes). Default: 32 MiB. Must be between 65535 and 134217728 (128 MiB). Same adaptive-vs-fixed precedence as the stream window; h2 sizes its small-DATA-frame flood budget to half this window |
| `FERRUM_POOL_HTTP2_ADAPTIVE_WINDOW` | `false` | Enable adaptive flow-control (BDP probing) on backend HTTP/2 connections. Off by default (issue #5464): when enabled it replaces the fixed initial windows with a 65535-byte start that can trip h2's small-frame budget under high stream concurrency, and its BDP PING/SETTINGS traffic can deadlock a connection carrying large bodies in both directions (issue #6073, hyperium/h2#975). Explicit window overrides auto-disable adaptive unless adaptive is also set explicitly. Accepted: `true`/`false`/`1`/`0` |
| `FERRUM_POOL_HTTP2_MAX_FRAME_SIZE` | `1048576` | Maximum backend HTTP/2 frame payload (bytes). Must be between 16384 and 1048576. Default: 1 MiB |
| `FERRUM_POOL_HTTP2_MAX_CONCURRENT_STREAMS` | `1000` | Max concurrent HTTP/2 streams per backend connection. When set, must be ≥ 1 |
| `FERRUM_POOL_HTTP2_CONNECTIONS_PER_HOST` | CPU cores (2-8) | HTTP/2 connections (shards) per backend host for the direct H2 and gRPC pools; also the ceiling for the mesh HBONE / mesh-mTLS pools. When set, must be ≥ 1 |
| `FERRUM_POOL_CLEANUP_INTERVAL_SECONDS` | `30` | Cleanup sweep interval for all connection pools |

> **Frontend vs backend HTTP/2 windows**: the `FERRUM_POOL_HTTP2_*` settings above control the **backend** (gateway-to-upstream) connection pool. The **frontend** (client-to-gateway) HTTP/2 listener uses separate, conservative defaults: `FERRUM_FRONTEND_H2_INITIAL_STREAM_WINDOW_SIZE` (256 KiB), `FERRUM_FRONTEND_H2_INITIAL_CONNECTION_WINDOW_SIZE` (2 MiB), `FERRUM_FRONTEND_H2_MAX_FRAME_SIZE` (16 KiB). Raise the frontend windows for benchmarking or trusted-network deployments; for the frame size, see [HTTP/2 Request Frame Size](infrastructure_sizing.md#http2-request-frame-size) first. See [configuration.md](configuration.md) for the full reference.

## Sizing `FERRUM_POOL_MAX_IDLE_PER_HOST`

This setting controls how many idle backend connections are kept alive per host. The default is **256**.

**Safety bounds:** Minimum **4**, maximum **1024**. Values outside this range refuse to start (`ferrum-edge validate` and `run` both fail).

**It is a ceiling, not a reservation.** The pool keeps only connections that concurrent requests actually opened, and each idle connection closes after `FERRUM_POOL_IDLE_TIMEOUT_SECONDS` (default 90). A backend serving 30 concurrent requests holds about 30 connections whatever the ceiling is.

**After a burst the pool shrinks by itself.** Checkout reuses the most recently returned connection, as hyper's own pool does. The connections a burst left behind therefore sit unused at the bottom of the idle set and close once idle for the timeout, while steady traffic keeps reusing the same few. The ceiling is not what returns a pool to its working size; the idle timeout is.

**A ceiling below a backend's sustained concurrency causes churn.** Under steady load most connections sit idle between requests. When more of them are idle at once than the ceiling allows, every check-in beyond it closes a connection, and a later request dials a new one. On the mesh runtime benchmark (issue #6793), churn cost about 2.5% of throughput and server CPU wherever it happened: a ceiling of 64 at 100 concurrent requests made about 4% of requests dial, and 256 at 500 about 1%. Where the ceiling stayed above concurrency (128 and 256 at 100 concurrent requests, 256 at 250) the pool dialed nothing beyond its initial connections, and throughput and server CPU were indistinguishable from a ceiling of 1024. The default, 256, is the smallest ceiling that matched 1024 through 250 concurrent requests per backend.

### Watching it

The direct HTTP/1.1 pool exports four families on `/metrics` (see [prometheus_metrics.md](prometheus_metrics.md)):

- `ferrum_connection_pool_h1_idle_connections`: idle connections at scrape time.
- `ferrum_connection_pool_h1_connections_opened_total` and `ferrum_connection_pool_h1_connections_reused_total`: dials and checkouts served from the idle set. Under steady load almost every checkout should reuse; dials also include fresh connections that replay an idle keep-alive race.
- `ferrum_connection_pool_h1_idle_evictions_total{reason}`: `expired` is the normal shrink after a burst, `closed` counts connections the backend closed while idle, and `retired` counts idle connections closed when a reload, certificate rotation or pool clear withdrew their backend. A steady `ceiling` rate means a backend's concurrency exceeds the ceiling and connections are being redialed, so raise it.

### When to raise it

Raise the ceiling, up to the maximum of **1024**, for a backend that sustains more concurrent requests per gateway or sidecar instance than the ceiling: a steady `ferrum_connection_pool_h1_idle_evictions_total{reason="ceiling"}` rate is the signal. The pool still keeps only the connections that concurrency opened.

### When to lower it

Lower the ceiling only to bound idle file descriptors after bursts. The typical case is many backends with bursty traffic under a tight `ulimit -n`: after a burst, each backend can hold up to its burst concurrency idle until the idle timeout. Keep the value at or above the steady concurrency per backend, or the churn above returns. With HTTP/2 backends a single connection multiplexes many requests, so few connections are ever idle and the ceiling rarely matters.

## Timeout Mechanisms

### TCP Keep-Alive (Transport Layer)
- Prevents connection drops by NAT/firewalls
- Sends packets every N seconds when idle
- Applies to ALL connections (HTTP/1.1, HTTP/2, WebSocket)
- On pooled backend connections the keepalive idle time is `FERRUM_POOL_TCP_KEEPALIVE_SECONDS` while `FERRUM_POOL_ENABLE_HTTP_KEEP_ALIVE` (per proxy `pool_enable_http_keep_alive`) is on; see the table above for what turning it off does per transport. Turning it off never stops HTTP connections to TCP backends from being reused. Keepalive settings are not part of the direct HTTP/2 and gRPC pool keys, so when proxies with different settings share such a pooled connection, it keeps the keepalive of the proxy that opened it. Direct (non-mesh) WebSocket backend connections use a fixed 60 s keepalive that these settings do not change

### HTTP/2 Keep-Alive (Application Layer)
- Detects dead HTTP/2 connections via PING frames
- Only applies to HTTP/2 connections
- More responsive than TCP keep-alive for HTTP/2
- Applies to idle pooled connections too, not only while requests are open. A peer that disappeared without closing (a crashed host, a dropped NAT mapping, a partition) sends nothing, so an idle connection to it would otherwise look ready until a request on it timed out. A PING that is not answered within `FERRUM_POOL_HTTP2_KEEP_ALIVE_TIMEOUT_SECONDS` closes the connection, and the next request dials a new one
- Applies to the reqwest, direct HTTP/2, gRPC and mesh mTLS pools while `pool_enable_http2` is on. An interval of `0` never pings an idle connection
- **Cost.** One PING and one acknowledgement (17 bytes each before TLS and TCP framing) per idle connection per interval. With the defaults (30 s interval, 90 s `FERRUM_POOL_IDLE_TIMEOUT_SECONDS`) an idle connection is pinged about three times before it is evicted; 10,000 idle connections send about 330 PINGs per second in total. For very large idle pools, raise the interval rather than turning keep-alive off
- **Peers that limit PINGs.** Some gRPC servers close a connection with `ENHANCE_YOUR_CALM` (`too_many_pings`) when they receive PINGs on a connection with no open stream more often than their policy allows. With the defaults the idle timeout evicts the connection first. If you raise the idle timeout for such a backend, raise `pool_http2_keep_alive_interval_seconds` as well, or permit keep-alive without calls on the server

### HTTP Timeouts (Request Layer)
- `backend_connect_timeout_ms`: Connection establishment (default: 5000ms)
- `backend_read_timeout_ms`: Request processing (default: 30000ms)
- Applies during active requests

**Recommended Relationships:**
- HTTP/2 keep-alive timeout should be about **1.5x** the HTTP/2 keep-alive interval (defaults: 45s / 30s)
- HTTP read timeout should be **2-3x** the HTTP/2 timeout
- TCP keep-alive should be **1.2-1.5x** the HTTP/2 interval

### Policy Fields and Cross-Proxy Sharing

The reqwest pool is keyed on **connection identity** (backend host/port, protocol, DNS override, TLS trust, mTLS credentials) **plus** an inspectable `rcfg=…` suffix for every client-level setting that `create_client` bakes into the shared `reqwest::Client` (idle timeout, TCP keepalive, H2 keepalive interval/timeout, adaptive-window flag, fixed initial windows when adaptive is off, max frame size). Those client-baked knobs cannot be applied per request; partitioning the key prevents silent first-creator-wins leakage across proxies that share an upstream.

Request-only policy fields stay out of the key and are applied at dispatch time on the `RequestBuilder`, so they're independent per proxy even when the underlying client is shared:

| Field | Per-proxy override respected? | Why |
|---|---|---|
| `backend_read_timeout_ms` | **Yes** — always the requesting proxy's value | Applied per-request as a header-wait around `send()` plus an idle-between-frames bound on streaming bodies (`IdleReadTimeoutBody`). Not a reqwest total timeout: that clock would kill legitimate SSE. |
| `backend_connect_timeout_ms` | **Yes** — always the requesting proxy's value | Applied per-request via `RequestBuilder::connect_timeout()` at dispatch time. The per-request `connect_timeout` API ships in a vendored copy of reqwest 0.13.4 with [seanmonstar/reqwest#3017](https://github.com/seanmonstar/reqwest/pull/3017) applied — see [`docs/upstream-reqwest-patches/001-per-request-connect-timeout/`](upstream-reqwest-patches/001-per-request-connect-timeout/README.md) for the lifecycle. Once the upstream PR merges in a release we consume, the vendored crate is dropped; the call sites already use the upstream API shape. |

**A connection that closes while a request is being queued.** A backend can reset or close a pooled HTTP/1.1 connection (idle keep-alive expiry, restart) at the same moment reqwest queues a request on it. hyper hands the request to the connection task over a tokio channel, and tokio checks for closure and publishes as two separate steps, so the request can land while the connection task is ending. hyper closes that channel and waits until every request already being queued has arrived before the task exits (since 1.13.0, [hyperium/hyper#4222](https://github.com/hyperium/hyper/pull/4222), issue #5714). That fails the request as never sent: hyper-util retries it on a new connection if the old one was reused (safe for any method, because no byte was written), and otherwise it becomes a pre-wire `502` (`connection_pool_error`). With an older hyper the request could wait for `backend_read_timeout_ms` and return `504`. Ferrum's own HTTP/1 pools that drive hyper directly (HBONE inner HTTP/1, Unix-socket backends) also give up a connection whose task is gone, in Ferrum code; see the direct HTTP/1.1 pools note below (#5720).

**Client-baked settings (reqwest `rcfg` key segment).** Divergent per-proxy values of `pool_idle_timeout_seconds`, TCP keepalive, and the H2 client knobs listed above produce distinct pool entries. Identical endpoint + identical effective `rcfg` values continue to share one client. Adaptive window (`aw=1`) replaces fixed initial windows in reqwest/hyper, so `sw`/`cw` are omitted from the key whenever adaptive is enabled (divergent fixed windows with adaptive on do not fragment); under the shipped fixed-window default (`aw=0`) the key carries `sw`/`cw`. `pool_max_idle_per_host` remains global-only by deliberate tradeoff — per-proxy values would over-fragment without a per-request escape hatch. Secrets never appear in pool keys.

The reqwest suffix is encoded from the same resolved `PoolConfig::for_proxy`
used to construct its client. A fixed window with no explicit adaptive setting
therefore records `aw0` and the effective `sw`/`cw` values, including clamps.
An implicit adaptive-off setting and an explicit `false` with identical windows
share one entry; distinct effective fixed windows use separate entries.

**Direct-H2 and native-gRPC keys** encode the effective `PoolConfig::for_proxy(...).http2_max_concurrent_streams` after `upstream_subset` (decimal, or `none` when the effective cap is unlimited). The raw per-proxy `Option` is not keyed: inheriting the process-wide global and setting that same number explicitly share one key, and a present override is clamped with `.max(1)` so `Some(0)` and `Some(1)` also share. Reqwest does not consume this builder knob, so it stays out of `rcfg`.

Both request timeouts can therefore be set independently per proxy without using distinct `dns_override` values to fragment the pool.

**One nuance for cold pools.** When two simultaneous requests from different proxies arrive at the same shared client and the pool entry is cold (or saturated), only one of them actually performs the TCP/TLS handshake — the others coalesce onto that pending connect via hyper's connection pool. The whole coalesced group resolves when the in-flight handshake finishes (or fails), so a sibling proxy with a tighter `backend_connect_timeout_ms` will not abort the connect early; it observes whatever the first poller's connect timeout governed. This is intrinsic to how hyper deduplicates concurrent connect attempts. In steady state, almost all dispatches reuse a warm idle connection and skip the coalescing window entirely, so this edge case rarely matters in practice. Paths that can hit it: the very first request to a backend after process start, demand spikes that exceed `pool_max_idle_per_host`, and eviction (idle timeout, RST/FIN, keepalive failure). If you need strictly independent connect timeouts including the cold-pool race, fragment the pool with a distinct `dns_override` per proxy.

**GenericPool create coalescing.** Direct-H2, gRPC, H3, and reqwest pools also coalesce concurrent cache-miss creates per pool key in `GenericPool` (`src/pool/mod.rs`): one creator, N−1 waiters. On success, waiters re-check the cache. On failure, the creator's error is captured as a cloneable `SharedPoolCreateError` (message + shared kind + the creator's canonical `ErrorClass` from the typed classifiers, no non-cloneable sources or secrets) and broadcast to every waiter for that generation, so a burst against a hard-down backend fails in about one connect budget instead of serially redialing. Waiter reconstruction preserves DNS, TLS, timeout, connection-refused/closed, protocol/ALPN, port-exhaustion, internal, and egress/policy-denial classifications so ErrorClass / health / retry diagnostics stay aligned with the creator. Creator cancellation does not broadcast a failure — waiters re-elect. A backend capability probe's failed create is shared only with other probes (issue #6032): the probe caps its connect budget at 5 s and connect timeout is not part of the pool key, so a live gRPC, direct-H2 or H3 request that joined a probe-owned create re-elects and dials under its own `backend_connect_timeout_ms`. Such a request can wait for the rest of the probe's budget plus its own full connect budget, never less than its route's. GenericPool itself has no durable negative cache; a later independent request starts a new creation generation. The gRPC affinity/spill policy adds the bounded cooldown described below and rechecks it after creator election, before a new physical attempt.

**Mesh pool create-failure broadcast.** The gateway-to-mesh HBONE pool (`src/proxy/hbone_pool.rs`) and the sidecar mesh-mTLS pool (`src/proxy/mesh_mtls_pool.rs`) are separate implementations that keep several transports per key, so they do not run through `GenericPool`. They share the same failure half through `SharedCreationSlot` (`src/pool/mod.rs`): the per-key creation mutex they already used, plus a generation-scoped broadcast of the creator's failure. A caller joins the cohort before it awaits the lock, so it is released by a failure only from an attempt that was still in flight when it arrived; a caller that arrives afterwards dials again, and there is no durable negative cache. Waiters receive the creator's own typed `HbonePoolError`, rebuilt cloneably, so error class, capability verdict, client-visible reason, and gRPC/H3 taxonomy mapping are identical to the creator's without a second dial. One physical dial records one pool-failure metric while every waiter still reports its own logical request outcome. The HBONE capability probe (`warmup_connection_via`) never publishes its failure, including a `ConnectTimeout` from its capped budget expiring inside the dial: a request that joined its cohort is elected creator next and dials under its own connect budget (issue #6032). The UDP datagram probe dials its own connection and joins no cohort.

Two things are deliberately NOT shared. Successful transports are not: a cold burst still grows the pool up to `FERRUM_POOL_HTTP2_CONNECTIONS_PER_HOST` (for calls from one HTTP/2 frontend connection, through the affinity spill below), and no caller is handed a connection whose trust/SVID/CRL generation it never observed. Deadlines raised against the *creator's own* connect budget are not broadcast either — a waiter may have a longer per-port `connect_timeout_ms`, so it keeps its own deadline and is elected as a fresh creator. Creator cancellation, panic, and success all release the lock without publishing.

**Direct HTTP/1.1 pools and a connection that closes while a request is queued.** The HBONE inner HTTP/1.1 pool and the Unix-socket backend pool drive `hyper::client::conn::http1` themselves, and each lease holds its connection's only request sender for the whole exchange. A backend can reset or close a pooled connection (idle keep-alive expiry, a restart) at the moment a request is queued on it. hyper hands the request to the connection task over a tokio channel, and tokio checks for closure and publishes as two separate steps, so the request can land while the connection task is going away. Since 1.13.0 hyper waits for such a request and cancels it when a connection ends by itself ([hyperium/hyper#4222](https://github.com/hyperium/hyper/pull/4222)). If the task is dropped before that, nothing reads the request, and nothing fails it while the sender is alive. Both dispatches therefore watch the sender's readiness while they wait for the response ([`src/proxy/h1_send_release.rs`](../src/proxy/h1_send_release.rs), issue #5720). Once the connection stops accepting requests they drop the lease, which drops the last sender and fails the stranded request as never sent. A reused lease is then replayed once on a fresh connection, which is safe for any method because no byte of the request, head or body, reached the backend. A fresh lease returns a pre-wire `502` (`connection_pool_error`). A response that arrived first always wins; if the lease was released in the same instant, the response is still returned and the closing connection is simply not pooled. Without the watch the request waited for `backend_read_timeout_ms` and returned `504`, or never completed when that timeout is `0`. The watch costs one readiness poll per wake of the response future and allocates nothing. The reqwest HTTP/1.1 path relies on hyper alone (issue #5714). HTTP/2 senders are clones shared with their pool, so dropping one would not release the channel; the watch covers HTTP/1.1 only.

## Protocol-Specific Recommendations

### HTTP/HTTPS APIs
```bash
FERRUM_POOL_IDLE_TIMEOUT_SECONDS=120
FERRUM_POOL_ENABLE_HTTP2=true
```

HTTP/1.1 client-facing listeners use vectored writes (`writev`) on both plaintext and TLS server paths. This lets hyper batch response headers and body chunks into fewer transport writes, which is most visible on bulk H1-TLS responses.

When an HTTPS backend is classified as HTTP/2-capable, plain HTTP traffic can use the direct H2 pool instead of reqwest. Nonzero global body-size limits (`FERRUM_MAX_REQUEST_BODY_SIZE_BYTES` / `FERRUM_MAX_RESPONSE_BODY_SIZE_BYTES`, including the defaults) are enforced in-path on that pool — declared overruns reject before dial/admission (`413` / `502`), and unknown-length bodies are bounded frame-by-frame — so operators keep both OOM protection and multiplexed H2. Direct-H2 responses still stream by default through the H2 coalescer. Only known large responses (`Content-Length >= 512 KiB`, within the response size limit) bypass coalescing; small, mid-sized, unknown-size, and gRPC streaming responses stay on the coalescing path. See [Response Body Streaming](response_body_streaming.md#response-body-coalescing) for the exact rules and [Size Limits](size_limits.md#direct-http2-pool-preference-vs-body-limits) for in-path enforcement.

### WebSocket Services
```yaml
pool_idle_timeout_seconds: 300
pool_enable_http2: false  # HTTP/1.1 recommended for WebSockets
```

### Auth-Protected APIs
```yaml
pool_enable_http2: false  # Better compatibility with auth plugins
```

## gRPC Pool Saturation

The dedicated `GrpcConnectionPool` selects among shard senders with an immediate `now_or_never` readiness probe — there is no operator-configurable wait. When every shard is busy, callers queue on HTTP/2 readiness and stream-capacity backpressure instead of opening connections beyond the configured shard ring.

The probe's starting shard depends on the frontend connection (issue #5588):

- **An HTTP/2 frontend connection** (ALPN `h2`, prior-knowledge h2 over TLS, or h2c) takes a slot on its first HTTP/2 request and holds it for its lifetime; HTTP/1.x connections allocate nothing. Slots come from the gateway's own gRPC pool, so separate gateways (and in-process tests) never share balance state. Slots are taken least-loaded, so long-lived connections stay evenly spread however many short-lived ones come and go. Each stream counts until its response body ends or is dropped. The count is gateway-side only. An upload that h2 still holds after an early terminal response is not counted, by this bound or by the backend-limit bound below, yet it still occupies one of the backend connection's concurrent streams. A backend that answers early but neither reads nor resets the upload can therefore collect such streams on a connection's shard, up to the frontend connection's own stream limit, and later pinned calls queue inside h2 behind them while other shards sit idle. Mainstream gRPC servers reset the unread half, so this takes an unusual backend.
- **While the connection has at most 32 open streams (the new call included), and no more than its shard's backend allows**, its gRPC calls go to its own shard (`slot % shards`). The streams of one multiplexed client connection then share a backend connection, their responses arrive together, and the frontend writes them to the client together instead of one at a time. The connection driver samples the backend's `SETTINGS_MAX_CONCURRENT_STREAMS` (hyper's `Connection::current_max_send_streams()`), so a backend advertising a limit below 32 lowers the bound for its shard. Each sample takes h2's per-connection stream lock, which request tasks also take, so the driver samples after each of its first 32 polls (covering the initial SETTINGS exchange) and then once every 64 polls. A backend that changes its limit mid-connection is seen within 64 driver polls (up to 63 polls after the eager window, and one poll can cover many calls under load); until then each frontend connection may still pin up to the previous bound, and calls beyond the new limit queue in h2. After a drop to 0, those calls wait in h2 until the backend raises its limit or sends GOAWAY. The eager window reliably covers the initial SETTINGS only for h2c, where the pool waits for the backend's SETTINGS before publishing the connection; a TLS connection is handed out once its handshake completes, so a burst on a fresh TLS connection over a high-latency link can use up the eager polls on the pre-SETTINGS default limit of 100 (a bound of 32) before the backend's real limit is seen. A shard whose backend currently allows no streams (a draining limit of 0) is skipped while a sibling is ready, for pinned, spilled and round-robin calls alike. A skipped shard gets no calls, and the driver is polled only when a call reaches it, so while the limit reads 0 the driver also samples every 100 ms on a timer of its own: a backend that raises its limit again is used again within that time.
- **Beyond that bound**, further calls spill to the round-robin shard. At most that many of one busy client connection's calls are pinned to its own shard; the rest are spread round-robin over all shards, instead of queueing behind one backend connection's `SETTINGS_MAX_CONCURRENT_STREAMS` while other shards sit idle.
- **A missing or closed shard is filled in the background.** When the connection's own shard or a spill target is missing or closed (a new frontend connection, or a backend GOAWAY) and a ready sibling exists, the sibling serves the call at once and the shard is created on a detached task, at most one per shard (coalesced with any awaited create of the same shard). The pool still grows to `FERRUM_POOL_HTTP2_CONNECTIONS_PER_HOST` as connections arrive or as one connection's load spills, but no call waits on a dial, even when new dials are slow, blackholed, or refused at a connection cap. Only a pool with no ready shard creates the shard on the request path. Background creates draw on a budget of their own, a quarter of the pool's request-path creation permits capped at 4 (at least 1), and never wait for it: a call that finds it spent still borrows its sibling, and a later call starts the create. They never hold or queue for a request-path permit, so slow or blackholed background dials cannot delay a request-path create for another shard or backend; a request-path create of the same shard joins the background attempt instead of dialling again. The budget is shared by every backend in the pool, not reserved per backend, so on a host with 4–7 CPUs (including a container whose CPU quota limits it to that many) it is a single permit for the whole gateway. A shard whose dials hang until the connect timeout (a backend that blackholes new connections) can then hold that permit for most of the time, delaying how fast healthy backends widen to `FERRUM_POOL_HTTP2_CONNECTIONS_PER_HOST`; requests never wait on it, because they keep borrowing ready siblings. A shard whose create is already pending (an awaited request-path create, or another background create) does not start a background create, so a permit is never held just to join a create that runs anyway. A background create rechecks the shard's cooldown before it dials. When a physical create fails or is cancelled (a DestinationRule `maxConnections` below the shard count, a backend refusing new connections, or an RPC deadline cancelling a stalled handshake), that shard is borrowed around for 2 seconds without another create when a ready sibling exists. An elected waiter rechecks the cooldown before redialling. If no ready sibling exists, the pool may retry immediately so a cold pool can recover. Cooldown is recorded once per failed or cancelled physical attempt, not per coalesced waiter. The cache retains at most 4,096 keys and FIFO records; recording one failure evicts at most one record without scanning the map, and a stale record cannot evict a refreshed generation. At capacity, FIFO eviction can shorten an older shard's cooldown; expired entries are also removed on lookup.
- **Calls with no HTTP/2 frontend connection** (HTTP/1.1 and HTTP/3 frontends, spawned work) keep the round-robin probe described above.
- **A pool with more than 64 shards** does not use affinity; its calls take the spill path.

An open HTTP/2 sender always reports ready however many streams it carries, so the probe cannot see a busy backend connection from the sender; the per-connection stream bound, capped by the backend's sampled stream limit, is what limits one client's share. That bound is per frontend connection, not per shard: several busy connections that land on the same shard still share its backend connection, each within its own bound, so a backend allowing very few concurrent streams can still queue calls that round-robin would have spread. On the gRPC 10 KiB benchmark, affinity cut CPU per request in the gateway, the client and the backend alike. The direct HTTP/2 pool uses the same start; see [Direct HTTP/2 Pool Width](#direct-http2-pool-width).

**Backend connection count.** Affinity opens shards on demand instead of reusing whichever one is ready. A client that opens many short-lived HTTP/2 connections (a new connection per call, or a large client-side connection pool) spreads them over every slot, so each backend host can see up to `FERRUM_POOL_HTTP2_CONNECTIONS_PER_HOST` backend connections from each gateway, where the round-robin probe alone would often have reused one. Size backend connection limits (and DestinationRule `maxConnections`) for that width, or lower `FERRUM_POOL_HTTP2_CONNECTIONS_PER_HOST`.

## Direct HTTP/2 Pool Width

The direct HTTP/2 pool (plain HTTPS traffic to an HTTP/2-capable backend) keeps up to `FERRUM_POOL_HTTP2_CONNECTIONS_PER_HOST` connections (shards) per backend host and TLS identity, and selects among them the way the gRPC pool does:

- **An HTTP/2 frontend connection** with at most 32 open streams, and no more than its shard's backend allows, keeps its requests on its own shard (`slot % shards`, the same slot the gRPC pool uses). Beyond that bound, further requests take the round-robin shard.
- **Every other request** (HTTP/1.x frontends and work with no frontend connection in scope) takes the per-host round-robin shard. HTTP/3 frontends never reach this pool: their non-native traffic is dispatched through reqwest. A pool with more than 64 shards does not use affinity; all of its requests take the round-robin shard.
- **A missing or closed preferred shard is filled in the background.** A ready sibling serves the request at once and the shard is created on a detached task, at most one per shard, drawing on the pool's background-create budget (a quarter of its request-path creation permits, capped at 4). No request waits on a dial. Only a pool with no ready shard creates one on the request path. A shard whose create failed or was cancelled is borrowed around for 2 seconds without another dial when a ready sibling exists (a DestinationRule `maxConnections` below the shard count, or a backend refusing new connections).
- **The startup capability probe never widens the pool.** It opens or reuses one connection; request traffic opens the rest.

- **A shard whose backend currently allows no streams** (a draining `SETTINGS_MAX_CONCURRENT_STREAMS` of 0) is skipped while a sibling is usable, for pinned and round-robin requests alike. As in the gRPC pool, each connection's driver samples the backend's limit (after each of its first 32 polls, then once every 64), so a backend that changes its limit mid-connection is seen within 64 driver polls. Driver polls come from requests, and a skipped shard gets none, so while a shard's limit reads 0 its driver also samples every 100 ms: a backend that raises its limit from 0 is used again within that time.

**A drain also covers connections still being established.** A TLS material or CRL reload drains the pool, and a withdrawn trust bundle drains the connections of the affected SVID generation. An ordinary SVID rotation force-drains the outgoing generation only after `FERRUM_MESH_SVID_ROTATION_DRAIN_SECONDS`, and not at all at its default of `0`: new requests use the new generation's pool key at once, and connections of the outgoing generation, including one whose handshake completes after the rotation, stay until idle or health cleanup. (A config reload does not drain pooled connections either: a changed identity changes the pool key, and the old connections are pruned once idle.) When a drain does run, a request (or background shard create) that had already entered the pool's create path at that moment, including one that was waiting on another request's create and is elected to dial after it, hands the connection it establishes to its own caller only; the connection is closed afterwards and is not published for later requests. A background shard create is fenced from the moment it is scheduled, and is not scheduled at all once the SVID generation it was keyed on has been replaced. The direct HTTP/2, gRPC, and reqwest pools read their backend TLS configuration inside the create path, and take their place relative to drains before they read the SVID generation their pool key carries. The HTTP/3 pool reads both its TLS configuration and that SVID generation before it enters the create path, so every HTTP/3 request, and the capability probe that warms the HTTP/3 pool, takes its place before either read. A drain therefore covers these four pools completely: no connection they started before it is published after it. The direct HTTP/1.1 pool keeps its idle connections in per-key lanes outside the shared create path and applies the same order to them. A drain retires the lanes that exist, and a connection checked in to a retired lane is closed. A checkout that took its place before a drain and finds no lane for its key afterwards does not open one: its connection serves its own request and is closed at check-in, instead of being pooled under a key the drain had just withdrawn. A lane the drain did not select keeps taking its checkouts back, so a generation drain does not discard other backends' connections. (The HBONE and sidecar mTLS pools are not part of this fence. They have a check of their own: after each dial they pool the connection only if the SVID and the CRL list are still the ones the dial started with and the SVID fingerprint in its pool key is still current.)

**Why it matters.** An open HTTP/2 sender always reports ready, so the earlier probe ("the first ready shard wins") never left the first connection the pool opened, normally the capability probe's. Every stream to a backend then shared one connection: one connection task in the gateway and one in the backend did all of that backend's TLS and HTTP/2 framing, whatever `FERRUM_POOL_HTTP2_CONNECTIONS_PER_HOST` said. On the hosted protocol benchmark (4 vCPUs shared by client, gateway and backend, 100 concurrent streams) that left 8–20% of the host idle while Envoy, with one upstream connection per worker, used all of it.

**Backend connection count.** A gateway now opens up to `FERRUM_POOL_HTTP2_CONNECTIONS_PER_HOST` HTTP/2 connections per backend host (default: CPU cores, clamped to 2–8) where it used to hold one. Size backend connection limits (and DestinationRule `maxConnections`) for that width, or set `FERRUM_POOL_HTTP2_CONNECTIONS_PER_HOST=1` to keep a single connection (the setting is process-wide and also sizes the gRPC pool).

## Performance Impact

In performance tests (8 threads, 100 connections, 30 seconds):

| Test | Requests/sec | Avg Latency | Max Latency |
|------|-------------|-------------|-------------|
| Health Check (gateway) | 88,489 | 1.10ms | 23.80ms |
| Users API (gateway) | 77,010 | 1.24ms | 12.69ms |
| Direct Backend (baseline) | 59,912 | 1.51ms | 3.40ms |

*Results from local run on macOS Apple Silicon, release build, 8 threads, 100 connections, 30s duration.*

## Connection Pool Warmup

By default, Ferrum Edge **pre-establishes backend connections** at startup after DNS warmup completes. This eliminates first-request latency spikes caused by TCP/TLS/QUIC handshakes.

### How It Works

1. After DNS warmup resolves all backend hostnames, the gateway iterates every configured proxy.
2. For each HTTP-family proxy (HTTP, HTTPS, WebSocket, gRPC, H2, H3), it creates connections in the appropriate pool:
   - **Reqwest pool** (HTTP/1.1, HTTPS, WS, WSS): Creates the `reqwest::Client` with full TLS configuration, then sends a lightweight HEAD request to each backend host:port to force TCP/TLS connection establishment. The HTTP response status is ignored — only the transport connection matters.
   - **gRPC pool**: Establishes TCP + TLS + HTTP/2 connections (shard 0).
   - **HTTP/2 direct pool** (HTTPS with `enable_http2`): Establishes TCP + TLS + HTTP/2 connections (shard 0).
   - **HTTP/3 pool**: Establishes QUIC + TLS 1.3 connections (shard 0).
3. For upstream-backed proxies, every target in the upstream is warmed individually across all pool types. reqwest internally pools connections by URL host:port, so each target gets its own warmed TCP/TLS connection.
4. **TCP/UDP stream proxies are skipped** — they create per-session connections with no persistent pool to warm.

### Configuration

| Variable | Default | Description |
|----------|---------|-------------|
| `FERRUM_POOL_WARMUP_ENABLED` | `true` | Enable connection pool warmup at startup |
| `FERRUM_POOL_WARMUP_CONCURRENCY` | `500` | Maximum concurrent connection warmup attempts |

### Behavior

- **Best-effort**: Failed warmup connections are logged as warnings but never block startup.
- **Deduplicated**: Multiple proxies sharing the same backend and TLS config produce only one warmup attempt per unique pool key.
- **Uses proxy TLS settings**: Each warmup connection uses the proxy's configured CA cert, mTLS client cert, and server cert verification settings — identical to what the first real request would use.
- **Respects DNS overrides**: Proxies with `dns_override` use the static IP during warmup, just like production traffic.
- **DP mode**: Warmup runs in database, file, and mesh modes. In Data Plane mode, pools warm naturally when the first config arrives from the Control Plane.

### Disabling Warmup

```bash
# Disable pool warmup (first requests will pay handshake latency)
FERRUM_POOL_WARMUP_ENABLED=false
```

This may be useful in development or when backends are not yet available at gateway startup time.

## Database Pool Observability

The admin `/status` and `/health` endpoints include database connection pool statistics when the database is connected, but only in the **authenticated detail tier** (valid admin JWT, matching `FERRUM_METRICS_BEARER_TOKEN`, or a `FERRUM_METRICS_ALLOWED_CIDRS` source IP). Unauthenticated probes receive only `status` and `ready`. This helps operators monitor pool utilization and tune `FERRUM_DB_POOL_*` settings.

```json
{
  "database": {
    "status": "connected",
    "type": "postgres",
    "pool": {
      "size": 10,
      "idle": 8,
      "active": 2,
      "max_connections": 10,
      "min_connections": 1,
      "read_replica": {
        "size": 5,
        "idle": 5,
        "active": 0
      }
    }
  }
}
```

| Field | Description |
|-------|-------------|
| `size` | Current number of connections managed by the pool (idle + active) |
| `idle` | Connections available for checkout |
| `active` | Connections currently in use |
| `max_connections` | Configured maximum (`FERRUM_DB_POOL_MAX_CONNECTIONS`) |
| `min_connections` | Configured minimum total pool size (`FERRUM_DB_POOL_MIN_CONNECTIONS`) — the pool keeps total connections (idle + checked out) at or above this count, not a guaranteed number of idle connections. A checked-out connection does not mean the pool is below its minimum |
| `read_replica` | Present only when the configured SQL admin-read replica pool is currently active |

**MongoDB**: Pool stats are not available (the MongoDB driver manages pooling internally). The `pool` field is omitted from the response.

**Tuning guidance**: If `active` consistently equals `max_connections`, increase `FERRUM_DB_POOL_MAX_CONNECTIONS`. If `idle` is consistently high, consider reducing `min_connections` to save resources.

## Ephemeral Port Optimization

On Linux, all pool outbound TCP connections (HTTP/2 direct pool and gRPC pool) have `IP_BIND_ADDRESS_NO_PORT` set, which defers ephemeral port allocation to `connect()` time. This enables the kernel to co-select the source port as part of the full 4-tuple (src_ip, src_port, dst_ip, dst_port), allowing port reuse across different destinations and reducing ephemeral port pressure under high connection rates.

If the gateway exhausts available ephemeral ports (EADDRNOTAVAIL), the error is classified as `PortExhaustion` and logged. For HTTP, gRPC, WebSocket, and TCP traffic it is also tracked in the `port_exhaustion_events` counter on authenticated `GET /overload` detail. To mitigate:

- Widen the kernel port range: `sysctl net.ipv4.ip_local_port_range="1024 65535"`
- Enable TIME_WAIT reuse: `sysctl net.ipv4.tcp_tw_reuse=1`
- Lower `FERRUM_POOL_IDLE_TIMEOUT_SECONDS` (default 90) to free ports faster
- Lower `FERRUM_POOL_MAX_IDLE_PER_HOST` to reduce idle connection count

## Benefits

- **2-3x Higher Throughput**: Connection reuse eliminates setup overhead
- **Lower Latency**: Persistent connections avoid TCP handshakes; pool warmup eliminates first-request cold start
- **Resource Efficiency**: Fewer file descriptors and memory usage
- **Protocol Support**: HTTP/1.1 keep-alive, HTTP/2, HTTP/3, HTTPS, WebSocket (WS/WSS), gRPC (dedicated H2 pool)
- **Flexible Configuration**: Global defaults with per-proxy fine-tuning
