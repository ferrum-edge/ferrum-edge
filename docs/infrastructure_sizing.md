# Infrastructure Sizing Guide

Estimate the CPU, memory, and file descriptors Ferrum Edge needs for your workload, on bare metal, VMs, containers, or Kubernetes.

## Key Factors That Affect Resource Usage

| Factor | Impact |
|--------|--------|
| **Number of configured proxies/routes** | Memory (route table, plugin cache, connection pool entries) |
| **Requests per second (RPS)** | CPU (TLS handshakes, routing, plugin execution, proxying) |
| **Request/response payload size** | Memory (buffering), network bandwidth |
| **Number of concurrent connections** | Memory (per-connection state), file descriptors |
| **TLS termination** | CPU (especially with RSA keys; ECDSA is lighter) |
| **Active plugins** | CPU (auth, rate limiting, CORS add per-request overhead) |
| **Response body mode** | Memory — streaming (default) vs buffered changes peak memory profile |
| **Load balancing algorithm** | Memory (consistent hashing uses hash rings; least-connections tracks counters) |
| **Custom plugins** | CPU and memory depending on plugin logic |
| **HTTP/2 multiplexing** | Reduces connection count, slightly increases per-connection memory |
| **HTTP/3 (QUIC)** | Higher CPU for encryption, lower latency on lossy networks |

## Sizing Tiers

The tables below provide starting-point recommendations. Actual requirements vary based on plugin complexity, upstream latency, payload sizes, and TLS configuration.

### Small Workloads

| Metric | Value |
|--------|-------|
| Proxies/routes | 1–10 |
| Requests per second | Up to 1,000 |
| Avg payload size | Up to 10 KB |
| Concurrent connections | Up to 500 |

**Recommended resources:**

| Resource | Minimum | Recommended |
|----------|---------|-------------|
| CPU | 1 vCPU | 2 vCPUs |
| Memory | 64 MB | 128 MB |
| File descriptors | 4,096 | 8,192 |

Suitable for development, staging, or low-traffic internal APIs.

### Medium Workloads

| Metric | Value |
|--------|-------|
| Proxies/routes | 10–100 |
| Requests per second | 1,000–10,000 |
| Avg payload size | 10–100 KB |
| Concurrent connections | 500–5,000 |

**Recommended resources:**

| Resource | Minimum | Recommended |
|----------|---------|-------------|
| CPU | 2 vCPUs | 4 vCPUs |
| Memory | 128 MB | 512 MB |
| File descriptors | 16,384 | 65,536 |

Suitable for production workloads with moderate traffic.

### Large Workloads

| Metric | Value |
|--------|-------|
| Proxies/routes | 100–1,000 |
| Requests per second | 10,000–50,000 |
| Avg payload size | 10–100 KB |
| Concurrent connections | 5,000–50,000 |

**Recommended resources:**

| Resource | Minimum | Recommended |
|----------|---------|-------------|
| CPU | 4 vCPUs | 8 vCPUs |
| Memory | 512 MB | 2 GB |
| File descriptors | 65,536 | 262,144 |

Suitable for high-traffic production APIs. Consider running multiple instances behind a load balancer.

### Extra-Large Workloads

| Metric | Value |
|--------|-------|
| Proxies/routes | 1,000+ |
| Requests per second | 50,000+ |
| Avg payload size | Variable |
| Concurrent connections | 50,000+ |

**Recommended resources:**

| Resource | Minimum | Recommended |
|----------|---------|-------------|
| CPU | 8 vCPUs | 16+ vCPUs |
| Memory | 2 GB | 4–8 GB |
| File descriptors | 262,144 | 1,048,576 |

At this scale, use the [Control Plane / Data Plane](cp_dp_mode.md) deployment mode with multiple Data Plane instances for horizontal scaling. For multi-region deployments, see [multi_region_ha.md](multi_region_ha.md): configure `FERRUM_DP_CP_GRPC_URLS` with CPs that **serve the DP's namespace** (same-region replicas or hot-standby CPs), not CPs in other regions that run a different `FERRUM_NAMESPACE`.

## How Payload Size Affects Memory

Ferrum Edge supports two response body modes configured per proxy: **streaming** (default) and **buffered**. The mode significantly affects memory usage.

- **Streaming mode** (default): Response bodies flow through the gateway without being fully buffered in memory. Only the current chunk (up to 128 KB coalescing target) is held at any time. Small responses with known `Content-Length ≤ 64 KiB` (configurable via `FERRUM_RESPONSE_BUFFER_CUTOFF_BYTES`) are eagerly buffered into a single allocation since that's cheaper than the async coalescing adapter. SSE responses always stream regardless of size.
- **Buffered mode**: The entire response body is collected in memory before forwarding to the client. Required when plugins need to inspect or modify the full response body. When `max_response_body_size_bytes > 0` and the backend did not declare a canonical Content-Length, a `SizeLimitedStreamingResponse` adapter enforces the limit frame-by-frame without full-body buffering.

Plugins that declare `requires_response_body_buffering()` signal a config-time upper bound; the per-request `should_buffer_response_body(&RequestContext)` method lets plugins skip buffering when the request context makes it irrelevant (e.g., `compression` skips when `Accept-Encoding` is absent, AI plugins skip non-POST/non-JSON requests).

Request bodies are streamed when possible: HTTP request bodies stream when no plugins or retries need the body. gRPC request bodies use a `GrpcBody` sum type — `Streaming(Incoming)` for the fast path (frame-by-frame forwarding) and `Buffered(Full<Bytes>)` when plugins or retries require the collected body.

**Worst-case per-request memory:**

| Mode | Formula |
|------|---------|
| Streaming (default) | request body (up to limit) + current response chunk |
| Buffered | request body (up to limit) + full response body (up to limit) |

| Scenario | Body Limit | Mode | Memory per 100 concurrent requests |
|----------|-----------|------|-------------------------------------|
| Small JSON APIs | 64 KB | Streaming | ~6 MB (request bodies only) |
| Small JSON APIs | 64 KB | Buffered | ~12 MB |
| Standard APIs (default) | 10 MB | Streaming | ~1 GB (request bodies only) |
| Standard APIs (default) | 10 MB | Buffered | ~2 GB |
| File upload service | 100 MB | Streaming | ~10 GB (request bodies only) |
| Streaming / unlimited | 0 (unlimited) | Streaming | Bounded by request body sizes |
| Buffered / unlimited | 0 (unlimited) | Buffered | Unbounded — avoid in production |

See [Response Body Streaming](response_body_streaming.md) for full details on streaming vs buffered behavior.

**Recommendations:**
- Use streaming mode (the default) unless plugins require full response body access.
- Set `FERRUM_MAX_REQUEST_BODY_SIZE_BYTES` and `FERRUM_MAX_RESPONSE_BODY_SIZE_BYTES` to the smallest values your workload allows.
- For file upload proxies, dedicate separate proxy routes with higher limits rather than raising the global default.
- When body limits are set to 0 (unlimited), memory usage is bounded only by client behavior — always set explicit limits in production.

### Relevant environment variables

| Variable | Default | Description |
|----------|---------|-------------|
| `FERRUM_MAX_REQUEST_BODY_SIZE_BYTES` | 10 MB | Maximum request body size |
| `FERRUM_MAX_RESPONSE_BODY_SIZE_BYTES` | 10 MB | Maximum response body size |
| `FERRUM_MAX_HEADER_SIZE_BYTES` | 32 KB | Maximum total header size |
| `FERRUM_MAX_SINGLE_HEADER_SIZE_BYTES` | 16 KB | Maximum single header value size |
| `FERRUM_MAX_HEADER_COUNT` | 100 | Maximum number of request headers (0=unlimited) |
| `FERRUM_MAX_URL_LENGTH_BYTES` | 8 KB | Maximum URL length (path + query string) |
| `FERRUM_MAX_QUERY_PARAMS` | 100 | Maximum number of query parameters |
| `FERRUM_MAX_GRPC_RECV_SIZE_BYTES` | 4 MB | Maximum total received gRPC payload size |
| `FERRUM_MAX_WEBSOCKET_FRAME_SIZE_BYTES` | 16 MB | Maximum WebSocket frame size (max message size = 4x frame size) |

See [Size Limits](size_limits.md) for full details on enforcement layers.

## How Connection Pooling Affects Resources

The connection pool maintains persistent connections to upstream backends, reducing latency from repeated TCP/TLS handshakes. Each idle connection consumes a file descriptor and a small amount of memory (~10–30 KB depending on TLS state).

| Pool setting | Default | Sizing impact |
|--------------|---------|---------------|
| `FERRUM_POOL_MAX_IDLE_PER_HOST` | 256 | Max idle connections per upstream host (a ceiling: the pool keeps only what concurrency opened) |
| `FERRUM_POOL_IDLE_TIMEOUT_SECONDS` | 90 | How long idle connections persist |
| `FERRUM_POOL_ENABLE_HTTP2` | true | HTTP/2 multiplexing reduces connection count |

**Connection pool memory estimate:**

```
pool_memory ≈ Σ over pool identities and upstream hosts of
              max(warmup, min(max_idle_per_host, peak_concurrency)) × 20 KB
```

A pool identity is one distinct client configuration a host is reached through: each reqwest client key (TLS policy, per-proxy pool overrides, HTTP version preference), the direct HTTP/1.1 pool, and the Unix-socket or HBONE pools in mesh mode. Each identity keeps only the connections its own concurrent requests opened, at most `max_idle_per_host`, and closes them once idle for `FERRUM_POOL_IDLE_TIMEOUT_SECONDS`. `warmup` is the floor startup warmup sets before any traffic: 1 where it probed that backend through that reqwest client identity (`FERRUM_POOL_WARMUP_ENABLED=true`, the default), otherwise 0; it does not warm the direct HTTP/1.1, Unix-socket or HBONE pools. With one identity per host and a steady peak concurrency between that floor and the ceiling, the estimate reduces to `upstream_hosts × peak_concurrency × 20 KB`.

| Upstream hosts | Peak concurrency/host (one identity) | Estimated pool memory |
|----------------|-----------------------|----------------------|
| 5 | 64 | ~6 MB |
| 50 | 64 | ~64 MB |
| 200 | 128 | ~512 MB |
| 200 | 32 | ~128 MB |

**Connection pool warmup:** When `FERRUM_POOL_WARMUP_ENABLED=true` (the default), the gateway pre-establishes connections to all HTTP-family backends at startup. This adds a small amount of time to startup (typically sub-second for most configs, depending on backend latency and `FERRUM_POOL_WARMUP_CONCURRENCY`) but eliminates first-request latency spikes. The warmed connections consume the same memory as connections created during normal traffic. For Kubernetes deployments, account for warmup time in your `startupProbe.initialDelaySeconds`. See [connection_pooling.md](connection_pooling.md#connection-pool-warmup) for configuration details.

**Recommendations:**
- With HTTP/2 backends a single connection multiplexes many requests, so few connections are ever idle and the ceiling rarely matters. Do not lower it for HTTP/2's sake: the setting is global-only, and HTTP/1.1 backends behind the same gateway would churn.
- With many bursty backends and a tight `ulimit -n`, lower `FERRUM_POOL_MAX_IDLE_PER_HOST` to bound idle descriptors after bursts, but keep it at or above each backend's steady concurrency to avoid connection churn.
- Lower `FERRUM_POOL_IDLE_TIMEOUT_SECONDS` (or the per-proxy `pool_idle_timeout_seconds`) if your backends aggressively close idle connections.

## How Load Balancing Affects Resources

The load balancer maintains per-upstream state that varies by algorithm. This is generally lightweight but worth considering at scale.

| Algorithm | Per-upstream memory | Notes |
|-----------|-------------------|-------|
| Round-robin | ~64 bytes | Single atomic counter |
| Weighted round-robin | ~64 bytes per target | Atomic weight counters per target |
| Least-connections / least-latency | ~56 bytes per target | One shared runtime-state slot per distinct `host:port`: active-connection count, latency EWMA, sample count (a 48-byte allocation plus an 8-byte pointer). Every algorithm keeps this slot, so it applies to all upstreams |
| Consistent hashing | ~3 KB per target at equal weights; at most 320 KB per ring (or 3 KB per target if larger) | 150 virtual nodes for the lowest-weight target, proportionally more for heavier targets, capped at 16,384 per ring (20 bytes each, including the walk's skip table); SRV-tiered upstreams cap each priority tier separately |
| Random | ~0 bytes | Stateless |

**Memory estimate for consistent hashing:**

```
hash_ring_memory ≈ num_rings × ring_points × 20 bytes
ring_points       = sum over targets of round(150 × weight / lowest_weight),
                    capped at max(16384, 150 × positive_weight_targets)
```

A ring is built for each consistent-hashing upstream, subset, and port override. For 50 upstreams with 10 equal-weight targets each: ~1.5 MB. Unequal weights raise the per-ring size up to the 320 KB cap (for example, a 99:1 split uses 15,000 points, ~300 KB), so 50 such upstreams use at most ~16 MB. An upstream discovered from DNS SRV records applies the cap to each priority tier.

All load balancer state is pre-computed at config load time — no per-request allocation. See [Load Balancing](load_balancing.md) for algorithm details.

## CPU Breakdown by Operation

Understanding where CPU cycles are spent helps you optimize for your specific workload.

| Operation | Relative CPU cost | Notes |
|-----------|-------------------|-------|
| TLS handshake (RSA 2048) | High | ~1 ms per handshake; amortized by keep-alive |
| TLS handshake (ECDSA P-256) | Medium | ~0.3 ms per handshake; prefer for throughput |
| TLS record encryption | Low–Medium | Proportional to payload size |
| Route matching (cache hit) | Very low | O(1) DashMap lookup |
| Route matching (cache miss) | Low | Pre-sorted prefix scan, result cached |
| Plugin execution (JWT/key auth) | Low | Local validation against secrets, no external calls |
| Plugin execution (JWKS auth) | Low | Local JWT validation using cached IdP public keys |
| Plugin execution (rate limit) | Very low | In-memory counters locally; `sync_mode: "redis"` adds one Redis round trip per decision |
| Plugin execution (custom plugins) | Variable | Depends on plugin logic; see [Custom Plugins](../CUSTOM_PLUGINS.md) |
| Load balancer target selection | Very low | Atomic operations; consistent hashing does one hash per request |
| DNS resolution (cache hit) | Very low | In-memory, background-refreshed at 90% of TTL by default (`FERRUM_DNS_REFRESH_THRESHOLD_PERCENT`) |
| HTTP/2 frame processing | Low | Multiplexing reduces total connection overhead |
| HTTP/3 (QUIC) encryption | Medium–High | Per-packet encryption vs per-record in TLS |
| Body proxying | Low | Streaming with minimal copying |
| Health checks (active) | Very low | Periodic background probes |

**Recommendations:**
- Use ECDSA certificates instead of RSA to reduce TLS CPU overhead by ~70%.
- Enable HTTP/2 and connection keep-alive to amortize handshake costs across many requests.
- For CPU-bound workloads, scale the Tokio runtime by setting `FERRUM_WORKER_THREADS` (defaults to number of CPU cores).

## Runtime & Listener Tuning

These settings control the gateway's ability to handle high connection concurrency. The defaults are suitable for most workloads up to 100k concurrent connections.

### Connection Limits

| Variable | Default | Description |
|----------|---------|-------------|
| `FERRUM_MAX_CONNECTIONS` | `100000` | Maximum concurrent proxy connections |
| `FERRUM_TCP_LISTEN_BACKLOG` | `2048` | TCP listen backlog size (min 128) |
| `FERRUM_SERVER_HTTP2_MAX_CONCURRENT_STREAMS` | `1000` | Max HTTP/2 streams per inbound connection |
| `FERRUM_SERVER_HTTP2_MAX_PENDING_ACCEPT_RESET_STREAMS` | `64` | Max pending HTTP/2 reset streams before GOAWAY |
| `FERRUM_SERVER_HTTP2_MAX_LOCAL_ERROR_RESET_STREAMS` | `256` | Max locally reset HTTP/2 streams before GOAWAY |
| `FERRUM_WEBSOCKET_MAX_CONNECTIONS` | `20000` | Max concurrently upgraded WebSocket connections (`0` = disabled) |
| `FERRUM_WEBSOCKET_MAX_CONNECTIONS_PER_IP` | `0` | Max upgraded WebSocket sessions per resolved client IP (`0` = disabled) |

**`FERRUM_MAX_CONNECTIONS`** — A ceiling, not a queue. Two mechanisms enforce it, and neither holds a connection until a slot frees:

- Each HTTP/HTTPS (TCP) proxy listener — the HTTP port, the HTTPS port, and each Gateway API listener — has its own permit pool of this size. When that pool is empty, a newly accepted connection is closed immediately (TCP RST) without spawning a task. HTTP/3 (QUIC) and TCP/UDP stream listeners take no permit; only the overload check below bounds them.
- The [overload manager](overload_manager.md) compares the process-wide count of active proxy connections with this value every `FERRUM_OVERLOAD_CHECK_INTERVAL_MS`. From `FERRUM_OVERLOAD_CONN_CRITICAL_THRESHOLD` × the limit (95 % by default; the threshold cannot exceed 1.0) it closes every new connection the same way, and from `FERRUM_OVERLOAD_CONN_PRESSURE_THRESHOLD` × the limit (85 % by default) it disables keep-alive.

Because the permit pools are per listener, some listeners have none, and the process-wide check is sampled, the total can briefly exceed the value between two overload checks; budget file descriptors and memory with that in mind. The limit prevents file descriptor exhaustion and memory runaway under extreme load. Set to `0` to disable the limit entirely.

**How to choose a value:**
- Each connection uses ~10–30 KB of memory (tokio task + hyper buffers + socket state)
- 100k connections ≈ 1–3 GB RAM — the default is safe for most production servers
- The limit must stay below your OS file descriptor limit (`ulimit -n`) minus headroom for backend connections, database connections, and other fd usage
- If you're running multiple gateway instances behind a load balancer, each instance needs enough headroom for its share of traffic plus failover spikes
- Size it above your expected peak: clients start receiving connection resets at 95 % of the value, so treat the suggested values below as ceilings with headroom, not as targets

| Deployment | Suggested `FERRUM_MAX_CONNECTIONS` | Required `ulimit -n` |
|------------|-----------------------------------|----------------------|
| Small (dev/staging) | 10,000 | 16,384+ |
| Medium (production) | 50,000 | 65,536+ |
| Large (high-traffic) | 100,000 (default) | 262,144+ |
| Extra-large | 200,000+ | 1,048,576+ |

**`FERRUM_TCP_LISTEN_BACKLOG`** — The kernel queue size for connections waiting to be accepted. Under burst traffic, a small backlog causes the kernel to silently drop SYN packets. The default of 2048 handles most burst scenarios. On Linux, this is capped by `net.core.somaxconn` — ensure the sysctl value is at least as high as this setting.

**`FERRUM_SERVER_HTTP2_MAX_CONCURRENT_STREAMS`** — Limits how many requests a single HTTP/2 client connection can multiplex simultaneously. Without this, a single greedy or misbehaving client could open unlimited streams, consuming disproportionate resources. The default of 1000 is tuned for high-throughput gRPC and HTTP/2 workloads where clients multiplex heavily (nginx uses 128, envoy uses 100). Lower it if you need tighter per-connection isolation; the default eliminates connection churn for most workloads.

**`FERRUM_SERVER_HTTP2_MAX_PENDING_ACCEPT_RESET_STREAMS`** — Bounds how many quickly reset inbound HTTP/2 streams are tolerated before Ferrum sends GOAWAY on that connection. This is the main built-in rapid-reset defense. The default of 64 is low enough to cut off abusive reset churn, while still tolerating normal request cancellation in high-volume APIs.

**`FERRUM_SERVER_HTTP2_MAX_LOCAL_ERROR_RESET_STREAMS`** — Bounds repeated locally reset HTTP/2 streams on one connection, which helps contain malformed-request churn and related DoS patterns. The default of 256 is much lower than hyper's default, but still high enough to avoid affecting normal traffic.

**`FERRUM_WEBSOCKET_MAX_CONNECTIONS`** — Caps long-lived upgraded WebSocket sessions separately from the global TCP connection pool. This protects API-heavy deployments from idle WebSocket exhaustion without adding work to the HTTP request path or the WebSocket frame-forwarding loop. Use the `rate_limiting` plugin as the companion defense for upgrade floods.

**`FERRUM_WEBSOCKET_MAX_CONNECTIONS_PER_IP`** — Caps those same upgraded sessions per resolved client IP so one source cannot consume the entire global budget, including over multiplexed H2/H3 Extended CONNECT. Default `0` disables the per-IP cap. Source IP follows the trusted-proxy walk: forwarding headers are ignored from untrusted peers.

### HTTP/2 Request Frame Size

`FERRUM_FRONTEND_H2_MAX_FRAME_SIZE` is the largest HTTP/2 frame a client may send. The default is 16 KiB. A larger value saves gateway CPU when clients upload large bodies over HTTP/2 or gRPC, but only for clients that use it, and only when the application passes the body in large pieces:

- **Use larger frames when allowed:** Go `net/http`, grpc-java, and Rust clients built on hyper, including tonic.
- **Stay at 16 KiB whatever the value:** Chrome, Firefox, curl, and grpc-go.

Measured on hosted CI runners with a Rust client and a backend that echoes the body, as an average over bodies of 70 KiB to 5 MiB, compared with 16 KiB:

| Value | HTTP/2 CPU per request | HTTP/2 requests/s | gRPC CPU per request | gRPC requests/s |
|-------|------------------------|-------------------|----------------------|-----------------|
| `65536` | -8% | +7% | -6% | +6% |
| `131072` | -14% | +12% | -8% | +8% |

The smallest of these bodies gain least: gRPC at 70 KiB saved 3% with `65536`. `262144` was at most 2 points better than `131072`; nothing above it was measured.

A larger value has three costs:

- **Slow links.** A small request that shares a connection with uploads can wait for one frame of each upload. With four uploads on one 100 Mbit/s connection, its median latency was 24 ms at 16 KiB, 40 ms at 64 KiB and 63 ms at 128 KiB for a client that keeps little unsent data in its socket and whose own link is the slow part. Otherwise it was 71, 85, and 85 to 96 ms. With one upload there was little difference. Without a link limit, on one machine, larger frames were quicker with four uploads.
- **Memory.** A connection can hold one partly received frame. An unfinished header block can hold about seven frames: a client that did this on purpose used 126 KB per connection at 16 KiB and 1.1 MB at 128 KiB. Seven frames of 64 KiB are 448 KiB, and seven of 1 MiB are 7 MiB; a higher `FERRUM_MAX_HEADER_SIZE_BYTES` allows more. While a backend reads slowly, data that the client already sent waits in memory, up to the flow-control windows and at every frame size: 256 KiB for each upload and 2 MiB for each connection by default. On top of that, forwarding can hold about two received frames for each upload: for 128 uploads that is about 4 MiB at 16 KiB, 16 MiB at 64 KiB and 32 MiB at 128 KiB (calculated, not measured). Keep the default on listeners that untrusted clients can reach.
- **Large headers.** A larger frame size can also lower the number of header frames a client may send. With `FERRUM_MAX_HEADER_SIZE_BYTES` above 112 KiB, a client that keeps to 16 KiB frames can then be disconnected for headers over about 112 KiB that the header limit allows.

Leave the default unless uploads from such clients use a large share of the CPU. Then try `65536` first.

### Runtime Threading

| Variable | Default | Description |
|----------|---------|-------------|
| `FERRUM_WORKER_THREADS` | CPU cores (auto-detected) | Tokio async worker threads |
| `FERRUM_BLOCKING_THREADS` | `512` (tokio default) | Max threads for blocking operations |
| `FERRUM_ACCEPT_THREADS` | `0` (auto-detect = CPU cores) | Parallel accept() loops per proxy listener port on duplicated fds of one exclusive listen socket (never SO_REUSEPORT); non-Unix falls back to one loop |

**`FERRUM_WORKER_THREADS`** — The number of OS threads running the async event loop. Auto-detected from available CPU cores, matching nginx's `worker_processes auto` behavior. You rarely need to change this — but if the gateway shares a machine with other CPU-intensive services, you may want to pin it lower to avoid contention.

**`FERRUM_ACCEPT_THREADS`** — The number of parallel accept() loops per proxy listener port. Ferrum binds **one exclusive listen socket** and duplicates that fd for extra workers, so tokio can poll `accept()` on several tasks without setting `SO_REUSEPORT`. A second unrelated process therefore cannot bind the same TCP proxy address/port and split traffic. This is **orthogonal** to `FERRUM_WORKER_THREADS` — worker threads control the tokio runtime thread pool for all async work (request handling, plugin execution, backend calls), while accept threads specifically parallelize **connection intake**. The default of `0` auto-detects available CPU cores. Set to `1` to disable multi-accept. Only effective on Unix; non-Unix platforms warn and run one accept loop.

**`FERRUM_BLOCKING_THREADS`** — The upper bound on threads for blocking I/O (file reads, DNS fallback, etc.). The proxy hot path is fully async, so these threads are rarely used. The tokio default of 512 is generous and safe to leave unchanged.

### Memory Allocator

Ferrum Edge uses **jemalloc** as the global memory allocator on all non-Windows platforms. jemalloc reduces heap fragmentation and improves allocation throughput under high concurrency compared to the system allocator. This is the same allocator used by nginx, Redis, and most high-performance Rust services. No configuration is needed — it is enabled automatically at compile time. The bundled version is 5.4.

**Page size.** jemalloc fixes its own page size when it is built, and does not start on a kernel whose pages are larger. x86_64 Linux builds use 4 KiB. arm64 Linux builds use 64 KiB, so they fit kernels with 4, 16 and 64 KiB pages; before jemalloc 5.4 they used 4 KiB. The larger page changes how much memory the gateway holds. Measured on a 4 KiB arm64 kernel with 4 CPUs and 200 connections, median steady-state RSS of the gateway, both with jemalloc 5.4:

| Traffic | 4 KiB pages | 64 KiB pages |
|---------|-------------|--------------|
| Idle | 68 MiB | 68 MiB |
| HTTPS/1.1, 10 KiB / 70 KiB / 1 MiB bodies | 125 / 169 / 240 MiB | 126 / 200 / 272 MiB |
| HTTP/2, 10 KiB / 70 KiB / 1 MiB bodies | 105 / 140 / 330 MiB | 117 / 147 / 251 MiB |
| gRPC, 10 KiB / 70 KiB / 1 MiB bodies | 116 / 142 / 291 MiB | 128 / 151 / 216 MiB |
| HTTP/3, 10 KiB / 70 KiB / 1 MiB bodies | 123 / 196 / 221 MiB | 144 / 220 / 295 MiB |

To build for arm64 with 4 KiB pages, set `JEMALLOC_SYS_WITH_LG_PAGE=12` where `cargo build` runs; for an image, that is the `builder` stage of the `Dockerfile`. The result runs only on 4 KiB kernels. The published arm64 Linux binaries are built with `cross`, which does not pass this variable on, so they always use 64 KiB pages.

**Thread-cache size (`tcache_max`).** The binary compiles in the jemalloc option `tcache_max:131072`, which raises the largest size class jemalloc's per-thread cache serves from the default 32 KiB to 128 KiB. Each proxied request boxes its handler future, which is about 90 KiB. With the default cap, every request allocates and frees that buffer through the arena's extent path; with 128 KiB it comes from the thread cache.

**Limit since jemalloc 5.4.** `tcache_max` cannot be larger than 8 allocator pages. jemalloc cuts a larger value without a warning, so the compiled-in 128 KiB does not take effect everywhere:

| Build | Allocator page | Largest `tcache_max` | Value in effect |
|-------|----------------|----------------------|-----------------|
| x86_64 Linux | 4 KiB | 32 KiB | 32 KiB (the jemalloc default) |
| arm64 Linux | 64 KiB | 512 KiB | 128 KiB |
| macOS on Apple Silicon | 16 KiB | 128 KiB | 128 KiB |

On x86_64 the handler futures use the arena's extent path again, so the effect and the memory cost below do not apply there.

- **Effect:** measured with jemalloc 5.3 on x86_64. On the hosted HTTPS/1.1 benchmark, throughput at 10 KiB payloads rose by about 2% averaged over two runs (+2.5% and +1.6%). That is inside the benchmark's ±3% resolution. Throughput was neutral at 70 KiB to 1 MiB. At 5 MiB, the first run had one outlier pair at 0.86 and the re-run was neutral (0.997).
- **Memory cost, measured:** gateway RSS rose by 0–11 MiB at steady state and at most 15 MiB at peak, under a 200-connection load on a 4-vCPU runner. This was also measured with jemalloc 5.3 on x86_64.
- **Memory cost, theoretical bound:** jemalloc caches at most 20 objects of each of these size classes per thread, and an object enters the cache when it is freed. From jemalloc 5.4 on, a thread keeps fewer when it needs fewer. The newly cacheable classes are the eight from 40 to 128 KiB (40, 48, 56, 64, 80, 96, 112 and 128 KiB; 624 KiB in total). So each thread that frees objects in those classes can cache at most 20 × 624 KiB = 12,480 KiB, about 12.2 MiB, more than with the default cap. This applies to builds with 16 KiB or 64 KiB allocator pages. With 4 KiB pages, none of these classes is cached. Which threads count:
  - **Expected case:** the Tokio worker threads, `FERRUM_WORKER_THREADS`, which defaults to the CPU count. The worst case is about `12.2 MiB × worker threads`.
  - **Additional contributors:** the blocking pool (`FERRUM_BLOCKING_THREADS`, default 512) and the side `current_thread` runtimes, when they free objects in these classes.
  - **Trimming:** jemalloc's incremental thread-cache GC runs on a thread's own allocation activity, so an idle thread keeps its cache until it is active again or exits.
- **Override or revert:** the runtime environment variable `_RJEM_MALLOC_CONF` overrides compiled-in options. Set `_RJEM_MALLOC_CONF=tcache_max:32768` to restore the jemalloc default, or another value up to the limit above to tune it.

## Scaling Strategies

### Vertical Scaling

Add more CPU and memory to a single instance. Ferrum Edge's async, lock-free architecture scales well across cores.

- **CPU**: Tokio's work-stealing scheduler distributes work across all available cores automatically.
- **Memory**: Increase when you need larger body limits or more pooled connections.

### Horizontal Scaling

Run multiple Ferrum Edge instances behind an external load balancer.

- Use **Control Plane / Data Plane mode** for centralized configuration with distributed traffic handling.
- Data Plane instances are stateless (config fetched from Control Plane) and can be autoscaled based on CPU or RPS metrics.
- Least-connections load balancing state and local-mode rate-limit counters are per instance. For fleet-wide request or token budgets, run `rate_limiting` or `ai_rate_limiter` with `sync_mode: "redis"` (see [plugins.md](plugins.md#rate_limiting)).
- Consistent hashing load balancing works well across instances when all instances share the same upstream target configuration (achieved automatically in CP/DP mode).

### Kubernetes Sizing Example

```yaml
# Small / staging
resources:
  requests:
    cpu: 250m
    memory: 64Mi
  limits:
    cpu: "2"
    memory: 256Mi

# Medium / production
resources:
  requests:
    cpu: "1"
    memory: 256Mi
  limits:
    cpu: "4"
    memory: 1Gi

# Large / high-traffic production
resources:
  requests:
    cpu: "4"
    memory: 1Gi
  limits:
    cpu: "8"
    memory: 4Gi
```

Use a Horizontal Pod Autoscaler targeting 60–70% average CPU utilization.

## OS-Level Tuning

For medium and larger workloads, verify these OS-level settings:

| Setting | Recommended value | Why |
|---------|-------------------|-----|
| File descriptor limit (`ulimit -n`) | 65,536+ | Each connection uses a file descriptor |
| `net.core.somaxconn` | 4,096+ | TCP listen backlog for burst acceptance |
| `net.ipv4.tcp_tw_reuse` | 1 | Reuse TIME_WAIT sockets for upstream connections |
| `net.ipv4.ip_local_port_range` | `1024 65535` | Maximize available ephemeral ports. The gateway applies `IP_BIND_ADDRESS_NO_PORT` on outbound sockets to optimize port reuse. Monitor `port_exhaustion_events` in authenticated `GET /overload` detail; unauthenticated callers receive only the coarse `level` |
| `net.core.rmem_max` / `wmem_max` | 16 MB+ | Socket buffer sizes for large payloads |

## Quick Reference: Sizing Formula

For a rough estimate of total memory:

```
total_memory ≈ base (30 MB)
             + route_table (proxies × 5 KB)
             + connection_pool (Σ identities × hosts × max(warmup, min(max_idle_per_host, peak_concurrency)) × 20 KB)
             + request_buffers (concurrent_requests × avg_request_payload)
             + response_buffers (concurrent_requests × avg_response_payload)  [buffered mode only]
             + load_balancer (upstreams × targets × algorithm_overhead)
             + dns_cache (unique_hosts × 1 KB)
             + plugin_state (rate_limit_keys × 0.5 KB)
```

Note: With the default streaming response mode, response buffer memory is minimal (only the current chunk per request). The `response_buffers` line applies only to proxies configured with `response_body_mode: buffer` or those using plugins that require full response body access.

For CPU, a single modern core can typically handle 5,000–15,000 simple proxy requests per second (small payloads, connection reuse, cached routes). TLS termination, large payloads, and plugin processing reduce this.

## Monitoring Recommendations

Track these metrics to validate your sizing and identify when to scale:

- **CPU utilization**: Sustained >70% indicates need for more cores or instances
- **Memory RSS**: Growing steadily may indicate a connection or buffer leak
- **Open file descriptors**: Approaching the limit causes connection failures
- **Connection pool size**: High churn (creates/closes) suggests pool is undersized
- **Request latency (p99)**: Increasing latency under stable RPS suggests resource contention
- **Active connections**: Approaching OS or pool limits
