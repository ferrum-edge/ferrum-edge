# Request & Response Size Limits

Ferrum Edge enforces configurable size limits on request headers, request bodies, and response bodies to protect against memory exhaustion (OOM) attacks, oversized payloads, and misbehaving backends. Limits are enforced at multiple layers — the protocol layer (hyper) and the application layer — ensuring defense in depth.

## Environment Variables

| Variable | Type | Default | Description |
|----------|------|---------|-------------|
| `FERRUM_MAX_HEADER_SIZE_BYTES` | `usize` | `32768` (32KB) | Maximum total size of all request headers combined. Enforced at both the hyper protocol layer (HTTP/1.1 `max_buf_size`, HTTP/2 `max_header_list_size`) and the application layer. **Maximum accepted value `768000`**; a larger value is a startup error because the HTTP/3 frontend could not advertise it without exceeding `http::HeaderMap`'s 24,576-entry construction ceiling (see [HTTP/3 header size limits](http3.md#header-size-limits)). |
| `FERRUM_MAX_SINGLE_HEADER_SIZE_BYTES` | `usize` | `16384` (16KB) | Maximum size of any single request header (name + value in bytes). Prevents individual oversized headers. |
| `FERRUM_MAX_HEADER_COUNT` | `usize` | `100` | Maximum number of request headers allowed. Set to `0` for unlimited. |
| `FERRUM_MAX_REQUEST_BODY_SIZE_BYTES` | `usize` | `10485760` (10MB) | Maximum request body size. Set to `0` for unlimited. Checked via `Content-Length` header (fast reject) and enforced during body collection / streaming (`http_body_util::Limited`, `SizeLimitedIncoming` on direct-H2). Nonzero values do not disqualify the multiplexed direct-H2 pool. |
| `FERRUM_MAX_RESPONSE_BODY_SIZE_BYTES` | `usize` | `10485760` (10MB) | Maximum response body size from backends. Set to `0` for unlimited. Protects against backends sending unexpectedly large responses; enforced on reqwest and in-path on direct-H2. Nonzero values do not disqualify the multiplexed direct-H2 pool. |
| `FERRUM_MAX_URL_LENGTH_BYTES` | `usize` | `8192` (8KB) | Maximum URL length in bytes (path + query string). Set to `0` for unlimited. |
| `FERRUM_MAX_QUERY_PARAMS` | `usize` | `100` | Maximum number of query parameters allowed. Set to `0` for unlimited. |
| `FERRUM_MAX_GRPC_RECV_SIZE_BYTES` | `usize` | `4194304` (4MB) | Maximum total received gRPC payload size in bytes. For unary RPCs this is effectively a per-message limit. For streaming RPCs it caps the cumulative body size. Set to `0` for unlimited. |
| `FERRUM_MAX_WEBSOCKET_FRAME_SIZE_BYTES` | `usize` | `16777216` (16MB) | Maximum WebSocket frame size in bytes. Also sets max message size to 4x frame size. |
| `FERRUM_WEBSOCKET_WRITE_BUFFER_SIZE` | `usize` | `131072` (128KB) | WebSocket write buffer size. Data is buffered up to this size before flushing to the transport. The default suits 10KB-100KB payloads; increase to `4194304` (4 MB) for large frames (1 MB+). Applies to the frame-parsed relay; unused by tunnel mode (`FERRUM_WEBSOCKET_TUNNEL_MODE=true` with no frame-level plugins), which copies raw bytes. |
| `FERRUM_TLS_MAX_MATERIAL_SIZE_BYTES` | `usize` | `4194304` (4MB) | Maximum bytes admitted from any TLS material source before whole-value buffering. Default and hard maximum are both 4 MiB; `0` is rejected (not unlimited). See [TLS Material Source Ceiling](#tls-material-source-ceiling). |
| `FERRUM_TLS_STORE_MAX_DOCUMENT_BYTES` | `usize` | `16777216` (16MB) | Hard ceiling on each persistent TLS state JSON document. See [TLS Persistent State Document Ceiling](#tls-persistent-state-document-ceiling). |
| `FERRUM_TLS_MANAGED_MAX_RECORDS` | `usize` | `1024` | Logical create ceiling for managed-TLS records; overwrite/delete remain available. |
| `FERRUM_TLS_ACME_MAX_CERTIFICATES` | `usize` | `1024` | Logical create ceiling for ACME certificates. |
| `FERRUM_TLS_ACME_MAX_ACCOUNTS` | `usize` | `256` | Logical create ceiling for ACME accounts. |
| `FERRUM_TLS_ACME_TERMINAL_ORDER_HISTORY` | `usize` | `16` | Per-certificate terminal ACME order history retention; active orders are never pruned. |
| `FERRUM_SERVICE_DISCOVERY_MAX_RESPONSE_BODY_BYTES` | `usize` | `4194304` (4MB) | Per-response Kubernetes/Consul discovery success-body ceiling. Hard maximum 16 MiB; `0` is rejected (not unlimited). See [Service Discovery Response Body Ceilings](#service-discovery-response-body-ceilings). |
| `FERRUM_SERVICE_DISCOVERY_MAX_ERROR_BODY_BYTES` | `usize` | `4096` (4KB) | Independent discovery error-body ceiling. Hard maximum 64 KiB; must be `<=` the success ceiling; `0` is rejected. |
| `FERRUM_SERVICE_DISCOVERY_BODY_BUDGET_BYTES` | `usize` | `33554432` (32MB) | Concurrent discovery-body budget across pollers. Hard maximum 256 MiB; must be `>=` the success ceiling; `0` is rejected. |

## Enforcement Layers

### Layer 1: Protocol Layer (hyper)

For **HTTP/1.1**, `max_buf_size` is set on the hyper HTTP/1.1 builder. This limits the internal buffer used for reading the request head, which holds the request line and all headers with their separators and line ends. When the head exceeds this size (`FERRUM_MAX_HEADER_SIZE_BYTES`, at least 8 KiB), hyper rejects the request before the application layer ever sees it, usually with a `431` without a body.

For **HTTP/2**, `max_header_list_size` is set via the hyper-util auto builder. This controls the maximum size of the HPACK-decoded header list. HTTP/2 clients exceeding this limit receive a protocol-level error.

### Layer 2: Application Layer (header validation)

After headers are parsed by hyper, the gateway validates:
- **Each individual header** against `FERRUM_MAX_SINGLE_HEADER_SIZE_BYTES`
- **Total header size** (sum of all header name + value lengths) against `FERRUM_MAX_HEADER_SIZE_BYTES`

This provides a second line of defense and enables per-header size limits that hyper doesn't natively support.

### Layer 3: Request Body Enforcement

Request body limits are enforced in two stages:
1. **Content-Length fast path**: If the `Content-Length` header exceeds `FERRUM_MAX_REQUEST_BODY_SIZE_BYTES`, the request is rejected immediately (413) without reading any body data.
2. **Streaming enforcement**: Uses `http_body_util::Limited` to wrap the body stream. If the body exceeds the limit during collection, the stream is aborted and a 413 is returned.

### `Expect: 100-continue`

Ferrum answers `Expect: 100-continue` itself and never forwards the expectation
to the origin.

The gateway's own HTTP/1.1 server (hyper) writes the interim `100 Continue`
response when the request body is first polled. On most paths that is at
backend dispatch, or when a `before_proxy` body plugin buffers the body — both
after the authentication and authorization plugin phases have run. Two
earlier collection points exist:

- an authentication plugin that verifies the request body at authenticate
  time (for example `hmac_auth` or `soap_ws_security`) has the body buffered
  *before* the authentication phase, so `100 Continue` goes out before the
  request is authenticated;
- an authorization plugin that reads the body (for example `opa` with
  `include_body: true`) has it buffered after authentication but *before*
  authorization, so `100 Continue` goes out before the authorization
  decision.

A client must therefore not treat `100 Continue` as proof that authentication
or authorization succeeded; the final status is the only answer. `expect` is therefore part of the canonical backend-request strip set
(`is_backend_request_strip_header` in `src/proxy/headers.rs`), so it is removed
on every backend transport: reqwest HTTP/1.1, direct HTTP/2, gRPC, native
HTTP/3, and HBONE.

Forwarding the expectation would buy nothing — the reqwest/hyper *client* has no
`Expect` support, and the gateway has already solicited the body — while making
an origin `417 Expectation Failed` (or a `401`/`413` the origin would have
returned before the body) cost a full upload through the gateway, plus a full
buffer whenever retry replay forces request buffering.

Body admission is unaffected: the `Content-Length` fast path and the streaming
`Limited` wrapper in Layer 3 apply exactly as they do to a request without an
expectation. A gateway-authored `413` for a declared oversize body is still
returned from the `Content-Length` fast path without reading body bytes.

### Layer 4: Response Body Enforcement

Response body limits protect against backends sending unexpectedly large payloads. Enforcement splits on whether the overrun is known **before** downstream response headers are committed:

1. **Declared-size or buffered pre-commit rejection**: If the backend's transferable `Content-Length` exceeds `FERRUM_MAX_RESPONSE_BODY_SIZE_BYTES` (or the stricter active route ceiling from `response_size_limiting`), or if the response is collected under `response_body_mode: buffer` / plugin-forced buffering and the accumulated body crosses the limit before any response bytes are sent downstream, the gateway rejects with a protocol-normalized error (HTTP JSON `502` on ordinary HTTP paths; trailers-only `RESOURCE_EXHAUSTED` on native gRPC buffered paths). No downstream body streaming has begun. Bodyless replies (`HEAD`, `1xx`, `204`/`205`/`304`) may advertise a representation `Content-Length` while sending zero body bytes (RFC 9110 §8.6 / §6.4.1); that header is not compared against the ceiling.
2. **Unknown-length streaming post-commit termination**: When streaming and the **backend** did not declare a canonical `Content-Length` (captured before `after_proxy`; a hook-authored field cannot substitute), the gateway does **not** fall back to full-body buffering solely to enforce the limit. It wraps the body in a size-limited streaming adapter (`SizeLimitedStreamingResponse` on the reqwest HTTP/1.1 + HTTP/2 path; `SizeLimitedFrameSource` / size-limited coalescing builders on direct HTTP/2, gRPC, and HTTP/3). Frames are forwarded until the running count crosses the limit; the body then terminates with a stream/body error classified as `ResponseBodyTooLarge`. Downstream headers — and the original backend status — may already be visible to the client, so the gateway cannot replace the response with a JSON `502`. A custom `after_proxy` hook that inserts or rewrites `Content-Length` cannot suppress this adapter or select the large-response direct-H2 passthrough.

### Interaction with Response Body Streaming

When `response_body_mode: stream` is configured (the default), the gateway can forward response chunks to the client as they arrive without buffering the full body. Response size limits still apply:

| Scenario | Size limit | Content-Length | Behavior |
|----------|------------|----------------|----------|
| Stream mode | Enabled | Present, within limit | Stream directly (or eagerly buffer when ≤ the adaptive cutoff) |
| Stream mode | Enabled | Present, exceeds limit | Pre-commit reject (`502` / protocol-normalized) before body bytes flow. Bodyless `HEAD` / `1xx` / `204`/`205`/`304` replies skip this comparison: their `Content-Length` is representation metadata, not transferred bytes. |
| Stream mode | Enabled | Absent (backend-observed) | Stream with `SizeLimitedStreamingResponse` (or protocol-equivalent) — frame-by-frame enforcement; overrun terminates the body after commit |
| Stream mode | Disabled (`0`) | Any | Stream with no size checks |
| Buffer mode / plugin buffering | Any nonzero | Any | Collect with a running counter; overrun returns the pre-commit rejection above |

- **Without a backend-observed `Content-Length`**: unknown-length bodies keep streaming. Every collector and streaming adapter uses the **effective route ceiling** (the strictest active bound of per-route `response_size_limiting` and `FERRUM_MAX_RESPONSE_BODY_SIZE_BYTES`), not the global limit alone. The size-limited adapter yields an error once the running count exceeds that ceiling; clients that already observed the backend status will see a truncated/reset body rather than a rewritten JSON `502`. Adapter selection uses the canonical length captured before `after_proxy`, so a hook-authored `Content-Length` cannot skip this path.
- **Rewritten streams**: a streaming rewrite that changes the byte count — a response stream inspector/normalizer, incremental gRPC-Web translation (base64 text and the generated trailer frame), or the gateway-generated `mcp_gateway` aggregate SSE listener — is also charged on the bytes the client receives, so an in-limit source cannot expand past the effective ceiling. The crossing frame is withheld and the committed body ends with the same post-commit `ResponseBodyTooLarge` termination.
- **`response_size_limiting` plugin**: publishes a per-route ceiling that always bounds unknown-length streaming responses frame by frame through the core adapters above. `require_buffered_check` controls only whether the complete final post-transform size must be proven before response headers are committed — it does not decide whether the route ceiling applies. See [`response_size_limiting`](plugins.md#response_size_limiting) for operator-facing configuration; the plugin module doc in `src/plugins/response_size_limiting.rs` is the authoritative enforcement reference.

See [Response Body Streaming — Interaction with Response Size Limits](response_body_streaming.md#interaction-with-response-size-limits) for the streaming decision table and adapter constructors.

### Direct HTTP/2 pool preference vs body limits

Ordinary plain-HTTPS traffic prefers the multiplexed direct HTTP/2 pool whenever the backend is classified H2-capable and the request is body-compat (no retry body replay, no request-body-buffering plugins, `pool_enable_http2: true`). Nonzero `FERRUM_MAX_REQUEST_BODY_SIZE_BYTES` / `FERRUM_MAX_RESPONSE_BODY_SIZE_BYTES` — including the default 10 MiB caps — do **not** force the reqwest path: limits are enforced **in-path** on the direct-H2 sender and response collectors.

| Overrun | When known | Status / `ErrorClass` |
|---------|------------|------------------------|
| Request body | Declared `Content-Length` over limit | `413` / `RequestBodyTooLarge` **before** dial/admission (same deferred-admission ordering as reqwest) |
| Request body | Unknown length / mid-stream | Frame-by-frame via `SizeLimitedIncoming`; `413` / `RequestBodyTooLarge`, `connection_error=false` |
| Response body | Declared transferable `Content-Length` over limit | `502` / `ResponseBodyTooLarge` before body bytes flow. `HEAD` / `1xx` / `204`/`205`/`304` representation lengths are exempt. |
| Response body | Unknown length / mid-stream | Size-limited H2 body adapters; post-commit stream termination after the limit |

`SizeLimitedIncoming` itself treats `max_bytes = 0` as deny-all, so a **nonzero** operator cap is passed through as the budget. Operator `0` (unlimited) on ordinary direct-H2 does **not** wrap `SizeLimitedIncoming`: the client `Incoming` is forwarded with only the early-return cancel channel (the path the HTTP/2 protocol bench exercises with `FERRUM_MAX_*_BODY_SIZE_BYTES=0`, issue #3942). That passthrough counts DATA bytes in a plain `u64` and publishes `bytes_sent_observed` once at end-of-stream, body error, cancellation, or `Drop`. Because HTTP/2 can return backend response headers while the upload is still in flight, transaction summaries and `api_chargeback` wait for that publication instead of using a snapshot taken at header flush. Mesh/HBONE pools that share a limiter-typed sender map `0` to `usize::MAX` before constructing the adapter.

Backend TLS SNI overrides use the same in-path enforcement. Combinations direct-H2 cannot serve (retry body replay, request-body-buffering plugins, `pool_enable_http2: false`) fall through to the reqwest HTTP/1.1 SNI dial when an SNI override is present; they are **admitted**, not rejected at config admission. A dial that genuinely cannot be constructed still fails closed at runtime with a `502` — see [DestinationRule TLS SNI](mesh.md).

## Backend Response Headers

The headers a backend returns have their own limits, which depend on the backend transport. A response head that breaks one fails the request. `FERRUM_MAX_HEADER_SIZE_BYTES` changes only the rows that name it.

| Backend transport | Limit on the response headers |
|-------------------|-------------------------------|
| HTTP/1.1 (direct pool, reqwest pool, Unix socket, inside an Ambient HBONE tunnel) | 100 header fields. A head that is still incomplete when the read buffer holds 408 KiB fails too. No setting |
| WebSocket upgrade over HTTP/1.1 | 64 KiB for the upgrade response and 124 header fields. No setting |
| HTTP/2 through the reqwest pool | `FERRUM_MAX_HEADER_SIZE_BYTES`, at least 16 KiB |
| HTTP/2 through the direct pool, the gRPC pool, or the Sidecar mesh-mTLS pool | 16 KiB. No setting |
| h2c over a Unix socket | 16 KiB. No setting |
| HTTP/3 | Derived from `FERRUM_MAX_HEADER_SIZE_BYTES`; see [HTTP/3 header size limits](http3.md#header-size-limits) |
| Answer to an Ambient HBONE `CONNECT` | `FERRUM_MAX_HEADER_SIZE_BYTES`, at least 16 KiB |

The HTTP/2 limits apply to the decoded header list, which counts 32 bytes for each field on top of its name and value.

## HTTP/3 (QUIC) Enforcement

The same size-limit knobs apply to HTTP/3, but client-visible outcomes are **not** identical on every path:

- Header validation (per-header and total) runs on the parsed request headers.
- Declared `Content-Length` overruns are rejected with the JSON `502` **before** response body streaming begins (native H3 and cross-protocol bridges).
- Unknown-length / mid-stream overruns count bytes during `recv_data()` loops or via `size_limited_streaming_h3_body`. After headers are committed, the gateway aborts or terminates the QUIC/H3 response stream (`ResponseBodyTooLarge`) rather than rewriting the already-sent status into a JSON `502`.
- Cross-protocol H3 bridges (H3 frontend → non-H3 backend, and H1/H2 frontend → H3 backend) preserve the same declared-size pre-commit vs post-commit streaming distinction.

## Protocol consequences for response overruns

| Path | Pre-commit (declared size or buffered) | Post-commit (unknown-length streaming) |
|------|----------------------------------------|----------------------------------------|
| HTTP/1.1 | JSON `502` with `{"error":"Backend response body exceeds maximum size"}` | Backend status/headers may already be sent; body read fails / connection closes after the limit |
| HTTP/2 | Same JSON `502` | Stream reset / body error after the limit; if headers flushed first, status remains the backend status (often `200`) |
| HTTP/3 | Same JSON `502` before `send_data` | Response stream aborted / terminated after the limit; status already visible when headers were sent |
| gRPC (buffered) | Trailers-only `RESOURCE_EXHAUSTED` (not a JSON HTTP body) | n/a — body was collected before commit |
| gRPC (streaming) | Declared-size fast path where applicable | Size-limited H2 body adapter stops DATA frames; trailers may not complete with a clean backend `grpc-status` |

## Admin API Body Limit

The Admin API caps request bodies at **1 MiB** (1,048,576 bytes), independent of the proxy size limits above. Two routes have their own caps: `POST /restore` (`FERRUM_ADMIN_RESTORE_MAX_BODY_SIZE_MIB`, default 100) and `POST`/`PUT /api-specs` (`FERRUM_ADMIN_SPEC_MAX_BODY_SIZE_MIB`, default 25). Oversized bodies receive `413 Payload Too Large`; slow bodies are also bounded by `FERRUM_ADMIN_BODY_READ_TIMEOUT_SECONDS`. See [Admin API — Request body admission](admin_api.md#request-body-admission).

## TLS Material Source Ceiling

Proxy request/response size limits do **not** cover TLS control-plane material. Ferrum enforces one authoritative ceiling on every certificate, private-key, CA bundle, CRL, OCSP, and JWKS material source before whole-value buffering:

| Variable | Type | Default | Hard maximum | Description |
|----------|------|---------|--------------|-------------|
| `FERRUM_TLS_MAX_MATERIAL_SIZE_BYTES` | `usize` | `4194304` (4 MiB) | `4194304` (4 MiB) | Applies to local files, inline PEM, compiled external-secret provider values (`vault://` / `aws://` / `azure://` / `gcp://`), Kubernetes Secret bytes, managed-store records, and ACME-store records. |

Enforcement rules:

- **Before or during allocation.** Provider strings and Kubernetes `ByteString` values are length-checked before `into_bytes()` / clone. Inline PEM is checked before copying. Managed and ACME material are validated at persistence/admission and again at the common loader boundary so corrupted existing state cannot bypass the ceiling.
- **Files.** Metadata size is only an optimization. Reads always use a bounded reader through `limit + 1`, so growth after metadata inspection, non-regular files, and TOCTOU races cannot force an unbounded buffer. There is no unbounded fallback read.
- **Finite only.** `0` is rejected (not unlimited). Values above `4194304` clamp down. A malformed value fails closed. Explicit helper/store ceilings go through the same validation before any read, conversion, clone, or store, so `usize::MAX` cannot make the bounded reader practically unbounded.
- **Diagnostics.** Oversized input returns a stable, source-redacted `MaterialError::Oversized` classification. Public diagnostics never include filesystem paths, provider IDs, secret names/values, PEM fragments, or credentials.
- **Live rotation.** An oversized watched source records a bounded `load_error`, retains the last-known-good TLS generation, and continues the existing watcher retry policy.
- **One runtime policy.** `EnvConfig` validates and installs the ceiling for the process/config generation. Identical reinstall is accepted; a mismatching repeated install fails closed so the configured field cannot diverge from what production loaders enforce. Loaders and free helpers consume that snapshot (or the same pure parser).

See also [configuration.md](configuration.md) and [frontend_tls.md](frontend_tls.md).

## TLS Persistent State Document Ceiling

Per-source material ceilings do **not** bound cumulative durable TLS control-plane state. Ferrum enforces a separate whole-document ceiling on every shared JSON store under `FERRUM_TLS_MANAGED_STORE_PATH`:

| Variable | Type | Default | Min | Hard maximum | Description |
|----------|------|---------|-----|--------------|-------------|
| `FERRUM_TLS_STORE_MAX_DOCUMENT_BYTES` | `usize` | `16777216` (16 MiB) | `1024` | `67108864` (64 MiB) | Applies to `managed-tls.json`, ACME certificates/orders/accounts, `tls-leases.json`, and `tls-events.json`. |
| `FERRUM_TLS_MANAGED_MAX_RECORDS` | `usize` | `1024` | `1` | `100000` | Create admission for managed records; overwrite/delete remain available. |
| `FERRUM_TLS_ACME_MAX_CERTIFICATES` | `usize` | `1024` | `1` | `100000` | Create admission for ACME certificates. |
| `FERRUM_TLS_ACME_MAX_ACCOUNTS` | `usize` | `256` | `1` | `10000` | Create admission for ACME accounts. |
| `FERRUM_TLS_ACME_TERMINAL_ORDER_HISTORY` | `usize` | `16` | `0` | `1024` | Per-certificate terminal order history; `0` retains none. |

Enforcement rules:

- **Reads.** Metadata length is a fast reject only. Authoritative reads always use a bounded reader through `limit + 1`, so growth/TOCTOU and non-regular files cannot force an unbounded buffer.
- **Writes.** Candidates are serialized and size-checked **before** atomic rename. Rejection leaves the previous authoritative document and in-process cache intact.
- **Logical retention.** Managed/ACME creates stop at their configured record ceilings. Terminal ACME order history is pruned under the exclusive mutation lock and never removes pending/ready/processing orders, current certificates, or active account credentials. Terminal (`valid`/`failed`/`cancelled`) orders cannot be finalized or resumed, so they are pruned as history whatever finalization material they carry. Leases keep their existing expiry retention; the byte ceiling is corruption defense only.
- **Event log.** `tls-events.json` is bounded before buffering/parsing. Valid logs are compacted atomically to the configured entry capacity; oversized/malformed input fails closed with a fixed diagnostic.
- **Observability.** Fixed-cardinality metrics expose document bytes, record counts, oversized refusals (by store/direction), admission refusals (by store/reason), and pruned terminal-order totals. Labels never carry record IDs, domains, paths, or account identifiers.
- **Admin surface.** A logical create ceiling is caller-facing and returns `409 Conflict` (overwrite and delete remain available). An authoritative whole-document read refusal returns `500 Internal Server Error`: `GET`, list, and `DELETE` encounter unreachable server state the caller never sent. A candidate write that would cross the document ceiling returns `413 Payload Too Large` before rename, as does bounded admitted material; the previous authoritative document remains intact.
- **Recovery.** Quarantine or replace an oversized/corrupt document with a known-good backup from the shared volume. Do not truncate live material in place and do not empty a store that still holds active certificates or recoverable ACME finalization packages. Diagnostics never echo PEM, keys, domains, or account credentials.

See also [frontend_tls.md](frontend_tls.md#managed-tls-and-acme-across-multiple-replicas).

## Service Discovery Response Body Ceilings

Kubernetes EndpointSlice and Consul health discovery responses are control-plane snapshots buffered before JSON parse. Proxy request/response size limits do **not** cover these registry polls. Ferrum enforces:

| Variable | Type | Default | Hard maximum | Description |
|----------|------|---------|--------------|-------------|
| `FERRUM_SERVICE_DISCOVERY_MAX_RESPONSE_BODY_BYTES` | `usize` | `4194304` (4 MiB) | `16777216` (16 MiB) | Per-response success-body ceiling for Kubernetes and Consul. |
| `FERRUM_SERVICE_DISCOVERY_MAX_ERROR_BODY_BYTES` | `usize` | `4096` (4 KiB) | `65536` (64 KiB) | Independent error-body ceiling; must be `<=` the success ceiling. |
| `FERRUM_SERVICE_DISCOVERY_BODY_BUDGET_BYTES` | `usize` | `33554432` (32 MiB) | `268435456` (256 MiB) | Concurrent retained-body budget across all discovery pollers; must be `>=` the success ceiling. |

Enforcement rules:

- **Content-Length fast path.** Every present `Content-Length` field line (and every comma-folded member) must parse and agree. An exact agreed length above the role ceiling is refused before any chunk is retained. Ambiguous or disagreeing framing fails closed (never treated as unknown length).
- **Streaming.** Chunked / missing-length bodies are counted chunk-by-chunk and abort before retaining `limit + 1` bytes. Collectors never call unbounded `Response::{text,json,bytes}` first.
- **Shared budget.** Each retained byte range charges a cancellation-safe permit **before** append; permits release on every error and drop path. Small bodies charge only their actual size. The collector does **not** pre-allocate from an untrusted `Content-Length` outside this budget.
- **Error bodies.** Non-success responses are drained under the tighter error ceiling and discarded. Fixed provider/status diagnostics are emitted; body bytes, URLs, tokens, and headers are never logged.
- **Finite only.** `0` is rejected (not unlimited). Values above each hard maximum clamp down. A malformed value fails closed.
- **Parse vs publish.** `EnvConfig` parsing validates these ceilings without installing process-global state. Production startup publishes the accepted snapshot once before any discovery poller runs (identical reinstall accepted; mismatch fails closed).
- **Fail closed.** Oversized, budget-exhausted, and malformed Kubernetes envelopes retain the last admitted `LoadBalancerCache` targets and any pending Consul `X-Consul-Index` cursor.

See also [configuration.md](configuration.md#service-discovery).

## Authoritative configuration file ceilings

Proxy request/response size limits do **not** cover on-disk configuration documents. Ferrum admits those through a shared bounded stable-file reader (`src/config/stable_file.rs`):

| Document | Ceiling | Notes |
|----------|---------|-------|
| File-mode gateway config (`FERRUM_FILE_CONFIG_PATH`) | 64 MiB | YAML/JSON `GatewayConfig`; SIGHUP reload keeps last known-good on failure |
| `ferrum.conf` (`FERRUM_CONF_PATH`) | 1 MiB | Process-startup snapshot only; sticky load result (no empty fallback on failure) |
| Localized mesh policy (`FERRUM_MESH_FILE_CONFIG_PATH`) | 64 MiB | `file` / `stock_xds` protocols; SIGHUP reload is off-thread, coalesced, and surfaces `config_rejected` on failure |

Enforcement rules:

- **Opened target.** Only regular files are admitted. Symlinks are followed when the opened target is regular (Kubernetes projected ConfigMap/Secret layout). FIFOs, Unix sockets, directories, and block/character devices are rejected promptly without waiting for EOF/producer.
- **Non-blocking open (Unix).** `O_NONBLOCK` prevents a raced special file from wedging the caller after the pre-open metadata check.
- **Metadata + streaming.** Known oversized metadata is fast-rejected; reads still stream through `limit + 1` so growth or inaccurate metadata cannot bypass the ceiling.
- **Stability.** Two independent open/read cycles must observe matching file identity and byte-identical content, and those probes are separated by a **20ms settle interval** (the same delay used between unstable retries). Back-to-back probes can both complete inside one truncate/write or delete/recreate window; the settle interval is what makes that window visible. Instability retries a bounded number of times (at most five attempts), then fails closed. Worst-case synchronous sleep is 180ms plus the capped I/O — a cold-path cost (startup, SIGHUP, mesh file load), not a per-request or per-byte delay. Atomic replace (write-temp, fsync, rename) remains the supported publication method.
- **Absence.** Only the first probe's absence is an authoritative "not found" (the signal an optional document such as a default `ferrum.conf` keys on). A path that disappears after a probe already observed it — a delete/recreate or atomic-replace window — is classified as instability and takes the bounded retry instead of failing closed as permanently absent.
- **Format selection.** JSON vs YAML is chosen from the file extension alone; there is no content sniffing and no JSON fallback, so a document is never parsed twice merely to classify it.
- **Diagnostics.** Errors name the logical source and never include file contents. A refusal that stopped streaming at `limit + 1` reports the size as "at least N bytes" rather than presenting the truncation point as an exact measurement.

See also [configuration.md](configuration.md) and [mesh.md](mesh.md#localized-file-source-no-control-plane).

## Error Responses

Pre-commit gateway rejections below are JSON with `Content-Type: application/json` on ordinary HTTP paths. Post-commit streaming overruns do **not** synthesize that JSON body — see the protocol table above.

| Condition | Status / outcome | Response Body |
|-----------|------------------|---------------|
| Single header too large | `431 Request Header Fields Too Large` | `{"error":"Request header '{name}' exceeds maximum size of {n} bytes"}` |
| Total headers too large | `431 Request Header Fields Too Large` | `{"error":"Total request headers exceed maximum size"}` |
| Too many headers | `431 Request Header Fields Too Large` | `{"error":"Request header count ({count}) exceeds maximum of {n}"}` |
| URL too long | `414 URI Too Long` | `{"error":"Request URL length ({len} bytes) exceeds maximum of {n} bytes"}` |
| Too many query parameters | `400 Bad Request` | `{"error":"Query parameter count ({count}) exceeds maximum of {n}"}` |
| Request body too large (Content-Length) | `413 Content Too Large` | `{"error":"Request body exceeds maximum size"}` |
| Request body too large (streaming) | `413 Content Too Large` | `{"error":"Request body exceeds maximum size"}` |
| Request body too large (`request_size_limiting` route ceiling, any enforcement point) | `413 Content Too Large` | `{"error":"Request body exceeds maximum size"}` (the same body; the limit is recorded in request metadata, not the body) |
| Admin API body too large | `413 Payload Too Large` | Request rejected by body size middleware |
| Response body too large (declared `Content-Length` or buffered collection, pre-commit) | `502 Bad Gateway` (HTTP); trailers-only `RESOURCE_EXHAUSTED` (native gRPC buffered) | HTTP: `{"error":"Backend response body exceeds maximum size"}` |
| Response body too large (unknown-length streaming, post-commit) | Committed backend status, then the body/stream terminates (`ResponseBodyTooLarge`); the gateway yields once before the error so the frontend can flush the head and the bytes accepted within the limit (deterministic on HTTP/1.1 once the socket accepts the write, best effort on HTTP/2 and HTTP/3, where the flush runs on the connection task) | No JSON `502` replacement after headers are committed |

### gRPC and gRPC-Web framing of pre-routing refusals

The header, URL-length, and query-parameter limits run before routing, next
to the protocol-header guard, the Host/`:authority` checks, the TRACE /
unsupported CONNECT method refusal, the 0-RTT early-data method refusal, the
retired Gateway listener refusal, and the per-IP concurrent-request limit.
Every one of these refusals is framed for the client the same way on HTTP/1.1,
HTTP/2, and HTTP/3:

| Client | Response |
|--------|----------|
| Ordinary HTTP | The HTTP status and JSON body listed above |
| Native gRPC (`application/grpc…`) | HTTP `200`, Trailers-Only `grpc-status` and `grpc-message`, no DATA |
| gRPC-Web (`application/grpc-web…`) | HTTP `200` with the negotiated gRPC-Web `Content-Type`; `grpc-status` and `grpc-message` in the body trailer frame |
| WebSocket Upgrade / Extended CONNECT | The HTTP status and JSON body, even when the handshake carries a gRPC or gRPC-Web `Content-Type` |
| Any other CONNECT (plain CONNECT, CONNECT-UDP, or another registered `:protocol`) | The HTTP status and JSON body, whatever its `Content-Type`: a `2xx` answer to CONNECT means the tunnel is established (RFC 9110 §9.3.6), so a gRPC-framed HTTP `200` cannot refuse one. On HTTP/3 an unregistered `:protocol` token never reaches the gateway: the HTTP/3 layer resets the stream with `H3_MESSAGE_ERROR` |

| Refusal | `grpc-status` | `grpc-message` |
|---------|---------------|----------------|
| Single header too large | `8` (`RESOURCE_EXHAUSTED`) | `Request header exceeds maximum size` |
| Total headers too large | `8` (`RESOURCE_EXHAUSTED`) | `Total request headers exceed maximum size` |
| Too many headers | `8` (`RESOURCE_EXHAUSTED`) | `Request header count exceeds maximum` |
| URL too long | `8` (`RESOURCE_EXHAUSTED`) | `Request URL too long` |
| Too many query parameters | `3` (`INVALID_ARGUMENT`) | `Too many query parameters` |
| Protocol-header guard violation that reaches the handler (HTTP/1.1 parse-layer rejects keep their `400`; see [error classification](error_classification.md#http11-parse-layer-400-contract)) | `3` (`INVALID_ARGUMENT`) | `Protocol header violation` |
| HTTP/2 / HTTP/3 Host and `:authority` disagreement | `3` (`INVALID_ARGUMENT`) | `Invalid :authority or Host` |
| Malformed Host or `:authority` value (`400`) | `3` (`INVALID_ARGUMENT`) | `Malformed Host or authority` |
| TRACE (`405`, with `Allow`; the gRPC and gRPC-Web answers keep `Allow`) | `12` (`UNIMPLEMENTED`) | `TRACE method is not allowed` |
| Unsupported CONNECT | None: every client gets the JSON `405` `{"error":"CONNECT method is not allowed"}` with `Allow` | — |
| Per-IP concurrent-request limit (`429`) | `8` (`RESOURCE_EXHAUSTED`) | `Too many concurrent requests from this IP` |
| Method not allowed in 0-RTT early data (`425`) | `14` (`UNAVAILABLE`) | `Method not allowed in 0-RTT early data` |
| Retired Gateway listener (`421`) | `14` (`UNAVAILABLE`) | `Gateway listener retired; retry on a new connection` |

The three header limits are the exception for gRPC-Web: they are enforced
before the gateway negotiates a gRPC-Web response media type from request
headers, so that parsing never runs on unbounded headers, and gRPC-Web
receives the JSON `431` there. Native gRPC needs no negotiation and gets the
Trailers-Only status. The HTTP/1.1 and HTTP/2 connection-level admission
fences (overload, stale configuration, withdrawn client-certificate trust) run
before the header limits, so gRPC-Web also gets their plain HTTP answer. The
proxy hop limit runs right after the header limits and keeps the plain HTTP
answer for gRPC-Web by contract; see [Proxy hop limit](routing.md#proxy-hop-limit).
A WebSocket handshake gets the plain HTTP answer from every one of them. No refused request reaches a
plugin or a backend.

**Why 502 for pre-commit response overruns?** The backend sent a response that violates the gateway's configured limits before the gateway committed a downstream response. The client is not at fault — the backend is misbehaving. This matches HTTP semantics: 502 indicates the gateway received an invalid response from the upstream server. Once streaming has begun, that replacement is no longer possible; clients must treat mid-body termination / stream reset as the overrun signal.

## Example Configurations

### API Gateway (conservative limits)

```bash
# Small headers, moderate body limit
FERRUM_MAX_HEADER_SIZE_BYTES=16384
FERRUM_MAX_SINGLE_HEADER_SIZE_BYTES=8192
FERRUM_MAX_REQUEST_BODY_SIZE_BYTES=1048576    # 1MB
FERRUM_MAX_RESPONSE_BODY_SIZE_BYTES=5242880  # 5MB
```

### File Upload Gateway (large body limits)

```bash
# Allow large request bodies for file uploads
FERRUM_MAX_HEADER_SIZE_BYTES=32768
FERRUM_MAX_SINGLE_HEADER_SIZE_BYTES=16384
FERRUM_MAX_REQUEST_BODY_SIZE_BYTES=104857600  # 100MB
FERRUM_MAX_RESPONSE_BODY_SIZE_BYTES=104857600  # 100MB
```

### Unlimited Body Mode

```bash
# No body size limits (use with caution — vulnerable to OOM)
FERRUM_MAX_REQUEST_BODY_SIZE_BYTES=0
FERRUM_MAX_RESPONSE_BODY_SIZE_BYTES=0
```

## Configuration Field Limits

Beyond request/response size limits, the Admin API enforces validation on all configuration fields. These limits protect database storage, prevent misconfigurations, and reject malformed input (including control characters).

### Resource IDs (all resource types)

| Constraint | Limit | Description |
|------------|-------|-------------|
| Max length | 254 chars | All resource IDs (proxy, consumer, upstream, plugin_config) |
| Format | `^[a-zA-Z0-9][a-zA-Z0-9._-]*$` | Must start with alphanumeric, then alphanumeric/dots/underscores/hyphens |

### Proxy Fields

| Field | Limit | Description |
|-------|-------|-------------|
| `name` | 255 UTF-8 bytes | Optional proxy name |
| `listen_path` | 500 UTF-8 bytes | Path prefix, `=/` exact path, or `~` regex (e.g., `~^/api/v\d+`) |
| `backend_host` | 255 UTF-8 bytes | Backend hostname (matches DNS spec max of 253) |
| `backend_path` | 2048 UTF-8 bytes | Backend path prefix |
| `hosts` | 100 entries, 253 UTF-8 bytes each | Hostname list with format validation |
| `backend_connect_timeout_ms` | 1–86,400,000 | Connect timeout (max 24 hours) |
| `backend_read_timeout_ms` | 0–86,400,000 | Read timeout (0 = disabled, max 24 hours) |
| `backend_write_timeout_ms` | 0–86,400,000 | Write timeout (0 = disabled, max 24 hours) |
| `upstream_subset` | 255 UTF-8 bytes | Name of a subset defined on the referenced upstream |
| `dns_override` | 255 UTF-8 bytes | DNS resolution override |
| `dns_cache_ttl_seconds` | 1–86,400 | DNS cache TTL (max 24 hours) |
| `pool_idle_timeout_seconds` | 1–3,600 | Connection pool idle timeout (max 1 hour) |
| `pool_tcp_keepalive_seconds` | 1–86,400 | TCP keepalive interval |
| `pool_http2_keep_alive_interval_seconds` | 1–86,400 | HTTP/2 PING interval |
| `pool_http2_keep_alive_timeout_seconds` | 1–86,400 | HTTP/2 PING timeout |
| `pool_http2_initial_stream_window_size` | 65,535–134,217,728 | HTTP/2 per-stream window (64 KiB – 128 MiB) |
| `pool_http2_initial_connection_window_size` | 65,535–134,217,728 | HTTP/2 connection window (64 KiB – 128 MiB) |
| `pool_http2_max_frame_size` | 16,384–1,048,576 | HTTP/2 frame size (16 KiB – 1 MiB) |
| `pool_http2_max_concurrent_streams` | 1–2,147,483,647 | HTTP/2 max concurrent streams |
| `pool_http3_connections_per_backend` | 1–256 | QUIC connections per backend |
| `backend_tls_client_cert_path` | 4096 UTF-8 bytes | mTLS client certificate path |
| `backend_tls_client_key_path` | 4096 UTF-8 bytes | mTLS client key path |
| `backend_tls_server_ca_cert_path` | 4096 UTF-8 bytes | Custom CA bundle path |
| `allowed_methods` | Valid HTTP methods | Must be GET, POST, PUT, PATCH, DELETE, HEAD, OPTIONS, TRACE, or CONNECT |
| `udp_idle_timeout_seconds` | 1–3,600 | UDP session idle timeout (max 1 hour) |

### Consumer Fields

| Field | Limit | Description |
|-------|-------|-------------|
| `username` | 255 UTF-8 bytes | Consumer username |
| `custom_id` | 255 UTF-8 bytes | Optional custom identifier |
| `credentials` (total JSON) | 64 KiB | Total serialized size of credentials object |
| `credentials` (per value) | 4096 chars | Individual credential string values |
| `credentials.jwt.secret` | min 32 non-whitespace chars | JWT secrets must contain at least 32 non-whitespace characters |
| Credential type key | 64 chars | Credential type name (e.g., `keyauth`, `basicauth`) |

### Upstream Fields

| Field | Limit | Description |
|-------|-------|-------------|
| `name` | 255 UTF-8 bytes | Optional upstream name |
| `hash_on` | 255 UTF-8 bytes | Consistent hashing key source (`ip`, `header:<name>`, `cookie:<name>`) |
| `hash_on_cookie_config.path` | 2048 UTF-8 bytes | Cookie `Path` attribute |
| `hash_on_cookie_config.domain` | 253 UTF-8 bytes | Cookie `Domain` attribute |
| `hash_on_cookie_config.ttl_seconds` | ≤ 86,400 | Cookie `Max-Age` in seconds |
| `hash_on_cookie_config.same_site` | `Strict` / `Lax` / `None` | Cookie `SameSite` attribute |
| `targets` | 1000 entries | Maximum targets per upstream |
| `targets[].host` | 255 UTF-8 bytes | Target hostname |
| `targets[].port` | ≥ 1 | Target port (non-zero) |
| `targets[].weight` | 1–65,535 | Target weight |
| `targets[].path` | 2048 UTF-8 bytes | Optional per-target backend path override |
| `targets[].tags` | 50 entries, 255 UTF-8 bytes key/value | Target metadata tags; operator-provided keys beginning with reserved `mesh.` are rejected |
| `subsets` | 1–100 entries when set | Named target subsets |
| `subsets[].name` | 255 UTF-8 bytes, non-empty | Subset name, unique within the upstream |
| `subsets[].labels` | 1 or more entries, 255 UTF-8 bytes key/value | Tags a target must carry to belong to the subset |

### Upstream Health Check Fields

| Field | Limit | Description |
|-------|-------|-------------|
| `active.http_path` | 2048 UTF-8 bytes | Health check probe path |
| `active.interval_seconds` | 1–3,600 | Probe interval (max 1 hour) |
| `active.timeout_ms` | 1–86,400,000 | Probe timeout |
| `active.healthy_threshold` | 1–10,000 | Healthy transition threshold |
| `active.unhealthy_threshold` | 1–10,000 | Unhealthy transition threshold |
| `active.healthy_status_codes` | 500 entries, 100–599 | Valid HTTP status code range |
| `active.udp_probe_payload` | 2048 UTF-8 bytes | UDP probe hex payload |
| `passive.unhealthy_status_codes` | 500 entries, 100–599 | Valid HTTP status code range |
| `passive.unhealthy_threshold` | 1–1,000 | Failure threshold |
| `passive.unhealthy_window_seconds` | 1–86,400 | Sliding window duration |
| `passive.healthy_after_seconds` | 0–86,400 | Auto-recovery timer (0 = disabled) |

### Upstream Service Discovery Fields

| Field | Limit | Description |
|-------|-------|-------------|
| `default_weight` | 1–65,535 | Default weight for discovered targets |
| `dns_sd.service_name` | 255 UTF-8 bytes, non-empty | DNS SRV record name |
| `dns_sd.poll_interval_seconds` | 1–3,600 | DNS poll interval |
| `kubernetes.namespace` | 255 UTF-8 bytes | K8s namespace |
| `kubernetes.service_name` | 255 UTF-8 bytes, non-empty | K8s service name |
| `kubernetes.port_name` | 255 UTF-8 bytes | Optional EndpointSlice port name |
| `kubernetes.label_selector` | 1024 UTF-8 bytes | Optional label selector |
| `kubernetes.poll_interval_seconds` | 1–3,600 | K8s poll interval |
| `consul.address` | 2048 UTF-8 bytes, non-empty | Consul HTTP API address |
| `consul.service_name` | 255 UTF-8 bytes, non-empty | Consul service name |
| `consul.datacenter` | 255 UTF-8 bytes | Optional datacenter filter |
| `consul.tag` | 255 UTF-8 bytes | Optional service tag filter |
| `consul.token` | 4096 UTF-8 bytes | Optional ACL token |
| `consul.poll_interval_seconds` | 1–3,600 | Consul poll interval |
| `mesh.service_name` | 255 UTF-8 bytes, non-empty | Mesh service name |
| `mesh.namespace` | 254 UTF-8 bytes | Optional mesh namespace; must equal the upstream's namespace when set |
| `mesh.port` | 1–65,535 | Optional mesh service port |
| `mesh.poll_interval_seconds` | 1–3,600 | Mesh snapshot poll interval |

These string ceilings, like every "UTF-8 bytes" limit in the tables above, are
measured in **UTF-8 bytes** (Rust `str::len()`, which the config validator
compares against the limit), not characters: 128 `é` characters occupy 256
bytes and exceed a 255-byte ceiling despite containing 128 characters; ASCII
values have equal byte and character counts. The validator's diagnostic names
the same unit, for example `username must not exceed 255 bytes (UTF-8) (got 400
bytes)`. Limits still given in "chars" (credential values and credential type
keys) count Unicode characters. Other field or provider grammar (for example
DNS/Kubernetes/Consul name syntax) can independently restrict valid values.

### Plugin Config Fields

| Field | Limit | Description |
|-------|-------|-------------|
| `plugin_name` | 255 UTF-8 bytes | Plugin name |
| `config` (JSON size) | 1 MiB | Maximum serialized config size (14 MiB for `openapi_validator` and for an `mcp_gateway` that declares an OpenAPI bridge server — an object-valued `servers.*.openapi` block; upstream-only `mcp_gateway` configs and `mcp_gateway` configs without such a block keep the ordinary budget) |
| `config` (nesting depth) | 10 levels | Maximum JSON nesting (64 for `openapi_validator` and for an `mcp_gateway` with the same OpenAPI bridge-server shape). `body_validator`'s `json_schema` and `response_json_schema` are bounded by the plugin's own 32-level schema audit instead (34 levels counted from `config`); its other fields keep 10 |

The API-spec importer has a lower limit of its own for the schemas it reads: at
most 32 levels, where every schema object, map of schemas and list of schemas
counts as one. See [api_specs.md](api_specs.md#x-ferrum-validate-optional).

### Circuit Breaker Fields

| Field | Limit | Description |
|-------|-------|-------------|
| `failure_threshold` | 1–10,000 | Failures before opening |
| `success_threshold` | 1–10,000 | Successes to close |
| `timeout_seconds` | 1–86,400 | Open-state duration. `cooldown_seconds` is accepted as an input alias and is never returned. |
| `half_open_max_requests` | 1–10,000 | Probe requests in half-open |
| `failure_status_codes` | 500 entries, 100–599 | Status codes that count as failure |

### Retry Config Fields

| Field | Limit | Description |
|-------|-------|-------------|
| `max_retries` | 0–100 | Maximum retry attempts |
| `retryable_status_codes` | 500 entries, 100–599 | Status codes eligible for retry |
| `retryable_methods` | 9 entries max | Must be valid HTTP methods (GET, POST, PUT, etc.) |
| `backoff.delay_ms` (fixed) | 0–300,000 | Fixed backoff delay (max 5 minutes) |
| `backoff.base_ms` (exponential) | 0–300,000 | Exponential base delay |
| `backoff.max_ms` (exponential) | 0–300,000 | Exponential max delay (must be ≥ base_ms) |

### Cross-Resource Validation

All string fields reject ASCII control characters (null bytes, escape sequences, etc.) to prevent log injection. Additionally:

- **Uniqueness**: Proxy IDs, consumer IDs, upstream IDs, plugin_config IDs, proxy names, upstream names, consumer usernames, consumer custom_ids, and consumer credentials are validated for uniqueness
- **Referential integrity**: Proxy `upstream_id` must reference an existing upstream
- **Plugin multiplicity**: A proxy may have multiple instances of the same plugin type (e.g., two `http_logging` for different destinations). Use `priority_override` to control execution order when needed
- **Host/path uniqueness**: No two proxies can share overlapping host + listen_path combinations. Overlap is checked within one namespace and `listen_port` scope. A catch-all proxy (empty `hosts`) overlaps every host list, so it cannot share a `listen_path` with any host-scoped proxy. An exact host and a wildcard host that covers it on the same path are accepted in file mode (the router tiers them) but refused by the Admin API in database mode. See [routing.md](routing.md#priority-rules-most-to-least-specific)
- **Stream proxy rules**: TCP/UDP proxies require `listen_port` and must not set `listen_path`; HTTP proxies may set `listen_port` only to scope routing to one frontend port. In database mode, `listen_port` is also validated against gateway reserved ports (proxy/admin/gRPC) and checked for OS-level availability. In CP mode, local port checks are skipped since proxies run on remote DP nodes

These limits are enforced during:
- Admin API `POST`/`PUT` operations on all resource types
- `PUT`/`DELETE` on `/consumers/{id}/credentials/{type}`
- `POST /restore` — validation fails before any data is deleted
- File config loading (YAML/JSON) and SIGHUP reload
- Database incremental polling — invalid configs are rejected before applying
