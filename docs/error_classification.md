# Error Classification

This document describes the unified error-classification taxonomy used across every protocol path in the gateway (HTTP/1.1, HTTP/2, HTTP/3, gRPC, WebSocket, TCP, TCP+TLS, UDP, DTLS) and how it flows into the transaction summary fields consumed by logging plugins.

The goal is **one taxonomy, one boundary, one set of typed downcasts** — operators grep the same labels regardless of which dispatcher emitted the failure, and dashboards key off enum variants, not substring matches.

Classification runs only on the error path — successful requests never execute it, so there is zero hot-path overhead.

## Canonical taxonomy (`ErrorClass`)

Every classifier funnels its result into [`crate::retry::ErrorClass`](../src/retry.rs). Variants serialize as `snake_case` strings (`"connection_timeout"`, `"tls_error"`, …).

| Variant | Meaning | `request_reached_wire`? |
|---|---|---|
| `ConnectionRefused` | TCP connect refused (port not listening, firewall RST). Includes connect-phase RSTs (functionally indistinguishable from ECONNREFUSED). A TLS handshake failure that a setup-phase caller observes after TCP connect — including `rustls::Error` wrapped as `io::Error` with `ConnectionReset` — is **not** this class; that is `TlsError`. Without independent setup-phase evidence a rustls error is `ConnectionReset` (see the phase rule below). | `false` (pre-wire) |
| `ConnectionTimeout` | TCP connect did not complete before the configured timeout. Client-visible HTTP `504` `{"error":"Backend timeout"}` (issue #6770); still pre-wire, so `retry_on_connect_failure`, target rotation, the circuit-breaker connect path and `X-Gateway-Error: connection_failure` are unchanged. | `false` (pre-wire) |
| `ConnectionReset` | Mid-stream RST received after the connection was established **and** (for TLS) after the handshake completed. A typed rustls handshake/alert/certificate error is `TlsError` only when the caller independently knows it is still in setup (`phase_is_connect`); otherwise — for example a rustls error surfacing after reqwest's TCP-only connect phase — it is conservatively this class, because the alert kind does not prove the request was never sent. An origin that RSTs during handshake with **no** rustls error in the chain is indistinguishable from a mid-stream RST and stays here. | `true` (post-wire) |
| `ConnectionClosed` | Peer sent FIN before a response was completed; broken pipe; aborted connection; post-connect `UnexpectedEof` / hyper incomplete message (truncated HTTP body). | `true` (post-wire) |
| `DnsLookupError` | Hostname could not be resolved. | `false` (pre-wire) |
| `TlsError` | TLS or DTLS handshake failed (certificate, ALPN, handshake alert, rustls error under an `io::Error` after TCP connected) **on independently established setup-phase evidence**: a caller that knows it is still dialing/handshaking, or a typed setup error such as `StreamSetupKind::BackendDtlsHandshake`, which is `TlsError` even with no underlying source. A typed `rustls::Error` found in the chain is `TlsError` only with that setup-phase evidence; without it the same error is `ConnectionReset`. Missing `close_notify` is teardown, not this class. | `false` (pre-wire) |
| `ReadWriteTimeout` | Backend read or write exceeded the per-direction watermark. | `true` (post-wire) |
| `ProtocolError` | HTTP/2 or HTTP/3 protocol-level error after a stream is opened (stream reset, GOAWAY, RST_STREAM), or RFC 6455 WebSocket protocol violation. NOTE: gRPC h2c handshake failure classifies as `ConnectionRefused` (pre-wire), or `BackendProtocolMismatch` when the backend has never shown that it serves HTTP/2, NOT `ProtocolError` — see the gRPC kind table below. | `true` (post-wire) |
| `ResponseBodyTooLarge` | Backend response exceeded the configured maximum size. | `true` (post-wire) |
| `GatewayBufferCapacity` | The gateway's process-wide budget for *retained* (buffered) response bodies could not admit this response (`FERRUM_RESPONSE_BUFFER_MAX_TOTAL_BYTES`). The backend answered correctly and within every per-response ceiling, so this is gateway-local transient capacity, not a backend fault: it is non-retryable and backend-health-neutral (`client_side_no_backend_signal`), and surfaces as HTTP `503` / gRPC `RESOURCE_EXHAUSTED`. | `true` (gateway-local terminal) |
| `RequestBodyTooLarge` | Request body exceeded the configured maximum size. | `true` (post-wire) |
| `RequestHeaderTooLarge` | Request header or trailer section exceeded the backend's advertised field-section limit (HTTP/3 `SETTINGS_MAX_FIELD_SECTION_SIZE`, RFC 9114 §4.2.2), so the client stack refused to send it — either pre-wire before opening the stream (`request_on_wire = false` for initial headers) or post-wire on an already-open stream (`request_on_wire = true` for client-supplied request trailers). When the response has not started, answered HTTP `431` (native gRPC Trailers-Only `RESOURCE_EXHAUSTED`) with no `X-Gateway-Error`; on full-duplex native-H3 gRPC after response headers are committed, ended with terminal `RESOURCE_EXHAUSTED` trailers while no response DATA bytes have been offered or a stream reset (`H3_INTERNAL_ERROR`) once response DATA bytes have been offered. Always non-retryable, backend-health-neutral (`client_side_no_backend_signal`), excluded from HTTP/3 capability downgrades, and suppressed from sticky-session rebinding. | `true` (client refusal; non-retryable) |
| `ConnectionPoolError` | Could not acquire or create an HTTP client from the pool. Also the reqwest/HTTP/1 mapping of hyper `is_canceled()` (the request was never dispatched — issue #3578), and a request the backend refused without processing it (HTTP/3 `H3_REQUEST_REJECTED`, RFC 9114 §4.1.1; an HTTP/2 protocol NACK on native gRPC and on the sidecar mTLS path). A backend that requires a client certificate can land here on the reqwest path when rustls is not in the request chain (issue #4406). | `false` (pre-wire) |
| `PortExhaustion` | EADDRNOTAVAIL — all ephemeral ports in use. | `false` (pre-wire) |
| `ClientDisconnect` | Client gave up before the gateway could complete the response. | `true` (post-wire) |
| `GracefulRemoteClose` | Peer closed the session cleanly: HTTP/3 `H3_NO_ERROR`/GOAWAY at the response read boundary, one HTTP/3 request stream ended before the response head with `H3_NO_ERROR` or a code HTTP/3 does not define, or RFC 6455 Close frame on a WebSocket. Excluded from H3 capability downgrades so a backend that closes after every response stays on H3. | `true` (post-wire) |
| `DispatchPolicyRejected` | Terminal gateway policy decision, including pre-dial egress/SNI policy, opaque-TLS SNI admission refusals (issue #4407), admission overflow, final request-body hook rejection, and response-transformer output above the effective response ceiling (issue #4784). It is non-retryable and backend-health-neutral. | `true` (gateway-local terminal) |
| `BackendConnectionLimit` | The gateway refused to open a NEW physical backend connection because the destination is already at its DestinationRule `connectionPool.tcp.maxConnections` ceiling (`src/backend_conn_limit.rs`). Emitted by direct H2, gRPC, native H3, HBONE, and Sidecar mesh-mTLS. With `TrustWithdrawn` (the other gateway-side policy refusal) and a gRPC `BackendProtocolMismatch` it is one of only three classes that are simultaneously pre-wire (so `retry_on_connect_failure` may rotate to another target with its own admission lane) and backend-health-neutral (`client_side_no_backend_signal`) — a saturated operator-configured ceiling is gateway policy, not evidence about the backend, so it must not trip the circuit breaker, ding passive health, penalize the load balancer, or shrink the adaptive-concurrency permit. The raw-TCP over-cap path records `cb.record_neutral()` for the same reason. Every HTTP-family transport answers the terminal refusal with HTTP `503` (issue #6771) — no upstream response was invalid, so it is never a `502`. reqwest, direct H2, native H3 (from any frontend), HBONE and sidecar mTLS share the body `{"error":"Backend connection limit exceeded"}`; the Unix-socket pool keeps its `{"error":"Unix backend unavailable"}` wording. Native gRPC answers `UNAVAILABLE` under its HTTP `200` envelope. The reqwest/HTTP-1.1 and WebSocket lanes answer the same `503` but classify it `DispatchPolicyRejected` because they do not rotate. | `false` (pre-wire) |
| `TrustWithdrawn` | An accepted gateway trust publication withdrew an authority, so a gateway-to-mesh TLS transport was refused (`src/proxy/mesh_trust_registry.rs`, issue #3859): either the connection was dialed under the outgoing trust generation and refused at registration, or a checked-out HBONE tunnel / mesh-mTLS sender was retired before it could open the next stream. Emitted by the HBONE and Sidecar mesh-mTLS pools and by native gRPC over either. Like `BackendConnectionLimit` it is simultaneously pre-wire (so `retry_on_connect_failure` may re-dial — and the redial succeeds, because the accepted generation is already published) and backend-health-neutral (`client_side_no_backend_signal`) — withdrawing a root is gateway policy, not evidence about the destination workload, so it must not trip the circuit breaker, ding passive health, penalize the load balancer, or shrink the adaptive-concurrency permit. The generic `ConnectionPoolError` would open breakers across every mesh destination live at the instant of a revocation. | `false` (pre-wire) |
| `BackendProtocolMismatch` | The backend accepted the connection but did not serve the HTTP version the request selected, and has never shown that it does. A gRPC `Content-Type` makes the gateway open HTTP/2 and every other request is HTTP/1.1 unless the backend negotiated something newer, so this describes the request, not the backend: it is backend-health-neutral (`client_side_no_backend_signal`) for the circuit breaker, passive health, load-balancer penalties, and adaptive concurrency, on every frontend protocol. A backend that has served the version before is charged with its ordinary transport class. See [HTTP version mismatch](#http-version-mismatch) for the whole rule. A refused or timed-out connection and a certificate failure keep their own class and count, with the one timeout exception listed there. | `false` (pre-wire) for a gRPC dial. An HTTP/1.1 dispatch or WebSocket upgrade keeps the wire facts of the transport error it saw, so it is never replayed as a connect failure |
| `RequestError` | Catch-all for unclassified gateway-side rejections and unknown failure modes. | `true` (post-wire) |

Two helpers live with the enum:

- [`request_reached_wire(class)`](../src/retry.rs) — the single boundary that decides whether `BackendResponse::connection_error` is `true` (the body never went on the wire, so retry-on-connect-failure can fire regardless of method idempotency) or `false` (the body may have been processed, so retries must respect `retryable_methods`). Every classifier funnels through this; per-classifier `connection_error: bool` fields are intentionally absent so the predicate cannot drift.
- [`error_class_log_kind(class)`](../src/retry.rs) — stable short labels (`"connect_failure"`, `"tls_error"`, `"graceful_remote_close"`, …) emitted as the `error_kind` field on `tracing::error!` lines from every dispatcher. Operators grep one set of strings across protocols.

## Connect / setup / cancel / reset boundary (HTTP reqwest)

**The phase comes from the caller, never from the error (issue #4536).** A pre-wire class is a licence to replay a request past `retryable_methods`, so it may only be issued on evidence the gateway itself controls: a code path that knows it is still dialing/handshaking (`phase_is_connect = true`), or a typed contract from a library that the request was never dispatched (hyper `is_canceled`). A rustls variant, an alert description, or an errno seen *after* reqwest's connect phase are all peer- or timing-controlled and are **not** phase evidence — rustls raises `AlertReceived(_)` for a fatal alert at any point and `InappropriateHandshakeMessage` for a post-handshake handshake message (TLS 1.3 post-handshake client auth, RFC 8446 §4.6.2), both of which an origin can send after reading a complete POST body.

`reqwest::Error::is_connect()` is TCP-only, so reqwest's shared HTTP/1 pool cannot report the TLS phase at all. When rustls is **not** in the request chain, hyper `is_canceled()` is still a pre-wire pool cancel:

| Case | Evidence | Class | `request_reached_wire` |
|---|---|---|---|
| (1) Connect-phase TCP | `is_connect() = true`, no rustls in the chain; RST / refused | `ConnectionRefused` | `false` |
| (2) Setup-phase TLS | Typed `rustls::Error` while the caller independently knows it is still connecting/setting up | `TlsError` | `false` |
| (3) Pool cancel | `hyper::Error::is_canceled()` (no rustls). Live backend-mTLS on reqwest HTTP/1: hyper-util returns the connection, the handshake failure then kills the connection future, and the queued request is canceled with no rustls in the chain (issue #4406) | `ConnectionPoolError` | `false` |
| (4) Post-connect ambiguous failure | RST, refusal, `EADDRNOTAVAIL` or rustls error (including a handshake-named alert) when no independent setup-phase evidence exists and the request was not canceled | `ConnectionReset` | `true` |

`TlsError` requires an independently known setup context; a typed rustls variant or peer-provided alert description alone is not proof that application bytes were never processed. `io::Error::get_ref()` is still inspected so setup callers do not lose typed rustls payloads. Display text is not used when a typed source is reachable. Do **not** classify by matching `"connection was not ready"`: that label also covers every other reason a pooled connection was not ready; the typed `is_canceled` flag is the evidence. An origin error after reqwest's connect phase without `is_canceled` is indistinguishable from case (4) and stays `ConnectionReset`.

Case (3) also covers a request queued at the moment its pooled HTTP/1 connection is reset or closed (issue #5714). tokio's channel send checks for closure and publishes the request in two separate steps. hyper waits for a request caught between them before its connection task ends (since 1.13.0, [hyperium/hyper#4222](https://github.com/hyperium/hyper/pull/4222)), so the request fails with hyper `is_canceled()`: hyper-util retries it on a new connection when the old one was reused, and otherwise it reaches the gateway as `ConnectionPoolError` rather than waiting out `backend_read_timeout_ms` as a spurious `ReadWriteTimeout` (504).

Every pre-wire io verdict in `classify_typed_chain` is gated the same way (issue #4536): `ConnectionRefused`, `ConnectionReset` → `ConnectionRefused`, `TimedOut` → `ConnectionTimeout`, and `EADDRNOTAVAIL` → `PortExhaustion` are issued only when `phase_is_connect` is true; after the connect phase the same signals classify post-wire. `classify_reqwest_error` runs its `is_port_exhaustion` walk **inside** the `is_connect()` branch for the same reason — only a dial can exhaust ephemeral ports. The boxed-error substring fallback follows the same gate (issue #7213): error text is not phase evidence either, so after the connect phase `"timed out"` / `"connect timeout"` is `ReadWriteTimeout`, `"refused"` and the TLS tokens are `ConnectionReset`, and port-exhaustion wording is not claimed; DNS wording and the gateway-side dispatch refusals keep their class in both phases. The `tungstenite::Error::Io` arm keeps `ECONNREFUSED` and `EADDRNOTAVAIL` pre-wire only for the WebSocket dial (`classify_boxed_setup_error`), not on a live session, and `classify_body_error` charges `EADDRNOTAVAIL` on a response body as post-wire `ConnectionReset`. UDP session receive/send failures are classified from the typed `io::Error`, not its Display string.

**Partial reversal of #4406 / #4476.** Those issues made handshake-named rustls variants `TlsError` regardless of phase, because reqwest reports a missing-client-certificate rejection with `is_connect() = false`. That inference is withdrawn: the alert kind never proves the phase. Setup-phase mTLS rejections keep `TlsError` by *context* on every path that dials for itself — the direct H2 pool (`BackendUnavailableSource::Tls`), the gRPC pool (`GrpcBackendUnavailableKind::TlsHandshake`), the native H3 pool, the HBONE / mesh-mTLS pools (`HbonePoolError::TlsHandshake`), the WebSocket backend dial and `GenericPool` (`classify_boxed_setup_error`), and reqwest's own `is_connect()` branch. The one path that loses it is a rustls alert surfaced through reqwest's shared HTTP/1 pool after connect: it is now `ConnectionReset` (post-wire, `X-Gateway-Error: backend_error`) instead of `TlsError`. Restoring a pre-wire verdict there would require a handshake-completion signal threaded out of reqwest's connector (a new vendored-reqwest hook), not another error-shape heuristic.

Omitted TLS `close_notify` is teardown (#4051): `UnexpectedEof` whose Display contains `without sending TLS close_notify` is matched **before** rustls so it cannot become `TlsError`. HTTPS-to-plaintext remains `TlsError` (#4053). When the handshake error is the characteristic plaintext-HTTP shape (`rustls::InvalidMessage::InvalidContentType` / `UnknownProtocolVersion`, OpenSSL "wrong version number", an HTTP/1.x status line during TLS), operators get a rate-limited WARN naming the proxy, the backend target, and `error_reason=https_to_plaintext_backend` with the hint to set `backend_scheme: http`. The client-facing 502 body is unchanged.

When hyper reports the live backend-mTLS failure as a typed pool cancellation, `ConnectionPoolError` remains pre-wire and replayable under `retry_on_connect_failure`, and the public token stays `connection_failure`. A rustls error exposed only after reqwest's connect phase is conservatively post-wire (`X-Gateway-Error: backend_error`, circuit-breaker and passive health charged on the post-wire path), so non-idempotent retries remain subject to `retryable_methods`.

`PluginHttpClient` (`FERRUM_PLUGIN_HTTP_MAX_RETRIES`) has a separate safe-method transport-retry list. It is not `!request_reached_wire()`: GET/HEAD/OPTIONS also replay some post-wire classes (`ConnectionReset`, `ConnectionClosed`, `ProtocolError`, `RequestError`, `ReadWriteTimeout`). The list includes `ConnectionPoolError` so a hyper `is_canceled` drop still retries (issue #4406). It still omits `TlsError` (handshake misconfig rarely recovers on replay) and the health-neutral policy classes. Gateway backend dispatch continues to use `request_reached_wire` / `retry_on_connect_failure`.

## Per-protocol classifiers

Each dispatcher hands its native error type to a classifier; every classifier returns `ErrorClass`. **Typed source-chain walking is preferred to substring matching** — string fallbacks remain only as defence-in-depth for legacy error types that don't expose typed sources.

| Protocol | Classifier | Input | Technique |
|---|---|---|---|
| HTTP/1.1 (reqwest) | [`classify_reqwest_error`](../src/retry.rs) | `&reqwest::Error` | `is_connect()` / `is_timeout()` typed methods → typed source-chain walk for io/TLS/DNS. Port exhaustion and every other pre-wire io verdict live INSIDE the `is_connect()` branch. **Four-way boundary:** (1) connect-phase RST/refused with no rustls → `ConnectionRefused`; (2) typed rustls during the independently known connect phase → `TlsError`; (3) hyper `is_canceled()` with no rustls → `ConnectionPoolError` (issue #4406 live reqwest path; issue #3578); (4) post-connect RST / refusal / `EADDRNOTAVAIL` / rustls error → `ConnectionReset` (issue #4536). Missing `close_notify` is matched *before* rustls so it stays `ConnectionClosed` (#4051). Post-connect `UnexpectedEof` / incomplete message → `ConnectionClosed`. Bounded substring fallback inside the `is_connect()` branch |
| HTTP/2 (direct pool acquisition) | [`classify_http2_pool_error`](../src/proxy/http2_pool.rs) | `&Http2PoolError` (typed enum) | Pattern match on typed variants. `BackendUnavailableSource::Tls` is a construction-site handshake-phase signal and classifies as `TlsError` (except TimedOut → `ConnectionTimeout` and port exhaustion). Other io walks peek rustls via `io::Error::get_ref()` before the connect-phase RST collapse. |
| HTTP/2 (pooled request send) | [`classify_pooled_h2_send_request_error`](../src/proxy/http2_pool.rs) | `&hyper::Error` | Hyper typed predicates → post-wire io source-chain walk → conservative `ProtocolError` fallback |
| HTTP/3 (native pool) | [`classify_http3_error`](../src/http3/client.rs) | `&dyn Error` | Typed walk for a request stream the backend ended (classified by its HTTP/3 error code), `quinn::ConnectionError` / `quinn::ConnectError` / `io::Error` → broad substring checks on lowercased error display text when no recognizable typed cause is exposed |
| gRPC | [`classify_grpc_proxy_error`](../src/retry.rs) | `&GrpcProxyError` (typed enum with kinds) | Checks the source chain for the typed `dns::EgressPolicyDenied` marker (never error text) before matching `BackendUnavailable.kind: GrpcBackendUnavailableKind`; then uses a typed `is_port_exhaustion` source walk with a message fallback when the source chain has no port-exhaustion errno |
| WebSocket / generic boxed | [`classify_boxed_error`](../src/retry.rs) | `&dyn Error` | Typed walk: `StreamSetupError` (TCP/UDP setup) → `tokio_tungstenite::tungstenite::Error` (RFC 6455 ConnectionClosed/AlreadyClosed/Protocol) → `io::Error` → `hyper::Error` → bounded Display/Debug fallback |
| TCP relay (stream) | [`classify_stream_error`](../src/proxy/tcp_proxy.rs) | `&anyhow::Error` | Thin wrapper over `classify_boxed_error` — same typed walk |
| Streaming response body | [`classify_body_error`](../src/retry.rs) | `&dyn Error` | Typed walk for io/h2/hyper, returns `(ErrorClass, client_disconnected: bool)` |

The H3 pool returns a typed [`H3PoolError`](../src/http3/client.rs) whose `H3AttemptHandoff` (`NotDialed`, `PreWire`, `OnWire`) is the **authoritative** body-on-wire signal — `connection_error` comes from `e.connection_error()` at H3 dispatch sites, NOT from the class. It equals `!e.request_on_wire()` except for a route deadline spent before dispatch (`NotDialed`), which is neither on the wire nor a connection failure, as in proxy core. See [docs/http3.md](http3.md) for that contract.

Direct-H2 pool acquisition and pooled request dispatch have different phase boundaries. Acquisition errors are pre-wire. Once a pooled sender is acquired, `hyper::Error::is_canceled()` is the only typed proof that dispatch never occurred; every other known or unknown send failure is post-wire. In particular, a connect-only class inferred from an inner I/O source is normalized to `ProtocolError`, because an inner `ConnectionRefused` or port-exhaustion errno cannot prove that an already-pooled request was never sent.

The HTTP/1.1 dispatches Ferrum drives on hyper directly — the HBONE inner HTTP/1.1 pool and the Unix-socket backend pool (`proxy_to_backend_hbone_after_ready` / `proxy_to_backend_unix` in [`src/proxy/mod.rs`](../src/proxy/mod.rs)) — send with `try_send_request`, so their pre-wire evidence is stronger than `is_canceled()` alone: a `TrySendError` that hands the request back (`take_message()` is `Some`) proves hyper never dequeued it, and hyper polls a request body only after dequeuing, so no byte of the head or the body reached the backend. A reused lease replays that request once on a fresh connection; a fresh lease reports `ConnectionPoolError` (`502`, pre-wire) whether the body was buffered or streaming. A canceled error *without* the request keeps the older rule: `ConnectionPoolError` only for a replayable body, `ProtocolError` otherwise. That includes a request queued at the moment its pooled connection was reset or closed (issue #5720): tokio's channel send checks for closure and publishes the request in two separate steps, so the request can land while the connection task is going away. hyper waits for it when the connection ends by itself. For a task that is dropped before that, both dispatches watch the sender's readiness while they wait ([`h1_send_release`](../src/proxy/h1_send_release.rs)) and drop the connection's only sender once it stops accepting requests, which fails the stranded request with the request handed back instead of leaving it to wait out `backend_read_timeout_ms` (a spurious `ReadWriteTimeout` / `504`, or no resolution at all when that timeout is `0`).

## Stream-family typed errors (`StreamSetupError`)

TCP and UDP relays attribute setup-phase failures (frontend vs backend TLS, plugin rejects, load-balancer failures, …) through a typed kind carried by [`StreamSetupError`](../src/proxy/stream_error.rs), not by matching error-message prefixes such as `STREAM_ERR_FRONTEND_TLS_HANDSHAKE_FAILED`:

```rust
pub enum StreamSetupKind {
    FrontendTlsHandshake,   // client → gateway TLS failed (client-side)
    BackendTlsHandshake,    // gateway → backend TCP-TLS failed (backend-side)
    BackendDtlsHandshake,   // gateway → backend DTLS failed (backend-side)
    RejectedByPlugin,       // umbrella for ACL/policy/throttle rejections (client-side)
    ClientDisconnectedDuringAdmission, // client reset while fault injection delayed admission (client-side)
    DnsLookup,              // backend hostname did not resolve (backend-side, pre-wire)
    NoHealthyTargets,       // LB pool empty, empty subset, or no family-matching backends (backend-side)
    CircuitBreakerOpen,     // per-proxy passive-health circuit breaker is open (backend-side)
    BackendMaxConnectionsExceeded, // DestinationRule connectionPool.tcp.maxConnections cap hit at backend dial (backend-side)
    UnsupportedStreamPolicy, // configured stream policy this path cannot apply yet (backend-side)
    TargetTransportRequired, // selected target needs HBONE, mesh mTLS, cross-cluster or Unix-socket dispatch (gateway-local)
    AuthorizationExpired,   // admitting credential expired during post-admission setup (client-side, health-neutral)
    ClientTrustWithdrawn,   // frontend client-cert trust withdrawn during setup (client-side, health-neutral)
    SniAdmissionRefused,    // opaque-TLS SNI listener refused before any backend dial (gateway-local)
    L4RouteRefused,         // L4 `stream_match` admission refused before any backend dial (gateway-local)
    BackendFirstBytesForward, // backend failed the inspected-prefix write after the dial (backend-side, post-wire)
}
```

`DnsLookup` maps to `ErrorClass::DnsLookupError` so TCP/UDP/DTLS setup DNS
failures grep the same class as HTTP and gRPC. Construction sites go through
`stream_error::stream_dns_setup_error(host, source)`, whose Display keeps the
legacy `"DNS resolution failed for {host}: {source}"` wording.

One resolve failure is deliberately **not** typed as `DnsLookup`: a target
refused by the backend egress policy. No query was answered and no backend was
consulted, so it stays `DispatchPolicyRejected` — non-retryable and neutral to
backend health, matching the `record_neutral` circuit-breaker accounting the
same call sites already perform. Typing it would let the typed walk override
that classification.

Every classifier recognizes an egress-policy denial by its typed marker,
[`dns::EgressPolicyDenied`](../src/dns/mod.rs), never by error text (issue
#7811). The DNS cache creates the marker, and every outbound dispatch path that
re-wraps a resolve error keeps it: as an `anyhow` error, as the payload of the `io::Error` the
reqwest resolver returns, as the gRPC `BackendUnavailable` source, as
`BackendUnavailableSource::EgressPolicyDenied` in the direct HTTP/2 pool, or as
the `egress_policy_denied` flag of `HbonePoolError::DnsLookup` in the HBONE and
mesh-mTLS pools, whose `error_class()` then reports `DispatchPolicyRejected`. The
inbound HBONE CONNECT relay is the exception: it classifies every failed lookup of
its local destination as `DnsLookupError` and charges it to the breaker, egress
denials included, and has never matched error text. Text is
not evidence because a formatted error chain also carries bytes the backend
chose, such as HTTP/2 GOAWAY debug data or a QUIC CONNECTION_CLOSE reason. A
backend that closed with "egress policy" in that text used to have its own
failure classified `DispatchPolicyRejected`, so it was not retried and not
charged to the circuit breaker or passive health.

Opaque-TLS SNI listener admission refusals (not-TLS on an SNI port, ClientHello
timeout / overflow / EOF / truncation / malformation / unrepresentable
`server_name`, peek I/O failure, and a valid hello whose SNI matches no route)
are typed as [`StreamSetupKind::SniAdmissionRefused`](../src/proxy/stream_error.rs).
That kind maps to `ErrorClass::DispatchPolicyRejected`. Companion stream fields
are `disconnect_cause=gateway_policy` (the gateway terminated the session; no
backend socket existed) and `disconnect_direction=unknown`. Display wording is
unchanged (`SNI-routed stream listener on port … refused connection (…)` /
`No matching SNI route for connection on port …`); classification walks the
typed kind so the word `refused` in that Display cannot match the substring
fallback's `ConnectionRefused` token. The client still sees RST. No backend is
selected, so the circuit breaker and passive health are not charged.

L4 `stream_match` admission refusals (no `__l4_{port}` candidate matched, or a
single-listener proxy's matcher denied or is uncompiled) are the same decision
on an L4 listener and are typed as `StreamSetupKind::L4RouteRefused` with the
same mapping: `DispatchPolicyRejected`, `gateway_policy`, `unknown` direction,
no breaker or passive-health charge (issue #7185). Display wording is unchanged
(`No matching L4 stream_match proxy on port …` / `Stream proxy … stream_match
denied connection on port …`).

A TCP, UDP or DTLS proxy has only a plain socket to dial with. When load
balancing selects a target that requires HBONE, sidecar mTLS, cross-cluster or
Unix-socket dispatch, the setup fails as
`StreamSetupKind::TargetTransportRequired` before circuit-breaker admission, name
resolution, and any backend socket. The mapping is the same as for the two
refusals above: `DispatchPolicyRejected`, `gateway_policy`, `unknown` direction,
no breaker or passive-health charge. The Display is `Backend target refused:
{host}:{port} of upstream {id}: {transport} dispatch required for this backend
target`. The typed kind decides the class here too, so the word `refused` never
matches the substring fallback's `ConnectionRefused` token. See
[Targets that need another transport](tcp_udp_proxy.md#targets-that-need-another-transport).

When a first-bytes plugin inspected a prefix on a TLS-terminating TCP
listener, a backend that accepts the dial and then fails the prefix write is
typed as `StreamSetupKind::BackendFirstBytesForward`: `backend_error`,
`backend_to_client`, and a breaker failure. Bytes may already have reached the
backend, so its class comes from the retained io error classified as post-wire
(a reset is `ConnectionReset`, never the pre-wire `ConnectionRefused`), with
`RequestError` when the io error is not typed. Display wording is unchanged
(`failed forwarding inspected first bytes to backend: …`).

### UDP setup failures that never publish a session

A UDP setup attempt emits exactly one `StreamTransactionSummary`, and which
side emits it is decided by the operation itself (`UdpSetupProgress`), never by
probing the session map afterwards:

- **Setup owns** every failure observed before `sessions.insert` — DNS, empty
  pool, plugin reject, circuit breaker, backend bind/connect, backend DTLS
  handshake. The summary carries the epoch the attempt was *admitted* under:
  that generation's stream plugin slice, the proxy lifecycle generation, the
  connect-time execution-trigger decisions, and the `StreamConnectionContext`
  identity/auth/SNI/metadata. The backend target is the one selection actually
  chose (load balancer or mesh preselection), not the proxy's configured
  default. A target that was refused because of its transport is named in
  `connection_error` only.
- **The published session owns** everything after that insert, including an
  error the spawned setup task observes later — even if the session has already
  been removed by idle expiry, shutdown, or reload. A removed session does not
  hand ownership back to setup; doing so would produce a duplicate summary
  alongside the session's own disconnect summary.
- A failure *before* any epoch view resolved (for example the proxy was
  withdrawn between listener dispatch and setup) has no admitted plugin slice
  and no admitted generation. It records the transaction with no proxy name, no
  backend target, and `proxy_lifecycle_generation` unset, and notifies **no**
  plugins — invoking the current generation's plugins would attribute the
  failure to a configuration that never admitted it.

`NoHealthyTargets` and `CircuitBreakerOpen` are intentionally split: the former
fires from LB target selection when **no candidate exists** (empty pool, empty
subset, or no backend shares the session destination's address family). The
latter fires from the per-proxy circuit-breaker check (passive health,
failure-rate threshold). An upstream whose targets are all failing **active**
health checks still selects a target via the shared all-unhealthy fallback
documented in [load_balancing.md](load_balancing.md) ("Fallback When All
Unhealthy"); that degraded dial is a later connect failure
(`connection_refused` / `connection_timeout`), not `NoHealthyTargets`.
`max_ejection_percent` only re-admits **passive** ejections. Operators can
distinguish "no candidate exists" from "candidates exist but the gateway is
shedding traffic away from them" without joining across log streams.

`StreamSetupKind::tls_side()`, `is_client_side()`, and `direction()` derive cause/direction attribution **directly from the typed kind**. The `Display` impl reproduces the legacy `STREAM_ERR_*` prefix verbatim (a regression test enforces this) so log consumers and dashboards keying on the wording continue to work.

Construction-site idiom:

```rust
return Err(StreamSetupError::with_source(
    StreamSetupKind::BackendTlsHandshake,
    format!("to {addr}: {e}"),
    e, // typed io::Error / rustls::Error preserved on `source()`
).into()); // boxes into anyhow::Error
```

The cause/direction mappers walk the chain via `find_stream_setup_error()` — `.context()`, `.into()`, and intermediate wrappers do not break the typed lookup.

## gRPC typed errors

`GrpcProxyError::BackendUnavailable` carries a [`GrpcBackendUnavailableKind`](../src/proxy/grpc_proxy.rs) so the classifier reads the failure mode from the typed kind:

| Kind | Class | Notes |
|---|---|---|
| `DnsResolution` | `DnsLookupError` | `dns_cache.resolve()` failure (pre-wire) |
| `Connect` | `ConnectionRefused` | TCP connect failed, post-DNS (pre-wire) |
| `TlsHandshake` | `TlsError` | rustls handshake (pre-wire) |
| `H2Handshake` | `TlsError` | HTTP/2 handshake over TLS (pre-wire) |
| `H2cHandshake` | `ConnectionRefused` | HTTP/2 cleartext handshake with a backend that has completed one before, or that failed after sending its `SETTINGS` — fails before any stream is opened, so request bytes never reach the application layer (pre-wire) |
| `ProtocolMismatch` | `BackendProtocolMismatch` | The backend does not speak HTTP/2: it answered the connection attempt in another protocol, or it has only ever answered HTTP/1.1. Pre-wire and backend-health-neutral, `UNIMPLEMENTED` (12) to the client — see [HTTP version mismatch](#http-version-mismatch) |
| `ProtocolUnproven` | `BackendProtocolMismatch` | The backend accepted the connection, ended it before HTTP/2 was established, and has shown nothing so far. Pre-wire and backend-health-neutral, `UNAVAILABLE` (14) to the client — see [HTTP version mismatch](#http-version-mismatch) |
| `InvalidServerName` | `DnsLookupError` | rustls rejected the SNI name (pre-wire) |
| `BackendRequest` | `ConnectionReset` | hyper `send_request` failed post-handshake — request bytes may already be on the wire, so this is **post-wire** by definition. Excluded from `is_connect_class()` so `retry_on_connect_failure` cannot bypass `retryable_methods` and replay non-idempotent POSTs |
| `ResponseBody` | `ProtocolError` or `ConnectionReset` | Reading a buffered response body failed after the response headers. `ProtocolError` when the backend ended the stream with `RST_STREAM` or `GOAWAY`, whatever its reason, as for a streamed response; otherwise `ConnectionReset`. **Post-wire**, like `BackendRequest` |
| `TrustWithdrawn` | `TrustWithdrawn` | An accepted gateway trust publication withdrew an authority while a mesh transport was being established, or after a pooled transport was checked out but before it opened a stream (issue #3859). Pre-wire and backend-health-neutral — see the taxonomy table above |
| `DispatchCanceled` | `ConnectionPoolError` | Pooled H2 `send_request` returned hyper `is_canceled` for a **fully collected, caller-retained** outbound body — hyper's contract that the request was **never dispatched**. Pre-wire / connect-class so `retry_on_connect_failure` can redial after invalidating the stale sender. The criterion is REPLAYABILITY, not the carrier shape: a buffered body written through the `backend_write_timeout_ms` upload pump (issue #4055) is still the same caller-owned `Bytes`, so it keeps this kind. Only genuinely unreplayable streaming / channel bodies keep `BackendRequest` on `is_canceled` |
| `ProtocolNack` | `ConnectionPoolError` | Typed RFC 9113 NACK on a buffered request: remote `GOAWAY(NO_ERROR)` excluding the stream, or `RST_STREAM(REFUSED_STREAM)`. Pre-wire — see [Native gRPC Protocol NACKs](retry.md#native-grpc-protocol-nacks) |
| `MaxConnections` | `BackendConnectionLimit` | DestinationRule `connectionPool.tcp.maxConnections` ceiling reached; no new socket was opened. Pre-wire and backend-health-neutral |

`GrpcProxyError::ClientUploadFailed` is the client's own upload ending the RPC before the backend answered. It is `ClientDisconnect`: health-neutral, never replayed, and answered `CANCELLED` when the client provably left and `INVALID_ARGUMENT` when its upload was malformed or ended early. `UNAVAILABLE` stays reserved for backend failures.

### HTTP version mismatch

The client's request picks the backend protocol, so a request of the wrong kind
fails against a healthy backend. `BackendProtocolMismatch` is that failure, in
both directions. Once the backend has accepted the TCP connection, a failure
counts against it only if it has shown that it serves the HTTP version the
request needs:

| Failure after the connection was accepted | Counts against the target |
|---|---|
| gRPC: the HTTP/2 setup ends before the target's `SETTINGS`, the target answers it in another protocol, refuses the ALPN `h2` offer, or completes TLS without selecting `h2` | If it has completed an HTTP/2 handshake before |
| gRPC: the HTTP/2 setup fails after the target's `SETTINGS`, or, over TLS, after it selected `h2` | Always |
| gRPC: the HTTP/2 setup is still pending at the connect timeout | Unless it has answered HTTP/1.1 and never completed an HTTP/2 handshake |
| HTTP/1.1 or WebSocket: the answer is not HTTP/1.x, or the target refuses the ALPN offer | If it has answered HTTP/1.1 before |
| WebSocket: the upgrade is closed or reset without an answer | If it has answered HTTP/1.1 before |
| HTTP/1.1: the request is closed, reset or dropped without an answer | Unless it has completed an HTTP/2 handshake and never answered HTTP/1.1 |

Refused connections, DNS failures, certificate and other TLS failures, connect
and read timeouts, and port exhaustion always count, apart from the timeout row
above. The rule covers native gRPC over TCP and over HBONE, and HTTP/1.1
requests and WebSocket upgrades from HTTP/1.1, HTTP/2, and HTTP/3 clients.

An answer in another protocol to an HTTP/2 setup is text (an HTTP/1.x status
line, or the bare error page some servers send) or the HTTP/2 error
`HTTP_1_1_REQUIRED`. The first byte of an HTTP/2 frame is the high byte of its
length and can never be printable text here.

A request without an answer is judged only on transports that note HTTP/1.1
answers: the direct HTTP/1.1 pool, HBONE, and WebSocket. A plain request that
goes out through reqwest or was still acquiring its connection, which includes
the HTTP/3 to HTTP bridge, keeps its transport class when nothing answered.

**What a target has shown.** The gateway notes a completed HTTP/2 handshake and
an answered HTTP/1.1 request once per new backend connection, for every target:
configured, discovered, or behind a remote cluster. It keeps the note until the
target is withdrawn by service discovery or no route or upstream serves it any
more, for at most 65,536 targets. A target beyond that is judged as one that has
shown nothing until room is free, and a warning is logged. The note is evidence
for this classification only: it never changes the `GET /backend-capabilities`
verdicts or how a request is dispatched.

**A target that changes protocol.** A target that gives a definite answer in
another protocol (an answer that is not HTTP/2 or not HTTP/1.x, an ALPN refusal,
or TLS without `h2`) no longer counts as serving the version the request needed.
The failure that ends the note is charged, because the same request used to work.
It is the only one: requests that meet the change at the same time, and later
ones, are not charged. The next completed handshake or HTTP/1.1 answer sets the
note again. A connection that is closed, reset, or silent gives no definite answer
and changes nothing. An answer on a connection older than the note says nothing
about the target as it is now, so it is not charged and changes nothing. Where the
gateway does not know the age of the connection (reqwest, or a reused idle
connection), the note stays and decides as in the table.

**A target that has shown nothing yet.** A gRPC or WebSocket backend that has
been broken since the gateway started, but still accepts connections, is not
charged for the connections it drops until it has worked once. Use
[active health checks](load_balancing.md#active-health-checks) to take such a
target out of rotation: a `grpc` probe tests a gRPC backend, and an `http` probe
a WebSocket one.

**What a gRPC client sees.** `UNIMPLEMENTED` (12) when the target is known not to
speak HTTP/2, and `UNAVAILABLE` (14) when that is not proven, because the target
may still be starting. Both are pre-wire, so `retry_on_connect_failure` moves the
call to another target. A gateway in front of this one maps 14 to HTTP `503`,
which counts against this gateway there, and 12 to `501`, which by default does
not.

`GrpcBackendUnavailableKind::is_connect_class()` enumerates the pre-wire kinds; the gRPC and H3→gRPC retry loops use it to decide whether `retry_on_connect_failure` is eligible for a given failure. A regression test (`test_every_connect_class_kind_classifies_as_pre_wire`) enforces the invariant that every connect-class kind classifies to `!request_reached_wire(class)` so the retry-loop predicate and the canonical wire boundary cannot drift.

Construction sites attach a typed `source` so [`is_port_exhaustion`](../src/retry.rs)'s typed `io::Error::raw_os_error == EADDRNOTAVAIL` walk works on every gRPC dispatch path — not just the message-substring fallback.

## Response body-read failures

A body-read failure after the response headers arrived is always post-wire: `connection_error` stays `false` and `retry_on_connect_failure` can never replay a request the backend already processed.

The same mapping applies when the backend never produces response headers at all. Live HTTP-family dispatch (reqwest streaming and retry, H3 cross-protocol reqwest, direct H2 send, native H3, and the dedicated H2/HBONE/sidecar/unix header-wait and body-collect timeout arms) classifies through `ErrorClass` and then [`http_backend_failure_status_and_body`](../src/proxy/mod.rs) / [`http_backend_dispatch_error_response`](../src/proxy/mod.rs). `ReadWriteTimeout` is **504** with `{"error":"Backend timeout"}` (and `X-Gateway-Error: backend_timeout`). `ConnectionTimeout` is also **504** with the same body (issue #6770) but stays a pre-wire connection failure, so it carries `X-Gateway-Error: connection_failure` and keeps its connect-failure retry/circuit-breaker semantics. The same mapper drives the H1/H2-frontend → native-H3 arms, the HBONE / sidecar-mTLS pool-failure response and the WebSocket dial/handshake failure on every frontend, so a connect timeout is 504 and a pooled `maxConnections` refusal 503 on all of them; their generic 502 keeps its transport-specific wording. The inbound HBONE relay answers a kernel `ETIMEDOUT` with the same 504 as its own connect timer, and a failed WebSocket dial/handshake carries the same authoritative `X-Gateway-Error` token as an HTTP dispatch failure. A `ConnectionTimeout` classified *after* the request reached the wire (an established QUIC connection idling out while waiting on the backend) is also 504 with `connection_error=false`, exactly like `ReadWriteTimeout`: status retries apply only when `504` is listed in `retryable_status_codes` and the method is in `retryable_methods`. `BackendConnectionLimit` (a DestinationRule `maxConnections` refusal before any dial) is **503** with `{"error":"Backend connection limit exceeded"}` (issue #6771). Refused/DNS/TLS/pool/protocol classes stay **502** with `{"error":"Backend unavailable"}` (and `X-Gateway-Error: connection_failure` when `connection_error` is set). A route-total deadline that expires after dispatch begins is `ReadWriteTimeout` even if the `send()` call is still establishing the TCP/TLS connection; this handoff marker is set immediately before `send()`, not after the backend accepts the connection or receives request bytes. That is the public pair README Troubleshooting documents.

The eager-buffer path (`buffered_backend_response_from_eager_collect` in [`src/proxy/mod.rs`](../src/proxy/mod.rs)) and the buffered reqwest collector (`collect_response_with_limit`) both classify through `classify_reqwest_error` rather than hardcoding one class. Idle `backend_read_timeout_ms` between buffered chunks (`next_reqwest_chunk_idle`) surfaces here as `ReadWriteTimeout` and uses the same 504 mapping as the dispatch-level helper, matching the direct-H2 arm's `HyperBodyCollectError::ReadTimeout` and the native-H3 read-timeout arm. Every other class keeps the 502. Identical backend behavior therefore produces the same status and `error_class` on every transport, so `TransactionSummary`, operator dashboards, and circuit-breaker `failure_status_codes` matching cannot diverge by dispatch path.

A pre-wire class is impossible on the eager-buffer path (response headers have already arrived, so a handshake failure cannot appear here), but one is coerced to `ConnectionReset` anyway so the documented `connection_error == !request_reached_wire(error_class)` boundary holds even if the classifier changes. Dispatch-level failures keep their classified pre-wire label so `retry_on_connect_failure` can still rotate to another target.

A backend FIN (or `UnexpectedEof`) before a complete HTTP body is `ConnectionClosed`. That class is post-wire, so `BackendResponse::connection_error` stays `false` and `retry_on_connect_failure` does not replay the request; non-idempotent methods are not retried via the connect-failure path. `error_class_is_post_wire_backend_failure` includes `ConnectionClosed` (but not the `RequestError` catch-all), so a truncated body trips the circuit breaker as a backend failure even when the relayed status was 200. When the public status is already 502 and 502 is in `failure_status_codes`, the breaker already trips via status.

A response-header bound (`backend_read_timeout_ms`) that fires while the request body is still open, with the backend transport waiting on the client's next body frame and holding no unsent chunk of its own, is classified as the client's timeout, not the backend's. The HTTP/1.1 (direct pool and reqwest), direct HTTP/2 (size-limited and unlimited passthrough arms), sidecar mesh-mTLS, HBONE, Unix-socket, and native HTTP/3 dispatchers and the HTTP/3-to-HTTP streaming bridge answer `408` with `ClientDisconnect`; native gRPC (including the HTTP/3-to-gRPC bridge) and gRPC-flavored mesh requests answer the client-deadline `DEADLINE_EXCEEDED` terminal with the same class. Both are health-neutral: neither counts against the backend in the circuit breaker, passive health, adaptive concurrency, or least-latency. The evidence is read at the bound from the gateway-owned upload pump when one carries the upload (a live `backend_write_timeout_ms` or an authorization lifetime), and otherwise from the body adapter the backend transport polls, which records whether that transport's latest poll found a client frame (`backend_write_timeout_ms: 0` without an authorization lifetime, sidecar mesh-mTLS for unauthenticated uploads, the direct HTTP/2 passthrough arm, unauthenticated native gRPC). Every pre-header read-bound arm consults it; `shared_invariant_parity_tests.rs` pins that. The native HTTP/3 dispatchers relay the upload themselves, one frame at a time, so the wait the bound ends is the evidence: a wait for the client's next frame is the client's, a backend write is the backend's (`h3_backend_upload_bound_tests.rs`). The evidence cannot distinguish a client that stopped mid-upload from a client correctly waiting, request stream open, on a backend that has hung, so bidirectional and client-streaming gRPC calls and full-duplex HTTP uploads are always classified this way on a response-header timeout: a backend that accepts such streams and never answers is not charged, and routes that carry them need active health checks to detect it. A request whose body has ended (ordinary requests, unary and server-streaming gRPC) keeps `ReadWriteTimeout` (`504`; native gRPC: the backend `DEADLINE_EXCEEDED`) and is charged, as are connect failures, backend resets, and write-watermark expiries. An upload the backend stopped taking keeps `ReadWriteTimeout` (`504`) once the gateway cannot send more: the pump is parked on bridge capacity, or the transport holds a chunk it cannot send (HTTP/2 flow-control window exhausted, or the HTTP/1.1 write and socket buffers full) and so is not polling the body. The classification is a point-in-time sample: an upload still arriving when the bound fires stays `ReadWriteTimeout`; a client pause while a backend that has stopped reading still has buffer or window space left is classified as the client's; an upload paced by flow control on both legs can be sampled in the short gap where the transport has sent what it held and waits for the client's next frame, and is then classified as the client's; and a backend that resets or closes the connection on its own (shorter) body-read timeout is classified by the ordinary send-error rules (`ConnectionClosed` / `ConnectionReset` / `ProtocolError`), not by this rule.

A backend HTTP/2 `RST_STREAM` or `GOAWAY` after the response headers is `ProtocolError`, whatever its reason. hyper reports it as a body error whose source is the `h2::Error`, and its text matches no fallback token, so `classify_body_error` reads the typed error rather than the message. Only an error the backend sent (`is_remote()`), or one h2 raised because the backend broke the protocol (`is_library()`), is charged to the backend. A reset the gateway raises itself, or a bare `h2::Error::from(Reason)` such as the upload pump's relayed client `CANCEL`, keeps its previous class. That includes the backend stream reset hyper sends when the gateway's request body errors (a relayed client reset, an authorization expiry, a size refusal): h2 records it as a user-initiated reset, so neither `classify_body_error` nor `classify_reqwest_error` charges it to the backend. Every HTTP/1.1 and HTTP/2 dispatcher (the direct HTTP/1.1 and HTTP/2 pools, reqwest, native gRPC, sidecar mesh-mTLS, HBONE, and Unix sockets) applies the same initiator rule to a `send_request` failure before response headers: a stream reset h2 records as user-initiated (HTTP/2), or hyper's user body error (HTTP/1.1), is the gateway's own body ending the exchange, and the upload's typed terminals name its cause. A client with typed proof of departure (an HTTP/2 reset or `GOAWAY` it sent, or a reset, aborted, or broken connection) is `ClientDisconnect` with `499` (gRPC `CANCELLED`) and a `client_disconnected` summary. A malformed or incomplete upload, including an early EOF from a client that half-closed and is still reading, is `ClientDisconnect` with `400` (gRPC `INVALID_ARGUMENT`) and is never logged as `499`. Both are health-neutral and never replayed. The same holds when the backend answered early and the gateway was still collecting a buffered response: a response read that ended because the client's upload failed gets the client's `499` or `400`, while one whose error names the backend (a reset or `GOAWAY` it sent, or a transport error) stays `502` and is charged. A streamed response keeps its committed status. An HTTP/1.1 chunked upload that ends with a trailer section is complete, over every backend protocol: it is never a client failure or a backend failure. An authorization expiry is the health-neutral authorization terminal, and a backend write watermark is `ReadWriteTimeout` (`504`). Anything else, including a reset or `GOAWAY` the backend sent, stays `ProtocolError` and is charged to that target; a canceled dispatch of a replayable body stays `ConnectionPoolError` ([request lifetime dispatch](request_lifetime_dispatch.md)). `NO_ERROR` before the backend's `END_STREAM` counts too: the response was cut short. The client then sees its own stream reset with `INTERNAL_ERROR`, never with `NO_ERROR`, which would say that the response was complete. A `NO_ERROR` reset that follows `END_STREAM` (an early response, RFC 9113 §8.1) is not a failure, because the response is complete, and neither is a graceful `NO_ERROR` `GOAWAY` that lets the stream finish.

A gRPC request with a client RPC deadline (`grpc-timeout`, or a `grpc_deadline` policy budget) has one cutoff (issue #6022). A backend failure the gateway observes at or after that deadline instant, a `CANCEL` reset included, is settled as the client deadline (`DEADLINE_EXCEEDED`, health-neutral), exactly as if the gateway's own timer had fired first, so the outcome does not depend on whether the timer or the failure was polled first. It applies to the native gRPC buffered and streaming header waits, the inline client-deadline body adapter, the direct HTTP/1.1 and HTTP/2 header waits, the reqwest initial and retry header waits, the native HTTP/3 backend relay (body and trailers, with no capability downgrade), and every buffered response collect: `collect_response_under_authorization` settles a collect that fails at or after its composed bound as that bound (client deadline, operator read bound, or authorization lifetime), while a collect that completed keeps its result. The native HTTP/3 response-header wait settles a late backend head failure exactly as its timer arm does (authorization, then the stall attribution: a charged `ReadWriteTimeout` for a stalled backend, never a capability downgrade), and the HTTP/3-frontend gRPC-Web bridge settles a late send failure as its owning bound. Where a dispatch bound (client or gRPC-Web RPC deadline, authorization lifetime) and a response-header bound race one wait (the reqwest header waits, which nest the operator timer around the dispatch bound, and the bridge's write and header bounds), the earlier captured bound owns every timeout and every late non-gateway failure, the response-header bound winning an exact tie as the direct HTTP/1.1 pool attributes it, however the timers were polled ([`elapsed_owning_bound`](../src/proxy/mod.rs), #6976). The direct HTTP/2, sidecar-mTLS / Unix-socket HTTP/2, HBONE HTTP/1.1 and Unix-socket HTTP/1.1 header waits route a send failure observed at or after their composed bound into that bound's own timer arm, whatever its source (client deadline, authorization lifetime, operator read bound); a gateway-caused upload error (a client abort or malformed upload, #6776) and a pipe write watermark keep their own typed terminals. Native HTTP/3 dispatch and write phases settle a failure that completes after their bound as that bound. Native buffered gRPC settles a late failure as its shared response deadline (the client's `DEADLINE_EXCEEDED`, or an earlier operator read bound's `BackendTimeout`), Gateway-owned terminals keep precedence: an oversized upload, a `maxConnections` refusal, a write watermark, a peer reset. A bound that is only the operator's own per-phase read timeout (no client deadline and no authorization lifetime) keeps its existing classification on a late failure on the native gRPC and native HTTP/3 header waits: the timer (`ReadWriteTimeout`) and the failure (`ProtocolError`) are both charged to the backend, so health attribution does not depend on which was polled first. The H1/H2 response pump already settles its bound by reading the clock. It is a cutoff, not proof of cause ([`client_deadline_owns_failure`](../src/proxy/grpc_proxy.rs)). The case it exists for is a backend that enforces the forwarded `grpc-timeout`: grpc-java, for example, resets the stream with `CANCEL` on its deadline. The gateway forwards the remaining budget, rounded up to the millisecond and measured after sender acquisition, so that reset can only beat the gateway's own terminal when the gateway's timer fires late, typically under load. The cost is that a fault generated just before the deadline but observed after it, within the same scheduling lag, is not charged. A backend `CANCEL` or other failure observed before the deadline stays a backend failure (`ProtocolError` for a reset), charged to the target. Only the client's deadline claims a failure as `DEADLINE_EXCEEDED`: an earlier authorization lifetime or operator `backend_read_timeout_ms` keeps its own terminal and accounting. Budgets beyond the eight-digit millisecond wire limit (about 27.7 hours) are coarsened down to whole seconds or larger units, where a backend may expire up to one unit before the gateway and its reset is then still charged.

The reqwest request-phase and buffered classifier, `classify_reqwest_error`, applies the same typed predicate (`is_backend_h2_reset` in [`src/retry.rs`](../src/retry.rs)), so a backend reset gets the same `ProtocolError` whether it arrives before the response headers, while a buffered body is collected, or while a body streams. `ProtocolError` is post-wire, so a reset before the response headers never becomes eligible for `retry_on_connect_failure`: the backend may already have processed the request. The typed RFC 9113 NACKs (`GOAWAY(NO_ERROR)` excluding the stream, `RST_STREAM(REFUSED_STREAM)`) keep their separate buffered-upload replay ([Native gRPC Protocol NACKs](retry.md#native-grpc-protocol-nacks)); that replay decision reads the typed error directly and is unaffected by the class. Before the response headers, `NO_ERROR` is excluded from the predicate, because a `NO_ERROR` `GOAWAY` is a graceful shutdown; once the response body is being read, it is not. So a backend `RST_STREAM(REFUSED_STREAM)` before the response headers is `ProtocolError` and is charged to that target's circuit breaker and passive health. RFC 9113 §8.7 guarantees the backend did not process such a request, and it usually signals stream-concurrency pressure, but repeated refusals still mark the target as failing.

## WebSocket graceful close

[`classify_boxed_error`](../src/retry.rs) downcasts `tokio_tungstenite::tungstenite::Error::ConnectionClosed` and `Error::AlreadyClosed` to `ErrorClass::GracefulRemoteClose`. These represent an orderly RFC 6455 close (the peer sent a Close frame, or we wrote after observing one) and must NOT inflate transport-failure metrics. `Error::Protocol(_)` maps to `ErrorClass::ProtocolError`.

A `Capacity` / `FrameTooLong` / `MessageTooLong` error is always a size-policy violation, mapped directionally to `RequestBodyTooLarge` (client→backend) or `ResponseBodyTooLarge` (backend→client) with an RFC 6455 Close 1009. That holds even for a valid 63-bit payload length above `u32::MAX`: RFC 6455 §5.2 permits any 63-bit length — only the most-significant bit of the 64-bit extended length must be zero — so a large advertised length is not itself malformed. Genuine protocol junk (for example issue #4058's stray continuation frame, whose well-formed 63-bit length masks an invalid Continue opcode with no fragmented message in progress) is parsed as `Error::Protocol`, so `classify_boxed_error` reports `ProtocolError`.

Handshake failures already populate `TransactionSummary.error_class` on the HTTP `log()` row. A backend that answers the upgrade with its own `3xx`-`5xx` is not a handshake failure: the gateway relays that response with no `X-Gateway-Error`, logs it with the backend's status and no `error_class`, and charges the circuit breaker and backend admission by that status exactly as the HTTP path does, so a `4xx` refusal is never a backend failure (GHSA-7x2j-3389-2h35). A `2xx` other than `101`, an invalid `Sec-WebSocket-Accept`, and a malformed response stay the `502` `ProtocolError` / `RequestError` failure. After a successful upgrade, in-session faults are classified into `WsDisconnectContext.error_class`. `stdout_logging` implements `on_ws_disconnect` and writes a second HTTP-family `TransactionSummary` JSON line using the admission-time handshake (`GET`/`101` for HTTP/1.1, `CONNECT`/`200` for RFC 8441/9220 Extended CONNECT, original client `request_path`) plus `error_class` from the disconnect context (BASE schema) so operators grepping access logs for `error_class` see the session-end class. `filter.errors_only` matches because `is_terminal_failure` is true when `error_class` is set. This is not the `websocket_disconnect` capability family used by `ws_logging`.

`GracefulRemoteClose` is shared with the HTTP/3 graceful-close path: operators see one label whether the peer closed an H3 connection with `H3_NO_ERROR` or a WS connection with a normal Close frame.

## HTTP/1.1 parse-layer 400 contract

Hyper rejects some HTTP/1.1 wire shapes during header parsing before Ferrum's
`handle_proxy_request` / `check_protocol_headers()` run. For the three shapes
the inbound `h1_framing_guard` can name with confidence — conflicting
`Content-Length` values, HTTP/1.0 + `Transfer-Encoding`, and an invalid UTF-8
request-target — on the connection's first head, before any response bytes,
the guard writes a static `400 Bad Request` directly on the connection and
closes it. Hyper never sees those requests and does not generate
its empty-bodied automatic `400`. The response uses the same JSON envelope
handler-layer protocol rejects use: `Content-Type: application/json`, a fixed
`{"error":"..."}` body matching `check_protocol_headers()`, and
`Connection: close`. Like the handler-layer protocol `400`s, it carries **no**
`X-Gateway-Error`: that header is the closed nine-token client-facing
vocabulary below, which names why a *backend* attempt failed, and none of its
tokens describes a client-caused `400` (issue #4543). The parse reject names
itself only in its `warn`-level log line (`parse_reject_class`,
`parse_reject_hint`, `peer_addr`).

Each parse-layer reject is counted. The guard tallies the envelopes it wrote on
the connection and the connection handler drains that tally into
`record_request(.., 400)` once the hyper connection resolves, so a conflicting
`Content-Length` — a request-smuggling probe — appears in the gateway's request
and status counters, `/metrics/runtime`, and the admin status map. It does not
produce a `ferrum_requests_total{proxy_id,method,...}` series or a transaction
log row: a pre-parse reject has no `RequestContext`, no matched proxy, no method
and no `proxy_id`, and never reaches a plugin cache.

Admitted (well-formed) HTTP/1 requests are unaffected: they keep the in-place
observe path and vectored writes, and the connection I/O type Hyper is handed
does not change.

Other Hyper parse failures the scanner cannot identify (for example a
non-numeric `Content-Length` that Hyper rejects at parse time, a truncated
head, or other httparse failures) stay Hyper's empty-bodied `400`. That gap is
intentional: a documented narrower miss is preferred over inspecting every
outbound HTTP/1 response on the hot path. Duplicate `Host` and combined
`Content-Length` + `Transfer-Encoding` still reach the handler. Ordinary HTTP
requests and WebSocket handshakes keep their existing JSON bodies; native gRPC
and gRPC-Web receive the handler's framed `INVALID_ARGUMENT` refusal instead
(see [Size Limits: Error Responses](size_limits.md#error-responses)).

The envelope is armed only for the connection's first request head and before
its first response byte. It is written straight to the socket from the read
path, bypassing Hyper's write buffer. A later malformed head therefore falls
back to Hyper's empty-bodied `400`, preserving the earlier response and its
position in the pipeline before the connection closes. This applies even if
the earlier request arrived in the same read or is still awaiting a backend
response: no response bytes need to have been written yet (issue #4754).
The common case — one malformed request on a fresh connection — still gets
the JSON envelope.

## Transaction summary integration

Two summary types in [`src/plugins/mod.rs`](../src/plugins/mod.rs) carry classification fields:

### `TransactionSummary` (HTTP / gRPC / WebSocket)

| Field | Source | When populated |
|---|---|---|
| `error_class: Option<ErrorClass>` | per-protocol classifier or upload rejection finalizer | gateway-side failure reaching the backend, or `ClientDisconnect` when the client resets or abandons a buffered upload before dispatch |
| `body_error_class: Option<ErrorClass>` | `classify_body_error` or H3 bridge upload outcome | error during streaming-response-body delivery, or `ClientDisconnect` for an aborted buffered H3 bridge upload |
| `client_disconnected: bool` | response-body classifier, upload rejection finalizer, or the H1/H2 client-abort scope | client gave up during response delivery, before dispatch while an early, terminal, or buffered gRPC/H3 request body was being collected, or before any response head while the H1/H2 handler was still pending |
| `response_delivery` | the record's finalization point | `observed` when the record was finalized at the response's transport terminal (deferred streaming terminal, settled HTTP/3 send, H1/H2 client abort or gateway close); `not_observed` when it was finalized before the transport took the response (buffered H1/H2 responses, rejections, a streamed response whose builder failed). On `not_observed` an absent `client_disconnected` is not evidence of delivery |

An admitted HTTP/1.1 or HTTP/2 request whose handler hyper drops before it
returned — an HTTP/2 `RST_STREAM`, or an HTTP/1.1 connection close, while the
upload, a plugin phase, backend acquisition, the WebSocket upgrade handshake,
or the wait for backend response headers is pending — is settled once by its
`ClientAbortScope` (`src/proxy/client_abort_scope.rs`, issue #6768):

- **Client cancellation** (positive evidence only: an HTTP/2 peer
  `RST_STREAM` / `GOAWAY` or lost transport, which the vendored hyper reports
  while it drops the stream, or an HTTP/1.1 client EOF / I/O error): status
  `499` in logs and metrics only, `error_class: client_disconnect`,
  `client_disconnected: true`, `response_delivery: observed`, rejection phase
  `client_disconnect_before_response`, and gRPC `CANCELLED` (overriding any
  backend status already read: the client never received it).
- **Local protocol reset** (the gateway's HTTP/2 stack reset the stream for a
  protocol violation by the client): status `400`, `error_class:
  protocol_error`, rejection phase `protocol_error_before_response`, gRPC
  `INTERNAL`.
- **Gateway close** (withdrawn client-certificate trust, a sibling stream's
  authorization-lifetime close of the shared connection, or shutdown teardown
  after the drain wait) and **unattributed HTTP/2 drops**: status `444`
  ("closed without response", logs and metrics only), no client-disconnect
  claim and no `error_class`, rejection phase
  `gateway_close_client_trust_withdrawn` / `gateway_close_authorization_lifetime`
  / `gateway_close_shutdown` / `connection_closed_before_response`. Only the
  trust withdrawal reports gRPC `UNAUTHENTICATED`; the others are
  `UNAVAILABLE`.
Explicit evidence is decided first: the HTTP/2 peer's reset or the local
stack's, then a dispatcher's proof that the client abandoned its upload (issue
#6776), which is a client cancellation; the gateway-close causes classify only
an otherwise ambiguous loss (a lost HTTP/2 transport, an HTTP/1.1 drop, an
HTTP/2 drop with no published cause).

- **Terminal log in flight:** the request's own summary stands. `log_with_mirror`
  hands the sinks that had not started, the runtime counters, and the mirrors to
  detached delivery when it is dropped (a sink whose `log` started is never
  invoked again), and the scope counts the summary's status once unless the
  handler already had.

No backend outcome exists, so circuit breakers, passive health, and retry
budgets are untouched. The scope stays silent when the handler returned or
handed its context to the streaming terminal. A status the transport already
committed is never rewritten to `499` (RFC 9112 §8).

Upload cancellations use dedicated `client_disconnect_*` rejection phases,
including `client_disconnect_buffered_grpc_upload`,
`client_disconnect_buffered_h3_upload`, and
`client_disconnect_buffered_h3_bridge_upload`. These events are neutral to
backend health and never cause a retry. H3 framing/header violations remain
malformed-input errors (`invalid_h3_upload` on native drains), and an operator
body-read timeout keeps its timeout classification.

### Client-abort terminal

A proven client-origin abort before response headers are committed has one
terminal on every HTTP-family path, buffered or streamed (issue #6772). A
proven abort is a request-stream reset with any code, `STOP_SENDING` on the
response, or a connection the client closed (a close it sent, or a stateless
reset). An idle-timeout expiry fires locally even while the client is still
reachable, so it is the gateway-closed terminal, not a client abort. The gateway's own close, including a
graceful `H3_NO_ERROR` close or Quinn's `LocallyClosed`, is never one. A
client close is proven by the connection's own close reason too: Quinn can
report a read on a connection the client closed as a bare closed stream, so a
read failure the gateway cannot attribute is settled against that close reason
before the gateway-closed terminal is recorded. A close the client sent, with
any application code (`0x0` or `H3_NO_ERROR` included), is an abort. The
terminal is defined once in
[`src/proxy/client_abort.rs`](../src/proxy/client_abort.rs):

| Field | Value |
|---|---|
| `response_status_code` and request metrics | `499`, nginx's "client closed request". This is log vocabulary: the departed client is never sent a `499`. |
| Native gRPC outcome | `CANCELLED` (1) in `metadata.grpc_status`, under HTTP `200`. Never `UNAVAILABLE` (14). |
| `error_class` | `client_disconnect` |
| `client_disconnected` | `true`, counted once in `client_disconnects` and `ferrum_client_disconnects_total` |
| Backend health | neutral: `ClientDisconnect` is a `client_side_no_backend_signal` class |

The terminal comes from the typed `ProvenClientAbort` evidence, never from
`ErrorClass::ClientDisconnect` alone. That class also marks health-neutral
terminals the gateway chose while the client may still be connected: a client
RPC deadline or stalled upload (`504` / `DEADLINE_EXCEEDED`), an expired
authorization lifetime (`401` / `UNAUTHENTICATED`), and a malformed upload
(`400` / `INVALID_ARGUMENT`). Each keeps its own status. A stream or connection
the gateway ended itself is the gateway-closed terminal: `503` / `UNAVAILABLE`,
`client_disconnected` unset, neutral for backend health, rejection phase
`gateway_closed_h3_upload` on the buffered native drains. A backend failure stays
`502` / `UNAVAILABLE` (`504` / `DEADLINE_EXCEEDED` for a backend timeout).

After response headers are committed, the committed status stands and a client
abort only sets `client_disconnected` and leaves the body incomplete. A gRPC
status is committed with the trailers, so a native gRPC RPC whose client aborts
its upload or cancels the call mid-response still ends `CANCELLED`, on every
frontend protocol, unless the frontend response path had already observed a
terminal status. On HTTP/1.1 and HTTP/2 a backend trailer counts as observed
only when the response body yields it to the frontend connection: one still
queued behind flow-controlled DATA when the client cancels is not, so that call
is recorded `CANCELLED`. After the request has ended, an HTTP/3 relay observes
the cancellation when its next response write fails, so a client that cancels
while the backend sends nothing is recorded when the backend next writes or a
timeout ends the stream. See
[request lifetime → client-abort terminal convention](request_lifetime_dispatch.md#client-abort-terminal-convention)
for the per-path behavior.

### `StreamTransactionSummary` (TCP / UDP / DTLS)

| Field | Source | When populated |
|---|---|---|
| `error_class: Option<ErrorClass>` | `classify_stream_error` / `classify_boxed_error` | session-level failure |
| `disconnect_cause: Option<DisconnectCause>` | `pre_copy_disconnect_cause` (TCP setup) / `RelayEndReason::disconnect_cause` (TCP relay) / `dtls_disconnect_cause` (UDP) | typed `StreamSetupKind` first, class fallback otherwise; a TCP relay end is read once as a typed `RelayEndReason` (graceful, idle expiry, half-close cap, authorization expiry, client or backend failure), which also decides the raw TCP breaker settlement |
| `disconnect_direction: Option<Direction>` | `pre_copy_disconnect_direction` (TCP) / `dtls_disconnect_direction` (UDP) | typed `StreamSetupKind` first, class fallback otherwise — populated for UDP/DTLS sessions on the same terms as TCP, so operators can tell which side tore down a DTLS session |
| `connection_error: Option<String>` | `error.to_string()` | preserves the original message text alongside the typed class |

`disconnect_cause` and `disconnect_direction` agree by construction: both consult the same typed kind (when present) and apply the same class-driven fallback (when absent). Typed kinds use [`StreamSetupKind::disconnect_cause`](../src/proxy/stream_error.rs) / [`StreamSetupKind::direction`](../src/proxy/stream_error.rs) as the single source of truth — opaque-TLS SNI admission is `GatewayPolicy` / `Unknown`, not `BackendError` / `BackendToClient`. Adding a new `ErrorClass` variant requires updating both class-fallback arms in lockstep — the exhaustive `match` on `ErrorClass` makes this a compile error rather than a silent miscategorisation.

## HTTP observability vocabulary (`X-Gateway-Error`)

HTTP-family 5xx use **two** closed vocabularies across three surfaces:

| Surface | Closed set | Cardinality |
|---|---|---|
| `X-Gateway-Error` (client header) | nine coarse tokens below | **9** |
| Access-log `error_class` | [`ErrorClass::as_str`](../src/retry.rs) | **21** (omitted when unset) |
| `ferrum_requests_total{error_class}` | `ErrorClass::as_str` plus six non-class tokens | **27** (omitted on 2xx/3xx/4xx; an unclassified backend 5xx carries `backend_error`) |

The header is the stable client-facing contract and must not change spelling.
Metrics and logs keep the granular class so PromQL and log alerts can split
`dns_lookup_error` from `connection_refused` from `tls_error` from
`port_exhaustion`. Values on every surface are compiled-in `&'static str` —
never an error message, never a client- or backend-influenced string.

`X-Gateway-Error`, `X-Gateway-Upstream-Status`, and `X-Ferrum-Diagnostic-Ref`
are gateway-owned. All three names live in one shared list
([`GATEWAY_OWNED_DIAGNOSTIC_RESPONSE_HEADERS`](../src/proxy/headers.rs)).
Every dispatch path strips a backend-supplied copy, in the response headers or
the trailers, before any gateway value is written. That covers HTTP/1.1,
HTTP/2, HTTP/3 (native and bridged), reqwest and direct hyper, native gRPC,
gRPC-Web, and serverless functions, buffered or streamed. A backend therefore
cannot make a response look gateway-attributed.

The gateway then writes its own `X-Gateway-Error` only where that path
classifies the response:

- Gateway-synthesized failures (pre-wire connect-refused/DNS/TLS `502`,
  connect timeout, backend timeout and route-deadline `504`, `maxConnections`
  and reject-path `503`s, response-transformer
  output-ceiling refusals) carry their token on every protocol.
- A backend-returned 5xx carries `backend_error` on every path that relays
  it: the HTTP/1.1 and HTTP/2 response builder, the HTTP/1.1 and HTTP/2
  native gRPC response (buffered and streamed), and every HTTP/3 response,
  native or bridged, buffered or streamed, plain or gRPC
  ([`finalize_h3_response_gateway_headers`](../src/http3/server.rs)). The
  plain HTTP/1.1 / HTTP/2 builder derives the token with
  [`x_gateway_error_for_response`](../src/proxy/mod.rs) and removes every
  hook- or backend-written copy with
  [`strip_gateway_owned_diagnostic_response_headers`](../src/proxy/headers.rs)
  before writing it. The native gRPC builders and every HTTP/3 response apply
  [`apply_authoritative_gateway_error_header_for_response`](../src/proxy/mod.rs)
  after the last response hook. Either way a copy a plugin or hook wrote is
  replaced by the gateway's own value, never forwarded or duplicated. A gRPC
  response still reports the RPC outcome in `grpc-status`; the token describes
  only the HTTP status the gateway relayed.
- An HTTP/3 bridge attempt whose reqwest connection-pool client could not be
  built answers its `502` with `connection_failure`, exactly as the HTTP/1.1
  and HTTP/2 builder does for the same shared pool-failure response.
- A backend response whose declared `Content-Length` exceeds the effective
  response ceiling is refused with a `502` carrying `backend_error` (the
  refusal is not a connection error) on every protocol: the HTTP/1.1 and
  HTTP/2 builder, the native HTTP/3 buffered path, the three native HTTP/3
  streaming relays, and the HTTP/3 bridge. A body found too large while it is
  collected carries the same token. On the HTTP/3 bridge's buffered path so do
  the other collection refusals, as on HTTP/1.1 and HTTP/2: a body read error
  `502` and an exhausted retained-response budget `503` read `backend_error`,
  and a read timeout `504` reads `backend_timeout`.

The contract covers the HTTP response headers and HTTP trailers. It does not
cover a pass-through gRPC-Web backend's in-body trailer frame. On a route
without the `grpc_web` translator, the backend answers in gRPC-Web itself, and
its trailer frame is backend body content that the gateway relays unchanged.
Metadata in that frame, `x-gateway-error` included, reaches the client byte
for byte. The gateway does not write it and does not derive or write
`X-Gateway-Error` from it, and the gateway does not rewrite pass-through
bodies. Only the HTTP header section carries the gateway's own token (see the
[`grpc_web` plugin](plugins.md#grpc_web) for the pass-through relay).

The headers are not authenticated, though: a client should trust them only on
a response it received from a gateway it authenticated. When a client needs to
confirm what the gateway saw, use a diagnostic reference (below).

### Gateway-authored status codes

The gateway picks the status of a response it authors from what actually
happened, following RFC 9110 and common reverse-proxy practice:

| Situation | HTTP status | Native gRPC `grpc-status` |
|---|---|---|
| Backend refused / reset the connection, DNS or TLS failure, invalid upstream response | `502` | `UNAVAILABLE` (14) |
| Backend that does not speak the HTTP version the request selected (`backend_protocol_mismatch`) | `502` | `UNIMPLEMENTED` (12) when that is known, otherwise `UNAVAILABLE` (14); see [HTTP version mismatch](#http-version-mismatch) |
| Backend connect timeout or backend read/write timeout, including an established HTTP/3 (QUIC) connection that times out while the gateway waits on the backend (the upstream did not answer in time) | `504` | `DEADLINE_EXCEEDED` (4) |
| Local capacity refusal before any dial (DestinationRule `maxConnections`, `http1MaxPendingRequests`, retained-response budget, overload, open circuit breaker) | `503` | `UNAVAILABLE` (14) for a pool `maxConnections` refusal; `RESOURCE_EXHAUSTED` (8) for the retained-response budget; other capacity paths as documented with them |
| Request header or trailer section exceeds the backend's advertised `SETTINGS_MAX_FIELD_SECTION_SIZE` (native HTTP/3) | `431` (no `X-Gateway-Error`, health-neutral, non-retryable) | `RESOURCE_EXHAUSTED` (8) Trailers-Only under HTTP `200` before response headers, terminal `RESOURCE_EXHAUSTED` trailers after headers with zero response DATA offered, or stream reset (`H3_INTERNAL_ERROR`) once response DATA bytes have been offered; always health-neutral |
| Internal gateway failure | `500` for a response-builder failure; a backend client/TLS-config build failure is a dispatch failure answered `502` | `INTERNAL` (13) on every native-gRPC path — HTTP/1.1, HTTP/2, the HTTP/3 bridges and the native-HTTP/3 backend dispatch — when the backend TLS config or backend URL/authority could not be built (issue #6773); backend-health neutral |

A response the gateway or the admin API builds but the HTTP response builder
rejects is answered with an explicit `500` and a fixed body; it never falls
back to `http::Response::new`'s default `200` (issue #6775). On the proxy
response path every builder input is a typed, already-valid header, so that
fallback is defensive; should it ever fire for a streamed response, the
deferred transaction record carries the `500`. `FERRUM_VIA_PSEUDONYM` is
validated at startup because it is written verbatim into every `Via` header.

### Header tokens (`X-Gateway-Error`)

| Token | When |
|---|---|
| `connection_failure` | Pre-wire connect-refused/DNS/TLS/pool failure (502), connect timeout (504), a pooled-transport (direct H2, native H3, HBONE, sidecar mTLS) DestinationRule `maxConnections` refusal before dialing (503), or a gateway dispatch-policy refusal recorded before any backend dial, such as a backend egress-policy denial of an HTTP/1.1, HTTP/2, HTTP/3, or WebSocket request (`dispatch_policy_rejected`, 502) |
| `backend_timeout` | The backend dispatch attempt did not produce an answer before its deadline (504). A route-total deadline counts as a backend timeout once the dispatch begins `send()`, including while TCP/TLS connection establishment is still in progress; this does not mean the backend accepted the connection or received request bytes |
| `backend_error` | Backend returned 5xx, or a post-wire 5xx without a more specific token |
| `circuit_breaker_open` | Open-breaker 503; never reached a backend |
| `overload` | Gateway resource refusal: overload/drain `reject_new_requests` 503, or response-transformer output above the configured response ceiling (502) |
| `config_stale` | DP stale-config fence 503 |
| `concurrency_limit` | `adaptive_concurrency` admission 503 |
| `request_timeout` | A matched route rule's total request deadline (`mesh_route_dispatch` `request_timeout_ms`, Gateway API `timeouts.request`) expired before backend dispatch began: during the client upload, a gateway-local phase, admission, or retry backoff (504). The transaction log records `route_request_timeout` as `before_dispatch` or `retry_backoff` |
| `loop_detected` | The request arrived with an `X-Ferrum-Hops` count at or above `FERRUM_MAX_PROXY_HOPS`, so the gateway refused it before routing with `508 Loop Detected`. Native gRPC gets Trailers-Only `FAILED_PRECONDITION` instead, which carries no HTTP 5xx and therefore no token. No backend was contacted. Only the refusing hop writes this token: an outer Ferrum hop that relays the `508` labels it `backend_error`, like any other backend 5xx. The malformed-field `400` (phase `proxy_hops_invalid`) carries no token. See [Proxy hop limit](routing.md#proxy-hop-limit) |

Do not reuse `backend_error` for a response that never reached a backend, and
do not reuse `backend_timeout` for a timeout before dispatch began. A
route-deadline `504` whose recorded phase is `dispatch` stays `backend_timeout`,
including expiry while the initial TCP/TLS connection is still being established.

### Granular class → header token

| `ErrorClass::as_str` (log + HTTP metric) | `X-Gateway-Error` |
|---|---|
| `connection_timeout` | `connection_failure` |
| `connection_refused` | `connection_failure` |
| `dns_lookup_error` | `connection_failure` |
| `tls_error` | `connection_failure` |
| `port_exhaustion` | `connection_failure` |
| `connection_pool_error` | `connection_failure` |
| `backend_connection_limit` | `connection_failure` |
| `trust_withdrawn` | `connection_failure` |
| `backend_protocol_mismatch` | `connection_failure` for native gRPC, which carries it only on an HTTP 5xx; `backend_error` for an HTTP/1.1 dispatch or WebSocket upgrade, whose request head was already written |
| `read_write_timeout` | `backend_timeout` |
| `connection_reset` | `backend_error` |
| `connection_closed` | `backend_error` |
| `client_disconnect` | `backend_error` (only if the public status is 5xx) |
| `protocol_error` | `backend_error` |
| `response_body_too_large` | `backend_error` |
| `gateway_buffer_capacity` | `backend_error` |
| `request_body_too_large` | `backend_error` |
| `request_header_too_large` | `backend_error` (only if the public status is 5xx; a `431` carries no `X-Gateway-Error`) |
| `graceful_remote_close` | `backend_error` |
| `dispatch_policy_rejected` | `overload` for a response-transformer output-ceiling refusal; `request_timeout` for a route-deadline `504` no backend held; `connection_failure` for a refusal recorded before any backend dial (the backend egress policy denying the resolved or literal address of an HTTP/1.1, HTTP/2, HTTP/3, or WebSocket request, a DestinationRule `http1MaxPendingRequests` overflow, a backend-TLS-SNI reject), although `connection_error` stays `false` so `retry_on_connect_failure` and connect-class circuit-breaker accounting do not fire (issue #7645) |
| `request_error` | `backend_error` |
| *(no `ErrorClass`; `rejection_phase=circuit_breaker_open`)* | `circuit_breaker_open` |
| *(no `ErrorClass`; `rejection_phase=overload`)* | `overload` |
| *(no `ErrorClass`; `rejection_phase=config_stale`)* | `config_stale` |
| *(no `ErrorClass`; `rejection_phase=adaptive_concurrency`)* | `concurrency_limit` |
| *(no `ErrorClass`; `rejection_phase=proxy_hop_limit`, status 508)* | `loop_detected` (reserved: the hop-limit fence emits no transaction summary, so no metric row carries it today) |
| *(no `ErrorClass`; no `rejection_phase`; backend 5xx)* | `backend_error` |

Those six gateway-authored tokens appear on the metric (and the header) when
there is no `ErrorClass`. The first five are named by a `rejection_phase`;
`backend_error` is the fallback for a backend 5xx the gateway never
classified and no fence rejected, so the metric never loses a 5xx to an
empty label. They are omitted from the access log in that case;
`metadata.rejection_phase` still names the fence where there is one. Stream disconnects keep
the granular `ErrorClass::as_str` values (21 compiled-in variants) and add
that optional label on `ferrum_stream_disconnects_total`.

## Gateway diagnostic references

`X-Gateway-Error` stays coarse on purpose: one `connection_failure` covers DNS,
TCP, TLS, pool, and egress-policy failures, and the precise class reaches only
the access log. Diagnostic references (issue #5767) let an authorized operator
tool resolve one specific response to the gateway's own detail without
widening the public header surface. The feature is additive and off by
default.

**Enable.** Set `FERRUM_DIAGNOSTIC_REFS=errors` (see
[configuration.md](configuration.md#observability)). Every HTTP/1.1, HTTP/2,
and HTTP/3 response that carries the gateway's own `X-Gateway-Error` token then
also carries:

```
X-Ferrum-Diagnostic-Ref: fd1_3f9c2a7e5b1d4c8a9e0f6b2d7c4a1e5f
```

The value is `fd1_` plus 128 bits from the process CSPRNG in lowercase hex. It
embeds nothing: no cause, route, backend, tenant, time, or counter. (With the
opt-in `FERRUM_DIAGNOSTIC_REF_REPLICA_TAG=true` it also names the minting
process's random replica id; see
[Lookup across replicas](#lookup-across-replicas).) With
`errors`, a response without an `X-Gateway-Error` token never carries a
reference, and a request never carries two. Neither does an origin-authored
representation a plugin replayed or relayed, even when it carries an
`X-Gateway-Error` token (issue #5860): a `response_caching` hit of a backend
`502` stored because `cacheable_status_codes` lists `502` carries no reference,
in either mode, while the gateway's own `502` still does.

**`all` mode.** `FERRUM_DIAGNOSTIC_REFS=all` (issue #5846) references every
gateway-authored error response, not only those with an `X-Gateway-Error`
token:

- plugin rejections (for example a `key_auth` `401`, an `access_control`
  `403`, a `rate_limiting` `429`, a request-validation `400`), in every plugin
  phase;
- gateway policy fences (allowed methods, route protocol admission, the gRPC
  non-`POST` refusal, WebSocket connection limits,
  backend connection limits, and the HTTP/1.1 and HTTP/2 frontend admission
  fences: unverifiable HTTP/1 framing, withdrawn client-certificate trust,
  overload, stale configuration);
- routing `404`s (no route matched) and mesh `REGISTRY_ONLY` route misses.

gRPC Trailers-Only rejections (HTTP `200` with a non-zero `grpc-status`) count
as error responses. So do gRPC-Web rejections (issue #7407), whose
`grpc-status` is carried only in the body's trailer frame under an HTTP `200`
head: the head cannot show the error, so each recording site says so when it
records the rejection, and the stamp accepts the `200` gRPC-Web head
(`application/grpc-web`, `application/grpc-web-text`) as the one it authored.
The plugin and policy rejection funnel marks a request that keeps its gRPC-Web
representation when the rejection's gRPC status is not `OK` (plugin
rejections, `allowed_methods`, route protocol admission, the query trigger
refusal, and the gRPC non-`POST` refusal, `grpc_post_required`); routing misses and mesh
`REGISTRY_ONLY` misses mark it from the request's gRPC-Web classification,
which is made before routing. The pre-plugin `allowed_methods` and route
protocol admission refusals record the head the client gets (`200` for native
gRPC Trailers-Only and gRPC-Web) even though their transaction log keeps the
admission status (`405` / `403`), and HTTP/3 records them, and its gRPC
non-`POST` refusal, before their heads are sent.
The reference resolves with `status: 200`, the status the client saw. A
gRPC-Web rejection without that record (no gRPC status, or `OK`) carries no
reference: it can be under-marked, but it never gets a false reference. A
response is gateway-authored only when its rejection site recorded it in the
request's diagnostic slot before the head was written, and
only on a head whose status is the one that rejection recorded, or the `200`
head of a recorded gRPC-Web rejection (a rejection a later phase replaced
marks nothing).

Every stamped gRPC-Web response, tokened or not, also lists
`x-ferrum-diagnostic-ref` in its `Access-Control-Expose-Headers` (next to
`grpc-status`, `grpc-message` and `grpc-status-details-bin`), so a
cross-origin browser `fetch()` client can read the reference without
configuring `expose_headers`. The name is appended once, only to a response
that already carries that field. An ordinary relayed backend `5xx` receives
a compiled gateway token (`backend_timeout` for a relayed `504`, `backend_error`
for any other `5xx`) and may carry a diagnostic reference when diagnostics are
enabled. Backend `4xx` responses do not receive a reference.
Neither do marked origin-served plugin replays or short-circuits (a
`response_caching` or `ai_semantic_cache` hit, a `request_deduplication`
idempotent replay, a `serverless_function` terminate reply, an `ai_federation`
provider response or provider-failure envelope), or a plugin short-circuit
that answers `2xx`/`3xx`. The lookup of such an excluded response has a
`null` `gateway_error`.

**Ownership.** The header is gateway-owned whatever the setting. A backend or
serverless-function copy, in the headers or the trailers, is stripped at every
backend response boundary. The reference is stamped as the last step before the
response head reaches the client — after every builder, plugin hook, and policy
phase — and that final client boundary first removes any copy a plugin or hook
wrote, even while the feature is off. A client therefore never sees a reference
the gateway did not mint, and cannot pre-seed one.

**Resolve.** `GET /diagnostics/v1/refs/{ref}` on the admin listener of the
same gateway process (see [admin_api.md](admin_api.md#diagnostic-references);
[Lookup across replicas](#lookup-across-replicas) covers finding that process).
It requires an admin JWT with the `diagnostics:read` scope and an `ns` claim
that names the gateway's namespace. An unknown, expired, evicted, or
out-of-namespace reference answers `404` indistinguishably. The versioned body
(`schema_version: ferrum.diagnostic_ref.v1`) names the public token and status,
the protocol, and — once the request's terminal transaction record exists —
the granular `error_class`, the body-streaming class, the gateway rejection
phase, the route-deadline phase, how far the request reached a backend
(`not_dispatched`, `pre_wire_failure`, `ambiguous_failure`,
`backend_response`), the matched `proxy_id`, the backend origin
(`scheme://host:port`), and a coarse duration bucket. It never carries bodies,
headers, paths, query strings, credentials, client addresses, or raw error
text.

The detail also carries, when present (issue #5846):

- `rejection`: the gateway policy or plugin that rejected the request —
  `source` (`plugin`, `gateway`, or `routing`), the rejection `phase`
  (`authenticate`, `authorize`, `before_proxy`, `allowed_methods`,
  `backend_admission`, `route_not_found`, ...), and the rejecting `plugin` name
  when the phase knows it. A missing-credential `401` (no mechanism found a
  credential) names the plugin only when exactly one authentication plugin
  applied to the request; with several, `plugin` is absent. The phase is always one of the gateway's compiled-in labels (any other is
  reported as `other`); the plugin is a built-in plugin name or a custom plugin
  type name of at most 64 label characters (anything else is dropped). Never
  plugin configuration, credentials, or the rejection body. In `errors` mode a
  rejection is recorded only for a `5xx`, so a `4xx` rejection costs no
  diagnostic bookkeeping there.
- `attempts`: every backend attempt, in dispatch order — one per attempt a
  retry replaced plus the attempt the client saw. A retry loop that ends
  without sending another attempt (its backoff reached the route or gRPC
  deadline, the next target's circuit breaker was open, or the rotated target
  was refused) adds no entry for it. Each names its `attempt`
  number, `backend_dispatch`, the backend `status` when it got a response, the
  granular `error_class` when it failed, and, for a `tls_error` whose typed
  TLS error was available (HTTP/1.1 and HTTP/2 reqwest dispatch, direct HTTP/2
  pool, gRPC, and native HTTP/3 streaming dispatch), a closed `tls` object: the
  `failure` kind (`certificate_verification`, `alert_received`,
  `no_certificates_presented`, ...) and its `reason` (`expired`,
  `unknown_issuer`, `not_valid_for_name`, the received alert such as
  `unknown_ca`, ...). Certificate contents, names, and times are never
  recorded. At most 8 attempts are listed; `attempts_omitted` counts the rest.

**Bounds.** References live only in process memory, in 16 independently locked
shards, for `FERRUM_DIAGNOSTIC_REF_TTL_SECONDS` (default 900). At most
`FERRUM_DIAGNOSTIC_REF_MAX_ENTRIES` (default 10000) are retained; a full shard
evicts its oldest reference. Each retained reference costs roughly 0.5–1 KB
(up to about 1.5 KB with a full attempt list and a rejection record), so the
default holds about 5–10 MB and the 1000000 maximum up to about 0.5–1.5 GB. A restart forgets every reference. Lookup attempts are admitted at
`FERRUM_DIAGNOSTIC_REF_LOOKUP_RATE_PER_SECOND` (default 10) per second, with
one JWT `sub` limited to half of that (at least 1). Every attempt counts
against its `sub`'s share, including one refused with `403`; only an attempt
whose credential passes the scope and `ns` checks also spends the global
budget, so refused credentials cannot exhaust it. `429` answers above either
budget. Each
`200`/`404` emits one WARN-level `audit.event = "diagnostic_ref_lookup"` event;
`403` and `429` events are throttled to one per second each. `/metrics` exports
`ferrum_diagnostic_refs_minted_total`, `ferrum_diagnostic_refs_entries`,
`ferrum_diagnostic_refs_evicted_total{reason}`, and
`ferrum_diagnostic_ref_lookups_total{result}` while the feature is on.

**Cost.** Off: one `OnceLock` load per HTTP-family request and one header
removal per response head. On: one small
shared slot per request; on a response that gets a reference, one CSPRNG read
and one short shard-lock critical section; one uncontended per-request mutex
per backend attempt. Detail is copied from the terminal transaction summary
only for a 5xx, a classified dispatch error, or, in `all` mode, a recorded
gateway rejection. Every recording site is a single `Option` check when
references are off.

**Not covered yet.** A reference resolves only on the gateway process that
minted it; another replica can name that process (below) but never fetches the
detail for you, and the control plane does not proxy lookups. Attempts carry no
per-attempt timing. A rejection that a plugin hook answers outside the shared
rejection path (for example an `after_proxy` hook replacing a backend
response) is not recorded as gateway-authored, so `all` mode does not
reference it.

### Lookup across replicas

The detail lives only in the memory of the process that minted the reference,
so behind a load balancer an operator must query that process's admin
listener. `FERRUM_DIAGNOSTIC_REF_REPLICA_TAG=true` (issue #5846, default
`false`) makes the reference say which process that is:

```
X-Ferrum-Diagnostic-Ref: fd2_1a2b3c4d_3f9c2a7e5b1d4c8a9e0f6b2d7c4a1e5f
```

`fd2_` is followed by the process's replica id (8 lowercase hex digits), `_`,
and the same 128 CSPRNG bits. The replica id is 32 bits drawn from the process
CSPRNG when the store is installed. It is derived from nothing: no host name,
pod name, node, address, or namespace, and a restart draws a new one, just as
a restart forgets every reference. It is logged once at startup
(`replica_id` on the INFO line "Diagnostic references carry this process's
replica id", visible only with `FERRUM_LOG_LEVEL=info` or finer; the default
`warn` hides it) and exported as
`ferrum_diagnostic_ref_replica_info{replica_id="1a2b3c4d"} 1` on `/metrics`,
so a Prometheus query joins it to the scrape target's pod and instance labels.
The metric needs no log level, so it is the discovery path to rely on.
The owning replica's lookup body carries it as `replica_id`.

A lookup that reaches another replica:

- answers the same `404` status and body as an unknown reference, is counted
  as `not_found`, and is audited like any miss;
- adds `X-Ferrum-Diagnostic-Owner-Replica: 1a2b3c4d` only when the caller
  passed every check a `200` on that replica would need: the
  `diagnostics:read` scope, an `ns` claim, and an `ns` claim that names the
  answering replica's own namespace. A `403`, a `429`, a caller bound to other
  namespaces, and a replica with references off never carry it. The owner is
  read from the reference the caller supplied; the answering replica never
  learns whether the owner exists, still holds the reference, or serves the
  caller's namespace, so the hint cannot be used to probe another replica or
  another namespace. The owner enforces its own namespace check when asked.

An `fd1_` reference keeps resolving on the untagged replica that minted it, so
a fleet can switch the flag replica by replica: an untagged replica still
points at the owner of an `fd2_` reference, and a tagged replica answers an
`fd1_` reference it did not mint with the plain `404`. A reference resolves
only in the format its store mints, so re-spelling one format as the other
never resolves.

**What the tag reveals.** Untagged references are unlinkable. A tagged
reference lets anyone who collects references (a client included) tell which
responses one process served and roughly how many processes answered them,
until the next restart. Watching the ids change over time also shows when
processes restart, how a rollout proceeds, and whether a load balancer keeps a
client on one process. It names no host, pod, node, or address. That exposure
is why the tag is opt-in.

**Rejected alternatives** (see
[the ADR](plans/diagnostic_ref_cross_replica_adr.md)):

- *Control-plane fan-out.* The CP↔DP ConfigSync channel is a stream the data
  plane opens and the control plane only writes configuration to; the control
  plane cannot call a data plane. Fan-out would need a new DP-side RPC that
  carries diagnostic detail across the network, per-namespace authorization on
  it, and time and concurrency bounds, and would still not cover `file` or
  `database` fleets, which have no control plane.
- *A shared store* (control plane, database, or Redis). Every referenced error
  would cost a network write on the proxy path, the detail would leave the
  process that owns it, and each store would need its own bounds and
  retention.
- *A hash of a host, pod, or node name.* A short unkeyed hash of a guessable
  name can be reversed by a client. The DP `node_id` is itself a random
  per-process id, but it exists only in `dp` mode, so reusing it would leave
  `file` and `database` fleets without one.
- *An operator-assigned id.* It needs per-replica configuration and silently
  collides when two replicas share one.

## Adding a new error path

### Response-transformer output ceiling

An origin response within the route ceiling can become too large only after
the gateway applies configured JSON body rules. That is a deterministic policy
refusal: HTTP **502** with the existing `Response body too large` JSON error
and numeric `limit`, plus the existing
gateway-owned `overload` header token. It uses `DispatchPolicyRejected`, not
`GatewayBufferCapacity` or `ResponseBodyTooLarge`, so the closed sets stay at
nine header tokens and nineteen error classes. Private request provenance restores
the header after mutable hooks and stamps the class in the shared transaction-log
funnel, including native H3 and cross-protocol paths.

Backend-health neutrality here means the healthy origin is not penalized for the
gateway's configuration; it does not mean the failure is silent or transient.
The refusal produces one `warn` with `proxy_id`, `plugin=response_transformer`,
`produced_bytes_at_least`, and `ceiling`. The size includes the first refused
serializer write and is a lower bound: the gateway neither materializes the
oversized output nor serializes it a second time to count bytes. No body content
is logged. Exactly-at-ceiling output passes. Aggregate retained-budget admission
failure remains 503 / `GatewayBufferCapacity`; an oversized backend body remains
502 / `ResponseBodyTooLarge` / `backend_error`; request transformation overflow
remains 413. gRPC-flavored responses retain HTTP 200 / `RESOURCE_EXHAUSTED`, with
the response-size message and gateway policy log class.

### Implementation checklist

When you add a dispatcher or a new failure mode:

1. **Reuse `ErrorClass`.** Add a new variant only if the failure is genuinely orthogonal to every existing one (and update `request_reached_wire`, `error_class_log_kind`, and the per-protocol exhaustive matches in lockstep).
2. **Return typed errors at the construction site.** For stream-family proxies, prefer `StreamSetupError`. For gRPC, extend `GrpcBackendUnavailableKind`. Avoid bare `anyhow!()` for new paths that need cause/direction attribution.
3. **Walk `source()` in the classifier**, not the Display string. Add a typed downcast for the new error type before extending the substring fallback.
4. **Test the typed kind, not the message.** A regression test that wraps the typed error in `.context()` and re-derives the class is more robust than asserting the human-readable message format.

## Example log output

When a backend connection times out, the `TransactionSummary` JSON includes the proxy identity (so dashboards can attribute the failure to the right route) plus the granular `error_class`. `proxy_id` / `proxy_name` use the same JSON keys here as on `StreamTransactionSummary`, so log queries don't need to branch on protocol family:

```json
{
  "timestamp_received": "2026-04-28T12:00:00.000Z",
  "client_ip": "10.0.0.1",
  "http_method": "GET",
  "request_path": "/api/v1/users",
  "proxy_id": "abc123",
  "proxy_name": "users-api",
  "backend_target": "https://upstream.internal:8443/api/v1/users",
  "backend_resolved_ip": "10.0.2.10",
  "response_status_code": 504,
  "error_class": "connection_timeout",
  "latency_total_ms": 30000.0
}
```

For a successful request, `error_class` is omitted entirely (skipped via `#[serde(skip_serializing_if = "Option::is_none")]`).

For a TCP/DTLS session whose backend TLS setup failed before any bytes were relayed (a pre-copy handshake failure, so both byte counters are `0`) — same `proxy_id` / `proxy_name` keys as the HTTP example, plus the stream-only fields (`backend_target`, `protocol`, `listen_port`, `disconnect_*`):

```json
{
  "proxy_id": "abc123",
  "proxy_name": "redis-tls",
  "client_ip": "10.0.0.1",
  "backend_target": "10.0.2.10:6379",
  "backend_resolved_ip": "10.0.2.10",
  "protocol": "tcps",
  "listen_port": 6379,
  "duration_ms": 1234.5,
  "bytes_sent": 0,
  "bytes_received": 0,
  "connection_error": "Backend TLS handshake failed to 10.0.2.10:6379: alert: bad_certificate",
  "error_class": "tls_error",
  "disconnect_direction": "backend_to_client",
  "disconnect_cause": "backend_error"
}
```

## Debugging guide

Refer to the canonical-taxonomy table above for what each class means. A few class-specific operational notes:

- **`ConnectionPoolError`** — pool exhaustion, a reqwest/H1 send that hyper canceled before dispatch (`is_canceled`; issue #3578), or an HTTP/3 backend that rejects requests unprocessed (`H3_REQUEST_REJECTED`: it is draining or at its request limit). A backend mTLS misconfig (origin requires a client certificate, gateway presents none) lands here on the reqwest HTTP/1 path when rustls is not in the request chain (issue #4406). Increase `FERRUM_POOL_MAX_IDLE_PER_HOST` or per-proxy `pool_idle_timeout_seconds` for genuine pool exhaustion; for the mTLS case configure `backend_tls_client_cert_path` / `backend_tls_client_key_path`.
- **`PortExhaustion`** — EADDRNOTAVAIL. Widen the port range with `sysctl net.ipv4.ip_local_port_range="1024 65535"`, enable `net.ipv4.tcp_tw_reuse=1`, and reduce idle pool timeouts (`FERRUM_POOL_IDLE_TIMEOUT_SECONDS`). Monitor via the `port_exhaustion_events` counter on authenticated `GET /overload` detail (unauthenticated callers receive only `{"level": ...}`).
- **`TlsError`** — for self-signed certs in development, set
  `FERRUM_TLS_NO_VERIFY=true`. For mTLS backends, verify the client certificate
  and CA chain. An origin that **requires** a client certificate when the
  gateway presents none is this class only when a setup-phase caller sees the
  typed rustls error (the H2, gRPC, H3 and HBONE pool connects, the WebSocket
  dial, or reqwest's own `is_connect()` branch). On the reqwest HTTP/1 path
  the rejection usually surfaces as a pool cancellation with no rustls error
  (`connection_pool_error`, issue #4406), and a typed rustls error that
  surfaces only after reqwest's TCP-only connect phase is deliberately
  `connection_reset`: the alert alone cannot prove the request was never
  sent (issue #4536). So check for all three classes when diagnosing a
  backend-mTLS misconfiguration. The typed `StreamSetupKind::FrontendTlsHandshake` vs
  `BackendTlsHandshake`/`BackendDtlsHandshake` tells you which side failed
  without inspecting the message. Do **not** key alerts on `tls_error` for
  omitted `close_notify`: userspace rustls reports that as `UnexpectedEof`
  ("without sending TLS close_notify"). Two shapes are operator-visible and both
  are intentional: the TCP direction-tracking relay and the DTLS session outcome
  treat it as clean teardown and omit `error_class` entirely, while the
  all-bounds-disabled `copy_bidirectional` fast path (which stringifies its
  error and loses the typed chain) reports `connection_closed`. Neither is
  `tls_error`. kTLS still treats a bare FIN without an authenticated
  `close_notify` as truncation.
- **`GracefulRemoteClose`** — informational, not an error. The peer closed the session cleanly. Do not alert on this.
- **`ClientDisconnect`** — the client (not the backend) dropped the connection. Often benign (user navigated away). High rates may indicate aggressive client-side timeouts.

## Reading material

- [`src/retry.rs`](../src/retry.rs) — `ErrorClass`, `request_reached_wire`, `error_class_log_kind`, `classify_*` functions
- [`src/proxy/stream_error.rs`](../src/proxy/stream_error.rs) — typed stream-family error wrapper
- [`src/proxy/grpc_proxy.rs`](../src/proxy/grpc_proxy.rs) — `GrpcProxyError`, `GrpcBackendUnavailableKind`
- [`src/proxy/tcp_proxy.rs`](../src/proxy/tcp_proxy.rs) — `pre_copy_disconnect_cause`, `pre_copy_disconnect_direction`
- [`src/proxy/udp_proxy.rs`](../src/proxy/udp_proxy.rs) — `dtls_disconnect_cause`, `dtls_disconnect_direction`
- [`src/http3/client.rs`](../src/http3/client.rs) — typed `H3PoolError` with `request_on_wire()` body-on-wire signal
- [`src/proxy/http2_pool.rs`](../src/proxy/http2_pool.rs) — `Http2PoolError` typed classifier (exemplary template)
