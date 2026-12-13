# WebSocket Proxying

Ferrum Edge supports bidirectional WebSocket proxying for `ws://` and `wss://` backend protocols. WebSocket is detected per request on any HTTP-family proxy, not configured as a scheme: `backend_scheme: http` dials `ws://` and `https` dials `wss://`.

## Architecture

WebSocket requests are classified once by `detect_http_flavor()` and routed separately from ordinary HTTP. Three client-facing frontends are supported; all share the same plugin pipeline (`on_ws_frame`, `on_ws_disconnect`, sticky-session cookies) and the same backend relay:

| Frontend | Mechanism | Client response |
|----------|-----------|-----------------|
| HTTP/1.1 | `Upgrade: websocket` (RFC 6455) | `101 Switching Protocols` with `Sec-WebSocket-Accept` |
| HTTP/2 | Extended CONNECT with `:protocol=websocket` (RFC 8441) | `200 OK` (no H1 upgrade headers) |
| HTTP/3 | Extended CONNECT with `:protocol=websocket` (RFC 9220) | `200 OK` over QUIC DATA frames |

The H3 frontend is gated by `FERRUM_HTTP3_WEBSOCKET_ENABLED` (default: `true`). When disabled, WebSocket CONNECT requests over H3 get `501`, and the listener stops advertising Extended CONNECT unless CONNECT-UDP is enabled. See [FEATURES.md](FEATURES.md) and [docs/http3.md](docs/http3.md).

Client-to-server frame masking is RFC 6455 §5.1 on all three frontends. RFC 8441 §5 and RFC 9220 §3 bootstrap the session over a CONNECT stream and then hand it to RFC 6455 unchanged, so there is no HTTP/2 or HTTP/3 masking exemption: the gateway unmasks masked client frames before the frame plugins run, re-encodes them under the backend transport's own role, and closes a client that sends an unmasked frame with `1002`.

Common path after classification:

1. **Route matching** - Uses the same router cache as HTTP for O(1) lookups
2. **Authentication & Authorization** - All WebSocket connections go through the full plugin authentication and authorization pipeline, the same pipeline used for HTTP requests
3. **Handshake** - H1 returns `101 Switching Protocols`; H2/H3 Extended CONNECT returns `200 OK`
4. **Connection takeover** - H1 extracts `OnUpgrade` and spawns the relay task; H2/H3 open the tunneled stream directly
5. **Bidirectional forwarding** - `run_websocket_proxy()` relays frames in both directions between the client and backend streams

```
Client <--ws--> Gateway <--ws/wss--> Backend
```

The gateway terminates the client WebSocket connection and opens a separate connection to the backend. Text, binary, ping, pong, and close frames are all forwarded.

## TLS for `wss://` Backends

Backend `wss://` dials use a `rustls` client config from `get_websocket_tls_config_for_backend()` (built with the same `BackendTlsConfigBuilder` as HTTP/HTTPS backends and cached per TLS identity). Ferrum opens the TCP connection itself, installs the byte-level `WsActivityIo` idle adapter under TLS, then completes the handshake with `client_async_tls_with_config()`. It does **not** use `connect_async_tls_with_config()`, because that helper dials TCP internally and cannot install the idle adapter beneath TLS.

- **TLS library**: rustls (not native-tls/OpenSSL)
- **Root CA store (exclusive, first match wins)**:
  1. Per-proxy `backend_tls_server_ca_cert_path` — when set, **only** certificates from this bundle are trusted
  2. Global `FERRUM_TLS_CA_BUNDLE_PATH` — when no per-proxy CA is set but this is set, **only** certificates from this bundle are trusted
  3. Built-in `webpki-roots` — used only when neither custom CA path is configured

  Custom CAs **replace** public roots; they are not additive. If you need both an internal CA and publicly-signed backends, concatenate the public roots into your custom PEM bundle (see [docs/backend_mtls.md](docs/backend_mtls.md)).
- **Server certificate verification**: Controlled by proxy-level `backend_tls_verify_server_cert` (default: `true`) and global `FERRUM_TLS_NO_VERIFY`
- **Client certificates (mTLS)**: Proxy-level `backend_tls_client_cert_path`/`backend_tls_client_key_path` take priority; falls back to global `FERRUM_BACKEND_TLS_CLIENT_CERT_PATH`/`FERRUM_BACKEND_TLS_CLIENT_KEY_PATH`

This matches the same TLS configuration hierarchy used by HTTP/HTTPS backends in `connection_pool.rs`.

## Header Forwarding

Client request headers are forwarded to the backend WebSocket server during the upgrade handshake. The following hop-by-hop, WebSocket handshake, and gateway-reserved headers are excluded:

- `connection`, `upgrade`, `transfer-encoding`, `te`, `trailer`, `keep-alive`
- `sec-websocket-key`, `sec-websocket-version`, `sec-websocket-accept`
- `sec-websocket-extensions` — stripped by default so `permessage-deflate` cannot negotiate end to end; message bodies therefore stay uncompressed and inspectable by frame-level plugins such as `waf`. With `websocket_permessage_deflate: passthrough`, the offer is forwarded only when no enabled plugin requires frame parsing; if the backend negotiates the extension, the session uses a raw byte relay that bypasses frame parsing, masking validation, and `FERRUM_MAX_WEBSOCKET_FRAME_SIZE_BYTES`, so compressed messages are not inspectable by frame-level plugins and peers remain responsible for RFC 6455 masking.
- `x-consumer-*` (`x-consumer-username`, `x-consumer-custom-id`, and any other `x-consumer-` prefix) — stripped so a client cannot forge gateway-asserted consumer identity; the gateway re-injects authenticated values after the plugin pipeline when applicable
- `x-geo-country` — stripped so a client cannot forge gateway-asserted geography; the gateway re-injects the lookup result from `geo_restriction` when configured
- `host`, `proxy-authorization`, `proxy-connection`

The client `host` field is not copied as an ordinary header. The upgrade request's `Host` is the
selected target's authority, or, with `preserve_host_header: true`, the client's validated Host
(issue #7392); see [Outbound Host header](docs/routing.md#outbound-host-header).

All other headers (including `authorization`, `cookie`, `sec-websocket-protocol`, custom headers, etc.) are forwarded to the backend. The same reserved-header strip set applies across HTTP, gRPC, and WebSocket backend boundaries; see [Plugin Execution Order — Backend Request Trailers](docs/plugin_execution_order.md#backend-request-trailers) for the full cross-protocol list.

## Handshake Responses

The client handshake response (`101` on HTTP/1.1, `200` on HTTP/2 and HTTP/3 Extended CONNECT)
carries the backend's end-to-end handshake response headers, such as `Set-Cookie` (each cookie on
its own line), cache or diagnostic headers (issue #7391). They are collected with the same backend
response strip as an HTTP response (hop-by-hop, `Connection`-listed, and the gateway-owned
`X-Gateway-Error` / `X-Gateway-Upstream-Status` / `X-Ferrum-Diagnostic-Ref`), response policy
plugins then govern them, and the gateway still owns the transport fields: `Upgrade`, `Connection`,
`Sec-WebSocket-Accept`, `Content-Length`, the negotiated `Sec-WebSocket-Protocol` /
`Sec-WebSocket-Extensions`, and its sticky-session cookie.

When the backend declines the upgrade with its own `3xx`, `4xx` or `5xx` (its own authentication,
an Origin check, `404`, `429`, a redirect), the gateway relays that status on every backend
transport: a direct or Unix-socket upgrade (both HTTP/1.1 and h2c via RFC 8441 Extended CONNECT),
the inner handshake through an Ambient HBONE tunnel, and a Sidecar mesh-mTLS peer's answer to the
Extended CONNECT. A bare HBONE CONNECT rejection, or an h2c Unix-socket peer that does not advertise
`SETTINGS_ENABLE_CONNECT_PROTOCOL`, is the transport's own admission decision and stays a gateway
`502`. The gateway relays the backend's headers under the same strip and response policy
(`WWW-Authenticate`, `Retry-After`, `Location`), and the backend's body when it arrived complete
with the response head (up to 64 KiB; otherwise an empty body without `Content-Type`). The relayed
answer carries no `X-Gateway-Error`, has no `error_class` in the transaction log, and is charged to
the circuit breaker and backend admission exactly as the same status is on the HTTP path: a `4xx`
refusal never counts as a backend failure, so unauthenticated upgrades cannot open a route's breaker
(GHSA-7x2j-3389-2h35). On HTTP/1.1 backend upgrades, a `2xx` answer other than `101`, a missing or
invalid `Sec-WebSocket-Accept`, and a malformed response remain a gateway `502`; on HTTP/2 Extended
CONNECT transports (Sidecar mesh-mTLS and h2c Unix domain sockets), any `2xx` status code accepts
the tunnel (RFC 9113 §8.5 / RFC 8441 §4), while unoffered `Sec-WebSocket-Protocol` or invalid
`Sec-WebSocket-Extensions` responses fail closed with `502` (RFC 8441 §5 / RFC 7692 §7).

## Timeouts and Limits

- **Connect timeout**: Uses the proxy's `backend_connect_timeout_ms` setting (default: 5000ms) for the backend WebSocket connection
- **Active connection cap**: `FERRUM_WEBSOCKET_MAX_CONNECTIONS` limits concurrently upgraded WebSocket connections (default: 20,000). Upgrades beyond the cap are rejected with `503 Service Unavailable`
- **Per-source session cap**: `FERRUM_WEBSOCKET_MAX_CONNECTIONS_PER_IP` limits concurrently upgraded sessions per resolved client IP (default: 0 = disabled). Source identity is the socket peer, or a forwarding header only when the direct peer is in `FERRUM_TRUSTED_PROXIES`. The per-IP *request* guard is released at upgrade time so a long-lived session does not block ordinary HTTP from that IP; this session bound replaces it. Same `503` rejection as the global budget. The slot is held by an RAII guard for the session lifetime and released on every disconnect path.
- **Idle timeout**: per-proxy `websocket_idle_timeout_seconds` (0–86400; `0` disables), else `FERRUM_WEBSOCKET_IDLE_TIMEOUT_SECONDS` (default: 300)
- **Incomplete-message bounds**: `FERRUM_WEBSOCKET_MAX_INCOMPLETE_MESSAGE_FRAMES` (default: 1024) and `FERRUM_WEBSOCKET_MAX_INCOMPLETE_MESSAGE_SECONDS` (default: 60) bound a fragmented message
- **Max frame size**: `FERRUM_MAX_WEBSOCKET_FRAME_SIZE_BYTES` (default: 16 MiB / 16,777,216 bytes) per WebSocket frame
- **Max message size**: 4× the frame limit (default: 64 MiB / 67,108,864 bytes); a message can span multiple frames. Plugins with tighter `ws_message_size_limiting` rules may lower the effective ceiling
- **Write buffer and permessage-deflate inflate ceiling**: `FERRUM_WEBSOCKET_WRITE_BUFFER_SIZE` and `FERRUM_WEBSOCKET_PERMESSAGE_DEFLATE_MAX_MESSAGE_BYTES`; see [Configuration — Size Limits](docs/configuration.md#size-limits)
- **Upgrade flood protection**: WebSocket requests go through the normal plugin pipeline before upgrade, so `rate_limiting` and `ip_restriction` can throttle abusive upgrade bursts
- **Absolute authorization lifetime**: `FERRUM_WEBSOCKET_MAX_LIFETIME_SECONDS` (default: 3600, valid range: 1–86400) bounds every session from request receipt. When JWT, JWKS, OIDC, or OAuth2 introspection supplies an authoritative expiry, the earlier validated credential deadline wins. JWT/OIDC leeway is included exactly once using the provider's existing validation setting. Traffic, Ping/Pong, and low-rate bidirectional streams never extend this deadline. Credentials without expiry remain bounded by the configured maximum.

Idle timeout and authorization lifetime are independent. Idle timeout answers “has either peer been quiet?” and can be refreshed by traffic. Authorization lifetime answers “is this upgraded session still allowed to exist?” and is absolute. The H1 Upgrade, H2 Extended CONNECT, and H3 Extended CONNECT paths share the same deadline/cancellation implementation. Expiry or graceful drain closes both relay directions with a fixed, non-secret close reason when frame-aware closure is possible; tunnel mode deterministically drops both transports at the same deadline.

A policy close is not a relay failure. `on_ws_disconnect` reports no `error_class` for it, so `ferrum_websocket_sessions_total` records `result="success"` and the cause is carried by `termination_reason` (`credential_expired`, `max_lifetime`, or `drain`) — a stalled relay stays distinguishable from a session that simply reached its bound. Upgrades refused because the deadline elapsed before the handshake completed are logged as the `websocket_credential_expired` (`401`) or `websocket_max_lifetime` (`503`) rejection phase on all three frontends. Tunnel-mode sessions cancelled at the deadline cannot report their relayed byte totals (the raw copy owns its counters and only publishes them when it returns); use frame mode when byte accounting must survive a forced close.

Transport- and protocol-level relay failures also publish a defined Close so peers never observe the reserved 1005/1006 statuses. The already-computed `error_class` maps to a wire code: **1002** (protocol violation), **1011** (transport failure), or **1001** (going away) while the gateway is draining. The Close is written to the surviving peer — for a backend reset the client receives the 1011/1001 rather than a bare EOF, and the surviving half no longer writes an empty Close into the dead backend sink. A client-side protocol violation (stray continuation, RSV1, reserved opcode, unmasked frame) closes the client with 1002 instead of `Close(None)`/1005. This applies to the shared frame-parsed relay used by H1, H2 Extended CONNECT, and H3 Extended CONNECT; tunnel mode has no frame layer and keeps its raw-copy teardown behavior.

## Tunnel Mode

`FERRUM_WEBSOCKET_TUNNEL_MODE` defaults to `false`. When enabled for an
HTTP/1.1 or HTTP/2 WebSocket session with no frame-level plugins, Ferrum Edge
bypasses WebSocket frame parsing after the upgrade and relays raw bytes in
both directions. This improves throughput for large payloads, but frame
inspection, per-frame size limits, and frame counters are unavailable. Attach a
frame-level plugin or leave tunnel mode disabled when those features are
required.

Tunnel takeover preserves any backend bytes read together with the
`101 Switching Protocols` response and forwards them before starting the raw
relay, so a server-push frame coalesced with the upgrade response is not lost.

The process-wide `FERRUM_WEBSOCKET_TUNNEL_MODE` setting does not select tunnel
mode for HTTP/3 WebSockets. QUIC has no underlying raw TCP stream to copy, so
H3 sessions normally parse frames and retain frame-level plugin behavior even
when that flag is `true`. There is one negotiated-compression exception:
`websocket_permessage_deflate: passthrough` forwards the extension offer only
when no enabled plugin requires frame parsing. If the backend negotiates the
extension, H3 uses a raw byte relay that bypasses frame parsing, masking
validation, and `FERRUM_MAX_WEBSOCKET_FRAME_SIZE_BYTES`; the peers remain
responsible for RFC 6455 masking rules. This behavior comes from the negotiated
extension, not the process-wide tunnel flag.

## URL Routing

WebSocket backend URLs are built using the same path logic as HTTP proxying:

- `strip_listen_path`: When `true`, the proxy's `listen_path` prefix is stripped from the forwarded path
- `backend_path`: Prepended to the forwarded path
- Query strings are preserved and forwarded

## Key Files

| File | Purpose |
|------|---------|
| `src/proxy/mod.rs` | H1/H2 WebSocket upgrade handling, backend TLS connector, and bidirectional proxying |
| `src/http3/websocket.rs` | H3 Extended CONNECT (RFC 9220) frontend and bridge to the shared relay |
| `tests/functional/functional_websocket_test.rs` | Functional tests |
| `tests/unit/gateway_core/websocket_auth_tests.rs` | Auth integration tests |
