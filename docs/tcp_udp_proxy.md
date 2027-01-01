# TCP/UDP Stream Proxy

Ferrum Edge supports raw TCP and UDP stream proxying alongside its HTTP-based proxying. Each stream proxy binds to a dedicated port and forwards traffic bidirectionally between clients and backends.

The default-off [`bench-udp-profile` diagnostic feature](udp_internal_profile.md)
measures existing session/queue and occupied batch work through authenticated
fixed metrics. It changes no UDP session/cache policy.

## Use Cases

- **Databases**: Proxy PostgreSQL (TCP:5432), MySQL (TCP:3306), Redis (TCP:6379) with load balancing and health checks
- **DNS**: Proxy DNS traffic (UDP:53) with session tracking
- **Game Servers**: UDP-based game protocols with per-client session isolation
- **IoT/MQTT**: TCP-based MQTT brokers with TLS termination
- **Custom Protocols**: Any TCP or UDP protocol that doesn't require HTTP-level inspection

## Backend Protocols

| Protocol | Description |
|----------|-------------|
| `tcp` | Plain TCP stream forwarding |
| `tcps` | TCP with TLS origination to backend (gateway connects to backend over TLS) |
| `udp` | Plain UDP datagram forwarding with session tracking |
| `dtls` | UDP with DTLS 1.2/1.3 encryption to backend (auto-negotiated via `dimpl`) |

## Configuration

### YAML (File Mode)

Stream proxies route on `listen_port` — they MUST NOT set `listen_path`. The
field is forbidden on stream proxies and rejected at validation.

```yaml
proxies:
  - id: "postgres-proxy"
    name: "PostgreSQL Proxy"
    listen_port: 5432
    backend_scheme: tcp
    backend_host: "db.internal"
    backend_port: 5432

  - id: "secure-redis"
    name: "Redis TLS Proxy"
    listen_port: 6380
    backend_scheme: tcps
    backend_host: "redis.internal"
    backend_port: 6379
    frontend_tls: true        # Terminate TLS on incoming connections
    tcp_idle_timeout_seconds: 600  # 10 min (override global default for long-lived DB connections)

  - id: "dns-proxy"
    name: "DNS Proxy"
    listen_port: 5353
    backend_scheme: udp
    backend_host: "dns.internal"
    backend_port: 53
    udp_idle_timeout_seconds: 30

  - id: "secure-iot"
    name: "IoT DTLS Proxy"
    listen_port: 5684
    backend_scheme: dtls
    backend_host: "iot-backend.internal"
    backend_port: 5684
    backend_tls_verify_server_cert: false   # Skip cert verification (testing)
    udp_idle_timeout_seconds: 120
```

Stream proxies have no `enabled` field (`Proxy` rejects unknown fields at load).
To stop serving a stream proxy, remove it from file-mode YAML (or delete it
through the Admin API in database mode).

### Key Fields

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `listen_port` | `u16` | (required) | Dedicated port for this stream proxy (1-65535; must not collide with gateway reserved ports) |
| `backend_scheme` | `string` | (required) | One of: `tcp`, `tcps`, `udp`, `dtls` |
| `frontend_tls` | `bool` | `false` | Terminate TLS (TCP) or DTLS (UDP) on incoming connections |
| `tcp_idle_timeout_seconds` | `u64` | (global) | TCP idle timeout override. When omitted, uses `FERRUM_TCP_IDLE_TIMEOUT_SECONDS` (default 300s). 0 = disabled |
| `stream_proxy_protocol` | `bool` | `false` | Enable inbound PROXY protocol: the v1/v2 connection header on `tcp`/`tcps` (see [Inbound PROXY Protocol](#inbound-proxy-protocol)), or the per-datagram v2 DGRAM envelope on `udp`/`dtls` (see [Datagram Client-Address Metadata](#datagram-client-address-metadata-udp--dtls)). |
| `udp_idle_timeout_seconds` | `u64` | `60` | UDP session idle timeout before cleanup |
| `udp_max_response_amplification_factor` | `f32` | `8.0` (every configuration source) | Backend→client payload-byte budget of `request_payload_size × factor` per admitted client request, **accrued** (not reset) across requests and capped at 16× a single request's budget, so a reply in flight for request *N* is charged against *N*'s budget rather than a later, smaller request's while a session's total outbound bytes stay bounded by `factor ×` its total inbound bytes. A zero-length request receives only a one-byte response allowance; nonempty requests retain the exact configured payload ratio. Every backend response datagram consumes at least one unit of remaining budget, so a zero-length reply cannot bypass a finite factor. Finite values must be `> 0` and `≤ 1024`. **Omitting the field is not unlimited**: every `udp`/`dtls` proxy that leaves it unset is normalized to `8.0`. `0` is the explicit unlimited opt-out and logs a warning on the affected listener at startup. |

## Encryption Support

All combinations of frontend and backend encryption are supported:

### TCP Encryption Matrix

| Configuration | Client → Gateway | Gateway → Backend |
|---------------|------------------|-------------------|
| `tcp` | Plain TCP | Plain TCP |
| `tcp` + `frontend_tls: true` | TLS | Plain TCP |
| `tcps` | Plain TCP | TLS |
| `tcps` + `frontend_tls: true` | TLS | TLS (full e2e) |

### UDP Encryption Matrix

| Configuration | Client → Gateway | Gateway → Backend |
|---------------|------------------|-------------------|
| `udp` | Plain UDP | Plain UDP |
| `udp` + `frontend_tls: true` | DTLS | Plain UDP |
| `dtls` | Plain UDP | DTLS |
| `dtls` + `frontend_tls: true` | DTLS | DTLS (full e2e) |

### Withdrawn Client-Certificate Trust On Established Streams (issue #3857)

A terminating stream listener that verifies client certificates joins a
client-trust generation when `FERRUM_FRONTEND_TLS_LIVE_RELOAD_ENABLED=true`.
TCP+TLS shares the proxy HTTPS trust domain
(`FERRUM_FRONTEND_TLS_CLIENT_CA_BUNDLE_PATH` + `FERRUM_TLS_CRL_FILE_PATH`);
frontend DTLS has its own (`FERRUM_DTLS_CLIENT_CA_CERT_PATH` + the same CRL
source), whose declared client-CA source is read **once** through the shared
`CertSource` abstraction — so `file://`, inline PEM, and provider URIs all work,
the shared material-size ceiling applies, and the verifier and the published
identity always describe the same bytes.

When the operator revokes a certificate or removes its issuing CA:

- an established **TCP+TLS** relay fails its client leg through the relay's
  ordinary error path, so byte counters, first-failure attribution,
  circuit-breaker classification, `on_stream_disconnect`, and the stream summary
  all complete exactly once;
- an established **UDP+DTLS** session ends through the same break the shutdown
  path uses — the demux entry, the active-session counter, and its mirror all
  release exactly once, and queued application data is deliberately **not**
  flushed.

A stream listener that performs no client-certificate authentication is never
armed: nothing is tracked, no series is exported, and TCP+TLS keeps its ordinary
kTLS eligibility. Arming is what declines the kTLS handoff — a kernel-terminated
leg is spliced and has no userspace poll seam at which a withdrawal could end the
session, so an armed listener is relayed on the fence-aware buffered `rustls`
path instead. The decision is made from the peeked ClientHello, before the
handshake, so the socket stays pristine. See
[frontend_tls.md](frontend_tls.md#client-trust-generations-and-established-transport-retirement).

### TLS/DTLS Passthrough Mode

Set `passthrough: true` to forward encrypted client bytes directly to the backend without terminating TLS or DTLS. The gateway peeks at the TLS/DTLS ClientHello to extract the SNI hostname for logging and metrics, but never decrypts application data.

| Configuration | Client → Gateway | Gateway → Backend |
|---------------|------------------|-------------------|
| `tcp` + `passthrough: true` | TLS (untouched) | TLS (forwarded as-is) |
| `udp` + `passthrough: true` | DTLS (untouched) | DTLS (forwarded as-is) |

**Use cases:**
- End-to-end encryption where the proxy must not see plaintext (zero-trust, compliance)
- Performance — skip two TLS handshakes (termination + re-origination)
- Protocol-agnostic proxying of any TLS-wrapped protocol

```yaml
proxies:
  - id: "tls-passthrough"
    listen_port: 8444
    backend_scheme: tcp
    passthrough: true              # Forward raw encrypted bytes
    backend_host: "backend.internal"
    backend_port: 443
```

**SNI-based routing:** Multiple passthrough proxies can share the same `listen_port` to route to different backends based on the SNI hostname. Each proxy's `hosts` field defines which hostnames it handles (exact match and DNS suffix wildcards like `*.example.com`, which matches any DNS name below `example.com` but not `example.com` itself). One proxy per port may have empty `hosts` as a catch-all/default. The same routing plane is available on ordinary opaque `tcp` listeners — see [Opaque TLS SNI routing](#opaque-tls-sni-routing).

For DTLS passthrough, a complete, well-formed ClientHello that omits SNI may use the catch-all route. A malformed or unrepresentable SNI, a first datagram that is not a ClientHello, or an incomplete ClientHello is dropped before a backend session is created. ClientHellos arriving later on an already established 5-tuple are not inspected or reclassified: the session stays on the proxy its first ClientHello selected (see [Known limitations](known_limitations.md#proxy-protocols)).

```yaml
proxies:
  # Route TLS traffic for api.example.com to the API backend
  - id: "tls-api"
    listen_port: 8444
    backend_scheme: tcp
    passthrough: true
    hosts: ["api.example.com"]
    backend_host: "api-backend.internal"
    backend_port: 443

  # Route TLS traffic for *.db.example.com to the database backend
  - id: "tls-db"
    listen_port: 8444
    backend_scheme: tcp
    passthrough: true
    hosts: ["*.db.example.com"]
    backend_host: "db-backend.internal"
    backend_port: 5432

  # Catch-all: any other SNI goes to the default backend
  - id: "tls-default"
    listen_port: 8444
    backend_scheme: tcp
    passthrough: true
    hosts: []
    backend_host: "default-backend.internal"
    backend_port: 443
```

**Constraints:**
- `passthrough` and `frontend_tls` are mutually exclusive
- Only valid on stream proxies (`tcp`, `tcps`, `udp`, `dtls`)
- Backend TLS fields (`backend_tls_client_cert_path`, etc.) cannot be set — the proxy does not originate its own TLS
- Plugins that require decrypted content cannot run; connection-level plugins (IP restriction, rate limiting, logging, throttle) still operate normally
- SNI hostname is available in `StreamConnectionContext.sni_hostname` and `StreamTransactionSummary.sni_hostname` for logging plugins (TLS/DTLS passthrough ClientHello peek, TCP TLS termination, and DTLS termination)
- When sharing a port, every proxy must agree on `passthrough`, no two proxies may tie inside one routing tier, and at most one catch-all (empty `hosts`) is allowed — see [Conflict rejection](#opaque-tls-sni-routing)

**What's available in passthrough logs:**
- Client IP/port, backend IP/port
- SNI hostname (from ClientHello)
- Bytes transferred (both directions)
- Connection duration, timestamps
- Connection success/failure

### Opaque TLS SNI routing

SNI routing is not limited to `passthrough: true`. Any **opaque** stream listener — one that terminates nothing — can select its backend from the client's TLS `server_name`. A listener is opaque when it is either `passthrough: true` (any stream scheme) or an ordinary `tcp` listener with `frontend_tls: false`; such a listener already relays client bytes verbatim, so the ClientHello reaches the backend untouched.

Declaring `hosts` on an opaque listener turns it into an SNI route. Two ordinary `tcp` proxies may therefore share one port when they are distinguished only by SNI:

```yaml
proxies:
  - id: "tenant-a"
    listen_port: 8444
    backend_scheme: tcp            # opaque relay; frontend_tls stays false
    hosts: ["tenant-a.example.com"]
    backend_host: "a.internal"
    backend_port: 443

  - id: "tenant-b"
    listen_port: 8444
    backend_scheme: tcp
    hosts: ["*.tenant-b.example.com"]
    backend_host: "b.internal"
    backend_port: 443

  # Optional: exactly one default route for hostnames no tier claims.
  - id: "default-route"
    listen_port: 8444
    backend_scheme: tcp
    hosts: []
    backend_host: "default.internal"
    backend_port: 443
```

**Route precedence** (absolute, not declaration order):

1. **Exact** host match.
2. **Wildcard** match (`*.example.com` matches any DNS name below `example.com`, but not `example.com` itself).
3. **Catch-all / default** — the one proxy on the port with empty `hosts`.
4. No tier matched and no default declared → the connection is closed. No backend is resolved, dialed, health-scored, or circuit-breaker-charged.

Candidates that also carry Istio `stream_match` L4 predicates are evaluated in declaration order (VirtualService first-match-wins) with SNI ANDed onto each rule, instead of the tier ladder.

**Normalization.** Configured `hosts` are validated as lowercase ASCII DNS names with no trailing dot, no port, and no scheme; the wire `server_name` is ASCII-lowercased before comparison. IDNA is an **A-label contract on both sides**: put punycode (`xn--…`) in `hosts`, because a non-ASCII `server_name` is not a representable SNI and a U-label in `hosts` is a config error.

**ClientHello peek bounds.** The peek is non-consuming (`TcpStream::peek`), so every inspected byte still reaches the selected backend — TLS is never terminated, and no byte is rewritten or dropped. A ClientHello fragmented across TCP segments or across TLS records is reassembled. The peek is bounded two ways:

- **Time** — `FERRUM_FRONTEND_TLS_HANDSHAKE_TIMEOUT_SECONDS` (the same deadline that bounds terminating handshakes). `0` disables the clock; the peek then takes a small bounded number of attempts instead.
- **Bytes** — a hard 16 KiB cap (one maximum TLS record). A hello that has not completed within the cap is refused rather than parsed from a prefix.

**Fail-closed admission.** What the peek concludes decides admission:

| ClientHello peek result | Behavior |
|---|---|
| `server_name` present and representable | Route through the precedence ladder above |
| Complete, well-formed hello with no `server_name` | Route to the default route only; closed if none is declared |
| Provably **not** TLS (first byte is not a handshake record, or the first handshake message is not a ClientHello) | **Closed**, unless `FERRUM_STREAM_SNI_PLAINTEXT_FALLBACK=true` — then routed to the default route |
| Timed out, exceeded the 16 KiB cap, ended early, malformed, or a `server_name` this gateway cannot represent | **Closed, always** |

The last row is the security boundary: such a connection may have declared *any* tenant's hostname, so quietly sending it to the default route would be a cross-tenant downgrade. `FERRUM_STREAM_SNI_PLAINTEXT_FALLBACK` deliberately does **not** rescue it — it authorizes only the determinate non-TLS case, for ports intentionally shared with direct plaintext TCP clients.

Every admission refusal above is a gateway decision before any backend is selected. The `StreamTransactionSummary` therefore reports `error_class=dispatch_policy_rejected`, `disconnect_cause=gateway_policy`, `disconnect_direction=unknown`, and an empty `backend_target`. It is not `connection_refused` / `backend_error` / `backend_to_client`: those labels are reserved for a real backend connect. The client still sees RST. The circuit breaker and passive health are not charged. Happy-path SNI routing is unchanged.

A port whose candidates declare no `hosts` at all is not SNI-routed and none of this applies: it is a plain relay that accepts every connection. A lone `passthrough: true` listener there still peeks the ClientHello to populate `sni_hostname` for stream lifecycle plugins and logs, but that peek never gates admission; a lone ordinary `tcp` listener does not peek at all.

**Conflict rejection.** Config admission rejects only what the ladder cannot resolve, so a tie inside one tier is an error while a cross-tier pair is not:

| Pair on one port | Verdict |
|---|---|
| same exact host twice | rejected — one hostname, two owners |
| two wildcards that can both match some name (equal, or one nested below the other) | rejected |
| an exact host and a wildcard that covers it (`api.example.com` + `*.example.com`) | **allowed** — exact wins |
| a named host and the catch-all | **allowed** — the catch-all is the last tier |
| two catch-alls | rejected — one default route per port |
| mixed `passthrough` on one port | rejected — the shared socket is built from one representative before any route is selected |
| mixed `frontend_tls` on one port (plaintext and terminating TLS together) | rejected — a listener port either terminates TLS for every candidate or relays plaintext/passthrough for every candidate |
| mixed `backend_scheme` on one port (`tcp` and `tcps` together) | rejected — every candidate uses the same scheme |
| `tcps` candidates without passthrough whose resolved backend TLS settings differ in server verification, CA, client certificate, client key or SAN allow-list | rejected — the listener uses one set. A candidate with an `upstream_id` takes these settings from its upstream or subset, not from its own `backend_tls_*` fields |

Two candidates that both carry a non-empty `stream_match` may overlap in `hosts`. When all candidates carry one, declaration order replaces the tiers: the first match wins.

**Terminating-TLS SNI routing (`frontend_tls: true`, `passthrough: false`, `backend_scheme: tcp` or `tcps`).** `hosts` is also supported on homogeneous TLS-terminating TCP stream ports (the transport Gateway API `TLSRoute` Terminate mode uses). The listener performs the same bounded non-destructive ClientHello peek to select the matching route (exact → wildcard → catch-all), with `FERRUM_STREAM_SNI_PLAINTEXT_FALLBACK` always disabled (non-TLS bytes are closed unconditionally), then completes the frontend rustls handshake with the gateway's TLS certificate (a Gateway API listener selects among its own with `SniCertResolver`) and an ALPN-free `ServerConfig`, verifies that rustls's post-handshake `server_name()` matches the peeked SNI before opening the backend connection, and declines kTLS handoff on SNI-routed terminating listeners so post-handshake checks stay intact.

`hosts` on a stream listener that still cannot participate in SNI routing — `tcps` without `frontend_tls: true` or `passthrough: true`, non-passthrough `udp`/`dtls`, or a port mixing `passthrough: true` with `frontend_tls: true` — is a validation error with a field-specific diagnostic, rather than silently inert config that looks like an admission restriction but is not.

### Frontend TLS Termination (TCP)

Set `frontend_tls: true` to accept TLS connections from clients. The gateway uses its configured TLS certificates (same as HTTPS, or the Gateway API multi-certificate `SniCertResolver` when serving `TLSRoute` Terminate listeners) to terminate the connection, then forwards the decrypted bytes to the backend: as plaintext with `backend_scheme: tcp`, over a new TLS connection with `tcps`. Multiple `frontend_tls: true, passthrough: false` TCP proxies may share one listen port via `hosts` SNI routing as described above.

For TLS-terminating TCP proxies, Ferrum completes the client-to-gateway TLS handshake before opening the backend connection. Stream lifecycle plugins then run with frontend TLS context, including client certificate material when mTLS is enabled, before any backend socket is consumed. Clients that fail the frontend TLS handshake, or are rejected by `on_stream_connect` plugins, are closed on the frontend side without dialing the backend. Frontend TLS failures remain frontend setup failures and are not recorded as backend circuit-breaker failures. Negotiated ClientHello/handshake SNI is available on `StreamConnectionContext.sni_hostname` and preserved on `StreamTransactionSummary.sni_hostname` for disconnect logging.

Latency trade-off: backend connect starts after frontend TLS instead of overlapping with it, so legitimate TCP+TLS sessions may add roughly one backend RTT to first-byte latency compared with backend-first setup. The benefit is that failed frontend handshakes, plugin rejects, and already-open backend circuit breakers do not spend backend sockets or handshakes on unadmitted clients. If a backend circuit breaker is already open, Ferrum still completes frontend TLS before refusing the stream, so the cost shifts to bounded frontend TLS CPU instead of backend capacity.

`passthrough: true` is different: Ferrum does not terminate TLS, so it peeks at ClientHello SNI and forwards the encrypted stream to the backend.

### Backend TLS Origination (TCP)

Use `backend_scheme: tcps` to connect to the backend over TLS. The gateway establishes a TLS connection to the backend, forwarding the client's plaintext traffic encrypted.

Backend TLS settings are controlled by the proxy's `backend_tls_*` fields:
- `backend_tls_verify_server_cert` (default `true`) — verify backend certificate
- `backend_tls_server_ca_cert_path` — custom CA certificate for verification
- `backend_tls_client_cert_path` + `backend_tls_client_key_path` — client certificate for mutual TLS

TCP+TLS origination uses the upstream's `backend_tls_sni`, when set, as both the ClientHello SNI and the certificate verification name; the selected target host/IP still controls the socket destination. With no override, the selected host is the TLS name. Configured mesh identity verification is still enforced.

### Frontend DTLS Termination (UDP)

Set `frontend_tls: true` on a UDP proxy to accept DTLS-encrypted connections from clients. The gateway uses ECDSA P-256 or P-384 certificates (configured via env vars) to terminate DTLS, then forwards decrypted datagrams to the backend.

Like TCP+TLS, frontend DTLS handshakes complete before backend session creation. `on_stream_connect` plugins run after DTLS accept with client certificate context available when DTLS mTLS is enabled; handshake failures and plugin rejections do not create backend UDP or DTLS sessions. A plugin rejection still emits one zero-byte, client-side `StreamTransactionSummary` attributed to the admitting plugin slice — the same setup-failure summary a plain-UDP plugin reject produces — so metadata the rejecting chain wrote (for example `ip_restriction.reason`) reaches logging sinks. Negotiated ClientHello SNI is exposed on `StreamConnectionContext.sni_hostname` at connect and preserved on `StreamTransactionSummary.sni_hostname` at disconnect for logging sinks. Once established, a frontend-DTLS session treats a client→backend send error as per-datagram, like plain UDP: the datagram is dropped (not counted, no idle refresh) and the session continues. A backend receive error, or the end of the backend DTLS association, ends the session as a backend failure (`disconnect_cause=backend_error`, `disconnect_direction=backend_to_client`, with the error class derived from the cause), exactly as the plain-UDP reply task reports it; it is never reported as a graceful close.

Frontend DTLS preserves the peer's complete leaf-first certificate chain. Stream plugins receive the leaf in `StreamConnectionContext.tls_client_cert_der` (so certificate fingerprint behavior remains leaf-only) and the presented intermediates in `tls_client_cert_chain_der`, matching TCP/TLS context semantics. Ferrum validates the leaf plus transmitted intermediates against `FERRUM_DTLS_CLIENT_CA_CERT_PATH`.

```yaml
proxies:
  - id: "secure-iot-frontend"
    listen_port: 5684
    backend_scheme: udp          # Plain UDP to backend
    backend_host: "iot.internal"
    backend_port: 5684
    frontend_tls: true             # Accept DTLS from clients
```

Set the DTLS certificate via environment variables:
```bash
FERRUM_DTLS_CERT_PATH=/path/to/dtls-cert.pem
FERRUM_DTLS_KEY_PATH=/path/to/dtls-key.pem
```

The certificate source may contain a leaf-first PEM bundle. Ferrum parses every
certificate, validates that the first certificate matches the private key, and
transmits the complete configured chain in order for both DTLS 1.2 and 1.3.
Peers may therefore trust only the root while the gateway supplies the
intermediates. The root normally stays in the trust store rather than the
transmitted bundle.

With `FERRUM_FRONTEND_TLS_LIVE_RELOAD_ENABLED=true`, file/provider/Kubernetes/managed-backed DTLS cert, key, client-CA, and CRL sources are watched and swapped for new DTLS sessions without rebinding the UDP listener.

**Important:** DTLS requires ECDSA P-256 or P-384 certificates. RSA and Ed25519 keys are not supported by the underlying `dimpl` library.

### Backend DTLS Origination (UDP)

Use `backend_scheme: dtls` to encrypt UDP datagrams to the backend using DTLS 1.2/1.3 (auto-negotiated). The gateway accepts plain UDP from clients and establishes a DTLS session per client to the backend.

DTLS uses the same `backend_tls_*` proxy fields as TCP TLS:

Ferrum's DTLS client does not offer DTLS-SRTP (`use_srtp`), so it interoperates
with DTLS servers that have no SRTP profiles configured (pion/dtls, wolfSSL),
and it rejects a server that selects an SRTP profile anyway.

When DTLS client authentication is configured, `backend_tls_client_cert_path`
may likewise be a leaf-first PEM bundle; Ferrum sends the full chain. Backend
server verification consumes the complete chain presented by the peer, so a
custom `backend_tls_server_ca_cert_path` can contain only the trust root.

```yaml
proxies:
  - id: "secure-udp-backend"
    listen_port: 5685
    backend_scheme: dtls
    backend_host: "backend.internal"
    backend_port: 5684
    backend_tls_verify_server_cert: false     # Skip verification (testing)
    # backend_tls_server_ca_cert_path: "/path/to/ca.pem"  # Custom CA
    # backend_tls_client_cert_path: "/path/to/client.pem" # Mutual TLS
    # backend_tls_client_key_path: "/path/to/client-key.pem"
```

### Full DTLS (Frontend + Backend)

Combine `frontend_tls: true` with `backend_scheme: dtls` for end-to-end DTLS encryption:

```yaml
proxies:
  - id: "full-dtls-proxy"
    listen_port: 5686
    backend_scheme: dtls           # DTLS to backend
    backend_host: "secure-backend.internal"
    backend_port: 5684
    frontend_tls: true               # DTLS from clients
    backend_tls_verify_server_cert: false
```

This provides full encryption: DTLS client → gateway (DTLS termination) → gateway (DTLS origination) → backend.

### DTLS Key Differences from TCP TLS

- DTLS uses ECDSA P-256 or P-384 certificates only (RSA and Ed25519 are not supported by the underlying DTLS library)
- Each UDP client session gets its own DTLS connection to the backend
- Frontend DTLS allocates demux state when the first datagram arrives from a new client, before the session is accepted by the UDP proxy
- Pre-handshake DTLS demux state is capped by `FERRUM_UDP_MAX_SESSIONS` and released on `FERRUM_FRONTEND_TLS_HANDSHAKE_TIMEOUT_SECONDS`
- The `udp_idle_timeout_seconds` setting applies to DTLS sessions the same as plain UDP. Frontend-DTLS idle cleanup uses a shared activity watermark refreshed only after policy-admitted successful forward/delivery (not on rate-rejected decrypted application datagrams)
- Frontend DTLS uses separate certificates from TLS (set via `FERRUM_DTLS_CERT_PATH` / `FERRUM_DTLS_KEY_PATH`)
- Frontend DTLS mTLS uses a separate trust store from TCP TLS mTLS (`FERRUM_DTLS_CLIENT_CA_CERT_PATH` vs `FERRUM_FRONTEND_TLS_CLIENT_CA_BUNDLE_PATH`)
- DTLS identity private-key byte owners, including reload-cache clones and
  auto-negotiation fallback state, are cleared before release. Parsed signing
  keys remain inside the selected cryptographic provider and follow that
  provider's secret-memory lifecycle.

### DTLS and the TLS policy

`FERRUM_TLS_MIN_VERSION`, `FERRUM_TLS_MAX_VERSION`, `FERRUM_TLS_CIPHER_SUITES` and
`FERRUM_TLS_KEY_EXCHANGE_GROUPS` are documented as applying
"inbound + outbound", and that includes every DTLS surface (issue #4507): the frontend
DTLS listener, the DTLS live-reload rebuild, the generated NodeWaypoint DTLS listeners,
and the backend DTLS client. The policy is resolved once at startup (and again on each
reload) and applied to the DTLS configuration before any listener can serve.

| Policy dimension | DTLS mapping |
| --- | --- |
| Protocol versions | One-for-one: TLS 1.2 ↔ DTLS 1.2, TLS 1.3 ↔ DTLS 1.3. `FERRUM_TLS_MIN_VERSION=1.3` leaves the listener with no negotiable DTLS 1.2 suite, so a DTLS 1.2 client's handshake fails |
| TLS 1.3 cipher suites | `TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384` and `TLS_CHACHA20_POLY1305_SHA256` map exactly onto their DTLS 1.3 counterparts |
| TLS 1.2 cipher suites | `ECDHE-ECDSA-AES128-GCM-SHA256`, `ECDHE-ECDSA-AES256-GCM-SHA384` and `ECDHE-ECDSA-CHACHA20-POLY1305` map exactly onto their DTLS 1.2 counterparts |
| `ECDHE-RSA-*` | No DTLS counterpart. DTLS authenticates with ECDSA P-256/P-384 certificates only, so an RSA-authenticated suite could never be negotiated on a DTLS surface. Naming one alongside its ECDSA sibling costs nothing; a selection whose **entire** TLS 1.2 half is `ECDHE-RSA-*` is refused at startup rather than silently losing DTLS 1.2 |
| Key-exchange groups | One-for-one for X25519, secp256r1 and secp384r1, which are exactly the groups the DTLS stack implements |
| `X25519MLKEM768` | No DTLS counterpart, so DTLS has no post-quantum key exchange. Beside a classical group it is skipped on every DTLS surface and the gateway logs that once per process. A list with no classical group is refused |

Nothing is dropped silently. A policy that leaves a DTLS surface with no usable cipher
suite for any enabled version, or with no usable key-exchange group, is a startup (or
reload) failure whose message names both the setting and the DTLS surface — a listener that
can never complete a handshake is not a listener.

- **Frontend.** With `FERRUM_DTLS_CERT_PATH` and `FERRUM_DTLS_KEY_PATH` set, such a policy
  stops startup and `ferrum-edge validate` in every mode that serves DTLS.
- **Backend.** A proxy with a `dtls` backend is not given a listener: file, database and
  mesh mode refuse to start, a data plane logs the failure and serves its other listeners,
  and a reload reports [`backend_tls_invalid`](overload_manager.md). `ferrum-edge validate`
  checks the proxies of a file-mode config.

One DTLS client is deliberately not covered: the `udp_logging` plugin's DTLS log-sink
client (`src/plugins/udp_logging.rs`). It is a plugin-owned observability egress rather
than a proxy datapath surface, and plugin configuration carries no gateway `TlsPolicy`; it
keeps the DTLS stack's own defaults.

FIPS enforcement refuses DTLS outright, so this mapping only ever applies to non-FIPS
deployments.

### Trust Store Model

The gateway uses separate trust stores for TCP and UDP encryption:

| Trust Store | Env Variable | Scope | Purpose |
|-------------|-------------|-------|---------|
| Backend server CA (TCP + UDP) | `backend_tls_server_ca_cert_path` | Per-proxy | Verify backend's certificate. If unset, TCP+TLS and DTLS both fall back to the global `FERRUM_TLS_CA_BUNDLE_PATH`, then to the bundled Mozilla `webpki-roots` set (not the OS trust store). `system://` pins that bundled set. |
| Backend client cert (TCP + UDP) | `backend_tls_client_cert_path` + `backend_tls_client_key_path` | Per-proxy | Gateway presents this cert to the backend (mTLS). |
| Frontend TLS client CA (TCP) | `FERRUM_FRONTEND_TLS_CLIENT_CA_BUNDLE_PATH` | Gateway-wide | Verify TCP client certificates (frontend mTLS). |
| Frontend DTLS client CA (UDP) | `FERRUM_DTLS_CLIENT_CA_CERT_PATH` | Gateway-wide | Verify DTLS client certificates (frontend mTLS). |
| Frontend TLS server cert (TCP) | `FERRUM_FRONTEND_TLS_CERT_PATH` + `FERRUM_FRONTEND_TLS_KEY_PATH` | Gateway-wide | Gateway's TLS certificate for TCP frontend termination. |
| Frontend DTLS server cert (UDP) | `FERRUM_DTLS_CERT_PATH` + `FERRUM_DTLS_KEY_PATH` | Gateway-wide | Gateway's DTLS certificate for UDP frontend termination. |

The separation of TCP and UDP trust stores allows independent certificate rotation and different CA hierarchies for each protocol.

## Load Balancing

### Multi-address DNS backends

For a hostname target, TCP, TCP+TLS, DTLS, passthrough, and mesh stream
connectors consume the shared DNS cache's complete rotated answer set. They try
alternate IPv4 or IPv6 candidates deterministically through their relevant
connect or handshake boundary within the proxy's single overall connect budget;
a stalled candidate receives only its share of the remaining budget. Denied
addresses are filtered independently and the dial fails closed if no approved
address remains. The selected IP is only the socket peer, never the verified
hostname, but the name each protocol verifies differs. TCP TLS uses the
configured TLS name override (`resolved_tls.sni`) when set, otherwise
`backend_host`, for SNI and certificate verification. DTLS does not consume
that override: when certificate verification is enabled, its verifier name is
constructed directly from `backend_host`, and the current DTLS client setup
does not send that name as an SNI setting.

Plain UDP is different: it has no network handshake, and `UdpSocket::connect`
does not prove that a peer is reachable. Each session deterministically selects
the first address in its rotated set and advances only on an immediate local
bind/connect setup error. Ferrum does not replay a datagram after a send error,
because it cannot know whether the original reached the application and a retry
could duplicate one-way traffic. Response-observable failover is available to
DTLS and UDP health probes; generic plain-UDP blackholes require an
application-level acknowledgement contract to detect. See
[DNS address selection and failover](dns_resolver.md#address-selection-and-failover).

Stream proxies support load balancing via upstreams, the same as HTTP proxies:

```yaml
upstreams:
  - id: "postgres-cluster"
    algorithm: round_robin
    targets:
      - host: "db1.internal"
        port: 5432
        weight: 1
      - host: "db2.internal"
        port: 5432
        weight: 1
    health_checks:
      active:
        interval_seconds: 10
        timeout_ms: 3000
        probe_type: tcp            # TCP SYN probe
        healthy_threshold: 2
        unhealthy_threshold: 3

proxies:
  - id: "postgres-proxy"
    listen_port: 5432
    backend_scheme: tcp
    upstream_id: "postgres-cluster"
```

Every upstream algorithm applies on the stream family. `least_connections` is
accounted per TCP connection and per UDP/DTLS session, so it distributes rather
than pinning; `least_latency` is fed by active health-check probe RTT and, on
TCP, by the backend connect RTT (passive, and only while no active probes run). Per-port DestinationRule `LEAST_LATENCY`
overrides are the one exception and are refused on stream proxies — see
[Stream-family proxies](load_balancing.md#stream-family-proxies-tcp--udp--dtls).

### Targets that need another transport

A TCP, UDP or DTLS proxy dials its target with a plain TCP or UDP socket. Some
upstream targets need more than that. Their tags name the transport:

| Target tag | Transport |
| --- | --- |
| `mesh.hbone` | HBONE |
| `mesh.mtls` | Sidecar mTLS |
| `mesh.cross_cluster` | Cross-cluster dispatch through an east-west gateway |
| `mesh.unix_socket`, `mesh.unix_socket_h2c` | A Unix socket; the target's host and port are only a placeholder |

The gateway sets these tags itself, for example on the targets of an upstream
with [`service_discovery.provider: mesh`](configuration.md#service-discovery).
When load balancing selects such a target for a stream proxy, the gateway refuses
the connection or session before it resolves a name or opens a backend socket. It
does not tunnel the traffic, and it does not dial the target's address directly.
This applies to TCP (including TLS passthrough and termination), plain UDP, DTLS
termination, and DTLS passthrough. A TCP connect retry skips these targets and
moves to the next one that it can dial, or stops if there is none.

A refusal is the gateway's own decision:

- The stream summary has `disconnect_cause: gateway_policy`,
  `disconnect_direction: unknown`, and `error_class: dispatch_policy_rejected`.
  Its `connection_error` starts with `Backend target refused` and names the
  target, the upstream, and the transport. `backend_target` does not name it,
  because the gateway used no backend.
- The circuit breaker and passive health do not change.
- The log has a warning that names the proxy and the reason, at most one per
  second for each listener.

Loading a configuration also logs a warning for each stream proxy whose upstream
uses `provider: mesh`. Use another discovery provider or static `targets` for
such a proxy.

## Health Checks

### TCP Probe (`probe_type: tcp`)

Attempts a TCP connection (SYN-ACK handshake) within the configured timeout. Connection accepted = healthy, refused/timeout = unhealthy.

### UDP Probe (`probe_type: udp`)

Sends a probe payload to the target and waits for any response within the timeout. Configure the payload as a hex-encoded string:

```yaml
health_checks:
  active:
    probe_type: udp
    udp_probe_payload: "0000"   # Hex-encoded bytes to send
    timeout_ms: 2000
```

### HTTP Probe (`probe_type: http`)

The default probe type. Sends an HTTP GET request and checks the response status code. Works for backends that expose HTTP health endpoints alongside their primary protocol.

## TCP Idle Timeout

TCP connections are monitored for idle activity. When no data is transferred in either direction for the configured timeout, the connection is closed. This prevents zombie connections from consuming resources when backends or clients silently disappear.

**Configuration hierarchy:**
1. Per-proxy `tcp_idle_timeout_seconds` — highest priority, set per proxy
2. Global `FERRUM_TCP_IDLE_TIMEOUT_SECONDS` — applies to all TCP proxies that don't specify a per-proxy override
3. Default: 300 seconds (5 minutes)

**Special values:**
- `0` — disables idle timeout enforcement (relies on OS-level TCP keepalive only)
- Maximum: 86,400 seconds (24 hours)

**How it works:**
- The relay refreshes a shared activity watermark whenever either direction makes read or write progress
- A watchdog compares the last activity timestamp against the timeout. It ticks every 1 second for sub-30s timeouts and every 5 seconds for 30s+ timeouts, reducing timer churn for production-length connections
- When the timeout fires, the connection is closed gracefully and logged as a TCP idle timeout
- Connections with active data flow in either direction are never affected
- On Linux, plaintext TCP connections (no TLS on either side) use `splice(2)` zero-copy relay, eliminating userspace memory copies entirely, **for unauthenticated sessions**. A session admitted with an authorization deadline (an authenticated relay carrying authorization/revocation bounds) cannot hand its sockets to the kernel — the deadline must stay enforceable in userspace — so it always keeps the deadline-aware userspace relay instead (issue #3816). The splice loops enforce `tcp_idle_timeout_seconds`, the global half-close cap (`FERRUM_TCP_HALF_CLOSE_MAX_WAIT_SECONDS`), `backend_read_timeout_ms`, and `backend_write_timeout_ms` directly via per-direction watermarks, so configuring any of those does not demote the connection to a userspace copy. Frontend-TLS TCP connections use `splice(2)` too when — and only when — the TLS session can be handed to the kernel TLS ULP; see "Frontend-TLS kTLS splice" below. Every connection that cannot be handed off keeps the userspace rustls relay; the `debug`-level `TCP connection completed` log line reports `splice=false` for it (the stream transaction summary carries no `splice` field).
- TLS userspace relays additionally collapse to `tokio::io::copy_bidirectional_with_sizes` (no per-direction tracking) when the TCP idle timeout, TCP half-close cap, `backend_read_timeout_ms`, and `backend_write_timeout_ms` are all disabled (`0`) **and no authorization deadline or revocation bound is armed**; any non-zero bound, an authorization deadline, or a revocation bound opts into the direction-tracking copy path so the bound stays enforceable.

```yaml
proxies:
  - id: "db-proxy"
    listen_port: 5432
    backend_scheme: tcp
    backend_host: "db.internal"
    backend_port: 5432
    tcp_idle_timeout_seconds: 600   # 10 min for long-lived DB connections

  - id: "cache-proxy"
    listen_port: 6379
    backend_scheme: tcp
    backend_host: "redis.internal"
    backend_port: 6379
    tcp_idle_timeout_seconds: 30    # 30 sec for short-lived cache connections
```

## TCP Backend Timeouts

`backend_read_timeout_ms` and `backend_write_timeout_ms` apply to TCP proxies as **per-direction inactivity timeouts**. They are enforced by a watchdog that polls per-direction watermarks:

- **`backend_read_timeout_ms`**: fires when the backend stops producing bytes (b2c direction goes stale). The watermark is refreshed on every successful read from the backend.
- **`backend_write_timeout_ms`**: fires when progress stalls while client bytes are queued for the backend. The watermark is refreshed on every partial `write()` that accepts bytes. A client that sends a subscription request and then only receives backend pushes does not trip this timer; a subsequent client write arms it again.

**When the write watermark disarms is not the same on every path** (issue #5588). The splice, io_uring and kTLS loops disarm it the moment the queued bytes are handed to the destination file descriptor: there is no userspace write buffer between the relay and the socket, so "accepted" is "delivered". The **userspace direction-tracking relay** disarms it when the writer's **flush completes** — not when the relay's own buffer drains — and, while a flush is still owed, keeps it armed across the half-close (`poll_shutdown`) until that resolves. A direction that reaches EOF owing nothing is inert from that moment. `tokio-rustls` accepts plaintext and returns `Ok(n)` for ciphertext it could not push to the transport, so on a TLS backend "the relay has nothing queued" does not mean "the backend can see it".

Operator-visible consequence, TLS backends only: with a non-zero `backend_write_timeout_ms`, a backend whose socket has stopped draining while rustls holds accepted ciphertext trips this timer and reports `backend write inactivity timeout` with `error_class=read_write_timeout` on the client→backend direction, rather than falling through to `tcp_idle_timeout_seconds` (or to no bound at all when that and the global half-close cap (`FERRUM_TCP_HALF_CLOSE_MAX_WAIT_SECONDS`) are both disabled). Plain-TCP backends are unaffected: `TcpStream`'s flush is a no-op, so both disarm points coincide. Raise `backend_write_timeout_ms` (or set it to `0`) if a TLS backend is legitimately slower than the configured window at accepting a large write. This also bounds the half-close: a direction that reaches EOF with a flush still outstanding is cut by `backend_write_timeout_ms` (30,000 ms by default, ten times tighter than the 300 s global half-close cap (`FERRUM_TCP_HALF_CLOSE_MAX_WAIT_SECONDS`)), so a raised half-close cap does not cover that case on its own.

The same reasoning applies to the half-close itself. `poll_shutdown` performs the writer's implied flush, so when it *fails* while the writer is still holding bytes it accepted, the relay reports that direction as a write-side failure instead of a clean completion — the tail it already counted never reached the peer. A half-close with nothing outstanding, and the benign peer-already-gone failures, remain graceful and produce no `error_class`. Benign means the errnos `EPIPE`, `ECONNRESET`, `WriteZero` and `ENOTCONN` — and, on the HBONE HTTP/2 CONNECT byte tunnel, whose writer is hyper's `H2Upgraded` and can raise none of them, an h2 close reason of `NO_ERROR` or `CANCEL`. Every other h2 reason stays a write-side failure.

Bytes written **before** the relay starts are flushed before it starts. The relay owes a flush only for bytes it handed to a writer itself, so the two setup writes that can hand bytes to a `tokio-rustls` writer flush on their own: the TCP+TLS first-bytes forward (the decrypted opening bytes that inspection consumed, re-encrypted to a TLS backend leg) and WebSocket tunnel mode's forward of backend bytes that arrived with the `101` (written to a WSS client leg). Each flush runs inside the same bounds as its write — the setup deadline and trust fence for the prefix, the residual-forward timeout and session-stop arbiter for the WebSocket bytes — and a failed flush is reported exactly as the write it completes. Neither path writes or flushes anything when it has no bytes to forward. The outbound PROXY v2 header already flushed, and goes to a plain TCP socket.

Both default to 30,000 ms. Set to **`0` to disable** per-direction enforcement for long-lived TCP workloads (database keep-alives, message-broker streams, SSH/IMAP passthrough). When disabled, the TCP relay relies solely on `tcp_idle_timeout_seconds` (bidirectional) and the OS TCP keep-alive.

**Watchdog granularity**: The watchdog ticks every 1 second when the shortest active timeout is below 30 seconds, and every 5 seconds when all active timeouts are 30 seconds or longer. A configured 5,000 ms timeout therefore fires within ~6 s; the default 30,000 ms backend timeouts fire within ~35 s. This keeps short test/dev timeouts responsive while reducing per-connection timer churn for production-length TCP sessions.

**Splice/kTLS paths**: The per-direction inactivity timeouts apply to the Linux `splice(2)`, io_uring splice, and kTLS-accelerated splice paths too. Each direction carries a watermark refreshed on every successful splice syscall (read or write), and the same watchdog cadence (1 s under 30 s timeouts, 5 s otherwise) checks them. For the io_uring path the watermark is checked inline inside the blocking worker. Each splice is non-blocking; when one would block, the worker waits in `poll(2)` for the blocked descriptor until the nearest timeout deadline (at most 1 s), so an idle io_uring relay costs no periodic wake-ups and the first byte after a quiet period is relayed as soon as it arrives (issue #7226); on timeout the worker returns a sentinel error and the parent issues a `shutdown(SHUT_RDWR)` to unblock the other worker if needed. Successfully delivered bytes are preserved on EOF, idle timeout, per-direction read/write timeout, cancellation, and I/O/setup errors — the io_uring and libc-fallback workers return `bytes_so_far` with the error so metrics and `StreamTransactionSummary` still reflect volume transferred before the ending (issue #2957).

## Frontend-TLS kTLS Splice

`FERRUM_KTLS_ENABLED=auto|true` lets a TLS-terminating TCP proxy hand its
session keys to the Linux kernel TLS ULP so the relay can use `splice(2)`
instead of decrypting in userspace. This is a pure optimization: **every**
connection that cannot be handed off safely keeps the userspace rustls relay
and is never dropped for it.

### What is supported

| Axis | Supported | Everything else |
| --- | --- | --- |
| Platform | Linux with the `tls` kernel module (`modprobe tls`) | userspace relay |
| TLS version | **TLS 1.2 only** | userspace relay |
| Cipher | `ECDHE_{RSA,ECDSA}_WITH_CHACHA20_POLY1305_SHA256` (Linux 5.11+), gated on its own startup probe. TLS 1.2 AES-GCM suites stay on the userspace rustls relay — Linux cannot establish a race-free receive-record bound after accept (`FIONREAD` omits out-of-order skbs) | userspace relay |
| Backend | plain `tcp` backend | userspace relay |
| Plugins | no plugin requesting decrypted first bytes | userspace relay |
| Frontend mode | `tcp` with `frontend_tls: true` (not `passthrough`) | unchanged |

TLS 1.3 is **refused, not approximated**. The kernel holds a static copy of the
application traffic secret and this gateway does not implement KeyUpdate
(RFC 8446 §4.6.3) rekeying, so a TLS 1.3 client is declined before any
handshake work — detected from the `supported_versions` extension in the
peeked ClientHello — and served by the userspace relay instead.

### Why the handoff is safe (issues #2955, #3619)

`ServerConnection::dangerous_extract_secrets` silently discards
decrypted-but-unread plaintext and any residual bytes in rustls's private
inbound deframer. Because kTLS resumes decryption straight off the socket at
the extracted `rx` sequence number, either would corrupt the stream — and
neither is observable through the buffered tokio-rustls API, which is why
issue #2955 pinned that path closed.

The handshake therefore runs on `rustls::server::UnbufferedServerConnection`
(`src/proxy/ktls_accept.rs`), whose input buffer is owned by the gateway, and
the gateway reads **one whole TLS record at a time, only while rustls reports
`BlockedHandshake`**. Reaching `ConnectionState::WriteTraffic` then proves all
three preconditions at once:

1. no decrypted plaintext is staged (`ReadTraffic`/`ReadEarlyData` would have
   been emitted first),
2. no outbound record is pending (`EncodeTlsData`/`TransmitTlsData` would have
   been emitted first, and `dangerous_into_kernel_connection` re-checks), and
3. the gateway-owned inbound buffer is empty and the socket is positioned on a
   record boundary.

A client that coalesces application data behind its handshake tail simply
leaves that record in the kernel receive queue, where the kTLS record layer
picks it up — the exact case that motivated #2955.

### Fallback contract

Eligibility is decided from a **peeked** (never consumed) ClientHello, so all
of the following decline with the socket byte-for-byte intact and the ordinary
buffered tokio-rustls accept takes over: secret extraction not enabled on the
listener, no kernel cipher probe passed, no complete ClientHello observable
before `FERRUM_FRONTEND_TLS_HANDSHAKE_TIMEOUT_SECONDS`, a TLS 1.3 offer, any
selectable AES-GCM suite in the offer set (finite confidentiality limit), an
offer set containing any suite this kernel cannot install for the remaining
unlimited ChaCha20-Poly1305 path, a `server_name` extension whose hostname this
path cannot reproduce as faithfully as `ServerConnection::server_name()` would
(see "Observability and semantics"), or a `TCP_ULP` install failure.
`TCP_ULP` is installed *before* the handshake precisely so its
failure is still recoverable; with no keys installed the ULP is the kernel's
transparent `TLS_BASE` variant, so the userspace relay on the decline path is
unaffected.

`FERRUM_FRONTEND_TLS_HANDSHAKE_TIMEOUT_SECONDS` is **one budget for the whole
frontend admission**, not one allowance per stage. The deadline is opened once
in `accept_frontend_tls` and shared by the ClientHello peek, the unbuffered
kTLS handshake, and the buffered fallback, so a peer that dribbles a partial
hello cannot spend the budget on the kTLS attempt and then be granted a fresh
full timer on the fallback. A refusal made before the point of no return
records no handshake metric and leaves the socket pristine; the timeout/failure
metric is recorded exactly once, by whichever path actually terminates the
connection.

Handshake failures, peer I/O errors, and handshake timeouts terminate the
connection exactly as they would on the buffered path, with the same
`StreamSetupKind::FrontendTlsHandshake` attribution and the same mesh mTLS
handshake metrics. The one residual unrecoverable window is a failing
`setsockopt(SOL_TLS, TLS_TX/TLS_RX)` *after* the handshake completed and
rustls's session was consumed — guarded by the startup per-cipher probe (an
identical install on a real loopback socket) plus the pre-handshake `TCP_ULP`
install on this socket, leaving ENOMEM-class kernel failure.

### Observability and semantics

Which path a connection took is visible only in `debug`-level logs: the
`TCP connection completed` line (enable `debug` for `ferrum_edge::proxy`, e.g. `FERRUM_LOG_LEVEL=info,ferrum_edge::proxy=debug`) carries
`splice=true` for a handed-off connection and `splice=false` for a fallback, and
a handoff also logs `kTLS: kernel TLS installed from the unbuffered handshake`.
The stream transaction summary that the logging plugins export carries no
`splice` (or kTLS) field on either path. Peer certificate identity (mTLS),
SNI, `on_stream_connect` plugin ordering, `tcp_idle_timeout_seconds`,
the global half-close cap (`FERRUM_TCP_HALF_CLOSE_MAX_WAIT_SECONDS`), `backend_read_timeout_ms`,
and `backend_write_timeout_ms` are configured and enforced identically on both
paths — the kTLS socket carries plaintext to userspace, so it feeds the same
splice loops as a plain-to-plain relay. Enforcement timing, byte accounting, and first-failure
attribution are **not** always identical: the cases below are classified
differently, so the same client behaviour can produce different stream
summaries on the two paths:

- **A client FIN without `close_notify`.** On the userspace (buffered rustls)
  path, a client that closes TCP without sending a TLS `close_notify` is treated
  as an ordinary teardown: the summary reports `disconnect_cause:
  "graceful_shutdown"` with no `connection_error`. On a handed-off kTLS
  connection the same close is a truncation (see "A bare FIN is a truncation,
  not an EOF" below), reported as `disconnect_cause: "recv_error"` with
  `connection_error: "kTLS receive side: peer closed without an authenticated
  close_notify (TLS truncation)"`. Many TLS clients skip `close_notify`, so
  enabling `FERRUM_KTLS_ENABLED` can raise the rate of `recv_error` stream
  summaries with no change in client behaviour; account for that in error-rate
  alerts.
- **A write error after one direction closed cleanly.** When traffic has
  flowed both ways and one direction has reached a clean EOF, the userspace
  relay treats a `BrokenPipe`, `ConnectionReset`, or `WriteZero` on the
  remaining direction as the tail of a graceful close; the kTLS splice drain
  reports it as an attributed failure.
- **All relay bounds disabled.** With `tcp_idle_timeout_seconds`, the
  half-close cap, `backend_read_timeout_ms`, and `backend_write_timeout_ms` all
  `0` and no authorization or revocation bound, the userspace relay uses a
  plain bidirectional copy (see above): a failure there is reported with an
  unknown direction, the bytes moved by the copy itself are reported as zero
  (an inspected prefix forwarded before the copy is still counted), and the
  missing-`close_notify` normalization above does not apply.
- **A short half-close cap next to long timeouts.** The userspace relay picks
  its watchdog tick from the half-close cap as well as the idle and backend
  timeouts; the kTLS relay picks it from the idle and backend timeouts only.
  During a kTLS half-close drain, if the idle timeout or the remaining
  direction's backend timeout is active, the cap is checked on that tick (every
  5 s when those bounds are all 30 s or more); only when neither is active is
  the cap timed directly. So with a cap under 30 s next to 30 s-or-longer
  timeouts, a half-closed kTLS connection can outlive the cap by a few seconds
  and finish normally where the userspace relay would have timed it out.

One deliberate difference remains inside `backend_write_timeout_ms`, and it is
about *when the watermark disarms*, not about the timer's meaning or its
attribution (issue #5588). A handed-off kTLS connection splices to a file
descriptor and disarms on hand-off. The buffered fallback writes through
`tokio-rustls`, which can accept plaintext and retain the ciphertext, so it
disarms only once the flush completes and keeps the deadline armed across the
half-close. The buffered path therefore covers a window the spliced path does
not have: bytes accepted by the writer but not yet on the wire. See
"TCP Backend Timeouts" above.

SNI is the one value with no shared source: the buffered path reads
`ServerConnection::server_name()`, while `UnbufferedServerConnection` exposes no
equivalent accessor, so the kTLS path re-parses the peeked ClientHello. Ferrum's
SNI validator is deliberately stricter than the `DnsName` rules rustls applies
to a received SNI — it refuses underscore labels and a trailing root dot, both
of which rustls accepts — so a ClientHello whose `server_name` extension is
present but not representable here would report no SNI where the buffered path
reports a hostname. Rather than let the two paths disagree, those connections
**decline the handoff** (before the socket is touched) and take the buffered
accept, which reports rustls's own value. Every handed-off connection therefore
observes the same SNI the userspace relay would have.

### TLS close handshake on a spliced connection

Both halves of the TLS shutdown are handled explicitly, because a kernel-owned
record layer changes how each one surfaces.

**Receive.** A kTLS receive side returns `EINVAL` from `splice(2)` for *any*
non-application record and **leaves that record queued** — `EINVAL` is not a
synonym for `close_notify`. It also covers fatal alerts, other warning alerts,
renegotiation handshake records, and ChangeCipherSpec, and `splice(2)` can
return `EINVAL` for reasons unrelated to TLS. The client-leg splice loop
therefore reads the pending record back with the `SOL_TLS` /
`TLS_GET_RECORD_TYPE` `recvmsg(2)` ancillary contract and classifies it
(`src/proxy/ktls_record.rs`). Only an **authenticated TLS 1.2 warning-level
`close_notify`** — the kernel delivers a record only after its AEAD tag
verifies, so it cannot be spoofed into an established session — is treated as a
clean EOF, and only then is the close not reported as a relay failure or
charged to the backend circuit breaker. A fatal alert, any other alert, an
unexpected control record, a malformed (non-two-byte) alert body, and an
unrelated `EINVAL` all remain attributed relay errors.

**A bare FIN is a truncation, not an EOF.** Because the kernel record layer
delivers `close_notify` as a queued alert record, a kTLS receive side that
reaches a plain zero-byte `splice(2)` — or a zero-byte `recvmsg(2)` while
resolving an `EINVAL` — has seen the peer stop writing with *nothing
authenticated* saying the stream ended. That is RFC 5246 §7.2.1 truncation, so
both paths return an attributed `ClientToBackend` / read failure instead of a
clean relay close. Only the classified warning-level `close_notify` produces
the clean outcome.

**Transmit.** A graceful backend EOF is propagated to the client as exactly one
TLS 1.2 warning `close_notify`, emitted through kTLS TX with the matching
`TLS_SET_RECORD_TYPE` `sendmsg(2)` ancillary message **after** the last
application byte and **before** the raw `shutdown(SHUT_WR)`. Without it a
conformant TLS client sees a truncated session rather than a clean close. Only
a `sendmsg(2)` that reports **exactly** the two alert bytes counts as an
emitted `close_notify`; a zero-length, short, or oversized result is an
explicit error and becomes an attributed backend-to-client write failure rather
than being accepted as a completed shutdown. The send is non-blocking and
bounded (250 ms): a peer that stopped reading cannot wedge teardown. The raw
half-close still follows even when the alert could not be delivered, while the
transaction remains observably failed instead of reporting a clean TLS close.
Because this write targets the client socket, the failure is neutral for the
backend circuit breaker; a client that resets or stops accepting the final
alert cannot make a healthy backend accumulate connection failures.
Half-close semantics are
preserved in both directions — receiving the client's `close_notify` half-closes
only the client→backend direction, so the backend's remaining response bytes
still reach the client and the reciprocal `close_notify` is sent after they
drain.

The io_uring splice path is not used for kTLS connections.

Secret material never leaves `Zeroizing` buffers, is never logged, and the
`KernelConnection` handle rustls returns alongside the secrets is dropped
immediately (it exists only for TLS 1.3 KeyUpdate and client-side session
tickets, neither of which applies here).

### Traffic-key confidentiality budget

rustls normally counts the messages each traffic key protects and refuses to
continue past the negotiated suite's `CipherSuiteCommon::confidentiality_limit`.
`dangerous_into_kernel_connection` ends that accounting: rustls's own `kernel`
module states that a `KernelConnection` cannot track it and that aborting before
the limit becomes the caller's responsibility. In the pinned providers
(`rustls 0.23.45`, aws-lc-rs and ring alike) the TLS 1.2 AES-GCM suites carry
`confidentiality_limit: 1 << 24` and ChaCha20-Poly1305 carries `u64::MAX`.

Ferrum does not hand finite-limit suites to kTLS. Linux does not expose a
race-free bound for TLS records admitted before a post-accept `SO_RCVBUF` pin:
`FIONREAD` reports only the contiguous readable prefix and can omit
out-of-order skbs already charged to the old, autotuned receive window. An
attacker could reveal those bytes after the pin and exceed the record count
precharged for one nonblocking receive.

Both TLS 1.2 AES-GCM families are therefore removed from kTLS ClientHello
eligibility before the handshake reads the socket. Those connections continue
through the ordinary buffered rustls relay, which retains rustls's own traffic
key accounting and preserves TLS functionality. This deliberately trades
AES-GCM splice acceleration for a sound confidentiality bound.

ChaCha20-Poly1305 has rustls's unlimited (`u64::MAX`) confidentiality posture,
so it remains eligible for kTLS, builds no confidentiality guard, and retains
normal receive autotuning. The defensive budget machinery in
`src/proxy/ktls_confidentiality.rs` remains fail-closed if a future caller ever
presents a finite-limit suite, but it is not a basis for making AES-GCM eligible.

`bidirectional_copy` is not a legal relay for a kTLS client leg (it enforces
neither the close handshake nor this budget), so the unreachable
kTLS-client-to-TLS-backend combination now fails closed rather than relaying.

### Ancillary-message safety

Every `msg_control` buffer in `src/proxy/ktls_record.rs` is an
`AlignedCmsgBuf`, whose storage is overlaid with a real `libc::cmsghdr` so it
carries that type's alignment. `CMSG_FIRSTHDR` / `CMSG_NXTHDR` hand back
`*mut cmsghdr` pointers into that storage and both the writer and the reader
dereference them, so a bare `[u8; N]` (alignment 1) would be undefined
behaviour irrespective of how a given stack frame happens to be laid out. Each
`CMSG_DATA` read is additionally gated on the header having declared at least
`CMSG_LEN(1)`, the control-buffer walk is clamped to the gateway's own
capacity, `MSG_CTRUNC` is an error rather than a guess, and a platform whose
`CMSG_SPACE(1)` does not fit the inline capacity fails closed instead of
truncating.

### Hosted live-kernel coverage

Because the whole point of issue #3619 is that the handoff had been *inert*,
classifier unit tests are not accepted as evidence on their own. The required
`Unit Tests` job runs `proxy::ktls_live_kernel_tests` on the GitHub-hosted
Linux runner's real kernel with `FERRUM_KTLS_LIVE_REQUIRED=1`, which proves, on
every pull request:

1. a real rustls TLS 1.2 ChaCha20-Poly1305 client reaches
   `KtlsAcceptOutcome::Installed` — the kernel actually took the keys — and an
   AES-GCM-only offer is refused with the socket still pristine (folded into
   the same test so the required pass count stays three);
2. application bytes relay both ways through `splice(2)`, i.e. the kernel is
   really decrypting on read and encrypting on write;
3. an authenticated `close_notify` is a clean EOF that half-closes the backend
   leg;
4. the clean backend EOF that follows produces the **reciprocal**
   `close_notify`, so the client's own rustls session closes cleanly instead of
   reporting a truncation;
5. a bare TCP FIN with no alert behind it is an attributed client→backend read
   failure; and
6. a record the kernel cannot authenticate ends the relay with an attributed
   failure and never with an EOF; and
7. the handed-off ChaCha20-Poly1305 session carries rustls's unlimited
   confidentiality posture (`u64::MAX`): no per-direction guard is built and no
   receive window is pinned.

Case 7 (and the AES refusal in case 1) is asserted inside case 1's test rather
than as a fourth test, so the required live gate's expected pass count stays at
three.

The tests are `#[ignore]`d by default and pin their throwaway TLS 1.2 install
client and server to ChaCha20-Poly1305 — the only cipher family production still
hands off — so the hosted kernel gate needs that kTLS family (Linux 5.11+). The
AES refusal coverage uses a separate AES-128-GCM-only offer set and never
requires AES kTLS support. `FERRUM_KTLS_LIVE_REQUIRED=1` turns an unavailable
ChaCha20-Poly1305 capability into a failure rather than a skip, and the CI step
also fails on any `SKIP:` line or on a pass count other than three — so a green
required check cannot mean "the live path did not run".

Because that gate stands entirely on the per-cipher capability probe, the probe
has to be asking the kernel the right question. `setsockopt(SOL_TLS, TLS_TX)`
is accepted only when `optlen` is **exactly** the cipher's
`tls12_crypto_info_*` size, and ChaCha20-Poly1305's `salt` member is
zero-length (`TLS_CIPHER_CHACHA20_POLY1305_SALT_SIZE == 0`), making that struct
56 bytes rather than the 60 an AES-shaped 4-byte salt would produce. A struct
of the wrong length is refused with `EINVAL` on every kernel and reads back
indistinguishably from "this kernel has no ChaCha20-Poly1305 kTLS". Two things
keep that from recurring silently: `socket_opts::ktls` pins all three struct
sizes and `rec_seq` offsets to `libc`'s UAPI definitions with compile-time
assertions, so a layout regression fails the build; and the availability probe
records each cipher's install `errno`, which
`ktls::ktls_availability_diagnostic()` reports in the live gate's failure
message instead of a bare `chacha20=false`.

Residual, covered only by the deterministic unit suite: peer-originated fatal
alerts and non-`close_notify` warning alerts are classified by
`classify_ktls_control_record`, because rustls exposes no API for emitting an
arbitrary alert mid-session. The live half of that contract is case 6 above.

## Per-source admission

Both stream listeners bound how much of a listener one source IP may hold, independently of the listener-wide budgets (`FERRUM_UDP_MAX_SESSIONS`, the overload thresholds). Without this bound a single many-source-port or spoofed-source client fills a listener's whole budget alone and takes the listener down for every other client.

| Variable | Default | Enforced |
|----------|---------|----------|
| `FERRUM_TCP_MAX_CONNECTIONS_PER_IP` | `256` | In the TCP accept path, **before** the frontend TLS handshake |
| `FERRUM_UDP_MAX_SESSIONS_PER_IP` | `1024` | At UDP/DTLS session-slot reservation, and at frontend-DTLS ClientHello admission |

`0` means unlimited for either variable.

**TCP ordering.** The bound is applied as soon as the connection's effective client IP is known and **before** `handle_tcp_connection` runs, so a refused connection reaches no frontend TLS handshake, no `on_stream_connect` plugin chain, and no backend dial — the socket is closed at accept. This is the gap the opt-in `tcp_connection_throttle` plugin cannot close: its `on_stream_connect` hook runs *after* the handshake on TLS-terminating proxies, so it can never bound concurrent pre-handshake state from one source. The plugin remains available and unchanged for policy-level throttling on top of this bound.

**UDP/DTLS ordering.** The per-source bound shares one admission point and one release path with the listener-wide `FERRUM_UDP_MAX_SESSIONS` bound, so neither slot can be taken without the other and neither can leak. The session's slot is released exactly once with its other per-session guards on idle expiry, authorization-lifetime expiry, backend teardown, and listener shutdown.

**Frontend-DTLS ordering.** A terminating DTLS peer occupies gateway state *before* a session exists: the demuxer allocates a per-peer entry on the peer's first ClientHello, holds it for up to `FERRUM_FRONTEND_TLS_HANDSHAKE_TIMEOUT_SECONDS`, and only then delivers an accepted connection. `FERRUM_UDP_MAX_SESSIONS_PER_IP` is therefore taken a second time, on the ClientHello admission path in the demux loop — before any per-peer channel or task allocation, and before the listener-wide `FERRUM_UDP_MAX_SESSIONS` reservation, so a refusal unwinds nothing. Without it one source can fill the entire pre-handshake table with unauthenticated ClientHellos and deny DTLS service to every other client, because the session-level bound above is downstream of that exposure.

The pre-handshake slot and the session slot come from the **same** gateway-wide counter, and the demuxer releases its slot the moment the accepted connection is handed to the accept loop, where the session reservation takes over. An established DTLS session therefore counts once against its source's budget, not twice, and a source's total (handshakes in flight plus established sessions) never exceeds the configured limit. On every other exit path — refused handshake, handshake timeout, socket fault, listener shutdown — the slot is released by the driver task's guard.

**Effective source.** Both bounds key on the *effective* client IP, never the raw socket peer alone:

- TCP: the forwarded source address when an inbound PROXY-protocol header was accepted from a peer in `FERRUM_TRUSTED_PROXIES`, otherwise the canonicalized socket peer.
- UDP/DTLS: the authenticated forwarded client when a datagram client-address envelope was accepted, otherwise the socket peer.

A trusted L4 load balancer in front of the gateway is therefore not collapsed into a single source. IPv4-mapped IPv6 peers are folded to one canonical representation, so a dual-stack listener cannot be used to double a source's budget.

**Observability.** Each listener keeps a fixed-cardinality rejection counter and emits a rate-limited warning naming the proxy, the listen port, and the limit — the TCP and UDP session paths on the first refusal and every 100th, the frontend-DTLS ClientHello path at most once per rate-limit window with the refusals it withheld. Client addresses are deliberately never logged or used as a metric label on these paths.

## UDP Session Management

UDP is connectionless, so the gateway tracks sessions by client source address (`SocketAddr`). Each unique client gets a dedicated backend socket for reply routing.

- **Session creation**: First datagram from a new client creates a session
- **Threads**: In serving modes a plain-UDP listener receives on one thread of the relay shard pool (`ferrum-relay-N`, sized by `FERRUM_WORKER_THREADS`), and its sessions are spread over all threads of that pool. A session stays on its thread until it ends. Plugin hooks of these sessions run there too. Listeners that terminate DTLS run on the main runtime.
- **Session cleanup**: Background task runs every `FERRUM_UDP_CLEANUP_INTERVAL_SECONDS` (default 10s), removing sessions idle longer than `udp_idle_timeout_seconds` and sessions whose [target is withdrawn](#when-a-sessions-target-is-withdrawn). Idle activity and session `duration_ms` use a coarse process-monotonic clock (~100 ms resolution), not UTC/`SystemTime`, so NTP or administrator wall-clock corrections neither freeze nor prematurely expire sessions. Human-readable connect/disconnect timestamps remain civil-clock values and may diverge from `duration_ms` after a clock step. The idle watermark advances only for **policy-admitted** application datagrams that are successfully forwarded client→backend or delivered backend→client (plain UDP and frontend-DTLS, including both plain and DTLS backends). Decrypted receives that `on_udp_datagram` plugins drop (for example `udp_rate_limiting`) do **not** refresh the watermark, so rejected traffic cannot retain sessions, relay tasks, sockets, or `FERRUM_UDP_MAX_SESSIONS` slots indefinitely. DTLS handshake/control remains on the crypto stack before the application relay and is unaffected.
- **Authorization lifetime (authenticated sessions only)**: A UDP/DTLS listener runs the full `on_stream_connect` admission chain, so a session can admit a gateway Consumer or an external identity together with that credential's own expiry. `on_stream_connect` runs **once**, at admission, and is never repeated, so an admitted session is bounded by the earliest of that credential's authoritative deadline and the finite `FERRUM_AUTHENTICATED_STREAM_MAX_LIFETIME_SECONDS` maximum. For plain UDP the maximum is anchored at **first-datagram session admission** — before the epoch resolve, the mesh egress decision, and the admission chain — so slow admission work consumes the session's own lifetime rather than extending it. Every awaitable post-admission setup stage runs under that bound (the first-datagram `on_udp_datagram` policy hooks, DNS resolution, the backend bind/connect, the backend DTLS handshake), and the plan is re-read before the session is committed: before any backend success is recorded, before the session map insert, before the reply task exists, and before the first backend send. Both directions are then enforced — the client→backend forward (the non-blocking inline admission, `last_client` fast path, the bounded hook-ingress worker, and the bounded per-session backend-send writer, which re-checks the plan at the commit after queueing) and the backend reply task. Relayed datagrams never refresh the deadline. Terminating frontend DTLS application replies complete only after the produced ciphertext datagrams are accepted by the UDP socket: the per-client driver owns every pending application `send_to` against the same absolute plan, drops that wait on expiry or cancellation (exact-deadline ties fail closed), and never flushes expired or cancelled queued application replies on shutdown. Enqueue into the DTLS driver is not a wire commit. At expiry the session's generation is marked expired before any cache or map reuse, only that exact generation is removed, sockets/tasks/channels are closed (cancelling an in-flight datagram hook), and the overload connection guard plus the listener's active-session slot are released exactly once. A setup-phase expiry releases a claimed HALF_OPEN circuit-breaker probe slot **neutrally**, so no backend is scored. The disconnect summary reports a client-side, backend-health-neutral decision carrying only the bounded `authorization.termination_reason` class (`credential_expired` or `authenticated_stream_max_lifetime`) — never an identity, credential, certificate field, expiry instant, or source address — and the same class increments the fixed-cardinality `authorization_lifetime` counters under the `stream_udp` family. **Unauthenticated UDP sessions are unaffected**: no principal was admitted, so no plan exists, no clock is read on the datagram path, and behavior is unchanged. See [stream_authorization_lifetime.md](stream_authorization_lifetime.md).
- **Max sessions**: Limit of `FERRUM_UDP_MAX_SESSIONS` (default 10,000) concurrent sessions per proxy to prevent resource exhaustion
- **Adaptive batching**: When `FERRUM_ADAPTIVE_BATCH_LIMIT_ENABLED=true` (default), the per-proxy recv drain limit moves across fixed internal tiers (64 / 256 / 2000 / 6000 datagrams) by observed per-proxy traffic via an EWMA — independent of `FERRUM_ADAPTIVE_BATCH_LIMIT_DEFAULT`, which only sets the limit used when adaptation is disabled or before a proxy's first sample. TCP/WebSocket tunnel copy buffers similarly adapt between `FERRUM_ADAPTIVE_BUFFER_MIN_SIZE` (8 KiB) and `FERRUM_ADAPTIVE_BUFFER_MAX_SIZE` (256 KiB, or 64 KiB for TCP relays and HTTP/1.1 WebSocket tunnels with TLS on both sides unless the minimum is higher) when `FERRUM_ADAPTIVE_BUFFER_ENABLED=true`. See [configuration.md](configuration.md) for the full `FERRUM_ADAPTIVE_*` set.
- **Reply routing**: Each session spawns a receiver task that forwards backend replies back to the correct client
- **Datagram hook concurrency / backpressure**: When any plugin opts into `on_udp_datagram`, each established session gets one bounded client→backend ingress worker (not one task per datagram). The shared listener recv/drain loop only enqueues onto that per-session FIFO and never awaits potentially I/O-bound hooks (for example Redis-backed `udp_rate_limiting` or `fault_injection` delays). Per-session ordering is preserved. Queue depth is capped at 256 datagrams and retained payload is capped at 256 KiB per session, with an additional 16 MiB retained-payload cap across the listener; both byte budgets remain charged while a dequeued payload is held by an in-flight hook/forward future, so one slow hook per session cannot escape the aggregate limit. Overload **fails closed** by dropping the datagram (it is never forwarded without running required hooks). Drops increment the listener's internal `hook_ingress_drops` counter (listener-local accounting, not an exported metric) and emit a rate-limited warning (first drop, then every 100th) without per-client label cardinality. Session stop/expiry wakes an idle worker by dropping the ingress sender, cancels an in-flight hook through a dedicated notification, and drains any residual queue without running hooks or forwarding. It also re-checks stop/expired after each receive and after the hook await so a late plugin return cannot forward into an expired session. Sessions without datagram hooks keep the inline forward path. Backend→client hooks remain on the existing per-session reply task.
- **Backend send isolation / backpressure**: The shared listener receive/drain loop never awaits a backend send for an established session (issue #5045). An uncongested plain-UDP datagram keeps the borrowed, allocation-free fast path — one `try_send` straight out of the receive buffer, with no `Bytes` copy, no channel, and no task handoff. When the connected backend socket answers `WouldBlock` (a full LOCAL socket buffer, which is what tokio documents for `try_send`; a slow UDP application does not itself create transport backpressure) the datagram is handed to a bounded per-session backend-send writer, and every later datagram for that session queues behind it until the writer drains, so a datagram that arrived later can never overtake one already waiting. **DTLS origination always goes through that writer**: `DtlsConnection::send` completes only after the driver task has encrypted the plaintext and the socket has accepted every resulting ciphertext datagram, so leaving it inline made one session's driver scheduling a listener-wide dependency. An enqueue is deliberately **not** a wire commit — `datagrams_out` / `bytes_out` / per-session `bytes_sent` and the idle-activity stamp move only after the send settles, and the amplification response budget is accrued exactly once per client datagram (before the attempt that could emit it, never twice when a fast-path attempt hit `WouldBlock` and was requeued). The writer holds at most 64 datagrams and 256 KiB per session, with an additional 16 MiB retained-payload cap across the listener; both budgets stay charged until a dequeued datagram's send settles. Over-budget datagrams and datagrams for a session already being retired are tail-dropped, increment the listener's internal `egress_queue_drops` counter, and emit a rate-limited warning (first drop, then every 100th) with no per-client label cardinality. The internal `egress_handoffs` and `egress_send_errors` counters separate real local socket pressure from queue drops and from backend send failures; like every listener-local UDP counter they are not exported as Prometheus or admin metrics (operators see the outcome through the rate-limited warnings and the stream transaction summaries). Because a queued datagram commits later than the listener first saw it, destination ownership and NodeWaypoint source attribution are revalidated at the ACTUAL commit, and the authorization-lifetime gate runs both at admission and at the commit. Session stop/expiry closes the writer through the same `close_hook_ingress` call every teardown site already makes, sends nothing that is still queued, and drains residual item/byte accounting exactly once; a late datagram cannot respawn a writer for a retired session. Sessions with `on_udp_datagram` hooks are unchanged — they were already isolated by their per-session ingress worker (previous bullet), which still awaits its own forward.
- **Reply send buffers (Linux)**: Each plain-UDP session keeps a `sendmmsg` fallback batch and an optional GSO accumulator. `sendmmsg` slot buffers are allocated lazily at a 2 KiB preferred size (`SEND_MMSG_SLOT_SIZE`) instead of eagerly reserving `64 × 65535` (~4.2 MiB) per session. Datagrams larger than the slot size — including the full valid UDP maximum — use the existing pktinfo-aware direct-send path; GSO same-size batching and sendmmsg fallback remain unchanged for ordinary traffic.
- **Warnings for refused and failed sessions**: These events can repeat with every new client address, so each listener writes at most one record per second for each kind: a session that could not be set up or whose first datagram could not be forwarded, a session refused by an open circuit breaker, a datagram or DTLS session that mesh `REGISTRY_ONLY` refused, an error on the listening socket, and a reply that could not be sent to its client (Linux). A DTLS listener also does this for a datagram over `FERRUM_DTLS_MAX_PLAINTEXT_BYTES` and for a failed handshake, with one record per second for each cause: an unusable first packet, a first reply that could not be sent, a client certificate, and a timeout. The first event is logged at once. Every record has the listener's running total for its kind (`failures`, `rejections`, `drops`, or `errors`; `timed_out` for a DTLS handshake that reached its time limit) and `suppressed`, the number of events since the previous record that were not logged. The names in a record describe the one event that was logged. For a view of every event, use the stream transaction summaries (failed setups and open breakers) and `ferrum_mesh_outbound_registry_stream_decisions_total` (`REGISTRY_ONLY`).
- **Response amplification guard**: When `udp_max_response_amplification_factor` is set, every backend→client datagram **charges** a session-level remaining payload-byte budget. Each admitted client request **accrues** `request_payload_size × factor` onto that budget (saturating addition, capped at 16× a single request's budget) instead of resetting it, so a reply in flight for request *N* is charged against *N*'s budget rather than a later, smaller request's, while a session's aggregate outbound bytes stay bounded by `factor ×` its aggregate inbound bytes. Several replies that are each under a single request's product still fail closed once their **sum** exceeds the remaining budget. A legal zero-length request gets an explicit one-byte reply allowance instead of an unusable zero budget; positive-length requests receive no floor or extra allowance. A zero-length response still consumes one unit of remaining budget so a finite factor cannot admit an unbounded packet count; nonempty responses charge their payload size exactly. The budget lives on the UDP session (not the selected backend), so weighted multi-backend selection cannot reset or multiply it. Negative, non-finite, and factors above 1024 are rejected at config admission. The guard is on by DEFAULT on every configuration source — file mode, database mode, the admin API, CP→DP distribution, mesh materialization, and Gateway API `UDPRoute` translation all normalize an unset factor to `8.0` in `Proxy::normalize_fields()`, so a UDP proxy is never an open reflector because of who authored it. `0` is the explicit operator opt-out meaning unlimited; it is accepted only on `udp`/`dtls` proxies, and the affected listener emits a startup warning naming its `proxy_id` and `listen_port` (`ferrum-edge validate` exits before listener bind, so it does not surface that warning). A Gateway API dual-acknowledged `mode: Unlimited` override is materialized as the same `0` sentinel.
- **Reply-source selection (`FERRUM_UDP_PKTINFO_ENABLED=auto`, Linux)**: On wildcard / multi-homed binds, `IP_PKTINFO` / `IPV6_PKTINFO` captures the per-datagram local destination address (and interface index) on recv and reuses it as the reply source on send. This saves one kernel routing lookup per `sendmsg` flush (combined with `UDP_SEGMENT`/GSO in a single cmsg buffer) and ensures replies exit the same interface the client targeted — important for NAT-sensitive middleboxes, anycast, and scoped IPv6 (link-local `fe80::/10`, where the ifindex is required to disambiguate the source zone). The captured address is stored per-session via `OnceLock` on the first datagram that exposes pktinfo; subsequent datagrams reuse it lock-free. When pktinfo is active, the recv loop uses `readable() + recvmmsg` instead of `recv_from`, so the first datagram of each wakeup also surfaces cmsg — one-shot UDP flows (e.g. DNS) get the correct reply source even when the drain loop never fires.

The finite budget starts at **zero**, including on session creation. Each
policy-admitted request earns credit exactly once, immediately before its backend
send, for both plain UDP and terminating DTLS. With remaining credit `R` and new
request allowance `B`, publication sets `R = max(R, min(R + B, 16 × B))`, using
saturating arithmetic. A smaller request never removes existing credit, but may
earn no additional credit when the current balance already exceeds its cap.

Credit stays live until charged or the session expires. Fully consuming an
exchange's allowance leaves zero credit: a subsequent 100-byte request at factor
8 permits at most 800 reply bytes, so a 900-byte reply or the third of three
300-byte replies is dropped. Two requests admitted before their replies can both
contribute to the balance. UDP has no generic transaction-completion marker;
receiving a short reply does not prove that all replies have arrived, so unused
credit is retained within the cap rather than retired after the first reply.

The aggregate guarantee is relative to earned credit: for any interval, response
charges cannot exceed its opening balance plus the allowances earned during that
interval. From session creation, or from a fully exhausted balance, that is at
most `factor × inbound payload bytes`, plus the explicit one-unit allowance for
each empty request. An arbitrary interval containing delayed replies must include
their previously earned opening credit; it cannot be bounded by new input alone.

### When a session's target is withdrawn

A session relays to the one target that was selected when it opened. Every
`FERRUM_UDP_CLEANUP_INTERVAL_SECONDS`, each session of a UDP or DTLS proxy is
checked against the currently published configuration and load-balancer targets,
and it ends when its route no longer uses that target:

| Change | The session ends | `udp.termination_reason` |
| --- | --- | --- |
| A reload removes the target from the route's upstream, or points the route at another upstream, `backend_host`, or `backend_port` that is not the target | On the next check | `route_withdrawn` |
| Service discovery leaves the target out of the upstream, or its targets are withdrawn as [stale](configuration.md#bounded-staleness-and-expiry-policy) | After 60 seconds of continuous absence | `target_withdrawn` |
| The target is still listed but now needs [another transport](#targets-that-need-another-transport), whether a reload or service discovery changed it | On the next check | `target_transport_changed` |
| A reload changes the route's `dns_override` | On the next check | `route_target_pin_changed` |

The rules, and the 60 seconds, are those of
[CONNECT-UDP tunnels](http3.md#when-a-destination-is-withdrawn): a target that
returns in time keeps its sessions, and a reload that does not change the
upstream or the route neither shortens nor extends the wait. A reload that
changes the upstream's own `targets` or `service_discovery` block drops the
discovered targets until discovery answers again, and a session to a discovered
target can end in that window. A reload that removes the proxy still stops its
listener, and with it every session, without waiting for the check.

Load-balancer health, passive ejection, and SRV priority never end a session.
They only choose the target of new ones.

The client's next datagram opens a new session on a current target. On a
DTLS-terminating listener the client gets a `close_notify` alert and has to
handshake again. On a DTLS passthrough route the handshake is with the backend,
so the client has to handshake with the new one.

The disconnect summary reports `disconnect_cause: gateway_policy`, without a
`connection_error` or an `error_class`, because neither side failed, and names
the reason in the metadata key `udp.termination_reason`. Nothing is charged to
the circuit breaker or passive health. The log has a debug-level record with the
same reason.

These rules are for the proxies described above. Sessions of
[captured mesh UDP](#mesh-udp-capture-is-a-separate-datapath) keep their own.

### Mesh UDP capture is a separate datapath

Everything above describes a **configured** UDP proxy: an operator-declared
`listen_port`, an explicit backend, and sessions keyed by client source address.
Service-mesh UDP capture is a different entry point into the same session,
relay, overload, and idle-expiry machinery — there is no `listen_port` because
datagrams arrive transparently, and the destination is recovered per datagram
from the `IP_RECVORIGDSTADDR` cmsg (netfilter `TPROXY` delivers without rewriting
it, which is why capture cannot use the TCP `REDIRECT` model).

Captured sessions are keyed by `(client, original destination)` rather than by
client alone, and Ambient offers two capture **placements** with identical
downstream behaviour:

- **Per-pod-netns producer** (default) — rules and socket inside each enrolled
  pod's network namespace.
- **Host-network capture** (`FERRUM_MESH_CAPTURE_UDP_HOST_NETNS_ENABLED=true`,
  issue #3288) — one transparent socket in the mesh proxy's own namespace, with
  `mangle PREROUTING` rules scoped per enrolled pod's host-side interface and each
  datagram attributed to a pod by that interface plus its registered source
  address. The production datapath is live-gated by the required
  `ambient-host-udp-live` workflow (#3705): real TPROXY delivery, `IP_PKTINFO` /
  `IPV6_PKTINFO` ingress ifindex attribution, dual-stack original-destination
  recovery, transparent replies, multi-veth identity isolation, and exact
  Ferrum-owned cleanup under `FERRUM_LIVE_TESTS_REQUIRED=1`.

See [mesh.md](mesh.md) → "UDP TPROXY capture" and "Host-network UDP capture" for
the capture rules, identity model, fail-closed contract, and the mandatory
generation-bound cleanup/finalize workflow for changing placement or enabled
state. A direct placement flip is rejected.

## Kubernetes Gateway API (`TCPRoute` / `UDPRoute`)

Stream proxies can also be produced by the Kubernetes controller instead of
being written by hand. A Gateway API `TCPRoute` attached to a `protocol: TCP`
listener and a `UDPRoute` attached to a `protocol: UDP` listener each
materialize one stream proxy per rule on the Gateway listener port. Everything
on this page — session management, idle timeout, stream plugins, metrics —
applies unchanged to those generated proxies; the route only decides the listen
port and the backend.

The response amplification guard is always engaged for a generated `UDPRoute`
proxy. Ferrum projects a finite controller default of `8.0` unless a Ferrum
`UDPResponseAmplificationPolicy` (`gateway.ferrum.io/v1alpha1`) wins:

1. UDPRoute-targeted policy
2. Gateway listener (`sectionName`) policy
3. Gateway-targeted policy
4. `GatewayClass.spec.parametersRef` pointing at this CRD
5. Controller default `8.0`

A `sectionName` target names a listener on the Gateway's own `spec.listeners`,
so a listener contributed by a `ListenerSet` attached to that Gateway is
governed by the Gateway-wide policy (or the class default) and never by a
`sectionName` policy that merely shares its listener name.

Same attachment level uses GEP-713 oldest-wins (`creationTimestamp`, then
`{namespace}/{name}`). A Direct policy that loses any named target is
`Conflicted` and occupies none of its targets, so a later eligible policy can
still govern a remaining target. `GatewayClass.parametersRef` ignores a
conflicted Direct policy. Cross-namespace `targetRefs` require a `ReferenceGrant`
from `gateway.ferrum.io`/`UDPResponseAmplificationPolicy`. Invalid, zero,
negative, non-finite, or factors above 1024 never program the listener; the
route still materializes with the next valid precedence (ultimately the finite
default). Unlimited is available only with `mode: Unlimited` **and**
`acknowledgeUnsafeAmplification: true`. Deleting the policy returns the
listener to the finite default on the next reconcile without a process restart.
Any change to the effective factor restarts that physical UDP listener after
the candidate configuration is accepted. The old listener's shutdown fence
retires its sessions, and the replacement starts with a fresh session map. An
established source therefore cannot retain an unlimited or less restrictive
budget after a policy is tightened, invalidated, or deleted.

Ferrum materializes one physical UDP proxy per route/rule/`listen_port`. When
one `UDPRoute` attaches to distinct Gateways or listeners that share that port,
each surviving claim is resolved with the precedence above and then fail-closed
onto the proxy: a finite factor dominates Unlimited, the smallest finite factor
wins, and the proxy is unlimited only when every represented claim is explicitly
Unlimited. Input order and listener names do not change that boundary.

`UDPRoute.status.parents[].conditions` includes Ferrum
`UDPAmplificationProtection` (`FiniteDefault` / `FinitePolicy` /
`ExplicitUnlimited`) without echoing the numeric factor, and only for a parent
whose translator recorded that posture. An unprogrammed parent reports
`False` / `NotProgrammed` with a fixed message rather than inheriting
`FiniteDefault`. Shared-port sibling parents each receive that exact physical
protection, so a materialized parent is never `NotProgrammed` merely because
another parentRef sorted first. When one parentRef materializes on several UDP
listeners (different ports), that parent reports the conservative aggregate:
`ExplicitUnlimited` if any listener is unlimited, `FinitePolicy` only when every
listener uses a finite policy, and `FiniteDefault` when at least one uses the
controller default. A missing exact parent does not inherit another parentRef's
posture. Runtime accounting is the same accrued, capped budget described under
[UDP Session Management](#udp-session-management).

For a `UDPRoute` the rule's `backendRefs` is a weighted **set**. A single
serviceable leg becomes a direct backend
(`<service>.<namespace>.svc.<cluster-domain>:<port>`); two or more
non-zero-weight legs become a generated Ferrum upstream whose target weights are
the declared Gateway API weights, so ordinary weighted round-robin selection
applies. Selection happens **once per UDP session** (the client 5-tuple keyed
above), not per datagram, so distribution converges over sessions. A leg whose
`Service` is missing keeps its weight but points at an unresolvable target, so
its share of sessions is dropped rather than handed to the healthy legs.

Route admission is strict and fail closed (required `spec.rules` and
`rules[].backendRefs` arrays with at least one entry each, required numeric
`backendRefs[].port` on every entry, core `Service` backends only,
`ReferenceGrant` for cross-namespace backends, no cross-namespace `parentRefs`,
at most one *supported* rule per `UDPRoute`, ownership of each listen port by
the oldest UDPRoute (`creationTimestamp`, then `{namespace}/{name}`) whichever
listener of the serving namespace declares it, and no listener at all
for a declared Gateway parent that matches nothing or lost every claimed
listener). Every `UDPRoute` requires a concrete attached Gateway UDP listener:
a route with no `parentRefs`, or whose `parentRefs` name only non-Gateway
parents (a GAMMA `Service` parent or a mistyped `kind`), opens nothing. Present
but malformed or explicitly empty `parentRefs` fail closed too. Ferrum
implements no non-Gateway `UDPRoute` parent, and treating the backend port as a
listener would create an unannounced north-south bind. The historical
backend-port fallback remains only for genuinely parentless
`TCPRoute`/`TLSRoute` inputs. A TCPRoute or TLSRoute carrying only a
non-Gateway parent (including a GAMMA `Service` parent) also opens nothing:
Ferrum implements no such L4 parent, and treating the declaration as absent
would create the same unannounced listener.
Port ownership suppresses **effective traffic** only: both
otherwise-valid `UDPRoute`s stay `Accepted=True` (attached), the oldest alone
is `Programmed`/effective, the shadowed newer route reports
`Programmed=False` with conflict evidence, and listener `attachedRoutes`
counts every accepted attached route — including a non-effective newer one. A
multi-rule `UDPRoute` is valid under the upstream CRD but has no
representable aggregate here, so it is refused as `Accepted=False` /
`UnsupportedValue` on `spec.rules` rather than resolved by listener bind order.
Missing/empty/non-array `rules` or `backendRefs` reject as `Invalid`.
See [gateway_api_conformance.md](gateway_api_conformance.md) for the full field
table, the exact support boundary, and the evidence that gates `UDPRoute` — CI
Unit Tests for translation/status plus a live UDP data-path integration suite
that serves a translated route through this page's UDP runtime (`TCPRoute` and
`TLSRoute` retain Ferrum live black-box coverage).

## Compatible Plugins

Each plugin declares which protocols it supports via `supported_protocols()`. Only plugins that declare `Tcp` or `Udp` support are invoked for stream connections — the gateway automatically skips HTTP-specific plugins (auth, CORS, body transformer, request/response transformer, etc.).

| Plugin | Hook | Description |
|--------|------|-------------|
| `ip_restriction` | `on_stream_connect` | Block new connections/sessions from denied IPs (admission-only; see notes) |
| `mtls_auth` | `on_stream_connect` | Map TCP+TLS or UDP+DTLS client certificates to Consumers |
| `access_control` | `on_stream_connect` | Consumer allow/deny after a stream auth plugin identifies the caller |
| `geo_restriction` | `on_stream_connect` | Allow/deny new connections/sessions by client country |
| `waf` | `on_stream_connect` (first bytes) + `on_udp_datagram` | Signature inspection of the first TCP bytes (decrypted on TLS-terminating listeners) and of UDP/DTLS datagrams when a `stream` block is configured; see [docs/waf.md](waf.md#stream-tcpudp-inspection) |
| `fault_injection` | `on_stream_connect` + `on_udp_datagram` | Inject delay/abort faults into TCP connections and client→backend datagrams |
| `tcp_connection_throttle` | `on_stream_connect` + connection permit | Cap process-local active TCP/TCP+TLS connections per Consumer, else canonical client IP. UDP/DTLS attachment is rejected; each replica enforces an independent limit |
| `rate_limiting` | `on_stream_connect` | Connection/session rate limiting; consumer-aware when a stream identity exists |
| `udp_rate_limiting` | `on_udp_datagram` | Per-datagram rate limiting on UDP/DTLS proxies (see notes) |
| `correlation_id` | `on_stream_connect` | Assign request ID to private connection state and terminal metadata |
| `stdout_logging` | `on_stream_disconnect` | Log connection summary as JSON |
| `http_logging` | `on_stream_disconnect` | Send connection summary to HTTP endpoint |
| `tcp_logging` | `on_stream_disconnect` | Send connection summary to TCP/TLS endpoint |
| `udp_logging`, `kafka_logging`, `loki_logging`, `statsd_logging`, `ws_logging` | `on_stream_disconnect` | Ship the connection summary to the plugin's sink |
| `transaction_debugger` | `on_stream_disconnect` | Log detailed connection debug info |
| `prometheus_metrics` | `on_stream_disconnect` | Record connection metrics |
| `otel_tracing` | `on_stream_disconnect` | Emit trace span for connection |
| `api_chargeback` | `on_stream_disconnect` | Record per-Consumer usage for a stream connection |
| `proxy_alerts` | `on_stream_disconnect` | Evaluate alert conditions against the connection summary |

See [docs/plugin_execution_order.md](plugin_execution_order.md) for the full per-plugin protocol matrix.

Notes:
- `ip_restriction` is admission-only on stream proxies: `on_stream_connect` runs once per TCP/TLS connection or UDP/DTLS session and is never repeated. A reload that adds a client to `deny` (or removes it from `allow`) rejects that client's new connections and sessions, but an established session keeps relaying until it closes on its own, idles out, or the process restarts. Sessions admitted only by IP policy are unauthenticated, so the authenticated-stream lifetime bound does not apply to them. See [docs/plugins.md](plugins.md#ip_restriction).
- `tcp_connection_throttle` is TCP/TCP+TLS-only. Explicit proxy/proxy-group attachment to any other protocol fails configuration admission and plugin-cache validation instead of silently claiming protection. A global policy with a nonempty effective target set must cover at least one TCP/TCP+TLS proxy; mixed global scope is applied only to its TCP-family listeners. In particular, it does not protect UDP/DTLS; use `udp_rate_limiting` for datagram/session admission. Its counters are process-local, so a replicated deployment's aggregate allowance can reach the configured limit per replica.
- `udp_rate_limiting` runs on every UDP/DTLS **application** datagram (`on_udp_datagram`) — by default in both directions (`direction` selects one). On DTLS passthrough every wire record — handshake, retransmits, and alerts included — reaches the hook and counts; on a DTLS-terminating frontend handshake records are consumed by the DTLS stack first and never reach it. HTTP/3 CONNECT-UDP tunnels and HBONE UDP relays never reach the hook. A proxy/proxy-group attachment to a TCP or HTTP-family proxy is refused at admission. An established session whose proxy's datagram-hook policy changes on reload is ended so its next datagram is re-admitted under the current policy. Steady-path capacity admission uses an atomic resident-entry count coordinated with insert/remove — it does not call `DashMap::len()` or lock every state shard per packet (local and Redis-fallback). On the plain-UDP frontend path, client→backend hooks for established sessions run on the per-session ingress worker described under [UDP Session Management](#udp-session-management) so a slow Redis round-trip for one client cannot stall the shared recv loop for every other session. See [docs/plugins.md](plugins.md#udp_rate_limiting).
- `access_control` applies to both TCP and UDP stream proxies. For TCP+TLS and UDP+DTLS, pair with `mtls_auth` for certificate-based consumer identification → ACL group/username authorization.
- `mtls_auth` applies to both TCP+TLS and UDP+DTLS stream proxies. It only activates when the listener is configured with `frontend_tls: true` and a client certificate is presented during the TLS/DTLS handshake.

## Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `FERRUM_STREAM_PROXY_BIND_ADDRESS` | `0.0.0.0` | Bind address for TCP/UDP listeners; must be an IP address, or startup is refused. A Sidecar binds its `mesh` VirtualService L4 listeners to `127.0.0.1` instead |
| `FERRUM_DTLS_CERT_PATH` | (none) | Leaf-first PEM certificate bundle for frontend DTLS termination (ECDSA P-256 or P-384 leaf) |
| `FERRUM_DTLS_KEY_PATH` | (none) | PEM private key for frontend DTLS termination |
| `FERRUM_DTLS_CLIENT_CA_CERT_PATH` | (none) | PEM CA certificate for verifying DTLS client certs (frontend mTLS). Separate from `FERRUM_FRONTEND_TLS_CLIENT_CA_BUNDLE_PATH` used for TCP. |
| `FERRUM_DTLS_CERT_SOURCE` / `FERRUM_DTLS_KEY_SOURCE` / `FERRUM_DTLS_CLIENT_CA_CERT_SOURCE` | (none) | Source overrides for the three DTLS path variables (path, `file://`, inline PEM, or provider URI); see [configuration.md](configuration.md) |
| `FERRUM_DTLS_MAX_PLAINTEXT_BYTES` | `16384` | Maximum plaintext payload bytes per DTLS record. Larger datagrams are dropped, and so are records from a peer that do not fit the per-session output buffer |
| `FERRUM_DTLS_RECORD_OVERHEAD_BYTES` | `64` | DTLS record overhead budget for per-session output buffers. The buffer is this value plus `FERRUM_DTLS_MAX_PLAINTEXT_BYTES`, and at least 2,048 bytes |
| `FERRUM_FRONTEND_TLS_LIVE_RELOAD_ENABLED` | `false` | Enables live reload for frontend TCP TLS, admin TLS, and frontend DTLS source changes |
| `FERRUM_FRONTEND_TLS_HANDSHAKE_TIMEOUT_SECONDS` | `10` | Seconds allowed for frontend TCP+TLS and UDP+DTLS handshakes, and for the opaque-TLS SNI ClientHello peek. `0` disables; use only when an upstream load balancer enforces an equivalent pre-handshake deadline |
| `FERRUM_STREAM_SNI_PLAINTEXT_FALLBACK` | `false` | Whether an [opaque-TLS SNI listener](#opaque-tls-sni-routing) may send provably non-TLS opening bytes to its declared catch-all route instead of closing the connection. Enable only for a port deliberately shared with direct plaintext TCP clients. Never applies to a ClientHello that timed out, exceeded the 16 KiB peek bound, ended early, was malformed, or named an unrepresentable host — those always fail closed |
| `FERRUM_TCP_IDLE_TIMEOUT_SECONDS` | `300` | Default TCP idle timeout (5 min). Per-proxy `tcp_idle_timeout_seconds` overrides. 0 = disabled |
| `FERRUM_TCP_HALF_CLOSE_MAX_WAIT_SECONDS` | `300` | Global cap on how long a half-closed TCP relay waits for the other direction (no per-proxy override). 0 = disabled |
| `FERRUM_TCP_LISTEN_BACKLOG` | `2048` | TCP listen backlog (min 128); raise `net.core.somaxconn` to match |
| `FERRUM_TCP_MAX_CONNECTIONS_PER_IP` | `256` | Maximum concurrent TCP stream-proxy connections per effective source IP; `0` = unlimited. See [Per-source admission](#per-source-admission) |
| `FERRUM_UDP_MAX_SESSIONS` | `10000` | Maximum concurrent UDP sessions per proxy |
| `FERRUM_UDP_MAX_SESSIONS_PER_IP` | `1024` | Maximum concurrent UDP/DTLS stream-proxy sessions per effective source IP, and the bound on frontend-DTLS pre-handshake demux entries per source; `0` = unlimited. See [Per-source admission](#per-source-admission) |
| `FERRUM_UDP_CLEANUP_INTERVAL_SECONDS` | `10` | Interval between UDP session cleanup sweeps |
| `FERRUM_ADAPTIVE_BATCH_LIMIT_DEFAULT` | `6000` | Datagrams drained per UDP recv wakeup when adaptive batching is **disabled** (`FERRUM_ADAPTIVE_BATCH_LIMIT_ENABLED=false`), and the initial value before a proxy's first traffic sample. When adaptation is enabled (default) the per-proxy limit then moves across fixed internal tiers (64 / 256 / 2000 / 6000) by observed traffic and is **not** capped by this value. Raising it increases the disabled/initial limit |

### Linux Performance Tuning

These Linux-specific options auto-detect kernel support at startup when set to `auto` (default). Set to `true` to force enable or `false` to disable.

| Variable | Default | Description |
|----------|---------|-------------|
| `FERRUM_KTLS_ENABLED` | `auto` | kTLS kernel probe, cipher gating, and frontend-TLS kernel handoff for TCP (**ChaCha20-Poly1305 on Linux 5.11+** is the only handoff-eligible family; AES-128-GCM / AES-256-GCM stay on the userspace rustls relay because Linux cannot report all out-of-order data admitted before a receive-buffer pin; **TLS 1.2 only** — TLS 1.3 is refused because KeyUpdate is not handled). Probes a real TCP loopback pair with full `TCP_ULP` + dummy key install at startup. Handoff runs from an unbuffered rustls handshake (`UnbufferedServerConnection` → `WriteTraffic` → `dangerous_into_kernel_connection`, issues #2955/#3619); anything unprovable falls back to the userspace relay. |
| `FERRUM_IO_URING_SPLICE_ENABLED` | `auto` | io_uring-based splice via `IORING_OP_SPLICE` on dedicated blocking threads (Linux 5.6+). Each direction gets its own ring. Probes ring creation at startup. Uses `tokio::spawn_blocking` twice per TCP stream (one per direction). Concurrent io_uring relays are capped at `max(1, FERRUM_BLOCKING_THREADS / 4)` permits, derived from the blocking pool at startup — raising the pool also raises the relay allowance (at the 512-thread default this is 128 relays, i.e. at most 256 blocking worker tasks at relay saturation). Beyond the cap, additional streams transparently fall back to the async libc splice path. Except for the minimum-one permit granted to very small pools, the pool/4 derivation leaves headroom for other `spawn_blocking` work. Each blocking thread consumes ~2-4 MB of stack |
| `FERRUM_UDP_GSO_ENABLED` | `auto` | UDP Generic Segmentation Offload — batches same-size datagrams into single `sendmsg()` with `UDP_SEGMENT` cmsg (Linux 4.18+). Probes on temp socket. Falls back to `sendmmsg` on failure |
| `FERRUM_UDP_PKTINFO_ENABLED` | `auto` | IP_PKTINFO / IPV6_PKTINFO on frontend UDP sockets (Linux). Captures the per-datagram local destination address (and interface index) on recv and reuses that address as the reply source on send (`ipi_spec_dst` / `ipi6_addr`), so replies originate from the exact local address the client targeted. Combined with `UDP_SEGMENT` in one `sendmsg` cmsg. Reply-source preservation is separate from egress-interface selection: for ordinary IPv4 and unscoped IPv6 the outbound interface index is zero and routing chooses the egress device; only scoped IPv6 sources (link-local unicast and interface/link-local multicast) retain the captured zone index. Probes both v4 and v6 on temp sockets (IPv6 ifindex preserved for link-local zones). When pktinfo is active, the UDP recv loop switches to `readable() + recvmmsg` so the first datagram of each wakeup also carries cmsg (one-shot DNS flows get the correct reply source). |
| `FERRUM_SO_BUSY_POLL_US` | `0` | Kernel busy-poll duration (µs) on UDP sockets. Reduces latency at cost of CPU. `0` = disabled |
| `FERRUM_TCP_FASTOPEN_ENABLED` | `auto` | TCP Fast Open on listener and outbound sockets. Saves 1 RTT for repeat connections. Checks `/proc/sys/net/ipv4/tcp_fastopen` sysctl |
| `FERRUM_TCP_FASTOPEN_QUEUE_LEN` | `256` | TCP Fast Open server queue length |
| `FERRUM_UDP_RECVMMSG_BATCH_SIZE` | `64` | Datagrams per `recvmmsg` syscall (1-1024). Each slot allocates 65535 bytes |

## Inbound PROXY Protocol

Ferrum supports inbound [PROXY protocol](https://www.haproxy.org/download/1.8/doc/proxy-protocol.txt) (v1 text and v2 binary, auto-detected by prefix) on TCP and TCP+TLS stream listeners. The UDP/DTLS equivalent is [Datagram Client-Address Metadata](#datagram-client-address-metadata-udp--dtls). This lets a front-end load balancer (AWS NLB, HAProxy, etc.) prepend the real client address to each accepted connection so the gateway sees the originating source IP instead of the LB's own IP.

### Enabling PROXY Protocol

Add `stream_proxy_protocol: true` to any `tcp` or `tcps` proxy (with or without `frontend_tls`):

```yaml
proxies:
  - id: db-proxy
    name: Postgres
    backend_scheme: tcp
    listen_port: 5432
    backend_host: db.internal
    backend_port: 5432
    stream_proxy_protocol: true   # expect PROXY header on every accepted connection
```

### Trust Gating

The forwarded address from the PROXY header is honored **only when** the socket peer (the load balancer's own IP) belongs to `FERRUM_TRUSTED_PROXIES`. This prevents a direct-connect client from spoofing their source IP by sending a hand-crafted PROXY header.

- Set `FERRUM_TRUSTED_PROXIES` to the CIDR(s) of your load balancer's egress IPs:
  ```
  FERRUM_TRUSTED_PROXIES=10.0.0.0/8,172.16.0.0/12
  ```
- Connections from a peer **not** in `FERRUM_TRUSTED_PROXIES` are **closed immediately** with a structured warning log. An untrusted peer on a PROXY-protocol-enabled listener indicates a misconfiguration or an attack; silently ignoring the header would mislead downstream authz plugins.

### Fail-Closed Behavior

When `stream_proxy_protocol: true` is set:

| Scenario | Result |
|----------|--------|
| Trusted peer + valid PROXY header | `client_ip` = forwarded address; `direct_client_ip` = LB socket peer |
| Trusted peer + missing/invalid header | Connection **closed** immediately (structured warn) |
| Untrusted peer | Connection **closed** immediately (structured warn) |
| Trusted peer + PROXY v2 LOCAL command | `client_ip` = `direct_client_ip` = LB socket peer (LB health check) |
| v1 `UNKNOWN` or v2 `AF_UNSPEC` | `client_ip` = `direct_client_ip` = LB socket peer |

If the client does not send a PROXY header within 5 seconds, the connection is also closed.

A header must follow the [PROXY protocol specification](https://www.haproxy.org/download/1.8/doc/proxy-protocol.txt). A v1 `TCP4` / `TCP6` line has exactly one space between its fields and nothing after the destination port. An `UNKNOWN` line also has exactly one space after `PROXY`; what follows `UNKNOWN` is ignored. A v2 `PROXY` header with a reserved address family (`0x4` to `0xF`) or transport (`0x3` to `0xF`) is refused. The [HTTP and HTTPS listeners](client_ip_resolution.md) use the same parser.

### Client IP Resolution

After a trusted PROXY header parse, the resolved client IP flows through the full stream plugin chain:

- **`client_ip`** in `StreamConnectionContext` = forwarded source address (real originating client)
- **`direct_client_ip`** in `StreamConnectionContext` = raw socket peer (load balancer's IP)
- Stream logs and rate-limit plugins see `client_ip` (the forwarded address)
- Mesh authz `remote.ip` / `remoteIpBlocks` uses `client_ip`; `source.ip` / `ipBlocks` uses `direct_client_ip`

This mirrors the HTTP-path semantics of `X-Forwarded-For` + `FERRUM_TRUSTED_PROXIES`.

### Limitations

- **Connection framing is TCP-only.** The v1/v2 header described above is read once at the head of a connection. UDP and DTLS use the datagram envelope described in [Datagram Client-Address Metadata](#datagram-client-address-metadata-udp--dtls) instead — the same `stream_proxy_protocol` field, a different wire framing.
- **Shared (SNI-passthrough) ports must agree.** The PROXY header is read from the raw stream before the TLS ClientHello, so SNI-based proxy resolution has not happened yet — the accept loop applies one per-listener decision. Every passthrough proxy sharing a `listen_port` must set the same `stream_proxy_protocol` value; mixing is a validation error.
- **Not supported on mesh inbound relay paths.** Mesh tunnel peers (Sidecar mTLS, Ambient HBONE) carry cryptographic peer identity rather than PROXY headers; mesh inbound TCP relay never reads PROXY protocol headers.

## Datagram Client-Address Metadata (UDP / DTLS)

Behind a datagram load balancer, a `udp` or `dtls` listener would otherwise only ever see the balancer's address. Setting `stream_proxy_protocol: true` on a `udp` / `dtls` proxy turns on the datagram equivalent of the connection header: a **PROXY protocol v2 envelope carrying the `DGRAM` transport byte, prepended to every datagram** (issue #3289).

```yaml
proxies:
  - id: dns-proxy
    name: DNS
    backend_scheme: udp
    listen_port: 5353
    backend_host: resolver.internal
    backend_port: 53
    stream_proxy_protocol: true   # expect the DGRAM envelope on every datagram
```

### Wire format

```text
 0                12      13      14          16
 +----------------+-------+-------+-----------+----------------+---------+
 | v2 signature   |ver_cmd|fam_tp | addr_len  |  address block | payload |
 |   (12 bytes)   |  1 B  |  1 B  |  u16 BE   |  addr_len B    |    …    |
 +----------------+-------+-------+-----------+----------------+---------+
```

- `ver_cmd` is `0x21` (version 2, `PROXY`) or `0x20` (version 2, `LOCAL`).
- `fam_tp` is `0x12` (`AF_INET` + `DGRAM`) or `0x22` (`AF_INET6` + `DGRAM`). A `PROXY` command must declare the `DGRAM` transport whatever family it uses, so the address-less `AF_UNSPEC` shape is `0x02` — `0x00` there would be a TCP header replayed onto the datagram path. A `LOCAL` command keeps the spec's convention (`0x00` is fine) because it never sets a client identity.
- The address block holds the fixed source/destination addresses and ports, optionally followed by TLVs. `addr_len` covers both; the payload begins immediately after. When a secret is configured the block carries exactly one freshness TLV (`0xE1`) and exactly one authentication TLV (`0xE0`).
- Everything after the address block is the application payload, forwarded to the backend verbatim.

**Every** datagram must carry the envelope. A first-datagram-only contract would let any later datagram from the same 4-tuple inherit an identity it never proved, and datagram delivery is unordered and lossy, so there is no dependable "first" datagram.

### Three separate properties

An authenticated envelope provides three *distinct* guarantees. They are described separately below because they fail separately:

| Property | What it proves | Mechanism |
|----------|----------------|-----------|
| **Authenticity** | the envelope and payload were minted by a holder of the root secret | HMAC-SHA-256 tag, TLV `0xE0` |
| **Listener-domain binding** | it was minted for *this* listener and no other | versioned domain-separation prefix inside the MAC input |
| **Freshness / anti-replay** | Ferrum has not already acted on these exact bytes | authenticated freshness record (TLV `0xE1`) plus a bounded per-sender replay window |

### Authentication

Source addresses are trivially spoofable on UDP. Set `FERRUM_DATAGRAM_PROXY_PROTOCOL_SECRET` (at least 32 bytes) to require an HMAC-SHA-256 tag and a freshness record on every datagram:

- The tag is TLV type `0xE0` (the PROXY v2 application-reserved range), value length 32.
- It is computed over the listener's canonical domain prefix (below) **plus** the complete datagram with the 32 tag bytes elided — so the receiving listener's identity, the command, family, transport, addresses, the freshness record, every other TLV, and the payload are all bound to it.
- A datagram with a missing, malformed, duplicated, or non-verifying tag is dropped.
- The configured value is the key **verbatim** — it is never trimmed or normalized, so leading/trailing whitespace is key material and any nonempty value makes authentication mandatory. Only an unset or empty variable leaves the listener in the address-trust posture, and startup rejects a value shorter than 32 bytes without reporting the value or its length.
- The root secret is read once at startup. Rotating it requires a process restart; it does not rotate under a live listener.

With no secret configured, trust rests on `FERRUM_TRUSTED_PROXIES` alone, and the envelope has **neither cryptographic authenticity nor freshness** — a spoofed source address or a captured datagram is indistinguishable from a genuine one. That is sufficient only where the network path between the balancer and the gateway cannot carry spoofed source addresses; the listener logs a warning at startup so the weaker posture is visible.

### Listener-domain binding

One process-global root secret must not make a valid envelope portable between listeners. The MAC input therefore begins with a versioned domain-separation prefix built from *configured/bound listener properties only* — never from envelope bytes:

```text
"ferrum-datagram-proxy-v1" | binding_version | protocol_tag
                           | family_tag | bind_addr octets | listen_port
```

- `protocol_tag` distinguishes the **plain-UDP receive boundary** from the **DTLS-terminating** one, so the same numeric port cannot be crossed between a plain `udp` listener and a DTLS frontend.
- `family_tag` + `bind_addr` is the listener's **canonical bind address** (an IPv4-mapped IPv6 bind is folded to IPv4). A wildcard bind (`0.0.0.0` / `::`) and a specific-address bind on the same numeric port are therefore different domains, as are two specific addresses on one port.
- `listen_port` is the exact receiving port.

Because the binding is inside the MAC input, this holds for **every** command and family — `LOCAL` and `AF_UNSPEC` included, even though they carry no forwarded identity and therefore no declared destination to compare. An envelope minted for listener A and replayed byte-for-byte at listener B (changing only the outer UDP destination, which is outside the envelope) fails as `authentication_tag_mismatch`.

The envelope's declared destination port is *additionally* compared to the listener's `listen_port` as defense in depth. That check runs first, so an address-bearing cross-listener envelope reports the more specific `listener_binding_mismatch`. Neither check is sufficient alone: the declared destination cannot cover the address-less forms, and the MAC alone cannot produce a distinguishable reason.

A listener reload rebuilds the binding from the live protocol, bind address, and port. Every component is already part of the stream-listener restart key, so a reloaded listener can never keep a previous listener's binding.

### Freshness and anti-replay

Authentication proves *who could have created* the bytes, not *whether Ferrum has already acted on them*. Each authenticated envelope therefore carries exactly one freshness TLV:

- TLV type `0xE1`, value length 29:

  ```text
  version u8 | sender_id u32 BE | epoch u64 BE | sequence u64 BE | timestamp_ms u64 BE
  ```

- `sender_id` is a stable, bounded identifier the balancer picks for itself (it doubles as the key identifier). `epoch` must strictly increase across a balancer restart or key rotation. `sequence` is monotonic within `(sender_id, epoch)`; `u64::MAX` is reserved, so a sender rolls its epoch rather than wrapping. `timestamp_ms` is Unix milliseconds at send time.
- Every field is inside the MAC input, so an observer can neither mint nor renumber one.
- The receiver keeps one bounded record per authenticated `sender_id` **per listener**: the highest admitted sequence for that sender's current epoch, plus a 64-bit bitmap of the sequences immediately below it. Check-and-mark happens under a single sharded-map write guard, so two receive workers can never both admit one sequence.

| Freshness outcome | Result |
|-------------------|--------|
| unique sequence at or ahead of the window | admitted, marked |
| unique sequence within 64 of the highest (bounded reordering) | admitted once, marked |
| sequence equal to the highest, or already marked | `replay_duplicate` |
| sequence more than 64 behind the highest | `replay_stale` |
| epoch below the sender's current admitted epoch | `replay_epoch_stale` |
| `sequence == u64::MAX` | `replay_sequence_exhausted` |
| `timestamp_ms` more than 30s from the receiver's clock, either direction | `freshness_outside_horizon` |
| no freshness TLV while a secret is configured | `missing_freshness` |
| two freshness TLVs, or a wrong-length value | `duplicate_freshness` / `malformed_freshness` |
| unknown freshness version | `unsupported_freshness_version` |
| replay state at capacity with nothing reclaimable | `replay_state_capacity` |

The 30-second horizon is a fixed constant, not an operator knob: it is the bound the lifecycle guarantees below are stated in, and a deployment that could widen it could silently widen the cross-restart replay window. Senders and receivers must agree on wall-clock time to within it (ordinary NTP synchronization is orders of magnitude tighter).

**State is bounded.** At most 1024 senders per listener. At capacity the listener first reclaims records idle longer than 120s (four times the horizon) and, if that frees nothing, refuses with `replay_state_capacity` rather than evicting live protection. The idle threshold deliberately exceeds *twice* the horizon: an envelope that could still be inside the horizon after a reclaim would need a timestamp both newer than `now − 30s` and no newer than `last_activity + 30s`, which cannot both hold, so reclaiming can never make an old sequence valid again. Sequence jumps, epoch churn, and far-future sequences cost no extra state — one record per sender, whatever the numbers are.

### Lifecycle: exactly what is guaranteed

- **Within one Ferrum process, per listener** — every authenticated envelope is admitted **at most once**. A byte-for-byte replay is dropped before session lookup or creation, before pending-queue admission, before DTLS demux and handshake allocation, before `on_stream_connect` / `on_udp_datagram`, before backend selection or send, before byte/amplification accounting, and without refreshing idle activity.
- **Across a listener reload, a receiver process restart, or a second Ferrum replica** — replay state is process-local and listener-scoped, so a fresh gate has a fresh window. Exposure is therefore **bounded to the 30-second horizon**: a captured envelope older than that is refused by *any* receiver, restarted or not. Ferrum does **not** claim cluster-wide anti-replay.
- **Supported multi-replica model** — per-flow sender stickiness (a datagram balancer already pins one client flow to one Ferrum socket) plus that horizon. If you need envelope-level exactly-once across replicas, terminate the metadata at a single receiver.
- **Sender restart** — publish a strictly higher `epoch`. Reusing an old epoch with restarted sequence numbers is refused as `replay_epoch_stale`.
- **Secret / key rotation** — restart the process; the new secret invalidates every envelope minted under the old one, and the fresh replay state starts empty.

### Sender contract

`proxy::datagram_client_address::encode_datagram_with_metadata` is the normative encoder (Ferrum only ever decodes). An authenticated sender supplies the listener binding it is addressing and a `(sender_id, epoch, sequence, timestamp_ms)` record; an unauthenticated sender supplies neither and gets the address-trust posture. There is no compatibility switch that accepts a tagged envelope *without* freshness: that shape is refused as `missing_freshness`, because a per-deployment opt-out would make the whole anti-replay contract opt-out on the wire.

### Fail-closed behavior

| Scenario | Result |
|----------|--------|
| Trusted peer + valid envelope (+ valid tag and fresh sequence when a secret is set) | `client_ip` = forwarded address; `direct_client_ip` = balancer socket peer |
| Untrusted peer (not in `FERRUM_TRUSTED_PROXIES`) | Datagram **dropped** |
| Missing / truncated / oversized / malformed envelope | Datagram **dropped** |
| Any transport but `DGRAM` on a `PROXY` command, `AF_UNSPEC` included (a TCP PROXY header replayed onto the datagram path) | Datagram **dropped** |
| Unsupported address family (including `AF_UNIX`) | Datagram **dropped** |
| Missing, duplicated, wrong-length, or invalid authentication tag | Datagram **dropped** |
| Envelope minted for another listener's binding (any command or family) | Datagram **dropped** |
| Envelope whose declared destination port is not this listener's `listen_port` | Datagram **dropped** |
| Missing, duplicated, malformed, or unsupported-version freshness record | Datagram **dropped** |
| Duplicate, stale, epoch-stale, or exhausted sequence; timestamp outside the horizon | Datagram **dropped** |
| Replay state at capacity for a new sender | Datagram **dropped** |
| Forwarded client differs from the established session's | Datagram **dropped** |
| `LOCAL` command, or `PROXY` + `AF_UNSPEC` + `DGRAM` (balancer health probe) | `client_ip` = `direct_client_ip` = balancer socket peer |

A drop is silent on the wire (UDP has no reset). Each one increments an internal listener-local `client_address_metadata_drops` counter (shared by the UDP receive path and the DTLS demuxer on that listener) and emits a rate-limited structured warning carrying a fixed-cardinality reason and the direct socket peer only; payload bytes, tag material, the secret, sequence-cache contents, and rejected forwarded addresses are never logged. That counter is **not** an exported Prometheus or admin metric — it is in-process accounting for tests and the listener's own drop path.

### Session and reply semantics

- Ferrum keys UDP sessions by the **socket peer**, so a balancer must allocate a distinct source port per client flow (ordinary per-flow NAT). All datagrams on one socket peer must therefore carry the same forwarded client; one that does not is dropped rather than attributed to the established session's identity.
- **Identity pinning is fail-closed and does not refresh activity on mismatch.** Once a 4-tuple is admitted, a later datagram asserting a different forwarded identity is dropped and does not extend the idle watermark. That is the correct security behavior. The availability consequence is that an **unauthenticated** spoof winning the fresh-flow race can occupy the session slot and **blackhole the genuine flow until the idle window**, after which the association expires and the genuine flow self-heals. Do not weaken the pin to recover faster. With a secret configured this race is no longer reachable by replaying captured bytes: the replay window refuses the duplicate before a session is created, so an attacker would have to forge a fresh authenticated envelope, which requires the root secret.
- **Replies are sent to the socket peer unwrapped.** Ferrum does not emit the envelope on the return path — the balancer demultiplexes by its own 4-tuple.
- The envelope is stripped before anything else runs: before session lookup, before `on_stream_connect` / `on_udp_datagram` plugins, before the DTLS record layer on a `dtls` listener, and before any backend send. The backend never sees envelope bytes.
- Backend load-balancer stickiness (`hash_on` ip-hash lanes) follows the resolved client, so one real client keeps one backend across the balancer's ports.

### Client IP resolution

Identical to the TCP path: `client_ip` (mesh authz `remote.ip` / `remoteIpBlocks`, stream logs, rate-limit keys) is the authenticated forwarded address, while `direct_client_ip` (`source.ip` / `ipBlocks`) always stays the socket peer. With the feature disabled both remain the socket peer, which is the historical UDP/DTLS behavior.

### Limitations (datagram)

- **Inbound only.** Ferrum never emits the datagram envelope toward a backend; `backend_proxy_protocol` remains TCP-only.
- **Anti-replay is process-local, bounded by the horizon.** Exactly-once holds within one Ferrum process per listener. Across a listener reload, a receiver restart, or a second replica, a captured envelope stays usable for at most 30 seconds — see [Lifecycle](#lifecycle-exactly-what-is-guaranteed). Ferrum does not claim cluster-wide anti-replay.
- **Freshness requires a configured secret.** Without `FERRUM_DATAGRAM_PROXY_PROTOCOL_SECRET` there is no authenticity and no replay protection at all; the address-trust posture accepts a verbatim repeat exactly as plain UDP does.
- **Bounded clock-skew contract.** Sender and receiver wall clocks must agree to within 30 seconds, or authenticated datagrams are refused as `freshness_outside_horizon`.
- **Identity-pinning availability.** See [Session and reply semantics](#session-and-reply-semantics): in the unauthenticated posture a spoof that wins a fresh-flow race can blackhole the genuine client until idle timeout, then self-heals. The pin is not relaxed.
- **Not supported on mesh capture paths.** Ambient/sidecar UDP capture carries its own metadata; the envelope applies to configured `udp` / `dtls` stream listeners.

## Outbound PROXY Protocol

Ferrum can prepend a [PROXY protocol v2](https://www.haproxy.org/download/1.8/doc/proxy-protocol.txt) binary header on backend TCP connects so L4 backends (PostgreSQL, MySQL, Redis, MQTT, custom TCP) see the originating client identity instead of the gateway egress IP. HTTP paths already have `X-Forwarded-For` / `Forwarded`; this is the L4 equivalent.

### Enabling outbound PROXY

Set `backend_proxy_protocol: v2` on any `tcp` or `tcps` proxy:

```yaml
proxies:
  - id: db-proxy
    name: Postgres
    backend_scheme: tcp
    listen_port: 5432
    backend_host: db.internal
    backend_port: 5432
    backend_proxy_protocol: v2   # prepend PROXY v2 on every backend connect
```

The header is written **immediately after** the backend TCP connect and **before** any relayed application bytes — including before backend TLS handshake when originating TLS, and before splice/kTLS engagement on the Linux fast paths. Passthrough proxies are supported: the PROXY header precedes the client's encrypted ClientHello on the wire.

### Address selection

| Field | Value |
|-------|-------|
| Source IP / port | Trusted stream `client_ip` + port (after inbound PROXY trust gating when enabled; otherwise the accept-time socket peer) |
| Destination IP / port | Trusted inbound-PROXY destination when present; otherwise the complete original destination (`SO_ORIGINAL_DST` / capture metadata), falling back to the accepted socket's local address. The original port is preserved and is never replaced by a transparent capture listener port. |

IPv4 pairs encode as `AF_INET`; mixed or IPv6 pairs encode as `AF_INET6` (IPv4 addresses are promoted to IPv4-mapped form). There are no TLVs.

Outbound PROXY can be combined with inbound `stream_proxy_protocol: true`: Ferrum consumes the LB's header, then re-advertises the forwarded client identity to the backend.

### Limitations (outbound)

- **TCP and TCP+TLS only.** Setting `backend_proxy_protocol` on `udp`, `dtls`, or HTTP proxies is a validation error. UDP outbound PROXY is intentionally out of scope (session semantics differ).
- **Opt-in per proxy.** There is no global `FERRUM_*` default; backends that do not expect PROXY framing must leave the field unset.
- **Fail closed.** If outbound PROXY is enabled but the client or destination address cannot be resolved, the connection is rejected rather than dialing without a header or inventing addresses.

## Validation Rules

- `listen_port` is required for stream proxies (1-65535)
- `listen_port` must be unique across stream proxies unless every sharer forms one opaque-TLS SNI listener (homogeneous passthrough or ordinary opaque TCP), one terminating-TLS SNI listener (`frontend_tls: true` on `tcp` or `tcps`), or one L4 `stream_match` group
- `listen_port` must not conflict with gateway reserved ports — the proxy HTTP/HTTPS ports (`FERRUM_PROXY_HTTP_PORT`, `FERRUM_PROXY_HTTPS_PORT`), admin HTTP/HTTPS ports (`FERRUM_ADMIN_HTTP_PORT`, `FERRUM_ADMIN_HTTPS_PORT`), or CP gRPC port (`FERRUM_CP_GRPC_LISTEN_ADDR`)
- `listen_port` is optional for HTTP-family proxies; when present it scopes the route to that frontend port and does not join stream-port sharing
- A TCP/TLS stream `listen_port` still collides with an HTTP-family Gateway listener on that port (whole-listener refusal). A UDP/DTLS stream may share the numeric port with an HTTP-family listener: plaintext is unaffected, and a TLS-class listener with HTTP/3 enabled keeps TCP/H1/H2 while refusing only QUIC/H3 for that port (see [gateway_api_conformance.md](gateway_api_conformance.md) and [http3.md](http3.md))
- `stream_proxy_protocol` may only be set on stream proxies (`tcp` / `tcps` use the connection header, `udp` / `dtls` use the per-datagram envelope); setting it on an HTTP-family proxy is a validation error
- `backend_proxy_protocol` may only be set on `tcp` / `tcps` proxies; setting it on `udp`, `dtls`, or HTTP proxies is a validation error
- A stream proxy whose upstream uses `service_discovery.provider: mesh` loads with a warning, not an error — see [Targets that need another transport](#targets-that-need-another-transport)
- Stream proxies are excluded from the HTTP router (routed by port, not path)

### Port Availability Enforcement

Port conflicts are detected at multiple levels depending on the operating mode:

| Check | Database Mode | File Mode | CP Mode | DP Mode |
|-------|---------------|-----------|---------|---------|
| Port uniqueness across proxies | Admin API (DB query) | Config load | Admin API (DB query) | N/A (read-only) |
| Gateway reserved port conflict | Admin API (reject) | Startup (fatal) | Skipped¹ | Startup (warn) |
| OS-level port availability | Admin API (probe; skipped² for a namespace this gateway does not serve) | Startup (fatal) | Skipped¹ | Startup (warn) |
| Bind failure at listener start | Startup: fatal | Startup: fatal | N/A (no proxy) | Startup: warn, runtime: warn |

¹ In CP mode, stream proxies run on remote Data Plane nodes, not the CP host. The CP cannot probe DP ports, so local port checks are skipped. Port conflicts are caught when the DP attempts to bind.

² A database-mode gateway also stores writes for namespaces it does not serve (`X-Ferrum-Namespace` other than `FERRUM_NAMESPACE`; the response carries `x-ferrum-namespace-unserved: true`). Those listeners are bound by that namespace's own gateways on their hosts, never here, so the Admin API (single writes and `POST /batch`) does not probe this host for them. Port uniqueness within the target namespace and the reserved-port check still apply.

**Database mode** provides the strongest pre-flight validation: the Admin API rejects a stream proxy configuration if the port conflicts with a gateway reserved port or is already bound by another process on the host.

**File mode** validates at startup — the gateway exits with a clear error if any stream proxy port conflicts with a gateway port or cannot be bound.

**DP mode** is intentionally lenient: the DP does not control its own configuration (it receives config from the CP), so port bind failures are logged as errors but do not prevent the DP from starting. This avoids a situation where a bad port pushed by the CP permanently prevents the DP from restarting. The DP continues serving HTTP traffic and any working stream proxies. When the CP pushes corrected config, the DP retries the failed listeners.

**Mesh mode** also starts without a listener it cannot open, except an east-west gateway's own. A route on a port the data plane uses or reserves is removed from its configuration before anything binds; see [mesh.md → L4 routing](mesh.md#l4-routing-spectcp--spectls).

## Metrics

Stream proxy connections track:
- Active/total TCP connections (gauge/counter)
- Active/total UDP sessions (gauge/counter)
- Bytes sent/received per connection
- Connection duration
- Connection errors
- UDP `hook_ingress_drops` (listener counter): client→backend datagrams dropped when a session's bounded `on_udp_datagram` ingress queue is full or closed (fail closed; see [UDP Session Management](#udp-session-management))
- UDP `egress_queue_drops` / `egress_handoffs` / `egress_send_errors` (listener counters): client→backend datagrams dropped by a session's bounded backend-send writer, sends handed to that writer instead of written inline, and backend send failures the writer observed (see [UDP Session Management](#udp-session-management))

## Stream Listener Recovery and Readiness

After initial reconciliation, a supervisor retries non-serving stream listeners every
30 seconds without requiring a configuration change. It reuses the serialized
reconciliation path, including current listener ownership, TLS validation, and route
withdrawal. Healthy listeners continue serving. Shutdown fences reconciliation so
recovery cannot rebind a draining listener.

A configured listener with a hard bind/backend-TLS failure or whose task exited makes
`/health` and `/status` return `503`, `status: "degraded"`, and `ready: false`.
Soft frontend TLS/DTLS deferrals and DTLS config-build failures report
`status: "degraded"` with HTTP `200` and `ready: true` when otherwise healthy.
A pending asynchronous bind alone does not degrade health or withdraw readiness
during runtime reconciliation; startup still waits for listener binds.
Readiness recovers when the hard failure clears or its configuration is removed.
Authenticated `/overload` retains the existing stream bind-failure diagnostics;
unauthenticated health responses still contain only `status` and `ready`. `/live`
is unaffected. Initial hard bind failures remain fatal in file/database mode and
non-fatal in DP and mesh mode.

Where the configuration comes from many Kubernetes namespaces, one route's port
does not decide readiness. In mesh mode only an east-west gateway's own listener
does. In DP mode every listener does except one opened only for VirtualService
`tcp[]`/`tls[]` routes. A listener left out this way still reports
`status: "degraded"`, with HTTP `200` and `ready: true`, and is still retried.

## TCP Accept-Loop Supervision

When `FERRUM_ACCEPT_THREADS > 1`, a TCP stream listener binds **one exclusive** listen socket and duplicates that fd for extra accept workers (never `SO_REUSEPORT`; issue #3924). Those loops are peer components of a single listener:

- Unexpected exit of any loop (ordinary error, panic, or unexpected cancellation) is observed immediately while the listener is live.
- Failure policy is atomic: sibling loops are cancelled (and aborted if they ignore cancel), `started` is cleared, and the listener task returns a failure to `StreamListenerManager` so reconcile/readiness owners see the outage via the existing async bind-failure path rather than silently reduced accept capacity.
- Operator or per-listener shutdown completion remains a clean success and is not reported as an operational failure.

## DTLS Recv-Loop Supervision

A DTLS frontend listener runs `DtlsServer::run` (UDP demux / handshake) in a background task while the owning future selects on `accept()`, per-listener shutdown, and global SIGTERM:

- Unexpected recv-loop exit (ordinary `recv_from` failure, panic/`JoinError`, or unexpected cancellation) is observed immediately beside `accept()` — it must not leave the listener blocked in `accept()` with `started` still true while no task reads UDP.
- Failure policy clears `started`, closes the DTLS server, and returns a contextual error to `StreamListenerManager` so reconcile/async bind-failure/readiness see the outage and can restart the listener.
- Operator or per-listener shutdown still closes the server, awaits the recv task, and returns `Ok` — it is not reported as an operational failure.

## Limitations

- **No protocol inspection**: Stream proxies forward raw bytes — no HTTP header manipulation, path routing, or content transformation
- **No WebSocket upgrade**: WebSocket upgrades belong on an HTTP-family proxy (`backend_scheme: http`/`https`), not a TCP proxy
- **Circuit breaker**: TCP/UDP proxies participate in circuit breaker tracking for connection-phase failures (connect refused, timeout, TLS handshake error, DNS failure). Connection-phase failures are filtered by `trip_on_connection_errors` (default: `true`); clean connection completion records success. During an established TCP relay, the breaker still records the relay's terminal outcome, read from one typed relay ending (`RelayEndReason`, issue #7030): a **backend-facing** first failure (a read from the backend or a write to the backend failing, a backend read/write deadline, or a failure no side can be attributed to) is recorded as a connection-error failure, subject to the same `trip_on_connection_errors` filter, while a **client-facing** first failure (a read from the client or a write back to the client failing) and an **authorization-lifetime** end are neutral and never move the breaker. An **idle-window expiry** (`tcp_idle_timeout_seconds`) and a **half-close-cap expiry** (`FERRUM_TCP_HALF_CLOSE_MAX_WAIT_SECONDS`) are clean endings and record a success, like a graceful close: the gateway's own timer ended a relay the backend accepted. This matches the HBONE relay, which records a success once its backend connect succeeds and never re-scores the relay end, so a HALF_OPEN probe that ends idle or at the half-close cap counts toward recovery on both and never reopens the breaker. Only the relay's single first failure is recorded — there is no per-byte accounting, because raw byte forwarding has no semantic failure signal like HTTP status codes. UDP/DTLS breaker accounting stays in the connection phase.
- **Relay ending labels**: the same typed relay ending classifies the TCP `StreamTransactionSummary` (raw TCP, the sidecar inbound relay, and mesh TCP egress). A graceful close is `disconnect_cause=graceful_shutdown`; an idle-window expiry, a half-close-cap expiry, and a backend read/write deadline are `disconnect_cause=idle_timeout` with `error_class=read_write_timeout`; socket failures keep `recv_error` / `backend_error` by the side that failed. An authenticated session ended by its **authorization lifetime** is `disconnect_cause=recv_error` with `error_class=request_error` and `disconnect_direction=client_to_backend` — the same client-side, health-neutral classification the TCP setup-phase expiry and the UDP/DTLS relay report. It was previously reported as `idle_timeout` / `read_write_timeout` (issue #7030). No new label value exists, so metric label cardinality is unchanged.
- **Connection-phase retries only**: TCP connections support retries during the connection phase (before data transfer starts). On connect failure, the gateway excludes that attempt's target lane, selects a different load-balanced target, and retries with backoff. Once bytes have been forwarded, retries are not possible — the stream cannot be replayed. UDP/DTLS is different: setup does **not** rotate to another load-balanced target with backoff. It tries the selected target's resolved DNS addresses in turn within the connect budget (a same-target address fallback, not a target rotation); exhausting them fails this session. A plain UDP socket `connect()` only associates a peer address — it is not proof the remote application is reachable. Later new sessions can select another target, but that is not failover inside this setup.
- **UDP max datagram**: Limited to 65,535 bytes per datagram (UDP protocol limit)
- **Session isolation**: UDP sessions are keyed by source address — NAT'd clients sharing an IP:port will share a session
- **DTLS key types**: DTLS supports ECDSA P-256 and P-384 certificates — RSA and Ed25519 keys are not supported by the underlying `dimpl` library
- **DTLS protocol version**: Both DTLS 1.2 and DTLS 1.3 (RFC 9147) are supported. Version is auto-negotiated — the highest mutually supported version is used.
- **DTLS cert separation**: Frontend DTLS uses separate cert/key from TLS (`FERRUM_DTLS_CERT_PATH` / `FERRUM_DTLS_KEY_PATH` env vars, not the gateway's TLS cert)
