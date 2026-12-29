# Features — Ferrum Edge

A feature-by-feature summary of Ferrum Edge. Each item links to, or is detailed in, the reference docs under [docs/](docs/README.md).

## Protocol Support

- **HTTP/1.1** with keep-alive connection pooling
- **HTTP/2** via ALPN negotiation on TLS connections; H2-capable HTTPS backends use the multiplexed direct-H2 pool with in-path body-size enforcement, so configured body-size limits do not force the slower reqwest path
- **HTTP/3** (QUIC, opt-in via `FERRUM_ENABLE_HTTP3=true`) on the same port number as HTTPS (UDP) with streaming responses (backpressure-aware adaptive coalescing), configurable idle timeout, max streams, QUIC flow-control windows, and per-backend connection pooling
- **WebSocket** (`ws`/`wss`) with transparent upgrade handling — HTTP/1.1 Upgrade (RFC 6455), HTTP/2 Extended CONNECT (RFC 8441), and HTTP/3 Extended CONNECT (RFC 9220, `:protocol=websocket` over QUIC). All three frontends share the same plugin pipeline (`on_ws_frame`, `on_ws_disconnect`, sticky-session cookies); the H3 frontend bridges to HTTP/1.1-Upgrade backends (RFC 6455 §5.1 client masking applies on every hop — RFC 9220 / RFC 8441 Extended CONNECT bootstrap the session without changing framing). Gated by `FERRUM_HTTP3_WEBSOCKET_ENABLED` (default `true`)
- **gRPC** with HTTP/2 trailer support. Native gRPC is detected per request from its `application/grpc*` content type, so the backend uses `backend_scheme: http` (h2c) or `https` (TLS with ALPN); `grpc` and `grpcs` are not `backend_scheme` values. Plugins that support gRPC run on it; an HTTP-only plugin such as `compression` is skipped, or the request is refused when that plugin gates admission. See the [protocol matrix](docs/plugin_execution_order.md#per-plugin-protocol-matrix)
- **TCP** stream proxying with TLS termination, origination, passthrough, and configurable idle timeout
- **Outbound PROXY protocol v2** on TCP/TCP+TLS stream proxies (`backend_proxy_protocol: v2`) so L4 backends receive the trusted client identity before any relayed bytes (including before backend TLS and splice/kTLS fast paths); see [docs/tcp_udp_proxy.md](docs/tcp_udp_proxy.md)
- **UDP** datagram proxying with DTLS support (frontend termination, backend origination, passthrough)
- **TLS/DTLS passthrough** — forward encrypted bytes without termination, with SNI extraction for logging

## Operating Modes

- **Database** — single-instance with PostgreSQL, MySQL, SQLite (WAL mode, busy timeout), or MongoDB backend
- **File** — single-instance with YAML/JSON config, SIGHUP reload (Unix only; restart required on other platforms)
- **Control Plane (CP)** — centralized config authority, gRPC distribution to DPs
- **Data Plane (DP)** — horizontally scalable traffic processing nodes with multi-CP failover (`FERRUM_DP_CP_GRPC_URLS`)
- **Mesh** — service-mesh data plane with six topologies (sidecar, ambient, node waypoint, service waypoint, east-west gateway, egress gateway). Consumes native `MeshSubscribe` slices, standard xDS ADS, or a localized mesh config file (`FERRUM_MESH_CONFIG_PROTOCOL=file`, SIGHUP reload, no control plane), waits for an initial valid slice, and hot-applies later valid mesh updates atomically. SPIFFE-identity-aware authorization, HBONE termination (HTTP/2 CONNECT over mTLS), REGISTRY_ONLY outbound policy, transparent DNS proxy for ServiceEntry resolution, Istio/GAMMA RED metrics, RequestAuthentication JWT validation, Telemetry API per-scope configuration, multi-cluster east-west routing, and trust domain federation. See [docs/mesh.md](docs/mesh.md)
- **Injector** — Kubernetes admission webhook that injects Ferrum mesh sidecars and init capture containers into opted-in workloads. Derives SPIFFE IDs from pod service accounts, supports iptables/eBPF capture modes, and injects JWT secrets via Kubernetes SecretKeyRef
- **Node Agent** — per-node eBPF capture manager for ambient mesh. Programs socket-cookie / original-destination eBPF maps and per-pod identity enrollment; runs no proxy listeners. See [docs/node_agent.md](docs/node_agent.md)
- **Migrate** — runs the `FERRUM_MIGRATE_ACTION` then exits: `up` applies database schema migrations, `status` reports pending DB migrations, and `config` rewrites a YAML/JSON config file to the current schema (a file rewrite, not a DB operation)

## Routing

- Exact-path routes (`=/path`) take priority, followed by longest prefix match
  on `listen_path`, with unique path enforcement
- Host-based routing with exact and wildcard prefix support (`*.example.com`)
- **Host-only routing** — HTTP proxies can match purely on `hosts` with no `listen_path`. A host-only proxy serves any path under the configured host. Per-host matching order: exact path → prefix path → regex path → host-only fallback.
- Pre-sorted route table with bounded O(1) path cache, rebuilt atomically on config changes
- Configurable path stripping and backend path prefixing
- Per-proxy HTTP method filtering (`allowed_methods`) with 405 Method Not Allowed responses and terminal transaction logging (`rejection_phase: allowed_methods`)
- Per-proxy WebSocket Origin validation (`allowed_ws_origins`) for CSWSH protection (RFC 6455 §10.2)
- Canonical request path: refuses ambiguous escapes, dot segments, backslashes, and non-final empty segments (`//`) with `400`; `;` path parameters are refused unless the proxy opts in with `allow_path_parameters`
- Opt-in per-proxy WebSocket `permessage-deflate` passthrough (`websocket_permessage_deflate: passthrough`, RFC 7692) on H1/H2/H3, refused on proxies with WebSocket frame-inspecting plugins
- Opt-in per-proxy gateway-terminated WebSocket `permessage-deflate` (`websocket_permessage_deflate: terminate`) on H1/H2/H3: independent client/backend negotiation, plaintext for every frame plugin including the WAF, re-deflate per leg, and bounded decompression (1009)

## Load Balancing

- Seven algorithms: round robin, weighted round robin, least connections, least latency, consistent hashing (IP/header/cookie sticky sessions), random, and passthrough (mesh original-destination; falls back to round robin elsewhere)
- Active health checks (HTTP, TCP connect, UDP, and gRPC `grpc.health.v1` probes) with configurable thresholds
- Passive health monitoring with automatic failover, configurable consecutive 5xx, gateway-error (`502`/`503`/`504`), and split local-origin connection-failure buckets, `max_ejection_percent` caps, and `min_health_percent` panic-floor re-admission
- Circuit breaker (Closed/Open/Half-Open) preventing cascading failures
- Retry logic with fixed and exponential backoff strategies for HTTP/1.1, HTTP/2, HTTP/3, gRPC, and WebSocket — see [docs/retry.md](docs/retry.md)

## Service Discovery

Ferrum supports dynamic upstream target discovery through four providers, configured via the `service_discovery` block on an upstream.

### Providers

- **DNS-SD** — discovers targets via DNS SRV record lookups. Suitable for environments using mDNS or service-aware DNS infrastructure. Implements health-aware RFC 2782 priority: every admissible tier is published, and traffic uses only the lowest-numbered tier that still has a healthy target, failing over to the next tier when a tier goes fully unhealthy and returning as soon as it recovers. ASCII-lowercases SRV hosts for target admission and uses the same `1..=65535` registry-port admission as Kubernetes/Consul. Configurable service name and poll interval.
- **Kubernetes** — queries the Kubernetes API for endpoint addresses backing a named Service. Supports namespace scoping and named port selection. Authenticates with the pod's service-account token; outside a pod, with a bearer token in `KUBE_TOKEN` against the API server named by `KUBERNETES_SERVICE_HOST` / `KUBERNETES_SERVICE_PORT`. It does not read a kubeconfig.
- **Consul** — queries a Consul agent or server for healthy service instances. Supports datacenter selection and ACL token authentication.
- **Ferrum Mesh** — resolves CP-delivered mesh services and workload SPIFFE references into gateway upstream targets tagged with mesh identity metadata.

### Behavior

- **Background polling** — each provider polls on a configurable interval (`poll_interval_seconds`), updating the upstream's target list without blocking request traffic.
- **Static + dynamic target merging** — statically defined `targets` on an upstream are preserved and merged with dynamically discovered targets. This allows fallback entries that are always present.
- **Resilience** — when a poll fails (DNS timeout, Kubernetes API error, Consul agent down), a warning is logged and the upstream keeps its last-known targets. When no snapshot has been admitted and published for `FERRUM_SERVICE_DISCOVERY_MAX_STALE_SECONDS` (default 300, and never less than three poll intervals), `FERRUM_SERVICE_DISCOVERY_STALE_POLICY` decides: `withdraw` (default) removes the discovered targets and keeps the static ones, so an upstream with only discovered targets has none left; `retain` keeps the discovered targets; `fail_readiness` withdraws them and also fails gateway readiness. The next admitted snapshot restores the discovered targets without a config reload. See [Bounded staleness and expiry policy](docs/configuration.md#bounded-staleness-and-expiry-policy).
- **Per-target path override** — each upstream target may specify an optional `path` field that overrides the proxy's `backend_path` when that target is selected by the load balancer, enabling different backend path prefixes per target.

## Service Mesh

- **Six topologies** — `sidecar` (inbound mTLS on 15006 + outbound capture on 15001), `ambient` (HBONE termination on 15008), `node_waypoint` (**Experimental** — HBONE on 15008, per-pod identity resolved from node-agent/eBPF socket-cookie records), `service_waypoint` (HBONE on 15008: terminates HTTP/1.1 and HTTP/2 for Services bound to the waypoint and applies their Istio VirtualService `http[]` routes and producer Gateway API GAMMA `HTTPRoute`/`GRPCRoute` rules with host pinning and per-branch authorization, while stream/UDP ports stay L4 relays; see [known limitations](docs/known_limitations.md#service-mesh)), `east_west_gateway` (SNI-routed passthrough on 15443), `egress_gateway` (mTLS inbound on 15090 → external ServiceEntry backends)
- **Config consumption** — native `MeshSubscribe` gRPC (Ferrum-native), standard xDS ADS (CDS/EDS/LDS/RDS/SDS) with multi-CP failover and jittered exponential backoff, or a localized mesh config file (`FERRUM_MESH_FILE_CONFIG_PATH`, fail-closed startup + SIGHUP reload, no control plane)
- **SPIFFE identity** — extracted from mTLS peer certificates and HBONE W3C Baggage headers with trust-domain aliasing for federated multi-cluster. On the `internal` CA backend Ferrum can serve its own Workload API: X.509-SVIDs plus JWT-SVID mint/validate/bundle streaming (ES256, attested-subject-only, bounded lifetimes, operator-configured and externally-rotated signing material for restart/HA continuity). Serving a Workload API on the `spire` backend is refused at startup — that agent issues only the calling process's own identity — while the active SPIRE path continues to consume its X.509 SVID and trust bundles for peer verification ([#3617](https://github.com/ferrum-edge/ferrum-edge/issues/3617))
- **Mesh authorization** — identity-based `MeshPolicy` with `PolicyScope` filtering (MeshWide / Namespace / WorkloadSelector), DENY-first evaluation, Istio-compatible implicit deny semantics, principal/request/condition matching with glob patterns
- **Outbound traffic policy** — `REGISTRY_ONLY` auto-injects `mesh_outbound_registry` on outbound capture listeners to reject HTTP-family destinations outside known services, ServiceEntries, wildcard hosts, and workload addresses, and arms the matching stream-family gate. Resolved per workload as Istio `Sidecar.outboundTrafficPolicy` → mesh-wide `MeshConfig.outboundTrafficPolicy` → `FERRUM_MESH_OUTBOUND_TRAFFIC_POLICY`; a present object with omitted/null `mode` uses Istio's documented `ALLOW_ANY` default, while an unrepresentable Sidecar block (unsupported `egressProxy`, unknown/non-string `mode`) fails closed to `REGISTRY_ONLY` with field-specific CRD status. `ALLOW_ANY` gates nothing else — egress scope, authorization, mTLS identity, and relay guards still apply.
- **RequestAuthentication** — declares valid JWTs per workload scope (permissive: valid-not-required, matching Istio semantics). Auto-injects `jwks_auth` plugin from `MeshJwtRule` definitions
- **PeerAuthentication** — per-workload mTLS mode (strict/permissive/disable) with per-port overrides
- **Transparent DNS proxy** — resolves mesh ServiceEntry hosts and MeshService names to workload IPs, supports wildcard hosts, forwards non-mesh queries upstream (UDP/TCP, A/AAAA, EDNS(0))
- **Multi-cluster** — east-west gateways with SNI-routed passthrough, remote cluster trust federation via `TrustBundleSet`, cross-cluster SPIFFE identity validation
- **Egress gateway** — materializes HTTP-family proxies from `ServiceEntry` resources with `mesh_external` location and baggage stripping at egress
- **Istio/GAMMA observability** — RED metrics (`ferrum_mesh_requests_total`, `ferrum_mesh_request_duration_ms`) with source/destination workload labels, Telemetry API with per-scope tracing sampling, metric tag overrides (literal UPSERT plus a bounded CEL subset for request/response/workload/peer attributes compiled at reload), and access log filtering
- **HBONE protocol** — HTTP/2 CONNECT over mTLS for ambient topology with W3C Baggage identity propagation and percent-decoded SPIFFE principal extraction

### Kubernetes Mesh Translation

- **Gateway API route splits** — translates `HTTPRoute.backendRefs` and `GRPCRoute.backendRefs` into direct backends or generated weighted upstreams while preserving zero-weight rule capture semantics.
- **Istio VirtualService route splits** — translates `VirtualService.http[].route` into direct backends or generated upstreams, including prefix, exact, and regex URI matches. Applied on gateway proxies and, for mesh-bound VirtualServices, on the Sidecar (client-side, Experimental), NodeWaypoint and ServiceWaypoint data planes (a ServiceWaypoint terminates HTTP inside its bound Services' HBONE tunnels on `:15008` and serves their routes, issues #7500 and #7501): Ambient data planes do not apply `http[]` routes, and the VirtualService status reports `mesh_http_routes: sidecar_node_and_service_waypoint` (see [docs/mesh_supported_matrix.md](docs/mesh_supported_matrix.md)). A mesh route destination in another namespace needs a Gateway API `ReferenceGrant` in that namespace (refused as `FerrumAccepted=False`/`RefNotPermitted` otherwise) and is routed by Sidecar, NodeWaypoint and ServiceWaypoint data planes (NodeWaypoint and ServiceWaypoint authorize it against the destination namespace's AuthorizationPolicy and RequestAuthentication; issues #7499, #7501).
- **Istio AuthorizationPolicy** — translates ALLOW/DENY/AUDIT policies with Istio-compatible empty-rule semantics (ALLOW with no rules = allow-nothing)
- **Kubernetes sidecar injector** — admission webhook with annotation-controlled opt-in, SPIFFE ID derivation from pod namespace/service account, iptables/eBPF capture init containers

## Plugin System

- Built-in plugins with lifecycle hooks (request received, authenticate, authorize, before proxy, backend admission, after proxy, on final request/response body, on response body, on WebSocket frame, on UDP datagram, log)
- Priority-ordered execution with protocol-aware filtering (HTTP, gRPC, WebSocket, TCP, UDP)
- Multiple instances of the same plugin type per proxy (e.g., two `http_logging` for Splunk and Datadog) with optional `priority_override` for execution order control
- Three plugin scopes: **global** (all proxies), **proxy** (single proxy), **proxy_group** (shared across a subset of proxies) — scoped plugins replace global plugins of the same name. Proxy-group plugins share a single instance across all associated proxies, so stateful plugins (e.g., rate_limiting) share counters across the group
- Multi-authentication mode with first-match consumer identification
- Multi-credential rotation — consumers can have multiple active credentials of the same type (e.g., two API keys, two JWT secrets) for zero-downtime key rotation, configurable via `FERRUM_MAX_CREDENTIALS_PER_TYPE`
- Custom plugin database migrations — plugins declare migrations via `plugin_migrations()`, auto-discovered at build time, tracked separately in `_ferrum_plugin_migrations` with per-plugin version scoping. Supports cross-database SQL (PostgreSQL/MySQL/SQLite overrides). MongoDB plugins create their indexes idempotently from their committed background worker instead of SQL migrations

### Authentication Plugins

- **mTLS** — client certificate identity matching with per-proxy CA filtering
- **OAuth2 Introspection** — RFC 7662 bearer token validation with multi-provider routing, token cache, scope/role checks, and claim header fan-out
- **OIDC Relying Party** — browser login with authorization code + PKCE, encrypted gateway sessions, ID token validation, optional UserInfo merge, and logout
- **JWT** (HS256) — bearer token with configurable claim field
- **API Key** — header or query parameter lookup
- **Basic Auth** — HMAC-SHA256 password verification
- **HMAC** — versioned request signature verification with body integrity protection via Digest/Content-Digest (RFC 9530 / RFC 3230). The Ferrum profiles require exactly one of those headers; sending both, mixing RFC 9530 and legacy spellings, or presenting an unsupported algorithm fails closed. The default `ferrum-hmac-v2` profile binds a mandatory client nonce alongside namespace, consumer identity, authority, method, raw path/query, `Date`, and the literal digest field value, and makes each accepted request **single-use** by claiming that nonce against the shared replay authority before backend dispatch (`replay_scope` must be declared as `process` or, for multi-replica deployments, `shared` over Redis with an enforced no-eviction memory policy). The opt-in single-use `rfc9421` profile verifies RFC 9421 HTTP Message Signatures over `Signature-Input` / `Signature` with `hmac-sha256`, mandatory `Content-Digest`, and optional `required_components`. Every profile supports `signed_headers` to bind application headers and `max_body_bytes` to bound authenticated body buffering (10 MiB by default, at most 256 MiB).
- **JWKS Auth** — multi-provider JWKS JWT validation (key sets from a remote `jwks_uri`, OIDC discovery, inline `jwks`, or an admin-managed `managed://jwks/<id>#jwks` record that rotates without a reload) with claim-based authorization, optional mTLS certificate binding, single-use RFC 9449 DPoP proof checks (each accepted proof is claimed exactly once against the shared replay authority bound to a required exact `issuer` realm; `dpop_replay_scope` must be declared as `process` or, for multi-replica deployments, `shared` over Redis with an enforced no-eviction memory policy), and claim header fan-out
- **LDAP Auth** — LDAP directory authentication via direct bind or search-then-bind with optional AD group filtering
- **SOAP WS-Security** — WS-Security header validation with UsernameToken (PasswordText/PasswordDigest), X.509 signature verification, SAML 2.0 assertion validation (XMLDSIG signature verification against trusted IdP signing certs with enveloped-signature transform, Issuer/NotBefore/NotOnOrAfter/Audience checks, Subject NameID exported as `soap_ws_saml_subject`), timestamp freshness, and nonce replay protection (PasswordDigest binds the UsernameToken `Created` to the outer Timestamp inside a bounded freshness window, each nonce claim is retained for a fixed 93,601-second horizon — the widest acceptance window the schema admits anywhere, so no later reload can outlive a claim in either scope — and `nonce.replay_scope` must be declared as `process` or, for multi-replica deployments, `shared` over Redis); SOAP bodies are decoded from UTF-8 / UTF-16LE / UTF-16BE (BOM + charset) before validation while preserving original wire bytes

### Authorization & Security Plugins

- **Access Control** — consumer-based and group-based allow/deny lists (consumers declare `acl_groups` membership; plugins match via `allowed_groups` / `disallowed_groups`), plus exact external-principal allow/deny rules (`allowed_external_identities` / `disallowed_external_identities`) optionally scoped to the verifying authentication mechanism and/or the exact verifying authority (realm authority digest), so two providers of one mechanism are told apart
- **OPA** — Open Policy Agent authorization via the OPA Data API with fail-closed defaults, configurable decision pointers, request-header and credential redaction, verified external-identity realms, query and repeated-header ambiguity screening, opt-in decision obligations (upstream headers on allow, policy-shaped denials), a per-instance decision bulkhead, and `opa.decision` / `opa.reason` log metadata
- **Mesh Outbound Registry** — HTTP-family Host allowlist used by mesh `REGISTRY_ONLY` outbound policy. It is normally auto-injected from mesh slices but can also be configured directly on non-mesh gateways as a generic Host allowlist.
- **IP Restriction** — standalone IP/CIDR filtering
- **Geo Restriction** — GeoIP-based country allow/deny lists using MaxMind .mmdb database files
- **TCP Connection Throttle** — caps active TCP connections per Consumer or client IP
- **Adaptive Concurrency** — target-aware backend admission for HTTP, gRPC, and WebSocket; shrinks per-target in-flight limits when latency or failure signals rise and holds WebSocket permits for the session lifetime
- **Rate Limiting** — per-IP or per-consumer with configurable windows and optional header exposure; supports centralized Redis-backed mode (`sync_mode: "redis"`) for coordinated rate limiting across multiple data plane instances, with a `redis_failure_policy` that defaults to `local_fallback` — the configured quota keeps being enforced in each pod's memory during an outage, so a caller spread across the fleet gets one budget per pod until explicit `fail_closed` is set (Redis Cluster is screened and rejected, not supported). Compatible with any RESP-protocol server (Redis, Valkey, DragonflyDB, KeyDB, Garnet). TLS uses gateway-level `FERRUM_TLS_CA_BUNDLE_PATH` and `FERRUM_TLS_NO_VERIFY`. With `mcp_tool_calls` it counts MCP `tools/call` requests instead (each batch member is one charge; `notifications/*` methods are free, and a `tools/call` without an id is still charged), optionally per tool, and refuses with a JSON-RPC error an MCP client can surface
- **Request Size Limiting** — per-proxy request body size limits (lower than global default), Content-Length fast path + buffered body check
- **Response Size Limiting** — per-proxy response body size limits (lower than global default), Content-Length fast path + optional buffered body check
- **WAF** — content-pattern threat detection for HTTP-family traffic: SQLi (including blind, enumeration, and error-based), NoSQLi, XSS, command/template injection, JNDI/Log4Shell, Spring4Shell, Shellshock, OGNL/Struts, PHP and Node.js code injection, path traversal, LFI/RFI, SSRF, XXE, deserialization gadgets (Java, .NET, PHP, YAML, polymorphic JSON), prototype pollution, CRLF response splitting, restricted-file probes, and executable uploads across query, header, cookie, path, and body surfaces, plus response-side disclosure and data-leak rules. Body decode/normalization (unicode/HTML-entity/percent) defeats encoding evasion; tunable via paranoia levels, per-rule overrides and false-positive filters, exemptions, and monitor/enforce posture with bulk (`default_rule_action`) enforcement. Encoding-evasion heuristics (`FE-ENCODING-001`/`002`) stay monitor under that bulk switch until `rule_modes` promotes them. Body rules also govern complete WebSocket text/binary application messages in both directions on upgraded sessions (H1 Upgrade and H2/H3 Extended CONNECT), with fail-closed size/timeout policy. Optional raw TCP/UDP inspection (`stream` block) adds first-bytes and per-datagram signature matching over plaintext and decrypted TLS/DTLS payloads, plus a `tcp_require_tls` transport-shape guard. See [docs/waf.md](docs/waf.md)
- **Bot Detection** — User-Agent pattern blocking with allow-list support
- **CORS** — preflight handling with origin, method, and header validation
- **Security Headers** — injects response security headers with secure defaults (X-Content-Type-Options, X-Frame-Options, Referrer-Policy) plus opt-in HSTS, CSP, and Permissions-Policy, and strips fingerprinting headers (Server, X-Powered-By); arbitrary set/remove with CRLF-injection-safe values
- **Body Validator** — JSON Schema, XML, and gRPC protobuf validation
- **OpenAPI Validator** — request/response JSON contract enforcement generated from attached OpenAPI/Swagger specs via `x-ferrum-validate`, with block/log-only/disabled modes and emergency bypasses
- **Request Deduplication** — idempotency key-based deduplication for POST/PUT/PATCH requests with local in-memory and centralized Redis storage backends
- **Fault Injection** — probabilistic HTTP/gRPC aborts and latency injection, TCP stream-connect rejection/delay, and UDP/DTLS session-admission abort plus per-datagram abort/delay (isolated session workers; no shared-recv HOL) for chaos testing, with per-instance counters so proxy/group scopes stay independent, one decision per fault side per packet, optional `match.headers` targeting, and an optional `expires_at` experiment end
- **GraphQL** — query depth/complexity limiting, alias limiting, introspection control, per-operation rate limiting
- **gRPC-Web** — bidirectional protocol translation between gRPC-Web (browser) and native gRPC (HTTP/2), supporting binary and base64 text encoding modes with trailer frame embedding of `grpc-status`, binary `*-bin` metadata, and valid ASCII custom trailing metadata (hop-by-hop / forbidden / invalid fields excluded); response media type is negotiated from `Accept` (with q-values/wildcards, message-format suffix preservation, and fail-closed refusal when Accept is malformed or fully unacceptable)
- **gRPC Method Router** — per-method access control (allow/deny lists) and per-method rate limiting with metadata enrichment
- **gRPC Deadline** — `grpc-timeout` enforcement, default injection, max capping, and gateway processing time subtraction

### AI / LLM Plugins

- **AI Federation** — HTTP-only AI gateway, buffered by default, for 11 providers (OpenAI, Anthropic, Google Gemini/Vertex, Azure OpenAI, AWS Bedrock, Mistral, Cohere, xAI, DeepSeek, Meta Llama, Hugging Face). Clients send OpenAI Chat Completions JSON; the plugin translates supported native request shapes, authenticates with API keys, Google OAuth2, or AWS SigV4, and normalizes bounded responses back to OpenAI JSON before the ordinary backend transport is entered. Provider endpoints require HTTPS by default; a custom HTTP endpoint needs the explicit per-provider `allow_plaintext` opt-in. Supports model routing/mapping, priority fallback with separate pre-wire, ambiguous-outcome, and protocol-error controls, optional passive per-provider circuit breakers with one half-open probe, bounded provider/OAuth/request/normalized bodies, and bounded concurrent provider chains. The opt-in `streaming` block (disabled by default) adds a non-buffering path that commits ONE provider before the first byte and relays that provider's OpenAI-contract SSE incrementally; with streaming off or the matched provider ineligible, a `"stream": true` request still returns `501` unless the separate AI Stream Router claimed it. Native gRPC/protobuf is not supported. Writes token metadata for downstream rate limiting and logging
- **AI Stream Router** — streaming counterpart to AI Federation that makes Ferrum an OpenAI-compatible **streaming** AI gateway. Claims only `"stream": true` OpenAI Chat Completions requests and preserves true end-to-end SSE streaming by rewriting the routing decision (`route_override_*`) instead of making an internal buffered call. Strips every canonical client credential header plus the route's own authentication locations and injects the provider's, and verifies third-party HTTPS providers against public roots only (no gateway-global CA, no-verify, or client certificate); `openai`/`openai_compatible`/`azure_openai` providers pass through (optional `stream_options.include_usage` injection), `anthropic` requests are translated to the Messages API (including modern tool-call / tool-result history and legacy `function_call` / `role: "function"`) with Anthropic SSE normalized to OpenAI `chat.completion.chunk` events, and `google_gemini` requests are translated to Gemini/`streamGenerateContent` (including `response_format` structured output and round-tripped thought signatures) with native SSE and JSON array/object streams normalized the same way (content/role deltas, multi-candidate indexes, finish/safety/usage, function calls, bounded provider errors); base64 data-URL images translate to native image parts, and unrepresentable OpenAI parameters are refused rather than dropped under fail-closed premature-EOF / content-coding / size bounds. Re-asserts its provider credential boundary over the FINAL backend-visible header map and revalidates the final provider-visible model policy and route before dispatch, so a later `request_transformer` rule cannot leak a normal-backend secret to the provider, restore a client credential, or swap the routed model (GHSA-xhp5-hqj8-3mwg). Composes with AI Federation (which handles the non-streaming path), and stands `request_mirror`, `serverless_function`, `mcp_gateway`, and `mesh_route_dispatch` down on a claimed request, through a private typed claim rather than the public `ai_stream_router_claimed` observability marker
- **AI Semantic Firewall** — semantic LLM request/response policy before provider routing/cache: built-in packs for prompt injection, jailbreaks, system prompt exfiltration, data exfiltration intent, indirect prompt injection, tool abuse, and response leakage, plus customer allow/deny topics, custom rules, dry-run rollout, fail-open/fail-closed provider behavior, and hashed audit metadata
- **AI Token Metrics** — extract token usage (prompt, completion, total) from LLM responses (OpenAI, Anthropic, Google, Cohere, Mistral, Bedrock, TGI) into transaction metadata for downstream observability. Streamed SSE and AWS event-stream responses are metered incrementally by default without buffering; `buffer_streaming_responses: true` is needed only for content-coded (gzip/br) SSE origins and disables live delivery
- **AI Request Guard** — validate and constrain AI requests: model allow/block lists, max_tokens enforcement (reject or clamp), message count limits, prompt length limits, temperature range, system prompt blocking
- **AI Rate Limiter** — HTTP-only token-aware rate limiting per consumer or IP with sliding window, auto-detecting provider format from responses; native gRPC is unsupported (protobuf frames have no usable usage schema, so it is not attachable to the gRPC protocol view); supports centralized Redis-backed mode for cross-instance token budget coordination. Compatible with any RESP-protocol server (Redis, Valkey, DragonflyDB, KeyDB, Garnet). TLS uses gateway-level settings
- **AI Prompt Shield** — PII detection and redaction in prompts with built-in patterns (SSN, credit card, email, phone, API keys, AWS keys, IBAN) and custom regex support; `scan_fields: mcp_arguments` screens only the `params.arguments` of MCP `tools/call` requests
- **AI Prompt Compressor** — shorten admitted OpenAI Chat/Text Completions prompts with a strictly bounded model-free statistical (extractive) filter. Rewrites configured-role `messages[].content` and legacy `prompt`, preserves matching-backtick code, URLs, Unicode numbers, common identifiers, negations, and nested `preserve_tag` text, removes configured markers through a bounded fallback even when compression is skipped, and records final-representation per-instance plus aggregate savings metadata. Successful compression rewrites intentionally reserialize the whole JSON body
- **AI Semantic Cache** — LLM response caching with normalized exact-match keys by default, optional embedding-based semantic similarity through configurable OpenAI-compatible, Voyage/Claude, Cohere, Gemini/Vertex, Mistral, or Bedrock embedding formats, local HNSW vector search, and local or Redis exact-response storage
- **AI Response Guard** — output-side content guardrails: PII detection in responses, blocked phrase filtering, and response format validation
- **AI Tool Governor** — deterministic allow/deny/redact/approval policy for AI tool/function calls, enforced on concrete tool names and arguments (max size, required args, JSON Schema, blocked-arg regexes) rather than intent. Screens request tool definitions (`tools[]`/`functions[]`), buffered response tool calls (`choices[].message.tool_calls[]` and legacy `function_call`), and streaming SSE tool-call deltas (held until the call is complete and cleared by policy/approval, then released — or the stream is cut with a terminal SSE error event, never leaking the held call). Optional MCP `tools/call` and A2A JSON-RPC method policy, an optional approval webhook with decision caching, dry-run rollout, and hashed audit metadata (raw arguments never logged or placed in metadata by default). Complements `ai_semantic_firewall`: the firewall catches intent, the governor enforces deterministic tool/action policy
- **AI Transcript Audit** — controlled AI payload capture for compliance/audit: redacted request/response excerpts (shared PII patterns with prompt shield / response guard), keyed HMAC-SHA256 body hashes over the exact observed bytes (keyed with `redaction.hash_secret` for fleet-stable digests, else a per-process random key; never an unkeyed or canonicalized JSON digest, so a collector recomputes them from the raw bytes and semantically equal JSON with different whitespace or key order hashes differently), model/provider, token/guardrail/tool/cache metadata, sampling with always-capture-on-guardrail/error, per-minute caps, and asynchronous batched HTTP export to a collector. Capture modes `metadata_only`/`redacted_body`/`full_body`/`hash_only`; never blocks the proxy hot path unless configured fail-closed on buffer overflow or sink failure. MCP `tools/call` requests (singletons and batches) are audited too, with the consumer, public tool name, keyed arguments hash, optional redacted arguments, and the JSON-RPC outcome of each call
- **MCP Gateway** — Agent Tool Gateway for HTTP-based MCP JSON-RPC traffic. Supports transparent proxying, aggregate-router initialize/catalog/session mediation, namespaced `tools/list` and `tools/call` routing, basic resource/prompt routing, bounded JSON-RPC batch admission/response handling, MCP Streamable HTTP event streams over HTTP/1.1, HTTP/2, and native HTTP/3 (a POST carrying a JSON-RPC request is always answered on that POST — `application/json` when the gateway already holds the result, its own `text/event-stream` carrying the governed bytes when the result had to be fetched upstream — while `202` stays reserved for notification-only POSTs; one GET listener per session carries server-to-client traffic and never a POST request's response, with an explicit `Last-Event-ID` resuming the stream an earlier POST began from the same retained-event ring; identities opened before catalog/upstream work so `notifications/cancelled` can suppress an in-flight result and its POST stream closes carrying no message, responses routed by a bounded type-sensitive JSON-RPC request/stream identity, one retained-event ring with a single byte budget, bounded listener lifetime with keepalive plus supersession of a stalled listener, and unconditional teardown on disconnect, session delete, idle eviction, and reload), tool argument and optional tool-result JSON Schema validation (`validation.validate_tool_results`), deny/hide tool policy, and `mcp.*` metadata for existing Ferrum policy, logging, tracing, chargeback, and alerting plugins
- **A2A Gateway** — Agent-to-Agent gateway for HTTP/HTTPS JSON-RPC, HTTP+JSON/REST, and gRPC/grpcs A2A traffic. Supports transparent proxying, standard method detection, lightweight method allow/deny policy, HTTP and unary gRPC Agent Card URL rewriting, streaming-safe SSE/gRPC pass-through, and `a2a.*` metadata for existing Ferrum policy, logging, tracing, chargeback, and alerting plugins

### WebSocket Plugins

- **WebSocket Message Size Limiting** — enforces maximum frame sizes on WebSocket connections, closing with code 1009 (Message Too Big) on violation
- **WebSocket Rate Limiting** — per-connection frame rate limiting using token bucket algorithm, or an aggregate budget shared by every session of one consumer, client IP, or proxy (`limit_by`), closing with code 1008 (Policy Violation) on excess; supports Redis-backed mode that externalizes per-connection counters with per-plugin/gateway-instance key namespacing (per-connection budgets are not portable across reconnects or rebuilds; aggregate budgets are keyed by their identity and shared by every replica of the policy). Compatible with any RESP-protocol server (Redis, Valkey, DragonflyDB, KeyDB, Garnet). TLS uses gateway-level settings
- **WebSocket Frame Logging** — logs frame metadata (direction, type, size, connection ID) without transforming frames

### UDP Plugins

- **UDP Rate Limiting** — per-client-IP datagram and byte rate limiting for UDP proxies; supports centralized Redis-backed mode. Compatible with any RESP-protocol server (Redis, Valkey, DragonflyDB, KeyDB, Garnet)

### Serverless Function Plugin

- **Serverless Function** — invoke AWS Lambda, Azure Functions, or Google Cloud Functions as middleware. Pre-proxy mode enriches requests with function-computed headers; terminate mode returns function responses directly for HTTP and native unary gRPC (JSON contract with raw protobuf message bytes plus protocol-owned status/trailers; gRPC-Web terminate unsupported). Supports SigV4 signing for AWS, function key auth for Azure, and bearer token auth for GCP. Cloud credentials fall back to environment variables when not set in plugin config (`AWS_ACCESS_KEY_ID` and the other AWS SDK names; `FERRUM_PLUGIN_SECRET_AZURE_FUNCTIONS_KEY` / `FERRUM_PLUGIN_SECRET_GCP_CLOUD_FUNCTIONS_BEARER_TOKEN` for Azure and GCP). Process-environment AWS credentials are signed only for official AWS Lambda endpoints of the configured region unless `allow_custom_endpoint_with_ambient_credentials` is set; `ai_federation` scopes Bedrock the same way. `aws_credentials: default_chain` (builds with `secrets-aws`) signs with the workload identity — EKS IRSA, ECS task role, EC2 instance profile — refreshed before expiry under the same endpoint scope. `payload_format: aws_api_gateway_v2` lets terminate mode front existing API Gateway (HTTP API, payload format 2.0) Lambda handlers. Lambda Invoke API failures (throttling, access denied, missing function) follow `on_error` instead of reaching the client.

### Response Mock Plugin

- **Response Mock** — returns configurable mock responses without proxying to the backend. Mock rule paths are relative only for prefix `listen_path` values (trailing slashes trimmed before stripping); exact (`=`), regex (`~`), root (`/`), and host-only proxies match the full request path (see the listen-path scope table in `docs/plugins.md`). Supports matching by HTTP method and path pattern (exact or regex with `~` prefix, served from a construction-time exact-path index and a combined regex prefilter), optional exact request header / query parameter conditions (`match`), configurable status codes, headers, body, and optional latency simulation via `delay_ms` (bounded by the shared fault-delay ceiling, budget, and shutdown / peer cancellation). Rule count, body, and header sizes are bounded at construction. A `2xx` rule never claims a successful WebSocket handshake: it fails closed with `500` on every frontend. When `passthrough_on_no_match` is true, unmatched requests continue to the real backend. Supports HTTP and WebSocket upgrade handshakes only — native gRPC is excluded because plugin rejects normalize to trailers-only errors that discard configured bodies. Useful for early API testing, contract testing, and local development

### Spec Expose Plugin

- **Spec Expose** — exposes API specification documents (OpenAPI, Swagger, WSDL, WADL) through `GET` and bodyless `HEAD` on a canonical `/specz` sub-path of each prefix-based listen path, including trailing-slash prefixes. Origin `Content-Encoding` (`gzip` / `x-gzip`, `br`, `identity`) is decoded to identity before cache and `/specz`; unsupported coding is HTTP 502. Without an explicit trusted override, only supported spec media types are preserved from upstream and every other value falls back to `application/octet-stream`; responses include `nosniff`. The unauthenticated endpoint uses bounded single-flight fetch admission, short negative-cache backoff, response-size limits, egress screening, credential-safe diagnostics, and fail-closed custom-CA handling. It short-circuits before authentication but after IP and bot controls.

### SSE Plugin

- **SSE** — Server-Sent Events stream handler. Validates inbound SSE client criteria (GET method, `Accept: text/event-stream`), shapes requests for backends (strips `Accept-Encoding`, forwards bounded `Last-Event-ID` without logging the raw value), and ensures proper streaming response headers (conservative `Cache-Control` merge with `no-cache`, `X-Accel-Buffering: no`; no HTTP/1-only `Connection: keep-alive` on H2/H3). Optionally forces `text/event-stream` content type and wraps non-SSE responses into SSE event framing with terminal newline fidelity; wrapping implies a client-visible SSE media type and composes with content-type forcing.

### Transform Plugins

- **Request Transformer** — add, remove, update, or rename headers, query parameters, and JSON body fields with dot-notation paths and array indexing. Strict config validation (unknown ops/targets, missing values, CR/LF in headers rejected at plugin load). `rename` rolls back on failed destination writes; array-index rename is rejected to prevent silent data loss
- **Response Transformer** — add, remove, update, or rename response headers and JSON body fields with the same validation and rollback guarantees as `request_transformer`. Header rules also run on gateway-generated rejection responses
- **Compression** — on-the-fly response compression (gzip, brotli, and opt-in zstd) with Accept-Encoding negotiation, content-type filtering, minimum body size threshold, bounded `spawn_blocking` codec offload with Prometheus saturation/failure counters, identity restore on encode abort, and optional request decompression with hard-capped zip-bomb / amplification protection and fail-closed Content-Encoding list parsing
- **Response Caching** — cache backend responses with TTL, cache key rules, and conditional caching
- **Request Mirror** — duplicate live proxy traffic to a secondary destination for shadow testing, validation, or migration checks. Fire-and-forget — mirror latency never blocks the primary client response. Configurable deterministic evenly spaced percentage sampling (0.1% granularity; no contiguous 1,000-request prefix), optional body forwarding (binary-safe; the finalized body is copied once into an owned `Bytes` per selected mirror instance — the primary buffer is untouched — and charged to that instance's retained-byte + `max_in_flight` budgets), finite absolute mirror deadlines covering every shared-client retry even when primary `backend_read_timeout_ms` is zero, keep-alive-safe bounded response drains, protocol-valid mesh `-shadow` Host values (IPv4/IPv6 literals unchanged), deny-by-default stripping of origin-bound credentials (headers and query) to distinct mirror origins (fail-closed allowlist opt-in; primary request-target unchanged), and authenticated Prometheus `ferrum_request_mirror_*_total` lifecycle counters. Mirror response metadata flows through transaction logs
- **Request Termination** — return static responses without proxying

### Load Testing Plugin

- **Load Testing** — on-demand proxy load testing triggered by an `X-Loadtesting-Key` header. Spawns concurrent virtual clients that send requests back through the gateway's own proxy listener, exercising the full pipeline (routing, auth, rate limiting, backend dispatch, logging). Supports gradual client ramp-up, HTTPS loopback with scoped TLS no-verify, and multi-node fan-out via `gateway_addresses` to trigger independent load tests on remote gateway instances

### Observability Plugins

- **Stdout Logging** — JSON transaction summaries
- **HTTP Logging** — batched delivery to external endpoints with retry and custom headers (Datadog, Splunk, New Relic, Sumo Logic, Axiom, Logtail, Elastic, Azure Monitor, and more)
- **Loki Logging** — batched delivery to Grafana Loki with label-based stream grouping, gzip compression, and multi-tenant support
- **UDP Logging** — batched delivery to external UDP/DTLS endpoints with optional DTLS encryption and client certificate support
- **TCP Logging** — batched newline-delimited JSON delivery to a remote TCP or TLS endpoint
- **WebSocket Logging** (`ws_logging`) — batched delivery of transaction, stream, and WebSocket-disconnect entries to a remote `ws://`/`wss://` endpoint
- **Kafka Logging** — asynchronous delivery of HTTP and stream summaries to Apache Kafka (librdkafka handles batching, compression, and delivery retries)
- **StatsD Logging** — request, stream, and WebSocket-disconnect metrics sent over UDP to StatsD-compatible servers (StatsD, Datadog, Telegraf)
- **Transaction Debugger** — verbose request/response diagnostics via `tracing::debug` with header redaction (development only)
- **Correlation ID** — UUID generation and propagation
- **Prometheus Metrics** — exposition format endpoint
- **Proxy Alerts** — per-proxy / per-team in-gateway anomaly notifications. Watches `log()` / `on_stream_disconnect()` / WebSocket disconnect hooks and dispatches to Slack / Microsoft Teams / Discord / PagerDuty Events API v2 / Opsgenie Alert API v2 / generic webhook / SMTP email (STARTTLS or implicit TLS, never plaintext) when configured rules breach. Rule types: error rate %, status-code count, gRPC-status count/rate (terminal application codes `0..=16` or `OTHER`, independent of HTTP status), latency percentile (p50/p95/p99 of backend or stream duration via fixed log-scale buckets), error-class spike (DNS / TLS / connect failures), stream disconnect-cause spike. Per-`(rule, proxy, channel)` cooldown, opt-in recovery notifications, optional UTC quiet hours. Channel layer lives in the reusable `src/notifications/` module — see `docs/notifications.md` and `docs/proxy_alerts.md`
- **Runtime Metrics Endpoint** — JWT-gated `/metrics/runtime` JSON snapshot with process/system metrics, HTTP status windows, error classes, DNS outcomes, backend pool churn, TCP reset counts, bounded log counters, and overload state
- **API Chargeback** — per-consumer API usage charge tracking with three pricing dimensions: per-call pricing by HTTP status code (`pricing_tiers`), bandwidth pricing per byte sent/received (`bandwidth_pricing`), and per-connection pricing for stream sessions (`stream_connection_pricing`). Bandwidth and stream-session charges cover TCP / TCP+TLS / UDP / DTLS proxies in addition to HTTP / gRPC / WebSocket, so L4 traffic appears in chargeback output. Exposed via `/charges` admin endpoint in Prometheus and JSON formats for external billing integration
- **API Chargeback Sink** (`api_chargeback_sink`) — durable ClickHouse export of chargeback records with its own queue, on-disk spool, and replay, independent of `api_chargeback`; see [docs/plugins/api_chargeback_sink.md](docs/plugins/api_chargeback_sink.md)
- **OpenTelemetry Tracing** — W3C Trace Context propagation + OTLP/HTTP span export with batching, custom headers, rich semantic attributes, and propagation-only mode. Mesh Telemetry can also fan out sampled spans from `workload_metrics` to inline Zipkin, Datadog, Lightstep, and OpenTelemetry providers
- **Customizable Transaction Log Schema** — per-plugin `schema:` (or shared `transaction_log_schema` with `schema_ref:`) lets operators rename keys, drop fields, reorder output, inject static stamping, emit derived fields (`status_class`/`outcome`/`backend_host`/`summary_kind`), flatten metadata, and choose timestamp format — without forking the gateway. Applies to stdout / http / tcp / udp / ws / kafka / loki JSON output and statsd tag rename / omit. Sensitive-key redaction always applies. See `docs/log_schema.md`.

## Connection Pooling

- Lock-free connection reuse with per-proxy pool keys (thread-local key buffers for zero-allocation cache hits)
- **Arc-wrapped upstream targets** — load balancer selections are cheap pointer bumps, not struct clones
- Global defaults with per-proxy overrides (max idle, idle timeout, keep-alive, HTTP/2)
- HTTP/2 multiplexing via ALPN negotiation
- TCP and HTTP/2 keep-alive with configurable intervals
- **Startup pool warmup** — pre-establishes backend connections (reqwest, gRPC, HTTP/2, HTTP/3) after DNS warmup to eliminate first-request cold-start latency (configurable via `FERRUM_POOL_WARMUP_ENABLED`)

## Adaptive Buffer Sizing

- **Per-proxy adaptive copy buffers** — tracks bytes transferred per connection (EWMA) and selects optimal `copy_bidirectional` buffer sizes for TCP proxy and WebSocket tunnel connections. Small-message protocols get 8 KiB buffers (saves memory at scale), bulk transfers get 256 KiB buffers (reduces syscall overhead). Inspired by Envoy's watermark-based memory class bucketing.
- **Per-proxy adaptive UDP batch limits** — tracks datagrams per recv wakeup cycle (EWMA) and selects per-proxy batch drain limits. Quiet proxies yield faster to the event loop (64 dgrams), burst proxies drain more per cycle (6000 dgrams).
- Four buffer size tiers (8 KiB, 32 KiB, 64 KiB, 256 KiB) and four batch limit tiers (64, 256, 2000, 6000)
- Lock-free hot path: DashMap read + AtomicU64 load + three comparisons per lookup
- Configurable EWMA alpha, min/max buffer bounds, and defaults via `FERRUM_ADAPTIVE_BUFFER_*` env vars
- Enabled by default; disable with `FERRUM_ADAPTIVE_BUFFER_ENABLED=false` / `FERRUM_ADAPTIVE_BATCH_LIMIT_ENABLED=false`

## High-Concurrency & Runtime Tuning

- **jemalloc** memory allocator (Linux/macOS) for reduced fragmentation at scale
- **Exclusive multi-accept** — N parallel accept loops per proxy port on duplicated fds of one exclusive listen socket (auto-detects CPU cores via `FERRUM_ACCEPT_THREADS`). A second process cannot bind the same TCP proxy address/port; `SO_REUSEPORT` is never used for this fan-out
- Configurable TCP listen backlog (default 2048) for burst absorption
- Connection limit (`FERRUM_MAX_CONNECTIONS`, default 100k): connections over the limit are closed immediately, not queued, and the overload manager closes new ones from 95% of the limit by default
- Server-side HTTP/2 `max_concurrent_streams` (default 1000) to bound per-connection resource usage
- Configurable tokio worker and blocking thread counts with auto-detection
- **CPU-scaled DashMap shard counts** for hot pool/cache maps — connection pools (HTTP/H2/gRPC/H3), DNS cache, per-IP request counters, and router prefix/regex caches all size their internal shard arrays to `next_power_of_two(max(64, num_cpus * 16))` (`FERRUM_POOL_SHARD_AMOUNT=0` auto, or operator-set). The DashMap default of `4 * num_cpus` shards starves on writes at high cardinality (1K+ unique pool keys, distinct client IPs); larger shard counts give concurrent inserts/removals enough independent locks to actually parallelise
- **Linux socket optimizations** :
  - `TCP_FASTOPEN` on server sockets — saves 1 RTT for repeat clients with cached TFO cookies, configurable queue length (`FERRUM_TCP_FASTOPEN_ENABLED`, `FERRUM_TCP_FASTOPEN_QUEUE_LEN`)
  - `IP_BIND_ADDRESS_NO_PORT` on all outbound sockets (HTTP/2 pool, gRPC pool, TCP stream proxy, HTTP/3 QUIC) — defers ephemeral port allocation to `connect()` for 4-tuple co-selection, preventing port exhaustion under high outbound connection rates
  - **Port exhaustion detection** — EADDRNOTAVAIL errors are classified as `PortExhaustion` across all connection paths, logged at `error` level with remediation guidance, and tracked via a monotonic counter on `GET /overload`
- **Lazy timeout initialization** — defers tokio timer wheel allocation until the inner future returns `Pending`, so fast-path operations (e.g., buffered I/O reads that complete immediately) never allocate a timer

## Intelligent Cache & Load Management

- **Frequency-aware router cache eviction** — Count-Min Sketch tracks access frequency for cached route lookups, with TinyLFU-inspired eviction that samples entries and removes the least frequently accessed. Prevents scanner traffic and one-off paths from evicting hot route entries
- **RED-style adaptive load shedding** — Random Early Detection probability ramping between pressure and critical thresholds in the overload manager. Instead of a hard cliff from "accept all" to "reject all", drop probability increases smoothly as resource pressure rises, giving the system time to recover gracefully
- **Cacheability predictor for response caching** — learns which cache keys consistently produce uncacheable responses (no-store, private, non-2xx) and short-circuits cache lookups for those keys, avoiding wasted DashMap reads on the hot path.

## Bounded In-Memory Caches

All in-memory caches are bounded to prevent unbounded memory growth under adversarial or high-cardinality traffic:

- **Router cache** — auto-scales with proxy count (`FERRUM_ROUTER_CACHE_MAX_ENTRIES`), separate prefix and regex partitions with negative-lookup caching
- **DNS cache** — bounded by `FERRUM_DNS_CACHE_MAX_SIZE` (default 10,000 entries) with TTL-based expiration and stale-while-revalidate
- **Circuit breaker cache** — capped at `FERRUM_CIRCUIT_BREAKER_CACHE_MAX_ENTRIES` (default 10,000) with stale entry pruning on config reload
- **Status code counters** — capped at `FERRUM_STATUS_COUNTS_MAX_ENTRIES` (default 200) with common codes pre-populated at startup
- **Per-IP request counters** — periodic cleanup of zero-count entries via `FERRUM_PER_IP_CLEANUP_INTERVAL_SECONDS` (default 60s)
- **Plugin caches** — `max_entries` is configurable on `response_caching`, `ai_semantic_cache`, `request_deduplication`, and `api_chargeback`; `max_cache_entries` on `ldap_auth` and per provider on `oauth2_introspection` (`providers[].max_cache_entries`); the SOAP nonce cache uses `nonce.max_cache_size`. All are paired with TTL-based eviction and stale entry cleanup. The rate-limiting family (`ai_rate_limiter`, `ws_rate_limiting`, `udp_rate_limiting`, `graphql`, `grpc_method_router`) is different: it uses hardcoded entry ceilings (50,000-100,000) that are **not** configurable, except that `rate_limiting` exposes its 100,000-key ceiling as `max_state_entries` (1–10,000,000); supplying `max_entries` to any of those plugins is rejected as an unknown config key
- See [docs/cache_management.md](docs/cache_management.md) for the full cache inventory and tuning reference

## TLS & Security

- Plaintext listener disable — set port to `0` to prevent HTTP proxy, admin HTTP, or gRPC listeners from binding (TLS-only operation)
- Frontend TLS termination on proxy and admin listeners
- Frontend mTLS with client certificate verification
- Backend mTLS with per-proxy certificate configuration
- CP/DP gRPC channel TLS and mTLS (one-way TLS or mutual certificate verification)
- DTLS 1.2/1.3 frontend termination and backend origination (ECDSA P-256/P-384)
- Configurable cipher suites, key exchange groups, and protocol versions
- Database TLS/SSL with PostgreSQL, MySQL, and MongoDB support (mTLS client cert auth for all three)
- ACME certificates: import ACME-issued certificates and serve them through `acme://` TLS sources on every build; ordering, finalization and automatic renewal (HTTP-01, TLS-ALPN-01, DNS-01) need the optional `acme` Cargo feature, which is **not** in published release binaries or images (build with `--features acme,cloud-secrets`, or `docker build --build-arg FEATURES=acme,cloud-secrets .`; for an `-ebpf`/`-ebpf-tools` image build the `runtime-ebpf`/`runtime-ebpf-tools` target with `FEATURES=acme,cloud-secrets,ebpf`)
- Protocol-level request validation (anti-smuggling, desync prevention):
  - HTTP/1.x: Content-Length + Transfer-Encoding conflict rejection
  - All versions: Multiple Content-Length with mismatched values rejection
  - HTTP/1.0: Transfer-Encoding rejection (RFC 9112 §6.2 — no chunked in 1.0)
  - All versions: Content-Length non-numeric value rejection (RFC 9110 §8.6)
  - HTTP/1.x: Multiple Host header rejection
  - HTTP/1.1: missing Host header rejection (RFC 9112 §3.2.2; empty `Host:` is invalid; HTTP/1.0 and absolute-form request-targets that already carry an authority are not rejected)
  - HTTP/1.1: absolute-form request-target authority disagreeing with the Host header rejected (RFC 9112 §3.2.1; scheme-default-port normalized, HTTP/1.0 not rejected)
  - HTTP/2 and HTTP/3: missing both `:authority` and Host rejection (RFC 9113 §8.3.1 / RFC 9114 §4.3.1; `:authority`-only and Host-only remain valid)
  - HTTP/2: TE header restricted to "trailers" only
  - All versions: TRACE method blocked (anti-XST)
  - gRPC: POST method enforcement
  - WebSocket: Sec-WebSocket-Key format validation (base64 16-byte nonce)
  - WebSocket: Per-proxy Origin validation (`allowed_ws_origins`) for CSWSH protection
- Admin API security headers (X-Content-Type-Options, Cache-Control, X-Frame-Options)
- Request-header arrival timeout for slowloris protection on every frontend — HTTP/1.1, HTTP/2, and HTTP/3 (`FERRUM_HTTP_HEADER_READ_TIMEOUT_SECONDS`; `0` disables)
- Hop-by-hop header stripping per RFC 9110 §7.6.1 (including Proxy-Authenticate)
- Backend egress / SSRF policy (`FERRUM_BACKEND_ALLOW_IPS` mode + `FERRUM_BACKEND_ALLOW_CIDRS`/`FERRUM_BACKEND_DENY_CIDRS` + a dangerous-range baseline) with three-layer enforcement (config-time, DNS-resolution-time, connection-time). **Secure by default**: cloud-metadata/link-local, multicast, and unspecified ranges are blocked even under the default `both` (loopback and RFC1918 stay reachable), so a fresh deployment is not an unrestricted SSRF bridge while internal-service backends still work. DNS-rebinding-safe — every fresh resolve and cache insertion is screened. See [docs/configuration.md](docs/configuration.md#backend-egress--ssrf-protection)
- UDP response amplification protection (`udp_max_response_amplification_factor` per-proxy, cumulative per-request budget; Gateway API `UDPRoute` listeners get a finite default of 8.0 plus Ferrum `UDPResponseAmplificationPolicy`) with symmetric `on_udp_datagram` plugin hooks (client→backend and backend→client)
- Per-IP concurrent request limiting (`FERRUM_MAX_CONCURRENT_REQUESTS_PER_IP`) with RAII Drop guard for leak-free tracking across 30+ return paths
- Admin API IP allowlist (`FERRUM_ADMIN_ALLOWED_CIDRS`) — TCP-level rejection before TLS handshake or request processing
- Admin API connection cap (`FERRUM_ADMIN_MAX_CONNECTIONS`, default 1024; optional per-IP `FERRUM_ADMIN_MAX_CONNECTIONS_PER_IP`) — bounds management-plane connections independently of the data-plane `FERRUM_MAX_CONNECTIONS`; enforced after the CIDR allowlist and before the TLS handshake, with `ferrum_admin_active_connections` / `ferrum_admin_rejected_connections_total` metrics
- CP gRPC pre-authentication connection cap (`FERRUM_CP_GRPC_MAX_CONNECTIONS`, default 1024; per-IP `FERRUM_CP_GRPC_MAX_CONNECTIONS_PER_IP`, default 64) — bounds unauthenticated CP gRPC sockets before any TLS/mTLS handshake task is allocated and through the served HTTP/2 session, shared across certificate reloads, with `ferrum_cp_grpc_active_connections` / `ferrum_cp_grpc_rejected_connections_total` metrics
- Finite bearer authorization leases for ConfigSync, local/cross-cluster native MeshSubscribe, and SotW/delta ADS — streams close at verified JWT expiry, accepted-key removal, or `FERRUM_CP_GRPC_MAX_STREAM_LIFETIME_SECONDS` without heartbeat renewal; fixed-cardinality termination metrics distinguish the cause
- Via header (RFC 9110 §7.6.3) on request and response paths, on by default (`FERRUM_ADD_VIA_HEADER=false` disables it)
- Opt-in Forwarded header (RFC 7239) alongside X-Forwarded-* (`FERRUM_ADD_FORWARDED_HEADER`); when enabled Ferrum owns the outbound value and discards client-supplied `Forwarded` on every backend transport
- Certificate Revocation List (CRL) checking across all TLS/DTLS surfaces (`FERRUM_TLS_CRL_FILE_PATH`) — full-chain revocation including issuing intermediates, enforced CRL validity windows at admission and at handshake time, and retained tolerance for chains no configured CRL covers

## DNS Caching

- In-memory async cache with startup warmup (backends, upstreams, plugin endpoints)
- Background refresh at configurable TTL threshold (default 90%) with stale-while-revalidate, bounded by `FERRUM_DNS_MAX_CONCURRENT_REFRESHES` (default 64)
- Per-proxy TTL overrides and static hostname overrides
- Shared resolver for all outbound HTTP clients including plugins

## CLI

- Six subcommands: `run` (foreground gateway), `validate` (config check), `reload` (SIGHUP — a config reload in file mode and in mesh mode with a local file/xDS config source; a logged no-op in every other mode), `health`, `version`, `ambient-udp-preflight` (privileged Ambient UDP node preflight)
- Smart path defaults — `ferrum-edge run` works zero-config when `./ferrum.conf` and `./resources.yaml` exist
- Mode inference — file mode is inferred when a spec path is available (`--spec`, `FERRUM_FILE_CONFIG_PATH`, or smart path discovery) and no mode is configured
- Configuration precedence: CLI flag > env var > conf file > smart defaults > hardcoded defaults
- See [docs/cli.md](docs/cli.md) for the full reference

## Configuration & Admin

- Admin REST API with JWT authentication and read-only mode
- Full CRUD for proxies, consumers, plugin configs, and upstreams
- Credential type whitelist enforcement on consumer credential endpoints
- Config version validation on restore endpoint
- Database error masking in API responses (internal details logged, not exposed)
- Batch operations and full config backup/restore
- API Spec import — submit OpenAPI/Swagger documents to atomically provision proxy + upstream + plugins as a bundle (`POST /api-specs`); see [docs/api_specs.md](docs/api_specs.md)
- Zero-downtime config reload via DB polling (database/cp modes), CP push over gRPC (dp mode), or SIGHUP (file mode, and mesh mode with a local file/xDS config source). Modes without a SIGHUP reload path log the signal and ignore it
- Atomic config swap via ArcSwap (no partial config visible to requests)
- Incremental database polling from a durable, indexed change log, with full config validation

## Resilience

- In-memory config cache survives source outages (DB, file, gRPC)
- Startup failover with externally provisioned backup config (`FERRUM_DB_CONFIG_BACKUP_PATH`)
- Multi-URL database failover (`FERRUM_DB_FAILOVER_URLS`) with automatic ordered connection failover. MongoDB replica sets handle failover natively via the connection string
- DP multi-CP failover (`FERRUM_DP_CP_GRPC_URLS`) — priority-ordered CP list with automatic failover and primary-preference retry
- DP bounded last-known-good config (`FERRUM_DP_CONFIG_MAX_STALE_SECONDS`, default 3600; `FERRUM_DP_CONFIG_STALE_ACTION`, default `fail_closed`) — when every CP is lost and the applied snapshot reaches the bound, readiness degrades and new traffic is refused by default while in-flight work drains; partial CP loss and successful failover do not latch. See [docs/cp_dp_mode.md](docs/cp_dp_mode.md#bounded-last-known-good-configuration-age)
- Multi-region high availability via shared database cluster — see [docs/multi_region_ha.md](docs/multi_region_ha.md)
- Read replica support — SQL: `FERRUM_DB_READ_REPLICA_URL` offloads eligible admin-only reads; runtime config polling always uses the primary. MongoDB: the config store forces primary reads and ignores URL read preferences
- Graceful shutdown with active request draining (SIGTERM/SIGINT)
- Client observability headers (`X-Gateway-Error`, `X-Gateway-Upstream-Status`)

## Secrets Management

Any `FERRUM_*` environment variable can be loaded from an external secret source by setting a suffixed variant. Only variables with the `FERRUM_` prefix are scanned — non-Ferrum env vars are never modified. Each variable supports exactly one source — if both the base variable and a suffixed variant are set, startup fails with a conflict error. After resolution, the suffixed source variables (e.g. `FERRUM_X_FILE`) are removed from the environment to avoid leaking reference paths to child processes.

**Always available (no extra dependencies):**
- **Environment variable** — `FERRUM_X=value` (direct value)
- **File** — `FERRUM_X_FILE=/run/secrets/x` (Docker secrets, K8s volume mounts, Vault Agent file injection)

**Optional backends (Cargo feature flags, not in a default `cargo build`; `cloud-secrets` enables all four, and published release binaries and images are built with it):**
- **HashiCorp Vault** — `FERRUM_X_VAULT=secret/data/gw#key` (feature: `secrets-vault`)
- **AWS Secrets Manager** — `FERRUM_X_AWS=arn:aws:secretsmanager:...` (feature: `secrets-aws`)
- **GCP Secret Manager** — `FERRUM_X_GCP=projects/P/secrets/S/versions/V` (feature: `secrets-gcp`)
- **Azure Key Vault** — `FERRUM_X_AZURE=https://vault.vault.azure.net/secrets/name` (feature: `secrets-azure`)

Works for all config keys — JWT secrets, DB URLs, TLS cert paths, port numbers, or any other `FERRUM_*` variable.

### Backend Authentication

Each cloud backend uses its SDK's standard credential chain. The required environment variables (or equivalent credentials) must be configured **before** the gateway starts.

**File** — no additional auth required. The gateway process must have filesystem read access to the referenced path.

**HashiCorp Vault** (`secrets-vault`):

| Variable | Required | Description |
|----------|----------|-------------|
| `VAULT_ADDR` | Yes | Vault server URL (e.g. `https://vault.example.com:8200`). Plaintext `http` is refused unless the host is loopback (`localhost`, `127.0.0.0/8`, `::1`) or `FERRUM_VAULT_ALLOW_PLAINTEXT=true` is set |
| `VAULT_TOKEN` | Yes | Authentication token with read access to the referenced secret paths |

Uses KV v2 engine. The `_VAULT` reference format is `<mount>/data/<path>#<json_key>` (e.g. `secret/data/ferrum#admin_jwt`). The `#<json_key>` suffix is required if the Vault secret contains multiple keys; if omitted, the secret must contain exactly one key or startup fails with an error.

**AWS Secrets Manager** (`secrets-aws`):

Uses the standard AWS credential chain resolved by `aws-config`. Any of the following approaches work:

| Variable | Description |
|----------|-------------|
| `AWS_ACCESS_KEY_ID` + `AWS_SECRET_ACCESS_KEY` | Static IAM credentials |
| `AWS_SESSION_TOKEN` | (Optional) Session token for temporary credentials |
| `AWS_PROFILE` | Named profile from `~/.aws/credentials` |
| `AWS_REGION` or `AWS_DEFAULT_REGION` | Region where the secret is stored |
| *(none)* | EC2 instance profile, ECS task role, or EKS IRSA are used automatically |

The IAM principal must have `secretsmanager:GetSecretValue` permission on the referenced secret. The `_AWS` reference format is `<secret-name-or-arn>[#<json_key>]`.

**GCP Secret Manager** (`secrets-gcp`):

Uses Application Default Credentials (ADC). Any of the following approaches work:

| Variable | Description |
|----------|-------------|
| `GOOGLE_APPLICATION_CREDENTIALS` | Path to a service account JSON key file |
| *(none)* | GCE metadata service (Compute Engine, GKE, Cloud Run) is used automatically |
| *(none)* | `gcloud auth application-default login` for local development |

The service account or principal must have the `secretmanager.versions.access` IAM permission on the referenced secret. The `_GCP` reference format is `projects/<project>/secrets/<secret>/versions/<version>`.

**Azure Key Vault** (`secrets-azure`):

Uses service principal authentication via `ClientSecretCredential`.

| Variable | Required | Description |
|----------|----------|-------------|
| `AZURE_TENANT_ID` | Yes | Azure AD tenant (directory) ID |
| `AZURE_CLIENT_ID` | Yes | Application (client) ID of the service principal |
| `AZURE_CLIENT_SECRET` | Yes | Client secret for the service principal |

The service principal must have the **Key Vault Secrets User** role (or equivalent `get` secret permission) on the referenced vault. The `_AZURE` reference format is `https://<vault-name>.vault.azure.net/secrets/<secret-name>` (append `/<version>` to pin a version). The URL must use `https://`; `http://` references are refused at validation and startup because the Azure SDK only sends the bearer token over TLS.

### Usage Examples

**File (Docker secrets / K8s volume mounts):**

```bash
# Read the JWT secret from a Docker secret or K8s mounted file
export FERRUM_ADMIN_JWT_SECRET_FILE=/run/secrets/jwt_secret

# Read the database URL from a file
export FERRUM_DB_URL_FILE=/run/secrets/db_url
```

**HashiCorp Vault:**

```bash
# Vault connection
export VAULT_ADDR=https://vault.example.com:8200
export VAULT_TOKEN=hvs.EXAMPLE_TOKEN

# Read the JWT secret from Vault KV v2 (mount "secret", path "ferrum", key "admin_jwt")
export FERRUM_ADMIN_JWT_SECRET_VAULT=secret/data/ferrum#admin_jwt

# Read the database URL from Vault
export FERRUM_DB_URL_VAULT=secret/data/ferrum#db_url

# Build with Vault support
cargo build --release --features secrets-vault
```

**AWS Secrets Manager:**

```bash
# AWS credentials (or use instance profile / ECS task role / IRSA)
export AWS_REGION=us-east-1
export AWS_ACCESS_KEY_ID=AKIA...
export AWS_SECRET_ACCESS_KEY=...

# Read a plain-text secret by name
export FERRUM_ADMIN_JWT_SECRET_AWS=ferrum/jwt-secret

# Read a specific key from a JSON secret
export FERRUM_DB_URL_AWS=ferrum/database#connection_string

# Read by ARN
export FERRUM_DB_URL_AWS=arn:aws:secretsmanager:us-east-1:123456789012:secret:ferrum/database#connection_string

# Build with AWS support
cargo build --release --features secrets-aws
```

**GCP Secret Manager:**

```bash
# GCP credentials (or use GCE metadata / Workload Identity)
export GOOGLE_APPLICATION_CREDENTIALS=/path/to/service-account.json

# Read a secret (always specify the full resource name with version)
export FERRUM_ADMIN_JWT_SECRET_GCP=projects/my-project/secrets/ferrum-jwt/versions/latest
export FERRUM_DB_URL_GCP=projects/my-project/secrets/ferrum-db-url/versions/1

# Build with GCP support
cargo build --release --features secrets-gcp
```

**Azure Key Vault:**

```bash
# Azure service principal credentials
export AZURE_TENANT_ID=xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx
export AZURE_CLIENT_ID=xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx
export AZURE_CLIENT_SECRET=...

# Read secrets by vault URL
export FERRUM_ADMIN_JWT_SECRET_AZURE=https://my-vault.vault.azure.net/secrets/ferrum-jwt
export FERRUM_DB_URL_AZURE=https://my-vault.vault.azure.net/secrets/ferrum-db-url

# Build with Azure support
cargo build --release --features secrets-azure
```

**Multiple features can be enabled together:**

```bash
cargo build --release --features secrets-vault,secrets-aws
```

### TLS and Trust

**Cloud backends (AWS, GCP, Azure)** use **rustls** (pure-Rust TLS); no OpenSSL is required. Ferrum does not install its own trust store into the AWS or GCP clients — each uses its SDK's default HTTPS client, so the root source is whatever that SDK selects. The Azure Key Vault client, when `FERRUM_TLS_CA_BUNDLE_PATH` is unset, likewise uses the Azure SDK's default `reqwest` client, which verifies against the platform trust store (the OS keychain on macOS/Windows, the host CA bundle on Linux); on Linux a missing or empty host CA bundle fails closed rather than falling back to a bundled root set. Public cloud API endpoints chain to widely trusted public CAs, so no extra TLS configuration is needed as long as the image ships CA certificates (the published distroless images do).

**HashiCorp Vault** also uses rustls, but since Vault is often deployed on-premises with a private CA, the gateway respects `FERRUM_TLS_CA_BUNDLE_PATH`. If this variable points to a PEM-encoded CA bundle, the Vault client will trust certificates signed by those CAs in addition to the default trust store. This is the same CA bundle variable used by the gateway's backend proxy connections.

**Azure Key Vault** requires `https://` vault URLs, with no loopback exception. To point the backend at a Key Vault emulator, sidecar, or private endpoint, serve it over TLS (a self-signed CA is fine) and set `FERRUM_TLS_CA_BUNDLE_PATH` to that CA's PEM bundle in the process environment. Key Vault data-plane calls then trust it in addition to the platform roots, so public vaults keep working. An unreadable bundle, a non-regular file, a bundle over 4 MiB, or one with no certificates fails resolution instead of falling back. Certificate verification is never disabled; `FERRUM_TLS_NO_VERIFY` does not apply.

The SDK also keeps Key Vault's challenge-resource check: on the first request the endpoint answers `401` with a `WWW-Authenticate` challenge, and the SDK only sends the token if the challenge's `resource` domain is a suffix of the request host. A sidecar or proxy that relays Azure's normal `resource="https://vault.azure.net"` challenge must therefore be reached under the vault's own name (`<vault>.vault.azure.net`). Route that name to it with DNS, `/etc/hosts`, or an `HTTPS_PROXY` that tunnels it, and give it a certificate for that name. A bare `https://127.0.0.1:<port>` reference works only when the endpoint does not send a challenge. For example:

```bash
# /etc/hosts: 127.0.0.1 my-vault.vault.azure.net  (the sidecar listens on 8443)
export FERRUM_TLS_CA_BUNDLE_PATH=/etc/ferrum/kv-sidecar-ca.pem
export FERRUM_ADMIN_JWT_SECRET_AZURE=https://my-vault.vault.azure.net:8443/secrets/ferrum-jwt
```

### Timeouts and Resilience

Every backend fetch is wrapped in the same per-fetch timeout envelope — the cloud backends (Vault, AWS, GCP, Azure) **and** local `_FILE` sources, so a blocked mount or FIFO cannot hang startup either. The bound is `FERRUM_SECRET_FETCH_TIMEOUT_SECONDS` (default 30 seconds, accepted range 1–600; a malformed or zero value fails startup rather than timing every fetch out or falling back to the default); if a source is unreachable or slow, the gateway fails startup with a clear timeout error rather than hanging indefinitely. A non-regular `_FILE` source (FIFO, socket, device, or directory) is refused before any read, so it fails immediately instead of after the timeout. See [docs/configuration.md](docs/configuration.md) for the knob.

## Deployment

- Single binary, mode selected via environment variable
- Docker multi-stage build with a distroless (`gcr.io/distroless/cc`) nonroot runtime image
- Docker Compose profiles for SQLite (simplest setup), PostgreSQL, MongoDB, and CP/DP topologies
- CI pipeline: validation selected by the PR diff (unit, integration, and functional tests plus lint in the selected Rust lane; light CI for ordinary documentation-only PRs), with the full checks on every push to `main`; performance regression suites on a schedule
