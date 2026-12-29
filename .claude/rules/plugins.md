---
paths:
  - "src/plugins/**"
  - "src/plugin_cache.rs"
  - "src/notifications/**"
  - "custom_plugins/**"
  - "docs/plugins.md"
  - "docs/plugin_execution_order.md"
  - "docs/log_schema.md"
  - "docs/notifications.md"
  - "docs/proxy_alerts.md"
  - "docs/cors_plugin.md"
  - "FEATURES.md"
  - "tests/unit/plugins/**"
  - "tests/unit/notifications/**"
  - "tests/integration/*log_schema*"
  - "tests/integration/*deferred_log*"
  - "tests/functional/*plugin*"
  - "tests/functional/*logging*"
  - "tests/functional/*redis*"
---

# Plugin Rules

## Model And Scopes

- Plugins have `id`, `config`, optional `priority_override`, and a priority where lower runs first.
- Scopes are `global`, `proxy`, and `proxy_group`.
- Multiple instances per proxy are allowed.
- A proxy/group-scoped plugin replaces a same-named global of the SAME built-in
  standing for that proxy (issue #6022): built-in replaces built-in, custom
  replaces custom. Standing is the registered type (`is_builtin_plugin`, a
  `TypeId` check that looks through the cache's wrappers), never `name()`; a
  custom plugin reporting a built-in name neither removes that built-in global
  nor is removed by a scoped built-in. Every other per-plugin lookup in
  `src/plugin_cache.rs` keys on standing too (`is_builtin_named`), and
  `builtin_plugin_trust_tests.rs` scans that file for any other `.name()` use
  outside a diagnostic macro — add new legitimate uses to its commented
  allowlist, never a bare name comparison. The size-limit conjunctive
  exception applies to the registered `request_size_limiting` /
  `response_size_limiting` only.
- Multiple scoped instances of the same type may coexist.
- Exception: `api_chargeback` admits at most one effective instance per proxy
  after merge (shared `/charges` registry is exactly-once) and requires every
  enabled instance to agree on the process-global render/cleanup/budget
  tunables (`max_entries` / `max_retained_bytes` included). The registry admits
  at most `max_entries` retained billing rows (complete entry keys — one
  principal can occupy many slots across proxy/status/family/currency/
  namespace/price dimensions); a refused new row folds into the
  fixed-cardinality internal overflow row
  (`__cardinality_overflow__~sha256:ferrum-edge/api-chargeback/overflow/v1`)
  rather than being dropped (per-identity attribution lost). That sentinel is
  in the digest-form identity class, so a real principal can never share its
  registry key. Authenticated `GET /charges` before the plugin is configured
  must not claim the process-global registry (empty response; later accepted
  generation sizes the hot map with its configured pool shard count).
- Billing identities are never prefix-truncated. External identity claims above
  512 bytes are rejected at the authentication boundary
  (`commit_authentication_attempt`); anything still needing a bound inside
  chargeback uses `chargeback::bounded_billing_identity` (prefix + SHA-256
  digest of the complete value; marker-bearing values always digested).
- Exception: `request_deduplication` may not be effective on the same proxy as
  `mcp_gateway`; its response rewrite comes from live upstream discovery state
  that no persisted digest can witness (`DYNAMIC_RESPONSE_PRESENTATION_PLUGINS`,
  mirrored at runtime by `ResponsePresentationPolicy::Dynamic`). The same refusal
  applies PER INSTANCE to an `a2a_gateway` whose Agent Card rewrite derives its
  public base from the request (`discovery.public_base_url` unset while
  `discovery.trust_forwarded_headers` is true): the origin then depends on
  forwarded headers and on `frontend_sni_hostname`, which the fingerprint does
  not bind (`CONDITIONALLY_DYNAMIC_RESPONSE_PRESENTATION_PLUGINS` +
  `a2a_gateway::presentation_policy_is_request_derived`). A configured
  public-base `a2a_gateway` enrolls `Static` and composes normally.
  Deduplication runs at priority 3010, after route dispatch and
  `request_transformer` header/query rules but before terminate-mode
  `serverless_function`. Plugin-cache admission rejects every same-protocol
  header/query/destination mutator at or after deduplication, including priority
  overrides,
  and rejects any deferred request-body transformer whose final bytes are not
  exactly the body produced by the pre-`before_proxy` normalization phase.
- `response_caching` likewise requires the proxy's private proof that the
  complete GET/HEAD upload is empty before lookup, binds the complete
  backend-visible request target (including the effective outbound query),
  rejects later header/query/destination mutation, and rejects deferred body
  transforms that could synthesize bytes after lookup. Configured request
  decompression remains compatible because its exact final body is published
  during pre-`before_proxy` normalization. Its request-header dimension
  conservatively binds all backend-visible headers, in addition to the complete
  `Vary` tuple, except the entry-operation headers whose semantics this plugin
  actually implements:
  `If-None-Match` / `If-Modified-Since` revalidation, pure honored request
  `Cache-Control: no-cache` / `no-store` refreshes (bare and argument-free, only
  when every meaningful member is such a refresh and only when
  `respect_no_cache` is enabled), and zero-length `Content-Length`
  framing — and a gateway-minted `correlation_id` header whose live value still
  matches private request provenance (issue #3929; `ai_semantic_cache` omits
  it under the same rule, issue #7130), and the `traceparent` the gateway
  trace owner (`otel_tracing` / trace-enabled `workload_metrics`) minted with
  a fresh span id (`RequestContext::stage_gateway_minted_traceparent`, staged
  at mint time, never decided from the plugin-writable `traceparent` metadata
  key). Client-supplied correlation
  values remain origin-visible dimensions; do not globally ignore `x-request-id`
  or trust a client-spoofable metadata/header marker. The `x-ratelimit-*` values
  `rate_limiting` (`expose_headers: true`, priority 2900) forwards are the other
  gateway-minted exception, for `response_caching`, `request_deduplication`
  fingerprints, and `ai_semantic_cache` alike: omitted only while the live value
  equals the owning limiter's PRIVATE staging
  (`RequestContext::is_gateway_published_rate_limit_header`, written beside the
  public `ratelimit_*` metadata in `store_metadata`, cleared on ownership
  change), never because the name matches and never from that plugin-writable
  metadata. Match the map's exact lowercase key, and only while it is the
  field's single line: a case-variant duplicate folds on egress, so every line
  of that field stays bound. The only operator
  relaxation is `ignore_request_headers`, which REMOVES each named header from
  the backend request before keying (so the key still binds everything the
  origin receives); never turn it into a key-only exclusion. The key also binds
  the frontend scheme (`request_is_secure`, which regenerates
  `X-Forwarded-Proto`) and the matched proxy's `backend_path` /
  `strip_listen_path` / `preserve_host_header`. A conditional
  revalidation, a pure client no-cache/no-store refresh, and `Content-Length: 0`
  are addressed to an entry rather than selecting a different one — keying the
  raw view would put each of them in a partition the entry cannot be reached
  from and make the `Vary` index unreachable.
  Unsupported precondition / range / pragma headers (`If-Match`,
  `If-Unmodified-Since`, `If-Range`, `Range`, `Pragma`), mixed / arbitrary /
  unrecognized or argument-bearing request `Cache-Control` content, and any
  `Cache-Control` when `respect_no_cache` is false stay bound so they cannot
  share a replay key.
  Cross-caller isolation is the mandatory caller partition. `Authorization`,
  `Proxy-Authorization`, and `Cookie` remain mandatory Vary names even for
  anonymous entries because downstream shared caches cannot observe Ferrum's
  private caller partition; present values are hashed and absence is a distinct
  keyed state. That merged `Vary` list is emitted on the `MISS` response too,
  not only on the retained entry: the first publicly cacheable response is the
  one a downstream cache stores, so publishing the contract only from the
  second request onwards leaves it unpartitioned (advisory
  `GHSA-vf55-2vfh-48j8`). An origin `Vary: *` is left untouched. The RFC shared-cache authorization admission checks both pristine
  inbound and live backend-visible `Authorization`, so request transforms cannot
  erase it.
- Exception: `api_chargeback_sink` admits at most one effective instance per
  proxy after merge: independent event IDs cannot deduplicate duplicate billing
  rows. Its Prometheus counters and top-level status totals are process-lifetime;
  instance diagnostics are generation-local. Pending per-event ownership spans
  retired workers, but a process crash cannot flush or account for lost memory.
- Exception: `otel_tracing` admits at most one effective instance per proxy
  after merge: the gateway SERVER span identity, sampling decision, and
  attempt recorder are single request slots. When it and a trace-enabled
  `workload_metrics` share a request, the first to establish the SERVER span
  owns it (`RequestContext::gateway_trace_owner`, typed, never metadata) and
  the other reuses it rather than re-deriving or importing wire `tracestate`.
- Exception: `load_testing` admits at most one effective instance per proxy
  after merge. It, `otel_tracing`, and both chargeback plugins are enforced by
  `exclusive_effective_instance_errors` in `src/plugin_cache.rs`, applied to the
  merged per-proxy chain in both the full-build and incremental-rebuild paths.
- Stateful protections are owned by a **stable policy identity**
  (`namespace` + plugin-config id), never by the plugin instance the cache
  happened to construct and never by request-controlled data
  (GHSA-wmqm-6mxj-gm9p). `tcp_connection_throttle` live-connection accounting is
  carried in a plugin-cache-owned instance map
  (`TcpConnectionThrottleInstanceMap`); `load_testing` run admission and
  local-mode `request_deduplication` state use per-plugin weak registries
  (`SHARED_STATES`, `SHARED_LOCAL_STATES`) whose entries are pruned on insert,
  so retention is bounded by the currently configured policies plus in-flight
  holders. `SHARED_LOCAL_STATES` prunes only its own identity on each resolution
  and sweeps the rest once per `live + 1` resolutions: it is bounded by the
  generations live at the last sweep plus the resolutions since then.
  Every `local_cache` mutation in `request_deduplication` must update
  the key's `ExpiryIndex` stripe under the same shard lock (`insert_indexed` /
  `replace_indexed` / `remove_indexed`): cleanup finds expired entries only
  through it. Lock order is accounting, cache shard, index stripe; never take
  another lock while holding a stripe. Do not split its expiry cleanup into
  batches (#8266, tried and rejected twice). The burst costs one request per
  interval about 7 ms at 10,000 expired entries, measured outside the gateway.
  A half-finished cleanup leaves expired entries that still count against every
  limit, evictions still owed, and generations with different limits sharing
  that state; review found paths where each of them lost a live replay or let a
  retry execute again. The six local rate limiters
  (`rate_limiting`, `ai_rate_limiter`,
  `graphql`, `grpc_method_router`, `ws_rate_limiting`, `udp_rate_limiting`) use
  the same weak-registry pattern inside `RateLimitBackend`
  (`SharedLocalLimiterState` / `LocalLimiterRegistry` in
  `src/plugins/utils/rate_limit.rs`, reached from `try_create_plugin` ->
  `create_local_rate_limit_plugin`, issue #4268). A resolution prunes only its
  own identity; a full sweep runs once per `live + 1` resolutions, so a reload
  stays linear in policies. Their identity is
  `namespace` + plugin KIND + plugin-config id — the kind is load-bearing
  because three of them share one algorithm type — and each registry is
  statically typed per `(key, algorithm)` pair, so there is no downcast to get
  wrong. Compatibility is a SHA-256 fingerprint over the plugin's EFFECTIVE
  enforcement semantics — a `LocalStateSemantics` the constructor fills in
  AFTER its own parsing, defaulting, and normalization (limit dimension,
  window lists, algorithm parameters, plugin-specific shaping) — plus the
  shared posture. Never fingerprint raw JSON: an omitted optional field and
  its explicit effective default, a spelling the parser normalizes, and an
  omitted rate map vs an explicit empty one are the same enforcement, so
  hashing syntax would let config churn alone mint a fresh budget. The shared
  posture is `sync_mode`, and ONLY when Redis is enabled the effective
  `redis_failure_policy` and an EXPLICIT key prefix — the default prefix is
  already determined by the stable policy identity, so it is not hashed and a
  validation client's namespace cannot perturb compatibility. With
  `sync_mode: local` there is no store to lose, the posture changes nothing
  enforced, and toggling it must not reset the budget. Never record a
  credential, URL, username, password, or TLS material in
  `LocalStateSemantics` (a debug assertion refuses the shared Redis config
  keys), and never log the fingerprint. Presentation-only fields
  (`expose_headers`, `close_reason`) and stateless checks (GraphQL
  depth/complexity, gRPC allow/deny lists) are
  deliberately outside the set so they cannot reset a live budget. Sharing the
  limiter is only half of it: `DynamicHttpRateLimitAlgorithm::check_local`
  compares window VALUES, not `Arc` identity, because a compatible rebuild
  always constructs a new `DynamicRateLimitOp`. Direct/legacy test construction
  without a stable identity keeps private state. Security-composition config
  validation constructs candidates with their real identity; those candidates
  can resolve retained state but never run traffic or mutate counters. A
  compatible reload inherits live state; a semantic change isolates
  onto fresh state so a retired generation's late release/completion cannot
  corrupt the replacement. For deduplication the semantic set is deliberately
  narrow — `header_name`, `local` vs `redis`, and `on_redis_unavailable` —
  because everything else is either bound into the logical key or enforced per
  operation. In-flight operations, completions, and execution barriers retain
  their admission-time protection windows across reloads; never evaluate an
  existing lease with a replacement generation's shorter timeout. Weak
  registries keep every still-live semantic generation for an identity, not
  just the last one, so while A and B are concurrently live another A
  construction recovers A's active protection state. After A's last owner
  drops, a later A construction starts fresh. Do not reintroduce per-instance
  ownership for any of these.
- `proxy_group` is one shared instance for its associated proxies; stateful plugins share counters and are cascade-deleted when no proxies remain.

## Lifecycle Order

Preserve phase order and protocol matrix from `src/plugins/mod.rs` and `docs/plugin_execution_order.md`. Phase numbers are defined only in `docs/plugin_execution_order.md` (Lifecycle Phases); this list names HTTP hooks in that order and does not number them:

- `on_request_received`: tracing/CORS/termination/IP+geo/bot/spec_expose/spiffe/SSE/gRPC-Web/size+rate/tx_debug
- `authenticate`: mTLS, JWKS, JWT, keyauth, LDAP, basicauth, HMAC
- `authorize`: ACL, mesh_authz, rate limiting
- `normalize_buffered_request_body_before_before_proxy`: configured request decompression (and any future early body normalizers) after the pre-`before_proxy` buffer is stored
- `validate_client_request_body_contract`: CLIENT-contract admission over the ORIGINAL client representation, after normalization and before any `before_proxy`/`transform_request_body` hook can reshape it. Read-only (admit or reject, never rewrite). `openapi_validator` owns this phase; its `on_final_request_body` is the BACKEND-contract fallback when this validator did not select over the pristine client view but can select after a `before_proxy` route override or header/target rewrite, and is skipped per instance once the client phase decided, so one request is never charged twice (`GHSA-896v-jx23-9g6p`). Unknown-operation admission (`fail_on_unknown_operation`) is rejected in `before_proxy`, not deferred to the final fallback. HBONE CONNECT is NOT a fallback path — the proxy skips request-body buffering for it and returns into `handle_hbone_request` before any final-body hook, so tunnel bytes are never a request body here. The phase also covers the transport-proven-empty H1/H2 `GET`/`HEAD`/`OPTIONS` fast path (validated against `&[]` without materializing a buffer), so a required client body is enforced identically on H1/H2/H3. A plugin declaring `validates_client_request_body_contract()` MUST also declare `requires_request_body_before_before_proxy()`; `validate_plugin_security_composition` rejects the composition otherwise. A plugin here must select buffering from the matched route/operation, never from an attacker-omittable `Content-Type` (`GHSA-6p78-6x8c-9g9x`).
- `before_proxy`: SOAP, AI plugins, workload metrics, transformers, mock, gRPC deadline, load, cache, compression
- Backend-path and deferred hooks (`on_backend_path_resolved`, the routing-header hook, remaining deferred `before_proxy` work), in the order the canonical ladder gives.
- `enforce_final_backend_header_policy`: synchronous, NON-rejecting
    re-assertion of a plugin-owned backend-boundary header set over the
    FINAL backend-visible header map (`GHSA-xhp5-hqj8-3mwg`). Runs after the
    `before_proxy` pass, after each deferred routing/remaining pass, and after a
    finalized-egress header overlay — always after the reserved gateway-assertion
    refresh and the egress baggage strip, on the H1/H2 ladder
    (`src/proxy/mod.rs`) and the native H3 ladder (`src/http3/server.rs`). Gated
    on `PluginCapabilities::ENFORCES_FINAL_BACKEND_HEADER_POLICY`. Implementations
    must be idempotent and must never log header values. Declarers, when enabled:
    `ai_stream_router`, `ai_federation` with `streaming.enabled`, and
    `mcp_gateway` in `aggregate_router` mode. For `ai_stream_router`, priority
    2984 does not order it after `request_transformer`
    (3000), so re-asserting here is what actually keeps a client or
    normal-backend credential off the third-party provider. Its matching
    fail-closed decision (final provider-visible `model` must still equal the
    PRIVATELY committed model AND match the selected provider's
    `model_patterns`; the committed destination witness must be intact) lives in
    `on_final_request_body`, which has rejection plumbing on every dispatcher.
    A plugin declaring this capability may not be composed with
    `request_deduplication` (a before_proxy fingerprint cannot witness a later
    mutation). `response_caching` needs no added rule: it already refuses any
    deferred request-body transformer, which all three declarers are.
    Headers are not the whole boundary. `ai_stream_router` records a PRIVATE
    typed claim (`RequestContext::ai_stream_router_claim`) — never metadata,
    never logged — carrying an opaque owning-instance identity plus the exact
    committed MODEL, destination, resolved backend TLS, DNS decision, and
    backend-visible query. The committed model is the value that selected the
    provider: final body enforcement compares against it and the claim-owned
    response normalizers stamp the client-visible generation identity from it,
    because a later plugin can rewrite the final body's `model` AND republish
    `ai_stream_router.model` as the same value. Whether the owning transform
    produced the Anthropic representation, and whether the claim forbids tool
    use for this generation, are claim state for the same reason. Every
    `ai_stream_router.*` metadata key is observability/coordination only and is
    never read back for a decision; the sole exception a claim-owned hook still
    reads is `ai_stream_router.provider_content_encoding`, which comes from the
    provider's own response headers and only picks a bounded decoder. The
    committed query is replayed at
    `crate::proxy::effective_backend_query_string*`, the single capture funnel
    for H1/H2, native H3, and retry replay, so later `request_transformer` query
    rules cannot append a normal-backend secret to a third-party URL. The
    destination witness includes `route_override_upstream_id` (cleared at claim,
    required to stay clear) and exact `route_override_resolved_tls` equality, not
    just scheme/host/port/authority/path. A direct provider claim also sets
    `RouteOverrideDnsPolicy::ClearInherited` so
    `RequestContext::apply_route_overrides*` drops an inherited `dns_override`
    even when the host TEXT is unchanged; the default `InheritProxy` keeps
    ordinary same-host route semantics. The public `ai_stream_router_claimed`
    metadata key is likewise observability / third-party coordination only:
    `ai_federation`, `request_mirror`, `serverless_function`, `mcp_gateway`, and
    `mesh_route_dispatch` all stand down on
    `RequestContext::has_ai_stream_router_claim()`, so deleting or rewriting that
    marker cannot re-arm a routing or irreversible-egress decision on a
    provider-bound request. Do not add a built-in decision back onto the marker.
    Intentional pass-through is an UNCLAIMED request and still coordinates
    through `ai_stream_router_pass_through`.
    Multiple same-type instances are allowed
    and may share a provider NAME, so ownership — not the
    `ai_stream_router.provider` metadata key — gates request transformation,
    final header/query enforcement, final body revalidation, response-header
    handling, and response stream inspector/normalizer selection. First matching
    instance claims; `fail_on_missing_model` / `fail_on_no_matching_provider`
    still decide an UNCLAIMED request in normal plugin order.
- `evaluate_final_request_body_posture`: the AUTHORITATIVE backend-visible
    request representation phase, run once by
    `run_final_request_body_hooks_with_provenance` immediately before `on_final_request_body` on
    every dispatch ladder (`GHSA-3973-47g5-4mcx`). A plugin claims a request with
    `enforces_final_request_body_policy` (`waf`, `body_validator`, `graphql`,
    `ai_prompt_shield` unless `action: warn`, `a2a_gateway` with a deny or
    grant policy, `mcp_gateway` for requests it routed in `aggregate_router`
    mode, `preserve_tag`-configured
    `ai_prompt_compressor` instances on candidate JSON `POST`s,
    `ai_transcript_audit` under a fail-closed `on_sink_error` /
    `on_buffer_full: reject` sink policy, an enforcing `ai_tool_governor`, and,
    for an encoded body whose label does not declare JSON, `ai_request_guard`,
    `ai_semantic_firewall`, `ai_rate_limiter`, and `rate_limiting` with
    `mcp_tool_calls`)
    only when its configured policy would BOTH inspect this representation and
    be able to REFUSE it — a `monitor`-mode WAF, a body rule set that only logs,
    and an `on_body_too_large: skip` body outside the scan window all lose an
    observation rather than fail closed, and must not claim.
    For a claimed request whose finalized `Content-Encoding` names a transforming
    coding, the ordered `#content-coding` list is parsed and decoded in reverse
    application order into a staged PLAINTEXT INSPECTION VIEW, and anything
    unsupported / malformed / Large-Window-Brotli / over-4-layers / over-limit /
    over-1024:1 is a fixed
    `400` with a low-cardinality reason that never echoes a token or a body byte.
    The backend still receives the exact client octets and headers — the decode
    is never installed. Claiming hooks MUST read through
    `RequestContext::inspectable_final_request_body` (or the owned
    `inspectable_final_request_body_owned`, an `O(1)` share of the same charged
    allocation); reading the raw slice reopens the bypass, and copying the view
    out with `to_vec()` mints an uncharged duplicate of an attacker-amplified
    body. This phase is independent of `compression`: an enforcing
    policy may not silently depend on a separately configured decompressor.
    Codec strictness and charge ordering come from `plugins::charged_decode`,
    shared with the response gate. The generic `utils::content_encoding`
    inspection decoder also uses its strict `StrictBrotliReader` primitive
    (`BrotliState::new_strict`, Large Window refused), but does not reserve the
    aggregate working-set budget; this security gate uses the charged decoder.
    The complete decode
    working set (output capacity, stacked-pass concurrency window, and the ACTIVE
    decoder's own heap, reserved before the decoder is CONSTRUCTED) is charged to
    a process-wide `FERRUM_REQUEST_DECODE_MAX_TOTAL_BYTES` budget before
    allocation; the charge is owned by the staged `Bytes` so every disposal path
    releases it by drop and a `RequestContext` clone shares it rather than
    duplicating it. The staged view is ALSO cleared as the hook stage returns, on
    every exit, so the charge lifetime is the hook stage and not the request —
    identical on H1/H2 (throwaway context clone) and native H3 (real context). A
    budget refusal is the GATEWAY-local capacity terminal
    (`503` / `RESOURCE_EXHAUSTED`), never a `400` and never a backend fault, and
    still never forwards the encoded body. Both terminals carry TYPED provenance
    on the context (`mark_gateway_capacity_response_selected` for the `503`,
    `mark_gateway_representation_response_selected` for the `400`; adopted back
    from the hook clone by `adopt_final_request_body_hook_terminals`) so the
    response-side finalizer publishes the fixed error payload as written rather
    than letting a response schema, WAF response rule, AI guard, or route
    response-size ceiling restate it. The metadata reason beside them is
    plugin-writable and authorizes nothing.
- `on_final_request_body`: body validator, gRPC-Web validation, WAF body rules, OpenAPI request schema (backend-final fallback), post-transform request-size ceiling, `ai_prompt_compressor` staged marker-sanitization rejection (4055), and `ai_semantic_cache` exact/semantic lookup (4057). `ai_semantic_cache` looks up here — not in `before_proxy` — so its replay partition binds the finalized outbound headers/query/destination and fully transformed request body, and a hit cannot bypass fail-closed final-body policy. `validate_plugin_security_composition` refuses any `enforces_finalized_request_policy()` plugin (except the `ai_federation` dispatcher) at or after an `ai_semantic_cache` instance's effective priority, so `priority_override` cannot reorder that. Its exact keys and semantic scopes bind the complete `ResponsePolicyProvenance` (an unprovable presentation policy bypasses), and it stores a synthetic body only when `EXTERNAL_OPERATION_COMPLETED_METADATA_KEY` proves a provider-backed `ai_federation` answer and `ai_federation::PROVIDER_RESPONSE_RETAINABLE_METADATA_KEY` proves the provider's original headers allowed retention; that entry is staged and published from `on_response_committed` over the final synthetic headers.
   - `waf`'s `scan_budget_ms` is a POST-HOC deadline on EVERY surface: the scan
     always runs and its hits always decide first, so an enforcing hit found
     over budget still rejects (issue #5528 — do not reintroduce a pre-scan
     bail). On the body path the clock starts AFTER the fairness yield, so the
     budget bounds `O(active_rules × max_scan_bytes)` and never the scheduler's
     attacker-influenceable re-poll delay. Because the scan always completes,
     `on_scan_timeout` decides only a CLEAN over-budget scan — a body inspected
     end to end with no match — and is a LATENCY control, not a coverage one:
     the default stays `log_and_allow`. The opt-in `fail_closed` rejects when
     the governed body direction carries an enforcing body policy
     (`request_body_policy_enforces` / `response_body_policy_enforces`, which
     also count `on_body_too_large: block` while globally enforcing); `allow` is
     the silent variant of the default; `block` rejects unconditionally (except
     a `global_exemptions.header_present`-exempt request, for which every rule
     and refusing disposition is suppressed) and is
     the only setting that also covers the cheap metadata/header scans. Do not
     make a fail-closed timeout the default: it rejects traffic the WAF scanned
     and cleared.
- `dispatch_finalized_request_egress`: irreversible outbound request egress
    (`request_mirror`, `serverless_function`, `ai_federation`) over the immutable
    backend-visible body and finalized pre-egress header snapshot, after every
    hook in `on_final_request_body` accepted it
    (GHSA-4vr5-4wm3-x5xv). A rejection from final request-body policy therefore
    implies no mirror, function, or provider was contacted; backend admission
    and transport checks still occur later. Runs at most once per request
    (`RequestContext.finalized_request_egress_dispatched`), so retries never
    re-fire it. `request_mirror` snapshots the canonical backend-visible query
    through `effective_backend_query_string` and drops deny-by-default sensitive
    query pairs from the mirror request-target only; later mutation of the live
    context cannot change that owned snapshot, and the primary backend target is
    never rewritten. `pre_proxy` header injection goes through the backend header
    overlay, which the proxy merges only after re-stripping reserved gateway
    assertions and re-applying the egress baggage policy. None of these plugins
    has a `before_proxy` egress hook — do not add one back.
- `backend_admission`: target-aware admission after load balancing (`adaptive_concurrency`).
- Origin response-header boundary: synchronous, non-rejecting reduction of origin response headers before `after_proxy`.
- `after_proxy`: response-side counterpart to before_proxy
   - Successful H1/H2/H3 WebSocket handshakes bypass general `after_proxy` and
     instead run the synchronous, non-rejecting
     `apply_websocket_handshake_response_headers` boundary in configured order.
     Transport-owned handshake/framing fields are stripped afterward and
     restored only by proxy core.
- `on_final_response_headers`: header-only effects for the response the proxy
    actually selected, run at the END of the `after_proxy` chain (so a later
    hook's header rules are already applied) and on BOTH the streaming and
    buffered paths. Non-rejecting. This is where work that must not depend on
    collecting a body lives — `response_caching` completes its RFC 9111
    invalidation and cacheability-predictor marking here, which is what lets it
    release a response whose store path the headers already closed
    (GHSA-pwcm-6rh8-f2gh). A plugin that also runs `on_final_response_body` must
    stage this phase's outcome under its own instance-namespaced metadata key and
    consume it there, so one semantic effect never happens twice.
- `finalize_client_visible_response_headers`: the AUTHORITATIVE final
    client-visible response HEADER phase, and the LAST rejecting phase in the
    response lifecycle (`GHSA-62jg-v563-4q23`). Separate from `finalize_client_visible_response_body` because the
    header map does not close where the body does. It runs at exactly two points:
    the END of the `after_proxy` chain inside `run_after_proxy_hooks` (shared by
    H1/H2, native gRPC, gRPC-Web, and both H3 paths; streaming as well as
    buffered — a rejection surfaces as an ordinary `after_proxy` rejection), and
    the END of `apply_reject_after_proxy_and_synthetic_body_hooks`, AFTER the
    reject-path `after_proxy` chain that lifecycle deliberately defers to last.
    That deferral keeps one-shot response state (the `oidc_relying_party` rotated
    session cookie, the consumed `response_transformer` route override)
    exactly-once and on the real final response; this phase closes the resulting
    enforcement window WITHOUT re-running the chain. Do not "fix" it by running
    `after_proxy` twice. `waf` owns it, gated on an instance-scoped DETERMINISTIC
    CANONICAL digest of the header map (sorted length-prefixed pairs — never an
    XOR fold, which cancels case-variant duplicate pairs and would suppress the
    recheck). A rejection is rebuilt IN PLACE from
    `PRESERVED_GATEWAY_RESPONSE_DECORATORS` (the `security_headers` set, the CORS
    contract, correlation/tracing, and the one-shot rotated `Set-Cookie`) plus
    the rejection's own fields: everything the backend or synthetic producer
    contributed — including the refused field and the stale representation
    metadata of the discarded body — is dropped, so the rebuild cannot resurrect
    it. Policy is re-evaluated exactly ONCE over the rebuild, and a second
    refusal collapses to a fixed minimal gateway terminal. Gateway transport-encoding fields written
    after the chain are governed by `sanitize_client_response_headers_for_wire`,
    not by a further policy pass.
- `normalize_response_body`: provider/protocol adapters produce the client-visible buffered representation
- `on_response_body`: AI response guard and token metrics inspect the normalized body
- `transform_response_body`: ordinary client-facing body rewrites
    - Phases 8 and 10 are the RETAINED-ALLOCATION producer boundary
      (GHSA-pwcm-6rh8-f2gh). A plugin declares
      `Plugin::response_body_production()`; built-in declarations live in one
      table (`builtin_parity::BUILTIN_RESPONSE_BODY_PRODUCERS`) and the default
      for anything outside the built-in inventory is `Undeclared`, which is
      REFUSED rather than invoked. A chain with no declared producer opens no
      transform window. A declared producer is invoked only with a FULL covering
      window, refilled after the previous replacement was installed — never
      while the body it replaced is still alive — and must materialise its
      output through `BoundedResponseBodySink` / `bounded_json_vec` so an
      over-ceiling replacement is refused during construction. Adding a
      `Some`-returning producer hook to a built-in means adding it to that table
      and building through the bounded sink.
- `finalize_client_visible_response_body`: the AUTHORITATIVE final
    client-visible response phase (`GHSA-62jg-v563-4q23`,
    `GHSA-4vqr-427g-5cg7`). `transform_response_body` is SPLIT in two around it: every semantic
    transform first, then this phase, then the TRANSPORT-ENCODING stage
    (`applies_response_transport_encoding` — only `compression`). Rejecting and
    NON-rewriting; a plugin that must rewrite does so in `transform_response_body`
    and verifies the result here. `waf` (response body scan), `body_validator`
    (response validation), and `ai_response_guard` (undischarged-redaction check
    plus a residual re-detection; `warn` still passes through) own it. Response
    HEADER policy is NOT decided here — the header map is not final at this point
    on the synthetic lifecycle; see `finalize_client_visible_response_headers`. It also
    runs when the transform phase is skipped for an unclaimed `206`/`226`, on both
    the backend buffered lifecycle and the synthetic/short-circuit lifecycle. Do
    not move gateway compression back ahead of it, and do not move these
    decisions back into `on_final_response_body` — that hook runs after transport
    encoding.
    On the SYNTHETIC lifecycle the phase returns a WITNESS (the HTTP status,
    exact plaintext bytes, and policy-scope headers it read them under) and is
    RE-DECIDED at the end of
    `apply_reject_after_proxy_and_synthetic_body_hooks`, after the
    deliberately-late reject-path `after_proxy` chain, because that chain is the
    last thing that can relabel the representation and thereby activate a policy
    that never saw these bytes. Scope is every `Content-*` field except
    `Content-Length` and the `Content-Security-Policy` family, plus
    `grpc-status`/`grpc-message`; HTTP status is compared exactly. Headers are
    compared AFTER normalizing the gateway's own transport encoding back out — so
    an unchanged representation is never re-inspected or re-charged, and
    `compression` alone never triggers a sweep. The legacy
    `on_final_response_body` participants
    (`ai_semantic_firewall`) are re-decided in the same sweep. A refusal rebuilds
    through the same `PRESERVED_GATEWAY_RESPONSE_DECORATORS` path as `finalize_client_visible_response_headers`, then the
    rebuild is checked STRUCTURALLY (it must carry exactly the gateway-authored
    `Content-Type: application/json` scope) and collapses to the fixed
    decorator-free terminal otherwise. Do NOT re-sweep the policies over that
    rebuild: a gateway-authored error payload is never re-decided against operator
    rules written for application responses, and doing so turns any configured
    JSON response schema into a permanent 500. Gateway terminals (capacity,
    deadline, an earlier rejection, the route body-size refusal, the request
    representation `400`) are never re-decided either. A late reject-path
    replacement skips re-decision only when the built-in explicitly declares
    `rejection_replacement_is_final_body_policy_terminal` (`spec_expose` HEAD,
    compression's fixed negotiation `406`, `mcp_gateway` JSON-RPC shaping).
    Mere `may_replace_rejection_response` is not enough: an ordinary
    fail-closed/custom replacement remains subject to status and representation
    scope comparison. The final-terminal record is typed, set only on that path,
    and consumed exactly once. Do not
    "fix" this by running `after_proxy` twice. `waf`/`body_validator`/`ai_response_guard` additionally claim an
    ORIGIN-ENCODED response through `enforces_response_body_policy` (narrow: only
    when their rules apply AND their configured disposition can actually refuse —
    `monitor` mode and `ai_response_guard`'s `warn` never claim — only on the
    pristine `ORIGIN_ENCODED_RESPONSE` stamp, never for framed gRPC) so the
    representation gate decodes it or fails it closed.
- Transport-encoding `transform_response_body` stage (`compression`), after the authoritative body phase.
- `on_final_response_body`: dedup/cache store, size limiting, response cache predictor
    - A representation this LEGACY hook SELECTS has not been seen by either authoritative finalization phase.
      `mcp_gateway`'s POST-attached MCP event stream is the one such case: the
      buffered H1/H2 path and the native-H3 buffered writer re-close both
      authoritative phases over it
      (`enforce_late_buffered_final_response_policy`) before the committed
      hooks, and its `Last-Event-ID` retention is a separate two-phase
      reservation on `RequestContext` settled only AFTER the pre-commit
      authorization gate (issue #5441). Commit requires status `200`, a
      `text/event-stream` content type, and the byte-identical staged body;
      anything else aborts, and dropping the lease aborts, so a replaced or
      refused response is never replayable and never leaks stream capacity.
    - Re-running a final phase is only safe when the phase's state model
      tolerates it. `waf` marks the two final client-visible phases REPLACEABLE
      (`plugins::WafScorePhase`) so a re-run supersedes its own previous
      anomaly contribution instead of double-counting one response;
      `body_validator` is a pure function of the representation;
      `ai_response_guard` is re-entrant, but its residual-verified exemption is
      keyed by the exact bytes it verified, so a re-framed representation is
      re-scanned and a `redact` disposition that left detector-visible residue
      is refused (fail-closed) rather than delivered.
    - The SYNTHETIC short-circuit lifecycle runs this same legacy hook but its
      writers return before that retention boundary, so `mcp_gateway` answers
      inline there (the `ferrum:synthetic_short_circuit` marker) instead of
      staging a reservation nothing can settle.
- `on_response_committed`: observe-only hook for the final client-visible buffered response.
- `log`: stdout/statsd/http/tcp/kafka/loki/udp/ws/tx_debug/prometheus/chargeback

Outside the HTTP ladder (the canonical doc numbers stream phases separately):

- `on_ws_frame`: WS size, rate, frame logging, and `waf` complete-message
    body-rule inspection
    - `waf` resolves every request-scoped predicate ONCE at upgrade admission
      through `Plugin::bind_ws_session` (`GHSA-6j3m-vf5h-pgcx`); the relay
      substitutes the session-bound instance positionally, so priority order is
      unchanged and each configured instance processes each message once.
      Client→backend messages run the request body rule set, backend→client the
      response set; Text and Binary are both inspected and the HTTP media-type
      selectors do not apply. Control frames are never scanned as application
      payload, and `max_scan_bytes` / `on_body_too_large` / `on_scan_timeout`
      fail closed with a fixed 1008 Close that never echoes message bytes when
      that direction carries an enforcing body policy. `WsSessionPolicy` carries
      a separate `timeout_enforces` pair mirroring the HTTP
      `request_body_policy_enforces` / `response_body_policy_enforces`
      disjunction (`on_body_too_large: block` term included) so
      `on_scan_timeout: fail_closed` decides one config identically on both
      paths; `enforcing_*` stays the narrower "did a body RULE enforce?"
      question `clamp` and `uninspectable` ask. A message whose scan missed its
      deadline is warned about independently of `log_to_stdout` (messages carry
      no `waf.*` metadata); only `on_scan_timeout: allow` suppresses it.
    - First terminal Close from an admission/mutating hook wins; later mutating
      plugins are skipped for that frame while observational hooks
      (`observes_ws_frame_decisions`) may still record the final decision.
    - Delivery-accurate observers use `prepare_ws_frame_delivery` /
      `emit_ws_frame_delivery` after the control-frame guard and a successful
      destination sink accept (same success boundary as frame/byte counters).
      Peer Close bypasses mutating hooks and is observed on that delivery path.
- `on_stream_connect` / `on_stream_disconnect`: TCP+TLS after handshake; UDP+DTLS after DTLS handshake
- `on_udp_datagram`: bidirectional datagram hooks only when `requires_udp_datagram_hooks()`

Per-instance execution triggers gate the CONTEXTLESS hooks (`log`, `on_ws_frame`,
`on_stream_connect` / `on_stream_disconnect`, `on_udp_datagram`) by
carrying ONE opaque decision from the authoritative admission point, never by
re-evaluating a predicate later. `TransactionSummary.plugin_trigger_decisions`
is stamped centrally in `plugins::log_with_mirror` (the single HTTP-family
terminal funnel, mirror entries included);
`StreamTransactionSummary.plugin_trigger_decisions` comes from
`on_stream_connect`; WebSocket decisions are taken in
`proxy::collect_websocket_size_limit_plugins` /
`collect_websocket_relay_plugins` / `collect_websocket_disconnect_plugins`
BEFORE the session's capability set exists, so a skipped instance forces neither
framing nor a parser ceiling and cannot pull a session off the raw tunnel path;
UDP/DTLS decisions filter the session's datagram-hook list ONCE at first-datagram
admission (`plugins::admitted_datagram_plugins`), so nothing is evaluated,
allocated, hashed, or locked per packet. The session also carries a
`UdpDatagramPolicyFence` (`src/proxy/udp_proxy.rs`): two atomic loads (verified
vs published config generation) per check; when it moves, the proxy's
precomputed datagram-hook POLICY digest (`plugin_cache::udp_datagram_policy_digest`,
per-config digests registered at `finalize_created_plugin`, so identical full
rebuilds compare equal — never `Arc` identity) is compared and a changed policy ENDS
the session (never swaps hooks in place — trigger decisions belong to the
admission generation), so the next datagram is re-admitted under the new policy. Carriers are non-serialized,
crate-constructed, keyed by the compiled gate's process-local token (never chain
position, load order, plugin name, or plugin-writable metadata), and owned by the
plugin generation that minted the gate. Explicit `false` skips, explicit `true`
runs, and a MISSING carrier RUNS and increments the unlabeled
`plugin_triggers.missing_decision_carriers` counter — never silently suppress a
security or audit hook on missing state. A stream-only plugin may not carry an
identity predicate or an HTTP-only predicate (`method`/`path`/`host`/`header`/
`query`/`cookie`); publication names the field.

Streaming response inspectors are staged: `Normalize` runs before `Inspect`,
with configured plugin order preserved within each stage. Do not hard-code
plugin names or change request-side priorities to obtain response representation
ordering.

Plugin rejects for `application/grpc` must become trailers-only gRPC errors. The single
exception is the `serverless_function` terminate contract: a validated function response
stamps request-scoped provenance (`RequestContext.serverless_grpc_terminate_frame`) that
authorizes exactly that byte-identical frame to be emitted as HEADERS + one uncompressed
unary DATA frame + plugin-authored terminal trailers. Reject body shape and reject
`content-type`/`grpc-status` headers are never provenance, and the terminate contract is
entered only for the request-scoped native-gRPC flavor the frontend stamps at intake —
never for a mutable effective `content-type`. Authorization binds the authored HTTP status
as well as the frame bytes, and that authorized representation — and only it — runs the
shared synthetic response-body policy lifecycle so configured gRPC response validators are
not bypassed. Invalidated authorization (rewritten frame, replaced response, changed
status) FAILS CLOSED: the body is dropped and a residual `grpc-status: 0` is replaced by
the rejection's own status, or `INTERNAL` — never emitted as an empty Trailers-Only
success. The status-only shape stamps the same provenance with an EMPTY frame: it can
never authorize DATA, but while the reply is unchanged (authored status, still-empty body)
it stays trailers-only and its COMPLETE terminal metadata (`grpc-status`, optional
`grpc-message`, `grpc-status-details-bin`, validated custom trailers) is restored from the
authored provenance instead of the decorated reject header map; an omitted `grpc_message`
stays omitted rather than becoming a synthesized reason. A changed status or an unauthored
body fails closed identically AND discards every terminal key the contract authored, so a
replacement error never ships beside the original contract's `grpc-status-details-bin` or
custom trailers. `grpc_message` is authored as text and emitted percent-encoded per the
gRPC HTTP mapping, with the 8 KiB wire ceiling measured on the encoded value.
That per-field ceiling bounds one value; the COMPLETE terminal block
(`grpc-status`, `grpc-message`, `grpc-status-details-bin`, every custom trailer,
and `content-type`) carries a separate 16 KiB aggregate budget charged as
name + value + 32 bytes per field — the HTTP/2 `SETTINGS_MAX_HEADER_LIST_SIZE` /
HTTP/3 `SETTINGS_MAX_FIELD_SECTION_SIZE` accounting — so 32 individually valid
8 KiB trailers cannot authorize ~256 KiB of terminal metadata.
The raw function output is screened with the shared bounded
`crate::util::json_dup_keys` scanner BEFORE `serde_json::from_slice`: a duplicate
object member name (byte-identical, escaped-equivalent, or nested inside
`trailers`) makes the authored terminal metadata parser-dependent, so it fails
closed under the fixed `invalid_grpc_terminate_response` class with a
fixed-cardinality reason that never echoes body bytes. Do not add a second
ad hoc duplicate-key parser here.
Member names that differ from a known one only in letter case are the sibling
ambiguity: request plugins that read AI bodies by exact name and forward the
bytes ask `utils::json_member_case::request_case_conflict` after the parse, and
JSON-RPC readers use the checks in `utils::mcp_jsonrpc`. Refuse, never fold; a
new request member that a plugin reads goes into the lists of that module.
A plugin that decides on messages or tools asks
`utils::ai_request_schemas::request_conflict` instead, which adds the template
arguments that take the place of a member.
`request_deduplication` is not in this picture at all — it is `HTTP_ONLY_PROTOCOLS` while
`HttpFlavor::Grpc` selects the `ProxyProtocol::Grpc` plugin view, so it is never effective
on a native-gRPC request.

## Request Context And Body Rules

- Multi-auth accepts `ctx.identified_consumer` or `ctx.authenticated_identity`; first success wins. Empty chain rejects.
- `ctx.auth_method: Option<&'static str>` is set by `run_auth_impl()` on first successful auth and by stream mTLS auth. Values are compiled-in literals from `AuthMechanism::mechanism_name()`.
- `auth_method` flows to `TransactionSummary`, `StreamTransactionSummary`, and `WsDisconnectContext` for HTTP/1.1, H2, H3, gRPC, WebSocket, TCP, UDP, and DTLS.
- Multi-credential rotation stores each credential type as an array. `FERRUM_MAX_CREDENTIALS_PER_TYPE` defaults to 2.
- `PUT /consumers/:id/credentials/:type` replaces the array, `POST` appends one entry, and `DELETE .../:index` removes one entry.
- Indexable credentials insert all entries into `ConsumerIndex`; secret-based credentials iterate over the array.
- Body buffering is two-tier: `PluginCache.requires_request/response_body_buffering()` for the upper bound, then per-request `should_buffer_*_body(&RequestContext)`.
- A body-consuming policy plugin selects on its configured representation, never
  on the request method, and never degrades to `Continue` for an empty, absent,
  or non-UTF-8 body once a configured rule applies (`GHSA-2vmr-ww8r-mww3`).
  `body_validator` is the reference: early `before_proxy` prefers a rewritten
  UTF-8 `request_body` metadata view when present (composition with
  `ai_prompt_shield`), falls back to `ctx.request_body_bytes` when no text view
  exists (retained via `needs_request_body_bytes()` so non-UTF-8 cannot look
  like "no body"), treats `ctx.replay_request_body_empty_proven()` as the
  transport's own empty proof, and fails closed otherwise. A representation
  that reached the early hook but carries a non-identity `Content-Encoding` is
  the one case the early hook does NOT judge: it has no decoder, so the verdict
  belongs to `evaluate_final_request_body_posture`'s staged plaintext and the final hook, which still run
  before backend egress. That deferral is taken only when the instance's own
  final request-body policy claims the request; a MISSING representation still
  fails closed early. The final
  request-body hook still validates the exact backend-visible bytes. Native
  gRPC always runs `parse_grpc_frame_charged`. The only exemptions are protocol-defined:
  empty terminal gRPC *error* replies (a single valid non-zero `grpc-status`),
  and responses with no content by status/method semantics (1xx, 204, 205, 304,
  `HEAD`). Representation-gap diagnostics are fixed strings and never echo body
  bytes.
- A configured finalized-egress plugin forces buffered request-body
  finalization to complete BEFORE backend dispatch (the `has_finalized_request_egress`
  term in `final_request_body_requirements`), because the ordinary ladder
  otherwise finalizes inside `proxy_to_backend`. On H1/H2 that term is gated to
  non-gRPC initially; once routing selects the transport, protocol-classified
  gRPC that uses generic dispatch is also pulled through terminal preparation.
  Native gRPC reaches the egress boundary from its own branch after its own
  transform/final-hook pass.
- Composition admission fails closed for anything that still egresses earlier:
  `egresses_request_body_before_finalization()` may not coexist with a
  request-body transformer, with any built-in final request hook that can reject
  the backend-visible body on an HTTP/gRPC request-body protocol
  (`enforces_finalized_request_policy()`), or with
  `dispatches_finalized_request_egress()` on the same plugin.
- gRPC uses `GrpcBody::Streaming(Incoming)` when there are no body plugins and no retries; otherwise `Buffered(Full<Bytes>)`.
- In `before_proxy(ctx, headers)`, read headers from the `headers` parameter, never `ctx.headers`. The handler may have moved headers out of `ctx.headers` when no plugin modifies request headers.
- A plain H1/H2 or direct native gRPC route whose resolved chain has no plugins — or only audited registered built-in plugins that opt into `Plugin::supports_request_header_passthrough()` without a `BEFORE_PROXY` hook (plus header-only `key_auth`, whose credential strip is elided into the passthrough strip overlay; tracked via `PluginCapabilities::SUPPORTS_REQUEST_HEADER_PASSTHROUGH`, currently covering eligible configurations of `key_auth`, `basic_auth`, `jwt_auth`, `jwks_auth`, `ldap_auth`, `oauth2_introspection`, `mtls_auth`, `bot_detection`, `geo_restriction`, `ip_restriction`, `access_control`, and `adaptive_concurrency` without triggers) — may skip `ctx.headers` materialization (request-header passthrough, issue #6671). Direct streaming native gRPC dispatches via `build_direct_grpc_passthrough_headers` (and `grpc_deadline::prepare_request_deadline` reads `grpc-timeout` from `raw_header_get`), while non-streaming/retry/mesh/real-IP-policy native gRPC arms materialize via `ctx.end_request_header_passthrough()`. Any other configured plugin, custom ones included, keeps the materialized path, so plugin code always sees the full map.
- `ctx.authenticated_identity` is first-class for rate-limit/cache keys, log summaries, and backend identity header injection.
- An external identity string is only meaningful inside the realm that verified it. `commit_authentication_attempt` commits `ctx.authenticated_identity_realm()` (mechanism + an opaque verifying-authority digest staged via `AuthenticationAttempt::stage_identity_realm_authority` / `AuthMechanism::identity_realm_authority`) atomically with the identity; anything that AUTHORIZES on the external identity (e.g. `mcp_gateway` session ownership) must compare the realm too. A new multi-authority external-identity mechanism must stage its authority (including the identity claim path, and any per-credential value such as an unpinned token `iss` via `refine_external_identity_realm_authority`).
- `mcp_gateway` aggregate admission is re-decided in `on_final_request_body` against a private instance-owned `RequestContext::mcp_admission` record (message kind, method or response id, destination, mediated upstream session header, upstream item identity, admitted arguments); every routed aggregate path must record it after `set_route_to_server`, and only the gateway's own public→upstream rewrite may differ. The upstream session header is additionally owned by `mcp_gateway`'s `enforce_final_backend_header_policy` (strip every spelling, re-insert the recorded value); tampering it sees before the final body hook is latched on the record's private `AtomicBool` so that hook still refuses.
- `mcp_gateway` per-consumer tool grants (`policy.tools.*.allowed_groups` / `denied_groups`, `allow` entries only) intern group names at load into a fixed 512-bit `McpGroupSet`; each `tools/list` / `tools/call` resolves `ctx.identified_consumer.acl_groups` (the live snapshot's Consumer, never a session-start copy) once into a `McpGrantView`. No Consumer fails closed. The grant rides on `McpAdmittedTarget::grant` and is re-decided in `on_final_request_body` after `final_admission_violation`. With any grant configured, unknown tools answer `-32001` like ungranted ones (no name probing); tool-name-only policies keep `-32003`. A group-conditioned key must be some configured server's `namespace` + `discovery.namespace_separator` + name, whatever its `enabled` / `expose_tools` (inert grants only warn) (`validate_grant_keys`). Grants cover `tools/list` / `tools/call` only. Synthetic `initialize` advertises `listChanged: false` until a `notifications/*/list_changed` emitter exists.
- `mcp_gateway` OpenAPI bridge servers (`servers.*.openapi`, issue #5906) publish generated tools through the SAME catalog/policy/grant/validation path as upstream tools: `ToolDefinitionParts` (Arc-shared schemas and validators) are built once at load (`build_bridge_tool_parts`) and every session's `refresh_catalog` turns them into entries with `tool_entry_from_parts`, never recompiling; only `route_tool_call` branches (`route_bridge_tool_call`). A bridged call never sets a destination override: only a non-absolute `route_override_path`, the outbound query, an allowlisted header map, and the private `RequestContext::backend_method_override` (static token, never HEAD/OPTIONS/TRACE/CONNECT; read once after `before_proxy` on H1/H2 and native H3; transaction logs use `proxy::logged_http_method`, the client's method). Route-level `allowed_methods`, triggers, WAF, and path-keyed authz see the MCP `POST`, so `route_bridge_tool_call` re-applies `allowed_methods` to the bridged method and `x-ferrum-mcp` publishes only GET operations without explicit selection. The claim (`RequestContext::mcp_bridge`, shared with `McpAdmissionRecord::bridge`) carries the admitted envelope digest; the request-body transform rebuilds and re-validates a changed envelope into the claim's `OnceLock` outcome (body-only change) or latches a refusal, and `on_final_request_body` re-decides against it. The response is converted in `normalize_response_body` (2xx always `isError: false`; failure class from `ctx.backend_dispatch_state()`, never a response header) and HTTP 200 is selected through `RequestContext::normalized_response_status`, which `normalize_response_body_for_inspection` honors only for the replacement that same normalizer installed. Header names go through `mcp_openapi_bridge::bridge_header_name_is_reserved` plus the deployment names (session headers, `FERRUM_REAL_IP_HEADER`, `ctx.is_correlation_header`) at load, in the `x-ferrum-mcp` generator, and per call.
- `response_mock` strips a proxy prefix `listen_path` before rule matching, except for root, regex, exact (`=`), and host-only scopes. It supports HTTP and WebSocket upgrade handshakes only (not native gRPC): a match short-circuits the HTTP handshake response and does not mock upgraded frame streams, so `101` is refused at construction and a `2xx` rule matching a WebSocket handshake fails closed with `500` on every frontend. `delay_ms` must go through `fault_delay::run_fault_delay_in` (shared ceiling, budget, shutdown/peer cancellation), never a bare timer. Native gRPC is excluded because `response_mock` has no provenance-authorized framed unary `Reject` contract; only `serverless_function` terminate does.

## Mesh Authz Plugin

- Every `MeshPolicy` carries `PolicyScope`; mesh_authz must filter `slice.mesh_policies` at construction using `policy_scope_applies_to_workload(policy, proxy_namespace, proxy_labels)`.
- Without filtering, namespace-scoped DENY and unrelated ALLOW policies can affect the wrong workload. Do not remove the cold-path filter.
- Proxy identity comes from embedded `mesh_slice` namespace/labels, explicit plugin JSON `namespace`/`labels`, or both with explicit fields winning.
- Empty `WorkloadSelector` intentionally matches any workload.
- Node-waypoint topology is the exception: construction filter is skipped with `per_pod_policy_scoping: true`.
- Node-waypoint request path uses `ctx.node_waypoint_policy_scope` and `PolicyScopeCache::policy_applies`.
- Missing node-waypoint scope sets `ctx.metadata["mesh_authz.scope_missing"] = "true"`. On **both** the HTTP/HBONE request path and stream (TCP/UDP) connections, a missing scope **fails closed** (Reject 403, `mesh_authz.deny_policy = scope_missing`) when any namespace/selector-scoped policy is configured; with only mesh-wide policies the mesh is fully evaluable and it falls through to mesh-wide-only. (Since the resolver derives a pod's scope from the same single slice generation that vouches its identity, a missing scope is not an enrollment race — it means the workload left the live slice gate, so a long-lived HTTP/2 connection from a removed workload must not keep serving with scoped policies silently withheld.)
- Slice apply stages workload SPIFFE scope index before validation and publishes only after `proxy_state.update_config` accepts the plugin cache.
- Istio empty-rule semantics apply here too: ALLOW with no rules is allow-nothing; DENY/AUDIT with no rules are no-ops.

## Transaction Logs And Redaction

- `TransactionSummary` and `StreamTransactionSummary` live in `src/plugins/mod.rs`.
- HTTP summaries carry body-streaming fields such as `body_error_class` and `body_completed`; `bytes_received` accounts for response-body bytes in streaming and buffered summaries.
- Stream summaries carry `disconnect_direction` and `disconnect_cause`.
- Error classifiers include reqwest, gRPC proxy, boxed, H2 pool, and H3 classifiers.
- Summary `metadata` serializes through `metadata_redaction::serialize_redacted_metadata`.
- Metadata serialization is allowlist-first: a value is emitted only when its key is a reviewed built-in exact key or fixed-grammar family (`BUILTIN_SAFE_METADATA_KEYS`) or an operator `FERRUM_LOG_SAFE_METADATA_KEYS` entry (exact name or `prefix*`). Sensitive-name classifiers, `DEFAULT_SENSITIVE_METADATA_KEYS`, operator `FERRUM_LOG_REDACT_METADATA_KEYS`, and payload-key bans override that admission. Every other non-internal value serializes as `[REDACTED]`; internal-only keys are omitted.
- A new plugin metadata key needs explicit safe-list admission before its value is visible in logs.
- Redaction happens at serialization; in-memory metadata stays unchanged for later plugin phases.
- New logger sinks get redaction automatically only if they serialize `TransactionSummary` / `StreamTransactionSummary` through serde.

## Log Schema

- `src/plugins/utils/log_schema/` lets operators shape logger output with `schema:` or `schema_ref:`.
- It supports rename, omit, reorder, static fields, derived fields, metadata flatten/omit, and timestamp conversion.
- Default path must remain byte-for-byte identical and zero allocation when no schema is configured.
- Metadata redaction must apply for renamed metadata and flattened metadata too.
- `transaction_log_schema` is global-only and constructed first during plugin-cache rebuild so later plugins can resolve `schema_ref`.
- Loggers compile `schema_ref` at construction, so a retained instance is only valid while its referenced definition is unchanged: `ProxyGroupPluginInstance` records the raw definition it resolved, and the delta build drops (and rebuilds every associated proxy for) a group whose definition changed when `rebuild_globals` re-staged the registry.
- Production reload brackets open through `registry::begin_reload_guarded()` (RAII abort on unwind); keep the explicit commit/abort calls on normal paths.
- `transforms` (`truncate` / `ip_prefix` / keyed `hash`) are transaction-summary-family only. A `SchemaSerializable` entry kind must expose every transformable field through `native_text`; the default `NotTransformable` drops a transformed field rather than emitting it raw. `flatten` + `overwrite` substitutes in place via `metadata_value`, never a duplicate key.
- `prometheus_metrics` still rejects `schema:` / `schema_ref:` — its label names are baked into the time-series store.
- `SchemaCapabilities.family` (`RecordFamily`) selects the field inventory. Non-summary families: `api_chargeback` (the `/charges` per-proxy billing row), `api_chargeback_sink` (the exported `ChargeEvent`), `transaction_debugger` (its own HTTP/stream/WS diagnostic names). A family rejects, with a plugin- and field-specific diagnostic, whatever it cannot express: `summary_type`, `timestamp_format`, and `metadata` for the two chargeback families, `order` for the chargeback report (sorted `serde_json::Map` document), `backend_host` for charge events, and every derived kind but `summary_kind` for the billing row.
- Projection applies only at the externally emitted representation. It must never reach billing identity, charge accounting, registry/accumulator/snapshot keys, Prometheus labels, or spool ownership.
- `api_chargeback`'s projection governs the one process-global render cache, so `validate_composition` requires every enabled instance to agree on `schema` / `schema_ref` exactly like the other shared tunables.
- `api_chargeback_sink` projects at `write_json_each_row`, the single funnel for the ClickHouse INSERT body and the durable spool artifact. `charge_body_byte_bound` must keep adding the precomputed per-row projection surcharge so the retained-byte reservation still precedes serialization.
- Field-registry drift is covered by `tests/integration/log_schema_registry_tests.rs`.

## Centralized Rate Limiting

- `rate_limiting`, `graphql`, `grpc_method_router`, `ai_rate_limiter`,
  `ws_rate_limiting`, and `udp_rate_limiting` support `sync_mode: "redis"`.
- Shared Redis client lives in `src/plugins/utils/redis_rate_limiter.rs`.
- Request quotas (`rate_limiting`, `graphql`, `grpc_method_router`) count a
  SUB-BUCKETED TRAILING WINDOW: each configured window is split into
  `REDIS_WINDOW_SUB_BUCKETS` (16, a `const`, never configurable — it is part of
  the shared key layout) equal sub-buckets, and the count is the FULL sum of the
  charged sub-bucket, the `K + 1` = 17 before it
  (`REDIS_WINDOW_TRAILING_SUB_BUCKETS`), and the ONE AFTER it — 19 keys per
  window, every bucket at face value (`redis_trailing_window_count`). No decay
  term, no Lua. The trailing 18 of those counters span
  `window + (1 + f) * (window / K)` from the reader's SELECTION instant and up
  to `window + 3 * (window / K)` from the instant Redis EXECUTES it (settlement
  admits a reader that selected `s - 1`), which is why the error is bounded BOTH
  ways: every charge executed inside the reader's trailing window is covered
  (fail closed against a boundary-clustered burst) and at most THREE sub-buckets
  of older history are over-counted. Do NOT replace this with
  `previous + current`: that counts up to two whole windows and refuses a
  well-behaved client for a whole window after every window it fills — roughly
  half its quota at EVERY limit, permanently.
- The over-count has a real, per-limit cost and every document must state it as
  a BOUND, never an unconditional "8/9" and never the narrower selection-time
  figure. A client at exactly its configured rate `L` keeps AT LEAST
  `L / (L + ceil(3L / K))`: `1/2` at `L = 1`, `2/3` at `L = 2`, `8/10` at
  `L = 8`, ~84% at `L = 100`. The third sub-bucket is the reader's own placement
  lag: a charge is keyed at its SELECTION bucket while the reader counts from
  its EXECUTION bucket, so the widest coverage needs the reader to straddle a
  boundary the charges it counts did not. A homogeneous stream — every request
  carrying the same placement lag — sees `L / (L + ceil(2L / K))` (`8/9` at
  `L = 8`) instead; that is the better case, not the contract. The quantisation
  is inherent to counting the oldest bucket in full and is NOT a regression (the
  retired weighted estimate halved `L = 1` too). Do NOT "fix" it by decaying the
  oldest sub-bucket on a timestamp — that reopens the boundary-burst
  over-admission this layout exists to close, because a burst clustered at the
  END of the oldest sub-bucket would be discounted while still live. The
  deterministic models in `tests/unit/plugins/redis_rate_limiter_tests.rs` take
  SEPARATE selection and execution instants (`execution = selection + latency`)
  and pin both figures for `L = 1, 2, 8` on sub-bucket edges; a model that uses
  one instant for both cannot establish the production bound.
- BOTH extra sub-bucket reads are correctness requirements, not padding, and
  neither substitutes for the other.
  - FORWARD (`b + 1`): bucket selection precedes connection acquisition, so a
    request that selected `b` can execute after a peer that selected `b + 1`;
    without reading `b + 1` both are admitted although both lie inside one
    trailing window. Whichever transaction lands second must see the other.
  - EXTRA OLD (`b - K - 1`): a retained charge's KEY can be one sub-bucket older
    than the bucket the server executed it in, because settlement deliberately
    admits `exec == b + 1` and the learned offset is one reply latency stale. A
    reader at server bucket `s` must therefore reach back to `s - K - 1` or a
    live peer charge drops off the old end. Learned offsets do NOT close this:
    `server_time − local_time_at_reply` carries each gateway's own reply
    latency, so two gateways select on clocks differing by the difference of
    theirs (the 992ms/`1/s` double admission at `K = 8`).
  Together with two-sided settlement the invariant is
  `key ∈ {exec_bucket − 1, exec_bucket}`, so a reader covering `[s − K − 1,
  s + 1]` cannot miss a charge executed inside its trailing window.
- SETTLEMENT IS TWO-SIDED: `sub_bucket_charge_is_settled` requires
  `b <= server_bucket <= b + 1`. Late (`> b + 1`) means a peer may have charged
  a bucket this ladder neither read nor charged; EARLY (`< b`) means the charge
  was placed in the FUTURE where no peer's trailing window reaches it (a gateway
  clock ahead of Redis, a wall-clock step, a stale offset). Do NOT relax either
  end. `check_http_windows_redis` compensates and rebuilds from that server
  instant for exactly one more transaction (`MAX_REDIS_CHARGE_PASSES = 2`); a
  second mis-settlement fails closed with a sampled warning. The rebuild AWAITS
  its own hand-back (`RedisCompensationHandle::confirmed`, bounded by the
  screened per-command deadline) before charging again: the rebuilt ladder reads
  the sub-bucket the abandoned pass charged, so a rebuild that only DISPATCHED
  the compensation counts its own abandoned charge and refuses at a quota the
  client is inside. An unconfirmed hand-back refuses through
  `redis_failure_policy` instead of rebuilding; the stranded charge expires with
  the key TTL. Keep the compensation itself independently owned (detached task
  holding the client `Arc`) so cancellation still cannot strand it. That is a
  settlement rebuild on a SUCCESSFUL transaction — the "no retry budget" rule
  still holds for failed commands. Do NOT "fix" reordering by refusing every
  straddler: that throttles legitimate traffic at ordinary Redis latency. The
  late trigger is phase-dependent (one to two sub-buckets: 62.5–125ms for a
  one-second policy, 3.75–7.5s for a one-minute one) and it is EXECUTION delay,
  never response delay: a transaction applied inside its own sub-bucket settles
  on the `TIME` it carried however late the response lands. A store whose
  EXECUTION is slower than one sub-bucket degrades a sub-minute policy into
  `redis_failure_policy` territory — an unavailable store, not a quota refusal.
  A store that merely REPLIES slowly does not roll over at all; it stops
  teaching the offset instead (see the stale-reply rule below). That is
  deliberate and documented.
- CLOCK CONTRACT: sub-buckets are selected on the REDIS SERVER's clock, not on
  each gateway's. Every charge transaction ends with a `TIME` inside the same
  `MULTI`/`EXEC` (no extra round trip), and `RedisServerClock` keeps a per-client
  `AtomicI64` offset (`server_time − local_time_at_reply`) refreshed by every
  successful `EXEC`; the NEXT request selects from `local_now + offset`.
  `check_http_windows_redis` calls `RedisRateLimitClient::ensure_clock_seeded`
  before its FIRST selection, so the connection (and therefore its probe) exists
  first and even the first request selects on the server clock. Never write that
  the correction puts gateways "on the same clock" or that the ladder "never
  under-counts": the offset lags by one reply latency, and the guarantee comes
  from the ladder shape plus two-sided settlement, not from an exact clock.
  Do NOT reintroduce a local post-`EXEC` sample: reply latency after `EXEC` is
  harmless (a later peer reads this request's own increment) while execution
  latency before it is the hazard, and conflating them rebuilt ladders for
  nothing. The honest statement of the residual is: (a) no charge executed
  inside a reader's trailing window is ever missing from its ladder; (b)
  residual over-admission is ONE gateway's concurrent in-flight requests during
  the two-pass rebuild window. NTP is host hygiene now, not the
  correctness anchor. The retired `{tag}:{window_index}` layout tolerated a full
  `window_seconds` of skew; the upgrade note lives in `docs/plugins.md`.
- A STALE REPLY MUST NOT MOVE THE BASE. `charge_rate_limit_windows` samples the
  local clock on BOTH sides of `query_async` and folds the `TIME` into the
  offset only while `clock_sample_is_prompt(reply_latency, narrowest window this
  transaction charged)` — one sub-bucket of the tightest ladder. Past that the
  previous offset stands; the charge is still judged by settlement against the
  server instant the reply carried, which owes nothing to the offset. The
  narrowest window is computed FROM THAT TRANSACTION's windows — never from
  client-lifetime min/max bookkeeping, which was a lost-update hazard and is
  gone. The standalone probe's sample is the one exception (it is the seed,
  there is no previous offset, and it is bounded by the screened per-command
  deadline). Do NOT write that permanently starved learning necessarily degrades
  through the failure policy — it does not. A connection that EXECUTES promptly
  and ANSWERS late settles every charge correctly, forever, on a frozen offset.
  The cost is deferred: the base stops tracking the server, so a later
  server-side clock change or a wall-clock step is never learned, and once the
  drift passes the settlement band every request mis-settles on its FIRST pass.
  The REBUILD does not recover that step either, and do NOT write that it does:
  the rebuilt pass selects from the server instant the ABANDONED pass carried,
  which the same late response already leaves stale by more than the band, so it
  mis-settles too and the request refuses through `redis_failure_policy`. The
  threshold that starves learning and the staleness the rebuild inherits are one
  quantity, so starved learning plus drift is an unavailable store, not a
  permanent double charge. A PROMPT store pays exactly ONE rebuild for the same
  drift, is admitted, and learns the step from that pass's own sample — a
  rebuild recovers a clock step only while replies are prompt, which is exactly
  when learning would have recovered it anyway. Both sides are pinned by
  `starved_offset_learning_settles_until_the_server_clock_drifts_under_it` and
  `a_prompt_store_pays_exactly_one_rebuild_for_a_clock_step_and_learns_it`.
- `TIME` IS REQUIRED FOR REQUEST QUOTAS. THERE IS NO LOCAL-CLOCK MODE. It is
  probed ONCE per established connection with a plain standalone `TIME`
  (`probe_server_time`, called from `screen_and_arm`) — never trialled inside
  `MULTI`, because a
  denied command there aborts the whole `EXEC`. EVERY unsuccessful answer —
  `NOPERM`, `ERR unknown command`, a malformed successful reply (`+OK` to
  `TIME`), a timeout, a transport error, any other server error — leaves the
  connection UNUSABLE: `mark_unavailable` / `note_command_failure`, the socket
  is never published, and `redis_failure_policy` decides
  (`local_fallback` = per-process budgets, `fail_closed` = refuse). Do NOT
  reintroduce a mode, a base transition, a quarantine, or a weaker documented
  skew contract: a ladder selected on an uncorrected local clock is not a shared
  budget. `is_permission_denied_error` / `is_unknown_command_error` survive only
  to pick the DIAGNOSTIC (tell the operator to grant `+time`); they never pick
  an outcome. A mid-flight revocation needs no special case — the aborted `EXEC`
  is an ordinary command failure and the reconnect re-probes.
  `docs/plugins.md` and the CHANGELOG must keep listing `TIME` as
  mandatory for the quota roots.
  THE BACKGROUND RECOVERY CHECKER PROVES THE SAME THING. It publishes this
  client's availability, so it screens everything the connect path screens:
  `PING`, topology, retention when required, and — for a `Required` client — a
  bounded, well-formed `TIME` through the SAME
  `screen_connection_server_clock` the connect-path probe uses. A `PING`-only
  recovery republished availability (and logged "centralized Redis access
  restored") on an endpoint that still denied the clock. None of the clock
  refusals is terminal there (an ACL can be granted under a live gateway), and
  the recovery sample is DISCARDED rather than seeded: it is bounded only by the
  connect timeout, far past one sub-bucket. A `NotUsed` client still sends zero
  clock probes, in recovery as at connect.
- THE REQUIREMENT IS SCOPED TO THE CONSUMERS THAT READ THE CLOCK, not to the
  socket. It is a construction-time property (`ServerClockRequirement`,
  alongside `RedisClientLogPolicy` and `RedisRetentionRequirement`) chosen by
  the constructor: `RedisRateLimitClient::for_request_quota` declares
  `Required`; `new`, `for_replay_authority` and `for_retention_authority`
  declare `NotUsed`. Only a `Required` client probes, and
  `charge_rate_limit_windows` fails closed (debug assertion + `Err(())`) on any
  other, so a ladder can never be charged against an unseeded clock.
  `RedisLimiter::new_with_config_id` picks the constructor from
  `RateLimitAlgorithm::REQUIRES_SERVER_CLOCK` — a REQUIRED associated const, so
  a new algorithm must state its contract rather than inherit one. True for
  `DynamicHttpRateLimitAlgorithm` (`rate_limiting`, `graphql`,
  `grpc_method_router`; `HttpRateLimitAlgorithm` / `RequestUnit` are
  `#[cfg(test)]` inline-test fixtures, not a production path); false for the `ai_rate_limiter`,
  `ws_rate_limiting` and `udp_rate_limiting` algorithms, for
  `request_deduplication`, `soap_ws_security`'s shared replay authority,
  `jwks_auth` / `hmac_auth` replay clients, and `ai_semantic_cache`. Those
  deployments do NOT need `+time` and must not be taken out of service by an
  ACL that withholds it. Do NOT re-widen the probe to every consumer.
  The classification-only probe diagnostics
  (`server_clock_denied` / `server_clock_unreadable` /
  `server_clock_unavailable`, through `warn_replay_backend`) are retained
  because the log policy and the clock requirement stay independent choices,
  but no current constructor pairs them.
- Every configured window derives its bucket from the SAME instant, and the
  rebuild reuses the server instant that proved the rollover rather than reading
  any clock again. No `f64` anywhere on the quota path. Token-accounting paths
  (`ai_rate_limiter` `INCRBY` budgets, `ws_rate_limiting` frame budgets) keep
  the two-window weighted estimate and the `{tag}:{window_index}` layout,
  because they reserve under one window index and reconcile against that same
  index; their residual boundary-burst exposure is documented in
  `docs/plugins.md`, not silently shared with the quota path. `udp_rate_limiting`
  is a plain fixed window with no previous-window term.
- HTTP/GraphQL/gRPC quota admission is CHARGE-THEN-COMPENSATE over that
  algorithm, on the shared pooled multiplexed connections: ONE atomic
  `MULTI`/`EXEC` charges every configured window (`GETRANGE` each of the 17 older
  sub-buckets and the one forward sub-bucket, `INCR` the charged sub-bucket,
  `EXPIRE` it) so the decision is
  tied to the caller's own increment, and any refusal issues ONE compensating
  atomic `MULTI`/`EXEC` (`DECR` + `EXPIRE`) over the one sub-bucket it charged
  per window. When that compensation succeeds, a refusal leaves no lasting
  charge on any window (issue
  #5517) and a tighter window's refusal never consumes a looser window's budget. Never reintroduce `WATCH`, a
  dedicated per-request connection, a retry budget, or `EVAL`/`EVALSHA`/`SCRIPT`
  — every command must be plain RESP. Between an `INCR` and its compensating
  `DECR` the transient charge is visible to concurrent requests, which is a
  documented conservative refusal, never an over-admit; a negative counter reads
  as zero usage. The compensation is issued from a DETACHED task holding the
  shared client `Arc`, so a dropped request future (gRPC deadline under
  `timeout_at`, client disconnect, reload retiring the instance) cannot strand
  the charge, and the refused caller does not pay the second round trip inline.
  The WHOLE decision — charge transaction, reply, settlement, and hand-back —
  likewise runs on its own task (`check_http_windows_redis_detached`) that the
  request only awaits: a cancellation between the `INCR` and reading its reply
  would otherwise strand an over-limit charge no code ever hands back. Keep the
  algorithms' `check_redis` routed through that wrapper.
  A compensation that fails goes through `note_command_failure`
  so `redis_failure_policy` governs the NEXT decision, and the refusal still
  stands; the earlier charge then remains until the charged bucket expires.
  A process exit between the charge and its compensation is an additional
  residual case. Both transaction helpers carry
  their own `MAX_REDIS_ADMISSION_WINDOWS` (3) bound and fail closed above it;
  the per-request window and counter buffers are fixed-capacity and inline, not
  `Vec`s, so one transaction touches at most
  `MAX_REDIS_ADMISSION_WINDOWS * (REDIS_WINDOW_SUB_BUCKETS + 3)` keys (3 × 19 =
  57) — eighteen `GETRANGE`s, one `INCR`, and one ignored `EXPIRE` per window, plus
  ONE `TIME` per transaction, unconditionally (validate the reply length for
  exactly that shape; an unreadable counter or an unreadable server clock is an
  unusable endpoint, never a zero). Each
  window packs its whole key ladder into ONE `String` allocation
  (`RedisRateLimitClient::window_charge`) — fewer allocations than the two
  `make_slot_key` calls it replaced, and the accessors slice on ranges the
  builder itself recorded. The local token bucket / 64-bucket sliding aggregate
  are deliberately NOT replicated in Redis, and their contracts are NOT the
  Redis one: short (<= 5s) local windows are a token bucket with CONTINUOUS
  refill, a burst-plus-refill contract that can admit `limit + refill` inside a
  trailing window, while the > 5s sliding aggregate is a trailing-window cap
  over-counting by at most `ceil(window / 63)`. Never document a single
  "fail-closed relative to an exact trailing window" guarantee across local and
  Redis modes.
- `weighted_window_count` in `src/plugins/utils/rate_limit.rs` is the ONLY place
  the two-window weighted estimate is written down. All three
  `ai_rate_limiter` `INCRBY` arms and the `ws_rate_limiting` frame budget route
  through it (as does the test-only `FixedWindow` helper, which no plugin
  constructs); do not re-inline the formula, or a test on one path stops proving
  anything about the others
  (`token_accounting_paths_share_the_one_weighted_formula`).
- Request-quota key format is
  `{escaped-prefix:escaped-rate-key}:{window_seconds}:{sub_index}`; every other
  Redis rate-limit family stays on
  `{escaped-prefix:escaped-rate-key}:{window_index}` (plus `datagrams`/`bytes`
  for UDP). The braces are a Redis Cluster hash tag so every key of one atomic
  operation shares a slot; `%`, braces, and `:` are percent-escaped inside it.
  Naming the window in the quota key keeps two windows of one policy on provably
  disjoint ladders. Changing this layout restarts counters on an in-place
  upgrade, so it needs a CHANGELOG note; the keyspace command set is unchanged,
  but the server clock additionally requires `TIME` on the three QUOTA roots
  only (see the clock contract above). Default prefix is
  `{FERRUM_NAMESPACE}:{plugin_name}:{plugin-config-id}` — the config-id component
  isolates independent policies of one plugin type inside a namespace while
  replicas of the same policy keep sharing a budget. An explicit
  `redis_key_prefix` is the shared-budget opt-in.
- Every rate-limit window is bounded by `MAX_RATE_LIMIT_WINDOW_SECONDS`
  (2678400), and ordinary HTTP/GraphQL/gRPC request caps are bounded by
  `MAX_RATE_LIMIT_MAX_REQUESTS` (1000000);
  TTL/retention math uses the saturating helpers in
  `src/plugins/utils/rate_limit.rs`. Local sliding windows retain a fixed
  `SLIDING_WINDOW_BUCKET_COUNT` (64) aggregate buckets per key — never one
  timestamp per request. All six Redis-backed rate-limit plugin roots
  (`rate_limiting`, `graphql`, `grpc_method_router`, `ai_rate_limiter`,
  `ws_rate_limiting`, `udp_rate_limiting`) are closed key sets enforced by
  `reject_unknown_keys` against the plugin's `*_CONFIG_KEYS` allowlist, and each
  must stay in exact parity with an `additionalProperties: false` OpenAPI
  schema. A new root key therefore lands in the runtime allowlist,
  `openapi.yaml`, and `docs/plugins.md` together — none of these roots accepts
  an undeclared property. Parity is enforced by
  `rate_limiter_configs_are_closed_and_bounded_in_openapi` and
  `graphql_config_schema_matches_runtime_validation` in
  `tests/unit/openapi_yaml_tests.rs`.
- Redis outage behavior is `redis_failure_policy`: `rate_limiting` defaults to
  `local_fallback`; the other five rate-limit plugins default to `fail_closed`.
  Explicit settings retain either behavior. `rate_limiting` attributes every
  decision it serves on the fallback budget — admissions, quota refusals, AND
  the capacity `429` a previously unseen key gets at `MAX_STATE_ENTRIES` — with
  `ratelimit_local_fallback: true` metadata plus
  `ferrum_rate_limit_local_fallback_decisions_total`; `fail_closed` `503`s count
  in `ferrum_rate_limit_enforcement_unavailable_total`. Fallback is now the
  DEFAULT posture for this plugin, so the silent case is the common case: do not
  regress those signals back to the once-per-outage latched warning. The
  capacity `429` carries no outcome to mark, so its attribution travels with the
  decision (`RateLimitDecision::local_fallback`, produced by
  `check_with_redis_key_and_local_capacity_attributed`). Do NOT reconstruct it
  from `RateLimitBackend::local_fallback_active()`: that asks whether the store
  is unreachable NOW, and a per-decision fallback (a second sub-bucket rollover,
  an unpairable reply) leaves the client available, so the attribution would be
  dropped exactly where degraded enforcement is least visible. The client
  reconnects in the background either way. `request_deduplication` expresses the
  same choice as `on_redis_unavailable` and does NOT accept
  `redis_failure_policy`; `ai_semantic_cache` has neither.
- WATCH-fenced writes on dedicated connections (`delete_if_value_matches`,
  `set_bytes_with_expire_if_value_matches`, `delete_if_value_matches_bounded`)
  send `MULTI` alone and require `QUEUED` before `EXEC`
  (`exec_watched_write`). Never pipeline `MULTI` with the write (`.atomic()`):
  an ACL that denies `MULTI` would run the write unfenced (issue #6018).
- `ai_semantic_cache` quarantine claims a per-key in-flight marker
  (`RedisQuarantineSuppressor::try_claim`) before it dials, bounds concurrent
  dedicated dials per instance with a `try_acquire`-only semaphore (requests
  never wait), and dials through `get_quarantine_connection` with
  `DedicatedDialPurpose::OptionalMaintenance`, so a refused or timed-out
  TCP/handshake connect or an `INFO CLUSTER` probe that did not complete on that
  extra socket never marks the shared client unavailable. DNS, egress, and
  client-construction failures still keep the ordinary policy, and a proven
  Cluster topology stays terminal. A proven mismatch returns `Ok(false)` without
  `UNWATCH`.
- Redis Cluster is NOT supported and is screened, not assumed: `INFO CLUSTER`
  at connect plus `MOVED`/`ASK`/`CROSSSLOT`/`CLUSTERDOWN`/`TRYAGAIN` reactively.
  The proactive probe is bounded by `redis_connect_timeout_seconds` (no new
  key); an unanswered probe is a retryable outage, never proof of Cluster, and
  its unscreened connection must not carry a policy command.
  Rejection is terminal for the client — recovery pings must never clear it, and
  no connection publication, command success, or recovery that completes after
  the rejection may restore availability (one `EnforcementAvailability` atomic;
  `publish_reachable` cannot beat `reject_topology`).
- `ai_rate_limiter` admission only reserves an estimate, so the authoritative
  post-response reconciliation is also fail-closed: an `enforcement_unavailable`
  charge on a 2xx returns the same generic 503 as admission. A non-2xx response
  keeps its status (a failed charge/release there only over-counts).
- Local and explicit Redis-fallback maps reserve hard cardinality atomically:
  existing keys retain their active budgets at capacity, while previously unseen
  keys fail closed until idle-state pruning frees a slot.
- `redis_username` and `redis_password` plugin fields are honored on plain and TLS code paths and override URL user-info.
- `rediss://` uses global `FERRUM_TLS_*`.

## Adding Or Validating Plugins

- New plugin file: `src/plugins/my_plugin.rs`, implements `Plugin`, constructor returns `Result<Self, String>`.
- Add a priority constant in `src/plugins/mod.rs`.
- Override `supported_protocols()` when not HTTP-only. Use the existing protocol constants.
- Native gRPC and WebSocket views are selected by client headers, so a `Grpc` or `WebSocket` view that omits an instance its chain's `Http` view runs and that declares `gates_request_admission()` (default: `is_auth_plugin()`) is refused before any plugin runs (`PluginCapabilities::OMITS_ROUTE_ADMISSION_POLICY`, rejection phase `route_protocol_admission`). A new HTTP-only plugin that refuses requests a route must not serve should declare `gates_request_admission()`, scoped to the configurations that can refuse (as `openapi_validator`, `request_deduplication`, `graphql`, `a2a_gateway`, `ai_response_guard`, and `ai_transcript_audit` do); one that is not request-admission policy must not. `every_admission_gating_plugin_marks_the_flavor_views_it_cannot_run_on` (`plugin_cache_tests.rs`) is the per-plugin table, and the HBONE admission fence re-checks the bit on every sweep. The reverse direction holds too (issue #6110): a route whose OWN chain (proxy / proxy-group scope, recognized by pointer against the global `Arc`s) carries a gating instance that runs on `Grpc` but not on the requested flavor marks its `Http` and `WebSocket` views, so plain HTTP cannot skip a gRPC-only policy such as `grpc_method_router` (which always gates). A GLOBAL gRPC-only instance marks nothing: it says nothing about one route's intent, and marking would refuse plain HTTP gateway-wide (a one-time warning per global chain built says so). `build_protocol_entry` therefore takes the generation's globals at every call site. A bodiless CORS preflight is exempt from that one refusal only when the view carries a preflight-answering `cors` (`Plugin::answers_cors_preflights`, `PluginCapabilities::ANSWERS_CORS_PREFLIGHTS`), and is refused after `on_request_received` if no plugin answered it. The composed gRPC-Web view is marked when it drops a gRPC-only gating instance other than `grpc_method_router` / `grpc_deadline`, globals included.
- The request's gRPC / gRPC-Web label is only what the client asked for. Policy that treats a gRPC RESPONSE specially (framing, terminal status, billing) asks `RequestContext::origin_answered_grpc_request_without_grpc()`, recorded from the pristine backend head (projected to logs as `metadata.non_grpc_response`). A gateway-authored gRPC terminal clears it with `note_gateway_grpc_terminal()`.
- Add a `builtin_plugin("my_plugin", PluginFailurePolicy::...)` entry to `BUILTIN_PLUGIN_REGISTRATIONS` and a match arm in `create_plugin_with_http_client_and_config_id()` using `?` on `new()`; `available_plugins()` derives from the registry.
- `REMOVED_PLUGIN_REGISTRATIONS` (`oauth2_auth`, `semantic_ai_firewall`) is a deliberate published contract surface, not a removed-key shim to delete under the build-out policy (issue #7113): the ferrum-contracts `plugin-catalog` publishes it as `removed_plugins`, and it reserves those names so a custom plugin cannot register under a retired security plugin's name. Changing it needs a coordinated ferrum-contracts release.
- Add unit tests for valid and invalid configs in `tests/unit/plugins/` and register the module.
- A built-in that runs on plain HTTP but skips native gRPC or WebSocket either declares `gates_request_admission()` or is listed with a reason in `UNGATED_PARTIAL_PROTOCOL_BUILTINS` (`plugin_doc_parity_tests.rs`).
- Update `FEATURES.md`, `README.md`, `docs/plugin_execution_order.md`, `src/plugins/builtin_parity.rs` (`BUILTIN_PLUGIN_PARITY_META`), and `openapi.yaml`. CI enforces registry/order-table/protocol-matrix set parity via `tests/unit/plugins/plugin_doc_parity_tests.rs`.
- All `new()` constructors return `Result<Self, String>`. Return `Err` for no-op config, invalid regex/enum/ranges, or impossible behavior.
- Plugin `config` objects are closed at EVERY depth (issue #6616). Use `crate::util::unknown_keys::reject_unknown_keys` against a `*_CONFIG_KEYS` allowlist for the root and for each nested object the plugin reads (or `#[serde(deny_unknown_fields)]` on typed nested structs). `plugin_config_closure_tests.rs` sweeps every built-in and compiled custom plugin: it validates each example in the plugin's contract (`tests/unit/plugins/plugin_config_corpus/` for built-ins, the required `config_contract()` export for custom plugins), injects an unknown key into every nested object, and requires rejection. Operator-named maps are declared `free_form_objects` and embedded foreign documents `opaque_documents`, each with a reason; a stale declaration fails the sweep. When a plugin gains a nested object, add an example that reaches it. The same sweep pins validate-by-construction purity: validating an example must neither need a tokio runtime nor spawn a task (runtime work belongs in `start_background_tasks` / `commit_background_tasks`). FailClosed and KeepLastKnownGood constructors return `Err`. OptionalFailOpen constructors also return `Err` so the validation pipeline / plugin cache can warn and omit the instance (`prometheus_metrics`); do not swallow typos. `mcp_gateway` `command`/`args`/`stdio` must fail with an HTTP-only message, not a generic unknown-key error.
- Admin API validation uses `validate_plugin_config_definition()` and returns HTTP 400. File mode validation fails startup.
- Log sinks share one contract (issue #7144, `tests/unit/plugins/log_sink_contract_tests.rs`): every `*_logging` plugin is `KeepLastKnownGood` and runs `on_ws_disconnect`. `TransactionSummary` sinks emit the shared `WsDisconnectContext::session_end_summary()` record through their own `log` path; never add a log sink as `OptionalFailOpen` or without a session-end record.
- A plugin config field that names a process environment variable (credential
  or URL) resolves it ONLY through `plugins::utils::plugin_secret_env`
  (`FERRUM_PLUGIN_SECRET_<NAME>`), shape-checked in the constructor so
  admission refuses any other name with a 400 before anything is read. Never
  `std::env::var` a config-supplied name, and never add an implicit ambient
  fallback for a credential sent to a config-chosen endpoint. Add each new
  field to `ENV_REFERENCE_FIELDS` in
  `tests/unit/plugins/plugin_secret_env_tests.rs`. `ai_transcript_audit`'s
  `${secret:NAME}` keeps its own `FERRUM_TRANSCRIPT_SINK_SECRET_*` namespace.
- The standard AWS credential fallbacks (`AWS_ACCESS_KEY_ID` /
  `AWS_SECRET_ACCESS_KEY` / `AWS_SESSION_TOKEN`) in `serverless_function`
  (`aws_lambda`) and `ai_federation` (`aws_bedrock`) are the only remaining
  ambient credential fallbacks. `serverless_function` additionally offers an
  explicit opt-in `aws_credentials: default_chain` (AWS SDK chain: IMDS, ECS,
  web identity, SSO, profiles; `secrets-aws` builds only), cached and refreshed
  off the request path by `utils::aws_refreshing_credentials`; it is held to the
  same endpoint scope below. `ai_federation` does not use the SDK chain.
  Whenever the key id or secret resolves from the environment, the
  region must pass the partition grammar
  (`ambient_cloud_credentials::aws_region_partition`, mirroring the SDK
  `aws` / `aws-cn` / `aws-us-gov` regexes with lowercase letters) and the
  config-chosen endpoint (derived host, `aws_endpoint_url`, `base_url`) must
  pass `AmbientAwsEndpointScope` at admission AND again before signing each
  request (issue #6111). Never relax the region check to a shape check
  (legacy dash-style S3 hosts like `lambda.s3-us-west-2.amazonaws.com` are
  customer buckets) and never widen it to generic `*.amazonaws.com`. A `cn-*`
  region pairs only with `amazonaws.com.cn` / `api.amazonwebservices.com.cn`.
  Provenance comes from the resolution itself (`AwsCredentialSources`, returned
  by `ai_federation::build_auth`); never re-read the environment to decide it.
  `AWS_SESSION_TOKEN` only completes an environment key pair, never config
  keys. `AWS_LAMBDA_ENDPOINT_URL` (used only without a config
  `aws_endpoint_url`) is environment-owned and exempt from the endpoint scope,
  but the region is still screened. CP shape-only admission screens a
  configured `aws_region` and `aws_endpoint_url` for rows without a key pair.
  Config-supplied credentials are unscoped; the only bypass is the
  per-instance `allow_custom_endpoint_with_ambient_credentials` opt-in. A new
  ambient cloud credential fallback must use the same scope.
- Shared entrypoint is `plugins::validate_plugin_config(name, config)`.
- CP admission runs the SAME construction gate over every enabled plugin config
  before a snapshot or delta can be accepted and broadcast
  (`collect_rejecting_plugin_config_errors` in
  `src/config/validation_pipeline.rs`, called from
  `collect_rejecting_runtime_config_errors`). It mirrors
  `plugin_cache::try_create_plugin` exactly: `OptionalFailOpen` failures are
  skipped, and `FailClosed` / `KeepLastKnownGood` / unknown names reject. Do NOT
  narrow it back to a per-plugin allowlist — a row no data plane can construct
  used to pass CP admission and freeze the whole fleet on last-known-good, with
  no ConfigSync acknowledgement to show it (issue #4526). Node-local resources
  are already routed to shape-only entry points inside
  `validate_plugin_config_with_http_client`, and the gate deliberately screens
  schema/construction only — backend egress policy is node-local env config the
  admitting CP does not own.
- DB mode QUARANTINES existing bad data rather than warning-then-dying: a
  serving-mode (`FullConfigLoadPurpose::Runtime`) full load quarantines every
  enabled `OptionalFailOpen` plugin config the construction gate refuses
  (`quarantine_unconstructible_plugin_configs`: a row no proxy lists leaves the
  snapshot, a row a proxy association references stays so the graph resolves,
  and `PluginCache` omits it), records them on
  `GatewayConfig::quarantined_plugin_configs` (`#[serde(skip)]`, never
  persisted, never on the wire), logs the constructor error of each row at
  ERROR (again at startup) with the quoted plugin name, config id, and other
  values withheld by `sanitize_startup_cause`, and raises `config_rejected`. The
  process therefore reaches its admin listener and the offending row stays
  readable and deletable in-band (issue #4526, extending the #2158 contract);
  find it through the Admin API, not the log.
  `config_rejected` is NOT cleared by an accepted reload that still had to
  quarantine. CP loads never quarantine; they admit and broadcast such a row,
  and each data plane omits the instance. A refused `FailClosed` /
  `KeepLastKnownGood` / unknown plugin still rejects the load.

## File Dependencies And Custom Plugins

- Backend TLS file validation belongs to `validate_all_fields_with_ip_policy()`: file mode fatal, DB/CP admin warn, DP rejects update and keeps old config.
- Plugin file dependencies, such as MaxMind `.mmdb`, belong to `validate_plugin_file_dependencies()`: file fatal; DB warns for absent/unreadable files; CP admin validates structure but skips node-local files; DP validates and refreshes its node-local files off the runtime worker for full snapshots and affected incremental rebuilds. On DB/DP runtime nodes, absent/unreadable files use the configured request-time fallback, while readable invalid files reject the new plugin generation. Exception: a DP forced node-local refresh retains the live generation's last-known-good MMDB snapshot for a temporarily unavailable path instead of degrading. Retention is keyed on `db_path` and the instance is still rebuilt from the incoming config, so a concurrent geo policy change applies and a repointed `db_path` never inherits the old snapshot.
- Plugin constructors with file deps should tolerate missing files, log a warning, store `None`, and apply configured request-time fallback policy.
- Frontend TLS cert failure is always fatal.
- Custom plugins live under `custom_plugins/` and may export `plugin_migrations() -> Vec<CustomPluginMigration>`.
- SQL plugin migrations are tracked in `_ferrum_plugin_migrations` by `(plugin_name, version)`.
- `FERRUM_AUTO_APPLY_PLUGIN_MIGRATIONS=false` warns on pending plugin migrations at database/cp startup; it does not mutate schema.
- `FERRUM_AUTO_APPLY_PLUGIN_MIGRATIONS=true` applies pending plugin migrations before `load_full_config`; failure is fatal.
- Standalone SQL migrate `up` with `FERRUM_MIGRATE_DRY_RUN=false` applies pending plugin migrations independently of the startup auto-apply flag; SQL dry-run only reports pending plugin migrations without applying them, and `status`/config-file migration do not apply SQL plugin migrations. MongoDB has no custom plugin migrations: a plugin creates its collections/indexes idempotently from its committed background worker (staged in `start_background_tasks()`, released by `commit_background_tasks()`), never in the side-effect-free constructor.

## Notifications

- `src/notifications/` is plugin-agnostic and reusable from overload manager, mesh policy enforcement, or custom plugins.
- `proxy_alerts` is one consumer of the notification layer, not the owner.
- Keep channel dispatch bounded-concurrency and templating `${var}` compatible with `docs/notifications.md`.
