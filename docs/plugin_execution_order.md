# Plugin Execution Order

Ferrum Edge executes plugins in a deterministic order based on two dimensions: **lifecycle phases** and **priority within each phase**.

`transaction_log_schema` is a config-only exception to runtime ordering. Full
and delta cache builds construct its global instances first to stage named
schemas, then discard those instances after the registry owns the compiled
definitions. It is absent from global/per-proxy lifecycle lists and all
HTTP, gRPC, WebSocket, TCP, and UDP protocol snapshots, so it never runs a
request, summary, connection, or frame hook. It still appears in the complete
inventory at priority `9999` because schema registration has explicit ordering
semantics relative to every logger that may resolve `schema_ref` — the priority
documents that contract even though no request hook ever fires.

`__mesh_bpf_metrics` is a reserved, mesh-auto-injected plugin (NodeWaypoint
topology). Operators should not configure it directly; the mesh runtime injects
it so the BPF event consumer can expose TCP-layer Prometheus counters and
SOCK_OPS+SK_SKB accept-to-first-application-byte latency.
It declares all protocols so an accidental non-mesh attachment is not silently
dropped, but it implements no request/response/stream hooks.

## Lifecycle Phases

HTTP-family routing and per-proxy allowed-method admission occur before the
ordinary plugin lifecycle begins. Native gRPC requests also pass a POST-only
admission gate at this boundary. Admitted gRPC requests then run the synchronous
`grpc_deadline` policy preflight immediately after routing: it establishes one
receipt-anchored monotonic deadline before any plugin or body await. The normal
`before_proxy` hook later writes the relative remaining header for the backend;
it does not create or re-arm the gateway timer. Requests admitted by those
checks then pass through the request/header phases in strict order. Buffered
responses run the body phases before logging; streamed non-buffered responses
skip the buffered body phases and run a terminal stream hook before logging.
WebSocket connections optionally enter a frame phase after the HTTP upgrade
completes. Successful H1/H2/H3 WebSocket handshakes run a synchronous,
non-rejecting response-header decoration boundary in configured priority order
before transport-owned handshake fields are restored. Plugins only run in the
phases they implement. For `on_request_received`, `before_proxy`, `after_proxy`,
and `log`, which have no other participation predicate, dispatchers consult
each plugin's `lifecycle_hooks()` declaration and skip a hook it does not
implement instead of awaiting the trait's no-op default (issue #6615). Skipping
changes no ordering or result: a skipped hook yields the default's `Continue`
at its position in the chain, chain-level work tied to that position (route
header finalization, per-plugin header snapshots) still runs, and a skipped
`after_proxy` still refuses an elapsed pre-commitment deadline as the no-op
did. Custom plugins default to every hook, and an instance with an execution
trigger keeps every hook dispatched:

```
Request In
    │
    ▼
┌─────────────────────────┐
│ Route + method admission│  Unmatched: 404; disallowed: 405; gRPC non-POST: reject
└────────────┬────────────┘
             │
             ▼
┌─────────────────────────┐
│ 0. gRPC deadline policy │  Synchronous receipt-time budget preflight
└────────────┬────────────┘
             │
             ▼
┌─────────────────────────┐
│ 1. on_request_received  │  Matched-request processing: CORS preflight
└────────────┬────────────┘
             │
             ▼
┌─────────────────────────┐
│ 2. authenticate         │  Identity verification: mTLS, JWKS, JWT, API key, LDAP, Basic, HMAC
└────────────┬────────────┘
             │
             ▼
┌─────────────────────────┐
│ 3. authorize            │  AuthZ, OPA decisions, consumer rate limiting, WAF metadata, request_mirror pre-buffer admission
└────────────┬────────────┘
             │
             ▼
┌─────────────────────────┐
│ 3b. normalize body      │  Opt-in buffered request decompression before before_proxy
└────────────┬────────────┘
             │
             ▼
┌─────────────────────────┐
│ 3c. client contract     │  Client-facing request contract over the ORIGINAL body, pre-transform
└────────────┬────────────┘
             │
             ▼
┌─────────────────────────┐
│ 4. before_proxy         │  Route/header preparation before backend-path policy
└────────────┬────────────┘
             │
             ▼
┌─────────────────────────┐
│ 5a. final path policy   │  Enforce selected method; charge state once
└────────────┬────────────┘
             │
             ▼
┌─────────────────────────┐
│ 5b. routing-header hook │  Deferred enrichment with target pinned
└────────────┬────────────┘
             │
             ▼
┌─────────────────────────┐
│ 5c. deferred hooks      │  Remaining external/synthetic work after policy
└────────────┬────────────┘
             │
             ▼
┌─────────────────────────┐
│ 5d. final request body  │  Transforms, policy hooks, and terminal body dispatch
└────────────┬────────────┘
             │
             ▼
┌─────────────────────────┐
│ 5e. finalized egress    │  Irreversible outbound request egress after 5d accepts
└────────────┬────────────┘
             │
             ▼
┌─────────────────────────┐
│ 6. backend_admission    │  Target-aware backend admission after load balancing
└────────────┬────────────┘
             │
             ▼
       ┌───────────┐
       │  Backend   │  Actual HTTP call to upstream
       └─────┬─────┘
             │
             ▼
┌───────────────────────────────────┐
│ 6c. origin response-header boundary │ Synchronous, non-rejecting reduction of
└────────────┬──────────────────────┘   what the ORIGIN contributed, before any
             │                          after_proxy hook decorates the map.
             ▼
┌─────────────────────────┐
│ 7. after_proxy          │  Response headers, fast-path rejection, CORS
└────────────┬────────────┘
             │
             ▼
┌──────────────────────────────┐
│ 7b. on_final_response_headers │ Header-only effects for the selected response
└────────────┬─────────────────┘
             │
             ▼
┌───────────────────────────────────────────────┐
│ 7c. finalize_client_visible_response_headers   │ Authoritative final
└────────────┬──────────────────────────────────┘   header policy (rejecting).
             │  Closes the after_proxy chain on streaming AND buffered paths.
             │  The synthetic/short-circuit lifecycle runs it after its own
             │  deliberately late reject-path after_proxy chain instead.
             ▼
┌─────────────────────────┐
│ 8. normalize_response_body │ Provider/protocol normalization
└────────────┬────────────┘
             │
             ▼
┌─────────────────────────┐
│ 9. on_response_body     │  Normalized buffered body inspection
└────────────┬────────────┘
             │
             ▼
┌─────────────────────────┐
│ 10. transform_response_body │ Buffered presentation rewrites (semantic stage)
└────────────┬────────────┘
             │
             ▼
┌─────────────────────────────────────┐
│ 10b. finalize_client_visible_response_body │ Authoritative output policy
└────────────┬────────────────────────┘        over the exact client bytes
             │
             ▼
┌─────────────────────────────────────┐
│ 10c. transform_response_body │ Transport encoding stage (compression)
└────────────┬────────────────────────┘
             │
             ▼
┌─────────────────────────┐
│ 11. on_final_response_body │ Buffered body storage/size accounting
└────────────┬────────────┘
             │
             ▼
┌─────────────────────────┐
│ 12. on_response_committed │ Observe final buffered response
└────────────┬────────────┘
             │
             │  Streamed non-buffered bodies skip phases 8-12 and call
             │  on_response_stream_terminated here when the body terminates.
             │  Phase 7b is the last one they DO run, which is why it owns any
             │  response-side effect that must not depend on collecting a body.
             │
             ▼
┌─────────────────────────┐
│ 13. log                 │  Logging & observability (timing depends on body owner)
└─────────────────────────┘
```

`on_request_received` is therefore a post-route, post-allowed-method hook, not
a pre-routing receipt hook. Once it runs, `ctx.matched_proxy` is populated and
the plugin list is the resolved view for that proxy: applicable global plugins
plus proxy/proxy-group-scoped plugins. Unmatched 404 responses have one narrow
exception: the generation's global `correlation_id` instances resolve their
IDs and decorate the error response in priority order. Their `inbound_policy`
and `echo_downstream` settings apply on H1/H2/H3, and their canonical
`request_id` reaches the unrouted access log.
No other ordinary request policy runs because there is no proxy view to
select. These responses emit one terminal transaction summary to every global
`stdout_logging` instance that carries no execution trigger (no proxy,
backend, or consumer; `metadata.rejection_phase = "route_not_found"`), on
HTTP/1.1, HTTP/2, and HTTP/3 alike, so scanner and stale-route traffic reaches
the access log. Other sinks and trigger-gated instances do not receive it, and a
generation with neither a global correlation policy nor such a logger keeps
the allocation-free route-miss path. Matched 405
responses also return before either kind of ordinary request hook runs, but
they still emit one terminal transaction summary from the protocol-filtered
plugin-cache view (`metadata.rejection_phase = "allowed_methods"`) without
running authentication, transformation, mirroring, or other request-policy
hooks. Native gRPC requests must also use `POST` before this hook runs.

Stream-termination hooks ordinarily retain plugin priority order. Terminal
observers may explicitly defer only this final hook until ordinary peers have
finished, while retaining relative priority within the deferred group.
`ai_transcript_audit` uses that terminal-observer phase so a streaming record
sees the final `ai_tool_governor` decision before the transaction summary is
cloned; request, response, and stream-inspector ordering is unchanged.

A matched request using a different method is rejected at its protocol
admission gate before either kind of hook, even if `allowed_methods` permits
that method. H1, H2, and H3 share the ordinary-hook blind spots for unmatched
404 and gRPC non-POST admission; matched-proxy `allowed_methods` 405 responses
are included in transaction logs, unmatched 404 responses reach global
`stdout_logging` as described above, and gRPC non-POST refusals are logged once
with `rejection_phase: "grpc_post_required"` and the status the wire carries
(`200` for native gRPC and gRPC-Web). Unmatched-route 404s (and mesh `REGISTRY_ONLY` route-miss refusals) are
also counted on `/metrics` by the shared route-miss path as
`ferrum_unmatched_requests_total`, independent of any plugin. Terminal
transaction logging is separate from
ordinary request hooks; whether a terminal summary exists must not be inferred
from whether `on_request_received` ran.

Any plugin can short-circuit the pipeline by returning a `Reject` result. For example, a native direct CORS policy returns a `204` preflight response in phase 1 without ever reaching authentication (an Istio projection returns its source-compatible 200). Rate limiting returns `429` in the authorize phase (phase 3) after the consumer is identified.

`Max-Forwards` on `OPTIONS` (RFC 9110 §7.6.2) is decided by the gateway
itself, not by a plugin, between `before_proxy` and backend dispatch — after the
gateway-assertion refresh and before the final backend header policy. A zero
budget is answered locally with `204`, and a malformed or repeated field with
`400`; both are shaped through the same reject-path `after_proxy` and
synthetic-response hooks as a plugin `Reject` and logged with
`metadata.rejection_phase = "max_forwards"`. A positive budget is decremented
once in the outbound header map that every transport and retry attempt reads.
Request-phase hooks therefore always observe the client's original value,
while the final backend header policy, `on_backend_path_resolved`, and later
phases observe the decremented one. See
[routing.md](routing.md#max-forwards-on-options).

`on_backend_path_resolved` is an opt-in, route-sensitive boundary after
route/header-shaping `before_proxy` hooks and load balancing, but before
circuit-breaker or backend dispatch. The gateway assembles the same path
segments used by the backend URL builder, including regex/exact/prefix match
length, the canonical policy path, `strip_listen_path`, `backend_path`, and
the selected target's path. `grpc_method_router` uses this phase so
allow/deny/rate policy and `grpc_*` metadata describe the method placed on the
backend wire. A `grpc`-enrolled `ai_transcript_audit` joins it too, so the
proxy binds the backend-effective path its enrollment decision reads; that
bound path is authoritative, and the plugin-writable `grpc_full_method` only
stands in before it is bound. The selected target remains pinned across deferred external hooks,
so routing-header mutations cannot steer the request onto a different method.
The gateway enforces the selected path, including stateful per-method rate
limits, exactly once before invoking those hooks or a terminal final-request-
body dispatch such as `ai_federation`. Gateway-owned identity headers and
configured egress baggage filtering are reapplied after every deferred
mutation pass. The pre-filtered backend-path plugin list is built on reload;
proxies without an opt-in plugin do not scan the chain or allocate an
effective-path string. Once policy binds the
first target's path, retries may rotate host/port only when the candidate keeps
the same assembled effective backend path, including the proxy `backend_path`
fallback when a target has no explicit path. A candidate with a different path
aborts the retry instead of redialing the failed target or silently changing
the authorized method. This applies to HTTP, native and bridged gRPC/H3, and
WebSocket retry loops. A `grpc`-enrolled `ai_response_guard` joins this
boundary as well: the bound backend-effective path (its trailing
`/Service/Method`) is the method its enrollment, buffering vote, inspection,
and redaction read, never outranked by the plugin-writable `grpc_full_method`, so a guard-only route with `strip_listen_path` or a
`backend_path` still governs the method the backend serves.
`a2a_gateway` joins it when its policy can deny or it rewrites gRPC Agent
Cards, and decides that policy again on the A2A method the bound path names.

When backend-path policy is active, `before_proxy` hooks that can dispatch
external work or synthesize a terminal response opt into the deferred phases.
Ferrum runs them in their normal relative priority order only after path policy.
`fault_injection`, `response_mock`, `grpc_deadline`, and `load_testing` use
this boundary. The opt-in streaming path in `ai_federation` uses it as well,
because provider selection reserves concurrency/circuit admission and commits a
third-party destination even though provider I/O remains in finalized request
egress. Thus a backend-effective gRPC deny cannot be delayed, faulted, mocked,
deadline-rejected, load-fanned-out, or provider-claimed before it is enforced.
Proxies without a backend-path policy retain the ordinary single
`before_proxy` pass.
Deferred hooks generally observe the original client path, preserving their
normal request semantics even when mesh routing rewrote the backend path.

`request_mirror` and `serverless_function` have no `before_proxy` hook at all.
Both run in the finalized-request-egress phase (5e), which is strictly later than the
backend-path gate, so the same enforcement ordering holds by construction
rather than by opt-in. That phase also runs with the original client path
installed on the context, matching the deferred-hook request view.
`request_mirror` remains the route-parity exception: an unset `mirror_path`
reads the finalized mesh `route_override_path` without taking it from primary
dispatch, then falls back to the backend-effective authorized path and finally
the original client path.
The finalized-egress phase always follows `load_testing`'s `before_proxy` hook,
so the reserved `X-Loadtesting-Key` is stripped on both matching and
non-matching paths before the mirror can copy headers. As defense in depth,
`request_mirror` also excludes both load-testing control headers regardless of
priority configuration. Cross-origin query credentials are deny-by-default on
the mirror request-target (owned snapshot of the finalized backend-visible
query); the primary backend target is unchanged. `request_mirror` is also the
security-sensitive path exception: when backend-path policy is active and
`mirror_path` is unset, it
mirrors the exact effective path that passed final authorization. An explicit
operator-configured `mirror_path` still wins.
Each configured mirror instance appends its own bounded result receiver; result
logging is detached per instance, so later instances and mixed completion order
cannot overwrite an earlier destination's outcome.

A body-mirroring `request_mirror` instance additionally participates in the
`authorize` phase, purely to decide mirror admission before the gateway
collects a request body (advisory `GHSA-jv66-mq44-m9v3`). That hook never
rejects — mirroring stays fail-open for the primary request. It advances the
deterministic sampler once and, on selection, takes the instance's
`max_in_flight` permit plus a `max_retained_request_body_bytes` reservation
equal to the full positive `max_mirrored_request_body_bytes` ceiling (declared
`Content-Length` is used only to skip already-oversized bodies before sampling;
it never sizes the aggregate charge). `should_buffer_request_body` is then a
pure read of that decision, so a
`percentage: 0`, sampled-out, or saturated request keeps streaming and never
allocates a mirror body. Its built-in priority follows the built-in rejecting
authorization hooks. If an operator priority override or custom plugin places a
rejecting hook later, the proxy still waits for the complete authorization
phase before collecting the body; that rejection drops the staged permit and
reservation without reading the upload, though it may consume a sampling slot.
Instances with `mirror_request_body: false` or a zero-quantized `percentage`
declare no body capability at all and stay out of the authorize list. The staged
decision is left behind as a consumed marker after the finalized-egress phase
takes the lease, so the buffering predicate answers consistently for the whole
request.

A deferred hook that can inject routing headers runs after the selected
target's single state-consuming enforcement, and that target is pinned across
the external call. After each deferred pass, the gateway removes every case
variant of every header in the gateway-owned `x-consumer-*` namespace (and
`x-geo-country`), restores only authenticated gateway values, and reapplies configured
egress baggage-key filtering. Plugin-returned headers therefore cannot spoof
backend identity, restore forbidden baggage, or steer this request to a
different unauthorized target.

Terminal final-request-body plugins run after the selected path is pinned and
authorized, and after both deferred `before_proxy` subphases, but before
backend-only admission, circuit breaking, pool, TLS, or transport work. This
keeps final transformed-body provider dispatch outside placeholder-backend
health accounting without allowing it to bypass backend-effective gRPC method
policy.

Body-aware plugins such as `graphql`, request-side `body_validator`, `openapi_validator`, `waf`, `ai_semantic_firewall`, `ai_request_guard`, `ai_prompt_shield`, and `ai_prompt_compressor` pre-buffer only matching request bodies. Non-matching requests can continue on the faster streaming path.

"Matching" is the plugin's own configured representation, not the request method. `body_validator` in particular selects on `content_types` / `application/grpc` alone: a body-bearing `DELETE`, `PUT`, `PATCH`, `OPTIONS`, `GET`, or non-standard method carrying a governed media type is buffered and validated exactly like a `POST` (advisory `GHSA-2vmr-ww8r-mww3`). Once a configured rule applies, an empty, absent, or non-UTF-8 representation is a rejection rather than a skip; the only exemptions are the ones the protocol defines (empty terminal gRPC *error* replies with a single valid non-zero `grpc-status`, and `1xx` / `204` / `205` / `304` / `HEAD` response semantics). Early `before_proxy` prefers a rewritten UTF-8 metadata view when present, falls back to raw bytes / transport-proven emptiness, and fails closed otherwise; the final request-body hook still validates the exact backend-visible bytes. The gateway still never materializes a body the transport proved absent — H1/H2 validate that proven-empty representation directly, and H3 reaches the same decision from its always-drained empty buffer.

`waf` request metadata inspection (path, query, headers, cookies, and method) runs in the `authorize` phase at priority 2930, after authentication and earlier authorization plugins such as `access_control`, `mesh_authz`, `opa`, and consumer-aware `rate_limiting`. Authenticated proxies that reject during auth/authz therefore avoid WAF scan cost, while public/no-auth proxies still run WAF before backend dispatch. WAF request-body inspection remains on the final backend-visible request body. On an upgraded WebSocket session the same body rule sets continue to apply to complete application messages in both directions — see [WebSocket Message Inspection](#websocket-message-inspection-waf).

## Final Backend Header Policy

Priority ordering inside `before_proxy` only protects a plugin from the plugins
that run *before* it. A plugin that strips client credentials and installs a
third-party credential there — for example `ai_stream_router` (2984) — is still
followed by the generic `request_transformer` (3000), by a deferred
routing-header hook, and by a `pre_proxy` function's backend header overlay, any
of which can add, overwrite, or rename that header afterwards (advisory
`GHSA-xhp5-hqj8-3mwg`).

A plugin declaring `enforces_final_backend_header_policy()` therefore gets a
second, decisive application point: the gateway calls
`enforce_final_backend_header_policy()` — in configured priority order — over
the **finalized backend-visible header map**, at every site where that map is
complete:

- after the `before_proxy` pass, and after each deferred routing-header /
  remaining-deferred pass, on both the H1/H2 ladder (`src/proxy/mod.rs`) and the
  native HTTP/3 ladder (`src/http3/server.rs`);
- after a finalized-request-egress header overlay is merged.

Every one of those sites runs the hook *after* the reserved gateway-assertion
refresh and the egress baggage strip, so the plugin's policy has the last word.
The hook is synchronous, non-rejecting, and must be idempotent — it re-applies a
decision already committed in `before_proxy` rather than making a new one. A
plugin that must *fail* on finalized state does that in `on_final_request_body*`,
which has rejection plumbing on every dispatcher. The whole pass is gated on the
precomputed `ENFORCES_FINAL_BACKEND_HEADER_POLICY` capability bit, so chains
without such a plugin do no extra work.

Three built-in plugins declare `enforces_final_backend_header_policy()` when
enabled: `ai_stream_router`, `ai_federation` with `streaming.enabled: true`, and
`mcp_gateway` in `aggregate_router` mode. The first two re-assert the provider
credential boundary; `mcp_gateway` re-asserts the upstream session header and,
for an MCP upstream, that server's credential headers.

Because the mutation happens after every `before_proxy` hook, no fingerprint
taken during that phase can witness it. Plugin-cache construction therefore
fails closed on `request_deduplication` composed with a plugin declaring this
capability. `response_caching` needs no separate rule: all three declarers are
already refused by its deferred-request-body-transformer rule, and its lookup
population (GET/HEAD with a transport-proven empty upload) cannot overlap the
`POST` JSON requests they claim.

### The rest of the provider boundary

Headers are only one of the things a later plugin can move. `ai_stream_router`
therefore records a private, typed claim on the request context — never metadata
— holding an opaque owning-instance identity plus the exact model, destination,
resolved backend TLS, DNS decision, and backend-visible query it committed:

- The committed **model** is the exact string that matched `model_patterns` and
  selected the provider, the price, and (for `{model}` endpoints) the backend
  URL. Final body enforcement compares the provider-visible `model` against that
  private copy and re-checks it against the selected provider's patterns, and
  the claim-owned response normalizers stamp the client-visible generation
  identity from it. The `ai_stream_router.model` metadata key is observability
  only and is never read back: a later plugin can change the final body's model
  *and* republish that key as the same value, which would satisfy an equality
  check against metadata while bypassing selection entirely.
- The committed **query** is replayed at
  `crate::proxy::effective_backend_query_string*`, the single funnel every
  dispatcher and every retry attempt reads, so a later generic query transform
  cannot append a normal-backend secret to the third-party URL.
- The committed **destination** witness includes `route_override_upstream_id`
  (cleared at claim, required to stay clear) and `route_override_resolved_tls`
  (exact equality), not just scheme/host/port/authority/path — otherwise a later
  plugin could keep the visible host while changing load-balancer identity or
  weakening server verification, SNI, or mTLS.
- A direct provider claim sets `RouteOverrideDnsPolicy::ClearInherited`, a narrow
  typed route-override knob honored by
  `RequestContext::apply_route_overrides*`. The generic rule only drops a
  proxy's `dns_override` when the override changed the backend host *text*,
  which is `false` exactly when the configured proxy host already equals the
  selected provider host. Ordinary same-host route rewrites are unaffected: the
  default policy is `InheritProxy`.
- **Instance ownership** makes multiple same-type instances safe. Two instances
  may share a provider name while differing in endpoint, key, provider type,
  patterns, and normalization, so a name in public metadata cannot decide who
  owns a claim. The first matching instance claims; later instances leave the
  route, credential, and body claim alone; and every claim-dependent request and
  response hook checks the private owner before acting.
- Two **request-shape witnesses** are claim state for the same reason: whether
  the owning instance's own transform actually produced the Anthropic
  representation, and whether the claimed request forbids tool use for this
  generation (the response normalizer's fail-closed `tool_use` guard). Both gate
  fail-closed decisions, so neither may be forgeable through the mirrored
  `ai_stream_router.request_translated` / `ai_stream_router.tool_choice_none`
  observability keys.

The `ai_stream_router.*` metadata keys stay published for logs and cross-plugin
coordination, and a later plugin may write any of them — no enforcement point
reads them back. The one metadata value a claim-owned hook still consults is
`ai_stream_router.provider_content_encoding`, which is derived from the
provider's own response headers, decides only how the owning instance decodes
its own upstream bytes (including supported multi-layer `gzip`/`br` chains in
reverse application order), and is bounded by that decoder's limits.

`on_final_request_body` fails closed on any drift in that witness with a
fixed-cardinality envelope that echoes no offending value — neither the
committed model nor the final body's model.

## Finalized Request Egress

Irreversible outbound request egress is its own phase (advisory
`GHSA-4vr5-4wm3-x5xv`). A plugin declaring
`dispatches_finalized_request_egress()` is called through
`dispatch_finalized_request_egress()` — in configured priority order — only
after **all** of the following have happened for the same request:

1. the request body has been collected (when any plugin requires buffering),
2. every `transform_request_body` rewrite has produced the canonical
   backend-visible bytes, and
3. every `on_final_request_body` policy hook has returned `Continue` for those
   exact bytes — WAF body rules, OpenAPI request-schema validation,
   `body_validator`, and the post-transform `request_size_limiting` ceiling.

The phase therefore satisfies a focused contract: **a rejection from final
request-body policy implies no mirror, function, or provider was contacted.**
Backend admission, circuit-breaker, and transport checks still occur later and
can fail after egress. Built-in participants are `serverless_function` (3025),
`request_mirror` (3075), and `ai_federation` (4060). Federation dispatch lives
at this later boundary rather than inside the ordered final-body hook pass, so
an operator `priority_override` cannot move provider I/O ahead of final policy.

Plugins receive an immutable finalized body and pre-egress header snapshot. A
`pre_proxy` `serverless_function` that injects backend request headers publishes
them into a separate backend header overlay; the proxy merges that overlay into
the outbound map afterwards and then re-strips reserved gateway assertions
(the whole `x-consumer-*` namespace and `x-geo-country`) and re-applies
the configured egress baggage filter, exactly as it does after a deferred
`before_proxy` pass. The finalized body cannot change after policy acceptance;
the overlay is the explicit, bounded exception for backend request headers.

The phase runs at most once per request (`finalized_request_egress_dispatched`),
so retries — which replay the already-finalized body — never re-fire a mirror
or re-invoke a function. It is reached from the H1/H2 terminal and ordinary
request-body finalization sites, the H1/H2 native-gRPC branch, the H1/H2
pre-dispatch boundary for every request that finalizes nowhere (WebSocket
handshakes, streamed requests with no body policy, and — even on a proxy that
*does* require buffering — a request carrying no body at all, which the gateway
deliberately leaves streaming and never runs transforms or final-body hooks
for), and the HTTP/3 boundary that follows terminal finalization (which likewise
precedes the H3 WebSocket branch). Buffering protocol-classified gRPC requests
that use generic dispatch — including pass-through gRPC-Web falling through to
a mesh HTTP transport — are pulled through terminal finalization before that
boundary; native gRPC keeps its transport-local boundary. HBONE `CONNECT`
tunnels short-circuit the dispatch ladder before the boundary and do not run
egress plugins.

Because a configured egress plugin forces request-body finalization to complete
*before* backend dispatch, a buffered request on such a proxy reads its upload
before the backend circuit-breaker gate rather than inside backend dispatch.

Plugin-cache construction still fails closed for a plugin that egresses
*earlier* (file mode startup-fatal, DB/CP admin warn, DP rejects the update and
keeps the live generation): a registered custom plugin declaring
`egresses_request_body_before_finalization()` may not share a protocol chain
with a request-body transformer, and on HTTP/gRPC request-body protocols may
not share a chain with a plugin whose enforcement decision is taken in the
final request-body phase (`enforces_finalized_request_policy()`), including
protocol/integrity validation, WAF/OpenAPI/body/size policy, AI request
guardrails, and mandatory audit admission. TCP/UDP-only early egress does not
collide with a stream-enabled WAF's separate stream-inspection advertisement.
The plugin may not also declare `dispatches_finalized_request_egress()`.

### Retained-allocation bounds on the producer boundary

Phases 8 (`normalize_response_body`) and 10 (`transform_response_body`) are the only lifecycle points at which a plugin hands the gateway a *new* response-body allocation, and that allocation is retained. Three rules keep it inside the aggregate retained-response budget (`GHSA-pwcm-6rh8-f2gh`):

1. **Declared production.** `Plugin::response_body_production()` says whether a plugin can replace a body and whether it constructs bounded. Built-in declarations live in a single table; anything outside the built-in inventory defaults to *undeclared*, and an undeclared plugin is **refused rather than invoked** — invoking it is what would let it allocate without a bound. A chain whose plugins all declare "never" reserves no transform window at all, so validators and header-only plugins do not consume a per-response ceiling.
2. **A full covering window is a precondition of every invocation.** The window is reserved before the first producer runs, and after each accepted replacement it is refilled only once the caller has installed that replacement — which is when the body it replaced drops its charge. If a full window cannot be re-established, the phase installs the neutral capacity terminal *instead of* calling the next producer, so no producer ever allocates under a partial window.
3. **Bounded construction.** A producer materialises its replacement through a sink bounded by the same per-response retained ceiling, so an output that would exceed it is refused *while it is being written* rather than allocated in full and rejected afterwards.

Peak accounting follows from (2): while a rewrite runs, the body being read from and the covering window are both charged, so a maximum-size rewritten response peaks at **two** ceilings.

When a plugin returns a replacement body from `transform_response_body`, the core first removes representation metadata that can no longer describe the client-visible bytes: range fields, ETag/Last-Modified validators, content digests/checksums, and content-bound signatures. It then calls that plugin's `on_response_body_transformed` callback before the next transform, allowing the plugin to attach metadata it recomputed for the replacement representation. Neither step runs when the transform returns `None`, so unmodified responses retain their original semantics — with one exception: a body the representation gate **decoded** has already had its client-visible bytes changed (encoded in, identity out), so that same metadata invalidation is applied at the decode itself, whether or not a later rule matches. Otherwise a decoded body no rule happened to change would be served as identity bytes carrying the origin's validator for the encoded ones. `206 Partial Content` and `226 IM Used` responses that no configured body policy claims skip provider normalization and presentation transforms entirely: the buffered bytes are only a selected range or delta, so Ferrum cannot rewrite them into a truthful full representation merely by changing headers or status. When a configured body policy *does* claim such a response, skipping the transform would silently forward protected bytes, so the representation gate described below rejects it instead — see [Buffered response representation gate](#buffered-response-representation-gate). Transform-dependent header hooks also decline these statuses: compression does not attach `Content-Encoding`, gRPC-Web does not relabel native gRPC bytes or expose transformed trailers, and SSE neither wraps nor forces a non-SSE representation into event-stream headers. Inspection hooks still run. If an enforcing policy detects content whose safe disposition requires redaction, it rejects the response instead of forwarding the original bytes with false redaction telemetry. This lifecycle rule is shared by buffered H1, H2, H3, gRPC, and synthetic/rejection response paths rather than delegated to individual transformer implementations.

Gateway-generated synthetic responses normally skip the body pipeline when they contain zero bytes. A validator whose contract distinguishes an empty representation from a valid one can opt into zero-byte processing; `openapi_validator` does so for matching response contracts, keeping empty synthetic and buffered backend responses under the same final-schema rule, and `ai_response_guard` does so for successful responses when `require_json` or `required_fields` is active, so an empty synthetic `200` is refused exactly like an empty backend one. HEAD and 1xx/204/205/304 responses retain their no-body semantics and do not enter this path.

### Authoritative backend-visible request representation phase

Immediately before the first `on_final_request_body*` hook — on every dispatch
ladder (H1/H2 terminal and ordinary preparation, the native-gRPC branch, native
H3, the H3 cross-protocol bridge) — one shared gate establishes the plaintext a
final request-body policy is entitled to inspect (`GHSA-3973-47g5-4mcx`).

Plugins and backends read the type and the coding of a request body from the
same two fields, `Content-Type` and `Content-Encoding`. CGI-style backends can
also read `content_type` and `content_encoding` as these fields, so every
frontend removes those spellings from the client's header block before the first
plugin runs. No plugin, mirror, retry or WebSocket handshake sees them. Other header
names with an underscore are kept.

A plugin opts in by returning `true` from `enforces_final_request_body_policy`
for a given request. `waf`, `body_validator`, and `graphql` do so whenever their
configured rules would actually inspect the finalized representation **and could
refuse it**. Claiming is a fail-closed assertion, so the configured disposition
is part of the question: a `monitor`-mode WAF, a rule set whose applicable body
rules only log, or a body the operator opted out of scanning with
`on_body_too_large: skip` all lose an observation when a body is unscannable,
which is not a protection-mechanism failure and does not become a `400`.
`ai_transcript_audit` claims candidate-shaped `POST`s only under a fail-closed
sink policy (`sink.on_buffer_full: reject` or `sink.on_sink_error: reject`),
because only then can it refuse a request it cannot audit.
`ai_request_guard`, `ai_semantic_firewall`, `ai_rate_limiter`, and a
`rate_limiting` instance with `mcp_tool_calls` claim an encoded `POST` (the
firewall also `PUT` and `PATCH`) whose label does not declare JSON, because only
its plaintext shows whether it is one they govern; under a JSON label each keeps
its own rule for encoded bodies. `ai_tool_governor` claims every `POST` while it
enforces a request surface. A guard or firewall configured to forward what it
cannot inspect, and a `dry_run` governor, claim nothing. Each reads the staged
plaintext in its final hook and leaves the body alone when it is not JSON.
`ai_prompt_shield` (unless `action` is `warn`), `a2a_gateway`, `mcp_gateway` in
`aggregate_router` mode, and `ai_prompt_compressor` with `preserve_tag` claim
only requests that their configured policy inspects and can refuse;
`ai_prompt_shield` does not limit this to JSON labels.

- **Nothing claims the request, or the finalized bytes are identity-coded.**
  Nothing changes. Ordinary compressed uploads keep flowing to backends that
  understand them.
- **A policy claims a request whose finalized `Content-Encoding` names a
  transforming coding.** The ordered `#content-coding` list (RFC 9110 §8.4) is
  parsed, each supported coding is decoded in reverse application order, and the
  plaintext is staged for the claiming hooks. Anything that cannot be reduced to
  one complete plaintext document is rejected with a fixed `400` and a
  low-cardinality reason (`unsupported_content_coding`,
  `malformed_content_coding`, `too_many_content_codings`,
  `undecodable_content_coding`) that never echoes a coding token or a body byte.

Per-request bounds: at most 4 stacked codings; at most the smaller of 10 MiB and
any active route request-body ceiling per layer and in aggregate; at most 1024:1
expansion per layer and end-to-end. `gzip`, `x-gzip`, and `br` are supported;
`identity` alone is a no-op and `identity` mixed with a transforming coding is
malformed. `br` is decoded strictly: Large Window Brotli is refused, because
RFC 7932 caps the `br` window at 24 bits and an LWB stream would ask for a
decoder working set (up to a 1 GiB ring buffer) for a coding no client
negotiated.

Aggregate bound across concurrent requests: a per-request ceiling still
multiplies by concurrency, so the complete decode working set is reserved
**before** it is allocated against a process-wide budget
(`FERRUM_REQUEST_DECODE_MAX_TOTAL_BYTES`) — the output buffer's capacity, the
window in which a stacked chain holds one pass's input and the next pass's
output at once, and a conservative ceiling on the active decoder's own heap
(256 KiB for `gzip`, 24 MiB for `br`), the last of which is reserved before the
decoder is *constructed* because it is allocated from the stream header before
any output exists. The charge travels with the staged plaintext and is released
when the last handle drops, which covers completion, a later hook's rejection, a
gRPC deadline, client disconnect, cancellation, and a retry that re-finalizes
the body. The staged view is also released when the final request-body hook
stage returns, on every one of its exits, so the charge lifetime is the hook
stage rather than the request — identical on the ladders that hand the hooks a
throwaway context clone (H1/H2) and the one that hands them the real request
context (native H3). A request the budget cannot admit is refused with the
gateway-local
capacity terminal (`503` with a fixed body; native gRPC and gRPC-Web get
`RESOURCE_EXHAUSTED`) rather than a `400`: the upload was well formed and no
backend was contacted. The encoded body is still never forwarded, because
forwarding it is the bypass this gate closes.

Both of this phase's terminals — the fixed `400` and the capacity `503` — are
GATEWAY-authored, and both carry typed provenance on the request context (the
`400` its own request-representation marker, the `503` the shared
retained-response capacity terminal). The response-side policy finalizer reads
that provenance and publishes the fixed error payload as written: a configured
response schema, response-body rule, AI guard, or route response-size ceiling
never restates the gateway's own answer as a backend representation failure. On
the ladders that run the hook stage against a throwaway context clone, the two
markers are carried back to the live request context with the stage's other
results.

The decoded bytes are an **inspection view only** — the backend still receives
the exact octets and headers the client sent, so `Content-Length`,
`Content-Encoding`, and request signing stay intact. Claiming plugins read the
view through `RequestContext::inspectable_final_request_body`, which returns the
finalized bytes themselves whenever no decode was owed.

This phase is deliberately independent of the optional `compression` plugin. When
`compression` is configured with `decompress_request: true` it has already
rewritten the body and stripped `Content-Encoding` during
`normalize_buffered_request_body_before_before_proxy`, so this gate sees an
identity representation and does no work; when it is absent, disabled, or scoped
elsewhere, the security policy still gets plaintext or the request is refused.
An enforcing policy never silently depends on that composition.

### Authoritative final client-visible response phase

The buffered body-transform phase runs in **two stages**, with an authoritative
output-policy phase between them (`GHSA-62jg-v563-4q23`,
`GHSA-4vqr-427g-5cg7`). Configured plugin order is preserved inside each stage:

1. **Semantic stage.** Every ordinary representation rewrite — `grpc_web`
   re-framing, `mcp_gateway` reverse mapping, `response_transformer` body rules
   (4000), `ai_response_guard` redaction (4075).
2. **`finalize_client_visible_response_body`.** A rejecting, non-rewriting phase
   over the exact bytes the client will receive. `waf` (response body scan),
   `body_validator` (response validation), and `ai_response_guard`
   (undischarged-redaction check plus a residual re-detection) decide here.
   `response_transformer` participates only for a response whose JSON body its
   semantic-stage rules refused as ambiguous (duplicate member names, a
   document past the duplicate-key screen's budgets, or one the rule engine
   cannot materialize; `GHSA-pq95-952r-2x32`). Only the instance whose rules
   refused it participates, and it replaces the response with a `502` so the
   ambiguous bytes are never published. When an earlier inspection-stage
   rejection already owns the response, this sweep stays closed, but the
   lifecycle still invokes the finalize hook of a plugin whose own transform
   staged such a refusal over that replacement
   (`has_staged_response_body_transform_refusal`), and of no other policy.
   Header policy is NOT decided here — the header map is not final at this point
   on the synthetic lifecycle — it is decided in
   `finalize_client_visible_response_headers` below.
3. **Transport-encoding stage.** Plugins declaring
   `applies_response_transport_encoding` — `compression` (4050) — generate the
   wire representation last, after every security decision and rewrite.
   `compression` commits `Content-Encoding` much earlier, in `after_proxy`, so
   between that hook and this stage the live header names a coding the body does
   not have. A hook in that window (`on_response_body`, the semantic transforms,
   `finalize_client_visible_response_body`) takes the coding of its bytes from
   `response_representation::pre_transport_body_coding`, not from the header.
   `on_final_response_body` runs after this stage and reads the header.

Why the split matters:

- Without it, `compression` (4050) would encode the body before WAF's and
  `body_validator`'s final response hooks and before `ai_response_guard`'s
  redaction transform: the WAF would match gzip/Brotli/zstd octets, the validator
  would read them as non-UTF-8 and skip, and a promised redaction could not
  parse them while its metadata already claimed one.
- `ai_response_guard` inspects at phase 9, before `response_transformer`. Its
  residual scan here is what binds redaction metadata to a rewrite that actually
  happened *and* to the representation actually delivered; a `redact`
  disposition with nothing left to discharge it becomes a rejection, while
  `warn` still passes through. For origin-encoded HTTP responses, early
  inspection defers to the charged representation decoder and this final
  plaintext check. A private per-instance digest recognizes the exact HTTP
  output already verified by the redactor, including generated placeholders
  and deliberately preserved structural scalars; native gRPC redactions are
  recognized the same way, bound to their `grpc-encoding`. Changed bytes or
  media types require fresh detection; size, structure, and length checks still
  run. A second, private per-instance witness records a representation phase 9
  inspected and decided completely (no origin-decoding deferral, no pending
  redaction); the final phase skips its re-parse and re-scan only when status,
  media type, `grpc-encoding`, and bytes are all unchanged.

The phase also runs when the transform phase is skipped (an unclaimed `206`/`226`
representation), because it is non-rewriting and must still decide.

#### Re-decision on the synthetic / short-circuit lifecycle

On that lifecycle the reject-path `after_proxy` chain runs LAST — it has to, so
one-shot response state (the `oidc_relying_party` rotated session cookie, the
consumed `response_transformer` route override) is emitted exactly once onto the
response the client actually receives. That chain is therefore also the last
thing that can change the header map, and the representation fields in that map
are what decide whether a body policy applies at all. A late header `rename` or
route header rule relabelling a `text/plain` body as `application/json` would
otherwise activate JSON policies over bytes they were never asked about under the
published header map.

So the body-hook phase returns a **witness** of what it decided over — the HTTP
status, exact plaintext bytes, and policy-scope headers it read them under — and
the finalizer re-decides once the chain has closed the map, before the header
phase below. The scope is every `Content-*` field except `Content-Length`
(derived from bytes the witness already pins) and the `Content-Security-Policy`
family (a client directive and a gateway decorator, not a description of these
bytes), plus `grpc-status` / `grpc-message` (which decide `body_validator`'s
empty-terminal-error exemption). HTTP status is compared exactly; headers are
compared after normalizing the gateway's own transport encoding back out, so
`compression` adding `Content-Encoding: gzip` is not a scope change: an unchanged
representation is never re-inspected, re-called-out-to, or re-charged. Both the
authoritative phase and the legacy `on_final_response_body` participants
(`ai_semantic_firewall`) are re-decided together.

A refusal here cannot re-run the chain that authored the current header map, so
it rebuilds through the same path the header phase uses — only
`PRESERVED_GATEWAY_RESPONSE_DECORATORS` survive, no stale representation metadata
and no backend/synthetic-producer field carried across on a trusted-looking name.
The rebuild is then checked **structurally** rather than re-swept through the
policies: it must carry exactly the representation the gateway authored
(`Content-Type: application/json` and nothing else in scope), and anything else —
a plugin-supplied rejection header re-opening a representation scope — collapses
to the fixed, decorator-free gateway terminal. Re-sweeping instead would judge a
gateway-authored error payload against operator rules written for application
responses, which is exactly what every other phase here refuses to do (and would
turn any configured JSON response schema into a permanent `500`). Gateway-authored
terminals (capacity, deadline, an earlier rejection, a route body-size refusal,
the request-representation `400`) are likewise never re-decided: they are already
the answer.

One more thing on that list is authored by the late chain itself. A replacement
skips re-decision only when the built-in explicitly declares
`rejection_replacement_is_final_body_policy_terminal`: `spec_expose`'s HEAD body
strip, compression's fixed negotiation `406`, and `mcp_gateway`'s sanitized
JSON-RPC error shaping. Mere `may_replace_rejection_response` is not enough: an
ordinary fail-closed/custom replacement remains subject to status and
representation-scope comparison. The final-terminal record is typed, set only
on that trusted rejection path, and consumed exactly once, so an ordinary late
mutation of a backend or synthetic-producer representation is still re-checked.

### Authoritative final client-visible response HEADER phase

Response HEADER policy is a separate phase
(`finalize_client_visible_response_headers`) because the body phase above is not
the last thing that can rewrite the header map. It runs at the three points where
the client-visible header map genuinely closes:

- **At the END of the `after_proxy` chain**, inside `run_after_proxy_hooks`, so
  every protocol path — H1/H2, native gRPC, gRPC-Web, buffered and streaming H3 —
  reaches it identically, on streaming as well as buffered responses. By then
  `response_transformer`'s header rules (4000) and the chain-level route
  response-header finalization have already run. A rejection is surfaced as an
  ordinary `after_proxy` rejection.
- **At the END of the synthetic / short-circuit finalizer**, after the reject-path
  `after_proxy` chain that lifecycle deliberately defers to last. That deferral
  is what keeps one-shot response state (the `oidc_relying_party` rotated session
  cookie, the consumed `response_transformer` route override) exactly-once and on
  the response the client actually receives — and it is exactly what used to let
  a late header `rename` create a prohibited header behind every enforcing pass
  (`GHSA-62jg-v563-4q23`). This phase closes that window WITHOUT re-running the
  chain.
- **At the OUTER buffered transform boundary**, after semantic rewrites and the
  transport-encoding stage. Every return from the inner transform funnel — an
  admitted response, a body-policy rejection, a representation refusal, a
  capacity terminal, or a deadline terminal — crosses this boundary. This is
  the actual final map for buffered H1/H2, native gRPC, gRPC-Web, and H3.

`waf` owns this phase. Its re-assertion is gated on an instance-scoped,
deterministic canonical digest of the header map, so an untouched header set is
neither rescanned nor rescored, and one instance can never consume another's
marker.

The phase is rejecting and non-rewriting. A rejection is rebuilt in place from a
fixed set of gateway-owned decorators plus the rejection's own fields. Carried
across: the `security_headers` set, the CORS contract, `Vary`,
request-correlation, and the one-shot rotated `Set-Cookie` — this phase cannot
re-run the hooks that authored them. Dropped: everything the backend or the
synthetic producer contributed, including the refused field itself and the stale
representation metadata of the discarded body, so the rebuild cannot resurrect
what was just refused. Policy is then re-evaluated exactly once over the rebuild;
a second refusal collapses to a fixed minimal gateway terminal. Buffered body
and header rejections are normalized through the immutable inbound request
flavor: native gRPC receives a trailers-only error and gRPC-Web receives a
terminal trailer frame, never a bare JSON HTTP response. The buffered rebuild
retains gateway decorators through line-aware provenance, so a same-named
backend field cannot cross onto the terminal.

Gateway transport-encoding fields written after the `after_proxy` chain
(`Content-Encoding` and the recomputed `Content-Length`) are evaluated at the
outer buffered boundary. Untouched fields are still skipped by WAF's
instance-scoped digest, so the extra boundary does not rescore an unchanged map.

`waf`, `body_validator`, and `ai_response_guard` additionally claim an
**origin-encoded** buffered response through `enforces_response_body_policy`, so
the gate below decodes it to plaintext or fails it closed. The claim is narrow by
design: only when the configured rules would inspect this media type, only when
the pristine pre-`after_proxy` snapshot says the origin declared a content
coding, and never for framed gRPC bodies.

### Buffered response representation gate

Before any buffered body transform runs, one shared gate decides whether a configured body policy — a plugin returning `true` from `enforces_response_body_policy`, such as a `response_transformer` with `body_rules` — can genuinely be applied to the representation the backend produced. The same gate runs on every path that publishes a buffered response: H1/H2, buffered gRPC, native H3, both H3 cross-protocol bridges, and the synthetic/replay short-circuit.

The gate answers one question and it is fail-closed:

- **No configured body policy claims the response.** Nothing changes. Unprotected traffic — range requests for media, encoded assets, non-JSON payloads, `226` deltas — is forwarded exactly as before, and the presentation rule above still keeps `206`/`226` bodies untouched.
- **A configured body policy claims the response.** The representation must be inspectable, or the response is rejected. It is never forwarded unchanged, because doing so would report a redaction that did not happen.

What is inspectable:

- **Content codings.** `gzip` (including `x-gzip`) and `br` are decoded in a bounded pre-transform phase, including stacked codings, which are undone in reverse order. The decoded body is capped at the smaller of 10 MiB and the configured `FERRUM_MAX_RESPONSE_BODY_SIZE_BYTES`, and the coding list at 4 entries, so a decompression bomb is rejected rather than materialized. A deployment that sets the response-body limit below 10 MiB therefore rejects at that lower configured bound, not at 10 MiB: enabling a body policy must not buy a larger effective ceiling than the operator configured. (`0` is the usual "unlimited" spelling for that limit, and leaves the 10 MiB hard ceiling in force.) Any other coding (`zstd`, `deflate`, a private coding), a malformed or truncated stream, or output past the cap is a rejection. After a successful decode the response is served as identity: `Content-Encoding` is dropped and `Content-Length` recomputed, so the bytes every transform and the client see are the bytes the policy was evaluated against.
- **Partial and delta representations.** A `206` range slice or a `226` delta is only a fragment. Ferrum does not fetch the remaining ranges or apply the delta, so it cannot produce the complete resource — and it must not present a rewritten fragment as one. A claimed fragment is **rejected**; it is never relabeled as a complete `200`, which would misrepresent the resource and let downstream caches store a truncated body under the full resource's identity.
- **Document parseability.** A body whose media type the policy operates on must parse as a complete document. A JSON body that does not parse is a rejection, not a silent pass-through. A body that parses cleanly but that no configured rule happens to match is an ordinary no-op and is served unchanged.
- **Framed gRPC is not a document.** On a gRPC or gRPC-Web request whose response carries a framed media type, the frames are not a document a field rule could act on, so the policy declines them rather than rejecting a valid RPC reply. The backend's pristine `Content-Type` answers first. When the backend stamped none at all, the request's own representation selects exactly one framing grammar — DATA frames for native gRPC, DATA plus one FINAL trailer frame for gRPC-Web binary, and the base64 of that for gRPC-Web text — and the bytes must be a total parse against that one grammar; testing the union of all three would let a byte string that is framing in some *other* mode skip the fail-closed rejection. gRPC-Web text is decoded segment-wise, because a text-mode producer may flush (and therefore pad) at frame or chunk boundaries, so interior `=` padding is valid rather than a defect. A `Content-Type` an `after_proxy` hook *added* to a response the backend sent untyped does not override that parse: it describes nothing the backend proved, and letting it claim complete frames as JSON turned working replies into `502`s. Bytes that are not exactly a complete frame sequence stay claimed, so a genuine JSON document under a hook-added or hook-removed type is still inspected and redacted.
- **Provable origin state.** Encoding and range/delta state are read from a snapshot taken before any `after_proxy` hook can mutate the response headers, never from the live header map — a header-only rule that removes `Content-Encoding`, or a hook that rewrites a `206` to `200`, cannot hide the original representation. A backend response that reaches the body phase without that snapshot cannot prove its representation and is rejected. Gateway-generated bodies (mock, semantic-cache hit, serverless terminate, dedup replay) never took that snapshot, so their live headers are read directly.
- **Fragment evidence is status-semantic.** One rule decides whether a status and its headers are evidence that the body is a fragment, and both provenances apply it — a backend response applies it once to its pristine snapshot, gateway-generated bytes apply it to their live headers. A `206`/`226` is always a fragment. On any other `2xx`, a `Content-Range` or `IM` is still treated as one, since that is the shape a fragment whose status was rewritten would take, and over-detecting here only rejects. On a non-`2xx` it is not: a `1xx` carries no content at all, and `3xx`/`4xx`/`5xx` content describes the redirection or the error condition rather than a successfully delivered range or delta of the selected resource. `IM` is defined only for `226` (RFC 3229 §10.5.3). `Content-Range` is also defined on a `416`, in its unsatisfied-range form (RFC 9110 §14.4, §15.5.17), but there it reports the selected representation's current length rather than describing the response content — the `416` body is still a complete status document. On any other non-`2xx` the header is stale metadata with no defined meaning. Either way such a body is a complete, inspectable document: the policy is applied to it and the stale metadata is invalidated by the rewrite, rather than the response being rejected. Treating every marker as fragment evidence would fail closed on ordinary `416`/`429`/`503` replies while protecting nothing.
- **Earlier body rejections are preserved.** The gate runs after `on_response_body`, which may already have replaced the backend response with a plugin rejection. Those bytes are gateway-generated, and the gate treats them as such: it judges them on their own live headers instead of against the replaced backend response's snapshot, so a legitimate gateway `403` is never decoded as though it were the backend's gzip body or rejected as though it were the backend's `206` and overwritten with a generic `502`.

A rejection is served in the client's flavor: a trailers-only gRPC `INTERNAL` error for `application/grpc` and gRPC-Web, and a `502` JSON body otherwise. Native gRPC selection comes from the immutable inbound request classification, while gRPC-Web keeps its separately retained binary/text response flavor; an `after_proxy` policy that removes or relabels the response `Content-Type` cannot change either error shape. All three shapes follow the same header discipline as every other buffered terminal response: the map is rebuilt from provenance-known gateway output, so no header describing the rejected representation (`Set-Cookie`, validators, cache directives) survives onto the gateway-authored error, and the opt-in `applies_after_proxy_on_reject` decorators still run so CORS, correlation, and security headers are preserved exactly as they are for an ordinary body reject. The client-visible message states only that inspection failed; the specific reason (`unsupported_content_coding`, `malformed_content_coding`, `decoded_body_too_large`, `partial_representation`, `unparseable_document`, `unproven_origin_state`, `identity_coding_unacceptable`, `unenforceable_grpc_web_framing`) is recorded in transaction metadata for operators and is not echoed to the caller. `identity_coding_unacceptable` exists because inspecting a protected encoded body means publishing it as identity, so a client whose original `Accept-Encoding` forbids the identity coding (`identity;q=0`, or `*;q=0` with no explicit non-zero `identity`) cannot be served either representation, since the gateway does not re-encode. That acceptability is judged against the `Accept-Encoding` captured at request init, before any `before_proxy` hook can rewrite it. `unenforceable_grpc_web_framing` covers the one route where enforcement is structurally impossible: a TRANSLATED gRPC-Web request has its buffered body re-encoded by `grpc_web` (priority 260) before `response_transformer` (priority 4000) is handed it, so a claimed backend body that is not already native gRPC framing would be rewrapped and published unredacted no matter what the field rule did. Such a backend reply is broken regardless — the backend was spoken to as `application/grpc` — so it is rejected rather than admitted. Native gRPC and pass-through (retained-only) gRPC-Web routes run no re-encoder after the enforcer and are unaffected, as are gateway-generated bodies, whose own rejection response must survive. Deployments alerting or dashboarding on `ferrum:representation_rejected` should include these labels in the set they match.

A gRPC-Web rejection carries `grpc-status`/`grpc-message` in the body trailer
frame, and the wire trailers and initial terminal fields are cleared on purpose
because that is the shape the client must receive. Transaction metadata keeps
the synthesized status anyway, so logs, transaction summaries, and the
Prometheus status bucket report the `INTERNAL` the client actually got rather
than the `UNKNOWN` an empty header/trailer map would otherwise synthesize. A
status present in either map still wins, so a genuine response-hook edit is
never ignored.

That gateway-header provenance is captured before response hooks whenever a
configured body policy may reject, even when the request has no RPC deadline.
This keeps ordinary gRPC and gRPC-Web rejection decorators without widening the
trusted set to backend fields that happen to use the same header names.

Successful content decoding is itself a client-visible representation rewrite,
including when no later body rule matches. Native H3 therefore drops backend
trailers after a decode just as it does after an ordinary body transform.
Buffered gRPC retires application trailers and their merged compatibility
copies while preserving only reserved RPC completion metadata (`grpc-status`,
`grpc-message`, and status details) on the terminal channel. Unclaimed or
identity-coded responses that no body rule changes retain their original
trailers.

### Origin response-header boundary (6c)

A plugin that repointed a request at a THIRD-PARTY destination has to be able to
bound what that destination contributed to the client-visible header map, and it
cannot do that from its own `after_proxy` hook: by priority 4060 the map already
carries CORS headers written at 100, correlation/tracing headers, rate-limit
headers, and route response transforms, so a reduction there would discard
gateway output rather than origin output.

`run_after_proxy_hooks` therefore opens with one synchronous, non-rejecting pass
over the PRISTINE origin header map, before any `after_proxy` hook and before the
deadline/replacement provenance snapshot. A plugin opts in per request with
`enforces_origin_response_header_policy` and reduces the map in
`enforce_origin_response_header_policy`. It is the response-side counterpart to
`enforce_final_backend_header_policy`, must be idempotent, and must never log a
header value. Only `ai_federation`'s streaming path owns it today: for a stream
it committed to a provider, it reduces the provider's headers to the same bounded
safe allowlist the buffered federation path publishes, plus the representation
fields (`Content-Type`, `Content-Length`, `Content-Encoding`) its own
`after_proxy` still has to decide on. Provider `Set-Cookie`, `Location`, auth
challenges, validators/digests, `Alt-Svc`/`Link` steering, and unknown custom
metadata are dropped; values are length-capped and control characters refused;
names are lower-cased so two case variants cannot survive as an ambiguous
duplicate. Everything the gateway adds afterwards is untouched.

For gateway-generated rejection responses, a small set of header-only `after_proxy` plugins opt in to still run. This preserves headers such as `Access-Control-Allow-Origin`, `traceparent`, and request IDs on rejected responses without treating them as backend responses. On HTTP/3 this includes the gateway's own backend dispatch failures (`502` / `504`) for plain HTTP clients, on the bridge to HTTP/1.1 and HTTP/2 backends and on the native HTTP/3 backend path, in the bounded charged-terminal mode described below (#7743, #7857).

The gateway-generated gRPC-Web error terminals listed here get those decorators too, so a browser client receives the CORS headers it needs to read the gRPC status instead of an opaque CORS failure. On HTTP/1.1 and HTTP/2 this covers the terminals of the native gRPC path's backend-error arm: backend unavailable, the gateway's own deadline (including an attempt budget that expires while the backend connection is acquired), an oversized or unretainable response, and a charged `backendRequest` budget expiry. On the HTTP/3 bridge to HTTP/1.1 and HTTP/2 backends it covers a classified backend dispatch failure, a backend client that could not be built from the connection pool, the route's own deadline, a response refused as too large (before or after its head), and the three request-side upload terminals (`413` for an oversized declared `Content-Length`, `413` for a streaming upload that overflows mid-body, and `408` for an upload read timeout — which also run `response_committed` observers so pre-wire `request_deduplication` in-flight ownership is released). Other gateway-generated gRPC-Web refusals are not covered yet: fail-closed refusals written before dispatch (a mesh transport refusal, for example) are still written without running `after_proxy`. The terminal is the gateway's decision, so its hooks run in the bounded charged-terminal mode: a response-replacing plugin is skipped, every other hook gets one poll, a hook's rejection is ignored, and a hook still pending after its poll finishes detached under the cleanup bound, ended early at the credential's lifetime, while every later hook still gets its poll. Each terminal keeps its wording. A credential that has elapsed gets the fixed authorization terminal, with the initial response-header policy, and no hook is polled over it, even when an earlier RPC deadline is the bound that fired first. An HTTP/3 bridge response that proves too large while its body is collected, after `after_proxy` already decorated its head, carries that head's gateway decorations instead of running `after_proxy` again: `after_proxy` records header provenance for every gRPC-Web response head, with or without an RPC deadline, for this purpose.

Two consequences are protocol-dependent. First, `ai_rate_limiter` releases its token reservation in its reject-path `after_proxy`, so a gRPC-Web call that ends in one of these terminals gets its reservation back, while the same failure on a native gRPC client, whose terminal still runs no `after_proxy`, keeps the reservation charged. That is an over-count on the native path, never an under-count. Second, on HTTP/1.1 and HTTP/2 the transaction summary for the native gRPC backend-error arm is written before these hooks run. It records the terminal the gateway selected and the metadata present at that point, not metadata a hook adds and not an authorization terminal the hooks select for an elapsed credential.

An RPC deadline discovered while buffering an upload is finalized through this same rejection path even when it occurs before authentication, authorization, `before_proxy`, or backend dispatch. Immediately-ready non-replacing decorators and committed observers run against the canonical status-4 result before it is emitted, gRPC-Web translation happens only after those synchronous headers are finalized, and the rejection is logged before the frontend returns. If a rejection or committed hook is still pending when the deadline wins, that exact invocation and the remaining eligible hooks continue once, in priority order, on owned response/context state under a bounded detached cleanup task. That task never outlives the admitted credential: it is refused when the credential's lifetime has already elapsed and cancelled when it elapses, before the fixed cleanup bound. Their late mutations cannot race or delay the client-visible response. Response-replacing hooks cannot overwrite an already-selected terminal deadline.

For a deadline-bound buffered backend response, the core establishes a response-header provenance boundary before the first `after_proxy` hook. Backend fields begin outside the terminal-response set; each completed trusted hook records only fields it added, changed, removed, or explicitly owns (for example, the configured correlation-header name, a `response_transformer`/route-override `update` that overwrites with an operator-configured value, or the destination of a `response_transformer` `rename` rule that actually fired). Because ownership is declared rather than inferred from a value diff, a completed exact-value write is retained even when the backend pre-populated the identical key/value, so a backend cannot suppress a gateway decoration by echoing it first. A `rename` is included for the same reason: mutation tracking observes only the source removal, so a backend that also sent the destination key carrying the value the rename produces would otherwise suppress the transformer's write. Conversely, a change that merely APPENDS to a field is credited only for what it appended: a route-override response `add` rule extends an existing backend value with a comma, so the gateway-owned set records only the appended list elements and the backend's own portion is discarded rather than crossing onto the terminal response. Declared ownership is unaffected, because it is only ever declared for unconditional replacements, whose whole operator-configured value is gateway output even when it re-states an element the backend also sent. If a later normalizer, body transform, or committed observer exhausts the deadline, the terminal response is rebuilt from that gateway-owned set rather than from a header-name allowlist. Backend cookies, credentials, representation metadata, arbitrary fields, and spoofed decorator names are discarded, but a gateway hook's own `Set-Cookie` (for example `oidc_relying_party` rotating the session cookie so the client applies it, or the load balancer's sticky-affinity cookie injected by proxy core) is retained because it is gateway output, not backend metadata. `Set-Cookie` provenance is tracked per line and per OCCURRENCE: every occurrence the backend supplied is dropped, and only the surplus a trusted phase added crosses, so multiplicity is preserved exactly. One consequence is deliberate — a gateway phase that authors a line byte-identical to a backend line is credited with that copy, because the alternative (dropping every matching occurrence) silently destroys deterministic gateway cookies such as affinity cookies and session refreshes that reproduce the upstream value. Occurrence surplus is the defence against an APPENDING phase, so it does not govern a phase that declares ownership of `Set-Cookie` and REPLACES the field (a `response_transformer` `update` to `set-cookie`, or a `rename` whose destination is `set-cookie`): a replacement overwrites the whole field, so no backend line survives underneath it, its operator-configured value is retained even when the backend sent a byte-identical cookie, and the backend baseline it overwrote is retired unconditionally — including when a gateway append follows the replacement before the same provenance record, where both the replacement cookie and the appended one are gateway output. Ownership therefore means REPLACEMENT and is never declared by an appending phase: proxy core's sticky-affinity injection records its mutation without claiming the field, so a co-present backend cookie stays on the occurrence-partition branch and cannot ride the append onto the terminal response. A phase that appends a known operator-configured element set onto a list-valued field the backend may also have sent (`grpc_web` writing `access-control-expose-headers` from its configured `expose_headers`) uses a third form: it retires one backend baseline occurrence per element it authored, so the ordinary occurrence partition credits exactly its configured elements while backend-only tokens keep their baseline occurrence and are still discarded. The cookies such a replacement discarded do not return — only the value the trusted phase actually wrote crosses. Cache state, discarded-representation metadata, transport framing, and prior gRPC terminal fields remain owned by the terminal response and are removed even when a completed gateway hook wrote them; the narrow `Vary: Origin` compatibility contract and gateway-authored `Set-Cookie` cross independently. Protocol framing is then regenerated and deterministic initial-response policies are reapplied. A later generic sanitation pass never erases another completed trusted decorator, and when a completed decorator chain is followed by a later `after_proxy` hook that itself exhausts the deadline, the resulting terminal rejection preserves the gateway output those completed hooks already recorded instead of restarting from the deadline error headers. A pending or cancelled hook cannot publish partial mutations.

Post-routing method-filter responses and native-gRPC gateway errors also apply the resolved route's precomputed initial-response policy at the client HEADERS boundary. Pre-routing failures have no resolved plugin configuration. Protocol-owned gRPC terminal metadata and HTTP framing are restored after policy.

`after_proxy` rejections are also honored before anything is sent downstream. This matters for plugins like `response_size_limiting`, whose `Content-Length` fast path replaces oversized backend responses instead of only logging a warning.

`on_response_committed` is buffered-only and observe-only. It receives mutable request context plus the final client-visible status, headers, and body after every `on_final_response_body` hook and any rejection replacement. It cannot mutate or reject the response. Exporters use it for record construction while retaining fail-closed sink admission in an earlier rejecting hook. Each opted-in hook is invoked at most once. If the gRPC deadline expires inside one committed hook, the gateway first replaces the outcome with the terminal `DEADLINE_EXCEEDED` representation, then transfers that pending invocation and the remaining committed hooks to owned state. They continue in order under a post-response timeout, so a blocked exporter cannot retain the H1/H2/H3 response writer indefinitely. The proxy uses a precomputed per-protocol committed-hook list, so normal buffered requests do not rescan the full plugin chain.

If `on_response_body`, the shared representation gate, or a body-transform deadline has already selected a gateway-authored terminal response, the remaining presentation/protocol transforms may still run to preserve the client's wire shape, but `on_final_response_body` is skipped. A final validator or storage hook must never reinterpret the gateway's error payload and replace the first fail-closed decision. `on_response_committed` still observes the response that will actually be sent.

`on_response_stream_terminated` is streaming-only. It receives mutable request context plus the terminal body outcome and response status, cannot replace the response or access a full body buffer, and fires before the final `TransactionSummary.metadata` snapshot and `log` from the same deferred terminal path used for streaming accounting. It is distinct from `ResponseStreamInspector` chunk inspection: this hook is for state cleanup, accounting, and aggregate metadata write-back after the stream ends. Plugins pass inspector state to this hook through the request-owned `ctx.response_stream_handoff()` under a per-instance key (from `allocate_response_stream_handoff_id()`), take it here on every terminal outcome (including client disconnect), and write the aggregate into `ctx.metadata`; the handoff drops with the request context if the hook is cancelled. For example, `ai_tool_governor` writes streamed dry-run decisions and `a2a_gateway` its stream counters before transaction logging. `request_deduplication` uses the same hook to release an ordinary non-buffered streamed marker on clean completion (`body_completed`) but intentionally retains it until `inflight_ttl_seconds` when the stream is interrupted (client disconnect or backend error). When the stream sits behind a declared completed external operation — a terminate-mode `serverless_function` that may already have executed before `on_error: continue` fell through to the stream, or a plugin that marked `ferrum:external_operation_completed` — the hook instead publishes a durable non-replayable 409 completion tombstone (locally, and in Redis through the fenced ownership transition) on both clean and interrupted terminations. That closes the gap where an already-charged operation became re-executable the moment the raw in-flight lease expired: a same-key retry is refused for `max(ttl_seconds, inflight_ttl_seconds)`, never merely for `inflight_ttl_seconds` and never for less.

### Synthetic-response completion contract

A plugin that short-circuits the chain with `Reject`/`RejectBinary` produces a
*synthetic* response. Ownership plugins such as `request_deduplication` cannot
tell from the response bytes whether that short-circuit merely fabricated a
representation or actually performed the protected operation, so the producing
plugin must declare it:

| Provenance | Declared by | Ownership outcome |
|---|---|---|
| Harmless synthetic response (`response_mock`, `fault_injection`, `request_termination`, `ai_semantic_cache` / `response_caching` hit) | nothing to declare; the shared reject finalizer records `ferrum:finalized_synthetic_response` for successful shapes | token-matched release on commit; the synthetic body is never stored under the idempotency key |
| Committed before any external operation could start (payload validation, unsupported-protocol refusal, DNS/egress denial, proven pre-wire transport failure) | `ferrum:release_dedup_inflight_on_commit`, or `serverless_function`'s pre-invocation rejection owners | token-matched release on commit, so a corrected retry proceeds immediately |
| The short-circuit performed the protected billable/side-effecting operation | `ferrum:external_operation_completed` (`ai_federation`), or `serverless_function` terminate-mode side-effect owners | ownership is **not** released; a durable non-replayable 409 completion tombstone is published for `max(ttl_seconds, inflight_ttl_seconds)`, fenced in Redis mode |

For the last row, a terminate-mode `serverless_function` response that *can* be
retained is published as an ordinary replayable completion for `ttl_seconds`, so
an identical retry receives the real function response instead of a conflict. The
non-replayable tombstone is what the key falls back to whenever that response
cannot be persisted as a replay — no safe representation exists, storage capacity
or the Redis payload cap rejects it, or its replay provenance is unusable because
the request straddled a response-presentation-policy publication or that policy
is incomplete/`Dynamic`. The completion barrier is never downgraded to the bare
in-flight lease in those cases: the same fenced ownership transition publishes the
409 barrier for `max(ttl_seconds, inflight_ttl_seconds)`. If response-byte
admission fails locally, the exact owner is atomically replaced by a fixed-size
execution barrier with that same retention. If later capacity pressure evicts a
protected completion, its barrier inherits the completion's original insertion
time and retention rather than starting a fresh `inflight_ttl_seconds` lease.
Redis publication remains compare-and-set fenced, and a stale hook cannot clear
either the barrier or a successor owner. Per-key barriers are hard-capped at
`max_entries`; overflow is collapsed into one fixed deadline for that policy
that returns 503 for applicable idempotency-key requests, replays included,
until the longest displaced completion deadline, rather than allocating
unbounded key state or failing open.

These markers are internal (`ferrum:`-prefixed) and cannot be set from public
request metadata or from a backend response header. A new plugin that spends
money or mutates remote state behind a short-circuit and declares nothing will
be treated as harmless, and identical idempotency-key retries will repeat the
operation — declare the provenance or define an equivalent completion contract.

The absolute gRPC response-deadline wrapper sits outside the response-inspector chain. Its partial-DATA decision therefore counts only bytes emitted by the final inspected body, not backend chunks an inspector consumed and buffered. If an inspector has emitted zero bytes when the deadline fires, the client still receives the clean status-4 terminal representation.

## Backend Request Trailers

Every boundary above operates on the **initial header block**. A client may also
send an HTTP/1.1 chunked trailer section or an HTTP/2 / HTTP/3 `TRAILERS` frame
*after* that block has already been authenticated, routed, stripped, and
re-stamped with gateway assertions — so trailers are their own, later trust
boundary rather than a continuation of the header one.

Client request trailers are filtered by a single canonical predicate
(`is_forbidden_backend_request_trailer_name`) applied on every protocol family
before the trailer section reaches a backend:

- **HTTP/1.1 and HTTP/2** — at the streaming client-body source shared by the
  reqwest pool, the direct-HTTP/2 pool, the native gRPC pool, the mesh-mTLS
  pool, and the Unix-socket pool, plus the direct-HTTP/2 passthrough arm.
- **HTTP/3** — at the native H3 relay and the H3-to-H2 cross-protocol bridge.
- **gRPC-Web** — a `0x80` body trailer frame is validated against the same
  predicate when it is staged, and re-validated when a dispatch path reads it
  back; anything unprovable fails closed and no trailer block is sent.

Every name below is matched in every ASCII case and `_` spelling a CGI-style
backend reads as the same field (`Transfer_Encoding`, `x_geo_country`,
`x_api_key`, `grpc_timeout`), exactly as on the initial header block.

Removed from the trailer section: RFC 9110 §7.6.1 request-direction hop-by-hop
and framing fields (`connection`, `expect`, `keep-alive`, `proxy-authorization`,
`proxy-connection`, `te`, `trailer`, `transfer-encoding`, `upgrade`,
`content-length`); reserved gateway assertions (the whole `x-consumer-*`
namespace and `x-geo-country`); Ferrum-owned names
(`x-ferrum-*`, `x-path-param-*`); credentials (`authorization`, `cookie`,
`x-api-key`, plus every credential header location the route's auth plugins
configure — a `key_auth` `header:<name>`, a custom `jwt_auth` / `jwks_auth` /
`oauth2_introspection` token header — removed whether or not
`hide_credentials` is set, because trailers are never a credential location);
every gateway-asserted request header a plugin on the route owns, whatever
that instance's execution trigger decides (`claim_headers` /
`output_claim_headers` destinations of `jwks_auth`, `oauth2_introspection`,
and `oidc_relying_party`, `opa` `decision_request_headers`, and
`spiffe_identity` `x-ferrum-peer-spiffe-id`). Untranslated gRPC-Web carries
its trailers inside the body, where only the `grpc_web` translator parses
them, so it is refused with `415` on a route that owns such a header;
forwarding identity, which belongs to the initial header block (the whole
`x-forwarded-*` namespace, `forwarded`, and `x-real-ip`);
initial-only gRPC call parameters (`grpc-*`); the gateway-owned `early-data`
marker; the initial-section-only `via` intermediary chain; and header-section
fields that are never legitimate as trailers (`host`, `user-agent`,
`content-type`, `content-encoding`, `proxy-authenticate`, `x-grpc-web`).

Ordinary application metadata — request checksums, tenant tags, tracing
annotations — is unaffected and still reaches the backend. Requests dispatched
through reqwest drop the inbound trailer section entirely, as they always have.
A backend that needs to identify the caller must keep reading the gateway's
`X-Consumer-Username` / `X-Consumer-Custom-Id` **headers**; no `x-consumer-*`
name is ever accepted from a client in either section.

## Stream Proxy Lifecycle (TCP/UDP)

TCP and UDP stream proxies use a separate two-phase lifecycle. Since there is no HTTP request/response structure, only protocol-agnostic plugins (those declaring `ALL_PROTOCOLS`) and protocol-specific plugins (e.g., `tcp_connection_throttle` for TCP, `udp_rate_limiting` for UDP) participate.

```
Connection/Session In
    │
    ▼
┌─────────────────────────┐
│ 1. on_stream_connect    │  Gating: IP restriction, rate limiting, ID assignment
└────────────┬────────────┘
             │
             ▼
       ┌───────────┐
       │  Proxy     │  Bidirectional stream copy (TCP) or datagram forwarding (UDP)
       └─────┬─────┘
             │
             ▼
┌─────────────────────────┐
│ 2. on_stream_disconnect │  Logging, metrics, tracing (fire-and-forget)
└─────────────────────────┘
```

**Phase 1 — `on_stream_connect`**: Runs after the client connection is accepted (TCP) or the first datagram from a new client creates a session (UDP). For TCP+TLS and UDP+DTLS listeners it runs after the frontend TLS/DTLS handshake and before the backend connection/session is opened, so plugins can inspect the client certificate without spending upstream capacity first. A frontend TLS handshake failure on a TCP+TLS listener skips `on_stream_connect` and backend dialing. If that listener has a nonempty stream plugin chain, teardown can still produce a zero-byte error summary and invoke its `on_stream_disconnect` observers. This disconnect-observer behavior is specific to the TCP+TLS failure path described here. Plugin rejects close the frontend connection/session immediately and do not dial the backend. Plugins can also insert metadata (e.g., trace IDs) into `ctx.metadata`, which is carried through to `on_stream_disconnect`. Built-in correlation IDs remain in private lifecycle state and are authoritatively projected into terminal metadata after plugin-writable merges. Built-in admission plugins can instead attach opaque connection permits; TCP runners release all permits in reverse order immediately when a later plugin rejects, and normal connection teardown releases any remaining permits exactly once.

**Phase 2 — `on_stream_disconnect`**: Runs after the stream completes (TCP connection closed, or a UDP/DTLS session expires, is cleaned up, or otherwise ends). Receives a `StreamTransactionSummary` with bytes transferred, duration, error info, and metadata from the connect phase. Fire-and-forget — does not block cleanup.

Captured Sidecar/Ambient raw-TCP and UDP **egress** bypasses the generic stream proxy because it is relayed through a mesh CONNECT tunnel. Those handlers run only the configured built-in observability plugins — `workload_metrics` and `prometheus_metrics` — through the connect/disconnect lifecycle, once per logical captured session, in the configured chain's order and with its priority overrides and execution-trigger wrappers. `workload_metrics` produces the source-side outbound CLIENT span with final duration, bytes, and error state; `prometheus_metrics` records the stream summary and the mesh TCP opened/closed and byte families. Custom plugins that reuse either name are never selected. They do not run authentication, authorization, throttling, or other policy plugins a second time; destination-side mesh authorization remains the enforcement point.

### Stream Hook Implementations by Plugin

| Plugin | `on_stream_connect` | `on_stream_disconnect` | Behavior |
|--------|:-------------------:|:----------------------:|----------|
| `ip_restriction` | ✓ | | Rejects connections from denied IPs |
| `spiffe_identity` | ✓ | | Extracts peer SPIFFE IDs from TLS/DTLS client certificates |
| `mtls_auth` | ✓ | | Maps the client certificate to a Consumer on TCP+TLS or UDP+DTLS |
| `access_control` | ✓ | | Applies consumer and group allow/deny rules once a stream Consumer exists |
| `mesh_authz` | ✓ | | Applies Layer 2 mesh authorization policies from SPIFFE/HBONE identity. Istio `AuthorizationPolicy` is a destination-side contract, so the plugin evaluates policy only on **inbound** mesh legs; the Sidecar/Ambient outbound capture leg is not judged and egress scoping is enforced there by `mesh_outbound_registry` instead (see [mesh.md](mesh.md#which-leg-enforces-which-policy-family-issue-4158)). An Istio `AuthorizationPolicy` with `action: CUSTOM` performs its bounded external-authorization check **in this phase** — before `before_proxy`, route dispatch, and every transformer — and fails closed on timeout/transport/oversize/malformed outcomes unless the provider sets `failOpen` (see [mesh.md](mesh.md#authorizationpolicy-action-custom-issue-3235)). An allowed check's `headersToUpstreamOnAllow` result is applied later, in this plugin's own `before_proxy` hook at 2075 (before `mesh_route_dispatch` and every request transformer), and its `headersToDownstreamOnAllow` result in its `after_proxy` / WebSocket handshake hook. **Exception (issue #7383):** on a NodeWaypoint VirtualService route whose `mesh_route_dispatch` rules can select another destination, the CUSTOM check is not run in this phase: the `before_proxy` hook at 2075 only removes the client's copies of every candidate provider's owned header names (given back unchanged except for the names the selected destination's own provider owns), and the check for the destination the dispatch group selects runs in the dispatch finalizer (after the last `mesh_route_dispatch` instance, 2995, before request transformers at 3000), which installs only that provider's values. On those routes the `before_proxy` plugins between 2075 and 2995 (`rate_limiting`, `waf`, the body validators, and the `ai_*` plugins in that band) therefore run before the CUSTOM check, so a request the provider denies may already have consumed rate-limit quota; `ai_prompt_compressor` (4055), `ai_federation` (4060) and `ai_rate_limiter` (4200) still run after it |
| `tcp_connection_throttle` | ✓ | | Owns an opaque permit that caps process-local active TCP/TCP+TLS connections per Consumer, else canonical client IP (native IPv6 grouped to `ipv6_prefix`, default `/64`); IP keys sit under the accept-time `FERRUM_TCP_MAX_CONNECTIONS_PER_IP` bound, which runs first; UDP/DTLS attachment is rejected |
| `geo_restriction` | ✓ | | Rejects connections from denied countries |
| `rate_limiting` | ✓ | | Consumer-aware rate limiting when a stream identity exists, else IP-based |
| `waf` | ✓ | | Inspects TCP first bytes before the backend is dialed when a `stream` block is configured |
| `fault_injection` | ✓ | | Probabilistic TCP connection / UDP session aborts, plus TCP connect delays |
| `correlation_id` | ✓ | | Assigns a UUID request ID to private request/session state and metadata; records gateway-minted headers so `response_caching` can omit them from the shared-cache key |
| `otel_tracing` | ✓ | ✓ | Generates trace/span IDs; emits structured trace log |
| `stdout_logging` | | ✓ | JSON access log for stream connections |
| `statsd_logging` | | ✓ | Sends stream connection and WebSocket session metrics to StatsD over UDP |
| `http_logging` | | ✓ | Sends stream connection logs to webhook endpoint |
| `tcp_logging` | | ✓ | Sends stream connection logs to TCP/TLS endpoint |
| `kafka_logging` | | ✓ | Sends stream connection logs to Kafka topic |
| `loki_logging` | | ✓ | Sends stream connection logs to Grafana Loki |
| `udp_logging` | | ✓ | Sends stream connection logs to UDP/DTLS endpoint |
| `ws_logging` | | ✓ | Sends stream connection logs to WebSocket endpoint |
| `prometheus_metrics` | ✓ | ✓ | Marks mesh TCP observation eligibility on connect; records `ferrum_stream_connections_total` and `ferrum_stream_duration_ms` on disconnect |
| `api_chargeback_sink` | | ✓ | Exports durable stream charge events or snapshot deltas to ClickHouse |
| `workload_metrics` | ✓ | ✓ | Adds direction-aware mesh source/destination labels to stream metadata and emits mesh spans when Telemetry providers are configured |
| `transaction_debugger` | | ✓ | Prints typed terminal diagnostics for stream connections |
| `proxy_alerts` | | ✓ | Evaluates alert rules (e.g. `stream_disconnect_cause`) on stream disconnects |
| `api_chargeback` | | ✓ | Accumulates stream session bandwidth charges for identified consumers |

### When Hooks Fire

| Protocol | `on_stream_connect` fires | `on_stream_disconnect` fires |
|----------|--------------------------|------------------------------|
| **TCP** | After `accept()`, before backend connection | After bidirectional copy completes |
| **TCP+TLS** | After TLS handshake, before backend connection | After bidirectional copy completes |
| **UDP** | On first datagram from new client (session creation) | When session is cleaned up (idle timeout) |
| **UDP+DTLS** | After DTLS `accept()`, before backend connection | When DTLS handler exits |

## WebSocket Frame Lifecycle (`on_ws_frame`)

WebSocket connections go through the normal HTTP plugin pipeline during the upgrade handshake — authentication, authorization, rate limiting, and all other HTTP phases execute before the connection is upgraded. Once the WebSocket upgrade completes, parser policies and message-level hooks kick in.

Successful upgrade responses do not run the general asynchronous `after_proxy`
chain. They run the ordered `apply_websocket_handshake_response_headers`
boundary instead, with status 101 for H1 and 200 for H2/H3. The header map
that boundary sees starts from the backend's own handshake response headers
(its `101`, or a mesh peer's Extended CONNECT `200`), after the backend
response strip (hop-by-hop, `Connection`-listed and gateway-owned diagnostic
names), so a backend `Set-Cookie` on the upgrade reaches the client and
response policy such as `security_headers.remove` governs it like any HTTP
response header (issue #7391). The hook cannot
reject or perform I/O after the backend has accepted the session. Ferrum then
strips connection/framing/WebSocket transport fields, adds the authoritative
H1 Upgrade fields or Extended CONNECT response, preserves the verified backend
subprotocol, and appends any gateway-owned sticky cookie. `correlation_id`
uses this boundary to echo generated and preserved IDs consistently,
`otel_tracing` uses it to echo the gateway `SERVER` span's `traceparent`
(replacing any backend-supplied copy), `oidc_relying_party` uses it to
deliver the session cookie it rotated or slid while authenticating the
handshake, so a refresh performed for a WebSocket never leaves the browser
holding the spent refresh token, `mesh_authz` uses it to apply an allowed
CUSTOM check's `headersToDownstreamOnAllow` result, and `rate_limiting` uses it
to publish the charged handshake's `x-ratelimit-*` headers (under
`expose_headers`) and strip `x-ratelimit-identity`.

WebSocket plugins that opt into `on_ws_disconnect` by returning `true` from
`requires_ws_disconnect_hooks()` receive exactly one terminal callback for each
session they apply to, after both relay directions finish, including clean
closes, typed errors, drain timeouts, and upgrades that never establish frame
flow. The disconnect-plugin list is cloned from the same request-generation
snapshot that accepted the upgrade, so a configuration reload cannot mix plugin
generations within a live session. `transaction_debugger` emits the ordinary
HTTP handshake terminal diagnostic plus one WebSocket terminal diagnostic. Both
expose the same selected `request_id` / `trace_id` correlation metadata when
present, after central sensitivity classification; neither dumps raw metadata.

The `on_ws_frame` phase fires for every complete **Text**, **Binary**, **Ping**,
and **Pong** message yielded by tungstenite in both directions. Text/Binary
continuations are reassembled before this ordinary hook. Parser-level size
policy is the exception: `ws_message_size_limiting` installs the strictest
configured actual-frame and reassembled-message ceilings before either parser
reads, so continuation payloads are checked individually before allocation.
Each direction is combined separately (`client_to_backend` for the client-side
parser, `backend_to_client` for the backend-side parser), once per session.

Physical fragments that produce no message — the initial non-final Text/Binary
frame and every intermediate continuation, including zero-length ones — are
metered inside the codec and charged through the separate
`on_ws_reassembly_frames` hook, which runs **before** the `on_ws_frame` chain
for the read that surfaced them (and also for an interleaved Ping/Pong that
arrives mid-reassembly). The completing frame is charged once by the ordinary
message hook, so each wire frame is counted exactly once. Observational plugins
are skipped for fragment batches and only a returned `Message::Close` is
honored. Independently, `FERRUM_WEBSOCKET_MAX_INCOMPLETE_MESSAGE_FRAMES` and
`FERRUM_WEBSOCKET_MAX_INCOMPLETE_MESSAGE_SECONDS` bound the in-flight
reassembly itself and close both peers with code 1008.

Peer-originated **Close** frames take a separate forward path: mutating
admission hooks are skipped so a later plugin cannot replace the peer's
code/reason, while observational delivery hooks (see below) still record the
successfully forwarded Close. Plugin-generated rejection Closes are visible to
observational `on_ws_frame` hooks inside the applicator as the final decision.

```
WebSocket Upgrade (HTTP pipeline: authenticate → authorize → before_proxy → ...)
    │
    ▼
┌─────────────────────────────────────┐
│  Frame Forwarding Loop              │
│                                     │
│  ┌───────────────────────────────┐  │
│  │ on_ws_frame (ClientToBackend) │──┼── For each Text/Binary/Ping/Pong from client
│  └───────────────────────────────┘  │
│  ┌───────────────────────────────┐  │
│  │ control-frame guard           │──┼── Restore illegal Ping↔Pong flips
│  └───────────────────────────────┘  │
│  ┌───────────────────────────────┐  │
│  │ destination send              │──┼── Success-only frame/byte counters
│  └───────────────────────────────┘  │
│  ┌───────────────────────────────┐  │
│  │ emit_ws_frame_delivery        │──┼── Observational logs (final message)
│  └───────────────────────────────┘  │
│                                     │
│  ┌───────────────────────────────┐  │
│  │ on_ws_frame (BackendToClient) │──┼── For each Text/Binary/Ping/Pong from backend
│  └───────────────────────────────┘  │
│  … same guard → send → delivery …   │
│                                     │
│  Peer Close → forward → delivery    │── No mutating hooks; log after accept
└─────────────────────────────────────┘
```

Delivery-accurate observers prepare metadata before `send()` (so large payloads
are not cloned solely for logging) and emit only after the sink accepts the
write — the same success boundary as `frames_*` / `bytes_*`. Cancelled or failed
writes discard the prepared observation. `prepare_ws_frame_delivery` receives
the session `connection_id` and direction so an observer can apply per-session
or per-direction selection (for example `ws_frame_logging`'s `sample_rate` /
`direction`) before any per-message work. `ws_frame_logging` uses this path for
ordinary frames and peer Close (`outcome=delivered`) and records policy Closes
separately (`outcome=policy_close`) through `on_ws_policy_close`.

### Connection Tracking

Each WebSocket connection is assigned a `connection_id` — a monotonic `u64` counter unique within a single gateway process. Plugins use this identifier for per-connection state tracking (e.g., per-connection rate limit buckets, per-connection frame counters). The same admission ID is passed to every `on_ws_frame` call and copied into `WsDisconnectContext` at teardown so frame and disconnect observers share one session key without a lookup map.

The identifier is **process-local**, not globally unique across gateway instances. Operators aggregating multi-instance logs must join on `(gateway_instance_id, proxy_id, connection_id)` (or an equivalent host/process identity + `proxy_id` + `connection_id` tuple).

### Frame Rejection

Plugins can return `Some(Message::Close(...))` to close the connection in both
directions. The first terminal Close from a priority-ordered admission/mutating
`on_ws_frame` hook is preserved for the rest of the chain: later mutating
plugins (including additional `ws_rate_limiting` instances) are not invoked for
that frame, so they neither charge local/Redis budget nor replace the Close
code/reason. Observational plugins after the rejecting plugin are skipped too
for that message. Instead, every plugin that opts in via
`observes_ws_frame_decisions()` (today: `ws_frame_logging`) receives the final
decision exactly once through `on_ws_policy_close`, after the full pass, so the
observation does not depend on priority order (an observer moved ahead of the
rejecting plugin by `priority_override` still records it). The relay then
records the first detailed policy Close, signals shared cancellation before any
potentially backpressured write, then attempts the same protocol-valid Close to
both peers under a short bound. Parser-level size rejections
(`ws_message_size_limiting` via `websocket_size_limits`) never enter the
post-reassembly hook chain and use the same dual-peer Close path with code 1009.
The same `on_ws_policy_close` notification fires for those parser rejections
(plugin or global size ceilings, incomplete-message bounds, terminated
`permessage-deflate` faults) and for fragment-budget Closes from
`on_ws_reassembly_frames`, with the direction of the rejected input. Session
stops (idle timeout, drain, maximum lifetime, credential expiry, trust
withdrawal) and transport faults are not policy Closes; `on_ws_disconnect`
reports them through `websocket.termination_reason` and the failure fields.

### Session-Bound Message Policy (`bind_ws_session`)

`on_ws_frame` deliberately carries no request context, because a WebSocket
session *is* one upgraded request. A plugin whose per-message decision depends
on request-scoped state resolves it **once**, at upgrade admission, through
`Plugin::bind_ws_session`: the relay's per-session plugin collection calls it
with the finalized upgrade `RequestContext` and substitutes the returned
instance positionally in both the parser-policy and frame-hook lists. Configured
priority order is unchanged, binding happens exactly once per plugin per
session, and each configured instance still sees every message exactly once.
Implementations must return an immutable snapshot and must not retain request
headers, bodies, or credentials.

`waf` owns this phase. Its snapshot holds the `global_exemptions` verdict for
the upgrade, one `conditions` verdict per compiled rule, and whether each
direction can actually block — all bounded by the configured rule count, none of
it attacker-controlled at message time.

### WebSocket Message Inspection (`waf`)

`waf` inspects complete **Text and Binary application messages** in both
directions (advisory `GHSA-6j3m-vf5h-pgcx`; before it, WAF participated only in
the upgrade handshake). Body targets map to complete messages, not wire frames:

- **client → backend** messages run the **request** body rule set (`body_text`,
  `body_json_path`, body Luhn/CIDR rules, and the body-scoped encoding
  specials), gated by `request_inspection` + `request_body_inspection`.
- **backend → client** messages run the **response** body rule set
  (`response_body`, response Luhn/CIDR rules, the same encoding specials), gated
  by `response_inspection` + `response_body_inspection`.

Both Text and Binary are inspected. The HTTP media-type selectors
(`body_methods`, `body_content_types`, `inspect_multipart`,
`inspect_binary_body`) do not apply — a WebSocket message carries no
`Content-Type`, so honoring them would let a client bypass an enforcing rule by
choosing the Binary opcode. **Control frames (Ping/Pong/Close) are never scanned
as application payload.**

Fragmentation and compression need no WAF-side state. Tungstenite reassembles
Text/Binary continuations before the hook, incomplete messages are bounded by
`FERRUM_WEBSOCKET_MAX_INCOMPLETE_MESSAGE_FRAMES` /
`FERRUM_WEBSOCKET_MAX_INCOMPLETE_MESSAGE_SECONDS`, and `permessage-deflate` is
never negotiated end to end on a route the WAF protects (config validation
refuses `websocket_permessage_deflate: passthrough` wherever a `waf` instance is
effective, and under `terminate` the gateway inflates every message before the
relay parses it), so payloads reaching the hook are complete and uncompressed
on H1 upgrade and on H2/H3 Extended CONNECT alike.

Fail-closed behavior mirrors the HTTP body path. A message larger than
`max_scan_bytes` is decided by `on_body_too_large`: `fail_closed` (default)
closes the connection when that direction carries an enforcing body policy and
otherwise prefix-scans; `scan_truncated` always prefix-scans; `skip` forwards
uninspected; `block` closes whenever the instance is globally enforcing. An
uninspectable message representation closes the connection when the direction
enforces. A scan that completed over `scan_budget_ms` without a blocking hit is
decided by `on_scan_timeout`: `log_and_allow` (default) and `allow` forward,
`fail_closed` closes when that direction carries an enforcing body policy and
otherwise forwards, and `block` always closes. The session policy resolves
`fail_closed` through the same disjunction as the HTTP
`request_body_policy_enforces` / `response_body_policy_enforces` predicates,
including the `on_body_too_large: block` term, so both paths decide one config
identically. The scan itself is never skipped, so a hit found over budget still
closes.
Every close is a fixed RFC 6455 code 1008 with a compiled-in reason that never
echoes message bytes.

Anomaly scoring is evaluated **per complete message** rather than accumulated
across the session: a long-lived connection has no request-scoped accumulator,
and carrying one would let an unbounded, attacker-driven counter decide
admission. Multiple configured `waf` instances each bind and scan independently;
the shared first-terminal-Close rule then applies, so one message can be blocked
only once. Because a closed session has no transaction-summary surface of its
own, WebSocket message findings are emitted as fixed-cardinality `waf`-target
log events (every block; every matched rule when `log_to_stdout` is enabled)
rather than as `waf.*` transaction metadata.

Note that configuring an enforcing WAF body rule on a WebSocket proxy opts that
proxy into the parsed relay: raw tunnel mode (`copy_bidirectional`) cannot
inspect messages and is therefore not used for those sessions.

### Execution Order

Plugins execute in priority order (lower number runs first):

| # | Plugin | Priority | Behavior |
|---|--------|----------|----------|
| 1 | `ws_message_size_limiting` | 2810 | Pre-read actual-frame and bounded-reassembly policy; closes both peers with 1009 |
| 2 | `ws_rate_limiting` | 2910 | Per-connection (or `limit_by` consumer/IP/service aggregate) token-bucket rate limiting, charged per physical frame (fragments batched via `on_ws_reassembly_frames`); aggregate identity bound once via `bind_ws_session`, connection state released on `on_ws_disconnect` |
| 3 | `waf` | 2930 | Inspects reassembled Text/Binary messages when WebSocket message inspection is active (see the WAF subsection above) |
| 4 | `ws_frame_logging` | 9050 | Logs final delivered frame metadata (and policy Close decisions); never mutates |

### Zero-Overhead Opt-In

When no plugin contributes parser policy or returns `true` from
`requires_ws_frame_hooks()` / `requires_websocket_framing()`, tunnel mode may use
raw copy and the parsed relay otherwise forwards messages without entering plugin
hooks. A bandwidth-priced `api_chargeback` requires the parsed relay without any
frame hook: it bills WebSocket bandwidth from the parsed relay's payload byte
counters, which the raw copy does not produce on the same basis. This aggregate
framing requirement is pre-computed per proxy in `PluginCache` at reload time.

The same aggregate requirement gates `websocket_permessage_deflate: passthrough`:
config admission refuses passthrough on a proxy where any effective plugin can
require the parsed relay (`waf`, `ws_frame_logging`, `ws_message_size_limiting`,
`ws_rate_limiting`, an `api_chargeback` that prices bandwidth, or a custom plugin
whose `requires_websocket_framing()` is `true`), and at runtime the offer is only forwarded when the proxy's precomputed
requirement is `false`. A session that negotiates `permessage-deflate` always uses
the raw relay, on H1, H2, and H3 alike.

`websocket_permessage_deflate: terminate` does not interact with this
requirement. The gateway inflates each message beneath the relay's frame parser,
so `on_ws_frame`, `on_ws_reassembly_frames`, parser size limits, and delivery
hooks all observe plaintext messages with their wire fragmentation, and it
re-deflates a Text or Binary message toward a compressing leg only after the
whole chain (and the delivery preparation) has run. A negotiated terminate
session always uses the parsed relay, even with no framing plugin.

## UDP Datagram Lifecycle (`on_udp_datagram`)

UDP proxies support per-datagram plugin hooks that fire before each client-to-backend and backend-to-client datagram is forwarded. This is separate from the `on_stream_connect`/`on_stream_disconnect` lifecycle, which fires once per session.

```
Session Established (on_stream_connect already ran)
    │
    ▼
┌─────────────────────────────────────┐
│  Datagram Forwarding Loop           │
│                                     │
│  ┌───────────────────────────────┐  │
│  │ on_udp_datagram               │──── For each datagram in either direction
│  │ (returns Forward or Drop)     │
│  └───────────────────────────────┘  │
│                                     │
└─────────────────────────────────────┘
```

### Execution Order

| # | Plugin | Priority | Behavior |
|---|--------|----------|----------|
| 1 | `udp_rate_limiting` | 2915 | Per-client-IP datagram and byte rate limiting |
| 2 | `waf` | 2930 | Datagram payload inspection (see `waf` in the Complete Execution Order) |
| 3 | `fault_injection` | 2940 | Datagram fault injection |

### Silent Drop Semantics

Unlike HTTP plugins which return status codes and response bodies, UDP datagram plugins return `UdpDatagramVerdict::Drop` to silently discard the datagram. This is standard UDP behavior — there is no error response to send.

### Direction Handling

`UdpDatagramContext.direction` is `ClientToBackend` for inbound datagrams and `BackendToClient` for backend responses. Built-in `udp_rate_limiting` shares one per-client window across both directions by default and accepts `direction: client_to_backend | backend_to_client` to limit one direction only; custom plugins that need asymmetric policy should branch on `ctx.direction`. `UdpDatagramContext.admission_datagram` is `true` only for a session's first client→backend datagram after `on_stream_connect` admitted it: the packet that opened a plain-UDP session (the proxy runs `on_stream_connect` and then the datagram hooks on that same packet during session setup), or the first decrypted application datagram of a terminating-DTLS session (admitted at handshake accept). A plugin that makes one first-contact decision in both hooks (for example the `fault_injection` abort roll) must skip it there. It is `false` for every later datagram and every backend→client datagram. A session binds its datagram-hook list at first-datagram admission; a reload that changes the proxy's datagram-hook plugin configs ends the established session so its next datagram is admitted under the new list (a full rebuild that reconstructs identical configs does not).

### Zero-Overhead Opt-In

When no plugins on a proxy return `true` from `requires_udp_datagram_hooks()`, the datagram forwarding loop has zero overhead — datagrams are forwarded directly without entering the plugin pipeline. The flag is checked once at listener startup.

Both plain UDP and DTLS frontend paths support per-datagram hooks.

## Per-Instance Execution Triggers

A `PluginConfig` can have an optional `trigger` block that decides whether
**that one instance** executes for a given request or stream connection. It is a
generic layer shared by built-in and custom plugins — it does not replace route
selection, mesh routing, or a plugin's own business-policy matchers (for example
`request_termination` rules, `fault_injection` selectors, or
`mesh_route_dispatch`), and those are never reinterpreted as triggers.

**An absent `trigger` preserves today's behavior exactly.**

### Schema

```yaml
plugin_configs:
  - id: mark-writes-only
    plugin_name: request_transformer
    scope: proxy
    proxy_id: orders-api
    enabled: true
    config:
      rules:
        - { operation: add, target: header, key: x-write, value: "true" }
    trigger:
      when:
        all:
          - match: { method: [POST, PUT, PATCH, DELETE] }
          - match: { path: { prefix: ["/v1/orders"] } }
          - not:
              match: { header: { name: x-ferrum-synthetic, presence: present } }
```

A node sets **exactly one** of `all`, `any`, `not`, or `match`. An empty `all` or
`any` list is rejected rather than given an implicit truth value. A `match` leaf
sets **exactly one** predicate; combine predicates with `all` / `any` / `not`.

Available `match` predicates:

| Predicate | Input | Notes |
|---|---|---|
| `method` | HTTP method | list is an OR, ASCII-case-insensitive |
| `path` | canonical policy path | `exact` / `prefix` / `regex`; never the raw target |
| `host` | request authority host | lowercased, trailing dot and port removed |
| `sni` | frontend TLS/QUIC SNI | available on HTTP **and** stream contexts |
| `header` | request header field | pristine inbound wire view; name case-insensitive |
| `query` | query parameter | percent-decoded; names/values case-sensitive |
| `cookie` | `Cookie` entry | names case-sensitive (RFC 6265); quoted values unquoted |
| `protocol` | wire protocol identity | `http1` `http2` `http3` `grpc` `grpc_web` `websocket` `tcp` `udp` `dtls` |
| `source_cidr` | gateway-resolved client IP | exact address or CIDR; IPv4-mapped IPv6 normalized |
| `namespace` / `proxy_id` | matched proxy identity | list is an OR |
| `listen_port` | accepting frontend port | list is an OR |
| `consumer` | mapped gateway Consumer username only (never an unmapped external identity that spells the same string) | **post-authentication only**; never gates a stream connection; refused on auth and stream-only plugins |
| `external_identity` | unmapped external identity, only when no Consumer is mapped (combine with `external_identity_authority` under `all` to scope it to one verifying authority) | same as `consumer` |
| `external_identity_authority` | committed verifying-authority digest of the external identity (64 hex characters; `opa`'s `input.consumer.realm.authority`), so two providers of one mechanism are told apart | same as `consumer` |
| `auth_method` | successful mechanism name | **post-authentication only**; never gates a stream connection; refused on auth and stream-only plugins |
| `spiffe_id` | peer SPIFFE ID | **post-authentication only**; no authoritative stream fact, so it never gates a stream connection; refused on auth and stream-only plugins |

`path`, `host`, `sni`, and every `value` use one of `exact` (list, OR), `prefix`
(list, OR), or `regex` (implicitly anchored `^(?:…)$`), plus optional
`case_insensitive`.

Path `exact` and `prefix` values must start with `/` and already be canonical:
percent escapes, backslashes, and literal `.` or `..` segments are rejected at
admission. Dots within a segment remain valid. Path regexes also reject percent
escapes, but retain regex syntax such as `^/v1\.0/.*`. Host matchers containing
uppercase ASCII require `case_insensitive: true`, including regex patterns;
configuration is rejected rather than silently lowercased.

The received SNI is ASCII-lowercased with one trailing root dot stripped, and
`sni` `exact` / `prefix` entries are normalized to the same spelling at load,
the same way mesh `connection.sni` values are. An `exact` entry drops one
trailing dot, is lowercased, and has a non-ASCII (U-label) name converted to
its A-label (`xn--…`) with IDNA. A `prefix` entry is lowercased and has whole
labels before a trailing `.` converted; a trailing `.` in a prefix stays. An
entry with non-ASCII text that cannot be converted is rejected. `sni` regexes
are left as written, so a regex that requires a trailing dot no longer matches:
the received name arrives without it.

At startup and cache rebuild, a warning identifies each proxy/protocol whose
effective authentication instances are all trigger-gated. Requests matching none
of those triggers remain unauthenticated; include an unconditional authentication
instance when every request must authenticate.

### Deterministic semantics

* **Absent input never matches a positive predicate.** A header that is not
  present fails `presence: present`; `presence: absent` succeeds. Wrap a leaf in
  `not` for the complement.
* **HTTP-only predicates are false on a stream connection.** `method`, `path`,
  `host`, `header`, `query`, and `cookie` do not exist for a TCP/UDP/DTLS
  connection, so "only run on `/orders`" faithfully means "do not run".
* **Multi-occurrence.** `multi_value: any` (default) needs one matching
  occurrence; `multi_value: all` needs every occurrence to match and at least one
  to exist — a match in the first occurrence never settles `all`, so a mismatch
  in a later one still makes the predicate false. `presence: absent` cannot be
  combined with `value`.
* **Case.** Header names are ASCII-case-insensitive. Query and cookie names, and
  all values, are case-sensitive unless `case_insensitive: true`.
* **Field names are never trimmed.** `header.name` / `query.name` /
  `cookie.name` must be printable ASCII with no whitespace. `" x-tier "` is
  rejected rather than silently normalized into `x-tier`, so a padded name can
  never quietly address a field the operator did not write.
* **Unrepresentable values still have presence.** A trigger compares text, but
  a named field's occurrence is structural. A non-UTF-8 header value, or a
  query value whose matched percent-decoded name is valid but whose value is
  not, satisfies `presence: present` and defeats `presence: absent`; it cannot
  satisfy any `value` matcher. Cookie names are parsed from the raw ASCII
  framing, so a named cookie with a non-UTF-8 value follows the same rule. A
  query pair whose name cannot be decoded cannot be attributed to the
  configured name and is skipped. The bytes are never copied, reflected, or
  logged. Lossy transcoding is deliberately not used — it would let `?q=%FF`
  match a configured `U+FFFD` and, under `not`, switch a security instance off.
* **An unencoded `;` in the query is refused.** `query` predicates split
  pairs only on `&`, while some backends also split on `;`. When any instance
  on the chain has a trigger that reads `query`, a request whose raw query
  contains an unencoded `;` is answered `400` (`semicolon_separator`,
  rejection phase `query_trigger_admission`) before any plugin phase runs, on
  HTTP/1.1, HTTP/2, and HTTP/3. `%3B` is a literal `;` and is accepted. A
  chain without a query-reading trigger is unaffected.
* **Protocol identity is a set.** Transport and flavor are independent, so an
  HTTP/2 native-gRPC request matches both `http2` and `grpc`.
  Stream identities are likewise client-facing: `udp` versus `dtls` comes from
  the accepting frontend, independently of whether the selected backend uses
  plain UDP or DTLS.

### Decide-once and phase safety

A trigger is evaluated **at most once per request per instance**, at the first
gated hook, and the outcome is memoized on the request/connection. Every later
phase of that instance reuses it. This is what makes a skip *symmetric*: a
`before_proxy` rewrite of the path, headers, or query can never flip an instance
from "skipped its request hooks" to "runs its response hooks", which would leave
half-initialized plugin state behind.

Identity predicates (`consumer`, `external_identity`, `external_identity_authority`, `auth_method`, `spiffe_id`) are not
authoritative before the authentication boundary. A trigger that uses them
therefore **does not gate** hooks at or before `authenticate` — the instance runs
and no decision is memoized, so the first `authorize`-or-later hook makes the
real decision. Failing toward "run" there is the only fail-closed choice:
skipping a guard because its identity input has not been populated yet would
widen access.

A **stream** connection is that same rule taken to its conclusion.
`on_stream_connect` is its only gated phase, and stream authentication
(`mtls_auth`) runs inside that same priority-ordered chain, so every gated stream
phase is at or before the stream authentication boundary and there is no later
phase to defer the real decision to. An identity predicate therefore **never
gates a stream connection**: the instance runs, no decision is memoized, and
`on_stream_disconnect` runs with it. The same trigger still gates that instance's
HTTP requests normally. `spiffe_id` has a second, independent reason: a stream
connection carries no authoritative, non-forgeable peer SPIFFE fact at all — the
derived value lives only in the plugin-writable metadata map, which must never
become a security authority — so the predicate is not evaluated there rather than
silently answering "absent" and, under `not`, admitting or skipping the wrong
way.

On a **stream-only** plugin (`supported_protocols()` carry no HTTP-family
protocol — `tcp_connection_throttle`, `udp_rate_limiting`) such a trigger could
gate nothing whatsoever, so publication **rejects** it instead of accepting an
inert predicate.

`on_stream_connect` and `on_stream_disconnect` always agree. The connect decision
travels to the disconnect hook on the `StreamTransactionSummary` in an opaque,
non-serialized carrier that only the gateway can populate, never through the
summary's plugin-writable `metadata` map, so no plugin can forge or erase another
instance's admission. A disconnect summary that carries no decision (a connection
whose chain never reached that instance's `on_stream_connect`) fails closed to
"runs".

### What a false trigger suppresses

Every request, response, and stream hook of that instance, plus its per-request
buffering, body-release, and policy-enforcement claims —
`should_buffer_request_body`, `should_buffer_response_body`,
`should_release_response_body_*`, `should_process_empty_synthetic_response_body`,
`enforces_final_request_body_policy`, `enforces_response_body_policy`,
`enforces_final_client_visible_response_*`, `try_backend_admission`,
`response_stream_inspector`, `on_final_response_headers`, the finalized-request
egress dispatch, and `on_stream_connect` / `on_stream_disconnect`. A skipped
instance therefore performs no external call, takes no lease or reservation,
retains no state, and never forces a body buffer of its own. A trigger can only
ever *remove* work; it never adds buffering.

The `should_release_response_body_*` predicates are the one place where a skipped
instance answers `true` rather than `false`: the proxy folds them with `all(...)`
and only asks an instance that already said it buffers, so `true` is the
no-contribution answer. Answering `false` would pin a response to the buffered
path on account of an instance that runs no response hook at all.

Static chain-shape declarations (`supported_protocols`,
`requires_request_body_buffering`, `modifies_request_headers`, priority) are
deliberately **not** gated: they describe the published generation, not one
request, and gating them would make plugin-cache composition admission depend on
request data. Scope merge, protocol filtering, instance identity, priority
override, and lifecycle order are all unchanged.

A response-presentation contribution is different: finalized response-cache and
request-deduplication replays deliberately skip those transforms. Once such an
instance has a trigger, its effective presentation is request-dependent and the
replay keys do not prove every pristine trigger input (for example frontend SNI
or wire protocol). The plugin cache therefore marks that proxy's presentation
policy **unprovable**. Response caching stores and replays nothing, and request
deduplication refuses to retain or replay a representation, rather than crossing
a trigger decision.

### Session- and flow-bound decisions (WebSocket, UDP/DTLS)

`on_ws_frame`, `on_ws_reassembly_frames`, `prepare_ws_frame_delivery` /
`emit_ws_frame_delivery`, `on_ws_disconnect`, and `on_udp_datagram` carry no
request or connection context of their own. They are nevertheless fully gated,
because the decision is taken **once, where authoritative facts still exist**,
and carried on the session:

* **WebSocket.** The relay's per-session plugin-collection step evaluates each
  triggered instance against the upgrade's authoritative `RequestContext` and
  memoizes the outcome. The decision is taken before the session's capability set
  is computed, so a `false` instance is absent from the parser-policy,
  frame-hook, reassembly, delivery, size-limit, and disconnect sets. It therefore
  forces neither framing nor a frame/message ceiling on either framer, observes
  no frame, and — because tunnel mode is chosen from the resulting parser-policy
  list — cannot pull a session off the raw tunnel path. A `true` instance keeps
  its configured priority and frame-chain position exactly as before. The same
  decision governs H1 `Upgrade` and H2/H3 Extended CONNECT. Session binding
  (`Plugin::bind_ws_session`) happens after admission, so a skipped instance is
  never bound at all.
* **UDP / DTLS.** The trigger is evaluated once per session by the
  `on_stream_connect` admission chain, against the flow's authoritative facts:
  proxy id and namespace, direct and policy client IP, listener port, transport
  protocol (`udp` / `dtls`), and the DTLS/TLS ClientHello SNI where the listener
  reads one. The resulting per-instance decisions live on the generation-owned
  session; the session's datagram-hook list is filtered from them once, at
  first-datagram admission, before the first hook runs and before the
  hook-ingress channel is allocated. Every later datagram is a traversal of an
  already-filtered list — no predicate is re-evaluated, no fact re-read, and
  nothing allocated, hashed, or locked per packet. Session expiry, client-tuple
  reuse, target/proxy reload, and generation replacement all build a new session
  through a fresh admission chain, so a decision can never leak to a new flow or
  a new plugin generation.

An instance whose protocols are **stream-only** (TCP / UDP / DTLS) may not carry
an HTTP-only predicate (`method`, `path`, `host`, `header`, `query`, `cookie`).
A datagram or byte stream has no request line, header block, query string, or
cookie jar, so the predicate would be a constant — silently "never runs", or
beneath `not` silently "always runs". Publication refuses it with the offending
field named rather than reinterpreting an absent HTTP concept as an empty string
or a broad match. On a plugin that also serves HTTP the same predicate stays
supported: it evaluates to `false` for the stream leg and normally for that
instance's HTTP requests.

### Terminal transaction logging

The `log` phase (13) is gated too. `log` / `log_with_mesh_key` receive only a
`TransactionSummary`, so the request-phase decisions are copied onto the summary
in an opaque, non-serialized, crate-constructed carrier — never through the
summary's plugin-writable `metadata` map, which a plugin could forge. Stamping
happens in the single terminal funnel every HTTP-family path reaches, so the
decision is preserved for buffered responses, streaming completion / drop /
cancel, early and synthetic rejects, auth and policy failures, backend errors and
timeouts, native gRPC including trailers-only, gRPC-Web, H1/H2/H3, the HBONE
relay, the WebSocket upgrade summary, mirror completion and timeout, and
delayed/deferred logging. A mirror entry is derived from the already-stamped
primary summary, so it inherits the decision that applied to its request and
cannot be re-admitted by mirror metadata or completion ordering.

The rule at the hook is: explicit `false` skips, explicit `true` runs, and a
**missing** carrier RUNS. Missing state must never become an accidental
suppression of a security or audit record, so the historical behavior is
preserved and the occurrence is counted instead (see "Observability" below).

The stream counterpart, `on_stream_disconnect`, is gated the same way through
`StreamTransactionSummary`.

### Phases outside the trigger boundary (fail-closed)

The **initial response-header policy** (`is_initial_response_header_policy` —
`security_headers`) is refused. Its
`apply_initial_response_header_policy` re-assertion runs from paths that hold no
`RequestContext`, including the gateway's own error/short-circuit header
assembly, and the names it declares are folded into a per-generation list the H3
cross-protocol bridge carries. Gating only the one call site that has a context
would leave the same instance owning the header on one response and not on the
next, so a trigger on such a plugin is rejected outright.

Fixed core request/response body ceilings are also refused. They are folded into
the per-proxy/protocol request view and enforced by collectors outside the
instance hook chain, so a false trigger could not remove them. The same rule
applies to contextless response-trailer declarations (`Names`,
`NamesAndPrefixes`, or `Unbounded`), which are folded per generation and applied
without asking the instance again. `RequestConditionalUnbounded` remains
supported because its per-request predicate is evaluated through the triggered
wrapper — except on a response route-header finalizer (the rules-free
`response_transformer` consumer with `apply_route_overrides: true`). Proxy core
selects that finalizer and applies the matched route override without consulting
a trigger, so a skipped instance would still see the override applied while its
request-conditional trailer policy stood down; such a trigger is refused.
[Plugins that cannot carry a trigger](plugins.md#plugins-that-cannot-carry-a-trigger)
names the built-in plugins these rules refuse.

An **authentication** plugin may not carry an identity predicate: `authenticate`
is the phase that establishes `consumer` / `external_identity` / `external_identity_authority` / `auth_method` / `spiffe_id`, so such a
trigger could only read another mechanism's committed identity and would make the
effective auth chain order-dependent. That composition is rejected at
publication, as is an identity predicate on a **stream-only** plugin (see
"Decide-once and phase safety" above). A non-identity trigger on an auth plugin
is supported: a false decision removes that instance from the effective auth
chain for the request. If every auth instance is skipped, the excluded request
is intentionally unauthenticated; if another instance applies, that instance's
ordinary credential requirement and `WWW-Authenticate` challenge remain in
force.

Three pieces of fail-safe request work stay **outside** the trigger boundary,
because gating them could only add disclosure, forgery, or credential
confusion, never remove work:

- **Credential-redaction discovery** (`mark_query_credentials_for_redaction`,
  `request_headers_to_redact`): a skipped auth instance still marks the query
  parameters and headers that carry its credentials, so a trigger never leaks
  a token into a log line.
- **Repeated query credential refusal**
  (`repeated_query_credential_rejection`): a skipped `key_auth`, `jwt_auth`,
  `jwks_auth`, or `oauth2_introspection` instance whose configured query
  credential name occurs in more than one `&` pair still refuses the request
  with its own `401` body before any mechanism runs, in either `auth_mode`,
  because its query names still reach the backend, where a first-wins reader
  could take a value Ferrum's last-wins map did not. The `WWW-Authenticate`
  challenge then lists only the applicable instances' mechanisms, or the
  generic `ferrum-edge` challenge when every auth instance is skipped or no
  applicable one advertises a challenge (see
  [Repeated query credentials](plugins.md#key_auth)).
- **Owned request-header sanitization** (`sanitize_owned_request_headers`):
  where `before_proxy` would have run, a skipped instance still removes the
  client copies of the request headers it owns as gateway assertions and
  installs nothing. Today that is every `claim_headers` / `output_claim_headers`
  destination of `jwks_auth`, `oauth2_introspection`, and `oidc_relying_party`,
  `opa` `decision_request_headers`, and `spiffe_identity`'s
  `x-ferrum-peer-spiffe-id` with `forward_identity`. A skipped instance keeps
  one of its names only as the current authorized value an admitted owner, of
  any of these plugins, set for this request (one shared typed per-request
  state, which a skipped instance never changes), never because of the value
  alone: a skipped `jwks_auth` sharing
  `X-Tenant` with an admitted OPA keeps OPA's value and drops every other
  copy. `mesh_authz` ext_authz `headersToUpstreamOnAllow` names follow
  Istio semantics instead: they are provider-owned only on a request the
  instance CUSTOM-checked, so a skipped instance does not touch them. The
  owned names are also on the route's request-trailer strip list (see
  [Backend Request Trailers](#backend-request-trailers)), which no trigger
  affects.

The authoritative check runs once more over the finalized outbound header
map, inside the backend-boundary header policy pass every H1/H2 and H3 ladder
runs after each `before_proxy` pass and after any finalized-egress header
overlay: on a route that owns asserted headers, each owned name survives only
as its CURRENT authorized value for the request (typed per-request state: the
latest admitted owner's install replaces, and its clear retires, any earlier
decision), as ONE entry under the exact name that owner wrote, and every other
copy or spelling is removed (an equal-valued `x_app_user` beside an installed
`x-app-user` too, since each spelling would reach the backend as its own field
line),
whatever any trigger decided or any later plugin wrote. The client's own
field lines for those names are then dropped from every pristine header
store — the dispatch body and the request context's retained wire view — so
the boundaries that rebuild a backend request from raw field lines (the
native-gRPC, HBONE, mesh-mTLS and Unix merges, the WebSocket handshake
collector, the secured-mesh retry replay and `request_mirror`) emit only the
approved value, once, instead of restoring the client's lines because their
joined form equals it. A request whose
outbound `content-type` became a gRPC-Web media type during a `before_proxy`
pass without the `grpc_web` translator having translated that request is
refused with `415` (a `grpc_web` instance configured on the route but declining
the request does not count); one set by an egress overlay is removed. A value
listing more than one media type counts as gRPC-Web here, since a backend may
resolve the singleton field to any member; a single media type counts when its
essence (`type/subtype`, ignoring parameters) is a gRPC-Web type, and its
parameter values are never inspected;
the ingress protocol guard already refuses a client request with repeated or
list-valued `Content-Type` with `400`.

Publication also refuses, as defence in depth, a configured request-header
write that would undo either guarantee: a `request_transformer` header rule or
`mesh_route_dispatch` `request_transform` whose destination is a header another
plugin on the route owns as a gateway assertion, and, on such a route without a
`grpc_web` translator, one that could set `content-type` to a gRPC-Web media
type.

The final pass is the last point a plugin's outbound map is judged; some
request fields are written after it by the gateway (per-attempt
`traceparent`, the remaining `grpc-timeout`, `early-data`, the WebSocket
handshake's gateway assertions, forwarding fields) or by a client library
(`Accept: */*` and `User-Agent` from reqwest, `Host` and framing from hyper,
the `Sec-WebSocket-*` handshake from tungstenite). Configuration admission
therefore requires every owned assertion destination (`claim_headers`,
`output_claim_headers`, OPA `decision_request_headers`, mesh
`outputClaimToHeaders`) to be an application-specific header and refuses every
standard HTTP request field (one shared list,
`proxy::headers::is_reserved_assertion_destination`), so an absent claim stays
absent on the wire.

`response_caching` has one configuration-specific restriction: its default
`add_cache_status_header: true` publishes named response-trailer ownership, a
contextless generation-wide capability, so that form cannot carry a trigger.
Set `add_cache_status_header: false` when a triggered cache instance is needed;
cache lookup, storage, invalidation, and the remaining response hooks stay gated
normally, but `X-Cache-Status` is then deliberately absent.

### Validation and bounds

Patterns are compiled once, at config load, admin write, and plugin-cache
publication — never per request. Rejected fail-closed: unknown fields, a node
with zero or multiple branches, a `match` leaf with zero or multiple predicates,
an empty `all`/`any`, `presence: absent` combined with `value`, a malformed or
oversized regex, a malformed CIDR, a field name that is not printable ASCII
without whitespace (including a padded one), a non-token header name, a zero
`listen_port`, and the composition rules above.

| Bound | Limit |
|---|---|
| predicate-tree depth | 8 |
| total nodes per trigger | 128 |
| entries per list | 64 |
| literal value length | 1024 bytes |
| field-name length | 256 bytes |
| regex source length | 512 bytes |
| compiled regex program | 64 KiB |
| regex lazy-DFA cache | 256 KiB |

Regexes are anchored and use the `regex` crate (no backreferences, no
lookaround), so matching is linear in input length.

### Observability

A skipped instance records exactly one bounded metadata pair,
`plugin_trigger.<plugin-config-id>.skipped = "true"`, which flows into the
transaction summary through the ordinary redacted-metadata path. Cardinality is
bounded by the configured instance count. No header, cookie, query value, claim,
token, or body byte is ever copied into it or logged.

The authenticated `GET /metrics/runtime` snapshot additionally carries three
**unlabeled** process-wide counters under `plugin_triggers`:

| Counter | Meaning |
|---|---|
| `skipped_terminal_log_hooks` | terminal `log` / `log_with_mesh_key` calls suppressed by an explicit false decision |
| `skipped_session_hooks` | WebSocket-session and UDP/DTLS-flow hook sets suppressed by an explicit false decision |
| `missing_decision_carriers` | contextless hooks that ran because no decision was carried (compatibility path) |

They have no labels at all: no trigger input, route, identity, header value,
plugin-controlled string, or secret can reach them.

`missing_decision_carriers` does not count instances whose decision is
undecided by design. A trigger that reads `consumer` or `auth_method` is never
decided at or before the authentication boundary: it does not gate stream
connections at all, and an HTTP request that ends at or before `authenticate`
(an authentication refusal, an early termination) never reaches its decision.
Such an instance's hooks still run on those paths, but the absent carrier is
not counted, so a sustained nonzero rate always means some summary or session
path is not stamping the carrier.

## Priority Bands

Within each lifecycle phase, plugins are sorted by **priority** (lower number runs first). Each plugin has a built-in priority constant, but this can be overridden per plugin-config via the `priority_override` field (0–10000). When two plugins share the same effective priority, the tie is broken deterministically by plugin name (ascending). Instances of the same plugin at the same priority run globals first, then proxy-scoped instances, then proxy-group instances, each in ascending plugin-config `id`. The complete order is therefore `(priority, plugin name, scope, id)`: it does not depend on database row order, file entry order, association order, or which reload path built the chain, and candidate admission validates exactly that order. No two built-in plugins share a default priority, so the tiebreak only applies under `priority_override`, to custom plugins, or to multiple instances of one plugin. Use `priority_override` when a different relative order is required.

Multiple instances of the same plugin type are supported on a single proxy (e.g., two `http_logging` instances for different log destinations). When merging global, proxy-scoped, and proxy-group-scoped plugins, a scoped plugin replaces only the **global** plugin of the same name — other scoped instances of the same type are preserved. See [Plugin Scope](plugins.md#plugin-scope-merging) for the full merging rules and examples.

**Exception — `api_chargeback`:** merge still preserves scoped same-name instances, but admission then rejects any proxy whose effective list retains more than one `api_chargeback`. The shared `/charges` registry has no instance/ledger dimension, so multiple hooks would double-count one client transaction. Shared render/cleanup tunables must also agree across every enabled instance in the process. See [api_chargeback](plugins.md#api_chargeback).

Priority bands are spaced with gaps so future plugins can slot in without renumbering:

| Band | Priority Range | Purpose | Examples |
|------|---------------|---------|----------|
| **Early** | 0–949 | Matched-request tracing, IDs, preflight, and short-circuiting before auth | `otel_tracing` (25), `cors` (100), `ip_restriction` (150) |
| **AuthN** | 950–1999 | Authentication / identity verification | `mtls_auth` (950), `jwks_auth` (1000), `key_auth` (1200) |
| **Admission** | 2000–2999 | Authorization, validation, and request admission control | `access_control` (2000), `rate_limiting` (2900), `mesh_route_dispatch` (2995) |
| **Transform** | 3000–3999 | Request shaping and response buffering decisions | `request_transformer` (3000), `request_deduplication` (3010), `response_caching` (3500) |
| **Response** | 4000–4999 | Response transformation, compression, security headers, and AI accounting | `response_transformer` (4000), `compression` (4050), `ai_federation` (4060) |
| **Custom** | 5000 | Default for unrecognized/custom plugins | _(future plugins)_ |
| **Logging** | 9000–9999 | Observability and frame logging | `stdout_logging` (9000), `http_logging` (9100), `prometheus_metrics` (9300) |

Every built-in plugin and its priority is listed in [Complete Execution Order](#complete-execution-order).

`soap_ws_security` keeps AuthN-band priority 1500. A configuration that establishes a principal (`username_token`, `x509_signature`, or `saml`) is an auth plugin: it opts into `requires_request_body_before_authenticate` and validates the SOAP message in the `authenticate` phase, publishing the SOAP principal as an external `authenticated_identity` so `access_control` (2000, through `allow_authenticated_identity`) and identity-keyed `rate_limiting` (2900) evaluate the SOAP principal rather than the source IP. It never sets `identified_consumer`: a same-named Consumer is not bound (issue #6082), so Consumer ACL groups and Consumer-specific policy do not apply. A timestamp-only configuration establishes no principal, is not an auth plugin, and keeps validating in `before_proxy` after request-body buffering — the two phases are selected by configuration and never both run. The identity-establishing form additionally runs `on_final_request_body` before backend dispatch to refuse a message whose bytes changed after validation; the timestamp-only form authenticates nobody and claims no integrity over the Body, so it does not bind the representation and stays composable with request-body transformers. The opt-in `username_token.remove_credential` policy is the one configuration that also declares `modifies_request_body`: it deletes the verified `wsse:UsernameToken` in `transform_request_body`, and the representation it binds is the sanitized message, so its own removal is admitted while every other post-validation mutation still fails closed. Composition admission requires an identity-establishing instance to be the proxy's sole authentication mechanism in both auth modes (each mode stops after the first successful identity, while their rejection behavior also cannot preserve multiple mandatory message gates) and rejects it alongside `compression` with `decompress_request` (authentication precedes body normalization).

`serverless_function` runs in the finalized-request-egress phase, not `before_proxy` (advisory `GHSA-4vr5-4wm3-x5xv`). With `forward_body: true` it receives the exact lossless **backend-visible** representation: request-body transforms have run and every final request-policy hook has accepted those bytes. It may therefore share a protocol chain with a body transformer. The capability-based refusal still applies — covering body transformers and final request-body policy plugins — to registered custom plugins that declare `egresses_request_body_before_finalization()`. Candidate admission derives the built-in serverless protocol, effective priority, `mode`, and `forward_body` capabilities without constructing its environment-bound HTTP/AWS client, and derives static protocol/`enforces_finalized_request_policy()` metadata for expensive final validators (`waf`, `openapi_validator`, `body_validator`, `request_size_limiting`, `ai_tool_governor`, `ai_semantic_firewall`) without compiling their rule sets, so a CP can validate composition without requiring credentials or schema packs that intentionally exist only on DPs. Runtime cache construction still resolves and validates those node-local values as a fail-closed backstop. Ferrum does not allow an external decision to govern bytes different from those ultimately dispatched. Non-identity encoded bodies fail closed before function egress. When a terminate-mode instance shares a protocol chain with `request_deduplication`, every deduplication instance must have a strictly lower effective priority so retry ownership exists before the function can execute; candidate admission and cache construction reject equal or reversed ordering. Deduplication runs after request-transformer header/query rules and built-in route dispatch so its fingerprint observes their effective output. Every same-protocol header/query/destination mutator must run before deduplication, including under priority overrides; a deferred request-body rewrite is likewise rejected when it cannot be fully observed during the earlier normalization phase.

`mcp_gateway` sits at priority 2992: generic admission/auth/body validation runs first, then MCP JSON-RPC metadata is extracted and aggregate-router calls can set `RequestContext.route_override_*` before final route-dispatch plugins and request transformers. It is HTTP-only and does not implement generic auth, rate limiting, retry, timeout, tracing, WAF, DLP, or semantic safety behavior; those remain separate Ferrum plugins that can consume emitted `mcp.*` metadata. Because body transforms such as `request_transformer` (3000) run after it, aggregate admission is re-decided in `on_final_request_body` over the exact backend-visible body: a changed method, destination, tool/prompt name, resource URI, or arguments is refused before egress, and only the gateway's own recorded public→upstream rewrite is admissible. Per-consumer tool grants (`policy.tools.*.allowed_groups` / `denied_groups`) read the `acl_groups` of the Consumer the authentication phase (priority < 2000) resolved for the current request, filter `tools/list`, gate `tools/call` in `before_proxy`, and are re-decided in that same final request-body hook after the admission re-check, so a later plugin that swaps or clears the identified Consumer cannot carry an ungranted call upstream.

The plugin is also active on two response phases, which is where result policy and MCP Streamable HTTP response placement are decided. `after_proxy` refuses a `tools/call` whose response headers cannot yield a bounded, inspectable JSON representation for `validation.validate_tool_results` (not JSON, encoded, or without a `Content-Length` within `validation.max_upstream_response_bytes`); `on_final_response_body` runs the authoritative fail-closed body enforcement and then delivers a request that was routed upstream as the POST's own `text/event-stream` response, carrying exactly the governed bytes an inline JSON answer would have carried. Both act only on requests the same `mcp_gateway` instance admitted in `before_proxy`, so instances with disjoint `endpoint.path` scopes on one proxy never apply their response policies to each other's traffic.

An OpenAPI bridge `tools/call` (a `servers.*.openapi` server) is admitted by the same `before_proxy` catalog, policy, grant, and argument decisions, then leaves `before_proxy` bound for the proxy's OWN backend: `mcp_gateway` sets only a non-absolute `route_override_path`, the outbound query, the bridged headers, and the private `RequestContext::backend_method_override`, which the H1/H2 and native H3 ladders read once after every `before_proxy` pass (retry eligibility included; `ctx.method` keeps the client's `POST`). `transform_request_body` replaces the JSON-RPC envelope with the REST body, and `on_final_request_body` re-decides the recorded method, path, query, and body. On the response side `after_proxy` records the backend status and answers head-only cases, and `normalize_response_body` (phase 8) converts the buffered REST response into the JSON-RPC tool result and selects HTTP `200` through `RequestContext::normalized_response_status` — a status a normalizer may choose only for the replacement it installed — so response guards, transforms, and the authoritative final client-visible policies all decide over the representation the client receives.

The AI governance plugins that recognize MCP `tools/call` (issue #5908) all run before `mcp_gateway`, so they see the client's JSON-RPC body with its public tool names and arguments: `ai_transcript_audit` (2740) stages an audit candidate, `rate_limiting` with `mcp_tool_calls` (2900) charges one unit per `tools/call` in `before_proxy` (an encoded body is refused there or, under a label that does not declare JSON, charged in `on_final_request_body` if the request gets that far) — not in `on_request_received` / `authorize`, since it needs the buffered body — and `ai_prompt_shield` with `scan_fields: mcp_arguments` (2925) and `ai_tool_governor` with `inspect.mcp_tool_calls` (2978) screen the arguments. A successful shield redaction rewrites the buffered body views (`request_body_bytes` and the `request_body` metadata) in `before_proxy`, so `mcp_gateway` admits the redacted arguments; the shield's `transform_request_body` runs before the gateway's and applies the same redaction to the wire body, so the gateway forwards exactly the admitted arguments, and its final-body check still refuses any later plugin's argument mutation. These priorities therefore matter: the shield must precede gateway admission, while subsequent body transforms remain subject to the gateway's exact admission check. A refusal from any of the admission controls never reaches the gateway. The audit reads each call's outcome from the final client-visible response, after `mcp_gateway`'s `normalize_response_body` converted an OpenAPI bridge response into its `tools/call` result.

`a2a_gateway` sits at priority 2993: it runs after MCP handling and before final mesh route dispatch. It observes HTTP JSON-RPC, HTTP+JSON/REST, and gRPC A2A methods, applies optional method policy, rewrites HTTP and unary gRPC Agent Card responses, and emits `a2a.*` metadata. It preserves SSE and non-card gRPC streaming and does not own A2A task state.

JSON-RPC method policy is re-decided in `on_final_request_body`, over the exact representation the backend will receive, so a later body transformer cannot rewrite the `method` member after the arrival-time decision admitted the request. Agent Card production is a declared bounded response producer on both bindings. It normally runs in the semantic transform stage; when `grpc_web` is also configured, the unary gRPC card is instead rewritten in the earlier `normalize_response_body` phase, because the translator re-frames the body in that same transform stage at a lower priority and the card would otherwise be handed to the rewriter already carrying a gRPC-Web trailer frame.

`mesh_route_dispatch` intentionally sits at priority 2995: authentication, `mesh_authz`, and rate limiting evaluate the original public proxy identity, then route overrides apply before request transformers, mirror/serverless/caching plugins, and backend dispatch. For node-waypoint Service egress with scoped mesh policies, `mesh_authz` stamps the authorized Service upstream and `mesh_route_dispatch` rejects any matching rule that would rewrite that request to a different upstream or direct backend. When multiple instances are attached to the same proxy, each matching instance replaces the complete override destination and route-local timeout/retry policy from earlier instances; a non-matching later instance leaves any earlier match in place. Per-rule `backend_tls` is only valid for direct `backend_host`/`backend_port` destinations; `upstream_id` destinations use TLS from the referenced `Upstream`. For WebSockets, the override selects only the upgrade handshake backend; the upgraded connection is pinned to that backend and frame hooks do not re-route individual frames. HBONE CONNECT traffic flows through the standard `before_proxy` chain before the HBONE relay consumes route overrides; inner H2 frames are not re-classified per stream.

`reject_unmatched` is evaluated across all attached `mesh_route_dispatch`
instances: a local miss never short-circuits a later instance, and the request
returns 404 only after every instance has run, fail-closed behavior was requested,
and no instance matched or earlier route override exists.
All attached instances must remain a contiguous priority block so this
finalization runs before later short-circuit plugins. Cache construction rejects
priority overrides that interleave another plugin between dispatch instances.

When a `mesh_route_dispatch` rule matches on query params, the predicate reads the shared canonical query view rather than the lossy single-value `ctx.query_params` map. Every frontend (HTTP/1.1, HTTP/2, and HTTP/3) materializes that map percent-decoded, so other plugins on the proxy see the same values regardless of protocol or of which plugins are configured (issue #6580).

Matched VirtualService `headers.request` / `headers.response` transforms are published onto `RequestContext` as shared route-override lists. Every enabled `request_transformer` / `response_transformer` instance applies only its **static** header rules in configured (stable or priority-overridden) order. Proxy core then applies each matched route list **exactly once** after the last eligible enabled transformer in that chain — the authoritative route-header final phase — so a later static add/update/remove/rename cannot recreate or overwrite a field the matched route removed or set (GHSA-3xxr-xhhj-9962). The request list's boundary is the LATER of that consumer and the last `mesh_route_dispatch` instance, so a consumer a priority override places ahead of the dispatcher cannot finalize an empty slot and drop the list the dispatcher publishes afterwards. A disabled RTDS transformer instance is not eligible and neither consumes nor suppresses the shared list. The same finalization runs on ordinary H1/H2/H3 responses, synthetic/rejection `after_proxy` paths, header-capability simulation, and deadline provenance rebuilds. Query and body transform ordering is unchanged. When the chain has no eligible consumer, the published list remains unused (the VirtualService translator auto-emits an `apply_route_overrides` consumer when route header transforms are configured); a chain whose dispatch rules carry route transforms but that has no configured transformer for that direction at all is refused at plugin-cache construction and admin admission. That translator-owned empty consumer composes with a same-name global transformer, preserving global static rules before the matched route list is finalized; ordinary operator-authored proxy-scoped transformers retain the normal proxy-overrides-global behavior.

A `mesh_route_dispatch` rule may also carry a per-rule `fault` action (`{delay, abort}`) that runs as soon as the rule matches and BEFORE any route override is applied. The fault uses the shared `FaultRoller` (`src/plugins/utils/fault_roll.rs`) so a static-percentage rule uses the same 64-bit threshold math as the proxy-scoped `fault_injection` plugin. When delay and abort both trigger, the delay runs first; the abort then short-circuits dispatch and the route override is skipped. An earlier proxy-scoped fault marks the request so the route-local surface does not stack; a route-local fault writes a private source marker so a priority-overridden later proxy-scoped fault also no-ops. Ordinary sibling `fault_injection` instances do not suppress one another: each independently decides until an abort short-circuits the chain.

## Complete Execution Order

Given all built-in plugins enabled, the execution order is:

| # | Plugin | Priority | Active Phases |
|---|--------|----------|---------------|
| 1 | `otel_tracing` | 25 | on_request_received, on_stream_connect, before_proxy, after_proxy, apply_websocket_handshake_response_headers, log, on_stream_disconnect, on_ws_disconnect |
| 2 | `correlation_id` | 50 | on_request_received, before_proxy, after_proxy, apply_websocket_handshake_response_headers, on_stream_connect |
| 3 | `cors` | 100 | on_request_received, after_proxy |
| 4 | `request_termination` | 125 | on_request_received |
| 5 | `mesh_outbound_registry` | 130 | on_request_received |
| 6 | `ip_restriction` | 150 | on_request_received, on_stream_connect |
| 7 | `geo_restriction` | 175 | on_request_received, on_stream_connect |
| 8 | `bot_detection` | 200 | on_request_received |
| 9 | `spec_expose` | 210 | on_request_received, after_proxy |
| 10 | `sse` | 250 | on_request_received, before_proxy, after_proxy, transform_response_body, response_stream_inspector |
| 11 | `grpc_web` | 260 | on_request_received, before_proxy, transform_request_body, on_final_request_body, after_proxy, transform_response_body |
| 12 | `grpc_method_router` | 275 | on_request_received, on_backend_path_resolved |
| 13 | `spiffe_identity` | 940 | on_request_received, before_proxy, on_stream_connect |
| 14 | `mtls_auth` | 950 | authenticate, on_stream_connect |
| 15 | `jwks_auth` | 1000 | authenticate, before_proxy |
| 16 | `oauth2_introspection` | 1050 | authenticate, before_proxy |
| 17 | `oidc_relying_party` | 1075 | on_request_received, authenticate, before_proxy, after_proxy, apply_websocket_handshake_response_headers |
| 18 | `jwt_auth` | 1100 | authenticate, before_proxy |
| 19 | `key_auth` | 1200 | authenticate, before_proxy |
| 20 | `ldap_auth` | 1250 | authenticate, before_proxy |
| 21 | `basic_auth` | 1300 | authenticate, before_proxy |
| 22 | `hmac_auth` | 1400 | authenticate |
| 23 | `soap_ws_security` | 1500 | authenticate, before_proxy, transform_request_body, on_final_request_body |
| 24 | `access_control` | 2000 | authorize, on_stream_connect |
| 25 | `tcp_connection_throttle` | 2050 | on_stream_connect (opaque connection permit releases on rejection/teardown) |
| 26 | `mesh_authz` | 2075 | authorize, before_proxy, after_proxy, apply_websocket_handshake_response_headers, on_stream_connect |
| 27 | `opa` | 2080 | authorize |
| 28 | `adaptive_concurrency` | 2090 | backend_admission |
| 29 | `ai_transcript_audit` | 2740 | before_proxy, on_backend_path_resolved, on_final_request_body, after_proxy, on_final_response_body, on_response_committed, on_response_stream_selected, response_stream_inspector, on_response_stream_terminated, log |
| 30 | `request_size_limiting` | 2800 | on_request_received, before_proxy, on_final_request_body |
| 31 | `ws_message_size_limiting` | 2810 | parser-level frame/message limits |
| 32 | `graphql` | 2850 | before_proxy, on_final_request_body |
| 33 | `rate_limiting` | 2900 | on_request_received (IP mode), authorize (consumer mode), before_proxy, on_final_request_body, after_proxy, apply_websocket_handshake_response_headers, on_stream_connect |
| 34 | `ws_rate_limiting` | 2910 | on_ws_frame, on_ws_reassembly_frames, on_ws_disconnect |
| 35 | `udp_rate_limiting` | 2915 | on_udp_datagram |
| 36 | `ai_prompt_shield` | 2925 | before_proxy, transform_request_body, on_final_request_body |
| 37 | `waf` | 2930 | authorize, on_final_request_body, after_proxy, finalize_client_visible_response_body, finalize_client_visible_response_headers, on_ws_frame, on_stream_connect, on_udp_datagram |
| 38 | `fault_injection` | 2940 | before_proxy, on_stream_connect, on_udp_datagram |
| 39 | `body_validator` | 2950 | before_proxy, on_final_request_body, after_proxy, finalize_client_visible_response_body |
| 40 | `openapi_validator` | 2960 | validate_client_request_body_contract, before_proxy, on_final_request_body, after_proxy, on_final_response_body |
| 41 | `ai_semantic_firewall` | 2968 | before_proxy, on_final_request_body, on_response_body, on_final_response_body, response_stream_inspector, on_response_stream_terminated |
| 42 | `ai_request_guard` | 2975 | before_proxy, transform_request_body, on_final_request_body |
| 43 | `ai_tool_governor` | 2978 | before_proxy, on_final_request_body, on_response_body, transform_response_body, on_final_response_body, response_stream_inspector, on_response_stream_terminated |
| 44 | `ai_stream_router` | 2984 | before_proxy, transform_request_body, enforce_final_backend_header_policy, on_final_request_body, normalize_response_body, after_proxy, response_stream_inspector |
| 45 | `mcp_gateway` | 2992 | before_proxy, transform_request_body, enforce_final_backend_header_policy, on_final_request_body, normalize_response_body, transform_response_body, after_proxy, on_final_response_body |
| 46 | `a2a_gateway` | 2993 | before_proxy, on_backend_path_resolved, on_final_request_body, after_proxy, normalize_response_body, on_response_body, transform_response_body, on_final_response_body, response_stream_inspector, on_response_stream_terminated |
| 47 | `mesh_route_dispatch` | 2995 | before_proxy |
| 48 | `request_transformer` | 3000 | before_proxy, transform_request_body_with_context, on_final_request_body_with_context |
| 49 | `request_deduplication` | 3010 | before_proxy, on_final_response_body, on_response_stream_terminated, on_response_committed |
| 50 | `serverless_function` | 3025 | finalized request egress |
| 51 | `response_mock` | 3030 | before_proxy |
| 52 | `grpc_deadline` | 3050 | receipt-time deadline preflight, before_proxy |
| 53 | `load_testing` | 3070 | before_proxy |
| 54 | `request_mirror` | 3075 | authorize (pre-buffer mirror admission; never rejects), finalized request egress |
| 55 | `response_size_limiting` | 3490 | after_proxy, on_final_response_body |
| 56 | `response_caching` | 3500 | before_proxy, after_proxy, on_final_response_headers, on_final_response_body |
| 57 | `response_transformer` | 4000 | after_proxy, transform_response_body, finalize_client_visible_response_body |
| 58 | `compression` | 4050 | normalize_buffered_request_body_before_before_proxy, before_proxy, after_proxy, transform_request_body_with_context, transform_response_body_with_context |
| 59 | `ai_prompt_compressor` | 4055 | before_proxy, transform_request_body_with_context, on_final_request_body_with_context |
| 60 | `ai_semantic_cache` | 4057 | on_final_request_body_with_context, after_proxy, on_final_response_body, on_response_committed |
| 61 | `ai_federation` | 4060 | before_proxy, transform_request_body_with_context, finalized request egress, enforce_final_backend_header_policy, on_final_request_body_with_context, origin response-header boundary, after_proxy, response_stream_inspector, on_response_stream_terminated (HTTP only) |
| 62 | `ai_token_metrics` | 4070 | on_response_body, response_stream_inspector, on_response_stream_terminated |
| 63 | `ai_response_guard` | 4075 | after_proxy, on_response_body, transform_response_body, finalize_client_visible_response_body |
| 64 | `security_headers` | 4080 | after_proxy, initial response-header boundary |
| 65 | `ai_rate_limiter` | 4200 | before_proxy, on_final_request_body_with_context, after_proxy, on_response_body, response_stream_inspector, on_response_stream_terminated |
| 66 | `stdout_logging` | 9000 | log, on_stream_disconnect, on_ws_disconnect |
| 67 | `ws_frame_logging` | 9050 | on_ws_policy_close, prepare_ws_frame_delivery, emit_ws_frame_delivery, on_ws_disconnect |
| 68 | `statsd_logging` | 9075 | log, on_stream_disconnect, on_ws_disconnect |
| 69 | `http_logging` | 9100 | log, on_stream_disconnect, on_ws_disconnect |
| 70 | `tcp_logging` | 9125 | log, on_stream_disconnect, on_ws_disconnect |
| 71 | `kafka_logging` | 9150 | log, on_stream_disconnect, on_ws_disconnect |
| 72 | `loki_logging` | 9155 | log, on_stream_disconnect, on_ws_disconnect |
| 73 | `udp_logging` | 9160 | log, on_stream_disconnect, on_ws_disconnect |
| 74 | `ws_logging` | 9175 | log, on_stream_disconnect, on_ws_disconnect |
| 75 | `transaction_debugger` | 9200 | on_request_received, before_proxy, on_final_request_body, after_proxy, on_final_response_body, log, on_stream_disconnect, on_ws_disconnect |
| 76 | `proxy_alerts` | 9250 | log, on_stream_disconnect, on_ws_disconnect |
| 77 | `prometheus_metrics` | 9300 | on_request_received, on_stream_connect, log, on_stream_disconnect, on_ws_disconnect |
| 78 | `api_chargeback` | 9350 | log, on_stream_disconnect, on_ws_disconnect |
| 79 | `api_chargeback_sink` | 9351 | log, on_stream_disconnect, on_ws_disconnect |
| 80 | `workload_metrics` | 9360 | on_request_received, before_proxy, after_proxy, log, on_stream_connect, on_stream_disconnect |
| 81 | `__mesh_bpf_metrics` | 9365 | (no lifecycle hooks; passive Prometheus surface populated by the BPF SOCK_OPS event consumer) |
| 82 | `transaction_log_schema` | 9999 | (config-only; no lifecycle hooks — priority retained for schema-registration inventory/order) |

### Config-only and reserved inventory rows

- `transaction_log_schema` (9999) is listed so the published inventory stays set-equal
  with the built-in registry. Cache rebuild still constructs it first (ahead of every
  other plugin) so named schemas exist before loggers resolve `schema_ref`; the
  priority value itself is not used for request-phase ordering because the instance
  is discarded after registry staging.
- `__mesh_bpf_metrics` (9365) is reserved for NodeWaypoint mesh auto-injection. It is
  a passive Prometheus surface fed by the BPF event consumer and intentionally
  overrides no lifecycle hooks.


## Why This Order Matters

### Response caching runs after response size limiting (3490 -> 3500)

`response_size_limiting` gets the first chance to reject oversized backend payloads before anything is written into cache. `response_caching` then records the surviving final representation in `on_final_response_body`, after all response-body transforms have completed.

That ordering has a few practical effects:
- Cache entries include the final client-visible body and headers, not the raw backend response.
- A later `HIT`/`REVALIDATED` synthetic replay marks a private finalized-response capability so ordinary presentation transforms (including `response_transformer` body and header sequences) are not applied a second time, while inspectors, final-body validators, and reject-path observability hooks still run over the replayed bytes.
- Backend `Vary` headers are respected when building the cache key, so variants such as `Accept-Encoding: gzip` stay isolated from uncompressed responses.
- Fresh cached validators (`ETag`, `Last-Modified`) can satisfy conditional requests at the edge with a `304 Not Modified` response.
- The `compression` plugin (4050) generates gzip/brotli (or opt-in zstd) responses at the gateway during the response-body transform phase. `response_caching` stores the final encoded representation in `on_final_response_body` (which runs after all response-body transforms), so cache entries contain the gateway-compressed bytes and `Content-Encoding` header — not the uncompressed backend response. A cache `HIT` replays those stored bytes and headers directly from `response_caching::before_proxy` (3500), short-circuiting before `compression::before_proxy` (4050) runs, so no second compression pass occurs and compression-setting changes do not rewrite existing entries. `max_entry_size_bytes` compares the encoded body length; `max_total_size_bytes` and per-entry accounting use the stored entry's approximate footprint, including that body and its headers. The `body_validator` plugin separately decompresses gzip-compressed gRPC frames for protobuf validation — this is internal to the validation path and does not affect the forwarded body.

### OTel tracing runs first (priority 25)

OpenTelemetry tracing runs at priority 25 — the earliest of any plugin — so it can capture trace context before any other plugin runs. This ensures accurate timing: the gateway span's start time reflects the true moment the request was received, not the time after CORS/auth/etc. have executed. The `before_proxy` phase injects traceparent into backend requests, `after_proxy` echoes it to clients, and `log` exports the completed span to the OTLP collector.

### CORS runs next (priority 100)

Browser preflight (`OPTIONS`) requests must be answered before authentication. If an auth plugin ran first, it would reject the preflight with `401` and the browser would never complete the CORS handshake. CORS at priority 100 ensures preflight responses are returned immediately.

When a proxy has multiple CORS instances, the cache keeps their equal-priority
order stable, evaluates the whole contiguous CORS chain, and inserts one
internal finalizer after it. Actual requests compose origin, credentials, and
exposed-header policy; method/header lists and max age are preflight-only and
are not evaluated on actual traffic. Preflights additionally intersect the
requested-method/header policy and use the shortest max age, so an earlier
approval cannot bypass a later restriction. A priority override that places a
different HTTP/gRPC-capable plugin between CORS instances is rejected during
cache construction; non-overlapping stream-only plugins are ignored because
protocol filtering removes them from the CORS chain. This preserves the
phase-1 short-circuit boundary on H1, H2, H3, and the gRPC-Web request-policy
chain.

### Request termination runs immediately after CORS (priority 125)

`request_termination` short-circuits before authentication, but runs after CORS so maintenance and mock responses do not break browser preflight. That keeps browser clients functional while preserving the low-cost fast path for intentionally terminated requests.

### Mesh outbound registry runs before network gates (priority 130)

`mesh_outbound_registry` rejects unknown HTTP-family destinations for mesh `REGISTRY_ONLY` outbound policy before authentication, authorization, and backend dispatch. It runs after `request_termination` so deliberate maintenance/mock responses still win, and before IP/geo/bot gates so denied egress attempts are measured as mesh policy rejections instead of disappearing into later admission checks. The plugin is auto-injected only for topologies with an outbound capture listener unless operators configure it directly as a Host allowlist.

### Spec expose runs after IP restriction and bot detection (priority 210)

`spec_expose` intercepts `GET` and `HEAD` at the canonical `{listen_path}/specz` resource and returns the API specification without proxying. `HEAD` retains the GET representation until response-body transforms and guards establish the final status and headers, then the reject-path `after_proxy` hook suppresses the wire body after synthetic body policy. It runs at priority 210 — after IP restriction (150) and bot detection (200) so blocked IPs and bots cannot access spec endpoints, but before all authentication plugins (950+). This makes the `/specz` endpoint unauthenticated by design, allowing legitimate API consumers to discover contracts without credentials while still enforcing network-level security policies. Route-level `allowed_methods` admission still runs before the plugin.

### Authentication before authorization (1000s before 2000s)

Authentication plugins identify *who* the caller is (setting `ctx.identified_consumer` and/or `ctx.authenticated_identity`). Authorization plugins like `access_control` and `opa` then decide *whether* that identity is allowed — by consumer username, ACL group membership, or external policy. Running auth first is required — authorization checks are meaningless without a verified identity.

When `opa.include_body` is enabled, the request body is collected after the
authentication phase succeeds and before authorization callbacks run. This
keeps unauthenticated requests eligible for an immediate `401` without body
collection while still making the bounded body available to OPA's `authorize`
callback on HTTP/1.1, HTTP/2, and HTTP/3.

After all plugin phases complete, the gateway injects `X-Consumer-Username` (and `X-Consumer-Custom-Id` when set) only for a mapped Consumer. Unmapped external identities use the gateway-owned `X-Authenticated-Identity` header. The whole `x-consumer-*` request-header namespace and `x-authenticated-identity` are gateway-owned: client-supplied values are dropped when headers are materialized, before any plugin runs, and plugin-authored values are scrubbed from the outbound map before verified identity assertions are written back, on every protocol path.

### Rate limiting runs after auth (priority 2900)

Rate limiting sits late in the Admission band (priority 2900) so it can enforce limits by **authenticated identity**, not just by IP address. When `limit_by: "consumer"`, the plugin keys a mapped Consumer by username and an unmapped external `ctx.authenticated_identity` by a separate realm-scoped key; those values only exist after the authenticate phase. When `limit_by: "spiffe_identity"`, the plugin uses `ctx.peer_spiffe_id`, populated earlier by the `spiffe_identity` plugin.

**Dual-phase behavior:**
- `limit_by: "ip"` — enforces IP-based limits in `on_request_received` (phase 1, before auth). This protects auth endpoints from brute-force attacks.
- `limit_by: "consumer"` — enforces identity-based limits in `authorize` (phase 3, after auth). Keys a mapped Consumer as `consumer:<username>` and an unmapped external `authenticated_identity` as `external:<mechanism>:<authority>:<identity>` (the two never share a counter), and falls back to IP-based keying only when no authenticated identity exists. `scope: "consumers"` rules match mapped Consumer usernames only. `limits` must include one `scope: "default"` rule for generic consumers/IP fallback, and may include `scope: "consumers"` rules that share a configured limit/window template across named identities. Each effective identity has its own counter; the configured window is not a pooled budget.
- `limit_by: "spiffe_identity"` — enforces SPIFFE-based limits in `authorize` (phase 3, after `spiffe_identity`). Uses the peer SPIFFE URI and falls back to IP-based keying when no SPIFFE identity exists. The shorter alias `spiffe` is accepted.

**Header exposure** (`expose_headers: true`): When enabled, the plugin injects `x-ratelimit-limit`, `x-ratelimit-remaining`, and `x-ratelimit-window` headers on both upstream requests (`before_proxy`) and downstream responses (`after_proxy`). This lets backends and clients see current rate-limit state without additional lookups. Disabled by default so gateway admins control whether limit details are exposed. The limiter key/identity is deliberately never injected as a header: for `limit_by: "consumer"`/`"spiffe_identity"` it would disclose the gateway's internal notion of the caller identity (consumer username) or the peer workload SVID to the downstream client.

**Redis mode** (`sync_mode: "redis"`): rate-limit counter plugins support only `local` and `redis` storage; database-backed counters are intentionally unsupported. `rate_limiting`, `ai_rate_limiter`, `graphql`, `grpc_method_router`, and `udp_rate_limiting` use Redis for coordinated counters across multiple gateway instances. `ws_rate_limiting` also supports Redis; in its default `limit_by: connection` mode only to externalize its per-connection counters: because WebSocket connection IDs are process-local, it namespaces keys per gateway instance to avoid cross-instance collisions rather than sharing a portable connection budget across reconnects. Its aggregate `limit_by` budgets (`consumer`, `ip`, `service`) are keyed by that identity and coordinated across replicas. When Redis is unavailable, behavior is governed by `redis_failure_policy`, which defaults to `local_fallback` for `rate_limiting`: the plugin enforces the configured quota independently in each pod's memory during an outage and switches back when connectivity is restored. Explicit `fail_closed` returns `503` while centralized enforcement is unavailable. The other five rate-limit plugins retain the `fail_closed` default and require explicit `local_fallback` for per-process budgets. `request_deduplication` expresses the same choice through its own `on_redis_unavailable` field (also fail-closed by default) and does not accept `redis_failure_policy`; `ai_semantic_cache` keeps automatic local fallback because a cache miss carries no enforcement consequence. The shared client reconnects in the background under either policy. Redis Cluster is not supported and is screened rather than assumed: the client runs `INFO CLUSTER` on every newly established connection and reacts to `MOVED`/`ASK`/`CROSSSLOT`/`CLUSTERDOWN`/`TRYAGAIN`; a proven Cluster endpoint is refused terminally for the life of the client. HTTP/GraphQL/gRPC quota admission is charge-then-compensate: one atomic `MULTI`/`EXEC` charges every configured window on the 16-sub-bucket trailing-window ladder (bounded `GETRANGE` reads of the older sub-buckets, `INCR` + `EXPIRE` of the sub-bucket the request lands in, and one `TIME` so sub-buckets follow the Redis server clock) so the decision is tied to that increment rather than to a stale read, and any refusal issues one compensating atomic `MULTI`/`EXEC` (`DECR` + `EXPIRE`) over every window it charged, so a refused request leaves no lasting charge on any window and a tighter window's refusal never consumes a looser window's budget. Between the two transactions the transient charge is visible to a concurrent request for the same identity, which can refuse slightly early under contention but never over-admits. The Redis backend uses native RESP protocol commands (no Lua scripts), so it works with Redis, Valkey, DragonflyDB, KeyDB, or Garnet, provided the store implements `MULTI`/`EXEC` and `TIME`: the request-quota plugins (`rate_limiting`, `graphql`, `grpc_method_router`) require `TIME` (see the Redis ACL requirement under [`rate_limiting`](plugins.md#rate_limiting)).

### OpenAPI client validation precedes before_proxy (priority 2960)

`openapi_validator` decides a matched client request contract before `body_validator` runs its `before_proxy` request checks. Priorities 2950 and 2960 order hooks within a lifecycle phase; they do not reorder distinct phases. OpenAPI response validation runs in `on_final_response_body`, while unknown-operation admission and backend-request fallback retain the phases described below. Declared request parameters (path / query / header / cookie) are validated in `before_proxy` at priority 2960, together with unknown-operation admission and before `request_transformer` (3000) can rewrite them; they are read from the canonical path, the client's raw query string, and the pristine wire header block, so no earlier `before_proxy` hook (whatever its `priority_override`) can add, rewrite, or strip one.

That ordering is enforced by a dedicated lifecycle phase, not by priority alone. The imported OpenAPI **request** contract is decided in `validate_client_request_body_contract`, which the proxy runs on the prebuffered original client body after gateway-owned normalization (bounded `Content-Encoding` decoding) and **before any `before_proxy` hook or `transform_request_body` transformer**. A configured transform therefore cannot add a schema-required property, coerce an invalid type, rename a field, or delete an `additionalProperties: false` violation and have the result accepted as if the client had sent it (`GHSA-896v-jx23-9g6p`). The phase is read-only: it admits or rejects, it never rewrites the body or headers.

`on_final_request_body` remains the **backend** contract phase, retained as the fallback when this validator did not select over the pristine client view but does select over the effective backend-visible view, because an operation match or bypass state only materializes after a `before_proxy` route override or request header/target rewrite. Unknown-operation admission (`fail_on_unknown_operation`) is rejected in `before_proxy` rather than deferred to this fallback; the client phase deliberately leaves unmatched operations undecided so that rejection is not reordered ahead of unrelated `before_proxy` hooks. An instance that already decided in the client phase is inert there, so the two phases can never both charge the same request. Which representation a decision was taken over is published as `openapi_validator.request_contract_phase` (`client` or `backend_final`). Multiple `openapi_validator` instances on one proxy each stage their own decision under a process-unique instance ID and never consume each other's.

HBONE CONNECT is not one of those fallback paths. This contract governs plain HTTP request bodies only; the proxy skips request-body buffering for HBONE CONNECT and short-circuits into `handle_hbone_request` immediately after `before_proxy` — before any final-request-body hook — so tunnel bytes are never a request body for this plugin and neither phase observes them.

Buffering for that phase is selected from the matched operation alone — not from the received `Content-Type` and not from a method allowlist — so omitting or mismatching a representation hint cannot vote the validator out of the request (`GHSA-6p78-6x8c-9g9x`). Retained bytes stay bounded by the global and route request-body ceilings. In `block` mode a missing/empty body for a `request_required` operation fails closed with the configured request status (400 by default), and a nonempty body that no declared media entry of the operation covers fails closed with `error_response.unsupported_media_type_status_code` (415 by default) instead of continuing unvalidated — including when the body was buffered because a *different* plugin voted for it. `log_only` records the same decisions in metadata and continues; `disabled` does nothing.

### AI Plugins: audit → PII shield → semantic firewall → guard → tool governor → routing → metrics → rate limiter (2740–4200)

The AI plugins are ordered to compose correctly:

1. **`ai_transcript_audit` (2740)** runs after authentication/authorization and before `request_deduplication` (3010), so local and Redis replays cannot terminate the chain before audit staging. It also stages before reject-capable AI guardrails so blocked prompts can still be captured when `always_capture_on_guardrail` is enabled. Its final request-body hook reclassifies and refreshes the captured request after downstream redaction/transforms when traffic continues; priority overrides that reverse audit/dedup order are rejected. Its `after_proxy` hook is an active admission point, not an observer: on a `before_proxy` short circuit (reject or synthetic response) no final request-body hook ran, so this is where the staged request is captured from the final `request_body` — and where a refuted gRPC enrollment discards staging. On the explicitly replaceable rejection pass it also performs fail-closed stream and buffered-commit admission, so `sink.on_buffer_full: reject` / `sink.on_sink_error: reject` can select a `503` here in place of the response another plugin chose. On the non-replaceable pass it cannot re-reject, so a provisional `rejected` sink status is downgraded to `deferred` rather than reported as a rejection that never happened.
2. **`ai_prompt_shield` (2925)** runs next in the pre-proxy body flow — PII must be detected/redacted before the request reaches the backend or later body validators. It sits right after audit staging and rate limiting so brute-force protection applies first. Its `before_proxy` decision is not the last one: later `transform_request_body` hooks can change policy-relevant content, and a header rewrite can bring a request into scope, so `on_final_request_body` decides scope again from the final headers and re-decides every in-scope `POST` over the exact backend-visible body — `reject`/`warn` re-decide there and `redact` fails closed, because that hook cannot rewrite wire bytes. In `content`/`all` mode every `POST` / `PUT` / `PATCH` without a native gRPC label is in scope (an untranslated gRPC-Web label is sniffed, and only complete frames under a label with no non-UTF-8 `charset` that cannot also be read as a JSON document are left alone): a JSON media type is declared JSON (a non-UTF-8, unparseable, oversized, or non-UTF-8-`charset` body is refused by enforcing actions), and any other or missing `Content-Type` is sniffed — held to the same rules whenever the body may be a JSON document, and left alone when it is a text or binary upload. Configured request decompression runs earlier still, in the shared pre-`before_proxy` normalization phase, so an ordinary compressed body is already plaintext here and is scanned (and redacted) like any other; only a body that is still encoded at `before_proxy` is deferred to the final hook, where enforcing actions fail closed if nothing reduced it to plaintext and compressed redaction rejects detected PII. `waf` request metadata checks have already run in `authorize`; WAF request-body checks run on the final backend-visible body after request body transforms.
3. **`ai_semantic_firewall` (2968)** runs after body/OpenAPI validation and before request guard, semantic cache, and federation — semantically dangerous prompts, RAG content, tool calls, and responses are evaluated before they can reach semantic cache or a federated provider. Because request/response body transformers run after the initial semantic pass, the firewall uses instance-scoped body hashes and re-evaluates changed final backend-visible requests and client-visible responses; unchanged bodies avoid duplicate embedding calls. Encoded requests are deferred until the final request hook after optional decompression. Encoded governed responses are decided at the final response hook the same way, and the decode is NOT limited to bodies the gateway compressed: a `gzip`/`x-gzip`/`br` response is inflated within the bounded inspection limit and classified from the decoded representation whether the origin sent that coding or a `compression` instance produced it. Only an unsupported coding, a malformed or truncated payload, or one exceeding the decode bound is uninspectable, and that follows `on_error` (fail-closed by default). The one deliberate release is a response that was never in the firewall's scope as plaintext and is encoded only because the gateway compressed it — proven by the compression plugin's private ownership marker, never by `Content-Type` or public metadata — which is not inflated again merely to repeat a decision already made.
4. **`ai_request_guard` (2975)** runs after semantic firewall — it validates model names, max_tokens, message counts, prompt size, and provider-native temperature fields. It revalidates the final backend-visible JSON after later request-body transforms, so a transformer cannot replace a protected field after admission; clamp/default caps that are undone after transformation fail closed.
5. **`ai_tool_governor` (2978)** runs after the request guard and before semantic cache and federation — it applies deterministic allow/deny/approval policy to concrete tool/function calls by name, arguments, JSON Schema, regex, identity, and an optional approval webhook. A disallowed tool schema in the request `tools[]`, a dangerous tool call in `choices[].message.tool_calls[]`, or a streamed SSE tool-call delta is screened before it reaches the client, semantic cache, or a federated provider. It complements `ai_semantic_firewall` (which catches intent); this plugin is purely deterministic (names, args, schema, regex, identity, approval). Because `request_transformer` (3000) and `response_transformer` (4000) run after the initial `before_proxy`/`on_response_body` inspection, the governor re-runs its deterministic request policy on the final backend-visible body (`on_final_request_body`) and its response policy on the final client-visible body (`on_final_response_body`), so a transform that rewrites an allowed body into a denied `tools/call` or injects a denied `choices[].message.tool_calls[]` is still fail-closed before dispatch or delivery.
6. **`ai_stream_router` (2984)** claims enabled POST JSON requests with `"stream": true`, a nonempty model, and a matching provider before non-streaming federation. The selector does not require a particular incoming path or a `messages` field. Provider-specific translation still validates the request representation it needs (including Anthropic and Gemini tool/history shapes). It rewrites the route for provider-native streaming and normalizes Anthropic and Google Gemini / Vertex-compatible provider streams to OpenAI SSE where needed. Identity-encoded provider streams use incremental normalization; when a supported residual `Content-Encoding` reaches the normalizer, encoded chunks are retained under finite limits and decoded/normalized at EOF before output is released.
7. **`ai_prompt_compressor` (4055)** runs after the guard and after `compression` request decompression. It boundedly shortens prompt text only for admitted OpenAI Chat/Text Completions representations (`messages[].content` for configured roles, plus legacy `prompt`). In `auto`, standard operation paths and body shapes must agree; the original incoming classification path is kept in one private per-request snapshot so a later routing rewrite cannot change eligibility, while fixed-family config is the explicit custom-path opt-in. Its request-time buffering gate stages plaintext `ctx.metadata["request_body"]` rewrites for compatible direct dispatch, privately reuses transformed bodies of at most 65,536 bytes when the wire source is unchanged, and otherwise recomputes against the final pre-compressor wire representation (including opt-in decompression) under the same work budget. Larger prompts therefore retain no second transformed-body copy across provider latency. Final wire counters replace provisional counters and remain instance-scoped before aggregation. Matching-backtick code, URLs, Unicode numbers, common identifiers, nested preserve text, and negations survive; successful changes intentionally reserialize the complete JSON body. Configured preserve markers use a separate non-queuing bounded sanitation lane and representation-preserving fallback (repeated until no marker is synthesized, at most eight passes) when statistical work is saturated/over budget or output would overflow; the context-aware final hook rejects decoded bodies that exceed the hard sanitation bound or cannot enter the sanitation lane, and refuses (`400`) an admitted final body whose string values still carry a marker — so a body transform ordered after 4055 cannot reintroduce one. Preserve-tag instances also claim content-coded candidates through the shared request representation gate and verify the decoded view. OpenAI Responses and Anthropic Messages bodies are compressed only under their fixed families. Federation consumes the same final transformed body.
8. **`ai_semantic_cache` (4057)** performs exact and semantic lookup in `on_final_request_body_with_context`, not `before_proxy`. That places it after every `before_proxy` admission guardrail, after `request_transformer` (3000) header/query rewrites, after every `transform_request_body` hook (`compression` request decode at 4050, `ai_prompt_compressor` at 4055), and after `ai_prompt_compressor`'s final hook enforces its staged marker-sanitization rejection — so a hit can never answer a request the gateway had already decided to refuse, and the replay partition binds the finalized outbound headers, the effective query, the post-routing destination, and the exact prompt bytes the provider would receive. Its decision remains ahead of `ai_federation` (4060), so a hit short-circuits before the later finalized-request-egress phase. Composition admission enforces this under `priority_override`: a chain in which any plugin declaring `enforces_finalized_request_policy()` (other than the `ai_federation` dispatcher) has an effective priority at or after an `ai_semantic_cache` instance is refused at candidate validation and cache construction. Store stays in `on_final_response_body` for backend responses. A provider-backed `ai_federation` 2xx answer (federation's external-operation provenance plus its origin-retention marker, recorded only when the provider's ORIGINAL headers carried no `no-store` / `private` / `Set-Cookie`) is staged there and published from `on_response_committed`, after the synthetic path's late reject `after_proxy` header hooks, re-checking the final status and headers; every fabricated synthetic body stays ineligible. This observer sees transport-encoded bytes on buffered HTTP and native H3; it performs bounded content decoding and retains decoded JSON with representation-specific headers removed, so synthetic hits can pass through live compression once.
9. **`ai_federation` (4060)** is HTTP-only and handles non-streaming provider routing from the finalized-request-egress phase, after all request transforms and every final request-policy hook. It translates OpenAI-format requests to the matched provider, normalizes bounded non-streaming responses, and returns via `RejectBinary` before backend egress/admission/transport. Matched requests with `"stream": true` are handled by the plugin's own streaming path when the root `streaming` block is enabled (issue #3298), and are otherwise rejected with `501`; either way the plugin stands down when `ai_stream_router` already recorded its private claim for the request (or explicitly passed it through via `ai_stream_router_pass_through=true`). The streaming path claims in `before_proxy` at 4060, commits exactly ONE eligible provider before any downstream-visible byte, and rewrites the routing decision through `route_override_*` so the ordinary dispatch path relays provider SSE incrementally — it does NOT use the terminate-and-respond short-circuit. Fallback across providers is confined to that pre-commit selection (open circuit, streaming-ineligible provider, unusable endpoint); once the claim exists no second provider may be spliced into the same logical stream, and a failure after body bytes are committed truncates, with one gateway-authored terminal SSE `error` event when the stream guard finds the fault, rather than switching providers. Streaming eligibility requires a provider whose native streaming wire format already is the OpenAI Chat Completions SSE contract (`openai`, `mistral`, `xai`, `deepseek`, `meta_llama`, `hugging_face`, `azure_openai`) with a static header credential; `anthropic`, `google_gemini`, `google_vertex`, `aws_bedrock`, and `cohere`, and any AWS SigV4 / Google OAuth2 provider, fail closed with a field-specific `501` and belong to `ai_stream_router`. A claimed stream mints the same private provider claim `ai_stream_router` uses, so `request_mirror`, `serverless_function`, `mcp_gateway`, and `mesh_route_dispatch` stand down on it identically, and `enforce_final_backend_header_policy` plus `on_final_request_body_with_context` re-assert the credential, destination, and committed model over the finalized backend-visible request (GHSA-xhp5-hqj8-3mwg). Enabling `streaming` therefore makes `ai_federation` incompatible with `request_deduplication` and `response_caching` on the same proxy. A claimed stream is accounted exactly like a buffered call: it takes one non-queuing `max_concurrent_requests` permit and one real `ProviderCircuit` admission (`admit`, so a half-open circuit still grants exactly one probe), both held in a clone-safe reservation on the private claim whose `Drop` releases them on client disconnect, downstream policy cut, pre-header cancellation, or shutdown. A 2xx stream is scored a circuit SUCCESS only after the SSE guard proves a valid terminal `data: [DONE]` — the guard RETAINS that terminal event (bounded by `streaming.max_event_bytes`) and releases it verbatim only at a clean upstream EOF, because a client may stop reading at `[DONE]`, so any provider byte after it fails the stream closed and DROPS the marker instead of appending an error a completed client would never read; a truncated, malformed, post-terminal, content-coded, or non-event-stream response, or a body over the proxy's response limit, is a circuit FAILURE, while an event over `streaming.max_event_bytes` before the terminal marker is neutral; a configured fallback status or a redirect is a failure and every other non-2xx keeps its provider-answered success exactly as the buffered path scores it. Because `model_mapping` / `default_model` mean the provider-visible generation is frequently not the client's, the claim owner rewrites the final top-level `model` to the frozen resolved value in `transform_request_body_with_context` (owner-scoped, bounded, `stream: true` re-asserted, and skipped outright for a body with duplicate JSON members so the final hook still fails it closed). The committed provider's `connect_timeout_seconds` / `read_timeout_seconds` become the effective route's dispatch budgets — on the reqwest path `read_timeout_seconds` is a WHOLE-EXCHANGE bound (connect through last body byte), not a per-chunk inactivity bound, so `streaming.read_timeout_seconds` overrides it for streams and `0` there removes the gateway-imposed bound for long generations. Provider response headers are reduced at the origin response-header boundary (6c) rather than forwarded wholesale. Successful synthetic federation responses pass through the response-side body hooks before the client receives them, including `ai_semantic_firewall`, `ai_response_guard`, response transforms, final-response hooks, and committed observers when configured. `ai_token_metrics` is the deliberate exception: it skips synthetic short-circuit bodies, so `ai_federation` writes token metadata and a trusted typed usage snapshot directly.
10. **`ai_token_metrics` (4070)** runs after the response comes back from the backend — it parses supported HTTP JSON/SSE provider usage (prompt, completion, total, model) and writes it to `ctx.metadata`. It runs after `ai_federation` (4060) and BEFORE `ai_response_guard` (4075): a guard rejection breaks the `on_response_body` loop and replaces a 2xx body the provider already generated, and a streaming guard cut stops later inspectors from seeing the terminal usage event, so observing first keeps that consumed generation's tokens and cost. Streamed SSE, AWS event-stream, and newline-delimited JSON responses are metered by a pass-through `response_stream_inspector` that forwards every chunk immediately, and the observed usage is published once from `on_response_stream_terminated` before the transaction is logged; `buffer_streaming_responses: true` instead collects the complete SSE stream before inspection and disables live delivery. By default, origin SSE, AWS event-stream, and newline-delimited JSON responses release this plugin's buffering requirement even under retries without a request `Accept` hint, and non-2xx responses are not collected for it on a route without retries. Native gRPC protobuf messages are explicitly unsupported because no generic method/schema contract exists. Provider normalization runs before inspection; origin `gzip`/`br` coding chains are decoded only into a bounded inspection copy, leaving the encoded client response and headers unchanged. Public metadata flows into `TransactionSummary` for downstream logging, while bounded-label `prometheus_metrics` token/cost counters consume a separate typed usage snapshot that backend/operator metadata cannot mint. When several token-metrics instances publish different prefixes, Prometheus selects one most-complete token snapshot and at most one independently selected trusted cost per request instead of summing duplicates. It is observability-only and never enforces budget policy. When `ai_federation` is active, `ai_federation` publishes the same authoritative usage representation directly, and `ai_rate_limiter` reconciles usage from the public metadata on the rejection path.
11. **`ai_rate_limiter` (4200)** reserves estimated token usage before proxying JSON `POST` requests, based on output-token caps plus estimated prompt tokens. It runs after `ai_token_metrics` on the response body path, reconciles the reservation to actual usage when usage metadata is available, raises the charge to an estimate of the delivered output when no usage report covers it, and keeps/rejects/releases unmetered 2xx responses according to `on_unmetered_response`. Every response hook — buffered, stream-inspector, and terminal — first re-checks that this instance classified the request as an AI call, so a non-AI reply that happens to carry a usage-shaped JSON document is never charged on any transport. An origin-encoded JSON/SSE body is read through a bounded inspection copy: scratch and decoded-output construction are budget-charged, with a 4 MiB encoded/per-layer ceiling, 8 MiB cumulative decoded ceiling, at most four codings, and 500:1 amplification bound. The construction charge is released when decoding returns, before synchronous usage extraction reads the returned plaintext; the retained client body has its separate charge. The client-visible bytes and headers remain unchanged. A coding it cannot decode safely (and a content-coded stream, whose framing parsers do not undo codings) is resolved by `on_unmetered_response` rather than parsed. It requests response buffering only for a request it classified as an AI call and only for a successful JSON representation; streaming responses (SSE, AWS Bedrock `application/vnd.amazon.eventstream`, and newline-delimited JSON) are metered by a bounded pass-through `response_stream_inspector` that forwards bytes unchanged — Bedrock event-stream prelude and message CRC32 values are verified before any declared length or usage payload is trusted — and their reservation is reconciled once from `on_response_stream_terminated` — which also fires on client disconnect and backend error. A non-2xx backend response releases its reservation from the status-only `after_proxy` phase. A genuine pre-provider / failed-dispatch gateway rejection releases on the reject-replay `after_proxy` pass; a later body-policy or after_proxy rejection of a provider-consumed 2xx keeps the charge. Window/TTL is only the backstop for cancellation-only cases that cannot await those hooks. Every reservation-lifecycle metadata key is scoped to the limiter instance, so composed per-consumer and per-IP budgets reconcile and release independently. Synthetic short-circuit bodies (cache/dedup/mock/etc.) are never charged or released — the limiter exempts them via the internal `ferrum:synthetic_short_circuit` marker. When `ai_federation` is active, the rate limiter uses `applies_after_proxy_on_reject()` to reconcile token usage from federation metadata on the rejection path (the sole federation charger, scoped per limiter instance).

### Streaming AI: ai_stream_router (2984) claims `stream: true`, ai_federation (4060) owns the rest

`ai_stream_router` runs before `ai_semantic_cache` (4057) and before `ai_federation` (4060), and is the streaming counterpart to `ai_federation`. Route overrides it writes are therefore visible to cache keying. Its selector claims enabled POST JSON requests with `"stream": true`, a nonempty model, and a matching provider; it does not require a particular incoming path or a `messages` field. Provider-specific translation validates the shapes it needs (including Anthropic and Gemini tool/history requirements). Non-streaming requests continue untouched to `ai_federation`.

Rather than the buffered "terminate and respond" pattern, it rewrites the routing decision via `RequestContext.route_override_*` (scheme/host/port/path/authority) so the **normal proxy dispatch path** streams the provider response straight back to the client. Identity-encoded normalized provider responses are handled incrementally without retaining the full response. For a supported residual `Content-Encoding` chain, `ContentDecodingNormalizer` retains encoded chunks up to the 16 MiB aggregate wire limit and emits normalized output only after bounded decoding at EOF (at most four codings, 8 MiB per decoded layer, 16 MiB cumulative decoded bytes, and 1024:1 amplification). Unsupported, malformed, or over-limit coding chains fail closed. `ai_stream_router` prefers `Accept-Encoding: identity`; this bounded EOF-retention path applies when residual coding still reaches the normalizer. It strips the client's `Authorization`/API-key headers and injects the matched provider's credential.

- `openai` / `openai_compatible`: request and response SSE are already OpenAI-shaped, so the stream passes through unchanged (optional `stream_options.include_usage` injection only). No response-stream inspector runs, so these requests stay on the fast dispatch path.
- `anthropic`: the request is translated to the Anthropic Messages API streaming request, and a `ResponseStreamInspector` normalizes Anthropic SSE events (`content_block_delta` text/tool deltas, `message_delta` usage/stop) into OpenAI `chat.completion.chunk` SSE on the fly, emitting a final usage chunk and `data: [DONE]`. Residual provider `Content-Encoding` chains (`gzip` / `x-gzip` / `br`, including stacked lists) are decoded in reverse application order under the shared bounded content-coding limits before that normalizer runs; unsupported or over-limit chains fail closed with an OpenAI-shaped `502` / upstream-error SSE frame rather than forwarding encoded frames. For these requests the plugin returns `true` from `forces_reqwest_dispatch` so the inspector is guaranteed to be wired.

Streaming inspectors have semantic stages: provider/protocol `Normalize` stages
run before policy/audit `Inspect` stages, while configured plugin priority and
config order remain stable within each stage. Buffered responses use the
matching `normalize_response_body` phase before `on_response_body`. This keeps
guardrails on the same client-visible representation across H1/H2 and every
buffered H3 path without changing `ai_stream_router`'s request-side priority
(which must remain before `ai_semantic_cache`, so its `route_override_*`
rewrite is visible to cache keying).

Because `ai_stream_router` runs first, a successful claim records a **private typed claim** on the request context; `ai_federation`, `request_mirror`, `serverless_function`, `mcp_gateway`, and `mesh_route_dispatch` all read that claim (not the public `ai_stream_router_claimed` metadata key, which is observability/backward coordination only) and immediately continue, so the plugins compose cleanly on the same proxy and no later metadata write can re-arm a routing or irreversible-egress decision on a provider-bound request (GHSA-xhp5-hqj8-3mwg). Intentional pass-through of an UNCLAIMED streaming request still coordinates through `ai_stream_router_pass_through`. `ai_stream_router` does not implement provider fallback in any form, and a `fallback` config block is rejected at admission rather than stored inert (issue #3328): `before_proxy` commits one provider route, credential set, and backend TLS resolution; the later `transform_request_body_with_context` phase prepares translated request bytes and sets the private translation witness. Final hooks verify that witness, provider, destination, and committed request before dispatch, and retries replay the finalized bytes and headers against the same effective proxy. No `ai_stream_router.fallback_attempts` metadata is emitted.

### Transforms after auth (3000+)

Request transformers run after authentication and authorization, so they only modify requests that are already permitted. This prevents wasted transformation work on requests that will be rejected.

`request_size_limiting` participates again after request transforms on buffered requests, so transformed bodies are re-checked before backend dispatch.

### Compression runs after response transformation (4050)

Decoded `ai_semantic_cache` hits preserve the finalized application body, skipping
ordinary body rewrites already reflected in the entry. Body inspection and
mandatory policy rewrites still run under private replay provenance; live header
rules remain active. Hits defer the compression `after_proxy` hook and
transport transform until after the synthetic reject-path header chain and
its final plaintext body-policy recheck. The hook is invoked once in this late
phase, so live header rules (including `no-transform` and strong `ETag`) govern
the encoding. The shared bounded buffered transform pipeline then encodes the
replay before final client-visible header policy and committed observers.

The `compression` plugin runs at priority 4050 — after `response_transformer` (4000) so it compresses the final transformed response body, before `ai_prompt_compressor` (4055) so opt-in request decompression exposes plaintext prompt JSON before prompt compression, and before `ai_token_metrics` (4070) and `ai_rate_limiter` (4200). Gateway-owned compression therefore presents normalized bytes to the later AI hooks. If an origin nevertheless returns an encoded JSON/SSE body, `ai_token_metrics` performs its own bounded inspection-only decoding without normalizing the client-visible bytes or headers. Configured request decompression (`decompress_request`) additionally runs in the shared pre-`before_proxy` body-normalization phase on H1/H2 and native H3 so `before_proxy` body consumers observe the same size-bounded plaintext that is forwarded upstream. It therefore runs *after* the `authenticate` phase, so composing it with an identity-establishing `soap_ws_security` instance is rejected at admission rather than validating encoded bytes. In `before_proxy`, compression can strip `Accept-Encoding` from the backend request so the backend sends uncompressed responses for the gateway to compress. Response body buffering is required when this plugin is enabled.

### Logging runs last (9000+)

Logging plugins run in phase 13 (`log`) in priority/config order, but the hook
is not universally fire-and-forget. `log_with_mirror` awaits each primary
transaction hook sequentially:

- Buffered H1/H2/gRPC responses, synchronous rejection/error paths, and other
  buffered terminal paths normally await all log hooks before the response is
  returned. Direct network or filesystem I/O therefore adds client-visible
  handler latency, with multiple hooks adding that latency serially. Ferrum
  moves the owned summary, context, and plugin list to a five-second detached
  cleanup task in three cases: when an absolute gRPC deadline is active, so a
  blocked log sink cannot delay the terminal RPC response; when the request
  carries an authorization-lifetime plan, so a blocked sink cannot hold the
  request task past the credential's expiry after the authoritative
  authorization gate has already chosen the client-visible response (issue
  #3815); and for direct HTTP/2 passthrough uploads, where the summary waits for
  the upload-byte latch to publish the final byte count before the five-second
  logging timeout starts. Observability admission can still refuse detached
  logging. The hooks still run sequentially, in the same order, over the single
  summary that describes that response.
- Hyper-owned streamed H1/H2 and gRPC bodies return from the handler first.
  Body completion fires a spawned task that awaits streaming terminal hooks and
  then log hooks sequentially. The task can be lost when no Tokio runtime is
  available during shutdown or when runtime shutdown cancels unfinished work.
- Native H3 drives the response body to completion inside its handler. It then
  synchronously awaits streaming terminal hooks and sequential log hooks before
  the handler finishes; it does not use the detached hyper-body logger.
- An H1/H2 request whose client resets or disconnects while the handler is
  still pending (before any response head) is dropped by hyper, so none of the
  handler's own log paths runs. Its `ClientAbortScope` hands one `499`
  client-abort summary (`client_disconnected: true`, rejection phase
  `client_disconnect_before_response`) to the same detached terminal delivery
  the streamed body uses, so the `log` hooks still run exactly once (issue
  #6768). Only `log` / `log_with_mesh_key` run for it: there is no response, so
  no response-phase or streaming terminal hook does. A reset the gateway's own
  HTTP/2 stack sent is recorded the same way as a `400`, and a connection the
  gateway closed itself as a `444`.
- `log_with_mirror` is cancellation-safe and at-most-once per sink: if the task
  awaiting it is dropped while a sink's `log` is pending, the summary, context,
  and the sinks that had not started move to detached terminal delivery, which
  invokes each of them once and then records the runtime counters and mirrors.
  The interrupted sink is never invoked again: it may already have persisted
  or enqueued the record, and a dropped record is preferred over a duplicate.

A buffered record is built before the response is handed to the transport and
says so with `response_delivery: not_observed`; streamed, HTTP/3 post-send,
client-abort, and gateway-close records carry `response_delivery: observed`
(issue #6769).

Potentially slow sinks should use an explicitly bounded, plugin-owned handoff.
Own the queue, worker, cancellation state, and retry budget in the plugin;
stage the worker from `start_background_tasks()` (dormant until publication) and
release it from `commit_background_tasks()` after atomic cache installation;
define queue-full behavior; and signal intake closure when the plugin is
dropped. Do not spawn an unbounded task per transaction. Because `Drop` cannot
await and runtime shutdown can still cancel a worker, durable delivery needs
persistence or an external collector with an explicit drain protocol.

Relative ordering within the logging band (9000–9999) determines invocation
order but otherwise does not change lifecycle phase semantics.

All logging plugins receive the `TransactionSummary` struct which includes an `error_class` field for failed transactions. This field classifies gateway-level errors (e.g., `ConnectionTimeout`, `TlsError`, `DnsLookupError`) to help operators quickly identify root causes. See [docs/error_classification.md](error_classification.md) for the full list of error classes and debugging guidance.

## Adding a New Plugin

When implementing a new plugin, choose a priority that places it in the correct band:

```rust
impl Plugin for MyPlugin {
    fn name(&self) -> &str { "my_plugin" }

    fn priority(&self) -> u16 {
        // Pick a value in the appropriate band:
        // 0-949: early (before auth)
        // 950-1999: authentication
        // 2000-2999: admission (authorization / post-auth enforcement)
        // 3000-3999: request transformation
        // 4000-4999: response transformation
        // 9000-9999: logging
        500  // Example: runs after CORS (100), before auth (950+)
    }

    // Declare which protocols this plugin supports.
    // Default is HTTP_ONLY_PROTOCOLS. Use one of the predefined constants:
    //   ALL_PROTOCOLS           — HTTP, gRPC, WebSocket, TCP, UDP
    //   HTTP_FAMILY_PROTOCOLS   — HTTP, gRPC, WebSocket
    //   HTTP_GRPC_PROTOCOLS     — HTTP, gRPC
    //   HTTP_ONLY_PROTOCOLS     — HTTP only (default)
    //   GRPC_ONLY_PROTOCOLS     — gRPC only
    //   WS_ONLY_PROTOCOLS       — WebSocket only
    //   TCP_ONLY_PROTOCOLS      — TCP only
    //   UDP_ONLY_PROTOCOLS      — UDP only
    fn supported_protocols(&self) -> &'static [ProxyProtocol] {
        ALL_PROTOCOLS  // Example: this plugin works with all protocols
    }

    // Required for a custom plugin that never replaces a response body
    fn response_body_production(&self) -> ResponseBodyProduction {
        ResponseBodyProduction::Never
    }

    // If your plugin makes outbound HTTP calls to a configured endpoint,
    // override warmup_hostnames() so the endpoint is pre-resolved at startup
    // via the gateway's shared DNS cache:
    fn warmup_hostnames(&self) -> Vec<String> {
        vec!["my-endpoint.example.com".to_string()]
    }
}
```

A custom plugin that never replaces a response body must also return `ResponseBodyProduction::Never` from `response_body_production()`. Without it, the gateway refuses ordinary buffered responses on the route. See [Streaming-safe response plugins](../CUSTOM_PLUGINS.md#streaming-safe-response-plugins).

### Response Body Buffering

If your plugin needs access to the full response body (e.g., for body-level transformation or inspection), override `requires_response_body_buffering()` to return `true`. This is the config-time upper bound — the gateway uses a two-tier check:

1. **Config-time**: `requires_response_body_buffering()` — pre-computed in `PluginCache` at config load time.
2. **Per-request**: `should_buffer_response_body(&RequestContext)` — lets plugins skip buffering when the request context makes it irrelevant (e.g., non-POST requests on an AI plugin, missing `Accept-Encoding` on compression).

```rust
impl Plugin for MyBodyPlugin {
    fn name(&self) -> &str { "my_body_plugin" }

    fn requires_response_body_buffering(&self) -> bool {
        true  // Config-time: this proxy MAY need response buffering
    }

    fn should_buffer_response_body(&self, ctx: &RequestContext) -> bool {
        // Per-request: only buffer for POST+JSON (skip GET, static assets, etc.)
        ctx.method == "POST"
            && ctx.headers.get("content-type")
                .is_some_and(|ct| ct.to_ascii_lowercase().contains("json"))
    }

    // Inspection only: this plugin never replaces the body
    fn response_body_production(&self) -> ResponseBodyProduction {
        ResponseBodyProduction::Never
    }
}
```

By default, `should_buffer_response_body()` returns `self.requires_response_body_buffering()`. When `response_transformer` has body transformation rules configured (`target: "body"`), it automatically returns `true` from `requires_response_body_buffering()`, forcing conservative pre-header buffering so a client-controlled `Accept: text/event-stream` value cannot release an ordinary JSON backend response past the policy. Once backend headers arrive, the content-type refinement releases a response that actually declares `text/event-stream`; JSON, absent, and ambiguous types remain buffered. When only header rules are configured, it returns `false` and works with streaming mode. See [docs/response_body_streaming.md](response_body_streaming.md) for the full streaming architecture.

Add the constant to `src/plugins/mod.rs` in the `priority` module for discoverability:

```rust
pub mod priority {
    pub const MY_PLUGIN: u16 = 500;
    // ...
}
```

The default priority is `5000` (the Custom band), which runs after all transforms but before logging. This is a safe default for plugins that don't have strong ordering requirements.

## Protocol Support

Each plugin declares which proxy protocols it supports via `supported_protocols()`. The gateway skips plugins that don't support the current proxy's protocol — for example, CORS is never invoked for a TCP stream proxy.

On an HTTP-family route the request's flavor is chosen by the client: a native
gRPC `Content-Type` selects the `Grpc` view and upgrade headers select the
`WebSocket` view. A flavor view may therefore never drop the route's
request-admission policy. When the `Grpc` or `WebSocket` view of a chain omits
an instance that its `Http` view runs and that declares
`gates_request_admission()`, the gateway refuses the request before any plugin
runs: `403` with `{"error":"Request protocol not permitted on this route"}`, or
trailers-only `PERMISSION_DENIED` for native gRPC, logged with rejection phase
`route_protocol_admission`. `gates_request_admission()` defaults to
`is_auth_plugin()`, so every authentication plugin participates, including a
custom one that keeps the HTTP-only default. A custom enforcement plugin that
is not an authentication plugin must override `gates_request_admission()` or
declare the flavors it supports; otherwise those flavors skip it. To make that
gap visible without silently changing which plugins run, the gateway emits a
one-time structured `WARN` per plugin-cache build for each custom request-phase
plugin that is neither flagged auth/admission-gating nor declares both gRPC and
WebSocket support (naming the plugin, omitted protocols, and how to opt in). Among
built-ins the refusal applies on both flavors to `soap_ws_security` in every
configuration (timestamp-only included), `openapi_validator` in `block` mode,
`mcp_gateway`, `request_deduplication` with `enforce_required`,
`ai_prompt_shield`, `ai_rate_limiter`, `ai_tool_governor`,
`ai_semantic_firewall`, `rate_limiting` with `mcp_tool_calls`, `sse`
while `require_get_method` or `require_accept_header` is enabled (the
default), `ai_response_guard` unless it is warn-only, and `ai_transcript_audit`
with `on_buffer_full: reject` or `on_sink_error: reject`; to native
gRPC for `graphql` with any protection rule (it runs on WebSocket); and to
WebSocket for `a2a_gateway` with a deny policy (it runs on gRPC). A `grpc` block
puts `ai_response_guard` and `ai_transcript_audit` on the native gRPC view, so
with one the refusal applies on WebSocket only. Serve gRPC or
WebSocket traffic from a separate route that does not carry those plugins, or
use authentication that supports the flavor. The decision is a precomputed
capability bit (`OMITS_ROUTE_ADMISSION_POLICY`), so the request path does no
plugin scan, and the HBONE admission fence re-checks it on every reload, so a
live tunnel admitted on a now-refused view is revoked. The composed gRPC-Web
view below keeps every HTTP plugin, so it is refused only when it cannot run a
gRPC-only admission instance (see below).

`serverless_function` and `ai_request_guard` run on plain HTTP and native gRPC,
so a route that carries one refuses WebSocket only, in every configuration.

The same refusal protects a gRPC-intended route in the other direction. Plain
HTTP is also chosen by the client, by leaving out the gRPC `Content-Type`, so a
route whose OWN chain (proxy or proxy-group scope) carries a
`gates_request_admission()` instance that runs on native gRPC but not on plain
HTTP — `grpc_method_router` in every configuration, or a custom gRPC-only
authentication plugin — refuses plain HTTP and WebSocket requests with the same
`403` and `route_protocol_admission` phase instead of serving them without that
policy. One request is exempt: a CORS preflight (`OPTIONS` with `Origin` and
`Access-Control-Request-Method`) with no body, on a route whose view carries a
`cors` plugin that answers preflights (one without `preflight_continue`). "No
body" holds on every protocol: no `Transfer-Encoding`, `Content-Length` absent
or `0`, on HTTP/2 a request stream that ends with its headers, and on HTTP/3 one
that ends with no DATA payload (HTTP/3 may send DATA without `Content-Length`,
so the declared framing alone does not count; empty DATA frames carry no body).
HTTP/3 waits at most 2 seconds for that end, or the route's
`backend_read_timeout_ms` when it is shorter; a stream that has not ended by
then gets the refusal. A browser ends the preflight's stream with its headers,
so the wait costs it nothing. A browser preflights every cross-origin gRPC-Web
call, the preflight carries no gRPC `Content-Type`, and it invokes no gRPC method, so it
runs the route's HTTP plugins (`cors` among them) as before. An exempted
preflight is never forwarded to the backend: if no plugin answered it by the
end of `on_request_received` (`cors` forwards an unmatched preflight under
`unmatched_preflights: forward`), it is refused
with the same `403` / `route_protocol_admission`. The exemption applies to this
refusal only. Native gRPC
requests on the route are unaffected. A GLOBAL gRPC-only instance does not mark
any route: it applies to every route, gRPC or not, so it says nothing about one
route's intent, and plain HTTP stays served. The gateway logs a warning at load
and reload when a global gRPC-only admission plugin exists, because a backend
that also serves its methods over plain HTTP (Connect, grpc-gateway
transcoding) is then reachable without it; attach the plugin to the route to
make that route gRPC-only. `grpc_deadline` is not admission policy and never
marks a route. Serve plain HTTP endpoints (health checks, REST) from a separate
route.

A gRPC-Web request declares gRPC intent through its `Content-Type`. Its
composed view (below) runs every HTTP plugin plus `grpc_method_router` and
`grpc_deadline`, so it is refused with the same `403` /
`route_protocol_admission` only when the chain carries another
`gates_request_admission()` instance that runs on native gRPC but not on HTTP,
such as a custom gRPC-only authentication plugin. Global instances count here,
the same way a global HTTP-only instance marks every route's native-gRPC view.

Recognized H3 gRPC-Web requests retain the ordinary `Http` protocol view so HTTP-only validators, deduplication, and other guardrails keep running. At cache rebuild time the gateway composes `grpc_method_router` and `grpc_deadline` into that same priority-ordered view when those native-gRPC policies are configured. No other gRPC-only plugin is added, and each plugin instance appears at most once.

TLS/DTLS are transport-layer concerns, not separate protocols. A plugin that supports `Tcp` also supports TCP+TLS, and a plugin that supports `Udp` also supports UDP+DTLS.

| Protocol | Description |
|----------|-------------|
| `Http` | HTTP/1.1, HTTP/2, HTTP/3 (includes HTTPS) |
| `Grpc` | gRPC / gRPCs (HTTP/2-based RPC) |
| `WebSocket` | WS / WSS |
| `Tcp` | Raw TCP stream proxy (includes TLS termination/origination) |
| `Udp` | Raw UDP datagram proxy (includes DTLS termination/origination) |

### Per-Plugin Protocol Matrix

Every built-in from `BUILTIN_PLUGIN_REGISTRATIONS` has exactly one row. Config-only
plugins use `—` in every protocol column. Reserved/auto-injected plugins keep
ordinary checkmarks for their declared `supported_protocols()` surface and call
out the reservation in the rationale. CI enforces name/priority/protocol set
parity against runtime metadata in `src/plugins/builtin_parity.rs`.

| Plugin | Http | Grpc | WebSocket | Tcp | Udp | Rationale |
|--------|:----:|:----:|:---------:|:---:|:---:|-----------|
| `otel_tracing` | ✓ | ✓ | ✓ | ✓ | ✓ | Tracing for all protocols |
| `correlation_id` | ✓ | ✓ | ✓ | ✓ | ✓ | ID assignment is protocol-agnostic |
| `cors` | ✓ | ✓ | | | | Origin/ACAO enforcement includes browser gRPC-Web requests |
| `request_termination` | ✓ | ✓ | ✓ | | | Returns HTTP error response |
| `mesh_outbound_registry` | ✓ | ✓ | ✓ | | | Host-header outbound registry gating is HTTP-family only; raw streams use mesh connect/datagram enforcement |
| `ip_restriction` | ✓ | ✓ | ✓ | ✓ | ✓ | IP filtering is protocol-agnostic |
| `geo_restriction` | ✓ | ✓ | ✓ | ✓ | ✓ | GeoIP country allow/deny is protocol-agnostic |
| `bot_detection` | ✓ | ✓ | ✓ | | | Needs User-Agent header |
| `spec_expose` | ✓ | | | | | HTTP-only; requires prefix listen_path |
| `sse` | ✓ | | | | | SSE is HTTP-only (text/event-stream over chunked transfer) |
| `grpc_web` | ✓ | ✓ | | | | Translates gRPC-Web (browser) ↔ native gRPC (HTTP/2) |
| `grpc_method_router` | | ✓ | | | | gRPC method-level access control and rate limiting |
| `spiffe_identity` | ✓ | ✓ | ✓ | ✓ | ✓ | Extracts SPIFFE IDs from TLS/DTLS client certificates |
| `mtls_auth` | ✓ | ✓ | ✓ | ✓ | ✓ | Requires TLS/DTLS client certificate |
| `jwks_auth` | ✓ | ✓ | ✓ | | | Requires HTTP headers |
| `oauth2_introspection` | ✓ | ✓ | ✓ | | | Requires HTTP bearer token headers or query params |
| `oidc_relying_party` | ✓ | ✓ | ✓ | | | Browser-oriented HTTP authentication flow |
| `jwt_auth` | ✓ | ✓ | ✓ | | | Requires HTTP headers |
| `key_auth` | ✓ | ✓ | ✓ | | | Requires HTTP headers or query parameters |
| `ldap_auth` | ✓ | ✓ | ✓ | | | Requires HTTP Basic auth header; authenticates against LDAP directory |
| `basic_auth` | ✓ | ✓ | ✓ | | | Requires HTTP headers |
| `hmac_auth` | ✓ | ✓ | ✓ | | | Requires HTTP headers and a buffered request body; a WebSocket handshake is signed over the empty body and tunnel DATA is never drained; HBONE CONNECT fails closed as incompatible |
| `soap_ws_security` | ✓ | | | | | SOAP XML body parsing (text/xml, application/soap+xml, application/xml, application/xop+xml, MTOM multipart/related) |
| `access_control` | ✓ | ✓ | ✓ | ✓ | ✓ | Needs authenticated identity from an auth plugin; supports consumer username and ACL group allow/deny lists |
| `tcp_connection_throttle` | | | | ✓ | | Tracks process-local active TCP/TCP+TLS connections per Consumer or canonical client IP; each replica enforces independently |
| `mesh_authz` | ✓ | ✓ | ✓ | ✓ | ✓ | Applies Layer 2 mesh policy using SPIFFE or HBONE identities |
| `opa` | ✓ | ✓ | ✓ | | | Delegates HTTP-family request authorization to an OPA Data API policy |
| `adaptive_concurrency` | ✓ | ✓ | ✓ | | | Target-aware backend admission for HTTP-family upstream survival |
| `request_deduplication` | ✓ | | | | | HTTP-only request deduplication and response replay |
| `request_size_limiting` | ✓ | ✓ | | | | Enforces per-proxy request body size limits |
| `ws_message_size_limiting` | | | ✓ | | | Enforces actual-frame and bounded-reassembly limits on WebSocket connections |
| `graphql` | ✓ | | ✓ | | | GraphQL JSON over HTTP; WebSocket upgrade handshakes are refused fail-closed and post-upgrade frames are never inspected |
| `rate_limiting` | ✓ | ✓ | ✓ | ✓ | ✓ | Connection/session rate applies everywhere |
| `ws_rate_limiting` | | | ✓ | | | Per-connection frame rate limiting for WebSocket |
| `udp_rate_limiting` | | | | | ✓ | Per-client-IP datagram and byte rate limiting for UDP proxies |
| `ai_transcript_audit` | ✓ | ✓ | | | | HTTP AI transcript capture to a configured sink; native gRPC only for methods enrolled in the descriptor-based `grpc` block |
| `ai_prompt_shield` | ✓ | | | | | HTTP-only PII detection/redaction for bare JSON prompts; native gRPC unsupported (gRPC-Web framed bodies are skipped) |
| `waf` | ✓ | ✓ | ✓ | ✓ | ✓ | HTTP-family always, including complete WebSocket text/binary application messages in both directions; TCP/UDP first-bytes and datagram inspection when a `stream` block is configured |
| `fault_injection` | ✓ | ✓ | ✓ | ✓ | ✓ | Probabilistic aborts and delays across HTTP-family, TCP stream connect, and UDP/DTLS session + datagram hooks |
| `body_validator` | ✓ | ✓ | | | | Validates request and response bodies |
| `openapi_validator` | ✓ | | | | | Validates bodies against generated OpenAPI operation schemas |
| `ai_semantic_firewall` | ✓ | | | | | HTTP-only semantic inspection for LLM JSON request and response bodies |
| `ai_request_guard` | ✓ | ✓ | | | | Validates JSON request bodies |
| `ai_tool_governor` | ✓ | | | | | HTTP-only deterministic tool/function-call policy on JSON and SSE bodies |
| `ai_semantic_cache` | ✓ | | | | | HTTP-only exact/semantic cache for LLM JSON request and response bodies |
| `ai_stream_router` | ✓ | | | | | Claims enabled POST JSON with `stream: true`, nonempty model, matching provider; provider-specific translation validates required representation shapes; normalizes supported provider SSE to OpenAI SSE |
| `mcp_gateway` | ✓ | | | | | HTTP-only MCP JSON-RPC parsing, metadata, and namespaced tool/resource/prompt routing |
| `a2a_gateway` | ✓ | ✓ | | | | Detects A2A HTTP/REST/gRPC methods, rewrites HTTP and gRPC Agent Cards, applies method policy, and emits `a2a.*` metadata |
| `mesh_route_dispatch` | ✓ | ✓ | ✓ | | | Rewrites the routing decision per request via `RequestContext.route_override_*`; for WebSocket, selects the upgrade backend only, not per-frame routing |
| `request_transformer` | ✓ | ✓ | ✓ | | | Modifies HTTP headers/query/body; WebSocket handshake headers/query only |
| `serverless_function` | ✓ | ✓ | | | | Invokes cloud functions (AWS Lambda, Azure Functions, GCP Cloud Functions); terminate supports HTTP and native unary gRPC |
| `response_mock` | ✓ | | ✓ | | | Short-circuits HTTP and WebSocket upgrade handshakes; native gRPC unsupported by design — only the validated serverless_function terminate contract carries provenance-authorized framed unary Reject semantics |
| `grpc_deadline` | | ✓ | | | | gRPC timeout enforcement and propagation |
| `load_testing` | ✓ | | | | | On-demand load testing via header trigger with multi-node fan-out |
| `request_mirror` | ✓ | ✓ | | | | Duplicates traffic to a shadow destination for validation |
| `response_size_limiting` | ✓ | ✓ | | | | Enforces per-proxy response body size limits |
| `response_caching` | ✓ | | | | | HTTP-only response cache lookup and store |
| `response_transformer` | ✓ | ✓ | | | | Modifies HTTP response headers/body |
| `compression` | ✓ | | | | | HTTP response compression and request decompression (gzip, brotli, zstd) |
| `ai_prompt_compressor` | ✓ | | | | | HTTP-only JSON prompt compression; native gRPC wire frames are not rewritten |
| `ai_federation` | ✓ | | | | | HTTP-only; routes final OpenAI JSON bodies to providers, normalizes bounded responses, and relays committed provider SSE incrementally |
| `ai_token_metrics` | ✓ | | | | | HTTP JSON/SSE accounting only; native gRPC protobuf has no supported provider schema contract |
| `ai_response_guard` | ✓ | ✓ | | | | HTTP JSON/SSE/text response inspection; native gRPC only for methods enrolled in the descriptor-based `grpc` block |
| `security_headers` | ✓ | ✓ | ✓ | | | HTTP-family response security headers and fingerprint stripping |
| `ai_rate_limiter` | ✓ | | | | | HTTP JSON/SSE token accounting only; native gRPC protobuf frames have no supported usage schema, so gRPC attachment would never charge |
| `stdout_logging` | ✓ | ✓ | ✓ | ✓ | ✓ | Observability applies everywhere |
| `ws_frame_logging` | | | ✓ | | | `on_ws_policy_close` records final policy Close decisions; delivery observations are emitted after successful destination sends |
| `statsd_logging` | ✓ | ✓ | ✓ | ✓ | ✓ | Observability applies everywhere |
| `http_logging` | ✓ | ✓ | ✓ | ✓ | ✓ | Observability applies everywhere |
| `tcp_logging` | ✓ | ✓ | ✓ | ✓ | ✓ | Observability applies everywhere |
| `kafka_logging` | ✓ | ✓ | ✓ | ✓ | ✓ | Observability applies everywhere |
| `loki_logging` | ✓ | ✓ | ✓ | ✓ | ✓ | Observability applies everywhere |
| `udp_logging` | ✓ | ✓ | ✓ | ✓ | ✓ | Observability applies everywhere |
| `ws_logging` | ✓ | ✓ | ✓ | ✓ | ✓ | Observability applies everywhere |
| `transaction_debugger` | ✓ | ✓ | ✓ | ✓ | ✓ | Observability applies everywhere |
| `proxy_alerts` | ✓ | ✓ | ✓ | ✓ | ✓ | Anomaly notifications across all protocols |
| `prometheus_metrics` | ✓ | ✓ | ✓ | ✓ | ✓ | Metrics for all protocols |
| `api_chargeback` | ✓ | ✓ | ✓ | ✓ | ✓ | In-memory charge accumulator for HTTP-family, WebSocket bandwidth, and stream sessions |
| `api_chargeback_sink` | ✓ | ✓ | ✓ | ✓ | ✓ | Durable ClickHouse charge event/snapshot exporter |
| `workload_metrics` | ✓ | ✓ | ✓ | ✓ | ✓ | Adds Istio/GAMMA mesh identity labels to metadata |
| `__mesh_bpf_metrics` | ✓ | ✓ | ✓ | ✓ | ✓ | Reserved/auto-injected NodeWaypoint BPF SOCK_OPS Prometheus surface (counters + fixed latency histograms); no request hooks |
| `transaction_log_schema` | — | — | — | — | — | Config-only: registers named log schemas during cache rebuild; no protocol hooks (ordering priority 9999) |

Protocol-filtered plugin lists are pre-computed in `PluginCache` at config reload time, so there is zero filtering cost on the hot path.

## Body Transformation

Both `request_transformer` and `response_transformer` support JSON body field manipulation using dot-notation paths. Use `"target": "body"` in the rules array alongside existing header and query rules.

### Configuration

```json
{
  "rules": [
    {"operation": "rename", "target": "body", "key": "user.old_field", "new_key": "user.new_field"},
    {"operation": "remove", "target": "body", "key": "internal.debug_info"},
    {"operation": "add", "target": "body", "key": "metadata.version", "value": "v2"},
    {"operation": "update", "target": "body", "key": "user.role", "value": "admin"}
  ]
}
```

### Dot-Notation Paths

Fields are referenced using dot-delimited paths that navigate nested JSON objects:

| Path | Targets |
|------|---------|
| `name` | `{"name": "..."}` |
| `user.email` | `{"user": {"email": "..."}}` |
| `a.b.c.d` | `{"a": {"b": {"c": {"d": "..."}}}}` |

### Operations

| Operation | Behavior |
|-----------|----------|
| `add` | Insert field only if it doesn't already exist. Creates missing intermediate containers only when the path remains navigable through object fields or valid array indices; it does not repair scalar roots/intermediates or invalid/out-of-range array indices. |
| `update` | Set the field value whether or not the final field exists. Missing intermediate containers are created only along a navigable object/array path; scalar roots/intermediates and invalid/out-of-range array indices are left unchanged. |
| `remove` | Delete the field at the given path. |
| `rename` | Move the value from `key` path to `new_key` path (both use dot notation). |

### Value Parsing

String values in the `"value"` field are parsed as JSON when possible:
- `"42"` → number `42`
- `"true"` → boolean `true`
- `"{\"a\":1}"` → object `{"a": 1}`
- `"hello"` → string `"hello"` (not valid JSON, kept as string)

Non-string JSON values (numbers, booleans, objects, arrays) in the config are used directly.

### Content-Type Awareness

Body transformation only applies to JSON bodies (detected by `Content-Type` containing `application/json` or `+json`). A body whose `Content-Type` is present and non-JSON is passed through unchanged. `request_transformer` also treats the request labels `text/json` and `application/x-json` as JSON. It refuses a JSON request body it cannot read (a content coding other than `identity`, a charset other than UTF-8, or bytes that are not one JSON document) with `400`; see [`request_transformer`](plugins.md#request_transformer).

An **absent** `Content-Type` is treated as JSON, and the representation gate's claim predicate matches that exactly. The two must agree: if the gate declined untyped responses while the transform still tried to parse them, an untyped `gzip`, `206`, or malformed body would skip inspection, fail to parse inside the transform, and be forwarded with the protected field intact — the same `None`-conflation bypass the gate exists to close. The consequence is deliberate and fail-closed: with a body policy configured, an untyped response that is not parseable JSON is rejected rather than forwarded.

### Performance Notes

- Body rules are parsed once at config load time, not per-request.
- When `response_transformer` has body rules, it automatically enables conservative response body buffering for the proxy. Backend-declared `text/event-stream` responses are released after headers; request-side SSE intent alone never releases a JSON response. Without body rules, responses stream through with zero overhead.
- `request_transformer` body transformation runs after the request body is collected and before it is sent to the backend.
- `request_transformer` body rules collect only the uploads they can rewrite. The config-time capability is the upper bound; per request, an upload whose declared `Content-Type` is non-JSON streams straight through instead of being collected and then declined, so an ordinary binary or form POST pays no extra upstream time-to-first-byte and no full-body buffer. An **absent** `Content-Type` stays buffered, because the transform still parses it as JSON. A `before_proxy` header rewrite cannot bypass the rules: both the H1/H2 and the native H3 dispatch ladders re-evaluate the request-body requirements against the effective outbound headers before the body is read, so a `text/plain` → `application/json` rewrite still selects buffering.
- An unrelated header rule never changes either buffering answer. Request header rules run in `before_proxy` and need no body; response header rules run in `after_proxy`. The one response exception is request-qualified: a TRANSLATED gRPC-Web response keeps the buffered compatibility view so terminal-metadata policy can be enforced over it, and that exception applies only to requests `grpc_web` actually translated — never to an ordinary HTTP SSE or binary response.
- Header, query, and body rules can be mixed in a single plugin configuration.

## gRPC Compatibility

Plugins whose [protocol matrix](#per-plugin-protocol-matrix) row includes `Grpc` run for native gRPC requests; HTTP-only plugins are skipped, or the request is refused when the skipped plugin gates admission (see [Protocol Support](#protocol-support)). For the supported plugins, gRPC metadata maps directly to HTTP/2 headers, so:

- **Authentication plugins** split by credential location. JWKS, JWT, and Basic inspect the `authorization` header, which gRPC clients send as metadata. `key_auth` uses its configured `key_location` and defaults to `x-api-key` metadata (`header:X-API-Key`); it does not read `authorization` unless you set `key_location: header:Authorization`. Configure `key_location: query:<name>` only when the gRPC request URI actually carries that query parameter.
- **Rate limiting** works identically for gRPC — keyed by IP or consumer identity.
- **Request/Response transformers** can add, modify, or remove gRPC metadata (HTTP/2 headers).
- **Logging plugins** receive the same `TransactionSummary` with the gRPC path (e.g., `/my.Service/MyMethod`) and HTTP status. For gateway-generated gRPC errors, `metadata.grpc_status` and `metadata.grpc_message` are also populated so sinks can distinguish gRPC failures despite the HTTP `200`.
- **Plugin rejections** are translated into trailers-only gRPC errors (`HTTP 200` with `grpc-status` / `grpc-message`) unless a plugin already supplied explicit gRPC error metadata.

gRPC requests are detected by their `content-type: application/grpc` header and routed to the dedicated gRPC proxy path, which uses hyper's HTTP/2 client for trailer forwarding. The plugin pipeline runs before and after the gRPC backend call, just like HTTP requests.
