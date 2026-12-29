# Gateway API Conformance

This is the **canonical reference** for Ferrum's upstream Gateway API
conformance workflow — the single source of truth for its **gating status,
claimed profiles/features, listener-status emission, data-plane coverage, and
uploaded artifacts.** The repo-root [`CONFORMANCE.md`](../CONFORMANCE.md) is a
conformance index that links here and additionally owns the in-process
Istio + xDS compatibility suite. Keep workflow facts here; do not restate them
in `CONFORMANCE.md`.

## Workflow, triggers, and gating

The standalone `.github/workflows/gateway-api-conformance.yml` workflow is the
authoritative Gateway API conformance check, and it **gates** merges:

- **Triggers:** `pull_request`, `merge_group` (merge-queue synthesized SHA),
  `push` to `main`, a weekly `schedule`
  (Mondays 07:00 UTC), and manual `workflow_dispatch` (whose inputs are
  `gateway_api_version`, `conformance_profile`, `supported_features`, and
  `skip_tests`). A lightweight `changes` job (path filter via
  `.github/scripts/live_suite_path_filter.py --suite gateway-api`) runs first
  and skips the ~90-minute lab unless the PR or merge-group change set touches
  routing, Kubernetes
  translation/status, CP/DP sync, data-plane startup, plugins, charts, the
  runtime image, proto, the conformance script, dependencies, or related CI.
  On `merge_group`, the filter diffs `merge_group.base_sha...HEAD` and fails
  closed if that base SHA is missing. Both pull-request and merge-group changed-
  file lists use `git diff --name-only --no-renames` so a rename's source and
  destination are both classified and a move into an irrelevant path cannot
  skip the lab.
- **Gating:** the workflow's `gate` job fails the check when change detection,
  the upstream suite, or the black-box checks fail (a lab skipped on an
  irrelevant PR passes). The `gate` job (`Gateway API Conformance`) is a
  branch-protection required check in its own right — `ci.yml` no longer runs
  a runner-holding mirror job for it. The workflow is **not** advisory.

## Default run parameters

| Parameter | Value |
|---|---|
| Gateway API version | `v1.5.1` |
| Conformance profile | `GATEWAY-HTTP,GATEWAY-GRPC` |
| Supported features | `Gateway,ReferenceGrant,HTTPRoute,GRPCRoute,HTTPRouteResponseHeaderModification,HTTPRoutePathRewrite,HTTPRouteHostRewrite,HTTPRouteRequestTimeout,HTTPRouteBackendTimeout` |
| GatewayClass | `ferrum` |
| Controller name | `ferrum.io/gateway-controller` |

Ferrum's `backendRequest` handling differs for gRPC/gRPC-Web; see [Rule timeouts → Known deviations](#rule-timeouts).

Kick a manual run with:

```bash
gh workflow run "Gateway API Conformance" \
  --field gateway_api_version=v1.5.1 \
  --field conformance_profile=GATEWAY-HTTP,GATEWAY-GRPC \
  --field supported_features=Gateway,ReferenceGrant,HTTPRoute,GRPCRoute,HTTPRouteResponseHeaderModification,HTTPRoutePathRewrite,HTTPRouteHostRewrite,HTTPRouteRequestTimeout,HTTPRouteBackendTimeout
```

## Supported-Feature Matrix

| Gateway API surface | Claimed in CI | Current Ferrum behavior |
|---|---:|---|
| `GatewayClass` | Yes | Watched and status-patched for `ferrum.io/gateway-controller` |
| `Gateway` HTTP listeners | Yes | Translated into Ferrum HTTP listener materialization; listener status and `Programmed` are patched |
| `Gateway` HTTPS listeners | Yes, as part of `GATEWAY-HTTP` | Terminating listeners materialize every authorized `certificateRefs` entry into per-listener DP frontend TLS sources; the DP serves them all from one SNI-aware resolver (several refs per listener and several Gateways per namespace are both supported) and withdraws a listener whose serving cert/key cannot be loaded (its hostname refuses handshakes) while the rest of the snapshot applies. Two listeners claiming one hostname with different certificates fail the loser closed as `Conflicted=True`/`HostnameConflict`. See [frontend_tls.md](frontend_tls.md#gateway-api-multi-certificate-serving-sni). |
| `Gateway` `spec.tls.frontend` (client certificate validation) | No (refused) | Not implemented. A listener handling HTTPS traffic (`HTTPS`, and Ferrum's `GRPCS`) that a `validation` block applies to — the `perPort` entry for its port, otherwise `default`, whatever its `mode` — is refused rather than served without the requested client certificate check: no certificate or route is materialized, and the listener reports `Accepted=False` / `Programmed=False` (`Invalid`) naming `spec.tls.frontend`. The same applies to the parent Gateway's ListenerSet TLS listeners. A malformed `spec.tls` / `frontend` shape refuses every such listener of that Gateway. Plaintext, Passthrough and `protocol: TLS` listeners (outside the field's scope), and a `perPort` entry without `validation`, are unaffected. |
| `HTTPRoute` hostname, path, method, header, and query matching | Yes | Translated into proxies plus ordered `mesh_route_dispatch` rules where predicate matching is needed. `PathPrefix` stays a prefix route, `Exact` becomes an exact-path route, and `RegularExpression` passes through as a Ferrum regex route. Header and query parameter matches support only `type: Exact`; a route with another type is refused (see [Rule-filter admission](#rule-filter-admission)). Translated routes do not strip the listen path, so backends receive the original request path. A route whose materialized `listen_path` exceeds 500 bytes, is non-canonical, contains control characters, or carries an uncompilable regex, or whose single or merged `mesh_route_dispatch` plugin configuration exceeds 1 MiB (`MAX_PLUGIN_CONFIG_SIZE`, 1,048,576 bytes), is refused per object with `Accepted=False` / `UnsupportedValue` (when multiple routes merge onto one shared listener or GAMMA Service proxy, routes are admitted in Gateway API conflict order — `creationTimestamp`, then `{namespace}/{name}`, then kind — so older routes stay programmed and newer overflowing routes are refused; on a GAMMA Service where GEP-1294 `GRPCRoute` port precedence and the 1 MiB budget form a cycle, the cycle is broken deterministically by refusing the cycling `GRPCRoute`(s) on those ports) |
| `HTTPRoute` `RequestHeaderModifier` | Yes | Route-level set/add/remove header filters are projected into request-transform rules and verified by black-box backend echo |
| `HTTPRoute` `RequestRedirect` | Yes | Redirect filters materialize action-only dispatch rules with status, hostname, scheme, port, and path replacement support. `ReplacePrefixMatch` follows the [prefix table](#urlrewrite-prefix-rewriting) — an empty `replacePrefixMatch` strips the matched prefix (`/old/child` → `/child`, `/old` → `/`) — and keeps the query string. An empty `replaceFullPath` redirects to `/`. The `path` is validated exactly like `URLRewrite.path` (see [Rule-filter admission](#rule-filter-admission)). A `ResponseHeaderModifier` on the same rule applies to the redirect response |
| `HTTPRoute` / `GRPCRoute` `ResponseHeaderModifier` | Yes | Rule-level set/add/remove response-header filters are projected into route-local response-transform rules applied by a generated `response_transformer` consumer, and verified through the data plane on both kinds. The filter applies exactly once to every response the rule produces: a proxied response, and also the responses the rule generates itself — a `RequestRedirect` answer and the fail-closed HTTP 500 of a rule with no serviceable `backendRefs`. Upstream `set` overwrites and `add` appends to an existing value. The generated consumer is additive to a same-name **global** `response_transformer`: global static rules run first, the matched route's rules run last and win on a shared name. A filter naming a protocol-managed (hop-by-hop or framing) response field, or setting, adding or removing a gRPC terminal status field (`grpc-status` / `grpc-message` / `grpc-status-details-bin`), is refused at admission. **Trailer cost:** a route override can name any field at request time, so the requests a filtered rule matches drop their non-reserved backend trailers. The generated consumer's trailer policy is request-conditional: sibling rules, and other routes merged onto the same proxy, that declare no response-header filter keep their trailers. For a native gRPC call the initial metadata is modified while `grpc-status` / `grpc-message` / `grpc-status-details-bin`, the message and streaming are preserved; application trailers on that rule are not. `ResponseHeaderModifier` never modifies trailers on any kind. See [ResponseHeaderModifier and response trailers](#responseheadermodifier-and-response-trailers) |
| `HTTPRoute` `URLRewrite` | Yes | `hostname` rebases the backend-facing `Host` / `:authority` (backend selection, SNI, and `BackendTLSPolicy` are unaffected — the rewrite changes the forwarded authority only). `path.type: ReplaceFullPath` replaces the whole path; `path.type: ReplacePrefixMatch` replaces the matched `PathPrefix` and preserves the untouched suffix and the query string, reproducing the upstream rewrite table (`/foo/` and `/foo` rewrite identically, an empty replacement normalizes to `/`, and the root `PathPrefix: /` prepends rather than replacing). `ReplacePrefixMatch` requires every match in the rule to be a `PathPrefix` match. Gateway API proxies never strip their `listen_path` and carry no backend path prefix, so the rewrite is the only path mutation. `URLRewrite` is HTTPRoute-only upstream and stays refused on `GRPCRoute`, and combining it with `RequestRedirect` in one rule is refused rather than silently dropping one action. An HTTPRoute rule with no `backendRefs` whose only filters are `URLRewrite` and/or header modifiers answers HTTP 500, as upstream requires for a rule that forwards nowhere |
| `HTTPRoute` rule `timeouts` (`request`, `backendRequest`) | Yes (`HTTPRouteRequestTimeout`, `HTTPRouteBackendTimeout`) | Standard-channel rule field, validated exactly as the pinned CRD does (GEP-2257 duration grammar; a non-zero `request` bounds `backendRequest`). `backendRequest` bounds ONE backend attempt until its full response has been received, with a fresh budget for every retry attempt; `request` is ONE absolute budget for the whole transaction — every attempt, retry backoff, and the streaming response body. Both stay on the rule's own dispatch entry, never on the shared proxy or upstream. `0s` disables either bound. HTTP/1.1, HTTP/2 and native HTTP/3 enforce both. Known deviations: a gRPC call's `backendRequest` budget starts when the rule is selected rather than at the handoff, and its expiry is not retried. See [Rule timeouts](#rule-timeouts). GRPCRoute defines no `timeouts` and stays refused |
| `HTTPRoute` rule `retry` (`codes`, `attempts`, `backoff`) | No upstream feature exists on `v1.5.1`; Ferrum data-plane regressions | Experimental-channel rule field, present in the experimental CRD bundle the lab installs and validated exactly as that CRD does (codes 400–599, integer `attempts`, GEP-2257 `backoff`); CRD-valid values beyond Ferrum's limits (`attempts` outside 0–100, `backoff` over 5m) are `UnsupportedValue`. `attempts` counts retries after the initial attempt, `codes` are the retried statuses, and `backoff` is a fixed minimum wait. Status retries replay only `GET`/`HEAD`/`OPTIONS`/`PUT`/`DELETE`; a failure before any byte reached the backend is retried for every method. Every attempt and backoff stays inside the rule's `timeouts.request` budget, and a response whose head reached the client is never replayed. The policy stays on the rule's own dispatch entry, never on the shared proxy or upstream. See [Rule retry](#rule-retry). GRPCRoute defines no `retry` and stays refused |
| `HTTPRoute` weighted `backendRefs` | Yes | Multiple non-zero backends create a generated upstream (`weighted_round_robin` when weights differ, otherwise `round_robin`); a rule whose backendRefs are **all** `weight: 0` remains traffic-capturing and returns HTTP 500 through a synthesized fault-abort — see [backendRef port and zero-weight semantics](#backendref-port-and-zero-weight-semantics) |
| Cross-namespace `HTTPRoute.backendRefs` | Yes | Requires an exact `ReferenceGrant`; missing grants are rejected and unresolved |
| `type: ExternalName` Service backendRefs | No (refused) | An ExternalName Service is a DNS alias that can name any host, so dialing it would bypass the ReferenceGrant boundary. Following Gateway API guidance, every route kind refuses it: HTTPRoute/GRPCRoute fail that backend closed, TCPRoute/TLSRoute/UDPRoute reject the route, and status reports `ResolvedRefs=False` / `UnsupportedProtocol` |
| Service backendRefs and their EndpointSlices | Yes, inside the Service's namespace | Kubernetes does not manage the EndpointSlices of a Service without `spec.selector`, and anyone who can write EndpointSlices can attach an extra slice to a selector-backed Service by label, so either could name another namespace's Pods. With pod discovery enabled, a backendRef to a Service is admitted only when every endpoint IP belongs to an observed Pod in the Service's namespace (Gateway API conformance `HTTPRouteServiceTypes` writes exactly such slices), or, for a selector-backed Service, to a same-namespace Pod its `targetRef` names whose status reports that IP (host-network DaemonSets). An endpoint that names or carries the IP of another namespace's Pod, an FQDN endpoint, or a loopback/link-local/unspecified/multicast/broadcast/cloud-metadata address is refused on every route kind with `ResolvedRefs=False` / `RefNotPermitted`, the same fail-closed shape as an unpermitted reference. A ReferenceGrant cannot lift this refusal, so the `ResolvedRefs` message names the backendRef and EndpointSlice attribution as the cause, and the client's 500 body says `Gateway API backendRef Service endpoints are not permitted by EndpointSlice attribution` instead of the ReferenceGrant body (issue #7806). Any other IP is refused unless `FERRUM_K8S_ALLOW_SELECTORLESS_EXTERNAL_ENDPOINTS=true`, which admits it for a selector-less Service and same-namespace routes only, never a Service ClusterIP, Node address, or Node Pod CIDR, and only while the controller watches Nodes (`FERRUM_K8S_NODE_LOCALITY_ENABLED=true`). A Pod's IP stays attributed for 60 seconds after the first reconcile that no longer observes the Pod (with a restricted Pod watch scope, the single-namespace default, only for an endpoint reporting `terminating: true` with an explicit `ready: false`), and an endpoint reporting both `ready: false` and `serving: false` is ignored. Without pod discovery a selector-less Service is refused as unverifiable and a selector-backed one is admitted with a translation warning |
| Cross-namespace route identity | Yes | A route attached to a Gateway in another namespace is materialized in the Gateway's namespace with proxy, upstream, and plugin ids bound to the route's full source identity (`<readable id>__<digest>`), so two tenants' routes can never share or replace one another's resources. A second route object deriving an id another route owns is refused and reported in Route status |
| Cross-namespace `parentRefs` | Yes | Allowed only when the referenced Gateway listener permits the route namespace (`HTTPRoute`, `GRPCRoute`, `TCPRoute`, and `TLSRoute`). `allowedRoutes.namespaces.selector` is parsed atomically with Kubernetes label-key/value and operator-cardinality validation; a malformed component invalidates the listener and attaches no routes. ReferenceGrant is not used for parentRefs. |
| Invalid backend references | Yes | Missing Services/ServiceImports, unsupported backend target kinds, and unpermitted cross-namespace refs are reported as unresolved and materialize fail-closed HTTP 500 routes |
| MCS `ServiceImport` backendRefs | Partial (Ferrum translation/status; not an upstream conformance feature claim) | GEP-1748 Extended: `group: multicluster.x-k8s.io` / `kind: ServiceImport` resolves through the same typed backend-kind adapter as core `Service`, including ReferenceGrant authorization, port existence checks, ClusterSet DNS (`*.svc.clusterset.local`), and optional MCS-labeled EndpointSlice expansion when pod discovery is enabled. Direct endpoint expansion counts unique `(address, port)` pairs and refuses a route whose rule expands past the 1000-target per-upstream limit (`MAX_TARGETS_PER_UPSTREAM`) with `Accepted=False` / `UnsupportedValue` rather than silently truncating. The MCS CRD is watched when present and skipped cleanly when absent. Upstream profiles/features remain unchanged — this is not advertised as a Gateway API conformance claim. |
| Selectorless/headless Services | Yes | With pod discovery enabled, backends resolve ready EndpointSlice addresses directly; a named Service `targetPort` resolves against EndpointSlice port names, but the `backendRef.port` itself is numeric-only — see [backendRef port and zero-weight semantics](#backendref-port-and-zero-weight-semantics). Direct endpoint expansion deduplicates on `(address, port)` and refuses a route whose backendRef or combined rule `backendRefs` expand past the 1000-target per-upstream limit (`MAX_TARGETS_PER_UPSTREAM`) with `Accepted=False` / `UnsupportedValue` rather than silently truncating or publishing an oversized upstream. When slices are not yet ready, ClusterIP Services fall back to Service DNS on `backendRefs[].port` (kube-proxy DNAT), while headless Services fall back to Service DNS on `targetPort` because CoreDNS returns pod IPs that listen on the container port. A selector-backed ClusterIP Service is dialed through its Service DNS name (kube-proxy picks the Pod) unless the rule carries session persistence; see the session persistence row. |
| Backend failure | Yes | Traffic to unavailable generated backends must return an error response rather than falling through |
| Route update and deletion | Yes | Reconciliation regenerates live proxy/upstream/plugin config; deletion removes the route from live config |
| `UDPRoute` | Yes, via unit translation/status tests **and** a live UDP data-path integration suite (not upstream `GATEWAY-UDP`; no `kind` black-box step) | A `UDPRoute` attached to a `protocol: UDP` Gateway listener materializes a Ferrum UDP stream proxy on the listener port, preserving datagram semantics from the existing UDP data path (per-client sessions, idle expiry). Response-amplification protection is always engaged: the translator projects a finite controller default of `8.0` unless a Ferrum `UDPResponseAmplificationPolicy` wins (UDPRoute > Gateway listener `sectionName` > Gateway > `GatewayClass.parametersRef` > default). Distinct Gateways/listeners that share one UDP port share one physical proxy: each claim is resolved independently, then fail-closed aggregated (finite dominates Unlimited; smallest finite wins; Unlimited only if every represented claim is explicitly Unlimited). Unlimited requires `mode: Unlimited` and `acknowledgeUnsafeAmplification: true`. Invalid or unauthorized policy never programs an unlimited relay. CI **Unit** Tests cover parent/listener attachment, ReferenceGrant cross-namespace authorization, weighted multi-backend materialization, zero-weight withdrawal, mixed valid/invalid weighted blackhole legs, missing/unpermitted backend fail-closed behavior, parent status (`Accepted`/`ResolvedRefs`/`Programmed` / `UDPAmplificationProtection`), live backendRef and weight-only updates, deletion withdrawal, and UDP amplification policy precedence/authorization/update/delete — see [UDPRoute translation](#udproute-translation), `tests/unit/gateway_core/k8s_udproute_translation_tests.rs`, and `tests/unit/gateway_core/k8s_udp_amplification_policy_tests.rs`. CI **Integration** Tests then run that translated config through the real UDP runtime (`tests/integration/gateway_api_udproute_datapath_tests.rs`): the translator's own listener port is bound by `start_udp_listener`, a client datagram traverses the generated stream proxy and is answered by the backend the route named, two `UDPRoute`s on two UDP listeners do not cross-talk, a weighted `backendRefs` set is served from its generated upstream with per-session leg stability, a leg naming an absent `Service` drops the datagram instead of answering it, in-budget replies are forwarded, over-budget and cumulative multi-datagram replies are dropped, and deleting the amplification policy returns the listener to the finite default. The Gateway API conformance lab does **not** run a UDPRoute black-box step (Trusted Cross Build Policy freezes adding that executable automation), so the live evidence rides the required `Tests` aggregate instead. The upstream profiles/features are unchanged (see [Default run parameters](#default-run-parameters)); `GATEWAY-UDP` is **not** claimed on this pin. |
| `BackendTLSPolicy` | Not claimed by upstream conformance profiles | Watched and translated for Service-backed `HTTPRoute`/`GRPCRoute` backends: `validation.hostname` → upstream SNI, `caCertificateRefs` (ConfigMap inline PEM or Secret `k8s://…#ca.crt`) or `wellKnownCACertificates: System` (projected as the first-class `system://` trust source, which pins built-in webpki roots and never falls back to `FERRUM_TLS_CA_BUNDLE_PATH` or inherits `FERRUM_TLS_NO_VERIFY`), optional `subjectAltNames` → SAN allow-list, `backend_scheme: https`. Exactly one `targetRefs` entry is supported per the v1.5.1 implementation guidance; non-empty `spec.options` and malformed optional shapes are rejected. Invalid, conflicting, or partially-covering policies fail closed with an HTTP 500 fault abort — including a rule whose `backendRefs` mix policy-covered and uncovered Services, which Ferrum cannot represent in one upstream. Separate rules that each stay on one side of that line but share one listener's hostnames and path (for example a `GET` rule to an uncovered Service and a `POST` rule to a covered one, in one Route or across Routes) cannot share one route slot either, because the slot dials one backend transport: Ferrum keeps the claim it translates first (within one Route, the earlier rule) and refuses the later one, so which rule survives is order-dependent, not coverage-dependent. The refused rule is omitted rather than faulted: a request only it would match gets the surviving rule's unmatched-route HTTP 404 (not the 500 fault abort) and reaches neither backend. The refusal is a translation warning plus Route status `Conflicted=True` with a message naming the transport cause; `Accepted`/`Programmed` turn `False` (reason `Conflicted`) only when none of that Route's claims on the parent still serve. Rules on distinct paths or listeners are unaffected. Policy `status.ancestors` names the **targeted Service** as the single Ferrum ancestor (Ferrum's verdict takes no Gateway as input, so it cannot vary per Gateway) and carries `Accepted` / `ResolvedRefs` conditions; precedence losers report `Accepted=False, reason=Conflicted`. Ferrum's own contribution is therefore one entry regardless of how many Gateways route to the Service. `targetRefs[].sectionName` is resolved against the Service's actual `spec.ports[].name`: a `sectionName` that names no port makes the policy fail to attach and reports `Accepted=False, reason=TargetNotFound` with a field-specific message, and — because the intended port cannot be inferred — it neither applies to nor faults the Service's other, valid ports. Per GEP-1897, BackendTLSPolicy applies only to TCP traffic, and eligibility is decided on the port's **transport**: a port qualifies only when `spec.ports[].protocol` is proven `TCP` (omitted counts as TCP, matching the Kubernetes default; the comparison is case-insensitive). `UDP`, `SCTP`, and any unrecognized protocol value are all ineligible — GEP-1897 names UDP in its examples, but the rule it states is that the policy configures TLS for TCP traffic, and no TLS handshake can be originated on an SCTP or unknown-transport port. A policy that explicitly attaches to an ineligible port (a `sectionName` naming a `UDP`, `SCTP`, or unrecognized-protocol port) reports `Accepted=False, reason=Invalid` scoped to that port, leaving sibling TCP ports alone; a Service-wide policy on a Service with no TCP port at all is rejected the same way because it would govern nothing. Route traffic that actually selects a rejected policy fails closed with the HTTP 500 fault rather than originating TLS over a non-TCP transport or dropping to plaintext. A Service that mixes TCP and non-TCP ports is accepted with a warning carried in the `Accepted` condition message and the policy is effective only for the TCP ports; the non-TCP ports keep their pre-policy behaviour. Condition messages name the transport from a fixed set (`TCP` / `UDP` / `SCTP` / "not a recognized Kubernetes protocol") and never echo the raw cluster-supplied `protocol` string. A Service declaring more than 64 ports exceeds Ferrum's bounded port index, so the port transport cannot be proven and every policy targeting it is rejected fail closed. When third-party controllers have filled the CRD's 16-entry `ancestors` limit, Ferrum adds no entry (the spec forbids exceeding it), but translation is unaffected: the policy still applies and covered backends still originate TLS. `status.ancestors` is mutable state owned by other controllers, so letting it gate translation would let any controller with status-write access disable backend TLS origination and fault covered traffic. The consequence of a full ancestor map is therefore a reporting gap for that policy, never a traffic outage and never a drop to plaintext. |
| `ListenerSet` | Yes, via Ferrum unit/integration tests **and** a live black-box lab step (not an upstream feature claim) | Watched optionally (`gateway.networking.k8s.io/v1`, discovery skips when the CRD is absent) and bounded by the same configured source-namespace scope as Gateways and Routes. A `ListenerSet` attaches only when its `parentRef` selects a Ferrum-managed Gateway **and** that Gateway's `spec.allowedListeners.namespaces` permits the ListenerSet namespace (`Same` / `Selector` / `All`; default `None` → `Accepted=False` / `NotAllowed`). Accepted listeners merge into the parent Gateway's programming with precedence Gateway → oldest ListenerSet → `{namespace}/{name}`; hostname/protocol collisions on the same port mark the loser `Conflicted=True` (`HostnameConflict` / `ProtocolConflict`) and never materialize traffic. Because one process serves every managed Gateway from one socket per port, that precedence is applied across parents for the physical same-port shapes (HTTP-family vs raw TCP/TLS stream, plaintext vs effective TLS, cross-namespace TLS credential sets): every Gateway's own listeners come first, then every ListenerSet in the global oldest-first / `{namespace}/{name}` order, so a ListenerSet can never withdraw a Gateway's listener — its own parent's or an independent Gateway's — or an older ListenerSet's (advisory `GHSA-496f-3547-p3fw`; only the later claim reports `Conflicted=True`). See the physical-port rules below for the cases that still withdraw every claim. Routes parentRef the ListenerSet (optionally selecting a listener by `sectionName` or `port`) and reuse the same HTTP/L4 translation engine as Gateway listeners. A ListenerSet listener `protocol` must be one of the pinned Gateway API `ProtocolType` values (`HTTP`, `HTTPS`, `TLS`, `TCP`, `UDP`); Ferrum's Gateway-only `GRPC` / `GRPCS` listener protocols (a listener that admits only GRPCRoute; `GRPCS` terminates TLS like `HTTPS`) are refused on a ListenerSet with a `spec.listeners[].protocol` diagnostic. A cross-namespace ListenerSet remains namespaced to its own resource for identity, route attachment, status, and Secret/ReferenceGrant resolution, while its physical frontend-TLS claim joins the attached Gateway namespace's serving plan. Every route attached through a ListenerSet listener (HTTPRoute, GRPCRoute, TCPRoute, TLSRoute, UDPRoute) materializes in the parent Gateway's namespace, so the Gateway's data plane (`FERRUM_NAMESPACE`) serves it wherever the ListenerSet lives. It retains its complete admitted listener-owned certificate set, but cannot mint a process-global default certificate from a namespace with no managed Gateway or make a disjoint-hostname parent listener conflicted merely by naming a different credential. Cross-namespace `certificateRefs` require a ReferenceGrant `from.kind=ListenerSet` (Gateway grants are not inherited). Status emits ListenerSet `Accepted`/`Programmed` plus per-listener conditions, and Gateway `status.attachedListenerSets` counts successfully attached sets. Update/delete withdraws mesh listeners and routes. The upstream profiles/features are unchanged (see [Default run parameters](#default-run-parameters)); `ListenerSet` is **not** advertised as a supported upstream feature on this pin. Evidence: `tests/unit/gateway_core/k8s_listenerset_translation_tests.rs`, `tests/integration/gateway_api_listenerset_tests.rs`, and `scripts/gateway_api_listenerset_conformance.sh`. |
| `GRPCRoute` | Yes, via upstream `GATEWAY-GRPC` | Watched and translated — see [GRPCRoute predicate translation](#grpcroute-predicate-translation). CI advertises `GRPCRoute` and runs the pinned upstream `GATEWAY-GRPC` core suite (exact method, header, listener hostname, weight, and core status) against a live Ferrum listener. Extended `GRPCRouteNamedRouteRule` is **not** claimed. Native gRPC route misses and `reject_unmatched` refusals map HTTP 404 → gRPC `UNIMPLEMENTED` (official HTTP↔gRPC table / Gateway API `GRPCExactMethodMatching`). |
| `TCPRoute` | Yes, via Ferrum black-box live checks (not upstream `GATEWAY-TCP`) | Lab installs the pinned `v1.5.1` experimental-channel CRD bundle (one coherent channel that includes `TCPRoute`/`TLSRoute`). Live kind traffic proves parent/listener attachment, same-namespace and AllowedRoutes cross-namespace parentRefs, same-namespace and ReferenceGrant cross-namespace backend resolution, tagged TCP echo forwarding, empty/missing/unpermitted backend fail-closed behavior, parent status (`Accepted`/`ResolvedRefs`/`Programmed`), live backendRef updates, AllowedRoutes tighten withdrawal, and deletion withdrawal. A present but non-Gateway parentRef opens no listener; only a genuinely parentless legacy input may use the backend-port fallback. The upstream profiles/features are unchanged (see [Default run parameters](#default-run-parameters)); `GATEWAY-TCP` is **not** claimed on this pin (the profile/tests land in later Gateway API releases). Two TCPRoutes on one listen port of a serving namespace, whether through one TCP listener or through two (two Gateways, or a Gateway and a ListenerSet), are arbitrated like UDPRoutes (oldest `creationTimestamp`, then `{namespace}/{name}`): the newer route stays `Accepted=True` but opens nothing on that port and reports `Programmed=False` / `Conflicted` plus `Conflicted=True` for the listeners it lost there. Its listeners on other ports keep serving (issue #8085). A TCPRoute with more than one rule on a Gateway listener is refused (`Accepted=False` / `UnsupportedValue`): a plain TCP listener cannot choose between rules, and the two stream proxies it produced made every data plane of the Gateway's namespace refuse its snapshot (issue #8052). |
| `TLSRoute` | Yes, via Ferrum black-box live checks and integration tests (not upstream `GATEWAY-TLS`) | Watched at `gateway.networking.k8s.io/v1` and `v1alpha2`. On the pinned Gateway API v1.5.1 CRDs, `standard-install.yaml` serves `v1` only (`v1alpha2`/`v1alpha3` are present with `served: false`); `experimental-install.yaml` serves `v1`, `v1alpha2`, and `v1alpha3`. Ferrum dual-watches `v1` (storage) and `v1alpha2` (experimental / older installs); an unserved version is skipped at discovery, and objects that appear under both served versions are de-duplicated by `(group, kind, namespace, name)` in the reflector snapshot — the same mechanism as HTTPRoute `v1`/`v1beta1`. Ferrum does not watch `v1alpha3`. Supports both `tls.mode: Passthrough` (`passthrough: true`, encrypted SNI passthrough) and `tls.mode: Terminate` (the Gateway API default when `tls.mode` is omitted on Gateway or ListenerSet: `frontend_tls: true, passthrough: false`, using the Gateway API multi-certificate `SniCertResolver` with a scoped ALPN-free stream `ServerConfig`, non-destructive ClientHello SNI routing, buffered rustls post-handshake `server_name()` verification with kTLS declined on SNI-routed terminating listeners, and plaintext TCP relay to the backend). Mixing Terminate with Passthrough or TCP on the same port is refused with `ProtocolConflict`; Terminate listeners without valid authorized `tls.certificateRefs` fail closed with `ResolvedRefs=False` and never fall back to a backend-port listener; unknown or malformed `tls.mode` values are rejected with `Accepted=False` / `UnsupportedProtocol`. Live kind traffic proves Passthrough SNI selection, cross-namespace `AllowedRoutes` and `ReferenceGrant` backends, status, updates, and deletion; integration tests cover Terminate translation, status, cross-namespace ListenerSet serving alignment, conflict arbitration, and live multi-cert SNI termination over real sockets (`tests/integration/gateway_api_tlsroute_terminate_tests.rs`). The upstream profiles/features are unchanged (see [Default run parameters](#default-run-parameters)); `GATEWAY-TLS` is **not** claimed on this pin. |
| `BackendLBPolicy` / `XBackendTrafficPolicy` session persistence | Partial (Ferrum black-box / translation; not an upstream conformance feature claim) | On the pinned `v1.5.1` experimental channel `BackendLBPolicy` was **removed** and replaced by `XBackendTrafficPolicy` (`gateway.networking.x-k8s.io`). Ferrum watches both shapes: historical `BackendLBPolicy` (`gateway.networking.k8s.io/v1alpha2`) when that CRD is still installed, and `XBackendTrafficPolicy` on the current pin. Representable Cookie `sessionPersistence` projects onto generated route Upstreams as `consistent_hashing` + `hash_on: cookie:…`, forcing Upstream materialization even for single-backend rules so sticky `Set-Cookie` injection runs on the live LB path. Persistence is **backend-bound**, as GEP-1619 requires: the cookie carries an HMAC-authenticated opaque token derived from the namespace-qualified route-scoped upstream identity and the full identity of the target that served the initial response (dial `host:port`, declared Service port / per-port policy lane, tags, locality, and path override — so a traffic split whose `backendRefs` resolve to the same endpoint through different Services or Service ports keeps separate bindings), and a returning request resolves that token through a per-upstream binding index materialized at config reload, returning the client to that exact endpoint (H1/H2, gRPC, WebSocket, and H3/cross-protocol dispatch alike). A rule with one non-zero-weight backendRef that resolves session persistence (route-rule `sessionPersistence` or a Service-targeted policy) expands a selector-backed ClusterIP Service onto its ready EndpointSlice Pod endpoints, dialed on the slice port named like its TCP Service port, as headless and selector-less Services always are. Without this, the binding would name the Service VIP, which kube-proxy re-balances per connection (issues #7835, #7846). That expansion requires pod discovery, the Service's namespace inside the Pod watch scope, no EndpointSlice attribution finding for the Service, and no `internalTrafficPolicy: Local` on it (dialing Pods directly would bypass that node-local restriction). When no such ready endpoint is known, or the Service has more ready endpoints than the per-upstream target limit (1000, which every data plane would otherwise refuse), the rule keeps serving through the Service DNS name, the cookie cannot pin a Pod, and translation emits a warning naming the cause. A persistent traffic split across several ClusterIP Services keeps one Service target per backendRef, so its sessions bind the Service, not a Pod. The consistent-hash ring weights each target by its backendRef weight (issue #8058), so new sessions follow the split; expanding Services with different Pod counts would also need each backendRef's weight divided across its Pods, which translation does not do, so the split stays at Service granularity. The process-local authentication key prevents clients from forging tokens from predictable route and endpoint metadata; tokens survive config reload, while a restart or another replica treats them as stale and transparently re-pins the client. The token discloses no backend address, credential, or secret and is never logged. Because the upstream is route-scoped, a token cannot steer traffic across routes, Services, namespaces, or policies. A token that is malformed, oversized, foreign, stale after endpoint removal, outside the selected subset/port lane, or unhealthy is treated as no session: the request re-selects normally and is issued a fresh binding, never bypassing health, subset, port, TLS, authorization, retry, or connection-limit semantics. A retry that legitimately rotates away from a failed endpoint issues the cookie for the endpoint that actually produced the successful response, on every retry-capable dispatch path (H1/H2, direct gRPC, WebSocket including H2 extended CONNECT, native H3, the H3 cross-protocol bridges, and H3 WebSocket); a gateway-synthesized rejection that dialed no backend issues no cookie. A resolved binding is additionally re-validated against the selected target's own per-port policy lane: if that lane is not consistent hashing on the same cookie, the binding fails closed to ordinary selection and reissue. The wire cookie name is deterministically scoped to the route resource and rule (the configured `sessionName` remains its readable prefix), preventing two route rules from sharing one session; that scope hashes the route's served `apiVersion`, and because the reconcile snapshot now always keeps the GA alias of a route watched under several versions, a deployment where a compatibility alias used to win sees a one-time cookie-name change on upgrade, after which the name is stable. Route-rule `sessionPersistence` overrides a Service-targeted policy. For a traffic split where only some Services carry a policy, Ferrum applies the selected persistence configuration to all backends in that rule, one of the behaviors explicitly permitted by GEP-1619; conflicting policy configurations fail closed. `cookieConfig.lifetimeType: Session` emits a browser session cookie (no `Max-Age`) only when `absoluteTimeout` is absent; `Permanent` requires `absoluteTimeout` → `Max-Age`. `idleTimeout`, Session+`absoluteTimeout` (Ferrum cannot enforce an internal absolute lifetime), Header persistence (Ferrum does not synthesize a response token), non-Service `targetRefs`, and `retryConstraint` fail closed with field-specific diagnostics — a policy carrying `retryConstraint` is rejected entirely (`Accepted=False` / `UnsupportedValue`) and no portion of it (including `sessionPersistence`) is applied. Multiple policies targeting the same Service use GEP-713 None-merge / oldest-wins precedence (creationTimestamp, then full resource identity); the winning policy stays `Accepted=True`, and every challenger that loses any Service target is `Accepted=False` / `Conflicted` (validation precedes conflict so an invalid object never becomes Accepted). That rejection is atomic in translation too: a policy that loses any one of its Services is withdrawn from every Service it targets, so only `Accepted=True` policies steer traffic. Policy `status.ancestors` reports `Accepted` / `UnsupportedValue` / `Conflicted`, preserves ancestor entries owned by other Gateway API implementations, and keeps `lastTransitionTime` stable while a condition's value is unchanged. When third-party controllers have filled the shared 16-entry ancestor map, Ferrum adds no entry (the spec forbids exceeding it), but translation is unaffected: session persistence still reaches the data plane. `status.ancestors` is mutable state owned by other controllers, so letting it gate translation would let any controller with status-write access drop stickiness. The consequence of a full ancestor map is therefore a reporting gap for that policy, never a loss of persistence behavior. Upstream profile/features remain unchanged — this is not advertised as a Gateway API conformance claim. |

BackendTLSPolicy ConfigMap CA references require the controller to list/watch
ConfigMaps in every watched namespace. Kubernetes field selectors cannot name a
dynamic set of referenced ConfigMaps, so the reflector's memory use scales with
the namespace's total ConfigMap population, not only the currently referenced
objects. Scope Ferrum's watched namespaces and RBAC accordingly on very large
clusters.

## UDPRoute translation

`UDPRoute` shares the L4 materialization path with `TCPRoute`/`TLSRoute`: the
route carries no request-level predicate, so the Gateway listener port is the
entire match and the rule's `backendRefs` **set** is the weighted datagram peer
set.

| Surface | Behavior |
|---|---|
| Listener attachment | A `UDPRoute` attaches only to a `protocol: UDP` listener. `allowedRoutes.kinds` may narrow it to `UDPRoute`; naming any other kind for a UDP listener invalidates that kinds list, exactly as for TCP/TLS |
| Gateway parents | A `UDPRoute` materializes **only** on concrete listener ports that survive Gateway identity, `sectionName`/`port` selection, listener protocol/kind, `allowedRoutes` namespace, and listener materializability. An unknown, mismatched, or wholly ineligible parent opens nothing (`Accepted=False` with `NoMatchingParent` / `NotAllowedByListeners`) — it never falls back to the backend port |
| Missing / non-Gateway parents | Every `UDPRoute` requires an attached Gateway UDP listener. A route with no `parentRefs`, or whose `parentRefs` name only non-Gateway parents — a GAMMA `Service` parent, a mistyped `kind`, an unrecognized `group` — opens nothing. Present but malformed or explicitly empty `parentRefs` likewise fail closed instead of being reinterpreted as absent. Ferrum implements no non-Gateway parent for `UDPRoute`, and using the backend port would bind an unannounced north-south UDP relay. Parentless `TCPRoute`/`TLSRoute` retain their historical backend-port fallback; `UDPRoute` does not |
| Materialization | One Ferrum stream proxy per rule per attached listener port, `backend_scheme: udp`. Distinct Gateways or listeners in one namespace that share that numeric port therefore share one physical proxy, and UDP amplification policy is fail-closed aggregated across the represented claims. With no valid attached Gateway listener, no proxy or generated upstream is created; backendRefs are still fully validated so suppression cannot bypass hostile-input or `ReferenceGrant` checks |
| `spec.rules` | Exactly one rule. The pinned CRD (`apis/v1alpha2/udproute_types.go`: `MinItems=1`, `MaxItems=16`, `listType=atomic`) accepts `1..=16`. Missing, non-array, empty, and over-long (`>16`) `spec.rules` are rejected fail closed as `Accepted=False` / **`Invalid`**. A CRD-valid `2..=16`-rule object is rejected fail closed as `Accepted=False` / **`UnsupportedValue`** (the upstream reason constant), never `Invalid`, with a `UDPRoute spec.rules` diagnostic naming the upstream bound and Ferrum's own. Why unrepresentable rather than merged: a `UDPRouteRule` has only `name` and `backendRefs`, so it carries no match predicate — N rules are N indistinguishable matches on one listener port with no standards-defined precedence, and weights are declared *within* a rule and are not comparable across rules. Merging the sets would silently turn a two-rule object into one weighted split; materializing both would queue competing OS listeners whose winner is bind order. See [`ensure_udp_route_rule_shape`](../src/config_sources/k8s/gateway_api.rs) |
| `rules[].backendRefs` | Required array with `MinItems=1` / `MaxItems=16`. Missing, non-array, and empty `backendRefs` reject fail closed as `Accepted=False` / **`Invalid`** (same CRD bound as `spec.rules`) |
| `backendRefs[].port` | **Required** and numeric `1..=65535` on every entry — including `weight: 0` entries; absent or out-of-range fails closed with a `UDPRoute backendRefs[].port` diagnostic |
| `backendRefs[]` target | Core `Service` only; any other group/kind fails the whole rule closed. The set is bounded at 16 entries, matching the CRD |
| Same-port conflict | Two `UDPRoute` objects on one UDP listen port of a serving namespace are arbitrated by oldest `metadata.creationTimestamp`, then `{namespace}/{name}`. Arbitration is scoped to the port one data plane binds, not to the parentRef spelling (a wildcard parentRef and a `sectionName`/`port` selector naming one listener conflict) or to the listener (two Gateways that each declare the port conflict); distinct ports stay independent. The loser emits neither a proxy nor a generated upstream for the conflicted listener. Per the upstream multiple-route attachment contract both otherwise-valid routes stay `Accepted=True`; only the oldest is effective (`Programmed=True`), while the shadowed newer route reports `Programmed=False` with conflict evidence (Ferrum also sets `Conflicted=True`). A multi-listener route that loses on only some listeners keeps the non-colliding listeners (`Accepted=True` / `Programmed=True`, with supplementary `Conflicted=True` for the partial loss — fail-closed per listener, no duplicate port bind). Listener `attachedRoutes` counts every accepted attached `UDPRoute`, including a non-effective newer route |
| Backend set | One serviceable leg dispatches directly to `<service>.<namespace>.svc.<cluster-domain>:<port>`. Two or more non-zero-weight legs materialize one namespaced Ferrum upstream whose weighted targets preserve the **declared relative weights** (omitted weight defaults to `1`) |
| Selection granularity | Per UDP **session** (client 5-tuple), not per datagram: Ferrum's UDP data path selects a target once per session and reuses it for that session's lifetime. Distribution therefore converges over sessions, not over individual packets |
| Weights | `weight: 0` removes a leg from the target set entirely; a rule whose backendRefs are all `weight: 0` materializes nothing and warns. Gateway API's full `0..=1000000` range is accepted; values over Ferrum's internal `65535` target-weight ceiling are normalized proportionally across the resolved set. A value above `1000000` or of any non-integer shape fails closed |
| Invalid legs | A leg naming a missing `Service`, or a `Service` without the referenced port, **keeps its declared weight** and is pointed at an unresolvable blackhole target, so its share of sessions fails closed. Weight is never renormalized onto the resolvable legs. `ResolvedRefs=False` is reported for the route |
| Cross-namespace `backendRefs` | Requires an exact `ReferenceGrant` (`from` `gateway.networking.k8s.io`/`UDPRoute`, `to` core `Service`); a missing or mismatched grant fails the **whole rule** closed (the strongest fail-closed outcome) and reports `ResolvedRefs=False` |
| Cross-namespace `parentRefs` | Same contract as `TCPRoute`/`TLSRoute`: admitted only when the target listener's `allowedRoutes.namespaces` permits the route's namespace (`ReferenceGrant` does not authorize parentRefs), otherwise `Accepted=False` / `NotAllowedByListeners`. An admitted route materializes in the parent Gateway's namespace, which owns the listener; its proxy and any weighted upstream get source-bound `…__<digest>` ids there, and amplification policy is resolved from that namespace's listener claims only |
| `spec.hostnames` | Not a Gateway API `UDPRoute` field, and a datagram carries no name to match on. A hostname supplied through a non-Kubernetes config source is rejected fail closed rather than silently ignored |
| Status | `status.parents[]` carries Ferrum-authored `Accepted`, `ResolvedRefs`, `Programmed`, `Conflicted`, and `UDPAmplificationProtection` (`FiniteDefault` / `FinitePolicy` / `ExplicitUnlimited` on a materialized parent, or `False` / `NotProgrammed` when that parent was not programmed, without echoing the numeric factor), written through the same read-modify-write path as every other route kind. A fully shadowed same-listener UDPRoute loser stays `Accepted=True` / reason `Accepted` (attached) and reports `Programmed=False` with conflict evidence plus `Conflicted=True`; it is not flipped to `Accepted=False` for losing traffic ownership |
| Update / delete | Reconciliation regenerates live stream listeners and upstreams from the full snapshot; a changed `backendRefs` or a weight-only change replaces the upstream's target set under the same deterministic id, a deleted `UDPRoute` withdraws both the listener and its upstream, and deleting a conflict winner lets a previously suppressed loser materialize on the next reconcile |

Datagram semantics come from the existing Ferrum UDP data path and are not
re-implemented for Gateway API: sessions are keyed by client address with an
idle timeout.

The response-amplification guard is **always** engaged for a generated `UDPRoute`
proxy. Ferrum projects a finite controller default of `8.0` onto every
materialized UDP listener. Operators override that default with the Ferrum
`UDPResponseAmplificationPolicy` CRD (`gateway.ferrum.io/v1alpha1`), using
GEP-713 Direct Policy Attachment:

1. UDPRoute `targetRefs` (highest)
2. Gateway + `sectionName` (one listener on that Gateway's own
   `spec.listeners`; a `ListenerSet`-contributed listener is never selected by
   `sectionName`, only by the Gateway-wide tier below)
3. Gateway (all UDP listeners on that Gateway)
4. `GatewayClass.spec.parametersRef` naming this CRD
5. Controller default `8.0`

Same attachment level is oldest-wins (`creationTimestamp`, then
`{namespace}/{name}`). A Direct policy that loses any named target is
`Conflicted` and occupies none of its targets, so a later eligible policy can
still govern a remaining target. `GatewayClass.parametersRef` ignores a
conflicted Direct policy. Cross-namespace `targetRefs` require a `ReferenceGrant`
from `gateway.ferrum.io`/`UDPResponseAmplificationPolicy` to `Gateway` or
`UDPRoute`. A missing, invalid, unauthorized, or deleted policy never programs
unlimited amplification — the next precedence level, ultimately the finite
default, applies. `mode: Unlimited` is accepted only together with
`acknowledgeUnsafeAmplification: true`. Factors must be finite, greater than
zero, and at most 1024; rejected values do not unprogram the route.

Ferrum materializes one physical UDP proxy per rule per attached listener port.
When one `UDPRoute` attaches to distinct Gateways or listeners sharing that
port, each surviving claim keeps the precedence above and the proxy fail-closed
aggregates them: a finite factor dominates Unlimited, the smallest finite factor
wins, and the proxy is unlimited only when every represented claim is explicitly
Unlimited. Listener and parentRef order cannot weaken that boundary.

Runtime accounting is **cumulative per admitted client request**. Several
backend replies that are each under `request_size × factor` still fail closed
once their sum exceeds the remaining budget. A zero-length response consumes
one unit of remaining budget (payload bytes are charged exactly when nonempty)
so packet count stays finite under a finite factor. The budget is stored on the
UDP session, so weighted multi-backend selection cannot reset or multiply it.
Idle cleanup and listener/route deletion tear the session map down with the
existing idle-timeout path; no extra maps keyed by client or route are added.

`UDPRoute.status.parents[].conditions` includes Ferrum
`UDPAmplificationProtection` with reasons `FiniteDefault`, `FinitePolicy`, or
`ExplicitUnlimited` only for a parent whose translator recorded that posture.
An unprogrammed parent — translation failure, unmatched listener, or any
parent that never materialized a proxy — reports `False` / `NotProgrammed`
with a fixed message and never inherits `FiniteDefault`. Condition messages
do not echo resource names, section names, numeric factors, or translator
errors. Shared-port sibling parents each receive the exact physical-proxy
protection after aggregation, so a materialized parent is never `NotProgrammed`
because another parentRef sorted first. When one parentRef materializes on
several UDP listeners (different ports), that parent reports the conservative
aggregate: `ExplicitUnlimited` if any listener is unlimited, `FinitePolicy` only
when every listener uses a finite policy, and `FiniteDefault` when at least one
uses the controller default.
Process-wide unlabeled counters
`ferrum_udp_amplification_responses_allowed_total`,
`ferrum_udp_amplification_responses_dropped_total`,
`ferrum_udp_amplification_policy_invalid_total`, and
`ferrum_udp_amplification_unlimited_total` never carry route, backend, source,
factor, or error-text labels.

Support boundary, stated exactly: Ferrum implements Gateway API `UDPRoute` with
a **single** rule, a weighted `backendRefs` set of up to 16 core `Service`
legs, and session-granular weighted selection. Ferrum does **not** claim
packet-level weighted drop precision, `ServiceImport` or any other
implementation-specific backend kind, or the upstream `GATEWAY-UDP` conformance
profile. The `spec.rules` limit is the one place where Ferrum declines an
upstream-valid object rather than rejecting a malformed one, and it is reported
that way — `Accepted=False` / `UnsupportedValue` on `spec.rules`, with
`ResolvedRefs` still evaluated on its own terms — so an operator can tell
"Ferrum will not serve this" from "this object is broken".

### Evidence

| Claim | Gate |
|---|---|
| Translation, admission, weighted sets, ReferenceGrant, status, same-listener conflict arbitration, update/delete | CI **Unit Tests** — `tests/unit/gateway_core/k8s_udproute_translation_tests.rs` |
| A translated `UDPRoute` binds a real UDP listener and a datagram reaches the backend it named, and returns | CI **Integration Tests** — `tests/integration/gateway_api_udproute_datapath_tests.rs`, shard `protocols-data-plane` |
| Two `UDPRoute`s on two UDP listeners serve only their own backends | same integration suite |
| A weighted `backendRefs` set is served live from its generated upstream, one leg per session for that session's lifetime | same integration suite |
| A leg naming an absent `Service` drops the datagram instead of answering it | same integration suite |
| Upstream `kind` black-box conformance for UDP | **not run** — the Trusted Cross Build Policy freezes adding that executable automation to the lab, so `GATEWAY-UDP` is not claimed |

The integration suite uses the production translator and the production
`start_udp_listener`; the only test-side substitution is a DNS override that
points the generated `<service>.<namespace>.svc.cluster.local` names at
loopback, where the pre-bound test backends listen.

## GRPCRoute predicate translation

`GRPCRoute.spec.rules[].matches[]` is translated on its own terms; a gRPC
predicate is never rewritten into an invented HTTP catch-all path, and it is
never dropped for being pathless.

| `matches[]` shape | Materialized as |
|---|---|
| `method.type: Exact` with `service` **and** `method` | Exact listen path `=/{service}/{method}` — the method predicate itself is fully represented by that listen path; the mandatory gRPC `content-type` gate still runs at request time |
| `method.type: Exact` with `service` only | Listen path prefix `/{service}/` — a gRPC `:path` always carries a trailing method segment, so this selects exactly that service |
| `service` written in fully-qualified `.pkg.Svc` form | The optional leading `.` is normalized away — a gRPC `:path` never carries it, so `.pkg.Svc` and `pkg.Svc` denote the same service and collapse onto the same route |
| `method.type: Exact` with `method` only | `/` listener plus a `mesh_route_dispatch` URI regex `/[^/]+/{method}` (the method literal is regex-escaped) |
| `method.type: RegularExpression` | **Not supported** — dropped fail closed (see below) |
| Header-only match (no `method`) | `/` listener plus the "any gRPC call" URI regex `/[^/]+/[^/]+` and the exact header predicates |
| Rule with `matches` omitted or empty | `/` listener plus the "any gRPC call" URI regex — the Gateway API defines this as every **gRPC** call on the route's hostnames, not every HTTP request |

`method.type: RegularExpression` is an implementation-specific Gateway API
extension that Ferrum does not implement. A gRPC `:path` is
`/{service}/{method}`, and an operator-supplied pattern can consume the `/`
delimiter through `.*`, a character class, or an encoded escape (`\x2F`,
`\u{2F}`) — wrapping the operand in a non-capturing group does not constrain it
to one path segment. Rather than emit a matcher that could silently widen a
route across service and method boundaries, the predicate is refused and the
match is dropped with a field-specific warning. Use `Exact` `service` /
`method` matches (including the service-only and method-only forms) instead.

**Every** emitted GRPCRoute match — including one whose predicate is carried
entirely by an exact `=/{service}/{method}` listen path or a `/{service}/`
prefix — additionally carries a `content-type` predicate. That gate is the
regex transcription of Ferrum's canonical **native**-gRPC content-type contract
(`proxy::backend_dispatch::is_native_grpc_content_type`): the
`application/grpc` essence followed by end-of-value, a `+` suffix, a `;`
parameter list, or optional whitespace leading to either, compared
case-insensitively. A GRPCRoute therefore only ever selects gRPC calls: neither
a pathless rule nor an exact gRPC path can capture ordinary HTTP traffic
sharing the same hostname and path.

`application/grpc-web` and `application/grpc-web-text` are **not** native gRPC
and are refused by the gate, exactly as the proxy's own dispatcher refuses
them — as are lookalikes such as `application/grpcfoo` and
`application/grpc-website`. gRPC-Web is served by configuring the trusted
`grpc_web` plugin, which verifies the request and rewrites it to native
`application/grpc` before backend dispatch; the route gate must not
independently bless the raw wire form.

A route-authored `content-type` header match replaces that gate (it is the more
specific operator intent), but it is validated against the same native contract,
so an operator header can only narrow the protocol boundary and never widen it;
a `content-type` predicate such as `text/plain`, `application/grpc-web`, or
`application/grpcfoo` drops the match fail closed. The generated
`mesh_route_dispatch` instance sets `reject_unmatched: true` unless another
**GRPCRoute** on the same listener contributes an unconditional match for the
same `(hostname, listen path)`.

Rule and match ordering is preserved: gRPC predicates sharing a listen path
collapse into one ordered dispatch-rule list (method-bearing before
header-count before route `creationTimestamp`, then namespace/name, rule
index, and match index), so fall-through between a specific rule and a later
broader rule behaves as written. Two GRPCRoutes only conflict when they claim
the *same* predicate on the same parent, hostname, and listen path; distinct
methods on the shared `/` listener are distinct routes, not a collision.

### HTTPRoute and GRPCRoute never merge

Gateway API v1.5.1 `GRPCRouteRule` states that "Merging MUST not be done between
GRPCRoutes and HTTPRoutes", and `GRPCRouteSpec` requires that when an HTTPRoute
and a GRPCRoute attach to the same listener with **any** intersecting hostname,
implementations accept exactly one of them.

Ferrum resolves that as a **whole-route** decision, before either object
materializes anything:

- The two routes are compared by oldest `metadata.creationTimestamp`, then
  `{namespace}/{name}` — the same deterministic tiebreaker as the same-kind
  path — and finally by `kind`, independent of the order objects are observed
  in. The `kind` tiebreak matters only here: `{namespace}/{name}` is unique
  within one kind, but an HTTPRoute and a GRPCRoute may share a name, and
  `metadata.creationTimestamp` has second granularity, so one `kubectl apply`
  of both ties on every Gateway API ordering field.
- Rule paths and match predicates are **not** consulted. An HTTPRoute catch-all
  and a GRPCRoute method predicate on the same host are a conflict even though
  their predicates are disjoint.
- The losing Route produces no proxy, no upstream, no plugin, and no
  materialized-parent record for the overlapping `(parentRef, listener)`
  claims. Sibling claims on other listeners are retained once port-aware
  representation applies. The overlapping claim is reported `Accepted=False`
  with `reason: Conflicted` (when every claim under that parentRef lost) or the
  parent stays `Accepted=True` when at least one listener claim survives, with
  a message naming the winner on the conflicting listener.
- Overlap is detected per listener and per hostname intersection. The resulting
  acceptance decision is per-`(parentRef, listener)`: a loss on one listener
  does not withdraw healthy sibling claims.
- Rejection does not cascade: Routes are considered once in the total Gateway
  API order, and a Route withdrawn after a loss on one listener is never
  admitted as a winner on that same listener. A later Route is therefore
  unaffected when it overlaps only that already-rejected claim.
- A Route keeps the other kind off a listener only while it serves something
  there. When every claim it makes on the listener's hostnames lost to an older
  Route (a hostless Route of another Gateway on the same port and path, for
  example), or was refused because two listeners claim the same host and path,
  a later Route of the other kind keeps the listener (issue #8091). All of these
  losses are settled in one pass over the Routes, oldest first.

"The same listener" means the **resolved** listener, not the literal
`parentRefs[]` entry. A parentRef is a selector, so the two are not
interchangeable:

- A wildcard reference (no `sectionName`, no `port`) and a reference pinning that
  listener by `sectionName` or `port` attach to the same listener and therefore
  contend, even though their selector shapes differ.
- Two wildcard references on one Gateway that `allowedRoutes.kinds` sends to
  *different* listeners never share one, so neither is rejected.
- ParentRefs are not independent acceptance compartments inside one Route for
  *unresolved* selectors, but once Ferrum can stamp a listener port onto the
  materialized proxy, a cross-kind loss is confined to the overlapping
  `(parentRef, listener)` claim. Surviving claims on other listeners keep their
  proxies and remain `Accepted` when at least one claim is programmed. Route
  status still echoes each parentRef the operator wrote — listener resolution
  is an internal arbitration detail.

Same-kind behavior is unchanged: two HTTPRoutes (or two GRPCRoutes) sharing a
`(hostname, listen path, listen_port)` still collapse into one ordered
dispatch-rule list, and only claim-for-claim collisions are resolved as
conflicts. A claim is identified by its resolved listener, hostname, path and
match, not by the parentRef spelling: a whole-Gateway reference and a
`sectionName` reference that make the same match on the same listener collide,
and the older route keeps it (issue #7845).

### Fail-closed match shapes

Shapes Ferrum cannot represent exactly are **dropped fail closed** with a
field-specific translator warning (`GRPCRoute {ns}/{name}
rules[i].matches[j] dropped fail-closed: …`) rather than widened. The
`Exact` operand grammars are exactly the ones the v1.5.1 CRD enforces, so a
predicate the API server would have admitted is never rejected and a
hand-authored one that it would have rejected never reaches routing state:

- `method.type: RegularExpression`, and any `method.type` other than `Exact`.
- A `method` block with neither `service` nor `method`.
- An `Exact` `service` that is empty, longer than 1024 bytes (the CRD's
  `MaxLength=1024`; both grammars are ASCII-only, so bytes and characters
  coincide for any operand the API server could have admitted), or does not
  match `^\.?[a-z_][a-z_0-9]*(\.[a-z_][a-z_0-9]*)*$` (applied
  case-insensitively) — so a leading digit or hyphen, an empty dotted segment,
  a path separator, a percent escape, or whitespace is refused.
- An `Exact` `method` that is empty, longer than 1024 bytes, or does not
  match `^[A-Za-z_][A-Za-z_0-9]*$` — a single protobuf identifier, so a dot or
  hyphen is refused here even though `service` allows the dot.
- A `content-type` header match whose value is not a native gRPC media type — it
  would replace the protocol gate and widen the route onto non-gRPC traffic.
- `headers[].type: RegularExpression`, or a header match missing `name` or
  `value` — only `Exact` header matches are translated. An HTTPRoute with such a
  match is refused as a whole instead. In both, a later entry for the same
  header name is ignored.
- An **explicit** `method: null` or `headers: null`. An explicit null is
  malformed input, not an omission: reading it as absent would widen `method`
  into the any-gRPC-call predicate and `headers` into the headerless match.
  *Omitting* either field keeps its documented meaning — an omitted `method`
  matches any gRPC call on the route's hostnames, and omitted `headers` adds no
  header predicate.
- A **present but non-string** `method.service` or `method.method` (including an
  explicit null). Reading it as an omission would silently degrade an exact
  `=/{service}/{method}` listener into the far broader method-only or
  service-only shape.
- A match entry carrying **both** `method` and Ferrum's hand-authored
  `matches[].path` extension. `path` is not a GRPCRoute CRD field (the API
  server prunes it), and Ferrum's plan is a single listen path *or* a single URI
  predicate, so honoring either half alone would discard the other and widen the
  match. Use one or the other.

Refusal warnings never echo the operator-supplied operand or header value back,
since both are unbounded, attacker-influenceable input.

A rule whose every match is dropped materializes no route, so its parent status
is not reported as programmed.

## Gateway listener realization

How Gateway API listeners become sockets and port-scoped routes.

### Port-aware routes

Ferrum materializes Gateway API HTTP-family
routes with the admitting listener's identity, so listeners of one Gateway are
distinguishable both in the route table and on the wire:

- The admitting listener's port is stamped on `Proxy.listen_port`, and its TLS
  class on the namespace-qualified `GatewayConfig.http_tls_listen_ports`
  (`(namespace, port)`). Both are read from **that listener's own policy** — a
  sibling listener sharing a port number never reclassifies another's routes.
- A declared Gateway `parentRef` that resolves no concrete, materializable
  listener — an absent Gateway, a hostname / sectionName / port / policy gate
  that clears no listener — materializes **nothing** for that parent (no proxy,
  upstream, plugin, or materialized-parent record) and contributes **no**
  HTTPRoute/GRPCRoute conflict key or cross-kind arbitration claim. Status stays
  `Accepted=False` with `NoMatchingParent` / `NotAllowedByListeners` /
  `NoMatchingListenerHostname` rather than `Programmed` or `Conflicted`. The
  listener-less, port-agnostic claim (and its cross-kind arbitration) survives
  only for the deliberately parentless legacy shape (`spec.parentRefs` absent).
- `GatewayListenerManager` (`src/proxy/gateway_listener.rs`) binds a real
  socket for every declared listener port in `file`, `database`, and `dp` mode,
  alongside the global `FERRUM_PROXY_HTTP_PORT` / `FERRUM_PROXY_HTTPS_PORT`
  sockets. Two same-protocol listeners such as `:80` and `:8080` therefore both
  serve, and each request matches only the route attached to the listener it
  arrived on.
- A route attaches to every listener its parentRef selects, and each listener
  materializes it with **that listener's own** effective hostnames (the route
  hostnames intersected with the listener hostname). A hostless route on a
  Gateway with a hostname-less `plain` listener and a hostnamed `https`
  listener is served on both: any host on `plain`, the listener hostname on
  `https`. Each of those per-listener claims is arbitrated like any other
  route claim (next item), so a hostnamed claim that overlaps another route on
  the same path and port loses or wins on its own, and never takes the rest of
  the configuration down. Where the route's catch-all claim and a hostnamed
  claim would share one port, the single catch-all proxy serves both listeners
  on that socket. That hostnamed claim has no arbitration weight of its own: it
  cannot take the listener, hostname or path from another route, nor lose
  them while the catch-all proxy keeps answering for it. If the catch-all
  claim is refused or loses arbitration, the hostnamed listener's claim on
  that port goes with it and is reported `Conflicted` too (issue #7845).
- Two routes that share `(hostname, listen path)` on **different** listeners
  validate and serve independently. Routes whose hosts overlap on the same
  listen path and port in one serving namespace (one data-plane route table)
  are arbitrated by the controller with the data plane's own
  `Overlapping host+listen_path` rule: the older route (oldest
  `creationTimestamp`, then `{namespace}/{name}`) keeps the path, and the newer
  route is reported `Conflicted=True` on that parent and not served there,
  while its other claims keep serving. Two different specific hostnames do not
  overlap and both serve. A hostless (catch-all) default route and a hostname
  route on the same path and port are **not** both served, although the
  Gateway API would serve both with hostname precedence; only the older one
  serves that path. The claims are derived per serving namespace, so a route
  whose parents span several namespaces is arbitrated in each of them. After
  materialization the translator re-checks the published route proxies with the
  same rule; a route proxy that still overlaps an older route proxy, or a proxy
  of another source such as an Istio `VirtualService` or a GAMMA Service route
  (which keeps serving), is withdrawn and reported `Conflicted`, so two Gateway
  API route proxies, or a route proxy and a proxy of another source, are never
  published as an overlapping pair.
- A Route that loses cross-kind arbitration on one listener retains healthy
  sibling claims on other listeners. The arbitration domain is the resolved
  `GatewayApiListenerKey`, not the numeric port, so sibling listeners that
  merely share a port are independent.
- Same-kind route merging keys on the **exact admitting listener**, never on the
  numeric port. Two Gateways (or two sibling listeners) sharing a port never
  have their dispatch rules or default backends combined, because Gateway API
  attached each Route to only one of them. If two different listeners would
  materialize the *same* `(namespace, hosts, listen path, listen port)` slot,
  that claim is physically ambiguous — one socket, one route-table slot, two
  contracts — so **both** sides are refused with a translator warning rather
  than letting observation order decide. Same-port listeners with disjoint
  hostnames are unaffected and keep serving independently.
- **That refusal is carried into Route status, not only into the data plane.**
  Every refused claim marks its `status.parents[]` entry `Conflicted=True` with
  a message naming the refused listener by identity. When the parentRef has no
  surviving claim left — no other listener, no other rule or path — it also
  reports `Accepted=False` and `Programmed=False` with `reason: Conflicted`, so
  a Route can never advertise a materialized Ferrum parent for a slot the
  translator withdrew. A parentRef that still serves through a sibling listener
  or a sibling claim stays `Accepted=True` / `Programmed=True` and reports only
  the conflict; other parentRefs of the same Route, and `status.parents[]`
  entries owned by other controllers, are untouched. Both colliding Routes are
  reported identically regardless of the order the objects are observed in.
- A numeric port claimed by two listeners with incompatible physical shapes is
  refused at admission. The winner is never chosen by observation order; it
  follows Gateway API listener precedence (GEP-1713: the first listener in the
  precedence list MUST be accepted, later conflicting listeners MUST be
  `Conflicted`), applied across parents because the socket is process-wide:
  **every Gateway's own listeners form the first tier**, then **each
  ListenerSet** in the global oldest-`creationTimestamp`, then
  `{namespace}/{name}` order. When the first tier holding a claim on the port
  is compatible with itself, it keeps the port and only the later incompatible
  claims are refused (`Conflicted=True`), so a tenant ListenerSet cannot take
  down a Gateway's or an older ListenerSet's listener (advisory
  `GHSA-496f-3547-p3fw`). When the first tier is itself incompatible — two
  peer Gateways, or one Gateway's or one ListenerSet's own listeners —
  **every physically competing effective claim fails closed** rather than one
  silently winning the socket, and no later ListenerSet may take the port
  over. Three shapes qualify:
  - **HTTP-family vs raw TCP/TLS-passthrough stream on one TCP port**
    (`ProtocolConflict`). One socket serves one family. UDP/DTLS on the same
    number is a different transport and is never part of this conflict.
  - **plaintext vs an effective TLS-serving claim on one port**
    (`ProtocolConflict`). A socket is one or the other. Listeners with
    unresolved or unauthorized certificate groups do not count as effective
    TLS claims and cannot poison a healthy plaintext slot.
  - **effective TLS serving plans from more than one Gateway namespace that
    resolve to different complete credential sets** (`HostnameConflict`).
    Ferrum retains every admitted listener-owned certificate as an SNI
    candidate within a Gateway namespace. Across namespaces there is no
    further arbitration, so disagreeing complete sets would make one socket
    present a foreign Gateway's certificate.

  Differing `tls.certificateRefs` on their own are deliberately **not** a
  conflict. Gateway API v1.5.1 defines HTTP-family listener distinctness on
  `(port, hostname)` and states that "the `tls` field is not used for
  determining if a listener is distinct", so sibling HTTPS listeners on one port
  with disjoint hostnames and different `certificateRefs` stay `Accepted`.
  Within a namespace, disjoint hostname listeners retain their complete
  listener-owned certificate groups and materialize independently through SNI
  selection. An unresolved, unauthorized, oversized, or hostname-colliding
  group is withdrawn atomically rather than partially served.
  A cross-namespace ListenerSet competes in its attached Gateway namespace's
  physical plan rather than its own resource namespace. Its admitted
  listener-owned certificates can extend that plan, but it cannot mint a
  process-global default certificate from a namespace that contains no managed
  Gateway.

### Listener lifecycle

The listener set is reconciled on every
config publication, so reload / update / delete / withdrawal reach the sockets
without a restart. These bounds are deliberate and tested:

- **Routing admission is generation-bound.** The atomic `RequestEpoch` that
  publishes a new route table also publishes that generation's listener
  admission, derived from the previous reconcile decision and the listener plan
  it was made against (issue #5914):
  - a port whose planned identity (class, bind address, mesh direction,
    process-global ownership, or plan refusal) is unchanged keeps its
    decision, so a live listener and the single-listener Service remap onto it
    keep serving through the reload;
  - a new port is pending (or refused, if the plan itself refuses it, such as a
    reserved port): its listener-scoped routes fail closed on exact,
    prefix, regex, cached, global-socket, and single-listener-remap lookups;
  - a changed or withdrawn port that already had a decision and owns a Gateway
    listener socket is refused (a changed port that is still pending stays
    pending, since its socket's accept gate is closed),
    also as a frontend port, so its still-open socket never serves under the
    old identity or falls back to port-agnostic routes;
  - refusals held for retiring sockets are kept;
  - a route withdrawn from the process-global proxy port never refuses that
    frontend, which keeps serving its port-agnostic routes;
  - a refusal on a process-global proxy port (a wrong-class route, or a
    dedicated Sidecar ingress bind on it) refuses only the routes scoped to
    that port. The frontend has no stale socket identity, so every
    port-agnostic route it serves, in every namespace, keeps serving
    (issue #5922).

  A generation with no prior decision (startup) is wholly pending. The carried
  admission is never less strict than the one it replaces: only a reconcile of
  the exact config generation can widen it. Reconcile derives its decision from
  that exact config snapshot and acknowledges only while the same config
  generation is still current; a stale pass is discarded, opens no accept
  gate, and the latest generation is reconciled immediately. So a new route
  table can never gain admission from an older generation's decision for a
  port that generation did not decide identically, while complete prior
  snapshots stay intact for requests already in flight.

- **Withdrawal is fail-closed but not instantaneous at the socket.** Routes are
  withdrawn by the atomic config swap that *precedes* the listener reconcile, so
  a withdrawn listener's port answers `404` from that instant — it can never
  stale-route. The socket itself stops accepting as soon as the accept loop
  observes its per-listener shutdown signal and then drains in-flight requests
  under the normal graceful-shutdown budget.
- **A listener port that cannot be bound is reported, not fatal.** A same-class
  process-global proxy frontend on the exact requested port already satisfies
  the Gateway listener: the router sees that accepted port, so the dynamic
  manager binds no duplicate socket and reports no failure. A wrong-class
  global proxy frontend, an admin / control-plane listener, or a TCP/TLS stream
  proxy on the port is refused; a port the process lacks permission to bind
  (`:80` / `:443` without `CAP_NET_BIND_SERVICE`) fails and is retried. Either
  way the failure is logged and surfaced on
  `GatewayListenerManager::bind_failures`, and routes scoped to a genuinely
  refused or bind-failed listener stay unreachable rather than being served
  somewhere else. Once the matching generation is acknowledged, both admission
  refusals and ordinary OS bind failures suppress the intentional
  Service-fronted remap. A wrong-class route or a dedicated Sidecar ingress
  bind on a process-global proxy port is also rejected by config validation
  (file load and reload, `ferrum-edge validate`, database startup and poll,
  and the database-mode Admin API with `409`), so it cannot be published there.
  A control plane cannot know each data plane's frontend ports and skips the
  check; a data plane only warns and relies on the runtime refusal above, and
  a mesh proxy owns no process-global frontend to check against (issue
  #5922).
- **An HTTP↔HTTPS class flip retires the old generation first.** The retiring
  accept-loop task is awaited before the replacement binds, so extra
  accept workers sharing the exclusive listen socket never overlap a
  plaintext generation with a TLS replacement. Already accepted connections keep draining.
- **A replacement serves in the reconcile that binds it.** Every accepted
  connection carries the identity of the listener that accepted it, and
  retiring a listener whose class, bind address, or mesh direction changed (or
  that was withdrawn) retires that identity before the pass publishes. A
  replacement that binds in the same pass is admitted at once, so new
  connections are served under the new class as soon as that reconcile opens
  its accept gate, not on the next retry tick. Retiring the old listener also
  shuts its connections down gracefully, as process shutdown does: they take
  no new requests, an idle HTTP/1 keep-alive connection is closed with no
  response, and HTTP/2 connections receive `GOAWAY`. HTTP/3 connections
  receive `GOAWAY` too, except when `FERRUM_SHUTDOWN_DRAIN_SECONDS` is `0`,
  where the QUIC endpoint can close before it is sent. A request
  already in flight keeps the class it was admitted with and runs to
  completion. HTTP/1 adds `Connection: close` to it if its response headers
  were not sent yet, and closes the connection afterwards. An HTTP/3 request
  still running when the old listener's `FERRUM_SHUTDOWN_DRAIN_SECONDS` budget
  ends is cut off when its QUIC endpoint closes (at once when that budget is
  `0`). A request that still reaches an old connection after the retirement,
  racing that close, is answered `421 Misdirected Request` (gRPC
  `UNAVAILABLE`; HTTP/1 also closes the connection), or, for an HTTP/3 stream
  that arrives after the server sent `GOAWAY`, refused with
  `H3_REQUEST_REJECTED`. It is never routed under the old class. A client that
  retries on a new connection with the replacement's protocol (HTTPS after an
  HTTP→HTTPS flip, plaintext HTTP/1.1 or HTTP/2 after an HTTPS→HTTP flip, since
  only an HTTPS listener serves HTTP/3) reaches the replacement once it is
  bound, normally in the same reconcile. If the old
  listener does not finish retiring within 10 seconds (for example while its
  HTTP/3 connections drain), the replacement is deferred to the next reconcile
  and an early retry can be refused. A client that does not retry a request
  whose idle keep-alive connection was closed sees that request fail (issues
  #5921, #7804).
- **A listener that stops serving is rebound.** A started listener whose accept
  loop later ends — cleanly, with an error, or by panic — is reaped on the next
  reconcile, surfaced as a bind failure, and rebound; finished drains are reaped
  too, so completed handles never accumulate for the life of the process.

**Listener status for a refused port.** The same-port incompatible-shape
refusal is reported on the refused listener's own `status.listeners[]` entry
(Gateway or ListenerSet), not only as a translator warning. The message says
whether the claim lost to a higher-precedence listener ("is already claimed by
a higher-precedence listener…") or the port was withdrawn for every claimant
("…so every conflicting claim on this port is refused"); neither names another
tenant's objects. Every refused effective claim reports `Conflicted=True`
(`ProtocolConflict` for plaintext-vs-effective-TLS, `HostnameConflict` for
cross-namespace effective TLS slots that resolve to different credentials),
`Accepted=False` with `PortUnavailable`, and `Programmed=False`. `ResolvedRefs`
still describes that listener's own references, which the port conflict does not
invalidate. A listener that is merely a same-namespace TLS sibling with a
different `certificateRef` is not refused for that reason alone and keeps its
ordinary status while materializing with its own SNI candidate.

### HTTP/3

When `FERRUM_ENABLE_HTTP3=true` and
frontend TLS is configured, every TLS-class Gateway listener port also gets its
own QUIC socket, added, withdrawn and class-flipped with its TCP listener. Two
TLS listener ports are therefore reachable over HTTP/3 as well as HTTP/1.1 and
HTTP/2. `Alt-Svc` is advertised per frontend port and only where a QUIC socket
really exists, so a client is never steered from a port-scoped listener to the
global HTTPS port whose route table cannot match the port-scoped route. A port
whose QUIC bind fails keeps serving H1/H2, reports the failure on
`GatewayListenerManager::bind_failures`, advertises no HTTP/3, and is retried.

A UDP/DTLS stream proxy on the same **numeric** port is a QUIC-only conflict:
TCP and UDP are independent socket namespaces, so the HTTPS TCP listener stays
bound and keeps serving H1/H2. The optional QUIC half is refused with a bounded
`udp_stream_collision` reason, `ensure_quic_in_pass` is not called while the
claim exists, and the TCP port is **not** added to the whole-listener
refused-route set. Adding the UDP/DTLS claim on reload drains only QUIC
(existing H1/H2 connections continue); removing it starts QUIC on the
already-running TCP listener. A stale reconcile cannot restore QUIC after a
newer epoch reserved the UDP port.

A UDP/DTLS stream claim on an HTTPS port disables only that port's QUIC half;
the Gateway and stream listener managers share a UDP-port ledger and briefly
retry `EADDRINUSE` during handoff (#5843). Retries are bounded and apply only to
ports a Ferrum listener holds, recently released, or locally retired; when the
budget runs out the result is the ordinary bind failure, which is retried as soon
as the other side releases the socket (budget details:
`src/proxy/udp_port_handoff.rs`). TCP/TLS raw-stream
collisions still refuse the whole HTTP-family listener; plaintext HTTP
listeners remain unaffected by UDP/DTLS same-port claims.

### Single-listener remap

When the whole route table declares exactly one listener port of a protocol
class, a request arriving on the global process bind of that class is also
served by it. This exists for the Service-fronted topology, where a `Service`
maps the Gateway listener port (`:80`) onto the pod's `FERRUM_PROXY_HTTP_PORT`
(`:8000`). The remap is admitted only while that listener port is itself admitted
for the current generation: an admission-refused, bind-failed, withdrawn, or
retiring port is never served through it. With two or more same-class listener ports the remap is off and
only an exact listener match serves, because the request would otherwise be
ambiguous.

## Rule-filter admission

Every rule in an `HTTPRoute` / `GRPCRoute` is validated before any route
configuration is emitted, so a supported rule never makes an unsupported
sibling look programmed. Beyond the per-filter field inventory, the shapes
below are refused rather than partially honored.

The status reason follows **what** is wrong, never which CRD mechanism
(`Pattern`, a required field, or an `XValidation` CEL rule) forbids it. A file-
or CP-delivered object never passed through the API server, so Ferrum re-checks
every one of these itself.

- **`IncompatibleFilters`** — the rule's filter *set* cannot be honored as
  declared: filters that conflict with each other, a filter type the route kind
  does not carry, or a filter type or field Ferrum does not implement. This is
  upstream's own definition of the reason, whose documented example is
  `URLRewrite` + `RequestRedirect` — a combination the CRD also forbids with CEL.
- **`Invalid`** — a bad *value* inside one filter: malformed, missing where
  required, or inconsistent with the rest of that filter or its rule.
- **`UnsupportedValue`** — a CRD-valid value Ferrum declines to implement or
  refuses by policy.

| Shape | Status | Why |
|---|---|---|
| An HTTPRoute `matches[].headers[].type` or `matches[].queryParams[].type` other than `Exact` | `Accepted=False` / `UnsupportedValue` | Ferrum matches headers and query parameters by exact value only. Serving the other matches of the route would hide that this one gets no traffic. As upstream requires, a later entry for the same header name (case-insensitive) or query parameter name is ignored, so it refuses nothing. |
| An HTTPRoute header or query parameter match without `name` or `value` | `Accepted=False` / `Invalid` | The match is incomplete, so it cannot select requests. |
| An HTTPRoute `matches` value of the wrong JSON type, such as `headers` that is not an array or a `type` that is not a string | `Accepted=False` / `Invalid` | Reading it as absent would drop the predicate and select more requests than the route asks for. |
| `URLRewrite` + `RequestRedirect` in one rule | `Accepted=False` / `IncompatibleFilters` | A redirect answers the request itself, so the rewrite could never be applied. Honoring one would silently drop the other. |
| A repeated `RequestHeaderModifier`, `ResponseHeaderModifier`, `RequestRedirect` or `URLRewrite` in one rule | `Accepted=False` / `IncompatibleFilters` | Upstream declares these at most once per rule; a repeat is a conflicting declaration, and taking the first would discard the second. |
| `URLRewrite` on a `GRPCRoute` | `Accepted=False` / `IncompatibleFilters` | Upstream's GRPCRoute filter enum carries no `URLRewrite`. |
| An unknown field inside `URLRewrite.path` or `RequestRedirect.path` (for example `replaceQuery`) | `Accepted=False` / `IncompatibleFilters` | A filter field Ferrum does not implement, exactly like an unhandled field elsewhere in a filter. |
| `URLRewrite` or `RequestRedirect` `path.type: ReplacePrefixMatch` with a non-`PathPrefix` match in the rule | `Accepted=False` / `Invalid` | There is no matched prefix to rebase. Upstream is stricter (exactly one `PathPrefix` match); Ferrum also accepts several `PathPrefix` matches and a match-less rule, each rebased against its own prefix. |
| `URLRewrite.path` or `RequestRedirect.path` carrying the modifier field of the other `type` (`type: ReplaceFullPath` with `replacePrefixMatch`, or the reverse), or missing the selected type's field | `Accepted=False` / `Invalid` | Only the selected type's field is honored, so the other replacement would be silently dropped. |
| An unknown `URLRewrite` or `RequestRedirect` `path.type` | `Accepted=False` / `UnsupportedValue` | A newer channel may add an enum member Ferrum has not implemented yet. |
| `RequestHeaderModifier` `set` / `add` / `remove` of `X-Ferrum-Hops`, or `set` / `add` of an `x-consumer-*` or `x-path-param-*` header (any case, `_` read as `-`) | `Accepted=False` / `UnsupportedValue` | The gateway owns these request headers: the hop count stops request loops, and the other two carry what the gateway asserts to backends. |
| `ResponseHeaderModifier` naming a hop-by-hop or framing response field | `Accepted=False` / `UnsupportedValue` | Ferrum strips those from backend responses by design; reintroducing one from a route filter would punch a hole in the proxy boundary. |
| `ResponseHeaderModifier` `set` / `add` / `remove` of `grpc-status`, `grpc-message` or `grpc-status-details-bin` (any case, either route kind) | `Accepted=False` / `UnsupportedValue` | A Trailers-Only gRPC response — how servers report most errors — carries its terminal status in the one HEADERS frame the filter edits, so the filter could turn a failed RPC into `grpc-status: 0` or strip its outcome. HTTPRoute is covered too because it can carry gRPC traffic. |
| A malformed header name/value, rewrite hostname, or replacement path | `Accepted=False` / `Invalid` | The generated dispatch plugin applies the same gates, so admitting it would leave an "Accepted" route carrying configuration no data plane can load. |
| Any other value a plugin generated from the route refuses | `Accepted=False` / `UnsupportedValue` | Every configuration a route generates is checked the way a data plane checks it before the route joins the translation. The message quotes the failed check. |
| A `RequestRedirect` replacement path that is relative, carries a query or fragment, contains a `.` / `..` segment, or contains whitespace, a control character or a character outside ASCII | `Accepted=False` / `Invalid` | The same absolute/canonical gate as `URLRewrite`. The path becomes the `Location` header value, which carries printable ASCII only, and a corrupted `Location` (or a refusal of every matching request) would be the alternative, so the route is refused at translation. An empty `replacePrefixMatch` strips the matched prefix, and an empty `replaceFullPath` redirects to `/`; both are admitted. |

### `URLRewrite` prefix rewriting

`ReplacePrefixMatch` reproduces the upstream `HTTPPathModifier` table. Upstream
prefix matching is path-element aware, so `/foo/` and `/foo` select the same
requests and must rewrite identically; Ferrum's dispatch plugin strips a literal
byte prefix, so the translator canonicalizes the matched prefix by dropping a
trailing separator and reducing the root `PathPrefix: /` to the empty prefix
(strip nothing, prepend). An empty `replacePrefixMatch` normalizes to `/`.
A `PathPrefix` match with no `value`, and a match with no (or a null) `path`,
rebase against `/` — upstream's default, and where routing already places such
an entry. The same prefix resolution — including the empty-replacement
normalization, through one shared helper — applies to `RequestRedirect`
`ReplacePrefixMatch`, where the table gives the `Location` path and the
original query string is preserved.

| Request path | Prefix match | Replacement | Forwarded path |
|---|---|---|---|
| `/foo/bar` | `/foo` | `/xyz` | `/xyz/bar` |
| `/foo/bar` | `/foo/` | `/xyz` | `/xyz/bar` |
| `/foo/bar` | `/foo` | `/xyz/` | `/xyz/bar` |
| `/foo` | `/foo` | `/xyz` | `/xyz` |
| `/foo/` | `/foo` | `/xyz` | `/xyz/` |
| `/foo/bar` | `/foo` | *(empty)* or `/` | `/bar` |
| `/foo` | `/foo` | *(empty)* or `/` | `/` |
| `/bar` | `/` | `/xyz` | `/xyz/bar` |

The query string is carried separately and is never rewritten. Gateway API
proxies are generated with `strip_listen_path: false` and no backend path
prefix, so the rewrite is the only path mutation on the request — a path is
never stripped and replaced twice. `hostname` rebases the forwarded
`Host` / `:authority` only: it does not change backend selection, upstream SNI,
or `BackendTLSPolicy` verification.

### `ResponseHeaderModifier` and response trailers

The translator projects the filter onto route-local response-transform rules
carried by the rule's dispatch entry, and auto-emits a rules-free
`response_transformer` on that proxy to consume them. That consumer is additive
to a same-name **global** `response_transformer` (issue #4304): global static
rules run first and the matched route's rules run last, so a route `set` wins a
name the global also writes, while unrelated global rules keep applying.

A response-header policy governs the response **trailers** of the requests it
applies to, because a route override can name any field at request time and a
field the backend sent only as a trailer would otherwise slip past it. The
gateway's response-trailer governance therefore drops the non-reserved backend
trailers of every request a filtered rule matches — this is a suppression, not a
modification: `ResponseHeaderModifier` never rewrites a trailer.

That cost is **per request, not per proxy**. The generated consumer carries no
rules of its own, so it declares a request-conditional trailer policy
(`RequestConditionalUnbounded`): the fail-closed drop applies only when the
matched dispatch rule published a response transform for that request. This
matters because same-kind routes that share a hostname, listener and path merge
onto one proxy with one consumer — two GRPCRoutes whose method-only,
header-only or match-less rules all land on `/`, or two HTTPRoutes on one
`PathPrefix` where one rule is header-gated. A sibling there, possibly another
team's route, keeps its application trailers.

For a native gRPC call the practical contract is:

- **Preserved**: the response message and streaming, and the terminal
  `grpc-status` / `grpc-message` / `grpc-status-details-bin` fields.
- **Modified**: the response's initial metadata (the HEADERS frame), which is
  what upstream defines the filter to act on.
- **Dropped**: other application trailers of the requests that rule matches.

A sibling rule — on the same route, or on another route merged onto the same
proxy — that declares no response-header filter keeps its application trailers,
so the cost is scoped to the rules that opt in. Operators who need application
trailers on a gRPC route should not attach a `ResponseHeaderModifier` to that
rule. An operator-authored `response_transformer` with its own static rules is
different: it governs every response on its proxy, as it always has.

The filter may not name the terminal fields themselves: a response-side `set`,
`add` or `remove` of `grpc-status`, `grpc-message` or `grpc-status-details-bin`
is refused with `UnsupportedValue` (see the table above).

## Rule timeouts

`HTTPRoute.rules[].timeouts` is a standard-channel field on the pinned `v1.5.1`
CRDs. GRPCRoute defines no such field, so a GRPCRoute rule carrying one keeps the
`UnsupportedValue` refusal. Rule `retry` composes with it; see
[Rule retry](#rule-retry).

**Admission.** Both values are Gateway API durations (GEP-2257), checked against
the CRD pattern `^([0-9]{1,5}(h|m|s|ms)){1,4}$` and summed the way Go's
`time.ParseDuration` sums them (`1s1s` is two seconds). The CRD's CEL rule is
re-checked too: when both are set and `request` is not the zero duration,
`backendRequest` may not exceed it. A value outside the grammar, a non-string
value, a non-object `timeouts`, and a CEL violation are `Accepted=False` /
`Invalid`; a `timeouts` sub-field the CRD does not define is
`UnsupportedValue`. No diagnostic echoes the offending value.

**Projection.** Each rule's `timeouts` land on that rule's own
`mesh_route_dispatch` entry: `request` as `request_timeout_ms`, `backendRequest`
as both `timeout_ms` (the attempt's header wait and idle gap) and
`attempt_timeout_ms` (the attempt's total duration), or as
`timeout_disabled: true` alone for `0s`. A path-only rule that
carries `timeouts` still emits its own dispatch entry, so the policy applies to
exactly the requests the rule matches. Nothing is written onto the generated
proxy or upstream, so a sibling rule — on the same route, or on another route
merged onto the same proxy — keeps the proxy defaults (a 30 s per-attempt read
bound and no total deadline). A rule with `timeouts` but no `backendRefs` and no
`RequestRedirect` answers HTTP 500, like a filter-only rule. Removing `timeouts`
withdraws the policy on the next reconcile.

**`backendRequest`** bounds one backend attempt from the moment it is handed
to the backend until its full response has been received, as upstream v1.5.1
defines it. The budget starts once every gateway- and client-side step of the
attempt is done (collecting a buffered client body, request-body hooks, DNS,
backend admission) and the dial, stream open or send begins; a retry attempt is
handed over from its start. It also keeps bounding the wait for the response
head and every idle gap between response frames, as before.

| Request | Expiry before the response head | Expiry while the body streams |
|---|---|---|
| HTTP/1.1, HTTP/2 or HTTP/3, not gRPC | The attempt is cancelled and the client gets the ordinary backend-timeout `504` (`{"error":"Backend timeout"}`), charged to the backend. Only the attempt ends: when the rule's `retry` lists `504`, the next attempt runs under a **fresh** budget | The body ends with a timeout error exactly like the `request` cut below: the HTTP/2 stream is reset, the HTTP/1.1 connection is closed and the HTTP/3 stream is reset with `H3_REQUEST_CANCELLED`; a backend `Content-Length` stays advertised on HTTP/1.1 and HTTP/2, `body_error_class` is `read_write_timeout`, and the cut is not charged to the backend. A response whose head reached the client is never retried |
| gRPC / gRPC-Web, any frontend | Folded into the RPC deadline, anchored when the rule is selected (see the known deviations below): the earliest of that budget, `request` and any client `grpc-timeout` / `grpc_deadline` budget wins, the backend is told the remaining budget in `grpc-timeout`, and the client gets `DEADLINE_EXCEEDED`. When the attempt budget binds and expires after the request was sent — waiting for the response head, or collecting a buffered response body — the terminal is `Backend deadline exceeded`, charged to the backend's circuit breaker and passive health exactly like a stalled backend under the header wait; the spent attempt budget ends there, so response plugins such as CORS decorate that terminal without turning it into the gateway's own `Deadline exceeded at gateway` (#5744). Those plugins are bounded as over the gateway's own deadline terminal: a response-replacing plugin is skipped, other hooks get one poll, and pending work continues detached, so none can hold the terminal or reword it. On every frontend — the HTTP/3 bridge's gRPC and gRPC-Web pass-through dispatch included — each retry attempt re-arms a fresh budget, and retry backoff is bounded by the total alone | `DEADLINE_EXCEEDED` trailers before response DATA, a stream reset after it |

`request`, when set, still bounds the whole transaction: an attempt never runs
past it, the earlier of the two instants wins, and when both expire together
the `request` terminal stands, so a spent transaction is never retried. A cut
that the gateway cannot tell apart from a slow-reading client is health-neutral,
as for `request`. `0s` explicitly clears the proxy's default bound for the rule
and sets no per-attempt budget. An attempt the gateway cancels while its
response body is still being read into a buffer (a small `Content-Length`
response, or one a response-body plugin buffers) is answered `504` like a
pre-head expiry, and its retry replays the request body the attempt retained
at the handoff.

**Every response longer than the budget is cut.** The budget bounds the whole
response, so a large but fast download, a Server-Sent Events stream, a long
poll, and a server-streaming gRPC call all end at `backendRequest`, not only a
body trickled inside the idle gap. Size it for the longest complete response
the rule must serve. A streamed (unbuffered) upload travels with the backend
exchange: the upload time after the handoff counts against the budget, and an
expiry while it is still streaming is charged to the backend.

**Known deviations:**

- **gRPC budget start.** A gRPC or gRPC-Web budget is anchored when the rule is
  selected, not when the attempt is handed to the backend, which is stricter
  than upstream: gateway-side time before the handoff (collecting a buffered
  upload, DNS, admission, connection acquisition) counts against the first
  attempt. An expiry before the request was sent stays health-neutral. The
  budget rides the call's single absolute RPC deadline, which the `grpc_deadline`
  plugin, the gRPC dispatchers and every gRPC-Web pass-through bound share from
  before dispatch; starting it at the handoff needs each of those dispatchers
  to re-arm that deadline from inside its own send path. This is intentional
  (decided in #5734): the only difference is a few milliseconds of gateway-side
  work on the first attempt, and retries already start a fresh budget.
- **gRPC budget expiry is not retried.** gRPC calls are retried only after
  connection failures, so a call whose attempt budget expired ends with
  `DEADLINE_EXCEEDED` even when the rule's `retry` lists `504`. The gRPC retry
  path replays only calls that never reached the backend; retrying an expiry
  would replay a call the backend already received, which that policy does not
  do. This is intentional (decided in #5734): replaying an RPC that reached the
  backend can run a non-idempotent call twice, gRPC's own retry design
  (gRFC A6) retries only calls that received no response headers, and Gateway
  API defines no GRPCRoute `retry` field.

The HTTP/3 bridge to HTTP/1.1 and HTTP/2 backends collects a buffered response
body (a response-body plugin or `response_body_mode: buffer`) inside the
attempt under an attempt budget, as HTTP/1.1, HTTP/2 and the native HTTP/3
backend pool do, so an attempt budget that expires while that body is
collected is retried like one that expires before the response head (#5738).

The upstream `HTTPRouteTimeoutBackendRequest` test delays only the response
head, which every frontend bounds.

**`request`** is one absolute deadline, anchored to the instant the request was
received and armed once the rule is selected, so request-phase time counts
against it and no retry re-arms it:

| Request | Expiry before the response head | Expiry while the body streams |
|---|---|---|
| HTTP/1.1, HTTP/2 or HTTP/3, not gRPC | The in-flight attempt or retry backoff is cancelled — and no new attempt starts once the budget is spent — and the client gets `504` `{"error":"Request timeout"}`. Never retried. The transaction log names the phase in metadata `route_request_timeout`: `dispatch` when the backend held the cancelled attempt (error class `read_write_timeout`, charged to that backend, `X-Gateway-Error: backend_timeout`), `before_dispatch` when the attempt had not yet been handed to a backend, and `retry_backoff` (both the health-neutral `dispatch_policy_rejected`, `X-Gateway-Error: request_timeout`, since no backend saw the request) | The body ends with a timeout error: the HTTP/2 stream is reset, the HTTP/1.1 connection is closed, and the HTTP/3 stream is reset with `H3_REQUEST_CANCELLED`, rather than presenting a complete response; on HTTP/1.1 and HTTP/2 a backend `Content-Length` stays advertised, so the cut reads as a short body. `body_error_class` is `read_write_timeout`, and the cut is not charged to the backend |
| gRPC / gRPC-Web, any frontend | Folded into the RPC deadline (the earlier of the route budget and any client `grpc-timeout` / `grpc_deadline` budget wins), so the existing deadline machinery answers `DEADLINE_EXCEEDED` and forwards the remaining budget upstream as `grpc-timeout` | `DEADLINE_EXCEEDED` trailers before response DATA, a stream reset after it |

**Backend-health attribution.** A `request` expiry is charged to a backend —
circuit breaker, passive health (Istio outlier detection included), and the
latency samples — only when that backend held the request. An attempt is handed
to the backend once the gateway has finished every gateway- and client-side step
(collecting a buffered client body, request-body hooks, DNS, backend admission)
and begun the dial, stream open, or send. Retry attempts are handed over from
their start, since the retry planner admits them first and replays the already
buffered body. So a client that stalls its upload while the gateway is buffering
it — retries force that buffering — cannot open a healthy backend's breaker, and
a backend that holds a request past the deadline without answering is charged.
A streaming (unbuffered) upload travels with the backend exchange, so a stall
after the handoff is attributed like the per-attempt header wait already is. A
cut after the response head is never charged: the backend answered, and the
total budget ends a long healthy download or a slow-reading client as surely as
a slow backend. A gRPC request keeps the attribution of the client RPC deadline
it was folded into.

**HTTP/3.** The native HTTP/3 relays — the bridge to HTTP/1.1 and HTTP/2
backends, and the native HTTP/3 backend pool, buffered or streaming, with or
without retries — apply both bounds at the same phases as HTTP/1.1 and HTTP/2:
every backend attempt runs under the total deadline and a fresh attempt budget,
a buffered client upload is bounded by the total deadline, retry backoff spends
it, and the committed attempt's response body is cut at the earlier of the two.
A cut body ends with an `H3_REQUEST_CANCELLED` stream reset, never a clean
finish, so an HTTP/3 client cannot mistake it for a complete response. HTTP/3
therefore stays advertised (`Alt-Svc`) on every listener port, timed rules
included. A native HTTP/3 attempt is handed to the backend from its first poll
(the QUIC dial and the request go out together), exactly like a proxy-core retry
attempt, so its budget starts there. A gateway-local wait before an attempt
starts (backend admission, request-body hooks) is not cancelled mid-wait: a
total deadline spent there refuses the next attempt without dialing it, with
the health-neutral `before_dispatch` `504`. Every downstream write of a
streaming relay — response HEADERS, DATA, trailers, and FIN — also races the
route deadline, so a client that stops reading and parks a write in QUIC flow
control is cut at the deadline with the same `H3_REQUEST_CANCELLED` reset,
`read_write_timeout` body class, and health-neutral accounting, releasing the
backend stream and admission permit (PR #5741). A parked HEADERS write is cut
the same way, since part of the head may already be on the wire. A buffered
response is already complete when it is written and is not cut, as on HTTP/1.1
and HTTP/2; its backend outcome and admission permit are settled before the
client write, so a client parking it holds no backend resource. HTTP/1.1 and
HTTP/2 cut a streamed body only when the transport next polls it.

Upgraded WebSocket and CONNECT-UDP tunnels are not HTTP response bodies and are
not bounded by `request` on any frontend. Gateway-local
plugin hooks on a non-gRPC request are not cancelled mid-hook; their time counts
against the budget, which is enforced when each backend attempt starts, while it
is awaited, in retry backoff, and while the body streams (the plugins the
translator generates make no outbound calls). A response-stream inspector that
is still waiting at that deadline is cancelled with the body, on every frontend.
A client that stops reading a
streamed response is cut when the transport next polls the body on HTTP/1.1
and HTTP/2, and at the deadline itself on HTTP/3.

The upstream `HTTPRouteTimeoutRequest` and `HTTPRouteTimeoutBackendRequest`
tests exercise the HTTP/1.1 path. Ferrum's own data-plane regressions in
`tests/integration/k8s_controller_gateway_status_tests.rs`
(`gateway_route_timeouts_reach_the_data_plane`,
`gateway_route_request_timeout_spans_retry_attempts_and_backoff`,
`gateway_route_request_timeout_ends_grpc_calls_with_deadline_exceeded`,
`removing_rule_timeouts_withdraws_the_deadline`,
`gateway_route_request_timeout_does_not_charge_a_stalled_upload_to_the_backend`,
`gateway_route_request_timeout_charges_a_backend_that_stalls_response_headers`,
`gateway_route_request_timeout_body_cut_is_not_charged_to_the_backend`,
`gateway_route_backend_request_bounds_each_attempt_until_its_full_response`,
`gateway_route_backend_request_gives_each_retry_attempt_a_fresh_budget`,
`gateway_route_request_timeout_still_bounds_backend_request_retries`,
`gateway_route_backend_request_bounds_grpc_attempts_until_the_full_response`,
`gateway_route_backend_request_charges_a_grpc_backend_that_stalls_response_headers`,
`gateway_route_backend_request_cuts_a_retry_body_at_its_own_budget`,
`attempt_budget_shorter_than_the_header_wait_retries_with_the_retained_body`)
cover the pre-head `504`, the mid-body cut, the per-attempt bound inside a
larger total budget, a trickled body cut by `backendRequest` alone (and left
uncut once the per-attempt field is removed), a fresh `backendRequest` budget
for each retry attempt that also cuts a retry's own body, `request` ending such
retries, the `backendRequest` fold into a gRPC deadline and its circuit-breaker
charge for a stalled gRPC backend, a per-attempt budget shorter than the header
wait ending the attempt itself while its retry replays the retained request
body, one budget across retry attempts and backoff with its
`retry_backoff` transaction-log phase (with an operator-configured proxy retry;
the same budget under a translated rule `retry` is covered in
[Rule retry](#rule-retry)), the gRPC fold, `0s`, sibling
isolation, withdrawal, and backend-health attribution through a live circuit
breaker. The paused-clock unit tests in
`tests/unit/gateway_core/route_request_deadline_tests.rs` pin the attempt
wrapper (a spent budget refuses an attempt without polling it), the attribution
rule, `Content-Length` preservation, native HTTP/3's pre-head terminals (byte
for byte proxy core's), its committed-body bound and `H3_REQUEST_CANCELLED`
cut, the HTTP/3 gRPC bridge re-arming the attempt budget for each retry, and
`Alt-Svc` staying advertised where a timed rule is served;
`tests/functional/functional_h3_local_policy_test.rs` drives an HTTP/3
client through a live gateway's bridge to an HTTP/1.1 backend: a served
request, the pre-head `504`, a reset committed body, an attempt budget retried
with its request body replayed, and a fresh budget for each retry of a
gRPC-Web pass-through call; `tests/functional/scripted_backend_h3_tests.rs`
drives the same deadlines through the native HTTP/3 backend pool to a scripted
HTTP/3 backend: the pre-head `504`, a committed body reset with
`H3_REQUEST_CANCELLED`, and an attempt budget retried with its request body
replayed;
`tests/unit/gateway_core/route_attempt_budget_tests.rs` pins where the
per-attempt budget starts (at the handoff, even when the attempt answers in the
same poll, or a retry's first poll), that it
ends only the attempt as a retryable backend timeout, that `request` wins when
it is not later, that each attempt's budget is fresh, and that the committed
attempt's budget cuts its body.

## Rule retry

`HTTPRoute.rules[].retry` is an **experimental-channel** field. The Gateway API
lab installs the pinned `v1.5.1` experimental bundle (`experimental-install.yaml`,
digest-pinned in `scripts/gateway_api_conformance_lab_setup.sh`), whose HTTPRoute
CRD defines it as `codes`, `attempts` and `backoff`. The standard-channel CRDs do
not carry it, so an API server serving only those prunes the field before
Ferrum sees it. GRPCRoute defines no `retry` on any channel, so a GRPCRoute rule
carrying one keeps the `UnsupportedValue` refusal. Upstream `v1.5.1` defines no
retry conformance feature and no retry conformance test, so the workflow
declares none; the behavior below is pinned by Ferrum's own data-plane
regressions.

**Admission.** The CRD's own checks are re-applied, because a file- or
CP-delivered object never passed through the API server: `codes` is a list of
integers from 400 to 599, `attempts` is an integer, and `backoff` is a GEP-2257
duration (`^([0-9]{1,5}(h|m|s|ms)){1,4}$`). A wrong type, a code outside that
range, a `backoff` outside the grammar, and a non-object `retry` are
`Accepted=False` / `Invalid`. The CRD bounds neither `attempts` nor `backoff`.
A negative `attempts`, one above 100 (Ferrum's per-request retry ceiling), and a
`backoff` above `5m` (Ferrum's longest retry delay) are CRD-valid values Ferrum
declines: `UnsupportedValue`. So is a `retry` sub-field the CRD does not define.
No diagnostic echoes the offending value.

**Projection.** Each rule's `retry` lands on that rule's own
`mesh_route_dispatch` entry as a route-local `retry`. This is the same per-rule
retry override the Istio VirtualService translator drives, not a parallel
mechanism. Nothing is written onto the generated proxy or upstream, whose retry
policy stays unset. A sibling rule without `retry` is never retried, whether it
is on the same route or on another route merged onto the same proxy. A path-only
rule carrying `retry` still emits its own dispatch entry, so the policy applies
to exactly the requests the rule matches. A rule with `retry` but no
`backendRefs` and no `RequestRedirect` answers HTTP 500. Removing `retry`
withdraws the policy on the next reconcile.

| Field | Ferrum behavior |
|---|---|
| `attempts` | The number of **retries** after the initial attempt. Upstream defines it as "the maximum number of times an individual request from the gateway to a backend should be retried", so it maps to `max_retries` unchanged and a request reaches the backend at most `attempts + 1` times. Once the retries are spent the client gets the last attempt's answer. `0` disables retries for the rule (`retry_disabled: true`). Omitted: Ferrum's default of 3 |
| `codes` | The response statuses that trigger a retry (sorted and de-duplicated). A status not listed is returned after one attempt. Omitted or empty: no status is retried, only the connection failures below |
| `backoff` | A **fixed** wait before every retry, never shorter. Upstream makes `backoff` the minimum wait between attempts, and Ferrum's exponential strategy jitters below its base, so it is not used here. Omitted: `100ms` |

**Replay safety.** Honoring a manifest never makes an unsafe request replayable:

- A retry on a listed status is sent only for `GET`, `HEAD`, `OPTIONS`, `PUT`
  and `DELETE`. A `POST`, a `PATCH`, or any other method that reached the
  backend is answered after one attempt, whatever `codes` lists.
- Upstream says implementations SHOULD retry connection errors when `retry` is
  configured. A failure before any request byte reached the backend (refused
  connect, connect timeout, DNS failure, TLS handshake failure) is retried for
  every method, since nothing was processed. To make that replay possible the
  request body is buffered, bounded by the configured request-body limit. A
  request whose declared body was never retained is never replayed.
- **Known deviation:** a failure after the request reached the backend (a
  reset, a disconnect, a `backendRequest` timeout) is not a retry class of its
  own. The gateway answers it with a `502` or `504`, and it is retried only when
  that status is in `codes`, and only for the methods above. So a `POST` the
  backend may already have processed is never replayed.
- Retries are decided on the response head, before anything reaches the client.
  Once a head that is not retried has been sent, a backend failure mid-body ends
  the client's response with an error and is never replayed. A small response
  that declares `Content-Length` is read in full before its head is sent; a body
  failure there becomes a gateway `502` / `504`, which nothing has committed,
  and is retried only if listed.

**Budget.** With `timeouts.request`, every attempt and every backoff spend one
absolute budget (see [Rule timeouts](#rule-timeouts)). No attempt starts once the
budget is spent. A backoff that would outlast it ends at the deadline with the
gateway `504` (transaction-log metadata `route_request_timeout: retry_backoff`),
so the transaction never exceeds `request`. `backendRequest` bounds each attempt
separately, from its handoff until its full response has been received, and
every retry attempt gets a fresh budget; its `504` is retried when `504` is
listed, while a body it cuts after the head was sent is never replayed.

**Transports.** The HTTP/1.1, HTTP/2 and HTTP/3 frontends apply the matched
rule's policy to plain HTTP requests. A gRPC call routed by an HTTPRoute is
retried only on pre-wire connection failures: its status travels in trailers,
not in the HTTP status `codes` names. A WebSocket upgrade is also retried only
on pre-wire connection failures. With several endpoints behind a backend, a
retry may go to another endpoint.

Ferrum's data-plane regressions in
`tests/integration/k8s_controller_gateway_status_tests.rs` drive translated
manifests through a real gateway and count backend attempts:
`gateway_route_retry_reaches_the_data_plane` (a listed status sent exactly
`attempts + 1` times, an unlisted status and a `POST` sent once, `attempts: 0`
and a sibling rule sent once, a retry that recovers, and `backoff` as the
minimum wait), `gateway_route_retry_backoff_stays_inside_the_request_budget`
(two attempts and a `retry_backoff` `504` inside `request: 1900ms`, and full
backoffs without a budget),
`gateway_route_retry_never_replays_after_response_commitment`,
`merged_http_route_sibling_without_retry_is_never_retried`, and
`removing_rule_retry_withdraws_the_policy`. Admission and projection are pinned
by `tests/unit/gateway_core/k8s_http_route_retry_tests.rs` and the status matrix
in `unsupported_http_and_grpc_route_features_are_refused_before_materialization`.

## backendRef port and zero-weight semantics

These behaviors are exercised by the black-box lab (invalid and weighted refs)
and specified field-by-field in [`docs/configuration.md`](configuration.md)
(Kubernetes Mesh Integration — the authoritative field-level reference). They
are summarized here because they are common conformance questions. These are
single-cluster Gateway API behaviors, not cross-cluster or UDP mesh surfaces.

- **Invalid / unresolved backendRef** (missing Service or ServiceImport, unsupported backend
  kind, or an unpermitted cross-namespace ref) materializes a fail-closed route
  that returns **HTTP 500**, matching the Gateway API expectation. The
  black-box lab asserts the `/invalid` route returns `500`.
- **MCS `ServiceImport` backendRefs** (`group: multicluster.x-k8s.io`) resolve
  through the shared backend-kind adapter to ClusterSet DNS
  (`{name}.{namespace}.svc.clusterset.local`) or ready EndpointSlice addresses
  labeled `multicluster.kubernetes.io/service-name`. An imported slice is used
  only when its `endpointslice.kubernetes.io/managed-by` names the MCS
  controller rather than Kubernetes' own EndpointSlice controllers (a
  provenance label, not authentication) and its namespace is inside the Pod
  watch scope, and its addresses are refused when they can never be a backend
  (loopback, link-local, cloud metadata, FQDNs) or are this cluster's
  infrastructure without being a Pod of the import's namespace (another
  namespace's Pod, a Service ClusterIP other than the exported Service's own
  while that Service's EndpointSlices pass attribution, a Node address or Pod
  CIDR). Node addresses and Pod CIDRs need the Node watch, and other
  namespaces' Pods a cluster-wide Pod watch; without them each reconcile that
  admits an imported slice warns that its addresses went unchecked. Remote
  endpoints cannot be checked against local Pods, so imported slices are
  trusted as far as the MCS controller and EndpointSlice write RBAC are.
  Cross-namespace imports require a ReferenceGrant whose `to` names that
  group/kind. Missing imports and unknown kinds stay fail-closed with
  `ResolvedRefs=False` (`BackendNotFound` / `InvalidKind`).
- **Weights** accept Gateway API's full `0..=1000000` range on every route
  kind. Ferrum upstream targets cap at `65535`, so when the largest weight in
  a resolved HTTPRoute/GRPCRoute backend set exceeds that, every weight is
  scaled proportionally (a non-zero weight never drops below `1`); UDPRoute
  does the same for its datagram peer set, and TCPRoute/TLSRoute use only the
  first non-zero leg. A value above `1000000` or of any non-integer shape
  fails closed. The translator tests
  `http_route_normalizes_gateway_api_weights_above_ferrum_target_limit` and
  `http_route_rejects_backend_weight_above_gateway_api_limit` pin both sides.
- **Zero-weight-only rule** (every `backendRef` in a matched rule has
  `weight: 0`) is *not* dropped. Ferrum keeps the route materialized and applies
  the same synthesized 100% fault-abort used for wholly invalid/unresolved
  backendRefs, so matching traffic returns **HTTP 500** instead of falling
  through to a broader later route. The translator test
  (`http_route_keeps_all_zero_weight_rule_as_500_fault`) pins the route and
  fault shape; the black-box lab asserts `/zero-weight` returns `500` even with
  a later `/zero` backend route.
- **Filter-only rule with no backendRefs.** An HTTPRoute rule with no
  `backendRefs` and no `RequestRedirect`, whose only filters are header
  modifiers and/or `URLRewrite`, forwards nowhere, so upstream requires a 500.
  Ferrum attaches the same 100% fault-abort (`NoServiceableBackend`) rather than
  forwarding to an unresolvable backend. A GRPCRoute rule in that shape keeps
  the blackhole backend, exactly as its all-zero-weight rule does. The
  translator test `http_route_filter_only_rule_without_backend_refs_answers_500`
  pins the fault, and
  `gateway_response_header_modifier_reaches_the_client_through_the_data_plane`
  asserts the `500` through the gateway.
- **backendRef port is numeric-only in the upstream CRD.** Gateway API v1.5
  defines `HTTPBackendRef.port` as `PortNumber`: for a Kubernetes Service it is
  the numeric Service port, not the target port. There is therefore no named
  `backendRef.port` field for Ferrum to implement. Once that numeric port
  selects `Service.spec.ports[]`, its `targetPort` may be a named pod port;
  Ferrum resolves it against `EndpointSlice.ports[].name`. The translator test
  (`http_route_selectorless_service_resolves_named_target_port`) covers this
  Gateway API path. Istio `VirtualService` separately supports
  `destination.port.name`, resolved against `Service.spec.ports[].name`.

## GAMMA (Service parentRefs)

An `HTTPRoute` or `GRPCRoute` whose `parentRefs` name a core `Service` attaches to the Service frontend for mesh traffic (GEP-1294). Ferrum translates it into a carried mesh route for Sidecar, NodeWaypoint, and (for producer routes) ServiceWaypoint data planes and writes its `status.parents[]` entries under controller name `ferrum.io/mesh-controller`; the full behaviour is in [mesh.md](mesh.md#mesh-data-planes-nodewaypoint-route-carriage) (the Gateway API bullet). The rules that differ from a Gateway-bound route:

| Surface | Behavior |
|---|---|
| Parent resolution | `sectionName` names a Service port; `port` must be a Service port; both must agree, and the port must be one mesh data planes route HTTP on. A missing, headless or `ExternalName` Service is `Accepted=False` / `NoMatchingParent` for that parent only. `hostnames` is ignored (GEP-1294: implementations SHOULD NOT infer functionality from it). |
| Gateway parents on the same route | Independent: a refused Gateway parent never withdraws the Service attachment. |
| Cross-namespace backendRefs & clients | A consumer route (route namespace differs from the Service's) needs **no** ReferenceGrant, as upstream GAMMA and the MESH-HTTP `MeshConsumerRoute` test expect, applies only to clients in its own namespace (overriding any producer route per GEP-1294), and is never admitted onto a ServiceWaypoint. A producer route (same namespace as the Service) projects to importing clients across namespaces (re-homed to each subscriber's namespace on Sidecar/NodeWaypoint, and served directly on a bound ServiceWaypoint) and needs a ReferenceGrant from any third-namespace backend's namespace; without one that share fails closed (500, `ResolvedRefs=False` / `RefNotPermitted`). This is stricter than GEP-1294's allowance for producer routes, and looser than VirtualService `http[]` routes (a ReferenceGrant for every cross-namespace destination, issue #7499). |
| Conflicts | A mesh-bound VirtualService for the Service host, exported to the route's namespace, wins (`Conflicted`). A GRPCRoute wins over an HTTPRoute on the same Service port (GEP-1294 route type specificity); the HTTPRoute keeps its other ports. Same-kind routes merge; an identical match is served by the oldest route. |
| Unmatched requests | Rejected with 404 (GAMMA: once routes are attached, a request matching none of them is rejected). |
| VIP / IPv6 addressing | Sidecar/NodeWaypoint outbound capture and ServiceWaypoint L7 termination admit both IPv4 and IPv6 ClusterIP literals for the bound Service (fail-closed on ambiguous VIP collisions). |

The upstream MESH profiles (`MESH-HTTP`, `MESH-GRPC`) are not run by the conformance job yet: the lab has no injected client and server pods in the suite's `gateway-conformance-mesh` / `gateway-conformance-mesh-consumer` namespaces and does not declare `SupportMesh`, so no mesh conformance is claimed (issue #7538). The v1.5.1 mesh tests assert traffic only; none of them reads `status.parents[].controllerName`.

## CI Evidence

The standalone `gateway-api-conformance.yml` workflow is the only job that deploys the lab (see [Workflow, triggers, and gating](#workflow-triggers-and-gating)). The lab consists of:

- Ferrum control plane/controller with Gateway API watches enabled.
- A routable Ferrum data-plane deployment and NodePort Service mapped to host ports 80 and 443 (HTTP/HTTPS) plus dedicated TCPRoute stream ports `9001`–`9005` and TLSRoute Passthrough stream ports `9011`–`9014` in kind.
- HTTP echo backend namespaces, the upstream suite's gRPC echo-basic fixtures,
  plus tagged TCP and TLS echo fixtures for live `TCPRoute` / `TLSRoute` checks.
- `GatewayClass`, `Gateway`, `HTTPRoute`, `GRPCRoute`, `TCPRoute`, `TLSRoute`, and `ReferenceGrant` resources for direct black-box checks.
- The upstream Gateway API conformance suite pinned by `GATEWAY_API_VERSION`, defaulting to `v1.5.1`, running the complete `GATEWAY-HTTP` and `GATEWAY-GRPC` profiles with explicit supported features `Gateway,ReferenceGrant,HTTPRoute,GRPCRoute` plus the Extended features Ferrum implements end to end — the filter features `HTTPRouteResponseHeaderModification`, `HTTPRoutePathRewrite` and `HTTPRouteHostRewrite`, and the rule-timeout features `HTTPRouteRequestTimeout` and `HTTPRouteBackendTimeout` (issue #5646) — which makes the suite RUN their tests rather than skip them. TCPRoute/TLSRoute remain gated by Ferrum black-box evidence, not by advertising upstream `GATEWAY-TCP` / `GATEWAY-TLS` profiles on this pin.

Direct black-box checks cover hostname, path, method, headers, weighted backend selection, zero-weight-only HTTP 500 behavior, cross-namespace references, invalid references, backend failure, TLS, route updates, and route deletion for HTTP, plus TCPRoute parent/listener attachment, AllowedRoutes cross-namespace parentRefs (attach + tighten withdrawal), ReferenceGrant backend resolution, tagged echo traffic, fail-closed empty/missing/unpermitted backends, status, update, and deletion, plus TLSRoute AllowedRoutes cross-namespace parentRefs, Passthrough SNI selection, ReferenceGrant backend resolution, tagged TLS echo traffic, unmatched-SNI and empty/missing/unpermitted backend fail-closed behavior, status, update, and deletion, plus ListenerSet allowedListeners attachment, HTTPRoute parentRef traffic, NotAllowed default, Gateway `attachedListenerSets`, and delete withdrawal, plus GatewayClass observed-authority create/delete: a dedicated listener appears when the owned `GatewayClass` is created and withdraws without restarting Ferrum when that class is deleted. The pinned upstream suite owns live GRPCRoute conformance evidence. Diagnostics and the upstream conformance report are uploaded from `conformance-results/` as retained CI artifacts.

Lab bootstrap uses `scripts/gateway_api_conformance_lab_setup.sh` (kind ports, experimental CRDs, TCP/TLS listener Service ports). The experimental CRD bundle is downloaded to a file with bounded retries and backoff and verified against a SHA-256 pinned next to `GATEWAY_API_VERSION` in that script before `kubectl apply`, so a transient gateway-api release CDN 5xx retries instead of failing this required gate, and a mismatched bundle fails closed. The version and the digest move together (recompute with `curl -fsSL <experimental-install.yaml URL> | shasum -a 256`); a dispatch run pinning a different tag must pass the matching `GATEWAY_API_EXPERIMENTAL_SHA256`. HTTP/GRPC upstream and black-box phases stay in `scripts/gateway_api_data_plane_conformance.sh`; TCPRoute, TLSRoute, ListenerSet, and GatewayClass-authority black-box and supplemental diagnostics run via `scripts/gateway_api_tcproute_conformance.sh`, `scripts/gateway_api_tlsroute_conformance.sh`, `scripts/gateway_api_listenerset_conformance.sh`, and `scripts/gateway_api_gatewayclass_authority_conformance.sh` so the Trusted Cross Build Policy frozen `gateway_api_data_plane_conformance.sh` surface on `main` stays untouched. `UDPRoute` evidence stays in the required `Tests` aggregate — translation/status/lifecycle in the Unit Tests job (`tests/unit/gateway_core/k8s_udproute_translation_tests.rs`) and the live UDP data path in the `protocols-data-plane` integration shard (`tests/integration/gateway_api_udproute_datapath_tests.rs`); this workflow does not add UDPRoute executable automation under the Trusted Cross Build Policy.

The GatewayClass authority phase requires `GATEWAY_API_LAB_CONTEXT=kind-ferrum-gwapi` and an absolute `GATEWAY_API_LAB_OWNERSHIP_FILE` path shared with lab setup. For a local lab, export both before running setup, then keep the same values when running `scripts/gateway_api_gatewayclass_authority_conformance.sh blackbox` (and its `diagnostics` mode). For example, use `GATEWAY_API_LAB_OWNERSHIP_FILE="${TMPDIR:-/tmp}/gateway-api-gatewayclass-ownership-$$.tsv"` for a fresh run. Setup validates the context identity first, then pins every kubectl and Helm invocation to that context, so its CRD, namespace, secret, and control/data-plane writes cannot land on an ambient context that points at another cluster. Setup creates the class with a random run annotation and records its UID in that file. The authority phase checks the explicit Kind context, its control-plane node, the annotation, and the UID; deletion sends the UID as a Kubernetes delete precondition. An existing class or stale ownership record causes the run to stop rather than overwrite it. The hosted workflow sets these variables for the whole lab job.

## Status emission scope

Ferrum's Kubernetes controller patches Gateway API status across every level the
`GATEWAY-HTTP` / `GATEWAY-GRPC` profiles exercise:

| Surface | Status |
|---|---|
| GatewayClass status (`Accepted`, `SupportedVersion`) | Emitted |
| Gateway top-level status (`Accepted`, `Programmed`, `ResolvedRefs`, `Conflicted`) | Emitted |
| Gateway listener-level status (`status.listeners[].conditions`, `attachedRoutes`, `supportedKinds`) | **Emitted** — `attachedRoutes` is a computed count and `supportedKinds` is derived from listener protocol + `allowedRoutes.kinds` |
| Gateway `status.attachedListenerSets` | Emitted — count of ListenerSets with valid parentRef, permitted by `allowedListeners`, and `Accepted=True` |
| Gateway `status.addresses` | Emitted when `FERRUM_GATEWAY_API_STATUS_ADDRESS` is set |
| HTTPRoute / GRPCRoute parent status (`Accepted`, `ResolvedRefs`, `Programmed`, `Conflicted`) | Emitted |
| ListenerSet status (`Accepted`, `Programmed`, per-listener conditions including `Conflicted`) | Emitted when the ListenerSet CRD is installed and Ferrum watches it |
| TLSRoute / TCPRoute / UDPRoute parent status | Emitted for watched L4 routes. UDPRoute parents also carry `UDPAmplificationProtection` (see [UDPRoute translation](#udproute-translation)) |

GatewayClass, Gateway, and ListenerSet status updates use Kubernetes server-side
apply with the stable field manager `ferrum.io/gateway-controller`. Their
structural condition and listener lists are keyed list-maps, so the minimal
apply document can own Ferrum's entries without copying or claiming another
manager's fields. The ListenerSet document is limited to Ferrum's
`Accepted`/`Programmed` conditions and the listener entries it reconciles.
Ferrum sets `force=true` to reclaim the status fields it continuously
reconciles after upgrades or legacy merge-patch writes. Every SSA status write
also copies the freshly read object's non-empty `metadata.resourceVersion` into
the apply document as a compare-and-swap precondition: dropping a timed-out
client future does not cancel the API server's work, and without that token a
later-arriving apply from the same forced field manager could overwrite a newer
reconcile. A live status read that fails or has no `resourceVersion` refuses the
write so the status-plan cursor stays unchanged.

Route `status.parents` is an atomic list in the upstream Gateway API CRDs, so a
partial server-side apply would still replace the entire list and could remove
another controller's parent entries. Ferrum instead follows the upstream
read-modify-write requirement: it reads the freshest status, preserves every
non-Ferrum parent, replaces only Ferrum-owned parents, and includes that read's
`metadata.resourceVersion` in the merge patch. A live read with an empty or
absent `resourceVersion` refuses the write and fails the batch, exactly as on
the SSA path, so an unguarded merge patch is never sent. A `409 Conflict`
triggers a refetch, re-merge, and jittered retry (up to five attempts);
exhaustion leaves the resource for the next reconcile rather than writing stale
status.

`Programmed=True` on a Gateway is additionally gated on the serving data-plane
Service having a ready EndpointSlice endpoint when
`FERRUM_GATEWAY_API_DATA_PLANE_SERVICE_NAMESPACE`/`_NAME` are set. Until then the
reason is `DataPlaneNotReady`. With such an endpoint, or without the setting, it is
`False` with reason `NamespaceHeld` while the controller does not publish the
Gateway's namespace. Route programming uses the typed
route-to-parent materialization records emitted alongside proxy generation; it
does not reconstruct source routes from proxy ID strings.

A malformed `allowedRoutes.namespaces.selector` sets the affected listener's
`Accepted=False` and `Programmed=False` conditions with reason `Invalid`.
The condition message contains only the stable selector field path and
validation class; label keys, label values, and unknown operator text are not
echoed. `attachedRoutes` is `0`, and reconciliation withdraws any attachment
previously materialized by an older valid selector. Valid sibling listeners
continue to reconcile independently.

### Local listener realization is not fed back into Gateway status

`Programmed` reports **translation and materialization** — that Ferrum accepted
the Gateway, produced listeners, and (optionally) that the serving data-plane
Service has a ready endpoint. It deliberately does not report whether a
particular Ferrum process actually bound the socket for a listener port.

That gap is structural, not an oversight. The Gateway API status writer runs
only in **control-plane mode** (`k8s_controller::start_k8s_controller`, launched
from `modes/control_plane.rs`), and control-plane mode binds no proxy listeners
at all. The dynamic listener sockets are bound by the *data plane* — `file`,
`database`, and `dp` modes, through
`proxy::gateway_listener::GatewayListenerManager`. The CP↔DP gRPC plane
(`proto/ferrum.proto`) carries configuration from CP to DP only:
`SubscribeRequest` / `FullConfigRequest` advertise a node id, version,
namespace, and real-IP header, and there is no DP→CP
status, realization, or health report message. There is therefore no existing
production path by which a DP's local bind outcome could reach a Gateway status
patch, and inventing one — writing Gateway listener conditions from a process
that never observed the socket, or synthesizing a DP report the wire protocol
does not carry — would make `Programmed` less trustworthy than it is today.

Local realization is instead reported where the process that owns the socket can
report it honestly (issue #3810):

* authenticated `/health` → `gateway_listeners` (affected ports, `tcp`/`quic`
  half, closed-set reason, admission-vs-runtime origin, config generation,
  sanitized detail, retry count), described in
  [admin_api.md](admin_api.md);
* the fixed-cardinality `ferrum_gateway_listener_*` Prometheus families,
  described in
  [prometheus_metrics.md](prometheus_metrics.md#dynamic-gateway-api-listener-realization);
* `status: "degraded"` on `/health` for unauthenticated probes, and optional
  readiness degradation via
  `FERRUM_GATEWAY_LISTENER_FAILURE_FAILS_READINESS`.

Closing the gap in Gateway status proper requires a new DP→CP realization report
on the ConfigSync plane; that is a protocol change and is deliberately out of
scope here.

### Condition reasons that diverge from the upstream constants table

Ferrum emits a few reasons/condition-types that are not in the v1 spec's
enumerated constants. Custom reasons are permitted by the spec, but tooling that
asserts exact upstream strings will see them as unexpected:

| Condition | Ferrum reason | Closest upstream reason | Notes |
| --- | --- | --- | --- |
| Gateway `Programmed=False` | `NoListeners` | `NoResources` / `Pending` | Set when translation accepted the Gateway but produced no materialised listener. |
| Gateway `Programmed=False` / `ResolvedRefs=False` | `TranslationFailed` | `Invalid` | Generic translation error surface. |
| Gateway `Conflicted` (condition type) | n/a | Not in `GatewayConditionType` | Custom Ferrum extension; the upstream constants set is `Accepted` / `Programmed` / `Ready`. |
| Route `Programmed` (condition type) | n/a | Not in `RouteConditionType` | Custom Ferrum extension; the upstream constants set is `Accepted` / `ResolvedRefs` / `PartiallyInvalid`. |
| Route `Accepted=True` + `Programmed=False` | `NoRules` | `Pending` | Set when translation accepted the route but produced no materialised rule. |

These divergences are intentional. Tooling that pins exact upstream reason
strings should allowlist them; the `GATEWAY-HTTP` / `GATEWAY-GRPC` profiles
themselves assert condition **status**, not custom reason strings.

## Artifacts

Each run uploads a `gateway-api-conformance-<version>` bundle from
`conformance-results/` (90-day retention, so the upstream report is kept as
release evidence), produced by `scripts/gateway_api_data_plane_conformance.sh
diagnostics` plus the `diagnostics` mode of the TCPRoute, TLSRoute, ListenerSet,
and GatewayClass-authority scripts (L4 log snapshots, the extended
`gateway-api-resources.yaml`, and the authority-phase snapshots):

| File | What it is |
| --- | --- |
| `gateway-api-conformance-test.json` | Streaming `go test -json` events for every upstream conformance test. |
| `gateway-api-conformance-report.yaml` | Upstream `conformance.gateway.networking.k8s.io` report; `profiles[].coreTests` has pass/fail per test. |
| `gateway-api-blackbox.md` | Results of the direct black-box traffic checks (HTTP host/method/header/modifier/cross-namespace/redirect/weighted/invalid-500/zero-weight-500/no-endpoints/update/delete/TLS, plus TCPRoute attachment/status/echo/ReferenceGrant/cross-namespace-parentRef/fail-closed/update/delete, plus TLSRoute Passthrough SNI selection/status/echo/ReferenceGrant/cross-namespace-parentRef/fail-closed/update/delete, plus ListenerSet attachment/NotAllowed/delete). GRPCRoute results are recorded in the upstream conformance report. |
| `gateway-api-resources.yaml` | `kubectl get gatewayclasses,gateways,listenersets,httproutes,grpcroutes,tcproutes,tlsroutes,referencegrants -A -o yaml` snapshot. |
| `gateway-api-gatewayclass-authority-blackbox.md`, `gatewayclass-authority-*.yaml`, `gatewayclass-authority-events.txt` | GatewayClass-authority black-box results and diagnostics. |
| `kubernetes-workloads.txt`, `namespaces.txt`, `ferrum-*-deployment.txt`, `ferrum-pods.txt`, `ferrum-events.txt` | Cluster/workload diagnostics. |
| `ferrum-control-plane.log`, `ferrum-control-plane-previous.log`, `ferrum-data-plane.log`, `blackbox-*.log` | Container logs. |
| `CONFORMANCE.md` (run-local) | Per-run metadata (version, profile, features, data-plane Service, artifact list). Generated by the script — distinct from the repo-root [`CONFORMANCE.md`](../CONFORMANCE.md). |

A failing run additionally uploads
`gateway-api-conformance-failure-evidence-<version>`, written by
`scripts/gateway_api_data_plane_conformance.sh failure-evidence`: controller
logs, a compact HTTPRoute parent-status digest, cluster objects, node/pod
resource pressure, the `ferrum_k8s_controller_*` metric families, and
`status-budget-warnings.txt`. That last file is also echoed into the job log.

### Diagnosing a 60-second parent-status timeout

The suite fails whichever test is running when a route does not receive parent
status within its fixed 60s wait, so the failing test name is not the signal —
the timing is. These causes look identical in the suite output:

- **A stalled status write blocking the reconcile loop.** Status patch batches
  are awaited inline on the single reconcile loop, so one Kubernetes status
  request that hangs stops *every* object's status from being published. The
  fingerprint is a `Reconciliation complete` line whose `elapsed_ms` dwarfs its
  neighbours (which normally complete in tens of milliseconds), a
  `status-budget-warnings.txt` entry naming the object and phase, and a rise in
  `ferrum_k8s_controller_status_request_timeouts_total`. Ferrum bounds this at
  15s per batch (issue #4239), well below the suite's wait, so it should no
  longer be able to fail a test on its own.
- **A status plan racing object deletion.** A test can delete a Gateway or route
  after Ferrum plans its status write but before the API request arrives. The
  resulting 404 is terminal success for that status-only operation: no object
  remains to retry. Ferrum skips the stale write and lets the fairness cursor
  advance; retaining the cursor on that expected 404 would replay the same dead
  window and starve live status updates behind it.
- **A watch that stopped delivering.** The controller keeps reconciling with a
  frozen object set, so reconciles stay fast and the route never appears in any
  plan at all. Look for `ferrum_k8s_controller_watch_idle_relists_total`, for a
  `Relisted … store disagrees with the generation it replaced` warning — it
  names the objects the watch missed and advances
  `ferrum_k8s_controller_watch_relist_missed_deletes_total` /
  `_missed_adds_total`, which is the proof of a missed event — and for the
  `FERRUM_K8S_WATCH_IDLE_RELIST_SECS` recovery described in
  [`docs/mesh.md`](mesh.md). The lab sets that window to 20 s so a stale scope
  converges inside the black-box probe budget — but the TLSRoute delete check
  does not accept that repair as a pass: it fails when
  `ferrum_k8s_controller_watch_deletes_total` did not advance across the
  deletion (the withdrawal was repaired by a relist rather than observed) and
  emits a `::warning::` when `watch_relist_missed_deletes_total` advanced for
  some other object during the check. A scope the API server refuses with HTTP
  403 logs once at error level when the refusal is first seen (repeats stay at
  debug, recovery logs once at info) and is held two minutes between attempts;
  any other failed initial list is held for a doubling interval up to 30 s;
  `ferrum_k8s_controller_watch_errors_total` counts the attempts.

Reconcile latency under CPU contention is another shape and shows up as *many*
slow reconciles plus node pressure in `top-nodes.txt` / `nodes.describe.txt`,
not one outlier. Do not respond to any of these by raising the suite's wait.

## In-process Istio + xDS suite

The second compatibility surface — Istio `networking.istio.io` /
`security.istio.io` CRDs plus the xDS type URLs Ferrum subscribes to — is
covered by the in-process `tests/conformance/` suite, documented under
[Istio + xDS Conformance Suite](../CONFORMANCE.md#istio--xds-conformance-suite)
in the repo-root conformance index.
