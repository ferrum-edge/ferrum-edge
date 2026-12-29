# Ferrum Mesh — Supported-Feature Matrix (Product Contract)

This is the **contract**: what you can rely on in production, what is in
progress, and what is an explicit non-goal. It is intentionally short. The
detailed per-capability tables live in [`docs/mesh.md` → Maturity and Support
Status](mesh.md#maturity-and-support-status); the per-protocol × per-transport
answer (which protocol rides which mesh transport, same-cluster / cross-cluster /
SD bridge) is [`docs/mesh.md` → Protocol x Topology Support
Matrix](mesh.md#protocol-x-topology-support-matrix); the live, auto-generated
coverage matrix is emitted by the conformance suite to
`target/conformance/coverage.md` (and `coverage.json`).

## Maturity tiers

| Tier | Meaning | Enforcement |
|---|---|---|
| **GA** (equivalent to `docs/mesh.md` "Stable") | Production-suitable; exercised end-to-end against a live data path. A product promise. | **Prescriptive semantically, and live-blocking when enrolled.** Listed in `tests/conformance/ga_contract.yaml` and tagged `Maturity::Ga`; a semantic regression to anything but `Supported` fails CI (`tests/conformance/ga_scope.rs`). Non-`live_deferred` rows are also blocking through the `mesh-e2e-sidecar` and `multicluster-federation` suites on relevant PRs, merge queue runs, and main pushes; explicitly `live_deferred` rows remain semantic gates and are reported as awaiting authorized live enrollment. Both suites validate their emitted `live-assertions.json` against the contract — required IDs present + passed for the exact suite/profile/commit, no duplicate or stale artifacts — but by different mechanisms, because the trusted Cross build policy freezes each workflow's existing Cross-sensitive surfaces. `mesh-e2e-sidecar` validates in-workflow inside its live job (`tests/conformance/live_contract.rs::live_contract_artifact_gate`). `multicluster-federation` cannot add a cargo step to its frozen live job, so its `gate` job — the job that publishes the required check — downloads the published artifact with a SHA-pinned `actions/download-artifact` and validates it with the standard-library `.github/scripts/validate_live_assertions.py` (exact schema/suite/commit/platform profile, six-hour freshness ceiling, no duplicates, exactly the required id set, every required id `pass`). The fixture additionally fails closed on its own `ferrum_live_assertions_require_all_passed`, and the hosted conformance suite (`live_contract.rs`, `mesh_multicluster_federation.rs`) pins both required sets to the enforced, non-`live_deferred` contract rows in the `Tests` aggregate. |
| **Beta** | Feature-complete and tested, with a documented sharp edge or an owed verification step. | Observational semantically — may be `Deferred` without failing CI. A Beta row enrolled in `tests/conformance/ga_contract.yaml` with live assertions is live-blocking like a GA row (see the GA row above). |
| **Experimental** | Usable with a safety-relevant caveat (plaintext, partial enforcement) or live-datapath-unverified. Opt-in; not recommended without compensating controls. | Observational semantically. A contract row's maturity governs only the semantic gate: an Experimental row enrolled in `tests/conformance/ga_contract.yaml` with non-`live_deferred` live assertions is live-blocking exactly like a GA row, without being a product promise. Today that is `mesh.virtual_service.sidecar_http_routes` (Sidecar VirtualService `http[]` routing, issue #7502). |
| **Dev-only** | Gated behind a build feature or dev opt-in; not in the default published image. | Observational. |
| **Out-of-scope** | Explicit non-goal, documented so operators stop asking. | Pinned `OutOfScope` in conformance. |

The **prescriptive** distinction is the point: the rest of the conformance
suite is observational, but a GA feature that regresses breaks its own test, so
a promised feature cannot be silently downgraded. See
`tests/conformance/ga_scope.rs` for the gate.

The GA contract **grows incrementally**: a feature is enrolled only once we are
prepared to fail CI on its regression. Enrolled rows live in
`tests/conformance/ga_contract.yaml`; the generated
`target/conformance/coverage.md` (emitted by the conformance suite) lists the
enrolled rows and required live assertion IDs; fixture detail is in the
`tests/k8s/*/README.md` of each live suite.

## Current headline state

- **GA track — Ferrum-native sidecar mesh.** `Sidecar` topology + native
  `MeshSubscribe` + SPIRE/SPIFFE mTLS + `AuthorizationPolicy`/`RequestAuthentication`
  + `VirtualService` host-level `corsPolicy` + `DestinationRule` LB/timeout/outlier, `exportTo`
  namespace visibility, and the client → target-service → root-namespace lookup
  hierarchy (issues #2465 / #2469), live-verified and blocking through the
  `mesh-e2e-sidecar` suite on every relevant PR, main push, and `release.yml`
  (required assertion IDs: `target/conformance/coverage.md`).
  VirtualService `http[]` routing (weighted splits, match dispatch, rewrites,
  retries, timeouts, faults, mirrors) is **not** part of the sidecar GA track:
  Sidecar data planes apply a mesh-bound VirtualService's `http[]` routes
  (Experimental, issue #7423). Since issue #7502 the `mesh-e2e-sidecar` suite
  live-gates a 90/10 weighted split and header-match dispatch on a Sidecar
  client (`sidecar.virtual_service.weighted_split_90_10`,
  `sidecar.virtual_service.header_match_dispatch`, contract row
  `mesh.virtual_service.sidecar_http_routes`); those assertions block PRs and
  releases, but the capability stays Experimental, so the routing is not a GA
  promise (see *VirtualService on mesh data planes* below).
  An identity-less mesh (no gateway SVID material and no CA backend) **fails
  startup closed** unless `FERRUM_MESH_ALLOW_NO_CA=true`, and
  `FERRUM_MESH_PRODUCTION_MODE=true` refuses it unconditionally; at runtime a
  listener that would serve plaintext in production, or a configured-but-unloadable
  SVID verifier, is refused (see [mesh.md → Internal Dev CA and Production
  Guardrails](mesh.md#internal-dev-ca-and-production-guardrails)).
- **GA track — cross-cluster east-west federation.** `EastWestGateway` SNI
  passthrough + SPIRE trust-bundle federation are enrolled vertically as well
  (issue #2459): `mesh.multicluster.spire_trust_federation`,
  `mesh.multicluster.eastwest_authenticated_datapath`,
  `mesh.multicluster.untrusted_peer_rejected`,
  `mesh.multicluster.trust_revocation_recovery`, and
  `mesh.multicluster.endpoint_failure_recovery` in
  `tests/conformance/ga_contract.yaml`, with semantics pinned by the
  `mesh_multicluster_federation` conformance module (fail-closed federated-bundle
  requirement, federated trust-domain uniqueness, `local_cluster` /
  `RemoteCluster` canonical-identity rejection, peer-trust withdrawal, and the
  east-west gateway host/port floor) plus the `mesh_topology_matrix`
  `EastWestGateway topology` row. The live half is the `multicluster-federation`
  suite on the `kind-spire-multicluster-federation` profile: two SPIRE-federated
  kind clusters proving bidirectional authenticated east-west traffic,
  untrusted-peer rejection, trust revocation → fail-closed → restore → recover,
  and destination black-hole → recover, gated on all thirteen required
  `multicluster.*` assertions by the fixture, by the workflow `gate` job's
  emitted-artifact validation, and by `release.yml` SHA validation. **Excluded
  from that GA contract but Beta:** poller-driven cross-cluster endpoint
  discovery is independently gated by the two-CP/two-DP Toxiproxy partition suite, including bounded
  last-good retention, expiry, same-generation recovery, and in-flight
  withdrawal retirement.
- **Beta.** xDS ADS (Ferrum-CP↔Ferrum-DP), stock xDS interoperability
  (`FERRUM_MESH_CONFIG_PROTOCOL=stock_xds`; discovery-only, policy stays local),
  `Ambient` HBONE, HTTP-family `EgressGateway` (`ServiceEntry` HTTP egress),
  `REGISTRY_ONLY` outbound registry enforcement, `ServiceWaypoint` (GAMMA).
- **Experimental.** `NodeWaypoint` sidecarless capture (IPv4 and IPv6 capture
  paths gated by a privileged live job; secured node-to-node transport,
  production SPIRE, stale source-IP reuse, and inbound direct-pod enforcement
  are live-gated; the job verifier-loads and attaches the IPv4/IPv6 captured-TCP
  first-byte hooks while the hosted Rust suites cover timestamp rejection,
  lifecycle bounds, ABI decoding, and the Prometheus histogram contract; the
  production identity profile covers Workload API SVID
  issuance, plaintext/no-client-SVID HBONE rejection, forged assertor rejection,
  SPIRE Agent plus NodeWaypoint restart recovery; the ADR observability
  counter-movement assertion IDs
  (`node_waypoint.observability.hbone_handshake_inbound_tls_failure`,
  `node_waypoint.observability.asserted_identity_rejected`,
  `node_waypoint.observability.hbone_handshake_outbound_success`) are wired
  into the live harness and remain required live observability gates for this
  Experimental topology — see
  `docs/plans/node_waypoint_transport_adr.md`;
  Helm must mount the shared node-agent ↔ ambient pod registry plus host
  cgroup/bpffs views and `SYS_ADMIN`/`SYS_PTRACE` netns capabilities for
  `node_waypoint`), eBPF ambient capture (Dev-only; enabled chart topologies
  auto-select `-ebpf` images -- or the tools-capable `-ebpf-tools` superset for
  the Ambient UDP lifecycle, which shells out -- unless the tag pins a digest,
  which must already name the variant; non-eBPF builds cannot
  report Ready),
  stream-family egress.
- **VirtualService on mesh data planes.** Every mesh data plane is built from
  its mesh slice. Slices carry VirtualService `tcp[]`/`tls[]` routes and
  host-level `corsPolicy` (applied by client Sidecars). A mesh-bound
  VirtualService's `http[]` routes (with their `mesh_route_dispatch` rules and
  weighted-split upstreams) ride **NodeWaypoint** (issue #7233, Experimental
  with the topology) and **Sidecar** (issue #7423, Experimental) slices. On a
  NodeWaypoint, route-scoped destination `AuthorizationPolicy` and
  `RequestAuthentication` apply per VirtualService route; a Sidecar applies the
  routes client-side on its outbound capture listener, and destination policy
  stays with the destination's own Sidecar, as in Istio. A merged route's `mesh_route_dispatch` branches are each
  authorized against their own destination's policy (issue #7383), and a
  weighted split naming a DestinationRule-governed Service or external host
  (exact or wildcard rule) is dispatched leg by leg, each leg through its own
  rule-bearing upstream and authorized on its own policy; an external leg whose
  rule originates TLS is dialed over TLS, and a direct external backend whose
  rule originates TLS, or that any wildcard rule names, is refused (issues
  #7387, #7395). A route destination in **another namespace** needs a Gateway
  API `ReferenceGrant` in the destination namespace (from
  `networking.istio.io/VirtualService` to core `Service`), an existing
  non-`ExternalName` Service declaring the port, and EndpointSlice attribution,
  or the VirtualService is refused (`FerrumAccepted=False`, `RefNotPermitted`);
  an admitted destination is routed by a Sidecar, NodeWaypoint, or
  ServiceWaypoint that sees the Service (a NodeWaypoint or ServiceWaypoint
  authorizes it against the destination namespace's AuthorizationPolicy and
  RequestAuthentication), and the grant never makes the Service reachable
  through ordinary capture (issues #7499, #7501; see [mesh.md →
  Cross-namespace destinations](mesh.md#cross-namespace-destinations)).

  | Topology | Mesh-bound VirtualService `http[]` routes |
  |---|---|
  | NodeWaypoint | Applied (Experimental). |
  | Sidecar | Applied (Experimental), client-side on the outbound capture listener, over SVID-mTLS to each destination workload. Never served on the inbound `:15006` listener. Live-gated in `mesh-e2e-sidecar` (issue #7502): a Kubernetes VirtualService that the control plane translates (`FerrumAccepted=True`) and serves over native `MeshSubscribe` splits 1000 captured requests 90/10 (85-95% window) on a Sidecar client across two STRICT-mTLS destinations and dispatches its `x-canary` header rule. Other `http[]` actions (rewrites, retries, timeouts, faults, mirrors, DestinationRule leg-by-leg dispatch) have deterministic integration coverage only. |
  | ServiceWaypoint (GAMMA) | Applied (Beta) — the control plane projects the bound Services' VirtualService `http[]` routes and producer GAMMA `HTTPRoute`/`GRPCRoute` Service-parent routes (gated on a `waypoint_for: service`/`all` binding, with the producer-only / anti-hijack namespace rule, including ReferenceGrant-admitted cross-namespace destinations under #7499 and #7538), the data plane materializes them per bound Service (issue #7500), and the HBONE `:15008` listener terminates HTTP/1.1 and HTTP/2 inside an authenticated `CONNECT` to a bound Service HTTP port (hostname or IPv4/IPv6 ClusterIP literal) and serves each inner request through that Service's partition (issues #7501, #7538): host pinning, destination-scoped per-branch authorization, admission-fence revocation. Stream-family ports and `connect-udp` stay L4 relays; a byte-stream or `connect-udp` relay to a NodeWaypoint-enrolled pod rides HBONE mTLS through that pod's NodeWaypoint (#7780, #8087). Covered by deterministic integration tests and the `mesh-e2e-service-waypoint-live.yml` kind suite (#7503, #7538). |
  | Ambient | **Not applied** — as in Istio, the L4 ambient data plane does not do L7 routing; bind a waypoint. |
  | Ingress gateways (`spec.gateways` naming a Gateway) | Applied as gateway routes; unrelated to the mesh slice. |

  The Kubernetes status of a mesh-bound VirtualService with `http[]` routes
  says so: `status.ferrum.translation.mesh_http_routes: sidecar_node_and_service_waypoint`
  and a `FerrumAccepted` message note naming the data plane that ignores them
  (Ambient; issues #7390, #7423, #7501). See [mesh.md → Mesh data planes: NodeWaypoint route
  carriage](mesh.md#mesh-data-planes-nodewaypoint-route-carriage).

- **VirtualService `tcp[]`/`tls[]` routes** apply in the VirtualService's own
  namespace (`mesh`) or in the namespace of the gateway they name, when the
  Istio `Gateway` there [admits
  them](mesh.md#which-routes-a-named-gateway-serves). `exportTo` does not extend
  them, unlike in Istio, because each one opens its port in the data plane that
  serves it. See [mesh.md → L4
  routing](mesh.md#l4-routing-spectcp--spectls).

## Wildcard-host egress ServiceEntries

An Istio `ServiceEntry` with a wildcard host (`hosts: ["*.example.com"]`,
`location: MESH_EXTERNAL`) is handled according to its transport family:

| Shape | Outcome |
|---|---|
| `resolution: DNS` without `endpoints[]`, or `NONE`, HTTP family | **Supported.** The wildcard route and configured target materialize; request dispatch replaces the target with the matching concrete authority before DNS, SNI, and pool selection. |
| `resolution: STATIC` or `DNS` + non-empty `endpoints[]`, HTTP or stream family | **Supported.** The declared endpoint addresses are the dial targets and the wildcard is only the route selector. |
| `resolution: STATIC` + no usable endpoint, or `DNS` + `endpoints[]` with no usable one, HTTP family | **Refused.** Declared endpoints never fall back to resolving the route host or a request authority; without an operator-declared dial target the entry fails closed. The Istio CRD status carries a `spec.hosts[]` entry in `deferred_fields`. |
| No `endpoints[]` (any `resolution`), stream family | **Refused.** Raw streams have no HTTP authority from which to derive a concrete dial target. The host is skipped with a `hosts[]`-named `warn!`, and the Istio CRD status carries a `spec.hosts[]` entry in `deferred_fields` (`FerrumAccepted` stays `True`). |
| `protocol: UDP` / `DTLS`, **any** resolution | **Refused.** Datagram egress matches the CONNECT `:authority` exactly, so a wildcard authority could never be named by a client. The Istio CRD status carries a `spec.hosts[]` entry in `deferred_fields`; the generic "external UDP egress is conditional" note is shown only when the entry also has an exact host. |

For HTTP-family traffic the literal wildcard is only configured selection
identity: the request path clones the selected target with the matching concrete
authority before it can reach DNS or connection setup. A refused stream-family
entry does **not** claim its listen port, so a following exact-host
`ServiceEntry` on the same port still materializes.

**`resolution: NONE` is currently handled identically to `DNS` without
`endpoints[]`**, and `DNS_ROUND_ROBIN` like `DNS`. Istio's
original-destination semantics for raw streams are not implemented; stream
entries must declare exact hosts or use `resolution: STATIC` or `DNS` with
`endpoints[]`. `endpoints[]` under `NONE` refuses the ServiceEntry, as in Istio.

## EgressGateway backend scheme per ServiceEntry port

The `EgressGateway` decides how it reaches an external `MESH_EXTERNAL`
`ServiceEntry` port from the port protocol and the `DestinationRule` for the
host, as Istio does (issue #7236). The effective `tls.mode` is a
`portLevelSettings` entry for the ServiceEntry port, else the top-level
`trafficPolicy.tls`.

| ServiceEntry port `protocol` | No `DestinationRule` `tls`, or `tls.mode: DISABLE` | `tls.mode: SIMPLE` / `MUTUAL` / `ISTIO_MUTUAL` |
|---|---|---|
| `HTTP` | Plaintext HTTP/1.1 | TLS origination with the rule's CA, client certificate, SNI and SANs |
| `HTTP2` | Plaintext (HTTP/1.1 for ordinary requests; gRPC requests over h2c) | TLS origination |
| `GRPC` | Plaintext h2c | TLS origination |
| `TLS` | TLS origination (verified); `DISABLE` does not downgrade it | TLS origination |
| `HTTPS` | Same as `TLS`: TLS origination (verified); `DISABLE` does not downgrade it | TLS origination |

`ISTIO_MUTUAL` presents the file-based gateway SVID
(`FERRUM_GATEWAY_SVID_CERT_PATH` / `FERRUM_GATEWAY_SVID_KEY_PATH`) as the
client certificate. Without those files — a CA-backed SVID only
(`FERRUM_MESH_CA_BACKEND`), or no SVID at all — an `ISTIO_MUTUAL` rule on an
external `ServiceEntry` upstream makes that destination fail closed (the rest
of the slice applies), because generic backend TLS cannot present a dynamic
SVID. Use `MUTUAL` with an explicit
`clientCertificate` / `privateKey`, or `SIMPLE`, for those ports.

## Support boundaries, deferrals, and non-goals (the long tail)

These items are off the GA path. Each is a **non-goal**, **deferred** (a field
that is parsed, surfaced in `deferred_fields`, and not applied, or a capability
not yet targeted for GA), a **rejected** shape, or a feature **supported within
a stated boundary**. The linked `docs/mesh.md`
section is canonical for the detail.

**Non-goals**

- **Stock Envoy / third-party Istio xDS interop, full data-plane parity** —
  Ferrum's `xds` protocol is Ferrum-to-Ferrum (security/policy fields ride
  Ferrum ECDS carriers), so Ferrum is not a drop-in Envoy replacement in an
  existing xDS fleet. The separate `stock_xds` protocol (issue #3317, **Beta**)
  consumes standard v3 CDS/EDS/LDS/RDS from a third-party control plane for
  **discovery only**: enforcement policy always comes from the mandatory local
  `FERRUM_MESH_FILE_CONFIG_PATH` document, and traffic shaping, subsets,
  external DNS clusters, SDS, ECDS/RTDS, and delta xDS stay out of scope. See
  [Stock Envoy / third-party Istio xDS interoperability](mesh.md#stock-envoy--third-party-istio-xds-interoperability).
- **`EnvoyFilter` / `WasmPlugin`** — use Ferrum custom plugins (`custom_plugins/`).
- **`AuthorizationPolicy` `when: experimental.envoy.filters.*`** — permanently
  **unsourceable** (Ferrum has no Envoy filter chain). The key is accepted so the
  policy still installs (rejecting it would drop a DENY, which fails open): a
  DENY rule ignores the field and still matches, while an ALLOW/AUDIT rule can
  never match. Every other documented Istio condition key is evaluated; see
  [Condition keys](mesh.md#condition-keys).
- **`when: destination.ip` on UDP / DTLS** — unsourceable on the UDP/DTLS
  authorization path even though Linux UDP capture records an original
  destination, and it fails closed the same way (DENY applies, ALLOW/AUDIT
  cannot match). HTTP-family, raw TCP, TLS passthrough, and captured mesh
  inbound carry it. See [Condition keys](mesh.md#condition-keys).

**Deferred or rejected**

- **LB `MAGLEV`** — **Rejected**: `loadBalancer.simple = MAGLEV` is a hard
  reject at translation.
- **Active-active multi-cluster endpoint discovery at scale** — **Deferred**: a
  minority need that targets verified-Beta, not GA. See [Multi-Cluster](mesh.md#multi-cluster).
- **DR `connectionPool.http.maxRequestsPerConnection`** — **Deferred**: backend
  close-after-N-requests is unsupported. Use `maxConcurrentStreams` for
  per-connection HTTP/2 stream concurrency or `http2MaxRequests` for the
  destination-wide active-request budget. (`http1MaxPendingRequests` IS
  enforced as a reinterpreted 503-on-overflow in-flight HTTP/1.1 request gate
  keyed by logical destination; issue #3778.) See
  [DestinationRule limitations](mesh.md#destinationrule-limitations--approximations--deferred-fields).
- **DR `trafficPolicy` `proxyProtocol`, `retryBudget`, `tunnel`,
  `connectionPool.tcp.maxConnectionDuration`,
  `connectionPool.http.useClientProtocol`, `loadBalancer.warmup` and
  `loadBalancer.warmupDurationSecs`** — **Deferred** with a translate-time
  warning. See
  [DestinationRule limitations](mesh.md#destinationrule-limitations--approximations--deferred-fields).
- **DR `subsets[].trafficPolicy.portLevelSettings`** — **Deferred** with a
  translate-time warning; only top-level `trafficPolicy.portLevelSettings` is
  honored. Express per-port policy at top level or via subset `connectionPool`
  fields.
- **`AuthorizationPolicy` path templates (`{*}`, `{**}`)** — **Rejected**
  (`FerrumAccepted=False` / `Invalid`). `*` is wider: it also matches `/`. See
  [Istio Compatibility Gaps](mesh.md#istio-compatibility-gaps).
- **DR `workloadSelector`, `tls.caCrl`, `tls.credentialName`** — **Rejected**
  (the two `tls` fields unless their block has `mode: DISABLE`). If any `tls`
  block of the rule originates TLS, the whole destination answers `503` (gRPC
  `UNAVAILABLE`)
  [wherever the rule would have applied](mesh.md#where-a-refused-resource-applies);
  otherwise the rule is left out. See
  [DestinationRule](mesh.md#meshdestinationrule).
- **`ServiceEntry` `subjectAltNames`** — **Rejected**. Use
  `trafficPolicy.tls.subjectAltNames` in a DestinationRule that applies to the
  host, with a TLS `mode` other than `DISABLE` and without `insecureSkipVerify`.
- **`RequestAuthentication` / `Telemetry` `targetRef` / `targetRefs`** —
  **Rejected** (`FerrumAccepted=False` / `Invalid`, issue #4305): admitting
  either would read as "no selector" and widen the resource to namespace scope,
  or to the whole mesh in the Istio root namespace. Scope these with a workload
  selector. See [RequestAuthentication](mesh.md#requestauthentication) and
  [Telemetry API](mesh.md#telemetry-api).
- **`RequestAuthentication` `jwtRules[].outputPayloadToHeader` / `fromCookies` /
  `timeout`** — **Deferred** (issue #4277), reported by field name only.
  `outputClaimToHeaders` IS applied: every declared header is stripped from the
  inbound request and re-asserted only from a validated claim. See
  [RequestAuthentication](mesh.md#requestauthentication).
- **`RequestAuthentication` `jwtRules[].spaceDelimitedClaims` / `presence`** —
  **Rejected** when `spaceDelimitedClaims` names a claim other than `scope` or
  `permission`, or `presence` is `REQUIRED`; `presence: PERMISSIVE` is
  **Deferred**. See [RequestAuthentication](mesh.md#requestauthentication).
- **VS `http[].directResponse` / `http[].delegate`** — **Rejected** with the
  whole VirtualService. Until it is fixed, a catch-all route answers requests to
  its hosts with `500` (gRPC `INTERNAL`), unless a more specific route serves
  them. A VirtualService without `spec.hosts` is **Rejected** too, and gets no
  route. For the hosts that get none, see
  [Unsupported actions and missing hosts](mesh.md#unsupported-actions-and-missing-hosts).
- **VS `http[].route[].headers` on a weighted multi-destination route** —
  **Deferred** (issue #4304): a weighted split has no per-destination rule to
  bind the transform to. Single-destination routes apply it before the
  route-level `http[].headers` block, and a route-level `set` wins. See
  [Header Transforms](mesh.md#header-transforms).
- **VS `http[].retries` `perTryTimeout` / `retryRemoteLocalities` / `backoff` /
  `retryIgnorePreviousHosts` and `retryOn` policies outside Ferrum's retry
  model** (`retriable-4xx`, `retriable-headers`,
  `envoy-ratelimited`, `reset-before-request`, `http3-post-connect-failure`,
  gRPC status policies) — **Deferred**, reported in `deferred_fields`; the
  enforced tokens still apply. A `retryOn` token that is neither an Istio policy
  nor an HTTP status code refuses the VirtualService. Status-code retries replay
  only `GET`, `HEAD`, `OPTIONS`, `PUT` and `DELETE`; Istio has no method limit.
  Unlike in Istio, `5xx` and `gateway-error` do not retry a failed connection to
  the backend. Write `5xx,connect-failure` to retry that too, but not on routes
  with bidirectional streaming gRPC: the gateway then holds the request body.
  Every retry needs an attempt that is left and a request that the gateway can
  send again. See [Retries](mesh.md#retries).
- **`Telemetry` `metrics[]` / `accessLogging[]` entries after the first** —
  **Deferred**, reported in `deferred_fields`: one metrics and one access-log
  pipeline per workload, so only the first entry of each is translated (every
  `tracing[]` entry is merged).
- **`ServiceEntry` `endpoints[]` with no `address` but a `network`** (reached
  through that network's gateway) — **Deferred**, skipped and reported in
  `deferred_fields`. An endpoint with neither, a non-integer endpoint port, a
  `ports[]` entry without an integer `number`, and an unknown `location` or
  `resolution` refuse the ServiceEntry. `DNS_ROUND_ROBIN` resolves like `DNS`.

**Supported within a stated boundary (Linux NodeWaypoint, Experimental)**

- **IPv6 ambient / NodeWaypoint capture** — sidecar serves IPv6 fully, and the
  NodeWaypoint eBPF live gate admits captured IPv6 Service traffic. Captured
  Service targets dial the destination NodeWaypoint over SPIFFE-mTLS HBONE from
  `Workload.node_waypoint` metadata, which is published only with an explicit
  waypoint SPIFFE ID. Identity-backed source runtimes skip metadata-absent
  targets instead of dialing them in plaintext, and destination `mesh_authz`
  trusts HBONE baggage only from the `node_waypoint_assertors` inventory (see
  [Trusted HBONE Assertors](mesh.md#trusted-hbone-assertors)); only
  explicit no-CA/no-identity development runs keep the plaintext fallback. The
  pod-veth tc guard drops unmanaged direct Pod-IP attempts to enrolled pods.
  See [Destination metadata](mesh.md#destination-metadata-workloadnode_waypoint).
- **UDP/DTLS per-pod authz scoping** (issue #3286) — the source pod is resolved
  from each datagram's kernel-reported ingress interface
  (`IP_PKTINFO`/`IPV6_PKTINFO`) joined against the node-agent registry. An
  unattributable session follows the TCP stream rule: denied whenever an
  enforcing namespace/selector-scoped `AuthorizationPolicy` is loaded, otherwise
  evaluated mesh-wide. Admitted sessions are re-authorized per datagram, and a
  scoped listener whose socket cannot report ingress interfaces does not start.
  Non-Linux builds keep the blanket suppression of NodeWaypoint UDP/DTLS. See
  [Stream and UDP/DTLS scoping summary](mesh.md#stream-and-udpdtls-scoping-summary).
- **UDP/DTLS service listeners and Service-path reachability** — **opt-in** via
  `FERRUM_MESH_NODE_WAYPOINT_UDP_LISTENERS_ENABLED` (default off, because a
  host-network NodeWaypoint claims node-wide ports) and requires
  `FERRUM_K8S_NODE_NAME`. Transparent steering delivers Service ClusterIP
  datagrams to the listener without rewriting them. It requires the
  `-ebpf-tools` image (`iptables`, `ip`) plus `NET_ADMIN`; a `dtls` listener
  also needs `NET_ADMIN` (or `NET_RAW` on newer kernels) for its transparent
  socket and the dedicated `FERRUM_DTLS_CERT_PATH` / `FERRUM_DTLS_KEY_PATH`
  material (never `FERRUM_FRONTEND_TLS_*`). Port conflicts, incompatible
  same-port postures, missing DTLS material, a `Strict` route without
  `FERRUM_DTLS_CLIENT_CA_CERT_PATH`, and a published address family that
  cannot be installed in full all fail closed: a node that cannot steer loses
  the Service path, never authorizes it. A `dtls` port stays unrepresentable at
  the EgressGateway. `node-waypoint-ebpf-live` proves the UDP and DTLS Service
  paths, same-port UDP demultiplexing, and DTLS PeerAuthentication reload under
  kube-proxy iptables mode, IPv4, on kind; the direct-node-address lane is a
  separate boundary, not substitute evidence. **Not exercised and not
  claimed:** IPv6 Service steering and IPv6 DTLS, kube-proxy `ipvs` and
  `nftables` modes, headless (ClusterIP-less) Services (direct-address only),
  multiple terminating-DTLS claimants on one port, and a bound ordinary
  operator DTLS listener in the same process (unit/integration evidence only).
  See [Node Waypoint](mesh.md#node-waypoint).

## Product deferral index (owed work — issue-tracked)

Distinct from the long-tail list above: those items are **documented
boundaries and non-goals**, not owed product work, and deliberately carry no
row here. The table below is the canonical
tally of **product/operator support deferrals** called out by the mesh support
matrix and residual-gap inventory; each row has an open tracking issue and an
in-place doc anchor. When one of these deferrals lands, close the issue and
update both the in-place doc mention and this index. Test-harness coverage
gaps, performance pre-warm optimizations, and other engineering follow-ups can
stay documented in place without being promoted into this product deferral
ledger unless they change the support contract.

| Deferral | Issue | Doc anchor |
|---|---|---|
| *(none)* | — | — |

All mesh limitations, including these, are also summarized with workarounds in
[known_limitations.md](known_limitations.md#service-mesh).

Completed historical rows (do **not** re-list as open): delivered: live ServiceWaypoint end-to-end suite release-blocking promotion (#7503 — `mesh-e2e-service-waypoint-live.yml` enforces strict L7 VirtualService and GAMMA Service-parent routing in kind; its pin-normalized `changes` job, `mesh-e2e-service-waypoint-live` execution job, top-level `on`/`concurrency`/`env`/`permissions`, and `gate` aggregate are frozen in `verify_cross_build_policy.py`, and `Mesh E2E ServiceWaypoint Live` is listed in `.github/required-publication-checks.json`); live Sidecar split gate (#7502 — `mesh-e2e-sidecar` installs pinned VirtualService, DestinationRule, PeerAuthentication and ReferenceGrant CRDs, the control plane watches the Istio kinds and writes `FerrumAccepted`, and a captured native Sidecar client proves a 90/10 split across STRICT destinations and header-match dispatch; the capability stays Experimental); EgressGateway UDP `ServiceEntry` materialization (#3263 — external UDP ports materialize a datagram-over-mesh destination allowlist consumed by the gateway's authenticated mesh CONNECT terminator, plus the source-side `Sidecar`/`Ambient` producer that originates the identity-pinned `udp` CONNECT to the configured gateway; still no UDP/DTLS listener, by design); Ambient UDP capture producer + privileged live source-capture **and enrolled-destination** e2e (#2013 / #2038 / #3621 — `functional_mesh_live_source_capture_udp_manager_hbone_round_trip` covers source-capture through HBONE to an echo bound inside the enrolled destination pod netns, and `node-waypoint-ebpf-live` independently proves the marked backend datagram is admitted through the enrolled-pod `tc_inbound` guard while unmarked traffic is dropped); Ambient native gRPC over HBONE on the standard H1/H2 frontend (#3728 — the shared nested-HTTP/2 transport now serves every frontend; native gRPC still deliberately bypasses the generic HTTP/1.1 HBONE dispatch); VirtualService `tls[]` SNI passthrough L4 routing (`sniHosts` + port); general opaque-TLS SNI L4 routing outside passthrough (#3264 — an ordinary `tcp` stream listener that terminates nothing routes by normalized `server_name`, with fail-closed admission for indeterminate ClientHellos; see [`docs/tcp_udp_proxy.md`](tcp_udp_proxy.md#opaque-tls-sni-routing)); VirtualService `tcp[]`/`tls[]` weighted multi-destination splitting (#3251); remote-discovery JWT audience binding (#2475); subset-scoped DestinationRule HTTP connection-pool policy (#3228 / #3240–#3242); the poller-driven partition and bounded last-good-retention live gate (#3331); NodeWaypoint observability contract + maturity promotion gates (#3334 — ADR evidence table + Experimental→Beta/Beta→GA gates documented; maturity remains Experimental until promotion criteria close).

## How a feature graduates

1. Semantics pinned by a `tests/conformance/` test → eligible for `Beta`.
2. Promoted to `Maturity::Ga` + added to `tests/conformance/ga_contract.yaml`
   once we will fail CI on its semantic regression and have named the required
   live datapath assertions.
3. Covered by a live-datapath e2e job (`mesh-e2e-*`) → full GA / "Stable".
