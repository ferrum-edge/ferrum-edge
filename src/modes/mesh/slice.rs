use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::IpAddr;
use std::sync::{Mutex, OnceLock};
use tracing::{debug, warn};

use crate::config::types::{GatewayConfig, Proxy};
use crate::identity::spiffe::SpiffeId;
use crate::modes::mesh::config::{
    DestinationRuleLookupTier, MeshConfig, MeshDestinationRule, MeshPolicy, MeshProxyConfig,
    MeshRequestAuthentication, MeshRuntimeOverlay, MeshService, MeshSidecar, MeshSidecarEgress,
    MeshSidecarIngress, MeshTelemetryResource, MeshVirtualServiceCorsPolicy,
    MeshVirtualServiceHttpRoutes, MeshWaypointServiceRef, MtlsMode, MultiClusterConfig,
    NodeWaypointAssertor, OutboundTrafficPolicy, PeerAuthentication, PolicyScope,
    ResolvedIngressListener, ServiceEntry, SidecarHostPattern, TrustBundleSet, WaypointAttachment,
    Workload, WorkloadLabels, destination_rule_exported_to_namespace,
    destination_rule_is_namespace_private, destination_rule_lookup_tier, is_false, is_zero_usize,
    policy_scope_applies_to_workload, policy_scope_applies_with_waypoint,
    policy_target_attachment_applies_to_service, proxy_config_applies_to_workload,
    scope_applies_to_workload, service_entry_applies_to_workload,
    virtual_service_cors_policy_exported_to_namespace,
    virtual_service_http_routes_exported_to_namespace, workload_selector_matches,
};
use crate::modes::mesh::dns_proxy::DEFAULT_CLUSTER_DOMAIN;
use crate::startup::sanitize_startup_cause;

/// Node/workload selector used by both ADS and native `MeshSubscribe`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeshSliceRequest {
    pub node_id: String,
    pub namespace: String,
    pub workload_spiffe_id: Option<String>,
    /// Name of the GAMMA Waypoint this consumer serves. `Some` only when the
    /// DP's `MeshTopology == ServiceWaypoint`; the slice builder narrows
    /// `services` / `service_entries` (and the workloads / mesh policies that
    /// hang off them) to entries bound to this waypoint via
    /// `MeshConfig.waypoint_bindings`. `None` admits every resource visible
    /// to the workload's namespace.
    pub waypoint_name: Option<String>,
    pub labels: BTreeMap<String, String>,
    /// Kubernetes cluster DNS domain used when synthesizing MeshService FQDN
    /// aliases for Istio Sidecar host matching.
    pub cluster_domain: String,
    /// When `true`, the slice builder applies Istio Sidecar egress scope
    /// narrowing to `service_entries`, `services`, and `destination_rules`.
    /// Defaults to `false` so existing deployments see zero behavior change;
    /// callers wire this from `FERRUM_MESH_SIDECAR_ENFORCED` (or set
    /// directly in tests).
    pub enforce_sidecar_egress: bool,
    /// When `true`, compute the Sidecar egress scope and diagnostics but keep
    /// the slice output on the unenforced path. This lets operators validate
    /// denials before flipping enforcement.
    pub sidecar_egress_dry_run: bool,
    /// When `true`, and only when Sidecar egress narrowing is also enabled and
    /// applicable, the slice builder filters `workloads` to identities
    /// referenced by admitted services. Defaults to `false`.
    pub enforce_sidecar_identity_narrowing: bool,
    /// Keep the namespace-visible AuthorizationPolicy candidate superset needed
    /// for destination-side Ambient UDP per-pod source scoping. The consumer
    /// re-filters it only after trusted pod evidence is validated.
    pub ambient_udp_source_scoping: bool,
    /// This subscriber is a **NodeWaypoint** whose transparent inbound capture
    /// listener terminates direct plaintext for the enrolled pods on its node
    /// (issue #3287). Those pods can live in namespaces OTHER than the
    /// NodeWaypoint's own, so the capture path needs a dedicated, least-privilege
    /// destination inventory: the workloads whose trusted
    /// `Workload.node_waypoint.spiffe_id` names THIS NodeWaypoint, plus the
    /// PeerAuthentication candidates applicable to them.
    ///
    /// Deliberately SEPARATE from [`Self::ambient_udp_source_scoping`]: that flag
    /// scopes Ambient/ServiceWaypoint UDP **source** evidence, while NodeWaypoint
    /// UDP stays mesh-wide-only by architecture. Overloading one flag for both
    /// would either widen the UDP source superset for NodeWaypoint or leave the
    /// capture destinations unresolvable.
    ///
    /// The inventory NEVER widens the ordinary routing views (`workloads`,
    /// `services`, `mesh_policies`, `peer_authentications`); it rides its own
    /// slice fields consumed by the capture resolver and, for the destinations,
    /// the NodeWaypoint source identity resolver (exact pod-UID binding only).
    pub node_waypoint_capture_scoping: bool,
    /// This subscriber is a **Sidecar** that serves the VirtualService
    /// `http[]` routes bound to the mesh (issue #7423): the slice carries them
    /// on `http_routes` exactly as it does for a NodeWaypoint
    /// ([`Self::node_waypoint_capture_scoping`]), and the Sidecar applies them
    /// on its outbound capture listener. Set only for `MeshTopology::Sidecar`;
    /// Ambient (the L4 data plane), ServiceWaypoint and the gateway topologies
    /// leave it `false` and receive no routes.
    pub sidecar_http_routes: bool,
    /// This subscriber is a **ServiceWaypoint** that materializes the
    /// VirtualService `http[]` routes of the Services bound to it (issue
    /// #7500). Set only for `MeshTopology::ServiceWaypoint`. Kept distinct from
    /// [`Self::node_waypoint_capture_scoping`] and [`Self::sidecar_http_routes`]
    /// so a ServiceWaypoint never receives a NodeWaypoint capture inventory and
    /// mixed versions negotiate the capability explicitly.
    ///
    /// The projection is strictly gated on
    /// [`MeshSlice::service_waypoint_bound_services`]: with no binding that
    /// claims service traffic the slice carries NO routes, even while
    /// `narrow_for_service_waypoint` fail-opens the `services` routing view
    /// during a rollout. A route is carried only when one of its hosts names a
    /// bound Service and its VirtualService lives in that Service's own
    /// namespace or in the waypoint's namespace (anti-hijack rule); it never
    /// widens the bound-Service set or the inbound relay inventory.
    pub service_waypoint_http_routes: bool,
    /// Subscriber is a ServiceWaypoint that terminates L7 HTTP (issue #7501)
    /// and accepts the expanded cross-namespace route grant fields
    /// (`proxy_namespace` on `MeshHttpRouteCrossNamespaceTarget` and
    /// `service_name`/`service_namespace` on `MeshHttpRouteDestinationWorkload`).
    /// Distinct from [`Self::service_waypoint_http_routes`] (#7500) so #7500
    /// peers never receive unknown fields under `deny_unknown_fields`.
    pub service_waypoint_l7_termination: bool,
    /// Subscriber is a Sidecar or Ambient data plane that routes to Services
    /// another namespace's workloads back and claims only namespace-qualified
    /// hosts for them (issue #7859). Only then does the slice carry the
    /// workloads of the Services its Sidecar egress admits from other
    /// namespaces; an older peer, a gateway or a waypoint keeps the
    /// namespace-local workload view.
    pub egress_admitted_workload_import: bool,
}

impl Default for MeshSliceRequest {
    fn default() -> Self {
        Self {
            node_id: String::new(),
            namespace: String::new(),
            workload_spiffe_id: None,
            waypoint_name: None,
            labels: BTreeMap::new(),
            cluster_domain: DEFAULT_CLUSTER_DOMAIN.to_string(),
            enforce_sidecar_egress: false,
            sidecar_egress_dry_run: false,
            enforce_sidecar_identity_narrowing: false,
            ambient_udp_source_scoping: false,
            node_waypoint_capture_scoping: false,
            sidecar_http_routes: false,
            service_waypoint_http_routes: false,
            service_waypoint_l7_termination: false,
            egress_admitted_workload_import: false,
        }
    }
}

impl MeshSliceRequest {
    pub fn from_native(
        node_id: String,
        namespace: String,
        workload_spiffe_id: String,
        labels: HashMap<String, String>,
    ) -> Self {
        Self {
            node_id,
            namespace,
            workload_spiffe_id: non_empty(workload_spiffe_id),
            waypoint_name: None,
            labels: labels.into_iter().collect(),
            cluster_domain: DEFAULT_CLUSTER_DOMAIN.to_string(),
            enforce_sidecar_egress: false,
            sidecar_egress_dry_run: false,
            enforce_sidecar_identity_narrowing: false,
            ambient_udp_source_scoping: false,
            node_waypoint_capture_scoping: false,
            sidecar_http_routes: false,
            service_waypoint_http_routes: false,
            service_waypoint_l7_termination: false,
            egress_admitted_workload_import: false,
        }
    }

    pub fn from_xds_node(node_id: String, namespace: String) -> Self {
        let workload_spiffe_id = if node_id.starts_with("spiffe://") {
            Some(node_id.clone())
        } else {
            None
        };
        Self {
            node_id,
            namespace,
            workload_spiffe_id,
            waypoint_name: None,
            labels: BTreeMap::new(),
            cluster_domain: DEFAULT_CLUSTER_DOMAIN.to_string(),
            enforce_sidecar_egress: false,
            sidecar_egress_dry_run: false,
            enforce_sidecar_identity_narrowing: false,
            ambient_udp_source_scoping: false,
            node_waypoint_capture_scoping: false,
            sidecar_http_routes: false,
            service_waypoint_http_routes: false,
            service_waypoint_l7_termination: false,
            egress_admitted_workload_import: false,
        }
    }

    /// Returns `self` with `enforce_sidecar_egress` set to `enforce`. Builder
    /// pattern keeps the existing constructor signatures stable while letting
    /// callers thread the env-driven flag through without breaking call sites
    /// that don't care about Sidecar scoping (xDS, tests, future protocols).
    pub fn with_enforce_sidecar_egress(mut self, enforce: bool) -> Self {
        self.enforce_sidecar_egress = enforce;
        self
    }

    /// Returns `self` bound to a GAMMA Waypoint name. Used by mesh-mode
    /// startup when `topology == ServiceWaypoint`; tests use it directly.
    pub fn with_waypoint_name(mut self, name: Option<String>) -> Self {
        self.waypoint_name = name.filter(|value| !value.trim().is_empty());
        self
    }

    /// Returns `self` with dry-run sidecar egress diagnostics enabled.
    pub fn with_sidecar_egress_dry_run(mut self, dry_run: bool) -> Self {
        self.sidecar_egress_dry_run = dry_run;
        self
    }

    /// Returns `self` with workload identity narrowing set to `enforce`.
    /// The builder intentionally does not imply egress narrowing; callers pass
    /// both env-driven flags so tests can exercise the guard independently.
    pub fn with_enforce_sidecar_identity_narrowing(mut self, enforce: bool) -> Self {
        self.enforce_sidecar_identity_narrowing = enforce;
        self
    }

    /// Returns `self` with the cluster DNS domain used for MeshService FQDN
    /// aliases during Sidecar egress matching.
    pub fn with_cluster_domain(mut self, cluster_domain: String) -> Self {
        self.cluster_domain = cluster_domain;
        self
    }

    pub fn with_ambient_udp_source_scoping(mut self, enabled: bool) -> Self {
        self.ambient_udp_source_scoping = enabled;
        self
    }

    /// Returns `self` marked as a NodeWaypoint transparent-inbound-capture
    /// subscription (issue #3287). See
    /// [`MeshSliceRequest::node_waypoint_capture_scoping`].
    pub fn with_node_waypoint_capture_scoping(mut self, enabled: bool) -> Self {
        self.node_waypoint_capture_scoping = enabled;
        self
    }

    /// Returns `self` marked as a Sidecar that serves mesh-bound VirtualService
    /// `http[]` routes (issue #7423). See
    /// [`MeshSliceRequest::sidecar_http_routes`].
    pub fn with_sidecar_http_routes(mut self, enabled: bool) -> Self {
        self.sidecar_http_routes = enabled;
        self
    }

    /// Returns `self` marked as a ServiceWaypoint that materializes the
    /// VirtualService `http[]` routes of its bound Services (issue #7500). See
    /// [`MeshSliceRequest::service_waypoint_http_routes`].
    pub fn with_service_waypoint_http_routes(mut self, enabled: bool) -> Self {
        self.service_waypoint_http_routes = enabled;
        self
    }

    /// Returns `self` marked as a ServiceWaypoint that terminates L7 HTTP
    /// (issue #7501) and understands the expanded cross-namespace grant
    /// payload. See [`MeshSliceRequest::service_waypoint_l7_termination`].
    pub fn with_service_waypoint_l7_termination(mut self, enabled: bool) -> Self {
        self.service_waypoint_l7_termination = enabled;
        self
    }

    /// Returns `self` marked as a Sidecar or Ambient subscriber that imports
    /// the workloads of Services its Sidecar egress admits from other
    /// namespaces (issue #7859). See
    /// [`MeshSliceRequest::egress_admitted_workload_import`].
    pub fn with_egress_admitted_workload_import(mut self, enabled: bool) -> Self {
        self.egress_admitted_workload_import = enabled;
        self
    }

    /// Override the workload SPIFFE id when provided. Used by the xDS CP to
    /// apply the identity carried in `Node.metadata` (which takes precedence
    /// over any `node_id`-derived value); `None` leaves the existing value so a
    /// `spiffe://` node id still resolves via `from_xds_node`.
    pub fn with_workload_spiffe_id(mut self, workload_spiffe_id: Option<String>) -> Self {
        if workload_spiffe_id.is_some() {
            self.workload_spiffe_id = workload_spiffe_id;
        }
        self
    }
}

/// Canonical per-node mesh view. This is the common source for both xDS
/// translators and native ConfigSync mesh subscribers.
///
/// Root members are closed (`deny_unknown_fields`, issue #6616): within one
/// build every producer serializes this same type, so an unrecognized member
/// is a misspelled or foreign key, and `mesh_authz` must not build an
/// authorization generation from a slice whose members it silently dropped.
/// Across builds it is an upgrade constraint: `MeshSubscribe` admits a
/// control plane at the same major.minor, so while a rolling upgrade runs a
/// newer CP that adds a root member, older data planes refuse its slices
/// (`invalid_slice_json`) and keep serving their last-good slice until they
/// are upgraded too (`docs/mesh.md`, "Response binding").
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshSlice {
    pub node_id: String,
    pub namespace: String,
    /// The mesh's configured `meshConfig.rootNamespace`
    /// (`FERRUM_K8S_ISTIO_ROOT_NAMESPACE`), carried so the data plane can
    /// classify Istio's THIRD DestinationRule lookup tier (issue #2469).
    ///
    /// Without trustworthy root provenance the materializer cannot tell an
    /// admitted root-namespace default apart from a rule declared in an
    /// arbitrary namespace: both would land in the lowest bucket. Missing,
    /// empty, or whitespace-only provenance therefore fails closed — Unscoped
    /// rules are refused, independently provable client/service tiers still
    /// apply, and a legitimate root-tier default is unavailable rather than
    /// guessed. It is a SCOPING input, not a policy: it only ever decides
    /// which of two buckets a rule lands in, never whether the rule was
    /// visible (that is `exportTo`, evaluated strictly earlier).
    ///
    /// EMPTY means "this producer did not carry a trustworthy root
    /// namespace". Every Ferrum-built slice carries one
    /// (`MeshConfig::istio_root_namespace` defaults to `istio-system`), so
    /// real deployments always get the root tier.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub istio_root_namespace: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workload_spiffe_id: Option<String>,
    /// GAMMA Waypoint identity for this slice. `Some` only when the DP
    /// requested a service-scoped waypoint slice; informational on the wire
    /// so consumers can identify the binding the projection narrowed to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waypoint_name: Option<String>,
    /// Authoritative `Gateway.spec.gatewayClassName` for [`Self::waypoint_name`],
    /// stamped from [`crate::modes::mesh::config::MeshWaypointBinding::gateway_class_name`]
    /// at slice build. Required for exact `GatewayClass` `targetRefs` matching
    /// so an `istio-waypoint` policy never attaches to a `ferrum-waypoint`
    /// Gateway (and vice versa). Absent when not a ServiceWaypoint slice or
    /// when the binding has no class yet (Service-only shell).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waypoint_gateway_class: Option<String>,
    /// Exact `(namespace, service)` refs this ServiceWaypoint is bound to
    /// (issue #4251). Stamped from the matching
    /// [`crate::modes::mesh::config::MeshWaypointBinding`] only when that
    /// binding explicitly claims service traffic (`waypoint_for=service` or
    /// `all`, ASCII-case-insensitive).
    ///
    /// This is the inbound-HBONE relay's binding evidence: the terminator
    /// admits a destination only when it backs one of these exact refs.
    /// Empty (the default) means no matching service-terminating binding
    /// was present — including a missing Gateway during rollout,
    /// `waypoint_for=workload` / `none` / blank / unknown, an empty binding,
    /// or an older slice that never carried this field — and the relay
    /// inventory is EMPTY. It is deliberately independent of
    /// [`Self::services`]: `narrow_for_service_waypoint` still fail-opens the
    /// routing view when the named binding is absent so flipping
    /// `FERRUM_MESH_TOPOLOGY=service_waypoint` before the Gateway lands is not
    /// a flag-day outage, but that namespace-visible Service view is NOT a
    /// binding and must never license plaintext inbound relay.
    ///
    /// Compared by [`MeshSlice::content_eq`]: a binding appearing or
    /// disappearing can leave `services` byte-identical (the fail-open
    /// routing view already contained those Services) while the relay
    /// inventory must rebuild.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub service_waypoint_bound_services: Vec<MeshWaypointServiceRef>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
    /// `labels` is an AMBIGUOUS intersection inferred from a shared-SPIFFE match
    /// across multiple workloads, NOT this workload's authoritative label set.
    /// Set only when the slice request carried no explicit labels and more than
    /// one workload shared the SPIFFE id, so `labels` is the (possibly empty)
    /// intersection while `mesh_policies` / `peer_authentications` /
    /// `request_authentications` carry the candidate-any superset.
    ///
    /// Consumers that hold the workload's real labels MUST prefer those over the
    /// intersection when this is `true`: the xDS DP re-filters the superset
    /// against its local `FERRUM_MESH_WORKLOAD_LABELS` rather than letting the
    /// non-empty intersection carrier replace them (otherwise a candidate-only
    /// selector PeerAuthentication / RequestAuthentication / AuthorizationPolicy
    /// is silently dropped — a fail-open whenever the intersection is non-empty).
    /// `false` (the default) means `labels` is authoritative; never serialized
    /// when unset so non-ambiguous slices stay byte-identical on the wire.
    #[serde(default, skip_serializing_if = "is_false")]
    pub labels_ambiguous: bool,
    /// Namespace-projected Istio VirtualService L4 proxies carried to mesh data
    /// planes. `GatewayConfig` proxies do not otherwise ride `MeshSlice`, so the
    /// full serialized proxy objects are retained as JSON and decoded through
    /// the ordinary `Proxy` admission path at apply time. Only translator-owned
    /// `istio-vs-l4_` ids with non-empty `stream_match` criteria are admitted.
    ///
    /// Keeping this field in slice content equality is load-bearing: an update
    /// or deletion must rebuild the listener candidates instead of retaining a
    /// stale route or stale materialized local-workload selector decision.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub virtual_service_l4_proxies: Vec<serde_json::Value>,
    /// Weighted multi-destination upstreams referenced by
    /// [`Self::virtual_service_l4_proxies`]. Ordinary `GatewayConfig.upstreams`
    /// do not ride `MeshSlice`, so translator-owned `istio-vs-l4-upstream-*`
    /// objects are serialized beside the L4 proxies and decoded into
    /// `GatewayConfig.upstreams` at apply time. Slice content equality includes
    /// this field so weight/target updates and deletions cannot retain a stale
    /// load-balancer set.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub virtual_service_l4_upstreams: Vec<serde_json::Value>,
    /// VirtualService HTTP routes this data plane serves (issue #7233): the
    /// route proxies, the weighted-split upstreams they and their
    /// `mesh_route_dispatch` rules reference, and their route plugins.
    /// Populated only for a NodeWaypoint subscription, from the routes bound
    /// to the mesh in the subscription namespace whose `exportTo` admits it
    /// (`MeshConfig::virtual_service_http_routes`).
    ///
    /// Without this a NodeWaypoint built from a slice had no HTTP route
    /// upstream, so the `mesh_authz` destination index
    /// (`node_waypoint_route_upstreams`) and RequestAuthentication destination
    /// scoping could not reach a VirtualService route. Compared by
    /// [`MeshSlice::content_eq`] so a route edit or withdrawal re-applies.
    #[serde(default, skip_serializing_if = "MeshHttpRouteSet::is_empty")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object")]
    pub http_routes: MeshHttpRouteSet,
    pub version: String,
    /// Authoritative, CP-replica-shared config revision this slice was built
    /// from (issue #2473).
    ///
    /// `version` is the CP's local `GatewayConfig.loaded_at` rendering and is
    /// observability-only: it is a wall clock, so it is not comparable across
    /// CP replicas, clock skew, or restarts. `revision` is the ordering field —
    /// see [`crate::modes::mesh::revision`] for the comparison contract the DP
    /// freshness gate enforces before any `ArcSwap` replacement.
    ///
    /// `None` when the CP publishes no ordering domain at all: the file source,
    /// an explicitly disabled `FERRUM_MESH_CONFIG_AUTHORITY_ID`, or a
    /// Kubernetes-controller CP that has not yet established a
    /// `resourceVersion` convergence watermark (issue #3611). Deliberately
    /// EXCLUDED from
    /// [`MeshSlice::content_eq`]: like `version`, it is ordering metadata, not
    /// content, and CP-side dedupe must keep suppressing frames whose resources
    /// did not change.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_optional_object")]
    pub revision: Option<crate::modes::mesh::revision::MeshConfigRevision>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub workloads: Vec<Workload>,
    /// Workloads eligible to bind trusted Ambient UDP `source.pod_uid`
    /// evidence. Kept separate from `workloads` because ServiceWaypoint narrows
    /// that field to destination backends, while a source pod normally is not a
    /// backend of the service whose waypoint terminates its HBONE datagram.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub ambient_udp_source_workloads: Vec<Workload>,
    /// NodeWaypoints trusted to assert HBONE source workload identity for this
    /// slice, each carrying the exact identities it fronts. Unlike `workloads`,
    /// this inventory is derived from scope-authorized `Workload.node_waypoint`
    /// endpoints before namespace or service-scope narrowing so a destination
    /// slice can still trust the source node waypoint for legitimate
    /// cross-namespace traffic.
    ///
    /// The per-entry `asserts` list is the AUTHORIZATION (issue #4274): a
    /// NodeWaypoint may assert exactly the workloads enrolled on its node and
    /// nothing else. An entry with no fronted identities authorizes nothing.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub node_waypoint_assertors: Vec<NodeWaypointAssertor>,
    /// Destination workloads this NodeWaypoint's transparent inbound capture
    /// listener may terminate direct plaintext for (issue #3287).
    ///
    /// A NodeWaypoint serves every enrolled pod on its node, and those pods can
    /// live in namespaces OTHER than the NodeWaypoint's own — so `workloads`
    /// (narrowed to the subscription namespace / service-waypoint visibility)
    /// cannot answer "which workload owns this captured original destination".
    /// This inventory is derived from workloads whose trusted
    /// `Workload.node_waypoint.spiffe_id` names THIS NodeWaypoint, with CP scope
    /// and bearer-namespace constraints applied before it crosses the boundary.
    ///
    /// It is a CAPTURE-ONLY view: it never widens `workloads` / `services` /
    /// routing visibility. It is read by
    /// `crate::proxy::resolve_node_waypoint_capture_destination` and seeds the
    /// NodeWaypoint source identity resolver
    /// (`NodeWaypointIdentityResolver::build_policy_scope_snapshot_from_slice`,
    /// exact pod-UID binding only). Empty means
    /// the capture path resolves NOTHING and fails closed — never a PERMISSIVE
    /// default.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub node_waypoint_capture_destinations: Vec<Workload>,
    /// PeerAuthentication candidates applicable to
    /// [`Self::node_waypoint_capture_destinations`] (issue #3287).
    ///
    /// `peer_authentications` is narrowed to the subscription namespace, so a
    /// STRICT PeerAuthentication in a CAPTURED pod's own namespace would never
    /// reach a NodeWaypoint deployed elsewhere — and the capture resolver would
    /// see no policy and default PERMISSIVE, admitting direct plaintext where
    /// STRICT is required. This carries exactly the candidates the destination
    /// resolution needs (mesh-wide/root-namespace, namespace-scoped, and
    /// selector-scoped entries applicable to the destination workloads), and
    /// nothing else. Istio precedence and port overrides are then resolved by
    /// the canonical [`resolve_effective_mtls_mode`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub node_waypoint_capture_peer_authentications: Vec<PeerAuthentication>,
    /// AuthorizationPolicy (`MeshPolicy`) entries applicable to
    /// [`Self::node_waypoint_capture_destinations`].
    ///
    /// `mesh_policies` is narrowed to the subscription namespace (and this
    /// proxy's own identity), so a policy declared in a CAPTURED pod's own
    /// namespace never reaches a NodeWaypoint deployed elsewhere. The capture
    /// relay stamps that destination's exact policy scope, and the per-pod
    /// evaluator can only filter the policies it was given — so without this
    /// inventory a destination DENY (or a destination ALLOW's implicit-deny
    /// floor) was silently absent and the connection was admitted.
    ///
    /// Carries exactly the policies the evaluator would apply to one of those
    /// destinations (mesh-wide/root-namespace, namespace-scoped, and
    /// selector-scoped entries matching a destination's own namespace and
    /// labels) and nothing else. `mesh_authz` unions it into its per-pod
    /// candidate set under NodeWaypoint per-pod scoping; it is never folded into
    /// `mesh_policies` on the wire or in the slice.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub node_waypoint_capture_mesh_policies: Vec<MeshPolicy>,
    /// Completeness evidence for [`Self::node_waypoint_capture_mesh_policies`]:
    /// `true` exactly when the producer of THIS slice generation resolved the
    /// destination AuthorizationPolicy inventory (the slice builder sets it for
    /// every capture-scoped request, including when the resolved inventory is
    /// empty).
    ///
    /// An empty inventory is otherwise indistinguishable from a producer that
    /// never resolved one, and evaluating a captured destination against an
    /// unresolved inventory silently drops that destination's own DENY/ALLOW.
    /// [`Self::validate_node_waypoint_capture_inventory`] therefore refuses a
    /// slice that carries capture destinations (or capture policies) without
    /// this marker, so the candidate is rejected and the previous complete
    /// generation keeps serving. Over xDS the marker is the presence of the
    /// `NodeWaypointCaptureMeshPoliciesCarrier`, which is emitted whenever this
    /// is `true`, even for an empty inventory.
    #[serde(default, skip_serializing_if = "is_false")]
    pub node_waypoint_capture_mesh_policies_resolved: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub services: Vec<MeshService>,
    /// Inbound-only view: the LOCAL workload's own service(s), captured
    /// **un-narrowed** by Sidecar egress scope. `services` is the egress/
    /// outbound view (narrowed, and feeds `build_known_destinations`); egress
    /// scope must not gate *inbound* serving, so sidecar inbound route
    /// materialization reads this separate view instead. Populated only when
    /// Sidecar egress narrowing is active and a local workload identity is
    /// known; empty otherwise (then `services` is the full set and the
    /// materializer falls back to it). Kept out of `services` so the outbound
    /// registry / egress scope is never widened by it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub local_inbound_services: Vec<MeshService>,
    /// The local workload(s) backing this sidecar, captured **un-narrowed** by
    /// Sidecar egress/identity narrowing. `workloads` is narrowed under
    /// `FERRUM_MESH_SIDECAR_IDENTITY_NARROWING` (it drops workloads that don't
    /// back an egress-admitted service — including the local pod when its own
    /// service isn't admitted), which would leave the inbound materializer
    /// unable to find the local workload. This separate view preserves it (and
    /// its container ports for backend resolution) without widening the narrowed
    /// `workloads`/known-destinations view.
    ///
    /// `Some` is the AUTHORITATIVE resolved local-inbound view (it gates whether
    /// `local_inbound_services` is consulted); `Some(empty)` means the local
    /// identity was resolved but **ambiguous** (a shared service-account SPIFFE
    /// with no labels) and must materialize NO routes — the materializer must
    /// NOT fall back to the narrowed `workloads`, which could collapse the
    /// ambiguity to one (wrong) service. `None` means no narrowing applied, so
    /// the materializer falls back to the full `workloads`/`services`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_optional_object_vec")]
    pub local_inbound_workloads: Option<Vec<Workload>>,
    /// Resolved custom inbound listeners from the local workload's applicable
    /// Istio `Sidecar.ingress[]`. Computed at slice build (the applicable
    /// Sidecar is resolved CP-side; raw `MeshSidecar` records do not ride the
    /// slice, only this resolved view — mirroring `local_inbound_services`).
    /// Per Istio semantics, when `sidecar_ingress_declared` is true the entries
    /// here **replace** the default per-service-port inbound materialization for
    /// the workload: the inbound materializer emits an HTTP route or raw-TCP
    /// relay per resolved entry instead of the service-port defaults. Only
    /// resolvable entries land here; unsupported shapes (non-loopback
    /// `defaultEndpoint`, an inadmissible Unix-socket path, or an unmodeled
    /// `Unknown`/`Udp` protocol) are dropped at resolution and reported as
    /// deferred. Recognized stream protocols materialize raw-TCP relays;
    /// admissible Unix-socket listeners remain HTTP-only and subject to the data
    /// plane's containment allowlist at materialization and dial time. Empty when
    /// no Sidecar applies, the Sidecar declares no ingress, or no entry resolved.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub local_ingress_listeners: Vec<ResolvedIngressListener>,
    /// Fail-closed marker: the local workload's applicable `Sidecar` declared a
    /// NON-EMPTY `spec.ingress[]`, independent of whether any entry RESOLVED
    /// into `local_ingress_listeners`. Per Istio, declaring `ingress[]` REPLACES
    /// the default per-service-port inbound listeners; so when this is `true`
    /// the inbound materializer SKIPS the default routes even if
    /// `local_ingress_listeners` is empty (every entry unsupported, or no local
    /// service anchored them) — exposing the default `:15006` loopback routes
    /// for a workload whose operator declared (failed-closed) custom ingress
    /// would be a fail-open regression. `local_ingress_listeners` non-empty
    /// implies this is `true`; this can be `true` with an empty listener list.
    #[serde(default, skip_serializing_if = "is_false")]
    pub sidecar_ingress_declared: bool,
    /// Count of DISTINCT HTTP-family `ingress[]` listener ports the local
    /// workload's applicable Sidecar DECLARED (F6 §6.2), independent of how many
    /// resolved into `local_ingress_listeners`. It can EXCEED the resolved count
    /// when an HTTP-family entry's `defaultEndpoint` is omitted / an
    /// inadmissible `unix://` path / off-box (the entry still declared a
    /// distinct listener port). The router
    /// uses it as the ingress group's `declared_http_ports` so a partially
    /// materialized group stays AMBIGUOUS to an orig-dst-less request — without
    /// it, two declared listeners with one resolved collapse to the single-listener
    /// no-signal pass-through and the surviving sibling wrongly absorbs the skipped
    /// port's traffic. `0` when no ingress was declared, none was HTTP-family, or
    /// the listeners were dropped for lack of a local-service anchor.
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub declared_ingress_http_ports: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub mesh_policies: Vec<MeshPolicy>,
    /// Admitted mesh-wide external authorization providers (issue #3235).
    ///
    /// Carried on every slice that retains at least one `PolicyAction::Custom`
    /// rule, so the data plane can bind `spec.provider.name` without a second
    /// lookup surface. The set is authored ONLY from the Istio root namespace,
    /// so narrowing never has to consider tenant namespaces — a workload can
    /// only ever reach a provider the mesh operator declared.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub ext_authz_providers: Vec<crate::modes::mesh::config::MeshExtAuthzProvider>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub peer_authentications: Vec<PeerAuthentication>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub service_entries: Vec<ServiceEntry>,
    /// RequestAuthentications selecting this workload. A waypoint slice
    /// (NodeWaypoint or ServiceWaypoint) also carries those selecting the
    /// destination workloads it fronts (issue #6670); the data plane applies
    /// each one only to requests for the workloads it selects.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub request_authentications: Vec<MeshRequestAuthentication>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub telemetry_resources: Vec<MeshTelemetryResource>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub destination_rules: Vec<MeshDestinationRule>,
    /// Control-plane-resolved outcomes of Istio's exported-rule host
    /// selection (issue #7395): a visible wildcard rule in `destination_rules`
    /// that does NOT apply to one destination host of this slice, because a
    /// rule of the same namespace that is hidden from this subscriber is more
    /// specific for that host and Istio then falls through to the next tier.
    /// Names only the visible rule and the destination host; nothing about
    /// the hidden rule (name, host pattern, `exportTo`, policy) leaves the
    /// control plane. See [`destination_rule_host_exclusions`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub destination_rule_host_exclusions: Vec<DestinationRuleHostExclusion>,
    /// VirtualService-derived host-level CORS policies (issue #1973),
    /// narrowed like `destination_rules`. The DP synthesizes per-route `cors`
    /// plugin instances onto materialized outbound routes from these.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub virtual_service_cors_policies: Vec<MeshVirtualServiceCorsPolicy>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub proxy_configs: Vec<MeshProxyConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_optional_object")]
    pub trust_bundles: Option<TrustBundleSet>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_optional_object")]
    pub multi_cluster: Option<MultiClusterConfig>,
    /// Mesh-wide outbound traffic policy. `None` falls back to the runtime
    /// default (`FERRUM_MESH_OUTBOUND_TRAFFIC_POLICY`, see
    /// [`Self::effective_outbound_traffic_policy`]). When
    /// `Some(RegistryOnly)`, the slice-apply
    /// path auto-injects the `mesh_outbound_registry` plugin with a
    /// registry built from `services` ∪ `service_entries` ∪
    /// `workloads.addresses`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outbound_traffic_policy: Option<OutboundTrafficPolicy>,
    /// Workload-scoped outbound traffic policy resolved from the local
    /// workload's applicable Istio `Sidecar.outboundTrafficPolicy` (issue #3262).
    ///
    /// Resolved CP-side at slice build (raw `MeshSidecar` records do not ride the
    /// slice — only this resolved view does, mirroring `local_ingress_listeners`)
    /// under the SAME gate as ingress materialization,
    /// `sidecar_enforced && !sidecar_dry_run`: applying a workload-scoped policy
    /// changes data-plane behavior, so dry-run must not.
    ///
    /// `Some` OVERRIDES the mesh-wide [`Self::outbound_traffic_policy`]; `None`
    /// inherits it (and then the `FERRUM_MESH_OUTBOUND_TRAFFIC_POLICY` default).
    /// Both directions of the override are honored — a Sidecar `REGISTRY_ONLY`
    /// tightens a mesh that is `ALLOW_ANY`, and a Sidecar `ALLOW_ANY` relaxes the
    /// registry gate for exactly the workloads that Sidecar selects, matching
    /// Istio. Relaxing the registry gate does NOT relax anything else: Sidecar
    /// `egress` narrowing, `mesh_authz`, PeerAuthentication/mTLS posture, the
    /// HBONE open-relay guard, and topology transport gates are independent and
    /// still apply. Resolve the effective value through
    /// [`Self::effective_outbound_traffic_policy`] — never read this field alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sidecar_outbound_traffic_policy: Option<OutboundTrafficPolicy>,
    /// Cold-path operator view of the Sidecar egress scope that was applied,
    /// or would have been applied when dry-run is enabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_optional_object")]
    pub sidecar_egress_scope: Option<MeshEgressScopeSnapshot>,
    /// Operator-defined ECDS (Extension Config Discovery Service) entries.
    /// These flow through xDS as
    /// `type.googleapis.com/envoy.config.core.v3.TypedExtensionConfig`
    /// resources. The xDS server emits them verbatim so a CP can hand
    /// arbitrary typed extension configs to subscribed DPs.
    ///
    /// GAP-2K's DR-carrier path uses this surface to ship the original
    /// DestinationRule JSON across xDS when full DR semantics are needed:
    /// the CP wraps the DR JSON in a `MeshExtensionConfig` with a
    /// Ferrum-specific `type_url`, and the DP xDS consumer recognizes the
    /// `type_url` and applies the DR locally instead of relying on the
    /// fragmentary CDS/EDS recoverable fields.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub extension_configs: Vec<MeshExtensionConfig>,
    /// xDS RTDS (`envoy.service.runtime.v3.Runtime`) overlay merged across
    /// all subscribed layers. Fault-injection values are captured in the
    /// accepted request epoch's plugin cache; transformer gates and tracing
    /// level are published by `runtime_overlay_consumers::apply_overlay`.
    /// Received-but-rejected slices stay visible only on the raw runtime
    /// snapshot and never reach either live surface.
    #[serde(default, skip_serializing_if = "MeshRuntimeOverlay::is_empty")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object")]
    pub runtime_overlay: MeshRuntimeOverlay,
}

/// HTTP route resources carried on a [`MeshSlice`] (issue #7233).
///
/// Each element is the full serialized resource, decoded at apply time
/// through the ordinary `Proxy` / `Upstream` / `PluginConfig` admission path,
/// like [`MeshSlice::virtual_service_l4_proxies`]. The set is closed: every
/// proxy's plugin associations resolve to `plugin_configs` owned by that
/// proxy, and every upstream id a proxy or a `mesh_route_dispatch` rule names
/// resolves to `upstreams`. The data plane refuses a slice that breaks this.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshHttpRouteSet {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub proxies: Vec<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub upstreams: Vec<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub plugin_configs: Vec<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub authorized_cross_namespace_targets: Vec<MeshHttpRouteCrossNamespaceTarget>,
    /// The workload records the slice builder added to this slice's
    /// `workloads` ONLY to back authorized cross-namespace route destinations
    /// (issue #7499, review F3 round 5), keyed `(namespace, SPIFFE id)`.
    /// The data plane keeps exactly these records out of every ordinary
    /// route; every other workload record of the slice (a subscriber-local
    /// `WorkloadEntry`, a record the ordinary view already held, a
    /// multicluster endpoint the data plane merges later) keeps routing the
    /// way it did without the grant. Each entry's namespace is the namespace
    /// of an authorized target; a data plane refuses any other entry.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub cross_namespace_destination_workloads: Vec<MeshHttpRouteDestinationWorkload>,
    /// The AuthorizationPolicies a NodeWaypoint slice carries ONLY because
    /// they select one of those destination records (issue #7499, review F4
    /// round 5). They govern those destinations' scopes like any policy, but
    /// `mesh_authz` keeps them out of the missing-source-scope census, which
    /// they would not be part of without the grant.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub cross_namespace_destination_policies: Vec<MeshHttpRouteDestinationPolicy>,
    /// The RequestAuthentications a NodeWaypoint slice carries ONLY because
    /// they select one of those destination records (issue #7499). Kept out of
    /// the ordinary unresolved-destination refusal census so adding a grant
    /// never turns an unrelated ordinary route into a 503.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub cross_namespace_destination_request_authentications: Vec<MeshHttpRouteDestinationPolicy>,
    /// ServiceWaypoint only (issue #7500): which bound Service each carried
    /// route is admitted for. The control plane decides it from the route's
    /// hosts and the owner/`exportTo` rule
    /// (`service_waypoint_route_owner_admission`), which needs the
    /// VirtualService binding the data plane never sees; the data plane builds
    /// each bound Service's route partition from exactly these attachments.
    /// Empty on every other topology (a non-empty list there refuses the
    /// slice).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub service_waypoint_attachments: Vec<MeshHttpRouteServiceAttachment>,
}

impl MeshHttpRouteSet {
    pub fn is_empty(&self) -> bool {
        self.proxies.is_empty()
            && self.upstreams.is_empty()
            && self.plugin_configs.is_empty()
            && self.authorized_cross_namespace_targets.is_empty()
            && self.cross_namespace_destination_workloads.is_empty()
            && self.cross_namespace_destination_policies.is_empty()
            && self
                .cross_namespace_destination_request_authentications
                .is_empty()
            && self.service_waypoint_attachments.is_empty()
    }

    /// Whether both sets carry the same routes, whatever the timestamps of
    /// their records say.
    fn content_eq(&self, other: &Self) -> bool {
        // Exhaustive: a new field has to be compared as well.
        let Self {
            proxies,
            upstreams,
            plugin_configs,
            authorized_cross_namespace_targets,
            cross_namespace_destination_workloads,
            cross_namespace_destination_policies,
            cross_namespace_destination_request_authentications,
            service_waypoint_attachments,
        } = self;
        carried_records_eq(proxies, &other.proxies)
            && carried_records_eq(upstreams, &other.upstreams)
            && carried_records_eq(plugin_configs, &other.plugin_configs)
            && *authorized_cross_namespace_targets == other.authorized_cross_namespace_targets
            && *cross_namespace_destination_workloads == other.cross_namespace_destination_workloads
            && *cross_namespace_destination_policies == other.cross_namespace_destination_policies
            && *cross_namespace_destination_request_authentications
                == other.cross_namespace_destination_request_authentications
            && *service_waypoint_attachments == other.service_waypoint_attachments
    }
}

/// One carried route admitted for one Service bound to a ServiceWaypoint
/// ([`MeshHttpRouteSet::service_waypoint_attachments`], issue #7500).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshHttpRouteServiceAttachment {
    pub proxy_namespace: String,
    pub proxy_id: String,
    pub service_namespace: String,
    pub service_name: String,
}

/// One AuthorizationPolicy or RequestAuthentication a NodeWaypoint slice
/// carries only for authorized cross-namespace route destinations (issue #7499).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshHttpRouteDestinationPolicy {
    pub namespace: String,
    pub name: String,
    /// Exact index in `MeshSlice.mesh_policies` or
    /// `MeshSlice.request_authentications` of the appended grant-only record,
    /// so a colliding ordinary record with the same `(namespace, name)` stays
    /// visible to the ordinary census while the appended record stays out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record_index: Option<usize>,
}

/// One workload key the slice builder added only for authorized
/// cross-namespace route destinations (issue #7499): every slice workload
/// record with this `namespace` and `spiffe_id` backs those routes only.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshHttpRouteDestinationWorkload {
    pub namespace: String,
    pub spiffe_id: String,
    /// Attached Service name of the grant-only workload record (issue #7501).
    /// Empty for legacy records that predate per-Service disambiguation.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub service_name: String,
    /// Attached Service namespace when it differs from `namespace` (e.g. a
    /// waypoint-namespace `WorkloadEntry` attached to an unbound granted
    /// Service in another namespace, issue #7501). Empty when attached in
    /// `namespace` so existing payloads remain wire-identical.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub service_namespace: String,
}

/// Most `cross_namespace_destination_workloads` entries one carried route set
/// may hold (issue #7499): a data plane refuses a larger set as malformed.
pub const MAX_HTTP_ROUTE_CROSS_NAMESPACE_DESTINATION_WORKLOADS: usize = 16_384;

/// One authorized cross-namespace destination of one carried VirtualService
/// HTTP route (issues #7499, #7501): the route `(proxy_namespace, proxy_id)`
/// may reach Service `namespace/name`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshHttpRouteCrossNamespaceTarget {
    /// Namespace of the carried route proxy. Empty for legacy records on
    /// single-namespace route sets, accepted only when `proxy_id` resolves
    /// uniquely.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub proxy_namespace: String,
    pub proxy_id: String,
    pub namespace: String,
    pub name: String,
}

/// Most `authorized_cross_namespace_targets` entries one carried route set may
/// hold (issue #7499): a data plane refuses a larger set as malformed.
pub const MAX_HTTP_ROUTE_CROSS_NAMESPACE_TARGETS: usize = 4096;

/// The in-cluster Service a carried VirtualService destination host names in a
/// namespace OTHER than `route_namespace`, as `(namespace, name)` (issue
/// #7499), or `None` for a same-namespace Service or an external host.
///
/// Every alias form the translator and the data plane treat as a Service
/// (`<svc>.<ns>`, `<svc>.<ns>.svc`, `<svc>.<ns>.svc.<cluster domain>`, an
/// optional trailing dot, any case) is recognized, so the control-plane
/// authorization check sees exactly the destinations the data plane would
/// rebind. A short name is always the route's own namespace. An absolute
/// two-label name (`httpbin.org.`) is external: no cluster DNS search suffix
/// completes it. Over-matching is the safe direction: a host taken for a
/// cross-namespace Service needs an explicit authorization to be carried.
pub fn carried_route_cross_namespace_service(
    host: &str,
    route_namespace: &str,
    cluster_domain: &str,
) -> Option<(String, String)> {
    let trimmed = host.trim();
    let absolute = trimmed.ends_with('.');
    let host = trimmed.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || host.contains('*') || (absolute && host.matches('.').count() == 1) {
        return None;
    }
    let cluster_domain = cluster_domain.trim().trim_matches('.').to_ascii_lowercase();
    let labels: Vec<&str> = host.split('.').collect();
    if labels.iter().any(|label| label.is_empty()) {
        return None;
    }
    let (name, namespace) = match labels.as_slice() {
        [name, namespace] | [name, namespace, "svc"] => (*name, *namespace),
        [name, namespace, "svc", rest @ ..] if rest.join(".") == cluster_domain => {
            (*name, *namespace)
        }
        _ => return None,
    };
    (namespace != route_namespace).then(|| (namespace.to_string(), name.to_string()))
}

/// One opaque typed extension config, transported through xDS ECDS.
///
/// `name` and `type_url` identify the extension; `value` is the
/// already-serialized inner typed payload. Do not include the protobuf field
/// tag or length delimiter for `Any.value`; prost adds those when the outer
/// `Any` is encoded. The DP-side consumer is responsible for recognizing
/// `type_url` and deserializing `value` into its own representation; the xDS
/// layer treats everything inside `value` as uninterpreted bytes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshExtensionConfig {
    pub name: String,
    /// Namespace this extension config is allowed to reach via per-node mesh
    /// slices. Empty means "unscoped" and is intentionally dropped during
    /// slice construction to avoid cross-namespace leakage.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub namespace: String,
    pub type_url: String,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        with = "extension_value_bytes"
    )]
    pub value: Vec<u8>,
}

mod extension_value_bytes {
    use base64::Engine as _;
    use base64::alphabet;
    use base64::engine::DecodePaddingMode;
    use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig, STANDARD};
    use serde::{Deserialize, Deserializer, Serializer};

    /// Encode side stays canonical `STANDARD` (padded). Decode side is lenient
    /// on padding so an upstream CP that strips trailing `=` characters still
    /// round-trips correctly. Alphabet stays `STANDARD` (`+/`) — we never
    /// silently accept the URL-safe alphabet (`-_`) because mixing alphabets
    /// would corrupt non-text payloads on decode.
    const DECODE_LENIENT: GeneralPurpose = GeneralPurpose::new(
        &alphabet::STANDARD,
        GeneralPurposeConfig::new()
            .with_encode_padding(true)
            .with_decode_padding_mode(DecodePaddingMode::Indifferent),
    );

    pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&STANDARD.encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        let encoded = String::deserialize(deserializer)?;
        DECODE_LENIENT
            .decode(encoded.as_bytes())
            .map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeshEgressScopeSnapshot {
    #[serde(default)]
    pub sidecar_enforced: bool,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub sidecar_applied: bool,
    #[serde(default)]
    pub sidecar_admitted_services: usize,
    #[serde(default)]
    pub sidecar_denied_services: usize,
    /// Admitted DestinationRules after Sidecar egress narrowing. Surfaced so
    /// operators can verify which DRs the resolved scope reaches (DRs are one
    /// of the three resources affected by Sidecar narrowing, alongside
    /// services and service_entries).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub destination_rules: Vec<MeshEgressScopeResource>,
    /// Count of DestinationRules in scope before narrowing was applied,
    /// matched against the workload namespace using the same predicate as the
    /// narrowed pass. `destination_rules.len()` is the admitted count.
    #[serde(default)]
    pub sidecar_admitted_destination_rules: usize,
    #[serde(default)]
    pub sidecar_denied_destination_rules: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub services: Vec<MeshEgressScopeResource>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub service_entries: Vec<MeshEgressScopeResource>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub known_destinations: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeshEgressScopeResource {
    pub namespace: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hosts: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ports: Vec<u16>,
}

/// Derive the trusted NodeWaypoint assertor inventory from workload bindings.
///
/// Each assertor is admitted because at least one workload names it, and the
/// identities it may assert are exactly those workloads' SPIFFE IDs — so the
/// grant a destination data plane applies is the same forward derivation the
/// control plane already authorized (issue #4274). Callers narrow `workloads`
/// first; this function applies no authorization of its own.
pub(crate) fn node_waypoint_assertors_from_workloads<'a>(
    workloads: impl IntoIterator<Item = &'a Workload>,
) -> Vec<NodeWaypointAssertor> {
    let mut ids: BTreeMap<String, (SpiffeId, BTreeMap<String, SpiffeId>)> = BTreeMap::new();
    for workload in workloads {
        if let Some(node_waypoint) = workload.node_waypoint.as_ref() {
            let entry = ids
                .entry(node_waypoint.spiffe_id.as_str().to_string())
                .or_insert_with(|| (node_waypoint.spiffe_id.clone(), BTreeMap::new()));
            entry
                .1
                .entry(workload.spiffe_id.as_str().to_string())
                .or_insert_with(|| workload.spiffe_id.clone());
        }
    }
    ids.into_values()
        .map(|(spiffe_id, asserts)| NodeWaypointAssertor {
            spiffe_id,
            asserts: asserts.into_values().collect(),
        })
        .collect()
}

/// Destination workloads a NodeWaypoint identified by `node_waypoint_spiffe_id`
/// terminates transparent inbound capture for (issue #3287).
///
/// A workload is admitted only when its trusted `Workload.node_waypoint`
/// endpoint names EXACTLY this NodeWaypoint's SPIFFE ID — the same field the
/// secured NodeWaypoint transport pins as the destination's server identity.
/// This is intentionally the narrowest available key: it is per-node, it is set
/// by the config authority (never by the pod), and it does not depend on
/// namespace visibility, so a legitimately cross-namespace enrolled pod is
/// carried while every unrelated workload is excluded.
///
/// Fails closed on a missing/blank identity: without knowing WHICH NodeWaypoint
/// is asking there is no least-privilege answer, so the inventory is empty and
/// the capture path resolves nothing.
///
/// Callers are responsible for applying CP scope / bearer-namespace constraints
/// to `workloads` BEFORE calling; this function applies no authorization of its
/// own.
pub(crate) fn node_waypoint_capture_destinations_from_workloads<'a>(
    workloads: impl IntoIterator<Item = &'a Workload>,
    node_waypoint_spiffe_id: Option<&str>,
) -> Vec<Workload> {
    let Some(node_waypoint_spiffe_id) = node_waypoint_spiffe_id
        .map(str::trim)
        .filter(|value| !value.is_empty())
    else {
        return Vec::new();
    };
    workloads
        .into_iter()
        .filter(|workload| {
            workload
                .node_waypoint
                .as_ref()
                .is_some_and(|endpoint| endpoint.spiffe_id.as_str() == node_waypoint_spiffe_id)
        })
        .cloned()
        .collect()
}

/// PeerAuthentication candidates applicable to `destinations` (issue #3287).
///
/// Uses the canonical `peer_auth_applies_to_workload` predicate against each
/// destination workload's OWN namespace and labels, so Istio's root-namespace /
/// mesh-wide, namespace-scoped, and selector-scoped applicability are all
/// preserved exactly as the destination itself would resolve them. Precedence
/// and port overrides are NOT resolved here — that stays with
/// [`resolve_effective_mtls_mode`] at capture time, against the single exact
/// destination.
///
/// Returns an empty vec for an empty destination set: with no destination there
/// is nothing to authorize and carrying policy would only leak it.
pub(crate) fn node_waypoint_capture_peer_authentications_for_destinations<'a>(
    peer_authentications: impl IntoIterator<Item = &'a PeerAuthentication>,
    destinations: &[Workload],
) -> Vec<PeerAuthentication> {
    if destinations.is_empty() {
        return Vec::new();
    }
    let destination_scopes: Vec<(String, BTreeMap<String, String>)> = destinations
        .iter()
        .map(|workload| {
            (
                workload.namespace.clone(),
                labels_to_btree(&workload.selector.labels),
            )
        })
        .collect();
    peer_authentications
        .into_iter()
        .filter(|peer_auth| {
            destination_scopes.iter().any(|(namespace, labels)| {
                peer_auth_applies_to_workload(peer_auth, namespace, labels)
            })
        })
        .cloned()
        .collect()
}

/// AuthorizationPolicy (`MeshPolicy`) entries applicable to `destinations`.
///
/// Uses the canonical [`policy_scope_applies_to_workload`] predicate — the one
/// `PolicyScopeCache::policy_applies` evaluates per connection — against each
/// destination workload's OWN namespace and labels, so mesh-wide/root-namespace,
/// namespace-scoped, and selector-scoped policies are kept exactly when the
/// scoped evaluator would apply them to that destination. Everything else is
/// dropped: a policy in a namespace with no captured destination, or a
/// selector that matches no captured destination, never rides this inventory.
/// `targetRefs` policies are never kept: Istio attaches them at waypoint
/// proxies only, and the per-pod evaluator never applies them on a
/// NodeWaypoint.
///
/// Returns an empty vec for an empty destination set: with no destination there
/// is nothing to authorize and carrying policy would only leak it.
pub(crate) fn node_waypoint_capture_mesh_policies_for_destinations<'a>(
    mesh_policies: impl IntoIterator<Item = &'a MeshPolicy>,
    destinations: &[Workload],
) -> Vec<MeshPolicy> {
    if destinations.is_empty() {
        return Vec::new();
    }
    mesh_policies
        .into_iter()
        .filter(|policy| {
            destinations.iter().any(|workload| {
                policy_scope_applies_to_workload(
                    policy,
                    &workload.namespace,
                    &workload.selector.labels,
                )
            })
        })
        .cloned()
        .collect()
}

/// PeerAuthentication set that governs a generated NodeWaypoint DTLS listener.
///
/// The NodeWaypoint's own inbound view (`peer_authentications`) is filtered to
/// policies that apply to the waypoint pod. A selector-scoped destination
/// overlay — including the live `dtls-echo` `portLevelMtls` PERMISSIVE pin —
/// does not match that pod, so it is stripped from that view. Resolving DTLS
/// client-certificate demand against only that view therefore treats the
/// destination as namespace-wide `STRICT`, requires `FERRUM_DTLS_CLIENT_CA_CERT_PATH`,
/// and drops every application-data session that presents no client certificate
/// even after the DTLS handshake has already completed (dimpl still finishes
/// an empty-Certificate handshake). The capture inventory already carries
/// destination-applicable PeerAuthentication without widening the waypoint's
/// own inbound view (issue #3287); union it here. Duplicates collapse by
/// `(namespace, name)`. Cold-path only (slice apply / owner-config publish).
pub fn node_waypoint_destination_peer_authentications(
    slice: &MeshSlice,
) -> Vec<PeerAuthentication> {
    let mut seen: HashSet<(&str, &str)> = HashSet::new();
    let mut out = Vec::with_capacity(
        slice.node_waypoint_capture_peer_authentications.len() + slice.peer_authentications.len(),
    );
    for peer_auth in slice
        .node_waypoint_capture_peer_authentications
        .iter()
        .chain(slice.peer_authentications.iter())
    {
        if seen.insert((peer_auth.namespace.as_str(), peer_auth.name.as_str())) {
            out.push(peer_auth.clone());
        }
    }
    out
}

impl MeshSlice {
    /// Drop the timestamps of every carried route record, which
    /// [`Self::content_eq`] ignores as well.
    pub(crate) fn clear_carried_route_timestamps(&mut self) {
        let records = self
            .virtual_service_l4_proxies
            .iter_mut()
            .chain(&mut self.virtual_service_l4_upstreams)
            .chain(&mut self.http_routes.proxies)
            .chain(&mut self.http_routes.upstreams)
            .chain(&mut self.http_routes.plugin_configs);
        for record in records {
            strip_carried_record_timestamps(record);
        }
    }

    /// Refuse a slice whose NodeWaypoint capture inventory is incomplete.
    ///
    /// A slice that names capture destinations must also prove that their
    /// AuthorizationPolicy inventory was resolved for this generation
    /// ([`Self::node_waypoint_capture_mesh_policies_resolved`]). Without that
    /// proof the capture relay would authorize a captured connection against
    /// the destination's exact scope but without the destination's own
    /// policies, which admits what those policies refuse. Capture policies
    /// without the proof are refused too: they are incoherent with this
    /// generation's producer. Cold path (slice conversion / xDS recovery); the
    /// diagnostic names fields only, never slice content.
    pub fn validate_node_waypoint_capture_inventory(&self) -> Result<(), String> {
        if self.node_waypoint_capture_mesh_policies_resolved {
            return Ok(());
        }
        if !self.node_waypoint_capture_destinations.is_empty() {
            return Err(
                "mesh slice carries `node_waypoint_capture_destinations` without \
                 `node_waypoint_capture_mesh_policies_resolved`: the captured destinations' \
                 AuthorizationPolicy inventory was not resolved by the producer, so captured \
                 connections cannot be authorized against it; refusing the slice"
                    .to_string(),
            );
        }
        if !self.node_waypoint_capture_mesh_policies.is_empty() {
            return Err(
                "mesh slice carries `node_waypoint_capture_mesh_policies` without \
                 `node_waypoint_capture_mesh_policies_resolved`; refusing the incoherent slice"
                    .to_string(),
            );
        }
        Ok(())
    }

    /// Compare mesh-slice content while ignoring the transport version stamp and
    /// the timestamps of carried route records.
    ///
    /// MeshSubscribe uses this to suppress no-op updates. Keep the comparison
    /// beside the struct so future fields are considered when the model grows.
    pub fn content_eq(&self, other: &Self) -> bool {
        self.node_id == other.node_id
            && self.namespace == other.namespace
            // Changing `meshConfig.rootNamespace` re-buckets every
            // DestinationRule the DP holds: a rule that was the winning Root
            // default becomes Unscoped (refused) and vice versa. It MUST be
            // compared so the slice is re-broadcast and the materializer
            // re-runs tier resolution; omitting it would keep serving the
            // policy resolved against the OLD root namespace.
            && self.istio_root_namespace == other.istio_root_namespace
            && self.workload_spiffe_id == other.workload_spiffe_id
            && self.waypoint_name == other.waypoint_name
            && self.waypoint_gateway_class == other.waypoint_gateway_class
            // Binding evidence can flip independently of `services`: the
            // routing view still fail-opens when the named Gateway is absent,
            // and a `waypoint_for` that is not `service`/`all` still keeps
            // listed Service refs on the routing view, so a binding appearing
            // or a non-service-terminating `waypoint_for` landing can leave
            // the visible Service list unchanged while the inbound HBONE
            // relay inventory must go from empty→bound or bound→empty.
            && self.service_waypoint_bound_services == other.service_waypoint_bound_services
            && self.labels == other.labels
            // The ambiguous-labels marker can flip independently of `labels`
            // (e.g. the shared-SPIFFE candidate set shrinks from two workloads
            // to one while the intersection is unchanged), changing how the xDS
            // DP resolves label precedence. It MUST be compared so the slice is
            // re-broadcast and the DP stops deferring to (or starts deferring
            // to) its local labels; omitting it would keep the stale precedence.
            && self.labels_ambiguous == other.labels_ambiguous
            && carried_records_eq(
                &self.virtual_service_l4_proxies,
                &other.virtual_service_l4_proxies,
            )
            && carried_records_eq(
                &self.virtual_service_l4_upstreams,
                &other.virtual_service_l4_upstreams,
            )
            // A VirtualService HTTP route edit or withdrawal (issue #7233) can
            // leave every other field unchanged; it must re-apply so the
            // NodeWaypoint stops serving the stale route and its destination
            // policy scope.
            && self.http_routes.content_eq(&other.http_routes)
            && self.workloads == other.workloads
            && self.ambient_udp_source_workloads == other.ambient_udp_source_workloads
            && self.destination_rule_host_exclusions == other.destination_rule_host_exclusions
            && self.node_waypoint_assertors == other.node_waypoint_assertors
            // The NodeWaypoint capture inventory changes independently of
            // `workloads` / `peer_authentications` (a pod in ANOTHER namespace
            // enrolling on this node, or that namespace's PeerAuthentication
            // flipping to STRICT, moves only these two fields). Omitting them
            // from slice equality would let CP-side dedupe keep serving a stale
            // capture posture — i.e. admitting plaintext after the operator made
            // the destination STRICT.
            && self.node_waypoint_capture_destinations == other.node_waypoint_capture_destinations
            && self.node_waypoint_capture_peer_authentications
                == other.node_waypoint_capture_peer_authentications
            // A captured destination's AuthorizationPolicy moves independently
            // of `mesh_policies` (it lives in ANOTHER namespace). Omitting it
            // would let dedupe keep serving the old destination policy set —
            // e.g. still admitting a connection after the operator added a
            // DENY in the captured pod's namespace.
            && self.node_waypoint_capture_mesh_policies
                == other.node_waypoint_capture_mesh_policies
            && self.node_waypoint_capture_mesh_policies_resolved
                == other.node_waypoint_capture_mesh_policies_resolved
            && self.services == other.services
            && self.local_inbound_services == other.local_inbound_services
            && self.local_inbound_workloads == other.local_inbound_workloads
            && self.local_ingress_listeners == other.local_ingress_listeners
            // The fail-closed `sidecar_ingress_declared` marker flips independently
            // of `local_ingress_listeners` (no `ingress[]` → an all-unsupported
            // `ingress[]` leaves the resolved list empty while the marker goes
            // `false`→`true`). It MUST be compared so MeshSubscribe/update dedupe
            // re-sends the slice and the materializer suppresses the now-stale
            // default inbound routes; omitting it would keep serving them.
            && self.sidecar_ingress_declared == other.sidecar_ingress_declared
            // The declared ingress port count drives the router's fail-closed
            // port ambiguity and flips independently of `local_ingress_listeners`
            // (e.g. adding an HTTP-family entry whose `defaultEndpoint` is
            // unroutable raises the declared count without changing the resolved
            // set). It MUST be compared so a change re-applies the slice and the
            // router stops treating a now-partially-materialized group as a
            // single-listener pass-through.
            && self.declared_ingress_http_ports == other.declared_ingress_http_ports
            && self.mesh_policies == other.mesh_policies
            // The ext-authz provider set decides whether a CUSTOM policy binds
            // at all, and it flips independently of `mesh_policies` (an
            // operator editing only `meshConfig.extensionProviders` leaves
            // every policy byte-identical). Omitting it from slice equality
            // would let MeshSubscribe/update dedupe suppress the frame, so the
            // DP would keep calling a retired provider — or keep denying a
            // CUSTOM policy whose provider was just repaired.
            && self.ext_authz_providers == other.ext_authz_providers
            && self.peer_authentications == other.peer_authentications
            && self.service_entries == other.service_entries
            && self.request_authentications == other.request_authentications
            && self.telemetry_resources == other.telemetry_resources
            && self.destination_rules == other.destination_rules
            && self.virtual_service_cors_policies == other.virtual_service_cors_policies
            && self.proxy_configs == other.proxy_configs
            && self.trust_bundles == other.trust_bundles
            && self.multi_cluster == other.multi_cluster
            && self.outbound_traffic_policy == other.outbound_traffic_policy
            // The workload-scoped Sidecar policy (issue #3262) flips independently
            // of every other field: an operator editing ONLY
            // `Sidecar.outboundTrafficPolicy.mode` (or deleting the Sidecar that
            // carried it) leaves services/egress scope byte-identical. Omitting it
            // from slice equality would let MeshSubscribe/update dedupe suppress
            // the frame, so the DP would keep the stale registry gate — serving
            // `ALLOW_ANY` passthrough after the operator moved to REGISTRY_ONLY.
            && self.sidecar_outbound_traffic_policy == other.sidecar_outbound_traffic_policy
            && self.sidecar_egress_scope == other.sidecar_egress_scope
            && self.extension_configs == other.extension_configs
            && self.runtime_overlay == other.runtime_overlay
    }

    /// Resolve the EFFECTIVE outbound traffic policy for this slice's workload
    /// (issue #3262).
    ///
    /// Precedence, most specific first — this mirrors Istio, where a `Sidecar`
    /// resource's `outboundTrafficPolicy` replaces `MeshConfig`'s for exactly the
    /// workloads it selects:
    ///
    /// 1. [`Self::sidecar_outbound_traffic_policy`] — the applicable Istio
    ///    `Sidecar.outboundTrafficPolicy.mode` (only ever populated under
    ///    `FERRUM_MESH_SIDECAR_ENFORCED` without dry-run).
    /// 2. [`Self::outbound_traffic_policy`] — the mesh-wide
    ///    `MeshConfig.outboundTrafficPolicy.mode` carried on the slice.
    /// 3. `runtime_default` — `FERRUM_MESH_OUTBOUND_TRAFFIC_POLICY` (`allow_any`).
    ///
    /// This is the ONE place the precedence lives. Both consumers — HTTP-family
    /// `mesh_outbound_registry` plugin injection and the stream-family
    /// `MeshOutboundEnforcement` slot — call it, so the two transport families
    /// can never disagree about whether the registry gate is ARMED. It runs at
    /// slice apply only (cold path): the result is materialized into the injected
    /// plugin config and the `ArcSwap` enforcement slot, never re-derived or
    /// re-parsed per request.
    ///
    /// Scope note: the shared input is the armed/disarmed DECISION, not the
    /// admitted registry CONTENTS. The two lanes build their registries from
    /// different slice values on the multicluster path — HTTP-family injection
    /// runs against the merged materialization slice (`merged_slice`, which
    /// unions poller-discovered remote workloads/services into
    /// `workloads`/`services`), while `refresh_mesh_outbound_enforcement` runs
    /// against the un-merged base slice — so a remote-cluster destination can be
    /// admitted on HTTP while a stream connect to the same destination is
    /// refused. That asymmetry is a registry-membership property, and it fails
    /// CLOSED on the stream side; do not restate it as "the two lanes are
    /// identical".
    pub fn effective_outbound_traffic_policy(
        &self,
        runtime_default: OutboundTrafficPolicy,
    ) -> OutboundTrafficPolicy {
        self.sidecar_outbound_traffic_policy
            .or(self.outbound_traffic_policy)
            .unwrap_or(runtime_default)
    }

    /// Build the set of known mesh destinations from this slice. Used by
    /// the auto-injected `mesh_outbound_registry` plugin when
    /// `outbound_traffic_policy == RegistryOnly`. Includes:
    ///   - service `{name}` for services in this slice's namespace,
    ///     `{name}.{namespace}`,
    ///     `{name}.{namespace}.svc`, and
    ///     `{name}.{namespace}.svc.{cluster_domain}` forms with their
    ///     declared ports. Resources without declared ports also get a
    ///     `host:*` marker so REGISTRY_ONLY treats the known destination as
    ///     valid when HTTP callers include an explicit Host port.
    ///   - `service_entries.hosts` with their declared ports
    ///   - `workloads.addresses`
    ///
    /// Returned entries are alphabetically sorted so the plugin config is
    /// deterministic across reloads (preventing spurious slice-update
    /// re-broadcasts via `content_eq`).
    ///
    /// Every returned entry satisfies the `mesh_outbound_registry` entry
    /// grammar. A slice host/name outside it (ServiceEntry `*`, an underscore
    /// name, a zero port) is dropped with a structured warning naming the
    /// resource, so it stays denied while the rest of the registry applies.
    /// The HTTP plugin, the stream lane, and the egress-scope diagnostics all
    /// read this builder, so they narrow identically instead of the HTTP lane
    /// rejecting the whole config. Operator-authored registries stay strict.
    pub fn build_known_destinations(&self, cluster_domain: &str) -> Vec<String> {
        let mut entries: HashSet<String> = HashSet::new();
        let mut warned: KnownDestinationWarned<'_> = HashSet::new();
        let cluster_domain = normalize_known_destination_host(cluster_domain).unwrap_or_default();
        let local_namespace = normalize_known_destination_host(&self.namespace);
        for (resource_index, service) in self.services.iter().enumerate() {
            let Some(service_name) = normalize_known_destination_host(&service.name) else {
                continue;
            };
            let Some(namespace) = normalize_known_destination_host(&service.namespace) else {
                continue;
            };
            let namespaced = format!("{service_name}.{namespace}");
            let svc = format!("{namespaced}.svc");
            let fqdn = if cluster_domain.is_empty() {
                svc.clone()
            } else {
                format!("{svc}.{cluster_domain}")
            };
            let source = KnownDestinationSource {
                kind: "Service",
                collection: "services",
                index: resource_index,
                namespace: &service.namespace,
                name: &service.name,
            };
            if local_namespace.as_deref() == Some(namespace.as_str()) {
                insert_known_destination(
                    &mut entries,
                    &mut warned,
                    source,
                    None,
                    &service_name,
                    service.ports.iter().map(|p| p.port),
                );
            }
            for host in [&namespaced, &svc, &fqdn] {
                insert_known_destination(
                    &mut entries,
                    &mut warned,
                    source,
                    None,
                    host,
                    service.ports.iter().map(|p| p.port),
                );
            }
            for (ip_index, cluster_ip) in service.cluster_ips.iter().enumerate() {
                let trimmed = cluster_ip
                    .trim()
                    .trim_start_matches('[')
                    .trim_end_matches(']');
                if trimmed.parse::<IpAddr>().is_err() {
                    continue;
                }
                let Some(ip_host) = normalize_known_destination_host(cluster_ip) else {
                    continue;
                };
                insert_known_destination(
                    &mut entries,
                    &mut warned,
                    source,
                    Some(("cluster_ips", ip_index)),
                    &ip_host,
                    service.ports.iter().map(|p| p.port),
                );
            }
        }
        for (resource_index, entry) in self.service_entries.iter().enumerate() {
            let source = KnownDestinationSource {
                kind: "ServiceEntry",
                collection: "service_entries",
                index: resource_index,
                namespace: &entry.namespace,
                name: &entry.name,
            };
            for (host_index, host) in entry.hosts.iter().enumerate() {
                let Some(host) = normalize_known_destination_host(host) else {
                    continue;
                };
                insert_known_destination(
                    &mut entries,
                    &mut warned,
                    source,
                    Some(("hosts", host_index)),
                    &host,
                    entry.ports.iter().map(|p| p.port),
                );
            }
        }
        for (resource_index, workload) in self.workloads.iter().enumerate() {
            let source = KnownDestinationSource {
                kind: "Workload",
                collection: "workloads",
                index: resource_index,
                namespace: &workload.namespace,
                name: &workload.service_name,
            };
            for (address_index, addr) in workload.addresses.iter().enumerate() {
                let Some(addr) = normalize_known_destination_host(addr) else {
                    continue;
                };
                insert_known_destination(
                    &mut entries,
                    &mut warned,
                    source,
                    Some(("addresses", address_index)),
                    &addr,
                    workload.ports.iter().map(|p| p.port),
                );
            }
        }
        let mut sorted: Vec<String> = entries.into_iter().collect();
        sorted.sort();
        sorted
    }

    /// Resolve the effective mTLS mode for a given port on this workload.
    ///
    /// PeerAuthentication scope precedence (highest wins):
    ///   1. WorkloadSelector-scoped (has `selector` with labels matching this workload)
    ///   2. Namespace-scoped (no selector, same namespace)
    ///   3. Mesh-wide (root namespace, no selector — carried via `peer_authentications`
    ///      which is already pre-filtered by `from_gateway_config`)
    ///
    /// Within the winning policy, a port-level override for `port` takes
    /// precedence over the policy's top-level `mtls_mode`. An `Unset` (Istio
    /// `UNSET` / omitted) mode inherits from the next tier down: workload port
    /// override -> workload mode -> namespace -> mesh-wide -> `Permissive`.
    ///
    /// When no PeerAuthentication applies, returns `MtlsMode::Permissive`
    /// (Istio default).
    pub fn resolve_effective_mtls_mode(&self, port: u16) -> MtlsMode {
        resolve_effective_mtls_mode(
            &self.peer_authentications,
            &self.namespace,
            &self.labels,
            port,
        )
    }

    /// Resolve the effective inbound mTLS mode for `port`, FAILING CLOSED on an
    /// ambiguous shared-SPIFFE slice whose partial label intersection cannot
    /// confirm a candidate-only selector PeerAuthentication.
    ///
    /// On a `labels_ambiguous` slice, `self.labels` is only the intersection of
    /// the divergent candidates sharing this SPIFFE, NOT this workload's
    /// authoritative labels, and `peer_authentications` carries the candidate-any
    /// superset (a STRICT PeerAuth that matches only ONE candidate rode in). The
    /// plain [`Self::resolve_effective_mtls_mode`] re-filters by the partial
    /// intersection, so such a selector STRICT is silently dropped and the
    /// listener falls back to `Permissive` — a silent fail-OPEN: a workload whose
    /// real labels match the selector would have required mTLS.
    ///
    /// When the marker is set, we cannot prove an unresolvable selector
    /// PeerAuth does NOT apply, so we ESCALATE to the most-restrictive effective
    /// mode any such candidate-only selector PeerAuth would yield for this port
    /// (Strict > Permissive > Disable), but never DOWNGRADE below the
    /// normally-resolved mode. The operator's remedy is to pin
    /// `FERRUM_MESH_WORKLOAD_LABELS` / `mesh_slice.labels` so the marker clears
    /// and the superset is re-filtered deterministically. A non-ambiguous slice
    /// (the marker absent — unique SPIFFE, concrete request labels, or a DP that
    /// resolved its authoritative labels) is enforcement-IDENTICAL to the plain
    /// resolver.
    pub fn resolve_inbound_mtls_mode_fail_closed(&self, port: u16) -> MtlsMode {
        if !self.labels_ambiguous {
            return self.resolve_effective_mtls_mode(port);
        }
        self.resolve_inbound_mtls_mode_fail_closed_with(|pa| peer_auth_effective_mode(pa, port))
    }

    /// Workload-level counterpart to
    /// [`Self::resolve_inbound_mtls_mode_fail_closed`]. This preserves the
    /// ambiguous-label fail-closed escalation while deliberately excluding
    /// every app-port override from the listener-wide fallback.
    pub fn resolve_inbound_workload_mtls_mode_fail_closed(&self) -> MtlsMode {
        self.resolve_inbound_mtls_mode_fail_closed_with(|pa| pa.mtls_mode)
    }

    fn resolve_inbound_mtls_mode_fail_closed_with(
        &self,
        mode_for: impl Fn(&PeerAuthentication) -> MtlsMode + Copy,
    ) -> MtlsMode {
        let resolution = resolve_peer_auth_tiers(
            &self.peer_authentications,
            &self.namespace,
            &self.labels,
            mode_for,
        );
        let resolved = resolution.effective;
        if !self.labels_ambiguous {
            return resolved;
        }
        // Most-restrictive mode among candidate-any selector PeerAuths that the
        // partial intersection could NOT confirm (the plain resolver dropped
        // them). Only WorkloadSelector-scoped entries with non-empty selector
        // labels are at risk: namespace/mesh-wide scopes resolve against the
        // authoritative `self.namespace`, not the ambiguous labels. A selector
        // whose NAMESPACE does not match `self.namespace` is also authoritatively
        // non-applicable (namespace is not ambiguous), so only LABEL divergence
        // is escalated here.
        let mut effective = resolved;
        for pa in &self.peer_authentications {
            if classify_peer_auth_scope(pa) != PeerAuthScope::WorkloadSelector {
                continue;
            }
            if peer_auth_applies_to_workload(pa, &self.namespace, &self.labels) {
                // Already accounted for by the normal resolution above.
                continue;
            }
            // Skip selectors that fail to apply for a reason OTHER than the
            // ambiguous labels — i.e. a namespace mismatch, which is
            // authoritative. Re-test the selector against the workload labels but
            // with the namespace constraint honored: if it still does not match
            // even when the slice IS this workload (label superset assumption),
            // the mismatch is the namespace, not the labels.
            if !peer_auth_selector_namespace_matches(pa, &self.namespace) {
                continue;
            }
            // An `Unset` candidate would inherit the namespace/mesh-wide mode,
            // which resolves against the authoritative namespace.
            let candidate = match mode_for(pa) {
                MtlsMode::Unset => resolution.inherited_by_workload_tier,
                mode => mode,
            };
            if peer_auth_mtls_restrictiveness(candidate) < peer_auth_mtls_restrictiveness(effective)
            {
                effective = candidate;
            }
        }
        if effective != resolved {
            tracing::warn!(
                resolved = ?resolved,
                fail_closed = ?effective,
                "mesh PeerAuthentication: ambiguous shared-SPIFFE slice carries a candidate-only \
                 selector PeerAuthentication the partial label intersection cannot resolve; \
                 escalating inbound mTLS to the most-restrictive candidate mode (fail closed). \
                 Set FERRUM_MESH_WORKLOAD_LABELS / mesh_slice.labels to pin this workload's \
                 identity for deterministic resolution"
            );
        }
        effective
    }

    /// Returns the most-specific applicable [`MeshProxyConfig`] for this slice's
    /// workload, or `None` when no `ProxyConfig` applies.
    ///
    /// Specificity ordering mirrors Istio's `PolicyScope` tiers:
    /// `WorkloadSelector` > `Namespace` > `MeshWide`. Among same-tier
    /// matches the ASCII-smallest `name` wins — deterministic tiebreaker
    /// that mirrors the accumulator's `(namespace, name)` sort so consumers
    /// see a stable choice regardless of informer delivery order.
    ///
    /// Slice construction in [`Self::from_gateway_config`] already filters
    /// `proxy_configs` down to those visible to the current node, so this
    /// method just resolves specificity among matched entries.
    pub fn resolved_proxy_config(&self) -> Option<&MeshProxyConfig> {
        self.proxy_configs.iter().min_by(|a, b| {
            // Higher tier first (reverse cmp), then smaller name first.
            // `min_by` picks the comparator's smallest, so:
            //   - WorkloadSelector (2) < Namespace (1) < MeshWide (0) after reverse
            //   - within same tier, the ASCII-smallest name wins
            proxy_config_scope_tier(b)
                .cmp(&proxy_config_scope_tier(a))
                .then_with(|| a.name.as_str().cmp(b.name.as_str()))
        })
    }

    pub fn from_gateway_config(config: &GatewayConfig, request: MeshSliceRequest) -> Self {
        let version = config.loaded_at.to_rfc3339();
        // Ordering metadata rides the snapshot, not the projection: every
        // per-workload slice built from one `GatewayConfig` carries the same
        // authoritative revision, so a DP comparing two CPs' slices compares
        // their config generations rather than their wall clocks.
        let revision = config.mesh_revision.clone();
        // The content that revision was published with, when the snapshot has
        // moved on. A subscriber's filtered view already took it over.
        let config = config.k8s_mesh_slice_source.as_deref().unwrap_or(config);
        let virtual_service_l4_proxy_candidates: Vec<&Proxy> = config
            .proxies
            .iter()
            .filter(|proxy| {
                proxy.namespace == request.namespace
                    && proxy
                        .id
                        .starts_with(crate::proxy::stream_match::ISTIO_VS_L4_PROXY_ID_PREFIX)
                    && proxy
                        .stream_match
                        .as_ref()
                        .is_some_and(|criteria| !criteria.is_empty())
            })
            .collect();
        let virtual_service_l4_upstream_candidates: Vec<&crate::config::types::Upstream> = {
            let referenced: BTreeSet<&str> = virtual_service_l4_proxy_candidates
                .iter()
                .filter_map(|proxy| proxy.upstream_id.as_deref())
                .collect();
            config
                .upstreams
                .iter()
                .filter(|upstream| {
                    upstream.namespace == request.namespace
                        && referenced.contains(upstream.id.as_str())
                        && upstream
                            .id
                            .starts_with(crate::proxy::stream_match::ISTIO_VS_L4_UPSTREAM_ID_PREFIX)
                })
                .collect()
        };

        let Some(mesh) = config.mesh.as_ref() else {
            let virtual_service_l4_proxies =
                serialize_virtual_service_l4_proxies(virtual_service_l4_proxy_candidates);
            let virtual_service_l4_upstreams =
                serialize_virtual_service_l4_upstreams(virtual_service_l4_upstream_candidates);
            return Self {
                node_id: request.node_id,
                namespace: request.namespace,
                workload_spiffe_id: request.workload_spiffe_id,
                waypoint_name: request.waypoint_name,
                waypoint_gateway_class: None,
                labels: request.labels,
                virtual_service_l4_proxies,
                virtual_service_l4_upstreams,
                version,
                revision,
                ..Self::default()
            };
        };

        let namespace = request.namespace.clone();
        let cluster_domain = request.cluster_domain.clone();
        let sidecar_enforced = request.enforce_sidecar_egress;
        let sidecar_dry_run = request.sidecar_egress_dry_run;
        let service_waypoint_namespaces = service_waypoint_resource_namespaces(
            mesh,
            request.waypoint_name.as_deref(),
            &namespace,
        );
        // Prefer the CP-resolved inventory: `filter_mesh_config_to_request`
        // derives it from destination-visibility + CP-scope + bearer `ns`
        // before narrowing `workloads`. The empty fallback is file/local only
        // and can only ever yield a SUBSET of that authorized inventory.
        let node_waypoint_assertors = if mesh.node_waypoint_assertors.is_empty() {
            node_waypoint_assertors_from_workloads(mesh.workloads.iter())
        } else {
            mesh.node_waypoint_assertors.clone()
        };
        // NodeWaypoint transparent-inbound-capture inventory (issue #3287):
        // capture destinations, their PeerAuthentication candidates, and their
        // AuthorizationPolicy. Derived ONLY from an authoritative, pre-narrowing
        // source, chosen by the config's explicit provenance — never inferred
        // from whether the dedicated fields happen to be empty:
        //
        // * `Unfiltered` (file/local source, stock-xDS baseline, an unfiltered
        //   snapshot): derive all three from the whole document.
        // * `Resolved` (the CP filter resolved the inventory before narrowing
        //   under CP scope + bearer bounds, or a DP back-projected a resolved
        //   slice): the dedicated fields are authoritative EVEN WHEN EMPTY.
        //   Destinations are re-narrowed to this exact NodeWaypoint identity
        //   (the CP may hold an identity-agnostic candidate set), and the
        //   candidates are re-narrowed to exactly those destinations. Nothing is
        //   rebuilt from `workloads` / `peer_authentications` / `mesh_policies`,
        //   which are narrowed (or Sidecar-widened) routing views here.
        // * `NotResolved` (narrowed without an inventory): an empty inventory
        //   WITHOUT completeness evidence, so captured connections resolve
        //   nothing and the DP refuses capture policies — fail closed.
        //
        // The completeness marker is stamped only for the first two, i.e. only
        // when the inventory really was derived from the authoritative source.
        let (
            node_waypoint_capture_destinations,
            node_waypoint_capture_peer_authentications,
            node_waypoint_capture_mesh_policies,
            node_waypoint_capture_mesh_policies_resolved,
        ) = if !request.node_waypoint_capture_scoping {
            (Vec::new(), Vec::new(), Vec::new(), false)
        } else {
            use crate::modes::mesh::config::NodeWaypointCaptureInventoryState;
            let identity = request.workload_spiffe_id.as_deref();
            let sources = match mesh.node_waypoint_capture_inventory_state {
                NodeWaypointCaptureInventoryState::Unfiltered => Some((
                    &mesh.workloads,
                    &mesh.peer_authentications,
                    &mesh.mesh_policies,
                )),
                NodeWaypointCaptureInventoryState::Resolved => Some((
                    &mesh.node_waypoint_capture_destinations,
                    &mesh.node_waypoint_capture_peer_authentications,
                    &mesh.node_waypoint_capture_mesh_policies,
                )),
                NodeWaypointCaptureInventoryState::NotResolved => None,
            };
            match sources {
                None => (Vec::new(), Vec::new(), Vec::new(), false),
                Some((workloads, peer_authentications, mesh_policies)) => {
                    let destinations = node_waypoint_capture_destinations_from_workloads(
                        workloads.iter(),
                        identity,
                    );
                    let peer_authentications =
                        node_waypoint_capture_peer_authentications_for_destinations(
                            peer_authentications.iter(),
                            &destinations,
                        );
                    let mesh_policies = node_waypoint_capture_mesh_policies_for_destinations(
                        mesh_policies.iter(),
                        &destinations,
                    );
                    (destinations, peer_authentications, mesh_policies, true)
                }
            }
        };
        let workloads: Vec<Workload> = mesh
            .workloads
            .iter()
            .filter(|w| {
                resource_namespace_visible(&service_waypoint_namespaces, &w.namespace, &namespace)
            })
            .cloned()
            .collect();
        let effective_namespace = namespace.as_str();
        let candidate_label_sets = inferred_workload_label_sets_for_request(&workloads, &request);
        let effective_labels = if request.labels.is_empty() {
            inferred_workload_labels_for_request(&candidate_label_sets)
        } else {
            request.labels.clone()
        };
        // `effective_labels` is an ambiguous intersection (not this workload's
        // authoritative labels) precisely when no explicit request labels were
        // supplied AND several workloads share the SPIFFE id with DIVERGENT
        // label sets, so the intersection loses information. In that case
        // selector-scoped resources rode in as a candidate-any superset above,
        // and a consumer holding the real labels (the xDS DP) must re-filter
        // against them instead of trusting the intersection.
        //
        // A bare candidate count is NOT sufficient: the common replica/endpoints
        // case has many `Workload` records for one SPIFFE with IDENTICAL labels.
        // There the intersection equals every candidate set (no information
        // lost), so the inferred labels are authoritative and the marker must
        // stay false — otherwise the xDS DP would prefer its own (possibly stale
        // or partial) `FERRUM_MESH_WORKLOAD_LABELS` over the CP's correct labels
        // and could drop selector-scoped DENY/PeerAuth/JWT rules. A single
        // candidate (or concrete request labels) is likewise authoritative.
        let labels_ambiguous =
            request.labels.is_empty() && candidate_label_sets_diverge(&candidate_label_sets);
        // Candidate-any projection input for selector-scoped resources. When the
        // labels are INFERRED from an ambiguous shared-SPIFFE match, keep a
        // resource if it applies to ANY candidate workload (a superset), not
        // just the (possibly empty) label intersection: the per-pod NodeWaypoint
        // consumer re-filters against each pod's real labels, and the xDS DP
        // re-filters against its local `FERRUM_MESH_WORKLOAD_LABELS` after
        // reverse translation, so narrowing to the intersection here would drop
        // selector AuthorizationPolicies / PeerAuthentications / RequestAuthen-
        // tications those consumers still need and fail open. With concrete
        // `request.labels` there is exactly one precise set. (The mesh_authz
        // plugin tolerates the resulting superset at construction — see
        // `validate_scope_filter_identity` — and its cold-path `retain` does the
        // precise per-proxy narrowing.)
        let ambient_udp_source_workloads: Vec<Workload> = if request.ambient_udp_source_scoping {
            mesh.workloads
                .iter()
                .filter(|workload| workload.pod_uid.is_some())
                .cloned()
                .collect()
        } else {
            Vec::new()
        };
        // Carry policy candidates for both sides of the UDP authorization
        // union. Source candidates come from the pod-UID inventory; waypoint
        // destination candidates come from the destination-visible workload
        // view and must remain present even when their pod UID was stripped at
        // the CP boundary or never existed (for example, WorkloadEntry).
        //
        // Only topologies that authorize traffic for OTHER workloads need this
        // superset: Ambient / ServiceWaypoint (UDP source scoping) and
        // NodeWaypoint (per-pod destination scoping). A Sidecar, gateway, or
        // other single-workload slice keeps only the policies selecting its own
        // workload (issue #7241): a neighbour's selector policy there is never
        // enforced, can fail `mesh_authz` construction on a `labels_ambiguous`
        // slice, and makes every subscriber's slice change when any
        // namespace workload's policy does.
        let carries_other_workload_policy_candidates =
            request.ambient_udp_source_scoping || request.node_waypoint_capture_scoping;
        let ambient_udp_policy_candidates: Vec<(String, BTreeMap<String, String>)> =
            if carries_other_workload_policy_candidates {
                ambient_udp_source_workloads
                    .iter()
                    .chain(workloads.iter())
                    .map(|workload| {
                        (
                            workload.namespace.clone(),
                            labels_to_btree(&workload.selector.labels),
                        )
                    })
                    .collect()
            } else {
                Vec::new()
            };
        let policy_candidate_labels: Vec<&BTreeMap<String, String>> = if request.labels.is_empty() {
            if candidate_label_sets.is_empty() {
                vec![&effective_labels]
            } else {
                candidate_label_sets.iter().collect()
            }
        } else {
            vec![&effective_labels]
        };
        // Resolve the effective applicable Sidecar egress scope for this
        // workload. The returned scope is used downstream to narrow `services`,
        // `service_entries`, and `destination_rules`. Returns `None` when no
        // Sidecar applies or when the applicable Sidecar inherits system
        // defaults with no namespace or root-namespace default to inherit
        // from. The enforcement and dry-run flags gate Sidecar resolution so
        // existing deployments see zero behavior change unless one of the
        // rollout flags is enabled.
        //
        // SECURITY (GHSA-mhm9-gp97-237q): on a `labels_ambiguous` slice
        // `effective_labels` is only the INTERSECTION of several same-SPIFFE
        // workloads' divergent label sets, so a `workloadSelector` Sidecar that
        // really selects one of them can miss it and egress narrowing would
        // fall through to a wider tier (or to none). The same candidate label
        // sets the #3262 outbound-policy fold uses are resolved here too and
        // every distinct scope must admit a resource (strictest wins). See
        // `resolve_applicable_sidecar_egress_scopes`.
        let ambiguous_policy_candidates: &[&BTreeMap<String, String>] = if labels_ambiguous {
            &policy_candidate_labels
        } else {
            &[]
        };
        let resolved_sidecar = if sidecar_enforced || sidecar_dry_run {
            resolve_applicable_sidecar_egress_scopes(
                &mesh.sidecars,
                effective_namespace,
                &effective_labels,
                mesh.istio_root_namespace.as_str(),
                ambiguous_policy_candidates,
            )
        } else {
            None
        };
        let applicable_sidecar = if sidecar_dry_run {
            None
        } else {
            resolved_sidecar.as_ref()
        };

        // ONE `select_applicable_sidecar` scan, shared by the two consumers that
        // need the workload's single applicable Sidecar under the SAME gate and
        // the SAME tier precedence: `ingress[]` materialization and the
        // workload-scoped `outboundTrafficPolicy` below. Gated like ingress
        // materialization, NOT like egress narrowing: only under enforcement and
        // NOT under dry-run, which reports but changes nothing. (Egress keeps its
        // own scan — `resolve_applicable_sidecar_egress` walks the
        // `inherits_defaults` chain under the looser `enforced || dry_run` gate,
        // so its result is not interchangeable with this one.)
        let selected_sidecar: Option<&MeshSidecar> = if sidecar_enforced && !sidecar_dry_run {
            select_applicable_sidecar(
                &mesh.sidecars,
                effective_namespace,
                &effective_labels,
                mesh.istio_root_namespace.as_str(),
            )
        } else {
            None
        };

        // Resolve the local workload's custom inbound listeners from the selected
        // Sidecar's `ingress[]`, keeping only the syntactically routable entries
        // (loopback host:port or admissible Unix-socket HTTP listeners).
        // Unsupported shapes are dropped here and reported as deferred by the
        // K8s status writer. Unix containment is intentionally deferred to the
        // data-plane materializer because a control plane does not share the
        // workload filesystem. Carried on the slice so the DP materializer never
        // re-resolves raw `MeshSidecar` records (they do not ride the slice),
        // mirroring the `local_inbound_services` pattern.
        let (
            mut local_ingress_listeners,
            sidecar_ingress_declared,
            mut declared_ingress_http_ports,
        ): (Vec<ResolvedIngressListener>, bool, usize) =
            resolve_selected_sidecar_ingress(selected_sidecar);

        // Workload-scoped `Sidecar.outboundTrafficPolicy` (issue #3262). Gated
        // exactly like ingress materialization — NOT like egress narrowing, which
        // also runs under dry-run: dry-run is defined as "report the scope that
        // WOULD apply, change nothing", and arming (or disarming) the outbound
        // registry gate is a live behavior change. `None` here therefore means
        // both "no Sidecar declared one" and "the gate is off", and both fall
        // back to the mesh-wide policy in
        // `effective_outbound_traffic_policy` — never to a weaker one.
        //
        // SECURITY: on a `labels_ambiguous` slice `effective_labels` is only the
        // INTERSECTION of several same-SPIFFE workloads' divergent label sets, so
        // a workload-scoped Sidecar that really does select one of them can fail
        // to match it — which would silently fall through to a laxer namespace
        // default. The extra candidate label sets are therefore passed in (empty
        // unless ambiguous) and the resolution folds them fail-closed. See
        // `resolve_applicable_sidecar_outbound_policy`.
        let sidecar_outbound_traffic_policy = if sidecar_enforced && !sidecar_dry_run {
            resolve_applicable_sidecar_outbound_policy(
                &mesh.sidecars,
                effective_namespace,
                mesh.istio_root_namespace.as_str(),
                selected_sidecar,
                ambiguous_policy_candidates,
            )
        } else {
            None
        };

        // Host-scoping indexes for policy narrowing. These two indexes are the
        // EVIDENCE that establishes who owns a policy's target host
        // (`beta/reviews` in the service inventory, `api.example.com` in a
        // visible ServiceEntry), and ownership is what makes Istio's
        // client -> service -> root lookup tiers (#2469) a security boundary
        // rather than a naming convention. They are therefore built whenever a
        // DestinationRule or a VirtualService CORS policy exists, not only when
        // a Sidecar applies — without them every host would fall back to
        // "unowned", which is fail-closed but would drop legitimate
        // service-tier policy.
        //
        // When none of those hold the sets stay empty, which is still safe:
        // the remaining consumers are the destination-rules filter and the
        // VirtualService L4 proxy filter, and both short-circuit before reading
        // them when `applicable_sidecar` is `None`. `applicable_sidecar` is
        // `resolved_sidecar` except under dry-run (where it is `None`), so a
        // consumer can only reach these sets on a path where `resolved_sidecar`
        // was `Some` and they were therefore populated.
        let (mesh_service_identities, service_entry_hosts) = if resolved_sidecar.is_some()
            || !mesh.destination_rules.is_empty()
            || !mesh.virtual_service_cors_policies.is_empty()
        {
            (
                mesh_service_identities(&mesh.services),
                visible_service_entry_hosts(mesh, effective_namespace),
            )
        } else {
            (BTreeSet::new(), BTreeMap::new())
        };

        let virtual_service_l4_proxies = serialize_virtual_service_l4_proxies(
            virtual_service_l4_proxy_candidates
                .into_iter()
                .filter(|proxy| {
                    let Some(sidecar) = applicable_sidecar else {
                        return true;
                    };
                    let upstream = proxy.upstream_id.as_deref().and_then(|upstream_id| {
                        virtual_service_l4_upstream_candidates
                            .iter()
                            .copied()
                            .find(|upstream| upstream.id == upstream_id)
                    });
                    let destinations: Vec<(String, u16)> = if let Some(upstream) = upstream {
                        upstream
                            .targets
                            .iter()
                            .map(|target| (target.host.clone(), target.port))
                            .collect()
                    } else {
                        vec![(proxy.backend_host.clone(), proxy.backend_port)]
                    };
                    // Fail closed: every weighted destination must be admitted
                    // by Sidecar egress before the L4 proxy rides the slice.
                    destinations.iter().all(|(host, port)| {
                        let host_scope = policy_host_scope(
                            host,
                            &proxy.namespace,
                            &cluster_domain,
                            &mesh_service_identities,
                            &service_entry_hosts,
                        );
                        // Egress scope matching needs a concrete namespace, so this
                        // uses `scope_namespace` rather than the evidence-backed
                        // `service_namespace`. Sidecar egress is a reachability
                        // filter, not an ownership decision.
                        let host_refs: Vec<&str> = host_scope
                            .host_candidates
                            .iter()
                            .map(String::as_str)
                            .collect();
                        sidecar.includes_service(
                            &host_scope.scope_namespace,
                            &host_refs,
                            Some(&[*port]),
                        )
                    })
                }),
        );
        let admitted_upstream_ids: BTreeSet<&str> = virtual_service_l4_proxies
            .iter()
            .filter_map(|value| value.get("upstream_id").and_then(|id| id.as_str()))
            .collect();
        let virtual_service_l4_upstreams = serialize_virtual_service_l4_upstreams(
            virtual_service_l4_upstream_candidates
                .into_iter()
                .filter(|upstream| admitted_upstream_ids.contains(upstream.id.as_str())),
        );
        // Inbound-HBONE relay evidence (issue #4251). Empty unless this
        // exact waypoint identity has a matching binding that claims
        // service traffic (`waypoint_for=service` or `all`) — never
        // inferred from the (possibly fail-open) `services` view. Resolved
        // here because the ServiceWaypoint `http_routes` projection below is
        // gated on it (issue #7500).
        let service_waypoint_bound_services = service_waypoint_bound_service_refs(
            &mesh.waypoint_bindings,
            request.waypoint_name.as_deref(),
            &request.namespace,
        );
        // VirtualService HTTP routes (issues #7233, #7423, #7500), for the
        // topologies that serve them. NodeWaypoint and Sidecar: the routes
        // bound to the mesh in this subscription's namespace whose `exportTo`
        // admits it, with every destination admitted by an applicable Sidecar
        // egress scope exactly like the L4 routes above. ServiceWaypoint: only
        // the routes of the Services bound to this exact waypoint, strictly
        // gated on that binding evidence (never on the fail-open `services`
        // view) and on the anti-hijack namespace rule
        // (`service_waypoint_http_route_set`). Ambient (the L4 data plane) and
        // the gateway topologies request none.
        // Centralized DestinationRule admission closure shared between the
        // GAMMA split-expansion fixed point below and the final
        // `slice.destination_rules` field (issue #7538): `exportTo` visibility
        // (#2465), client → target service → root lookup tiers (#2469), and
        // per-destination scope/Sidecar gates.
        let admit_slice_destination_rules = |carried_hosts: &[String],
                                             xns_namespaces: &BTreeSet<&str>|
         -> Vec<MeshDestinationRule> {
            if mesh.destination_rules.is_empty() {
                return Vec::new();
            }
            let scope = DestinationRuleScope {
                client_namespace: effective_namespace,
                root_namespace: mesh.istio_root_namespace.as_str(),
                cluster_domain: &cluster_domain,
                mesh_service_identities: &mesh_service_identities,
                service_entry_hosts: &service_entry_hosts,
                carried_destination_hosts: carried_hosts,
            };
            admit_destination_rules(
                mesh.destination_rules.iter(),
                &scope,
                |dr, resource_namespace, host_candidates| {
                    let Some(sidecar) = applicable_sidecar else {
                        let visible_external_owner = host_candidates.iter().any(|candidate| {
                            matches!(
                                destination_host_owner(
                                    candidate,
                                    &cluster_domain,
                                    &mesh_service_identities,
                                    &service_entry_hosts,
                                ),
                                Some(DestinationHostOwner::ExternalHost { namespace: owner })
                                    if owner == dr.namespace && owner == resource_namespace
                            )
                        });
                        return resource_namespace_visible(
                            &service_waypoint_namespaces,
                            &dr.namespace,
                            &namespace,
                        ) || xns_namespaces.contains(dr.namespace.as_str())
                            || dr.namespace.trim() == mesh.istio_root_namespace.trim()
                            || visible_external_owner;
                    };
                    let host_refs: Vec<&str> = host_candidates.iter().map(String::as_str).collect();
                    sidecar.includes_service(resource_namespace, &host_refs, None)
                },
            )
        };

        let http_routes = if request.service_waypoint_http_routes {
            service_waypoint_http_route_set(
                config,
                mesh,
                &request.namespace,
                &service_waypoint_bound_services,
                &cluster_domain,
                request.service_waypoint_l7_termination,
            )
        } else if request.node_waypoint_capture_scoping || request.sidecar_http_routes {
            let destination_admitted = |proxy_namespace: &str, host: &str, port: u16| {
                let Some(sidecar) = applicable_sidecar else {
                    return true;
                };
                let host_scope = policy_host_scope(
                    host,
                    proxy_namespace,
                    &cluster_domain,
                    &mesh_service_identities,
                    &service_entry_hosts,
                );
                let host_refs: Vec<&str> = host_scope
                    .host_candidates
                    .iter()
                    .map(String::as_str)
                    .collect();
                sidecar.includes_service(&host_scope.scope_namespace, &host_refs, Some(&[port]))
            };
            let cross_namespace_target_visible =
                |target_namespace: &str, target_name: &str, port: u16| {
                    mesh.services.iter().any(|service| {
                        if service.namespace != target_namespace || service.name != target_name {
                            return false;
                        }
                        match applicable_sidecar {
                            None => {
                                resource_namespace_visible(
                                    &service_waypoint_namespaces,
                                    &service.namespace,
                                    &namespace,
                                ) && service
                                    .ports
                                    .iter()
                                    .any(|service_port| service_port.port == port)
                            }
                            Some(sidecar) => sidecar
                                .narrow_service(service, &cluster_domain)
                                .is_some_and(|narrowed| {
                                    narrowed
                                        .ports
                                        .iter()
                                        .any(|service_port| service_port.port == port)
                                }),
                        }
                    })
                };
            let portless_rewrite_cluster_domain = request
                .sidecar_http_routes
                .then_some(cluster_domain.as_str());

            let split_leg_topology = if request.node_waypoint_capture_scoping {
                SplitLegTopology::NodeWaypoint
            } else {
                SplitLegTopology::Sidecar
            };

            let project_http_routes = |admitted_drs: &[MeshDestinationRule]| -> MeshHttpRouteSet {
                // Pass 1: project local-namespace bindings first (checking
                // parent Service + frontend port visibility under
                // `applicable_sidecar` for every GAMMA binding so excluded
                // frontend ports can never remain reachable via Host
                // routing, issue #7538).
                let mut local_set = node_waypoint_http_route_set(
                    config,
                    mesh,
                    &|binding: &MeshVirtualServiceHttpRoutes| {
                        if !resource_namespace_visible(
                            &service_waypoint_namespaces,
                            &binding.namespace,
                            &namespace,
                        ) || !virtual_service_http_routes_exported_to_namespace(
                            binding, &namespace,
                        ) {
                            return false;
                        }
                        if crate::modes::mesh::config::gamma_binding_service_key(&binding.name)
                            .is_some()
                            && let Some(sidecar) = applicable_sidecar
                            && !gamma_binding_parent_visible_to_sidecar(
                                config,
                                mesh,
                                binding,
                                sidecar,
                                &cluster_domain,
                            )
                        {
                            return false;
                        }
                        true
                    },
                    &|_: &MeshVirtualServiceHttpRoutes, _: &Proxy| true,
                    &destination_admitted,
                    portless_rewrite_cluster_domain,
                    &cluster_domain,
                    &cross_namespace_target_visible,
                    false,
                    Some(namespace.as_str()),
                    admitted_drs,
                    split_leg_topology,
                );

                // Derive precedence ONLY from bindings whose proxies
                // ACTUALLY survived Pass 1, so an unservable local consumer
                // GAMMA route never suppresses a valid producer GAMMA route
                // (issue #7538). VirtualService-over-GAMMA precedence for
                // cross-namespace producer GAMMA routes is enforced on the
                // data plane AFTER backend binding (`mod.rs`) so a dead local
                // VirtualService never suppresses a healthy producer GAMMA.
                let consumer_gamma_claims = admitted_local_consumer_gamma_claims(
                    &local_set,
                    mesh,
                    &namespace,
                    &cluster_domain,
                );

                // Pass 2: project cross-namespace producer GAMMA bindings
                // visible to this subscriber (re-homed into `namespace`).
                let mut producer_set = node_waypoint_http_route_set(
                    config,
                    mesh,
                    &|binding: &MeshVirtualServiceHttpRoutes| {
                        let Some(service_name) =
                            crate::modes::mesh::config::gamma_producer_binding_service_name(
                                binding,
                            )
                        else {
                            return false;
                        };
                        if binding.namespace == namespace
                            || !virtual_service_http_routes_exported_to_namespace(
                                binding, &namespace,
                            )
                        {
                            return false;
                        }
                        let key = (binding.namespace.clone(), service_name.to_string());
                        if !request.node_waypoint_capture_scoping
                            && consumer_gamma_claims
                                .get(&key)
                                .is_some_and(|claim| claim.attached_ports.is_none())
                        {
                            return false;
                        }
                        applicable_sidecar.is_some_and(|sidecar| {
                            gamma_binding_parent_visible_to_sidecar(
                                config,
                                mesh,
                                binding,
                                sidecar,
                                &cluster_domain,
                            )
                        })
                    },
                    &|_: &MeshVirtualServiceHttpRoutes, _: &Proxy| true,
                    &destination_admitted,
                    portless_rewrite_cluster_domain,
                    &cluster_domain,
                    &cross_namespace_target_visible,
                    false,
                    Some(namespace.as_str()),
                    admitted_drs,
                    split_leg_topology,
                );

                if !consumer_gamma_claims.is_empty() {
                    reconcile_consumer_and_producer_gamma_routes(
                        &mut local_set,
                        &mut producer_set,
                        mesh,
                        admitted_drs,
                        &namespace,
                        &cluster_domain,
                        request.node_waypoint_capture_scoping,
                        &consumer_gamma_claims,
                        &cross_namespace_target_visible,
                    );
                }
                merge_http_route_sets_within_budget(&mut local_set, producer_set);
                local_set
            };

            // Pre-compute the slice's admitted DestinationRules from all L4
            // routes and exported HTTP route candidates, then converge to a
            // fixed point against the actually carried HTTP + L4 routes so
            // GAMMA split-expansion counts use the exact `slice.destination_rules`
            // set the data plane receives (issue #7538).
            let mut current_drs: Vec<MeshDestinationRule> = if mesh.destination_rules.is_empty() {
                Vec::new()
            } else {
                let mut pre_hosts: BTreeSet<String> = carried_route_destination_hosts(
                    &MeshHttpRouteSet::default(),
                    &virtual_service_l4_upstreams,
                )
                .into_iter()
                .collect();
                let mut insert_host = |raw: &str| {
                    let host = canonical_destination_rule_host(raw);
                    if !host.is_empty() {
                        pre_hosts.insert(host);
                    }
                };
                let route_resources = slice_route_resources(config);
                for upstream in route_resources.upstreams {
                    if upstream
                        .id
                        .starts_with(VIRTUAL_SERVICE_HTTP_ROUTE_UPSTREAM_ID_PREFIX)
                    {
                        for target in &upstream.targets {
                            insert_host(&target.host);
                        }
                    }
                }
                for proxy in route_resources.proxies {
                    if crate::modes::mesh::config::is_virtual_service_http_route_proxy_id(&proxy.id)
                    {
                        insert_host(&proxy.backend_host);
                    }
                }
                for plugin in route_resources.plugin_configs {
                    if plugin.plugin_name == "mesh_route_dispatch"
                        && plugin
                            .id
                            .starts_with(VIRTUAL_SERVICE_HTTP_ROUTE_PROXY_PLUGIN_PREFIX)
                        && let Some(rules) = plugin
                            .config
                            .get("rules")
                            .and_then(serde_json::Value::as_array)
                    {
                        for rule in rules {
                            if let Some(host) = rule
                                .get("destination")
                                .and_then(|d| d.get("backend_host"))
                                .and_then(serde_json::Value::as_str)
                            {
                                insert_host(host);
                            }
                        }
                    }
                }
                let pre_carried_hosts: Vec<String> = pre_hosts.into_iter().collect();
                let pre_xns_namespaces: BTreeSet<&str> = mesh
                    .virtual_service_http_routes
                    .iter()
                    .filter(|b| {
                        virtual_service_http_routes_exported_to_namespace(b, effective_namespace)
                    })
                    .flat_map(|b| {
                        b.authorized_cross_namespace_targets
                            .iter()
                            .map(|t| t.namespace.as_str())
                    })
                    .collect();
                admit_slice_destination_rules(&pre_carried_hosts, &pre_xns_namespaces)
            };

            let mut projected = project_http_routes(&current_drs);
            if !mesh.destination_rules.is_empty() {
                let mut seen_dr_sets: Vec<Vec<MeshDestinationRule>> = vec![current_drs.clone()];
                let mut converged = false;
                for _ in 0..4 {
                    let carried_hosts =
                        carried_route_destination_hosts(&projected, &virtual_service_l4_upstreams);
                    let xns_targets = cross_namespace_target_services(&projected);
                    let xns_ns: BTreeSet<&str> = xns_targets.iter().map(|(ns, _)| *ns).collect();
                    let next_drs = admit_slice_destination_rules(&carried_hosts, &xns_ns);
                    if next_drs == current_drs {
                        converged = true;
                        break;
                    }
                    if seen_dr_sets.contains(&next_drs) {
                        // Oscillation (e.g. a GAMMA route's own external host
                        // admits a DR that expands that route past the 64-branch
                        // limit): withhold every oscillating route under the
                        // union of seen DR sets, then verify every surviving
                        // proxy also survives the resulting final DR set so no
                        // carried route can be dropped by the data plane.
                        seen_dr_sets.push(next_drs);
                        break;
                    }
                    seen_dr_sets.push(next_drs.clone());
                    current_drs = next_drs;
                    projected = project_http_routes(&current_drs);
                }
                if !converged {
                    let mut union_drs: Vec<MeshDestinationRule> = Vec::new();
                    for dr_set in &seen_dr_sets {
                        for dr in dr_set {
                            if !union_drs.contains(dr) {
                                union_drs.push(dr.clone());
                            }
                        }
                    }
                    let mut withheld = project_http_routes(&union_drs);
                    // Strictly monotonic validation loop: validate every
                    // retained GAMMA proxy's exact dispatch rules and upstreams
                    // against the DestinationRules admitted by the current
                    // `withheld` set, pruning any proxy that overflows until
                    // every carried proxy is valid under the exact emitted
                    // `slice.destination_rules`.
                    loop {
                        let final_hosts = carried_route_destination_hosts(
                            &withheld,
                            &virtual_service_l4_upstreams,
                        );
                        let final_xns_targets = cross_namespace_target_services(&withheld);
                        let final_xns_ns: BTreeSet<&str> =
                            final_xns_targets.iter().map(|(ns, _)| *ns).collect();
                        let final_drs = admit_slice_destination_rules(&final_hosts, &final_xns_ns);
                        let check_ctx = SplitBranchContext {
                            mesh,
                            admitted_destination_rules: &final_drs,
                            effective_namespace,
                            cluster_domain: &cluster_domain,
                            topology: split_leg_topology,
                        };
                        let mut invalid: HashSet<String> = HashSet::new();
                        for proxy in &withheld.proxies {
                            let Some(pid) = proxy.get("id").and_then(serde_json::Value::as_str)
                            else {
                                continue;
                            };
                            if !crate::modes::mesh::config::is_gamma_http_route_proxy_id(pid) {
                                continue;
                            }
                            let rules = producer_dispatch_rules(&withheld, pid);
                            let counts = rules_split_and_branch_counts(
                                &rules,
                                Some(proxy),
                                &[&withheld.upstreams],
                                &check_ctx,
                            );
                            if counts.leg_dispatched_splits
                                > crate::plugins::mesh_route_dispatch::MAX_WEIGHTED_SPLITS
                                || counts.authz_branches
                                    > crate::plugins::mesh::authz::MAX_NODE_WAYPOINT_ROUTE_BRANCHES
                            {
                                invalid.insert(pid.to_string());
                            }
                        }
                        if invalid.is_empty() {
                            break;
                        }
                        prune_proxies_from_route_set(&mut withheld, &invalid);
                    }
                    projected = withheld;
                }
            }
            projected
        } else {
            MeshHttpRouteSet::default()
        };

        let cross_namespace_targets = cross_namespace_target_services(&http_routes);
        let cross_namespace_target_namespaces: BTreeSet<&str> = cross_namespace_targets
            .iter()
            .map(|(target_namespace, _)| *target_namespace)
            .collect();
        // Every carried GAMMA route's parent `(service_namespace, service_name)`
        // (issue #7538): when a consumer GAMMA route targets only local backends
        // while its foreign parent Service is outside `cross_namespace_targets`,
        // retain a metadata-only (endpoint-free) parent `MeshService` entry so
        // outbound VIP routing (`mesh_http_egress_by_vip`) still indexes the
        // GAMMA frontend ClusterIP without leaking foreign pod endpoints.
        let carried_gamma_proxy_ids: HashSet<&str> = http_routes
            .proxies
            .iter()
            .filter_map(|p| p.get("id").and_then(serde_json::Value::as_str))
            .filter(|id| crate::modes::mesh::config::is_gamma_http_route_proxy_id(id))
            .collect();
        let gamma_parent_services: BTreeSet<(&str, &str)> = mesh
            .virtual_service_http_routes
            .iter()
            .filter(|binding| {
                binding
                    .proxy_ids
                    .iter()
                    .any(|id| carried_gamma_proxy_ids.contains(id.as_str()))
            })
            .filter_map(|binding| {
                crate::modes::mesh::config::gamma_binding_service_key(&binding.name)
            })
            .collect();
        let services: Vec<MeshService> = mesh
            .services
            .iter()
            .filter_map(|service| {
                let is_gamma_parent = gamma_parent_services
                    .contains(&(service.namespace.as_str(), service.name.as_str()));
                let Some(sidecar) = applicable_sidecar else {
                    if resource_namespace_visible(
                        &service_waypoint_namespaces,
                        &service.namespace,
                        &namespace,
                    ) || cross_namespace_targets
                        .contains(&(service.namespace.as_str(), service.name.as_str()))
                    {
                        return Some(service.clone());
                    }
                    if is_gamma_parent {
                        let mut metadata_only = service.clone();
                        metadata_only.workloads.clear();
                        return Some(metadata_only);
                    }
                    return None;
                };
                sidecar.narrow_service(service, &cluster_domain)
            })
            .collect();
        // Inbound serving must not be gated by egress scope. When a Sidecar
        // narrows `services`/`workloads` (egress narrowing can drop or port-trim
        // the workload's own service; identity narrowing can drop the local
        // workload itself), capture the LOCAL workload(s) and their own
        // service(s) **un-narrowed** in separate inbound-only views — never
        // folded into `services`/`workloads`, so the egress/outbound-registry
        // view is unchanged. The local workload is identified by
        // `resolve_local_workloads` (SPIFFE + non-vacuous label/cluster match,
        // with a shared-SPIFFE ambiguity guard).
        //
        // Resolution is factored into one closure so the ingress path can reuse
        // it INDEPENDENTLY of egress-scope inheritance (a Sidecar that declares
        // only `ingress[]` usually omits `spec.egress` → `egress_inherits_defaults`,
        // which can resolve no egress scope and leave `applicable_sidecar` `None`,
        // yet its ingress listeners were still resolved and need a local-service
        // anchor). The closure borrows the workload sets immutably and is pure.
        //
        // Issue #7861: under `labels_ambiguous` the closure publishes every
        // same-identity CANDIDATE (`workload_is_local_candidate`) unguarded,
        // with every Service they back, as the authoritative view. A consumer
        // that still holds only the inferred labels re-runs
        // `resolve_local_workloads`, whose ambiguity guards (one Service, the
        // same resolved container ports) then decide; a consumer that knows
        // its real labels (the xDS DP with `FERRUM_MESH_WORKLOAD_LABELS`, which
        // this builder never sees) picks its own record by exact match. The
        // third value says whether the local Service resolved under those
        // guards here, so ingress listeners are anchored only to a Service the
        // ambiguity cannot have picked wrongly.
        let labels_are_configured = !request.labels.is_empty();
        let resolve_local_inbound = |spiffe: &str| -> (Vec<Workload>, Vec<MeshService>, bool) {
            let local_cluster = mesh
                .multi_cluster
                .as_ref()
                .and_then(|mc| mc.local_cluster.as_deref());
            if labels_are_configured {
                warn_on_unmatched_local_workload_labels(
                    &[&workloads],
                    spiffe,
                    &effective_labels,
                    local_cluster,
                );
            }
            let local_workloads: Vec<Workload> = if labels_ambiguous {
                workloads
                    .iter()
                    .filter(|w| {
                        workload_is_local_candidate(w, spiffe, &effective_labels, local_cluster)
                    })
                    .cloned()
                    .collect()
            } else {
                resolve_local_workloads(
                    &workloads,
                    spiffe,
                    &effective_labels,
                    false,
                    &mesh.services,
                    local_cluster,
                )
                .into_iter()
                .cloned()
                .collect()
            };
            // Issue #7861: the Sidecar above was selected for the label
            // INTERSECTION, and its `ingress[]` decides what is served. A
            // candidate whose own labels select a Sidecar with a different
            // ingress outcome (for example `ingress: []` on the canary alone)
            // could be exposed by the intersection's answer, so nothing is
            // served. Only the ingress outcome is compared: Sidecars that
            // differ elsewhere (egress, outbound policy, which are folded over
            // the candidates separately) leave inbound serving identical.
            let selected_ingress = sidecar_ingress_outcome(selected_sidecar);
            if labels_ambiguous
                && sidecar_enforced
                && !sidecar_dry_run
                && local_workloads.iter().any(|candidate| {
                    sidecar_ingress_outcome(select_applicable_sidecar(
                        &mesh.sidecars,
                        effective_namespace,
                        &candidate.selector.labels,
                        mesh.istio_root_namespace.as_str(),
                    )) != selected_ingress
                })
            {
                warn!(
                    local_spiffe = %sanitize_startup_cause(format!("{:?}", spiffe.to_string()), &[]),
                    candidates = local_workloads.len(),
                    "Ambiguous local workload: workloads sharing this service-account SPIFFE have \
                     divergent labels that select Sidecar resources with different ingress[]; \
                     skipping inbound materialization. Set FERRUM_MESH_WORKLOAD_LABELS to the \
                     pod's complete label set."
                );
                return (Vec::new(), Vec::new(), false);
            }
            let local_keys: BTreeSet<(&str, &str)> = local_workloads
                .iter()
                .map(|w| (w.service_name.as_str(), w.attached_service_namespace()))
                .collect();
            // Local inbound services are the workload's own attached Service(s).
            // Key by attached Service identity and do NOT apply subscription /
            // service-waypoint namespace visibility here: a cross-namespace
            // WorkloadEntry attachment is authorized upstream (ReferenceGrant),
            // and gating on the identity/subscription namespace would drop the
            // only valid inbound anchor (or force a service-waypoint workaround
            // that then strips unrelated egress-admitted services).
            let services = mesh
                .services
                .iter()
                .filter(|s| local_keys.contains(&(s.name.as_str(), s.namespace.as_str())))
                .cloned()
                .collect::<Vec<_>>();
            let anchored = !labels_ambiguous
                || !resolve_local_workloads(
                    &local_workloads,
                    spiffe,
                    &effective_labels,
                    true,
                    &services,
                    local_cluster,
                )
                .is_empty();
            (local_workloads, services, anchored)
        };

        // Egress-narrowing inbound view: only needed when egress narrowing is
        // active; otherwise the full `services`/`workloads` are intact and the
        // materializer falls back to them.
        // `local_inbound_workloads` is `Some` exactly when narrowing was active
        // or the labels are ambiguous (issue #7861), and we resolved (or
        // ambiguously failed to resolve) the local identity;
        // it then gates the materializer, which must NOT fall back to the
        // narrowed `workloads`. `None` means no narrowing — full sets are intact.
        // Whether `local_inbound_services` may anchor Sidecar `ingress[]`
        // listeners: false when ambiguous candidates did not resolve to one
        // Service with the same ports (issue #7861).
        let mut local_inbound_anchored = true;
        let (mut local_inbound_workloads, mut local_inbound_services): (
            Option<Vec<Workload>>,
            Vec<MeshService>,
        ) = match request.workload_spiffe_id.as_deref() {
            // Under `labels_ambiguous` the view is published as AUTHORITATIVE
            // even without a Sidecar, so the data plane never resolves the
            // ambiguous identity itself over its narrowed workload view (a
            // dropped attachment could hide a second Service from the guard).
            Some(spiffe) if applicable_sidecar.is_some() || labels_ambiguous => {
                let (local_workloads, services, anchored) = resolve_local_inbound(spiffe);
                local_inbound_anchored = anchored;
                (Some(local_workloads), services)
            }
            _ => (None, Vec::new()),
        };

        // F6 §6.2 (decouple ingress from egress scope): an ingress-only Sidecar
        // may have resolved listeners (or declared ingress) while egress scope
        // resolved to none (`applicable_sidecar` `None`) — so the block above
        // left `local_inbound_services` empty. Resolve the local-inbound view
        // here from the workload SPIFFE id INDEPENDENTLY, so the listeners get a
        // host anchor (and the materializer/router see the local service) without
        // an egress scope having been applied. Never folds into the egress
        // `services`/`workloads` view. Skipped when egress already resolved it
        // (re-resolving would be redundant) or there is no ingress to anchor.
        if (sidecar_ingress_declared || !local_ingress_listeners.is_empty())
            && local_inbound_services.is_empty()
            && let Some(spiffe) = request.workload_spiffe_id.as_deref()
        {
            let (local_workloads, services, anchored) = resolve_local_inbound(spiffe);
            local_inbound_anchored = anchored;
            // `Some` marks the local-inbound view as AUTHORITATIVE (the
            // materializer must not fall back to the narrowed `workloads`),
            // mirroring the egress-narrowed branch above. Set only when we
            // actually resolved a view here (a `None` from the egress branch
            // means "no narrowing"; promoting it to `Some(empty)` would wrongly
            // suppress the default fallback for a workload with no ingress).
            local_inbound_workloads = Some(local_workloads);
            local_inbound_services = services;
        }

        // Stamp the ingress listeners with the owning local service identity
        // (the first resolved local-inbound service). Both the inbound
        // materializer and the router/validator derive the listener proxy id
        // forward from these fields (`mesh_ingress_proxy_id`), so they stay in
        // lock-step without re-running local-workload resolution. When no local
        // service resolved (e.g. EndpointSlice lag), drop the listeners — they
        // have no host identity to anchor and the materializer would skip them
        // fail-closed anyway. (The `sidecar_ingress_declared` marker still rides
        // the slice, so the materializer fails closed — no default routes — even
        // when the anchor is missing and the listener list is empty.)
        if !local_ingress_listeners.is_empty() {
            match local_inbound_services
                .first()
                .filter(|_| local_inbound_anchored)
            {
                Some(service) => {
                    for listener in &mut local_ingress_listeners {
                        listener.owner_namespace = service.namespace.clone();
                        listener.owner_service = service.name.clone();
                    }
                }
                None => {
                    debug!(
                        "Sidecar ingress[] resolved but no local service available to anchor \
                         listener identity; dropping ingress listeners"
                    );
                    local_ingress_listeners.clear();
                    // No listeners can materialize without an anchor, so the
                    // router forms no ingress group; zero the declared port count
                    // so a phantom count never rides the slice/carrier. The
                    // `sidecar_ingress_declared` marker still suppresses the
                    // default inbound routes (fail-closed).
                    declared_ingress_http_ports = 0;
                }
            }
        }

        let mesh_policies: Vec<MeshPolicy> = mesh
            .mesh_policies
            .iter()
            .filter(|policy| {
                let waypoint = request.waypoint_name.as_deref();
                let waypoint_binding = waypoint.and_then(|name| {
                    mesh.waypoint_bindings.iter().find(|binding| {
                        binding.name == name && binding.namespace == effective_namespace
                    })
                });
                let waypoint_class =
                    waypoint_binding.and_then(|binding| binding.gateway_class_name.as_deref());
                let waypoint_match = policy_scope_applies_with_waypoint(
                    policy,
                    effective_namespace,
                    &effective_labels,
                    waypoint,
                    waypoint_class,
                ) || (waypoint.is_some()
                    && target_refs_attach_to_waypoint_services(
                        policy,
                        mesh,
                        waypoint,
                        effective_namespace,
                    ));
                // A binding that records no class cannot judge the policy's
                // GatewayClass arm: carry an enforcing one, so `MeshAuthz::new`
                // refuses the generation until the class is recorded. With no
                // binding at all the waypoint admits no destination (see
                // `narrow_for_service_waypoint`), so the class arm carries
                // nothing there.
                let unresolved_class_match = waypoint_binding
                    .is_some_and(|binding| binding.gateway_class_name.is_none())
                    && enforces_on_a_waypoint_gateway_class(policy);
                let candidate_match = (!ambient_udp_policy_candidates.is_empty()
                    && ambient_udp_policy_candidates.iter().any(
                        |(candidate_namespace, labels)| {
                            policy_scope_applies_to_workload(policy, candidate_namespace, labels)
                        },
                    ))
                    || policy_candidate_labels.iter().any(|labels| {
                        policy_scope_applies_to_workload(policy, effective_namespace, *labels)
                    });
                waypoint_match || unresolved_class_match || candidate_match
            })
            .cloned()
            .collect();
        let peer_authentications: Vec<PeerAuthentication> = mesh
            .peer_authentications
            .iter()
            .filter(|peer_auth| {
                policy_candidate_labels.iter().any(|labels| {
                    peer_auth_applies_to_workload(peer_auth, effective_namespace, *labels)
                })
            })
            .cloned()
            .collect();
        let service_entries: Vec<ServiceEntry> = mesh
            .service_entries
            .iter()
            .filter(|entry| service_entry_applies_to_workload(entry, effective_namespace))
            .flat_map(|entry| {
                let mut resolved = entry.clone();
                crate::modes::mesh::config::resolve_service_entry_workload_selector_from_workloads(
                    &mut resolved,
                    &mesh.workloads,
                );
                let Some(sidecar) = applicable_sidecar else {
                    return vec![resolved];
                };
                sidecar.narrow_service_entry(&resolved)
            })
            .collect();
        // A waypoint (NodeWaypoint or ServiceWaypoint) terminates requests for
        // OTHER workloads, so it also carries the RequestAuthentications that
        // select the destinations it fronts (issue #6670): the visible
        // workloads its routes reach and, on a NodeWaypoint, its capture
        // destinations. The data plane selects among them per destination;
        // the waypoint's own identity still selects its own set.
        let waypoint_destination_request_auth =
            request.waypoint_name.is_some() || request.node_waypoint_capture_scoping;
        let request_authentications: Vec<MeshRequestAuthentication> = mesh
            .request_authentications
            .iter()
            .filter(|ra| {
                policy_candidate_labels.iter().any(|labels| {
                    scope_applies_to_workload(&ra.scope, effective_namespace, *labels)
                }) || (waypoint_destination_request_auth
                    && workloads
                        .iter()
                        .chain(node_waypoint_capture_destinations.iter())
                        .any(|workload| {
                            scope_applies_to_workload(
                                &ra.scope,
                                &workload.namespace,
                                &workload.selector.labels,
                            )
                        }))
            })
            .cloned()
            .collect();
        let telemetry_resources: Vec<MeshTelemetryResource> = mesh
            .telemetry_resources
            .iter()
            .filter(|t| {
                policy_candidate_labels
                    .iter()
                    .any(|labels| scope_applies_to_workload(&t.scope, effective_namespace, *labels))
            })
            .cloned()
            .collect();
        // DestinationRule admission is centralized in `admit_destination_rules`:
        // `exportTo` visibility (#2465) first, then Istio's client → target
        // service → root lookup tiers (#2469), then this path's own scope gate,
        // then per-destination tier resolution. The root namespace is resolved
        // HERE, at slice build, so the data plane never has to know it.
        let carried_destination_hosts =
            carried_route_destination_hosts(&http_routes, &virtual_service_l4_upstreams);
        let destination_rules: Vec<MeshDestinationRule> = admit_slice_destination_rules(
            &carried_destination_hosts,
            &cross_namespace_target_namespaces,
        );
        // VirtualService-derived CORS policies narrow EXACTLY like
        // DestinationRules: same namespace-visibility default, same
        // client-or-target-namespace guard, same Sidecar egress-scope check —
        // both are host-targeting client-side traffic policy, so a namespace
        // that cannot override a workload's DRs must not be able to inject
        // CORS behavior onto its routes either.
        //
        // The symmetry is enforced at the same THREE points a DR's visibility
        // is: here, at the xDS carrier fold (`retain_visible_cors_policies` in
        // `config_consumer/xds_client.rs`), and again on the DP at outbound
        // `cors` synthesis (`synthesize_mesh_outbound_cors_plugins`). Adding a
        // gate to one without the others reopens cross-tenant CORS injection
        // over any producer that bypasses slice admission.
        let virtual_service_cors_policies: Vec<MeshVirtualServiceCorsPolicy> = mesh
            .virtual_service_cors_policies
            .iter()
            .filter(|policy| {
                // `exportTo` IS the visibility mechanism for VirtualService
                // policy (ServiceEntry semantics — NOT the plain
                // namespace-visibility rule DRs use, which would hide a public
                // `exportTo: ['*']` policy declared in the target service's
                // namespace): a namespace-local `exportTo: ['.']` never leaks
                // onto another namespace's outbound routes, and `*` /
                // explicit-namespace grants cross namespaces.
                if !virtual_service_cors_policy_exported_to_namespace(policy, effective_namespace) {
                    return false;
                }
                let Some(sidecar) = applicable_sidecar else {
                    return true;
                };
                let host_scope = policy_host_scope(
                    &policy.host,
                    &policy.namespace,
                    &cluster_domain,
                    &mesh_service_identities,
                    &service_entry_hosts,
                );
                // Client-or-OWNER guard. The owner comes from
                // `service_namespace` (evidence-backed), never from
                // `scope_namespace` (which falls back to the policy's own
                // namespace and would let any namespace vouch for itself):
                // when ownership is unresolved or ambiguous only the client
                // namespace's own CORS policy survives.
                let policy_namespace = policy.namespace.trim();
                if policy_namespace != effective_namespace.trim()
                    && host_scope.service_namespace.as_deref() != Some(policy_namespace)
                {
                    return false;
                }
                let host_refs: Vec<&str> = host_scope
                    .host_candidates
                    .iter()
                    .map(String::as_str)
                    .collect();
                sidecar.includes_service(&host_scope.scope_namespace, &host_refs, None)
            })
            .cloned()
            .collect();
        let proxy_configs: Vec<MeshProxyConfig> = mesh
            .proxy_configs
            .iter()
            .filter(|pc| {
                proxy_config_applies_to_workload(pc, effective_namespace, &effective_labels)
            })
            .cloned()
            .collect();
        let extension_configs: Vec<MeshExtensionConfig> = mesh
            .extension_configs
            .iter()
            .filter(|ext| {
                resource_namespace_visible(
                    &service_waypoint_namespaces,
                    &ext.namespace,
                    effective_namespace,
                )
            })
            .cloned()
            .collect();
        let workloads =
            if request.enforce_sidecar_identity_narrowing && applicable_sidecar.is_some() {
                narrow_workload_identities(workloads, &services, &request)
            } else {
                workloads
            };
        // Issue #7859: a Service the Sidecar egress admits from another
        // namespace is dialed through its own workloads, which the
        // namespace-local view above never holds. Only for a subscriber that
        // asks for it (`egress_admitted_workload_import`: a Sidecar or Ambient
        // data plane whose imported routes claim only namespace-qualified
        // hosts; an older peer would claim the bare short name too) and that
        // does not judge the destination's policy itself: a NodeWaypoint or a
        // ServiceWaypoint enforces the destination namespace's
        // AuthorizationPolicy and RequestAuthentication, which this slice
        // carries only for the #7499 grant path, so routing to an imported
        // workload there would skip that policy. The import does not depend on
        // any VirtualService grant: a Service an authorized route also names is
        // imported exactly as without the grant, so its records are ordinary
        // and #7499 adds no grant-only record for them.
        let imports_egress_admitted_workloads = request.egress_admitted_workload_import
            && request.waypoint_name.is_none()
            && !request.node_waypoint_capture_scoping
            && !request.service_waypoint_l7_termination;
        let workloads = if imports_egress_admitted_workloads && applicable_sidecar.is_some() {
            with_egress_admitted_foreign_workloads(
                workloads,
                &mesh.workloads,
                &services,
                |workload| workload.namespace == namespace,
                request.workload_spiffe_id.as_deref(),
            )
        } else {
            workloads
        };

        let sidecar_egress_scope = resolved_sidecar.as_ref().map(|sidecar| {
            build_sidecar_egress_scope_snapshot(EgressScopeBuildContext {
                mesh,
                sidecar,
                // Outside dry-run this Sidecar IS `applicable_sidecar`, so the
                // slice's own narrowed services, ServiceEntries and
                // DestinationRules are exactly the set the snapshot reports.
                admitted: (!sidecar_dry_run).then_some(AdmittedEgressScope {
                    services: &services,
                    service_entries: &service_entries,
                    destination_rules: &destination_rules,
                }),
                workload_namespace: effective_namespace,
                cluster_domain: &cluster_domain,
                mesh_service_identities: &mesh_service_identities,
                service_entry_hosts: &service_entry_hosts,
                sidecar_enforced,
                dry_run: sidecar_dry_run,
                identity_narrowing: request.enforce_sidecar_identity_narrowing,
                import_egress_admitted_workloads: imports_egress_admitted_workloads,
                subscriber_identity: request.workload_spiffe_id.as_deref(),
            })
        });

        let waypoint_resources = ServiceWaypointNarrowingResources {
            services,
            service_entries,
            destination_rules,
            workloads,
            mesh_policies,
        };
        let ServiceWaypointNarrowingResources {
            services,
            service_entries,
            destination_rules,
            workloads,
            mesh_policies,
        } = if let Some(waypoint) = request.waypoint_name.as_deref() {
            // The external destinations of the routes this ServiceWaypoint
            // carries (issue #7500): their DestinationRules and ServiceEntries
            // must survive the narrowing, or the data plane cannot originate
            // a leg's TLS or refuse a direct backend that needs it. They add
            // nothing to the bound-Service or relay inventories.
            let route_destination_hosts: BTreeSet<String> =
                carried_route_destination_hosts(&http_routes, &[])
                    .into_iter()
                    .collect();
            narrow_for_service_waypoint(
                waypoint,
                &request.namespace,
                &request.cluster_domain,
                mesh.istio_root_namespace.as_str(),
                &mesh.waypoint_bindings,
                &route_destination_hosts,
                &cross_namespace_targets,
                waypoint_resources,
            )
        } else {
            waypoint_resources
        };

        // Issue #7499: an authorized cross-namespace target Service keeps only
        // the workload references of namespaces this subscriber may see. Done
        // BEFORE attachment retention below, so a workload whose reference is
        // removed here cannot survive as a dangling attachment.
        let services = narrow_cross_namespace_target_service_refs(
            services,
            &http_routes,
            mesh,
            &namespace,
            &service_waypoint_bound_services,
        );
        // A cross-namespace attachment must survive narrowing together with the
        // MeshService that AUTHORIZES it, or not at all.
        let workloads = retain_authorized_cross_namespace_attachments(workloads, &services);
        // Issue #7499: a Sidecar dials an authorized cross-namespace carried
        // route destination through that Service's own workloads, which the
        // namespace-local workload view above never holds.
        let (workloads, cross_namespace_destination_workloads) =
            with_cross_namespace_destination_workloads(
                workloads,
                &http_routes,
                &services,
                mesh,
                request
                    .service_waypoint_l7_termination
                    .then_some(namespace.as_str()),
            );
        let http_routes = MeshHttpRouteSet {
            cross_namespace_destination_workloads,
            ..http_routes
        };
        // A NodeWaypoint judges the destination's AuthorizationPolicy and
        // RequestAuthentication itself (a Sidecar source judges none, #4158),
        // so its slice also carries the destination namespace's resources
        // that select those destination workloads.
        let (
            mesh_policies,
            request_authentications,
            cross_namespace_destination_policies,
            cross_namespace_destination_request_authentications,
        ) = if request.node_waypoint_capture_scoping || request.service_waypoint_l7_termination {
            with_cross_namespace_destination_policies(
                mesh_policies,
                request_authentications,
                mesh,
                &workloads,
                &http_routes,
                &namespace,
                request.service_waypoint_l7_termination,
            )
        } else {
            (
                mesh_policies,
                request_authentications,
                Vec::new(),
                Vec::new(),
            )
        };
        let http_routes = MeshHttpRouteSet {
            cross_namespace_destination_policies,
            cross_namespace_destination_request_authentications,
            ..http_routes
        };

        // Bind `request.namespace` so we can both move it into `self` and
        // borrow it inside the `multi_cluster` `.retain` closure below without
        // E0382. `String: Clone` is cheap relative to a slice-apply cycle and
        // happens once per slice; the alternative (reordering field
        // initialization) is fragile across future struct changes.
        let request_namespace = request.namespace;
        // Issue #3235: carry ONLY the ext-authz providers the retained CUSTOM
        // policies actually bind. The declared set is mesh-wide root-namespace
        // configuration, so narrowing it to the referenced names keeps an
        // unrelated tenant's provider endpoint (and any operator-authored
        // check headers on it) off this workload's slice entirely. A CUSTOM
        // policy whose provider is absent here DENIES at runtime — the
        // narrowing is a projection of what the policy set already named, so
        // it can never remove a provider a retained policy needs.
        let ext_authz_providers: Vec<crate::modes::mesh::config::MeshExtAuthzProvider> = {
            // The NodeWaypoint capture-destination inventory is evaluated beside
            // `mesh_policies`, so a provider only it references must ride too.
            let referenced: BTreeSet<&str> = mesh_policies
                .iter()
                .chain(node_waypoint_capture_mesh_policies.iter())
                .flat_map(|policy| policy.rules.iter())
                .filter_map(|rule| rule.action.custom_provider())
                .collect();
            if referenced.is_empty() {
                Vec::new()
            } else {
                mesh.ext_authz_providers
                    .iter()
                    .filter(|provider| referenced.contains(provider.name.as_str()))
                    .cloned()
                    .collect()
            }
        };
        let waypoint_gateway_class = request.waypoint_name.as_deref().and_then(|name| {
            mesh.waypoint_bindings
                .iter()
                .find(|binding| binding.name == name && binding.namespace == request_namespace)
                .and_then(|binding| binding.gateway_class_name.clone())
        });
        let mut slice = Self {
            node_id: request.node_id,
            namespace: request_namespace.clone(),
            // Issue #2469: the DP needs the mesh root namespace to distinguish
            // an admitted root-tier default from a rule in an arbitrary
            // namespace. The CP resolves the tier at admission; carrying the
            // namespace lets the DP's defence-in-depth pass do the same.
            istio_root_namespace: mesh.istio_root_namespace.clone(),
            workload_spiffe_id: request.workload_spiffe_id,
            waypoint_name: request.waypoint_name,
            waypoint_gateway_class,
            service_waypoint_bound_services,
            labels: effective_labels,
            labels_ambiguous,
            virtual_service_l4_proxies,
            virtual_service_l4_upstreams,
            http_routes,
            version,
            revision,
            workloads,
            ambient_udp_source_workloads,
            node_waypoint_assertors,
            node_waypoint_capture_destinations,
            node_waypoint_capture_peer_authentications,
            node_waypoint_capture_mesh_policies,
            node_waypoint_capture_mesh_policies_resolved,
            services,
            local_inbound_services,
            local_inbound_workloads,
            local_ingress_listeners,
            sidecar_ingress_declared,
            declared_ingress_http_ports,
            mesh_policies,
            ext_authz_providers,
            peer_authentications,
            service_entries,
            request_authentications,
            telemetry_resources,
            destination_rules,
            destination_rule_host_exclusions: Vec::new(),
            virtual_service_cors_policies,
            proxy_configs,
            trust_bundles: mesh.trust_bundles.clone(),
            multi_cluster: mesh.multi_cluster.as_ref().map(|multi_cluster| {
                let mut scoped = multi_cluster.clone();
                scoped
                    .east_west_gateways
                    .retain(|gateway| gateway.namespace == request_namespace);
                scoped
            }),
            outbound_traffic_policy: mesh.outbound_traffic_policy,
            sidecar_outbound_traffic_policy,
            sidecar_egress_scope,
            extension_configs,
            // The canonical GatewayConfig has no declarative RTDS surface.
            // xDS reverse translation populates this field directly; native
            // MeshSubscribe configs leave it empty.
            runtime_overlay: MeshRuntimeOverlay::default(),
        };
        slice.destination_rule_host_exclusions = destination_rule_host_exclusions(
            &mesh.destination_rules,
            &slice,
            effective_namespace,
            mesh.istio_root_namespace.as_str(),
            &cluster_domain,
        );
        // `Workload::mesh_transport` (issue #7500) is read only by a
        // ServiceWaypoint, and it is a field a data plane built before it
        // refuses (`Workload` denies unknown fields). Carry it only to a
        // subscriber that announced the ServiceWaypoint route capability, the
        // one consumer, so a control plane upgraded ahead of its Sidecar,
        // Ambient or NodeWaypoint data planes never sends them a slice they
        // cannot decode. Both transports serialize this slice, so stripping it
        // here covers native `MeshSubscribe` and every xDS workload carrier.
        if !request.service_waypoint_http_routes {
            strip_workload_mesh_transport(&mut slice);
        }
        slice
    }
}

/// Remove [`Workload::mesh_transport`] from every workload a slice carries
/// (issue #7500; see the negotiation note in `MeshSlice::from_gateway_config`).
fn strip_workload_mesh_transport(slice: &mut MeshSlice) {
    let local = slice.local_inbound_workloads.iter_mut().flatten();
    for workload in slice
        .workloads
        .iter_mut()
        .chain(slice.ambient_udp_source_workloads.iter_mut())
        .chain(slice.node_waypoint_capture_destinations.iter_mut())
        .chain(local)
    {
        workload.mesh_transport = None;
    }
}

/// One control-plane-resolved exclusion: the visible wildcard
/// DestinationRule identified by `namespace`, `name` and its own host pattern
/// `rule_host` does not apply to destination `host` (issue #7395,
/// [`MeshSlice::destination_rule_host_exclusions`]). The rule host is part of
/// the identity because native/file configs may repeat one `(namespace,
/// name)` for distinct hosts; it is the visible rule's own, already
/// authorized metadata.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DestinationRuleHostExclusion {
    pub namespace: String,
    pub name: String,
    pub rule_host: String,
    pub host: String,
}

impl DestinationRuleHostExclusion {
    /// Whether this excludes `rule` for destination `host` (hosts compared in
    /// canonical form: trimmed, no trailing dot, ASCII-lowercase).
    pub(crate) fn excludes(&self, rule: &MeshDestinationRule, host: &str) -> bool {
        self.namespace == rule.namespace.trim()
            && self.name == rule.name
            && self.rule_host == canonical_destination_rule_host(&rule.host)
            && self.host == canonical_destination_rule_host(host)
    }
}

fn canonical_destination_rule_host(host: &str) -> String {
    let trimmed = host.trim();
    let absolute_two_label =
        trimmed.ends_with('.') && trimmed.trim_end_matches('.').matches('.').count() == 1;
    let stripped = trimmed.trim_end_matches('.').to_ascii_lowercase();
    if absolute_two_label {
        format!("{stripped}.")
    } else {
        stripped
    }
}

/// Resolve, on the control plane, Istio's exported-rule host selection for
/// the destination hosts this slice can reach (issue #7395; Istio
/// `pilot/pkg/model/push_context.go`, `SetDestinationRules` and
/// `getExportedDestinationRuleFromNamespace`).
///
/// In the target service's namespace and the root namespace Istio picks the
/// most specific host among that namespace's EXPORTED rules (every rule that
/// is not namespace-private) BEFORE checking that the chosen rule is exported
/// to the client; when it is not, the lookup falls through to the next tier
/// rather than retrying a broader visible wildcard of the same namespace. A
/// namespace-private rule (`exportTo: ["."]` or only its own namespace) is not
/// in that exported index, so it shadows nothing for other namespaces.
///
/// For every admitted, non-client-tier wildcard rule and every destination
/// host the slice carries (Service FQDNs, ServiceEntry hosts, and the target
/// hosts of carried VirtualService HTTP and L4 route upstreams) that it
/// names, this records an
/// exclusion when a hidden exported rule of the same namespace names that host
/// strictly more specifically. Only the outcome rides the slice.
fn destination_rule_host_exclusions(
    all_rules: &[MeshDestinationRule],
    slice: &MeshSlice,
    client_namespace: &str,
    root_namespace: &str,
    cluster_domain: &str,
) -> Vec<DestinationRuleHostExclusion> {
    let hidden: Vec<&MeshDestinationRule> = all_rules
        .iter()
        .filter(|rule| destination_rule_shadows_from_hiding(rule, client_namespace, root_namespace))
        .collect();
    if hidden.is_empty() {
        return Vec::new();
    }
    let cluster_domain = cluster_domain.trim().trim_end_matches('.');
    let mut hosts: BTreeSet<String> = BTreeSet::new();
    for service in &slice.services {
        hosts.insert(canonical_destination_rule_host(
            &if cluster_domain.is_empty() {
                format!("{}.{}.svc", service.name, service.namespace)
            } else {
                format!(
                    "{}.{}.svc.{cluster_domain}",
                    service.name, service.namespace
                )
            },
        ));
    }
    for entry in &slice.service_entries {
        hosts.extend(
            entry
                .hosts
                .iter()
                .map(|host| canonical_destination_rule_host(host.as_str())),
        );
    }
    // Carried VirtualService HTTP route and L4 (`tcp[]` / `tls[]`) upstream
    // targets are destinations too: they reach DestinationRule selection on
    // the data plane like any other upstream.
    hosts.extend(carried_route_destination_hosts(
        &slice.http_routes,
        &slice.virtual_service_l4_upstreams,
    ));
    let mut exclusions = BTreeSet::new();
    for rule in &slice.destination_rules {
        if !is_wildcard_destination_rule_host(&rule.host)
            || destination_rule_lookup_tier(rule, client_namespace, None, root_namespace)
                == DestinationRuleLookupTier::Client
        {
            continue;
        }
        for host in &hosts {
            let Some(specificity) =
                super::destination_rule_host_specificity(&rule.host, &rule.namespace, host)
            else {
                continue;
            };
            let shadowed = hidden.iter().any(|hidden| {
                hidden.namespace.trim() == rule.namespace.trim()
                    && super::destination_rule_host_specificity(
                        &hidden.host,
                        &hidden.namespace,
                        host,
                    )
                    .is_some_and(|hidden_specificity| hidden_specificity > specificity)
            });
            if shadowed {
                exclusions.insert(DestinationRuleHostExclusion {
                    namespace: rule.namespace.trim().to_string(),
                    name: rule.name.clone(),
                    rule_host: canonical_destination_rule_host(&rule.host),
                    host: host.clone(),
                });
            }
        }
    }
    exclusions.into_iter().collect()
}

struct ServiceWaypointNarrowingResources {
    services: Vec<MeshService>,
    service_entries: Vec<ServiceEntry>,
    destination_rules: Vec<MeshDestinationRule>,
    workloads: Vec<Workload>,
    mesh_policies: Vec<MeshPolicy>,
}

/// Exact `(namespace, service)` refs from the matching GAMMA waypoint
/// binding when that binding claims service traffic, or empty.
///
/// Empty covers every fail-closed inbound-relay case: the named waypoint
/// is absent from `waypoint_bindings`, `waypoint_for` is not an explicit
/// `service`/`all` (`workload`, `none`, blank, and unknown/forward values),
/// the binding lists no services, or the request carried no `waypoint_name`.
/// This is the relay's binding evidence; it is independent of the
/// routing-view fail-open in [`narrow_for_service_waypoint`].
pub(crate) fn service_waypoint_bound_service_refs(
    bindings: &[crate::modes::mesh::config::MeshWaypointBinding],
    waypoint_name: Option<&str>,
    waypoint_namespace: &str,
) -> Vec<MeshWaypointServiceRef> {
    let Some(waypoint_name) = waypoint_name else {
        return Vec::new();
    };
    let Some(binding) = bindings
        .iter()
        .find(|binding| binding.name == waypoint_name && binding.namespace == waypoint_namespace)
    else {
        return Vec::new();
    };
    if !waypoint_for_claims_service_traffic(&binding.waypoint_for) {
        return Vec::new();
    }
    binding.services.clone()
}

/// Inbound service-relay evidence is stamped only when `waypoint_for`
/// explicitly claims service-targeted traffic. `workload` terminates
/// direct workload-IP traffic and has no service-relay lane here;
/// `none`, blank, and unknown/forward values fail closed.
fn waypoint_for_claims_service_traffic(waypoint_for: &str) -> bool {
    waypoint_for.eq_ignore_ascii_case("service") || waypoint_for.eq_ignore_ascii_case("all")
}

fn service_waypoint_resource_namespaces(
    mesh: &MeshConfig,
    waypoint_name: Option<&str>,
    waypoint_namespace: &str,
) -> Option<BTreeSet<String>> {
    let waypoint_name = waypoint_name?;
    let binding = mesh
        .waypoint_bindings
        .iter()
        .find(|b| b.name == waypoint_name && b.namespace == waypoint_namespace)?;
    let mut namespaces = BTreeSet::new();
    namespaces.insert(waypoint_namespace.to_string());
    namespaces.extend(
        binding
            .services
            .iter()
            .map(|service| service.namespace.clone()),
    );
    Some(namespaces)
}

/// Drop workloads whose CROSS-NAMESPACE attachment lost the [`MeshService`]
/// that authorizes it during this projection.
///
/// A workload may attach to a Service in another namespace (Istio
/// `WorkloadEntry.service`), and Ferrum treats that attachment as authorized
/// only when the target `MeshService` lists the workload's SPIFFE id —
/// `validate_mesh_config_internal` enforces exactly that, so a bare
/// `service_namespace` stamp cannot spoof membership. But the narrowing above
/// keys services on the SERVICE namespace and workloads on the workload's own
/// identity namespace, so an attachment pointing outside this view keeps the
/// workload while its authorizing Service is dropped. The resulting slice fails
/// that very check at proxy apply, and the rejection rolls the runtime back to
/// the last applied generation — so ONE out-of-view resource (a stock xDS
/// cluster for another namespace, say) would keep every LATER generation from
/// being applied, including a legitimate state-of-the-world withdrawal.
///
/// Narrowing the endpoint away instead is the safe reading: without its Service
/// this view has no route to it either way. Same-namespace attachments (every
/// Pod-derived workload, and every author that omits the field) are untouched,
/// and an attachment this view still admits — the Service survived namespace
/// visibility or Sidecar egress narrowing — is retained with its Service.
///
/// Authorization is the set of `(service namespace, service name, SPIFFE)`
/// triples. The index is borrowed from the already-narrowed service list
/// (linear in that list's refs); each workload is then a hash lookup. A nested
/// scan of every service and every ref for every workload would be
/// `O(workloads × services × refs)` — stock xDS cardinalities are bounded but
/// still control-plane influenced, and this is config-apply code, not a
/// license for a large transient clone of the inventory.
///
/// This is the ROUTING view only. The separate inbound anchor
/// (`local_inbound_workloads` / `local_inbound_services`, resolved above and
/// deliberately exempt from namespace visibility) is untouched, so an
/// authorized cross-namespace WorkloadEntry keeps serving its own inbound
/// traffic (issue #3244) — that path reads the anchor, never this set.
fn retain_authorized_cross_namespace_attachments(
    workloads: Vec<Workload>,
    services: &[MeshService],
) -> Vec<Workload> {
    let authorized: HashSet<(&str, &str, &str)> = services
        .iter()
        .flat_map(|service| {
            service.workloads.iter().map(move |reference| {
                (
                    service.namespace.as_str(),
                    service.name.as_str(),
                    reference.spiffe_id.as_str(),
                )
            })
        })
        .collect();
    workloads
        .into_iter()
        .filter(|workload| {
            let attached_namespace = workload.attached_service_namespace();
            attached_namespace == workload.namespace
                || authorized.contains(&(
                    attached_namespace,
                    workload.service_name.as_str(),
                    workload.spiffe_id.as_str(),
                ))
        })
        .collect()
}

/// The authorized cross-namespace target Services of a carried route set, as
/// `(namespace, name)` (issue #7499).
fn cross_namespace_target_services(http_routes: &MeshHttpRouteSet) -> BTreeSet<(&str, &str)> {
    http_routes
        .authorized_cross_namespace_targets
        .iter()
        .map(|target| (target.namespace.as_str(), target.name.as_str()))
        .collect()
}

/// Narrow each authorized cross-namespace target Service's workload
/// references to workloads of the Service's own namespace or of the
/// subscriber's namespace (issue #7499).
///
/// Those two namespaces passed the control plane's scope ceiling and the
/// subscriber's bearer `ns` claim (`filter_mesh_config_to_request`; the
/// subscription namespace is the claim's own). A workload attached from a
/// third namespace (a `WorkloadEntry` naming the Service across namespaces)
/// did not, so neither its identity nor its address may reach this
/// subscriber through the target Service. Runs before attachment retention,
/// so a removed reference never leaves a dangling attachment.
fn narrow_cross_namespace_target_service_refs(
    mut services: Vec<MeshService>,
    http_routes: &MeshHttpRouteSet,
    mesh: &MeshConfig,
    subscriber_namespace: &str,
    bound_services: &[MeshWaypointServiceRef],
) -> Vec<MeshService> {
    let targets = cross_namespace_target_services(http_routes);
    if targets.is_empty() {
        return services;
    }
    let bound: HashSet<(&str, &str)> = bound_services
        .iter()
        .map(|s| (s.namespace.as_str(), s.name.as_str()))
        .collect();
    // `(SPIFFE id, workload namespace)` of every workload, built once.
    let identities: HashSet<(&str, &str)> = mesh
        .workloads
        .iter()
        .map(|workload| (workload.spiffe_id.as_str(), workload.namespace.as_str()))
        .collect();
    for service in &mut services {
        if !targets.contains(&(service.namespace.as_str(), service.name.as_str()))
            || bound.contains(&(service.namespace.as_str(), service.name.as_str()))
        {
            continue;
        }
        let namespace = service.namespace.clone();
        service.workloads.retain(|reference| {
            let spiffe = reference.spiffe_id.as_str();
            identities.contains(&(spiffe, namespace.as_str()))
                || identities.contains(&(spiffe, subscriber_namespace))
        });
    }
    services
}

/// Add the workloads backing each Service a carried route is authorized to
/// reach in another namespace (issue #7499).
///
/// The slice's workload view is namespace-local, so a Service imported from
/// another namespace has no dialable endpoint on its own. A Sidecar or
/// NodeWaypoint dials an authorized cross-namespace route destination through
/// that Service's workloads, so exactly those are added: only for Services the
/// control plane already authorized for a carried route
/// (`MeshHttpRouteSet::authorized_cross_namespace_targets`) AND kept in this
/// subscriber's narrowed `services`, and only
/// workloads the Service itself lists, attached to it by namespace and name.
/// Nothing else in another namespace becomes visible, and the data plane keeps
/// these workloads out of every ordinary route (they back the authorized
/// routes only).
fn with_cross_namespace_destination_workloads(
    mut workloads: Vec<Workload>,
    http_routes: &MeshHttpRouteSet,
    services: &[MeshService],
    mesh: &MeshConfig,
    service_waypoint_namespace: Option<&str>,
) -> (Vec<Workload>, Vec<MeshHttpRouteDestinationWorkload>) {
    if http_routes.authorized_cross_namespace_targets.is_empty() {
        return (workloads, Vec::new());
    }
    let targets = cross_namespace_target_services(http_routes);
    // Index once: the inventory workloads of each authorized `(namespace, Service)`.
    // Own-namespace workloads are always eligible; for a ServiceWaypoint, a
    // waypoint-namespace WorkloadEntry attached to an unbound granted target
    // Service is also eligible (narrowing drops unbound-Service attachments
    // from the ordinary view, while granted routing permits both target- and
    // waypoint-namespace backends). Third-namespace WorkloadEntries are never
    // included here.
    let mut target_backers: HashMap<(&str, &str), Vec<usize>> = HashMap::new();
    for (index, workload) in mesh.workloads.iter().enumerate() {
        let attached_ns = workload.attached_service_namespace();
        let namespace_permitted = workload.namespace == attached_ns
            || service_waypoint_namespace.is_some_and(|wp_ns| workload.namespace == wp_ns);
        if namespace_permitted && targets.contains(&(attached_ns, workload.service_name.as_str())) {
            target_backers
                .entry((attached_ns, workload.service_name.as_str()))
                .or_default()
                .push(index);
        }
    }
    // Workloads already in the view, keyed by `(workload namespace, attached
    // service namespace, service name, SPIFFE id)` so a grant-only Service's
    // workload sharing a SPIFFE identity with an ordinary/bound workload is
    // still added with its own grant-only marker and never collides with it.
    let present: HashSet<(String, String, String, String)> = workloads
        .iter()
        .map(|workload| {
            (
                workload.namespace.clone(),
                workload.attached_service_namespace().to_string(),
                workload.service_name.clone(),
                workload.spiffe_id.as_str().to_string(),
            )
        })
        .collect();
    let mut added: HashSet<usize> = HashSet::new();
    for service in services
        .iter()
        .filter(|service| targets.contains(&(service.namespace.as_str(), service.name.as_str())))
    {
        let referenced: HashSet<&str> = service
            .workloads
            .iter()
            .map(|reference| reference.spiffe_id.as_str())
            .collect();
        let Some(backers) =
            target_backers.get(&(service.namespace.as_str(), service.name.as_str()))
        else {
            continue;
        };
        for &index in backers {
            let Some(workload) = mesh.workloads.get(index) else {
                continue;
            };
            if referenced.contains(workload.spiffe_id.as_str())
                && !present.contains(&(
                    workload.namespace.clone(),
                    workload.attached_service_namespace().to_string(),
                    workload.service_name.clone(),
                    workload.spiffe_id.as_str().to_string(),
                ))
                && added.insert(index)
            {
                workloads.push(workload.clone());
            }
        }
    }
    // Every added record's key. A key the ordinary view already held was
    // never added (`present`), so none of its records leaves ordinary routing.
    // Omit `service_name`/`service_namespace` on Sidecar/NodeWaypoint slices
    // so older revision-10 data planes with `deny_unknown_fields` never reject
    // the wire payload.
    let added_keys: BTreeSet<MeshHttpRouteDestinationWorkload> = added
        .iter()
        .filter_map(|&index| mesh.workloads.get(index))
        .map(|workload| {
            let attached_ns = workload.attached_service_namespace();
            MeshHttpRouteDestinationWorkload {
                namespace: workload.namespace.clone(),
                spiffe_id: workload.spiffe_id.as_str().to_string(),
                service_name: if service_waypoint_namespace.is_some() {
                    workload.service_name.clone()
                } else {
                    String::new()
                },
                service_namespace: if service_waypoint_namespace.is_some()
                    && attached_ns != workload.namespace
                {
                    attached_ns.to_string()
                } else {
                    String::new()
                },
            }
        })
        .collect();
    (workloads, added_keys.into_iter().collect())
}

/// Add the AuthorizationPolicy and RequestAuthentication resources that
/// select the workloads [`with_cross_namespace_destination_workloads`] added
/// for authorized cross-namespace route destinations (issue #7499), for a
/// NodeWaypoint slice.
///
/// A NodeWaypoint judges a carried route's destination policy itself
/// (`thread_node_waypoint_route_branches_to_authz`, RequestAuthentication
/// destination scoping), so a destination in another namespace needs that
/// namespace's resources in the slice; without them the route would be
/// judged against an incomplete set. Exactly the resources whose scope
/// applies to one of those destination workloads are added (a policy of the
/// destination namespace, or a root-namespace one already present), so
/// nothing of a namespace without an authorized destination rides, and each
/// policy still applies only to the scopes it selects at evaluation time.
fn with_cross_namespace_destination_policies(
    mut mesh_policies: Vec<MeshPolicy>,
    mut request_authentications: Vec<MeshRequestAuthentication>,
    mesh: &MeshConfig,
    workloads: &[Workload],
    http_routes: &MeshHttpRouteSet,
    subscriber_namespace: &str,
    service_waypoint: bool,
) -> (
    Vec<MeshPolicy>,
    Vec<MeshRequestAuthentication>,
    Vec<MeshHttpRouteDestinationPolicy>,
    Vec<MeshHttpRouteDestinationPolicy>,
) {
    let targets = cross_namespace_target_services(http_routes);
    if targets.is_empty() {
        return (
            mesh_policies,
            request_authentications,
            Vec::new(),
            Vec::new(),
        );
    }
    // Only the records added for authorized routes (review F4, round 5): a
    // record the ordinary view already held keeps the resources it had.
    let added_with_service: HashSet<(&str, &str, &str, &str)> = http_routes
        .cross_namespace_destination_workloads
        .iter()
        .filter(|key| !key.service_name.is_empty())
        .map(|key| {
            let attached_ns = if key.service_namespace.is_empty() {
                key.namespace.as_str()
            } else {
                key.service_namespace.as_str()
            };
            (
                key.namespace.as_str(),
                attached_ns,
                key.service_name.as_str(),
                key.spiffe_id.as_str(),
            )
        })
        .collect();
    let added_legacy: HashSet<(&str, &str)> = http_routes
        .cross_namespace_destination_workloads
        .iter()
        .filter(|key| key.service_name.is_empty())
        .map(|key| (key.namespace.as_str(), key.spiffe_id.as_str()))
        .collect();
    let destinations: Vec<&Workload> = workloads
        .iter()
        .filter(|workload| {
            let attached_ns = workload.attached_service_namespace();
            let key_matched = added_with_service.contains(&(
                workload.namespace.as_str(),
                attached_ns,
                workload.service_name.as_str(),
                workload.spiffe_id.as_str(),
            )) || (attached_ns == workload.namespace
                && added_legacy
                    .contains(&(workload.namespace.as_str(), workload.spiffe_id.as_str())));
            let namespace_permitted = if service_waypoint {
                workload.namespace == attached_ns || workload.namespace == subscriber_namespace
            } else {
                workload.namespace != subscriber_namespace && attached_ns == workload.namespace
            };
            key_matched
                && namespace_permitted
                && targets.contains(&(attached_ns, workload.service_name.as_str()))
        })
        .collect();
    if destinations.is_empty() {
        return (
            mesh_policies,
            request_authentications,
            Vec::new(),
            Vec::new(),
        );
    }
    let mut added_policies: BTreeSet<MeshHttpRouteDestinationPolicy> = BTreeSet::new();
    let mut added_request_authentications: BTreeSet<MeshHttpRouteDestinationPolicy> =
        BTreeSet::new();
    let root_namespace = mesh.istio_root_namespace.trim();
    // A workload selector governs workloads of its resource's own namespace,
    // or any namespace when owned by the mesh root namespace (Istio semantics);
    // a selector without an explicit namespace must never broaden a third
    // namespace's resource onto the destination.
    let governs = |resource_namespace: &str, scope: &PolicyScope, workload: &Workload| {
        (matches!(scope, PolicyScope::MeshWide)
            || resource_namespace == workload.namespace
            || (!root_namespace.is_empty() && resource_namespace == root_namespace))
            && scope_applies_to_workload(scope, &workload.namespace, &workload.selector.labels)
    };
    let destination_services: BTreeSet<(&str, &str)> = destinations
        .iter()
        .map(|workload| {
            (
                workload.attached_service_namespace(),
                workload.service_name.as_str(),
            )
        })
        .collect();
    for policy in &mesh.mesh_policies {
        let target_service_attached = service_waypoint
            && match &policy.scope {
                PolicyScope::TargetRefs { attachments } => attachments.iter().any(|attachment| {
                    destination_services.iter().any(|(target_ns, target_name)| {
                        policy.namespace == *target_ns
                            && policy_target_attachment_applies_to_service(
                                attachment,
                                target_ns,
                                target_name,
                            )
                    })
                }),
                _ => false,
            };
        if (target_service_attached
            || destinations
                .iter()
                .any(|workload| governs(&policy.namespace, &policy.scope, workload)))
            && !mesh_policies.contains(policy)
        {
            let record_index = mesh_policies.len();
            mesh_policies.push(policy.clone());
            added_policies.insert(MeshHttpRouteDestinationPolicy {
                namespace: policy.namespace.clone(),
                name: policy.name.clone(),
                record_index: Some(record_index),
            });
        }
    }
    for resource in &mesh.request_authentications {
        if destinations
            .iter()
            .any(|workload| governs(&resource.namespace, &resource.scope, workload))
            && !request_authentications.contains(resource)
        {
            let record_index = request_authentications.len();
            request_authentications.push(resource.clone());
            added_request_authentications.insert(MeshHttpRouteDestinationPolicy {
                namespace: resource.namespace.clone(),
                name: resource.name.clone(),
                record_index: Some(record_index),
            });
        }
    }
    (
        mesh_policies,
        request_authentications,
        added_policies.into_iter().collect(),
        added_request_authentications.into_iter().collect(),
    )
}

fn resource_namespace_visible(
    service_waypoint_namespaces: &Option<BTreeSet<String>>,
    resource_namespace: &str,
    request_namespace: &str,
) -> bool {
    service_waypoint_namespaces
        .as_ref()
        .map_or(resource_namespace == request_namespace, |namespaces| {
            namespaces.contains(resource_namespace)
        })
}

/// Admit Service `targetRefs` whose named destination is bound to this waypoint
/// — exact `(namespace, name)` membership, never shared-label broadening.
///
/// ADMISSION ONLY: which destination the policy actually governs is re-decided
/// per request against the exact destination service identity.
fn target_refs_attach_to_waypoint_services(
    policy: &MeshPolicy,
    mesh: &MeshConfig,
    waypoint_name: Option<&str>,
    waypoint_namespace: &str,
) -> bool {
    let Some(waypoint_name) = waypoint_name else {
        return false;
    };
    let Some(binding) = mesh
        .waypoint_bindings
        .iter()
        .find(|binding| binding.name == waypoint_name && binding.namespace == waypoint_namespace)
    else {
        return false;
    };
    let PolicyScope::TargetRefs { attachments } = &policy.scope else {
        return false;
    };
    attachments.iter().any(|attachment| {
        binding.services.iter().any(|service| {
            policy_target_attachment_applies_to_service(
                attachment,
                &service.namespace,
                &service.name,
            )
        })
    })
}

/// Whether `policy` targets a `GatewayClass` with an ENFORCING
/// (`ALLOW`/`DENY`/`CUSTOM`) rule, so it may govern a waypoint whose binding
/// does not record its class. Every admitted class attachment names a waypoint
/// class (a supported one, or one another binding records), and an unclassed
/// waypoint may be of any of them. Such a policy is carried into the slice of
/// a waypoint whose binding records no class, and `MeshAuthz::new` refuses
/// that generation for the missing class evidence (the same predicate it and
/// the xDS carrier check apply). Audit-only policies never change the outcome
/// and are not carried.
fn enforces_on_a_waypoint_gateway_class(policy: &MeshPolicy) -> bool {
    let PolicyScope::TargetRefs { attachments } = &policy.scope else {
        return false;
    };
    attachments.iter().any(|attachment| {
        matches!(
            attachment,
            crate::modes::mesh::config::PolicyTargetAttachment::GatewayClass { .. }
        )
    }) && policy.rules.iter().any(|rule| rule.action.is_enforcing())
}

/// Narrow slice resources to those bound to the named GAMMA Waypoint.
///
/// Returns the input vectors unchanged when no binding for `waypoint_name`
/// exists (the slice falls back to whatever the workload-scope filter
/// already produced — fail-open is intentional for the **routing** rollout
/// window, so an operator who flips `FERRUM_MESH_TOPOLOGY=service_waypoint`
/// before the matching `Gateway` resource lands does not see immediate
/// service loss). When at least one binding matches, services and dependent
/// resources are filtered to only those in the binding's `services` list.
///
/// This fail-open is NOT a binding and must never license the inbound HBONE
/// relay. That inventory is derived from
/// [`MeshSlice::service_waypoint_bound_services`], which stays empty unless
/// this exact waypoint identity has a matching binding that claims service
/// traffic (`waypoint_for=service` or `all`; issue #4251).
///
/// A matching binding that records no `gateway_class_name` keeps an enforcing
/// `GatewayClass`-targeted policy, so `MeshAuthz::new` refuses the generation
/// until the class is recorded. With no binding the slice builder never
/// carries such a policy for its `GatewayClass` arm: that waypoint admits no
/// destination (above), so the arm has nothing to govern there, and a
/// waypoint started before its binding is published starts normally and
/// receives the policy with the binding.
#[allow(clippy::too_many_arguments)]
fn narrow_for_service_waypoint(
    waypoint_name: &str,
    waypoint_namespace: &str,
    cluster_domain: &str,
    root_namespace: &str,
    bindings: &[crate::modes::mesh::config::MeshWaypointBinding],
    route_destination_hosts: &BTreeSet<String>,
    cross_namespace_targets: &BTreeSet<(&str, &str)>,
    resources: ServiceWaypointNarrowingResources,
) -> ServiceWaypointNarrowingResources {
    let Some(binding) = bindings
        .iter()
        .find(|b| b.name == waypoint_name && b.namespace == waypoint_namespace)
    else {
        return resources;
    };
    if binding.waypoint_for.eq_ignore_ascii_case("none") {
        // Operator explicitly opted out — narrow to an empty admitted set.
        // Targeted policies go with it: an attachment scope with no admitted
        // destination has nothing to attach to, and carrying it would leave a
        // Gateway/GatewayClass arm live on a waypoint the operator disabled.
        return ServiceWaypointNarrowingResources {
            services: Vec::new(),
            service_entries: Vec::new(),
            destination_rules: Vec::new(),
            workloads: Vec::new(),
            mesh_policies: resources
                .mesh_policies
                .into_iter()
                .filter(|policy| !matches!(policy.scope, PolicyScope::TargetRefs { .. }))
                .collect(),
        };
    }

    let bound: BTreeSet<(String, String)> = binding
        .services
        .iter()
        .map(|s| (s.namespace.clone(), s.name.clone()))
        .collect();
    // Retain bound Services plus any ReferenceGrant-authorized cross-namespace
    // target Services of carried routes (issue #7501). Cross-namespace targets
    // stay out of `bound` and `admitted_workloads`: their workloads enter only
    // as grant-only `cross_namespace_destination_workloads` below, never
    // widening `service_waypoint_bound_services` or `inbound_relay_destinations`.
    let admitted_services: Vec<MeshService> = resources
        .services
        .into_iter()
        .filter(|s| {
            bound.contains(&(s.namespace.clone(), s.name.clone()))
                || cross_namespace_targets.contains(&(s.namespace.as_str(), s.name.as_str()))
        })
        .collect();
    let bound_services_only: Vec<MeshService> = admitted_services
        .iter()
        .filter(|s| bound.contains(&(s.namespace.clone(), s.name.clone())))
        .cloned()
        .collect();
    let admitted_hosts = admitted_service_hosts(&bound_services_only, cluster_domain);
    let admitted_destination_rules: Vec<MeshDestinationRule> = resources
        .destination_rules
        .into_iter()
        .filter(|dr| {
            // DR is admitted only when it names an admitted Service, through
            // the one DestinationRule host matcher (exact alias or wildcard,
            // issue #7395), from a namespace on that Service's lookup path.
            destination_rule_matches_admitted_service(
                dr,
                waypoint_namespace,
                root_namespace,
                cluster_domain,
                &admitted_services,
            ) || route_destination_hosts.iter().any(|host| {
                // A rule naming an external destination of a carried route
                // (issue #7500), through the one DestinationRule host
                // matcher. Export visibility and lookup tiers were already
                // applied by `admit_destination_rules`, and
                // `apply_destination_rules` re-derives the tier per host.
                super::destination_rule_host_specificity(&dr.host, &dr.namespace, host).is_some()
            })
        })
        .collect();
    let admitted_service_entries: Vec<ServiceEntry> = resources
        .service_entries
        .into_iter()
        .filter(|se| {
            // ServiceEntry hosts can be arbitrary; admit only canonical
            // aliases for bound Services. External-looking hosts that happen
            // to start with `{service}.{namespace}.` are unrelated.
            se.hosts.iter().any(|h| {
                let h = h.trim_end_matches('.');
                host_matches_admitted_service(h, &admitted_hosts)
                    || service_entry_host_covers_route_destination(h, route_destination_hosts)
            })
        })
        .collect();
    let admitted_workloads: Vec<Workload> = resources
        .workloads
        .into_iter()
        .filter(|w| {
            // Admit only workloads attached to a BOUND Service by exact
            // `(attached service namespace, service name, SPIFFE id)` triple
            // (or `(attached service namespace, SPIFFE id)` when a workload
            // carries no explicit `service_name` metadata). Matching on SPIFFE
            // id alone would let a workload attached to a grant-only Service
            // that shares a bound workload's ServiceAccount survive into the
            // ordinary routing view.
            let spiffe = &w.spiffe_id;
            let attached_ns = w.attached_service_namespace();
            bound_services_only.iter().any(|svc| {
                svc.namespace == attached_ns
                    && (w.service_name.is_empty() || svc.name == w.service_name)
                    && svc.workloads.iter().any(|wref| &wref.spiffe_id == spiffe)
            })
        })
        .collect();
    ServiceWaypointNarrowingResources {
        services: admitted_services,
        service_entries: admitted_service_entries,
        destination_rules: admitted_destination_rules,
        workloads: admitted_workloads,
        mesh_policies: resources
            .mesh_policies
            .into_iter()
            .filter(|policy| {
                match &policy.scope {
                    // OR admission over the attachment list. The non-matching
                    // arms are deliberately NOT pruned (the slice must stay a
                    // faithful copy of the operator's policy), so every runtime
                    // consumer re-checks the exact attachment — see
                    // `PolicyScopeCache::policy_applies_for_destination`.
                    PolicyScope::TargetRefs { attachments } => {
                        let waypoint = WaypointAttachment {
                            namespace: waypoint_namespace,
                            name: Some(waypoint_name),
                            gateway_class: binding.gateway_class_name.as_deref(),
                        };
                        // A binding without a class cannot judge a
                        // GatewayClass arm: keep an enforcing one, which
                        // `MeshAuthz::new` refuses until the class is recorded.
                        (binding.gateway_class_name.is_none()
                            && enforces_on_a_waypoint_gateway_class(policy))
                            || attachments.iter().any(|attachment| {
                                waypoint.matches(attachment)
                                    || bound.iter().any(|(ns, svc)| {
                                        policy_target_attachment_applies_to_service(
                                            attachment, ns, svc,
                                        )
                                    })
                            })
                    }
                    // Selector / namespace / mesh-wide policies stay; Istio
                    // ambient ignores selector policies at waypoints, but
                    // Ferrum continues to evaluate them for Sidecar-parity
                    // source scoping already applied above.
                    _ => true,
                }
            })
            .collect(),
    }
}

/// Whether ServiceEntry host `entry_host` (exact, or a `*.suffix` wildcard)
/// declares one of a carried route's destination hosts (issue #7500).
fn service_entry_host_covers_route_destination(
    entry_host: &str,
    route_destination_hosts: &BTreeSet<String>,
) -> bool {
    let entry_host = canonical_destination_rule_host(entry_host);
    if route_destination_hosts.contains(&entry_host) {
        return true;
    }
    match entry_host.strip_prefix("*.") {
        Some(suffix) if !suffix.is_empty() => route_destination_hosts.iter().any(|host| {
            host.len() > suffix.len() + 1
                && host.ends_with(suffix)
                && host.as_bytes()[host.len() - suffix.len() - 1] == b'.'
        }),
        _ => false,
    }
}

fn admitted_service_hosts(services: &[MeshService], cluster_domain: &str) -> BTreeSet<String> {
    let cluster_domain = cluster_domain.trim().trim_end_matches('.');
    let mut hosts = BTreeSet::new();
    for service in services {
        hosts.insert(format!("{}.{}", service.name, service.namespace));
        hosts.insert(format!("{}.{}.svc", service.name, service.namespace));
        if !cluster_domain.is_empty() {
            hosts.insert(format!(
                "{}.{}.svc.{}",
                service.name, service.namespace, cluster_domain
            ));
        }
    }
    hosts
}

/// Whether a DestinationRule governs a Service this service waypoint is bound
/// to: it names one of the Service's dotted aliases (`<svc>.<ns>`,
/// `<svc>.<ns>.svc`, the FQDN) through the ONE DestinationRule host matcher,
/// [`super::destination_rule_host_specificity`] (exact, Service alias, or
/// wildcard, issue #7395), AND its namespace is on that Service's Istio
/// lookup path from the waypoint's client position, re-derived from the
/// MATCHED Service: the waypoint's own namespace (client tier), the matched
/// Service's namespace (service tier), or the configured
/// `istio_root_namespace` (root tier, issue #2469 — omitting it dropped the
/// mesh-wide default entirely). A short host resolves in the rule's own
/// namespace, so it can only name a Service there. Export visibility and
/// cross-tier precedence have already been resolved by
/// `admit_destination_rules` and are re-applied per destination host by
/// `apply_destination_rules`; this pass only re-checks ownership against the
/// waypoint's narrowed service set.
fn destination_rule_matches_admitted_service(
    dr: &MeshDestinationRule,
    waypoint_namespace: &str,
    root_namespace: &str,
    cluster_domain: &str,
    admitted_services: &[MeshService],
) -> bool {
    let root_namespace = root_namespace.trim();
    let rule_namespace = dr.namespace.trim();
    admitted_services.iter().any(|service| {
        let names_service = service_host_aliases(&service.name, &service.namespace, cluster_domain)
            .iter()
            // The dotless short alias would match a short host declared in
            // ANY namespace; the dotted aliases carry the namespace.
            .filter(|alias| alias.contains('.'))
            .any(|alias| {
                super::destination_rule_host_specificity(&dr.host, &dr.namespace, alias).is_some()
            });
        names_service
            && (rule_namespace == service.namespace.trim()
                || rule_namespace == waypoint_namespace.trim()
                || (!root_namespace.is_empty() && rule_namespace == root_namespace))
    })
}

fn host_matches_admitted_service(host: &str, admitted_hosts: &BTreeSet<String>) -> bool {
    admitted_hosts.contains(host.trim_end_matches('.'))
}

/// Filter `workloads` down to identities referenced by admitted services.
///
/// The local workload running this sidecar is usually not in any admitted
/// service's `workloads[]` and can therefore be removed from `slice.workloads`.
/// Consumers that need the local identity must read `MeshSlice::workload_spiffe_id`
/// or use `inferred_workload_labels_for_request`, which runs before narrowing.
///
/// Inbound mTLS peer validation uses `slice.trust_bundles`, and HBONE
/// `source.principal` baggage uses peer-cert trust-domain matching plus
/// `FERRUM_MESH_TRUST_DOMAIN_ALIASES`, so neither depends on this list.
fn narrow_workload_identities(
    workloads: Vec<Workload>,
    admitted_services: &[MeshService],
    request: &MeshSliceRequest,
) -> Vec<Workload> {
    let any_reachable = admitted_services
        .iter()
        .any(|service| !service.workloads.is_empty());
    if !admitted_services.is_empty() && !any_reachable {
        warn!(
            node_id = %sanitize_startup_cause(
                format!("{:?}", (request.node_id.as_str()).to_string()),
                &[]
            ),
            namespace = %sanitize_startup_cause(
                format!("{:?}", (request.namespace.as_str()).to_string()),
                &[]
            ),
            workload_spiffe_id = %sanitize_startup_cause(
                format!("{:?}", (request.workload_spiffe_id.as_deref().unwrap_or("")).to_string()),
                &[]
            ),
            admitted_services = admitted_services.len(),
            "Sidecar workload identity narrowing found no reachable identities; admitted MeshService.workloads lists are empty"
        );
    } else if admitted_services.is_empty() {
        debug!(
            node_id = %sanitize_startup_cause(format!("{:?}", request.node_id.as_str()), &[]),
            namespace = %sanitize_startup_cause(format!("{:?}", request.namespace.as_str()), &[]),
            workload_spiffe_id = %sanitize_startup_cause(
                format!("{:?}", request.workload_spiffe_id.as_deref().unwrap_or("")),
                &[]
            ),
            "Sidecar workload identity narrowing found no admitted services; slice workloads will be empty"
        );
    }
    retain_admitted_service_workloads(workloads, admitted_services)
}

/// The workloads Sidecar identity narrowing keeps: those an admitted service
/// lists in its `workloads[]`. Shared by the live slice
/// ([`narrow_workload_identities`]) and the egress-scope diagnostics, so the
/// two cannot disagree about which workload addresses are reachable
/// (issue #7841).
fn retain_admitted_service_workloads(
    workloads: Vec<Workload>,
    admitted_services: &[MeshService],
) -> Vec<Workload> {
    let backs_admitted_service = admitted_service_workload_filter(admitted_services);
    workloads
        .into_iter()
        .filter(|workload| backs_admitted_service(workload))
        .collect()
}

/// Whether a workload is one an admitted service lists in its `workloads[]`
/// and is attached to (by attached Service namespace and name).
fn admitted_service_workload_filter<'a>(
    admitted_services: impl IntoIterator<Item = &'a MeshService>,
) -> impl Fn(&Workload) -> bool + 'a {
    let reachable_workloads: HashSet<(&str, &str, &SpiffeId)> = admitted_services
        .into_iter()
        .flat_map(|service| {
            service.workloads.iter().map(move |workload| {
                (
                    service.namespace.as_str(),
                    service.name.as_str(),
                    &workload.spiffe_id,
                )
            })
        })
        .collect();
    move |workload: &Workload| {
        reachable_workloads.contains(&(
            workload.attached_service_namespace(),
            workload.service_name.as_str(),
            &workload.spiffe_id,
        ))
    }
}

/// Add the workloads backing each Sidecar-egress-admitted Service of another
/// namespace (issue #7859).
///
/// The ordinary workload view is the subscription namespace's own, but Sidecar
/// egress admits Services in other namespaces (`*/*`, `ns/*`, `ns/host`), and
/// the data plane builds an outbound route for a Service port only from
/// `MeshSlice.workloads`. Without the admitted Service's workloads every
/// request to it was answered 404 by the capture listener. Added are exactly
/// the inventory workloads an admitted Service lists in its `workloads[]` and
/// that are attached to it, and only those living in that Service's own
/// namespace: a `WorkloadEntry` attached from a third namespace is not
/// imported. The inventory is the control plane's already narrowed view
/// (`filter_mesh_config_to_request` keeps only the namespaces the Sidecar
/// egress names, within the CP scope), and the admitted Services already carry
/// these workloads' identities, so nothing the Sidecar does not admit becomes
/// visible. Workloads `in_view` already holds are never duplicated. They are
/// ordinary routing records, unlike the grant-only records #7499 adds for
/// authorized cross-namespace VirtualService destinations.
///
/// A workload carrying the subscriber's own SPIFFE identity is never imported
/// (a native or file config may reuse one identity across namespaces): the
/// data plane finds its own replicas in `workloads` by that identity (source
/// locality and labels), so an imported record with it would pose as one.
fn with_egress_admitted_foreign_workloads<'a>(
    mut workloads: Vec<Workload>,
    inventory: &[Workload],
    admitted_services: impl IntoIterator<Item = &'a MeshService>,
    in_view: impl Fn(&Workload) -> bool,
    subscriber_identity: Option<&str>,
) -> Vec<Workload> {
    let backs_admitted_service = admitted_service_workload_filter(admitted_services);
    workloads.extend(
        inventory
            .iter()
            .filter(|workload| {
                !in_view(workload)
                    && subscriber_identity != Some(workload.spiffe_id.as_str())
                    && workload.namespace == workload.attached_service_namespace()
                    && backs_admitted_service(workload)
            })
            .cloned(),
    );
    workloads
}

fn inferred_workload_label_sets_for_request(
    workloads: &[Workload],
    request: &MeshSliceRequest,
) -> Vec<BTreeMap<String, String>> {
    let Some(spiffe_id) = request.workload_spiffe_id.as_deref() else {
        return Vec::new();
    };
    let matches: Vec<BTreeMap<String, String>> = workloads
        .iter()
        .filter(|workload| workload.spiffe_id.as_str() == spiffe_id)
        .map(|workload| labels_to_btree(&workload.selector.labels))
        .collect();
    if matches.len() > 1 {
        warn!(
            node_id = %sanitize_startup_cause(format!("{:?}", request.node_id.to_string()), &[]),
            namespace = %sanitize_startup_cause(
                format!("{:?}", request.namespace.to_string()),
                &[]
            ),
            workload_spiffe_id = %sanitize_startup_cause(
                format!("{:?}", spiffe_id.to_string()),
                &[]
            ),
            matched_workloads = matches.len(),
            "Mesh slice request matched multiple workloads with the same SPIFFE ID; explicit workload labels are required for deterministic selector scoping"
        );
    }
    matches
}

/// Whether the candidate label sets for a shared SPIFFE actually diverge, so
/// that their intersection ([`inferred_workload_labels_for_request`]) loses
/// information and cannot be trusted as the workload's authoritative labels.
///
/// Returns `false` for zero/one candidate and for the common replica case where
/// every matching `Workload` carries the SAME labels: there the intersection
/// equals each set and is authoritative. Only genuinely divergent sets (where a
/// selector policy may match one candidate but not another) make the labels
/// ambiguous and require a label-holding consumer to re-filter the superset.
fn candidate_label_sets_diverge(candidate_label_sets: &[BTreeMap<String, String>]) -> bool {
    let mut iter = candidate_label_sets.iter();
    let Some(first) = iter.next() else {
        return false;
    };
    iter.any(|labels| labels != first)
}

fn inferred_workload_labels_for_request(
    candidate_label_sets: &[BTreeMap<String, String>],
) -> BTreeMap<String, String> {
    let Some(first) = candidate_label_sets.first() else {
        return BTreeMap::new();
    };
    let mut common_labels = first.clone();
    for labels in candidate_label_sets.iter().skip(1) {
        common_labels
            .retain(|key, value| labels.get(key).is_some_and(|candidate| candidate == value));
    }
    common_labels
}

fn normalize_known_destination_host(value: &str) -> Option<String> {
    let value = value.trim().trim_matches('.').to_ascii_lowercase();
    if value.is_empty() {
        return None;
    }
    if value.starts_with('[') {
        if value.ends_with(']')
            && let Ok(IpAddr::V6(addr)) = value[1..value.len() - 1].parse::<IpAddr>()
        {
            return Some(format!("[{addr}]"));
        }
        return Some(value);
    }
    if let Ok(IpAddr::V6(addr)) = value.parse::<IpAddr>() {
        return Some(format!("[{addr}]"));
    }
    Some(value)
}

/// Slice resource a known destination came from, for the skip warning.
/// `collection` + `index` form a fixed schema path; `namespace` / `name` are
/// document values and are only emitted through
/// [`diagnostic_resource_identity`].
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct KnownDestinationSource<'a> {
    kind: &'static str,
    collection: &'static str,
    index: usize,
    namespace: &'a str,
    name: &'a str,
}

/// Emit a resource namespace/name only when it is a DNS-1123 subdomain
/// (lowercase alphanumerics, `-`, `.`; at most 253 bytes), which cannot carry
/// userinfo, URLs, quotes, or control characters. Anything else is withheld
/// through the startup diagnostic sanitizer.
fn diagnostic_resource_identity(value: &str) -> String {
    let is_dns1123_subdomain = !value.is_empty()
        && value.len() <= 253
        && value.split('.').all(|component| {
            let bytes = component.as_bytes();
            let alnum = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
            !bytes.is_empty()
                && alnum(bytes[0])
                && alnum(bytes[bytes.len() - 1])
                && bytes.iter().all(|b| alnum(*b) || *b == b'-')
        });
    if is_dns1123_subdomain {
        value.to_string()
    } else {
        sanitize_startup_cause(format!("{:?}", value.to_string()), &[])
    }
}

/// Resources already warned about within one registry build.
type KnownDestinationWarned<'a> = HashSet<KnownDestinationSource<'a>>;

fn insert_known_destination<'a>(
    entries: &mut HashSet<String>,
    warned: &mut KnownDestinationWarned<'a>,
    source: KnownDestinationSource<'a>,
    member: Option<(&'static str, usize)>,
    host: &str,
    ports: impl Iterator<Item = u16>,
) {
    let mut skipped = 0usize;
    let mut first_error: Option<&'static str> = None;
    let mut admit =
        |entry: String| match crate::plugins::mesh::outbound_registry::validate_registry_entry(
            &entry,
        ) {
            Ok(()) => {
                entries.insert(entry);
            }
            Err(error) => {
                skipped += 1;
                if first_error.is_none() {
                    first_error = Some(error);
                }
            }
        };
    admit(host.to_string());
    let mut inserted_port = false;
    for port in ports {
        inserted_port = true;
        admit(format!("{host}:{port}"));
    }
    if !inserted_port {
        admit(format!("{host}:*"));
    }
    // One line per resource per registry build (its first offending member),
    // not per derived form. The dropped destination stays denied
    // (REGISTRY_ONLY fails closed for it). The rejected value itself is never
    // logged: it failed the hostname grammar, so it may be a pasted URL with
    // userinfo credentials. Only the fixed schema path with ordinals, the
    // fixed grammar reason, and grammar-checked resource identities appear.
    if let Some(error) = first_error
        && warned.insert(source)
    {
        let mut resource = format!("{}[{}]", source.collection, source.index);
        if let Some((field, index)) = member {
            resource.push_str(&format!(".{field}[{index}]"));
        }
        warn!(
            resource_kind = source.kind,
            resource = %resource,
            resource_namespace = %diagnostic_resource_identity(source.namespace),
            resource_name = %diagnostic_resource_identity(source.name),
            skipped_entries = skipped,
            error,
            "Mesh REGISTRY_ONLY: skipping destination outside the outbound registry grammar; \
             it stays denied"
        );
    }
}

/// The egress-narrowed resources the slice build already admitted for the
/// same Sidecar, reused by the scope snapshot instead of a second pass.
struct AdmittedEgressScope<'a> {
    services: &'a [MeshService],
    service_entries: &'a [ServiceEntry],
    destination_rules: &'a [MeshDestinationRule],
}

struct EgressScopeBuildContext<'a> {
    mesh: &'a MeshConfig,
    sidecar: &'a SidecarEgressScopes<'a>,
    /// `Some` when `sidecar` is the slice's applied Sidecar (not dry-run):
    /// the snapshot then reports the slice's own admitted set verbatim.
    admitted: Option<AdmittedEgressScope<'a>>,
    workload_namespace: &'a str,
    cluster_domain: &'a str,
    mesh_service_identities: &'a BTreeSet<(String, String)>,
    service_entry_hosts: &'a BTreeMap<String, ServiceEntryHostOwner>,
    sidecar_enforced: bool,
    dry_run: bool,
    /// Whether the slice narrows workload identities to the admitted
    /// services (`FERRUM_MESH_SIDECAR_IDENTITY_NARROWING`). Under dry-run it
    /// previews the narrowing enforcement would apply.
    identity_narrowing: bool,
    /// Whether the slice carries the workloads of admitted Services in other
    /// namespaces (issue #7859). Under dry-run it previews that import.
    import_egress_admitted_workloads: bool,
    /// The subscriber's own SPIFFE identity, which the import never carries.
    subscriber_identity: Option<&'a str>,
}

fn build_sidecar_egress_scope_snapshot(
    ctx: EgressScopeBuildContext<'_>,
) -> MeshEgressScopeSnapshot {
    let EgressScopeBuildContext {
        mesh,
        sidecar,
        admitted,
        workload_namespace,
        cluster_domain,
        mesh_service_identities,
        service_entry_hosts,
        sidecar_enforced,
        dry_run,
        identity_narrowing,
        import_egress_admitted_workloads,
        subscriber_identity,
    } = ctx;
    let (scoped_services, scoped_service_entries, scoped_destination_rules) = match admitted {
        Some(admitted) => (
            admitted.services.to_vec(),
            admitted.service_entries.to_vec(),
            admitted.destination_rules.to_vec(),
        ),
        None => {
            let services: Vec<MeshService> = mesh
                .services
                .iter()
                .filter_map(|service| sidecar.narrow_service(service, cluster_domain))
                .collect();
            let service_entries: Vec<ServiceEntry> = mesh
                .service_entries
                .iter()
                .filter(|entry| service_entry_applies_to_workload(entry, workload_namespace))
                .flat_map(|entry| {
                    let mut resolved = entry.clone();
                    crate::modes::mesh::config::resolve_service_entry_workload_selector_from_workloads(
                        &mut resolved,
                        &mesh.workloads,
                    );
                    sidecar.narrow_service_entry(&resolved)
                })
                .collect();
            // The operator-facing egress-scope snapshot must report the SAME
            // admitted set the live slice serves, so it runs the one shared
            // admission pass (`exportTo` visibility → lookup tier → egress
            // scope → tier resolution) rather than its own copy of the
            // namespace rule (issues #2465, #2469).
            let destination_rule_scope = DestinationRuleScope {
                client_namespace: workload_namespace,
                root_namespace: mesh.istio_root_namespace.as_str(),
                cluster_domain,
                mesh_service_identities,
                service_entry_hosts,
                // The operator egress-scope snapshot narrows registry
                // destinations only; it carries no route upstreams.
                carried_destination_hosts: &[],
            };
            let destination_rules: Vec<MeshDestinationRule> = admit_destination_rules(
                mesh.destination_rules.iter(),
                &destination_rule_scope,
                |_dr, resource_namespace, host_candidates| {
                    let host_refs: Vec<&str> = host_candidates.iter().map(String::as_str).collect();
                    sidecar.includes_service(resource_namespace, &host_refs, None)
                },
            );
            (services, service_entries, destination_rules)
        }
    };
    let scoped_workloads: Vec<Workload> = mesh
        .workloads
        .iter()
        .filter(|workload| workload.namespace == workload_namespace)
        .cloned()
        .collect();
    // The live registry is built after identity narrowing removed the
    // workloads of services the Sidecar does not admit; report the same
    // reachable addresses (issue #7841).
    let scoped_workloads = if identity_narrowing {
        retain_admitted_service_workloads(scoped_workloads, &scoped_services)
    } else {
        scoped_workloads
    };
    // The live slice also carries the workloads of admitted Services in other
    // namespaces (issue #7859); report their addresses too.
    let scoped_workloads = if import_egress_admitted_workloads {
        with_egress_admitted_foreign_workloads(
            scoped_workloads,
            &mesh.workloads,
            &scoped_services,
            |workload| workload.namespace == workload_namespace,
            subscriber_identity,
        )
    } else {
        scoped_workloads
    };

    let baseline_local_services = mesh
        .services
        .iter()
        .filter(|service| service.namespace == workload_namespace)
        .count();
    let admitted_local_services = scoped_services
        .iter()
        .filter(|service| service.namespace == workload_namespace)
        .count();
    let baseline_local_destination_rules = mesh
        .destination_rules
        .iter()
        .filter(|dr| dr.namespace == workload_namespace)
        .count();
    let admitted_local_destination_rules = scoped_destination_rules
        .iter()
        .filter(|dr| dr.namespace == workload_namespace)
        .count();
    let destination_rule_resources: Vec<MeshEgressScopeResource> = scoped_destination_rules
        .iter()
        .map(destination_rule_scope_resource)
        .collect();
    let service_resources: Vec<MeshEgressScopeResource> = scoped_services
        .iter()
        .map(|service| mesh_service_scope_resource(service, cluster_domain))
        .collect();
    let service_entry_resources: Vec<MeshEgressScopeResource> = scoped_service_entries
        .iter()
        .map(service_entry_scope_resource)
        .collect();
    let scope_slice = MeshSlice {
        namespace: workload_namespace.to_string(),
        workloads: scoped_workloads,
        services: scoped_services,
        service_entries: scoped_service_entries,
        destination_rules: scoped_destination_rules,
        outbound_traffic_policy: mesh.outbound_traffic_policy,
        ..MeshSlice::default()
    };

    MeshEgressScopeSnapshot {
        sidecar_enforced,
        dry_run,
        sidecar_applied: sidecar_enforced && !dry_run,
        sidecar_admitted_services: admitted_local_services,
        sidecar_denied_services: baseline_local_services.saturating_sub(admitted_local_services),
        sidecar_admitted_destination_rules: admitted_local_destination_rules,
        sidecar_denied_destination_rules: baseline_local_destination_rules
            .saturating_sub(admitted_local_destination_rules),
        destination_rules: destination_rule_resources,
        services: service_resources,
        service_entries: service_entry_resources,
        known_destinations: scope_slice.build_known_destinations(cluster_domain),
    }
}

fn destination_rule_scope_resource(rule: &MeshDestinationRule) -> MeshEgressScopeResource {
    MeshEgressScopeResource {
        namespace: rule.namespace.clone(),
        name: rule.name.clone(),
        hosts: vec![rule.host.clone()],
        ports: Vec::new(),
    }
}

fn mesh_service_scope_resource(
    service: &MeshService,
    cluster_domain: &str,
) -> MeshEgressScopeResource {
    let mut hosts = mesh_service_host_candidates(service, cluster_domain);
    hosts.sort();
    hosts.dedup();
    let mut ports: Vec<u16> = service.ports.iter().map(|port| port.port).collect();
    ports.sort_unstable();
    ports.dedup();
    MeshEgressScopeResource {
        namespace: service.namespace.clone(),
        name: service.name.clone(),
        hosts,
        ports,
    }
}

fn service_entry_scope_resource(entry: &ServiceEntry) -> MeshEgressScopeResource {
    let mut hosts = entry.hosts.clone();
    hosts.sort();
    hosts.dedup();
    let mut ports: Vec<u16> = entry.ports.iter().map(|port| port.port).collect();
    ports.sort_unstable();
    ports.dedup();
    MeshEgressScopeResource {
        namespace: entry.namespace.clone(),
        name: entry.name.clone(),
        hosts,
        ports,
    }
}

/// The `(namespace, name)` inventory a two-label policy host is confirmed
/// against. `pub(crate)` because the data-plane materialization tier pass builds
/// the same index from its slice's `services` — see [`destination_host_owner`].
pub(crate) fn mesh_service_identities(services: &[MeshService]) -> BTreeSet<(String, String)> {
    let mut identities = BTreeSet::new();
    for service in services {
        let namespace = service
            .namespace
            .trim()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        let name = service
            .name
            .trim()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if !namespace.is_empty() && !name.is_empty() {
            identities.insert((namespace, name));
        }
    }
    identities
}

/// Which namespace owns an external host declared by a visible ServiceEntry.
///
/// A ServiceEntry host has no Kubernetes `name.namespace` structure to read a
/// namespace out of, so the DECLARING ServiceEntry is the only evidence of who
/// owns it — and that ownership is what makes it the Istio service tier for
/// DestinationRule lookup (issue #2469). Carrying the host without the owner
/// (the pre-repair `BTreeSet<String>`) forced every rule for such a host to
/// fall back to its OWN declaring namespace, which let a rule from an
/// unrelated namespace nominate itself as the service tier for a host it does
/// not own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ServiceEntryHostOwner {
    /// Exactly one namespace declares this host across every visible
    /// ServiceEntry.
    Owned(String),
    /// Two or more namespaces declare it. There is no single owner, so the
    /// service tier is refused outright for this host — see
    /// [`PolicyHostScope`].
    Ambiguous,
}

/// Index the hosts of every ServiceEntry visible to this workload by their
/// owning (declaring) namespace. Narrowing only; the ownership rules live in
/// [`index_service_entry_host_owners`].
fn visible_service_entry_hosts(
    mesh: &MeshConfig,
    workload_namespace: &str,
) -> BTreeMap<String, ServiceEntryHostOwner> {
    let visible: Vec<&ServiceEntry> = mesh
        .service_entries
        .iter()
        .filter(|entry| service_entry_applies_to_workload(entry, workload_namespace))
        .collect();
    index_service_entry_host_owners(visible)
}

/// Index an ALREADY-VISIBLE set of ServiceEntries by the namespace that
/// declares each host.
///
/// Duplicate declarations WITHIN one namespace are still a single owner —
/// Istio merges those. Duplicates ACROSS namespaces are
/// [`Ambiguous`](ServiceEntryHostOwner::Ambiguous): picking either owner would
/// hand one of two mutually untrusting namespaces a policy tier over the
/// other's clients, and picking by iteration order would make the winner
/// depend on resource spelling — the exact defect #2469 exists to remove.
///
/// Split out from [`visible_service_entry_hosts`] so the data-plane
/// materialization pass — which consumes `MeshSlice.service_entries`, a set the
/// control plane already narrowed by `exportTo` — reuses these exact ownership
/// semantics instead of reimplementing them. CP and DP must agree on who owns
/// an external host by construction, not by two parallel implementations.
pub(crate) fn index_service_entry_host_owners<'a>(
    service_entries: impl IntoIterator<Item = &'a ServiceEntry>,
) -> BTreeMap<String, ServiceEntryHostOwner> {
    let mut hosts: BTreeMap<String, ServiceEntryHostOwner> = BTreeMap::new();
    for entry in service_entries {
        let owner = entry
            .namespace
            .trim()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        for host in &entry.hosts {
            let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
            if host.is_empty() {
                continue;
            }
            // A ServiceEntry with no declaring namespace cannot vouch for an
            // owner, so it poisons the host rather than claiming it.
            if owner.is_empty() {
                hosts.insert(host, ServiceEntryHostOwner::Ambiguous);
                continue;
            }
            match hosts.entry(host) {
                std::collections::btree_map::Entry::Vacant(slot) => {
                    slot.insert(ServiceEntryHostOwner::Owned(owner.clone()));
                }
                std::collections::btree_map::Entry::Occupied(mut slot) => {
                    let same_owner = matches!(
                        slot.get(),
                        ServiceEntryHostOwner::Owned(existing) if *existing == owner
                    );
                    if !same_owner {
                        slot.insert(ServiceEntryHostOwner::Ambiguous);
                    }
                }
            }
        }
    }
    hosts
}

/// The namespace that OWNS `host`, per a ServiceEntry-host ownership index —
/// the LAST-resort arm of [`destination_host_owner`], reached only after
/// `.svc`-qualified syntax and the service inventory have both declined, so a
/// ServiceEntry can never claim a Kubernetes host by declaring the same string.
///
/// `None` for a host no visible ServiceEntry declares and for a contested one
/// ([`Ambiguous`](ServiceEntryHostOwner::Ambiguous)): with no single owner the
/// service tier is REFUSED for that host, never guessed. Host normalization
/// lives here so every caller keys the index the same way — the index is built
/// from trimmed, lowercased hosts, while callers hold anything from a rule's
/// declared host to an upstream target's host.
fn service_entry_host_owner<'a>(
    service_entry_hosts: &'a BTreeMap<String, ServiceEntryHostOwner>,
    host: &str,
) -> Option<&'a str> {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    match service_entry_hosts.get(&host) {
        Some(ServiceEntryHostOwner::Owned(namespace)) => Some(namespace.as_str()),
        Some(ServiceEntryHostOwner::Ambiguous) | None => None,
    }
}

fn mesh_service_host_candidates(service: &MeshService, cluster_domain: &str) -> Vec<String> {
    service_host_aliases(&service.name, &service.namespace, cluster_domain)
}

fn serialize_virtual_service_l4_proxies<'a>(
    proxies: impl IntoIterator<Item = &'a Proxy>,
) -> Vec<serde_json::Value> {
    proxies
        .into_iter()
        .filter_map(|proxy| match serde_json::to_value(proxy) {
            Ok(value) => Some(value),
            Err(error) => {
                warn!(
                    proxy_id = %sanitize_startup_cause(format!("{:?}", proxy.id.to_string()), &[]),
                    error = %sanitize_startup_cause(&error, &[]),
                    "Failed to serialize a VirtualService L4 proxy into the mesh slice; \
                     dropping the route fail-closed"
                );
                None
            }
        })
        .collect()
}

fn serialize_virtual_service_l4_upstreams<'a>(
    upstreams: impl IntoIterator<Item = &'a crate::config::types::Upstream>,
) -> Vec<serde_json::Value> {
    upstreams
        .into_iter()
        .filter_map(|upstream| match serde_json::to_value(upstream) {
            Ok(value) => Some(value),
            Err(error) => {
                warn!(
                    upstream_id = %sanitize_startup_cause(
                        format!("{:?}", upstream.id.to_string()),
                        &[]
                    ),
                    error = %sanitize_startup_cause(&error, &[]),
                    "Failed to serialize a VirtualService L4 upstream into the mesh slice; \
                     dropping the upstream fail-closed"
                );
                None
            }
        })
        .collect()
}

/// Upstream id prefix of a VirtualService HTTP weighted-split upstream.
pub(crate) const VIRTUAL_SERVICE_HTTP_ROUTE_UPSTREAM_ID_PREFIX: &str = "istio-vs-upstream-";

/// The upstream ids a `mesh_route_dispatch` plugin config names: its rules'
/// destinations, and each `weighted_splits` entry with its legs (issue #7387).
pub(crate) fn mesh_route_dispatch_rule_upstream_ids(config: &serde_json::Value) -> Vec<&str> {
    let rules = config
        .get("rules")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|rule| {
            rule.get("destination")
                .and_then(|destination| destination.get("upstream_id"))
                .and_then(serde_json::Value::as_str)
        });
    let splits = config
        .get("weighted_splits")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
        .flat_map(|split| {
            split
                .get("upstream_id")
                .and_then(serde_json::Value::as_str)
                .into_iter()
                .chain(
                    split
                        .get("legs")
                        .and_then(serde_json::Value::as_array)
                        .into_iter()
                        .flatten()
                        .filter_map(|leg| {
                            leg.get("upstream_id").and_then(serde_json::Value::as_str)
                        }),
                )
        });
    rules.chain(splits).collect()
}

/// Project the VirtualService HTTP routes a NodeWaypoint (issue #7233) or a
/// Sidecar (issue #7423) serves. Both topologies receive the same route set;
/// each data plane rebinds it onto its own mesh transport.
///
/// A route rides the slice only when a [`MeshConfig::virtual_service_http_routes`]
/// binding lists it, the binding lives in a namespace this subscription sees
/// (the same visibility as `services`), and its `exportTo` admits the
/// subscription namespace. Each route carries exactly the plugin configs it is
/// associated with (all owned by that proxy) and the weighted-split upstreams
/// it and its `mesh_route_dispatch` rules name. A route that is not
/// self-contained — an association or upstream that is missing, shared, or
/// not translator-owned — or one with a destination the applicable Sidecar
/// egress scope does not admit is dropped, fail-closed, leaving plain Service
/// routing for that host where it already exists.
///
/// `binding_admitted` decides which [`MeshConfig::virtual_service_http_routes`]
/// bindings this subscriber sees at all, and `route_admitted` which of a
/// binding's route proxies it serves (ServiceWaypoint host and owner
/// admission, issue #7500; every other topology admits them all).
/// Identify a translator-generated uncovered-port pass-through rule emitted by
/// `gamma.rs::pass_through_rule` (`{ "match": {"port": P}, "destination": {
/// "backend_host": parent_fqdn, "backend_port": P, ... } }` with no other
/// match predicates, filters, faults, or redirects).
fn gamma_parent_passthrough_rule_port(rule: &serde_json::Value, parent_fqdn: &str) -> Option<u16> {
    let obj = rule.as_object()?;
    if obj.len() != 2 || !obj.contains_key("match") || !obj.contains_key("destination") {
        return None;
    }
    let m = obj.get("match")?.as_object()?;
    if m.len() != 1 {
        return None;
    }
    let port = u16::try_from(m.get("port")?.as_u64()?).ok()?;
    let dest = obj.get("destination")?.as_object()?;
    if dest.get("upstream_id").is_some() {
        return None;
    }
    let host = dest.get("backend_host")?.as_str()?;
    let dest_port = u16::try_from(dest.get("backend_port")?.as_u64()?).ok()?;
    (dest_port == port && host.eq_ignore_ascii_case(parent_fqdn)).then_some(port)
}

/// Whether a GAMMA binding's parent Service AND every attached frontend port
/// covered by its dispatch rules are admitted by `sidecar` (issue #7538).
///
/// Translator-generated uncovered-port pass-through rules are ignored here and
/// withheld per-port during projection so a route attached to port 8080 on a
/// Service exposing both 8080 and 9090 still rides on a Sidecar importing 8080
/// alone.
fn gamma_binding_parent_visible_to_sidecar(
    config: &GatewayConfig,
    mesh: &MeshConfig,
    binding: &MeshVirtualServiceHttpRoutes,
    sidecar: &SidecarEgressScopes,
    cluster_domain: &str,
) -> bool {
    let Some((svc_ns, svc_name)) =
        crate::modes::mesh::config::gamma_binding_service_key(&binding.name)
    else {
        return false;
    };
    let Some(parent_service) = mesh
        .services
        .iter()
        .find(|service| service.namespace == svc_ns && service.name == svc_name)
    else {
        return false;
    };
    let Some(narrowed) = sidecar.narrow_service(parent_service, cluster_domain) else {
        return false;
    };
    let allowed_ports: BTreeSet<u16> = narrowed.ports.iter().map(|p| p.port).collect();
    if allowed_ports.is_empty() {
        return false;
    }
    let parent_http_ports: BTreeSet<u16> =
        crate::modes::mesh::service_http_family_ports(parent_service)
            .into_iter()
            .map(|p| p.port)
            .collect();
    if parent_http_ports.is_empty() {
        return false;
    }
    let parent_fqdn = format!("{svc_name}.{svc_ns}.svc.{cluster_domain}");

    let mut attached_ports: BTreeSet<u16> = BTreeSet::new();
    let mut has_unscoped_port_rule = false;
    let mut saw_attached_rules = false;
    for proxy_id in &binding.proxy_ids {
        for plugin in &config.plugin_configs {
            if plugin.namespace != binding.namespace
                || plugin.plugin_name != "mesh_route_dispatch"
                || plugin.proxy_id.as_deref() != Some(proxy_id.as_str())
            {
                continue;
            }
            if let Some(rules) = plugin
                .config
                .get("rules")
                .and_then(serde_json::Value::as_array)
            {
                for rule in rules {
                    if gamma_parent_passthrough_rule_port(rule, &parent_fqdn).is_some() {
                        continue;
                    }
                    saw_attached_rules = true;
                    let rule_port = rule
                        .get("match")
                        .and_then(|m| m.get("port"))
                        .and_then(serde_json::Value::as_u64)
                        .and_then(|p| u16::try_from(p).ok());
                    match rule_port {
                        Some(port) => {
                            attached_ports.insert(port);
                        }
                        None => {
                            has_unscoped_port_rule = true;
                        }
                    }
                }
            }
        }
    }

    if !saw_attached_rules || has_unscoped_port_rule || attached_ports.is_empty() {
        parent_http_ports.is_subset(&allowed_ports)
    } else {
        // When every attached rule is port-scoped, admit the binding as long
        // as at least one attached port is imported by the Sidecar; excluded
        // ports are stripped per rule in `node_waypoint_http_route_set` so
        // adding a route on an excluded port never disables an imported port.
        !attached_ports.is_disjoint(&allowed_ports)
    }
}

struct ConsumerGammaClaim {
    proxy_id: String,
    /// `None` means an unscoped (port-less) consumer rule overrides every HTTP
    /// port of the parent Service per GEP-1294. `Some(ports)` means only those
    /// specific Service ports are overridden by the consumer.
    attached_ports: Option<BTreeSet<u16>>,
}

fn rule_match_port(rule: &serde_json::Value) -> Option<u16> {
    rule.get("match")
        .and_then(|m| m.get("port"))
        .and_then(serde_json::Value::as_u64)
        .and_then(|p| u16::try_from(p).ok())
}

enum ConsumerGammaPortScope {
    AllPorts,
    Ports(BTreeSet<u16>),
    NoAttachedRules,
}

fn consumer_gamma_attached_ports(
    local_set: &MeshHttpRouteSet,
    proxy_id: &str,
    parent_fqdn: &str,
) -> ConsumerGammaPortScope {
    let mut ports = BTreeSet::new();
    for plugin in &local_set.plugin_configs {
        if plugin.get("proxy_id").and_then(serde_json::Value::as_str) != Some(proxy_id)
            || plugin
                .get("plugin_name")
                .and_then(serde_json::Value::as_str)
                != Some("mesh_route_dispatch")
        {
            continue;
        }
        if let Some(rules) = plugin
            .get("config")
            .and_then(|cfg| cfg.get("rules"))
            .and_then(serde_json::Value::as_array)
        {
            for rule in rules {
                if gamma_parent_passthrough_rule_port(rule, parent_fqdn).is_some() {
                    continue;
                }
                match rule_match_port(rule) {
                    Some(port) => {
                        ports.insert(port);
                    }
                    None => return ConsumerGammaPortScope::AllPorts,
                }
            }
        }
    }
    if ports.is_empty() {
        ConsumerGammaPortScope::NoAttachedRules
    } else {
        ConsumerGammaPortScope::Ports(ports)
    }
}

/// Inspect the local consumer GAMMA proxies that ACTUALLY survived Pass 1
/// projection so an unservable consumer GAMMA route never suppresses a valid
/// producer GAMMA route (issue #7538).
fn admitted_local_consumer_gamma_claims(
    local_set: &MeshHttpRouteSet,
    mesh: &MeshConfig,
    namespace: &str,
    cluster_domain: &str,
) -> BTreeMap<(String, String), ConsumerGammaClaim> {
    let mut consumer_gamma_claims = BTreeMap::new();
    let cluster_domain = cluster_domain.trim().trim_matches('.').to_ascii_lowercase();
    let admitted_proxies: HashSet<&str> = local_set
        .proxies
        .iter()
        .filter_map(|value| value.get("id").and_then(serde_json::Value::as_str))
        .collect();
    for binding in &mesh.virtual_service_http_routes {
        if binding.namespace != namespace
            || !virtual_service_http_routes_exported_to_namespace(binding, namespace)
        {
            continue;
        }
        if let Some((svc_ns, svc_name)) =
            crate::modes::mesh::config::gamma_binding_service_key(&binding.name)
            && let Some(proxy_id) = binding
                .proxy_ids
                .iter()
                .find(|id| admitted_proxies.contains(id.as_str()))
            && svc_ns != namespace
        {
            let parent_fqdn = format!("{svc_name}.{svc_ns}.svc.{cluster_domain}");
            let attached_ports =
                match consumer_gamma_attached_ports(local_set, proxy_id, &parent_fqdn) {
                    ConsumerGammaPortScope::AllPorts => None,
                    ConsumerGammaPortScope::Ports(ports) => Some(ports),
                    ConsumerGammaPortScope::NoAttachedRules => continue,
                };
            consumer_gamma_claims.insert(
                (svc_ns.to_string(), svc_name.to_string()),
                ConsumerGammaClaim {
                    proxy_id: proxy_id.clone(),
                    attached_ports,
                },
            );
        }
    }
    consumer_gamma_claims
}

/// Reconcile local consumer GAMMA routes with cross-namespace producer GAMMA
/// routes per GEP-1294 (issue #7538):
///
/// - On a **Sidecar** (`!node_waypoint_capture_scoping`), unscoped consumer
///   routes already suppressed the producer in Pass 2; port-scoped consumer
///   routes override only their attached ports (with per-port 404 barriers)
///   while preserving producer rules on disjoint ports.
/// - On a **NodeWaypoint** (`node_waypoint_capture_scoping`), every consumer
///   attached rule is guarded with `match.source_namespace = consumer_namespace`
///   and terminated with a 404 barrier (scoped to each attached port when
///   port-scoped), followed by producer rules (or plain pass-through rules) so
///   other source namespaces and uncovered ports remain unaffected.
/// - Before consuming a standalone producer, checks combined data-plane limits
///   (`MAX_WEIGHTED_SPLITS` and `MAX_NODE_WAYPOINT_ROUTE_BRANCHES` for BOTH
///   weighted splits and direct backends) and cross-namespace target budget.
#[allow(clippy::too_many_arguments)]
fn reconcile_consumer_and_producer_gamma_routes(
    local_set: &mut MeshHttpRouteSet,
    producer_set: &mut MeshHttpRouteSet,
    mesh: &MeshConfig,
    admitted_destination_rules: &[MeshDestinationRule],
    consumer_namespace: &str,
    cluster_domain: &str,
    node_waypoint_capture_scoping: bool,
    consumer_gamma_claims: &BTreeMap<(String, String), ConsumerGammaClaim>,
    cross_namespace_target_visible: &dyn Fn(&str, &str, u16) -> bool,
) {
    // Map producer GAMMA proxies in `producer_set` by `(service_namespace, service_name)`.
    let mut producer_proxy_by_service: HashMap<(String, String), String> = HashMap::new();
    let producer_proxy_ids: HashSet<String> = producer_set
        .proxies
        .iter()
        .filter_map(|p| p.get("id").and_then(serde_json::Value::as_str))
        .map(str::to_string)
        .collect();
    for binding in &mesh.virtual_service_http_routes {
        let Some(svc_name) =
            crate::modes::mesh::config::gamma_producer_binding_service_name(binding)
        else {
            continue;
        };
        if let Some(pid) = binding
            .proxy_ids
            .iter()
            .find(|id| producer_proxy_ids.contains(id.as_str()))
        {
            producer_proxy_by_service.insert(
                (binding.namespace.clone(), svc_name.to_string()),
                pid.clone(),
            );
        }
    }

    let mut consumed_producer_proxy_ids: HashSet<String> = HashSet::new();
    let mut dropped_consumer_proxy_ids: HashSet<String> = HashSet::new();
    let mut existing_upstream_ids: HashSet<String> = local_set
        .upstreams
        .iter()
        .filter_map(|u| u.get("id").and_then(serde_json::Value::as_str))
        .map(str::to_string)
        .collect();

    for ((svc_ns, svc_name), claim) in consumer_gamma_claims {
        let consumer_proxy_id = &claim.proxy_id;
        let Some(consumer_dispatch_idx) = local_set.plugin_configs.iter().position(|plugin| {
            plugin
                .get("plugin_name")
                .and_then(serde_json::Value::as_str)
                == Some("mesh_route_dispatch")
                && plugin.get("proxy_id").and_then(serde_json::Value::as_str)
                    == Some(consumer_proxy_id.as_str())
        }) else {
            continue;
        };
        let parent_fqdn = format!("{svc_name}.{svc_ns}.svc.{cluster_domain}");
        let consumer_proxy_clone = local_set
            .proxies
            .iter()
            .find(|p| {
                p.get("id").and_then(serde_json::Value::as_str) == Some(consumer_proxy_id.as_str())
            })
            .cloned();
        // Match the consumer proxy's placeholder backend_port (65535 in
        // translated GAMMA proxies) so the generated 404 barrier deduplicates
        // with the proxy's own `GAMMA_NO_FORWARD_HOST` destination in the
        // NodeWaypoint authorization branch table rather than adding an extra
        // branch entry.
        let barrier_port = consumer_proxy_clone
            .as_ref()
            .and_then(|p| p.get("backend_port"))
            .and_then(serde_json::Value::as_u64)
            .and_then(|p| u16::try_from(p).ok())
            .filter(|&p| p != 0)
            .unwrap_or(65535);
        let existing_consumer_rules: Vec<serde_json::Value> = local_set.plugin_configs
            [consumer_dispatch_idx]
            .get("config")
            .and_then(|cfg| cfg.get("rules"))
            .and_then(serde_json::Value::as_array)
            .cloned()
            .unwrap_or_default();
        let mut consumer_attached: Vec<serde_json::Value> = Vec::new();
        let mut consumer_passthrough: Vec<serde_json::Value> = Vec::new();
        for rule in existing_consumer_rules {
            if gamma_parent_passthrough_rule_port(&rule, &parent_fqdn).is_some() {
                consumer_passthrough.push(rule);
            } else {
                consumer_attached.push(rule);
            }
        }

        if !node_waypoint_capture_scoping {
            // Sidecar: unscoped consumer routes already suppressed the producer
            // in Pass 2. Only port-scoped consumer overrides with a surviving
            // producer need per-port reconciliation.
            let Some(c_ports) = claim.attached_ports.as_ref() else {
                continue;
            };
            let Some(producer_proxy_id) =
                producer_proxy_by_service.get(&(svc_ns.clone(), svc_name.clone()))
            else {
                continue;
            };
            let producer_kept_rules: Vec<serde_json::Value> =
                producer_dispatch_rules(producer_set, producer_proxy_id)
                    .into_iter()
                    .filter(|rule| rule_match_port(rule).is_none_or(|p| !c_ports.contains(&p)))
                    .collect();
            let producer_has_disjoint_attached_rules = producer_kept_rules
                .iter()
                .any(|rule| gamma_parent_passthrough_rule_port(rule, &parent_fqdn).is_none());
            if !producer_has_disjoint_attached_rules {
                consumed_producer_proxy_ids.insert(producer_proxy_id.clone());
                continue;
            }
            let mut merged_rules = consumer_attached;
            for &port in c_ports {
                merged_rules.push(gamma_consumer_abort_barrier(None, Some(port), barrier_port));
            }
            merged_rules.extend(producer_kept_rules);
            let split_ctx = SplitBranchContext {
                mesh,
                admitted_destination_rules,
                effective_namespace: consumer_namespace,
                cluster_domain,
                topology: if node_waypoint_capture_scoping {
                    SplitLegTopology::NodeWaypoint
                } else {
                    SplitLegTopology::Sidecar
                },
            };
            let combined_counts = rules_split_and_branch_counts(
                &merged_rules,
                consumer_proxy_clone.as_ref(),
                &[&local_set.upstreams, &producer_set.upstreams],
                &split_ctx,
            );
            let extra_targets = collect_extra_producer_targets(
                local_set,
                producer_set,
                producer_proxy_id,
                consumer_proxy_id,
            );
            let fits_dp_limits = combined_counts.leg_dispatched_splits
                <= crate::plugins::mesh_route_dispatch::MAX_WEIGHTED_SPLITS
                && combined_counts.authz_branches
                    <= crate::plugins::mesh::authz::MAX_NODE_WAYPOINT_ROUTE_BRANCHES;
            let fits_xns_budget = local_set.authorized_cross_namespace_targets.len()
                + extra_targets.len()
                <= MAX_HTTP_ROUTE_CROSS_NAMESPACE_TARGETS;
            if fits_dp_limits && fits_xns_budget {
                set_dispatch_rules(
                    &mut local_set.plugin_configs[consumer_dispatch_idx],
                    merged_rules,
                );
                copy_producer_aux_and_upstreams(
                    local_set,
                    producer_set,
                    consumer_proxy_id,
                    producer_proxy_id,
                    &combined_counts.referenced_upstreams,
                    &mut existing_upstream_ids,
                    extra_targets,
                );
                consumed_producer_proxy_ids.insert(producer_proxy_id.clone());
            } else if producer_fits_after_dropping_consumer(
                local_set,
                producer_set,
                consumer_proxy_id,
                producer_proxy_id,
            ) {
                // Immediately drop consumer and transplant standalone producer
                // into `local_set` so its freed cross-namespace budget slots
                // are reserved before `merge_http_route_sets_within_budget`.
                replace_consumer_with_producer(
                    local_set,
                    producer_set,
                    consumer_proxy_id,
                    producer_proxy_id,
                    &mut existing_upstream_ids,
                );
                consumed_producer_proxy_ids.insert(producer_proxy_id.clone());
            } else {
                consumed_producer_proxy_ids.insert(producer_proxy_id.clone());
            }
            continue;
        }

        // NodeWaypoint: guard consumer attached rules with `source_namespace`
        // and terminate with per-port (or unscoped) 404 barrier(s).
        let mut guarded_consumer_rules =
            stamp_source_namespace(consumer_attached, consumer_namespace);
        match claim.attached_ports.as_ref() {
            Some(c_ports) => {
                for &port in c_ports {
                    guarded_consumer_rules.push(gamma_consumer_abort_barrier(
                        Some(consumer_namespace),
                        Some(port),
                        barrier_port,
                    ));
                }
            }
            None => {
                guarded_consumer_rules.push(gamma_consumer_abort_barrier(
                    Some(consumer_namespace),
                    None,
                    barrier_port,
                ));
            }
        }

        if let Some(producer_proxy_id) =
            producer_proxy_by_service.get(&(svc_ns.clone(), svc_name.clone()))
        {
            // Producer handles all other source namespaces AND all ports not
            // overridden by the consumer; drop `consumer_passthrough` so
            // generated pass-through rules never shadow producer rules.
            let producer_rules = producer_dispatch_rules(producer_set, producer_proxy_id);
            let mut merged_rules = guarded_consumer_rules.clone();
            merged_rules.extend(producer_rules);
            let split_ctx = SplitBranchContext {
                mesh,
                admitted_destination_rules,
                effective_namespace: consumer_namespace,
                cluster_domain,
                topology: if node_waypoint_capture_scoping {
                    SplitLegTopology::NodeWaypoint
                } else {
                    SplitLegTopology::Sidecar
                },
            };
            let combined_counts = rules_split_and_branch_counts(
                &merged_rules,
                consumer_proxy_clone.as_ref(),
                &[&local_set.upstreams, &producer_set.upstreams],
                &split_ctx,
            );
            let extra_targets = collect_extra_producer_targets(
                local_set,
                producer_set,
                producer_proxy_id,
                consumer_proxy_id,
            );
            let fits_dp_limits = combined_counts.leg_dispatched_splits
                <= crate::plugins::mesh_route_dispatch::MAX_WEIGHTED_SPLITS
                && combined_counts.authz_branches
                    <= crate::plugins::mesh::authz::MAX_NODE_WAYPOINT_ROUTE_BRANCHES;
            let fits_xns_budget = local_set.authorized_cross_namespace_targets.len()
                + extra_targets.len()
                <= MAX_HTTP_ROUTE_CROSS_NAMESPACE_TARGETS;
            if fits_dp_limits && fits_xns_budget {
                set_dispatch_rules(
                    &mut local_set.plugin_configs[consumer_dispatch_idx],
                    merged_rules,
                );
                copy_producer_aux_and_upstreams(
                    local_set,
                    producer_set,
                    consumer_proxy_id,
                    producer_proxy_id,
                    &combined_counts.referenced_upstreams,
                    &mut existing_upstream_ids,
                    extra_targets,
                );
                consumed_producer_proxy_ids.insert(producer_proxy_id.clone());
            } else if producer_fits_after_dropping_consumer(
                local_set,
                producer_set,
                consumer_proxy_id,
                producer_proxy_id,
            ) {
                // Immediately drop consumer and transplant standalone producer
                // into `local_set` so its freed cross-namespace budget slots
                // cannot be stolen by an earlier producer in `producer_set`.
                replace_consumer_with_producer(
                    local_set,
                    producer_set,
                    consumer_proxy_id,
                    producer_proxy_id,
                    &mut existing_upstream_ids,
                );
                consumed_producer_proxy_ids.insert(producer_proxy_id.clone());
            } else {
                // Dropping the consumer still would not free enough cross-ns
                // budget for the producer to survive `merge_http_route_sets_within_budget`;
                // keep the consumer with guarded isolation only if the guarded
                // rule set still fits data-plane split/branch limits.
                let mut fallback_rules = guarded_consumer_rules;
                fallback_rules.extend(consumer_passthrough);
                let fallback_ctx = SplitBranchContext {
                    mesh,
                    admitted_destination_rules,
                    effective_namespace: consumer_namespace,
                    cluster_domain,
                    topology: SplitLegTopology::NodeWaypoint,
                };
                let fallback_counts = rules_split_and_branch_counts(
                    &fallback_rules,
                    consumer_proxy_clone.as_ref(),
                    &[&local_set.upstreams],
                    &fallback_ctx,
                );
                if fallback_counts.leg_dispatched_splits
                    <= crate::plugins::mesh_route_dispatch::MAX_WEIGHTED_SPLITS
                    && fallback_counts.authz_branches
                        <= crate::plugins::mesh::authz::MAX_NODE_WAYPOINT_ROUTE_BRANCHES
                {
                    set_dispatch_rules(
                        &mut local_set.plugin_configs[consumer_dispatch_idx],
                        fallback_rules,
                    );
                } else {
                    dropped_consumer_proxy_ids.insert(consumer_proxy_id.clone());
                }
                consumed_producer_proxy_ids.insert(producer_proxy_id.clone());
            }
        } else if let Some(parent_service) = mesh
            .services
            .iter()
            .find(|s| s.namespace == *svc_ns && s.name == *svc_name)
        {
            // No producer GAMMA route for this Service: keep consumer
            // uncovered-port pass-through rules unguarded after the barrier AND
            // append unguarded pass-through rules for the remaining visible
            // HTTP-family ports so other source namespaces still reach the
            // parent Service normally.
            let existing_pt_ports: BTreeSet<u16> = consumer_passthrough
                .iter()
                .filter_map(|r| gamma_parent_passthrough_rule_port(r, &parent_fqdn))
                .collect();
            let extra_visible_ports: Vec<u16> =
                crate::modes::mesh::service_http_family_ports(parent_service)
                    .into_iter()
                    .map(|p| p.port)
                    .filter(|&port| {
                        !existing_pt_ports.contains(&port)
                            && cross_namespace_target_visible(svc_ns, svc_name, port)
                    })
                    .collect();
            let mut merged_rules = guarded_consumer_rules;
            merged_rules.extend(consumer_passthrough);
            if !extra_visible_ports.is_empty() {
                for &port in &extra_visible_ports {
                    merged_rules.push(serde_json::json!({
                        "match": { "port": port },
                        "destination": {
                            "backend_host": parent_fqdn,
                            "backend_port": port,
                            "requires_node_waypoint_authz": true,
                        }
                    }));
                }
            }
            let passthrough_ctx = SplitBranchContext {
                mesh,
                admitted_destination_rules,
                effective_namespace: consumer_namespace,
                cluster_domain,
                topology: SplitLegTopology::NodeWaypoint,
            };
            let combined_counts = rules_split_and_branch_counts(
                &merged_rules,
                consumer_proxy_clone.as_ref(),
                &[&local_set.upstreams],
                &passthrough_ctx,
            );
            let target_auth = MeshHttpRouteCrossNamespaceTarget {
                proxy_namespace: String::new(),
                proxy_id: consumer_proxy_id.clone(),
                namespace: svc_ns.clone(),
                name: svc_name.clone(),
            };
            let already_authorized = local_set
                .authorized_cross_namespace_targets
                .contains(&target_auth);
            let needs_auth = !extra_visible_ports.is_empty() && !already_authorized;
            let fits_xns_budget = !needs_auth
                || local_set.authorized_cross_namespace_targets.len()
                    < MAX_HTTP_ROUTE_CROSS_NAMESPACE_TARGETS;
            let fits_dp_limits = combined_counts.leg_dispatched_splits
                <= crate::plugins::mesh_route_dispatch::MAX_WEIGHTED_SPLITS
                && combined_counts.authz_branches
                    <= crate::plugins::mesh::authz::MAX_NODE_WAYPOINT_ROUTE_BRANCHES;
            if !fits_xns_budget || !fits_dp_limits {
                dropped_consumer_proxy_ids.insert(consumer_proxy_id.clone());
                continue;
            }
            set_dispatch_rules(
                &mut local_set.plugin_configs[consumer_dispatch_idx],
                merged_rules,
            );
            if needs_auth {
                local_set
                    .authorized_cross_namespace_targets
                    .push(target_auth);
            }
        } else {
            let mut merged_rules = guarded_consumer_rules;
            merged_rules.extend(consumer_passthrough);
            set_dispatch_rules(
                &mut local_set.plugin_configs[consumer_dispatch_idx],
                merged_rules,
            );
        }
    }

    if !dropped_consumer_proxy_ids.is_empty() {
        prune_proxies_from_route_set(local_set, &dropped_consumer_proxy_ids);
    }
    if !consumed_producer_proxy_ids.is_empty() {
        prune_proxies_from_route_set(producer_set, &consumed_producer_proxy_ids);
    }
}

fn gamma_consumer_abort_barrier(
    source_namespace: Option<&str>,
    port: Option<u16>,
    barrier_backend_port: u16,
) -> serde_json::Value {
    let mut match_obj = serde_json::Map::new();
    if let Some(ns) = source_namespace {
        match_obj.insert(
            "source_namespace".to_string(),
            serde_json::Value::String(ns.to_string()),
        );
    }
    if let Some(p) = port {
        match_obj.insert("port".to_string(), serde_json::json!(p));
    }
    serde_json::json!({
        "match": serde_json::Value::Object(match_obj),
        "destination": {
            "backend_host": crate::modes::mesh::config::GAMMA_NO_FORWARD_HOST,
            "backend_port": barrier_backend_port,
        },
        "fault": {
            "abort": {
                "status_code": 404,
                "percentage": 100.0,
            }
        }
    })
}

fn stamp_source_namespace(
    mut rules: Vec<serde_json::Value>,
    consumer_namespace: &str,
) -> Vec<serde_json::Value> {
    for rule in &mut rules {
        if let Some(rule_obj) = rule.as_object_mut() {
            let match_entry = rule_obj
                .entry("match".to_string())
                .or_insert_with(|| serde_json::json!({}));
            if let Some(match_obj) = match_entry.as_object_mut() {
                match_obj.insert(
                    "source_namespace".to_string(),
                    serde_json::Value::String(consumer_namespace.to_string()),
                );
            }
        }
    }
    rules
}

fn set_dispatch_rules(dispatch_plugin: &mut serde_json::Value, new_rules: Vec<serde_json::Value>) {
    if let Some(cfg) = dispatch_plugin
        .get_mut("config")
        .and_then(serde_json::Value::as_object_mut)
    {
        cfg.insert("rules".to_string(), serde_json::Value::Array(new_rules));
    }
}

fn producer_dispatch_rules(
    producer_set: &MeshHttpRouteSet,
    producer_proxy_id: &str,
) -> Vec<serde_json::Value> {
    let mut out = Vec::new();
    for plugin in &producer_set.plugin_configs {
        if plugin.get("proxy_id").and_then(serde_json::Value::as_str) == Some(producer_proxy_id)
            && plugin
                .get("plugin_name")
                .and_then(serde_json::Value::as_str)
                == Some("mesh_route_dispatch")
            && let Some(rules) = plugin
                .get("config")
                .and_then(|cfg| cfg.get("rules"))
                .and_then(serde_json::Value::as_array)
        {
            out.extend(rules.iter().cloned());
        }
    }
    out
}

fn collect_extra_producer_targets(
    local_set: &MeshHttpRouteSet,
    producer_set: &MeshHttpRouteSet,
    producer_proxy_id: &str,
    consumer_proxy_id: &str,
) -> Vec<MeshHttpRouteCrossNamespaceTarget> {
    producer_set
        .authorized_cross_namespace_targets
        .iter()
        .filter(|t| t.proxy_id == producer_proxy_id)
        .map(|t| MeshHttpRouteCrossNamespaceTarget {
            proxy_namespace: t.proxy_namespace.clone(),
            proxy_id: consumer_proxy_id.to_string(),
            namespace: t.namespace.clone(),
            name: t.name.clone(),
        })
        .filter(|t| !local_set.authorized_cross_namespace_targets.contains(t))
        .collect()
}

fn producer_fits_after_dropping_consumer(
    local_set: &MeshHttpRouteSet,
    producer_set: &MeshHttpRouteSet,
    consumer_proxy_id: &str,
    producer_proxy_id: &str,
) -> bool {
    let remaining_local_xns = local_set
        .authorized_cross_namespace_targets
        .iter()
        .filter(|t| t.proxy_id != consumer_proxy_id)
        .count();
    let producer_xns = producer_set
        .authorized_cross_namespace_targets
        .iter()
        .filter(|t| t.proxy_id == producer_proxy_id)
        .count();
    remaining_local_xns + producer_xns <= MAX_HTTP_ROUTE_CROSS_NAMESPACE_TARGETS
}

fn copy_producer_aux_and_upstreams(
    local_set: &mut MeshHttpRouteSet,
    producer_set: &MeshHttpRouteSet,
    consumer_proxy_id: &str,
    producer_proxy_id: &str,
    referenced_splits: &HashSet<String>,
    existing_upstream_ids: &mut HashSet<String>,
    extra_targets: Vec<MeshHttpRouteCrossNamespaceTarget>,
) {
    let mut producer_aux_plugins: Vec<serde_json::Value> = Vec::new();
    for plugin in &producer_set.plugin_configs {
        if plugin.get("proxy_id").and_then(serde_json::Value::as_str) != Some(producer_proxy_id) {
            continue;
        }
        let plugin_name = plugin
            .get("plugin_name")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default();
        if plugin_name == "mesh_route_dispatch" {
            continue;
        }
        let consumer_already_has = local_set.plugin_configs.iter().any(|existing| {
            existing.get("proxy_id").and_then(serde_json::Value::as_str) == Some(consumer_proxy_id)
                && existing
                    .get("plugin_name")
                    .and_then(serde_json::Value::as_str)
                    == Some(plugin_name)
        });
        if !consumer_already_has {
            let new_plugin_id = match plugin_name {
                "request_transformer" => format!("istio-vs-req-xform-{consumer_proxy_id}"),
                "response_transformer" => format!("istio-vs-resp-xform-{consumer_proxy_id}"),
                _ => {
                    let orig_id = plugin
                        .get("id")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or(plugin_name);
                    format!("{orig_id}-{consumer_proxy_id}")
                }
            };
            let mut cloned = plugin.clone();
            if let Some(obj) = cloned.as_object_mut() {
                obj.insert("id".to_string(), serde_json::Value::String(new_plugin_id));
                obj.insert(
                    "proxy_id".to_string(),
                    serde_json::Value::String(consumer_proxy_id.to_string()),
                );
            }
            producer_aux_plugins.push(cloned);
        }
    }
    for aux in producer_aux_plugins {
        if let Some(aux_id) = aux.get("id").and_then(serde_json::Value::as_str)
            && let Some(consumer_proxy) = local_set.proxies.iter_mut().find(|p| {
                p.get("id").and_then(serde_json::Value::as_str) == Some(consumer_proxy_id)
            })
            && let Some(plugins_arr) = consumer_proxy
                .get_mut("plugins")
                .and_then(serde_json::Value::as_array_mut)
            && !plugins_arr.iter().any(|v| {
                v.get("plugin_config_id")
                    .and_then(serde_json::Value::as_str)
                    == Some(aux_id)
            })
        {
            plugins_arr.push(serde_json::json!({
                "plugin_config_id": aux_id
            }));
        }
        local_set.plugin_configs.push(aux);
    }
    for upstream in &producer_set.upstreams {
        if let Some(uid) = upstream.get("id").and_then(serde_json::Value::as_str)
            && referenced_splits.contains(uid)
            && existing_upstream_ids.insert(uid.to_string())
        {
            local_set.upstreams.push(upstream.clone());
        }
    }
    local_set
        .authorized_cross_namespace_targets
        .extend(extra_targets);
}

fn replace_consumer_with_producer(
    local_set: &mut MeshHttpRouteSet,
    producer_set: &MeshHttpRouteSet,
    consumer_proxy_id: &str,
    producer_proxy_id: &str,
    existing_upstream_ids: &mut HashSet<String>,
) {
    let removed = HashSet::from([consumer_proxy_id.to_string()]);
    prune_proxies_from_route_set(local_set, &removed);
    *existing_upstream_ids = local_set
        .upstreams
        .iter()
        .filter_map(|u| u.get("id").and_then(serde_json::Value::as_str))
        .map(str::to_string)
        .collect();
    let existing_plugin_ids: HashSet<String> = local_set
        .plugin_configs
        .iter()
        .filter_map(|p| p.get("id").and_then(serde_json::Value::as_str))
        .map(str::to_string)
        .collect();
    if let Some(proxy) = producer_set
        .proxies
        .iter()
        .find(|p| p.get("id").and_then(serde_json::Value::as_str) == Some(producer_proxy_id))
    {
        local_set.proxies.push(proxy.clone());
    }
    for plugin in &producer_set.plugin_configs {
        if plugin.get("proxy_id").and_then(serde_json::Value::as_str) == Some(producer_proxy_id)
            && let Some(pid) = plugin.get("id").and_then(serde_json::Value::as_str)
            && !existing_plugin_ids.contains(pid)
        {
            local_set.plugin_configs.push(plugin.clone());
        }
    }
    let producer_upstreams = referenced_upstream_ids_for_proxy(producer_set, producer_proxy_id);
    for upstream in &producer_set.upstreams {
        if let Some(uid) = upstream.get("id").and_then(serde_json::Value::as_str)
            && producer_upstreams.contains(uid)
            && existing_upstream_ids.insert(uid.to_string())
        {
            local_set.upstreams.push(upstream.clone());
        }
    }
    for target in &producer_set.authorized_cross_namespace_targets {
        if target.proxy_id == producer_proxy_id
            && !local_set
                .authorized_cross_namespace_targets
                .contains(target)
        {
            local_set
                .authorized_cross_namespace_targets
                .push(target.clone());
        }
    }
}

fn prune_proxies_from_route_set(route_set: &mut MeshHttpRouteSet, removed_ids: &HashSet<String>) {
    route_set.proxies.retain(|p| {
        p.get("id")
            .and_then(serde_json::Value::as_str)
            .is_none_or(|id| !removed_ids.contains(id))
    });
    route_set.plugin_configs.retain(|p| {
        p.get("proxy_id")
            .and_then(serde_json::Value::as_str)
            .is_none_or(|id| !removed_ids.contains(id))
    });
    route_set
        .authorized_cross_namespace_targets
        .retain(|t| !removed_ids.contains(&t.proxy_id));
    let remaining_upstreams: HashSet<String> = route_set
        .proxies
        .iter()
        .filter_map(|p| p.get("id").and_then(serde_json::Value::as_str))
        .flat_map(|pid| referenced_upstream_ids_for_proxy(route_set, pid))
        .collect();
    route_set.upstreams.retain(|u| {
        u.get("id")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|uid| remaining_upstreams.contains(uid))
    });
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SplitLegTopology {
    Sidecar,
    NodeWaypoint,
    ServiceWaypoint,
}

struct SplitBranchContext<'a> {
    mesh: &'a MeshConfig,
    admitted_destination_rules: &'a [MeshDestinationRule],
    effective_namespace: &'a str,
    cluster_domain: &'a str,
    topology: SplitLegTopology,
}

/// Whether a weighted split upstream expands leg-by-leg on the data plane
/// (matching `src/modes/mesh/mod.rs:6075-6258`) instead of remaining a single
/// flattened `upstream_id` entry in the NodeWaypoint authorization table.
///
/// Inspects the exact `admitted_destination_rules` produced by
/// `admit_destination_rules`, matching `service_has_destination_rule` and
/// `destination_rules_naming_host` on the data plane (including third-namespace
/// wildcard rules admitted via ServiceEntry ownership).
fn split_expands_into_legs(
    targets: &[(&str, u16)],
    admitted_destination_rules: &[MeshDestinationRule],
    effective_namespace: &str,
    cluster_domain: &str,
    topology: SplitLegTopology,
) -> bool {
    if topology == SplitLegTopology::ServiceWaypoint {
        return true;
    }
    let cluster_domain_norm = cluster_domain.trim().trim_matches('.').to_ascii_lowercase();
    targets.iter().any(|(host, _)| {
        let trimmed = host.trim();
        let absolute = trimmed.ends_with('.');
        let normalized = trimmed.to_ascii_lowercase();
        let absolute_two_label =
            absolute && normalized.trim_end_matches('.').matches('.').count() == 1;
        if !absolute_two_label
            && let Some((svc_name, svc_ns)) = crate::config_sources::k8s::service_host_components(
                &normalized,
                effective_namespace,
                &cluster_domain_norm,
            )
        {
            if svc_ns != effective_namespace {
                return true;
            }
            let fqdn = format!("{svc_name}.{svc_ns}.svc.{cluster_domain_norm}");
            admitted_destination_rules.iter().any(|rule| {
                super::destination_rule_host_specificity(&rule.host, &rule.namespace, &fqdn)
                    .is_some()
            })
        } else {
            admitted_destination_rules.iter().any(|rule| {
                super::destination_rule_host_specificity(&rule.host, &rule.namespace, &normalized)
                    .is_some()
            })
        }
    })
}

/// Whether an expanded weighted-split leg is dialable on the data plane
/// (matching `src/modes/mesh/mod.rs:6149, 13802-13945`, where a cluster Service
/// with zero resolved targets — including unresolved named `targetPort` or
/// workloads without IP addresses — is removed from the leg list instead of
/// entering the NodeWaypoint authorization branch table).
///
/// On Sidecar, also checks remote cross-cluster east-west gateway targets via
/// `append_cross_cluster_mesh_targets` so remote-only Services are counted when
/// reachable. On NodeWaypoint, `runtime.node_waypoint_secured_transport_required()`
/// is a DP-local posture flag not carried in `MeshSliceRequest`, so CP
/// intentionally keeps local workloads with `node_waypoint: None` counted
/// rather than risking undercounting an unsecured NodeWaypoint.
fn expanded_split_leg_is_dialable(
    host: &str,
    port: u16,
    mesh: &MeshConfig,
    effective_namespace: &str,
    cluster_domain: &str,
    topology: SplitLegTopology,
) -> bool {
    let cluster_domain_norm = cluster_domain.trim().trim_matches('.').to_ascii_lowercase();
    let normalized = host.trim().to_ascii_lowercase();
    if let Some((svc_name, svc_ns)) = crate::config_sources::k8s::service_host_components(
        &normalized,
        effective_namespace,
        &cluster_domain_norm,
    ) {
        mesh.services.iter().any(|svc| {
            svc.namespace == svc_ns
                && svc.name == svc_name
                && crate::modes::mesh::service_http_family_ports(svc)
                    .into_iter()
                    .any(|sp| {
                        if sp.port != port {
                            return false;
                        }
                        let has_local = super::matched_local_service_workloads(
                            svc,
                            &mesh.workloads,
                            mesh.multi_cluster.as_ref(),
                        )
                        .into_iter()
                        .any(|wl| {
                            !wl.addresses.is_empty() && sp.backend_port_for(&wl.ports).is_some()
                        });
                        if has_local {
                            return true;
                        }
                        if topology == SplitLegTopology::Sidecar && mesh.multi_cluster.is_some() {
                            let mut remote_targets = Vec::new();
                            let effective_protocol = svc
                                .protocol_overrides
                                .get(&sp.port)
                                .copied()
                                .unwrap_or(sp.protocol);
                            super::append_cross_cluster_mesh_targets(
                                &mut remote_targets,
                                cluster_domain,
                                svc,
                                sp,
                                effective_protocol,
                                &mesh.workloads,
                                mesh.multi_cluster.as_ref(),
                            );
                            return !remote_targets.is_empty();
                        }
                        false
                    })
        })
    } else {
        true
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum MaterializedBranch {
    /// Direct external backend `(host_lower, port)` or `GAMMA_NO_FORWARD_HOST` placeholder.
    DirectExternal(String, u16),
    /// In-mesh Service port `(service_namespace, service_name, port, rewrite_authority_clone)`.
    ServicePort(String, String, u16, bool),
    /// A flattened (non-expanded) split upstream or a proxy's own `upstream_id`.
    Upstream(String),
    /// Per-split residual upstream created for each external target `index` of
    /// an expanded weighted split (`weighted_split_external_upstream_id` in
    /// `src/modes/mesh/mod.rs:8375`: `"{split_id}-external-{index}"`).
    SplitExternalResidual(String, usize),
}

enum ClassifiedBranchHost {
    Service(String, String),
    UnmodeledService,
    External,
}

fn classify_branch_host(host: &str, ctx: &SplitBranchContext<'_>) -> ClassifiedBranchHost {
    let trimmed = host.trim();
    let absolute = trimmed.ends_with('.');
    let normalized = trimmed.to_ascii_lowercase();
    if absolute && normalized.trim_end_matches('.').matches('.').count() == 1 {
        return ClassifiedBranchHost::External;
    }
    let cluster_domain_norm = ctx
        .cluster_domain
        .trim()
        .trim_matches('.')
        .to_ascii_lowercase();
    if let Some((svc_name, svc_ns)) = crate::config_sources::k8s::service_host_components(
        &normalized,
        ctx.effective_namespace,
        &cluster_domain_norm,
    ) {
        if ctx
            .mesh
            .services
            .iter()
            .any(|svc| svc.namespace == svc_ns && svc.name == svc_name)
        {
            ClassifiedBranchHost::Service(svc_ns.to_string(), svc_name.to_string())
        } else {
            ClassifiedBranchHost::UnmodeledService
        }
    } else {
        ClassifiedBranchHost::External
    }
}

fn classify_direct_branch(
    host: &str,
    port: u16,
    has_rewrite_authority: bool,
    ctx: &SplitBranchContext<'_>,
) -> MaterializedBranch {
    match classify_branch_host(host, ctx) {
        ClassifiedBranchHost::Service(svc_ns, svc_name) => {
            if !expanded_split_leg_is_dialable(
                host,
                port,
                ctx.mesh,
                ctx.effective_namespace,
                ctx.cluster_domain,
                ctx.topology,
            ) {
                // An unavailable GAMMA Service rule is rewritten on the data
                // plane (`mod.rs:6697, 6796-6799`) to the shared
                // `GAMMA_NO_FORWARD_HOST:65535` 503 destination, deduplicating
                // with the proxy placeholder rather than consuming an extra
                // branch slot.
                return MaterializedBranch::DirectExternal(
                    crate::modes::mesh::config::GAMMA_NO_FORWARD_HOST.to_string(),
                    crate::modes::mesh::config::GAMMA_NO_FORWARD_PORT,
                );
            }
            let distinct_clone = match ctx.topology {
                SplitLegTopology::NodeWaypoint => false,
                SplitLegTopology::Sidecar => {
                    has_rewrite_authority && svc_ns != ctx.effective_namespace
                }
                SplitLegTopology::ServiceWaypoint => {
                    has_rewrite_authority
                        && (svc_ns != ctx.effective_namespace
                            || ctx.mesh.services.iter().any(|svc| {
                                svc.namespace == svc_ns
                                    && svc.name == svc_name
                                    && super::matched_local_service_workloads(
                                        svc,
                                        &ctx.mesh.workloads,
                                        ctx.mesh.multi_cluster.as_ref(),
                                    )
                                    .into_iter()
                                    .any(|wl| wl.node_waypoint.is_none())
                            }))
                }
            };
            MaterializedBranch::ServicePort(svc_ns, svc_name, port, distinct_clone)
        }
        ClassifiedBranchHost::UnmodeledService | ClassifiedBranchHost::External => {
            MaterializedBranch::DirectExternal(host.to_ascii_lowercase(), port)
        }
    }
}

struct SplitBranchCounts {
    /// Every split `upstream_id` referenced by the rules or proxy (all must be
    /// carried on the slice so upstream-reference validation succeeds before
    /// data-plane materialization rewrites any unavailable split to 503).
    referenced_upstreams: HashSet<String>,
    /// Number of splits that materialize into `mesh_route_dispatch`
    /// `weighted_splits` entries (leg-dispatched splits with at least one
    /// active leg; flattened splits and fully unavailable splits do NOT
    /// consume `MAX_WEIGHTED_SPLITS` slots on the data plane, `mod.rs:6366, 6536`).
    leg_dispatched_splits: usize,
    /// Materialized `node_waypoint_route_branches` entry count.
    authz_branches: usize,
}

/// Insert a weighted split's materialized branch identities into `branches`.
/// Returns `true` when the split consumes a leg-dispatched `weighted_splits`
/// entry on the data plane (`mod.rs:6258, 6366`), or `false` when it stays
/// flattened (a single upstream ID, never added to `weighted_splits`) or when
/// every target is a scaled-to-zero Service (rewritten to
/// `GAMMA_NO_FORWARD_HOST:65535` 503, `mod.rs:6237, 6536-6542, 6796-6799`).
fn insert_split_branches(
    branches: &mut BTreeSet<MaterializedBranch>,
    split_id: &str,
    targets: &[(&str, u16)],
    ctx: &SplitBranchContext<'_>,
) -> bool {
    if split_expands_into_legs(
        targets,
        ctx.admitted_destination_rules,
        ctx.effective_namespace,
        ctx.cluster_domain,
        ctx.topology,
    ) {
        let mut external_index: usize = 0;
        let mut added_leg = false;
        for &(host, port) in targets {
            match classify_branch_host(host, ctx) {
                ClassifiedBranchHost::Service(svc_ns, svc_name) => {
                    if expanded_split_leg_is_dialable(
                        host,
                        port,
                        ctx.mesh,
                        ctx.effective_namespace,
                        ctx.cluster_domain,
                        ctx.topology,
                    ) {
                        branches.insert(MaterializedBranch::ServicePort(
                            svc_ns, svc_name, port, false,
                        ));
                        added_leg = true;
                    }
                }
                ClassifiedBranchHost::UnmodeledService => {}
                ClassifiedBranchHost::External => {
                    branches.insert(MaterializedBranch::SplitExternalResidual(
                        split_id.to_string(),
                        external_index,
                    ));
                    external_index += 1;
                    added_leg = true;
                }
            }
        }
        if !added_leg {
            // A split with zero dialable legs never enters `leg_dispatched` /
            // `weighted_splits` on the data plane (`mod.rs:6236-6241, 6796-6799`):
            // scaled-to-zero splits rewrite to `GAMMA_NO_FORWARD_HOST:65535` 503
            // and unmodeled targets land in `failed_splits`.
            branches.insert(MaterializedBranch::DirectExternal(
                crate::modes::mesh::config::GAMMA_NO_FORWARD_HOST.to_string(),
                crate::modes::mesh::config::GAMMA_NO_FORWARD_PORT,
            ));
            return false;
        }
        true
    } else {
        let mut has_dialable = false;
        let mut has_unmodeled = false;
        for &(host, port) in targets {
            match classify_branch_host(host, ctx) {
                ClassifiedBranchHost::Service(_, _) => {
                    if expanded_split_leg_is_dialable(
                        host,
                        port,
                        ctx.mesh,
                        ctx.effective_namespace,
                        ctx.cluster_domain,
                        ctx.topology,
                    ) {
                        has_dialable = true;
                        break;
                    }
                }
                ClassifiedBranchHost::UnmodeledService => {
                    has_unmodeled = true;
                }
                ClassifiedBranchHost::External => {
                    has_dialable = true;
                    break;
                }
            }
        }
        if !has_dialable && !has_unmodeled {
            // Every target in this unexpanded GAMMA split is a scaled-to-zero
            // Service; the data plane (`mod.rs:6237, 6536-6542, 6796-6799`)
            // rewrites its rule to `GAMMA_NO_FORWARD_HOST:65535` (503) rather
            // than keeping the split upstream as a distinct branch.
            branches.insert(MaterializedBranch::DirectExternal(
                crate::modes::mesh::config::GAMMA_NO_FORWARD_HOST.to_string(),
                crate::modes::mesh::config::GAMMA_NO_FORWARD_PORT,
            ));
        } else {
            branches.insert(MaterializedBranch::Upstream(split_id.to_string()));
        }
        false
    }
}

/// Return [`SplitBranchCounts`] for a GAMMA route's dispatch rules.
///
/// Mirrors the data plane (`src/modes/mesh/mod.rs:6075-6258, 6366, 8375, 8471-8595`):
/// each split upstream independently either expands into its materialized legs
/// (consuming a `weighted_splits` slot), stays flattened as a single
/// `upstream_id` entry (0 `weighted_splits` slots), or (when every target is a
/// scaled-to-zero Service) collapses into the shared `GAMMA_NO_FORWARD_HOST:65535`
/// 503 destination (0 `weighted_splits` slots).
fn rules_split_and_branch_counts(
    rules: &[serde_json::Value],
    proxy: Option<&serde_json::Value>,
    upstream_pools: &[&[serde_json::Value]],
    ctx: &SplitBranchContext<'_>,
) -> SplitBranchCounts {
    let mut upstream_ids: HashSet<String> = HashSet::new();
    let mut leg_dispatched_splits: usize = 0;
    let mut authz_branches: BTreeSet<MaterializedBranch> = BTreeSet::new();
    let mut default_host = "";
    let mut default_port: u16 = 0;
    if let Some(proxy) = proxy {
        if let Some(uid) = proxy.get("upstream_id").and_then(serde_json::Value::as_str) {
            upstream_ids.insert(uid.to_string());
            authz_branches.insert(MaterializedBranch::Upstream(uid.to_string()));
        }
        default_host = proxy
            .get("backend_host")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        default_port = proxy
            .get("backend_port")
            .and_then(serde_json::Value::as_u64)
            .and_then(|p| u16::try_from(p).ok())
            .unwrap_or(0);
        if proxy.get("upstream_id").is_none()
            && !default_host.trim().is_empty()
            && default_port != 0
        {
            authz_branches.insert(classify_direct_branch(
                default_host,
                default_port,
                false,
                ctx,
            ));
        }
    }
    for rule in rules {
        let Some(dest) = rule.get("destination") else {
            continue;
        };
        if let Some(uid) = dest.get("upstream_id").and_then(serde_json::Value::as_str) {
            upstream_ids.insert(uid.to_string());
            continue;
        }
        let host = dest
            .get("backend_host")
            .and_then(serde_json::Value::as_str)
            .unwrap_or(default_host);
        let port = dest
            .get("backend_port")
            .and_then(serde_json::Value::as_u64)
            .and_then(|p| u16::try_from(p).ok())
            .unwrap_or(default_port);
        let has_rewrite_authority = rule
            .get("rewrite")
            .and_then(|r| r.get("authority"))
            .and_then(serde_json::Value::as_str)
            .is_some();
        if !host.trim().is_empty() && port != 0 {
            authz_branches.insert(classify_direct_branch(
                host,
                port,
                has_rewrite_authority,
                ctx,
            ));
        }
    }
    let mut seen_splits: HashSet<&str> = HashSet::new();
    for pool in upstream_pools {
        for upstream in *pool {
            let Some(uid) = upstream.get("id").and_then(serde_json::Value::as_str) else {
                continue;
            };
            if !upstream_ids.contains(uid) || !seen_splits.insert(uid) {
                continue;
            }
            let targets: Vec<(&str, u16)> = upstream
                .get("targets")
                .and_then(serde_json::Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|target| {
                    let host = target.get("host").and_then(serde_json::Value::as_str)?;
                    let port = target
                        .get("port")
                        .and_then(serde_json::Value::as_u64)
                        .and_then(|p| u16::try_from(p).ok())?;
                    (!host.trim().is_empty() && port != 0).then_some((host, port))
                })
                .collect();
            if insert_split_branches(&mut authz_branches, uid, &targets, ctx) {
                leg_dispatched_splits += 1;
            }
        }
    }
    SplitBranchCounts {
        referenced_upstreams: upstream_ids,
        leg_dispatched_splits,
        authz_branches: authz_branches.len(),
    }
}

fn referenced_upstream_ids_for_proxy(
    route_set: &MeshHttpRouteSet,
    proxy_id: &str,
) -> HashSet<String> {
    let mut ids = HashSet::new();
    for proxy in &route_set.proxies {
        if proxy.get("id").and_then(serde_json::Value::as_str) == Some(proxy_id)
            && let Some(uid) = proxy.get("upstream_id").and_then(serde_json::Value::as_str)
        {
            ids.insert(uid.to_string());
        }
    }
    for plugin in &route_set.plugin_configs {
        if plugin.get("proxy_id").and_then(serde_json::Value::as_str) != Some(proxy_id)
            || plugin
                .get("plugin_name")
                .and_then(serde_json::Value::as_str)
                != Some("mesh_route_dispatch")
        {
            continue;
        }
        if let Some(rules) = plugin
            .get("config")
            .and_then(|cfg| cfg.get("rules"))
            .and_then(serde_json::Value::as_array)
        {
            for rule in rules {
                if let Some(uid) = rule
                    .get("destination")
                    .and_then(|d| d.get("upstream_id"))
                    .and_then(serde_json::Value::as_str)
                {
                    ids.insert(uid.to_string());
                }
            }
        }
    }
    ids
}

/// Merge `extra` routes into `base` without exceeding
/// `MAX_HTTP_ROUTE_CROSS_NAMESPACE_TARGETS`.
fn merge_http_route_sets_within_budget(base: &mut MeshHttpRouteSet, extra: MeshHttpRouteSet) {
    let mut existing_proxy_ids: HashSet<String> = base
        .proxies
        .iter()
        .filter_map(|p| p.get("id").and_then(serde_json::Value::as_str))
        .map(str::to_string)
        .collect();
    let mut existing_plugin_ids: HashSet<String> = base
        .plugin_configs
        .iter()
        .filter_map(|p| p.get("id").and_then(serde_json::Value::as_str))
        .map(str::to_string)
        .collect();
    let mut existing_upstream_ids: HashSet<String> = base
        .upstreams
        .iter()
        .filter_map(|u| u.get("id").and_then(serde_json::Value::as_str))
        .map(str::to_string)
        .collect();

    for proxy in &extra.proxies {
        let Some(proxy_id) = proxy.get("id").and_then(serde_json::Value::as_str) else {
            continue;
        };
        if existing_proxy_ids.contains(proxy_id) {
            continue;
        }
        let extra_targets: Vec<MeshHttpRouteCrossNamespaceTarget> = extra
            .authorized_cross_namespace_targets
            .iter()
            .filter(|t| t.proxy_id == proxy_id)
            .filter(|t| !base.authorized_cross_namespace_targets.contains(t))
            .cloned()
            .collect();
        if base.authorized_cross_namespace_targets.len() + extra_targets.len()
            > MAX_HTTP_ROUTE_CROSS_NAMESPACE_TARGETS
        {
            continue;
        }
        existing_proxy_ids.insert(proxy_id.to_string());
        base.proxies.push(proxy.clone());
        base.authorized_cross_namespace_targets
            .extend(extra_targets);
        for plugin in &extra.plugin_configs {
            if plugin.get("proxy_id").and_then(serde_json::Value::as_str) == Some(proxy_id)
                && let Some(pid) = plugin.get("id").and_then(serde_json::Value::as_str)
                && existing_plugin_ids.insert(pid.to_string())
            {
                base.plugin_configs.push(plugin.clone());
            }
        }
        let upstream_ids = referenced_upstream_ids_for_proxy(&extra, proxy_id);
        for upstream in &extra.upstreams {
            if let Some(uid) = upstream.get("id").and_then(serde_json::Value::as_str)
                && upstream_ids.contains(uid)
                && existing_upstream_ids.insert(uid.to_string())
            {
                base.upstreams.push(upstream.clone());
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn node_waypoint_http_route_set(
    config: &GatewayConfig,
    mesh: &MeshConfig,
    binding_admitted: &dyn Fn(&MeshVirtualServiceHttpRoutes) -> bool,
    route_admitted: &dyn Fn(&MeshVirtualServiceHttpRoutes, &Proxy) -> bool,
    destination_admitted: &dyn Fn(&str, &str, u16) -> bool,
    portless_rewrite_cluster_domain: Option<&str>,
    cluster_domain: &str,
    cross_namespace_target_visible: &dyn Fn(&str, &str, u16) -> bool,
    emit_proxy_namespace: bool,
    rehome_namespace: Option<&str>,
    admitted_destination_rules: &[MeshDestinationRule],
    split_leg_topology: SplitLegTopology,
) -> MeshHttpRouteSet {
    use crate::config::types::{PluginConfig, Upstream};
    use crate::modes::mesh::config::{
        is_virtual_service_http_route_proxy_id, virtual_service_http_routes_authorize_target,
    };

    // Every visible binding that lists a route. One route is listed by one
    // binding in practice; should two list it, a cross-namespace destination
    // must be authorized by all of them (issue #7499), never by the union.
    let mut bound: HashMap<(&str, &str), Vec<&MeshVirtualServiceHttpRoutes>> = HashMap::new();
    for binding in &mesh.virtual_service_http_routes {
        if !binding_admitted(binding) {
            continue;
        }
        for id in &binding.proxy_ids {
            bound
                .entry((binding.namespace.as_str(), id.as_str()))
                .or_default()
                .push(binding);
        }
    }
    if bound.is_empty() {
        return MeshHttpRouteSet::default();
    }
    let upstreams: HashMap<(&str, &str), &Upstream> = config
        .upstreams
        .iter()
        .filter(|upstream| {
            upstream
                .id
                .starts_with(VIRTUAL_SERVICE_HTTP_ROUTE_UPSTREAM_ID_PREFIX)
        })
        .map(|upstream| {
            (
                (upstream.namespace.as_str(), upstream.id.as_str()),
                upstream,
            )
        })
        .collect();
    let plugins: HashMap<(&str, &str), &PluginConfig> = config
        .plugin_configs
        .iter()
        .map(|plugin| ((plugin.namespace.as_str(), plugin.id.as_str()), plugin))
        .collect();

    let mut set = MeshHttpRouteSet::default();
    // Routes withheld because their cross-namespace authorizations would
    // overflow `MAX_HTTP_ROUTE_CROSS_NAMESPACE_TARGETS` (issue #7499).
    let mut cross_namespace_budget_withheld = 0usize;
    let mut carried_upstreams: HashSet<(&str, &str)> = HashSet::new();
    let mut carried_plugins: HashSet<(&str, &str)> = HashSet::new();
    for proxy in &config.proxies {
        let Some(bindings) = bound.get(&(proxy.namespace.as_str(), proxy.id.as_str())) else {
            continue;
        };
        if !is_virtual_service_http_route_proxy_id(&proxy.id)
            || proxy.dispatch_kind.is_stream()
            || proxy
                .backend_scheme
                .is_some_and(|scheme| scheme.is_stream())
            || !bindings
                .iter()
                .any(|binding| route_admitted(binding, proxy))
        {
            continue;
        }
        let proxy_namespace = proxy.namespace.as_str();
        let mut route_plugins: Vec<&PluginConfig> = Vec::with_capacity(proxy.plugins.len());
        let mut self_contained = true;
        for association in &proxy.plugins {
            match plugins.get(&(proxy_namespace, association.plugin_config_id.as_str())) {
                Some(&plugin)
                    if plugin.proxy_id.as_deref() == Some(proxy.id.as_str())
                        && plugin
                            .id
                            .starts_with(VIRTUAL_SERVICE_HTTP_ROUTE_PROXY_PLUGIN_PREFIX) =>
                {
                    route_plugins.push(plugin);
                }
                _ => self_contained = false,
            }
        }
        let mut upstream_ids: BTreeSet<&str> = BTreeSet::new();
        upstream_ids.extend(proxy.upstream_id.as_deref());
        let is_gamma_proxy = crate::modes::mesh::config::is_gamma_http_route_proxy_id(&proxy.id);
        let gamma_parent_fqdn: Option<String> = if is_gamma_proxy {
            bindings
                .iter()
                .find_map(|b| crate::modes::mesh::config::gamma_binding_service_key(&b.name))
                .map(|(svc_ns, svc_name)| format!("{svc_name}.{svc_ns}.svc.{cluster_domain}"))
        } else {
            None
        };
        let effective_ns_for_ports = rehome_namespace.unwrap_or(proxy_namespace);
        let mut withheld_gamma_ports: BTreeSet<u16> = BTreeSet::new();
        // Pass A (GAMMA only, issue #7538): when EVERY rule in the proxy is
        // port-scoped, identify any port whose parent Service port OR backend
        // destination is outside this subscriber's Sidecar egress scope /
        // cross-namespace visibility, and withhold that port as a unit so
        // adding a route on an excluded port or targeting an invisible backend
        // never disables healthy routes on other ports of the same Service.
        // If any rule has no `match.port`, skip partial per-port withholding so
        // a port-less rule can never match traffic on a withheld port.
        let all_gamma_rules_port_scoped = is_gamma_proxy
            && route_plugins
                .iter()
                .filter(|plugin| plugin.plugin_name == "mesh_route_dispatch")
                .flat_map(|plugin| {
                    plugin
                        .config
                        .get("rules")
                        .and_then(serde_json::Value::as_array)
                        .into_iter()
                        .flatten()
                })
                .all(|rule| rule_match_port(rule).is_some());
        if all_gamma_rules_port_scoped {
            let gamma_dest_admitted = |host: &str, port: u16| -> bool {
                if host.is_empty()
                    || port == 0
                    || host.eq_ignore_ascii_case(crate::modes::mesh::config::GAMMA_NO_FORWARD_HOST)
                {
                    return true;
                }
                if !destination_admitted(proxy_namespace, host, port) {
                    return false;
                }
                if let Some((target_ns, target_name)) =
                    carried_route_cross_namespace_service(host, proxy_namespace, cluster_domain)
                    && !bindings.iter().all(|binding| {
                        virtual_service_http_routes_authorize_target(
                            binding,
                            &target_ns,
                            &target_name,
                        )
                    })
                {
                    return false;
                }
                if let Some((target_ns, target_name)) = carried_route_cross_namespace_service(
                    host,
                    effective_ns_for_ports,
                    cluster_domain,
                ) && !cross_namespace_target_visible(&target_ns, &target_name, port)
                {
                    return false;
                }
                true
            };
            for &plugin in &route_plugins {
                if plugin.plugin_name != "mesh_route_dispatch" {
                    continue;
                }
                for rule in plugin
                    .config
                    .get("rules")
                    .and_then(serde_json::Value::as_array)
                    .into_iter()
                    .flatten()
                {
                    let Some(rule_port) = rule_match_port(rule) else {
                        continue;
                    };
                    if withheld_gamma_ports.contains(&rule_port) {
                        continue;
                    }
                    if let Some(parent_fqdn) = gamma_parent_fqdn.as_deref()
                        && !destination_admitted(proxy_namespace, parent_fqdn, rule_port)
                    {
                        withheld_gamma_ports.insert(rule_port);
                        continue;
                    }
                    let Some(destination) = rule.get("destination") else {
                        continue;
                    };
                    if let Some(uid) = destination
                        .get("upstream_id")
                        .and_then(serde_json::Value::as_str)
                    {
                        let targets_ok = upstreams.get(&(proxy_namespace, uid)).is_some_and(|u| {
                            u.targets
                                .iter()
                                .all(|t| gamma_dest_admitted(t.host.as_str(), t.port))
                        });
                        if !targets_ok {
                            withheld_gamma_ports.insert(rule_port);
                        }
                    } else {
                        let host = destination
                            .get("backend_host")
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or(proxy.backend_host.as_str());
                        let port = destination
                            .get("backend_port")
                            .and_then(serde_json::Value::as_u64)
                            .and_then(|port| u16::try_from(port).ok())
                            .unwrap_or(proxy.backend_port);
                        if !gamma_dest_admitted(host, port) {
                            withheld_gamma_ports.insert(rule_port);
                        }
                    }
                }
            }
        }
        let mut surviving_gamma_attached_rules: usize = 0;
        let mut destinations: Vec<(&str, u16)> = Vec::new();
        if !proxy.backend_host.is_empty()
            && proxy.backend_port != 0
            && !(is_gamma_proxy
                && proxy
                    .backend_host
                    .eq_ignore_ascii_case(crate::modes::mesh::config::GAMMA_NO_FORWARD_HOST))
            && !(proxy.backend_port
                == crate::modes::mesh::config::VIRTUAL_SERVICE_REDIRECT_NO_BACKEND_PORT
                && proxy.backend_host.eq_ignore_ascii_case(
                    crate::modes::mesh::config::VIRTUAL_SERVICE_REDIRECT_NO_BACKEND_HOST,
                ))
        {
            destinations.push((proxy.backend_host.as_str(), proxy.backend_port));
        }
        for &plugin in &route_plugins {
            if plugin.plugin_name != "mesh_route_dispatch" {
                continue;
            }
            if let Some(weighted_splits) = plugin
                .config
                .get("weighted_splits")
                .and_then(serde_json::Value::as_array)
            {
                for split in weighted_splits {
                    if let Some(uid) = split.get("upstream_id").and_then(serde_json::Value::as_str)
                    {
                        upstream_ids.insert(uid);
                    }
                }
            }
            for rule in plugin
                .config
                .get("rules")
                .and_then(serde_json::Value::as_array)
                .into_iter()
                .flatten()
            {
                if is_gamma_proxy
                    && rule_match_port(rule).is_some_and(|p| withheld_gamma_ports.contains(&p))
                {
                    continue;
                }
                if is_gamma_proxy
                    && gamma_parent_fqdn
                        .as_deref()
                        .is_none_or(|fqdn| gamma_parent_passthrough_rule_port(rule, fqdn).is_none())
                {
                    surviving_gamma_attached_rules += 1;
                }
                let Some(destination) = rule.get("destination") else {
                    continue;
                };
                if let Some(uid) = destination
                    .get("upstream_id")
                    .and_then(serde_json::Value::as_str)
                {
                    upstream_ids.insert(uid);
                    continue;
                }
                let host = destination
                    .get("backend_host")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or(proxy.backend_host.as_str());
                let port = destination
                    .get("backend_port")
                    .and_then(serde_json::Value::as_u64)
                    .and_then(|port| u16::try_from(port).ok())
                    .unwrap_or(proxy.backend_port);
                if !host.is_empty()
                    && port != 0
                    && !(is_gamma_proxy
                        && host.eq_ignore_ascii_case(
                            crate::modes::mesh::config::GAMMA_NO_FORWARD_HOST,
                        ))
                {
                    destinations.push((host, port));
                }
            }
        }
        if is_gamma_proxy && !withheld_gamma_ports.is_empty() && surviving_gamma_attached_rules == 0
        {
            continue;
        }
        let mut route_upstreams: Vec<&Upstream> = Vec::with_capacity(upstream_ids.len());
        for upstream_id in &upstream_ids {
            match upstreams.get(&(proxy_namespace, *upstream_id)) {
                Some(&upstream) => route_upstreams.push(upstream),
                None => self_contained = false,
            }
        }
        for &upstream in &route_upstreams {
            for target in &upstream.targets {
                destinations.push((target.host.as_str(), target.port));
            }
        }
        if !self_contained {
            debug!(
                proxy_id = %sanitize_startup_cause(format!("{:?}", proxy.id.to_string()), &[]),
                "VirtualService HTTP route is not self-contained; not carrying it to the \
                 mesh slice"
            );
            continue;
        }
        // Mirror data-plane weighted-split/branch admission limits for GAMMA
        // routes (issue #7538): if a consumer GAMMA route would be refused by
        // the data plane (exceeding `MAX_WEIGHTED_SPLITS` or
        // `MAX_NODE_WAYPOINT_ROUTE_BRANCHES` — enforced for both weighted
        // splits and direct backends), withhold it here before
        // consumer-vs-producer precedence is decided so it never suppresses a
        // valid producer GAMMA route.
        if is_gamma_proxy {
            // The NodeWaypoint authorization branch table (`mod.rs`) tracks
            // materialized branch identities: the proxy's own destination
            // (including `GAMMA_NO_FORWARD_HOST` or `proxy.upstream_id`), each
            // non-withheld direct rule destination, and each split's
            // materialized legs (shared Service port upstreams plus per-split
            // residual external upstreams) or flattened `upstream_id`.
            let effective_ns = rehome_namespace.unwrap_or(proxy_namespace);
            let branch_ctx = SplitBranchContext {
                mesh,
                admitted_destination_rules,
                effective_namespace: effective_ns,
                cluster_domain,
                topology: split_leg_topology,
            };
            let mut authz_branches: BTreeSet<MaterializedBranch> = BTreeSet::new();
            if let Some(uid) = proxy.upstream_id.as_deref() {
                authz_branches.insert(MaterializedBranch::Upstream(uid.to_string()));
            } else if !proxy.backend_host.trim().is_empty() && proxy.backend_port != 0 {
                authz_branches.insert(classify_direct_branch(
                    &proxy.backend_host,
                    proxy.backend_port,
                    false,
                    &branch_ctx,
                ));
            }
            for plugin in &route_plugins {
                if plugin.plugin_name != "mesh_route_dispatch" {
                    continue;
                }
                if let Some(rules) = plugin
                    .config
                    .get("rules")
                    .and_then(serde_json::Value::as_array)
                {
                    for rule in rules {
                        if rule_match_port(rule)
                            .is_some_and(|port| withheld_gamma_ports.contains(&port))
                        {
                            continue;
                        }
                        let Some(destination) = rule.get("destination") else {
                            continue;
                        };
                        if destination.get("upstream_id").is_some() {
                            continue;
                        }
                        let host = destination
                            .get("backend_host")
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or(proxy.backend_host.as_str());
                        let port = destination
                            .get("backend_port")
                            .and_then(serde_json::Value::as_u64)
                            .and_then(|port| u16::try_from(port).ok())
                            .unwrap_or(proxy.backend_port);
                        let has_rewrite_authority = rule
                            .get("rewrite")
                            .and_then(|r| r.get("authority"))
                            .and_then(serde_json::Value::as_str)
                            .is_some();
                        if !host.trim().is_empty() && port != 0 {
                            authz_branches.insert(classify_direct_branch(
                                host,
                                port,
                                has_rewrite_authority,
                                &branch_ctx,
                            ));
                        }
                    }
                }
            }
            let mut active_split_count: usize = 0;
            for &upstream in &route_upstreams {
                let targets: Vec<(&str, u16)> = upstream
                    .targets
                    .iter()
                    .filter(|t| !t.host.trim().is_empty() && t.port != 0)
                    .map(|t| (t.host.as_str(), t.port))
                    .collect();
                if insert_split_branches(&mut authz_branches, &upstream.id, &targets, &branch_ctx) {
                    active_split_count += 1;
                }
            }
            if active_split_count > crate::plugins::mesh_route_dispatch::MAX_WEIGHTED_SPLITS
                || authz_branches.len()
                    > crate::plugins::mesh::authz::MAX_NODE_WAYPOINT_ROUTE_BRANCHES
            {
                debug!(
                    proxy_id = %sanitize_startup_cause(format!("{:?}", proxy.id.to_string()), &[]),
                    "GAMMA HTTP route exceeds data-plane weighted-split or branch limits; \
                     withholding before precedence resolution"
                );
                continue;
            }
        }
        if let Some(cluster_domain) = portless_rewrite_cluster_domain
            && route_plugins.iter().any(|plugin| {
                portless_authority_rewrite_names_multi_port_service(
                    plugin,
                    proxy,
                    mesh,
                    cluster_domain,
                )
            })
        {
            debug!(
                proxy_id = %sanitize_startup_cause(format!("{:?}", proxy.id.to_string()), &[]),
                "VirtualService HTTP route rewrites the authority to a port-less host of a \
                 multi-port Service; not carrying it to the Sidecar slice"
            );
            continue;
        }
        if !destinations
            .iter()
            .all(|(host, port)| destination_admitted(proxy_namespace, host, *port))
        {
            continue;
        }
        // Issue #7499 / #7538: a destination in another namespace rides only
        // when every binding listing the route authorizes that Service (for
        // targets outside `proxy_namespace`) and this subscriber sees its port
        // (for targets outside `effective_namespace`). When a cross-namespace
        // GAMMA producer route is projected onto a Sidecar/NodeWaypoint in
        // another namespace (`effective_namespace != proxy_namespace`), the
        // serialized route resources are re-homed into `effective_namespace` so
        // the data plane dials every backend outside `effective_namespace`
        // (both the producer's own namespace and ReferenceGrant-granted third
        // namespaces) through `#7499`'s cross-namespace clone machinery.
        let effective_namespace = rehome_namespace.unwrap_or(proxy_namespace);
        let mut route_targets: BTreeSet<(String, String)> = BTreeSet::new();
        let mut cross_namespace_withheld = false;
        for (host, port) in &destinations {
            if let Some((target_namespace, target_name)) =
                carried_route_cross_namespace_service(host, proxy_namespace, cluster_domain)
            {
                let authorized = bindings.iter().all(|binding| {
                    virtual_service_http_routes_authorize_target(
                        binding,
                        &target_namespace,
                        &target_name,
                    )
                });
                if !authorized {
                    cross_namespace_withheld = true;
                    break;
                }
            }
            let Some((target_namespace, target_name)) =
                carried_route_cross_namespace_service(host, effective_namespace, cluster_domain)
            else {
                continue;
            };
            if !cross_namespace_target_visible(&target_namespace, &target_name, *port) {
                cross_namespace_withheld = true;
                break;
            }
            route_targets.insert((target_namespace, target_name));
        }
        if cross_namespace_withheld {
            debug!(
                proxy_id = %sanitize_startup_cause(format!("{:?}", proxy.id.to_string()), &[]),
                "VirtualService HTTP route names a Service in another namespace that its \
                 binding does not authorize or this subscriber does not see; not carrying it \
                 to the mesh slice"
            );
            continue;
        }
        // Issue #7499: a data plane refuses a set over the authorization
        // budget as a whole, so a route that would overflow it is withheld
        // here instead (in route order, deterministic), and the rest of the
        // generation still applies.
        if set.authorized_cross_namespace_targets.len() + route_targets.len()
            > MAX_HTTP_ROUTE_CROSS_NAMESPACE_TARGETS
        {
            cross_namespace_budget_withheld += 1;
            continue;
        }
        let Ok(mut proxy_value) = serde_json::to_value(proxy) else {
            continue;
        };
        let rehome_value_namespace = |value: &mut serde_json::Value| {
            if effective_namespace != proxy_namespace
                && let Some(object) = value.as_object_mut()
            {
                object.insert(
                    "namespace".to_string(),
                    serde_json::Value::String(effective_namespace.to_string()),
                );
            }
        };
        rehome_value_namespace(&mut proxy_value);
        let mut plugin_values = Vec::with_capacity(route_plugins.len());
        let mut upstream_values = Vec::with_capacity(route_upstreams.len());
        let mut serialized = true;
        for &plugin in &route_plugins {
            if carried_plugins.contains(&(plugin.namespace.as_str(), plugin.id.as_str())) {
                continue;
            }
            match serde_json::to_value(plugin) {
                Ok(mut value) => {
                    if plugin.plugin_name == "mesh_route_dispatch"
                        && !withheld_gamma_ports.is_empty()
                        && let Some(rules) = value
                            .get_mut("config")
                            .and_then(|cfg| cfg.get_mut("rules"))
                            .and_then(serde_json::Value::as_array_mut)
                    {
                        rules.retain(|rule| {
                            rule_match_port(rule).is_none_or(|p| !withheld_gamma_ports.contains(&p))
                        });
                    }
                    rehome_value_namespace(&mut value);
                    plugin_values.push((plugin, value));
                }
                Err(_) => serialized = false,
            }
        }
        for &upstream in &route_upstreams {
            if carried_upstreams.contains(&(upstream.namespace.as_str(), upstream.id.as_str())) {
                continue;
            }
            match serde_json::to_value(upstream) {
                Ok(mut value) => {
                    rehome_value_namespace(&mut value);
                    upstream_values.push((upstream, value));
                }
                Err(_) => serialized = false,
            }
        }
        if !serialized {
            warn!(
                proxy_id = %sanitize_startup_cause(format!("{:?}", proxy.id.to_string()), &[]),
                "Failed to serialize a VirtualService HTTP route into the mesh slice; \
                 dropping the route fail-closed"
            );
            continue;
        }
        set.proxies.push(proxy_value);
        set.authorized_cross_namespace_targets
            .extend(route_targets.into_iter().map(|(namespace, name)| {
                MeshHttpRouteCrossNamespaceTarget {
                    proxy_namespace: if emit_proxy_namespace {
                        effective_namespace.to_string()
                    } else {
                        String::new()
                    },
                    proxy_id: proxy.id.clone(),
                    namespace,
                    name,
                }
            }));
        for (plugin, value) in plugin_values {
            carried_plugins.insert((plugin.namespace.as_str(), plugin.id.as_str()));
            set.plugin_configs.push(value);
        }
        for (upstream, value) in upstream_values {
            carried_upstreams.insert((upstream.namespace.as_str(), upstream.id.as_str()));
            set.upstreams.push(value);
        }
    }
    if cross_namespace_budget_withheld > 0 {
        warn!(
            routes = cross_namespace_budget_withheld,
            limit = MAX_HTTP_ROUTE_CROSS_NAMESPACE_TARGETS,
            "VirtualService HTTP routes withheld from the mesh slice: their cross-namespace \
             destination authorizations would exceed the per-slice budget a data plane accepts \
             (issue #7499); plain Service routing remains where it already exists"
        );
    }
    set
}

/// Project the VirtualService HTTP routes a ServiceWaypoint serves (issue
/// #7500): the routes of the Services bound to this exact waypoint, through
/// the same self-containment checks as [`node_waypoint_http_route_set`].
///
/// Strictly gated on `bound_services`
/// ([`MeshSlice::service_waypoint_bound_services`], non-empty only when this
/// waypoint's `MeshWaypointBinding` claims service traffic with
/// `waypoint_for` `service` or `all`). An empty binding projects an EMPTY set,
/// even while `narrow_for_service_waypoint` fail-opens the `services` routing
/// view during a rollout: route admission never fails open.
///
/// A route proxy rides the slice only when ALL of these hold:
/// - its VirtualService binding is exported to the waypoint namespace (the
///   subscription namespace, as on every other topology);
/// - one of the proxy's `hosts` names a canonical host variant of a bound
///   Service `(svc_ns, svc)` (a dotless short host only in its own
///   namespace), so proxies of the same VirtualService that target unrelated
///   hosts stay off the slice;
/// - **anti-hijack namespace rule:** for that bound Service, the
///   VirtualService lives in `svc_ns` itself, or in the waypoint's own
///   namespace with an `exportTo` that admits `svc_ns` (a Service bound to a
///   waypoint in another namespace through `istio.io/use-waypoint-namespace`).
///   A VirtualService in an unrelated third namespace is never admitted onto
///   another tenant's waypoint, even with `exportTo: ["*"]`;
/// - every destination (direct backend, `mesh_route_dispatch` rule
///   destination, weighted-split target) is a bound Service in the route's own
///   namespace, an external host, or a ReferenceGrant-authorized Service in
///   another namespace within the CP scope and bearer `ns` ceiling
///   ([`service_waypoint_route_destination_admitted`], issues #7499 and #7501).
///   An unbound same-namespace Service or an unauthorized cross-namespace
///   Service is refused here; a route never widens `bound_services`, ordinary
///   `workloads`, or the inbound relay inventory.
///
/// The projection reads only the routes; the bound-Service set itself and the
/// inbound relay inventory derived from it are never widened by a route.
fn service_waypoint_http_route_set(
    config: &GatewayConfig,
    mesh: &MeshConfig,
    waypoint_namespace: &str,
    bound_services: &[MeshWaypointServiceRef],
    cluster_domain: &str,
    allow_l7_cross_namespace_grants: bool,
) -> MeshHttpRouteSet {
    if bound_services.is_empty() {
        return MeshHttpRouteSet::default();
    }
    let bound: BTreeSet<(&str, &str)> = bound_services
        .iter()
        .map(|service| (service.namespace.as_str(), service.name.as_str()))
        .collect();
    // The bound Services the inventory models, with their host variants.
    let bound_services_with_hosts: Vec<(&str, &str, Vec<String>)> = mesh
        .services
        .iter()
        .filter(|service| bound.contains(&(service.namespace.as_str(), service.name.as_str())))
        .map(|service| {
            (
                service.namespace.as_str(),
                service.name.as_str(),
                service_host_aliases(&service.name, &service.namespace, cluster_domain),
            )
        })
        .collect();
    if bound_services_with_hosts.is_empty() {
        return MeshHttpRouteSet::default();
    }
    let bound_hosts: Vec<(&str, &Vec<String>)> = bound_services_with_hosts
        .iter()
        .map(|(namespace, _, aliases)| (*namespace, aliases))
        .collect();
    let binding_owns_service =
        |binding: &MeshVirtualServiceHttpRoutes, service_namespace: &str| -> bool {
            service_waypoint_route_owner_admission(binding, waypoint_namespace, service_namespace)
                .is_ok()
        };
    let mut set = node_waypoint_http_route_set(
        config,
        mesh,
        &|binding: &MeshVirtualServiceHttpRoutes| {
            bound_hosts
                .iter()
                .any(|(service_namespace, _)| binding_owns_service(binding, service_namespace))
        },
        &|binding: &MeshVirtualServiceHttpRoutes, proxy: &Proxy| {
            proxy.hosts.iter().any(|host| {
                bound_hosts.iter().any(|(service_namespace, aliases)| {
                    binding_owns_service(binding, service_namespace)
                        && service_alias_names_host(
                            aliases,
                            service_namespace,
                            &proxy.namespace,
                            host,
                        )
                })
            })
        },
        &|proxy_namespace: &str, host: &str, _port: u16| {
            service_waypoint_route_destination_admitted(
                mesh,
                &bound,
                cluster_domain,
                proxy_namespace,
                host,
            )
        },
        None,
        cluster_domain,
        // Issue #7501: ReferenceGrant-authorized cross-namespace targets ride
        // onto a ServiceWaypoint slice when the target Service and port exist
        // in the CP-filtered view (which already enforced CP scope and bearer
        // `ns` claims). They never widen `bound_services` or
        // `inbound_relay_destinations`.
        &|target_namespace: &str, target_name: &str, port: u16| {
            allow_l7_cross_namespace_grants
                && mesh.services.iter().any(|service| {
                    service.namespace == target_namespace
                        && service.name == target_name
                        && service
                            .ports
                            .iter()
                            .any(|service_port| service_port.port == port)
                })
        },
        allow_l7_cross_namespace_grants,
        None,
        &[],
        SplitLegTopology::ServiceWaypoint,
    );
    // Which bound Service each carried route is admitted for: the data plane
    // builds each Service's route partition from exactly these, since only
    // the control plane sees the binding's `exportTo`. Uses the same
    // any-qualifying-binding selection as `node_waypoint_http_route_set`'s
    // `route_admitted` check so projection and attachment construction agree
    // when distinct bindings in one namespace list the same proxy ID.
    let mut bindings: HashMap<(&str, &str), Vec<&MeshVirtualServiceHttpRoutes>> = HashMap::new();
    for binding in &mesh.virtual_service_http_routes {
        for id in &binding.proxy_ids {
            bindings
                .entry((binding.namespace.as_str(), id.as_str()))
                .or_default()
                .push(binding);
        }
    }
    let authoritative_service_identities: BTreeSet<(&str, &str)> = mesh
        .service_waypoint_authoritative_service_identities
        .iter()
        .map(|(ns, name)| (ns.as_str(), name.as_str()))
        .chain(
            mesh.services
                .iter()
                .map(|service| (service.namespace.as_str(), service.name.as_str())),
        )
        .collect();
    let mut unbound_qualified_hosts: HashSet<String> = HashSet::new();
    let mut unbound_short_hosts: HashMap<&str, HashSet<String>> = HashMap::new();
    for (ns, name) in authoritative_service_identities {
        if bound.contains(&(ns, name)) {
            continue;
        }
        for alias in service_host_aliases(name, ns, cluster_domain) {
            if alias.contains('.') {
                unbound_qualified_hosts.insert(alias);
            } else {
                unbound_short_hosts.entry(ns).or_default().insert(alias);
            }
        }
    }
    let mut attachments: BTreeSet<MeshHttpRouteServiceAttachment> = BTreeSet::new();
    for proxy in &mut set.proxies {
        let (Some(proxy_namespace), Some(proxy_id)) = (
            proxy
                .get("namespace")
                .and_then(serde_json::Value::as_str)
                .map(str::to_string),
            proxy
                .get("id")
                .and_then(serde_json::Value::as_str)
                .map(str::to_string),
        ) else {
            continue;
        };
        let Some(route_bindings) = bindings.get(&(proxy_namespace.as_str(), proxy_id.as_str()))
        else {
            continue;
        };
        let hosts: Vec<String> = proxy
            .get("hosts")
            .and_then(serde_json::Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(serde_json::Value::as_str)
            .map(str::to_string)
            .collect();
        for (service_namespace, service_name, aliases) in &bound_services_with_hosts {
            if route_bindings
                .iter()
                .any(|binding| binding_owns_service(binding, service_namespace))
                && hosts.iter().any(|host| {
                    service_alias_names_host(aliases, service_namespace, &proxy_namespace, host)
                })
            {
                attachments.insert(MeshHttpRouteServiceAttachment {
                    proxy_namespace: proxy_namespace.clone(),
                    proxy_id: proxy_id.clone(),
                    service_namespace: service_namespace.to_string(),
                    service_name: service_name.to_string(),
                });
            }
        }
        // Strip hosts owned by unbound Services while full mesh Service
        // ownership is still known on the control plane, so a multi-host
        // VirtualService attached to a bound Service never admits an unbound
        // Service's hostname inside that bound Service's L7 partition.
        let ns_short_hosts = unbound_short_hosts.get(proxy_namespace.as_str());
        if (!unbound_qualified_hosts.is_empty() || ns_short_hosts.is_some())
            && let Some(host_array) = proxy
                .get_mut("hosts")
                .and_then(serde_json::Value::as_array_mut)
        {
            host_array.retain(|value| {
                let Some(host) = value.as_str() else {
                    return true;
                };
                let normalized = host.trim().trim_end_matches('.').to_ascii_lowercase();
                if normalized.is_empty() {
                    return true;
                }
                if normalized.contains('.') {
                    !unbound_qualified_hosts.contains(&normalized)
                } else {
                    !ns_short_hosts.is_some_and(|short| short.contains(&normalized))
                }
            });
        }
    }
    // Never truncated: each attachment is one carried route host naming one
    // bound Service, so the list is bounded by the carried routes themselves.
    // Note: VirtualService-over-GAMMA precedence for cross-namespace waypoint
    // VirtualServices is enforced on the data plane in
    // `ServiceWaypointL7Routes::build` AFTER backend binding so a VirtualService
    // whose backend scales to zero never suppresses a valid GAMMA route.
    set.service_waypoint_attachments = attachments.into_iter().collect();
    set
}

/// Why a ServiceWaypoint does not carry a mesh-bound VirtualService's
/// `http[]` routes for one Service bound to it (issue #7500). Reported on the
/// VirtualService status so the author is never left with a silent drop.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ServiceWaypointRouteExclusionReason {
    /// The VirtualService lives in the bound Service's own namespace but its
    /// `exportTo` does not admit the waypoint's namespace, where the waypoint
    /// proxy runs (Istio visibility: a proxy sees only VirtualServices
    /// exported to its namespace).
    NotExportedToWaypointNamespace,
    /// The VirtualService lives in the waypoint's namespace but its
    /// `exportTo` does not admit the bound Service's namespace (spec §3.2,
    /// `istio.io/use-waypoint-namespace`).
    NotExportedToServiceNamespace,
    /// The VirtualService lives in neither the bound Service's namespace nor
    /// the waypoint's (the anti-hijack rule, spec §3.2): never admitted,
    /// whatever its `exportTo`.
    ForeignNamespace,
}

impl ServiceWaypointRouteExclusionReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NotExportedToWaypointNamespace => "not_exported_to_waypoint_namespace",
            Self::NotExportedToServiceNamespace => "not_exported_to_service_namespace",
            Self::ForeignNamespace => "foreign_namespace",
        }
    }
}

/// The ONE owner/visibility rule for a ServiceWaypoint carrying a
/// VirtualService's routes for a Service bound to it (issue #7500), shared by
/// the slice projection and the VirtualService status so the two never
/// disagree.
///
/// A VirtualService in the Service's own namespace must be exported to the
/// waypoint's namespace: the waypoint is a proxy in that namespace, and the
/// spec's projection carries a binding only when its `exportTo` admits the
/// subscription namespace (§3.2, the rule every topology shares); the
/// anti-hijack bullet adds an owner restriction and lifts no visibility rule.
/// A VirtualService in the waypoint's namespace must be exported to the
/// Service's namespace (§3.2). Any other namespace is refused.
pub fn service_waypoint_route_owner_admission(
    binding: &MeshVirtualServiceHttpRoutes,
    waypoint_namespace: &str,
    service_namespace: &str,
) -> Result<(), ServiceWaypointRouteExclusionReason> {
    // GAMMA consumer routes (`binding.namespace != service_namespace`) steer
    // only their own namespace's clients and must NEVER be applied on a
    // ServiceWaypoint (which serves all clients of the bound Service), even if
    // the consumer route happens to live in `waypoint_namespace` (issue #7538).
    if binding
        .name
        .starts_with(crate::modes::mesh::config::GAMMA_ROUTE_BINDING_NAME_PREFIX)
        && binding.namespace != service_namespace
    {
        return Err(ServiceWaypointRouteExclusionReason::ForeignNamespace);
    }
    if binding.namespace == service_namespace {
        if virtual_service_http_routes_exported_to_namespace(binding, waypoint_namespace) {
            Ok(())
        } else {
            Err(ServiceWaypointRouteExclusionReason::NotExportedToWaypointNamespace)
        }
    } else if binding.namespace == waypoint_namespace {
        if virtual_service_http_routes_exported_to_namespace(binding, service_namespace) {
            Ok(())
        } else {
            Err(ServiceWaypointRouteExclusionReason::NotExportedToServiceNamespace)
        }
    } else {
        Err(ServiceWaypointRouteExclusionReason::ForeignNamespace)
    }
}

/// One bound Service a ServiceWaypoint will not carry a VirtualService's
/// routes for, and why (issue #7500).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ServiceWaypointRouteExclusion {
    pub service_namespace: String,
    pub service_name: String,
    pub reason: ServiceWaypointRouteExclusionReason,
}

/// The bound Services whose ServiceWaypoint will NOT carry `binding`'s routes
/// although one of its route hosts names them (issue #7500), for the
/// VirtualService status. Reads the same host match and owner rule as the
/// projection; only bindings that claim service traffic count. Sorted and
/// de-duplicated.
pub fn service_waypoint_route_exclusions(
    config: &GatewayConfig,
    binding: &MeshVirtualServiceHttpRoutes,
    cluster_domain: &str,
) -> Vec<ServiceWaypointRouteExclusion> {
    let Some(mesh) = config.mesh.as_deref() else {
        return Vec::new();
    };
    let hosts: Vec<&str> = config
        .proxies
        .iter()
        .filter(|proxy| {
            proxy.namespace == binding.namespace && binding.proxy_ids.contains(&proxy.id)
        })
        .flat_map(|proxy| proxy.hosts.iter().map(String::as_str))
        .collect();
    if hosts.is_empty() {
        return Vec::new();
    }
    let mut exclusions = BTreeSet::new();
    for waypoint in &mesh.waypoint_bindings {
        if !waypoint_for_claims_service_traffic(&waypoint.waypoint_for) {
            continue;
        }
        for service in &waypoint.services {
            let aliases = service_host_aliases(&service.name, &service.namespace, cluster_domain);
            if !hosts.iter().any(|host| {
                service_alias_names_host(&aliases, &service.namespace, &binding.namespace, host)
            }) {
                continue;
            }
            if let Err(reason) = service_waypoint_route_owner_admission(
                binding,
                &waypoint.namespace,
                &service.namespace,
            ) {
                exclusions.insert(ServiceWaypointRouteExclusion {
                    service_namespace: service.namespace.clone(),
                    service_name: service.name.clone(),
                    reason,
                });
            }
        }
    }
    exclusions.into_iter().collect()
}

/// Whether `host` (as a route declares it in `route_namespace`) is one of a
/// Service's `aliases` ([`service_host_aliases`]). The dotless short alias
/// resolves in the route's own namespace only, as Istio resolves short hosts.
fn service_alias_names_host(
    aliases: &[String],
    service_namespace: &str,
    route_namespace: &str,
    host: &str,
) -> bool {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    !host.is_empty()
        && aliases.iter().any(|alias| {
            *alias == host && (alias.contains('.') || service_namespace == route_namespace)
        })
}

/// Whether a ServiceWaypoint carried route may name destination `host`
/// (issue #7500): a bound Service, or a host that is not an in-cluster
/// Service. A Service the inventory models but this waypoint is not bound to
/// is refused, and so is any `*.svc[.<cluster domain>]` name the inventory
/// does not model (the data plane would have no secured upstream for it and
/// must never dial a Service DNS name in plaintext).
fn service_waypoint_route_destination_admitted(
    mesh: &MeshConfig,
    bound: &BTreeSet<(&str, &str)>,
    cluster_domain: &str,
    route_namespace: &str,
    host: &str,
) -> bool {
    let canonical = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if canonical.is_empty() {
        return false;
    }
    if let Some(service) = mesh.services.iter().find(|service| {
        service_alias_names_host(
            &service_host_aliases(&service.name, &service.namespace, cluster_domain),
            &service.namespace,
            route_namespace,
            &canonical,
        )
    }) {
        // Same-namespace in-cluster Services must be bound to this waypoint.
        // Cross-namespace Services defer to `node_waypoint_http_route_set`'s
        // ReferenceGrant and visibility check (issues #7499, #7501).
        if service.namespace == route_namespace {
            return bound.contains(&(service.namespace.as_str(), service.name.as_str()));
        }
        return carried_route_cross_namespace_service(&canonical, route_namespace, cluster_domain)
            .is_some();
    }
    let cluster_domain = cluster_domain
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let names_cluster_service = canonical.ends_with(".svc")
        || (!cluster_domain.is_empty() && canonical.ends_with(&format!(".svc.{cluster_domain}")));
    !names_cluster_service
}

/// Whether a route's `mesh_route_dispatch` instance has a rule that rewrites
/// the authority to a host with no port while its destination is an in-mesh
/// Service with more than one HTTP port in the full inventory (issue #7423).
/// A Sidecar forwards an admitted rewrite verbatim, and the destination Sidecar
/// cannot pick among several ports without one. Over-matching (any Service
/// alias match) only withholds more routes.
fn portless_authority_rewrite_names_multi_port_service(
    plugin: &crate::config::types::PluginConfig,
    proxy: &crate::config::types::Proxy,
    mesh: &MeshConfig,
    cluster_domain: &str,
) -> bool {
    if plugin.plugin_name != "mesh_route_dispatch" {
        return false;
    }
    plugin
        .config
        .get("rules")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
        .any(|rule| {
            let Some(authority) = rule
                .get("rewrite")
                .and_then(|rewrite| rewrite.get("authority"))
                .and_then(serde_json::Value::as_str)
            else {
                return false;
            };
            if authority.trim().contains(':') {
                return false;
            }
            let destination = rule.get("destination");
            if destination
                .and_then(|destination| destination.get("upstream_id"))
                .is_some()
            {
                // A split destination is refused by the data plane.
                return false;
            }
            let host = destination
                .and_then(|destination| destination.get("backend_host"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or(proxy.backend_host.as_str())
                .trim()
                .trim_end_matches('.')
                .to_ascii_lowercase();
            mesh.services.iter().any(|service| {
                crate::modes::mesh::service_http_family_ports(service).len() > 1
                    && service_host_aliases(&service.name, &service.namespace, cluster_domain)
                        .iter()
                        .any(|alias| {
                            *alias == host
                                && (alias.contains('.') || service.namespace == proxy.namespace)
                        })
            })
        })
}

/// Id prefix shared by every route plugin the K8s translator attaches to a
/// VirtualService HTTP route (`istio-vs-mrd-`, `istio-vs-cors-`, …).
pub(crate) const VIRTUAL_SERVICE_HTTP_ROUTE_PROXY_PLUGIN_PREFIX: &str = "istio-vs-";

/// Whether a proxy with this id is of a kind a slice can carry: a VirtualService
/// HTTP or L4 route, or a Service-attached (GAMMA) route.
pub(crate) fn is_slice_route_proxy_id(id: &str) -> bool {
    crate::modes::mesh::config::is_virtual_service_http_route_proxy_id(id)
        || id.starts_with(crate::proxy::stream_match::ISTIO_VS_L4_PROXY_ID_PREFIX)
}

/// Whether an upstream with this id is of a kind a slice can carry.
pub(crate) fn is_slice_route_upstream_id(id: &str) -> bool {
    id.starts_with(VIRTUAL_SERVICE_HTTP_ROUTE_UPSTREAM_ID_PREFIX)
        || id.starts_with(crate::proxy::stream_match::ISTIO_VS_L4_UPSTREAM_ID_PREFIX)
}

/// The proxies, upstreams and plugin configs of a [`GatewayConfig`] that can
/// ride a slice, in configuration order.
pub(crate) struct SliceRouteResources<'a> {
    pub(crate) proxies: Vec<&'a Proxy>,
    pub(crate) upstreams: Vec<&'a crate::config::types::Upstream>,
    pub(crate) plugin_configs: Vec<&'a crate::config::types::PluginConfig>,
}

/// Everything in `config` besides its mesh block that
/// [`MeshSlice::from_gateway_config`] reads for any subscriber: the HTTP routes
/// a [`MeshConfig::virtual_service_http_routes`] binding lists with their
/// plugins, the VirtualService L4 routes, and the upstreams both name.
///
/// The control plane binds this content to the published mesh revision, so a
/// slice must not start to read a resource this function leaves out.
pub(crate) fn slice_route_resources(config: &GatewayConfig) -> SliceRouteResources<'_> {
    let bound: HashSet<(&str, &str)> = config
        .mesh
        .iter()
        .flat_map(|mesh| &mesh.virtual_service_http_routes)
        .flat_map(|binding| {
            binding
                .proxy_ids
                .iter()
                .map(move |id| (binding.namespace.as_str(), id.as_str()))
        })
        .filter(|(_, id)| crate::modes::mesh::config::is_virtual_service_http_route_proxy_id(id))
        .collect();
    let proxies: Vec<&Proxy> = config
        .proxies
        .iter()
        .filter(|proxy| {
            bound.contains(&(proxy.namespace.as_str(), proxy.id.as_str()))
                || (proxy
                    .id
                    .starts_with(crate::proxy::stream_match::ISTIO_VS_L4_PROXY_ID_PREFIX)
                    && proxy
                        .stream_match
                        .as_ref()
                        .is_some_and(|criteria| !criteria.is_empty()))
        })
        .collect();
    let plugin_configs: Vec<&crate::config::types::PluginConfig> = config
        .plugin_configs
        .iter()
        .filter(|plugin| {
            plugin
                .proxy_id
                .as_deref()
                .is_some_and(|proxy_id| bound.contains(&(plugin.namespace.as_str(), proxy_id)))
        })
        .collect();
    let named: HashSet<(&str, &str)> = proxies
        .iter()
        .filter_map(|proxy| Some((proxy.namespace.as_str(), proxy.upstream_id.as_deref()?)))
        .chain(
            plugin_configs
                .iter()
                .filter(|plugin| plugin.plugin_name == "mesh_route_dispatch")
                .flat_map(|plugin| {
                    mesh_route_dispatch_rule_upstream_ids(&plugin.config)
                        .into_iter()
                        .map(move |id| (plugin.namespace.as_str(), id))
                }),
        )
        .collect();
    let upstreams = config
        .upstreams
        .iter()
        .filter(|upstream| {
            is_slice_route_upstream_id(&upstream.id)
                && named.contains(&(upstream.namespace.as_str(), upstream.id.as_str()))
        })
        .collect();
    SliceRouteResources {
        proxies,
        upstreams,
        plugin_configs,
    }
}

/// Record metadata that says nothing about what a carried route does. The
/// Kubernetes translator stamps both anew on every pass.
const CARRIED_RECORD_TIMESTAMPS: [&str; 2] = ["created_at", "updated_at"];

fn is_carried_record_timestamp(key: &str) -> bool {
    CARRIED_RECORD_TIMESTAMPS.contains(&key)
}

/// Whether two lists of carried route records are the same apart from their
/// timestamps.
fn carried_records_eq(left: &[serde_json::Value], right: &[serde_json::Value]) -> bool {
    left.len() == right.len()
        && left
            .iter()
            .zip(right)
            .all(|(left, right)| carried_record_eq(left, right))
}

fn carried_record_eq(left: &serde_json::Value, right: &serde_json::Value) -> bool {
    let (Some(left_fields), Some(right_fields)) = (left.as_object(), right.as_object()) else {
        return left == right;
    };
    let content_len = |fields: &serde_json::Map<String, serde_json::Value>| {
        fields
            .keys()
            .filter(|key| !is_carried_record_timestamp(key))
            .count()
    };
    content_len(left_fields) == content_len(right_fields)
        && left_fields
            .iter()
            .filter(|(key, _)| !is_carried_record_timestamp(key))
            .all(|(key, value)| right_fields.get(key) == Some(value))
}

/// Drop the timestamps of one carried route record.
pub(crate) fn strip_carried_record_timestamps(record: &mut serde_json::Value) {
    if let Some(fields) = record.as_object_mut() {
        for key in CARRIED_RECORD_TIMESTAMPS {
            fields.remove(key);
        }
    }
}

fn service_host_aliases(name: &str, namespace: &str, cluster_domain: &str) -> Vec<String> {
    let name = name.trim().trim_end_matches('.').to_ascii_lowercase();
    let namespace = namespace.trim().trim_end_matches('.').to_ascii_lowercase();
    let cluster_domain = cluster_domain
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let mut candidates = vec![
        name.clone(),
        format!("{name}.{namespace}"),
        format!("{name}.{namespace}.svc"),
    ];
    if !cluster_domain.is_empty() {
        candidates.push(format!("{name}.{namespace}.svc.{cluster_domain}"));
    }
    candidates
}

/// Scoping inputs shared by every DestinationRule narrowing pass.
///
/// Bundled so the two Sidecar narrowing paths and the no-Sidecar path cannot
/// drift apart on which namespace is the client, which is the mesh root, or
/// how a rule host resolves to its target service.
pub(crate) struct DestinationRuleScope<'a> {
    /// The subscribing workload's own namespace — Istio's first lookup tier.
    pub client_namespace: &'a str,
    /// `MeshConfig.istio_root_namespace` — Istio's last lookup tier.
    pub root_namespace: &'a str,
    pub cluster_domain: &'a str,
    pub mesh_service_identities: &'a BTreeSet<(String, String)>,
    pub service_entry_hosts: &'a BTreeMap<String, ServiceEntryHostOwner>,
    /// Concrete destination hosts of the carried VirtualService HTTP and L4
    /// route upstreams (issue #7395). They reach DestinationRule selection on
    /// the data plane like registry destinations, so wildcard admission
    /// considers them too (a concrete host under a wildcard ServiceEntry is
    /// owned by that ServiceEntry's namespace, `destination_host_owner`).
    pub carried_destination_hosts: &'a [String],
}

/// Groups admitted DestinationRules by the destination they RESOLVE to, not by
/// how they are spelled: the owning namespace (`None` when ownership could not
/// be established) plus the canonical host.
///
/// Grouping on the resolved owner is what makes tier resolution meaningful —
/// a client-namespace rule, the owning namespace's rule, and a root-namespace
/// rule for one destination all land in the SAME group and are ranked, instead
/// of each becoming its own single-member group that trivially "wins".
type DestinationRuleGroupKey = (Option<String>, String);

/// THE DestinationRule admission pass: export visibility, then Istio's
/// client → service → root lookup tier, then the caller's own scope gate,
/// then per-host tier resolution (issues #2465 + #2469).
///
/// Composition order is load-bearing. `exportTo` is evaluated FIRST and is
/// absolute, so root-namespace fallback can never resurrect a rule the
/// subscriber was never allowed to see — that is what stops #2469's fallback
/// from re-opening #2465. A rule outside all three lookup namespaces is
/// refused outright rather than kept as a low-priority extra.
///
/// `extra_admits(rule, host_scope_namespace, host_aliases)` carries the
/// caller-specific gate (Sidecar egress scope, service-waypoint namespace
/// visibility). It runs after visibility so a hidden rule is never even
/// offered to it. Its namespace argument is
/// `PolicyHostScope::scope_namespace` — a SCOPE input, deliberately distinct
/// from the ownership claim tiering reads.
///
/// The service tier is granted only on EVIDENCE of ownership (see
/// `policy_target_service_ref`). A wildcard host owns nothing itself: it is
/// admitted at the service tier only when it names a registry destination its
/// own namespace owns (`wildcard_destination_rule_admitted_destination`,
/// issue #7395). A host whose owner cannot be established —
/// an external host with no visible ServiceEntry, one claimed by ServiceEntries
/// in two different namespaces, or an unqualified two-label host absent from
/// the service inventory — has NO service tier, so only the client namespace
/// and the configured root namespace may write policy for it. That is the
/// fail-closed direction: it narrows admission, and an unrelated namespace can
/// never nominate itself as the owner of a host it does not own.
///
/// Tier resolution groups by the RESOLVED destination — owning namespace plus
/// canonical host — and keeps only the most specific tier present in each
/// group. Ordering therefore comes from ownership, never from how
/// `(namespace, name)` sorts, so renaming a namespace cannot flip which policy
/// wins. Within one surviving tier every rule is same-namespace by construction
/// (one owner), so those merge in the materializer's deterministic order; a
/// group with more than one is reported once, bounded, with no
/// operator-supplied host or value in the message.
pub(crate) fn admit_destination_rules<'a, F>(
    candidates: impl Iterator<Item = &'a MeshDestinationRule>,
    scope: &DestinationRuleScope<'_>,
    mut extra_admits: F,
) -> Vec<MeshDestinationRule>
where
    F: FnMut(&MeshDestinationRule, &str, &[String]) -> bool,
{
    // (group key, tier, rule)
    let mut visible: Vec<(
        DestinationRuleGroupKey,
        DestinationRuleLookupTier,
        &MeshDestinationRule,
    )> = Vec::new();
    for rule in candidates {
        if !destination_rule_exported_to_namespace(rule, scope.client_namespace) {
            continue;
        }
        let host_scope = destination_rule_host_scope(
            rule,
            scope.cluster_domain,
            scope.mesh_service_identities,
            scope.service_entry_hosts,
        );
        let tier = destination_rule_lookup_tier(
            rule,
            scope.client_namespace,
            host_scope.service_namespace.as_deref(),
            scope.root_namespace,
        );
        let group_host = host_scope
            .host_candidates
            .first()
            .cloned()
            .unwrap_or_default();
        let wildcard = is_wildcard_destination_rule_host(&rule.host);
        if !tier.is_in_lookup_path() {
            // Issue #7395: a wildcard host names no single destination, so
            // it has no owner of its own and its service tier is decided per
            // destination it matches: the rule is admitted at the service
            // tier when it names a registry destination its OWN namespace
            // owns and the caller's scope admits. The data plane
            // (`MaterializationTierScope::eligible_tier`) then grants it the
            // service tier for exactly those destinations.
            let rule_namespace = rule.namespace.trim();
            if wildcard
                && !rule_namespace.is_empty()
                && wildcard_destination_rule_admitted_destination(
                    rule,
                    scope,
                    Some(rule_namespace),
                    &mut extra_admits,
                )
            {
                visible.push((
                    (Some(rule_namespace.to_string()), group_host),
                    DestinationRuleLookupTier::Service,
                    rule,
                ));
            }
            continue;
        }
        // A client- or root-tier wildcard is judged by the caller's scope
        // against the destinations it covers too (issue #7395): its literal
        // host and declaring namespace are not a destination, so a Sidecar
        // egress scope importing only `payments/*` must still admit a root
        // `*.example.com` rule for `payments`' ServiceEntry host.
        let scope_admits = extra_admits(
            rule,
            &host_scope.scope_namespace,
            &host_scope.host_candidates,
        ) || (wildcard
            && wildcard_destination_rule_admitted_destination(
                rule,
                scope,
                None,
                &mut extra_admits,
            ));
        if !scope_admits {
            continue;
        }
        visible.push(((host_scope.service_namespace, group_host), tier, rule));
    }

    let mut winning_tier: BTreeMap<&DestinationRuleGroupKey, DestinationRuleLookupTier> =
        BTreeMap::new();
    for (key, tier, _) in &visible {
        let slot = winning_tier.entry(key).or_insert(*tier);
        if *tier < *slot {
            *slot = *tier;
        }
    }

    let mut admitted: Vec<MeshDestinationRule> = Vec::new();
    let mut per_group_kept: BTreeMap<&DestinationRuleGroupKey, usize> = BTreeMap::new();
    for (key, tier, rule) in &visible {
        if winning_tier.get(key) != Some(tier) {
            continue;
        }
        *per_group_kept.entry(key).or_insert(0) += 1;
        admitted.push((**rule).clone());
    }
    let ambiguous_groups = per_group_kept.values().filter(|count| **count > 1).count();
    if ambiguous_groups > 0
        && record_destination_rule_ambiguity(scope.client_namespace, ambiguous_groups)
    {
        warn!(
            client_namespace = %sanitize_startup_cause(
                format!("{:?}", scope.client_namespace.to_string()),
                &[]
            ),
            ambiguous_destinations = ambiguous_groups,
            "Multiple DestinationRules from the same namespace target one destination; \
             they merge in deterministic (namespace, name, normalized host) order"
        );
    }
    admitted
}

/// Whether `rule` takes part in Istio's exported-rule host selection for
/// `client_namespace` while being hidden from it: exported (not
/// namespace-private), not exported to the client, and declared outside the
/// client's own namespace (the client tier is that namespace's own index),
/// except that a root-namespace client still looks the root namespace's
/// exported rules up through the exported index. Read only by the control
/// plane ([`destination_rule_host_exclusions`]); hidden rules never leave it.
fn destination_rule_shadows_from_hiding(
    rule: &MeshDestinationRule,
    client_namespace: &str,
    root_namespace: &str,
) -> bool {
    let namespace = rule.namespace.trim();
    let client_namespace = client_namespace.trim();
    let root_namespace = root_namespace.trim();
    if namespace.is_empty() || (namespace == client_namespace && client_namespace != root_namespace)
    {
        return false;
    }
    !destination_rule_exported_to_namespace(rule, client_namespace)
        && !destination_rule_is_namespace_private(rule)
}

/// Whether a DestinationRule host is a wildcard (`*`, `*.example.com`).
fn is_wildcard_destination_rule_host(host: &str) -> bool {
    host.trim().starts_with('*')
}

/// Whether wildcard DestinationRule `rule` names a registry destination the
/// caller's scope admits (issue #7395), restricted to destinations owned by
/// `owner` when it is `Some` (the service-tier question: does the rule's own
/// namespace own something it covers?).
///
/// Destinations are the in-cluster Services and the ServiceEntry hosts with a
/// single owner, wildcard ServiceEntry hosts included. Ownership comes from
/// the same evidence, in the same order, as every other service-tier decision
/// ([`destination_host_owner`]): an in-cluster Service is owned by its
/// namespace, an external host by the single namespace whose visible
/// ServiceEntry declares it. It is NEVER inferred from the rule's declaring
/// namespace alone. Each matched destination is offered to the caller's gate
/// (`extra_admits`) as that destination (its owning namespace and host
/// aliases), so the Sidecar egress scope judges the concrete host.
fn wildcard_destination_rule_admitted_destination<F>(
    rule: &MeshDestinationRule,
    scope: &DestinationRuleScope<'_>,
    owner: Option<&str>,
    extra_admits: &mut F,
) -> bool
where
    F: FnMut(&MeshDestinationRule, &str, &[String]) -> bool,
{
    let cluster_domain = scope.cluster_domain.trim().trim_end_matches('.');
    for (namespace, name) in scope.mesh_service_identities {
        if owner.is_some_and(|owner| namespace != owner) {
            continue;
        }
        let fqdn = if cluster_domain.is_empty() {
            format!("{name}.{namespace}.svc")
        } else {
            format!("{name}.{namespace}.svc.{cluster_domain}")
        };
        if super::destination_rule_host_specificity(&rule.host, &rule.namespace, &fqdn).is_some()
            && extra_admits(
                rule,
                namespace.as_str(),
                &service_host_aliases(name, namespace, cluster_domain),
            )
        {
            return true;
        }
    }
    for host in scope.service_entry_hosts.keys() {
        let Some(host_owner) = destination_host_owner(
            host,
            scope.cluster_domain,
            scope.mesh_service_identities,
            scope.service_entry_hosts,
        ) else {
            continue;
        };
        let host_owner = host_owner.namespace();
        if owner.is_some_and(|owner| host_owner != owner) {
            continue;
        }
        if super::destination_rule_host_specificity(&rule.host, &rule.namespace, host).is_some()
            && extra_admits(rule, host_owner, std::slice::from_ref(host))
        {
            return true;
        }
    }
    // Concrete destinations of carried routes: `api.one.example.com` under a
    // `*.example.com` ServiceEntry belongs to its declaring namespace, so that
    // namespace's narrower `*.one.example.com` rule is the most specific match
    // for it (Istio `MostSpecificHostMatch` with the destination host as the
    // needle), exactly as the data plane decides.
    for host in scope.carried_destination_hosts {
        let Some(host_owner) = destination_host_owner(
            host,
            scope.cluster_domain,
            scope.mesh_service_identities,
            scope.service_entry_hosts,
        ) else {
            continue;
        };
        let host_owner = host_owner.namespace();
        if owner.is_some_and(|owner| host_owner != owner) {
            continue;
        }
        if super::destination_rule_host_specificity(&rule.host, &rule.namespace, host).is_some()
            && extra_admits(rule, host_owner, std::slice::from_ref(host))
        {
            return true;
        }
    }
    false
}

/// The canonical destination hosts of carried VirtualService HTTP and L4
/// routes, deduplicated and sorted: route upstream targets (`targets[].host`),
/// and the HTTP routes' direct backends and `mesh_route_dispatch` rule
/// backends (`backend_host`). Shared by wildcard DestinationRule admission,
/// host-exclusion resolution and ServiceWaypoint narrowing (issue #7500), so
/// all three see the same destination inventory: a direct external backend's
/// rule must survive admission for the data plane to refuse a TLS-originating
/// one.
fn carried_route_destination_hosts(
    http_routes: &MeshHttpRouteSet,
    virtual_service_l4_upstreams: &[serde_json::Value],
) -> Vec<String> {
    let mut hosts: BTreeSet<String> = BTreeSet::new();
    let mut insert_backend = |host: &str| {
        let host = canonical_destination_rule_host(host);
        if !host.is_empty() {
            hosts.insert(host);
        }
    };
    for proxy in &http_routes.proxies {
        if let Some(host) = proxy
            .get("backend_host")
            .and_then(serde_json::Value::as_str)
        {
            insert_backend(host);
        }
    }
    for plugin in &http_routes.plugin_configs {
        for rule in plugin
            .get("config")
            .and_then(|config| config.get("rules"))
            .and_then(serde_json::Value::as_array)
            .into_iter()
            .flatten()
        {
            if let Some(host) = rule
                .get("destination")
                .and_then(|destination| destination.get("backend_host"))
                .and_then(serde_json::Value::as_str)
            {
                insert_backend(host);
            }
        }
    }
    for upstream in http_routes
        .upstreams
        .iter()
        .chain(virtual_service_l4_upstreams)
    {
        for target in upstream
            .get("targets")
            .and_then(serde_json::Value::as_array)
            .into_iter()
            .flatten()
        {
            if let Some(host) = target.get("host").and_then(serde_json::Value::as_str) {
                hosts.insert(canonical_destination_rule_host(host));
            }
        }
    }
    hosts.into_iter().collect()
}

/// Ambiguous-destination counts ALREADY REPORTED for each client namespace, as
/// a SET of counts per namespace rather than a single last-seen value.
///
/// `admit_destination_rules` runs once per SUBSCRIBER (and again per subscriber
/// for the operator-facing egress-scope snapshot), not once per namespace, and
/// one namespace legitimately splitting a host's policy across two
/// DestinationRules is a common Istio pattern — warning unconditionally is
/// per-reload × per-DP log spam.
///
/// Set semantics, not last-value semantics, is what makes the dedup hold at a
/// STEADY STATE. Two workloads in one namespace whose Sidecar scopes admit
/// different rule sets legitimately produce different counts (W1's scope admits
/// a host with two same-namespace rules, W2's excludes it), so a single
/// last-seen slot flips 1 → 0 → 1 on every config generation and reports a
/// "change" that never happened. A count this namespace has already been warned
/// about is a steady state however many subscribers observe it; a count it has
/// not is genuinely new and is reported once.
///
/// Growth is bounded on BOTH axes — at most
/// [`DESTINATION_RULE_AMBIGUITY_NAMESPACE_BUDGET`] keys, each holding at most
/// [`DESTINATION_RULE_AMBIGUITY_COUNTS_PER_NAMESPACE`] counts — and touched only
/// on the cold slice-build path, never per request. The key axis needs its own
/// budget because the key is the SUBSCRIBER's namespace: a CP serves whichever
/// namespaces subscribe to it, so a churning or hostile fleet of subscriber
/// namespaces would otherwise grow this process-global map without limit.
static DESTINATION_RULE_AMBIGUITY_REPORTED: OnceLock<Mutex<HashMap<String, HashSet<usize>>>> =
    OnceLock::new();

/// Distinct ambiguous-destination counts retained per namespace. A namespace
/// churning through more than this many distinct counts keeps reporting (fail
/// toward visibility — that churn is itself worth surfacing) instead of growing
/// the map without bound.
const DESTINATION_RULE_AMBIGUITY_COUNTS_PER_NAMESPACE: usize = 32;

/// Client namespaces retained in [`DESTINATION_RULE_AMBIGUITY_REPORTED`]. Once
/// this many namespaces have been recorded, a namespace with no entry keeps
/// reporting instead of taking a new key — the same fail-toward-visibility
/// direction as the per-namespace budget, so saturation degrades to "warn every
/// time" rather than to silence. Sized well above any realistic mesh's
/// subscribing-namespace count so ordinary deployments never leave steady-state
/// dedup; the whole map is bounded by
/// `128 * 32` counts plus namespace keys of at most
/// [`DESTINATION_RULE_AMBIGUITY_NAMESPACE_KEY_MAX_BYTES`] bytes.
const DESTINATION_RULE_AMBIGUITY_NAMESPACE_BUDGET: usize = 128;

/// Kubernetes namespaces are RFC 1123 labels and therefore at most 63 bytes.
/// Native/xDS inputs are validated separately, but the warning deduplicator is
/// process-global and must remain byte-bounded even if a hostile or cross-wired
/// producer presents an oversized subscriber namespace. Oversized keys are
/// never retained; their warnings remain visible on every observation.
const DESTINATION_RULE_AMBIGUITY_NAMESPACE_KEY_MAX_BYTES: usize = 63;

/// Record this namespace's ambiguous-destination count, returning `true` when
/// that count has NOT been reported for this namespace before (so the caller
/// reports something new rather than a steady state). A poisoned lock reports —
/// fail toward visibility, never panic on a config-apply path.
fn record_destination_rule_ambiguity(client_namespace: &str, ambiguous: usize) -> bool {
    let reported = DESTINATION_RULE_AMBIGUITY_REPORTED.get_or_init(|| Mutex::new(HashMap::new()));
    let Ok(mut reported) = reported.lock() else {
        return true;
    };
    record_destination_rule_ambiguity_in(&mut reported, client_namespace, ambiguous)
}

/// Budget-enforcing half of [`record_destination_rule_ambiguity`], split out
/// from the process-global slot so the bounds are provable against a local map
/// instead of against unresettable global state.
fn record_destination_rule_ambiguity_in(
    reported: &mut HashMap<String, HashSet<usize>>,
    client_namespace: &str,
    ambiguous: usize,
) -> bool {
    if client_namespace.len() > DESTINATION_RULE_AMBIGUITY_NAMESPACE_KEY_MAX_BYTES {
        // Do not let a bounded key COUNT hide unbounded retained key BYTES.
        // Re-report rather than hash/truncate: collisions must never silence a
        // different subscriber's ambiguity warning.
        return true;
    }
    // Steady state is the common case, so it must not allocate a key.
    if let Some(counts) = reported.get(client_namespace) {
        if counts.contains(&ambiguous) {
            return false;
        }
        if counts.len() >= DESTINATION_RULE_AMBIGUITY_COUNTS_PER_NAMESPACE {
            return true;
        }
    } else if reported.len() >= DESTINATION_RULE_AMBIGUITY_NAMESPACE_BUDGET {
        // Every key is spoken for and this namespace has none. Report rather
        // than retain — saturation degrades toward visibility, never silence.
        return true;
    }
    reported
        .entry(client_namespace.to_string())
        .or_default()
        .insert(ambiguous);
    true
}

fn destination_rule_host_scope(
    rule: &MeshDestinationRule,
    cluster_domain: &str,
    mesh_service_identities: &BTreeSet<(String, String)>,
    service_entry_hosts: &BTreeMap<String, ServiceEntryHostOwner>,
) -> PolicyHostScope {
    policy_host_scope(
        &rule.host,
        &rule.namespace,
        cluster_domain,
        mesh_service_identities,
        service_entry_hosts,
    )
}

/// A host-targeting policy's resolved destination.
///
/// Splitting the two namespaces apart is the core of the #2469 repair. Before
/// it, ONE namespace served as both "who owns the target service" (a
/// SECURITY decision — it decides which third parties may write policy for
/// this destination) and "which namespace the Sidecar egress patterns
/// `./host` and `ns/host` resolve against" (a SCOPE decision). Collapsing them
/// meant an unresolvable host silently promoted the POLICY'S OWN namespace to
/// service owner.
pub(crate) struct PolicyHostScope {
    /// The namespace that owns the target service, when it is established by
    /// evidence: the service inventory, the host's own `*.svc[.domain]`
    /// structure, an unambiguously-declared visible ServiceEntry, or Istio
    /// short-name resolution against the policy's own namespace.
    ///
    /// `None` means ownership is UNKNOWN or AMBIGUOUS, which disables the
    /// service tier entirely — only the client namespace and the configured
    /// root namespace may then write policy for this host. It is never
    /// back-filled with the policy's own namespace: that is precisely how an
    /// unrelated namespace used to invent a service tier for a host it does
    /// not own.
    pub service_namespace: Option<String>,
    /// The namespace the CALLER's own host-scope gate resolves `.`/`ns`
    /// Sidecar egress patterns against. Equals the resolved owner where one
    /// exists (so a DestinationRule for a ServiceEntry host is egress-scoped
    /// exactly like that ServiceEntry itself) and falls back to the policy's
    /// declaring namespace otherwise. This is a scope gate, NOT a policy
    /// ownership claim — the two must not be conflated again.
    pub scope_namespace: String,
    /// Host aliases matched against Sidecar egress patterns.
    pub host_candidates: Vec<String>,
}

/// Resolve a host-targeting policy's `(host, namespace)` pair to its target
/// destination. Shared by DestinationRule narrowing and VirtualService-CORS
/// narrowing so a policy host is scoped with ONE set of semantics.
fn policy_host_scope(
    policy_host: &str,
    policy_namespace: &str,
    cluster_domain: &str,
    mesh_service_identities: &BTreeSet<(String, String)>,
    service_entry_hosts: &BTreeMap<String, ServiceEntryHostOwner>,
) -> PolicyHostScope {
    let raw_host = policy_host.trim();
    let absolute_two_label =
        raw_host.ends_with('.') && raw_host.trim_end_matches('.').matches('.').count() == 1;
    let host = raw_host.trim_end_matches('.').to_ascii_lowercase();
    let rule_namespace = policy_namespace
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let cluster_domain = cluster_domain
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();

    match policy_target_service_ref(
        raw_host,
        &rule_namespace,
        &cluster_domain,
        mesh_service_identities,
        service_entry_hosts,
    ) {
        PolicyTargetRef::ClusterService { name, namespace } => {
            let host_candidates = service_host_aliases(&name, &namespace, &cluster_domain);
            PolicyHostScope {
                service_namespace: Some(namespace.clone()),
                scope_namespace: namespace,
                host_candidates,
            }
        }
        // An external ServiceEntry host has no Kubernetes alias family — it is
        // matched verbatim, and egress-scoped against its DECLARING namespace
        // exactly like the ServiceEntry that owns it. Preserve the trailing dot
        // on an absolute two-label spelling (`catalog.default.`) so a relative
        // Service import (`./catalog.default`) never admits it.
        PolicyTargetRef::ExternalHost { namespace } => PolicyHostScope {
            service_namespace: Some(namespace.clone()),
            scope_namespace: namespace,
            host_candidates: vec![if absolute_two_label {
                format!("{host}.")
            } else {
                host
            }],
        },
        PolicyTargetRef::Unresolved => PolicyHostScope {
            service_namespace: None,
            scope_namespace: rule_namespace,
            // Preserve the trailing dot on an unresolved absolute two-label
            // external host (`catalog.default.`) so a same-namespace relative
            // Service import (`./catalog.default`) never admits it.
            host_candidates: vec![if absolute_two_label {
                format!("{host}.")
            } else {
                host
            }],
        },
    }
}

/// What a policy host resolves to.
enum PolicyTargetRef {
    /// An in-cluster Kubernetes Service.
    ClusterService { name: String, namespace: String },
    /// An external host owned by a visible ServiceEntry.
    ExternalHost { namespace: String },
    /// No owning namespace could be established from evidence.
    Unresolved,
}

/// Resolve a policy host to its owning namespace, in strict
/// most-authoritative-evidence-first order. Every arm below either reads the
/// namespace out of the host's own structure or proves it against an
/// inventory; nothing here infers ownership from the POLICY's namespace except
/// Istio's own short-name rule, which is definitionally self-scoped.
fn policy_target_service_ref(
    raw_host: &str,
    rule_namespace: &str,
    cluster_domain: &str,
    mesh_service_identities: &BTreeSet<(String, String)>,
    service_entry_hosts: &BTreeMap<String, ServiceEntryHostOwner>,
) -> PolicyTargetRef {
    let trimmed = raw_host.trim();
    let host = trimmed.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || rule_namespace.is_empty() || host.contains('*') {
        return PolicyTargetRef::Unresolved;
    }

    // 1. Istio short-name resolution: a bare `reviews` in namespace `beta`
    //    IS `reviews.beta`. Self-scoped by definition, so it can only ever
    //    make a namespace the owner of its OWN service.
    if !host.contains('.') {
        return PolicyTargetRef::ClusterService {
            name: host,
            namespace: rule_namespace.to_string(),
        };
    }

    // 2-4. Everything else is a CONCRETE destination host, resolved by the
    //      shared helper the data-plane materialization tier pass also uses so
    //      the two cannot rank one destination's owners differently. Pass the
    //      untrimmed-dot spelling so an absolute two-label DNS name
    //      (`ratings.other.`) stays external rather than aliasing `<svc>.<ns>`.
    match destination_host_owner(
        trimmed,
        cluster_domain,
        mesh_service_identities,
        service_entry_hosts,
    ) {
        Some(DestinationHostOwner::ClusterService { name, namespace }) => {
            PolicyTargetRef::ClusterService { name, namespace }
        }
        Some(DestinationHostOwner::ExternalHost { namespace }) => {
            PolicyTargetRef::ExternalHost { namespace }
        }
        None => PolicyTargetRef::Unresolved,
    }
}

/// Who owns a CONCRETE destination host, and what kind of destination it is.
pub(crate) enum DestinationHostOwner {
    /// An in-cluster Kubernetes Service.
    ClusterService { name: String, namespace: String },
    /// An external host owned by exactly one visible ServiceEntry.
    ExternalHost { namespace: String },
}

impl DestinationHostOwner {
    /// The owning namespace, whichever kind of destination this is.
    pub(crate) fn namespace(&self) -> &str {
        match self {
            Self::ClusterService { namespace, .. } | Self::ExternalHost { namespace } => namespace,
        }
    }
}

/// Resolve a CONCRETE destination host to its owner, in strict
/// most-authoritative-evidence-first order. `None` when nothing establishes an
/// owner, which DISABLES the service tier for that host.
///
/// 1. `name.namespace.svc`, `name.namespace.svc.<cluster domain>` — the
///    namespace is pinned by the host SYNTAX, so no inventory evidence is
///    needed and no ServiceEntry can claim ownership of one of these by
///    declaring the same string. A host carrying a DIFFERENT cluster's DNS
///    domain pins nothing.
/// 2. the two-label `name.namespace` shorthand, honored ONLY when the service
///    inventory confirms the pair exists: the shape is INDISTINGUISHABLE from a
///    two-label external DNS name (`example.com` must not nominate a namespace
///    `com`), and a cluster Service outranks any ServiceEntry declaring the
///    same string.
/// 3. an external host declared by a ServiceEntry the consumer can see.
///    Contested ownership resolves to `None`, NOT to a guess — refusing narrows
///    admission, guessing would widen it.
///
/// Istio's short-name self-scoping (`reviews` authored in `beta` IS
/// `beta/reviews`) is deliberately NOT here: it reads the POLICY's own
/// namespace, so it is a property of how a policy spells its host rather than
/// of a concrete destination. It lives in [`policy_target_service_ref`] alone.
///
/// Shared by DestinationRule admission (control plane) and
/// `MaterializationTierScope::eligible_tier` (data plane) so neither the
/// SOURCES of ownership evidence nor their ORDER can drift between the two
/// (issue #2469). The one input that legitimately differs is
/// `mesh_service_identities`: the control plane builds it from the full mesh
/// inventory, the data plane from its slice's already-narrowed `services`. A
/// service narrowed out of the slice therefore cannot claim step 2 there and
/// the host falls through to step 3 — the same answer the control plane gives a
/// consumer that cannot see the service either.
pub(crate) fn destination_host_owner(
    host: &str,
    cluster_domain: &str,
    mesh_service_identities: &BTreeSet<(String, String)>,
    service_entry_hosts: &BTreeMap<String, ServiceEntryHostOwner>,
) -> Option<DestinationHostOwner> {
    let trimmed = host.trim();
    // An absolute two-label DNS name (`ratings.other.`) is anchored at the DNS
    // root and never completes through the cluster search path to `<svc>.<ns>`.
    let absolute_two_label =
        trimmed.ends_with('.') && trimmed.trim_end_matches('.').matches('.').count() == 1;
    let host = trimmed.trim_end_matches('.').to_ascii_lowercase();
    let cluster_domain = cluster_domain
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if host.is_empty() {
        return None;
    }
    // A wildcard host is never a Kubernetes Service; the only destination it
    // can name is a registered wildcard ServiceEntry host (`*.example.com`),
    // owned like any external host by the single namespace that declares it
    // (issue #7395). Checked before the syntax arms, which would otherwise
    // read `*.beta.svc` as a Service named `*`.
    if host.contains('*') {
        let is_wildcard_service_entry_host = host
            .strip_prefix("*.")
            .is_some_and(|suffix| !suffix.is_empty() && !suffix.contains('*'));
        if !is_wildcard_service_entry_host {
            return None;
        }
        let declared_owner = service_entry_host_owner(service_entry_hosts, &host)?;
        return Some(DestinationHostOwner::ExternalHost {
            namespace: declared_owner.to_string(),
        });
    }

    if let Some((name, namespace)) = host
        .strip_suffix(".svc")
        .and_then(split_canonical_service_host)
    {
        return Some(DestinationHostOwner::ClusterService {
            name: name.to_string(),
            namespace: namespace.to_string(),
        });
    }
    if !cluster_domain.is_empty()
        && let Some((name, namespace)) = host
            .strip_suffix(&format!(".svc.{cluster_domain}"))
            .and_then(split_canonical_service_host)
    {
        return Some(DestinationHostOwner::ClusterService {
            name: name.to_string(),
            namespace: namespace.to_string(),
        });
    }

    if !absolute_two_label
        && let Some((name, namespace)) = split_canonical_service_host(&host)
        && mesh_service_identity_exists(mesh_service_identities, namespace, name)
    {
        return Some(DestinationHostOwner::ClusterService {
            name: name.to_string(),
            namespace: namespace.to_string(),
        });
    }

    // An exact ServiceEntry host decides (a contested one owns nothing).
    // Otherwise the concrete host is a member of the most specific registered
    // wildcard ServiceEntry host covering it (issue #7395): `api.one.example.com`
    // under `*.example.com` belongs to the namespace that declares that
    // wildcard, as Istio resolves the request to that ServiceEntry.
    let declared_owner = if service_entry_hosts.contains_key(&host) {
        service_entry_host_owner(service_entry_hosts, &host)?
    } else {
        wildcard_service_entry_host_owner(service_entry_hosts, &host)?
    };
    Some(DestinationHostOwner::ExternalHost {
        namespace: declared_owner.to_string(),
    })
}

/// The owner of the most specific registered wildcard ServiceEntry host
/// (`*.example.com`) covering concrete `host` (already canonical), or `None`
/// when none covers it or the most specific one is contested. `*.example.com`
/// covers `api.example.com` and `a.b.example.com`, never `example.com`.
fn wildcard_service_entry_host_owner<'a>(
    service_entry_hosts: &'a BTreeMap<String, ServiceEntryHostOwner>,
    host: &str,
) -> Option<&'a str> {
    let mut best: Option<(usize, &'a ServiceEntryHostOwner)> = None;
    for (registered, owner) in service_entry_hosts {
        let Some(suffix) = registered.strip_prefix('*') else {
            continue;
        };
        if !suffix.starts_with('.')
            || suffix.contains('*')
            || host.len() <= suffix.len()
            || !host.ends_with(suffix)
        {
            continue;
        }
        if best.is_none_or(|(len, _)| suffix.len() > len) {
            best = Some((suffix.len(), owner));
        }
    }
    match best?.1 {
        ServiceEntryHostOwner::Owned(namespace) => Some(namespace.as_str()),
        ServiceEntryHostOwner::Ambiguous => None,
    }
}

fn mesh_service_identity_exists(
    mesh_service_identities: &BTreeSet<(String, String)>,
    namespace: &str,
    name: &str,
) -> bool {
    mesh_service_identities.contains(&(namespace.to_string(), name.to_string()))
}

fn split_canonical_service_host(host: &str) -> Option<(&str, &str)> {
    let mut labels = host.split('.');
    let name = labels.next()?;
    let namespace = labels.next()?;
    if labels.next().is_some() || name.is_empty() || namespace.is_empty() {
        return None;
    }
    Some((name, namespace))
}

/// Resolve the most-specific applicable Sidecar for a workload.
///
/// Most specific wins: a Sidecar with a non-empty `workload_selector` in the
/// workload namespace whose labels match the workload outranks a root-namespace
/// Sidecar with an explicitly mesh-wide selector, which outranks the workload
/// namespace-default Sidecar (no `workload_selector`), which outranks the Istio
/// root-namespace default Sidecar. Within the same tier the ASCII-smallest name
/// wins so reconciles stay deterministic.
///
/// Returns `None` if no Sidecar in `sidecars` applies to the workload.
fn resolve_applicable_sidecar_egress<'a, L: WorkloadLabels + ?Sized>(
    sidecars: &'a [MeshSidecar],
    workload_namespace: &'a str,
    workload_labels: &L,
    istio_root_namespace: &str,
) -> Option<ResolvedSidecarEgress<'a>> {
    // Collect all matching sidecars per tier, then pick the ASCII-smallest
    // `name` as a deterministic tiebreak. Translator emission order is not
    // a stable input — two equally-applicable Sidecars in the same tier must
    // resolve to the same result across pods and reconciles. This matches
    // the precedent set by `MeshSlice::resolved_proxy_config`.
    let mut workload_scoped: Option<&MeshSidecar> = None;
    let mut root_workload_scoped: Option<&MeshSidecar> = None;
    let mut namespace_default: Option<&MeshSidecar> = None;
    let mut root_namespace_default: Option<&MeshSidecar> = None;
    let root_namespace = istio_root_namespace.trim();

    for sidecar in sidecars {
        if sidecar.namespace == workload_namespace {
            match sidecar.workload_selector.as_ref() {
                Some(selector) if !selector.labels.is_empty() => {
                    if workload_selector_matches(selector, workload_namespace, workload_labels)
                        && workload_scoped
                            .map(|current| sidecar.name.as_str() < current.name.as_str())
                            .unwrap_or(true)
                    {
                        workload_scoped = Some(sidecar);
                    }
                }
                _ => {
                    if namespace_default
                        .map(|current| sidecar.name.as_str() < current.name.as_str())
                        .unwrap_or(true)
                    {
                        namespace_default = Some(sidecar);
                    }
                }
            }
        } else if !root_namespace.is_empty() && sidecar.namespace == root_namespace {
            match sidecar.workload_selector.as_ref() {
                Some(selector) if !selector.labels.is_empty() => {
                    // Kubernetes Sidecar selectors in the root namespace remain
                    // namespace-scoped. This tier is primarily for native config
                    // that intentionally omits selector.namespace to opt in to a
                    // mesh-wide workload selector.
                    if workload_selector_matches(selector, workload_namespace, workload_labels)
                        && root_workload_scoped
                            .map(|current| sidecar.name.as_str() < current.name.as_str())
                            .unwrap_or(true)
                    {
                        root_workload_scoped = Some(sidecar);
                    }
                }
                _ => {
                    if root_namespace_default
                        .map(|current| sidecar.name.as_str() < current.name.as_str())
                        .unwrap_or(true)
                    {
                        root_namespace_default = Some(sidecar);
                    }
                }
            }
        }
    }

    let selected = workload_scoped
        .or(root_workload_scoped)
        .or(namespace_default)
        .or(root_namespace_default)?;
    if selected.egress_inherits_defaults {
        if let Some(namespace_default) = namespace_default {
            // Namespace defaults retain precedence over root defaults. When
            // the namespace default inherits and a root default exists, keep
            // walking the inheritance chain rather than failing open.
            if !std::ptr::eq(selected, namespace_default)
                && !namespace_default.egress_inherits_defaults
            {
                return Some(ResolvedSidecarEgress {
                    namespace: sidecar_host_match_namespace(
                        namespace_default,
                        workload_namespace,
                        root_namespace,
                    ),
                    egress: &namespace_default.egress,
                });
            }
            if namespace_default.egress_inherits_defaults {
                if let Some(root_namespace_default) = root_namespace_default
                    && !root_namespace_default.egress_inherits_defaults
                {
                    return Some(ResolvedSidecarEgress {
                        namespace: sidecar_host_match_namespace(
                            root_namespace_default,
                            workload_namespace,
                            root_namespace,
                        ),
                        egress: &root_namespace_default.egress,
                    });
                }
                return None;
            }
        }
        if let Some(root_namespace_default) = root_namespace_default
            && !std::ptr::eq(selected, root_namespace_default)
            && !root_namespace_default.egress_inherits_defaults
        {
            return Some(ResolvedSidecarEgress {
                namespace: sidecar_host_match_namespace(
                    root_namespace_default,
                    workload_namespace,
                    root_namespace,
                ),
                egress: &root_namespace_default.egress,
            });
        }
        return None;
    }

    Some(ResolvedSidecarEgress {
        namespace: sidecar_host_match_namespace(selected, workload_namespace, root_namespace),
        egress: &selected.egress,
    })
}

/// Select the single applicable `Sidecar` for a workload by the SAME tier
/// precedence the egress resolver uses (workload-scoped → root workload-scoped
/// → namespace default → root-namespace default), with the ASCII-smallest
/// `name` tiebreak within a tier. Unlike [`resolve_applicable_sidecar_egress`],
/// this does NOT walk the egress `inherits_defaults` chain: that walk only
/// redirects which Sidecar's *egress scope* applies, while *ingress* listeners
/// are always taken from the selected Sidecar's own `ingress[]` (an omitted
/// `ingress` simply means "no custom listeners").
///
/// # Divergence from Istio: root workload-scoped outranks a namespace default
///
/// Istio resolves a workload's Sidecar as "a selector-bearing Sidecar in the
/// workload's own namespace, else any Sidecar in the workload's own namespace,
/// else the root-namespace Sidecar" — the workload's namespace wins the whole
/// comparison before the root namespace is consulted at all. Ferrum instead
/// interleaves by SPECIFICITY: a root-namespace Sidecar that carries an explicit
/// `workloadSelector` matching this workload outranks a selector-less default in
/// the workload's own namespace.
///
/// This is intentional and security-oriented. The root namespace is the mesh
/// operator's namespace; a tenant cannot write there. Ordering the root
/// *targeted* rule above the tenant-namespace *catch-all* means a mesh-wide
/// operator policy aimed at specific workloads cannot be displaced by a tenant
/// dropping a permissive namespace default into their own namespace. A tenant
/// can still override with an equally specific rule — a `workloadSelector`
/// Sidecar in their own namespace still wins the top tier.
///
/// Since issue #3262 this ordering also decides the workload-scoped
/// `outboundTrafficPolicy` (via
/// [`resolve_applicable_sidecar_outbound_policy`]), i.e. whether the outbound
/// registry gate is armed — so the divergence is load-bearing for egress
/// enforcement, not only for scoping. It is documented for operators in
/// `docs/mesh.md` ("Sidecar Outbound Traffic Policy" → precedence). Do not
/// "align with Istio" here without re-deciding that trade-off.
fn select_applicable_sidecar<'a, L: WorkloadLabels + ?Sized>(
    sidecars: &'a [MeshSidecar],
    workload_namespace: &str,
    workload_labels: &L,
    istio_root_namespace: &str,
) -> Option<&'a MeshSidecar> {
    let mut workload_scoped: Option<&MeshSidecar> = None;
    let mut root_workload_scoped: Option<&MeshSidecar> = None;
    let mut namespace_default: Option<&MeshSidecar> = None;
    let mut root_namespace_default: Option<&MeshSidecar> = None;
    let root_namespace = istio_root_namespace.trim();

    let smaller = |candidate: &MeshSidecar, current: Option<&MeshSidecar>| {
        current
            .map(|c| candidate.name.as_str() < c.name.as_str())
            .unwrap_or(true)
    };

    for sidecar in sidecars {
        if sidecar.namespace == workload_namespace {
            match sidecar.workload_selector.as_ref() {
                Some(selector) if !selector.labels.is_empty() => {
                    if workload_selector_matches(selector, workload_namespace, workload_labels)
                        && smaller(sidecar, workload_scoped)
                    {
                        workload_scoped = Some(sidecar);
                    }
                }
                _ => {
                    if smaller(sidecar, namespace_default) {
                        namespace_default = Some(sidecar);
                    }
                }
            }
        } else if !root_namespace.is_empty() && sidecar.namespace == root_namespace {
            match sidecar.workload_selector.as_ref() {
                Some(selector) if !selector.labels.is_empty() => {
                    if workload_selector_matches(selector, workload_namespace, workload_labels)
                        && smaller(sidecar, root_workload_scoped)
                    {
                        root_workload_scoped = Some(sidecar);
                    }
                }
                _ => {
                    if smaller(sidecar, root_namespace_default) {
                        root_namespace_default = Some(sidecar);
                    }
                }
            }
        }
    }

    workload_scoped
        .or(root_workload_scoped)
        .or(namespace_default)
        .or(root_namespace_default)
}

/// Conservative strictness rank used to fold candidate-resolved outbound
/// policies under label ambiguity (issue #3262). Higher is stricter, so a fold
/// takes the MAXIMUM and can only ever tighten.
///
/// `None` sits BETWEEN the two concrete modes on purpose: it means "inherit the
/// mesh-wide / env tier", which may itself be `RegistryOnly`, so it must not be
/// collapsed with the definitely-permissive `AllowAny`.
fn outbound_policy_strictness(policy: Option<OutboundTrafficPolicy>) -> u8 {
    match policy {
        Some(OutboundTrafficPolicy::RegistryOnly) => 2,
        None => 1,
        Some(OutboundTrafficPolicy::AllowAny) => 0,
    }
}

/// Resolve the workload-scoped outbound traffic policy from the applicable
/// `Sidecar.outboundTrafficPolicy` (issue #3262).
///
/// `selected` is the Sidecar [`select_applicable_sidecar`] chose for the slice's
/// `effective_labels` — the SAME tier precedence as ingress (workload-scoped →
/// root workload-scoped → namespace default → root-namespace default,
/// ASCII-smallest `name` tiebreak), reusing that one scan rather than repeating
/// it. It deliberately does NOT walk the egress `inherits_defaults` chain. That
/// walk exists because Istio's `egress` has an explicit "omitted means inherit
/// the namespace scope" rule; the outbound traffic policy has no such rule. Istio
/// resolves exactly ONE Sidecar per workload, and a Sidecar that omits
/// `outboundTrafficPolicy` simply leaves the mesh-wide `MeshConfig` value in
/// force — it does not consult a less-specific Sidecar. Returning `None` here
/// expresses precisely that inheritance.
///
/// # Ambiguous workload labels resolve fail-closed (security)
///
/// `ambiguous_candidate_labels` is EMPTY on an unambiguous slice, and then this
/// is exactly `selected`'s own policy. It is non-empty only when the slice is
/// `labels_ambiguous`: several workloads share the request's SPIFFE id with
/// DIVERGENT label sets, so `effective_labels` is merely their INTERSECTION and
/// is not any real workload's labels. A `workloadSelector` Sidecar that genuinely
/// selects one of those workloads can then fail to match the intersection, and
/// selection would silently fall through to a less specific tier — turning a
/// tenant's `REGISTRY_ONLY` into a namespace-default `ALLOW_ANY` and DISARMING
/// the outbound registry gate.
///
/// So under ambiguity every candidate label set is resolved on its own and the
/// results are folded by [`outbound_policy_strictness`], keeping the strictest.
/// Properties this buys:
///   - **Never relaxes.** The fold includes the intersection-derived answer, so
///     the result is always at least as strict as the unambiguous resolution.
///   - **Deterministic.** `max` is order-independent, so the outcome does not
///     depend on workload or Sidecar emission order.
///   - **Bounded.** Cold path, once per slice build: `candidates × sidecars`,
///     where candidates are only the workloads sharing this request's SPIFFE id.
///     Nothing is re-derived per request — the result is materialized into the
///     injected plugin config and the enforcement slot.
///
/// The right long-term fix is unambiguous labels (explicit
/// `FERRUM_MESH_WORKLOAD_LABELS` / distinct SPIFFE ids); the fold is what keeps
/// the gate safe until then, and it warns when ambiguity actually changed the
/// outcome.
fn resolve_applicable_sidecar_outbound_policy(
    sidecars: &[MeshSidecar],
    workload_namespace: &str,
    istio_root_namespace: &str,
    selected: Option<&MeshSidecar>,
    ambiguous_candidate_labels: &[&BTreeMap<String, String>],
) -> Option<OutboundTrafficPolicy> {
    let selected_policy = selected.and_then(|sidecar| sidecar.outbound_traffic_policy);

    if ambiguous_candidate_labels.is_empty() {
        if let Some(sidecar) = selected
            && let Some(policy) = selected_policy
        {
            debug!(
                sidecar = %sanitize_startup_cause(format!("{:?}", sidecar.name.as_str()), &[]),
                namespace = %sanitize_startup_cause(
                    format!("{:?}", sidecar.namespace.as_str()),
                    &[]
                ),
                policy = ?policy,
                "Applying Sidecar-scoped outboundTrafficPolicy to the mesh slice"
            );
        }
        return selected_policy;
    }

    let mut resolved = selected_policy;
    for labels in ambiguous_candidate_labels {
        let chosen =
            select_applicable_sidecar(sidecars, workload_namespace, *labels, istio_root_namespace);
        let policy = chosen.and_then(|sidecar| sidecar.outbound_traffic_policy);
        if outbound_policy_strictness(policy) > outbound_policy_strictness(resolved) {
            resolved = policy;
        }
    }

    if resolved == selected_policy {
        debug!(
            candidates = ambiguous_candidate_labels.len(),
            policy = ?resolved,
            "Ambiguous workload labels did not change the Sidecar-scoped outboundTrafficPolicy"
        );
    } else {
        warn!(
            namespace = %sanitize_startup_cause(
                format!("{:?}", workload_namespace.to_string()),
                &[]
            ),
            candidates = ambiguous_candidate_labels.len(),
            intersection_policy = ?selected_policy,
            resolved_policy = ?resolved,
            "Workload labels are ambiguous (several workloads share this SPIFFE id with divergent \
             labels); resolving the Sidecar-scoped outboundTrafficPolicy to the strictest policy \
             any candidate could select. Set explicit workload labels to resolve it exactly"
        );
    }
    resolved
}

/// Resolve the routable custom inbound listeners from the workload's applicable
/// `Sidecar`'s `ingress[]`, returning `(resolved_listeners, ingress_declared,
/// declared_http_ports)`.
///
/// `selected` is the Sidecar [`select_applicable_sidecar`] already chose for this
/// workload — the caller performs that scan ONCE and shares it with the
/// workload-scoped `outboundTrafficPolicy` resolution, which uses the identical
/// tier precedence under the identical enforcement gate. `None` (no applicable
/// Sidecar, or the gate is off) resolves to "no custom listeners declared".
///
/// Unsupported entries (an inadmissible Unix-socket path, non-loopback
/// `defaultEndpoint`, non-HTTP-family protocol, or zero port) are dropped
/// fail-closed and warned; entries that resolve to either a loopback host:port
/// HTTP route or an admissible Unix-stream backend are returned.
///
/// `ingress_declared` is `true` when the applicable Sidecar DECLARED an
/// `ingress` block — a non-empty `ingress[]` OR an explicit empty `ingress: []`
/// (Istio distinguishes a declared-empty list from an omitted block) —
/// independent of whether any entry resolved. This is the fail-closed marker the
/// inbound materializer needs: an operator that declares ingress (even one whose
/// entries are ALL unsupported, or an explicit empty list) has explicitly opted
/// out of the default per-service-port inbound listeners (Istio's `ingress`
/// REPLACES them), so the materializer must SKIP the default routes rather than
/// silently exposing them when the resolved list is empty. (Resolved listeners
/// can be empty while declared is true; declared can never be false while
/// resolved is non-empty.)
///
/// `declared_http_ports` is the count of DISTINCT HTTP-family listener ports the
/// Sidecar declared (`MeshSidecarIngress::is_declared_http_family_listener`),
/// whether or not each one's `defaultEndpoint` resolved — so it can EXCEED
/// `resolved_listeners.len()` when an HTTP-family entry has an omitted / an
/// inadmissible `unix://` / an off-box endpoint. The router uses it as the ingress group's
/// `declared_http_ports` so a partially materialized group stays ambiguous to an
/// orig-dst-less request (F6 §6.2): without it, two declared listeners with one
/// resolved would collapse to a single-listener no-signal pass-through and route
/// the skipped port's traffic to the surviving sibling. Deduped by port to match
/// the resolved-set dedup below.
/// What a selected Sidecar decides about inbound serving: whether `ingress[]`
/// is declared (which replaces the default routes) and its entries, exactly
/// the inputs of [`resolve_selected_sidecar_ingress`] (issue #7861).
fn sidecar_ingress_outcome(selected: Option<&MeshSidecar>) -> (bool, &[MeshSidecarIngress]) {
    match selected {
        Some(sidecar) => (
            sidecar.ingress_declared || !sidecar.ingress.is_empty(),
            sidecar.ingress.as_slice(),
        ),
        None => (false, &[]),
    }
}

fn resolve_selected_sidecar_ingress(
    selected: Option<&MeshSidecar>,
) -> (Vec<ResolvedIngressListener>, bool, usize) {
    let Some(sidecar) = selected else {
        return (Vec::new(), false, 0);
    };
    // Per Istio, declaring `ingress[]` REPLACES the default per-service-port
    // inbound listeners — and Istio distinguishes an OMITTED ingress block (keep
    // defaults) from a DECLARED one, INCLUDING an explicit empty `ingress: []`
    // (no custom listeners, but defaults still suppressed). `ingress_declared`
    // (set by the K8s translator on `spec.ingress` PRESENCE; defaults false on
    // the native path) carries the explicit-empty case; a non-empty `ingress`
    // always declares regardless. Folding both keeps the fail-closed marker
    // correct for K8s explicit-`[]`, native non-empty, and native explicit-empty
    // (operator sets `ingress_declared: true` with an empty list).
    let ingress_declared = sidecar.ingress_declared || !sidecar.ingress.is_empty();
    // Distinct HTTP-family listener ports the operator declared, counted BEFORE
    // endpoint resolution so an HTTP-family entry whose `defaultEndpoint` is
    // omitted / inadmissible `unix://` / off-box still contributes its port. Deduped by port,
    // mirroring `seen_ports` for the resolved set, so the count is over distinct
    // ports (two entries on the same port count once, like the resolver keeps the
    // first). Drives the router's fail-closed ingress port ambiguity (F6 §6.2).
    let declared_http_ports = sidecar
        .ingress
        .iter()
        .filter(|entry| entry.is_declared_http_family_listener())
        .map(|entry| entry.port)
        .collect::<BTreeSet<u16>>()
        .len();
    let mut resolved: Vec<ResolvedIngressListener> = Vec::new();
    let mut seen_ports: BTreeSet<u16> = BTreeSet::new();
    for entry in &sidecar.ingress {
        match entry.resolve() {
            Ok(listener) => {
                // Two ingress entries declaring the same listener port is a
                // config error in the resource; keep the first deterministically
                // and warn rather than emitting colliding routes.
                if seen_ports.insert(listener.port) {
                    resolved.push(listener);
                } else {
                    warn!(
                        sidecar = %sanitize_startup_cause(
                            format!("{:?}", sidecar.name.to_string()),
                            &[]
                        ),
                        namespace = %sanitize_startup_cause(
                            format!("{:?}", sidecar.namespace.to_string()),
                            &[]
                        ),
                        port = %sanitize_startup_cause(
                            format!("{:?}", listener.port.to_string()),
                            &[]
                        ),
                        "Duplicate Sidecar ingress[] listener port; keeping the first entry"
                    );
                }
            }
            Err(reason) => {
                warn!(
                    sidecar = %sanitize_startup_cause(
                        format!("{:?}", sidecar.name.to_string()),
                        &[]
                    ),
                    namespace = %sanitize_startup_cause(
                        format!("{:?}", sidecar.namespace.to_string()),
                        &[]
                    ),
                    port = %sanitize_startup_cause(format!("{:?}", entry.port.to_string()), &[]),
                    reason = ?reason,
                    "Skipping unsupported Sidecar ingress[] listener (kept in deferred_fields)"
                );
            }
        }
    }
    (resolved, ingress_declared, declared_http_ports)
}

fn sidecar_host_match_namespace<'a>(
    sidecar: &'a MeshSidecar,
    workload_namespace: &'a str,
    root_namespace: &str,
) -> &'a str {
    if !root_namespace.is_empty()
        && sidecar.namespace == root_namespace
        && sidecar.namespace != workload_namespace
    {
        // Root-namespace defaults expand `./*` against the workload's namespace, not the root namespace.
        workload_namespace
    } else {
        sidecar.namespace.as_str()
    }
}

#[derive(Debug, Clone, Copy)]
struct ResolvedSidecarEgress<'a> {
    namespace: &'a str,
    egress: &'a [MeshSidecarEgress],
}

impl ResolvedSidecarEgress<'_> {
    /// Two resolutions are the same scope when they match hosts against the
    /// same namespace with the same egress listeners.
    fn same_scope(&self, other: &ResolvedSidecarEgress<'_>) -> bool {
        self.namespace == other.namespace && self.egress == other.egress
    }
}

/// The Sidecar egress scope(s) a slice must satisfy (GHSA-mhm9-gp97-237q).
///
/// Normally exactly one [`ResolvedSidecarEgress`]. On a `labels_ambiguous`
/// slice it holds every distinct scope the intersection labels or any
/// candidate label set resolves, and a resource is admitted only when EVERY
/// scope admits it: the egress counterpart of the #3262 strictest-wins
/// outbound-policy fold. Admission is therefore order-independent, and a
/// candidate that resolves no narrowing at all contributes nothing (the
/// identity of an intersection), so ambiguity can only narrow.
///
/// Never empty: built only by [`Self::single`] / [`resolve_applicable_sidecar_egress_scopes`],
/// and every check fails closed if it ever were.
#[derive(Debug, Clone)]
struct SidecarEgressScopes<'a> {
    scopes: Vec<ResolvedSidecarEgress<'a>>,
}

impl<'a> SidecarEgressScopes<'a> {
    fn single(scope: ResolvedSidecarEgress<'a>) -> Self {
        Self {
            scopes: vec![scope],
        }
    }

    /// [`sidecar_egress_includes_service`] for every scope.
    fn includes_service(
        &self,
        resource_namespace: &str,
        host_candidates: &[&str],
        resource_ports: Option<&[u16]>,
    ) -> bool {
        !self.scopes.is_empty()
            && self.scopes.iter().all(|scope| {
                sidecar_egress_includes_service(
                    scope.namespace,
                    scope.egress,
                    resource_namespace,
                    host_candidates,
                    resource_ports,
                )
            })
    }

    /// [`narrow_service_ports`] through every scope: the service survives
    /// with the ports every scope admits, or not at all.
    fn narrow_service(&self, service: &MeshService, cluster_domain: &str) -> Option<MeshService> {
        let (first, rest) = self.scopes.split_first()?;
        let mut narrowed = narrow_service_ports(service, *first, cluster_domain)?;
        for scope in rest {
            narrowed = narrow_service_ports(&narrowed, *scope, cluster_domain)?;
        }
        Some(narrowed)
    }

    /// [`narrow_service_entry_ports`] through every scope: each host keeps
    /// the ports every scope admits for it.
    fn narrow_service_entry(&self, entry: &ServiceEntry) -> Vec<ServiceEntry> {
        let Some((first, rest)) = self.scopes.split_first() else {
            return Vec::new();
        };
        let mut narrowed = narrow_service_entry_ports(entry, *first);
        for scope in rest {
            narrowed = narrowed
                .iter()
                .flat_map(|entry| narrow_service_entry_ports(entry, *scope))
                .collect();
        }
        narrowed
    }
}

/// Resolve the Sidecar egress scope(s) for a slice (GHSA-mhm9-gp97-237q).
///
/// `ambiguous_candidate_labels` is EMPTY on an unambiguous slice, and the
/// result is then exactly [`resolve_applicable_sidecar_egress`] for
/// `effective_labels`. It is non-empty only on a `labels_ambiguous` slice,
/// where `effective_labels` is merely the intersection of several same-SPIFFE
/// workloads' divergent label sets. A `workloadSelector` Sidecar that really
/// selects one of those workloads can then miss the intersection, and the
/// resolution would fall through to a namespace default (or to no narrowing),
/// handing the workload destinations its own Sidecar excluded.
///
/// This applies the rule issue #3262 settled for `outboundTrafficPolicy`
/// (`resolve_applicable_sidecar_outbound_policy`): resolve each candidate label
/// set on its own and keep the strictest outcome. For egress scope "strictest"
/// is the intersection of the admitted views, so every distinct resolved scope
/// is kept and a resource must satisfy all of them. The intersection-derived
/// scope is included, so the fold only ever narrows; cold path, once per slice
/// build, bounded by `candidates × sidecars`.
fn resolve_applicable_sidecar_egress_scopes<'a>(
    sidecars: &'a [MeshSidecar],
    workload_namespace: &'a str,
    effective_labels: &BTreeMap<String, String>,
    istio_root_namespace: &str,
    ambiguous_candidate_labels: &[&BTreeMap<String, String>],
) -> Option<SidecarEgressScopes<'a>> {
    let intersection = resolve_applicable_sidecar_egress(
        sidecars,
        workload_namespace,
        effective_labels,
        istio_root_namespace,
    );
    if ambiguous_candidate_labels.is_empty() {
        return intersection.map(SidecarEgressScopes::single);
    }

    let mut scopes: Vec<ResolvedSidecarEgress<'a>> = intersection.into_iter().collect();
    for labels in ambiguous_candidate_labels {
        let Some(scope) = resolve_applicable_sidecar_egress(
            sidecars,
            workload_namespace,
            *labels,
            istio_root_namespace,
        ) else {
            continue;
        };
        if !scopes.iter().any(|existing| existing.same_scope(&scope)) {
            scopes.push(scope);
        }
    }

    let intersection_scopes = usize::from(intersection.is_some());
    if scopes.len() == intersection_scopes {
        debug!(
            candidates = ambiguous_candidate_labels.len(),
            "Ambiguous workload labels did not change the Sidecar egress scope"
        );
    } else {
        warn!(
            namespace = %sanitize_startup_cause(
                format!("{:?}", workload_namespace.to_string()),
                &[]
            ),
            candidates = ambiguous_candidate_labels.len(),
            intersection_scope = intersection.is_some(),
            resolved_scopes = scopes.len(),
            "Workload labels are ambiguous (several workloads share this SPIFFE id with divergent \
             labels); narrowing the Sidecar egress scope to what every Sidecar any candidate could \
             select admits. Set explicit workload labels to resolve it exactly"
        );
    }
    (!scopes.is_empty()).then_some(SidecarEgressScopes { scopes })
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum SidecarPortAdmission {
    All,
    Ports(BTreeSet<u16>),
}

/// Whether `workload` is one of this sidecar's own local pods. Shared by the
/// slice builder (to capture un-narrowed local inbound services) and the inbound
/// route materializer so the two cannot diverge. A SPIFFE id alone is a
/// service-account identity, not pod-unique, so when the sidecar's labels are
/// known also require a **non-vacuous** selector-label match (an empty selector
/// matches "any" and would reintroduce a shared-service-account leak). Remote
/// multi-cluster endpoints (marked by trusted ingestion provenance, or tagged
/// with a foreign `cluster`) are never local.
pub(crate) fn workload_is_local(
    workload: &Workload,
    local_spiffe: &str,
    sidecar_labels: &BTreeMap<String, String>,
    local_cluster: Option<&str>,
) -> bool {
    if !workload_has_local_identity(workload, local_spiffe, local_cluster) {
        return false;
    }
    if sidecar_labels.is_empty() {
        return true;
    }
    !workload.selector.labels.is_empty()
        && workload
            .selector
            .labels
            .iter()
            .all(|(k, v)| sidecar_labels.get(k) == Some(v))
}

/// The identity half of [`workload_is_local`]: same SPIFFE id, same cluster,
/// and not a remote-provenance record. Labels are checked separately.
fn workload_has_local_identity(
    workload: &Workload,
    local_spiffe: &str,
    local_cluster: Option<&str>,
) -> bool {
    // Remote discovery stamps this non-serialized marker at ingestion. Check it
    // before the payload-controlled cluster name: a remote endpoint may claim
    // the local cluster name and must never become a loopback inbound route.
    if workload.remote_provenance {
        return false;
    }
    if workload.spiffe_id.as_str() != local_spiffe {
        return false;
    }
    if let Some(wc) = workload.cluster.as_deref()
        && local_cluster != Some(wc)
    {
        return false;
    }
    true
}

/// Label keys that keep this sidecar's own-identity workloads from matching
/// its configured labels (issue #7636).
///
/// [`workload_is_local`] requires every label the workload record carries — on
/// Kubernetes, the Pod's complete label set — to be present with the same
/// value in `FERRUM_MESH_WORKLOAD_LABELS`. A Deployment adds the
/// controller-generated `pod-template-hash`, so a literal `app=…,version=…`
/// value silently matches no workload and every inbound route for the local
/// Service is skipped (HTTP 404). This returns the label keys a same-identity
/// candidate carries that the configured labels omit entirely, so the miss can
/// be reported. A key present with a different value is not reported: during
/// a rollout the new Pod's sidecar legitimately names a `pod-template-hash`
/// that discovery has not observed yet. Empty when labels are unset or nothing
/// is same-identity. Only keys are returned, never values.
pub(crate) fn local_workload_label_gaps<'a>(
    workloads: impl IntoIterator<Item = &'a Workload>,
    local_spiffe: &str,
    sidecar_labels: &BTreeMap<String, String>,
    local_cluster: Option<&str>,
) -> BTreeSet<String> {
    if sidecar_labels.is_empty() {
        return BTreeSet::new();
    }
    workloads
        .into_iter()
        .filter(|w| workload_has_local_identity(w, local_spiffe, local_cluster))
        .flat_map(|w| w.selector.labels.iter())
        .map(|(key, _)| key)
        .filter(|key| !sidecar_labels.contains_key(*key))
        .cloned()
        .collect()
}

/// Warn when operator-supplied workload labels match none of this sidecar's own
/// workload records because they omit label keys those records carry (issue
/// #7636). Call only with labels the operator configured
/// (`FERRUM_MESH_WORKLOAD_LABELS`, echoed as explicit request labels), never
/// with an inferred intersection: with the variable unset, the intersection of
/// a rolling Deployment's old and new replicas legitimately lacks
/// `pod-template-hash`, and that is the shared-SPIFFE ambiguity guard working,
/// not a misconfiguration. `sources` may overlap; a record matched in any of
/// them silences the warning. The event goes through `warn_sampled!`, which
/// also emits it at DEBUG unsampled.
pub(crate) fn warn_on_unmatched_local_workload_labels(
    sources: &[&[Workload]],
    local_spiffe: &str,
    configured_labels: &BTreeMap<String, String>,
    local_cluster: Option<&str>,
) {
    if configured_labels.is_empty() {
        return;
    }
    let all = || sources.iter().flat_map(|source| source.iter());
    if all().any(|w| workload_is_local(w, local_spiffe, configured_labels, local_cluster)) {
        return;
    }
    let gaps = local_workload_label_gaps(all(), local_spiffe, configured_labels, local_cluster);
    if gaps.is_empty() {
        return;
    }
    crate::warn_sampled!(
        local_spiffe = ?local_spiffe,
        unmatched_label_keys = ?gaps,
        "No local workload matches FERRUM_MESH_WORKLOAD_LABELS: workloads with this sidecar's \
         identity carry label keys the configured set omits, so no inbound route is \
         materialized for the local Service (requests return 404). FERRUM_MESH_WORKLOAD_LABELS \
         must list the Pod's complete label set, including controller-generated labels such as \
         pod-template-hash, or be left unset."
    );
}

/// The local workload(s) backing this sidecar, identified precisely — or an
/// empty vec when the identity is **ambiguous**. Shared by the slice builder
/// and the inbound route materializer so the two cannot diverge.
///
/// A SPIFFE id is a service-account identity, not pod-unique, and labels aren't
/// necessarily pod-unique either. After matching by SPIFFE + labels + cluster
/// (`workload_is_local`), a matched set that backs **more than one distinct
/// service** is the Kubernetes-normal "one pod, several Services" case only
/// when every record carries the same non-empty pod UID. Keep every record so
/// inbound can materialize a Host route per Service. hostNetwork pods can share
/// an IP, so equal address sets are not identity. A missing UID, an empty UID,
/// or any divergent UID stays ambiguous — even when addresses or labels match
/// — and returns empty rather than materialize inbound routes to the wrong
/// loopback app. Replicas of one service share its `service_name` and collapse
/// to a single distinct entry.
///
/// `labels_ambiguous` marks `sidecar_labels` as the INFERRED intersection of
/// several same-SPIFFE workloads' divergent label sets (`MeshSlice::labels_ambiguous`,
/// for example a canary that differs only in a `version` label, or the old and
/// new ReplicaSet of a rolling update). The intersection is no real workload's
/// label set, so the exact match above would reject every candidate and leave
/// the local Service with no inbound route (issue #7861). Under ambiguity a
/// same-identity workload is a candidate when it carries every inferred label
/// (`workload_is_local_candidate`); the candidates must still back one Service
/// (the guard below) and resolve each port of `services` to the same container
/// port (`ambiguous_candidates_resolve_identically`). The slice builder
/// publishes every candidate as the authoritative `local_inbound_workloads`
/// (empty when the candidates select Sidecars with different `ingress[]`), so
/// a data plane never resolves an ambiguous identity over a narrowed workload
/// view, and one that knows its own labels clears the marker and picks its
/// record exactly.
pub(crate) fn resolve_local_workloads<'a>(
    workloads: &'a [Workload],
    local_spiffe: &str,
    sidecar_labels: &BTreeMap<String, String>,
    labels_ambiguous: bool,
    services: &[MeshService],
    local_cluster: Option<&str>,
) -> Vec<&'a Workload> {
    let matched: Vec<&Workload> = workloads
        .iter()
        .filter(|w| {
            if labels_ambiguous {
                workload_is_local_candidate(w, local_spiffe, sidecar_labels, local_cluster)
            } else {
                workload_is_local(w, local_spiffe, sidecar_labels, local_cluster)
            }
        })
        .collect();
    let distinct_services: BTreeSet<(&str, &str)> = matched
        .iter()
        .map(|w| (w.service_name.as_str(), w.attached_service_namespace()))
        .collect();
    if distinct_services.len() > 1 && !matched_workloads_are_same_pod(&matched) {
        warn!(
            local_spiffe = %sanitize_startup_cause(format!("{:?}", local_spiffe.to_string()), &[]),
            distinct_services = distinct_services.len(),
            "Ambiguous local workload: a shared service-account SPIFFE backs multiple \
             services that the sidecar's labels do not disambiguate; skipping inbound \
             materialization. Set FERRUM_MESH_WORKLOAD_LABELS to uniquely identify the \
             local pod's service."
        );
        return Vec::new();
    }
    // Issue #7861: under ambiguous labels the sidecar cannot tell which
    // candidate it is, so a route is only correct when the choice does not
    // matter. Run here, not only on the control plane, so a data plane that
    // knows its own labels (xDS with `FERRUM_MESH_WORKLOAD_LABELS`, which
    // clears `labels_ambiguous`) still finds its own record in the published
    // candidate view.
    if labels_ambiguous && !ambiguous_candidates_resolve_identically(&matched, services) {
        warn!(
            local_spiffe = %sanitize_startup_cause(format!("{:?}", local_spiffe.to_string()), &[]),
            candidates = matched.len(),
            "Ambiguous local workload: workloads sharing this service-account SPIFFE have \
             divergent labels and resolve a Service port to different container ports; \
             skipping inbound materialization. Set FERRUM_MESH_WORKLOAD_LABELS to the pod's \
             complete label set."
        );
        return Vec::new();
    }
    matched
}

/// The ambiguous-label counterpart of [`workload_is_local`] (issue #7861).
/// `inferred_labels` is the intersection of the same-identity candidates'
/// label sets, so every real candidate carries all of it: a workload qualifies
/// when it has this sidecar's identity and every inferred label. The identity
/// half is the same as [`workload_is_local`]'s, so remote and foreign-cluster
/// records never qualify.
fn workload_is_local_candidate(
    workload: &Workload,
    local_spiffe: &str,
    inferred_labels: &BTreeMap<String, String>,
    local_cluster: Option<&str>,
) -> bool {
    workload_has_local_identity(workload, local_spiffe, local_cluster)
        && inferred_labels
            .iter()
            .all(|(key, value)| workload.selector.labels.get(key) == Some(value))
}

/// Whether every ambiguous candidate resolves each port of each Service it
/// backs to the same local app port (issue #7861).
///
/// Under `labels_ambiguous` the sidecar cannot tell which candidate it is, so
/// an inbound route is only correct when the choice does not matter. Compared
/// per Service, on the RESOLVED backend port (`ServicePort::backend_port_for`,
/// the materializer's own rule), so an unrelated extra container port does not
/// count and duplicate container-port names resolved in a different order do.
/// The Service filter is the inbound materializer's.
fn ambiguous_candidates_resolve_identically(
    candidates: &[&Workload],
    services: &[MeshService],
) -> bool {
    let mut per_service: HashMap<(&str, &str), Vec<Option<u16>>> = HashMap::new();
    for workload in candidates {
        for service in services.iter().filter(|service| {
            service.name == workload.service_name
                && service.namespace == workload.attached_service_namespace()
                && service
                    .workloads
                    .iter()
                    .any(|reference| reference.spiffe_id == workload.spiffe_id)
        }) {
            let resolved: Vec<Option<u16>> = service
                .ports
                .iter()
                .map(|service_port| service_port.backend_port_for(&workload.ports))
                .collect();
            match per_service.entry((service.namespace.as_str(), service.name.as_str())) {
                std::collections::hash_map::Entry::Vacant(entry) => {
                    entry.insert(resolved);
                }
                std::collections::hash_map::Entry::Occupied(entry) => {
                    if *entry.get() != resolved {
                        return false;
                    }
                }
            }
        }
    }
    true
}

/// True when every matched workload is the same local pod.
///
/// A non-empty pod UID is the only same-pod proof for a multi-Service match:
/// every record must carry it, and they must agree. hostNetwork pods can share
/// an IP, so equal address sets are not identity. A missing UID, an empty UID,
/// or any divergent UID stays ambiguous even when addresses match — never fall
/// back to addresses or labels.
fn matched_workloads_are_same_pod(matched: &[&Workload]) -> bool {
    if matched.len() <= 1 {
        return true;
    }
    let mut uids = matched
        .iter()
        .map(|workload| workload.pod_uid.as_deref().filter(|uid| !uid.is_empty()));
    let Some(first) = uids.next().flatten() else {
        return false;
    };
    uids.all(|uid| uid == Some(first))
}

fn narrow_service_ports(
    service: &MeshService,
    sidecar: ResolvedSidecarEgress<'_>,
    cluster_domain: &str,
) -> Option<MeshService> {
    let host_candidates = mesh_service_host_candidates(service, cluster_domain);
    let host_refs: Vec<&str> = host_candidates.iter().map(String::as_str).collect();
    let resource_ports: Vec<u16> = service.ports.iter().map(|port| port.port).collect();
    let admission = sidecar_egress_port_admission(
        sidecar.namespace,
        sidecar.egress,
        service.namespace.as_str(),
        &host_refs,
        Some(&resource_ports),
    )?;
    Some(match admission {
        SidecarPortAdmission::All => service.clone(),
        SidecarPortAdmission::Ports(admitted_ports) => {
            let ports = service
                .ports
                .iter()
                .filter(|port| admitted_ports.contains(&port.port))
                .cloned()
                .collect::<Vec<_>>();
            if ports.is_empty() {
                return None;
            }
            let protocol_overrides = service
                .protocol_overrides
                .iter()
                .filter(|(port, _)| admitted_ports.contains(port))
                .map(|(port, protocol)| (*port, *protocol))
                .collect();
            MeshService {
                ports,
                protocol_overrides,
                ..service.clone()
            }
        }
    })
}

/// Returns the per-host narrowed `ServiceEntry` projections that satisfy the
/// resolved Sidecar egress scope.
///
/// Every host is judged on its own: a host the Sidecar does not admit is
/// never carried into the slice because a sibling host of the same entry
/// matched. A port-less entry keeps only its admitted hosts (and is dropped
/// when none is admitted).
///
/// Hosts that share the same admitted port-set are grouped into a single
/// returned entry; hosts that admit different port-sets produce separate
/// entries that all carry the original entry's `name`. As a result the
/// returned `Vec` MAY contain MULTIPLE entries with the same `name` — this is
/// part of the contract. Downstream code MUST NOT assume one name maps to one
/// entry (e.g. do not key materialization caches solely by `entry.name`).
fn narrow_service_entry_ports(
    entry: &ServiceEntry,
    sidecar: ResolvedSidecarEgress<'_>,
) -> Vec<ServiceEntry> {
    let resource_ports: Vec<u16> = entry.ports.iter().map(|port| port.port).collect();
    if resource_ports.is_empty() {
        let hosts = entry
            .hosts
            .iter()
            .filter(|host| {
                sidecar_egress_port_admission(
                    sidecar.namespace,
                    sidecar.egress,
                    entry.namespace.as_str(),
                    &[host.as_str()],
                    Some(&resource_ports),
                )
                .is_some()
            })
            .cloned()
            .collect::<Vec<_>>();
        if hosts.is_empty() {
            return Vec::new();
        }
        return vec![ServiceEntry {
            hosts,
            ..entry.clone()
        }];
    }

    let resource_port_set: BTreeSet<u16> = resource_ports.iter().copied().collect();
    let mut hosts_by_ports: BTreeMap<BTreeSet<u16>, Vec<String>> = BTreeMap::new();
    for host in &entry.hosts {
        let admission = sidecar_egress_port_admission(
            sidecar.namespace,
            sidecar.egress,
            entry.namespace.as_str(),
            &[host.as_str()],
            Some(&resource_ports),
        );
        let Some(admitted_ports) = admission.map(|admission| match admission {
            SidecarPortAdmission::All => resource_port_set.clone(),
            SidecarPortAdmission::Ports(ports) => ports,
        }) else {
            continue;
        };
        if !admitted_ports.is_empty() {
            hosts_by_ports
                .entry(admitted_ports)
                .or_default()
                .push(host.clone());
        }
    }

    hosts_by_ports
        .into_iter()
        .filter_map(|(admitted_ports, hosts)| {
            let ports = entry
                .ports
                .iter()
                .filter(|port| admitted_ports.contains(&port.port))
                .cloned()
                .collect::<Vec<_>>();
            (!ports.is_empty()).then(|| ServiceEntry {
                hosts,
                ports,
                ..entry.clone()
            })
        })
        .collect()
}

/// Returns `true` when the Sidecar's egress scope admits a resource whose
/// namespace is `resource_namespace` and whose host candidates are
/// `host_candidates`.
///
/// For host-scoped resources such as `MeshDestinationRule`, `resource_ports`
/// is `None` and any matching host admits the resource. For port-carrying
/// resources, `resource_ports` narrows admission to the union of matching
/// `spec.egress[].port.number` values. Port-carrying multi-host
/// `ServiceEntry` resources call this per host so allowed host-port pairs do
/// not become a Cartesian product.
///
/// An empty `egress` list is treated as "allow nothing" — Istio treats an
/// explicit empty egress list this way. An empty `host_candidates` slice
/// can only come from malformed/native config that carries no hosts, and
/// returns `false`.
fn sidecar_egress_includes_service(
    sidecar_namespace: &str,
    sidecar_egress: &[MeshSidecarEgress],
    resource_namespace: &str,
    host_candidates: &[&str],
    resource_ports: Option<&[u16]>,
) -> bool {
    sidecar_egress_port_admission(
        sidecar_namespace,
        sidecar_egress,
        resource_namespace,
        host_candidates,
        resource_ports,
    )
    .is_some()
}

fn sidecar_egress_port_admission(
    sidecar_namespace: &str,
    sidecar_egress: &[MeshSidecarEgress],
    resource_namespace: &str,
    host_candidates: &[&str],
    resource_ports: Option<&[u16]>,
) -> Option<SidecarPortAdmission> {
    if sidecar_egress.is_empty() {
        // Istio: a Sidecar with no egress entries scopes traffic to nothing.
        return None;
    }
    if host_candidates.is_empty() {
        return None;
    }

    let host_matches = |egress_entry: &MeshSidecarEgress| {
        egress_entry.hosts.iter().any(|raw_pattern| {
            sidecar_host_pattern_matches(
                MeshSidecarEgress::parse_host_pattern(raw_pattern),
                sidecar_namespace,
                resource_namespace,
                host_candidates,
            )
        })
    };

    let Some(resource_ports) = resource_ports else {
        return sidecar_egress
            .iter()
            .any(host_matches)
            .then_some(SidecarPortAdmission::All);
    };

    let resource_port_set: BTreeSet<u16> = resource_ports.iter().copied().collect();
    if resource_port_set.is_empty() {
        return sidecar_egress
            .iter()
            .any(|egress_entry| egress_entry.port.is_none() && host_matches(egress_entry))
            .then_some(SidecarPortAdmission::All);
    }

    // Istio precedence: a port-specific egress entry owns that listener;
    // portless entries only cover ports with no dedicated listener.
    let specific_ports: BTreeSet<u16> = sidecar_egress
        .iter()
        .filter_map(|egress_entry| egress_entry.port)
        .collect();
    let mut admitted_ports = BTreeSet::new();
    for port in &resource_port_set {
        let has_specific_listener = specific_ports.contains(port);
        let admitted = sidecar_egress.iter().any(|egress_entry| {
            let port_applies = if has_specific_listener {
                egress_entry.port == Some(*port)
            } else {
                egress_entry.port.is_none()
            };
            port_applies && host_matches(egress_entry)
        });
        if admitted {
            admitted_ports.insert(*port);
        }
    }

    if admitted_ports.is_empty() {
        None
    } else if admitted_ports == resource_port_set {
        Some(SidecarPortAdmission::All)
    } else {
        Some(SidecarPortAdmission::Ports(admitted_ports))
    }
}

/// Match a parsed [`SidecarHostPattern`] against a resource's namespace and
/// host candidates. Hoisted out of `sidecar_egress_includes_service` so the
/// match arms stay readable.
fn sidecar_host_pattern_matches(
    pattern: SidecarHostPattern<'_>,
    sidecar_namespace: &str,
    resource_namespace: &str,
    host_candidates: &[&str],
) -> bool {
    match pattern {
        SidecarHostPattern::AllowAll => true,
        SidecarHostPattern::AnyNamespaceHost { host } => any_host_matches(host, host_candidates),
        SidecarHostPattern::SameNamespaceHost { host } => {
            resource_namespace == sidecar_namespace && any_host_matches(host, host_candidates)
        }
        SidecarHostPattern::SameNamespaceHostBare { host } => {
            resource_namespace == sidecar_namespace && any_host_matches(host, host_candidates)
        }
        SidecarHostPattern::NamespaceWildcard { namespace } => resource_namespace == namespace,
        SidecarHostPattern::NamespaceHost { namespace, host } => {
            resource_namespace == namespace && any_host_matches(host, host_candidates)
        }
    }
}

/// Match a host pattern (the `<dnsName>` part of an Istio Sidecar scope) against
/// every candidate. Returns `true` if any candidate matches.
///
/// Istio Sidecar `egress.hosts` supports a leading-label wildcard:
///   - `reviews.alpha.svc.cluster.local` matches only that exact FQDN.
///   - `*.foo.com` matches `bar.foo.com` (one label before the suffix) but not
///     `foo.com` nor `a.b.foo.com`. This is the Istio Sidecar and mesh DNS
///     proxy semantic; proxy listener host matching intentionally uses broader
///     DNS suffix wildcard semantics.
///
/// Resource hosts may themselves be wildcards (e.g. a `ServiceEntry.hosts`
/// entry of `*.googleapis.com`). When the pattern is `*` it admits any
/// resource host. When both pattern and candidate are wildcard FQDNs, an exact
/// string compare matches them (the operator declared the same wildcard
/// surface). We deliberately do NOT try to compute wildcard-vs-wildcard
/// overlap — Istio's reference implementation also does not.
fn any_host_matches(pattern: &str, host_candidates: &[&str]) -> bool {
    if pattern == "*" {
        return !host_candidates.is_empty();
    }
    host_candidates
        .iter()
        .any(|candidate| host_matches_pattern(pattern, candidate))
}

/// Returns `true` when `candidate` matches `pattern` under Istio Sidecar
/// scope-host semantics (single-label DNS wildcard, case-sensitive — operators
/// are expected to canonicalise to lowercase upstream, identical to how
/// `ServiceEntry.hosts` and `MeshDestinationRule.host` are already stored).
fn host_matches_pattern(pattern: &str, candidate: &str) -> bool {
    if pattern == candidate {
        return true;
    }
    if let Some(suffix) = pattern.strip_prefix("*.") {
        // `*.foo.com` matches `bar.foo.com` (exactly one extra label) but not
        // `foo.com` itself nor `a.b.foo.com`. This remains the Istio Sidecar
        // scope-host semantic even though proxy listener host matching accepts
        // deeper DNS suffix wildcard matches.
        if candidate == suffix {
            return false;
        }
        if let Some(prefix) = candidate.strip_suffix(suffix) {
            return prefix.ends_with('.')
                && prefix.len() > 1
                && !prefix[..prefix.len() - 1].contains('.');
        }
    }
    false
}

/// Scope tier used for PeerAuthentication precedence ranking.
///
/// Discriminant order is load-bearing: the `Ord` derive uses it, and
/// [`resolve_peer_auth_tiers`] indexes its per-tier state by it and folds the
/// tiers from the lowest value up. Istio semantics: WorkloadSelector >
/// Namespace > MeshWide.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum PeerAuthScope {
    MeshWide = 0,
    Namespace = 1,
    WorkloadSelector = 2,
}

/// Classify a [`MeshProxyConfig`]'s [`PolicyScope`] into a `u8` tier for
/// precedence ordering. Higher = more specific. Mirrors `PeerAuthScope`'s
/// `WorkloadSelector > Namespace > MeshWide` ordering so `MeshProxyConfig`
/// resolution stays byte-identical to PeerAuthentication semantics.
#[inline]
fn proxy_config_scope_tier(pc: &MeshProxyConfig) -> u8 {
    match pc.scope {
        PolicyScope::MeshWide => 0,
        PolicyScope::Namespace { .. } => 1,
        // TargetRefs is AuthorizationPolicy-only; treat as workload-specific
        // so a mis-authored native ProxyConfig cannot outrank selectors.
        PolicyScope::WorkloadSelector { .. } | PolicyScope::TargetRefs { .. } => 2,
    }
}

/// Classify a [`PeerAuthentication`] into a scope tier for precedence ordering.
fn classify_peer_auth_scope(pa: &PeerAuthentication) -> PeerAuthScope {
    match &pa.scope {
        PolicyScope::MeshWide => PeerAuthScope::MeshWide,
        PolicyScope::Namespace { .. } => PeerAuthScope::Namespace,
        PolicyScope::WorkloadSelector { .. } if pa.has_workload_selector() => {
            PeerAuthScope::WorkloadSelector
        }
        // Defensive normalization for native/file slices: an empty selector is
        // a namespace default when namespace-constrained and a mesh default
        // when it has no namespace constraint.
        PolicyScope::WorkloadSelector { selector } if selector.namespace.is_none() => {
            PeerAuthScope::MeshWide
        }
        PolicyScope::WorkloadSelector { .. } => PeerAuthScope::Namespace,
        // TargetRefs is AuthorizationPolicy-only; never classify PeerAuth.
        PolicyScope::TargetRefs { .. } => PeerAuthScope::Namespace,
    }
}

/// Whether a `WorkloadSelector`-scoped PeerAuthentication's namespace constraint
/// is compatible with `proxy_namespace`. Used by the ambiguous-slice fail-closed
/// resolver to escalate ONLY on label divergence: a selector whose namespace does
/// not match is authoritatively non-applicable (namespace is never ambiguous), so
/// it must not force a more-restrictive mTLS mode for an unrelated namespace.
fn peer_auth_selector_namespace_matches(pa: &PeerAuthentication, proxy_namespace: &str) -> bool {
    // A selector with no explicit namespace is mesh-wide for namespace
    // purposes (Istio root-namespace selectors).
    match &pa.scope {
        PolicyScope::WorkloadSelector { selector } => selector
            .namespace
            .as_deref()
            .is_none_or(|namespace| namespace == proxy_namespace),
        PolicyScope::MeshWide | PolicyScope::Namespace { .. } | PolicyScope::TargetRefs { .. } => {
            pa.namespace == proxy_namespace
        }
    }
}

fn peer_auth_applies_to_workload<L: WorkloadLabels + ?Sized>(
    pa: &PeerAuthentication,
    namespace: &str,
    labels: &L,
) -> bool {
    scope_applies_to_workload(&pa.scope, namespace, labels)
}

/// Effective inbound mTLS mode a single PeerAuthentication yields for `port`: a
/// per-port override on a selector-scoped policy takes precedence over the
/// policy's top-level `mtls_mode`. Selector-less namespace/mesh-wide policies
/// ignore `port_overrides`, matching Istio's `portLevelMtls` contract.
///
/// An `Unset` port override inherits the policy's top-level mode, and an
/// `Unset` result means the policy itself inherits: the tier walk in
/// [`resolve_peer_auth_tiers`] substitutes the mode resolved from the tiers
/// below.
fn peer_auth_effective_mode(pa: &PeerAuthentication, port: u16) -> MtlsMode {
    if pa.has_workload_selector() {
        match pa.port_overrides.get(&port) {
            Some(&mode) if mode != MtlsMode::Unset => mode,
            _ => pa.mtls_mode,
        }
    } else {
        pa.mtls_mode
    }
}

/// Fail-secure restrictiveness rank used to resolve SAME-tier
/// PeerAuthentication ties: a smaller rank is more secure and wins the tie.
/// PeerAuthentication only ever carries the server-side modes
/// (`Strict` > `Permissive` > `Disable`); the DestinationRule client-side modes
/// are invalid here and are ranked least-preferred so a stray one can never
/// outrank — and thereby downgrade — a trusted `Strict`.
///
/// Also the order a Sidecar's one-time inbound posture adoption compares
/// against (`modes::mesh::inbound_mtls_mode_is_weaker`), so the tie-break and
/// the tighten-only adoption can never disagree about which mode is stricter.
pub(crate) fn peer_auth_mtls_restrictiveness(mode: MtlsMode) -> u8 {
    match mode {
        // `Unset` is folded into the inherited concrete mode before any
        // comparison; rank a stray one as `Strict` so it can only tighten.
        MtlsMode::Strict | MtlsMode::Unset => 0,
        MtlsMode::Permissive => 1,
        MtlsMode::Disable => 2,
        MtlsMode::Simple | MtlsMode::Mutual | MtlsMode::IstioMutual => 3,
    }
}

/// Resolve the effective mTLS mode for a given port from a set of
/// PeerAuthentication policies.
///
/// This is the canonical resolution function. The `MeshSlice` convenience
/// method delegates here.
pub fn resolve_effective_mtls_mode<L: WorkloadLabels + ?Sized>(
    peer_auths: &[PeerAuthentication],
    namespace: &str,
    labels: &L,
    port: u16,
) -> MtlsMode {
    resolve_peer_auth_mtls_mode(peer_auths, namespace, labels, |pa| {
        peer_auth_effective_mode(pa, port)
    })
}

fn resolve_peer_auth_mtls_mode<'a, L: WorkloadLabels + ?Sized>(
    peer_auths: &'a [PeerAuthentication],
    namespace: &str,
    labels: &L,
    mode_for: impl Fn(&'a PeerAuthentication) -> MtlsMode,
) -> MtlsMode {
    let resolution = resolve_peer_auth_tiers(peer_auths, namespace, labels, mode_for);
    resolution.effective
}

/// Result of the PeerAuthentication tier walk for one workload and port.
#[derive(Debug, Clone, Copy)]
struct PeerAuthTierResolution {
    /// Mode inherited from the namespace and mesh-wide tiers (or the
    /// `Permissive` default): what an `Unset` workload-selector policy yields.
    inherited_by_workload_tier: MtlsMode,
    /// Final effective mode after the workload-selector tier.
    effective: MtlsMode,
}

/// Walk the PeerAuthentication tiers for one workload, from the `Permissive`
/// default up through MeshWide, Namespace, and WorkloadSelector.
///
/// A tier with an applicable policy whose effective mode (from `mode_for`) is
/// concrete replaces the inherited mode, so a more specific tier still wins
/// over a less specific one (WorkloadSelector > Namespace > MeshWide). An
/// `Unset` (Istio "inherit") policy contributes the mode resolved from the
/// tiers below it instead of a concrete posture, so a lower-tier policy that
/// omits its mode, or only sets `portLevelMtls`, can no longer downgrade an
/// inherited `Strict`. Within the SAME tier, two equally-applicable policies
/// are an operator misconfiguration and resolve FAIL-SECURE: the more
/// restrictive effective mode wins (`Strict` > `Permissive` > `Disable`),
/// with each `Unset` policy counted at the mode it inherits. Because the
/// winner is decided by mode rather than by the policy's namespace string or
/// name, a tenant-controlled policy cannot downgrade inbound mTLS below a
/// trusted same-tier policy by choosing a low-sorting namespace or policy
/// name. Equal-mode ties need no further ordering: only the mode is returned.
fn resolve_peer_auth_tiers<'a, L: WorkloadLabels + ?Sized>(
    peer_auths: &'a [PeerAuthentication],
    namespace: &str,
    labels: &L,
    mode_for: impl Fn(&'a PeerAuthentication) -> MtlsMode,
) -> PeerAuthTierResolution {
    // Per tier (indexed by the `PeerAuthScope` discriminant): the most
    // restrictive concrete mode, and whether any applicable policy inherits.
    let mut concrete: [Option<MtlsMode>; 3] = [None; 3];
    let mut inherits = [false; 3];

    for pa in peer_auths {
        if !peer_auth_applies_to_workload(pa, namespace, labels) {
            continue;
        }
        let tier = classify_peer_auth_scope(pa) as usize;
        match mode_for(pa) {
            MtlsMode::Unset => inherits[tier] = true,
            mode => {
                concrete[tier] = Some(match concrete[tier] {
                    Some(current) => more_restrictive_peer_auth_mode(current, mode),
                    None => mode,
                });
            }
        }
    }

    // Fold one tier over the mode inherited from the tiers below it.
    let fold_tier = |tier: PeerAuthScope, inherited: MtlsMode| {
        let index = tier as usize;
        match (concrete[index], inherits[index]) {
            (Some(mode), false) => mode,
            (Some(mode), true) => more_restrictive_peer_auth_mode(mode, inherited),
            (None, _) => inherited,
        }
    };
    let mesh_wide = fold_tier(PeerAuthScope::MeshWide, MtlsMode::Permissive);
    let inherited_by_workload_tier = fold_tier(PeerAuthScope::Namespace, mesh_wide);
    let effective = fold_tier(PeerAuthScope::WorkloadSelector, inherited_by_workload_tier);

    PeerAuthTierResolution {
        inherited_by_workload_tier,
        effective,
    }
}

/// The more restrictive of two PeerAuthentication modes; `current` wins ties.
fn more_restrictive_peer_auth_mode(current: MtlsMode, candidate: MtlsMode) -> MtlsMode {
    if peer_auth_mtls_restrictiveness(candidate) < peer_auth_mtls_restrictiveness(current) {
        candidate
    } else {
        current
    }
}

fn non_empty(value: String) -> Option<String> {
    if value.is_empty() { None } else { Some(value) }
}

fn labels_to_btree(labels: &HashMap<String, String>) -> BTreeMap<String, String> {
    labels
        .iter()
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::types::GatewayConfig;
    use crate::identity::spiffe::{SpiffeId, TrustDomain};
    use crate::modes::mesh::config::{
        AppProtocol, EastWestGateway, MeshAccessLoggingConfig, MeshConfig, MeshDestinationRule,
        MeshPolicy, MeshProxyConfig, MeshRequestAuthentication, MeshRule, MeshService, MeshSidecar,
        MeshSidecarEgress, MeshSidecarIngress, MeshTelemetryConfig, MeshTelemetryResource,
        MeshWaypointBinding, MeshWaypointServiceRef, MtlsMode, MultiClusterConfig,
        NodeWaypointEndpoint, PeerAuthentication, PolicyAction, PolicyScope, RemoteCluster,
        ServiceEntry, ServiceEntryLocation, ServicePort, TrustBundle, TrustBundleSet, Workload,
        WorkloadPort, WorkloadRef, WorkloadSelector,
    };
    use std::collections::HashMap;

    // ── Helpers ──────────────────────────────────────────────────────────

    fn td() -> TrustDomain {
        TrustDomain::new("test.local").unwrap()
    }

    fn make_workload(namespace: &str, service: &str, labels: HashMap<String, String>) -> Workload {
        let td = td();
        let path = format!("ns/{namespace}/sa/{service}");
        Workload {
            spiffe_id: SpiffeId::from_parts(&td, &path).unwrap(),
            selector: WorkloadSelector {
                labels,
                namespace: Some(namespace.into()),
            },
            service_name: service.into(),
            service_namespace: None,
            addresses: vec!["10.0.0.1".into()],
            ports: vec![WorkloadPort {
                port: 8080,
                protocol: AppProtocol::Http,
                name: None,
            }],
            trust_domain: td,
            namespace: namespace.into(),
            network: None,
            cluster: None,
            weight: None,
            locality: None,
            service_account: None,
            pod_uid: None,
            node_waypoint: None,
            remote_provenance: false,
            mesh_transport: None,
        }
    }

    fn make_node_waypoint_endpoint(spiffe: &str, address: &str) -> NodeWaypointEndpoint {
        NodeWaypointEndpoint {
            address: address.to_string(),
            hbone_port: 15008,
            spiffe_id: SpiffeId::new(spiffe).unwrap(),
            node_name: None,
            node_uid: None,
            network: None,
            cluster: None,
        }
    }

    fn make_service(namespace: &str, name: &str) -> MeshService {
        make_service_with_ports(namespace, name, &[80])
    }

    fn make_service_with_ports(namespace: &str, name: &str, ports: &[u16]) -> MeshService {
        MeshService {
            cluster_ips: Vec::new(),
            name: name.into(),
            namespace: namespace.into(),
            ports: ports
                .iter()
                .map(|port| ServicePort {
                    port: *port,
                    protocol: AppProtocol::Http,
                    name: None,
                    target_port: None,
                })
                .collect(),
            workloads: Vec::new(),
            protocol_overrides: HashMap::new(),
            uid: None,
            allow_path_parameters: false,
        }
    }

    fn make_service_with_workload_refs(
        namespace: &str,
        name: &str,
        workload_spiffe_ids: Vec<SpiffeId>,
    ) -> MeshService {
        let mut service = make_service(namespace, name);
        service.workloads = workload_spiffe_ids
            .into_iter()
            .map(|spiffe_id| WorkloadRef { spiffe_id })
            .collect();
        service
    }

    #[test]
    fn cross_namespace_authorization_index_is_the_service_ref_triple() {
        // The retain path builds a borrowed (namespace, name, SPIFFE) index
        // linear in the service-ref list, then one lookup per workload. A
        // decoy MeshService in the attached namespace that does not list this
        // SPIFFE must not keep the workload; the authorizing triple must,
        // regardless of how many other services sit in the list.
        let mut workload = make_workload("default", "payments", HashMap::new());
        workload.service_namespace = Some("other".into());
        let decoy_spiffe = SpiffeId::from_parts(&td(), "ns/default/sa/someone-else").unwrap();
        let services = vec![
            make_service("other", "alpha"),
            make_service_with_workload_refs("other", "bravo", vec![decoy_spiffe]),
            make_service_with_workload_refs("other", "payments", vec![workload.spiffe_id.clone()]),
            make_service("other", "zulu"),
            make_service("default", "checkout"),
        ];

        let retained =
            retain_authorized_cross_namespace_attachments(vec![workload.clone()], &services);
        assert_eq!(
            retained.len(),
            1,
            "the exact (other, payments, SPIFFE) triple retains the attachment"
        );

        let mut unlisted = services;
        unlisted[2] = make_service("other", "payments");
        let dropped = retain_authorized_cross_namespace_attachments(vec![workload], &unlisted);
        assert!(
            dropped.is_empty(),
            "a same-namespace decoy or an unlisted target must not authorize the attachment"
        );
    }

    #[test]
    fn service_waypoint_slice_keeps_extension_configs_for_bound_service_namespaces() {
        let mesh = MeshConfig {
            extension_configs: vec![
                MeshExtensionConfig {
                    name: "infra-ext".into(),
                    namespace: "infra".into(),
                    type_url: "type.googleapis.com/test".into(),
                    value: vec![1],
                },
                MeshExtensionConfig {
                    name: "default-ext".into(),
                    namespace: "default".into(),
                    type_url: "type.googleapis.com/test".into(),
                    value: vec![2],
                },
                MeshExtensionConfig {
                    name: "other-ext".into(),
                    namespace: "other".into(),
                    type_url: "type.googleapis.com/test".into(),
                    value: vec![3],
                },
                MeshExtensionConfig {
                    name: "unscoped-ext".into(),
                    namespace: String::new(),
                    type_url: "type.googleapis.com/test".into(),
                    value: vec![4],
                },
            ],
            waypoint_bindings: vec![MeshWaypointBinding {
                name: "waypoint".into(),
                namespace: "infra".into(),
                waypoint_for: "service".into(),
                gateway_class_name: None,
                services: vec![MeshWaypointServiceRef {
                    namespace: "default".into(),
                    name: "reviews".into(),
                }],
            }],
            services: vec![make_service("default", "reviews")],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let slice = MeshSlice::from_gateway_config(
            &config,
            MeshSliceRequest {
                node_id: "node-1".into(),
                namespace: "infra".into(),
                waypoint_name: Some("waypoint".into()),
                ..MeshSliceRequest::default()
            },
        );
        let mut names: Vec<String> = slice
            .extension_configs
            .iter()
            .map(|ext| ext.name.clone())
            .collect();
        names.sort();
        assert_eq!(names, vec!["default-ext", "infra-ext"]);
    }

    #[test]
    fn ambient_udp_slice_keeps_cross_namespace_source_policy_candidates() {
        let mut destination = make_workload(
            "default",
            "reviews",
            HashMap::from([("app".into(), "reviews".into())]),
        );
        destination.pod_uid = Some("6ba7b810-9dad-11d1-80b4-00c04fd430c8".into());
        let destination_id = destination.spiffe_id.clone();
        let mut source = make_workload(
            "clients",
            "client",
            HashMap::from([("app".into(), "client".into())]),
        );
        source.pod_uid = Some("16b2c3d4-9dad-11d1-80b4-00c04fd430c8".into());
        let mesh = MeshConfig {
            workloads: vec![destination, source],
            services: vec![make_service_with_workload_refs(
                "default",
                "reviews",
                vec![destination_id],
            )],
            mesh_policies: vec![make_policy(
                "clients-source-policy",
                "clients",
                PolicyScope::Namespace {
                    namespace: "clients".into(),
                },
            )],
            waypoint_bindings: vec![MeshWaypointBinding {
                name: "waypoint".into(),
                namespace: "infra".into(),
                waypoint_for: "service".into(),
                gateway_class_name: None,
                services: vec![MeshWaypointServiceRef {
                    namespace: "default".into(),
                    name: "reviews".into(),
                }],
            }],
            ..MeshConfig::default()
        };

        let slice = MeshSlice::from_gateway_config(
            &config_with_mesh(mesh),
            MeshSliceRequest {
                node_id: "node-1".into(),
                namespace: "infra".into(),
                waypoint_name: Some("waypoint".into()),
                ambient_udp_source_scoping: true,
                node_waypoint_capture_scoping: false,
                sidecar_http_routes: false,
                service_waypoint_http_routes: false,
                service_waypoint_l7_termination: false,
                egress_admitted_workload_import: false,
                ..MeshSliceRequest::default()
            },
        );

        assert_eq!(slice.workloads.len(), 1);
        assert_eq!(slice.workloads[0].service_name, "reviews");
        assert_eq!(slice.ambient_udp_source_workloads.len(), 2);
        assert!(
            slice
                .ambient_udp_source_workloads
                .iter()
                .any(|workload| workload.service_name == "client"),
            "source scope inventory must survive destination-workload narrowing"
        );
        assert_eq!(slice.mesh_policies.len(), 1);
        assert_eq!(slice.mesh_policies[0].name, "clients-source-policy");
    }

    fn make_policy(name: &str, namespace: &str, scope: PolicyScope) -> MeshPolicy {
        MeshPolicy {
            name: name.into(),
            namespace: namespace.into(),
            scope,
            rules: vec![MeshRule {
                from: Vec::new(),
                to: Vec::new(),
                when: Vec::new(),
                request_principals: Vec::new(),
                not_request_principals: Vec::new(),
                source_negation: Default::default(),
                never_matches: false,
                action: PolicyAction::Allow,
            }],
        }
    }

    fn make_peer_auth(
        name: &str,
        namespace: &str,
        selector: Option<WorkloadSelector>,
    ) -> PeerAuthentication {
        PeerAuthentication {
            name: name.into(),
            namespace: namespace.into(),
            scope: peer_auth_test_scope(namespace, selector),
            mtls_mode: MtlsMode::Strict,
            port_overrides: HashMap::new(),
        }
    }

    /// The scope a test PeerAuthentication in `namespace` gets: the namespace
    /// default without a selector, otherwise those labels in `namespace` (or
    /// the selector's own namespace when it names one).
    fn peer_auth_test_scope(namespace: &str, selector: Option<WorkloadSelector>) -> PolicyScope {
        match selector {
            Some(selector) => PolicyScope::WorkloadSelector {
                selector: WorkloadSelector {
                    namespace: selector.namespace.or_else(|| Some(namespace.to_string())),
                    labels: selector.labels,
                },
            },
            None => PolicyScope::Namespace {
                namespace: namespace.to_string(),
            },
        }
    }

    fn make_service_entry(name: &str, namespace: &str, export_to: Vec<String>) -> ServiceEntry {
        ServiceEntry {
            name: name.into(),
            namespace: namespace.into(),
            hosts: vec!["external.example.com".into()],
            endpoints: Vec::new(),
            resolution: crate::modes::mesh::config::Resolution::None,
            location: ServiceEntryLocation::MeshExternal,
            ports: vec![ServicePort {
                port: 443,
                protocol: AppProtocol::Http2,
                name: None,
                target_port: None,
            }],
            export_to,
            workload_selector: None,
        }
    }

    fn make_request_auth(
        name: &str,
        namespace: &str,
        scope: PolicyScope,
    ) -> MeshRequestAuthentication {
        MeshRequestAuthentication {
            refused: false,
            name: name.into(),
            namespace: namespace.into(),
            scope,
            jwt_rules: Vec::new(),
        }
    }

    fn make_telemetry(name: &str, namespace: &str, scope: PolicyScope) -> MeshTelemetryResource {
        MeshTelemetryResource {
            name: name.into(),
            namespace: namespace.into(),
            scope,
            config: MeshTelemetryConfig {
                tracing: None,
                metrics: None,
                access_logging: Some(MeshAccessLoggingConfig {
                    enabled: true,
                    filter: None,
                }),
            },
        }
    }

    fn make_trust_bundle_set() -> TrustBundleSet {
        TrustBundleSet {
            local: TrustBundle {
                trust_domain: td(),
                x509_authorities: Vec::new(),
                jwt_authorities: Vec::new(),
                refresh_hint_seconds: None,
            },
            federated: Vec::new(),
        }
    }

    fn make_multi_cluster() -> MultiClusterConfig {
        MultiClusterConfig {
            local_cluster: Some("cluster-a".into()),
            federation_endpoint: None,
            remote_clusters: vec![RemoteCluster {
                name: "cluster-b".into(),
                trust_domain: td(),
                network: None,
                control_plane_url: None,
                federation_endpoint: None,
                discovery_credential_ref: None,
            }],
            east_west_gateways: Vec::new(),
        }
    }

    fn slice_request(namespace: &str) -> MeshSliceRequest {
        MeshSliceRequest {
            node_id: "node-1".into(),
            namespace: namespace.into(),
            workload_spiffe_id: None,
            waypoint_name: None,
            labels: BTreeMap::new(),
            cluster_domain: DEFAULT_CLUSTER_DOMAIN.to_string(),
            enforce_sidecar_egress: false,
            sidecar_egress_dry_run: false,
            enforce_sidecar_identity_narrowing: false,
            ambient_udp_source_scoping: false,
            node_waypoint_capture_scoping: false,
            sidecar_http_routes: false,
            service_waypoint_http_routes: false,
            service_waypoint_l7_termination: false,
            egress_admitted_workload_import: false,
        }
    }

    fn slice_request_with_labels(
        namespace: &str,
        labels: BTreeMap<String, String>,
    ) -> MeshSliceRequest {
        MeshSliceRequest {
            node_id: "node-1".into(),
            namespace: namespace.into(),
            workload_spiffe_id: None,
            waypoint_name: None,
            labels,
            cluster_domain: DEFAULT_CLUSTER_DOMAIN.to_string(),
            enforce_sidecar_egress: false,
            sidecar_egress_dry_run: false,
            enforce_sidecar_identity_narrowing: false,
            ambient_udp_source_scoping: false,
            node_waypoint_capture_scoping: false,
            sidecar_http_routes: false,
            service_waypoint_http_routes: false,
            service_waypoint_l7_termination: false,
            egress_admitted_workload_import: false,
        }
    }

    fn config_with_mesh(mesh: MeshConfig) -> GatewayConfig {
        GatewayConfig {
            mesh: Some(Box::new(mesh)),
            ..GatewayConfig::default()
        }
    }

    // ── content_eq tests ────────────────────────────────────────────────

    #[test]
    fn content_eq_identical_slices() {
        let slice = MeshSlice {
            node_id: "n1".into(),
            namespace: "ns".into(),
            waypoint_gateway_class: None,
            service_waypoint_bound_services: Vec::new(),
            workload_spiffe_id: Some("spiffe://td/ns/x/sa/y".into()),
            labels: BTreeMap::from([("app".into(), "web".into())]),
            labels_ambiguous: false,
            version: "v1".into(),
            revision: None,
            workloads: vec![make_workload("ns", "web", HashMap::new())],
            ambient_udp_source_workloads: Vec::new(),
            node_waypoint_assertors: Vec::new(),
            node_waypoint_capture_destinations: Vec::new(),
            node_waypoint_capture_peer_authentications: Vec::new(),
            node_waypoint_capture_mesh_policies: Vec::new(),
            node_waypoint_capture_mesh_policies_resolved: false,
            services: vec![make_service("ns", "web")],
            local_inbound_services: Vec::new(),
            local_inbound_workloads: None,
            local_ingress_listeners: Vec::new(),
            sidecar_ingress_declared: false,
            declared_ingress_http_ports: 0,
            mesh_policies: vec![make_policy("p1", "ns", PolicyScope::MeshWide)],
            ext_authz_providers: Vec::new(),
            peer_authentications: vec![make_peer_auth("pa1", "ns", None)],
            service_entries: vec![make_service_entry("se1", "ns", vec!["*".into()])],
            destination_rules: Vec::new(),
            destination_rule_host_exclusions: Vec::new(),
            virtual_service_cors_policies: Vec::new(),
            virtual_service_l4_proxies: Vec::new(),
            virtual_service_l4_upstreams: Vec::new(),
            http_routes: MeshHttpRouteSet::default(),
            proxy_configs: Vec::new(),
            request_authentications: vec![make_request_auth("ra1", "ns", PolicyScope::MeshWide)],
            telemetry_resources: vec![make_telemetry("t1", "ns", PolicyScope::MeshWide)],
            trust_bundles: Some(make_trust_bundle_set()),
            multi_cluster: Some(make_multi_cluster()),
            outbound_traffic_policy: None,
            sidecar_outbound_traffic_policy: None,
            sidecar_egress_scope: None,
            extension_configs: Vec::new(),
            runtime_overlay: MeshRuntimeOverlay::default(),
            waypoint_name: None,
            istio_root_namespace: "istio-system".into(),
        };
        assert!(slice.content_eq(&slice.clone()));
    }

    #[test]
    fn content_eq_ignores_version_difference() {
        let mut a = MeshSlice {
            node_id: "n1".into(),
            namespace: "ns".into(),
            version: "2024-01-01T00:00:00Z".into(),
            workloads: vec![make_workload("ns", "api", HashMap::new())],
            ..MeshSlice::default()
        };
        let mut b = a.clone();
        b.version = "2024-06-15T12:00:00Z".into();
        assert!(a.content_eq(&b), "version difference should be ignored");

        // Verify PartialEq does NOT ignore version (sanity check).
        assert_ne!(a, b);

        // Both empty versions also equal.
        a.version = String::new();
        b.version = String::new();
        assert!(a.content_eq(&b));
    }

    #[test]
    fn content_eq_detects_workloads_change() {
        let a = MeshSlice {
            workloads: vec![make_workload("ns", "api", HashMap::new())],
            ..MeshSlice::default()
        };
        let b = MeshSlice::default();
        assert!(!a.content_eq(&b));
    }

    #[test]
    fn content_eq_detects_ambient_udp_source_workloads_change() {
        let a = MeshSlice {
            ambient_udp_source_workloads: vec![make_workload("ns", "client", HashMap::new())],
            ..MeshSlice::default()
        };
        assert!(!a.content_eq(&MeshSlice::default()));
    }

    #[test]
    fn content_eq_detects_services_change() {
        let a = MeshSlice {
            services: vec![make_service("ns", "svc")],
            ..MeshSlice::default()
        };
        let b = MeshSlice::default();
        assert!(!a.content_eq(&b));
    }

    #[test]
    fn content_eq_detects_sidecar_ingress_declared_change() {
        // Codex round-2 P1: the all-unsupported-ingress scenario. A workload
        // changes from "no ingress[]" to an ingress[] whose entries are ALL
        // unsupported (or have no local-service anchor): `local_ingress_listeners`
        // stays empty BUT `sidecar_ingress_declared` flips false→true. If
        // `content_eq` ignored the marker, MeshSubscribe/update dedupe would treat
        // the slices as unchanged and keep serving the now-stale default inbound
        // routes the operator replaced. The marker must be compared.
        let a = MeshSlice {
            sidecar_ingress_declared: true,
            ..MeshSlice::default()
        };
        let b = MeshSlice::default();
        assert!(
            !a.content_eq(&b),
            "a flipped sidecar_ingress_declared marker (empty listeners) must be a content change"
        );
        // Symmetric, and identical marker values are equal.
        assert!(!b.content_eq(&a));
        assert!(a.content_eq(&a.clone()));
    }

    #[test]
    fn content_eq_detects_labels_ambiguous_change() {
        // The ambiguous-labels marker can flip while `labels` is unchanged (the
        // shared-SPIFFE candidate set changes but the intersection does not),
        // altering how the xDS DP resolves label precedence. It must count as a
        // content change so the slice is re-broadcast and the DP updates.
        let a = MeshSlice {
            labels_ambiguous: true,
            ..MeshSlice::default()
        };
        let b = MeshSlice::default();
        assert!(
            !a.content_eq(&b),
            "a flipped labels_ambiguous marker must be a content change"
        );
        assert!(!b.content_eq(&a));
        assert!(a.content_eq(&a.clone()));
    }

    fn selector_peer_auth(
        name: &str,
        key: &str,
        value: &str,
        mode: MtlsMode,
    ) -> PeerAuthentication {
        PeerAuthentication {
            name: name.into(),
            namespace: "default".into(),
            scope: PolicyScope::WorkloadSelector {
                selector: WorkloadSelector {
                    labels: HashMap::from([(key.to_string(), value.to_string())]),
                    namespace: Some("default".into()),
                },
            },
            mtls_mode: mode,
            port_overrides: HashMap::new(),
        }
    }

    #[test]
    fn fail_closed_mtls_escalates_unresolvable_selector_strict_on_ambiguous_slice() {
        // Codex P1: an ambiguous shared-SPIFFE slice carries a candidate-only
        // STRICT PeerAuthentication keyed on the divergent `role=api` as a
        // superset, but `labels` is only the partial intersection `app=shared`,
        // which does NOT match the selector. The plain resolver drops it and
        // falls back to Permissive — a fail-OPEN. The fail-closed resolver must
        // escalate to STRICT because it cannot prove the selector does not apply.
        let slice = MeshSlice {
            namespace: "default".into(),
            labels: BTreeMap::from([("app".to_string(), "shared".to_string())]),
            labels_ambiguous: true,
            peer_authentications: vec![selector_peer_auth(
                "role-api-strict",
                "role",
                "api",
                MtlsMode::Strict,
            )],
            ..MeshSlice::default()
        };
        assert_eq!(
            slice.resolve_effective_mtls_mode(8080),
            MtlsMode::Permissive,
            "the plain resolver drops the unresolvable selector (the fail-open this fix closes)"
        );
        assert_eq!(
            slice.resolve_inbound_mtls_mode_fail_closed(8080),
            MtlsMode::Strict,
            "the fail-closed resolver must escalate to STRICT for an unresolvable candidate STRICT"
        );
    }

    #[test]
    fn fail_closed_mtls_is_enforcement_identical_on_non_ambiguous_slice() {
        // Guardrail: the non-ambiguous case must be byte-identical to the plain
        // resolver. Same slice as above but NOT flagged ambiguous (the labels are
        // authoritative), so the selector simply does not apply and Permissive is
        // correct — no escalation.
        let slice = MeshSlice {
            namespace: "default".into(),
            labels: BTreeMap::from([("app".to_string(), "shared".to_string())]),
            labels_ambiguous: false,
            peer_authentications: vec![selector_peer_auth(
                "role-api-strict",
                "role",
                "api",
                MtlsMode::Strict,
            )],
            ..MeshSlice::default()
        };
        assert_eq!(
            slice.resolve_effective_mtls_mode(8080),
            slice.resolve_inbound_mtls_mode_fail_closed(8080),
            "fail-closed resolution must equal plain resolution on a non-ambiguous slice"
        );
        assert_eq!(
            slice.resolve_inbound_mtls_mode_fail_closed(8080),
            MtlsMode::Permissive,
        );
    }

    #[test]
    fn fail_closed_mtls_does_not_escalate_when_selector_resolved_by_intersection() {
        // The candidate-only selector IS satisfied by the partial intersection
        // (`app=shared` selector against `app=shared` labels), so the plain
        // resolver already enforces STRICT and the fail-closed path is a no-op —
        // no over-escalation beyond what actually resolved.
        let slice = MeshSlice {
            namespace: "default".into(),
            labels: BTreeMap::from([("app".to_string(), "shared".to_string())]),
            labels_ambiguous: true,
            peer_authentications: vec![selector_peer_auth(
                "app-shared-strict",
                "app",
                "shared",
                MtlsMode::Strict,
            )],
            ..MeshSlice::default()
        };
        assert_eq!(slice.resolve_effective_mtls_mode(8080), MtlsMode::Strict,);
        assert_eq!(
            slice.resolve_inbound_mtls_mode_fail_closed(8080),
            MtlsMode::Strict,
        );
    }

    #[test]
    fn fail_closed_mtls_does_not_escalate_unresolvable_permissive_selector() {
        // An ambiguous slice whose only unresolvable candidate-only selector is
        // PERMISSIVE (not STRICT) must NOT escalate past Permissive — the
        // fail-closed path escalates only toward the MORE restrictive mode, it
        // does not invent STRICT where no STRICT policy exists.
        let slice = MeshSlice {
            namespace: "default".into(),
            labels: BTreeMap::from([("app".to_string(), "shared".to_string())]),
            labels_ambiguous: true,
            peer_authentications: vec![selector_peer_auth(
                "role-api-permissive",
                "role",
                "api",
                MtlsMode::Permissive,
            )],
            ..MeshSlice::default()
        };
        assert_eq!(
            slice.resolve_inbound_mtls_mode_fail_closed(8080),
            MtlsMode::Permissive,
            "no STRICT candidate exists, so fail-closed resolution stays Permissive"
        );
    }

    #[test]
    fn fail_closed_mtls_does_not_escalate_selector_in_other_namespace() {
        // A candidate-only STRICT PeerAuth whose selector targets a DIFFERENT
        // namespace must NOT escalate: namespace is authoritative (never
        // ambiguous), so the policy genuinely does not apply to this workload.
        // Only LABEL divergence within this namespace is escalated fail-closed.
        let mut pa = selector_peer_auth("other-ns-strict", "role", "api", MtlsMode::Strict);
        pa.scope = PolicyScope::WorkloadSelector {
            selector: WorkloadSelector {
                labels: HashMap::from([("role".to_string(), "api".to_string())]),
                namespace: Some("other-namespace".to_string()),
            },
        };
        let slice = MeshSlice {
            namespace: "default".into(),
            labels: BTreeMap::from([("app".to_string(), "shared".to_string())]),
            labels_ambiguous: true,
            peer_authentications: vec![pa],
            ..MeshSlice::default()
        };
        assert_eq!(
            slice.resolve_inbound_mtls_mode_fail_closed(8080),
            MtlsMode::Permissive,
            "a selector in another namespace is authoritatively non-applicable; no escalation"
        );
    }

    #[test]
    fn content_eq_detects_mesh_policies_change() {
        let a = MeshSlice {
            mesh_policies: vec![make_policy("p", "ns", PolicyScope::MeshWide)],
            ..MeshSlice::default()
        };
        let b = MeshSlice::default();
        assert!(!a.content_eq(&b));
    }

    #[test]
    fn content_eq_detects_peer_auth_change() {
        let a = MeshSlice {
            peer_authentications: vec![make_peer_auth("pa", "ns", None)],
            ..MeshSlice::default()
        };
        let b = MeshSlice::default();
        assert!(!a.content_eq(&b));
    }

    #[test]
    fn content_eq_detects_service_entries_change() {
        let a = MeshSlice {
            service_entries: vec![make_service_entry("se", "ns", vec![])],
            ..MeshSlice::default()
        };
        let b = MeshSlice::default();
        assert!(!a.content_eq(&b));
    }

    #[test]
    fn content_eq_detects_request_auth_change() {
        let a = MeshSlice {
            request_authentications: vec![make_request_auth("ra", "ns", PolicyScope::MeshWide)],
            ..MeshSlice::default()
        };
        let b = MeshSlice::default();
        assert!(!a.content_eq(&b));
    }

    #[test]
    fn content_eq_detects_telemetry_change() {
        let a = MeshSlice {
            telemetry_resources: vec![make_telemetry("t", "ns", PolicyScope::MeshWide)],
            ..MeshSlice::default()
        };
        let b = MeshSlice::default();
        assert!(!a.content_eq(&b));
    }

    #[test]
    fn content_eq_detects_trust_bundles_change() {
        let a = MeshSlice {
            trust_bundles: Some(make_trust_bundle_set()),
            ..MeshSlice::default()
        };
        let b = MeshSlice::default();
        assert!(!a.content_eq(&b));
    }

    #[test]
    fn content_eq_detects_multi_cluster_change() {
        let a = MeshSlice {
            multi_cluster: Some(make_multi_cluster()),
            outbound_traffic_policy: None,
            ..MeshSlice::default()
        };
        let b = MeshSlice::default();
        assert!(!a.content_eq(&b));
    }

    #[test]
    fn content_eq_detects_node_id_change() {
        let a = MeshSlice {
            node_id: "node-a".into(),
            ..MeshSlice::default()
        };
        let b = MeshSlice {
            node_id: "node-b".into(),
            ..MeshSlice::default()
        };
        assert!(!a.content_eq(&b));
    }

    #[test]
    fn content_eq_detects_namespace_change() {
        let a = MeshSlice {
            namespace: "ns-a".into(),
            ..MeshSlice::default()
        };
        let b = MeshSlice {
            namespace: "ns-b".into(),
            ..MeshSlice::default()
        };
        assert!(!a.content_eq(&b));
    }

    #[test]
    fn content_eq_detects_labels_change() {
        let a = MeshSlice {
            labels: BTreeMap::from([("app".into(), "web".into())]),
            ..MeshSlice::default()
        };
        let b = MeshSlice::default();
        assert!(!a.content_eq(&b));
    }

    #[test]
    fn content_eq_detects_spiffe_id_change() {
        let a = MeshSlice {
            workload_spiffe_id: Some("spiffe://td/ns/x/sa/y".into()),
            ..MeshSlice::default()
        };
        let b = MeshSlice::default();
        assert!(!a.content_eq(&b));
    }

    #[test]
    fn content_eq_detects_service_waypoint_bound_services_change() {
        let a = MeshSlice {
            service_waypoint_bound_services: vec![MeshWaypointServiceRef {
                namespace: "default".into(),
                name: "reviews".into(),
            }],
            ..MeshSlice::default()
        };
        let b = MeshSlice::default();
        assert!(
            !a.content_eq(&b),
            "a binding appearing must rebuild the slice even when services are unchanged"
        );
        assert!(!b.content_eq(&a));
        assert!(a.content_eq(&a.clone()));
    }

    #[test]
    fn content_eq_empty_defaults() {
        let a = MeshSlice::default();
        let b = MeshSlice::default();
        assert!(a.content_eq(&b));
    }

    // ── from_gateway_config tests ───────────────────────────────────────

    #[test]
    fn from_gateway_config_no_mesh_returns_empty_slice() {
        let config = GatewayConfig::default();
        let slice = MeshSlice::from_gateway_config(&config, slice_request("default"));
        assert!(slice.workloads.is_empty());
        assert!(slice.services.is_empty());
        assert!(slice.mesh_policies.is_empty());
        assert!(slice.peer_authentications.is_empty());
        assert!(slice.service_entries.is_empty());
        assert!(slice.request_authentications.is_empty());
        assert!(slice.telemetry_resources.is_empty());
        assert!(slice.trust_bundles.is_none());
        assert!(slice.multi_cluster.is_none());
        assert_eq!(slice.node_id, "node-1");
        assert_eq!(slice.namespace, "default");
    }

    #[test]
    fn from_gateway_config_empty_mesh_returns_empty_collections() {
        let config = config_with_mesh(MeshConfig::default());
        let slice = MeshSlice::from_gateway_config(&config, slice_request("ns"));
        assert!(slice.workloads.is_empty());
        assert!(slice.services.is_empty());
        assert!(slice.mesh_policies.is_empty());
    }

    #[test]
    fn from_gateway_config_filters_workloads_by_namespace() {
        let mesh = MeshConfig {
            workloads: vec![
                make_workload("alpha", "svc-a", HashMap::new()),
                make_workload("beta", "svc-b", HashMap::new()),
                make_workload("alpha", "svc-c", HashMap::new()),
            ],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let slice = MeshSlice::from_gateway_config(&config, slice_request("alpha"));
        assert_eq!(slice.workloads.len(), 2);
        assert!(slice.workloads.iter().all(|w| w.namespace == "alpha"));
    }

    #[test]
    fn from_gateway_config_preserves_workload_node_waypoint_endpoint() {
        let mut workload = make_workload("alpha", "svc-a", HashMap::new());
        workload.node_waypoint = Some(NodeWaypointEndpoint {
            address: "10.2.0.17".into(),
            hbone_port: 16008,
            spiffe_id: SpiffeId::new(
                "spiffe://test.local/ns/ferrum-system/sa/node-waypoint-worker-a",
            )
            .unwrap(),
            node_name: Some("worker-a".into()),
            node_uid: Some("node-uid-a".into()),
            network: Some("network-a".into()),
            cluster: Some("cluster-a".into()),
        });
        let config = config_with_mesh(MeshConfig {
            workloads: vec![workload],
            ..MeshConfig::default()
        });

        let slice = MeshSlice::from_gateway_config(&config, slice_request("alpha"));

        let endpoint = slice.workloads[0]
            .node_waypoint
            .as_ref()
            .expect("node waypoint endpoint survives projection");
        assert_eq!(endpoint.address, "10.2.0.17");
        assert_eq!(endpoint.hbone_port, 16008);
        assert_eq!(
            endpoint.spiffe_id.as_str(),
            "spiffe://test.local/ns/ferrum-system/sa/node-waypoint-worker-a"
        );
        assert_eq!(endpoint.node_name.as_deref(), Some("worker-a"));
        assert_eq!(endpoint.node_uid.as_deref(), Some("node-uid-a"));
        assert_eq!(endpoint.network.as_deref(), Some("network-a"));
        assert_eq!(endpoint.cluster.as_deref(), Some("cluster-a"));
    }

    #[test]
    fn from_gateway_config_node_waypoint_assertors_are_not_namespace_scoped() {
        let waypoint_alpha = "spiffe://test.local/ns/ferrum-system/sa/node-waypoint-alpha";
        let waypoint_beta = "spiffe://test.local/ns/ferrum-system/sa/node-waypoint-beta";
        let mut alpha = make_workload("alpha", "client", HashMap::new());
        alpha.node_waypoint = Some(make_node_waypoint_endpoint(waypoint_alpha, "10.2.0.11"));
        let mut beta = make_workload("beta", "reviews", HashMap::new());
        beta.node_waypoint = Some(make_node_waypoint_endpoint(waypoint_beta, "10.2.0.12"));
        let mut beta_duplicate = make_workload("beta", "ratings", HashMap::new());
        beta_duplicate.node_waypoint = beta.node_waypoint.clone();
        let config = config_with_mesh(MeshConfig {
            workloads: vec![alpha, beta, beta_duplicate],
            ..MeshConfig::default()
        });

        let slice = MeshSlice::from_gateway_config(&config, slice_request("beta"));

        assert!(
            slice
                .workloads
                .iter()
                .all(|workload| workload.namespace == "beta"),
            "visible workloads remain namespace-scoped"
        );
        assert_eq!(
            slice
                .node_waypoint_assertors
                .iter()
                .map(|assertor| assertor.spiffe_id.as_str())
                .collect::<Vec<_>>(),
            vec![waypoint_alpha, waypoint_beta],
            "NodeWaypoint assertor inventory must include source-node assertors outside the destination namespace"
        );
        // Issue #4274: the inventory must also carry WHICH identities each
        // assertor fronts, or the data plane would have to fall back to a
        // namespace-blind "trusted peer may assert anything" rule.
        assert_eq!(
            slice
                .node_waypoint_assertors
                .iter()
                .map(|assertor| assertor
                    .asserts
                    .iter()
                    .map(SpiffeId::as_str)
                    .collect::<Vec<_>>())
                .collect::<Vec<_>>(),
            vec![
                vec!["spiffe://test.local/ns/alpha/sa/client"],
                vec![
                    "spiffe://test.local/ns/beta/sa/ratings",
                    "spiffe://test.local/ns/beta/sa/reviews",
                ],
            ],
            "each assertor may assert exactly the workloads it fronts"
        );
    }

    #[test]
    fn from_gateway_config_filters_services_by_namespace() {
        let mesh = MeshConfig {
            services: vec![
                make_service("alpha", "svc-a"),
                make_service("beta", "svc-b"),
            ],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let slice = MeshSlice::from_gateway_config(&config, slice_request("alpha"));
        assert_eq!(slice.services.len(), 1);
        assert_eq!(slice.services[0].name, "svc-a");
    }

    #[test]
    fn from_gateway_config_policy_mesh_wide_included_for_any_namespace() {
        let mesh = MeshConfig {
            mesh_policies: vec![make_policy("global", "alpha", PolicyScope::MeshWide)],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let slice = MeshSlice::from_gateway_config(&config, slice_request("alpha"));
        assert_eq!(slice.mesh_policies.len(), 1);
        assert_eq!(slice.mesh_policies[0].name, "global");
    }

    #[test]
    fn from_gateway_config_policy_mesh_wide_included_when_policy_namespace_differs() {
        let mesh = MeshConfig {
            mesh_policies: vec![make_policy("global", "other-ns", PolicyScope::MeshWide)],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let slice = MeshSlice::from_gateway_config(&config, slice_request("alpha"));
        assert_eq!(slice.mesh_policies.len(), 1);
        assert_eq!(slice.mesh_policies[0].name, "global");
    }

    #[test]
    fn from_gateway_config_policy_namespace_scope_matching() {
        let mesh = MeshConfig {
            mesh_policies: vec![
                make_policy(
                    "ns-match",
                    "alpha",
                    PolicyScope::Namespace {
                        namespace: "alpha".into(),
                    },
                ),
                make_policy(
                    "ns-nomatch",
                    "alpha",
                    PolicyScope::Namespace {
                        namespace: "beta".into(),
                    },
                ),
            ],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let slice = MeshSlice::from_gateway_config(&config, slice_request("alpha"));
        assert_eq!(slice.mesh_policies.len(), 1);
        assert_eq!(slice.mesh_policies[0].name, "ns-match");
    }

    #[test]
    fn from_gateway_config_policy_workload_selector_with_labels() {
        let labels = BTreeMap::from([("app".into(), "web".into()), ("env".into(), "prod".into())]);
        let mesh = MeshConfig {
            mesh_policies: vec![
                make_policy(
                    "match-labels",
                    "alpha",
                    PolicyScope::WorkloadSelector {
                        selector: WorkloadSelector {
                            labels: HashMap::from([("app".into(), "web".into())]),
                            namespace: None,
                        },
                    },
                ),
                make_policy(
                    "nomatch-labels",
                    "alpha",
                    PolicyScope::WorkloadSelector {
                        selector: WorkloadSelector {
                            labels: HashMap::from([("app".into(), "backend".into())]),
                            namespace: None,
                        },
                    },
                ),
            ],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let slice =
            MeshSlice::from_gateway_config(&config, slice_request_with_labels("alpha", labels));
        assert_eq!(slice.mesh_policies.len(), 1);
        assert_eq!(slice.mesh_policies[0].name, "match-labels");
    }

    #[test]
    fn from_gateway_config_policy_workload_selector_empty_labels_matches_all() {
        let mesh = MeshConfig {
            mesh_policies: vec![make_policy(
                "empty-selector",
                "alpha",
                PolicyScope::WorkloadSelector {
                    selector: WorkloadSelector {
                        labels: HashMap::new(),
                        namespace: None,
                    },
                },
            )],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let slice = MeshSlice::from_gateway_config(&config, slice_request("alpha"));
        assert_eq!(slice.mesh_policies.len(), 1);
    }

    #[test]
    fn from_gateway_config_peer_auth_filtered_by_namespace() {
        let mesh = MeshConfig {
            peer_authentications: vec![
                make_peer_auth("pa-alpha", "alpha", None),
                make_peer_auth("pa-beta", "beta", None),
            ],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let slice = MeshSlice::from_gateway_config(&config, slice_request("alpha"));
        assert_eq!(slice.peer_authentications.len(), 1);
        assert_eq!(slice.peer_authentications[0].name, "pa-alpha");
    }

    #[test]
    fn from_gateway_config_peer_auth_with_selector_filters_on_labels() {
        let labels = BTreeMap::from([("tier".into(), "frontend".into())]);
        let mesh = MeshConfig {
            peer_authentications: vec![
                make_peer_auth(
                    "match",
                    "alpha",
                    Some(WorkloadSelector {
                        labels: HashMap::from([("tier".into(), "frontend".into())]),
                        namespace: None,
                    }),
                ),
                make_peer_auth(
                    "nomatch",
                    "alpha",
                    Some(WorkloadSelector {
                        labels: HashMap::from([("tier".into(), "backend".into())]),
                        namespace: None,
                    }),
                ),
            ],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let slice =
            MeshSlice::from_gateway_config(&config, slice_request_with_labels("alpha", labels));
        assert_eq!(slice.peer_authentications.len(), 1);
        assert_eq!(slice.peer_authentications[0].name, "match");
    }

    #[test]
    fn from_gateway_config_peer_auth_no_selector_always_included() {
        let mesh = MeshConfig {
            peer_authentications: vec![make_peer_auth("global-pa", "ns", None)],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let slice = MeshSlice::from_gateway_config(&config, slice_request("ns"));
        assert_eq!(slice.peer_authentications.len(), 1);
    }

    #[test]
    fn from_gateway_config_service_entry_export_to_star() {
        let mesh = MeshConfig {
            service_entries: vec![make_service_entry("se", "infra", vec!["*".into()])],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let slice = MeshSlice::from_gateway_config(&config, slice_request("app"));
        assert_eq!(slice.service_entries.len(), 1);
    }

    #[test]
    fn from_gateway_config_service_entry_export_to_specific_namespace() {
        let mesh = MeshConfig {
            service_entries: vec![
                make_service_entry("se-match", "infra", vec!["app".into()]),
                make_service_entry("se-nomatch", "infra", vec!["other".into()]),
            ],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let slice = MeshSlice::from_gateway_config(&config, slice_request("app"));
        assert_eq!(slice.service_entries.len(), 1);
        assert_eq!(slice.service_entries[0].name, "se-match");
    }

    #[test]
    fn from_gateway_config_service_entry_export_to_dot_means_same_namespace() {
        let mesh = MeshConfig {
            service_entries: vec![
                make_service_entry("se-same", "alpha", vec![".".into()]),
                make_service_entry("se-other", "beta", vec![".".into()]),
            ],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let slice = MeshSlice::from_gateway_config(&config, slice_request("alpha"));
        assert_eq!(slice.service_entries.len(), 1);
        assert_eq!(slice.service_entries[0].name, "se-same");
    }

    #[test]
    fn from_gateway_config_service_entry_empty_export_to_is_namespace_local() {
        let mesh = MeshConfig {
            service_entries: vec![
                make_service_entry("se-local", "alpha", vec![]),
                make_service_entry("se-other", "beta", vec![]),
            ],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let slice = MeshSlice::from_gateway_config(&config, slice_request("alpha"));
        assert_eq!(slice.service_entries.len(), 1);
        assert_eq!(slice.service_entries[0].name, "se-local");
    }

    #[test]
    fn from_gateway_config_request_auth_mesh_wide_included() {
        let mesh = MeshConfig {
            request_authentications: vec![make_request_auth(
                "ra-global",
                "ns",
                PolicyScope::MeshWide,
            )],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let slice = MeshSlice::from_gateway_config(&config, slice_request("ns"));
        assert_eq!(slice.request_authentications.len(), 1);
    }

    #[test]
    fn from_gateway_config_request_auth_namespace_scope() {
        let mesh = MeshConfig {
            request_authentications: vec![
                make_request_auth(
                    "ra-match",
                    "ns",
                    PolicyScope::Namespace {
                        namespace: "alpha".into(),
                    },
                ),
                make_request_auth(
                    "ra-nomatch",
                    "ns",
                    PolicyScope::Namespace {
                        namespace: "beta".into(),
                    },
                ),
            ],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let slice = MeshSlice::from_gateway_config(&config, slice_request("alpha"));
        assert_eq!(slice.request_authentications.len(), 1);
        assert_eq!(slice.request_authentications[0].name, "ra-match");
    }

    #[test]
    fn from_gateway_config_request_auth_workload_selector() {
        let labels = BTreeMap::from([("role".into(), "gateway".into())]);
        let mesh = MeshConfig {
            request_authentications: vec![
                make_request_auth(
                    "ra-selector-match",
                    "ns",
                    PolicyScope::WorkloadSelector {
                        selector: WorkloadSelector {
                            labels: HashMap::from([("role".into(), "gateway".into())]),
                            namespace: None,
                        },
                    },
                ),
                make_request_auth(
                    "ra-selector-nomatch",
                    "ns",
                    PolicyScope::WorkloadSelector {
                        selector: WorkloadSelector {
                            labels: HashMap::from([("role".into(), "worker".into())]),
                            namespace: None,
                        },
                    },
                ),
            ],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let slice =
            MeshSlice::from_gateway_config(&config, slice_request_with_labels("alpha", labels));
        assert_eq!(slice.request_authentications.len(), 1);
        assert_eq!(slice.request_authentications[0].name, "ra-selector-match");
    }

    #[test]
    fn from_gateway_config_telemetry_mesh_wide_included() {
        let mesh = MeshConfig {
            telemetry_resources: vec![make_telemetry("tel", "ns", PolicyScope::MeshWide)],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let slice = MeshSlice::from_gateway_config(&config, slice_request("ns"));
        assert_eq!(slice.telemetry_resources.len(), 1);
    }

    #[test]
    fn from_gateway_config_telemetry_namespace_scope() {
        let mesh = MeshConfig {
            telemetry_resources: vec![
                make_telemetry(
                    "tel-match",
                    "ns",
                    PolicyScope::Namespace {
                        namespace: "alpha".into(),
                    },
                ),
                make_telemetry(
                    "tel-nomatch",
                    "ns",
                    PolicyScope::Namespace {
                        namespace: "beta".into(),
                    },
                ),
            ],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let slice = MeshSlice::from_gateway_config(&config, slice_request("alpha"));
        assert_eq!(slice.telemetry_resources.len(), 1);
        assert_eq!(slice.telemetry_resources[0].name, "tel-match");
    }

    #[test]
    fn from_gateway_config_telemetry_workload_selector() {
        let labels = BTreeMap::from([("team".into(), "platform".into())]);
        let mesh = MeshConfig {
            telemetry_resources: vec![
                make_telemetry(
                    "tel-match",
                    "ns",
                    PolicyScope::WorkloadSelector {
                        selector: WorkloadSelector {
                            labels: HashMap::from([("team".into(), "platform".into())]),
                            namespace: None,
                        },
                    },
                ),
                make_telemetry(
                    "tel-nomatch",
                    "ns",
                    PolicyScope::WorkloadSelector {
                        selector: WorkloadSelector {
                            labels: HashMap::from([("team".into(), "infra".into())]),
                            namespace: None,
                        },
                    },
                ),
            ],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let slice =
            MeshSlice::from_gateway_config(&config, slice_request_with_labels("alpha", labels));
        assert_eq!(slice.telemetry_resources.len(), 1);
        assert_eq!(slice.telemetry_resources[0].name, "tel-match");
    }

    #[test]
    fn inferred_labels_keep_candidate_matching_selector_resources_as_superset() {
        let workload_a = make_workload(
            "alpha",
            "shared",
            HashMap::from([
                ("app".into(), "shared".into()),
                ("role".into(), "api".into()),
            ]),
        );
        let workload_b = make_workload(
            "alpha",
            "shared",
            HashMap::from([
                ("app".into(), "shared".into()),
                ("role".into(), "worker".into()),
            ]),
        );
        let workload_spiffe_id = workload_a.spiffe_id.to_string();
        let role_api_selector = WorkloadSelector {
            labels: HashMap::from([("role".into(), "api".into())]),
            namespace: Some("alpha".into()),
        };
        let mesh = MeshConfig {
            workloads: vec![workload_a, workload_b],
            peer_authentications: vec![
                make_peer_auth("pa-alpha", "alpha", None),
                make_peer_auth("pa-role-api", "alpha", Some(role_api_selector.clone())),
            ],
            request_authentications: vec![
                make_request_auth(
                    "ra-alpha",
                    "alpha",
                    PolicyScope::Namespace {
                        namespace: "alpha".into(),
                    },
                ),
                make_request_auth(
                    "ra-role-api",
                    "alpha",
                    PolicyScope::WorkloadSelector {
                        selector: role_api_selector.clone(),
                    },
                ),
            ],
            telemetry_resources: vec![
                make_telemetry(
                    "tel-alpha",
                    "alpha",
                    PolicyScope::Namespace {
                        namespace: "alpha".into(),
                    },
                ),
                make_telemetry(
                    "tel-role-api",
                    "alpha",
                    PolicyScope::WorkloadSelector {
                        selector: role_api_selector,
                    },
                ),
            ],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let mut request = slice_request("alpha");
        request.workload_spiffe_id = Some(workload_spiffe_id);

        let slice = MeshSlice::from_gateway_config(&config, request);

        assert_eq!(
            slice.labels,
            BTreeMap::from([("app".into(), "shared".into())]),
            "only labels common to every matching workload should be authoritative for slice.labels"
        );
        assert!(
            slice.labels_ambiguous,
            "labels inferred from >1 shared-SPIFFE candidate must be marked ambiguous so the xDS \
             DP re-filters the candidate-any superset against its own labels"
        );
        // Candidate-any superset: the `role=api` selector resources match the
        // `api` candidate workload, so they are kept for the per-pod NodeWaypoint
        // and xDS DP-local-label consumers to re-filter — even though
        // slice.labels carries only the shared intersection. Narrowing them out
        // here would fail open for those consumers (codex P1s).
        assert_eq!(slice.peer_authentications.len(), 2);
        assert!(
            slice
                .peer_authentications
                .iter()
                .any(|p| p.name == "pa-role-api"),
            "candidate-matching selector PeerAuthentication kept as superset"
        );
        assert_eq!(slice.request_authentications.len(), 2);
        assert!(
            slice
                .request_authentications
                .iter()
                .any(|r| r.name == "ra-role-api"),
            "candidate-matching selector RequestAuthentication kept as superset"
        );
        assert_eq!(slice.telemetry_resources.len(), 2);
        assert!(
            slice
                .telemetry_resources
                .iter()
                .any(|t| t.name == "tel-role-api"),
            "candidate-matching selector Telemetry kept as superset"
        );
    }

    #[test]
    fn from_gateway_config_trust_bundles_and_multi_cluster_propagated() {
        let mut multi_cluster = make_multi_cluster();
        multi_cluster.east_west_gateways = vec![
            EastWestGateway {
                name: "gw-ns".into(),
                namespace: "ns".into(),
                host: "eastwest-ns.svc.cluster.local".into(),
                port: 15443,
                sni_hosts: vec!["*.ns.svc.cluster.local".into()],
                trust_domain: Some(td()),
                network: Some("network-ns".into()),
            },
            EastWestGateway {
                name: "gw-other".into(),
                namespace: "other".into(),
                host: "eastwest-other.svc.cluster.local".into(),
                port: 15443,
                sni_hosts: vec!["*.other.svc.cluster.local".into()],
                trust_domain: Some(td()),
                network: Some("network-other".into()),
            },
        ];

        let mesh = MeshConfig {
            trust_bundles: Some(make_trust_bundle_set()),
            multi_cluster: Some(multi_cluster),
            outbound_traffic_policy: None,
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let slice = MeshSlice::from_gateway_config(&config, slice_request("ns"));
        assert!(slice.trust_bundles.is_some());
        assert!(slice.multi_cluster.is_some());
        assert_eq!(
            slice.multi_cluster.as_ref().unwrap().local_cluster,
            Some("cluster-a".into())
        );
        assert_eq!(
            slice
                .multi_cluster
                .as_ref()
                .unwrap()
                .east_west_gateways
                .iter()
                .map(|gateway| gateway.namespace.as_str())
                .collect::<Vec<_>>(),
            vec!["ns"]
        );
    }

    #[test]
    fn from_gateway_config_version_set_from_loaded_at() {
        let config = config_with_mesh(MeshConfig::default());
        let slice = MeshSlice::from_gateway_config(&config, slice_request("ns"));
        assert_eq!(slice.version, config.loaded_at.to_rfc3339());
    }

    #[test]
    fn from_gateway_config_multiple_namespaces_only_requested_included() {
        let mesh = MeshConfig {
            workloads: vec![
                make_workload("ns-a", "svc-1", HashMap::new()),
                make_workload("ns-b", "svc-2", HashMap::new()),
                make_workload("ns-c", "svc-3", HashMap::new()),
            ],
            services: vec![
                make_service("ns-a", "svc-1"),
                make_service("ns-b", "svc-2"),
                make_service("ns-c", "svc-3"),
            ],
            peer_authentications: vec![
                make_peer_auth("pa-a", "ns-a", None),
                make_peer_auth("pa-b", "ns-b", None),
            ],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let slice = MeshSlice::from_gateway_config(&config, slice_request("ns-b"));
        assert_eq!(slice.workloads.len(), 1);
        assert_eq!(slice.workloads[0].namespace, "ns-b");
        assert_eq!(slice.services.len(), 1);
        assert_eq!(slice.services[0].namespace, "ns-b");
        assert_eq!(slice.peer_authentications.len(), 1);
        assert_eq!(slice.peer_authentications[0].name, "pa-b");
    }

    #[test]
    fn from_gateway_config_spiffe_id_resolves_workload_labels() {
        let td = td();
        let spiffe_id = SpiffeId::from_parts(&td, "ns/alpha/sa/web").unwrap();
        let workload_labels = HashMap::from([
            ("app".into(), "web".into()),
            ("tier".into(), "frontend".into()),
        ]);
        let mesh = MeshConfig {
            workloads: vec![make_workload("alpha", "web", workload_labels)],
            mesh_policies: vec![make_policy(
                "selector-policy",
                "alpha",
                PolicyScope::WorkloadSelector {
                    selector: WorkloadSelector {
                        labels: HashMap::from([("app".into(), "web".into())]),
                        namespace: None,
                    },
                },
            )],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        // Request has no labels but carries SPIFFE ID matching the workload.
        let request = MeshSliceRequest {
            node_id: "node-1".into(),
            namespace: "alpha".into(),
            workload_spiffe_id: Some(spiffe_id.to_string()),
            labels: BTreeMap::new(),
            cluster_domain: DEFAULT_CLUSTER_DOMAIN.to_string(),
            enforce_sidecar_egress: false,
            sidecar_egress_dry_run: false,
            enforce_sidecar_identity_narrowing: false,
            waypoint_name: None,
            ambient_udp_source_scoping: false,
            node_waypoint_capture_scoping: false,
            sidecar_http_routes: false,
            service_waypoint_http_routes: false,
            service_waypoint_l7_termination: false,
            egress_admitted_workload_import: false,
        };
        let slice = MeshSlice::from_gateway_config(&config, request);
        // The slice should inherit labels from the matched workload.
        assert_eq!(slice.labels.get("app"), Some(&"web".to_string()));
        assert_eq!(slice.labels.get("tier"), Some(&"frontend".to_string()));
        // A single matching workload is unambiguous: its labels are
        // authoritative, so the xDS DP keeps trusting the carrier.
        assert!(
            !slice.labels_ambiguous,
            "single-candidate inherited labels are authoritative, not ambiguous"
        );
        // The workload-selector policy should match via inherited labels.
        assert_eq!(slice.mesh_policies.len(), 1);
        assert_eq!(slice.mesh_policies[0].name, "selector-policy");
    }

    #[test]
    fn from_gateway_config_includes_selector_policies_for_ambiguous_spiffe_id() {
        let td = td();
        let spiffe_id = SpiffeId::from_parts(&td, "ns/alpha/sa/shared").unwrap();
        let mut web = make_workload(
            "alpha",
            "web",
            HashMap::from([("app".into(), "web".into())]),
        );
        let mut api = make_workload(
            "alpha",
            "api",
            HashMap::from([("app".into(), "api".into())]),
        );
        web.spiffe_id = spiffe_id.clone();
        api.spiffe_id = spiffe_id.clone();
        let mesh = MeshConfig {
            workloads: vec![web, api],
            mesh_policies: vec![make_policy(
                "web-selector-policy",
                "alpha",
                PolicyScope::WorkloadSelector {
                    selector: WorkloadSelector {
                        labels: HashMap::from([("app".into(), "web".into())]),
                        namespace: None,
                    },
                },
            )],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let request = MeshSliceRequest {
            node_id: "node-1".into(),
            namespace: "alpha".into(),
            workload_spiffe_id: Some(spiffe_id.to_string()),
            labels: BTreeMap::new(),
            cluster_domain: DEFAULT_CLUSTER_DOMAIN.to_string(),
            enforce_sidecar_egress: false,
            sidecar_egress_dry_run: false,
            enforce_sidecar_identity_narrowing: false,
            waypoint_name: None,
            ambient_udp_source_scoping: false,
            node_waypoint_capture_scoping: false,
            sidecar_http_routes: false,
            service_waypoint_http_routes: false,
            service_waypoint_l7_termination: false,
            egress_admitted_workload_import: false,
        };

        let slice = MeshSlice::from_gateway_config(&config, request);

        assert!(slice.labels.is_empty());
        assert!(
            slice.labels_ambiguous,
            "an empty intersection across >1 shared-SPIFFE candidates is still ambiguous"
        );
        assert_eq!(
            slice.mesh_policies.len(),
            1,
            "a selector policy matching any shared-SPIFFE candidate is kept (superset) for per-pod / DP-local re-filtering even when the label intersection is empty"
        );
        assert_eq!(slice.mesh_policies[0].name, "web-selector-policy");
    }

    #[test]
    fn from_gateway_config_inherits_common_labels_from_replicated_spiffe_id() {
        let td = td();
        let spiffe_id = SpiffeId::from_parts(&td, "ns/alpha/sa/shared").unwrap();
        let mut replica_a = make_workload(
            "alpha",
            "web",
            HashMap::from([
                ("app".into(), "web".into()),
                ("version".into(), "v1".into()),
                ("pod-template-hash".into(), "aaa".into()),
            ]),
        );
        let mut replica_b = make_workload(
            "alpha",
            "web",
            HashMap::from([
                ("app".into(), "web".into()),
                ("version".into(), "v1".into()),
                ("pod-template-hash".into(), "bbb".into()),
            ]),
        );
        replica_a.spiffe_id = spiffe_id.clone();
        replica_b.spiffe_id = spiffe_id.clone();
        let mesh = MeshConfig {
            workloads: vec![replica_a, replica_b],
            mesh_policies: vec![
                make_policy(
                    "common-selector-policy",
                    "alpha",
                    PolicyScope::WorkloadSelector {
                        selector: WorkloadSelector {
                            labels: HashMap::from([
                                ("app".into(), "web".into()),
                                ("version".into(), "v1".into()),
                            ]),
                            namespace: None,
                        },
                    },
                ),
                make_policy(
                    "replica-specific-policy",
                    "alpha",
                    PolicyScope::WorkloadSelector {
                        selector: WorkloadSelector {
                            labels: HashMap::from([("pod-template-hash".into(), "aaa".into())]),
                            namespace: None,
                        },
                    },
                ),
            ],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let request = MeshSliceRequest {
            node_id: "node-1".into(),
            namespace: "alpha".into(),
            workload_spiffe_id: Some(spiffe_id.to_string()),
            labels: BTreeMap::new(),
            cluster_domain: DEFAULT_CLUSTER_DOMAIN.to_string(),
            enforce_sidecar_egress: false,
            sidecar_egress_dry_run: false,
            enforce_sidecar_identity_narrowing: false,
            waypoint_name: None,
            ambient_udp_source_scoping: false,
            node_waypoint_capture_scoping: false,
            sidecar_http_routes: false,
            service_waypoint_http_routes: false,
            service_waypoint_l7_termination: false,
            egress_admitted_workload_import: false,
        };

        let slice = MeshSlice::from_gateway_config(&config, request);

        assert_eq!(slice.labels.get("app"), Some(&"web".to_string()));
        assert_eq!(slice.labels.get("version"), Some(&"v1".to_string()));
        assert!(!slice.labels.contains_key("pod-template-hash"));
        // slice.labels carries only the common intersection, but BOTH selector
        // policies are kept (candidate-any superset): the per-pod / DP-local
        // consumers re-filter, so a replica-specific policy must survive for the
        // replica it targets rather than being dropped CP-side (codex P1).
        assert_eq!(slice.mesh_policies.len(), 2);
        assert!(
            slice
                .mesh_policies
                .iter()
                .any(|policy| policy.name == "common-selector-policy")
        );
        assert!(
            slice
                .mesh_policies
                .iter()
                .any(|policy| policy.name == "replica-specific-policy"),
            "candidate-matching selector policy kept as superset for per-pod / DP-local re-filtering"
        );
    }

    #[test]
    fn from_gateway_config_identical_replica_labels_are_not_ambiguous() {
        // The common replica/endpoints case: several `Workload` records share a
        // SPIFFE id with IDENTICAL label maps. The intersection equals each set,
        // so the inferred labels are authoritative — the marker must stay false.
        // If it were set, the xDS DP would prefer its own (possibly stale or
        // partial) FERRUM_MESH_WORKLOAD_LABELS over the CP's correct labels and
        // could drop selector-scoped DENY/PeerAuth/JWT rules (Codex P2).
        let td = td();
        let spiffe_id = SpiffeId::from_parts(&td, "ns/alpha/sa/shared").unwrap();
        let labels = HashMap::from([
            ("app".into(), "web".into()),
            ("version".into(), "v1".into()),
        ]);
        let mut replica_a = make_workload("alpha", "web", labels.clone());
        let mut replica_b = make_workload("alpha", "web", labels.clone());
        let mut replica_c = make_workload("alpha", "web", labels);
        replica_a.spiffe_id = spiffe_id.clone();
        replica_b.spiffe_id = spiffe_id.clone();
        replica_c.spiffe_id = spiffe_id.clone();
        let mesh = MeshConfig {
            workloads: vec![replica_a, replica_b, replica_c],
            mesh_policies: vec![make_policy(
                "app-selector-policy",
                "alpha",
                PolicyScope::WorkloadSelector {
                    selector: WorkloadSelector {
                        labels: HashMap::from([("app".into(), "web".into())]),
                        namespace: None,
                    },
                },
            )],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let request = MeshSliceRequest {
            node_id: "node-1".into(),
            namespace: "alpha".into(),
            workload_spiffe_id: Some(spiffe_id.to_string()),
            labels: BTreeMap::new(),
            cluster_domain: DEFAULT_CLUSTER_DOMAIN.to_string(),
            enforce_sidecar_egress: false,
            sidecar_egress_dry_run: false,
            enforce_sidecar_identity_narrowing: false,
            waypoint_name: None,
            ambient_udp_source_scoping: false,
            node_waypoint_capture_scoping: false,
            sidecar_http_routes: false,
            service_waypoint_http_routes: false,
            service_waypoint_l7_termination: false,
            egress_admitted_workload_import: false,
        };

        let slice = MeshSlice::from_gateway_config(&config, request);

        assert_eq!(slice.labels.get("app"), Some(&"web".to_string()));
        assert_eq!(slice.labels.get("version"), Some(&"v1".to_string()));
        assert!(
            !slice.labels_ambiguous,
            "identical replica labels intersect to the full authoritative set; not ambiguous"
        );
        assert_eq!(slice.mesh_policies.len(), 1);
        assert_eq!(slice.mesh_policies[0].name, "app-selector-policy");
    }

    #[test]
    fn from_gateway_config_explicit_labels_override_workload_labels() {
        let td = td();
        let spiffe_id = SpiffeId::from_parts(&td, "ns/alpha/sa/web").unwrap();
        let workload_labels = HashMap::from([("app".into(), "web".into())]);
        let mesh = MeshConfig {
            workloads: vec![make_workload("alpha", "web", workload_labels)],
            mesh_policies: vec![make_policy(
                "explicit-labels-policy",
                "alpha",
                PolicyScope::WorkloadSelector {
                    selector: WorkloadSelector {
                        labels: HashMap::from([("custom".into(), "value".into())]),
                        namespace: None,
                    },
                },
            )],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        // Request carries explicit labels that differ from the workload's.
        let request = MeshSliceRequest {
            node_id: "node-1".into(),
            namespace: "alpha".into(),
            workload_spiffe_id: Some(spiffe_id.to_string()),
            labels: BTreeMap::from([("custom".into(), "value".into())]),
            cluster_domain: DEFAULT_CLUSTER_DOMAIN.to_string(),
            enforce_sidecar_egress: false,
            sidecar_egress_dry_run: false,
            enforce_sidecar_identity_narrowing: false,
            waypoint_name: None,
            ambient_udp_source_scoping: false,
            node_waypoint_capture_scoping: false,
            sidecar_http_routes: false,
            service_waypoint_http_routes: false,
            service_waypoint_l7_termination: false,
            egress_admitted_workload_import: false,
        };
        let slice = MeshSlice::from_gateway_config(&config, request);
        // Explicit labels should be used, not the workload's labels.
        assert_eq!(slice.labels.get("custom"), Some(&"value".to_string()));
        assert!(!slice.labels.contains_key("app"));
        assert_eq!(slice.mesh_policies.len(), 1);
    }

    // ── MeshSliceRequest helper tests ───────────────────────────────────

    #[test]
    fn mesh_slice_request_from_native_with_empty_spiffe_id() {
        let req = MeshSliceRequest::from_native(
            "node".into(),
            "ns".into(),
            String::new(),
            HashMap::new(),
        );
        assert!(req.workload_spiffe_id.is_none());
    }

    #[test]
    fn mesh_slice_request_from_native_with_nonempty_spiffe_id() {
        let req = MeshSliceRequest::from_native(
            "node".into(),
            "ns".into(),
            "spiffe://td/ns/foo/sa/bar".into(),
            HashMap::from([("k".into(), "v".into())]),
        );
        assert_eq!(
            req.workload_spiffe_id,
            Some("spiffe://td/ns/foo/sa/bar".into())
        );
        assert_eq!(req.labels.get("k"), Some(&"v".to_string()));
    }

    #[test]
    fn mesh_slice_request_from_xds_node_with_spiffe_prefix() {
        let req = MeshSliceRequest::from_xds_node("spiffe://td/ns/foo/sa/bar".into(), "ns".into());
        assert_eq!(
            req.workload_spiffe_id,
            Some("spiffe://td/ns/foo/sa/bar".into())
        );
    }

    #[test]
    fn mesh_slice_request_from_xds_node_without_spiffe_prefix() {
        let req = MeshSliceRequest::from_xds_node("my-node-id".into(), "ns".into());
        assert!(req.workload_spiffe_id.is_none());
        assert!(req.labels.is_empty());
    }

    // ── Private helper tests ────────────────────────────────────────────

    #[test]
    fn non_empty_returns_none_for_empty_string() {
        assert_eq!(non_empty(String::new()), None);
    }

    #[test]
    fn non_empty_returns_some_for_nonempty_string() {
        assert_eq!(non_empty("hello".into()), Some("hello".into()));
    }

    #[test]
    fn labels_to_btree_preserves_all_entries() {
        let hm = HashMap::from([("a".into(), "1".into()), ("b".into(), "2".into())]);
        let bt = labels_to_btree(&hm);
        assert_eq!(bt.len(), 2);
        assert_eq!(bt.get("a"), Some(&"1".to_string()));
        assert_eq!(bt.get("b"), Some(&"2".to_string()));
    }

    #[test]
    fn labels_to_btree_empty_map() {
        let bt = labels_to_btree(&HashMap::new());
        assert!(bt.is_empty());
    }

    // ── DestinationRule slice filtering ──────────────────────────────────

    #[test]
    fn from_gateway_config_filters_destination_rules_by_namespace() {
        use crate::modes::mesh::config::MeshDestinationRule;

        let mesh = MeshConfig {
            destination_rules: vec![
                MeshDestinationRule {
                    name: "in-ns".into(),
                    namespace: "ns".into(),
                    host: "reviews.ns.svc.cluster.local".into(),
                    traffic_policy: None,
                    port_level_settings: HashMap::new(),
                    subsets: Vec::new(),
                    export_to: vec!["*".to_string()],
                },
                MeshDestinationRule {
                    name: "other-ns".into(),
                    namespace: "other".into(),
                    host: "reviews.other.svc.cluster.local".into(),
                    traffic_policy: None,
                    port_level_settings: HashMap::new(),
                    subsets: Vec::new(),
                    export_to: vec!["*".to_string()],
                },
            ],
            ..MeshConfig::default()
        };
        let cfg = config_with_mesh(mesh);
        let slice = MeshSlice::from_gateway_config(&cfg, slice_request("ns"));

        assert_eq!(slice.destination_rules.len(), 1);
        assert_eq!(slice.destination_rules[0].namespace, "ns");
        assert_eq!(slice.destination_rules[0].name, "in-ns");
    }

    /// The ambiguity warn-dedup must survive the fact that
    /// `admit_destination_rules` runs once per SUBSCRIBER, not once per
    /// namespace.
    ///
    /// Two workloads in one namespace whose Sidecar scopes admit different rule
    /// sets legitimately report different counts, and every config generation
    /// rebuilds both slices (plus an egress-scope snapshot per subscriber). A
    /// last-seen-value slot flips 1 → 2 → 1 on every build and calls each flip a
    /// "change", which is exactly the per-reload × per-DP spam the dedup exists
    /// to prevent. Set semantics reports each count once and then stays quiet.
    ///
    /// This is private, process-global state reachable only from inside the
    /// module, and the namespaces are unique to this test so a parallel test
    /// sharing the static cannot perturb it.
    #[test]
    fn ambiguity_warn_dedup_is_quiet_when_subscribers_alternate_counts() {
        let ns = "dedup-alternating-counts-ns";
        assert!(
            record_destination_rule_ambiguity(ns, 1),
            "the first count for a namespace is new"
        );
        assert!(
            record_destination_rule_ambiguity(ns, 2),
            "a second subscriber's different count is also new"
        );
        for generation in 0..4 {
            assert!(
                !record_destination_rule_ambiguity(ns, 1),
                "generation {generation}: this count was already reported"
            );
            assert!(
                !record_destination_rule_ambiguity(ns, 2),
                "generation {generation}: so was this one"
            );
        }
        assert!(
            record_destination_rule_ambiguity(ns, 3),
            "a genuinely new count is still reported"
        );

        let other = "dedup-alternating-counts-other-ns";
        assert!(
            record_destination_rule_ambiguity(other, 1),
            "counts are tracked per namespace, not globally"
        );
    }

    /// Retention per namespace is capped, and a namespace past the cap keeps
    /// reporting rather than growing the map without bound.
    #[test]
    fn ambiguity_warn_dedup_growth_is_bounded_per_namespace() {
        let ns = "dedup-bounded-growth-ns";
        for count in 1..=DESTINATION_RULE_AMBIGUITY_COUNTS_PER_NAMESPACE {
            assert!(
                record_destination_rule_ambiguity(ns, count),
                "count {count} is new and is retained"
            );
        }
        let past_cap = DESTINATION_RULE_AMBIGUITY_COUNTS_PER_NAMESPACE + 1;
        assert!(
            record_destination_rule_ambiguity(ns, past_cap),
            "past the cap the dedup fails toward visibility"
        );
        assert!(
            record_destination_rule_ambiguity(ns, past_cap),
            "and it stays that way rather than retaining the new count"
        );
        assert!(
            !record_destination_rule_ambiguity(ns, 1),
            "already-retained counts are still deduped"
        );
    }

    /// The KEY axis is bounded too. The map is keyed by the SUBSCRIBER's
    /// namespace, so without a global budget a churning or hostile fleet of
    /// subscriber namespaces grows this process-global map forever.
    ///
    /// Asserted against a LOCAL map through the budget-enforcing helper: the
    /// process-global slot is never reset, so a global-state test could neither
    /// start from an empty map nor prove a total size.
    #[test]
    fn ambiguity_warn_dedup_growth_is_globally_bounded() {
        let mut reported: HashMap<String, HashSet<usize>> = HashMap::new();

        // Steady-state dedup survives inside the budget.
        assert!(record_destination_rule_ambiguity_in(&mut reported, "a", 1));
        assert!(!record_destination_rule_ambiguity_in(&mut reported, "a", 1));

        // Far more distinct namespaces than the budget, each with far more
        // distinct counts than the per-namespace cap.
        for ns in 0..(DESTINATION_RULE_AMBIGUITY_NAMESPACE_BUDGET * 8) {
            let key = format!("ns-{ns}");
            for count in 0..(DESTINATION_RULE_AMBIGUITY_COUNTS_PER_NAMESPACE * 2) {
                record_destination_rule_ambiguity_in(&mut reported, &key, count);
            }
        }

        assert_eq!(
            reported.len(),
            DESTINATION_RULE_AMBIGUITY_NAMESPACE_BUDGET,
            "the namespace key axis is capped"
        );
        assert!(
            reported
                .values()
                .all(|counts| counts.len() <= DESTINATION_RULE_AMBIGUITY_COUNTS_PER_NAMESPACE),
            "the per-namespace count axis stays capped as well"
        );

        // Saturated: an unseen namespace takes no key and fails toward
        // visibility rather than going silent.
        let before = reported.len();
        assert!(record_destination_rule_ambiguity_in(
            &mut reported,
            "late",
            7
        ));
        assert!(record_destination_rule_ambiguity_in(
            &mut reported,
            "late",
            7
        ));
        assert_eq!(reported.len(), before, "and it retains no new key");

        // A namespace admitted before saturation keeps its steady-state dedup.
        assert!(!record_destination_rule_ambiguity_in(&mut reported, "a", 1));
    }

    /// A key-count budget is not a byte budget when the key comes from a
    /// native/xDS subscriber. Oversized namespace strings must never be
    /// retained in the process-global dedup map; repeated observations keep
    /// reporting rather than colliding through hashing or truncation.
    #[test]
    fn ambiguity_warn_dedup_does_not_retain_oversized_namespace_keys() {
        let mut reported: HashMap<String, HashSet<usize>> = HashMap::new();
        let oversized = "n".repeat(DESTINATION_RULE_AMBIGUITY_NAMESPACE_KEY_MAX_BYTES + 1);

        assert!(record_destination_rule_ambiguity_in(
            &mut reported,
            &oversized,
            1
        ));
        assert!(record_destination_rule_ambiguity_in(
            &mut reported,
            &oversized,
            1
        ));
        assert!(
            reported.is_empty(),
            "an oversized subscriber namespace must consume no retained key bytes"
        );
    }

    fn pa(
        name: &str,
        namespace: &str,
        selector: Option<WorkloadSelector>,
        mode: MtlsMode,
        port_overrides: HashMap<u16, MtlsMode>,
    ) -> PeerAuthentication {
        PeerAuthentication {
            name: name.to_string(),
            namespace: namespace.to_string(),
            scope: peer_auth_test_scope(namespace, selector),
            mtls_mode: mode,
            port_overrides,
        }
    }

    fn pa_with_scope(
        name: &str,
        namespace: &str,
        scope: PolicyScope,
        mode: MtlsMode,
    ) -> PeerAuthentication {
        PeerAuthentication {
            name: name.to_string(),
            namespace: namespace.to_string(),
            scope,
            mtls_mode: mode,
            port_overrides: HashMap::new(),
        }
    }

    // ── MeshProxyConfig slice/resolution tests ──────────────────────────

    fn make_proxy_config(
        name: &str,
        namespace: &str,
        selector_labels: HashMap<String, String>,
        tracing_sampling: Option<f64>,
    ) -> MeshProxyConfig {
        let scope = if selector_labels.is_empty() {
            PolicyScope::Namespace {
                namespace: namespace.into(),
            }
        } else {
            PolicyScope::WorkloadSelector {
                selector: WorkloadSelector {
                    labels: selector_labels,
                    namespace: Some(namespace.into()),
                },
            }
        };
        MeshProxyConfig {
            name: name.into(),
            namespace: namespace.into(),
            scope,
            concurrency: None,
            image: None,
            environment: HashMap::new(),
            tracing_sampling,
        }
    }

    fn make_mesh_wide_proxy_config(
        name: &str,
        namespace: &str,
        tracing_sampling: Option<f64>,
    ) -> MeshProxyConfig {
        MeshProxyConfig {
            name: name.into(),
            namespace: namespace.into(),
            scope: PolicyScope::MeshWide,
            concurrency: None,
            image: None,
            environment: HashMap::new(),
            tracing_sampling,
        }
    }

    fn make_mesh_wide_selector_proxy_config(
        name: &str,
        namespace: &str,
        labels: HashMap<String, String>,
        tracing_sampling: Option<f64>,
    ) -> MeshProxyConfig {
        MeshProxyConfig {
            name: name.into(),
            namespace: namespace.into(),
            scope: PolicyScope::WorkloadSelector {
                selector: WorkloadSelector {
                    labels,
                    namespace: None,
                },
            },
            concurrency: None,
            image: None,
            environment: HashMap::new(),
            tracing_sampling,
        }
    }

    #[test]
    fn no_peer_auth_defaults_to_permissive() {
        let mode =
            resolve_effective_mtls_mode(&[], "default", &HashMap::<String, String>::new(), 8080);
        assert_eq!(mode, MtlsMode::Permissive);
    }

    #[test]
    fn same_tier_peer_auth_resolves_fail_secure_to_more_restrictive_mode() {
        // Two namespace-tier PeerAuthentications match the same workload with
        // conflicting modes. The tie resolves FAIL-SECURE to the more-
        // restrictive mode (Strict > Permissive > Disable), independent of slice
        // iteration order and of the policies' names, so the inbound mTLS
        // posture can neither flap across pods/reconciles nor be downgraded by a
        // low-sorting policy name.
        let strict = pa(
            "zz-strict",
            "default",
            None,
            MtlsMode::Strict,
            HashMap::new(),
        );
        let permissive = pa(
            "aa-permissive",
            "default",
            None,
            MtlsMode::Permissive,
            HashMap::new(),
        );
        let labels = HashMap::<String, String>::new();

        // `aa-permissive` sorts before `zz-strict`, so a name tiebreak would
        // have picked Permissive; fail-secure must still pick Strict.
        let forward = vec![permissive.clone(), strict.clone()];
        assert_eq!(
            resolve_effective_mtls_mode(&forward, "default", &labels, 8080),
            MtlsMode::Strict,
            "the more-restrictive mode must win regardless of policy name order"
        );

        let reversed = vec![strict, permissive];
        assert_eq!(
            resolve_effective_mtls_mode(&reversed, "default", &labels, 8080),
            MtlsMode::Strict,
            "reversed slice order must resolve to the same fail-secure winner"
        );
    }

    #[test]
    fn same_tier_peer_auth_prefers_more_restrictive_mode_over_namespace_order() {
        // Mesh-wide policies from different namespaces both apply. The tie is
        // decided by mode, not by namespace string: Strict wins even though its
        // namespace sorts AFTER the conflicting Permissive policy's namespace.
        // This is what makes a customized root namespace that sorts after tenant
        // namespaces safe — namespace order can no longer downgrade mTLS.
        let strict = pa_with_scope(
            "mesh-default",
            "zzz-root",
            PolicyScope::MeshWide,
            MtlsMode::Strict,
        );
        let permissive = pa_with_scope(
            "mesh-default",
            "aaa-root",
            PolicyScope::MeshWide,
            MtlsMode::Permissive,
        );
        let labels = HashMap::<String, String>::new();

        let forward = vec![permissive.clone(), strict.clone()];
        assert_eq!(
            resolve_effective_mtls_mode(&forward, "default", &labels, 8080),
            MtlsMode::Strict,
            "Strict must win even though zzz-root sorts after aaa-root"
        );

        let reversed = vec![strict, permissive];
        assert_eq!(
            resolve_effective_mtls_mode(&reversed, "default", &labels, 8080),
            MtlsMode::Strict,
            "reversed slice order must resolve to the same winner"
        );
    }

    #[test]
    fn same_tier_peer_auth_equal_modes_resolve_deterministically() {
        // When two same-tier policies carry the SAME effective mode, the result
        // is identical regardless of slice order: only the mode is returned,
        // so equal-mode ties need no further ordering.
        let a = pa_with_scope(
            "zz-policy",
            "aaa-root",
            PolicyScope::MeshWide,
            MtlsMode::Permissive,
        );
        let b = pa_with_scope(
            "aa-policy",
            "zzz-root",
            PolicyScope::MeshWide,
            MtlsMode::Permissive,
        );
        let labels = HashMap::<String, String>::new();

        let forward = vec![a.clone(), b.clone()];
        assert_eq!(
            resolve_effective_mtls_mode(&forward, "default", &labels, 8080),
            MtlsMode::Permissive,
            "equal-mode same-tier policies resolve to that mode"
        );

        let reversed = vec![b, a];
        assert_eq!(
            resolve_effective_mtls_mode(&reversed, "default", &labels, 8080),
            MtlsMode::Permissive,
            "reversed slice order resolves to the same mode"
        );
    }

    #[test]
    fn single_namespace_scoped_policy() {
        let policies = vec![pa(
            "ns-strict",
            "default",
            None,
            MtlsMode::Strict,
            HashMap::new(),
        )];
        let mode = resolve_effective_mtls_mode(
            &policies,
            "default",
            &HashMap::<String, String>::new(),
            8080,
        );
        assert_eq!(mode, MtlsMode::Strict);
    }

    #[test]
    fn workload_selector_beats_namespace_scope() {
        let policies = vec![
            pa(
                "ns-strict",
                "default",
                None,
                MtlsMode::Strict,
                HashMap::new(),
            ),
            pa(
                "wl-permissive",
                "default",
                Some(WorkloadSelector {
                    labels: HashMap::from([("app".into(), "web".into())]),
                    namespace: None,
                }),
                MtlsMode::Permissive,
                HashMap::new(),
            ),
        ];
        let labels = HashMap::from([("app".to_string(), "web".to_string())]);
        let mode = resolve_effective_mtls_mode(&policies, "default", &labels, 8080);
        assert_eq!(mode, MtlsMode::Permissive);
    }

    #[test]
    fn namespace_scope_beats_mesh_wide_when_both_selector_none() {
        let policies = vec![
            pa_with_scope(
                "mesh-wide",
                "istio-system",
                PolicyScope::MeshWide,
                MtlsMode::Disable,
            ),
            pa_with_scope(
                "ns-strict",
                "default",
                PolicyScope::Namespace {
                    namespace: "default".to_string(),
                },
                MtlsMode::Strict,
            ),
        ];
        let mode = resolve_effective_mtls_mode(
            &policies,
            "default",
            &HashMap::<String, String>::new(),
            8080,
        );
        assert_eq!(mode, MtlsMode::Strict);
    }

    #[test]
    fn mesh_slice_carries_mesh_wide_peer_auth_to_workload_namespace() {
        let mut config = GatewayConfig {
            mesh: Some(Box::new(MeshConfig {
                peer_authentications: vec![pa_with_scope(
                    "mesh-strict",
                    "istio-system",
                    PolicyScope::MeshWide,
                    MtlsMode::Strict,
                )],
                ..MeshConfig::default()
            })),
            ..GatewayConfig::default()
        };
        config.loaded_at = crate::time_compat::UtcTimestamp::now();

        let slice = MeshSlice::from_gateway_config(
            &config,
            MeshSliceRequest {
                node_id: "node-a".to_string(),
                namespace: "default".to_string(),
                workload_spiffe_id: None,
                labels: BTreeMap::new(),
                cluster_domain: DEFAULT_CLUSTER_DOMAIN.to_string(),
                enforce_sidecar_egress: false,
                sidecar_egress_dry_run: false,
                enforce_sidecar_identity_narrowing: false,
                waypoint_name: None,
                ambient_udp_source_scoping: false,
                node_waypoint_capture_scoping: false,
                sidecar_http_routes: false,
                service_waypoint_http_routes: false,
                service_waypoint_l7_termination: false,
                egress_admitted_workload_import: false,
            },
        );

        assert_eq!(slice.peer_authentications.len(), 1);
        assert_eq!(slice.resolve_effective_mtls_mode(8080), MtlsMode::Strict);
    }

    #[test]
    fn port_override_within_winning_policy() {
        let policies = vec![pa(
            "ns-strict",
            "default",
            Some(WorkloadSelector {
                labels: HashMap::from([("app".into(), "api".into())]),
                namespace: None,
            }),
            MtlsMode::Strict,
            HashMap::from([(8080, MtlsMode::Disable)]),
        )];
        let labels = HashMap::from([("app".to_string(), "api".to_string())]);
        // Port 8080 has an override to Disable.
        let mode = resolve_effective_mtls_mode(&policies, "default", &labels, 8080);
        assert_eq!(mode, MtlsMode::Disable);

        // Port 443 uses the top-level mode.
        let mode = resolve_effective_mtls_mode(&policies, "default", &labels, 443);
        assert_eq!(mode, MtlsMode::Strict);
    }

    #[test]
    fn selectorless_port_override_is_ignored() {
        let policies = vec![pa(
            "namespace-strict",
            "default",
            None,
            MtlsMode::Strict,
            HashMap::from([(8080, MtlsMode::Disable)]),
        )];

        assert_eq!(
            resolve_effective_mtls_mode(
                &policies,
                "default",
                &HashMap::<String, String>::new(),
                8080,
            ),
            MtlsMode::Strict,
            "portLevelMtls must not alter a selector-less namespace policy"
        );
    }

    #[test]
    fn empty_selector_is_not_workload_scoped_and_ignores_port_override() {
        let policy = pa(
            "empty-selector",
            "default",
            Some(WorkloadSelector::default()),
            MtlsMode::Strict,
            HashMap::from([(8080, MtlsMode::Disable)]),
        );

        assert!(!policy.has_workload_selector());
        assert_eq!(classify_peer_auth_scope(&policy), PeerAuthScope::Namespace);
        assert_eq!(
            resolve_effective_mtls_mode(
                std::slice::from_ref(&policy),
                "default",
                &HashMap::<String, String>::new(),
                8080,
            ),
            MtlsMode::Strict,
            "an explicit empty selector is a namespace default and cannot activate portLevelMtls"
        );

        let mesh_policy = pa_with_scope(
            "empty-root-selector",
            "istio-system",
            PolicyScope::WorkloadSelector {
                selector: WorkloadSelector::default(),
            },
            MtlsMode::Strict,
        );
        assert!(!mesh_policy.has_workload_selector());
        assert_eq!(
            classify_peer_auth_scope(&mesh_policy),
            PeerAuthScope::MeshWide,
            "an empty root selector is a mesh default, not workload scope"
        );
    }

    #[test]
    fn port_override_only_applies_to_winning_policy() {
        // Namespace policy has port override, but workload-selector policy
        // wins and has no override for the port.
        let policies = vec![
            pa(
                "ns-policy",
                "default",
                None,
                MtlsMode::Strict,
                HashMap::from([(8080, MtlsMode::Disable)]),
            ),
            pa(
                "wl-policy",
                "default",
                Some(WorkloadSelector {
                    labels: HashMap::from([("app".into(), "api".into())]),
                    namespace: None,
                }),
                MtlsMode::Permissive,
                HashMap::new(),
            ),
        ];
        let labels = HashMap::from([("app".to_string(), "api".to_string())]);
        // Workload selector wins; port 8080 has no override in winning policy.
        let mode = resolve_effective_mtls_mode(&policies, "default", &labels, 8080);
        assert_eq!(mode, MtlsMode::Permissive);
    }

    #[test]
    fn wrong_namespace_is_ignored() {
        let policies = vec![pa(
            "other-ns",
            "production",
            None,
            MtlsMode::Strict,
            HashMap::new(),
        )];
        let mode = resolve_effective_mtls_mode(
            &policies,
            "default",
            &HashMap::<String, String>::new(),
            8080,
        );
        assert_eq!(mode, MtlsMode::Permissive);
    }

    #[test]
    fn selector_labels_must_match() {
        let policies = vec![pa(
            "wl-strict",
            "default",
            Some(WorkloadSelector {
                labels: HashMap::from([("app".into(), "web".into())]),
                namespace: None,
            }),
            MtlsMode::Strict,
            HashMap::new(),
        )];
        // Labels don't match.
        let labels = HashMap::from([("app".to_string(), "api".to_string())]);
        let mode = resolve_effective_mtls_mode(&policies, "default", &labels, 8080);
        assert_eq!(mode, MtlsMode::Permissive);
    }

    #[test]
    fn mesh_slice_resolve_delegates_correctly() {
        let slice = MeshSlice {
            namespace: "default".to_string(),
            labels: BTreeMap::from([("app".to_string(), "web".to_string())]),
            peer_authentications: vec![
                pa(
                    "ns-disable",
                    "default",
                    None,
                    MtlsMode::Disable,
                    HashMap::new(),
                ),
                pa(
                    "wl-strict",
                    "default",
                    Some(WorkloadSelector {
                        labels: HashMap::from([("app".into(), "web".into())]),
                        namespace: None,
                    }),
                    MtlsMode::Strict,
                    HashMap::from([(443, MtlsMode::Permissive)]),
                ),
            ],
            ..MeshSlice::default()
        };
        // Workload selector wins (Strict), port 8080 has no override.
        assert_eq!(slice.resolve_effective_mtls_mode(8080), MtlsMode::Strict);
        // Port 443 has an override to Permissive in the winning policy.
        assert_eq!(slice.resolve_effective_mtls_mode(443), MtlsMode::Permissive);
    }

    #[test]
    fn classify_peer_auth_scope_ordering() {
        assert!(PeerAuthScope::WorkloadSelector > PeerAuthScope::Namespace);
        assert!(PeerAuthScope::Namespace > PeerAuthScope::MeshWide);
    }

    #[test]
    fn proxy_configs_filter_by_namespace_and_selector() {
        let mesh = MeshConfig {
            proxy_configs: vec![
                // In-namespace, no selector — applies to any workload in ns
                make_proxy_config("ns-default", "ns", HashMap::new(), Some(10.0)),
                // In-namespace, selector matches
                make_proxy_config(
                    "api-only",
                    "ns",
                    HashMap::from([("app".into(), "api".into())]),
                    Some(50.0),
                ),
                // In-namespace, selector does NOT match
                make_proxy_config(
                    "worker-only",
                    "ns",
                    HashMap::from([("app".into(), "worker".into())]),
                    Some(75.0),
                ),
                // Different namespace — filtered out
                make_proxy_config("other-ns", "other", HashMap::new(), Some(99.0)),
            ],
            ..MeshConfig::default()
        };
        let cfg = config_with_mesh(mesh);
        let request =
            slice_request_with_labels("ns", BTreeMap::from([("app".into(), "api".into())]));
        let slice = MeshSlice::from_gateway_config(&cfg, request);

        assert_eq!(slice.proxy_configs.len(), 2);
        let names: Vec<&str> = slice
            .proxy_configs
            .iter()
            .map(|pc| pc.name.as_str())
            .collect();
        assert!(names.contains(&"ns-default"));
        assert!(names.contains(&"api-only"));
    }

    #[test]
    fn resolved_proxy_config_prefers_workload_selector_over_namespace_default() {
        let mesh = MeshConfig {
            proxy_configs: vec![
                make_proxy_config("ns-default", "ns", HashMap::new(), Some(10.0)),
                make_proxy_config(
                    "api-only",
                    "ns",
                    HashMap::from([("app".into(), "api".into())]),
                    Some(50.0),
                ),
            ],
            ..MeshConfig::default()
        };
        let cfg = config_with_mesh(mesh);
        let request =
            slice_request_with_labels("ns", BTreeMap::from([("app".into(), "api".into())]));
        let slice = MeshSlice::from_gateway_config(&cfg, request);

        let resolved = slice.resolved_proxy_config().expect("resolved present");
        assert_eq!(resolved.name, "api-only");
        assert_eq!(resolved.tracing_sampling, Some(50.0));
    }

    #[test]
    fn resolved_proxy_config_returns_none_when_no_match() {
        let mesh = MeshConfig {
            proxy_configs: vec![make_proxy_config(
                "api-only",
                "ns",
                HashMap::from([("app".into(), "api".into())]),
                Some(50.0),
            )],
            ..MeshConfig::default()
        };
        let cfg = config_with_mesh(mesh);
        let request =
            slice_request_with_labels("ns", BTreeMap::from([("app".into(), "worker".into())]));
        let slice = MeshSlice::from_gateway_config(&cfg, request);

        assert!(slice.proxy_configs.is_empty());
        assert!(slice.resolved_proxy_config().is_none());
    }

    #[test]
    fn resolved_proxy_config_ascii_smallest_name_breaks_tie() {
        // Two workload-scoped ProxyConfigs that both match: tiebreaker must
        // be deterministic on the ASCII-smallest name.
        let mesh = MeshConfig {
            proxy_configs: vec![
                make_proxy_config(
                    "zzz-late",
                    "ns",
                    HashMap::from([("app".into(), "api".into())]),
                    Some(99.0),
                ),
                make_proxy_config(
                    "aaa-early",
                    "ns",
                    HashMap::from([("app".into(), "api".into())]),
                    Some(5.0),
                ),
            ],
            ..MeshConfig::default()
        };
        let cfg = config_with_mesh(mesh);
        let request =
            slice_request_with_labels("ns", BTreeMap::from([("app".into(), "api".into())]));
        let slice = MeshSlice::from_gateway_config(&cfg, request);

        // Both apply.
        assert_eq!(slice.proxy_configs.len(), 2);
        let resolved = slice.resolved_proxy_config().expect("resolved present");
        assert_eq!(resolved.name, "aaa-early");
        assert_eq!(resolved.tracing_sampling, Some(5.0));
    }

    #[test]
    fn content_eq_detects_proxy_configs_change() {
        let a = MeshSlice {
            proxy_configs: vec![make_proxy_config("p1", "ns", HashMap::new(), Some(10.0))],
            ..MeshSlice::default()
        };
        let mut b = a.clone();
        b.proxy_configs
            .push(make_proxy_config("p2", "ns", HashMap::new(), Some(50.0)));
        assert!(
            !a.content_eq(&b),
            "proxy_configs difference should be detected"
        );
    }

    #[test]
    fn mesh_wide_proxy_config_applies_across_namespaces() {
        // A MeshWide ProxyConfig (Istio root-namespace pattern with no
        // selector) must apply to workloads in any namespace, not just
        // the resource's own namespace.
        let mesh = MeshConfig {
            proxy_configs: vec![make_mesh_wide_proxy_config(
                "mesh-default",
                "istio-system",
                Some(10.0),
            )],
            ..MeshConfig::default()
        };
        let cfg = config_with_mesh(mesh);
        // Workload lives in "team-a", not the resource's "istio-system".
        let request = slice_request_with_labels("team-a", BTreeMap::new());
        let slice = MeshSlice::from_gateway_config(&cfg, request);

        assert_eq!(slice.proxy_configs.len(), 1);
        let resolved = slice.resolved_proxy_config().expect("resolved present");
        assert_eq!(resolved.tracing_sampling, Some(10.0));
    }

    #[test]
    fn mesh_wide_selector_proxy_config_applies_across_namespaces() {
        // A root-namespace ProxyConfig with a selector applies to matching
        // workloads in any namespace (PolicyScope::WorkloadSelector with
        // namespace=None).
        let mesh = MeshConfig {
            proxy_configs: vec![make_mesh_wide_selector_proxy_config(
                "mesh-api",
                "istio-system",
                HashMap::from([("app".into(), "api".into())]),
                Some(80.0),
            )],
            ..MeshConfig::default()
        };
        let cfg = config_with_mesh(mesh);
        // Workload in "team-a" with matching label.
        let request =
            slice_request_with_labels("team-a", BTreeMap::from([("app".into(), "api".into())]));
        let slice = MeshSlice::from_gateway_config(&cfg, request);

        assert_eq!(slice.proxy_configs.len(), 1);
        let resolved = slice.resolved_proxy_config().expect("resolved present");
        assert_eq!(resolved.tracing_sampling, Some(80.0));
    }

    #[test]
    fn namespace_scoped_proxy_config_overrides_mesh_wide_default() {
        // Workload-applicable Namespace-scoped ProxyConfig must outrank a
        // MeshWide default when both apply (specificity ordering).
        let mesh = MeshConfig {
            proxy_configs: vec![
                make_mesh_wide_proxy_config("zzz-mesh-default", "istio-system", Some(10.0)),
                make_proxy_config("ns-override", "ns", HashMap::new(), Some(50.0)),
            ],
            ..MeshConfig::default()
        };
        let cfg = config_with_mesh(mesh);
        let request = slice_request_with_labels("ns", BTreeMap::new());
        let slice = MeshSlice::from_gateway_config(&cfg, request);

        assert_eq!(slice.proxy_configs.len(), 2);
        let resolved = slice.resolved_proxy_config().expect("resolved present");
        assert_eq!(
            resolved.name, "ns-override",
            "Namespace-scoped must outrank MeshWide default"
        );
        assert_eq!(resolved.tracing_sampling, Some(50.0));
    }

    #[test]
    fn workload_selector_outranks_mesh_wide_default() {
        // WorkloadSelector beats MeshWide even when both match.
        let mesh = MeshConfig {
            proxy_configs: vec![
                make_mesh_wide_proxy_config("aaa-mesh-default", "istio-system", Some(10.0)),
                make_proxy_config(
                    "zzz-workload",
                    "ns",
                    HashMap::from([("app".into(), "api".into())]),
                    Some(90.0),
                ),
            ],
            ..MeshConfig::default()
        };
        let cfg = config_with_mesh(mesh);
        let request =
            slice_request_with_labels("ns", BTreeMap::from([("app".into(), "api".into())]));
        let slice = MeshSlice::from_gateway_config(&cfg, request);

        assert_eq!(slice.proxy_configs.len(), 2);
        let resolved = slice.resolved_proxy_config().expect("resolved present");
        assert_eq!(resolved.name, "zzz-workload");
        assert_eq!(resolved.tracing_sampling, Some(90.0));
    }

    // ── Outbound registry builder ─────────────────────────────────────────

    #[test]
    fn build_known_destinations_emits_service_forms_and_ports() {
        use crate::modes::mesh::config::AppProtocol;

        let slice = MeshSlice {
            namespace: "default".into(),
            services: vec![MeshService {
                cluster_ips: Vec::new(),
                name: "reviews".into(),
                namespace: "default".into(),
                ports: vec![crate::modes::mesh::config::ServicePort {
                    port: 8080,
                    protocol: AppProtocol::Http,
                    name: Some("http".into()),
                    target_port: None,
                }],
                workloads: Vec::new(),
                protocol_overrides: HashMap::new(),
                uid: None,
                allow_path_parameters: false,
            }],
            ..MeshSlice::default()
        };

        let entries = slice.build_known_destinations("cluster.local");
        assert!(entries.contains(&"reviews".to_string()));
        assert!(entries.contains(&"reviews.default".to_string()));
        assert!(entries.contains(&"reviews.default.svc".to_string()));
        assert!(entries.contains(&"reviews.default.svc.cluster.local".to_string()));
        assert!(entries.contains(&"reviews.default.svc.cluster.local:8080".to_string()));
        assert!(entries.contains(&"reviews.default.svc:8080".to_string()));
        assert!(entries.contains(&"reviews.default:8080".to_string()));
    }

    #[test]
    fn build_known_destinations_emits_any_port_marker_when_ports_absent() {
        let slice = MeshSlice {
            namespace: "default".into(),
            services: vec![MeshService {
                cluster_ips: Vec::new(),
                name: "ratings".into(),
                namespace: "default".into(),
                ports: Vec::new(),
                workloads: Vec::new(),
                protocol_overrides: HashMap::new(),
                uid: None,
                allow_path_parameters: false,
            }],
            ..MeshSlice::default()
        };

        let entries = slice.build_known_destinations("cluster.local");
        assert!(entries.contains(&"ratings".to_string()));
        assert!(entries.contains(&"ratings:*".to_string()));
        assert!(entries.contains(&"ratings.default:*".to_string()));
        assert!(entries.contains(&"ratings.default.svc:*".to_string()));
        assert!(entries.contains(&"ratings.default.svc.cluster.local:*".to_string()));
    }

    #[test]
    fn build_known_destinations_scopes_bare_service_names_to_local_namespace() {
        use crate::modes::mesh::config::{AppProtocol, ServicePort};

        let http_port = ServicePort {
            port: 8080,
            protocol: AppProtocol::Http,
            name: Some("http".into()),
            target_port: None,
        };
        let slice = MeshSlice {
            namespace: "default".into(),
            services: vec![
                MeshService {
                    cluster_ips: Vec::new(),
                    name: "reviews".into(),
                    namespace: "default".into(),
                    ports: vec![http_port.clone()],
                    workloads: Vec::new(),
                    protocol_overrides: HashMap::new(),
                    uid: None,
                    allow_path_parameters: false,
                },
                MeshService {
                    cluster_ips: Vec::new(),
                    name: "ratings".into(),
                    namespace: "payments".into(),
                    ports: vec![http_port],
                    workloads: Vec::new(),
                    protocol_overrides: HashMap::new(),
                    uid: None,
                    allow_path_parameters: false,
                },
            ],
            ..MeshSlice::default()
        };

        let entries = slice.build_known_destinations("cluster.local");
        assert!(entries.contains(&"reviews".to_string()));
        assert!(!entries.contains(&"ratings".to_string()));
        assert!(entries.contains(&"ratings.payments".to_string()));
        assert!(entries.contains(&"ratings.payments.svc.cluster.local:8080".to_string()));
    }

    #[test]
    fn build_known_destinations_normalizes_cluster_domain_and_trailing_dots() {
        use crate::modes::mesh::config::{AppProtocol, ServicePort};

        let slice = MeshSlice {
            namespace: "default".into(),
            services: vec![MeshService {
                cluster_ips: Vec::new(),
                name: "Reviews".into(),
                namespace: "Default".into(),
                ports: vec![ServicePort {
                    port: 8080,
                    protocol: AppProtocol::Http,
                    name: None,
                    target_port: None,
                }],
                workloads: Vec::new(),
                protocol_overrides: HashMap::new(),
                uid: None,
                allow_path_parameters: false,
            }],
            ..MeshSlice::default()
        };

        let entries = slice.build_known_destinations("Cluster.Local.");
        assert!(entries.contains(&"reviews.default.svc.cluster.local".to_string()));
        assert!(entries.contains(&"reviews.default.svc.cluster.local:8080".to_string()));
    }

    #[test]
    fn build_known_destinations_includes_service_entries() {
        use crate::modes::mesh::config::{
            AppProtocol, MeshEndpoint, Resolution, ServiceEntry, ServiceEntryLocation, ServicePort,
        };

        let slice = MeshSlice {
            service_entries: vec![ServiceEntry {
                name: "external-api".into(),
                namespace: "default".into(),
                hosts: vec!["API.EXAMPLE.COM.".into()],
                endpoints: vec![MeshEndpoint {
                    address: "10.0.0.1".into(),
                    ports: HashMap::new(),
                    labels: HashMap::new(),
                    network: None,
                    weight: None,
                    locality: None,
                }],
                resolution: Resolution::Static,
                location: ServiceEntryLocation::MeshExternal,
                ports: vec![ServicePort {
                    port: 443,
                    protocol: AppProtocol::Tls,
                    name: Some("https".into()),
                    target_port: None,
                }],
                export_to: Vec::new(),
                workload_selector: None,
            }],
            ..MeshSlice::default()
        };

        let entries = slice.build_known_destinations("cluster.local");
        assert!(entries.contains(&"api.example.com".to_string()));
        assert!(entries.contains(&"api.example.com:443".to_string()));
    }

    #[test]
    fn build_known_destinations_brackets_workload_ipv6_addresses() {
        let trust_domain = TrustDomain::new("cluster.local").unwrap();
        let slice = MeshSlice {
            workloads: vec![Workload {
                spiffe_id: SpiffeId::new("spiffe://cluster.local/ns/default/sa/default")
                    .expect("valid spiffe id"),
                selector: WorkloadSelector {
                    labels: HashMap::new(),
                    namespace: Some("default".into()),
                },
                service_name: "v6".into(),
                service_namespace: None,
                addresses: vec!["2001:db8::10".into()],
                ports: vec![WorkloadPort {
                    port: 8080,
                    protocol: crate::modes::mesh::config::AppProtocol::Http,
                    name: Some("http".into()),
                }],
                trust_domain,
                namespace: "default".into(),
                network: None,
                cluster: None,
                weight: None,
                locality: None,
                service_account: None,
                pod_uid: None,
                node_waypoint: None,
                remote_provenance: false,
                mesh_transport: None,
            }],
            ..MeshSlice::default()
        };

        let entries = slice.build_known_destinations("cluster.local");
        assert!(entries.contains(&"[2001:db8::10]".to_string()));
        assert!(entries.contains(&"[2001:db8::10]:8080".to_string()));
        assert!(!entries.contains(&"2001:db8::10".to_string()));
    }

    #[test]
    fn build_known_destinations_canonicalizes_bracketed_ipv6_addresses() {
        let trust_domain = TrustDomain::new("cluster.local").unwrap();
        let slice = MeshSlice {
            workloads: vec![Workload {
                spiffe_id: SpiffeId::new("spiffe://cluster.local/ns/default/sa/default")
                    .expect("valid spiffe id"),
                selector: WorkloadSelector {
                    labels: HashMap::new(),
                    namespace: Some("default".into()),
                },
                service_name: "v6".into(),
                service_namespace: None,
                addresses: vec!["[2001:0DB8::10]".into()],
                ports: Vec::new(),
                trust_domain,
                namespace: "default".into(),
                network: None,
                cluster: None,
                weight: None,
                locality: None,
                service_account: None,
                pod_uid: None,
                node_waypoint: None,
                remote_provenance: false,
                mesh_transport: None,
            }],
            ..MeshSlice::default()
        };

        let entries = slice.build_known_destinations("cluster.local");
        assert!(entries.contains(&"[2001:db8::10]".to_string()));
        assert!(!entries.contains(&"[2001:0db8::10]".to_string()));
    }

    #[test]
    fn build_known_destinations_is_sorted_and_deduplicated() {
        use crate::modes::mesh::config::{AppProtocol, ServicePort};

        let slice = MeshSlice {
            namespace: "default".into(),
            services: vec![
                MeshService {
                    cluster_ips: Vec::new(),
                    name: "zzz".into(),
                    namespace: "default".into(),
                    ports: vec![ServicePort {
                        port: 8080,
                        protocol: AppProtocol::Http,
                        name: None,
                        target_port: None,
                    }],
                    workloads: Vec::new(),
                    protocol_overrides: HashMap::new(),
                    uid: None,
                    allow_path_parameters: false,
                },
                MeshService {
                    cluster_ips: Vec::new(),
                    name: "aaa".into(),
                    namespace: "default".into(),
                    ports: vec![ServicePort {
                        port: 8080,
                        protocol: AppProtocol::Http,
                        name: None,
                        target_port: None,
                    }],
                    workloads: Vec::new(),
                    protocol_overrides: HashMap::new(),
                    uid: None,
                    allow_path_parameters: false,
                },
            ],
            ..MeshSlice::default()
        };

        let entries = slice.build_known_destinations("cluster.local");
        let aaa_idx = entries.iter().position(|e| e == "aaa").expect("aaa");
        let zzz_idx = entries.iter().position(|e| e == "zzz").expect("zzz");
        assert!(aaa_idx < zzz_idx, "entries must be sorted alphabetically");
        // No duplicates (HashSet → Vec)
        let mut dedup = entries.clone();
        dedup.sort();
        dedup.dedup();
        assert_eq!(dedup.len(), entries.len());
    }

    // ── Sidecar egress scoping (FERRUM_MESH_SIDECAR_ENFORCED) ────────────

    fn make_sidecar(
        name: &str,
        namespace: &str,
        workload_selector: Option<WorkloadSelector>,
        egress_hosts: Vec<Vec<&str>>,
    ) -> MeshSidecar {
        make_sidecar_with_ports(
            name,
            namespace,
            workload_selector,
            egress_hosts
                .into_iter()
                .map(|hosts| (hosts, None))
                .collect(),
        )
    }

    fn make_sidecar_with_ports(
        name: &str,
        namespace: &str,
        workload_selector: Option<WorkloadSelector>,
        egress: Vec<(Vec<&str>, Option<u16>)>,
    ) -> MeshSidecar {
        MeshSidecar {
            name: name.into(),
            namespace: namespace.into(),
            workload_selector,
            egress_inherits_defaults: false,
            egress: egress
                .into_iter()
                .map(|(hosts, port)| MeshSidecarEgress {
                    hosts: hosts.into_iter().map(String::from).collect(),
                    port,
                })
                .collect(),
            ingress_declared: false,
            ingress: Vec::new(),
            outbound_traffic_policy: None,
        }
    }

    fn make_inheriting_sidecar(
        name: &str,
        namespace: &str,
        workload_selector: WorkloadSelector,
    ) -> MeshSidecar {
        MeshSidecar {
            name: name.into(),
            namespace: namespace.into(),
            workload_selector: Some(workload_selector),
            egress_inherits_defaults: true,
            egress: Vec::new(),
            ingress_declared: false,
            ingress: Vec::new(),
            outbound_traffic_policy: None,
        }
    }

    fn make_se_with_host(
        name: &str,
        namespace: &str,
        host: &str,
        export_to: Vec<String>,
    ) -> ServiceEntry {
        make_se_with_host_and_ports(name, namespace, host, &[443], export_to)
    }

    fn make_se_with_host_and_ports(
        name: &str,
        namespace: &str,
        host: &str,
        ports: &[u16],
        export_to: Vec<String>,
    ) -> ServiceEntry {
        ServiceEntry {
            name: name.into(),
            namespace: namespace.into(),
            hosts: vec![host.into()],
            endpoints: Vec::new(),
            resolution: crate::modes::mesh::config::Resolution::None,
            location: ServiceEntryLocation::MeshExternal,
            ports: ports
                .iter()
                .map(|port| ServicePort {
                    port: *port,
                    protocol: AppProtocol::Http2,
                    name: None,
                    target_port: None,
                })
                .collect(),
            export_to,
            workload_selector: None,
        }
    }

    fn slice_request_enforced(namespace: &str) -> MeshSliceRequest {
        MeshSliceRequest {
            node_id: "node-1".into(),
            namespace: namespace.into(),
            workload_spiffe_id: None,
            waypoint_name: None,
            labels: BTreeMap::new(),
            cluster_domain: DEFAULT_CLUSTER_DOMAIN.to_string(),
            enforce_sidecar_egress: true,
            sidecar_egress_dry_run: false,
            enforce_sidecar_identity_narrowing: false,
            ambient_udp_source_scoping: false,
            node_waypoint_capture_scoping: false,
            sidecar_http_routes: false,
            service_waypoint_http_routes: false,
            service_waypoint_l7_termination: false,
            egress_admitted_workload_import: false,
        }
    }

    fn slice_request_enforced_with_labels(
        namespace: &str,
        labels: BTreeMap<String, String>,
    ) -> MeshSliceRequest {
        MeshSliceRequest {
            node_id: "node-1".into(),
            namespace: namespace.into(),
            workload_spiffe_id: None,
            waypoint_name: None,
            labels,
            cluster_domain: DEFAULT_CLUSTER_DOMAIN.to_string(),
            enforce_sidecar_egress: true,
            sidecar_egress_dry_run: false,
            enforce_sidecar_identity_narrowing: false,
            ambient_udp_source_scoping: false,
            node_waypoint_capture_scoping: false,
            sidecar_http_routes: false,
            service_waypoint_http_routes: false,
            service_waypoint_l7_termination: false,
            egress_admitted_workload_import: false,
        }
    }

    fn slice_request_dry_run(namespace: &str) -> MeshSliceRequest {
        MeshSliceRequest {
            namespace: namespace.to_string(),
            sidecar_egress_dry_run: true,
            ..MeshSliceRequest::default()
        }
    }

    fn slice_request_enforced_with_identity_narrowing(namespace: &str) -> MeshSliceRequest {
        MeshSliceRequest {
            enforce_sidecar_identity_narrowing: true,
            ..slice_request_enforced(namespace)
        }
    }

    fn slice_request_identity_narrowing_only(namespace: &str) -> MeshSliceRequest {
        MeshSliceRequest {
            enforce_sidecar_egress: false,
            enforce_sidecar_identity_narrowing: true,
            ..slice_request_enforced(namespace)
        }
    }

    fn port_numbers(ports: &[ServicePort]) -> Vec<u16> {
        ports.iter().map(|port| port.port).collect()
    }

    #[test]
    fn sidecar_dry_run_keeps_services_but_reports_would_be_scope() {
        let mesh = MeshConfig {
            sidecars: vec![make_sidecar(
                "default-sc",
                "alpha",
                None,
                vec![vec!["./reviews"]],
            )],
            services: vec![
                make_service_with_ports("alpha", "reviews", &[80, 8080]),
                make_service_with_ports("alpha", "ratings", &[9090]),
            ],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let slice = MeshSlice::from_gateway_config(&config, slice_request_dry_run("alpha"));

        assert_eq!(
            slice
                .services
                .iter()
                .map(|service| service.name.as_str())
                .collect::<Vec<_>>(),
            vec!["reviews", "ratings"]
        );
        let scope = slice
            .sidecar_egress_scope
            .as_ref()
            .expect("dry-run scope is recorded");
        assert!(!scope.sidecar_enforced);
        assert!(scope.dry_run);
        assert!(!scope.sidecar_applied);
        assert_eq!(scope.sidecar_admitted_services, 1);
        assert_eq!(scope.sidecar_denied_services, 1);
        assert_eq!(scope.services.len(), 1);
        assert_eq!(scope.services[0].name, "reviews");
        assert_eq!(scope.services[0].ports, vec![80, 8080]);
        assert!(
            scope
                .known_destinations
                .contains(&"reviews.alpha.svc.cluster.local:8080".to_string())
        );
        assert!(
            !scope
                .known_destinations
                .contains(&"ratings.alpha.svc.cluster.local:9090".to_string())
        );
    }

    #[test]
    fn sidecar_narrowing_filters_other_namespace_service_entries() {
        // Sidecar restricts egress to same-namespace hosts; ServiceEntry in
        // another namespace must be filtered out. Both entries export to `*`
        // so visibility alone would let them both through — only sidecar
        // narrowing should remove the "other" one.
        let mesh = MeshConfig {
            sidecars: vec![make_sidecar(
                "default-sc",
                "alpha",
                None,
                vec![vec!["./reviews.alpha.svc.cluster.local"]],
            )],
            service_entries: vec![
                make_se_with_host(
                    "reviews-local",
                    "alpha",
                    "reviews.alpha.svc.cluster.local",
                    vec!["*".into()],
                ),
                make_se_with_host(
                    "external-other",
                    "beta",
                    "external.beta.svc.cluster.local",
                    vec!["*".into()],
                ),
            ],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let slice = MeshSlice::from_gateway_config(&config, slice_request_enforced("alpha"));
        assert_eq!(slice.service_entries.len(), 1);
        assert_eq!(slice.service_entries[0].name, "reviews-local");
    }

    #[test]
    fn sidecar_narrowing_allow_all_pattern_is_noop() {
        // `*/*` admits everything — slice should look identical to today.
        let mesh = MeshConfig {
            sidecars: vec![make_sidecar("default-sc", "alpha", None, vec![vec!["*/*"]])],
            service_entries: vec![
                make_se_with_host(
                    "reviews-local",
                    "alpha",
                    "reviews.alpha.svc.cluster.local",
                    vec!["*".into()],
                ),
                make_se_with_host(
                    "external-other",
                    "beta",
                    "external.beta.svc.cluster.local",
                    vec!["*".into()],
                ),
            ],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let slice = MeshSlice::from_gateway_config(&config, slice_request_enforced("alpha"));
        assert_eq!(slice.service_entries.len(), 2);
    }

    #[test]
    fn sidecar_narrowing_workload_selector_only_matches_one_workload() {
        // Sidecar targets `app=frontend`. A workload with `app=frontend`
        // gets narrowed; a workload with `app=backend` falls through to no
        // sidecar (no namespace-default sidecar), so it sees the full set.
        let mesh = MeshConfig {
            sidecars: vec![make_sidecar(
                "frontend-sc",
                "alpha",
                Some(WorkloadSelector {
                    labels: HashMap::from([("app".into(), "frontend".into())]),
                    namespace: None,
                }),
                vec![vec!["./reviews.alpha.svc.cluster.local"]],
            )],
            service_entries: vec![
                make_se_with_host(
                    "reviews",
                    "alpha",
                    "reviews.alpha.svc.cluster.local",
                    vec!["*".into()],
                ),
                make_se_with_host(
                    "other",
                    "alpha",
                    "other.alpha.svc.cluster.local",
                    vec!["*".into()],
                ),
            ],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);

        // Frontend workload — narrowed.
        let frontend_labels = BTreeMap::from([("app".into(), "frontend".into())]);
        let frontend_slice = MeshSlice::from_gateway_config(
            &config,
            slice_request_enforced_with_labels("alpha", frontend_labels),
        );
        assert_eq!(frontend_slice.service_entries.len(), 1);
        assert_eq!(frontend_slice.service_entries[0].name, "reviews");

        // Backend workload — no sidecar applies, no narrowing.
        let backend_labels = BTreeMap::from([("app".into(), "backend".into())]);
        let backend_slice = MeshSlice::from_gateway_config(
            &config,
            slice_request_enforced_with_labels("alpha", backend_labels),
        );
        assert_eq!(backend_slice.service_entries.len(), 2);
    }

    #[test]
    fn sidecar_narrowing_disabled_when_flag_unset() {
        // Even with an aggressive Sidecar present, the default flag
        // (enforce_sidecar_egress=false) skips narrowing entirely.
        let mesh = MeshConfig {
            sidecars: vec![make_sidecar(
                "deny-most",
                "alpha",
                None,
                vec![vec!["./reviews.alpha.svc.cluster.local"]],
            )],
            service_entries: vec![
                make_se_with_host(
                    "reviews",
                    "alpha",
                    "reviews.alpha.svc.cluster.local",
                    vec!["*".into()],
                ),
                make_se_with_host(
                    "external",
                    "beta",
                    "external.beta.svc.cluster.local",
                    vec!["*".into()],
                ),
            ],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        // slice_request(..) is the existing helper with the flag false.
        let slice = MeshSlice::from_gateway_config(&config, slice_request("alpha"));
        assert_eq!(
            slice.service_entries.len(),
            2,
            "narrowing must not fire when the flag is false"
        );
    }

    #[test]
    fn sidecar_narrowing_namespace_wildcard_admits_namespace() {
        // `beta/*` admits anything in `beta`.
        let mesh = MeshConfig {
            sidecars: vec![make_sidecar("ns-sc", "alpha", None, vec![vec!["beta/*"]])],
            service_entries: vec![
                make_se_with_host(
                    "reviews-beta",
                    "beta",
                    "reviews.beta.svc.cluster.local",
                    vec!["*".into()],
                ),
                make_se_with_host(
                    "reviews-gamma",
                    "gamma",
                    "reviews.gamma.svc.cluster.local",
                    vec!["*".into()],
                ),
            ],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let slice = MeshSlice::from_gateway_config(&config, slice_request_enforced("alpha"));
        assert_eq!(slice.service_entries.len(), 1);
        assert_eq!(slice.service_entries[0].name, "reviews-beta");
    }

    #[test]
    fn sidecar_narrowing_any_namespace_host_pattern_matches_anywhere() {
        // `*/reviews.alpha.svc.cluster.local` admits the host in ANY namespace.
        let mesh = MeshConfig {
            sidecars: vec![make_sidecar(
                "global-sc",
                "alpha",
                None,
                vec![vec!["*/reviews.alpha.svc.cluster.local"]],
            )],
            service_entries: vec![
                make_se_with_host(
                    "reviews-alpha",
                    "alpha",
                    "reviews.alpha.svc.cluster.local",
                    vec!["*".into()],
                ),
                make_se_with_host(
                    "reviews-cloned-in-beta",
                    "beta",
                    "reviews.alpha.svc.cluster.local",
                    vec!["*".into()],
                ),
                make_se_with_host(
                    "unrelated",
                    "beta",
                    "unrelated.beta.svc.cluster.local",
                    vec!["*".into()],
                ),
            ],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let slice = MeshSlice::from_gateway_config(&config, slice_request_enforced("alpha"));
        // Both entries with that host across alpha + beta should match.
        assert_eq!(slice.service_entries.len(), 2);
    }

    #[test]
    fn sidecar_narrowing_captures_local_inbound_services_without_widening_egress() {
        // Two pods share the service account SPIFFE `sa/shared` but back
        // different services (`reviews` vs `ratings`) and carry different labels.
        // Egress `./checkout` admits only `checkout`. The local workload is the
        // `reviews` pod (label app=reviews). Expectations:
        //  - `services` (egress/outbound view) is narrowed to `checkout` only —
        //    `reviews` is NOT folded back in, so the outbound registry / egress
        //    scope is not widened (L577).
        //  - `local_inbound_services` (inbound-only view) carries `reviews`
        //    un-narrowed so its inbound mTLS traffic doesn't 404.
        //  - `ratings` shares the SPIFFE but its labels don't match the local
        //    workload, so it is NOT treated as local (L575).
        let shared_spiffe = "spiffe://cluster.local/ns/alpha/sa/shared";
        let mut reviews_wl = make_workload(
            "alpha",
            "reviews",
            HashMap::from([("app".to_string(), "reviews".to_string())]),
        );
        reviews_wl.spiffe_id = SpiffeId::new(shared_spiffe).unwrap();
        let mut ratings_wl = make_workload(
            "alpha",
            "ratings",
            HashMap::from([("app".to_string(), "ratings".to_string())]),
        );
        ratings_wl.spiffe_id = SpiffeId::new(shared_spiffe).unwrap();
        let mesh = MeshConfig {
            sidecars: vec![make_sidecar(
                "default-sc",
                "alpha",
                None,
                vec![vec!["./checkout"]],
            )],
            workloads: vec![reviews_wl, ratings_wl],
            services: vec![
                make_service("alpha", "reviews"),
                make_service("alpha", "ratings"),
                make_service("alpha", "checkout"),
            ],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let request = MeshSliceRequest {
            workload_spiffe_id: Some(shared_spiffe.to_string()),
            ..slice_request_enforced_with_labels(
                "alpha",
                BTreeMap::from([("app".to_string(), "reviews".to_string())]),
            )
        };
        let slice = MeshSlice::from_gateway_config(&config, request);

        // L577: egress-narrowed `services` is NOT widened by the inbound view.
        assert!(
            !slice.services.iter().any(|s| s.name == "reviews"),
            "the local service must not be folded back into the egress `services` view"
        );
        assert!(
            slice.services.iter().any(|s| s.name == "checkout"),
            "an egress-admitted service stays in `services`"
        );
        // Inbound view carries the local service un-narrowed.
        assert!(
            slice
                .local_inbound_services
                .iter()
                .any(|s| s.name == "reviews"),
            "the local workload's own service must be captured for inbound serving"
        );
        // L575: a SPIFFE-sharing but label-mismatched service is not local.
        assert!(
            !slice
                .local_inbound_services
                .iter()
                .any(|s| s.name == "ratings"),
            "a service sharing the service-account SPIFFE but not the local pod's labels is not local"
        );
    }

    #[test]
    fn sidecar_ingress_resolves_and_stamps_owner_under_enforcement() {
        // End-to-end: a workload-scoped Sidecar with two ingress entries (one
        // supported loopback HTTP listener, one unix-socket that can't be
        // modeled). Under enforcement the slice resolves ONLY the supported
        // listener into `local_ingress_listeners`, stamped with the local
        // service owner identity for forward-derived materialization.
        let spiffe = "spiffe://cluster.local/ns/alpha/sa/reviews";
        let mut reviews_wl = make_workload(
            "alpha",
            "reviews",
            HashMap::from([("app".to_string(), "reviews".to_string())]),
        );
        reviews_wl.spiffe_id = SpiffeId::new(spiffe).unwrap();
        let mut sidecar = make_sidecar(
            "reviews-sc",
            "alpha",
            Some(WorkloadSelector {
                labels: HashMap::from([("app".to_string(), "reviews".to_string())]),
                namespace: Some("alpha".to_string()),
            }),
            vec![vec!["./checkout"]],
        );
        sidecar.ingress = vec![
            MeshSidecarIngress {
                port: 8443,
                protocol: AppProtocol::Http,
                name: Some("https".to_string()),
                bind: None,
                default_endpoint: "127.0.0.1:8080".to_string(),
            },
            MeshSidecarIngress {
                port: 9000,
                protocol: AppProtocol::Grpc,
                name: None,
                bind: None,
                // An INADMISSIBLE unix path (relative), so it still fails
                // closed. An absolute one would resolve into a Unix-stream
                // backend (issue #3261).
                default_endpoint: "unix://relative/grpc.sock".to_string(),
            },
        ];
        let mesh = MeshConfig {
            sidecars: vec![sidecar],
            workloads: vec![reviews_wl],
            services: vec![make_service("alpha", "reviews")],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let request = MeshSliceRequest {
            workload_spiffe_id: Some(spiffe.to_string()),
            ..slice_request_enforced_with_labels(
                "alpha",
                BTreeMap::from([("app".to_string(), "reviews".to_string())]),
            )
        };
        let slice = MeshSlice::from_gateway_config(&config, request);

        assert_eq!(
            slice.local_ingress_listeners.len(),
            1,
            "only the supported loopback HTTP listener resolves; the inadmissible unix-socket \
             entry is dropped"
        );
        let listener = &slice.local_ingress_listeners[0];
        assert_eq!(listener.port, 8443);
        assert_eq!(listener.endpoint_host, "127.0.0.1");
        assert_eq!(listener.endpoint_port, 8080);
        assert_eq!(
            listener.owner_namespace, "alpha",
            "owner stamped from the resolved local service"
        );
        assert_eq!(listener.owner_service, "reviews");
        assert!(
            slice.sidecar_ingress_declared,
            "the applicable Sidecar declared a non-empty ingress[]"
        );
        // Codex round-4 P2: BOTH entries are HTTP-family on distinct ports (8443
        // http + 9000 grpc), so the DECLARED count is 2 even though the
        // inadmissible unix:// gRPC entry did not resolve. That keeps the router's ingress
        // group ambiguous (it exceeds the 1 resolved listener), so an
        // orig-dst-less request fails closed instead of routing the skipped
        // listener's traffic to the survivor.
        assert_eq!(
            slice.declared_ingress_http_ports, 2,
            "both HTTP-family ingress ports are DECLARED even though the inadmissible unix:// \
             gRPC entry produced no resolved listener"
        );
    }

    #[test]
    fn sidecar_ingress_only_resolves_independent_of_egress_scope() {
        // F6 §6.2 (Finding 4): a Sidecar that declares ONLY `ingress[]` and
        // omits `spec.egress` (egress_inherits_defaults = true) with NO
        // namespace/root default to inherit resolves NO egress scope —
        // `applicable_sidecar` is None. The ingress listeners must STILL resolve
        // and the local-inbound service view must STILL be stamped (decoupled
        // from egress-scope inheritance), so the listeners get a host anchor
        // instead of being cleared.
        let spiffe = "spiffe://cluster.local/ns/alpha/sa/reviews";
        let mut reviews_wl = make_workload(
            "alpha",
            "reviews",
            HashMap::from([("app".to_string(), "reviews".to_string())]),
        );
        reviews_wl.spiffe_id = SpiffeId::new(spiffe).unwrap();
        // Ingress-only Sidecar: egress omitted → inherits defaults, but there is
        // no namespace/root default Sidecar, so egress resolves to None.
        let mut sidecar = MeshSidecar {
            name: "reviews-sc".into(),
            namespace: "alpha".into(),
            workload_selector: Some(WorkloadSelector {
                labels: HashMap::from([("app".to_string(), "reviews".to_string())]),
                namespace: Some("alpha".to_string()),
            }),
            egress_inherits_defaults: true,
            egress: Vec::new(),
            ingress_declared: false,
            ingress: Vec::new(),
            outbound_traffic_policy: None,
        };
        sidecar.ingress = vec![MeshSidecarIngress {
            port: 8443,
            protocol: AppProtocol::Http,
            name: None,
            bind: None,
            default_endpoint: "127.0.0.1:8080".to_string(),
        }];
        let mesh = MeshConfig {
            sidecars: vec![sidecar],
            workloads: vec![reviews_wl],
            services: vec![make_service("alpha", "reviews")],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let request = MeshSliceRequest {
            workload_spiffe_id: Some(spiffe.to_string()),
            ..slice_request_enforced_with_labels(
                "alpha",
                BTreeMap::from([("app".to_string(), "reviews".to_string())]),
            )
        };
        let slice = MeshSlice::from_gateway_config(&config, request);

        assert!(
            slice.sidecar_ingress_declared,
            "ingress-only Sidecar still records the declared marker"
        );
        assert_eq!(
            slice.local_ingress_listeners.len(),
            1,
            "ingress listener resolves even though no egress scope applied"
        );
        let listener = &slice.local_ingress_listeners[0];
        assert_eq!(
            listener.owner_service, "reviews",
            "listener owner stamped from the independently-resolved local service"
        );
        assert_eq!(listener.owner_namespace, "alpha");
        assert!(
            slice
                .local_inbound_services
                .iter()
                .any(|s| s.name == "reviews" && s.namespace == "alpha"),
            "local-inbound service view is populated independent of egress scope"
        );
    }

    #[test]
    fn sidecar_ingress_not_resolved_under_dry_run() {
        // Dry-run reports egress but changes nothing — ingress is NOT
        // materialized (it is a behavior change).
        let spiffe = "spiffe://cluster.local/ns/alpha/sa/reviews";
        let mut reviews_wl = make_workload(
            "alpha",
            "reviews",
            HashMap::from([("app".to_string(), "reviews".to_string())]),
        );
        reviews_wl.spiffe_id = SpiffeId::new(spiffe).unwrap();
        let mut sidecar = make_sidecar("reviews-sc", "alpha", None, vec![vec!["./checkout"]]);
        sidecar.ingress = vec![MeshSidecarIngress {
            port: 8443,
            protocol: AppProtocol::Http,
            name: None,
            bind: None,
            default_endpoint: "127.0.0.1:8080".to_string(),
        }];
        let mesh = MeshConfig {
            sidecars: vec![sidecar],
            workloads: vec![reviews_wl],
            services: vec![make_service("alpha", "reviews")],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let request = MeshSliceRequest {
            workload_spiffe_id: Some(spiffe.to_string()),
            ..slice_request_dry_run("alpha")
        };
        let slice = MeshSlice::from_gateway_config(&config, request);
        assert!(
            slice.local_ingress_listeners.is_empty(),
            "dry-run must not resolve ingress listeners"
        );
        assert_eq!(
            slice.declared_ingress_http_ports, 0,
            "dry-run materializes no ingress, so the declared port count is 0 (no router \
             ambiguity, and the status writer reports ingress_modeled=0)"
        );
    }

    /// Declared HTTP-family port count counts DISTINCT HTTP-family listener
    /// ports (resolvable or not) and EXCLUDES stream-family entries (they use
    /// the raw-TCP inbound table, not HTTP sibling ambiguity) and duplicate
    /// ports. Pins the exact boundary so the router's fail-closed ambiguity is
    /// neither over- nor under-counted.
    #[test]
    fn sidecar_ingress_declared_count_excludes_non_http_and_dedups_ports() {
        let spiffe = "spiffe://cluster.local/ns/alpha/sa/reviews";
        let mut reviews_wl = make_workload(
            "alpha",
            "reviews",
            HashMap::from([("app".to_string(), "reviews".to_string())]),
        );
        reviews_wl.spiffe_id = SpiffeId::new(spiffe).unwrap();
        let mut sidecar = make_sidecar(
            "reviews-sc",
            "alpha",
            Some(WorkloadSelector {
                labels: HashMap::from([("app".to_string(), "reviews".to_string())]),
                namespace: Some("alpha".to_string()),
            }),
            vec![vec!["./checkout"]],
        );
        sidecar.ingress = vec![
            // HTTP, resolves → declared + resolved.
            MeshSidecarIngress {
                port: 8080,
                protocol: AppProtocol::Http,
                name: None,
                bind: None,
                default_endpoint: "127.0.0.1:5000".to_string(),
            },
            // HTTP-family (gRPC) but unroutable endpoint (a traversal-like
            // unix path fails admission) → declared, NOT resolved.
            MeshSidecarIngress {
                port: 8443,
                protocol: AppProtocol::Grpc,
                name: None,
                bind: None,
                default_endpoint: "unix:///var/../escape.sock".to_string(),
            },
            // Duplicate of the first listener port → does NOT add a distinct port.
            MeshSidecarIngress {
                port: 8080,
                protocol: AppProtocol::Http2,
                name: None,
                bind: None,
                default_endpoint: "127.0.0.1:5001".to_string(),
            },
            // Stream-family (raw TCP) → resolves into local_ingress_listeners but
            // is NOT counted as a declared HTTP-family port (#3260).
            MeshSidecarIngress {
                port: 9000,
                protocol: AppProtocol::Tcp,
                name: None,
                bind: None,
                default_endpoint: "127.0.0.1:6000".to_string(),
            },
            // Zero port → no routable target, NOT counted.
            MeshSidecarIngress {
                port: 0,
                protocol: AppProtocol::Http,
                name: None,
                bind: None,
                default_endpoint: "127.0.0.1:7000".to_string(),
            },
        ];
        let mesh = MeshConfig {
            sidecars: vec![sidecar],
            workloads: vec![reviews_wl],
            services: vec![make_service("alpha", "reviews")],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let request = MeshSliceRequest {
            workload_spiffe_id: Some(spiffe.to_string()),
            ..slice_request_enforced_with_labels(
                "alpha",
                BTreeMap::from([("app".to_string(), "reviews".to_string())]),
            )
        };
        let slice = MeshSlice::from_gateway_config(&config, request);

        // Resolved: routable HTTP on 8080 + routable TCP on 9000.
        assert_eq!(
            slice.local_ingress_listeners.len(),
            2,
            "routable HTTP and TCP listeners resolve"
        );
        assert!(
            slice
                .local_ingress_listeners
                .iter()
                .any(|l| l.port == 8080 && l.is_http_family())
        );
        assert!(
            slice
                .local_ingress_listeners
                .iter()
                .any(|l| l.port == 9000 && l.is_stream_family())
        );
        // Declared HTTP-family ports: {8080, 8443} = 2. The duplicate 8080, the
        // raw-TCP 9000, and the zero-port entry are excluded.
        assert_eq!(
            slice.declared_ingress_http_ports, 2,
            "distinct HTTP-family ports 8080 and 8443 are declared; the duplicate 8080, \
             the raw-TCP 9000, and the zero-port entry must not inflate the count"
        );
    }

    #[test]
    fn sidecar_narrowing_filters_services_and_destination_rules() {
        // MeshService and MeshDestinationRule are filtered too.
        let mesh = MeshConfig {
            sidecars: vec![make_sidecar(
                "default-sc",
                "alpha",
                None,
                vec![vec!["./reviews"]],
            )],
            services: vec![
                make_service("alpha", "reviews"),
                make_service("alpha", "checkout"),
            ],
            destination_rules: vec![
                MeshDestinationRule {
                    name: "reviews-dr".into(),
                    namespace: "alpha".into(),
                    host: "reviews".into(),
                    traffic_policy: None,
                    port_level_settings: HashMap::new(),
                    subsets: Vec::new(),
                    export_to: vec!["*".to_string()],
                },
                MeshDestinationRule {
                    name: "checkout-dr".into(),
                    namespace: "alpha".into(),
                    host: "checkout".into(),
                    traffic_policy: None,
                    port_level_settings: HashMap::new(),
                    subsets: Vec::new(),
                    export_to: vec!["*".to_string()],
                },
            ],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let slice = MeshSlice::from_gateway_config(&config, slice_request_enforced("alpha"));
        assert_eq!(slice.services.len(), 1);
        assert_eq!(slice.services[0].name, "reviews");
        assert_eq!(slice.destination_rules.len(), 1);
        assert_eq!(slice.destination_rules[0].name, "reviews-dr");
    }

    #[test]
    fn sidecar_identity_narrowing_filters_to_admitted_service_workloads() {
        let reviews = make_workload("alpha", "reviews", HashMap::new());
        let checkout = make_workload("alpha", "checkout", HashMap::new());
        let payments = make_workload("alpha", "payments", HashMap::new());
        let mesh = MeshConfig {
            sidecars: vec![make_sidecar(
                "default-sc",
                "alpha",
                None,
                vec![vec!["./reviews"]],
            )],
            services: vec![
                make_service_with_workload_refs(
                    "alpha",
                    "reviews",
                    vec![reviews.spiffe_id.clone(), checkout.spiffe_id.clone()],
                ),
                make_service_with_workload_refs(
                    "alpha",
                    "payments",
                    vec![payments.spiffe_id.clone()],
                ),
            ],
            workloads: vec![reviews.clone(), checkout.clone(), payments],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let slice = MeshSlice::from_gateway_config(
            &config,
            slice_request_enforced_with_identity_narrowing("alpha"),
        );

        assert_eq!(slice.services.len(), 1);
        assert_eq!(slice.services[0].name, "reviews");
        let identities: Vec<_> = slice
            .workloads
            .iter()
            .map(|workload| workload.spiffe_id.as_str())
            .collect();
        assert_eq!(identities, vec![reviews.spiffe_id.as_str()]);
        assert!(
            !slice
                .workloads
                .iter()
                .any(|workload| workload.spiffe_id == checkout.spiffe_id),
            "workloads from non-admitted services must not be retained even if an admitted service references their SPIFFE ID"
        );
    }

    #[test]
    fn sidecar_identity_narrowing_drops_non_admitted_workloads_with_same_spiffe_id() {
        let mut reviews = make_workload("alpha", "reviews", HashMap::new());
        let mut checkout = make_workload("alpha", "checkout", HashMap::new());
        let shared = reviews.spiffe_id.clone();
        checkout.spiffe_id = shared.clone();
        reviews.addresses = vec!["10.10.0.10".into()];
        checkout.addresses = vec!["10.10.0.20".into()];
        let mesh = MeshConfig {
            sidecars: vec![make_sidecar(
                "default-sc",
                "alpha",
                None,
                vec![vec!["./reviews"]],
            )],
            services: vec![
                make_service_with_workload_refs("alpha", "reviews", vec![shared]),
                make_service_with_workload_refs(
                    "alpha",
                    "checkout",
                    vec![checkout.spiffe_id.clone()],
                ),
            ],
            workloads: vec![reviews.clone(), checkout.clone()],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let slice = MeshSlice::from_gateway_config(
            &config,
            slice_request_enforced_with_identity_narrowing("alpha"),
        );

        assert_eq!(slice.services.len(), 1);
        assert_eq!(slice.services[0].name, "reviews");
        assert_eq!(slice.workloads.len(), 1);
        assert_eq!(slice.workloads[0].service_name, "reviews");
        assert_eq!(slice.workloads[0].addresses, vec!["10.10.0.10"]);
    }

    #[test]
    fn sidecar_identity_narrowing_is_independently_flag_gated() {
        let reviews = make_workload("alpha", "reviews", HashMap::new());
        let payments = make_workload("alpha", "payments", HashMap::new());
        let mesh = MeshConfig {
            sidecars: vec![make_sidecar(
                "default-sc",
                "alpha",
                None,
                vec![vec!["./reviews"]],
            )],
            services: vec![
                make_service_with_workload_refs(
                    "alpha",
                    "reviews",
                    vec![reviews.spiffe_id.clone()],
                ),
                make_service_with_workload_refs(
                    "alpha",
                    "payments",
                    vec![payments.spiffe_id.clone()],
                ),
            ],
            workloads: vec![reviews, payments],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let slice = MeshSlice::from_gateway_config(&config, slice_request_enforced("alpha"));

        assert_eq!(slice.services.len(), 1);
        assert_eq!(
            slice.workloads.len(),
            2,
            "FERRUM_MESH_SIDECAR_IDENTITY_NARROWING=false keeps the legacy workload list"
        );
    }

    #[test]
    fn sidecar_identity_narrowing_requires_sidecar_egress_enforcement() {
        let reviews = make_workload("alpha", "reviews", HashMap::new());
        let payments = make_workload("alpha", "payments", HashMap::new());
        let mesh = MeshConfig {
            sidecars: vec![make_sidecar(
                "default-sc",
                "alpha",
                None,
                vec![vec!["./reviews"]],
            )],
            services: vec![
                make_service_with_workload_refs(
                    "alpha",
                    "reviews",
                    vec![reviews.spiffe_id.clone()],
                ),
                make_service_with_workload_refs(
                    "alpha",
                    "payments",
                    vec![payments.spiffe_id.clone()],
                ),
            ],
            workloads: vec![reviews, payments],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let slice =
            MeshSlice::from_gateway_config(&config, slice_request_identity_narrowing_only("alpha"));

        assert_eq!(
            slice.services.len(),
            2,
            "identity narrowing alone must not enable sidecar egress narrowing"
        );
        assert_eq!(
            slice.workloads.len(),
            2,
            "FERRUM_MESH_SIDECAR_IDENTITY_NARROWING=true is a no-op until FERRUM_MESH_SIDECAR_ENFORCED=true"
        );
    }

    #[test]
    fn sidecar_identity_narrowing_drops_workloads_when_no_services_admitted() {
        let reviews = make_workload("alpha", "reviews", HashMap::new());
        let payments = make_workload("alpha", "payments", HashMap::new());
        let mesh = MeshConfig {
            sidecars: vec![make_sidecar("default-sc", "alpha", None, vec![vec!["~/*"]])],
            services: vec![
                make_service_with_workload_refs(
                    "alpha",
                    "reviews",
                    vec![reviews.spiffe_id.clone()],
                ),
                make_service_with_workload_refs(
                    "alpha",
                    "payments",
                    vec![payments.spiffe_id.clone()],
                ),
            ],
            workloads: vec![reviews, payments],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let slice = MeshSlice::from_gateway_config(
            &config,
            slice_request_enforced_with_identity_narrowing("alpha"),
        );

        assert!(
            slice.services.is_empty(),
            "the Sidecar egress scope admits no services"
        );
        assert!(
            slice.workloads.is_empty(),
            "identity narrowing follows the empty admitted-service set"
        );
    }

    #[test]
    fn sidecar_identity_narrowing_drops_workloads_when_services_have_no_refs() {
        let reviews = make_workload("alpha", "reviews", HashMap::new());
        let payments = make_workload("alpha", "payments", HashMap::new());
        let mesh = MeshConfig {
            sidecars: vec![make_sidecar(
                "default-sc",
                "alpha",
                None,
                vec![vec!["./reviews"]],
            )],
            services: vec![
                make_service("alpha", "reviews"),
                make_service_with_workload_refs(
                    "alpha",
                    "payments",
                    vec![payments.spiffe_id.clone()],
                ),
            ],
            workloads: vec![reviews, payments],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let slice = MeshSlice::from_gateway_config(
            &config,
            slice_request_enforced_with_identity_narrowing("alpha"),
        );

        assert_eq!(slice.services.len(), 1);
        assert_eq!(slice.services[0].name, "reviews");
        assert!(
            slice.workloads.is_empty(),
            "admitted services without workload refs yield an empty reachable identity set"
        );
    }

    #[test]
    fn sidecar_identity_narrowing_preserves_trust_bundles_for_inbound_mtls() {
        let reviews = make_workload("alpha", "reviews", HashMap::new());
        let filtered = make_workload("alpha", "filtered", HashMap::new());
        let mesh = MeshConfig {
            sidecars: vec![make_sidecar(
                "default-sc",
                "alpha",
                None,
                vec![vec!["./reviews"]],
            )],
            services: vec![make_service_with_workload_refs(
                "alpha",
                "reviews",
                vec![reviews.spiffe_id.clone()],
            )],
            workloads: vec![reviews, filtered.clone()],
            trust_bundles: Some(make_trust_bundle_set()),
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let slice = MeshSlice::from_gateway_config(
            &config,
            slice_request_enforced_with_identity_narrowing("alpha"),
        );

        assert!(
            !slice
                .workloads
                .iter()
                .any(|workload| workload.spiffe_id == filtered.spiffe_id),
            "identity narrowing should remove workloads not referenced by admitted services"
        );
        assert!(
            slice.trust_bundles.is_some(),
            "inbound mTLS peer validation uses trust bundles, so narrowing workloads must not drop them"
        );
    }

    #[test]
    fn sidecar_narrowing_filters_service_ports_by_egress_port() {
        let mesh = MeshConfig {
            sidecars: vec![make_sidecar_with_ports(
                "ports-sc",
                "alpha",
                None,
                vec![
                    (vec!["./reviews"], Some(8080)),
                    (vec!["*/api.example.com"], Some(8443)),
                ],
            )],
            services: vec![make_service_with_ports("alpha", "reviews", &[80, 8080])],
            service_entries: vec![make_se_with_host_and_ports(
                "api",
                "alpha",
                "api.example.com",
                &[443, 8443],
                vec!["*".into()],
            )],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let slice = MeshSlice::from_gateway_config(&config, slice_request_enforced("alpha"));
        assert_eq!(slice.services.len(), 1);
        assert_eq!(port_numbers(&slice.services[0].ports), vec![8080]);
        assert_eq!(slice.service_entries.len(), 1);
        assert_eq!(port_numbers(&slice.service_entries[0].ports), vec![8443]);
    }

    #[test]
    fn sidecar_narrowing_preserves_service_entry_host_port_pairs() {
        let mesh = MeshConfig {
            sidecars: vec![make_sidecar_with_ports(
                "ports-sc",
                "alpha",
                None,
                vec![
                    (vec!["*/api.example.com"], Some(443)),
                    (vec!["*/db.example.com"], Some(5432)),
                ],
            )],
            service_entries: vec![ServiceEntry {
                name: "external".into(),
                namespace: "alpha".into(),
                hosts: vec!["api.example.com".into(), "db.example.com".into()],
                endpoints: Vec::new(),
                resolution: crate::modes::mesh::config::Resolution::None,
                location: ServiceEntryLocation::MeshExternal,
                ports: vec![
                    ServicePort {
                        port: 443,
                        protocol: AppProtocol::Http2,
                        name: None,
                        target_port: None,
                    },
                    ServicePort {
                        port: 5432,
                        protocol: AppProtocol::Tcp,
                        name: None,
                        target_port: None,
                    },
                ],
                export_to: vec!["*".into()],
                workload_selector: None,
            }],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let slice = MeshSlice::from_gateway_config(&config, slice_request_enforced("alpha"));

        let mut ports_by_host = BTreeMap::new();
        for entry in &slice.service_entries {
            assert_eq!(entry.hosts.len(), 1);
            ports_by_host.insert(entry.hosts[0].as_str(), port_numbers(&entry.ports));
        }
        assert_eq!(ports_by_host.get("api.example.com"), Some(&vec![443]));
        assert_eq!(ports_by_host.get("db.example.com"), Some(&vec![5432]));
    }

    #[test]
    fn sidecar_narrowing_drops_service_when_all_ports_filtered_out() {
        let mesh = MeshConfig {
            sidecars: vec![make_sidecar_with_ports(
                "ports-sc",
                "alpha",
                None,
                vec![(vec!["./reviews"], Some(9090))],
            )],
            services: vec![make_service_with_ports("alpha", "reviews", &[80, 8080])],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let slice = MeshSlice::from_gateway_config(&config, slice_request_enforced("alpha"));
        assert!(slice.services.is_empty());
    }

    #[test]
    fn sidecar_narrowing_keeps_host_admitted_service_with_no_declared_ports() {
        let mesh = MeshConfig {
            sidecars: vec![make_sidecar(
                "host-sc",
                "alpha",
                None,
                vec![vec!["./reviews"]],
            )],
            services: vec![make_service_with_ports("alpha", "reviews", &[])],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let slice = MeshSlice::from_gateway_config(&config, slice_request_enforced("alpha"));
        assert_eq!(slice.services.len(), 1);
        assert!(slice.services[0].ports.is_empty());
    }

    #[test]
    fn sidecar_narrowing_keeps_host_admitted_service_entry_with_no_declared_ports() {
        let mesh = MeshConfig {
            sidecars: vec![make_sidecar(
                "host-sc",
                "alpha",
                None,
                vec![vec!["*/api.example.com"]],
            )],
            service_entries: vec![make_se_with_host_and_ports(
                "api",
                "alpha",
                "api.example.com",
                &[],
                vec!["*".into()],
            )],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let slice = MeshSlice::from_gateway_config(&config, slice_request_enforced("alpha"));
        assert_eq!(slice.service_entries.len(), 1);
        assert!(slice.service_entries[0].ports.is_empty());
    }

    #[test]
    fn sidecar_narrowing_keeps_all_ports_when_egress_has_no_port() {
        let mesh = MeshConfig {
            sidecars: vec![make_sidecar(
                "ports-sc",
                "alpha",
                None,
                vec![vec!["./reviews"]],
            )],
            services: vec![make_service_with_ports("alpha", "reviews", &[80, 8080])],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let slice = MeshSlice::from_gateway_config(&config, slice_request_enforced("alpha"));
        assert_eq!(slice.services.len(), 1);
        assert_eq!(port_numbers(&slice.services[0].ports), vec![80, 8080]);
    }

    #[test]
    fn sidecar_narrowing_unions_ports_across_egress_entries() {
        let mesh = MeshConfig {
            sidecars: vec![make_sidecar_with_ports(
                "ports-sc",
                "alpha",
                None,
                vec![
                    (vec!["./reviews"], Some(8080)),
                    (vec!["./reviews"], Some(80)),
                ],
            )],
            services: vec![make_service_with_ports(
                "alpha",
                "reviews",
                &[80, 8080, 9090],
            )],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let slice = MeshSlice::from_gateway_config(&config, slice_request_enforced("alpha"));
        assert_eq!(slice.services.len(), 1);
        assert_eq!(port_numbers(&slice.services[0].ports), vec![80, 8080]);
    }

    #[test]
    fn sidecar_narrowing_specific_port_overrides_portless_host_entry_for_that_port() {
        let mesh = MeshConfig {
            sidecars: vec![make_sidecar_with_ports(
                "ports-sc",
                "alpha",
                None,
                vec![(vec!["./*"], None), (vec!["./payments"], Some(443))],
            )],
            services: vec![
                make_service_with_ports("alpha", "reviews", &[80, 443]),
                make_service_with_ports("alpha", "payments", &[443]),
            ],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let slice = MeshSlice::from_gateway_config(&config, slice_request_enforced("alpha"));

        let reviews = slice
            .services
            .iter()
            .find(|service| service.name == "reviews")
            .expect("reviews service");
        assert_eq!(
            port_numbers(&reviews.ports),
            vec![80],
            "portless ./ * should not admit 443 when a specific 443 listener exists"
        );
        let payments = slice
            .services
            .iter()
            .find(|service| service.name == "payments")
            .expect("payments service");
        assert_eq!(port_numbers(&payments.ports), vec![443]);
    }

    #[test]
    fn sidecar_narrowing_destination_rules_ignore_port() {
        let mesh = MeshConfig {
            sidecars: vec![make_sidecar_with_ports(
                "ports-sc",
                "alpha",
                None,
                vec![(vec!["./reviews"], Some(9090))],
            )],
            services: vec![make_service_with_ports("alpha", "reviews", &[80])],
            destination_rules: vec![MeshDestinationRule {
                name: "reviews-dr".into(),
                namespace: "alpha".into(),
                host: "reviews".into(),
                traffic_policy: None,
                port_level_settings: HashMap::new(),
                subsets: Vec::new(),
                export_to: vec!["*".to_string()],
            }],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let slice = MeshSlice::from_gateway_config(&config, slice_request_enforced("alpha"));
        assert!(slice.services.is_empty());
        assert_eq!(slice.destination_rules.len(), 1);
        assert_eq!(slice.destination_rules[0].name, "reviews-dr");
    }

    #[test]
    fn sidecar_narrowing_matches_mesh_service_fqdn_alias() {
        // Operators commonly scope Kubernetes Services by FQDN in Sidecar
        // hosts. MeshService stores only name + namespace, so the slice
        // builder must synthesize DNS aliases before matching.
        let mesh = MeshConfig {
            sidecars: vec![make_sidecar(
                "default-sc",
                "alpha",
                None,
                vec![vec!["./reviews.alpha.svc.cluster.local"]],
            )],
            services: vec![
                make_service("alpha", "reviews"),
                make_service("alpha", "checkout"),
            ],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let slice = MeshSlice::from_gateway_config(&config, slice_request_enforced("alpha"));
        assert_eq!(slice.services.len(), 1);
        assert_eq!(slice.services[0].name, "reviews");
    }

    #[test]
    fn sidecar_narrowing_uses_cluster_domain_for_mesh_service_fqdn_alias() {
        let mesh = MeshConfig {
            sidecars: vec![make_sidecar(
                "default-sc",
                "alpha",
                None,
                vec![vec!["./reviews.alpha.svc.corp.local"]],
            )],
            services: vec![
                make_service("alpha", "reviews"),
                make_service("alpha", "checkout"),
            ],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let request = slice_request_enforced("alpha").with_cluster_domain("corp.local".to_string());
        let slice = MeshSlice::from_gateway_config(&config, request);
        assert_eq!(slice.services.len(), 1);
        assert_eq!(slice.services[0].name, "reviews");
    }

    #[test]
    fn sidecar_narrowing_matches_destination_rule_short_host_against_fqdn_scope() {
        let mesh = MeshConfig {
            sidecars: vec![make_sidecar(
                "default-sc",
                "alpha",
                None,
                vec![vec!["./reviews.alpha.svc.cluster.local"]],
            )],
            destination_rules: vec![
                MeshDestinationRule {
                    name: "reviews-dr".into(),
                    namespace: "alpha".into(),
                    host: "reviews".into(),
                    traffic_policy: None,
                    port_level_settings: HashMap::new(),
                    subsets: Vec::new(),
                    export_to: vec!["*".to_string()],
                },
                MeshDestinationRule {
                    name: "checkout-dr".into(),
                    namespace: "alpha".into(),
                    host: "checkout".into(),
                    traffic_policy: None,
                    port_level_settings: HashMap::new(),
                    subsets: Vec::new(),
                    export_to: vec!["*".to_string()],
                },
            ],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let slice = MeshSlice::from_gateway_config(&config, slice_request_enforced("alpha"));
        assert_eq!(slice.destination_rules.len(), 1);
        assert_eq!(slice.destination_rules[0].name, "reviews-dr");
    }

    #[test]
    fn sidecar_narrowing_matches_destination_rule_fqdn_host_against_short_scope() {
        let mesh = MeshConfig {
            sidecars: vec![make_sidecar(
                "default-sc",
                "alpha",
                None,
                vec![vec!["./reviews"]],
            )],
            services: vec![
                make_service("alpha", "reviews"),
                make_service("alpha", "checkout"),
            ],
            destination_rules: vec![
                MeshDestinationRule {
                    name: "reviews-dr".into(),
                    namespace: "alpha".into(),
                    host: "reviews.alpha.svc.cluster.local".into(),
                    traffic_policy: None,
                    port_level_settings: HashMap::new(),
                    subsets: Vec::new(),
                    export_to: vec!["*".to_string()],
                },
                MeshDestinationRule {
                    name: "checkout-dr".into(),
                    namespace: "alpha".into(),
                    host: "checkout.alpha.svc.cluster.local".into(),
                    traffic_policy: None,
                    port_level_settings: HashMap::new(),
                    subsets: Vec::new(),
                    export_to: vec!["*".to_string()],
                },
            ],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let slice = MeshSlice::from_gateway_config(&config, slice_request_enforced("alpha"));
        assert_eq!(slice.destination_rules.len(), 1);
        assert_eq!(slice.destination_rules[0].name, "reviews-dr");
    }

    #[test]
    fn sidecar_narrowing_matches_destination_rule_target_namespace() {
        let mesh = MeshConfig {
            sidecars: vec![make_sidecar(
                "default-sc",
                "alpha",
                None,
                vec![vec!["beta/*"]],
            )],
            services: vec![make_service("beta", "reviews")],
            destination_rules: vec![
                MeshDestinationRule {
                    name: "beta-reviews-dr".into(),
                    namespace: "alpha".into(),
                    host: "reviews.beta.svc.cluster.local".into(),
                    traffic_policy: None,
                    port_level_settings: HashMap::new(),
                    subsets: Vec::new(),
                    export_to: vec!["*".to_string()],
                },
                MeshDestinationRule {
                    name: "gamma-checkout-dr".into(),
                    namespace: "alpha".into(),
                    host: "checkout.gamma.svc.cluster.local".into(),
                    traffic_policy: None,
                    port_level_settings: HashMap::new(),
                    subsets: Vec::new(),
                    export_to: vec!["*".to_string()],
                },
            ],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let slice = MeshSlice::from_gateway_config(&config, slice_request_enforced("alpha"));
        assert_eq!(slice.destination_rules.len(), 1);
        assert_eq!(slice.destination_rules[0].name, "beta-reviews-dr");
    }

    #[test]
    fn sidecar_narrowing_infers_destination_rule_fqdn_namespace_without_service_registry() {
        let mesh = MeshConfig {
            sidecars: vec![make_sidecar(
                "default-sc",
                "alpha",
                None,
                vec![vec!["beta/*"]],
            )],
            destination_rules: vec![MeshDestinationRule {
                name: "beta-reviews-dr".into(),
                namespace: "alpha".into(),
                host: "reviews.beta.svc.cluster.local".into(),
                traffic_policy: None,
                port_level_settings: HashMap::new(),
                subsets: Vec::new(),
                export_to: vec!["*".to_string()],
            }],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let slice = MeshSlice::from_gateway_config(&config, slice_request_enforced("alpha"));
        assert_eq!(slice.destination_rules.len(), 1);
        assert_eq!(slice.destination_rules[0].name, "beta-reviews-dr");
    }

    #[test]
    fn sidecar_narrowing_matches_destination_rule_namespace_qualified_host() {
        let mesh = MeshConfig {
            sidecars: vec![make_sidecar(
                "default-sc",
                "alpha",
                None,
                vec![vec!["beta/*"]],
            )],
            services: vec![make_service("beta", "reviews")],
            destination_rules: vec![
                MeshDestinationRule {
                    name: "beta-reviews-dr".into(),
                    namespace: "alpha".into(),
                    host: "reviews.beta".into(),
                    traffic_policy: None,
                    port_level_settings: HashMap::new(),
                    subsets: Vec::new(),
                    export_to: vec!["*".to_string()],
                },
                MeshDestinationRule {
                    name: "gamma-checkout-dr".into(),
                    namespace: "alpha".into(),
                    host: "checkout.gamma".into(),
                    traffic_policy: None,
                    port_level_settings: HashMap::new(),
                    subsets: Vec::new(),
                    export_to: vec!["*".to_string()],
                },
            ],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let slice = MeshSlice::from_gateway_config(&config, slice_request_enforced("alpha"));
        assert_eq!(slice.destination_rules.len(), 1);
        assert_eq!(slice.destination_rules[0].name, "beta-reviews-dr");
    }

    #[test]
    fn sidecar_narrowing_keeps_external_two_label_destination_rule_literal() {
        let mesh = MeshConfig {
            sidecars: vec![make_sidecar(
                "default-sc",
                "alpha",
                None,
                vec![vec!["./example.com"]],
            )],
            services: vec![make_service("com", "unrelated")],
            destination_rules: vec![MeshDestinationRule {
                name: "external-dr".into(),
                namespace: "alpha".into(),
                host: "example.com".into(),
                traffic_policy: None,
                port_level_settings: HashMap::new(),
                subsets: Vec::new(),
                export_to: vec!["*".to_string()],
            }],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let slice = MeshSlice::from_gateway_config(&config, slice_request_enforced("alpha"));
        assert_eq!(slice.destination_rules.len(), 1);
        assert_eq!(slice.destination_rules[0].name, "external-dr");
    }

    #[test]
    fn sidecar_narrowing_keeps_long_external_destination_rule_literal() {
        let mesh = MeshConfig {
            sidecars: vec![make_sidecar(
                "default-sc",
                "alpha",
                None,
                vec![vec!["./reviews.alpha.external.com"]],
            )],
            services: vec![make_service("alpha", "reviews")],
            destination_rules: vec![MeshDestinationRule {
                name: "external-dr".into(),
                namespace: "alpha".into(),
                host: "reviews.alpha.external.com".into(),
                traffic_policy: None,
                port_level_settings: HashMap::new(),
                subsets: Vec::new(),
                export_to: vec!["*".to_string()],
            }],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let slice = MeshSlice::from_gateway_config(&config, slice_request_enforced("alpha"));
        assert_eq!(slice.destination_rules.len(), 1);
        assert_eq!(slice.destination_rules[0].name, "external-dr");
    }

    #[test]
    fn sidecar_narrowing_does_not_treat_dot_svc_host_as_external_literal() {
        // `api.foo.svc` structurally names the in-cluster Service `foo/api`.
        // A ServiceEntry in `alpha` cannot claim that host and make `alpha`
        // its owner; the Sidecar's `./...` scope therefore does not admit it.
        let mesh = MeshConfig {
            sidecars: vec![make_sidecar(
                "default-sc",
                "alpha",
                None,
                vec![vec!["./api.foo.svc"]],
            )],
            services: vec![make_service("alpha", "reviews")],
            service_entries: vec![make_se_with_host(
                "api-foo",
                "alpha",
                "api.foo.svc",
                vec!["*".into()],
            )],
            destination_rules: vec![MeshDestinationRule {
                name: "external-dr".into(),
                namespace: "alpha".into(),
                host: "api.foo.svc".into(),
                traffic_policy: None,
                port_level_settings: HashMap::new(),
                subsets: Vec::new(),
                export_to: vec!["*".to_string()],
            }],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let slice = MeshSlice::from_gateway_config(&config, slice_request_enforced("alpha"));
        assert!(slice.destination_rules.is_empty());
    }

    #[test]
    fn sidecar_narrowing_ignores_invisible_service_entry_host_for_destination_rule_scope() {
        let mesh = MeshConfig {
            sidecars: vec![make_sidecar(
                "default-sc",
                "alpha",
                None,
                vec![vec!["beta/*"]],
            )],
            service_entries: vec![make_se_with_host(
                "private-foo",
                "beta",
                "foo.beta.svc",
                vec![".".into()],
            )],
            destination_rules: vec![MeshDestinationRule {
                name: "beta-foo-dr".into(),
                namespace: "alpha".into(),
                host: "foo.beta.svc".into(),
                traffic_policy: None,
                port_level_settings: HashMap::new(),
                subsets: Vec::new(),
                export_to: vec!["*".to_string()],
            }],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let slice = MeshSlice::from_gateway_config(&config, slice_request_enforced("alpha"));
        assert_eq!(slice.destination_rules.len(), 1);
        assert_eq!(slice.destination_rules[0].name, "beta-foo-dr");
    }

    #[test]
    fn sidecar_narrowing_rejects_destination_rule_from_unrelated_namespace() {
        // Istio DestinationRule lookup namespaces are {client, target
        // service, root}. A DR declared in `gamma` targeting
        // `reviews.beta` must NOT be imported into an `alpha` workload's
        // slice even if its Sidecar admits `beta/*` — `gamma` is none of
        // the lookup namespaces.
        let mesh = MeshConfig {
            sidecars: vec![make_sidecar(
                "default-sc",
                "alpha",
                None,
                vec![vec!["beta/*"]],
            )],
            services: vec![make_service("beta", "reviews")],
            destination_rules: vec![MeshDestinationRule {
                name: "cross-ns-dr".into(),
                namespace: "gamma".into(),
                host: "reviews.beta.svc.cluster.local".into(),
                traffic_policy: None,
                port_level_settings: HashMap::new(),
                subsets: Vec::new(),
                export_to: vec!["*".to_string()],
            }],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let slice = MeshSlice::from_gateway_config(&config, slice_request_enforced("alpha"));
        assert!(slice.destination_rules.is_empty());
    }

    #[test]
    fn sidecar_narrowing_keeps_only_the_winning_client_namespace_tier() {
        // The client namespace (`alpha`) is the first matching lookup tier,
        // so the target-service (`beta`) and unrelated (`gamma`) rules are
        // both excluded from the resolved slice for this destination.
        let mesh = MeshConfig {
            sidecars: vec![make_sidecar(
                "default-sc",
                "alpha",
                None,
                vec![vec!["beta/*"]],
            )],
            services: vec![make_service("beta", "reviews")],
            destination_rules: vec![
                MeshDestinationRule {
                    name: "from-client-ns".into(),
                    namespace: "alpha".into(),
                    host: "reviews.beta.svc.cluster.local".into(),
                    traffic_policy: None,
                    port_level_settings: HashMap::new(),
                    subsets: Vec::new(),
                    export_to: vec!["*".to_string()],
                },
                MeshDestinationRule {
                    name: "from-target-ns".into(),
                    namespace: "beta".into(),
                    host: "reviews.beta.svc.cluster.local".into(),
                    traffic_policy: None,
                    port_level_settings: HashMap::new(),
                    subsets: Vec::new(),
                    export_to: vec!["*".to_string()],
                },
                MeshDestinationRule {
                    name: "from-unrelated-ns".into(),
                    namespace: "gamma".into(),
                    host: "reviews.beta.svc.cluster.local".into(),
                    traffic_policy: None,
                    port_level_settings: HashMap::new(),
                    subsets: Vec::new(),
                    export_to: vec!["*".to_string()],
                },
            ],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let slice = MeshSlice::from_gateway_config(&config, slice_request_enforced("alpha"));
        let names: BTreeSet<&str> = slice
            .destination_rules
            .iter()
            .map(|dr| dr.name.as_str())
            .collect();
        assert_eq!(names.len(), 1);
        assert!(names.contains("from-client-ns"));
        assert!(!names.contains("from-target-ns"));
        assert!(!names.contains("from-unrelated-ns"));
    }

    #[test]
    fn sidecar_resolution_prefers_workload_scoped_over_namespace_default() {
        // A workload that matches both a workload-scoped and a namespace-
        // default Sidecar should get the workload-scoped one.
        let mesh = MeshConfig {
            sidecars: vec![
                // Namespace default — admits everything.
                make_sidecar("ns-default", "alpha", None, vec![vec!["*/*"]]),
                // Workload-scoped — admits only `reviews`.
                make_sidecar(
                    "frontend-only",
                    "alpha",
                    Some(WorkloadSelector {
                        labels: HashMap::from([("app".into(), "frontend".into())]),
                        namespace: None,
                    }),
                    vec![vec!["./reviews.alpha.svc.cluster.local"]],
                ),
            ],
            service_entries: vec![
                make_se_with_host(
                    "reviews",
                    "alpha",
                    "reviews.alpha.svc.cluster.local",
                    vec!["*".into()],
                ),
                make_se_with_host(
                    "other",
                    "alpha",
                    "other.alpha.svc.cluster.local",
                    vec!["*".into()],
                ),
            ],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let labels = BTreeMap::from([("app".into(), "frontend".into())]);
        let slice = MeshSlice::from_gateway_config(
            &config,
            slice_request_enforced_with_labels("alpha", labels),
        );
        assert_eq!(
            slice.service_entries.len(),
            1,
            "workload-scoped sidecar should win over namespace-default"
        );
        assert_eq!(slice.service_entries[0].name, "reviews");
    }

    #[test]
    fn sidecar_omitted_egress_inherits_namespace_default_scope() {
        let mesh = MeshConfig {
            sidecars: vec![
                make_sidecar(
                    "ns-default",
                    "alpha",
                    None,
                    vec![vec!["./reviews.alpha.svc.cluster.local"]],
                ),
                make_inheriting_sidecar(
                    "frontend-ingress-only",
                    "alpha",
                    WorkloadSelector {
                        labels: HashMap::from([("app".into(), "frontend".into())]),
                        namespace: Some("alpha".into()),
                    },
                ),
            ],
            service_entries: vec![
                make_se_with_host(
                    "reviews",
                    "alpha",
                    "reviews.alpha.svc.cluster.local",
                    vec!["*".into()],
                ),
                make_se_with_host(
                    "checkout",
                    "alpha",
                    "checkout.alpha.svc.cluster.local",
                    vec!["*".into()],
                ),
            ],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let labels = BTreeMap::from([("app".into(), "frontend".into())]);
        let slice = MeshSlice::from_gateway_config(
            &config,
            slice_request_enforced_with_labels("alpha", labels),
        );
        assert_eq!(slice.service_entries.len(), 1);
        assert_eq!(slice.service_entries[0].name, "reviews");
    }

    #[test]
    fn sidecar_omitted_egress_without_namespace_default_is_noop() {
        let mesh = MeshConfig {
            sidecars: vec![make_inheriting_sidecar(
                "frontend-ingress-only",
                "alpha",
                WorkloadSelector {
                    labels: HashMap::from([("app".into(), "frontend".into())]),
                    namespace: Some("alpha".into()),
                },
            )],
            service_entries: vec![
                make_se_with_host(
                    "reviews",
                    "alpha",
                    "reviews.alpha.svc.cluster.local",
                    vec!["*".into()],
                ),
                make_se_with_host(
                    "checkout",
                    "alpha",
                    "checkout.alpha.svc.cluster.local",
                    vec!["*".into()],
                ),
            ],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let labels = BTreeMap::from([("app".into(), "frontend".into())]);
        let slice = MeshSlice::from_gateway_config(
            &config,
            slice_request_enforced_with_labels("alpha", labels),
        );
        assert_eq!(slice.service_entries.len(), 2);
    }

    #[test]
    fn sidecar_root_namespace_default_applies_when_namespace_has_no_sidecar() {
        let mesh = MeshConfig {
            sidecars: vec![make_sidecar(
                "mesh-default",
                "istio-system",
                None,
                vec![vec!["beta/*"]],
            )],
            service_entries: vec![
                make_se_with_host(
                    "reviews-beta",
                    "beta",
                    "reviews.beta.svc.cluster.local",
                    vec!["*".into()],
                ),
                make_se_with_host(
                    "payments-gamma",
                    "gamma",
                    "payments.gamma.svc.cluster.local",
                    vec!["*".into()],
                ),
            ],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let slice = MeshSlice::from_gateway_config(&config, slice_request_enforced("alpha"));
        assert_eq!(slice.service_entries.len(), 1);
        assert_eq!(slice.service_entries[0].name, "reviews-beta");
    }

    #[test]
    fn sidecar_root_namespace_default_same_namespace_host_uses_workload_namespace() {
        let mesh = MeshConfig {
            sidecars: vec![make_sidecar(
                "mesh-default",
                "istio-system",
                None,
                vec![vec!["./*"]],
            )],
            service_entries: vec![
                make_se_with_host(
                    "reviews-alpha",
                    "alpha",
                    "reviews.alpha.svc.cluster.local",
                    vec!["*".into()],
                ),
                make_se_with_host(
                    "control-root",
                    "istio-system",
                    "control.istio-system.svc.cluster.local",
                    vec!["*".into()],
                ),
            ],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let slice = MeshSlice::from_gateway_config(&config, slice_request_enforced("alpha"));

        assert_eq!(slice.service_entries.len(), 1);
        assert_eq!(slice.service_entries[0].name, "reviews-alpha");
    }

    #[test]
    fn sidecar_root_namespace_explicit_mesh_wide_selector_applies_across_namespaces() {
        let mesh = MeshConfig {
            sidecars: vec![
                make_sidecar("namespace-default", "alpha", None, vec![vec!["gamma/*"]]),
                make_sidecar(
                    "mesh-frontend",
                    "istio-system",
                    Some(WorkloadSelector {
                        labels: HashMap::from([("app".into(), "frontend".into())]),
                        namespace: None,
                    }),
                    vec![vec!["beta/*"]],
                ),
            ],
            service_entries: vec![
                make_se_with_host(
                    "reviews-beta",
                    "beta",
                    "reviews.beta.svc.cluster.local",
                    vec!["*".into()],
                ),
                make_se_with_host(
                    "payments-gamma",
                    "gamma",
                    "payments.gamma.svc.cluster.local",
                    vec!["*".into()],
                ),
            ],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let labels = BTreeMap::from([("app".into(), "frontend".into())]);
        let slice = MeshSlice::from_gateway_config(
            &config,
            slice_request_enforced_with_labels("alpha", labels),
        );
        assert_eq!(slice.service_entries.len(), 1);
        assert_eq!(slice.service_entries[0].name, "reviews-beta");
    }

    #[test]
    fn sidecar_root_namespace_namespaced_selector_does_not_apply_across_namespaces() {
        let mesh = MeshConfig {
            sidecars: vec![
                make_sidecar("namespace-default", "alpha", None, vec![vec!["gamma/*"]]),
                make_sidecar(
                    "mesh-frontend",
                    "istio-system",
                    Some(WorkloadSelector {
                        labels: HashMap::from([("app".into(), "frontend".into())]),
                        namespace: Some("istio-system".into()),
                    }),
                    vec![vec!["beta/*"]],
                ),
            ],
            service_entries: vec![
                make_se_with_host(
                    "reviews-beta",
                    "beta",
                    "reviews.beta.svc.cluster.local",
                    vec!["*".into()],
                ),
                make_se_with_host(
                    "payments-gamma",
                    "gamma",
                    "payments.gamma.svc.cluster.local",
                    vec!["*".into()],
                ),
            ],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let labels = BTreeMap::from([("app".into(), "frontend".into())]);
        let slice = MeshSlice::from_gateway_config(
            &config,
            slice_request_enforced_with_labels("alpha", labels),
        );
        assert_eq!(slice.service_entries.len(), 1);
        assert_eq!(slice.service_entries[0].name, "payments-gamma");
    }

    #[test]
    fn sidecar_namespace_default_wins_over_root_namespace_default() {
        let mesh = MeshConfig {
            sidecars: vec![
                make_sidecar("mesh-default", "istio-system", None, vec![vec!["beta/*"]]),
                make_sidecar("namespace-default", "alpha", None, vec![vec!["gamma/*"]]),
            ],
            service_entries: vec![
                make_se_with_host(
                    "reviews-beta",
                    "beta",
                    "reviews.beta.svc.cluster.local",
                    vec!["*".into()],
                ),
                make_se_with_host(
                    "payments-gamma",
                    "gamma",
                    "payments.gamma.svc.cluster.local",
                    vec!["*".into()],
                ),
            ],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let slice = MeshSlice::from_gateway_config(&config, slice_request_enforced("alpha"));
        assert_eq!(slice.service_entries.len(), 1);
        assert_eq!(slice.service_entries[0].name, "payments-gamma");
    }

    #[test]
    fn sidecar_namespace_default_with_omitted_egress_falls_back_to_root_default() {
        let mesh = MeshConfig {
            sidecars: vec![
                make_sidecar("mesh-default", "istio-system", None, vec![vec!["beta/*"]]),
                MeshSidecar {
                    name: "namespace-default".into(),
                    namespace: "alpha".into(),
                    workload_selector: None,
                    egress_inherits_defaults: true,
                    egress: Vec::new(),
                    ingress_declared: false,
                    ingress: Vec::new(),
                    outbound_traffic_policy: None,
                },
            ],
            service_entries: vec![
                make_se_with_host(
                    "reviews-alpha",
                    "alpha",
                    "reviews.alpha.svc.cluster.local",
                    vec!["*".into()],
                ),
                make_se_with_host(
                    "reviews-beta",
                    "beta",
                    "reviews.beta.svc.cluster.local",
                    vec!["*".into()],
                ),
            ],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let slice = MeshSlice::from_gateway_config(&config, slice_request_enforced("alpha"));
        let names: BTreeSet<&str> = slice
            .service_entries
            .iter()
            .map(|entry| entry.name.as_str())
            .collect();
        assert_eq!(names, BTreeSet::from(["reviews-beta"]));
    }

    #[test]
    fn sidecar_workload_scoped_inherits_root_default_when_namespace_default_absent() {
        let mesh = MeshConfig {
            sidecars: vec![
                make_sidecar("mesh-default", "istio-system", None, vec![vec!["beta/*"]]),
                make_inheriting_sidecar(
                    "frontend-ingress-only",
                    "alpha",
                    WorkloadSelector {
                        labels: HashMap::from([("app".into(), "frontend".into())]),
                        namespace: Some("alpha".into()),
                    },
                ),
            ],
            service_entries: vec![
                make_se_with_host(
                    "reviews-beta",
                    "beta",
                    "reviews.beta.svc.cluster.local",
                    vec!["*".into()],
                ),
                make_se_with_host(
                    "payments-gamma",
                    "gamma",
                    "payments.gamma.svc.cluster.local",
                    vec!["*".into()],
                ),
            ],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let labels = BTreeMap::from([("app".into(), "frontend".into())]);
        let slice = MeshSlice::from_gateway_config(
            &config,
            slice_request_enforced_with_labels("alpha", labels),
        );
        assert_eq!(slice.service_entries.len(), 1);
        assert_eq!(slice.service_entries[0].name, "reviews-beta");
    }

    #[test]
    fn sidecar_workload_scoped_with_inheriting_root_default_is_noop() {
        let mesh = MeshConfig {
            sidecars: vec![
                MeshSidecar {
                    name: "mesh-default".into(),
                    namespace: "istio-system".into(),
                    workload_selector: None,
                    egress_inherits_defaults: true,
                    egress: Vec::new(),
                    ingress_declared: false,
                    ingress: Vec::new(),
                    outbound_traffic_policy: None,
                },
                make_inheriting_sidecar(
                    "frontend-ingress-only",
                    "alpha",
                    WorkloadSelector {
                        labels: HashMap::from([("app".into(), "frontend".into())]),
                        namespace: Some("alpha".into()),
                    },
                ),
            ],
            service_entries: vec![
                make_se_with_host(
                    "reviews-beta",
                    "beta",
                    "reviews.beta.svc.cluster.local",
                    vec!["*".into()],
                ),
                make_se_with_host(
                    "payments-gamma",
                    "gamma",
                    "payments.gamma.svc.cluster.local",
                    vec!["*".into()],
                ),
            ],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let labels = BTreeMap::from([("app".into(), "frontend".into())]);
        let slice = MeshSlice::from_gateway_config(
            &config,
            slice_request_enforced_with_labels("alpha", labels),
        );
        let names: BTreeSet<&str> = slice
            .service_entries
            .iter()
            .map(|entry| entry.name.as_str())
            .collect();
        assert_eq!(names, BTreeSet::from(["payments-gamma", "reviews-beta"]));
    }

    #[test]
    fn sidecar_root_namespace_default_tiebreak_uses_ascii_smallest_name() {
        let mesh = MeshConfig {
            sidecars: vec![
                make_sidecar("b-default", "istio-system", None, vec![vec!["beta/*"]]),
                make_sidecar("a-default", "istio-system", None, vec![vec!["gamma/*"]]),
            ],
            service_entries: vec![
                make_se_with_host(
                    "reviews-beta",
                    "beta",
                    "reviews.beta.svc.cluster.local",
                    vec!["*".into()],
                ),
                make_se_with_host(
                    "payments-gamma",
                    "gamma",
                    "payments.gamma.svc.cluster.local",
                    vec!["*".into()],
                ),
            ],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let slice = MeshSlice::from_gateway_config(&config, slice_request_enforced("alpha"));
        assert_eq!(slice.service_entries.len(), 1);
        assert_eq!(slice.service_entries[0].name, "payments-gamma");
    }

    #[test]
    fn sidecar_root_namespace_default_uses_mesh_config_root_namespace() {
        let mesh = MeshConfig {
            istio_root_namespace: "istio-config".into(),
            sidecars: vec![make_sidecar(
                "mesh-default",
                "istio-config",
                None,
                vec![vec!["beta/*"]],
            )],
            service_entries: vec![
                make_se_with_host(
                    "reviews-beta",
                    "beta",
                    "reviews.beta.svc.cluster.local",
                    vec!["*".into()],
                ),
                make_se_with_host(
                    "payments-gamma",
                    "gamma",
                    "payments.gamma.svc.cluster.local",
                    vec!["*".into()],
                ),
            ],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let slice = MeshSlice::from_gateway_config(&config, slice_request_enforced("alpha"));
        assert_eq!(slice.service_entries.len(), 1);
        assert_eq!(slice.service_entries[0].name, "reviews-beta");
    }

    #[test]
    fn sidecar_with_empty_egress_blocks_everything() {
        // Native/file MeshSidecar with an explicit empty egress list trims all
        // egress config. Kubernetes omitted spec.egress sets
        // `egress_inherits_defaults` instead.
        let mesh = MeshConfig {
            sidecars: vec![MeshSidecar {
                name: "block-all".into(),
                namespace: "alpha".into(),
                workload_selector: None,
                egress_inherits_defaults: false,
                egress: Vec::new(),
                ingress_declared: false,
                ingress: Vec::new(),
                outbound_traffic_policy: None,
            }],
            service_entries: vec![make_se_with_host(
                "reviews",
                "alpha",
                "reviews.alpha.svc.cluster.local",
                vec!["*".into()],
            )],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let slice = MeshSlice::from_gateway_config(&config, slice_request_enforced("alpha"));
        assert!(slice.service_entries.is_empty());
    }

    #[test]
    fn sidecar_no_namespace_pattern_trims_service_config() {
        let mesh = MeshConfig {
            sidecars: vec![make_sidecar("trim-all", "alpha", None, vec![vec!["~/*"]])],
            services: vec![make_service("alpha", "reviews")],
            service_entries: vec![make_se_with_host(
                "reviews",
                "alpha",
                "reviews.alpha.svc.cluster.local",
                vec!["*".into()],
            )],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let slice = MeshSlice::from_gateway_config(&config, slice_request_enforced("alpha"));
        assert!(slice.services.is_empty());
        assert!(slice.service_entries.is_empty());
    }

    #[test]
    fn sidecar_parse_host_pattern_round_trip() {
        assert_eq!(
            MeshSidecarEgress::parse_host_pattern("*/*"),
            SidecarHostPattern::AllowAll
        );
        assert_eq!(
            MeshSidecarEgress::parse_host_pattern("*/reviews"),
            SidecarHostPattern::AnyNamespaceHost { host: "reviews" }
        );
        assert_eq!(
            MeshSidecarEgress::parse_host_pattern("./reviews"),
            SidecarHostPattern::SameNamespaceHost { host: "reviews" }
        );
        assert_eq!(
            MeshSidecarEgress::parse_host_pattern("alpha/reviews"),
            SidecarHostPattern::NamespaceHost {
                namespace: "alpha",
                host: "reviews",
            }
        );
        assert_eq!(
            MeshSidecarEgress::parse_host_pattern("alpha/*"),
            SidecarHostPattern::NamespaceWildcard { namespace: "alpha" }
        );
        assert_eq!(
            MeshSidecarEgress::parse_host_pattern("~/*"),
            SidecarHostPattern::NamespaceWildcard { namespace: "~" }
        );
        assert_eq!(
            MeshSidecarEgress::parse_host_pattern("bare-host"),
            SidecarHostPattern::SameNamespaceHostBare { host: "bare-host" }
        );
    }

    #[test]
    fn sidecar_narrowing_filters_virtual_service_l4_proxy_backends() {
        let mesh = MeshConfig {
            sidecars: vec![make_sidecar_with_ports(
                "restricted",
                "alpha",
                None,
                vec![(vec!["beta/allowed"], Some(3306))],
            )],
            ..MeshConfig::default()
        };
        let mut config = config_with_mesh(mesh);
        let proxy = |id: &str, backend_host: &str, backend_port: u16| {
            serde_json::from_value::<Proxy>(serde_json::json!({
                "id": id,
                "namespace": "alpha",
                "backend_scheme": "tcp",
                "backend_host": backend_host,
                "backend_port": backend_port,
                "listen_port": backend_port,
                "stream_match": {"arms": [{"gateways": ["mesh"]}]}
            }))
            .expect("test VirtualService L4 proxy is valid")
        };
        config.proxies = vec![
            proxy(
                "istio-vs-l4_tcp__alpha__allowed__0-0",
                "allowed.beta.svc.cluster.local",
                3306,
            ),
            proxy(
                "istio-vs-l4_tcp__alpha__secret__0-0",
                "secret.beta.svc.cluster.local",
                3306,
            ),
            proxy(
                "istio-vs-l4_tcp__alpha__wrong-port__0-0",
                "allowed.beta.svc.cluster.local",
                5432,
            ),
        ];

        let slice = MeshSlice::from_gateway_config(&config, slice_request_enforced("alpha"));

        assert_eq!(slice.virtual_service_l4_proxies.len(), 1);
        assert_eq!(
            slice.virtual_service_l4_proxies[0]["id"],
            "istio-vs-l4_tcp__alpha__allowed__0-0"
        );
    }

    // ── Wildcard host matching (Istio `*.foo.com` semantics) ────────────

    #[test]
    fn sidecar_host_pattern_matches_single_label_dns_wildcard() {
        // `*/*.foo.com` admits any single-label child of `foo.com` in any
        // namespace. Mirrors the canonical Istio Sidecar wildcard semantic.
        assert!(host_matches_pattern("*.foo.com", "bar.foo.com"));
        assert!(host_matches_pattern("*.foo.com", "baz.foo.com"));
        // Base domain itself does NOT match.
        assert!(!host_matches_pattern("*.foo.com", "foo.com"));
        // Multi-level subdomains do NOT match (single-label wildcard).
        assert!(!host_matches_pattern("*.foo.com", "a.b.foo.com"));
        // Unrelated host.
        assert!(!host_matches_pattern("*.foo.com", "foo.example.com"));
        // Empty prefix (just `.foo.com`) does NOT match.
        assert!(!host_matches_pattern("*.foo.com", ".foo.com"));
    }

    #[test]
    fn sidecar_host_pattern_matches_exact_string() {
        assert!(host_matches_pattern("reviews", "reviews"));
        assert!(host_matches_pattern(
            "reviews.alpha.svc.cluster.local",
            "reviews.alpha.svc.cluster.local"
        ));
        assert!(!host_matches_pattern("reviews", "checkout"));
    }

    #[test]
    fn sidecar_host_pattern_does_not_treat_bare_star_as_wildcard() {
        // A bare `*` is normally trapped by the higher-level pattern parser
        // (`*/*`, `namespace/*`); reaching the host predicate with `pattern
        // == "*"` is only possible via the `any_host_matches` fast-path.
        // `host_matches_pattern` itself stays strict — it must not silently
        // glob.
        assert!(!host_matches_pattern("*", "anything"));
    }

    #[test]
    fn sidecar_narrowing_admits_dns_wildcard_against_service_entry_host() {
        // `*/*.example.com` admits any single-label child of example.com.
        // Verifies wildcard matching threads through the full slice builder.
        let mesh = MeshConfig {
            sidecars: vec![make_sidecar(
                "wildcard-sc",
                "alpha",
                None,
                vec![vec!["*/*.example.com"]],
            )],
            service_entries: vec![
                make_se_with_host("admit", "alpha", "api.example.com", vec!["*".into()]),
                make_se_with_host("reject-base", "alpha", "example.com", vec!["*".into()]),
                make_se_with_host(
                    "reject-deep",
                    "alpha",
                    "deep.api.example.com",
                    vec!["*".into()],
                ),
                make_se_with_host(
                    "reject-other",
                    "alpha",
                    "api.unrelated.com",
                    vec!["*".into()],
                ),
            ],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let slice = MeshSlice::from_gateway_config(&config, slice_request_enforced("alpha"));
        assert_eq!(
            slice.service_entries.len(),
            1,
            "only api.example.com admitted"
        );
        assert_eq!(slice.service_entries[0].name, "admit");
    }

    #[test]
    fn sidecar_narrowing_dns_wildcard_in_namespace_scoped_pattern() {
        // `./` + wildcard host: `./*.example.com` admits wildcard hosts ONLY
        // in the sidecar's own namespace. Cross-namespace entries with the
        // same wildcard surface must NOT match.
        let mesh = MeshConfig {
            sidecars: vec![make_sidecar(
                "ns-wildcard-sc",
                "alpha",
                None,
                vec![vec!["./*.example.com"]],
            )],
            service_entries: vec![
                make_se_with_host("alpha-hit", "alpha", "api.example.com", vec!["*".into()]),
                make_se_with_host("beta-miss", "beta", "api.example.com", vec!["*".into()]),
            ],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let slice = MeshSlice::from_gateway_config(&config, slice_request_enforced("alpha"));
        assert_eq!(slice.service_entries.len(), 1);
        assert_eq!(slice.service_entries[0].name, "alpha-hit");
    }

    #[test]
    fn sidecar_narrowing_dns_wildcard_combined_with_namespace_prefix() {
        // `production/*.example.com` admits wildcard hosts ONLY in the
        // explicitly named namespace, regardless of the sidecar's own
        // namespace.
        let mesh = MeshConfig {
            sidecars: vec![make_sidecar(
                "explicit-ns-sc",
                "alpha",
                None,
                vec![vec!["production/*.example.com"]],
            )],
            service_entries: vec![
                make_se_with_host(
                    "production-hit",
                    "production",
                    "api.example.com",
                    vec!["*".into()],
                ),
                make_se_with_host("alpha-miss", "alpha", "api.example.com", vec!["*".into()]),
            ],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let slice = MeshSlice::from_gateway_config(&config, slice_request_enforced("alpha"));
        assert_eq!(slice.service_entries.len(), 1);
        assert_eq!(slice.service_entries[0].name, "production-hit");
    }

    #[test]
    fn sidecar_narrowing_multi_host_service_entry_keeps_only_admitted_hosts() {
        // A ServiceEntry with multiple hosts is narrowed per host: the entry
        // survives because one host matches the egress pattern, but only that
        // host is carried into the slice (see `narrow_service_entry_ports`).
        let mesh = MeshConfig {
            sidecars: vec![make_sidecar(
                "wildcard-sc",
                "alpha",
                None,
                vec![vec!["*/*.example.com"]],
            )],
            service_entries: vec![ServiceEntry {
                name: "multi-host".into(),
                namespace: "alpha".into(),
                hosts: vec!["api.example.com".into(), "unrelated.other.com".into()],
                endpoints: Vec::new(),
                resolution: crate::modes::mesh::config::Resolution::None,
                location: ServiceEntryLocation::MeshExternal,
                ports: vec![ServicePort {
                    port: 443,
                    protocol: AppProtocol::Http2,
                    name: None,
                    target_port: None,
                }],
                export_to: vec!["*".into()],
                workload_selector: None,
            }],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let slice = MeshSlice::from_gateway_config(&config, slice_request_enforced("alpha"));
        assert_eq!(slice.service_entries.len(), 1);
        assert_eq!(
            slice.service_entries[0].hosts,
            vec!["api.example.com".to_string()]
        );
    }

    #[test]
    fn sidecar_port_specific_egress_does_not_admit_portless_service_entry() {
        let mesh = MeshConfig {
            sidecars: vec![make_sidecar_with_ports(
                "port-only",
                "alpha",
                None,
                vec![(vec!["./api.example.com"], Some(443))],
            )],
            service_entries: vec![make_se_with_host_and_ports(
                "api",
                "alpha",
                "api.example.com",
                &[],
                vec!["*".into()],
            )],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let slice = MeshSlice::from_gateway_config(&config, slice_request_enforced("alpha"));
        assert!(
            slice.service_entries.is_empty(),
            "port-specific sidecar egress must not widen a portless ServiceEntry into any-port admission"
        );
    }

    #[test]
    fn sidecar_narrowing_multiple_egress_entries_evaluated_independently() {
        // Each `egress[]` entry is its own OR clause. A second entry must
        // admit a service that the first one rejects.
        let mesh = MeshConfig {
            sidecars: vec![MeshSidecar {
                name: "two-clauses".into(),
                namespace: "alpha".into(),
                workload_selector: None,
                egress_inherits_defaults: false,
                egress: vec![
                    MeshSidecarEgress {
                        hosts: vec!["./reviews".into()],
                        port: None,
                    },
                    MeshSidecarEgress {
                        hosts: vec!["beta/checkout".into()],
                        port: None,
                    },
                ],
                ingress_declared: false,
                ingress: Vec::new(),
                outbound_traffic_policy: None,
            }],
            services: vec![
                make_service("alpha", "reviews"),
                make_service("alpha", "other-alpha"),
            ],
            destination_rules: vec![MeshDestinationRule {
                name: "beta-checkout-dr".into(),
                namespace: "beta".into(),
                host: "checkout".into(),
                traffic_policy: None,
                port_level_settings: HashMap::new(),
                subsets: Vec::new(),
                export_to: vec!["*".to_string()],
            }],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let slice = MeshSlice::from_gateway_config(&config, slice_request_enforced("alpha"));
        assert_eq!(slice.services.len(), 1);
        assert_eq!(slice.services[0].name, "reviews");
        assert_eq!(slice.destination_rules.len(), 1);
        assert_eq!(slice.destination_rules[0].name, "beta-checkout-dr");
    }

    #[test]
    fn sidecar_narrowing_admits_cross_namespace_services_and_destination_rules() {
        // `beta/*` should admit beta services and DestinationRules when Sidecar
        // enforcement is enabled. This mirrors ServiceEntry behavior and keeps
        // Istio namespace-scoped egress patterns from becoming silently inert.
        let mesh = MeshConfig {
            sidecars: vec![make_sidecar(
                "beta-egress",
                "alpha",
                None,
                vec![vec!["beta/*"]],
            )],
            services: vec![
                make_service("alpha", "reviews"),
                make_service("beta", "checkout"),
                make_service("gamma", "payments"),
            ],
            destination_rules: vec![
                MeshDestinationRule {
                    name: "alpha-reviews-dr".into(),
                    namespace: "alpha".into(),
                    host: "reviews".into(),
                    traffic_policy: None,
                    port_level_settings: HashMap::new(),
                    subsets: Vec::new(),
                    export_to: vec!["*".to_string()],
                },
                MeshDestinationRule {
                    name: "beta-checkout-dr".into(),
                    namespace: "beta".into(),
                    host: "checkout".into(),
                    traffic_policy: None,
                    port_level_settings: HashMap::new(),
                    subsets: Vec::new(),
                    export_to: vec!["*".to_string()],
                },
                MeshDestinationRule {
                    name: "gamma-payments-dr".into(),
                    namespace: "gamma".into(),
                    host: "payments".into(),
                    traffic_policy: None,
                    port_level_settings: HashMap::new(),
                    subsets: Vec::new(),
                    export_to: vec!["*".to_string()],
                },
            ],
            ..MeshConfig::default()
        };
        let config = config_with_mesh(mesh);
        let slice = MeshSlice::from_gateway_config(&config, slice_request_enforced("alpha"));
        assert_eq!(slice.services.len(), 1);
        assert_eq!(slice.services[0].namespace, "beta");
        assert_eq!(slice.services[0].name, "checkout");
        assert_eq!(slice.destination_rules.len(), 1);
        assert_eq!(slice.destination_rules[0].name, "beta-checkout-dr");
    }

    #[test]
    fn reconcile_gamma_cross_namespace_target_ceiling_preserves_survivable_route() {
        let consumer_proxy_id = "istio-vs-gamma_service-clients-default-reviews";
        let producer_proxy_id = "istio-vs-gamma_service-default-default-reviews";
        let earlier_producer_proxy_id = "istio-vs-gamma_service-default-default-other";
        assert_eq!(
            crate::modes::mesh::config::gamma_binding_service_key("gamma_default_reviews"),
            Some(("default", "reviews")),
            "fixture must exercise the real GAMMA binding name format"
        );
        let mesh = MeshConfig {
            virtual_service_http_routes: vec![MeshVirtualServiceHttpRoutes {
                name: "gamma_default_reviews".to_string(),
                namespace: "default".to_string(),
                export_to: vec!["*".to_string()],
                proxy_ids: vec![producer_proxy_id.to_string()],
                authorized_cross_namespace_targets: Vec::new(),
            }],
            ..MeshConfig::default()
        };
        let make_route_set =
            |proxy_id: &str, path: &str, targets: Vec<MeshHttpRouteCrossNamespaceTarget>| {
                MeshHttpRouteSet {
                    proxies: vec![serde_json::json!({
                        "id": proxy_id,
                        "namespace": "clients",
                        "hosts": ["reviews.default.svc.cluster.local"],
                        "backend_host": crate::modes::mesh::config::GAMMA_NO_FORWARD_HOST,
                        "backend_port": 65535,
                        "plugins": [{"plugin_config_id": format!("disp-{proxy_id}")}],
                    })],
                    plugin_configs: vec![serde_json::json!({
                        "id": format!("disp-{proxy_id}"),
                        "plugin_name": "mesh_route_dispatch",
                        "proxy_id": proxy_id,
                        "config": {
                            "rules": [{
                                "match": {"path_prefix": path, "port": 8080},
                                "destination": {
                                    "backend_host": "reviews.default.svc.cluster.local",
                                    "backend_port": 8080
                                }
                            }]
                        }
                    })],
                    upstreams: Vec::new(),
                    authorized_cross_namespace_targets: targets,
                    ..Default::default()
                }
            };
        let mut claims = BTreeMap::new();
        claims.insert(
            ("default".to_string(), "reviews".to_string()),
            ConsumerGammaClaim {
                proxy_id: consumer_proxy_id.to_string(),
                attached_ports: Some(BTreeSet::from([8080])),
            },
        );
        let filler_targets = |count: usize| -> Vec<MeshHttpRouteCrossNamespaceTarget> {
            (0..count)
                .map(|idx| MeshHttpRouteCrossNamespaceTarget {
                    proxy_namespace: String::new(),
                    proxy_id: format!("other-proxy-{idx}"),
                    namespace: "other".to_string(),
                    name: format!("svc-{idx}"),
                })
                .collect()
        };

        // Case A: local_set has MAX-1 filler targets + 1 consumer target (= MAX),
        // producer_set has an EARLIER unrelated producer AND the replacement
        // producer needing 1 distinct target. Merging exceeds MAX (MAX+1),
        // while reserving the replacement producer immediately upon dropping
        // the consumer keeps the replacement producer from losing its slot to
        // the earlier unrelated producer during `merge_http_route_sets_within_budget`.
        let mut local_targets = filler_targets(MAX_HTTP_ROUTE_CROSS_NAMESPACE_TARGETS - 1);
        local_targets.push(MeshHttpRouteCrossNamespaceTarget {
            proxy_namespace: String::new(),
            proxy_id: consumer_proxy_id.to_string(),
            namespace: "default".to_string(),
            name: "reviews".to_string(),
        });
        let mut local_a = make_route_set(consumer_proxy_id, "/cons", local_targets);
        let mut producer_a = make_route_set(
            earlier_producer_proxy_id,
            "/earlier",
            vec![MeshHttpRouteCrossNamespaceTarget {
                proxy_namespace: String::new(),
                proxy_id: earlier_producer_proxy_id.to_string(),
                namespace: "default".to_string(),
                name: "earlier-svc".to_string(),
            }],
        );
        let replacement_producer = make_route_set(
            producer_proxy_id,
            "/prod",
            vec![MeshHttpRouteCrossNamespaceTarget {
                proxy_namespace: String::new(),
                proxy_id: producer_proxy_id.to_string(),
                namespace: "default".to_string(),
                name: "ratings".to_string(),
            }],
        );
        producer_a.proxies.extend(replacement_producer.proxies);
        producer_a
            .plugin_configs
            .extend(replacement_producer.plugin_configs);
        producer_a
            .authorized_cross_namespace_targets
            .extend(replacement_producer.authorized_cross_namespace_targets);
        reconcile_consumer_and_producer_gamma_routes(
            &mut local_a,
            &mut producer_a,
            &mesh,
            &[],
            "clients",
            "cluster.local",
            true,
            &claims,
            &|_, _, _| true,
        );
        merge_http_route_sets_within_budget(&mut local_a, producer_a);
        assert_eq!(local_a.proxies.len(), 1);
        assert_eq!(
            local_a.proxies[0]
                .get("id")
                .and_then(serde_json::Value::as_str),
            Some(producer_proxy_id),
            "replacement producer must reserve freed budget before earlier unrelated producers"
        );
        assert_eq!(
            local_a.authorized_cross_namespace_targets.len(),
            MAX_HTTP_ROUTE_CROSS_NAMESPACE_TARGETS
        );

        // Case B: local_set has MAX-1 filler + 1 consumer target (= MAX),
        // producer needs 2 targets. Even after dropping consumer, MAX-1+2 > MAX,
        // so producer could not survive final budget merge; keep guarded consumer.
        let mut local_b_targets = filler_targets(MAX_HTTP_ROUTE_CROSS_NAMESPACE_TARGETS - 1);
        local_b_targets.push(MeshHttpRouteCrossNamespaceTarget {
            proxy_namespace: String::new(),
            proxy_id: consumer_proxy_id.to_string(),
            namespace: "default".to_string(),
            name: "reviews".to_string(),
        });
        let mut local_b = make_route_set(consumer_proxy_id, "/cons", local_b_targets);
        let mut producer_b = make_route_set(
            producer_proxy_id,
            "/prod",
            vec![
                MeshHttpRouteCrossNamespaceTarget {
                    proxy_namespace: String::new(),
                    proxy_id: producer_proxy_id.to_string(),
                    namespace: "default".to_string(),
                    name: "ratings".to_string(),
                },
                MeshHttpRouteCrossNamespaceTarget {
                    proxy_namespace: String::new(),
                    proxy_id: producer_proxy_id.to_string(),
                    namespace: "default".to_string(),
                    name: "details".to_string(),
                },
            ],
        );
        reconcile_consumer_and_producer_gamma_routes(
            &mut local_b,
            &mut producer_b,
            &mesh,
            &[],
            "clients",
            "cluster.local",
            true,
            &claims,
            &|_, _, _| true,
        );
        merge_http_route_sets_within_budget(&mut local_b, producer_b);
        assert_eq!(local_b.proxies.len(), 1);
        assert_eq!(
            local_b.proxies[0]
                .get("id")
                .and_then(serde_json::Value::as_str),
            Some(consumer_proxy_id),
            "guarded consumer survives when standalone producer cannot fit remaining xns budget"
        );
    }
}
