//! Ferrum mesh-slice ECDS carriers (GAP-1a: xDS native-parity).
//!
//! Standard Envoy xDS resources (CDS/EDS/LDS/RDS/SDS) are name-only on the
//! wire for Ferrum's purposes — they round-trip service-port discovery but
//! carry NONE of the security- and policy-bearing slice fields
//! (authorization policies, PeerAuthentication mTLS posture, effective
//! workload labels for selector matching, request authentication / JWT rules,
//! ServiceEntry shape, SPIFFE trust bundles, outbound traffic policy,
//! ProxyConfig, VirtualService L4 proxies, and per-pod workload endpoints).
//!
//! Without this module, `FERRUM_MESH_CONFIG_PROTOCOL=xds` produced an
//! UNPROTECTED mesh: the DP rebuilt the slice with every one of those fields
//! emptied. This module makes the xDS path carry the FULL slice by reusing
//! the same typed-extension-config (ECDS) carrier mechanism that already
//! ships DestinationRule JSON (`FERRUM_ECDS_DESTINATION_RULE_TYPE_URL`).
//!
//! ## Wire format and interop boundary
//!
//! Each non-empty slice field group is serialized to JSON and wrapped in an
//! `envoy.config.core.v3.TypedExtensionConfig` whose inner `type_url` is a
//! Ferrum-specific marker under `type.googleapis.com/ferrum.config.extension.v3.*`.
//! These carriers flow on the standard ECDS (`TypedExtensionConfig`) ADS
//! resource stream alongside the name-only CDS/EDS/LDS/RDS resources.
//!
//! This is a **Ferrum-specific carrier**, NOT a third-party-Envoy-interoperable
//! format: a stock Envoy or Istio control plane neither emits nor understands
//! these inner type_urls. A Ferrum CP talks to a Ferrum DP. The benefit of
//! riding ECDS rather than inventing a new resource type is that the ADS
//! subscription lifecycle, nonce/ACK handling, and snapshot/version machinery
//! are shared verbatim with the rest of the xDS path.
//!
//! ## Single source of truth
//!
//! Encode (CP side, `translator::translate_mesh_slice_carriers`) and decode
//! (DP side, `xds_client::reverse_translate`) both go through the
//! [`MeshSliceCarrier`] enum here so the two halves cannot drift. Adding a new
//! carried field is a single edit: add a variant + its `type_url` + its
//! encode/decode arm, and add it to the round-trip test in this module, which
//! fails until both halves are wired.

use serde::Serialize;
use serde::de::DeserializeOwned;
use std::collections::BTreeMap;

use crate::modes::mesh::config::{
    MeshPolicy, MeshProxyConfig, MeshRequestAuthentication, MeshService, MeshTelemetryResource,
    MeshVirtualServiceCorsPolicy, MeshWaypointServiceRef, MultiClusterConfig, NodeWaypointAssertor,
    OutboundTrafficPolicy, PeerAuthentication, ResolvedIngressListener, ServiceEntry,
    TrustBundleSet, Workload,
};
use crate::modes::mesh::revision::MeshConfigRevision;
use crate::modes::mesh::slice::{
    DestinationRuleHostExclusion, MeshEgressScopeSnapshot, MeshHttpRouteSet, MeshSlice,
};

/// Common inner `type_url` prefix for every Ferrum mesh-slice carrier.
pub const FERRUM_CARRIER_TYPE_URL_PREFIX: &str = "type.googleapis.com/ferrum.config.extension.v3.";

/// Inner `type_url` for the full `MeshService` carrier (protocol + per-service
/// workload refs). The DP's only source of slice `services` over xDS.
pub const FERRUM_ECDS_SERVICES_TYPE_URL: &str =
    "type.googleapis.com/ferrum.config.extension.v3.ServicesCarrier";
/// Inner `type_url` for the inbound-only view of the local workload's own
/// service(s), captured un-narrowed by Sidecar egress scope. Distinct from
/// `ServicesCarrier` (the egress/outbound-narrowed view) so egress scope never
/// gates inbound serving and the outbound registry is not widened.
pub const FERRUM_ECDS_LOCAL_INBOUND_SERVICES_TYPE_URL: &str =
    "type.googleapis.com/ferrum.config.extension.v3.LocalInboundServicesCarrier";
/// Inner `type_url` for the inbound-only view of the local workload(s), captured
/// un-narrowed by Sidecar egress/identity narrowing so the inbound materializer
/// can find the local pod (and its container ports for backend resolution) even
/// when identity narrowing drops it from the `Workloads` carrier.
pub const FERRUM_ECDS_LOCAL_INBOUND_WORKLOADS_TYPE_URL: &str =
    "type.googleapis.com/ferrum.config.extension.v3.LocalInboundWorkloadsCarrier";
/// Inner `type_url` for the resolved Sidecar `ingress[]` custom inbound
/// listeners (F6 §6.2). Distinct from the service-derived inbound views: these
/// are operator-declared listener ports → loopback `defaultEndpoint`s and,
/// when present, replace the default per-service-port inbound materialization.
pub const FERRUM_ECDS_LOCAL_INGRESS_LISTENERS_TYPE_URL: &str =
    "type.googleapis.com/ferrum.config.extension.v3.LocalIngressListenersCarrier";
/// Inner `type_url` for the fail-closed "Sidecar declared `ingress[]`" marker
/// (F6 §6.2). Carried SEPARATELY from `LocalIngressListenersCarrier` because the
/// marker is meaningful precisely when the resolved listener list is EMPTY (all
/// entries unsupported, or no local service anchored them): it tells the DP that
/// the operator declared custom ingress, so the inbound materializer fails
/// closed (no default per-service-port routes) rather than exposing them.
pub const FERRUM_ECDS_SIDECAR_INGRESS_DECLARED_TYPE_URL: &str =
    "type.googleapis.com/ferrum.config.extension.v3.SidecarIngressDeclaredCarrier";
/// Inner `type_url` for the count of DISTINCT HTTP-family Sidecar `ingress[]`
/// listener ports the workload DECLARED (F6 §6.2). Carried SEPARATELY from
/// `LocalIngressListenersCarrier` because it can EXCEED the resolved listener
/// count (an HTTP-family entry whose `defaultEndpoint` is unroutable declared a
/// port but produced no resolved listener); the DP router uses it to keep a
/// partially materialized ingress group ambiguous to an orig-dst-less request
/// instead of pass-through to the surviving sibling.
pub const FERRUM_ECDS_SIDECAR_INGRESS_DECLARED_PORTS_TYPE_URL: &str =
    "type.googleapis.com/ferrum.config.extension.v3.SidecarIngressDeclaredPortsCarrier";
/// Inner `type_url` for the authoritative mesh config revision (issue #2473).
/// Carries the CP-replica-shared `(authority, sequence)` pair the DP freshness
/// gate orders slices by, so an xDS-built slice materializes the same ordering
/// metadata a native-built one does. Emitted only when the CP's config
/// authority has a shared monotonic sequence.
pub const FERRUM_ECDS_CONFIG_REVISION_TYPE_URL: &str =
    "type.googleapis.com/ferrum.config.extension.v3.ConfigRevisionCarrier";
/// Inner `type_url` for the per-pod workload / endpoint carrier.
pub const FERRUM_ECDS_WORKLOADS_TYPE_URL: &str =
    "type.googleapis.com/ferrum.config.extension.v3.WorkloadsCarrier";
/// Inner `type_url` for the Ambient UDP source-evidence workload inventory.
pub const FERRUM_ECDS_AMBIENT_UDP_SOURCE_WORKLOADS_TYPE_URL: &str =
    "type.googleapis.com/ferrum.config.extension.v3.AmbientUdpSourceWorkloadsCarrier";
/// Inner `type_url` for the control-plane-resolved DestinationRule host
/// exclusions (`MeshSlice::destination_rule_host_exclusions`, issue #7395).
pub const FERRUM_ECDS_DESTINATION_RULE_HOST_EXCLUSIONS_TYPE_URL: &str =
    "type.googleapis.com/ferrum.config.extension.v3.DestinationRuleHostExclusionsCarrier";
/// Inner `type_url` for the exact NodeWaypoint assertor SPIFFE inventory.
pub const FERRUM_ECDS_NODE_WAYPOINT_ASSERTORS_TYPE_URL: &str =
    "type.googleapis.com/ferrum.config.extension.v3.NodeWaypointAssertorsCarrier";
/// Inner `type_url` for the NodeWaypoint transparent-inbound-capture destination
/// workload inventory (issue #3287). Carried SEPARATELY from `WorkloadsCarrier`
/// because it is a cross-namespace, capture-only view: it must never widen the
/// DP's routing / known-destination visibility.
pub const FERRUM_ECDS_NODE_WAYPOINT_CAPTURE_DESTINATIONS_TYPE_URL: &str =
    "type.googleapis.com/ferrum.config.extension.v3.NodeWaypointCaptureDestinationsCarrier";
/// Inner `type_url` for the PeerAuthentication candidates applicable to the
/// NodeWaypoint capture destinations (issue #3287). Carried SEPARATELY from
/// `PeerAuthenticationsCarrier`, which is the subscription-namespace view that
/// governs this proxy's OWN inbound posture; without this carrier a captured
/// pod's cross-namespace STRICT policy never reaches the DP and the capture
/// resolver would default PERMISSIVE.
pub const FERRUM_ECDS_NODE_WAYPOINT_CAPTURE_PEER_AUTH_TYPE_URL: &str =
    "type.googleapis.com/ferrum.config.extension.v3.NodeWaypointCapturePeerAuthenticationsCarrier";
/// Inner `type_url` for the AuthorizationPolicy (`MeshPolicy`) entries
/// applicable to the NodeWaypoint capture destinations. Carried SEPARATELY from
/// `MeshPoliciesCarrier`, which is the subscription-namespace view; without this
/// carrier a captured pod's cross-namespace DENY/ALLOW never reaches an xDS DP
/// and the scoped evaluator would judge the connection against an incomplete
/// policy set. Its PRESENCE is the inventory's completeness evidence (emitted
/// even when empty); a DP that recovers capture destinations without it refuses
/// the slice.
pub const FERRUM_ECDS_NODE_WAYPOINT_CAPTURE_MESH_POLICIES_TYPE_URL: &str =
    "type.googleapis.com/ferrum.config.extension.v3.NodeWaypointCaptureMeshPoliciesCarrier";
/// Inner `type_url` for the effective workload-label context carrier.
pub const FERRUM_ECDS_LABELS_TYPE_URL: &str =
    "type.googleapis.com/ferrum.config.extension.v3.WorkloadLabelsCarrier";
/// Inner `type_url` for the "labels are an ambiguous shared-SPIFFE intersection"
/// marker. Carried SEPARATELY from `WorkloadLabelsCarrier` because it changes how
/// the DP treats the labels: when set, the intersection in `WorkloadLabelsCarrier`
/// is NOT authoritative, so the DP re-filters the candidate-any policy superset
/// against its local `FERRUM_MESH_WORKLOAD_LABELS` instead of letting the
/// intersection replace them. `false` is the DP default, so it is never emitted.
pub const FERRUM_ECDS_LABELS_AMBIGUOUS_TYPE_URL: &str =
    "type.googleapis.com/ferrum.config.extension.v3.WorkloadLabelsAmbiguousCarrier";
/// Inner `type_url` for namespace-projected Istio VirtualService L4 proxies.
/// These full proxy JSON objects are carried because ordinary `GatewayConfig`
/// proxies do not otherwise ride `MeshSlice`.
pub const FERRUM_ECDS_VS_L4_PROXIES_TYPE_URL: &str =
    "type.googleapis.com/ferrum.config.extension.v3.VirtualServiceL4ProxiesCarrier";
/// Inner `type_url` for weighted multi-destination upstreams referenced by
/// VirtualService L4 proxies. Ordinary `GatewayConfig.upstreams` do not ride
/// `MeshSlice`, so translator-owned weighted stream upstreams are carried
/// beside the L4 proxies.
pub const FERRUM_ECDS_VS_L4_UPSTREAMS_TYPE_URL: &str =
    "type.googleapis.com/ferrum.config.extension.v3.VirtualServiceL4UpstreamsCarrier";
/// Inner `type_url` for the VirtualService HTTP routes a NodeWaypoint serves
/// (issue #7233): route proxies, their weighted-split upstreams and their
/// route plugin configs (`MeshSlice::http_routes`). The DP re-checks the set
/// when it decodes the slice, before anything is materialized.
pub const FERRUM_ECDS_HTTP_ROUTES_TYPE_URL: &str =
    "type.googleapis.com/ferrum.config.extension.v3.HttpRoutesCarrier";
/// Inner `type_url` for the authorization-policy carrier (`MeshPolicy` list).
pub const FERRUM_ECDS_MESH_POLICIES_TYPE_URL: &str =
    "type.googleapis.com/ferrum.config.extension.v3.MeshPoliciesCarrier";
/// Inner `type_url` for the external-authorization provider carrier
/// (`meshConfig.extensionProviders` ext-authz subset, issue #3235). A CUSTOM
/// `AuthorizationPolicy` is inert without it, so the DP re-validates every
/// decoded provider before it can bind.
pub const FERRUM_ECDS_EXT_AUTHZ_PROVIDERS_TYPE_URL: &str =
    "type.googleapis.com/ferrum.config.extension.v3.ExtAuthzProvidersCarrier";
/// Inner `type_url` for VirtualService-derived host-level CORS policies
/// (issue #1973); the DP synthesizes per-route `cors` plugin instances onto
/// materialized outbound routes from these.
pub const FERRUM_ECDS_VS_CORS_POLICIES_TYPE_URL: &str =
    "type.googleapis.com/ferrum.config.extension.v3.VirtualServiceCorsPoliciesCarrier";
/// Inner `type_url` for the PeerAuthentication carrier.
pub const FERRUM_ECDS_PEER_AUTH_TYPE_URL: &str =
    "type.googleapis.com/ferrum.config.extension.v3.PeerAuthenticationsCarrier";
/// Inner `type_url` for the RequestAuthentication (JWT) carrier.
pub const FERRUM_ECDS_REQUEST_AUTH_TYPE_URL: &str =
    "type.googleapis.com/ferrum.config.extension.v3.RequestAuthenticationsCarrier";
/// Inner `type_url` for the ServiceEntry carrier.
pub const FERRUM_ECDS_SERVICE_ENTRIES_TYPE_URL: &str =
    "type.googleapis.com/ferrum.config.extension.v3.ServiceEntriesCarrier";
/// Inner `type_url` for the Telemetry-resource carrier.
pub const FERRUM_ECDS_TELEMETRY_TYPE_URL: &str =
    "type.googleapis.com/ferrum.config.extension.v3.TelemetryResourcesCarrier";
/// Inner `type_url` for the ProxyConfig carrier.
pub const FERRUM_ECDS_PROXY_CONFIGS_TYPE_URL: &str =
    "type.googleapis.com/ferrum.config.extension.v3.ProxyConfigsCarrier";
/// Inner `type_url` for the SPIFFE trust-bundle carrier.
pub const FERRUM_ECDS_TRUST_BUNDLES_TYPE_URL: &str =
    "type.googleapis.com/ferrum.config.extension.v3.TrustBundlesCarrier";
/// Inner `type_url` for the mesh-wide outbound-traffic-policy carrier.
pub const FERRUM_ECDS_OUTBOUND_POLICY_TYPE_URL: &str =
    "type.googleapis.com/ferrum.config.extension.v3.OutboundTrafficPolicyCarrier";
/// Inner `type_url` for the WORKLOAD-SCOPED outbound-traffic-policy carrier
/// resolved from the applicable Istio `Sidecar.outboundTrafficPolicy` (issue
/// #3262). Carried SEPARATELY from `OutboundTrafficPolicyCarrier` because the two
/// are distinct precedence tiers: the Sidecar value OVERRIDES the mesh-wide one,
/// so collapsing them onto a single carrier would make a Sidecar `ALLOW_ANY`
/// indistinguishable from a mesh-wide `ALLOW_ANY` and lose the ability to fall
/// back correctly when the Sidecar is deleted. Absence means "no workload-scoped
/// override", which the DP resolves exactly like a native slice whose
/// `sidecar_outbound_traffic_policy` is `None`.
pub const FERRUM_ECDS_SIDECAR_OUTBOUND_POLICY_TYPE_URL: &str =
    "type.googleapis.com/ferrum.config.extension.v3.SidecarOutboundTrafficPolicyCarrier";
/// Inner `type_url` for the multi-cluster-config carrier.
pub const FERRUM_ECDS_MULTI_CLUSTER_TYPE_URL: &str =
    "type.googleapis.com/ferrum.config.extension.v3.MultiClusterCarrier";
/// Inner `type_url` for the Sidecar egress-scope snapshot carrier.
pub const FERRUM_ECDS_SIDECAR_EGRESS_SCOPE_TYPE_URL: &str =
    "type.googleapis.com/ferrum.config.extension.v3.SidecarEgressScopeCarrier";
/// Inner `type_url` for the authoritative waypoint `Gateway.spec.gatewayClassName`
/// (issue #3226). Emitted only when the slice is a ServiceWaypoint with a known
/// class so GatewayClass `targetRefs` can exact-match fail-closed over xDS.
pub const FERRUM_ECDS_WAYPOINT_GATEWAY_CLASS_TYPE_URL: &str =
    "type.googleapis.com/ferrum.config.extension.v3.WaypointGatewayClassCarrier";

/// Inner `type_url` for the exact ServiceWaypoint bound-service refs (issue
/// #4251). Emitted only when the slice stamped a non-empty binding so the
/// inbound HBONE relay can fail closed over xDS without inferring a binding
/// from the (possibly fail-open) `services` carrier. Absence is empty
/// evidence — the DP admits no ServiceWaypoint relay destinations.
pub const FERRUM_ECDS_SERVICE_WAYPOINT_BOUND_SERVICES_TYPE_URL: &str =
    "type.googleapis.com/ferrum.config.extension.v3.ServiceWaypointBoundServicesCarrier";

/// DNS-1123 subdomain upper bound for a waypoint GatewayClass name on the
/// ECDS carrier and native TargetRef attachment boundary.
pub const MAX_WAYPOINT_GATEWAY_CLASS_LEN: usize = 253;

/// Absolute byte ceiling for the WaypointGatewayClass carrier JSON payload
/// (quoted string + framing). Hostile oversized inputs are rejected before
/// allocation into the recovered slice.
pub const MAX_WAYPOINT_GATEWAY_CLASS_CARRIER_BYTES: usize = 512;

/// DNS-1123 subdomain upper bound for a bound Service namespace or name on
/// the ServiceWaypoint bound-services carrier.
pub const MAX_SERVICE_WAYPOINT_BOUND_REF_LEN: usize = 253;

/// Absolute byte ceiling for the ServiceWaypoint bound-services carrier JSON
/// payload. Hostile oversized inputs are rejected before allocation into the
/// recovered slice.
pub const MAX_SERVICE_WAYPOINT_BOUND_SERVICES_CARRIER_BYTES: usize = 16_384;
/// Inner `type_url` for the mesh root-namespace carrier (issue #2469). Carries
/// `meshConfig.rootNamespace` so a reverse-translated slice can classify
/// Istio's third DestinationRule lookup tier instead of collapsing it into the
/// arbitrary-namespace bucket.
pub const FERRUM_ECDS_ISTIO_ROOT_NAMESPACE_TYPE_URL: &str =
    "type.googleapis.com/ferrum.config.extension.v3.IstioRootNamespaceCarrier";

/// Stable ECDS resource name for each slice carrier. The CP emits exactly one
/// ECDS resource per non-empty carrier under these names; the DP requires
/// both the reserved resource name and the inner `type_url` when decoding so
/// operator-defined ECDS configs cannot impersonate internal slice carriers.
pub const FERRUM_CARRIER_RESOURCE_NAME_PREFIX: &str = "ferrum-mesh-carrier/";

/// One decoded Ferrum slice carrier. Each variant owns the field group it
/// reconstructs on the DP side. The encode/decode round-trip is pinned by the
/// `slice_carrier_round_trip` test below.
#[derive(Debug, Clone, PartialEq)]
pub enum MeshSliceCarrier {
    Services(Vec<MeshService>),
    LocalInboundServices(Vec<MeshService>),
    LocalInboundWorkloads(Vec<Workload>),
    LocalIngressListeners(Vec<ResolvedIngressListener>),
    /// Fail-closed marker: the applicable Sidecar declared a non-empty
    /// `ingress[]`. Always `true` when emitted (the CP only emits it when set);
    /// see [`FERRUM_ECDS_SIDECAR_INGRESS_DECLARED_TYPE_URL`].
    SidecarIngressDeclared(bool),
    /// Count of DISTINCT HTTP-family Sidecar `ingress[]` listener ports the
    /// workload DECLARED (F6 §6.2). Emitted only when > 0 (the CP omits it
    /// otherwise); see [`FERRUM_ECDS_SIDECAR_INGRESS_DECLARED_PORTS_TYPE_URL`].
    SidecarIngressDeclaredPorts(usize),
    /// Authoritative mesh config revision (issue #2473); see
    /// [`FERRUM_ECDS_CONFIG_REVISION_TYPE_URL`].
    ConfigRevision(MeshConfigRevision),
    Workloads(Vec<Workload>),
    AmbientUdpSourceWorkloads(Vec<Workload>),
    /// Control-plane-resolved DestinationRule host exclusions (issue #7395);
    /// see [`FERRUM_ECDS_DESTINATION_RULE_HOST_EXCLUSIONS_TYPE_URL`].
    DestinationRuleHostExclusions(Vec<DestinationRuleHostExclusion>),
    NodeWaypointAssertors(Vec<NodeWaypointAssertor>),
    /// Cross-namespace NodeWaypoint capture destination workloads (issue #3287);
    /// see [`FERRUM_ECDS_NODE_WAYPOINT_CAPTURE_DESTINATIONS_TYPE_URL`].
    NodeWaypointCaptureDestinations(Vec<Workload>),
    /// PeerAuthentication candidates for those destinations (issue #3287); see
    /// [`FERRUM_ECDS_NODE_WAYPOINT_CAPTURE_PEER_AUTH_TYPE_URL`].
    NodeWaypointCapturePeerAuthentications(Vec<PeerAuthentication>),
    /// AuthorizationPolicy entries for those destinations; see
    /// [`FERRUM_ECDS_NODE_WAYPOINT_CAPTURE_MESH_POLICIES_TYPE_URL`].
    NodeWaypointCaptureMeshPolicies(Vec<MeshPolicy>),
    WorkloadLabels(BTreeMap<String, String>),
    /// Marker: `WorkloadLabels` is an ambiguous shared-SPIFFE intersection, not
    /// the workload's authoritative labels. Always `true` when emitted (the CP
    /// only emits it when set); see [`FERRUM_ECDS_LABELS_AMBIGUOUS_TYPE_URL`].
    LabelsAmbiguous(bool),
    VirtualServiceL4Proxies(Vec<serde_json::Value>),
    VirtualServiceL4Upstreams(Vec<serde_json::Value>),
    /// VirtualService HTTP routes for a NodeWaypoint (issue #7233); see
    /// [`FERRUM_ECDS_HTTP_ROUTES_TYPE_URL`]. Emitted only when non-empty.
    HttpRoutes(MeshHttpRouteSet),
    MeshPolicies(Vec<MeshPolicy>),
    ExtAuthzProviders(Vec<crate::modes::mesh::config::MeshExtAuthzProvider>),
    VirtualServiceCorsPolicies(Vec<MeshVirtualServiceCorsPolicy>),
    PeerAuthentications(Vec<PeerAuthentication>),
    RequestAuthentications(Vec<MeshRequestAuthentication>),
    ServiceEntries(Vec<ServiceEntry>),
    TelemetryResources(Vec<MeshTelemetryResource>),
    ProxyConfigs(Vec<MeshProxyConfig>),
    TrustBundles(TrustBundleSet),
    OutboundTrafficPolicy(OutboundTrafficPolicy),
    /// Workload-scoped `Sidecar.outboundTrafficPolicy` override (issue #3262);
    /// see [`FERRUM_ECDS_SIDECAR_OUTBOUND_POLICY_TYPE_URL`].
    SidecarOutboundTrafficPolicy(OutboundTrafficPolicy),
    MultiCluster(MultiClusterConfig),
    SidecarEgressScope(MeshEgressScopeSnapshot),
    /// Authoritative waypoint `Gateway.spec.gatewayClassName` (issue #3226);
    /// see [`FERRUM_ECDS_WAYPOINT_GATEWAY_CLASS_TYPE_URL`]. Always a nonempty
    /// trimmed name when emitted; absence means the DP has no class stamp and
    /// GatewayClass targetRefs fail closed.
    WaypointGatewayClass(String),
    /// Exact `(namespace, service)` refs this ServiceWaypoint is bound to
    /// (issue #4251); see [`FERRUM_ECDS_SERVICE_WAYPOINT_BOUND_SERVICES_TYPE_URL`].
    /// Emitted only when non-empty; absence leaves the DP with no binding
    /// evidence so the inbound HBONE relay inventory is empty.
    ServiceWaypointBoundServices(Vec<MeshWaypointServiceRef>),
    /// `meshConfig.rootNamespace` (issue #2469). Emitted only when non-empty
    /// after trim; its ABSENCE (or a blank / whitespace-only carrier, which
    /// decode ignores) tells the DP there is no trustworthy root provenance.
    /// The materializer then refuses Unscoped rules rather than restoring
    /// pre-#2469 permissive bucketing; independently provable client/service
    /// tiers still apply.
    IstioRootNamespace(String),
}

impl MeshSliceCarrier {
    /// Inner `type_url` marker for this carrier variant.
    pub fn type_url(&self) -> &'static str {
        match self {
            MeshSliceCarrier::Services(_) => FERRUM_ECDS_SERVICES_TYPE_URL,
            MeshSliceCarrier::LocalInboundServices(_) => {
                FERRUM_ECDS_LOCAL_INBOUND_SERVICES_TYPE_URL
            }
            MeshSliceCarrier::LocalInboundWorkloads(_) => {
                FERRUM_ECDS_LOCAL_INBOUND_WORKLOADS_TYPE_URL
            }
            MeshSliceCarrier::LocalIngressListeners(_) => {
                FERRUM_ECDS_LOCAL_INGRESS_LISTENERS_TYPE_URL
            }
            MeshSliceCarrier::SidecarIngressDeclared(_) => {
                FERRUM_ECDS_SIDECAR_INGRESS_DECLARED_TYPE_URL
            }
            MeshSliceCarrier::SidecarIngressDeclaredPorts(_) => {
                FERRUM_ECDS_SIDECAR_INGRESS_DECLARED_PORTS_TYPE_URL
            }
            MeshSliceCarrier::ConfigRevision(_) => FERRUM_ECDS_CONFIG_REVISION_TYPE_URL,
            MeshSliceCarrier::Workloads(_) => FERRUM_ECDS_WORKLOADS_TYPE_URL,
            MeshSliceCarrier::AmbientUdpSourceWorkloads(_) => {
                FERRUM_ECDS_AMBIENT_UDP_SOURCE_WORKLOADS_TYPE_URL
            }
            MeshSliceCarrier::DestinationRuleHostExclusions(_) => {
                FERRUM_ECDS_DESTINATION_RULE_HOST_EXCLUSIONS_TYPE_URL
            }
            MeshSliceCarrier::NodeWaypointAssertors(_) => {
                FERRUM_ECDS_NODE_WAYPOINT_ASSERTORS_TYPE_URL
            }
            MeshSliceCarrier::NodeWaypointCaptureDestinations(_) => {
                FERRUM_ECDS_NODE_WAYPOINT_CAPTURE_DESTINATIONS_TYPE_URL
            }
            MeshSliceCarrier::NodeWaypointCapturePeerAuthentications(_) => {
                FERRUM_ECDS_NODE_WAYPOINT_CAPTURE_PEER_AUTH_TYPE_URL
            }
            MeshSliceCarrier::NodeWaypointCaptureMeshPolicies(_) => {
                FERRUM_ECDS_NODE_WAYPOINT_CAPTURE_MESH_POLICIES_TYPE_URL
            }
            MeshSliceCarrier::WorkloadLabels(_) => FERRUM_ECDS_LABELS_TYPE_URL,
            MeshSliceCarrier::LabelsAmbiguous(_) => FERRUM_ECDS_LABELS_AMBIGUOUS_TYPE_URL,
            MeshSliceCarrier::VirtualServiceL4Proxies(_) => FERRUM_ECDS_VS_L4_PROXIES_TYPE_URL,
            MeshSliceCarrier::VirtualServiceL4Upstreams(_) => FERRUM_ECDS_VS_L4_UPSTREAMS_TYPE_URL,
            MeshSliceCarrier::HttpRoutes(_) => FERRUM_ECDS_HTTP_ROUTES_TYPE_URL,
            MeshSliceCarrier::MeshPolicies(_) => FERRUM_ECDS_MESH_POLICIES_TYPE_URL,
            MeshSliceCarrier::ExtAuthzProviders(_) => FERRUM_ECDS_EXT_AUTHZ_PROVIDERS_TYPE_URL,
            MeshSliceCarrier::VirtualServiceCorsPolicies(_) => {
                FERRUM_ECDS_VS_CORS_POLICIES_TYPE_URL
            }
            MeshSliceCarrier::PeerAuthentications(_) => FERRUM_ECDS_PEER_AUTH_TYPE_URL,
            MeshSliceCarrier::RequestAuthentications(_) => FERRUM_ECDS_REQUEST_AUTH_TYPE_URL,
            MeshSliceCarrier::ServiceEntries(_) => FERRUM_ECDS_SERVICE_ENTRIES_TYPE_URL,
            MeshSliceCarrier::TelemetryResources(_) => FERRUM_ECDS_TELEMETRY_TYPE_URL,
            MeshSliceCarrier::ProxyConfigs(_) => FERRUM_ECDS_PROXY_CONFIGS_TYPE_URL,
            MeshSliceCarrier::TrustBundles(_) => FERRUM_ECDS_TRUST_BUNDLES_TYPE_URL,
            MeshSliceCarrier::OutboundTrafficPolicy(_) => FERRUM_ECDS_OUTBOUND_POLICY_TYPE_URL,
            MeshSliceCarrier::SidecarOutboundTrafficPolicy(_) => {
                FERRUM_ECDS_SIDECAR_OUTBOUND_POLICY_TYPE_URL
            }
            MeshSliceCarrier::MultiCluster(_) => FERRUM_ECDS_MULTI_CLUSTER_TYPE_URL,
            MeshSliceCarrier::SidecarEgressScope(_) => FERRUM_ECDS_SIDECAR_EGRESS_SCOPE_TYPE_URL,
            MeshSliceCarrier::WaypointGatewayClass(_) => {
                FERRUM_ECDS_WAYPOINT_GATEWAY_CLASS_TYPE_URL
            }
            MeshSliceCarrier::ServiceWaypointBoundServices(_) => {
                FERRUM_ECDS_SERVICE_WAYPOINT_BOUND_SERVICES_TYPE_URL
            }
            MeshSliceCarrier::IstioRootNamespace(_) => FERRUM_ECDS_ISTIO_ROOT_NAMESPACE_TYPE_URL,
        }
    }

    /// Stable ECDS resource name for this carrier variant.
    pub fn resource_name(&self) -> String {
        let suffix = match self {
            MeshSliceCarrier::Services(_) => "services",
            MeshSliceCarrier::LocalInboundServices(_) => "local-inbound-services",
            MeshSliceCarrier::LocalInboundWorkloads(_) => "local-inbound-workloads",
            MeshSliceCarrier::LocalIngressListeners(_) => "local-ingress-listeners",
            MeshSliceCarrier::SidecarIngressDeclared(_) => "sidecar-ingress-declared",
            MeshSliceCarrier::SidecarIngressDeclaredPorts(_) => "sidecar-ingress-declared-ports",
            MeshSliceCarrier::ConfigRevision(_) => "config-revision",
            MeshSliceCarrier::Workloads(_) => "workloads",
            MeshSliceCarrier::AmbientUdpSourceWorkloads(_) => "ambient-udp-source-workloads",
            MeshSliceCarrier::DestinationRuleHostExclusions(_) => {
                "destination-rule-host-exclusions"
            }
            MeshSliceCarrier::NodeWaypointAssertors(_) => "node-waypoint-assertors",
            MeshSliceCarrier::NodeWaypointCaptureDestinations(_) => {
                "node-waypoint-capture-destinations"
            }
            MeshSliceCarrier::NodeWaypointCapturePeerAuthentications(_) => {
                "node-waypoint-capture-peer-authentications"
            }
            MeshSliceCarrier::NodeWaypointCaptureMeshPolicies(_) => {
                "node-waypoint-capture-mesh-policies"
            }
            MeshSliceCarrier::WorkloadLabels(_) => "workload-labels",
            MeshSliceCarrier::LabelsAmbiguous(_) => "workload-labels-ambiguous",
            MeshSliceCarrier::VirtualServiceL4Proxies(_) => "virtual-service-l4-proxies",
            MeshSliceCarrier::VirtualServiceL4Upstreams(_) => "virtual-service-l4-upstreams",
            MeshSliceCarrier::HttpRoutes(_) => "http-routes",
            MeshSliceCarrier::MeshPolicies(_) => "mesh-policies",
            MeshSliceCarrier::ExtAuthzProviders(_) => "ext-authz-providers",
            MeshSliceCarrier::VirtualServiceCorsPolicies(_) => "virtual-service-cors-policies",
            MeshSliceCarrier::PeerAuthentications(_) => "peer-authentications",
            MeshSliceCarrier::RequestAuthentications(_) => "request-authentications",
            MeshSliceCarrier::ServiceEntries(_) => "service-entries",
            MeshSliceCarrier::TelemetryResources(_) => "telemetry-resources",
            MeshSliceCarrier::ProxyConfigs(_) => "proxy-configs",
            MeshSliceCarrier::TrustBundles(_) => "trust-bundles",
            MeshSliceCarrier::OutboundTrafficPolicy(_) => "outbound-traffic-policy",
            MeshSliceCarrier::SidecarOutboundTrafficPolicy(_) => "sidecar-outbound-traffic-policy",
            MeshSliceCarrier::MultiCluster(_) => "multi-cluster",
            MeshSliceCarrier::SidecarEgressScope(_) => "sidecar-egress-scope",
            MeshSliceCarrier::WaypointGatewayClass(_) => "waypoint-gateway-class",
            MeshSliceCarrier::ServiceWaypointBoundServices(_) => "service-waypoint-bound-services",
            MeshSliceCarrier::IstioRootNamespace(_) => "istio-root-namespace",
        };
        format!("{FERRUM_CARRIER_RESOURCE_NAME_PREFIX}{suffix}")
    }

    /// JSON-encode the carried field group into the inner `Any.value` bytes.
    pub fn encode_value(&self) -> Result<Vec<u8>, serde_json::Error> {
        match self {
            MeshSliceCarrier::Services(value) => encode(value),
            MeshSliceCarrier::LocalInboundServices(value) => encode(value),
            MeshSliceCarrier::LocalInboundWorkloads(value) => encode(value),
            MeshSliceCarrier::LocalIngressListeners(value) => encode(value),
            MeshSliceCarrier::SidecarIngressDeclared(value) => encode(value),
            MeshSliceCarrier::SidecarIngressDeclaredPorts(value) => encode(value),
            MeshSliceCarrier::ConfigRevision(value) => encode(value),
            MeshSliceCarrier::Workloads(value) => encode(value),
            MeshSliceCarrier::AmbientUdpSourceWorkloads(value) => encode(value),
            MeshSliceCarrier::DestinationRuleHostExclusions(value) => encode(value),
            MeshSliceCarrier::NodeWaypointAssertors(value) => encode(value),
            MeshSliceCarrier::NodeWaypointCaptureDestinations(value) => encode(value),
            MeshSliceCarrier::NodeWaypointCapturePeerAuthentications(value) => encode(value),
            MeshSliceCarrier::NodeWaypointCaptureMeshPolicies(value) => encode(value),
            MeshSliceCarrier::WorkloadLabels(value) => encode(value),
            MeshSliceCarrier::LabelsAmbiguous(value) => encode(value),
            MeshSliceCarrier::VirtualServiceL4Proxies(value) => encode(value),
            MeshSliceCarrier::VirtualServiceL4Upstreams(value) => encode(value),
            MeshSliceCarrier::HttpRoutes(value) => encode(value),
            MeshSliceCarrier::MeshPolicies(value) => encode(value),
            MeshSliceCarrier::ExtAuthzProviders(value) => encode(value),
            MeshSliceCarrier::VirtualServiceCorsPolicies(value) => encode(value),
            MeshSliceCarrier::PeerAuthentications(value) => encode(value),
            MeshSliceCarrier::RequestAuthentications(value) => encode(value),
            MeshSliceCarrier::ServiceEntries(value) => encode(value),
            MeshSliceCarrier::TelemetryResources(value) => encode(value),
            MeshSliceCarrier::ProxyConfigs(value) => encode(value),
            MeshSliceCarrier::TrustBundles(value) => encode(value),
            MeshSliceCarrier::OutboundTrafficPolicy(value) => encode(value),
            MeshSliceCarrier::SidecarOutboundTrafficPolicy(value) => encode(value),
            MeshSliceCarrier::MultiCluster(value) => encode(value),
            MeshSliceCarrier::SidecarEgressScope(value) => encode(value),
            MeshSliceCarrier::WaypointGatewayClass(value) => encode(value),
            MeshSliceCarrier::ServiceWaypointBoundServices(value) => encode(value),
            MeshSliceCarrier::IstioRootNamespace(value) => encode(value),
        }
    }

    /// Decode a carrier from its inner `type_url` and `Any.value` bytes.
    ///
    /// Returns `Ok(None)` for any `type_url` that is not a Ferrum slice
    /// carrier — this keeps unrelated ECDS payloads (e.g. the
    /// DestinationRule carrier, or operator-defined extension configs) from
    /// erroring the decode loop.
    ///
    /// A recognized carrier whose JSON fails to parse returns `Err` — this is
    /// FAIL-CLOSED behavior: the caller (`recover_slice_carriers`) propagates
    /// the error up through `try_build_mesh_slice`, which causes
    /// `handle_ads_response` to NACK the ECDS response and restore the
    /// previous accumulator snapshot, retaining the last accepted slice
    /// instead of applying a partial or cleared one.
    ///
    /// `exportTo`-bearing carriers are canonicalized here, at the single
    /// decode point, via `normalize_mesh_export_to`. A third-party CP is not
    /// obliged to have run `MeshConfig::normalize()`, and
    /// `export_visibility_admits` deliberately never reinterprets padded
    /// entries — without this the DP would accept `[" beta "]` and then match
    /// nothing with it.
    pub fn decode(type_url: &str, value: &[u8]) -> Result<Option<Self>, serde_json::Error> {
        use crate::modes::mesh::config::normalize_mesh_export_to;
        let carrier = match type_url {
            FERRUM_ECDS_SERVICES_TYPE_URL => MeshSliceCarrier::Services(decode_json(value)?),
            FERRUM_ECDS_LOCAL_INBOUND_SERVICES_TYPE_URL => {
                MeshSliceCarrier::LocalInboundServices(decode_json(value)?)
            }
            FERRUM_ECDS_LOCAL_INBOUND_WORKLOADS_TYPE_URL => {
                MeshSliceCarrier::LocalInboundWorkloads(decode_json(value)?)
            }
            FERRUM_ECDS_LOCAL_INGRESS_LISTENERS_TYPE_URL => {
                MeshSliceCarrier::LocalIngressListeners(decode_json(value)?)
            }
            FERRUM_ECDS_SIDECAR_INGRESS_DECLARED_TYPE_URL => {
                MeshSliceCarrier::SidecarIngressDeclared(decode_json(value)?)
            }
            FERRUM_ECDS_SIDECAR_INGRESS_DECLARED_PORTS_TYPE_URL => {
                MeshSliceCarrier::SidecarIngressDeclaredPorts(decode_json(value)?)
            }
            FERRUM_ECDS_CONFIG_REVISION_TYPE_URL => {
                MeshSliceCarrier::ConfigRevision(decode_json(value)?)
            }
            FERRUM_ECDS_WORKLOADS_TYPE_URL => MeshSliceCarrier::Workloads(decode_json(value)?),
            FERRUM_ECDS_AMBIENT_UDP_SOURCE_WORKLOADS_TYPE_URL => {
                MeshSliceCarrier::AmbientUdpSourceWorkloads(decode_json(value)?)
            }
            FERRUM_ECDS_DESTINATION_RULE_HOST_EXCLUSIONS_TYPE_URL => {
                MeshSliceCarrier::DestinationRuleHostExclusions(decode_json(value)?)
            }
            FERRUM_ECDS_NODE_WAYPOINT_ASSERTORS_TYPE_URL => {
                MeshSliceCarrier::NodeWaypointAssertors(decode_json(value)?)
            }
            FERRUM_ECDS_NODE_WAYPOINT_CAPTURE_DESTINATIONS_TYPE_URL => {
                MeshSliceCarrier::NodeWaypointCaptureDestinations(decode_json(value)?)
            }
            FERRUM_ECDS_NODE_WAYPOINT_CAPTURE_PEER_AUTH_TYPE_URL => {
                MeshSliceCarrier::NodeWaypointCapturePeerAuthentications(decode_json(value)?)
            }
            FERRUM_ECDS_NODE_WAYPOINT_CAPTURE_MESH_POLICIES_TYPE_URL => {
                MeshSliceCarrier::NodeWaypointCaptureMeshPolicies(decode_json(value)?)
            }
            FERRUM_ECDS_LABELS_TYPE_URL => MeshSliceCarrier::WorkloadLabels(decode_json(value)?),
            FERRUM_ECDS_LABELS_AMBIGUOUS_TYPE_URL => {
                MeshSliceCarrier::LabelsAmbiguous(decode_json(value)?)
            }
            FERRUM_ECDS_VS_L4_PROXIES_TYPE_URL => {
                MeshSliceCarrier::VirtualServiceL4Proxies(decode_json(value)?)
            }
            FERRUM_ECDS_VS_L4_UPSTREAMS_TYPE_URL => {
                MeshSliceCarrier::VirtualServiceL4Upstreams(decode_json(value)?)
            }
            FERRUM_ECDS_HTTP_ROUTES_TYPE_URL => MeshSliceCarrier::HttpRoutes(decode_json(value)?),
            FERRUM_ECDS_MESH_POLICIES_TYPE_URL => {
                MeshSliceCarrier::MeshPolicies(decode_json(value)?)
            }
            // Structural (fail-closed) content validation for this carrier runs
            // at the ACK boundary in
            // `config_consumer::xds_client::validate_recognized_mesh_slice_carrier`,
            // where a rejection can NACK the ECDS response and retain the last
            // accepted slice. Decoding only proves the shape.
            FERRUM_ECDS_EXT_AUTHZ_PROVIDERS_TYPE_URL => {
                MeshSliceCarrier::ExtAuthzProviders(decode_json(value)?)
            }
            FERRUM_ECDS_VS_CORS_POLICIES_TYPE_URL => {
                let mut policies: Vec<MeshVirtualServiceCorsPolicy> = decode_json(value)?;
                for policy in &mut policies {
                    normalize_mesh_export_to(&mut policy.export_to);
                }
                MeshSliceCarrier::VirtualServiceCorsPolicies(policies)
            }
            FERRUM_ECDS_PEER_AUTH_TYPE_URL => {
                MeshSliceCarrier::PeerAuthentications(decode_json(value)?)
            }
            FERRUM_ECDS_REQUEST_AUTH_TYPE_URL => {
                MeshSliceCarrier::RequestAuthentications(decode_json(value)?)
            }
            FERRUM_ECDS_SERVICE_ENTRIES_TYPE_URL => {
                let mut entries: Vec<ServiceEntry> = decode_json(value)?;
                for entry in &mut entries {
                    normalize_mesh_export_to(&mut entry.export_to);
                }
                MeshSliceCarrier::ServiceEntries(entries)
            }
            FERRUM_ECDS_TELEMETRY_TYPE_URL => {
                MeshSliceCarrier::TelemetryResources(decode_json(value)?)
            }
            FERRUM_ECDS_PROXY_CONFIGS_TYPE_URL => {
                MeshSliceCarrier::ProxyConfigs(decode_json(value)?)
            }
            FERRUM_ECDS_TRUST_BUNDLES_TYPE_URL => {
                MeshSliceCarrier::TrustBundles(decode_json(value)?)
            }
            FERRUM_ECDS_OUTBOUND_POLICY_TYPE_URL => {
                MeshSliceCarrier::OutboundTrafficPolicy(decode_json(value)?)
            }
            FERRUM_ECDS_SIDECAR_OUTBOUND_POLICY_TYPE_URL => {
                MeshSliceCarrier::SidecarOutboundTrafficPolicy(decode_json(value)?)
            }
            FERRUM_ECDS_MULTI_CLUSTER_TYPE_URL => {
                MeshSliceCarrier::MultiCluster(decode_json(value)?)
            }
            FERRUM_ECDS_SIDECAR_EGRESS_SCOPE_TYPE_URL => {
                MeshSliceCarrier::SidecarEgressScope(decode_json(value)?)
            }
            FERRUM_ECDS_WAYPOINT_GATEWAY_CLASS_TYPE_URL => {
                MeshSliceCarrier::WaypointGatewayClass(decode_waypoint_gateway_class(value)?)
            }
            FERRUM_ECDS_SERVICE_WAYPOINT_BOUND_SERVICES_TYPE_URL => {
                MeshSliceCarrier::ServiceWaypointBoundServices(
                    decode_service_waypoint_bound_services(value)?,
                )
            }
            FERRUM_ECDS_ISTIO_ROOT_NAMESPACE_TYPE_URL => {
                let namespace: String = decode_json(value)?;
                let trimmed = namespace.trim().to_string();
                // A blank / whitespace-only carrier is not trustworthy root
                // provenance. Ignore it rather than installing an empty value
                // that could clear a previously recovered root namespace, and
                // rather than inventing a default that would grant root-tier
                // policy without evidence.
                if trimmed.is_empty() {
                    return Ok(None);
                }
                MeshSliceCarrier::IstioRootNamespace(trimmed)
            }
            _ => return Ok(None),
        };
        Ok(Some(carrier))
    }
}

/// Return the reserved ECDS resource name for a Ferrum mesh-slice carrier
/// `type_url`, or `None` when the URL is not an internal slice carrier.
pub fn carrier_resource_name_for_type_url(type_url: &str) -> Option<&'static str> {
    match type_url {
        FERRUM_ECDS_SERVICES_TYPE_URL => Some("ferrum-mesh-carrier/services"),
        FERRUM_ECDS_LOCAL_INBOUND_SERVICES_TYPE_URL => {
            Some("ferrum-mesh-carrier/local-inbound-services")
        }
        FERRUM_ECDS_LOCAL_INBOUND_WORKLOADS_TYPE_URL => {
            Some("ferrum-mesh-carrier/local-inbound-workloads")
        }
        FERRUM_ECDS_LOCAL_INGRESS_LISTENERS_TYPE_URL => {
            Some("ferrum-mesh-carrier/local-ingress-listeners")
        }
        FERRUM_ECDS_SIDECAR_INGRESS_DECLARED_TYPE_URL => {
            Some("ferrum-mesh-carrier/sidecar-ingress-declared")
        }
        FERRUM_ECDS_SIDECAR_INGRESS_DECLARED_PORTS_TYPE_URL => {
            Some("ferrum-mesh-carrier/sidecar-ingress-declared-ports")
        }
        FERRUM_ECDS_CONFIG_REVISION_TYPE_URL => Some("ferrum-mesh-carrier/config-revision"),
        FERRUM_ECDS_WORKLOADS_TYPE_URL => Some("ferrum-mesh-carrier/workloads"),
        FERRUM_ECDS_AMBIENT_UDP_SOURCE_WORKLOADS_TYPE_URL => {
            Some("ferrum-mesh-carrier/ambient-udp-source-workloads")
        }
        FERRUM_ECDS_DESTINATION_RULE_HOST_EXCLUSIONS_TYPE_URL => {
            Some("ferrum-mesh-carrier/destination-rule-host-exclusions")
        }
        FERRUM_ECDS_NODE_WAYPOINT_ASSERTORS_TYPE_URL => {
            Some("ferrum-mesh-carrier/node-waypoint-assertors")
        }
        FERRUM_ECDS_NODE_WAYPOINT_CAPTURE_DESTINATIONS_TYPE_URL => {
            Some("ferrum-mesh-carrier/node-waypoint-capture-destinations")
        }
        FERRUM_ECDS_NODE_WAYPOINT_CAPTURE_PEER_AUTH_TYPE_URL => {
            Some("ferrum-mesh-carrier/node-waypoint-capture-peer-authentications")
        }
        FERRUM_ECDS_NODE_WAYPOINT_CAPTURE_MESH_POLICIES_TYPE_URL => {
            Some("ferrum-mesh-carrier/node-waypoint-capture-mesh-policies")
        }
        FERRUM_ECDS_LABELS_TYPE_URL => Some("ferrum-mesh-carrier/workload-labels"),
        FERRUM_ECDS_LABELS_AMBIGUOUS_TYPE_URL => {
            Some("ferrum-mesh-carrier/workload-labels-ambiguous")
        }
        FERRUM_ECDS_VS_L4_PROXIES_TYPE_URL => {
            Some("ferrum-mesh-carrier/virtual-service-l4-proxies")
        }
        FERRUM_ECDS_VS_L4_UPSTREAMS_TYPE_URL => {
            Some("ferrum-mesh-carrier/virtual-service-l4-upstreams")
        }
        FERRUM_ECDS_HTTP_ROUTES_TYPE_URL => Some("ferrum-mesh-carrier/http-routes"),
        FERRUM_ECDS_MESH_POLICIES_TYPE_URL => Some("ferrum-mesh-carrier/mesh-policies"),
        FERRUM_ECDS_EXT_AUTHZ_PROVIDERS_TYPE_URL => Some("ferrum-mesh-carrier/ext-authz-providers"),
        FERRUM_ECDS_VS_CORS_POLICIES_TYPE_URL => {
            Some("ferrum-mesh-carrier/virtual-service-cors-policies")
        }
        FERRUM_ECDS_PEER_AUTH_TYPE_URL => Some("ferrum-mesh-carrier/peer-authentications"),
        FERRUM_ECDS_REQUEST_AUTH_TYPE_URL => Some("ferrum-mesh-carrier/request-authentications"),
        FERRUM_ECDS_SERVICE_ENTRIES_TYPE_URL => Some("ferrum-mesh-carrier/service-entries"),
        FERRUM_ECDS_TELEMETRY_TYPE_URL => Some("ferrum-mesh-carrier/telemetry-resources"),
        FERRUM_ECDS_PROXY_CONFIGS_TYPE_URL => Some("ferrum-mesh-carrier/proxy-configs"),
        FERRUM_ECDS_TRUST_BUNDLES_TYPE_URL => Some("ferrum-mesh-carrier/trust-bundles"),
        FERRUM_ECDS_OUTBOUND_POLICY_TYPE_URL => Some("ferrum-mesh-carrier/outbound-traffic-policy"),
        FERRUM_ECDS_SIDECAR_OUTBOUND_POLICY_TYPE_URL => {
            Some("ferrum-mesh-carrier/sidecar-outbound-traffic-policy")
        }
        FERRUM_ECDS_MULTI_CLUSTER_TYPE_URL => Some("ferrum-mesh-carrier/multi-cluster"),
        FERRUM_ECDS_SIDECAR_EGRESS_SCOPE_TYPE_URL => {
            Some("ferrum-mesh-carrier/sidecar-egress-scope")
        }
        FERRUM_ECDS_WAYPOINT_GATEWAY_CLASS_TYPE_URL => {
            Some("ferrum-mesh-carrier/waypoint-gateway-class")
        }
        FERRUM_ECDS_SERVICE_WAYPOINT_BOUND_SERVICES_TYPE_URL => {
            Some("ferrum-mesh-carrier/service-waypoint-bound-services")
        }
        FERRUM_ECDS_ISTIO_ROOT_NAMESPACE_TYPE_URL => {
            Some("ferrum-mesh-carrier/istio-root-namespace")
        }
        _ => None,
    }
}

fn decode_json<T: DeserializeOwned>(value: &[u8]) -> Result<T, serde_json::Error> {
    crate::util::deserialization::from_json_slice(value)
}

fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>, serde_json::Error> {
    serde_json::to_vec(value)
}

/// Fail-closed decode for the WaypointGatewayClass carrier: bounded payload,
/// nonempty trimmed string, single authoritative value (duplicates rejected by
/// the recover loop). Does not log the raw payload.
fn decode_waypoint_gateway_class(value: &[u8]) -> Result<String, serde_json::Error> {
    use serde::de::Error;
    if value.len() > MAX_WAYPOINT_GATEWAY_CLASS_CARRIER_BYTES {
        return Err(Error::custom(format!(
            "WaypointGatewayClass carrier payload exceeds {MAX_WAYPOINT_GATEWAY_CLASS_CARRIER_BYTES} bytes"
        )));
    }
    let class: String = decode_json(value)?;
    let trimmed = class.trim();
    if trimmed.is_empty() {
        return Err(Error::custom(
            "WaypointGatewayClass carrier value must be nonempty",
        ));
    }
    if class != trimmed {
        return Err(Error::custom(
            "WaypointGatewayClass carrier value must not have leading or trailing whitespace",
        ));
    }
    if class.len() > MAX_WAYPOINT_GATEWAY_CLASS_LEN {
        return Err(Error::custom(format!(
            "WaypointGatewayClass name exceeds {MAX_WAYPOINT_GATEWAY_CLASS_LEN} bytes"
        )));
    }
    Ok(class)
}

/// Fail-closed decode for the ServiceWaypoint bound-services carrier:
/// bounded payload, nonempty namespace/name with no surrounding whitespace.
/// Does not log the raw payload or the carried refs.
fn decode_service_waypoint_bound_services(
    value: &[u8],
) -> Result<Vec<MeshWaypointServiceRef>, serde_json::Error> {
    use serde::de::Error;
    if value.len() > MAX_SERVICE_WAYPOINT_BOUND_SERVICES_CARRIER_BYTES {
        return Err(Error::custom(format!(
            "ServiceWaypointBoundServices carrier payload exceeds {MAX_SERVICE_WAYPOINT_BOUND_SERVICES_CARRIER_BYTES} bytes"
        )));
    }
    let refs: Vec<MeshWaypointServiceRef> = decode_json(value)?;
    for reference in &refs {
        validate_service_waypoint_bound_ref_field("namespace", &reference.namespace)?;
        validate_service_waypoint_bound_ref_field("name", &reference.name)?;
    }
    Ok(refs)
}

fn validate_service_waypoint_bound_ref_field(
    field: &str,
    value: &str,
) -> Result<(), serde_json::Error> {
    use serde::de::Error;
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(Error::custom(format!(
            "ServiceWaypointBoundServices carrier {field} must be nonempty"
        )));
    }
    if value != trimmed {
        return Err(Error::custom(format!(
            "ServiceWaypointBoundServices carrier {field} must not have leading or trailing whitespace"
        )));
    }
    if value.len() > MAX_SERVICE_WAYPOINT_BOUND_REF_LEN {
        return Err(Error::custom(format!(
            "ServiceWaypointBoundServices carrier {field} exceeds {MAX_SERVICE_WAYPOINT_BOUND_REF_LEN} bytes"
        )));
    }
    Ok(())
}

/// Build every slice carrier for `slice`.
///
/// Empty `Vec`/`None` field groups are skipped so a slice with, say, no
/// PeerAuthentications does not pay for an empty carrier resource on the wire
/// (and so the DP's "field absent" and "field empty" states stay
/// indistinguishable, matching native-protocol behavior where an empty list
/// and an absent list are equivalent). Effective labels are the exception:
/// an empty label map is meaningful selector context and must override any
/// local DP labels during xDS recovery.
///
/// Both CDS/EDS (name-only, Envoy-shaped cluster discovery) AND the
/// `Services`/`ServiceEntries` carriers are emitted. The name-only path keeps
/// Envoy-compatible service-port discovery working; the carriers recover the
/// FULL `MeshService`/`ServiceEntry` shape (protocol, per-service workload
/// refs, hosts, resolution, location) that the name-only resources cannot
/// express. The DP prefers the carried full shapes and only falls back to the
/// CDS/EDS reconstruction when no slice carrier is present (e.g. an older
/// Ferrum-shaped xDS CP used in tests).
pub fn build_slice_carriers(slice: &MeshSlice) -> Vec<MeshSliceCarrier> {
    let mut carriers = Vec::new();
    if !slice.services.is_empty() {
        carriers.push(MeshSliceCarrier::Services(slice.services.clone()));
    }
    if !slice.local_inbound_services.is_empty() {
        carriers.push(MeshSliceCarrier::LocalInboundServices(
            slice.local_inbound_services.clone(),
        ));
    }
    // Emit on `Some` even when empty: the carrier's presence signals the
    // authoritative "resolved local-inbound view" (an empty Some = ambiguous,
    // materialize nothing); absence means no narrowing (fall back to workloads).
    if let Some(local) = slice.local_inbound_workloads.as_ref() {
        carriers.push(MeshSliceCarrier::LocalInboundWorkloads(local.clone()));
    }
    if !slice.local_ingress_listeners.is_empty() {
        carriers.push(MeshSliceCarrier::LocalIngressListeners(
            slice.local_ingress_listeners.clone(),
        ));
    }
    // Fail-closed ingress-declared marker (F6 §6.2): emitted only when set. It
    // matters precisely when `local_ingress_listeners` is EMPTY (so the listener
    // carrier above is absent), telling the DP the operator declared custom
    // ingress so the inbound materializer suppresses the default service-port
    // routes. `false` is the implicit default on the DP, so it is never emitted.
    if slice.sidecar_ingress_declared {
        carriers.push(MeshSliceCarrier::SidecarIngressDeclared(true));
    }
    // Declared HTTP-family ingress port count (F6 §6.2): emitted only when > 0
    // (the DP defaults it to 0). The DP router uses it to keep a partially
    // materialized ingress group ambiguous to an orig-dst-less request rather
    // than passing through to the surviving sibling.
    if slice.declared_ingress_http_ports > 0 {
        carriers.push(MeshSliceCarrier::SidecarIngressDeclaredPorts(
            slice.declared_ingress_http_ports,
        ));
    }
    // Authoritative config revision (issue #2473). Emitted only when the CP's
    // config authority has a shared monotonic sequence; absence means "this
    // authority is unordered", which the DP gate treats exactly like a native
    // slice with no `revision` field.
    if let Some(revision) = slice.revision.as_ref() {
        carriers.push(MeshSliceCarrier::ConfigRevision(revision.clone()));
    }
    if !slice.workloads.is_empty() {
        carriers.push(MeshSliceCarrier::Workloads(slice.workloads.clone()));
    }
    if !slice.ambient_udp_source_workloads.is_empty() {
        carriers.push(MeshSliceCarrier::AmbientUdpSourceWorkloads(
            slice.ambient_udp_source_workloads.clone(),
        ));
    }
    if !slice.destination_rule_host_exclusions.is_empty() {
        carriers.push(MeshSliceCarrier::DestinationRuleHostExclusions(
            slice.destination_rule_host_exclusions.clone(),
        ));
    }
    if !slice.node_waypoint_assertors.is_empty() {
        carriers.push(MeshSliceCarrier::NodeWaypointAssertors(
            slice.node_waypoint_assertors.clone(),
        ));
    }
    // NodeWaypoint transparent-inbound-capture inventory (issue #3287). Emitted
    // on their own carriers so an xDS-built slice reaches the same capture
    // posture a native-built one does; absent carriers leave the DP inventory
    // empty and the capture path fails closed.
    if !slice.node_waypoint_capture_destinations.is_empty() {
        carriers.push(MeshSliceCarrier::NodeWaypointCaptureDestinations(
            slice.node_waypoint_capture_destinations.clone(),
        ));
    }
    if !slice.node_waypoint_capture_peer_authentications.is_empty() {
        carriers.push(MeshSliceCarrier::NodeWaypointCapturePeerAuthentications(
            slice.node_waypoint_capture_peer_authentications.clone(),
        ));
    }
    // The destination AuthorizationPolicy carrier doubles as the inventory's
    // COMPLETENESS evidence: it is emitted whenever the producer resolved the
    // inventory, INCLUDING an empty result, so the DP can tell "resolved, no
    // applicable policy" from "never resolved" and refuse the latter.
    if slice.node_waypoint_capture_mesh_policies_resolved {
        carriers.push(MeshSliceCarrier::NodeWaypointCaptureMeshPolicies(
            slice.node_waypoint_capture_mesh_policies.clone(),
        ));
    }
    // Emitted UNCONDITIONALLY (unlike the other field groups, which are gated
    // on non-empty), even when `slice.labels` is empty; `docs/mesh.md` lists
    // it among the carriers whose presence is evidence.
    carriers.push(MeshSliceCarrier::WorkloadLabels(slice.labels.clone()));
    // Ambiguous-labels marker: emitted only when set (the DP defaults it to
    // false). It tells the DP that the `WorkloadLabels` carrier above is a
    // shared-SPIFFE intersection rather than authoritative labels, so the DP
    // prefers its local `FERRUM_MESH_WORKLOAD_LABELS` when re-filtering the
    // candidate-any policy superset — see `try_build_mesh_slice`.
    if slice.labels_ambiguous {
        carriers.push(MeshSliceCarrier::LabelsAmbiguous(true));
    }
    if !slice.virtual_service_l4_proxies.is_empty() {
        carriers.push(MeshSliceCarrier::VirtualServiceL4Proxies(
            slice.virtual_service_l4_proxies.clone(),
        ));
    }
    if !slice.virtual_service_l4_upstreams.is_empty() {
        carriers.push(MeshSliceCarrier::VirtualServiceL4Upstreams(
            slice.virtual_service_l4_upstreams.clone(),
        ));
    }
    if !slice.http_routes.is_empty() {
        carriers.push(MeshSliceCarrier::HttpRoutes(slice.http_routes.clone()));
    }
    if !slice.mesh_policies.is_empty() {
        carriers.push(MeshSliceCarrier::MeshPolicies(slice.mesh_policies.clone()));
    }
    if !slice.ext_authz_providers.is_empty() {
        carriers.push(MeshSliceCarrier::ExtAuthzProviders(
            slice.ext_authz_providers.clone(),
        ));
    }
    if !slice.virtual_service_cors_policies.is_empty() {
        carriers.push(MeshSliceCarrier::VirtualServiceCorsPolicies(
            slice.virtual_service_cors_policies.clone(),
        ));
    }
    if !slice.peer_authentications.is_empty() {
        carriers.push(MeshSliceCarrier::PeerAuthentications(
            slice.peer_authentications.clone(),
        ));
    }
    if !slice.request_authentications.is_empty() {
        carriers.push(MeshSliceCarrier::RequestAuthentications(
            slice.request_authentications.clone(),
        ));
    }
    if !slice.service_entries.is_empty() {
        carriers.push(MeshSliceCarrier::ServiceEntries(
            slice.service_entries.clone(),
        ));
    }
    if !slice.telemetry_resources.is_empty() {
        carriers.push(MeshSliceCarrier::TelemetryResources(
            slice.telemetry_resources.clone(),
        ));
    }
    if !slice.proxy_configs.is_empty() {
        carriers.push(MeshSliceCarrier::ProxyConfigs(slice.proxy_configs.clone()));
    }
    if let Some(trust_bundles) = slice.trust_bundles.as_ref() {
        carriers.push(MeshSliceCarrier::TrustBundles(trust_bundles.clone()));
    }
    if let Some(policy) = slice.outbound_traffic_policy {
        carriers.push(MeshSliceCarrier::OutboundTrafficPolicy(policy));
    }
    // Workload-scoped Sidecar override (issue #3262). Emitted only when the CP
    // resolved one, so its ABSENCE is the wire form of "inherit the mesh-wide
    // policy" — identical to a native slice's `None`. ECDS is state-of-the-world,
    // so a Sidecar deletion (or an operator flipping the enforcement gate off)
    // simply stops emitting this resource and the DP's freshly built
    // `RecoveredMeshSlice` falls back to the mesh-wide value; nothing has to
    // publish an explicit "cleared" sentinel.
    if let Some(policy) = slice.sidecar_outbound_traffic_policy {
        carriers.push(MeshSliceCarrier::SidecarOutboundTrafficPolicy(policy));
    }
    if let Some(multi_cluster) = slice.multi_cluster.as_ref() {
        carriers.push(MeshSliceCarrier::MultiCluster(multi_cluster.clone()));
    }
    if let Some(scope) = slice.sidecar_egress_scope.as_ref() {
        carriers.push(MeshSliceCarrier::SidecarEgressScope(scope.clone()));
    }
    // Authoritative waypoint GatewayClass (issue #3226). Emitted only when the
    // ServiceWaypoint slice stamped a nonempty class; absence leaves the DP
    // without a class stamp so GatewayClass targetRefs fail closed.
    if let Some(class) = slice
        .waypoint_gateway_class
        .as_ref()
        .map(|value| value.trim())
        .filter(|value| !value.is_empty())
    {
        carriers.push(MeshSliceCarrier::WaypointGatewayClass(class.to_string()));
    }
    // Exact ServiceWaypoint bound-service refs (issue #4251). Emitted only
    // when the slice stamped a nonempty service-terminating binding
    // (`waypoint_for=service` or `all`); absence leaves the DP with no
    // evidence so the inbound HBONE relay inventory is empty.
    // Missing/old producers that never emitted this carrier therefore fail
    // closed rather than treating the (possibly fail-open) services view as
    // a binding.
    if !slice.service_waypoint_bound_services.is_empty() {
        carriers.push(MeshSliceCarrier::ServiceWaypointBoundServices(
            slice.service_waypoint_bound_services.clone(),
        ));
    }
    // Issue #2469: emitted only when non-empty after trim, so absence stays
    // the honest signal for "this producer carried no trustworthy root
    // namespace". Blank / whitespace-only values are never put on the wire;
    // the DP refuses Unscoped rules without root provenance rather than
    // restoring pre-#2469 permissive bucketing.
    if !slice.istio_root_namespace.trim().is_empty() {
        carriers.push(MeshSliceCarrier::IstioRootNamespace(
            slice.istio_root_namespace.trim().to_string(),
        ));
    }
    carriers
}

/// Workload identity a Ferrum DP communicates to the CP via the xDS
/// `Node.metadata` bytes shim (the minimal proto carries `bytes`, a placeholder
/// for Envoy's `google.protobuf.Struct`). JSON-encoded so it stays
/// forward-compatible if more node attributes are added later. The CP uses
/// `workload_spiffe_id` to compute Sidecar-aware narrowing and the un-narrowed
/// local-inbound-service view for that DP — without it, a hostname `Node.id`
/// leaves the CP unable to identify the workload (`from_xds_node` only derives a
/// SPIFFE from a `spiffe://` node id).
#[derive(Debug, Default, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct XdsNodeMetadata {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workload_spiffe_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waypoint_name: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ambient_udp_source_scoping: bool,
    /// This node is a NodeWaypoint running the transparent inbound CAPTURE
    /// listener (issue #3287), so the CP must resolve the cross-namespace
    /// capture destination / PeerAuthentication inventory for it. Absent on
    /// legacy DPs, which then receive no inventory and fail closed.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub node_waypoint_capture_scoping: bool,
    /// This node is a Sidecar that serves mesh-bound VirtualService `http[]`
    /// routes (issue #7423), so the CP carries them on its slice
    /// (`HttpRoutesCarrier`). Absent on other topologies, which receive none.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub sidecar_http_routes: bool,
    /// This node is a ServiceWaypoint that materializes the VirtualService
    /// `http[]` routes of its bound Services (issue #7500), so the CP carries
    /// them on its slice (`HttpRoutesCarrier`) when the waypoint binding claims
    /// service traffic. Absent on other topologies, which receive none.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub service_waypoint_http_routes: bool,
    /// This node is a ServiceWaypoint that terminates L7 HTTP (issue #7501) and
    /// understands the expanded cross-namespace grant fields (`proxy_namespace`
    /// on `MeshHttpRouteCrossNamespaceTarget` and `service_name`/`service_namespace`
    /// on `MeshHttpRouteDestinationWorkload`). Distinct from
    /// `service_waypoint_http_routes` so older #7500 peers never see unknown
    /// fields under `deny_unknown_fields`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub service_waypoint_l7_termination: bool,
    /// This node is a Sidecar or Ambient data plane that imports the workloads
    /// of Services its Sidecar egress admits from other namespaces and claims
    /// only namespace-qualified hosts for them (issue #7859). Absent on older
    /// DPs and other topologies, which keep the namespace-local workload view.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub egress_admitted_workload_import: bool,
}

/// Capability flags one ADS stream declared, replayed by the CP into every
/// `MeshSliceRequest` it builds for that stream and never for another stream of
/// the same node (issue #8088).
///
/// Kept as one value rather than parallel booleans so a call site cannot thread
/// one flag and silently drop the other — the two select DIFFERENT
/// cross-namespace inventories (Ambient UDP source evidence vs. NodeWaypoint
/// capture destinations) and are never interchangeable.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct XdsNodeScoping {
    pub ambient_udp_source_scoping: bool,
    pub node_waypoint_capture_scoping: bool,
    /// Sidecar VirtualService `http[]` route carriage (issue #7423). Not a
    /// cross-namespace inventory: it only selects whether the slice carries
    /// the routes already visible to the subscription namespace.
    pub sidecar_http_routes: bool,
    /// ServiceWaypoint VirtualService `http[]` route carriage (issue #7500).
    /// Gated CP-side on the waypoint's bound-Service evidence; it widens no
    /// bound-Service set and no inbound relay inventory.
    pub service_waypoint_http_routes: bool,
    /// ServiceWaypoint L7 termination and cross-namespace grant payload
    /// support (issue #7501).
    pub service_waypoint_l7_termination: bool,
    /// Sidecar/Ambient import of the workloads behind Services the Sidecar
    /// egress admits from other namespaces (issue #7859).
    pub egress_admitted_workload_import: bool,
}

impl XdsNodeScoping {
    /// `true` when the node requested no cross-namespace inventory and no
    /// Sidecar or ServiceWaypoint route carriage.
    pub fn is_default(&self) -> bool {
        !self.ambient_udp_source_scoping
            && !self.node_waypoint_capture_scoping
            && !self.sidecar_http_routes
            && !self.service_waypoint_http_routes
            && !self.service_waypoint_l7_termination
            && !self.egress_admitted_workload_import
    }
}

impl From<&XdsNodeMetadata> for XdsNodeScoping {
    fn from(metadata: &XdsNodeMetadata) -> Self {
        Self {
            ambient_udp_source_scoping: metadata.ambient_udp_source_scoping,
            node_waypoint_capture_scoping: metadata.node_waypoint_capture_scoping,
            sidecar_http_routes: metadata.sidecar_http_routes,
            service_waypoint_http_routes: metadata.service_waypoint_http_routes,
            service_waypoint_l7_termination: metadata.service_waypoint_l7_termination,
            egress_admitted_workload_import: metadata.egress_admitted_workload_import,
        }
    }
}

/// Encode `Node.metadata` bytes for an outgoing DP request. Returns empty when
/// there is nothing to carry, matching the prior no-metadata wire shape.
pub fn encode_node_metadata_with_scoping(
    workload_spiffe_id: Option<&str>,
    waypoint_name: Option<&str>,
    scoping: XdsNodeScoping,
) -> Vec<u8> {
    let metadata = XdsNodeMetadata {
        workload_spiffe_id: workload_spiffe_id
            .filter(|spiffe| !spiffe.is_empty())
            .map(ToString::to_string),
        waypoint_name: waypoint_name
            .filter(|name| !name.trim().is_empty())
            .map(ToString::to_string),
        ambient_udp_source_scoping: scoping.ambient_udp_source_scoping,
        node_waypoint_capture_scoping: scoping.node_waypoint_capture_scoping,
        sidecar_http_routes: scoping.sidecar_http_routes,
        service_waypoint_http_routes: scoping.service_waypoint_http_routes,
        service_waypoint_l7_termination: scoping.service_waypoint_l7_termination,
        egress_admitted_workload_import: scoping.egress_admitted_workload_import,
    };
    if metadata.workload_spiffe_id.is_none()
        && metadata.waypoint_name.is_none()
        && scoping.is_default()
    {
        Vec::new()
    } else {
        serde_json::to_vec(&metadata).unwrap_or_default()
    }
}

/// Decode `Node.metadata` bytes received from a DP request. Empty or malformed
/// metadata decodes to the default (no identity) rather than erroring — node
/// metadata is advisory and must never reject a stream.
pub fn decode_node_metadata(bytes: &[u8]) -> XdsNodeMetadata {
    if bytes.is_empty() {
        return XdsNodeMetadata::default();
    }
    serde_json::from_slice(bytes).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::spiffe::{SpiffeId, TrustDomain};
    use crate::modes::mesh::config::{AppProtocol, NodeWaypointAssertor, TrustBundle};

    fn sample_trust_bundle_set() -> TrustBundleSet {
        TrustBundleSet {
            local: TrustBundle {
                trust_domain: TrustDomain::new("cluster.local").expect("trust domain"),
                x509_authorities: Vec::new(),
                jwt_authorities: Vec::new(),
                refresh_hint_seconds: None,
            },
            federated: Vec::new(),
        }
    }

    /// Every carrier variant round-trips through its own `type_url` and JSON
    /// bytes. The list is hand-maintained: a new variant must be added here
    /// (and to `resource_names_are_unique_per_variant`) to be covered.
    #[test]
    fn slice_carrier_round_trip() {
        let carriers = vec![
            MeshSliceCarrier::Services(Vec::new()),
            MeshSliceCarrier::LocalInboundServices(Vec::new()),
            MeshSliceCarrier::LocalInboundWorkloads(Vec::new()),
            MeshSliceCarrier::LocalIngressListeners(vec![ResolvedIngressListener {
                port: 8443,
                endpoint_host: "127.0.0.1".to_string(),
                endpoint_port: 8080,
                protocol: AppProtocol::Http,
                endpoint_unix_path: None,
                endpoint_unix_h2c: false,
                owner_namespace: "default".to_string(),
                owner_service: "reviews".to_string(),
                bind: None,
            }]),
            MeshSliceCarrier::SidecarIngressDeclared(true),
            MeshSliceCarrier::SidecarIngressDeclaredPorts(2),
            MeshSliceCarrier::ConfigRevision(MeshConfigRevision::new("db", 42)),
            MeshSliceCarrier::Workloads(Vec::new()),
            MeshSliceCarrier::AmbientUdpSourceWorkloads(Vec::new()),
            MeshSliceCarrier::DestinationRuleHostExclusions(vec![DestinationRuleHostExclusion {
                namespace: "beta".to_string(),
                name: "owner-wildcard".to_string(),
                rule_host: "*.example.com".to_string(),
                host: "api.example.com".to_string(),
            }]),
            MeshSliceCarrier::NodeWaypointAssertors(vec![NodeWaypointAssertor {
                spiffe_id: SpiffeId::new("spiffe://cluster.local/ns/ferrum/sa/node-waypoint")
                    .unwrap(),
                asserts: vec![SpiffeId::new("spiffe://cluster.local/ns/default/sa/app").unwrap()],
            }]),
            MeshSliceCarrier::NodeWaypointCaptureDestinations(Vec::new()),
            MeshSliceCarrier::NodeWaypointCapturePeerAuthentications(Vec::new()),
            MeshSliceCarrier::NodeWaypointCaptureMeshPolicies(Vec::new()),
            MeshSliceCarrier::WorkloadLabels(BTreeMap::from([(
                "app".to_string(),
                "api".to_string(),
            )])),
            MeshSliceCarrier::LabelsAmbiguous(true),
            MeshSliceCarrier::VirtualServiceL4Proxies(vec![serde_json::json!({
                "id": "istio-vs-l4_tcp__default__db__0-0"
            })]),
            MeshSliceCarrier::VirtualServiceL4Upstreams(vec![serde_json::json!({
                "id": "istio-vs-l4-upstream-default-db-tcp-0"
            })]),
            MeshSliceCarrier::HttpRoutes(MeshHttpRouteSet {
                proxies: vec![serde_json::json!({"id": "istio-vs-default-api-0"})],
                upstreams: vec![serde_json::json!({"id": "istio-vs-upstream-default-api-0"})],
                plugin_configs: vec![serde_json::json!({"id": "istio-vs-mrd-default-api-0"})],
                authorized_cross_namespace_targets: Vec::new(),
                cross_namespace_destination_workloads: Vec::new(),
                cross_namespace_destination_policies: Vec::new(),
                cross_namespace_destination_request_authentications: Vec::new(),
                service_waypoint_attachments: Vec::new(),
            }),
            MeshSliceCarrier::MeshPolicies(Vec::new()),
            MeshSliceCarrier::ExtAuthzProviders(Vec::new()),
            MeshSliceCarrier::VirtualServiceCorsPolicies(Vec::new()),
            MeshSliceCarrier::PeerAuthentications(Vec::new()),
            MeshSliceCarrier::RequestAuthentications(Vec::new()),
            MeshSliceCarrier::ServiceEntries(Vec::new()),
            MeshSliceCarrier::TelemetryResources(Vec::new()),
            MeshSliceCarrier::ProxyConfigs(Vec::new()),
            MeshSliceCarrier::TrustBundles(sample_trust_bundle_set()),
            MeshSliceCarrier::OutboundTrafficPolicy(OutboundTrafficPolicy::RegistryOnly),
            MeshSliceCarrier::SidecarOutboundTrafficPolicy(OutboundTrafficPolicy::AllowAny),
            MeshSliceCarrier::MultiCluster(MultiClusterConfig::default()),
            MeshSliceCarrier::SidecarEgressScope(MeshEgressScopeSnapshot::default()),
            MeshSliceCarrier::WaypointGatewayClass("istio-waypoint".to_string()),
            MeshSliceCarrier::ServiceWaypointBoundServices(vec![MeshWaypointServiceRef {
                namespace: "default".to_string(),
                name: "reviews".to_string(),
            }]),
            MeshSliceCarrier::IstioRootNamespace("istio-system".to_string()),
        ];
        for carrier in carriers {
            let type_url = carrier.type_url();
            let bytes = carrier.encode_value().expect("encode");
            let decoded = MeshSliceCarrier::decode(type_url, &bytes)
                .expect("decode does not error")
                .expect("recognized carrier");
            assert_eq!(decoded, carrier, "round trip for {type_url}");
            assert!(
                type_url.starts_with(FERRUM_CARRIER_TYPE_URL_PREFIX),
                "type_url {type_url} must use the Ferrum carrier prefix"
            );
        }
    }

    #[test]
    fn unrecognized_type_url_decodes_to_none() {
        let decoded =
            MeshSliceCarrier::decode("type.googleapis.com/some.other.Type", b"{}").expect("no err");
        assert!(decoded.is_none());
    }

    #[test]
    fn dr_carrier_type_url_is_not_a_slice_carrier() {
        // The DestinationRule carrier rides the same ECDS stream; the slice
        // carrier decoder must NOT claim it (the DR path decodes it
        // separately).
        let decoded = MeshSliceCarrier::decode(
            super::super::translator::FERRUM_ECDS_DESTINATION_RULE_TYPE_URL,
            b"{}",
        )
        .expect("no err");
        assert!(decoded.is_none());
    }

    #[test]
    fn recognized_carrier_bad_json_errors() {
        let err = MeshSliceCarrier::decode(FERRUM_ECDS_MESH_POLICIES_TYPE_URL, b"{not json}");
        assert!(err.is_err());
    }

    #[test]
    fn node_metadata_round_trips_workload_spiffe() {
        let spiffe = "spiffe://cluster.local/ns/default/sa/reviews";
        let none = XdsNodeScoping::default();
        let bytes = encode_node_metadata_with_scoping(Some(spiffe), Some("waypoint"), none);
        assert!(!bytes.is_empty());
        let metadata = decode_node_metadata(&bytes);
        assert_eq!(metadata.workload_spiffe_id.as_deref(), Some(spiffe));
        assert_eq!(metadata.waypoint_name.as_deref(), Some("waypoint"));
        let udp_scope = decode_node_metadata(&encode_node_metadata_with_scoping(
            None,
            None,
            XdsNodeScoping {
                ambient_udp_source_scoping: true,
                node_waypoint_capture_scoping: false,
                sidecar_http_routes: false,
                service_waypoint_http_routes: false,
                service_waypoint_l7_termination: false,
                egress_admitted_workload_import: false,
            },
        ));
        assert!(udp_scope.ambient_udp_source_scoping);
        assert!(!udp_scope.sidecar_http_routes);
        // Issue #7423: the Sidecar route-carriage flag rides node metadata on
        // its own, even with no identity, and reaches the CP's scoping.
        let sidecar_routes = XdsNodeScoping {
            ambient_udp_source_scoping: false,
            node_waypoint_capture_scoping: false,
            sidecar_http_routes: true,
            service_waypoint_http_routes: false,
            service_waypoint_l7_termination: false,
            egress_admitted_workload_import: false,
        };
        let sidecar_bytes = encode_node_metadata_with_scoping(None, None, sidecar_routes);
        assert!(!sidecar_bytes.is_empty());
        let sidecar_metadata = decode_node_metadata(&sidecar_bytes);
        assert!(sidecar_metadata.sidecar_http_routes);
        assert_eq!(XdsNodeScoping::from(&sidecar_metadata), sidecar_routes);
        // Issue #7859: the egress workload-import capability rides node
        // metadata on its own too, and an older DP's metadata (no key) decodes
        // to "not asked".
        let import = XdsNodeScoping {
            egress_admitted_workload_import: true,
            ..none
        };
        assert!(!import.is_default());
        let import_metadata =
            decode_node_metadata(&encode_node_metadata_with_scoping(None, None, import));
        assert!(import_metadata.egress_admitted_workload_import);
        assert_eq!(XdsNodeScoping::from(&import_metadata), import);
        assert!(!sidecar_metadata.egress_admitted_workload_import);
        // Absent / empty identity encodes to empty bytes (prior no-metadata
        // wire shape) and decodes to no identity.
        assert!(encode_node_metadata_with_scoping(None, None, none).is_empty());
        assert!(encode_node_metadata_with_scoping(Some(""), None, none).is_empty());
        assert!(encode_node_metadata_with_scoping(None, Some(" \t"), none).is_empty());
        assert_eq!(decode_node_metadata(&[]).workload_spiffe_id, None);
        // Malformed metadata never errors/panics — it is advisory, so it
        // decodes to no identity rather than rejecting the stream.
        assert_eq!(decode_node_metadata(b"{garbage").workload_spiffe_id, None);
    }

    #[test]
    fn resource_names_are_unique_per_variant() {
        let carriers = [
            MeshSliceCarrier::Services(Vec::new()),
            MeshSliceCarrier::LocalInboundServices(Vec::new()),
            MeshSliceCarrier::LocalInboundWorkloads(Vec::new()),
            MeshSliceCarrier::LocalIngressListeners(Vec::new()),
            MeshSliceCarrier::SidecarIngressDeclared(true),
            MeshSliceCarrier::SidecarIngressDeclaredPorts(2),
            MeshSliceCarrier::ConfigRevision(MeshConfigRevision::new("db", 42)),
            MeshSliceCarrier::Workloads(Vec::new()),
            MeshSliceCarrier::AmbientUdpSourceWorkloads(Vec::new()),
            MeshSliceCarrier::DestinationRuleHostExclusions(Vec::new()),
            MeshSliceCarrier::NodeWaypointAssertors(vec![NodeWaypointAssertor {
                spiffe_id: SpiffeId::new("spiffe://cluster.local/ns/ferrum/sa/node-waypoint")
                    .unwrap(),
                asserts: vec![SpiffeId::new("spiffe://cluster.local/ns/default/sa/app").unwrap()],
            }]),
            MeshSliceCarrier::NodeWaypointCaptureDestinations(Vec::new()),
            MeshSliceCarrier::NodeWaypointCapturePeerAuthentications(Vec::new()),
            MeshSliceCarrier::NodeWaypointCaptureMeshPolicies(Vec::new()),
            MeshSliceCarrier::WorkloadLabels(BTreeMap::from([(
                "app".to_string(),
                "api".to_string(),
            )])),
            MeshSliceCarrier::LabelsAmbiguous(true),
            MeshSliceCarrier::VirtualServiceL4Proxies(Vec::new()),
            MeshSliceCarrier::VirtualServiceL4Upstreams(Vec::new()),
            MeshSliceCarrier::HttpRoutes(MeshHttpRouteSet::default()),
            MeshSliceCarrier::MeshPolicies(Vec::new()),
            MeshSliceCarrier::ExtAuthzProviders(Vec::new()),
            MeshSliceCarrier::VirtualServiceCorsPolicies(Vec::new()),
            MeshSliceCarrier::PeerAuthentications(Vec::new()),
            MeshSliceCarrier::RequestAuthentications(Vec::new()),
            MeshSliceCarrier::ServiceEntries(Vec::new()),
            MeshSliceCarrier::TelemetryResources(Vec::new()),
            MeshSliceCarrier::ProxyConfigs(Vec::new()),
            MeshSliceCarrier::TrustBundles(sample_trust_bundle_set()),
            MeshSliceCarrier::OutboundTrafficPolicy(OutboundTrafficPolicy::AllowAny),
            MeshSliceCarrier::SidecarOutboundTrafficPolicy(OutboundTrafficPolicy::RegistryOnly),
            MeshSliceCarrier::MultiCluster(MultiClusterConfig::default()),
            MeshSliceCarrier::SidecarEgressScope(MeshEgressScopeSnapshot::default()),
            MeshSliceCarrier::WaypointGatewayClass("ferrum-waypoint".to_string()),
            MeshSliceCarrier::ServiceWaypointBoundServices(vec![MeshWaypointServiceRef {
                namespace: "default".to_string(),
                name: "reviews".to_string(),
            }]),
            MeshSliceCarrier::IstioRootNamespace("istio-system".to_string()),
        ];
        let mut names: Vec<String> = carriers.iter().map(|c| c.resource_name()).collect();
        names.sort();
        names.dedup();
        assert_eq!(names.len(), carriers.len(), "resource names must be unique");
        for carrier in carriers {
            let resource_name = carrier.resource_name();
            assert_eq!(
                carrier_resource_name_for_type_url(carrier.type_url()),
                Some(resource_name.as_str())
            );
        }
    }

    #[test]
    fn waypoint_gateway_class_carrier_rejects_hostile_input() {
        assert!(
            MeshSliceCarrier::decode(FERRUM_ECDS_WAYPOINT_GATEWAY_CLASS_TYPE_URL, b"\"\"").is_err(),
            "empty string must fail closed"
        );
        assert!(
            MeshSliceCarrier::decode(FERRUM_ECDS_WAYPOINT_GATEWAY_CLASS_TYPE_URL, b"\"   \"")
                .is_err(),
            "whitespace-only must fail closed"
        );
        assert!(
            MeshSliceCarrier::decode(
                FERRUM_ECDS_WAYPOINT_GATEWAY_CLASS_TYPE_URL,
                b"\" istio-waypoint\""
            )
            .is_err(),
            "leading whitespace must fail closed"
        );
        let oversized_name = "a".repeat(MAX_WAYPOINT_GATEWAY_CLASS_LEN + 1);
        let oversized_json = serde_json::to_vec(&oversized_name).expect("json");
        assert!(
            MeshSliceCarrier::decode(FERRUM_ECDS_WAYPOINT_GATEWAY_CLASS_TYPE_URL, &oversized_json)
                .is_err(),
            "over-length class name must fail closed"
        );
        let oversized_payload = format!(
            "\"{}\"",
            "b".repeat(MAX_WAYPOINT_GATEWAY_CLASS_CARRIER_BYTES)
        );
        assert!(oversized_payload.len() > MAX_WAYPOINT_GATEWAY_CLASS_CARRIER_BYTES);
        assert!(
            MeshSliceCarrier::decode(
                FERRUM_ECDS_WAYPOINT_GATEWAY_CLASS_TYPE_URL,
                oversized_payload.as_bytes()
            )
            .is_err(),
            "oversized carrier payload must fail closed"
        );
        assert!(
            MeshSliceCarrier::decode(FERRUM_ECDS_WAYPOINT_GATEWAY_CLASS_TYPE_URL, b"{not json")
                .is_err(),
            "malformed JSON must fail closed"
        );
    }

    #[test]
    fn service_waypoint_bound_services_carrier_rejects_hostile_input() {
        assert!(
            MeshSliceCarrier::decode(
                FERRUM_ECDS_SERVICE_WAYPOINT_BOUND_SERVICES_TYPE_URL,
                b"[{\"namespace\":\"\",\"name\":\"reviews\"}]"
            )
            .is_err(),
            "empty namespace must fail closed"
        );
        assert!(
            MeshSliceCarrier::decode(
                FERRUM_ECDS_SERVICE_WAYPOINT_BOUND_SERVICES_TYPE_URL,
                b"[{\"namespace\":\"default\",\"name\":\"\"}]"
            )
            .is_err(),
            "empty name must fail closed"
        );
        assert!(
            MeshSliceCarrier::decode(
                FERRUM_ECDS_SERVICE_WAYPOINT_BOUND_SERVICES_TYPE_URL,
                b"[{\"namespace\":\" default\",\"name\":\"reviews\"}]"
            )
            .is_err(),
            "leading whitespace must fail closed"
        );
        let oversized_name = "a".repeat(MAX_SERVICE_WAYPOINT_BOUND_REF_LEN + 1);
        let oversized_json = serde_json::to_vec(&vec![MeshWaypointServiceRef {
            namespace: "default".to_string(),
            name: oversized_name,
        }])
        .expect("json");
        assert!(
            MeshSliceCarrier::decode(
                FERRUM_ECDS_SERVICE_WAYPOINT_BOUND_SERVICES_TYPE_URL,
                &oversized_json
            )
            .is_err(),
            "oversized name must fail closed"
        );
        let oversized_payload = "x".repeat(MAX_SERVICE_WAYPOINT_BOUND_SERVICES_CARRIER_BYTES + 1);
        assert!(
            MeshSliceCarrier::decode(
                FERRUM_ECDS_SERVICE_WAYPOINT_BOUND_SERVICES_TYPE_URL,
                oversized_payload.as_bytes()
            )
            .is_err(),
            "oversized carrier payload must fail closed"
        );
        assert!(
            MeshSliceCarrier::decode(
                FERRUM_ECDS_SERVICE_WAYPOINT_BOUND_SERVICES_TYPE_URL,
                b"{not json"
            )
            .is_err(),
            "malformed JSON must fail closed"
        );
    }

    // `encode` helper is exercised indirectly by translator; keep a direct
    // smoke test so the function is not dead in test builds.
    #[test]
    fn encode_helper_matches_carrier_encode() {
        let workloads: Vec<Workload> = Vec::new();
        let direct = encode(&workloads).expect("encode");
        let via_carrier = MeshSliceCarrier::Workloads(workloads)
            .encode_value()
            .expect("encode");
        assert_eq!(direct, via_carrier);
    }

    /// Blank / whitespace-only root-namespace carriers are not trustworthy
    /// provenance: decode ignores them and emission omits empty/whitespace
    /// slice fields (issue #2469).
    #[test]
    fn blank_istio_root_namespace_carrier_is_ignored() {
        for blank in ["", "   ", "\t\n"] {
            let encoded = serde_json::to_vec(blank).expect("encode blank");
            let decoded =
                MeshSliceCarrier::decode(FERRUM_ECDS_ISTIO_ROOT_NAMESPACE_TYPE_URL, &encoded)
                    .expect("JSON decode succeeds");
            assert!(
                decoded.is_none(),
                "blank root carrier {blank:?} must be ignored at decode"
            );
        }

        for blank in ["", "  \t "] {
            let carriers = build_slice_carriers(&MeshSlice {
                istio_root_namespace: blank.to_string(),
                ..MeshSlice::default()
            });
            assert!(
                !carriers
                    .iter()
                    .any(|c| matches!(c, MeshSliceCarrier::IstioRootNamespace(_))),
                "empty/whitespace slice root must not be emitted"
            );
        }
    }
}
