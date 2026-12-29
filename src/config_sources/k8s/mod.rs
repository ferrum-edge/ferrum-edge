//! Kubernetes config-source translation (Layer 4).
//!
//! This module accepts unstructured Kubernetes resources and translates the
//! supported Istio + Gateway API surface into Ferrum's canonical Layer 2 model.
//! Unsupported resources fail closed when silent translation would be unsafe.

mod admitted_routes;
pub(crate) mod backend_ref;
pub(crate) mod backend_tls_policy;
mod core;
mod gateway_api;
mod gateway_class;
mod granted_references;
mod istio;
mod istio_gateway;
pub(crate) mod listenerset;
mod mesh_admission;
mod mesh_config;
mod refusals;
pub(crate) mod route_resource_admission;
pub(crate) mod route_table_admission;
// Public so external tests import translation-status types from this module
// instead of a binary-unused `pub use` re-export.
pub mod udp_amplification_policy;

pub(crate) use core::secret_object_is_valid_tls_certificate;
pub use core::{NodeWaypointInventory, POD_CLAIM_GRACE_WINDOW, PodClaimInventory};
pub(crate) use gateway_api::{
    TlsListenerMode, allowed_route_namespaces as parse_gateway_listener_allowed_route_namespaces,
    backend_lb_policy_conflict_losers, backend_lb_policy_status, gateway_api_section_name_is_valid,
    gateway_frontend_client_validation_error, listener_protocol_mode_is_supported,
    merge_backend_lb_policy_status, namespace_selector_matches, parse_gateway_api_duration_ms,
    parse_reference_grant_permissions, parse_tls_listener_mode,
};
pub use gateway_class::{
    FERRUM_GATEWAY_CONTROLLER_NAME, FERRUM_MESH_CONTROLLER_NAME, GatewayClassAuthority,
};
pub(crate) use granted_references::{Containment, withdraw_unpermitted_resources};
use granted_references::{GrantedReferenceRecorder, ReferenceGrantPermission};
pub use granted_references::{K8sGrantedReferences, VirtualServicesByNamespace};
// Issue #7538: the Gateway API status writer reports each GAMMA `Service`
// parentRef from the outcome translation recorded under the same key.
pub(crate) use gateway_api::gamma::{
    GAMMA_CONSUMER_ROUTE_PROGRAMMED_SCOPE_NOTE, GAMMA_PRODUCER_ROUTE_PROGRAMMED_SCOPE_NOTE,
    gamma_parent_ref_key, parent_ref_is_service, route_has_service_parent_ref,
};
pub(crate) use istio::service_host_components;
// Re-exported for the integration suite's at-cap/over-cap L4 candidate and
// projection assertions (`tests/integration/mesh_l7_routing_tests.rs`), which
// must observe the same constants the translator enforces rather than
// duplicated literals. The binary target compiles this module without that
// suite, so the re-exports are unused there.
#[allow(unused_imports)]
pub use istio::{MAX_L4_CANDIDATE_PROXIES, MAX_PROJECTED_L4_PROXIES};
// Shared with the Istio status writer (`crate::k8s_controller::istio_status`) so
// the translator's "emit cors plugin vs. leave unprojected" decision and the
// status writer's deferred-field reporting use one predicate and never diverge.
pub(crate) use istio::cors_policy_translatable;
// Shared with the Istio status writer the same way: Istio-valid retry settings
// the translator accepts without enforcing, and Telemetry entries past the
// first translated one, are reported by the same predicates that decide them.
pub(crate) use istio::{telemetry_deferred_fields, virtual_service_retry_deferred_fields};
// Same for DestinationRule `trafficPolicy` fields no scope applies.
pub(crate) use istio::destination_rule_deferred_traffic_policy_fields;
// Same for `http[].mirror` / `http[].mirrors` that are valid Istio but not
// projected (GHSA-gcwp-xp94-4pcv).
pub(crate) use istio::{
    virtual_service_route_mirror_is_deferred, virtual_service_route_mirrors_are_deferred,
};
// Same for `http[].route[].destination.subset`, which no HTTP route applies
// (issue #7862).
pub(crate) use istio::virtual_service_route_subset_is_deferred;
// Same for the mesh binding of a VirtualService's `http[]` routes (issue #7390):
// the status writer reports where they apply from the predicate that decides it.
pub(crate) use istio::virtual_service_binds_mesh;
// And for its `tcp[]`/`tls[]` routes, which only its own namespace applies.
pub(crate) use istio::{VirtualServiceMeshL4Scope, virtual_service_mesh_l4_scope};
// Istio `Gateway` admission of the L4 routes bound to a named gateway: the kind
// name its objects carry, and the refusals the status writer reports.
#[allow(unused_imports)]
pub use istio_gateway::{
    GatewayRouteKind, GatewayRouteRefusal, GatewayRouteRefusalReason, ISTIO_GATEWAY_KIND,
    VirtualServiceGatewayRefusals, k8s_object_kind,
};
// The status writer names the reach of a refused security resource's
// fail-closed marker from the scope the translator gives it (issue #7863).
pub use istio::RefusedTargetRefsReach;
pub(crate) use istio::refused_policy_scope;
// Issue #7499: the status writer classifies a refused cross-namespace
// VirtualService destination with the translator's own marker.
pub(crate) use istio::message_is_virtual_service_cross_namespace_refusal;
// Shared with the Istio status writer the same way: Sidecar `ingress[]`
// classification used by resolution and deferred-field reporting is one
// predicate, so modeled HTTP and stream listeners cannot be reported deferred.
pub(crate) use istio::{
    sidecar_ingress_protocol_is_http_family, sidecar_ingress_protocol_is_modeled,
};
// Shared with the Istio status writer the same way (issue #3262): the Sidecar
// `outboundTrafficPolicy` classification that decides the ENFORCED workload-scoped
// policy is the same one that produces the reported `deferred_fields` reason, so a
// fail-closed REGISTRY_ONLY degradation is never enforced without being reported
// (nor reported without being enforced).
pub(crate) use istio::{SidecarOutboundPolicy, classify_sidecar_outbound_traffic_policy};
// The status writer reports a rejected Sidecar's fail-closed marker from the
// same constructor the translation publishes (GHSA-2r85-85hh-23mw).
pub(crate) use istio::refused_sidecar;
// And a rejected DestinationRule's, the same way.
pub(crate) use istio::refused_destination_rule;
// Shared with the Istio status writer the same way: the ServiceEntry UDP-port
// classification used by translation/materialization (a `protocol: UDP` port is
// classified `AppProtocol::Udp`; external UDP egress materializes only on the
// EgressGateway allowlist and the Sidecar/Ambient STATIC-endpoint routes, issue
// #3263) and by the status writer's deferred-field reporting is one predicate,
// so a UDP ServiceEntry is never reported as fully accepted without its egress
// conditions. The status writer reaches it through the host-aware wrappers
// below (issue #7805): exact UDP hosts carry the "conditional" note, wildcard
// UDP hosts are reported as never materialized.
pub(crate) use istio::{
    service_entry_spec_has_udp_exact_host, service_entry_spec_has_udp_wildcard_host,
};
// HTTP-family wildcard host under `resolution: STATIC` with no usable endpoint
// (issue #7805): the materializer has no dial target and refuses it.
pub(crate) use istio::service_entry_spec_has_unresolvable_static_http_wildcard_host;
// Same shared-predicate contract for the stream-family egress wildcard-host
// refusal (issue #4535): a wildcard `spec.hosts[]` element with no declared
// `endpoints[]` is skipped by the stream-family materialization branch (HTTP
// dispatch concretizes the target per request instead), so the status writer
// reports it as deferred through the SAME predicate rather than re-deriving it.
pub(crate) use istio::service_entry_spec_has_unresolvable_stream_wildcard_host_with_endpoint_count;
// Same contract for address-less `endpoints[]` that name a `network`: skipped by
// the translator and reported as deferred by the status writer.
pub(crate) use istio::service_entry_endpoint_is_network_gateway_only;

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use crate::time_compat::UtcTimestamp;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::config::db_backend::NamespacedResourceId;
use crate::config::types::{
    BackendScheme, BackendTlsConfig, DispatchKind, GatewayConfig, LoadBalancerAlgorithm,
    MAX_TARGET_WEIGHT, PluginAssociation, PluginConfig, PluginScope, Proxy, ResponseBodyMode,
    RetryConfig, UPSTREAM_TARGET_SERVICE_NAME_TAG, UPSTREAM_TARGET_SERVICE_NAMESPACE_TAG,
    UPSTREAM_TARGET_SERVICE_PORT_TAG, Upstream, UpstreamTarget, default_namespace,
};
use crate::identity::spiffe::TrustDomain;
use crate::modes::mesh::config::{MeshConfig, WorkloadSelector};
use crate::plugins::utils::fault_roll::MAX_FAULT_DELAY_MS;
use crate::startup::sanitize_startup_cause;
use refusals::{
    MAX_TRANSLATION_PASSES, ObjectRefusal, PassRefusals, TranslationPasses, collect_refusals,
};

/// Marker phrase carried by a translation error for an object that is **valid**
/// under the pinned Gateway API CRD schema but names a shape Ferrum does not
/// implement.
///
/// The Gateway API status writer keys on it to report the upstream
/// `UnsupportedValue` reason instead of the generic `Invalid`, so an operator
/// can tell "this object is well formed and Ferrum will not serve it" from
/// "this object is malformed". Emit it verbatim inside a diagnostic that also
/// names the offending field.
pub(crate) const UNSUPPORTED_SHAPE_MARKER: &str = "is not implemented by Ferrum";
/// Shared translator/status marker for known but unimplemented filter actions.
pub(crate) const INCOMPATIBLE_FILTERS_MARKER: &str = "incompatible Gateway API filters";

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct K8sMetadata {
    #[serde(default)]
    pub name: String,
    /// Kubernetes object UID (`metadata.uid`). Used to key node-waypoint
    /// per-pod policy scope by the pod's exact UID. Optional + default so
    /// old K8s payload JSON deserializes unchanged.
    #[serde(default)]
    pub uid: String,
    #[serde(default = "default_namespace")]
    pub namespace: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation: Option<i64>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub labels: HashMap<String, String>,
    /// Object annotations. Required to read Istio waypoint bindings
    /// (`istio.io/use-waypoint`, `istio.io/waypoint-for`) and any other
    /// annotation-driven translation in the future. Optional + default so
    /// old K8s payload JSON deserializes unchanged.
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub annotations: HashMap<String, String>,
    #[serde(
        default,
        rename = "creationTimestamp",
        skip_serializing_if = "Option::is_none"
    )]
    pub creation_timestamp: Option<String>,
    #[serde(
        default,
        rename = "deletionTimestamp",
        skip_serializing_if = "Option::is_none"
    )]
    pub deletion_timestamp: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct K8sObject {
    #[serde(default, rename = "apiVersion")]
    pub api_version: String,
    pub kind: String,
    #[serde(default)]
    pub metadata: K8sMetadata,
    #[serde(default)]
    pub spec: Value,
    #[serde(default, skip_serializing_if = "is_empty_object")]
    pub status: Value,
}

#[derive(Debug, Clone)]
pub struct K8sTranslationOptions {
    pub namespace: String,
    pub node_waypoint_namespace: String,
    pub trust_domain: TrustDomain,
    pub prefer_istio_on_overlap: bool,
    pub istio_root_namespace: String,
    pub cluster_domain: String,
    /// Core Kubernetes Pod/Service/EndpointSlice discovery. Defaults to false
    /// on this options struct; the env-level default
    /// (`FERRUM_K8S_POD_DISCOVERY_ENABLED`) is true inside a pod.
    pub pod_discovery_enabled: bool,
    /// `FERRUM_K8S_ALLOW_SELECTORLESS_EXTERNAL_ENDPOINTS`. When true, a
    /// Gateway API backendRef to a selector-less Service in the route's own
    /// namespace may reach EndpointSlice IPs that no observed Pod, Service
    /// ClusterIP, Node address, or Node Pod CIDR claims (an external database
    /// or VM). Default false: only observed Pods of the Service's namespace
    /// are reachable. Never admits another namespace's observed Pods, FQDN
    /// endpoints, loopback/link-local/unspecified/multicast/cloud-metadata
    /// addresses, or a Service it cannot check because pod discovery is off.
    ///
    /// Takes effect only in a translation that observes at least one Node:
    /// without the Node watch (`FERRUM_K8S_NODE_LOCALITY_ENABLED` and `nodes`
    /// RBAC) a Node address or an unwatched Pod's IP looks external, so the
    /// translation keeps refusing unattributed IPs and warns instead.
    pub allow_selectorless_external_endpoints: bool,
    /// Whether Sidecar `ingress[]` custom inbound listeners are actually
    /// MATERIALIZED on the data plane (F6 §6.2) — the effective enforcement gate
    /// `FERRUM_MESH_SIDECAR_ENFORCED && !FERRUM_MESH_SIDECAR_ENFORCED_DRY_RUN`,
    /// mirroring the slice builder's `sidecar_enforced && !sidecar_dry_run`
    /// ingress predicate. The Istio status writer reports `ingress_modeled > 0`
    /// only when this is true, so the `FerrumAccepted` status never claims a
    /// listener is modeled while the data plane is still serving the default
    /// inbound behavior (dry-run / default-off). Default false (matches the env
    /// default and the slice builder). Egress narrowing has its OWN, looser gate
    /// (`enforced || dry_run`) and is not affected by this.
    ///
    /// The SAME effective gate governs `Sidecar.outboundTrafficPolicy`
    /// application (issue #3262) — the slice builder resolves the workload-scoped
    /// policy under the identical `sidecar_enforced && !sidecar_dry_run`
    /// predicate — so the status writer reports the translated mode as APPLIED
    /// only when this is true. It is deliberately one flag, not two: both are
    /// "the applicable Sidecar changes data-plane behavior beyond narrowing what
    /// the slice contains".
    pub mesh_sidecar_ingress_enforced: bool,
    /// Whether this Kubernetes source is an authoritative owner of mesh state
    /// (issue #2452).
    ///
    /// True exactly when the controller watches at least one mesh-contributing
    /// kind — Istio CRDs, Gateway API (waypoint bindings / mesh services), or
    /// core Pod/Service/EndpointSlice discovery. Only then may an empty
    /// translation withdraw previously published Kubernetes mesh objects;
    /// a controller that watches none of them owns nothing and must never
    /// withdraw mesh state another source published.
    ///
    /// Deliberately derived from CONFIGURATION, not from the current
    /// snapshot's contents: deriving it from content would revoke authority at
    /// exactly the moment the last object is deleted, which is the bug this
    /// flag exists to fix. Defaults to `false` so a caller that has not thought
    /// about ownership cannot widen Kubernetes authority by accident.
    pub mesh_overlay_authority: bool,
    /// Whether the root-namespace `istio` ConfigMap is a configured meshConfig
    /// source for the mesh-wide outbound traffic policy (issue #7808). The
    /// controller sets it from `FERRUM_K8S_WATCH_ISTIO_CRDS &&
    /// FERRUM_K8S_WATCH_MESH_CONFIG`: a ConfigMap that reaches the translator
    /// only through another watch (Gateway API CA bundles) must not change
    /// egress enforcement for an operator who opted out of meshConfig.
    /// Defaults to `true` for direct translator callers.
    pub mesh_config_outbound_policy_enabled: bool,
    /// Process-lifetime last Ready NodeWaypoint endpoint per node. Shared
    /// across reconciles so a same-node rolling restart does not publish a
    /// metadata-stripped mesh under an unchanged Kubernetes revision.
    /// Restore is node-scoped: only a trusted not-Ready or terminating
    /// replacement on that node may reattach the remembered endpoint.
    pub node_waypoint_inventory: NodeWaypointInventory,
    /// Pod IP claims seen within [`POD_CLAIM_GRACE_WINDOW`], shared across
    /// reconciles so a Pod deleted before the EndpointSlice controller drops
    /// its terminating endpoint still owns that endpoint's IP for EndpointSlice
    /// attribution (issue #6108).
    pub pod_claim_inventory: PodClaimInventory,
    /// Namespaces excluded from ambient enrollment. Matches the node-agent
    /// capture skip set: `pod_watcher::DEFAULT_EXCLUDED_NAMESPACES` plus
    /// `FERRUM_NODE_AGENT_EXCLUDED_NAMESPACES`. Identity-only NodeWaypoint
    /// assertion grants reuse this so a namespace the node agent will not
    /// capture cannot enter the HBONE assertion inventory.
    pub excluded_namespaces: HashSet<String>,
    source_namespaces: Option<HashSet<String>>,
    pod_source_namespaces: Option<HashSet<String>>,
}

/// A stable, value-redacted validation error for a Gateway listener's
/// `allowedRoutes` namespace policy.
///
/// The field path identifies the invalid selector surface without echoing a
/// user-supplied label key, label value, or operator into status or logs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GatewayApiListenerValidationError {
    field: &'static str,
    message: &'static str,
}

impl GatewayApiListenerValidationError {
    const fn new(field: &'static str, message: &'static str) -> Self {
        Self { field, message }
    }

    pub const fn field(&self) -> &'static str {
        self.field
    }

    pub const fn message(&self) -> &'static str {
        self.message
    }
}

impl std::fmt::Display for GatewayApiListenerValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.field, self.message)
    }
}

impl std::error::Error for GatewayApiListenerValidationError {}

/// Validate the namespace attachment policy for one unstructured Gateway
/// listener.
///
/// Translation and status use the same underlying fallible parser so a
/// malformed AND selector cannot be weakened differently on either surface.
pub fn validate_gateway_listener_allowed_routes(
    listener: &Value,
) -> Result<(), GatewayApiListenerValidationError> {
    gateway_api::allowed_route_namespaces(listener).map(|_| ())
}

/// Validate one unstructured ListenerSet listener against the pinned v1.5.1
/// ListenerEntry required/bounded shape (name/port/protocol/hostname/TLS plus
/// allowedRoutes). Translation and status share this predicate.
pub fn validate_listenerset_listener_entry(
    listener: &Value,
) -> Result<(), GatewayApiListenerValidationError> {
    gateway_api::validate_listenerset_listener_entry(listener)
}

impl K8sTranslationOptions {
    pub fn new(namespace: String, trust_domain: TrustDomain) -> Self {
        let source_namespaces = HashSet::from([namespace.clone()]);
        let pod_source_namespaces = HashSet::from([namespace.clone()]);
        Self {
            node_waypoint_namespace: namespace.clone(),
            namespace,
            trust_domain,
            prefer_istio_on_overlap: true,
            istio_root_namespace: "istio-system".to_string(),
            cluster_domain: "cluster.local".to_string(),
            pod_discovery_enabled: false,
            allow_selectorless_external_endpoints: false,
            mesh_sidecar_ingress_enforced: false,
            mesh_overlay_authority: false,
            mesh_config_outbound_policy_enabled: true,
            node_waypoint_inventory: NodeWaypointInventory::new(),
            pod_claim_inventory: PodClaimInventory::new(),
            excluded_namespaces: crate::ebpf::pod_watcher::excluded_namespaces_from_env(),
            source_namespaces: Some(source_namespaces),
            pod_source_namespaces: Some(pod_source_namespaces),
        }
    }

    pub fn with_pod_discovery_enabled(mut self, enabled: bool) -> Self {
        self.pod_discovery_enabled = enabled;
        self
    }

    /// Set `FERRUM_K8S_ALLOW_SELECTORLESS_EXTERNAL_ENDPOINTS`. See
    /// [`K8sTranslationOptions::allow_selectorless_external_endpoints`].
    pub fn with_selectorless_external_endpoints_allowed(mut self, allowed: bool) -> Self {
        self.allow_selectorless_external_endpoints = allowed;
        self
    }

    /// Set the effective Sidecar ingress enforcement gate
    /// (`FERRUM_MESH_SIDECAR_ENFORCED && !FERRUM_MESH_SIDECAR_ENFORCED_DRY_RUN`).
    /// The Istio status writer reports `ingress_modeled` as materialized only
    /// when this is true, keeping the status in lock-step with what the slice
    /// builder actually materializes.
    pub fn with_mesh_sidecar_ingress_enforced(mut self, enforced: bool) -> Self {
        self.mesh_sidecar_ingress_enforced = enforced;
        self
    }

    /// Declare whether this Kubernetes source authoritatively owns mesh state.
    /// See [`K8sTranslationOptions::mesh_overlay_authority`].
    pub fn with_mesh_overlay_authority(mut self, authoritative: bool) -> Self {
        self.mesh_overlay_authority = authoritative;
        self
    }

    /// Declare whether the root `istio` ConfigMap's
    /// `outboundTrafficPolicy` is consumed. See
    /// [`K8sTranslationOptions::mesh_config_outbound_policy_enabled`].
    pub fn with_mesh_config_outbound_policy_enabled(mut self, enabled: bool) -> Self {
        self.mesh_config_outbound_policy_enabled = enabled;
        self
    }

    pub fn with_istio_root_namespace(mut self, namespace: String) -> Self {
        if !namespace.trim().is_empty() {
            self.istio_root_namespace = namespace;
        }
        self
    }

    pub fn with_node_waypoint_namespace(mut self, namespace: String) -> Self {
        if !namespace.trim().is_empty() {
            self.node_waypoint_namespace = namespace;
        }
        self
    }

    /// Share a process-lifetime NodeWaypoint inventory across translations.
    pub fn with_node_waypoint_inventory(mut self, inventory: NodeWaypointInventory) -> Self {
        self.node_waypoint_inventory = inventory;
        self
    }

    /// Share a process-lifetime Pod IP claim inventory across translations.
    /// See [`K8sTranslationOptions::pod_claim_inventory`].
    pub fn with_pod_claim_inventory(mut self, inventory: PodClaimInventory) -> Self {
        self.pod_claim_inventory = inventory;
        self
    }

    /// Override the ambient-enrollment skip set. Production callers should
    /// keep the `new()` default, which is the same set the node agent builds.
    pub fn with_excluded_namespaces(mut self, namespaces: HashSet<String>) -> Self {
        self.excluded_namespaces = namespaces;
        self
    }

    pub fn with_cluster_domain(mut self, domain: String) -> Self {
        // Empty/whitespace falls back to the existing default (`cluster.local`)
        // rather than producing a translator that can never match a FQDN host.
        if !domain.trim().is_empty() {
            self.cluster_domain = domain;
        }
        self
    }

    pub fn with_source_namespaces(mut self, namespaces: Vec<String>) -> Self {
        let source_namespaces = if namespaces.is_empty() {
            None
        } else {
            Some(namespaces.into_iter().collect())
        };
        self.pod_source_namespaces = source_namespaces.clone();
        self.source_namespaces = source_namespaces;
        self
    }

    pub fn with_pod_source_namespaces(mut self, namespaces: Vec<String>) -> Self {
        self.pod_source_namespaces = if namespaces.is_empty() {
            None
        } else {
            Some(namespaces.into_iter().collect())
        };
        self
    }

    fn includes_namespace(&self, namespace: &str) -> bool {
        self.source_namespaces
            .as_ref()
            .is_none_or(|namespaces| namespaces.contains(namespace))
    }

    fn includes_pod_namespace(&self, namespace: &str) -> bool {
        self.pod_source_namespaces
            .as_ref()
            .is_none_or(|namespaces| namespaces.contains(namespace))
    }

    /// Whether the Pod watch scope covers every namespace (issue #6108).
    fn watches_every_pod_namespace(&self) -> bool {
        self.pod_source_namespaces.is_none()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsupportedK8sResource {
    pub kind: String,
    pub namespace: String,
    pub name: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum K8sTranslateError {
    Unsupported(UnsupportedK8sResource),
    InvalidResource {
        kind: String,
        namespace: String,
        name: String,
        message: String,
    },
}

impl std::fmt::Display for K8sTranslateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unsupported(resource) => write!(
                f,
                "unsupported Kubernetes resource {:?}/{:?} {:?}: {}",
                resource.namespace, resource.name, resource.kind, resource.reason
            ),
            Self::InvalidResource {
                kind,
                namespace,
                name,
                message,
            } => write!(
                f,
                "invalid Kubernetes resource {:?}/{:?} {:?}: {}",
                namespace, name, kind, message
            ),
        }
    }
}

impl std::error::Error for K8sTranslateError {}

#[derive(Debug, Clone, Default)]
pub struct K8sTranslation {
    pub config: GatewayConfig,
    pub warnings: Vec<String>,
    /// Gateway API route conflicts computed over the routes that survived
    /// translator validation. Invalid routes are excluded so the status writer
    /// does not mark a valid (and materialized) route as `Conflicted=True`
    /// against an older sibling that the translator already dropped.
    pub route_conflicts: Vec<GatewayApiRouteConflict>,
    /// Route parentRefs that actually produced live route configuration.
    /// Status uses this per-parent set instead of route-wide proxy IDs so a
    /// route attached to one programmed parent and one fail-closed parent does
    /// not report both parents as Programmed.
    pub materialized_route_parents: HashSet<GatewayApiMaterializedRouteParent>,
    /// Gateway listeners that actually produced a synthetic `MeshService` in
    /// this translation. Status consumes this provenance set instead of
    /// inferring ownership from a collision-prone service name.
    pub materialized_gateway_listeners: HashSet<GatewayApiListenerKey>,
    /// Per-`BackendTLSPolicy` translation outcome, projected for the Gateway
    /// API status writer. Computed during translation (the only place the
    /// ConfigMap/Secret CA index exists) so status planning never retranslates.
    pub backend_tls_policy_statuses: Vec<GatewayApiBackendTlsPolicyStatus>,
    /// Per-`UDPResponseAmplificationPolicy` translation outcome for status.
    pub udp_amplification_policy_statuses:
        Vec<udp_amplification_policy::GatewayApiUdpAmplificationPolicyStatus>,
    /// Effective UDP amplification posture per generated UDPRoute parentRef.
    pub udp_amplification_route_postures:
        Vec<udp_amplification_policy::GatewayApiUdpAmplificationRoutePosture>,
    /// Per-`ListenerSet` attachment/materialization outcome for status.
    /// Computed with listener policy collection so Gateway
    /// `status.attachedListenerSets` and ListenerSet conditions stay aligned
    /// with the listeners that actually received traffic.
    pub listenerset_statuses: Vec<GatewayApiListenerSetStatus>,
    /// Gateway listeners this translation refused because two listeners claim
    /// one numeric port with physically incompatible frontend shapes, keyed by
    /// listener identity with the operator-facing reason.
    ///
    /// The status writer projects these as `Conflicted=True` /
    /// `Programmed=False`, so a listener admission refused can never report
    /// `Accepted=True` / `NoConflicts`.
    pub listener_conflicts:
        std::collections::BTreeMap<GatewayApiListenerKey, GatewayApiListenerConflict>,
    /// Gateway/ListenerSet listeners withdrawn because another admitted
    /// listener owns the same explicit SNI hostname with a different complete
    /// certificate set. Unlike physical port conflicts, a Gateway loser keeps
    /// `Accepted=True`; status consumes this exact post-admission map so a
    /// listener removed earlier by physical arbitration cannot remain a stale
    /// hostname winner.
    pub frontend_tls_hostname_conflicts:
        std::collections::BTreeMap<GatewayApiListenerKey, GatewayApiListenerKey>,
    /// Route claims this translation refused because two different Gateway API
    /// listeners materialize one physical `(namespace, hosts, listen path,
    /// listen port)` route slot. Runtime materialization is withdrawn on both
    /// sides, so status must never report the claim as programmed.
    ///
    /// Entries are listener-exact, so the status writer can name the refused
    /// listener without collapsing siblings that merely share a port. They mark
    /// the parentRef `Conflicted`; whether that parentRef is also withdrawn
    /// from `Accepted`/`Programmed` is decided by
    /// [`Self::materialized_route_parents`], which still carries the parentRef
    /// whenever it keeps serving through any other listener or claim. A refused
    /// claim therefore never withdraws a surviving parent or listener.
    pub refused_route_attachments: HashSet<GatewayApiRouteAttachment>,
    /// Route claims this translation refused because they share one listener's
    /// `(hosts, listen path)` slot with an earlier same-kind claim that dials
    /// its backend over a different transport (BackendTLSPolicy coverage
    /// differs). One route-table slot keeps one backend scheme, so the later
    /// claim is withdrawn while the earlier one keeps serving.
    ///
    /// Kept apart from [`Self::refused_route_attachments`] so status can name
    /// the real cause instead of a different-listener ambiguity. A refused
    /// claim can share its attachment identity with a claim that still serves
    /// (two rules of one Route on one listener); whether the parentRef is
    /// withdrawn is decided by [`Self::materialized_route_parents`] exactly as
    /// for listener ambiguity.
    pub transport_refused_route_attachments: HashSet<GatewayApiRouteAttachment>,
    /// EndpointSlice attribution verdicts for Gateway API backendRefs to core
    /// Services (issue #6108). The status writer reads this so `ResolvedRefs`
    /// matches what translation refused.
    pub(crate) endpoint_slices: backend_ref::EndpointSliceGuard,
    /// The outcome of every `Service` parentRef of an `HTTPRoute` /
    /// `GRPCRoute` (Gateway API GAMMA, issue #7538), keyed by route and the
    /// canonical parent key. The status writer projects `status.parents[]`
    /// for these parents from this map alone.
    pub gamma_route_parents: HashMap<GammaParentKey, GammaParentOutcome>,
    /// Scoped VirtualService conflicts for programmed producer GAMMA routes
    /// (issue #7538): when a cross-namespace waypoint VirtualService or a
    /// namespace-private (`exportTo: ["."]`) producer-namespace VirtualService
    /// can supersede GAMMA on a subset of subscribers, records
    /// `(programmed_message, conflicted_message)` so `status.parents[]`
    /// exposes `Conflicted=True` while preserving `Programmed=True` where the
    /// route still serves.
    pub gamma_route_scoped_conflicts: HashMap<GammaParentKey, (String, String)>,
    /// The `tcp[]` / `tls[]` bindings to a named gateway that are not served,
    /// by VirtualService. The Istio status writer reports them.
    pub virtual_service_gateway_refusals: HashMap<K8sResourceKey, VirtualServiceGatewayRefusals>,
    /// How many hosts of each VirtualService this translation left out have a
    /// route that keeps them closed. A VirtualService without such a host is
    /// not listed. The Istio status writer reports it.
    pub closed_virtual_service_hosts: HashMap<K8sResourceKey, usize>,
    /// Telemetry tracing providers this translation skipped, keyed by the
    /// Telemetry's `(namespace, name)` (issue #7814): a name-only reference
    /// that `meshConfig.extensionProviders` does not declare as a supported
    /// tracing provider, or an inline provider of an unrecognised type. The
    /// Istio status writer lists them in the Telemetry's `deferred_fields`.
    pub telemetry_skipped_tracing_providers: HashMap<(String, String), SkippedTracingProviders>,
    /// Where the fail-closed marker of each `targetRefs` AuthorizationPolicy
    /// this translation left out applies, computed against this snapshot's
    /// Services and waypoint bindings (issue #7863). Keyed by the excluded
    /// object's exact identity. A policy absent from the map keeps the
    /// namespace-wide (mesh-wide in the Istio root namespace) marker. The
    /// marker builder and the Istio status writer both read it, so status
    /// names the reach that is enforced.
    pub refused_authorization_policy_reach: HashMap<K8sResourceKey, RefusedTargetRefsReach>,
    /// The route objects that serve through each generated route proxy, by the
    /// proxy's `(namespace, id)`. The publication gate works on proxies, so
    /// status needs this to report a refused one on its routes.
    pub route_proxy_owners: HashMap<(String, String), BTreeSet<K8sResourceKey>>,
}

/// Skipped Telemetry tracing providers of one Telemetry, bounded for status
/// (issue #7814): at most [`SkippedTracingProviders::MAX_ENTRIES`] entries are
/// kept, and the rest are only counted, so one object's status stays small.
#[derive(Debug, Clone, Default)]
pub struct SkippedTracingProviders {
    /// Status entries, in translation order.
    pub entries: Vec<String>,
    /// Distinct skipped references beyond [`Self::MAX_ENTRIES`].
    pub omitted: usize,
    keys: HashSet<String>,
}

impl SkippedTracingProviders {
    /// Most entries listed for one Telemetry.
    pub const MAX_ENTRIES: usize = 8;

    pub(crate) fn record(&mut self, key: String, entry: String) {
        if !self.keys.insert(key) {
            return;
        }
        if self.entries.len() < Self::MAX_ENTRIES {
            self.entries.push(entry);
        } else {
            self.omitted = self.omitted.saturating_add(1);
        }
    }
}

/// One `Service` parentRef of an `HTTPRoute` / `GRPCRoute` (GAMMA, issue
/// #7538): the route and the key `gamma_parent_ref_key` derives.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct GammaParentKey {
    pub route: K8sResourceKey,
    pub parent_ref: String,
}

/// Translation outcome of one GAMMA `Service` parentRef, in the vocabulary the
/// status writer publishes on `status.parents[].conditions`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GammaParentOutcome {
    /// Carried as a mesh route (`Accepted=True`, `Programmed=True`).
    /// `producer` is a route in the Service's own namespace.
    Programmed { producer: bool },
    /// Accepted, but no rule could be materialized.
    NoRules,
    /// Accepted but not carried yet (`Programmed=False`, reason `Pending`).
    Pending { message: String },
    /// The parentRef names no routable Service or port
    /// (`Accepted=False`, reason `NoMatchingParent`).
    NoMatchingParent { message: String },
    /// A valid value mesh data planes do not apply
    /// (`Accepted=False`, reason `UnsupportedValue`).
    UnsupportedValue { message: String },
    /// Lost GAMMA precedence (`Accepted=False`, reason `Conflicted`).
    Conflicted { message: String },
}

/// One refused Gateway API listener claim, in the shape
/// `Gateway.status.listeners[].conditions[type=Conflicted]` publishes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayApiListenerConflict {
    /// Gateway API `ListenerConditionReason` for `Conflicted=True` —
    /// `ProtocolConflict` when the port is claimed by incompatible physical
    /// shapes (HTTP-family vs raw TCP/TLS stream on one TCP transport, or
    /// plaintext vs an effective TLS-serving HTTP-family slot),
    /// `HostnameConflict` when effective per-namespace TLS serving slots on
    /// one socket resolve to different credentials or a same-protocol
    /// hostname loses ListenerSet/Gateway precedence.
    pub reason: &'static str,
    pub message: String,
}

/// Translation outcome for one Gateway API `BackendTLSPolicy`, in the shape the
/// status writer publishes on `status.ancestors[].conditions`.
///
/// Reasons come from the Gateway API `PolicyConditionReason` vocabulary so the
/// values are portable: `Accepted` / `Conflicted` / `Invalid` /
/// `NoValidCACertificate` / `TargetNotFound` on `Accepted`, and `ResolvedRefs`
/// / `InvalidCACertificateRef` / `InvalidKind` / `RefNotPermitted` on
/// `ResolvedRefs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayApiBackendTlsPolicyStatus {
    pub policy: K8sResourceKey,
    pub accepted: bool,
    pub accepted_reason: String,
    pub accepted_message: String,
    pub resolved_refs: bool,
    pub resolved_refs_reason: String,
    pub resolved_refs_message: String,
}

/// Translation/attachment outcome for one Gateway API `ListenerSet`.
///
/// A ListenerSet counts toward Gateway `status.attachedListenerSets` only when
/// `attached` is true (valid parentRef, selected by `allowedListeners`, and
/// `Accepted=True`). Status conditions must never claim Accepted/Programmed for
/// listeners Ferrum did not materialize.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayApiListenerSetStatus {
    pub resource: K8sResourceKey,
    pub parent_gateway: Option<(String, String)>,
    pub attached: bool,
    pub accepted: bool,
    pub accepted_reason: String,
    pub accepted_message: String,
    pub programmed: bool,
    pub programmed_reason: String,
    pub programmed_message: String,
    /// Listener names for which translation emitted the ListenerSet-owned mesh
    /// service. Typed forward evidence keeps Programmed correlated to exact
    /// listeners even when operators inspect synthetic service names.
    pub programmed_listeners: Vec<String>,
    /// Listener name → conflict reason (`HostnameConflict` / `ProtocolConflict`).
    pub listener_conflicts: Vec<(String, String)>,
}

/// Ceiling on the per-Service port metadata retained for BackendTLSPolicy.
///
/// Kubernetes places no hard limit on `Service.spec.ports`, and this index is
/// built from untrusted cluster input, so the retained view is bounded. A
/// Service that exceeds the cap is marked [`ServicePortIndex::truncated`] and
/// every BackendTLSPolicy targeting it is rejected: an incomplete port view
/// cannot prove a target port *is* TCP, and guessing would be the exact
/// failure this index exists to prevent.
pub(crate) const MAX_INDEXED_SERVICE_PORTS: usize = 64;

/// Transport of one `Service.spec.ports[]` entry.
///
/// Modeled as an explicit transport rather than a `udp: bool` predicate.
/// Gateway API `BackendTLSPolicy` governs **TCP** traffic, so the question a
/// policy has to answer is "is this port TCP?", not "is this port UDP?" — and
/// those two differ for `SCTP` and for any `protocol` value Ferrum does not
/// recognize. Collapsing them onto `!udp` made an SCTP port (and a typo'd or
/// future protocol) silently *eligible* for backend TLS, which is the one
/// answer the transport check exists to prevent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ServicePortTransport {
    /// `protocol: TCP`, or the field omitted (Kubernetes defaults it to TCP).
    Tcp,
    Udp,
    Sctp,
    /// A `protocol` value that is present but is not one of the three
    /// Kubernetes core protocols. Never TCP-eligible: an unrecognized transport
    /// cannot be *proven* to be TCP, so it fails closed.
    Unrecognized,
}

impl ServicePortTransport {
    /// Classify `Service.spec.ports[].protocol`.
    ///
    /// `None` is [`Self::Tcp`]: the field is optional and Kubernetes defaults it
    /// to TCP. Comparison is ASCII-case-insensitive so a non-canonical spelling
    /// cannot slip a non-TCP port past the check by failing an exact match —
    /// and, unlike the previous `!udp` model, an unmatched spelling lands on
    /// [`Self::Unrecognized`] rather than on TCP.
    pub(crate) fn from_protocol_field(protocol: Option<&str>) -> Self {
        match protocol {
            None => Self::Tcp,
            Some(value) if value.eq_ignore_ascii_case("TCP") => Self::Tcp,
            Some(value) if value.eq_ignore_ascii_case("UDP") => Self::Udp,
            Some(value) if value.eq_ignore_ascii_case("SCTP") => Self::Sctp,
            Some(_) => Self::Unrecognized,
        }
    }

    /// Whether a `BackendTLSPolicy` may govern a port with this transport.
    pub(crate) fn is_tcp(self) -> bool {
        matches!(self, Self::Tcp)
    }

    /// Operator-facing transport name for a policy status message.
    ///
    /// A fixed, bounded set — deliberately never the raw `protocol` string,
    /// which is untrusted cluster input and would otherwise be echoed verbatim
    /// onto a `status.ancestors[].conditions[].message` surface.
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Tcp => "TCP",
            Self::Udp => "UDP",
            Self::Sctp => "SCTP",
            Self::Unrecognized => "not a recognized Kubernetes protocol",
        }
    }
}

/// One `Service.spec.ports[]` entry, reduced to what BackendTLSPolicy needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct IndexedServicePort {
    pub port: u16,
    /// `spec.ports[].name` — what a policy `targetRefs[].sectionName` names.
    pub name: Option<String>,
    /// Classified `spec.ports[].protocol`.
    pub transport: ServicePortTransport,
}

/// Bounded, deterministic port view of one collected `Service`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ServicePortIndex {
    /// Ports ordered by `(port, name)` so translation outcomes never depend on
    /// the order Kubernetes happened to serialize `spec.ports`.
    pub ports: Vec<IndexedServicePort>,
    /// The Service declared more than [`MAX_INDEXED_SERVICE_PORTS`] ports, so
    /// `ports` is an incomplete view and no transport conclusion is sound.
    pub truncated: bool,
}

impl ServicePortIndex {
    /// The indexed entry for a numeric Service port.
    pub(crate) fn port(&self, port: u16) -> Option<&IndexedServicePort> {
        self.ports.iter().find(|entry| entry.port == port)
    }

    /// The indexed entry a `sectionName` names (`spec.ports[].name`).
    pub(crate) fn named(&self, section_name: &str) -> Option<&IndexedServicePort> {
        self.ports
            .iter()
            .find(|entry| entry.name.as_deref() == Some(section_name))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SourceKind {
    Istio,
    GatewayApi,
}

/// What [`K8sAccumulator::upsert_proxy`] did with a candidate proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProxyUpsert {
    /// No proxy held the `(namespace, id)`; the candidate was added.
    Inserted,
    /// The candidate replaced the proxy that held the `(namespace, id)`.
    Replaced,
    /// The candidate was dropped; the proxy already holding the
    /// `(namespace, id)` (or none, for an empty key) stays.
    Ignored,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct K8sResourceKey {
    pub api_version: String,
    pub kind: String,
    pub namespace: String,
    pub name: String,
}

impl K8sResourceKey {
    pub fn from_object(object: &K8sObject) -> Self {
        Self {
            api_version: object.api_version.clone(),
            kind: object.kind.clone(),
            namespace: object.metadata.namespace.clone(),
            name: object.metadata.name.clone(),
        }
    }

    /// Match against a live object. An empty `api_version` matches every API
    /// version of the same kind, namespace, and name.
    pub fn matches_object(&self, object: &K8sObject) -> bool {
        self.kind == object.kind
            && self.namespace == object.metadata.namespace
            && self.name == object.metadata.name
            && (self.api_version.is_empty() || self.api_version == object.api_version)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct GatewayApiRouteConflictKey {
    pub route_family: String,
    pub parent_ref: String,
    pub hostname: String,
    pub listen_path: String,
    pub match_signature: String,
    /// The Gateway listener this claim attaches to. `None` for the deliberately
    /// parentless legacy shape (and for context-free helpers without an
    /// accumulator). With a populated accumulator, a declared Gateway parent
    /// that resolves no concrete listener contributes no conflict key at all —
    /// it must not invent a traffic-ownership domain while status reports an
    /// attachment failure.
    ///
    /// This is the identity, not `listen_port`: sibling listeners can share a
    /// numeric port, and collapsing them would make one listener's cross-kind
    /// loss withdraw an unrelated sibling claim.
    pub listener: Option<GatewayApiListenerKey>,
    /// Numeric port of `listener`, carried for diagnostics and for the
    /// runtime `Proxy.listen_port` stamp. Always derived from `listener`, so it
    /// never widens the identity.
    pub listen_port: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayApiRouteConflict {
    pub key: GatewayApiRouteConflictKey,
    pub winner: K8sResourceKey,
    pub loser: K8sResourceKey,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct GatewayApiMaterializedRouteParent {
    pub route: K8sResourceKey,
    pub parent_ref: String,
}

/// One Ferrum-managed route attachment: the exact `(route, parentRef,
/// listener)` claim a single materialized HTTP-family route proxy occupies.
///
/// Identity is the resolved [`GatewayApiListenerKey`], never the numeric port,
/// the route name, or the hostname: sibling listeners may share a port, so
/// collapsing them would let one listener's refusal withdraw an unrelated
/// claim. `listener` is `None` only for the deliberately parentless legacy
/// shape (a port-agnostic claim). A declared Gateway parentRef that resolves
/// no concrete listener must not materialize an attachment at all.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct GatewayApiRouteAttachment {
    pub route: K8sResourceKey,
    pub parent_ref: String,
    pub listener: Option<GatewayApiListenerKey>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) struct K8sServiceKey {
    pub namespace: String,
    pub name: String,
}

impl K8sServiceKey {
    pub(crate) fn new(namespace: impl Into<String>, name: impl Into<String>) -> Option<Self> {
        let namespace = namespace.into();
        let name = name.into();
        if namespace.trim().is_empty() || name.trim().is_empty() {
            return None;
        }
        Some(Self { namespace, name })
    }
}

/// Parent resource kind that owns a Gateway API listener entry.
///
/// Gateway listeners are authored on `Gateway.spec.listeners`. ListenerSet
/// listeners attach through `ListenerSet.spec.parentRef` and are keyed by the
/// ListenerSet identity so routes can parentRef the ListenerSet directly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum GatewayApiListenerParentKind {
    #[default]
    Gateway,
    ListenerSet,
}

impl GatewayApiListenerParentKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Gateway => "Gateway",
            Self::ListenerSet => "ListenerSet",
        }
    }

    /// Kind-scoped prefix for synthetic listener `MeshService` names.
    ///
    /// Distinct from [`Self::as_str`]: mesh consumers key services by
    /// `(namespace, name)` and must never alias a Gateway-derived service with a
    /// ListenerSet-derived one.
    pub fn mesh_service_kind_prefix(self) -> &'static str {
        match self {
            Self::Gateway => "gateway",
            Self::ListenerSet => "listenerset",
        }
    }
}

/// Synthetic `MeshService.name` for one Gateway- or ListenerSet-derived listener.
///
/// Format: `{kind}-{parent_byte_len}-{parent_name}-{listener_name}` where `kind`
/// is `gateway` or `listenerset` and `parent_byte_len` is the UTF-8 byte length
/// of `parent_name` in decimal with no leading zeros (except `0` for empty).
///
/// Downstream mesh consumers key services by `(namespace, name)`. A plain
/// hyphen join of parent and listener is ambiguous: Gateway `a-b` + listener
/// `c` and Gateway `a` + listener `b-c` both yield `gateway-a-b-c`, so one
/// entry can overwrite the other while exact listener provenance still marks
/// both Programmed. Length-prefixing the parent makes `(parent, listener)`
/// injective within each kind without truncating and without assuming a
/// DNS-label ceiling — `MeshService.name` validation only requires a non-empty
/// string. Kind prefixes keep the two resource kinds disjoint even when their
/// resource names collide.
pub fn gateway_api_listener_mesh_service_name(
    kind: GatewayApiListenerParentKind,
    parent_name: &str,
    listener_name: &str,
) -> String {
    format!(
        "{}-{}-{parent_name}-{listener_name}",
        kind.mesh_service_kind_prefix(),
        parent_name.len()
    )
}

/// Stable identity of one Gateway API listener.
///
/// This is the arbitration/materialization domain for HTTP-family routes: a
/// numeric port is **not** an identity, because Gateway API explicitly permits
/// several listeners of one Gateway (and listeners of different Gateways) to
/// share a port while being distinguished by `hostname` and protocol. Keying
/// anything listener-specific by port alone lets a sibling listener suppress or
/// TLS-taint an unrelated claim. The parent kind is part of the identity so a
/// Gateway and ListenerSet with the same namespace/name cannot collide.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GatewayApiListenerKey {
    pub namespace: String,
    pub parent_kind: GatewayApiListenerParentKind,
    /// Parent resource name (`Gateway` or `ListenerSet`).
    pub gateway: String,
    pub listener: String,
}

impl std::fmt::Display for GatewayApiListenerKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}/{}/{}#{}",
            self.parent_kind.as_str(),
            self.namespace,
            self.gateway,
            self.listener
        )
    }
}

/// The physical route-table slot one materialized Gateway API proxy occupies.
///
/// Two claims with the same slot are the same `(namespace, hosts, listen_path,
/// listen_port)` tuple `GatewayConfig::validate_unique_listen_paths` treats as a
/// duplicate. Same-listener claims legitimately collapse into one proxy;
/// different-listener claims on one slot are physically ambiguous and are
/// refused on both sides.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct GatewayApiRouteSlot {
    pub namespace: String,
    pub hosts: Vec<String>,
    pub listen_path: Option<String>,
    pub listen_port: Option<u16>,
}

/// One route proxy the backstop overlap check withdrew
/// ([`gateway_api::refuse_overlapping_route_table_proxies`]).
#[derive(Debug)]
pub(crate) struct GatewayApiOverlapRefusal {
    pub namespace: String,
    pub listen_port: Option<u16>,
    /// Routes behind the kept proxies it overlaps: its claims can be served
    /// once one of those is gone.
    pub kept_routes: HashSet<K8sResourceKey>,
    pub withdrawn_routes: HashSet<K8sResourceKey>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) enum GatewayApiAllowedRoutesNamespaces {
    #[default]
    Same,
    All,
    Selector(GatewayApiNamespaceSelector),
    Invalid,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct GatewayApiNamespaceSelector {
    pub match_labels: HashMap<String, String>,
    pub match_expressions: Vec<GatewayApiNamespaceSelectorExpression>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GatewayApiNamespaceSelectorExpression {
    pub key: String,
    pub operator: GatewayApiNamespaceSelectorOperator,
    pub values: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GatewayApiNamespaceSelectorOperator {
    In,
    NotIn,
    Exists,
    DoesNotExist,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct GatewayApiListenerPolicy {
    pub namespaces: GatewayApiAllowedRoutesNamespaces,
    pub validation_error: Option<GatewayApiListenerValidationError>,
    /// The listener's bounded shape is valid and its protocol/mode is supported,
    /// independently of whether certificate references currently resolve.
    pub spec_accepted: bool,
    pub hostname: Option<String>,
    pub port: Option<u64>,
    /// Upper-cased `spec.listeners[].protocol` (`HTTP`, `HTTPS`, `TLS`, …).
    pub protocol: String,
    pub route_kinds: HashSet<String>,
    pub materializable: bool,
    pub routes_materializable: bool,
    pub requires_frontend_tls: bool,
    /// Set when this listener lost ListenerSet precedence or was refused for a
    /// physical port/protocol/hostname conflict (`HostnameConflict` /
    /// `ProtocolConflict`). Conflicted listeners must not materialize traffic.
    pub conflict_reason: Option<&'static str>,
    /// For `ListenerSet` listeners: the managed Gateway `(namespace, name)`
    /// this entry attaches to after `allowedListeners` + parentRef checks.
    pub parent_gateway: Option<(String, String)>,
    /// First resolved `(cert_path, key_path)` for compatibility metadata.
    /// The authoritative listener-owned set lives in
    /// `gateway_api_frontend_tls_listeners`; this projection never limits a
    /// multi-certificate listener or selects the runtime SNI candidates.
    pub frontend_tls_source: Option<(String, String)>,
}

pub(crate) struct K8sAccumulator {
    pub options: K8sTranslationOptions,
    pub config: GatewayConfig,
    pub mesh: MeshConfig,
    pub warnings: Vec<String>,
    reference_grants: HashSet<ReferenceGrantPermission>,
    /// Granted cross-namespace references found so far, for the record
    /// `finish()` puts on the translation.
    granted_references: GrantedReferenceRecorder,
    /// The listeners each TCPRoute, TLSRoute and UDPRoute proxy was built for.
    stream_routes: admitted_routes::StreamRouteRecorder,
    /// Ownership / precedence map keyed by Ferrum `(namespace, id)`.
    /// Bare IDs are only unique within a namespace, and generated K8s IDs are
    /// lossy across dashed namespace/name components, so a multi-namespace
    /// translation must never key ownership by bare id alone.
    proxy_sources: HashMap<NamespacedResourceId, SourceKind>,
    known_namespaces: HashSet<String>,
    /// Port-name → port-number index for collected `Service` objects, nested
    /// `namespace → service_name → port_name → port`. Built in the translator
    /// pre-pass so VirtualService destinations carrying `port.name` (not
    /// `port.number`) can be resolved against the workload's actual Service.
    /// The nested shape lets `lookup_service_port` borrow `&str` arguments
    /// directly — no per-lookup `.to_string()` allocations.
    service_port_names: HashMap<String, HashMap<String, HashMap<String, u16>>>,
    service_ports: HashMap<String, HashMap<String, HashSet<u16>>>,
    /// MCS `ServiceImport` port inventory (`namespace → name → port → entry`)
    /// for Gateway API `backendRef` resolution (GEP-1748). Presence of a key
    /// means the import was observed; an empty map still counts as existing so
    /// "import present, port unknown" is distinct from "import missing".
    service_import_ports:
        HashMap<String, HashMap<String, HashMap<u16, backend_ref::ServiceImportPort>>>,
    /// Bounded per-Service port metadata (`namespace → service → ports`) that
    /// retains the L4 transport of `spec.ports[].protocol`.
    ///
    /// Deliberately a third index rather than a change to the two above: those
    /// are consumed by unrelated translation (VirtualService port-name
    /// resolution, backendRef port existence) whose shape and behaviour must
    /// not shift. Gateway API `BackendTLSPolicy` is the only consumer here, and
    /// it needs the transport — TLS must never be originated to a UDP port.
    service_port_specs: HashMap<String, HashMap<String, ServicePortIndex>>,
    /// `(namespace, name)` of every collected `type: ExternalName` Service.
    /// Gateway API backendRefs refuse them: the DNS alias they publish can
    /// name any host — another namespace's Service or the gateway's own
    /// loopback — without any ReferenceGrant being consulted.
    external_name_services: HashSet<(String, String)>,
    /// `(namespace, name)` of every collected Service without a `spec.selector`
    /// (ExternalName excluded). Gateway API backendRefs refuse one whose
    /// EndpointSlices cannot be attributed to observed Pods.
    selectorless_services: HashSet<(String, String)>,
    /// `(namespace, name)` of every collected headless Service
    /// (`spec.clusterIP: None`). A headless Service has no frontend, so it is
    /// never a GAMMA route parent (issue #7538).
    headless_services: HashSet<(String, String)>,
    /// `(namespace, name)` → the Service ports mesh data planes route HTTP on
    /// (`modes::mesh::is_http_family_mesh_protocol` over the same port
    /// classification the mesh Service inventory uses), for GAMMA port scoping.
    pub(crate) service_http_family_ports:
        HashMap<(String, String), std::collections::BTreeSet<u16>>,
    /// `(namespace, name)` → the Service's IPv4 cluster IPs, which a GAMMA
    /// route also answers on (a client may address the Service frontend by
    /// its cluster IP).
    pub(crate) service_cluster_ipv4s: HashMap<(String, String), Vec<String>>,
    /// GAMMA `(route, Service)` attachments admitted in the per-object pass,
    /// awaiting snapshot-wide precedence in `gateway_api::finalize_gamma_routes`.
    pub(crate) gamma_staged_routes: Vec<gateway_api::gamma::GammaStagedRoute>,
    /// Outcome of every GAMMA Service parentRef (issue #7538).
    pub(crate) gamma_route_parents: HashMap<GammaParentKey, GammaParentOutcome>,
    /// Scoped VirtualService conflicts for programmed producer GAMMA routes
    /// (issue #7538).
    pub(crate) gamma_route_scoped_conflicts: HashMap<GammaParentKey, (String, String)>,
    /// See [`K8sTranslation::telemetry_skipped_tracing_providers`].
    pub(crate) telemetry_skipped_tracing_providers:
        HashMap<(String, String), SkippedTracingProviders>,
    /// Gateway API backendRef EndpointSlice attribution verdicts, built from
    /// the collected Pod/Node/EndpointSlice inventory before routes translate.
    endpoint_slice_guard: backend_ref::EndpointSliceGuard,
    /// Warnings already queued by [`Self::push_warning_once`].
    queued_warnings: HashSet<String>,
    pub(crate) mesh_config_registry: mesh_config::MeshConfigProviderRegistry,
    core: core::CoreState,
    explicit_workload_services: HashSet<K8sServiceKey>,
    explicit_service_entries: HashSet<K8sServiceKey>,
    /// The WorkloadEntry behind each leading element of `mesh.workloads`:
    /// entry `i` published workload `i`. Pod-derived workloads are appended
    /// after them.
    workload_entry_sources: Vec<K8sResourceKey>,
    pub(crate) gateway_api_conflict_losers: HashMap<K8sResourceKey, Vec<GatewayApiRouteConflict>>,
    /// The route table is port-aware: cross-kind proxies on distinct listeners
    /// keep separate `listen_port` identities and must not collapse across
    /// kinds even when they share hosts+path.
    pub(crate) gateway_api_route_proxy_kinds: HashMap<NamespacedResourceId, String>,
    /// The route whose default backend a merged HTTP/gRPC route proxy serves,
    /// where that is not the route the proxy id belongs to.
    pub(crate) gateway_api_route_proxy_default_owners:
        HashMap<NamespacedResourceId, K8sResourceKey>,
    /// The exact Gateway API listener each materialized route proxy was
    /// admitted on. `None` is reserved for the deliberately parentless legacy
    /// shape (a port-agnostic claim). Declared Gateway parents that resolve no
    /// concrete listener must not materialize a proxy at all.
    ///
    /// Same-kind route merging keys on THIS, never on the numeric port: two
    /// Gateways (or two sibling listeners) can share a port, and Gateway API
    /// attached neither Route to the other's listener, so their dispatch rules
    /// and default backends must never be combined.
    pub(crate) gateway_api_route_proxy_listeners:
        HashMap<NamespacedResourceId, Option<GatewayApiListenerKey>>,
    /// Route-table slots refused because two different listener identities
    /// claimed them, with the routes claiming each slot per listener. Fail
    /// closed on both sides and stay refused for every later claim in the same
    /// pass, so the outcome does not depend on object order.
    pub(crate) gateway_api_refused_route_slot_claims: HashMap<
        GatewayApiRouteSlot,
        HashMap<Option<GatewayApiListenerKey>, HashSet<K8sResourceKey>>,
    >,
    /// The `(route, parentRef, listener)` claims each route proxy materializes,
    /// recorded where the proxy is built. Forward-derived provenance: proxy ids
    /// are operational names and must never be parsed back into their source
    /// route or listener.
    pub(crate) gateway_api_route_proxy_attachments:
        HashMap<NamespacedResourceId, Vec<GatewayApiRouteAttachment>>,
    /// The route object that first derived each HTTPRoute/GRPCRoute proxy id
    /// and upstream id. Ids are bound to their source route, so a second route
    /// object deriving the same `(namespace, id)` is refused instead of
    /// replacing, merging into, or attaching plugins to the owner's resource.
    pub(crate) gateway_api_route_proxy_owners: HashMap<NamespacedResourceId, K8sResourceKey>,
    pub(crate) gateway_api_route_upstream_owners: HashMap<NamespacedResourceId, K8sResourceKey>,
    /// The VirtualService that first derived each route proxy id and route
    /// upstream id. `resource_id` is a lossy join (`my.app` / `my-app`, or
    /// `a` `http[1]` match 0 / `a-1` `http[0]`), so a second VirtualService
    /// deriving an owned `(namespace, id)` is refused as a whole instead of
    /// being silently shadowed or overwriting the owner's upstream
    /// (GHSA-qw5p-g8jx-pmv8).
    pub(crate) istio_virtual_service_proxy_owners: HashMap<NamespacedResourceId, K8sResourceKey>,
    pub(crate) istio_virtual_service_upstream_owners: HashMap<NamespacedResourceId, K8sResourceKey>,
    /// What each Istio `Gateway` of the snapshot admits. Built in the pre-pass,
    /// so a VirtualService is decided the same way in any object order.
    istio_gateways: istio_gateway::IstioGatewayIndex,
    /// See [`K8sTranslation::virtual_service_gateway_refusals`].
    virtual_service_gateway_refusals: HashMap<K8sResourceKey, VirtualServiceGatewayRefusals>,
    /// See [`K8sTranslation::closed_virtual_service_hosts`].
    closed_virtual_service_hosts: HashMap<K8sResourceKey, usize>,
    /// Live materialization credit per attachment: the proxies that currently
    /// serve that exact claim. A merged claim is credited to the proxy it
    /// collapsed into, so withdrawing that proxy withdraws the merged claim
    /// too. An attachment with an empty (or absent) proxy set serves nothing.
    pub(crate) gateway_api_materialized_route_attachments:
        HashMap<GatewayApiRouteAttachment, HashSet<NamespacedResourceId>>,
    /// Claims refused for same-slot listener ambiguity. Resolved against the
    /// credit map above in [`K8sAccumulator::resolve_refused_route_attachments`].
    pub(crate) gateway_api_refused_route_attachments: HashSet<GatewayApiRouteAttachment>,
    /// Route proxies withdrawn by the backstop host-overlap check.
    pub(crate) gateway_api_overlap_refusals: Vec<GatewayApiOverlapRefusal>,
    /// Claims refused because their backend transport differs from the
    /// same-slot claim they would merge into. Resolved alongside the
    /// listener-ambiguity refusals above.
    pub(crate) gateway_api_transport_refused_route_attachments: HashSet<GatewayApiRouteAttachment>,
    /// Materialized proxy -> the routes whose claim could not merge into it
    /// because they dial their backend over another transport.
    pub(crate) gateway_api_transport_refused_claims:
        HashMap<NamespacedResourceId, HashSet<K8sResourceKey>>,
    /// The proxy that serves each HTTPRoute/GRPCRoute claim, by the proxy id
    /// the claim derives: that proxy itself, or the sibling it merged into.
    pub(crate) gateway_api_route_proxy_served_by:
        HashMap<NamespacedResourceId, NamespacedResourceId>,
    /// Verdicts an earlier pass of this translation settled for good.
    pub(crate) settled_route_arbitration: Option<Arc<gateway_api::SettledRouteArbitration>>,
    /// Generated plugin configs this translation already checked, in this pass
    /// or an earlier one.
    admitted_plugin_configs: Arc<route_resource_admission::AdmittedPluginConfigs>,
    /// The routes each GAMMA Service proxy serves, by the proxy's
    /// `(namespace, id)`. See [`K8sTranslation::route_proxy_owners`].
    pub(crate) gamma_route_proxy_owners: HashMap<(String, String), BTreeSet<K8sResourceKey>>,
    /// Per-route `mesh_route_dispatch` contributions on each materialized
    /// Gateway API HTTP/gRPC route proxy, used for conflict-ordered size
    /// admission against `MAX_PLUGIN_CONFIG_SIZE`.
    pub(crate) gateway_api_dispatch_proxy_contributions:
        HashMap<NamespacedResourceId, HashMap<K8sResourceKey, DispatchProxyContribution>>,
    pub(crate) gateway_api_listener_policies:
        HashMap<GatewayApiListenerKey, GatewayApiListenerPolicy>,
    /// Terminating-TLS listeners whose `certificateRefs` all resolved, awaiting
    /// snapshot-wide finalization in `finish()`. Collision winners, the default
    /// certificate, and the snapshot cap are decided over the whole set so the
    /// result never depends on informer/list order (#3267 / #3268).
    pub(crate) gateway_api_frontend_tls_listeners: Vec<gateway_api::PendingFrontendTlsListener>,
    /// Listeners refused by physical same-port shape arbitration, with the
    /// operator-facing reason. Projected onto `Gateway.status.listeners[]` as
    /// `Conflicted=True` / `Programmed=False` so status can never claim a
    /// listener this translator explicitly refused.
    pub(crate) gateway_api_listener_conflicts:
        std::collections::BTreeMap<GatewayApiListenerKey, GatewayApiListenerConflict>,
    /// ListenerSet `(namespace, name)` → its index in the global Gateway API
    /// precedence order (oldest `creationTimestamp`, then `{namespace}/{name}`),
    /// recorded by ListenerSet admission so later physical same-port
    /// arbitration applies the same precedence
    /// (`listenerset::listener_claim_precedence`, GHSA-496f-3547-p3fw).
    pub(crate) gateway_api_listenerset_precedence:
        std::collections::BTreeMap<(String, String), u64>,
    /// Post-admission explicit-SNI collision losers and their winners.
    pub(crate) gateway_api_frontend_tls_hostname_conflicts:
        std::collections::BTreeMap<GatewayApiListenerKey, GatewayApiListenerKey>,
    /// Gateway `(namespace, name)` → `spec.gatewayClassName` for in-scope Gateways.
    pub(crate) gateway_class_name_by_gateway: HashMap<(String, String), String>,
    /// In-scope non-waypoint `Gateway` objects observed in the snapshot,
    /// keyed as `namespace -> name -> spec.gatewayClassName`.
    ///
    /// Populated from `objects` (not only `included_objects`) so an existing
    /// non-waypoint Gateway — including one without `gatewayClassName` or
    /// skipped for a listener error — is never misclassified as absent by
    /// `AuthorizationPolicy` `targetRefs` resolution.
    observed_non_waypoint_gateways: HashMap<String, HashMap<String, Option<String>>>,
    /// GatewayClass name → namespaced `UDPResponseAmplificationPolicy` referenced
    /// by `spec.parametersRef` when the referent is Ferrum's CRD.
    pub(crate) gateway_class_parameters_ref: HashMap<String, (String, String)>,
    /// Pre-pass index of observed GatewayClass names → Ferrum authority.
    /// Presence is key membership ([`GatewayClassAuthority::Missing`] is a
    /// lookup miss). Interoperable waypoint classes (`istio-waypoint` /
    /// `ferrum-waypoint`) may be [`GatewayClassAuthority::Foreign`] and must
    /// still count as present for authz targetRefs.
    gateway_api_gateway_classes: HashMap<String, GatewayClassAuthority>,
    pub(crate) namespace_labels: HashMap<String, HashMap<String, String>>,
    /// Flat copy of the Gateway API route conflicts computed over the
    /// translator's filtered object set. Reused by the status writer so
    /// invalid routes (which the translator skips) cannot push a valid
    /// sibling into `Conflicted=True`.
    gateway_api_route_conflicts: Vec<GatewayApiRouteConflict>,
    gateway_api_materialized_route_parents: HashSet<GatewayApiMaterializedRouteParent>,
    gateway_api_materialized_gateway_listeners: HashSet<GatewayApiListenerKey>,
    /// Gateway API `BackendTLSPolicy` index keyed by target Service identity.
    backend_tls_policies: backend_tls_policy::BackendTlsPolicyIndex,
    /// Per-policy status projections recorded as policies are collected.
    backend_tls_policy_statuses: Vec<GatewayApiBackendTlsPolicyStatus>,
    udp_amplification_policies: udp_amplification_policy::UdpAmplificationPolicyIndex,
    udp_amplification_policy_statuses:
        Vec<udp_amplification_policy::GatewayApiUdpAmplificationPolicyStatus>,
    udp_amplification_route_postures:
        Vec<udp_amplification_policy::GatewayApiUdpAmplificationRoutePosture>,
    /// Per-ListenerSet attachment verdicts recorded while collecting ListenerSet
    /// listener policies (and after conflict resolution).
    listenerset_statuses: Vec<GatewayApiListenerSetStatus>,
    /// Effective session persistence from `BackendLBPolicy` /
    /// `XBackendTrafficPolicy`, keyed by `(namespace, service_name)`.
    /// Oldest creationTimestamp (then full resource identity) wins when
    /// multiple policies target the same Service (GEP-713 None merge).
    pub(crate) gateway_api_backend_session_policies:
        HashMap<(String, String), gateway_api::GatewayBackendSessionPolicy>,
    /// Full Service target set of every collected backend session policy, keyed
    /// by resource identity. Precedence above is resolved per Service, so
    /// [`gateway_api::finalize_backend_lb_policies`] needs the whole set to
    /// apply the same ATOMIC rule the status writer reports: a policy that
    /// loses any one target is withdrawn from every target.
    pub(crate) gateway_api_backend_session_policy_targets:
        HashMap<K8sResourceKey, std::collections::BTreeSet<String>>,
}

impl K8sAccumulator {
    fn new(options: K8sTranslationOptions) -> Self {
        let mesh = MeshConfig {
            istio_root_namespace: options.istio_root_namespace.clone(),
            ..MeshConfig::default()
        };
        Self {
            options,
            config: GatewayConfig::default(),
            mesh,
            warnings: Vec::new(),
            reference_grants: HashSet::new(),
            granted_references: GrantedReferenceRecorder::default(),
            stream_routes: admitted_routes::StreamRouteRecorder::default(),
            proxy_sources: HashMap::new(),
            known_namespaces: HashSet::new(),
            service_port_names: HashMap::new(),
            service_ports: HashMap::new(),
            service_import_ports: HashMap::new(),
            service_port_specs: HashMap::new(),
            external_name_services: HashSet::new(),
            selectorless_services: HashSet::new(),
            headless_services: HashSet::new(),
            service_http_family_ports: HashMap::new(),
            service_cluster_ipv4s: HashMap::new(),
            gamma_staged_routes: Vec::new(),
            gamma_route_parents: HashMap::new(),
            gamma_route_scoped_conflicts: HashMap::new(),
            telemetry_skipped_tracing_providers: HashMap::new(),
            endpoint_slice_guard: backend_ref::EndpointSliceGuard::default(),
            queued_warnings: HashSet::new(),
            mesh_config_registry: mesh_config::MeshConfigProviderRegistry::default(),
            core: core::CoreState::default(),
            explicit_workload_services: HashSet::new(),
            explicit_service_entries: HashSet::new(),
            workload_entry_sources: Vec::new(),
            gateway_api_conflict_losers: HashMap::new(),
            gateway_api_route_proxy_kinds: HashMap::new(),
            gateway_api_route_proxy_default_owners: HashMap::new(),
            gateway_api_route_proxy_listeners: HashMap::new(),
            gateway_api_refused_route_slot_claims: HashMap::new(),
            gateway_api_route_proxy_attachments: HashMap::new(),
            gateway_api_route_proxy_owners: HashMap::new(),
            gateway_api_route_upstream_owners: HashMap::new(),
            istio_virtual_service_proxy_owners: HashMap::new(),
            istio_virtual_service_upstream_owners: HashMap::new(),
            istio_gateways: istio_gateway::IstioGatewayIndex::default(),
            virtual_service_gateway_refusals: HashMap::new(),
            closed_virtual_service_hosts: HashMap::new(),
            gateway_api_materialized_route_attachments: HashMap::new(),
            gateway_api_refused_route_attachments: HashSet::new(),
            gateway_api_overlap_refusals: Vec::new(),
            gateway_api_transport_refused_route_attachments: HashSet::new(),
            gateway_api_transport_refused_claims: HashMap::new(),
            gateway_api_route_proxy_served_by: HashMap::new(),
            settled_route_arbitration: None,
            admitted_plugin_configs: Arc::default(),
            gamma_route_proxy_owners: HashMap::new(),
            gateway_api_dispatch_proxy_contributions: HashMap::new(),
            gateway_api_listener_policies: HashMap::new(),
            gateway_api_frontend_tls_listeners: Vec::new(),
            gateway_api_listener_conflicts: std::collections::BTreeMap::new(),
            gateway_api_listenerset_precedence: std::collections::BTreeMap::new(),
            gateway_api_frontend_tls_hostname_conflicts: std::collections::BTreeMap::new(),
            gateway_api_gateway_classes: HashMap::new(),
            gateway_class_name_by_gateway: HashMap::new(),
            observed_non_waypoint_gateways: HashMap::new(),
            gateway_class_parameters_ref: HashMap::new(),
            namespace_labels: HashMap::new(),
            gateway_api_route_conflicts: Vec::new(),
            gateway_api_materialized_route_parents: HashSet::new(),
            gateway_api_materialized_gateway_listeners: HashSet::new(),
            backend_tls_policies: backend_tls_policy::BackendTlsPolicyIndex::default(),
            backend_tls_policy_statuses: Vec::new(),
            udp_amplification_policies:
                udp_amplification_policy::UdpAmplificationPolicyIndex::default(),
            udp_amplification_policy_statuses: Vec::new(),
            udp_amplification_route_postures: Vec::new(),
            listenerset_statuses: Vec::new(),
            gateway_api_backend_session_policies: HashMap::new(),
            gateway_api_backend_session_policy_targets: HashMap::new(),
        }
    }

    /// Record the named-gateway bindings of a VirtualService that are not
    /// served, for its status, and warn about them in one line.
    fn record_virtual_service_gateway_refusals(
        &mut self,
        object: &K8sObject,
        refused: VirtualServiceGatewayRefusals,
    ) {
        if let Some(first) = refused.refusals.first() {
            self.warnings.push(format!(
                "VirtualService {:?}/{:?} has {} L4 route binding(s) that no gateway data plane \
                 serves; first: {}[] on port {} at gateway {:?}: {}",
                object.metadata.namespace,
                object.metadata.name,
                refused.refusals.len(),
                first.route.as_str(),
                first.port,
                first.gateway,
                first.reason.message()
            ));
        }
        self.virtual_service_gateway_refusals
            .insert(K8sResourceKey::from_object(object), refused);
    }

    pub(crate) fn record_backend_tls_policy_status(
        &mut self,
        status: GatewayApiBackendTlsPolicyStatus,
    ) {
        self.backend_tls_policy_statuses.push(status);
    }

    pub(crate) fn record_udp_amplification_policy_status(
        &mut self,
        status: udp_amplification_policy::GatewayApiUdpAmplificationPolicyStatus,
    ) {
        self.udp_amplification_policy_statuses.push(status);
    }

    /// Resolve a Service port name to its `port` value. Returns `None` when
    /// the service was never collected (cluster-external host, foreign
    /// namespace, etc.) or when the named port isn't on that service.
    pub(crate) fn lookup_service_port(
        &self,
        namespace: &str,
        service: &str,
        port_name: &str,
    ) -> Option<u16> {
        self.service_port_names
            .get(namespace)
            .and_then(|by_svc| by_svc.get(service))
            .and_then(|ports| ports.get(port_name))
            .copied()
    }

    /// Whether the collected Service `namespace/service` is `type: ExternalName`.
    pub(crate) fn service_is_external_name(&self, namespace: &str, service: &str) -> bool {
        self.external_name_services
            .contains(&(namespace.to_string(), service.to_string()))
    }

    /// Whether the collected Service `namespace/service` is headless
    /// (`spec.clusterIP: None`).
    pub(crate) fn service_is_headless(&self, namespace: &str, service: &str) -> bool {
        self.headless_services
            .contains(&(namespace.to_string(), service.to_string()))
    }

    /// Whether the collected Service `namespace/service` has no `spec.selector`.
    pub(crate) fn service_is_selectorless(&self, namespace: &str, service: &str) -> bool {
        self.selectorless_services
            .contains(&(namespace.to_string(), service.to_string()))
    }

    pub(crate) fn endpoint_slice_guard(&self) -> &backend_ref::EndpointSliceGuard {
        &self.endpoint_slice_guard
    }

    /// Push a translation warning unless this method already queued an
    /// identical one.
    pub(crate) fn push_warning_once(&mut self, warning: String) {
        if self.queued_warnings.insert(warning.clone()) {
            self.warnings.push(warning);
        }
    }

    pub(crate) fn service_exists(&self, namespace: &str, service: &str) -> bool {
        self.service_port_names
            .get(namespace)
            .is_some_and(|services| services.contains_key(service))
    }

    pub(crate) fn service_port_exists(&self, namespace: &str, service: &str, port: u16) -> bool {
        self.service_ports
            .get(namespace)
            .and_then(|services| services.get(service))
            .is_some_and(|ports| ports.contains(&port))
    }

    /// Bounded port metadata for a collected `Service`, including each port's
    /// L4 transport. `None` means the Service was never collected (external
    /// host, foreign namespace, absent object) — which is distinct from a
    /// collected Service that declares no ports.
    ///
    /// Used by Gateway API `BackendTLSPolicy` to resolve `sectionName` to a
    /// real port and to refuse originating TLS to a UDP port.
    pub(crate) fn service_port_index(
        &self,
        namespace: &str,
        service: &str,
    ) -> Option<&ServicePortIndex> {
        self.service_port_specs
            .get(namespace)
            .and_then(|by_service| by_service.get(service))
    }

    pub(crate) fn has_observed_services(&self) -> bool {
        !self.service_port_names.is_empty()
    }

    pub(crate) fn record_service_import_ports(
        &mut self,
        namespace: String,
        name: String,
        ports: HashMap<u16, backend_ref::ServiceImportPort>,
    ) {
        self.service_import_ports
            .entry(namespace)
            .or_default()
            .insert(name, ports);
    }

    pub(crate) fn service_import_port_index(
        &self,
        namespace: &str,
        name: &str,
    ) -> Option<&HashMap<u16, backend_ref::ServiceImportPort>> {
        self.service_import_ports
            .get(namespace)
            .and_then(|imports| imports.get(name))
    }

    pub(crate) fn service_endpoint_expansion(
        &self,
        namespace: &str,
        service: &str,
        service_port: u16,
        weight: u32,
        pin_cluster_ip_endpoints: bool,
    ) -> Result<Vec<RouteBackend>, core::ServiceEndpointFallback> {
        core::service_endpoint_expansion(
            self,
            namespace,
            service,
            service_port,
            weight,
            pin_cluster_ip_endpoints,
        )
    }

    /// Why a session-pinned Service backendRef keeps its Service DNS target,
    /// for the translation warning. `None` when the pinned expansion has
    /// endpoints.
    pub(crate) fn pinned_service_endpoint_fallback(
        &self,
        namespace: &str,
        service: &str,
        service_port: u16,
    ) -> Option<core::ServiceEndpointFallback> {
        core::service_endpoint_expansion(self, namespace, service, service_port, 1, true).err()
    }

    pub(crate) fn service_dns_fallback_dial_port(
        &self,
        namespace: &str,
        service: &str,
        service_port: u16,
    ) -> u16 {
        core::service_dns_fallback_dial_port(self, namespace, service, service_port)
    }

    pub(crate) fn endpoint_route_backends_for_service_import(
        &self,
        namespace: &str,
        name: &str,
        service_port: u16,
        weight: u32,
    ) -> Result<Vec<RouteBackend>, core::ServiceEndpointFallback> {
        core::endpoint_route_backends_for_service_import(
            self,
            namespace,
            name,
            service_port,
            weight,
        )
    }

    pub(crate) fn secret_is_valid_tls_certificate(&self, namespace: &str, name: &str) -> bool {
        core::secret_is_valid_tls_certificate(self, namespace, name)
    }

    pub(crate) fn secret_tls_material_digest(&self, namespace: &str, name: &str) -> Option<&str> {
        core::secret_tls_material_digest(self, namespace, name)
    }

    pub(crate) fn secret_ca_bundle_digest(&self, namespace: &str, name: &str) -> Option<&str> {
        core::secret_ca_bundle_digest(self, namespace, name)
    }

    pub(crate) fn configmap_ca_bundle_pem(&self, namespace: &str, name: &str) -> Option<&str> {
        core::configmap_ca_bundle_pem(self, namespace, name)
    }

    /// Whether a waypoint Gateway binding shell exists for `(namespace, name)`.
    ///
    /// Bindings are collected in a dedicated pre-pass (below) so
    /// AuthorizationPolicy `targetRefs` → Gateway resolution does not depend on
    /// informer/list order relative to Istio translation.
    pub(crate) fn waypoint_gateway_exists(&self, namespace: &str, name: &str) -> bool {
        self.mesh
            .waypoint_bindings
            .iter()
            .any(|binding| binding.namespace == namespace && binding.name == name)
    }

    /// Returns `Some(gateway_class_name)` when an in-scope non-waypoint
    /// `Gateway` `(namespace, name)` exists in the snapshot, or `None` when
    /// no such non-waypoint `Gateway` was observed.
    pub(crate) fn non_waypoint_gateway(&self, namespace: &str, name: &str) -> Option<Option<&str>> {
        self.observed_non_waypoint_gateways
            .get(namespace)
            .and_then(|by_name| by_name.get(name))
            .map(Option::as_deref)
    }

    fn observe_namespace(&mut self, namespace: &str) {
        self.known_namespaces.insert(namespace.to_string());
    }

    pub(crate) fn record_namespace_labels(
        &mut self,
        namespace: String,
        labels: HashMap<String, String>,
    ) {
        self.namespace_labels.insert(namespace, labels);
    }

    pub(crate) fn record_gateway_class(&mut self, object: &K8sObject) {
        self.gateway_api_gateway_classes.insert(
            object.metadata.name.clone(),
            GatewayClassAuthority::from_gateway_class(object),
        );
        if let Some((namespace, name)) = parse_udp_amplification_parameters_ref(&object.spec) {
            self.gateway_class_parameters_ref
                .insert(object.metadata.name.clone(), (namespace, name));
        }
    }

    /// Whether a cluster-scoped GatewayClass object was observed in the
    /// pre-pass index. Allocation-free cold-path presence check — does not
    /// consult Ferrum-controller ownership.
    pub(crate) fn gateway_class_exists(&self, name: &str) -> bool {
        self.gateway_api_gateway_classes.contains_key(name)
    }

    /// Shared GatewayClass authority for this Gateway in the current snapshot.
    /// Translation and status both program only [`GatewayClassAuthority::Owned`].
    pub(crate) fn gateway_class_authority(&self, object: &K8sObject) -> GatewayClassAuthority {
        GatewayClassAuthority::for_gateway(object, |class_name| {
            self.gateway_api_gateway_classes.get(class_name).copied()
        })
    }

    pub(crate) fn gateway_is_managed_by_ferrum(&self, object: &K8sObject) -> bool {
        self.gateway_class_authority(object).is_ferrum_owned()
    }

    fn note_unresolved_gateway_class(&mut self, class_name: &str) {
        let warning = format!(
            "GatewayClass {class_name:?} is not present in the current snapshot; \
             Gateways that reference it are not Ferrum-managed until an owned GatewayClass is observed"
        );
        if !self.warnings.iter().any(|existing| existing == &warning) {
            self.warnings.push(warning);
        }
    }

    fn record_explicit_workload_service(&mut self, key: K8sServiceKey) {
        self.explicit_workload_services.insert(key);
    }

    fn record_explicit_service_entry(&mut self, key: K8sServiceKey) {
        self.explicit_service_entries.insert(key);
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn add_reference_grant(
        &mut self,
        from_namespace: String,
        from_group: String,
        from_kind: String,
        to_namespace: String,
        to_group: String,
        to_kind: String,
        to_name: Option<String>,
    ) {
        self.reference_grants.insert(ReferenceGrantPermission {
            from_namespace,
            from_group,
            from_kind,
            to_namespace,
            to_group,
            to_kind,
            to_name,
        });
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn reference_grant_allows(
        &self,
        from_namespace: &str,
        from_group: &str,
        from_kind: &str,
        to_namespace: &str,
        to_group: &str,
        to_kind: &str,
        to_name: Option<&str>,
    ) -> bool {
        self.reference_grants.iter().any(|grant| {
            grant.permits(
                from_namespace,
                from_group,
                from_kind,
                to_namespace,
                to_group,
                to_kind,
                to_name,
            )
        })
    }

    pub(crate) fn proxy_source(&self, namespace: &str, id: &str) -> Option<SourceKind> {
        let key = namespaced_resource_key(namespace, id)?;
        self.proxy_sources.get(&key).copied()
    }

    /// Materialize `proxy` under its `(namespace, id)`, resolving an overlap
    /// with an already-materialized proxy by source precedence. The returned
    /// [`ProxyUpsert`] tells the caller whether `proxy` is now the one serving
    /// that key, so proxy-scoped plugins can follow their proxy.
    pub(crate) fn upsert_proxy(&mut self, proxy: Proxy, source: SourceKind) -> ProxyUpsert {
        let Some(key) = namespaced_resource_key(&proxy.namespace, &proxy.id) else {
            self.warnings.push(format!(
                "proxy with empty namespace or id was ignored (namespace={:?}, id={:?})",
                proxy.namespace, proxy.id
            ));
            return ProxyUpsert::Ignored;
        };
        if let Some(existing_source) = self.proxy_sources.get(&key).copied() {
            let istio_wins = self.options.prefer_istio_on_overlap
                && existing_source == SourceKind::GatewayApi
                && source == SourceKind::Istio;
            let gateway_loses = self.options.prefer_istio_on_overlap
                && existing_source == SourceKind::Istio
                && source == SourceKind::GatewayApi;

            if gateway_loses {
                self.warnings.push(format!(
                    "Gateway API proxy {:?}/{:?} ignored because Istio resource has precedence",
                    proxy.namespace, proxy.id
                ));
                return ProxyUpsert::Ignored;
            }

            if let Some(existing) = self.config.proxies.iter_mut().find(|candidate| {
                candidate.namespace == proxy.namespace && candidate.id == proxy.id
            }) {
                if istio_wins || !self.options.prefer_istio_on_overlap {
                    *existing = proxy;
                    self.proxy_sources.insert(key, source);
                    return ProxyUpsert::Replaced;
                }
                return ProxyUpsert::Ignored;
            }
        }

        self.proxy_sources.insert(key, source);
        self.config.proxies.push(proxy);
        ProxyUpsert::Inserted
    }

    /// Withdraw one already-materialized proxy and everything keyed to it.
    ///
    /// Used by the Gateway API translator when a second, differently-identified
    /// listener claims the same physical route slot: both sides are refused, so
    /// the side already admitted has to be taken back out. Upstreams are left
    /// alone — an unreferenced upstream serves no traffic and
    /// `validate_upstream_references` only checks the proxy→upstream direction.
    pub(crate) fn withdraw_proxy(&mut self, namespace: &str, id: &str) {
        let proxies = &mut self.config.proxies;
        proxies.retain(|proxy| !(proxy.namespace == namespace && proxy.id == id));
        let plugins = &mut self.config.plugin_configs;
        plugins.retain(|plugin| {
            !(plugin.namespace == namespace && plugin.proxy_id.as_deref() == Some(id))
        });
        if let Some(key) = namespaced_resource_key(namespace, id) {
            self.proxy_sources.remove(&key);
            self.gateway_api_route_proxy_kinds.remove(&key);
            self.gateway_api_route_proxy_default_owners.remove(&key);
            self.gateway_api_route_proxy_listeners.remove(&key);
            self.gateway_api_dispatch_proxy_contributions.remove(&key);
            self.gateway_api_transport_refused_claims.remove(&key);
            // Uncredit every claim this proxy was serving, including claims
            // merged into it. The build-time attachment record itself is
            // provenance and is retained: the caller still needs it to report
            // the withdrawn claim as refused.
            for proxies in self.gateway_api_materialized_route_attachments.values_mut() {
                proxies.remove(&key);
            }
        }
    }

    pub(crate) fn upsert_upstream(&mut self, upstream: Upstream) {
        if namespaced_resource_key(&upstream.namespace, &upstream.id).is_none() {
            self.warnings.push(format!(
                "upstream with empty namespace or id was ignored (namespace={:?}, id={:?})",
                upstream.namespace, upstream.id
            ));
            return;
        }
        if let Some(existing) = self.config.upstreams.iter_mut().find(|candidate| {
            candidate.namespace == upstream.namespace && candidate.id == upstream.id
        }) {
            *existing = upstream;
        } else {
            self.config.upstreams.push(upstream);
        }
    }

    pub(crate) fn record_gateway_api_materialized_route_parent(
        &mut self,
        route: &K8sObject,
        parent_ref: String,
    ) {
        self.gateway_api_materialized_route_parents
            .insert(GatewayApiMaterializedRouteParent {
                route: K8sResourceKey::from_object(route),
                parent_ref,
            });
    }

    /// Record the `(route, parentRef, listener)` claims one route proxy would
    /// materialize, keyed by that proxy's identity.
    pub(crate) fn record_gateway_api_route_proxy_attachments(
        &mut self,
        proxy_key: NamespacedResourceId,
        route: &K8sObject,
        parent_refs: &[String],
        listener: Option<&GatewayApiListenerKey>,
    ) {
        if parent_refs.is_empty() {
            return;
        }
        let route_key = K8sResourceKey::from_object(route);
        let attachments = parent_refs
            .iter()
            .map(|parent_ref| GatewayApiRouteAttachment {
                route: route_key.clone(),
                parent_ref: parent_ref.clone(),
                listener: listener.cloned(),
            })
            .collect();
        self.gateway_api_route_proxy_attachments
            .insert(proxy_key, attachments);
    }

    /// Add `(parentRef, listener)` claims one route proxy serves without
    /// having been built for them: hostnamed listeners sharing the slot of the
    /// route's catch-all proxy (issue #7845). Call after
    /// [`Self::record_gateway_api_route_proxy_attachments`] for the same proxy.
    pub(crate) fn record_gateway_api_covered_route_proxy_attachments(
        &mut self,
        proxy_key: &NamespacedResourceId,
        route: &K8sObject,
        covered: &[(String, GatewayApiListenerKey)],
    ) {
        if covered.is_empty() {
            return;
        }
        let route_key = K8sResourceKey::from_object(route);
        let attachments = self
            .gateway_api_route_proxy_attachments
            .entry(proxy_key.clone())
            .or_default();
        for (parent_ref, listener) in covered {
            let attachment = GatewayApiRouteAttachment {
                route: route_key.clone(),
                parent_ref: parent_ref.clone(),
                listener: Some(listener.clone()),
            };
            if !attachments.contains(&attachment) {
                attachments.push(attachment);
            }
        }
    }

    /// Claim a route proxy id for `route`. `false` when a different route
    /// object already derived the same `(namespace, id)`.
    pub(crate) fn claim_gateway_api_route_proxy(
        &mut self,
        key: &NamespacedResourceId,
        route: &K8sObject,
    ) -> bool {
        claim_route_resource_owner(&mut self.gateway_api_route_proxy_owners, key, route)
    }

    /// Claim a route upstream id for `route`. `false` when a different route
    /// object already derived the same `(namespace, id)`.
    pub(crate) fn claim_gateway_api_route_upstream(
        &mut self,
        key: &NamespacedResourceId,
        route: &K8sObject,
    ) -> bool {
        claim_route_resource_owner(&mut self.gateway_api_route_upstream_owners, key, route)
    }

    /// The other VirtualService that already derived the route proxy id `key`,
    /// if any.
    pub(crate) fn istio_virtual_service_proxy_conflict(
        &self,
        key: &NamespacedResourceId,
        virtual_service: &K8sObject,
    ) -> Option<K8sResourceKey> {
        route_resource_owner_conflict(
            &self.istio_virtual_service_proxy_owners,
            key,
            virtual_service,
        )
    }

    /// The other VirtualService that already derived the route upstream id
    /// `key`, if any.
    pub(crate) fn istio_virtual_service_upstream_conflict(
        &self,
        key: &NamespacedResourceId,
        virtual_service: &K8sObject,
    ) -> Option<K8sResourceKey> {
        route_resource_owner_conflict(
            &self.istio_virtual_service_upstream_owners,
            key,
            virtual_service,
        )
    }

    /// Claim the route proxy and upstream ids `virtual_service` derived. None of
    /// them may belong to another VirtualService.
    pub(crate) fn claim_istio_virtual_service_ids(
        &mut self,
        virtual_service: &K8sObject,
        proxies: Vec<NamespacedResourceId>,
        upstreams: Vec<NamespacedResourceId>,
    ) {
        let owner = K8sResourceKey::from_object(virtual_service);
        for key in proxies {
            self.istio_virtual_service_proxy_owners
                .entry(key)
                .or_insert_with(|| owner.clone());
        }
        for key in upstreams {
            self.istio_virtual_service_upstream_owners
                .entry(key)
                .or_insert_with(|| owner.clone());
        }
    }

    /// Report the `(route, parentRef, listener)` claims of a route proxy that
    /// was refused before it was built, so Route status cannot claim them.
    pub(crate) fn record_gateway_api_refused_route_claims(
        &mut self,
        route: &K8sObject,
        parent_refs: &[String],
        listener: Option<&GatewayApiListenerKey>,
    ) {
        let route_key = K8sResourceKey::from_object(route);
        for parent_ref in parent_refs {
            self.gateway_api_refused_route_attachments
                .insert(GatewayApiRouteAttachment {
                    route: route_key.clone(),
                    parent_ref: parent_ref.clone(),
                    listener: listener.cloned(),
                });
        }
    }

    /// The claims one route proxy was built to materialize, cloned so the
    /// caller can mutate the accumulator while acting on them.
    pub(crate) fn gateway_api_route_proxy_attachments_of(
        &self,
        proxy_key: &NamespacedResourceId,
    ) -> Vec<GatewayApiRouteAttachment> {
        self.gateway_api_route_proxy_attachments
            .get(proxy_key)
            .cloned()
            .unwrap_or_default()
    }

    /// Every claim currently credited to one proxy — its own plus any claim
    /// merged into it. Used before withdrawing that proxy, so the merged
    /// claims are reported refused alongside the proxy's own.
    pub(crate) fn gateway_api_route_attachments_materialized_by(
        &self,
        proxy_key: &NamespacedResourceId,
    ) -> Vec<GatewayApiRouteAttachment> {
        self.gateway_api_materialized_route_attachments
            .iter()
            .filter(|(_, proxies)| proxies.contains(proxy_key))
            .map(|(attachment, _)| attachment.clone())
            .collect()
    }

    /// Every route with a claim on one route proxy: those it serves, and those
    /// refused there because of their backend transport.
    pub(crate) fn routes_claiming_route_proxy(
        &self,
        proxy_key: &NamespacedResourceId,
    ) -> HashSet<K8sResourceKey> {
        let served = self
            .gateway_api_dispatch_proxy_contributions
            .get(proxy_key)
            .into_iter()
            .flat_map(|by_route| by_route.keys());
        let refused = self
            .gateway_api_transport_refused_claims
            .get(proxy_key)
            .into_iter()
            .flatten();
        served.chain(refused).cloned().collect()
    }

    /// Credit `proxy_key` as a live materialization of `attachments`.
    pub(crate) fn record_gateway_api_materialized_route_attachments(
        &mut self,
        proxy_key: &NamespacedResourceId,
        attachments: &[GatewayApiRouteAttachment],
    ) {
        for attachment in attachments {
            self.gateway_api_materialized_route_attachments
                .entry(attachment.clone())
                .or_default()
                .insert(proxy_key.clone());
        }
    }

    /// Mark claims refused for same-slot listener ambiguity. Both sides of the
    /// ambiguity are recorded, so the outcome cannot depend on which claim the
    /// translator observed first.
    pub(crate) fn record_gateway_api_refused_route_attachments(
        &mut self,
        attachments: Vec<GatewayApiRouteAttachment>,
    ) {
        self.gateway_api_refused_route_attachments
            .extend(attachments);
    }

    /// Mark claims refused because their backend transport differs from the
    /// same-slot claim they would merge into. Only the later claim is
    /// recorded: the earlier one keeps serving.
    pub(crate) fn record_gateway_api_transport_refused_route_attachments(
        &mut self,
        attachments: Vec<GatewayApiRouteAttachment>,
    ) {
        self.gateway_api_transport_refused_route_attachments
            .extend(attachments);
    }

    /// Project the same-slot refusals (listener ambiguity and mixed backend
    /// transport) onto the status boundary, and withdraw the
    /// materialized-parent records they invalidate.
    ///
    /// A materialized-parent record is withdrawn only when that parentRef has
    /// no proxy left serving any of its claims: a Route that still serves
    /// through a sibling parentRef, a sibling listener, or another claim on the
    /// same listener keeps reporting programmed there, and only reports the
    /// refusal as a conflict. Cold path, bounded by the number of route proxies
    /// in the pass.
    ///
    /// Returns the listener-ambiguity refusals; the transport refusals stay in
    /// their own accumulator set for [`Self::finish`] to publish.
    fn resolve_refused_route_attachments(&mut self) -> HashSet<GatewayApiRouteAttachment> {
        if self.gateway_api_refused_route_attachments.is_empty()
            && self
                .gateway_api_transport_refused_route_attachments
                .is_empty()
        {
            return HashSet::new();
        }
        let live_parents: HashSet<GatewayApiMaterializedRouteParent> = self
            .gateway_api_materialized_route_attachments
            .iter()
            .filter(|(_, proxies)| !proxies.is_empty())
            .map(|(attachment, _)| GatewayApiMaterializedRouteParent {
                route: attachment.route.clone(),
                parent_ref: attachment.parent_ref.clone(),
            })
            .collect();
        let refused = std::mem::take(&mut self.gateway_api_refused_route_attachments);
        for attachment in refused
            .iter()
            .chain(&self.gateway_api_transport_refused_route_attachments)
        {
            let parent = GatewayApiMaterializedRouteParent {
                route: attachment.route.clone(),
                parent_ref: attachment.parent_ref.clone(),
            };
            if !live_parents.contains(&parent) {
                self.gateway_api_materialized_route_parents.remove(&parent);
            }
        }
        refused
    }

    fn finish(mut self) -> K8sTranslation {
        udp_amplification_policy::finalize_conflicts(&mut self);
        // BackendTLSPolicy precedence depends on the complete snapshot. Mark
        // losers only after every policy has been indexed so status is stable
        // under input reordering and matches runtime lookup's winner.
        let conflicted_policies = self
            .backend_tls_policies
            .conflicted_policy_ids(&self.service_port_specs);
        for status in &mut self.backend_tls_policy_statuses {
            if status.accepted
                && conflicted_policies
                    .contains(&(status.policy.namespace.clone(), status.policy.name.clone()))
            {
                status.accepted = false;
                status.accepted_reason = "Conflicted".to_string();
                status.accepted_message = "An older or more specific BackendTLSPolicy takes \
                    precedence for every Service section this policy could govern"
                    .to_string();
            }
        }
        gateway_api::sort_dispatch_plugins(&mut self.config.plugin_configs);
        // Rules have their final order here and still name their source route.
        self.config.k8s_granted_references = self.take_granted_references();
        gateway_api::strip_dispatch_plugin_precedence(&mut self.config.plugin_configs);
        debug_assert!(
            !gateway_api::dispatch_rule_internal_metadata_present(&self.config.plugin_configs),
            "internal Gateway API dispatch precedence metadata must be stripped before translation output"
        );
        // ListenerSet Programmed evidence is recorded at the same point its
        // kind-scoped mesh service is emitted. Normalize only after all
        // translation-time ownership evidence is final.
        self.mesh.normalize();
        // Sort single-winner / additive mesh resources by (namespace, name) for
        // deterministic slice order. `peer_authentications` is sorted alongside
        // its siblings so the inbound-mTLS resolver sees a stable order (its
        // same-tier tiebreak in `resolve_effective_mtls_mode` is the
        // load-bearing guarantee; this keeps the translated slice itself
        // deterministic too).
        self.mesh.peer_authentications.sort_by(|left, right| {
            (&left.namespace, &left.name).cmp(&(&right.namespace, &right.name))
        });
        self.mesh.request_authentications.sort_by(|left, right| {
            (&left.namespace, &left.name).cmp(&(&right.namespace, &right.name))
        });
        self.mesh.telemetry_resources.sort_by(|left, right| {
            (&left.namespace, &left.name).cmp(&(&right.namespace, &right.name))
        });
        self.mesh.proxy_configs.sort_by(|left, right| {
            (&left.namespace, &left.name).cmp(&(&right.namespace, &right.name))
        });
        // Claim mesh ownership of this translation. `Authoritative` with an
        // EMPTY `mesh` is the load-bearing state (issue #2452): it says "this
        // managed Kubernetes snapshot supplies no mesh objects", which the
        // merge withdraws, as distinct from `NoAuthority`, which says
        // "Kubernetes is not a mesh source at all; leave whatever another
        // source owns alone". A translation has no base layer underneath it —
        // every object in its `mesh` is Kubernetes-owned by construction.
        self.config.k8s_mesh_overlay = if self.options.mesh_overlay_authority {
            crate::config::types::K8sMeshOverlay::authoritative_translation()
        } else {
            crate::config::types::K8sMeshOverlay::NoAuthority
        };
        // Resolved last: a refusal only invalidates status once the whole pass
        // is known, because a later claim can still materialize the same
        // parentRef on a surviving listener.
        let refused_route_attachments = self.resolve_refused_route_attachments();
        let transport_refused =
            std::mem::take(&mut self.gateway_api_transport_refused_route_attachments);
        // An empty mesh still serializes as `None` so `mesh.is_some()` keeps
        // meaning "this deployment has mesh state" for every reader; the
        // authority marker above, not `mesh`, is what carries the withdrawal.
        // Move it only after every resolver that borrows the accumulator has
        // completed.
        if !self.mesh.is_empty_overlay() {
            self.config.mesh = Some(Box::new(self.mesh));
        }
        let mut route_proxy_owners = self.gamma_route_proxy_owners;
        for (proxy, routes) in self.gateway_api_dispatch_proxy_contributions {
            route_proxy_owners.insert(
                (proxy.namespace, proxy.id),
                routes.into_keys().collect::<BTreeSet<_>>(),
            );
        }
        for (proxy, owner) in self.istio_virtual_service_proxy_owners {
            route_proxy_owners.insert((proxy.namespace, proxy.id), BTreeSet::from([owner]));
        }
        let mut known_namespaces: Vec<String> = self.known_namespaces.into_iter().collect();
        known_namespaces.sort();
        self.config.known_namespaces.extend(known_namespaces);
        self.config.normalize_fields();
        K8sTranslation {
            config: self.config,
            warnings: self.warnings,
            route_conflicts: self.gateway_api_route_conflicts,
            materialized_route_parents: self.gateway_api_materialized_route_parents,
            materialized_gateway_listeners: self.gateway_api_materialized_gateway_listeners,
            backend_tls_policy_statuses: self.backend_tls_policy_statuses,
            udp_amplification_policy_statuses: self.udp_amplification_policy_statuses,
            udp_amplification_route_postures: self.udp_amplification_route_postures,
            listenerset_statuses: self.listenerset_statuses,
            listener_conflicts: self.gateway_api_listener_conflicts,
            frontend_tls_hostname_conflicts: self.gateway_api_frontend_tls_hostname_conflicts,
            refused_route_attachments,
            transport_refused_route_attachments: transport_refused,
            endpoint_slices: self.endpoint_slice_guard,
            gamma_route_parents: self.gamma_route_parents,
            gamma_route_scoped_conflicts: self.gamma_route_scoped_conflicts,
            virtual_service_gateway_refusals: self.virtual_service_gateway_refusals,
            closed_virtual_service_hosts: self.closed_virtual_service_hosts,
            telemetry_skipped_tracing_providers: self.telemetry_skipped_tracing_providers,
            // Filled by `translate_k8s_objects_with_filter` once the
            // accumulator's inventory is complete.
            refused_authorization_policy_reach: HashMap::new(),
            route_proxy_owners,
        }
    }
}

/// Parse `GatewayClass.spec.parametersRef` when it names Ferrum's UDP
/// amplification policy CRD. Other groups/kinds are ignored so an unrelated
/// class config object cannot fail closed the UDP default.
fn parse_udp_amplification_parameters_ref(spec: &Value) -> Option<(String, String)> {
    let parameters = spec.get("parametersRef")?;
    let group = parameters.get("group").and_then(Value::as_str)?;
    let kind = parameters.get("kind").and_then(Value::as_str)?;
    if group != crate::udp_amplification::UDP_AMPLIFICATION_POLICY_GROUP
        || kind != crate::udp_amplification::UDP_AMPLIFICATION_POLICY_KIND
    {
        return None;
    }
    let name = parameters.get("name").and_then(Value::as_str)?;
    if name.is_empty() {
        return None;
    }
    let namespace = parameters.get("namespace").and_then(Value::as_str)?;
    if namespace.is_empty() {
        return None;
    }
    Some((namespace.to_string(), name.to_string()))
}

pub fn translate_k8s_objects(
    objects: &[K8sObject],
    options: K8sTranslationOptions,
) -> Result<K8sTranslation, K8sTranslateError> {
    translate_k8s_objects_with_filter(objects, options, |_| true)
}

pub fn gateway_api_route_conflicts(
    objects: &[K8sObject],
    options: &K8sTranslationOptions,
) -> Vec<GatewayApiRouteConflict> {
    let mut acc = K8sAccumulator::new(options.clone());
    collect_gateway_api_status_context(objects, &mut acc);
    gateway_api::route_conflicts(objects, options, Some(&acc))
}

pub(crate) fn gateway_api_route_conflict_keys_with_acc(
    object: &K8sObject,
    acc: &K8sAccumulator,
) -> Vec<GatewayApiRouteConflictKey> {
    gateway_api::route_conflict_keys_for_acc(object, Some(acc))
}

fn collect_gateway_api_status_context(objects: &[K8sObject], acc: &mut K8sAccumulator) {
    for object in objects {
        if object.kind == "Namespace" {
            acc.record_namespace_labels(
                object.metadata.name.clone(),
                object.metadata.labels.clone(),
            );
        } else if object.kind == "GatewayClass" {
            acc.record_gateway_class(object);
        }
    }
    for object in objects {
        if !includes_object_namespace(&acc.options, object) {
            continue;
        }
        if object.kind == "ReferenceGrant" {
            let _ = gateway_api::collect_reference_grant(acc, object);
        } else if object.kind == "Secret" {
            let _ = core::collect(acc, object);
        }
    }
    for object in objects {
        if object.kind == "Gateway"
            && includes_object_namespace(&acc.options, object)
            && acc.gateway_is_managed_by_ferrum(object)
        {
            let _ = gateway_api::collect_gateway_listener_policy(acc, object);
        }
    }
    let included: Vec<&K8sObject> = objects.iter().collect();
    listenerset::collect_listenersets_from_snapshot(acc, &included);
    // Keep status-context listener admission identical to the translation
    // pass (ListenerSet precedence + same-port physical refusal), or a
    // route's status would arbitrate against a listener the data plane refused.
    gateway_api::refuse_incompatible_same_port_listeners(acc);
    listenerset::finalize_listenerset_hostname_conflicts(acc);
    // Certificate ownership is decided only after every listener admission
    // gate above has become authoritative.
    gateway_api::finalize_frontend_tls_certificates(acc);
}

/// Build the Gateway API status-context accumulator once per reconcile/plan.
///
/// Status planning reuses this for every route conflict-key lookup instead of
/// rescanning the snapshot three times per route (#2397).
pub(crate) fn gateway_api_status_conflict_context(
    objects: &[K8sObject],
    options: K8sTranslationOptions,
) -> K8sAccumulator {
    let mut acc = K8sAccumulator::new(options);
    collect_gateway_api_status_context(objects, &mut acc);
    acc
}

/// Build the Gateway API backendRef EndpointSlice guard for one translation
/// into `acc` (issue #6108).
///
/// Only Gateway API routes consult the guard, so a snapshot without one skips
/// it and every Service stays admitted. `objects` is the whole snapshot, not
/// the include-filtered set, so a route skipped for an unrelated error still
/// gets a status verdict from a real guard.
///
/// With pod discovery on, every Service's EndpointSlices are attributed to the
/// observed Pods. A selector-less Service the controller cannot check — pod
/// discovery is off, or its namespace is outside the Pod watch scope — is
/// recorded as unverifiable and refused: nothing manages its slices, and
/// nothing here can tell where they point. A selector-backed Service in that
/// position stays admitted (Kubernetes manages its slices) and the Gateway API
/// translator warns about it instead.
///
/// With pod discovery on, the MCS `ServiceImport` slices that HTTPRoute and
/// GRPCRoute backends expand onto are verified here too (issue #6123); see
/// [`core::verify_service_import_endpoint_slices`].
fn build_endpoint_slice_guard(acc: &mut K8sAccumulator, objects: &[K8sObject]) {
    // Issue #7499: a mesh-bound VirtualService destination in another
    // namespace goes through the same guard as a Gateway API backendRef.
    let cluster_domain = acc.options.cluster_domain.clone();
    if !objects.iter().any(|object| {
        is_gateway_api_route_kind(&object.kind)
            || istio::virtual_service_may_name_cross_namespace_service(object, &cluster_domain)
    }) {
        return;
    }
    let pod_discovery_enabled = acc.options.pod_discovery_enabled;
    let cluster_ips = if pod_discovery_enabled {
        core::observed_cluster_ips(acc)
    } else {
        HashSet::new()
    };
    let mut guard = if pod_discovery_enabled {
        core::endpoint_slice_guard(acc, &cluster_ips)
    } else {
        backend_ref::EndpointSliceGuard::new(false)
    };
    for (namespace, name) in &acc.selectorless_services {
        if !pod_discovery_enabled || !acc.options.includes_pod_namespace(namespace) {
            guard.record_unverifiable(namespace, name);
        }
    }
    acc.endpoint_slice_guard = guard;
    if pod_discovery_enabled {
        core::verify_service_import_endpoint_slices(acc, &cluster_ips);
    }
    if pod_discovery_enabled
        && acc.options.allow_selectorless_external_endpoints
        && !core::external_endpoints_opt_in_active(acc)
    {
        acc.push_warning_once(backend_ref::external_endpoints_opt_in_inactive_warning());
    }
}

fn is_gateway_api_route_kind(kind: &str) -> bool {
    matches!(
        kind,
        "HTTPRoute" | "GRPCRoute" | "TCPRoute" | "TLSRoute" | "UDPRoute"
    )
}

pub(crate) fn translate_k8s_objects_with_filter<F>(
    objects: &[K8sObject],
    options: K8sTranslationOptions,
    include: F,
) -> Result<K8sTranslation, K8sTranslateError>
where
    F: Fn(&K8sObject) -> bool,
{
    translate_k8s_objects_pass(objects, options, include, &mut TranslationPasses::default())
        .map_err(PassRefusals::into_first_error)
}

/// One translation pass. A pass that refuses objects returns every one of them,
/// so that the next pass can leave them all out (see [`refusals`]).
fn translate_k8s_objects_pass<F>(
    objects: &[K8sObject],
    options: K8sTranslationOptions,
    include: F,
    passes: &mut TranslationPasses,
) -> Result<K8sTranslation, PassRefusals>
where
    F: Fn(&K8sObject) -> bool,
{
    // Borrow included objects in place. Each `K8sObject` carries arbitrary-size
    // `spec`/`status` JSON; deep-cloning the filtered set once per translate
    // (and historically once per status object) dominated large-cluster
    // reconciles. Downstream collectors only need `&K8sObject`.
    //
    // An object that a phase refuses is removed, so every later phase sees the
    // snapshot without it.
    let mut included_objects: Vec<&K8sObject> =
        objects.iter().filter(|object| include(object)).collect();
    let mut refusals: Vec<ObjectRefusal> = Vec::new();
    let mut acc = K8sAccumulator::new(options);

    // A namespace stays observed while any in-scope object lives there, even
    // one this pass excludes (a refused object being retranslated without).
    // Publication manages the observed namespaces and withdraws earlier
    // Kubernetes resources from managed namespaces only, so refusing the only
    // object of a namespace must not make it look unmanaged.
    for object in objects {
        if object.kind != "Namespace"
            && object.kind != "GatewayClass"
            && includes_object_namespace(&acc.options, object)
        {
            observe_object_namespace(&mut acc, object);
        }
    }

    for object in &included_objects {
        if object.kind == "Namespace" {
            acc.record_namespace_labels(
                object.metadata.name.clone(),
                object.metadata.labels.clone(),
            );
        } else if object.kind == "GatewayClass" {
            acc.record_gateway_class(object);
        }
    }

    collect_refusals(&mut included_objects, &mut refusals, |object| {
        index_object(&mut acc, object)
    });

    // BackendTLSPolicy validation resolves ConfigMap/Secret CA refs, so it
    // runs after the core material index above rather than interleaved with it.
    collect_refusals(&mut included_objects, &mut refusals, |object| {
        if object.kind != "BackendTLSPolicy" || !includes_object_namespace(&acc.options, object) {
            return Ok(());
        }
        observe_object_namespace(&mut acc, object);
        backend_tls_policy::collect(&mut acc, object)
    });

    // Backend session-policy precedence is resolved per Service while
    // collecting, but Direct attachment is reported atomically. Withdraw any
    // policy that lost a target before route translation reads the map, so the
    // data plane and `status.ancestors` cannot disagree.
    gateway_api::finalize_backend_lb_policies(&mut acc);

    // EndpointSlices are attributed to observed Pods only once every Pod,
    // Node, Service, and EndpointSlice is indexed, and before any route
    // resolves a backendRef against them (issue #6108).
    build_endpoint_slice_guard(&mut acc, objects);

    // WorkloadEntry cross-namespace attachment admission depends on the full
    // ReferenceGrant and Service indexes. Collect explicit-service ownership in
    // a separate pass so informer/list order cannot make pod auto-discovery
    // widen an otherwise identical accepted inventory.
    if acc.options.pod_discovery_enabled {
        for object in &included_objects {
            if object.kind == "WorkloadEntry" && includes_object_namespace(&acc.options, object) {
                collect_explicit_workload_service(&mut acc, object);
            }
        }
    }

    for object in objects {
        if object.kind == "Gateway"
            && includes_object_namespace(&acc.options, object)
            && !gateway_api::is_waypoint_gateway(object)
        {
            let class_name = object
                .spec
                .get("gatewayClassName")
                .and_then(Value::as_str)
                .filter(|class| !class.trim().is_empty())
                .map(ToOwned::to_owned);
            acc.observed_non_waypoint_gateways
                .entry(object.metadata.namespace.clone())
                .or_default()
                .insert(object.metadata.name.clone(), class_name);
        }
    }

    collect_refusals(&mut included_objects, &mut refusals, |object| {
        if object.kind != "Gateway" || !includes_object_namespace(&acc.options, object) {
            return Ok(());
        }
        // Collect waypoint bindings before Istio AuthorizationPolicy
        // translation so targetRefs → Gateway resolution is order-independent.
        if gateway_api::is_waypoint_gateway(object) {
            gateway_api::add_waypoint_binding(&mut acc, object);
        }
        match acc.gateway_class_authority(object) {
            GatewayClassAuthority::Owned => {
                gateway_api::collect_gateway_listener_policy(&mut acc, object)?;
            }
            GatewayClassAuthority::Missing => {
                if let Some(class_name) =
                    object.spec.get("gatewayClassName").and_then(Value::as_str)
                {
                    acc.note_unresolved_gateway_class(class_name);
                }
            }
            GatewayClassAuthority::Foreign => {}
        }
        if let Some(class) = object.spec.get("gatewayClassName").and_then(Value::as_str) {
            acc.gateway_class_name_by_gateway.insert(
                (
                    object.metadata.namespace.clone(),
                    object.metadata.name.clone(),
                ),
                class.to_string(),
            );
        }
        Ok(())
    });
    // ListenerSets attach after Gateway listener policies exist so conflict
    // resolution can prefer parent Gateway listeners.
    listenerset::collect_listenersets_from_snapshot(&mut acc, &included_objects);
    // Every listener policy is now known, so same-port physical compatibility
    // can be decided before hostname arbitration and before any route
    // arbitrates or materializes against a listener that could never have been
    // bound.
    gateway_api::refuse_incompatible_same_port_listeners(&mut acc);
    listenerset::finalize_listenerset_hostname_conflicts(&mut acc);
    // Resolve frontend TLS over the WHOLE admitted listener snapshot before
    // any route is translated. Hostname collisions and the resident-source
    // cap withdraw listener traffic atomically and cannot depend on object
    // iteration order.
    gateway_api::finalize_frontend_tls_certificates(&mut acc);

    udp_amplification_policy::collect_all(&mut acc, &included_objects);
    udp_amplification_policy::finalize_conflicts(&mut acc);

    acc.settled_route_arbitration = passes.settled_route_arbitration();
    acc.admitted_plugin_configs = passes.admitted_plugin_configs();
    let gateway_api_route_conflicts = match acc.settled_route_arbitration.as_deref() {
        Some(settled) => settled.conflicts_among(&included_objects),
        None => {
            gateway_api::route_conflicts(included_objects.iter().copied(), &acc.options, Some(&acc))
        }
    };
    if acc.settled_route_arbitration.is_some() {
        acc.warnings.push(
            "Refused objects kept giving their Gateway API route claims to other objects that were \
             refused in turn; claims that conflicted with a refused route stay withdrawn until \
             that route is fixed or removed"
                .to_string(),
        );
    }
    for conflict in &gateway_api_route_conflicts {
        // GRPCRoute method / header predicates now carry their own conflict
        // signature (see `gateway_api::grpc_route_match_signature`), so two
        // gRPC routes only collide when they claim the *same* predicate on the
        // same parent, hostname, and listen path — exactly like HTTPRoute.
        //
        // A cross-kind (HTTPRoute vs GRPCRoute) collision is different in
        // kind, not degree: Gateway API v1.5.1 requires the losing claim to be
        // rejected on the shared listener. Port-aware representation confines
        // that loss to the overlapping `(parentRef, listener)` claim so sibling
        // listeners retain their healthy materialization.
        let skipped_reason = if matches!(conflict.loser.kind.as_str(), "UDPRoute" | "TCPRoute") {
            "the conflicted listener was not materialized for this route"
        } else if conflict.loser.kind == conflict.winner.kind {
            "the conflicting match was skipped"
        } else {
            "the conflicting listener claim was withdrawn because Gateway API forbids \
             merging HTTPRoute and GRPCRoute rules on a shared listener"
        };
        acc.warnings.push(format!(
            "Gateway API {} {:?}/{:?} conflicted on parent={:?} host={:?} path={:?} match={:?} \
             and {}; winner is {:?}/{:?}",
            conflict.loser.kind,
            conflict.loser.namespace,
            conflict.loser.name,
            conflict.key.parent_ref,
            conflict.key.hostname,
            conflict.key.listen_path,
            conflict.key.match_signature,
            skipped_reason,
            conflict.winner.namespace,
            conflict.winner.name
        ));
        acc.gateway_api_conflict_losers
            .entry(conflict.loser.clone())
            .or_default()
            .push(conflict.clone());
    }
    acc.gateway_api_route_conflicts = gateway_api_route_conflicts;

    collect_refusals(&mut included_objects, &mut refusals, |object| {
        translate_object(&mut acc, object)
    });
    // The routes of this pass were translated against the listeners of a
    // Gateway or ListenerSet that turned out to be refused, so what is wrong
    // with them is only known once it is gone.
    if refusals
        .iter()
        .any(|refusal| matches!(refusal.object.kind.as_str(), "Gateway" | "ListenerSet"))
    {
        refusals.retain(|refusal| !is_gateway_api_route_kind(&refusal.object.kind));
    }
    if let Some(refusals) = PassRefusals::from_refusals(refusals) {
        passes.end_refusing(acc);
        return Err(refusals);
    }

    // Keep the hosts of the VirtualServices this pass leaves out closed, before
    // arbitration, which then keeps these routes over any that claim the same.
    let refused_virtual_services: Vec<&K8sObject> = objects
        .iter()
        .filter(|object| {
            object.kind == "VirtualService"
                && !include(object)
                && includes_object_namespace(&acc.options, object)
        })
        .collect();
    istio::close_refused_virtual_service_hosts(&mut acc, &refused_virtual_services);

    // Refuse every object a mesh data plane would refuse, before arbitration:
    // a data plane rejects its whole slice, so one such object would hold back
    // every other object's configuration.
    let refusals =
        mesh_admission::refuse_data_plane_rejected_istio_objects(&mut acc, &included_objects);
    if let Some(refusals) = PassRefusals::from_refusals(refusals) {
        passes.end_refusing(acc);
        return Err(refusals);
    }

    // GAMMA precedence (issue #7538) needs the complete snapshot: every
    // mesh-bound VirtualService binding and every Service-parent route.
    gateway_api::finalize_gamma_routes(&mut acc);

    // Every HTTPRoute / GRPCRoute proxy (and every GAMMA proxy beside it) is
    // now published: re-check the route tables with the data plane's own
    // host-overlap rule so no overlapping pair can reach a data plane.
    gateway_api::refuse_overlapping_route_table_proxies(&mut acc, &included_objects);

    // Hold every namespace's translated proxies to the data plane's own
    // route-table validators (issue #8052) BEFORE checking merged dispatch
    // plugin budgets, so an invalid route owner (for example an invalid
    // hostname) is refused first and never consumes dispatch budget away from
    // a healthy sibling route.
    let refusals =
        route_table_admission::refuse_data_plane_rejected_route_owners(&mut acc, &included_objects);
    if let Some(refusals) = PassRefusals::from_refusals(refusals) {
        passes.end_refusing(acc);
        return Err(refusals);
    }

    // Refuse Gateway API route(s) whose contribution pushes a merged
    // `mesh_route_dispatch` plugin config over `MAX_PLUGIN_CONFIG_SIZE`. Every
    // route that is refused whatever happens to the others is refused in this
    // pass; the rest waits for the next one, unless this pass settles route
    // arbitration (see `gateway_api::dispatch_budget`).
    let refusals = gateway_api::refuse_oversized_mesh_route_dispatch_owners(
        &acc,
        &included_objects,
        passes.dispatch_refusal_round(),
    );
    if let Some(refusals) = PassRefusals::from_refusals(refusals) {
        passes.end_refusing(acc);
        return Err(refusals);
    }

    // Every ServiceEntry is translated: list them in precedence order.
    istio::order_service_entries_by_age(&mut acc, &included_objects);

    // Resolve `ServiceEntry.workloadSelector` unconditionally before
    // `core::finalize` appends Service/identity-only Pod workloads into
    // `acc.mesh.workloads`. When pod discovery is enabled this selects from
    // both ready Pods (`acc.core.pods`) and Istio `WorkloadEntry`s
    // (`acc.mesh.workloads`); when pod discovery is off it still selects from
    // `WorkloadEntry`s.
    core::resolve_service_entry_workload_selectors(&mut acc);
    let refusals =
        mesh_admission::refuse_data_plane_rejected_service_entries(&mut acc, &included_objects);
    if let Some(refusals) = PassRefusals::from_refusals(refusals) {
        passes.end_refusing(acc);
        return Err(refusals);
    }

    // Every Service is collected: settle which two-label ServiceEntry hosts
    // are Service names.
    core::qualify_foreign_service_hosts(&mut acc);

    if acc.options.pod_discovery_enabled {
        let refusals = core::finalize(&mut acc, &included_objects);
        if let Some(refusals) = PassRefusals::from_refusals(refusals) {
            passes.end_refusing(acc);
            return Err(refusals);
        }
    }
    mesh_admission::withhold_data_plane_rejected_workload_inventory(&mut acc);

    // Issue #7863: place the targets of every AuthorizationPolicy this pass
    // left out (the refused ones, when called from
    // `translate_k8s_objects_collecting_skips`) against the complete Service
    // and waypoint inventory, so its fail-closed marker keeps the policy's own
    // waypoint-only reach instead of covering every sidecar in its namespace.
    let refused_authorization_policy_reach: HashMap<K8sResourceKey, RefusedTargetRefsReach> =
        objects
            .iter()
            .filter(|object| {
                object.kind == "AuthorizationPolicy"
                    && !include(object)
                    && includes_object_namespace(&acc.options, object)
            })
            .filter_map(|object| {
                istio::refused_target_refs_reach(&acc, object)
                    .map(|reach| (K8sResourceKey::from_object(object), reach))
            })
            .collect();

    let mut translation = acc.finish();
    translation.refused_authorization_policy_reach = refused_authorization_policy_reach;
    Ok(translation)
}

/// Index one object that later phases resolve references against: grants,
/// Services and ServiceImports, trust material, and the core inventory.
fn index_object(acc: &mut K8sAccumulator, object: &K8sObject) -> Result<(), K8sTranslateError> {
    if object.kind == "Namespace"
        || object.kind == "GatewayClass"
        || !includes_object_namespace(&acc.options, object)
    {
        return Ok(());
    }
    observe_object_namespace(acc, object);
    if object.kind == "ReferenceGrant" {
        gateway_api::collect_reference_grant(acc, object)?;
    } else if matches!(
        object.kind.as_str(),
        "BackendLBPolicy" | "XBackendTrafficPolicy"
    ) {
        gateway_api::collect_backend_lb_policy(acc, object)?;
    } else if object.kind == "Service" {
        collect_service(acc, object)?;
        if acc.options.pod_discovery_enabled {
            core::collect(acc, object)?;
        }
    } else if backend_ref::is_service_import_object(object) {
        // GEP-1748: MCS ServiceImport as a Gateway API backendRef target.
        // EndpointSlices for imports are collected via the core EndpointSlice
        // path (`multicluster.kubernetes.io/service-name`) when pod discovery
        // is enabled.
        backend_ref::collect_service_import(acc, object)?;
    } else if object.kind == ISTIO_GATEWAY_KIND {
        acc.istio_gateways.collect(object);
    } else if object.kind == "Secret" {
        core::collect(acc, object)?;
    } else if object.kind == "ConfigMap"
        && !mesh_config::is_istio_mesh_config_map(&acc.options, object)
    {
        // Gateway API BackendTLSPolicy caCertificateRefs commonly point at
        // ConfigMaps. Collect CA bundles here; the istio root ConfigMap is
        // handled by the mesh_config branch below.
        core::collect(acc, object)?;
    } else if mesh_config::is_istio_mesh_config_map(&acc.options, object) {
        mesh_config::collect(acc, object)?;
    } else if acc.options.pod_discovery_enabled && object.kind == "ServiceEntry" {
        collect_explicit_service_entry_keys(acc, object);
    } else if acc.options.pod_discovery_enabled && core::is_core_resource_kind(&object.kind) {
        core::collect(acc, object)?;
    }
    Ok(())
}

/// Translate one object into the accumulator, against what the earlier phases
/// indexed. An object that fails leaves nothing behind that another object's
/// translation reads.
fn translate_object(acc: &mut K8sAccumulator, object: &K8sObject) -> Result<(), K8sTranslateError> {
    if object.kind == "Namespace"
        || object.kind == "GatewayClass"
        || !includes_object_namespace(&acc.options, object)
    {
        return Ok(());
    }
    observe_object_namespace(acc, object);

    if object.kind == "EnvoyFilter" {
        return Err(K8sTranslateError::Unsupported(UnsupportedK8sResource {
            kind: object.kind.clone(),
            namespace: object.metadata.namespace.clone(),
            name: object.metadata.name.clone(),
            reason: "EnvoyFilter is intentionally unsupported; file an issue with the required behavior instead of relying on opaque Envoy patches".to_string(),
        }));
    }

    // Service objects are consumed by the pre-pass for port-name resolution;
    // they do not produce Ferrum proxies/upstreams directly.
    if object.kind == "Service" {
        return Ok(());
    }

    // Istio Gateways only admit VirtualService routes, from the index the
    // pre-pass built.
    if object.kind == ISTIO_GATEWAY_KIND {
        return Ok(());
    }

    // MCS ServiceImport objects are consumed by the backendRef pre-pass;
    // they do not materialize as standalone Ferrum resources.
    if backend_ref::is_service_import_object(object) {
        return Ok(());
    }

    // The root-namespace `istio` ConfigMap feeds the translation-time
    // MeshConfig registry during the pre-pass. Other ConfigMaps watched
    // from that namespace are not Ferrum resources.
    if object.kind == "ConfigMap" {
        return Ok(());
    }

    if core::is_core_resource_kind(&object.kind) {
        return Ok(());
    }

    if istio::translate(acc, object)? || gateway_api::translate(acc, object)? {
        return Ok(());
    }

    acc.warnings.push(format!(
        "Ignoring unsupported Kubernetes resource kind {:?} in {:?}/{:?}",
        object.kind, object.metadata.namespace, object.metadata.name
    ));
    Ok(())
}

/// O(1)-average skipped-object membership that preserves
/// [`K8sResourceKey::matches_object`] without cloning per candidate (#2397).
///
/// Exact `(api_version, kind, namespace, name)` keys match only that version;
/// a versionless (empty `api_version`) key matches any API version for the
/// same kind/namespace/name. Nested `String`-keyed maps accept borrowed
/// `&str` lookups via `Borrow<str>`.
struct SkippedObjectIdentities {
    /// Non-empty api_version: kind → namespace → name → api_versions
    exact: HashMap<String, HashMap<String, HashMap<String, HashSet<String>>>>,
    /// Empty api_version: kind → namespace → names
    versionless: HashMap<String, HashMap<String, HashSet<String>>>,
}

impl SkippedObjectIdentities {
    fn new() -> Self {
        Self {
            exact: HashMap::new(),
            versionless: HashMap::new(),
        }
    }

    fn insert_key(&mut self, key: &K8sResourceKey) {
        if key.api_version.is_empty() {
            self.versionless
                .entry(key.kind.clone())
                .or_default()
                .entry(key.namespace.clone())
                .or_default()
                .insert(key.name.clone());
        } else {
            self.exact
                .entry(key.kind.clone())
                .or_default()
                .entry(key.namespace.clone())
                .or_default()
                .entry(key.name.clone())
                .or_default()
                .insert(key.api_version.clone());
        }
    }

    fn contains_object(&self, object: &K8sObject) -> bool {
        let kind = object.kind.as_str();
        let namespace = object.metadata.namespace.as_str();
        let name = object.metadata.name.as_str();
        if self
            .versionless
            .get(kind)
            .and_then(|by_ns| by_ns.get(namespace))
            .is_some_and(|names| names.contains(name))
        {
            return true;
        }
        self.exact
            .get(kind)
            .and_then(|by_ns| by_ns.get(namespace))
            .and_then(|by_name| by_name.get(name))
            .is_some_and(|versions| versions.contains(object.api_version.as_str()))
    }
}

/// Translate the snapshot while collecting per-object failures that were
/// skipped so a later object could succeed.
///
/// Used by the reconciler and by Gateway API / Istio status planning so status
/// writers can reuse one materialization (plus the skip errors) instead of
/// retranslating a filtered snapshot once per status-bearing object (#2397).
pub fn translate_k8s_objects_collecting_skips(
    objects: &[K8sObject],
    options: K8sTranslationOptions,
) -> Option<(
    K8sTranslation,
    std::collections::HashMap<K8sResourceKey, K8sTranslateError>,
)> {
    translate_k8s_objects_collecting_skips_with_pass_count(objects, options)
        .map(|(translation, skipped, _)| (translation, skipped))
}

#[doc(hidden)]
pub fn translate_k8s_objects_collecting_skips_with_pass_count(
    objects: &[K8sObject],
    options: K8sTranslationOptions,
) -> Option<(
    K8sTranslation,
    std::collections::HashMap<K8sResourceKey, K8sTranslateError>,
    usize,
)> {
    let mut skipped = std::collections::HashMap::new();
    // Identity membership for the include filter — O(1) average, never
    // `skipped.keys().any(matches_object)` which is O(objects × errors) (#2397).
    let mut skipped_identities = SkippedObjectIdentities::new();
    let mut passes = TranslationPasses::default();

    for pass_count in 1..=MAX_TRANSLATION_PASSES {
        let translation = translate_k8s_objects_pass(
            objects,
            options.clone(),
            |object| !skipped_identities.contains_object(object),
            &mut passes,
        );
        let refusals = match translation {
            Ok(mut translation) => {
                carry_refused_security_resources(
                    &mut translation,
                    objects,
                    &options,
                    &skipped,
                    &skipped_identities,
                );
                return Some((translation, skipped, pass_count));
            }
            Err(refusals) => refusals,
        };
        let mut progress = false;
        for ObjectRefusal { object: key, error } in refusals {
            skipped_identities.insert_key(&key);
            if let std::collections::hash_map::Entry::Vacant(entry) = skipped.entry(key) {
                entry.insert(error);
                progress = true;
            }
        }
        // An excluded object can only be refused again by a defect here.
        if !progress {
            return None;
        }
    }
    None
}

/// Publish every refused Istio security resource as a fail-closed marker
/// instead of dropping it.
///
/// Dropping a refused security resource removes enforcement from the
/// workloads it selects. RequestAuthentication (issue #6656) would stop
/// validating JWTs; AuthorizationPolicy, PeerAuthentication and Sidecar
/// (GHSA-2r85-85hh-23mw) would stop denying, stop delegating to an external
/// authorizer, lose the ALLOW implicit-deny floor, fall back from `STRICT`
/// mTLS, or widen egress. A DestinationRule refused for a field Ferrum does not
/// enforce closes its destination. Each kind's marker never grants more than
/// the refused resource did; see [`istio::refused_request_authentication`],
/// [`istio::refused_authorization_policy`],
/// [`istio::refused_peer_authentication`], [`istio::refused_sidecar`] and
/// [`istio::refused_destination_rule`]. The skip map still carries the
/// translation error, so status keeps reporting the resource as rejected.
fn carry_refused_security_resources(
    translation: &mut K8sTranslation,
    objects: &[K8sObject],
    options: &K8sTranslationOptions,
    skipped: &std::collections::HashMap<K8sResourceKey, K8sTranslateError>,
    skipped_identities: &SkippedObjectIdentities,
) {
    if skipped.is_empty() {
        return;
    }
    carry_refused_mesh_config_outbound_policy(translation, objects, options, skipped);
    let mut request_authentications = Vec::new();
    let mut mesh_policies = Vec::new();
    let mut peer_authentications = Vec::new();
    let mut sidecars = Vec::new();
    let mut destination_rules = Vec::new();
    for object in objects {
        if !matches!(
            object.kind.as_str(),
            "RequestAuthentication"
                | "AuthorizationPolicy"
                | "PeerAuthentication"
                | "Sidecar"
                | "DestinationRule"
        ) || !skipped_identities.contains_object(object)
        {
            continue;
        }
        // Translation dispatches these kinds to the Istio translator by kind
        // alone, so the marker follows the same rule.
        match object.kind.as_str() {
            "RequestAuthentication" => {
                request_authentications.push(istio::refused_request_authentication(options, object))
            }
            "AuthorizationPolicy" => {
                let reach = translation
                    .refused_authorization_policy_reach
                    .get(&K8sResourceKey::from_object(object));
                mesh_policies.extend(istio::refused_authorization_policy(options, object, reach));
            }
            "PeerAuthentication" => {
                peer_authentications.push(istio::refused_peer_authentication(options, object));
            }
            "DestinationRule" => {
                destination_rules.extend(istio::refused_destination_rule(options, object));
            }
            _ => sidecars.push(istio::refused_sidecar(object)),
        }
    }
    if request_authentications.is_empty()
        && mesh_policies.is_empty()
        && peer_authentications.is_empty()
        && sidecars.is_empty()
        && destination_rules.is_empty()
    {
        return;
    }
    // Deterministic order regardless of HashMap iteration.
    request_authentications
        .sort_by(|left, right| (&left.namespace, &left.name).cmp(&(&right.namespace, &right.name)));
    mesh_policies
        .sort_by(|left, right| (&left.namespace, &left.name).cmp(&(&right.namespace, &right.name)));
    peer_authentications
        .sort_by(|left, right| (&left.namespace, &left.name).cmp(&(&right.namespace, &right.name)));
    sidecars
        .sort_by(|left, right| (&left.namespace, &left.name).cmp(&(&right.namespace, &right.name)));
    destination_rules
        .sort_by(|left, right| (&left.namespace, &left.name).cmp(&(&right.namespace, &right.name)));
    let mesh = translation.config.mesh.get_or_insert_with(|| {
        // Every mesh-producing object was skipped: keep the configured
        // Istio root namespace so a mesh-wide marker stays owned by it.
        Box::new(MeshConfig {
            istio_root_namespace: options.istio_root_namespace.clone(),
            ..MeshConfig::default()
        })
    });
    mesh.request_authentications.extend(request_authentications);
    mesh.mesh_policies.extend(mesh_policies);
    mesh.peer_authentications.extend(peer_authentications);
    mesh.sidecars.extend(sidecars);
    mesh.destination_rules.extend(destination_rules);
}

/// Keep the mesh-wide outbound traffic policy of a refused root `istio`
/// ConfigMap (issue #7808).
///
/// A ConfigMap that fails to translate (an invalid `extensionProviders` entry,
/// say) is dropped from the retried translation, which would also drop its
/// `outboundTrafficPolicy` and silently fall back to `ALLOW_ANY`. The policy is
/// read from the refused object on its own, failing closed to
/// `REGISTRY_ONLY` when the document cannot be read but mentions the field.
fn carry_refused_mesh_config_outbound_policy(
    translation: &mut K8sTranslation,
    objects: &[K8sObject],
    options: &K8sTranslationOptions,
    skipped: &std::collections::HashMap<K8sResourceKey, K8sTranslateError>,
) {
    if !options.mesh_config_outbound_policy_enabled {
        return;
    }
    let Some(object) = objects.iter().find(|object| {
        mesh_config::is_istio_mesh_config_map(options, object)
            && skipped.keys().any(|key| {
                key.kind == object.kind
                    && key.namespace == object.metadata.namespace
                    && key.name == object.metadata.name
            })
    }) else {
        return;
    };
    let (policy, warnings) = mesh_config::refused_outbound_traffic_policy(object);
    translation.warnings.extend(warnings);
    let Some(policy) = policy else {
        return;
    };
    let mesh = translation.config.mesh.get_or_insert_with(|| {
        Box::new(MeshConfig {
            istio_root_namespace: options.istio_root_namespace.clone(),
            ..MeshConfig::default()
        })
    });
    mesh.outbound_traffic_policy = Some(policy);
}

fn includes_object_namespace(options: &K8sTranslationOptions, object: &K8sObject) -> bool {
    object_namespace_matches_source(options, object)
        || object.kind == "GatewayClass"
        || mesh_config::is_root_namespace_config_map(options, object)
        || (options.pod_discovery_enabled
            && core::trusted_node_waypoint_pod_object(options, object))
        || (options.pod_discovery_enabled
            && core::is_cluster_scoped_core_resource_kind(&object.kind))
}

fn observe_object_namespace(acc: &mut K8sAccumulator, object: &K8sObject) {
    if !core::is_cluster_scoped_core_resource_kind(&object.kind)
        && (object_namespace_matches_source(&acc.options, object)
            || mesh_config::is_root_namespace_config_map(&acc.options, object))
    {
        acc.observe_namespace(&object.metadata.namespace);
    }
}

fn object_namespace_matches_source(options: &K8sTranslationOptions, object: &K8sObject) -> bool {
    if options.pod_discovery_enabled && object.kind == "Pod" {
        options.includes_pod_namespace(&object.metadata.namespace)
    } else {
        options.includes_namespace(&object.metadata.namespace)
    }
}

/// Collect the `ports[].name → port` map from a core/v1 Service so later
/// translation passes can resolve Istio `destination.port.name` references.
/// Services with no named ports populate an empty entry — callers can still
/// distinguish "service exists, port name unknown" from "service unknown".
pub(crate) fn collect_service(
    acc: &mut K8sAccumulator,
    object: &K8sObject,
) -> Result<(), K8sTranslateError> {
    let ports = object
        .spec
        .get("ports")
        .and_then(Value::as_array)
        .map(|arr| arr.as_slice())
        .unwrap_or(&[]);
    let mut port_names: HashMap<String, u16> = HashMap::new();
    let mut port_numbers: HashSet<u16> = HashSet::new();
    let mut port_specs: Vec<IndexedServicePort> = Vec::new();
    let mut port_specs_truncated = false;
    for port_entry in ports {
        let Some(raw) = port_entry.get("port").and_then(Value::as_u64) else {
            continue;
        };
        let port = port_from_u64(object, raw, "Service.spec.ports[].port")?;
        port_numbers.insert(port);
        if let Some(name) = string_field(port_entry, "name") {
            port_names.insert(name.to_string(), port);
        }
        if port_specs.len() < MAX_INDEXED_SERVICE_PORTS {
            port_specs.push(IndexedServicePort {
                port,
                name: string_field(port_entry, "name").map(ToOwned::to_owned),
                transport: ServicePortTransport::from_protocol_field(string_field(
                    port_entry, "protocol",
                )),
            });
        } else {
            port_specs_truncated = true;
        }
    }
    // Deterministic order: the same Service must produce the same policy
    // verdict no matter how the API server serialized `spec.ports`.
    port_specs.sort_by(|left, right| {
        left.port
            .cmp(&right.port)
            .then_with(|| left.name.cmp(&right.name))
    });
    acc.service_port_names
        .entry(object.metadata.namespace.clone())
        .or_default()
        .insert(object.metadata.name.clone(), port_names);
    acc.service_ports
        .entry(object.metadata.namespace.clone())
        .or_default()
        .insert(object.metadata.name.clone(), port_numbers);
    acc.service_port_specs
        .entry(object.metadata.namespace.clone())
        .or_default()
        .insert(
            object.metadata.name.clone(),
            ServicePortIndex {
                ports: port_specs,
                truncated: port_specs_truncated,
            },
        );
    let service_key = (
        object.metadata.namespace.clone(),
        object.metadata.name.clone(),
    );
    let http_family_ports: std::collections::BTreeSet<u16> = ports
        .iter()
        .filter(|port_entry| {
            crate::modes::mesh::is_http_family_mesh_protocol(core::service_app_protocol(
                port_entry,
                string_field(port_entry, "name"),
            ))
        })
        .filter_map(|port_entry| port_entry.get("port").and_then(Value::as_u64))
        .filter_map(|port| u16::try_from(port).ok())
        .collect();
    acc.service_http_family_ports
        .insert(service_key.clone(), http_family_ports);
    let mut cluster_ipv4s: Vec<String> = string_field(&object.spec, "clusterIP")
        .into_iter()
        .chain(
            object
                .spec
                .get("clusterIPs")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str),
        )
        .filter_map(|address| address.parse::<std::net::Ipv4Addr>().ok())
        .filter(|address| !address.is_unspecified())
        .map(|address| address.to_string())
        .collect();
    cluster_ipv4s.sort();
    cluster_ipv4s.dedup();
    acc.service_cluster_ipv4s.insert(service_key, cluster_ipv4s);
    if string_field(&object.spec, "clusterIP") == Some("None") {
        acc.headless_services.insert((
            object.metadata.namespace.clone(),
            object.metadata.name.clone(),
        ));
    }
    if backend_ref::service_object_is_external_name(object) {
        let namespace = object.metadata.namespace.clone();
        let name = object.metadata.name.clone();
        acc.external_name_services.insert((namespace, name));
    } else if !backend_ref::service_object_has_selector(object) {
        let namespace = object.metadata.namespace.clone();
        let name = object.metadata.name.clone();
        acc.selectorless_services.insert((namespace, name));
    }

    // GAMMA Waypoint binding: a Service with the `istio.io/use-waypoint`
    // annotation routes through the named waypoint. We append the binding
    // to `acc.mesh.waypoint_bindings` so the slice builder can narrow
    // services per waypoint at projection time.
    gateway_api::add_service_waypoint_binding(acc, object);
    Ok(())
}

fn collect_explicit_workload_service(acc: &mut K8sAccumulator, object: &K8sObject) {
    let service = string_field(&object.spec, "service").unwrap_or(&object.metadata.name);
    // Only record services whose cross-namespace attachment would be accepted.
    // A rejected WorkloadEntry must not suppress auto-derived Pod workloads.
    if let Ok(Some(key)) = resolve_workload_entry_service_attachment(acc, object, service) {
        acc.record_explicit_workload_service(key);
    }
}

/// Resolve a WorkloadEntry `spec.service` host to an authoritative Service key.
///
/// - `Ok(None)` — host is not a Kubernetes Service DNS form (literal / ambiguous
///   two-label DNS). Same-namespace behavior preserves the raw string as
///   `service_name`.
/// - `Ok(Some(key))` — same-namespace Service key, or an authorized
///   cross-namespace key whose Service exists in the translated inventory.
/// - `Err` — cross-namespace host that is unauthorized, missing, or otherwise
///   fail-closed (never widens attachment).
pub(crate) fn resolve_workload_entry_service_attachment(
    acc: &K8sAccumulator,
    object: &K8sObject,
    service_raw: &str,
) -> Result<Option<K8sServiceKey>, K8sTranslateError> {
    let Some(key) = workload_entry_service_key_from_host(
        service_raw,
        &object.metadata.namespace,
        &acc.options.cluster_domain,
    ) else {
        return Ok(None);
    };

    if key.namespace == object.metadata.namespace {
        return Ok(Some(key));
    }

    // Cross-namespace associations require an explicit Gateway API ReferenceGrant
    // in the *target* Service namespace permitting WorkloadEntry → Service, plus
    // the Service itself in the translated inventory. Missing grant, missing
    // Service, or malformed hosts fail closed and never attach.
    let from_group = k8s_api_group(&object.api_version);
    if !acc.reference_grant_allows(
        &object.metadata.namespace,
        from_group,
        "WorkloadEntry",
        &key.namespace,
        "",
        "Service",
        Some(key.name.as_str()),
    ) {
        return Err(invalid_resource(
            object,
            format!(
                "WorkloadEntry.service {service_raw:?} references Service {:?}/{:?} across \
                 namespaces \
                 (cross-namespace); a ReferenceGrant in namespace {:?} must permit from \
                 WorkloadEntry in {:?} to Service {:?}",
                key.namespace, key.name, key.namespace, object.metadata.namespace, key.name
            ),
        ));
    }

    if !acc.service_exists(&key.namespace, &key.name) {
        return Err(invalid_resource(
            object,
            format!(
                "WorkloadEntry.service {service_raw:?} references Service {:?}/{:?} across \
                 namespaces \
                 (cross-namespace) but that Service is not present in the translated inventory; \
                 cross-namespace WorkloadEntry attachments require an authoritative target Service",
                key.namespace, key.name
            ),
        ));
    }

    Ok(Some(key))
}

pub(crate) fn k8s_api_group(api_version: &str) -> &str {
    // Core Kubernetes API versions such as "v1" have no slash; Gateway API
    // represents that core group as the empty string in ReferenceGrant fields.
    api_version
        .split_once('/')
        .map(|(group, _version)| group)
        .unwrap_or_default()
}

fn collect_explicit_service_entry_keys(acc: &mut K8sAccumulator, object: &K8sObject) {
    for host in string_array(&object.spec, "hosts") {
        if let Some(key) = service_key_from_host(
            &host,
            &object.metadata.namespace,
            &acc.options.cluster_domain,
        )
        .filter(|key| key.namespace == object.metadata.namespace)
        {
            acc.record_explicit_service_entry(key);
        }
    }
}

pub(crate) fn service_key_from_host(
    host: &str,
    default_namespace: &str,
    cluster_domain: &str,
) -> Option<K8sServiceKey> {
    let host = normalized_service_host(host)?;
    // Kubernetes DNS names and namespace defaults are matched case-insensitively;
    // fold both so ReferenceGrant / inventory lookups stay fail-closed against the
    // canonical lowercase Service identity rather than a cased DNS alias.
    let default_namespace = default_namespace.trim().to_ascii_lowercase();
    let parts: Vec<&str> = host.split('.').collect();
    match parts.as_slice() {
        [name] => K8sServiceKey::new(default_namespace, (*name).to_string()),
        [name, namespace] if *namespace == default_namespace.as_str() => {
            K8sServiceKey::new((*namespace).to_string(), (*name).to_string())
        }
        [_, _] => None,
        [name, namespace, "svc"] => {
            K8sServiceKey::new((*namespace).to_string(), (*name).to_string())
        }
        [name, namespace, "svc", rest @ ..] => {
            let suffix = rest.join(".");
            let cluster_domain = cluster_domain
                .trim()
                .trim_end_matches('.')
                .to_ascii_lowercase();
            if suffix == cluster_domain {
                K8sServiceKey::new((*namespace).to_string(), (*name).to_string())
            } else {
                None
            }
        }
        _ => None,
    }
}

pub(crate) fn workload_entry_service_key_from_host(
    host: &str,
    default_namespace: &str,
    cluster_domain: &str,
) -> Option<K8sServiceKey> {
    service_key_from_host(host, default_namespace, cluster_domain)
}

fn normalized_service_host(host: &str) -> Option<String> {
    let host = host.trim().trim_end_matches('.');
    if host.is_empty() || host.contains('*') {
        return None;
    }
    // Kubernetes DNS names are case-insensitive; lowercase so Service key
    // resolution is deterministic across host casing variants and matches
    // lowercase ReferenceGrant / Service inventory identities.
    Some(host.to_ascii_lowercase())
}

pub(crate) fn invalid_resource(
    object: &K8sObject,
    message: impl Into<String>,
) -> K8sTranslateError {
    K8sTranslateError::InvalidResource {
        kind: object.kind.clone(),
        namespace: object.metadata.namespace.clone(),
        name: object.metadata.name.clone(),
        message: message.into(),
    }
}

pub(crate) fn string_field<'a>(value: &'a Value, field: &str) -> Option<&'a str> {
    value.get(field).and_then(Value::as_str)
}

pub(crate) fn string_array(value: &Value, field: &str) -> Vec<String> {
    value
        .get(field)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(ToOwned::to_owned)
        .collect()
}

pub(crate) fn string_map(value: &Value) -> HashMap<String, String> {
    value
        .as_object()
        .into_iter()
        .flat_map(|map| map.iter())
        .filter_map(|(key, value)| value.as_str().map(|v| (key.clone(), v.to_string())))
        .collect()
}

pub(crate) fn port_from_u64(
    object: &K8sObject,
    raw: u64,
    field: &str,
) -> Result<u16, K8sTranslateError> {
    if raw == 0 || raw > u16::MAX as u64 {
        return Err(invalid_resource(
            object,
            format!("{field} must be between 1 and 65535 (got \"{raw}\")"),
        ));
    }
    Ok(raw as u16)
}

pub(crate) fn optional_port_field(
    object: &K8sObject,
    value: Option<&Value>,
    field: &str,
) -> Result<Option<u16>, K8sTranslateError> {
    value
        .and_then(Value::as_u64)
        .map(|raw| port_from_u64(object, raw, field))
        .transpose()
}

pub(crate) fn optional_target_weight_field(
    object: &K8sObject,
    value: &Value,
    field: &str,
    default: u32,
) -> Result<u32, K8sTranslateError> {
    value
        .get("weight")
        .map(|weight| target_weight_from_value(object, weight, field))
        .unwrap_or(Ok(default))
}

pub(crate) fn target_weight_from_value(
    object: &K8sObject,
    value: &Value,
    field: &str,
) -> Result<u32, K8sTranslateError> {
    let Some(weight) = value.as_u64() else {
        return Err(invalid_resource(
            object,
            format!("{field} must be between 0 and {MAX_TARGET_WEIGHT}"),
        ));
    };
    if weight > u64::from(MAX_TARGET_WEIGHT) {
        return Err(invalid_resource(
            object,
            format!("{field} must be between 0 and {MAX_TARGET_WEIGHT}"),
        ));
    }
    Ok(weight as u32)
}

pub(crate) fn selector_from_istio(value: Option<&Value>) -> HashMap<String, String> {
    value
        .and_then(|selector| selector.get("matchLabels"))
        .map(string_map)
        .unwrap_or_default()
}

/// Parse an Istio `selector` only when it contains at least one match label.
/// Istio classifies both JSON `null` and an explicit empty `matchLabels` map as
/// namespace/mesh scope; centralizing that rule keeps translation and status
/// reporting aligned.
pub(crate) fn workload_selector_from_istio(
    value: Option<&Value>,
    namespace: Option<String>,
) -> Option<WorkloadSelector> {
    let value = value.filter(|selector| !selector.is_null())?;
    let selector = WorkloadSelector {
        labels: selector_from_istio(Some(value)),
        namespace,
    };
    selector.has_labels().then_some(selector)
}

pub(crate) fn sidecar_selector_from_istio(value: Option<&Value>) -> HashMap<String, String> {
    value
        .and_then(|selector| {
            selector
                .get("labels")
                .or_else(|| selector.get("matchLabels"))
        })
        .map(string_map)
        .unwrap_or_default()
}

fn is_empty_object(value: &Value) -> bool {
    value.as_object().is_none_or(serde_json::Map::is_empty)
}

pub(crate) struct RouteProxySpec {
    pub id: String,
    pub namespace: String,
    pub hosts: Vec<String>,
    pub listen_path: Option<String>,
    pub strip_listen_path: bool,
    pub preserve_host_header: bool,
    pub backend_host: String,
    pub backend_port: u16,
    pub upstream_id: Option<String>,
    pub backend_scheme: BackendScheme,
    pub listen_port: Option<u16>,
    pub retry: Option<RetryConfig>,
    pub backend_read_timeout_ms: Option<u64>,
}

pub(crate) fn proxy_for_route(spec: RouteProxySpec) -> Proxy {
    let now = UtcTimestamp::now();
    // A route whose literal path match itself contains `;` declares a path
    // parameter explicitly, so it opts in rather than being unreachable and
    // refused at admission (GHSA-fcqw-793q-wg5x). Every other translated
    // route keeps the default refusal.
    let allow_path_parameters = spec
        .listen_path
        .as_deref()
        .is_some_and(crate::config::types::listen_path_requires_path_parameters);
    Proxy {
        labels: Default::default(),
        id: spec.id,
        name: None,
        namespace: spec.namespace,
        hosts: spec.hosts,
        listen_path: spec.listen_path,
        backend_scheme: Some(spec.backend_scheme),
        dispatch_kind: DispatchKind::default(),
        backend_host: spec.backend_host,
        backend_port: spec.backend_port,
        backend_path: None,
        strip_listen_path: spec.strip_listen_path,
        preserve_host_header: spec.preserve_host_header,
        backend_connect_timeout_ms: 30_000,
        backend_read_timeout_ms: spec.backend_read_timeout_ms.unwrap_or(30_000),
        backend_write_timeout_ms: 30_000,
        backend_tls_client_cert_path: None,
        backend_tls_client_key_path: None,
        backend_tls_verify_server_cert: true,
        backend_tls_server_ca_cert_path: None,
        resolved_tls: BackendTlsConfig::default(),
        dispatch_port_overrides: None,
        dispatch_port_override_fallback: None,
        dns_override: None,
        dns_cache_ttl_seconds: None,
        auth_mode: Default::default(),
        plugins: Vec::<PluginAssociation>::new(),
        pool_idle_timeout_seconds: None,
        pool_enable_http_keep_alive: None,
        pool_enable_http2: None,
        pool_tcp_keepalive_seconds: None,
        pool_http2_keep_alive_interval_seconds: None,
        pool_http2_keep_alive_timeout_seconds: None,
        pool_http2_initial_stream_window_size: None,
        pool_http2_initial_connection_window_size: None,
        pool_http2_adaptive_window: None,
        pool_http2_max_frame_size: None,
        pool_http2_max_concurrent_streams: None,
        pool_http3_connections_per_backend: None,
        h2_upgrade_policy: None,
        // Derived-only: projected from DestinationRule port overrides at
        // dispatch time, never set by route translation.
        pool_http1_max_pending_requests: None,
        upstream_id: spec.upstream_id,
        upstream_subset: None,
        api_spec_id: None,
        circuit_breaker: None,
        retry: spec.retry,
        response_body_mode: ResponseBodyMode::Stream,
        listen_port: spec.listen_port,
        frontend_tls: false,
        passthrough: false,
        udp_idle_timeout_seconds: 60,
        udp_max_response_amplification_factor: None,
        stream_proxy_protocol: None,
        backend_proxy_protocol: None,
        stream_match: None,
        compiled_stream_match: None,
        tcp_idle_timeout_seconds: None,
        websocket_idle_timeout_seconds: None,
        websocket_permessage_deflate: Default::default(),
        allow_path_parameters,
        allowed_methods: None,
        allowed_ws_origins: Vec::new(),
        created_at: now,
        updated_at: now,
        pending_limit_scope: None,
    }
}

pub(crate) fn attach_route_plugins_to_proxy(proxy: &mut Proxy, plugins: &[PluginConfig]) {
    proxy
        .plugins
        .extend(plugins.iter().map(|plugin| PluginAssociation {
            plugin_config_id: plugin.id.clone(),
        }));
}

/// Build a no-static-rules `request_transformer` whose only purpose is to
/// apply per-rule `mesh_route_dispatch` route-level transforms. Emitted by
/// the VirtualService translator on proxies that do not already carry a
/// `request_transformer` plugin so the per-context override channel
/// reaches a consumer. `apply_route_overrides: true` lets the plugin
/// accept the empty-rules config.
///
/// The id uses the translator-owned `istio-vs-req-xform-` prefix so it remains
/// recognizable and deterministic while satisfying the same resource-ID
/// grammar enforced on CP-delivered full snapshots. Namespace-qualified
/// ownership and the full proxy id keep distinct translated routes isolated.
pub(crate) fn route_request_transformer_plugin_for_proxy(
    proxy_id: &str,
    namespace: &str,
) -> PluginConfig {
    let now = UtcTimestamp::now();
    PluginConfig {
        labels: Default::default(),
        id: format!("istio-vs-req-xform-{proxy_id}"),
        plugin_name: "request_transformer".to_string(),
        namespace: namespace.to_string(),
        config: serde_json::json!({
            "rules": [],
            "apply_route_overrides": true,
        }),
        scope: PluginScope::Proxy,
        proxy_id: Some(proxy_id.to_string()),
        enabled: true,
        priority_override: None,
        trigger: None,
        api_spec_id: None,
        created_at: now,
        updated_at: now,
    }
}

/// Counterpart to [`route_request_transformer_plugin_for_proxy`] for response
/// header transforms. Same valid translator-owned prefix convention.
pub(crate) fn route_response_transformer_plugin_for_proxy(
    proxy_id: &str,
    namespace: &str,
) -> PluginConfig {
    let now = UtcTimestamp::now();
    PluginConfig {
        labels: Default::default(),
        id: format!("istio-vs-resp-xform-{proxy_id}"),
        plugin_name: "response_transformer".to_string(),
        namespace: namespace.to_string(),
        config: serde_json::json!({
            "rules": [],
            "apply_route_overrides": true,
        }),
        scope: PluginScope::Proxy,
        proxy_id: Some(proxy_id.to_string()),
        enabled: true,
        priority_override: None,
        trigger: None,
        api_spec_id: None,
        created_at: now,
        updated_at: now,
    }
}

/// The message of the `request_termination` instance the VirtualService
/// translator attaches to a route whose match cannot be represented. Mesh
/// slice decode pins a carried termination body to it (issue #7440).
pub(crate) const VIRTUAL_SERVICE_UNSUPPORTED_MATCH_TERMINATION_MESSAGE: &str =
    "unsupported Istio VirtualService match predicate";

/// The message of the `request_termination` instance that answers for the hosts
/// of a refused VirtualService with 500. Mesh slice decode pins it the same way.
pub(crate) const VIRTUAL_SERVICE_REFUSED_TERMINATION_MESSAGE: &str =
    "the Istio VirtualService of this host was refused";

/// Build a `request_termination` plugin config for a translated route that
/// cannot safely be represented by Ferrum's current routing dimensions.
pub(crate) fn request_termination_plugin_for_proxy(
    proxy_id: &str,
    namespace: &str,
    status_code: u16,
    message: &str,
) -> PluginConfig {
    let now = UtcTimestamp::now();
    PluginConfig {
        labels: Default::default(),
        id: format!("istio-vs-rt-{proxy_id}"),
        plugin_name: "request_termination".to_string(),
        namespace: namespace.to_string(),
        config: serde_json::json!({
            "status_code": status_code,
            "message": message,
        }),
        scope: PluginScope::Proxy,
        proxy_id: Some(proxy_id.to_string()),
        enabled: true,
        priority_override: None,
        trigger: None,
        api_spec_id: None,
        created_at: now,
        updated_at: now,
    }
}

/// Project an Istio `VirtualService.http[].fault` block into the per-rule
/// `FaultActionConfig` JSON shape consumed by `mesh_route_dispatch`.
/// Returns `None` when neither side (`delay` nor `abort`) yields a
/// representable action — for example, an `abort` block missing
/// `httpStatus`, or a `delay` block with an unparseable `fixedDelay`.
///
/// Used by the K8s translator to project the VS-level fault onto every
/// emitted dispatch rule (including the URI-only catch-all). Replaces the
/// historical proxy-scoped `fault_injection` plugin emission which could
/// not be collapsed with sibling routes — moving fault to the dispatch
/// rule eliminates the previous fail-closed escape hatch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RouteLocalFaultDelay {
    pub requested_ms: u64,
    pub applied_ms: u64,
}

impl RouteLocalFaultDelay {
    pub(crate) fn was_clamped(self) -> bool {
        self.requested_ms != self.applied_ms
    }
}

/// Resolve the effective delay for one route-local Istio fault. Istio accepts
/// durations above Ferrum's one-minute runtime cap, so those values are
/// clamped instead of silently dropping an otherwise valid fault action. The
/// translator and status writer share this predicate to keep warning/status
/// visibility in lockstep with the emitted rule.
pub(crate) fn route_local_fault_delay_for_rule(fault: &Value) -> Option<RouteLocalFaultDelay> {
    let delay_obj = fault.as_object()?.get("delay")?.as_object()?;
    let delay_str = delay_obj.get("fixedDelay")?.as_str()?;
    let requested_ms = parse_istio_duration_ms(delay_str)?;
    if requested_ms == 0 || istio_fault_percentage(delay_obj).is_none() {
        return None;
    }
    Some(RouteLocalFaultDelay {
        requested_ms,
        applied_ms: requested_ms.min(MAX_FAULT_DELAY_MS),
    })
}

pub(crate) fn route_local_fault_value_for_rule(fault: &Value) -> Option<Value> {
    let obj = fault.as_object()?;
    let mut config = serde_json::Map::new();

    if let Some(delay) = route_local_fault_delay_for_rule(fault)
        && let Some(delay_obj) = obj.get("delay").and_then(Value::as_object)
        && let Some(percentage) = istio_fault_percentage(delay_obj)
    {
        config.insert(
            "delay".to_string(),
            serde_json::json!({
                "duration_ms": delay.applied_ms,
                "percentage": percentage,
            }),
        );
    }

    if let Some(abort_obj) = obj.get("abort").and_then(Value::as_object)
        && let Some(percentage) = istio_fault_percentage(abort_obj)
    {
        let mut abort_value = serde_json::Map::new();
        abort_value.insert("percentage".to_string(), serde_json::json!(percentage));

        if let Some(status) = abort_obj.get("httpStatus").and_then(Value::as_u64)
            && (200..=599).contains(&status)
        {
            abort_value.insert("status_code".to_string(), serde_json::json!(status));
        }

        if let Some(grpc) = abort_obj
            .get("grpcStatus")
            .and_then(parse_istio_grpc_status)
        {
            abort_value.insert("grpc_status".to_string(), serde_json::json!(grpc));
        }

        // Per-rule abort requires status_code (the plugin's validator rejects
        // a status-less abort). Skip the abort sub-field if absent so a
        // standalone delay still projects.
        if abort_value.contains_key("status_code") {
            config.insert("abort".to_string(), Value::Object(abort_value));
        }
    }

    if config.is_empty() {
        return None;
    }
    Some(Value::Object(config))
}

#[derive(Clone, Copy)]
pub(crate) struct MeshRouteDispatchDestination<'a> {
    pub backend_host: &'a str,
    pub backend_port: u16,
    pub upstream_id: Option<&'a str>,
    pub requires_node_waypoint_authz: bool,
}

#[derive(Clone, Copy)]
pub(crate) struct MeshRouteDispatchPolicy<'a> {
    pub timeout_ms: Option<u64>,
    pub timeout_disabled: bool,
    pub retry: Option<&'a RetryConfig>,
    pub retry_disabled: bool,
    /// Pre-shaped fault JSON to project onto every emitted dispatch rule.
    /// `None` when the source `http[]` entry has no `fault` block or when
    /// the fault block has nothing the per-rule action can represent
    /// (e.g., abort without `httpStatus`). Cloned per emitted rule via
    /// [`Value::clone`].
    pub fault: Option<&'a Value>,
    /// Pre-shaped `rewrite` JSON (Istio `http[].rewrite`) projected onto every
    /// emitted dispatch rule so a URI / authority rewrite follows the matched
    /// route through route-collapse. `None` when the `http[]` entry has no
    /// `rewrite` block. Cloned per emitted rule via [`Value::clone`].
    pub rewrite: Option<&'a Value>,
    /// Pre-shaped `redirect` JSON (Istio `http[].redirect`) projected onto
    /// every emitted dispatch rule so a redirecting route short-circuits at
    /// dispatch time. `None` when the `http[]` entry has no `redirect` block.
    /// Cloned per emitted rule via [`Value::clone`].
    pub redirect: Option<&'a Value>,
}

/// Translate a VirtualService `http[]` entry's `match[]` blocks into the
/// `mesh_route_dispatch` rules for the route's proxy, returning the rules
/// and whether any in-scope entry is URI-only.
///
/// Each in-scope `match[]` entry becomes one rule. URI predicates are
/// already captured at the proxy level via `listen_path`, so this helper
/// extracts only the non-URI predicates (`method`, `headers`,
/// `queryParams`). If no in-scope match entry has non-URI predicates, no
/// rule is returned for it.
///
/// `listen_path` scopes the in-scope entries to this proxy: a `match[]`
/// entry with a `uri` predicate only contributes to the proxy whose
/// `listen_path` was derived from that same URI. URI-less entries (Istio
/// "any URI with these predicates") apply to every proxy emitted from
/// this `http[]` rule. Without this scoping, a `[{uri:/a}, {uri:/b,
/// headers:...}]` `match[]` would bleed the `/b` header rule into the
/// `/a` proxy, and the second P1 below would also fire.
///
/// The caller forces `reject_unmatched` to `false` when any in-scope entry
/// is URI-only. Istio `match[]` entries are ORed: a URI-only entry is an
/// unconditional catch-all for its listen_path, so requests that miss
/// every other predicate must still be allowed to fall through to the
/// proxy's default backend. With `reject_unmatched: true` and a URI-only
/// sibling silently dropped, plain `/api` traffic on a `[{uri:/api},
/// {uri:/api, headers:...}]` `match[]` would 404. When every in-scope
/// entry carries non-URI predicates, `reject_unmatched: true` is kept so
/// e.g. a GET-only route does not silently serve POST traffic.
///
/// Entries carrying predicates we cannot represent in the rule (a malformed
/// or uncompilable `StringMatch`, a presence-only `queryParams.X: {}`, or
/// fully-unsupported keys like `scheme`, `sourceLabels`, `gateways`) are
/// skipped by the dispatch-rule extractor — they do NOT collapse onto the URI-only
/// catch-all branch. The VirtualService translator emits a separate
/// proxy-scoped `request_termination` artifact for
/// unsupported-only route candidates so later broader routes do not silently
/// serve gated traffic. If unsupported entries collapsed here, a mixed
/// `match[]` with one supported exact rule plus one unsupported regex sibling
/// would disable `reject_unmatched` and silently forward exactly the requests
/// the operator gated. `authority` is supported as a first-class
/// `StringMatch` predicate (exact / prefix / regex), `sourceNamespace`
/// is supported as a first-class exact-string predicate (the request hot
/// path resolves the source workload namespace from `ctx.peer_spiffe_id`),
/// and `ignoreUriCase: true` is also first-class (T1-B.5) for exact/prefix
/// URI matches: the URI's listen_path is widened to a case-insensitive
/// regex and the dispatch rule carries the flag so the plugin re-evaluates
/// with ASCII case folding. Regex URI matches keep their operator-supplied
/// regex semantics; Istio documents `ignoreUriCase` as exact/prefix-only.
pub(crate) fn mesh_route_dispatch_rules_for_proxy(
    http: &Value,
    listen_path: Option<&str>,
    route_destination: MeshRouteDispatchDestination<'_>,
    route_policy: MeshRouteDispatchPolicy<'_>,
) -> (Vec<Value>, bool) {
    // VirtualService `headers.{request,response}.{set,add,remove}` is a
    // per-http[] (not per-match) block. Project it onto each emitted rule so
    // the same transforms fire regardless of which match-branch wins. The
    // mesh_route_dispatch plugin parses and validates these at construction
    // time; we only emit the JSON shape here.
    //
    // Extract transforms BEFORE the match-check early returns so that a
    // matchless http[] entry with header transforms still reaches the
    // `needs_catch_all` block below instead of being silently dropped.
    let route_request_transform = vs_route_header_transform_rules(http, "request");
    let route_response_transform = vs_route_header_transform_rules(http, "response");
    let has_route_actions = !route_request_transform.is_empty()
        || !route_response_transform.is_empty()
        || route_policy.fault.is_some()
        || route_policy.rewrite.is_some()
        || route_policy.redirect.is_some();

    let empty_matches = Vec::new();
    let matches = http
        .get("match")
        .and_then(Value::as_array)
        .unwrap_or(&empty_matches);
    if matches.is_empty() && !has_route_actions {
        return (Vec::new(), false);
    }

    let mut rules = Vec::new();
    let mut has_uri_only_match = matches.is_empty();
    for entry in matches {
        // Scope to this proxy's listen_path. A match entry with a parseable
        // URI applies only to the proxy whose listen_path was built from
        // that URI; entries without a URI (or with an unsupported URI
        // shape, which never produces a proxy) apply to every listen_path
        // derived from this http[] rule and are not filtered out here.
        // `entry_listen_path` widens exact/prefix URI entries to the
        // case-insensitive regex form when `ignoreUriCase: true` is set,
        // matching the listen_path key `match_paths` produced for the proxy
        // (T1-B.5). Collapsed route-order cases may deliberately install a
        // case-sensitive sibling on that widened proxy too, so overlap is
        // accepted in addition to exact listen_path equality.
        let entry_path = istio::entry_listen_path(entry);
        let guard_uri_only_match = entry_path
            .as_deref()
            .zip(listen_path)
            .is_some_and(|(entry_path, listen_path)| entry_path != listen_path);
        if let (Some(entry_path), Some(listen_path)) = (entry_path.as_deref(), listen_path)
            && entry_path != listen_path
            && !istio::listen_paths_overlap_for_route_order(
                &Some(entry_path.to_string()),
                &Some(listen_path.to_string()),
            )
        {
            continue;
        }

        // `ignoreUriCase: true` on a source entry with an exact/prefix URI —
        // we propagate the URI predicate + flag onto the dispatch rule so the
        // plugin can re-evaluate case-folded matching. Istio documents the flag
        // as exact/prefix-only; regex URI entries therefore keep their raw regex
        // semantics and do not receive `ignore_uri_case`.
        let ignore_uri_case = istio::entry_folds_uri_case(entry);

        let mut match_criteria = serde_json::Map::new();
        // Track whether this entry carries any non-URI predicate that we
        // cannot represent in the mesh_route_dispatch rule. Keep this
        // classification in one helper so path materialization and plugin
        // rule emission agree: a URI-less entry that would be skipped here
        // must not create an unguarded catch-all proxy in `match_paths`.
        let had_unsupported_predicate = mesh_route_dispatch_has_unsupported_predicate(entry);

        // Istio `StringMatch` shape: exactly one of `exact` / `prefix` /
        // `regex` should be present on the `method` entry. `exact` emits as
        // the bare-string back-compat form so older binaries (and existing
        // wire snapshots) keep deserializing it as an `Exact` matcher;
        // `prefix` and `regex` emit as the tagged form so the plugin
        // compiles them as the matching predicate type at config-load time.
        // Entries without any of the three supported keys are skipped here
        // — the entry-level `had_unsupported_predicate` flag (computed
        // up-front) ensures such an entry is dropped wholesale below, never
        // partially.
        if let Some(method_obj) = entry.get("method").and_then(Value::as_object) {
            if let Some(exact) = method_obj.get("exact").and_then(Value::as_str) {
                match_criteria.insert("methods".to_string(), serde_json::json!([exact]));
            } else if let Some(prefix) = method_obj.get("prefix").and_then(Value::as_str) {
                match_criteria.insert(
                    "methods".to_string(),
                    serde_json::json!([{"prefix": prefix}]),
                );
            } else if let Some(regex) = method_obj.get("regex").and_then(Value::as_str) {
                match_criteria.insert("methods".to_string(), serde_json::json!([{"regex": regex}]));
            }
        }

        if let Some(headers_obj) = entry.get("headers").and_then(Value::as_object) {
            let mut headers = serde_json::Map::new();
            for (name, value) in headers_obj {
                // Istio `StringMatch` shape: exactly one of `exact` / `prefix`
                // / `regex` should be present on each header entry. `exact`
                // emits as the bare-string back-compat form so older binaries
                // (and existing wire snapshots) keep deserializing it as an
                // `Exact` matcher; `prefix` and `regex` emit as the tagged
                // form so the plugin compiles them as the matching predicate
                // type at config-load time. Entries without any of the three
                // supported keys are skipped here — the entry-level
                // `had_unsupported_predicate` flag (computed up-front)
                // ensures such an entry is dropped wholesale below, never
                // partially.
                if let Some(exact) = value.get("exact").and_then(Value::as_str) {
                    headers.insert(name.to_ascii_lowercase(), Value::String(exact.to_string()));
                } else if let Some(prefix) = value.get("prefix").and_then(Value::as_str) {
                    headers.insert(
                        name.to_ascii_lowercase(),
                        serde_json::json!({ "prefix": prefix }),
                    );
                } else if let Some(regex) = value.get("regex").and_then(Value::as_str) {
                    headers.insert(
                        name.to_ascii_lowercase(),
                        serde_json::json!({ "regex": regex }),
                    );
                }
            }
            if !headers.is_empty() {
                match_criteria.insert("headers".to_string(), Value::Object(headers));
            }
        }

        if let Some(qp_obj) = entry.get("queryParams").and_then(Value::as_object) {
            let mut params = serde_json::Map::new();
            for (name, value) in qp_obj {
                // `exact` keeps the bare-string wire shape; `prefix` / `regex`
                // emit the tagged `StringMatch` form the plugin compiles at load.
                if let Some(exact) = value.get("exact").and_then(Value::as_str) {
                    params.insert(name.to_string(), Value::String(exact.to_string()));
                } else if let Some(prefix) = value.get("prefix").and_then(Value::as_str) {
                    params.insert(name.to_string(), serde_json::json!({ "prefix": prefix }));
                } else if let Some(regex) = value.get("regex").and_then(Value::as_str) {
                    params.insert(name.to_string(), serde_json::json!({ "regex": regex }));
                }
            }
            if !params.is_empty() {
                match_criteria.insert("query_params".to_string(), Value::Object(params));
            }
        }

        // Istio `withoutHeaders`: a negated header predicate. Same operand
        // shapes as `headers`; the presence-only `{}` entry becomes a
        // full-match `.*`, so any present value vetoes the rule and the rule
        // requires the header to be absent.
        if let Some(without_obj) = entry.get("withoutHeaders").and_then(Value::as_object) {
            let mut without = serde_json::Map::new();
            for (name, value) in without_obj {
                let projected = if let Some(exact) = value.get("exact").and_then(Value::as_str) {
                    Value::String(exact.to_string())
                } else if let Some(prefix) = value.get("prefix").and_then(Value::as_str) {
                    serde_json::json!({ "prefix": prefix })
                } else if let Some(regex) = value.get("regex").and_then(Value::as_str) {
                    serde_json::json!({ "regex": regex })
                } else if value.as_object().is_some_and(serde_json::Map::is_empty) {
                    serde_json::json!({ "regex": ".*" })
                } else {
                    continue;
                };
                without.insert(name.to_ascii_lowercase(), projected);
            }
            if !without.is_empty() {
                match_criteria.insert("without_headers".to_string(), Value::Object(without));
            }
        }

        // Istio `port`: the destination port the client addressed.
        if let Some(port) = entry.get("port").and_then(match_port_value) {
            match_criteria.insert("port".to_string(), serde_json::json!(port));
        }

        // Istio `HTTPMatchRequest.sourceNamespace` is an exact-only string
        // predicate (no `prefix`/`regex` arms in the spec) that matches the
        // source workload's Kubernetes namespace. The hot path resolves the
        // namespace from `ctx.peer_spiffe_id` via `SpiffeId::namespace`. A
        // non-string `sourceNamespace` (object, array, bool, etc.) does not
        // match the Istio CRD shape, and empty / whitespace-only strings
        // would be rejected by the plugin's `normalize_source_namespace` at
        // config-load time; both shapes are surfaced by
        // `mesh_route_dispatch_has_unsupported_predicate`, so the entry-level
        // `had_unsupported_predicate` flag catches them below and the entry
        // is dropped wholesale via `request_termination` rather than
        // partially extracted or silently dropped at plugin-cache rebuild.
        if let Some(source_namespace) = entry.get("sourceNamespace").and_then(Value::as_str) {
            match_criteria.insert(
                "source_namespace".to_string(),
                Value::String(source_namespace.to_string()),
            );
        }

        // Istio `HTTPMatchRequest.authority` is a single `StringMatch`
        // predicate per rule (exactly one of `exact` / `prefix` / `regex`).
        // `exact` emits as the bare-string back-compat form so older
        // binaries (and existing wire snapshots) keep deserializing it as
        // an `Exact` matcher; `prefix` and `regex` emit as the tagged form
        // so the plugin compiles them as the matching predicate type at
        // config-load time. An entry whose `authority` is missing any of
        // the three supported keys is treated as unsupported via the
        // entry-level `had_unsupported_predicate` flag and dropped wholesale
        // below — never partially extracted.
        if let Some(authority_obj) = entry.get("authority").and_then(Value::as_object) {
            if let Some(exact) = authority_obj.get("exact").and_then(Value::as_str) {
                match_criteria.insert("authority".to_string(), Value::String(exact.to_string()));
            } else if let Some(prefix) = authority_obj.get("prefix").and_then(Value::as_str) {
                match_criteria.insert(
                    "authority".to_string(),
                    serde_json::json!({ "prefix": prefix }),
                );
            } else if let Some(regex) = authority_obj.get("regex").and_then(Value::as_str) {
                match_criteria.insert(
                    "authority".to_string(),
                    serde_json::json!({ "regex": regex }),
                );
            }
        }

        // T1-B.5: project the URI predicate onto the dispatch rule when
        // `ignoreUriCase: true`. The widened (case-insensitive) listen_path
        // already routes both casings to this proxy; carrying the original
        // URI predicate + the case-fold flag here keeps the operator's
        // match precision intact for collapse cases (multiple URIs on one
        // proxy) and for admin-API observability of the resolved rule.
        // When `ignoreUriCase` is false or absent, the dispatch rule does
        // NOT carry the URI — the proxy's `listen_path` already enforces
        // it case-sensitively, and adding a redundant URI predicate would
        // both pay a per-request hash + compare and cloud the operator
        // view of the resolved rule (legacy wire shape: URI absent).
        if ignore_uri_case && let Some(uri_obj) = entry.get("uri").and_then(Value::as_object) {
            let mut uri_value = serde_json::Map::new();
            if let Some(exact) = uri_obj.get("exact").and_then(Value::as_str) {
                uri_value.insert("exact".to_string(), Value::String(exact.to_string()));
            } else if let Some(prefix) = uri_obj.get("prefix").and_then(Value::as_str) {
                uri_value.insert("prefix".to_string(), Value::String(prefix.to_string()));
            }
            if !uri_value.is_empty() {
                match_criteria.insert("uri".to_string(), Value::Object(uri_value));
                match_criteria.insert("ignore_uri_case".to_string(), Value::Bool(true));
            }
        }

        if had_unsupported_predicate {
            // Entry has predicates we can't represent. Emitting a partial
            // rule would widen traffic; classifying as URI-only would
            // disable reject_unmatched and forward gated traffic. Skip the
            // entry — with reject_unmatched: true, unmatched requests get
            // a 404, which is the fail-closed VirtualService semantic.
            continue;
        }

        if guard_uri_only_match
            && !match_criteria.contains_key("uri")
            && let Some(entry_path) = entry_path.as_deref()
        {
            let Some(uri_match) = uri_match_for_listen_path(entry_path) else {
                continue;
            };
            match_criteria.insert("uri".to_string(), uri_match);
        }

        if match_criteria.is_empty() {
            // In-scope entry with no non-URI predicate keys at all normally
            // means its URI already matched at proxy level, so this is an
            // unconditional catch-all branch for `listen_path`. Same-shape
            // collapse guards were inserted above before this check, so an
            // empty match here is a genuine URI-only catch-all.
            has_uri_only_match = true;
            continue;
        }

        let mut rule = serde_json::Map::new();
        rule.insert("match".to_string(), Value::Object(match_criteria));
        // A redirect-only route carries no backend (`backend_host` empty,
        // `upstream_id` none). Omit the destination so the plugin accepts the
        // redirect rule; every other rule carries the route's destination.
        if let Some(destination) = route_dispatch_destination_value(&route_destination) {
            rule.insert("destination".to_string(), Value::Object(destination));
        }
        if let Some(timeout_ms) = route_policy.timeout_ms {
            rule.insert("timeout_ms".to_string(), serde_json::json!(timeout_ms));
        } else if route_policy.timeout_disabled {
            rule.insert("timeout_disabled".to_string(), Value::Bool(true));
        }
        if let Some(retry) = route_policy.retry {
            rule.insert(
                "retry".to_string(),
                serde_json::to_value(retry).expect("RetryConfig serializes"),
            );
        } else if route_policy.retry_disabled {
            rule.insert("retry_disabled".to_string(), Value::Bool(true));
        }
        if !route_request_transform.is_empty() {
            rule.insert(
                "request_transform".to_string(),
                Value::Array(route_request_transform.clone()),
            );
        }
        if !route_response_transform.is_empty() {
            rule.insert(
                "response_transform".to_string(),
                Value::Array(route_response_transform.clone()),
            );
        }
        if let Some(fault) = route_policy.fault {
            rule.insert("fault".to_string(), fault.clone());
        }
        if let Some(rewrite) = route_policy.rewrite {
            rule.insert(
                "rewrite".to_string(),
                rewrite_value_with_match_prefix(rewrite, entry.get("uri")),
            );
        }
        if let Some(redirect) = route_policy.redirect {
            rule.insert("redirect".to_string(), redirect.clone());
        }
        rules.push(Value::Object(rule));
    }

    // URI-only catch-all carrying the http[]-level transforms. Without this,
    // a VirtualService whose `match` is purely URI-based (e.g. only
    // `{uri: {prefix: "/v1"}}`) would generate no `mesh_route_dispatch` rule
    // at all and the per-rule transform channel would have no carrier — the
    // header `set` / `add` / `remove` directives would be silently dropped.
    // The rule is emitted LAST so explicit-predicate rules (from this http[]
    // or stashed siblings) get first-match-wins evaluation; the empty match
    // is a "default" that catches every other request on this proxy. Per-rule
    // policy (timeout / retry) and destination are carried so the catch-all
    // behaves like the regular path. `route_destination` and `route_policy`
    // already describe the proxy's default backend, so the catch-all is a
    // semantic no-op for routing — its sole purpose is to publish the
    // transform Arcs onto `RequestContext`.
    let needs_catch_all = has_uri_only_match
        && (!route_request_transform.is_empty()
            || !route_response_transform.is_empty()
            || route_policy.fault.is_some()
            || route_policy.rewrite.is_some()
            || route_policy.redirect.is_some());
    if needs_catch_all {
        let mut rule = serde_json::Map::new();
        rule.insert("match".to_string(), Value::Object(serde_json::Map::new()));
        if let Some(destination) = route_dispatch_destination_value(&route_destination) {
            rule.insert("destination".to_string(), Value::Object(destination));
        }
        if let Some(timeout_ms) = route_policy.timeout_ms {
            rule.insert("timeout_ms".to_string(), serde_json::json!(timeout_ms));
        } else if route_policy.timeout_disabled {
            rule.insert("timeout_disabled".to_string(), Value::Bool(true));
        }
        if let Some(retry) = route_policy.retry {
            rule.insert(
                "retry".to_string(),
                serde_json::to_value(retry).expect("RetryConfig serializes"),
            );
        } else if route_policy.retry_disabled {
            rule.insert("retry_disabled".to_string(), Value::Bool(true));
        }
        if !route_request_transform.is_empty() {
            rule.insert(
                "request_transform".to_string(),
                Value::Array(route_request_transform),
            );
        }
        if !route_response_transform.is_empty() {
            rule.insert(
                "response_transform".to_string(),
                Value::Array(route_response_transform),
            );
        }
        if let Some(fault) = route_policy.fault {
            rule.insert("fault".to_string(), fault.clone());
        }
        if let Some(rewrite) = route_policy.rewrite {
            // The catch-all rule matches the proxy's whole `listen_path`. When
            // that listen_path is a literal prefix, Istio prefix-rewrite
            // semantics strip exactly that prefix; otherwise (exact / regex /
            // root) the whole path is replaced.
            rule.insert(
                "rewrite".to_string(),
                rewrite_value_with_match_prefix_from_listen_path(rewrite, listen_path),
            );
        }
        if let Some(redirect) = route_policy.redirect {
            rule.insert("redirect".to_string(), redirect.clone());
        }
        rules.push(Value::Object(rule));
    }

    (rules, has_uri_only_match)
}

/// Clone a `rewrite` template JSON and fill in `match_prefix` from the source
/// match entry's `uri.prefix`. Istio prefix-rewrite replaces only the matched
/// prefix; exact / regex / URI-less matches replace the whole path, so
/// `match_prefix` is omitted (the plugin replaces the full path).
fn rewrite_value_with_match_prefix(rewrite: &Value, uri_match: Option<&Value>) -> Value {
    let prefix = uri_match
        .and_then(Value::as_object)
        .and_then(|uri| uri.get("prefix"))
        .and_then(Value::as_str);
    rewrite_value_with_optional_prefix(rewrite, prefix)
}

/// Catch-all variant: derive the prefix from the proxy `listen_path`. Ferrum's
/// listen_path encoding uses `~` for regex and `=` for exact; a bare value is a
/// literal prefix. Only the literal-prefix form yields a `match_prefix`.
fn rewrite_value_with_match_prefix_from_listen_path(
    rewrite: &Value,
    listen_path: Option<&str>,
) -> Value {
    let prefix = listen_path
        .filter(|lp| !lp.starts_with('~') && !lp.starts_with('=') && !lp.is_empty() && *lp != "/");
    rewrite_value_with_optional_prefix(rewrite, prefix)
}

/// Build the `destination` JSON for a dispatch rule from the route's resolved
/// backend. Returns `None` for a redirect-only route (no upstream and an empty
/// backend host) so the emitted rule omits the destination — the plugin
/// accepts a destination-less rule only when it carries a redirect.
fn route_dispatch_destination_value(
    route_destination: &MeshRouteDispatchDestination<'_>,
) -> Option<serde_json::Map<String, Value>> {
    let mut destination = serde_json::Map::new();
    if let Some(uid) = route_destination.upstream_id {
        destination.insert("upstream_id".to_string(), Value::String(uid.to_string()));
    } else if !route_destination.backend_host.is_empty() {
        destination.insert(
            "backend_host".to_string(),
            Value::String(route_destination.backend_host.to_string()),
        );
        destination.insert(
            "backend_port".to_string(),
            serde_json::json!(route_destination.backend_port),
        );
    } else {
        return None;
    }
    if route_destination.requires_node_waypoint_authz {
        destination.insert(
            "requires_node_waypoint_authz".to_string(),
            Value::Bool(true),
        );
    }
    Some(destination)
}

fn rewrite_value_with_optional_prefix(rewrite: &Value, prefix: Option<&str>) -> Value {
    let mut value = rewrite.clone();
    if let (Some(prefix), Some(obj)) = (prefix, value.as_object_mut()) {
        obj.insert(
            "match_prefix".to_string(),
            Value::String(prefix.to_string()),
        );
    }
    value
}

fn uri_match_for_listen_path(listen_path: &str) -> Option<Value> {
    if let Some(path) = listen_path.strip_prefix('=') {
        return Some(serde_json::json!({ "exact": path }));
    }
    if listen_path.starts_with('~') {
        return None;
    }
    Some(serde_json::json!({ "prefix": listen_path }))
}

/// Extract `headers.{direction}.{set,add,remove}` from a VirtualService
/// `http[]` entry into the canonical transformer rule JSON shape (the same
/// shape the `request_transformer` / `response_transformer` plugins accept).
/// `direction` is `"request"` or `"response"`.
pub(crate) fn vs_route_header_transform_rules(http: &Value, direction: &str) -> Vec<Value> {
    let mut rules = Vec::new();
    // Per-destination `http[].route[].headers` (issue #4304). Istio applies it
    // to the selected destination, which Ferrum's per-route dispatch rule can
    // reproduce EXACTLY when the route has a single destination. A weighted
    // split materializes one upstream with weighted targets, so there is no
    // per-destination rule to hang the transform on — that shape is reported as
    // a deferred field (`virtual_service_deferred_fields`) instead of being
    // applied to the wrong share of traffic. Envoy applies weighted-cluster
    // mutations BEFORE enclosing route mutations, so route-level `set` wins.
    if let Some(destinations) = http.get("route").and_then(Value::as_array)
        && destinations.len() == 1
    {
        rules.extend(header_block_transform_rules(
            destinations[0].get("headers"),
            direction,
        ));
    }
    rules.extend(header_block_transform_rules(http.get("headers"), direction));
    rules
}

/// Convert one Istio `headers.{direction}.{set,add,remove}` block into the
/// canonical transformer rule JSON shape.
fn header_block_transform_rules(headers: Option<&Value>, direction: &str) -> Vec<Value> {
    let Some(headers) = headers
        .and_then(Value::as_object)
        .and_then(|h| h.get(direction))
        .and_then(Value::as_object)
    else {
        return Vec::new();
    };
    let set = headers.get("set").and_then(Value::as_object);
    // `Host` / `:authority` request `set` is projected onto the dispatch
    // rule's typed authority rewrite instead of the generic transformer. It
    // must never also appear here as an ordinary header mutation.
    let request_set_without_authority = if direction == "request" {
        set.map(|entries| {
            entries
                .iter()
                .filter(|(name, _)| !is_vs_authority_header(name))
                .map(|(name, value)| (name.clone(), value.clone()))
                .collect::<serde_json::Map<_, _>>()
        })
    } else {
        None
    };
    let set = if direction == "request" {
        request_set_without_authority.as_ref()
    } else {
        set
    };
    let add = headers.get("add").and_then(Value::as_object);

    // Warn (don't silently drop) when set/add contain non-string values.
    // Istio's CRD typing requires string values, but a hand-rolled
    // VirtualService JSON like `{"X-Count": 42}` will deserialize into a
    // serde_json::Number that the route-header parser cannot use. Surface
    // the loss instead of silently applying less than what the operator
    // wrote (CLAUDE.md "no silent behavior changes").
    if let Some(set_map) = set {
        for (key, value) in set_map {
            if !value.is_string() {
                tracing::warn!(
                    direction = direction,
                    header = %sanitize_startup_cause(format!("{:?}", key.to_string()), &[]),
                    value_kind = json_value_kind(value),
                    "VirtualService headers.{}.set entry has non-string value; entry will be dropped",
                    direction,
                );
            }
        }
    }
    if let Some(add_map) = add {
        for (key, value) in add_map {
            if !value.is_string() {
                tracing::warn!(
                    direction = direction,
                    header = %sanitize_startup_cause(format!("{:?}", key.to_string()), &[]),
                    value_kind = json_value_kind(value),
                    "VirtualService headers.{}.add entry has non-string value; entry will be dropped",
                    direction,
                );
            }
        }
    }

    let remove = headers.get("remove").and_then(Value::as_array).map(|arr| {
        let mut names = Vec::with_capacity(arr.len());
        for entry in arr {
            match entry.as_str() {
                Some(name) => names.push(name.to_string()),
                None => {
                    tracing::warn!(
                        direction = direction,
                        value_kind = json_value_kind(entry),
                        "VirtualService headers.{}.remove entry is not a string; entry will be dropped",
                        direction,
                    );
                }
            }
        }
        names
    });
    crate::plugins::utils::route_header_transform::route_header_transform_rules_to_json(
        set,
        add,
        remove.as_deref(),
    )
}

pub(crate) fn is_vs_authority_header(name: &str) -> bool {
    name.eq_ignore_ascii_case("host") || name.eq_ignore_ascii_case(":authority")
}

fn json_value_kind(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

/// One route object's `mesh_route_dispatch` contribution on a materialized
/// Gateway API route proxy.
#[derive(Debug, Default, Clone)]
pub(crate) struct DispatchProxyContribution {
    /// Serialized JSON byte length of each published dispatch rule this route
    /// contributed (with translator-internal `_ferrum_*` keys omitted).
    pub(crate) rule_json_bytes: Vec<usize>,
    /// Whether this route contributed a path-only default route, which keeps
    /// `reject_unmatched: false` on the proxy's dispatch plugin.
    pub(crate) has_default: bool,
    /// The backend scheme the proxy would take if this route were the first one
    /// translated into it.
    pub(crate) backend_scheme: Option<BackendScheme>,
    /// The first error a data plane would refuse the proxy of a merged claim
    /// for, had the claim not merged. Never set for a claim that kept its own
    /// proxy, which is judged directly.
    pub(crate) field_error: Option<String>,
}

struct JsonByteCounter(usize);

impl std::io::Write for JsonByteCounter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 = self.0.saturating_add(buf.len());
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

struct PublishedDispatchRule<'a>(&'a Value);

impl serde::Serialize for PublishedDispatchRule<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        match self.0 {
            Value::Object(map) => {
                use serde::ser::SerializeMap;
                let visible_len = map
                    .keys()
                    .filter(|key| !key.starts_with("_ferrum_"))
                    .count();
                let mut state = serializer.serialize_map(Some(visible_len))?;
                for (key, value) in map {
                    if !key.starts_with("_ferrum_") {
                        state.serialize_entry(key, value)?;
                    }
                }
                state.end()
            }
            other => other.serialize(serializer),
        }
    }
}

/// Serialized JSON byte length of one published `mesh_route_dispatch` rule
/// after stripping translator-internal `_ferrum_*` ordering keys.
pub(crate) fn published_dispatch_rule_json_bytes(rule: &Value) -> usize {
    let mut counter = JsonByteCounter(0);
    let _ = serde_json::to_writer(&mut counter, &PublishedDispatchRule(rule));
    counter.0
}

/// Compact JSON byte length of an empty `mesh_route_dispatch` config object
/// (`{"reject_unmatched":true,"rules":[]}` = 36, `false` = 37).
pub(crate) fn mesh_route_dispatch_envelope_bytes(reject_unmatched: bool) -> usize {
    if reject_unmatched { 36 } else { 37 }
}

/// Exact compact JSON byte length of a published `mesh_route_dispatch`
/// plugin `config` (after stripping `_ferrum_*` keys), matching what
/// `PluginConfig::validate_fields` measures against `MAX_PLUGIN_CONFIG_SIZE`.
pub(crate) fn mesh_route_dispatch_published_config_bytes(
    rules: &[Value],
    reject_unmatched: bool,
) -> usize {
    let rule_bytes: usize = rules.iter().map(published_dispatch_rule_json_bytes).sum();
    mesh_route_dispatch_envelope_bytes(reject_unmatched)
        .saturating_add(rule_bytes)
        .saturating_add(rules.len().saturating_sub(1))
}

/// Data-plane listen-path admission errors for a route proxy whose
/// `allow_path_parameters` matches [`proxy_for_route`].
///
/// Shared by the Gateway API and Istio VirtualService translators so both
/// refuse an inadmissible listen path at translation time before emitting any
/// proxy.
pub(crate) fn route_listen_path_admission_errors(listen_path: &str) -> Vec<String> {
    let mut reasons = crate::config::types::listen_path_field_errors(
        listen_path,
        crate::config::types::listen_path_requires_path_parameters(listen_path),
    );
    if let Some(reason) = crate::config::types::regex_listen_path_error(listen_path) {
        reasons.push(reason.to_string());
    }
    reasons
}

pub(crate) fn mesh_route_dispatch_plugin_from_rules(
    proxy_id: &str,
    namespace: &str,
    rules: Vec<Value>,
    reject_unmatched: bool,
) -> Option<PluginConfig> {
    if rules.is_empty() {
        return None;
    }
    let now = UtcTimestamp::now();
    Some(PluginConfig {
        labels: Default::default(),
        id: format!("istio-vs-mrd-{proxy_id}"),
        plugin_name: "mesh_route_dispatch".to_string(),
        namespace: namespace.to_string(),
        // `reject_unmatched: true` enforces VirtualService match semantics:
        // a route whose `match[]` specifies `method`/`headers`/`queryParams`
        // must not serve requests that miss those predicates via the proxy's
        // default backend. Without this, e.g., a GET-only route would
        // silently forward POST traffic to the same upstream.
        //
        // It flips to `false` when any in-scope entry is URI-only -- that
        // entry is an unconditional ORed match for this listen_path, so
        // unmatched requests must fall through to the default backend
        // rather than 404. See the function docstring for the full
        // rationale and the regression scenarios this guards against.
        config: serde_json::json!({
            "rules": rules,
            "reject_unmatched": reject_unmatched,
        }),
        scope: PluginScope::Proxy,
        proxy_id: Some(proxy_id.to_string()),
        enabled: true,
        priority_override: None,
        trigger: None,
        api_spec_id: None,
        created_at: now,
        updated_at: now,
    })
}

/// Returns `true` if the `method` value object is a `StringMatch` that
/// `mesh_route_dispatch` compiles. Method support tracks Istio: `exact`,
/// `prefix`, `regex`. A literal operand must be an HTTP method token, because
/// the plugin refuses any other value at construction.
fn method_value_has_supported_predicate(value: &Value) -> bool {
    string_match_operand_is_compilable(value, false)
        && ["exact", "prefix"].iter().all(|operator| {
            value
                .get(operator)
                .and_then(Value::as_str)
                .is_none_or(crate::plugins::mesh_route_dispatch::is_method_token)
        })
}

/// Returns `true` if the header value object is a `StringMatch` that
/// `mesh_route_dispatch` compiles. Header support tracks Istio: `exact`,
/// `prefix`, `regex`, with a non-empty `prefix` / `regex` operand.
fn header_value_has_supported_predicate(value: &Value) -> bool {
    string_match_operand_is_compilable(value, false)
}

/// Returns `true` if the `authority` value object carries one of the
/// predicate operators that `mesh_route_dispatch` supports today. Authority
/// `StringMatch` support tracks Istio: `exact`, `prefix`, `regex`. The Istio
/// CRD models `authority` as exactly one predicate per rule (NOT a list),
/// so this mirrors the single-field shape rather than the headers / query
/// params collection shape.
///
/// Unlike a header value, an empty `exact` operand is refused: no request
/// carries an empty authority, and the plugin refuses it at construction.
fn authority_value_has_supported_predicate(value: &Value) -> bool {
    string_match_operand_is_compilable(value, false)
        && value.get("exact").and_then(Value::as_str) != Some("")
}

/// Query-param `StringMatch` supports `exact`, `prefix`, and `regex`, matched
/// against the decoded backend-bound value. `prefix` / `regex` operands must be
/// non-empty and a regex must compile under the plugin's full-match anchors, so
/// a shape the plugin would refuse at construction fails closed here (scoped to
/// this route) instead of rejecting the whole plugin chain. A presence-only
/// `{}` entry stays unsupported.
fn query_param_value_has_supported_predicate(value: &Value) -> bool {
    string_match_operand_is_compilable(value, false)
}

/// `withoutHeaders` entry support: the same `exact` / `prefix` / `regex`
/// operands as `headers` (full-match regex), plus Istio's presence-only `{}`
/// entry, which the translator projects as `{"regex": ".*"}` so the rule
/// requires the header to be absent.
fn without_header_value_has_supported_predicate(value: &Value) -> bool {
    string_match_operand_is_compilable(value, true)
}

/// Whether `value` is a single-operator `StringMatch` the dispatch plugin
/// compiles: `exact` (any string), or a non-empty `prefix` / `regex` whose
/// regex compiles with the plugin's `\A(?:…)\z` anchoring. `allow_presence`
/// also admits the empty `{}` object.
fn string_match_operand_is_compilable(value: &Value, allow_presence: bool) -> bool {
    let Some(obj) = value.as_object() else {
        return false;
    };
    if obj.is_empty() {
        return allow_presence;
    }
    if obj.len() != 1 {
        return false;
    }
    let Some((key, operand)) = obj.iter().next() else {
        return false;
    };
    let Some(operand) = operand.as_str() else {
        return false;
    };
    match key.as_str() {
        "exact" => true,
        "prefix" => !operand.is_empty(),
        "regex" => {
            !operand.is_empty()
                && crate::plugins::mesh_route_dispatch::check_full_match_regex(operand).is_ok()
        }
        _ => false,
    }
}

/// `headers` and `withoutHeaders` names must be RFC 9110 tokens that stay
/// distinct after ASCII lowercasing; the plugin refuses anything else at
/// construction.
fn header_match_names_are_supported(headers: &serde_json::Map<String, Value>) -> bool {
    let mut seen = HashSet::with_capacity(headers.len());
    headers.keys().all(|name| {
        http::header::HeaderName::from_bytes(name.as_bytes()).is_ok()
            && seen.insert(name.to_ascii_lowercase())
    })
}

/// Istio `HTTPMatchRequest.port`: an integer destination port in `1..=65535`.
fn match_port_value(value: &Value) -> Option<u16> {
    value
        .as_u64()
        .and_then(|port| u16::try_from(port).ok())
        .filter(|port| *port != 0)
}

fn string_match_has_exactly_one_supported_operator(value: &Value, allowed: &[&str]) -> bool {
    let Some(obj) = value.as_object() else {
        return false;
    };
    if obj.len() != 1 {
        return false;
    }
    let Some((key, value)) = obj.iter().next() else {
        return false;
    };
    allowed.contains(&key.as_str()) && value.as_str().is_some()
}

pub(crate) fn mesh_route_dispatch_has_supported_non_uri_predicate(entry: &Value) -> bool {
    if let Some(method) = entry.get("method")
        && method_value_has_supported_predicate(method)
    {
        return true;
    }
    if let Some(headers) = entry.get("headers").and_then(Value::as_object)
        && headers.values().any(header_value_has_supported_predicate)
    {
        return true;
    }
    if let Some(qp) = entry.get("queryParams").and_then(Value::as_object)
        && qp.values().any(query_param_value_has_supported_predicate)
    {
        return true;
    }
    if let Some(without) = entry.get("withoutHeaders").and_then(Value::as_object)
        && without
            .values()
            .any(without_header_value_has_supported_predicate)
    {
        return true;
    }
    if entry.get("port").and_then(match_port_value).is_some() {
        return true;
    }
    // `sourceNamespace` is a string-typed exact predicate in the Istio CRD;
    // when it's a non-empty, non-whitespace string we can carry it through to
    // the plugin. Empty / whitespace-only strings and non-string shapes fall
    // through to `mesh_route_dispatch_has_unsupported_predicate` and fail
    // closed via `request_termination`. Without that guard, the plugin's
    // construction-time validation in `normalize_source_namespace` would
    // reject the whole rule and the plugin would be silently dropped at
    // cache rebuild, defeating `reject_unmatched: true` and letting traffic
    // the operator intended to gate flow to the default backend.
    if entry
        .get("sourceNamespace")
        .and_then(Value::as_str)
        .is_some_and(|ns| !ns.is_empty() && !ns.chars().all(char::is_whitespace))
    {
        return true;
    }
    if let Some(authority) = entry.get("authority")
        && authority_value_has_supported_predicate(authority)
    {
        return true;
    }
    false
}

pub(crate) fn mesh_route_dispatch_has_unsupported_predicate(entry: &Value) -> bool {
    if let Some(ignore_uri_case) = entry.get("ignoreUriCase")
        && ignore_uri_case.as_bool().is_none()
    {
        // T1-B.5: `ignoreUriCase: true` is now first-class (handled by the
        // `mesh_route_dispatch` plugin via `match.uri` + `ignore_uri_case`).
        // A non-bool value (e.g. a typo `ignoreUriCase: "true"`) is still
        // an operator misconfiguration we fail closed on — the K8s CRD
        // schema would reject a non-bool, but defensive coding catches
        // unvalidated inputs from native MeshSubscribe.
        return true;
    }

    // Method `StringMatch` supports `exact` / `prefix` / `regex`. Any other
    // shape (missing op, unknown op, non-string value, non-object method
    // entry), a literal that is not a method token, or a pattern that does not
    // compile is treated as an unsupported predicate so the route falls closed
    // via `request_termination` rather than silently widening traffic.
    if let Some(method) = entry.get("method")
        && !method_value_has_supported_predicate(method)
    {
        return true;
    }

    if let Some(headers) = entry.get("headers") {
        let Some(headers) = headers.as_object() else {
            return true;
        };
        // Header `StringMatch` supports `exact` / `prefix` / `regex`. Any
        // other shape (missing op, unknown op, non-string value), an operand
        // the plugin cannot compile, or a name that is not a distinct header
        // name is treated as an unsupported predicate so the route falls
        // closed via `request_termination` rather than silently widening
        // traffic.
        if !header_match_names_are_supported(headers)
            || headers
                .values()
                .any(|v| !header_value_has_supported_predicate(v))
        {
            return true;
        }
    }

    if let Some(qp) = entry.get("queryParams") {
        let Some(qp) = qp.as_object() else {
            return true;
        };
        if qp
            .values()
            .any(|v| !query_param_value_has_supported_predicate(v))
        {
            return true;
        }
    }

    // `sourceNamespace` is exact-only per the Istio CRD (a bare string). Any
    // other JSON shape (object with operator keys, array, bool, number) is
    // outside the CRD contract and treated as unsupported so the route falls
    // closed via `request_termination` rather than silently widening. The
    // same fail-closed treatment applies to empty / whitespace-only strings:
    // the plugin's construction-time validation in `normalize_source_namespace`
    // rejects those, and without classifying them as unsupported here the
    // plugin would be silently dropped at cache rebuild and `reject_unmatched`
    // would no longer fire.
    if let Some(source_ns) = entry.get("sourceNamespace") {
        match source_ns.as_str() {
            Some(ns) if !ns.is_empty() && !ns.chars().all(char::is_whitespace) => {}
            _ => return true,
        }
    }

    // Authority `StringMatch` supports `exact` / `prefix` / `regex`. Any other
    // shape (non-object, missing every supported op, unknown op only) is
    // treated as an unsupported predicate so the route falls closed via
    // `request_termination` rather than silently widening traffic.
    if let Some(authority) = entry.get("authority") {
        if !authority.is_object() {
            return true;
        }
        if !authority_value_has_supported_predicate(authority) {
            return true;
        }
    }

    // `withoutHeaders` is a negated header predicate (first-class
    // `match.without_headers`). Every entry must be a supported operand under
    // a valid, case-distinct header name, or the whole entry fails closed.
    if let Some(without) = entry.get("withoutHeaders") {
        let Some(without) = without.as_object() else {
            return true;
        };
        if without.is_empty()
            || !header_match_names_are_supported(without)
            || without
                .values()
                .any(|v| !without_header_value_has_supported_predicate(v))
        {
            return true;
        }
    }

    // `port` is the addressed destination port (first-class `match.port`);
    // anything but an integer in 1..=65535 fails closed.
    if let Some(port) = entry.get("port")
        && match_port_value(port).is_none()
    {
        return true;
    }

    entry.as_object().is_some_and(|obj| {
        obj.keys()
            .any(|key| matches!(key.as_str(), "scheme" | "sourceLabels" | "gateways"))
    })
}

pub(crate) fn mesh_route_dispatch_can_emit_rule(entry: &Value) -> bool {
    mesh_route_dispatch_has_supported_non_uri_predicate(entry)
        && !mesh_route_dispatch_has_unsupported_predicate(entry)
}

/// The largest whole-second value an Istio duration can project to.
///
/// `parse_istio_duration_ms` saturates at `u64::MAX` milliseconds. The
/// translator rounds that up to seconds (`parse_istio_duration_secs` in
/// `istio.rs`), for example for a VirtualService `corsPolicy.maxAge`. Mesh
/// slice decode refuses a carried value above it (issue #7440). A change to
/// the parser's saturation point must update this constant; the istio.rs test
/// `istio_duration_secs_max_is_the_largest_projected_value` pins the two
/// together.
pub(crate) const ISTIO_DURATION_SECS_MAX: u64 = u64::MAX.div_ceil(1000);

/// Parse an Istio duration string to milliseconds. Supports the same suffix
/// set as Go's `time.ParseDuration` (`ns`, `us`, `ms`, `s`, `m`, `h`); Istio's
/// CRDs expose this format via `google.protobuf.Duration`'s string form
/// (e.g., `"5s"`, `"500ms"`, `"30m"`, `"1.5h"`). Positive sub-millisecond
/// inputs round up to 1 ms so duration-based policy fields do not disappear.
pub(crate) fn parse_istio_duration_ms(duration: &str) -> Option<u64> {
    let trimmed = duration.trim();
    // 2-char suffixes first so they aren't shadowed by the trailing `s` or `m`.
    if let Some(s) = trimmed.strip_suffix("ms") {
        return duration_component_ms(s, 1.0);
    }
    if let Some(s) = trimmed.strip_suffix("us") {
        return duration_component_ms(s, 0.001);
    }
    if let Some(s) = trimmed.strip_suffix("ns") {
        return duration_component_ms(s, 0.000_001);
    }
    if let Some(s) = trimmed.strip_suffix('s') {
        return duration_component_ms(s, 1000.0);
    }
    if let Some(s) = trimmed.strip_suffix('m') {
        return duration_component_ms(s, 60_000.0);
    }
    if let Some(s) = trimmed.strip_suffix('h') {
        return duration_component_ms(s, 3_600_000.0);
    }
    None
}

fn duration_component_ms(raw: &str, multiplier: f64) -> Option<u64> {
    let value: f64 = raw.trim().parse().ok()?;
    if !value.is_finite() || value < 0.0 {
        return None;
    }
    let ms = value * multiplier;
    if !ms.is_finite() || ms > u64::MAX as f64 {
        return None;
    }
    if ms > 0.0 && ms < 1.0 {
        Some(1)
    } else {
        Some(ms as u64)
    }
}

/// Extract an Istio fault percentage in the range (0.0, 100.0]. Accepts both
/// the nested `percentage.value` (Istio's `Percent` message) and the legacy
/// `percent` integer field. Returns `None` for omitted, zero, or out-of-range
/// values so the caller can skip emitting a sub-field that the
/// `fault_injection` plugin would reject (`parse_percentage` rejects 0.0 and
/// anything outside 0–100 inclusive).
fn istio_fault_percentage(obj: &serde_json::Map<String, Value>) -> Option<f64> {
    let raw = obj
        .get("percentage")
        .and_then(|p| p.get("value"))
        .and_then(Value::as_f64)
        .or_else(|| obj.get("percent").and_then(Value::as_f64));
    let pct = raw.unwrap_or(100.0);
    if pct.is_finite() && pct > 0.0 && pct <= 100.0 {
        Some(pct)
    } else {
        None
    }
}

/// Translate Istio's `grpcStatus` field (per
/// <https://github.com/grpc/grpc/blob/master/doc/statuscodes.md>) into the
/// numeric `0..=16` form expected by the `fault_injection` plugin. Accepts the
/// canonical string name (`"UNAVAILABLE"`), the same name with hyphens, or a
/// numeric literal. Returns `None` for unknown / out-of-range input rather
/// than emitting a plugin config the plugin constructor would reject.
fn parse_istio_grpc_status(value: &Value) -> Option<u32> {
    if let Some(code) = value.as_u64() {
        return u32::try_from(code).ok().filter(|c| *c <= 16);
    }
    let raw = value.as_str()?.trim();
    if let Ok(code) = raw.parse::<u32>() {
        return if code <= 16 { Some(code) } else { None };
    }
    let normalized = raw.replace('-', "_").to_ascii_uppercase();
    match normalized.as_str() {
        "OK" => Some(0),
        "CANCELLED" | "CANCELED" => Some(1),
        "UNKNOWN" => Some(2),
        "INVALID_ARGUMENT" => Some(3),
        "DEADLINE_EXCEEDED" => Some(4),
        "NOT_FOUND" => Some(5),
        "ALREADY_EXISTS" => Some(6),
        "PERMISSION_DENIED" => Some(7),
        "RESOURCE_EXHAUSTED" => Some(8),
        "FAILED_PRECONDITION" => Some(9),
        "ABORTED" => Some(10),
        "OUT_OF_RANGE" => Some(11),
        "UNIMPLEMENTED" => Some(12),
        "INTERNAL" => Some(13),
        "UNAVAILABLE" => Some(14),
        "DATA_LOSS" => Some(15),
        "UNAUTHENTICATED" => Some(16),
        _ => None,
    }
}

pub(crate) struct RouteBackend {
    pub host: String,
    pub port: u16,
    pub weight: u32,
    pub service_namespace: Option<String>,
    pub service_name: Option<String>,
    pub service_port: Option<u16>,
}

pub(crate) fn route_backends_require_node_waypoint_authz(backends: &[RouteBackend]) -> bool {
    backends.iter().any(|backend| {
        backend.service_namespace.is_some()
            && backend.service_name.is_some()
            && backend.service_port.is_some()
    })
}

pub(crate) fn upstream_for_route(
    id: String,
    namespace: String,
    backends: Vec<RouteBackend>,
) -> Upstream {
    upstream_for_route_with_session(id, namespace, backends, None)
}

/// Build a route Upstream, optionally applying Gateway API session persistence.
///
/// Only `sessionPersistence.type: Cookie` is representable: it projects onto a
/// consistent-hashing upstream whose `hash_on` names the route-scoped session
/// cookie, and the request path then resolves that cookie's opaque token back
/// to the exact backend that issued it. `type: Header` is rejected at
/// translation because Ferrum cannot synthesize the response session token.
pub(crate) fn upstream_for_route_with_session(
    id: String,
    namespace: String,
    backends: Vec<RouteBackend>,
    session: Option<&GatewaySessionPersistence>,
) -> Upstream {
    let now = UtcTimestamp::now();
    let first_weight = backends.first().map(|backend| backend.weight).unwrap_or(1);
    let has_weighted_target = backends
        .iter()
        .any(|backend| backend.weight != first_weight);
    let mut upstream = Upstream {
        labels: Default::default(),
        id: id.clone(),
        name: Some(id),
        namespace,
        targets: backends
            .into_iter()
            .map(|backend| {
                let mut tags = HashMap::new();
                if let (Some(namespace), Some(name), Some(port)) = (
                    backend.service_namespace.as_ref(),
                    backend.service_name.as_ref(),
                    backend.service_port,
                ) {
                    tags.insert(
                        UPSTREAM_TARGET_SERVICE_NAMESPACE_TAG.to_string(),
                        namespace.clone(),
                    );
                    tags.insert(UPSTREAM_TARGET_SERVICE_NAME_TAG.to_string(), name.clone());
                    tags.insert(
                        UPSTREAM_TARGET_SERVICE_PORT_TAG.to_string(),
                        port.to_string(),
                    );
                }
                UpstreamTarget {
                    host: backend.host,
                    port: backend.port,
                    service_port_policy_key: backend.service_port,
                    weight: backend.weight,
                    tags,
                    locality: None,
                    path: None,
                }
            })
            .collect(),
        algorithm: if has_weighted_target {
            LoadBalancerAlgorithm::WeightedRoundRobin
        } else {
            LoadBalancerAlgorithm::RoundRobin
        },
        hash_on: None,
        hash_on_cookie_config: None,
        health_checks: None,
        service_discovery: None,
        subsets: None,
        port_overrides: HashMap::new(),
        source_locality: None,
        source_labels: Default::default(),
        locality_lb_strict: false,
        locality_lb_setting: None,
        backend_tls_client_cert_path: None,
        backend_tls_client_key_path: None,
        backend_tls_verify_server_cert: true,
        backend_tls_server_ca_cert_path: None,
        backend_tls_sni: None,
        backend_tls_san_allow_list: Vec::new(),
        resolved_subset_tls: HashMap::new(),
        backend_tls_refused: false,
        dispatch_port_override_fallback: None,
        api_spec_id: None,
        created_at: now,
        updated_at: now,
        k8s_service_uid: None,
        admission_upstream_id: None,
        pending_limit_scope: None,
    };
    if let Some(session) = session {
        apply_session_persistence_to_upstream(&mut upstream, session);
    }
    upstream
}

/// Apply Gateway API session persistence onto an Upstream.
pub(crate) fn apply_session_persistence_to_upstream(
    upstream: &mut Upstream,
    session: &GatewaySessionPersistence,
) {
    upstream.algorithm = LoadBalancerAlgorithm::ConsistentHashing;
    upstream.hash_on = Some(session.hash_on.clone());
    upstream.hash_on_cookie_config = session.cookie_config.clone();
}

/// Effective Gateway API `sessionPersistence` projected onto a Ferrum Upstream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GatewaySessionPersistence {
    pub hash_on: String,
    pub cookie_config: Option<crate::config::types::HashOnCookieConfig>,
}

pub(crate) fn service_dns_name(name: &str, namespace: &str, cluster_domain: &str) -> String {
    format!("{name}.{namespace}.svc.{cluster_domain}")
}

pub(crate) fn exact_path_listen_path(path: &str) -> String {
    format!("={path}")
}

pub(crate) fn resource_id(prefix: &str, namespace: &str, name: &str, suffix: &str) -> String {
    if suffix.is_empty() {
        format!("{prefix}-{namespace}-{name}")
    } else {
        format!("{prefix}-{namespace}-{name}-{suffix}")
    }
    .replace(['/', '.'], "-")
}

/// Claim `key` for `route`. `false` when a different object already owns it.
fn claim_route_resource_owner(
    owners: &mut HashMap<NamespacedResourceId, K8sResourceKey>,
    key: &NamespacedResourceId,
    route: &K8sObject,
) -> bool {
    if owners.contains_key(key) {
        return route_resource_owner_conflict(owners, key, route).is_none();
    }
    owners.insert(key.clone(), K8sResourceKey::from_object(route));
    true
}

/// The different object that already owns `key`, if any. An object never
/// conflicts with itself.
fn route_resource_owner_conflict(
    owners: &HashMap<NamespacedResourceId, K8sResourceKey>,
    key: &NamespacedResourceId,
    route: &K8sObject,
) -> Option<K8sResourceKey> {
    let owner = owners.get(key)?;
    let same_object = owner.kind == route.kind
        && owner.namespace == route.metadata.namespace
        && owner.name == route.metadata.name;
    (!same_object).then(|| owner.clone())
}

/// Build a `(namespace, id)` ownership key, failing closed on empty components.
///
/// K8s-generated IDs are lossy across dashed namespace/name joins, and ordinary
/// IDs are only unique within a namespace, so ownership maps must never fall
/// back to a delimiter-encoded bare string.
pub(crate) fn namespaced_resource_key(namespace: &str, id: &str) -> Option<NamespacedResourceId> {
    if namespace.is_empty() || id.is_empty() {
        return None;
    }
    Some(NamespacedResourceId::new(namespace, id))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn object(kind: &str, spec: Value) -> K8sObject {
        K8sObject {
            api_version: "networking.istio.io/v1".to_string(),
            kind: kind.to_string(),
            metadata: K8sMetadata {
                name: "sample".to_string(),
                uid: String::new(),
                namespace: "default".to_string(),
                generation: None,
                labels: HashMap::new(),
                annotations: HashMap::new(),
                creation_timestamp: None,
                deletion_timestamp: None,
            },
            spec,
            status: Value::Object(serde_json::Map::new()),
        }
    }

    fn options(namespace: &str) -> K8sTranslationOptions {
        K8sTranslationOptions::new(
            namespace.to_string(),
            TrustDomain::new("cluster.local").expect("test trust domain"),
        )
    }

    #[test]
    fn rejects_envoy_filter_fail_closed() {
        let err = translate_k8s_objects(
            &[object("EnvoyFilter", serde_json::json!({}))],
            options("default"),
        )
        .expect_err("EnvoyFilter must fail closed");

        assert!(
            err.to_string()
                .contains("EnvoyFilter is intentionally unsupported")
        );
    }

    #[test]
    fn filters_resources_by_namespace() {
        let ignored = object(
            "PeerAuthentication",
            serde_json::json!({"mtls": {"mode": "STRICT"}}),
        );
        let result =
            translate_k8s_objects(&[ignored], options("prod")).expect("translation should succeed");

        assert!(result.config.mesh.is_none());
    }

    #[test]
    fn gateway_class_is_status_only_not_unsupported_translation_input() {
        let mut gateway_class = object(
            "GatewayClass",
            serde_json::json!({"controllerName": "ferrum.io/gateway-controller"}),
        );
        gateway_class.api_version = "gateway.networking.k8s.io/v1".to_string();
        gateway_class.metadata.namespace.clear();
        let options = options("default").with_source_namespaces(Vec::new());

        let result =
            translate_k8s_objects(&[gateway_class], options).expect("translation should succeed");

        assert!(
            !result
                .warnings
                .iter()
                .any(|warning| warning.contains("GatewayClass"))
        );
    }

    #[test]
    fn controller_can_disable_source_namespace_filter() {
        let object = object(
            "PeerAuthentication",
            serde_json::json!({"mtls": {"mode": "STRICT"}}),
        );
        let options = options("ferrum").with_source_namespaces(Vec::new());

        let result = translate_k8s_objects(&[object], options).expect("translation should succeed");

        assert!(result.config.mesh.is_some());
    }

    #[test]
    fn translation_records_included_source_namespaces() {
        let mut default_object = object(
            "PeerAuthentication",
            serde_json::json!({"mtls": {"mode": "STRICT"}}),
        );
        default_object.metadata.namespace = "default".to_string();
        let mut prod_object = default_object.clone();
        prod_object.metadata.namespace = "prod".to_string();
        let mut ignored_object = default_object.clone();
        ignored_object.metadata.namespace = "ignored".to_string();
        let options = options("ferrum")
            .with_source_namespaces(vec!["default".to_string(), "prod".to_string()]);

        let result = translate_k8s_objects(&[default_object, prod_object, ignored_object], options)
            .expect("translation should succeed");

        assert_eq!(
            result.config.known_namespaces,
            vec!["default".to_string(), "prod".to_string()]
        );
    }

    #[test]
    fn include_filter_excludes_gateway_api_conflict_candidates() {
        let mut gateway = object(
            "Gateway",
            serde_json::json!({
                "gatewayClassName": "ferrum",
                "listeners": [{
                    "name": "http",
                    "port": 80,
                    "protocol": "HTTP",
                    "allowedRoutes": {
                        "namespaces": {"from": "All"},
                        "kinds": [{"kind": "HTTPRoute"}, {"kind": "GRPCRoute"}]
                    }
                }]
            }),
        );
        gateway.api_version = "gateway.networking.k8s.io/v1".to_string();
        gateway.metadata.name = "edge".to_string();
        let mut skipped_route = object(
            "HTTPRoute",
            serde_json::json!({
                "hostnames": ["api.example.com"],
                "parentRefs": [{"name": "edge"}],
                "rules": [{
                    "matches": [{"path": {"type": "PathPrefix", "value": "/api"}}],
                    "backendRefs": [{"name": "skipped", "port": 8080}]
                }]
            }),
        );
        skipped_route.api_version = "gateway.networking.k8s.io/v1".to_string();
        skipped_route.metadata.name = "api-a-skipped".to_string();
        skipped_route.metadata.creation_timestamp = Some("2026-01-01T00:00:00Z".to_string());
        let mut included_route = skipped_route.clone();
        included_route.metadata.name = "api-b-included".to_string();
        included_route.metadata.creation_timestamp = Some("2026-01-02T00:00:00Z".to_string());
        included_route.spec["rules"][0]["backendRefs"][0]["name"] = serde_json::json!("included");

        let mut gateway_class = object(
            "GatewayClass",
            serde_json::json!({"controllerName": "ferrum.io/gateway-controller"}),
        );
        gateway_class.api_version = "gateway.networking.k8s.io/v1".to_string();
        gateway_class.metadata.name = "ferrum".to_string();
        gateway_class.metadata.namespace.clear();

        let result = translate_k8s_objects_with_filter(
            &[gateway_class, gateway, skipped_route, included_route],
            options("default"),
            |object| {
                object.kind == "GatewayClass"
                    || object.kind == "Gateway"
                    || object.metadata.name == "api-b-included"
            },
        )
        .expect("filtered translation succeeds");

        assert_eq!(result.config.proxies.len(), 1);
        assert!(result.config.proxies[0].id.contains("api-b-included"));
        assert!(
            result.warnings.is_empty(),
            "skipped routes must not win conflicts: {:?}",
            result.warnings
        );
    }

    #[test]
    fn controller_source_namespace_filter_uses_watch_namespaces() {
        let object = object(
            "PeerAuthentication",
            serde_json::json!({"mtls": {"mode": "STRICT"}}),
        );
        let options = options("ferrum")
            .with_source_namespaces(vec!["default".to_string(), "prod".to_string()]);

        let result = translate_k8s_objects(&[object], options).expect("translation should succeed");

        assert!(result.config.mesh.is_some());
    }

    #[test]
    fn port_from_u64_enforces_kubernetes_port_boundaries() {
        let object = object("HTTPRoute", serde_json::json!({}));

        assert!(port_from_u64(&object, 0, "port").is_err());
        assert_eq!(port_from_u64(&object, 1, "port").unwrap(), 1);
        assert_eq!(port_from_u64(&object, 65_535, "port").unwrap(), 65_535);
        assert!(port_from_u64(&object, 65_536, "port").is_err());
        assert!(port_from_u64(&object, u64::MAX, "port").is_err());
    }

    #[test]
    fn service_key_from_host_accepts_unambiguous_kubernetes_service_forms() {
        assert_eq!(
            service_key_from_host("reviews", "default", "cluster.local"),
            Some(K8sServiceKey {
                namespace: "default".to_string(),
                name: "reviews".to_string(),
            })
        );
        assert_eq!(
            service_key_from_host("reviews.default.svc", "ignored", "cluster.local"),
            Some(K8sServiceKey {
                namespace: "default".to_string(),
                name: "reviews".to_string(),
            })
        );
        assert_eq!(
            service_key_from_host("reviews.default", "default", "cluster.local"),
            Some(K8sServiceKey {
                namespace: "default".to_string(),
                name: "reviews".to_string(),
            })
        );
        assert_eq!(
            service_key_from_host(
                "reviews.default.svc.cluster.local.",
                "ignored",
                "cluster.local"
            ),
            Some(K8sServiceKey {
                namespace: "default".to_string(),
                name: "reviews".to_string(),
            })
        );
        assert_eq!(
            service_key_from_host(
                "reviews.default.svc.Cluster.Local",
                "ignored",
                "cluster.local"
            ),
            Some(K8sServiceKey {
                namespace: "default".to_string(),
                name: "reviews".to_string(),
            })
        );
    }

    #[test]
    fn service_key_from_host_normalizes_service_and_namespace_case() {
        assert_eq!(
            service_key_from_host(
                "Reviews.Default.svc.cluster.local",
                "ignored",
                "cluster.local"
            ),
            Some(K8sServiceKey {
                namespace: "default".to_string(),
                name: "reviews".to_string(),
            })
        );
        // After DNS case folding, same-namespace two-label shorthand matches.
        assert_eq!(
            service_key_from_host("reviews.Default", "default", "cluster.local"),
            Some(K8sServiceKey {
                namespace: "default".to_string(),
                name: "reviews".to_string(),
            })
        );
        // Cross-namespace two-label forms remain rejected even after folding.
        assert_eq!(
            service_key_from_host("reviews.Prod", "default", "cluster.local"),
            None
        );
    }

    #[test]
    fn service_key_from_host_rejects_ambiguous_two_label_hosts() {
        assert_eq!(
            service_key_from_host("example.com", "default", "cluster.local"),
            None
        );
        assert_eq!(
            service_key_from_host("reviews.default", "ignored", "cluster.local"),
            None
        );
        assert_eq!(
            service_key_from_host("reviews.prod", "default", "cluster.local"),
            None
        );
    }

    #[test]
    fn workload_entry_service_key_from_host_rejects_cross_namespace_two_label_refs() {
        assert_eq!(
            workload_entry_service_key_from_host("reviews.default", "default", "cluster.local",),
            Some(K8sServiceKey {
                namespace: "default".to_string(),
                name: "reviews".to_string(),
            })
        );
        assert_eq!(
            workload_entry_service_key_from_host("reviews.prod", "default", "cluster.local",),
            None
        );
        assert_eq!(
            workload_entry_service_key_from_host("reviews.prod.", "default", "cluster.local",),
            None
        );
        assert_eq!(
            workload_entry_service_key_from_host("reviews.Prod", "default", "cluster.local",),
            None
        );
    }

    #[test]
    fn workload_entry_service_key_from_host_preserves_unknown_two_label_dns_names() {
        assert_eq!(
            workload_entry_service_key_from_host("example.com", "default", "cluster.local",),
            None
        );
    }

    #[test]
    fn namespaced_resource_key_rejects_empty_components() {
        assert!(namespaced_resource_key("a", "id").is_some());
        assert!(namespaced_resource_key("", "id").is_none());
        assert!(namespaced_resource_key("a", "").is_none());
        assert!(namespaced_resource_key("", "").is_none());
    }

    #[test]
    fn upsert_proxy_keeps_same_bare_id_in_two_namespaces_and_scopes_precedence() {
        let mut acc = K8sAccumulator::new(options("ferrum").with_source_namespaces(Vec::new()));
        let shared_id = "lossy-shared-id";

        let gateway_a = proxy_for_route(RouteProxySpec {
            id: shared_id.to_string(),
            namespace: "tenant-a".to_string(),
            hosts: vec!["a.example.com".to_string()],
            listen_path: Some("/a".to_string()),
            strip_listen_path: false,
            preserve_host_header: false,
            backend_host: "a.svc".to_string(),
            backend_port: 8080,
            upstream_id: None,
            backend_scheme: BackendScheme::Http,
            listen_port: None,
            retry: None,
            backend_read_timeout_ms: None,
        });
        let istio_b = proxy_for_route(RouteProxySpec {
            id: shared_id.to_string(),
            namespace: "tenant-b".to_string(),
            hosts: vec!["b.example.com".to_string()],
            listen_path: Some("/b".to_string()),
            strip_listen_path: false,
            preserve_host_header: false,
            backend_host: "b.svc".to_string(),
            backend_port: 8081,
            upstream_id: None,
            backend_scheme: BackendScheme::Http,
            listen_port: None,
            retry: None,
            backend_read_timeout_ms: None,
        });
        let gateway_b = proxy_for_route(RouteProxySpec {
            id: shared_id.to_string(),
            namespace: "tenant-b".to_string(),
            hosts: vec!["b-gateway.example.com".to_string()],
            listen_path: Some("/b-gateway".to_string()),
            strip_listen_path: false,
            preserve_host_header: false,
            backend_host: "b-gateway.svc".to_string(),
            backend_port: 8082,
            upstream_id: None,
            backend_scheme: BackendScheme::Http,
            listen_port: None,
            retry: None,
            backend_read_timeout_ms: None,
        });
        let istio_a = proxy_for_route(RouteProxySpec {
            id: shared_id.to_string(),
            namespace: "tenant-a".to_string(),
            hosts: vec!["a-istio.example.com".to_string()],
            listen_path: Some("/a-istio".to_string()),
            strip_listen_path: false,
            preserve_host_header: false,
            backend_host: "a-istio.svc".to_string(),
            backend_port: 8083,
            upstream_id: None,
            backend_scheme: BackendScheme::Http,
            listen_port: None,
            retry: None,
            backend_read_timeout_ms: None,
        });

        acc.upsert_proxy(gateway_a, SourceKind::GatewayApi);
        acc.upsert_proxy(istio_b, SourceKind::Istio);
        // Same bare id in tenant-b: Gateway API must lose to Istio only inside tenant-b.
        acc.upsert_proxy(gateway_b, SourceKind::GatewayApi);
        // Same bare id in tenant-a: Istio replaces Gateway API only inside tenant-a.
        acc.upsert_proxy(istio_a, SourceKind::Istio);

        assert_eq!(acc.config.proxies.len(), 2);
        let proxy_a = acc
            .config
            .proxies
            .iter()
            .find(|proxy| proxy.namespace == "tenant-a")
            .expect("tenant-a proxy");
        let proxy_b = acc
            .config
            .proxies
            .iter()
            .find(|proxy| proxy.namespace == "tenant-b")
            .expect("tenant-b proxy");
        assert_eq!(proxy_a.id, shared_id);
        assert_eq!(proxy_b.id, shared_id);
        assert_eq!(proxy_a.backend_port, 8083);
        assert_eq!(proxy_b.backend_port, 8081);
        assert_eq!(
            acc.proxy_source("tenant-a", shared_id),
            Some(SourceKind::Istio)
        );
        assert_eq!(
            acc.proxy_source("tenant-b", shared_id),
            Some(SourceKind::Istio)
        );
        assert!(
            acc.warnings.iter().any(|warning| {
                warning.contains("tenant-b")
                    && warning.contains(shared_id)
                    && warning.contains("Istio resource has precedence")
            }),
            "Gateway API loss in tenant-b must be warned without touching tenant-a: {:?}",
            acc.warnings
        );
    }

    #[test]
    fn upsert_upstream_keeps_same_bare_id_in_two_namespaces() {
        let mut acc = K8sAccumulator::new(options("ferrum").with_source_namespaces(Vec::new()));
        let shared_id = "lossy-upstream-id";

        acc.upsert_upstream(upstream_for_route(
            shared_id.to_string(),
            "tenant-a".to_string(),
            vec![RouteBackend {
                host: "a.svc".to_string(),
                port: 8080,
                weight: 100,
                service_namespace: None,
                service_name: None,
                service_port: None,
            }],
        ));
        acc.upsert_upstream(upstream_for_route(
            shared_id.to_string(),
            "tenant-b".to_string(),
            vec![RouteBackend {
                host: "b.svc".to_string(),
                port: 8081,
                weight: 100,
                service_namespace: None,
                service_name: None,
                service_port: None,
            }],
        ));
        // Replace only tenant-a's upstream; tenant-b must survive.
        acc.upsert_upstream(upstream_for_route(
            shared_id.to_string(),
            "tenant-a".to_string(),
            vec![RouteBackend {
                host: "a-updated.svc".to_string(),
                port: 9090,
                weight: 100,
                service_namespace: None,
                service_name: None,
                service_port: None,
            }],
        ));

        assert_eq!(acc.config.upstreams.len(), 2);
        let upstream_a = acc
            .config
            .upstreams
            .iter()
            .find(|upstream| upstream.namespace == "tenant-a")
            .expect("tenant-a upstream");
        let upstream_b = acc
            .config
            .upstreams
            .iter()
            .find(|upstream| upstream.namespace == "tenant-b")
            .expect("tenant-b upstream");
        assert_eq!(upstream_a.targets[0].host, "a-updated.svc");
        assert_eq!(upstream_a.targets[0].port, 9090);
        assert_eq!(upstream_b.targets[0].host, "b.svc");
        assert_eq!(upstream_b.targets[0].port, 8081);
    }

    #[test]
    fn upsert_proxy_and_upstream_fail_closed_on_empty_identity() {
        let mut acc = K8sAccumulator::new(options("ferrum").with_source_namespaces(Vec::new()));
        acc.upsert_proxy(
            proxy_for_route(RouteProxySpec {
                id: String::new(),
                namespace: "tenant-a".to_string(),
                hosts: vec!["a.example.com".to_string()],
                listen_path: Some("/a".to_string()),
                strip_listen_path: false,
                preserve_host_header: false,
                backend_host: "a.svc".to_string(),
                backend_port: 8080,
                upstream_id: None,
                backend_scheme: BackendScheme::Http,
                listen_port: None,
                retry: None,
                backend_read_timeout_ms: None,
            }),
            SourceKind::GatewayApi,
        );
        acc.upsert_upstream(upstream_for_route(
            "ok".to_string(),
            String::new(),
            vec![RouteBackend {
                host: "a.svc".to_string(),
                port: 8080,
                weight: 100,
                service_namespace: None,
                service_name: None,
                service_port: None,
            }],
        ));

        assert!(acc.config.proxies.is_empty());
        assert!(acc.config.upstreams.is_empty());
        assert!(
            acc.warnings
                .iter()
                .any(|warning| warning.contains("empty namespace or id")),
            "empty identities must warn and fail closed: {:?}",
            acc.warnings
        );
    }
}
