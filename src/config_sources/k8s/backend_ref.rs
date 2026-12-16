//! Typed Gateway API `backendRef` kind resolution.
//!
//! Route translation and Gateway API `ResolvedRefs` status share this adapter
//! boundary so status cannot claim support that traffic does not receive.
//! Classification is Route-kind-aware: HTTPRoute/GRPCRoute/TCPRoute/TLSRoute
//! admit MCS `ServiceImport`, while UDPRoute remains core-Service-only.
//! Resolution and materialization run at reconcile/load time only.

use std::collections::HashMap;
use std::collections::hash_map::Entry;

use serde_json::Value;

use super::{
    K8sAccumulator, K8sObject, K8sTranslateError, RouteBackend, invalid_resource, service_dns_name,
    string_field,
};

/// MCS Multi-Cluster Services API group for `ServiceImport` (GEP-1748).
pub(crate) const SERVICE_IMPORT_GROUP: &str = "multicluster.x-k8s.io";
pub(crate) const SERVICE_IMPORT_KIND: &str = "ServiceImport";

/// Fixed MCS ClusterSet DNS suffix. Unlike cluster-local Services, this is not
/// derived from `cluster_domain` — MCS DNS publishes `*.svc.clusterset.local`.
pub(crate) const SERVICE_IMPORT_CLUSTERSET_DOMAIN: &str = "clusterset.local";

/// L4 protocol admission retained from an MCS `ServiceImport` port.
///
/// Gateway API HTTP, gRPC, TCP, and TLS backends all require a TCP transport.
/// Keep every other or malformed protocol as an explicit rejection instead of
/// collapsing it into mere port existence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ServiceImportPortProtocol {
    Tcp,
    Unsupported,
}

/// One collected `ServiceImport.spec.ports[]` entry.
///
/// `ServiceImport` deliberately omits `targetPort` (it is not meaningful to a
/// consumer), so the port *name* is the only mapping from the ClusterSet port
/// onto the backing container port published by MCS-derived EndpointSlices.
/// Keep it alongside the protocol or EndpointSlice expansion has nothing to
/// resolve a named port against.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ServiceImportPort {
    pub(crate) protocol: ServiceImportPortProtocol,
    /// `None` when the entry is unnamed or two entries for the same port
    /// number disagree on their name (ambiguous — resolve conservatively).
    pub(crate) name: Option<String>,
}

/// Field-specific failure while resolving a `ServiceImport` backend port.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ServiceImportPortError {
    BackendNotFound,
    UnsupportedProtocol,
}

/// Supported Gateway API `backendRef` target kinds Ferrum can materialize.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BackendKind {
    /// Core Kubernetes `Service` (`group: ""`, `kind: Service`).
    Service,
    /// MCS `ServiceImport` (`group: multicluster.x-k8s.io`, GEP-1748 Extended).
    ServiceImport,
}

impl BackendKind {
    pub(crate) fn group(self) -> &'static str {
        match self {
            Self::Service => "",
            Self::ServiceImport => SERVICE_IMPORT_GROUP,
        }
    }

    pub(crate) fn kind(self) -> &'static str {
        match self {
            Self::Service => "Service",
            Self::ServiceImport => SERVICE_IMPORT_KIND,
        }
    }
}

/// Classify a `backendRef` `(group, kind)` pair against the global inventory of
/// kinds Ferrum understands at all.
///
/// Prefer [`classify_backend_kind_for_route`] at translation and status call
/// sites: a globally known kind may still be unsupported for a concrete Route
/// family (UDPRoute never materializes `ServiceImport`).
pub(crate) fn classify_backend_kind(group: &str, kind: &str) -> Result<BackendKind, ()> {
    match (group, kind) {
        ("", "Service") => Ok(BackendKind::Service),
        (SERVICE_IMPORT_GROUP, SERVICE_IMPORT_KIND) => Ok(BackendKind::ServiceImport),
        _ => Err(()),
    }
}

/// Whether this Gateway API Route kind can materialize MCS `ServiceImport`.
///
/// HTTPRoute, GRPCRoute, TCPRoute, and TLSRoute retain GEP-1748 support.
/// UDPRoute stays core-Service-only: datagram translation rejects every
/// non-Service backend, and status must report the same `InvalidKind`.
pub(crate) fn route_supports_service_import(route_kind: &str) -> bool {
    matches!(
        route_kind,
        "HTTPRoute" | "GRPCRoute" | "TCPRoute" | "TLSRoute"
    )
}

/// Whether a classified backend kind can be materialized for this Route kind.
///
/// Shared by translation and `ResolvedRefs` so status cannot claim a backend
/// resolved when the Route family refuses to accept it.
pub(crate) fn route_supports_backend_kind(route_kind: &str, kind: BackendKind) -> bool {
    match kind {
        BackendKind::Service => true,
        BackendKind::ServiceImport => route_supports_service_import(route_kind),
    }
}

/// Classify a `backendRef` `(group, kind)` pair for a concrete Route kind.
///
/// Unknown combinations and kinds the Route cannot materialize remain
/// fail-closed; callers map [`Err`] to `InvalidKind` for both translation
/// faults and route status. Capability is evaluated before ReferenceGrant so a
/// grant cannot authorize a target the Route will never accept.
pub(crate) fn classify_backend_kind_for_route(
    route_kind: &str,
    group: &str,
    kind: &str,
) -> Result<BackendKind, ()> {
    let backend_kind = classify_backend_kind(group, kind)?;
    if route_supports_backend_kind(route_kind, backend_kind) {
        Ok(backend_kind)
    } else {
        Err(())
    }
}

/// Field-specific diagnostics for an unsupported `backendRef` target kind.
///
/// Message text is Route-kind-aware so UDPRoute operators are not told that
/// `ServiceImport` is supported when translation and status both reject it.
pub(crate) fn unsupported_backend_kind_message(
    route_kind: &str,
    group: &str,
    kind: &str,
) -> String {
    if route_supports_service_import(route_kind) {
        format!(
            "unsupported backendRef target group {group:?} kind {kind:?}; \
             supported kinds are core Service and {SERVICE_IMPORT_GROUP}/{SERVICE_IMPORT_KIND}"
        )
    } else {
        format!(
            "unsupported backendRef target group {group:?} kind {kind:?}; \
             {route_kind} only supports core Service backendRefs"
        )
    }
}

/// Stable tokens matched by status/translator fault classification. Keep these
/// substrings stable — Gateway API `ResolvedRefs` reason mapping depends on them.
pub(crate) fn message_is_unsupported_backend_kind(message: &str) -> bool {
    message.contains("unsupported backendRef target group")
}

/// Deliberately disjoint from [`message_is_unsupported_backend_kind`] and
/// [`message_is_unsupported_backend_protocol`]: a `"backendRef target"`
/// substring would also match the unsupported-kind message (`unsupported
/// backendRef target group …`), and every protocol message names
/// `backendRef ServiceImport`. Callers map a message to exactly one
/// `ResolvedRefs` reason, so keep these three predicates non-overlapping
/// rather than relying on `match` arm order.
pub(crate) fn message_is_backend_not_found(message: &str) -> bool {
    if message_is_unsupported_backend_protocol(message) {
        return false;
    }
    message.contains("backendRef Service")
        || message.contains("backendRef ServiceImport")
        || (message.contains("backendRef") && message.contains("was not found"))
}

/// Authorize a cross-namespace `backendRef` and return its resolved namespace.
///
/// Same-namespace refs skip ReferenceGrant. Cross-namespace refs require an
/// exact grant for the typed `(group, kind)` pair. Unknown kinds and kinds the
/// Route cannot materialize fail closed before grant evaluation so an overly
/// broad grant cannot bless them.
///
/// `require_reference_grant: false` is ONLY for a
/// GAMMA consumer route (issue #7538): it steers its own namespace's outbound
/// traffic to a destination its clients could call directly, so upstream
/// GAMMA requires no grant. Every other check (backend kind, ExternalName
/// refusal, EndpointSlice attribution) still runs.
pub(crate) fn checked_backend_namespace_with_grant_policy(
    object: &K8sObject,
    backend_ref: &Value,
    acc: &K8sAccumulator,
    from_kind: &str,
    require_reference_grant: bool,
) -> Result<(BackendKind, String), K8sTranslateError> {
    let backend_namespace =
        string_field(backend_ref, "namespace").unwrap_or(&object.metadata.namespace);
    let to_group = string_field(backend_ref, "group").unwrap_or_default();
    let to_kind = string_field(backend_ref, "kind").unwrap_or("Service");
    let backend_kind =
        classify_backend_kind_for_route(from_kind, to_group, to_kind).map_err(|()| {
            invalid_resource(
                object,
                unsupported_backend_kind_message(from_kind, to_group, to_kind),
            )
        })?;

    let backend_name = string_field(backend_ref, "name");
    if require_reference_grant
        && backend_namespace != object.metadata.namespace
        && !acc.reference_grant_allows(
            &object.metadata.namespace,
            api_group(&object.api_version),
            from_kind,
            backend_namespace,
            backend_kind.group(),
            backend_kind.kind(),
            backend_name,
        )
    {
        return Err(invalid_resource(
            object,
            format!(
                "{from_kind} backendRef to {} {backend_namespace:?}/{:?} in another namespace \
                 requires a matching ReferenceGrant",
                backend_kind.kind(),
                backend_name.unwrap_or_default()
            ),
        ));
    }

    // An ExternalName Service is a DNS alias that can name any host — another
    // namespace's Service or the gateway's own loopback — so dialing it would
    // bypass the ReferenceGrant boundary above. Gateway API guidance is that
    // implementations should not support it; refuse it fail-closed.
    if backend_kind == BackendKind::Service
        && let Some(name) = backend_name
        && acc.service_is_external_name(backend_namespace, name)
    {
        return Err(invalid_resource(
            object,
            external_name_backend_message(backend_namespace, name),
        ));
    }

    // A Service publishes whatever addresses its EndpointSlices name, and
    // anyone who can write EndpointSlices in its namespace can author one (a
    // selector-backed Service accepts extra slices by label). Pointing one at
    // another namespace's Pods, or at any address, would reach it without a
    // ReferenceGrant. Admit only endpoints that are Pods of the Service's own
    // namespace (issue #6108).
    let endpoint_guard = acc.endpoint_slice_guard();
    let route_namespace = object.metadata.namespace.as_str();
    if backend_kind == BackendKind::Service
        && let Some(name) = backend_name
        && let Some(refusal) = endpoint_guard.refusal(route_namespace, backend_namespace, name)
    {
        return Err(invalid_resource(
            object,
            endpoint_slice_backend_message(backend_namespace, name, refusal),
        ));
    }

    Ok((backend_kind, backend_namespace.to_string()))
}

/// Whether a core/v1 Service object is `type: ExternalName`.
pub(crate) fn service_object_is_external_name(object: &K8sObject) -> bool {
    string_field(&object.spec, "type") == Some("ExternalName")
}

/// Whether a core/v1 Service object declares a non-empty `spec.selector`.
///
/// Without one, Kubernetes never manages its EndpointSlices: whoever can write
/// EndpointSlices in that namespace decides which addresses it publishes.
pub(crate) fn service_object_has_selector(object: &K8sObject) -> bool {
    object
        .spec
        .get("selector")
        .and_then(Value::as_object)
        .is_some_and(|selector| !selector.is_empty())
}

/// Why EndpointSlice attribution refuses a backendRef to a Service (issue
/// #6108).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EndpointSliceRefusal {
    /// An endpoint names a Pod in another namespace, carries the IP of one, or
    /// carries an address no Pod of the namespace can have: an FQDN, a
    /// loopback, link-local, unspecified, multicast, broadcast, or
    /// cloud-metadata IP, another Service's ClusterIP, a Node address, or an
    /// IP inside a Node's Pod CIDR that no observed Pod claims. Always refused.
    ForeignEndpoint,
    /// An endpoint IP is not the IP of any Pod observed in the Service's
    /// namespace, and the operator opt-in does not admit it for this route.
    UnattributedEndpoint,
    /// A selector-less Service whose EndpointSlices cannot be checked: pod
    /// discovery is disabled or its namespace is outside the Pod watch scope.
    /// Always refused; the operator opt-in never admits it.
    Unverifiable,
}

/// What one Service's EndpointSlice endpoints contain beyond Pods of its own
/// namespace.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct EndpointSliceFindings {
    pub(crate) foreign: bool,
    pub(crate) unattributed: bool,
    pub(crate) unverifiable: bool,
    /// The Service has no `spec.selector`, so Kubernetes manages none of its
    /// EndpointSlices. Only such a Service's unattributed endpoints are
    /// eligible for the operator opt-in.
    pub(crate) selectorless: bool,
}

impl EndpointSliceFindings {
    fn refuses_anything(self) -> bool {
        self.foreign || self.unattributed || self.unverifiable
    }
}

/// Per-translation EndpointSlice attribution verdicts for Gateway API
/// backendRefs to core Services.
///
/// Built once from the collected Pod, Node, Service, and EndpointSlice
/// inventory, before any route is translated, and carried on the translation
/// so the Gateway API status writer reports the same `ResolvedRefs` verdict
/// translation enforced. Only Services with a finding are recorded; an absent
/// entry admits.
#[derive(Debug, Clone, Default)]
pub(crate) struct EndpointSliceGuard {
    /// `FERRUM_K8S_ALLOW_SELECTORLESS_EXTERNAL_ENDPOINTS`: admit a
    /// selector-less Service's unattributed endpoint IPs when the route and the
    /// Service share a namespace.
    allow_external_endpoints: bool,
    /// `namespace → service → findings`.
    findings: HashMap<String, HashMap<String, EndpointSliceFindings>>,
}

impl EndpointSliceGuard {
    pub(crate) fn new(allow_external_endpoints: bool) -> Self {
        Self {
            allow_external_endpoints,
            findings: HashMap::new(),
        }
    }

    /// Merge `findings` into the Service's recorded findings.
    pub(crate) fn record(&mut self, namespace: &str, name: &str, findings: EndpointSliceFindings) {
        if !findings.refuses_anything() {
            return;
        }
        let recorded = self
            .findings
            .entry(namespace.to_string())
            .or_default()
            .entry(name.to_string())
            .or_default();
        recorded.foreign |= findings.foreign;
        recorded.unattributed |= findings.unattributed;
        recorded.unverifiable |= findings.unverifiable;
        recorded.selectorless |= findings.selectorless;
    }

    /// Record a selector-less Service whose EndpointSlices cannot be checked.
    pub(crate) fn record_unverifiable(&mut self, namespace: &str, name: &str) {
        let findings = EndpointSliceFindings {
            unverifiable: true,
            selectorless: true,
            ..EndpointSliceFindings::default()
        };
        self.record(namespace, name, findings);
    }

    /// Whether no finding is recorded for the Service `namespace/name`, so
    /// every backendRef to it is admitted whatever the opt-in and the route's
    /// namespace. [`Self::record`] stores only findings that refuse something.
    pub(crate) fn admits_every_route(&self, namespace: &str, name: &str) -> bool {
        self.findings
            .get(namespace)
            .and_then(|services| services.get(name))
            .is_none()
    }

    /// The refusal for a backendRef from `route_namespace` to the Service
    /// `service_namespace/service_name`, or `None` when it is admitted.
    pub(crate) fn refusal(
        &self,
        route_namespace: &str,
        service_namespace: &str,
        service_name: &str,
    ) -> Option<EndpointSliceRefusal> {
        let findings = self.findings.get(service_namespace)?.get(service_name)?;
        if findings.foreign {
            return Some(EndpointSliceRefusal::ForeignEndpoint);
        }
        // The opt-in promises that other namespaces' Pods stay refused; an
        // unchecked slice cannot keep that promise, so it never admits one.
        if findings.unverifiable {
            return Some(EndpointSliceRefusal::Unverifiable);
        }
        // The opt-in never widens a ReferenceGrant: a granted cross-namespace
        // reference still reaches only the granting namespace's Pods.
        let external_admitted = self.allow_external_endpoints
            && findings.selectorless
            && route_namespace == service_namespace;
        if findings.unattributed && !external_admitted {
            return Some(EndpointSliceRefusal::UnattributedEndpoint);
        }
        None
    }
}

/// The phrase every EndpointSlice attribution refusal carries; see
/// [`message_is_endpoint_slice_refusal`].
const ENDPOINT_SLICE_REFUSAL: &str = "is not permitted by EndpointSlice attribution";

fn endpoint_slice_backend_message(
    namespace: &str,
    name: &str,
    refusal: EndpointSliceRefusal,
) -> String {
    match refusal {
        EndpointSliceRefusal::ForeignEndpoint => format!(
            "backendRef to Service {namespace:?}/{name:?} {ENDPOINT_SLICE_REFUSAL}: an \
             EndpointSlice endpoint names or carries the IP of a Pod outside namespace \
             {namespace:?}, or an address that is not a Pod of that namespace"
        ),
        EndpointSliceRefusal::UnattributedEndpoint => format!(
            "backendRef to Service {namespace:?}/{name:?} {ENDPOINT_SLICE_REFUSAL}: an \
             EndpointSlice endpoint IP is not the IP of a Pod observed in namespace \
             {namespace:?}; FERRUM_K8S_ALLOW_SELECTORLESS_EXTERNAL_ENDPOINTS=true admits such \
             endpoints of a selector-less Service for routes in the same namespace as the \
             Service, once the controller observes Nodes"
        ),
        EndpointSliceRefusal::Unverifiable => format!(
            "backendRef to Service {namespace:?}/{name:?} {ENDPOINT_SLICE_REFUSAL}: the \
             Service has no selector, and its EndpointSlice endpoints cannot be checked because \
             the controller observes no Pods in namespace {namespace:?}; enable \
             FERRUM_K8S_POD_DISCOVERY_ENABLED and watch that namespace"
        ),
    }
}

/// Stable classification of an EndpointSlice attribution refusal. Kept
/// disjoint from every other backendRef predicate (it never contains
/// `backendRef Service`, `ReferenceGrant`, or `was not found`) so
/// `ResolvedRefs` reports `RefNotPermitted`.
pub(crate) fn message_is_endpoint_slice_refusal(message: &str) -> bool {
    message.contains(ENDPOINT_SLICE_REFUSAL)
}

/// Translation warning for `FERRUM_K8S_ALLOW_SELECTORLESS_EXTERNAL_ENDPOINTS=true`
/// in a translation that observes no Node, which keeps the opt-in inactive.
pub(crate) fn external_endpoints_opt_in_inactive_warning() -> String {
    "FERRUM_K8S_ALLOW_SELECTORLESS_EXTERNAL_ENDPOINTS=true is inactive: the controller observes \
     no Kubernetes Node, so it cannot tell Node addresses and Node Pod CIDRs from external hosts, \
     and EndpointSlice IPs no observed Pod claims stay refused; set \
     FERRUM_K8S_NODE_LOCALITY_ENABLED=true and grant the controller `nodes` list/watch RBAC \
     (ferrum-mesh chart `controlPlane.rbac.nodeLocality`)"
        .to_string()
}

/// Translation warning for a backendRef to a selector-backed Service whose
/// EndpointSlices this controller cannot attribute, because it observes no
/// Pods in the Service's namespace. Kubernetes manages that Service's slices,
/// so it is admitted, but a slice someone attached to it by label is unchecked.
pub(crate) fn endpoint_slice_unverified_warning(
    namespace: &str,
    name: &str,
    pod_discovery_enabled: bool,
) -> String {
    let reason = if pod_discovery_enabled {
        "the namespace is outside the controller's Pod watch scope"
    } else {
        "FERRUM_K8S_POD_DISCOVERY_ENABLED=false"
    };
    format!(
        "backendRef to Service {namespace:?}/{name:?} is admitted without EndpointSlice \
         attribution: {reason}, so an EndpointSlice attached to it cannot be checked against \
         Pods in namespace {namespace:?}"
    )
}

fn external_name_backend_message(namespace: &str, name: &str) -> String {
    format!(
        "backendRef Service {namespace:?}/{name:?} has type ExternalName, which is not a \
         supported backend (unsupported protocol)"
    )
}

/// Stable classification of the ExternalName refusal. Kept disjoint from the
/// unsupported-kind predicate; folded into
/// [`message_is_unsupported_backend_protocol`] so `ResolvedRefs` reports
/// `UnsupportedProtocol` and never `BackendNotFound`.
pub(crate) fn message_is_external_name_backend(message: &str) -> bool {
    message.contains("backendRef Service") && message.contains("has type ExternalName")
}

fn api_group(api_version: &str) -> &str {
    api_version
        .split_once('/')
        .map(|(group, _version)| group)
        .unwrap_or_default()
}

/// Whether this object is an MCS `ServiceImport` from the exact API group.
///
/// Version is deliberately independent, but a same-kind object from another
/// API group must never satisfy target existence or status resolution.
pub(crate) fn is_service_import_object(object: &K8sObject) -> bool {
    object.kind == SERVICE_IMPORT_KIND && api_group(&object.api_version) == SERVICE_IMPORT_GROUP
}

/// DNS hostname for a resolved backend target.
pub(crate) fn backend_dns_name(
    kind: BackendKind,
    name: &str,
    namespace: &str,
    cluster_domain: &str,
) -> String {
    match kind {
        BackendKind::Service => service_dns_name(name, namespace, cluster_domain),
        BackendKind::ServiceImport => {
            format!("{name}.{namespace}.svc.{SERVICE_IMPORT_CLUSTERSET_DOMAIN}")
        }
    }
}

/// Whether a typed backend target exists with the requested port.
///
/// * `Service` keeps the historical soft check: when no Services were observed
///   in the snapshot (common in focused unit fixtures), existence is not
///   enforced and DNS materialization proceeds.
/// * `ServiceImport` is always enforced against the collected index so a missing
///   MCS import cannot silently become a clusterset DNS blackhole while the
///   rest of the inventory is present — and so an absent MCS CRD (empty index)
///   fails closed.
pub(crate) fn backend_target_missing(
    acc: &K8sAccumulator,
    kind: BackendKind,
    namespace: &str,
    name: &str,
    port: u16,
) -> bool {
    match kind {
        BackendKind::Service => {
            acc.has_observed_services()
                && (!acc.service_exists(namespace, name)
                    || !acc.service_port_exists(namespace, name, port))
        }
        BackendKind::ServiceImport => {
            resolve_service_import_port(acc, namespace, name, Some(port)).is_err()
        }
    }
}

/// Resolve an explicit or derived TCP port for one collected `ServiceImport`.
///
/// A missing `backendRef.port` is accepted only when the import exposes exactly
/// one valid TCP port. This follows the Gateway API custom-backend derivation
/// contract without inheriting the core-Service HTTP/gRPC defaults.
pub(crate) fn resolve_service_import_port(
    acc: &K8sAccumulator,
    namespace: &str,
    name: &str,
    requested_port: Option<u16>,
) -> Result<u16, ServiceImportPortError> {
    let Some(ports) = acc.service_import_port_index(namespace, name) else {
        return Err(ServiceImportPortError::BackendNotFound);
    };
    resolve_service_import_port_entries(ports, requested_port)
}

fn resolve_service_import_port_entries(
    ports: &HashMap<u16, ServiceImportPort>,
    requested_port: Option<u16>,
) -> Result<u16, ServiceImportPortError> {
    if let Some(requested_port) = requested_port {
        return match ports.get(&requested_port).map(|entry| entry.protocol) {
            Some(ServiceImportPortProtocol::Tcp) => Ok(requested_port),
            Some(ServiceImportPortProtocol::Unsupported) => {
                Err(ServiceImportPortError::UnsupportedProtocol)
            }
            None => Err(ServiceImportPortError::BackendNotFound),
        };
    }

    let mut tcp_ports = ports.iter().filter_map(|(port, entry)| {
        (entry.protocol == ServiceImportPortProtocol::Tcp).then_some(*port)
    });
    let Some(port) = tcp_ports.next() else {
        return if ports.is_empty() {
            Err(ServiceImportPortError::BackendNotFound)
        } else {
            Err(ServiceImportPortError::UnsupportedProtocol)
        };
    };
    if tcp_ports.next().is_some() {
        return Err(ServiceImportPortError::BackendNotFound);
    }
    Ok(port)
}

pub(crate) fn service_import_port_error_message(
    namespace: &str,
    name: &str,
    requested_port: Option<u16>,
    error: ServiceImportPortError,
) -> String {
    match (error, requested_port) {
        (ServiceImportPortError::UnsupportedProtocol, Some(port)) => format!(
            "backendRef ServiceImport {namespace:?}/{name:?} port \"{port}\" uses an unsupported \
             protocol"
        ),
        (ServiceImportPortError::UnsupportedProtocol, None) => format!(
            "backendRef ServiceImport {namespace:?}/{name:?} does not expose a supported TCP port"
        ),
        (ServiceImportPortError::BackendNotFound, Some(port)) => {
            format!("backendRef ServiceImport {namespace:?}/{name:?} port \"{port}\" was not found")
        }
        (ServiceImportPortError::BackendNotFound, None) => format!(
            "backendRef ServiceImport {namespace:?}/{name:?} must expose exactly one TCP port \
             when backendRefs[].port is omitted"
        ),
    }
}

pub(crate) fn message_is_unsupported_backend_protocol(message: &str) -> bool {
    message_is_external_name_backend(message)
        || (message.contains("backendRef ServiceImport")
            && (message.contains("unsupported protocol")
                || message.contains("does not expose a supported TCP port")))
}

/// A backendRef whose direct EndpointSlice expansion exceeds Ferrum's
/// per-upstream target limit (`MAX_TARGETS_PER_UPSTREAM`) after deduplicating
/// on `(address, port)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TooManyBackendTargets {
    pub(crate) kind: BackendKind,
    pub(crate) namespace: String,
    pub(crate) name: String,
}

/// Materialize one authorized, port-resolved backend into route backends.
///
/// Service targets may expand onto ready EndpointSlice addresses when pod
/// discovery is enabled; a selector-backed ClusterIP Service expands only with
/// `pin_cluster_ip_endpoints` (session persistence, see
/// `core::service_endpoint_expansion`). When expansion is empty,
/// ClusterIP Services fall back to Service DNS on `backendRefs[].port`
/// (kube-proxy maps it), while
/// headless Services fall back to Service DNS on `targetPort` because CoreDNS
/// returns pod IPs that listen on the container port. ServiceImport targets
/// expand onto MCS-labeled EndpointSlices when present; otherwise they use
/// ClusterSet DNS.
///
/// When a headless/selector-less Service or ServiceImport expands to more than
/// `MAX_TARGETS_PER_UPSTREAM` distinct `(address, port)` targets, this returns
/// `Err(TooManyBackendTargets)` so the caller refuses that route rather than
/// silently truncating or publishing an Upstream every data plane would reject.
pub(crate) fn materialize_backend(
    acc: &K8sAccumulator,
    kind: BackendKind,
    namespace: &str,
    name: &str,
    port: u16,
    weight: u32,
    pin_cluster_ip_endpoints: bool,
) -> Result<Vec<RouteBackend>, TooManyBackendTargets> {
    match kind {
        BackendKind::Service => {
            match acc.service_endpoint_expansion(
                namespace,
                name,
                port,
                weight,
                pin_cluster_ip_endpoints,
            ) {
                Ok(endpoint_backends) if !endpoint_backends.is_empty() => {
                    return Ok(endpoint_backends);
                }
                Err(super::core::ServiceEndpointFallback::TooManyDirectEndpoints) => {
                    return Err(TooManyBackendTargets {
                        kind,
                        namespace: namespace.to_string(),
                        name: name.to_string(),
                    });
                }
                Ok(_) | Err(_) => {}
            }
            // Headless Services resolve to pod IPs via DNS; dial targetPort.
            // ClusterIP Services keep `port` so kube-proxy can DNAT it.
            let dial_port = acc.service_dns_fallback_dial_port(namespace, name, port);
            Ok(vec![RouteBackend {
                host: backend_dns_name(kind, name, namespace, &acc.options.cluster_domain),
                port: dial_port,
                weight,
                service_namespace: Some(namespace.to_string()),
                service_name: Some(name.to_string()),
                service_port: Some(port),
            }])
        }
        BackendKind::ServiceImport => {
            match acc.endpoint_route_backends_for_service_import(namespace, name, port, weight) {
                Ok(endpoint_backends) if !endpoint_backends.is_empty() => {
                    return Ok(endpoint_backends);
                }
                Err(super::core::ServiceEndpointFallback::TooManyDirectEndpoints) => {
                    return Err(TooManyBackendTargets {
                        kind,
                        namespace: namespace.to_string(),
                        name: name.to_string(),
                    });
                }
                Ok(_) | Err(_) => {}
            }
            // Do not stamp Service identity tags: BackendTLSPolicy /
            // BackendLBPolicy attach to core Services only, and a same-named
            // local Service must not inherit policy from an Import backend.
            Ok(vec![RouteBackend {
                host: backend_dns_name(kind, name, namespace, &acc.options.cluster_domain),
                port,
                weight,
                service_namespace: None,
                service_name: None,
                service_port: None,
            }])
        }
    }
}

/// Status-side view of backend inventories used by `ResolvedRefs` planning.
///
/// Mirrors translator indexes so status and traffic share one predicate.
pub(crate) struct BackendRefStatusInventory<'a> {
    pub services_by_ns_name: &'a std::collections::HashMap<(&'a str, &'a str), &'a K8sObject>,
    pub service_imports_by_ns_name:
        &'a std::collections::HashMap<(&'a str, &'a str), &'a K8sObject>,
    pub has_any_service: bool,
    /// The translation's EndpointSlice attribution verdicts.
    pub endpoint_slices: &'a EndpointSliceGuard,
}

/// One unresolved `backendRef`: its `ResolvedRefs` reason plus, for
/// `RefNotPermitted`, which check refused it. A missing ReferenceGrant and an
/// EndpointSlice attribution refusal share the reason, but only the first can
/// be lifted by a grant, so status names the cause (issue #7806).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UnresolvedBackendRef {
    pub(crate) reason: &'static str,
    /// Human-readable cause naming the backendRef; `None` when the reason
    /// alone says it.
    pub(crate) detail: Option<String>,
}

impl UnresolvedBackendRef {
    fn reason(reason: &'static str) -> Self {
        Self {
            reason,
            detail: None,
        }
    }
}

/// Shared `ResolvedRefs` reason, and its cause, for one non-zero-weight
/// `backendRef`.
///
/// Returns `None` when the ref is resolved. Reasons match Gateway API
/// `RouteConditionReason` vocabulary (`InvalidKind`, `RefNotPermitted`,
/// `BackendNotFound`, `UnsupportedProtocol` — the last also for an
/// `ExternalName` Service, which translation refuses). A Service whose
/// EndpointSlices reach outside its namespace, or a selector-less one whose
/// slices cannot be checked, is `RefNotPermitted`, from the same
/// [`EndpointSliceGuard`] translation enforced.
///
/// Kind capability uses the same Route-kind predicate as translation, so a
/// present `ServiceImport` stays `InvalidKind` on UDPRoute. ReferenceGrant is
/// evaluated only after that capability gate.
///
/// `reference_grant_allows` receives `(to_namespace, to_group, to_kind, to_name)`.
pub(crate) fn unresolved_backend_ref<'a, F>(
    route: &K8sObject,
    backend_ref: &Value,
    inventory: &BackendRefStatusInventory<'a>,
    mut reference_grant_allows: F,
) -> Option<UnresolvedBackendRef>
where
    F: FnMut(&str, &str, &str, Option<&str>) -> bool,
{
    let to_group = backend_ref
        .get("group")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let to_kind = backend_ref
        .get("kind")
        .and_then(Value::as_str)
        .unwrap_or("Service");
    // Route-kind capability shares the translator predicate: a present
    // ServiceImport stays InvalidKind on UDPRoute even when inventory and a
    // ReferenceGrant would otherwise authorize it.
    let Ok(backend_kind) = classify_backend_kind_for_route(route.kind.as_str(), to_group, to_kind)
    else {
        return Some(UnresolvedBackendRef::reason("InvalidKind"));
    };

    let backend_namespace = backend_ref
        .get("namespace")
        .and_then(Value::as_str)
        .unwrap_or(&route.metadata.namespace);
    let backend_name = backend_ref.get("name").and_then(Value::as_str);

    if backend_namespace != route.metadata.namespace
        && !reference_grant_allows(
            backend_namespace,
            backend_kind.group(),
            backend_kind.kind(),
            backend_name,
        )
    {
        return Some(UnresolvedBackendRef {
            reason: "RefNotPermitted",
            detail: Some(format!(
                "backendRef to {} {backend_namespace:?}/{:?} in another namespace has no \
                 ReferenceGrant permitting it",
                backend_kind.kind(),
                backend_name.unwrap_or_default()
            )),
        });
    }

    let requested_port = backend_ref
        .get("port")
        .and_then(Value::as_u64)
        .and_then(|port| u16::try_from(port).ok());

    match backend_kind {
        BackendKind::Service => {
            let backend_port =
                requested_port.unwrap_or(if route.kind == "GRPCRoute" { 50051 } else { 80 });
            if !inventory.has_any_service {
                return None;
            }
            let Some(backend_name) = backend_name else {
                return Some(UnresolvedBackendRef::reason("BackendNotFound"));
            };
            let Some(service) = inventory
                .services_by_ns_name
                .get(&(backend_namespace, backend_name))
            else {
                return Some(UnresolvedBackendRef::reason("BackendNotFound"));
            };
            if service_object_is_external_name(service) {
                return Some(UnresolvedBackendRef::reason("UnsupportedProtocol"));
            }
            if let Some(refusal) = inventory.endpoint_slices.refusal(
                &route.metadata.namespace,
                backend_namespace,
                backend_name,
            ) {
                return Some(UnresolvedBackendRef {
                    reason: "RefNotPermitted",
                    detail: Some(format!(
                        "{}; a ReferenceGrant does not apply",
                        endpoint_slice_backend_message(backend_namespace, backend_name, refusal)
                    )),
                });
            }
            if !object_has_numeric_port(service, backend_port) {
                return Some(UnresolvedBackendRef::reason("BackendNotFound"));
            }
        }
        BackendKind::ServiceImport => {
            let Some(backend_name) = backend_name else {
                return Some(UnresolvedBackendRef::reason("BackendNotFound"));
            };
            let Some(import) = inventory
                .service_imports_by_ns_name
                .get(&(backend_namespace, backend_name))
            else {
                return Some(UnresolvedBackendRef::reason("BackendNotFound"));
            };
            match resolve_service_import_object_port(import, requested_port) {
                Ok(_) => {}
                Err(ServiceImportPortError::BackendNotFound) => {
                    return Some(UnresolvedBackendRef::reason("BackendNotFound"));
                }
                Err(ServiceImportPortError::UnsupportedProtocol) => {
                    return Some(UnresolvedBackendRef::reason("UnsupportedProtocol"));
                }
            }
        }
    }

    None
}

fn resolve_service_import_object_port(
    object: &K8sObject,
    requested_port: Option<u16>,
) -> Result<u16, ServiceImportPortError> {
    let mut ports = HashMap::new();
    for entry in object
        .spec
        .get("ports")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let Some(port) = entry
            .get("port")
            .and_then(Value::as_u64)
            .and_then(|port| u16::try_from(port).ok())
            .filter(|port| *port != 0)
        else {
            continue;
        };
        record_service_import_port(&mut ports, port, service_import_port_entry(entry));
    }
    resolve_service_import_port_entries(&ports, requested_port)
}

fn service_import_port_entry(port_entry: &Value) -> ServiceImportPort {
    ServiceImportPort {
        protocol: match port_entry.get("protocol") {
            None => ServiceImportPortProtocol::Tcp,
            Some(Value::String(protocol)) if protocol == "TCP" => ServiceImportPortProtocol::Tcp,
            Some(_) => ServiceImportPortProtocol::Unsupported,
        },
        name: string_field(port_entry, "name")
            .filter(|name| !name.is_empty())
            .map(ToOwned::to_owned),
    }
}

fn record_service_import_port(
    ports: &mut HashMap<u16, ServiceImportPort>,
    port: u16,
    incoming: ServiceImportPort,
) {
    match ports.entry(port) {
        Entry::Occupied(mut occupied) => {
            let existing = occupied.get_mut();
            if existing.protocol != incoming.protocol {
                existing.protocol = ServiceImportPortProtocol::Unsupported;
            }
            if existing.name != incoming.name {
                // Two entries for one port number disagreeing on the name give
                // no unambiguous EndpointSlice mapping; fall back to the
                // ClusterSet DNS target rather than guessing one.
                existing.name = None;
            }
        }
        Entry::Vacant(vacant) => {
            vacant.insert(incoming);
        }
    }
}

fn object_has_numeric_port(object: &K8sObject, port: u16) -> bool {
    object
        .spec
        .get("ports")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .any(|entry| entry.get("port").and_then(Value::as_u64) == Some(u64::from(port)))
}

/// Collect MCS `ServiceImport` port inventory for backendRef resolution.
pub(crate) fn collect_service_import(
    acc: &mut K8sAccumulator,
    object: &K8sObject,
) -> Result<(), K8sTranslateError> {
    let ports = object
        .spec
        .get("ports")
        .and_then(Value::as_array)
        .map(|arr| arr.as_slice())
        .unwrap_or(&[]);
    let mut port_numbers = HashMap::new();
    for port_entry in ports {
        let Some(raw) = port_entry.get("port").and_then(Value::as_u64) else {
            continue;
        };
        // Reuse the same 1..=65535 port gate as Service collection.
        let port = super::port_from_u64(object, raw, "ServiceImport.spec.ports[].port")?;
        record_service_import_port(
            &mut port_numbers,
            port,
            service_import_port_entry(port_entry),
        );
    }
    acc.record_service_import_ports(
        object.metadata.namespace.clone(),
        object.metadata.name.clone(),
        port_numbers,
    );
    Ok(())
}
