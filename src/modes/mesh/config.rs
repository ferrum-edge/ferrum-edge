//! Internal mesh data model (Layer 2 of the mesh expansion).
//!
//! These types deliberately mirror Istio CRD vocabulary so the Phase B/C
//! translation layer can be near-1:1. Every type carries `#[serde(default)]`
//! on optional collections and `skip_serializing_if` on `Option`/`Vec` so
//! that a non-mesh `GatewayConfig` round-trips byte-identical (no extra
//! keys appear in the serialised JSON / YAML).
//!
//! All types are namespace-scoped (`namespace: String`) — same convention
//! as `Proxy`, `Consumer`, `Upstream` in [`crate::config::types`]. The
//! mesh subsystem will share the same `FERRUM_NAMESPACE` mechanism so a
//! single gateway instance only loads its own namespace's mesh resources.

use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt;
use std::net::IpAddr;

use crate::identity::spiffe::{SpiffeId, TrustDomain};
use crate::identity::{JwtAuthority as IdentityJwtAuthority, TrustBundle as IdentityTrustBundle};

/// Application-layer protocol classification for mesh ports.
///
/// Mirrors Istio's `appProtocol` field on `Service` ports + endpoints. Phase
/// A serialises lowercase ("http", "http2", "grpc", "tcp", "tls", "udp",
/// "dtls", "mongo", "redis", "mysql", "postgres", "unknown").
///
/// `Udp` is a distinct L4 transport: it is NOT HTTP-family (no HTTP route
/// materialization) and NOT part of the raw-TCP stream lane (REDIRECT /
/// `SO_ORIGINAL_DST` capture does not apply to UDP). It partitions out of both
/// the HTTP-family and TCP-stream port predicates so a Service `protocol: UDP`
/// port is never mis-classified as HTTP (its prior fate as `Unknown`).
///
/// `Dtls` is the SAME L4 transport as `Udp` — every UDP-family predicate
/// (`is_udp_mesh_protocol`, `service_udp_stream_ports`, the mesh-DNS carve-out)
/// treats the two identically, so DTLS ports partition out of the HTTP-family
/// and raw-TCP lanes exactly like plain UDP. The variant exists so a NodeWaypoint
/// UDP listener knows to TERMINATE frontend DTLS on that port instead of
/// relaying opaque datagrams (issue #3286). It is sourced from an
/// `appProtocol: dtls` / port-name hint on a `protocol: UDP` Kubernetes Service
/// port (or the equivalent Istio `ServiceEntry`/`Sidecar` port protocol); a
/// `protocol: TCP` port can never become `Dtls`. Datagram-over-mesh egress
/// (Ambient/Sidecar capture) keeps relaying DTLS OPAQUELY — the mesh never
/// terminates the inner DTLS on that path.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AppProtocol {
    Http,
    Http2,
    Grpc,
    Tcp,
    Tls,
    Udp,
    Dtls,
    Mongo,
    Redis,
    Mysql,
    Postgres,
    #[default]
    Unknown,
}

// ── Workload ──────────────────────────────────────────────────────────────

/// A single workload registered with the mesh.
///
/// `Workload` is the unit of identity — every SVID is issued to one workload.
/// The `selector` describes how the workload is matched at attestation time
/// (K8s labels, VM tags, or static), the `service_name` is the logical
/// service it participates in.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Workload {
    pub spiffe_id: SpiffeId,
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object")]
    pub selector: WorkloadSelector,
    pub service_name: String,
    /// Namespace of the [`MeshService`] this workload attaches to when it
    /// differs from [`Self::namespace`].
    ///
    /// Same-namespace attachments leave this `None` and resolve through
    /// [`Self::attached_service_namespace`]. Cross-namespace Istio
    /// `WorkloadEntry.service` hosts set this to the authoritative target
    /// Service namespace after ReferenceGrant + Service existence checks so
    /// identity (`namespace` / SPIFFE) stays on the WorkloadEntry while
    /// attachment matching / MeshService linking use the Service namespace.
    /// Carried on native / xDS workloads carriers for CP↔DP parity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_namespace: Option<String>,
    /// Workload IPs or DNS names. Istio `WorkloadEntry.address` maps here;
    /// K8s pod IPs land here once the reconciler wires pod watching.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub addresses: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub ports: Vec<WorkloadPort>,
    pub trust_domain: TrustDomain,
    pub namespace: String,
    /// Istio network label for multi-network routing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    /// Cluster name for CP-to-CP exchange and VM workloads.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cluster: Option<String>,
    /// Istio `WorkloadEntry.weight` — load-balancing weight for traffic
    /// splitting between multiple workloads of the same service. Absent
    /// here means "use the default" — equivalent to today's behavior. A
    /// value of `0` is accepted (Istio "no traffic" / drain). Capped at
    /// `MAX_TARGET_WEIGHT` (65_535) at translation time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub weight: Option<u32>,
    /// Istio `WorkloadEntry.locality` — slash-delimited
    /// `region/zone/subzone` string consumed by locality-aware routing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locality: Option<String>,
    /// Istio `WorkloadEntry.serviceAccount` — kept separately from
    /// `spiffe_id` so introspection and audit don't need to parse the
    /// SPIFFE path. None when the source omits it; the SPIFFE translation
    /// still falls back to `"default"` for SVID issuance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_account: Option<String>,
    /// Kubernetes pod UID (`metadata.uid`) for per-pod K8s workloads; `None`
    /// for WorkloadEntry/VM workloads that have no pod identity. Node-waypoint
    /// per-pod policy scoping keys a pod's scope by this exact UID so pods that
    /// share a service account (and therefore a SPIFFE ID) but carry different
    /// labels are scoped independently instead of collapsed to one merged scope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pod_uid: Option<String>,
    /// Destination NodeWaypoint endpoint for the node hosting this workload.
    /// NodeWaypoint secured transport dials this endpoint over HBONE and pins
    /// `spiffe_id`, while the CONNECT authority remains the selected workload
    /// address/app port. Missing metadata must fail closed once the secured
    /// NodeWaypoint transport is enabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_optional_object")]
    pub node_waypoint: Option<NodeWaypointEndpoint>,
    /// Runtime-only RESERVED remote-cluster provenance marker: `true` iff this
    /// workload was ingested from a REMOTE cluster's discovery slice. Set by
    /// [`crate::modes::mesh::multicluster::tag_remote_workloads`] at the DP-side
    /// remote-poll ingestion point (which KNOWS the source is the remote slice),
    /// NOT inferred from `cluster` name equality — an Istio WorkloadEntry
    /// translation can stamp a `cluster` that doesn't equal the configured
    /// `RemoteCluster.name`, which would leave a genuinely-remote endpoint
    /// classified LOCAL. The service discoverer copies this provenance into the
    /// un-spoofable `mesh.remote=true` target tag that strict local-first locality
    /// LB keys on. `#[serde(skip)]` (NOT `serde(default)` with skip-if): it is a
    /// DP-local ingestion artifact and must NEVER ride a wire/file payload — a
    /// remote CP or operator file could otherwise forge it; the marker is only
    /// ever set locally, after `fetch()`, by the remote-poll loop.
    #[serde(skip)]
    pub remote_provenance: bool,
    /// How a mesh peer reaches this workload's own data plane (issue #7500):
    /// a Ferrum Sidecar in the pod (`sidecar_mtls`: SVID-mTLS HTTP/2 to its
    /// inbound `:15006`) or an ambient HBONE terminator (`hbone`: HTTP/2
    /// CONNECT over mTLS to `:15008`). A ServiceWaypoint reads it to dial a
    /// bound Service's backing workload over the transport that workload
    /// actually terminates. Absent means unknown: the ServiceWaypoint keeps
    /// HBONE (the ambient default), which a Sidecar-only pod refuses at the
    /// HBONE capability check (fail closed, never plaintext). The Kubernetes
    /// translator sets `sidecar_mtls` for a pod the Ferrum injector marked
    /// (`ferrum.io/injected: "true"`) and `hbone` for an
    /// `istio.io/dataplane-mode: ambient` pod; native/file authors set it
    /// explicitly. It is a dispatch hint only and widens no authorization:
    /// the selected transport still pins the workload's SPIFFE identity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mesh_transport: Option<WorkloadMeshTransport>,
}

/// Transport a mesh peer uses to reach a workload's own data plane
/// ([`Workload::mesh_transport`], issue #7500).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkloadMeshTransport {
    /// A Ferrum Sidecar: SVID-mTLS HTTP/2 to its inbound `:15006`.
    SidecarMtls,
    /// An ambient HBONE terminator: HTTP/2 CONNECT over mTLS to `:15008`.
    Hbone,
}

impl Workload {
    /// Namespace of the MeshService this workload participates in.
    ///
    /// Cross-namespace WorkloadEntry attachments stamp
    /// [`Self::service_namespace`]; every other path (Pods, same-namespace
    /// WorkloadEntry, native/xDS authors that omit the field) falls back to
    /// [`Self::namespace`].
    pub fn attached_service_namespace(&self) -> &str {
        self.service_namespace
            .as_deref()
            .unwrap_or(self.namespace.as_str())
    }
}

/// A NodeWaypoint trusted to assert HBONE source workload identity, together
/// with the exact identities it actually fronts (issue #4274).
///
/// The identity list is what makes a cross-namespace inventory entry safe: a
/// source-node waypoint legitimately asserts pods in namespaces other than its
/// own, but ONLY the pods enrolled on its node. Carrying the assertor SPIFFE ID
/// alone forced the data plane back onto a namespace-blind "trusted peer may
/// assert anything" rule.
///
/// An entry whose `asserts` set is empty authorizes NOTHING — the data plane
/// fails closed rather than widening to the assertor's namespace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeWaypointAssertor {
    /// Exact SPIFFE ID of the asserting NodeWaypoint.
    pub spiffe_id: SpiffeId,
    /// Exact workload SPIFFE IDs this NodeWaypoint fronts, derived from
    /// scope-authorized `Workload.node_waypoint` bindings.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub asserts: Vec<SpiffeId>,
}

/// Destination NodeWaypoint transport endpoint for a workload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeWaypointEndpoint {
    /// IP or DNS name of the destination NodeWaypoint instance that owns the
    /// selected workload's node. This is the outer TCP/TLS dial target.
    pub address: String,
    /// HBONE listener port on `address`. Defaults to Istio's standard 15008
    /// when omitted so older explicit endpoints can stay compact.
    #[serde(
        default = "default_node_waypoint_hbone_port",
        skip_serializing_if = "is_default_node_waypoint_hbone_port"
    )]
    pub hbone_port: u16,
    /// Exact SPIFFE ID expected in the destination NodeWaypoint's server SVID.
    pub spiffe_id: SpiffeId,
    /// Kubernetes node name that owns this NodeWaypoint endpoint, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_name: Option<String>,
    /// Kubernetes node UID that owns this NodeWaypoint endpoint, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_uid: Option<String>,
    /// Network/locality identity for multi-network selection, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    /// Cluster identity for multi-cluster routing, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cluster: Option<String>,
}

impl NodeWaypointEndpoint {
    /// Whether `other` names the same HBONE next hop: the dial address, the
    /// port, and the SVID pinned on it. The node, network and cluster fields
    /// describe the endpoint and change nothing about the connection.
    pub fn is_same_hop(&self, other: &Self) -> bool {
        self.address == other.address
            && self.hbone_port == other.hbone_port
            && self.spiffe_id == other.spiffe_id
    }
}

pub fn default_node_waypoint_hbone_port() -> u16 {
    crate::modes::mesh::hbone::ISTIO_HBONE_PORT
}

fn is_default_node_waypoint_hbone_port(port: &u16) -> bool {
    *port == default_node_waypoint_hbone_port()
}

/// A port advertised by a workload.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkloadPort {
    pub port: u16,
    #[serde(default)]
    pub protocol: AppProtocol,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

/// Selector for workload matching. Empty `labels` matches any workload.
///
/// Closed grammar: an empty selector matches EVERY workload, so a misspelled
/// `labels` key inside a [`PolicyScope::WorkloadSelector`] would silently
/// widen a targeted authorization policy onto the whole mesh. Rejecting the
/// unknown member is the only way that spelling stays visible.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkloadSelector {
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub labels: HashMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
}

impl WorkloadSelector {
    /// Istio policy scopes only treat a selector with at least one label as
    /// workload-specific. An absent, null, or explicitly empty selector is a
    /// namespace/mesh default for PeerAuthentication precedence.
    #[inline]
    pub fn has_labels(&self) -> bool {
        !self.labels.is_empty()
    }
}

// ── MeshService ───────────────────────────────────────────────────────────

/// A logical service. Workloads are referenced by SPIFFE ID.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshService {
    pub name: String,
    pub namespace: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub ports: Vec<ServicePort>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub workloads: Vec<WorkloadRef>,
    /// Per-port overrides for service-level protocol classification.
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub protocol_overrides: HashMap<u16, AppProtocol>,
    /// The service's virtual IPs (Kubernetes `spec.clusterIPs`, including
    /// dual-stack secondaries; headless services carry none). Raw-TCP egress
    /// maps a captured connection's `SO_ORIGINAL_DST` `(ip, port)` to a
    /// service strictly through these — there is no Host header on a raw
    /// stream, and a port number alone is never enough to pick a service
    /// (two services may share one). Populated by the K8s translator from
    /// the Service spec; file-source operators set it directly. Optional:
    /// HTTP-family routing never consults it. A TCP-family port on a VIP-less
    /// (headless) service gets no VIP route; direct pod-IP dials to its
    /// workloads are still routed by workload address.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cluster_ips: Vec<String>,
    /// Kubernetes Service `metadata.uid` when translated from a cluster
    /// object. Carried on the MeshSlice CP↔DP / native mesh wire so the data
    /// plane can stamp `Upstream.k8s_service_uid` and isolate H1 pending-
    /// admission lanes across delete/recreate of the same `(namespace, name)`
    /// (issue #3778). Absent for native/file sources that omit the field.
    ///
    /// Not an admin OpenAPI Upstream field — MeshService is mesh/slice
    /// transport, not the public Upstream config schema. Optional on native
    /// MeshSlice JSON so operators/tests can supply a carrier when needed;
    /// Kubernetes translation stamps it from `metadata.uid`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<String>,
    /// Opt this service in to RFC 3986 path parameters (`;jsessionid=…`,
    /// matrix parameters) on the HTTP-family routes mesh mode materialises
    /// for it: the outbound routes every client sidecar or node proxy builds
    /// towards it, the local Sidecar inbound routes, and the Sidecar
    /// `ingress[]` listener routes it owns. Each such proxy gets
    /// `allow_path_parameters: true`. Default `false`: a `;` request to the
    /// service is refused with `400 path_parameter` (GHSA-fcqw-793q-wg5x).
    ///
    /// The opt-in only lifts the per-proxy refusal. The re-route check still
    /// applies unchanged: an opted-in request is re-resolved with its
    /// parameters stripped, the same way the request was resolved (mesh
    /// direction, port sibling, listener), and refused when that path
    /// belongs to a different route. Kubernetes translation sets it from
    /// the Service annotation `ferrum.io/allow-path-parameters: "true"`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_path_parameters: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServicePort {
    pub port: u16,
    #[serde(default)]
    pub protocol: AppProtocol,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Kubernetes `Service.spec.ports[].targetPort` — the container port the
    /// service forwards to. `IntOrString`: a numeric container port or a named
    /// container port. Absent means `port` on every path (K8s rule; see
    /// [`resolve_service_backend_port`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_port: Option<ServiceTargetPort>,
}

/// Kubernetes `targetPort` is an `IntOrString`: either an explicit container
/// port number, or the name of a container port resolved against the workload.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ServiceTargetPort {
    Number(u16),
    Name(String),
}

/// Resolve a Service port's `targetPort` to a backend (container) port when it
/// yields a usable one: a non-zero numeric targetPort, or a named targetPort
/// that matches one of `workload_ports`. Returns `None` when no targetPort is
/// declared, a numeric one is zero, or a named one doesn't resolve. Paths that
/// resolve a Service port against a workload use
/// [`resolve_service_backend_port`], which adds the absent-means-service-port
/// rule; this lower-level form is for ServiceEntry ports with no workload.
pub(crate) fn resolve_target_port(
    target_port: Option<&ServiceTargetPort>,
    workload_ports: &[WorkloadPort],
) -> Option<u16> {
    match target_port {
        Some(ServiceTargetPort::Number(n)) if *n != 0 => Some(*n),
        Some(ServiceTargetPort::Name(name)) => workload_ports
            .iter()
            .find(|wp| wp.name.as_deref() == Some(name.as_str()))
            .map(|wp| wp.port),
        _ => None,
    }
}

/// The ONE Kubernetes rule for the backend (container) port a Service port
/// forwards to on a given workload (issue #7236). Every path that turns a
/// Service port into a workload dial or a local backend uses it: outbound
/// Sidecar/Ambient targets, raw-TCP by-workload upstreams, east-west and
/// NodeWaypoint targets, mesh authz destination scopes, and Sidecar inbound.
///
/// - A DECLARED `targetPort` is authoritative: a non-zero number is used
///   as-is (no matching `containerPort` is needed), a name resolves against
///   `workload_ports`. One that does not yield a usable port returns `None`
///   and the caller skips the workload (fail closed) rather than guessing.
/// - An ABSENT `targetPort` means the service port, exactly as the Kubernetes
///   API server defaults it. The workload's container-port names or numbers are
///   never consulted.
///
/// `None` also covers a zero service port. The Kubernetes API always sets
/// `targetPort`, so only native/file/xDS-authored services reach the absent arm.
pub(crate) fn resolve_service_backend_port(
    service_port: u16,
    target_port: Option<&ServiceTargetPort>,
    workload_ports: &[WorkloadPort],
) -> Option<u16> {
    match target_port {
        Some(_) => resolve_target_port(target_port, workload_ports),
        None => Some(service_port),
    }
    .filter(|port| *port != 0)
}

impl ServicePort {
    /// [`resolve_service_backend_port`] for this Service port.
    pub(crate) fn backend_port_for(&self, workload_ports: &[WorkloadPort]) -> Option<u16> {
        resolve_service_backend_port(self.port, self.target_port.as_ref(), workload_ports)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkloadRef {
    pub spiffe_id: SpiffeId,
}

// ── MeshPolicy ────────────────────────────────────────────────────────────

/// Identity-based authorization policy. Mirrors Istio AuthorizationPolicy.
///
/// The whole authorization grammar below is CLOSED (`deny_unknown_fields` on
/// every nested matcher). An unrecognized member is a misspelling, and every
/// misspelling here removes a restriction the operator wrote: `not_paths`
/// typed `not_path` deserializes as an unconstrained rule, `action` typed
/// `actoin` used to fall back to the `Allow` default. Silently discarding a
/// restriction widens the effective policy, so it fails admission instead —
/// the same contract the plugin's root key set has carried since #4525.
/// Kubernetes/xDS translation builds these values programmatically and is
/// unaffected.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshPolicy {
    pub name: String,
    pub namespace: String,
    pub scope: PolicyScope,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub rules: Vec<MeshRule>,
}

/// Closed like the rest of the grammar (issue #6616): `deny_unknown_fields`
/// rejects an unrecognized member beside a struct variant's fields, and the
/// field-less `mesh_wide` variant rejects any member besides `kind` through
/// `deserialize_closed_unit_variant` (serde's internally tagged unit
/// variants otherwise drain and ignore every remaining member).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum PolicyScope {
    WorkloadSelector {
        #[serde(deserialize_with = "crate::util::json_object::deserialize_object")]
        selector: WorkloadSelector,
    },
    Namespace {
        namespace: String,
    },
    /// Istio `AuthorizationPolicy.spec.targetRefs` attachment scope.
    ///
    /// A policy matches when **any** attachment applies (OR). Attachments are
    /// resolved at translation time against the resource graph; unsupported
    /// group/kind combinations and selector+targetRefs exclusivity fail closed
    /// before a `MeshPolicy` is emitted. Do not broaden these into namespace
    /// or mesh-wide scope when a target is missing — omit/reject instead.
    ///
    /// **Slice retention is OR over the whole list, so retention alone proves
    /// nothing about which attachment matched.** Every runtime consumer must
    /// re-check the exact attachment against its own authoritative evidence
    /// ([`WaypointAttachment::matches`] for Gateway/GatewayClass,
    /// [`policy_target_attachment_applies_to_service`] for Service). A policy
    /// listing `{Service reviews, Gateway other-waypoint}` is legitimately
    /// retained at `reviews`' waypoint, and the unmatched Gateway arm must
    /// still not apply to any other destination there.
    TargetRefs {
        attachments: Vec<PolicyTargetAttachment>,
    },
    #[default]
    #[serde(deserialize_with = "deserialize_closed_unit_variant")]
    MeshWide,
}

/// Deserialize the members an internally tagged unit variant carries besides
/// its tag, refusing any. Serde hands the variant the object with its tag
/// (`kind` for `PolicyScope`, `type` for `TagOverrideOperation`) already
/// removed, so an empty object is the only accepted shape.
fn deserialize_closed_unit_variant<'de, D>(deserializer: D) -> Result<(), D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct ClosedUnitVariant;

    impl<'de> serde::de::Visitor<'de> for ClosedUnitVariant {
        type Value = ();

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("an object with no members besides its tag")
        }

        fn visit_unit<E>(self) -> Result<(), E>
        where
            E: serde::de::Error,
        {
            Ok(())
        }

        fn visit_map<A>(self, mut map: A) -> Result<(), A::Error>
        where
            A: serde::de::MapAccess<'de>,
        {
            match map.next_key::<String>()? {
                Some(key) => Err(serde::de::Error::unknown_field(&key, &[])),
                None => Ok(()),
            }
        }
    }

    deserializer.deserialize_any(ClosedUnitVariant)
}

/// Upper bound on `AuthorizationPolicy` / `MeshPolicy` `targetRefs` attachments
/// accepted at the native/file/xDS config boundary (matches the K8s translator).
pub const MAX_POLICY_TARGET_REFS: usize = 16;

/// DNS-1123 subdomain / API-group length bound for TargetRef `group` strings
/// at the native/file and K8s translation boundaries.
pub const MAX_POLICY_TARGET_REF_GROUP_LEN: usize = 253;

/// Kubernetes kind-name length bound for TargetRef `kind` strings.
pub const MAX_POLICY_TARGET_REF_KIND_LEN: usize = 63;

/// TargetRef resource name length bound (DNS-1123 subdomain; same ceiling as
/// the WaypointGatewayClass ECDS carrier).
pub const MAX_POLICY_TARGET_REF_NAME_LEN: usize = 253;

/// TargetRef namespace length bound (reuses the shared Ferrum namespace ceiling).
pub const MAX_POLICY_TARGET_REF_NAMESPACE_LEN: usize = crate::config::types::MAX_NAMESPACE_LENGTH;

/// One resolved `AuthorizationPolicy` / policy `targetRefs[]` attachment.
///
/// Captures the concrete resource the policy attaches to. Attachments carry
/// resource IDENTITY only — never selector labels: membership is always exact
/// namespace/name (or exact waypoint name / gateway class), so two Services
/// that happen to share a pod selector can never inherit each other's policies.
///
/// Istio's supported attachment set (`Gateway`, `GatewayClass`, `Service`,
/// `ServiceEntry`) is deliberately NOT fully modelled here: `ServiceEntry`
/// attachments are refused at translation because Ferrum has no ServiceEntry ↔
/// waypoint association model, and an accepted-but-inert security policy is
/// worse than a rejected one. See `docs/mesh.md`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum PolicyTargetAttachment {
    /// `group: ""` / `core`, `kind: Service` — waypoint destination attachment.
    /// Same namespace as the owning policy (Istio contract).
    Service { namespace: String, name: String },
    /// `group: gateway.networking.k8s.io`, `kind: Gateway` — waypoint Gateway.
    /// Same namespace as the owning policy (Istio contract).
    Gateway { namespace: String, name: String },
    /// `group: gateway.networking.k8s.io`, `kind: GatewayClass` (cluster-scoped;
    /// the owning policy must live in the Istio root namespace).
    GatewayClass { name: String },
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshRule {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub from: Vec<PrincipalMatch>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub to: Vec<RequestMatch>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub when: Vec<ConditionMatch>,
    /// Glob patterns over JWT-derived request principals (`iss/sub`).
    ///
    /// Mirrors Istio AuthorizationPolicy `from[].source.requestPrincipals`.
    /// A request matches when its `request_principal` (set by `jwks_auth`
    /// from the validated JWT's `iss/sub`) matches any pattern in this list.
    /// An empty list means "any request principal" (no filter).
    ///
    /// The field is HTTP-only (it exists only where a validated JWT was
    /// parsed). On an L4 session it is unevaluable, so a non-empty list
    /// follows Istio's non-HTTP-port model — see
    /// [`crate::modes::mesh::policy`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub request_principals: Vec<String>,
    /// Istio `from[].source.notRequestPrincipals` — conjunctive negative
    /// match over JWT-derived request principals. When any pattern matches
    /// the request's `request_principal`, the rule fails. When no request
    /// principal is present, the negative match succeeds; this is Istio's
    /// canonical way to match anonymous requests with
    /// `notRequestPrincipals: ["*"]`. That absent-principal rule applies only
    /// where a JWT could have been observed: on an L4 session the field is
    /// unevaluable and follows Istio's non-HTTP-port model instead — see
    /// [`crate::modes::mesh::policy`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub not_request_principals: Vec<String>,
    /// Conjunctive source-negative / IP-block matchers for this rule's
    /// Istio `from[].source`. ANDed with the ORed positive `from` matches.
    /// Defaults empty so the common case (positive principals only) and old
    /// slices round-trip unchanged.
    #[serde(default, skip_serializing_if = "source_negation_is_empty")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object")]
    pub source_negation: SourceNegationMatch,
    /// Synthetic marker for rules that should affect policy accounting but
    /// never match traffic, e.g. Istio ALLOW-without-rules allow-nothing.
    #[serde(default, skip_serializing_if = "is_false")]
    pub never_matches: bool,
    /// Istio `AuthorizationPolicy.spec.action`, applied to this rule.
    ///
    /// REQUIRED on the wire. It carries no `#[serde(default)]` on purpose: a
    /// rule whose action failed to deserialize used to become
    /// [`PolicyAction::Allow`], turning an operator's DENY into a grant with
    /// no diagnostic. `Default` (used by programmatic construction and
    /// `..MeshRule::default()`) still yields `Allow`; the serialized form
    /// always carries the field, so Ferrum's own round trips are unaffected.
    pub action: PolicyAction,
}

pub(crate) fn is_false(value: &bool) -> bool {
    !*value
}

pub(crate) fn is_zero_usize(value: &usize) -> bool {
    *value == 0
}

/// Istio `AuthorizationPolicy.spec.action`.
///
/// Deliberately NOT `Copy`: [`PolicyAction::Custom`] carries the external
/// authorization provider name it delegates to, so the action and its binding
/// can never be separated by a partial clone. Evaluation helpers therefore
/// take `&PolicyAction`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum PolicyAction {
    #[default]
    Allow,
    Deny,
    Audit,
    /// Istio `action: CUSTOM` — delegate the decision to the named
    /// `meshConfig.extensionProviders` entry.
    ///
    /// `provider` is the `spec.provider.name` value, resolved at translation
    /// time against the root-namespace provider registry. Runtime consumers
    /// MUST re-resolve it against the live generation's
    /// [`MeshExtAuthzProvider`] set and DENY when it does not bind — a CUSTOM
    /// policy that cannot reach its provider is never allowed to fall through
    /// to the ALLOW/DENY tiers.
    Custom {
        provider: String,
    },
}

impl PolicyAction {
    /// Whether this action participates in the allow/deny outcome.
    ///
    /// `Audit` is non-enforcing (it only records metadata); everything else,
    /// including `Custom`, can change whether a request is served.
    #[inline]
    pub fn is_enforcing(&self) -> bool {
        !matches!(self, PolicyAction::Audit)
    }

    /// The external authorization provider this action delegates to, if any.
    #[inline]
    pub fn custom_provider(&self) -> Option<&str> {
        match self {
            PolicyAction::Custom { provider } => Some(provider.as_str()),
            _ => None,
        }
    }
}

// ── External authorization providers (meshConfig.extensionProviders) ──────

/// Upper bound on admitted ext-auth providers carried on one mesh generation.
pub const MAX_MESH_EXT_AUTHZ_PROVIDERS: usize = 16;
/// DNS-1123 subdomain ceiling for a provider name / service host.
pub const MAX_MESH_EXT_AUTHZ_NAME_LEN: usize = 253;
/// Upper bound on entries in any single provider header list.
pub const MAX_MESH_EXT_AUTHZ_HEADER_RULES: usize = 32;
/// Upper bound on a forwarded/returned header name.
pub const MAX_MESH_EXT_AUTHZ_HEADER_NAME_LEN: usize = 128;
/// Upper bound on an operator-declared additional header VALUE.
pub const MAX_MESH_EXT_AUTHZ_HEADER_VALUE_LEN: usize = 1024;
/// Upper bound on the provider check `pathPrefix`.
pub const MAX_MESH_EXT_AUTHZ_PATH_PREFIX_LEN: usize = 256;
/// Default provider check timeout when `timeout` is omitted.
pub const MESH_EXT_AUTHZ_DEFAULT_TIMEOUT_MS: u64 = 1_000;
/// Hard ceiling on a provider check timeout.
pub const MESH_EXT_AUTHZ_MAX_TIMEOUT_MS: u64 = 30_000;
/// Hard ceiling on the number of provider response bytes Ferrum will read.
pub const MESH_EXT_AUTHZ_MAX_RESPONSE_BYTES: usize = 64 * 1024;
/// Hard ceiling on `includeRequestBodyInCheck.maxRequestBytes`.
pub const MESH_EXT_AUTHZ_MAX_REQUEST_BODY_BYTES: usize = 1024 * 1024;
/// Concurrent in-flight provider checks per gateway PROCESS.
///
/// One fixed budget, shared by every `mesh_authz` instance and every reload
/// generation (`MESH_EXT_AUTHZ_PERMITS` in `crate::plugins::mesh::ext_authz`).
/// There is no per-provider or per-instance knob, so there is no separate
/// "default" to raise and no hard ceiling to clamp it against — this constant
/// IS the implemented contract, and `docs/mesh.md` documents it as such.
pub const MESH_EXT_AUTHZ_PROCESS_CONCURRENT_CALLS: usize = 128;

/// One admitted Istio `meshConfig.extensionProviders[]` external authorization
/// provider.
///
/// Only the `envoyExtAuthzHttp` shape is representable: Ferrum performs the
/// check as a bounded HTTP request. `envoyExtAuthzGrpc` and every other
/// provider variant are refused at admission with a field-specific diagnostic
/// rather than silently downgraded — an accepted-but-inert CUSTOM policy is a
/// fail-open authorization gap.
///
/// Every field here is already validated and bounded; the runtime precomputes
/// its client state from this value at config publication and performs no
/// per-request parsing or formatting of provider identity.
///
/// Closed (`deny_unknown_fields`, issue #6616) with its nested header and body
/// objects: a misspelled `headers_to_upstream_on_allow` or
/// `include_request_body_in_check` would otherwise build a delegation that
/// forwards or enforces something other than what the provider declared.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshExtAuthzProvider {
    /// `extensionProviders[].name` — the value an `AuthorizationPolicy`
    /// `spec.provider.name` must equal.
    pub name: String,
    /// Resolved check endpoint host (the provider's `service`).
    pub service: String,
    /// Resolved check endpoint port.
    pub port: u16,
    /// Whether the check is dialed over TLS. Non-loopback providers must set
    /// this (or be reached over authenticated mesh transport); see
    /// [`MeshExtAuthzProvider::validate`].
    #[serde(default, skip_serializing_if = "is_false")]
    pub tls: bool,
    /// Istio `pathPrefix`: prefix prepended to the original request path when
    /// building the check request. Always starts with `/` when set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_prefix: Option<String>,
    /// Bounded check timeout in milliseconds.
    pub timeout_ms: u64,
    /// Istio `failOpen`. Default `false`: a timeout, transport error, or
    /// malformed response DENIES.
    #[serde(default, skip_serializing_if = "is_false")]
    pub fail_open: bool,
    /// Istio `statusOnError` — the client-visible status when the check could
    /// not be completed and `fail_open` is false.
    pub status_on_error: u16,
    /// Istio `includeRequestHeadersInCheck` — exact, lowercase request header
    /// names copied into the check request. Credentials (`authorization`,
    /// `cookie`) reach the provider only by being named here.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub include_request_headers_in_check: Vec<String>,
    /// Istio `includeAdditionalHeadersInCheck` — fixed operator-authored
    /// headers added to the check request.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub include_additional_headers_in_check: Vec<MeshExtAuthzHeader>,
    /// Istio `includeRequestBodyInCheck`. `None` means the check carries no
    /// request body at all.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_optional_object")]
    pub include_request_body_in_check: Option<MeshExtAuthzBodyCheck>,
    /// Istio `headersToUpstreamOnAllow` — provider response headers copied
    /// onto the backend-bound request when the check allows.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub headers_to_upstream_on_allow: Vec<String>,
    /// Istio `headersToDownstreamOnDeny` — provider response headers copied
    /// onto the client-visible denial.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub headers_to_downstream_on_deny: Vec<String>,
    /// Istio `headersToDownstreamOnAllow` — provider response headers copied
    /// onto the client-visible response when the check allows.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub headers_to_downstream_on_allow: Vec<String>,
}

/// A fixed operator-authored header added to every check request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshExtAuthzHeader {
    pub name: String,
    pub value: String,
}

/// Istio `includeRequestBodyInCheck`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshExtAuthzBodyCheck {
    /// Maximum number of request body bytes forwarded to the provider.
    pub max_request_bytes: usize,
    /// Istio's `allowPartialMessage`. Ferrum refuses `true` at every admission
    /// boundary: an oversize body is an unconditional client-facing `413`
    /// before the check runs and is never subject to `failOpen`. Kept on the
    /// typed model so a hostile/`true` carrier is still deserialized and
    /// rejected with a field-shaped diagnostic rather than silently dropped.
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_partial_message: bool,
}

/// Hop-by-hop / framing / routing / mesh-identity header names that may never
/// be forwarded to a provider nor written back from one.
///
/// Names are compared after ASCII-lowercasing. `x-ferrum-` prefixed names (with
/// `_` folded to `-`) are reserved gateway assertions and are refused by prefix,
/// not by exact name.
const MESH_EXT_AUTHZ_RESERVED_HEADERS: &[&str] = &[
    "connection",
    "content-length",
    "expect",
    "host",
    "keep-alive",
    "proxy-authenticate",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    // Mesh identity / original-destination signals: rewriting these would let
    // a provider re-target or re-identify the request.
    "baggage",
];

/// Additional names refused for MUTATION (upstream/downstream write-back) but
/// permitted for read-only inclusion in the check request when the operator
/// names them explicitly.
const MESH_EXT_AUTHZ_UNMUTABLE_HEADERS: &[&str] = &["forwarded", "proxy-authorization"];

fn mesh_ext_authz_header_name_is_wellformed(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_MESH_EXT_AUTHZ_HEADER_NAME_LEN
        && name.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

fn mesh_ext_authz_header_is_reserved(lowercase: &str) -> bool {
    MESH_EXT_AUTHZ_RESERVED_HEADERS.contains(&lowercase)
        || mesh_ext_authz_header_has_ferrum_prefix(lowercase)
        || lowercase.starts_with("x-forwarded-")
}

/// `x-ferrum-` gateway assertions are reserved in either spelling: `_` is
/// folded to `-` before the prefix test, because backends that fold the two
/// (CGI, nginx `underscores_in_headers`) read `x_ferrum_hops` as the gateway's
/// `X-Ferrum-Hops` (issue #6128).
fn mesh_ext_authz_header_has_ferrum_prefix(lowercase: &str) -> bool {
    const PREFIX: &[u8] = b"x-ferrum-";
    lowercase
        .as_bytes()
        .get(..PREFIX.len())
        .is_some_and(|head| {
            head.iter()
                .zip(PREFIX)
                .all(|(&byte, &expected)| byte == expected || (byte == b'_' && expected == b'-'))
        })
}

/// Validate a header name that will be COPIED FROM the client request INTO the
/// provider check request.
pub fn validate_mesh_ext_authz_forwarded_header(name: &str) -> Result<String, String> {
    if !mesh_ext_authz_header_name_is_wellformed(name) {
        return Err(format!(
            "{:?} is not a valid HTTP header name (RFC 9110 token, at most {MAX_MESH_EXT_AUTHZ_HEADER_NAME_LEN} bytes)",
            sanitize_mesh_ext_authz_diagnostic(name)
        ));
    }
    let lowercase = name.to_ascii_lowercase();
    if mesh_ext_authz_header_is_reserved(&lowercase) {
        return Err(format!(
            "{lowercase:?} is a hop-by-hop, framing, routing, or gateway-reserved header and cannot be forwarded to an external authorization provider"
        ));
    }
    Ok(lowercase)
}

/// Validate a header name the provider is allowed to WRITE onto the upstream
/// request or the client-visible response.
pub fn validate_mesh_ext_authz_mutable_header(name: &str) -> Result<String, String> {
    let lowercase = validate_mesh_ext_authz_forwarded_header(name)?;
    if MESH_EXT_AUTHZ_UNMUTABLE_HEADERS.contains(&lowercase.as_str()) {
        return Err(format!(
            "{lowercase:?} controls request provenance or proxy authentication and cannot be mutated by an external authorization provider"
        ));
    }
    Ok(lowercase)
}

/// Validate a `headersToUpstreamOnAllow` name: a provider response header that
/// REPLACES the backend-bound request's same-named header on an allowed check.
///
/// On top of [`validate_mesh_ext_authz_mutable_header`] it refuses the
/// gateway's own identity assertions (the `x-consumer-*` namespace, the GeoIP
/// result, route path-param captures — a provider must not impersonate the
/// gateway's authentication result to the backend), `content-*` fields (the
/// backend-visible body representation is the client's, not the provider's),
/// and `set-cookie` (a response field with no meaning on a request).
pub fn validate_mesh_ext_authz_upstream_allow_header(name: &str) -> Result<String, String> {
    let lowercase = validate_mesh_ext_authz_mutable_header(name)?;
    if crate::proxy::headers::is_gateway_assertion_header(&lowercase)
        || crate::proxy::headers::is_path_param_assertion_header(&lowercase)
    {
        return Err(format!(
            "{lowercase:?} is a gateway-asserted identity header and cannot be written onto the backend request by an external authorization provider"
        ));
    }
    if lowercase.starts_with("content-") || lowercase == "set-cookie" {
        return Err(format!(
            "{lowercase:?} describes the request body or a response and cannot be written onto the backend request by an external authorization provider"
        ));
    }
    Ok(lowercase)
}

/// Validate a `headersToDownstreamOnAllow` name: a provider response header
/// added to the client-visible response of an allowed request.
///
/// On top of [`validate_mesh_ext_authz_mutable_header`] it refuses `content-*`
/// fields — the response body is the backend's, and a provider-supplied
/// `content-type` / `content-encoding` would misdescribe it to the client.
pub fn validate_mesh_ext_authz_downstream_allow_header(name: &str) -> Result<String, String> {
    let lowercase = validate_mesh_ext_authz_mutable_header(name)?;
    if lowercase.starts_with("content-") {
        return Err(format!(
            "{lowercase:?} describes the backend response body and cannot be written onto an allowed response by an external authorization provider"
        ));
    }
    Ok(lowercase)
}

/// Reduce an operator-supplied token to a bounded, control-character-free form
/// for diagnostics. Provider configuration can embed credentials, so nothing
/// longer than a short prefix is ever echoed.
pub fn sanitize_mesh_ext_authz_diagnostic(value: &str) -> String {
    let mut out: String = value
        .chars()
        .take(48)
        .map(|c| if c.is_control() { '?' } else { c })
        .collect();
    if value.chars().count() > 48 {
        out.push('…');
    }
    out
}

/// Validate an `extensionProviders[].service` value as a REAL bare URL host.
///
/// The value is concatenated into a URL authority at config publication, so
/// anything that can change which URL component the remainder lands in has to
/// be refused HERE, at generation admission — not deferred to a per-request
/// parse failure that would turn every delegated decision into a fail-closed
/// denial (or, with `failOpen`, into a silent allow).
///
/// Accepted shapes are exactly: a DNS name (RFC 1123 labels, optional trailing
/// dot), an IPv4 literal, or an IPv6 literal (bracketed or bare). Everything
/// else — userinfo (`@`), an embedded port (`:` outside an IPv6 literal), a
/// path/query/fragment (`/`, `?`, `#`), a backslash, percent-encoding, a
/// bracket imbalance, or the namespace-qualified Istio `namespace/hostname`
/// syntax — is rejected with a field-shaped diagnostic.
///
/// Namespace-qualified `[namespace/]hostname` is DELIBERATELY unsupported:
/// Ferrum dials the provider directly rather than resolving it through the
/// mesh's own service registry, so the namespace qualifier has no meaning here
/// and silently dropping it would dial a different service than the operator
/// named. Declare the fully qualified host instead.
pub fn validate_mesh_ext_authz_service_host(service: &str) -> Result<(), String> {
    if service.is_empty() || service.len() > MAX_MESH_EXT_AUTHZ_NAME_LEN {
        return Err(format!(
            "service must be non-empty and at most {MAX_MESH_EXT_AUTHZ_NAME_LEN} bytes"
        ));
    }
    if service.trim() != service {
        return Err("service must not have surrounding whitespace".to_string());
    }
    if service.contains('/') {
        return Err(
            "service must be a bare host; namespace-qualified '<namespace>/<hostname>' syntax is \
             not supported (declare the fully qualified hostname instead)"
                .to_string(),
        );
    }
    if service.bytes().any(|byte| {
        byte.is_ascii_whitespace()
            || byte.is_ascii_control()
            || !byte.is_ascii()
            || matches!(
                byte,
                b'@' | b'?' | b'#' | b'\\' | b'%' | b'"' | b'\'' | b'<' | b'>'
            )
    }) {
        return Err(
            "service must be a bare host with no userinfo, query, fragment, escape, or path \
             component"
                .to_string(),
        );
    }
    // IPv6 literal, bracketed or bare.
    if let Some(inner) = service.strip_prefix('[') {
        let Some(inner) = inner.strip_suffix(']') else {
            return Err("service IPv6 literal must be fully bracketed".to_string());
        };
        return match inner.parse::<std::net::Ipv6Addr>() {
            Ok(_) => Ok(()),
            Err(_) => Err("service IPv6 literal is not a valid address".to_string()),
        };
    }
    if service.contains(']') {
        return Err("service must not contain an unmatched ']'".to_string());
    }
    if service.contains(':') {
        return match service.parse::<std::net::Ipv6Addr>() {
            Ok(_) => Ok(()),
            Err(_) => Err(
                "service must not carry a port or ':' separator; declare the port in \
                 extensionProviders[].port"
                    .to_string(),
            ),
        };
    }
    if service.parse::<std::net::Ipv4Addr>().is_ok() {
        return Ok(());
    }
    // DNS name: RFC 1123 labels, one optional trailing dot.
    let name = service.strip_suffix('.').unwrap_or(service);
    if name.is_empty() {
        return Err("service must be a valid DNS name".to_string());
    }
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err("service DNS labels must be 1-63 characters".to_string());
        }
        if !label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return Err(
                "service DNS labels may contain only letters, digits, and hyphens".to_string(),
            );
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err("service DNS labels must not start or end with '-'".to_string());
        }
    }
    Ok(())
}

/// Validate an `extensionProviders[].pathPrefix` as a REAL URL path prefix.
///
/// The prefix is concatenated ahead of the request path, so a value carrying
/// `?`, `#`, `\`, percent-encoding, a dot segment, or a leading `//` could be
/// reinterpreted by the URL parser — silently sending the check to a path or
/// component the operator did not name.
pub fn validate_mesh_ext_authz_path_prefix(prefix: &str) -> Result<(), String> {
    if !prefix.starts_with('/') {
        return Err("pathPrefix must start with '/'".to_string());
    }
    if prefix.len() > MAX_MESH_EXT_AUTHZ_PATH_PREFIX_LEN {
        return Err(format!(
            "pathPrefix must be at most {MAX_MESH_EXT_AUTHZ_PATH_PREFIX_LEN} bytes"
        ));
    }
    if prefix.starts_with("//") {
        return Err(
            "pathPrefix must not start with '//': a protocol-relative prefix re-targets the \
             check at a different authority"
                .to_string(),
        );
    }
    if prefix.bytes().any(|byte| {
        byte.is_ascii_control()
            || byte.is_ascii_whitespace()
            || !byte.is_ascii()
            || matches!(byte, b'?' | b'#' | b'\\' | b'%')
    }) {
        return Err(
            "pathPrefix must be printable ASCII with no '?', '#', '\\', or percent-encoding \
             (those can change how the URL parser interprets the path)"
                .to_string(),
        );
    }
    // Same dot-segment rule as the canonical request path: `..;` / `.;x` are
    // dot segments to a provider that strips path parameters before resolving.
    if prefix
        .split('/')
        .any(crate::policy_path::is_literal_dot_segment)
    {
        return Err("pathPrefix must not contain a '.' or '..' segment".to_string());
    }
    Ok(())
}

/// Whether a host is a loopback literal, for which plaintext provider
/// transport is permitted.
pub fn mesh_ext_authz_host_is_loopback(host: &str) -> bool {
    let host = host.trim().trim_start_matches('[').trim_end_matches(']');
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    match host.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => v4.is_loopback(),
        Ok(std::net::IpAddr::V6(v6)) => v6.is_loopback(),
        Err(_) => false,
    }
}

impl MeshExtAuthzProvider {
    /// Fail-closed structural validation applied at EVERY boundary that can
    /// introduce a provider: the Kubernetes translator, the native/file mesh
    /// source, and the xDS carrier reverse-translation.
    ///
    /// Returns a field-shaped diagnostic that never echoes an unbounded
    /// operator value.
    pub fn validate(&self) -> Result<(), String> {
        if self.name.trim().is_empty() || self.name.len() > MAX_MESH_EXT_AUTHZ_NAME_LEN {
            return Err(format!(
                "extensionProviders[].name must be non-empty and at most {MAX_MESH_EXT_AUTHZ_NAME_LEN} bytes"
            ));
        }
        if self.name.trim() != self.name {
            return Err("extensionProviders[].name must not have surrounding whitespace".into());
        }
        validate_mesh_ext_authz_service_host(&self.service).map_err(|error| {
            format!(
                "extensionProviders {:?} {error}",
                sanitize_mesh_ext_authz_diagnostic(&self.name)
            )
        })?;
        if self.port == 0 {
            return Err(format!(
                "extensionProviders {:?} port must be between 1 and 65535",
                sanitize_mesh_ext_authz_diagnostic(&self.name)
            ));
        }
        if !self.tls && !mesh_ext_authz_host_is_loopback(&self.service) {
            return Err(format!(
                "extensionProviders {:?} must set an https scheme for a non-loopback external authorization service; plaintext ext-authz would expose the check (and any forwarded credential) to the network",
                sanitize_mesh_ext_authz_diagnostic(&self.name)
            ));
        }
        if self.timeout_ms == 0 || self.timeout_ms > MESH_EXT_AUTHZ_MAX_TIMEOUT_MS {
            return Err(format!(
                "extensionProviders {:?} timeout must be between 1ms and {MESH_EXT_AUTHZ_MAX_TIMEOUT_MS}ms",
                sanitize_mesh_ext_authz_diagnostic(&self.name)
            ));
        }
        if !(400..=599).contains(&self.status_on_error) {
            return Err(format!(
                "extensionProviders {:?} statusOnError must be a 4xx or 5xx status",
                sanitize_mesh_ext_authz_diagnostic(&self.name)
            ));
        }
        if let Some(prefix) = self.path_prefix.as_deref() {
            validate_mesh_ext_authz_path_prefix(prefix).map_err(|error| {
                format!(
                    "extensionProviders {:?} {error}",
                    sanitize_mesh_ext_authz_diagnostic(&self.name)
                )
            })?;
        }
        Self::validate_header_list(
            &self.name,
            "includeRequestHeadersInCheck",
            &self.include_request_headers_in_check,
            validate_mesh_ext_authz_forwarded_header,
        )?;
        // Allowed-request mutations. The check runs in `authorize`, but the
        // result is applied by `mesh_authz`'s own `before_proxy` /
        // `after_proxy` hooks at its fixed priority, so it lands at ONE
        // defined point of the ordinary plugin chain on every HTTP-family
        // ingress path: after authentication/authorization, before
        // `mesh_route_dispatch` and every transformer. `headersToUpstreamOnAllow`
        // names are provider-OWNED on an allowed check (the client's copy is
        // always removed); see `docs/mesh.md`.
        Self::validate_header_list(
            &self.name,
            "headersToUpstreamOnAllow",
            &self.headers_to_upstream_on_allow,
            validate_mesh_ext_authz_upstream_allow_header,
        )?;
        Self::validate_header_list(
            &self.name,
            "headersToDownstreamOnAllow",
            &self.headers_to_downstream_on_allow,
            validate_mesh_ext_authz_downstream_allow_header,
        )?;
        // `headersToDownstreamOnDeny` lands only on the gateway-authored denial
        // this plugin itself produces.
        Self::validate_header_list(
            &self.name,
            "headersToDownstreamOnDeny",
            &self.headers_to_downstream_on_deny,
            validate_mesh_ext_authz_mutable_header,
        )?;
        if self.include_additional_headers_in_check.len() > MAX_MESH_EXT_AUTHZ_HEADER_RULES {
            return Err(format!(
                "extensionProviders {:?} includeAdditionalHeadersInCheck supports at most {MAX_MESH_EXT_AUTHZ_HEADER_RULES} entries",
                sanitize_mesh_ext_authz_diagnostic(&self.name)
            ));
        }
        // Fixed operator headers OVERRIDE both a same-named client header and a
        // same-named `includeRequestHeadersInCheck` value, so exactly one value
        // per name must be admitted. Two entries differing only in case would
        // otherwise make the override winner depend on iteration order, which
        // an attacker-supplied client header could then sit beside.
        let mut fixed_names: BTreeSet<String> = BTreeSet::new();
        for header in &self.include_additional_headers_in_check {
            let normalized =
                validate_mesh_ext_authz_forwarded_header(&header.name).map_err(|error| {
                    format!(
                        "extensionProviders {:?} includeAdditionalHeadersInCheck {error}",
                        sanitize_mesh_ext_authz_diagnostic(&self.name)
                    )
                })?;
            if !fixed_names.insert(normalized.clone()) {
                return Err(format!(
                    "extensionProviders {:?} includeAdditionalHeadersInCheck declares {normalized:?} more than once (header names are case-insensitive)",
                    sanitize_mesh_ext_authz_diagnostic(&self.name)
                ));
            }
            if header.name != normalized {
                return Err(format!(
                    "extensionProviders {:?} includeAdditionalHeadersInCheck names must be normalized to lowercase ({normalized:?})",
                    sanitize_mesh_ext_authz_diagnostic(&self.name)
                ));
            }
            if header.value.len() > MAX_MESH_EXT_AUTHZ_HEADER_VALUE_LEN
                || header
                    .value
                    .bytes()
                    .any(|byte| byte.is_ascii_control() || !byte.is_ascii())
            {
                return Err(format!(
                    "extensionProviders {:?} includeAdditionalHeadersInCheck value for {:?} must be printable ASCII and at most {MAX_MESH_EXT_AUTHZ_HEADER_VALUE_LEN} bytes",
                    sanitize_mesh_ext_authz_diagnostic(&self.name),
                    sanitize_mesh_ext_authz_diagnostic(&header.name)
                ));
            }
        }
        if let Some(body) = self.include_request_body_in_check.as_ref() {
            if body.max_request_bytes == 0
                || body.max_request_bytes > MESH_EXT_AUTHZ_MAX_REQUEST_BODY_BYTES
            {
                return Err(format!(
                    "extensionProviders {:?} includeRequestBodyInCheck.maxRequestBytes must be between 1 and {MESH_EXT_AUTHZ_MAX_REQUEST_BODY_BYTES}",
                    sanitize_mesh_ext_authz_diagnostic(&self.name)
                ));
            }
            // `allowPartialMessage: true` is REFUSED, not approximated.
            //
            // Envoy's partial-message mode checks a bounded PREFIX and still
            // forwards the complete original body upstream. Ferrum's
            // authorize-phase body is the single pre-`before_proxy` buffer the
            // proxy will also forward, so honouring the flag would mean either
            // truncating the backend-visible request (changing what the client
            // sent) or retaining an unbounded body behind a cap the operator
            // asked for. Neither is acceptable, and an accepted-but-unreachable
            // flag is worse than a visible refusal: an operator would believe
            // large bodies are being checked when the request is really 413ed.
            if body.allow_partial_message {
                return Err(format!(
                    "extensionProviders {:?} includeRequestBodyInCheck.allowPartialMessage is not supported: Ferrum checks the complete buffered body and returns 413 at maxRequestBytes instead of checking a truncated prefix",
                    sanitize_mesh_ext_authz_diagnostic(&self.name)
                ));
            }
        }
        Ok(())
    }

    fn validate_header_list(
        provider: &str,
        field: &str,
        names: &[String],
        validator: fn(&str) -> Result<String, String>,
    ) -> Result<(), String> {
        if names.len() > MAX_MESH_EXT_AUTHZ_HEADER_RULES {
            return Err(format!(
                "extensionProviders {:?} {field} supports at most {MAX_MESH_EXT_AUTHZ_HEADER_RULES} entries",
                sanitize_mesh_ext_authz_diagnostic(provider)
            ));
        }
        let mut seen: BTreeSet<String> = BTreeSet::new();
        for name in names {
            let normalized = validator(name).map_err(|error| {
                format!(
                    "extensionProviders {:?} {field} {error}",
                    sanitize_mesh_ext_authz_diagnostic(provider)
                )
            })?;
            if !seen.insert(normalized.clone()) {
                return Err(format!(
                    "extensionProviders {:?} {field} declares {normalized:?} more than once (header names are case-insensitive)",
                    sanitize_mesh_ext_authz_diagnostic(provider)
                ));
            }
            if *name != normalized {
                return Err(format!(
                    "extensionProviders {:?} {field} names must be normalized to lowercase ({normalized:?})",
                    sanitize_mesh_ext_authz_diagnostic(provider)
                ));
            }
        }
        Ok(())
    }
}

/// Fail-closed validation that every `PolicyAction::Custom` rule binds a
/// declared, structurally valid provider.
///
/// Runs at the native/file mesh boundary (and therefore on every source that
/// funnels through `MeshConfig::validate`). The Kubernetes translator already
/// refuses an unbound CUSTOM policy earlier and with a richer diagnostic; this
/// is the boundary for hand-authored and xDS-recovered mesh documents, where a
/// silently unbound CUSTOM policy would otherwise reach the data plane and be
/// discovered only as a per-request denial.
pub fn validate_mesh_ext_authz_binding(
    policies: &[MeshPolicy],
    providers: &[MeshExtAuthzProvider],
    errors: &mut Vec<String>,
) {
    if let Err(error) = validate_mesh_ext_authz_providers(providers) {
        errors.push(format!("MeshConfig.ext_authz_providers: {error}"));
    }
    for policy in policies {
        for rule in &policy.rules {
            let Some(provider) = rule.action.custom_provider() else {
                continue;
            };
            if !providers.iter().any(|candidate| candidate.name == provider) {
                errors.push(format!(
                    "AuthorizationPolicy {:?} in namespace {:?} uses action CUSTOM with provider {:?}, which is not declared in meshConfig.extensionProviders",
                    sanitize_mesh_ext_authz_diagnostic(&policy.name),
                    sanitize_mesh_ext_authz_diagnostic(&policy.namespace),
                    sanitize_mesh_ext_authz_diagnostic(provider)
                ));
            }
        }
    }
}

/// Fail-closed validation of a whole provider set: bounded cardinality, unique
/// names, and per-provider structural validity.
pub fn validate_mesh_ext_authz_providers(providers: &[MeshExtAuthzProvider]) -> Result<(), String> {
    if providers.len() > MAX_MESH_EXT_AUTHZ_PROVIDERS {
        return Err(format!(
            "mesh ext-authz providers support at most {MAX_MESH_EXT_AUTHZ_PROVIDERS} entries"
        ));
    }
    let mut seen: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
    for provider in providers {
        provider.validate()?;
        if !seen.insert(provider.name.as_str()) {
            return Err(format!(
                "duplicate mesh ext-authz provider {:?}",
                sanitize_mesh_ext_authz_diagnostic(&provider.name)
            ));
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrincipalMatch {
    /// Glob pattern over Istio source principals (`prod/ns/foo/sa/*`).
    /// Full `spiffe://...` patterns are also accepted for direct configs.
    /// In every identity glob `*` is the only wildcard; `?`, `[`, and `]` are
    /// refused. The globs of this struct also accept `**` only as a whole
    /// `/`-separated segment, and refuse `***`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spiffe_id_pattern: Option<String>,
    /// Glob pattern over workload namespace.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace_pattern: Option<String>,
    /// Restrict matches to a specific trust domain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_domain: Option<TrustDomain>,
    /// Glob pattern over source trust domains, for Istio `trustDomains`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_domain_pattern: Option<String>,
}

/// Pre-parsed CIDR block for allocation-free hot-path IP matching.
///
/// Constructed from a CIDR string like `"10.0.0.0/8"` or a bare IP like
/// `"192.168.1.1"` (treated as a host route). IPv4-mapped IPv6 addresses are
/// canonicalized to IPv4 at parse time so `::ffff:10.0.0.0/104` becomes
/// `10.0.0.0/8`. Serializes back to the canonical `network/prefix` form.
///
/// Fields are private so the invariant `prefix <= 32` (IPv4) / `prefix <= 128`
/// (IPv6) cannot be bypassed by a direct struct literal. Use [`ParsedCidr::parse`]
/// to construct values; [`ParsedCidr::contains`] relies on the invariant being
/// upheld to avoid arithmetic overflow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedCidr {
    network: IpAddr,
    prefix: u8,
}

impl ParsedCidr {
    pub fn parse(s: &str) -> Result<Self, String> {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            return Err("IP block must not be empty".to_string());
        }
        let (network_str, prefix) = match trimmed.split_once('/') {
            Some((net, plen)) => {
                let prefix = plen
                    .parse::<u8>()
                    .map_err(|_| format!("invalid prefix length in CIDR {s:?}"))?;
                (net, Some(prefix))
            }
            None => (trimmed, None),
        };
        let ip: IpAddr = network_str
            .parse()
            .map_err(|_| format!("invalid IP in CIDR {s:?}"))?;
        let (network, prefix) =
            Self::canonicalize(ip, prefix).map_err(|reason| format!("{reason} in CIDR {s:?}"))?;
        let max = if network.is_ipv4() { 32 } else { 128 };
        if prefix > max {
            return Err(format!(
                "prefix length \"{prefix}\" out of range (maximum {max}) in CIDR {s:?}"
            ));
        }
        Ok(Self { network, prefix })
    }

    #[inline]
    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = Self::canonicalize_ip(ip);
        match (self.network, ip) {
            (IpAddr::V4(net), IpAddr::V4(addr)) => {
                if self.prefix == 0 {
                    return true;
                }
                let mask = u32::MAX.checked_shl(32 - self.prefix as u32).unwrap_or(0);
                (u32::from(net) & mask) == (u32::from(addr) & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(addr)) => {
                if self.prefix == 0 {
                    return true;
                }
                let mask = u128::MAX.checked_shl(128 - self.prefix as u32).unwrap_or(0);
                (u128::from(net) & mask) == (u128::from(addr) & mask)
            }
            _ => false,
        }
    }

    fn canonicalize(ip: IpAddr, prefix: Option<u8>) -> Result<(IpAddr, u8), String> {
        match ip {
            IpAddr::V4(v4) => Ok((IpAddr::V4(v4), prefix.unwrap_or(32))),
            IpAddr::V6(v6) => {
                if let Some(v4) = v6.to_ipv4_mapped() {
                    let v4_prefix = match prefix {
                        Some(p) if p >= 96 => p - 96,
                        Some(p) => {
                            return Err(format!(
                                "IPv4-mapped IPv6 CIDR prefix \"{p}\" must be at least 96"
                            ));
                        }
                        None => 32,
                    };
                    Ok((IpAddr::V4(v4), v4_prefix))
                } else {
                    Ok((IpAddr::V6(v6), prefix.unwrap_or(128)))
                }
            }
        }
    }

    #[inline]
    fn canonicalize_ip(ip: IpAddr) -> IpAddr {
        match ip {
            IpAddr::V6(v6) => v6
                .to_ipv4_mapped()
                .map(IpAddr::V4)
                .unwrap_or(IpAddr::V6(v6)),
            other => other,
        }
    }
}

impl std::str::FromStr for ParsedCidr {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl fmt::Display for ParsedCidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix)
    }
}

impl Serialize for ParsedCidr {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for ParsedCidr {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::parse(&s).map_err(serde::de::Error::custom)
    }
}

/// Conjunctive source-negative / IP-block matchers for one Istio
/// AuthorizationPolicy `from[].source`.
///
/// Istio ANDs every field inside a single `source` together, and a request
/// matches the rule's `from` when **any one** source matches. The positive
/// identity matchers (`principals` / `namespaces`) translate into the ORed
/// [`PrincipalMatch`] list on [`MeshRule::from`]; the negative and IP-block
/// matchers live here on [`MeshRule`] because they must AND with — not OR
/// against — the positive set. Placing them in the ORed `from` vec would let
/// traffic through whenever a single negative-only entry "matched", which is
/// the opposite of Istio's deny-listing intent (fail-open).
///
/// IP fields are **fail-closed** when the corresponding request attribute is
/// absent: a non-empty list with no value to test fails the match rather than
/// admitting traffic the operator meant to gate. Negative identity and
/// namespace fields preserve Istio semantics for anonymous traffic, so
/// `notPrincipals: ["*"]` can be used in a DENY policy to require mTLS.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceNegationMatch {
    /// Istio `notPrincipals` — globs over the source principal
    /// (`<trust-domain>/ns/<namespace>/sa/<service-account>`). `?`, `[`, and
    /// `]` are refused; repeated `*` are accepted anywhere. Full
    /// `spiffe://...` patterns are also accepted for direct configs. When any
    /// matches, the source fails. Non-empty + no peer ⇒ negative match
    /// succeeds, allowing `notPrincipals: ["*"]` to match anonymous traffic.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub not_spiffe_id_patterns: Vec<String>,
    /// Istio `notNamespaces` — globs over the source workload namespace
    /// (extracted from the SPIFFE ID). When any matches, the source fails.
    /// Non-empty + no namespace ⇒ negative match succeeds.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub not_namespace_patterns: Vec<String>,
    /// Istio `notTrustDomains` — globs over the source trust domain. When any
    /// matches, the source fails. Non-empty + no peer ⇒ negative match
    /// succeeds.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub not_trust_domain_patterns: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ip_blocks: Vec<ParsedCidr>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub not_ip_blocks: Vec<ParsedCidr>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remote_ip_blocks: Vec<ParsedCidr>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub not_remote_ip_blocks: Vec<ParsedCidr>,
}

impl SourceNegationMatch {
    /// True when this matcher carries no constraints (the common case for a
    /// source that only used positive `principals` / `namespaces`).
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.not_spiffe_id_patterns.is_empty()
            && self.not_namespace_patterns.is_empty()
            && self.not_trust_domain_patterns.is_empty()
            && self.ip_blocks.is_empty()
            && self.not_ip_blocks.is_empty()
            && self.remote_ip_blocks.is_empty()
            && self.not_remote_ip_blocks.is_empty()
    }
}

fn source_negation_is_empty(value: &SourceNegationMatch) -> bool {
    value.is_empty()
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestMatch {
    /// Method patterns: an exact method (ASCII case-insensitive), `*`, or the
    /// case-sensitive `<prefix>*` and `*<suffix>`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub methods: Vec<String>,
    /// Glob path patterns. `*` is the only wildcard. An Istio path template
    /// (`{*}`, `{**}`) is refused; any other brace is literal.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
    /// Glob host patterns.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hosts: Vec<String>,
    /// Header name → glob value pattern.
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub headers: HashMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ports: Vec<u16>,
    /// Glob port patterns, used for Istio string-match ports such as "*".
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub port_patterns: Vec<String>,
    /// Istio `notMethods` — conjunctive negative-match: when any value
    /// matches the request method, the rule fails. Empty means "no
    /// negative filter". Same patterns as `methods`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub not_methods: Vec<String>,
    /// Istio `notPaths` — conjunctive negative-match for the request path.
    /// Same patterns as `paths`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub not_paths: Vec<String>,
    /// Istio `notHosts` — conjunctive negative-match for the request host.
    /// Normalised at config-load time identical to `hosts` so the hot path
    /// stays allocation-free.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub not_hosts: Vec<String>,
    /// Istio `notPorts` — conjunctive negative-match for the request port.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub not_ports: Vec<u16>,
    /// Glob port patterns for Istio string-match `notPorts` such as `"8*"`.
    /// Compiled/normalized at config load; conjunctive with `not_ports` and
    /// positive fields in the same rule (never split into a separate deny).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub not_port_patterns: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConditionMatch {
    pub key: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub values: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub not_values: Vec<String>,
}

// Istio `AuthorizationPolicy.when` keys. Every key documented at
// https://istio.io/latest/docs/reference/config/security/conditions/ is
// represented here; keys whose authoritative input Ferrum cannot observe are
// still admitted but classified so the evaluator can apply explicit
// fail-closed semantics instead of silently dropping the whole policy.
const CONDITION_SOURCE_PRINCIPAL: &str = "source.principal";
const CONDITION_SOURCE_NAMESPACE: &str = "source.namespace";
const CONDITION_SOURCE_SERVICE_ACCOUNT: &str = "source.serviceAccount";
const CONDITION_SOURCE_TRUST_DOMAIN: &str = "source.trustDomain";
const CONDITION_SOURCE_IP: &str = "source.ip";
const CONDITION_REMOTE_IP: &str = "remote.ip";
const CONDITION_REQUEST_AUTH_PRINCIPAL: &str = "request.auth.principal";
const CONDITION_REQUEST_AUTH_PRESENTER: &str = "request.auth.presenter";
const CONDITION_REQUEST_AUTH_AUDIENCES: &str = "request.auth.audiences";
const CONDITION_DESTINATION_IP: &str = "destination.ip";
const CONDITION_DESTINATION_PORT: &str = "destination.port";
const CONDITION_CONNECTION_SNI: &str = "connection.sni";
const CONDITION_REQUEST_HEADERS_PREFIX: &str = "request.headers[";
const CONDITION_REQUEST_AUTH_CLAIMS_PREFIX: &str = "request.auth.claims[";
const MESH_AUTHZ_PSEUDO_HEADERS: [&str; 4] = [":path", ":method", ":authority", ":scheme"];
/// Istio's experimental Envoy-filter attribute namespace
/// (`experimental.envoy.filters.<filter.name>[<metadata key>]`). Istio compiles
/// these into Envoy dynamic-metadata matchers; Ferrum has no Envoy filter
/// chain, so the attribute is never observable on any path.
const CONDITION_EXPERIMENTAL_ENVOY_FILTER_PREFIX: &str = "experimental.envoy.filters.";

/// Upper bound on an operator-supplied `when[].key`. Istio's own keys are far
/// shorter; the cap keeps a hostile CRD from parking unbounded strings in the
/// per-proxy condition-key index that the request path walks.
pub const MAX_MESH_CONDITION_KEY_LEN: usize = 256;
/// Upper bound on one `when[].values` / `when[].notValues` entry.
pub const MAX_MESH_CONDITION_VALUE_LEN: usize = 512;
/// Upper bound on the number of entries in one `when[].values` or
/// `when[].notValues` list. Each entry is walked linearly per request, so the
/// cap bounds request-path work as well as memory.
pub const MAX_MESH_CONDITION_VALUES: usize = 256;
/// Upper bound on `when[]` entries in a single rule. Conditions are conjunctive
/// and walked in order on every matching request.
pub const MAX_MESH_RULE_CONDITIONS: usize = 64;
/// Istio's own `source.serviceAccount` list bound
/// (`pkg/config/security/security.go::CheckServiceAccount`). Stricter than the
/// common [`MAX_MESH_CONDITION_VALUES`], so it applies on top of it for that one
/// key rather than replacing the shared cap for everything else.
pub const MAX_MESH_SERVICE_ACCOUNT_CONDITION_VALUES: usize = 16;
/// Istio's own `source.serviceAccount` per-value byte bound, from the same
/// `CheckServiceAccount` check. Stricter than [`MAX_MESH_CONDITION_VALUE_LEN`].
pub const MAX_MESH_SERVICE_ACCOUNT_CONDITION_VALUE_LEN: usize = 320;

/// Typed classification of an Istio `AuthorizationPolicy` `when[].key`.
///
/// The evaluator needs three separable facts about a key that a bare string
/// cannot carry: how its values are compared (CIDR containment vs Istio string
/// match), which protocol contexts can source it, and whether Ferrum can source
/// it at all. Keeping the classification typed is what lets a documented key
/// Ferrum cannot observe be *admitted* (so the surrounding policy still
/// installs and still governs traffic) while its condition is evaluated
/// fail-closed, rather than the whole resource being rejected — which drops the
/// policy entirely and is fail-OPEN for a DENY.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MeshConditionKeyKind {
    /// `source.principal` — peer SPIFFE identity in Istio's scheme-less form.
    SourcePrincipal,
    /// `source.namespace` — namespace segment of the peer SPIFFE identity.
    /// Istio's `srcNamespaceGenerator` rewrites every `*` to `.*`, so this key
    /// takes an arbitrary-position wildcard, NOT the generic string matcher.
    SourceNamespace,
    /// `source.serviceAccount` — `<namespace>/<service-account>` derived from
    /// the peer SPIFFE identity. Matched EXACTLY, with a bare
    /// `<service-account>` resolved against the owning policy's namespace.
    SourceServiceAccount,
    /// `source.trustDomain` — trust domain of the peer SPIFFE identity. Keeps
    /// the presence / prefix / suffix matcher, under Istio's restricted
    /// `CheckTrustDomainValues` grammar enforced at admission.
    SourceTrustDomain,
    /// `source.ip` — immediate downstream socket peer. CIDR-valued.
    SourceIp,
    /// `remote.ip` — forwarded/original client IP. CIDR-valued.
    RemoteIp,
    /// `destination.ip` — authoritative connection destination. CIDR-valued.
    DestinationIp,
    /// `destination.port` — numeric-valued (0..=65535).
    DestinationPort,
    /// `connection.sni` — frontend TLS/QUIC/DTLS SNI.
    ConnectionSni,
    /// `request.auth.principal` — validated-JWT `iss/sub`. HTTP-family only.
    RequestAuthPrincipal,
    /// `request.auth.presenter` — validated-JWT `azp`. HTTP-family only.
    RequestAuthPresenter,
    /// `request.auth.audiences` — validated-JWT `aud`. HTTP-family only.
    RequestAuthAudiences,
    /// `request.auth.claims[<name>]` (and Istio's nested
    /// `request.auth.claims[<name>][<nested>]`). HTTP-family only.
    RequestAuthClaim,
    /// `request.headers[<name>]`. HTTP-family only.
    RequestHeader,
    /// `experimental.envoy.filters.<filter>[<key>]`. Documented by Istio but
    /// backed by Envoy dynamic metadata Ferrum has no equivalent for, so it is
    /// never sourceable on any protocol.
    ExperimentalEnvoyFilter,
}

impl MeshConditionKeyKind {
    /// `true` when `values` / `notValues` for this key are CIDR blocks rather
    /// than Istio string-match patterns.
    #[inline]
    pub const fn is_ip_valued(self) -> bool {
        matches!(self, Self::SourceIp | Self::RemoteIp | Self::DestinationIp)
    }
}

/// Classify an Istio `when[].key`, or `None` when the key is not a documented
/// Istio condition key (or is structurally malformed, e.g. an empty bracketed
/// name). `None` is always a hard config/translation rejection.
pub fn classify_mesh_condition_key(key: &str) -> Option<MeshConditionKeyKind> {
    match key {
        CONDITION_SOURCE_PRINCIPAL => Some(MeshConditionKeyKind::SourcePrincipal),
        CONDITION_SOURCE_NAMESPACE => Some(MeshConditionKeyKind::SourceNamespace),
        CONDITION_SOURCE_SERVICE_ACCOUNT => Some(MeshConditionKeyKind::SourceServiceAccount),
        CONDITION_SOURCE_TRUST_DOMAIN => Some(MeshConditionKeyKind::SourceTrustDomain),
        CONDITION_SOURCE_IP => Some(MeshConditionKeyKind::SourceIp),
        CONDITION_REMOTE_IP => Some(MeshConditionKeyKind::RemoteIp),
        CONDITION_DESTINATION_IP => Some(MeshConditionKeyKind::DestinationIp),
        CONDITION_DESTINATION_PORT => Some(MeshConditionKeyKind::DestinationPort),
        CONDITION_CONNECTION_SNI => Some(MeshConditionKeyKind::ConnectionSni),
        CONDITION_REQUEST_AUTH_PRINCIPAL => Some(MeshConditionKeyKind::RequestAuthPrincipal),
        CONDITION_REQUEST_AUTH_PRESENTER => Some(MeshConditionKeyKind::RequestAuthPresenter),
        CONDITION_REQUEST_AUTH_AUDIENCES => Some(MeshConditionKeyKind::RequestAuthAudiences),
        _ => {
            if bracketed_mesh_attribute_name(key, CONDITION_REQUEST_HEADERS_PREFIX).is_some() {
                Some(MeshConditionKeyKind::RequestHeader)
            } else if bracketed_mesh_claim_path(key).is_some() {
                Some(MeshConditionKeyKind::RequestAuthClaim)
            } else if experimental_envoy_filter_metadata_key(key).is_some() {
                Some(MeshConditionKeyKind::ExperimentalEnvoyFilter)
            } else {
                None
            }
        }
    }
}

/// Split `experimental.envoy.filters.<filter>[<key>]` into its filter name and
/// metadata key. Returns `None` unless both are present and non-empty — Istio
/// requires the bracketed metadata key, and a bare `experimental.envoy.filters.x`
/// would otherwise be admitted as an attribute nothing can ever populate.
///
/// Match Istio's `validateMapKey` / `envoyFilterGenerator` shape exactly: the
/// first `[` starts the metadata key and the final `]` ends it. Brackets inside
/// the metadata-key string are not structural nesting and remain valid. Being
/// stricter here would reject a policy Istio accepts; for a DENY that drops the
/// policy entirely and is fail-open, whereas admitting the documented key lets
/// Ferrum apply its explicit unsourceable-attribute semantics.
fn experimental_envoy_filter_metadata_key(key: &str) -> Option<(&str, &str)> {
    let rest = key.strip_prefix(CONDITION_EXPERIMENTAL_ENVOY_FILTER_PREFIX)?;
    let (filter, metadata) = rest.split_once('[')?;
    let metadata = metadata.strip_suffix(']')?;
    if filter.is_empty() || metadata.is_empty() {
        return None;
    }
    Some((filter, metadata))
}

pub fn mesh_condition_has_values(condition: &ConditionMatch) -> bool {
    !condition.values.is_empty() || !condition.not_values.is_empty()
}

/// Which sub-field of a `when[]` entry a diagnostic is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MeshConditionField {
    Key,
    Values,
    NotValues,
}

impl MeshConditionField {
    /// Istio CRD spelling, used verbatim in Kubernetes translation diagnostics.
    pub const fn istio_name(self) -> &'static str {
        match self {
            Self::Key => "key",
            Self::Values => "values",
            Self::NotValues => "notValues",
        }
    }

    /// Ferrum `MeshPolicy` (snake_case) spelling, used in file/native config
    /// validation diagnostics.
    pub const fn mesh_name(self) -> &'static str {
        match self {
            Self::Key => "key",
            Self::Values => "values",
            Self::NotValues => "not_values",
        }
    }
}

/// One field-specific `when[]` diagnostic. Callers own the path prefix
/// (`rules[].when[i]` vs `MeshPolicy 'x'.rules[i].when[j]`) so the same
/// validation produces the right wording on every configuration surface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeshConditionIssue {
    pub field: MeshConditionField,
    /// Index within `values` / `notValues` when the issue is value-specific.
    pub index: Option<usize>,
    /// Operator-facing reason. Never echoes an operator-supplied value except
    /// for IP blocks, whose exact text is required to fix the CIDR.
    pub reason: String,
}

impl MeshConditionIssue {
    fn key(reason: impl Into<String>) -> Self {
        Self {
            field: MeshConditionField::Key,
            index: None,
            reason: reason.into(),
        }
    }

    fn value(field: MeshConditionField, index: usize, reason: impl Into<String>) -> Self {
        Self {
            field,
            index: Some(index),
            reason: reason.into(),
        }
    }

    /// `values[3]` / `key` — the sub-path a caller appends to its own prefix.
    pub fn istio_path(&self) -> String {
        match self.index {
            Some(index) => format!("{}[{index}]", self.field.istio_name()),
            None => self.field.istio_name().to_string(),
        }
    }

    /// Same as [`Self::istio_path`] with the Ferrum `MeshPolicy` field spelling.
    pub fn mesh_path(&self) -> String {
        match self.index {
            Some(index) => format!("{}[{index}]", self.field.mesh_name()),
            None => self.field.mesh_name().to_string(),
        }
    }

    /// Reason text with the Ferrum `MeshPolicy` field spelling. Reasons are
    /// authored once in Istio CRD spelling; this is the single normalization
    /// point so the two surfaces cannot drift.
    pub fn mesh_reason(&self) -> std::borrow::Cow<'_, str> {
        if self.reason.contains("notValues") {
            std::borrow::Cow::Owned(self.reason.replace("notValues", "not_values"))
        } else {
            std::borrow::Cow::Borrowed(self.reason.as_str())
        }
    }
}

/// Validate one `when[]` entry: key shape, per-kind value syntax, and the
/// bounds that keep an externally supplied policy from growing unbounded
/// request-path work.
///
/// Returns every issue found (callers surface all of them) plus the classified
/// key on success. A malformed key short-circuits value validation because the
/// value grammar depends on the key kind.
pub fn validate_mesh_condition(
    condition: &ConditionMatch,
) -> Result<MeshConditionKeyKind, Vec<MeshConditionIssue>> {
    let mut issues = Vec::new();

    if condition.key.is_empty() {
        return Err(vec![MeshConditionIssue::key("must not be empty")]);
    }
    if condition.key.len() > MAX_MESH_CONDITION_KEY_LEN {
        return Err(vec![MeshConditionIssue::key(format!(
            "must be at most {MAX_MESH_CONDITION_KEY_LEN} UTF-8 bytes"
        ))]);
    }
    if condition.key.chars().any(char::is_control) {
        return Err(vec![MeshConditionIssue::key(
            "must not contain control characters",
        )]);
    }
    let Some(kind) = classify_mesh_condition_key(&condition.key) else {
        // Safe to echo: the checks above already bounded the key to
        // `MAX_MESH_CONDITION_KEY_LEN` printable UTF-8 bytes, and operators
        // cannot fix the policy without seeing which key failed.
        return Err(vec![MeshConditionIssue::key(format!(
            "{:?} is unsupported (expected one of source.principal, source.namespace, \
             source.serviceAccount, source.trustDomain, source.ip, remote.ip, destination.ip, \
             destination.port, connection.sni, \
             request.auth.principal, request.auth.presenter, request.auth.audiences, \
             request.auth.claims[<name>], request.headers[<name>], or \
             experimental.envoy.filters.<filter>[<key>])",
            condition.key
        ))]);
    };

    if !mesh_condition_has_values(condition) {
        issues.push(MeshConditionIssue::key("must set values or notValues"));
    }

    // Istio bounds `source.serviceAccount` more tightly than the generic
    // string-matcher keys. Both directions (`values` and `notValues`) get the
    // same treatment: a bound that applied to only one of them would leave the
    // other as an unbounded per-request walk.
    let (max_values, max_value_len) = match kind {
        MeshConditionKeyKind::SourceServiceAccount => (
            MAX_MESH_SERVICE_ACCOUNT_CONDITION_VALUES,
            MAX_MESH_SERVICE_ACCOUNT_CONDITION_VALUE_LEN,
        ),
        _ => (MAX_MESH_CONDITION_VALUES, MAX_MESH_CONDITION_VALUE_LEN),
    };

    for (field, values) in [
        (MeshConditionField::Values, &condition.values),
        (MeshConditionField::NotValues, &condition.not_values),
    ] {
        if values.len() > max_values {
            issues.push(MeshConditionIssue {
                field,
                index: None,
                reason: format!("must have at most {max_values} entries"),
            });
        }
        for (index, value) in values.iter().take(max_values).enumerate() {
            if value.is_empty() {
                issues.push(MeshConditionIssue::value(field, index, "must not be empty"));
                continue;
            }
            if value.len() > max_value_len {
                issues.push(MeshConditionIssue::value(
                    field,
                    index,
                    format!("must be at most {max_value_len} UTF-8 bytes"),
                ));
                continue;
            }
            if value.chars().any(char::is_control) {
                issues.push(MeshConditionIssue::value(
                    field,
                    index,
                    "must not contain control characters",
                ));
                continue;
            }
            match kind {
                MeshConditionKeyKind::SourceIp
                | MeshConditionKeyKind::RemoteIp
                | MeshConditionKeyKind::DestinationIp => {
                    if let Err(reason) = validate_mesh_condition_ip_block(value) {
                        issues.push(MeshConditionIssue::value(field, index, reason));
                    }
                }
                // Istio validates port conditions with a strict numeric
                // parse: only a decimal port is accepted, and a wildcard,
                // signed, or non-numeric value is refused.
                MeshConditionKeyKind::DestinationPort
                    if canonical_mesh_condition_port_value(value).is_none() =>
                {
                    issues.push(MeshConditionIssue::value(
                        field,
                        index,
                        "must be a numeric port in 0..=65535",
                    ));
                }
                // Istio gives `source.serviceAccount` and `source.trustDomain`
                // their own value grammars instead of the generic string
                // matcher. Enforcing them here is what lets the evaluator use
                // an exact matcher for the first and keep the presence /
                // leading / trailing matcher for the second.
                MeshConditionKeyKind::SourceServiceAccount => {
                    if let Err(reason) = validate_mesh_condition_service_account(value) {
                        issues.push(MeshConditionIssue::value(field, index, reason));
                    }
                }
                MeshConditionKeyKind::SourceTrustDomain => {
                    if let Err(reason) = validate_mesh_condition_trust_domain(value) {
                        issues.push(MeshConditionIssue::value(field, index, reason));
                    }
                }
                // `connection.sni` keeps the generic string matcher below.
                // Its values are normalized at load; only a non-ASCII value
                // with no A-label spelling is rejected (see
                // `canonical_mesh_condition_sni_value`).
                MeshConditionKeyKind::ConnectionSni => {
                    if let Err(reason) = canonical_mesh_condition_sni_value(value) {
                        issues.push(MeshConditionIssue::value(field, index, reason));
                    }
                }
                _ => {
                    // The remaining string-match keys follow Istio's
                    // `matcher.StringMatcherWithPrefix` grammar: exact / `*`
                    // (presence) / `<prefix>*` / `*<suffix>`; anything else —
                    // including a mid-string `*` — is an exact match on the
                    // literal text. `source.namespace` is deliberately in this
                    // arm as well: Istio's `srcNamespaceGenerator` accepts a
                    // `*` at ANY position (each one becomes an arbitrary
                    // substring), so there is nothing to reject there either.
                    // The evaluator implements both grammars verbatim.
                }
            }
        }
    }

    if issues.is_empty() {
        Ok(kind)
    } else {
        Err(issues)
    }
}

/// Istio's `source.serviceAccount` value grammar
/// (`pkg/config/security/security.go::CheckServiceAccount`): either an explicit
/// `<namespace>/<service-account>` or a bare `<service-account>` that is
/// resolved against the namespace of the `AuthorizationPolicy` that declared it.
///
/// Wildcards are rejected outright. Istio compiles this key to an EXACT matcher
/// (`serviceAccountRegex` in `pilot/pkg/security/authz/model/generator.go`), so
/// admitting a `*` would install a condition that can never match — silently
/// fail-OPEN for a DENY. Diagnostics never echo the operator-supplied value.
fn validate_mesh_condition_service_account(value: &str) -> Result<(), &'static str> {
    if value.contains('*') {
        return Err(
            "must not contain '*' (source.serviceAccount is matched exactly; use \
             '<namespace>/<service-account>' or a bare '<service-account>' relative to \
             the policy namespace)",
        );
    }
    let mut segments = value.split('/');
    let namespace = segments.next().unwrap_or_default();
    let Some(service_account) = segments.next() else {
        // Bare `<service-account>`, resolved against the policy namespace.
        return if namespace.is_empty() {
            Err("must not be empty")
        } else {
            Ok(())
        };
    };
    if segments.next().is_some() {
        return Err(
            "must be '<namespace>/<service-account>' or a bare '<service-account>' \
             (at most one '/')",
        );
    }
    if namespace.is_empty() || service_account.is_empty() {
        return Err(
            "must be '<namespace>/<service-account>' with a non-empty namespace and \
             service account",
        );
    }
    Ok(())
}

/// Istio's `source.trustDomain` value grammar
/// (`pkg/config/security/security.go::CheckTrustDomainValues`): an exact trust
/// domain, the presence wildcard `*`, one LEADING wildcard, or one TRAILING
/// wildcard. Multiple or mid-string wildcards, and any `/`, are rejected.
///
/// Guaranteeing this shape at admission is what lets the evaluator keep the
/// presence / prefix / suffix matcher for this key: a mid-string `*` would
/// otherwise degrade to a literal exact match that can never fire, which is
/// fail-OPEN for a DENY. Diagnostics never echo the operator-supplied value.
fn validate_mesh_condition_trust_domain(value: &str) -> Result<(), &'static str> {
    if value.contains('/') {
        return Err("must not contain '/' (a trust domain is a single segment)");
    }
    match value.matches('*').count() {
        0 => Ok(()),
        1 if value.starts_with('*') || value.ends_with('*') => Ok(()),
        1 => Err("supports '*' only as a leading or trailing wildcard"),
        _ => Err("supports at most one '*', as a leading or trailing wildcard"),
    }
}

/// Why a `connection.sni` value has no canonical spelling. Never echoes the
/// value.
const MESH_CONDITION_SNI_UNCONVERTIBLE: &str = "is not ASCII and cannot be converted to an \
     A-label (a received SNI carries an internationalized name as its A-label; write the \
     A-label 'xn--...', and keep non-ASCII text out of a label that a '*' only partly covers)";

/// Canonical spelling of one `connection.sni` condition value.
///
/// The value is compared as a string with the received SNI. Every read site
/// hands policy a lowercase SNI without a trailing root dot: rustls and quinn
/// names go through `crate::proxy::sni::normalize_received_server_name`, which
/// strips one trailing dot rustls accepts, and Ferrum's own ClientHello parser
/// refuses a trailing dot. A received SNI is always ASCII, since an
/// internationalized name travels as its A-label. The canonical value follows
/// the same rules:
///
/// - one trailing `.` is stripped (a value ending in `..`, or `.` alone, is
///   kept as written so normalization stays idempotent);
/// - ASCII is lowercased;
/// - a non-ASCII (U-label) name is converted to its A-label with IDNA
///   (UTS #46, through `url::Host::parse`), and a trailing dot the conversion
///   produces is stripped the same way. In a wildcard value only the whole
///   labels after a leading `*.` or before a trailing `.*` are converted.
///
/// Plugin trigger `sni` entries use the same spelling
/// (`crate::config::plugin_trigger`).
///
/// Returns an error only for a non-ASCII value that cannot be converted: IDNA
/// refuses it, the result is not a domain name, or the non-ASCII text sits in
/// a label that a `*` only partly covers (converting it would change what the
/// wildcard matches). Such a value could never match, which is fail-OPEN for a
/// DENY, so validation rejects it. Other ASCII characters that DNS does not
/// allow are left alone; a value containing them simply never matches.
pub(crate) fn canonical_mesh_condition_sni_value(value: &str) -> Result<String, &'static str> {
    let value = strip_one_sni_trailing_dot(value);
    if value.is_ascii() {
        return Ok(value.to_ascii_lowercase());
    }
    if let Some(suffix) = value.strip_prefix("*.") {
        let ascii = mesh_condition_sni_idna_to_ascii(suffix)?;
        return Ok(format!("*.{ascii}"));
    }
    if let Some(prefix) = value.strip_suffix(".*") {
        let ascii = mesh_condition_sni_idna_to_ascii(prefix)?;
        return Ok(format!("{ascii}.*"));
    }
    mesh_condition_sni_idna_to_ascii(value)
}

/// Strip one trailing dot, but only when that leaves a non-empty name that
/// does not itself end with `.`, so normalization is idempotent: `x..` and `.`
/// never match a received SNI either way and stay as written.
fn strip_one_sni_trailing_dot(value: &str) -> &str {
    match value.strip_suffix('.') {
        Some(rest) if !rest.is_empty() && !rest.ends_with('.') => rest,
        _ => value,
    }
}

/// IDNA `ToASCII` for the whole-label part of a `connection.sni` value.
///
/// `url::Host::parse` percent-decodes before IDNA, so a `%` is refused up
/// front rather than letting decoding change the name. IDNA maps the
/// ideographic and fullwidth full stops (U+3002, U+FF0E, U+FF61) to `.`, so
/// the converted name gets the same one-trailing-dot strip; without it a
/// second normalization pass would strip that dot and change the value.
fn mesh_condition_sni_idna_to_ascii(name: &str) -> Result<String, &'static str> {
    if name.is_empty() || name.contains('*') || name.contains('%') {
        return Err(MESH_CONDITION_SNI_UNCONVERTIBLE);
    }
    match url::Host::parse(name) {
        Ok(url::Host::Domain(ascii)) if !ascii.is_empty() && ascii.is_ascii() => {
            Ok(strip_one_sni_trailing_dot(&ascii).to_string())
        }
        _ => Err(MESH_CONDITION_SNI_UNCONVERTIBLE),
    }
}

/// Canonical spelling of one `destination.port` condition value, or `None` when
/// the value is not a port.
///
/// The value is compared as a string with the connection's port in plain
/// decimal, so leading zeros are dropped (`0443` is port 443). Only ASCII
/// digits are accepted: Rust's integer parser also takes a leading `+`, which
/// Istio refuses. A value over [`MAX_MESH_CONDITION_VALUE_LEN`] keeps its
/// spelling, because some surfaces normalize before they validate the length.
fn canonical_mesh_condition_port_value(value: &str) -> Option<String> {
    if value.len() > MAX_MESH_CONDITION_VALUE_LEN
        || !value.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    value.parse::<u16>().ok().map(|port| port.to_string())
}

/// Normalize one `when[]` entry's values at load so the request path compares
/// them without re-normalizing.
///
/// `connection.sni` values take their canonical spelling
/// ([`canonical_mesh_condition_sni_value`]): one trailing dot stripped, ASCII
/// lowercased, and a U-label converted to its A-label. `destination.port`
/// values take plain decimal ([`canonical_mesh_condition_port_value`]). A value
/// with no canonical spelling is left as written for
/// [`validate_mesh_condition`] to reject. Every other key is left as written.
/// Idempotent. Runs on every surface that loads a policy: Kubernetes
/// translation, file/native `MeshConfig` normalization, and `mesh_authz`
/// construction.
pub(crate) fn normalize_mesh_condition_values(condition: &mut ConditionMatch) {
    let canonicalize: fn(&str) -> Option<String> = match condition.key.as_str() {
        CONDITION_CONNECTION_SNI => |value: &str| canonical_mesh_condition_sni_value(value).ok(),
        CONDITION_DESTINATION_PORT => canonical_mesh_condition_port_value,
        _ => return,
    };
    for value in condition
        .values
        .iter_mut()
        .chain(condition.not_values.iter_mut())
    {
        if let Some(canonical) = canonicalize(value) {
            *value = canonical;
        }
    }
}

/// Validate the CIDR/bare-IP syntax used by `source.ip` / `remote.ip` /
/// `destination.ip` condition values. Malformed entries would never match at
/// runtime, which is fail-open for DENY policies.
pub fn validate_mesh_condition_ip_block(cidr: &str) -> Result<(), String> {
    let trimmed = cidr.trim();
    if trimmed.is_empty() {
        return Err("IP block must not be empty".to_string());
    }
    match trimmed.split_once('/') {
        Some((net, prefix_str)) => {
            let ip = net
                .parse::<IpAddr>()
                .map_err(|_| format!("invalid IP in CIDR {cidr:?}"))?;
            let prefix = prefix_str
                .parse::<u8>()
                .map_err(|_| format!("invalid prefix length in CIDR {cidr:?}"))?;
            let max = match ip {
                IpAddr::V4(_) => 32,
                IpAddr::V6(v6) => {
                    if v6.to_ipv4_mapped().is_some() && prefix < 96 {
                        return Err(format!(
                            "IPv4-mapped IPv6 CIDR prefix \"{prefix}\" must be at least 96 in \
                             CIDR {cidr:?}"
                        ));
                    }
                    128
                }
            };
            if prefix > max {
                return Err(format!(
                    "prefix length \"{prefix}\" out of range (maximum {max}) in CIDR {cidr:?}"
                ));
            }
            Ok(())
        }
        None => trimmed
            .parse::<IpAddr>()
            .map(|_| ())
            .map_err(|_| format!("invalid IP address {cidr:?}")),
    }
}

pub(crate) fn bracketed_mesh_attribute_name<'a>(key: &'a str, prefix: &str) -> Option<&'a str> {
    let name = key.strip_prefix(prefix)?.strip_suffix(']')?;
    // Match Istio's validateMapKey shape exactly: the fixed first `[` and the
    // final `]` delimit one non-empty map key. Istio deliberately does not
    // validate the interior as an HTTP HeaderName here. Rejecting a shape it
    // admits drops the entire AuthorizationPolicy, including unrelated DENY
    // rules. Known pseudo-headers are sourced from typed request facts at
    // runtime; other names that HTTP cannot carry simply remain absent.
    (!name.is_empty()).then_some(name)
}

/// Whether a `when:` condition key reads the `:path` pseudo-header
/// (`request.headers[:path]`, any ASCII case). Mesh authorization sources it
/// from the canonical request path, so it is judged on every spelling of that
/// path, like `paths:` / `notPaths:` (issue #5948).
pub(crate) fn mesh_condition_key_reads_path(key: &str) -> bool {
    let Some(name) = bracketed_mesh_attribute_name(key, CONDITION_REQUEST_HEADERS_PREFIX) else {
        return false;
    };
    name.eq_ignore_ascii_case(":path")
}

fn bracketed_mesh_claim_path(key: &str) -> Option<&str> {
    let path = key
        .strip_prefix(CONDITION_REQUEST_AUTH_CLAIMS_PREFIX)?
        .strip_suffix(']')?;
    // Istio applies the same loose map-key framing here. Well-formed nested
    // paths use `a][b` and match the flattened validated-claim store; unusual
    // admitted interiors that no validated claim can materialize stay absent
    // without causing the whole policy to be discarded.
    (!path.is_empty()).then_some(path)
}

/// Abstraction over per-workload label maps.
///
/// `mesh_authz` carries labels in a `BTreeMap<String, String>` (the
/// canonical [`crate::modes::mesh::slice::MeshSlice`] form), the Kubernetes injector
/// keeps them in a `HashMap`, and tests freely build either. This trait lets
/// the scope-matching helpers below accept any of those without copying.
pub trait WorkloadLabels {
    fn lookup(&self, key: &str) -> Option<&str>;
}

impl<S: ::std::hash::BuildHasher> WorkloadLabels for HashMap<String, String, S> {
    #[inline]
    fn lookup(&self, key: &str) -> Option<&str> {
        self.get(key).map(String::as_str)
    }
}

impl WorkloadLabels for ::std::collections::BTreeMap<String, String> {
    #[inline]
    fn lookup(&self, key: &str) -> Option<&str> {
        self.get(key).map(String::as_str)
    }
}

/// Returns `true` when `policy.scope` applies to a workload whose namespace is
/// `proxy_namespace` and whose labels are `proxy_labels`.
///
/// This is the **single canonical scope-matching helper** used by both the
/// xDS / native MeshSubscribe slice builder ([`crate::modes::mesh::slice::MeshSlice::from_gateway_config`])
/// and the `mesh_authz` plugin's per-policy filter so that scope semantics
/// stay byte-identical across the two surfaces.
///
/// Semantics:
/// - [`PolicyScope::MeshWide`] — applies to every workload.
/// - [`PolicyScope::Namespace`] — applies iff `proxy_namespace == policy.scope.namespace`.
/// - [`PolicyScope::WorkloadSelector`] — applies iff (a) the selector's
///   namespace is unset or equal to `proxy_namespace` AND (b) every
///   `(key, value)` in `selector.labels` is present in `proxy_labels` with the
///   same value (subset match — empty selector labels means "any workload in
///   the optional namespace").
/// - [`PolicyScope::TargetRefs`] — never matches via bare namespace/labels alone.
///   Waypoint Gateway / GatewayClass attachments require
///   [`policy_scope_applies_with_waypoint`]; Service attachments match
///   destination identity through exact service namespace/name membership
///   ([`policy_target_attachment_applies_to_service`],
///   [`crate::modes::mesh::runtime::PolicyScopeCache::policy_applies_for_destination`],
///   ServiceWaypoint narrowing). Targeted policies never broaden onto Sidecar
///   workloads or sibling Services that share selector labels.
pub fn policy_scope_applies_to_workload<L: WorkloadLabels + ?Sized>(
    policy: &MeshPolicy,
    proxy_namespace: &str,
    proxy_labels: &L,
) -> bool {
    scope_applies_to_workload(&policy.scope, proxy_namespace, proxy_labels)
}

/// Returns `true` when a [`PolicyScope`] applies to a workload whose
/// namespace is `proxy_namespace` and whose labels are `proxy_labels`.
///
/// Same semantics as [`policy_scope_applies_to_workload`] but accepts a
/// bare `PolicyScope` instead of a full `MeshPolicy`, making it reusable
/// for `MeshRequestAuthentication` scope filtering.
pub fn scope_applies_to_workload<L: WorkloadLabels + ?Sized>(
    scope: &PolicyScope,
    proxy_namespace: &str,
    proxy_labels: &L,
) -> bool {
    match scope {
        PolicyScope::MeshWide => true,
        PolicyScope::Namespace {
            namespace: policy_namespace,
        } => policy_namespace == proxy_namespace,
        PolicyScope::WorkloadSelector { selector } => {
            workload_selector_matches(selector, proxy_namespace, proxy_labels)
        }
        // AuthorizationPolicy targetRefs are waypoint/attachment scoped; bare
        // label matching would broaden them onto Sidecar workloads.
        PolicyScope::TargetRefs { .. } => false,
    }
}

/// The exact waypoint identity a targeted policy attachment is evaluated
/// against.
///
/// This is the ONE place Gateway / GatewayClass `targetRefs` matching is
/// decided, shared by slice narrowing, the `mesh_authz` cold-path retain, and
/// the request-path destination check. Retention uses OR semantics over the
/// whole attachment list and never prunes the non-matching arms, so a runtime
/// consumer that assumed "the policy is here, therefore its Gateway arm
/// matched" would let a policy targeting `{Service reviews, Gateway wp-b}`
/// apply to EVERY destination at `wp-a`. Carrying the exact context and
/// re-checking is what keeps true OR semantics without that broadening.
///
/// All fields are borrowed and `Copy`; constructing one per request allocates
/// nothing.
#[derive(Debug, Clone, Copy, Default)]
pub struct WaypointAttachment<'a> {
    /// Namespace of the waypoint proxy serving this slice.
    pub namespace: &'a str,
    /// `Gateway.metadata.name` of the waypoint, when this IS a waypoint slice.
    /// `None` means "not a waypoint" and makes every attachment fail closed:
    /// Istio only applies `targetRefs` policies at waypoint proxies.
    pub name: Option<&'a str>,
    /// Authoritative `Gateway.spec.gatewayClassName` for [`Self::name`].
    /// `None` (unknown class) fails GatewayClass attachments closed.
    pub gateway_class: Option<&'a str>,
}

impl WaypointAttachment<'_> {
    /// Whether this exact waypoint is the resource `attachment` names.
    ///
    /// `Service` attachments are destination-resource identity and are never
    /// decided here — see [`policy_target_attachment_applies_to_service`].
    #[inline]
    pub fn matches(&self, attachment: &PolicyTargetAttachment) -> bool {
        let Some(waypoint_name) = self.name else {
            return false;
        };
        match attachment {
            PolicyTargetAttachment::Gateway { namespace, name } => {
                waypoint_name == name.as_str() && namespace == self.namespace
            }
            PolicyTargetAttachment::GatewayClass { name } => self
                .gateway_class
                .is_some_and(|class| class == name.as_str()),
            PolicyTargetAttachment::Service { .. } => false,
        }
    }
}

/// Waypoint-aware policy scope predicate.
///
/// Extends [`policy_scope_applies_to_workload`] so Gateway / GatewayClass
/// `targetRefs` attachments apply inside the matching ServiceWaypoint slice
/// without broadening onto Sidecar / Ambient workloads.
///
/// `waypoint_gateway_class` must be the authoritative
/// `Gateway.spec.gatewayClassName` for this waypoint (from
/// [`MeshWaypointBinding::gateway_class_name`]). A `GatewayClass` attachment
/// matches only that exact class — `istio-waypoint` never attaches to a
/// `ferrum-waypoint` Gateway (and vice versa). Missing class evidence, and a
/// non-waypoint proxy, both fail closed.
pub fn policy_scope_applies_with_waypoint<L: WorkloadLabels + ?Sized>(
    policy: &MeshPolicy,
    proxy_namespace: &str,
    proxy_labels: &L,
    waypoint_name: Option<&str>,
    waypoint_gateway_class: Option<&str>,
) -> bool {
    match &policy.scope {
        PolicyScope::TargetRefs { attachments } => {
            let waypoint = WaypointAttachment {
                namespace: proxy_namespace,
                name: waypoint_name,
                gateway_class: waypoint_gateway_class,
            };
            attachments
                .iter()
                .any(|attachment| waypoint.matches(attachment))
        }
        _ => policy_scope_applies_to_workload(policy, proxy_namespace, proxy_labels),
    }
}

/// Returns `true` when a Service-targeted attachment names this exact service.
///
/// Used by ServiceWaypoint narrowing so a policy attached to Service `reviews`
/// is kept when that service is bound to the waypoint, even though the waypoint
/// pod's own labels have nothing to do with the Service's pod selector.
/// Membership is exact `(namespace, name)` — never a label overlap.
pub fn policy_target_attachment_applies_to_service(
    attachment: &PolicyTargetAttachment,
    service_namespace: &str,
    service_name: &str,
) -> bool {
    match attachment {
        PolicyTargetAttachment::Service { namespace, name } => {
            namespace == service_namespace && name == service_name
        }
        PolicyTargetAttachment::Gateway { .. } | PolicyTargetAttachment::GatewayClass { .. } => {
            false
        }
    }
}

/// Supported waypoint `GatewayClass` names (`istio-waypoint` / `ferrum-waypoint`).
#[inline]
pub fn is_supported_waypoint_gateway_class_name(name: &str) -> bool {
    name.eq_ignore_ascii_case("istio-waypoint") || name.eq_ignore_ascii_case("ferrum-waypoint")
}

/// Returns `true` when a [`WorkloadSelector`] matches a workload whose
/// namespace is `proxy_namespace` and whose labels are `proxy_labels`. Same
/// shape as [`policy_scope_applies_to_workload`]; lifted so PeerAuthentication
/// selector matching shares the same predicate.
pub fn workload_selector_matches<L: WorkloadLabels + ?Sized>(
    selector: &WorkloadSelector,
    proxy_namespace: &str,
    proxy_labels: &L,
) -> bool {
    if let Some(selector_namespace) = selector.namespace.as_ref()
        && selector_namespace != proxy_namespace
    {
        return false;
    }
    labels_match_subset(&selector.labels, proxy_labels)
}

// ── RequestAuthentication ─────────────────────────────────────────────────

/// Represents an Istio `RequestAuthentication` resource translated into
/// Ferrum's model. Declares which JWTs are accepted for a workload.
///
/// Semantics mirror Istio: RequestAuthentication is **permissive** by
/// default — it only declares which JWTs are *valid*, not which are
/// *required*. A request with no JWT passes through. An invalid JWT is
/// rejected. A valid JWT has its claims extracted and identity propagated.
/// Enforcement (requiring a JWT) comes from `AuthorizationPolicy`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
/// Closed with its JWT rule types (issue #6616), like the authorization
/// grammar: a misspelled `refused` or `jwt_rules` member would otherwise drop
/// a refusal or a token requirement. Since the 1.0 config freeze every native
/// mesh resource type is closed, inventory types (`Workload`, `MeshService`)
/// included (`unknown_mesh_fields_are_rejected`).
#[serde(deny_unknown_fields)]
pub struct MeshRequestAuthentication {
    pub name: String,
    pub namespace: String,
    pub scope: PolicyScope,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub jwt_rules: Vec<MeshJwtRule>,
    /// Set by Kubernetes translation when Ferrum refused this
    /// RequestAuthentication (issue #6656). A refused resource cannot be
    /// enforced faithfully (its JWT providers, token locations or
    /// gateway-owned claim headers are unknown), so instead of being dropped,
    /// which would leave the selected workloads with no JWT validation at
    /// all, it is carried with no rules and the data plane refuses every
    /// HTTP request to those workloads until the resource is fixed.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub refused: bool,
}

/// A single JWT validation rule within a [`MeshRequestAuthentication`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshJwtRule {
    pub issuer: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub audiences: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwks_uri: Option<String>,
    /// Inline JWKS JSON (alternative to `jwks_uri`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwks: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub from_headers: Vec<JwtHeader>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub from_params: Vec<String>,
    #[serde(default)]
    pub forward_original_token: bool,
    /// Istio `jwtRules[].outputClaimToHeaders` (issue #4277).
    ///
    /// Ordered list, not a claim-keyed map: Istio allows the same claim to be
    /// published to more than one header. Every declared header is
    /// **gateway-owned** — the injected `jwks_auth` plugin removes it from the
    /// inbound request before validation and re-asserts it only from a
    /// validated token, so a client cannot forge one.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub output_claim_to_headers: Vec<MeshJwtClaimHeader>,
}

/// One `outputClaimToHeaders` entry: publish `claim` into request header
/// `header` after successful JWT validation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshJwtClaimHeader {
    /// Backend-visible request header name (normalized lowercase at
    /// translation; never a reserved/credential-bearing header).
    pub header: String,
    /// Dot-path claim to publish.
    pub claim: String,
}

/// Top-level JWT claims whose string value `request.auth.claims[...]` reads as a
/// space-delimited list. Istio always splits these two.
pub(crate) const MESH_SPACE_DELIMITED_CLAIMS: [&str; 2] = ["permission", "scope"];

/// Upper bound on `outputClaimToHeaders` entries per JWT rule accepted at the
/// K8s-translation and native/file/xDS boundaries. Every entry costs one
/// gateway-owned destination that is stripped from EVERY inbound request, so
/// the set stays small and bounded.
pub const MAX_MESH_JWT_OUTPUT_CLAIM_HEADERS: usize =
    crate::plugins::utils::claim_header_fanout::MAX_OUTPUT_CLAIM_HEADERS;

/// Upper bound on one `outputClaimToHeaders[].claim` dot path.
pub const MAX_MESH_JWT_CLAIM_PATH_LEN: usize = 256;

/// Validate and normalize one `outputClaimToHeaders` entry.
///
/// Fail-closed: an unusable header name or claim path is an error, never a
/// silently dropped mapping — dropping one would leave the destination
/// unowned, and therefore client-forgeable, on a workload whose backend was
/// migrated from Istio and trusts it. The returned header name is lowercase so
/// the runtime's gateway-owned destination set is case-normalized.
///
/// Diagnostics never echo a claim VALUE (there is none at config time) and
/// sanitize the operator-supplied names.
pub fn validate_mesh_jwt_claim_header(
    header: &str,
    claim: &str,
) -> Result<(String, String), String> {
    let header = header.trim();
    if !mesh_ext_authz_header_name_is_wellformed(header) {
        return Err(format!(
            "outputClaimToHeaders header {:?} is not a valid HTTP header name (RFC 9110 token, at most {MAX_MESH_EXT_AUTHZ_HEADER_NAME_LEN} bytes)",
            sanitize_mesh_ext_authz_diagnostic(header)
        ));
    }
    let lowercase = header.to_ascii_lowercase();
    if crate::plugins::utils::claim_header_fanout::is_output_claim_reserved_header(&lowercase) {
        return Err(format!(
            "outputClaimToHeaders header {lowercase:?} is hop-by-hop, framing, routing, credential-bearing, or gateway-reserved and cannot carry a JWT claim"
        ));
    }
    let claim = claim.trim();
    if claim.is_empty() || claim.split('.').any(str::is_empty) {
        return Err(format!(
            "outputClaimToHeaders claim for header {lowercase:?} must be a non-empty dot path without empty segments"
        ));
    }
    if claim.len() > MAX_MESH_JWT_CLAIM_PATH_LEN {
        return Err(format!(
            "outputClaimToHeaders claim for header {lowercase:?} must be at most {MAX_MESH_JWT_CLAIM_PATH_LEN} bytes"
        ));
    }
    if claim.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(format!(
            "outputClaimToHeaders claim for header {lowercase:?} must not contain whitespace or control characters"
        ));
    }
    Ok((lowercase, claim.to_string()))
}

/// Validate a complete `outputClaimToHeaders` list, rejecting duplicates.
///
/// A repeated destination header is refused rather than resolved by order: two
/// claims mapping onto one header would make the gateway-asserted value depend
/// on which claim happened to resolve.
pub fn validate_mesh_jwt_output_claim_headers(
    entries: &[MeshJwtClaimHeader],
) -> Result<(), String> {
    if entries.len() > MAX_MESH_JWT_OUTPUT_CLAIM_HEADERS {
        return Err(format!(
            "outputClaimToHeaders supports at most {MAX_MESH_JWT_OUTPUT_CLAIM_HEADERS} entries"
        ));
    }
    let mut seen: Vec<String> = Vec::with_capacity(entries.len());
    for entry in entries {
        let (header, _claim) = validate_mesh_jwt_claim_header(&entry.header, &entry.claim)?;
        if seen.iter().any(|existing| {
            crate::proxy::headers::field_names_equivalent_for_backends(existing, &header)
        }) {
            return Err(format!(
                "outputClaimToHeaders declares header {header:?} more than once; a destination may be asserted from exactly one claim"
            ));
        }
        seen.push(header);
    }
    Ok(())
}

/// A header location from which to extract a JWT.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JwtHeader {
    pub name: String,
    /// Prefix stripped before validation (e.g., `"Bearer "`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
}

// ── Telemetry ─────────────────────────────────────────────────────────────

/// Raw Telemetry resource from Istio CRD translation (before workload merge).
///
/// The whole Telemetry document is closed (`deny_unknown_fields`, issue
/// #6616): the resource, its `config`, the tracing / metrics / access-logging
/// sections, each tracing provider envelope and `config`, each tag override
/// and its operation, and the access-log filter. It is operator-authored
/// policy, not inventory, and a misspelled key would otherwise silently drop
/// the setting it names (`tag_overides` removes every override,
/// `filtr` logs every request). Direct `workload_metrics` plugin config
/// reaches the same objects through its own allowlists.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshTelemetryResource {
    pub name: String,
    pub namespace: String,
    #[serde(default)]
    pub scope: PolicyScope,
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object")]
    pub config: MeshTelemetryConfig,
}

/// Merged telemetry configuration for a workload. Closed; see
/// [`MeshTelemetryResource`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct MeshTelemetryConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_optional_object")]
    pub tracing: Option<MeshTracingConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_optional_object")]
    pub metrics: Option<MeshMetricsConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_optional_object")]
    pub access_logging: Option<MeshAccessLoggingConfig>,
}

/// Closed schema (`deny_unknown_fields`): a misspelled or removed key — such as
/// the retired singular `provider` — fails the load instead of silently
/// disabling tracing.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshTracingConfig {
    /// Istio tracing mode selector — `Server`, `Client`, or `ClientAndServer`.
    /// `None` defers to the default (Istio treats unset as SERVER for sidecar
    /// inbound and CLIENT for sidecar outbound). The mesh plugin injection
    /// path turns this into a `direction_emit` field on the `workload_metrics`
    /// plugin instance so a single plugin handles both sides of a hop.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<TelemetryTracingMode>,
    /// Sampling percentage 0.0–100.0. `None` inherits from less-specific Telemetry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sampling_percentage: Option<f64>,
    /// Istio `disableSpanReporting`.
    #[serde(
        default,
        alias = "disableSpanReporting",
        skip_serializing_if = "Option::is_none"
    )]
    pub disable_span_reporting: Option<bool>,
    /// Literal custom tags and environment-tag `defaultValue` fallbacks injected
    /// into every span / transaction metadata. Live environment values are never
    /// resolved from this map on the controller; see [`Self::custom_env_tags`].
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub custom_tags: HashMap<String, String>,
    /// Custom tags resolved from request headers at runtime.
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub custom_header_tags: HashMap<String, String>,
    /// Istio `customTags.<tag>.environment` references carried as
    /// `tag_name -> env_var_name`. The Kubernetes translator never reads the
    /// controller-host environment: the mesh data plane resolves these at
    /// `workload_metrics` construction/reload. A present value overrides any
    /// matching [`Self::custom_tags`] default; a missing variable without a
    /// default omits the tag (Istio/Envoy semantics).
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub custom_env_tags: HashMap<String, String>,
    /// Header and environment-variable names whose values header / env custom
    /// tags may copy verbatim. A source not listed here is emitted as
    /// `[REDACTED]` (fail closed, issue #6619); credential-shaped names are
    /// rejected. A more specific Telemetry resource with a non-empty list
    /// replaces the inherited one.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub safe_tag_sources: Vec<String>,
    /// Provider-specific tracing backends (Zipkin / Datadog / Lightstep / OpenTelemetry).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub providers: Vec<TracingProvider>,
}

impl MeshTracingConfig {
    /// Merge custom-tag definitions while preserving the oneof semantics of
    /// Istio's literal/header/environment tag sources.
    ///
    /// `custom_tags` may accompany a header or environment source as its
    /// `defaultValue`, so every key named by `next` replaces that key across
    /// all three maps before the new source and optional fallback are copied.
    /// Without the cross-map removal, a more-specific source can leave an
    /// inherited environment/header lookup or literal fallback active.
    pub fn merge_custom_tag_sources(
        &mut self,
        custom_tags: &HashMap<String, String>,
        custom_header_tags: &HashMap<String, String>,
        custom_env_tags: &HashMap<String, String>,
    ) {
        let keys: HashSet<&str> = custom_tags
            .keys()
            .chain(custom_header_tags.keys())
            .chain(custom_env_tags.keys())
            .map(String::as_str)
            .collect();

        for key in keys {
            self.custom_tags.remove(key);
            self.custom_header_tags.remove(key);
            self.custom_env_tags.remove(key);

            if let Some(value) = custom_tags.get(key) {
                self.custom_tags.insert(key.to_string(), value.clone());
            }
            if let Some(header) = custom_header_tags.get(key) {
                self.custom_header_tags
                    .insert(key.to_string(), header.clone());
            }
            if let Some(env_var) = custom_env_tags.get(key) {
                self.custom_env_tags
                    .insert(key.to_string(), env_var.clone());
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TelemetryTracingMode {
    Client,
    Server,
    ClientAndServer,
}

impl TelemetryTracingMode {
    /// Whether this mode covers server-side (inbound) span emission.
    pub fn emits_server(self) -> bool {
        matches!(self, Self::Server | Self::ClientAndServer)
    }

    /// Whether this mode covers client-side (outbound) span emission.
    pub fn emits_client(self) -> bool {
        matches!(self, Self::Client | Self::ClientAndServer)
    }
}

/// Tracing backend selection for a `MeshTracingConfig`.
///
/// Mirrors Istio's `Tracing.providers[]` provider definitions for the four
/// most common backends. Serialised with `kind` discriminator + `config`
/// payload so a future variant can be appended without an `unknown`-handling
/// shim on older DPs (serde will simply fail to deserialise an unknown
/// variant and the slice update is rejected at slice-apply time, consistent
/// with the rest of the mesh slice contract).
///
/// Closed (`deny_unknown_fields`): the envelope admits only `kind` and
/// `config`, and each variant's `config` only its own fields. The direct
/// `workload_metrics` plugin config also checks both with per-kind allowlists
/// (`src/plugins/mesh/workload_metrics.rs`, `*_PROVIDER_CONFIG_KEYS`) for its
/// own diagnostics. Adding a variant field here means adding it there too.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    rename_all = "snake_case",
    tag = "kind",
    content = "config",
    deny_unknown_fields
)]
pub enum TracingProvider {
    Zipkin {
        url: String,
    },
    Datadog {
        agent_url: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        service: Option<String>,
    },
    Lightstep {
        collector_url: String,
        #[serde(alias = "accessTokenEnv")]
        access_token_env: String,
    },
    #[serde(rename = "opentelemetry")]
    OpenTelemetry {
        endpoint: String,
    },
}

impl fmt::Debug for TracingProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Zipkin { url } => f.debug_struct("Zipkin").field("url", url).finish(),
            Self::Datadog { agent_url, service } => f
                .debug_struct("Datadog")
                .field("agent_url", agent_url)
                .field("service", service)
                .finish(),
            Self::Lightstep {
                collector_url,
                access_token_env,
            } => f
                .debug_struct("Lightstep")
                .field("collector_url", collector_url)
                .field("access_token_env", access_token_env)
                .finish(),
            Self::OpenTelemetry { endpoint } => f
                .debug_struct("OpenTelemetry")
                .field("endpoint", endpoint)
                .finish(),
        }
    }
}

/// Closed; see [`MeshTelemetryResource`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshMetricsConfig {
    /// Tag overrides: rename, remove, or set custom values for metric tags.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub tag_overrides: Vec<MetricTagOverride>,
    /// Specific metric names to disable.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub disabled_metrics: Vec<String>,
}

/// Closed; see [`MeshTelemetryResource`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MetricTagOverride {
    /// Metric family this override targets. `None` applies to every supported
    /// mesh metric for direct/native configurations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metric: Option<String>,
    pub name: String,
    pub operation: TagOverrideOperation,
}

/// Closed like [`PolicyScope`]: each `type` admits only its own members, and
/// the unit `remove` variant uses [`deserialize_closed_unit_variant`] because
/// serde's internally tagged unit variants otherwise ignore extra members.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "type", deny_unknown_fields)]
pub enum TagOverrideOperation {
    #[serde(deserialize_with = "deserialize_closed_unit_variant")]
    Remove,
    Rename {
        new_name: String,
    },
    /// Static UPSERT value (decoded Telemetry string literal or direct plugin config).
    Set {
        value: String,
    },
    /// Compiled Telemetry UPSERT CEL expression evaluated at metric emission.
    SetExpr {
        expression: super::metric_tag_cel::MetricTagCelExpr,
    },
}

/// Closed; see [`MeshTelemetryResource`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshAccessLoggingConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_optional_object")]
    pub filter: Option<AccessLogFilter>,
}

fn default_true() -> bool {
    true
}

/// Simple access log filter operating on transaction summary fields.
///
/// Pure conjunctions of supported predicates are stored in the flat fields.
/// Expressions containing `||` compile to the optional [`AccessLogFilterExpr`]
/// tree instead. Closed; see [`MeshTelemetryResource`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessLogFilter {
    /// Only log responses with status code >= this value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_code_min: Option<u16>,
    /// Only log responses with status code <= this value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_code_max: Option<u16>,
    /// Only log requests with latency above this threshold (ms).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_latency_ms: Option<u64>,
    /// Only log requests that resulted in an error.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub errors_only: bool,
    /// Boolean expression compiled from an Istio Telemetry `filter.expression`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expression: Option<super::access_log_filter::AccessLogFilterExpr>,
}

// ── ProxyConfig ───────────────────────────────────────────────────────────

/// Represents an Istio `ProxyConfig` (`networking.istio.io/v1beta1`) resource
/// translated into Ferrum's model.
///
/// ProxyConfig carries config-time, read-only settings for a workload's
/// data plane: `concurrency`, `image`, `environmentVariables`, and tracing
/// `sampling`. It has **no data-plane request-path impact** — values are
/// applied at slice-apply time (cold path) and surfaced to operator
/// tooling. Tracing `sampling` flows into the injected `workload_metrics`
/// plugin's `sampling_percentage` field.
///
/// Scope resolution mirrors the canonical [`PolicyScope`] used by
/// `PeerAuthentication`, `RequestAuthentication`, and `Telemetry`: a
/// resource in the Istio root namespace with no selector is `MeshWide`; a
/// resource in any other namespace with no selector is `Namespace`-scoped;
/// any resource with a selector is `WorkloadSelector`-scoped (with the
/// `namespace` set when not in the root namespace, mirroring the Istio
/// "root-namespace selectors apply mesh-wide" rule used by Telemetry / RA).
/// Most-specific match wins per workload (WorkloadSelector > Namespace >
/// MeshWide); same-specificity ties are broken by ASCII-ordered name.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshProxyConfig {
    pub name: String,
    pub namespace: String,
    /// Resolved [`PolicyScope`] capturing Istio's root-namespace +
    /// selector semantics. See struct docs for the full table.
    #[serde(default)]
    pub scope: PolicyScope,
    /// `spec.concurrency` — informational; surfaced to operator tooling.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub concurrency: Option<u32>,
    /// `spec.image.imageType` — informational; surfaced to operator tooling.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    /// `spec.environmentVariables` — informational; surfaced to operator tooling.
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub environment: HashMap<String, String>,
    /// `spec.tracing.sampling` — percentage 0-100; merged into
    /// `workload_metrics.sampling_percentage` at slice-apply time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tracing_sampling: Option<f64>,
}

/// Returns `true` when a [`MeshProxyConfig`] applies to a workload whose
/// namespace is `proxy_namespace` and whose labels are `proxy_labels`.
///
/// Delegates to the canonical [`scope_applies_to_workload`] helper so
/// ProxyConfig honors the same root-namespace + selector semantics as
/// every other Istio mesh resource (PeerAuthentication, Telemetry,
/// RequestAuthentication, AuthorizationPolicy).
pub fn proxy_config_applies_to_workload<L: WorkloadLabels + ?Sized>(
    config: &MeshProxyConfig,
    proxy_namespace: &str,
    proxy_labels: &L,
) -> bool {
    scope_applies_to_workload(&config.scope, proxy_namespace, proxy_labels)
}

/// Returns `true` when every `(key, value)` in `selector_labels` is present
/// in `proxy_labels` with the same value. Empty `selector_labels` always
/// matches (subset semantics). Shared by [`workload_selector_matches`].
#[inline]
fn labels_match_subset<L: WorkloadLabels + ?Sized>(
    selector_labels: &HashMap<String, String>,
    proxy_labels: &L,
) -> bool {
    selector_labels
        .iter()
        .all(|(key, value)| proxy_labels.lookup(key) == Some(value.as_str()))
}

/// Returns true when a ServiceEntry is visible to a workload namespace under
/// Ferrum's egress materialization rules. Empty `export_to` is intentionally
/// namespace-local to avoid cross-tenant exposure by omission. Istio
/// `workloadSelector` describes backing workloads/endpoints, not which clients
/// may consume the service, so it is deliberately not part of this visibility
/// check.
pub fn service_entry_exported_to_namespace(entry: &ServiceEntry, workload_namespace: &str) -> bool {
    export_visibility_admits(&entry.export_to, &entry.namespace, workload_namespace)
}

/// The order in which a mesh node in `namespace` settles competing
/// ServiceEntries. The first entry to make a claim holds it.
///
/// ServiceEntries compete when only one of them can supply something: the
/// route of an external host on an EgressGateway, a TCP egress port, a UDP
/// `(host, port)`, or the namespace whose DestinationRules govern a host.
/// Every one of those decisions walks the entries in this order, on the
/// control plane and on the data plane, so the entry that supplies a host's
/// route is also the entry whose namespace may shape it:
///
/// 1. entries in the node's own namespace;
/// 2. entries in the mesh root namespace;
/// 3. all other entries, in the order the configuration lists them. The
///    Kubernetes translator lists them oldest first, and slices and carriers keep
///    that order, so a namespace's name never decides and a newer entry never
///    displaces an older one.
pub(crate) fn service_entries_by_precedence<'a>(
    service_entries: impl IntoIterator<Item = &'a ServiceEntry>,
    namespace: &str,
    root_namespace: &str,
) -> Vec<&'a ServiceEntry> {
    let namespace = namespace.trim();
    let root_namespace = root_namespace.trim();
    let mut ordered: Vec<&'a ServiceEntry> = service_entries.into_iter().collect();
    // `sort_by_key` is stable: entries of one rank keep their listed order.
    ordered.sort_by_key(|entry| {
        let declaring_namespace = entry.namespace.trim();
        if declaring_namespace == namespace {
            0u8
        } else if declaring_namespace == root_namespace {
            1
        } else {
            2
        }
    });
    ordered
}

/// The ONE `exportTo` visibility evaluator, shared by ServiceEntry,
/// DestinationRule, and VirtualService-derived CORS policy so the three can
/// never drift apart.
///
/// `.` expands against `declaring_namespace` — which is why every carrier of
/// an `exportTo` list must also carry its declaring namespace. An EMPTY list
/// is namespace-local: Ferrum's fail-closed-by-omission convention on the
/// native/file/carrier sources (Kubernetes translation materializes Istio's
/// public default as an explicit `["*"]` instead of leaving the list empty).
///
/// Every source canonicalizes entries before this evaluator runs. Deliberately
/// do not reinterpret padded or otherwise unnormalized input here: an invalid
/// value must match nothing until boundary normalization and validation have
/// accepted it, never accidentally widen visibility.
pub(crate) fn export_visibility_admits(
    export_to: &[String],
    declaring_namespace: &str,
    workload_namespace: &str,
) -> bool {
    let declaring_namespace = declaring_namespace.trim();
    let workload_namespace = workload_namespace.trim();
    if export_to.is_empty() {
        return declaring_namespace == workload_namespace;
    }

    export_to.iter().any(|target| {
        target == "*"
            || target == workload_namespace
            || (target == "." && declaring_namespace == workload_namespace)
    })
}

/// THE `exportTo` entry canonicalizer, and the other half of
/// [`export_visibility_admits`]'s contract.
///
/// The evaluator deliberately refuses to reinterpret padded input, which only
/// holds as a safety property if EVERY source canonicalizes first — otherwise
/// a boundary that validates a trimmed copy (`validate_mesh_export_to` trims
/// per entry) accepts `" beta "` while the stored entry goes on to match
/// nothing, i.e. accepted-then-silently-inert. Config-source normalization
/// (`MeshConfig::normalize`), the Kubernetes translator, and the xDS carrier
/// decode paths all funnel through this ONE function so they cannot drift.
///
/// Trimming is the whole transformation: an entry that is still invalid after
/// trimming stays invalid and is rejected by [`validate_mesh_export_to`].
pub fn normalize_mesh_export_to(export_to: &mut [String]) {
    for entry in export_to {
        let trimmed = entry.trim();
        if trimmed.len() != entry.len() {
            *entry = trimmed.to_string();
        }
    }
}

/// True when this DestinationRule is exported to `workload_namespace`
/// (issue #2465).
///
/// This is the visibility half of DestinationRule selection and runs BEFORE
/// [`destination_rule_lookup_tier`]: a rule the subscriber cannot see is never
/// eligible for any tier, so root-namespace fallback can never resurrect a
/// namespace-local rule.
pub fn destination_rule_exported_to_namespace(
    rule: &MeshDestinationRule,
    workload_namespace: &str,
) -> bool {
    export_visibility_admits(&rule.export_to, &rule.namespace, workload_namespace)
}

/// Istio's DestinationRule lookup path, most specific first (issue #2469).
///
/// Istio resolves the DestinationRule for a destination host by searching the
/// client's own namespace, then the target service's namespace, then
/// `meshConfig.rootNamespace` — the FIRST tier that yields a visible rule
/// wins outright. Derived `Ord` follows the declaration order, so
/// `Client < Service < Root < Unscoped` and "smallest tier wins" is the
/// selection rule.
///
/// [`Unscoped`](Self::Unscoped) is the lowest-priority bucket for a rule whose
/// namespace is none of the three: slice narrowing refuses those outright, so
/// it only ever appears on the data-plane materialization pass, where it keeps
/// an unexpected rule from outranking a properly scoped one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DestinationRuleLookupTier {
    /// Declared in the client workload's own namespace.
    Client,
    /// Declared in the target service's namespace.
    Service,
    /// Declared in the configured `istio_root_namespace`.
    Root,
    /// Declared somewhere else entirely.
    Unscoped,
}

impl DestinationRuleLookupTier {
    /// True when this tier is part of Istio's lookup path at all.
    #[inline]
    pub fn is_in_lookup_path(self) -> bool {
        self != DestinationRuleLookupTier::Unscoped
    }
}

/// Classify a DestinationRule's declaring namespace into its Istio lookup tier.
///
/// Ties resolve to the most specific tier (a rule in a namespace that is both
/// the client's and the service's is `Client`), so tier assignment never
/// depends on how `(namespace, name)` happens to sort.
///
/// `service_namespace` is `None` when the caller could not establish, from
/// evidence, which namespace owns the target service — an ambiguously owned
/// external host, or a two-label short host with no matching entry in the
/// service inventory. That DISABLES the service tier rather than guessing a
/// namespace: guessing lets a rule from an unrelated namespace nominate itself
/// as the owner of a host it does not own (issue #2469).
///
/// EVERY tier comparison is guarded against an empty namespace on the
/// authoritative side. An empty `client_namespace`, `service_namespace`, or
/// `root_namespace` disables that tier rather than matching every rule whose
/// own namespace also trims to empty.
///
/// **Root-namespace client exception** (issue #7395, Istio
/// `PushContext.destinationRule`): when the CLIENT itself runs in the root
/// namespace (an egress or ingress gateway in `istio-system`), only the root
/// namespace's PRIVATE rules ([`destination_rule_is_namespace_private`]) are
/// its client tier. Its exported rules are the mesh-wide defaults, so they
/// stay at the root tier, behind the target service's own rules; otherwise an
/// exported root wildcard such as `*.example.com` would override an exact
/// owner rule for every gateway in the root namespace.
pub fn destination_rule_lookup_tier(
    rule: &MeshDestinationRule,
    client_namespace: &str,
    service_namespace: Option<&str>,
    root_namespace: &str,
) -> DestinationRuleLookupTier {
    let rule_namespace = rule.namespace.trim();
    let client_namespace = client_namespace.trim();
    let service_namespace = service_namespace.map(str::trim).filter(|ns| !ns.is_empty());
    let root_namespace = root_namespace.trim();
    let client_is_root = !root_namespace.is_empty() && client_namespace == root_namespace;
    if !client_namespace.is_empty()
        && rule_namespace == client_namespace
        && (!client_is_root || destination_rule_is_namespace_private(rule))
    {
        DestinationRuleLookupTier::Client
    } else if service_namespace == Some(rule_namespace) {
        DestinationRuleLookupTier::Service
    } else if !root_namespace.is_empty() && rule_namespace == root_namespace {
        DestinationRuleLookupTier::Root
    } else {
        DestinationRuleLookupTier::Unscoped
    }
}

/// Whether a DestinationRule is visible only inside its own namespace: an
/// empty `exportTo` (namespace-local by Ferrum convention), or one whose every
/// entry is `.` or the declaring namespace itself. Istio's
/// root-namespace-local index holds exactly these rules; see
/// [`destination_rule_lookup_tier`].
pub fn destination_rule_is_namespace_private(rule: &MeshDestinationRule) -> bool {
    let declaring_namespace = rule.namespace.trim();
    rule.export_to
        .iter()
        .all(|target| target == "." || target == declaring_namespace)
}

/// Whether `entry` applies to a workload in `workload_namespace`: export
/// visibility only. `ServiceEntry.workload_selector` is carried but not
/// consumed (no endpoint selection from selected workloads), and Kubernetes
/// status reports it as a deferred field.
pub fn service_entry_applies_to_workload(entry: &ServiceEntry, workload_namespace: &str) -> bool {
    service_entry_exported_to_namespace(entry, workload_namespace)
}

// ── PeerAuthentication ────────────────────────────────────────────────────

/// A PeerAuthentication. `scope` is its only applicability shape, the same
/// [`PolicyScope`] every other mesh policy resource carries (issue #7243);
/// `namespace` is the declaring namespace, as on [`MeshPolicy`].
///
/// Closed (`deny_unknown_fields`, issue #6616) like the authorization grammar
/// and `MeshRequestAuthentication`: a misspelled `mtls_mode` would otherwise
/// default the policy to `PERMISSIVE`, admitting plaintext the operator meant
/// to refuse. The earlier scope-less `selector` form is therefore refused like
/// any other unknown member, and a document without `scope` is refused as
/// missing a required field; the ConfigSync revision that carries this shape
/// is `CONFIG_SYNC_PROTOCOL_REVISION` 4.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerAuthentication {
    pub name: String,
    pub namespace: String,
    pub scope: PolicyScope,
    #[serde(default)]
    pub mtls_mode: MtlsMode,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub port_overrides: HashMap<u16, MtlsMode>,
}

impl PeerAuthentication {
    /// Whether this policy has a non-empty workload selector. This is the
    /// canonical predicate for PeerAuthentication scope classification and
    /// `portLevelMtls` applicability across translated and native slices.
    pub fn has_workload_selector(&self) -> bool {
        matches!(
            &self.scope,
            PolicyScope::WorkloadSelector { selector } if selector.has_labels()
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MtlsMode {
    // ── PeerAuthentication server-side modes ──
    Strict,
    #[default]
    Permissive,
    Disable,
    /// Istio `UNSET`: inherit from the next-higher PeerAuthentication tier
    /// (workload port override -> workload mode -> namespace -> mesh-wide ->
    /// the `Permissive` default). Only valid on a [`PeerAuthentication`]'s
    /// `mtls_mode` / `port_overrides`; the canonical resolver in
    /// `slice::resolve_effective_mtls_mode` folds it into a concrete mode, so
    /// no resolved inbound posture is ever `Unset`.
    Unset,
    // ── DestinationRule client-side modes (Istio `ClientTLSSettings.mode`) ──
    /// SIMPLE: originate TLS to the backend, verify the server certificate.
    Simple,
    /// MUTUAL: originate mTLS with operator-provided client cert/key.
    Mutual,
    /// ISTIO_MUTUAL: originate mTLS using the workload's SPIFFE identity
    /// material (no explicit cert/key in the DR).
    IstioMutual,
}

impl MtlsMode {
    #[inline]
    pub fn is_peer_auth_mode(self) -> bool {
        matches!(
            self,
            Self::Strict | Self::Permissive | Self::Disable | Self::Unset
        )
    }
}

// ── ServiceEntry ──────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceEntry {
    pub name: String,
    pub namespace: String,
    pub hosts: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub endpoints: Vec<MeshEndpoint>,
    #[serde(default)]
    pub resolution: Resolution,
    #[serde(default)]
    pub location: ServiceEntryLocation,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub ports: Vec<ServicePort>,
    /// Optional Istio-style visibility list. Empty means namespace-local for
    /// Ferrum's materialization path; `*` exports mesh-wide, `.` exports to
    /// this entry's namespace, and a namespace value exports there explicitly.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub export_to: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_optional_object")]
    pub workload_selector: Option<WorkloadSelector>,
}

impl ServiceEntry {
    /// Whether traffic for this entry is dialed at its declared `endpoints[]`
    /// instead of at the ServiceEntry host itself.
    ///
    /// `STATIC` never dials the host, even with no usable endpoint. `DNS`
    /// dials the endpoints when any are declared (each address is a DNS name
    /// or an IP), otherwise the host. `NONE` declares no endpoints.
    pub fn dials_declared_endpoints(&self) -> bool {
        match self.resolution {
            Resolution::Static => true,
            Resolution::Dns => !self.endpoints.is_empty(),
            Resolution::None => false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Resolution {
    /// Resolve through DNS: the declared `endpoints[]` addresses when there
    /// are any, otherwise the ServiceEntry host.
    Dns,
    Static,
    #[default]
    None,
}

/// Whether a stream-family egress `ServiceEntry` host is a wildcard that cannot
/// be materialized into a dialable upstream target.
///
/// **Invariant: a wildcard host is only materializable when the operator
/// declared concrete endpoints.** Under `resolution: STATIC` or `DNS` with a
/// non-empty `endpoints[]`, the dial targets are those declared addresses and
/// the host is used only as the routing/authority identity, so `*.example.com`
/// is a perfectly serviceable route selector. Without endpoints (or under
/// `NONE`) there is no declared endpoint set, so the ServiceEntry host ITSELF
/// becomes the upstream target host — and the literal string `*.example.com` is
/// not resolvable by any resolver. HTTP-family DNS/NONE requests are exempt:
/// dispatch replaces a matching wildcard target with the concrete request
/// authority before DNS, SNI, and pool selection. HTTP-family STATIC entries
/// without endpoints still fail closed rather than resolving their route host.
///
/// Returns `true` for the unresolvable case, i.e. the host must be refused with
/// a field-named warning rather than materialized.
///
/// The datagram branch applies this predicate AND additionally refuses every
/// wildcard — see `build_udp_egress_destinations_for_entry`.
pub fn egress_host_is_unresolvable_wildcard(
    host: &str,
    resolution: Resolution,
    endpoint_count: usize,
) -> bool {
    let endpoints_are_dialed = matches!(resolution, Resolution::Static | Resolution::Dns);
    host.contains('*') && !(endpoints_are_dialed && endpoint_count > 0)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceEntryLocation {
    #[default]
    MeshExternal,
    MeshInternal,
}

fn serialize_sorted_hashmap<S, V>(
    map: &HashMap<String, V>,
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
    V: Serialize,
{
    use serde::ser::SerializeMap;
    let mut entries: Vec<(&String, &V)> = map.iter().collect();
    entries.sort_unstable_by_key(|(left, _)| *left);
    let mut state = serializer.serialize_map(Some(entries.len()))?;
    for (k, v) in entries {
        state.serialize_entry(k, v)?;
    }
    state.end()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshEndpoint {
    pub address: String,
    #[serde(
        default,
        skip_serializing_if = "HashMap::is_empty",
        serialize_with = "serialize_sorted_hashmap"
    )]
    pub ports: HashMap<String, u16>,
    #[serde(
        default,
        skip_serializing_if = "HashMap::is_empty",
        serialize_with = "serialize_sorted_hashmap"
    )]
    pub labels: HashMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    /// Optional load-balancing weight propagated from selected `WorkloadEntry`
    /// or explicit `ServiceEntry.endpoints[].weight`. `None` defaults to `1`;
    /// `Some(0)` follows Ferrum's explicit drain convention (excluded from
    /// target selection).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub weight: Option<u32>,
    /// Optional Istio-style `region/zone/subzone` locality propagated from the
    /// selected Pod's Node or `WorkloadEntry.locality`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locality: Option<String>,
}

/// True when a `WorkloadPort`'s L4 transport is compatible with a
/// `ServicePort`'s protocol.
///
/// `WorkloadEntry` ports carry `AppProtocol::Unknown` (Istio's schema omits an
/// L4 protocol tag on `WorkloadEntry.spec.ports`) and match when
/// `allow_unknown_wp_proto` is true. Kubernetes Pod container ports have an
/// explicit K8s transport (`Tcp` default, `Udp`, or unsupported protocols such
/// as `SCTP` mapped to `Unknown`), so callers pass `allow_unknown_wp_proto = false`
/// for Pods to ensure an `SCTP` container port never binds a TCP/HTTP/UDP
/// `ServiceEntry` port.
#[inline]
fn workload_port_matches_service_transport(
    se_proto: AppProtocol,
    wp_proto: AppProtocol,
    allow_unknown_wp_proto: bool,
) -> bool {
    if wp_proto == AppProtocol::Unknown {
        return allow_unknown_wp_proto;
    }
    let se_is_udp = matches!(se_proto, AppProtocol::Udp | AppProtocol::Dtls);
    let wp_is_udp = matches!(wp_proto, AppProtocol::Udp | AppProtocol::Dtls);
    se_is_udp == wp_is_udp
}

/// Parameters describing one workload (`Pod` or `WorkloadEntry`) selected by a
/// `ServiceEntry.workload_selector`.
pub(crate) struct SelectedWorkloadEndpointInput<'a> {
    pub addresses: &'a [String],
    pub ports: &'a [WorkloadPort],
    pub labels: &'a HashMap<String, String>,
    pub network: Option<&'a str>,
    pub weight: Option<u32>,
    pub locality: Option<&'a str>,
    /// True for `WorkloadEntry` / native workloads whose port map may omit an
    /// L4 transport (`AppProtocol::Unknown`); false for Kubernetes Pods where
    /// `AppProtocol::Unknown` represents an unsupported transport like `SCTP`.
    pub allow_unknown_port_protocol: bool,
}

/// Canonical `MeshEndpoint.ports` lookup key for a `ServicePort`:
/// the port's own non-empty `name` if present, otherwise a non-empty named
/// `target_port` (`ServiceTargetPort::Name`) so unnamed service ports with a
/// named `target_port` still resolve per-workload port mappings.
#[inline]
pub(crate) fn service_port_endpoint_map_key(se_port: &ServicePort) -> Option<&str> {
    if let Some(name) = se_port.name.as_deref().filter(|name| !name.is_empty()) {
        return Some(name);
    }
    match se_port.target_port.as_ref() {
        Some(ServiceTargetPort::Name(target_name)) if !target_name.is_empty() => {
            Some(target_name.as_str())
        }
        _ => None,
    }
}

/// Build `MeshEndpoint` records for one matching workload (`Pod` or
/// `WorkloadEntry`) selected by a `Resolution::Static`
/// `ServiceEntry.workload_selector`.
///
/// Address eligibility (Istio STATIC semantics): only valid IP-literal
/// addresses are selected; hostname-only addresses are skipped (and counted in
/// the returned `skipped_non_ip` count so callers can emit diagnostics).
///
/// Port precedence (Istio `WorkloadEntry` / `ServiceEntry` conversion order):
/// 1. Workload-specific named port matching `se_port.name` AND compatible L4
///    transport (`workload_ports`).
/// 2. `ServiceEntry` `target_port` (numeric `targetPort`, or named `targetPort`
///    matching a transport-compatible `workload_ports` entry).
/// 3. `se_port.port` (when `target_port` is omitted).
///
/// Only declared `ServiceEntry.ports[]` mappings that resolved cleanly are
/// emitted into `MeshEndpoint.ports`, so transport-incompatible workload ports
/// can never re-enter the endpoint map. Duplicate effective port keys are
/// skipped defensively (and rejected by validation when `workload_selector` is
/// active) so two transports sharing a port name can never overwrite one
/// another.
pub(crate) fn build_service_entry_endpoints_for_workload(
    se_ports: &[ServicePort],
    workload: &SelectedWorkloadEndpointInput<'_>,
) -> (Vec<MeshEndpoint>, usize) {
    let mut key_counts: HashMap<&str, usize> = HashMap::new();
    for se_port in se_ports {
        if let Some(key) = service_port_endpoint_map_key(se_port) {
            *key_counts.entry(key).or_insert(0) += 1;
        }
    }

    let mut ports = HashMap::new();
    for se_port in se_ports {
        let Some(map_key) = service_port_endpoint_map_key(se_port) else {
            continue;
        };
        if key_counts.get(map_key).copied().unwrap_or(0) > 1 {
            continue;
        }
        let matching_workload_port = se_port
            .name
            .as_deref()
            .filter(|name| !name.is_empty())
            .and_then(|port_name| {
                workload
                    .ports
                    .iter()
                    .find(|wp| {
                        wp.name.as_deref() == Some(port_name)
                            && wp.port != 0
                            && workload_port_matches_service_transport(
                                se_port.protocol,
                                wp.protocol,
                                workload.allow_unknown_port_protocol,
                            )
                    })
                    .map(|wp| wp.port)
            });
        let resolved = matching_workload_port.or_else(|| match se_port.target_port.as_ref() {
            Some(ServiceTargetPort::Number(n)) if *n != 0 => Some(*n),
            Some(ServiceTargetPort::Number(_)) => None,
            Some(ServiceTargetPort::Name(target_name)) => workload
                .ports
                .iter()
                .find(|wp| {
                    wp.name.as_deref() == Some(target_name.as_str())
                        && wp.port != 0
                        && workload_port_matches_service_transport(
                            se_port.protocol,
                            wp.protocol,
                            workload.allow_unknown_port_protocol,
                        )
                })
                .map(|wp| wp.port),
            None => (se_port.port != 0).then_some(se_port.port),
        });
        if let Some(target_port) = resolved {
            ports.insert(map_key.to_string(), target_port);
        }
    }

    let mut endpoints = Vec::new();
    let mut skipped_non_ip = 0usize;
    for raw in workload.addresses {
        let addr = raw.trim();
        if addr.is_empty() {
            continue;
        }
        let Ok(ip) = addr.parse::<std::net::IpAddr>() else {
            skipped_non_ip += 1;
            continue;
        };
        endpoints.push(MeshEndpoint {
            address: ip.to_string(),
            ports: ports.clone(),
            labels: workload.labels.clone(),
            network: workload.network.map(ToOwned::to_owned),
            weight: workload.weight,
            locality: workload.locality.map(ToOwned::to_owned),
        });
    }
    (endpoints, skipped_non_ip)
}

/// Apply endpoints selected via `ServiceEntry.workload_selector` onto `entry`.
///
/// Sorts and deduplicates deterministically, writes `entry.endpoints`, and —
/// when at least one endpoint was selected — clears `target_port` on named
/// `ServiceEntry.ports[]` whose per-endpoint dial ports (workload override >
/// `target_port` > service port) are already materialized into every selected
/// `MeshEndpoint.ports`. This preserves Istio per-workload port override
/// precedence across HTTP, TCP stream, and UDP egress without altering legacy
/// `numeric_target_port > endpoints[].ports` precedence for explicit
/// `endpoints[]` ServiceEntries.
pub(crate) fn apply_resolved_service_entry_endpoints(
    entry: &mut ServiceEntry,
    mut selected: Vec<MeshEndpoint>,
) {
    sort_and_dedup_service_entry_endpoints(&mut selected);
    entry.endpoints = selected;
    if !entry.endpoints.is_empty() {
        let mut key_counts: HashMap<String, usize> = HashMap::new();
        for se_port in &entry.ports {
            if let Some(key) = service_port_endpoint_map_key(se_port) {
                *key_counts.entry(key.to_string()).or_insert(0) += 1;
            }
        }
        for se_port in &mut entry.ports {
            // Only clear numeric `target_port` on uniquely named ports whose
            // per-endpoint dial ports (workload override > numeric targetPort)
            // are already baked into every selected `MeshEndpoint.ports`. Keep
            // `ServiceTargetPort::Name(_)` intact so egress materializers know
            // a missing map entry means "unresolved named target" (fail-closed)
            // rather than falling back to the service port.
            if let Some(name) = se_port.name.as_deref().filter(|name| !name.is_empty())
                && key_counts.get(name).copied().unwrap_or(0) == 1
                && matches!(se_port.target_port, Some(ServiceTargetPort::Number(_)))
            {
                se_port.target_port = None;
            }
        }
    }
}

/// Deterministically sort and deduplicate `ServiceEntry.endpoints` so slice
/// content digests and equality checks remain stable across reconciles.
pub(crate) fn sort_and_dedup_service_entry_endpoints(endpoints: &mut Vec<MeshEndpoint>) {
    let sort_key = |ep: &MeshEndpoint| {
        let mut ports: Vec<(&str, u16)> = ep.ports.iter().map(|(k, v)| (k.as_str(), *v)).collect();
        ports.sort_unstable();
        let mut labels: Vec<(&str, &str)> = ep
            .labels
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        labels.sort_unstable();
        (
            ep.address.clone(),
            ep.network.clone(),
            ep.weight,
            ep.locality.clone(),
            ports
                .into_iter()
                .map(|(k, v)| (k.to_string(), v))
                .collect::<Vec<_>>(),
            labels
                .into_iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect::<Vec<_>>(),
        )
    };
    endpoints.sort_by_cached_key(sort_key);
    endpoints.dedup();
}

/// Resolve a `ServiceEntry.workload_selector` against `workloads` (for
/// non-Kubernetes native/file/DB configs during CP filtering and slice
/// projection) and clear `entry.workload_selector` once materialized into
/// `entry.endpoints`.
///
/// Only `Resolution::Static` entries with non-empty selector labels select
/// IP-literal endpoints from same-namespace workloads (`weight != Some(0)`).
/// Non-STATIC or empty-label selectors remain accepted for backward
/// compatibility and select no endpoints.
pub(crate) fn resolve_service_entry_workload_selector_from_workloads(
    entry: &mut ServiceEntry,
    workloads: &[Workload],
) {
    let Some(selector) = entry.workload_selector.take() else {
        return;
    };
    if !entry.endpoints.is_empty() {
        tracing::warn!(
            service_entry = %entry.name,
            namespace = %entry.namespace,
            "Deprecated: ServiceEntry declares both workload_selector and explicit endpoints[]; \
             keeping explicit endpoints[] as authoritative and ignoring workload_selector \
             (remove one before the next major release)"
        );
        return;
    }
    if entry.resolution != Resolution::Static || selector.labels.is_empty() {
        return;
    }
    if selector
        .namespace
        .as_deref()
        .is_some_and(|ns| ns != entry.namespace)
    {
        return;
    }
    let mut selected = Vec::new();
    for workload in workloads {
        if workload.namespace != entry.namespace
            || workload.weight == Some(0)
            || workload.addresses.is_empty()
        {
            continue;
        }
        if !selector
            .labels
            .iter()
            .all(|(k, v)| workload.selector.labels.get(k) == Some(v))
        {
            continue;
        }
        let (eps, _) = build_service_entry_endpoints_for_workload(
            &entry.ports,
            &SelectedWorkloadEndpointInput {
                addresses: &workload.addresses,
                ports: &workload.ports,
                labels: &workload.selector.labels,
                network: workload.network.as_deref(),
                weight: workload.weight,
                locality: workload.locality.as_deref(),
                allow_unknown_port_protocol: true,
            },
        );
        selected.extend(eps);
    }
    apply_resolved_service_entry_endpoints(entry, selected);
}

// ── Trust bundles ─────────────────────────────────────────────────────────

/// Full trust-bundle set carried in `GatewayConfig`. Mirrors
/// [`crate::identity::TrustBundleSet`] in shape, but uses serialisable
/// representations so the config can be persisted to file/DB.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustBundleSet {
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object")]
    pub local: TrustBundle,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub federated: Vec<TrustBundle>,
}

/// Persistable trust bundle. `x509_authorities` is a list of base64-encoded
/// DER blobs; `jwt_authorities` is a flat list. Both are intentionally
/// serialisation-friendly (no `Vec<u8>` raw bytes) so YAML/JSON output
/// stays human-readable.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustBundle {
    pub trust_domain: TrustDomain,
    /// Base64-encoded DER certificates.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub x509_authorities: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub jwt_authorities: Vec<JwtAuthority>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_hint_seconds: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JwtAuthority {
    pub key_id: String,
    pub public_key_pem: String,
}

impl TrustBundle {
    /// Decode the base64 authorities into raw DER, suitable for handing to
    /// the runtime [`crate::identity::TrustBundle`]. Returns the list of
    /// bytes or an error on the first malformed entry.
    pub fn decode_x509_authorities(&self) -> Result<Vec<Vec<u8>>, String> {
        use base64::Engine;
        let engine = base64::engine::general_purpose::STANDARD;
        self.x509_authorities
            .iter()
            .enumerate()
            .map(|(i, s)| {
                engine
                    .decode(s.as_bytes())
                    .map_err(|_| format!("x509_authorities[{}]: invalid base64", i))
            })
            .collect()
    }

    /// Convert this serialisable bundle into a runtime
    /// [`crate::identity::TrustBundle`] (DER-decoded).
    pub fn to_runtime(&self) -> Result<IdentityTrustBundle, String> {
        Ok(IdentityTrustBundle {
            trust_domain: self.trust_domain.clone(),
            x509_authorities: self.decode_x509_authorities()?,
            jwt_authorities: self
                .jwt_authorities
                .iter()
                .map(|a| IdentityJwtAuthority {
                    key_id: a.key_id.clone(),
                    public_key_pem: a.public_key_pem.clone(),
                })
                .collect(),
            refresh_hint_seconds: self.refresh_hint_seconds,
        })
    }
}

impl TrustBundleSet {
    /// Convenience: build a runtime [`crate::identity::TrustBundleSet`].
    pub fn to_runtime(&self) -> Result<crate::identity::TrustBundleSet, String> {
        let local = self.local.to_runtime()?;
        let mut federated = std::collections::HashMap::new();
        for tb in &self.federated {
            let runtime = tb.to_runtime()?;
            federated.insert(runtime.trust_domain.clone(), runtime);
        }
        Ok(crate::identity::TrustBundleSet { local, federated })
    }
}

// ── Sidecar (Istio egress scoping) ───────────────────────────────────────

/// Istio `Sidecar` resource. Narrows which services / service-entries /
/// destination-rules a workload may reach via egress and can replace its
/// default inbound surface with declared `ingress[]` HTTP or stream listeners.
/// Mirror of the modeled `networking.istio.io/v1.Sidecar` fields.
///
/// Resolution order at slice build time (most specific wins):
/// 1. Workload-scoped (non-empty `workload_selector` whose labels match)
/// 2. Namespace-default (empty / `None` `workload_selector`)
///
/// Behavior is gated by `FERRUM_MESH_SIDECAR_ENFORCED` (default `false`).
/// When the flag is unset, sidecars are accepted and persisted in
/// `MeshConfig` but slice narrowing is not applied (existing behavior).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshSidecar {
    pub name: String,
    pub namespace: String,
    /// Empty / `None` = namespace-default; non-empty = workload-scoped via labels.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_optional_object")]
    pub workload_selector: Option<WorkloadSelector>,
    /// `true` when Kubernetes `spec.egress` was omitted and the Sidecar should
    /// inherit the namespace default outbound scope instead of treating the
    /// empty `egress` vector as an explicit block-all policy.
    #[serde(default, skip_serializing_if = "is_false")]
    pub egress_inherits_defaults: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub egress: Vec<MeshSidecarEgress>,
    /// `true` when Kubernetes `spec.ingress` was PRESENT — including an explicit
    /// empty `ingress: []` — as opposed to omitted. Istio distinguishes the two:
    /// an OMITTED `ingress` block lets the workload keep the automatic
    /// per-service-port inbound defaults, while a DECLARED `ingress` (even empty)
    /// configures the workload's inbound listeners explicitly and REPLACES those
    /// defaults. So an explicit `ingress: []` must suppress the default inbound
    /// routes (the operator declared "no custom inbound listeners"), not fall
    /// back to exposing the service-port defaults. The slice builder folds this
    /// with `!ingress.is_empty()` into the fail-closed `sidecar_ingress_declared`
    /// marker (a non-empty `ingress` always declares; this bool adds the
    /// explicit-empty case for both the K8s and native paths).
    #[serde(default, skip_serializing_if = "is_false")]
    pub ingress_declared: bool,
    /// Istio `spec.ingress[]` — custom inbound listeners the workload declares
    /// (a listener port + optional bind address + a `defaultEndpoint` to
    /// forward inbound traffic to). Per Istio semantics, when `ingress` is
    /// present it **replaces** the default per-service-port inbound listeners
    /// for the workload (Ferrum mirrors that: the sidecar inbound materializer
    /// emits routes from these entries instead of the service-port defaults —
    /// see `materialize_sidecar_inbound_proxies`). Empty / absent keeps the
    /// default inbound behavior unchanged unless `ingress_declared` is set (an
    /// explicit empty `ingress: []`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub ingress: Vec<MeshSidecarIngress>,
    /// Istio `spec.outboundTrafficPolicy.mode` — the workload-scoped override of
    /// the mesh-wide [`MeshConfig::outbound_traffic_policy`] (issue #3262).
    ///
    /// `None` = the Sidecar OMITTED `outboundTrafficPolicy`, so the workload
    /// inherits the mesh-wide policy (slice `outbound_traffic_policy`, else
    /// `FERRUM_MESH_OUTBOUND_TRAFFIC_POLICY`). `Some(_)` REPLACES it for every
    /// workload this Sidecar applies to — Istio resolves exactly ONE Sidecar per
    /// workload, so there is no inheritance chain here (unlike `egress`, whose
    /// omitted-means-inherit walk is a separate, egress-only concern).
    ///
    /// On the K8s path, a present object with omitted/null `mode` uses Istio's
    /// documented `ALLOW_ANY` default. A PRESENT `outboundTrafficPolicy` block
    /// Ferrum cannot represent exactly — an unrecognized/non-string `mode`, a
    /// non-object block, or an `egressProxy` Ferrum cannot route through —
    /// resolves fail-closed to [`OutboundTrafficPolicy::RegistryOnly`] and is
    /// surfaced in the resource's `deferred_fields` status. The Sidecar itself
    /// is never REJECTED over this field: `REGISTRY_ONLY` is already its exact
    /// fail-closed reading. (A Sidecar rejected for another reason is published
    /// as a fail-closed marker rather than dropped, GHSA-2r85-85hh-23mw.)
    ///
    /// Applied only under `FERRUM_MESH_SIDECAR_ENFORCED && !…_DRY_RUN` (the same
    /// effective gate as `ingress[]` materialization) — see
    /// `MeshSlice::sidecar_outbound_traffic_policy`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outbound_traffic_policy: Option<OutboundTrafficPolicy>,
}

/// A single ingress listener entry under a [`MeshSidecar`] (`spec.ingress[]`).
///
/// Mirrors Istio's `IstioIngressListener`: inbound traffic arriving on `port`
/// is forwarded to `default_endpoint`. In Ferrum's sidecar capture model all
/// inbound is iptables-REDIRECTed to the shared `:15006` listener, so `port`
/// is the port the client originally dialed (recovered from the captured
/// original destination, or a peer sidecar's request authority) and selects
/// which ingress route serves the request — exactly the per-port sibling
/// disambiguation the default inbound materializer uses, but keyed by the
/// declared listener port instead of the resolved container port.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshSidecarIngress {
    /// The listener port the workload declares. Inbound traffic addressed to
    /// this port (captured original destination, or a peer's request
    /// authority) is forwarded to `default_endpoint`.
    pub port: u16,
    /// Application-layer protocol of the listener.
    ///
    /// Recognized HTTP-family listeners (`http`/`http2`/`grpc`/`https`)
    /// materialize an HTTP inbound route. Recognized stream-family listeners
    /// (`tcp`/`tls`/database protocols) materialize a raw-TCP inbound relay
    /// keyed by the declared listener port (issue #3260). `Udp` and
    /// `Unknown` (native omitted / K8s unrecognized typo) stay deferred —
    /// never guessed onto either lane.
    ///
    /// Fail-closed across sources: on the K8s path the translator's
    /// `sidecar_ingress_app_protocol` maps recognized HTTP and stream tokens
    /// explicitly, defaults a MISSING protocol to `Tcp` (Istio's unset-port
    /// default), and maps an UNRECOGNIZED string to `Unknown` so typos cannot
    /// become live TCP listeners. On the native/file/xDS path this field
    /// deserializes directly, so an OMITTED `protocol` falls back to
    /// `AppProtocol::default()` (`Unknown`) and defers at `resolve()` rather
    /// than being guessed onto the HTTP request path.
    #[serde(default)]
    pub protocol: AppProtocol,
    /// Istio `port.name` — informational; preserved for observability.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Istio `bind` — the IP the listener binds (IPv4 or IPv6). Unix-domain
    /// sockets are not valid here (Istio rejects them too).
    ///
    /// **Issue #3266:** omitted / empty / unspecified (`0.0.0.0` / `::`) keep
    /// the shared capture-listener contract (`:15006`). A supported dedicated
    /// loopback bind is conflict-checked and materialized as a real OS listener
    /// through the Gateway/stream ownership path. Unsupported or unrepresentable values
    /// fail closed at [`Self::resolve`] with a field-specific reason rather
    /// than being accepted as inert metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bind: Option<String>,
    /// Istio `defaultEndpoint` — where inbound traffic is forwarded. Supported
    /// forms (per Istio): `127.0.0.1:PORT`, `[::1]:PORT` (loopback),
    /// `0.0.0.0:PORT` / `[::]:PORT` (the instance IP, modeled as loopback in
    /// Ferrum's co-located-app deployment), and `unix:///absolute/path.sock`
    /// (a co-located Unix-domain stream socket, dialed by the Unix backend
    /// dispatch path). A `unix://` path that fails the admission rules in
    /// [`crate::util::unix_socket::validate_unix_socket_path`] — relative,
    /// traversal-like, over-long, control characters — fails closed (the entry
    /// is skipped at materialization and kept in the `deferred_fields` report)
    /// rather than being dialed.
    ///
    /// **Optional** in Istio (an entry may omit it — Istio then defers the
    /// listener). The native/file/xDS mesh model must mirror that: an omitted
    /// `defaultEndpoint` deserializes to the empty string and is deferred at
    /// `resolve()` (the empty value fails the `host:port` parse →
    /// `UnparseableEndpoint`), exactly like the K8s translation path which fills
    /// an empty string for an omitted field. Without `#[serde(default)]` an
    /// omitted field would fail DESERIALIZATION before validation could defer
    /// the listener — a native-path-only break the K8s path never hit.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub default_endpoint: String,
}

/// A resolved, routable form of one [`MeshSidecarIngress`] entry, computed at
/// slice-build time and carried on the slice so the DP materializer never
/// re-resolves the applicable Sidecar (raw `MeshSidecar` records do not ride
/// the slice — only the resolved local-inbound views do, mirroring
/// `local_inbound_services`).
///
/// Forward-derived (the listener port + the parsed `defaultEndpoint` +
/// protocol), never reconstructed by parsing materialized proxy ids.
/// Unsupported shapes (non-loopback, non-instance-IP `defaultEndpoint`; an
/// inadmissible `unix://` path; `Unknown`/`Udp` protocol) are dropped before
/// this is built and reported as deferred. HTTP-family entries materialize
/// inbound HTTP routes (including supported Unix backends); stream-family
/// entries materialize raw-TCP inbound relays (issue #3260).
///
/// The backend is one of TWO shapes and never both (see
/// [`ResolvedIngressListener::backend`]):
///   * **loopback TCP** — `endpoint_host` + `endpoint_port` set,
///     `endpoint_unix_path` absent;
///   * **Unix stream** — `endpoint_unix_path` set, `endpoint_host` empty and
///     `endpoint_port` zero.
///
/// The mutual exclusion is enforced by [`Self::endpoint_is_valid`] rather than
/// by the type, because this struct is decoded straight from untrusted carrier
/// JSON: a hostile carrier that set BOTH could otherwise smuggle a TCP fallback
/// alongside a socket path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedIngressListener {
    /// The declared listener port (the dialed/authority port used for
    /// per-port disambiguation on the shared inbound listener).
    pub port: u16,
    /// Backend host the route forwards to — always loopback (`127.0.0.1` or
    /// `::1`) in Ferrum's co-located-app sidecar model. EMPTY for a Unix-stream
    /// backend (see `endpoint_unix_path`).
    pub endpoint_host: String,
    /// Backend port parsed from `defaultEndpoint`. ZERO for a Unix-stream
    /// backend (see `endpoint_unix_path`).
    pub endpoint_port: u16,
    /// Application protocol that resolved.
    ///
    /// **No compatibility default.** The ECDS / native carrier is an untrusted
    /// decode boundary, so an OMITTED `protocol` deserializes to
    /// `AppProtocol::default()` (`Unknown`) — NOT to a live HTTP listener.
    /// `Unknown` fails [`Self::endpoint_is_valid`], so the back-projection
    /// chokepoint and the materializer both drop the entry before it can
    /// become a route or a relay. Same treatment as an explicitly hostile
    /// `Udp`/`unknown` protocol on the wire: a carrier that cannot say what a
    /// listener speaks never gets one.
    #[serde(default)]
    pub protocol: AppProtocol,
    /// Absolute filesystem path of the co-located Unix-domain STREAM socket
    /// this listener forwards to, parsed from a `unix:///path` `defaultEndpoint`
    /// and admitted by [`crate::util::unix_socket::validate_unix_socket_path`].
    ///
    /// Mutually exclusive with `endpoint_host`/`endpoint_port` (see the struct
    /// docs). `skip_serializing_if` keeps the wire shape byte-identical for the
    /// far more common loopback-TCP listener, so an older peer that never sees
    /// the field is unaffected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint_unix_path: Option<String>,
    /// Whether the Unix-stream backend speaks **h2c prior-knowledge** HTTP/2
    /// rather than HTTP/1.1, derived from the declared `port.protocol`:
    /// `http` → HTTP/1.1 (`false`); `http2`, `https` (which the Istio
    /// translator maps to `Http2`), and `grpc` → h2c (`true`).
    ///
    /// This is the ONLY thing that decides which client handshake the dispatch
    /// path performs on the socket, so it must never be guessed: an unmapped
    /// protocol is refused at [`MeshSidecarIngress::resolve`] before a listener
    /// exists. Meaningless — and never set — for a loopback-TCP listener, whose
    /// protocol negotiation is the ordinary backend-capability machinery.
    ///
    /// `skip_serializing_if` keeps the wire shape byte-identical for the far
    /// more common HTTP/1.1 listener.
    #[serde(default, skip_serializing_if = "is_false")]
    pub endpoint_unix_h2c: bool,
    /// Namespace of the local service whose host identity anchors the listener
    /// route. Carried so the materializer and the router/validator derive the
    /// SAME materialized proxy id forward (`mesh_ingress_proxy_id`) without
    /// re-running local-workload resolution.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub owner_namespace: String,
    /// Name of the local service anchoring the listener route (see
    /// `owner_namespace`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub owner_service: String,
    /// Dedicated OS bind IP for this listener (issue #3266).
    ///
    /// `None` means the shared capture contract (`:15006` / orig-dst). `Some`
    /// is a conflict-checked dedicated bind that Gateway/stream listener
    /// ownership must honor. An untrusted carrier that forges a non-loopback
    /// address is rejected again at materialization before any socket is claimed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bind: Option<std::net::IpAddr>,
}

/// The typed, routable backend one [`ResolvedIngressListener`] forwards to.
///
/// Constructed only by [`MeshSidecarIngress::resolve`] and
/// [`ResolvedIngressListener::backend`]. The former applies the shape and
/// syntax rules available to a control plane; the latter additionally applies
/// the data plane's configured containment roots. Callers at a materialization
/// or dial boundary must use `backend(allowed_roots)`, not treat a carried enum
/// or listener as evidence of local containment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MeshIngressBackend {
    /// A co-located loopback TCP backend (`127.0.0.1`/`::1` + nonzero port).
    Loopback { host: String, port: u16 },
    /// A co-located Unix-domain STREAM socket at a syntactically admitted
    /// absolute path. Values returned by `backend(allowed_roots)` are also
    /// contained by the supplied data-plane roots; CP-side `resolve()` cannot
    /// make that filesystem-local decision. `h2c` selects the client handshake:
    /// prior-knowledge HTTP/2 when true, HTTP/1.1 when false.
    Unix { path: String, h2c: bool },
}

impl ResolvedIngressListener {
    /// Re-validate a CARRIED resolved listener's backend endpoint against the
    /// same allowlists [`MeshSidecarIngress::resolve`] applies at resolution.
    ///
    /// A `ResolvedIngressListener` can arrive already resolved over the xDS /
    /// native slice carrier (`LocalIngressListeners`), where the
    /// `endpoint_host`/`endpoint_port`/`protocol`/`endpoint_unix_path` are decoded straight
    /// from untrusted wire JSON. A malformed or hostile carrier could therefore
    /// point a listener at an off-box host, a `:0` backend, or a traversal-like
    /// socket path that the raw `Sidecar` path would have deferred fail-closed.
    /// The inbound materializer re-checks this before dialing so the carrier
    /// path enforces the SAME invariants as resolution:
    ///   * nonzero LISTENER port on both shapes;
    ///   * loopback host (`127.0.0.1`/`::1`, the only forms `resolve()` ever
    ///     emits after collapsing the instance-IP wildcards) + nonzero backend
    ///     port for the TCP shape;
    ///   * an admitted, CONTAINED absolute socket path AND a vacant
    ///     `endpoint_host` / `endpoint_port` for the Unix shape, so a
    ///     both-shapes carrier cannot smuggle a TCP fallback past the Unix
    ///     dispatch gate.
    ///
    /// `allowed_roots` is the data plane's configured Unix-socket containment
    /// allowlist (`FERRUM_MESH_UNIX_SOCKET_ALLOWED_ROOTS`). It is a DATA-PLANE
    /// policy — a control plane does not share the workload's filesystem — so
    /// containment is enforced here, at materialization, and again at dial,
    /// rather than at CP-side `resolve()`. An EMPTY allowlist refuses every
    /// Unix listener; loopback-TCP listeners are unaffected by it.
    ///
    /// `pub` (like `MeshSidecarIngress::resolve`) so it is testable from the
    /// external mesh-validation test crate; it is a pure, side-effect-free
    /// validator over already-public fields.
    pub fn endpoint_is_valid(&self, allowed_roots: &[String]) -> bool {
        // Hostile carriers can forge a non-loopback dedicated bind. Fail closed
        // here so materialization never claims a socket resolve() would refuse.
        if let Some(ip) = self.bind
            && !ip.is_loopback()
        {
            return false;
        }
        self.backend(allowed_roots).is_some()
    }

    /// The listener's backend SHAPE check, WITHOUT Unix-socket containment.
    ///
    /// Used only by the PeerAuthentication port-domain helpers, which care
    /// solely about the backend app PORT (a Unix listener has none and is
    /// filtered out by their own `endpoint_port != 0` rule). Never use it to
    /// decide whether a listener may be materialized or dialed — that is
    /// [`Self::endpoint_is_valid`]'s job, and only it applies containment.
    pub fn endpoint_shape_is_valid(&self) -> bool {
        self.backend_shape().is_some()
    }

    /// The typed backend this listener dials, or `None` when the carried fields
    /// fail the fail-closed admission rules described on
    /// [`Self::endpoint_is_valid`] — INCLUDING containment inside
    /// `allowed_roots` for the Unix shape.
    pub fn backend(&self, allowed_roots: &[String]) -> Option<MeshIngressBackend> {
        let backend = self.backend_shape()?;
        if let MeshIngressBackend::Unix { path, .. } = &backend {
            crate::util::unix_socket::admit_configured_path(path, allowed_roots).ok()?;
        }
        Some(backend)
    }

    /// Shape-only backend resolution: mutual exclusion, nonzero ports, loopback
    /// host, and the SYNTACTIC socket-path rules. Deliberately does NOT apply
    /// containment, so every containment decision has exactly one home
    /// ([`Self::backend`]).
    fn backend_shape(&self) -> Option<MeshIngressBackend> {
        if self.port == 0 || !is_modeled_ingress_app_protocol(self.protocol) {
            return None;
        }
        if let Some(path) = self.endpoint_unix_path.as_deref() {
            if !self.endpoint_host.is_empty() || self.endpoint_port != 0 {
                return None;
            }
            crate::util::unix_socket::validate_unix_socket_path(path).ok()?;
            let h2c = unix_backend_wire_protocol(self.protocol)?;
            if h2c != self.endpoint_unix_h2c {
                return None;
            }
            return Some(MeshIngressBackend::Unix {
                path: path.to_string(),
                h2c,
            });
        }
        // A loopback-TCP listener must not carry the Unix-only protocol marker:
        // a carrier that sets it is internally inconsistent, and admitting it
        // would let a future reader treat a TCP listener as an h2c socket one.
        if self.endpoint_unix_h2c {
            return None;
        }
        if self.endpoint_port == 0 {
            return None;
        }
        match self.endpoint_host.parse::<std::net::IpAddr>() {
            Ok(ip) if ip.is_loopback() => Some(MeshIngressBackend::Loopback {
                host: self.endpoint_host.clone(),
                port: self.endpoint_port,
            }),
            _ => None,
        }
    }

    /// Whether this resolved listener materializes on the HTTP inbound route
    /// lane (vs. the raw-TCP inbound relay lane).
    pub fn is_http_family(&self) -> bool {
        is_http_family_app_protocol(self.protocol)
    }

    /// Whether this resolved listener materializes as a raw-TCP inbound relay
    /// keyed by the declared listener port (issue #3260).
    pub fn is_stream_family(&self) -> bool {
        is_stream_family_app_protocol(self.protocol)
    }

    /// The admitted, CONTAINED Unix-socket path this listener dials, or `None`
    /// when it is a loopback-TCP listener (or fails admission).
    pub fn unix_socket_path(&self, allowed_roots: &[String]) -> Option<&str> {
        if !self.endpoint_is_valid(allowed_roots) {
            return None;
        }
        self.endpoint_unix_path.as_deref()
    }
}

/// Why a [`MeshSidecarIngress`] entry could not be modeled as a routable
/// inbound listener. Surfaced so the K8s status writer can keep the entry in
/// the Sidecar `deferred_fields` report rather than silently dropping it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IngressListenerUnsupported {
    /// `defaultEndpoint` named a `unix://` socket whose PATH failed admission
    /// (relative, traversal-like, over-long, control characters, …). The
    /// wrapped rejection keeps the diagnostic field-specific instead of
    /// collapsing every bad socket path into one opaque reason.
    ///
    /// A well-formed `unix://` path is NOT reported here — it resolves into a
    /// routable Unix-stream backend.
    InvalidUnixSocketPath(crate::util::unix_socket::UnixSocketPathRejection),
    /// `defaultEndpoint` did not parse as a supported `host:port` (missing
    /// port, malformed, or an arbitrary non-loopback / non-instance IP).
    UnparseableEndpoint,
    /// `port` or the parsed endpoint port was `0`.
    ZeroPort,
    /// The listener protocol is not a modeled HTTP-family or stream-family
    /// token (`Unknown` typo / native omitted, `Udp`, or `Dtls`).
    UnmodeledProtocol,
    /// The listener protocol is HTTP-family but Ferrum cannot speak it over a
    /// Unix stream, so a `unix://` `defaultEndpoint` for it is refused with a
    /// field-specific reason rather than materialized into a listener that
    /// would refuse every request at runtime (issue #3261).
    UnixProtocolUnsupported,
    /// `bind` named a Unix-domain socket. Istio rejects UDS binds on ingress
    /// listeners; Ferrum fails closed with the same field-specific reason
    /// rather than accepting inert metadata (issue #3266).
    UnixBindUnsupported,
    /// A non-empty `bind` was not a bare IPv4/IPv6 address (hostname,
    /// `ip:port`, or otherwise unparseable). Empty/whitespace-only values use
    /// the shared-capture contract.
    UnparseableBind,
    /// `bind` named an IP Ferrum cannot represent as a dedicated socket at
    /// resolve time (not loopback and not the unspecified wildcard that maps
    /// to shared capture). Such addresses are rejected rather than deferred to
    /// a later locality guess; resolve never silently accepts an arbitrary IP.
    BindNotRepresentable,
}

/// Parsed Istio Sidecar ingress `bind` (issue #3266).
///
/// Distinguishes the shared capture contract from a dedicated OS bind so a
/// custom address is never preserved as inert observability-only metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IngressBind {
    /// Omitted, empty, or unspecified (`0.0.0.0` / `::`) — traffic stays on
    /// the shared capture / `:15006` listener keyed by declared port.
    SharedCapture,
    /// Dedicated loopback IP the runtime must bind.
    Dedicated(std::net::IpAddr),
}

impl IngressBind {
    /// Dedicated bind IP, if any.
    pub fn dedicated_ip(self) -> Option<std::net::IpAddr> {
        match self {
            Self::SharedCapture => None,
            Self::Dedicated(ip) => Some(ip),
        }
    }
}

/// Parse Istio Sidecar ingress `bind` into a supported ownership class.
///
/// Fail closed with field-specific reasons: Unix sockets, hostnames,
/// `ip:port` forms, and non-loopback / non-unspecified addresses that are not
/// representable as shared capture or a dedicated loopback socket.
pub fn parse_ingress_bind(bind: Option<&str>) -> Result<IngressBind, IngressListenerUnsupported> {
    let Some(raw) = bind.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(IngressBind::SharedCapture);
    };
    if raw.starts_with("unix://") || raw.starts_with('/') || raw.starts_with('@') {
        return Err(IngressListenerUnsupported::UnixBindUnsupported);
    }
    match raw.parse::<std::net::IpAddr>() {
        Ok(ip) if ip.is_unspecified() => Ok(IngressBind::SharedCapture),
        Ok(ip) if ip.is_loopback() => Ok(IngressBind::Dedicated(ip)),
        Ok(_) => Err(IngressListenerUnsupported::BindNotRepresentable),
        Err(_) => {
            // `ip:port` / `[ip]:port` parse as SocketAddr but are not a bind
            // address. Anything else (hostname, garbage) is likewise refused.
            Err(IngressListenerUnsupported::UnparseableBind)
        }
    }
}

/// Which HTTP wire protocol Ferrum speaks to a Unix-stream backend for a given
/// declared listener protocol, or `None` when that protocol has no Unix-stream
/// dispatch at all.
///
/// `Some(false)` = HTTP/1.1, `Some(true)` = h2c prior-knowledge HTTP/2 (which
/// is what carries gRPC's request/response streaming, deadlines, cancellation,
/// and trailers). The `Http2` arm also covers Istio's `https`, which the K8s
/// ingress translator maps to `Http2`: a `defaultEndpoint` is a plaintext hop
/// to a co-located app, so TLS is not re-originated onto the socket.
///
/// Kept as an explicit total match over the HTTP-family set — adding an
/// `AppProtocol` variant must be a deliberate decision here, not a silent
/// inherit of HTTP/1.1.
pub(crate) fn unix_backend_wire_protocol(protocol: AppProtocol) -> Option<bool> {
    match protocol {
        AppProtocol::Http => Some(false),
        AppProtocol::Http2 | AppProtocol::Grpc => Some(true),
        _ => None,
    }
}

impl MeshSidecarIngress {
    /// Resolve this ingress entry into a routable [`ResolvedIngressListener`],
    /// or the reason it cannot be modeled. Fail-closed: anything that does not
    /// map cleanly onto a loopback host:port HTTP route or a syntactically
    /// admitted Unix-stream HTTP socket, or a loopback raw-TCP relay is
    /// rejected, never guessed. Unix containment is deliberately enforced
    /// later by the data plane.
    pub fn resolve(&self) -> Result<ResolvedIngressListener, IngressListenerUnsupported> {
        if !is_modeled_ingress_app_protocol(self.protocol) {
            return Err(IngressListenerUnsupported::UnmodeledProtocol);
        }
        if self.port == 0 {
            return Err(IngressListenerUnsupported::ZeroPort);
        }
        // Bind ownership is decided BEFORE endpoint parsing so a malformed
        // bind cannot be papered over by a valid defaultEndpoint (issue #3266).
        let bind = parse_ingress_bind(self.bind.as_deref())?.dedicated_ip();
        let (endpoint_host, endpoint_port, endpoint_unix_path, endpoint_unix_h2c) =
            match parse_ingress_default_endpoint(&self.default_endpoint)? {
                MeshIngressBackend::Loopback { host, port } => (host, port, None, false),
                // The host:port pair is left VACANT for a Unix backend so the
                // carrier re-validation (`endpoint_is_valid`) can reject a
                // both-shapes carrier outright.
                MeshIngressBackend::Unix { path, .. } => {
                    // The wire protocol spoken on the socket is decided HERE,
                    // from the declared `port.protocol`, and never guessed at
                    // dispatch. `unix_backend_wire_protocol` returns `None` for
                    // any HTTP-family protocol Ferrum cannot actually speak over
                    // a Unix stream, which fails the entry closed with a
                    // field-specific reason instead of materializing a listener
                    // that would refuse every request at runtime.
                    let Some(h2c) = unix_backend_wire_protocol(self.protocol) else {
                        return Err(IngressListenerUnsupported::UnixProtocolUnsupported);
                    };
                    (String::new(), 0, Some(path), h2c)
                }
            };
        Ok(ResolvedIngressListener {
            port: self.port,
            endpoint_host,
            endpoint_port,
            protocol: self.protocol,
            endpoint_unix_path,
            endpoint_unix_h2c,
            // Stamped by the slice builder once the local service is known.
            owner_namespace: String::new(),
            owner_service: String::new(),
            bind,
        })
    }

    /// Whether this entry counts toward the workload's DECLARED HTTP-family
    /// ingress listener port set — i.e. it names an HTTP-family protocol on a
    /// usable (nonzero) listener port, so it WOULD materialize an inbound route
    /// were its `defaultEndpoint` routable. This is the port-ambiguity predicate
    /// (a superset of [`resolve`](Self::resolve) success): it deliberately
    /// returns `true` for an HTTP-family entry whose endpoint is omitted /
    /// an inadmissible `unix://` / off-box (a `resolve()` failure), because such an entry STILL
    /// declared a distinct inbound listener port — so a partially materialized
    /// group must stay ambiguous to an orig-dst-less request rather than letting
    /// a surviving sibling absorb the skipped port's traffic (F6 §6.2). It
    /// excludes stream-family listeners (they use the raw-TCP inbound table,
    /// not HTTP sibling disambiguation), unrecognized/`Udp` protocols, and
    /// zero-port entries. The slice resolver dedups by port, so the DECLARED
    /// COUNT is over distinct HTTP-family ports, mirroring the resolved-set
    /// dedup.
    pub(crate) fn is_declared_http_family_listener(&self) -> bool {
        self.port != 0 && is_http_family_app_protocol(self.protocol)
    }
}

/// HTTP-family classification for Sidecar `ingress[]` listeners, shared by
/// ingress-listener resolution ([`MeshSidecarIngress::resolve`]) and the K8s
/// status writer's shared modeled-listener predicate,
/// kept here so the config model can resolve ingress entries without importing
/// the mode module and so the two callers can never disagree on whether a
/// listener is modeled as HTTP.
///
/// **Fail-closed on `Unknown`** (unlike the service-port default path's separate
/// `is_http_family_mesh_protocol`, which keeps the `unknown → HTTP` convention).
/// On the K8s path the raw `port.protocol` string is pre-classified by
/// `sidecar_ingress_app_protocol`, which maps `https` → `Http2` (routed),
/// recognized stream tokens to their `AppProtocol`, a missing protocol → `Tcp`
/// (stream-modeled), and an unrecognized typo → `Unknown` (deferred). The
/// native/file/xDS source stores `MeshSidecarIngress.protocol` directly via
/// serde, where an OMITTED `protocol` falls back to `AppProtocol::default()`
/// (`Unknown`) and an explicit `"unknown"` deserializes to `Unknown`. Treating
/// `Unknown` as HTTP-family there would materialize a custom inbound listener
/// the K8s translator (and the documented fail-closed rule) would have deferred.
pub fn is_http_family_app_protocol(protocol: AppProtocol) -> bool {
    matches!(
        protocol,
        AppProtocol::Http | AppProtocol::Http2 | AppProtocol::Grpc
    )
}

/// Stream-family classification for Sidecar `ingress[]` listeners (issue #3260):
/// raw TCP, opaque TLS, and the database protocols Ferrum already relays on the
/// service-port default inbound path. Shared by resolution and the K8s status
/// writer so a modeled stream listener is never falsely reported as deferred.
///
/// Excludes `Unknown` (typo / native omitted) and `Udp` (not REDIRECT-captured
/// TCP). Partitions with [`is_http_family_app_protocol`].
pub fn is_stream_family_app_protocol(protocol: AppProtocol) -> bool {
    matches!(
        protocol,
        AppProtocol::Tcp
            | AppProtocol::Tls
            | AppProtocol::Mongo
            | AppProtocol::Redis
            | AppProtocol::Mysql
            | AppProtocol::Postgres
    )
}

/// Whether a Sidecar `ingress[]` protocol is modeled on either inbound lane.
pub fn is_modeled_ingress_app_protocol(protocol: AppProtocol) -> bool {
    is_http_family_app_protocol(protocol) || is_stream_family_app_protocol(protocol)
}

/// Whether one of `listeners` is an HTTP-family Sidecar `ingress[]` listener
/// whose loopback `defaultEndpoint` is on `endpoint_port` (issue #6110).
///
/// Every loopback ingress endpoint is in the pod's own network namespace, so a
/// shared port is one application socket. The HTTP route wins it, exactly as
/// on the service-port default path: a stream-family listener forwarding to
/// the same port must not hand a peer an opaque byte stream that skips the
/// HTTP route's plugin chain. A Unix-stream HTTP backend has no TCP port and
/// never matches.
pub fn ingress_http_listener_serves_endpoint_port<'a>(
    listeners: impl IntoIterator<Item = &'a ResolvedIngressListener>,
    endpoint_port: u16,
) -> bool {
    endpoint_port != 0
        && listeners.into_iter().any(|listener| {
            listener.is_http_family()
                && listener.endpoint_unix_path.is_none()
                && listener.endpoint_port == endpoint_port
        })
}

/// Parse an Istio `defaultEndpoint` into the typed backend it names.
///
/// Supported (per Istio's "Arbitrary IPs are not supported" rule): loopback
/// (`127.0.0.1` / `::1`), the instance-IP wildcards (`0.0.0.0` / `::`) — which
/// in Ferrum's co-located-app sidecar model both resolve to loopback (the app
/// shares the pod network namespace) — and `unix:///absolute/path.sock`, whose
/// path must pass [`crate::util::unix_socket::validate_unix_socket_path`].
/// Arbitrary IPs and inadmissible socket paths are rejected fail-closed with a
/// field-specific reason.
fn parse_ingress_default_endpoint(
    endpoint: &str,
) -> Result<MeshIngressBackend, IngressListenerUnsupported> {
    if let Some(path) = endpoint.strip_prefix("unix://") {
        // Istio writes `unix://` + an ABSOLUTE path, so the canonical form is
        // the triple-slash `unix:///var/run/app.sock`. The leading `/` is part
        // of the path, and a value that lost it (`unix://var/run/app.sock`)
        // fails admission as `NotAbsolute` rather than being repaired.
        return match crate::util::unix_socket::validate_unix_socket_path(path) {
            Ok(()) => Ok(MeshIngressBackend::Unix {
                path: path.to_string(),
                // The wire protocol is not a property of the ENDPOINT string;
                // `resolve` fills it in from the declared `port.protocol`.
                h2c: false,
            }),
            Err(rejection) => Err(IngressListenerUnsupported::InvalidUnixSocketPath(rejection)),
        };
    }
    // `host:port` where host is an IP literal (IPv4 dotted, or bracketed IPv6).
    let socket: std::net::SocketAddr = endpoint
        .parse()
        .map_err(|_| IngressListenerUnsupported::UnparseableEndpoint)?;
    if socket.port() == 0 {
        return Err(IngressListenerUnsupported::ZeroPort);
    }
    let ip = socket.ip();
    let host = if ip.is_loopback() || ip.is_unspecified() {
        // `127.0.0.1`/`::1` (loopback) and `0.0.0.0`/`::` (instance IP) both
        // map to loopback for a co-located sidecar app. Preserve the address
        // family so an IPv6 endpoint dials `::1`.
        if ip.is_ipv6() { "::1" } else { "127.0.0.1" }
    } else {
        // Arbitrary IP — Istio forbids these and Ferrum's loopback-only model
        // can't honor them; fail closed rather than dial an off-box address.
        return Err(IngressListenerUnsupported::UnparseableEndpoint);
    };
    Ok(MeshIngressBackend::Loopback {
        host: host.to_string(),
        port: socket.port(),
    })
}

/// A single egress listener entry under a [`MeshSidecar`]. Carries the
/// Istio scope-host syntax (`namespace/host`) plus an optional port narrowing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshSidecarEgress {
    /// Egress hosts in Istio scope-host syntax:
    ///   - `*/*`           — allow everything (effectively no narrowing)
    ///   - `*/host`        — `host` in any namespace
    ///   - `./host`        — `host` in the Sidecar's own namespace
    ///   - `namespace/host` — `host` in the specified namespace
    ///   - `namespace/*`   — anything in the specified namespace
    pub hosts: Vec<String>,
    /// Optional Istio Port object; when set, narrows MeshService and
    /// ServiceEntry port lists during Sidecar egress slice projection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
}

/// Parsed Istio scope-host pattern (`<namespace_part>/<host_part>`).
///
/// Returned by [`MeshSidecarEgress::parse_host_pattern`]; centralises the
/// pattern-form for downstream matchers in [`crate::modes::mesh::slice`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SidecarHostPattern<'a> {
    /// `*/*` — allow everything.
    AllowAll,
    /// `*/host` — `host` in any namespace.
    AnyNamespaceHost { host: &'a str },
    /// `./host` — `host` in the Sidecar's own namespace.
    SameNamespaceHost { host: &'a str },
    /// `namespace/*` — anything in the specified namespace.
    NamespaceWildcard { namespace: &'a str },
    /// `namespace/host` — exact namespace + host.
    NamespaceHost { namespace: &'a str, host: &'a str },
    /// Bare `host` (no `/`): treated as same-namespace, matching the
    /// Istio convention when the namespace prefix is omitted.
    SameNamespaceHostBare { host: &'a str },
}

impl MeshSidecarEgress {
    /// Parse one `egress.hosts` entry into a [`SidecarHostPattern`].
    pub fn parse_host_pattern(host: &str) -> SidecarHostPattern<'_> {
        let raw = host.trim();
        let host_part = raw.split_once('/').map_or(raw, |(_, h)| h);
        let keep_trailing_dot =
            host_part.ends_with('.') && host_part.trim_end_matches('.').matches('.').count() == 1;
        let trimmed = if keep_trailing_dot {
            let without_dots = raw.trim_end_matches('.');
            &raw[..without_dots.len() + 1]
        } else {
            raw.trim_end_matches('.')
        };
        match trimmed.split_once('/') {
            Some(("*", "*")) => SidecarHostPattern::AllowAll,
            Some(("*", host)) if !host.is_empty() && !host.contains('/') => {
                SidecarHostPattern::AnyNamespaceHost { host }
            }
            Some((".", host)) if !host.is_empty() && !host.contains('/') => {
                SidecarHostPattern::SameNamespaceHost { host }
            }
            Some((namespace, "*")) if !namespace.is_empty() => {
                SidecarHostPattern::NamespaceWildcard { namespace }
            }
            Some((namespace, host))
                if !namespace.is_empty() && !host.is_empty() && !host.contains('/') =>
            {
                SidecarHostPattern::NamespaceHost { namespace, host }
            }
            // Fallback: bare host — treat as same-namespace host.
            _ => SidecarHostPattern::SameNamespaceHostBare { host: trimmed },
        }
    }
}

// ── Multi-cluster ────────────────────────────────────────────────────────

/// Maximum number of remote clusters accepted in one mesh slice. Each remote
/// cluster may spawn federation and/or endpoint-discovery work, so keep the
/// fan-out explicitly bounded even though the source is a trusted CP/config.
pub const MAX_MESH_REMOTE_CLUSTERS: usize = 256;

/// Layer-10 multi-cluster mesh settings.
///
/// This is intentionally control-plane neutral. Istio CRDs, Gateway API,
/// native ConfigSync, xDS, file mode, and future CP-to-CP exchange all carry
/// the same canonical shape instead of talking past Layer 2.
///
/// Closed with its `RemoteCluster` and `EastWestGateway` entries
/// (`deny_unknown_fields`, issue #6616): this is operator-authored topology,
/// not inventory. A misspelled `local_cluster` leaves it unset, which changes
/// which endpoints destination policy scopes treat as local.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MultiClusterConfig {
    /// Operator-facing name for the local cluster. When set, must be a
    /// canonical identifier with no leading/trailing whitespace (same identity
    /// domain as `RemoteCluster.name`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_cluster: Option<String>,
    /// SPIFFE federation endpoint served by this control plane, when Ferrum
    /// is publishing bundles to remote clusters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub federation_endpoint: Option<String>,
    /// Remote clusters whose services/workloads/bundles may be exchanged.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub remote_clusters: Vec<RemoteCluster>,
    /// SNI-routed east-west gateway backends. Mesh mode materializes these as
    /// passthrough TCP proxies only when topology is `east_west_gateway`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub east_west_gateways: Vec<EastWestGateway>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteCluster {
    /// Canonical peer-cluster identity. Doubles as the remote-discovery JWT
    /// audience suffix (`ferrum-mesh-discovery:<name>`). Must not carry
    /// leading/trailing whitespace; uniqueness is enforced in that same
    /// identity domain so aliases cannot collapse onto one audience.
    pub name: String,
    pub trust_domain: TrustDomain,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control_plane_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub federation_endpoint: Option<String>,
    /// Optional reference naming the per-remote discovery credential the data
    /// plane uses to authenticate to THIS remote cluster's control plane. The
    /// reference is resolved data-plane-side against
    /// `FERRUM_MESH_REMOTE_DISCOVERY_CREDENTIALS` (a JSON map of ref -> secret,
    /// itself resolvable through the external-secret backends). The raw secret
    /// is NEVER serialized into the slice/config — only this reference. Remote
    /// discovery requires it: a cluster without a resolvable reference is not
    /// polled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discovery_credential_ref: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EastWestGateway {
    pub name: String,
    pub namespace: String,
    /// Backend host to which the east-west gateway forwards matched SNI.
    pub host: String,
    /// Backend port on `host`.
    pub port: u16,
    /// TLS SNI hosts routed through this gateway.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sni_hosts: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_domain: Option<TrustDomain>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
}

// ── DestinationRule ──────────────────────────────────────────────────────

/// Istio DestinationRule traffic policy mapped onto Ferrum primitives.
///
/// Each DestinationRule targets a service host and carries connection pool
/// settings, outlier detection, load balancer config, and optional subsets.
/// The mesh runtime applies these onto matching `Upstream` entries during
/// mesh config preparation (`apply_destination_rules`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshDestinationRule {
    pub name: String,
    pub namespace: String,
    /// Target service host (e.g., `reviews.default.svc.cluster.local`).
    pub host: String,
    /// Top-level traffic policy applied to all targets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_optional_object")]
    pub traffic_policy: Option<MeshTrafficPolicy>,
    /// Per-destination-port traffic policy overrides. Keyed by destination
    /// port number; values override the corresponding fields of
    /// `traffic_policy` for traffic landing on that port. Mirrors Istio's
    /// `trafficPolicy.portLevelSettings[]`.
    ///
    /// Default empty → old DPs reading new slices ignore the field; new DPs
    /// reading old slices see an empty map (same behaviour as today).
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub port_level_settings: HashMap<u16, MeshTrafficPolicy>,
    /// Named subsets with per-subset label selectors and optional policy
    /// overrides. Proxies reference these via `upstream_subset`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub subsets: Vec<MeshSubset>,
    /// Export visibility from Istio `spec.exportTo` (issue #2465).
    ///
    /// Supported values are `*` (visible mesh-wide), `.` (visible only in this
    /// rule's own [`namespace`](Self::namespace)), and explicit namespace
    /// names. `~` and every other token is unsupported and rejected — see
    /// [`validate_mesh_export_to`].
    ///
    /// Omitted-versus-explicitly-empty is DEFINED, not guessed, and the two
    /// sources differ deliberately:
    ///
    /// * **Kubernetes**: an omitted (or explicitly empty) `spec.exportTo` is
    ///   translated into an explicit `["*"]`, preserving Istio's public
    ///   default.
    /// * **Native / file / xDS carrier**: an EMPTY list is namespace-local,
    ///   the same fail-closed-by-omission convention
    ///   [`ServiceEntry::export_to`] and
    ///   [`MeshVirtualServiceCorsPolicy::export_to`] already use. Write
    ///   `["*"]` to publish a rule mesh-wide on those sources.
    ///
    /// Visibility is evaluated by [`destination_rule_exported_to_namespace`]
    /// BEFORE lookup-tier selection and before a per-node slice is serialized,
    /// so a namespace-local rule never reaches a subscriber outside its
    /// declared visibility.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub export_to: Vec<String>,
}

/// Traffic policy controlling connection pool, outlier detection, and LB.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshTrafficPolicy {
    /// Backend connect timeout in milliseconds
    /// (from `connectionPool.tcp.connectTimeout`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connect_timeout_ms: Option<u64>,
    /// Outlier detection (maps to Ferrum PassiveHealthCheck).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_optional_object")]
    pub outlier_detection: Option<MeshOutlierDetection>,
    /// Load balancer configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub load_balancer: Option<MeshLoadBalancer>,
    /// Optional backend TLS override from `DestinationRule.trafficPolicy.tls`.
    ///
    /// When `None` (default) the workload's `PeerAuthentication`-derived
    /// mTLS posture continues to apply. When `Some(...)` the DR settings
    /// win at cold-path apply time: `apply_traffic_policy_to_upstream`
    /// projects them onto the matching `Upstream`'s `backend_tls_*` fields.
    /// Old DPs reading new slices see this as a no-op (serde defaults to
    /// `None`); new DPs reading old slices behave identically to today.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_optional_object")]
    pub tls: Option<MeshTrafficPolicyTls>,
    /// Optional `DestinationRule.trafficPolicy.localityLbSetting`. When
    /// present, the mesh apply layer projects this onto the resolved
    /// `Upstream.locality_lb_setting`; the load balancer then honours
    /// mutually exclusive `distribute` weights, `failover` region overrides,
    /// or ordered `failover_priority` label tiers. Failover-priority tiers
    /// replace the existing exact/zone/region preference only when applicable
    /// active/passive health enables failover; otherwise they remain inert.
    /// Old DPs reading new slices see this as a no-op via the serde default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_optional_object")]
    pub locality_lb_setting: Option<MeshLocalityLbSetting>,
    /// Cap on concurrent OPEN backend connections per destination, mapped from
    /// Istio `connectionPool.tcp.maxConnections`. Enforced by every transport
    /// whose physical connection lifecycle Ferrum owns: stream-family (TCP /
    /// TCP+TLS), HTTP-family WebSocket, the pooled multiplexed transports
    /// (direct H2, gRPC, native H3, HBONE, mesh-mTLS), and known-HTTP/1.1
    /// reqwest dispatch. `Some(0)` is rejected by validation on both the K8s
    /// and native/file paths because it would refuse every connection.
    /// Old DPs reading new slices see this as a no-op via the serde default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_connections: Option<u32>,
    /// TCP keepalive overrides mapped from Istio
    /// `connectionPool.tcp.tcpKeepalive`. Each subfield is independently
    /// optional. Currently applied only by stream-family backend dispatch on
    /// the newly connected backend socket (HTTP-family dispatch is a
    /// follow-on PR). Old DPs reading new slices see this as a no-op via
    /// the serde default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_optional_object")]
    pub tcp_keepalive: Option<crate::config::types::TcpKeepaliveCfg>,
    /// Bidirectional TCP idle bound mapped from Istio
    /// `connectionPool.tcp.idleTimeout`, stored as whole seconds.
    ///
    /// Distinct from HTTP `connectionPool.http.idleTimeout` (a pool idle
    /// bound that rejects 0). This is the session-level inactivity watermark
    /// on stream-family / mesh L4 relays: either direction refreshes it, and
    /// `Some(0)` disables it for long-lived workloads (DB keepalives, SSH,
    /// IMAP). Lands on `Upstream.port_overrides[port].tcp_idle_timeout_seconds`
    /// via the same top-level fan-out + per-port overlay as `maxConnections`
    /// / `tcpKeepalive`, then `Proxy.dispatch_port_overrides`. Sub-second
    /// durations other than `0s` are rejected at translate time; values above
    /// `MAX_TCP_IDLE_TIMEOUT` (24h) are rejected. Old DPs reading new slices
    /// see this as a no-op via the serde default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_idle_timeout_seconds: Option<u64>,
    /// Optional `DestinationRule.trafficPolicy.connectionPool.http` block.
    /// When present, the K8s translator has parsed at least one supported HTTP
    /// connection-pool knob (`idleTimeout`, `http2MaxRequests`,
    /// `maxConcurrentStreams`, `h2UpgradePolicy`, `maxRetries`,
    /// `http1MaxPendingRequests`); the mesh
    /// apply layer accumulates top-level values on the upstream's inherited
    /// fallback and stores explicit `portLevelSettings` values separately in
    /// `port_overrides[port]`; dispatch merges them field-by-field with the
    /// per-port tier first. Old DPs reading new slices see this as a no-op via
    /// the serde default.
    ///
    /// `maxRequestsPerConnection` may still deserialize for carrier/backward
    /// compatibility, but new K8s translation warns, reports it as deferred, and
    /// does not populate this overlay field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_optional_object")]
    pub connection_pool_http: Option<MeshConnectionPoolHttp>,
}

/// Subset of Istio `ConnectionPoolSettings.HTTPSettings` parsed and
/// projected by the gateway. Each field is independently optional so the
/// translator can express "operator set N of M fields"; the apply pass
/// only overlays fields that are `Some`. See
/// [`crate::config::types::UpstreamPortOverride`] for the corresponding
/// resolved slots and dispatch wiring.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshConnectionPoolHttp {
    /// Mapped from `idleTimeout` (parsed as an Istio duration, persisted
    /// as milliseconds). Translator rejects sub-second durations because
    /// the proxy-level `pool_idle_timeout_seconds` field is whole-second
    /// granular and silently rounding `500ms` would not match the
    /// operator's intent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_timeout_ms: Option<u64>,
    /// Mapped from `http2MaxRequests`: Istio's "maximum number of active
    /// requests to a destination, applicable to both HTTP1.1 and HTTP2".
    ///
    /// Projects onto the inherited/per-port dispatch policy as
    /// `UpstreamPortOverride.http2_max_requests` and is enforced as a
    /// DESTINATION-WIDE active-request breaker by
    /// [`crate::backend_active_request_limit::BackendActiveRequestLimiter`] —
    /// one shared budget per `(namespace, logical destination, policy port,
    /// selected subset)` spanning HTTP/1.1, reqwest-
    /// negotiated H2, direct H2, native gRPC, HBONE/mesh-mTLS, and the HTTP/3
    /// bridges. It is deliberately NOT an HTTP/2 transport setting; the
    /// per-connection knob is `max_concurrent_streams` below.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http2_max_requests: Option<u32>,
    /// Mapped from `maxConcurrentStreams`: Istio's per-HTTP/2-connection stream
    /// limit. Projects to `Proxy.pool_http2_max_concurrent_streams` per port via
    /// `resolve_effective_proxy_for_target` and threads into the shared hyper
    /// H2 builder used by direct H2, gRPC, mesh mTLS and nested-HBONE gRPC
    /// (`max_concurrent_streams` advertises the local SETTINGS value,
    /// `initial_max_send_streams` seeds the outbound bound until the peer's
    /// SETTINGS arrive — a peer may raise or lower it, which is why this can
    /// never be the destination request budget).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_concurrent_streams: Option<u32>,
    /// Mapped from `h2UpgradePolicy`. Controls whether plain-HTTP backend
    /// dispatch upgrades to HTTP/2. Projects onto
    /// `Proxy.h2_upgrade_policy` per port and is consulted at the
    /// plain-HTTPS H2-vs-H1 dispatch fork in `proxy_to_backend`. Does NOT
    /// affect gRPC (always H2) or HBONE/mesh-mTLS transport selection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub h2_upgrade_policy: Option<crate::config::types::H2UpgradePolicy>,
    /// Mapped from `maxRetries`. Interpreted as a per-request retry-count
    /// CAP (an upper bound on `Proxy.retry.max_retries`), NOT Envoy's
    /// cluster-wide outstanding-retry concurrency budget — see the honest
    /// semantics note in `docs/mesh.md` and `route_retry_ceiling` /
    /// `retry_attempt_allowed_for_target` in `src/proxy/mod.rs`. When a proxy
    /// already carries a retry policy the effective budget for a target is
    /// `min(original_route_ceiling, this)`; when no policy exists this field
    /// does NOT synthesize one (an Istio `maxRetries` is a budget, not a
    /// retry-policy enabler). Zero explicitly disables an existing retry
    /// policy for the selected destination. The original route ceiling stays
    /// available across rotation; retry loops re-resolve the candidate's cap
    /// before dispatch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_retries: Option<u32>,
    /// Mapped from `http1MaxPendingRequests`. Honestly reinterpreted as the
    /// maximum concurrent in-flight requests for a logical backend destination
    /// on the HTTP/1.1 dispatch path. Projects onto the inherited/per-port
    /// dispatch policy and is enforced per
    /// `(namespace, stable logical upstream/Service identity, optional K8s
    /// Service UID, policy port, selected subset)`
    /// (issue #3778): when full a new H1 request is shed with a 503 ("upstream
    /// overflow" in Envoy terms). The selected endpoint host is not part of
    /// the key.
    /// HTTP/1.1-scoped: it does NOT gate
    /// direct-H2 / gRPC / HTTP/3 / HBONE / mesh-mTLS dispatch. Every transport,
    /// including HTTP/1.1, is additionally bounded by the destination-wide
    /// `http2MaxRequests` active-request breaker.
    /// Always positive when set (zero/negative rejected at translate time).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http1_max_pending_requests: Option<u32>,
}

/// `DestinationRule.trafficPolicy.tls` settings mapped from Istio's
/// `ClientTLSSettings` (`networking.istio.io/v1beta1`).
///
/// Carries the originating-client TLS mode plus optional SNI, CA, client
/// cert/key, SAN verification list, and an `insecureSkipVerify` escape
/// hatch. The cold-path apply at `apply_traffic_policy_to_upstream`
/// projects these onto the `Upstream` `backend_tls_*` fields when set.
///
/// `Default::default()` returns a `Simple`-mode block (matches Istio's
/// `ClientTLSSettings.mode` default and avoids the `MtlsMode::Permissive`
/// server-side default that the derived `Default` would otherwise produce —
/// a `MeshTrafficPolicyTls` with a server-side mode is treated as a
/// programming error by the cold-path apply).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshTrafficPolicyTls {
    /// DR client-side TLS mode: `Disable` / `Simple` / `Mutual` / `IstioMutual`.
    ///
    /// Defaults to `Simple` when omitted, matching Istio's `ClientTLSSettings.mode`
    /// default and the `translate_client_tls_settings` translator behavior. Without
    /// this default, a hand-authored or partially-updated slice such as
    /// `{ "tls": { "sni": "..." } }` would fail to deserialize even though Istio
    /// defaulting semantics treat it as `SIMPLE`.
    #[serde(default = "default_client_tls_mode")]
    pub mode: MtlsMode,
    /// Optional Server Name Indication value for backend TLS origination.
    /// Cold-path DestinationRule application projects this onto
    /// `Upstream.backend_tls_sni` and then into `Proxy.resolved_tls` so the
    /// backend handshake layer can consume the cached value when wired.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    /// Optional path to a PEM CA bundle for verifying the backend server's
    /// certificate (Istio `caCertificates`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_certificates: Option<String>,
    /// Optional path to a PEM client certificate for mTLS with the backend
    /// (Istio `clientCertificate`). Required when `mode == Mutual`; must be
    /// absent when `mode == IstioMutual`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_certificate: Option<String>,
    /// Optional path to a PEM private key for mTLS with the backend
    /// (Istio `privateKey`). Required when `mode == Mutual`; must be
    /// absent when `mode == IstioMutual`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_key: Option<String>,
    /// Optional list of acceptable Subject Alternative Names for the
    /// backend's server certificate (Istio `subjectAltNames`). Cold-path
    /// DestinationRule application projects this onto
    /// `Upstream.backend_tls_san_allow_list` and then into
    /// `Proxy.resolved_tls` so certificate-verifier enforcement can consume
    /// the cached value when wired.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub subject_alt_names: Vec<String>,
    /// When true, suppress server-cert verification on the backend handshake
    /// (Istio `insecureSkipVerify`). Maps to
    /// `Upstream.backend_tls_verify_server_cert = false`.
    #[serde(default = "default_insecure_skip_verify")]
    pub insecure_skip_verify: bool,
}

impl MeshTrafficPolicyTls {
    /// The client TLS of a DestinationRule the Kubernetes translator refused:
    /// the DestinationRule apply closes every destination such a rule governs.
    ///
    /// A data plane that does not know the reserved name
    /// ([`REFUSED_CLIENT_TLS_SERVER_NAME`]) verifies the server against it.
    pub(crate) fn refused() -> Self {
        Self {
            subject_alt_names: vec![REFUSED_CLIENT_TLS_SERVER_NAME.to_string()],
            ..Self::default()
        }
    }

    /// Whether the reserved name is the only `subject_alt_names` entry, as in the
    /// block [`Self::refused`] builds. An author's rule with that list counts as
    /// refused too.
    pub(crate) fn is_refused(&self) -> bool {
        matches!(
            self.subject_alt_names.as_slice(),
            [name] if name == REFUSED_CLIENT_TLS_SERVER_NAME
        )
    }
}

fn default_insecure_skip_verify() -> bool {
    false
}

fn default_client_tls_mode() -> MtlsMode {
    MtlsMode::Simple
}

impl Default for MeshTrafficPolicyTls {
    fn default() -> Self {
        // Use a client-side default (`Simple`) instead of the derived
        // `MtlsMode::default() == Permissive` so that `..Default::default()`
        // in callers / tests always produces a value that the cold-path
        // apply treats as a valid DR.tls mode. `Simple` also matches Istio's
        // own `ClientTLSSettings.mode` default when the block is present but
        // `mode` is omitted. Shares the `default_client_tls_mode` helper with
        // the serde field default so the two cannot drift.
        Self {
            mode: default_client_tls_mode(),
            sni: None,
            ca_certificates: None,
            client_certificate: None,
            private_key: None,
            subject_alt_names: Vec::new(),
            insecure_skip_verify: default_insecure_skip_verify(),
        }
    }
}

/// Outlier detection settings from Istio DestinationRule.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshOutlierDetection {
    /// Number of consecutive 5xx errors before ejecting a target (`0` disables).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consecutive_errors: Option<u32>,
    /// Number of consecutive gateway errors (`502`, `503`, `504`) before
    /// ejecting a target (`0` disables).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consecutive_gateway_errors: Option<u32>,
    /// Number of consecutive locally originated failures before ejecting a
    /// target when `split_external_local_origin_errors` is true (`0` disables).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consecutive_local_origin_failures: Option<u32>,
    /// Split locally originated transport errors from external HTTP 5xx/gateway
    /// error streaks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub split_external_local_origin_errors: Option<bool>,
    /// Detection interval in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interval_seconds: Option<u64>,
    /// Base ejection duration in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_ejection_seconds: Option<u64>,
    /// Maximum percentage of hosts that can be ejected (0-100).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_ejection_percent: Option<u8>,
    /// Minimum healthy host percentage (0-100) below which outlier detection
    /// is disabled (`0` disables the floor).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_health_percent: Option<u8>,
}

/// Load balancer configuration from Istio DestinationRule.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MeshLoadBalancer {
    /// Simple algorithm selection.
    Simple(MeshSimpleLb),
    /// Consistent hash configuration.
    ConsistentHash(
        #[serde(deserialize_with = "crate::util::json_object::deserialize_object")]
        MeshConsistentHash,
    ),
}

/// Simple LB algorithm names matching Istio's enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum MeshSimpleLb {
    RoundRobin,
    LeastRequest,
    Random,
    Passthrough,
}

/// Consistent hash key source.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshConsistentHash {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_header_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_cookie_name: Option<String>,
    #[serde(default)]
    pub use_source_ip: bool,
}

/// Istio `DestinationRule.trafficPolicy.localityLbSetting` mapped onto
/// Ferrum primitives.
///
/// `enabled` defaults to `true` when the block is present (matches Istio
/// semantics — an explicit `enabled: false` disables locality-aware LB
/// entirely, including the priority-tier preference projected by
/// `Upstream.source_locality`). Exactly one of `distribute`, `failover`,
/// or `failover_priority` may be set (Istio mutual exclusivity). When a
/// `distribute` entry matches the source locality the load balancer uses
/// per-locality weights and ignores the priority-tier preference;
/// otherwise `failover` (when configured) adds a fourth tier consulted
/// after `region` and before the unfiltered fallback set. When
/// `failover_priority` is set and applicable active/passive health enables
/// failover, it replaces the default region/zone/subzone tiers with ordered
/// workload-label priority tiers. Without that signal it is inert.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshLocalityLbSetting {
    /// When `false`, disables all locality preference (priority tier,
    /// distribute weighting, failover override, and failover-priority
    /// tiers). Defaults to `true`.
    #[serde(default = "default_true_bool")]
    pub enabled: bool,
    /// Per-source-locality weighted distribution to target localities.
    /// Each entry's `to` map values are integer weights (Istio specifies
    /// 0-100 as a percentage). Targets in localities not named by any
    /// matching `to` map are excluded from selection.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub distribute: Vec<MeshLocalityDistribute>,
    /// Per-source-region failover targets. Consulted when no healthy
    /// target exists in the source's exact/zone/region tiers.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub failover: Vec<MeshLocalityFailover>,
    /// Ordered Istio `failoverPriority` label keys (`key`) or key/value
    /// overrides containing exactly one equals sign (`key=value`). Mutually
    /// exclusive with `distribute` and `failover`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failover_priority: Vec<String>,
}

fn default_true_bool() -> bool {
    true
}

impl Default for MeshLocalityLbSetting {
    fn default() -> Self {
        Self {
            enabled: true,
            distribute: Vec::new(),
            failover: Vec::new(),
            failover_priority: Vec::new(),
        }
    }
}

/// One `localityLbSetting.distribute[]` entry.
///
/// `from` is an Istio-style `region/zone/subzone` locality string. `to`
/// maps target localities (same syntax) to integer weights. Istio's API
/// treats the values as percentages summing to 100; we propagate the
/// integers verbatim and use them as ratios so non-summing operator
/// configurations still produce a deterministic ratio split.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshLocalityDistribute {
    pub from: String,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub to: std::collections::BTreeMap<String, u32>,
}

/// One `localityLbSetting.failover[]` entry. `from` and `to` are Istio
/// region names (the first `region/zone/subzone` segment).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshLocalityFailover {
    pub from: String,
    pub to: String,
}

/// Named subset of targets with label selectors and optional policy override.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshSubset {
    pub name: String,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub labels: HashMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_optional_object")]
    pub traffic_policy: Option<MeshTrafficPolicy>,
}

// ── VirtualService-derived CORS policies (issue #1973) ─────────────────────

/// A host-level CORS policy derived from Istio VirtualService
/// `http[].corsPolicy`, carried on the mesh slice so a sidecar DP can
/// synthesize a `cors` plugin instance onto its materialized OUTBOUND routes
/// (Istio applies VirtualService policy on the client sidecar).
///
/// This is the narrow route-policy slice carriage that unblocks live VS CORS
/// on mesh sidecars: the VS-derived `cors` plugin itself lands on HTTP-family
/// `GatewayConfig` proxies, which do not ride the slice (the dedicated
/// `MeshSlice::virtual_service_l4_proxies` field carries only L4 routes).
/// Application is
/// HOST-LEVEL — match-scoped per-route CORS from multiple `http[]` entries is
/// intentionally out of scope for mesh routes (materialized routes are
/// host-routed `/`; the K8s translator carries the first corsPolicy-bearing
/// `http[]` entry per host).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshVirtualServiceCorsPolicy {
    /// Source resource name (diagnostics only).
    pub name: String,
    /// Source resource namespace; also the namespace `host` short names
    /// resolve against, exactly like `MeshDestinationRule.namespace`.
    pub namespace: String,
    /// Target service host (bare name, `name.namespace`, or FQDN) — matched
    /// against materialized outbound services with DestinationRule host
    /// semantics.
    pub host: String,
    /// VirtualService `exportTo` visibility, honored by slice narrowing with
    /// the SAME semantics as [`ServiceEntry.export_to`]: `*` = every
    /// namespace, `.` = the policy's own namespace, otherwise an explicit
    /// namespace list. EMPTY is namespace-local (Ferrum's conservative
    /// convention for hand-written sources — no cross-tenant exposure by
    /// omission); the K8s translator writes `["*"]` for an omitted
    /// `spec.exportTo` so Istio's public default is preserved explicitly.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub export_to: Vec<String>,
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object")]
    pub cors: MeshCorsPolicy,
}

/// Returns true when a VirtualService-derived CORS policy is visible to a
/// workload namespace — the [`service_entry_exported_to_namespace`] rules
/// applied to the carried `export_to` field.
///
/// Routes through the ONE shared evaluator `export_visibility_admits`, so
/// ServiceEntry, DestinationRule, and VirtualService-derived CORS can never
/// drift apart on what `.`, `*`, an explicit namespace, or an EMPTY list
/// means. `validate_virtual_service_cors_policies` runs the same
/// [`validate_mesh_export_to`] fail-closed boundary check DestinationRules
/// get, while config-source normalization canonicalizes accepted entries
/// before this evaluator sees them. The evaluator itself never reinterprets
/// unnormalized input.
pub fn virtual_service_cors_policy_exported_to_namespace(
    policy: &MeshVirtualServiceCorsPolicy,
    workload_namespace: &str,
) -> bool {
    export_visibility_admits(&policy.export_to, &policy.namespace, workload_namespace)
}

/// The mesh binding of one VirtualService's HTTP routes (issue #7233).
///
/// The Kubernetes translator emits a VirtualService's `http[]` routes as
/// ordinary `GatewayConfig` proxies (`istio-vs-*`), their weighted-split
/// upstreams (`istio-vs-upstream-*`) and route plugins (`mesh_route_dispatch`
/// and its companions). Those resources carry no mesh visibility of their own,
/// so this record says which of them apply to mesh data planes and to which
/// namespaces: it is written only for a VirtualService that binds the mesh
/// (`spec.gateways` omitted or naming `mesh`), and `export_to` is the
/// VirtualService `exportTo` with the same semantics as
/// [`MeshVirtualServiceCorsPolicy::export_to`]. The slice builder carries the
/// listed routes to a NodeWaypoint subscription
/// (`MeshSlice::http_routes`) only when the routes live in the subscription
/// namespace and `export_to` admits it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshVirtualServiceHttpRoutes {
    /// Source VirtualService name.
    pub name: String,
    /// Source VirtualService namespace; also the namespace of every listed
    /// proxy.
    pub namespace: String,
    /// VirtualService `exportTo`. EMPTY is namespace-local; the translator
    /// writes `["*"]` for an omitted `spec.exportTo`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub export_to: Vec<String>,
    /// Ids of the HTTP route proxies the VirtualService materialized in
    /// `namespace`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub proxy_ids: Vec<String>,
    /// Services in OTHER namespaces the listed routes may reach (issue
    /// #7499). A route destination (direct, `mesh_route_dispatch` rule, or
    /// weighted-split leg) naming a Service outside `namespace` is served only
    /// when that Service is listed here. The Kubernetes translator lists a
    /// target only after a Gateway API `ReferenceGrant` in the target
    /// namespace admitted `networking.istio.io/VirtualService` from
    /// `namespace` to that core `Service`, the Service exists in the
    /// translated inventory (not `ExternalName`, the port declared), and its
    /// EndpointSlices passed attribution. File and database operators declare
    /// the list explicitly; a bare host string never authorizes another
    /// namespace. The control plane still bounds the list by its namespace
    /// scope, the subscriber's bearer `ns` claim, and the subscriber's own
    /// Service visibility before any target reaches a data plane.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub authorized_cross_namespace_targets: Vec<MeshWaypointServiceRef>,
}

/// Most `authorized_cross_namespace_targets` one VirtualService HTTP route
/// binding may list (issue #7499).
pub const MAX_VIRTUAL_SERVICE_CROSS_NAMESPACE_TARGETS: usize = 64;

/// Longest `namespace` or `name` of an authorized cross-namespace target
/// (a DNS-1123 subdomain).
pub const MAX_VIRTUAL_SERVICE_CROSS_NAMESPACE_TARGET_LEN: usize = 253;

/// Whether `binding` authorizes its routes to reach Service
/// `target_namespace/target_name` in another namespace (issue #7499).
/// A same-namespace reference never needs (or gets) an authorization here.
pub fn virtual_service_http_routes_authorize_target(
    binding: &MeshVirtualServiceHttpRoutes,
    target_namespace: &str,
    target_name: &str,
) -> bool {
    target_namespace != binding.namespace
        && binding
            .authorized_cross_namespace_targets
            .iter()
            .any(|target| target.namespace == target_namespace && target.name == target_name)
}

/// Returns true when a VirtualService HTTP route binding is visible to a
/// workload namespace — the shared `export_visibility_admits` rules applied to
/// its `export_to`.
pub fn virtual_service_http_routes_exported_to_namespace(
    routes: &MeshVirtualServiceHttpRoutes,
    workload_namespace: &str,
) -> bool {
    export_visibility_admits(&routes.export_to, &routes.namespace, workload_namespace)
}

/// The Istio `corsPolicy` fields Ferrum projects onto the `cors` plugin.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshCorsPolicy {
    /// Origin matchers (Istio `allowOrigins[]` StringMatch). At least one is
    /// required — a CORS policy that can never match an origin is a config
    /// error, not a silent no-op.
    pub allowed_origins: Vec<MeshCorsOriginMatch>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_methods: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_headers: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exposed_headers: Vec<String>,
    /// Preflight cache lifetime (Istio `maxAge`, seconds).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_age_seconds: Option<u64>,
    /// Credentialed CORS is unrepresentable with exact `*`, opaque exact
    /// `null`, or an effectively universal prefix/regex because that would
    /// reflect an arbitrary origin with credentials (issue #4269).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_credentials: Option<bool>,
    /// Preserve the Istio source field's presence and value. Omission and
    /// explicit `FORWARD` are behaviorally identical but remain distinct on
    /// the mesh wire; both synthesize the plugin's explicit forward mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unmatched_preflights: Option<MeshCorsUnmatchedPreflights>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MeshCorsUnmatchedPreflights {
    Forward,
    Ignore,
}

/// One Istio `StringMatch` origin matcher. Hand-written serde keeps the wire
/// shape a SINGLE-KEY MAP (`{exact: ...}` / `{prefix: ...}` / `{regex: ...}`)
/// in BOTH YAML and JSON — a derived externally-tagged enum would demand
/// `!exact` YAML tags on the file source — and enforces the Istio
/// `StringMatch` contract fail-closed: exactly one recognized key, a string
/// value, nothing else (`{exact: "a", regex: "b"}` is rejected, never
/// approximated by dropping a key).
#[derive(Debug, Clone, PartialEq)]
pub enum MeshCorsOriginMatch {
    Exact(String),
    Prefix(String),
    Regex(String),
}

impl Serialize for MeshCorsOriginMatch {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let (key, value) = match self {
            MeshCorsOriginMatch::Exact(value) => ("exact", value),
            MeshCorsOriginMatch::Prefix(value) => ("prefix", value),
            MeshCorsOriginMatch::Regex(value) => ("regex", value),
        };
        let mut map = serializer.serialize_map(Some(1))?;
        map.serialize_entry(key, value)?;
        map.end()
    }
}

impl<'de> Deserialize<'de> for MeshCorsOriginMatch {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::Error;
        let entries = std::collections::BTreeMap::<String, String>::deserialize(deserializer)?;
        if entries.len() != 1 {
            return Err(D::Error::custom(
                "CORS origin matcher must carry exactly one of `exact`, `prefix`, or `regex`",
            ));
        }
        let Some((key, value)) = entries.into_iter().next() else {
            // Unreachable after the len==1 check; keep the parse fail-closed
            // rather than panicking on a config path.
            return Err(D::Error::custom(
                "CORS origin matcher must carry exactly one of `exact`, `prefix`, or `regex`",
            ));
        };
        match key.as_str() {
            "exact" => Ok(MeshCorsOriginMatch::Exact(value)),
            "prefix" => Ok(MeshCorsOriginMatch::Prefix(value)),
            "regex" => Ok(MeshCorsOriginMatch::Regex(value)),
            other => Err(D::Error::custom(format!(
                "unknown CORS origin matcher {other:?} (expected `exact`, `prefix`, or `regex`)"
            ))),
        }
    }
}

/// Project the typed policy onto the `cors` plugin's config schema
/// (`src/plugins/cors.rs`): every matcher is a single-key object, including
/// `exact`, which selects the plugin's LITERAL matcher (issue #3254). Emitting
/// an exact as a plain string would select the plugin's NATIVE syntax instead,
/// canonicalizing the value and reading a leading `*` as wildcard-subdomain
/// syntax — silently widening a carried `*.example.com` to every subdomain.
/// The emitted shape is byte-for-byte the shape the K8s translator's
/// gateway-side `route_cors_plugin` emits, pinned by a unit test so the two
/// projections can never drift. The synthesized config always carries
/// `unmatched_preflights`, which selects Istio semantics without changing the
/// defaults of operator-authored direct plugin configurations.
pub fn cors_plugin_config_from_mesh_policy(policy: &MeshCorsPolicy) -> serde_json::Value {
    let origins: Vec<serde_json::Value> = policy
        .allowed_origins
        .iter()
        .map(|origin| match origin {
            MeshCorsOriginMatch::Exact(value) => serde_json::json!({ "exact": value }),
            MeshCorsOriginMatch::Prefix(value) => serde_json::json!({ "prefix": value }),
            MeshCorsOriginMatch::Regex(value) => serde_json::json!({ "regex": value }),
        })
        .collect();
    let mut config = serde_json::Map::new();
    config.insert(
        "allowed_origins".to_string(),
        serde_json::Value::from(origins),
    );
    config.insert(
        "allowed_methods".to_string(),
        serde_json::json!(policy.allowed_methods),
    );
    config.insert(
        "allowed_headers".to_string(),
        serde_json::json!(policy.allowed_headers),
    );
    config.insert(
        "exposed_headers".to_string(),
        serde_json::json!(policy.exposed_headers),
    );
    if let Some(max_age) = policy.max_age_seconds {
        config.insert("max_age".to_string(), serde_json::json!(max_age));
    }
    if let Some(allow_credentials) = policy.allow_credentials {
        config.insert(
            "allow_credentials".to_string(),
            serde_json::Value::Bool(allow_credentials),
        );
    }
    config.insert(
        "unmatched_preflights".to_string(),
        serde_json::Value::String(
            match policy
                .unmatched_preflights
                .unwrap_or(MeshCorsUnmatchedPreflights::Forward)
            {
                MeshCorsUnmatchedPreflights::Forward => "forward",
                MeshCorsUnmatchedPreflights::Ignore => "ignore",
            }
            .to_string(),
        ),
    );
    serde_json::Value::Object(config)
}

// ── Top-level mesh config container ───────────────────────────────────────

/// Provenance of a [`MeshConfig`]'s NodeWaypoint capture inventory
/// (`node_waypoint_capture_*` fields).
///
/// The capture inventory must be derived from the AUTHORITATIVE, pre-narrowing
/// mesh view: once the CP has narrowed `workloads` / `peer_authentications` /
/// `mesh_policies` to a subscription (or a Sidecar egress import has widened
/// `workloads` without widening policy), rebuilding the inventory from those
/// views can resurrect a destination the CP withheld or drop that
/// destination's own policies — and then certify the result as complete. The
/// slice builder therefore reads this state instead of guessing from whether
/// the dedicated fields are empty.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum NodeWaypointCaptureInventoryState {
    /// An authority document that no CP filter has narrowed (the file/local
    /// source, a stock-xDS baseline, or the CP's own snapshot before
    /// filtering). The slice builder derives the inventory from the whole
    /// document.
    #[default]
    Unfiltered,
    /// The CP filter resolved the inventory BEFORE narrowing, under the
    /// request's CP scope and bearer bounds (or a mesh-prepared DP config
    /// back-projected a resolved slice). The dedicated fields are
    /// authoritative even when empty; nothing is reconstructed from the
    /// narrowed views.
    Resolved,
    /// The config was narrowed without resolving a capture inventory (a
    /// non-capture request, or a slice that carried none). A capture-scoped
    /// build from it yields an EMPTY inventory and no completeness evidence —
    /// fail closed.
    NotResolved,
}

impl NodeWaypointCaptureInventoryState {
    /// Stable label (fingerprints, diagnostics).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unfiltered => "unfiltered",
            Self::Resolved => "resolved",
            Self::NotResolved => "not_resolved",
        }
    }
}

/// All mesh-specific configuration, kept in a single container so the
/// core `GatewayConfig` struct stays lean for non-mesh deployments.
/// Stored as `Option<Box<MeshConfig>>` on `GatewayConfig` — `None` when
/// the operator has no mesh resources, zero cost in that case.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshConfig {
    /// Istio root namespace used for mesh-wide policy resources and
    /// cluster-wide Sidecar defaults. Native mesh YAML can override it;
    /// Kubernetes translation fills it from `K8sTranslationOptions`.
    #[serde(
        default = "default_istio_root_namespace",
        skip_serializing_if = "is_default_istio_root_namespace"
    )]
    pub istio_root_namespace: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub workloads: Vec<Workload>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub services: Vec<MeshService>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub mesh_policies: Vec<MeshPolicy>,
    /// Admitted root-namespace `meshConfig.extensionProviders[]` external
    /// authorization providers (issue #3235). An `AuthorizationPolicy` with
    /// `action: CUSTOM` binds to one of these by name; the set is mesh-wide
    /// (root namespace only), so a workload can never reach a provider
    /// declared in another tenant's namespace.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub ext_authz_providers: Vec<MeshExtAuthzProvider>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub peer_authentications: Vec<PeerAuthentication>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub service_entries: Vec<ServiceEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub request_authentications: Vec<MeshRequestAuthentication>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub telemetry_resources: Vec<MeshTelemetryResource>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub destination_rules: Vec<MeshDestinationRule>,
    /// VirtualService-derived host-level CORS policies (issue #1973). The
    /// sidecar DP synthesizes per-route `cors` plugin instances onto its
    /// materialized outbound routes from these. Populated by the K8s
    /// translator from `http[].corsPolicy` and directly expressible on the
    /// file source; rides its own xDS ECDS carrier.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub virtual_service_cors_policies: Vec<MeshVirtualServiceCorsPolicy>,
    /// Mesh bindings of VirtualService HTTP routes (issue #7233). Written by
    /// the K8s translator for each VirtualService that binds the mesh; the
    /// slice builder uses them to carry those routes to NodeWaypoint data
    /// planes on `MeshSlice::http_routes`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub virtual_service_http_routes: Vec<MeshVirtualServiceHttpRoutes>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub proxy_configs: Vec<MeshProxyConfig>,
    /// Istio `Sidecar` egress-scoping resources. Used by the slice builder
    /// to narrow which services / service-entries / destination-rules a
    /// workload sees. Narrowing is gated by `FERRUM_MESH_SIDECAR_ENFORCED`
    /// (default `false`) — when disabled the field is parsed and persisted
    /// but slice narrowing is skipped.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub sidecars: Vec<MeshSidecar>,
    /// GAMMA Waypoint bindings: a list mapping waypoint names to the set
    /// of services routed through that waypoint. Populated by the K8s
    /// translator from `Gateway` resources whose `gatewayClassName` is
    /// `istio-waypoint` / `ferrum-waypoint` plus `Service` objects
    /// annotated with `istio.io/use-waypoint`. The slice builder consumes
    /// this map when `MeshSliceRequest.waypoint_name == Some(name)` to
    /// narrow `services` / `service_entries` / `destination_rules` /
    /// `workloads` to entries bound to the named waypoint. Empty default
    /// keeps non-mesh and non-waypoint deployments at zero overhead.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub waypoint_bindings: Vec<MeshWaypointBinding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_optional_object")]
    pub trust_bundles: Option<TrustBundleSet>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_optional_object")]
    pub multi_cluster: Option<MultiClusterConfig>,
    /// Mirrors Istio `MeshConfig.outboundTrafficPolicy.mode`. `None` keeps
    /// the legacy `AllowAny` behavior (no gate). When set to `RegistryOnly`,
    /// the mesh outbound dispatcher rejects requests whose destination does
    /// not appear in the slice-derived known-destinations registry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outbound_traffic_policy: Option<OutboundTrafficPolicy>,
    /// Operator-defined ECDS resources served by the ADS translator as
    /// `envoy.config.core.v3.TypedExtensionConfig` payloads.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub extension_configs: Vec<crate::modes::mesh::slice::MeshExtensionConfig>,
    /// Runtime-only CP-derived NodeWaypoint assertor inventory. The CP fills
    /// this before request-specific workload narrowing so destination slices can
    /// still trust legitimate source node-waypoint identities. `serde(skip)`:
    /// never operator-settable, never serialized on raw `GatewayConfig`; the
    /// narrowed `MeshSlice.node_waypoint_assertors` field carries it over the
    /// mesh subscription transports.
    #[serde(skip)]
    pub node_waypoint_assertors: Vec<NodeWaypointAssertor>,
    /// Runtime-only NodeWaypoint transparent-inbound-capture destination
    /// inventory (issue #3287). CP-side this is resolved BEFORE the
    /// request-namespace retains, with CP scope and bearer-namespace
    /// authorization applied, so a NodeWaypoint can resolve an enrolled pod in
    /// another authorized namespace. DP-side it is back-projected from
    /// `MeshSlice.node_waypoint_capture_destinations`.
    ///
    /// `serde(skip)`: never operator-settable and never on the `config_json`
    /// wire — the narrowed slice field is the only transport. Consumed ONLY by
    /// `crate::proxy::resolve_node_waypoint_capture_destination`; it must never
    /// be folded into `workloads` (that would widen routing / known-destination
    /// visibility across namespaces).
    #[serde(skip)]
    pub node_waypoint_capture_destinations: Vec<Workload>,
    /// Runtime-only PeerAuthentication candidates applicable to
    /// [`Self::node_waypoint_capture_destinations`] (issue #3287). Resolved
    /// alongside that inventory and, like it, never folded into
    /// `peer_authentications` (which stays the subscription-namespace view that
    /// governs this proxy's OWN inbound posture). `serde(skip)` for the same
    /// reason.
    #[serde(skip)]
    pub node_waypoint_capture_peer_authentications: Vec<PeerAuthentication>,
    /// Runtime-only AuthorizationPolicy (`MeshPolicy`) entries applicable to
    /// [`Self::node_waypoint_capture_destinations`]. CP-side it is resolved
    /// alongside that inventory, BEFORE `mesh_policies` is narrowed to the
    /// subscription namespace, so a captured pod's own-namespace policy still
    /// reaches its NodeWaypoint; DP-side it is back-projected from
    /// `MeshSlice.node_waypoint_capture_mesh_policies`. Never folded into
    /// `mesh_policies`. `serde(skip)` for the same reason as the fields above.
    #[serde(skip)]
    pub node_waypoint_capture_mesh_policies: Vec<MeshPolicy>,
    /// Provenance of the three `node_waypoint_capture_*` fields above; see
    /// [`NodeWaypointCaptureInventoryState`]. Runtime-only (`serde(skip)`):
    /// a deserialized document is always `Unfiltered`.
    #[serde(skip)]
    pub node_waypoint_capture_inventory_state: NodeWaypointCaptureInventoryState,
    /// Runtime-only back-projection of the slice's narrowed **local-inbound**
    /// service view (`MeshSlice.local_inbound_services`), set by mesh
    /// preparation. `Some` exactly when Sidecar narrowing resolved the local
    /// view (mirroring `MeshSlice.local_inbound_workloads` semantics — an
    /// empty `Some` means the local identity was ambiguous and nothing
    /// materialized); `None` means no narrowing applied and consumers fall
    /// back to `services`. The router's INBOUND per-port sibling grouping and
    /// the listen-path uniqueness exemption read this so they see the same
    /// service view `materialize_sidecar_inbound_proxies` consumed — `services`
    /// is the EGRESS-narrowed view and can lack the local service entirely.
    /// `serde(skip)`: never operator-settable, never serialized, and — per the
    /// egress-scope security rule — never folded into `services` (the
    /// outbound registry / egress scope must not widen to the local service).
    #[serde(skip)]
    pub local_inbound_services: Option<Vec<MeshService>>,
    /// Runtime-only projection of the slice's resolved Sidecar `ingress[]`
    /// custom inbound listeners after cold-path admission
    /// (`admit_sidecar_ingress_listeners` via `materialize_sidecar_ingress_listener_proxies`).
    /// The router's INBOUND per-port sibling grouping, listen-path uniqueness
    /// exemption, and authenticated CONNECT remap all read this so they see
    /// the same surviving set the materializer emitted — including dedicated-bind
    /// conflict rejection (issue #3266), which removes the whole entry rather
    /// than silently degrading to shared capture / CONNECT. `serde(skip)`: never
    /// operator-settable, never serialized.
    #[serde(skip)]
    pub local_ingress_listeners: Vec<ResolvedIngressListener>,
    /// Runtime-only back-projection of `MeshSlice.sidecar_ingress_declared`.
    /// This is deliberately separate from `local_ingress_listeners`: an
    /// explicit empty block, an all-unsupported block, or a carrier whose
    /// entries all fail re-validation still replaces the ordinary Sidecar
    /// inbound surface. The authenticated CONNECT boundary reads this marker
    /// so those cases deny rather than falling through to the transparent
    /// relay and dialing a port the operator removed. `serde(skip)`: never
    /// operator-settable, never serialized.
    ///
    /// Back-projected under `MeshTopology::Sidecar` ONLY, matching the inbound
    /// materializer this marker gates. `FERRUM_MESH_SIDECAR_ENFORCED` is
    /// topology-independent, so an Ambient/Waypoint proxy can be handed a slice
    /// whose applicable Sidecar declares `ingress[]` — and those topologies
    /// materialize no inbound routes at all, so honoring the marker there would
    /// deny every transparent-relay CONNECT instead of replacing a surface.
    #[serde(skip)]
    pub sidecar_ingress_declared: bool,
    /// Runtime-only back-projection of `MeshSlice.declared_ingress_http_ports`
    /// (F6 §6.2), set by mesh preparation. The count of DISTINCT HTTP-family
    /// `ingress[]` listener ports the workload DECLARED — which can EXCEED
    /// `local_ingress_listeners.len()` when an HTTP-family entry's
    /// `defaultEndpoint` is unroutable. `mesh_ingress_listener_groups` uses it as
    /// the ingress group's `declared_http_ports` so a partially materialized
    /// group stays AMBIGUOUS to an orig-dst-less request (fail closed) instead of
    /// the surviving sibling absorbing the skipped port's traffic. `serde(skip)`:
    /// never operator-settable, never serialized.
    #[serde(skip)]
    pub declared_ingress_http_ports: usize,
    /// Runtime-only: for each surviving HTTP `ingress[]` listener port, the
    /// local Service ports whose `targetPort` resolves to it (issue #7813). A
    /// peer sidecar names the Service port in its authority, so the router
    /// accepts these as the listener's authority port as well. Set by mesh
    /// preparation; `serde(skip)`: never operator-settable, never serialized.
    #[serde(skip)]
    pub local_ingress_authority_aliases: std::collections::BTreeMap<u16, Vec<u16>>,
    /// Runtime-only back-projection of local Sidecar stream-family inbound
    /// routes. The accept loop indexes these by captured original-destination
    /// app port before handing plaintext inbound streams to Hyper, so raw TCP
    /// protocols never need HTTP route parsing. `serde(skip)`: never
    /// operator-settable, never serialized.
    #[serde(skip)]
    pub local_inbound_tcp_routes: Vec<MeshInboundTcpRoute>,
    /// Runtime-only back-projection of the unambiguously resolved local
    /// service workload set's addresses, taken
    /// from `MeshSlice.local_inbound_workloads` (the un-narrowed local-inbound
    /// view) and canonicalized for comparison (IPv4-mapped IPv6 folded).
    ///
    /// Deliberately NOT `workloads`: that is the subscription-NAMESPACE view
    /// and contains unrelated pods. This set can include sibling replicas of
    /// the one resolved service, so the authenticated CONNECT boundary also
    /// requires the authority host to equal the accepted socket's actual local
    /// IP. Together those checks prove the peer reached the pod it named before
    /// the dial may be remapped onto a local `ingress[]` `defaultEndpoint`
    /// (issue #3260). Empty ⇒ no local identity resolved, and the remap is
    /// refused. `serde(skip)`: never operator-settable, never serialized.
    #[serde(skip)]
    pub local_workload_addresses: Vec<std::net::IpAddr>,
    /// Runtime-only dedicated Sidecar ingress bind ownership (issue #3266).
    ///
    /// Populated by ingress materialization for every conflict-checked
    /// dedicated `bind` that claimed a real OS listener. Gateway and stream
    /// listener managers consult this map for per-port bind-address overrides
    /// so ownership stays coordinated with those registries rather than a
    /// second ad-hoc port table. Cleared / rewritten atomically with each
    /// accepted slice apply (update and delete withdraw entries). `serde(skip)`.
    #[serde(skip)]
    pub sidecar_ingress_bind_overrides: std::collections::BTreeMap<u16, std::net::IpAddr>,
    /// Runtime-only allowlist of external UDP destinations this **EgressGateway**
    /// may relay datagram-over-mesh traffic to (issue #3263). Materialized by
    /// `materialize_egress_gateway_proxies` from `MESH_EXTERNAL` `ServiceEntry`
    /// ports whose protocol is `UDP`. Admission at CONNECT-authority time uses
    /// `crate::proxy::mesh_egress_udp_destination_dial_endpoint` (route-miss
    /// synthesis); `handle_hbone_udp_request` then re-checks the **effective**
    /// post-route-override destination via
    /// `crate::proxy::mesh_egress_udp_destination_allowed` before opening any
    /// socket — that guard matches **precomputed dial endpoints only**, so a
    /// route-override plugin cannot land on a STATIC hostname authority and
    /// DNS-bypass the operator-declared `endpoints[]` after the build-time
    /// lookup ran. The vector is bounded by
    /// [`crate::modes::mesh::MAX_EGRESS_UDP_DESTINATIONS`].
    ///
    /// **Fail closed by construction.** The vector is assigned UNCONDITIONALLY on
    /// every mesh apply — empty for every non-`EgressGateway` topology, when
    /// stream-family egress is disabled, and when the slice carries no admissible
    /// UDP ServiceEntry port — so an empty list denies every external UDP relay
    /// and a removed/edited ServiceEntry cannot leave a stale admission behind.
    ///
    /// `serde(skip)`: never operator-settable and never on the `config_json`
    /// wire. Widening this by hand would turn the gateway's authenticated mesh
    /// CONNECT terminator into an open UDP relay.
    #[serde(skip)]
    pub egress_udp_destinations: Vec<MeshEgressUdpDestination>,
    /// Runtime-only SOURCE-side routes that steer captured external UDP at a
    /// `Sidecar`/`Ambient` workload to the configured **EgressGateway** (issue
    /// #3263). Materialized by `materialize_mesh_external_udp_egress_upstreams`
    /// from `MESH_EXTERNAL` `ServiceEntry` UDP ports with `STATIC` endpoint IPs,
    /// and consumed by `RouterCache::build_route_table`, which folds each route
    /// into the same `mesh_udp_egress` `(destination IP, port)` index the
    /// in-mesh UDP datapath uses — so `mesh_udp_capture` needs no external
    /// special case.
    ///
    /// **Fail closed by construction**, exactly like
    /// [`Self::egress_udp_destinations`]: assigned UNCONDITIONALLY on every mesh
    /// apply and empty whenever the topology has no source-side UDP producer,
    /// `FERRUM_MESH_EGRESS_STREAM_ENABLED` / stream-family egress is disabled
    /// (the same all-or-nothing opt-in the gateway allowlist uses), the
    /// EgressGateway endpoint/identity is unset, or the entry declares no
    /// admissible `STATIC` endpoint. A withdrawn ServiceEntry therefore
    /// withdraws the route, and an empty list routes nothing.
    ///
    /// `serde(skip)`: never operator-settable and never on the `config_json`
    /// wire — an operator-supplied route here would name a dial destination the
    /// captured datapath trusts.
    #[serde(skip)]
    pub external_udp_egress_routes: Vec<MeshExternalUdpEgressRoute>,
    /// Runtime-only inventory of the NON-LOCAL destinations this proxy's
    /// authenticated inbound CONNECT terminator may relay to (issue #4150).
    ///
    /// The inbound HBONE/`:15006` terminator is only allowed to be the
    /// ztunnel-equivalent for destinations it actually terminates FOR. Three
    /// topologies legitimately terminate for a workload other than the pod the
    /// proxy runs in, and only those three populate this vector:
    ///
    /// * `Ambient` — the slice workload record(s) this proxy's own workload
    ///   identity (`FERRUM_MESH_WORKLOAD_SPIFFE_ID`) resolves to under the
    ///   shared LOCAL-workload predicate
    ///   (`crate::modes::mesh::slice::workload_is_local`): same SPIFFE, same
    ///   cluster, and a non-vacuous match against
    ///   `FERRUM_MESH_WORKLOAD_LABELS` when those are configured.
    ///   Remote-provenance records are excluded outright. Ambient is a
    ///   ztunnel-style proxy that runs OUTSIDE the workload pods' network
    ///   namespaces and terminates inbound for the pods the node-agent enrolls
    ///   (`docs/mesh.md` → "Enrolled Ambient destination pod UDP relay"), so
    ///   the accepted socket's local address alone cannot name every legitimate
    ///   destination. A blank/absent identity leaves this EMPTY — fail closed,
    ///   own-local-address only.
    ///
    ///   That predicate is NOT by itself a node bound, and must not be read as
    ///   one: two replicas of one Deployment share a service-account SPIFFE
    ///   id, a cluster, and their pod-template labels while running on
    ///   different nodes. The node bound is
    ///   [`Self::inbound_relay_node_local_registry`] (issue #4249) — when a
    ///   node-agent pod registry is configured, each entry is relayable only
    ///   while that registry currently enrols its destination pod AT THAT
    ///   EXACT ADDRESS, checked live on the guard path so pod churn cannot
    ///   leave a stale admission; a declared NAME is refused outright. The
    ///   predicate above then only decides which records supply the port
    ///   evidence. Identity/label matching is the sole bound ONLY when no
    ///   registry source is configured at all.
    /// * `Sidecar` — NOTHING (issue #4249). It runs inside the application
    ///   pod's own network namespace, so the accepted socket's local address is
    ///   already a pod-unique transport proof of every destination it may
    ///   relay to; a multi-destination inventory there could only ADD
    ///   same-identity siblings it has no registry to exclude. Its owned
    ///   workload view survives as [`Self::inbound_relay_own_address_ports`]
    ///   alone.
    /// * `NodeWaypoint` — the CP-authorized pods enrolled on THIS node, taken
    ///   from [`Self::node_waypoint_capture_destinations`].
    /// * `ServiceWaypoint` — the workloads that actually BACK one of the
    ///   services bound to THIS waypoint (issue #4251), and only when this
    ///   runtime's exact ServiceWaypoint identity has a matching binding
    ///   that claims service traffic (`waypoint_for=service` or `all`).
    ///   Binding evidence is `MeshSlice.service_waypoint_bound_services`
    ///   (the exact `(namespace, service)` refs from that binding); a
    ///   destination is admitted only when its attached Service identity is
    ///   one of those refs, the slice still carries that Service, and that
    ///   Service's `workloads[]` list authorizes the workload's SPIFFE.
    ///   Missing/old/empty evidence — including a missing Gateway during
    ///   rollout and `waypoint_for=workload` / `none` / blank / unknown —
    ///   yields an EMPTY inventory. The slice's namespace-visible `services`
    ///   view is NOT a binding.
    ///
    /// `Sidecar` / `Ambient` set
    /// [`Self::inbound_relay_admits_accepted_local_address`], because a
    /// non-loopback accepted local address is a transport fact no inventory is
    /// needed for. Only `Sidecar` sets
    /// [`Self::inbound_relay_admits_loopback_namespace`]: it shares the
    /// application pod's network namespace. `Ambient` is node-shared and runs
    /// outside that pod, so the same names would reach the host. `EastWestGateway`
    /// (SNI passthrough) and `EgressGateway` (external ServiceEntry destinations,
    /// admitted by their own allowlists) leave every relay privilege unset.
    ///
    /// **Fail closed by construction.** Assigned UNCONDITIONALLY on every mesh
    /// apply, so an empty vector admits no non-local destination and a withdrawn
    /// enrollment cannot leave a stale admission behind. `serde(skip)`: never
    /// operator-settable and never on the `config_json` wire — an
    /// operator-supplied entry here would name a workload this node would then
    /// relay into, bypassing that workload's own inbound policy.
    #[serde(skip)]
    pub inbound_relay_destinations: Vec<MeshInboundRelayDestination>,
    /// Runtime-only NodeWaypoint next hops for the `ServiceWaypoint` byte-stream
    /// (issue #7780) and datagram (issue #8087) relays.
    ///
    /// A NodeWaypoint-enrolled pod accepts only relay-marked traffic from its
    /// own node's NodeWaypoint, so a ServiceWaypoint that dialed it directly
    /// would be dropped by the node-agent's direct-pod guard. For a destination
    /// whose backing workload names a NodeWaypoint (`Workload.node_waypoint`),
    /// the relay instead opens an HBONE tunnel to that NodeWaypoint with its
    /// SVID pinned, as the ServiceWaypoint L7 dispatch does. Read only by
    /// [`Self::inbound_relay_node_waypoint_next_hop`], AFTER the ownership guard
    /// has admitted the destination; it never admits anything itself.
    ///
    /// Built from the same bound-Service backing workloads as
    /// [`Self::inbound_relay_destinations`], and only on a `ServiceWaypoint`
    /// whose backing set names at least one NodeWaypoint (empty otherwise, so
    /// every other relay keeps the direct dial with no extra work). Assigned
    /// UNCONDITIONALLY on every mesh apply. `serde(skip)` for the same reason as
    /// [`Self::inbound_relay_destinations`]: an operator-supplied entry would
    /// redirect a relay to an arbitrary HBONE peer.
    #[serde(skip)]
    pub inbound_relay_node_waypoint_hops: Vec<MeshInboundRelayNodeWaypointHop>,
    /// Runtime-only marker for inbound CONNECT terminators that may treat the
    /// accepted connection's own local address as a destination (`Sidecar` /
    /// `Ambient`), set on every mesh apply (issue #4150).
    ///
    /// When true, a **non-loopback** accepted local address is an admissible
    /// relay destination: the peer provably reached that address on this
    /// socket. The port is still bounded by the workload record(s) this
    /// terminator OWNS at that address (see
    /// [`Self::inbound_relay_own_address_ports`]), never by some other
    /// workload's ports — including a co-located pod that declares the same
    /// address. This is independent of
    /// [`Self::inbound_relay_admits_loopback_namespace`].
    /// False for waypoint and gateway topologies: their accepted local address
    /// is the waypoint/node/gateway itself, not a workload they terminate for.
    #[serde(skip)]
    pub inbound_relay_admits_accepted_local_address: bool,
    /// Runtime-only Sidecar own-network-namespace loopback shortcut, set on
    /// every mesh apply. Default false: fail closed until topology assignment.
    ///
    /// When true, `127.0.0.1`, `::1`, IPv4-mapped IPv6 loopback
    /// (`::ffff:127.0.0.1`), `localhost`, and names in `.localhost` are
    /// admissible on a port this pod's own workload record declares. Sidecar
    /// shares the application pod's network namespace, so those names reach the
    /// co-located workload. False for `Ambient`, `NodeWaypoint`,
    /// `ServiceWaypoint`, and both gateway topologies: they run outside the
    /// destination pod's network namespace, so the same names would reach the
    /// host/terminator namespace instead. Inventory entries cannot override
    /// this refusal, including a declared hostname that later resolves to
    /// loopback.
    #[serde(skip)]
    pub inbound_relay_admits_loopback_namespace: bool,
    /// Runtime-only port bound for the two OWN-address admission arms — the
    /// accepted connection's local address and the own-namespace loopback
    /// shortcut (issue #4249).
    ///
    /// AUTHORITATIVE and exhaustive once projected: an address absent from this
    /// field is not port-declared for those arms and they refuse it. Mesh apply
    /// normally builds it from the resolved owned-workload view. When no
    /// workload identity is configured, apply instead projects the declared
    /// workload view through the SAME ambiguity rule below; the hot guard never
    /// falls back to scanning either broader view.
    ///
    /// At most ONE entry per canonical address, which is the whole point.
    /// Several workload RECORDS can legitimately declare one address:
    /// `hostNetwork` pods all declare the node IP, and two replicas of one
    /// Deployment share a service-account SPIFFE id, a cluster and their
    /// pod-template labels, so the owned-workload filter that feeds this does
    /// not separate them either. Admitting the union of their declared ports
    /// would make a co-located pod's application port reachable through this
    /// terminator, so the projection is built address by address with an
    /// explicit ambiguity rule
    /// ([`own_address_port_bounds_from_workloads`]): several records carrying
    /// ONE non-empty pod UID are provably the same pod published under several
    /// Services and keep their port union, a single record is taken as it
    /// stands, and every other shape is ambiguous and contributes NOTHING for
    /// that address.
    ///
    /// On `Sidecar` this is the ONLY surviving projection of the owned
    /// workload view: [`Self::inbound_relay_destinations`] is empty there, so
    /// emptying it without keeping this would refuse every legitimate own-pod
    /// port.
    ///
    /// Empty for every topology that leaves
    /// [`Self::inbound_relay_admits_accepted_local_address`] false: they never
    /// consult it, because that marker gates both arms.
    ///
    /// It can only ever NARROW the port: both arms are reached solely for an
    /// address the accepted socket already proved is this terminator's own, so
    /// this never widens the admitted address set. Assigned UNCONDITIONALLY on
    /// every mesh apply. `serde(skip)` for the same reason as
    /// [`Self::inbound_relay_destinations`].
    #[serde(skip)]
    pub inbound_relay_own_address_ports: Vec<MeshOwnAddressPortBound>,
    /// Runtime-only set of the local application (container) ports that a
    /// materialized Sidecar HTTP-family inbound route serves (issue #6110),
    /// sorted and deduplicated.
    ///
    /// A bare authenticated byte-stream CONNECT on the Sidecar `:15006`
    /// listener whose authority names one of these ports is refused
    /// ([`InboundRelayDenial::HttpApplicationPort`]) instead of being relayed
    /// as opaque bytes: the port is served by an HTTP route, and relaying it
    /// would skip that route's plugin chain. Stream-family (TCP/opaque) ports
    /// keep the CONNECT relay. A container port that both an HTTP-family and a
    /// stream-family service port resolve to is in this set, because the HTTP
    /// route wins that port, so a raw-TCP CONNECT for the stream-family service
    /// (a Ferrum peer's raw-TCP egress included) is refused too. The remedy is
    /// distinct container ports for the two service ports.
    ///
    /// Populated ONLY by the default Sidecar service-port inbound
    /// materializer and assigned on every apply (empty on every other
    /// topology, and when a Sidecar `ingress[]` block is declared, whose
    /// CONNECT remap already refuses every HTTP-family listener port).
    /// `serde(skip)` for the same reason as
    /// [`Self::inbound_relay_destinations`].
    #[serde(skip)]
    pub sidecar_inbound_http_app_ports: Vec<u16>,
    /// Runtime-only: a bare byte-stream CONNECT on the inbound listener that
    /// MATCHES an HTTP-family route is refused (issue #6110) instead of being
    /// relayed to that route's backend as opaque bytes.
    ///
    /// [`Self::sidecar_inbound_http_app_ports`] covers the route MISS, where
    /// the relay is synthesized from the authority. This flag covers the route
    /// HIT: a CONNECT whose authority names a service host
    /// (`reviews.default.svc.cluster.local:9080`), a Sidecar `ingress[]` HTTP
    /// listener host, or an operator-defined HTTP proxy matches that route,
    /// and relaying it would run the route's plugin chain once, on the CONNECT,
    /// while every HTTP request written into the tunnel skipped it. The peer
    /// must send HTTP instead.
    ///
    /// Set ONLY by the Sidecar inbound materializer, for EVERY Sidecar
    /// (with or without a workload identity: the rule only refuses, and a
    /// Sidecar peer reaches an HTTP route as HTTP); assigned on every apply.
    /// Ambient and waypoint terminators never set it, so their matched-route
    /// CONNECT dispatch (which `mesh_route_dispatch` overrides ride) is
    /// unchanged.
    /// `serde(skip)` for the same reason as
    /// [`Self::inbound_relay_destinations`].
    #[serde(skip)]
    pub sidecar_inbound_refuses_matched_http_connect: bool,
    /// The authoritative node-local enrolled-pod registry bounding
    /// [`Self::inbound_relay_destinations`] (issue #4249).
    ///
    /// Set for `Ambient` — the one topology that carries a multi-destination
    /// inventory of pods it does not share a netns with — whenever a node-agent
    /// pod registry is configured for this serving cycle. When it is set it is
    /// AUTHORITATIVE: an inventory entry is relayable only while the node-agent
    /// currently enrols the destination pod at the entry's own IP, a
    /// declared-NAME entry is refused outright (the guard never resolves a
    /// name, and the address a dial would resolve it to is chosen after this
    /// decision), and a missing registry entry NEVER falls back to slice
    /// identity matching. The index is republished on the node-agent's own
    /// reconcile cadence, so a withdrawn pod leaves the admitted set within one
    /// poll interval rather than at the next mesh apply.
    ///
    /// Unset means no registry source is configured at all — an operator who
    /// cleared `FERRUM_MESH_NODE_WAYPOINT_POD_REGISTRY_DIR`. That is the only
    /// case #4249's acceptance contract leaves on the identity/locality bound.
    /// It is also the state for every other topology: `Sidecar` has no general
    /// inventory to bound, and the two waypoints take theirs from the CP.
    /// None of them consult it.
    ///
    /// A live handle rather than config content: `serde(skip)` like the two
    /// fields above, and compared by pointer identity so a republished
    /// generation is not mistaken for a config change.
    #[serde(skip)]
    pub inbound_relay_node_local_registry:
        crate::modes::mesh::enrolled_destinations::NodeLocalEnrolledDestinationsHandle,
    /// The ServiceWaypoint L7 surface materialized for this generation (issue
    /// #7500): one record per HTTP-family port of a Service bound to THIS
    /// waypoint that materialized a default L7 route and upstream. The router
    /// builds `ServiceWaypointL7TargetIndex` and the per-bound-Service route
    /// partitions from it once per generation.
    ///
    /// Derived only from explicit binding evidence
    /// (`MeshSlice.service_waypoint_bound_services` for this runtime's exact
    /// waypoint identity), never from the fail-open `services` view, and
    /// independent of [`Self::inbound_relay_destinations`]: a carried
    /// VirtualService route or split leg never adds a record. Assigned
    /// UNCONDITIONALLY on every mesh apply (empty outside a ServiceWaypoint),
    /// so an unbound Service leaves at once. `serde(skip)`: runtime-only,
    /// never operator-settable and never on the `config_json` wire.
    #[serde(skip)]
    pub service_waypoint_l7_bindings:
        Vec<crate::modes::mesh::service_waypoint_l7::ServiceWaypointL7Binding>,
    /// The ServiceWaypoint's full bound-Service inventory (reachable or not,
    /// with host variants) and the carried routes the control plane attached
    /// to each bound Service (issue #7500). Read with
    /// [`Self::service_waypoint_l7_bindings`] to build the per-bound-Service
    /// route partitions. Same assignment and `serde(skip)` rules.
    #[serde(skip)]
    pub service_waypoint_l7_inventory:
        crate::modes::mesh::service_waypoint_l7::ServiceWaypointL7Inventory,
    /// Runtime-only authoritative `(namespace, name)` Service ownership set
    /// captured by the control plane BEFORE `filter_mesh_config_to_request`
    /// narrows `mesh.services` to the subscriber's visible namespaces (issue
    /// #7501). Used solely by `service_waypoint_http_route_set` to prune
    /// unbound-Service hostnames from carried multi-host VirtualServices even
    /// when those unbound Services live outside the waypoint's visible
    /// namespaces. `serde(skip)`: never operator-settable and never on the
    /// `config_json` wire or `MeshSlice`.
    #[serde(skip)]
    pub service_waypoint_authoritative_service_identities:
        std::collections::BTreeSet<(String, String)>,
    /// Runtime-only: the stream routes this data plane opens no listener for,
    /// with the reason. Their proxies are already gone from this generation.
    /// Rebuilt on every preparation. `serde(skip)`.
    #[serde(skip)]
    pub stream_listener_refusals:
        Vec<crate::modes::mesh::stream_listener_scope::StreamListenerRefusal>,
    /// Runtime-only: the address the listener of a VirtualService L4 route
    /// binds, by port, where it differs from the configured stream bind
    /// address. Rebuilt on every preparation. `serde(skip)`.
    #[serde(skip)]
    pub virtual_service_l4_binds: std::collections::BTreeMap<u16, std::net::IpAddr>,
}

/// One destination the authenticated inbound CONNECT terminator may relay to,
/// with the application ports the owning workload record declares (issue
/// #4150).
///
/// An EMPTY `ports` mirrors the workload inventory's own rule: a record that
/// declares no ports does not constrain the port for its address.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct MeshInboundRelayDestination {
    /// The destination exactly as the owning workload record declares it.
    pub host: MeshInboundRelayHost,
    /// Declared application ports, sorted and deduplicated. Empty ⇒ the owning
    /// record declares none and does not constrain the port.
    pub ports: Vec<u16>,
    /// Which enrolled pod the node-local registry must currently vouch for
    /// before this entry may be relayed to (issue #4249). Ignored entirely
    /// when no registry is authoritative for this proxy
    /// ([`MeshConfig::inbound_relay_node_local_registry`]).
    pub enrollment: MeshRelayEnrollmentEvidence,
    /// Whether the raw workload records declaring this IP provide
    /// unambiguous same-pod evidence for a registry-bounded inventory.
    ///
    /// Cold-path projection: true for a lone record, or for several records
    /// that all carry one identical non-empty pod UID. False for every record
    /// at an address contested by different, mixed, or entirely absent pod
    /// UIDs. Ignored when no registry is authoritative; when one is, false
    /// refuses the address for every claimant before any port can be admitted.
    /// Declared names carry true because an authoritative registry already
    /// refuses them outright.
    pub registry_uncontested: bool,
}

/// One `ServiceWaypoint` relay destination record and the NodeWaypoint, if
/// any, that its backing workload names (issue #7780). See
/// [`MeshConfig::inbound_relay_node_waypoint_hops`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeshInboundRelayNodeWaypointHop {
    /// The destination exactly as the backing workload record declares it,
    /// matched like [`MeshInboundRelayDestination::host`].
    pub host: MeshInboundRelayHost,
    /// The NodeWaypoint that terminates for this workload, or `None` when the
    /// workload is not NodeWaypoint-enrolled and keeps the direct dial.
    pub node_waypoint: Option<NodeWaypointEndpoint>,
}

/// The owning workload record's own node-local enrollment evidence, carried
/// beside each relay destination so the guard can bind admission to the pod the
/// node-agent actually enrolls rather than to a SPIFFE identity, a cluster, or
/// a label set that every replica of a Deployment shares (issue #4249).
///
/// It is part of the inventory entry's IDENTITY, not a payload. Distinct
/// identity or pod-UID evidence keeps records separate, while two records with
/// the same identity and no pod UID can still collapse. The cold contested-
/// address projection therefore independently refuses every claimant while a
/// registry is authoritative unless all raw records prove one identical
/// non-empty pod UID (see [`inbound_relay_destinations_from_workloads`]).
///
/// Built once per mesh apply; the guard only compares it.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct MeshRelayEnrollmentEvidence {
    /// SPIFFE identity the owning record carries. Compared against the
    /// node-agent's attested identity for the enrolled pod when BOTH sides
    /// published one.
    pub identity: Option<String>,
    /// Kubernetes pod UID the owning record declares, when it declares one.
    /// Compared against the registry key, which is the strongest available
    /// binding to the exact enrolled pod.
    pub pod_uid: Option<String>,
}

/// A workload address in the termination inventory, in comparison form
/// (issue #4150).
///
/// `Workload.addresses` are normally pod IP literals, but the mesh data model
/// has always allowed a DECLARED NAME (a `ServiceEntry`/`WorkloadEntry` host, a
/// VM address, a functional fixture's DNS name) and the pre-#4150 guard matched
/// those by string. Both forms are kept so that behaviour survives, bounded to
/// the terminator's OWN inventory: a name is compared verbatim and is NEVER
/// resolved here, so nothing is admitted that this proxy's inventory does not
/// already name. Resolution stays where it belongs — after admission, on the
/// dial path — where [`MeshConfig::screen_inbound_relay_resolved_ips`] drops
/// loopback answers unless this terminator admits that namespace.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum MeshInboundRelayHost {
    /// Canonicalized IP literal (IPv4-mapped IPv6 folded to IPv4), so the two
    /// textual spellings of one address cannot diverge.
    Ip(std::net::IpAddr),
    /// ASCII-lowercased declared name, compared case-insensitively against the
    /// CONNECT authority host.
    Name(String),
}

/// Why the authenticated inbound CONNECT terminator refused a destination
/// (issue #4150). Carried into structured audit metadata so an operator can
/// tell "this node does not terminate for that address at all" apart from "it
/// does, but not on that port".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InboundRelayDenial {
    /// No mesh slice is applied, so this proxy terminates for nothing.
    NoSlice,
    /// The authority is empty, portless, or a name this terminator's own
    /// inventory does not declare. Anything else would have to be resolved,
    /// and whatever it resolved to could not be attributed to this terminator.
    UnresolvableHost,
    /// The address is not one this proxy terminates for. This is the
    /// open-relay refusal: a slice-declared workload belonging to some OTHER
    /// node lands here.
    AddressNotTerminated,
    /// The address IS one this proxy terminates for, but the owning workload
    /// record does not declare the requested port.
    PortNotDeclared,
    /// A byte-stream CONNECT names a port a materialized Sidecar HTTP-family
    /// inbound route serves (issue #6110). Relaying it as opaque bytes would
    /// skip that route's plugin chain, so the peer must send HTTP instead.
    HttpApplicationPort,
}

impl InboundRelayDenial {
    /// Stable, low-cardinality label for logs and transaction metadata.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NoSlice => "no_mesh_slice",
            Self::UnresolvableHost => "unresolvable_authority",
            Self::AddressNotTerminated => "address_not_terminated_here",
            Self::PortNotDeclared => "port_not_declared",
            Self::HttpApplicationPort => "http_application_port",
        }
    }
}

/// Collapse `workloads` into the compact host→declared-ports inventory the
/// inbound CONNECT terminator's guard reads (issue #4150).
///
/// Cold path, run once per mesh apply. Every declared address is carried: IP
/// literals canonicalized, anything else kept verbatim (ASCII-lowercased) as a
/// [`MeshInboundRelayHost::Name`] the guard matches without resolving. Blank
/// addresses are dropped — they would match an empty authority the caller has
/// already refused.
pub fn inbound_relay_destinations_from_workloads<'a>(
    workloads: impl IntoIterator<Item = &'a Workload>,
) -> Vec<MeshInboundRelayDestination> {
    let workloads: Vec<&Workload> = workloads.into_iter().collect();
    let contested_addresses = contested_inbound_relay_addresses(&workloads);
    let mut destinations: Vec<MeshInboundRelayDestination> = Vec::new();
    for workload in workloads {
        // The owning record's own node-local enrollment evidence (issue
        // #4249), computed once per record rather than per declared address.
        let enrollment = MeshRelayEnrollmentEvidence {
            identity: Some(workload.spiffe_id.as_str().to_string()),
            pod_uid: workload
                .pod_uid
                .as_deref()
                .map(str::trim)
                .filter(|uid| !uid.is_empty())
                .map(str::to_string),
        };
        for address in &workload.addresses {
            let host = match address.parse::<std::net::IpAddr>() {
                Ok(address) => MeshInboundRelayHost::Ip(address.to_canonical()),
                Err(_) => {
                    let name = address.trim();
                    if name.is_empty() {
                        continue;
                    }
                    MeshInboundRelayHost::Name(name.to_ascii_lowercase())
                }
            };
            let ports: Vec<u16> = workload.ports.iter().map(|port| port.port).collect();
            // Index lookup, not `iter_mut().find()`: the mutable borrow would
            // otherwise still be live in the insert arm.
            //
            // Keyed on the ENROLLMENT EVIDENCE as well as the host (issue
            // #4249). Several records can back ONE pod — several Services on
            // the same workload — and those agree on identity and pod UID, so
            // they still collapse into a single entry whose ports are their
            // union. Different evidence keeps entries separate, but absent pod
            // UIDs can make two records' keys identical. The independent
            // `registry_uncontested` projection below closes both shapes: while
            // a registry is authoritative, several raw records on one address
            // are all refused unless they prove one identical non-empty UID.
            // A lone UID-less WorkloadEntry / VM record remains admissible.
            let existing = destinations
                .iter()
                .position(|existing| existing.host == host && existing.enrollment == enrollment);
            let Some(index) = existing else {
                let registry_uncontested = match &host {
                    MeshInboundRelayHost::Ip(address) => !contested_addresses.contains(address),
                    MeshInboundRelayHost::Name(_) => true,
                };
                destinations.push(MeshInboundRelayDestination {
                    host,
                    ports,
                    enrollment: enrollment.clone(),
                    registry_uncontested,
                });
                continue;
            };
            // Same pod, another Service record: admit the UNION of their
            // declared ports, and let a record that declares none leave the
            // address unconstrained — exactly the rule a single record follows.
            let existing = &mut destinations[index];
            if existing.ports.is_empty() {
                continue;
            }
            if ports.is_empty() {
                existing.ports.clear();
                continue;
            }
            for port in ports {
                if !existing.ports.contains(&port) {
                    existing.ports.push(port);
                }
            }
        }
    }
    for destination in &mut destinations {
        destination.ports.sort_unstable();
    }
    destinations.sort();
    destinations
}

/// Project the `ServiceWaypoint` backing workloads into the NodeWaypoint
/// next-hop index the byte-stream and datagram relays read (issues #7780,
/// #8087).
///
/// Cold path, run once per mesh apply. Returns an empty index when no backing
/// workload names a NodeWaypoint, so a ServiceWaypoint that fronts no enrolled
/// pod keeps the direct dial with no per-CONNECT scan. Otherwise every
/// declared address of every backing workload is carried, enrolled or not, so
/// the lookup can see two records that disagree about one address and refuse
/// instead of picking one.
pub fn inbound_relay_node_waypoint_hops_from_workloads<'a>(
    workloads: impl IntoIterator<Item = &'a Workload>,
) -> Vec<MeshInboundRelayNodeWaypointHop> {
    let workloads: Vec<&Workload> = workloads.into_iter().collect();
    if !workloads
        .iter()
        .any(|workload| workload.node_waypoint.is_some())
    {
        return Vec::new();
    }
    let mut hops = Vec::new();
    for workload in workloads {
        for address in &workload.addresses {
            let host = match address.parse::<std::net::IpAddr>() {
                Ok(address) => MeshInboundRelayHost::Ip(address.to_canonical()),
                Err(_) => {
                    let name = address.trim();
                    if name.is_empty() {
                        continue;
                    }
                    MeshInboundRelayHost::Name(name.to_ascii_lowercase())
                }
            };
            hops.push(MeshInboundRelayNodeWaypointHop {
                host,
                node_waypoint: workload.node_waypoint.clone(),
            });
        }
    }
    hops
}

/// IPs whose raw workload records do not prove one unambiguous pod owner.
///
/// This is the registry-bounded inventory counterpart of
/// [`own_address_port_bounds_from_workloads`]'s ambiguity rule. It stays
/// separate from destination dedup because collapsing records first would hide
/// two records with the same identity and no pod UID. A duplicate spelling of
/// one address inside one record still counts once.
fn contested_inbound_relay_addresses(
    workloads: &[&Workload],
) -> std::collections::BTreeSet<std::net::IpAddr> {
    let mut by_address: std::collections::BTreeMap<std::net::IpAddr, Vec<Option<&str>>> =
        std::collections::BTreeMap::new();
    for workload in workloads {
        let pod_uid = workload
            .pod_uid
            .as_deref()
            .map(str::trim)
            .filter(|uid| !uid.is_empty());
        let mut seen: Vec<std::net::IpAddr> = Vec::new();
        for address in &workload.addresses {
            let Ok(address) = address.parse::<std::net::IpAddr>() else {
                continue;
            };
            let address = address.to_canonical();
            if seen.contains(&address) {
                continue;
            }
            seen.push(address);
            by_address.entry(address).or_default().push(pod_uid);
        }
    }

    by_address
        .into_iter()
        .filter_map(|(address, pod_uids)| {
            if pod_uids.len() < 2 {
                return None;
            }
            // Only ABSENT pod-UID evidence is ambiguous here. This is the
            // registry-bounded arm, and `terminates_for` already compares each
            // entry's pod UID against the enrolled pod's, so several records
            // that all carry a non-empty UID are separated correctly: the
            // enrolled one matches and every other one is refused. Treating
            // merely-DIFFERENT UIDs as contested would refuse the enrolled pod
            // too, and `hostNetwork` pods legitimately share the node IP with
            // distinct UIDs — that is an availability loss with no security
            // gain. A record with NO pod UID is the real hazard: the
            // comparison is skipped for it, so it would ride the address on
            // identity alone and widen the admitted port set (issue #4249).
            //
            // This is deliberately WEAKER than
            // `own_address_port_bounds_from_workloads`, which demands one
            // proven pod because that arm has no registry to disambiguate with.
            pod_uids.iter().any(Option::is_none).then_some(address)
        })
        .collect()
}

/// The application ports the one workload record set this terminator can PROVE
/// owns `address` declares (issue #4249).
///
/// Built cold, once per mesh apply, into
/// [`MeshConfig::inbound_relay_own_address_ports`]; the guard only compares.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct MeshOwnAddressPortBound {
    /// Canonicalized address (IPv4-mapped IPv6 folded to IPv4). Unique across
    /// the projection — an address several pods declare is either resolved to
    /// exactly one owning pod or omitted entirely.
    pub address: std::net::IpAddr,
    /// Declared application ports, sorted and deduplicated. Empty ⇒ the owning
    /// record(s) declare none and do not constrain the port, mirroring
    /// [`MeshInboundRelayDestination::ports`].
    pub ports: Vec<u16>,
}

/// Project `workloads` into the per-address port bound the two own-address
/// admission arms read (issue #4249), failing closed on any address whose
/// owning pod is ambiguous.
///
/// Cold path, run once per mesh apply. Declared NAMES are dropped outright:
/// the guard never resolves one, so a name can never stand in for the accepted
/// socket's literal local address.
///
/// The ambiguity rule is evaluated per canonical address over the RAW records
/// that declare it — collapsing them first is what would hide the ambiguity:
///
/// * exactly one record ⇒ taken as it stands, pod UID or not. That is the
///   ordinary non-`hostNetwork` Sidecar / Ambient pod, and also the
///   `WorkloadEntry` / VM record that has no pod identity to publish.
/// * several records all carrying the SAME non-empty pod UID ⇒ provably one
///   pod published under several Services. Their declared ports are unioned,
///   and a record declaring none leaves the address unconstrained exactly as a
///   single such record would. This is the same same-pod proof
///   `crate::modes::mesh::slice`'s `matched_workloads_are_same_pod` applies,
///   restated here because the question is per ADDRESS, not per matched set:
///   one ambiguous address must not withdraw an unrelated unambiguous one.
/// * anything else — two different non-empty UIDs, a mix of present and
///   missing UIDs, or several records none of which carries one ⇒ AMBIGUOUS.
///   The address contributes NOTHING, so both arms refuse it rather than admit
///   the union of two pods' ports. `hostNetwork` replicas of one Deployment
///   are exactly this shape: same SPIFFE, same cluster, same labels, same node
///   IP, different pods.
pub fn own_address_port_bounds_from_workloads<'a>(
    workloads: impl IntoIterator<Item = &'a Workload>,
) -> Vec<MeshOwnAddressPortBound> {
    /// One RAW workload record contributing to a single address's port bound.
    /// Kept unmerged until the ambiguity rule has been evaluated.
    #[derive(Clone, Copy)]
    struct OwnAddressRecord<'w> {
        /// Declared pod UID, normalized to `None` when absent or blank.
        pod_uid: Option<&'w str>,
        /// Ports this record declares. Empty ⇒ it does not constrain the port.
        ports: &'w [WorkloadPort],
    }

    let mut by_address: std::collections::BTreeMap<std::net::IpAddr, Vec<OwnAddressRecord<'a>>> =
        std::collections::BTreeMap::new();
    for workload in workloads {
        let pod_uid = workload
            .pod_uid
            .as_deref()
            .map(str::trim)
            .filter(|uid| !uid.is_empty());
        // One record that spells the same address twice is still ONE record;
        // counting it twice would manufacture ambiguity where there is none.
        let mut seen: Vec<std::net::IpAddr> = Vec::new();
        for address in &workload.addresses {
            let Ok(parsed) = address.parse::<std::net::IpAddr>() else {
                continue;
            };
            let parsed = parsed.to_canonical();
            if seen.contains(&parsed) {
                continue;
            }
            seen.push(parsed);
            let record = OwnAddressRecord {
                pod_uid,
                ports: workload.ports.as_slice(),
            };
            by_address.entry(parsed).or_default().push(record);
        }
    }

    let mut bounds: Vec<MeshOwnAddressPortBound> = Vec::new();
    for (address, records) in by_address {
        let Some(first) = records.first().copied() else {
            continue;
        };
        // More than one record on one address is admissible only when every
        // record proves it is the same pod with the same non-empty UID.
        let proven_same_pod = match first.pod_uid {
            Some(uid) => records.iter().all(|record| record.pod_uid == Some(uid)),
            None => false,
        };
        if records.len() > 1 && !proven_same_pod {
            continue;
        }
        let mut ports: Vec<u16> = Vec::new();
        let mut unconstrained = false;
        for record in &records {
            if record.ports.is_empty() {
                unconstrained = true;
                break;
            }
            for declared in record.ports {
                if !ports.contains(&declared.port) {
                    ports.push(declared.port);
                }
            }
        }
        if unconstrained {
            ports.clear();
        }
        ports.sort_unstable();
        bounds.push(MeshOwnAddressPortBound { address, ports });
    }
    // `BTreeMap` iteration already yields ascending addresses, so the
    // projection is sorted by construction.
    bounds
}

/// Canonical comparison form for a mesh host: IP literals fold IPv4-mapped
/// IPv6 to their IPv4 form, everything else is ASCII-lowercased. Used for
/// validated loopback endpoint comparisons.
pub fn canonical_mesh_host(host: &str) -> String {
    match host.parse::<std::net::IpAddr>() {
        Ok(ip) => ip.to_canonical().to_string(),
        Err(_) => host.to_ascii_lowercase(),
    }
}

/// Outcome of resolving an authenticated inbound CONNECT `:authority` against
/// this workload's declared Sidecar `ingress[]` listeners (issue #3260).
///
/// The identity-protected Sidecar inbound path is a fresh mesh-mTLS HTTP/2
/// CONNECT to `:15006`, NOT a REDIRECT-captured plaintext stream, so it never
/// reaches `local_inbound_tcp_routes`. Without this resolution an authenticated
/// CONNECT for a declared ingress listener (`pod-ip:16379`) would be relayed
/// straight back to `pod-ip:16379` — the declared listener port — instead of the
/// `defaultEndpoint` the operator pointed it at (`127.0.0.1:6379`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SidecarIngressConnectRelay {
    /// This workload has no declared Sidecar ingress block. The ordinary
    /// transparent-relay open-relay guard decides this CONNECT unchanged; this
    /// resolution must never widen ordinary HBONE/Ambient relay destinations.
    NotDeclared,
    /// A Sidecar ingress block is declared, but the authority does not resolve
    /// to exactly one valid, owner-stamped, stream-family loopback mapping for
    /// this accepted local address. Fail closed: the caller must refuse the
    /// CONNECT rather than fall back to dialing the authority, including for a
    /// port absent from an explicit-empty/all-invalid replacement surface.
    Deny,
    /// The authority resolves to an owned stream-family listener, but its
    /// loopback `defaultEndpoint` port is also an HTTP-family listener's
    /// endpoint (issue #6110). The HTTP route wins a shared port, so the caller
    /// refuses the CONNECT as [`InboundRelayDenial::HttpApplicationPort`]
    /// instead of relaying opaque bytes past that route's plugin chain.
    HttpApplicationPort,
    /// Relay to the listener's validated loopback `defaultEndpoint`, while
    /// AuthorizationPolicy evaluation stays keyed to `listener_port`.
    Relay {
        /// The DECLARED listener port the peer addressed. Authorization
        /// (`mesh_authz` `destination.port`) is evaluated on this, never on
        /// `endpoint_port` — a listener-scoped DENY must still fire.
        listener_port: u16,
        /// Validated loopback backend host.
        endpoint_host: String,
        /// Validated `defaultEndpoint` backend port.
        endpoint_port: u16,
    },
}

/// Whether a concrete resolved address is in the loopback namespace the
/// ordinary inbound HBONE relay must not dial unless the terminator shares
/// the destination pod's network namespace.
///
/// Canonicalization covers `127.0.0.0/8`, `::1`, and IPv4-mapped IPv6
/// loopback (`::ffff:127.0.0.1`). Rust treats the mapped form as IPv6, so a
/// raw `IpAddr::is_loopback()` is false; folding first matches the later
/// dial of `127.0.0.1`. Ordinary mapped non-loopback (`::ffff:10.1.2.3`)
/// stays non-loopback.
pub fn inbound_relay_resolved_ip_is_loopback_namespace(ip: std::net::IpAddr) -> bool {
    ip.to_canonical().is_loopback()
}

/// Whether `host` is in the reserved DNS `localhost` namespace or is a loopback
/// IP literal, including IPv4-mapped IPv6 loopback (`::ffff:127.0.0.1`).
/// Case-insensitive; a trailing root dot is ignored. Allocation-free and never
/// resolves DNS.
///
/// Mapped addresses are classified after `IpAddr::to_canonical()`: Rust treats
/// `::ffff:127.0.0.1` as IPv6, so a raw `IpAddr::is_loopback()` is false, but
/// the later relay arms canonicalize it to `127.0.0.1`. Folding first keeps
/// that form in the loopback-namespace arm and out of accepted-local-address
/// and inventory matching. Ordinary mapped non-loopback (`::ffff:10.1.2.3`)
/// stays non-loopback so canonical equivalence is preserved there.
pub(crate) fn inbound_relay_host_is_loopback_namespace(host: &str) -> bool {
    let host = host.strip_suffix('.').unwrap_or(host);
    const LOCALHOST_SUFFIX: &str = ".localhost";
    if host.eq_ignore_ascii_case("localhost")
        || (host.len() > LOCALHOST_SUFFIX.len()
            && host
                .get(host.len() - LOCALHOST_SUFFIX.len()..)
                .is_some_and(|suffix| suffix.eq_ignore_ascii_case(LOCALHOST_SUFFIX)))
    {
        return true;
    }
    host.parse::<std::net::IpAddr>()
        .is_ok_and(inbound_relay_resolved_ip_is_loopback_namespace)
}

impl MeshConfig {
    /// Whether an authenticated inbound CONNECT to `host:port` may be
    /// transparently relayed by THIS terminator (issue #4150), and why not when
    /// it may not.
    ///
    /// The rule is ownership, not mesh membership: a destination is admissible
    /// only when this proxy is the thing that terminates for it. Being declared
    /// somewhere in the slice is NOT enough — relaying to another node's
    /// workload would dial that pod in plaintext from this pod's IP, skipping
    /// the destination's own `AuthorizationPolicy` set entirely.
    ///
    /// Admissible sources, in order:
    ///
    /// 1. **The accepted connection's own non-loopback local address**
    ///    (`Sidecar` / `Ambient`, gated on
    ///    [`Self::inbound_relay_admits_accepted_local_address`]). The peer
    ///    provably reached this terminator at the address it named — a
    ///    transport fact the peer cannot choose. The port is still bounded by
    ///    the record(s) this terminator OWNS at that address
    ///    ([`Self::inbound_relay_own_address_ports`]), never by a co-located
    ///    pod that happens to declare the same address; an address whose
    ///    owning pod that projection cannot resolve unambiguously is refused
    ///    outright.
    /// 2. **Loopback** (`127.0.0.1` / `::1` / IPv4-mapped IPv6 loopback /
    ///    the DNS `localhost` namespace) as an own-network-namespace shortcut,
    ///    gated on [`Self::inbound_relay_admits_loopback_namespace`]
    ///    (`Sidecar` only) and only on a port this pod's owned workload record
    ///    declares. `Ambient` is node-shared and runs outside the destination
    ///    pod's network namespace, so the same names would reach the
    ///    Ambient/host namespace rather than that pod — even when the accepted
    ///    socket's local address is a non-loopback pod IP, and even when
    ///    loopback appears in [`Self::inbound_relay_destinations`].
    ///    `NodeWaypoint` / `ServiceWaypoint` / the gateway topologies are
    ///    refused for the same namespace reason.
    /// 3. **[`Self::inbound_relay_destinations`]** — the deliberate, narrow
    ///    multi-destination allowance for the topologies that are MEANT to
    ///    terminate for a workload other than the pod the proxy runs in
    ///    (`Ambient` LOCAL workload records, additionally bounded to the pods
    ///    this node's agent currently enrols whenever a registry is
    ///    configured; `NodeWaypoint` enrolled pods; `ServiceWaypoint`
    ///    workloads backing its bound services). EMPTY on `Sidecar`, which
    ///    shares its pod's netns and needs only arms 1 and 2.
    ///    An entry is matched by IP when the authority is an IP literal and by
    ///    verbatim (case-insensitive) name when it is not; a name is never
    ///    resolved here, so this cannot reach anything the inventory does not
    ///    itself declare. Loopback/DNS-localhost authorities never fall through
    ///    to this inventory. A non-reserved declared hostname may still resolve
    ///    to loopback later; [`Self::screen_inbound_relay_resolved_ips`] enforces
    ///    the same namespace boundary on concrete DNS answers before dial.
    ///
    /// Everything else fails closed, including a slice-declared workload owned
    /// by a different node. Hot path: no allocation, no lock, and no scan of
    /// the workload inventory except to bound the port of an address the
    /// socket already proved is ours.
    pub fn inbound_relay_destination_decision(
        &self,
        host: &str,
        port: u16,
        terminator_local_ip: Option<std::net::IpAddr>,
    ) -> Result<(), InboundRelayDenial> {
        if host.is_empty() || port == 0 {
            return Err(InboundRelayDenial::UnresolvableHost);
        }
        // Sidecar and Ambient may treat a non-loopback accepted local address
        // as a relay destination; on waypoint/gateway topologies the local
        // address is the terminator itself, not a workload it terminates for.
        let own_address = terminator_local_ip
            .filter(|_| self.inbound_relay_admits_accepted_local_address)
            .map(|ip| ip.to_canonical());

        // `IpAddr::from_str` rejects brackets, so unwrap a `[...]` wrapper
        // before parsing. RFC 3986 section 3.2.2 brackets IPv6 and only IPv6:
        // a bracketed IPv4 literal (`[10.1.2.3]`) is not a resolvable host.
        // Unbracketed IPv6 MUST still parse — the CONNECT boundary
        // (`hbone_relay_authority_host_for_mesh`) already strips brackets, and
        // this function's `host` argument is that already-split host, not a
        // Host-header routing key.
        let (candidate, bracketed) = match host.strip_prefix('[').and_then(|h| h.strip_suffix(']'))
        {
            Some(inner) => (inner, true),
            None => (host, false),
        };
        let parsed = candidate.parse::<std::net::IpAddr>().ok();
        if bracketed && !parsed.is_some_and(|ip| ip.is_ipv6()) {
            return Err(InboundRelayDenial::UnresolvableHost);
        }

        if inbound_relay_host_is_loopback_namespace(candidate) {
            // Sidecar alone shares the application pod's network namespace, so
            // only there is the own-address port bound the operative gate.
            // Ambient, waypoints, and gateways dial from a different netns, so
            // loopback — including IPv4-mapped `::ffff:127.0.0.1`, which
            // canonicalizes to `127.0.0.1` — would hit the terminator/host.
            // That refusal is CATEGORICAL: no declared port could admit
            // loopback there, so the port bound must not preempt it. Letting it
            // run first would report `PortNotDeclared`, which reads as "declare
            // the port and this works" and is false for those topologies. The
            // issue #4249 ambiguity signal stays observable where it is
            // actionable — the Sidecar arm below and the non-loopback
            // own-address arm, which is where a shared address is disambiguated.
            if self.inbound_relay_admits_loopback_namespace
                && let Some(own_address) = own_address
            {
                return if self.workload_declares_address_port(own_address, port) {
                    Ok(())
                } else {
                    Err(InboundRelayDenial::PortNotDeclared)
                };
            }
            return Err(InboundRelayDenial::AddressNotTerminated);
        }

        // Canonicalize so `::ffff:10.1.2.3` and `10.1.2.3`, and the several
        // textual spellings of one IPv6 address, resolve to the same decision
        // instead of one form being admitted and the other refused.
        let address = parsed.map(|address| address.to_canonical());

        if let Some(address) = address
            && own_address == Some(address)
        {
            return if self.workload_declares_address_port(address, port) {
                Ok(())
            } else {
                Err(InboundRelayDenial::PortNotDeclared)
            };
        }

        self.inbound_relay_inventory_decision(candidate, address, port)
    }

    /// [`Self::inbound_relay_destination_decision`] for a BYTE-STREAM relay
    /// (issue #6110): the same ownership guard, then a refusal for a port a
    /// materialized Sidecar HTTP-family inbound route serves
    /// ([`Self::sidecar_inbound_http_app_ports`]).
    ///
    /// A bare authenticated CONNECT on the Sidecar `:15006` listener is the
    /// raw-TCP egress lane. An HTTP application port is reached by plain HTTP
    /// over the same mTLS listener, where the route's plugin chain runs, so a
    /// CONNECT that would relay it as opaque bytes is refused instead. The
    /// ownership guard runs first so a destination this terminator does not
    /// own keeps its existing denial reason. The set is empty on every
    /// topology but Sidecar, so Ambient and waypoint HBONE relays are
    /// unchanged. The datagram relay does not call this: `connect-udp` never
    /// reaches an HTTP route.
    ///
    /// Hot path: one binary search over a short sorted slice, no allocation.
    pub fn inbound_stream_relay_destination_decision(
        &self,
        host: &str,
        port: u16,
        terminator_local_ip: Option<std::net::IpAddr>,
    ) -> Result<(), InboundRelayDenial> {
        self.inbound_relay_destination_decision(host, port, terminator_local_ip)?;
        if self
            .sidecar_inbound_http_app_ports
            .binary_search(&port)
            .is_ok()
        {
            return Err(InboundRelayDenial::HttpApplicationPort);
        }
        Ok(())
    }

    /// The NodeWaypoint a `ServiceWaypoint` relay must tunnel through to reach
    /// `host` (issue #7780 for byte streams, #8087 for datagrams), or `None` to
    /// dial it directly.
    ///
    /// Consulted only AFTER the relay's own ownership guard
    /// ([`Self::inbound_stream_relay_destination_decision`], or
    /// [`Self::inbound_relay_destination_decision`] for `connect-udp`) admitted
    /// the destination: this never admits anything, it only picks the transport.
    /// The admission fence asks again for every live relay and revokes one whose
    /// answer changed (issue #8086).
    ///
    /// A NodeWaypoint-enrolled pod drops every connection that does
    /// not arrive through its own NodeWaypoint, so the relay opens HBONE to
    /// that NodeWaypoint (its SVID pinned) with `host:port` as the CONNECT
    /// authority, exactly as the ServiceWaypoint L7 dispatch reaches the same
    /// pod.
    ///
    /// Enrollment is pod-wide (the node-agent's direct-pod guard covers every
    /// port of an enrolled pod), so the decision is per ADDRESS, whatever port
    /// each record declares: the ownership guard has already admitted `port`.
    /// Every record naming `host` must agree: all direct, or all naming one
    /// identical NodeWaypoint. Anything else (one record enrolled and another
    /// not, or two NodeWaypoints) cannot be attributed to one path and is
    /// refused as [`InboundRelayDenial::AddressNotTerminated`] rather than
    /// guessed. Hot path: empty index (every topology but a
    /// ServiceWaypoint fronting enrolled pods) returns at once; otherwise a
    /// comparison-only scan with no allocation.
    pub fn inbound_relay_node_waypoint_next_hop(
        &self,
        host: &str,
    ) -> Result<Option<&NodeWaypointEndpoint>, InboundRelayDenial> {
        if self.inbound_relay_node_waypoint_hops.is_empty() {
            return Ok(None);
        }
        let candidate = host
            .strip_prefix('[')
            .and_then(|inner| inner.strip_suffix(']'))
            .unwrap_or(host);
        let address = candidate
            .parse::<std::net::IpAddr>()
            .ok()
            .map(|address| address.to_canonical());
        let mut any_direct = false;
        let mut next_hop: Option<&NodeWaypointEndpoint> = None;
        for hop in &self.inbound_relay_node_waypoint_hops {
            let host_matches = match &hop.host {
                MeshInboundRelayHost::Ip(declared) => address == Some(*declared),
                MeshInboundRelayHost::Name(declared) => {
                    address.is_none() && declared.eq_ignore_ascii_case(candidate)
                }
            };
            if !host_matches {
                continue;
            }
            match &hop.node_waypoint {
                None => any_direct = true,
                Some(endpoint) => match next_hop {
                    Some(existing) if existing != endpoint => {
                        return Err(InboundRelayDenial::AddressNotTerminated);
                    }
                    _ => next_hop = Some(endpoint),
                },
            }
        }
        if any_direct && next_hop.is_some() {
            return Err(InboundRelayDenial::AddressNotTerminated);
        }
        Ok(next_hop)
    }

    /// Screen DNS answers for the ordinary inbound HBONE relay before any
    /// TCP or UDP socket opens.
    ///
    /// The authority-level guard matches declared names without resolving
    /// them. A `WorkloadEntry` hostname (or a rebinding DNS answer) can
    /// still resolve to loopback after admission. When
    /// [`Self::inbound_relay_admits_loopback_namespace`] is false, every
    /// loopback answer is dropped using
    /// [`inbound_relay_resolved_ip_is_loopback_namespace`]. Mixed answers
    /// keep only the non-loopback addresses, in the iterator's order. An
    /// empty remainder fails closed as [`InboundRelayDenial::AddressNotTerminated`].
    ///
    /// Sidecar (the flag true) returns `Ok(None)` without walking the
    /// answers: the terminator shares the pod namespace, so a resolved
    /// loopback on a declared application port is legitimate. Callers must
    /// still skip this screen for Sidecar `ingress[]` remaps and for the
    /// separately authorized EgressGateway external-UDP path.
    ///
    /// `Ok(None)` means dial the original answer set. `Ok(Some(ips))` means
    /// dial only `ips`. Sidecar (flag true) and an all-safe answer set allocate
    /// nothing; a `Vec` is built only when mixed answers must be filtered.
    pub fn screen_inbound_relay_resolved_ips<I>(
        &self,
        ips: I,
    ) -> Result<Option<Vec<std::net::IpAddr>>, InboundRelayDenial>
    where
        I: IntoIterator<Item = std::net::IpAddr>,
        I::IntoIter: Clone,
    {
        if self.inbound_relay_admits_loopback_namespace {
            return Ok(None);
        }
        let ips = ips.into_iter();
        let mut any_safe = false;
        let mut any_loopback = false;
        for ip in ips.clone() {
            if inbound_relay_resolved_ip_is_loopback_namespace(ip) {
                any_loopback = true;
            } else {
                any_safe = true;
            }
            if any_safe && any_loopback {
                break;
            }
        }
        if !any_safe {
            return Err(InboundRelayDenial::AddressNotTerminated);
        }
        if !any_loopback {
            return Ok(None);
        }
        Ok(Some(
            ips.filter(|ip| !inbound_relay_resolved_ip_is_loopback_namespace(*ip))
                .collect(),
        ))
    }

    /// Match `host` (already bracket-stripped; `address` is its canonical IP
    /// form when it is an IP literal) against this terminator's own
    /// [`Self::inbound_relay_destinations`] inventory (issue #4150).
    ///
    /// An IP authority matches only `Ip` entries and a name authority matches
    /// only `Name` entries: the inventory is never resolved, so a declared name
    /// can never stand in for an address or vice versa. Hot path — comparison
    /// only, no allocation.
    ///
    /// Issue #4249: when a node-local enrolled-pod registry is authoritative
    /// ([`Self::inbound_relay_node_local_registry`]) an entry is considered
    /// only while the node-agent currently enrols its destination pod at the
    /// entry's own IP; a declared-NAME entry is never considered at all. That
    /// check runs BEFORE the entry can mark the host as terminated here, so an
    /// off-node or unenrolled record — including a sibling replica sharing
    /// this proxy's SPIFFE, cluster, and labels — refuses as
    /// `AddressNotTerminated` (and a name as `UnresolvableHost`) rather than
    /// `PortNotDeclared`.
    fn inbound_relay_inventory_decision(
        &self,
        host: &str,
        address: Option<std::net::IpAddr>,
        port: u16,
    ) -> Result<(), InboundRelayDenial> {
        // Load the live registry generation and resolve this authority's owner
        // once for the whole decision. Every matching IP inventory entry names
        // this same canonical address, so loading or looking it up again inside
        // the loop would add work without changing the evidence.
        let registry_snapshot = self.inbound_relay_node_local_registry.snapshot();
        let registry_authoritative = registry_snapshot.is_some();
        let enrolled_owner = registry_snapshot
            .as_ref()
            .and_then(|snapshot| address.and_then(|address| snapshot.owner_for(address)));
        let mut terminates_for_host = false;
        for destination in &self.inbound_relay_destinations {
            let matches = match &destination.host {
                MeshInboundRelayHost::Ip(declared) => address == Some(*declared),
                MeshInboundRelayHost::Name(declared) => {
                    address.is_none() && declared.eq_ignore_ascii_case(host)
                }
            };
            if !matches {
                continue;
            }
            if !self.destination_is_node_local_enrolled(
                destination,
                registry_authoritative,
                enrolled_owner,
            ) {
                continue;
            }
            terminates_for_host = true;
            if destination.ports.is_empty() || destination.ports.contains(&port) {
                return Ok(());
            }
        }
        if terminates_for_host {
            Err(InboundRelayDenial::PortNotDeclared)
        } else if address.is_some() {
            Err(InboundRelayDenial::AddressNotTerminated)
        } else {
            // A name nothing in this terminator's inventory declares. Admitting
            // it would mean resolving it, and whatever it resolved to could not
            // be attributed to this terminator.
            Err(InboundRelayDenial::UnresolvableHost)
        }
    }

    /// Whether the node-local enrolled-pod registry currently vouches for
    /// `destination` (issue #4249).
    ///
    /// `true` unconditionally when no registry is authoritative for this proxy
    /// — the no-registry-configured fallback, and every topology whose
    /// inventory is not registry-derived (`Sidecar` carries none at all;
    /// `NodeWaypoint`'s enrolled-pod list already comes from the CP;
    /// `ServiceWaypoint`'s comes from its bound Services).
    ///
    /// Otherwise the destination must be an IP the node-agent enrols HERE,
    /// bound to the enrolled pod's own identity and UID where both sides
    /// publish them, and a destination this terminator can only NAME is refused
    /// outright. Hot path: one `ArcSwap` snapshot load and a hash lookup, no
    /// allocation and no filesystem access — the per-CONNECT registry scan
    /// `hbone_proxy` performs on the DIAL path is explicitly not acceptable
    /// here.
    fn destination_is_node_local_enrolled(
        &self,
        destination: &MeshInboundRelayDestination,
        registry_authoritative: bool,
        enrolled_owner: Option<
            crate::modes::mesh::enrolled_destinations::NodeLocalEnrolledDestinationOwner<'_>,
        >,
    ) -> bool {
        if !registry_authoritative {
            return true;
        }
        // Several raw records on one address are refused for EVERY claimant
        // unless they all proved one identical non-empty pod UID at mesh apply.
        // This runs before port admission, so a UID-less sibling cannot lend a
        // port to an enrolled pod even though identity-only registry comparison
        // would otherwise admit it.
        if !destination.registry_uncontested {
            return false;
        }
        // `None` covers both an unenrolled IP and a DECLARED NAME. Names are
        // refused outright while the registry is authoritative: the guard
        // never resolves one, and the eventual DNS answer is selected after
        // this decision.
        let Some(enrolled_owner) = enrolled_owner else {
            return false;
        };
        enrolled_owner.terminates_for(
            destination.enrollment.identity.as_deref(),
            destination.enrollment.pod_uid.as_deref(),
        )
    }

    /// Whether the record set this terminator can PROVE it owns at `address`
    /// declares `port`.
    ///
    /// Only ever consulted for an address ALREADY proven to be this
    /// terminator's own (the accepted connection's local address, and the
    /// loopback shortcut that stands in for it), so it can never widen the
    /// admitted address set — it only bounds the port. Address comparison is
    /// canonicalized on both sides, so a record spelled `::ffff:10.1.2.3` still
    /// bounds `10.1.2.3`.
    ///
    /// Issue #4249: reads ONLY the authoritative per-address projection
    /// ([`Self::inbound_relay_own_address_ports`]), which carries at most one
    /// entry per address and omits every address whose owning pod is
    /// ambiguous, so an `any` over it can never union two pods' ports. There
    /// is no fallback: neither a scan of the whole declared workload view — it
    /// admitted the UNION of every record declaring the address, and several
    /// pods legitimately share one (`hostNetwork` pods all declare the node
    /// IP) — nor a per-address relaxation when no ownership evidence resolved.
    /// An absent address is simply not declared here, and both arms refuse it.
    ///
    /// Hot path: comparison only, no allocation, no lock, no I/O.
    fn workload_declares_address_port(&self, address: std::net::IpAddr, port: u16) -> bool {
        self.inbound_relay_own_address_ports.iter().any(|bound| {
            bound.address == address && (bound.ports.is_empty() || bound.ports.contains(&port))
        })
    }

    /// Whether `host` belongs to the unambiguously resolved local service's
    /// workload set (see [`Self::local_workload_addresses`]). This membership
    /// check is not pod-unique; callers that need the exact replica must also
    /// compare the accepted socket's local IP. Empty inventory ⇒ `false`.
    pub fn host_is_local_service_workload_address(&self, host: &str) -> bool {
        if self.local_workload_addresses.is_empty() || host.is_empty() {
            return false;
        }
        host.parse::<std::net::IpAddr>()
            .is_ok_and(|ip| self.local_workload_addresses.contains(&ip.to_canonical()))
    }

    /// Resolve an authenticated inbound CONNECT `host:port` against this
    /// workload's declared Sidecar `ingress[]` stream listeners (issue #3260).
    ///
    /// `host` must already be unbracketed (the CONNECT boundary normalizes an
    /// `[::1]`-style authority before calling). Fail-closed rules, in order:
    ///
    /// 1. No Sidecar `ingress` block declared ⇒
    ///    [`SidecarIngressConnectRelay::NotDeclared`] (ordinary relay guard
    ///    decides; behavior unchanged). Once an ingress block is declared,
    ///    any port without one valid modeled listener is denied: explicit
    ///    empty/all-invalid declarations replace the ordinary inbound surface.
    /// 2. MORE than one declared listener on `port` ⇒ `Deny`. A hostile or
    ///    duplicated carrier must not pick a mapping by iteration order.
    /// 3. `host` is not in the resolved local-service workload set, does not
    ///    equal the accepted connection's actual local IP, or the local IP is
    ///    unavailable ⇒ `Deny`. Sharing a port number with a local listener
    ///    is not permission to remap a sibling replica's (or a bare loopback)
    ///    destination onto our application.
    /// 4. Malformed endpoint / unmodeled protocol / zero port, or a missing
    ///    owner stamp ⇒ `Deny` (same admission guards the materializer applies
    ///    before writing this prepared `local_ingress_listeners` set).
    /// 5. Not stream-family ⇒ `Deny`. An HTTP-family listener is served by its
    ///    materialized `__mesh-ingress-*` HTTP route; a bare byte-stream CONNECT
    ///    naming it is outside the declared contract and is refused rather than
    ///    relayed to the listener port the operator replaced.
    /// 6. The listener's `defaultEndpoint` port is also an HTTP-family
    ///    listener's endpoint ⇒
    ///    [`SidecarIngressConnectRelay::HttpApplicationPort`] (issue #6110):
    ///    the HTTP route wins the shared application port.
    pub fn resolve_sidecar_ingress_connect_relay(
        &self,
        host: &str,
        port: u16,
        accepted_local_ip: Option<std::net::IpAddr>,
    ) -> SidecarIngressConnectRelay {
        if !self.sidecar_ingress_declared {
            return SidecarIngressConnectRelay::NotDeclared;
        }
        if port == 0 {
            return SidecarIngressConnectRelay::Deny;
        }
        let mut rest = self.local_ingress_listeners.iter();
        let Some(listener) = rest.find(|entry| entry.port == port) else {
            return SidecarIngressConnectRelay::Deny;
        };
        if rest.any(|entry| entry.port == port) {
            return SidecarIngressConnectRelay::Deny;
        }
        let Ok(authority_ip) = host.parse::<std::net::IpAddr>() else {
            return SidecarIngressConnectRelay::Deny;
        };
        let authority_ip = authority_ip.to_canonical();
        if accepted_local_ip.map(|ip| ip.to_canonical()) != Some(authority_ip)
            || !self.local_workload_addresses.contains(&authority_ip)
        {
            return SidecarIngressConnectRelay::Deny;
        }
        if !listener.endpoint_shape_is_valid()
            || listener.owner_namespace.is_empty()
            || listener.owner_service.is_empty()
            || !listener.is_stream_family()
        {
            return SidecarIngressConnectRelay::Deny;
        }
        if ingress_http_listener_serves_endpoint_port(
            &self.local_ingress_listeners,
            listener.endpoint_port,
        ) {
            return SidecarIngressConnectRelay::HttpApplicationPort;
        }
        SidecarIngressConnectRelay::Relay {
            listener_port: listener.port,
            endpoint_host: listener.endpoint_host.clone(),
            endpoint_port: listener.endpoint_port,
        }
    }

    /// Whether `host:port` is EXACTLY the loopback `defaultEndpoint` that
    /// `listener_port` resolves to right now — the post-plugin re-check for a
    /// Sidecar ingress CONNECT relay.
    ///
    /// The synthesized relay proxy passes through the ordinary `before_proxy`
    /// chain, so a `mesh_route_dispatch` route override (or an upstream
    /// selection) can replace the destination between synthesis and dial. Only
    /// the one mapping this listener declares survives; anything else — a
    /// different backend, a widened port, a withdrawn listener — fails closed
    /// before the dial. So does a mapping whose endpoint port an HTTP-family
    /// listener now serves (issue #6110), which also revokes a live tunnel when
    /// a reload adds that HTTP listener.
    pub fn sidecar_ingress_connect_relay_endpoint_matches(
        &self,
        listener_port: u16,
        host: &str,
        port: u16,
    ) -> bool {
        if !self.sidecar_ingress_declared {
            return false;
        }
        let mut rest = self.local_ingress_listeners.iter();
        let Some(listener) = rest.find(|entry| entry.port == listener_port) else {
            return false;
        };
        if rest.any(|entry| entry.port == listener_port) {
            return false;
        }
        listener.endpoint_shape_is_valid()
            && listener.is_stream_family()
            && !listener.owner_namespace.is_empty()
            && !listener.owner_service.is_empty()
            && listener.endpoint_port == port
            && canonical_mesh_host(&listener.endpoint_host) == canonical_mesh_host(host)
            && !ingress_http_listener_serves_endpoint_port(&self.local_ingress_listeners, port)
    }
}

/// One admitted external UDP egress destination materialized from a
/// `MESH_EXTERNAL` `ServiceEntry` UDP port under `EgressGateway` topology
/// (issue #3263).
///
/// The gateway terminates the sidecar's authenticated mesh transport on its
/// `:15090` SVID-mTLS egress listener (not Sidecar `:15006` / Ambient `:15008`),
/// unframes the `udp`-marked CONNECT body with the shared datagram codec
/// (`crate::proxy::mesh_udp_frame`), and relays each datagram over a
/// `connect()`ed local `UdpSocket` — so the reply peer is pinned by the kernel
/// to the exact destination that was admitted here. There is no plaintext UDP
/// listener and no DTLS material to seed.
///
/// **Authority and dial destination are represented separately.** `host` is the
/// exact authority host an admitted CONNECT may name (a declared ServiceEntry
/// host, or — only when derived from that very endpoint — a `STATIC`
/// `endpoints[].address` IP literal); [`Self::dial_endpoints`] is the
/// precomputed set the gateway's socket may actually dial. Under `STATIC`
/// resolution the dial set is the operator-declared endpoints, so the gateway
/// NEVER DNS-resolves the ServiceEntry host — collapsing the two would silently
/// bypass STATIC endpoint semantics. `DNS` resolution with declared endpoints
/// dials those too, resolving any DNS name at dial time. Otherwise the entry
/// declares no dialable endpoint set, so the single dial endpoint is the
/// authority host itself, resolved at dial time.
/// The post-route-override guard admits only dial endpoints, so an override that
/// lands on a STATIC hostname authority cannot DNS-bypass `endpoints[]`.
///
/// Matching is exact and ASCII-case-insensitive — wildcard ServiceEntry hosts
/// (`*.example.com`) are refused at materialization so no admission is ever
/// decided by a prefix/subnet guess. The allowlist as a whole is bounded by
/// [`MAX_EGRESS_UDP_DESTINATIONS`](crate::modes::mesh::MAX_EGRESS_UDP_DESTINATIONS).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct MeshEgressUdpDestination {
    /// Exact authority host admitted for a `udp` CONNECT (lowercased).
    pub host: String,
    /// Service port the CONNECT `:authority` carries.
    pub port: u16,
    /// The destinations the gateway's local `UdpSocket` may dial for this
    /// authority. Precomputed at materialization and NON-EMPTY by construction
    /// (a destination that resolves no dial endpoint is refused rather than
    /// admitted), bounded by
    /// [`MAX_EGRESS_UDP_DIAL_ENDPOINTS`](crate::modes::mesh::MAX_EGRESS_UDP_DIAL_ENDPOINTS).
    pub dial_endpoints: Vec<MeshEgressUdpDialEndpoint>,
    /// Owning ServiceEntry name, for diagnostics only.
    pub service_entry: String,
    /// Owning ServiceEntry namespace, for diagnostics only.
    pub namespace: String,
}

/// One dialable destination behind an admitted [`MeshEgressUdpDestination`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct MeshEgressUdpDialEndpoint {
    /// Host the gateway's `UdpSocket` dials. An IP literal for every `STATIC`
    /// destination; under `DNS` a declared endpoint (a DNS name or an IP), or
    /// the authority host itself when none is declared.
    pub host: String,
    /// Port the gateway's `UdpSocket` dials — the ServiceEntry's numeric
    /// `targetPort` (or the endpoint's named port) when declared, otherwise the
    /// service port.
    pub port: u16,
}

/// One SOURCE-side captured-datagram route to the configured EgressGateway
/// (issue #3263), forward-derived from a `MESH_EXTERNAL` `ServiceEntry` UDP port
/// with `STATIC` endpoints.
///
/// A UDP datagram carries no Host, so the ONLY thing a source can key on is the
/// original destination address the workload dialed — which, for an external
/// ServiceEntry, is the endpoint IP the mesh DNS proxy answered with. The route
/// therefore pairs that exact `(dest_ip, port)` with the upstream whose single
/// identity-pinned target is the EgressGateway.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct MeshExternalUdpEgressRoute {
    /// Owning ServiceEntry namespace.
    pub namespace: String,
    /// Owning ServiceEntry name.
    pub service_entry: String,
    /// Declared ServiceEntry service port. This is BOTH the captured
    /// original-destination port and the port of the CONNECT `:authority` the
    /// gateway admits.
    pub port: u16,
    /// Captured original-destination IP: a `STATIC` `endpoints[].address` IP
    /// literal, canonicalized by the router before indexing.
    pub dest_ip: String,
    /// Upstream whose single target is the EgressGateway dial endpoint.
    pub upstream_id: String,
    /// Diagnostics / observability label for the session (the ServiceEntry host
    /// this endpoint backs).
    pub service_fqdn: String,
}

pub fn default_istio_root_namespace() -> String {
    "istio-system".to_string()
}

fn is_default_istio_root_namespace(value: &str) -> bool {
    value == default_istio_root_namespace()
}

impl Default for MeshConfig {
    fn default() -> Self {
        Self {
            istio_root_namespace: default_istio_root_namespace(),
            workloads: Vec::new(),
            services: Vec::new(),
            mesh_policies: Vec::new(),
            ext_authz_providers: Vec::new(),
            peer_authentications: Vec::new(),
            service_entries: Vec::new(),
            request_authentications: Vec::new(),
            telemetry_resources: Vec::new(),
            destination_rules: Vec::new(),
            virtual_service_cors_policies: Vec::new(),
            virtual_service_http_routes: Vec::new(),
            proxy_configs: Vec::new(),
            sidecars: Vec::new(),
            waypoint_bindings: Vec::new(),
            trust_bundles: None,
            multi_cluster: None,
            outbound_traffic_policy: None,
            extension_configs: Vec::new(),
            node_waypoint_assertors: Vec::new(),
            node_waypoint_capture_destinations: Vec::new(),
            node_waypoint_capture_peer_authentications: Vec::new(),
            node_waypoint_capture_mesh_policies: Vec::new(),
            node_waypoint_capture_inventory_state: NodeWaypointCaptureInventoryState::Unfiltered,
            local_inbound_services: None,
            local_ingress_listeners: Vec::new(),
            sidecar_ingress_declared: false,
            declared_ingress_http_ports: 0,
            local_ingress_authority_aliases: std::collections::BTreeMap::new(),
            local_inbound_tcp_routes: Vec::new(),
            local_workload_addresses: Vec::new(),
            sidecar_ingress_bind_overrides: std::collections::BTreeMap::new(),
            egress_udp_destinations: Vec::new(),
            external_udp_egress_routes: Vec::new(),
            inbound_relay_destinations: Vec::new(),
            inbound_relay_node_waypoint_hops: Vec::new(),
            inbound_relay_admits_accepted_local_address: false,
            inbound_relay_admits_loopback_namespace: false,
            inbound_relay_own_address_ports: Vec::new(),
            sidecar_inbound_http_app_ports: Vec::new(),
            sidecar_inbound_refuses_matched_http_connect: false,
            inbound_relay_node_local_registry: Default::default(),
            service_waypoint_l7_bindings: Vec::new(),
            service_waypoint_l7_inventory: Default::default(),
            service_waypoint_authoritative_service_identities: std::collections::BTreeSet::new(),
            stream_listener_refusals: Vec::new(),
            virtual_service_l4_binds: std::collections::BTreeMap::new(),
        }
    }
}

impl MeshConfig {
    /// Dedicated OS bind IP for Sidecar ingress `bind` ownership on `port`
    /// (issue #3266), if materialization claimed one.
    pub fn sidecar_ingress_bind_override(&self, port: u16) -> Option<std::net::IpAddr> {
        self.sidecar_ingress_bind_overrides.get(&port).copied()
    }

    /// The address a stream listener on `port` binds instead of the configured
    /// one, if any: a dedicated Sidecar ingress bind, else the bind of a
    /// VirtualService L4 route.
    pub fn stream_bind_override(&self, port: u16) -> Option<std::net::IpAddr> {
        self.sidecar_ingress_bind_override(port)
            .or_else(|| self.virtual_service_l4_binds.get(&port).copied())
    }
}

/// One GAMMA Waypoint → services binding. Produced by the K8s translator
/// from Gateway resources with `gatewayClassName: istio-waypoint` /
/// `ferrum-waypoint` plus `Service` annotations
/// (`istio.io/use-waypoint: <name>`). `waypoint_for` mirrors Istio's
/// `istio.io/waypoint-for` annotation: `service` (default) means the
/// waypoint terminates traffic targeted at the listed services;
/// `workload` means it terminates traffic addressed directly to the
/// workload IPs; `all` means both. `none` opts out and yields no binding.
/// Inbound service-relay evidence
/// (`MeshSlice.service_waypoint_bound_services`) is stamped only for
/// `service`/`all`; `workload`, `none`, blank, and unknown values leave
/// that inventory empty. Direct-workload relay is not derived from this
/// list.
///
/// `services` is the list of `MeshService` references (namespace + name)
/// the operator has bound to this waypoint. The slice builder uses the
/// list as the authoritative routing-view narrowing key when
/// `MeshSliceRequest.waypoint_name == Some(name)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshWaypointBinding {
    /// Waypoint name. Matches the `metadata.name` of the Gateway resource
    /// in the K8s flow, and the `istio.io/use-waypoint` annotation value
    /// on bound Services.
    pub name: String,
    /// Namespace the waypoint is scoped to (the Gateway resource's
    /// namespace). Bound services normally live in the same namespace;
    /// `istio.io/use-waypoint-namespace` can override, in which case the
    /// translator emits the cross-namespace ref directly.
    pub namespace: String,
    /// `service` (default), `workload`, `all`, or `none`. Persisted as a
    /// string to keep the schema forward-compatible with future Istio
    /// enum values without requiring a Ferrum-side migration. Unknown
    /// values fail closed for inbound service-relay evidence.
    #[serde(default = "default_waypoint_for")]
    pub waypoint_for: String,
    /// Gateway API `spec.gatewayClassName` when this binding came from a
    /// waypoint `Gateway`. Used to resolve AuthorizationPolicy
    /// `targetRefs` to `GatewayClass`. Absent for Service-only binding
    /// shells created before the Gateway is observed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway_class_name: Option<String>,
    /// Bound services. Empty when the Gateway resource exists but no
    /// `Service` annotation references it; the slice builder treats an
    /// empty binding as "no services pass through this waypoint" and
    /// fails closed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub services: Vec<MeshWaypointServiceRef>,
}

/// Runtime-only local Sidecar raw-TCP inbound route, prepared from the same
/// local workload/service view as HTTP-family inbound materialization — and,
/// when Sidecar `ingress[]` declares stream-family listeners (issue #3260),
/// from those resolved listeners as well.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeshInboundTcpRoute {
    /// Captured original-destination port that selects this route.
    ///
    /// For service-port default inbound this is the local app/container port.
    /// For Sidecar `ingress[]` stream listeners it is the **declared listener
    /// port** (the dialed port recovered from orig-dst), while
    /// [`Self::backend_addr`] may target a different `defaultEndpoint` port.
    pub match_port: u16,
    /// Loopback target for the co-located application.
    pub backend_addr: std::net::SocketAddr,
    /// Local service namespace, used for synthesized proxy identity/logging.
    pub namespace: String,
    /// Local service name, used for synthesized proxy identity/logging.
    pub service_name: String,
    /// Fully qualified service host, used in logs.
    pub service_fqdn: String,
    /// `true` only for opaque-TLS app ports (`AppProtocol::Tls`), where the
    /// captured plaintext bytes are a real TLS ClientHello so the inbound relay
    /// peeks the SNI before the stream plugin chain (a `when: connection.sni`
    /// `AuthorizationPolicy` needs it).
    pub tls_inspect: bool,
    /// `true` only when the mesh classifier has an explicit client-first signal
    /// for safe pre-dial peeking. `false` for ambiguous/server-first raw-TCP
    /// protocols (Tcp/Mongo/MySQL/Postgres/Redis), where clients may send
    /// nothing until the backend greeting.
    pub first_bytes_inspect: bool,
}

fn default_waypoint_for() -> String {
    "service".to_string()
}

/// A `(namespace, service)` reference inside a `MeshWaypointBinding`.
/// Kept as plain strings rather than a `WorkloadRef`-style typed handle
/// so the binding survives slice round-trips through CP→DP gRPC and
/// xDS ECDS without needing a separate per-service lookup table at apply
/// time.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshWaypointServiceRef {
    pub namespace: String,
    pub name: String,
}

/// Istio outbound traffic policy. Mirrors the upstream `OutboundTrafficPolicy`
/// message, which Istio uses at TWO scopes: mesh-wide
/// (`MeshConfig.outboundTrafficPolicy.mode`, carried on
/// [`MeshConfig::outbound_traffic_policy`]) and workload-scoped
/// (`Sidecar.outboundTrafficPolicy.mode`, carried on
/// [`MeshSidecar::outbound_traffic_policy`]). The workload-scoped value wins for
/// the workloads its Sidecar selects; the effective value is resolved once per
/// slice apply by `MeshSlice::effective_outbound_traffic_policy`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutboundTrafficPolicy {
    /// Sidecar accepts traffic to any destination (no gate). Existing default.
    #[default]
    AllowAny,
    /// Sidecar only accepts traffic to destinations resolved in the mesh
    /// registry (services, service entries, workload addresses) plus their
    /// declared ports. Unknown destinations are rejected at the proxy entry
    /// point with a configurable 4xx/5xx status (default 502).
    ///
    /// HTTP-family traffic is gated by the auto-injected
    /// `mesh_outbound_registry` plugin. Stream-family traffic on mesh
    /// outbound capture listener ports is gated by the stream dispatch
    /// enforcement slot. Both paths read the same registry built from the
    /// already-projected mesh slice, so future slice-filtering refinements
    /// naturally narrow the allowed destination set.
    RegistryOnly,
}

impl MeshConfig {
    /// Validate a complete mesh configuration, whose `services` and
    /// `waypoint_bindings` are the whole inventory a reference can name.
    pub fn validate(&self) -> Vec<String> {
        self.validate_with_references(MeshReferenceInventory::Complete {
            services: &self.services,
            waypoint_bindings: &self.waypoint_bindings,
        })
    }

    /// Validate a mesh configuration rebuilt from one data plane's slice.
    ///
    /// A slice carries only the Services that data plane may see, and no
    /// waypoint bindings, so a `targetRefs` arm whose target is missing here
    /// is not an error: it matches nothing on this data plane. The complete
    /// configuration is where a missing target is judged. Every other check is
    /// the one [`Self::validate`] runs.
    pub fn validate_slice(&self) -> Vec<String> {
        self.validate_with_references(MeshReferenceInventory::Slice {
            services: &self.services,
        })
    }

    fn validate_with_references(&self, references: MeshReferenceInventory<'_>) -> Vec<String> {
        // `normalize()` folds a blank root namespace back to the default;
        // validation may run before it, so resolve the same effective value
        // here rather than skipping the GatewayClass ownership rule.
        let root_namespace = match self.istio_root_namespace.trim() {
            "" => default_istio_root_namespace(),
            trimmed => trimmed.to_string(),
        };
        let mut errors = validate_mesh_config_internal(
            &MeshValidationSubjects {
                workloads: &self.workloads,
                services: &self.services,
                policies: &self.mesh_policies,
                peer_auths: &self.peer_authentications,
                service_entries: &self.service_entries,
                request_authentications: &self.request_authentications,
                telemetry_resources: &self.telemetry_resources,
                destination_rules: &self.destination_rules,
                proxy_configs: &self.proxy_configs,
                sidecars: &self.sidecars,
            },
            references,
            &root_namespace,
            self.trust_bundles.as_ref(),
            self.multi_cluster.as_ref(),
        );
        validate_mesh_root_namespace(
            "MeshConfig.istio_root_namespace",
            &self.istio_root_namespace,
            &mut errors,
        );
        validate_virtual_service_cors_policies(&self.virtual_service_cors_policies, &mut errors);
        validate_virtual_service_http_routes(&self.virtual_service_http_routes, &mut errors);
        validate_mesh_ext_authz_binding(
            &self.mesh_policies,
            &self.ext_authz_providers,
            &mut errors,
        );
        validate_mesh_extension_configs(&self.extension_configs, &mut errors);
        errors
    }

    pub fn normalize(&mut self) {
        let trimmed_root_namespace = self.istio_root_namespace.trim();
        if trimmed_root_namespace.is_empty() {
            self.istio_root_namespace = default_istio_root_namespace();
        } else if trimmed_root_namespace.len() != self.istio_root_namespace.len() {
            self.istio_root_namespace = trimmed_root_namespace.to_string();
        }
        normalize_mesh_fields_internal(
            &mut self.service_entries,
            &mut self.workloads,
            &mut self.mesh_policies,
            &mut self.destination_rules,
            &mut self.sidecars,
            &mut self.virtual_service_cors_policies,
            self.multi_cluster.as_mut(),
        );
        for routes in &mut self.virtual_service_http_routes {
            normalize_mesh_export_to(&mut routes.export_to);
        }
    }

    /// Every namespace that owns at least one namespaced mesh object here.
    ///
    /// Diagnostics and tests only. Kubernetes overlay ownership is keyed by
    /// object identity, NOT by namespace (issue #2452) — a namespace can hold
    /// objects from several sources at once, so withdrawing a namespace would
    /// erase mesh state Kubernetes never owned. See
    /// [`Self::overlay_objects_from`].
    ///
    /// The `serde(skip)` runtime-only back-projections
    /// (`node_waypoint_capture_*`, `local_*`) are deliberately excluded: they
    /// are per-slice derivations, never source-owned configuration, and are
    /// always default on a control-plane snapshot.
    pub fn object_namespaces(&self) -> BTreeSet<String> {
        let mut namespaces = BTreeSet::new();
        collect_ns(&self.workloads, &mut namespaces);
        collect_ns(&self.services, &mut namespaces);
        collect_ns(&self.mesh_policies, &mut namespaces);
        collect_ns(&self.peer_authentications, &mut namespaces);
        collect_ns(&self.service_entries, &mut namespaces);
        collect_ns(&self.request_authentications, &mut namespaces);
        collect_ns(&self.telemetry_resources, &mut namespaces);
        collect_ns(&self.destination_rules, &mut namespaces);
        collect_ns(&self.virtual_service_cors_policies, &mut namespaces);
        collect_ns(&self.virtual_service_http_routes, &mut namespaces);
        collect_ns(&self.proxy_configs, &mut namespaces);
        collect_ns(&self.sidecars, &mut namespaces);
        collect_ns(&self.waypoint_bindings, &mut namespaces);
        namespaces
    }

    /// Every namespaced mesh object's full identity, as
    /// `(collection, namespace, key)`.
    ///
    /// Only used by ownership tests; the merge itself works per collection.
    /// Exposed so the exhaustive-coverage guard can assert that a value placed
    /// in ANY namespaced collection is actually visible to the ownership
    /// accounting rather than silently skipped.
    pub fn object_identities(&self) -> BTreeSet<(&'static str, String, String)> {
        let mut out = BTreeSet::new();
        collect_ids("workloads", &self.workloads, &mut out);
        collect_ids("services", &self.services, &mut out);
        collect_ids("mesh_policies", &self.mesh_policies, &mut out);
        collect_ids("peer_authentications", &self.peer_authentications, &mut out);
        collect_ids("service_entries", &self.service_entries, &mut out);
        collect_ids(
            "request_authentications",
            &self.request_authentications,
            &mut out,
        );
        collect_ids("telemetry_resources", &self.telemetry_resources, &mut out);
        collect_ids("destination_rules", &self.destination_rules, &mut out);
        collect_ids(
            "virtual_service_cors_policies",
            &self.virtual_service_cors_policies,
            &mut out,
        );
        collect_ids(
            "virtual_service_http_routes",
            &self.virtual_service_http_routes,
            &mut out,
        );
        collect_ids("proxy_configs", &self.proxy_configs, &mut out);
        collect_ids("sidecars", &self.sidecars, &mut out);
        collect_ids("waypoint_bindings", &self.waypoint_bindings, &mut out);
        out
    }

    /// Layer `overlay`'s namespaced mesh objects ON TOP of this config's.
    ///
    /// This is the whole of Kubernetes overlay ownership (issue #2452), and it
    /// is deliberately keyed by OBJECT IDENTITY rather than by namespace:
    ///
    /// * every object in `overlay` is added, and
    /// * a base object whose `(namespace, key)` collides with an overlay
    ///   object of the SAME collection is dropped first, so the overlay wins
    ///   deterministically instead of leaving two ambiguous duplicates.
    ///
    /// Nothing else in `self` is touched. A base object that the overlay does
    /// not name survives even when it sits in the same namespace — or is of
    /// the same kind — as an overlay object, which is what keeps
    /// native/file/xDS-authored mesh state alive through a Kubernetes
    /// publish. Withdrawal is not modeled here at all: the caller recomposes
    /// from the retained base layer, so an empty overlay simply yields the
    /// base again and the shadowed base object is restored.
    ///
    /// Root-namespace `meshConfig.extensionProviders` (`ext_authz_providers`)
    /// ARE produced by the Kubernetes translator: it publishes every provider
    /// an admitted `action: CUSTOM` AuthorizationPolicy binds. They are layered
    /// keyed by provider name (an overlay provider shadows a same-named base
    /// one), because dropping them here would publish CUSTOM policies whose
    /// provider never reaches the data plane, which refuses every such slice
    /// and keeps enforcing its previous policy set.
    ///
    /// The other mesh-global blocks (`trust_bundles`, `multi_cluster`,
    /// `outbound_traffic_policy`, `extension_configs`, `istio_root_namespace`)
    /// are NOT namespaced objects and are never layered here. The Kubernetes
    /// merge handles the two it translates (`istio_root_namespace`, and
    /// `outbound_traffic_policy` from the root `istio` ConfigMap) itself.
    ///
    /// Ordering inside each collection is base-then-overlay, so a source that
    /// emits its objects deterministically keeps that order in the composed
    /// view.
    pub fn overlay_objects_from(&mut self, overlay: &MeshConfig) {
        overlay_ns(&mut self.workloads, &overlay.workloads);
        overlay_ns(&mut self.services, &overlay.services);
        overlay_ns(&mut self.mesh_policies, &overlay.mesh_policies);
        overlay_ns(
            &mut self.peer_authentications,
            &overlay.peer_authentications,
        );
        overlay_ns(&mut self.service_entries, &overlay.service_entries);
        overlay_ns(
            &mut self.request_authentications,
            &overlay.request_authentications,
        );
        overlay_ns(&mut self.telemetry_resources, &overlay.telemetry_resources);
        overlay_ns(&mut self.destination_rules, &overlay.destination_rules);
        overlay_ns(
            &mut self.virtual_service_cors_policies,
            &overlay.virtual_service_cors_policies,
        );
        overlay_ns(
            &mut self.virtual_service_http_routes,
            &overlay.virtual_service_http_routes,
        );
        overlay_ns(&mut self.proxy_configs, &overlay.proxy_configs);
        overlay_ns(&mut self.sidecars, &overlay.sidecars);
        overlay_ns(&mut self.waypoint_bindings, &overlay.waypoint_bindings);
        overlay_ext_authz_providers(&mut self.ext_authz_providers, &overlay.ext_authz_providers);
    }

    /// `true` when this config carries nothing beyond its root namespace.
    ///
    /// Structural equality against a default config with the same
    /// `istio_root_namespace`, so a field added to [`MeshConfig`] later is
    /// covered without touching this predicate. `GatewayConfig.mesh` is
    /// normalized back to `None` when this holds, which keeps `mesh.is_some()`
    /// meaning "this deployment has mesh state" everywhere it is read.
    pub fn is_empty_overlay(&self) -> bool {
        let empty = MeshConfig {
            istio_root_namespace: self.istio_root_namespace.clone(),
            ..MeshConfig::default()
        };
        *self == empty
    }
}

/// One namespaced mesh object.
///
/// Implemented by every [`MeshConfig`] collection element a config source can
/// own, so Kubernetes overlay ownership accounting
/// ([`MeshConfig::object_namespaces`], [`MeshConfig::object_identities`],
/// [`MeshConfig::overlay_objects_from`]) cannot silently miss a collection
/// (issue #2452).
pub trait MeshNamespacedObject {
    /// The namespace that owns this object.
    fn object_namespace(&self) -> &str;

    /// This object's identity WITHIN its namespace and collection.
    ///
    /// Two objects of the same collection sharing `(namespace, object_key)`
    /// are the same logical resource authored twice, so the overlay layer's
    /// copy deterministically replaces the base layer's. The key must
    /// therefore include every field a source uses to distinguish two
    /// coexisting objects of that kind, and nothing else — an over-specific
    /// key leaves duplicates, an under-specific one hides a distinct object.
    fn object_key(&self) -> Cow<'_, str>;
}

fn collect_ns<T: MeshNamespacedObject>(items: &[T], out: &mut BTreeSet<String>) {
    for item in items {
        out.insert(item.object_namespace().to_string());
    }
}

fn collect_ids<T: MeshNamespacedObject>(
    collection: &'static str,
    items: &[T],
    out: &mut BTreeSet<(&'static str, String, String)>,
) {
    for item in items {
        out.insert((
            collection,
            item.object_namespace().to_string(),
            item.object_key().into_owned(),
        ));
    }
}

/// Layer one collection: drop base entries the overlay re-authors, then append
/// the overlay's. See [`MeshConfig::overlay_objects_from`].
fn overlay_ns<T: MeshNamespacedObject + Clone>(base: &mut Vec<T>, overlay: &[T]) {
    if overlay.is_empty() {
        return;
    }
    let shadowed: HashSet<(String, String)> = overlay.iter().map(owned_identity).collect();
    base.retain(|item| !shadowed.contains(&owned_identity(item)));
    base.extend(overlay.iter().cloned());
}

/// Layer the Kubernetes translation's ext-authz providers onto the base,
/// keyed by provider name: a base provider whose name an overlay provider also
/// declares is replaced, so the composed set never carries two definitions of
/// one name. Withdrawal works like every other overlay collection: the caller
/// recomposes from the retained base, so a provider no longer bound by any
/// Kubernetes CUSTOM policy simply disappears.
fn overlay_ext_authz_providers(
    base: &mut Vec<MeshExtAuthzProvider>,
    overlay: &[MeshExtAuthzProvider],
) {
    if overlay.is_empty() {
        return;
    }
    let shadowed: HashSet<&str> = overlay
        .iter()
        .map(|provider| provider.name.as_str())
        .collect();
    base.retain(|provider| !shadowed.contains(provider.name.as_str()));
    base.extend(overlay.iter().cloned());
}

fn owned_identity<T: MeshNamespacedObject>(item: &T) -> (String, String) {
    (
        item.object_namespace().to_string(),
        item.object_key().into_owned(),
    )
}

impl MeshNamespacedObject for Workload {
    fn object_namespace(&self) -> &str {
        &self.namespace
    }

    /// A workload has no `metadata.name` in the mesh model, so its identity is
    /// TIERED.
    ///
    /// * **Pod-backed** (`pod_uid` present and non-empty): the pod UID ALONE.
    ///   A Kubernetes Pod UID is the stable identity of that logical workload —
    ///   its addresses, SPIFFE id, service account, locality and node-waypoint
    ///   metadata all legitimately change while the same Pod object is
    ///   reconciled. Folding any of those mutable fields into the key would stop
    ///   the Kubernetes overlay from shadowing the base snapshot's copy of the
    ///   same pod and leave two logical copies of it in the composed mesh.
    /// * **Everything else** (WorkloadEntry / VM / native / xDS workloads, which
    ///   carry no pod identity): the SPIFFE id plus addresses. `Workload` has no
    ///   stable resource name to key on, so this composite is what keeps two
    ///   distinct workloads sharing a service account — and therefore a SPIFFE
    ///   id — from collapsing into one.
    ///
    /// An explicitly EMPTY `pod_uid` is treated as absent, not as a real pod
    /// identity. The Kubernetes translator only ever stamps a non-empty UID,
    /// but `pod_uid` is a plain deserialized field on the native / file / xDS
    /// sources, so `Some("")` is reachable — and normalizing it into the pod
    /// tier would collapse every such workload in a namespace onto one key.
    ///
    /// The two tiers live in disjoint key spaces (`uid|…` vs `id|…`) so no
    /// `pod_uid` value, however malformed, can be made to collide with a
    /// fallback key.
    fn object_key(&self) -> Cow<'_, str> {
        match self.pod_uid.as_deref() {
            Some(uid) if !uid.is_empty() => Cow::Owned(format!("uid|{uid}")),
            _ => Cow::Owned(format!(
                "id|{}|{}",
                self.spiffe_id,
                self.addresses.join(",")
            )),
        }
    }
}

impl MeshNamespacedObject for MeshService {
    fn object_namespace(&self) -> &str {
        &self.namespace
    }

    fn object_key(&self) -> Cow<'_, str> {
        Cow::Borrowed(&self.name)
    }
}

impl MeshNamespacedObject for MeshPolicy {
    fn object_namespace(&self) -> &str {
        &self.namespace
    }

    fn object_key(&self) -> Cow<'_, str> {
        Cow::Borrowed(&self.name)
    }
}

impl MeshNamespacedObject for PeerAuthentication {
    fn object_namespace(&self) -> &str {
        &self.namespace
    }

    fn object_key(&self) -> Cow<'_, str> {
        Cow::Borrowed(&self.name)
    }
}

impl MeshNamespacedObject for ServiceEntry {
    fn object_namespace(&self) -> &str {
        &self.namespace
    }

    fn object_key(&self) -> Cow<'_, str> {
        Cow::Borrowed(&self.name)
    }
}

impl MeshNamespacedObject for MeshRequestAuthentication {
    fn object_namespace(&self) -> &str {
        &self.namespace
    }

    fn object_key(&self) -> Cow<'_, str> {
        Cow::Borrowed(&self.name)
    }
}

impl MeshNamespacedObject for MeshTelemetryResource {
    fn object_namespace(&self) -> &str {
        &self.namespace
    }

    fn object_key(&self) -> Cow<'_, str> {
        Cow::Borrowed(&self.name)
    }
}

impl MeshNamespacedObject for MeshDestinationRule {
    fn object_namespace(&self) -> &str {
        &self.namespace
    }

    /// One source resource can yield several rules distinguished by `host`.
    fn object_key(&self) -> Cow<'_, str> {
        Cow::Owned(format!("{}|{}", self.name, self.host))
    }
}

impl MeshNamespacedObject for MeshVirtualServiceCorsPolicy {
    fn object_namespace(&self) -> &str {
        &self.namespace
    }

    /// One VirtualService carries at most one policy PER HOST, so the host is
    /// part of the identity.
    fn object_key(&self) -> Cow<'_, str> {
        Cow::Owned(format!("{}|{}", self.name, self.host))
    }
}

impl MeshNamespacedObject for MeshVirtualServiceHttpRoutes {
    fn object_namespace(&self) -> &str {
        &self.namespace
    }

    /// One VirtualService writes one binding.
    fn object_key(&self) -> Cow<'_, str> {
        Cow::Borrowed(&self.name)
    }
}

impl MeshNamespacedObject for MeshProxyConfig {
    fn object_namespace(&self) -> &str {
        &self.namespace
    }

    fn object_key(&self) -> Cow<'_, str> {
        Cow::Borrowed(&self.name)
    }
}

impl MeshNamespacedObject for MeshSidecar {
    fn object_namespace(&self) -> &str {
        &self.namespace
    }

    fn object_key(&self) -> Cow<'_, str> {
        Cow::Borrowed(&self.name)
    }
}

impl MeshNamespacedObject for MeshWaypointBinding {
    fn object_namespace(&self) -> &str {
        &self.namespace
    }

    fn object_key(&self) -> Cow<'_, str> {
        Cow::Borrowed(&self.name)
    }
}

// ── Validation ────────────────────────────────────────────────────────────

/// Validate the mesh portion of a [`crate::config::types::GatewayConfig`].
///
/// Errors are returned as a flat `Vec<String>` so the file/DB/DP modes can
/// dispatch them per their own error-handling policy (file = fatal, DB =
/// warn, DP = reject update).
pub fn validate_mesh_config(
    workloads: &[Workload],
    services: &[MeshService],
    policies: &[MeshPolicy],
    peer_auths: &[PeerAuthentication],
    service_entries: &[ServiceEntry],
    request_authentications: &[MeshRequestAuthentication],
    trust_bundles: Option<&TrustBundleSet>,
) -> Vec<String> {
    validate_mesh_config_internal(
        &MeshValidationSubjects {
            workloads,
            services,
            policies,
            peer_auths,
            service_entries,
            request_authentications,
            ..MeshValidationSubjects::default()
        },
        MeshReferenceInventory::Complete {
            services,
            waypoint_bindings: &[],
        },
        // Trust-bundle-only entrypoint: no root-namespace concept is available
        // here, so GatewayClass ownership is not evaluated (see
        // `validate_mesh_policy_target_refs_scope`).
        "",
        trust_bundles,
        None,
    )
}

/// Refuse operator ECDS extension configs that declare the DestinationRule
/// carrier type or a mesh-slice carrier type. Those reach data planes only
/// through the reserved carriers the xDS translator emits from the slice's own
/// fields; a data plane NACKs either type under any other name, which would
/// wedge every later ECDS update on last-known-good.
fn validate_mesh_extension_configs(
    extension_configs: &[crate::modes::mesh::slice::MeshExtensionConfig],
    errors: &mut Vec<String>,
) {
    for extension in extension_configs {
        if extension.type_url == crate::xds::translator::FERRUM_ECDS_DESTINATION_RULE_TYPE_URL {
            errors.push(format!(
                "MeshConfig.extension_configs {:?}: type_url {:?} is reserved for Ferrum \
                 DestinationRule carriers; declare the rule in destination_rules instead",
                extension.name, extension.type_url
            ));
        } else if crate::xds::carrier::carrier_resource_name_for_type_url(&extension.type_url)
            .is_some()
        {
            errors.push(format!(
                "MeshConfig.extension_configs {:?}: type_url {:?} is reserved for Ferrum \
                 mesh-slice carriers; declare that state in its mesh config field instead",
                extension.name, extension.type_url
            ));
        }
    }
}

/// Validate VirtualService-derived CORS policies at the config boundary:
/// unusable policies (no origins, empty host, empty/over-budget matcher, a
/// regex that does not compile within the shared byte/complexity bounds, or too
/// many matchers) reject the slice fail-closed with a field-specific diagnostic
/// instead of surfacing later as a plugin-construction failure on the data
/// plane. Every origin predicate is the SHARED `plugins::cors` admission gate —
/// do not fork it.
/// Prefix of every VirtualService HTTP route proxy id the K8s translator
/// derives (`istio-vs-<ns>-<name>-<suffix>`). L4 route proxies use the
/// distinct `istio-vs-l4_` space and never appear in an HTTP route binding.
pub const VIRTUAL_SERVICE_HTTP_ROUTE_PROXY_ID_PREFIX: &str = "istio-vs-";

/// Prefix of every Gateway API GAMMA route proxy id (an `HTTPRoute` /
/// `GRPCRoute` with a `Service` parentRef, issue #7538). It lies inside the
/// carried-route `istio-vs-` space, so every carried-route check applies, and
/// is additionally admitted ONLY on an outbound mesh listener
/// (`modes::mesh::mesh_route_admitted_for_direction`).
pub const GAMMA_HTTP_ROUTE_PROXY_ID_PREFIX: &str = "istio-vs-gamma_";

/// Prefix of every GAMMA weighted-backend upstream id, inside the carried
/// `istio-vs-upstream-` space.
pub(crate) const GAMMA_ROUTE_UPSTREAM_ID_PREFIX: &str = "istio-vs-upstream-gamma_";

/// Non-forwarding placeholder destination used by GAMMA proxies (whose own
/// default is never dialed because `reject_unmatched` answers misses with 404)
/// and by GAMMA rules that terminate locally (fault, redirect, zero-weight, or
/// an unavailable backend Service). Excluded from Sidecar egress checks.
pub(crate) const GAMMA_NO_FORWARD_HOST: &str = "gamma-no-forward.ferrum.invalid.";

/// Placeholder port paired with [`GAMMA_NO_FORWARD_HOST`] on GAMMA proxies,
/// per-port 404 barriers, and unavailable-backend 503 rewrites so they all
/// deduplicate to one authorization branch entry.
pub(crate) const GAMMA_NO_FORWARD_PORT: u16 = 65535;

/// Non-forwarding placeholder destination for redirect-only Istio
/// `VirtualService` HTTP proxies whose `mesh_route_dispatch` rules short-
/// circuit with a redirect and never dial `proxy.backend_host`. Uses the
/// RFC 2606 `.invalid.` TLD so `Proxy::validate_fields` accepts the proxy on
/// ConfigSync data planes while mesh egress / DestinationRule admission treats
/// it as non-forwarding.
pub(crate) const VIRTUAL_SERVICE_REDIRECT_NO_BACKEND_HOST: &str = "ferrum-redirect-only.invalid.";

/// Placeholder port paired with [`VIRTUAL_SERVICE_REDIRECT_NO_BACKEND_HOST`].
pub(crate) const VIRTUAL_SERVICE_REDIRECT_NO_BACKEND_PORT: u16 = 65535;

/// Reserved server name: the only `subject_alt_names` entry of
/// [`MeshTrafficPolicyTls::refused`].
pub(crate) const REFUSED_CLIENT_TLS_SERVER_NAME: &str = "ferrum-refused-client-tls.invalid";

/// Prefix of the `mesh.virtual_service_http_routes` binding name a GAMMA route
/// group writes (`gamma_<service namespace>_<service>`). Kubernetes names never
/// contain `_`, so it never collides with a VirtualService binding.
pub(crate) const GAMMA_ROUTE_BINDING_NAME_PREFIX: &str = "gamma_";

/// Parse `(service_namespace, service_name)` from a GAMMA route binding name
/// (`gamma_<service_namespace>_<service_name>`). Returns `None` for non-GAMMA
/// bindings or malformed names.
pub(crate) fn gamma_binding_service_key(binding_name: &str) -> Option<(&str, &str)> {
    let rest = binding_name.strip_prefix(GAMMA_ROUTE_BINDING_NAME_PREFIX)?;
    let (service_namespace, service_name) = rest.split_once('_')?;
    (!service_namespace.is_empty() && !service_name.is_empty() && !service_name.contains('_'))
        .then_some((service_namespace, service_name))
}

/// Return `Some(service_name)` when `binding` is a GAMMA **producer** route
/// binding (its namespace equals the target Service's namespace). Consumer
/// routes (`binding.namespace != service_namespace`) and VirtualService
/// bindings return `None`.
pub(crate) fn gamma_producer_binding_service_name(
    binding: &MeshVirtualServiceHttpRoutes,
) -> Option<&str> {
    let (service_namespace, service_name) = gamma_binding_service_key(&binding.name)?;
    (binding.namespace == service_namespace).then_some(service_name)
}

/// Whether an `export_to` list is strictly namespace-private — i.e., visible
/// only inside `declaring_namespace` (empty `export_to`, or every entry is
/// `"."` or `declaring_namespace`, with no `"*"` or foreign namespace).
pub(crate) fn export_to_is_namespace_private(
    export_to: &[String],
    declaring_namespace: &str,
) -> bool {
    let declaring = declaring_namespace.trim();
    export_to.iter().all(|target| {
        let trimmed = target.trim();
        trimmed == "." || trimmed == declaring
    })
}

/// Whether a carried VirtualService HTTP route binding is strictly
/// namespace-private — i.e., visible only inside its declaring namespace
/// (empty `export_to`, or every entry is `"."` or `binding.namespace`, with no
/// `"*"` or foreign namespace).
pub(crate) fn is_namespace_private_virtual_service_binding(
    binding: &MeshVirtualServiceHttpRoutes,
) -> bool {
    !binding.name.starts_with(GAMMA_ROUTE_BINDING_NAME_PREFIX)
        && export_to_is_namespace_private(&binding.export_to, &binding.namespace)
}

/// Whether `id` names a Gateway API GAMMA route proxy.
pub fn is_gamma_http_route_proxy_id(id: &str) -> bool {
    id.starts_with(GAMMA_HTTP_ROUTE_PROXY_ID_PREFIX)
}

/// Whether `id` names a VirtualService HTTP route proxy (not an L4 one).
pub fn is_virtual_service_http_route_proxy_id(id: &str) -> bool {
    id.starts_with(VIRTUAL_SERVICE_HTTP_ROUTE_PROXY_ID_PREFIX)
        && !id.starts_with(crate::proxy::stream_match::ISTIO_VS_L4_PROXY_ID_PREFIX)
}

/// Fail-closed admission for VirtualService HTTP route bindings (issue
/// #7233). Diagnostics name the binding by ordinal and never echo a supplied
/// name, namespace, id or `exportTo` value.
fn validate_virtual_service_http_routes(
    bindings: &[MeshVirtualServiceHttpRoutes],
    errors: &mut Vec<String>,
) {
    let mut seen = HashSet::new();
    for (index, binding) in bindings.iter().enumerate() {
        let context = format!("`virtual_service_http_routes[{index}]`");
        if binding.name.trim().is_empty() {
            errors.push(format!("{context}: `name` must not be empty"));
        }
        if binding.namespace.trim().is_empty() {
            errors.push(format!("{context}: `namespace` must not be empty"));
        }
        if !seen.insert((binding.namespace.as_str(), binding.name.as_str())) {
            errors.push(format!(
                "{context}: duplicate binding for one VirtualService"
            ));
        }
        validate_mesh_export_to(&context, &binding.export_to, errors);
        for (id_index, id) in binding.proxy_ids.iter().enumerate() {
            if !is_virtual_service_http_route_proxy_id(id) {
                errors.push(format!(
                    "{context}: `proxy_ids[{id_index}]` is not a VirtualService HTTP route proxy id"
                ));
            }
        }
        validate_virtual_service_cross_namespace_targets(&context, binding, errors);
    }
}

/// Fail-closed admission for a binding's `authorized_cross_namespace_targets`
/// (issue #7499). Diagnostics name the entry by ordinal and never echo a
/// supplied namespace or name.
fn validate_virtual_service_cross_namespace_targets(
    context: &str,
    binding: &MeshVirtualServiceHttpRoutes,
    errors: &mut Vec<String>,
) {
    let targets = &binding.authorized_cross_namespace_targets;
    if targets.len() > MAX_VIRTUAL_SERVICE_CROSS_NAMESPACE_TARGETS {
        errors.push(format!(
            "{context}: `authorized_cross_namespace_targets` lists more than \
             {MAX_VIRTUAL_SERVICE_CROSS_NAMESPACE_TARGETS} entries"
        ));
        return;
    }
    let mut seen = HashSet::new();
    for (index, target) in targets.iter().enumerate() {
        let entry = format!("{context}: `authorized_cross_namespace_targets[{index}]`");
        for (field, value) in [("namespace", &target.namespace), ("name", &target.name)] {
            if value.is_empty() || value.trim() != value.as_str() {
                errors.push(format!(
                    "{entry}: `{field}` must be non-empty with no surrounding whitespace"
                ));
            } else if value.len() > MAX_VIRTUAL_SERVICE_CROSS_NAMESPACE_TARGET_LEN {
                errors.push(format!(
                    "{entry}: `{field}` exceeds {MAX_VIRTUAL_SERVICE_CROSS_NAMESPACE_TARGET_LEN} bytes"
                ));
            }
        }
        if target.namespace == binding.namespace {
            errors.push(format!(
                "{entry}: names the binding's own namespace; only Services in another namespace \
                 need an authorization"
            ));
        }
        if !seen.insert((target.namespace.as_str(), target.name.as_str())) {
            errors.push(format!("{entry}: duplicate target"));
        }
    }
}

fn validate_virtual_service_cors_policies(
    policies: &[MeshVirtualServiceCorsPolicy],
    errors: &mut Vec<String>,
) {
    for policy in policies {
        let context = format!(
            "MeshVirtualServiceCorsPolicy {:?}/{:?}",
            policy.namespace, policy.name
        );
        validate_non_empty_string(format!("{context}.name"), &policy.name, errors);
        validate_non_empty_string(format!("{context}.namespace"), &policy.namespace, errors);
        validate_non_empty_string(format!("{context}.host"), &policy.host, errors);
        // Same fail-closed export boundary DestinationRules get: this list is
        // the ONLY thing standing between a namespace-local CORS policy and
        // another tenant's outbound routes, and
        // `virtual_service_cors_policy_exported_to_namespace` interprets it
        // through the shared evaluator rather than re-validating it.
        validate_mesh_export_to(&context, &policy.export_to, errors);
        if policy.cors.allowed_origins.is_empty() {
            errors.push(format!(
                "{context}: cors.allowed_origins must declare at least one origin matcher"
            ));
        }
        if let Err(err) =
            crate::plugins::cors::validate_origin_matcher_count(policy.cors.allowed_origins.len())
        {
            errors.push(format!("{context}: {err}"));
        }
        if policy.cors.allow_credentials == Some(true)
            && policy.cors.allowed_origins.iter().any(|origin| {
                let spec = match origin {
                    MeshCorsOriginMatch::Exact(value) if value == "*" => {
                        crate::plugins::cors::OriginMatcherSpec::AllowAll
                    }
                    MeshCorsOriginMatch::Exact(value) => {
                        crate::plugins::cors::OriginMatcherSpec::Exact(value)
                    }
                    MeshCorsOriginMatch::Prefix(value) => {
                        crate::plugins::cors::OriginMatcherSpec::Prefix(value)
                    }
                    MeshCorsOriginMatch::Regex(pattern) => {
                        crate::plugins::cors::OriginMatcherSpec::RegexPattern(pattern)
                    }
                };
                crate::plugins::cors::origin_matcher_breadth(spec)
                    != crate::plugins::cors::OriginPolicyBreadth::Strict
            })
        {
            errors.push(format!(
                "{context}: cors.allow_credentials must not be true with exact `*`, opaque exact \
                 `null`, or an effectively universal prefix/regex matcher because credentialed \
                 wildcard CORS cannot be represented safely"
            ));
        }
        for (index, origin) in policy.cors.allowed_origins.iter().enumerate() {
            match origin {
                MeshCorsOriginMatch::Exact(value) => {
                    // Synthesis projects exacts onto the cors plugin's LITERAL
                    // `{"exact": ...}` matcher (issue #3254), so a
                    // wildcard-shaped (`*.example.com`) or non-canonical
                    // (`https://Example.com:443`) value is carried faithfully
                    // rather than rejected or reinterpreted as native
                    // wildcard-subdomain syntax. Only values the plugin itself
                    // refuses are errors here — Istio's allow-all `*` is
                    // exempt because the plugin maps that one value to its
                    // wildcard policy.
                    if value != "*"
                        && let Err(err) = crate::plugins::cors::validate_literal_exact_origin(value)
                    {
                        errors.push(format!("{context}: cors.allowed_origins[{index}] {err}"));
                    }
                }
                MeshCorsOriginMatch::Prefix(value) => {
                    if let Err(err) = crate::plugins::cors::validate_origin_prefix(value) {
                        errors.push(format!("{context}: cors.allowed_origins[{index}] {err}"));
                    }
                }
                MeshCorsOriginMatch::Regex(pattern) => {
                    // Compile under the plugin's explicit byte/complexity
                    // bounds (issue #3253) — the shared gate, not a fork, so a
                    // pattern that passes here can never fail plugin
                    // construction on the data plane.
                    if let Err(err) = crate::plugins::cors::compile_origin_regex(pattern) {
                        errors.push(format!("{context}: cors.allowed_origins[{index}] {err}"));
                    }
                }
            }
        }
        // Method/header lists are copied verbatim into the synthesized `cors`
        // plugin config, whose construction rejects padded/empty values,
        // invalid HTTP methods, and invalid header
        // names — run the plugin's own admission (shared
        // `plugins::cors::{validate_method,validate_header_name}`, not a
        // fork) here so a bad token rejects the slice at the config boundary
        // instead of failing plugin-cache construction on the data plane.
        type TokenValidator = fn(&str, &str) -> Result<(), String>;
        let string_lists: [(&str, &[String], TokenValidator); 3] = [
            (
                "allowed_methods",
                &policy.cors.allowed_methods,
                crate::plugins::cors::validate_method,
            ),
            (
                "allowed_headers",
                &policy.cors.allowed_headers,
                crate::plugins::cors::validate_header_name,
            ),
            (
                "exposed_headers",
                &policy.cors.exposed_headers,
                crate::plugins::cors::validate_header_name,
            ),
        ];
        for (field, values, validate) in string_lists {
            if let Err(err) = crate::plugins::cors::validate_token_list_count(field, values.len()) {
                errors.push(format!("{context}: {err}"));
            }
            for (index, value) in values.iter().enumerate() {
                let trimmed = value.trim();
                if trimmed.is_empty() {
                    errors.push(format!(
                        "{context}: cors.{field}[{index}] must not be empty"
                    ));
                } else if trimmed.len() != value.len() {
                    errors.push(format!(
                        "{context}: cors.{field}[{index}] must not have leading/trailing whitespace"
                    ));
                } else if let Err(err) = validate(field, value) {
                    errors.push(format!("{context}: {err}"));
                }
            }
        }
    }
}

/// The mesh objects one validation pass checks.
#[derive(Clone, Copy, Default)]
struct MeshValidationSubjects<'a> {
    workloads: &'a [Workload],
    services: &'a [MeshService],
    policies: &'a [MeshPolicy],
    peer_auths: &'a [PeerAuthentication],
    service_entries: &'a [ServiceEntry],
    request_authentications: &'a [MeshRequestAuthentication],
    telemetry_resources: &'a [MeshTelemetryResource],
    destination_rules: &'a [MeshDestinationRule],
    proxy_configs: &'a [MeshProxyConfig],
    sidecars: &'a [MeshSidecar],
}

/// What a validation pass knows about the objects a subject refers to.
#[derive(Clone, Copy)]
enum MeshReferenceInventory<'a> {
    /// The whole configuration: a Service these do not list does not exist.
    /// An empty `waypoint_bindings` still proves nothing (native and file
    /// sources may omit bindings).
    Complete {
        services: &'a [MeshService],
        waypoint_bindings: &'a [MeshWaypointBinding],
    },
    /// One data plane's narrowed view: a missing Service proves nothing about
    /// a policy target, but a workload attached to another namespace's Service
    /// must still travel with the Service that authorizes it.
    Slice { services: &'a [MeshService] },
    /// A single object checked on its own: references are not judged.
    Object,
}

impl<'a> MeshReferenceInventory<'a> {
    fn waypoint_bindings(self) -> &'a [MeshWaypointBinding] {
        match self {
            Self::Complete {
                waypoint_bindings, ..
            } => waypoint_bindings,
            Self::Slice { .. } | Self::Object => &[],
        }
    }

    /// Whether a policy target naming this Service is known to be missing.
    fn service_is_missing(self, namespace: &str, name: &str) -> bool {
        match self {
            Self::Complete { services, .. } => !services
                .iter()
                .any(|service| service.namespace == namespace && service.name == name),
            Self::Slice { .. } | Self::Object => false,
        }
    }

    /// Whether a class name Ferrum does not ship as a waypoint class is known
    /// to be carried by no waypoint. Only the whole configuration can tell: a
    /// slice names its own waypoint class outside `MeshConfig`.
    fn gateway_class_is_unknown(self, name: &str) -> bool {
        match self {
            Self::Complete {
                waypoint_bindings, ..
            } => !waypoint_bindings.iter().any(|binding| {
                binding
                    .gateway_class_name
                    .as_deref()
                    .is_some_and(|class| class == name)
            }),
            Self::Slice { .. } | Self::Object => false,
        }
    }

    /// The Services a cross-namespace workload attachment must be listed by,
    /// or `None` when this pass does not judge attachments.
    fn attachment_services(self) -> Option<&'a [MeshService]> {
        match self {
            Self::Complete { services, .. } | Self::Slice { services } => Some(services),
            Self::Object => None,
        }
    }
}

/// One mesh object, for [`validate_mesh_object`].
#[derive(Clone, Copy)]
pub(crate) enum MeshObjectRef<'a> {
    Workload(&'a Workload),
    Service(&'a MeshService),
    Policy(&'a MeshPolicy),
    PeerAuthentication(&'a PeerAuthentication),
    ServiceEntry(&'a ServiceEntry),
    RequestAuthentication(&'a MeshRequestAuthentication),
    Telemetry(&'a MeshTelemetryResource),
    DestinationRule(&'a MeshDestinationRule),
    ProxyConfig(&'a MeshProxyConfig),
    Sidecar(&'a MeshSidecar),
    VirtualServiceCorsPolicy(&'a MeshVirtualServiceCorsPolicy),
    VirtualServiceHttpRoutes(&'a MeshVirtualServiceHttpRoutes),
}

/// Validate one normalized mesh object with exactly the checks
/// [`MeshConfig::validate`] applies to it, so a producer can refuse the object
/// that would make a data plane refuse its whole slice.
///
/// References to other objects (a policy's `targetRefs`, a workload's
/// cross-namespace Service) are not judged here: the producer resolves them
/// against its own inventory, and [`MeshConfig::validate_slice`] drops or
/// tolerates them per data plane.
pub(crate) fn validate_mesh_object(
    object: MeshObjectRef<'_>,
    istio_root_namespace: &str,
) -> Vec<String> {
    use std::slice::from_ref;

    let mut subjects = MeshValidationSubjects::default();
    match object {
        MeshObjectRef::Workload(workload) => subjects.workloads = from_ref(workload),
        MeshObjectRef::Service(service) => subjects.services = from_ref(service),
        MeshObjectRef::Policy(policy) => subjects.policies = from_ref(policy),
        MeshObjectRef::PeerAuthentication(policy) => subjects.peer_auths = from_ref(policy),
        MeshObjectRef::ServiceEntry(entry) => subjects.service_entries = from_ref(entry),
        MeshObjectRef::RequestAuthentication(policy) => {
            subjects.request_authentications = from_ref(policy)
        }
        MeshObjectRef::Telemetry(telemetry) => subjects.telemetry_resources = from_ref(telemetry),
        MeshObjectRef::DestinationRule(rule) => subjects.destination_rules = from_ref(rule),
        MeshObjectRef::ProxyConfig(config) => subjects.proxy_configs = from_ref(config),
        MeshObjectRef::Sidecar(sidecar) => subjects.sidecars = from_ref(sidecar),
        MeshObjectRef::VirtualServiceCorsPolicy(policy) => {
            let mut errors = Vec::new();
            validate_virtual_service_cors_policies(from_ref(policy), &mut errors);
            return errors;
        }
        MeshObjectRef::VirtualServiceHttpRoutes(routes) => {
            let mut errors = Vec::new();
            validate_virtual_service_http_routes(from_ref(routes), &mut errors);
            return errors;
        }
    }
    validate_mesh_config_internal(
        &subjects,
        MeshReferenceInventory::Object,
        istio_root_namespace,
        None,
        None,
    )
}

fn validate_mesh_config_internal(
    subjects: &MeshValidationSubjects<'_>,
    references: MeshReferenceInventory<'_>,
    istio_root_namespace: &str,
    trust_bundles: Option<&TrustBundleSet>,
    multi_cluster: Option<&MultiClusterConfig>,
) -> Vec<String> {
    let MeshValidationSubjects {
        workloads,
        services,
        policies,
        peer_auths,
        service_entries,
        request_authentications,
        telemetry_resources,
        destination_rules,
        proxy_configs,
        sidecars,
    } = *subjects;
    let mut errors = Vec::new();

    // Workloads
    for wl in workloads {
        if wl.spiffe_id.trust_domain() != &wl.trust_domain {
            errors.push(format!(
                "Workload {:?}: spiffe_id trust domain {:?} does not match \
                 workload trust_domain {:?}",
                wl.spiffe_id,
                wl.spiffe_id.trust_domain(),
                wl.trust_domain
            ));
        }
        validate_non_empty_string(
            format!("Workload {:?}.namespace", wl.spiffe_id),
            &wl.namespace,
            &mut errors,
        );
        validate_non_empty_string(
            format!("Workload {:?}.service_name", wl.spiffe_id),
            &wl.service_name,
            &mut errors,
        );
        if let Some(service_namespace) = wl.service_namespace.as_deref() {
            if service_namespace.trim().is_empty() {
                errors.push(format!(
                    "Workload {:?}.service_namespace: must not be empty when set",
                    wl.spiffe_id
                ));
            } else if service_namespace != wl.namespace
                && let Some(services) = references.attachment_services()
            {
                // Cross-namespace attachment is only valid when an authoritative
                // MeshService in the target namespace names this workload. A bare
                // service_namespace stamp without membership is fail-closed so
                // native/xDS/file authors cannot spoof attachment via the field
                // alone (K8s stamping already requires ReferenceGrant + Service).
                let authorized = services.iter().any(|svc| {
                    svc.namespace == service_namespace
                        && svc.name == wl.service_name
                        && svc
                            .workloads
                            .iter()
                            .any(|reference| reference.spiffe_id == wl.spiffe_id)
                });
                if !authorized {
                    errors.push(format!(
                        "Workload {:?}.service_namespace: cross-namespace attachment to \
                         {:?}/{:?} requires that MeshService to list this workload SPIFFE id",
                        wl.spiffe_id, service_namespace, wl.service_name
                    ));
                }
            }
        }
        for (i, address) in wl.addresses.iter().enumerate() {
            if address.trim().is_empty() {
                errors.push(format!(
                    "Workload {:?}.addresses[{}]: address must not be empty",
                    wl.spiffe_id, i
                ));
            }
        }
        for (i, port) in wl.ports.iter().enumerate() {
            validate_non_zero_port(
                format!("Workload {:?}.ports[{}].port", wl.spiffe_id, i),
                port.port,
                &mut errors,
            );
        }
        if let Some(weight) = wl.weight
            && weight > crate::config::types::MAX_TARGET_WEIGHT
        {
            errors.push(format!(
                "Workload {:?}.weight ({weight}) exceeds maximum {}",
                wl.spiffe_id,
                crate::config::types::MAX_TARGET_WEIGHT
            ));
        }
        if wl
            .network
            .as_deref()
            .is_some_and(|value| value.trim().is_empty())
        {
            errors.push(format!(
                "Workload {:?}: network must not be empty when set",
                wl.spiffe_id
            ));
        }
        if wl
            .cluster
            .as_deref()
            .is_some_and(|value| value.trim().is_empty())
        {
            errors.push(format!(
                "Workload {:?}: cluster must not be empty when set",
                wl.spiffe_id
            ));
        }
        if let Some(endpoint) = &wl.node_waypoint {
            validate_non_empty_string(
                format!("Workload {:?}.node_waypoint.address", wl.spiffe_id),
                &endpoint.address,
                &mut errors,
            );
            validate_non_zero_port(
                format!("Workload {:?}.node_waypoint.hbone_port", wl.spiffe_id),
                endpoint.hbone_port,
                &mut errors,
            );
            if endpoint
                .node_name
                .as_deref()
                .is_some_and(|value| value.trim().is_empty())
            {
                errors.push(format!(
                    "Workload {:?}.node_waypoint.node_name: must not be empty when set",
                    wl.spiffe_id
                ));
            }
            if endpoint
                .node_uid
                .as_deref()
                .is_some_and(|value| value.trim().is_empty())
            {
                errors.push(format!(
                    "Workload {:?}.node_waypoint.node_uid: must not be empty when set",
                    wl.spiffe_id
                ));
            }
            if endpoint
                .network
                .as_deref()
                .is_some_and(|value| value.trim().is_empty())
            {
                errors.push(format!(
                    "Workload {:?}.node_waypoint.network: must not be empty when set",
                    wl.spiffe_id
                ));
            }
            if endpoint
                .cluster
                .as_deref()
                .is_some_and(|value| value.trim().is_empty())
            {
                errors.push(format!(
                    "Workload {:?}.node_waypoint.cluster: must not be empty when set",
                    wl.spiffe_id
                ));
            }
        }
    }

    // Services
    for svc in services {
        validate_non_empty_string("MeshService.name".to_string(), &svc.name, &mut errors);
        validate_non_empty_string(
            format!("MeshService {:?}.namespace", svc.name),
            &svc.namespace,
            &mut errors,
        );
        for (i, port) in svc.ports.iter().enumerate() {
            validate_non_zero_port(
                format!("MeshService {:?}.ports[{}].port", svc.name, i),
                port.port,
                &mut errors,
            );
            match &port.target_port {
                Some(ServiceTargetPort::Number(0)) => errors.push(format!(
                    "MeshService {:?}.ports[{}].target_port: numeric targetPort must be greater than 0",
                    svc.name, i
                )),
                Some(ServiceTargetPort::Name(name)) if name.trim().is_empty() => errors.push(format!(
                    "MeshService {:?}.ports[{}].target_port: named targetPort must not be empty",
                    svc.name, i
                )),
                _ => {}
            }
        }
        for port in svc.protocol_overrides.keys() {
            validate_non_zero_port(
                format!(
                    "MeshService {:?}.protocol_overrides[\"{}\"]",
                    svc.name, port
                ),
                *port,
                &mut errors,
            );
        }
        for (i, vip) in svc.cluster_ips.iter().enumerate() {
            if vip.parse::<std::net::IpAddr>().is_err() {
                errors.push(format!(
                    "MeshService {:?}.cluster_ips[{}]: {:?} is not a valid IP address \
                     (headless services should omit cluster_ips, not carry `None`)",
                    svc.name, i, vip
                ));
            }
        }
    }

    // Policies
    for policy in policies {
        validate_non_empty_string("MeshPolicy.name".to_string(), &policy.name, &mut errors);
        validate_non_empty_string(
            format!("MeshPolicy {:?}.namespace", policy.name),
            &policy.namespace,
            &mut errors,
        );
        validate_mesh_policy_target_refs_scope(
            &MeshPolicyTargetRefsIdentity {
                resource_kind: "MeshPolicy",
                resource_name: &policy.name,
                policy_namespace: &policy.namespace,
            },
            &policy.scope,
            references,
            istio_root_namespace,
            &mut errors,
        );
        for (i, rule) in policy.rules.iter().enumerate() {
            validate_mesh_rule_request_matchers(&policy.name, i, rule, &mut errors);
            if rule.when.len() > MAX_MESH_RULE_CONDITIONS {
                errors.push(format!(
                    "MeshPolicy {:?}.rules[{}].when must have at most \
                     {MAX_MESH_RULE_CONDITIONS} entries",
                    policy.name, i
                ));
            }
            for (j, condition) in rule.when.iter().take(MAX_MESH_RULE_CONDITIONS).enumerate() {
                if let Err(issues) = validate_mesh_condition(condition) {
                    for issue in issues {
                        errors.push(format!(
                            "MeshPolicy {:?}.rules[{}].when[{}].{} {}",
                            policy.name,
                            i,
                            j,
                            issue.mesh_path(),
                            issue.mesh_reason()
                        ));
                    }
                }
            }
        }
    }

    // PeerAuthentications
    for pa in peer_auths {
        validate_non_empty_string("PeerAuthentication.name".to_string(), &pa.name, &mut errors);
        validate_non_empty_string(
            format!("PeerAuthentication {:?}.namespace", pa.name),
            &pa.namespace,
            &mut errors,
        );
        reject_unsupported_target_refs_scope(
            "PeerAuthentication",
            &pa.name,
            &pa.scope,
            &mut errors,
        );
        for port in pa.port_overrides.keys() {
            validate_non_zero_port(
                format!(
                    "PeerAuthentication {:?}.port_overrides[\"{}\"]",
                    pa.name, port
                ),
                *port,
                &mut errors,
            );
        }
        if !pa.mtls_mode.is_peer_auth_mode() {
            errors.push(format!(
                "PeerAuthentication {:?}: mtls_mode \"{:?}\" is invalid for server-side policy",
                pa.name, pa.mtls_mode
            ));
        }
        for (port, mode) in &pa.port_overrides {
            if !mode.is_peer_auth_mode() {
                errors.push(format!(
                    "PeerAuthentication {:?}: port_overrides[\"{port}\"] mode \"{mode:?}\" is \
                     invalid for server-side policy",
                    pa.name
                ));
            }
        }
    }

    // RequestAuthentications
    for ra in request_authentications {
        validate_non_empty_string(
            "MeshRequestAuthentication.name".to_string(),
            &ra.name,
            &mut errors,
        );
        validate_non_empty_string(
            format!("MeshRequestAuthentication {:?}.namespace", ra.name),
            &ra.namespace,
            &mut errors,
        );
        reject_unsupported_target_refs_scope(
            "MeshRequestAuthentication",
            &ra.name,
            &ra.scope,
            &mut errors,
        );
        for (i, rule) in ra.jwt_rules.iter().enumerate() {
            if rule.issuer.trim().is_empty() {
                errors.push(format!(
                    "MeshRequestAuthentication {:?} jwt_rules[{}]: issuer must not be empty",
                    ra.name, i
                ));
            }
            if rule.jwks_uri.is_none() && rule.jwks.is_none() {
                errors.push(format!(
                    "MeshRequestAuthentication {:?} jwt_rules[{}]: one of jwks_uri or jwks is required",
                    ra.name, i
                ));
            }
            // Fail closed on an unusable claim-output mapping: the runtime
            // treats every declared header as gateway-owned and strips it from
            // inbound requests, so admitting a mapping the plugin would refuse
            // at construction would silently leave the header client-forgeable.
            let claim_headers =
                validate_mesh_jwt_output_claim_headers(&rule.output_claim_to_headers);
            if let Err(error) = claim_headers {
                errors.push(format!(
                    "MeshRequestAuthentication {:?} jwt_rules[{}]: {error}",
                    ra.name, i
                ));
            }
        }
    }

    // ServiceEntries
    for se in service_entries {
        validate_non_empty_string("ServiceEntry.name".to_string(), &se.name, &mut errors);
        // An empty namespace makes the entry visible to no workload
        // (accepted-but-inert), so reject it like every other namespaced
        // resource.
        validate_non_empty_string(
            format!("ServiceEntry {:?}.namespace", se.name),
            &se.namespace,
            &mut errors,
        );
        if se.hosts.is_empty() {
            errors.push(format!(
                "ServiceEntry {:?}: hosts must not be empty",
                se.name
            ));
        }
        for (i, port) in se.ports.iter().enumerate() {
            validate_non_zero_port(
                format!("ServiceEntry {:?}.ports[{}].port", se.name, i),
                port.port,
                &mut errors,
            );
        }
        for (i, endpoint) in se.endpoints.iter().enumerate() {
            validate_non_empty_string(
                format!("ServiceEntry {:?}.endpoints[{}].address", se.name, i),
                &endpoint.address,
                &mut errors,
            );
            for (name, port) in &endpoint.ports {
                validate_non_zero_port(
                    format!(
                        "ServiceEntry {:?}.endpoints[{}].ports[{:?}]",
                        se.name, i, name
                    ),
                    *port,
                    &mut errors,
                );
            }
            if let Some(weight) = endpoint.weight
                && weight > crate::config::types::MAX_TARGET_WEIGHT
            {
                errors.push(format!(
                    "ServiceEntry {:?}.endpoints[{}].weight ({weight}) exceeds maximum {}",
                    se.name,
                    i,
                    crate::config::types::MAX_TARGET_WEIGHT
                ));
            }
        }
        // `NONE` forwards to the address the client dialed, so declared
        // endpoints could never be used (Istio refuses the pair too).
        if se.resolution == Resolution::None && !se.endpoints.is_empty() {
            errors.push(format!(
                "ServiceEntry {:?}: endpoints are only valid when resolution is static or dns",
                se.name
            ));
        }
        if se.endpoints.is_empty()
            && let Some(selector) = se.workload_selector.as_ref()
        {
            if let Some(selector_ns) = selector.namespace.as_deref()
                && selector_ns != se.namespace
            {
                errors.push(format!(
                    "ServiceEntry {:?}: workload_selector.namespace ({selector_ns:?}) must match ServiceEntry namespace ({:?})",
                    se.name, se.namespace
                ));
            }
            let mut seen_port_keys = std::collections::HashSet::new();
            for se_port in &se.ports {
                if let Some(key) = service_port_endpoint_map_key(se_port)
                    && !seen_port_keys.insert(key)
                {
                    errors.push(format!(
                        "ServiceEntry {:?}: duplicate port key {:?} is not allowed with workload_selector",
                        se.name, key
                    ));
                }
            }
        }
        // Export visibility is security-relevant (issue #2465): an
        // unsupported or self-conflicting list must reject the config rather
        // than be interpreted, so a typo can never widen a namespace-local
        // entry into a mesh-wide one.
        validate_mesh_export_to(
            &format!("ServiceEntry {:?}", se.name),
            &se.export_to,
            &mut errors,
        );
    }

    // Telemetry
    for telemetry in telemetry_resources {
        validate_non_empty_string(
            "MeshTelemetryResource.name".to_string(),
            &telemetry.name,
            &mut errors,
        );
        validate_non_empty_string(
            format!("MeshTelemetryResource {:?}.namespace", telemetry.name),
            &telemetry.namespace,
            &mut errors,
        );
        reject_unsupported_target_refs_scope(
            "MeshTelemetryResource",
            &telemetry.name,
            &telemetry.scope,
            &mut errors,
        );
        if let Some(tracing) = telemetry.config.tracing.as_ref() {
            validate_percentage(
                format!(
                    "MeshTelemetryResource {:?}.config.tracing.sampling_percentage",
                    telemetry.name
                ),
                tracing.sampling_percentage,
                &mut errors,
            );
        }
    }

    // DestinationRules
    for dr in destination_rules {
        validate_non_empty_string(
            "MeshDestinationRule.name".to_string(),
            &dr.name,
            &mut errors,
        );
        validate_non_empty_string(
            format!("MeshDestinationRule {:?}.namespace", dr.name),
            &dr.namespace,
            &mut errors,
        );
        validate_non_empty_string(
            format!("MeshDestinationRule {:?}.host", dr.name),
            &dr.host,
            &mut errors,
        );
        // Export visibility is security-relevant (issue #2465): an
        // unsupported or self-conflicting list must reject the config rather
        // than be interpreted, so a typo can never widen a namespace-local
        // rule into a mesh-wide one.
        validate_mesh_export_to(
            &format!("MeshDestinationRule {:?}", dr.name),
            &dr.export_to,
            &mut errors,
        );
        validate_destination_rule_tls_reference_scope(dr, istio_root_namespace, &mut errors);
        // Validate top-level trafficPolicy boundary fields (outlier-detection
        // ranges, client-TLS mode/cert consistency) that the K8s translator
        // enforces but the native/file/xDS slice path otherwise skips.
        if let Some(policy) = dr.traffic_policy.as_ref() {
            validate_mesh_traffic_policy(
                format!("MeshDestinationRule {:?}.traffic_policy", dr.name),
                policy,
                &mut errors,
            );
        }
        // `http1MaxPendingRequests` is honestly reinterpreted by the limiter as
        // a per-logical-destination `(namespace, upstream/Service identity,
        // policy port, selected subset)` concurrent in-flight H1 gate, where
        // `Some(0)` would shed every request.
        // Native/file/xDS slices bypass K8s translation, so apply the same
        // field-specific validation here. (`maxRetries: 0` is valid and
        // disables an existing retry policy for the destination.)
        // Walk every place a `connectionPool.http` block can ride a DR:
        // top-level `trafficPolicy`, per-port `portLevelSettings`, and each
        // `subsets[].trafficPolicy`.
        validate_dr_connection_pool(
            &format!("MeshDestinationRule {:?}.traffic_policy", dr.name),
            dr.traffic_policy.as_ref(),
            &mut errors,
        );
        for (port, policy) in &dr.port_level_settings {
            validate_non_zero_port(
                format!(
                    "MeshDestinationRule {:?}.port_level_settings[\"{}\"]",
                    dr.name, port
                ),
                *port,
                &mut errors,
            );
            validate_mesh_traffic_policy(
                format!(
                    "MeshDestinationRule {:?}.port_level_settings[\"{}\"]",
                    dr.name, port
                ),
                policy,
                &mut errors,
            );
            validate_dr_connection_pool(
                &format!(
                    "MeshDestinationRule {:?}.port_level_settings[\"{}\"]",
                    dr.name, port
                ),
                Some(policy),
                &mut errors,
            );
        }
        for (i, subset) in dr.subsets.iter().enumerate() {
            validate_non_empty_string(
                format!("MeshDestinationRule {:?}.subsets[{}].name", dr.name, i),
                &subset.name,
                &mut errors,
            );
            if let Some(policy) = subset.traffic_policy.as_ref() {
                validate_mesh_traffic_policy(
                    format!(
                        "MeshDestinationRule {:?}.subsets[{}].traffic_policy",
                        dr.name, i
                    ),
                    policy,
                    &mut errors,
                );
            }
            validate_dr_connection_pool(
                &format!(
                    "MeshDestinationRule {:?}.subsets[{}].traffic_policy",
                    dr.name, i
                ),
                subset.traffic_policy.as_ref(),
                &mut errors,
            );
        }
    }

    // ProxyConfigs
    for proxy_config in proxy_configs {
        validate_non_empty_string(
            "MeshProxyConfig.name".to_string(),
            &proxy_config.name,
            &mut errors,
        );
        validate_non_empty_string(
            format!("MeshProxyConfig {:?}.namespace", proxy_config.name),
            &proxy_config.namespace,
            &mut errors,
        );
        reject_unsupported_target_refs_scope(
            "MeshProxyConfig",
            &proxy_config.name,
            &proxy_config.scope,
            &mut errors,
        );
        validate_percentage(
            format!("MeshProxyConfig {:?}.tracing_sampling", proxy_config.name),
            proxy_config.tracing_sampling,
            &mut errors,
        );
    }

    // Sidecars
    for sidecar in sidecars {
        validate_non_empty_string("MeshSidecar.name".to_string(), &sidecar.name, &mut errors);
        validate_non_empty_string(
            format!("MeshSidecar {:?}.namespace", sidecar.name),
            &sidecar.namespace,
            &mut errors,
        );
        for (i, egress) in sidecar.egress.iter().enumerate() {
            if egress.hosts.is_empty() {
                errors.push(format!(
                    "MeshSidecar {:?}.egress[{}].hosts must not be empty",
                    sidecar.name, i
                ));
            }
            for (j, host) in egress.hosts.iter().enumerate() {
                if !is_valid_sidecar_host_pattern(host) {
                    errors.push(format!(
                        "MeshSidecar {:?}.egress[{}].hosts[{}] {:?} is not a valid Sidecar host pattern",
                        sidecar.name, i, j, host
                    ));
                }
            }
            if let Some(port) = egress.port {
                validate_non_zero_port(
                    format!("MeshSidecar {:?}.egress[{}].port", sidecar.name, i),
                    port,
                    &mut errors,
                );
            }
        }
        // Ingress listeners: the listener port is a mandatory structural field.
        // The `defaultEndpoint` routability decision — empty, Unix sockets,
        // unrecognized/`Udp` protocols, arbitrary IPs — is NOT a validation error
        // (Istio allows omitting `defaultEndpoint`): those entries are accepted,
        // reported as deferred by the status writer, and skipped fail-closed at
        // materialization. Recognized HTTP and stream protocols are modeled.
        for (i, ingress) in sidecar.ingress.iter().enumerate() {
            validate_non_zero_port(
                format!("MeshSidecar {:?}.ingress[{}].port", sidecar.name, i),
                ingress.port,
                &mut errors,
            );
        }
    }

    // Trust bundles
    if let Some(tb_set) = trust_bundles {
        if tb_set.local.x509_authorities.is_empty() && tb_set.local.jwt_authorities.is_empty() {
            errors.push(format!(
                "TrustBundleSet.local for trust domain {:?} has no authorities",
                tb_set.local.trust_domain
            ));
        }
        if let Err(e) = tb_set.local.decode_x509_authorities() {
            errors.push(format!("TrustBundleSet.local: {e}"));
        }
        let mut seen_trust_domains = HashSet::from([tb_set.local.trust_domain.clone()]);
        for fed in &tb_set.federated {
            if !seen_trust_domains.insert(fed.trust_domain.clone()) {
                errors.push(format!(
                    "TrustBundleSet.federated[{:?}]: duplicate trust domain",
                    fed.trust_domain
                ));
            }
            if fed.x509_authorities.is_empty() && fed.jwt_authorities.is_empty() {
                errors.push(format!(
                    "TrustBundleSet.federated[{:?}]: no authorities",
                    fed.trust_domain
                ));
            }
            if let Err(e) = fed.decode_x509_authorities() {
                errors.push(format!(
                    "TrustBundleSet.federated[{:?}]: {e}",
                    fed.trust_domain
                ));
            }
        }
    }

    if let Some(multi_cluster) = multi_cluster {
        validate_multi_cluster(multi_cluster, trust_bundles, &mut errors);
    }

    errors
}

/// Reject `PolicyScope::TargetRefs` on shared-scope consumers that do not yet
/// implement end-to-end targetRefs attachment (PeerAuthentication,
/// RequestAuthentication, Telemetry, ProxyConfig). AuthorizationPolicy /
/// MeshPolicy validate attachments separately.
fn reject_unsupported_target_refs_scope(
    resource_kind: &str,
    resource_name: &str,
    scope: &PolicyScope,
    errors: &mut Vec<String>,
) {
    if matches!(scope, PolicyScope::TargetRefs { .. }) {
        errors.push(format!(
            "{resource_kind} {resource_name:?}: PolicyScope::target_refs is not supported; \
             only AuthorizationPolicy/MeshPolicy implement targetRefs attachment"
        ));
    }
}

/// Immutable resource/policy identity used by targetRefs scope diagnostics.
struct MeshPolicyTargetRefsIdentity<'a> {
    resource_kind: &'a str,
    resource_name: &'a str,
    policy_namespace: &'a str,
}

/// Fail-closed validation for AuthorizationPolicy / MeshPolicy `targetRefs`.
///
/// Mirrors the Istio AuthorizationPolicy support contract at the native/file
/// boundary so a hand-authored `MeshConfig` cannot express something the K8s
/// translator refuses:
///
/// * `Service` and `Gateway` attachments are **same namespace as the owning
///   policy**. Istio lists both as same-namespace only, and Ferrum's CP
///   namespace filter (`resource_owner_can_apply_to_namespace`) would drop a
///   cross-namespace attachment before it ever reached the target DP slice —
///   an accepted-but-inert security policy.
/// * `GatewayClass` is cluster-scoped and only the Istio **root namespace** may
///   own such a policy. This is an **ownership** rule, so it hard-fails even
///   alongside a valid sibling attachment (see below).
/// * A missing / inapplicable sibling attachment must **not** invalidate the
///   whole policy when another attachment is still valid and applicable —
///   retention is OR and runtime matching stays exact, so an unmatched arm
///   never becomes a wildcard. A policy whose *every* attachment is
///   unresolved still fails closed rather than silently broadening.
///   Deferral covers **inventory** misses only (an absent Service / Gateway
///   named by exact `(namespace, name)`, which nothing can match). Structural
///   and ownership refusals — malformed fields, cross-namespace
///   Service/Gateway, unsupported class names, and non-root `GatewayClass`
///   ownership — are always hard errors, because those arms stay live and
///   matchable in the retained scope.
/// * A target or class is only missing where the inventory can prove it
///   ([`MeshReferenceInventory`]). A data plane rebuilds `MeshConfig` from a
///   slice that carries no bindings and only the Services it may see, so there
///   an absent Service, Gateway or class is not an error: matching stays
///   exact, and the arm applies to nothing.
fn validate_mesh_policy_target_refs_scope(
    identity: &MeshPolicyTargetRefsIdentity<'_>,
    scope: &PolicyScope,
    references: MeshReferenceInventory<'_>,
    istio_root_namespace: &str,
    errors: &mut Vec<String>,
) {
    let waypoint_bindings = references.waypoint_bindings();
    let PolicyScope::TargetRefs { attachments } = scope else {
        return;
    };
    let context = format!(
        "{} {:?}.scope.target_refs",
        identity.resource_kind, identity.resource_name
    );
    let policy_namespace = identity.policy_namespace;
    if attachments.is_empty() {
        errors.push(format!(
            "{context}: attachments must not be empty (targeted policies fail closed)"
        ));
        return;
    }
    if attachments.len() > MAX_POLICY_TARGET_REFS {
        errors.push(format!(
            "{context}: supports at most {MAX_POLICY_TARGET_REFS} attachments"
        ));
    }

    // Inventory-miss failures are deferred: one unresolved arm must not reject
    // a mixed policy that still has a valid applicable target. Emit them only
    // when *no* attachment remains valid, so an all-invalid policy cannot
    // silently broaden. Structural and ownership refusals are NOT deferred —
    // those arms remain live and matchable in the retained scope.
    let mut valid_attachments = 0usize;
    let mut unresolved: Vec<String> = Vec::new();

    for (index, attachment) in attachments.iter().enumerate() {
        let path = format!("{context}[{index}]");
        match attachment {
            PolicyTargetAttachment::Service { namespace, name }
            | PolicyTargetAttachment::Gateway { namespace, name } => {
                let kind = match attachment {
                    PolicyTargetAttachment::Service { .. } => "Service",
                    _ => "Gateway",
                };
                let errors_before = errors.len();
                validate_non_empty_string(format!("{path}.namespace"), namespace, errors);
                validate_bounded_string(
                    format!("{path}.namespace"),
                    namespace,
                    MAX_POLICY_TARGET_REF_NAMESPACE_LEN,
                    errors,
                );
                validate_non_empty_string(format!("{path}.name"), name, errors);
                validate_bounded_string(
                    format!("{path}.name"),
                    name,
                    MAX_POLICY_TARGET_REF_NAME_LEN,
                    errors,
                );
                if errors.len() > errors_before {
                    continue;
                }
                if namespace != policy_namespace {
                    errors.push(format!(
                        "{path}: {kind} {namespace:?}/{name:?} is in another namespace; \
                         Istio AuthorizationPolicy targetRefs to {kind} are same-namespace only \
                         (policy namespace {policy_namespace:?})"
                    ));
                    continue;
                }
                let is_service = matches!(attachment, PolicyTargetAttachment::Service { .. });
                if is_service {
                    if references.service_is_missing(namespace, name) {
                        unresolved.push(format!(
                            "{path}: Service {namespace:?}/{name:?} was not found in services; \
                             targeted policies fail closed when the target is missing"
                        ));
                    } else {
                        valid_attachments += 1;
                    }
                } else if waypoint_bindings.is_empty() {
                    // No bindings inventory on this validation path (typical DP
                    // slice reconstruction). Presence cannot be proven or
                    // disproven; runtime attachment matching remains exact and
                    // fail-closed.
                    valid_attachments += 1;
                } else if waypoint_bindings
                    .iter()
                    .any(|binding| binding.namespace == *namespace && binding.name == *name)
                {
                    valid_attachments += 1;
                } else {
                    unresolved.push(format!(
                        "{path}: Gateway {namespace:?}/{name:?} was not found in \
                         waypoint_bindings; targeted policies fail closed when the \
                         target is missing"
                    ));
                }
            }
            PolicyTargetAttachment::GatewayClass { name } => {
                let errors_before = errors.len();
                validate_non_empty_string(format!("{path}.name"), name, errors);
                validate_bounded_string(
                    format!("{path}.name"),
                    name,
                    MAX_POLICY_TARGET_REF_NAME_LEN,
                    errors,
                );
                if errors.len() > errors_before {
                    continue;
                }
                // GatewayClass is cluster-scoped: only the root namespace may
                // own a class-wide policy. An empty configured root namespace
                // means the caller has no root-namespace concept (the
                // trust-bundle-only `validate_mesh_config` entrypoint), so the
                // ownership rule is not evaluated there.
                //
                // This is an ownership refusal, NOT an inventory miss, so it is
                // never deferred: the class exists and is supported, and
                // `WaypointAttachment::matches` compares the class name ALONE
                // (no namespace, no Gateway name). A retained non-root arm is
                // therefore a live cluster-wide wildcard over every waypoint of
                // that class, not an arm that simply fails to resolve. Deferring
                // it would let any namespace buy class-wide reach by pairing it
                // with one valid same-namespace Service arm — exactly what the
                // K8s translator rejects unconditionally (`istio.rs`).
                if !istio_root_namespace.is_empty() && policy_namespace != istio_root_namespace {
                    errors.push(format!(
                        "{path}: GatewayClass attachments must be owned by a policy in the Istio \
                         root namespace ({istio_root_namespace:?}), not {policy_namespace:?}"
                    ));
                    continue;
                }
                if !is_supported_waypoint_gateway_class_name(name)
                    && references.gateway_class_is_unknown(name)
                {
                    // Unsupported class name is a structural refusal, not an
                    // inventory miss — always hard-fail.
                    errors.push(format!(
                        "{path}: GatewayClass {name:?} is unsupported; \
                         Ferrum accepts istio-waypoint/ferrum-waypoint class attachments"
                    ));
                    continue;
                }
                valid_attachments += 1;
            }
        }
    }

    if valid_attachments == 0 {
        errors.extend(unresolved);
    }
}

/// What [`validate_mesh_rule_request_matchers`] tells an operator whose identity
/// glob it refuses.
const IDENTITY_GLOB_GRAMMAR: &str = "`*` is the only wildcard; `?`, `[`, and `]` are not supported";

/// Whether a source identity glob uses `?`, `[`, or `]`.
///
/// `*` is the only wildcard, and none of these three can occur in a SPIFFE ID, a
/// namespace, or a trust domain, so a glob that contains one is refused.
fn has_unsupported_identity_glob(pattern: &str) -> bool {
    pattern.contains(['?', '[', ']'])
}

/// Whether a `to.methods` / `to.not_methods` value is an exact method, `*`,
/// `<prefix>*`, or `*<suffix>`. The literal part has to be an HTTP method token,
/// or no request method matches it.
pub(crate) fn is_valid_request_match_method_pattern(pattern: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    let literal = pattern
        .strip_prefix('*')
        .or_else(|| pattern.strip_suffix('*'))
        .unwrap_or(pattern);
    // A `*` is a token character, but only one at either end is a wildcard.
    !literal.contains('*') && crate::plugins::mesh_route_dispatch::is_method_token(literal)
}

/// Whether a path pattern contains an Istio path template operator.
fn has_path_template(pattern: &str) -> bool {
    pattern.contains("{*}") || pattern.contains("{**}")
}

/// Per-rule `from` / `to` matcher validation shared by the native mesh-config
/// boundary ([`MeshConfig::validate`]) and the `mesh_authz` plugin's own
/// construction gate ([`validate_mesh_policy_request_matchers`]).
///
/// Every refusal here is a matcher that Ferrum cannot apply as written: an
/// empty `from[{}]` / `to[{}]` entry, an identity glob with an unsupported
/// wildcard, an invalid method pattern, a path template, a `to.headers`
/// pseudo-header, an invalid host pattern, or an impossible port pattern. The
/// rule is refused at admission, whatever the action of its policy.
fn validate_mesh_rule_request_matchers(
    policy_name: &str,
    i: usize,
    rule: &MeshRule,
    errors: &mut Vec<String>,
) {
    for (j, principal) in rule.from.iter().enumerate() {
        if principal.spiffe_id_pattern.is_none()
            && principal.namespace_pattern.is_none()
            && principal.trust_domain.is_none()
            && principal.trust_domain_pattern.is_none()
        {
            errors.push(format!(
                "MeshPolicy {:?}.rules[{}].from[{}]: at least one \
                 of spiffe_id_pattern/namespace_pattern/trust_domain/\
                 trust_domain_pattern must be set",
                policy_name, i, j
            ));
        }
        for (field, pattern) in [
            ("spiffe_id_pattern", &principal.spiffe_id_pattern),
            ("namespace_pattern", &principal.namespace_pattern),
            ("trust_domain_pattern", &principal.trust_domain_pattern),
        ] {
            if let Some(pat) = pattern
                && (has_unsupported_identity_glob(pat) || glob::Pattern::new(pat).is_err())
            {
                errors.push(format!(
                    "MeshPolicy {policy_name:?}.rules[{i}].from[{j}].{field} \
                     {pat:?} is not a valid glob ({IDENTITY_GLOB_GRAMMAR})"
                ));
            }
        }
    }
    let negation = &rule.source_negation;
    for (field, patterns) in [
        ("not_spiffe_id_patterns", &negation.not_spiffe_id_patterns),
        ("not_namespace_patterns", &negation.not_namespace_patterns),
        (
            "not_trust_domain_patterns",
            &negation.not_trust_domain_patterns,
        ),
    ] {
        for (j, pat) in patterns.iter().enumerate() {
            if has_unsupported_identity_glob(pat) {
                errors.push(format!(
                    "MeshPolicy {policy_name:?}.rules[{i}].source_negation.{field}[{j}] \
                     {pat:?} is not a valid glob ({IDENTITY_GLOB_GRAMMAR})"
                ));
            }
        }
    }
    for (j, request) in rule.to.iter().enumerate() {
        let any_method = !request.methods.is_empty();
        let any_path = !request.paths.is_empty();
        let any_host = !request.hosts.is_empty();
        let any_header = !request.headers.is_empty();
        let any_port = !request.ports.is_empty() || !request.port_patterns.is_empty();
        let any_not = !request.not_methods.is_empty()
            || !request.not_paths.is_empty()
            || !request.not_hosts.is_empty()
            || !request.not_ports.is_empty()
            || !request.not_port_patterns.is_empty();
        if !(any_method || any_path || any_host || any_header || any_port || any_not) {
            errors.push(format!(
                "MeshPolicy {:?}.rules[{}].to[{}]: at least one of \
                 methods/paths/hosts/headers/ports or their negated \
                 counterparts must be non-empty",
                policy_name, i, j
            ));
        }
        for (field, patterns) in [
            ("methods", &request.methods),
            ("not_methods", &request.not_methods),
        ] {
            for (k, pattern) in patterns.iter().enumerate() {
                if !is_valid_request_match_method_pattern(pattern) {
                    errors.push(format!(
                        "MeshPolicy {policy_name:?}.rules[{i}].to[{j}].{field}[{k}] \
                         {pattern:?} is not a valid method pattern \
                         (expected a method, `*`, `<prefix>*`, or `*<suffix>`)"
                    ));
                }
            }
        }
        // Path templates are not supported. Any other brace is an ordinary path
        // character.
        for (field, patterns) in [("paths", &request.paths), ("not_paths", &request.not_paths)] {
            for (k, pattern) in patterns.iter().enumerate() {
                if has_path_template(pattern) {
                    errors.push(format!(
                        "MeshPolicy {policy_name:?}.rules[{i}].to[{j}].{field}[{k}] \
                         {pattern:?} is not a valid path pattern \
                         (path templates are not supported)"
                    ));
                }
            }
        }
        for header in request.headers.keys() {
            if MESH_AUTHZ_PSEUDO_HEADERS
                .iter()
                .any(|pseudo_header| header.eq_ignore_ascii_case(pseudo_header))
            {
                errors.push(format!(
                    "MeshPolicy {:?}.rules[{}].to[{}].headers contains pseudo-header \
                     {:?}, which cannot match the HTTP request header map; use \
                     to.methods, to.paths, or to.hosts, or use the corresponding \
                     request.headers[:path] condition for :path",
                    policy_name, i, j, header
                ));
            }
        }
        for (k, host) in request.hosts.iter().enumerate() {
            if !is_valid_request_match_host_pattern(host) {
                errors.push(format!(
                    "MeshPolicy {:?}.rules[{}].to[{}].hosts[{}] \
                     {:?} is not a valid host pattern \
                     (expected hostname, [ipv6], or host:port/host:* \
                     with u16 numeric or `*` port)",
                    policy_name, i, j, k, host
                ));
            }
        }
        for (k, host) in request.not_hosts.iter().enumerate() {
            if !is_valid_request_match_host_pattern(host) {
                errors.push(format!(
                    "MeshPolicy {:?}.rules[{}].to[{}].not_hosts[{}] \
                     {:?} is not a valid host pattern \
                     (expected hostname, [ipv6], or host:port/host:* \
                     with u16 numeric or `*` port)",
                    policy_name, i, j, k, host
                ));
            }
        }
        for (k, pattern) in request.port_patterns.iter().enumerate() {
            if !is_valid_request_match_port_pattern(pattern) {
                errors.push(format!(
                    "MeshPolicy {:?}.rules[{}].to[{}].port_patterns[{}] \
                     is not an admissible port pattern \
                     (expected `*`, `<digits>*`, or `*<digits>` that can \
                     match a destination/listener port in 1..=65535)",
                    policy_name, i, j, k
                ));
            }
        }
        for (k, pattern) in request.not_port_patterns.iter().enumerate() {
            if !is_valid_request_match_port_pattern(pattern) {
                errors.push(format!(
                    "MeshPolicy {:?}.rules[{}].to[{}].not_port_patterns[{}] \
                     is not an admissible port pattern \
                     (expected `*`, `<digits>*`, or `*<digits>` that can \
                     match a destination/listener port in 1..=65535)",
                    policy_name, i, j, k
                ));
            }
        }
    }
}

/// Name/namespace and request-matcher validation for policies that reach
/// `mesh_authz` WITHOUT passing through [`MeshConfig::validate`] — the flat
/// `mesh_policies` operator config (file/database/admin) and an embedded
/// `mesh_slice`.
///
/// This is the subset of the native per-policy checks that needs no resource
/// graph: it deliberately omits `targetRefs` resolution (which needs the
/// slice's services and waypoint bindings) and `when:` conditions (the plugin
/// re-runs [`validate_mesh_condition`] itself). A policy that passes the native
/// validator always passes this one.
pub fn validate_mesh_policy_request_matchers(policy: &MeshPolicy) -> Vec<String> {
    let mut errors = Vec::new();
    validate_non_empty_string("MeshPolicy.name".to_string(), &policy.name, &mut errors);
    validate_non_empty_string(
        format!("MeshPolicy {:?}.namespace", policy.name),
        &policy.namespace,
        &mut errors,
    );
    for (i, rule) in policy.rules.iter().enumerate() {
        validate_mesh_rule_request_matchers(&policy.name, i, rule, &mut errors);
    }
    errors
}

fn validate_non_empty_string(context: String, value: &str, errors: &mut Vec<String>) {
    if value.trim().is_empty() {
        errors.push(format!("{context}: must not be empty"));
    }
}

fn validate_bounded_string(context: String, value: &str, max_len: usize, errors: &mut Vec<String>) {
    if !value.trim().is_empty() && value.len() > max_len {
        errors.push(format!(
            "{context}: must be at most {max_len} characters (got {})",
            value.len()
        ));
    }
}

pub const MESH_EXPORT_TO_MAX_ENTRIES: usize = 64;

/// Validate an `exportTo` visibility list (issue #2465).
///
/// Fail-closed and shared by every source that carries one: an unsupported,
/// malformed, or self-conflicting list is a config REJECTION, never a silent
/// downgrade to "visible everywhere". Rejecting before publication leaves the
/// previously accepted slice live.
///
/// Diagnostics name the field and the offending INDEX plus a fixed
/// classification — the raw value is never echoed, because it is
/// operator-supplied and can be arbitrarily long or hostile.
pub fn validate_mesh_export_to(context: &str, export_to: &[String], errors: &mut Vec<String>) {
    if export_to.len() > MESH_EXPORT_TO_MAX_ENTRIES {
        errors.push(format!(
            "{context}.exportTo: must not exceed {MESH_EXPORT_TO_MAX_ENTRIES} entries (got {})",
            export_to.len()
        ));
        return;
    }
    let mut has_wildcard = false;
    for (index, raw) in export_to.iter().enumerate() {
        let entry = raw.trim();
        if entry == "*" {
            has_wildcard = true;
            continue;
        }
        if entry == "." {
            continue;
        }
        if entry.is_empty() {
            errors.push(format!(
                "{context}.exportTo[{index}]: must not be empty; use '.', '*', or a namespace name"
            ));
            continue;
        }
        if entry == "~" {
            errors.push(format!(
                "{context}.exportTo[{index}]: '~' is not a supported exportTo value; use '.', '*', or a namespace name"
            ));
            continue;
        }
        if !is_dns1123_namespace_label(entry) {
            errors.push(format!(
                "{context}.exportTo[{index}]: must be '.', '*', or a lowercase RFC 1123 namespace name of at most 63 characters"
            ));
        }
    }
    if has_wildcard && export_to.len() > 1 {
        errors.push(format!(
            "{context}.exportTo: '*' is mesh-wide and conflicts with the other {} entries; declare either '*' alone or an explicit namespace list",
            export_to.len() - 1
        ));
    }
}

/// Validate the policy-authority namespace carried by a mesh config or xDS
/// slice (issue #2469).
///
/// The root namespace decides which tenant may supply mesh-wide policy, so a
/// non-empty but malformed value must be rejected at the source boundary. The
/// diagnostic intentionally withholds the operator/CP-supplied value.
pub fn validate_mesh_root_namespace(context: &str, namespace: &str, errors: &mut Vec<String>) {
    if !is_dns1123_namespace_label(namespace.trim()) {
        errors.push(format!(
            "{context}: must be a lowercase RFC 1123 namespace name of at most 63 characters"
        ));
    }
}

/// RFC 1123 label check used for namespace names inside `exportTo`.
fn is_dns1123_namespace_label(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > 63 {
        return false;
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
    {
        return false;
    }
    matches!(bytes.first(), Some(b) if b.is_ascii_lowercase() || b.is_ascii_digit())
        && matches!(bytes.last(), Some(b) if b.is_ascii_lowercase() || b.is_ascii_digit())
}

fn validate_non_zero_port(context: String, port: u16, errors: &mut Vec<String>) {
    if port == 0 {
        errors.push(format!("{context}: port must be greater than 0"));
    }
}

fn validate_percentage(context: String, value: Option<f64>, errors: &mut Vec<String>) {
    if let Some(value) = value
        && (!value.is_finite() || !(0.0..=100.0).contains(&value))
    {
        errors.push(format!(
            "{context}: must be a finite percentage from 0 to 100"
        ));
    }
}

fn validate_mesh_traffic_policy(
    context: String,
    policy: &MeshTrafficPolicy,
    errors: &mut Vec<String>,
) {
    if let Some(outlier) = policy.outlier_detection.as_ref() {
        validate_mesh_outlier_detection(format!("{context}.outlier_detection"), outlier, errors);
    }
    if let Some(tls) = policy.tls.as_ref() {
        validate_mesh_traffic_policy_tls(format!("{context}.tls"), tls, errors);
    }
    if let Some(locality) = policy.locality_lb_setting.as_ref() {
        validate_mesh_locality_lb_setting(
            format!("{context}.locality_lb_setting"),
            locality,
            errors,
        );
    }
}

fn validate_mesh_locality_lb_setting(
    context: String,
    locality: &MeshLocalityLbSetting,
    errors: &mut Vec<String>,
) {
    let has_distribute = !locality.distribute.is_empty();
    let has_failover = !locality.failover.is_empty();
    let has_failover_priority = !locality.failover_priority.is_empty();
    let mode_count = has_distribute as u8 + has_failover as u8 + has_failover_priority as u8;
    if mode_count > 1 {
        errors.push(format!(
            "{context}: must set only one of distribute, failover, or failover_priority"
        ));
    }

    for (idx, entry) in locality.distribute.iter().enumerate() {
        if entry.from.trim().is_empty() {
            errors.push(format!(
                "{context}.distribute[{idx}].from: must not be empty"
            ));
        }
        if entry.to.is_empty() {
            errors.push(format!("{context}.distribute[{idx}].to: must not be empty"));
        }
    }

    for (idx, entry) in locality.failover.iter().enumerate() {
        if entry.from.trim().is_empty() {
            errors.push(format!("{context}.failover[{idx}].from: must not be empty"));
        }
        if entry.to.trim().is_empty() {
            errors.push(format!("{context}.failover[{idx}].to: must not be empty"));
        }
        if !entry.from.is_empty() && entry.from == entry.to {
            errors.push(format!(
                "{context}.failover[{idx}]: cannot fail over a region to itself"
            ));
        }
    }

    for (idx, raw) in locality.failover_priority.iter().enumerate() {
        let Some((key, _override)) = crate::config::types::parse_failover_priority_entry(raw)
        else {
            errors.push(format!(
                "{context}.failover_priority[{idx}]: must be a non-empty label key or key=value \
                 entry with exactly one '=' and without leading/trailing whitespace"
            ));
            continue;
        };
        if key.chars().any(|c| c.is_whitespace()) {
            errors.push(format!(
                "{context}.failover_priority[{idx}]: key must not contain whitespace"
            ));
        }
    }
}

fn validate_mesh_outlier_detection(
    context: String,
    outlier: &MeshOutlierDetection,
    errors: &mut Vec<String>,
) {
    // Istio treats `consecutive5xxErrors: 0` as *disabling* 5xx ejection rather
    // than as an out-of-range value. The K8s translator preserves `Some(0)` and
    // `apply_outlier_detection_to_passive` projects it onto
    // `PassiveHealthCheck.consecutive_5xx_ejection_disabled`. Rejecting it here
    // would make a valid Istio config fail mesh startup/reload, so only reject
    // negatives-via-overflow ranges and the degenerate zero-interval /
    // zero-base-ejection cases that disable recovery.
    if let Some(consecutive_errors) = outlier.consecutive_errors
        && consecutive_errors > crate::config::types::MAX_CONSECUTIVE_OUTLIER_THRESHOLD
    {
        errors.push(format!(
            "{context}.consecutive_errors: must be at most {}",
            crate::config::types::MAX_CONSECUTIVE_OUTLIER_THRESHOLD
        ));
    }
    if let Some(consecutive_gateway_errors) = outlier.consecutive_gateway_errors
        && consecutive_gateway_errors > crate::config::types::MAX_CONSECUTIVE_OUTLIER_THRESHOLD
    {
        errors.push(format!(
            "{context}.consecutive_gateway_errors: must be at most {}",
            crate::config::types::MAX_CONSECUTIVE_OUTLIER_THRESHOLD
        ));
    }
    if let Some(consecutive_local_origin_failures) = outlier.consecutive_local_origin_failures
        && consecutive_local_origin_failures
            > crate::config::types::MAX_CONSECUTIVE_OUTLIER_THRESHOLD
    {
        errors.push(format!(
            "{context}.consecutive_local_origin_failures: must be at most {}",
            crate::config::types::MAX_CONSECUTIVE_OUTLIER_THRESHOLD
        ));
    }
    if matches!(outlier.interval_seconds, Some(0)) {
        errors.push(format!(
            "{context}.interval_seconds: must be greater than 0"
        ));
    }
    // Istio requires `baseEjectionTime` to be at least 1ms; a `Some(0)` projects
    // onto `PassiveHealthCheck.healthy_after_seconds = 0`, which disables
    // automatic readmission (ejected hosts are never recovered). The native/file
    // path deserializes seconds as an integer, so reject the zero case at the
    // boundary instead of producing never-readmitted passive ejections.
    if matches!(outlier.base_ejection_seconds, Some(0)) {
        errors.push(format!(
            "{context}.base_ejection_seconds: must be greater than 0"
        ));
    }
    if let Some(max_ejection_percent) = outlier.max_ejection_percent
        && max_ejection_percent > 100
    {
        errors.push(format!(
            "{context}.max_ejection_percent: must be from 0 to 100"
        ));
    }
    if let Some(min_health_percent) = outlier.min_health_percent
        && min_health_percent > 100
    {
        errors.push(format!(
            "{context}.min_health_percent: must be from 0 to 100"
        ));
    }
}

/// Refuse a DestinationRule client-TLS material reference that would have the
/// proxy resolve material outside the rule's own namespace.
///
/// The proxy resolves `caCertificates` / `clientCertificate` / `privateKey`
/// with its OWN identity (Kubernetes ServiceAccount, cloud credentials, managed
/// store, filesystem), so a rule authored in a tenant namespace may name only
/// inline PEM, `system://`, a `k8s://` Secret in its own namespace, or a local
/// file under a `FERRUM_MESH_TENANT_TLS_FILE_ROOTS` directory (none by
/// default). Rules in the mesh root namespace are mesh-operator policy and are
/// exempt. Shared by the Kubernetes translator and native/file/xDS slice
/// validation so both boundaries reach the same verdict.
pub(crate) fn destination_rule_tls_reference_error(
    field: &str,
    value: &str,
    kind: crate::tls::source::MaterialKind,
    rule_namespace: &str,
    root_namespace: &str,
) -> Option<String> {
    if destination_rule_is_root_policy(rule_namespace, root_namespace) {
        return None;
    }
    let tenant_file_roots = crate::tls::source::effective_mesh_tenant_tls_file_roots();
    match crate::tls::source::check_namespace_scoped_material_reference(
        value,
        kind,
        rule_namespace,
        &tenant_file_roots,
    ) {
        Ok(()) => None,
        Err(refusal) => Some(format!("{field}: {}", refusal.reason())),
    }
}

/// Re-check and bind each tenant file reference before runtime projection.
/// The original slice remains reference-only and unchanged; the runtime copy
/// carries confinement through every subsequent load, cache, and file watch.
/// Root-namespace rules retain their intentionally unrestricted references.
pub(crate) fn bind_destination_rule_tls_files<'a>(
    dr: &'a MeshDestinationRule,
    root_namespace: &str,
    tenant_file_roots: &[std::path::PathBuf],
) -> Result<std::borrow::Cow<'a, MeshDestinationRule>, String> {
    use crate::tls::source::{bind_tenant_file_reference, check_tenant_file_reference_resolved};
    if destination_rule_is_root_policy(&dr.namespace, root_namespace) {
        return Ok(std::borrow::Cow::Borrowed(dr));
    }
    for (field, value, kind) in destination_rule_tls_references(dr) {
        let verdict = check_tenant_file_reference_resolved(value, kind, tenant_file_roots);
        if let Err(refusal) = verdict {
            return Err(format!("{field}: {}", refusal.reason()));
        }
    }
    let mut bound = dr.clone();
    let mut policies = Vec::new();
    policies.extend(bound.traffic_policy.iter_mut());
    policies.extend(bound.port_level_settings.values_mut());
    policies.extend(
        bound
            .subsets
            .iter_mut()
            .filter_map(|subset| subset.traffic_policy.as_mut()),
    );
    for policy in policies {
        let Some(tls) = policy.tls.as_mut() else {
            continue;
        };
        for (field, value, kind) in [
            (
                "ca_certificates",
                &mut tls.ca_certificates,
                crate::tls::source::MaterialKind::CaBundle,
            ),
            (
                "client_certificate",
                &mut tls.client_certificate,
                crate::tls::source::MaterialKind::Cert,
            ),
            (
                "private_key",
                &mut tls.private_key,
                crate::tls::source::MaterialKind::Key,
            ),
        ] {
            if let Some(original) = value.as_deref()
                && let Some(reference) = bind_tenant_file_reference(original, kind)
                    .map_err(|error| format!("{field}: {}", error.event_detail()))?
            {
                *value = Some(reference);
            }
        }
    }
    Ok(std::borrow::Cow::Owned(bound))
}

fn destination_rule_is_root_policy(rule_namespace: &str, root_namespace: &str) -> bool {
    let root_namespace = root_namespace.trim();
    !root_namespace.is_empty() && rule_namespace == root_namespace
}

/// Every client-TLS material reference a DestinationRule carries, at every
/// scope (top level, `port_level_settings`, subsets), as
/// `(schema path, value, field kind)`.
fn destination_rule_tls_references(
    dr: &MeshDestinationRule,
) -> Vec<(String, &str, crate::tls::source::MaterialKind)> {
    let context = format!("MeshDestinationRule {:?}", dr.name);
    let mut policies: Vec<(String, &MeshTrafficPolicy)> = Vec::new();
    if let Some(policy) = dr.traffic_policy.as_ref() {
        policies.push((format!("{context}.traffic_policy"), policy));
    }
    for (port, policy) in &dr.port_level_settings {
        let label = format!("{context}.port_level_settings[\"{port}\"]");
        policies.push((label, policy));
    }
    for (index, subset) in dr.subsets.iter().enumerate() {
        if let Some(policy) = subset.traffic_policy.as_ref() {
            let label = format!("{context}.subsets[{index}].traffic_policy");
            policies.push((label, policy));
        }
    }
    let mut references = Vec::new();
    for (policy_context, policy) in policies {
        let Some(tls) = policy.tls.as_ref() else {
            continue;
        };
        let material = [
            (
                "ca_certificates",
                tls.ca_certificates.as_deref(),
                crate::tls::source::MaterialKind::CaBundle,
            ),
            (
                "client_certificate",
                tls.client_certificate.as_deref(),
                crate::tls::source::MaterialKind::Cert,
            ),
            (
                "private_key",
                tls.private_key.as_deref(),
                crate::tls::source::MaterialKind::Key,
            ),
        ];
        for (field, value, kind) in material {
            if let Some(value) = value {
                references.push((format!("{policy_context}.tls.{field}"), value, kind));
            }
        }
    }
    references
}

fn validate_destination_rule_tls_reference_scope(
    dr: &MeshDestinationRule,
    root_namespace: &str,
    errors: &mut Vec<String>,
) {
    for (field, value, kind) in destination_rule_tls_references(dr) {
        if let Some(error) =
            destination_rule_tls_reference_error(&field, value, kind, &dr.namespace, root_namespace)
        {
            errors.push(error);
        }
    }
}

fn validate_mesh_traffic_policy_tls(
    context: String,
    tls: &MeshTrafficPolicyTls,
    errors: &mut Vec<String>,
) {
    if let Some(ca_certificates) = tls.ca_certificates.as_deref()
        && let Err(error) = crate::config::types::validate_tls_material_source_field(
            &format!("{context}.ca_certificates"),
            ca_certificates,
            crate::tls::source::MaterialKind::CaBundle,
        )
    {
        errors.push(error);
    }
    // A selector naming another material kind (`#tls.key` for the client
    // certificate, `#tls.crt` for the key) is refused here rather than at TLS
    // apply (issue #5959).
    let client_material = [
        (
            "client_certificate",
            tls.client_certificate.as_deref(),
            crate::tls::source::MaterialKind::Cert,
        ),
        (
            "private_key",
            tls.private_key.as_deref(),
            crate::tls::source::MaterialKind::Key,
        ),
    ];
    for (field, value, kind) in client_material {
        if let Some(value) = value
            && let Err(error) = crate::config::types::validate_tls_material_source_field(
                &format!("{context}.{field}"),
                value,
                kind,
            )
        {
            errors.push(error);
        }
    }
    if let Some(error) = crate::config::types::validate_system_trust_roots_skip_verify_pairing(
        &format!("{context}.ca_certificates"),
        &format!("{context}.insecure_skip_verify"),
        tls.ca_certificates.as_deref(),
        tls.insecure_skip_verify,
    ) {
        errors.push(error);
    }

    match tls.mode {
        MtlsMode::Strict | MtlsMode::Permissive | MtlsMode::Unset => errors.push(format!(
            "{context}.mode: {mode:?} is invalid for DestinationRule client TLS",
            mode = tls.mode
        )),
        MtlsMode::Mutual => {
            validate_required_tls_path(
                format!("{context}.client_certificate"),
                tls.client_certificate.as_deref(),
                errors,
            );
            validate_required_tls_path(
                format!("{context}.private_key"),
                tls.private_key.as_deref(),
                errors,
            );
        }
        MtlsMode::IstioMutual => {
            // Istio requires every ClientTLSSettings field to be empty for
            // ISTIO_MUTUAL: the workload SVID and its trust bundle are used and
            // any caller-supplied cert/key/CA is silently ignored at TLS apply.
            // Reject stray fields at the boundary instead of letting the slice
            // silently change the trust configuration.
            if tls.client_certificate.is_some() {
                errors.push(format!(
                    "{context}.client_certificate: must be absent when mode is IstioMutual"
                ));
            }
            if tls.private_key.is_some() {
                errors.push(format!(
                    "{context}.private_key: must be absent when mode is IstioMutual"
                ));
            }
            if tls.ca_certificates.is_some() {
                errors.push(format!(
                    "{context}.ca_certificates: must be absent when mode is IstioMutual"
                ));
            }
        }
        MtlsMode::Disable | MtlsMode::Simple => {}
    }
}

fn validate_required_tls_path(context: String, value: Option<&str>, errors: &mut Vec<String>) {
    if value.is_none_or(|value| value.trim().is_empty()) {
        errors.push(format!("{context}: must be set and non-empty"));
    }
}

/// Validate a DestinationRule `connectionPool` block from the native/file mesh
/// slice path, matching the lower-bound checks the K8s translator
/// (`translate_http_uint32`, `translate_tcp_max_connections`) enforces at parse
/// time.
///
/// Two fields are load-bearing because `Some(0)` is a hard-deny at runtime
/// rather than "unlimited", so an accidental `0` on a hand-authored native/file
/// DR would silently blackhole traffic to the matched destination:
///
/// * `http1MaxPendingRequests` — the
///   [`crate::backend_pending_limit::BackendPendingLimiter`] sheds every
///   HTTP/1.1 request at `0`.
/// * `http2MaxRequests` — the
///   [`crate::backend_active_request_limit::BackendActiveRequestLimiter`] sheds
///   every request to the destination at `0`, on every HTTP-family transport.
/// * `maxConcurrentStreams` — a `0` peer-SETTINGS advertisement would stall
///   every HTTP/2 stream to the destination.
/// * `tcp.maxConnections` — the
///   [`crate::backend_conn_limit::BackendConnectionLimiter`] refuses every
///   backend connection at `0`, on every transport (stream, WebSocket, and the
///   pooled multiplexed pools), so the destination becomes unreachable.
///
/// The K8s translator rejects 0/negative for both; this keeps the native/file
/// path equivalent. `maxRetries: 0` is valid and explicitly disables an existing
/// retry policy for the selected destination; negatives are already impossible
/// because these fields deserialize as `u32`.
fn validate_dr_connection_pool(
    context: &str,
    policy: Option<&MeshTrafficPolicy>,
    errors: &mut Vec<String>,
) {
    let Some(policy) = policy else {
        return;
    };
    if policy.max_connections == Some(0) {
        errors.push(format!(
            "{context}.max_connections must be positive (Istio `connectionPool.tcp.maxConnections`; 0 would refuse every backend connection)"
        ));
    }
    if let Some(idle) = policy.tcp_idle_timeout_seconds
        && idle > crate::config::types::MAX_TCP_IDLE_TIMEOUT
    {
        errors.push(format!(
            "{context}.tcp_idle_timeout_seconds must be between 0 and {} seconds (Istio `connectionPool.tcp.idleTimeout`; got \"{idle}\")",
            crate::config::types::MAX_TCP_IDLE_TIMEOUT
        ));
    }
    let Some(http) = policy.connection_pool_http.as_ref() else {
        return;
    };
    if http.http1_max_pending_requests == Some(0) {
        errors.push(format!(
            "{context}.connection_pool_http.http1_max_pending_requests must be positive (Istio `connectionPool.http.http1MaxPendingRequests`; 0 would shed every HTTP/1.1 request)"
        ));
    }
    if http.http2_max_requests == Some(0) {
        errors.push(format!(
            "{context}.connection_pool_http.http2_max_requests must be positive (Istio `connectionPool.http.http2MaxRequests`; 0 would shed every request to the destination)"
        ));
    }
    if http.max_concurrent_streams == Some(0) {
        errors.push(format!(
            "{context}.connection_pool_http.max_concurrent_streams must be positive (Istio `connectionPool.http.maxConcurrentStreams`; 0 would stall every HTTP/2 stream to the destination)"
        ));
    }
}

/// Whether every egress host of a Sidecar passes [`MeshConfig::validate`]
/// once normalized.
pub(crate) fn sidecar_egress_hosts_are_valid(egress: &[MeshSidecarEgress]) -> bool {
    egress
        .iter()
        .flat_map(|entry| &entry.hosts)
        .all(|host| is_valid_sidecar_host_pattern(&normalize_sidecar_egress_host_entry(host)))
}

fn is_valid_sidecar_host_pattern(pattern: &str) -> bool {
    let trimmed = pattern.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        return false;
    }
    match trimmed.split_once('/') {
        Some(("*", "*")) => true,
        Some(("*", host)) | Some((".", host)) => !host.is_empty() && !host.contains('/'),
        Some((namespace, "*")) => !namespace.is_empty(),
        Some((namespace, host)) => !namespace.is_empty() && !host.is_empty() && !host.contains('/'),
        None => true,
    }
}

fn validate_multi_cluster(
    multi_cluster: &MultiClusterConfig,
    trust_bundles: Option<&TrustBundleSet>,
    errors: &mut Vec<String>,
) {
    // `local_cluster` participates in the same operator-visible cluster-identity
    // domain as `RemoteCluster.name` (workload.cluster comparisons, remote
    // provenance). Reject surrounding whitespace rather than silently rewriting
    // so config identity stays byte-stable and cannot alias a trimmed peer.
    if let Some(local_cluster) = multi_cluster.local_cluster.as_deref() {
        let canonical = local_cluster.trim();
        if canonical.is_empty() {
            errors.push("MultiClusterConfig.local_cluster must not be empty when set".to_string());
        } else if local_cluster != canonical {
            errors.push(
                "MultiClusterConfig.local_cluster must not have leading/trailing whitespace"
                    .to_string(),
            );
        }
    }
    if multi_cluster
        .federation_endpoint
        .as_deref()
        .is_some_and(|value| value.trim().is_empty())
    {
        errors
            .push("MultiClusterConfig.federation_endpoint must not be empty when set".to_string());
    }
    if multi_cluster.remote_clusters.len() > MAX_MESH_REMOTE_CLUSTERS {
        errors.push(format!(
            "MultiClusterConfig.remote_clusters has {} entries; max is {}",
            multi_cluster.remote_clusters.len(),
            MAX_MESH_REMOTE_CLUSTERS
        ));
    }

    // Uniqueness is keyed on the SAME canonical identity `remote_discovery_audience`
    // uses (trimmed `RemoteCluster.name` → JWT `aud`). Surrounding-whitespace
    // aliases are rejected outright — never rewritten — because the raw name
    // also keys remote discovery state and operator-visible config. Validation
    // runs before any remote poller is spawned, so a colliding audience cannot
    // reach minting.
    let mut seen_cluster_names = HashSet::new();
    for remote in &multi_cluster.remote_clusters {
        let canonical_name = remote.name.trim();
        if canonical_name.is_empty() {
            errors.push("RemoteCluster: name must not be empty".to_string());
        } else {
            if remote.name.as_str() != canonical_name {
                errors.push(format!(
                    "RemoteCluster {:?}: name must not have leading/trailing whitespace",
                    remote.name
                ));
            }
            if !seen_cluster_names.insert(canonical_name) {
                errors.push(format!("RemoteCluster {:?}: duplicate name", remote.name));
            }
        }
        if remote
            .network
            .as_deref()
            .is_some_and(|value| value.trim().is_empty())
        {
            errors.push(format!(
                "RemoteCluster {:?}: network must not be empty when set",
                remote.name
            ));
        }
        if remote
            .control_plane_url
            .as_deref()
            .is_some_and(|value| value.trim().is_empty())
        {
            errors.push(format!(
                "RemoteCluster {:?}: control_plane_url must not be empty when set",
                remote.name
            ));
        }
        if remote
            .federation_endpoint
            .as_deref()
            .is_some_and(|value| value.trim().is_empty())
        {
            errors.push(format!(
                "RemoteCluster {:?}: federation_endpoint must not be empty when set",
                remote.name
            ));
        }
        if remote
            .discovery_credential_ref
            .as_deref()
            .is_some_and(|value| value.trim().is_empty())
        {
            errors.push(format!(
                "RemoteCluster {:?}: discovery_credential_ref must not be empty when set",
                remote.name
            ));
        }

        if let Some(tb_set) = trust_bundles
            && remote.trust_domain != tb_set.local.trust_domain
            && !tb_set
                .federated
                .iter()
                .any(|bundle| bundle.trust_domain == remote.trust_domain)
        {
            errors.push(format!(
                "RemoteCluster {:?}: trust domain {:?} has no matching federated trust bundle",
                remote.name, remote.trust_domain
            ));
        }
    }

    // Per-gateway field validation. Cross-gateway SNI-overlap ambiguity is
    // checked in a SEPARATE pairwise pass below — it needs the SAME wildcard-
    // aware `hosts_overlap` semantics `select_east_west_gateway_for_network` uses
    // to resolve a destination FQDN, which a literal per-SNI-string key cannot
    // express.
    for gateway in &multi_cluster.east_west_gateways {
        if gateway.name.trim().is_empty() {
            errors.push("EastWestGateway: name must not be empty".to_string());
        }
        if gateway.namespace.trim().is_empty() {
            errors.push(format!(
                "EastWestGateway {:?}: namespace must not be empty",
                gateway.name
            ));
        }
        if gateway.host.trim().is_empty() {
            errors.push(format!(
                "EastWestGateway {:?}: host must not be empty",
                gateway.name
            ));
        }
        if gateway.port == 0 {
            errors.push(format!(
                "EastWestGateway {:?}: port must be between 1 and 65535",
                gateway.name
            ));
        }
        if gateway.sni_hosts.is_empty() {
            errors.push(format!(
                "EastWestGateway {:?}: sni_hosts must not be empty",
                gateway.name
            ));
        }
        if gateway
            .network
            .as_deref()
            .is_some_and(|value| value.trim().is_empty())
        {
            errors.push(format!(
                "EastWestGateway {:?}: network must not be empty when set",
                gateway.name
            ));
        }
        for sni in &gateway.sni_hosts {
            if sni.trim().is_empty() {
                errors.push(format!(
                    "EastWestGateway {:?}: sni_hosts must not contain empty entries",
                    gateway.name
                ));
            }
        }
    }

    // [R4-1] Reject AMBIGUOUS east-west gateway claims using the SAME wildcard-
    // aware host-overlap semantics the selector uses. Two gateways on the SAME
    // network whose trust domains OVERLAP (a TD-less gateway is a wildcard that
    // overlaps every trust domain; two specific TDs overlap only when EQUAL) AND
    // whose `sni_hosts` OVERLAP under east-west alias-aware host semantics (so
    // `*.default.svc.cluster.local` vs `reviews.default.svc.cluster.local`, and
    // `reviews.default.svc.cluster.local` vs `p9090.reviews.default.svc.cluster.local`,
    // are caught, not only literal string equality) can BOTH route the same
    // destination FQDN, and `select_east_west_gateway_for_network` would silently
    // pick whichever is first. On a CLIENT data plane these are remote gateways
    // across networks, so a DIFFERENT network is never a collision; on an
    // EastWestGateway data plane same-host passthrough-proxy collisions remain
    // caught downstream by `validate_stream_proxies`. (Gateways with an empty
    // `sni_hosts` are already rejected above, so they are skipped here rather
    // than reported a second time as catch-all overlaps.)
    let gateways = &multi_cluster.east_west_gateways;
    for (earlier_idx, earlier) in gateways.iter().enumerate() {
        if earlier.sni_hosts.is_empty() {
            continue;
        }
        for later in gateways.iter().skip(earlier_idx + 1) {
            if later.sni_hosts.is_empty() {
                continue;
            }
            let same_network = earlier.network.as_deref().map(str::to_ascii_lowercase)
                == later.network.as_deref().map(str::to_ascii_lowercase);
            if !same_network {
                continue;
            }
            let trust_domains_overlap = match (&earlier.trust_domain, &later.trust_domain) {
                (None, _) | (_, None) => true,
                (Some(a), Some(b)) => a == b,
            };
            if !trust_domains_overlap {
                continue;
            }
            // Lowercase both SNI lists so the overlap is case-insensitive even on
            // un-normalized input (`validate` can run before `normalize_mesh_fields`),
            // matching how the selector compares against a lowercased FQDN.
            let earlier_snis: Vec<String> = earlier
                .sni_hosts
                .iter()
                .map(|sni| sni.to_ascii_lowercase())
                .collect();
            let later_snis: Vec<String> = later
                .sni_hosts
                .iter()
                .map(|sni| sni.to_ascii_lowercase())
                .collect();
            if east_west_sni_hosts_overlap(&earlier_snis, &later_snis) {
                errors.push(format!(
                    "EastWestGateway {:?}: sni_hosts overlap EastWestGateway {:?} on the same \
                     network for an overlapping trust domain (both can route the same destination \
                     FQDN or per-port SNI alias; selection would silently pick one — disambiguate \
                     by sni_hosts, network, or trust_domain)",
                    later.name, earlier.name
                ));
            }
        }
    }
}

/// East-west gateway selection treats a service base FQDN as also owning its
/// generated `p<port>.<base-fqdn>` aliases. Validation must therefore reject not
/// only raw host/wildcard overlaps, but also a configured base FQDN on one
/// gateway and a configured per-port alias of that base FQDN on another gateway.
fn east_west_sni_hosts_overlap(a: &[String], b: &[String]) -> bool {
    if crate::config::types::hosts_overlap(a, b) {
        return true;
    }

    let a_bases: Vec<String> = a
        .iter()
        .filter_map(|host| east_west_alias_claim_base(host))
        .collect();
    if !a_bases.is_empty() && crate::config::types::hosts_overlap(&a_bases, b) {
        return true;
    }

    let b_bases: Vec<String> = b
        .iter()
        .filter_map(|host| east_west_alias_claim_base(host))
        .collect();
    !b_bases.is_empty() && crate::config::types::hosts_overlap(a, &b_bases)
}

/// Return the base service FQDN claimed by a generated exact alias
/// (`p<port>.<base>`, or `p<port>-udp.<base>` for a UDP port) or by a wildcard
/// alias owner (`*.<base>`).
///
/// The suffix must have Ferrum's `<service>.<namespace>.svc.<cluster-domain>`
/// shape. This keeps unrelated explicit hosts such as `p9090.example.com`
/// literal: runtime cross-cluster service routing never derives them as aliases.
fn east_west_alias_claim_base(host: &str) -> Option<String> {
    let (alias_label, base) = host.split_once('.')?;
    if !mesh_service_fqdn_like(base) {
        return None;
    }
    if alias_label == "*" {
        return Some(base.to_string());
    }

    let port = alias_label.strip_prefix('p')?;
    let port = port.strip_suffix("-udp").unwrap_or(port);
    // `cross_cluster_service_sni` renders a non-zero u16 without leading
    // zeroes. Recognize only that canonical generated namespace so an ordinary
    // hostname such as `p65536.example` is not reinterpreted as an alias.
    let Ok(port_number) = port.parse::<u16>() else {
        return None;
    };
    if base.is_empty() || port.starts_with('0') || port_number == 0 {
        return None;
    }
    Some(base.to_string())
}

fn mesh_service_fqdn_like(host: &str) -> bool {
    let mut labels = host.split('.');
    labels.next().is_some_and(|label| !label.is_empty())
        && labels.next().is_some_and(|label| !label.is_empty())
        && labels.next() == Some("svc")
        && labels.next().is_some_and(|label| !label.is_empty())
        && labels.all(|label| !label.is_empty())
}

fn normalize_mesh_fields_internal(
    service_entries: &mut [ServiceEntry],
    workloads: &mut [Workload],
    policies: &mut [MeshPolicy],
    destination_rules: &mut [MeshDestinationRule],
    sidecars: &mut [MeshSidecar],
    virtual_service_cors_policies: &mut [MeshVirtualServiceCorsPolicy],
    multi_cluster: Option<&mut MultiClusterConfig>,
) {
    for se in service_entries {
        for host in &mut se.hosts {
            *host = normalize_mesh_hostname_preserving_absolute_two_label(host);
        }
        normalize_mesh_export_to(&mut se.export_to);
        for ep in &mut se.endpoints {
            ep.address.make_ascii_lowercase();
        }
    }
    for workload in workloads {
        for address in &mut workload.addresses {
            address.make_ascii_lowercase();
        }
    }
    normalize_mesh_policy_fields(policies);
    for dr in destination_rules {
        dr.host = normalize_mesh_hostname_preserving_absolute_two_label(&dr.host);
        // `exportTo` is semantic identity carried through native, file, and
        // xDS JSON. Canonicalize the same whitespace the evaluator and
        // validator recognize so equivalent visibility does not produce
        // different carrier bytes or defeat slice dedupe.
        normalize_mesh_export_to(&mut dr.export_to);
    }
    // Same treatment as DestinationRule hosts: synthesis matches
    // `policy.host` against service FQDNs via `destination_rule_host_specificity`
    // (exact matches only), so the recorded host must be canonical too: an
    // un-normalized native/file host like `" Svc.Default "` must not survive
    // into the slice.
    for policy in virtual_service_cors_policies {
        policy.host = normalize_mesh_hostname_like(&policy.host);
        normalize_mesh_export_to(&mut policy.export_to);
    }
    for sidecar in sidecars {
        for egress in &mut sidecar.egress {
            for host in &mut egress.hosts {
                *host = normalize_sidecar_egress_host_entry(host);
            }
        }
    }
    if let Some(multi_cluster) = multi_cluster {
        for gateway in &mut multi_cluster.east_west_gateways {
            gateway.host.make_ascii_lowercase();
            for sni in &mut gateway.sni_hosts {
                sni.make_ascii_lowercase();
            }
        }
    }
}

/// `pub(crate)` because the CORS synthesis path (`modes::mesh::mod`) also
/// normalizes carried policy hosts with it when matching against service
/// FQDNs — a slice arriving over the native/xDS carriers never passes
/// `MeshConfig::normalize()`, so the consumer must normalize its own key.
pub(crate) fn normalize_mesh_hostname_like(value: &str) -> String {
    value.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// Canonicalize a hostname while preserving a single trailing dot on an
/// absolute two-label DNS name (`catalog.default.`), so it stays distinct from
/// the relative `<svc>.<ns>` Kubernetes Service shorthand.
pub(crate) fn normalize_mesh_hostname_preserving_absolute_two_label(value: &str) -> String {
    let trimmed = value.trim();
    let absolute_two_label =
        trimmed.ends_with('.') && trimmed.trim_end_matches('.').matches('.').count() == 1;
    let stripped = trimmed.trim_end_matches('.').to_ascii_lowercase();
    if absolute_two_label {
        format!("{stripped}.")
    } else {
        stripped
    }
}

fn normalize_sidecar_egress_host_entry(value: &str) -> String {
    let trimmed = value.trim();
    if let Some((ns, host)) = trimmed.split_once('/') {
        let ns_norm = ns.trim().to_ascii_lowercase();
        let host_norm = normalize_mesh_hostname_preserving_absolute_two_label(host);
        format!("{ns_norm}/{host_norm}")
    } else {
        normalize_mesh_hostname_preserving_absolute_two_label(trimmed)
    }
}

fn normalize_mesh_policy_fields(policies: &mut [MeshPolicy]) {
    for policy in policies {
        for rule in &mut policy.rules {
            for condition in &mut rule.when {
                normalize_mesh_condition_values(condition);
            }
            for request in &mut rule.to {
                for host in &mut request.hosts {
                    *host = normalize_request_match_host_pattern(host);
                }
                for host in &mut request.not_hosts {
                    *host = normalize_request_match_host_pattern(host);
                }
                for pattern in &mut request.port_patterns {
                    let trimmed = pattern.trim();
                    if trimmed.len() != pattern.len() {
                        *pattern = trimmed.to_string();
                    }
                }
                for pattern in &mut request.not_port_patterns {
                    let trimmed = pattern.trim();
                    if trimmed.len() != pattern.len() {
                        *pattern = trimmed.to_string();
                    }
                }
                normalize_mesh_policy_header_map(&mut request.headers);
            }
        }
    }
}

/// Normalise a `RequestMatch.hosts` glob pattern at config-load time so the
/// authorization hot path never re-normalises on every request.
///
/// Mirrors `normalize_match_host` for inbound request authorities so a pattern
/// `Example.COM:8443` and a request `example.com:8443` produce equal strings.
/// Lower-cases ASCII, strips a trailing dot from the host portion, and
/// canonicalizes explicit decimal ports while preserving wildcard suffixes.
pub(crate) fn normalize_request_match_host_pattern(pattern: &str) -> String {
    let pattern = pattern.trim().to_ascii_lowercase();
    if let Some((name, port)) = pattern.rsplit_once(':')
        && (!name.contains(':') || (name.starts_with('[') && name.ends_with(']')))
    {
        let name = name.strip_suffix('.').unwrap_or(name);
        if let Some(port) = crate::util::http_headers::parse_authority_port(port) {
            return format!("{name}:{port}");
        }
        // Preserve wildcard patterns and invalid literals. Invalid port
        // spellings must not silently turn into an admitted authority.
        return format!("{name}:{port}");
    }
    pattern
        .strip_suffix('.')
        .map(ToOwned::to_owned)
        .unwrap_or(pattern)
}

/// Cold-path admission outcome for Istio/Ferrum port wildcard patterns.
///
/// Shared by the Istio AuthorizationPolicy translator (`ports` / `notPorts`)
/// and native MeshPolicy validation (`port_patterns` / `not_port_patterns`) so
/// grammar and semantic checks cannot drift across surfaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PortPatternAdmission {
    /// Pattern is one of `*` / `<digits>*` / `*<digits>` and matches at least
    /// one ordinary decimal port in `1..=65535`.
    Admissible,
    /// Pattern has the wildcard grammar above but cannot match any port in
    /// `1..=65535` (for example `70000*` or `0*`).
    Inadmissible,
    /// Not a port wildcard pattern; callers may attempt literal `u16` parse.
    NotAPattern,
}

/// Canonical bounded port-pattern admissibility helper.
///
/// Accepts only `*`, `<digits>*`, or `*<digits>`, and only when the pattern can
/// match at least one ordinary decimal port in `1..=65535` (no leading zeroes
/// in port representations). Mid-string stars, named ports, empty values, and
/// semantically impossible digit wildcards are not admissible. Cold-path only.
pub(crate) fn admit_request_match_port_pattern(pattern: &str) -> PortPatternAdmission {
    if pattern == "*" {
        return PortPatternAdmission::Admissible;
    }
    if let Some(prefix) = pattern.strip_suffix('*') {
        // Reject mid-string stars such as `8*9` (prefix still contains `*`).
        if prefix.is_empty() || prefix.contains('*') {
            return PortPatternAdmission::NotAPattern;
        }
        if !prefix.bytes().all(|byte| byte.is_ascii_digit()) {
            return PortPatternAdmission::NotAPattern;
        }
        return if port_prefix_pattern_is_admissible(prefix) {
            PortPatternAdmission::Admissible
        } else {
            PortPatternAdmission::Inadmissible
        };
    }
    if let Some(suffix) = pattern.strip_prefix('*') {
        if suffix.is_empty() || suffix.contains('*') {
            return PortPatternAdmission::NotAPattern;
        }
        if !suffix.bytes().all(|byte| byte.is_ascii_digit()) {
            return PortPatternAdmission::NotAPattern;
        }
        return if port_suffix_pattern_is_admissible(suffix) {
            PortPatternAdmission::Admissible
        } else {
            PortPatternAdmission::Inadmissible
        };
    }
    PortPatternAdmission::NotAPattern
}

/// True when `pattern` is an admissible Istio/Ferrum port wildcard.
pub(crate) fn is_valid_request_match_port_pattern(pattern: &str) -> bool {
    admit_request_match_port_pattern(pattern) == PortPatternAdmission::Admissible
}

/// Prefix form `<digits>*`: ordinary decimal ports never use leading zeroes, so
/// a zero-prefixed digit string can never match `1..=65535`. A non-zero prefix
/// is admissible iff it is itself the decimal form of some port in range
/// (longer ports that share the prefix are then also covered).
fn port_prefix_pattern_is_admissible(prefix: &str) -> bool {
    if prefix.as_bytes().first().copied() == Some(b'0') {
        return false;
    }
    match prefix.parse::<u32>() {
        Ok(value) => (1..=65535).contains(&value),
        Err(_) => false,
    }
}

/// Suffix form `*<digits>`: admissible when some port in `1..=65535` has a
/// decimal representation ending with `suffix` (leading zeroes in the suffix
/// are meaningful, e.g. `*0001` is witnessed by `10001`).
fn port_suffix_pattern_is_admissible(suffix: &str) -> bool {
    let len = suffix.len();
    if len > 5 {
        return false;
    }
    let modulus = 10u32.pow(len as u32);
    let Ok(target) = suffix.parse::<u32>() else {
        return false;
    };
    // Smallest port whose decimal form has at least `len` digits.
    let min_with_len = if len == 1 {
        1u32
    } else {
        10u32.pow((len - 1) as u32)
    };
    let rem = min_with_len % modulus;
    let first = if rem <= target {
        min_with_len + (target - rem)
    } else {
        min_with_len + (modulus - rem) + target
    };
    let mut candidate = first;
    while candidate <= 65535 {
        if candidate >= 1 {
            return true;
        }
        match candidate.checked_add(modulus) {
            Some(next) => candidate = next,
            None => break,
        }
    }
    false
}

/// True when `pattern` is a syntactically valid `RequestMatch.hosts` entry.
///
/// Accepts:
///   - bare hostname / glob (any chars except `:`, `@`)
///   - bracketed IPv6 literal `[...]`, optionally followed by `:port` or `:*`
///   - `host:port` or `host:*` where `host` has no other `:`
///
/// Rejects:
///   - empty / `@`-bearing values
///   - `host:abc` / `host:` (port is neither digits nor `*`)
///   - multiple `:` outside an IPv6 bracket
pub(crate) fn is_valid_request_match_host_pattern(pattern: &str) -> bool {
    let pattern = pattern.trim();
    if pattern.is_empty() || pattern.contains('@') {
        return false;
    }
    if let Some(rest) = pattern.strip_prefix('[') {
        let Some(close) = rest.find(']') else {
            return false;
        };
        if close == 0 {
            return false;
        }
        let suffix = &rest[close + 1..];
        return suffix.is_empty()
            || suffix
                .strip_prefix(':')
                .is_some_and(is_request_match_host_port_token);
    }
    match pattern.rsplit_once(':') {
        Some((name, port)) => {
            !name.is_empty() && !name.contains(':') && is_request_match_host_port_token(port)
        }
        None => true,
    }
}

fn is_request_match_host_port_token(token: &str) -> bool {
    if token == "*" {
        return true;
    }
    token.parse::<u16>().is_ok()
}

pub(crate) fn normalize_mesh_policy_header_map(headers: &mut HashMap<String, String>) {
    if headers
        .keys()
        .all(|key| key.bytes().all(|byte| !byte.is_ascii_uppercase()))
    {
        return;
    }

    let mut entries = headers.iter().collect::<Vec<_>>();
    entries.sort_by_key(|(key, _)| *key);

    let mut normalized = HashMap::with_capacity(headers.len());
    for (key, value) in entries {
        let lower = key.to_ascii_lowercase();
        let prefer_value =
            key == &lower || !headers.contains_key(&lower) || !normalized.contains_key(&lower);
        if prefer_value {
            normalized.insert(lower, value.clone());
        }
    }

    *headers = normalized;
}

// ── MeshRuntimeOverlay (GAP-3E) ───────────────────────────────────────────

/// Mesh runtime knobs sourced from xDS RTDS (`envoy.service.runtime.v3.Runtime`)
/// layers.
///
/// The overlay is carried verbatim on
/// [`crate::modes::mesh::slice::MeshSlice`]; operators inspect it via
/// `GET /mesh/runtime-overlay`. Fault-injection percentages are captured in
/// the same plugin cache / request epoch as the config they modify
/// ([`crate::plugins::fault_injection::runtime_overlay`]). Accepted slices also
/// fan the remaining process-wide knobs out through
/// [`crate::modes::mesh::runtime_overlay_consumers::apply_overlay`]:
/// the response transformer gate map
/// ([`crate::plugins::response_transformer::runtime_overlay`]) and the
/// gateway-wide tracing filter ([`crate::logging::runtime_overlay`]).
///
/// Wire compatibility: the type is an optional field on `MeshSlice` with
/// `#[serde(default, skip_serializing_if = "MeshRuntimeOverlay::is_empty")]`,
/// so non-RTDS deployments round-trip byte-identical.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct MeshRuntimeOverlay {
    /// Top-level keys flattened from the RTDS layer's `google.protobuf.Struct`
    /// payload. Keys are runtime feature names
    /// (e.g. `envoy.reloadable_features.allow_multiplexed_response`); values
    /// preserve the typed shape from the wire.
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub fields: HashMap<String, RuntimeValue>,
}

impl MeshRuntimeOverlay {
    /// Cheap emptiness check used by both `skip_serializing_if` and runtime
    /// callers that want to elide overlay handling when no layer has shipped
    /// any fields.
    pub fn is_empty(&self) -> bool {
        self.fields.is_empty()
    }
}

/// Typed runtime value mapped from an RTDS layer field.
///
/// Mirrors the subset of `google.protobuf.Value` kinds that RTDS layers ship
/// in practice. `null` and list values are intentionally absent — Envoy / Istio
/// CPs do not emit them as runtime knob values today, and inventing a
/// placeholder semantics here would be a footgun once consumers land.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum RuntimeValue {
    Number(f64),
    String(String),
    Bool(bool),
    FractionalPercent(
        #[serde(deserialize_with = "crate::util::json_object::deserialize_object")]
        RuntimeFractionalPercent,
    ),
}

/// Envoy `type.v3.FractionalPercent`-shaped runtime value. RTDS layers
/// encode it on the wire as a `google.protobuf.Struct` with two fields,
/// `numerator: number` and `denominator: string`, where the string is one of
/// the three named denominators.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeFractionalPercent {
    pub numerator: u32,
    pub denominator: FractionalPercentDenominator,
}

impl RuntimeFractionalPercent {
    /// Convert to a 0.0–100.0 percentage. Saturates at 100.0 if the operator
    /// supplied a numerator larger than the denominator. Used by RTDS
    /// consumers that work in `f64` percent space (e.g. fault injection).
    pub fn as_percent(&self) -> f64 {
        let denom = self.denominator.units_per_full();
        if denom == 0 {
            return 0.0;
        }
        let pct = (self.numerator as f64 / denom as f64) * 100.0;
        pct.clamp(0.0, 100.0)
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FractionalPercentDenominator {
    #[default]
    Hundred,
    TenThousand,
    Million,
}

impl FractionalPercentDenominator {
    /// The number of units the `numerator` is expressed against. `Hundred`
    /// → 100, `TenThousand` → 10_000, `Million` → 1_000_000.
    pub fn units_per_full(&self) -> u64 {
        match self {
            FractionalPercentDenominator::Hundred => 100,
            FractionalPercentDenominator::TenThousand => 10_000,
            FractionalPercentDenominator::Million => 1_000_000,
        }
    }
}

/// Extract a `0.0..=100.0` percentage from a [`RuntimeValue`] for consumers
/// that work in percent space. Accepts:
///
///   - `RuntimeValue::Number(n)` where `0.0 <= n <= 100.0`
///   - `RuntimeValue::FractionalPercent(fp)` (via `as_percent`)
///
/// Returns `None` for any other shape so RTDS consumers can fall back to
/// their static config without aborting the slice install.
pub fn runtime_value_as_percent(value: &RuntimeValue) -> Option<f64> {
    match value {
        RuntimeValue::Number(n) if n.is_finite() && (0.0..=100.0).contains(n) => Some(*n),
        RuntimeValue::FractionalPercent(fp) => Some(fp.as_percent()),
        _ => None,
    }
}
