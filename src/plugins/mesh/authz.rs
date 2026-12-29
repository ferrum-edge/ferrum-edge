//! Mesh authorization plugin.
//!
//! Evaluates Layer 2 `MeshPolicy` rules against the SPIFFE identity extracted
//! by `spiffe_identity` or, for ambient HBONE streams, the identity carried in
//! the HBONE baggage metadata.
//!
//! ## PolicyScope enforcement
//!
//! Each [`crate::modes::mesh::config::MeshPolicy`] carries a [`crate::modes::mesh::config::PolicyScope`]
//! that determines which workloads it applies to. Applying every policy to
//! every workload is a security correctness gap — a namespace-scoped DENY in
//! namespace `A` would deny traffic for workloads in namespace `B`, and a
//! namespace-scoped ALLOW in `A` would raise the implicit-deny floor for
//! unrelated namespaces.
//!
//! In normal mesh topologies, the plugin pre-filters `slice.mesh_policies` at
//! construction time using
//! [`crate::modes::mesh::config::policy_scope_applies_to_workload`]. The hot
//! path ([`evaluate_mesh_authorization_policies`]) then sees only the policies that
//! apply to **this** proxy's workload, so the per-request cost stays at the same
//! O(policies × rules) it was before — minus any policies the scope filter
//! discarded. Filtering is keyed on `(proxy_namespace, proxy_labels)` supplied
//! either by the embedded `mesh_slice` (mesh mode injection) or by explicit
//! `namespace` / `labels` config fields (direct-config / test).
//!
//! Node-waypoint mode is different because one proxy instance handles many
//! pods. When `per_pod_policy_scoping` is enabled, construction-time filtering
//! is skipped. The request path still uses the source pod's
//! `RequestContext::node_waypoint_policy_scope` as the liveness/scope-missing
//! fail-closed gate, but HTTP Service egress filters policy applicability by
//! the selected destination Service's backing workload scopes, matching Istio's
//! destination-scoped AuthorizationPolicy semantics. A missing source scope
//! means the pod's workload is no longer in the live slice (the resolver derives
//! a pod's scope from the same single generation that vouches its identity, so
//! it is not an enrollment race): both the HTTP/HBONE and stream paths then
//! **fail closed** (403) when any namespace/selector-scoped policy is
//! configured, and fall through to mesh-wide-only when the mesh carries only
//! mesh-wide policies.
//!
//! Service-waypoint mode also carries a full policy superset because its
//! inbound HBONE relay protects workloads that may not share the waypoint
//! pod's namespace or labels. Byte-stream and datagram CONNECTs resolve the
//! exact destination workload scope from the synthesized relay backend, fail
//! closed when that evidence is missing, and stamp the authorized destination
//! so later route dispatch cannot substitute a different backend.

use crate::time_compat::UtcTimestamp;
use async_trait::async_trait;
use serde::Deserialize;
use serde_json::Value;
use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use crate::config::types::Proxy;
use crate::identity::{SpiffeId, TrustDomain};
use crate::modes::mesh::config::{
    MAX_MESH_RULE_CONDITIONS, MeshPolicy, PolicyScope, WaypointAttachment,
    bracketed_mesh_attribute_name, normalize_mesh_condition_values,
    normalize_request_match_host_pattern, policy_scope_applies_to_workload,
    policy_scope_applies_with_waypoint, policy_target_attachment_applies_to_service,
    validate_mesh_condition, validate_mesh_policy_request_matchers, workload_selector_matches,
};
use crate::modes::mesh::hbone::{BAGGAGE_HEADER, HboneIdentity};
use crate::modes::mesh::policy::{
    MeshAuthzAttribute, MeshAuthzCustomDelegation, MeshAuthzDecision, MeshAuthzEvaluation,
    MeshAuthzProtocol, MeshAuthzRequest, evaluate_mesh_authorization_full,
    evaluate_mesh_authorization_policies, istio_source_principal, mesh_policies_header_rule_names,
    normalize_mesh_policy_header_names,
};
use crate::modes::mesh::policy_deny_log::{self, PolicyDenyEvent};
use crate::modes::mesh::slice::MeshSlice;
use crate::plugins::PluginHttpClient;
use crate::plugins::mesh::ext_authz::{
    MeshExtAuthzCheckRequest, MeshExtAuthzExecutor, MeshExtAuthzOutcome,
};
use crate::plugins::utils::log_sampling::warn_sampled;
use crate::plugins::{
    ALL_PROTOCOLS, JwtAuthAttributeValue, Plugin, PluginResult, ProxyProtocol, RequestContext,
    StreamConnectionContext, priority,
};
use crate::util::unknown_keys::reject_unknown_keys;

pub(crate) const IGNORED_UDP_SOURCE_SCOPE_METADATA: &str = "mesh_authz.ignored_udp_source_scope";

/// Request-metadata marker the HBONE admission fence sets when it re-runs
/// `authorize` for a LIVE tunnel against a later policy generation (issue
/// #5042 step 1). The DENY / ALLOW tiers are re-applied in full; a matched
/// `action: CUSTOM` delegation is NOT re-consulted — the provider's
/// admission-time verdict stands for the tunnel's life, exactly as it did
/// before the fence existed — so one publication cannot fan out into one
/// external authorization call per open tunnel.
pub const MESH_AUTHZ_REEVALUATION_METADATA_KEY: &str = "mesh_authz.reevaluation";

pub struct MeshAuthz {
    slice: MeshSlice,
    /// Istio `action: CUSTOM` external-authorization executor (issue #3235).
    ///
    /// `None` when this generation carries no CUSTOM policy, or when the
    /// plugin was constructed without an HTTP client (direct-config / test
    /// construction). A `None` executor never fails open: a matched CUSTOM
    /// delegation with no executor denies, exactly like the L4 path.
    ext_authz: Option<Arc<MeshExtAuthzExecutor>>,
    /// The CUSTOM rules whose bound provider declares
    /// `includeRequestBodyInCheck`, precomputed at construction.
    ///
    /// Drives the per-request buffering predicate: only a request one of these
    /// rules could reach is buffered before `authorize`, under the SHARED
    /// prebuffer ceiling (the largest `maxRequestBytes` across providers). The
    /// selected provider's own cap is enforced at check time, unconditionally.
    /// Empty whenever no provider inspects bodies, so an ordinary mesh pays
    /// nothing.
    body_inspecting_custom_rules: Vec<crate::modes::mesh::config::MeshRule>,
    /// Union of every bound provider's `headersToUpstreamOnAllow` names,
    /// precomputed at construction. Non-empty is what makes this instance a
    /// request-header mutator (`modifies_request_headers`) and arms its
    /// `before_proxy` hook; empty (the overwhelmingly common case) keeps both
    /// a no-op.
    ext_authz_upstream_allow_headers: Vec<String>,
    /// `modified_request_header_names` for this instance: every spelling of
    /// every provider-owned name that `before_proxy` can REMOVE (its removal
    /// folds `_` and `-`, as CGI-style backends do), so the early route-total
    /// preview — which compares names case-insensitively only — never treats an
    /// underscore-spelled routing input as stable. `None` (any header may
    /// change) when the spelling set would be too large to enumerate.
    ext_authz_declared_modified_headers: Option<Vec<String>>,
    /// Whether any bound provider declares `headersToDownstreamOnAllow`. Arms
    /// the `after_proxy` / WebSocket handshake response hooks.
    ext_authz_mutates_downstream: bool,
    /// Process-unique id of this instance. Keys its allowed-check staging in
    /// the per-request plugin state, so two effective `mesh_authz` instances
    /// on one request never overwrite or consume each other's result.
    instance_id: u64,
    /// Body-inspecting CUSTOM rules that ONLY the NodeWaypoint capture
    /// inventory carries, each kept inside its policy (scope + those rules).
    /// Unlike `body_inspecting_custom_rules`, these request a prebuffer only
    /// when the request's destination or source scope selects the policy.
    capture_body_inspecting_custom_policies: Vec<MeshPolicy>,
    /// Unfiltered policy superset used for Ambient UDP CONNECTs carrying
    /// validated per-pod evidence and for ServiceWaypoint inbound relays whose
    /// destination workload differs from the waypoint identity. Ordinary
    /// Ambient/Sidecar traffic continues to use the construction-time workload
    /// filter in `slice.mesh_policies`.
    relay_policy_superset: Vec<MeshPolicy>,
    ambient_udp_source_scopes: HashMap<[u8; 16], crate::modes::mesh::runtime::PolicyScopeCache>,
    ambient_udp_source_scoping: bool,
    /// ServiceWaypoint relays terminate for workloads outside the waypoint's
    /// own namespace. Their destination policy scope must therefore be resolved
    /// from the CONNECT authority/backend, not from `slice.namespace` (the
    /// waypoint namespace). This applies to byte-stream and UDP CONNECTs alike.
    service_waypoint_destination_scope_required: bool,
    /// Scopes of the RequestAuthentications translation refused (issue #6656)
    /// that this waypoint slice carries for the destinations it fronts (issue
    /// #6670). An inbound HBONE relay to a destination one of them selects is
    /// refused, because the relay cannot validate tunnelled JWTs and the
    /// refusal is the only enforcement a refused resource has. Empty off
    /// NodeWaypoint / ServiceWaypoint.
    refused_request_auth_scopes: Vec<PolicyScope>,
    destination_policy_scopes_by_upstream:
        NamespacedUpstreamMap<Vec<crate::modes::mesh::runtime::PolicyScopeCache>>,
    destination_policy_scopes_by_backend:
        HashMap<DestinationBackendKey, Vec<crate::modes::mesh::runtime::PolicyScopeCache>>,
    destination_policy_scopes_by_namespaced_backend: HashMap<
        NamespacedDestinationBackendKey,
        Vec<crate::modes::mesh::runtime::PolicyScopeCache>,
    >,
    destination_backend_aliases_by_backend:
        HashMap<DestinationBackendKey, Vec<DestinationBackendKey>>,
    destination_backend_aliases_by_namespaced_backend:
        HashMap<NamespacedDestinationBackendKey, Vec<DestinationBackendKey>>,
    destination_same_namespace_backend_alias_by_backend:
        HashMap<NamespacedDestinationBackendKey, DestinationBackendKey>,
    destination_service_backend_hosts: HashSet<String>,
    /// Capture-destination scopes for the synthesized inbound HBONE relay
    /// (NodeWaypoint per-pod scoping only); see
    /// [`NodeWaypointCaptureDestinationScopes`].
    node_waypoint_capture_destination_scopes: NodeWaypointCaptureDestinationScopes,
    /// Destination scopes of each NodeWaypoint UDP/DTLS listener proxy; see
    /// [`DestinationPolicyScopeIndex::by_node_waypoint_udp_proxy`].
    node_waypoint_udp_destination_scopes:
        HashMap<String, Vec<crate::modes::mesh::runtime::PolicyScopeCache>>,
    destination_namespaced_service_backend_hosts: HashSet<NamespacedDestinationBackendHostKey>,
    destination_route_upstreams_requiring_scope: NamespacedUpstreamMap<()>,
    /// See [`DestinationPolicyScopeIndex::upstream_policy_ports`].
    destination_upstream_policy_ports: NamespacedUpstreamMap<Option<u16>>,
    has_route_upstream_metadata: bool,
    /// Candidate destinations of each carried NodeWaypoint VirtualService
    /// route whose `mesh_route_dispatch` rules can select a destination other
    /// than the route's own (`node_waypoint_route_branches`, issue #7383),
    /// keyed by the route proxy's `(namespace, id)`. Empty off NodeWaypoint.
    node_waypoint_route_branches: NamespacedUpstreamMap<Arc<NodeWaypointRouteBranches>>,
    /// Whether any branch table records verdicts even when no policy is
    /// loaded (a weighted-split route, issue #7387). Precomputed so a
    /// generation without such a route and without policies never looks a
    /// table up.
    route_branches_evaluate_always: bool,
    /// Distinct lowercase request-header names referenced by any loaded
    /// `to.headers` predicate, precomputed at construction. The request path
    /// resolves ONLY these names (via [`http_request_header_value`]) instead of
    /// copying the whole client header map, so the per-request cost scales with
    /// what the policy reads, not with how many headers the client sent. Empty
    /// when no policy carries a header predicate.
    header_rule_names: Vec<String>,
    relay_policy_superset_header_rule_names: Vec<String>,
    /// SPIFFE trust domains that count as one when authorising HBONE baggage
    /// `source.principal`: `local_trust_domain` plus `trust_domain_aliases`.
    /// Default empty: strict same-trust-domain match. See
    /// [`hbone_trust_domain_allowed`].
    equivalent_trust_domains: Vec<TrustDomain>,
    /// Identity-asserting infrastructure SVIDs that are trusted to rewrite the
    /// authz principal via HBONE baggage `source.principal`. Compiled at
    /// construction into exact-SPIFFE and service-account maps so request-time
    /// lookup does not scan unrelated NodeWaypoint inventory entries. Any
    /// authenticated HBONE peer outside this set has its baggage identity
    /// dropped and is authorised under its own peer SPIFFE ID. Default
    /// `["ztunnel", "waypoint"]` (Istio ambient convention). See
    /// [`TrustedAssertorIndex`] and [`AssertionGrant`] for matching and grant
    /// semantics.
    trusted_hbone_assertors: TrustedAssertorIndex,
    /// `node_waypoint_assertors` of the slice in this plugin's config: each
    /// NodeWaypoint SVID with the identities it fronts. Only a relay from one of
    /// these assertors, for an identity it fronts, counts as judged at Layer 7
    /// by its source. Empty without `per_pod_policy_scoping`.
    node_waypoint_inventory: HashMap<SpiffeId, HashSet<SpiffeId>>,
    /// When `true`, the construction-time slice-level scope filter is
    /// skipped and policies are filtered per-request using
    /// [`RequestContext::node_waypoint_policy_scope`] instead. Used in
    /// node-waypoint topology where one listener serves many pods and a
    /// single proxy-identity filter doesn't fit. Default `false`
    /// preserves the existing sidecar/ambient/east-west/egress-gateway
    /// behaviour (slice-level filter at construction).
    per_pod_policy_scoping: bool,
    /// Precomputed: whether any namespace/selector-scoped (non-mesh-wide)
    /// policy is loaded. The stream path uses this to fail closed when the
    /// per-pod scope is missing but scoped policies exist (they can't be
    /// evaluated without the scope), while letting mesh-wide-only meshes fall
    /// through to mesh-wide evaluation. Only meaningful when
    /// `per_pod_policy_scoping` is true.
    has_scoped_policies: bool,
    /// Whether the NodeWaypoint capture-destination AuthorizationPolicy
    /// inventory carries an enforcing namespace/selector-scoped policy. Those
    /// policies select capture DESTINATIONS, so they extend the missing-scope
    /// refusal only for the synthesized inbound HBONE relay, whose missing
    /// scope is a destination scope; source-scoped paths keep
    /// `has_scoped_policies`.
    has_scoped_capture_destination_policies: bool,
    /// Precomputed set of Istio attribute keys referenced by `when:`
    /// conditions across the loaded policies. The request hot path only
    /// materializes attributes named here, so a policy set with no `when:`
    /// conditions pays nothing and the common cases (a handful of keys)
    /// avoid building the full attribute namespace per request.
    condition_keys: ConditionAttributeKeys,
    relay_policy_superset_condition_keys: ConditionAttributeKeys,
    /// Authoritative waypoint identity of THIS proxy, captured from the slice
    /// at construction: `(slice.namespace, slice.waypoint_name,
    /// slice.waypoint_gateway_class)`. Every `targetRefs` Gateway/GatewayClass
    /// decision re-checks against it — retention alone never proves which
    /// attachment matched (issue #3226). `waypoint_name: None` means this is
    /// not a waypoint proxy and no targeted attachment can apply.
    waypoint_namespace: String,
    waypoint_name: Option<String>,
    waypoint_gateway_class: Option<String>,
    /// Monotonic-ms of the last emitted `principal_pod_mismatch` warning, or
    /// `0` before the first. Gates a rate-limited operator warning when the
    /// node-agent-derived HBONE source SPIFFE fails to byte-match the CP-derived
    /// slice `Workload.spiffe_id` for the same pod UID, so per-pod Ambient UDP
    /// scoping silently degrades to mesh-wide. Lock-free (`&self` hot path);
    /// see [`Self::warn_udp_principal_pod_mismatch`].
    udp_principal_pod_mismatch_warn_last_ms: std::sync::atomic::AtomicU64,
}

/// Which Istio `when:` attribute keys the loaded policies actually reference.
///
/// Built once at construction from `slice.mesh_policies`. Categorised so the
/// request path can decide cheaply (a `bool` check) whether to touch a given
/// source — e.g. only parse the peer SPIFFE namespace when some condition asks
/// for `source.namespace`, only fetch headers/claims for the exact bracketed
/// keys requested. The dynamic-key sets (`request.headers[...]`,
/// `request.auth.claims[...]`) store the full bracketed key so lookup is a
/// direct map/contains check with no per-request parsing.
#[derive(Debug, Default, Clone)]
struct ConditionAttributeKeys {
    /// Any `when:` condition exists at all. When false the request path skips
    /// attribute materialization entirely.
    any: bool,
    source_principal: bool,
    source_namespace: bool,
    source_service_account: bool,
    source_trust_domain: bool,
    source_ip: bool,
    remote_ip: bool,
    destination_ip: bool,
    request_auth_principal: bool,
    request_auth_presenter: bool,
    request_auth_audiences: bool,
    destination_port: bool,
    connection_sni: bool,
    /// Full `request.headers[<name>]` keys referenced.
    header_keys: std::collections::BTreeSet<String>,
    /// Full `request.auth.claims[<name>]` keys referenced.
    claim_keys: std::collections::BTreeSet<String>,
}

/// Resolved network/address facts for HTTP `when:` attribute materialization.
///
/// Bundled (Copy values only) so [`MeshAuthz::build_http_condition_attributes`]
/// stays under clippy's argument cap without hot-path allocation or clones.
/// Only keys flagged in [`ConditionAttributeKeys`] are written into the map.
#[derive(Debug, Clone, Copy)]
struct HttpConditionNetworkAttrs {
    port: Option<u16>,
    source_ip: Option<std::net::IpAddr>,
    remote_ip: Option<std::net::IpAddr>,
    destination_ip: Option<std::net::IpAddr>,
}

// An attribute the gateway can source but that is genuinely absent for THIS
// request (a header the client did not send, an SNI-less plaintext connection)
// is simply left out of the materialized map, and the evaluator applies Istio's
// ordinary values / notValues rules to it.
//
// "This path can never source the attribute" is a different fact and is NOT
// expressed by omission — it is carried on `MeshAuthzRequest` as
// `protocol` / typed transport IP evidence and resolved by
// `crate::modes::mesh::policy::condition_kind_is_sourceable`, which fails closed
// (an ALLOW/AUDIT rule cannot match; a DENY rule ignores the field and still
// matches). Encoding it as a missing attribute instead would let an
// `experimental.envoy.filters.*` or HTTP-only `notValues` condition satisfy an
// ALLOW rule on a raw TCP connection.

// ── Istio `when:` attribute key constants ────────────────────────────────
const ATTR_SOURCE_PRINCIPAL: &str = "source.principal";
const ATTR_SOURCE_NAMESPACE: &str = "source.namespace";
const ATTR_SOURCE_SERVICE_ACCOUNT: &str = "source.serviceAccount";
const ATTR_SOURCE_TRUST_DOMAIN: &str = "source.trustDomain";
const ATTR_SOURCE_IP: &str = "source.ip";
const ATTR_REMOTE_IP: &str = "remote.ip";
const ATTR_DESTINATION_IP: &str = "destination.ip";
const ATTR_REQUEST_AUTH_PRINCIPAL: &str = "request.auth.principal";
const ATTR_REQUEST_AUTH_PRESENTER: &str = "request.auth.presenter";
const ATTR_REQUEST_AUTH_AUDIENCES: &str = "request.auth.audiences";
const ATTR_DESTINATION_PORT: &str = "destination.port";
const ATTR_CONNECTION_SNI: &str = "connection.sni";
const ATTR_REQUEST_HEADERS_PREFIX: &str = "request.headers[";
const ATTR_REQUEST_AUTH_CLAIMS_PREFIX: &str = "request.auth.claims[";
pub(crate) const NODE_WAYPOINT_AUTHORIZED_UPSTREAM_ID_METADATA: &str =
    "mesh_authz.node_waypoint_authorized_upstream_id";
pub(crate) const NODE_WAYPOINT_AUTHORIZED_BACKEND_METADATA: &str =
    "mesh_authz.node_waypoint_authorized_backend";
pub(crate) const NODE_WAYPOINT_AUTHORIZED_BACKEND_ALIASES_METADATA: &str =
    "mesh_authz.node_waypoint_authorized_backend_aliases";
pub(crate) const NODE_WAYPOINT_SCOPED_AUTHZ_ACTIVE_METADATA: &str =
    "mesh_authz.node_waypoint_scoped_authz_active";

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct DestinationBackendKey {
    host: String,
    port: u16,
}

impl DestinationBackendKey {
    fn new(host: &str, port: u16) -> Option<Self> {
        if port == 0 {
            return None;
        }
        let host = normalize_destination_backend_host(host)?;
        Some(Self { host, port })
    }

    fn metadata_value(&self) -> String {
        format!("{}|{}", self.host, self.port)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct NamespacedDestinationBackendKey {
    namespace: String,
    host: String,
    port: u16,
}

impl NamespacedDestinationBackendKey {
    fn new(namespace: &str, host: &str, port: u16) -> Option<Self> {
        if port == 0 {
            return None;
        }
        let namespace = normalize_destination_backend_host(namespace)?;
        let host = normalize_destination_backend_host(host)?;
        Some(Self {
            namespace,
            host,
            port,
        })
    }

    fn backend_key(&self) -> DestinationBackendKey {
        DestinationBackendKey {
            host: self.host.clone(),
            port: self.port,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct NamespacedDestinationBackendHostKey {
    namespace: String,
    host: String,
}

impl NamespacedDestinationBackendHostKey {
    fn new(namespace: &str, host: &str) -> Option<Self> {
        let namespace = normalize_destination_backend_host(namespace)?;
        let host = normalize_destination_backend_host(host)?;
        Some(Self { namespace, host })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ServicePortKey {
    namespace: String,
    name: String,
    port: u16,
}

impl ServicePortKey {
    fn new(service: &crate::modes::mesh::config::MeshService, port: u16) -> Self {
        Self {
            namespace: service.namespace.clone(),
            name: service.name.clone(),
            port,
        }
    }

    fn from_parts(namespace: &str, name: &str, port: u16) -> Option<Self> {
        if port == 0 || namespace.trim().is_empty() || name.trim().is_empty() {
            return None;
        }
        Some(Self {
            namespace: namespace.trim().to_ascii_lowercase(),
            name: name.trim().to_ascii_lowercase(),
            port,
        })
    }
}

#[derive(Debug, Clone)]
enum NodeWaypointAuthorizedDestination {
    Upstream(String),
    Backend {
        key: DestinationBackendKey,
        aliases: Vec<DestinationBackendKey>,
    },
}

/// Exact-destination policy scopes for the NodeWaypoint capture-destination
/// inventory (`MeshSlice.node_waypoint_capture_destinations`).
///
/// The ordinary destination index is built from the subscription-namespace
/// `services` / `workloads` views, so it cannot name an enrolled pod in another
/// namespace — yet the inbound HBONE relay guard terminates for exactly those
/// pods, and their own AuthorizationPolicy rides the capture inventory. This
/// index lets the synthesized inbound relay evaluate that destination's
/// policies against the destination's own scope instead of having no scope at
/// all. It is a SEPARATE view: it never feeds routing, known destinations, or
/// the ordinary service-derived index.
///
/// Resolution: the address is matched canonically (parsed and
/// `IpAddr::to_canonical`, the same rule the inbound relay ownership guard and
/// the transparent capture resolver apply; a non-IP declared name is matched
/// ASCII-case-insensitively, as the relay guard matches it), a workload that
/// declares ports
/// admits only those ports (one that declares none does not constrain its
/// address), and two matching records with divergent scopes resolve to NOTHING
/// (fail closed) rather than picking whose policy applies. For the relay, an
/// address this inventory names is AUTHORITATIVE: an undeclared port or an
/// ambiguity refuses the scope instead of falling back to the ordinary
/// service-derived index, whose record for the same address need not belong to
/// the destination the relay guard admitted. Built once per plugin generation;
/// lookup is one parse plus one hash probe over a tiny per-address list.
#[derive(Default)]
struct NodeWaypointCaptureDestinationScopes {
    by_address: HashMap<std::net::IpAddr, Vec<NodeWaypointCaptureDestinationScope>>,
    /// Non-IP declared addresses (hostnames, zone-qualified literals), keyed
    /// lowercase exactly as the relay ownership guard declares them
    /// (`MeshInboundRelayHost::Name`) and matched ASCII-case-insensitively as
    /// it does, so a relay the guard admits under a capture-declared name is
    /// scoped from the capture inventory too, never from an ordinary record.
    by_name: HashMap<String, Vec<NodeWaypointCaptureDestinationScope>>,
}

struct NodeWaypointCaptureDestinationScope {
    ports: Vec<u16>,
    scope: crate::modes::mesh::runtime::PolicyScopeCache,
}

impl NodeWaypointCaptureDestinationScopes {
    fn from_workloads(workloads: &[crate::modes::mesh::config::Workload]) -> Self {
        let mut by_address: HashMap<std::net::IpAddr, Vec<NodeWaypointCaptureDestinationScope>> =
            HashMap::new();
        let mut by_name: HashMap<String, Vec<NodeWaypointCaptureDestinationScope>> = HashMap::new();
        for workload in workloads {
            let scope = crate::modes::mesh::runtime::PolicyScopeCache::from_workload(workload);
            let ports: Vec<u16> = workload.ports.iter().map(|port| port.port).collect();
            for address in &workload.addresses {
                let entry = NodeWaypointCaptureDestinationScope {
                    ports: ports.clone(),
                    scope: scope.clone(),
                };
                match address.trim().parse::<std::net::IpAddr>() {
                    Ok(address) => by_address
                        .entry(address.to_canonical())
                        .or_default()
                        .push(entry),
                    Err(_) => {
                        let name = address.trim();
                        if !name.is_empty() {
                            by_name
                                .entry(name.to_ascii_lowercase())
                                .or_default()
                                .push(entry);
                        }
                    }
                }
            }
        }
        Self {
            by_address,
            by_name,
        }
    }

    fn lookup(&self, host: &str, port: u16) -> NodeWaypointCaptureScopeLookup<'_> {
        let entries = match host.trim().parse::<std::net::IpAddr>() {
            Ok(address) => self.by_address.get(&address.to_canonical()),
            // Name hosts are rare (pod relays use IP literals); only a name with
            // uppercase letters pays for a lowercased copy.
            Err(_) if host.bytes().any(|byte| byte.is_ascii_uppercase()) => {
                self.by_name.get(&host.to_ascii_lowercase())
            }
            Err(_) => self.by_name.get(host),
        };
        let Some(entries) = entries else {
            return NodeWaypointCaptureScopeLookup::NotCaptured;
        };
        if port == 0 {
            return NodeWaypointCaptureScopeLookup::Refused;
        }
        let mut resolved: Option<&crate::modes::mesh::runtime::PolicyScopeCache> = None;
        for entry in entries {
            if !entry.ports.is_empty() && !entry.ports.contains(&port) {
                continue;
            }
            match resolved {
                Some(existing) if existing != &entry.scope => {
                    return NodeWaypointCaptureScopeLookup::Refused;
                }
                Some(_) => {}
                None => resolved = Some(&entry.scope),
            }
        }
        match resolved {
            Some(scope) => NodeWaypointCaptureScopeLookup::Resolved(scope),
            None => NodeWaypointCaptureScopeLookup::Refused,
        }
    }
}

/// Outcome of a capture-destination scope lookup.
enum NodeWaypointCaptureScopeLookup<'a> {
    /// The inventory does not name this address or hostname; the ordinary
    /// destination index decides.
    NotCaptured,
    /// The inventory names this address and resolves exactly one scope.
    Resolved(&'a crate::modes::mesh::runtime::PolicyScopeCache),
    /// The inventory names this address but cannot resolve one scope for it
    /// (undeclared port, divergent records): no scope, never a fallback.
    Refused,
}

struct DestinationScopeMatch<'a> {
    authorized_destination: NodeWaypointAuthorizedDestination,
    scopes: &'a [crate::modes::mesh::runtime::PolicyScopeCache],
}

/// Most candidate destinations one carried route may declare (its own plus
/// every `mesh_route_dispatch` rule destination). Verdicts are one bit per
/// candidate in a `u64`, so recording them never allocates. Mesh slice
/// preparation does not thread a route with more candidates; such a route
/// keeps the blanket override refusal.
pub(crate) const MAX_NODE_WAYPOINT_ROUTE_BRANCHES: usize = 64;

/// One `node_waypoint_route_branches` entry: a carried VirtualService route
/// and its candidate destinations, the route's own first. Closed like
/// `node_waypoint_route_upstreams`: a misspelled member would silently drop a
/// candidate, and an unknown candidate is refused at dispatch.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct NodeWaypointRouteBranchConfig {
    namespace: String,
    proxy_id: String,
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    destinations: Vec<NodeWaypointRouteBranchDestinationConfig>,
    /// The route reaches some candidates only through weighted-split leg
    /// selection (issue #7387): verdicts are recorded even when no policy is
    /// loaded, so a split no leg was selected for is refused at both
    /// enforcement points.
    #[serde(default)]
    weighted_split: bool,
    /// The route's own destination (candidate 0) is a weighted split. No
    /// request reaches it unselected, so it is never judged or admitted; each
    /// leg's own verdict decides the requests that reach that leg.
    #[serde(default)]
    own_is_weighted_split: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct NodeWaypointRouteBranchDestinationConfig {
    #[serde(default)]
    upstream_id: Option<String>,
    #[serde(default)]
    backend_host: Option<String>,
    #[serde(default)]
    backend_port: Option<u16>,
}

/// A candidate destination of a carried route, in the form route dispatch
/// selects it: an upstream id, or a direct backend (normalized host + port).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum NodeWaypointBranchKey {
    Upstream(String),
    Backend { host: String, port: u16 },
}

impl NodeWaypointBranchKey {
    fn from_config(
        destination: &NodeWaypointRouteBranchDestinationConfig,
    ) -> Result<Self, &'static str> {
        match (
            destination.upstream_id.as_deref(),
            destination.backend_host.as_deref(),
            destination.backend_port,
        ) {
            (Some(upstream_id), None, None) if !upstream_id.trim().is_empty() => {
                Ok(Self::Upstream(upstream_id.to_string()))
            }
            (None, Some(host), Some(port)) => DestinationBackendKey::new(host, port)
                .map(|key| Self::Backend {
                    host: key.host,
                    port: key.port,
                })
                .ok_or("a direct backend needs a non-empty host and a non-zero port"),
            _ => Err(
                "each destination names exactly one of `upstream_id` or `backend_host` + `backend_port`",
            ),
        }
    }

    /// Whether this candidate is the upstream `upstream_id`.
    fn is_upstream(&self, upstream_id: &str) -> bool {
        matches!(self, Self::Upstream(id) if id == upstream_id)
    }

    /// Whether this candidate is the direct backend `host:port`, compared the
    /// way `DestinationBackendKey` normalizes it, without allocating.
    fn is_backend(&self, host: &str, port: u16) -> bool {
        match self {
            Self::Backend {
                host: candidate,
                port: candidate_port,
            } => {
                *candidate_port == port && {
                    // `normalize_destination_backend_host` keeps the root dot
                    // of an absolute two-label host (review F6, round 5).
                    let trimmed = host.trim();
                    let stripped = trimmed.trim_end_matches('.');
                    if trimmed.ends_with('.') && stripped.matches('.').count() == 1 {
                        candidate.len() == stripped.len() + 1
                            && candidate.ends_with('.')
                            && candidate
                                .get(..stripped.len())
                                .is_some_and(|prefix| prefix.eq_ignore_ascii_case(stripped))
                    } else {
                        stripped.eq_ignore_ascii_case(candidate)
                    }
                }
            }
            Self::Upstream(_) => false,
        }
    }
}

/// One candidate destination with the destination scopes its policies are
/// evaluated against, resolved once per plugin generation.
struct NodeWaypointRouteBranch {
    key: NodeWaypointBranchKey,
    /// `None` when the destination index does not resolve the candidate.
    scopes: Option<Vec<crate::modes::mesh::runtime::PolicyScopeCache>>,
    /// Whether an unresolved candidate reaches a modeled destination (a
    /// missing scope then refuses it, as for a route's own destination).
    requires_scope: bool,
    /// The destination port this candidate's policies are judged against
    /// (`to.operation.ports`, `destination.port`): the port the request has
    /// when it reaches this candidate, not the port it arrived on. `None`
    /// when no single port exists (a split across several Service ports, or
    /// an upstream the index does not know): the candidate is refused.
    policy_port: Option<u16>,
}

/// The candidate destinations of one carried route, the route's own first.
/// Shared (`Arc`) between the plugin generation and every request whose
/// verdicts it indexes.
pub(crate) struct NodeWaypointRouteBranches {
    branches: Vec<NodeWaypointRouteBranch>,
    /// Whether candidate 0 (the route's own destination) may be reached.
    /// `false` when it is a weighted split (issue #7387): the dispatch
    /// finalizer always replaces it with a leg.
    own_admissible: bool,
    /// Record verdicts even when no policy is loaded (a weighted-split route).
    evaluate_always: bool,
    /// This waypoint's identity, for the policy-deny drilldown row a refused
    /// branch records when route dispatch selects it.
    deny_destination: Option<String>,
}

impl std::fmt::Debug for NodeWaypointRouteBranches {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeWaypointRouteBranches")
            .field("branches", &self.branches.len())
            .finish_non_exhaustive()
    }
}

impl NodeWaypointRouteBranches {
    fn position(&self, destination: NodeWaypointBranchDestination<'_>) -> Option<usize> {
        let index = match destination {
            NodeWaypointBranchDestination::Own => Some(0),
            NodeWaypointBranchDestination::Upstream(upstream_id) => self
                .branches
                .iter()
                .position(|branch| branch.key.is_upstream(upstream_id)),
            NodeWaypointBranchDestination::Backend { host, port } => self
                .branches
                .iter()
                .position(|branch| branch.key.is_backend(host, port)),
            NodeWaypointBranchDestination::Unknown => None,
        };
        // A weighted-split own destination is never reached unselected: it
        // has no verdict, so reaching it is refused.
        index.filter(|index| *index != 0 || self.own_admissible)
    }
}

/// The destination route dispatch (or the request's effective route
/// override) selects, in the forms the verdict table can match.
#[derive(Debug, Clone, Copy)]
pub(crate) enum NodeWaypointBranchDestination<'a> {
    /// The route's own destination (no override).
    Own,
    Upstream(&'a str),
    Backend {
        host: &'a str,
        port: u16,
    },
    /// A destination shape the table cannot name (always refused).
    Unknown,
}

/// Why a branch was refused, which fixes its response body, metadata and
/// counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NodeWaypointBranchDenyKind {
    /// The destination's DENY/ALLOW tiers refused the request.
    Policy,
    /// The destination reaches a modeled workload whose scope is unresolved.
    DestinationScopeMissing,
    /// Two different CUSTOM providers apply to the destination.
    CustomProviderConflict,
}

#[derive(Debug, Clone)]
enum NodeWaypointBranchOutcome {
    Audit(String),
    Deny {
        policy: String,
        kind: NodeWaypointBranchDenyKind,
    },
}

/// The CUSTOM delegations candidates still owe, and what a check for the
/// reached candidate is asked about.
///
/// A candidate's CUSTOM check runs only once route dispatch has selected that
/// candidate (`admit_node_waypoint_route_branch_for_effective_destination`,
/// run by the dispatch finalizer), so no provider is asked
/// about a branch the request does not take, and a provider's
/// `headersToUpstreamOnAllow` / `headersToDownstreamOnAllow` result is applied
/// only to the request that reaches the destination whose policy required the
/// check. Debug output omits the inputs: they carry request header values.
#[derive(Clone)]
struct NodeWaypointBranchCustom {
    /// `(candidate index, delegation)`, at most one per candidate.
    pending: Vec<(usize, MeshAuthzCustomDelegation)>,
    executor: Option<Arc<MeshExtAuthzExecutor>>,
    /// The owning `mesh_authz` instance, which keys the staged downstream
    /// mutations its `after_proxy` hook applies.
    instance_id: u64,
    inputs: MeshCustomCheckInputs,
    /// The candidate whose CUSTOM check ran (and whose provider mutations
    /// were applied). The request may reach only that candidate afterwards.
    executed_for: Option<usize>,
    /// The client's own entries for candidate providers' owned header names,
    /// removed at `mesh_authz`'s `before_proxy` so no policy plugin before
    /// dispatch sees a forged copy. When the reached destination is admitted
    /// they are restored, unchanged, except for the names that destination's
    /// own provider owns (its staged result decides those, even when it
    /// returned no value); a destination that owes no check gets them all
    /// back. A refused request, and proxy core's final check (which runs after
    /// request transformers), restore nothing.
    stripped_client_headers: Vec<(String, String)>,
}

impl std::fmt::Debug for NodeWaypointBranchCustom {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeWaypointBranchCustom")
            .field("pending", &self.pending.len())
            .field("executed_for", &self.executed_for)
            .field(
                "stripped_client_headers",
                &self.stripped_client_headers.len(),
            )
            .finish_non_exhaustive()
    }
}

/// Per-destination authorization verdicts for one request on a carried
/// NodeWaypoint VirtualService route whose `mesh_route_dispatch` rules can
/// select a destination other than the route's own (issue #7383).
///
/// `mesh_authz` evaluates every candidate destination's DENY/ALLOW tiers
/// before route dispatch picks a rule and records the verdicts here, together
/// with each candidate's pending CUSTOM delegation. The destination the
/// request finally reaches is admitted only when its own verdict allowed it
/// and its own CUSTOM check (if any) ran for it and allowed it. A destination
/// the table does not name, or one with no recorded verdict, is refused.
/// Recording allocates nothing unless a candidate audits, is denied, or owes
/// a CUSTOM check.
#[derive(Debug, Clone)]
pub(crate) struct NodeWaypointRouteBranchAuthz {
    branches: Arc<NodeWaypointRouteBranches>,
    /// Bit `i` set: candidate `i` was evaluated.
    evaluated: u64,
    /// Bit `i` set: candidate `i`'s DENY/ALLOW tiers allowed the request (a
    /// pending CUSTOM check is still required).
    allowed: u64,
    /// Audit and deny outcomes, keyed by candidate index.
    outcomes: Vec<(usize, NodeWaypointBranchOutcome)>,
    /// The authz principal the deny drilldown records.
    source_for_log: Option<String>,
    /// Pending CUSTOM delegations; `None` when no candidate owes one.
    custom: Option<Box<NodeWaypointBranchCustom>>,
}

impl NodeWaypointRouteBranchAuthz {
    fn verdict(&self, index: Option<usize>) -> NodeWaypointBranchVerdict<'_> {
        let Some(index) = index.filter(|index| *index < MAX_NODE_WAYPOINT_ROUTE_BRANCHES) else {
            return NodeWaypointBranchVerdict::Unknown;
        };
        let bit = 1u64 << index;
        if self.evaluated & bit == 0 {
            return NodeWaypointBranchVerdict::Unknown;
        }
        let outcome = self
            .outcomes
            .iter()
            .find(|(candidate, _)| *candidate == index)
            .map(|(_, outcome)| outcome);
        // A CUSTOM check that already ran for one candidate applied that
        // provider's mutations to this request: no other candidate may be
        // reached afterwards (it would inherit them).
        let custom = self.custom.as_deref();
        if let Some(executed) = custom.and_then(|custom| custom.executed_for)
            && executed != index
        {
            return NodeWaypointBranchVerdict::Rebound;
        }
        let pending = custom
            .filter(|custom| custom.executed_for != Some(index))
            .and_then(|custom| {
                custom
                    .pending
                    .iter()
                    .find(|(candidate, _)| *candidate == index)
                    .map(|(_, delegation)| delegation)
            });
        if self.allowed & bit == 0 {
            return match outcome {
                Some(NodeWaypointBranchOutcome::Deny { policy, kind }) => {
                    NodeWaypointBranchVerdict::Denied {
                        policy: policy.as_str(),
                        kind: *kind,
                        pending,
                    }
                }
                _ => NodeWaypointBranchVerdict::Unknown,
            };
        }
        let audit = match outcome {
            Some(NodeWaypointBranchOutcome::Audit(policy)) => Some(policy.as_str()),
            _ => None,
        };
        NodeWaypointBranchVerdict::Allowed { audit, pending }
    }

    /// Fold another `mesh_authz` instance's verdicts into these: a candidate
    /// stays allowed only when both allowed it. Tables of different shape, or
    /// records that owe CUSTOM checks (two executors cannot share one
    /// admission), cannot be aligned, so every candidate is refused (fail
    /// closed).
    fn merge(&mut self, other: Self) {
        let aligned = self.custom.is_none()
            && other.custom.is_none()
            && (Arc::ptr_eq(&self.branches, &other.branches)
                || (self.branches.branches.len() == other.branches.branches.len()
                    && self
                        .branches
                        .branches
                        .iter()
                        .zip(other.branches.branches.iter())
                        .all(|(left, right)| left.key == right.key)));
        if !aligned {
            self.allowed = 0;
            return;
        }
        self.evaluated &= other.evaluated;
        let newly_denied = self.allowed & !other.allowed;
        self.allowed &= other.allowed;
        for (index, outcome) in other.outcomes {
            let denial = matches!(outcome, NodeWaypointBranchOutcome::Deny { .. });
            if denial && newly_denied & (1u64 << index) != 0 {
                self.outcomes.retain(|(candidate, _)| *candidate != index);
                self.outcomes.insert(0, (index, outcome));
            } else if !self
                .outcomes
                .iter()
                .any(|(candidate, _)| *candidate == index)
            {
                self.outcomes.push((index, outcome));
            }
        }
        if self.source_for_log.is_none() {
            self.source_for_log = other.source_for_log;
        }
    }
}

enum NodeWaypointBranchVerdict<'a> {
    /// The DENY/ALLOW tiers allowed the destination; `pending` is the CUSTOM
    /// check it still owes (not yet run for it).
    Allowed {
        audit: Option<&'a str>,
        pending: Option<&'a MeshAuthzCustomDelegation>,
    },
    /// The DENY/ALLOW tiers refused the destination; `pending` is the CUSTOM
    /// check that still decides first when the destination is reached.
    Denied {
        policy: &'a str,
        kind: NodeWaypointBranchDenyKind,
        pending: Option<&'a MeshAuthzCustomDelegation>,
    },
    /// A CUSTOM check already ran for a different candidate.
    Rebound,
    Unknown,
}

/// Deny policy recorded for a candidate whose policy port cannot be resolved
/// to exactly one port.
const NODE_WAYPOINT_ROUTE_BRANCH_PORT_UNRESOLVED_POLICY: &str = "route_branch_port_unresolved";

/// The destination facts an alternative candidate replaced on the shared
/// `MeshAuthzRequest`, restored once that candidate has been judged.
struct CandidateDestinationFacts {
    port: Option<u16>,
    port_attribute: SavedConditionAttribute,
    destination_ip: Option<std::net::IpAddr>,
    destination_ip_attribute: Option<(String, MeshAuthzAttribute)>,
}

/// What substituting one condition attribute did, so it can be undone.
enum SavedConditionAttribute {
    Untouched,
    Inserted,
    Replaced(MeshAuthzAttribute),
}

/// One candidate's local verdict, deny/audit outcome and pending CUSTOM
/// delegation from its policy evaluation. Two different applicable providers
/// refuse the candidate (Istio permits one per workload).
fn branch_outcome_from_evaluation(
    evaluation: MeshAuthzEvaluation,
) -> (
    bool,
    Option<NodeWaypointBranchOutcome>,
    Option<MeshAuthzCustomDelegation>,
) {
    if evaluation.custom_provider_conflict {
        return (
            false,
            Some(NodeWaypointBranchOutcome::Deny {
                policy: crate::modes::mesh::policy::MESH_AUTHZ_CUSTOM_PROVIDER_CONFLICT.to_string(),
                kind: NodeWaypointBranchDenyKind::CustomProviderConflict,
            }),
            None,
        );
    }
    let pending = evaluation.custom;
    match evaluation.decision {
        MeshAuthzDecision::Allow => (true, None, pending),
        MeshAuthzDecision::Audit { policy } => (
            true,
            Some(NodeWaypointBranchOutcome::Audit(policy)),
            pending,
        ),
        // Istio evaluates CUSTOM before DENY/ALLOW: a locally refused
        // candidate keeps its delegation, so when it is reached its provider
        // still decides first (a provider refusal keeps the provider's own
        // response) and the stored local denial applies only if the provider
        // allows.
        MeshAuthzDecision::Deny { policy } => (
            false,
            Some(NodeWaypointBranchOutcome::Deny {
                policy,
                kind: NodeWaypointBranchDenyKind::Policy,
            }),
            pending,
        ),
    }
}

/// Record this instance's per-destination verdicts on the request. A second
/// `mesh_authz` instance on the same request folds its verdicts in
/// conjunctively instead of replacing the first instance's.
fn install_node_waypoint_route_branch_authz(
    ctx: &mut RequestContext,
    mut record: NodeWaypointRouteBranchAuthz,
    source_for_log: Option<&str>,
) {
    // Only a refusal reads the principal, so only a record that can refuse
    // pays for the copy.
    if record.custom.is_some()
        || record
            .outcomes
            .iter()
            .any(|(_, outcome)| matches!(outcome, NodeWaypointBranchOutcome::Deny { .. }))
    {
        record.source_for_log = source_for_log.map(str::to_string);
    }
    match ctx.node_waypoint_route_branch_authz.as_mut() {
        Some(existing) => existing.merge(record),
        None => ctx.node_waypoint_route_branch_authz = Some(record),
    }
}

/// Deny policy recorded when a request reaches a destination its route's
/// verdict table does not name, or a different destination than the one
/// whose CUSTOM check already ran.
const NODE_WAYPOINT_ROUTE_BRANCH_UNKNOWN_POLICY: &str = "route_branch_unauthorized";

/// Whether this request carries per-destination verdicts (a carried
/// NodeWaypoint route whose dispatch rules can change its destination). When
/// it does, the verdicts replace the blanket route-override refusal.
pub(crate) fn has_node_waypoint_route_branch_authz(ctx: &RequestContext) -> bool {
    ctx.node_waypoint_route_branch_authz.is_some()
}

/// The destination the request reaches now: its effective route override,
/// or the route's own destination when none is set.
fn node_waypoint_effective_branch_destination(
    ctx: &RequestContext,
) -> NodeWaypointBranchDestination<'_> {
    let (own_host, own_port) = ctx.matched_proxy.as_deref().map_or(("", 0), |proxy| {
        (proxy.backend_host.as_str(), proxy.backend_port)
    });
    match (
        ctx.route_override_upstream_id.as_deref(),
        ctx.route_override_backend_host.as_deref(),
        ctx.route_override_backend_port,
    ) {
        (None, None, None) => NodeWaypointBranchDestination::Own,
        (Some(upstream_id), None, None) => NodeWaypointBranchDestination::Upstream(upstream_id),
        (None, host, port) => NodeWaypointBranchDestination::Backend {
            host: host.unwrap_or(own_host),
            port: port.unwrap_or(own_port),
        },
        _ => NodeWaypointBranchDestination::Unknown,
    }
}

/// What admitting one candidate requires, resolved with only shared borrows
/// of the request so the caller can then act on it.
enum NodeWaypointBranchAdmission {
    Admit(Option<String>),
    RunCustom {
        index: usize,
        audit: Option<String>,
        delegation: MeshAuthzCustomDelegation,
        /// The destination's local denial, applied only if the provider
        /// allows (CUSTOM is evaluated before DENY/ALLOW).
        local_denial: Option<(String, NodeWaypointBranchDenyKind)>,
    },
    Refuse {
        policy: String,
        kind: NodeWaypointBranchRefusal,
    },
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum NodeWaypointBranchRefusal {
    Deny(NodeWaypointBranchDenyKind),
    /// The candidate owes a CUSTOM check this enforcement point cannot run.
    CustomUnexecuted,
}

fn node_waypoint_branch_admission(
    record: &NodeWaypointRouteBranchAuthz,
    index: Option<usize>,
) -> NodeWaypointBranchAdmission {
    match record.verdict(index) {
        NodeWaypointBranchVerdict::Allowed {
            audit,
            pending: None,
        } => NodeWaypointBranchAdmission::Admit(audit.map(str::to_string)),
        NodeWaypointBranchVerdict::Allowed {
            audit,
            pending: Some(delegation),
        } => match index {
            Some(index) => NodeWaypointBranchAdmission::RunCustom {
                index,
                audit: audit.map(str::to_string),
                delegation: delegation.clone(),
                local_denial: None,
            },
            None => NodeWaypointBranchAdmission::Refuse {
                policy: NODE_WAYPOINT_ROUTE_BRANCH_UNKNOWN_POLICY.to_string(),
                kind: NodeWaypointBranchRefusal::Deny(NodeWaypointBranchDenyKind::Policy),
            },
        },
        NodeWaypointBranchVerdict::Denied {
            policy,
            kind,
            pending: Some(delegation),
        } => match index {
            Some(index) => NodeWaypointBranchAdmission::RunCustom {
                index,
                audit: None,
                delegation: delegation.clone(),
                local_denial: Some((policy.to_string(), kind)),
            },
            None => NodeWaypointBranchAdmission::Refuse {
                policy: policy.to_string(),
                kind: NodeWaypointBranchRefusal::Deny(kind),
            },
        },
        NodeWaypointBranchVerdict::Denied {
            policy,
            kind,
            pending: None,
        } => NodeWaypointBranchAdmission::Refuse {
            policy: policy.to_string(),
            kind: NodeWaypointBranchRefusal::Deny(kind),
        },
        NodeWaypointBranchVerdict::Rebound | NodeWaypointBranchVerdict::Unknown => {
            NodeWaypointBranchAdmission::Refuse {
                policy: NODE_WAYPOINT_ROUTE_BRANCH_UNKNOWN_POLICY.to_string(),
                kind: NodeWaypointBranchRefusal::Deny(NodeWaypointBranchDenyKind::Policy),
            }
        }
    }
}

/// Record a branch refusal exactly as the destination's own policy refusal
/// is recorded (deny metadata, policy-deny row, NodeWaypoint rejection
/// counter, and the CUSTOM counters for a CUSTOM refusal), and build its
/// response unless `response` already carries the provider's own.
fn refuse_node_waypoint_route_branch(
    ctx: &mut RequestContext,
    policy: String,
    kind: NodeWaypointBranchRefusal,
    response: Option<PluginResult>,
) -> PluginResult {
    let (source, deny_destination) = ctx
        .node_waypoint_route_branch_authz
        .as_ref()
        .map(|record| {
            (
                record.source_for_log.clone(),
                record.branches.deny_destination.clone(),
            )
        })
        .unwrap_or_default();
    match kind {
        NodeWaypointBranchRefusal::Deny(NodeWaypointBranchDenyKind::DestinationScopeMissing) => {
            ctx.metadata.insert(
                "mesh_authz.destination_scope_missing".to_string(),
                "true".to_string(),
            );
        }
        NodeWaypointBranchRefusal::Deny(NodeWaypointBranchDenyKind::CustomProviderConflict) => {
            let reason = crate::plugins::mesh::ext_authz::MeshExtAuthzReason::ProviderConflict;
            crate::plugins::mesh::ext_authz::record(reason, false);
            ctx.metadata.insert(
                "mesh_authz.ext_authz_outcome".to_string(),
                reason.as_str().to_string(),
            );
        }
        NodeWaypointBranchRefusal::CustomUnexecuted => {
            let reason = crate::plugins::mesh::ext_authz::MeshExtAuthzReason::Unexecutable;
            crate::plugins::mesh::ext_authz::record(reason, false);
            ctx.metadata.insert(
                "mesh_authz.ext_authz_outcome".to_string(),
                reason.as_str().to_string(),
            );
        }
        NodeWaypointBranchRefusal::Deny(NodeWaypointBranchDenyKind::Policy) => {}
    }
    ctx.metadata
        .insert("mesh_authz.deny_policy".to_string(), policy.clone());
    policy_deny_log::record_global(PolicyDenyEvent {
        rule: policy.clone(),
        source,
        destination: deny_destination,
        reason: policy,
        at: UtcTimestamp::now(),
        reevaluation: ctx
            .metadata
            .contains_key(MESH_AUTHZ_REEVALUATION_METADATA_KEY),
    });
    // Verdicts are recorded only for ordinary requests (never a live-tunnel
    // re-evaluation or a refused asserted identity), so a refusal always
    // counts like the destination policy's own refusal would.
    crate::modes::mesh::node_waypoint_observability::record_destination_policy_rejection(
        match kind {
            NodeWaypointBranchRefusal::Deny(NodeWaypointBranchDenyKind::DestinationScopeMissing) => crate::modes::mesh::node_waypoint_observability::NodeWaypointDestinationPolicyRejectReason::DestinationScopeMissing,
            _ => crate::modes::mesh::node_waypoint_observability::NodeWaypointDestinationPolicyRejectReason::AuthzDeny,
        },
    );
    response.unwrap_or_else(|| PluginResult::Reject {
        status_code: 403,
        body: match kind {
            NodeWaypointBranchRefusal::Deny(
                NodeWaypointBranchDenyKind::DestinationScopeMissing,
            ) => r#"{"error":"Mesh authorization denied: missing destination policy scope"}"#,
            _ => r#"{"error":"Mesh authorization denied"}"#,
        }
        .into(),
        headers: HashMap::new(),
    })
}

fn admit_node_waypoint_branch_audit(ctx: &mut RequestContext, audit: Option<String>) {
    if let Some(policy) = audit {
        ctx.metadata
            .insert("mesh_authz.audit_policy".to_string(), policy);
    }
}

/// Admit or refuse the destination the request reaches now (its effective
/// route override, or the route's own destination) under this request's
/// per-destination verdicts, running that destination's own CUSTOM check when
/// it owes one. The dispatch finalizer calls this once, after every
/// `mesh_route_dispatch` instance has run (so no intermediate destination a
/// later instance replaces is judged) and before any request transformer.
///
/// The selected destination's provider decides first (CUSTOM before
/// DENY/ALLOW): a provider refusal is returned with the provider's own status
/// and allowlisted headers, and a destination its DENY/ALLOW tiers refuse is
/// refused only after its provider allowed. `None` admits it: stamps
/// `mesh_authz.audit_policy` when that destination's policy audited the
/// request and installs the destination's own provider's
/// `headersToUpstreamOnAllow` result on `headers` (its
/// `headersToDownstreamOnAllow` result is staged for the response). `Some` is
/// the refusal that destination's own policy produces: the same body, deny
/// metadata, policy-deny row and counters. A destination the table does not
/// name, one without a verdict, or one other than the destination whose
/// CUSTOM check already ran, is refused. Returns `None` when the request
/// carries no verdicts.
pub(crate) async fn admit_node_waypoint_route_branch_for_effective_destination(
    ctx: &mut RequestContext,
    headers: &mut HashMap<String, String>,
) -> Option<PluginResult> {
    let index = ctx
        .node_waypoint_route_branch_authz
        .as_ref()?
        .branches
        .position(node_waypoint_effective_branch_destination(ctx));
    admit_node_waypoint_route_branch_index(ctx, headers, index).await
}

async fn admit_node_waypoint_route_branch_index(
    ctx: &mut RequestContext,
    headers: &mut HashMap<String, String>,
    index: Option<usize>,
) -> Option<PluginResult> {
    let record = ctx.node_waypoint_route_branch_authz.as_ref()?;
    match node_waypoint_branch_admission(record, index) {
        NodeWaypointBranchAdmission::Admit(audit) => {
            // The reached destination owes no CUSTOM check: the client's own
            // values of other destinations' provider-owned names go through
            // unchanged, as they would on a route with no other candidate.
            if let Some(custom) = ctx
                .node_waypoint_route_branch_authz
                .as_mut()
                .and_then(|record| record.custom.as_deref_mut())
            {
                for (name, value) in std::mem::take(&mut custom.stripped_client_headers) {
                    headers.entry(name).or_insert(value);
                }
            }
            admit_node_waypoint_branch_audit(ctx, audit);
            None
        }
        NodeWaypointBranchAdmission::Refuse { policy, kind } => {
            Some(refuse_node_waypoint_route_branch(ctx, policy, kind, None))
        }
        NodeWaypointBranchAdmission::RunCustom {
            index,
            audit,
            delegation,
            local_denial,
        } => {
            // Owned copies only on this CUSTOM path, which calls out anyway.
            // A pending delegation always comes with its inputs; refuse
            // rather than admit if that ever does not hold.
            let Some(custom) = record.custom.as_deref() else {
                return Some(refuse_node_waypoint_route_branch(
                    ctx,
                    format!("custom:{}", delegation.policy),
                    NodeWaypointBranchRefusal::CustomUnexecuted,
                    None,
                ));
            };
            let (executor, instance_id, inputs) = (
                custom.executor.clone(),
                custom.instance_id,
                custom.inputs.clone(),
            );
            // Bind the check to this candidate BEFORE it runs: whatever its
            // outcome, no other candidate may be reached afterwards.
            if let Some(custom) = ctx
                .node_waypoint_route_branch_authz
                .as_mut()
                .and_then(|record| record.custom.as_deref_mut())
            {
                custom.executed_for = Some(index);
            }
            if let Some(reject) =
                run_mesh_custom_check(ctx, executor.as_ref(), instance_id, &delegation, &inputs)
                    .await
            {
                return Some(refuse_node_waypoint_route_branch(
                    ctx,
                    format!("custom:{}", delegation.policy),
                    NodeWaypointBranchRefusal::Deny(NodeWaypointBranchDenyKind::Policy),
                    Some(reject),
                ));
            }
            if let Some((policy, kind)) = local_denial {
                // The provider allowed, but the destination's DENY/ALLOW
                // tiers refuse: none of the provider's mutations apply.
                if let Some(state) = ctx.plugin_state_opt_mut() {
                    state.mesh_ext_authz_upstream_headers.remove(&instance_id);
                    state.mesh_ext_authz_downstream_headers.remove(&instance_id);
                }
                return Some(refuse_node_waypoint_route_branch(
                    ctx,
                    policy,
                    NodeWaypointBranchRefusal::Deny(kind),
                    None,
                ));
            }
            // The client's copies of names only OTHER candidates' providers
            // own go through unchanged; the selected provider's own names are
            // discarded (its staged result below decides them, even when it
            // returned no value).
            if let Some(custom) = ctx
                .node_waypoint_route_branch_authz
                .as_mut()
                .and_then(|record| record.custom.as_deref_mut())
            {
                let selected_owned = executor
                    .as_ref()
                    .map(|executor| executor.upstream_allow_header_names(&delegation.provider))
                    .unwrap_or_default();
                for (name, value) in std::mem::take(&mut custom.stripped_client_headers) {
                    let owned_by_selected = selected_owned.iter().any(|owned| {
                        crate::proxy::headers::field_names_equivalent_for_backends(
                            &name,
                            owned.as_str(),
                        )
                    });
                    if !owned_by_selected {
                        headers.entry(name).or_insert(value);
                    }
                }
            }
            // Only the reached destination's own provider result is applied,
            // here, before any later request transformer runs.
            if let Some(staged) = ctx
                .plugin_state_opt_mut()
                .and_then(|state| state.mesh_ext_authz_upstream_headers.remove(&instance_id))
            {
                apply_staged_ext_authz_upstream_headers(ctx, headers, staged);
            }
            admit_node_waypoint_branch_audit(ctx, audit);
            None
        }
    }
}

/// Admit or refuse the destination a request finally reaches after the whole
/// `before_proxy` pass, from its effective route override (or the route's own
/// destination when none is set). Proxy core runs this once every
/// `before_proxy` hook has run, so the verdicts hold whether or not route
/// dispatch ran, matched, or stood down. It runs no CUSTOM check (a provider
/// mutation applied after every request transformer would bypass them): a
/// destination that still owes its check here is refused. `None` when the
/// request carries no verdicts.
pub(crate) fn enforce_node_waypoint_route_branch_for_effective_destination(
    ctx: &mut RequestContext,
) -> Option<PluginResult> {
    let record = ctx.node_waypoint_route_branch_authz.as_ref()?;
    let index = record
        .branches
        .position(node_waypoint_effective_branch_destination(ctx));
    // Resolved with shared borrows first, so nothing is copied unless the
    // destination is refused or audited.
    match node_waypoint_branch_admission(record, index) {
        NodeWaypointBranchAdmission::Admit(audit) => {
            admit_node_waypoint_branch_audit(ctx, audit);
            None
        }
        NodeWaypointBranchAdmission::RunCustom { delegation, .. } => {
            Some(refuse_node_waypoint_route_branch(
                ctx,
                format!("custom:{}", delegation.policy),
                NodeWaypointBranchRefusal::CustomUnexecuted,
                None,
            ))
        }
        NodeWaypointBranchAdmission::Refuse { policy, kind } => {
            Some(refuse_node_waypoint_route_branch(ctx, policy, kind, None))
        }
    }
}

/// Generated upstream ids are unique only within a namespace:
/// `mesh_outbound_upstream_id` joins namespace and Service name with `-`, so
/// `a`/`b-c` and `a-b`/`c` share one id. Every upstream-keyed destination
/// lookup is therefore keyed by `(namespace, id)`, without allocating.
pub(crate) struct NamespacedUpstreamMap<T> {
    by_namespace: HashMap<String, HashMap<String, T>>,
}

impl<T> Default for NamespacedUpstreamMap<T> {
    fn default() -> Self {
        Self {
            by_namespace: HashMap::new(),
        }
    }
}

impl<T> NamespacedUpstreamMap<T> {
    fn insert(&mut self, namespace: &str, id: String, value: T) {
        self.by_namespace
            .entry(namespace.to_string())
            .or_default()
            .insert(id, value);
    }

    fn get(&self, namespace: &str, id: &str) -> Option<&T> {
        self.by_namespace.get(namespace)?.get(id)
    }
}

/// Destination workload scopes indexed by the route target a request is
/// dispatched to. `mesh_authz` builds one per generation for NodeWaypoint and
/// ServiceWaypoint; NodeWaypoint RequestAuthentication selection
/// (`crate::modes::mesh`) builds the same index so both decide "which
/// workloads does this route reach" identically.
#[derive(Default)]
#[doc(hidden)]
pub struct DestinationPolicyScopeIndex {
    by_upstream: NamespacedUpstreamMap<Vec<crate::modes::mesh::runtime::PolicyScopeCache>>,
    by_backend: HashMap<DestinationBackendKey, Vec<crate::modes::mesh::runtime::PolicyScopeCache>>,
    by_namespaced_backend: HashMap<
        NamespacedDestinationBackendKey,
        Vec<crate::modes::mesh::runtime::PolicyScopeCache>,
    >,
    backend_aliases_by_backend: HashMap<DestinationBackendKey, Vec<DestinationBackendKey>>,
    backend_aliases_by_namespaced_backend:
        HashMap<NamespacedDestinationBackendKey, Vec<DestinationBackendKey>>,
    same_namespace_backend_alias_by_backend:
        HashMap<NamespacedDestinationBackendKey, DestinationBackendKey>,
    service_backend_hosts: HashSet<String>,
    namespaced_service_backend_hosts: HashSet<NamespacedDestinationBackendHostKey>,
    route_upstreams_requiring_scope: NamespacedUpstreamMap<()>,
    /// The destination port authorization judges a request to each upstream
    /// against (`to.operation.ports`, `destination.port`): the Service port of
    /// a materialized Service upstream, or the one Service port every target
    /// of a route upstream shares. `None` when a route upstream's targets
    /// span several ports (no single policy port exists).
    upstream_policy_ports: NamespacedUpstreamMap<Option<u16>>,
    /// Destination workload scopes of each NodeWaypoint UDP/DTLS listener
    /// proxy, keyed by its generated id
    /// ([`crate::modes::mesh::node_waypoint_udp_proxy_id`], which encodes the
    /// Service namespace, name, and port). A datagram session's stamped scope
    /// is its SOURCE pod's, so the stream path judges the Service the listener
    /// fronts from these.
    by_node_waypoint_udp_proxy: HashMap<String, Vec<crate::modes::mesh::runtime::PolicyScopeCache>>,
}

impl DestinationPolicyScopeIndex {
    /// Destination workload scopes for one route target, resolved exactly as
    /// `mesh_authz` resolves a matched proxy: an `upstream_id` is decided by
    /// the upstream index alone, and a direct backend by its qualified alias
    /// first, then by its name in `namespace`. `None` means the target is not
    /// a modeled destination (or not fully resolvable).
    #[doc(hidden)]
    pub fn scopes_for_target(
        &self,
        namespace: &str,
        upstream_id: Option<&str>,
        backend_host: &str,
        backend_port: u16,
    ) -> Option<&[crate::modes::mesh::runtime::PolicyScopeCache]> {
        if let Some(upstream_id) = upstream_id {
            return self
                .by_upstream
                .get(namespace, upstream_id)
                .map(Vec::as_slice);
        }
        let backend_key = DestinationBackendKey::new(backend_host, backend_port)?;
        if let Some(scopes) = self.by_backend.get(&backend_key) {
            return Some(scopes);
        }
        let namespaced_backend_key =
            NamespacedDestinationBackendKey::new(namespace, backend_host, backend_port)?;
        self.by_namespaced_backend
            .get(&namespaced_backend_key)
            .map(Vec::as_slice)
    }
}

impl DestinationPolicyScopeIndex {
    /// Whether a route target reaches a modeled destination, so a missing
    /// scope means "unresolved" rather than "not a mesh workload". Mirrors
    /// `MeshAuthz::proxy_requires_destination_scope` for an index built with
    /// route-upstream metadata.
    #[doc(hidden)]
    pub fn target_requires_scope(
        &self,
        namespace: &str,
        upstream_id: Option<&str>,
        backend_host: &str,
    ) -> bool {
        if let Some(upstream_id) = upstream_id {
            return upstream_id.starts_with("__mesh-out-upstream-")
                || upstream_id.starts_with(
                    crate::modes::mesh::service_waypoint_l7::SERVICE_WAYPOINT_L7_UPSTREAM_ID_PREFIX,
                )
                || (node_waypoint_generated_route_upstream_id(upstream_id)
                    && self
                        .route_upstreams_requiring_scope
                        .get(namespace, upstream_id)
                        .is_some());
        }
        if normalize_destination_backend_host(backend_host)
            .is_some_and(|host| self.service_backend_hosts.contains(&host))
        {
            return true;
        }
        NamespacedDestinationBackendHostKey::new(namespace, backend_host)
            .is_some_and(|key| self.namespaced_service_backend_hosts.contains(&key))
    }
}

/// Build the NodeWaypoint destination scope index from the same config keys
/// the `mesh_authz` instance reads (`cluster_domain`, `cluster_domains`,
/// `node_waypoint_route_upstreams`).
#[doc(hidden)]
pub fn node_waypoint_destination_scope_index(
    slice: &MeshSlice,
    config: &Value,
) -> Result<DestinationPolicyScopeIndex, String> {
    let cluster_domains = normalized_cluster_domains(config);
    let (_, route_upstreams) = parse_node_waypoint_route_upstreams(config)?;
    let destination_workloads = parse_node_waypoint_route_destination_workloads(config)?;
    Ok(destination_policy_scope_index(
        slice,
        &cluster_domains,
        &route_upstreams,
        &destination_workloads,
    ))
}

/// The workloads that back authorized cross-namespace route destinations only
/// (issue #7499), which the data plane keeps out of the routing view and so
/// out of the embedded `mesh_slice` (review F4, round 5): they scope ONLY the
/// cross-namespace destination clones a carried route dials, never an
/// ordinary Service upstream.
fn parse_node_waypoint_route_destination_workloads(
    config: &Value,
) -> Result<Vec<crate::modes::mesh::config::Workload>, String> {
    match config.get("node_waypoint_route_destination_workloads") {
        Some(value) => crate::util::json_object::from_json_object_vec_value::<
            crate::modes::mesh::config::Workload,
        >(value.clone())
        .map_err(|error| {
            format!("mesh_authz: invalid `node_waypoint_route_destination_workloads`: {error}")
        }),
        None => Ok(Vec::new()),
    }
}

/// The `(namespace, name)` of every AuthorizationPolicy the slice carries
/// only because it selects an authorized cross-namespace route destination
/// (issue #7499). They govern those destinations' scopes like any policy,
/// but never decide whether an unresolved SOURCE scope fails closed: without
/// the grant they would not be loaded at all (review F4, round 5).
#[derive(Default)]
struct RouteDestinationPolicies {
    by_index: HashMap<usize, (String, String)>,
    by_key: HashSet<(String, String)>,
}

fn parse_node_waypoint_route_destination_policies(
    config: &Value,
) -> Result<RouteDestinationPolicies, String> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct PolicyRef {
        namespace: String,
        name: String,
        #[serde(default)]
        record_index: Option<usize>,
    }
    match config.get("node_waypoint_route_destination_policies") {
        Some(value) => {
            crate::util::json_object::from_json_object_vec_value::<PolicyRef>(value.clone())
                .map(|refs| {
                    let mut out = RouteDestinationPolicies::default();
                    for policy in refs {
                        if let Some(index) = policy.record_index {
                            out.by_index.insert(index, (policy.namespace, policy.name));
                        } else {
                            out.by_key.insert((policy.namespace, policy.name));
                        }
                    }
                    out
                })
                .map_err(|error| {
                    format!(
                        "mesh_authz: invalid `node_waypoint_route_destination_policies`: {error}"
                    )
                })
        }
        None => Ok(RouteDestinationPolicies::default()),
    }
}

/// One `node_waypoint_route_upstreams` entry. Closed with its `targets`
/// (issue #6616): a misspelled `service_name` / `service_port` would silently
/// resolve the route target to a different destination policy scope.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct NodeWaypointRouteUpstreamConfig {
    id: String,
    namespace: String,
    #[serde(default)]
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    targets: Vec<NodeWaypointRouteTargetConfig>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct NodeWaypointRouteTargetConfig {
    host: String,
    port: u16,
    #[serde(default)]
    service_namespace: Option<String>,
    #[serde(default)]
    service_name: Option<String>,
    #[serde(default)]
    service_port: Option<u16>,
}

#[derive(Clone)]
struct ServicePortDestinationScopes {
    scopes: Vec<crate::modes::mesh::runtime::PolicyScopeCache>,
    endpoint_backends: HashSet<DestinationBackendKey>,
    endpoint_scopes:
        HashMap<DestinationBackendKey, Vec<crate::modes::mesh::runtime::PolicyScopeCache>>,
}

impl ConditionAttributeKeys {
    fn from_policies(policies: &[MeshPolicy]) -> Self {
        let mut keys = ConditionAttributeKeys::default();
        for policy in policies {
            for rule in &policy.rules {
                for condition in &rule.when {
                    keys.note_key(&condition.key);
                }
            }
        }
        keys
    }

    fn note_key(&mut self, key: &str) {
        self.any = true;
        match key {
            ATTR_SOURCE_PRINCIPAL => self.source_principal = true,
            ATTR_SOURCE_NAMESPACE => self.source_namespace = true,
            ATTR_SOURCE_SERVICE_ACCOUNT => self.source_service_account = true,
            ATTR_SOURCE_TRUST_DOMAIN => self.source_trust_domain = true,
            ATTR_SOURCE_IP => self.source_ip = true,
            ATTR_REMOTE_IP => self.remote_ip = true,
            ATTR_DESTINATION_IP => self.destination_ip = true,
            ATTR_REQUEST_AUTH_PRINCIPAL => self.request_auth_principal = true,
            ATTR_REQUEST_AUTH_PRESENTER => self.request_auth_presenter = true,
            ATTR_REQUEST_AUTH_AUDIENCES => self.request_auth_audiences = true,
            ATTR_DESTINATION_PORT => self.destination_port = true,
            ATTR_CONNECTION_SNI => self.connection_sni = true,
            _ => {
                if bracketed_mesh_attribute_name(key, ATTR_REQUEST_HEADERS_PREFIX).is_some() {
                    self.header_keys.insert(key.to_string());
                } else if bracketed_mesh_attribute_name(key, ATTR_REQUEST_AUTH_CLAIMS_PREFIX)
                    .is_some()
                {
                    self.claim_keys.insert(key.to_string());
                }
                // Anything left is an `experimental.envoy.filters.*` key or a
                // key config validation rejects. Neither has an attribute to
                // materialize, and the evaluator resolves BOTH as
                // UNSOURCEABLE via
                // `crate::modes::mesh::policy::condition_kind_is_sourceable`
                // (DENY still matches, ALLOW/AUDIT never matches) — not as a
                // merely absent attribute. Do not "fix" a miss here by adding
                // an omission-means-absent branch; see the note above
                // `ATTR_SOURCE_PRINCIPAL`.
            }
        }
    }
}

fn normalize_destination_backend_host(host: &str) -> Option<String> {
    let trimmed = host.trim();
    let normalized = trimmed.trim_end_matches('.').to_ascii_lowercase();
    if normalized.is_empty() {
        return None;
    }
    // An ABSOLUTE two-label name (`ratings.other.`) is an external host that
    // no cluster DNS search suffix completes (issue #7499), so it must never
    // fold onto the relative `<svc>.<ns>` Service alias and inherit that
    // Service's destination policy (review F6, round 5). It keeps its root
    // dot, which no Service alias, workload address or namespace carries.
    if trimmed.ends_with('.') && normalized.matches('.').count() == 1 {
        return Some(format!("{normalized}."));
    }
    Some(normalized)
}

fn node_waypoint_generated_route_upstream_id(upstream_id: &str) -> bool {
    upstream_id.starts_with("istio-vs-upstream-")
        || upstream_id.starts_with("gwapi-route-upstream-")
}

fn normalized_cluster_domains(config: &Value) -> Vec<String> {
    fn push_domain(domains: &mut Vec<String>, seen: &mut HashSet<String>, value: &str) {
        let domain = value.trim().trim_matches('.').to_ascii_lowercase();
        if !domain.is_empty() && seen.insert(domain.clone()) {
            domains.push(domain);
        }
    }

    let mut domains = Vec::new();
    let mut seen = HashSet::new();
    if let Some(domain) = config.get("cluster_domain").and_then(Value::as_str) {
        push_domain(&mut domains, &mut seen, domain);
    }
    if let Some(extra_domains) = config.get("cluster_domains").and_then(Value::as_array) {
        for domain in extra_domains.iter().filter_map(Value::as_str) {
            push_domain(&mut domains, &mut seen, domain);
        }
    }
    if domains.is_empty() {
        domains.push("cluster.local".to_string());
    }
    domains
}

fn service_qualified_host_aliases(
    service: &crate::modes::mesh::config::MeshService,
    cluster_domains: &[String],
) -> Vec<String> {
    let mut aliases = vec![
        format!("{}.{}", service.name, service.namespace),
        format!("{}.{}.svc", service.name, service.namespace),
    ];
    for cluster_domain in cluster_domains {
        let cluster_domain = cluster_domain.trim().trim_matches('.');
        if cluster_domain.is_empty() {
            continue;
        }
        aliases.push(format!(
            "{}.{}.svc.{}",
            service.name, service.namespace, cluster_domain
        ));
    }
    aliases
}

/// Insertion-ordered set of destination policy scopes.
///
/// Replicas of one Deployment share a SPIFFE identity, namespace and labels,
/// so every backing workload of a service usually yields the SAME destination
/// scope. Each listed scope costs one full policy evaluation per request
/// (`evaluate_destination_policy_scopes`), so collapsing equal scopes at index
/// build time turns an endpoints × policies authorize cost into
/// distinct-scopes × policies (issue #6625).
///
/// Collapsing is behaviour-preserving: a scope's evaluation depends only on
/// the scope's own fields, and the cross-scope fold keeps the FIRST deny,
/// the FIRST audit and coalesces same-provider delegations, so a repeated
/// scope never changes the decision, the reported policy, or the delegation.
/// First-occurrence order is kept so the reported deny/audit policy stays the
/// one the uncollapsed list would have reported.
#[derive(Default)]
struct DestinationScopeSet {
    scopes: Vec<crate::modes::mesh::runtime::PolicyScopeCache>,
    by_fingerprint: HashMap<u64, Vec<usize>>,
}

impl DestinationScopeSet {
    fn insert(&mut self, scope: &crate::modes::mesh::runtime::PolicyScopeCache) {
        let bucket = self
            .by_fingerprint
            .entry(destination_scope_fingerprint(scope))
            .or_default();
        if bucket.iter().any(|&index| self.scopes[index] == *scope) {
            return;
        }
        bucket.push(self.scopes.len());
        self.scopes.push(scope.clone());
    }

    fn extend(&mut self, scopes: &[crate::modes::mesh::runtime::PolicyScopeCache]) {
        for scope in scopes {
            self.insert(scope);
        }
    }

    fn is_empty(&self) -> bool {
        self.scopes.is_empty()
    }

    fn into_vec(self) -> Vec<crate::modes::mesh::runtime::PolicyScopeCache> {
        self.scopes
    }
}

/// Hash every field `PolicyScopeCache` equality compares, so equal scopes
/// always share a bucket. Labels fold order-independently (a wrapping sum of
/// per-pair hashes) because they live in a `HashMap`. Only a fingerprint
/// collision falls back to a full equality check, which keeps index build
/// linear even for a StatefulSet whose pods each carry a unique label.
fn destination_scope_fingerprint(scope: &crate::modes::mesh::runtime::PolicyScopeCache) -> u64 {
    use std::hash::{DefaultHasher, Hash, Hasher};
    let mut labels = 0u64;
    for (key, value) in &scope.labels {
        let mut pair = DefaultHasher::new();
        key.hash(&mut pair);
        value.hash(&mut pair);
        labels = labels.wrapping_add(pair.finish());
    }
    let mut hasher = DefaultHasher::new();
    scope.spiffe_id.as_str().hash(&mut hasher);
    scope.namespace.hash(&mut hasher);
    scope.service_namespace.hash(&mut hasher);
    scope.service_name.hash(&mut hasher);
    scope.labels.len().hash(&mut hasher);
    labels.hash(&mut hasher);
    hasher.finish()
}

fn destination_policy_scopes_for_service_port(
    service: &crate::modes::mesh::config::MeshService,
    service_port: &crate::modes::mesh::config::ServicePort,
    workloads: &[crate::modes::mesh::config::Workload],
    multi_cluster: Option<&crate::modes::mesh::config::MultiClusterConfig>,
    exact_service_attachment: bool,
) -> ServicePortDestinationScopes {
    let mut scopes = DestinationScopeSet::default();
    let mut endpoint_backends = HashSet::new();
    let mut endpoint_scopes: HashMap<_, Vec<crate::modes::mesh::runtime::PolicyScopeCache>> =
        HashMap::new();
    let matched = if exact_service_attachment {
        crate::modes::mesh::matched_local_service_workloads_exact(service, workloads, multi_cluster)
    } else {
        crate::modes::mesh::matched_local_service_workloads(service, workloads, multi_cluster)
    };
    for workload in matched {
        if workload.addresses.is_empty() {
            continue;
        }
        let Some(app_port) = service_port.backend_port_for(&workload.ports) else {
            continue;
        };
        // Stamp the DESTINATION service identity from the Service this index is
        // keyed by — not from `Workload.service_name`, which names one
        // projection and cannot disambiguate a pod several Services select.
        let workload_scope = crate::modes::mesh::runtime::PolicyScopeCache::for_destination_service(
            workload,
            &service.namespace,
            &service.name,
        );
        scopes.insert(&workload_scope);
        for address in &workload.addresses {
            if let Some(key) = DestinationBackendKey::new(address, app_port) {
                endpoint_backends.insert(key.clone());
                // One address normally backs one workload, so this list stays
                // tiny; a linear check keeps it duplicate-free as well.
                let endpoint = endpoint_scopes.entry(key).or_default();
                if !endpoint.contains(&workload_scope) {
                    endpoint.push(workload_scope.clone());
                }
            }
        }
    }
    ServicePortDestinationScopes {
        scopes: scopes.into_vec(),
        endpoint_backends,
        endpoint_scopes,
    }
}

/// Destination scopes of the NodeWaypoint UDP/DTLS listener for one Service
/// port: the workloads its materializer targets
/// (`build_node_waypoint_udp_service_targets`), i.e. the Service's local
/// workloads with an address and a resolvable backend port that are enrolled on
/// `local_node`. Without a node name every such workload is kept, which can only
/// refuse more (no listener materializes without one).
fn node_waypoint_udp_destination_scopes(
    service: &crate::modes::mesh::config::MeshService,
    service_port: &crate::modes::mesh::config::ServicePort,
    workloads: &[crate::modes::mesh::config::Workload],
    multi_cluster: Option<&crate::modes::mesh::config::MultiClusterConfig>,
    local_node: Option<&str>,
) -> Vec<crate::modes::mesh::runtime::PolicyScopeCache> {
    let mut scopes = DestinationScopeSet::default();
    for workload in
        crate::modes::mesh::matched_local_service_workloads(service, workloads, multi_cluster)
    {
        if workload.addresses.is_empty() || service_port.backend_port_for(&workload.ports).is_none()
        {
            continue;
        }
        if let Some(local_node) = local_node
            && workload
                .node_waypoint
                .as_ref()
                .and_then(|endpoint| endpoint.node_name.as_deref())
                != Some(local_node)
        {
            continue;
        }
        scopes.insert(
            &crate::modes::mesh::runtime::PolicyScopeCache::for_destination_service(
                workload,
                &service.namespace,
                &service.name,
            ),
        );
    }
    scopes.into_vec()
}

fn parse_node_waypoint_route_upstreams(
    config: &Value,
) -> Result<(bool, Vec<NodeWaypointRouteUpstreamConfig>), String> {
    match config.get("node_waypoint_route_upstreams") {
        Some(value) => crate::util::json_object::from_json_object_vec_value::<
            NodeWaypointRouteUpstreamConfig,
        >(value.clone())
        .map(|upstreams| (true, upstreams))
        .map_err(|error| format!("mesh_authz: invalid `node_waypoint_route_upstreams`: {error}")),
        None => Ok((false, Vec::new())),
    }
}

fn parse_node_waypoint_route_branches(
    config: &Value,
) -> Result<Vec<NodeWaypointRouteBranchConfig>, String> {
    let Some(value) = config.get("node_waypoint_route_branches") else {
        return Ok(Vec::new());
    };
    let entries = crate::util::json_object::from_json_object_vec_value::<
        NodeWaypointRouteBranchConfig,
    >(value.clone())
    .map_err(|error| format!("mesh_authz: invalid `node_waypoint_route_branches`: {error}"))?;
    for (index, entry) in entries.iter().enumerate() {
        if entry.destinations.is_empty() {
            return Err(format!(
                "mesh_authz: `node_waypoint_route_branches[{index}].destinations` must name the \
                 route's own destination first"
            ));
        }
        if entry.destinations.len() > MAX_NODE_WAYPOINT_ROUTE_BRANCHES {
            return Err(format!(
                "mesh_authz: `node_waypoint_route_branches[{index}].destinations` exceeds \
                 {MAX_NODE_WAYPOINT_ROUTE_BRANCHES} candidate destinations"
            ));
        }
        for (destination_index, destination) in entry.destinations.iter().enumerate() {
            NodeWaypointBranchKey::from_config(destination).map_err(|reason| {
                format!(
                    "mesh_authz: `node_waypoint_route_branches[{index}].destinations[{destination_index}]`: {reason}"
                )
            })?;
        }
    }
    Ok(entries)
}

fn service_port_key_for_backend(
    host: &str,
    port: u16,
    default_namespace: &str,
    qualified_service_ports: &HashMap<DestinationBackendKey, ServicePortKey>,
    namespaced_service_ports: &HashMap<NamespacedDestinationBackendKey, ServicePortKey>,
) -> Option<ServicePortKey> {
    if let Some(key) = DestinationBackendKey::new(host, port)
        && let Some(service_key) = qualified_service_ports.get(&key)
    {
        return Some(service_key.clone());
    }
    let key = NamespacedDestinationBackendKey::new(default_namespace, host, port)?;
    namespaced_service_ports.get(&key).cloned()
}

fn service_port_key_for_route_target(
    target: &NodeWaypointRouteTargetConfig,
    default_namespace: &str,
    qualified_service_ports: &HashMap<DestinationBackendKey, ServicePortKey>,
    namespaced_service_ports: &HashMap<NamespacedDestinationBackendKey, ServicePortKey>,
) -> Option<ServicePortKey> {
    if let (Some(service_name), Some(service_port)) =
        (target.service_name.as_deref(), target.service_port)
    {
        let namespace = target
            .service_namespace
            .as_deref()
            .unwrap_or(default_namespace);
        return ServicePortKey::from_parts(namespace, service_name, service_port);
    }
    let service_port = target.service_port.unwrap_or(target.port);
    service_port_key_for_backend(
        &target.host,
        service_port,
        default_namespace,
        qualified_service_ports,
        namespaced_service_ports,
    )
}

fn route_target_uses_service_alias(
    target: &NodeWaypointRouteTargetConfig,
    service_key: &ServicePortKey,
    default_namespace: &str,
    qualified_service_ports: &HashMap<DestinationBackendKey, ServicePortKey>,
    namespaced_service_ports: &HashMap<NamespacedDestinationBackendKey, ServicePortKey>,
) -> bool {
    let service_port = target.service_port.unwrap_or(target.port);
    service_port_key_for_backend(
        &target.host,
        service_port,
        default_namespace,
        qualified_service_ports,
        namespaced_service_ports,
    )
    .is_some_and(|key| key == *service_key)
}

fn route_target_uses_modeled_endpoint(
    target: &NodeWaypointRouteTargetConfig,
    service_key: &ServicePortKey,
    service_port_endpoints: &HashMap<ServicePortKey, HashSet<DestinationBackendKey>>,
) -> bool {
    DestinationBackendKey::new(&target.host, target.port).is_some_and(|backend| {
        service_port_endpoints
            .get(service_key)
            .is_some_and(|endpoints| endpoints.contains(&backend))
    })
}

fn destination_backend_aliases_for_service_port(
    service: &crate::modes::mesh::config::MeshService,
    service_port: u16,
    qualified_aliases: &[String],
    include_short_name: bool,
) -> Vec<DestinationBackendKey> {
    let mut aliases = Vec::new();
    let mut seen = HashSet::new();
    for alias in qualified_aliases {
        if let Some(key) = DestinationBackendKey::new(alias, service_port)
            && seen.insert(key.clone())
        {
            aliases.push(key);
        }
    }
    if include_short_name
        && let Some(key) = DestinationBackendKey::new(&service.name, service_port)
        && seen.insert(key.clone())
    {
        aliases.push(key);
    }
    aliases
}

fn destination_policy_scope_index(
    slice: &MeshSlice,
    cluster_domains: &[String],
    route_upstreams: &[NodeWaypointRouteUpstreamConfig],
    destination_workloads: &[crate::modes::mesh::config::Workload],
) -> DestinationPolicyScopeIndex {
    let mut index = DestinationPolicyScopeIndex::default();
    // The node a NodeWaypoint UDP/DTLS listener serves, read from the same
    // variable its materializer (`materialize_node_waypoint_udp_listeners`)
    // uses to pick the listener's same-node targets.
    let node_waypoint_udp_local_node = crate::modes::mesh::k8s_node_name_from_env();
    let mut service_port_scopes = HashMap::new();
    let mut service_port_endpoints = HashMap::new();
    let mut qualified_service_ports = HashMap::new();
    let mut namespaced_service_ports = HashMap::new();
    let mut workload_backend_hosts = HashSet::new();
    for workload in &slice.workloads {
        for address in &workload.addresses {
            if let Some(address) = normalize_destination_backend_host(address) {
                workload_backend_hosts.insert(address);
            }
        }
    }
    for service in &slice.services {
        let aliases = service_qualified_host_aliases(service, cluster_domains);
        for alias in &aliases {
            if let Some(host) = normalize_destination_backend_host(alias) {
                index.service_backend_hosts.insert(host);
            }
        }
        if let Some(host_key) =
            NamespacedDestinationBackendHostKey::new(&service.namespace, &service.name)
        {
            index.namespaced_service_backend_hosts.insert(host_key);
        }
        // Only the UDP/DTLS ports get a NodeWaypoint UDP/DTLS listener; a TCP
        // port with the same number must not stand in for its destinations.
        let udp_stream_ports = crate::modes::mesh::service_udp_stream_ports(service);
        for service_port in &service.ports {
            let service_key = ServicePortKey::new(service, service_port.port);
            let qualified_backend_aliases = destination_backend_aliases_for_service_port(
                service,
                service_port.port,
                &aliases,
                false,
            );
            let short_backend_alias = DestinationBackendKey::new(&service.name, service_port.port);
            let namespaced_backend_aliases = destination_backend_aliases_for_service_port(
                service,
                service_port.port,
                &aliases,
                true,
            );
            for alias in &aliases {
                if let Some(key) = DestinationBackendKey::new(alias, service_port.port) {
                    qualified_service_ports.insert(key, service_key.clone());
                }
            }
            if let Some(key) = NamespacedDestinationBackendKey::new(
                &service.namespace,
                &service.name,
                service_port.port,
            ) {
                namespaced_service_ports.insert(key, service_key.clone());
            }
            index.upstream_policy_ports.insert(
                &service.namespace,
                crate::modes::mesh::mesh_outbound_upstream_id(
                    &service.namespace,
                    &service.name,
                    service_port.port,
                ),
                Some(service_port.port),
            );
            index.upstream_policy_ports.insert(
                &service.namespace,
                crate::modes::mesh::service_waypoint_l7::service_waypoint_l7_upstream_id(
                    &service.namespace,
                    &service.name,
                    service_port.port,
                ),
                Some(service_port.port),
            );
            index.upstream_policy_ports.insert(
                &service.namespace,
                crate::modes::mesh::service_waypoint_l7::service_waypoint_l7_rewrite_upstream_id(
                    &service.namespace,
                    &service.name,
                    service_port.port,
                ),
                Some(service_port.port),
            );
            let scopes = destination_policy_scopes_for_service_port(
                service,
                service_port,
                &slice.workloads,
                slice.multi_cluster.as_ref(),
                !slice.service_waypoint_bound_services.is_empty(),
            );
            if scopes.scopes.is_empty() {
                continue;
            }
            service_port_scopes.insert(service_key.clone(), scopes.scopes.clone());
            service_port_endpoints.insert(service_key.clone(), scopes.endpoint_backends.clone());
            // The NodeWaypoint UDP/DTLS listener of this Service port relays to
            // its same-node backing workloads, so they are the destinations
            // whose AuthorizationPolicies govern its sessions.
            let is_udp_stream_port = udp_stream_ports
                .iter()
                .any(|udp_port| std::ptr::eq(*udp_port, service_port));
            if let Some(proxy_id) = crate::modes::mesh::node_waypoint_udp_proxy_id(
                &service.namespace,
                &service.name,
                service_port.port,
            )
            .filter(|_| is_udp_stream_port)
            {
                let udp_scopes = node_waypoint_udp_destination_scopes(
                    service,
                    service_port,
                    &slice.workloads,
                    slice.multi_cluster.as_ref(),
                    node_waypoint_udp_local_node.as_deref(),
                );
                // Two port entries of one Service can yield the same listener
                // id (a duplicate port number that `protocol_overrides` turns
                // into UDP for both). The materializer refuses such a listener
                // (both entries claim the same `(ClusterIP, port)`), so this is
                // defence in depth: the scopes are united, never replaced, so
                // the index stays independent of declaration order and never
                // narrower than either entry.
                if !udp_scopes.is_empty() {
                    match index.by_node_waypoint_udp_proxy.entry(proxy_id) {
                        std::collections::hash_map::Entry::Vacant(entry) => {
                            entry.insert(udp_scopes);
                        }
                        std::collections::hash_map::Entry::Occupied(mut entry) => {
                            let mut merged = DestinationScopeSet::default();
                            merged.extend(entry.get());
                            merged.extend(&udp_scopes);
                            *entry.get_mut() = merged.into_vec();
                        }
                    }
                }
            }
            index.by_upstream.insert(
                &service.namespace,
                crate::modes::mesh::mesh_outbound_upstream_id(
                    &service.namespace,
                    &service.name,
                    service_port.port,
                ),
                scopes.scopes.clone(),
            );
            // The ServiceWaypoint default L7 upstream of the same Service port
            // (issues #7500, #7501) reaches exactly the same backing workloads.
            index.by_upstream.insert(
                &service.namespace,
                crate::modes::mesh::service_waypoint_l7::service_waypoint_l7_upstream_id(
                    &service.namespace,
                    &service.name,
                    service_port.port,
                ),
                scopes.scopes.clone(),
            );
            // Its authority-rewrite clone (Sidecar-mTLS destinations) too.
            index.by_upstream.insert(
                &service.namespace,
                crate::modes::mesh::service_waypoint_l7::service_waypoint_l7_rewrite_upstream_id(
                    &service.namespace,
                    &service.name,
                    service_port.port,
                ),
                scopes.scopes.clone(),
            );
            for alias in &aliases {
                if let Some(key) = DestinationBackendKey::new(alias, service_port.port) {
                    index.by_backend.insert(key, scopes.scopes.clone());
                }
            }
            for (endpoint, endpoint_scopes) in &scopes.endpoint_scopes {
                index
                    .by_backend
                    .insert(endpoint.clone(), endpoint_scopes.clone());
                index
                    .backend_aliases_by_backend
                    .insert(endpoint.clone(), vec![endpoint.clone()]);
            }
            for alias_key in &qualified_backend_aliases {
                index
                    .backend_aliases_by_backend
                    .insert(alias_key.clone(), qualified_backend_aliases.clone());
                if let (Some(namespaced_alias_key), Some(short_backend_alias)) = (
                    NamespacedDestinationBackendKey::new(
                        &service.namespace,
                        &alias_key.host,
                        alias_key.port,
                    ),
                    short_backend_alias.clone(),
                ) {
                    index
                        .same_namespace_backend_alias_by_backend
                        .insert(namespaced_alias_key, short_backend_alias);
                }
            }
            if let Some(key) = NamespacedDestinationBackendKey::new(
                &service.namespace,
                &service.name,
                service_port.port,
            ) {
                index
                    .by_namespaced_backend
                    .insert(key.clone(), scopes.scopes.clone());
                index
                    .backend_aliases_by_namespaced_backend
                    .insert(key, namespaced_backend_aliases);
            }
        }
    }
    // Review F4 (round 5): every ordinary Service upstream above is scoped
    // from the routing view alone, exactly as without any grant. Only a
    // cross-namespace destination clone (issue #7499) also reaches the
    // workloads the data plane holds apart for authorized routes, and is
    // bounded to workloads of the target Service's own namespace or the
    // subscriber/waypoint namespace (mirroring `narrow_cross_namespace_target_service_refs`
    // and `materialize_cross_namespace_destination_sources`) even when an
    // already-bound Service keeps third-namespace WorkloadEntries for ordinary
    // routing.
    let mut clone_service_port_scopes = HashMap::new();
    let mut clone_service_port_endpoints = HashMap::new();
    let mut clone_workload_backend_hosts = workload_backend_hosts.clone();
    let has_cross_namespace_clones = route_upstreams.iter().any(|upstream| {
        crate::modes::mesh::is_cross_namespace_destination_clone_id(&upstream.id)
            || crate::modes::mesh::is_cross_namespace_destination_source_id(&upstream.id)
    });
    if !destination_workloads.is_empty() || has_cross_namespace_clones {
        let complete: Vec<crate::modes::mesh::config::Workload> = slice
            .workloads
            .iter()
            .chain(destination_workloads)
            .cloned()
            .collect();
        for workload in destination_workloads {
            for address in &workload.addresses {
                if let Some(address) = normalize_destination_backend_host(address) {
                    clone_workload_backend_hosts.insert(address);
                }
            }
        }
        for service in &slice.services {
            let granted_workloads: Vec<crate::modes::mesh::config::Workload> = complete
                .iter()
                .filter(|w| w.namespace == service.namespace || w.namespace == slice.namespace)
                .cloned()
                .collect();
            for service_port in &service.ports {
                let scopes = destination_policy_scopes_for_service_port(
                    service,
                    service_port,
                    &granted_workloads,
                    slice.multi_cluster.as_ref(),
                    !slice.service_waypoint_bound_services.is_empty(),
                );
                if scopes.scopes.is_empty() {
                    continue;
                }
                let service_key = ServicePortKey::new(service, service_port.port);
                clone_service_port_scopes.insert(service_key.clone(), scopes.scopes);
                clone_service_port_endpoints.insert(service_key, scopes.endpoint_backends);
            }
        }
    }
    for upstream in route_upstreams {
        let clone = crate::modes::mesh::is_cross_namespace_destination_clone_id(&upstream.id)
            || crate::modes::mesh::is_cross_namespace_destination_source_id(&upstream.id);
        let (service_port_scopes, service_port_endpoints, workload_backend_hosts) = if clone {
            (
                &clone_service_port_scopes,
                &clone_service_port_endpoints,
                &clone_workload_backend_hosts,
            )
        } else {
            (
                &service_port_scopes,
                &service_port_endpoints,
                &workload_backend_hosts,
            )
        };
        // Two ports of one Service carry the same scopes; collapse them too.
        let mut route_scopes = DestinationScopeSet::default();
        let mut requires_destination_scope = false;
        let mut unscoped_target_seen = false;
        let mut external_target_seen = false;
        let mut seen_service_ports = HashSet::new();
        let mut policy_ports: HashSet<u16> = HashSet::new();
        for target in &upstream.targets {
            let Some(service_key) = service_port_key_for_route_target(
                target,
                &upstream.namespace,
                &qualified_service_ports,
                &namespaced_service_ports,
            ) else {
                policy_ports.insert(target.service_port.unwrap_or(target.port));
                let host = normalize_destination_backend_host(&target.host);
                if host.is_some_and(|host| workload_backend_hosts.contains(&host))
                    || target.service_name.is_some()
                    || target.service_port.is_some()
                {
                    requires_destination_scope = true;
                    unscoped_target_seen = true;
                } else {
                    external_target_seen = true;
                }
                continue;
            };
            requires_destination_scope = true;
            policy_ports.insert(service_key.port);
            if !route_target_uses_service_alias(
                target,
                &service_key,
                &upstream.namespace,
                &qualified_service_ports,
                &namespaced_service_ports,
            ) && !route_target_uses_modeled_endpoint(
                target,
                &service_key,
                service_port_endpoints,
            ) {
                unscoped_target_seen = true;
                continue;
            }
            if seen_service_ports.insert(service_key.clone()) {
                if let Some(scopes) = service_port_scopes.get(&service_key) {
                    route_scopes.extend(scopes);
                } else {
                    unscoped_target_seen = true;
                }
            }
        }
        let single_policy_port = match policy_ports.len() {
            1 => policy_ports.iter().next().copied(),
            _ => None,
        };
        index.upstream_policy_ports.insert(
            &upstream.namespace,
            upstream.id.clone(),
            single_policy_port,
        );
        if requires_destination_scope {
            index.route_upstreams_requiring_scope.insert(
                &upstream.namespace,
                upstream.id.clone(),
                (),
            );
        }
        if requires_destination_scope
            && !unscoped_target_seen
            && !external_target_seen
            && !route_scopes.is_empty()
        {
            index.by_upstream.insert(
                &upstream.namespace,
                upstream.id.clone(),
                route_scopes.into_vec(),
            );
        }
    }
    index
}

/// How a carried route's alternative candidate destinations are judged.
#[derive(Clone, Copy)]
enum RouteBranchJudge<'a> {
    /// NodeWaypoint per-pod scoping: the request's source pod scope, `None`
    /// when absent (candidates are then judged on mesh-wide policies only).
    NodeWaypoint(Option<&'a crate::modes::mesh::runtime::PolicyScopeCache>),
    /// An inner request of an L7-terminated ServiceWaypoint tunnel (issue
    /// #7501): each candidate on its own destination workloads.
    ServiceWaypoint,
}

/// Evaluate every applicable destination scope, in Istio's CUSTOM → DENY →
/// ALLOW order ACROSS scopes rather than within one.
///
/// A request that spans several destination scopes must still execute (and
/// report) the CUSTOM tier of every applicable scope before a DENY applies:
/// returning on the first denying scope would skip a later scope's delegation
/// entirely, so an operator's authorizer would never see — and never count — a
/// request the scope it protects was applicable to. The scan therefore records
/// the FIRST deterministic DENY and keeps going; the deny still wins the
/// decision half, exactly as `evaluate_mesh_authorization_full` records a
/// matched DENY and keeps scanning for a delegation within one scope.
fn evaluate_destination_policy_scopes(
    policies: &[MeshPolicy],
    scopes: &[crate::modes::mesh::runtime::PolicyScopeCache],
    waypoint: WaypointAttachment<'_>,
    request: &MeshAuthzRequest,
) -> MeshAuthzEvaluation {
    let mut deny_policy: Option<String> = None;
    let mut audit_policy = None;
    let mut custom: Option<MeshAuthzCustomDelegation> = None;
    let mut custom_provider_conflict = false;
    for scope in scopes {
        let evaluation = evaluate_mesh_authorization_full(
            policies
                .iter()
                .filter(|policy| scope.policy_applies_for_destination(policy, waypoint)),
            request,
        );
        // Istio permits at most ONE extension provider per workload, and a
        // relay evaluates several destination scopes for the same request, so
        // the conflict test spans them. Different destination scopes may each
        // carry their own provider legitimately, but a single request that can
        // see two DIFFERENT ones has no correct winner — refuse rather than let
        // scope iteration order pick the enforcing authorizer. Same-provider
        // delegations across scopes coalesce into one check.
        custom_provider_conflict |= evaluation.custom_provider_conflict;
        if let Some(delegation) = evaluation.custom {
            // `take` ends the borrow of `custom` before the arms assign to it.
            match custom.take() {
                Some(existing) if existing.provider == delegation.provider => {
                    custom = Some(existing)
                }
                Some(_) => custom_provider_conflict = true,
                None if custom_provider_conflict => {}
                None => custom = Some(delegation),
            }
        }
        if custom_provider_conflict {
            custom = None;
        }
        match evaluation.decision {
            MeshAuthzDecision::Deny { policy } => {
                // A deny in ANY destination scope is final for the DECISION,
                // but it must not end the SCAN: Istio runs CUSTOM before DENY,
                // so a delegation carried by a later applicable scope still has
                // to be executed and recorded. Returning here would let scope
                // order decide whether an operator's authorizer ever saw the
                // request. The first deny encountered is kept, so the reported
                // policy stays deterministic in the slice's scope order.
                deny_policy.get_or_insert(policy);
            }
            MeshAuthzDecision::Audit { policy } => {
                audit_policy.get_or_insert(policy);
            }
            MeshAuthzDecision::Allow => {}
        }
    }
    // DENY outranks AUDIT, which outranks ALLOW — the same precedence one
    // scope's own evaluation applies, now folded across scopes.
    let decision = if let Some(policy) = deny_policy {
        MeshAuthzDecision::Deny { policy }
    } else if let Some(policy) = audit_policy {
        MeshAuthzDecision::Audit { policy }
    } else {
        MeshAuthzDecision::Allow
    };
    MeshAuthzEvaluation {
        custom,
        custom_provider_conflict,
        decision,
    }
}

/// Collapse a destination-scope evaluation into the stream (L4) decision with
/// the same DENYING wrapper as [`evaluate_mesh_authorization_policies`]: a
/// session carries no HTTP request, so a matched CUSTOM delegation cannot be
/// checked and closes it, and two different applicable providers refuse it.
fn stream_decision_from_evaluation(evaluation: MeshAuthzEvaluation) -> MeshAuthzDecision {
    if evaluation.custom_provider_conflict {
        return MeshAuthzDecision::Deny {
            policy: crate::modes::mesh::policy::MESH_AUTHZ_CUSTOM_PROVIDER_CONFLICT.to_string(),
        };
    }
    match evaluation.custom {
        Some(delegation) => MeshAuthzDecision::Deny {
            policy: format!("custom:{}", delegation.policy),
        },
        None => evaluation.decision,
    }
}

/// Resolve a `request.headers[<name>]` value. Pseudo-headers come from the
/// typed request facts; every ordinary name goes through
/// [`http_request_header_value`], the ONE resolver `to.headers`, `when:` header
/// conditions, and the CUSTOM check's forwarded headers share. Istio header
/// names are matched case-insensitively, and the condition key name is
/// lowercased to match the stored convention.
fn http_header_attribute(ctx: &RequestContext, name: &str) -> Option<String> {
    // Envoy header matchers can address the HTTP pseudo-headers Istio itself
    // uses in generated authorization filters. Hyper does not expose those as
    // ordinary HeaderMap entries, so source them from the canonical typed
    // request facts instead of treating a valid policy as an absent header.
    if name.eq_ignore_ascii_case(":authority") {
        return ctx
            .request_authority
            .clone()
            .or_else(|| ctx.headers.get("host").cloned())
            .or_else(|| ctx.raw_header_get("host").map(str::to_string));
    }
    if name.eq_ignore_ascii_case(":method") {
        return Some(ctx.method.clone());
    }
    if name.eq_ignore_ascii_case(":path") {
        // The canonical policy path, same as the `paths:` / `notPaths:`
        // matcher reads. Every caller runs after `authorize`'s canonical-path
        // gate has already proven `ctx.path` canonicalizes to itself, so a
        // `when: request.headers[:path]` condition and a `to.operation.paths`
        // entry can never be evaluated against two different spellings. On a
        // path with `;` parameters this is the raw spelling; the evaluator
        // substitutes the parameter-stripped one when it judges the rule on
        // that spelling (issue #5948).
        return Some(ctx.path.clone());
    }
    if name.eq_ignore_ascii_case(":scheme") {
        let scheme = if ctx.request_is_secure {
            "https"
        } else {
            "http"
        };
        return Some(scheme.to_string());
    }

    // Plugin-inserted operator-cased keys are resolved case-insensitively by
    // the shared resolver, so `when:` and `to.headers` cannot disagree.
    http_request_header_value(ctx, &name.to_ascii_lowercase())
}

/// The single value mesh authorization judges for an ordinary request header
/// `lower` (already ASCII-lowercase).
///
/// Every header-reading surface of this plugin — `to.headers` predicates,
/// `when: request.headers[...]` conditions, and the headers forwarded to a
/// CUSTOM provider — resolves through here, so one request can never be judged
/// on two different readings of the same header. A header sent as several
/// field lines resolves to ALL of them joined exactly as
/// [`RequestContext::materialize_headers`] joins them (`, `, or `; ` for
/// `cookie`) — the same view the backend-forwarding path is built from, and
/// Envoy's own header-matcher reading of a repeated header. A first-value
/// reading would let a client hide `x-tenant: banned` behind an earlier
/// `x-tenant: ok` field line from a DENY that a later reader (or the backend)
/// still sees.
///
/// The joined reading does not depend on whether something earlier forced
/// header materialization:
///
/// * once headers ARE materialized, `ctx.headers` is the authoritative request
///   view — an entry is the (joined) value, and an ABSENT name is absent. An
///   earlier plugin that removed an untrusted client field (and perhaps
///   publishes a vetted value later) must not have that removal undone here by
///   reading the retained pristine raw block;
/// * before materialization, an existing `ctx.headers` entry (gateway/plugin
///   inserted) wins, and otherwise the raw field lines are folded exactly the
///   way materialization would fold them, skipping a non-UTF-8 line as
///   materialization does.
///
/// Header names are matched case-insensitively over `ctx.headers` too. Wire
/// keys are always lowercase, so the exact lowercase probe is the hot path;
/// only on a miss is the map scanned for a key an earlier plugin inserted in
/// operator case (`X-Tenant: blocked`) — the egress builders parse such a key
/// as the ordinary `x-tenant` field, so a `to.headers` DENY must see it. The
/// scan compares in place and allocates nothing. `authorize` first folds any
/// duplicate variants through the shared request-map canonicalizer, using the
/// same list separators and singleton selection as backend dispatch.
///
/// Reserved gateway assertion headers are never read from the raw client block.
fn http_request_header_value(ctx: &RequestContext, lower: &str) -> Option<String> {
    if let Some(value) = ctx.headers.get(lower) {
        return Some(value.clone());
    }
    if let Some((_, value)) = ctx
        .headers
        .iter()
        .filter(|(key, _)| key.eq_ignore_ascii_case(lower))
        .min_by(|(left, _), (right, _)| left.as_bytes().cmp(right.as_bytes()))
    {
        return Some(value.clone());
    }
    if ctx.headers_are_materialized() || RequestContext::is_reserved_gateway_assertion_header(lower)
    {
        return None;
    }
    let separator = crate::plugins::repeated_request_header_separator(lower);
    let mut folded: Option<String> = None;
    for bytes in ctx.raw_header_value_bytes(lower) {
        let Ok(value) = std::str::from_utf8(bytes) else {
            continue;
        };
        if let Some(existing) = folded.as_mut() {
            existing.push_str(separator);
            existing.push_str(value);
        } else {
            folded = Some(value.to_owned());
        }
    }
    folded
}

/// Parse a context client-IP string into the canonical typed address used for
/// Istio `source.ip` / `remote.ip` matching. Returns `None` for an unparseable
/// value so IP-block matchers fail closed.
///
/// Ingress already folds IPv4-mapped IPv6 (GHSA-vjwj-657f-5w9g); folding again
/// here keeps the rendered attribute value and the CIDR comparison — which
/// canonicalizes independently — from ever describing different principals for
/// one host.
fn parse_client_ip(client_ip: &str) -> Option<std::net::IpAddr> {
    crate::util::client_identity::parse_canonical_client_ip(client_ip.trim())
}

/// Destination port for mesh authorization (`to.operation.ports` /
/// `when: destination.port`).
///
/// For materialized sidecar **inbound** routes the authorized port depends on
/// which KIND of inbound route matched:
///
///   * **Service-port default inbound** (`__mesh-inbound-*`): the request is
///     delivered to the local app at the route's backend (workload/container)
///     port, which is the port Istio inbound authz matches on — so authorize on
///     `proxy.backend_port`.
///   * **Sidecar `ingress[]` custom listener** (`__mesh-ingress-*`, F6 §6.2 —
///     including the synthesized `__mesh-ingress-connect-relay` an
///     authenticated mesh-mTLS CONNECT remaps onto a declared STREAM listener,
///     issue #3260): the listener declares a port (e.g. `8443` / `16379`) and
///     forwards to a SEPARATE `defaultEndpoint` backend port (e.g. `8080` /
///     `6379`). Istio scopes
///     `AuthorizationPolicy` `port` / `destination.port` to the **declared
///     listener port**, so authorize on `ingress_listener_authz_port` (stamped
///     by the request handler from port selection), NOT the backend port.
///     Authorizing on the backend port would let an ALLOW miss and — worse — a
///     DENY scoped to the listener port FAIL OPEN.
///
/// A host-routed inbound `Proxy` carries `listen_port == None`, so without this
/// the port would fall back to `frontend_listen_port` (the shared `:15006`
/// listener socket) and a port-scoped rule would never match.
///
/// For mesh **outbound** routes, `destination.port` is the captured original
/// destination port when present. Direct/non-Linux single-port routes fall
/// back to the router-stamped service port. They must never fall back to the
/// outbound capture listener port (`:15001`), because that makes port-scoped
/// ALLOWs over-deny and DENYs under-deny.
pub(crate) fn mesh_authz_destination_port(
    mesh_direction: Option<crate::modes::mesh::MeshTrafficDirection>,
    matched_proxy: Option<&crate::config::types::Proxy>,
    ingress_listener_authz_port: Option<u16>,
    outbound_destination_authz_port: Option<u16>,
    orig_dst: Option<std::net::SocketAddr>,
    frontend_listen_port: Option<u16>,
) -> Option<u16> {
    if mesh_direction == Some(crate::modes::mesh::MeshTrafficDirection::Outbound) {
        return orig_dst
            .map(|addr| addr.port())
            .or(outbound_destination_authz_port)
            .or_else(|| matched_proxy.and_then(|proxy| proxy.listen_port));
    }

    mesh_inbound_app_port(
        mesh_direction,
        matched_proxy.map(|proxy| (proxy.id.as_str(), proxy.backend_port)),
        ingress_listener_authz_port,
    )
    .or(frontend_listen_port)
    .or_else(|| matched_proxy.and_then(|proxy| proxy.listen_port))
}

/// Whether an inbound Sidecar `ingress[]` route has lost the declared listener
/// port that must drive authorization. This is a hard refusal, not a cue to
/// fall back to the shared mesh listener port: evaluating a listener-scoped
/// DENY against `:15006` would make the rule miss and fail open.
fn mesh_ingress_authz_port_missing(
    mesh_direction: Option<crate::modes::mesh::MeshTrafficDirection>,
    matched_proxy_id: Option<&str>,
    ingress_listener_authz_port: Option<u16>,
) -> bool {
    mesh_direction == Some(crate::modes::mesh::MeshTrafficDirection::Inbound)
        && matched_proxy_id.is_some_and(crate::modes::mesh::is_mesh_ingress_route_id)
        && ingress_listener_authz_port.is_none()
}

/// Whether inbound `AuthorizationPolicy` semantics must NOT be applied to this
/// request or connection because it arrived on a mesh **outbound capture** leg
/// (issue #4158).
///
/// Istio `AuthorizationPolicy` is a DESTINATION-side contract: a policy without
/// `targetRefs` authorizes traffic arriving AT the workloads it selects, and an
/// Envoy sidecar carries no RBAC filter on its outbound listeners. Ferrum
/// injects `__mesh_authz` as a GLOBAL plugin and the plugin cache starts every
/// proxy's chain from the full global list, so before this gate the same
/// inbound policy set also ran on the Sidecar/Ambient outbound capture listener
/// (`:15001`), where the peer is the co-located application over plaintext
/// loopback and no source principal can ever exist. The implicit-deny floor is
/// raised by policy PRESENCE (`saw_allow`), not by a match, so ONE
/// namespace-scoped ALLOW — a `from.principals` rule, a `to.operation.paths`
/// rule, or Istio's "ALLOW with no rules" allow-nothing sentinel, which
/// translates to a never-matching rule — denied EVERY egress request from every
/// workload in the namespace.
///
/// The discriminator is the LISTENER that accepted the connection, stamped onto
/// the context by the mesh listener-spawn path from
/// `MeshRuntimeConfig::listener_plan` — never inferred from a port number at
/// request time. Only the Sidecar and Ambient plaintext capture listeners (and
/// the NodeWaypoint in-netns capture backend) are stamped `Outbound`;
/// EastWestGateway (`:15443`), EgressGateway (`:15090`), Node/ServiceWaypoint
/// HBONE (`:15008`), sidecar mTLS (`:15006`), and the NodeWaypoint transparent
/// inbound capture are all `Inbound` and keep full enforcement. A non-mesh
/// gateway running an operator-configured `mesh_authz` has no direction stamp
/// at all (`None`) and is likewise unaffected.
///
/// `per_pod_policy_scoping` (NodeWaypoint) is the deliberate exception. One
/// proxy instance serves every enrolled pod on the node, its in-netns capture
/// backend IS stamped `Outbound`, and that branch resolves the DESTINATION
/// Service's backing-workload scopes (`destination_scope_match_for_proxy` /
/// `policy_applies_for_destination`) rather than the local workload's inbound
/// policy set — destination-scoped enforcement reached from a source-side leg,
/// which is Istio-consistent and stays on, including its missing-scope
/// fail-closed gate.
///
/// Egress is NOT left unauthorized by this gate. `outboundTrafficPolicy:
/// REGISTRY_ONLY` is enforced on the same leg by `mesh_outbound_registry`
/// (HTTP-family) and `MeshOutboundEnforcement` (stream-family), unresolvable
/// destinations have no materialized outbound route at all, and traffic leaving
/// through an egress gateway is authorized by that gateway's own `Inbound` leg.
#[inline]
fn mesh_authz_skips_outbound_capture_leg(
    per_pod_policy_scoping: bool,
    mesh_direction: Option<crate::modes::mesh::MeshTrafficDirection>,
) -> bool {
    !per_pod_policy_scoping
        && mesh_direction == Some(crate::modes::mesh::MeshTrafficDirection::Outbound)
}

/// Destination port for stream authorization and stream metric attribution.
///
/// Transparent stream listeners bind a fixed interception port while the
/// trusted PROXY / SO_ORIGINAL_DST / capture tuple carries the actual
/// destination. Prefer that connection fact, then the router-selected
/// destination, and use the listener socket only when neither was observed.
/// Keeping this pure resolver shared prevents a port-scoped policy and its
/// Telemetry CEL labels from describing different destinations.
pub(crate) fn mesh_stream_authz_destination_port(
    connection_destination_port: Option<u16>,
    destination_port: Option<u16>,
    listen_port: u16,
) -> u16 {
    connection_destination_port
        .or(destination_port)
        .unwrap_or(listen_port)
}

/// Resolve Istio's `destination.ip` for an HTTP-family request.
///
/// A captured pre-NAT original destination (`SO_ORIGINAL_DST` on a mesh
/// outbound capture listener, or the node-waypoint eBPF resolver record) is the
/// authoritative answer when present: for captured egress it names the service
/// VIP / pod the client actually dialled, which is what Istio matches, while
/// the socket's own local address would be the interception listener. Otherwise
/// the connection's local address applies — for inbound that is the receiving
/// pod IP.
///
/// Both inputs are transport facts read by the accept path. Nothing here is
/// derived from a request header, so a client cannot choose which
/// destination-scoped rule it is judged by. `None` means the path observed
/// neither, and the evaluator fails the condition closed.
#[inline]
fn mesh_authz_destination_ip(
    orig_dst: Option<std::net::SocketAddr>,
    connection_destination_ip: Option<std::net::IpAddr>,
) -> Option<std::net::IpAddr> {
    orig_dst
        .map(|addr| addr.ip())
        .or(connection_destination_ip)
        .map(crate::util::client_identity::canonical_ip)
}

/// The request path mesh authorization evaluates, or the reason the target
/// cannot be judged at all.
///
/// `paths:` / `notPaths:` matching is purely literal (`wildcard_match` in
/// `src/modes/mesh/policy.rs`), so an authorization decision is only sound
/// while the string it reads is the one the backend resolves. Two spellings
/// break that on their own: an encoded separator (`/admin%2Fsecret`, issue
/// #1701) and a dot segment (`/public/../admin/secret`, issue #4149). Either
/// lets a DENY on `/admin/*` miss — or an ALLOW on `/public/*` match — while
/// a normalizing backend still serves the protected resource.
///
/// Ferrum settles both halves with ONE mechanism, the canonical policy path
/// ([`crate::policy_path`]), rather than with a second authz-local
/// normalizer. Every HTTP/1.1, HTTP/2, and HTTP/3 request target is run
/// through [`crate::policy_path::canonicalize_request_path`] at the frontend
/// boundary — before routing, before every plugin phase, and before backend
/// dispatch — and an encoded separator or a dot segment is *refused* there
/// rather than rewritten. Refusing is what removal cannot do: removing `..`
/// is itself a second reading of the target, so a backend that does not
/// remove it would still see a different path than policy read.
///
/// Re-running the canonicalizer here is therefore the identity on every path
/// that can actually reach `authorize` — it borrows, and allocates nothing —
/// and it converts "unreachable" into "proven": if a future entry point ever
/// built a [`RequestContext`] without passing that boundary, authorization
/// fails closed on the ambiguous target instead of matching it literally.
///
/// A segment that merely *contains* dots (`/a..b`, `/...`) is not a dot
/// segment and is returned untouched.
fn mesh_authz_authorization_path(
    path: &str,
) -> Result<Cow<'_, str>, crate::policy_path::PolicyPathRejection> {
    crate::policy_path::canonicalize_policy_path(path)
}

/// Stable, fixed-cardinality rule name for a denial caused by a request
/// target mesh authorization cannot reduce to one reading.
pub(crate) const MESH_AUTHZ_NON_CANONICAL_PATH_DENY: &str = "non_canonical_path";

/// Fail closed on a request target mesh authorization cannot canonicalize.
///
/// The reason token comes from
/// [`crate::policy_path::PolicyPathRejection::reason`] and is a compiled-in
/// literal, so the drilldown records *why* the target was unjudgeable without
/// ever carrying attacker-controlled request bytes. The client body is the
/// same fixed string every other mesh denial uses — a refused peer learns
/// nothing about which policy or which spelling stopped it.
fn non_canonical_authorization_path_reject(
    ctx: &mut RequestContext,
    rejection: crate::policy_path::PolicyPathRejection,
) -> PluginResult {
    ctx.metadata.insert(
        "mesh_authz.non_canonical_path".to_string(),
        rejection.reason().to_string(),
    );
    ctx.metadata.insert(
        "mesh_authz.deny_policy".to_string(),
        MESH_AUTHZ_NON_CANONICAL_PATH_DENY.to_string(),
    );
    PluginResult::Reject {
        status_code: 403,
        body: r#"{"error":"Mesh authorization denied"}"#.into(),
        headers: HashMap::new(),
    }
}

/// The authorization destination port for a materialized sidecar inbound route,
/// when the matched route is one — else `None` so the caller falls back to the
/// listener-port derivation. For a Sidecar `ingress[]` route it is the declared
/// LISTENER port (`ingress_listener_authz_port`); for a service-port default
/// inbound route it is the route's backend (container) port. Pure over its
/// inputs for testability.
fn mesh_inbound_app_port(
    mesh_direction: Option<crate::modes::mesh::MeshTrafficDirection>,
    matched: Option<(&str, u16)>,
    ingress_listener_authz_port: Option<u16>,
) -> Option<u16> {
    if mesh_direction == Some(crate::modes::mesh::MeshTrafficDirection::Inbound)
        && let Some((id, backend_port)) = matched
        && crate::modes::mesh::is_mesh_inbound_route_id(id)
    {
        // Synthesized HBONE relays (TCP ambient/Waypoint and UDP EgressGateway)
        // authorize on the CONNECT authority port stamped by the request
        // handler. UDP EgressGateway may put a ServiceEntry targetPort into
        // backend_port for the socket dial; never authorize on that dial port.
        // Missing stamp fails closed — same rationale as ingress — rather than
        // falling through to backend_port (which would reintroduce the
        // targetPort authorization bypass).
        if id == crate::modes::mesh::MESH_INBOUND_HBONE_RELAY_PROXY_ID {
            return ingress_listener_authz_port;
        }
        // Ingress listener routes authorize on the DECLARED listener port, not
        // the `defaultEndpoint` backend port the route forwards to (F6 §6.2
        // security). The handler stamps the listener port for ingress routes;
        // `authorize()` explicitly refuses an ingress id whose stamp is absent,
        // before this helper can fall back to the listener-socket derivation.
        if crate::modes::mesh::is_mesh_ingress_route_id(id) {
            return ingress_listener_authz_port;
        }
        return Some(backend_port);
    }
    None
}

fn jwt_attribute_to_mesh_attribute(value: &JwtAuthAttributeValue) -> MeshAuthzAttribute {
    match value {
        JwtAuthAttributeValue::Scalar(value) => MeshAuthzAttribute::Scalar(value.clone()),
        JwtAuthAttributeValue::StringList(values) => MeshAuthzAttribute::StringList(values.clone()),
    }
}

fn jwt_scalar_attribute_to_mesh_attribute(
    value: &JwtAuthAttributeValue,
) -> Option<MeshAuthzAttribute> {
    match value {
        JwtAuthAttributeValue::Scalar(value) => Some(MeshAuthzAttribute::Scalar(value.clone())),
        JwtAuthAttributeValue::StringList(_) => None,
    }
}

/// Peer-matching half of a [`TrustedAssertor`] entry.
///
/// Operators may supply either a bare service-account name (the Istio default
/// for ztunnel and waypoints), or a full SPIFFE ID to pin a specific
/// assertor identity, trust domain, and namespace.
///
/// Matching a peer is NECESSARY but not SUFFICIENT to accept an assertion —
/// see [`AssertionGrant`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AssertorMatcher {
    /// Match any peer whose SPIFFE-ID path encodes this Kubernetes service
    /// account per the Istio convention `ns/<ns>/sa/<sa>`.
    ServiceAccount(String),
    /// Match a specific SPIFFE-ID exactly.
    Spiffe(SpiffeId),
}

/// WHICH identities a matched assertor is authorized to assert (issue #4274).
///
/// Before this existed, matching the allow-list was the whole check, so any
/// authenticated pod running under a service account named `waypoint` (or
/// `ztunnel`) — in ANY namespace — could assert ANY identity in the trust
/// domain. `ns/attacker/sa/waypoint` asserting `ns/prod/sa/payments` was a
/// complete authorization bypass, and the same forged baggage also
/// mis-attributed metrics, the service graph, spans, and access logs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AssertionGrant {
    /// Fail-closed default: may assert only identities in the assertor's OWN
    /// Kubernetes namespace. Applied to bare service-account names and to
    /// exact SPIFFE pins that declare no wider contract.
    SameNamespace,
    /// May assert exactly the listed identities and nothing else — the set of
    /// workloads a live slice / waypoint inventory says this assertor actually
    /// fronts. An EMPTY set therefore authorizes nothing (fail closed).
    FrontedIdentities(Arc<HashSet<String>>),
    /// May assert any identity that clears the trust-domain gate. Reachable
    /// only through an explicit per-entry `scope: mesh_wide` contract on an
    /// exact SPIFFE matcher, which logs a loud warning at construction.
    MeshWide,
}

/// One parsed allow-list entry: who may assert, and what they may assert.
///
/// Plugin construction compiles these into a [`TrustedAssertorIndex`]. The
/// request path never walks this form.
struct TrustedAssertor {
    matcher: AssertorMatcher,
    grant: AssertionGrant,
}

/// Construction-time compilation of [`TrustedAssertor`] entries.
///
/// Request-time evaluation looks up the peer's exact SPIFFE id and at most one
/// service-account name. Duplicate matchers merge their [`AssertionGrant`]s at
/// construction so insertion order cannot replace, narrow, or widen
/// incorrectly. A peer matching both an exact entry and a service-account
/// entry receives the union of those two compiled aggregates — not a scan of
/// unrelated inventory.
#[derive(Debug, Default)]
pub(crate) struct TrustedAssertorIndex {
    exact: HashMap<SpiffeId, CompiledGrant>,
    service_account: HashMap<String, CompiledGrant>,
}

/// Merged grant for one matcher key. `MeshWide` dominates; otherwise
/// `SameNamespace` and inventory sets are OR-ed.
#[derive(Debug)]
enum CompiledGrant {
    MeshWide,
    Restricted {
        same_namespace: bool,
        /// Union of `FrontedIdentities` sets for this matcher. `None` means no
        /// inventory grant was present — not the same as an empty inventory,
        /// which is `Some` of an empty set and authorizes nothing by itself.
        fronted: Option<Arc<HashSet<String>>>,
    },
}

impl TrustedAssertorIndex {
    fn from_assertors(assertors: Vec<TrustedAssertor>) -> Self {
        let mut index = Self::default();
        for entry in assertors {
            match entry.matcher {
                AssertorMatcher::Spiffe(id) => {
                    insert_compiled_grant(&mut index.exact, id, entry.grant);
                }
                AssertorMatcher::ServiceAccount(name) => {
                    insert_compiled_grant(&mut index.service_account, name, entry.grant);
                }
            }
        }
        index
    }
}

fn insert_compiled_grant<K: Eq + std::hash::Hash>(
    map: &mut HashMap<K, CompiledGrant>,
    key: K,
    grant: AssertionGrant,
) {
    match map.entry(key) {
        std::collections::hash_map::Entry::Vacant(slot) => {
            slot.insert(CompiledGrant::from_grant(grant));
        }
        std::collections::hash_map::Entry::Occupied(mut slot) => {
            slot.get_mut().union_grant(grant);
        }
    }
}

impl CompiledGrant {
    fn from_grant(grant: AssertionGrant) -> Self {
        match grant {
            AssertionGrant::MeshWide => Self::MeshWide,
            AssertionGrant::SameNamespace => Self::Restricted {
                same_namespace: true,
                fronted: None,
            },
            AssertionGrant::FrontedIdentities(ids) => Self::Restricted {
                same_namespace: false,
                fronted: Some(ids),
            },
        }
    }

    fn union_grant(&mut self, grant: AssertionGrant) {
        if matches!(self, Self::MeshWide) {
            return;
        }
        match grant {
            AssertionGrant::MeshWide => *self = Self::MeshWide,
            AssertionGrant::SameNamespace => {
                if let Self::Restricted { same_namespace, .. } = self {
                    *same_namespace = true;
                }
            }
            AssertionGrant::FrontedIdentities(ids) => {
                if let Self::Restricted { fronted, .. } = self {
                    union_fronted_identities(fronted, ids);
                }
            }
        }
    }

    fn permits(&self, peer: &SpiffeId, asserted: &SpiffeId) -> bool {
        match self {
            Self::MeshWide => true,
            Self::Restricted {
                same_namespace,
                fronted,
            } => {
                (*same_namespace && same_namespace_assertion(peer, asserted))
                    || fronted
                        .as_ref()
                        .is_some_and(|ids| ids.contains(asserted.as_str()))
            }
        }
    }
}

fn union_fronted_identities(
    existing: &mut Option<Arc<HashSet<String>>>,
    incoming: Arc<HashSet<String>>,
) {
    match existing {
        None => *existing = Some(incoming),
        Some(current) => {
            if incoming.is_empty() || Arc::ptr_eq(current, &incoming) {
                return;
            }
            if current.is_empty() {
                *current = incoming;
                return;
            }
            Arc::make_mut(current).extend(incoming.iter().cloned());
        }
    }
}

/// Same-namespace relation backing [`AssertionGrant::SameNamespace`].
///
/// Both identities must expose a Kubernetes namespace segment (`/ns/<ns>/`)
/// and those segments must be byte-equal. A peer whose SPIFFE path carries no
/// namespace has nothing to be "the same" as, so it may only ever assert
/// itself. Trust-domain equivalence is deliberately NOT decided here: the
/// caller has already run the alias-aware trust-domain gate and re-deciding it
/// would fork that policy.
fn same_namespace_assertion(peer: &SpiffeId, asserted: &SpiffeId) -> bool {
    match (peer.namespace(), asserted.namespace()) {
        (Some(peer_ns), Some(asserted_ns)) => peer_ns == asserted_ns,
        _ => peer == asserted,
    }
}

/// Default trusted-assertor allow-list used when the plugin config does not
/// supply one. Matches Istio ambient's `ztunnel` and `waypoint` service
/// accounts. Operators with custom waypoint SA names (Gateway-managed
/// waypoints often use `<gateway-name>` or `<gateway-name>-istio`) must
/// override this list to add their names.
///
/// Since issue #4274 these bare names carry only the same-namespace grant, so
/// an `istio-system` ztunnel no longer asserts application identities by
/// default; operators who need that must pin the exact assertor SVID with an
/// explicit `asserts` inventory or `scope: mesh_wide` contract.
const DEFAULT_TRUSTED_HBONE_ASSERTOR_SA_NAMES: &[&str] = &["ztunnel", "waypoint"];

/// Every root `config` key `mesh_authz` reads, and the exact set mesh slice
/// injection writes (`inject_mesh_authz_plugin`). Unknown root keys fail
/// closed at construction: a `mesh_policies` misspelling would otherwise
/// build an instance with zero policies, `saw_allow` would never become
/// true, the implicit-deny branch would be unreachable, and every request
/// would be ALLOWED. A misspelled `trusted_hbone_assertors` silently
/// restores the built-in assertor defaults, undoing an operator's
/// `trusted_hbone_assertors: []` baggage lockdown.
pub const MESH_AUTHZ_CONFIG_KEYS: &[&str] = &[
    "mesh_slice",
    "mesh_policies",
    "namespace",
    "labels",
    "per_pod_policy_scoping",
    "ambient_udp_source_scoping",
    "local_trust_domain",
    "trust_domain_aliases",
    "trusted_hbone_assertors",
    "cluster_domain",
    "cluster_domains",
    "node_waypoint_route_upstreams",
    "node_waypoint_route_branches",
    "node_waypoint_route_destination_workloads",
    "node_waypoint_route_destination_policies",
];

fn ambient_udp_source_scope_index(
    slice: &MeshSlice,
) -> HashMap<[u8; 16], crate::modes::mesh::runtime::PolicyScopeCache> {
    let mut scopes = HashMap::new();
    let mut ambiguous = HashSet::new();
    for workload in &slice.ambient_udp_source_workloads {
        let Some(raw_uid) = workload.pod_uid.as_deref() else {
            continue;
        };
        let Ok(uid) = crate::modes::mesh::node_waypoint::parse_pod_uid(raw_uid) else {
            continue;
        };
        if ambiguous.contains(&uid) {
            continue;
        }
        let candidate = crate::modes::mesh::runtime::PolicyScopeCache::from_workload(workload);
        match scopes.entry(uid) {
            std::collections::hash_map::Entry::Vacant(entry) => {
                entry.insert(candidate);
            }
            std::collections::hash_map::Entry::Occupied(entry) if entry.get() == &candidate => {
                // Kubernetes may project one pod through multiple Services.
                // Identical attestations are one scope, not an ambiguity.
                // (`PolicyScopeCache::from_workload` leaves the destination
                // service fields empty precisely so those projections still
                // compare equal here.)
            }
            std::collections::hash_map::Entry::Occupied(entry) => {
                entry.remove();
                ambiguous.insert(uid);
            }
        }
    }
    scopes
}

fn normalize_authz_policies(policies: &mut [MeshPolicy]) {
    for policy in policies {
        normalize_mesh_policy_header_names(policy);
        for rule in &mut policy.rules {
            // A slice arriving over xDS / MeshSubscribe never passed
            // `MeshConfig::normalize()`, so normalize `connection.sni` and
            // `destination.port` values here too, to the spelling of the
            // received SNI and the port they are compared with.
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
            }
        }
    }
}

impl MeshAuthz {
    /// Construct without an outbound HTTP client.
    ///
    /// Used by direct-config / test construction. A generation built this way
    /// cannot execute an Istio `action: CUSTOM` delegation, so a matched CUSTOM
    /// rule DENIES rather than falling through — same contract as the L4 path.
    pub fn new(config: &Value) -> Result<Self, String> {
        Self::new_with_http_client(config, None)
    }

    pub fn new_with_http_client(
        config: &Value,
        http_client: Option<PluginHttpClient>,
    ) -> Result<Self, String> {
        // Unknown root keys fail closed, and so does a malformed root shape.
        // `null` is the ONE non-object root that survives: `PluginConfig.config`
        // is `#[serde(default)]`, so an omitted `config:` block deserializes to
        // `Value::Null` for every plugin, and that means "no configuration
        // supplied", not "a policy document that failed to parse". A scalar or
        // array root, by contrast, IS a document the operator meant as policy
        // config; letting every `config.get` below miss would build a
        // zero-policy instance where `saw_allow` never becomes true, the
        // implicit-deny floor never engages, and every request is ALLOWED.
        match config {
            Value::Object(object) => {
                reject_unknown_keys(
                    object,
                    "config",
                    MESH_AUTHZ_CONFIG_KEYS,
                    "mesh_authz: `config`: ",
                )?;
            }
            Value::Null => {}
            _ => {
                return Err(
                    "mesh_authz: `config` must be a JSON object; a scalar or array root would \
                     silently build a policy-free instance that allows every request"
                        .to_string(),
                );
            }
        }

        // Whether the policies arrived via a `mesh_slice` (the slice-apply path
        // builds this — see `inject_mesh_authz_plugin`) vs. a flat
        // `mesh_policies` operator config with no slice context. This selects
        // how `validate_scope_filter_identity` treats a workload-selector policy
        // whose labels cannot be resolved against the proxy: the slice path
        // computed authoritative (possibly empty/ambiguous) labels and a
        // downstream consumer may re-filter, so it tolerates; a flat operator
        // config has no such recovery and must fail closed instead of silently
        // dropping the policy (which `evaluate_mesh_authorization_policies`
        // would then treat as allow-by-default).
        let from_slice = config.get("mesh_slice").is_some();
        let mut slice = if let Some(value) = config.get("mesh_slice") {
            super::diagnostics::from_value::<crate::util::json_object::JsonObject<MeshSlice>>(
                value.clone(),
                super::diagnostics::Schema::Slice,
            )
            .map_err(|e| format!("mesh_authz: invalid `mesh_slice`: {e}"))?
            .0
        } else if let Some(value) = config.get("mesh_policies") {
            let mesh_policies = super::diagnostics::from_value::<
                Vec<crate::util::json_object::JsonObject<MeshPolicy>>,
            >(value.clone(), super::diagnostics::Schema::Policy)
            .map_err(|e| format!("mesh_authz: invalid `mesh_policies`: {e}"))?
            .into_iter()
            .map(|object| object.0)
            .collect();
            MeshSlice {
                mesh_policies,
                ..MeshSlice::default()
            }
        } else {
            MeshSlice::default()
        };
        let equivalent_trust_domains = parse_equivalent_trust_domains(config)?;
        let trusted_hbone_assertors = parse_trusted_hbone_assertors(config, "mesh_authz", None)?;

        // Allow explicit identity overrides on top of the slice-embedded
        // namespace/labels — useful when `mesh_policies` is supplied directly
        // (no slice context) or to override what the slice carried. These
        // fields drive the construction-time scope filter below; when
        // `per_pod_policy_scoping` is true (node-waypoint topology) the
        // filter is skipped and these writes are unused, but the parsing
        // still runs so the on-disk config shape is identical across
        // topologies and validation errors (bad type / malformed labels)
        // surface uniformly.
        if let Some(value) = config.get("namespace") {
            let namespace = value
                .as_str()
                .ok_or_else(|| "mesh_authz: `namespace` must be a string".to_string())?;
            slice.namespace = namespace.to_string();
        }
        if let Some(value) = config.get("labels") {
            let labels = serde_json::from_value::<BTreeMap<String, String>>(value.clone())
                .map_err(|_| {
                    "mesh_authz: invalid `labels`: expected an object with string values"
                        .to_string()
                })?;
            slice.labels = labels;
            // An explicit `labels` override is the DP resolving its AUTHORITATIVE
            // identity (the documented way to pin a workload's labels — see
            // docs/mesh.md "The marker is cleared on the recovered slice once the
            // DP has resolved its authoritative labels"). Once provided, the
            // shared-SPIFFE `labels_ambiguous` intersection marker is stale: these
            // labels — not the slice's partial intersection — are this workload's
            // real set, so the cold-path `retain` can narrow the candidate-any
            // superset deterministically. Leaving the marker set would make the
            // ambiguous fail-closed branches in `validate_scope_filter_identity`
            // reject an otherwise-valid workload whose authoritative labels simply
            // do not match a candidate-only selector policy carried in the superset
            // (e.g. override `role=worker` while the slice also carried a
            // `role=api` policy). Clear it so the override governs scoping.
            slice.labels_ambiguous = false;
        }

        let per_pod_policy_scoping = parse_scoping_flag(config, "per_pod_policy_scoping")?;
        // NodeWaypoint: a captured connection is authorized against the
        // DESTINATION pod's exact policy scope, and that pod may live in a
        // namespace other than this waypoint's subscription namespace. Its own
        // AuthorizationPolicy therefore cannot be in the namespace-narrowed
        // `mesh_policies`; the slice carries it on the dedicated capture
        // inventory instead. Union the two BEFORE any validation or index
        // below is computed, so the capture policies are validated and
        // contribute their `when:` keys and CUSTOM providers. The per-request
        // `policy_applies_to_pod` filter keeps each one confined to the scopes
        // it actually selects. Outside per-pod scoping the inventory is unused.
        //
        // The missing-scope census is split by WHICH scope is missing (see
        // `has_scoped_capture_destination_policies`): the capture inventory
        // only governs connections to its own destinations, so it makes a
        // missing DESTINATION scope on the synthesized inbound relay fail
        // closed, but it does not turn an unresolved SOURCE scope (UDP/DTLS
        // sessions, outbound capture) into a refusal that no supplied scope
        // could ever satisfy.
        // Review F4 (round 5): the AuthorizationPolicies carried only for
        // authorized cross-namespace route destinations govern those
        // destinations' scopes, but never the source-scope census: without the
        // grant they would not be loaded, and a grant changes only the routes
        // that name its target.
        let ambient_udp_source_scoping = parse_scoping_flag(config, "ambient_udp_source_scoping")?;
        let service_waypoint_destination_scope_required =
            ambient_udp_source_scoping && slice.waypoint_name.is_some();
        let route_destination_policies =
            if per_pod_policy_scoping || service_waypoint_destination_scope_required {
                parse_node_waypoint_route_destination_policies(config)?
            } else {
                RouteDestinationPolicies::default()
            };
        let route_destination_workloads =
            if per_pod_policy_scoping || service_waypoint_destination_scope_required {
                parse_node_waypoint_route_destination_workloads(config)?
            } else {
                Vec::new()
            };
        let has_scoped_ordinary_policies = per_pod_policy_scoping && {
            let ordinary: Vec<MeshPolicy> = slice
                .mesh_policies
                .iter()
                .enumerate()
                .filter(|(index, policy)| {
                    let excluded_by_index = route_destination_policies
                        .by_index
                        .get(index)
                        .is_some_and(|(ns, name)| ns == &policy.namespace && name == &policy.name);
                    let excluded_by_key = route_destination_policies
                        .by_key
                        .contains(&(policy.namespace.clone(), policy.name.clone()));
                    !excluded_by_index && !excluded_by_key
                })
                .map(|(_, policy)| policy.clone())
                .collect();
            policies_enforce_scoped_rules(&ordinary)
        };
        let has_scoped_capture_destination_policies = per_pod_policy_scoping
            && policies_enforce_scoped_rules(&slice.node_waypoint_capture_mesh_policies);
        // The merge APPENDS capture-only policies and never reorders; later
        // normalization is in place, and the construction-time `retain` (which
        // can shrink the list) only runs without per-pod scoping, i.e. when
        // nothing was appended. So the last `capture_only_policy_count` entries
        // are exactly the capture-only policies.
        let capture_only_policy_count = if per_pod_policy_scoping {
            let before = slice.mesh_policies.len();
            merge_node_waypoint_capture_mesh_policies(&mut slice);
            slice.mesh_policies.len() - before
        } else {
            0
        };

        validate_policy_ip_inputs(&slice.mesh_policies)?;
        validate_policy_request_matchers(&slice.mesh_policies)?;
        validate_waypoint_target_ref_evidence(&slice)?;
        let mut relay_policy_superset = if ambient_udp_source_scoping {
            slice.mesh_policies.clone()
        } else {
            Vec::new()
        };
        let ambient_udp_source_scopes = if ambient_udp_source_scoping {
            ambient_udp_source_scope_index(&slice)
        } else {
            HashMap::new()
        };

        let waypoint_namespace = slice.namespace.clone();
        let waypoint_name = slice.waypoint_name.clone();
        let waypoint_gateway_class = slice.waypoint_gateway_class.clone();

        if !per_pod_policy_scoping {
            validate_scope_filter_identity(&slice, from_slice)?;

            // Pre-filter the slice's mesh_policies down to those whose `scope`
            // applies to this proxy's workload identity. Done once at
            // construction (cold path); the request hot path then iterates a
            // smaller list. Skipped in node-waypoint mode because one listener
            // serves many pods — filtering happens per request using the
            // pod-scoped cache set on RequestContext.
            //
            // `targetRefs` retention is OR over the attachment list and does NOT
            // narrow the list, so this is admission only: every retained
            // targeted policy is re-checked against the exact destination /
            // waypoint identity on the request path
            // (`PolicyScopeCache::policy_applies_for_destination`).
            //
            // The Service arm is gated on THIS being a waypoint proxy. Istio
            // applies `targetRefs` policies at waypoints only, and
            // `slice.services` is the egress-narrowed DESTINATION view on a
            // Sidecar — keeping a Service-targeted policy there would enforce a
            // destination's policy on an unrelated source workload's own
            // inbound traffic.
            let proxy_labels = slice.labels.clone();
            let is_waypoint = waypoint_name.is_some();
            slice.mesh_policies.retain(|policy| {
                policy_scope_applies_with_waypoint(
                    policy,
                    &waypoint_namespace,
                    &proxy_labels,
                    waypoint_name.as_deref(),
                    waypoint_gateway_class.as_deref(),
                ) || (is_waypoint && target_refs_attach_to_slice_services(policy, &slice.services))
            });
        }

        normalize_authz_policies(&mut slice.mesh_policies);
        normalize_authz_policies(&mut relay_policy_superset);
        let header_rule_names = mesh_policies_header_rule_names(&slice.mesh_policies);
        let condition_keys = ConditionAttributeKeys::from_policies(&slice.mesh_policies);
        let relay_policy_superset_header_rule_names =
            mesh_policies_header_rule_names(&relay_policy_superset);
        let relay_policy_superset_condition_keys =
            ConditionAttributeKeys::from_policies(&relay_policy_superset);
        // Whether any namespace/selector-scoped (non-mesh-wide) policy is loaded.
        // The stream path fails closed on a missing per-pod scope only when such
        // policies exist; otherwise mesh-wide-only evaluation is complete.
        // Computed BEFORE the capture merge above, over the ordinary set only;
        // `has_scoped_capture_destination_policies` covers the capture inventory.
        let has_scoped_policies = has_scoped_ordinary_policies;
        let refused_request_auth_scopes: Vec<PolicyScope> =
            if per_pod_policy_scoping || service_waypoint_destination_scope_required {
                slice
                    .request_authentications
                    .iter()
                    .filter(|resource| resource.refused)
                    .map(|resource| resource.scope.clone())
                    .collect()
            } else {
                Vec::new()
            };
        let mut has_route_upstream_metadata = false;
        // Only NodeWaypoint per-pod scoping consults the capture-destination
        // scopes (for the synthesized inbound HBONE relay).
        let node_waypoint_capture_destination_scopes = if per_pod_policy_scoping {
            NodeWaypointCaptureDestinationScopes::from_workloads(
                &slice.node_waypoint_capture_destinations,
            )
        } else {
            NodeWaypointCaptureDestinationScopes::default()
        };
        let destination_policy_scope_index =
            if per_pod_policy_scoping || service_waypoint_destination_scope_required {
                let cluster_domains = normalized_cluster_domains(config);
                // NodeWaypoint and ServiceWaypoint (issue #7501) both serve
                // carried VirtualService routes, whose route upstreams this
                // index resolves to destination workloads.
                let (route_metadata_present, route_upstreams) =
                    parse_node_waypoint_route_upstreams(config)?;
                has_route_upstream_metadata = route_metadata_present;
                destination_policy_scope_index(
                    &slice,
                    &cluster_domains,
                    &route_upstreams,
                    &route_destination_workloads,
                )
            } else {
                DestinationPolicyScopeIndex::default()
            };
        // Build the CUSTOM external-authorization executor once per generation.
        // Every per-request cost (URL, header names, timeout) is resolved here,
        // on the cold path. A provider that cannot be prepared REJECTS the whole
        // generation so the previous valid one keeps serving, rather than
        // publishing a generation whose CUSTOM policies would all deny.
        //
        // The provider set is taken from the slice ONLY. A direct-config
        // `mesh_policies` array has no provider source, so its CUSTOM rules
        // (if any) deny — which is the correct reading of "delegate this
        // decision to a provider that is not configured here".
        // At most ONE extension provider may apply to a workload (Istio). When
        // the retain above ran, `slice.mesh_policies` IS one workload's policy
        // set, so two distinct providers there can never be a legitimate
        // disjoint-workload configuration — it is an unresolvable delegation
        // and is refused at this cold boundary, which keeps the previous valid
        // generation serving instead of publishing one whose enforcing
        // authorizer depends on policy iteration order.
        //
        // That refusal is sound ONLY for a genuinely single-workload set. Two
        // topologies deliberately retain a WIDER one, and in both of them two
        // distinct providers are the legitimate disjoint-scope configuration:
        //
        //   * `per_pod_policy_scoping` (NodeWaypoint) SKIPS the retain entirely
        //     — one listener serves every enrolled pod on the node, so two pods
        //     may each name their own provider. Refusing here would reject the
        //     whole plugin generation and stall config for every pod on the
        //     node, not just the two that disagree.
        //   * A waypoint's retain additionally admits `targetRefs` policies for
        //     EVERY fronted Service, so one waypoint legitimately carries a
        //     provider per destination.
        //
        // Both are resolved PER REQUEST instead, by the same mechanism that
        // already covers `relay_policy_superset` (deliberately excluded here
        // for exactly this reason): the pod-/destination-filtered evaluation
        // reports `custom_provider_conflict`, and only a request that can
        // genuinely see two providers is refused.
        let policy_set_is_one_workload = !per_pod_policy_scoping && slice.waypoint_name.is_none();
        let mut workload_providers: std::collections::BTreeSet<&str> =
            std::collections::BTreeSet::new();
        for provider in slice
            .mesh_policies
            .iter()
            .flat_map(|policy| policy.rules.iter())
            .filter_map(|rule| rule.action.custom_provider())
        {
            workload_providers.insert(provider);
        }
        if policy_set_is_one_workload && workload_providers.len() > 1 {
            return Err(
                "mesh_authz: this workload is selected by CUSTOM AuthorizationPolicies naming \
                 more than one `meshConfig.extensionProviders` entry; Istio permits at most one \
                 external authorization provider per workload"
                    .to_string(),
            );
        }
        let ext_authz = if !workload_providers.is_empty()
            || relay_policy_superset
                .iter()
                .flat_map(|policy| policy.rules.iter())
                .any(|rule| rule.action.custom_provider().is_some())
        {
            match http_client {
                Some(client) => {
                    let executor = MeshExtAuthzExecutor::new(&slice.ext_authz_providers, client)
                        .map_err(|error| format!("mesh_authz: {error}"))?;
                    Some(Arc::new(executor))
                }
                None => None,
            }
        } else {
            None
        };
        // Rules whose CUSTOM provider inspects the request body. Precomputed
        // here so the per-request buffering predicate is a bounded scan of the
        // (usually empty) body-inspecting subset rather than a scan of every
        // policy.
        //
        // Capture-ONLY policies are kept apart, WITH their policy scope: the
        // prebuffer (and its `maxRequestBytes` 413) runs before `authorize`, so
        // a foreign destination's CUSTOM rule must not buffer or cap a request
        // to a workload it cannot select. See
        // `capture_custom_rules_may_apply_to_request`.
        let ordinary_policy_count = slice
            .mesh_policies
            .len()
            .saturating_sub(capture_only_policy_count);
        let body_inspecting_custom_rules: Vec<crate::modes::mesh::config::MeshRule> =
            match ext_authz.as_ref() {
                Some(executor) if executor.requires_request_body() => slice.mesh_policies
                    [..ordinary_policy_count]
                    .iter()
                    .chain(relay_policy_superset.iter())
                    .flat_map(|policy| policy.rules.iter())
                    .filter(|rule| {
                        rule.action.custom_provider().is_some_and(|provider| {
                            executor.provider_requires_request_body(provider)
                        })
                    })
                    .cloned()
                    .collect(),
                _ => Vec::new(),
            };
        let capture_body_inspecting_custom_policies: Vec<MeshPolicy> = match ext_authz.as_ref() {
            Some(executor) if executor.requires_request_body() => slice.mesh_policies
                [ordinary_policy_count..]
                .iter()
                .filter_map(|policy| {
                    let rules: Vec<_> = policy
                        .rules
                        .iter()
                        .filter(|rule| {
                            rule.action.custom_provider().is_some_and(|provider| {
                                executor.provider_requires_request_body(provider)
                            })
                        })
                        .cloned()
                        .collect();
                    (!rules.is_empty()).then(|| MeshPolicy {
                        rules,
                        ..policy.clone()
                    })
                })
                .collect(),
            _ => Vec::new(),
        };

        let ext_authz_upstream_allow_headers = ext_authz
            .as_ref()
            .map(|executor| executor.upstream_allow_header_union())
            .unwrap_or_default();
        let ext_authz_mutates_downstream = ext_authz
            .as_ref()
            .is_some_and(|executor| executor.mutates_downstream_on_allow());
        let ext_authz_declared_modified_headers =
            backend_folded_header_spellings(&ext_authz_upstream_allow_headers);
        // Parsed (and refused when malformed) on every topology; only a
        // NodeWaypoint resolves it into per-route candidate tables.
        let route_branch_configs = parse_node_waypoint_route_branches(config)?;
        let mut node_waypoint_inventory: HashMap<SpiffeId, HashSet<SpiffeId>> = HashMap::new();
        if per_pod_policy_scoping {
            for assertor in &slice.node_waypoint_assertors {
                node_waypoint_inventory
                    .entry(assertor.spiffe_id.clone())
                    .or_default()
                    .extend(assertor.asserts.iter().cloned());
            }
        }

        let mut authz = Self {
            slice,
            ext_authz,
            body_inspecting_custom_rules,
            ext_authz_upstream_allow_headers,
            ext_authz_declared_modified_headers,
            ext_authz_mutates_downstream,
            instance_id: NEXT_MESH_AUTHZ_INSTANCE_ID
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            capture_body_inspecting_custom_policies,
            relay_policy_superset,
            ambient_udp_source_scopes,
            ambient_udp_source_scoping,
            service_waypoint_destination_scope_required,
            refused_request_auth_scopes,
            destination_policy_scopes_by_upstream: destination_policy_scope_index.by_upstream,
            destination_policy_scopes_by_backend: destination_policy_scope_index.by_backend,
            destination_policy_scopes_by_namespaced_backend: destination_policy_scope_index
                .by_namespaced_backend,
            destination_backend_aliases_by_backend: destination_policy_scope_index
                .backend_aliases_by_backend,
            destination_backend_aliases_by_namespaced_backend: destination_policy_scope_index
                .backend_aliases_by_namespaced_backend,
            destination_same_namespace_backend_alias_by_backend: destination_policy_scope_index
                .same_namespace_backend_alias_by_backend,
            destination_service_backend_hosts: destination_policy_scope_index.service_backend_hosts,
            destination_namespaced_service_backend_hosts: destination_policy_scope_index
                .namespaced_service_backend_hosts,
            destination_route_upstreams_requiring_scope: destination_policy_scope_index
                .route_upstreams_requiring_scope,
            destination_upstream_policy_ports: destination_policy_scope_index.upstream_policy_ports,
            node_waypoint_capture_destination_scopes,
            node_waypoint_udp_destination_scopes: destination_policy_scope_index
                .by_node_waypoint_udp_proxy,
            has_route_upstream_metadata,
            node_waypoint_route_branches: NamespacedUpstreamMap::default(),
            route_branches_evaluate_always: false,
            header_rule_names,
            relay_policy_superset_header_rule_names,
            equivalent_trust_domains,
            trusted_hbone_assertors,
            node_waypoint_inventory,
            per_pod_policy_scoping,
            has_scoped_policies,
            has_scoped_capture_destination_policies,
            condition_keys,
            relay_policy_superset_condition_keys,
            waypoint_namespace,
            waypoint_name,
            waypoint_gateway_class,
            udp_principal_pod_mismatch_warn_last_ms: std::sync::atomic::AtomicU64::new(0),
        };
        if per_pod_policy_scoping || service_waypoint_destination_scope_required {
            authz.route_branches_evaluate_always = route_branch_configs
                .iter()
                .any(|config| config.weighted_split || config.own_is_weighted_split);
            authz.node_waypoint_route_branches = authz.route_branch_tables(route_branch_configs);
        }
        Ok(authz)
    }

    /// Resolve every carried route's candidate destinations against the
    /// destination index once per generation (issue #7383), so a request
    /// evaluates each candidate's policies without a lookup or allocation.
    fn route_branch_tables(
        &self,
        configs: Vec<NodeWaypointRouteBranchConfig>,
    ) -> NamespacedUpstreamMap<Arc<NodeWaypointRouteBranches>> {
        let mut tables = NamespacedUpstreamMap::default();
        for config in configs {
            let mut branches: Vec<NodeWaypointRouteBranch> =
                Vec::with_capacity(config.destinations.len());
            for destination in &config.destinations {
                // Validated by `parse_node_waypoint_route_branches`.
                let Ok(key) = NodeWaypointBranchKey::from_config(destination) else {
                    continue;
                };
                if branches.iter().any(|branch| branch.key == key) {
                    continue;
                }
                let (upstream_id, host, port) = match &key {
                    NodeWaypointBranchKey::Upstream(id) => (Some(id.as_str()), "", 0),
                    NodeWaypointBranchKey::Backend { host, port } => (None, host.as_str(), *port),
                };
                let scopes = self
                    .destination_scope_match_for_target(&config.namespace, upstream_id, host, port)
                    .map(|scope_match| scope_match.scopes.to_vec());
                let requires_scope = self.target_requires_destination_scope(
                    &config.namespace,
                    upstream_id,
                    host,
                    port,
                );
                let policy_port = match upstream_id {
                    Some(upstream_id) => self
                        .destination_upstream_policy_ports
                        .get(&config.namespace, upstream_id)
                        .copied()
                        .flatten(),
                    None => Some(port),
                };
                branches.push(NodeWaypointRouteBranch {
                    key,
                    scopes,
                    requires_scope,
                    policy_port,
                });
            }
            tables.insert(
                &config.namespace,
                config.proxy_id,
                Arc::new(NodeWaypointRouteBranches {
                    branches,
                    own_admissible: !config.own_is_weighted_split,
                    evaluate_always: config.weighted_split || config.own_is_weighted_split,
                    deny_destination: self.slice.workload_spiffe_id.clone(),
                }),
            );
        }
        tables
    }

    /// Whether a policy applies to EVERY request this waypoint serves,
    /// whatever its destination: a mesh-wide policy, or one whose `targetRefs`
    /// name this waypoint's `Gateway` or `GatewayClass`. The policy set a
    /// ServiceWaypoint judges an external (non-workload) destination on
    /// (issue #7501).
    fn waypoint_wide_policy(&self, policy: &MeshPolicy) -> bool {
        match &policy.scope {
            PolicyScope::MeshWide => true,
            PolicyScope::TargetRefs { attachments } => {
                let waypoint = self.waypoint_attachment();
                attachments.iter().any(|attachment| match attachment {
                    crate::modes::mesh::config::PolicyTargetAttachment::Gateway { .. }
                    | crate::modes::mesh::config::PolicyTargetAttachment::GatewayClass { .. } => {
                        waypoint.matches(attachment)
                    }
                    crate::modes::mesh::config::PolicyTargetAttachment::Service { .. } => false,
                })
            }
            _ => false,
        }
    }

    /// This proxy's authoritative waypoint identity for `targetRefs` matching.
    /// Borrowed and `Copy` — no per-request allocation.
    #[inline]
    fn waypoint_attachment(&self) -> WaypointAttachment<'_> {
        WaypointAttachment {
            namespace: &self.waypoint_namespace,
            name: self.waypoint_name.as_deref(),
            gateway_class: self.waypoint_gateway_class.as_deref(),
        }
    }

    /// Emit a rate-limited (one per ~30s) structured warning when an Ambient
    /// UDP CONNECT's asserted `source.pod_uid` is present in the slice scope
    /// index but the honored `source.principal` does not byte-match the CP's
    /// `Workload.spiffe_id` for that pod. This is the observable signal for the
    /// otherwise-silent cross-component derivation divergence between the
    /// node-agent's published SPIFFE (`spiffe://<trust_domain>/ns/<ns>/sa/<sa>`,
    /// `node_agent.rs`) and the CP-derived slice identity: when they diverge,
    /// per-pod scoping fails closed to mesh-wide with no other trace. The
    /// fail-closed fallback itself is unchanged; this only makes it visible.
    fn warn_udp_principal_pod_mismatch(&self, asserted: Option<&str>, expected: &str) {
        use std::sync::atomic::Ordering;
        // ~30s window: divergence is a configuration/derivation fault, not a
        // per-request condition, so one line per window per proxy is enough to
        // surface it without pegging the log pipeline under a UDP flood.
        const WINDOW_MS: u64 = 30_000;
        let now = crate::socket_opts::monotonic_now_ms();
        let last = self
            .udp_principal_pod_mismatch_warn_last_ms
            .load(Ordering::Relaxed);
        // Emit on the first event (`last == 0`) or after a full window. A single
        // CAS claims the window; losers stay silent. `saturating_sub` guards a
        // coarse clock that does not advance between calls.
        if last != 0 && now.saturating_sub(last) < WINDOW_MS {
            return;
        }
        if self
            .udp_principal_pod_mismatch_warn_last_ms
            .compare_exchange(last, now.max(1), Ordering::Relaxed, Ordering::Relaxed)
            .is_err()
        {
            return;
        }
        tracing::warn!(
            asserted_source_principal = asserted.unwrap_or("<none>"),
            expected_slice_spiffe_id = %expected,
            "mesh_authz: Ambient UDP source pod UID matched the slice but its asserted \
             source.principal does not byte-match the CP-derived Workload.spiffe_id; per-pod \
             UDP policy scoping is degrading to mesh-wide for this workload. Verify the \
             node-agent FERRUM_K8S_TRUST_DOMAIN and service-account SPIFFE derivation match \
             the control plane's Workload identity"
        );
    }

    /// Build the Istio `when:` attribute map for an HTTP-family request,
    /// materializing only the keys referenced by some loaded policy (see
    /// [`ConditionAttributeKeys`]). Returns an empty map when no policy uses
    /// `when:` conditions so the no-condition hot path allocates nothing
    /// beyond the empty `BTreeMap` the request already needs.
    ///
    /// `source_principal` is the resolved authz principal (post-baggage
    /// rewrite) so `source.principal` / `source.namespace` reflect the
    /// identity the rule is actually evaluated against. `headers` are the
    /// already-lowercased request headers built by the caller when header
    /// rules exist; conditions on `request.headers[...]` reuse that map.
    fn build_http_condition_attributes(
        &self,
        keys: &ConditionAttributeKeys,
        ctx: &RequestContext,
        source_principal: Option<&SpiffeId>,
        network: HttpConditionNetworkAttrs,
    ) -> BTreeMap<String, MeshAuthzAttribute> {
        let mut attributes = BTreeMap::new();
        if !keys.any {
            return attributes;
        }
        if keys.source_principal
            && let Some(principal) = source_principal
        {
            attributes.insert(
                ATTR_SOURCE_PRINCIPAL.to_string(),
                istio_source_principal(principal).to_string().into(),
            );
        }
        if keys.source_namespace
            && let Some(namespace) = source_principal.and_then(|principal| principal.namespace())
        {
            attributes.insert(
                ATTR_SOURCE_NAMESPACE.to_string(),
                namespace.to_string().into(),
            );
        }
        if keys.source_service_account
            && let (Some(namespace), Some(service_account)) = (
                source_principal.and_then(|principal| principal.namespace()),
                source_principal.and_then(|principal| principal.service_account()),
            )
        {
            let mut value = String::with_capacity(namespace.len() + service_account.len() + 1);
            value.push_str(namespace);
            value.push('/');
            value.push_str(service_account);
            attributes.insert(ATTR_SOURCE_SERVICE_ACCOUNT.to_string(), value.into());
        }
        if keys.source_trust_domain
            && let Some(trust_domain) = source_principal.map(|principal| principal.trust_domain())
        {
            attributes.insert(
                ATTR_SOURCE_TRUST_DOMAIN.to_string(),
                trust_domain.as_str().to_string().into(),
            );
        }
        if keys.request_auth_principal
            && let Some(principal) = ctx.metadata.get("mesh.request_principal")
        {
            attributes.insert(
                ATTR_REQUEST_AUTH_PRINCIPAL.to_string(),
                principal.clone().into(),
            );
        }
        if keys.request_auth_presenter
            && let Some(presenter) = ctx.mesh_request_auth_claims.get("azp")
            && let Some(presenter) = jwt_scalar_attribute_to_mesh_attribute(presenter)
        {
            attributes.insert(ATTR_REQUEST_AUTH_PRESENTER.to_string(), presenter);
        }
        if keys.request_auth_audiences && !ctx.mesh_request_auth_audiences.is_empty() {
            attributes.insert(
                ATTR_REQUEST_AUTH_AUDIENCES.to_string(),
                MeshAuthzAttribute::StringList(ctx.mesh_request_auth_audiences.clone()),
            );
        }
        if keys.destination_port
            && let Some(port) = network.port
        {
            attributes.insert(ATTR_DESTINATION_PORT.to_string(), port.to_string().into());
        }
        if keys.connection_sni
            && let Some(sni) = ctx.frontend_sni_hostname.as_ref()
        {
            attributes.insert(ATTR_CONNECTION_SNI.to_string(), sni.clone().into());
        }
        // `source.ip` / `remote.ip` as string `when:` attributes. `source.ip`
        // is the direct downstream peer, while `remote.ip` is the trusted
        // forwarded/original client IP when one was resolved.
        if keys.source_ip
            && let Some(ip) = network.source_ip
        {
            attributes.insert(ATTR_SOURCE_IP.to_string(), ip.to_string().into());
        }
        if keys.remote_ip
            && let Some(ip) = network.remote_ip
        {
            attributes.insert(ATTR_REMOTE_IP.to_string(), ip.to_string().into());
        }
        // `destination.ip` — the pre-NAT captured original destination when the
        // listener observed one, else the connection's own local address.
        // Never derived from a forwarded header: Istio's `destination.ip` is a
        // connection property, and a client-settable one would let a caller
        // pick which destination-scoped rule it is judged by.
        if keys.destination_ip
            && let Some(ip) = network.destination_ip
        {
            attributes.insert(ATTR_DESTINATION_IP.to_string(), ip.to_string().into());
        }
        for header_key in &keys.header_keys {
            if let Some(name) =
                bracketed_mesh_attribute_name(header_key, ATTR_REQUEST_HEADERS_PREFIX)
                && let Some(value) = http_header_attribute(ctx, name)
            {
                attributes.insert(header_key.clone(), value.into());
            }
        }
        for claim_key in &keys.claim_keys {
            if let Some(name) =
                bracketed_mesh_attribute_name(claim_key, ATTR_REQUEST_AUTH_CLAIMS_PREFIX)
                && let Some(value) = ctx.mesh_request_auth_claims.get(name)
            {
                attributes.insert(claim_key.clone(), jwt_attribute_to_mesh_attribute(value));
            }
        }
        attributes
    }

    /// Build the Istio `when:` attribute map for a stream (TCP/UDP/DTLS)
    /// connection. Only source identity, destination address/port, connection
    /// SNI, and source/remote IP are available on a stream — HTTP headers and
    /// JWT claims are HTTP-only. Their absence here is not modelled as a
    /// missing attribute: the request is tagged [`MeshAuthzProtocol::L4`], so
    /// the evaluator applies Istio's explicit non-HTTP-port semantics instead
    /// (ALLOW/AUDIT never matches, DENY ignores the field).
    fn build_stream_condition_attributes(
        &self,
        ctx: &StreamConnectionContext,
        source_principal: Option<&SpiffeId>,
        source_ip: Option<std::net::IpAddr>,
        remote_ip: Option<std::net::IpAddr>,
        destination_ip: Option<std::net::IpAddr>,
    ) -> BTreeMap<String, MeshAuthzAttribute> {
        let mut attributes = BTreeMap::new();
        let keys = &self.condition_keys;
        if !keys.any {
            return attributes;
        }
        if keys.source_principal
            && let Some(principal) = source_principal
        {
            attributes.insert(
                ATTR_SOURCE_PRINCIPAL.to_string(),
                istio_source_principal(principal).to_string().into(),
            );
        }
        if keys.source_namespace
            && let Some(namespace) = source_principal.and_then(|principal| principal.namespace())
        {
            attributes.insert(
                ATTR_SOURCE_NAMESPACE.to_string(),
                namespace.to_string().into(),
            );
        }
        if keys.source_service_account
            && let (Some(namespace), Some(service_account)) = (
                source_principal.and_then(|principal| principal.namespace()),
                source_principal.and_then(|principal| principal.service_account()),
            )
        {
            let mut value = String::with_capacity(namespace.len() + service_account.len() + 1);
            value.push_str(namespace);
            value.push('/');
            value.push_str(service_account);
            attributes.insert(ATTR_SOURCE_SERVICE_ACCOUNT.to_string(), value.into());
        }
        if keys.source_trust_domain
            && let Some(trust_domain) = source_principal.map(|principal| principal.trust_domain())
        {
            attributes.insert(
                ATTR_SOURCE_TRUST_DOMAIN.to_string(),
                trust_domain.as_str().to_string().into(),
            );
        }
        if keys.destination_port {
            attributes.insert(
                ATTR_DESTINATION_PORT.to_string(),
                ctx.connection_destination_port
                    .or(ctx.destination_port)
                    .unwrap_or(ctx.listen_port)
                    .to_string()
                    .into(),
            );
        }
        if keys.connection_sni
            && let Some(sni) = ctx.sni_hostname.as_ref()
        {
            attributes.insert(ATTR_CONNECTION_SNI.to_string(), sni.clone().into());
        }
        // `source.ip` is the immediate downstream socket peer before any
        // PROXY-protocol rewriting; `remote.ip` is the resolved/forwarded
        // client IP after inbound PROXY protocol is applied.  These mirror
        // the HTTP-path split in `build_condition_attributes`.
        if keys.source_ip
            && let Some(ip) = source_ip
        {
            attributes.insert(ATTR_SOURCE_IP.to_string(), ip.to_string().into());
        }
        if keys.remote_ip
            && let Some(ip) = remote_ip
        {
            attributes.insert(ATTR_REMOTE_IP.to_string(), ip.to_string().into());
        }
        // `destination.ip` — the transport-observed connection destination,
        // preferring trusted original-destination evidence when capture or
        // PROXY metadata supplies it. Never inferred from application data.
        // `None` on paths with no such evidence (UDP/DTLS sessions today),
        // where the evaluator's unsourceable branch fails closed.
        if keys.destination_ip
            && let Some(ip) = destination_ip
        {
            attributes.insert(ATTR_DESTINATION_IP.to_string(), ip.to_string().into());
        }
        attributes
    }

    /// Predicate used by [`MeshAuthz::authorize`] /
    /// [`MeshAuthz::on_stream_connect`] to decide whether a configured policy
    /// applies to the request's source pod when per-pod policy scoping is
    /// enabled.
    ///
    /// With a resolved scope, only the policies that scope matches apply. A
    /// `None` scope reaches this predicate ONLY after the caller has already
    /// decided not to fail closed — i.e. no namespace/selector-scoped policies
    /// are configured (a mesh-wide-only mesh) — so it keeps just the mesh-wide
    /// policies. When scoped policies DO exist, a missing scope means the pod's
    /// workload left the live slice generation (not an enrollment race) and the
    /// caller rejects (403) before reaching here; see [`MeshAuthz::authorize`].
    fn policy_applies_to_pod(
        policy: &MeshPolicy,
        scope: Option<&crate::modes::mesh::runtime::PolicyScopeCache>,
    ) -> bool {
        match scope {
            Some(scope) => scope.policy_applies(policy),
            None => matches!(policy.scope, PolicyScope::MeshWide),
        }
    }

    fn destination_scope_match_for_proxy(
        &self,
        proxy: &Proxy,
    ) -> Option<DestinationScopeMatch<'_>> {
        self.destination_scope_match_for_target(
            &proxy.namespace,
            proxy.upstream_id.as_deref(),
            &proxy.backend_host,
            proxy.backend_port,
        )
    }

    /// Destination scopes for one route target (a proxy's own destination or
    /// a `mesh_route_dispatch` rule's), resolved exactly as for a matched
    /// proxy: an `upstream_id` is decided by the upstream index alone, a
    /// direct backend by its qualified alias first, then by its name in
    /// `namespace`.
    fn destination_scope_match_for_target(
        &self,
        namespace: &str,
        upstream_id: Option<&str>,
        backend_host: &str,
        backend_port: u16,
    ) -> Option<DestinationScopeMatch<'_>> {
        if let Some(upstream_id) = upstream_id {
            if let Some(scopes) = self
                .destination_policy_scopes_by_upstream
                .get(namespace, upstream_id)
            {
                return Some(DestinationScopeMatch {
                    authorized_destination: NodeWaypointAuthorizedDestination::Upstream(
                        upstream_id.to_string(),
                    ),
                    scopes,
                });
            }
            return None;
        }
        let backend_key = DestinationBackendKey::new(backend_host, backend_port)?;
        if let Some(scopes) = self.destination_policy_scopes_by_backend.get(&backend_key) {
            let mut aliases = self
                .destination_backend_aliases_by_backend
                .get(&backend_key)
                .cloned()
                .unwrap_or_else(|| vec![backend_key.clone()]);
            if let Some(namespaced_backend_key) =
                NamespacedDestinationBackendKey::new(namespace, &backend_key.host, backend_key.port)
                && let Some(short_alias) = self
                    .destination_same_namespace_backend_alias_by_backend
                    .get(&namespaced_backend_key)
                && !aliases.contains(short_alias)
            {
                aliases.push(short_alias.clone());
            }
            return Some(DestinationScopeMatch {
                authorized_destination: NodeWaypointAuthorizedDestination::Backend {
                    key: backend_key,
                    aliases,
                },
                scopes,
            });
        }
        let namespaced_backend_key =
            NamespacedDestinationBackendKey::new(namespace, backend_host, backend_port)?;
        self.destination_policy_scopes_by_namespaced_backend
            .get(&namespaced_backend_key)
            .map(|scopes| DestinationScopeMatch {
                authorized_destination: NodeWaypointAuthorizedDestination::Backend {
                    key: namespaced_backend_key.backend_key(),
                    aliases: self
                        .destination_backend_aliases_by_namespaced_backend
                        .get(&namespaced_backend_key)
                        .cloned()
                        .unwrap_or_else(|| vec![namespaced_backend_key.backend_key()]),
                },
                scopes,
            })
    }

    /// NodeWaypoint per-pod destination scope for the matched proxy.
    ///
    /// For the exact synthesized inbound HBONE relay, the capture-destination
    /// inventory is AUTHORITATIVE whenever it names the relayed address: the
    /// relay guard admitted that destination FROM this inventory, so its scope
    /// is the one whose policies must be evaluated. An ordinary
    /// service-derived record for the same address (a stale or reused address
    /// in the subscription-namespace view) never preempts it, and an
    /// unresolvable capture lookup (undeclared port, divergent records) yields
    /// no scope rather than falling back to that record. Every other proxy,
    /// and a relayed address the inventory does not name, keeps the ordinary
    /// index. The authorized-destination stamp names the exact relayed
    /// backend, so route dispatch stays bound to the destination whose policies
    /// were evaluated.
    fn node_waypoint_destination_scope_match(
        &self,
        proxy: &Proxy,
    ) -> Option<DestinationScopeMatch<'_>> {
        if proxy.id != crate::modes::mesh::MESH_INBOUND_HBONE_RELAY_PROXY_ID
            || proxy.upstream_id.is_some()
        {
            return self.destination_scope_match_for_proxy(proxy);
        }
        match self
            .node_waypoint_capture_destination_scopes
            .lookup(&proxy.backend_host, proxy.backend_port)
        {
            NodeWaypointCaptureScopeLookup::NotCaptured => {
                self.destination_scope_match_for_proxy(proxy)
            }
            NodeWaypointCaptureScopeLookup::Refused => None,
            NodeWaypointCaptureScopeLookup::Resolved(scope) => {
                let key = DestinationBackendKey::new(&proxy.backend_host, proxy.backend_port)?;
                Some(DestinationScopeMatch {
                    authorized_destination: NodeWaypointAuthorizedDestination::Backend {
                        aliases: vec![key.clone()],
                        key,
                    },
                    scopes: std::slice::from_ref(scope),
                })
            }
        }
    }

    /// Refuse an inbound HBONE relay whose destination workload is selected by
    /// a RequestAuthentication that translation refused (issues #6656, #6670).
    ///
    /// A waypoint's relay is Layer 4: it cannot validate a JWT carried inside
    /// the tunnel, so for a refused resource (whose intended providers are
    /// unknown) refusing the CONNECT is the only enforcement there is. The
    /// destination is resolved exactly as authorization resolves it, so an
    /// unrelated destination on the same waypoint keeps flowing. A NodeWaypoint
    /// relay whose destination cannot be resolved cannot be shown to be outside
    /// every refused resource and is refused too; a ServiceWaypoint relay
    /// without a destination scope is already rejected by authorization.
    fn refused_request_auth_relay_rejection(
        &self,
        ctx: &mut RequestContext,
    ) -> Option<PluginResult> {
        let proxy = ctx.matched_proxy.as_ref()?;
        let scope_match = if self.per_pod_policy_scoping {
            self.node_waypoint_destination_scope_match(proxy)
        } else {
            self.destination_scope_match_for_proxy(proxy)
        };
        let refused = match scope_match {
            Some(scope_match) => self.refused_request_auth_applies_to(scope_match.scopes),
            None => self.per_pod_policy_scoping,
        };
        if !refused {
            return None;
        }
        ctx.metadata.insert(
            "mesh_authz.deny_policy".to_string(),
            "request_authentication_refused".to_string(),
        );
        Some(refused_request_auth_reject())
    }

    /// Whether a refused RequestAuthentication selects any of `destinations`.
    fn refused_request_auth_applies_to(
        &self,
        destinations: &[crate::modes::mesh::runtime::PolicyScopeCache],
    ) -> bool {
        destinations.iter().any(|destination| {
            self.refused_request_auth_scopes.iter().any(|refused| {
                crate::modes::mesh::config::scope_applies_to_workload(
                    refused,
                    &destination.namespace,
                    &destination.labels,
                )
            })
        })
    }

    /// The candidate table of a carried route whose own destination is the
    /// matched proxy's. A table naming a different own destination is never
    /// used: the route keeps the single-destination decision.
    fn route_branch_table_for_proxy(
        &self,
        proxy: &Proxy,
    ) -> Option<Arc<NodeWaypointRouteBranches>> {
        let table = self
            .node_waypoint_route_branches
            .get(&proxy.namespace, &proxy.id)?;
        let own = &table.branches.first()?.key;
        let matches_proxy = match proxy.upstream_id.as_deref() {
            Some(upstream_id) => own.is_upstream(upstream_id),
            None => own.is_backend(&proxy.backend_host, proxy.backend_port),
        };
        matches_proxy.then(|| Arc::clone(table))
    }

    /// Evaluate every candidate destination other than the route's own
    /// (candidate 0, judged by the ordinary path) against its own
    /// destination policy. Returns the verdicts and each candidate's pending
    /// CUSTOM delegation.
    fn route_branch_record(
        &self,
        table: &Arc<NodeWaypointRouteBranches>,
        request: &mut MeshAuthzRequest,
        judge: RouteBranchJudge<'_>,
    ) -> (
        NodeWaypointRouteBranchAuthz,
        Vec<(usize, MeshAuthzCustomDelegation)>,
    ) {
        let mut record = NodeWaypointRouteBranchAuthz {
            branches: Arc::clone(table),
            evaluated: 0,
            allowed: 0,
            outcomes: Vec::new(),
            source_for_log: None,
            custom: None,
        };
        let mut pending = Vec::new();
        for (index, branch) in table
            .branches
            .iter()
            .enumerate()
            .take(MAX_NODE_WAYPOINT_ROUTE_BRANCHES)
            .skip(1)
        {
            let bit = 1u64 << index;
            record.evaluated |= bit;
            let (allowed, outcome, delegation) = self.evaluate_route_branch(branch, request, judge);

            if allowed {
                record.allowed |= bit;
            }
            if let Some(outcome) = outcome {
                record.outcomes.push((index, outcome));
            }
            if let Some(delegation) = delegation {
                pending.push((index, delegation));
            }
        }
        (record, pending)
    }

    /// One candidate's verdict, decided exactly as the route's own
    /// destination is decided on the per-pod path: its DENY/ALLOW tiers now,
    /// and its CUSTOM delegation (returned, not run) once route dispatch
    /// selects it, so no provider is consulted for a branch the request does
    /// not take.
    fn evaluate_route_branch(
        &self,
        branch: &NodeWaypointRouteBranch,
        request: &mut MeshAuthzRequest,
        judge: RouteBranchJudge<'_>,
    ) -> (
        bool,
        Option<NodeWaypointBranchOutcome>,
        Option<MeshAuthzCustomDelegation>,
    ) {
        // Port-scoped rules (`to.operation.ports`, `when: destination.port`)
        // are judged against the port the request has at THIS candidate.
        let Some(policy_port) = branch.policy_port else {
            return (
                false,
                Some(NodeWaypointBranchOutcome::Deny {
                    policy: NODE_WAYPOINT_ROUTE_BRANCH_PORT_UNRESOLVED_POLICY.to_string(),
                    kind: NodeWaypointBranchDenyKind::Policy,
                }),
                None,
            );
        };
        // Without a source scope the route's own destination is judged on
        // mesh-wide policies only (the census admitted the request because no
        // enforcing scoped policy exists); every candidate is judged the same
        // way. An unresolved modeled destination refuses only where the own
        // destination's would (`has_scoped_policies`).
        // A ServiceWaypoint (issue #7501) has no source scope to fall back on:
        // an unresolved modeled destination always refuses.
        if branch.scopes.is_none()
            && branch.requires_scope
            && (matches!(judge, RouteBranchJudge::ServiceWaypoint) || self.has_scoped_policies)
        {
            return (
                false,
                Some(NodeWaypointBranchOutcome::Deny {
                    policy: "destination_scope_missing".to_string(),
                    kind: NodeWaypointBranchDenyKind::DestinationScopeMissing,
                }),
                None,
            );
        }
        let condition_keys = match judge {
            RouteBranchJudge::ServiceWaypoint => &self.relay_policy_superset_condition_keys,
            RouteBranchJudge::NodeWaypoint(_) => &self.condition_keys,
        };
        let saved = Self::enter_candidate_destination(request, policy_port, condition_keys);
        let evaluation = match (judge, branch.scopes.as_deref()) {
            // ServiceWaypoint (issue #7501): every candidate is judged on its
            // OWN destination workloads against the full destination-policy
            // superset (the waypoint's own namespace filter never applies to
            // a destination it fronts), and an external candidate on the
            // waypoint-wide policies (mesh-wide, or attached to this
            // waypoint's Gateway / GatewayClass).
            (RouteBranchJudge::ServiceWaypoint, Some(scopes)) => {
                evaluate_destination_policy_scopes(
                    &self.relay_policy_superset,
                    scopes,
                    self.waypoint_attachment(),
                    request,
                )
            }
            (RouteBranchJudge::ServiceWaypoint, None) => evaluate_mesh_authorization_full(
                self.relay_policy_superset
                    .iter()
                    .filter(|policy| self.waypoint_wide_policy(policy)),
                request,
            ),
            (RouteBranchJudge::NodeWaypoint(Some(_)), Some(scopes)) => {
                evaluate_destination_policy_scopes(
                    &self.slice.mesh_policies,
                    scopes,
                    self.waypoint_attachment(),
                    request,
                )
            }
            (RouteBranchJudge::NodeWaypoint(source_scope), _) => evaluate_mesh_authorization_full(
                self.slice
                    .mesh_policies
                    .iter()
                    .filter(|policy| Self::policy_applies_to_pod(policy, source_scope)),
                request,
            ),
        };
        Self::leave_candidate_destination(request, saved);
        branch_outcome_from_evaluation(evaluation)
    }

    /// Show `request` as it is at an alternative candidate reached on `port`.
    /// Every destination fact changes as a PAIR (typed fact and its `when:`
    /// attribute), so the two never disagree, and nothing else is copied:
    ///
    /// * the operation port (`to.operation.ports`) becomes `port`, and when a
    ///   loaded policy reads `destination.port` its attribute names `port` too
    ///   (inserted if the request arrived without one);
    /// * when a loaded policy reads `destination.ip`, the arrival destination
    ///   address (the route's own Service's, not this candidate's) is withdrawn
    ///   from both the typed fact and the attribute, so the key is unsourceable
    ///   and fails closed (a DENY ignores it and still matches; an ALLOW or
    ///   AUDIT never matches on it). With no such policy neither is read.
    ///
    /// Source, method, path, host, headers and credentials are request facts
    /// and are untouched. Allocates only to name a port in a
    /// `destination.port` attribute that differs from the arrival one.
    fn enter_candidate_destination(
        request: &mut MeshAuthzRequest,
        port: u16,
        condition_keys: &ConditionAttributeKeys,
    ) -> CandidateDestinationFacts {
        let mut saved = CandidateDestinationFacts {
            port: request.port,
            port_attribute: SavedConditionAttribute::Untouched,
            destination_ip: request.destination_ip,
            destination_ip_attribute: None,
        };
        if request.port != Some(port) {
            request.port = Some(port);
            if condition_keys.destination_port {
                let value = MeshAuthzAttribute::Scalar(port.to_string());
                saved.port_attribute = match request.attributes.get_mut(ATTR_DESTINATION_PORT) {
                    Some(existing) => {
                        SavedConditionAttribute::Replaced(std::mem::replace(existing, value))
                    }
                    None => {
                        request
                            .attributes
                            .insert(ATTR_DESTINATION_PORT.to_string(), value);
                        SavedConditionAttribute::Inserted
                    }
                };
            }
        }
        if condition_keys.destination_ip {
            request.destination_ip = None;
            saved.destination_ip_attribute = request.attributes.remove_entry(ATTR_DESTINATION_IP);
        }
        saved
    }

    /// Undo [`Self::enter_candidate_destination`].
    fn leave_candidate_destination(
        request: &mut MeshAuthzRequest,
        saved: CandidateDestinationFacts,
    ) {
        request.port = saved.port;
        match saved.port_attribute {
            SavedConditionAttribute::Untouched => {}
            SavedConditionAttribute::Inserted => {
                request.attributes.remove(ATTR_DESTINATION_PORT);
            }
            SavedConditionAttribute::Replaced(previous) => {
                if let Some(existing) = request.attributes.get_mut(ATTR_DESTINATION_PORT) {
                    *existing = previous;
                }
            }
        }
        request.destination_ip = saved.destination_ip;
        if let Some((key, value)) = saved.destination_ip_attribute {
            request.attributes.insert(key, value);
        }
    }

    /// Record per-destination verdicts for a carried route whose dispatch
    /// rules can reach another destination (issue #7383), with the route's
    /// own destination as candidate 0 judged from `evaluation`.
    ///
    /// Returns `Some(own_stampable)` when the verdicts were recorded and the
    /// request continues to route dispatch (`own_stampable`: the own
    /// destination was allowed outright, with no CUSTOM check outstanding),
    /// and `None` when every candidate's DENY/ALLOW tiers refuse the request:
    /// the caller then decides the route's own destination exactly as before,
    /// so its refusal keeps its own shape.
    fn defer_route_branches(
        &self,
        ctx: &mut RequestContext,
        table: &Arc<NodeWaypointRouteBranches>,
        evaluation: &MeshAuthzEvaluation,
        request: &mut MeshAuthzRequest,
        judge: RouteBranchJudge<'_>,
        source_for_log: Option<&str>,
    ) -> Option<bool> {
        let (mut record, mut pending) = self.route_branch_record(table, request, judge);
        if !table.own_admissible {
            // The own destination is a weighted split (issue #7387): it is
            // never reached unselected, so it has no verdict, and the request
            // always continues to dispatch, where the selected leg's own
            // verdict (and only its CUSTOM check) decides, even when every
            // leg refuses. Nothing is stamped.
            self.install_route_branch_record(ctx, record, pending, request, source_for_log);
            return Some(false);
        }
        let (own_allowed, own_outcome, own_pending) =
            branch_outcome_from_evaluation(evaluation.clone());
        if !own_allowed && record.allowed == 0 {
            return None;
        }
        record.evaluated |= 1;
        if own_allowed {
            record.allowed |= 1;
        }
        let own_stampable = own_allowed && own_pending.is_none();
        if let Some(outcome) = own_outcome {
            record.outcomes.push((0, outcome));
        }
        if let Some(delegation) = own_pending {
            pending.insert(0, (0, delegation));
        }
        self.install_route_branch_record(ctx, record, pending, request, source_for_log);
        Some(own_stampable)
    }

    /// Record per-destination verdicts on a request whose route can reach
    /// another candidate (issue #7383), with the pending CUSTOM delegations
    /// and the check inputs (fixed now, when the local rules were judged).
    fn install_route_branch_record(
        &self,
        ctx: &mut RequestContext,
        mut record: NodeWaypointRouteBranchAuthz,
        pending: Vec<(usize, MeshAuthzCustomDelegation)>,
        request: &MeshAuthzRequest,
        source_for_log: Option<&str>,
    ) {
        if !pending.is_empty() {
            let check_headers = mesh_custom_check_headers(
                ctx,
                self.ext_authz.as_ref(),
                pending
                    .iter()
                    .map(|(_, delegation)| delegation.provider.as_str()),
            );
            record.custom = Some(Box::new(NodeWaypointBranchCustom {
                pending,
                executor: self.ext_authz.clone(),
                instance_id: self.instance_id,
                inputs: MeshCustomCheckInputs {
                    path: request.path.clone().unwrap_or_default(),
                    check_headers,
                    authority: request.host.clone(),
                    source_principal: request.source_principal.clone(),
                    request_principal: request.request_principal.clone(),
                },
                executed_for: None,
                stripped_client_headers: Vec::new(),
            }));
        }
        install_node_waypoint_route_branch_authz(ctx, record, source_for_log);
    }

    fn proxy_requires_destination_scope(&self, proxy: &Proxy) -> bool {
        self.target_requires_destination_scope(
            &proxy.namespace,
            proxy.upstream_id.as_deref(),
            &proxy.backend_host,
            proxy.backend_port,
        )
    }

    /// Whether a route target reaches a modeled destination, so a missing
    /// destination scope means "unresolved" (refuse) rather than "not a mesh
    /// workload".
    fn target_requires_destination_scope(
        &self,
        namespace: &str,
        upstream_id: Option<&str>,
        backend_host: &str,
        backend_port: u16,
    ) -> bool {
        if let Some(upstream_id) = upstream_id {
            if upstream_id.starts_with("__mesh-out-upstream-")
                || upstream_id.starts_with(
                    crate::modes::mesh::service_waypoint_l7::SERVICE_WAYPOINT_L7_UPSTREAM_ID_PREFIX,
                )
            {
                return true;
            }
            if node_waypoint_generated_route_upstream_id(upstream_id) {
                return !self.has_route_upstream_metadata
                    || self
                        .destination_route_upstreams_requiring_scope
                        .get(namespace, upstream_id)
                        .is_some();
            }
            return false;
        }
        if DestinationBackendKey::new(backend_host, backend_port)
            .is_some_and(|key| self.destination_service_backend_hosts.contains(&key.host))
        {
            return true;
        }
        NamespacedDestinationBackendHostKey::new(namespace, backend_host).is_some_and(|key| {
            self.destination_namespaced_service_backend_hosts
                .contains(&key)
        })
    }

    fn decision_to_result<MS: std::hash::BuildHasher>(
        &self,
        decision: MeshAuthzDecision,
        metadata: &mut HashMap<String, String, MS>,
    ) -> PluginResult {
        match decision {
            MeshAuthzDecision::Allow => PluginResult::Continue,
            MeshAuthzDecision::Audit { policy } => {
                metadata.insert("mesh_authz.audit_policy".to_string(), policy);
                PluginResult::Continue
            }
            MeshAuthzDecision::Deny { policy } => {
                metadata.insert("mesh_authz.deny_policy".to_string(), policy);
                PluginResult::Reject {
                    status_code: 403,
                    body: r#"{"error":"Mesh authorization denied"}"#.into(),
                    headers: HashMap::new(),
                }
            }
        }
    }

    /// Execute a matched Istio `action: CUSTOM` delegation.
    ///
    /// Returns `None` when the request may continue to the DENY/ALLOW tiers,
    /// and `Some(reject)` when the request is refused. Every failure path is a
    /// refusal unless the provider itself opted into `failOpen`; a generation
    /// with no executor (no HTTP client, or a provider set that does not bind
    /// this name) refuses too, so a CUSTOM policy can never be skipped.
    ///
    /// Nothing here logs a header value, a body byte, or the resolved provider
    /// URL: the executor owns redaction, and this function contributes only the
    /// fixed-cardinality outcome token.
    async fn run_custom_delegation(
        &self,
        ctx: &mut RequestContext,
        delegation: &MeshAuthzCustomDelegation,
        authority: Option<String>,
        source_principal: Option<&SpiffeId>,
        request_principal: Option<&str>,
    ) -> Option<PluginResult> {
        // Same canonical-path contract the policy matcher was held to above:
        // the provider is handed exactly the string `paths:` / `notPaths:`
        // were evaluated against, never the raw target. `authorize` gates on
        // this before it can select a CUSTOM delegation, so the error arm is
        // unreachable in production — it exists so the provider can never be
        // asked to judge a target the matcher itself refused to judge.
        let path = if self.ext_authz.is_some() {
            match mesh_authz_authorization_path(&ctx.path).map(Cow::into_owned) {
                Ok(path) => path,
                Err(rejection) => {
                    return Some(non_canonical_authorization_path_reject(ctx, rejection));
                }
            }
        } else {
            String::new()
        };
        let inputs = MeshCustomCheckInputs {
            path,
            check_headers: mesh_custom_check_headers(
                ctx,
                self.ext_authz.as_ref(),
                std::iter::once(delegation.provider.as_str()),
            ),
            authority,
            source_principal: source_principal.cloned(),
            request_principal: request_principal.map(str::to_string),
        };
        run_mesh_custom_check(
            ctx,
            self.ext_authz.as_ref(),
            self.instance_id,
            delegation,
            &inputs,
        )
        .await
    }

    /// Push a deny record into the process-singleton policy-deny recorder
    /// consumed by `GET /mesh/policy-denies/recent`. Exception-path only —
    /// `mesh_authz` is called on every request, but this helper runs only
    /// when the decision was a reject. The recorder degrades to a cheap
    /// `Mutex::lock` + ring push; capacity `0` short-circuits inside the
    /// recorder so we don't hide a branch behind a feature flag here.
    fn record_policy_deny<MS: std::hash::BuildHasher>(
        &self,
        metadata: &HashMap<String, String, MS>,
        source_principal: Option<&str>,
    ) {
        let rule = match metadata.get("mesh_authz.deny_policy") {
            Some(rule) => rule.clone(),
            // Defensive: if the deny metadata was stripped (custom plugin
            // chain) we still record under an unknown-rule bucket so the
            // operator can see the volume.
            None => "unknown".to_string(),
        };
        // Reason mirrors the rule name today because mesh_authz exposes only
        // the rule that fired. Keeping them as separate fields lets future
        // synthesised deny reasons (e.g. `trust_domain_mismatch`) round-trip
        // without forcing callers to munge `rule` strings. Today the
        // synthesised-reason rules already use the reason string as their
        // rule, so the two columns intentionally agree.
        policy_deny_log::record_global(PolicyDenyEvent {
            rule: rule.clone(),
            source: source_principal.map(str::to_string),
            destination: self.slice.workload_spiffe_id.clone(),
            reason: rule,
            at: UtcTimestamp::now(),
            // An HBONE admission-fence sweep re-judging a live tunnel is not a
            // request the peer made; the drilldown must be able to separate the
            // two instead of showing byte-identical rows. Read from the same
            // marker the CUSTOM-delegation skip reads, so the two can never
            // disagree about whether this call is a re-evaluation.
            reevaluation: metadata.contains_key(MESH_AUTHZ_REEVALUATION_METADATA_KEY),
        });
    }
}

/// The `503` a refused RequestAuthentication answers with, matching the
/// mesh-managed `request_termination` refusal body.
fn refused_request_auth_reject() -> PluginResult {
    PluginResult::Reject {
        status_code: 503,
        body: serde_json::json!({
            "message": crate::modes::mesh::MESH_REQUEST_AUTH_REFUSED_MESSAGE,
            "status_code": 503,
        })
        .to_string(),
        headers: HashMap::new(),
    }
}

/// Whether a policy carries at least one ENFORCING rule (`Allow` / `Deny`).
///
/// An `Audit`-only policy is non-enforcing per Istio semantics:
/// `evaluate_mesh_authorization_policies` records `mesh_authz.audit_policy`
/// metadata and returns `Continue`, so dropping an audit-only policy never
/// changes the allow/deny outcome (it is NOT the allow-by-default fail-open the
/// scope-resolution guards below protect against). The construction-time
/// fail-closed branches must therefore gate on this, exactly as the per-pod
/// missing-scope check in `MeshAuthz::new` (`has_scoped_policies`) already does
/// — an unscopable audit-only selector policy is skipped, not rejected.
fn policy_has_enforcing_rule(policy: &MeshPolicy) -> bool {
    policy.rules.iter().any(|rule| rule.action.is_enforcing())
}

/// Whether any policy in `policies` is namespace/selector-scoped and carries an
/// ENFORCING rule. Only such policies justify failing closed on a missing
/// per-pod scope: a scoped `Audit` rule only records `mesh_authz.audit_policy`
/// and returns `Continue`, and Istio's empty-rule ALLOW (allow-nothing) is a
/// never-matching `Allow` rule, so it is still counted.
fn policies_enforce_scoped_rules(policies: &[MeshPolicy]) -> bool {
    policies.iter().any(|policy| {
        !matches!(policy.scope, PolicyScope::MeshWide)
            && policy.rules.iter().any(|rule| rule.action.is_enforcing())
    })
}

/// Union the NodeWaypoint capture-destination AuthorizationPolicy inventory
/// into the per-pod candidate set (cold path, once per plugin generation).
///
/// The inventory already holds only policies applicable to a captured
/// destination, and per-pod evaluation re-checks every candidate against the
/// connection's own scope, so a union is exactly the destination's complete
/// policy set without letting a foreign policy reach any other pod. A policy
/// already present in `mesh_policies` (typically a root-namespace mesh-wide
/// one, or a same-namespace destination's) is not duplicated. The inventory
/// field is drained so nothing downstream evaluates it a second time.
fn merge_node_waypoint_capture_mesh_policies(slice: &mut MeshSlice) {
    let capture_policies = std::mem::take(&mut slice.node_waypoint_capture_mesh_policies);
    for policy in capture_policies {
        if !slice.mesh_policies.contains(&policy) {
            slice.mesh_policies.push(policy);
        }
    }
}

/// Refuse a waypoint slice that carries an ENFORCING GatewayClass-targeted
/// policy without the authoritative `Gateway.spec.gatewayClassName` stamp.
///
/// Silently dropping such a policy at the retain step would turn a DENY (or an
/// ALLOW policy's implicit deny) into allow-by-default. Returning `Err` here
/// makes the whole plugin generation invalid, so the DP rejects the slice and
/// keeps serving the last good one instead. This is the protocol-agnostic
/// backstop: the xDS reverse-translation boundary rejects the same incoherence
/// earlier (`validate_waypoint_gateway_class_carrier`), and this covers the
/// native `MeshSubscribe`, file, and embedded-`mesh_slice` sources too.
///
/// Audit-only policies do not affect authorization and so do not make the stamp
/// mandatory. A Gateway- or Service-targeted policy that simply does not name
/// this waypoint / a bound Service is a legitimate non-match, not missing
/// evidence.
fn validate_waypoint_target_ref_evidence(slice: &MeshSlice) -> Result<(), String> {
    if slice.waypoint_name.is_none() || slice.waypoint_gateway_class.is_some() {
        return Ok(());
    }
    let offender = slice.mesh_policies.iter().find(|policy| {
        let targets_class = matches!(
            &policy.scope,
            PolicyScope::TargetRefs { attachments }
                if attachments.iter().any(|attachment| matches!(
                    attachment,
                    crate::modes::mesh::config::PolicyTargetAttachment::GatewayClass { .. }
                ))
        );
        targets_class && policy_has_enforcing_rule(policy)
    });
    match offender {
        Some(policy) => Err(format!(
            "mesh_authz: waypoint slice carries an enforcing GatewayClass-targeted policy \
             {:?}/{:?} but no authoritative waypoint gateway class (`waypoint_gateway_class`); refusing the slice rather \
             than dropping the policy into allow-by-default",
            policy.namespace, policy.name
        )),
        None => Ok(()),
    }
}

/// Admit Service `targetRefs` policies whose named Service is in this waypoint
/// slice, so destination-scope evaluation can still see them (the waypoint pod's
/// own labels have nothing to do with the Service's pod selector).
///
/// ADMISSION ONLY — never a match. The retained policy is re-checked per
/// request against the exact destination service identity in
/// [`crate::modes::mesh::runtime::PolicyScopeCache::policy_applies_for_destination`].
/// Callers must gate this on the slice actually being a waypoint slice.
fn target_refs_attach_to_slice_services(
    policy: &MeshPolicy,
    services: &[crate::modes::mesh::config::MeshService],
) -> bool {
    let PolicyScope::TargetRefs { attachments } = &policy.scope else {
        return false;
    };
    attachments.iter().any(|attachment| {
        services.iter().any(|service| {
            policy_target_attachment_applies_to_service(
                attachment,
                &service.namespace,
                &service.name,
            )
        })
    })
}

fn validate_scope_filter_identity(slice: &MeshSlice, from_slice: bool) -> Result<(), String> {
    let has_proxy_namespace = !slice.namespace.trim().is_empty();
    let has_proxy_labels = !slice.labels.is_empty();

    for (policy_index, policy) in slice.mesh_policies.iter().enumerate() {
        match &policy.scope {
            PolicyScope::MeshWide => {}
            PolicyScope::Namespace { .. } => {
                if !has_proxy_namespace {
                    return Err(format!(
                        "mesh_authz: policy {:?} uses namespace scope but no proxy namespace is configured; set `mesh_slice.namespace` or `namespace`",
                        policy.name
                    ));
                }
            }
            PolicyScope::TargetRefs { .. } => {
                // Gateway / GatewayClass attachments are decided against the
                // slice's own waypoint name/class, and Service attachments
                // against exact destination service membership. Neither reads
                // proxy labels, so a missing/ambiguous label set cannot make a
                // targeted policy unevaluable the way a selector policy can.
            }
            PolicyScope::WorkloadSelector { selector } => {
                if let Some(selector_namespace) = selector.namespace.as_ref() {
                    if !has_proxy_namespace {
                        return Err(format!(
                            "mesh_authz: policy {:?} uses workload selector namespace {:?} but no proxy namespace is configured; set `mesh_slice.namespace` or `namespace`",
                            policy.name, selector_namespace
                        ));
                    }
                    if selector_namespace != &slice.namespace {
                        continue;
                    }
                }

                if !selector.labels.is_empty() && !has_proxy_labels {
                    if !from_slice && policy_has_enforcing_rule(policy) {
                        // Operator-direct config (flat `mesh_policies`, no
                        // `mesh_slice` context): a workload-selector policy
                        // carries selector labels but the operator supplied no
                        // proxy `labels`, so the cold-path `retain` would drop
                        // it and `evaluate_mesh_authorization_policies` would
                        // then allow the request by default — a silent fail-open
                        // for a DENY/ALLOW the operator clearly intended to
                        // apply. There is no downstream consumer to recover the
                        // labels here (unlike the slice path), so fail closed at
                        // construction and make the operator supply the proxy's
                        // identity.
                        //
                        // Gated on an ENFORCING rule: an AUDIT-only operator
                        // selector policy is non-enforcing, so dropping it is a
                        // no-op, not a fail-open — it falls through to the
                        // warn-and-tolerate path below (the `!from_slice` audit
                        // exemption, consistent with the slice-path branches and
                        // the per-pod missing-scope `has_scoped_policies` check).
                        return Err(format!(
                            "mesh_authz: policy {:?} uses a workload selector with labels {:?} but \
                             no proxy labels are configured; set `labels` so the policy can be \
                             scoped to this workload",
                            policy.name, selector.labels
                        ));
                    }
                    // Slice-apply path with no resolved proxy labels.
                    if slice.labels_ambiguous && policy_has_enforcing_rule(policy) {
                        // The slice marked these labels as an ambiguous
                        // shared-SPIFFE intersection and shipped the selector
                        // policy as a candidate-any superset for a label-holding
                        // consumer to re-filter. Reaching mesh_authz `new()` with
                        // EMPTY `slice.labels` means that recovery already failed:
                        // the per-pod NodeWaypoint consumer skips this validation
                        // entirely (it re-filters per pod), so we are a
                        // Sidecar/Ambient/xDS DP whose labels are final, and the
                        // xDS reverse path only leaves `labels` empty when the DP
                        // also had no local `FERRUM_MESH_WORKLOAD_LABELS` to
                        // prefer. There is no further consumer; the cold-path
                        // `retain` would drop the policy and
                        // `evaluate_mesh_authorization_policies` would then allow
                        // by default — a silent fail-open for a selector DENY/ALLOW
                        // that demonstrably applies to a candidate workload. Fail
                        // closed and make the operator pin the proxy identity.
                        //
                        // Gated on an ENFORCING rule: an AUDIT-only selector policy
                        // is a non-enforcing no-op (it only records audit metadata
                        // and continues), so dropping it via the cold-path `retain`
                        // is NOT a fail-open — rejecting plugin construction for it
                        // would be a regression. It falls through to the
                        // warn-and-tolerate path below, mirroring the per-pod
                        // missing-scope `has_scoped_policies` audit exemption.
                        return Err(format!(
                            "mesh_authz: policy {:?} uses a workload selector with labels {:?} but \
                             the slice resolved no proxy labels for this ambiguous shared-SPIFFE \
                             workload; set `mesh_slice.labels` / `FERRUM_MESH_WORKLOAD_LABELS` so the \
                             policy can be scoped to this workload",
                            policy.name, selector.labels
                        ));
                    }
                    // Reached when the slice is NOT ambiguous (the slice is
                    // authoritative for THIS workload and a label-based selector
                    // simply does not apply — single-candidate or label-less
                    // workload), OR the slice IS ambiguous but the policy is
                    // AUDIT-only (non-enforcing — gated out of the fail-closed
                    // branch above). In both cases dropping the policy via the
                    // cold-path `retain` is correct, not a fail-open: a
                    // non-applicable authoritative selector or an audit-only no-op
                    // never opens an allow-by-default hole. Warn for visibility but
                    // tolerate construction (a hard error would reject the slice or
                    // drop authz entirely — issue #1708); set `mesh_slice.labels` /
                    // `FERRUM_MESH_WORKLOAD_LABELS` for deterministic selector
                    // scoping on Sidecar/Ambient.
                    //
                    // A current Ferrum CP cannot reach this branch with an
                    // ENFORCING genuinely-ambiguous slice: it sets
                    // `labels_ambiguous` on divergent shared-SPIFFE candidates
                    // (slice.rs), and on a Sidecar or gateway slice the
                    // candidate-any projection only keeps a selector policy that
                    // matches SOME candidate — a single label-less candidate `{}`
                    // never matches a non-empty selector, so the policy is
                    // dropped at slice build and never rides in. (Ambient,
                    // ServiceWaypoint and NodeWaypoint slices also carry the
                    // policies of other visible workloads for their UDP and
                    // per-destination authorization; see
                    // `MeshSlice::from_gateway_config`.)
                    // The only way an unmarked empty-label slice carries an
                    // unsatisfiable enforcing selector policy is a cross-version
                    // slice from a CP predating the marker (serde defaults
                    // `labels_ambiguous = false`). CP and DP must run the same
                    // build (docs/support_policy.md, CP/DP version skew) and no
                    // shim reads older wire shapes, so that case is out of scope
                    // and is not failed closed here — set the labels to pin
                    // identity.
                    tracing::warn!(
                        policy = %crate::startup::sanitize_startup_scalar(&policy.name),
                        field = "mesh_policies",
                        policy_index,
                        "mesh_authz: workload-selector policy has selector labels but the slice \
                         resolved no proxy labels for this workload; not enforced here — set \
                         `mesh_slice.labels` / `FERRUM_MESH_WORKLOAD_LABELS` for deterministic scoping"
                    );
                } else if slice.labels_ambiguous
                    && from_slice
                    && policy_has_enforcing_rule(policy)
                    && !workload_selector_matches(selector, &slice.namespace, &slice.labels)
                {
                    // Ambiguous shared-SPIFFE slice with a NON-EMPTY label
                    // intersection (e.g. candidates share `app=shared` but only
                    // one has `role=api`). `slice.labels` here is just that
                    // partial intersection, NOT this workload's authoritative
                    // labels, and the slice carried this candidate-only selector
                    // policy (`role=api`) as a superset. Because the selector is
                    // not satisfied by the partial intersection, the cold-path
                    // `retain` below would DROP it; if no other ALLOW remains
                    // `evaluate_mesh_authorization_policies` then allows by default
                    // — the non-empty-intersection fail-open. The marker reaching
                    // here unchanged (xDS preserves it when the DP had no local
                    // labels to make the intersection authoritative; native
                    // MeshSubscribe carries it verbatim) proves the labels are not
                    // final, so we cannot prove this DENY/ALLOW does not apply.
                    // Fail closed and make the operator pin the proxy identity so
                    // the candidate-any superset can be re-filtered deterministically.
                    //
                    // Gated on an ENFORCING rule: an AUDIT-only candidate-only
                    // selector policy is a non-enforcing no-op, so dropping it via
                    // the cold-path `retain` does not open an allow-by-default hole.
                    // Rejecting plugin construction for it would be a regression, so
                    // it is tolerated (the `retain` still drops it from evaluation),
                    // mirroring the per-pod missing-scope `has_scoped_policies` audit
                    // exemption.
                    return Err(format!(
                        "mesh_authz: policy {:?} uses a workload selector with labels {:?} that the \
                         ambiguous shared-SPIFFE slice cannot resolve from its partial label intersection {:?}; \
                         set `mesh_slice.labels` / `FERRUM_MESH_WORKLOAD_LABELS` so the policy \
                         can be scoped to this workload",
                        policy.name, selector.labels, slice.labels
                    ));
                }
            }
        }
    }

    Ok(())
}

#[async_trait]
impl Plugin for MeshAuthz {
    fn name(&self) -> &str {
        "mesh_authz"
    }

    fn priority(&self) -> u16 {
        priority::MESH_AUTHZ
    }

    fn lifecycle_hooks(&self) -> crate::plugins::PluginHooks {
        let mut hooks = crate::plugins::PluginHooks::NONE;
        if !self.ext_authz_upstream_allow_headers.is_empty() {
            hooks |= crate::plugins::PluginHooks::BEFORE_PROXY;
        }
        if self.ext_authz_mutates_downstream {
            hooks |= crate::plugins::PluginHooks::AFTER_PROXY;
        }
        hooks
    }

    fn supported_protocols(&self) -> &'static [ProxyProtocol] {
        ALL_PROTOCOLS
    }

    /// The local ALLOW/DENY/AUDIT tiers are a pure evaluation of the request
    /// context against the published slice, so the HBONE admission fence may
    /// re-run them against a live tunnel. The one side-effecting arm —
    /// `action: CUSTOM` external delegation — is skipped on a re-evaluation;
    /// see [`MESH_AUTHZ_REEVALUATION_METADATA_KEY`].
    fn reevaluates_live_admission(&self) -> bool {
        true
    }

    /// Reusable exactly while no external authorization executor is bound
    /// (issue #5583).
    ///
    /// The LOCAL ALLOW/DENY/AUDIT verdict is a pure evaluation of the request
    /// context against the published slice, and every published generation
    /// requests a fence sweep that re-runs it — that is what
    /// `reevaluates_live_admission` above declares, and it is what makes the
    /// elided CONNECTs safe: the one input that can change for a live tunnel is
    /// the slice, and a slice change re-issues the verdict.
    ///
    /// CUSTOM delegation is the opposite. Its verdict comes from an external
    /// service that can change its mind at any instant with no generation
    /// change behind it, and a sweep deliberately does NOT re-consult it
    /// ([`MESH_AUTHZ_REEVALUATION_METADATA_KEY`]) — the admission-time verdict
    /// stands. Reuse would therefore buy one external `allow` and honour it for
    /// an unbounded number of later operations.
    ///
    /// `ext_authz.is_none()` is the fail-closed reading of that. `Some` means
    /// this workload is selected by at least one CUSTOM policy, so reuse is
    /// refused for the whole generation even when this particular CONNECT
    /// matched no CUSTOM rule. `None` means no executor exists at all: either
    /// no CUSTOM policy is in play, or one is but its provider never bound — in
    /// which case `run_custom_delegation` refuses every MATCHING request with
    /// `ProviderUnbound`, so a CONNECT that matched one was rejected and no
    /// such tunnel is alive to reuse. Either way no external verdict was ever
    /// issued for a live tunnel under this generation, and none can be.
    fn allows_hbone_inner_reuse(&self) -> bool {
        self.ext_authz.is_none()
    }

    /// Audited (issue #6793): authorization reads only its own `mesh_authz.*`
    /// coordination keys, `mesh.request_principal`, `request_protocol` and the
    /// HBONE datagram marker, and a CUSTOM provider is handed only the headers
    /// it names — never the `mesh.source.*` / `mesh.destination.*` workload
    /// labels or a whole metadata map.
    fn observes_mesh_label_metadata(&self) -> bool {
        false
    }

    async fn authorize(&self, ctx: &mut RequestContext) -> PluginResult {
        // Istio parity: `AuthorizationPolicy` is an INBOUND contract, so the
        // outbound capture leg is not judged at all (issue #4158). This is the
        // first statement in the phase deliberately — the leg then pays nothing:
        // no source-principal resolution, no header materialization, no
        // condition-attribute construction, no path canonicalization, and no
        // metadata write. See `mesh_authz_skips_outbound_capture_leg` for how
        // the leg is decided and what still enforces egress.
        if mesh_authz_skips_outbound_capture_leg(self.per_pod_policy_scoping, ctx.mesh_direction) {
            return PluginResult::Continue;
        }
        crate::proxy::headers::canonicalize_request_header_map(&mut ctx.headers);
        let inbound_hbone_relay_request = ctx.mesh_direction
            == Some(crate::modes::mesh::MeshTrafficDirection::Inbound)
            && ctx.matched_proxy.as_ref().is_some_and(|proxy| {
                proxy.id == crate::modes::mesh::MESH_INBOUND_HBONE_RELAY_PROXY_ID
            });
        let ambient_udp_source_scope_request = self.ambient_udp_source_scoping
            && inbound_hbone_relay_request
            && ctx
                .metadata
                .get(crate::modes::mesh::hbone::HBONE_DATAGRAM_METADATA_KEY)
                .is_some_and(|value| value == "udp");
        let service_waypoint_destination_scope_request =
            self.service_waypoint_destination_scope_required && inbound_hbone_relay_request;
        if inbound_hbone_relay_request
            && !self.refused_request_auth_scopes.is_empty()
            && let Some(rejection) = self.refused_request_auth_relay_rejection(ctx)
        {
            return rejection;
        }
        let relay_policy_superset_request =
            ambient_udp_source_scope_request || service_waypoint_destination_scope_request;
        // An inner HTTP request of an L7-terminated ServiceWaypoint tunnel
        // (issue #7501): judged at L7 on its matched route's DESTINATION
        // workloads (and each `mesh_route_dispatch` branch / weighted-split
        // leg on its own), against the full destination-policy superset,
        // never against the waypoint's own namespace filter.
        let service_waypoint_l7_request = self.service_waypoint_destination_scope_required
            && ctx.service_waypoint_l7.is_some()
            && !inbound_hbone_relay_request;
        let destination_superset_request =
            relay_policy_superset_request || service_waypoint_l7_request;
        let unauthenticated_hbone_baggage = is_hbone_request(ctx)
            && has_baggage_header_from_request(ctx)
            && !is_authenticated_hbone_request(ctx);
        if unauthenticated_hbone_baggage {
            record_ignored_baggage_reason(&mut ctx.metadata, "unauthenticated_hbone");
            ctx.metadata.insert(
                "mesh_authz.ignored_baggage.unauthenticated".to_string(),
                "true".to_string(),
            );
        }
        let (mut source_principal, baggage_outcome) = self.resolve_source_principal(ctx);
        let ambient_udp_source_scope =
            if ambient_udp_source_scope_request && baggage_outcome == BaggageOutcome::Honored {
                match self.ambient_udp_source_scope(ctx, source_principal.as_ref()) {
                    Ok(scope) => scope,
                    Err(reason) => {
                        ctx.metadata.insert(
                            IGNORED_UDP_SOURCE_SCOPE_METADATA.to_string(),
                            reason.to_string(),
                        );
                        // The asserted principal and pod UID are one evidence
                        // bundle. If the live slice cannot bind them exactly,
                        // discard both before mesh-wide evaluation and fall
                        // back to the authenticated attesting gateway SVID.
                        source_principal = ctx.peer_spiffe_id.clone();
                        None
                    }
                }
            } else {
                None
            };
        // ServiceWaypoint L7 (issue #7501), L4 byte-stream relay (issue #7780)
        // and datagram relay (issue #8087): record the honored caller in one
        // audited place so source-based routing (`match.sourceNamespace`) and
        // outbound HBONE assertions (including the L4 relays' NodeWaypoint hop)
        // act as the caller this waypoint honored and authorized via
        // `RequestContext::mesh_source_principal`, never the asserting
        // transport peer. A datagram caller counts only with its pod evidence:
        // without it the principal was discarded above and the peer was judged
        // instead, so the peer is also what the next hop must be told.
        let service_waypoint_relay_request = service_waypoint_destination_scope_request
            && (!ambient_udp_source_scope_request || ambient_udp_source_scope.is_some());
        if baggage_outcome == BaggageOutcome::Honored
            && (service_waypoint_l7_request || service_waypoint_relay_request)
        {
            ctx.mesh_asserted_source_principal = source_principal.clone();
        }
        // Capture the final authz principal up front so the
        // /mesh/policy-denies/recent drilldown records the identity the rule
        // actually saw, including the HBONE baggage rewrite for trusted
        // assertors or the authenticated gateway fallback after invalid UDP
        // pod evidence. `source_principal` is moved into `MeshAuthzRequest`
        // below, so we own a separate `String` here.
        let source_for_log = source_principal.as_ref().map(|id| id.as_str().to_string());
        // An HBONE admission-fence sweep re-judging an already-admitted live
        // tunnel (`MESH_AUTHZ_REEVALUATION_METADATA_KEY`) is not a request the
        // peer made. The verdict is still enforced — that is the fence's whole
        // job — but the request-shaped observability surfaces below must not
        // record it as one: the NodeWaypoint destination-policy rejection
        // counter and the mesh ext_authz provider-conflict counter are both
        // scrape contracts describing REQUESTS, and a routine policy apply that
        // revoked N tunnels would otherwise look like N denied requests from a
        // principal that sent none. `record_policy_deny` still records the
        // event, tagged `reevaluation: true`, so the drilldown keeps it.
        let live_admission_reevaluation = ctx
            .metadata
            .contains_key(MESH_AUTHZ_REEVALUATION_METADATA_KEY);
        let trust_domain_mismatch = baggage_outcome == BaggageOutcome::TrustDomainMismatch;
        let untrusted_assertor = baggage_outcome == BaggageOutcome::UntrustedAssertor;
        let assertion_out_of_scope = baggage_outcome == BaggageOutcome::AssertionOutOfScope;
        let asserted_identity_rejected = unauthenticated_hbone_baggage
            || untrusted_assertor
            || assertion_out_of_scope
            || trust_domain_mismatch;
        if trust_domain_mismatch {
            record_ignored_baggage_reason(&mut ctx.metadata, "trust_domain_mismatch");
            ctx.metadata.insert(
                "mesh_authz.ignored_baggage.trust_domain_mismatch".to_string(),
                "true".to_string(),
            );
        }
        if untrusted_assertor {
            record_ignored_baggage_reason(&mut ctx.metadata, "untrusted_assertor");
            ctx.metadata.insert(
                "mesh_authz.ignored_baggage.untrusted_assertor".to_string(),
                "true".to_string(),
            );
        }
        // Redacted reason code only — the rejected identity is
        // attacker-controlled and is never echoed into metadata or logs.
        if assertion_out_of_scope {
            record_ignored_baggage_reason(&mut ctx.metadata, "assertion_out_of_scope");
            ctx.metadata.insert(
                "mesh_authz.ignored_baggage.assertion_out_of_scope".to_string(),
                "true".to_string(),
            );
        }
        // The asserted-identity counters are request-shaped too: a sweep that
        // re-judges N live tunnels must not read as N identity decisions.
        if self.per_pod_policy_scoping && !live_admission_reevaluation {
            if unauthenticated_hbone_baggage {
                crate::modes::mesh::node_waypoint_observability::record_asserted_identity_rejected(
                    crate::modes::mesh::node_waypoint_observability::NodeWaypointAssertedIdentityRejectReason::UnauthenticatedHbone,
                );
            } else if untrusted_assertor {
                crate::modes::mesh::node_waypoint_observability::record_asserted_identity_rejected(
                    crate::modes::mesh::node_waypoint_observability::NodeWaypointAssertedIdentityRejectReason::UntrustedAssertor,
                );
                // Fixed text only: neither identity is echoed (the asserted
                // one is attacker-controlled). Issue #7499: a source pod in
                // another namespace is asserted by its own NodeWaypoint, which
                // this waypoint trusts only for workloads its own slice lists.
                warn_sampled!(
                    plugin = "mesh_authz",
                    reason = "untrusted_assertor",
                    "NodeWaypoint ignored an HBONE source assertion: the peer is not a trusted \
                     assertor for any workload this waypoint's slice lists, so the request is \
                     judged on the peer's own identity. A source pod is honoured only when this \
                     waypoint's control-plane scope (FERRUM_CP_NAMESPACES) and bearer `ns` claim \
                     cover the source pod's namespace; see GET /mesh/policy-denies/recent"
                );
            } else if assertion_out_of_scope {
                crate::modes::mesh::node_waypoint_observability::record_asserted_identity_rejected(
                    crate::modes::mesh::node_waypoint_observability::NodeWaypointAssertedIdentityRejectReason::AssertionOutOfScope,
                );
                warn_sampled!(
                    plugin = "mesh_authz",
                    reason = "assertion_out_of_scope",
                    "NodeWaypoint ignored an HBONE source assertion: the peer is a trusted \
                     assertor, but not for the asserted identity, so the request is judged on the \
                     peer's own identity. A source pod is honoured only when this waypoint's \
                     control-plane scope (FERRUM_CP_NAMESPACES) and bearer `ns` claim cover the \
                     source pod's namespace; see GET /mesh/policy-denies/recent"
                );
            } else if trust_domain_mismatch {
                crate::modes::mesh::node_waypoint_observability::record_asserted_identity_rejected(
                    crate::modes::mesh::node_waypoint_observability::NodeWaypointAssertedIdentityRejectReason::TrustDomainMismatch,
                );
            } else if baggage_outcome == BaggageOutcome::Honored {
                crate::modes::mesh::node_waypoint_observability::record_asserted_identity_accepted(
                );
            }
        }
        // The router / CONNECT synthesizer must stamp the declared listener
        // port on every Sidecar ingress route. If that invariant is ever lost,
        // reject before policy evaluation: falling back to the shared `:15006`
        // listener would let a DENY scoped to the declared port fail open.
        if mesh_ingress_authz_port_missing(
            ctx.mesh_direction,
            ctx.matched_proxy.as_ref().map(|proxy| proxy.id.as_str()),
            ctx.mesh_inbound_listener_authz_port,
        ) {
            ctx.metadata.insert(
                "mesh_authz.ingress_listener_port_missing".to_string(),
                "true".to_string(),
            );
            ctx.metadata.insert(
                "mesh_authz.deny_policy".to_string(),
                "ingress_listener_port_missing".to_string(),
            );
            self.record_policy_deny(&ctx.metadata, source_for_log.as_deref());
            return PluginResult::Reject {
                status_code: 403,
                body: r#"{"error":"Mesh authorization denied: missing ingress listener port"}"#
                    .into(),
                headers: HashMap::new(),
            };
        }
        // Canonical-path gate (issues #1701 and #4149). `paths:` / `notPaths:`
        // are matched literally, so a target this gateway cannot reduce to a
        // single reading must not be judged at all — matching it raw is what
        // lets `/public/../admin/secret` or `/admin%2Fsecret` walk past a DENY
        // and satisfy an unrelated ALLOW. The frontend boundary already
        // refuses every such spelling with a 400, so on every reachable path
        // this borrows and returns unchanged; it is here so no future entry
        // point can reintroduce the divergence silently.
        //
        // Placed ahead of header materialization and condition-attribute
        // construction: an unjudgeable target should cost the workload
        // nothing.
        let authorization_path = mesh_authz_authorization_path(&ctx.path).map(Cow::into_owned);
        let authorization_path = match authorization_path {
            Ok(path) => path,
            Err(rejection) => {
                let reject = non_canonical_authorization_path_reject(ctx, rejection);
                self.record_policy_deny(&ctx.metadata, source_for_log.as_deref());
                if self.per_pod_policy_scoping
                    && !asserted_identity_rejected
                    && !live_admission_reevaluation
                {
                    crate::modes::mesh::node_waypoint_observability::record_destination_policy_rejection(
                        crate::modes::mesh::node_waypoint_observability::NodeWaypointDestinationPolicyRejectReason::AuthzDeny,
                    );
                }
                return reject;
            }
        };
        // A mesh CONNECT relay carries its application requests as opaque
        // bytes. Its own method, path, authority, headers and request
        // credentials describe the tunnel, not the requests written into it,
        // so L7 fields are unobservable on it: judging `to.operation`,
        // `requestPrincipals` or `when: request.*` against the tunnel would
        // decide access on facts the gateway cannot read. The relay is
        // authorized on its transport attributes instead, as a Layer-4
        // session: DENY ignores the HTTP-only fields and still matches on the
        // rest, ALLOW and AUDIT never match on them.
        let connect_relay = ctx.is_hbone_connect_relay();
        let mut host = ctx
            .raw_header_get("host")
            .or_else(|| ctx.raw_header_get(":authority"))
            .map(str::to_string);
        let header_rule_names: &[String] = if connect_relay {
            &[]
        } else if destination_superset_request {
            &self.relay_policy_superset_header_rule_names
        } else {
            &self.header_rule_names
        };
        let headers = if !header_rule_names.is_empty() {
            ctx.materialize_headers();
            if host.is_none() {
                host = ctx.headers.get("host").cloned();
            }
            // Resolve ONLY the names a `to.headers` predicate reads, through
            // the same resolver `when: request.headers[...]` and the CUSTOM
            // check use, so all three surfaces judge one value for a repeated
            // header (the materialized `, `-joined form). Copying the whole
            // client map here cost two allocations per client header on every
            // request for a policy that names one or two of them.
            let mut headers = BTreeMap::new();
            for name in header_rule_names {
                if let Some(value) = http_request_header_value(ctx, name) {
                    headers.insert(name.clone(), value);
                }
            }
            headers
        } else {
            if host.is_none() {
                host = ctx.headers.get("host").cloned();
            }
            BTreeMap::new()
        };
        let request_principal = ctx.metadata.get("mesh.request_principal").cloned();
        let port = match ctx.service_waypoint_l7.as_deref() {
            // A ServiceWaypoint inner request (issue #7501) is judged on the
            // destination port of the Service its matched route dispatches to
            // (a default L7 route's is the bound Service port the outer
            // CONNECT named), never on `:15008` or a client-supplied `Host`.
            Some(service_waypoint) => Some(
                ctx.matched_proxy
                    .as_ref()
                    .and_then(|proxy| {
                        proxy
                            .upstream_id
                            .as_deref()
                            .and_then(|upstream_id| {
                                self.destination_upstream_policy_ports
                                    .get(&proxy.namespace, upstream_id)
                                    .copied()
                                    .flatten()
                            })
                            .or_else(|| (proxy.backend_port > 0).then_some(proxy.backend_port))
                    })
                    .unwrap_or(service_waypoint.bound_service_port()),
            ),
            None => mesh_authz_destination_port(
                ctx.mesh_direction,
                ctx.matched_proxy.as_deref(),
                ctx.mesh_inbound_listener_authz_port,
                ctx.mesh_outbound_destination_authz_port,
                ctx.orig_dst,
                ctx.frontend_listen_port,
            ),
        };
        // Istio source IP matchers. `source.ip` is the immediate downstream
        // socket peer captured before trusted-proxy rewriting; `remote.ip` is
        // the gateway-resolved client IP after XFF / real-IP resolution.
        let source_ip = parse_client_ip(&ctx.direct_client_ip);
        let remote_ip = parse_client_ip(&ctx.client_ip);
        let destination_ip = mesh_authz_destination_ip(ctx.orig_dst, ctx.destination_ip);
        // Istio `when:` attributes. Built from the resolved authz principal
        // (post-baggage rewrite) plus request metadata/headers, and only for
        // the keys some loaded policy references (`condition_keys`). Without
        // this, condition-gated DENY rules never fired and condition-gated
        // ALLOW rules never matched — a fail-open hole this closes.
        let condition_keys = if destination_superset_request {
            &self.relay_policy_superset_condition_keys
        } else {
            &self.condition_keys
        };
        let attributes = self.build_http_condition_attributes(
            condition_keys,
            ctx,
            source_principal.as_ref(),
            HttpConditionNetworkAttrs {
                port,
                source_ip,
                remote_ip,
                destination_ip,
            },
        );
        // Issue #5948: a parameter-stripping backend (Tomcat, Spring) executes
        // the path without its `;` parameters, so `paths:` / `notPaths:` and
        // `when: request.headers[:path]` are judged on both spellings. Only a
        // proxy with `allow_path_parameters` lets a `;` get this far today;
        // the second spelling is built whenever the path carries one, so an
        // entry point that skipped that refusal would still fail closed.
        let stripped_path =
            crate::modes::mesh::policy::mesh_authz_stripped_path(&authorization_path);
        // Review F2 (round 5): a NodeWaypoint relay from a trusted NodeWaypoint
        // assertor that fronts the source it asserts was already judged at
        // Layer 7 by that source waypoint against this destination's policy
        // (or as a strict Layer-4 session for a raw stream). The tunnel stays
        // opaque here, but its HTTP-only predicates are the upstream's
        // decision, not an unobservable attribute that refuses every ALLOW.
        // The slice's NodeWaypoint inventory decides that; an `asserts` list
        // alone trusts only the asserted identity. The mesh runtime embeds the
        // slice it applied. A `mesh_slice` written in plugin config brings its
        // own inventory, and whoever writes that also chooses the policies.
        let upstream_enforced_l7 = connect_relay
            && self.per_pod_policy_scoping
            && baggage_outcome == BaggageOutcome::Honored
            && match (ctx.peer_spiffe_id.as_ref(), source_principal.as_ref()) {
                (Some(peer), Some(asserted)) => {
                    hbone_assertor_fronts_identity(&self.trusted_hbone_assertors, peer, asserted)
                        && self
                            .node_waypoint_inventory
                            .get(peer)
                            .is_some_and(|fronted| fronted.contains(asserted))
                }
                _ => false,
            };
        if upstream_enforced_l7 {
            ctx.metadata.insert(
                "mesh_authz.upstream_enforced_l7".to_string(),
                "true".to_string(),
            );
        }
        let mut request = if connect_relay {
            MeshAuthzRequest {
                source_principal,
                port,
                attributes,
                source_ip,
                remote_ip,
                destination_ip,
                // Only transport facts are observable on a relayed tunnel.
                protocol: if upstream_enforced_l7 {
                    MeshAuthzProtocol::UpstreamEnforcedL7
                } else {
                    MeshAuthzProtocol::L4
                },
                ..MeshAuthzRequest::default()
            }
        } else {
            MeshAuthzRequest {
                source_principal,
                request_principal,
                method: Some(ctx.method.clone()),
                path: Some(authorization_path),
                stripped_path,
                host,
                port,
                headers,
                attributes,
                source_ip,
                remote_ip,
                destination_ip,
                // HTTP-family request (HTTP/1.1, H2, H3, gRPC, gRPC-Web,
                // WebSocket upgrade): every documented `when:` attribute family
                // is sourceable here.
                protocol: MeshAuthzProtocol::Http,
            }
        };
        // GAP-2M.4: per-pod scoping for node-waypoint topology.
        //
        // When `per_pod_policy_scoping` is enabled, the construction-time
        // filter was skipped (`self.slice.mesh_policies` carries the full
        // unfiltered set). The source pod scope remains the fail-closed
        // liveness gate. For materialized NodeWaypoint HTTP Service egress, the
        // policy applicability filter must use the destination Service's backing
        // workload scopes (AuthorizationPolicy scopes select destination
        // workloads). Other per-pod paths keep source-pod filtering.
        //
        // Filtering is expressed as an iterator predicate so the hot path
        // never clones the full `MeshSlice` (which carries workloads,
        // services, destination_rules, etc. the authz engine never reads).
        let mut scope_missing = false;
        let mut authorized_destination = None;
        // Missing-scope census for THIS request; the per-pod branch below
        // widens it for the synthesized inbound relay.
        let mut scoped_policy_census = self.has_scoped_policies;
        // Per-destination verdicts for a carried VirtualService route whose
        // `mesh_route_dispatch` rules can select a destination other than the
        // route's own (issue #7383). Every ordinary per-pod-scoped HTTP
        // request on such a route enters it whenever any policy is loaded;
        // relays, re-evaluations and refused asserted identities keep the
        // single-destination decision.
        // Any loaded policy can judge two candidates differently (scoped
        // policies select different workloads; mesh-wide ones can still read
        // the destination port), so candidates are evaluated whenever one is
        // loaded. A request with no source scope is still admitted only by
        // the census below and judged mesh-wide, like the own destination.
        // A weighted-split route (issue #7387) records verdicts even with no
        // policy loaded, so a split no leg was selected for is never admitted.
        let branch_policies_empty = if service_waypoint_l7_request {
            self.relay_policy_superset.is_empty()
        } else {
            self.slice.mesh_policies.is_empty()
        };
        //
        // A ServiceWaypoint L7 request (issue #7501) ALWAYS records verdicts on
        // a route with alternative destinations, whatever is loaded and even
        // when the tunnel's outer assertion was discarded: its source
        // principal is then the verified certificate principal (the
        // assertion never applied), and every candidate is judged on it. A
        // route override is then admitted only by the selected candidate's
        // own verdict, never by the absence of one.
        let route_branches = if (self.per_pod_policy_scoping || service_waypoint_l7_request)
            && (service_waypoint_l7_request
                || !branch_policies_empty
                || self.route_branches_evaluate_always)
            && !relay_policy_superset_request
            && !connect_relay
            && (service_waypoint_l7_request || !asserted_identity_rejected)
            && !live_admission_reevaluation
        {
            ctx.matched_proxy
                .as_ref()
                .and_then(|proxy| self.route_branch_table_for_proxy(proxy))
                .filter(|table| {
                    service_waypoint_l7_request || !branch_policies_empty || table.evaluate_always
                })
        } else {
            None
        };
        // The route's own destination is a weighted split no request reaches
        // unselected (issue #7387): it is not evaluated, each leg is.
        let own_is_weighted_split = route_branches
            .as_ref()
            .is_some_and(|table| !table.own_admissible);
        let branch_source_scope = route_branches
            .as_ref()
            .and_then(|_| ctx.node_waypoint_policy_scope.clone());
        let mut branch_own_deferred = false;
        let evaluation = if relay_policy_superset_request {
            // Destination-aware inbound relay. ServiceWaypoint byte-stream and
            // UDP CONNECTs both resolve the exact destination workload scope;
            // plain Ambient enters this branch only for UDP source scoping.
            // Evaluate the UNION of:
            //
            //   1. DESTINATION-scoped policies. Plain Ambient uses
            //      `self.slice.mesh_policies`, retained at construction to the
            //      destination workload identity just like non-UDP inbound HBONE.
            //      ServiceWaypoint is different: `slice.namespace` is the
            //      WAYPOINT namespace, while the protected Service/backends may be
            //      elsewhere. For it, resolve the synthesized relay's exact
            //      CONNECT-authority backend through the precomputed destination
            //      scope index and test the full policy superset against those
            //      backing-workload scopes. Missing destination evidence fails
            //      closed; it never falls back to waypoint-namespace filtering.
            //
            //   2. for UDP only, the SOURCE-scoped policies applicable to the
            //      asserted source-pod scope from `relay_policy_superset` (the
            //      pre-retain full clone), or mesh-wide-only when the source
            //      evidence is absent/invalid. Byte-stream CONNECTs have no UDP
            //      source scope, so this arm contributes only mesh-wide policy.
            //      Absent/invalid source evidence therefore still fails closed to
            //      mesh-wide + destination policies (never broader than before).
            //
            // Both sets feed ONE `evaluate_mesh_authorization_policies` iterator so
            // the deny-first / "if any ALLOW is applicable at least one must match"
            // aggregation is computed once across the combined set. Combining two
            // separate decisions would break that aggregation (a destination-only
            // ALLOW plus a source-only ALLOW must not each independently deny).
            //
            // Dedup is predicate-only and allocation-free. Plain Ambient chains
            // the retained destination set with source-only entries from the full
            // superset. ServiceWaypoint filters the full superset once with
            // `destination_applies || source_applies`, so a policy applying to
            // both arms is yielded only once.
            let source_scope = ambient_udp_source_scope;
            if self.service_waypoint_destination_scope_required {
                let destination_scope_match = ctx
                    .matched_proxy
                    .as_ref()
                    .and_then(|proxy| self.destination_scope_match_for_proxy(proxy));
                let Some(destination_scope_match) = destination_scope_match else {
                    ctx.metadata.insert(
                        "mesh_authz.destination_scope_missing".to_string(),
                        "true".to_string(),
                    );
                    ctx.metadata.insert(
                        "mesh_authz.deny_policy".to_string(),
                        "destination_scope_missing".to_string(),
                    );
                    self.record_policy_deny(&ctx.metadata, source_for_log.as_deref());
                    if self.per_pod_policy_scoping
                        && !asserted_identity_rejected
                        && !live_admission_reevaluation
                    {
                        crate::modes::mesh::node_waypoint_observability::record_destination_policy_rejection(
                            crate::modes::mesh::node_waypoint_observability::NodeWaypointDestinationPolicyRejectReason::DestinationScopeMissing,
                        );
                    }
                    return PluginResult::Reject {
                        status_code: 403,
                        body: r#"{"error":"Mesh authorization denied: missing destination policy scope"}"#
                            .into(),
                        headers: HashMap::new(),
                    };
                };
                // Authorization runs before `before_proxy`, where
                // `mesh_route_dispatch` may attempt to replace this relay's
                // destination. Stamp the exact destination that supplied the
                // scopes evaluated below; the route-dispatch guard then rejects
                // any different post-authz backend instead of letting either
                // relay handler dial a workload whose policies were never
                // evaluated.
                authorized_destination =
                    Some(destination_scope_match.authorized_destination.clone());
                let destination_scopes = destination_scope_match.scopes;
                let waypoint = self.waypoint_attachment();
                evaluate_mesh_authorization_full(
                    self.relay_policy_superset.iter().filter(|policy| {
                        let destination_applies = destination_scopes
                            .iter()
                            .any(|scope| scope.policy_applies_for_destination(policy, waypoint));
                        let source_applies = source_scope.map_or_else(
                            || matches!(policy.scope, PolicyScope::MeshWide),
                            |scope| scope.policy_applies(policy),
                        );
                        destination_applies || source_applies
                    }),
                    &request,
                )
            } else {
                evaluate_mesh_authorization_full(
                    self.slice.mesh_policies.iter().chain(
                        self.relay_policy_superset.iter().filter(|policy| {
                            let source_applies = source_scope.map_or_else(
                                || matches!(policy.scope, PolicyScope::MeshWide),
                                |scope| scope.policy_applies(policy),
                            );
                            source_applies
                                && !policy_scope_applies_to_workload(
                                    policy,
                                    &self.slice.namespace,
                                    &self.slice.labels,
                                )
                        }),
                    ),
                    &request,
                )
            }
        } else if service_waypoint_l7_request {
            // ServiceWaypoint L7 (issue #7501): the matched route of the
            // bound Service's partition names the destination this request
            // reaches by default; its workloads' policies decide, with full L7
            // attributes and the tunnel's resolved source principal. Missing
            // destination evidence fails closed, never to waypoint-namespace
            // filtering.
            //
            // Scoped authorization is always active here: a route override to a
            // destination that needs authorization is refused unless an
            // authorized destination was stamped or a per-destination verdict
            // admits it (`reject_node_waypoint_authz_destination_override`).
            ctx.metadata.insert(
                NODE_WAYPOINT_SCOPED_AUTHZ_ACTIVE_METADATA.to_string(),
                "true".to_string(),
            );
            let matched_proxy = ctx.matched_proxy.clone();
            let destination_scope_match = matched_proxy
                .as_deref()
                .and_then(|proxy| self.destination_scope_match_for_proxy(proxy));
            match destination_scope_match {
                Some(destination_scope_match) => {
                    authorized_destination =
                        Some(destination_scope_match.authorized_destination.clone());
                    if own_is_weighted_split {
                        // Never used: `defer_route_branches` judges the legs.
                        MeshAuthzEvaluation {
                            custom: None,
                            custom_provider_conflict: false,
                            decision: MeshAuthzDecision::Allow,
                        }
                    } else {
                        evaluate_destination_policy_scopes(
                            &self.relay_policy_superset,
                            destination_scope_match.scopes,
                            self.waypoint_attachment(),
                            &request,
                        )
                    }
                }
                None if matched_proxy
                    .as_deref()
                    .is_some_and(|proxy| self.proxy_requires_destination_scope(proxy)) =>
                {
                    // The route's own destination cannot be resolved, but
                    // route dispatch may still select another candidate:
                    // record the own destination as refused and let each
                    // candidate's verdict decide.
                    if let Some(table) = route_branches.as_ref() {
                        let (mut record, pending) = self.route_branch_record(
                            table,
                            &mut request,
                            RouteBranchJudge::ServiceWaypoint,
                        );
                        if record.allowed != 0 || own_is_weighted_split {
                            if !own_is_weighted_split {
                                record.evaluated |= 1;
                                record.outcomes.push((
                                    0,
                                    NodeWaypointBranchOutcome::Deny {
                                        policy: "destination_scope_missing".to_string(),
                                        kind: NodeWaypointBranchDenyKind::DestinationScopeMissing,
                                    },
                                ));
                            }
                            self.install_route_branch_record(
                                ctx,
                                record,
                                pending,
                                &request,
                                source_for_log.as_deref(),
                            );
                            return PluginResult::Continue;
                        }
                    }
                    ctx.metadata.insert(
                        "mesh_authz.destination_scope_missing".to_string(),
                        "true".to_string(),
                    );
                    ctx.metadata.insert(
                        "mesh_authz.deny_policy".to_string(),
                        "destination_scope_missing".to_string(),
                    );
                    self.record_policy_deny(&ctx.metadata, source_for_log.as_deref());
                    return PluginResult::Reject {
                        status_code: 403,
                        body: r#"{"error":"Mesh authorization denied: missing destination policy scope"}"#
                            .into(),
                        headers: HashMap::new(),
                    };
                }
                // A destination that is no mesh workload (an external host a
                // carried route names): the waypoint-wide policies decide.
                None => evaluate_mesh_authorization_full(
                    self.relay_policy_superset
                        .iter()
                        .filter(|policy| self.waypoint_wide_policy(policy)),
                    &request,
                ),
            }
        } else if self.per_pod_policy_scoping {
            // The synthesized inbound relay's destination is a capture
            // destination (the NodeWaypoint relay guard admits only those), so
            // its own scoped policies count toward the missing-scope refusal.
            if ctx.matched_proxy.as_ref().is_some_and(|proxy| {
                proxy.id == crate::modes::mesh::MESH_INBOUND_HBONE_RELAY_PROXY_ID
            }) {
                scoped_policy_census |= self.has_scoped_capture_destination_policies;
            }
            if scoped_policy_census {
                ctx.metadata.insert(
                    NODE_WAYPOINT_SCOPED_AUTHZ_ACTIVE_METADATA.to_string(),
                    "true".to_string(),
                );
            }
            // For the exact synthesized inbound HBONE relay the capture
            // destination inventory is authoritative for any address it names
            // (see `node_waypoint_destination_scope_match`); every other proxy
            // keeps the ordinary service-derived index. The source-assertion
            // gate below is unchanged.
            let destination_scope_match = ctx
                .matched_proxy
                .as_ref()
                .and_then(|proxy| self.node_waypoint_destination_scope_match(proxy));
            let can_use_destination_scope = ctx.node_waypoint_policy_scope.is_some()
                || can_use_inbound_relay_destination_scope_without_source_scope(
                    ctx,
                    baggage_outcome,
                );
            if can_use_destination_scope
                && let Some(destination_scope_match) = destination_scope_match
            {
                authorized_destination = Some(destination_scope_match.authorized_destination);
                if own_is_weighted_split {
                    // Never used: `defer_route_branches` judges the legs.
                    MeshAuthzEvaluation {
                        custom: None,
                        custom_provider_conflict: false,
                        decision: MeshAuthzDecision::Allow,
                    }
                } else {
                    evaluate_destination_policy_scopes(
                        &self.slice.mesh_policies,
                        destination_scope_match.scopes,
                        self.waypoint_attachment(),
                        &request,
                    )
                }
            } else {
                scope_missing = ctx.node_waypoint_policy_scope.is_none();
                // Fail closed when scoped policies exist and this request's pod has
                // no current scope — matching the stream path (`on_stream_connect`).
                // The resolver derives a pod's scope from the SAME slice generation
                // that vouches its identity, and the accepting connection holds the
                // identity `Arc` (which the idle sweep's strong_count guard keeps
                // enrolled), so a missing scope here is NOT an enrollment race: it
                // means the workload's hash has left the live slice gate (the pod was
                // removed or re-keyed). A long-lived HTTP/2/HBONE connection from a
                // removed workload must therefore stop being served under scoped
                // authz rather than silently dropping to mesh-wide-only — the same
                // per-request gate the stream path enforces at accept. A mesh with
                // only mesh-wide policies stays fully evaluable and falls through.
                //
                // The exception above is the synthesized inbound HBONE relay with an
                // honored trusted source assertion: that destination-side request has
                // no captured source-pod scope, but authz can evaluate destination
                // policies against the asserted source workload. Source-side
                // HBONE-shaped traffic, untrusted relay baggage, and missing baggage
                // keep the existing removed-workload fail-closed behavior.
                if scope_missing && scoped_policy_census {
                    ctx.metadata
                        .insert("mesh_authz.scope_missing".to_string(), "true".to_string());
                    ctx.metadata.insert(
                        "mesh_authz.deny_policy".to_string(),
                        "scope_missing".to_string(),
                    );
                    self.record_policy_deny(&ctx.metadata, source_for_log.as_deref());
                    if !asserted_identity_rejected && !live_admission_reevaluation {
                        crate::modes::mesh::node_waypoint_observability::record_destination_policy_rejection(
                            crate::modes::mesh::node_waypoint_observability::NodeWaypointDestinationPolicyRejectReason::ScopeMissing,
                        );
                    }
                    return PluginResult::Reject {
                        status_code: 403,
                        body:
                            r#"{"error":"Mesh authorization denied: missing per-pod policy scope"}"#
                                .into(),
                        headers: HashMap::new(),
                    };
                }
                if scoped_policy_census
                    && ctx
                        .matched_proxy
                        .as_ref()
                        .is_some_and(|proxy| self.proxy_requires_destination_scope(proxy))
                {
                    // The route's own destination cannot be resolved, but
                    // route dispatch may still select another candidate:
                    // record the own destination as refused and let each
                    // candidate's verdict decide (issue #7383).
                    if let Some(table) = route_branches.as_ref() {
                        let (mut record, pending) = self.route_branch_record(
                            table,
                            &mut request,
                            RouteBranchJudge::NodeWaypoint(branch_source_scope.as_deref()),
                        );
                        // A weighted-split own destination is never reached,
                        // so its missing scope refuses nothing: the selected
                        // leg's own verdict decides.
                        if record.allowed != 0 || own_is_weighted_split {
                            if !own_is_weighted_split {
                                record.evaluated |= 1;
                                record.outcomes.push((
                                    0,
                                    NodeWaypointBranchOutcome::Deny {
                                        policy: "destination_scope_missing".to_string(),
                                        kind: NodeWaypointBranchDenyKind::DestinationScopeMissing,
                                    },
                                ));
                            }
                            self.install_route_branch_record(
                                ctx,
                                record,
                                pending,
                                &request,
                                source_for_log.as_deref(),
                            );
                            return PluginResult::Continue;
                        }
                    }
                    ctx.metadata.insert(
                        "mesh_authz.destination_scope_missing".to_string(),
                        "true".to_string(),
                    );
                    ctx.metadata.insert(
                        "mesh_authz.deny_policy".to_string(),
                        "destination_scope_missing".to_string(),
                    );
                    self.record_policy_deny(&ctx.metadata, source_for_log.as_deref());
                    if !asserted_identity_rejected && !live_admission_reevaluation {
                        crate::modes::mesh::node_waypoint_observability::record_destination_policy_rejection(
                            crate::modes::mesh::node_waypoint_observability::NodeWaypointDestinationPolicyRejectReason::DestinationScopeMissing,
                        );
                    }
                    return PluginResult::Reject {
                        status_code: 403,
                        body:
                            r#"{"error":"Mesh authorization denied: missing destination policy scope"}"#
                                .into(),
                        headers: HashMap::new(),
                    };
                }
                let scope = ctx.node_waypoint_policy_scope.as_deref();
                let policies = self
                    .slice
                    .mesh_policies
                    .iter()
                    .filter(|policy| Self::policy_applies_to_pod(policy, scope));
                evaluate_mesh_authorization_full(policies, &request)
            }
        } else {
            evaluate_mesh_authorization_full(self.slice.mesh_policies.iter(), &request)
        };
        // A carried route whose dispatch rules can reach another destination
        // (issue #7383): every candidate's own policy decides the requests
        // that reach it, CUSTOM delegations included, so nothing here refuses
        // for the route's own destination while another candidate's
        // DENY/ALLOW tiers allow the request. Each candidate's CUSTOM check
        // runs only once route dispatch selects it.
        let branch_deferral = match route_branches.as_ref() {
            Some(table) => self.defer_route_branches(
                ctx,
                table,
                &evaluation,
                &mut request,
                if service_waypoint_l7_request {
                    RouteBranchJudge::ServiceWaypoint
                } else {
                    RouteBranchJudge::NodeWaypoint(branch_source_scope.as_deref())
                },
                source_for_log.as_deref(),
            ),
            None => None,
        };
        let result = if let Some(own_stampable) = branch_deferral {
            branch_own_deferred = !own_stampable;
            PluginResult::Continue
        } else {
            // Istio evaluates CUSTOM BEFORE DENY and ALLOW, so a matched delegation
            // runs here — ahead of anything `evaluation.decision` would have
            // granted. An ALLOW verdict from the provider does NOT end the
            // evaluation: the DENY/ALLOW tiers still apply below, so a DENY policy
            // can still refuse a request the provider was willing to admit.
            //
            // Two DIFFERENT applicable providers is a refusal, not a precedence
            // question: Istio permits at most one extension provider per workload,
            // so picking one by iteration order would let policy ordering choose
            // which operator's authorizer enforces. The refusal carries a stable,
            // bounded reason and is counted once.
            if evaluation.custom_provider_conflict {
                // Not on a live-tunnel re-evaluation: the mesh ext_authz counters
                // describe checks a REQUEST provoked, and a sweep provokes none.
                if !live_admission_reevaluation {
                    crate::plugins::mesh::ext_authz::record(
                        crate::plugins::mesh::ext_authz::MeshExtAuthzReason::ProviderConflict,
                        false,
                    );
                }
                ctx.metadata.insert(
                    "mesh_authz.ext_authz_outcome".to_string(),
                    crate::plugins::mesh::ext_authz::MeshExtAuthzReason::ProviderConflict
                        .as_str()
                        .to_string(),
                );
                ctx.metadata.insert(
                    "mesh_authz.deny_policy".to_string(),
                    crate::modes::mesh::policy::MESH_AUTHZ_CUSTOM_PROVIDER_CONFLICT.to_string(),
                );
                self.record_policy_deny(&ctx.metadata, source_for_log.as_deref());
                if self.per_pod_policy_scoping
                    && !asserted_identity_rejected
                    && !live_admission_reevaluation
                {
                    crate::modes::mesh::node_waypoint_observability::record_destination_policy_rejection(
                        crate::modes::mesh::node_waypoint_observability::NodeWaypointDestinationPolicyRejectReason::AuthzDeny,
                    );
                }
                return PluginResult::Reject {
                    status_code: 403,
                    body: r#"{"error":"Mesh authorization denied"}"#.into(),
                    headers: HashMap::new(),
                };
            }
            let decision = match evaluation.custom {
                None => evaluation.decision,
                // A relayed tunnel carries no request a provider could judge:
                // asking it about the CONNECT would authorize the tunnel, not the
                // requests written into it. Refuse, as the stream path does for a
                // matched delegation. This makes no external call, so a live-tunnel
                // re-evaluation applies it too.
                Some(delegation) if connect_relay => {
                    let reason = crate::plugins::mesh::ext_authz::MeshExtAuthzReason::Unexecutable;
                    if !live_admission_reevaluation {
                        crate::plugins::mesh::ext_authz::record(reason, false);
                    }
                    ctx.metadata.insert(
                        "mesh_authz.ext_authz_outcome".to_string(),
                        reason.as_str().to_string(),
                    );
                    ctx.metadata.insert(
                        "mesh_authz.deny_policy".to_string(),
                        format!("custom:{}", delegation.policy),
                    );
                    self.record_policy_deny(&ctx.metadata, source_for_log.as_deref());
                    if self.per_pod_policy_scoping
                        && !asserted_identity_rejected
                        && !live_admission_reevaluation
                    {
                        crate::modes::mesh::node_waypoint_observability::record_destination_policy_rejection(
                            crate::modes::mesh::node_waypoint_observability::NodeWaypointDestinationPolicyRejectReason::AuthzDeny,
                        );
                    }
                    return PluginResult::Reject {
                        status_code: 403,
                        body: r#"{"error":"Mesh authorization denied"}"#.into(),
                        headers: HashMap::new(),
                    };
                }
                // Live-tunnel re-evaluation keeps the provider's admission-time
                // verdict (see `MESH_AUTHZ_REEVALUATION_METADATA_KEY`).
                Some(_)
                    if ctx
                        .metadata
                        .contains_key(MESH_AUTHZ_REEVALUATION_METADATA_KEY) =>
                {
                    evaluation.decision
                }
                Some(delegation) => {
                    match self
                        .run_custom_delegation(
                            ctx,
                            &delegation,
                            request.host.clone(),
                            request.source_principal.as_ref(),
                            request.request_principal.as_deref(),
                        )
                        .await
                    {
                        None => evaluation.decision,
                        Some(reject) => {
                            ctx.metadata.insert(
                                "mesh_authz.deny_policy".to_string(),
                                format!("custom:{}", delegation.policy),
                            );
                            self.record_policy_deny(&ctx.metadata, source_for_log.as_deref());
                            if self.per_pod_policy_scoping
                                && !asserted_identity_rejected
                                && !live_admission_reevaluation
                            {
                                crate::modes::mesh::node_waypoint_observability::record_destination_policy_rejection(
                                    crate::modes::mesh::node_waypoint_observability::NodeWaypointDestinationPolicyRejectReason::AuthzDeny,
                                );
                            }
                            return reject;
                        }
                    }
                }
            };
            self.decision_to_result(decision, &mut ctx.metadata)
        };
        // Remaining scope-missing cases reach here only when no scoped policies
        // are configured (the mesh is fully evaluable mesh-wide), so surface the
        // fall-through for operator visibility. The fail-closed removed-workload
        // case returns above. Only emitted when per_pod_policy_scoping is on.
        if scope_missing {
            ctx.metadata
                .insert("mesh_authz.scope_missing".to_string(), "true".to_string());
        }
        // NodeWaypoint stamps destinations when scoped policy filtering is
        // active. ServiceWaypoint byte-stream and UDP relays must stamp as well:
        // their exact backend supplied the destination scopes above even though
        // per-pod scoping is disabled for that topology. In both cases, route
        // dispatch must remain bound to the destination whose policies were
        // authorized.
        if (scoped_policy_census || self.service_waypoint_destination_scope_required)
            && matches!(result, PluginResult::Continue)
            && !branch_own_deferred
            && let Some(destination) = authorized_destination
        {
            match destination {
                NodeWaypointAuthorizedDestination::Upstream(upstream_id) => {
                    ctx.metadata.insert(
                        NODE_WAYPOINT_AUTHORIZED_UPSTREAM_ID_METADATA.to_string(),
                        upstream_id,
                    );
                }
                NodeWaypointAuthorizedDestination::Backend { key, aliases } => {
                    ctx.metadata.insert(
                        NODE_WAYPOINT_AUTHORIZED_BACKEND_METADATA.to_string(),
                        key.metadata_value(),
                    );
                    if !aliases.is_empty() {
                        ctx.metadata.insert(
                            NODE_WAYPOINT_AUTHORIZED_BACKEND_ALIASES_METADATA.to_string(),
                            aliases
                                .iter()
                                .map(DestinationBackendKey::metadata_value)
                                .collect::<Vec<_>>()
                                .join(","),
                        );
                    }
                }
            }
        }
        if matches!(
            result,
            PluginResult::Reject { .. } | PluginResult::RejectBinary { .. }
        ) {
            if unauthenticated_hbone_baggage {
                ctx.metadata.insert(
                    "mesh_authz.deny_policy".to_string(),
                    "unauthenticated_baggage".to_string(),
                );
            } else if trust_domain_mismatch {
                ctx.metadata.insert(
                    "mesh_authz.deny_policy".to_string(),
                    "trust_domain_mismatch".to_string(),
                );
            } else if untrusted_assertor {
                ctx.metadata.insert(
                    "mesh_authz.deny_policy".to_string(),
                    "untrusted_assertor".to_string(),
                );
            } else if assertion_out_of_scope {
                ctx.metadata.insert(
                    "mesh_authz.deny_policy".to_string(),
                    "assertion_out_of_scope".to_string(),
                );
            } else if self.per_pod_policy_scoping && !live_admission_reevaluation {
                // Identity accept/reject already recorded above; AuthorizationPolicy
                // denies are a distinct ADR signal.
                crate::modes::mesh::node_waypoint_observability::record_destination_policy_rejection(
                    crate::modes::mesh::node_waypoint_observability::NodeWaypointDestinationPolicyRejectReason::AuthzDeny,
                );
            }
            // `source_for_log` was captured from the resolved authz
            // principal above (post-baggage-rewrite), so HBONE flows from
            // trusted assertors record the workload identity that authz
            // evaluated, not the ztunnel/waypoint peer cert. The
            // synthesised-deny branches (untrusted_assertor /
            // assertion_out_of_scope / trust_domain_mismatch /
            // unauthenticated_baggage) carry the peer cert identity or `None`,
            // matching the authz request.
            self.record_policy_deny(&ctx.metadata, source_for_log.as_deref());
        }
        result
    }

    fn is_authorize_plugin(&self) -> bool {
        true
    }

    /// A provider that declares `includeRequestBodyInCheck` needs the buffered
    /// request body available AT the `authorize` phase — that is where the
    /// CUSTOM check runs. Without this the body would be `None` and the check
    /// would fail closed on every request instead of being decided.
    fn requires_request_body_before_authorize(&self) -> bool {
        self.ext_authz
            .as_ref()
            .is_some_and(|executor| executor.requires_request_body())
    }

    fn requires_request_body_buffering(&self) -> bool {
        self.requires_request_body_before_authorize()
    }

    fn needs_request_body_bytes(&self) -> bool {
        self.requires_request_body_before_authorize()
    }

    /// The check forwards the RAW body bytes and never reads the UTF-8
    /// `metadata["request_body"]` view, so retaining one would mint a second
    /// full copy of an attacker-supplied body — up to `maxRequestBytes` per
    /// in-flight request — and publish it into the shared plugin-metadata map
    /// for no consumer. A later phase that genuinely needs the text view still
    /// gets it: `request_body_requirements_before_before_proxy` re-stores the
    /// metadata for an already-buffered body from its own `needs_text`.
    fn needs_request_body_text(&self) -> bool {
        false
    }

    /// A body-inspecting CUSTOM provider must not make EVERY request on the
    /// workload buffer its body and inherit the shared `maxRequestBytes`
    /// ceiling — the ceiling is enforced as a `413` before the check runs, so a
    /// blanket declaration would shrink the accepted body size of requests no
    /// CUSTOM rule can reach.
    ///
    /// The predicate is precise on the attributes this point can read (method,
    /// path, host) and deliberately permissive on everything else, so it has no
    /// false negatives for a rule that will later match — see
    /// [`crate::modes::mesh::policy::mesh_rule_request_scope_may_apply`].
    fn should_buffer_request_body(&self, ctx: &RequestContext) -> bool {
        // A request `authorize` will not judge cannot reach a CUSTOM check
        // (issue #4158), so the outbound capture leg must not buffer its body
        // or inherit the shared `maxRequestBytes` ceiling — which the proxy
        // enforces as a `413` BEFORE `authorize` runs and would otherwise cap
        // egress request bodies for a check that never executes.
        if mesh_authz_skips_outbound_capture_leg(self.per_pod_policy_scoping, ctx.mesh_direction) {
            return false;
        }
        if self.body_inspecting_custom_rules.is_empty()
            && self.capture_body_inspecting_custom_policies.is_empty()
        {
            return false;
        }
        let host = ctx
            .raw_header_get("host")
            .or_else(|| ctx.raw_header_get(":authority"))
            .map(str::to_string)
            .or_else(|| ctx.headers.get("host").cloned());
        // The predicate must have no false negatives for a rule that will
        // later match, so an unjudgeable target falls back to the raw bytes
        // rather than skipping the scan. Such a target never reaches a
        // provider anyway: `authorize` denies it before any check is
        // dispatched.
        let canonical = mesh_authz_authorization_path(&ctx.path);
        let path: &str = match &canonical {
            Ok(canonical) => canonical,
            Err(_) => ctx.path.as_str(),
        };
        // `authorize` also judges a CUSTOM rule on the parameter-stripped
        // spelling of an opted-in `;` path (issue #5948), so the scan must too.
        // Considering it whenever the path carries a `;` can only add buffering,
        // never skip it.
        let stripped = crate::policy_path::strip_path_parameters(path);
        let stripped_spelling = (stripped != path).then_some(&*stripped);
        let spellings = std::iter::once(path).chain(stripped_spelling);
        let rule_may_apply = |rule: &crate::modes::mesh::config::MeshRule| {
            spellings.clone().any(|spelling| {
                crate::modes::mesh::policy::mesh_rule_request_scope_may_apply(
                    rule,
                    &ctx.method,
                    spelling,
                    host.as_deref(),
                )
            })
        };
        self.body_inspecting_custom_rules
            .iter()
            .any(&rule_may_apply)
            || self.capture_custom_rules_may_apply_to_request(ctx, &rule_may_apply)
    }

    /// Bound the buffer at the largest `maxRequestBytes` any provider declared,
    /// so a body-inspecting policy cannot make the gateway retain more than the
    /// operator asked a provider to see.
    ///
    /// This ceiling is what the proxy converts into a `413` at the
    /// pre-`authorize` buffering step, BEFORE any check is dispatched. It is a
    /// SHARED prebuffer bound, not the authorization contract: one buffer
    /// serves whichever provider the matched CUSTOM rule selects, which is not
    /// known here, so it is the MAXIMUM across providers and a body over the
    /// SELECTED provider's own cap can still reach the check. The executor
    /// re-enforces that per-provider cap as an unconditional `413` before any
    /// provider I/O, so a higher-cap provider can never raise the ceiling a
    /// lower-cap one enforces and `failOpen` never applies to an oversize body
    /// — Envoy's behavior with partial messages disabled. `allowPartialMessage`
    /// is refused at admission, so there is no truncated-prefix mode to
    /// reconcile with it.
    fn request_body_buffer_limit(&self) -> Option<usize> {
        self.ext_authz
            .as_ref()
            .and_then(|executor| executor.max_request_body_bytes())
    }

    fn warmup_hostnames(&self) -> Vec<String> {
        self.ext_authz
            .as_ref()
            .map(|executor| executor.warmup_hostnames())
            .unwrap_or_default()
    }

    /// A provider declaring `headersToUpstreamOnAllow` makes this instance a
    /// backend-request header mutator (issue #6008 declares authorize-phase
    /// and `before_proxy` changes alike). Without such a provider the instance
    /// never touches request headers.
    fn modifies_request_headers(&self) -> bool {
        !self.ext_authz_upstream_allow_headers.is_empty()
    }

    /// The provider-owned `headersToUpstreamOnAllow` names in EVERY `_` / `-`
    /// spelling `before_proxy` removes — the only request headers this
    /// instance can ever change. `None` (conservatively "any header") when
    /// that spelling set is too large to enumerate.
    fn modified_request_header_names(&self) -> Option<Vec<String>> {
        self.ext_authz_declared_modified_headers.clone()
    }

    /// Apply an allowed CUSTOM check's `headersToUpstreamOnAllow` result.
    ///
    /// Runs at this plugin's own priority in the ordinary `before_proxy`
    /// chain, which every HTTP-family dispatcher (H1/H2, the H3 bridge, gRPC,
    /// and the WebSocket handshake) builds its backend request from — so the
    /// ordering is the same on every ingress path: after authentication and
    /// authorization, BEFORE `mesh_route_dispatch` (2995) and every request
    /// transformer (3000), which can therefore still observe or override a
    /// provider-asserted header exactly as they would a client one.
    ///
    /// Every provider-owned name is removed first — case-insensitively and
    /// with `_` folded to `-`, the way CGI-style backends read it — so a
    /// client-forged `x-auth-request-user` (or `X_Auth_Request_User`) can
    /// never reach the backend beside, or instead of, the provider's value.
    async fn before_proxy(
        &self,
        ctx: &mut RequestContext,
        headers: &mut HashMap<String, String>,
    ) -> PluginResult {
        if self.ext_authz_upstream_allow_headers.is_empty() {
            return PluginResult::Continue;
        }
        // A carried route with per-destination verdicts (issue #7383) runs
        // its CUSTOM check only once route dispatch has selected the
        // destination. Strip the client's copies of every pending candidate
        // provider's owned names here, in every spelling, so a forged value
        // reaches neither a header-keyed policy plugin nor any backend; the
        // reached destination's provider installs its own values later.
        if let Some(executor) = self.ext_authz.as_ref()
            && let Some(custom) = ctx
                .node_waypoint_route_branch_authz
                .as_ref()
                .and_then(|record| record.custom.as_deref())
            && custom.instance_id == self.instance_id
            && custom.executed_for.is_none()
        {
            let owned = |name: &str| {
                custom.pending.iter().any(|(_, delegation)| {
                    executor
                        .upstream_allow_header_names(&delegation.provider)
                        .iter()
                        .any(|owned| {
                            crate::proxy::headers::field_names_equivalent_for_backends(
                                name,
                                owned.as_str(),
                            )
                        })
                })
            };
            let stripped: Vec<String> = headers
                .keys()
                .filter(|name| owned(name.as_str()))
                .cloned()
                .collect();
            if !stripped.is_empty() {
                let entries: Vec<(String, String)> = stripped
                    .into_iter()
                    .filter_map(|name| headers.remove_entry(&name))
                    .collect();
                if let Some(custom) = ctx
                    .node_waypoint_route_branch_authz
                    .as_mut()
                    .and_then(|record| record.custom.as_deref_mut())
                {
                    custom.stripped_client_headers.extend(entries);
                }
            }
        }
        if let Some(staged) = ctx.plugin_state_opt_mut().and_then(|state| {
            state
                .mesh_ext_authz_upstream_headers
                .remove(&self.instance_id)
        }) {
            apply_staged_ext_authz_upstream_headers(ctx, headers, staged);
        }
        PluginResult::Continue
    }

    /// Apply an allowed CUSTOM check's `headersToDownstreamOnAllow` result to
    /// the backend response (a session-refresh `Set-Cookie` is the canonical
    /// use). Not applied to a gateway-generated rejection: the provider's
    /// allow did not produce that response.
    async fn after_proxy(
        &self,
        ctx: &mut RequestContext,
        _response_status: u16,
        response_headers: &mut HashMap<String, String>,
    ) -> PluginResult {
        if !self.ext_authz_mutates_downstream {
            return PluginResult::Continue;
        }
        if let Some(staged) = ctx.plugin_state_opt_mut().and_then(|state| {
            state
                .mesh_ext_authz_downstream_headers
                .remove(&self.instance_id)
        }) {
            apply_ext_authz_downstream_allow_headers(response_headers, &staged);
        }
        PluginResult::Continue
    }

    /// H1 Upgrade and H2/H3 Extended CONNECT bypass `after_proxy`; apply the
    /// same `headersToDownstreamOnAllow` result to the successful handshake.
    fn apply_websocket_handshake_response_headers(
        &self,
        ctx: &RequestContext,
        _response_status: u16,
        response_headers: &mut HashMap<String, String>,
    ) {
        if !self.ext_authz_mutates_downstream {
            return;
        }
        // Read-only (`&RequestContext`), but only THIS instance's entry, so
        // each provider's cookie is applied exactly once per handshake.
        if let Some(staged) = ctx.plugin_state().and_then(|state| {
            state
                .mesh_ext_authz_downstream_headers
                .get(&self.instance_id)
        }) {
            apply_ext_authz_downstream_allow_headers(response_headers, staged);
        }
    }

    async fn on_stream_connect(&self, ctx: &mut StreamConnectionContext) -> PluginResult {
        // Same inbound-only contract as the HTTP path (issue #4158), applied
        // with the same shared predicate so the two legs cannot drift. Today no
        // stream listener that runs this chain stamps `Outbound` — captured
        // raw-TCP egress is relayed over HBONE outside the plugin chain and
        // captured UDP egress goes through the mesh UDP capture path, both of
        // which invoke only the builtin `workload_metrics` and
        // `prometheus_metrics` observers — so this is a fail-safe gate
        // rather than a live behavior change on the L4 leg. It is here because
        // the HTTP defect existed exactly because a global plugin ran on a leg
        // nobody had gated, and a future outbound stream listener that stamps
        // direction must not reintroduce the implicit-deny floor on egress.
        // Placed before the metadata clone below, so the gated leg allocates
        // nothing.
        if mesh_authz_skips_outbound_capture_leg(self.per_pod_policy_scoping, ctx.mesh_direction) {
            return PluginResult::Continue;
        }
        // The NodeWaypoint transparent capture relay carries direct plaintext
        // to its destination pod and stamps that DESTINATION's scope; a
        // refused RequestAuthentication selecting it refuses the connection
        // just as it refuses an HBONE relay (issue #6670). Other per-pod stream
        // paths stamp a SOURCE scope and are not judged here.
        if self.per_pod_policy_scoping
            && !self.refused_request_auth_scopes.is_empty()
            && ctx.mesh_direction == Some(crate::modes::mesh::MeshTrafficDirection::Inbound)
            && ctx
                .proxy_id
                .starts_with(crate::modes::mesh::MESH_INBOUND_TCP_RELAY_PROXY_ID_PREFIX)
        {
            let refused = ctx
                .node_waypoint_policy_scope
                .as_deref()
                .is_none_or(|destination| {
                    self.refused_request_auth_applies_to(std::slice::from_ref(destination))
                });
            if refused {
                let mut metadata = ctx.metadata.take().unwrap_or_default();
                metadata.insert(
                    "mesh_authz.deny_policy".to_string(),
                    "request_authentication_refused".to_string(),
                );
                ctx.metadata = Some(metadata);
                return refused_request_auth_reject();
            }
        }
        let mut metadata = ctx.metadata.clone().unwrap_or_default();
        let source_principal = metadata
            .get("peer_spiffe_id")
            .and_then(|value| SpiffeId::new(value).ok())
            .or_else(|| {
                ctx.authenticated_identity
                    .as_deref()
                    .and_then(|value| SpiffeId::new(value).ok())
            });
        let source_for_log = source_principal.as_ref().map(|id| id.as_str().to_string());
        // Istio `when:` attributes for stream (TCP/UDP) connections. No HTTP
        // headers or JWT here, but source identity, destination port,
        // connection SNI, and source/remote IP are all available.
        //
        // Istio source IP matchers. `source.ip` is the immediate downstream
        // socket peer captured at accept() before any PROXY-protocol rewriting
        // (`direct_client_ip`); `remote.ip` is the resolved client IP after
        // inbound PROXY protocol is applied (`client_ip`). When PROXY protocol
        // is not enabled these two are the same socket-peer value, matching
        // Envoy's un-fronted raw-TCP behavior. This mirrors the HTTP-path split
        // at `on_request_received` where `direct_client_ip` and `client_ip` are
        // similarly separated via XFF / real-IP resolution.
        let source_ip = parse_client_ip(&ctx.direct_client_ip);
        let remote_ip = parse_client_ip(&ctx.client_ip);
        let destination_ip =
            mesh_authz_destination_ip(None, ctx.connection_destination_ip.or(ctx.destination_ip));
        // Transparent stream listeners bind a fixed interception port while the
        // trusted PROXY / SO_ORIGINAL_DST / capture tuple carries the actual
        // destination. Both operation `ports` and `when: destination.port` must
        // judge that original port or a port-scoped DENY can fail open.
        let destination_port = mesh_stream_authz_destination_port(
            ctx.connection_destination_port,
            ctx.destination_port,
            ctx.listen_port,
        );
        let attributes = self.build_stream_condition_attributes(
            ctx,
            source_principal.as_ref(),
            source_ip,
            remote_ip,
            destination_ip,
        );
        let request = MeshAuthzRequest {
            source_principal,
            port: Some(destination_port),
            attributes,
            source_ip,
            remote_ip,
            // Trusted original destination or connection-local transport fact;
            // `None` where the path has no such evidence, which the evaluator
            // treats as unsourceable (fail closed) rather than absent.
            destination_ip,
            // Raw TCP, TLS passthrough, UDP, DTLS, and mesh CONNECT byte /
            // datagram relays all arrive here. Istio's non-HTTP-port semantics
            // for HTTP-only `when:` keys apply.
            protocol: MeshAuthzProtocol::L4,
            ..MeshAuthzRequest::default()
        };
        let decision = if self.per_pod_policy_scoping {
            let scope = ctx.node_waypoint_policy_scope.as_deref();
            if scope.is_none() {
                metadata.insert("mesh_authz.scope_missing".to_string(), "true".to_string());
                // Fail closed ONLY when namespace/selector-scoped policies exist:
                // without the per-pod scope we cannot prove they don't apply, so
                // rejecting is the safe default. A mesh with only mesh-wide
                // policies is fully evaluable, so fall through to mesh-wide-only
                // evaluation (matching the HTTP path) instead of rejecting all
                // stream traffic. `Reject` is the variant the stream accept loops
                // honor; `RejectBinary` would be silently dropped by them.
                //
                // A stream without a scope is a SOURCE-attributed one (the
                // transparent capture relay always stamps its destination
                // scope), so the ordinary census applies: capture-inventory
                // policies select capture destinations and are evaluated against
                // the destination scope the capture relay stamps. The exception
                // is a NodeWaypoint UDP/DTLS listener session: it is judged by
                // its destination workloads, whose policies the capture
                // inventory carries, and an unattributed sender has no proven
                // principal for those policies to judge, so the capture
                // inventory counts too.
                let unattributed_source_refused = self.has_scoped_policies
                    || (self.has_scoped_capture_destination_policies
                        && crate::modes::mesh::is_node_waypoint_udp_listener_id(&ctx.proxy_id));
                if unattributed_source_refused {
                    metadata.insert(
                        "mesh_authz.deny_policy".to_string(),
                        "scope_missing".to_string(),
                    );
                    crate::modes::mesh::node_waypoint_observability::record_destination_policy_rejection(
                        crate::modes::mesh::node_waypoint_observability::NodeWaypointDestinationPolicyRejectReason::ScopeMissing,
                    );
                    self.record_policy_deny(&metadata, source_for_log.as_deref());
                    ctx.metadata = (!metadata.is_empty()).then_some(metadata);
                    return PluginResult::Reject {
                        status_code: 403,
                        body: r#"{"error":"stream denied: missing per-pod policy scope"}"#.into(),
                        headers: HashMap::new(),
                    };
                }
            }
            if crate::modes::mesh::is_node_waypoint_udp_listener_id(&ctx.proxy_id) {
                // NodeWaypoint UDP/DTLS: the stamped scope is the SOURCE pod's
                // (it attributes the session and supplies its principal), but
                // Istio namespace and `selector` scoping name the workloads a
                // policy PROTECTS. Judge the session against the policies of
                // the Service workloads this listener relays to, exactly as the
                // TCP capture relay and the HTTP path judge their destination.
                // A destination that cannot be resolved while any scoped policy
                // is loaded is refused rather than judged mesh-wide only.
                match self
                    .node_waypoint_udp_destination_scopes
                    .get(ctx.proxy_id.as_str())
                    .filter(|scopes| !scopes.is_empty())
                {
                    Some(scopes) => {
                        stream_decision_from_evaluation(evaluate_destination_policy_scopes(
                            &self.slice.mesh_policies,
                            scopes,
                            self.waypoint_attachment(),
                            &request,
                        ))
                    }
                    None if self.has_scoped_policies
                        || self.has_scoped_capture_destination_policies =>
                    {
                        metadata.insert(
                            "mesh_authz.destination_scope_missing".to_string(),
                            "true".to_string(),
                        );
                        metadata.insert(
                            "mesh_authz.deny_policy".to_string(),
                            "destination_scope_missing".to_string(),
                        );
                        crate::modes::mesh::node_waypoint_observability::record_destination_policy_rejection(
                            crate::modes::mesh::node_waypoint_observability::NodeWaypointDestinationPolicyRejectReason::DestinationScopeMissing,
                        );
                        self.record_policy_deny(&metadata, source_for_log.as_deref());
                        ctx.metadata = (!metadata.is_empty()).then_some(metadata);
                        return PluginResult::Reject {
                            status_code: 403,
                            body: r#"{"error":"stream denied: missing destination policy scope"}"#
                                .into(),
                            headers: HashMap::new(),
                        };
                    }
                    None => evaluate_mesh_authorization_policies(
                        self.slice
                            .mesh_policies
                            .iter()
                            .filter(|policy| Self::policy_applies_to_pod(policy, None)),
                        &request,
                    ),
                }
            } else {
                let policies = self
                    .slice
                    .mesh_policies
                    .iter()
                    .filter(|policy| Self::policy_applies_to_pod(policy, scope));
                // The stream (L4) path deliberately keeps the DENYING wrapper: a
                // TCP/TLS/UDP session carries no HTTP request, so a matched CUSTOM
                // delegation cannot be checked and must close the connection rather
                // than fall through to the ALLOW/DENY tiers.
                evaluate_mesh_authorization_policies(policies, &request)
            }
        } else {
            evaluate_mesh_authorization_policies(self.slice.mesh_policies.iter(), &request)
        };
        // An L4 CUSTOM refusal is a matched delegation, so it participates in
        // the same fixed-cardinality counters as an executed check — exactly
        // once, and never labelled by provider, policy, or connection input.
        // The wrapper stamps a stable reason name, so the class is recoverable
        // without introducing a second decision surface.
        if let MeshAuthzDecision::Deny { policy } = &decision {
            if policy == crate::modes::mesh::policy::MESH_AUTHZ_CUSTOM_PROVIDER_CONFLICT {
                crate::plugins::mesh::ext_authz::record(
                    crate::plugins::mesh::ext_authz::MeshExtAuthzReason::ProviderConflict,
                    false,
                );
            } else if policy.starts_with("custom:") {
                crate::plugins::mesh::ext_authz::record(
                    crate::plugins::mesh::ext_authz::MeshExtAuthzReason::Unexecutable,
                    false,
                );
            }
        }
        let result = self.decision_to_result(decision, &mut metadata);
        if matches!(
            result,
            PluginResult::Reject { .. } | PluginResult::RejectBinary { .. }
        ) {
            if self.per_pod_policy_scoping {
                crate::modes::mesh::node_waypoint_observability::record_destination_policy_rejection(
                    crate::modes::mesh::node_waypoint_observability::NodeWaypointDestinationPolicyRejectReason::AuthzDeny,
                );
            }
            self.record_policy_deny(&metadata, source_for_log.as_deref());
        }
        ctx.metadata = (!metadata.is_empty()).then_some(metadata);
        result
    }
}

impl MeshAuthz {
    /// Whether a capture-ONLY body-inspecting CUSTOM rule could be checked for
    /// this request. A policy contributes only when a scope `authorize` could
    /// judge this request under selects it: the destination scope for the
    /// matched proxy (the capture-destination scope on the synthesized inbound
    /// relay, the ordinary index otherwise) or the request's source pod scope;
    /// with neither, only a mesh-wide policy can apply. This is the same
    /// applicability `authorize` uses, taken as a superset (either scope), so
    /// it never skips a buffer a selected policy needs, while a foreign
    /// destination's provider can no longer buffer or `413` a request to a
    /// workload it does not select.
    fn capture_custom_rules_may_apply_to_request(
        &self,
        ctx: &RequestContext,
        rule_may_apply: &dyn Fn(&crate::modes::mesh::config::MeshRule) -> bool,
    ) -> bool {
        if self.capture_body_inspecting_custom_policies.is_empty() {
            return false;
        }
        let destination = ctx
            .matched_proxy
            .as_ref()
            .and_then(|proxy| self.node_waypoint_destination_scope_match(proxy));
        let source = ctx.node_waypoint_policy_scope.as_deref();
        let waypoint = self.waypoint_attachment();
        self.capture_body_inspecting_custom_policies
            .iter()
            .any(|policy| {
                let selected = destination.as_ref().is_some_and(|matched| {
                    matched
                        .scopes
                        .iter()
                        .any(|scope| scope.policy_applies_for_destination(policy, waypoint))
                }) || Self::policy_applies_to_pod(policy, source);
                selected && policy.rules.iter().any(rule_may_apply)
            })
    }

    fn ambient_udp_source_scope(
        &self,
        ctx: &RequestContext,
        source_principal: Option<&SpiffeId>,
    ) -> Result<Option<&crate::modes::mesh::runtime::PolicyScopeCache>, &'static str> {
        let identity =
            hbone_baggage_identity(ctx, ctx.headers.get(BAGGAGE_HEADER).map(String::as_str));
        let Some(pod_uid) = identity.source_pod_uid else {
            return Err("missing_or_invalid_pod_uid");
        };
        let Some(scope) = self.ambient_udp_source_scopes.get(&pod_uid) else {
            return Err("pod_not_in_slice");
        };
        if source_principal != Some(&scope.spiffe_id) {
            // The pod UID is in the slice but the asserted principal does not
            // byte-match the CP's Workload.spiffe_id — the cross-component
            // derivation divergence described on `warn_udp_principal_pod_mismatch`.
            // Surface it (rate-limited) so operators see why per-pod scoping is
            // not applying; the fail-closed mesh-wide fallback is unchanged.
            self.warn_udp_principal_pod_mismatch(
                source_principal.map(SpiffeId::as_str),
                scope.spiffe_id.as_str(),
            );
            return Err("principal_pod_mismatch");
        }
        Ok(Some(scope))
    }

    /// Resolve the SPIFFE identity used for authz, applying the HBONE baggage
    /// trust-assertor and trust-domain checks.
    ///
    /// Returns `(principal, BaggageOutcome)`. The outcome describes the
    /// disposition of any incoming HBONE `baggage: source.principal` so that
    /// the caller can stamp diagnostic metadata:
    ///
    /// - `Honored` — baggage parsed, the peer is a trusted assertor, and the
    ///   baggage identity's trust domain is the peer cert's or equivalent to
    ///   it. The returned principal is the baggage identity.
    /// - `UntrustedAssertor` — the peer is not on
    ///   [`MeshAuthz::trusted_hbone_assertors`]. Baggage is dropped; the
    ///   returned principal is the peer cert identity.
    /// - `TrustDomainMismatch` — the peer is trusted but the baggage
    ///   identity's trust domain is not the peer cert's, and the two are not
    ///   both in [`MeshAuthz::equivalent_trust_domains`]. Baggage is dropped; the
    ///   returned principal is the peer cert identity (typically the
    ///   ztunnel's own SPIFFE id).
    /// - `AssertionOutOfScope` — the peer is on the allow-list and the trust
    ///   domain matched, but no matched entry's [`AssertionGrant`] authorizes
    ///   THIS identity (issue #4274 — e.g. `ns/attacker/sa/waypoint` asserting
    ///   `ns/prod/sa/payments`). Baggage is dropped; the returned principal is
    ///   the peer cert identity.
    /// - `NoBaggageOrNonHbone` — non-HBONE request, no baggage, or no
    ///   authenticated peer to begin with. No diagnostic stamped.
    fn resolve_source_principal(&self, ctx: &RequestContext) -> (Option<SpiffeId>, BaggageOutcome) {
        if !is_authenticated_hbone_request(ctx) {
            return (
                ctx.peer_spiffe_id.clone(),
                BaggageOutcome::NoBaggageOrNonHbone,
            );
        }
        let Some(peer) = ctx.peer_spiffe_id.as_ref() else {
            return (None, BaggageOutcome::NoBaggageOrNonHbone);
        };
        // An inner request of an L7-terminated ServiceWaypoint tunnel (issue
        // #7501) is judged on the OUTER CONNECT's assertion only: its own
        // `baggage` header is application data and never an HBONE identity
        // assertion (`request_hbone_assertion`).
        let baggage_principal = request_hbone_assertion(ctx).source_principal;
        // No asserted identity means there is nothing to authorize and nothing
        // observable for operators to triage — the assertor relation is not
        // consulted at all, so ordinary non-assertor HBONE flows stay quiet.
        let Some(baggage) = baggage_principal else {
            return (Some(peer.clone()), BaggageOutcome::NoBaggageOrNonHbone);
        };
        // Single shared relation, evaluated once; the trust-domain gate is
        // interleaved in the historical order so `untrusted_assertor` still
        // wins over `trust_domain_mismatch` for a peer that is on neither.
        let honor = hbone_baggage_honor(
            &self.trusted_hbone_assertors,
            &self.equivalent_trust_domains,
            peer,
            &baggage,
        );
        match honor {
            HboneBaggageHonor::UntrustedAssertor => {
                (Some(peer.clone()), BaggageOutcome::UntrustedAssertor)
            }
            HboneBaggageHonor::TrustDomainMismatch => {
                (Some(peer.clone()), BaggageOutcome::TrustDomainMismatch)
            }
            HboneBaggageHonor::AssertionOutOfScope => {
                (Some(peer.clone()), BaggageOutcome::AssertionOutOfScope)
            }
            HboneBaggageHonor::Honored => (Some(baggage), BaggageOutcome::Honored),
        }
    }
}

/// The HBONE baggage identity a request asserts: every pristine wire
/// `baggage` field-line, then the `folded` request-map value (which wins for a
/// key both carry).
///
/// Shared by `mesh_authz` (which passes `ctx.headers`' folded value) and
/// `workload_metrics`, so telemetry attribution reads the SAME baggage input
/// authorization evaluated. A single exact-case map lookup alone would miss a
/// wire assertion whose folded copy an earlier hook removed or re-cased, and
/// would honor a `baggage` header a transformer added after authorization ran.
pub(crate) fn hbone_baggage_identity(ctx: &RequestContext, folded: Option<&str>) -> HboneIdentity {
    HboneIdentity::from_baggage_values(ctx.raw_header_values(BAGGAGE_HEADER).chain(folded))
}

/// The folded `baggage` value request-header materialization derives from the
/// pristine wire block: every field-line that is valid UTF-8 (obs-text
/// included), joined with `, ` exactly as
/// [`RequestContext::materialize_headers`] joins them. This is the folded
/// value `mesh_authz` evaluates for a materialized request, rebuilt for a hook
/// that runs after request transforms may have rewritten the header map.
/// `None` when no wire `baggage` field-line decodes.
pub(crate) fn hbone_wire_folded_baggage(ctx: &RequestContext) -> Option<String> {
    let mut folded: Option<String> = None;
    for value in ctx.raw_header_value_bytes(BAGGAGE_HEADER) {
        let Ok(value) = std::str::from_utf8(value) else {
            continue;
        };
        match folded.as_mut() {
            Some(existing) => {
                existing.push_str(", ");
                existing.push_str(value);
            }
            None => folded = Some(value.to_owned()),
        }
    }
    folded
}

/// Disposition of a baggage assertion against the trusted-assertor relation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AssertionVerdict {
    /// The peer matched an entry whose grant covers the asserted identity.
    Allowed,
    /// The peer matched no entry at all.
    UntrustedAssertor,
    /// The peer matched at least one entry, but no matched entry's grant
    /// covers this asserted identity (e.g. a bare service-account default
    /// asked to cross a namespace boundary).
    OutOfScope,
}

/// Whether `peer` is authorized to assert `asserted` over HBONE baggage.
///
/// Shared by `mesh_authz` and `workload_metrics` so the authorization decision
/// and the telemetry attribution always apply the SAME baggage trust gate — a
/// forked copy is exactly how a workload-to-workload baggage spoof could slip
/// into dashboards / the service graph while authz still correctly rejects it.
/// Both callers consume the SAME three-way verdict rather than re-deriving a
/// second predicate.
///
/// This is a RELATION between the assertor and the asserted identity, not a
/// peer-only predicate (issue #4274). An entry is consulted only if it matches
/// the peer, and it authorizes only what its [`AssertionGrant`] permits; a
/// peer that matches several entries is authorized by the union of the matched
/// grants. An empty allow-list authorizes nothing.
///
/// Hot path: two construction-time maps (`exact` SPIFFE, `service_account`),
/// no locks, no allocation. Lookup is the peer's exact identity plus at most
/// one service-account key — independent of unrelated NodeWaypoint inventory
/// size. Duplicate matcher grants are already merged into those aggregates.
pub(crate) fn hbone_assertion_verdict(
    assertors: &TrustedAssertorIndex,
    peer: &SpiffeId,
    asserted: &SpiffeId,
) -> AssertionVerdict {
    let exact = assertors.exact.get(peer);
    let service_account = peer
        .service_account()
        .and_then(|name| assertors.service_account.get(name));
    match (exact, service_account) {
        (None, None) => AssertionVerdict::UntrustedAssertor,
        (exact, service_account) => {
            if exact.is_some_and(|grant| grant.permits(peer, asserted))
                || service_account.is_some_and(|grant| grant.permits(peer, asserted))
            {
                AssertionVerdict::Allowed
            } else {
                AssertionVerdict::OutOfScope
            }
        }
    }
}

/// Whether `peer`'s exact-SPIFFE entry carries an explicit grant fronting
/// `asserted` (a CP-derived NodeWaypoint assertor, or an operator object entry
/// `{"assertor": "spiffe://…", "asserts": [...]}`), as opposed to a
/// same-namespace or mesh-wide relay grant (review F2, round 5). It does not
/// say that the assertor is a NodeWaypoint; the caller checks the slice's
/// inventory for that.
pub(crate) fn hbone_assertor_fronts_identity(
    assertors: &TrustedAssertorIndex,
    peer: &SpiffeId,
    asserted: &SpiffeId,
) -> bool {
    matches!(
        assertors.exact.get(peer),
        Some(CompiledGrant::Restricted {
            fronted: Some(ids),
            ..
        }) if ids.contains(asserted.as_str())
    )
}

/// Disposition of one compiled baggage trust gate (assertor index + aliases).
///
/// Shared by `mesh_authz` and `workload_metrics` so a telemetry-only copy of
/// the trust-domain interleave cannot drift from authorization. Order is the
/// documented gate sequence: untrusted assertor, then trust-domain mismatch,
/// then assertion out of scope, then honored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HboneBaggageHonor {
    Honored,
    UntrustedAssertor,
    TrustDomainMismatch,
    AssertionOutOfScope,
}

/// Whether a peer in `peer_td` may assert an identity in `baggage_td`: its own
/// trust domain, or one equivalent to it.
///
/// `equivalent` is a set, not a list of domains any peer may speak for: BOTH
/// domains must be members. A federated trust domain that is not listed is
/// trusted for its own identities only, whatever aliases are configured.
pub(crate) fn hbone_trust_domain_allowed(
    equivalent: &[TrustDomain],
    peer_td: &TrustDomain,
    baggage_td: &TrustDomain,
) -> bool {
    peer_td == baggage_td || (equivalent.contains(peer_td) && equivalent.contains(baggage_td))
}

/// Evaluate the assertor relation and trust-domain gate for one compiled
/// allow-list. No allocation, no locks.
pub(crate) fn hbone_baggage_honor(
    assertors: &TrustedAssertorIndex,
    equivalent_trust_domains: &[TrustDomain],
    peer: &SpiffeId,
    asserted: &SpiffeId,
) -> HboneBaggageHonor {
    let verdict = hbone_assertion_verdict(assertors, peer, asserted);
    let trust_ok = hbone_trust_domain_allowed(
        equivalent_trust_domains,
        peer.trust_domain(),
        asserted.trust_domain(),
    );
    match verdict {
        AssertionVerdict::UntrustedAssertor => HboneBaggageHonor::UntrustedAssertor,
        _ if !trust_ok => HboneBaggageHonor::TrustDomainMismatch,
        AssertionVerdict::OutOfScope => HboneBaggageHonor::AssertionOutOfScope,
        AssertionVerdict::Allowed => HboneBaggageHonor::Honored,
    }
}

/// Fail-closed conjunction of two honor outcomes. Honor only if both honor;
/// otherwise the earlier documented refusal category wins so a multi-gate
/// telemetry refusal never relabels `untrusted_assertor` as
/// `assertion_out_of_scope` or a trust-domain mismatch as either. The forged
/// identity is never part of this result.
pub(crate) fn merge_hbone_baggage_honor(
    left: HboneBaggageHonor,
    right: HboneBaggageHonor,
) -> HboneBaggageHonor {
    use HboneBaggageHonor::*;
    match (left, right) {
        (Honored, other) | (other, Honored) => other,
        (UntrustedAssertor, _) | (_, UntrustedAssertor) => UntrustedAssertor,
        (TrustDomainMismatch, _) | (_, TrustDomainMismatch) => TrustDomainMismatch,
        (AssertionOutOfScope, AssertionOutOfScope) => AssertionOutOfScope,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BaggageOutcome {
    /// Baggage parsed and accepted; returned principal is the baggage identity.
    Honored,
    /// Peer is not a trusted assertor and baggage carried a source identity
    /// that we dropped; returned principal is the peer cert identity.
    UntrustedAssertor,
    /// Peer is a trusted assertor but is not authorized to assert THIS
    /// identity (issue #4274); returned principal is the peer cert identity.
    AssertionOutOfScope,
    /// Baggage's trust domain is neither the peer's nor equivalent to it;
    /// returned principal is the peer cert identity.
    TrustDomainMismatch,
    /// Nothing to surface — non-HBONE request, no baggage, or no authenticated
    /// peer.
    NoBaggageOrNonHbone,
}

/// Fail-closed construction gate for every `when:` condition the plugin is
/// asked to enforce.
///
/// `mesh_authz` is built directly from a slice that may arrive over xDS /
/// MeshSubscribe / file config, i.e. from surfaces that did not necessarily run
/// the Kubernetes translator, so it re-runs the same shared
/// [`validate_mesh_condition`] contract rather than trusting its input. A
/// malformed condition rejects the plugin instance — a condition that can never
/// match is fail-open for a DENY.
fn validate_policy_ip_inputs(policies: &[MeshPolicy]) -> Result<(), String> {
    for policy in policies {
        for (rule_idx, rule) in policy.rules.iter().enumerate() {
            if rule.when.len() > MAX_MESH_RULE_CONDITIONS {
                return Err(format!(
                    "mesh_authz: policy {:?}/{:?} `rules[{}].when` has more than \
                     {MAX_MESH_RULE_CONDITIONS} conditions",
                    policy.namespace, policy.name, rule_idx
                ));
            }
            // Source negation IP blocks are pre-validated at ParsedCidr
            // parse/deserialization time. Condition keys and values (stored as
            // strings) are validated here.
            for (condition_idx, condition) in rule.when.iter().enumerate() {
                if let Err(issues) = validate_mesh_condition(condition)
                    && let Some(issue) = issues.first()
                {
                    return Err(format!(
                        "mesh_authz: invalid condition in policy {:?}/{:?} `rules[{}].when[{}]` key {:?} `{}`: {}",
                        policy.namespace,
                        policy.name,
                        rule_idx,
                        condition_idx,
                        condition.key,
                        issue.istio_path(),
                        issue.reason
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Source of [`MeshAuthz::instance_id`].
static NEXT_MESH_AUTHZ_INSTANCE_ID: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(1);

/// Upper bound on the `_` / `-` spellings enumerated per provider-owned name
/// (2^6: six separators). A longer name makes the declaration `None`.
const MAX_DECLARED_SPELLINGS_PER_HEADER: usize = 64;

/// Every spelling of `names` that differs only by `_` vs `-` at a separator
/// position — exactly the set `before_proxy` removes via
/// `field_names_equivalent_for_backends` (case is already compared
/// case-insensitively by the consumers of the declaration). Sorted and
/// deduplicated; `None` when any name has more than
/// [`MAX_DECLARED_SPELLINGS_PER_HEADER`] spellings, which a consumer reads as
/// "any header may change" — the conservative answer.
fn backend_folded_header_spellings(names: &[String]) -> Option<Vec<String>> {
    let mut spellings: Vec<String> = Vec::new();
    for name in names {
        let separators: Vec<usize> = name
            .bytes()
            .enumerate()
            .filter(|(_, byte)| matches!(*byte, b'-' | b'_'))
            .map(|(index, _)| index)
            .collect();
        let count = 1usize.checked_shl(u32::try_from(separators.len()).ok()?)?;
        if count > MAX_DECLARED_SPELLINGS_PER_HEADER {
            return None;
        }
        for mask in 0..count {
            let mut bytes = name.as_bytes().to_vec();
            for (bit, index) in separators.iter().enumerate() {
                bytes[*index] = if mask & (1 << bit) == 0 { b'-' } else { b'_' };
            }
            // Only ASCII `-` / `_` bytes were replaced, so the result is still
            // valid UTF-8; the lossy conversion never actually substitutes.
            spellings.push(String::from_utf8_lossy(&bytes).into_owned());
        }
    }
    spellings.sort();
    spellings.dedup();
    Some(spellings)
}

/// The request facts a CUSTOM check is asked about, fixed when the local
/// rules were evaluated: the canonical authorization path, ONLY the header
/// values the provider asked for (`includeRequestHeadersInCheck`), the
/// validated authority, and the authenticated source and request principals.
/// The full client header map is never forwarded.
#[derive(Clone)]
struct MeshCustomCheckInputs {
    path: String,
    check_headers: HashMap<String, String>,
    authority: Option<String>,
    source_principal: Option<SpiffeId>,
    request_principal: Option<String>,
}

/// Materialize the header values the given providers asked for.
fn mesh_custom_check_headers<'p>(
    ctx: &RequestContext,
    executor: Option<&Arc<MeshExtAuthzExecutor>>,
    providers: impl IntoIterator<Item = &'p str>,
) -> HashMap<String, String> {
    let mut check_headers = HashMap::new();
    let Some(executor) = executor else {
        return check_headers;
    };
    for provider in providers {
        for name in executor.required_header_names(provider) {
            if check_headers.contains_key(name.as_str()) {
                continue;
            }
            if let Some(value) = http_header_attribute(ctx, name.as_str()) {
                check_headers.insert(name.as_str().to_string(), value);
            }
        }
    }
    check_headers
}

/// Execute one matched Istio `action: CUSTOM` delegation.
///
/// Returns `None` when the provider allowed the request (its
/// `headersToUpstreamOnAllow` / `headersToDownstreamOnAllow` result staged in
/// typed request state under `instance_id`), and `Some(reject)` when the
/// request is refused. Every failure path is a refusal unless the provider
/// itself opted into `failOpen`; no executor refuses too, so a CUSTOM policy
/// can never be skipped. Nothing here logs a header value, a body byte, or the
/// resolved provider URL: the executor owns redaction.
async fn run_mesh_custom_check(
    ctx: &mut RequestContext,
    executor: Option<&Arc<MeshExtAuthzExecutor>>,
    instance_id: u64,
    delegation: &MeshAuthzCustomDelegation,
    inputs: &MeshCustomCheckInputs,
) -> Option<PluginResult> {
    let Some(executor) = executor else {
        // An executor-unavailable denial is a MATCHED delegation that was
        // refused, so it participates in the same fixed-cardinality counters
        // as every other outcome — exactly once, and never labelled by
        // provider, policy, or request input.
        crate::plugins::mesh::ext_authz::record(
            crate::plugins::mesh::ext_authz::MeshExtAuthzReason::ProviderUnbound,
            false,
        );
        ctx.metadata.insert(
            "mesh_authz.ext_authz_outcome".to_string(),
            crate::plugins::mesh::ext_authz::MeshExtAuthzReason::ProviderUnbound
                .as_str()
                .to_string(),
        );
        return Some(PluginResult::Reject {
            status_code: 403,
            body: r#"{"error":"Mesh authorization denied"}"#.into(),
            headers: HashMap::new(),
        });
    };
    let body = ctx.request_body_bytes.clone();
    // The ext-auth protocol carries the ORIGINAL request authority (the same
    // validated `Host` / `:authority` the policy matcher used). It becomes a
    // header on the check request only — the dial destination stays the
    // provider's configured service/port, so it cannot route the provider
    // connection.
    let outcome = executor
        .check(
            &delegation.provider,
            MeshExtAuthzCheckRequest {
                method: &ctx.method,
                path: &inputs.path,
                headers: &inputs.check_headers,
                authority: inputs.authority.as_deref(),
                // The identity the local rules were judged on: the
                // authenticated peer, or the trusted assertor's verified
                // baggage identity. Never a client-supplied header.
                source_principal: inputs.source_principal.as_ref(),
                request_principal: inputs.request_principal.as_deref(),
                body: body.as_deref(),
                body_proven_empty: ctx.replay_request_body_empty_proven(),
                proxy_hops: crate::proxy::hop_limit::plugin_call_proxy_hops(ctx),
            },
            &ctx.plugin_http_call_ns,
        )
        .await;

    match outcome {
        MeshExtAuthzOutcome::Allow {
            reason,
            upstream_headers,
            downstream_headers,
        } => {
            ctx.metadata.insert(
                "mesh_authz.ext_authz_outcome".to_string(),
                reason.as_str().to_string(),
            );
            // `headersToUpstreamOnAllow` names are PROVIDER-OWNED on an
            // allowed check: every one of them is staged, with the provider's
            // value or `None`, so the client's copy is stripped even when the
            // provider returned nothing (or the allow came from `failOpen`).
            // Staged in typed request state, never in `metadata`, so an
            // exchanged token cannot reach a log line.
            let owned = executor.upstream_allow_header_names(&delegation.provider);
            if !owned.is_empty() || !downstream_headers.is_empty() {
                let staged_upstream: crate::plugins::mesh::ext_authz::StagedUpstreamHeaders = owned
                    .iter()
                    .map(|name| {
                        let name = name.as_str();
                        let value = upstream_headers
                            .iter()
                            .find(|(returned, _)| returned == name)
                            .map(|(_, value)| value.clone());
                        (name.to_string(), value)
                    })
                    .collect();
                // Keyed by the owning instance: another effective `mesh_authz`
                // on the same request stages (and consumes) its own entry.
                let state = ctx.plugin_state_mut();
                if !staged_upstream.is_empty() {
                    state
                        .mesh_ext_authz_upstream_headers
                        .insert(instance_id, staged_upstream);
                }
                if !downstream_headers.is_empty() {
                    state
                        .mesh_ext_authz_downstream_headers
                        .insert(instance_id, downstream_headers);
                }
            }
            None
        }
        MeshExtAuthzOutcome::Deny {
            status,
            headers,
            reason,
        } => {
            ctx.metadata.insert(
                "mesh_authz.ext_authz_outcome".to_string(),
                reason.as_str().to_string(),
            );
            Some(PluginResult::Reject {
                status_code: status,
                // The provider's own response body is deliberately NOT echoed:
                // it is unvalidated third-party content that would otherwise
                // be rendered into a gateway-authored response.
                body: r#"{"error":"Mesh authorization denied"}"#.into(),
                headers: headers.into_iter().collect(),
            })
        }
    }
}

/// Install an allowed CUSTOM check's staged `headersToUpstreamOnAllow` result
/// on the backend request headers.
///
/// Every provider-owned name is removed first — case-insensitively and with
/// `_` folded to `-`, the way CGI-style backends read it — so a client-forged
/// `x-auth-request-user` (or `X_Auth_Request_User`) can never reach the
/// backend beside, or instead of, the provider's value.
fn apply_staged_ext_authz_upstream_headers(
    ctx: &mut RequestContext,
    headers: &mut HashMap<String, String>,
    staged: crate::plugins::mesh::ext_authz::StagedUpstreamHeaders,
) {
    if staged.is_empty() {
        return;
    }
    headers.retain(|name, _| {
        !staged.iter().any(|(owned, _)| {
            crate::proxy::headers::field_names_equivalent_for_backends(name, owned)
        })
    });
    for (name, value) in staged {
        // Not an owner (Istio ext_authz semantics: only a CUSTOM-checked
        // request carries provider-owned names), but when another plugin on
        // the route owns this name as a gateway assertion, the provider's
        // verified decision IS its current authorized state: record the
        // install (or the removal) so the final gateway-assertion pass keeps
        // exactly this value.
        let route_owned = ctx
            .route_owned_request_assertion_headers()
            .is_some_and(|owned| {
                owned.iter().any(|owned| {
                    crate::proxy::headers::field_names_equivalent_for_backends(owned, &name)
                })
            });
        match value {
            Some(value) => {
                if route_owned {
                    ctx.record_installed_request_assertion(&name, &value);
                }
                headers.insert(name, value);
            }
            None if route_owned => ctx.record_cleared_request_assertion(&name),
            None => {}
        }
    }
}

/// Merge an allowed check's `headersToDownstreamOnAllow` result into a client
/// response header map.
///
/// `Set-Cookie` is APPENDED (newline-joined, the proxy's multi-cookie
/// representation), so a backend cookie survives beside the provider's
/// refreshed session cookie. Every other name REPLACES the response's
/// same-named field, case-insensitively.
fn apply_ext_authz_downstream_allow_headers(
    response_headers: &mut HashMap<String, String>,
    staged: &[(String, String)],
) {
    for (name, value) in staged {
        if name.eq_ignore_ascii_case("set-cookie") {
            for cookie in value.split('\n') {
                crate::proxy::headers::append_set_cookie_header(
                    response_headers,
                    cookie.to_string(),
                );
            }
        } else {
            response_headers.retain(|existing, _| !existing.eq_ignore_ascii_case(name));
            response_headers.insert(name.clone(), value.clone());
        }
    }
}

/// Fail-closed construction gate for every `from` / `to` matcher the plugin is
/// asked to enforce.
///
/// The flat `mesh_policies` form (file / database / admin plugin config) never
/// passes through `MeshConfig::validate`, so without this a documented-invalid
/// matcher — a `to.headers` pseudo-header, an invalid host pattern, an
/// impossible port pattern, an empty `from[{}]` / `to[{}]` entry — was accepted
/// and then silently never matched. For a DENY rule that is fail-open. It runs
/// on the embedded `mesh_slice` form too, for the same reason as
/// [`validate_policy_ip_inputs`]: a slice a mesh data plane builds has already
/// passed the native validator (of which this is a strict subset), and any
/// other slice source has not.
fn validate_policy_request_matchers(policies: &[MeshPolicy]) -> Result<(), String> {
    for policy in policies {
        if let Some(error) = validate_mesh_policy_request_matchers(policy)
            .into_iter()
            .next()
        {
            return Err(format!(
                "mesh_authz: invalid policy {:?}/{:?}: {error}",
                policy.namespace, policy.name
            ));
        }
    }
    Ok(())
}

/// Parse one of the root topology-scoping booleans, refusing a wrong-typed
/// value instead of silently reading it as `false`.
///
/// `and_then(Value::as_bool).unwrap_or(false)` read `per_pod_policy_scoping:
/// "true"` as FALSE, which re-enables the construction-time scope filter on a
/// node-waypoint listener that serves many pods — the whole policy set is then
/// filtered against ONE workload identity and the per-request pod-scoped
/// evaluation never runs. Absent and explicit `null` both mean "not supplied",
/// matching how `trust_domain_aliases` / `trusted_hbone_assertors` treat null.
fn parse_scoping_flag(config: &Value, key: &str) -> Result<bool, String> {
    match config.get(key) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(value)) => Ok(*value),
        Some(_) => Err(format!("mesh_authz: `{key}` must be a boolean")),
    }
}

/// The trust domains one baggage gate treats as one: `local_trust_domain`
/// (when set) and every `trust_domain_aliases` entry. Used by
/// [`hbone_trust_domain_allowed`]. Without `local_trust_domain` the aliases are
/// the whole set.
pub(crate) fn parse_equivalent_trust_domains(config: &Value) -> Result<Vec<TrustDomain>, String> {
    let mut equivalent = match config.get("local_trust_domain") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::String(raw)) => vec![
            TrustDomain::new(raw.as_str())
                .map_err(|_| "`local_trust_domain` is not a valid trust domain".to_string())?,
        ],
        Some(_) => return Err("`local_trust_domain` must be a string".to_string()),
    };
    match config.get("trust_domain_aliases") {
        None | Some(Value::Null) => {}
        Some(Value::Array(items)) => {
            for (idx, item) in items.iter().enumerate() {
                let raw = item
                    .as_str()
                    .ok_or_else(|| format!("`trust_domain_aliases[{idx}]` must be a string"))?;
                equivalent.push(TrustDomain::new(raw).map_err(|_| {
                    format!("`trust_domain_aliases[{idx}]` is not a valid trust domain")
                })?);
            }
        }
        Some(_) => return Err("`trust_domain_aliases` must be an array of strings".to_string()),
    }
    Ok(equivalent)
}

fn is_authenticated_hbone_request(ctx: &RequestContext) -> bool {
    ctx.peer_spiffe_id.is_some() && (is_hbone_request(ctx) || ctx.service_waypoint_l7.is_some())
}

/// The HBONE identity assertion a request carries, read from the one place an
/// assertion may come from.
///
/// An HBONE CONNECT asserts through its own pristine wire `baggage` (plus the
/// folded request-map value, [`hbone_baggage_identity`]). An inner request of
/// an L7-terminated ServiceWaypoint tunnel (issue #7501) carries the assertion
/// of its OUTER `CONNECT`, captured once when the tunnel was admitted
/// (`ServiceWaypointL7Context::outer_baggage`); the inner request's own
/// `baggage` header is ignored entirely, so nothing a client writes inside the
/// tunnel can assert an identity. The trusted-assertor and trust-domain gates
/// then apply exactly as to the CONNECT itself.
pub(crate) fn request_hbone_assertion(ctx: &RequestContext) -> HboneIdentity {
    match ctx.service_waypoint_l7.as_deref() {
        Some(service_waypoint) => {
            HboneIdentity::from_baggage_values(service_waypoint.outer_baggage.as_deref())
        }
        None => hbone_baggage_identity(ctx, ctx.headers.get(BAGGAGE_HEADER).map(String::as_str)),
    }
}

fn can_use_inbound_relay_destination_scope_without_source_scope(
    ctx: &RequestContext,
    baggage_outcome: BaggageOutcome,
) -> bool {
    ctx.mesh_direction == Some(crate::modes::mesh::MeshTrafficDirection::Inbound)
        && matches!(baggage_outcome, BaggageOutcome::Honored)
        && is_authenticated_hbone_request(ctx)
        && ctx
            .matched_proxy
            .as_ref()
            .is_some_and(|proxy| proxy.id == crate::modes::mesh::MESH_INBOUND_HBONE_RELAY_PROXY_ID)
}

fn is_hbone_request(ctx: &RequestContext) -> bool {
    ctx.metadata
        .get("request_protocol")
        .is_some_and(|value| value == "hbone")
}

fn record_ignored_baggage_reason<MS: std::hash::BuildHasher>(
    metadata: &mut HashMap<String, String, MS>,
    reason: &'static str,
) {
    metadata
        .entry("mesh_authz.ignored_baggage".to_string())
        .and_modify(|existing| {
            if !existing.split(',').any(|item| item == reason) {
                existing.push(',');
                existing.push_str(reason);
            }
        })
        .or_insert_with(|| reason.to_string());
}

fn has_baggage_header_from_request(ctx: &RequestContext) -> bool {
    ctx.raw_header_get(BAGGAGE_HEADER).is_some() || ctx.headers.contains_key(BAGGAGE_HEADER)
}

/// Parse the trusted-assertor allow-list, resolving each entry's grant and
/// compiling the request-time index.
///
/// Entry shapes:
///
/// - `"waypoint"` / `"spiffe://td/ns/x/sa/y"` — matcher with the fail-closed
///   [`AssertionGrant::SameNamespace`] grant.
/// - `{"assertor": "<sa|spiffe>", "asserts": ["spiffe://…", …]}` — the
///   inventory form; authorizes exactly the listed identities. `[]` authorizes
///   nothing.
/// - `{"assertor": "<sa|spiffe>", "scope": "same_namespace"}` — the explicit
///   same-namespace contract form.
/// - `{"assertor": "spiffe://…", "scope": "mesh_wide"}` — restores pre-#4274
///   namespace-blind power for one exactly pinned peer and emits a warning.
///
/// Duplicate matcher keys union their grants; the returned index is what the
/// request hot path consults.
pub(crate) fn parse_trusted_hbone_assertors(
    config: &Value,
    caller: &'static str,
    effective_gate_index: Option<usize>,
) -> Result<TrustedAssertorIndex, String> {
    let items = match config.get("trusted_hbone_assertors") {
        None | Some(Value::Null) => {
            return Ok(TrustedAssertorIndex::from_assertors(
                default_trusted_hbone_assertors(),
            ));
        }
        Some(Value::Array(items)) => items,
        Some(_) => {
            return Err(
                "`trusted_hbone_assertors` must be an array of strings or objects".to_string(),
            );
        }
    };

    // Empty array intentionally means "no peer can assert baggage"; default
    // assertors only apply when the key is absent or null. Operators can use
    // `[]` to lock down baggage-rewrite entirely while still leaving the
    // mesh_authz plugin active.
    items
        .iter()
        .enumerate()
        .map(|(idx, item)| {
            parse_trusted_hbone_assertor_entry(item, caller, effective_gate_index, idx)
                .map_err(|error| format!("`trusted_hbone_assertors[{idx}]`: {error}"))
        })
        .collect::<Result<Vec<_>, _>>()
        .map(TrustedAssertorIndex::from_assertors)
}

fn parse_trusted_hbone_assertor_entry(
    item: &Value,
    caller: &'static str,
    effective_gate_index: Option<usize>,
    assertor_index: usize,
) -> Result<TrustedAssertor, String> {
    match item {
        Value::String(raw) => Ok(TrustedAssertor {
            matcher: parse_assertor_matcher(raw)?,
            grant: AssertionGrant::SameNamespace,
        }),
        Value::Object(map) => {
            reject_unknown_keys(
                map,
                "trusted_hbone_assertors",
                &["assertor", "asserts", "scope"],
                "",
            )?;
            let Some(raw) = map.get("assertor").and_then(Value::as_str) else {
                return Err(
                    "`trusted_hbone_assertors` object entries must carry a string `assertor`"
                        .to_string(),
                );
            };
            let matcher = parse_assertor_matcher(raw)?;
            let trimmed = raw.trim();
            let asserts = map.get("asserts").filter(|value| !value.is_null());
            let scope = map.get("scope").filter(|value| !value.is_null());
            let grant = match (asserts, scope) {
                (None, None) => AssertionGrant::SameNamespace,
                (Some(_), Some(_)) => {
                    return Err(format!(
                        "`trusted_hbone_assertors` entry {trimmed:?} must not set both `asserts` and `scope`"
                    ));
                }
                (Some(Value::Array(ids)), None) => {
                    let mut set = HashSet::with_capacity(ids.len());
                    for (idx, id) in ids.iter().enumerate() {
                        let Some(raw_id) = id.as_str() else {
                            return Err(format!("`asserts[{idx}]` must be a SPIFFE id string"));
                        };
                        let raw_id = raw_id.trim();
                        let parsed = SpiffeId::new(raw_id)
                            .map_err(|_| format!("`asserts[{idx}]` is not a valid SPIFFE id"))?;
                        set.insert(parsed.as_str().to_string());
                    }
                    AssertionGrant::FrontedIdentities(Arc::new(set))
                }
                (Some(_), None) => {
                    return Err(format!(
                        "`trusted_hbone_assertors` entry {trimmed:?} field `asserts` must be an array of SPIFFE id strings"
                    ));
                }
                (None, Some(Value::String(scope))) => match scope.trim() {
                    "same_namespace" => AssertionGrant::SameNamespace,
                    "mesh_wide" => {
                        if !matches!(&matcher, AssertorMatcher::Spiffe(_)) {
                            return Err(format!(
                                "`trusted_hbone_assertors` entry {trimmed:?} scope `mesh_wide` \
                                 requires an exact `spiffe://` assertor; bare service-account \
                                 matchers are namespace-blind"
                            ));
                        }
                        tracing::warn!(
                            target: "mesh_authz",
                            assertor = %crate::startup::sanitize_startup_scalar(trimmed),
                            caller,
                            field = "trusted_hbone_assertors",
                            assertor_index,
                            effective_gate_index,
                            "SECURITY: `trusted_hbone_assertors` entry declares `scope` `mesh_wide` \
                             and may assert ANY workload identity in an accepted trust domain, \
                             across namespaces. Prefer an explicit `asserts` inventory."
                        );
                        AssertionGrant::MeshWide
                    }
                    other => {
                        return Err(format!(
                            "`trusted_hbone_assertors` entry {trimmed:?} has unknown `scope` {other:?} \
                             (expected `same_namespace` or `mesh_wide`)"
                        ));
                    }
                },
                (None, Some(_)) => {
                    return Err(format!(
                        "`trusted_hbone_assertors` entry {trimmed:?} field `scope` must be a string"
                    ));
                }
            };
            Ok(TrustedAssertor { matcher, grant })
        }
        _ => Err("`trusted_hbone_assertors` entries must be strings or objects".to_string()),
    }
}

fn parse_assertor_matcher(raw: &str) -> Result<AssertorMatcher, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("`trusted_hbone_assertors` entries must not be empty".to_string());
    }
    if trimmed.starts_with("spiffe://") {
        SpiffeId::new(trimmed)
            .map(AssertorMatcher::Spiffe)
            .map_err(|_| "`trusted_hbone_assertors` contains an invalid SPIFFE id".to_string())
    } else {
        // Reject anything that looks like an attempted URI but isn't a SPIFFE
        // id (e.g. typo'd scheme) instead of silently treating it as a
        // service-account name.
        if trimmed.contains("://") {
            return Err(format!(
                "`trusted_hbone_assertors` entry {trimmed:?} looks like a URI but is not a `spiffe://` SPIFFE id"
            ));
        }
        Ok(AssertorMatcher::ServiceAccount(trimmed.to_string()))
    }
}

fn default_trusted_hbone_assertors() -> Vec<TrustedAssertor> {
    DEFAULT_TRUSTED_HBONE_ASSERTOR_SA_NAMES
        .iter()
        .map(|name| TrustedAssertor {
            matcher: AssertorMatcher::ServiceAccount((*name).to_string()),
            grant: AssertionGrant::SameNamespace,
        })
        .collect()
}

// Minimal inline module: `mesh_inbound_app_port` is private and cannot be
// reached from `tests/` without widening the API (see testing rules). It is the
// security-critical decision that surfaces a materialized inbound route's app
// port to authz instead of the shared mTLS listener port, so a port-scoped DENY
// no longer fails open. `evaluate_destination_policy_scopes` is private for the
// same reason and carries the equally security-critical CUSTOM-before-DENY
// ordering across destination scopes.
#[cfg(test)]
mod tests {
    use super::{
        evaluate_destination_policy_scopes, mesh_authz_authorization_path,
        mesh_authz_destination_port, mesh_inbound_app_port, mesh_ingress_authz_port_missing,
    };
    use crate::identity::SpiffeId;
    use crate::modes::mesh::config::{
        MeshPolicy, MeshRule, PolicyAction, PolicyScope, WaypointAttachment,
    };
    use crate::modes::mesh::policy::{
        MeshAuthzDecision, MeshAuthzEvaluation, MeshAuthzProtocol, MeshAuthzRequest,
    };
    use crate::modes::mesh::runtime::PolicyScopeCache;
    use crate::modes::mesh::{
        MESH_INBOUND_PROXY_ID_PREFIX, MESH_INGRESS_BIND_PROXY_ID_PREFIX,
        MESH_INGRESS_PROXY_ID_PREFIX, MeshTrafficDirection,
    };

    fn destination_scope(namespace: &str, service_account: &str) -> PolicyScopeCache {
        PolicyScopeCache::new(
            SpiffeId::new(format!(
                "spiffe://cluster.local/ns/{namespace}/sa/{service_account}"
            ))
            .expect("valid spiffe id"),
            namespace,
            std::collections::HashMap::new(),
        )
    }

    /// A namespace-scoped policy carrying one rule that matches any request.
    fn scoped_policy(name: &str, namespace: &str, action: PolicyAction) -> MeshPolicy {
        MeshPolicy {
            name: name.to_string(),
            namespace: namespace.to_string(),
            scope: PolicyScope::Namespace {
                namespace: namespace.to_string(),
            },
            rules: vec![MeshRule {
                action,
                ..MeshRule::default()
            }],
        }
    }

    fn http_request() -> MeshAuthzRequest {
        MeshAuthzRequest {
            method: Some("GET".to_string()),
            path: Some("/admin/reports".to_string()),
            protocol: MeshAuthzProtocol::Http,
            ..MeshAuthzRequest::default()
        }
    }

    fn no_waypoint() -> WaypointAttachment<'static> {
        WaypointAttachment {
            namespace: "istio-system",
            name: None,
            gateway_class: None,
        }
    }

    fn evaluate(policies: &[MeshPolicy], scopes: &[PolicyScopeCache]) -> MeshAuthzEvaluation {
        evaluate_destination_policy_scopes(policies, scopes, no_waypoint(), &http_request())
    }

    fn two_scopes() -> Vec<PolicyScopeCache> {
        vec![
            destination_scope("alpha", "reviews"),
            destination_scope("beta", "ratings"),
        ]
    }

    #[test]
    fn a_denying_earlier_scope_still_reports_a_later_scopes_custom_delegation() {
        // Istio orders CUSTOM before DENY. A request spanning two destination
        // scopes where the FIRST denies must still surface the SECOND scope's
        // delegation, or the operator's authorizer never sees (or counts) a
        // request the scope it protects was applicable to.
        let policies = vec![
            scoped_policy("deny-alpha", "alpha", PolicyAction::Deny),
            scoped_policy(
                "delegate-beta",
                "beta",
                PolicyAction::Custom {
                    provider: "sample-ext-authz".to_string(),
                },
            ),
        ];
        let evaluation = evaluate(&policies, &two_scopes());
        assert!(!evaluation.custom_provider_conflict);
        assert_eq!(
            evaluation.decision,
            MeshAuthzDecision::Deny {
                policy: "deny-alpha".to_string()
            },
            "the earlier DENY still wins the decision half once the check has run"
        );
        let delegated = evaluation.custom.map(|custom| custom.provider);
        assert_eq!(
            delegated.as_deref(),
            Some("sample-ext-authz"),
            "a CUSTOM delegation in a later destination scope must not be skipped by an \
             earlier scope's DENY"
        );
    }

    #[test]
    fn the_first_deny_in_scope_order_is_the_reported_policy() {
        let policies = vec![
            scoped_policy("deny-alpha", "alpha", PolicyAction::Deny),
            scoped_policy("deny-beta", "beta", PolicyAction::Deny),
        ];
        assert_eq!(
            evaluate(&policies, &two_scopes()).decision,
            MeshAuthzDecision::Deny {
                policy: "deny-alpha".to_string()
            },
            "scanning every scope must not make the reported deny order-dependent"
        );
    }

    #[test]
    fn same_provider_delegations_across_denied_scopes_coalesce_into_one_check() {
        let policies = vec![
            scoped_policy("deny-alpha", "alpha", PolicyAction::Deny),
            scoped_policy(
                "delegate-alpha",
                "alpha",
                PolicyAction::Custom {
                    provider: "sample-ext-authz".to_string(),
                },
            ),
            scoped_policy(
                "delegate-beta",
                "beta",
                PolicyAction::Custom {
                    provider: "sample-ext-authz".to_string(),
                },
            ),
        ];
        let evaluation = evaluate(&policies, &two_scopes());
        assert!(!evaluation.custom_provider_conflict);
        let delegated = evaluation.custom.map(|custom| custom.provider);
        assert_eq!(
            delegated.as_deref(),
            Some("sample-ext-authz"),
            "Istio coalesces same-provider delegations into ONE check"
        );
    }

    #[test]
    fn distinct_providers_across_scopes_conflict_even_when_an_earlier_scope_denies() {
        // The conflict is a fail-closed refusal that must not be reachable only
        // when no scope denied: the second provider lives in a scope the old
        // early return never scanned.
        let policies = vec![
            scoped_policy("deny-alpha", "alpha", PolicyAction::Deny),
            scoped_policy(
                "delegate-alpha",
                "alpha",
                PolicyAction::Custom {
                    provider: "provider-a".to_string(),
                },
            ),
            scoped_policy(
                "delegate-beta",
                "beta",
                PolicyAction::Custom {
                    provider: "provider-b".to_string(),
                },
            ),
        ];
        let evaluation = evaluate(&policies, &two_scopes());
        assert!(
            evaluation.custom_provider_conflict,
            "two DIFFERENT applicable providers must refuse rather than let scope order pick"
        );
        assert!(
            evaluation.custom.is_none(),
            "a conflict leaves no single delegation to run"
        );
    }

    #[test]
    fn an_audit_only_scope_set_still_audits_and_a_deny_outranks_it() {
        let audit_only = vec![scoped_policy("audit-alpha", "alpha", PolicyAction::Audit)];
        let scopes = two_scopes();
        assert_eq!(
            evaluate(&audit_only, &scopes).decision,
            MeshAuthzDecision::Audit {
                policy: "audit-alpha".to_string()
            },
            "AUDIT is non-enforcing and must survive the full scan"
        );

        let mut with_deny = audit_only;
        with_deny.push(scoped_policy("deny-beta", "beta", PolicyAction::Deny));
        assert_eq!(
            evaluate(&with_deny, &scopes).decision,
            MeshAuthzDecision::Deny {
                policy: "deny-beta".to_string()
            },
            "a DENY in any scanned scope outranks an AUDIT from another"
        );
    }

    #[test]
    fn no_applicable_policy_in_any_scope_allows() {
        let policies = vec![scoped_policy("deny-gamma", "gamma", PolicyAction::Deny)];
        let scopes = vec![destination_scope("alpha", "reviews")];
        let evaluation = evaluate(&policies, &scopes);
        assert_eq!(evaluation.decision, MeshAuthzDecision::Allow);
        assert!(evaluation.custom.is_none());
    }

    #[test]
    fn mesh_inbound_app_port_uses_backend_port_for_inbound_routes() {
        let id = format!("{MESH_INBOUND_PROXY_ID_PREFIX}default-reviews-80");
        assert_eq!(
            mesh_inbound_app_port(
                Some(MeshTrafficDirection::Inbound),
                Some((id.as_str(), 8080)),
                None,
            ),
            Some(8080),
            "a materialized service-port inbound route must authorize on the app/backend \
             port, not the mTLS listener port"
        );
    }

    #[test]
    fn mesh_inbound_app_port_uses_listener_port_for_ingress_routes() {
        // F6 §6.2 security: an ingress listener `8443 → 127.0.0.1:8080` must
        // authorize on the DECLARED listener port (8443), not the backend port
        // (8080) — otherwise a DENY scoped to 8443 fails open. The handler
        // stamps the listener port; the backend port is ignored for ingress.
        let id = format!("{MESH_INGRESS_PROXY_ID_PREFIX}default-reviews-8443");
        assert_eq!(
            mesh_inbound_app_port(
                Some(MeshTrafficDirection::Inbound),
                Some((id.as_str(), 8080)),
                Some(8443),
            ),
            Some(8443),
            "an ingress listener route must authorize on the declared listener port"
        );
    }

    #[test]
    fn mesh_inbound_app_port_uses_authority_port_for_udp_egress_relay() {
        assert_eq!(
            mesh_inbound_app_port(
                Some(MeshTrafficDirection::Inbound),
                Some((crate::modes::mesh::MESH_INBOUND_HBONE_RELAY_PROXY_ID, 1053,)),
                Some(53),
            ),
            Some(53),
            "a targetPort-remapped UDP relay must authorize on the ServiceEntry authority port"
        );
    }

    #[test]
    fn mesh_inbound_app_port_hbone_relay_without_stamped_authority_fails_closed() {
        // Defensive: a synthesized relay must never authorize on backend_port
        // when the CONNECT authority port was not stamped. For UDP egress that
        // backend_port is the remapped targetPort; falling through would let a
        // DENY on the ServiceEntry port fail open.
        assert_eq!(
            mesh_inbound_app_port(
                Some(MeshTrafficDirection::Inbound),
                Some((crate::modes::mesh::MESH_INBOUND_HBONE_RELAY_PROXY_ID, 1053,)),
                None,
            ),
            None,
            "HBONE relay with no stamped authority port must not authorize on the dial port"
        );
    }

    #[test]
    fn mesh_inbound_app_port_ignores_stamped_port_for_non_relay_inbound() {
        // A forged or leaked stamp must not divert ordinary service-port inbound
        // authz off the container/backend port.
        let id = format!("{MESH_INBOUND_PROXY_ID_PREFIX}default-reviews-80");
        assert_eq!(
            mesh_inbound_app_port(
                Some(MeshTrafficDirection::Inbound),
                Some((id.as_str(), 8080)),
                Some(53),
            ),
            Some(8080),
            "non-relay inbound routes must ignore mesh_inbound_listener_authz_port"
        );
    }

    #[test]
    fn mesh_authz_destination_port_denies_targetport_as_policy_port_for_udp_relay() {
        // End-to-end through the public destination-port helper: a DENY scoped
        // to ServiceEntry port 53 must see 53, never dial port 1053.
        let proxy = crate::modes::mesh::mesh_inbound_hbone_relay_proxy("198.51.100.9", 1053);
        assert_eq!(
            mesh_authz_destination_port(
                Some(MeshTrafficDirection::Inbound),
                Some(&proxy),
                Some(53),
                None,
                None,
                Some(15008),
            ),
            Some(53),
            "UDP egress relay destination.port must be the stamped authority port"
        );
        assert_eq!(
            mesh_authz_destination_port(
                Some(MeshTrafficDirection::Inbound),
                Some(&proxy),
                None,
                None,
                None,
                Some(15008),
            ),
            Some(15008),
            "missing authority stamp must fail closed to the listener port, not the dial port"
        );
    }

    #[test]
    fn mesh_inbound_app_port_ingress_without_stamped_port_fails_closed() {
        // If the listener port is somehow missing for an ingress id, do NOT fall
        // back to the backend port (which would silently let a listener-port DENY
        // miss). Return `None` → the caller falls back to the listener socket
        // port, never the backend port.
        let id = format!("{MESH_INGRESS_PROXY_ID_PREFIX}default-reviews-8443");
        assert_eq!(
            mesh_inbound_app_port(
                Some(MeshTrafficDirection::Inbound),
                Some((id.as_str(), 8080)),
                None,
            ),
            None,
            "ingress route with no stamped listener port must not authorize on the backend port"
        );
        assert!(mesh_ingress_authz_port_missing(
            Some(MeshTrafficDirection::Inbound),
            Some(id.as_str()),
            None,
        ));
        assert!(!mesh_ingress_authz_port_missing(
            Some(MeshTrafficDirection::Inbound),
            Some(id.as_str()),
            Some(8443),
        ));

        // Dedicated-bind ids are an ingress sub-family. They must retain the
        // same fail-closed requirement rather than authorizing on their local
        // application backend when the direct listener loses its port stamp.
        let dedicated_id = format!("{MESH_INGRESS_BIND_PROXY_ID_PREFIX}default-reviews-8443");
        assert!(mesh_ingress_authz_port_missing(
            Some(MeshTrafficDirection::Inbound),
            Some(dedicated_id.as_str()),
            None,
        ));
        assert_eq!(
            mesh_inbound_app_port(
                Some(MeshTrafficDirection::Inbound),
                Some((dedicated_id.as_str(), 8080)),
                Some(8443),
            ),
            Some(8443),
        );
    }

    #[test]
    fn mesh_inbound_app_port_none_for_non_inbound_or_non_mesh() {
        let id = format!("{MESH_INBOUND_PROXY_ID_PREFIX}default-reviews-80");
        // Outbound direction, no direction, a non-mesh proxy id, and no matched
        // proxy all fall back to the listener-port derivation (None here).
        assert_eq!(
            mesh_inbound_app_port(
                Some(MeshTrafficDirection::Outbound),
                Some((id.as_str(), 8080)),
                None,
            ),
            None,
        );
        assert_eq!(
            mesh_inbound_app_port(None, Some((id.as_str(), 8080)), None),
            None
        );
        assert_eq!(
            mesh_inbound_app_port(
                Some(MeshTrafficDirection::Inbound),
                Some(("operator-route", 8080)),
                None,
            ),
            None,
        );
        assert_eq!(
            mesh_inbound_app_port(Some(MeshTrafficDirection::Inbound), None, None),
            None,
        );
    }

    #[test]
    fn mesh_authz_destination_port_uses_orig_dst_for_outbound() {
        let orig_dst = "10.0.0.10:9080".parse().expect("valid socket addr");
        assert_eq!(
            mesh_authz_destination_port(
                Some(MeshTrafficDirection::Outbound),
                None,
                None,
                Some(8080),
                Some(orig_dst),
                Some(15001),
            ),
            Some(9080),
            "outbound authz must prefer the real captured destination port over route/listener ports"
        );
    }

    #[test]
    fn mesh_authz_destination_port_uses_selected_outbound_service_port_without_orig_dst() {
        assert_eq!(
            mesh_authz_destination_port(
                Some(MeshTrafficDirection::Outbound),
                None,
                None,
                Some(8080),
                None,
                Some(15001),
            ),
            Some(8080),
            "single-port direct/non-Linux outbound routes use the router-selected service port"
        );
    }

    #[test]
    fn mesh_authz_destination_port_does_not_fall_back_to_capture_listener_for_outbound() {
        assert_eq!(
            mesh_authz_destination_port(
                Some(MeshTrafficDirection::Outbound),
                None,
                None,
                None,
                None,
                Some(15001),
            ),
            None,
            "outbound destination.port must not evaluate as the shared capture listener port"
        );
    }

    /// An ordinary target is returned untouched AND borrowed: the mesh authz
    /// hot path must not allocate to canonicalize a path that is already
    /// canonical, which is every path the frontend boundary lets through.
    #[test]
    fn mesh_authz_authorization_path_borrows_an_already_canonical_target() {
        for path in ["/", "/admin/secret", "/a/b/c", "/v1.0/items"] {
            let canonical = mesh_authz_authorization_path(path)
                .unwrap_or_else(|rejection| panic!("{path:?} refused: {rejection:?}"));
            assert_eq!(canonical, path);
            assert!(
                matches!(canonical, std::borrow::Cow::Borrowed(_)),
                "{path:?} must canonicalize without allocating"
            );
        }
    }

    /// Dots INSIDE a segment name are ordinary path bytes, not dot segments.
    /// RFC 3986 `remove_dot_segments` leaves them alone and so must this — a
    /// resource legitimately named `/a..b` has to stay reachable and has to
    /// keep matching an operator's literal `paths:` entry.
    #[test]
    fn mesh_authz_authorization_path_keeps_dots_inside_a_segment_name() {
        for path in ["/a..b", "/..a", "/a..", "/...", "/a/..b/c", "/a/b../c"] {
            let canonical = mesh_authz_authorization_path(path)
                .unwrap_or_else(|rejection| panic!("{path:?} refused: {rejection:?}"));
            assert_eq!(canonical, path, "{path:?} must not be rewritten");
        }
    }

    /// Issue #4149 — the recorded remaining half of #1701. A dot segment is a
    /// second reading of the target: policy would evaluate
    /// `/public/../admin/secret` while a normalizing backend serves
    /// `/admin/secret`. Refusing it is what keeps the two on one coordinate,
    /// in every spelling (literal, `%2e`, `%2E`, and double-encoded).
    #[test]
    fn mesh_authz_authorization_path_refuses_dot_segments_in_every_spelling() {
        use crate::policy_path::PolicyPathRejection;

        for path in [
            "/public/../admin/secret",
            "/x/../admin/secret",
            "/./admin/secret",
            "/admin/./secret",
            "/admin/../admin/secret",
            "/admin/secret/..",
            "/admin/secret/.",
            "/..",
            "/.",
            // GHSA-5mrg-vq2h-6j3w: a `;` path parameter does not hide a dot
            // segment from a backend that strips parameters first.
            "/public/..;/admin/secret",
            "/public/..;jsessionid=1/admin/secret",
            "/.;x/admin/secret",
        ] {
            assert_eq!(
                mesh_authz_authorization_path(path).err(),
                Some(PolicyPathRejection::LiteralDotSegment),
                "{path:?} must be refused as a literal dot segment"
            );
        }

        for path in [
            "/x/%2e%2e/admin/secret",
            "/x/%2E%2E/admin/secret",
            "/x/.%2e/admin/secret",
            "/%2e/admin/secret",
            "/x/%2e%2e;/admin/secret",
            "/x/..%3B/admin/secret",
        ] {
            assert_eq!(
                mesh_authz_authorization_path(path).err(),
                Some(PolicyPathRejection::AmbiguousDotSegment),
                "{path:?} must be refused as an escaped dot segment"
            );
        }

        // A double encoding never gets as far as the dot-segment check: the
        // encoded `%` is refused first, which is the same closure by a
        // stricter rule.
        assert_eq!(
            mesh_authz_authorization_path("/x/%252e%252e/admin/secret").err(),
            Some(PolicyPathRejection::DoubleEncoding)
        );
    }

    /// Issue #1701 (the encoded-slash half) must not regress. It is now closed
    /// by refusal rather than by folding `%2F` to `/`: folding changes segment
    /// structure, so a folded decision could still disagree with a backend
    /// that does not decode. Refusal cannot.
    #[test]
    fn mesh_authz_authorization_path_refuses_encoded_separators() {
        use crate::policy_path::PolicyPathRejection;

        assert_eq!(
            mesh_authz_authorization_path("/admin%2fsecret").err(),
            Some(PolicyPathRejection::EncodedSeparator)
        );
        assert_eq!(
            mesh_authz_authorization_path("/admin%2Fsecret").err(),
            Some(PolicyPathRejection::EncodedSeparator)
        );
        assert_eq!(
            mesh_authz_authorization_path("/admin%252Fsecret").err(),
            Some(PolicyPathRejection::DoubleEncoding)
        );
        // Never silently evaluated raw: the old normalizer passed this
        // through unchanged, so policy read a spelling a decoding backend
        // resolves differently.
        assert_eq!(
            mesh_authz_authorization_path("/api%20name").err(),
            Some(PolicyPathRejection::UnrepresentableEscape)
        );
    }

    /// An escape of a byte that is legal literally IS decoded, so an
    /// operator's literal `paths: ["/admin"]` still matches `/%61dmin`
    /// (advisory GHSA-69xf-42xm-4w4f). Mesh authz reads the same canonical
    /// form every other policy surface does.
    #[test]
    fn mesh_authz_authorization_path_decodes_pchar_escapes() {
        let canonical =
            mesh_authz_authorization_path("/%61dmin").expect("pchar escape is decodable");
        assert_eq!(canonical, "/admin");
    }

    // ── Destination scope collapsing (issue #6625) ──────────────────────────

    fn reviews_replica(index: usize, version: &str) -> crate::modes::mesh::config::Workload {
        serde_json::from_value(serde_json::json!({
            "spiffe_id": "spiffe://cluster.local/ns/shop/sa/reviews",
            "selector": {"labels": {"app": "reviews", "version": version}},
            "service_name": "reviews",
            "addresses": [format!("10.1.{}.{}", index / 200, index % 200 + 1)],
            "trust_domain": "cluster.local",
            "namespace": "shop"
        }))
        .expect("workload")
    }

    fn reviews_slice(
        workloads: Vec<crate::modes::mesh::config::Workload>,
    ) -> crate::modes::mesh::slice::MeshSlice {
        let refs: Vec<_> = workloads
            .iter()
            .map(|_| serde_json::json!({"spiffe_id": "spiffe://cluster.local/ns/shop/sa/reviews"}))
            .collect();
        let service: crate::modes::mesh::config::MeshService =
            serde_json::from_value(serde_json::json!({
                "name": "reviews",
                "namespace": "shop",
                "ports": [{"port": 9080}],
                "workloads": refs
            }))
            .expect("service");
        crate::modes::mesh::slice::MeshSlice {
            namespace: "shop".to_string(),
            services: vec![service],
            workloads,
            ..crate::modes::mesh::slice::MeshSlice::default()
        }
    }

    #[test]
    fn replicas_sharing_one_identity_index_a_single_destination_scope() {
        use super::{DestinationBackendKey, destination_policy_scope_index};

        let replicas = (0..300).map(|index| reviews_replica(index, "v1")).collect();
        let index = destination_policy_scope_index(&reviews_slice(replicas), &[], &[], &[]);

        let upstream = crate::modes::mesh::mesh_outbound_upstream_id("shop", "reviews", 9080);
        assert_eq!(
            index
                .by_upstream
                .get("shop", &upstream)
                .expect("upstream scopes")
                .len(),
            1,
            "300 identical replicas must cost one policy evaluation, not 300"
        );
        let alias = DestinationBackendKey::new("reviews.shop", 9080).expect("alias key");
        assert_eq!(index.by_backend[&alias].len(), 1);
        let endpoint = DestinationBackendKey::new("10.1.0.1", 9080).expect("endpoint key");
        assert_eq!(index.by_backend[&endpoint].len(), 1);
    }

    #[test]
    fn replicas_with_distinct_labels_keep_distinct_destination_scopes_in_order() {
        use super::destination_policy_scope_index;

        let mut replicas: Vec<_> = (0..50).map(|index| reviews_replica(index, "v1")).collect();
        replicas.extend((50..100).map(|index| reviews_replica(index, "v2")));
        replicas.push(reviews_replica(100, "v1"));
        let index = destination_policy_scope_index(&reviews_slice(replicas), &[], &[], &[]);

        let upstream = crate::modes::mesh::mesh_outbound_upstream_id("shop", "reviews", 9080);
        let versions: Vec<_> = index
            .by_upstream
            .get("shop", &upstream)
            .expect("upstream scopes")
            .iter()
            .map(|scope| scope.labels["version"].as_str())
            .collect();
        assert_eq!(versions, vec!["v1", "v2"], "first-occurrence order is kept");
    }

    #[test]
    fn collapsing_repeated_scopes_never_changes_the_evaluation() {
        let policies = vec![
            scoped_policy("audit-alpha", "alpha", PolicyAction::Audit),
            scoped_policy("deny-beta", "beta", PolicyAction::Deny),
            scoped_policy(
                "delegate-alpha",
                "alpha",
                PolicyAction::Custom {
                    provider: "sample-ext-authz".to_string(),
                },
            ),
        ];
        let alpha = destination_scope("alpha", "reviews");
        let beta = destination_scope("beta", "ratings");
        let repeated = vec![
            alpha.clone(),
            beta.clone(),
            alpha.clone(),
            beta.clone(),
            alpha.clone(),
        ];
        assert_eq!(
            evaluate(&policies, &repeated),
            evaluate(&policies, &[alpha, beta])
        );
    }

    #[test]
    fn repeated_records_on_one_endpoint_and_routes_over_two_ports_collapse() {
        use super::{
            DestinationBackendKey, NodeWaypointRouteUpstreamConfig, destination_policy_scope_index,
        };

        // Two equal workload records behind ONE endpoint address.
        let mut slice = reviews_slice(vec![reviews_replica(0, "v1"), reviews_replica(0, "v1")]);
        // A second port on the same Service carries the same scopes.
        slice.services[0].ports = serde_json::from_value(serde_json::json!([
            {"port": 9080},
            {"port": 9443}
        ]))
        .expect("ports");
        let route: NodeWaypointRouteUpstreamConfig = serde_json::from_value(serde_json::json!({
            "id": "route-reviews",
            "namespace": "shop",
            "targets": [
                {"host": "reviews.shop", "port": 9080},
                {"host": "reviews.shop", "port": 9443}
            ]
        }))
        .expect("route upstream");
        let index = destination_policy_scope_index(&slice, &[], &[route], &[]);

        let endpoint = DestinationBackendKey::new("10.1.0.1", 9080).expect("endpoint key");
        assert_eq!(
            index.by_backend[&endpoint].len(),
            1,
            "equal records on one endpoint must not repeat its scope"
        );
        assert_eq!(
            index
                .by_upstream
                .get("shop", "route-reviews")
                .expect("route scopes")
                .len(),
            1,
            "a route over two ports of one Service evaluates its scope once"
        );
    }

    #[test]
    fn cross_namespace_clone_scopes_exclude_third_namespace_workload_entries_on_bound_service() {
        use super::{NodeWaypointRouteUpstreamConfig, destination_policy_scope_index};

        let tenant_pod: crate::modes::mesh::config::Workload =
            serde_json::from_value(serde_json::json!({
                "spiffe_id": "spiffe://cluster.local/ns/tenant/sa/orders",
                "selector": {"labels": {"app": "orders"}},
                "service_name": "orders",
                "addresses": ["10.2.0.10"],
                "trust_domain": "cluster.local",
                "namespace": "tenant"
            }))
            .expect("tenant workload");
        let legacy_we: crate::modes::mesh::config::Workload =
            serde_json::from_value(serde_json::json!({
                "spiffe_id": "spiffe://cluster.local/ns/legacy/sa/orders",
                "selector": {"labels": {"app": "orders-legacy"}},
                "service_name": "orders",
                "service_namespace": "tenant",
                "addresses": ["10.8.0.77"],
                "trust_domain": "cluster.local",
                "namespace": "legacy"
            }))
            .expect("legacy workload");
        let orders_service: crate::modes::mesh::config::MeshService =
            serde_json::from_value(serde_json::json!({
                "name": "orders",
                "namespace": "tenant",
                "ports": [{"port": 8080}],
                "workloads": [
                    {"spiffe_id": "spiffe://cluster.local/ns/tenant/sa/orders"},
                    {"spiffe_id": "spiffe://cluster.local/ns/legacy/sa/orders"}
                ]
            }))
            .expect("orders service");
        let slice = crate::modes::mesh::slice::MeshSlice {
            namespace: "default".to_string(),
            services: vec![orders_service],
            workloads: vec![tenant_pod, legacy_we],
            ..crate::modes::mesh::slice::MeshSlice::default()
        };
        let xns_clone: NodeWaypointRouteUpstreamConfig =
            serde_json::from_value(serde_json::json!({
                "id": "__mesh-out-vs-xns-upstream-deadbeef",
                "namespace": "default",
                "targets": [
                    {"host": "10.2.0.10", "port": 8080, "service_namespace": "tenant", "service_name": "orders", "service_port": 8080}
                ]
            }))
            .expect("xns clone upstream");

        let index = destination_policy_scope_index(&slice, &[], &[xns_clone], &[]);

        let ordinary_id = crate::modes::mesh::service_waypoint_l7::service_waypoint_l7_upstream_id(
            "tenant", "orders", 8080,
        );
        let ordinary_scopes = index
            .by_upstream
            .get("tenant", &ordinary_id)
            .expect("ordinary bound upstream scopes");
        assert!(
            ordinary_scopes.iter().any(|s| s.namespace == "legacy"),
            "ordinary bound Service upstream keeps the third-namespace WorkloadEntry scope"
        );
        assert!(
            ordinary_scopes.iter().any(|s| s.namespace == "tenant"),
            "ordinary bound Service upstream includes the target-namespace scope"
        );

        let clone_scopes = index
            .by_upstream
            .get("default", "__mesh-out-vs-xns-upstream-deadbeef")
            .expect("granted clone scopes");
        assert!(
            clone_scopes.iter().any(|s| s.namespace == "tenant"),
            "granted clone includes the target-namespace workload scope"
        );
        assert!(
            !clone_scopes.iter().any(|s| s.namespace == "legacy"),
            "granted clone excludes third-namespace WorkloadEntry scope so legacy DENY/RequestAuth cannot block it"
        );
    }
}
