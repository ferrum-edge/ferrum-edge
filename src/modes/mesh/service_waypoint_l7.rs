//! ServiceWaypoint L7 bound-Service targets and per-bound-Service route
//! partitions (issue #7500).
//!
//! A `ServiceWaypoint` is the L7 terminator for the Services bound to it. Every
//! HTTP-family port of a bound Service gets a route partition; for each such
//! port with reachable local-cluster backing workloads, the data plane also
//! materializes:
//!
//! * a default L7 Service upstream (`__mesh-sw-upstream-{ns}-{svc}-{port}`)
//!   holding the Service's local-cluster backing workloads over the mesh
//!   transport, and
//! * a default L7 Service route (`__mesh-sw-service-{ns}-{svc}-{port}`) that
//!   serves the Service when no carried VirtualService route matches.
//!
//! A bound Service HTTP port with no reachable local-cluster workloads keeps
//! its L7 partition without a default route or upstream so attached carried
//! routes can still match and unmatched inner HTTP requests return `503`.
//!
//! The VirtualService `http[]` routes the slice carries for the bound Services
//! are rebound onto those upstreams by the shared carried-route binding.
//!
//! This module holds what the HBONE `:15008` L7 termination (issue #7501)
//! consults, built once per configuration generation (inside the router's
//! per-epoch `HostRouteTable`), never per request:
//!
//! * [`ServiceWaypointL7TargetIndex`] classifies an outer `CONNECT` authority
//!   (`<ClusterIP>:<port>`, a Service host variant with its port, or a backing
//!   pod `<podIP>:<targetPort>`) to exactly one bound Service HTTP port, an
//!   ambiguous match, or "not an L7 target".
//! * [`ServiceWaypointL7RoutePartition`] is the route table of one bound
//!   Service port: its admitted host set, the carried routes bound to that
//!   Service, and its optional default route.
//!
//! The HBONE `:15008` L7 termination (issue #7501,
//! `crate::proxy::service_waypoint_l7_proxy`) classifies an outer `CONNECT`
//! through the index, serves the upgraded stream with an inner HTTP/1.1 and
//! HTTP/2 server, and resolves every inner request ONLY through the bound
//! Service's partition ([`ServiceWaypointL7RoutePartition::resolve`]), after
//! the inner `Host` / `:authority` passed
//! [`ServiceWaypointL7RoutePartition::admits_request_host`]. The shared route
//! lookup never serves these routes: the default L7 routes are kept out of the
//! shared route tiers entirely (`RouterCache::build_route_table`), and
//! [`super::mesh_route_admitted_for_direction`] refuses both them and every
//! carried `istio-vs-*` route on every inbound listener, so a direct request
//! on `:15008` (outside an admitted tunnel), the Sidecar `:15006` and the
//! NodeWaypoint `:15008` listeners never reach them.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use std::sync::Arc;

use crate::config::types::{GatewayConfig, Proxy};

/// Reserved id prefix of a ServiceWaypoint default L7 Service route.
pub const SERVICE_WAYPOINT_L7_ROUTE_ID_PREFIX: &str = "__mesh-sw-service-";

/// Reserved id prefix of a ServiceWaypoint default L7 Service upstream. Not a
/// prefix of [`SERVICE_WAYPOINT_L7_ROUTE_ID_PREFIX`] (or the reverse), so an
/// upstream id is never classified as a route.
pub const SERVICE_WAYPOINT_L7_UPSTREAM_ID_PREFIX: &str = "__mesh-sw-upstream-";

/// Id of the default L7 route for one bound Service port. Sanitized of `/` and
/// `.` like every other materialized mesh route id. Never parsed back into
/// namespace/name: the [`ServiceWaypointL7Binding`] records carry the identity
/// forward.
pub fn service_waypoint_l7_route_id(namespace: &str, name: &str, port: u16) -> String {
    format!("{SERVICE_WAYPOINT_L7_ROUTE_ID_PREFIX}{namespace}-{name}-{port}")
        .replace(['/', '.'], "-")
}

/// Id of the default L7 upstream for one bound Service port.
pub fn service_waypoint_l7_upstream_id(namespace: &str, name: &str, port: u16) -> String {
    format!("{SERVICE_WAYPOINT_L7_UPSTREAM_ID_PREFIX}{namespace}-{name}-{port}")
        .replace(['/', '.'], "-")
}

/// Id of the tag-free clone of a bound Service port's default L7 upstream
/// that a carried rule rewriting the authority dials when the Service is
/// reached over Sidecar mTLS (issue #7501). Keeps the default upstream's
/// prefix, so every consumer that admits a ServiceWaypoint upstream admits
/// it, and ends in `-rw`, which no default upstream id (ending in its port)
/// can.
pub fn service_waypoint_l7_rewrite_upstream_id(namespace: &str, name: &str, port: u16) -> String {
    format!(
        "{}-rw",
        service_waypoint_l7_upstream_id(namespace, name, port)
    )
}
/// Whether a proxy id names a ServiceWaypoint default L7 Service route.
/// Operator ids cannot start with `_` (resource-id validation), so only the
/// mesh materializer creates one.
pub fn is_service_waypoint_l7_route_id(id: &str) -> bool {
    id.starts_with(SERVICE_WAYPOINT_L7_ROUTE_ID_PREFIX)
}

/// Whether `proxy_id` names a ServiceWaypoint L7 route (a default L7 Service
/// route or a carried VirtualService route on a ServiceWaypoint).
///
/// Nothing may dial such a route's backends ahead of a request: capability
/// probes and pool warmup skip them, so a backend never sees a connection the
/// `:15008` per-request authorization did not admit.
pub fn service_waypoint_route_unserved(config: &GatewayConfig, proxy_id: &str) -> bool {
    if is_service_waypoint_l7_route_id(proxy_id) {
        return true;
    }
    super::config::is_virtual_service_http_route_proxy_id(proxy_id)
        && config.mesh.as_deref().is_some_and(|mesh| {
            !mesh.service_waypoint_l7_inventory.bound_services.is_empty()
                || !mesh.service_waypoint_l7_bindings.is_empty()
        })
}
/// One HTTP-family port of a Service bound to this ServiceWaypoint.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ServiceWaypointL7Target {
    pub namespace: String,
    pub service: String,
    pub service_port: u16,
}

/// The unforgeable, runtime-only provenance of one inner HTTP request served
/// inside an L7-terminated ServiceWaypoint HBONE tunnel (issue #7501).
///
/// Built ONCE per admitted outer `CONNECT`, from facts the outer tunnel
/// verified, and carried on every inner `RequestContext`
/// (`RequestContext::service_waypoint_l7`). No outer listener sets it, it is
/// never serialized, and nothing an inner request carries can change it:
///
/// * `target` pins the inner request to its bound Service's route partition;
/// * `outer_baggage` is the folded `baggage` value of the OUTER `CONNECT`, the
///   only input `mesh_authz` and `workload_metrics` evaluate a trusted HBONE
///   `source.principal` assertion from for the inner requests (an inner
///   request's own `baggage` header is application data, never an HBONE
///   identity assertion).
///
/// The verified outer peer identity itself rides the inner context as its
/// certificate principal (the outer connection's client certificate), so the
/// ordinary `spiffe_identity` / `mesh_authz` resolution applies to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceWaypointL7Context {
    pub target: ServiceWaypointL7Target,
    pub outer_baggage: Option<String>,
}

impl ServiceWaypointL7Context {
    /// The bound Service's namespace.
    pub fn bound_service_namespace(&self) -> &str {
        &self.target.namespace
    }

    /// The bound Service's name.
    pub fn bound_service_name(&self) -> &str {
        &self.target.service
    }

    /// The bound Service port the outer `CONNECT` named: the trusted request
    /// port for `match.port` / port redirects and the `destination.port`
    /// fallback when authorization has no selected destination port.
    pub fn bound_service_port(&self) -> u16 {
        self.target.service_port
    }
}
/// The materialized L7 surface of one bound Service HTTP port, back-projected
/// onto the prepared `MeshConfig` (`service_waypoint_l7_bindings`) on every
/// ServiceWaypoint apply and EMPTY on every other topology.
///
/// Built only from explicit binding evidence
/// (`MeshSlice::service_waypoint_bound_services`, this runtime's exact
/// waypoint identity), so the L7 target index can never widen the inbound
/// relay inventory: a target here is always a bound Service. A bound Service
/// HTTP port with no reachable local-cluster backing workload (for example a
/// virtual frontend Service routed exclusively by a `VirtualService`) still
/// carries a binding with `route_id: None` and `upstream_id: None` so outer
/// `CONNECT` terminates HTTP and dispatches through any attached carried
/// routes, failing closed with `503` when no carried route matches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceWaypointL7Binding {
    pub target: ServiceWaypointL7Target,
    /// Id of the default L7 route ([`service_waypoint_l7_route_id`]), or
    /// `None` when the bound Service HTTP port has no reachable backing
    /// workloads.
    pub route_id: Option<String>,
    /// Id of the default L7 upstream ([`service_waypoint_l7_upstream_id`]), or
    /// `None` when the bound Service HTTP port has no reachable backing
    /// workloads.
    pub upstream_id: Option<String>,
    /// The Service's canonical host variants (ASCII-lowercase, no trailing
    /// dot): the short name, `<svc>.<ns>`, `<svc>.<ns>.svc` and the FQDN.
    pub hosts: Vec<String>,
    /// The Service's ClusterIP addresses (canonical form).
    pub service_addresses: Vec<IpAddr>,
    /// `(backing pod address, resolved target port)` pairs (canonical form).
    pub backing_endpoints: Vec<(IpAddr, u16)>,
    /// `(backing workload hostname, resolved target port)` pairs for non-IP
    /// WorkloadEntry addresses (ASCII-lowercase, no trailing dot).
    pub backing_host_endpoints: Vec<(String, u16)>,
}

/// One Service bound to this ServiceWaypoint, reachable or not, with its
/// canonical host variants. Host ownership for every route partition is read
/// from this full inventory, so a bound Service with no reachable HTTP port
/// still owns its hosts (no other partition admits them).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceWaypointBoundService {
    pub namespace: String,
    pub service: String,
    /// Canonical host variants (ASCII-lowercase, no trailing dot).
    pub hosts: Vec<String>,
}

/// The control plane's admission of one carried route for one bound Service
/// (`MeshHttpRouteSet::service_waypoint_attachments`): the route's host names
/// the Service and the owner/`exportTo` rule admits the route for it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ServiceWaypointRouteAttachment {
    pub route_namespace: String,
    pub route_id: String,
    pub service_namespace: String,
    pub service_name: String,
}

/// The bound-Service inventory and the admitted route attachments of one
/// ServiceWaypoint generation, back-projected onto the prepared `MeshConfig`
/// (`service_waypoint_l7_inventory`) beside the L7 bindings. Empty outside a
/// ServiceWaypoint.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ServiceWaypointL7Inventory {
    pub bound_services: Vec<ServiceWaypointBoundService>,
    pub route_attachments: Vec<ServiceWaypointRouteAttachment>,
    /// Backing `(pod IP, resolved targetPort)` endpoints owned by stream-family
    /// (non-HTTP-family) ports of bound Services. Used by
    /// [`ServiceWaypointL7TargetIndex`] so a backing endpoint shared by an HTTP
    /// binding and a stream-family binding is refused as `Ambiguous` rather
    /// than misclassified as HTTP, while unambiguous stream endpoints stay
    /// `NotL7Target` on the L4 relay.
    pub stream_backing_endpoints: Vec<(IpAddr, u16)>,
    /// Backing `(workload hostname, resolved targetPort)` endpoints owned by
    /// stream-family (TCP) ports of bound Services, matching the same
    /// ambiguity rule as [`Self::stream_backing_endpoints`].
    pub stream_backing_host_endpoints: Vec<(String, u16)>,
}

/// What an outer HBONE `CONNECT` authority resolves to against the bound
/// Services' HTTP-family ports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceWaypointConnectMode {
    /// Exactly one bound Service HTTP port: terminate HTTP inside the tunnel
    /// and dispatch through that port's route partition (issue #7501). The
    /// target is the generation's own shared record, so a classification
    /// allocates nothing.
    TerminateL7(Arc<ServiceWaypointL7Target>),
    /// The authority maps to more than one bound Service HTTP port (for
    /// example a backing pod `address:port` two bound Services share). Must
    /// be refused before any upgrade; never guessed.
    Ambiguous,
    /// Not an HTTP-family port of a bound Service: the existing L4 relay path
    /// (and its open-relay guard) decides, unchanged.
    NotL7Target,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum IndexedTarget {
    Target(Arc<ServiceWaypointL7Target>),
    Ambiguous,
}

impl IndexedTarget {
    fn mode(&self) -> ServiceWaypointConnectMode {
        match self {
            Self::Target(target) => ServiceWaypointConnectMode::TerminateL7(Arc::clone(target)),
            Self::Ambiguous => ServiceWaypointConnectMode::Ambiguous,
        }
    }

    fn merge(&mut self, target: &Arc<ServiceWaypointL7Target>) {
        if let Self::Target(existing) = self
            && **existing != **target
        {
            *self = Self::Ambiguous;
        }
    }
}

fn insert_indexed<K: std::hash::Hash + Eq>(
    map: &mut HashMap<K, IndexedTarget>,
    key: K,
    target: &Arc<ServiceWaypointL7Target>,
) {
    map.entry(key)
        .and_modify(|existing| existing.merge(target))
        .or_insert_with(|| IndexedTarget::Target(Arc::clone(target)));
}

/// Immutable classification of outer `CONNECT` authorities to bound Service
/// HTTP-family ports, built once per configuration generation from
/// [`ServiceWaypointL7Binding`]s. Lookups take no lock and allocate nothing
/// for a canonical host.
#[derive(Debug, Default)]
pub struct ServiceWaypointL7TargetIndex {
    by_address: HashMap<(IpAddr, u16), IndexedTarget>,
    by_host: HashMap<String, Vec<(u16, IndexedTarget)>>,
    live: BTreeSet<ServiceWaypointL7Target>,
}

impl ServiceWaypointL7TargetIndex {
    /// Build the index from the generation's back-projected bindings.
    pub fn from_bindings(bindings: &[ServiceWaypointL7Binding]) -> Self {
        Self::from_bindings_with_inventory(bindings, &[], &[])
    }

    /// Build the index from the generation's back-projected HTTP-family
    /// bindings plus IP stream-family backing endpoints owned by bound Services.
    pub fn from_bindings_with_stream_endpoints(
        bindings: &[ServiceWaypointL7Binding],
        stream_backing_endpoints: &[(IpAddr, u16)],
    ) -> Self {
        Self::from_bindings_with_inventory(bindings, stream_backing_endpoints, &[])
    }

    /// Build the index from the generation's back-projected HTTP-family
    /// bindings plus IP and hostname stream-family backing endpoints owned by
    /// bound Services. Service addresses/aliases and backing endpoints are
    /// merged into the same IP and host indices so a Service alias or IP can
    /// never mask a conflicting HTTP or TCP backing-endpoint claim: any
    /// destination claimed by two distinct HTTP targets or by both an HTTP
    /// target and a stream-family port becomes
    /// [`ServiceWaypointConnectMode::Ambiguous`], while an unambiguous
    /// stream-family endpoint stays `NotL7Target` (L4 relay).
    pub fn from_bindings_with_inventory(
        bindings: &[ServiceWaypointL7Binding],
        stream_backing_endpoints: &[(IpAddr, u16)],
        stream_backing_host_endpoints: &[(String, u16)],
    ) -> Self {
        let mut index = Self::default();
        let insert_host = |by_host: &mut HashMap<String, Vec<(u16, IndexedTarget)>>,
                           host: String,
                           port: u16,
                           target: &Arc<ServiceWaypointL7Target>| {
            let ports = by_host.entry(host).or_default();
            match ports.iter_mut().find(|(p, _)| *p == port) {
                Some((_, existing)) => existing.merge(target),
                None => ports.push((port, IndexedTarget::Target(Arc::clone(target)))),
            }
        };
        for binding in bindings {
            let target = &Arc::new(binding.target.clone());
            index.live.insert(binding.target.clone());
            for address in &binding.service_addresses {
                insert_indexed(
                    &mut index.by_address,
                    (address.to_canonical(), target.service_port),
                    target,
                );
            }
            for (address, port) in &binding.backing_endpoints {
                insert_indexed(
                    &mut index.by_address,
                    (address.to_canonical(), *port),
                    target,
                );
            }
            for (raw_host, port) in &binding.backing_host_endpoints {
                let host = canonical_host(raw_host);
                if !host.is_empty() {
                    insert_host(&mut index.by_host, host, *port, target);
                }
            }
            for host in &binding.hosts {
                let host = canonical_host(host);
                if !host.is_empty() {
                    insert_host(&mut index.by_host, host, target.service_port, target);
                }
            }
        }
        for &(address, port) in stream_backing_endpoints {
            if let Some(existing) = index.by_address.get_mut(&(address.to_canonical(), port)) {
                *existing = IndexedTarget::Ambiguous;
            }
        }
        for (raw_host, port) in stream_backing_host_endpoints {
            let host = canonical_host(raw_host);
            if let Some(ports) = index.by_host.get_mut(&host)
                && let Some((_, existing)) = ports.iter_mut().find(|(p, _)| *p == *port)
            {
                *existing = IndexedTarget::Ambiguous;
            }
        }
        index
    }

    /// Classify an outer `CONNECT` authority `host:port`. `host` may be a
    /// bracketed or bare IP literal, a Service host, or a declared backing
    /// workload hostname; a host is compared ASCII-case-insensitively without
    /// a trailing dot.
    pub fn classify_authority(&self, host: &str, port: u16) -> ServiceWaypointConnectMode {
        let (bare, bracketed_ipv6) = if let Some(inner) = host
            .strip_prefix('[')
            .and_then(|inner| inner.strip_suffix(']'))
        {
            match inner.parse::<std::net::Ipv6Addr>() {
                Ok(address) => (inner, Some(IpAddr::V6(address))),
                Err(_) => return ServiceWaypointConnectMode::NotL7Target,
            }
        } else {
            (host, None)
        };
        // ServiceWaypoint loopback CONNECT authorities (loopback IP literals,
        // `localhost`, and `*.localhost`) must always fail closed through the
        // relay destination guard, never receiving a `200` L7 tunnel even if a
        // bound Service lists a loopback IP or hostname.
        if super::config::inbound_relay_host_is_loopback_namespace(bare) {
            return ServiceWaypointConnectMode::NotL7Target;
        }
        if let Some(address) = bracketed_ipv6.or_else(|| bare.parse::<IpAddr>().ok()) {
            let key = (address.to_canonical(), port);
            return self
                .by_address
                .get(&key)
                .map_or(ServiceWaypointConnectMode::NotL7Target, IndexedTarget::mode);
        }
        let trimmed = bare.strip_suffix('.').unwrap_or(bare);
        let lookup = |candidate: &str| {
            self.by_host.get(candidate).and_then(|ports| {
                ports
                    .iter()
                    .find(|(candidate_port, _)| *candidate_port == port)
                    .map(|(_, indexed)| indexed.mode())
            })
        };
        let found = if trimmed.bytes().any(|byte| byte.is_ascii_uppercase()) {
            lookup(&trimmed.to_ascii_lowercase())
        } else {
            lookup(trimmed)
        };
        found.unwrap_or(ServiceWaypointConnectMode::NotL7Target)
    }

    /// Whether `target` is still a bound Service HTTP port in this
    /// generation (the admission fence's bound-Service liveness check).
    pub fn contains(&self, target: &ServiceWaypointL7Target) -> bool {
        self.live.contains(target)
    }

    /// Every bound Service HTTP port this generation terminates, in order.
    pub fn targets(&self) -> impl Iterator<Item = &ServiceWaypointL7Target> {
        self.live.iter()
    }

    pub fn is_empty(&self) -> bool {
        self.live.is_empty()
    }
}

/// The carried-route router of one partition: a dedicated route table over the
/// partition's carried routes only, built once per generation, so an inner
/// request is matched with exactly the shared router's host-tier, prefix,
/// exact (`=`) and regex (`~`) semantics without ever consulting a route of
/// another bound Service.
#[derive(Clone)]
struct PartitionRouter(Arc<crate::router_cache::RouterCache>);

impl std::fmt::Debug for PartitionRouter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PartitionRouter")
            .field("routes", &self.0.route_count())
            .finish()
    }
}

/// Route-cache capacity of one partition router: one partition carries at
/// most the routes of one Service, so a small bounded cache suffices.
const PARTITION_ROUTER_CACHE_ENTRIES: usize = 256;
/// Shard count of one partition router's caches (power of two, >= 2).
const PARTITION_ROUTER_SHARDS: usize = 2;
/// Parse an authority host (bare IPv4, bare IPv6, or bracketed `[IPv6]`) into
/// its canonical [`IpAddr`] (`::ffff:a.b.c.d` folded to `a.b.c.d`).
fn parse_authority_host_ip(host: &str) -> Option<IpAddr> {
    let trimmed = host.trim();
    let bare = trimmed
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(trimmed);
    bare.parse::<IpAddr>().ok().map(|ip| ip.to_canonical())
}

/// The route table of one bound Service HTTP port.
#[derive(Debug, Clone)]
pub struct ServiceWaypointL7RoutePartition {
    pub target: ServiceWaypointL7Target,
    /// Host names an inner request on this Service may carry (canonical): the
    /// Service's host variants plus every host a carried route bound to this
    /// Service declares, except a host that names ANOTHER bound Service (an
    /// inner `Host` for Service B inside a tunnel to Service A is a host
    /// mismatch, never a route to B).
    pub admitted_hosts: Vec<String>,
    /// Non-ambiguous canonical IPv4 and IPv6 cluster IP addresses of THIS bound
    /// Service (issue #7538 F4). Admitted as inner `Host` literals (bare or
    /// bracketed IPv6) and mapped onto `canonical_service_host` when resolving
    /// carried routes, while another bound Service's IP remains refused.
    pub service_addresses: Vec<IpAddr>,
    /// Canonical Service FQDN used to resolve carried routes when an admitted
    /// inner request addresses this Service by an IPv4/IPv6 cluster IP literal.
    canonical_service_host: Option<String>,
    /// Carried VirtualService/GAMMA routes the control plane attached to this
    /// Service (`ServiceWaypointRouteAttachment`) that survived the data
    /// plane's binding, in configuration order. They shadow the default route
    /// on the paths they match.
    pub carried_routes: Vec<Arc<Proxy>>,
    /// The default L7 Service route, used when no carried route matches, or
    /// `None` when the bound Service HTTP port has no reachable backing
    /// workloads.
    pub default_route: Option<Arc<Proxy>>,
    /// Router over `carried_routes` only; `None` when the partition carries
    /// none.
    carried_router: Option<PartitionRouter>,
}

impl ServiceWaypointL7RoutePartition {
    /// Whether an inner request host (port already stripped) belongs to this
    /// bound Service.
    ///
    /// Numeric IP authorities (IPv4, bare or bracketed IPv6, IPv4-mapped IPv6)
    /// ALWAYS go through the canonical, port-aware collision-filtered
    /// `service_addresses` list — never `admitted_hosts` — so a shared IPv4 or
    /// IPv6 VIP can never bypass collision checks via a carried route's host
    /// list (issue #7538).
    pub fn admits_host(&self, host: &str) -> bool {
        let trimmed = host.strip_suffix('.').unwrap_or(host);
        if let Some(ip) = parse_authority_host_ip(trimmed) {
            return self.service_addresses.contains(&ip);
        }
        self.admitted_hosts
            .iter()
            .any(|admitted| admitted.eq_ignore_ascii_case(trimmed))
    }

    /// Whether an inner request may be served by this bound Service at all
    /// (issue #7501 host pinning): its normalized `Host` / `:authority` host
    /// must be one this Service admits, and an explicit authority port must be
    /// the bound Service port the outer `CONNECT` named. A request with no
    /// host at all is refused (fail closed): it cannot be shown to address
    /// this Service.
    pub fn admits_request_host(&self, host: Option<&str>, authority_port: Option<u16>) -> bool {
        let Some(host) = host else {
            return false;
        };
        if authority_port.is_some_and(|port| port != self.target.service_port) {
            return false;
        }
        self.admits_host(host)
    }

    /// Resolve an admitted inner request to a route of THIS partition only:
    /// the carried VirtualService/GAMMA route matching `host` and `path`
    /// (shared router semantics), else the bound Service's default L7 route if
    /// it has reachable backing workloads. Never a route of another bound
    /// Service, never a route of the shared table.
    pub fn resolve(&self, host: &str, path: &str) -> Option<crate::router_cache::RouteMatch> {
        let trimmed = host.strip_suffix('.').unwrap_or(host);
        if let Some(ip) = parse_authority_host_ip(trimmed) {
            if !self.service_addresses.contains(&ip) {
                return None;
            }
            if let Some(router) = self.carried_router.as_ref()
                && let Some(canonical_host) = self.canonical_service_host.as_deref()
                && let Some(matched) = router.0.find_proxy(Some(canonical_host), path)
            {
                return Some(matched);
            }
            let default_route = self.default_route.as_ref()?;
            return Some(crate::router_cache::RouteMatch {
                proxy: Arc::clone(default_route),
                path_params: Vec::new(),
                matched_prefix_len: default_route.listen_path.as_deref().map_or(0, str::len),
            });
        }
        if let Some(router) = self.carried_router.as_ref()
            && let Some(matched) = router.0.find_proxy(Some(host), path)
        {
            return Some(matched);
        }
        let default_route = self.default_route.as_ref()?;
        Some(crate::router_cache::RouteMatch {
            proxy: Arc::clone(default_route),
            path_params: Vec::new(),
            matched_prefix_len: default_route.listen_path.as_deref().map_or(0, str::len),
        })
    }
    /// Number of carried VirtualService routes bound to this Service port.
    pub fn virtual_service_route_count(&self) -> usize {
        self.carried_routes.len()
    }
}

/// Operator view of one bound Service across its HTTP-family ports, for
/// `GET /service-waypoint/services`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ServiceWaypointL7ServiceSummary {
    /// Bound Service HTTP-family ports in the L7 target index (with a
    /// materialized default L7 route or an unbacked L7 partition), ascending.
    pub l7_http_ports: Vec<u16>,
    /// Distinct materialized VirtualService route proxies attached to the
    /// Service (not authored `http[]` entries: one entry with several
    /// matches can materialize several route proxies).
    pub virtual_service_route_count: usize,
}

/// Everything the ServiceWaypoint L7 path needs from one configuration
/// generation: the target index and the per-bound-Service route partitions.
#[derive(Debug, Default)]
pub struct ServiceWaypointL7Routes {
    index: ServiceWaypointL7TargetIndex,
    partitions: BTreeMap<ServiceWaypointL7Target, ServiceWaypointL7RoutePartition>,
}

fn canonical_host(host: &str) -> String {
    host.trim().trim_end_matches('.').to_ascii_lowercase()
}

impl ServiceWaypointL7Routes {
    /// Build from a prepared configuration. Empty unless the configuration is
    /// a ServiceWaypoint generation with back-projected bindings. Cold path:
    /// runs once per route-table build.
    pub fn build(config: &GatewayConfig) -> Self {
        let Some(mesh) = config.mesh.as_deref() else {
            return Self::default();
        };
        let bindings = &mesh.service_waypoint_l7_bindings;
        if bindings.is_empty() {
            return Self::default();
        }
        let inventory = &mesh.service_waypoint_l7_inventory;
        let index = ServiceWaypointL7TargetIndex::from_bindings_with_inventory(
            bindings,
            &inventory.stream_backing_endpoints,
            &inventory.stream_backing_host_endpoints,
        );
        // Every bound Service's host variants (reachable or not), keyed to
        // the Service, so a carried route host naming another bound Service
        // is never admitted on this one.
        let mut host_owner: HashMap<&str, (&str, &str)> = HashMap::new();
        for service in &inventory.bound_services {
            for host in &service.hosts {
                host_owner.insert(
                    host.as_str(),
                    (service.namespace.as_str(), service.service.as_str()),
                );
            }
        }
        for binding in bindings {
            for host in &binding.hosts {
                host_owner.entry(host.as_str()).or_insert((
                    binding.target.namespace.as_str(),
                    binding.target.service.as_str(),
                ));
            }
        }
        let mut partitions = BTreeMap::new();
        for binding in bindings {
            let target = &binding.target;
            let default_route =
                match binding.route_id.as_deref() {
                    Some(route_id) => {
                        let Some(proxy) = config.proxies.iter().find(|proxy| {
                            proxy.namespace == target.namespace && proxy.id == route_id
                        }) else {
                            continue;
                        };
                        Some(Arc::new(proxy.clone()))
                    }
                    None => None,
                };
            let attached: BTreeSet<(&str, &str)> = inventory
                .route_attachments
                .iter()
                .filter(|attachment| {
                    attachment.service_namespace == target.namespace
                        && attachment.service_name == target.service
                })
                .map(|attachment| {
                    (
                        attachment.route_namespace.as_str(),
                        attachment.route_id.as_str(),
                    )
                })
                .collect();
            let mut carried_routes: Vec<Arc<Proxy>> = config
                .proxies
                .iter()
                .filter(|proxy| {
                    attached.contains(&(proxy.namespace.as_str(), proxy.id.as_str()))
                        && super::config::is_virtual_service_http_route_proxy_id(&proxy.id)
                        && !proxy.dispatch_kind.is_stream()
                })
                .map(|proxy| Arc::new(proxy.clone()))
                .collect();
            // Issue #7538: a bound Service's L7 partition never serves both a
            // surviving Istio VirtualService and a GAMMA HTTPRoute/GRPCRoute.
            // Evaluated here AFTER `rebind_virtual_service_http_routes` so only
            // a VirtualService that survived subscriber scope AND live backend
            // binding suppresses GAMMA; a scaled-to-zero or refused
            // VirtualService preserves the valid GAMMA route.
            if carried_routes
                .iter()
                .any(|proxy| !super::config::is_gamma_http_route_proxy_id(&proxy.id))
            {
                carried_routes
                    .retain(|proxy| !super::config::is_gamma_http_route_proxy_id(&proxy.id));
            }
            let mut admitted_hosts: BTreeSet<String> = binding
                .hosts
                .iter()
                .filter(|host| parse_authority_host_ip(host).is_none())
                .cloned()
                .collect();
            for route in &carried_routes {
                for host in &route.hosts {
                    let host = canonical_host(host);
                    if parse_authority_host_ip(&host).is_some() {
                        // Numeric IP authorities (IPv4/IPv6/mapped) always go
                        // through the collision-filtered `service_addresses`
                        // check, never `admitted_hosts` (issue #7538).
                        continue;
                    }
                    let other_bound_service =
                        host_owner
                            .get(host.as_str())
                            .is_some_and(|(namespace, service)| {
                                *namespace != target.namespace || *service != target.service
                            });
                    if !host.is_empty() && !other_bound_service {
                        admitted_hosts.insert(host);
                    }
                }
            }
            // A dedicated route table over the carried routes only. Built from
            // a configuration with no `mesh` block, so it can never build
            // partitions of its own. Expand any carried route whose hosts name
            // THIS bound Service to cover all canonical aliases of the Service
            // (short name, `<svc>.<ns>`, `<svc>.<ns>.svc`, FQDN) so an inner
            // request carrying any admitted alias selects the bound
            // VirtualService instead of falling through to `default_route`.
            let service_aliases: BTreeSet<String> = binding
                .hosts
                .iter()
                .map(|host| canonical_host(host))
                .filter(|host| !host.is_empty())
                .collect();
            // Reserve every explicit `(host, path_key)` pair declared across
            // the partition's carried routes before alias expansion so
            // expanding one carried route across unclaimed Service aliases can
            // never shadow another carried route's explicit host at the same
            // path.
            let mut explicit_host_paths: BTreeSet<(String, &str)> = BTreeSet::new();
            for route in &carried_routes {
                let path_key = route.listen_path.as_deref().unwrap_or("/");
                for host in &route.hosts {
                    let host = canonical_host(host);
                    if !host.is_empty() {
                        explicit_host_paths.insert((host, path_key));
                    }
                }
            }
            let carried_router = (!carried_routes.is_empty()).then(|| {
                let carried_config = GatewayConfig {
                    proxies: carried_routes
                        .iter()
                        .map(|route| {
                            let mut cloned = route.as_ref().clone();
                            let path_key = route.listen_path.as_deref().unwrap_or("/");
                            let names_this_service = cloned
                                .hosts
                                .iter()
                                .any(|host| service_aliases.contains(&canonical_host(host)));
                            if names_this_service {
                                let mut seen: BTreeSet<String> = cloned
                                    .hosts
                                    .iter()
                                    .map(|host| canonical_host(host))
                                    .collect();
                                for alias in &service_aliases {
                                    if !explicit_host_paths.contains(&(alias.clone(), path_key))
                                        && seen.insert(alias.clone())
                                    {
                                        cloned.hosts.push(alias.clone());
                                    }
                                }
                            }
                            cloned
                        })
                        .collect(),
                    ..GatewayConfig::default()
                };
                PartitionRouter(Arc::new(
                    crate::router_cache::RouterCache::with_shard_amount(
                        &carried_config,
                        PARTITION_ROUTER_CACHE_ENTRIES,
                        PARTITION_ROUTER_SHARDS,
                    ),
                ))
            });
            let service_addresses: Vec<IpAddr> = binding
                .service_addresses
                .iter()
                .map(|raw| raw.to_canonical())
                .filter(|ip| {
                    matches!(
                        index.by_address.get(&(*ip, target.service_port)),
                        Some(IndexedTarget::Target(unique))
                            if unique.namespace == target.namespace
                                && unique.service == target.service
                    )
                })
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            let canonical_service_host = binding
                .hosts
                .iter()
                .map(|host| canonical_host(host))
                .filter(|host| !host.is_empty())
                .max_by_key(|host| host.len());
            partitions.insert(
                target.clone(),
                ServiceWaypointL7RoutePartition {
                    target: target.clone(),
                    admitted_hosts: admitted_hosts.into_iter().collect(),
                    service_addresses,
                    canonical_service_host,
                    carried_routes,
                    default_route,
                    carried_router,
                },
            );
        }
        Self { index, partitions }
    }

    /// The outer `CONNECT` target index.
    pub fn index(&self) -> &ServiceWaypointL7TargetIndex {
        &self.index
    }

    /// The route partition of one bound Service port.
    pub fn partition(
        &self,
        target: &ServiceWaypointL7Target,
    ) -> Option<&ServiceWaypointL7RoutePartition> {
        self.partitions.get(target)
    }

    /// Every route partition, ordered by target.
    pub fn partitions(&self) -> impl Iterator<Item = &ServiceWaypointL7RoutePartition> {
        self.partitions.values()
    }

    pub fn is_empty(&self) -> bool {
        self.partitions.is_empty() && self.index.is_empty()
    }

    /// Operator summary of one bound Service: its L7 HTTP ports and the
    /// distinct carried VirtualService routes bound to it. A Service with no
    /// partition reports no L7 port and no route.
    pub fn service_summary(
        &self,
        namespace: &str,
        service: &str,
    ) -> ServiceWaypointL7ServiceSummary {
        let mut l7_http_ports = Vec::new();
        let mut routes: BTreeSet<(&str, &str)> = BTreeSet::new();
        for partition in self.partitions.values().filter(|partition| {
            partition.target.namespace == namespace && partition.target.service == service
        }) {
            l7_http_ports.push(partition.target.service_port);
            routes.extend(
                partition
                    .carried_routes
                    .iter()
                    .map(|route| (route.namespace.as_str(), route.id.as_str())),
            );
        }
        l7_http_ports.sort_unstable();
        l7_http_ports.dedup();
        ServiceWaypointL7ServiceSummary {
            l7_http_ports,
            virtual_service_route_count: routes.len(),
        }
    }
}

#[cfg(test)]
mod alias_expansion_tests {
    use super::*;
    use crate::modes::mesh::config::MeshConfig;

    #[test]
    fn alias_expansion_does_not_shadow_explicit_carried_route_host() {
        let target = ServiceWaypointL7Target {
            namespace: "shop".to_string(),
            service: "reviews".to_string(),
            service_port: 9080,
        };
        let short_proxy: Proxy = serde_json::from_value(serde_json::json!({
            "id": "istio-vs-shop-short-0",
            "namespace": "shop",
            "hosts": ["reviews"],
            "listen_path": "/api",
            "backend_host": "127.0.0.1",
            "backend_port": 9081
        }))
        .expect("short host proxy");
        let fqdn_proxy: Proxy = serde_json::from_value(serde_json::json!({
            "id": "istio-vs-shop-fqdn-0",
            "namespace": "shop",
            "hosts": ["reviews.shop.svc.cluster.local"],
            "listen_path": "/api",
            "backend_host": "127.0.0.1",
            "backend_port": 9082
        }))
        .expect("fqdn host proxy");
        let hosts = vec![
            "reviews".to_string(),
            "reviews.shop".to_string(),
            "reviews.shop.svc".to_string(),
            "reviews.shop.svc.cluster.local".to_string(),
        ];
        let mut mesh = MeshConfig::default();
        mesh.service_waypoint_l7_bindings
            .push(ServiceWaypointL7Binding {
                target: target.clone(),
                route_id: None,
                upstream_id: None,
                hosts: hosts.clone(),
                service_addresses: Vec::new(),
                backing_endpoints: Vec::new(),
                backing_host_endpoints: Vec::new(),
            });
        mesh.service_waypoint_l7_inventory
            .bound_services
            .push(ServiceWaypointBoundService {
                namespace: "shop".to_string(),
                service: "reviews".to_string(),
                hosts,
            });
        for route_id in ["istio-vs-shop-short-0", "istio-vs-shop-fqdn-0"] {
            mesh.service_waypoint_l7_inventory.route_attachments.push(
                ServiceWaypointRouteAttachment {
                    route_namespace: "shop".to_string(),
                    route_id: route_id.to_string(),
                    service_namespace: "shop".to_string(),
                    service_name: "reviews".to_string(),
                },
            );
        }
        let config = GatewayConfig {
            mesh: Some(Box::new(mesh)),
            proxies: vec![short_proxy, fqdn_proxy],
            ..GatewayConfig::default()
        };

        let routes = ServiceWaypointL7Routes::build(&config);
        let partition = routes.partition(&target).expect("service partition");

        let short_match = partition
            .resolve("reviews", "/api")
            .expect("explicit short host resolves");
        assert_eq!(short_match.proxy.id, "istio-vs-shop-short-0");

        let fqdn_match = partition
            .resolve("reviews.shop.svc.cluster.local", "/api")
            .expect("explicit fqdn host resolves without being shadowed");
        assert_eq!(fqdn_match.proxy.id, "istio-vs-shop-fqdn-0");

        let alias_match = partition
            .resolve("reviews.shop.svc", "/api")
            .expect("unclaimed service alias still expands");
        assert_eq!(alias_match.proxy.id, "istio-vs-shop-short-0");
    }
}
