//! Which local ports a VirtualService `tcp[]` / `tls[]` route may listen on.
//!
//! Each such route becomes a stream proxy with its own `listen_port`, picked
//! without knowing which ports are in use where the route lands. This module
//! is the boundary between the carried routes and the sockets this process
//! opens.
//!
//! - A route that this process can never select, because it names other
//!   gateways than the configured one, opens no listener and holds no port.
//! - A route never claims a port this process already listens on or reserves
//!   ([`MeshRuntimeConfig::process_listener_ports`]).
//! - In a Sidecar, a route never claims a port the co-located workload serves
//!   ([`workload_served_ports`]), and its listener accepts connections from
//!   inside the pod only (loopback bind).
//! - A route never shares a port with a listener from another source, nor a
//!   `tcp[]` route with a `tls[]` route.
//!
//! Only the affected routes are left out. The rest of the slice, policy
//! included, applies unchanged.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::net::{IpAddr, Ipv4Addr};

use tracing::{info, warn};

use super::config::{MeshService, Workload};
use super::slice::{MeshSlice, resolve_local_workloads, workload_has_local_identity};
use super::{MeshRuntimeConfig, MeshTopology};
use crate::config::conf_file::resolve_ferrum_var;
use crate::config::types::{DispatchKind, GatewayConfig, Proxy, validate_resource_id};
use crate::proxy::stream_match::{
    ISTIO_VS_L4_PROXY_ID_PREFIX, ISTIO_VS_L4_UPSTREAM_ID_PREFIX, MESH_GATEWAY_TOKEN,
    is_unselectable_virtual_service_l4_route,
};
use crate::startup::{quoted_config_value, sanitize_startup_scalar};

/// Env var naming the ports the co-located workload serves. The sidecar
/// injector fills it from the pod spec.
pub const WORKLOAD_PORTS_ENV: &str = "FERRUM_MESH_WORKLOAD_PORTS";

/// [`WORKLOAD_PORTS_ENV`] value stating that the workload serves no port.
const NO_WORKLOAD_PORTS: &str = "none";

/// Parse a [`WORKLOAD_PORTS_ENV`] value: comma-separated ports, or `none` for
/// a workload that serves none. An empty value means "not stated" (`None`),
/// which is different from "serves none".
pub fn parse_workload_ports(raw: &str) -> Result<Option<BTreeSet<u16>>, String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Ok(None);
    }
    if raw.eq_ignore_ascii_case(NO_WORKLOAD_PORTS) {
        return Ok(Some(BTreeSet::new()));
    }
    raw.split(',')
        .map(|entry| {
            let entry = entry.trim();
            entry
                .parse::<u16>()
                .ok()
                .filter(|port| *port != 0)
                .ok_or_else(|| {
                    format!(
                        "{WORKLOAD_PORTS_ENV}: invalid entry {}; expected a port in 1-65535, or \
                         {NO_WORKLOAD_PORTS:?} alone",
                        quoted_config_value(WORKLOAD_PORTS_ENV, entry)
                    )
                })
        })
        .collect::<Result<BTreeSet<u16>, String>>()
        .map(Some)
}

/// Render ports so that [`parse_workload_ports`] reads the same set back.
pub fn format_workload_ports(ports: &BTreeSet<u16>) -> String {
    if ports.is_empty() {
        return NO_WORKLOAD_PORTS.to_string();
    }
    ports
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

/// The workload ports stated in [`WORKLOAD_PORTS_ENV`], `None` when unset.
pub fn workload_ports_from_env() -> Result<Option<BTreeSet<u16>>, String> {
    match resolve_ferrum_var(WORKLOAD_PORTS_ENV) {
        Some(raw) => parse_workload_ports(&raw),
        None => Ok(None),
    }
}

/// The ports the workload behind this Sidecar serves, or `None` when nothing
/// describes that workload yet.
///
/// The union of every source that names one:
/// - `declared`, the ports stated in [`WORKLOAD_PORTS_ENV`];
/// - the workload's own record in the slice and the target ports of the
///   Services that select it;
/// - the listener and endpoint ports of its Sidecar `ingress[]`.
///
/// The control plane publishes a pod only once it is Ready, so a starting
/// sidecar usually has no record of its own workload, and the only record with
/// its identity can be that of another workload sharing the service account.
/// With declared ports, a record that lists a port outside them is therefore
/// not taken for this workload's own, unless it lists every declared port too
/// (a container added to the pod after injection) or `FERRUM_MESH_WORKLOAD_LABELS`
/// selected it. When no own record is left, the target ports of the
/// namespace's Services that could select this workload count as well, except
/// ports another workload with the same identity declares: those belong to
/// that one. With no declared ports, every same-identity record counts.
#[doc(hidden)]
pub fn workload_served_ports(
    runtime: &MeshRuntimeConfig,
    mesh_slice: &MeshSlice,
    declared: Option<&BTreeSet<u16>>,
) -> Option<BTreeSet<u16>> {
    let mut ports = declared.cloned().unwrap_or_default();
    for listener in &mesh_slice.local_ingress_listeners {
        ports.insert(listener.port);
        if listener.endpoint_unix_path.is_none() {
            ports.insert(listener.endpoint_port);
        }
    }

    let mut known = declared.is_some();
    if let Some(local_spiffe) = runtime.workload_spiffe_id.as_deref() {
        let (workloads, services) = match mesh_slice.local_inbound_workloads.as_deref() {
            Some(local) => (local, mesh_slice.local_inbound_services.as_slice()),
            None => (
                mesh_slice.workloads.as_slice(),
                mesh_slice.services.as_slice(),
            ),
        };
        let local_cluster = mesh_slice
            .multi_cluster
            .as_ref()
            .and_then(|multi_cluster| multi_cluster.local_cluster.as_deref());
        let resolved = resolve_local_workloads(
            workloads,
            local_spiffe,
            &mesh_slice.labels,
            mesh_slice.labels_ambiguous,
            services,
            local_cluster,
        );
        // A pod record also lists the container ports of the injected sidecar.
        let process_ports = runtime.process_listener_ports();
        let describes_this_pod = |workload: &Workload, declared: &BTreeSet<u16>| {
            let lists_only_known_ports = workload
                .ports
                .iter()
                .all(|port| declared.contains(&port.port) || process_ports.contains(&port.port));
            let lists_every_declared_port = declared
                .iter()
                .all(|declared| workload.ports.iter().any(|port| port.port == *declared));
            lists_only_known_ports || (!declared.is_empty() && lists_every_declared_port)
        };
        let own: Vec<&Workload> = resolved
            .into_iter()
            .filter(|workload| {
                !runtime.workload_labels.is_empty()
                    || declared.is_none_or(|declared| describes_this_pod(workload, declared))
            })
            .collect();
        if !own.is_empty() {
            known = true;
            for workload in own {
                add_workload_ports(&mut ports, workload, services);
            }
        } else {
            // `local_inbound_workloads` is empty when the identity is
            // ambiguous, so read the unnarrowed inventory here.
            let same_identity: Vec<&Workload> = mesh_slice
                .workloads
                .iter()
                .chain(workloads)
                .filter(|workload| {
                    workload_has_local_identity(workload, local_spiffe, local_cluster)
                })
                .collect();
            if declared.is_some() {
                add_undeclared_service_targets(
                    &mut ports,
                    &runtime.namespace,
                    local_spiffe,
                    &mesh_slice.services,
                    &same_identity,
                );
            } else {
                known = !same_identity.is_empty();
                for workload in same_identity {
                    add_workload_ports(&mut ports, workload, &mesh_slice.services);
                }
            }
        }
    }
    ports.remove(&0);
    known.then_some(ports)
}

/// Add `workload`'s own ports and the target ports of the Services it backs.
fn add_workload_ports(ports: &mut BTreeSet<u16>, workload: &Workload, services: &[MeshService]) {
    ports.extend(workload.ports.iter().map(|port| port.port));
    for service in services.iter().filter(|service| {
        service.name == workload.service_name
            && service.namespace == workload.attached_service_namespace()
    }) {
        ports.extend(
            service
                .ports
                .iter()
                .filter_map(|port| port.backend_port_for(&workload.ports)),
        );
    }
}

/// Add the numeric target ports of the Services in `namespace` that select
/// this identity or no published workload at all, unless a same-identity
/// workload declares the port. A named target port only resolves against a
/// declared container port, which the stated ports already cover.
fn add_undeclared_service_targets(
    ports: &mut BTreeSet<u16>,
    namespace: &str,
    local_spiffe: &str,
    services: &[MeshService],
    same_identity: &[&Workload],
) {
    for service in services.iter().filter(|service| {
        service.namespace == namespace
            && (service.workloads.is_empty()
                || service
                    .workloads
                    .iter()
                    .any(|reference| reference.spiffe_id.as_str() == local_spiffe))
    }) {
        ports.extend(
            service
                .ports
                .iter()
                .filter_map(|port| port.backend_port_for(&[]))
                .filter(|target| {
                    !same_identity
                        .iter()
                        .any(|workload| workload.ports.iter().any(|port| port.port == *target))
                }),
        );
    }
}

/// Why the routes on one port were left out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Withheld {
    Unservable,
    ProcessPort,
    WorkloadPort,
    UnknownWorkload,
    MixedRouteKinds,
    OtherSource,
}

impl Withheld {
    const fn reason(self) -> &'static str {
        match self {
            Self::Unservable => "a data plane cannot serve a route of this shape",
            Self::ProcessPort => "this process already listens on or reserves the port",
            Self::WorkloadPort => "the workload behind this sidecar serves the port",
            Self::UnknownWorkload => {
                "the ports of the workload behind this sidecar are not known; set \
                 FERRUM_MESH_WORKLOAD_PORTS, or wait until the workload is published"
            }
            Self::MixedRouteKinds => {
                "a tcp route and a tls route cannot share a port, and the first one keeps it"
            }
            Self::OtherSource => "a listener from another source owns the port",
        }
    }
}

/// The routes one pass left out, grouped for one warning per port and reason.
#[derive(Default)]
struct WithheldRoutes(BTreeMap<(u16, Withheld), (usize, String)>);

impl WithheldRoutes {
    fn add(&mut self, proxy: &Proxy, reason: Withheld) {
        self.0
            .entry((proxy.listen_port.unwrap_or_default(), reason))
            .or_insert_with(|| (0, proxy.id.clone()))
            .0 += 1;
    }

    /// Report what was left out and drop the upstreams only it used.
    fn finish(self, config: &mut GatewayConfig, runtime: &MeshRuntimeConfig) {
        for ((port, reason), (routes, first_route)) in &self.0 {
            warn!(
                listen_port = %sanitize_startup_scalar(port),
                routes = %sanitize_startup_scalar(routes),
                first_route = %sanitize_startup_scalar(first_route),
                topology = %sanitize_startup_scalar(runtime.topology.as_str()),
                "Leaving out VirtualService L4 routes: {}. The rest of the slice applies",
                reason.reason()
            );
        }
        if !self.0.is_empty() {
            remove_unreferenced_l4_upstreams(config);
        }
    }
}

pub(super) fn is_virtual_service_l4(proxy: &Proxy) -> bool {
    proxy.id.starts_with(ISTIO_VS_L4_PROXY_ID_PREFIX)
}

/// Whether `proxy` has the shape the translator gives every VirtualService L4
/// route: a plain TCP listener with a compiled matcher, where exactly the
/// `tls[]` routes pass TLS through and name SNI hosts.
///
/// Configuration validation refuses a whole slice for one stream proxy it
/// rejects. Of this shape it rejects nothing on its own, and on a shared port
/// only a `tcp[]` route next to a `tls[]` route.
fn is_servable(proxy: &Proxy) -> bool {
    validate_resource_id(&proxy.id).is_ok()
        && proxy
            .upstream_id
            .as_deref()
            .is_none_or(|upstream_id| validate_resource_id(upstream_id).is_ok())
        && proxy.upstream_subset.is_none()
        && proxy.plugins.is_empty()
        && proxy.dispatch_kind == DispatchKind::TcpRaw
        && proxy.listen_port.is_some_and(|port| port != 0)
        && !proxy.frontend_tls
        && proxy.stream_proxy_protocol != Some(true)
        && proxy.passthrough != proxy.hosts.is_empty()
        && proxy.compiled_stream_match.is_some()
}

/// Leave out the carried VirtualService L4 routes that configuration
/// validation would refuse the whole slice for. `config` is normalized.
pub(super) fn drop_unservable_virtual_service_l4_routes(
    config: &mut GatewayConfig,
    runtime: &MeshRuntimeConfig,
) {
    let mut withheld = WithheldRoutes::default();
    config.proxies.retain(|proxy| {
        let keep = !is_virtual_service_l4(proxy) || is_servable(proxy);
        if !keep {
            withheld.add(proxy, Withheld::Unservable);
        }
        keep
    });
    withheld.finish(config, runtime);
}

/// Leave out the carried VirtualService L4 routes that do not apply to this
/// process or whose port is not free, and record how the remaining ones bind.
///
/// Runs before every materializer that treats a proxy `listen_port` as an
/// owned port, so a route cannot displace the workload's inbound route or a
/// Sidecar `ingress[]` bind.
pub(super) fn scope_virtual_service_l4_listeners(
    config: &mut GatewayConfig,
    runtime: &MeshRuntimeConfig,
    mesh_slice: &MeshSlice,
) {
    // Assigned unconditionally: a candidate cloned from an earlier generation
    // must not keep that generation's listeners.
    if let Some(mesh) = config.mesh.as_deref_mut() {
        mesh.virtual_service_l4_listeners.clear();
    }

    // First, so that a route for another gateway holds no port and causes no
    // warning. It is not a conflict: a public VirtualService usually names
    // gateways that most processes are not.
    let binding = runtime.stream_gateway_ref.as_deref();
    let carried = config.proxies.len();
    config
        .proxies
        .retain(|proxy| !is_unselectable_virtual_service_l4_route(proxy, binding));
    let not_selectable = carried - config.proxies.len();
    if not_selectable > 0 {
        info!(
            routes = %sanitize_startup_scalar(not_selectable),
            gateway = %sanitize_startup_scalar(binding.unwrap_or("none")),
            "Leaving out VirtualService L4 routes for gateways this process does not answer for \
             (FERRUM_STREAM_GATEWAY_REF)"
        );
        remove_unreferenced_l4_upstreams(config);
    }
    if !config.proxies.iter().any(is_virtual_service_l4) {
        return;
    }

    let process_ports = runtime.process_listener_ports();
    let is_sidecar = runtime.topology == MeshTopology::Sidecar;
    // A malformed value stops startup (`MeshRuntimeConfig::from_env_config`), so
    // only a read-only caller can see the error here. It leaves the ports
    // unknown.
    let served_ports = is_sidecar
        .then(|| {
            workload_served_ports(
                runtime,
                mesh_slice,
                workload_ports_from_env().ok().flatten().as_ref(),
            )
        })
        .flatten();
    // A Sidecar route serves its own application, which reaches the listener
    // over loopback, so that is where it binds. The clients of a named gateway
    // are outside the pod. `None` keeps the configured stream bind address.
    let bind = (is_sidecar && binding == Some(MESH_GATEWAY_TOKEN))
        .then_some(IpAddr::V4(Ipv4Addr::LOCALHOST));

    let mut withheld = WithheldRoutes::default();
    let mut listeners: BTreeMap<u16, Option<IpAddr>> = BTreeMap::new();
    let mut passes_tls_through: BTreeMap<u16, bool> = BTreeMap::new();
    config.proxies.retain(|proxy| {
        let Some(port) = proxy.listen_port.filter(|_| is_virtual_service_l4(proxy)) else {
            return true;
        };
        let port_reason = if process_ports.contains(&port) {
            Some(Withheld::ProcessPort)
        } else if !is_sidecar {
            None
        } else {
            match &served_ports {
                Some(served) => served.contains(&port).then_some(Withheld::WorkloadPort),
                None => Some(Withheld::UnknownWorkload),
            }
        };
        let reason = port_reason.or_else(|| {
            // The listener reads the first bytes before it selects a route, so
            // one port serves one kind of route.
            let kind = *passes_tls_through.entry(port).or_insert(proxy.passthrough);
            (kind != proxy.passthrough).then_some(Withheld::MixedRouteKinds)
        });
        match reason {
            Some(reason) => {
                withheld.add(proxy, reason);
                false
            }
            None => {
                listeners.insert(port, bind);
                true
            }
        }
    });
    withheld.finish(config, runtime);
    if let Some(mesh) = config.mesh.as_deref_mut() {
        mesh.virtual_service_l4_listeners = listeners;
    }
}

/// Leave out the VirtualService L4 routes on a port that a stream proxy from
/// another source listens on: an external ServiceEntry port of an egress
/// gateway, a NodeWaypoint UDP Service, a Sidecar `ingress[]` bind. The two
/// cannot share one listener, and the other source always wins.
///
/// Runs once every stream proxy of the generation exists, because most of them
/// are created after [`scope_virtual_service_l4_listeners`].
pub(super) fn yield_claimed_ports(config: &mut GatewayConfig, runtime: &MeshRuntimeConfig) {
    if !config.proxies.iter().any(is_virtual_service_l4) {
        return;
    }
    let claimed: HashSet<u16> = config
        .proxies
        .iter()
        .filter(|proxy| {
            !is_virtual_service_l4(proxy)
                && proxy
                    .backend_scheme
                    .is_some_and(|scheme| scheme.is_stream())
        })
        .filter_map(|proxy| proxy.listen_port)
        .collect();
    let mut withheld = WithheldRoutes::default();
    config.proxies.retain(|proxy| {
        let keep = !is_virtual_service_l4(proxy)
            || proxy
                .listen_port
                .is_none_or(|port| !claimed.contains(&port));
        if !keep {
            withheld.add(proxy, Withheld::OtherSource);
        }
        keep
    });
    withheld.finish(config, runtime);
    if let Some(mesh) = config.mesh.as_deref_mut() {
        mesh.virtual_service_l4_listeners
            .retain(|port, _| !claimed.contains(port));
    }
}

/// Drop the route upstreams nothing refers to any more, so a route that was
/// left out keeps no health check or DNS work alive.
fn remove_unreferenced_l4_upstreams(config: &mut GatewayConfig) {
    let referenced: HashSet<String> = config
        .proxies
        .iter()
        .filter_map(|proxy| proxy.upstream_id.clone())
        .collect();
    config.upstreams.retain(|upstream| {
        !upstream.id.starts_with(ISTIO_VS_L4_UPSTREAM_ID_PREFIX)
            || referenced.contains(&upstream.id)
    });
}
