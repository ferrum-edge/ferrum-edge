//! Which stream listeners a mesh data plane opens.
//!
//! A raw TCP, TLS or UDP route names the port it is served on, and several
//! sources hand a data plane such routes: `VirtualService` `tcp[]`/`tls[]`
//! rules, `ServiceEntry` ports on an egress gateway, `Sidecar` `ingress[]`
//! binds, and UDP/DTLS Services on a NodeWaypoint. A route that asks for a port
//! this data plane or its workload already uses cannot be served. It is left
//! out of the prepared configuration and reported, so that it does not refuse
//! the rest of the slice or stop startup.
//!
//! A Sidecar opens the `mesh` routes of its namespace for the application beside
//! it. It leaves that application's ports alone ([`workload_served_ports`]) and
//! binds the route listeners to loopback. A process bound to a named gateway
//! (`FERRUM_STREAM_GATEWAY_REF`) is itself the workload behind its Service, so
//! neither rule applies to it.
//!
//! This module covers what can be known while a slice is prepared. A port
//! something else holds only shows when the socket is opened;
//! [`StreamListenerReadinessScope`](crate::proxy::stream_listener::StreamListenerReadinessScope)
//! keeps that failure to its own route.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use tracing::{info, warn};

use super::config::MtlsMode;
use super::slice::MeshSlice;
use super::workload_ports::workload_served_ports;
use super::{MeshRuntimeConfig, MeshTopology};
use crate::config::EnvConfig;
use crate::config::types::{DispatchKind, GatewayConfig, Proxy, validate_resource_id};
use crate::proxy::stream_match::{
    ISTIO_VS_L4_UPSTREAM_ID_PREFIX, MESH_GATEWAY_TOKEN, OtherGatewayRouteLog,
    is_istio_vs_l4_proxy_id, stream_route_applies_to_gateway,
};
use crate::startup::{sanitize_k8s_identifier, sanitize_resource_identifier};

/// Why a data plane opened no stream listener for a route.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StreamListenerRefusalReason {
    /// The data plane listens on the port itself, or reserves it.
    OwnPort,
    /// The port belongs to the application this sidecar serves.
    WorkloadPort,
    /// Another source's stream listener already serves the port.
    SharedPort,
    /// A `tcp[]` and a `tls[]` route ask for one port, and the other kind came
    /// first.
    MixedKinds,
    /// Validation would refuse the whole generation over the route, or its
    /// listener could never select it.
    InvalidRoute,
    /// The listener would terminate DTLS with an identity, client CA or
    /// authentication mode this node cannot serve.
    DtlsUnservable,
}

impl StreamListenerRefusalReason {
    const ALL: [Self; 6] = [
        Self::OwnPort,
        Self::WorkloadPort,
        Self::SharedPort,
        Self::MixedKinds,
        Self::InvalidRoute,
        Self::DtlsUnservable,
    ];

    /// The metric and log label.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OwnPort => "own_port",
            Self::WorkloadPort => "workload_port",
            Self::SharedPort => "shared_port",
            Self::MixedKinds => "mixed_kinds",
            Self::InvalidRoute => "invalid_route",
            Self::DtlsUnservable => "dtls_unservable",
        }
    }

    fn explanation(self) -> &'static str {
        match self {
            Self::OwnPort => "this data plane listens on the port itself or reserves it",
            Self::WorkloadPort => "the port belongs to the application this sidecar serves",
            Self::SharedPort => {
                "another stream listener of this data plane already serves the port"
            }
            Self::MixedKinds => {
                "a tcp route and a tls route cannot share a port, and the first one keeps it"
            }
            Self::InvalidRoute => {
                "its id, port, TLS settings or match are not ones a VirtualService L4 route can \
                 have"
            }
            Self::DtlsUnservable => {
                "the node has no DTLS server identity (FERRUM_DTLS_CERT_PATH / \
                 FERRUM_DTLS_KEY_PATH), or the Service's PeerAuthentication needs a client CA \
                 (FERRUM_DTLS_CLIENT_CA_CERT_PATH) or a mode a DTLS listener cannot serve"
            }
        }
    }
}

/// One stream route this data plane opens no listener for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamListenerRefusal {
    pub namespace: String,
    pub proxy_id: String,
    /// `0` for an [`StreamListenerRefusalReason::InvalidRoute`] that names none.
    pub listen_port: u16,
    pub reason: StreamListenerRefusalReason,
}

/// Every port this data plane listens on for itself, or that its stream-proxy
/// validator reserves (`gateway_reserved`, from
/// [`EnvConfig::reserved_gateway_ports`]).
#[doc(hidden)]
pub fn own_listener_ports(
    runtime: &MeshRuntimeConfig,
    gateway_reserved: &HashSet<u16>,
) -> HashSet<u16> {
    let mut ports: HashSet<u16> = runtime
        .listener_plan()
        .iter()
        .map(|listener| listener.addr.port())
        .collect();
    ports.extend(gateway_reserved);
    if runtime.dns_enabled {
        ports.insert(runtime.dns_listen_addr.port());
    }
    if runtime.topology == MeshTopology::EastWestGateway {
        ports.insert(runtime.east_west_listen_port);
    }
    ports.remove(&0);
    ports
}

/// Whether the VirtualService L4 routes here are the `mesh` routes of one
/// Sidecar: their listeners share a network namespace with the application they
/// serve. A process bound to a named gateway is the application itself, and its
/// own Service normally forwards to the very ports its routes listen on.
fn serves_mesh_routes_beside_an_application(runtime: &MeshRuntimeConfig) -> bool {
    runtime.topology == MeshTopology::Sidecar
        && runtime.stream_gateway_ref.as_deref() == Some(MESH_GATEWAY_TOKEN)
}

fn has_virtual_service_l4_route(config: &GatewayConfig) -> bool {
    config
        .proxies
        .iter()
        .any(|proxy| is_istio_vs_l4_proxy_id(&proxy.id))
}

/// Admit the slice's VirtualService L4 routes: only those for this process's
/// gateway binding, and only those a stream listener can serve. Leaving one out
/// here keeps it from failing the validation of the complete configuration,
/// so this runs before any of that validation.
///
/// Runs on every preparation and starts the generation's refusal list.
pub(super) fn admit_virtual_service_l4_routes(
    config: &mut GatewayConfig,
    runtime: &MeshRuntimeConfig,
) {
    if let Some(mesh) = config.mesh.as_deref_mut() {
        mesh.stream_listener_refusals.clear();
        mesh.virtual_service_l4_binds.clear();
    }
    drop_routes_of_other_gateways(config, runtime.stream_gateway_ref.as_deref());
    refuse_listeners(config, |proxy| {
        (is_istio_vs_l4_proxy_id(&proxy.id) && !is_servable_route(proxy))
            .then_some(StreamListenerRefusalReason::InvalidRoute)
    });
}

/// Whether `proxy` has the shape of every translated VirtualService L4 route: a
/// plain TCP listener with a compiled match, which passes TLS through exactly
/// when it names SNI hosts. Of several routes with this shape, stream
/// validation refuses only a `tcp[]` route beside a `tls[]` route on one port.
///
/// The control plane normally refuses a VirtualService that would give anything
/// else, so such a route comes from an older one or another slice source.
fn is_servable_route(proxy: &Proxy) -> bool {
    validate_resource_id(&proxy.id).is_ok()
        && proxy
            .upstream_id
            .as_deref()
            .is_none_or(|id| validate_resource_id(id).is_ok())
        && proxy.upstream_subset.is_none()
        && proxy.plugins.is_empty()
        && proxy.dispatch_kind == DispatchKind::TcpRaw
        && proxy.listen_port.is_some_and(|port| port != 0)
        && !proxy.frontend_tls
        && proxy.stream_proxy_protocol != Some(true)
        && proxy.passthrough != proxy.hosts.is_empty()
        && proxy.compiled_stream_match.is_some()
}

/// Drop the VirtualService L4 routes whose `gateways` can never match a
/// listener of this process, so they hold no port here.
fn drop_routes_of_other_gateways(config: &mut GatewayConfig, binding: Option<&str>) {
    static LOG: OtherGatewayRouteLog = OtherGatewayRouteLog::new();
    let applies = |proxy: &Proxy| {
        !is_istio_vs_l4_proxy_id(&proxy.id) || stream_route_applies_to_gateway(proxy, binding)
    };
    let mut dropped: Vec<(&str, &str)> = config
        .proxies
        .iter()
        .filter(|proxy| !applies(proxy))
        .map(|proxy| (proxy.namespace.as_str(), proxy.id.as_str()))
        .collect();
    LOG.report(&mut dropped);
    if !dropped.is_empty() {
        config.proxies.retain(applies);
        drop_unreferenced_route_upstreams(config);
    }
}

/// On a Sidecar, refuse the `mesh` routes on a port of the application it
/// serves. Such a listener would take the port from the application, or keep
/// its inbound routes from being built.
///
/// Runs before anything else is materialized beside the routes. `own_ports` is
/// [`own_listener_ports`].
pub(super) fn refuse_workload_port_routes(
    config: &mut GatewayConfig,
    runtime: &MeshRuntimeConfig,
    mesh_slice: &MeshSlice,
    own_ports: &HashSet<u16>,
) {
    /// Set while the application's ports are unknown, to report it once.
    static UNKNOWN: AtomicBool = AtomicBool::new(false);

    if !serves_mesh_routes_beside_an_application(runtime) || !has_virtual_service_l4_route(config) {
        return;
    }
    let Some(workload_ports) = workload_served_ports(runtime, mesh_slice, own_ports) else {
        if !UNKNOWN.swap(true, Ordering::Relaxed) {
            info!(
                "Nothing describes the ports of the workload behind this sidecar, so the listener \
                 of a VirtualService tcp or tls route can take a port the application needs. Set \
                 FERRUM_MESH_WORKLOAD_PORTS to the ports the application serves"
            );
        }
        return;
    };
    UNKNOWN.store(false, Ordering::Relaxed);
    refuse_listeners(config, |proxy| {
        let port = stream_listen_port(proxy)?;
        if !is_istio_vs_l4_proxy_id(&proxy.id) || !workload_ports.contains(&port) {
            None
        } else if own_ports.contains(&port) {
            Some(StreamListenerRefusalReason::OwnPort)
        } else {
            Some(StreamListenerRefusalReason::WorkloadPort)
        }
    });
}

/// Record that the `mesh` route listeners of a Sidecar bind to loopback.
///
/// Such a listener serves the application beside it, which reaches it over
/// loopback. On any other address it would also relay for other pods, from this
/// pod's address. Runs once the routes that keep their listener are known.
pub(super) fn bind_sidecar_routes_to_loopback(
    config: &mut GatewayConfig,
    runtime: &MeshRuntimeConfig,
) {
    if !serves_mesh_routes_beside_an_application(runtime) {
        return;
    }
    if let Some(mesh) = config.mesh.as_deref_mut() {
        mesh.virtual_service_l4_binds = config
            .proxies
            .iter()
            .filter(|proxy| is_istio_vs_l4_proxy_id(&proxy.id))
            .filter_map(|proxy| proxy.listen_port)
            .map(|port| (port, IpAddr::V4(Ipv4Addr::LOCALHOST)))
            .collect();
    }
}

/// Refuse every stream route on a port this data plane uses itself, and every
/// VirtualService L4 route that shares a port with a listener from another
/// source, or with an earlier VirtualService L4 route of the other kind. Runs
/// once everything that creates a stream route has run.
///
/// A listener reads the first bytes before it selects a route, so one port
/// serves either `tcp[]` or `tls[]` routes; the first route in configuration
/// order decides.
///
/// An east-west gateway's own passthrough routes are left alone: they are the
/// listener on that port, and an operator who gives the gateway a reserved port
/// needs the validation error rather than a gateway that serves nothing.
#[doc(hidden)]
pub fn refuse_conflicting_stream_listeners(config: &mut GatewayConfig, own_ports: &HashSet<u16>) {
    let other_sources: HashSet<u16> = config
        .proxies
        .iter()
        .filter(|proxy| proxy.dispatch_kind.is_stream() && !is_istio_vs_l4_proxy_id(&proxy.id))
        .filter_map(|proxy| proxy.listen_port)
        .collect();
    let mut passes_tls_through: HashMap<u16, bool> = HashMap::new();
    refuse_listeners(config, |proxy| {
        let port = stream_listen_port(proxy)?;
        if own_ports.contains(&port) {
            (!super::is_east_west_gateway_proxy_id(&proxy.id))
                .then_some(StreamListenerRefusalReason::OwnPort)
        } else if !is_istio_vs_l4_proxy_id(&proxy.id) {
            None
        } else if other_sources.contains(&port) {
            Some(StreamListenerRefusalReason::SharedPort)
        } else {
            let kind = *passes_tls_through.entry(port).or_insert(proxy.passthrough);
            (kind != proxy.passthrough).then_some(StreamListenerRefusalReason::MixedKinds)
        }
    });
}

/// Refuse the generated NodeWaypoint DTLS listeners this node cannot serve: no
/// DTLS server identity is configured, or the Service's PeerAuthentication
/// needs a client CA that is not configured, or resolves to a client-side mode.
///
/// Only the affected Service loses its listener. Because its route leaves the
/// configuration, a listener that is already running for it stops, so a
/// tightened policy never keeps serving under the previous verifier. Material
/// that is configured but unusable is not handled here:
/// [`super::build_node_waypoint_dtls_owner_configs`] still refuses the slice.
#[doc(hidden)]
pub fn refuse_unservable_node_waypoint_dtls_listeners(
    env: &EnvConfig,
    runtime: &MeshRuntimeConfig,
    mesh_slice: &MeshSlice,
    config: &mut GatewayConfig,
) {
    if runtime.topology != MeshTopology::NodeWaypoint {
        return;
    }
    let is_generated_dtls = |proxy: &Proxy| {
        proxy.frontend_tls
            && proxy.dispatch_kind.is_udp()
            && super::is_node_waypoint_udp_listener_id(&proxy.id)
    };
    if !config.proxies.iter().any(is_generated_dtls) {
        return;
    }
    let has_identity = env.dtls_cert_path.is_some() && env.dtls_key_path.is_some();
    let has_client_ca = env.dtls_client_ca_cert_path.is_some();
    let mut servable: HashSet<String> = HashSet::new();
    if has_identity {
        for service in &mesh_slice.services {
            for service_port in super::service_udp_stream_ports(service) {
                let mode = super::effective_node_waypoint_dtls_peer_auth_mode(
                    mesh_slice,
                    service,
                    service_port.port,
                );
                let can_serve = match mode {
                    MtlsMode::Permissive | MtlsMode::Disable => true,
                    MtlsMode::Strict | MtlsMode::Unset => has_client_ca,
                    MtlsMode::Simple | MtlsMode::Mutual | MtlsMode::IstioMutual => false,
                };
                if can_serve {
                    servable.extend(super::node_waypoint_udp_proxy_id(
                        &service.namespace,
                        &service.name,
                        service_port.port,
                    ));
                }
            }
        }
    }
    refuse_listeners(config, |proxy| {
        (is_generated_dtls(proxy) && !servable.contains(&proxy.id))
            .then_some(StreamListenerRefusalReason::DtlsUnservable)
    });
}

/// The port `proxy` opens a stream listener on.
fn stream_listen_port(proxy: &Proxy) -> Option<u16> {
    proxy
        .listen_port
        .filter(|_| proxy.dispatch_kind.is_stream())
}

/// Remove each route `refusal` answers a reason for, with everything that
/// exists only for it, and record why. `refusal` sees the routes in
/// configuration order.
fn refuse_listeners(
    config: &mut GatewayConfig,
    mut refusal: impl FnMut(&Proxy) -> Option<StreamListenerRefusalReason>,
) {
    let mut refused: Vec<StreamListenerRefusal> = Vec::new();
    config.proxies.retain(|proxy| {
        let Some(reason) = refusal(proxy) else {
            return true;
        };
        refused.push(StreamListenerRefusal {
            namespace: proxy.namespace.clone(),
            proxy_id: proxy.id.clone(),
            listen_port: proxy.listen_port.unwrap_or_default(),
            reason,
        });
        false
    });
    if refused.is_empty() {
        return;
    }

    for route in &refused {
        warn!(
            namespace = %sanitize_k8s_identifier(&route.namespace),
            route = %sanitize_resource_identifier(&route.proxy_id),
            listen_port = route.listen_port,
            reason = route.reason.as_str(),
            "Not opening a stream listener for this route: {}. Every other route keeps applying",
            route.reason.explanation()
        );
    }

    let is_refused = |namespace: &str, id: &str| {
        refused
            .iter()
            .any(|route| route.namespace == namespace && route.proxy_id == id)
    };
    config.plugin_configs.retain(|plugin| {
        plugin
            .proxy_id
            .as_deref()
            .is_none_or(|id| !is_refused(&plugin.namespace, id))
    });
    let steered_ports: HashSet<u16> = config
        .node_waypoint_udp_destination_routes
        .iter()
        .filter(|route| is_refused(&route.proxy.namespace, &route.proxy.id))
        .map(|route| route.listen_port)
        .collect();
    if !steered_ports.is_empty() {
        // Only a DTLS listener is refused after steering is prepared, and a
        // DTLS port has exactly one Service.
        config
            .node_waypoint_udp_destination_routes
            .retain(|route| !steered_ports.contains(&route.listen_port));
        config
            .node_waypoint_udp_steer_destinations
            .retain(|destination| !steered_ports.contains(&destination.port));
    }
    drop_unreferenced_route_upstreams(config);
    if let Some(mesh) = config.mesh.as_deref_mut() {
        mesh.stream_listener_refusals.extend(refused);
    }
}

/// Drop the backend sets generated for a VirtualService L4 route or a
/// NodeWaypoint UDP/DTLS listener that no route uses any more.
fn drop_unreferenced_route_upstreams(config: &mut GatewayConfig) {
    let referenced: HashSet<(&str, &str)> = config
        .proxies
        .iter()
        .filter_map(|proxy| {
            proxy
                .upstream_id
                .as_deref()
                .map(|id| (proxy.namespace.as_str(), id))
        })
        .collect();
    config.upstreams.retain(|upstream| {
        !(upstream.id.starts_with(ISTIO_VS_L4_UPSTREAM_ID_PREFIX)
            || upstream
                .id
                .starts_with(super::MESH_NODE_WAYPOINT_UDP_UPSTREAM_ID_PREFIX))
            || referenced.contains(&(upstream.namespace.as_str(), upstream.id.as_str()))
    });
}

/// Refused routes in the accepted generation, indexed like
/// [`StreamListenerRefusalReason::ALL`].
static REFUSED: [AtomicUsize; StreamListenerRefusalReason::ALL.len()] =
    [const { AtomicUsize::new(0) }; StreamListenerRefusalReason::ALL.len()];
/// Listeners whose socket could not be opened at the end of the last reconcile.
static BIND_FAILED: AtomicUsize = AtomicUsize::new(0);
/// Set once a mesh data plane has accepted a generation; nothing is exported
/// before that, or in any other mode.
static PUBLISHED: AtomicBool = AtomicBool::new(false);

/// How many routes one prepared generation refused, per reason. Taken before
/// the generation is handed over and published only once it is accepted.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RefusalCounts([usize; StreamListenerRefusalReason::ALL.len()]);

impl RefusalCounts {
    pub fn of(config: &GatewayConfig) -> Self {
        let refusals = config
            .mesh
            .as_deref()
            .map_or(&[][..], |mesh| mesh.stream_listener_refusals.as_slice());
        Self(StreamListenerRefusalReason::ALL.map(|reason| {
            refusals
                .iter()
                .filter(|refusal| refusal.reason == reason)
                .count()
        }))
    }

    pub fn publish(self) {
        for (gauge, count) in REFUSED.iter().zip(self.0) {
            gauge.store(count, Ordering::Relaxed);
        }
        PUBLISHED.store(true, Ordering::Relaxed);
    }
}

/// Record how many mesh stream listeners could not open their socket.
pub(crate) fn record_bind_failures(count: usize) {
    BIND_FAILED.store(count, Ordering::Relaxed);
}

/// Render `ferrum_mesh_stream_listeners_unopened` from the live process-static
/// values. Emits nothing until a mesh data plane has accepted a generation.
pub fn render_prometheus(output: &mut String, gateway_ns_label: &str) {
    if !PUBLISHED.load(Ordering::Relaxed) {
        return;
    }
    output.push_str(
        "# HELP ferrum_mesh_stream_listeners_unopened Stream routes this mesh data plane \
currently serves no listener for, by bounded reason.\n",
    );
    output.push_str("# TYPE ferrum_mesh_stream_listeners_unopened gauge\n");
    let refused = StreamListenerRefusalReason::ALL
        .iter()
        .zip(&REFUSED)
        .map(|(reason, count)| (reason.as_str(), count));
    for (reason, count) in refused.chain([("bind_failed", &BIND_FAILED)]) {
        output.push_str(&format!(
            "ferrum_mesh_stream_listeners_unopened{{reason=\"{reason}\"{gateway_ns_label}}} {}\n",
            count.load(Ordering::Relaxed)
        ));
    }
}
