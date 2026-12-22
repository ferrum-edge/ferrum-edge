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
//! This module covers what can be known while a slice is prepared. A port
//! something else holds only shows when the socket is opened;
//! [`StreamListenerReadinessScope`](crate::proxy::stream_listener::StreamListenerReadinessScope)
//! keeps that failure to its own route.

use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use arc_swap::ArcSwapOption;
use tracing::{debug, warn};

use super::config::MtlsMode;
use super::slice::MeshSlice;
use super::{MeshRuntimeConfig, MeshTopology};
use crate::config::EnvConfig;
use crate::config::types::{GatewayConfig, Proxy};
use crate::proxy::stream_match::{ISTIO_VS_L4_UPSTREAM_ID_PREFIX, is_istio_vs_l4_proxy_id};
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
    /// The listener would terminate DTLS with an identity, client CA or
    /// authentication mode this node cannot serve.
    DtlsUnservable,
}

impl StreamListenerRefusalReason {
    const ALL: [Self; 4] = [
        Self::OwnPort,
        Self::WorkloadPort,
        Self::SharedPort,
        Self::DtlsUnservable,
    ];

    /// The metric and log label.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OwnPort => "own_port",
            Self::WorkloadPort => "workload_port",
            Self::SharedPort => "shared_port",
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
    pub listen_port: u16,
    pub reason: StreamListenerRefusalReason,
}

/// The gateway binding (`FERRUM_STREAM_GATEWAY_REF`) this process serves,
/// published by mesh startup from the `EnvConfig` its stream listeners use.
/// Unset until then, so a read-only caller keeps every route.
static STREAM_GATEWAY_BINDING: ArcSwapOption<Option<Arc<str>>> = ArcSwapOption::const_empty();

/// Publish the process's `FERRUM_STREAM_GATEWAY_REF` binding.
pub(super) fn publish_stream_gateway_binding(binding: Option<Arc<str>>) {
    STREAM_GATEWAY_BINDING.store(Some(Arc::new(binding)));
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

/// The ports the application behind this Sidecar uses: its declared container
/// ports, the ports its Services forward to, and its `Sidecar` `ingress[]`
/// listeners. Empty when the slice does not identify the local workload.
fn sidecar_workload_ports(runtime: &MeshRuntimeConfig, mesh_slice: &MeshSlice) -> HashSet<u16> {
    let mut ports = HashSet::new();
    for listener in &mesh_slice.local_ingress_listeners {
        ports.insert(listener.port);
        if listener.endpoint_unix_path.is_none() {
            ports.insert(listener.endpoint_port);
        }
    }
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
        for workload in super::slice::resolve_local_workloads(
            workloads,
            local_spiffe,
            &mesh_slice.labels,
            mesh_slice.labels_ambiguous,
            services,
            local_cluster,
        ) {
            ports.extend(workload.ports.iter().map(|port| port.port));
            ports.extend(
                services
                    .iter()
                    .filter(|service| {
                        service.name == workload.service_name
                            && service.namespace == workload.attached_service_namespace()
                    })
                    .flat_map(|service| &service.ports)
                    .filter_map(|port| port.backend_port_for(&workload.ports)),
            );
        }
    }
    ports.remove(&0);
    ports
}

/// Scope the slice's VirtualService L4 routes to this data plane before
/// anything else is materialized beside them.
///
/// Runs on every preparation and starts the generation's refusal list.
pub(super) fn scope_virtual_service_l4_routes(
    config: &mut GatewayConfig,
    runtime: &MeshRuntimeConfig,
    mesh_slice: &MeshSlice,
) {
    if let Some(mesh) = config.mesh.as_deref_mut() {
        mesh.stream_listener_refusals.clear();
    }
    if let Some(binding) = STREAM_GATEWAY_BINDING.load_full() {
        drop_routes_of_other_gateways(config, binding.as_deref());
    }
    refuse_workload_port_routes(config, runtime, mesh_slice);
}

/// Drop the VirtualService L4 routes whose `gateways` can never match a
/// listener of this process, so they hold no port here.
#[doc(hidden)]
pub fn drop_routes_of_other_gateways(config: &mut GatewayConfig, binding: Option<&str>) {
    let before = config.proxies.len();
    config.proxies.retain(|proxy| {
        !is_istio_vs_l4_proxy_id(&proxy.id)
            || proxy
                .stream_match
                .as_ref()
                .is_none_or(|criteria| criteria.applies_to_gateway(binding))
    });
    let dropped = before - config.proxies.len();
    if dropped > 0 {
        drop_unreferenced_route_upstreams(config);
        debug!(
            dropped,
            "Mesh slice carries VirtualService L4 routes for gateways this data plane does not \
             serve; opening no listener for them"
        );
    }
}

/// On a Sidecar, refuse the VirtualService L4 routes on a port of the
/// application it serves. Such a listener would take the port from the
/// application, or keep its inbound routes from being built.
#[doc(hidden)]
pub fn refuse_workload_port_routes(
    config: &mut GatewayConfig,
    runtime: &MeshRuntimeConfig,
    mesh_slice: &MeshSlice,
) {
    if runtime.topology != MeshTopology::Sidecar
        || !config
            .proxies
            .iter()
            .any(|proxy| is_istio_vs_l4_proxy_id(&proxy.id))
    {
        return;
    }
    let workload_ports = sidecar_workload_ports(runtime, mesh_slice);
    refuse_listeners(config, |proxy, port| {
        (is_istio_vs_l4_proxy_id(&proxy.id) && workload_ports.contains(&port))
            .then_some(StreamListenerRefusalReason::WorkloadPort)
    });
}

/// Refuse every stream route on a port this data plane uses itself, and every
/// VirtualService L4 route that shares a port with a listener from another
/// source. Runs once everything that creates a stream route has run.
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
    refuse_listeners(config, |proxy, port| {
        if own_ports.contains(&port) {
            (!super::is_east_west_gateway_proxy_id(&proxy.id))
                .then_some(StreamListenerRefusalReason::OwnPort)
        } else {
            (is_istio_vs_l4_proxy_id(&proxy.id) && other_sources.contains(&port))
                .then_some(StreamListenerRefusalReason::SharedPort)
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
    refuse_listeners(config, |proxy, _| {
        (is_generated_dtls(proxy) && !servable.contains(&proxy.id))
            .then_some(StreamListenerRefusalReason::DtlsUnservable)
    });
}

/// Remove each stream route `refusal` answers a reason for, with everything
/// that exists only for it, and record why.
fn refuse_listeners(
    config: &mut GatewayConfig,
    refusal: impl Fn(&Proxy, u16) -> Option<StreamListenerRefusalReason>,
) {
    let mut refused: Vec<StreamListenerRefusal> = Vec::new();
    config.proxies.retain(|proxy| {
        let Some(listen_port) = proxy
            .listen_port
            .filter(|_| proxy.dispatch_kind.is_stream())
        else {
            return true;
        };
        let Some(reason) = refusal(proxy, listen_port) else {
            return true;
        };
        refused.push(StreamListenerRefusal {
            namespace: proxy.namespace.clone(),
            proxy_id: proxy.id.clone(),
            listen_port,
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
