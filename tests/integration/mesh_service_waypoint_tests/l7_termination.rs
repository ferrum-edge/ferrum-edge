//! ServiceWaypoint L7 termination on HBONE `:15008` (issue #7501).
//!
//! Every test here drives a REAL HBONE tunnel: a mutually authenticated
//! HTTP/2 `CONNECT` to the production listener and dispatcher
//! (`start_proxy_listener_with_bound_listener_and_mesh_direction`, inbound
//! direction), whose upgraded stream then carries inner HTTP/1.1 or HTTP/2
//! requests that the waypoint terminates and dispatches through the bound
//! Service's route partition to real HTTP backends.
//!
//! The configuration is built the way production builds it: the Kubernetes
//! translator writes the VirtualServices, the control plane filters and
//! projects the ServiceWaypoint slice, and the data plane materializes it
//! (`prepare_gateway_config_from_mesh_slice`). The waypoint runs the explicit
//! no-identity development posture, so it dials its backing workloads (real
//! loopback HTTP servers) in plaintext; the tunnel itself is always mTLS.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Empty};
use hyper::{Method, Request, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpListener;
use tokio::sync::watch;

use crate::scaffolding::port_registry::TestSocket;

use ferrum_edge::_test_support::{
    cp_filter_config_to_mesh_request_for_test, publish_prepared_mesh_config_for_test,
};
use ferrum_edge::config::types::GatewayConfig;
use ferrum_edge::config::{EnvConfig, OperatingMode};
use ferrum_edge::config_sources::k8s::{
    K8sMetadata, K8sObject, K8sTranslationOptions, translate_k8s_objects,
};
use ferrum_edge::dns::{DnsCache, DnsConfig};
use ferrum_edge::identity::spiffe::TrustDomain;
use ferrum_edge::modes::mesh::config::{
    AppProtocol, MeshInboundRelayHost, MeshInboundRelayNodeWaypointHop, MeshPolicy, MeshRule,
    MeshService, MeshWaypointBinding, MeshWaypointServiceRef, NodeWaypointEndpoint, PolicyAction,
    PolicyScope, PolicyTargetAttachment, PrincipalMatch, ServicePort, ServiceTargetPort, Workload,
    WorkloadPort, WorkloadRef,
};
use ferrum_edge::modes::mesh::slice::MeshSlice;
use ferrum_edge::modes::mesh::{
    MeshRuntimeConfig, MeshTopology, MeshTrafficDirection, prepare_gateway_config_from_mesh_slice,
};
use ferrum_edge::proxy::hbone_admission_fence::HboneRevocationReason;
use ferrum_edge::proxy::service_waypoint_l7_proxy::{
    ServiceWaypointL7TunnelTermination, ServiceWaypointRouteRefusal,
};
use ferrum_edge::proxy::{
    ConfigApplyOutcome, ProxyState, start_proxy_listener_with_bound_listener_and_mesh_direction,
};
use serde_json::json;

use super::super::mesh_hbone_tests::{
    HboneMtlsCerts, connect_hbone_h2_mtls, discover_bindable_non_loopback_local_ip, frame_datagram,
    generate_hbone_mtls_certs, hbone_client_config, hbone_server_config, read_framed_datagram,
    start_external_udp_echo_on, udp_connect_request,
};
use super::super::mesh_test_support::{
    BackendCaptureLog, BackendResponder, runtime_for_topology, start_http_backend,
    start_http_backend_on, workload_for,
};

const NAMESPACE: &str = "default";
const WAYPOINT_NAME: &str = "waypoint";
const CLIENT_SPIFFE: &str = "spiffe://cluster.local/ns/default/sa/client";
/// A peer the waypoint trusts to assert a source principal over HBONE baggage
/// (`trusted_hbone_assertors: ["ztunnel"]`, same-namespace grant).
const ZTUNNEL_SPIFFE: &str = "spiffe://cluster.local/ns/default/sa/ztunnel";
const FRONTEND_SPIFFE: &str = "spiffe://cluster.local/ns/default/sa/frontend";
/// The pod behind [`FRONTEND_SPIFFE`], modeled only beside an enrolled Service:
/// the evidence a datagram caller's asserted principal needs (issue #8087).
const FRONTEND_POD_UID: &str = "6ba7b810-9dad-11d1-80b4-00c04fd430c8";
const SERVICE_PORT: u16 = 8080;
const STREAM_SERVICE_PORT: u16 = 9000;
const UDP_SERVICE_PORT: u16 = 5353;
const REVIEWS_VIP: &str = "10.96.0.11";
/// The NodeWaypoint-enrolled pod (issue #7780): a TEST-NET-1 address, so a
/// direct dial from the waypoint can never reach anything.
const ENROLLED_POD_IP: &str = "192.0.2.10";
const ENROLLED_POD_PORT: u16 = 9100;
const ENROLLED_SERVICE_PORT: u16 = 9101;
/// The enrolled pod's UDP port (issue #8087).
const ENROLLED_POD_UDP_PORT: u16 = 9200;
const ENROLLED_UDP_SERVICE_PORT: u16 = 9201;
const NODE_WAYPOINT_SPIFFE: &str = "spiffe://cluster.local/ns/ferrum-system/sa/node-waypoint";
const SERVICE_WAYPOINT_SPIFFE: &str = "spiffe://cluster.local/ns/default/sa/waypoint";
const RATINGS_VIP: &str = "10.96.0.12";
const DEADLINE: Duration = Duration::from_secs(10);
/// The Istio root namespace of the fixture mesh (where a `GatewayClass`
/// `targetRef` policy lives).
const ROOT_NAMESPACE: &str = "istio-system";

fn host(service: &str) -> String {
    format!("{service}.{NAMESPACE}.svc.cluster.local")
}

// ── Configuration ──────────────────────────────────────────────────────────

fn virtual_service(name: &str, spec: serde_json::Value) -> K8sObject {
    K8sObject {
        api_version: "networking.istio.io/v1".to_string(),
        kind: "VirtualService".to_string(),
        metadata: K8sMetadata {
            name: name.to_string(),
            uid: String::new(),
            namespace: NAMESPACE.to_string(),
            generation: None,
            labels: Default::default(),
            annotations: Default::default(),
            creation_timestamp: None,
            deletion_timestamp: None,
        },
        spec,
        status: serde_json::Value::Object(serde_json::Map::new()),
    }
}

/// The reviews VirtualService most tests use: a 90/10 split between the two
/// bound Services.
fn split_90_10() -> serde_json::Value {
    json!({
        "hosts": [host("reviews")],
        "http": [{
            "route": [
                {"destination": {"host": host("reviews"), "port": {"number": SERVICE_PORT}}, "weight": 90},
                {"destination": {"host": host("ratings"), "port": {"number": SERVICE_PORT}}, "weight": 10}
            ]
        }]
    })
}

/// Header, URI and method match dispatch plus a rewrite and a fault on the
/// reviews host.
fn match_dispatch_spec() -> serde_json::Value {
    json!({
        "hosts": [host("reviews")],
        "http": [
            {
                "match": [{"headers": {"x-canary": {"exact": "true"}}}],
                "route": [{"destination": {"host": host("ratings"), "port": {"number": SERVICE_PORT}}}]
            },
            {
                "match": [{"uri": {"prefix": "/legacy"}}],
                "rewrite": {"uri": "/modern"},
                "route": [{"destination": {"host": host("reviews"), "port": {"number": SERVICE_PORT}}}]
            },
            {
                "match": [{"uri": {"prefix": "/teapot"}}],
                "fault": {"abort": {"httpStatus": 418, "percentage": {"value": 100}}},
                "route": [{"destination": {"host": host("reviews"), "port": {"number": SERVICE_PORT}}}]
            },
            {
                "match": [{"method": {"exact": "DELETE"}}],
                "route": [{"destination": {"host": host("ratings"), "port": {"number": SERVICE_PORT}}}]
            },
            {
                "match": [{"sourceNamespace": "default", "uri": {"prefix": "/same-namespace"}}],
                "route": [{"destination": {"host": host("ratings"), "port": {"number": SERVICE_PORT}}}]
            },
            {
                "route": [{"destination": {"host": host("reviews"), "port": {"number": SERVICE_PORT}}}]
            }
        ]
    })
}

/// Standalone CORS policy on the reviews host. Kept separate from
/// [`match_dispatch_spec`] because proxy-scoped route-local plugins (such as
/// `cors`) fail closed when a route must collapse with sibling guarded routes.
fn cors_policy_spec() -> serde_json::Value {
    json!({
        "hosts": [host("reviews")],
        "http": [{
            "corsPolicy": {
                "allowOrigins": [{"exact": "https://ui.example"}],
                "allowMethods": ["GET"]
            },
            "route": [{"destination": {"host": host("reviews"), "port": {"number": SERVICE_PORT}}}]
        }]
    })
}

#[test]
fn route_local_cors_is_refused_when_dispatch_requires_collapse() {
    let mut spec = match_dispatch_spec();
    let fallback = spec["http"]
        .as_array_mut()
        .and_then(|routes| routes.last_mut())
        .expect("fixture: default route");
    fallback["corsPolicy"] = cors_policy_spec()["http"][0]["corsPolicy"].clone();

    let error = translate_k8s_objects(
        &[virtual_service("reviews-merged-cors", spec)],
        K8sTranslationOptions::new(
            NAMESPACE.to_string(),
            TrustDomain::new("cluster.local").expect("trust domain"),
        ),
    )
    .expect_err("route-local CORS must not leak onto sibling routes");
    assert!(
        error.to_string().contains("merged with another route"),
        "unexpected collapse error: {error}"
    );
}

fn translate(config: &mut GatewayConfig, objects: &[K8sObject], extra_namespaces: &[String]) {
    if objects.is_empty() {
        return;
    }
    let mut opts = K8sTranslationOptions::new(
        NAMESPACE.to_string(),
        TrustDomain::new("cluster.local").expect("trust domain"),
    );
    if !extra_namespaces.is_empty() {
        let mut namespaces = vec![NAMESPACE.to_string()];
        namespaces.extend(extra_namespaces.iter().cloned());
        opts = opts.with_source_namespaces(namespaces);
    }
    let translated = translate_k8s_objects(objects, opts)
        .expect("K8s mesh objects translate")
        .config;
    config.proxies.extend(translated.proxies);
    config.upstreams.extend(translated.upstreams);
    config.plugin_configs.extend(translated.plugin_configs);
    if let Some(mesh) = translated.mesh {
        let target = config.mesh.get_or_insert_with(Box::default);
        target
            .virtual_service_http_routes
            .extend(mesh.virtual_service_http_routes);
        target.destination_rules.extend(mesh.destination_rules);
    }
}

fn destination_rule(name: &str, spec: serde_json::Value) -> K8sObject {
    let mut object = virtual_service(name, spec);
    object.kind = "DestinationRule".to_string();
    object
}

fn workload_port(port: u16, protocol: AppProtocol, name: &str) -> WorkloadPort {
    WorkloadPort {
        port,
        protocol,
        name: Some(name.to_string()),
    }
}

fn service_port(port: u16, protocol: AppProtocol, name: &str, target: u16) -> ServicePort {
    ServicePort {
        port,
        protocol,
        name: Some(name.to_string()),
        target_port: Some(ServiceTargetPort::Number(target)),
    }
}

fn mesh_service(
    name: &str,
    cluster_ip: &str,
    ports: Vec<ServicePort>,
    workload: &Workload,
) -> MeshService {
    MeshService {
        cluster_ips: vec![cluster_ip.to_string()],
        name: name.to_string(),
        namespace: NAMESPACE.to_string(),
        ports,
        workloads: vec![WorkloadRef {
            spiffe_id: workload.spiffe_id.clone(),
        }],
        protocol_overrides: HashMap::new(),
        uid: None,
        allow_path_parameters: false,
    }
}

/// The local test backends behind the bound Services.
struct Backends {
    reviews: SocketAddr,
    reviews_log: BackendCaptureLog,
    ratings: SocketAddr,
    ratings_log: BackendCaptureLog,
    /// Raw TCP echo on the reviews workload's stream-family port.
    tcp_echo: SocketAddr,
    /// UDP echo on the reviews workload's datagram port.
    udp_echo: SocketAddr,
    handles: Vec<tokio::task::JoinHandle<()>>,
}

/// Answers `<marker>\n<request head>` so a test can see which Service served
/// a request and the request line and headers it received.
fn marker_responder(marker: &'static str) -> (BackendResponder, BackendCaptureLog) {
    let log: BackendCaptureLog = Arc::new(std::sync::Mutex::new(Vec::new()));
    let captured = Arc::clone(&log);
    let responder: BackendResponder = Arc::new(move |request: &str| {
        if let Ok(mut guard) = captured.lock() {
            guard.push(request.to_string());
        }
        format!("{marker}\n{request}").into_bytes()
    });
    (responder, log)
}

async fn start_tcp_echo_on(addr: SocketAddr) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind_test(addr).await.expect("bind tcp echo");
    let addr = listener.local_addr().expect("tcp echo addr");
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buf = [0_u8; 4096];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if stream.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    (addr, handle)
}

async fn start_backends() -> Backends {
    start_backends_at(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)).await
}

async fn start_backends_at(stream_ip: std::net::IpAddr) -> Backends {
    start_backends_with(
        std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        stream_ip,
    )
    .await
}

async fn start_backends_with(
    reviews_ip: std::net::IpAddr,
    stream_ip: std::net::IpAddr,
) -> Backends {
    let (reviews_responder, reviews_log) = marker_responder("reviews");
    let (ratings_responder, ratings_log) = marker_responder("ratings");
    let (reviews, reviews_handle) =
        start_http_backend_on(SocketAddr::new(reviews_ip, 0), reviews_responder).await;
    let (ratings, ratings_handle) = start_http_backend(ratings_responder).await;
    let stream_bind = SocketAddr::new(stream_ip, 0);
    let (tcp_echo, tcp_handle) = start_tcp_echo_on(stream_bind).await;
    let (udp_echo, udp_handle) = start_external_udp_echo_on(stream_bind).await;
    Backends {
        reviews,
        reviews_log,
        ratings,
        ratings_log,
        tcp_echo,
        udp_echo,
        handles: vec![reviews_handle, ratings_handle, tcp_handle, udp_handle],
    }
}

impl Backends {
    fn requests_to(&self, log: &BackendCaptureLog) -> Vec<String> {
        let _ = self;
        log.lock().map(|guard| guard.clone()).unwrap_or_default()
    }

    fn stop(&self) {
        for handle in &self.handles {
            handle.abort();
        }
    }
}

/// What a fixture binds and attaches.
#[derive(Default)]
struct Scenario {
    virtual_services: Vec<K8sObject>,
    policies: Vec<MeshPolicy>,
    ext_authz_providers: Vec<ferrum_edge::modes::mesh::config::MeshExtAuthzProvider>,
    request_authentications: Vec<ferrum_edge::modes::mesh::config::MeshRequestAuthentication>,
    /// Hostnames the waypoint's DNS cache resolves to loopback.
    dns_overrides: Vec<String>,
    /// Bind `ratings` to the waypoint too (it is always modeled).
    unbind_ratings: bool,
    /// A second bound Service sharing the reviews workload's HTTP endpoint,
    /// making that backing endpoint ambiguous.
    ambiguous_alias: bool,
    /// The waypoint's tunnel idle timeout (`FERRUM_TCP_IDLE_TIMEOUT_SECONDS`).
    tcp_idle_timeout_seconds: Option<u64>,
    /// The waypoint's client write-stall timeout
    /// (`FERRUM_HTTP_CLIENT_WRITE_TIMEOUT_SECONDS`).
    http_client_write_timeout_seconds: Option<u64>,
    /// The waypoint's response size limit (`FERRUM_MAX_RESPONSE_BODY_SIZE_BYTES`).
    max_response_body_size_bytes: Option<usize>,
    /// Concurrent L7 tunnel semaphore limit (`FERRUM_MAX_CONNECTIONS`; `0` = unbounded).
    max_connections: usize,
    /// Optional second HTTP port on `ratings` (mapping to `backends.ratings.port()`).
    ratings_alt_http_port: Option<u16>,
    /// A `trusted_hbone_assertors` value written onto the mesh-managed
    /// `mesh_authz` instance (object grants exist only on a plugin override).
    assertor_grants: Option<serde_json::Value>,
    /// Additional namespaces exposed to `translate_k8s_objects` (e.g. for
    /// cross-namespace GAMMA consumer or ReferenceGrant tests).
    extra_source_namespaces: Vec<String>,
    /// Optional IPv6 ClusterIP appended to `reviews` (dual-stack VIP tests).
    reviews_ipv6_cluster_ip: Option<String>,
    /// A bound stream-family Service whose one pod is enrolled behind a
    /// NodeWaypoint (issue #7780).
    enrolled_stream: Option<EnrolledStream>,
}

/// A bound `orders` Service whose pod sits at an address the waypoint cannot
/// reach directly and whose `node_waypoint` names the HBONE terminator that
/// owns it (issue #7780).
struct EnrolledStream {
    node_waypoint: NodeWaypointEndpoint,
    /// A second record says the same pod address is NOT enrolled, so the mesh
    /// records do not agree on one path to it.
    contested: bool,
}

fn cp_config(backends: &Backends, scenario: &Scenario) -> GatewayConfig {
    let mut config = GatewayConfig::default();
    translate(
        &mut config,
        &scenario.virtual_services,
        &scenario.extra_source_namespaces,
    );
    let split_stream_backend = !backends.tcp_echo.ip().is_loopback();
    let mut reviews = workload_for("reviews", NAMESPACE, [("app", "reviews")], []);
    reviews.addresses = vec![backends.reviews.ip().to_string()];
    reviews.ports = if split_stream_backend {
        vec![workload_port(
            backends.reviews.port(),
            AppProtocol::Http,
            "http",
        )]
    } else {
        vec![
            workload_port(backends.reviews.port(), AppProtocol::Http, "http"),
            workload_port(backends.tcp_echo.port(), AppProtocol::Tcp, "tcp"),
            workload_port(backends.udp_echo.port(), AppProtocol::Udp, "udp"),
        ]
    };
    let mut ratings = workload_for("ratings", NAMESPACE, [("app", "ratings")], ["127.0.0.1"]);
    ratings.ports = vec![workload_port(
        backends.ratings.port(),
        AppProtocol::Http,
        "http",
    )];
    let reviews_service_ports = if split_stream_backend {
        vec![service_port(
            SERVICE_PORT,
            AppProtocol::Http,
            "http",
            backends.reviews.port(),
        )]
    } else {
        vec![
            service_port(
                SERVICE_PORT,
                AppProtocol::Http,
                "http",
                backends.reviews.port(),
            ),
            service_port(
                STREAM_SERVICE_PORT,
                AppProtocol::Tcp,
                "tcp",
                backends.tcp_echo.port(),
            ),
            service_port(
                UDP_SERVICE_PORT,
                AppProtocol::Udp,
                "udp",
                backends.udp_echo.port(),
            ),
        ]
    };
    let mut ratings_ports = vec![service_port(
        SERVICE_PORT,
        AppProtocol::Http,
        "http",
        backends.ratings.port(),
    )];
    if let Some(alt_port) = scenario.ratings_alt_http_port {
        ratings_ports.push(service_port(
            alt_port,
            AppProtocol::Http,
            "http-alt",
            backends.ratings.port(),
        ));
    }
    let mut reviews_svc = mesh_service("reviews", REVIEWS_VIP, reviews_service_ports, &reviews);
    if let Some(ipv6) = &scenario.reviews_ipv6_cluster_ip {
        reviews_svc.cluster_ips.push(ipv6.clone());
    }
    let mut services = vec![
        reviews_svc,
        mesh_service("ratings", RATINGS_VIP, ratings_ports, &ratings),
    ];
    let mut bound = vec!["reviews".to_string()];
    if !scenario.unbind_ratings {
        bound.push("ratings".to_string());
    }
    if scenario.ambiguous_alias {
        services.push(mesh_service(
            "reviews-alias",
            "10.96.0.13",
            vec![service_port(
                SERVICE_PORT,
                AppProtocol::Http,
                "http",
                backends.reviews.port(),
            )],
            &reviews,
        ));
        bound.push("reviews-alias".to_string());
    }
    let mut workloads = vec![reviews, ratings];
    if let Some(enrolled) = scenario.enrolled_stream.as_ref() {
        let mut orders = workload_for("orders", NAMESPACE, [("app", "orders")], []);
        orders.addresses = vec![ENROLLED_POD_IP.to_string()];
        orders.ports = vec![
            workload_port(ENROLLED_POD_PORT, AppProtocol::Tcp, "tcp"),
            workload_port(ENROLLED_POD_UDP_PORT, AppProtocol::Udp, "udp"),
        ];
        orders.node_waypoint = Some(enrolled.node_waypoint.clone());
        services.push(mesh_service(
            "orders",
            "10.96.0.15",
            vec![
                service_port(
                    ENROLLED_SERVICE_PORT,
                    AppProtocol::Tcp,
                    "tcp",
                    ENROLLED_POD_PORT,
                ),
                service_port(
                    ENROLLED_UDP_SERVICE_PORT,
                    AppProtocol::Udp,
                    "udp",
                    ENROLLED_POD_UDP_PORT,
                ),
            ],
            &orders,
        ));
        bound.push("orders".to_string());
        workloads.push(orders);
        let mut frontend =
            workload_for("frontend", NAMESPACE, [("app", "frontend")], ["192.0.2.20"]);
        frontend.pod_uid = Some(FRONTEND_POD_UID.to_string());
        workloads.push(frontend);
    }
    if split_stream_backend {
        let mut reviews_stream =
            workload_for("reviews-stream", NAMESPACE, [("app", "reviews-stream")], []);
        reviews_stream.addresses = vec![backends.tcp_echo.ip().to_string()];
        reviews_stream.ports = vec![
            workload_port(backends.tcp_echo.port(), AppProtocol::Tcp, "tcp"),
            workload_port(backends.udp_echo.port(), AppProtocol::Udp, "udp"),
        ];
        services.push(mesh_service(
            "reviews-stream",
            "10.96.0.14",
            vec![
                service_port(
                    STREAM_SERVICE_PORT,
                    AppProtocol::Tcp,
                    "tcp",
                    backends.tcp_echo.port(),
                ),
                service_port(
                    UDP_SERVICE_PORT,
                    AppProtocol::Udp,
                    "udp",
                    backends.udp_echo.port(),
                ),
            ],
            &reviews_stream,
        ));
        bound.push("reviews-stream".to_string());
        workloads.push(reviews_stream);
    }
    if scenario.ambiguous_alias {
        // The alias Service's own backing record: the SAME pod (identity,
        // address and port) attached to `reviews-alias`, so both bound
        // Services materialize an L7 binding on one backing endpoint.
        let mut alias = workloads[0].clone();
        alias.service_name = "reviews-alias".to_string();
        workloads.push(alias);
    }
    let mesh = config.mesh.get_or_insert_with(Box::default);
    mesh.services = services;
    mesh.workloads = workloads;
    mesh.waypoint_bindings = vec![MeshWaypointBinding {
        name: WAYPOINT_NAME.to_string(),
        namespace: NAMESPACE.to_string(),
        waypoint_for: "service".to_string(),
        gateway_class_name: Some("istio-waypoint".to_string()),
        services: bound
            .into_iter()
            .map(|name| MeshWaypointServiceRef {
                namespace: NAMESPACE.to_string(),
                name,
            })
            .collect(),
    }];
    mesh.mesh_policies = scenario.policies.clone();
    mesh.ext_authz_providers = scenario.ext_authz_providers.clone();
    mesh.request_authentications = scenario.request_authentications.clone();
    mesh.istio_root_namespace = ROOT_NAMESPACE.to_string();
    config.normalize_fields();
    config.normalize_mesh_fields();
    config
}

fn waypoint_runtime() -> MeshRuntimeConfig {
    let mut runtime = runtime_for_topology(MeshTopology::ServiceWaypoint);
    runtime.namespace = NAMESPACE.to_string();
    runtime.waypoint_name = Some(WAYPOINT_NAME.to_string());
    runtime.trusted_hbone_assertors = vec!["ztunnel".to_string()];
    runtime
}

fn prepared(backends: &Backends, scenario: &Scenario) -> GatewayConfig {
    let runtime = waypoint_runtime();
    let request = runtime.mesh_slice_request();
    let filtered =
        cp_filter_config_to_mesh_request_for_test(&cp_config(backends, scenario), &request);
    let slice = MeshSlice::from_gateway_config(&filtered, request);
    let mut prepared =
        prepare_gateway_config_from_mesh_slice(&slice, &runtime).expect("slice materializes");
    if let Some(grants) = scenario.assertor_grants.as_ref() {
        let authz = prepared
            .plugin_configs
            .iter_mut()
            .find(|plugin| plugin.id == "__mesh_authz")
            .expect("fixture: the mesh-managed mesh_authz instance");
        authz.config["trusted_hbone_assertors"] = grants.clone();
    }
    if scenario
        .enrolled_stream
        .as_ref()
        .is_some_and(|enrolled| enrolled.contested)
    {
        prepared
            .mesh
            .as_mut()
            .expect("fixture: a prepared mesh block")
            .inbound_relay_node_waypoint_hops
            .push(MeshInboundRelayNodeWaypointHop {
                host: MeshInboundRelayHost::Ip(ENROLLED_POD_IP.parse().expect("pod IP")),
                node_waypoint: None,
            });
    }
    prepared
}

fn build_state(prepared: GatewayConfig) -> ProxyState {
    build_state_with_dns(prepared, &[], None, None, 0)
}

fn build_state_with_dns(
    prepared: GatewayConfig,
    loopback_hosts: &[String],
    tcp_idle_timeout_seconds: Option<u64>,
    http_client_write_timeout_seconds: Option<u64>,
    max_connections: usize,
) -> ProxyState {
    let dns = DnsConfig {
        global_overrides: loopback_hosts
            .iter()
            .map(|host| (host.clone(), "127.0.0.1".to_string()))
            .collect(),
        ..DnsConfig::default()
    };
    let mut env_config = EnvConfig {
        mode: OperatingMode::Mesh,
        log_level: "error".to_string(),
        proxy_http_port: 0,
        proxy_https_port: 0,
        admin_http_port: 0,
        admin_https_port: 0,
        shutdown_drain_seconds: 0,
        max_connections,
        namespace: NAMESPACE.to_string(),
        ..EnvConfig::default()
    };
    if let Some(seconds) = tcp_idle_timeout_seconds {
        env_config.tcp_idle_timeout_seconds = seconds;
    }
    if let Some(seconds) = http_client_write_timeout_seconds {
        env_config.http_client_write_timeout_seconds = seconds;
    }
    ProxyState::new(prepared, DnsCache::new(dns), env_config, None, None)
        .expect("the ServiceWaypoint generation is accepted by the proxy runtime")
        .0
}

/// A running ServiceWaypoint and the client side of one mTLS HTTP/2 session.
struct Waypoint {
    state: ProxyState,
    backends: Backends,
    sender: h2::client::SendRequest<Bytes>,
    conn_task: tokio::task::JoinHandle<Result<(), h2::Error>>,
    shutdown_tx: watch::Sender<bool>,
    certs: HboneMtlsCerts,
    addr: SocketAddr,
}

impl Waypoint {
    async fn start(scenario: Scenario) -> Self {
        Self::start_as(scenario, CLIENT_SPIFFE).await
    }

    async fn start_as(scenario: Scenario, client_spiffe: &str) -> Self {
        Self::start_with(start_backends().await, scenario, client_spiffe).await
    }

    /// Start a waypoint over caller-supplied backends.
    async fn start_with(backends: Backends, scenario: Scenario, client_spiffe: &str) -> Self {
        let mut state = build_state_with_dns(
            prepared(&backends, &scenario),
            &scenario.dns_overrides,
            scenario.tcp_idle_timeout_seconds,
            scenario.http_client_write_timeout_seconds,
            scenario.max_connections,
        );
        if let Some(limit) = scenario.max_response_body_size_bytes {
            state.max_response_body_size_bytes = limit;
        }
        assert!(
            !state.router_cache.service_waypoint_l7_routes().is_empty(),
            "fixture: the waypoint builds bound-Service partitions"
        );
        let certs = generate_hbone_mtls_certs(client_spiffe);
        let listener = TcpListener::bind_test("127.0.0.1:0")
            .await
            .expect("bind waypoint");
        let addr = listener.local_addr().expect("waypoint addr");
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let serve_state = state.clone();
        let server_config = hbone_server_config(&certs);
        tokio::spawn(async move {
            let _ = start_proxy_listener_with_bound_listener_and_mesh_direction(
                listener,
                serve_state,
                shutdown_rx,
                Some(server_config),
                Some(MeshTrafficDirection::Inbound),
            )
            .await;
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        let (sender, conn_task) = connect_hbone_h2_mtls(addr, hbone_client_config(&certs)).await;
        Self {
            state,
            backends,
            sender,
            conn_task,
            shutdown_tx,
            certs,
            addr,
        }
    }

    /// Send an HBONE CONNECT for `authority` with optional extra headers.
    async fn connect_with(
        &mut self,
        authority: &str,
        headers: &[(&str, &str)],
    ) -> (hyper::Response<h2::RecvStream>, h2::SendStream<Bytes>) {
        let mut builder = Request::builder().method(Method::CONNECT).uri(authority);
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        let request = builder.body(()).expect("CONNECT request");
        let (response, send) = self
            .sender
            .send_request(request, false)
            .expect("send CONNECT");
        let response = tokio::time::timeout(DEADLINE, response)
            .await
            .expect("CONNECT answered within the deadline")
            .expect("CONNECT response");
        (response, send)
    }

    /// [`Self::connect_with`] as a `connect-udp` CONNECT.
    async fn connect_udp(
        &mut self,
        authority: &str,
        headers: &[(&str, &str)],
    ) -> (hyper::Response<h2::RecvStream>, h2::SendStream<Bytes>) {
        let mut marked = vec![("x-ferrum-mesh-protocol", "udp")];
        marked.extend_from_slice(headers);
        self.connect_with(authority, &marked).await
    }

    /// Open an admitted L7 tunnel to `authority`.
    async fn tunnel(&mut self, authority: &str, headers: &[(&str, &str)]) -> TunnelStream {
        let (response, send) = self.connect_with(authority, headers).await;
        assert_eq!(
            response.status(),
            StatusCode::OK,
            "an authenticated CONNECT to a bound Service HTTP port is admitted"
        );
        TunnelStream {
            send,
            recv: response.into_body(),
            buffered: Bytes::new(),
        }
    }

    async fn teardown(self) {
        let _ = self.shutdown_tx.send(true);
        self.conn_task.abort();
        self.backends.stop();
    }
}

// ── The tunnel as an inner-HTTP transport ──────────────────────────────────

/// One HBONE CONNECT stream as a byte transport for an inner HTTP client.
struct TunnelStream {
    send: h2::SendStream<Bytes>,
    recv: h2::RecvStream,
    buffered: Bytes,
}

impl AsyncRead for TunnelStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        loop {
            if !this.buffered.is_empty() {
                let n = buf.remaining().min(this.buffered.len());
                let chunk = this.buffered.split_to(n);
                buf.put_slice(&chunk);
                return Poll::Ready(Ok(()));
            }
            match ready!(this.recv.poll_data(cx)) {
                None => return Poll::Ready(Ok(())),
                Some(Ok(chunk)) => {
                    let _ = this.recv.flow_control().release_capacity(chunk.len());
                    this.buffered = chunk;
                }
                Some(Err(error)) => return Poll::Ready(Err(std::io::Error::other(error))),
            }
        }
    }
}

impl AsyncWrite for TunnelStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        this.send.reserve_capacity(buf.len());
        match ready!(this.send.poll_capacity(cx)) {
            None => Poll::Ready(Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe))),
            Some(Err(error)) => Poll::Ready(Err(std::io::Error::other(error))),
            Some(Ok(capacity)) => {
                let n = capacity.min(buf.len());
                this.send
                    .send_data(Bytes::copy_from_slice(&buf[..n]), false)
                    .map_err(std::io::Error::other)?;
                Poll::Ready(Ok(n))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let _ = self.get_mut().send.send_data(Bytes::new(), true);
        Poll::Ready(Ok(()))
    }
}

type InnerH1 = hyper::client::conn::http1::SendRequest<Empty<Bytes>>;

async fn inner_http1(tunnel: TunnelStream) -> InnerH1 {
    let (sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tunnel))
        .await
        .expect("inner HTTP/1.1 handshake");
    tokio::spawn(async move {
        let _ = connection.await;
    });
    sender
}

/// An inner response: status, headers and body text.
struct InnerResponse {
    status: StatusCode,
    headers: hyper::HeaderMap,
    body: String,
}

impl InnerResponse {
    /// The serving backend's marker (first body line).
    fn served_by(&self) -> &str {
        self.body.lines().next().unwrap_or_default()
    }
}

async fn send_h1(sender: &mut InnerH1, request: Request<Empty<Bytes>>) -> InnerResponse {
    sender.ready().await.expect("inner HTTP/1.1 sender ready");
    let response = tokio::time::timeout(DEADLINE, sender.send_request(request))
        .await
        .expect("inner response within the deadline")
        .expect("inner response");
    let status = response.status();
    let headers = response.headers().clone();
    let body = response
        .into_body()
        .collect()
        .await
        .expect("inner body")
        .to_bytes();
    InnerResponse {
        status,
        headers,
        body: String::from_utf8_lossy(&body).into_owned(),
    }
}

fn get(path: &str, host_header: &str) -> Request<Empty<Bytes>> {
    Request::builder()
        .method(Method::GET)
        .uri(path)
        .header("host", host_header)
        .body(Empty::new())
        .expect("inner request")
}

/// The peer must see its CONNECT stream reset with `RST_STREAM(CONNECT_ERROR)`,
/// never a clean `END_STREAM`. Bytes buffered before the reset are drained.
async fn assert_reset_with_connect_error(recv: &mut h2::RecvStream) {
    let error = tokio::time::timeout(DEADLINE, async {
        loop {
            match recv.data().await {
                None => return None,
                Some(Err(error)) => return Some(error),
                Some(Ok(chunk)) => {
                    let _ = recv.flow_control().release_capacity(chunk.len());
                }
            }
        }
    })
    .await
    .expect("the tunnel ends toward the peer")
    .expect("the tunnel is reset, not ended with END_STREAM");
    assert_eq!(error.reason(), Some(h2::Reason::CONNECT_ERROR));
}

/// Like [`assert_reset_with_connect_error`], but deliberately withholds all
/// HTTP/2 flow-control credit while draining buffered DATA frames so a stalled
/// outer stream must deliver `RST_STREAM(CONNECT_ERROR)` at zero window.
async fn assert_reset_with_connect_error_without_credit(recv: &mut h2::RecvStream) {
    let error = tokio::time::timeout(DEADLINE, async {
        loop {
            match recv.data().await {
                None => return None,
                Some(Err(error)) => return Some(error),
                Some(Ok(_chunk)) => {}
            }
        }
    })
    .await
    .expect("the tunnel ends toward the peer without additional credit")
    .expect("the tunnel is reset, not ended with END_STREAM");
    assert_eq!(error.reason(), Some(h2::Reason::CONNECT_ERROR));
}

async fn wait_until(mut condition: impl FnMut() -> bool, what: &str) {
    tokio::time::timeout(DEADLINE, async {
        while !condition() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for {what}"));
}

// ── Tests ──────────────────────────────────────────────────────────────────

/// Acceptance: a 90/10 weighted split checked over 1000 selections, through
/// one real HBONE tunnel carrying 1000 inner HTTP/1.1 keep-alive requests.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn inner_http1_requests_follow_the_bound_services_90_10_split_over_1000_selections() {
    let mut waypoint = Waypoint::start(Scenario {
        virtual_services: vec![virtual_service("reviews-split", split_90_10())],
        ..Scenario::default()
    })
    .await;
    let tunnel = waypoint
        .tunnel(&format!("{}:{SERVICE_PORT}", host("reviews")), &[])
        .await;
    let mut inner = inner_http1(tunnel).await;
    let mut reviews = 0usize;
    let mut ratings = 0usize;
    for _ in 0..1000 {
        let response = send_h1(&mut inner, get("/", &host("reviews"))).await;
        assert_eq!(response.status, StatusCode::OK, "{}", response.body);
        match response.served_by() {
            "reviews" => reviews += 1,
            "ratings" => ratings += 1,
            other => panic!("unexpected backend marker {other:?}"),
        }
    }
    assert_eq!(reviews + ratings, 1000);
    assert!(
        (850..=950).contains(&reviews),
        "the 90/10 split holds over 1000 selections: reviews={reviews} ratings={ratings}"
    );
    assert!(ratings > 0, "the 10% leg is selected");
    assert_eq!(
        waypoint.state.service_waypoint_l7_metrics.active_tunnels(),
        1,
        "the live tunnel holds one active-tunnel gauge slot"
    );
    assert_eq!(waypoint.state.hbone_admission_fence.live_tunnels(), 1);
    waypoint.teardown().await;
}

/// Acceptance: URI, header, method and `sourceNamespace` match dispatch, a
/// URI rewrite and a fault, served at L7 inside the tunnel over inner HTTP/2.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn inner_http2_requests_apply_match_dispatch_rewrite_and_fault() {
    let mut waypoint = Waypoint::start(Scenario {
        virtual_services: vec![virtual_service("reviews-matches", match_dispatch_spec())],
        ..Scenario::default()
    })
    .await;
    let tunnel = waypoint
        .tunnel(&format!("{}:{SERVICE_PORT}", host("reviews")), &[])
        .await;
    let (mut inner, connection) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tunnel))
            .await
            .expect("inner HTTP/2 handshake");
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let authority = format!("http://{}:{SERVICE_PORT}", host("reviews"));
    let mut send = |method: Method, path: &str, headers: &[(&str, &str)]| {
        let mut builder = Request::builder()
            .method(method)
            .uri(format!("{authority}{path}"));
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        let request = builder.body(Empty::<Bytes>::new()).expect("inner request");
        inner.send_request(request)
    };
    let collect = |response: hyper::Response<hyper::body::Incoming>| async move {
        let status = response.status();
        let headers = response.headers().clone();
        let body = response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes();
        InnerResponse {
            status,
            headers,
            body: String::from_utf8_lossy(&body).into_owned(),
        }
    };

    let plain = collect(send(Method::GET, "/", &[]).await.expect("plain")).await;
    assert_eq!(plain.status, StatusCode::OK);
    assert_eq!(plain.served_by(), "reviews");

    let canary = collect(
        send(Method::GET, "/", &[("x-canary", "true")])
            .await
            .expect("canary"),
    )
    .await;
    assert_eq!(canary.served_by(), "ratings", "header match dispatches");

    let deleted = collect(send(Method::DELETE, "/item", &[]).await.expect("delete")).await;
    assert_eq!(deleted.served_by(), "ratings", "method match dispatches");

    let same_namespace = collect(
        send(Method::GET, "/same-namespace", &[])
            .await
            .expect("source namespace"),
    )
    .await;
    assert_eq!(
        same_namespace.served_by(),
        "ratings",
        "sourceNamespace is matched on the tunnel's verified source principal"
    );

    let legacy = collect(
        send(Method::GET, "/legacy/page", &[])
            .await
            .expect("rewrite"),
    )
    .await;
    assert_eq!(legacy.served_by(), "reviews");
    assert!(
        legacy.body.contains("GET /modern"),
        "the URI rewrite reaches the backend: {}",
        legacy.body
    );

    let teapot = collect(send(Method::GET, "/teapot", &[]).await.expect("fault")).await;
    assert_eq!(teapot.status.as_u16(), 418, "the fault abort answers");
    waypoint.teardown().await;
}

/// Acceptance: a standalone `http[].corsPolicy` on the reviews host answers
/// preflight requests at L7 inside the tunnel over inner HTTP/2 without
/// collapsing onto sibling routes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn inner_http2_requests_apply_cors_policy() {
    let mut waypoint = Waypoint::start(Scenario {
        virtual_services: vec![virtual_service("reviews-cors", cors_policy_spec())],
        ..Scenario::default()
    })
    .await;
    let tunnel = waypoint
        .tunnel(&format!("{}:{SERVICE_PORT}", host("reviews")), &[])
        .await;
    let (mut inner, connection) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tunnel))
            .await
            .expect("inner HTTP/2 handshake");
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let authority = format!("http://{}:{SERVICE_PORT}", host("reviews"));
    let mut send = |method: Method, path: &str, headers: &[(&str, &str)]| {
        let mut builder = Request::builder()
            .method(method)
            .uri(format!("{authority}{path}"));
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        let request = builder.body(Empty::<Bytes>::new()).expect("inner request");
        inner.send_request(request)
    };
    let collect = |response: hyper::Response<hyper::body::Incoming>| async move {
        let status = response.status();
        let headers = response.headers().clone();
        let body = response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes();
        InnerResponse {
            status,
            headers,
            body: String::from_utf8_lossy(&body).into_owned(),
        }
    };

    let preflight = collect(
        send(
            Method::OPTIONS,
            "/",
            &[
                ("origin", "https://ui.example"),
                ("access-control-request-method", "GET"),
            ],
        )
        .await
        .expect("preflight"),
    )
    .await;
    assert_eq!(
        preflight
            .headers
            .get("access-control-allow-origin")
            .and_then(|value| value.to_str().ok()),
        Some("https://ui.example"),
        "the CORS policy answers the preflight"
    );

    let plain = collect(send(Method::GET, "/", &[]).await.expect("plain")).await;
    assert_eq!(plain.status, StatusCode::OK);
    assert_eq!(plain.served_by(), "reviews");
    waypoint.teardown().await;
}

/// Acceptance: an inner `Host` naming another bound Service (or any other
/// host) inside a tunnel admitted for reviews is refused `403
/// service_waypoint_host_mismatch` and never reaches another Service.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn inner_host_spoofing_is_refused_403_and_never_reaches_another_bound_service() {
    let mut waypoint = Waypoint::start(Scenario::default()).await;
    let tunnel = waypoint
        .tunnel(&format!("{}:{SERVICE_PORT}", host("reviews")), &[])
        .await;
    let mut inner = inner_http1(tunnel).await;
    let cutoff = ferrum_edge::time_compat::UtcTimestamp::now();
    for spoofed in [
        host("ratings"),
        "ratings".to_string(),
        format!("{}:{SERVICE_PORT}", host("ratings")),
        "attacker.example.com".to_string(),
        // The bound host on a port the tunnel was not admitted for.
        format!("{}:9999", host("reviews")),
    ] {
        let response = send_h1(&mut inner, get("/", &spoofed)).await;
        assert_eq!(
            response.status,
            StatusCode::FORBIDDEN,
            "inner Host {spoofed:?} is refused"
        );
        assert!(
            response.body.contains("does not match"),
            "the refusal names the host mismatch: {}",
            response.body
        );
    }
    assert!(
        waypoint
            .backends
            .requests_to(&waypoint.backends.ratings_log)
            .is_empty(),
        "a spoofed host never reaches the other bound Service"
    );
    assert_eq!(
        waypoint
            .state
            .service_waypoint_l7_metrics
            .route_refusals(ServiceWaypointRouteRefusal::HostMismatch),
        5
    );
    let denies = ferrum_edge::modes::mesh::policy_deny_log::global().aggregate_recent(cutoff, 50);
    assert!(
        denies
            .grouped
            .iter()
            .any(|group| group.rule == "service_waypoint_host_mismatch"
                && group.source.as_deref() == Some(CLIENT_SPIFFE)),
        "the refusal is on /mesh/policy-denies/recent with the tunnel's principal"
    );
    // The bound Service itself, short name included, still answers.
    for admitted in [host("reviews"), "reviews".to_string()] {
        let response = send_h1(&mut inner, get("/", &admitted)).await;
        assert_eq!(response.status, StatusCode::OK, "{admitted}");
        assert_eq!(response.served_by(), "reviews");
    }
    waypoint.teardown().await;
}

/// Acceptance: non-HTTP bytes inside an HTTP-port CONNECT reset the tunnel
/// with `CONNECT_ERROR` and are never relayed at L4.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn non_http_bytes_inside_an_http_port_connect_reset_with_connect_error() {
    let mut waypoint = Waypoint::start(Scenario::default()).await;
    let (response, mut send) = waypoint
        .connect_with(&format!("{REVIEWS_VIP}:{SERVICE_PORT}"), &[])
        .await;
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "the ClusterIP authority of a bound Service HTTP port is terminated"
    );
    let mut recv = response.into_body();
    // A TLS ClientHello prefix: not HTTP/1.1, not the HTTP/2 preface.
    send.send_data(
        Bytes::from_static(b"\x16\x03\x01\x00\xa5\x01\x00\x00\xa1\x03\x03\xd4\xfe\x81\x07"),
        false,
    )
    .expect("send non-HTTP bytes");
    assert_reset_with_connect_error(&mut recv).await;
    wait_until(
        || {
            waypoint
                .state
                .service_waypoint_l7_metrics
                .terminations(ServiceWaypointL7TunnelTermination::InnerProtocolError)
                == 1
        },
        "the inner protocol error termination",
    )
    .await;
    assert!(
        waypoint
            .backends
            .requests_to(&waypoint.backends.reviews_log)
            .is_empty(),
        "nothing reached the backing workload: the bytes were never relayed"
    );
    wait_until(
        || {
            waypoint.state.hbone_admission_fence.live_tunnels() == 0
                && waypoint.state.service_waypoint_l7_metrics.active_tunnels() == 0
        },
        "the fence entry and gauge release",
    )
    .await;
    waypoint.teardown().await;
}

/// Acceptance: removing the Service's waypoint binding revokes the live L7
/// tunnel through the admission fence and cuts it with `CONNECT_ERROR`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn withdrawing_the_binding_revokes_the_live_l7_tunnel_with_connect_error() {
    let mut waypoint = Waypoint::start(Scenario::default()).await;
    let (response, send) = waypoint
        .connect_with(&format!("{}:{SERVICE_PORT}", host("ratings")), &[])
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let mut tunnel = TunnelStream {
        send,
        recv: response.into_body(),
        buffered: Bytes::new(),
    };
    tunnel
        .write_all(b"GET / HTTP/1.1\r\nhost: ratings\r\n\r\n")
        .await
        .expect("inner request");
    let mut head = vec![0_u8; 12];
    tokio::time::timeout(DEADLINE, tunnel.read_exact(&mut head))
        .await
        .expect("inner response within the deadline")
        .expect("inner response head");
    assert_eq!(&head, b"HTTP/1.1 200");
    assert_eq!(waypoint.state.hbone_admission_fence.live_tunnels(), 1);

    // `istio.io/use-waypoint` is removed from ratings.
    let withdrawn = prepared(
        &waypoint.backends,
        &Scenario {
            unbind_ratings: true,
            ..Scenario::default()
        },
    );
    assert_eq!(
        publish_prepared_mesh_config_for_test(&waypoint.state, withdrawn),
        ConfigApplyOutcome::Applied
    );
    assert_reset_with_connect_error(&mut tunnel.recv).await;
    wait_until(
        || {
            waypoint
                .state
                .hbone_admission_fence
                .revocations(HboneRevocationReason::RelayDestination)
                == 1
        },
        "the relay_destination revocation",
    )
    .await;
    wait_until(
        || {
            waypoint
                .state
                .service_waypoint_l7_metrics
                .terminations(ServiceWaypointL7TunnelTermination::FenceRevoked)
                == 1
        },
        "the fence_revoked termination",
    )
    .await;
    // The next CONNECT for the unbound Service is no longer terminated.
    let (refused, _send) = waypoint
        .connect_with(&format!("{}:{SERVICE_PORT}", host("ratings")), &[])
        .await;
    assert_ne!(refused.status(), StatusCode::OK);
    waypoint.teardown().await;
}

/// Acceptance: live peer-trust revocation (the enforced CRL now revokes the
/// peer's leaf) cuts the outer L7 tunnel with `CONNECT_ERROR`, and the
/// revoked peer's next CONNECT is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revoking_the_peer_credential_cuts_the_live_l7_tunnel() {
    let mut waypoint = Waypoint::start(Scenario::default()).await;
    // The inbound admission trust the peer's chain anchors in, so the
    // tunnel's credential is judged by the fence for its whole life.
    let slot = ferrum_edge::tls::shared_bundle_slot(Some(inbound_trust_bundle(&waypoint.certs)));
    waypoint.state.install_mesh_inbound_admission_trust(&slot);

    let (response, _send) = waypoint
        .connect_with(&format!("{}:{SERVICE_PORT}", host("reviews")), &[])
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let mut recv = response.into_body();
    assert_eq!(waypoint.state.hbone_admission_fence.live_tunnels(), 1);

    assert!(
        waypoint.state.publish_mesh_inbound_crls(Arc::new(vec![
            waypoint
                .certs
                .signed_crl(&[super::super::mesh_hbone_tests::HBONE_CLIENT_LEAF_SERIAL])
        ])),
        "the enforced CRL set changes"
    );
    assert_reset_with_connect_error(&mut recv).await;
    wait_until(
        || {
            waypoint
                .state
                .hbone_admission_fence
                .revocations(HboneRevocationReason::PeerRevoked)
                == 1
        },
        "the peer_revoked revocation",
    )
    .await;
    wait_until(
        || {
            waypoint
                .state
                .service_waypoint_l7_metrics
                .terminations(ServiceWaypointL7TunnelTermination::FenceRevoked)
                == 1
        },
        "the fence_revoked termination",
    )
    .await;
    let (refused, _send) = waypoint
        .connect_with(&format!("{}:{SERVICE_PORT}", host("reviews")), &[])
        .await;
    assert_eq!(
        refused.status(),
        StatusCode::FORBIDDEN,
        "the revoked peer's next CONNECT is refused"
    );
    waypoint.teardown().await;
}

/// The inbound admission trust for the fixture CA: the peer's own trust
/// domain anchored on the CA that issued its leaf.
fn inbound_trust_bundle(certs: &HboneMtlsCerts) -> ferrum_edge::identity::SvidBundle {
    use ferrum_edge::identity::{SpiffeId, SvidBundle, TrustBundle, TrustBundleSet};
    SvidBundle {
        spiffe_id: SpiffeId::new("spiffe://cluster.local/ns/default/sa/waypoint")
            .expect("waypoint spiffe id"),
        cert_chain_der: vec![certs.client_leaf_der()],
        private_key_pkcs8_der: vec![8, 8, 8].into(),
        trust_bundles: TrustBundleSet {
            local: TrustBundle {
                trust_domain: TrustDomain::new("cluster.local").expect("trust domain"),
                x509_authorities: vec![certs.ca_der()],
                jwt_authorities: Vec::new(),
                refresh_hint_seconds: None,
            },
            federated: Default::default(),
        },
    }
}

/// Acceptance: a CONNECT authority that two bound Services own on the same
/// backing endpoint is refused before any upgrade, never guessed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_ambiguous_backing_endpoint_authority_is_refused_before_any_upgrade() {
    let non_loopback_ip = discover_bindable_non_loopback_local_ip().await;
    let backends = start_backends_with(non_loopback_ip, non_loopback_ip).await;
    let mut waypoint = Waypoint::start_with(
        backends,
        Scenario {
            ambiguous_alias: true,
            ..Scenario::default()
        },
        CLIENT_SPIFFE,
    )
    .await;
    // Both bound Services materialized an L7 binding on the one non-loopback
    // backing endpoint, so the ambiguity under test exercises the L7
    // classification branch rather than the L4 loopback guard.
    let reviews_addr = waypoint.backends.reviews;
    {
        let config = waypoint.state.config.load();
        let bindings = &config
            .mesh
            .as_ref()
            .expect("prepared mesh config")
            .service_waypoint_l7_bindings;
        for service in ["reviews", "reviews-alias"] {
            assert!(
                bindings
                    .iter()
                    .any(|binding| binding.target.service == service
                        && binding.backing_endpoints.iter().any(|(address, port)| {
                            !address.is_loopback()
                                && *address == reviews_addr.ip()
                                && *port == reviews_addr.port()
                        })),
                "fixture: {service} materializes an L7 binding on the shared non-loopback endpoint"
            );
        }
    }
    let reviews_endpoint = reviews_addr.to_string();
    let (response, _send) = waypoint.connect_with(&reviews_endpoint, &[]).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let mut recv = response.into_body();
    let mut body = Vec::new();
    while let Some(chunk) = tokio::time::timeout(DEADLINE, recv.data())
        .await
        .expect("timed out reading ambiguous CONNECT refusal body")
    {
        body.extend_from_slice(&chunk.expect("ambiguous CONNECT refusal body chunk"));
    }
    let body_text = String::from_utf8_lossy(&body);
    assert!(
        body_text.contains("more than one bound Service port"),
        "expected ambiguity refusal body, got {body_text:?}"
    );
    assert_eq!(waypoint.state.hbone_admission_fence.live_tunnels(), 0);
    // Each Service's own host stays unambiguous.
    let tunnel = waypoint
        .tunnel(&format!("{}:{SERVICE_PORT}", host("reviews")), &[])
        .await;
    let mut inner = inner_http1(tunnel).await;
    assert_eq!(
        send_h1(&mut inner, get("/", &host("reviews"))).await.status,
        StatusCode::OK
    );
    waypoint.teardown().await;
}

/// Acceptance: stream-family ports and `connect-udp` on bound Services stay
/// on the L4 relay: the bytes are relayed verbatim, nothing is terminated.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stream_family_ports_and_connect_udp_stay_on_the_l4_relay() {
    let stream_ip = discover_bindable_non_loopback_local_ip().await;
    let backends = start_backends_at(stream_ip).await;
    let mut waypoint = Waypoint::start_with(
        backends,
        Scenario {
            max_connections: 1,
            ..Scenario::default()
        },
        CLIENT_SPIFFE,
    )
    .await;

    // A raw TCP stream to the reviews-stream workload's stream-family port.
    let tcp_endpoint = waypoint.backends.tcp_echo.to_string();
    let (response, mut send) = waypoint.connect_with(&tcp_endpoint, &[]).await;
    assert_eq!(response.status(), StatusCode::OK, "the L4 relay admits it");
    let mut recv = response.into_body();
    send.send_data(Bytes::from_static(b"not-http\x00\x01"), false)
        .expect("send raw bytes");
    let echoed = tokio::time::timeout(DEADLINE, recv.data())
        .await
        .expect("echo within the deadline")
        .expect("echo chunk")
        .expect("echo bytes");
    assert_eq!(&echoed[..], b"not-http\x00\x01", "relayed verbatim at L4");

    // A connect-udp tunnel naming the reviews-stream workload's UDP port.
    let udp_endpoint = waypoint.backends.udp_echo.to_string();
    let (udp_response, mut udp_send) = {
        let (response, send) = waypoint
            .sender
            .send_request(udp_connect_request(&udp_endpoint), false)
            .expect("send connect-udp");
        (
            tokio::time::timeout(DEADLINE, response)
                .await
                .expect("connect-udp answered")
                .expect("connect-udp response"),
            send,
        )
    };
    assert_eq!(udp_response.status(), StatusCode::OK);
    let mut udp_recv = udp_response.into_body();
    udp_send
        .send_data(frame_datagram(b"datagram"), false)
        .expect("send datagram");
    let reply = tokio::time::timeout(DEADLINE, read_framed_datagram(&mut udp_recv))
        .await
        .expect("datagram reply within the deadline");
    assert_eq!(reply, b"pong:datagram");

    // Neither tunnel was terminated at L7: the L7-only semaphore permit stayed
    // untouched even while both L4 relays are open in the admission fence, and
    // no L7 termination counters moved.
    assert_eq!(
        waypoint
            .state
            .service_waypoint_l7_tunnels
            .as_ref()
            .expect("max_connections=1 initializes L7 tunnel semaphore")
            .available_permits(),
        1
    );
    assert_eq!(
        waypoint.state.service_waypoint_l7_metrics.active_tunnels(),
        0
    );
    for reason in ServiceWaypointL7TunnelTermination::ALL {
        assert_eq!(
            waypoint
                .state
                .service_waypoint_l7_metrics
                .terminations(reason),
            0,
            "{}",
            reason.as_str()
        );
    }
    waypoint.teardown().await;
}

/// A bound, running loopback workload is not a ServiceWaypoint L4 target.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn l4_relay_refuses_a_bound_loopback_stream_workload() {
    let mut waypoint = Waypoint::start(Scenario::default()).await;
    let target = waypoint.backends.tcp_echo;
    assert!(
        target.ip().is_loopback(),
        "fixture: TCP echo is on loopback"
    );
    let (response, _) = waypoint.connect_with(&target.to_string(), &[]).await;
    assert_eq!(
        response.status(),
        StatusCode::FORBIDDEN,
        "ServiceWaypoint L4 relay refuses a bound loopback target"
    );
    waypoint.teardown().await;
}

// ── Issue #7780: stream CONNECTs to NodeWaypoint-enrolled pods ─────────────

/// What a fake NodeWaypoint saw on one HBONE CONNECT.
struct NodeWaypointHop {
    authority: String,
    asserted_source: Option<String>,
    /// The mesh transport marker: `hbone` for a byte stream, `udp` for
    /// datagrams.
    protocol: Option<String>,
}

/// A fake NodeWaypoint HBONE terminator on `listener`: SPIFFE mTLS presenting
/// `presented_spiffe` (issued by the fixture CA, which it also trusts for the
/// client), answering each CONNECT `200` and echoing its bytes, and reporting
/// the CONNECT authority, its marker and the asserted source principal. With
/// `advertise_reuse` it grants inner-connection reuse on its `200`.
fn spawn_fake_node_waypoint(
    listener: TcpListener,
    certs: &HboneMtlsCerts,
    presented_spiffe: &str,
    advertise_reuse: bool,
) -> (
    tokio::sync::mpsc::UnboundedReceiver<NodeWaypointHop>,
    tokio::task::JoinHandle<()>,
) {
    let (leaf, key) = certs.issue_spiffe_svid(presented_spiffe);
    let bundle = svid_bundle(presented_spiffe, leaf, key, certs.ca_der());
    let slot: ferrum_edge::identity::SharedSvidBundle =
        Arc::new(arc_swap::ArcSwap::new(Arc::new(Some(bundle))));
    let server_config =
        ferrum_edge::tls::spiffe::build_spiffe_inbound_config(slot, true, Arc::new(Vec::new()))
            .expect("fake NodeWaypoint server config");
    let acceptor = tokio_rustls::TlsAcceptor::from(server_config);
    let (hops_tx, hops_rx) = tokio::sync::mpsc::unbounded_channel();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let acceptor = acceptor.clone();
            let hops_tx = hops_tx.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let Ok(mut h2) = h2::server::handshake(tls).await else {
                    return;
                };
                while let Some(Ok((request, mut respond))) = h2.accept().await {
                    let identity = ferrum_edge::modes::mesh::hbone::HboneIdentity::from_headers(
                        request.headers(),
                    );
                    let _ = hops_tx.send(NodeWaypointHop {
                        authority: request.uri().to_string(),
                        asserted_source: identity
                            .source_principal
                            .as_ref()
                            .map(|id| id.as_str().to_string()),
                        protocol: request
                            .headers()
                            .get("x-ferrum-mesh-protocol")
                            .and_then(|marker| marker.to_str().ok())
                            .map(str::to_string),
                    });
                    tokio::spawn(async move {
                        let mut recv = request.into_body();
                        let mut response = hyper::Response::builder().status(StatusCode::OK);
                        if advertise_reuse {
                            response = response.header(
                                ferrum_edge::modes::mesh::hbone::TUNNEL_REUSE_HEADER,
                                ferrum_edge::modes::mesh::hbone::TUNNEL_REUSE_FENCED,
                            );
                        }
                        let response = response.body(()).expect("CONNECT response");
                        let Ok(mut send) = respond.send_response(response, false) else {
                            return;
                        };
                        while let Some(Ok(chunk)) = recv.data().await {
                            let _ = recv.flow_control().release_capacity(chunk.len());
                            if send.send_data(chunk, false).is_err() {
                                return;
                            }
                        }
                        let _ = send.send_data(Bytes::new(), true);
                    });
                }
            });
        }
    });
    (hops_rx, handle)
}

fn svid_bundle(
    spiffe_id: &str,
    leaf_der: Vec<u8>,
    key_der: Vec<u8>,
    ca_der: Vec<u8>,
) -> ferrum_edge::identity::SvidBundle {
    let id = ferrum_edge::identity::spiffe::SpiffeId::new(spiffe_id).expect("SPIFFE ID");
    ferrum_edge::identity::SvidBundle {
        spiffe_id: id.clone(),
        cert_chain_der: vec![leaf_der],
        private_key_pkcs8_der: key_der.into(),
        trust_bundles: ferrum_edge::identity::TrustBundleSet::local_only(
            ferrum_edge::identity::TrustBundle {
                trust_domain: id.trust_domain().clone(),
                x509_authorities: vec![ca_der],
                jwt_authorities: Vec::new(),
                refresh_hint_seconds: None,
            },
        ),
    }
}

/// A ServiceWaypoint with the enrolled `orders` Service bound, its own
/// gateway SVID installed, and a fake NodeWaypoint that presents
/// `presented_spiffe` while the slice pins `NODE_WAYPOINT_SPIFFE`.
async fn start_enrolled_stream_waypoint(
    presented_spiffe: &str,
) -> (
    Waypoint,
    tokio::sync::mpsc::UnboundedReceiver<NodeWaypointHop>,
    tokio::task::JoinHandle<()>,
) {
    start_enrolled_stream_waypoint_with(presented_spiffe, CLIENT_SPIFFE, false).await
}

async fn start_enrolled_stream_waypoint_with(
    presented_spiffe: &str,
    client_spiffe: &str,
    node_waypoint_advertises_reuse: bool,
) -> (
    Waypoint,
    tokio::sync::mpsc::UnboundedReceiver<NodeWaypointHop>,
    tokio::task::JoinHandle<()>,
) {
    start_enrolled_waypoint(
        presented_spiffe,
        client_spiffe,
        node_waypoint_advertises_reuse,
        false,
    )
    .await
}

async fn start_enrolled_waypoint(
    presented_spiffe: &str,
    client_spiffe: &str,
    node_waypoint_advertises_reuse: bool,
    contested: bool,
) -> (
    Waypoint,
    tokio::sync::mpsc::UnboundedReceiver<NodeWaypointHop>,
    tokio::task::JoinHandle<()>,
) {
    let node_waypoint_listener = TcpListener::bind_test("127.0.0.1:0")
        .await
        .expect("bind fake NodeWaypoint");
    let node_waypoint_addr = node_waypoint_listener
        .local_addr()
        .expect("fake NodeWaypoint addr");
    let scenario = Scenario {
        enrolled_stream: Some(EnrolledStream {
            node_waypoint: NodeWaypointEndpoint {
                address: node_waypoint_addr.ip().to_string(),
                hbone_port: node_waypoint_addr.port(),
                spiffe_id: ferrum_edge::identity::spiffe::SpiffeId::new(NODE_WAYPOINT_SPIFFE)
                    .expect("NodeWaypoint SPIFFE ID"),
                node_name: Some("node-a".to_string()),
                node_uid: None,
                network: None,
                cluster: None,
            },
            contested,
        }),
        ..Scenario::default()
    };
    let waypoint = Waypoint::start_with(start_backends().await, scenario, client_spiffe).await;
    // The ServiceWaypoint's own SVID, from the same CA the client and the
    // NodeWaypoint chain to: the identity it originates the hop with.
    let (leaf, key) = waypoint.certs.issue_spiffe_svid(SERVICE_WAYPOINT_SPIFFE);
    waypoint
        .state
        .install_gateway_runtime_svid_bundle(svid_bundle(
            SERVICE_WAYPOINT_SPIFFE,
            leaf,
            key,
            waypoint.certs.ca_der(),
        ));
    let (hops, handle) = spawn_fake_node_waypoint(
        node_waypoint_listener,
        &waypoint.certs,
        presented_spiffe,
        node_waypoint_advertises_reuse,
    );
    (waypoint, hops, handle)
}

/// Issue #7780: a byte-stream CONNECT on a bound stream-family port whose pod
/// is NodeWaypoint-enrolled rides HBONE mTLS to that pod's NodeWaypoint (the
/// path the L7 path already takes), with the pod's address as the inner
/// CONNECT authority and the original client asserted as the source. It is
/// never dialed directly: the pod's address here is unroutable, so a direct
/// dial would end in `504 hbone_connect_timeout`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stream_connect_to_a_node_waypoint_enrolled_pod_rides_hbone_through_its_node_waypoint() {
    let (mut waypoint, mut hops, node_waypoint) =
        start_enrolled_stream_waypoint(NODE_WAYPOINT_SPIFFE).await;
    let authority = format!("{ENROLLED_POD_IP}:{ENROLLED_POD_PORT}");
    let (response, mut send) = waypoint.connect_with(&authority, &[]).await;
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "the L4 relay admits the enrolled pod and reaches it through its NodeWaypoint"
    );
    let mut recv = response.into_body();
    send.send_data(Bytes::from_static(b"raw\x00stream"), false)
        .expect("send raw bytes");
    let echoed = tokio::time::timeout(DEADLINE, recv.data())
        .await
        .expect("echo within the deadline")
        .expect("echo chunk")
        .expect("echo bytes");
    assert_eq!(&echoed[..], b"raw\x00stream", "relayed verbatim at L4");

    let hop = tokio::time::timeout(DEADLINE, hops.recv())
        .await
        .expect("the NodeWaypoint saw the hop")
        .expect("hop record");
    assert_eq!(
        hop.authority, authority,
        "the inner CONNECT names the pod, not the NodeWaypoint"
    );
    assert_eq!(
        hop.asserted_source.as_deref(),
        Some(CLIENT_SPIFFE),
        "the hop asserts the original client, as the L7 path does"
    );
    node_waypoint.abort();
    waypoint.teardown().await;
}

/// Issue #7780: the hop pins the NodeWaypoint's SPIFFE ID. A terminator
/// presenting any other identity is refused, and the relay fails closed
/// rather than falling back to a direct dial of the pod.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stream_connect_to_an_enrolled_pod_refuses_an_unpinned_node_waypoint() {
    let (mut waypoint, mut hops, node_waypoint) =
        start_enrolled_stream_waypoint("spiffe://cluster.local/ns/ferrum-system/sa/impostor").await;
    let authority = format!("{ENROLLED_POD_IP}:{ENROLLED_POD_PORT}");
    let (response, _send) = waypoint.connect_with(&authority, &[]).await;
    assert_eq!(
        response.status(),
        StatusCode::BAD_GATEWAY,
        "an identity mismatch on the hop fails closed, never a direct dial"
    );
    assert!(
        hops.try_recv().is_err(),
        "no CONNECT reached the impostor terminator"
    );
    assert_eq!(waypoint.state.hbone_admission_fence.live_tunnels(), 0);
    node_waypoint.abort();
    waypoint.teardown().await;
}

/// Issue #7780 (review): when a trusted assertor (ztunnel) fronts the caller,
/// the hop asserts the caller the waypoint honored and authorized, never the
/// asserting transport peer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn enrolled_pod_hop_asserts_the_honored_source_not_the_assertor() {
    let (mut waypoint, mut hops, node_waypoint) =
        start_enrolled_stream_waypoint_with(NODE_WAYPOINT_SPIFFE, ZTUNNEL_SPIFFE, false).await;
    let authority = format!("{ENROLLED_POD_IP}:{ENROLLED_POD_PORT}");
    let baggage = format!("source.principal={FRONTEND_SPIFFE}");
    let (response, _send) = waypoint
        .connect_with(&authority, &[("baggage", baggage.as_str())])
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let hop = tokio::time::timeout(DEADLINE, hops.recv())
        .await
        .expect("the NodeWaypoint saw the hop")
        .expect("hop record");
    assert_eq!(
        hop.asserted_source.as_deref(),
        Some(FRONTEND_SPIFFE),
        "the honored caller rides the hop, not the ztunnel that asserted it"
    );
    node_waypoint.abort();
    waypoint.teardown().await;
}

/// Issue #7780 (review): the relay never promises inner-connection reuse its
/// NodeWaypoint hop withheld, so the hop's own admission sees every inner
/// operation; it passes the grant on when the hop gave it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn enrolled_pod_relay_advertises_reuse_only_when_the_hop_does() {
    let reuse = ferrum_edge::modes::mesh::hbone::TUNNEL_REUSE_HEADER;
    let authority = format!("{ENROLLED_POD_IP}:{ENROLLED_POD_PORT}");
    for hop_grants in [true, false] {
        let (mut waypoint, _hops, node_waypoint) =
            start_enrolled_stream_waypoint_with(NODE_WAYPOINT_SPIFFE, CLIENT_SPIFFE, hop_grants)
                .await;
        let (response, _send) = waypoint.connect_with(&authority, &[]).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers().contains_key(reuse),
            hop_grants,
            "reuse advertised iff the NodeWaypoint hop advertised it (hop_grants={hop_grants})"
        );
        node_waypoint.abort();
        waypoint.teardown().await;
    }
}

/// Issue #7780 (review): the hop originates with the ADMITTED generation's
/// gateway trust. While that trust is not live (here: an unresolved trust
/// authority), the relay fails closed before any CONNECT reaches the
/// NodeWaypoint, and never falls back to a direct dial.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn enrolled_pod_hop_fails_closed_without_a_live_gateway_trust_generation() {
    let (mut waypoint, mut hops, node_waypoint) =
        start_enrolled_stream_waypoint(NODE_WAYPOINT_SPIFFE).await;
    waypoint.state.mark_gateway_trust_authority_unresolved();
    let authority = format!("{ENROLLED_POD_IP}:{ENROLLED_POD_PORT}");
    let (response, _send) = waypoint.connect_with(&authority, &[]).await;
    assert_ne!(
        response.status(),
        StatusCode::OK,
        "no hop without a live gateway trust generation"
    );
    assert!(
        hops.try_recv().is_err(),
        "no CONNECT reached the NodeWaypoint"
    );
    assert_eq!(waypoint.state.hbone_admission_fence.live_tunnels(), 0);
    node_waypoint.abort();
    waypoint.teardown().await;
}

// ── Issue #8087: connect-udp to NodeWaypoint-enrolled pods ─────────────────

/// The enrolled pod's UDP endpoint. A direct datagram relay to it would be
/// answered `200` and deliver nothing, because opening a UDP socket reaches
/// nobody.
fn enrolled_udp_authority() -> String {
    format!("{ENROLLED_POD_IP}:{ENROLLED_POD_UDP_PORT}")
}

/// Issue #8087: a `connect-udp` CONNECT to a NodeWaypoint-enrolled pod is
/// relayed as a datagram tunnel to that pod's NodeWaypoint, with the pod's
/// address as the inner authority and the client asserted as the source, and it
/// ends cleanly when the client does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connect_udp_to_an_enrolled_pod_rides_hbone_through_its_node_waypoint() {
    let (mut waypoint, mut hops, node_waypoint) =
        start_enrolled_stream_waypoint(NODE_WAYPOINT_SPIFFE).await;
    let authority = enrolled_udp_authority();
    let (response, mut send) = waypoint.connect_udp(&authority, &[]).await;
    assert_eq!(response.status(), StatusCode::OK);
    let mut recv = response.into_body();
    for payload in [&b"first"[..], &b"second"[..]] {
        send.send_data(frame_datagram(payload), false)
            .expect("send datagram");
        let echoed = tokio::time::timeout(DEADLINE, read_framed_datagram(&mut recv))
            .await
            .expect("datagram through the NodeWaypoint within the deadline");
        assert_eq!(echoed, payload);
    }

    let hop = tokio::time::timeout(DEADLINE, hops.recv())
        .await
        .expect("the NodeWaypoint saw the hop")
        .expect("hop record");
    assert_eq!(hop.authority, authority, "the inner CONNECT names the pod");
    assert_eq!(hop.protocol.as_deref(), Some("udp"));
    assert_eq!(hop.asserted_source.as_deref(), Some(CLIENT_SPIFFE));

    send.send_data(Bytes::new(), true).expect("end the tunnel");
    // END_STREAM arrives on an empty DATA frame, which reads as an empty chunk
    // before the end of the body. A reset would read as an error.
    while let Some(chunk) = tokio::time::timeout(DEADLINE, recv.data())
        .await
        .expect("the relay ends with the client")
    {
        let chunk = chunk.expect("a clean END_STREAM, not a reset");
        assert!(chunk.is_empty(), "no bytes after the last datagram");
    }
    wait_until(
        || waypoint.state.hbone_admission_fence.live_tunnels() == 0,
        "the relay to deregister",
    )
    .await;
    node_waypoint.abort();
    waypoint.teardown().await;
}

/// Issue #8087: the datagram hop fails closed exactly like the byte-stream one.
/// An identity other than the pinned NodeWaypoint, or a gateway without a live
/// trust generation, is a `502`, and mesh records that do not agree on one path
/// are a `403`. None of them falls back to sending datagrams to the pod.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connect_udp_to_an_enrolled_pod_fails_closed_without_its_node_waypoint() {
    const IMPOSTOR_SPIFFE: &str = "spiffe://cluster.local/ns/ferrum-system/sa/impostor";
    for (case, presented, contested, trust_unresolved, expected) in [
        (
            "unpinned identity",
            IMPOSTOR_SPIFFE,
            false,
            false,
            StatusCode::BAD_GATEWAY,
        ),
        (
            "no live gateway trust",
            NODE_WAYPOINT_SPIFFE,
            false,
            true,
            StatusCode::BAD_GATEWAY,
        ),
        (
            "contested path",
            NODE_WAYPOINT_SPIFFE,
            true,
            false,
            StatusCode::FORBIDDEN,
        ),
    ] {
        let (mut waypoint, mut hops, node_waypoint) =
            start_enrolled_waypoint(presented, CLIENT_SPIFFE, false, contested).await;
        if trust_unresolved {
            waypoint.state.mark_gateway_trust_authority_unresolved();
        }
        let (response, _send) = waypoint.connect_udp(&enrolled_udp_authority(), &[]).await;
        assert_eq!(response.status(), expected, "{case}");
        assert!(
            hops.try_recv().is_err(),
            "{case}: no CONNECT reached the NodeWaypoint"
        );
        assert_eq!(
            waypoint.state.hbone_admission_fence.live_tunnels(),
            0,
            "{case}"
        );
        node_waypoint.abort();
        waypoint.teardown().await;
    }
}

/// Issue #8087: the datagram hop asserts the principal the waypoint judged. A
/// trusted assertor's caller counts only with evidence of its pod; without it
/// authorization judges the assertor itself, so the hop names the assertor too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connect_udp_hop_asserts_the_principal_the_waypoint_judged() {
    let with_pod = format!("source.principal={FRONTEND_SPIFFE},source.pod_uid={FRONTEND_POD_UID}");
    let without_pod = format!("source.principal={FRONTEND_SPIFFE}");
    let (mut waypoint, mut hops, node_waypoint) =
        start_enrolled_stream_waypoint_with(NODE_WAYPOINT_SPIFFE, ZTUNNEL_SPIFFE, false).await;
    for (baggage, expected) in [(with_pod, FRONTEND_SPIFFE), (without_pod, ZTUNNEL_SPIFFE)] {
        let (response, _send) = waypoint
            .connect_udp(&enrolled_udp_authority(), &[("baggage", baggage.as_str())])
            .await;
        assert_eq!(response.status(), StatusCode::OK, "{baggage}");
        let hop = tokio::time::timeout(DEADLINE, hops.recv())
            .await
            .expect("the NodeWaypoint saw the hop")
            .expect("hop record");
        assert_eq!(hop.asserted_source.as_deref(), Some(expected), "{baggage}");
    }
    node_waypoint.abort();
    waypoint.teardown().await;
}

/// Issue #8086: a live relay through a NodeWaypoint is judged on the hop its
/// CONNECT dialed. A publication that only redescribes that NodeWaypoint keeps
/// it; one that moves the NodeWaypoint revokes it, on both relays.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn moving_the_node_waypoint_revokes_a_live_relay_through_it() {
    for datagram in [false, true] {
        let (mut waypoint, _hops, node_waypoint) =
            start_enrolled_stream_waypoint(NODE_WAYPOINT_SPIFFE).await;
        let (response, _send) = if datagram {
            waypoint.connect_udp(&enrolled_udp_authority(), &[]).await
        } else {
            let authority = format!("{ENROLLED_POD_IP}:{ENROLLED_POD_PORT}");
            waypoint.connect_with(&authority, &[]).await
        };
        assert_eq!(response.status(), StatusCode::OK, "datagram={datagram}");
        let mut recv = response.into_body();
        let fence = Arc::clone(&waypoint.state.hbone_admission_fence);
        assert_eq!(fence.live_tunnels(), 1);

        let publish = |node_waypoint: NodeWaypointEndpoint| {
            let config = prepared(
                &waypoint.backends,
                &Scenario {
                    enrolled_stream: Some(EnrolledStream {
                        node_waypoint,
                        contested: false,
                    }),
                    ..Scenario::default()
                },
            );
            let requested_before = fence.sweep_epoch();
            let outcome = publish_prepared_mesh_config_for_test(&waypoint.state, config);
            assert!(
                !matches!(outcome, ConfigApplyOutcome::Rejected { .. }),
                "{outcome:?}"
            );
            assert!(
                fence.sweep_epoch() > requested_before,
                "the publication must re-judge live tunnels"
            );
        };
        let admitted = waypoint
            .state
            .config
            .load()
            .mesh
            .as_deref()
            .expect("fixture: a mesh block")
            .inbound_relay_node_waypoint_next_hop(ENROLLED_POD_IP)
            .expect("fixture: one path to the pod")
            .expect("fixture: the pod is enrolled")
            .clone();

        let mut redescribed = admitted.clone();
        redescribed.node_name = Some("node-a-renamed".to_string());
        publish(redescribed);
        wait_until(
            || fence.sweeps_completed() >= fence.sweep_epoch(),
            "the first publication's sweep",
        )
        .await;
        assert_eq!(fence.live_tunnels(), 1, "datagram={datagram}");

        let mut moved = admitted;
        moved.address = "192.0.2.77".to_string();
        publish(moved);
        assert_reset_with_connect_error(&mut recv).await;
        wait_until(
            || fence.revocations(HboneRevocationReason::RelayDestination) == 1,
            "the relay_destination revocation",
        )
        .await;
        node_waypoint.abort();
        waypoint.teardown().await;
    }
}

/// Acceptance: per-branch AuthorizationPolicy. A DENY attached to the
/// ratings Service (`targetRefs`) refuses the header-dispatched branch to
/// ratings while the route's own destination keeps serving; an ALLOW
/// attached to the waypoint's Gateway admits only the client principal.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn per_branch_authorization_policy_judges_the_selected_branch() {
    let deny_ratings = MeshPolicy {
        name: "deny-ratings".to_string(),
        namespace: NAMESPACE.to_string(),
        scope: PolicyScope::TargetRefs {
            attachments: vec![PolicyTargetAttachment::Service {
                namespace: NAMESPACE.to_string(),
                name: "ratings".to_string(),
            }],
        },
        rules: vec![MeshRule {
            action: PolicyAction::Deny,
            ..MeshRule::default()
        }],
    };
    let allow_client_at_gateway = MeshPolicy {
        name: "allow-client-at-waypoint".to_string(),
        namespace: NAMESPACE.to_string(),
        scope: PolicyScope::TargetRefs {
            attachments: vec![PolicyTargetAttachment::Gateway {
                namespace: NAMESPACE.to_string(),
                name: WAYPOINT_NAME.to_string(),
            }],
        },
        rules: vec![MeshRule {
            from: vec![PrincipalMatch {
                spiffe_id_pattern: Some(CLIENT_SPIFFE.to_string()),
                namespace_pattern: None,
                trust_domain: None,
                trust_domain_pattern: None,
            }],
            action: PolicyAction::Allow,
            ..MeshRule::default()
        }],
    };
    let mut waypoint = Waypoint::start(Scenario {
        virtual_services: vec![virtual_service("reviews-matches", match_dispatch_spec())],
        policies: vec![deny_ratings, allow_client_at_gateway],
        ..Scenario::default()
    })
    .await;
    let tunnel = waypoint
        .tunnel(&format!("{}:{SERVICE_PORT}", host("reviews")), &[])
        .await;
    let mut inner = inner_http1(tunnel).await;
    let own = send_h1(&mut inner, get("/", &host("reviews"))).await;
    assert_eq!(own.status, StatusCode::OK, "{}", own.body);
    assert_eq!(own.served_by(), "reviews");

    let mut canary = get("/", &host("reviews"));
    canary
        .headers_mut()
        .insert("x-canary", hyper::header::HeaderValue::from_static("true"));
    let branch = send_h1(&mut inner, canary).await;
    assert_eq!(
        branch.status,
        StatusCode::FORBIDDEN,
        "the ratings branch is judged on ratings' own DENY: {}",
        branch.body
    );
    assert!(
        waypoint
            .backends
            .requests_to(&waypoint.backends.ratings_log)
            .is_empty(),
        "the denied branch is never dialed"
    );
    waypoint.teardown().await;
}

/// Acceptance: the verified outer peer identity and an honored outer baggage
/// `source.principal` reach every inner request; an inner request's own
/// `baggage` header can never assert an identity.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn outer_baggage_principal_is_honored_and_inner_baggage_is_ignored() {
    let allow_frontend = MeshPolicy {
        name: "allow-frontend".to_string(),
        namespace: NAMESPACE.to_string(),
        scope: PolicyScope::TargetRefs {
            attachments: vec![PolicyTargetAttachment::Service {
                namespace: NAMESPACE.to_string(),
                name: "reviews".to_string(),
            }],
        },
        rules: vec![MeshRule {
            from: vec![PrincipalMatch {
                spiffe_id_pattern: Some(FRONTEND_SPIFFE.to_string()),
                namespace_pattern: None,
                trust_domain: None,
                trust_domain_pattern: None,
            }],
            action: PolicyAction::Allow,
            ..MeshRule::default()
        }],
    };
    let mut waypoint = Waypoint::start_as(
        Scenario {
            policies: vec![allow_frontend],
            ..Scenario::default()
        },
        ZTUNNEL_SPIFFE,
    )
    .await;
    let authority = format!("{}:{SERVICE_PORT}", host("reviews"));
    let baggage = format!("source.principal={FRONTEND_SPIFFE}");

    // The trusted assertor asserts frontend on the OUTER CONNECT.
    let asserted = waypoint
        .tunnel(&authority, &[("baggage", baggage.as_str())])
        .await;
    let mut inner = inner_http1(asserted).await;
    let response = send_h1(&mut inner, get("/", &host("reviews"))).await;
    assert_eq!(
        response.status,
        StatusCode::OK,
        "the honored outer assertion authorizes the inner request: {}",
        response.body
    );

    // No outer assertion: an inner `baggage` header asserting frontend is
    // application data, never an identity.
    let plain = waypoint.tunnel(&authority, &[]).await;
    let mut inner = inner_http1(plain).await;
    let mut forged = get("/", &host("reviews"));
    forged.headers_mut().insert(
        "baggage",
        hyper::header::HeaderValue::from_bytes(baggage.as_bytes()).expect("baggage value"),
    );
    let response = send_h1(&mut inner, forged).await;
    assert_eq!(
        response.status,
        StatusCode::FORBIDDEN,
        "an inner baggage header cannot assert the principal"
    );
    waypoint.teardown().await;
}

/// Hop-limit loop prevention applies to every inner request.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_inner_request_at_the_hop_limit_is_refused_loop_detected() {
    let mut waypoint = Waypoint::start(Scenario::default()).await;
    let limit = waypoint.state.env_config.max_proxy_hops;
    assert!(limit > 0, "fixture: the hop limit is enabled by default");
    let tunnel = waypoint
        .tunnel(&format!("{}:{SERVICE_PORT}", host("reviews")), &[])
        .await;
    let mut inner = inner_http1(tunnel).await;
    let mut looping = get("/", &host("reviews"));
    looping.headers_mut().insert(
        "x-ferrum-hops",
        hyper::header::HeaderValue::from_str(&limit.to_string()).expect("hop value"),
    );
    let response = send_h1(&mut inner, looping).await;
    assert_eq!(response.status, StatusCode::LOOP_DETECTED);
    assert!(
        waypoint
            .backends
            .requests_to(&waypoint.backends.reviews_log)
            .is_empty()
    );
    waypoint.teardown().await;
}

/// Acceptance: a direct (non-CONNECT) request on the ServiceWaypoint `:15008`
/// listener never reaches a carried `istio-vs-*` route or a default L7 route.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn direct_requests_on_the_waypoint_listener_never_reach_l7_routes() {
    let mut waypoint = Waypoint::start(Scenario {
        virtual_services: vec![virtual_service("reviews-split", split_90_10())],
        ..Scenario::default()
    })
    .await;
    let request = Request::builder()
        .method(Method::GET)
        .uri(format!("https://{}:{SERVICE_PORT}/", host("reviews")))
        .body(())
        .expect("direct request");
    let (response, _send) = waypoint
        .sender
        .send_request(request, true)
        .expect("send direct request");
    let response = tokio::time::timeout(DEADLINE, response)
        .await
        .expect("direct request answered")
        .expect("direct response");
    assert_ne!(response.status(), StatusCode::OK);
    assert!(
        waypoint
            .backends
            .requests_to(&waypoint.backends.reviews_log)
            .is_empty()
            && waypoint
                .backends
                .requests_to(&waypoint.backends.ratings_log)
                .is_empty(),
        "a direct request reaches no bound Service"
    );
    let _ = waypoint.addr;
    waypoint.teardown().await;
}

/// A peer that closes its tunnel ends it cleanly (`END_STREAM`), and the
/// active-tunnel gauge follows the tunnel's life.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tunnel_the_peer_closes_ends_cleanly_and_releases_its_gauge_slot() {
    let mut waypoint = Waypoint::start(Scenario::default()).await;
    let tunnel = waypoint
        .tunnel(&format!("{}:{SERVICE_PORT}", host("reviews")), &[])
        .await;
    let (mut inner, connection): (InnerH1, _) =
        hyper::client::conn::http1::handshake(TokioIo::new(tunnel))
            .await
            .expect("inner HTTP/1.1 handshake");
    // Recover the open CONNECT transport so the peer explicitly sends END_STREAM.
    let driver = tokio::spawn(connection.without_shutdown());
    assert_eq!(
        send_h1(&mut inner, get("/", &host("reviews"))).await.status,
        StatusCode::OK
    );
    assert_eq!(
        waypoint.state.service_waypoint_l7_metrics.active_tunnels(),
        1
    );
    drop(inner);
    let parts = tokio::time::timeout(DEADLINE, driver)
        .await
        .expect("inner HTTP/1.1 driver timed out")
        .expect("inner HTTP/1.1 driver panicked")
        .expect("inner HTTP/1.1 connection failed");
    let mut tunnel = parts.io.into_inner();
    tunnel
        .send
        .send_data(Bytes::new(), true)
        .expect("send outer H2 END_STREAM");
    wait_until(
        || {
            waypoint
                .state
                .service_waypoint_l7_metrics
                .terminations(ServiceWaypointL7TunnelTermination::CleanClose)
                == 1
        },
        "the clean_close termination",
    )
    .await;
    wait_until(
        || {
            waypoint.state.hbone_admission_fence.live_tunnels() == 0
                && waypoint.state.service_waypoint_l7_metrics.active_tunnels() == 0
        },
        "the fence and gauge release",
    )
    .await;
    drop(tunnel);
    waypoint.teardown().await;
}

/// Read the tunnel until the first body chunk of [`start_pausing_backend`]
/// is here.
async fn read_first_chunk_of_pausing_backend(recv: &mut h2::RecvStream) {
    tokio::time::timeout(DEADLINE, async {
        let mut received = Vec::new();
        while !received.windows(8).any(|bytes| bytes == b"reviews\n") {
            let chunk = recv
                .data()
                .await
                .expect("the tunnel stays open during the response")
                .expect("the tunnel is not reset during the response");
            let _ = recv.flow_control().release_capacity(chunk.len());
            received.extend_from_slice(&chunk);
        }
    })
    .await
    .expect("the first response chunk within the deadline");
}

/// A peer that closes its tunnel in the middle of a response has not ended it
/// cleanly: the tunnel counts as an inner protocol error and is reset.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tunnel_the_peer_closes_mid_response_is_reset_with_connect_error() {
    // The backend sends the first chunk and keeps the rest back for longer
    // than this test runs.
    let (pausing_addr, pausing_handle) = start_pausing_backend(Duration::from_secs(120)).await;
    let mut backends = start_backends().await;
    backends.reviews = pausing_addr;
    backends.handles.push(pausing_handle);
    let mut waypoint = Waypoint::start_with(backends, Scenario::default(), CLIENT_SPIFFE).await;
    let (response, mut send) = waypoint
        .connect_with(&format!("{}:{SERVICE_PORT}", host("reviews")), &[])
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let mut recv = response.into_body();
    let request = format!("GET / HTTP/1.1\r\nHost: {}\r\n\r\n", host("reviews"));
    send.send_data(Bytes::from(request), false)
        .expect("send inner request");
    read_first_chunk_of_pausing_backend(&mut recv).await;

    send.send_data(Bytes::new(), true)
        .expect("send outer H2 END_STREAM");
    assert_reset_with_connect_error(&mut recv).await;
    wait_until(
        || {
            waypoint
                .state
                .service_waypoint_l7_metrics
                .terminations(ServiceWaypointL7TunnelTermination::InnerProtocolError)
                == 1
                && waypoint.state.hbone_admission_fence.live_tunnels() == 0
                && waypoint.state.service_waypoint_l7_metrics.active_tunnels() == 0
        },
        "the inner protocol error termination and the fence and gauge release",
    )
    .await;
    assert_eq!(
        waypoint
            .state
            .service_waypoint_l7_metrics
            .terminations(ServiceWaypointL7TunnelTermination::CleanClose),
        0,
        "a truncated response is not a clean close"
    );
    waypoint.teardown().await;
}

/// A peer that closes its tunnel without granting the window for the rest of
/// its response cannot pin the tunnel, not even with the write-stall bound
/// switched off: the close ends the tunnel, which is reset, and the
/// `FERRUM_MAX_CONNECTIONS` permit is released.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tunnel_the_peer_closes_without_credit_is_reset_and_releases_its_permit() {
    let responder: BackendResponder = Arc::new(|_| vec![b't'; 80 * 1024]);
    let (tail_addr, tail_handle) = start_http_backend(responder).await;
    let mut backends = start_backends().await;
    backends.reviews = tail_addr;
    backends.handles.push(tail_handle);
    let mut waypoint = Waypoint::start_with(
        backends,
        Scenario {
            max_connections: 1,
            http_client_write_timeout_seconds: Some(0),
            ..Scenario::default()
        },
        CLIENT_SPIFFE,
    )
    .await;
    let (response, mut send) = waypoint
        .connect_with(&format!("{}:{SERVICE_PORT}", host("reviews")), &[])
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let mut recv = response.into_body();
    let request = format!("GET / HTTP/1.1\r\nHost: {}\r\n\r\n", host("reviews"));
    send.send_data(Bytes::from(request), false)
        .expect("send inner request");
    // Use up the 65,535-byte outer stream window and grant no more of it.
    tokio::time::timeout(DEADLINE, async {
        let mut received = 0;
        while received < 65_535 {
            received += recv
                .data()
                .await
                .expect("the tunnel stays open during the response")
                .expect("the tunnel is not reset during the response")
                .len();
        }
    })
    .await
    .expect("a full window of the response within the deadline");

    send.send_data(Bytes::new(), true)
        .expect("send outer H2 END_STREAM");
    assert_reset_with_connect_error_without_credit(&mut recv).await;
    let permits = waypoint
        .state
        .service_waypoint_l7_tunnels
        .as_ref()
        .expect("max_connections=1 initializes tunnel semaphore");
    wait_until(
        || {
            waypoint
                .state
                .service_waypoint_l7_metrics
                .terminations(ServiceWaypointL7TunnelTermination::InnerProtocolError)
                == 1
                && waypoint.state.hbone_admission_fence.live_tunnels() == 0
                && permits.available_permits() == 1
        },
        "the inner protocol error termination and the permit release",
    )
    .await;
    waypoint.teardown().await;
}

/// Everything the current thread logs, down to DEBUG.
#[derive(Clone, Default)]
struct CapturedLogs(Arc<std::sync::Mutex<Vec<u8>>>);

impl CapturedLogs {
    /// The lines that mention `needle`.
    fn lines(&self, needle: &str) -> Vec<String> {
        let bytes = self.0.lock().expect("captured logs").clone();
        String::from_utf8_lossy(&bytes)
            .lines()
            .filter(|line| line.contains(needle))
            .map(str::to_owned)
            .collect()
    }
}

impl std::io::Write for CapturedLogs {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("captured logs").extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for CapturedLogs {
    type Writer = CapturedLogs;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

/// The log of a tunnel reset as an inner protocol error says whether the peer
/// closed it too early or sent bytes that are not HTTP. The test runs on one
/// thread, so the tunnel's own task logs into the capture.
#[tokio::test]
async fn a_reset_tunnel_is_logged_with_what_ended_it() {
    const RESET: &str = "ServiceWaypoint L7 HBONE tunnel reset";
    const CLOSED_EARLY: &str =
        "the peer closed it before a request head or a response was complete";
    const NOT_HTTP: &str = "the inner bytes are not valid HTTP, or the inner connection failed";
    let logs = CapturedLogs::default();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_target(false)
        .without_time()
        .with_max_level(tracing::Level::DEBUG)
        .with_writer(logs.clone())
        .finish();
    crate::diagnostic_test_interest::ensure_interest_floor();
    let _guard = tracing::subscriber::set_default(subscriber);

    let (pausing_addr, pausing_handle) = start_pausing_backend(Duration::from_secs(120)).await;
    let mut backends = start_backends().await;
    backends.reviews = pausing_addr;
    backends.handles.push(pausing_handle);
    let mut waypoint = Waypoint::start_with(backends, Scenario::default(), CLIENT_SPIFFE).await;
    let authority = format!("{}:{SERVICE_PORT}", host("reviews"));
    let request = format!("GET / HTTP/1.1\r\nHost: {}\r\n\r\n", host("reviews"));
    let conflicting_lengths = format!(
        "POST / HTTP/1.1\r\nHost: {}\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nxx",
        host("reviews")
    );
    let cases = [
        // Half a request head, and half a response.
        (
            "GET / HTTP/1.1\r\nHost: rev".to_string(),
            false,
            CLOSED_EARLY,
        ),
        (request, true, CLOSED_EARLY),
        // Refused by hyper, and by the framing guard in front of it.
        ("\u{16}\u{3}\u{1}\0".to_string(), false, NOT_HTTP),
        (conflicting_lengths, false, NOT_HTTP),
    ];
    for (index, (bytes, answered, expected)) in cases.into_iter().enumerate() {
        let before = logs.lines(RESET).len();
        let (response, mut send) = waypoint.connect_with(&authority, &[]).await;
        assert_eq!(response.status(), StatusCode::OK);
        let mut recv = response.into_body();
        send.send_data(Bytes::from(bytes), false)
            .expect("send inner bytes");
        if answered {
            read_first_chunk_of_pausing_backend(&mut recv).await;
        }
        if expected == CLOSED_EARLY {
            send.send_data(Bytes::new(), true)
                .expect("send outer H2 END_STREAM");
        }
        assert_reset_with_connect_error(&mut recv).await;
        wait_until(
            || {
                waypoint
                    .state
                    .service_waypoint_l7_metrics
                    .terminations(ServiceWaypointL7TunnelTermination::InnerProtocolError)
                    == index as u64 + 1
            },
            "the inner protocol error termination",
        )
        .await;
        let lines = logs.lines(RESET).split_off(before);
        // Always the DEBUG copy, and the WARN when it is not sampled away.
        assert!(!lines.is_empty(), "case {index}: the reset is logged");
        for line in lines {
            assert!(line.contains(expected), "case {index}: {line}");
            assert!(
                line.contains("termination=\"inner_protocol_error\""),
                "case {index}: {line}"
            );
        }
    }
    waypoint.teardown().await;
}

/// A backend that reads a request head, answers with the first chunk of a
/// chunked body, and never finishes the body. It closes the connection when
/// `break_off` fires, or once the gateway has given the request up.
async fn start_truncating_backend(
    break_off: Arc<tokio::sync::Notify>,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind_test("127.0.0.1:0")
        .await
        .expect("bind truncating backend");
    let addr = listener.local_addr().expect("truncating backend addr");
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let break_off = Arc::clone(&break_off);
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut buf = [0_u8; 4096];
                while !head.windows(4).any(|bytes| bytes == b"\r\n\r\n") {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => head.extend_from_slice(&buf[..n]),
                    }
                }
                let response = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\
                                Content-Type: text/plain\r\n\r\n8\r\nreviews\n\r\n";
                if stream.write_all(response.as_bytes()).await.is_err() {
                    return;
                }
                let gateway_gave_up =
                    async { while !matches!(stream.read(&mut buf).await, Ok(0) | Err(_)) {} };
                tokio::select! {
                    () = break_off.notified() => {}
                    () = gateway_gave_up => {}
                }
            });
        }
    });
    (addr, handle)
}

/// A backend that breaks a streamed response off is not the peer's fault: the
/// tunnel is still reset, but counts as `response_failed`, and the log points
/// at the backend. The test runs on one thread, so the tunnel's own task logs
/// into the capture.
#[tokio::test]
async fn a_response_the_backend_breaks_off_is_not_an_inner_protocol_error() {
    const RESET: &str = "ServiceWaypoint L7 HBONE tunnel reset";
    let logs = CapturedLogs::default();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_target(false)
        .without_time()
        .with_max_level(tracing::Level::DEBUG)
        .with_writer(logs.clone())
        .finish();
    crate::diagnostic_test_interest::ensure_interest_floor();
    let _guard = tracing::subscriber::set_default(subscriber);

    let break_off = Arc::new(tokio::sync::Notify::new());
    let (backend_addr, backend_handle) = start_truncating_backend(Arc::clone(&break_off)).await;
    let mut backends = start_backends().await;
    backends.reviews = backend_addr;
    backends.handles.push(backend_handle);
    let mut waypoint = Waypoint::start_with(backends, Scenario::default(), CLIENT_SPIFFE).await;
    let (response, mut send) = waypoint
        .connect_with(&format!("{}:{SERVICE_PORT}", host("reviews")), &[])
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let mut recv = response.into_body();
    let request = format!("GET / HTTP/1.1\r\nHost: {}\r\n\r\n", host("reviews"));
    send.send_data(Bytes::from(request), false)
        .expect("send inner request");
    read_first_chunk_of_pausing_backend(&mut recv).await;

    break_off.notify_one();
    assert_reset_with_connect_error(&mut recv).await;
    let metrics = Arc::clone(&waypoint.state.service_waypoint_l7_metrics);
    wait_until(
        || {
            metrics.terminations(ServiceWaypointL7TunnelTermination::ResponseFailed) == 1
                && waypoint.state.hbone_admission_fence.live_tunnels() == 0
                && metrics.active_tunnels() == 0
        },
        "the response_failed termination and the fence and gauge release",
    )
    .await;
    assert_eq!(
        metrics.terminations(ServiceWaypointL7TunnelTermination::InnerProtocolError),
        0,
        "the peer's inner HTTP was correct"
    );
    let lines = logs.lines(RESET);
    assert!(!lines.is_empty(), "the reset is logged");
    for line in lines {
        assert!(line.contains("the backend broke off a response"), "{line}");
        assert!(line.contains("termination=\"response_failed\""), "{line}");
    }
    waypoint.teardown().await;
}

/// What the peer does while the backend still answers does not take the blame
/// from a backend that then breaks the response off: neither an upload that is
/// still open, nor bytes after the request that are not HTTP.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_backend_failure_is_not_blamed_on_what_the_peer_sent_meanwhile() {
    let break_off = Arc::new(tokio::sync::Notify::new());
    let (backend_addr, backend_handle) = start_truncating_backend(Arc::clone(&break_off)).await;
    let mut backends = start_backends().await;
    backends.reviews = backend_addr;
    backends.handles.push(backend_handle);
    let mut waypoint = Waypoint::start_with(backends, Scenario::default(), CLIENT_SPIFFE).await;
    let metrics = Arc::clone(&waypoint.state.service_waypoint_l7_metrics);
    let open_upload = format!(
        "POST / HTTP/1.1\r\nHost: {}\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nwiki\r\n",
        host("reviews")
    );
    let get = format!("GET / HTTP/1.1\r\nHost: {}\r\n\r\n", host("reviews"));
    let cases = [(open_upload, None), (get, Some("\u{16}\u{3}\u{1}\r\n\r\n"))];
    for (index, (request, pipelined)) in cases.into_iter().enumerate() {
        let (response, mut send) = waypoint
            .connect_with(&format!("{}:{SERVICE_PORT}", host("reviews")), &[])
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        let mut recv = response.into_body();
        send.send_data(Bytes::from(request), false)
            .expect("send inner request");
        read_first_chunk_of_pausing_backend(&mut recv).await;
        if let Some(bytes) = pipelined {
            send.send_data(Bytes::from(bytes), false)
                .expect("send the malformed pipelined request");
            // Let the inner server read it before the backend fails.
            tokio::time::sleep(Duration::from_millis(200)).await;
        }

        break_off.notify_one();
        assert_reset_with_connect_error(&mut recv).await;
        wait_until(
            || {
                metrics.terminations(ServiceWaypointL7TunnelTermination::ResponseFailed)
                    == index as u64 + 1
            },
            "the response_failed termination",
        )
        .await;
        assert_eq!(
            metrics.terminations(ServiceWaypointL7TunnelTermination::InnerProtocolError),
            0,
            "case {index}: the backend failed, not the peer"
        );
    }
    waypoint.teardown().await;
}

/// A response the gateway cuts at its size limit is logged as that. The test
/// runs on one thread, so the tunnel's own task logs into the capture.
#[tokio::test]
async fn a_response_cut_at_the_size_limit_is_logged_as_too_large() {
    let logs = CapturedLogs::default();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_target(false)
        .without_time()
        .with_max_level(tracing::Level::DEBUG)
        .with_writer(logs.clone())
        .finish();
    crate::diagnostic_test_interest::ensure_interest_floor();
    let _guard = tracing::subscriber::set_default(subscriber);

    // 8 bytes, then 6 more than the limit has room for.
    let (pausing_addr, pausing_handle) = start_pausing_backend(Duration::from_millis(300)).await;
    let mut backends = start_backends().await;
    backends.reviews = pausing_addr;
    backends.handles.push(pausing_handle);
    let mut waypoint = Waypoint::start_with(
        backends,
        Scenario {
            max_response_body_size_bytes: Some(10),
            ..Scenario::default()
        },
        CLIENT_SPIFFE,
    )
    .await;
    let (response, mut send) = waypoint
        .connect_with(&format!("{}:{SERVICE_PORT}", host("reviews")), &[])
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let mut recv = response.into_body();
    let request = format!("GET / HTTP/1.1\r\nHost: {}\r\n\r\n", host("reviews"));
    send.send_data(Bytes::from(request), false)
        .expect("send inner request");
    assert_reset_with_connect_error(&mut recv).await;
    let metrics = Arc::clone(&waypoint.state.service_waypoint_l7_metrics);
    wait_until(
        || metrics.terminations(ServiceWaypointL7TunnelTermination::ResponseFailed) == 1,
        "the response_failed termination",
    )
    .await;
    let lines = logs.lines("ServiceWaypoint L7 HBONE tunnel reset");
    assert!(!lines.is_empty(), "the reset is logged");
    for line in lines {
        assert!(
            line.contains("error_kind=\"response_body_too_large\""),
            "{line}"
        );
    }
    waypoint.teardown().await;
}

/// A peer that breaks its upload off while the response streams makes the
/// backend request, and with it the response body, fail. hyper reports the
/// same kind of error as for a broken backend, but the peer caused it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_upload_the_peer_breaks_off_mid_response_stays_an_inner_protocol_error() {
    // Never fired: the backend closes only after the gateway gave up.
    let break_off = Arc::new(tokio::sync::Notify::new());
    let (backend_addr, backend_handle) = start_truncating_backend(break_off).await;
    let mut backends = start_backends().await;
    backends.reviews = backend_addr;
    backends.handles.push(backend_handle);
    let mut waypoint = Waypoint::start_with(backends, Scenario::default(), CLIENT_SPIFFE).await;
    let metrics = Arc::clone(&waypoint.state.service_waypoint_l7_metrics);
    // The tunnel closes inside the chunked upload, the next chunk size is not
    // a number, or a trailer line is not a field.
    let endings = [None, Some("Z\r\n"), Some("0\r\nBadTrailer\r\n\r\n")];
    for (index, bad_chunk) in endings.into_iter().enumerate() {
        let (response, mut send) = waypoint
            .connect_with(&format!("{}:{SERVICE_PORT}", host("reviews")), &[])
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        let mut recv = response.into_body();
        let request = format!(
            "POST / HTTP/1.1\r\nHost: {}\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nwiki\r\n",
            host("reviews")
        );
        send.send_data(Bytes::from(request), false)
            .expect("send the start of the upload");
        read_first_chunk_of_pausing_backend(&mut recv).await;

        match bad_chunk {
            None => send.send_data(Bytes::new(), true),
            Some(bytes) => send.send_data(Bytes::from(bytes), false),
        }
        .expect("break the upload off");
        assert_reset_with_connect_error(&mut recv).await;
        wait_until(
            || {
                metrics.terminations(ServiceWaypointL7TunnelTermination::InnerProtocolError)
                    == index as u64 + 1
            },
            "the inner protocol error termination",
        )
        .await;
        assert_eq!(
            metrics.terminations(ServiceWaypointL7TunnelTermination::ResponseFailed),
            0,
            "case {index}: the backend did not fail"
        );
    }
    waypoint.teardown().await;
}

/// Acceptance: the 90/10 split is checked over 1000 selections when a
/// DestinationRule governs a leg, so the split is dispatched leg by leg, each
/// leg through its own rule-bearing upstream and judged on its own verdict.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_destination_rule_governed_split_is_dispatched_leg_by_leg_90_10() {
    let mut waypoint = Waypoint::start(Scenario {
        virtual_services: vec![
            virtual_service("reviews-split", split_90_10()),
            destination_rule(
                "ratings-pool",
                json!({
                    "host": host("ratings"),
                    "trafficPolicy": {"connectionPool": {"tcp": {"connectTimeout": "2s"}}}
                }),
            ),
        ],
        ..Scenario::default()
    })
    .await;
    let leg_dispatched = waypoint
        .state
        .config
        .load()
        .plugin_configs
        .iter()
        .any(|plugin| {
            plugin.plugin_name == "mesh_route_dispatch"
                && plugin
                    .config
                    .get("weighted_splits")
                    .and_then(serde_json::Value::as_array)
                    .is_some_and(|splits| !splits.is_empty())
        });
    assert!(
        leg_dispatched,
        "fixture: the split is dispatched leg by leg"
    );
    let tunnel = waypoint
        .tunnel(&format!("{}:{SERVICE_PORT}", host("reviews")), &[])
        .await;
    let mut inner = inner_http1(tunnel).await;
    let mut reviews = 0usize;
    for _ in 0..1000 {
        let response = send_h1(&mut inner, get("/", &host("reviews"))).await;
        assert_eq!(response.status, StatusCode::OK, "{}", response.body);
        if response.served_by() == "reviews" {
            reviews += 1;
        }
    }
    assert!(
        (850..=950).contains(&reviews),
        "the leg-dispatched 90/10 split holds: reviews={reviews}"
    );
    waypoint.teardown().await;
}

/// A scripted loopback backend: answers each request with the status, delay
/// and body `respond` picks from the request head.
type ScriptedResponder = Arc<dyn Fn(&str) -> (u16, Duration, String) + Send + Sync>;

async fn start_scripted_backend(
    respond: ScriptedResponder,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind_test("127.0.0.1:0")
        .await
        .expect("bind scripted backend");
    let addr = listener.local_addr().expect("scripted backend addr");
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let respond = Arc::clone(&respond);
            tokio::spawn(async move {
                let mut buf = [0_u8; 4096];
                let n = match stream.read(&mut buf).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => n,
                };
                let request = String::from_utf8_lossy(&buf[..n]).into_owned();
                let (status, delay, body) = respond(&request);
                tokio::time::sleep(delay).await;
                let response = format!(
                    "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    (addr, handle)
}

/// Acceptance: retries, timeouts and loopback mirrors of a carried route
/// apply to inner requests.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn inner_requests_apply_retries_timeouts_and_loopback_mirrors() {
    // The mirror target: a loopback listener the translator admits.
    let (mirror_responder, mirror_log) = marker_responder("mirror");
    let (mirror_addr, mirror_handle) = start_http_backend(mirror_responder).await;
    // A flaky / slow path on its own backend, reached through a second
    // route on the reviews host.
    let flaky_attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let attempts = Arc::clone(&flaky_attempts);
    let (scripted_addr, scripted_handle) =
        start_scripted_backend(Arc::new(move |request: &str| {
            if request.starts_with("GET /flaky") {
                let attempt = attempts.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if attempt == 0 {
                    return (503, Duration::ZERO, "flaky-first".to_string());
                }
                return (200, Duration::ZERO, "flaky-recovered".to_string());
            }
            if request.starts_with("GET /slow") {
                return (200, Duration::from_secs(3), "too-late".to_string());
            }
            (200, Duration::ZERO, "scripted".to_string())
        }))
        .await;
    let spec = json!({
        "hosts": [host("reviews")],
        "http": [
            {
                "match": [{"uri": {"prefix": "/flaky"}}],
                "retries": {"attempts": 2, "retryOn": "5xx"},
                "route": [{"destination": {"host": host("ratings"), "port": {"number": SERVICE_PORT}}}]
            },
            {
                "match": [{"uri": {"prefix": "/slow"}}],
                "timeout": "0.3s",
                "route": [{"destination": {"host": host("ratings"), "port": {"number": SERVICE_PORT}}}]
            },
            {
                "mirror": {"host": "127.0.0.1", "port": {"number": mirror_addr.port()}},
                "mirrorPercentage": {"value": 100},
                "route": [{"destination": {"host": host("reviews"), "port": {"number": SERVICE_PORT}}}]
            }
        ]
    });
    let backends = start_backends().await;
    // Ratings is served by the scripted backend in this scenario.
    let mut scripted = Backends {
        ratings: scripted_addr,
        ..backends
    };
    scripted.handles.push(scripted_handle);
    scripted.handles.push(mirror_handle);
    let state = build_state(prepared(
        &scripted,
        &Scenario {
            virtual_services: vec![virtual_service("reviews-policies", spec)],
            ..Scenario::default()
        },
    ));
    let certs = generate_hbone_mtls_certs(CLIENT_SPIFFE);
    let listener = TcpListener::bind_test("127.0.0.1:0")
        .await
        .expect("bind waypoint");
    let addr = listener.local_addr().expect("waypoint addr");
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let serve_state = state.clone();
    let server_config = hbone_server_config(&certs);
    tokio::spawn(async move {
        let _ = start_proxy_listener_with_bound_listener_and_mesh_direction(
            listener,
            serve_state,
            shutdown_rx,
            Some(server_config),
            Some(MeshTrafficDirection::Inbound),
        )
        .await;
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    let (sender, conn_task) = connect_hbone_h2_mtls(addr, hbone_client_config(&certs)).await;
    let mut waypoint = Waypoint {
        state,
        backends: scripted,
        sender,
        conn_task,
        shutdown_tx,
        certs,
        addr,
    };
    let tunnel = waypoint
        .tunnel(&format!("{}:{SERVICE_PORT}", host("reviews")), &[])
        .await;
    let mut inner = inner_http1(tunnel).await;

    let flaky = send_h1(&mut inner, get("/flaky", &host("reviews"))).await;
    assert_eq!(
        flaky.status,
        StatusCode::OK,
        "the retry recovers: {}",
        flaky.body
    );
    assert_eq!(flaky.body, "flaky-recovered");
    assert_eq!(
        flaky_attempts.load(std::sync::atomic::Ordering::SeqCst),
        2,
        "exactly one retry"
    );

    let slow = send_h1(&mut inner, get("/slow", &host("reviews"))).await;
    assert_eq!(
        slow.status,
        StatusCode::GATEWAY_TIMEOUT,
        "the route timeout fires"
    );

    let mirrored = send_h1(&mut inner, get("/mirrored", &host("reviews"))).await;
    assert_eq!(mirrored.status, StatusCode::OK);
    assert_eq!(mirrored.served_by(), "reviews");
    wait_until(
        || {
            mirror_log
                .lock()
                .map(|log| {
                    log.iter()
                        .any(|request| request.starts_with("GET /mirrored"))
                })
                .unwrap_or(false)
        },
        "the loopback mirror copy",
    )
    .await;
    waypoint.teardown().await;
}

/// A loopback ext_authz stub that denies every check and counts them.
async fn start_denying_ext_authz() -> (
    SocketAddr,
    Arc<std::sync::atomic::AtomicUsize>,
    tokio::task::JoinHandle<()>,
) {
    let checks = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = Arc::clone(&checks);
    let (addr, handle) = start_scripted_backend(Arc::new(move |_request: &str| {
        counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        (403, Duration::ZERO, "denied-by-provider".to_string())
    }))
    .await;
    (addr, checks, handle)
}

fn ext_authz_provider(port: u16) -> ferrum_edge::modes::mesh::config::MeshExtAuthzProvider {
    ferrum_edge::modes::mesh::config::MeshExtAuthzProvider {
        name: "branch-authz".to_string(),
        service: "127.0.0.1".to_string(),
        port,
        tls: false,
        path_prefix: Some("/check".to_string()),
        timeout_ms: 2_000,
        fail_open: false,
        status_on_error: 403,
        include_request_headers_in_check: Vec::new(),
        include_additional_headers_in_check: Vec::new(),
        include_request_body_in_check: None,
        headers_to_upstream_on_allow: Vec::new(),
        headers_to_downstream_on_deny: Vec::new(),
        headers_to_downstream_on_allow: Vec::new(),
    }
}

/// Acceptance: per-branch CUSTOM AuthorizationPolicy. A CUSTOM delegation
/// attached to ratings runs ONLY when route dispatch selects the ratings
/// branch, and its provider's denial refuses that request; the route's own
/// destination never consults the provider.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_custom_policy_runs_only_for_the_selected_branch() {
    let (provider_addr, checks, provider_handle) = start_denying_ext_authz().await;
    let custom_on_ratings = MeshPolicy {
        name: "custom-ratings".to_string(),
        namespace: NAMESPACE.to_string(),
        scope: PolicyScope::TargetRefs {
            attachments: vec![PolicyTargetAttachment::Service {
                namespace: NAMESPACE.to_string(),
                name: "ratings".to_string(),
            }],
        },
        rules: vec![MeshRule {
            to: vec![ferrum_edge::modes::mesh::config::RequestMatch {
                paths: vec!["/*".to_string()],
                ..Default::default()
            }],
            action: PolicyAction::Custom {
                provider: "branch-authz".to_string(),
            },
            ..MeshRule::default()
        }],
    };
    let mut waypoint = Waypoint::start(Scenario {
        virtual_services: vec![virtual_service("reviews-matches", match_dispatch_spec())],
        policies: vec![custom_on_ratings],
        ext_authz_providers: vec![ext_authz_provider(provider_addr.port())],
        ..Scenario::default()
    })
    .await;
    let tunnel = waypoint
        .tunnel(&format!("{}:{SERVICE_PORT}", host("reviews")), &[])
        .await;
    let mut inner = inner_http1(tunnel).await;

    let own = send_h1(&mut inner, get("/", &host("reviews"))).await;
    assert_eq!(own.status, StatusCode::OK, "{}", own.body);
    assert_eq!(own.served_by(), "reviews");
    assert_eq!(
        checks.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "the unselected ratings branch's CUSTOM check never runs"
    );

    let mut canary = get("/", &host("reviews"));
    canary
        .headers_mut()
        .insert("x-canary", hyper::header::HeaderValue::from_static("true"));
    let branch = send_h1(&mut inner, canary).await;
    assert_eq!(
        branch.status,
        StatusCode::FORBIDDEN,
        "the selected branch's provider denies: {}",
        branch.body
    );
    assert_eq!(
        checks.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "exactly one check, for the selected branch"
    );
    assert!(
        waypoint
            .backends
            .requests_to(&waypoint.backends.ratings_log)
            .is_empty()
    );
    provider_handle.abort();
    waypoint.teardown().await;
}

/// Acceptance: an AuthorizationPolicy attached to the waypoint's
/// `GatewayClass` (from the root namespace) applies to every destination the
/// waypoint serves.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_gateway_class_target_ref_policy_applies_at_the_waypoint() {
    let deny_admin = MeshPolicy {
        name: "deny-admin-on-waypoints".to_string(),
        namespace: ROOT_NAMESPACE.to_string(),
        scope: PolicyScope::TargetRefs {
            attachments: vec![PolicyTargetAttachment::GatewayClass {
                name: "istio-waypoint".to_string(),
            }],
        },
        rules: vec![MeshRule {
            to: vec![ferrum_edge::modes::mesh::config::RequestMatch {
                paths: vec!["/admin*".to_string()],
                ..Default::default()
            }],
            action: PolicyAction::Deny,
            ..MeshRule::default()
        }],
    };
    let mut waypoint = Waypoint::start(Scenario {
        policies: vec![deny_admin],
        ..Scenario::default()
    })
    .await;
    for service in ["reviews", "ratings"] {
        let tunnel = waypoint
            .tunnel(&format!("{}:{SERVICE_PORT}", host(service)), &[])
            .await;
        let mut inner = inner_http1(tunnel).await;
        let public = send_h1(&mut inner, get("/public", &host(service))).await;
        assert_eq!(public.status, StatusCode::OK, "{service}: {}", public.body);
        let admin = send_h1(&mut inner, get("/admin/keys", &host(service))).await;
        assert_eq!(
            admin.status,
            StatusCode::FORBIDDEN,
            "{service}: the GatewayClass-attached DENY applies at L7"
        );
    }
    waypoint.teardown().await;
}

/// Acceptance: destination-scoped RequestAuthentication. The JWT providers
/// of a RequestAuthentication selecting the reviews workloads validate inner
/// requests to reviews, and never apply to ratings on the same waypoint.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn request_authentication_follows_the_destination_service() {
    use ferrum_edge::modes::mesh::config::{
        MeshJwtRule, MeshRequestAuthentication, WorkloadSelector,
    };
    // RFC 7517 Appendix A.1 EC P-256 public key, used for signatures here.
    let jwks = json!({"keys": [{
        "kty": "EC",
        "crv": "P-256",
        "x": "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4",
        "y": "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM",
        "use": "sig",
        "alg": "ES256",
        "kid": "1"
    }]})
    .to_string();
    let reviews_jwt = MeshRequestAuthentication {
        name: "reviews-jwt".to_string(),
        namespace: NAMESPACE.to_string(),
        scope: PolicyScope::WorkloadSelector {
            selector: WorkloadSelector {
                labels: [("app".to_string(), "reviews".to_string())]
                    .into_iter()
                    .collect(),
                namespace: Some(NAMESPACE.to_string()),
            },
        },
        jwt_rules: vec![MeshJwtRule {
            issuer: "https://issuer.example".to_string(),
            audiences: Vec::new(),
            jwks_uri: None,
            jwks: Some(jwks),
            from_headers: Vec::new(),
            from_params: Vec::new(),
            forward_original_token: false,
            output_claim_to_headers: Vec::new(),
        }],
        refused: false,
    };
    let mut waypoint = Waypoint::start(Scenario {
        request_authentications: vec![reviews_jwt],
        ..Scenario::default()
    })
    .await;
    let forged = "Bearer eyJhbGciOiJFUzI1NiIsImtpZCI6IjEifQ.eyJpc3MiOiJodHRwczovL2lzc3Vlci5leGFtcGxlIn0.c2lnbmF0dXJl";
    let with_token = |service: &str| {
        let mut request = get("/", &host(service));
        request.headers_mut().insert(
            hyper::header::AUTHORIZATION,
            hyper::header::HeaderValue::from_static(forged),
        );
        request
    };

    let reviews_tunnel = waypoint
        .tunnel(&format!("{}:{SERVICE_PORT}", host("reviews")), &[])
        .await;
    let mut reviews = inner_http1(reviews_tunnel).await;
    let refused = send_h1(&mut reviews, with_token("reviews")).await;
    assert_eq!(
        refused.status,
        StatusCode::UNAUTHORIZED,
        "reviews' RequestAuthentication rejects a token it cannot verify: {}",
        refused.body
    );
    let anonymous = send_h1(&mut reviews, get("/", &host("reviews"))).await;
    assert_eq!(
        anonymous.status,
        StatusCode::OK,
        "a request without a token is not refused by RequestAuthentication alone"
    );

    let ratings_tunnel = waypoint
        .tunnel(&format!("{}:{SERVICE_PORT}", host("ratings")), &[])
        .await;
    let mut ratings = inner_http1(ratings_tunnel).await;
    let untouched = send_h1(&mut ratings, with_token("ratings")).await;
    assert_eq!(
        untouched.status,
        StatusCode::OK,
        "reviews' providers never apply to ratings: {}",
        untouched.body
    );
    waypoint.teardown().await;
}

/// A loopback HTTPS backend with a self-signed certificate for `hostname`.
async fn start_tls_backend(hostname: &str) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let _ = crate::ring_provider::provider().install_default();
    let key = rcgen::KeyPair::generate().expect("tls backend key");
    let params = rcgen::CertificateParams::new(vec![hostname.to_string()]).expect("params");
    let cert = params
        .self_signed(&key)
        .expect("self-signed tls backend cert");
    let mut config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            rustls::pki_types::PrivateKeyDer::try_from(key.serialize_der()).expect("key der"),
        )
        .expect("tls backend config");
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind_test("127.0.0.1:0")
        .await
        .expect("bind tls backend");
    let addr = listener.local_addr().expect("tls backend addr");
    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(stream).await else {
                    return;
                };
                let mut buf = [0_u8; 4096];
                if matches!(tls.read(&mut buf).await, Ok(0) | Err(_)) {
                    return;
                }
                let body = "tls-external\n";
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = tls.write_all(response.as_bytes()).await;
                let _ = tls.shutdown().await;
            });
        }
    });
    (addr, handle)
}

/// Acceptance: a 90/10 split with an external residual leg whose
/// DestinationRule originates TLS, checked over 1000 selections: the
/// external leg is dialed over TLS, the Service leg keeps its transport.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_external_residual_leg_originates_the_tls_its_destination_rule_requires() {
    // Three labels: a two-label host is a Service alias (`<svc>.<ns>`).
    const EXTERNAL_HOST: &str = "api.tls-external.test";
    let (tls_addr, tls_handle) = start_tls_backend(EXTERNAL_HOST).await;
    let split = json!({
        "hosts": [host("reviews")],
        "http": [{
            "route": [
                {"destination": {"host": host("reviews"), "port": {"number": SERVICE_PORT}}, "weight": 90},
                {"destination": {"host": EXTERNAL_HOST, "port": {"number": tls_addr.port()}}, "weight": 10}
            ]
        }]
    });
    let originate = json!({
        "host": EXTERNAL_HOST,
        "trafficPolicy": {"tls": {"mode": "SIMPLE", "sni": EXTERNAL_HOST, "insecureSkipVerify": true}}
    });
    let mut waypoint = Waypoint::start(Scenario {
        virtual_services: vec![
            virtual_service("reviews-external-split", split),
            destination_rule("external-tls", originate),
        ],
        dns_overrides: vec![EXTERNAL_HOST.to_string()],
        ..Scenario::default()
    })
    .await;
    let originating_leg = waypoint
        .state
        .config
        .load()
        .plugin_configs
        .iter()
        .any(|plugin| {
            plugin
                .config
                .get("weighted_splits")
                .and_then(serde_json::Value::as_array)
                .into_iter()
                .flatten()
                .flat_map(|split| {
                    split
                        .get("legs")
                        .and_then(serde_json::Value::as_array)
                        .into_iter()
                        .flatten()
                })
                .any(|leg| {
                    leg.get("originate_tls")
                        .and_then(serde_json::Value::as_bool)
                        == Some(true)
                })
        });
    assert!(
        originating_leg,
        "fixture: the external residual leg originates TLS"
    );
    let tunnel = waypoint
        .tunnel(&format!("{}:{SERVICE_PORT}", host("reviews")), &[])
        .await;
    let mut inner = inner_http1(tunnel).await;
    let mut external = 0usize;
    let mut reviews = 0usize;
    for _ in 0..1000 {
        let response = send_h1(&mut inner, get("/", &host("reviews"))).await;
        assert_eq!(response.status, StatusCode::OK, "{}", response.body);
        match response.served_by() {
            "tls-external" => external += 1,
            "reviews" => reviews += 1,
            other => panic!("unexpected backend marker {other:?}"),
        }
    }
    assert!(
        (850..=950).contains(&reviews) && (50..=150).contains(&external),
        "90/10 across the Service leg and the TLS-originating external leg: \
         reviews={reviews} external={external}"
    );
    tls_handle.abort();
    waypoint.teardown().await;
}

// ── Review findings (#7545) ────────────────────────────────────────────────

/// The reviews VirtualService of the identity-matrix tests: a header-matched
/// branch to the bound ratings Service, every other request to an external
/// host (whose destination is judged on waypoint-wide policies only and
/// stamps no authorized destination).
fn external_fallback_spec(external_host: &str, external_port: u16) -> serde_json::Value {
    json!({
        "hosts": [host("reviews")],
        "http": [
            {
                "match": [{"headers": {"x-canary": {"exact": "true"}}}],
                "route": [{"destination": {"host": host("ratings"), "port": {"number": SERVICE_PORT}}}]
            },
            {
                "route": [{"destination": {"host": external_host, "port": {"number": external_port}}}]
            }
        ]
    })
}

fn principal_policy(name: &str, service: &str, action: PolicyAction) -> MeshPolicy {
    MeshPolicy {
        name: name.to_string(),
        namespace: NAMESPACE.to_string(),
        scope: PolicyScope::TargetRefs {
            attachments: vec![PolicyTargetAttachment::Service {
                namespace: NAMESPACE.to_string(),
                name: service.to_string(),
            }],
        },
        rules: vec![MeshRule {
            from: vec![PrincipalMatch {
                spiffe_id_pattern: Some(FRONTEND_SPIFFE.to_string()),
                namespace_pattern: None,
                trust_domain: None,
                trust_domain_pattern: None,
            }],
            action,
            ..MeshRule::default()
        }],
    }
}

fn canary_request() -> Request<Empty<Bytes>> {
    let mut request = get("/", &host("reviews"));
    request
        .headers_mut()
        .insert("x-canary", hyper::header::HeaderValue::from_static("true"));
    request
}

/// Review F1: every outer identity case (an allowed assertor, a disallowed
/// assertor, no baggage, malformed baggage) against an ALLOW and a DENY on
/// the ratings branch of a route whose own destination is external. The
/// branch is always judged on its own verdict for the principal the tunnel
/// actually carries (a discarded assertion leaves the verified certificate
/// principal), never admitted for lack of one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_outer_identity_case_is_judged_on_the_selected_branch_verdict() {
    const EXTERNAL_HOST: &str = "api.plain-external.test";
    let frontend = format!("source.principal={FRONTEND_SPIFFE}");
    // (case, peer, outer baggage, ALLOW-frontend outcome, DENY-frontend outcome)
    let cases: [(&str, &str, Option<&str>, StatusCode, StatusCode); 4] = [
        (
            "allowed assertor",
            ZTUNNEL_SPIFFE,
            Some(frontend.as_str()),
            StatusCode::OK,
            StatusCode::FORBIDDEN,
        ),
        (
            "disallowed assertor",
            CLIENT_SPIFFE,
            Some(frontend.as_str()),
            StatusCode::FORBIDDEN,
            StatusCode::OK,
        ),
        (
            "absent baggage",
            ZTUNNEL_SPIFFE,
            None,
            StatusCode::FORBIDDEN,
            StatusCode::OK,
        ),
        (
            "malformed baggage",
            ZTUNNEL_SPIFFE,
            Some("source.principal=%%not-a-spiffe-id%%"),
            StatusCode::FORBIDDEN,
            StatusCode::OK,
        ),
    ];
    for action in [PolicyAction::Allow, PolicyAction::Deny] {
        let allow = matches!(action, PolicyAction::Allow);
        for (case, peer, baggage, allow_status, deny_status) in &cases {
            let (external_responder, _external_log) = marker_responder("external");
            let (external_addr, external_handle) = start_http_backend(external_responder).await;
            let mut waypoint = Waypoint::start_as(
                Scenario {
                    virtual_services: vec![virtual_service(
                        "reviews-external-fallback",
                        external_fallback_spec(EXTERNAL_HOST, external_addr.port()),
                    )],
                    policies: vec![principal_policy(
                        "ratings-frontend",
                        "ratings",
                        action.clone(),
                    )],
                    dns_overrides: vec![EXTERNAL_HOST.to_string()],
                    ..Scenario::default()
                },
                peer,
            )
            .await;
            let headers: Vec<(&str, &str)> = baggage
                .map(|value| vec![("baggage", value)])
                .unwrap_or_default();
            let tunnel = waypoint
                .tunnel(&format!("{}:{SERVICE_PORT}", host("reviews")), &headers)
                .await;
            let mut inner = inner_http1(tunnel).await;
            let own = send_h1(&mut inner, get("/", &host("reviews"))).await;
            assert_eq!(
                own.status,
                StatusCode::OK,
                "{case}: the external own destination serves: {}",
                own.body
            );
            assert_eq!(own.served_by(), "external", "{case}");
            let branch = send_h1(&mut inner, canary_request()).await;
            let expected = if allow { *allow_status } else { *deny_status };
            assert_eq!(
                branch.status,
                expected,
                "{case} with {} on ratings: {}",
                if allow { "ALLOW" } else { "DENY" },
                branch.body
            );
            if expected == StatusCode::OK {
                assert_eq!(branch.served_by(), "ratings", "{case}");
            } else {
                assert!(
                    waypoint
                        .backends
                        .requests_to(&waypoint.backends.ratings_log)
                        .is_empty(),
                    "{case}: a refused branch is never dialed"
                );
            }
            external_handle.abort();
            waypoint.teardown().await;
        }
    }
}

/// Review F2: a 90/10 split between two bound Services with NO
/// DestinationRule is still dispatched leg by leg on a ServiceWaypoint, so a
/// DENY attached to the 10% Service refuses only that leg and the 90% leg
/// keeps serving.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_split_without_a_destination_rule_is_authorized_leg_by_leg() {
    let deny_ratings = MeshPolicy {
        name: "deny-ratings".to_string(),
        namespace: NAMESPACE.to_string(),
        scope: PolicyScope::TargetRefs {
            attachments: vec![PolicyTargetAttachment::Service {
                namespace: NAMESPACE.to_string(),
                name: "ratings".to_string(),
            }],
        },
        rules: vec![MeshRule {
            action: PolicyAction::Deny,
            ..MeshRule::default()
        }],
    };
    let mut waypoint = Waypoint::start(Scenario {
        virtual_services: vec![virtual_service("reviews-split", split_90_10())],
        policies: vec![deny_ratings],
        ..Scenario::default()
    })
    .await;
    let leg_dispatched = waypoint
        .state
        .config
        .load()
        .plugin_configs
        .iter()
        .any(|plugin| {
            plugin.plugin_name == "mesh_route_dispatch"
                && plugin
                    .config
                    .get("weighted_splits")
                    .and_then(serde_json::Value::as_array)
                    .is_some_and(|splits| !splits.is_empty())
        });
    assert!(
        leg_dispatched,
        "a ServiceWaypoint split is dispatched leg by leg without a DestinationRule"
    );
    let tunnel = waypoint
        .tunnel(&format!("{}:{SERVICE_PORT}", host("reviews")), &[])
        .await;
    let mut inner = inner_http1(tunnel).await;
    let (mut served, mut refused) = (0usize, 0usize);
    for _ in 0..200 {
        let response = send_h1(&mut inner, get("/", &host("reviews"))).await;
        match response.status {
            StatusCode::OK => {
                assert_eq!(response.served_by(), "reviews");
                served += 1;
            }
            StatusCode::FORBIDDEN => refused += 1,
            other => panic!("unexpected status {other}: {}", response.body),
        }
    }
    assert!(
        (160..=195).contains(&served) && refused > 0,
        "only the denied 10% leg is refused: served={served} refused={refused}"
    );
    assert!(
        waypoint
            .backends
            .requests_to(&waypoint.backends.ratings_log)
            .is_empty(),
        "the denied leg is never dialed"
    );
    waypoint.teardown().await;
}

/// Review F3: an inner HTTP/1 head the framing guard refuses (conflicting
/// `Content-Length`) ends the inner connection "cleanly" for hyper, yet the
/// outer stream is reset with `CONNECT_ERROR`, never ended with `END_STREAM`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_framing_guard_reject_inside_the_tunnel_resets_with_connect_error() {
    let mut waypoint = Waypoint::start(Scenario::default()).await;
    let (response, mut send) = waypoint
        .connect_with(&format!("{}:{SERVICE_PORT}", host("reviews")), &[])
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let mut recv = response.into_body();
    let head = format!(
        "POST / HTTP/1.1\r\nHost: {}\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nxx",
        host("reviews")
    );
    send.send_data(Bytes::from(head), false)
        .expect("send the conflicting head");
    assert_reset_with_connect_error(&mut recv).await;
    wait_until(
        || {
            waypoint
                .state
                .service_waypoint_l7_metrics
                .terminations(ServiceWaypointL7TunnelTermination::InnerProtocolError)
                == 1
        },
        "the inner protocol error termination",
    )
    .await;
    assert_eq!(
        waypoint
            .state
            .service_waypoint_l7_metrics
            .terminations(ServiceWaypointL7TunnelTermination::CleanClose),
        0
    );
    assert!(
        waypoint
            .backends
            .requests_to(&waypoint.backends.reviews_log)
            .is_empty(),
        "the refused head never reached the backend"
    );
    waypoint.teardown().await;
}

/// Review F4: `match.sourceNamespace` follows the caller the tunnel's trusted
/// outer assertion names, not the asserting transport peer, when the two are
/// in different namespaces.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn source_namespace_matches_the_honored_caller_not_the_asserting_peer() {
    const INFRA_ZTUNNEL: &str = "spiffe://cluster.local/ns/infra/sa/ztunnel";
    const TENANT_CALLER: &str = "spiffe://cluster.local/ns/tenant/sa/app";
    let spec = json!({
        "hosts": [host("reviews")],
        "http": [
            {
                "match": [{"sourceNamespace": "tenant"}],
                "route": [{"destination": {"host": host("ratings"), "port": {"number": SERVICE_PORT}}}]
            },
            {
                "route": [{"destination": {"host": host("reviews"), "port": {"number": SERVICE_PORT}}}]
            }
        ]
    });
    let mut waypoint = Waypoint::start_as(
        Scenario {
            virtual_services: vec![virtual_service("reviews-by-source", spec)],
            assertor_grants: Some(json!([
                {"assertor": INFRA_ZTUNNEL, "asserts": [TENANT_CALLER]}
            ])),
            ..Scenario::default()
        },
        INFRA_ZTUNNEL,
    )
    .await;
    let authority = format!("{}:{SERVICE_PORT}", host("reviews"));
    let baggage = format!("source.principal={TENANT_CALLER}");
    let asserted = waypoint
        .tunnel(&authority, &[("baggage", baggage.as_str())])
        .await;
    let mut inner = inner_http1(asserted).await;
    let response = send_h1(&mut inner, get("/", &host("reviews"))).await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.body);
    assert_eq!(
        response.served_by(),
        "ratings",
        "the honored tenant caller matches sourceNamespace: tenant"
    );
    // The peer alone (infra) does not match.
    let plain = waypoint.tunnel(&authority, &[]).await;
    let mut inner = inner_http1(plain).await;
    let response = send_h1(&mut inner, get("/", &host("reviews"))).await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.body);
    assert_eq!(response.served_by(), "reviews");
    waypoint.teardown().await;
}

/// Review F5: `match.port` and a `FROM_REQUEST_PORT` redirect read the bound
/// Service port the tunnel was admitted for, never the HBONE listener port.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn match_port_and_request_port_redirects_use_the_bound_service_port() {
    let spec = json!({
        "hosts": [host("reviews")],
        "http": [
            {
                "match": [{"uri": {"prefix": "/moved"}}],
                "redirect": {"uri": "/new", "derivePort": "FROM_REQUEST_PORT"}
            },
            {
                "match": [{"port": SERVICE_PORT, "uri": {"prefix": "/by-port"}}],
                "route": [{"destination": {"host": host("ratings"), "port": {"number": SERVICE_PORT}}}]
            },
            {
                "route": [{"destination": {"host": host("reviews"), "port": {"number": SERVICE_PORT}}}]
            }
        ]
    });
    let mut waypoint = Waypoint::start(Scenario {
        virtual_services: vec![virtual_service("reviews-ports", spec)],
        ..Scenario::default()
    })
    .await;
    let listener_port = waypoint.addr.port();
    assert_ne!(listener_port, SERVICE_PORT, "fixture: distinct ports");
    let tunnel = waypoint
        .tunnel(&format!("{}:{SERVICE_PORT}", host("reviews")), &[])
        .await;
    let mut inner = inner_http1(tunnel).await;
    let by_port = send_h1(&mut inner, get("/by-port", &host("reviews"))).await;
    assert_eq!(by_port.status, StatusCode::OK, "{}", by_port.body);
    assert_eq!(
        by_port.served_by(),
        "ratings",
        "match.port {SERVICE_PORT} matches the bound Service port"
    );
    let moved = send_h1(&mut inner, get("/moved", &host("reviews"))).await;
    assert!(
        moved.status.is_redirection(),
        "the redirect answers: {}",
        moved.status
    );
    let location = moved
        .headers
        .get("location")
        .and_then(|value| value.to_str().ok())
        .expect("redirect Location")
        .to_string();
    assert!(
        location.contains(&format!(":{SERVICE_PORT}/new")),
        "FROM_REQUEST_PORT advertises the bound Service port: {location}"
    );
    assert!(
        !location.contains(&format!(":{listener_port}")),
        "never the HBONE listener port: {location}"
    );
    waypoint.teardown().await;
}

/// A backend that answers with a chunked body: one chunk, a pause of
/// `pause`, then a final chunk.
async fn start_pausing_backend(pause: Duration) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind_test("127.0.0.1:0")
        .await
        .expect("bind pausing backend");
    let addr = listener.local_addr().expect("pausing backend addr");
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buf = [0_u8; 4096];
                if matches!(stream.read(&mut buf).await, Ok(0) | Err(_)) {
                    return;
                }
                let head = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\
                            Content-Type: text/plain\r\nConnection: close\r\n\r\n";
                if stream.write_all(head.as_bytes()).await.is_err()
                    || stream.write_all(b"8\r\nreviews\n\r\n").await.is_err()
                {
                    return;
                }
                let _ = stream.flush().await;
                tokio::time::sleep(pause).await;
                let _ = stream.write_all(b"6\r\nlater\n\r\n0\r\n\r\n").await;
                let _ = stream.shutdown().await;
            });
        }
    });
    (addr, handle)
}

/// Review F6: a streaming response body that pauses longer than the tunnel
/// idle timeout is still an active request, so the tunnel is not cut and the
/// whole body arrives.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_response_body_pausing_past_the_idle_timeout_is_not_cut() {
    let (pausing_addr, pausing_handle) = start_pausing_backend(Duration::from_millis(2_500)).await;
    let mut backends = start_backends().await;
    backends.reviews = pausing_addr;
    backends.handles.push(pausing_handle);
    let mut waypoint = Waypoint::start_with(
        backends,
        Scenario {
            tcp_idle_timeout_seconds: Some(1),
            ..Scenario::default()
        },
        CLIENT_SPIFFE,
    )
    .await;
    let tunnel = waypoint
        .tunnel(&format!("{}:{SERVICE_PORT}", host("reviews")), &[])
        .await;
    let mut inner = inner_http1(tunnel).await;
    let response = send_h1(&mut inner, get("/", &host("reviews"))).await;
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(
        response.body, "reviews\nlater\n",
        "the body survives a pause past the idle timeout"
    );
    assert_eq!(
        waypoint
            .state
            .service_waypoint_l7_metrics
            .terminations(ServiceWaypointL7TunnelTermination::IdleTimeout),
        0,
        "the idle timer did not fire during the active body"
    );
    waypoint.teardown().await;
}

/// The prepared configuration of a SECURED ServiceWaypoint whose bound
/// Services are Sidecar-backed, so their default upstreams dial over Sidecar
/// mTLS with the destination Service authority stamped on every target.
fn prepared_secured_sidecar_waypoint(virtual_services: Vec<K8sObject>) -> GatewayConfig {
    use ferrum_edge::modes::mesh::config::WorkloadMeshTransport;
    let backends = Backends {
        reviews: "127.0.0.1:18080".parse().expect("addr"),
        reviews_log: Arc::new(std::sync::Mutex::new(Vec::new())),
        ratings: "127.0.0.1:18081".parse().expect("addr"),
        ratings_log: Arc::new(std::sync::Mutex::new(Vec::new())),
        tcp_echo: "127.0.0.1:18082".parse().expect("addr"),
        udp_echo: "127.0.0.1:18083".parse().expect("addr"),
        handles: Vec::new(),
    };
    let mut cp = cp_config(
        &backends,
        &Scenario {
            virtual_services,
            ..Scenario::default()
        },
    );
    for workload in &mut cp.mesh.as_deref_mut().expect("mesh").workloads {
        workload.mesh_transport = Some(WorkloadMeshTransport::SidecarMtls);
    }
    let mut runtime = waypoint_runtime();
    runtime.workload_svid_cert_path = Some("/fixture/svid.pem".to_string());
    runtime.workload_svid_key_path = Some("/fixture/svid.key".to_string());
    runtime.workload_svid_trust_bundle_path = Some("/fixture/bundle.pem".to_string());
    let request = runtime.mesh_slice_request();
    let filtered = cp_filter_config_to_mesh_request_for_test(&cp, &request);
    let slice = MeshSlice::from_gateway_config(&filtered, request);
    prepare_gateway_config_from_mesh_slice(&slice, &runtime).expect("slice materializes")
}

/// Review F7: on a ServiceWaypoint, a carried rule's `rewrite.authority` to a
/// Sidecar-backed destination is validated like a Sidecar's (it must name the
/// selected Service) and dials a route-scoped clone with no stamped
/// authority, so the rewritten authority is forwarded; ordinary dispatch
/// keeps the stamped Service authority.
#[test]
fn a_service_waypoint_authority_rewrite_to_a_sidecar_destination_is_forwarded() {
    use ferrum_edge::proxy::mesh_mtls_pool::{
        MESH_MTLS_AUTHORITY_HOST_TAG, MESH_MTLS_AUTHORITY_PORT_TAG,
    };
    let rewrite = |authority: &str| {
        virtual_service(
            "reviews-rewrite",
            json!({
                "hosts": [host("reviews")],
                "http": [
                    {
                        "match": [{"headers": {"x-alias": {"exact": "true"}}}],
                        "rewrite": {"authority": authority},
                        "route": [{"destination": {"host": host("ratings"), "port": {"number": SERVICE_PORT}}}]
                    },
                    {
                        "route": [{"destination": {"host": host("reviews"), "port": {"number": SERVICE_PORT}}}]
                    }
                ]
            }),
        )
    };
    let carried_routes = |config: &GatewayConfig| {
        config
            .proxies
            .iter()
            .filter(|proxy| proxy.id.starts_with("istio-vs-"))
            .count()
    };

    // An alias of the selected destination (ratings) is admitted.
    let admitted = prepared_secured_sidecar_waypoint(vec![rewrite("ratings.default.svc")]);
    assert!(carried_routes(&admitted) > 0, "the rewriting route is kept");
    let default_upstream =
        ferrum_edge::modes::mesh::service_waypoint_l7::service_waypoint_l7_upstream_id(
            NAMESPACE,
            "ratings",
            SERVICE_PORT,
        );
    let rewrite_upstream =
        ferrum_edge::modes::mesh::service_waypoint_l7::service_waypoint_l7_rewrite_upstream_id(
            NAMESPACE,
            "ratings",
            SERVICE_PORT,
        );
    let rule_destinations: Vec<String> = admitted
        .plugin_configs
        .iter()
        .filter(|plugin| plugin.plugin_name == "mesh_route_dispatch")
        .flat_map(|plugin| {
            plugin
                .config
                .get("rules")
                .and_then(serde_json::Value::as_array)
                .cloned()
                .unwrap_or_default()
        })
        .filter_map(|rule| {
            rule.get("destination")
                .and_then(|destination| destination.get("upstream_id"))
                .and_then(serde_json::Value::as_str)
                .map(str::to_string)
        })
        .collect();
    assert!(
        rule_destinations.contains(&rewrite_upstream),
        "the rewriting rule dials the tag-free clone: {rule_destinations:?}"
    );
    let upstream = |id: &str| {
        admitted
            .upstreams
            .iter()
            .find(|upstream| upstream.id == id)
            .unwrap_or_else(|| panic!("upstream {id} materialized"))
    };
    let clone = upstream(&rewrite_upstream);
    assert!(!clone.targets.is_empty());
    for target in &clone.targets {
        assert!(
            ferrum_edge::proxy::mesh_mtls_pool::target_mesh_mtls_enabled(target),
            "the clone still dials over Sidecar mTLS"
        );
        assert!(
            !target.tags.contains_key(MESH_MTLS_AUTHORITY_HOST_TAG)
                && !target.tags.contains_key(MESH_MTLS_AUTHORITY_PORT_TAG),
            "the clone carries no stamped authority"
        );
    }
    assert_eq!(
        clone.admission_upstream_id,
        Some(ferrum_edge::config::types::AdmissionUpstreamRef {
            namespace: NAMESPACE.to_string(),
            id: default_upstream.clone(),
        }),
        "the clone shares the Service upstream's admission lanes"
    );
    for target in &upstream(&default_upstream).targets {
        assert!(
            target.tags.contains_key(MESH_MTLS_AUTHORITY_HOST_TAG),
            "ordinary dispatch keeps the stamped Service authority"
        );
    }

    // A rewrite naming something the destination Sidecar cannot route is
    // refused with its route (verified directly on this fixture's own
    // preparation rather than a process-wide counter).
    let refused = prepared_secured_sidecar_waypoint(vec![rewrite("attacker.example.com")]);
    assert_eq!(
        carried_routes(&refused),
        0,
        "a rewrite that does not name the selected Service refuses its route"
    );
}

/// Inner HTTP/1.1 WebSocket upgrades and nested CONNECT requests must be
/// rejected with 405 BEFORE dispatch so hyper can never detach `TunnelIo` from
/// the HBONE admission fence or the `FERRUM_MAX_CONNECTIONS` tunnel permit.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn inner_websocket_upgrade_is_refused_405_and_keeps_fence_and_permit_live() {
    let mut waypoint = Waypoint::start(Scenario {
        max_connections: 1,
        ..Scenario::default()
    })
    .await;
    let authority = format!("{}:{SERVICE_PORT}", host("reviews"));
    let tunnel = waypoint.tunnel(&authority, &[]).await;
    let (mut inner, connection): (InnerH1, _) =
        hyper::client::conn::http1::handshake(TokioIo::new(tunnel))
            .await
            .expect("inner HTTP/1.1 handshake");
    let driver = tokio::spawn(connection);
    assert_eq!(waypoint.state.hbone_admission_fence.live_tunnels(), 1);

    let ws_upgrade = Request::builder()
        .method(Method::GET)
        .uri("/ws")
        .header("host", &authority)
        .header("connection", "Upgrade")
        .header("upgrade", "websocket")
        .header("sec-websocket-version", "13")
        .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
        .body(Empty::new())
        .expect("websocket upgrade request");
    let upgrade_resp = send_h1(&mut inner, ws_upgrade).await;
    assert_eq!(
        upgrade_resp.status,
        StatusCode::METHOD_NOT_ALLOWED,
        "inner HTTP/1.1 WebSocket upgrade must be rejected with 405"
    );
    // Checked after the first inner response so `serve_tunnel` is guaranteed to
    // have entered and incremented this instance's active-tunnel gauge.
    assert_eq!(
        waypoint.state.service_waypoint_l7_metrics.active_tunnels(),
        1
    );

    let nested_connect = Request::builder()
        .method(Method::CONNECT)
        .uri(&authority)
        .header("host", &authority)
        .body(Empty::new())
        .expect("nested CONNECT request");
    let connect_resp = send_h1(&mut inner, nested_connect).await;
    assert_eq!(
        connect_resp.status,
        StatusCode::METHOD_NOT_ALLOWED,
        "inner nested CONNECT must be rejected with 405"
    );

    assert_eq!(
        waypoint.state.hbone_admission_fence.live_tunnels(),
        1,
        "admission fence stays live after refused upgrade and nested CONNECT"
    );
    assert_eq!(
        waypoint.state.service_waypoint_l7_metrics.active_tunnels(),
        1,
        "active L7 tunnel gauge stays live after refused upgrade and nested CONNECT"
    );
    // With `max_connections = 1`, a second outer HBONE CONNECT must be refused
    // 503, proving the first tunnel's real semaphore permit is still held.
    let (second_resp, _second_send) = waypoint.connect_with(&authority, &[]).await;
    assert_eq!(
        second_resp.status(),
        StatusCode::SERVICE_UNAVAILABLE,
        "FERRUM_MAX_CONNECTIONS=1 permit must remain held by the first tunnel"
    );

    // The tunnel remains usable for ordinary inner HTTP requests after the refusals.
    assert_eq!(
        send_h1(&mut inner, get("/", &host("reviews"))).await.status,
        StatusCode::OK
    );
    drop(inner);
    let _ = tokio::time::timeout(DEADLINE, driver).await;
    // Wait until BOTH the fence entry is retired AND the spawned tunnel task
    // has dropped its semaphore permit before reopening.
    let permits = waypoint
        .state
        .service_waypoint_l7_tunnels
        .as_ref()
        .expect("max_connections=1 initializes tunnel semaphore");
    let deadline = tokio::time::Instant::now() + DEADLINE;
    while waypoint.state.hbone_admission_fence.live_tunnels() > 0 || permits.available_permits() < 1
    {
        assert!(
            tokio::time::Instant::now() < deadline,
            "first tunnel fence entry and semaphore permit did not release after close"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // Once the first tunnel closes, its semaphore permit is released and a new
    // outer tunnel is admitted.
    let (reopened_resp, _reopened_send) = waypoint.connect_with(&authority, &[]).await;
    assert_eq!(
        reopened_resp.status(),
        StatusCode::OK,
        "permit is released when the first tunnel closes"
    );
    waypoint.teardown().await;
}

/// Sol r7 P1: a selector-scoped DENY on a split leg whose `when: destination.port`
/// matches the leg's distinct port must fire even when no waypoint-local policy
/// references `destination.port` (branch evaluation uses the destination policy
/// superset condition keys).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn destination_only_when_destination_port_deny_fires_on_alt_port_branch() {
    use ferrum_edge::modes::mesh::config::{ConditionMatch, WorkloadSelector};

    const ALT_PORT: u16 = 8090;
    let vs = virtual_service(
        "reviews-alt-port-branch",
        json!({
            "hosts": [host("reviews")],
            "http": [
                {
                    "match": [{"headers": {"x-alt": {"exact": "true"}}}],
                    "route": [{"destination": {"host": host("ratings"), "port": {"number": ALT_PORT}}}]
                },
                {
                    "route": [{"destination": {"host": host("reviews"), "port": {"number": SERVICE_PORT}}}]
                }
            ]
        }),
    );
    let deny_ratings_alt_port = MeshPolicy {
        name: "deny-ratings-alt-port".to_string(),
        namespace: NAMESPACE.to_string(),
        scope: PolicyScope::WorkloadSelector {
            selector: WorkloadSelector {
                labels: [("app".to_string(), "ratings".to_string())].into(),
                namespace: Some(NAMESPACE.to_string()),
            },
        },
        rules: vec![MeshRule {
            action: PolicyAction::Deny,
            when: vec![ConditionMatch {
                key: "destination.port".to_string(),
                values: vec![ALT_PORT.to_string()],
                not_values: Vec::new(),
            }],
            ..MeshRule::default()
        }],
    };
    let mut waypoint = Waypoint::start(Scenario {
        virtual_services: vec![vs],
        policies: vec![deny_ratings_alt_port],
        ratings_alt_http_port: Some(ALT_PORT),
        ..Scenario::default()
    })
    .await;
    let tunnel = waypoint
        .tunnel(&format!("{}:{SERVICE_PORT}", host("reviews")), &[])
        .await;
    let mut inner = inner_http1(tunnel).await;

    let ok_resp = send_h1(&mut inner, get("/", &host("reviews"))).await;
    assert_eq!(ok_resp.status, StatusCode::OK);
    assert_eq!(ok_resp.served_by(), "reviews");

    let denied_req = Request::builder()
        .method(Method::GET)
        .uri("/")
        .header("host", host("reviews"))
        .header("x-alt", "true")
        .body(Empty::new())
        .expect("alt-port request");
    let denied_resp = send_h1(&mut inner, denied_req).await;
    assert_eq!(
        denied_resp.status,
        StatusCode::FORBIDDEN,
        "selector-scoped DENY on destination.port={ALT_PORT} must fire on the split leg"
    );
    assert!(
        waypoint
            .backends
            .requests_to(&waypoint.backends.ratings_log)
            .is_empty(),
        "denied alt-port leg must not reach ratings"
    );
    waypoint.teardown().await;
}

/// Sol r7 P2: a route's own direct backend and the same backend reached via a
/// `mesh_route_dispatch` rule must be authorized on the same configured backend
/// port (`proxy.backend_port`), not the bound Service port.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn direct_backend_and_dispatch_rule_enforce_same_backend_port_policy() {
    use ferrum_edge::modes::mesh::config::RequestMatch;

    let (ext_responder, ext_log) = marker_responder("ext");
    let (ext_addr, ext_handle) = start_http_backend(ext_responder).await;
    let ext_port = ext_addr.port();
    assert_ne!(ext_port, SERVICE_PORT);

    let vs_direct = virtual_service(
        "reviews-direct-ext",
        json!({
            "hosts": [host("reviews")],
            "http": [
                {
                    "match": [{"uri": {"exact": "/direct"}}],
                    "route": [{"destination": {"host": "ext-port.external.example", "port": {"number": ext_port}}}]
                },
                {
                    "match": [{"headers": {"x-ext": {"exact": "true"}}}],
                    "route": [{"destination": {"host": "ext-port.external.example", "port": {"number": ext_port}}}]
                },
                {
                    "route": [{"destination": {"host": host("reviews"), "port": {"number": SERVICE_PORT}}}]
                }
            ]
        }),
    );
    let deny_ext_port = MeshPolicy {
        name: "deny-ext-port".to_string(),
        namespace: ROOT_NAMESPACE.to_string(),
        scope: PolicyScope::MeshWide,
        rules: vec![MeshRule {
            action: PolicyAction::Deny,
            to: vec![RequestMatch {
                ports: vec![ext_port],
                ..RequestMatch::default()
            }],
            ..MeshRule::default()
        }],
    };
    let mut backends = start_backends().await;
    backends.handles.push(ext_handle);
    let mut waypoint = Waypoint::start_with(
        backends,
        Scenario {
            virtual_services: vec![vs_direct],
            policies: vec![deny_ext_port],
            dns_overrides: vec!["ext-port.external.example".to_string()],
            ..Scenario::default()
        },
        CLIENT_SPIFFE,
    )
    .await;
    let tunnel = waypoint
        .tunnel(&format!("{}:{SERVICE_PORT}", host("reviews")), &[])
        .await;
    let mut inner = inner_http1(tunnel).await;

    let direct_resp = send_h1(&mut inner, get("/direct", &host("reviews"))).await;
    assert_eq!(
        direct_resp.status,
        StatusCode::FORBIDDEN,
        "direct external backend on port {ext_port} must match port-scoped DENY"
    );

    let dispatched_req = Request::builder()
        .method(Method::GET)
        .uri("/dispatched")
        .header("host", host("reviews"))
        .header("x-ext", "true")
        .body(Empty::new())
        .expect("dispatched ext request");
    let dispatched_resp = send_h1(&mut inner, dispatched_req).await;
    assert_eq!(
        dispatched_resp.status,
        StatusCode::FORBIDDEN,
        "dispatch-rule external backend on port {ext_port} must match port-scoped DENY"
    );
    assert!(
        ext_log.lock().map(|g| g.is_empty()).unwrap_or(false),
        "neither path may reach the denied backend port"
    );

    let fallback_resp = send_h1(&mut inner, get("/dispatched", &host("reviews"))).await;
    assert_eq!(fallback_resp.status, StatusCode::OK);
    assert_eq!(fallback_resp.served_by(), "reviews");
    waypoint.teardown().await;
}

/// Sol r7 P2: an outer peer that stops granting HTTP/2 flow-control credit
/// during a large inner HTTP/1 response must hit `ClientWriteStallIo`, tear
/// down the tunnel, and release the `FERRUM_MAX_CONNECTIONS` permit.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stalled_outer_h2_stream_triggers_client_write_stall_and_releases_permit() {
    let big_body: Arc<Vec<u8>> = Arc::new(vec![b'x'; 512 * 1024]);
    let body_clone = Arc::clone(&big_body);
    let responder: BackendResponder = Arc::new(move |_| body_clone.as_ref().clone());
    let (big_addr, big_handle) = start_http_backend(responder).await;
    let mut backends = start_backends().await;
    backends.reviews = big_addr;
    backends.handles.push(big_handle);
    let mut waypoint = Waypoint::start_with(
        backends,
        Scenario {
            max_connections: 1,
            http_client_write_timeout_seconds: Some(1),
            ..Scenario::default()
        },
        CLIENT_SPIFFE,
    )
    .await;
    let authority = format!("{}:{SERVICE_PORT}", host("reviews"));
    let (response, mut send) = waypoint.connect_with(&authority, &[]).await;
    assert_eq!(response.status(), StatusCode::OK);
    // Deliberately keep `recv` unread without releasing H2 flow-control
    // capacity so the 512 KiB inner HTTP/1 response stalls outer writes.
    let mut stalled_recv = response.into_body();
    let req_bytes = format!("GET / HTTP/1.1\r\nHost: {}\r\n\r\n", host("reviews"));
    send.send_data(Bytes::from(req_bytes), false)
        .expect("send inner request");

    let permits = waypoint
        .state
        .service_waypoint_l7_tunnels
        .as_ref()
        .expect("max_connections=1 initializes tunnel semaphore");
    wait_until(
        || {
            waypoint
                .state
                .service_waypoint_l7_metrics
                .terminations(ServiceWaypointL7TunnelTermination::Overload)
                == 1
                && waypoint.state.hbone_admission_fence.live_tunnels() == 0
                && permits.available_permits() == 1
        },
        "client write stall teardown and permit release",
    )
    .await;
    assert_reset_with_connect_error_without_credit(&mut stalled_recv).await;

    let (reopened_resp, _reopened_send) = waypoint.connect_with(&authority, &[]).await;
    assert_eq!(
        reopened_resp.status(),
        StatusCode::OK,
        "a new tunnel is admitted after the stalled outer stream released its permit"
    );
    waypoint.teardown().await;
}

/// Sol r9 P1: a response whose final write fits in the upgraded bridge (e.g.
/// 80 KiB > 65,535-byte outer H2 stream window) must keep the tunnel permit
/// and fence held across `poll_flush`, trip `ClientWriteStallIo`, and deliver
/// `RST_STREAM(CONNECT_ERROR)` without any additional flow-control credit.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stalled_response_tail_in_bridge_triggers_client_write_stall_and_releases_permit() {
    let tail_body: Arc<Vec<u8>> = Arc::new(vec![b't'; 80 * 1024]);
    let body_clone = Arc::clone(&tail_body);
    let responder: BackendResponder = Arc::new(move |_| body_clone.as_ref().clone());
    let (tail_addr, tail_handle) = start_http_backend(responder).await;
    let mut backends = start_backends().await;
    backends.reviews = tail_addr;
    backends.handles.push(tail_handle);
    let mut waypoint = Waypoint::start_with(
        backends,
        Scenario {
            max_connections: 1,
            http_client_write_timeout_seconds: Some(1),
            ..Scenario::default()
        },
        CLIENT_SPIFFE,
    )
    .await;
    let authority = format!("{}:{SERVICE_PORT}", host("reviews"));
    let (response, mut send) = waypoint.connect_with(&authority, &[]).await;
    assert_eq!(response.status(), StatusCode::OK);
    let mut stalled_recv = response.into_body();
    let req_bytes = format!(
        "GET / HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
        host("reviews")
    );
    send.send_data(Bytes::from(req_bytes), false)
        .expect("send inner request");

    let permits = waypoint
        .state
        .service_waypoint_l7_tunnels
        .as_ref()
        .expect("max_connections=1 initializes tunnel semaphore");
    wait_until(
        || {
            waypoint
                .state
                .service_waypoint_l7_metrics
                .terminations(ServiceWaypointL7TunnelTermination::Overload)
                == 1
                && waypoint.state.hbone_admission_fence.live_tunnels() == 0
                && permits.available_permits() == 1
        },
        "stalled response tail teardown and permit release",
    )
    .await;
    assert_reset_with_connect_error_without_credit(&mut stalled_recv).await;

    let (reopened_resp, _reopened_send) = waypoint.connect_with(&authority, &[]).await;
    assert_eq!(
        reopened_resp.status(),
        StatusCode::OK,
        "a new tunnel is admitted after the stalled response tail released its permit"
    );
    waypoint.teardown().await;
}

/// Sol r14 P2: a single stalled inner HTTP/2 stream waiting on inner stream
/// flow-control credit must be reset per-stream with `RST_STREAM(CANCEL)` by
/// Hyper's `response_write_timeout` without tearing down the HBONE tunnel or
/// interrupting healthy sibling streams on the same inner HTTP/2 connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stalled_inner_h2_stream_resets_only_that_stream_and_preserves_healthy_sibling() {
    let big_body: Arc<Vec<u8>> = Arc::new(vec![b'b'; 256 * 1024]);
    let body_clone = Arc::clone(&big_body);
    let responder: BackendResponder = Arc::new(move |req| {
        if req.starts_with("GET /big ") {
            body_clone.as_ref().clone()
        } else {
            b"healthy-sibling".to_vec()
        }
    });
    let (reviews_addr, reviews_handle) = start_http_backend(responder).await;
    let mut backends = start_backends().await;
    backends.reviews = reviews_addr;
    backends.handles.push(reviews_handle);
    let mut waypoint = Waypoint::start_with(
        backends,
        Scenario {
            http_client_write_timeout_seconds: Some(1),
            ..Scenario::default()
        },
        CLIENT_SPIFFE,
    )
    .await;
    let authority = format!("{}:{SERVICE_PORT}", host("reviews"));
    let tunnel = waypoint.tunnel(&authority, &[]).await;
    let (client, conn) = h2::client::Builder::new()
        .initial_window_size(65_535)
        .initial_connection_window_size(1024 * 1024)
        .handshake::<_, Bytes>(tunnel)
        .await
        .expect("inner h2 handshake");
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });

    let big_req = Request::builder()
        .method(Method::GET)
        .uri(format!("http://{authority}/big"))
        .body(())
        .expect("big request");
    let mut client = client.ready().await.expect("client ready for stream 1");
    let (big_resp_fut, _big_send) = client.send_request(big_req, true).expect("send stream 1");
    let big_resp = tokio::time::timeout(DEADLINE, big_resp_fut)
        .await
        .expect("stream 1 headers within deadline")
        .expect("stream 1 response");
    assert_eq!(big_resp.status(), StatusCode::OK);
    let mut big_recv = big_resp.into_body();
    // Read one chunk without releasing flow-control capacity so Stream 1 stalls
    // on its 65,535-byte stream window while the 1 MiB connection window stays open.
    let first_chunk = tokio::time::timeout(DEADLINE, big_recv.data())
        .await
        .expect("first big chunk within deadline")
        .expect("some chunk")
        .expect("ok chunk");
    assert!(!first_chunk.is_empty());

    // While Stream 1 is actively stalled, a healthy sibling request on the same
    // inner HTTP/2 connection must succeed without interruption.
    let small_req_1 = Request::builder()
        .method(Method::GET)
        .uri(format!("http://{authority}/small"))
        .body(())
        .expect("small request 1");
    let mut client = client.ready().await.expect("client ready for stream 2");
    let (small_resp_fut, _small_send) = client
        .send_request(small_req_1, true)
        .expect("send stream 2");
    let small_resp = tokio::time::timeout(DEADLINE, small_resp_fut)
        .await
        .expect("stream 2 headers within deadline")
        .expect("stream 2 response");
    assert_eq!(small_resp.status(), StatusCode::OK);
    let mut small_recv = small_resp.into_body();
    let mut small_bytes = Vec::new();
    while let Some(chunk) = tokio::time::timeout(DEADLINE, small_recv.data())
        .await
        .expect("stream 2 chunk within deadline")
    {
        let chunk = chunk.expect("stream 2 data ok");
        let _ = small_recv.flow_control().release_capacity(chunk.len());
        small_bytes.extend_from_slice(&chunk);
    }
    assert_eq!(small_bytes, b"healthy-sibling");

    // Continue draining Stream 1 without releasing capacity until Hyper's
    // per-stream `response_write_timeout` resets ONLY Stream 1 with CANCEL.
    let cancel_err = tokio::time::timeout(DEADLINE, async {
        loop {
            match big_recv.data().await {
                Some(Ok(_)) => continue,
                Some(Err(err)) => return err,
                None => panic!("stalled stream 1 unexpectedly finished cleanly without credit"),
            }
        }
    })
    .await
    .expect("stream 1 must be reset within deadline");
    assert_eq!(
        cancel_err.reason(),
        Some(h2::Reason::CANCEL),
        "stalled inner HTTP/2 stream must be reset with CANCEL, got {cancel_err:?}"
    );

    // The outer HBONE tunnel must remain alive (no Overload teardown), and a
    // subsequent sibling request on the same inner HTTP/2 connection must succeed.
    assert_eq!(
        waypoint
            .state
            .service_waypoint_l7_metrics
            .terminations(ServiceWaypointL7TunnelTermination::Overload),
        0,
        "a single stalled inner stream must not tear down the outer HBONE tunnel"
    );
    assert_eq!(waypoint.state.hbone_admission_fence.live_tunnels(), 1);

    let small_req_2 = Request::builder()
        .method(Method::GET)
        .uri(format!("http://{authority}/small"))
        .body(())
        .expect("small request 2");
    let mut client = client.ready().await.expect("client ready for stream 3");
    let (small_resp_fut2, _small_send2) = client
        .send_request(small_req_2, true)
        .expect("send stream 3");
    let small_resp2 = tokio::time::timeout(DEADLINE, small_resp_fut2)
        .await
        .expect("stream 3 headers within deadline")
        .expect("stream 3 response");
    assert_eq!(small_resp2.status(), StatusCode::OK);
    let mut small_recv2 = small_resp2.into_body();
    let mut small_bytes2 = Vec::new();
    while let Some(chunk) = tokio::time::timeout(DEADLINE, small_recv2.data())
        .await
        .expect("stream 3 chunk within deadline")
    {
        let chunk = chunk.expect("stream 3 data ok");
        let _ = small_recv2.flow_control().release_capacity(chunk.len());
        small_bytes2.extend_from_slice(&chunk);
    }
    assert_eq!(small_bytes2, b"healthy-sibling");

    drop(client);
    conn_task.abort();
    waypoint.teardown().await;
}

/// Sol r7/r8 P2: host pinning must validate BOTH `Host` and the full
/// `req.uri().authority()` (host and explicit port, including on HTTP/1.0
/// which skips the earlier Host/authority consistency check).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn inner_request_with_mismatched_uri_authority_port_is_refused_403() {
    let mut waypoint = Waypoint::start(Scenario::default()).await;
    // 1. HTTP/1.1 absolute-form with portless Host and explicit URI port 80 != 8080.
    let mut tunnel = waypoint
        .tunnel(&format!("{}:{SERVICE_PORT}", host("reviews")), &[])
        .await;
    let raw = format!(
        "GET http://{}:80/ HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
        host("reviews"),
        host("reviews")
    );
    tunnel
        .write_all(raw.as_bytes())
        .await
        .expect("write absolute-form request with mismatched URI port");
    let mut response_bytes = Vec::new();
    tokio::time::timeout(DEADLINE, tunnel.read_to_end(&mut response_bytes))
        .await
        .expect("read response within deadline")
        .expect("read response bytes");
    let response_text = String::from_utf8_lossy(&response_bytes);
    assert!(
        response_text.starts_with("HTTP/1.1 403 "),
        "explicit URI port 80 on a port-8080 tunnel must be refused 403: {response_text}"
    );
    assert!(
        response_text
            .contains("Request host does not match the ServiceWaypoint tunnel's bound Service"),
        "expected host mismatch refusal body: {response_text}"
    );

    // 2. HTTP/1.0 absolute-form with valid Host (`reviews`) but spoofed URI host (`ratings`).
    let mut tunnel_h10 = waypoint
        .tunnel(&format!("{}:{SERVICE_PORT}", host("reviews")), &[])
        .await;
    let raw_h10 = format!(
        "GET http://{}:{SERVICE_PORT}/ HTTP/1.0\r\nHost: {}\r\n\r\n",
        host("ratings"),
        host("reviews")
    );
    tunnel_h10
        .write_all(raw_h10.as_bytes())
        .await
        .expect("write HTTP/1.0 request with spoofed URI authority host");
    let mut h10_bytes = Vec::new();
    tokio::time::timeout(DEADLINE, tunnel_h10.read_to_end(&mut h10_bytes))
        .await
        .expect("read HTTP/1.0 response within deadline")
        .expect("read HTTP/1.0 response bytes");
    let h10_text = String::from_utf8_lossy(&h10_bytes);
    assert!(
        h10_text.starts_with("HTTP/1.0 403 ") || h10_text.starts_with("HTTP/1.1 403 "),
        "HTTP/1.0 spoofed URI authority host must be refused 403: {h10_text}"
    );
    assert!(
        h10_text.contains("Request host does not match the ServiceWaypoint tunnel's bound Service"),
        "expected host mismatch refusal body on HTTP/1.0: {h10_text}"
    );

    // 3. HTTP/1.0 absolute-form with valid URI (`reviews`) but non-ASCII/undecodable
    //    `Host` header (`0x80`), which `raw_header_get` treats as absent.
    let mut tunnel_h10_bad_host = waypoint
        .tunnel(&format!("{}:{SERVICE_PORT}", host("reviews")), &[])
        .await;
    let mut raw_h10_bad_host = format!(
        "GET http://{}:{SERVICE_PORT}/ HTTP/1.0\r\nHost: ",
        host("reviews")
    )
    .into_bytes();
    raw_h10_bad_host.push(0x80);
    raw_h10_bad_host.extend_from_slice(b"\r\n\r\n");
    tunnel_h10_bad_host
        .write_all(&raw_h10_bad_host)
        .await
        .expect("write HTTP/1.0 request with non-ASCII Host header");
    let mut bad_host_bytes = Vec::new();
    tokio::time::timeout(
        DEADLINE,
        tunnel_h10_bad_host.read_to_end(&mut bad_host_bytes),
    )
    .await
    .expect("read HTTP/1.0 bad-Host response within deadline")
    .expect("read HTTP/1.0 bad-Host response bytes");
    let bad_host_text = String::from_utf8_lossy(&bad_host_bytes);
    assert!(
        bad_host_text.starts_with("HTTP/1.0 403 ") || bad_host_text.starts_with("HTTP/1.1 403 "),
        "HTTP/1.0 malformed non-ASCII Host must be refused 403: {bad_host_text}"
    );
    assert!(
        bad_host_text
            .contains("Request host does not match the ServiceWaypoint tunnel's bound Service"),
        "expected host mismatch refusal body on HTTP/1.0 malformed Host: {bad_host_text}"
    );

    assert_eq!(
        waypoint
            .state
            .service_waypoint_l7_metrics
            .route_refusals(ServiceWaypointRouteRefusal::HostMismatch),
        3
    );
    assert!(
        waypoint
            .backends
            .requests_to(&waypoint.backends.reviews_log)
            .is_empty()
            && waypoint
                .backends
                .requests_to(&waypoint.backends.ratings_log)
                .is_empty(),
        "refused URI-authority-mismatch requests must never reach any backend"
    );
    waypoint.teardown().await;
}

fn k8s_object(
    kind: &str,
    api_version: &str,
    namespace: &str,
    name: &str,
    spec: serde_json::Value,
) -> K8sObject {
    K8sObject {
        api_version: api_version.to_string(),
        kind: kind.to_string(),
        metadata: K8sMetadata {
            name: name.to_string(),
            uid: format!("uid-{namespace}-{name}"),
            namespace: namespace.to_string(),
            generation: Some(1),
            labels: Default::default(),
            annotations: Default::default(),
            creation_timestamp: Some("2024-01-01T00:00:00Z".to_string()),
            deletion_timestamp: None,
        },
        spec,
        status: serde_json::Value::Object(serde_json::Map::new()),
    }
}

fn k8s_service_fixture(namespace: &str, name: &str, cluster_ip: &str) -> K8sObject {
    k8s_object(
        "Service",
        "v1",
        namespace,
        name,
        json!({
            "selector": {"app": name},
            "clusterIP": cluster_ip,
            "ports": [{"name": "http", "port": SERVICE_PORT, "protocol": "TCP"}]
        }),
    )
}

/// GAMMA Phase 2 (issue #7538): a producer `HTTPRoute` with a `Service`
/// `parentRef` runs end to end over a real HBONE `:15008` ServiceWaypoint
/// tunnel — covering path+header dispatch, `RequestHeaderModifier`, weighted
/// split, 404 on unmatched paths, per-branch `AuthorizationPolicy` deny, and
/// dual-stack IPv6 ClusterIP literal `CONNECT` + inner `Host`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gamma_http_route_dispatches_headers_filters_split_404_authz_and_ipv6_cluster_ip_over_hbone()
 {
    const REVIEWS_IPV6: &str = "fd00:10:96::11";
    let gamma_route = k8s_object(
        "HTTPRoute",
        "gateway.networking.k8s.io/v1",
        NAMESPACE,
        "reviews-gamma",
        json!({
            "parentRefs": [{
                "group": "",
                "kind": "Service",
                "name": "reviews",
                "port": SERVICE_PORT
            }],
            "rules": [
                {
                    "matches": [{
                        "path": {"type": "PathPrefix", "value": "/canary"},
                        "headers": [{"name": "x-gamma", "value": "v2"}]
                    }],
                    "filters": [{
                        "type": "RequestHeaderModifier",
                        "requestHeaderModifier": {
                            "set": [{"name": "x-gamma-applied", "value": "yes"}]
                        }
                    }],
                    "timeouts": {"request": "2s"},
                    "backendRefs": [{"name": "ratings", "port": SERVICE_PORT}]
                },
                {
                    "matches": [{"path": {"type": "PathPrefix", "value": "/split"}}],
                    "backendRefs": [
                        {"name": "reviews", "port": SERVICE_PORT, "weight": 50},
                        {"name": "ratings", "port": SERVICE_PORT, "weight": 50}
                    ]
                },
                {
                    "matches": [{"path": {"type": "PathPrefix", "value": "/v1"}}],
                    "backendRefs": [{"name": "reviews", "port": SERVICE_PORT}]
                }
            ]
        }),
    );

    // Per-branch DENY policy attached to `ratings` on header `x-deny: true`.
    let ratings_deny_policy = MeshPolicy {
        name: "deny-ratings-header".to_string(),
        namespace: NAMESPACE.to_string(),
        scope: PolicyScope::TargetRefs {
            attachments: vec![PolicyTargetAttachment::Service {
                namespace: NAMESPACE.to_string(),
                name: "ratings".to_string(),
            }],
        },
        rules: vec![MeshRule {
            action: PolicyAction::Deny,
            when: vec![ferrum_edge::modes::mesh::config::ConditionMatch {
                key: "request.headers[x-deny]".to_string(),
                values: vec!["true".to_string()],
                not_values: Vec::new(),
            }],
            ..MeshRule::default()
        }],
    };

    let scenario = Scenario {
        virtual_services: vec![
            k8s_service_fixture(NAMESPACE, "reviews", REVIEWS_VIP),
            k8s_service_fixture(NAMESPACE, "ratings", RATINGS_VIP),
            gamma_route,
        ],
        policies: vec![ratings_deny_policy],
        reviews_ipv6_cluster_ip: Some(REVIEWS_IPV6.to_string()),
        ..Scenario::default()
    };

    let mut waypoint = Waypoint::start(scenario).await;

    // 1. Hostname CONNECT: /canary + x-gamma: v2 -> ratings with RequestHeaderModifier header.
    let reviews_auth = format!("{}:{SERVICE_PORT}", host("reviews"));
    let tunnel = waypoint.tunnel(&reviews_auth, &[]).await;
    let mut h1 = inner_http1(tunnel).await;

    let canary_req = Request::builder()
        .method(Method::GET)
        .uri("/canary")
        .header("host", &reviews_auth)
        .header("x-gamma", "v2")
        .body(Empty::new())
        .expect("canary request");
    let canary_resp = send_h1(&mut h1, canary_req).await;
    assert_eq!(canary_resp.status, StatusCode::OK);
    assert_eq!(canary_resp.served_by(), "ratings");
    assert!(
        canary_resp
            .body
            .to_ascii_lowercase()
            .contains("x-gamma-applied: yes"),
        "RequestHeaderModifier must inject x-gamma-applied on GAMMA route: {}",
        canary_resp.body
    );

    // 2. Per-branch AuthorizationPolicy denies ratings branch when x-deny: true,
    //    while reviews branch (/v1 + x-deny: true) still succeeds.
    let denied_req = Request::builder()
        .method(Method::GET)
        .uri("/canary")
        .header("host", &reviews_auth)
        .header("x-gamma", "v2")
        .header("x-deny", "true")
        .body(Empty::new())
        .expect("denied canary request");
    let denied_resp = send_h1(&mut h1, denied_req).await;
    assert_eq!(
        denied_resp.status,
        StatusCode::FORBIDDEN,
        "ratings-scoped DENY policy must block GAMMA canary branch"
    );

    let v1_req = Request::builder()
        .method(Method::GET)
        .uri("/v1")
        .header("host", &reviews_auth)
        .header("x-deny", "true")
        .body(Empty::new())
        .expect("v1 request");
    let v1_resp = send_h1(&mut h1, v1_req).await;
    assert_eq!(v1_resp.status, StatusCode::OK);
    assert_eq!(v1_resp.served_by(), "reviews");

    // 3. Unmatched path returns 404 (GAMMA reject_unmatched, never fail-open).
    let unmatched_resp = send_h1(&mut h1, get("/unmatched", &reviews_auth)).await;
    assert_eq!(
        unmatched_resp.status,
        StatusCode::NOT_FOUND,
        "unmatched GAMMA path must return 404"
    );

    // 4. Weighted split (/split 50/50) hits both reviews and ratings.
    let mut saw_reviews = false;
    let mut saw_ratings = false;
    for _ in 0..40 {
        let resp = send_h1(&mut h1, get("/split", &reviews_auth)).await;
        assert_eq!(resp.status, StatusCode::OK);
        match resp.served_by() {
            "reviews" => saw_reviews = true,
            "ratings" => saw_ratings = true,
            other => panic!("unexpected backend marker {other}"),
        }
        if saw_reviews && saw_ratings {
            break;
        }
    }
    assert!(
        saw_reviews && saw_ratings,
        "50/50 GAMMA weighted split must dispatch to both reviews and ratings"
    );

    // 5. IPv6 ClusterIP literal CONNECT + inner Host routes through the same GAMMA partition.
    let ipv6_auth = format!("[{REVIEWS_IPV6}]:{SERVICE_PORT}");
    let ipv6_tunnel = waypoint.tunnel(&ipv6_auth, &[]).await;
    let mut ipv6_h1 = inner_http1(ipv6_tunnel).await;
    let ipv6_canary = Request::builder()
        .method(Method::GET)
        .uri("/canary")
        .header("host", &ipv6_auth)
        .header("x-gamma", "v2")
        .body(Empty::new())
        .expect("ipv6 canary request");
    let ipv6_resp = send_h1(&mut ipv6_h1, ipv6_canary).await;
    assert_eq!(ipv6_resp.status, StatusCode::OK);
    assert_eq!(
        ipv6_resp.served_by(),
        "ratings",
        "IPv6 ClusterIP literal must dispatch through the bound Service's GAMMA route"
    );

    waypoint.teardown().await;
}

/// GAMMA Phase 2 anti-hijack (issue #7538): a consumer `HTTPRoute` in another
/// namespace (`clients`) referencing `default/reviews` must NEVER be admitted
/// onto `default`'s ServiceWaypoint — traffic through the ServiceWaypoint still
/// reaches `reviews`, never the consumer's target (`ratings`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gamma_consumer_http_route_is_never_admitted_onto_service_waypoint_over_hbone() {
    let consumer_route = k8s_object(
        "HTTPRoute",
        "gateway.networking.k8s.io/v1",
        "clients",
        "clients-hijack-attempt",
        json!({
            "parentRefs": [{
                "group": "",
                "kind": "Service",
                "name": "reviews",
                "namespace": NAMESPACE,
                "port": SERVICE_PORT
            }],
            "rules": [{
                "matches": [{"path": {"type": "PathPrefix", "value": "/"}}],
                "backendRefs": [{"name": "ratings", "namespace": NAMESPACE, "port": SERVICE_PORT}]
            }]
        }),
    );

    let scenario = Scenario {
        virtual_services: vec![
            k8s_service_fixture(NAMESPACE, "reviews", REVIEWS_VIP),
            k8s_service_fixture(NAMESPACE, "ratings", RATINGS_VIP),
            consumer_route,
        ],
        extra_source_namespaces: vec!["clients".to_string()],
        ..Scenario::default()
    };

    let mut waypoint = Waypoint::start(scenario).await;
    let reviews_auth = format!("{}:{SERVICE_PORT}", host("reviews"));
    let tunnel = waypoint.tunnel(&reviews_auth, &[]).await;
    let mut h1 = inner_http1(tunnel).await;
    let resp = send_h1(&mut h1, get("/check", &reviews_auth)).await;
    assert_eq!(resp.status, StatusCode::OK);
    assert_eq!(
        resp.served_by(),
        "reviews",
        "consumer GAMMA route from `clients` must never hijack ServiceWaypoint traffic for default/reviews"
    );
    assert!(
        waypoint
            .backends
            .requests_to(&waypoint.backends.ratings_log)
            .is_empty(),
        "consumer route target `ratings` must receive zero traffic"
    );
    waypoint.teardown().await;
}

/// GAMMA Phase 2 VIP collision guard (issue #7538): when two bound Services
/// share the same ClusterIP on the same port, numeric IP literals (IPv4, IPv6,
/// and IPv4-mapped IPv6) must NEVER bypass collision checks via `admitted_hosts`
/// — an inner request carrying the shared VIP as `Host` on a hostname `CONNECT`
/// tunnel is refused with `403`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gamma_service_waypoint_refuses_shared_cluster_ip_literal_inner_host() {
    const SHARED_IPV6: &str = "fd00:10:96::99";
    let gamma_route = k8s_object(
        "HTTPRoute",
        "gateway.networking.k8s.io/v1",
        NAMESPACE,
        "reviews-gamma-shared-vip",
        json!({
            "parentRefs": [{
                "group": "",
                "kind": "Service",
                "name": "reviews",
                "port": SERVICE_PORT
            }],
            "rules": [{
                "matches": [{"path": {"type": "PathPrefix", "value": "/v1"}}],
                "backendRefs": [{"name": "reviews", "port": SERVICE_PORT}]
            }]
        }),
    );

    let scenario = Scenario {
        virtual_services: vec![
            k8s_service_fixture(NAMESPACE, "reviews", REVIEWS_VIP),
            k8s_service_fixture(NAMESPACE, "ratings", REVIEWS_VIP),
            gamma_route,
        ],
        reviews_ipv6_cluster_ip: Some(SHARED_IPV6.to_string()),
        ..Scenario::default()
    };

    // Build prepared config where BOTH `reviews` and `ratings` share REVIEWS_VIP
    // and SHARED_IPV6 on SERVICE_PORT.
    let backends = start_backends().await;
    let mut cfg = cp_config(&backends, &scenario);
    for svc in &mut cfg.mesh.as_mut().expect("mesh").services {
        if svc.name == "ratings" {
            svc.cluster_ips = vec![REVIEWS_VIP.to_string(), SHARED_IPV6.to_string()];
        }
    }
    let runtime = waypoint_runtime();
    let request = runtime.mesh_slice_request();
    let filtered = cp_filter_config_to_mesh_request_for_test(&cfg, &request);
    let slice = MeshSlice::from_gateway_config(&filtered, request);
    let prep =
        prepare_gateway_config_from_mesh_slice(&slice, &runtime).expect("slice materializes");
    let state = build_state(prep);
    let l7_routes = state.router_cache.service_waypoint_l7_routes();
    let partition = l7_routes
        .partition(
            &ferrum_edge::modes::mesh::service_waypoint_l7::ServiceWaypointL7Target {
                namespace: NAMESPACE.to_string(),
                service: "reviews".to_string(),
                service_port: SERVICE_PORT,
            },
        )
        .expect("reviews partition exists");

    // Hostname remains admitted; all numeric representations of the shared VIP
    // fail closed on both `admits_host` and `resolve`.
    assert!(partition.admits_host(&host("reviews")));
    for ambiguous_host in [
        REVIEWS_VIP,
        SHARED_IPV6,
        &format!("[{SHARED_IPV6}]"),
        &format!("::ffff:{REVIEWS_VIP}"),
        &format!("[::ffff:{REVIEWS_VIP}]"),
    ] {
        assert!(
            !partition.admits_host(ambiguous_host),
            "shared VIP `{ambiguous_host}` must NOT be admitted via admitted_hosts or service_addresses"
        );
        assert!(
            partition.resolve(ambiguous_host, "/v1").is_none(),
            "shared VIP `{ambiguous_host}` must fail closed in partition.resolve"
        );
    }
    backends.stop();
}
