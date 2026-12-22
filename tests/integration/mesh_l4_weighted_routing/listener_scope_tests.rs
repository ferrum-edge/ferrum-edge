//! Which local ports the VirtualService `tcp[]` / `tls[]` routes of a mesh
//! slice may listen on.
//!
//! A route this process can never select opens nothing. A route on a port that
//! this process, its workload or another source already uses is left out on its
//! own: the rest of the slice, policy included, still applies, and a route on a
//! free port still relays.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use ferrum_edge::_test_support::publish_prepared_mesh_config_for_test;
use ferrum_edge::config::types::{BackendScheme, GatewayConfig, Proxy};
use ferrum_edge::config::{EnvConfig, OperatingMode};
use ferrum_edge::config_sources::k8s::{
    K8sMetadata, K8sObject, K8sTranslationOptions, translate_k8s_objects,
};
use ferrum_edge::dns::{DnsCache, DnsConfig};
use ferrum_edge::identity::spiffe::{SpiffeId, TrustDomain};
use ferrum_edge::modes::mesh::config::{
    AppProtocol, MeshService, PolicyScope, Resolution, ServiceEntry, ServiceEntryLocation,
    ServicePort, ServiceTargetPort, Workload, WorkloadPort,
};
use ferrum_edge::modes::mesh::l4_listener_scope::workload_served_ports;
use ferrum_edge::modes::mesh::slice::MeshSlice;
use ferrum_edge::modes::mesh::{
    MESH_AUTHZ_PLUGIN_ID, MeshRuntimeConfig, MeshTopology, prepare_gateway_config_from_mesh_slice,
    publish_gateway_reserved_ports,
};
use ferrum_edge::plugins::mesh::authz::MeshAuthz;
use ferrum_edge::plugins::{Plugin, PluginResult, RequestContext};
use ferrum_edge::proxy::{ConfigApplyOutcome, ProxyState};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use super::mesh_test_support::{
    DEFAULT_NAMESPACE, default_mesh_runtime, mesh_slice_with, policy_deny_principal, service_for,
    workload_for,
};
use crate::scaffolding::port_registry::TestSocket;

const APP_SPIFFE: &str = "spiffe://cluster.local/ns/default/sa/app";
const CLIENT_SPIFFE: &str = "spiffe://cluster.local/ns/default/sa/client";

/// The port `workload_for` / `service_for` give a workload.
const APP_PORT: u16 = 8080;
const DB_PORT: u16 = 5432;

const INBOUND_PORT: u16 = 15006;
const OUTBOUND_PORT: u16 = 15001;
const HBONE_PORT: u16 = 15008;
const EGRESS_PORT: u16 = 15009;
const DNS_PORT: u16 = 15053;
const EAST_WEST_PORT: u16 = 15443;

/// The gateway a non-Sidecar process answers for in these tests.
const GATEWAY: &str = "infra/edge";

/// The published reserved ports are process-global, so tests that prepare a
/// slice take turns. The guard restores the empty set.
static RESERVED_PORTS_LOCK: Mutex<()> = Mutex::new(());

struct ReservedPorts {
    _lock: MutexGuard<'static, ()>,
}

impl ReservedPorts {
    fn publish(ports: HashSet<u16>) -> Self {
        let lock = RESERVED_PORTS_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        publish_gateway_reserved_ports(ports);
        Self { _lock: lock }
    }

    fn none() -> Self {
        Self::publish(HashSet::new())
    }
}

impl Drop for ReservedPorts {
    fn drop(&mut self) {
        publish_gateway_reserved_ports(HashSet::new());
    }
}

fn runtime(topology: MeshTopology) -> MeshRuntimeConfig {
    let addr =
        |port: u16| -> SocketAddr { format!("127.0.0.1:{port}").parse().expect("listen address") };
    MeshRuntimeConfig {
        topology,
        // `EnvConfig::stream_gateway_ref`: only a Sidecar is bound implicitly.
        stream_gateway_ref: (topology == MeshTopology::Sidecar).then(|| "mesh".into()),
        inbound_listen_addr: addr(INBOUND_PORT),
        outbound_listen_addr: addr(OUTBOUND_PORT),
        hbone_listen_addr: addr(HBONE_PORT),
        egress_listen_addr: addr(EGRESS_PORT),
        east_west_listen_port: EAST_WEST_PORT,
        workload_spiffe_id: Some(APP_SPIFFE.to_string()),
        waypoint_name: (topology == MeshTopology::ServiceWaypoint).then(|| "waypoint".to_string()),
        ..default_mesh_runtime()
    }
}

/// [`runtime`] with `FERRUM_STREAM_GATEWAY_REF` set to [`GATEWAY`].
fn gateway_runtime(topology: MeshTopology) -> MeshRuntimeConfig {
    MeshRuntimeConfig {
        stream_gateway_ref: Some(GATEWAY.into()),
        ..runtime(topology)
    }
}

/// A `tcp[]` route for the `mesh` gateway.
fn l4_route(port: u16, backend_port: u16) -> serde_json::Value {
    l4_route_for("mesh", port, backend_port)
}

/// The `tls[]` counterpart of a `tcp[]` route.
fn as_tls_route(mut route: serde_json::Value) -> serde_json::Value {
    route["id"] = serde_json::json!(
        route["id"]
            .as_str()
            .expect("route id")
            .replace("_tcp__", "_tls__")
    );
    route["passthrough"] = serde_json::json!(true);
    route["hosts"] = serde_json::json!(["db.example.com"]);
    route
}

fn l4_route_for(gateway: &str, port: u16, backend_port: u16) -> serde_json::Value {
    serde_json::json!({
        "id": format!("istio-vs-l4_tcp__default__route-{port}__0-0"),
        "namespace": DEFAULT_NAMESPACE,
        "backend_scheme": "tcp",
        "backend_host": "127.0.0.1",
        "backend_port": backend_port,
        "listen_port": port,
        "stream_match": {"arms": [{"gateways": [gateway]}]}
    })
}

/// A slice that describes the local workload (`app` on [`APP_PORT`]) and
/// carries a route on each of `ports`.
fn slice_with_routes(runtime: &MeshRuntimeConfig, ports: &[u16]) -> MeshSlice {
    let app = workload_for("app", DEFAULT_NAMESPACE, [("app", "app")], ["10.244.0.10"]);
    let service = service_for("app", DEFAULT_NAMESPACE, &[&app]);
    MeshSlice {
        virtual_service_l4_proxies: ports.iter().map(|port| l4_route(*port, 9)).collect(),
        ..mesh_slice_with(runtime, vec![app], vec![service], Vec::new())
    }
}

/// [`slice_with_routes`], with the routes for [`GATEWAY`].
fn slice_with_gateway_routes(runtime: &MeshRuntimeConfig, ports: &[u16]) -> MeshSlice {
    MeshSlice {
        virtual_service_l4_proxies: ports
            .iter()
            .map(|port| l4_route_for(GATEWAY, *port, 9))
            .collect(),
        ..slice_with_routes(runtime, &[])
    }
}

fn prepare(slice: &MeshSlice, runtime: &MeshRuntimeConfig) -> GatewayConfig {
    prepare_gateway_config_from_mesh_slice(slice, runtime).expect("the slice prepares")
}

fn route_ports(config: &GatewayConfig) -> BTreeSet<u16> {
    config
        .proxies
        .iter()
        .filter(|proxy| proxy.id.starts_with("istio-vs-l4_"))
        .filter_map(|proxy| proxy.listen_port)
        .collect()
}

fn inbound_route_ids(config: &GatewayConfig) -> BTreeSet<String> {
    config
        .proxies
        .iter()
        .filter(|proxy| proxy.id.starts_with("__mesh-inbound-"))
        .map(|proxy| proxy.id.clone())
        .collect()
}

fn proxy_state(config: GatewayConfig, admin_http_port: u16) -> ProxyState {
    proxy_state_with(
        config,
        EnvConfig {
            admin_http_port,
            ..mesh_env_config()
        },
    )
}

fn proxy_state_with(config: GatewayConfig, env_config: EnvConfig) -> ProxyState {
    ProxyState::new(
        config,
        DnsCache::new(DnsConfig::default()),
        env_config,
        None,
        None,
    )
    .expect("mesh proxy state")
    .0
}

fn mesh_env_config() -> EnvConfig {
    EnvConfig {
        mode: OperatingMode::Mesh,
        log_level: "error".to_string(),
        proxy_http_port: 0,
        proxy_https_port: 0,
        admin_http_port: 0,
        admin_https_port: 0,
        shutdown_drain_seconds: 0,
        max_connections: 0,
        namespace: DEFAULT_NAMESPACE.to_string(),
        // What `EnvConfig::from_env` gives a Sidecar.
        stream_gateway_ref: Some(Arc::from("mesh")),
        ..EnvConfig::default()
    }
}

/// Whether the live `mesh_authz` configuration lets [`CLIENT_SPIFFE`] through.
async fn client_is_allowed(state: &ProxyState) -> bool {
    let config = state.current_config();
    let authz = config
        .plugin_configs
        .iter()
        .find(|plugin| plugin.id == MESH_AUTHZ_PLUGIN_ID)
        .expect("mesh_authz is injected");
    let plugin = MeshAuthz::new(&authz.config).expect("mesh_authz builds from the live config");
    let mut ctx = RequestContext::new(
        "127.0.0.1".to_string(),
        "GET".to_string(),
        "/api".to_string(),
    );
    ctx.peer_spiffe_id = Some(SpiffeId::new(CLIENT_SPIFFE).expect("client SPIFFE id"));
    matches!(plugin.authorize(&mut ctx).await, PluginResult::Continue)
}

async fn start_echo() -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind_test("127.0.0.1:0")
        .await
        .expect("bind echo backend");
    let port = listener.local_addr().expect("echo address").port();
    let task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut read, mut write) = stream.split();
                let _ = tokio::io::copy(&mut read, &mut write).await;
            });
        }
    });
    (port, task)
}

async fn free_port() -> u16 {
    crate::scaffolding::ports::reserve_port()
        .await
        .expect("reserve a port")
        .drop_and_take_port()
}

async fn relays(port: u16) -> bool {
    let exchange = async {
        let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await?;
        stream.write_all(b"ping").await?;
        let mut reply = [0u8; 4];
        stream.read_exact(&mut reply).await?;
        Ok::<bool, std::io::Error>(&reply == b"ping")
    };
    matches!(
        tokio::time::timeout(Duration::from_secs(5), exchange).await,
        Ok(Ok(true))
    )
}

#[test]
fn each_topology_leaves_out_routes_on_the_ports_it_listens_on() {
    let _reserved = ReservedPorts::none();
    for (topology, own_ports) in [
        (
            MeshTopology::Sidecar,
            vec![OUTBOUND_PORT, INBOUND_PORT, DNS_PORT],
        ),
        (
            MeshTopology::Ambient,
            vec![OUTBOUND_PORT, HBONE_PORT, DNS_PORT],
        ),
        (MeshTopology::NodeWaypoint, vec![HBONE_PORT, DNS_PORT]),
        (MeshTopology::ServiceWaypoint, vec![HBONE_PORT, DNS_PORT]),
        (
            MeshTopology::EastWestGateway,
            vec![EAST_WEST_PORT, DNS_PORT],
        ),
        (MeshTopology::EgressGateway, vec![EGRESS_PORT, DNS_PORT]),
    ] {
        let is_sidecar = topology == MeshTopology::Sidecar;
        let mut runtime = if is_sidecar {
            runtime(topology)
        } else {
            gateway_runtime(topology)
        };
        runtime.dns_enabled = true;
        let process_ports = runtime.process_listener_ports();
        for listener in runtime.listener_plan() {
            assert!(
                process_ports.contains(&listener.addr.port()),
                "{topology:?}: planned listener {} is not covered",
                listener.addr
            );
        }

        let mut ports = own_ports.clone();
        ports.push(DB_PORT);
        let slice = if is_sidecar {
            slice_with_routes(&runtime, &ports)
        } else {
            slice_with_gateway_routes(&runtime, &ports)
        };
        let prepared = prepare(&slice, &runtime);
        assert_eq!(
            route_ports(&prepared),
            BTreeSet::from([DB_PORT]),
            "{topology:?}: only the routes on {own_ports:?} are left out"
        );

        // A Sidecar route serves its own pod. Elsewhere the configured stream
        // bind address stays in force.
        let expected_bind = is_sidecar.then_some(IpAddr::V4(Ipv4Addr::LOCALHOST));
        let mesh = prepared.mesh.as_deref().expect("mesh block");
        assert_eq!(mesh.stream_bind_override(DB_PORT), expected_bind);
        assert_eq!(
            mesh.virtual_service_l4_listeners
                .keys()
                .copied()
                .collect::<Vec<_>>(),
            vec![DB_PORT],
            "{topology:?}"
        );
    }
}

/// A route opens a listener only where the configured gateway binding can
/// select it. Without a binding, which is the default outside a Sidecar, no
/// route can be selected.
#[test]
fn a_route_opens_only_where_the_gateway_binding_selects_it() {
    let _reserved = ReservedPorts::none();
    const MESH_ROUTE: u16 = DB_PORT;
    const GATEWAY_ROUTE: u16 = DB_PORT + 1;
    const OTHER_GATEWAY_ROUTE: u16 = DB_PORT + 2;
    let served = |topology: MeshTopology, binding: Option<&str>| {
        let runtime = MeshRuntimeConfig {
            stream_gateway_ref: binding.map(Into::into),
            ..runtime(topology)
        };
        let mut slice = slice_with_routes(&runtime, &[MESH_ROUTE]);
        slice.virtual_service_l4_proxies.extend([
            l4_route_for(GATEWAY, GATEWAY_ROUTE, 9),
            l4_route_for("infra/other", OTHER_GATEWAY_ROUTE, 9),
        ]);
        let prepared = prepare(&slice, &runtime);
        let ports = route_ports(&prepared);
        let listeners: BTreeSet<u16> = prepared
            .mesh
            .as_deref()
            .expect("mesh block")
            .virtual_service_l4_listeners
            .keys()
            .copied()
            .collect();
        assert_eq!(listeners, ports, "{topology:?} {binding:?}");
        ports
    };

    for topology in [
        MeshTopology::Ambient,
        MeshTopology::NodeWaypoint,
        MeshTopology::ServiceWaypoint,
        MeshTopology::EastWestGateway,
        MeshTopology::EgressGateway,
    ] {
        assert!(served(topology, None).is_empty(), "{topology:?}");
        assert_eq!(
            served(topology, Some(GATEWAY)),
            BTreeSet::from([GATEWAY_ROUTE]),
            "{topology:?}"
        );
    }
    assert_eq!(
        served(MeshTopology::Sidecar, Some("mesh")),
        BTreeSet::from([MESH_ROUTE])
    );
    assert_eq!(
        served(MeshTopology::Sidecar, Some(GATEWAY)),
        BTreeSet::from([GATEWAY_ROUTE])
    );
    assert!(served(MeshTopology::Sidecar, None).is_empty());
}

/// The external TCP listener of an egress gateway terminates TLS, so neither a
/// `tcp[]` nor a `tls[]` route can share its port.
#[test]
fn an_external_service_keeps_its_port_on_an_egress_gateway() {
    let _reserved = ReservedPorts::none();
    const FREE_PORT: u16 = 3306;
    let runtime = MeshRuntimeConfig {
        egress_stream_enabled: true,
        ..gateway_runtime(MeshTopology::EgressGateway)
    };
    let tcp = l4_route_for(GATEWAY, DB_PORT, 9);
    let tls = as_tls_route(tcp.clone());
    for routes in [vec![tcp.clone()], vec![tls.clone()], vec![tcp, tls]] {
        let mut slice = slice_with_gateway_routes(&runtime, &[FREE_PORT]);
        slice.virtual_service_l4_proxies.extend(routes.clone());
        slice.service_entries.push(ServiceEntry {
            name: "external-db".to_string(),
            namespace: DEFAULT_NAMESPACE.to_string(),
            hosts: vec!["db.external.example".to_string()],
            endpoints: Vec::new(),
            resolution: Resolution::Dns,
            location: ServiceEntryLocation::MeshExternal,
            ports: vec![ServicePort {
                port: DB_PORT,
                protocol: AppProtocol::Tcp,
                name: Some("tcp".to_string()),
                target_port: None,
            }],
            export_to: Vec::new(),
            workload_selector: None,
        });

        let prepared = prepare(&slice, &runtime);
        prepared
            .validate_stream_proxies()
            .expect("the slice stays valid");
        assert_eq!(route_ports(&prepared), BTreeSet::from([FREE_PORT]));
        let on_port: Vec<&Proxy> = prepared
            .proxies
            .iter()
            .filter(|proxy| proxy.listen_port == Some(DB_PORT))
            .collect();
        assert_eq!(on_port.len(), 1, "the external listener stays");
        assert!(on_port[0].frontend_tls);
        assert_eq!(
            prepared
                .mesh
                .as_deref()
                .expect("mesh block")
                .virtual_service_l4_listeners
                .keys()
                .copied()
                .collect::<Vec<_>>(),
            vec![FREE_PORT],
            "a port another source owns is not a route listener"
        );

        // Control: next to the external listener, any of the routes makes the
        // whole candidate invalid.
        for route in routes {
            let mut conflicting = prepared.clone();
            conflicting
                .proxies
                .push(serde_json::from_value(route).expect("route proxy"));
            conflicting.normalize_fields();
            assert!(conflicting.validate_stream_proxies().is_err());
        }
    }
}

/// `tcp[]` and `tls[]` routes cannot share a port. The first one keeps it.
#[test]
fn a_tcp_route_and_a_tls_route_on_one_port_do_not_refuse_the_slice() {
    let _reserved = ReservedPorts::none();
    let runtime = runtime(MeshTopology::Sidecar);
    let tcp = l4_route(DB_PORT, 9);
    let mut second_tcp = tcp.clone();
    second_tcp["id"] = serde_json::json!("istio-vs-l4_tcp__default__second__0-0");
    let tls = as_tls_route(tcp.clone());
    for (routes, passthrough, kept) in [
        (vec![tcp.clone(), tls.clone(), second_tcp.clone()], false, 2),
        (vec![tls, tcp, second_tcp], true, 1),
    ] {
        let mut slice = slice_with_routes(&runtime, &[3306]);
        slice.virtual_service_l4_proxies.extend(routes);
        let prepared = prepare(&slice, &runtime);
        prepared
            .validate_stream_proxies()
            .expect("the slice stays valid");
        assert_eq!(route_ports(&prepared), BTreeSet::from([3306, DB_PORT]));
        let on_port: Vec<&Proxy> = prepared
            .proxies
            .iter()
            .filter(|proxy| proxy.listen_port == Some(DB_PORT))
            .collect();
        assert_eq!(on_port.len(), kept);
        assert!(on_port.iter().all(|proxy| proxy.passthrough == passthrough));
    }
}

/// A carried route that configuration validation would refuse is left out
/// before that validation sees it.
#[test]
fn a_route_that_cannot_be_served_does_not_refuse_the_slice() {
    let _reserved = ReservedPorts::none();
    let runtime = runtime(MeshTopology::Sidecar);
    let with = |field: &str, value: serde_json::Value| {
        let mut route = l4_route(DB_PORT, 9);
        route[field] = value;
        route
    };
    for (case, route) in [
        (
            "an id over the length limit",
            with(
                "id",
                serde_json::json!(format!("istio-vs-l4_tcp__default__{}", "a".repeat(253))),
            ),
        ),
        ("no port", with("listen_port", serde_json::Value::Null)),
        ("port 0", with("listen_port", serde_json::json!(0))),
        (
            "a datagram scheme",
            with("backend_scheme", serde_json::json!("udp")),
        ),
        (
            "frontend TLS termination",
            with("frontend_tls", serde_json::json!(true)),
        ),
        (
            "passthrough without hosts",
            with("passthrough", serde_json::json!(true)),
        ),
        (
            "an unknown plugin",
            with(
                "plugins",
                serde_json::json!([{"plugin_config_id": "missing"}]),
            ),
        ),
        (
            "an unusable match",
            with(
                "stream_match",
                serde_json::json!({"arms": [{
                    "gateways": ["mesh"],
                    "destination_subnets": ["not-a-subnet"]
                }]}),
            ),
        ),
    ] {
        let mut slice = slice_with_routes(&runtime, &[3306]);
        slice.virtual_service_l4_proxies.push(route);
        let prepared = prepare_gateway_config_from_mesh_slice(&slice, &runtime)
            .unwrap_or_else(|error| panic!("{case}: {error}"));
        assert_eq!(route_ports(&prepared), BTreeSet::from([3306]), "{case}");
        assert_eq!(
            prepared
                .proxies
                .iter()
                .filter(|proxy| proxy.id.starts_with("istio-vs-l4_"))
                .count(),
            1,
            "{case}"
        );
        prepared
            .validate_stream_proxies()
            .unwrap_or_else(|errors| panic!("{case}: {errors:?}"));
    }
}

/// A data plane without mesh mode receives every VirtualService L4 route of
/// its namespace. One it can never select opens no listener, so a port that is
/// taken does not withdraw the readiness of the gateway.
#[tokio::test]
async fn a_data_plane_stays_ready_when_an_unselectable_route_cannot_bind() {
    let (echo_port, echo) = start_echo().await;
    let held = TcpListener::bind_test("127.0.0.1:0")
        .await
        .expect("hold a port");
    let held_port = held.local_addr().expect("held address").port();

    for (binding, selects_held_route) in [
        (None, false),
        (Some(GATEWAY), false),
        (Some("infra/other"), true),
    ] {
        let good_port = free_port().await;
        let mut config = GatewayConfig {
            proxies: [
                l4_route_for("infra/other", held_port, echo_port),
                l4_route_for(GATEWAY, good_port, echo_port),
            ]
            .into_iter()
            .map(|route| serde_json::from_value(route).expect("route proxy"))
            .collect(),
            ..GatewayConfig::default()
        };
        config.normalize_fields();
        let state = proxy_state_with(
            config,
            EnvConfig {
                mode: OperatingMode::DataPlane,
                stream_gateway_ref: binding.map(Arc::from),
                stream_proxy_bind_address: "127.0.0.1".to_string(),
                ..mesh_env_config()
            },
        );
        let manager = &state.stream_listener_manager;

        let started = state.initial_reconcile_stream_listeners().await;
        assert_eq!(started.is_err(), selects_held_route, "{binding:?}");
        assert_eq!(manager.is_ready(), !selects_held_route, "{binding:?}");
        if !selects_held_route {
            manager
                .wait_until_started(Duration::from_secs(10))
                .await
                .expect("no listener is waited for in vain");
            assert!(manager.stream_bind_failures().is_empty(), "{binding:?}");
        }
        assert_eq!(
            relays(good_port).await,
            binding == Some(GATEWAY),
            "{binding:?}: a route relays only where its gateway is the binding"
        );
        manager.shutdown_all().await;
    }
    drop(held);
    echo.abort();
}

/// A disabled DNS proxy and an unused east-west port are not listeners, so a
/// route may use them.
#[test]
fn a_route_may_use_a_port_this_topology_does_not_listen_on() {
    let _reserved = ReservedPorts::none();
    let runtime = runtime(MeshTopology::Sidecar);
    let ports = [DNS_PORT, EAST_WEST_PORT, HBONE_PORT];
    let prepared = prepare(&slice_with_routes(&runtime, &ports), &runtime);
    assert_eq!(route_ports(&prepared), BTreeSet::from(ports));
}

#[tokio::test]
async fn a_running_sidecar_applies_an_update_with_routes_on_its_own_ports() {
    let admin_port = free_port().await;
    let good_port = free_port().await;
    let reserved = EnvConfig {
        admin_http_port: admin_port,
        ..mesh_env_config()
    }
    .reserved_gateway_ports();
    assert!(reserved.contains(&admin_port));
    let runtime = runtime(MeshTopology::Sidecar);

    let (initial, updated) = {
        let _reserved = ReservedPorts::publish(reserved.clone());
        let initial = prepare(&slice_with_routes(&runtime, &[]), &runtime);
        let mut slice = slice_with_routes(
            &runtime,
            &[admin_port, INBOUND_PORT, OUTBOUND_PORT, good_port],
        );
        slice.mesh_policies = vec![policy_deny_principal(
            "deny-client",
            DEFAULT_NAMESPACE,
            PolicyScope::MeshWide,
            CLIENT_SPIFFE,
        )];
        (initial, prepare(&slice, &runtime))
    };

    let state = proxy_state(initial, admin_port);
    assert!(client_is_allowed(&state).await, "no policy yet");

    // Control: one stream proxy on the admin port refuses the whole candidate.
    let mut conflicting = updated.clone();
    let mut route: Proxy = conflicting
        .proxies
        .iter()
        .find(|proxy| proxy.listen_port == Some(good_port))
        .expect("the ordinary route is kept")
        .clone();
    route.id = format!("{}-admin", route.id);
    route.listen_port = Some(admin_port);
    conflicting.proxies.push(route);
    match publish_prepared_mesh_config_for_test(&state, conflicting) {
        ConfigApplyOutcome::Rejected { errors } => assert!(
            errors
                .iter()
                .any(|error| error.contains(&admin_port.to_string())),
            "{errors:?}"
        ),
        other => panic!("a stream proxy on a reserved port is still refused, got {other:?}"),
    }
    assert!(client_is_allowed(&state).await);

    assert_eq!(
        publish_prepared_mesh_config_for_test(&state, updated),
        ConfigApplyOutcome::Applied
    );
    assert_eq!(
        route_ports(&state.current_config()),
        BTreeSet::from([good_port])
    );
    assert!(
        !client_is_allowed(&state).await,
        "the policy that arrived with the routes takes effect"
    );
    state.stream_listener_manager.shutdown_all().await;
}

#[tokio::test]
async fn startup_serves_free_routes_while_another_one_cannot_bind() {
    let (echo_port, echo) = start_echo().await;
    let held = TcpListener::bind_test("127.0.0.1:0")
        .await
        .expect("hold a port");
    let held_port = held.local_addr().expect("held address").port();
    let good_port = free_port().await;

    let runtime = runtime(MeshTopology::Sidecar);
    let mut slice = slice_with_routes(&runtime, &[]);
    slice.virtual_service_l4_proxies = vec![
        l4_route(held_port, echo_port),
        l4_route(good_port, echo_port),
        l4_route(OUTBOUND_PORT, echo_port),
    ];
    let (prepared, operator_ports) = {
        let _reserved = ReservedPorts::none();
        (prepare(&slice, &runtime), runtime.process_listener_ports())
    };
    let state = proxy_state(prepared, 0);
    let manager = &state.stream_listener_manager;

    state
        .initial_reconcile_mesh_stream_listeners(&operator_ports)
        .await
        .expect("a slice listener that cannot bind does not fail startup");
    let started = Instant::now();
    manager
        .wait_until_required_started(Duration::from_secs(30), &operator_ports)
        .await
        .expect("the other listeners start");
    assert!(
        started.elapsed() < Duration::from_secs(20),
        "startup must not wait out the timeout for the held port"
    );

    assert!(relays(good_port).await, "the ordinary route relays");
    assert!(
        manager
            .active_binds()
            .await
            .iter()
            .all(|(_, bind)| *bind == IpAddr::V4(Ipv4Addr::LOCALHOST)),
        "Sidecar route listeners accept from inside the pod only"
    );
    assert!(manager.is_ready(), "the workload stays in service");
    assert!(
        manager.has_degraded_listeners(),
        "the held port is reported"
    );
    assert_eq!(
        manager
            .stream_bind_failures()
            .iter()
            .map(|failure| failure.listen_port)
            .collect::<Vec<_>>(),
        vec![held_port]
    );

    // The same failure on a port the operator configured is still fatal, and
    // so is any failure in the modes that own their stream proxies.
    let error = state
        .initial_reconcile_mesh_stream_listeners(&HashSet::from([held_port]))
        .await
        .expect_err("an operator port that cannot bind fails startup");
    assert!(error.to_string().contains(&held_port.to_string()));
    assert!(state.initial_reconcile_stream_listeners().await.is_err());

    // Once the port is free, the next pass brings the route up.
    drop(held);
    state
        .initial_reconcile_mesh_stream_listeners(&operator_ports)
        .await
        .expect("reconcile after the port is released");
    manager
        .wait_until_started(Duration::from_secs(10))
        .await
        .expect("every listener starts");
    assert!(relays(held_port).await);
    assert!(!manager.has_degraded_listeners());

    manager.shutdown_all().await;
    echo.abort();
}

/// The workload's container port, and the target port of a Service that
/// selects it, belong to the workload. A Service port that differs from its
/// target port is not a port inside the pod.
#[test]
fn a_route_never_takes_a_port_the_local_workload_serves() {
    let _reserved = ReservedPorts::none();
    let runtime = runtime(MeshTopology::Sidecar);
    let with_target = |mut slice: MeshSlice| {
        slice.services[0].ports.push(ServicePort {
            port: 3306,
            protocol: AppProtocol::Tcp,
            name: Some("db".to_string()),
            target_port: Some(ServiceTargetPort::Number(13306)),
        });
        slice
    };
    let without_routes = prepare(&with_target(slice_with_routes(&runtime, &[])), &runtime);
    let prepared = prepare(
        &with_target(slice_with_routes(
            &runtime,
            &[APP_PORT, 13306, 3306, DB_PORT],
        )),
        &runtime,
    );
    assert_eq!(route_ports(&prepared), BTreeSet::from([3306, DB_PORT]));

    let inbound = inbound_route_ids(&prepared);
    assert!(!inbound.is_empty(), "the workload has inbound routes");
    assert_eq!(
        inbound,
        inbound_route_ids(&without_routes),
        "the workload's own inbound routes are unchanged"
    );
}

/// A VirtualService `db` with one `mesh` route per port.
fn virtual_service(namespace: &str, export_to: &[&str], ports: &[u16]) -> K8sObject {
    let tcp: Vec<serde_json::Value> = ports
        .iter()
        .map(|port| {
            serde_json::json!({
                "match": [{"port": port}],
                "route": [{"destination": {
                    "host": format!("db.{namespace}.svc.cluster.local"),
                    "port": {"number": port}
                }}]
            })
        })
        .collect();
    K8sObject {
        api_version: "networking.istio.io/v1beta1".to_string(),
        kind: "VirtualService".to_string(),
        metadata: K8sMetadata {
            name: "db".to_string(),
            uid: String::new(),
            namespace: namespace.to_string(),
            generation: None,
            labels: HashMap::new(),
            annotations: HashMap::new(),
            creation_timestamp: None,
            deletion_timestamp: None,
        },
        spec: serde_json::json!({
            "hosts": [format!("db.{namespace}.svc.cluster.local")],
            "exportTo": export_to,
            "tcp": tcp
        }),
        status: serde_json::json!({}),
    }
}

/// From the Kubernetes object to the prepared Sidecar: a `mesh` route is for
/// the VirtualService's own namespace, however widely `exportTo` shows it, and
/// there only the route on the workload's own port is left out.
#[test]
fn a_mesh_route_reaches_only_its_own_namespace() {
    let _reserved = ReservedPorts::none();
    for (namespace, export_to, carried) in [
        (DEFAULT_NAMESPACE, ".", 2),
        (DEFAULT_NAMESPACE, "*", 2),
        ("payments", "*", 0),
        ("payments", DEFAULT_NAMESPACE, 0),
    ] {
        let case = format!("VirtualService in {namespace}, exportTo {export_to}");
        let runtime = runtime(MeshTopology::Sidecar);
        let options = K8sTranslationOptions::new(
            DEFAULT_NAMESPACE.to_string(),
            TrustDomain::new("cluster.local").expect("trust domain"),
        )
        .with_source_namespaces(vec![namespace.to_string()]);
        let translated = translate_k8s_objects(
            &[virtual_service(
                namespace,
                &[export_to],
                &[APP_PORT, DB_PORT],
            )],
            options,
        )
        .expect("the VirtualService translates");
        let mut slice =
            MeshSlice::from_gateway_config(&translated.config, runtime.mesh_slice_request());
        assert_eq!(slice.virtual_service_l4_proxies.len(), carried, "{case}");
        let local = slice_with_routes(&runtime, &[]);
        slice.workloads = local.workloads;
        slice.services = local.services;

        let expected = if carried == 0 {
            BTreeSet::new()
        } else {
            BTreeSet::from([DB_PORT])
        };
        assert_eq!(route_ports(&prepare(&slice, &runtime)), expected, "{case}");
    }
}

/// Until something describes the local workload, its ports are unknown, so no
/// route opens a listener. The routes open once the workload is published.
#[test]
fn routes_wait_until_the_workload_ports_are_known() {
    let _reserved = ReservedPorts::none();
    let runtime = runtime(MeshTopology::Sidecar);
    let mut slice = slice_with_routes(&runtime, &[APP_PORT, DB_PORT]);
    let published = prepare(&slice, &runtime);
    assert_eq!(route_ports(&published), BTreeSet::from([DB_PORT]));

    slice.workloads.clear();
    slice.services.clear();
    assert!(route_ports(&prepare(&slice, &runtime)).is_empty());

    // A gateway topology fronts no co-located workload, so nothing is unknown.
    let waypoint = gateway_runtime(MeshTopology::NodeWaypoint);
    slice.virtual_service_l4_proxies =
        slice_with_gateway_routes(&waypoint, &[APP_PORT, DB_PORT]).virtual_service_l4_proxies;
    assert_eq!(
        route_ports(&prepare(&slice, &waypoint)),
        BTreeSet::from([APP_PORT, DB_PORT])
    );
}

#[test]
fn a_left_out_route_takes_its_upstream_along() {
    let _reserved = ReservedPorts::none();
    let runtime = runtime(MeshTopology::Sidecar);
    let mut slice = slice_with_routes(&runtime, &[APP_PORT, DB_PORT]);
    for (route, port) in slice
        .virtual_service_l4_proxies
        .iter_mut()
        .zip([APP_PORT, DB_PORT])
    {
        let upstream_id = format!("istio-vs-l4-upstream-{port}");
        route["upstream_id"] = serde_json::json!(upstream_id);
        slice.virtual_service_l4_upstreams.push(serde_json::json!({
            "id": upstream_id,
            "namespace": DEFAULT_NAMESPACE,
            "targets": [{"host": "127.0.0.1", "port": 9}]
        }));
    }

    let upstreams: Vec<String> = prepare(&slice, &runtime)
        .upstreams
        .iter()
        .filter(|upstream| upstream.id.starts_with("istio-vs-l4-upstream-"))
        .map(|upstream| upstream.id.clone())
        .collect();
    assert_eq!(upstreams, vec![format!("istio-vs-l4-upstream-{DB_PORT}")]);
}

fn workload_on(name: &str, ports: &[u16]) -> Workload {
    let mut workload = workload_for("app", DEFAULT_NAMESPACE, [("app", "app")], ["10.244.0.10"]);
    workload.service_name = name.to_string();
    workload.ports = ports
        .iter()
        .map(|port| WorkloadPort {
            port: *port,
            protocol: AppProtocol::Tcp,
            name: None,
        })
        .collect();
    workload
}

fn service_on(name: &str, workloads: &[&Workload], port: u16) -> MeshService {
    let mut service = service_for(name, DEFAULT_NAMESPACE, workloads);
    service.ports[0].port = port;
    service
}

/// The injector states the ports of a starting pod, which the control plane
/// has not published yet.
#[test]
fn stated_workload_ports_describe_a_pod_that_is_not_published_yet() {
    let _reserved = ReservedPorts::none();
    let runtime = runtime(MeshTopology::Sidecar);
    let declared = BTreeSet::from([APP_PORT]);
    let served = |slice: &MeshSlice, declared: Option<&BTreeSet<u16>>| {
        workload_served_ports(&runtime, slice, declared)
    };

    let empty = mesh_slice_with(&runtime, Vec::new(), Vec::new(), Vec::new());
    assert_eq!(served(&empty, None), None, "nothing describes the workload");
    assert_eq!(served(&empty, Some(&declared)), Some(declared.clone()));
    assert_eq!(
        served(&empty, Some(&BTreeSet::new())),
        Some(BTreeSet::new()),
        "a workload that serves nothing is known to serve nothing"
    );

    // A Service with no ready pod may select this one: its target port counts,
    // even though no container declares it. Another namespace's does not.
    let mut foreign = service_on("foreign", &[], 7001);
    foreign.namespace = "payments".to_string();
    let starting = mesh_slice_with(
        &runtime,
        Vec::new(),
        vec![service_on("app", &[], 7000), foreign],
        Vec::new(),
    );
    assert_eq!(
        served(&starting, Some(&declared)),
        Some(BTreeSet::from([7000, APP_PORT]))
    );

    // Another workload under the same service account is not this one. Its
    // ports stay free here.
    let sibling = workload_on("db", &[DB_PORT]);
    let service = service_on("db", &[&sibling], DB_PORT);
    let shared_account = mesh_slice_with(&runtime, vec![sibling], vec![service], Vec::new());
    assert_eq!(
        served(&shared_account, Some(&declared)),
        Some(declared.clone())
    );
    assert_eq!(
        served(&shared_account, None),
        Some(BTreeSet::from([DB_PORT])),
        "with nothing stated, every record with this identity counts"
    );

    // Its own record also lists the injected sidecar's container ports.
    let own = workload_on("app", &[APP_PORT, INBOUND_PORT, OUTBOUND_PORT]);
    let service = service_on("app", &[&own], 7000);
    let published = mesh_slice_with(&runtime, vec![own], vec![service], Vec::new());
    assert_eq!(
        served(&published, Some(&declared)),
        Some(BTreeSet::from([
            7000,
            APP_PORT,
            OUTBOUND_PORT,
            INBOUND_PORT
        ]))
    );

    // A container that joined the pod after injection is in the record only.
    let grown = workload_on("app", &[APP_PORT, 5000]);
    let published = mesh_slice_with(&runtime, vec![grown], Vec::new(), Vec::new());
    assert_eq!(
        served(&published, Some(&declared)),
        Some(BTreeSet::from([5000, APP_PORT]))
    );
}

/// The scheme does not matter for the port rule: `tls[]` passthrough routes
/// are stream proxies too.
#[test]
fn passthrough_routes_follow_the_same_port_rule() {
    let _reserved = ReservedPorts::none();
    let runtime = runtime(MeshTopology::Sidecar);
    let mut slice = slice_with_routes(&runtime, &[APP_PORT, INBOUND_PORT, DB_PORT]);
    for route in &mut slice.virtual_service_l4_proxies {
        *route = as_tls_route(route.clone());
    }
    let prepared = prepare(&slice, &runtime);
    assert_eq!(route_ports(&prepared), BTreeSet::from([DB_PORT]));
    let route = prepared
        .proxies
        .iter()
        .find(|proxy| proxy.listen_port == Some(DB_PORT))
        .expect("the free passthrough route is kept");
    assert!(route.passthrough);
    assert_eq!(route.backend_scheme, Some(BackendScheme::Tcp));
}
