//! Which stream listeners a prepared mesh slice opens: a route that asks for a
//! port the data plane or its workload already uses is left out and reported,
//! and everything else in the slice keeps applying.

use std::collections::HashSet;

use ferrum_edge::config::types::{BackendScheme, DispatchKind, GatewayConfig, Proxy};
use ferrum_edge::modes::mesh::config::{
    AppProtocol, MeshSidecar, MeshSidecarIngress, ServicePort, ServiceTargetPort, Workload,
    WorkloadPort,
};
use ferrum_edge::modes::mesh::slice::MeshSlice;
use ferrum_edge::modes::mesh::stream_listener_scope::{
    StreamListenerRefusalReason, drop_routes_of_other_gateways, own_listener_ports,
    refuse_conflicting_stream_listeners,
};
use ferrum_edge::modes::mesh::{
    MeshRuntimeConfig, MeshTopology, mesh_stream_listener_readiness_scope,
    prepare_gateway_config_from_mesh_slice,
};
use ferrum_edge::proxy::stream_listener::StreamListenerReadinessScope;
use serde_json::{Value, json};

use super::mesh_test_support::{
    DEFAULT_NAMESPACE, GatewayReservedPortsGuard, default_mesh_runtime, gateway_config_with_mesh,
    http_proxy, mesh_config_with, mesh_slice_with, runtime_for_topology, service_for, workload_for,
};

fn vs_l4_proxy_id(port: u16) -> String {
    format!("istio-vs-l4_tcp__default__route-{port}__0-0")
}

fn vs_l4_upstream_id(port: u16) -> String {
    format!("istio-vs-l4-upstream-default-route-{port}-tcp-0")
}

/// A carried VirtualService `tcp[]` route on `port` with a weighted backend set.
fn vs_l4_route(port: u16, gateways: &[&str]) -> (Value, Value) {
    let proxy = json!({
        "id": vs_l4_proxy_id(port),
        "namespace": DEFAULT_NAMESPACE,
        "backend_scheme": "tcp",
        "backend_host": "db.default.svc.cluster.local",
        "backend_port": 3306,
        "listen_port": port,
        "upstream_id": vs_l4_upstream_id(port),
        "stream_match": {"arms": [{"gateways": gateways}]}
    });
    let upstream = json!({
        "id": vs_l4_upstream_id(port),
        "namespace": DEFAULT_NAMESPACE,
        "targets": [
            {"host": "db-v1.default.svc.cluster.local", "port": 3306, "weight": 80},
            {"host": "db-v2.default.svc.cluster.local", "port": 3306, "weight": 20}
        ]
    });
    (proxy, upstream)
}

fn carry_vs_l4_routes(slice: &mut MeshSlice, ports: impl IntoIterator<Item = u16>) {
    for port in ports {
        let (proxy, upstream) = vs_l4_route(port, &["mesh"]);
        slice.virtual_service_l4_proxies.push(proxy);
        slice.virtual_service_l4_upstreams.push(upstream);
    }
}

fn vs_l4_ports(config: &GatewayConfig) -> Vec<u16> {
    let mut ports: Vec<u16> = config
        .proxies
        .iter()
        .filter(|proxy| proxy.id.starts_with("istio-vs-l4_"))
        .filter_map(|proxy| proxy.listen_port)
        .collect();
    ports.sort_unstable();
    ports
}

/// The refusals recorded on `config`, as `(port, reason)`.
fn refusals(config: &GatewayConfig) -> Vec<(u16, StreamListenerRefusalReason)> {
    let mut refusals: Vec<_> = config
        .mesh
        .as_deref()
        .expect("prepared mesh config")
        .stream_listener_refusals
        .iter()
        .map(|refusal| (refusal.listen_port, refusal.reason))
        .collect();
    refusals.sort_unstable_by_key(|(port, _)| *port);
    refusals
}

/// A runtime whose own listeners use the ports a deployed one does.
fn runtime_on_real_ports(topology: MeshTopology) -> MeshRuntimeConfig {
    let mut runtime = runtime_for_topology(topology);
    runtime.inbound_listen_addr = "127.0.0.1:15006".parse().expect("addr");
    runtime.outbound_listen_addr = "127.0.0.1:15001".parse().expect("addr");
    runtime.hbone_listen_addr = "127.0.0.1:15008".parse().expect("addr");
    runtime.egress_listen_addr = "127.0.0.1:15090".parse().expect("addr");
    runtime.dns_enabled = true;
    runtime
}

/// A route on a port the data plane listens on used to fail validation of the
/// complete configuration, at every topology.
#[test]
fn a_route_on_the_data_planes_own_port_costs_only_that_route() {
    for topology in [
        MeshTopology::Sidecar,
        MeshTopology::Ambient,
        MeshTopology::NodeWaypoint,
        MeshTopology::EastWestGateway,
        MeshTopology::EgressGateway,
    ] {
        let runtime = runtime_on_real_ports(topology);
        let mut own: Vec<u16> = own_listener_ports(&runtime, &HashSet::new())
            .into_iter()
            .collect();
        own.sort_unstable();
        assert!(own.contains(&15053), "{topology:?}: the DNS proxy's port");
        assert!(
            own.len() >= 2,
            "{topology:?} listens on more than DNS: {own:?}"
        );

        let mut slice = mesh_slice_with(&runtime, Vec::new(), Vec::new(), Vec::new());
        carry_vs_l4_routes(&mut slice, own.iter().copied().chain([3306]));
        let prepared = prepare_gateway_config_from_mesh_slice(&slice, &runtime)
            .unwrap_or_else(|error| panic!("{topology:?}: the slice must be accepted: {error}"));

        assert_eq!(vs_l4_ports(&prepared), vec![3306], "{topology:?}");
        assert_eq!(
            refusals(&prepared),
            own.iter()
                .map(|port| (*port, StreamListenerRefusalReason::OwnPort))
                .collect::<Vec<_>>(),
            "{topology:?}: each refused route is reported"
        );
        let upstreams: Vec<&str> = prepared
            .upstreams
            .iter()
            .map(|upstream| upstream.id.as_str())
            .filter(|id| id.starts_with("istio-vs-l4-upstream-"))
            .collect();
        assert_eq!(
            upstreams,
            vec![vs_l4_upstream_id(3306)],
            "{topology:?}: a refused route leaves no backend set behind"
        );
        prepared
            .validate_stream_proxy_port_conflicts(&own.iter().copied().collect())
            .unwrap_or_else(|errors| panic!("{topology:?}: {errors:?}"));
    }
}

fn mysql_workload() -> Workload {
    let mut workload = workload_for("mysql", DEFAULT_NAMESPACE, [("app", "mysql")], ["10.1.0.7"]);
    workload.ports = vec![WorkloadPort {
        port: 3307,
        protocol: AppProtocol::Mysql,
        name: Some("mysql".to_string()),
    }];
    workload
}

/// A VirtualService may publish `mysql:3307` for its whole namespace. The
/// clients' sidecars open the port; the sidecar beside mysql must leave it to
/// mysql and keep the inbound route to it.
#[test]
fn a_route_on_the_workloads_own_port_is_opened_only_by_other_sidecars() {
    let mysql = mysql_workload();
    let client = workload_for(
        "client",
        DEFAULT_NAMESPACE,
        [("app", "client")],
        ["10.1.0.8"],
    );
    let mut service = service_for("mysql", DEFAULT_NAMESPACE, &[&mysql]);
    service.ports = vec![ServicePort {
        port: 3306,
        protocol: AppProtocol::Mysql,
        name: Some("mysql".to_string()),
        target_port: Some(ServiceTargetPort::Name("mysql".to_string())),
    }];

    for (local, expected_ports, expected_refusals, inbound_tcp_routes) in [
        (
            &mysql,
            vec![3306],
            vec![(3307, StreamListenerRefusalReason::WorkloadPort)],
            1,
        ),
        (&client, vec![3306, 3307], vec![], 0),
    ] {
        let mut runtime = default_mesh_runtime();
        runtime.workload_spiffe_id = Some(local.spiffe_id.to_string());
        let mut slice = mesh_slice_with(
            &runtime,
            vec![mysql.clone(), client.clone()],
            vec![service.clone()],
            Vec::new(),
        );
        // 3306 is the Service's port, which nothing in the pod listens on.
        carry_vs_l4_routes(&mut slice, [3306, 3307]);
        let prepared =
            prepare_gateway_config_from_mesh_slice(&slice, &runtime).expect("slice accepted");
        let name = &local.service_name;
        assert_eq!(vs_l4_ports(&prepared), expected_ports, "{name}");
        assert_eq!(refusals(&prepared), expected_refusals, "{name}");
        assert_eq!(
            prepared
                .mesh
                .as_deref()
                .expect("mesh")
                .local_inbound_tcp_routes
                .len(),
            inbound_tcp_routes,
            "{name}: the workload's own inbound route is still built"
        );
    }
}

/// A node or service waypoint serves no application of its own, so a workload's
/// container port does not keep a route from it.
#[test]
fn only_a_sidecar_yields_a_port_to_the_workload() {
    let mysql = mysql_workload();
    let mut runtime = runtime_for_topology(MeshTopology::NodeWaypoint);
    runtime.workload_spiffe_id = Some(mysql.spiffe_id.to_string());
    let mut slice = mesh_slice_with(&runtime, vec![mysql], Vec::new(), Vec::new());
    carry_vs_l4_routes(&mut slice, [3307]);
    let prepared =
        prepare_gateway_config_from_mesh_slice(&slice, &runtime).expect("slice accepted");
    assert_eq!(vs_l4_ports(&prepared), vec![3307]);
    assert!(refusals(&prepared).is_empty());
}

/// Prepare a Sidecar for a TCP workload on 6379 whose `Sidecar` resource binds
/// `ingress_port` for it, beside VirtualService L4 routes on `route_ports`.
fn prepare_sidecar_with_ingress(ingress_port: u16, route_ports: &[u16]) -> GatewayConfig {
    let mut redis = workload_for("redis", DEFAULT_NAMESPACE, [("app", "redis")], ["10.1.0.9"]);
    redis.ports = vec![WorkloadPort {
        port: 6379,
        protocol: AppProtocol::Tcp,
        name: Some("tcp".to_string()),
    }];
    let mut service = service_for("redis", DEFAULT_NAMESPACE, &[&redis]);
    service.ports = vec![ServicePort {
        port: 6379,
        protocol: AppProtocol::Tcp,
        name: Some("tcp".to_string()),
        target_port: None,
    }];
    let mut runtime = default_mesh_runtime();
    runtime.workload_spiffe_id = Some(redis.spiffe_id.to_string());
    runtime.sidecar_enforced = true;

    let mut mesh = mesh_config_with(vec![redis], vec![service], Vec::new());
    mesh.sidecars = vec![MeshSidecar {
        name: "redis-ingress".to_string(),
        namespace: DEFAULT_NAMESPACE.to_string(),
        workload_selector: None,
        egress_inherits_defaults: true,
        egress: Vec::new(),
        outbound_traffic_policy: None,
        ingress_declared: true,
        ingress: vec![MeshSidecarIngress {
            port: ingress_port,
            protocol: AppProtocol::Tcp,
            name: None,
            bind: Some("127.0.0.1".to_string()),
            default_endpoint: "127.0.0.1:6379".to_string(),
        }],
    }];
    let config = gateway_config_with_mesh(Vec::new(), Vec::new(), mesh);
    let mut slice = MeshSlice::from_gateway_config(&config, runtime.mesh_slice_request());
    carry_vs_l4_routes(&mut slice, route_ports.iter().copied());
    prepare_gateway_config_from_mesh_slice(&slice, &runtime).expect("slice accepted")
}

fn dedicated_bind_ports(config: &GatewayConfig) -> Vec<u16> {
    config
        .proxies
        .iter()
        .filter(|proxy| proxy.id.starts_with("__mesh-ingress-bind:"))
        .filter_map(|proxy| proxy.listen_port)
        .collect()
}

/// The ports a `Sidecar` `ingress[]` listener binds and forwards to belong to
/// the workload too, so a VirtualService route takes neither.
#[test]
fn a_route_does_not_displace_a_sidecar_ingress_listener() {
    let prepared = prepare_sidecar_with_ingress(16379, &[3306, 6379, 16379]);
    assert_eq!(vs_l4_ports(&prepared), vec![3306]);
    assert_eq!(
        refusals(&prepared),
        vec![
            (6379, StreamListenerRefusalReason::WorkloadPort),
            (16379, StreamListenerRefusalReason::WorkloadPort),
        ]
    );
    assert_eq!(dedicated_bind_ports(&prepared), vec![16379]);
}

/// A stream `ingress[]` bind on a port the gateway reserves is skipped like one
/// on a port it listens on; it used to fail validation of the whole slice.
#[test]
fn a_stream_ingress_bind_on_a_reserved_port_is_skipped_on_its_own() {
    const RESERVED: u16 = 39444;
    assert_eq!(
        dedicated_bind_ports(&prepare_sidecar_with_ingress(RESERVED, &[])),
        vec![RESERVED]
    );
    let _reserved = GatewayReservedPortsGuard::publish(&[RESERVED]);
    let prepared = prepare_sidecar_with_ingress(RESERVED, &[3306]);
    assert!(dedicated_bind_ports(&prepared).is_empty());
    assert_eq!(vs_l4_ports(&prepared), vec![3306]);
}

fn stream_proxy(id: &str, port: u16) -> Proxy {
    let mut proxy = http_proxy(id, "example.invalid", 9);
    proxy.hosts = Vec::new();
    proxy.listen_path = None;
    proxy.backend_scheme = Some(BackendScheme::Tcp);
    proxy.dispatch_kind = DispatchKind::from(BackendScheme::Tcp);
    proxy.listen_port = Some(port);
    proxy
}

fn config_with_proxies(proxies: Vec<Proxy>) -> GatewayConfig {
    gateway_config_with_mesh(
        proxies,
        Vec::new(),
        mesh_config_with(Vec::new(), Vec::new(), Vec::new()),
    )
}

fn proxy_ids(config: &GatewayConfig) -> Vec<&str> {
    config
        .proxies
        .iter()
        .map(|proxy| proxy.id.as_str())
        .collect()
}

/// The last check runs over every source: any stream route yields to the data
/// plane's own ports, and a VirtualService route also yields to a listener from
/// another source. The east-west gateway's own routes are its listener and stay.
#[test]
fn conflicting_listeners_yield_by_source() {
    let mut config = config_with_proxies(vec![
        http_proxy("http-route", "example.com", 8080),
        stream_proxy("istio-vs-l4_tcp__default__own__0-0", 9000),
        stream_proxy("__mesh-egress-default-own", 9000),
        stream_proxy("istio-vs-l4_tcp__default__shared__0-0", 5432),
        stream_proxy("__mesh-egress-default-shared", 5432),
        stream_proxy("istio-vs-l4_tcp__default__kept__0-0", 3306),
        stream_proxy("__mesh-east-west-default-gw", 15443),
        stream_proxy("__mesh-ew-svc-default-api.sni", 15443),
    ]);
    config.plugin_configs = ["__mesh-egress-default-own", "__mesh-egress-default-shared"]
        .into_iter()
        .map(|proxy_id| {
            serde_json::from_value(json!({
                "id": format!("plugin-{proxy_id}"),
                "namespace": DEFAULT_NAMESPACE,
                "plugin_name": "ip_restriction",
                "scope": "proxy",
                "proxy_id": proxy_id,
                "config": {"allow": ["10.0.0.0/8"]}
            }))
            .expect("plugin config")
        })
        .collect();
    for proxy in &mut config.proxies {
        proxy.namespace = DEFAULT_NAMESPACE.to_string();
    }

    refuse_conflicting_stream_listeners(&mut config, &HashSet::from([9000, 15443]));

    assert_eq!(
        proxy_ids(&config),
        vec![
            "http-route",
            "__mesh-egress-default-shared",
            "istio-vs-l4_tcp__default__kept__0-0",
            "__mesh-east-west-default-gw",
            "__mesh-ew-svc-default-api.sni",
        ]
    );
    assert_eq!(
        config
            .plugin_configs
            .iter()
            .map(|plugin| plugin.id.as_str())
            .collect::<Vec<_>>(),
        vec!["plugin-__mesh-egress-default-shared"],
        "a refused route's plugins go with it"
    );
    let mut reasons = refusals(&config);
    reasons.dedup();
    assert_eq!(
        reasons,
        vec![
            (5432, StreamListenerRefusalReason::SharedPort),
            (9000, StreamListenerRefusalReason::OwnPort),
        ]
    );
}

/// A route for a gateway this process is not bound to holds no port here, so it
/// cannot take one from a route that applies.
#[test]
fn routes_of_other_gateways_are_dropped_by_binding() {
    let route = |id: &str, gateways: &[&str]| -> Proxy {
        let mut proxy = stream_proxy(id, 3306);
        proxy.stream_match = Some(
            serde_json::from_value(json!({"arms": [{"gateways": gateways}]}))
                .expect("stream match"),
        );
        proxy
    };
    let mesh = "istio-vs-l4_tcp__default__mesh__0-0";
    let edge = "istio-vs-l4_tcp__default__edge__0-0";
    let both = "istio-vs-l4_tcp__default__both__0-0";
    // Not translated from a VirtualService: never touched here.
    let other = "gwapi-route-default-tcp";
    for (binding, expected) in [
        (Some("mesh"), vec![mesh, both, other]),
        (Some("default/edge"), vec![edge, both, other]),
        (None, vec![other]),
    ] {
        let mut config = config_with_proxies(vec![
            route(mesh, &["mesh"]),
            route(edge, &["default/edge"]),
            route(both, &["mesh", "default/edge"]),
            route(other, &["default/edge"]),
        ]);
        drop_routes_of_other_gateways(&mut config, binding);
        assert_eq!(proxy_ids(&config), expected, "{binding:?}");
        assert!(
            refusals(&config).is_empty(),
            "{binding:?}: a route for another gateway is not a refusal"
        );
    }
}

/// Only an east-west gateway needs a stream listener to be ready: there it is
/// the gateway. Elsewhere a listener carries one route.
#[test]
fn only_an_east_west_gateway_needs_its_stream_listener_to_be_ready() {
    for topology in [
        MeshTopology::Sidecar,
        MeshTopology::Ambient,
        MeshTopology::NodeWaypoint,
        MeshTopology::ServiceWaypoint,
        MeshTopology::EgressGateway,
    ] {
        assert_eq!(
            mesh_stream_listener_readiness_scope(&runtime_for_topology(topology)),
            StreamListenerReadinessScope::OnlyPorts(Default::default()),
            "{topology:?}"
        );
    }
    let mut runtime = runtime_for_topology(MeshTopology::EastWestGateway);
    runtime.east_west_listen_port = 15444;
    assert_eq!(
        mesh_stream_listener_readiness_scope(&runtime),
        StreamListenerReadinessScope::OnlyPorts([15444].into())
    );
}
