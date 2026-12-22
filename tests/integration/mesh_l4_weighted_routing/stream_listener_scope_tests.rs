//! Which stream listeners a prepared mesh slice opens: a route that asks for a
//! port the data plane or its workload already uses is left out and reported,
//! and everything else in the slice keeps applying.

use std::collections::{BTreeSet, HashSet};
use std::net::{IpAddr, Ipv4Addr};

use ferrum_edge::config::types::{BackendScheme, DispatchKind, GatewayConfig, Proxy};
use ferrum_edge::modes::mesh::config::{
    AppProtocol, MeshService, MeshSidecar, MeshSidecarIngress, ServicePort, ServiceTargetPort,
    Workload, WorkloadPort,
};
use ferrum_edge::modes::mesh::slice::MeshSlice;
use ferrum_edge::modes::mesh::stream_listener_scope::{
    StreamListenerRefusalReason, own_listener_ports, refuse_conflicting_stream_listeners,
};
use ferrum_edge::modes::mesh::workload_ports::workload_served_ports;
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

/// The address the listener of the route on `port` binds instead of the
/// configured one.
fn route_bind(config: &GatewayConfig, port: u16) -> Option<IpAddr> {
    config
        .mesh
        .as_deref()
        .expect("prepared mesh config")
        .stream_bind_override(port)
}

/// [`runtime_for_topology`] of a data plane that serves the `mesh` routes.
fn mesh_bound_runtime(topology: MeshTopology) -> MeshRuntimeConfig {
    let mut runtime = runtime_for_topology(topology);
    runtime.stream_gateway_ref = Some("mesh".into());
    runtime
}

/// A runtime whose own listeners use the ports a deployed one does.
fn runtime_on_real_ports(topology: MeshTopology) -> MeshRuntimeConfig {
    let mut runtime = mesh_bound_runtime(topology);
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
    let mut runtime = mesh_bound_runtime(MeshTopology::NodeWaypoint);
    runtime.workload_spiffe_id = Some(mysql.spiffe_id.to_string());
    let mut slice = mesh_slice_with(&runtime, vec![mysql], Vec::new(), Vec::new());
    carry_vs_l4_routes(&mut slice, [3307]);
    let prepared =
        prepare_gateway_config_from_mesh_slice(&slice, &runtime).expect("slice accepted");
    assert_eq!(vs_l4_ports(&prepared), vec![3307]);
    assert!(refusals(&prepared).is_empty());
}

/// A gateway runs as Sidecar topology unless told otherwise, and its own
/// Service forwards to the port its route listens on. That port is the
/// gateway's to open; the same port on a `mesh` sidecar is the application's.
#[test]
fn a_named_gateway_opens_a_route_on_the_target_port_of_its_own_service() {
    const PORT: u16 = 5432;
    let mut edge = workload_for("edge", "infra", [("app", "edge")], ["10.1.0.5"]);
    edge.ports[0].port = PORT;
    let mut service = service_for("edge", "infra", &[&edge]);
    service.ports[0].port = PORT;

    for (binding, kept) in [("infra/edge", true), ("mesh", false)] {
        let mut runtime = default_mesh_runtime();
        assert_eq!(runtime.topology, MeshTopology::Sidecar);
        runtime.namespace = "infra".to_string();
        runtime.stream_gateway_ref = Some(binding.into());
        runtime.workload_spiffe_id = Some(edge.spiffe_id.to_string());
        runtime.workload_ports = Some(BTreeSet::from([PORT]));
        let mut slice = mesh_slice_with(
            &runtime,
            vec![edge.clone()],
            vec![service.clone()],
            Vec::new(),
        );
        let (mut proxy, _) = vs_l4_route(PORT, &[binding]);
        proxy["namespace"] = json!("infra");
        proxy
            .as_object_mut()
            .expect("route object")
            .remove("upstream_id");
        slice.virtual_service_l4_proxies.push(proxy);

        let prepared =
            prepare_gateway_config_from_mesh_slice(&slice, &runtime).expect("slice accepted");
        let (ports, refused) = if kept {
            (vec![PORT], vec![])
        } else {
            (
                vec![],
                vec![(PORT, StreamListenerRefusalReason::WorkloadPort)],
            )
        };
        assert_eq!(vs_l4_ports(&prepared), ports, "{binding}");
        assert_eq!(refusals(&prepared), refused, "{binding}");
        // The clients of a gateway are outside its pod, so it does not bind to
        // loopback; a refused route binds nowhere.
        assert_eq!(route_bind(&prepared, PORT), None, "{binding}");
    }
}

/// The application beside a Sidecar reaches a `mesh` route over loopback, so
/// that is all its listener accepts. Everywhere else the clients are outside
/// the pod.
#[test]
fn only_a_sidecar_binds_its_mesh_routes_to_loopback() {
    for (topology, expected) in [
        (MeshTopology::Sidecar, Some(IpAddr::V4(Ipv4Addr::LOCALHOST))),
        (MeshTopology::Ambient, None),
        (MeshTopology::NodeWaypoint, None),
        (MeshTopology::EgressGateway, None),
    ] {
        let runtime = mesh_bound_runtime(topology);
        let mut slice = mesh_slice_with(&runtime, Vec::new(), Vec::new(), Vec::new());
        carry_vs_l4_routes(&mut slice, [3306]);
        let prepared =
            prepare_gateway_config_from_mesh_slice(&slice, &runtime).expect("slice accepted");
        assert_eq!(vs_l4_ports(&prepared), vec![3306], "{topology:?}");
        assert_eq!(route_bind(&prepared, 3306), expected, "{topology:?}");
        assert_eq!(route_bind(&prepared, 3307), None, "{topology:?}");
    }
}

/// The control plane publishes a pod once it is Ready. Until then a sidecar
/// leaves alone the ports it was told its application serves, and the target
/// ports of the Services that can select it. One that knows nothing opens its
/// routes.
#[test]
fn an_unpublished_workload_keeps_the_ports_it_may_serve() {
    let refused = |ports: &[u16]| -> Vec<(u16, StreamListenerRefusalReason)> {
        ports
            .iter()
            .map(|port| (*port, StreamListenerRefusalReason::WorkloadPort))
            .collect()
    };
    for (service_target, stated, open, withheld) in [
        (None, None, vec![3306, 3307], refused(&[])),
        (None, Some(vec![]), vec![3306, 3307], refused(&[])),
        (None, Some(vec![3307]), vec![3306], refused(&[3307])),
        (Some(3306), None, vec![3307], refused(&[3306])),
        (Some(3306), Some(vec![]), vec![3307], refused(&[3306])),
        (Some(3306), Some(vec![3307]), vec![], refused(&[3306, 3307])),
    ] {
        let mut runtime = default_mesh_runtime();
        runtime.workload_spiffe_id = Some("spiffe://cluster.local/ns/default/sa/mysql".to_string());
        runtime.workload_ports = stated.clone().map(|ports| ports.into_iter().collect());
        let services = service_target.map(|port| service_on("mysql", &[], port));
        let mut slice = mesh_slice_with(
            &runtime,
            Vec::new(),
            services.into_iter().collect(),
            Vec::new(),
        );
        carry_vs_l4_routes(&mut slice, [3306, 3307]);
        let prepared =
            prepare_gateway_config_from_mesh_slice(&slice, &runtime).expect("slice accepted");
        let case = format!("Service target {service_target:?}, stated {stated:?}");
        assert_eq!(vs_l4_ports(&prepared), open, "{case}");
        assert_eq!(refusals(&prepared), withheld, "{case}");
    }
}

const APP_PORT: u16 = 8080;
const DB_PORT: u16 = 5432;

/// A workload of the shared service account `app` that backs Service `name`.
fn workload_on(name: &str, ports: &[u16]) -> Workload {
    let mut workload = workload_for("app", DEFAULT_NAMESPACE, [("app", "app")], ["10.1.0.10"]);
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

/// Which ports count as the application's own, by what is stated and what the
/// slice carries.
#[test]
fn stated_workload_ports_describe_a_pod_that_is_not_published_yet() {
    let mut runtime = runtime_on_real_ports(MeshTopology::Sidecar);
    runtime.workload_spiffe_id = Some(workload_on("app", &[]).spiffe_id.to_string());
    let own_ports = own_listener_ports(&runtime, &HashSet::new());
    let served = |slice: &MeshSlice, stated: Option<&[u16]>| {
        let mut runtime = runtime.clone();
        runtime.workload_ports = stated.map(|ports| ports.iter().copied().collect());
        workload_served_ports(&runtime, slice, &own_ports)
            .map(|ports| ports.into_iter().collect::<Vec<u16>>())
    };
    let slice_with = |workloads: Vec<Workload>, services: Vec<MeshService>| {
        mesh_slice_with(&runtime, workloads, services, Vec::new())
    };

    let empty = slice_with(Vec::new(), Vec::new());
    assert_eq!(served(&empty, None), None, "nothing describes the workload");
    assert_eq!(served(&empty, Some(&[APP_PORT])), Some(vec![APP_PORT]));
    assert_eq!(
        served(&empty, Some(&[])),
        Some(vec![]),
        "a workload that serves nothing is known to serve nothing"
    );

    // A Service with no ready pod may select this one: its target port counts,
    // even though no container declares it. Another namespace's does not.
    let mut foreign = service_on("foreign", &[], 7001);
    foreign.namespace = "payments".to_string();
    let starting = slice_with(Vec::new(), vec![service_on("app", &[], 7000), foreign]);
    assert_eq!(
        served(&starting, Some(&[APP_PORT])),
        Some(vec![7000, APP_PORT])
    );
    assert_eq!(served(&starting, None), Some(vec![7000]));

    // Another workload under the same service account is not this one, so its
    // declared port stays free here.
    let sibling = workload_on("db", &[DB_PORT]);
    let service = service_on("db", &[&sibling], DB_PORT);
    let shared_account = slice_with(vec![sibling], vec![service]);
    assert_eq!(
        served(&shared_account, Some(&[APP_PORT])),
        Some(vec![APP_PORT])
    );
    assert_eq!(
        served(&shared_account, None),
        Some(vec![DB_PORT]),
        "with nothing stated, every record with this identity counts"
    );

    // Without a declared container port, nothing tells the two apart.
    let undeclared = workload_on("db", &[]);
    let service = service_on("db", &[&undeclared], DB_PORT);
    let shared_account = slice_with(vec![undeclared], vec![service]);
    assert_eq!(
        served(&shared_account, Some(&[APP_PORT])),
        Some(vec![DB_PORT, APP_PORT])
    );

    // Its own record also lists the injected sidecar's container ports.
    let own = workload_on("app", &[APP_PORT, 15006, 15001]);
    let service = service_on("app", &[&own], 7000);
    let published = slice_with(vec![own], vec![service]);
    assert_eq!(
        served(&published, Some(&[APP_PORT])),
        Some(vec![7000, APP_PORT, 15001, 15006])
    );

    // A container that joined the pod after injection is in the record only.
    let grown = slice_with(vec![workload_on("app", &[APP_PORT, 5000])], Vec::new());
    assert_eq!(
        served(&grown, Some(&[APP_PORT])),
        Some(vec![5000, APP_PORT])
    );
}

/// `route` as a `tls[]` route: SNI passthrough on the same port.
fn as_tls_route(route: &Value) -> Value {
    let mut route = route.clone();
    let id = route["id"].as_str().expect("route id");
    route["id"] = json!(id.replace("_tcp__", "_tls__"));
    route["passthrough"] = json!(true);
    route["hosts"] = json!(["db.example.com"]);
    route
}

/// One listener serves either `tcp[]` or `tls[]` routes, and validation refuses
/// a configuration that mixes them. The kind that comes first keeps the port.
#[test]
fn a_tcp_and_a_tls_route_on_one_port_do_not_refuse_the_slice() {
    let runtime = default_mesh_runtime();
    let (tcp, upstream) = vs_l4_route(DB_PORT, &["mesh"]);
    let mut second_tcp = tcp.clone();
    second_tcp["id"] = json!("istio-vs-l4_tcp__default__second__0-0");
    let tls = as_tls_route(&tcp);
    for (routes, passthrough, kept, refused) in [
        (
            vec![tcp.clone(), tls.clone(), second_tcp.clone()],
            false,
            2,
            1,
        ),
        (vec![tls, tcp, second_tcp], true, 1, 2),
    ] {
        let mut slice = mesh_slice_with(&runtime, Vec::new(), Vec::new(), Vec::new());
        carry_vs_l4_routes(&mut slice, [3306]);
        slice.virtual_service_l4_proxies.extend(routes);
        slice.virtual_service_l4_upstreams.push(upstream.clone());
        let prepared =
            prepare_gateway_config_from_mesh_slice(&slice, &runtime).expect("slice accepted");
        prepared
            .validate_stream_proxies()
            .expect("the slice stays valid");
        let on_port: Vec<&Proxy> = prepared
            .proxies
            .iter()
            .filter(|proxy| proxy.listen_port == Some(DB_PORT))
            .collect();
        assert_eq!(on_port.len(), kept, "passthrough {passthrough}");
        assert!(on_port.iter().all(|proxy| proxy.passthrough == passthrough));
        assert_eq!(
            refusals(&prepared),
            vec![(DB_PORT, StreamListenerRefusalReason::MixedKinds); refused],
            "passthrough {passthrough}"
        );
        assert!(vs_l4_ports(&prepared).contains(&3306));
    }
}

/// A carried route that validation would refuse the whole configuration for is
/// left out before that validation runs, with its backend set.
#[test]
fn a_route_that_cannot_be_served_costs_only_that_route() {
    let runtime = default_mesh_runtime();
    let (route, upstream) = vs_l4_route(DB_PORT, &["mesh"]);
    let with = |fields: &[(&str, Value)]| {
        let mut route = route.clone();
        for (field, value) in fields {
            route[*field] = value.clone();
        }
        route
    };
    let long_id = |prefix: &str| json!(format!("{prefix}{}", "a".repeat(253)));
    let mut long_upstream = upstream.clone();
    long_upstream["id"] = long_id("istio-vs-l4-upstream-");
    for (case, port, route, upstream) in [
        (
            "an id over the length limit",
            DB_PORT,
            with(&[("id", long_id("istio-vs-l4_tcp__default__"))]),
            &upstream,
        ),
        (
            "an id with a character that ids do not allow",
            DB_PORT,
            with(&[("id", json!("istio-vs-l4_tcp default"))]),
            &upstream,
        ),
        (
            "a backend set id over the length limit",
            DB_PORT,
            with(&[("upstream_id", long_upstream["id"].clone())]),
            &long_upstream,
        ),
        (
            "no port",
            0,
            with(&[("listen_port", Value::Null)]),
            &upstream,
        ),
        ("port 0", 0, with(&[("listen_port", json!(0))]), &upstream),
        (
            "a datagram scheme",
            DB_PORT,
            with(&[("backend_scheme", json!("udp"))]),
            &upstream,
        ),
        (
            "TLS termination",
            DB_PORT,
            with(&[("frontend_tls", json!(true))]),
            &upstream,
        ),
        (
            "passthrough without hosts",
            DB_PORT,
            with(&[("passthrough", json!(true))]),
            &upstream,
        ),
        (
            "a plugin the slice does not carry",
            DB_PORT,
            with(&[("plugins", json!([{"plugin_config_id": "missing"}]))]),
            &upstream,
        ),
        (
            "a match that does not compile",
            DB_PORT,
            with(&[(
                "stream_match",
                json!({"arms": [{
                    "gateways": ["mesh"],
                    "destination_subnets": ["not-a-subnet"]
                }]}),
            )]),
            &upstream,
        ),
    ] {
        let mut slice = mesh_slice_with(&runtime, Vec::new(), Vec::new(), Vec::new());
        carry_vs_l4_routes(&mut slice, [3306]);
        slice.virtual_service_l4_proxies.push(route);
        slice.virtual_service_l4_upstreams.push(upstream.clone());
        let prepared = prepare_gateway_config_from_mesh_slice(&slice, &runtime)
            .unwrap_or_else(|error| panic!("{case}: {error}"));
        assert_eq!(
            prepared
                .proxies
                .iter()
                .map(|proxy| proxy.id.clone())
                .filter(|id| id.starts_with("istio-vs-l4_"))
                .collect::<Vec<_>>(),
            vec![vs_l4_proxy_id(3306)],
            "{case}"
        );
        assert_eq!(
            prepared
                .upstreams
                .iter()
                .map(|upstream| upstream.id.clone())
                .filter(|id| id.starts_with("istio-vs-l4-upstream-"))
                .collect::<Vec<_>>(),
            vec![vs_l4_upstream_id(3306)],
            "{case}"
        );
        assert_eq!(
            refusals(&prepared),
            vec![(port, StreamListenerRefusalReason::InvalidRoute)],
            "{case}"
        );
        prepared
            .validate_stream_proxies()
            .unwrap_or_else(|errors| panic!("{case}: {errors:?}"));
    }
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

/// A route for a gateway this process is not bound to holds no port here, and
/// leaves no backend set behind. It is not a refusal.
#[test]
fn routes_of_other_gateways_are_dropped_by_binding() {
    let edge = format!("{DEFAULT_NAMESPACE}/edge");
    for (binding, expected) in [
        (Some("mesh"), vec![3306, 3308]),
        (Some(edge.as_str()), vec![3307, 3308]),
        (Some("infra/edge"), vec![]),
        (None, vec![]),
    ] {
        let mut runtime = runtime_for_topology(MeshTopology::EgressGateway);
        runtime.stream_gateway_ref = binding.map(Into::into);
        let mut slice = mesh_slice_with(&runtime, Vec::new(), Vec::new(), Vec::new());
        for (port, gateways) in [
            (3306, &["mesh"][..]),
            (3307, &[edge.as_str()][..]),
            (3308, &["mesh", edge.as_str()][..]),
        ] {
            let (proxy, upstream) = vs_l4_route(port, gateways);
            slice.virtual_service_l4_proxies.push(proxy);
            slice.virtual_service_l4_upstreams.push(upstream);
        }
        let prepared =
            prepare_gateway_config_from_mesh_slice(&slice, &runtime).expect("slice accepted");
        assert_eq!(vs_l4_ports(&prepared), expected, "{binding:?}");
        let mut upstreams: Vec<&str> = prepared
            .upstreams
            .iter()
            .map(|upstream| upstream.id.as_str())
            .filter(|id| id.starts_with("istio-vs-l4-upstream-"))
            .collect();
        upstreams.sort_unstable();
        assert_eq!(
            upstreams,
            expected
                .iter()
                .map(|port| vs_l4_upstream_id(*port))
                .collect::<Vec<_>>(),
            "{binding:?}"
        );
        assert!(refusals(&prepared).is_empty(), "{binding:?}");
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
