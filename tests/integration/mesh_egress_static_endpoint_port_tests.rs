//! EgressGateway STATIC ServiceEntry endpoint dial ports (issues #7849 and
//! #7844).
//!
//! Istio requires `ServiceEntry.ports[].name`, and `WorkloadEntry.ports` is
//! optional: an endpoint with no `ports` map dials the service port. A STATIC
//! `mesh_external` entry with a named port and address-only endpoints used to
//! materialize no HTTP route and no TCP listener at all. These tests pin the
//! endpoint dial-port rule for HTTP-family and stream-family egress.

use std::collections::HashMap;

use ferrum_edge::config::types::GatewayConfig;
use ferrum_edge::modes::mesh::config::{
    AppProtocol, MeshConfig, MeshEndpoint, Resolution, ServiceEntry, ServiceEntryLocation,
    ServicePort, ServiceTargetPort,
};
use ferrum_edge::modes::mesh::{MeshTopology, prepare_gateway_config_via_mesh_slice};

use super::mesh_test_support::default_mesh_runtime;

fn endpoint(address: &str, ports: &[(&str, u16)]) -> MeshEndpoint {
    MeshEndpoint {
        address: address.to_string(),
        ports: ports
            .iter()
            .map(|(name, port)| (name.to_string(), *port))
            .collect::<HashMap<_, _>>(),
        labels: HashMap::new(),
        network: None,
        weight: None,
        locality: None,
    }
}

fn static_entry(
    name: &str,
    host: &str,
    port: ServicePort,
    endpoints: Vec<MeshEndpoint>,
) -> ServiceEntry {
    ServiceEntry {
        name: name.to_string(),
        namespace: "ferrum".to_string(),
        hosts: vec![host.to_string()],
        endpoints,
        resolution: Resolution::Static,
        location: ServiceEntryLocation::MeshExternal,
        ports: vec![port],
        export_to: Vec::new(),
        workload_selector: None,
    }
}

fn port(number: u16, protocol: AppProtocol, name: Option<&str>) -> ServicePort {
    ServicePort {
        port: number,
        protocol,
        name: name.map(str::to_string),
        target_port: None,
    }
}

/// `(host, port)` of every target of the egress upstream named `host`, or
/// `None` when no upstream materialized for it.
fn egress_targets(config: &GatewayConfig, host: &str) -> Option<Vec<(String, u16)>> {
    let upstream = config
        .upstreams
        .iter()
        .find(|upstream| upstream.name.as_deref() == Some(host))?;
    let mut targets: Vec<(String, u16)> = upstream
        .targets
        .iter()
        .map(|target| (target.host.clone(), target.port))
        .collect();
    targets.sort();
    Some(targets)
}

fn prepare_egress(entries: Vec<ServiceEntry>) -> GatewayConfig {
    let mut runtime = default_mesh_runtime();
    runtime.topology = MeshTopology::EgressGateway;
    runtime.namespace = "ferrum".to_string();
    runtime.egress_stream_enabled = true;
    runtime.egress_stream_allow_plaintext = true;
    let config = GatewayConfig {
        mesh: Some(Box::new(MeshConfig {
            service_entries: entries,
            ..MeshConfig::default()
        })),
        ..GatewayConfig::default()
    };
    prepare_gateway_config_via_mesh_slice(config, &runtime).expect("egress materialization")
}

#[test]
fn named_http_port_with_address_only_endpoint_dials_the_service_port() {
    let prepared = prepare_egress(vec![
        static_entry(
            "named-no-map",
            "named-no-map.ext.test",
            port(18085, AppProtocol::Http, Some("http")),
            vec![endpoint("203.0.113.10", &[])],
        ),
        static_entry(
            "unnamed-no-map",
            "unnamed-no-map.ext.test",
            port(18085, AppProtocol::Http, None),
            vec![endpoint("203.0.113.11", &[])],
        ),
        static_entry(
            "named-with-map",
            "named-with-map.ext.test",
            port(18085, AppProtocol::Http, Some("http")),
            vec![endpoint("203.0.113.12", &[("http", 28085)])],
        ),
    ]);
    assert_eq!(
        egress_targets(&prepared, "named-no-map.ext.test"),
        Some(vec![("203.0.113.10".to_string(), 18085)]),
        "a named port with an address-only endpoint must materialize on the service port"
    );
    assert_eq!(
        egress_targets(&prepared, "unnamed-no-map.ext.test"),
        Some(vec![("203.0.113.11".to_string(), 18085)])
    );
    assert_eq!(
        egress_targets(&prepared, "named-with-map.ext.test"),
        Some(vec![("203.0.113.12".to_string(), 28085)])
    );
}

#[test]
fn named_tcp_port_with_address_only_endpoint_materializes_a_stream_listener() {
    let prepared = prepare_egress(vec![static_entry(
        "tcp-named",
        "echo.example.com",
        port(18091, AppProtocol::Tcp, Some("tcp-echo")),
        vec![endpoint("203.0.113.20", &[])],
    )]);
    assert_eq!(
        egress_targets(&prepared, "echo.example.com"),
        Some(vec![("203.0.113.20".to_string(), 18091)])
    );
    assert!(
        prepared
            .proxies
            .iter()
            .any(|proxy| proxy.dispatch_kind.is_stream() && proxy.listen_port == Some(18091)),
        "the stream egress listener for the named TCP port must materialize"
    );
}

#[test]
fn partial_maps_and_unresolved_named_target_ports_still_fail_closed() {
    let mut named_target = port(18085, AppProtocol::Http, Some("http"));
    named_target.target_port = Some(ServiceTargetPort::Name("app".to_string()));
    let prepared = prepare_egress(vec![
        // The endpoint's map exists but lacks `http`: never guess a port.
        static_entry(
            "partial-map",
            "partial-map.ext.test",
            port(18085, AppProtocol::Http, Some("http")),
            vec![endpoint("203.0.113.30", &[("metrics", 9090)])],
        ),
        // A named targetPort the endpoint does not resolve stays unresolved,
        // even for an address-only endpoint.
        static_entry(
            "named-target",
            "named-target.ext.test",
            named_target,
            vec![endpoint("203.0.113.31", &[])],
        ),
        // A mix keeps only the endpoints that resolve.
        static_entry(
            "mixed",
            "mixed.ext.test",
            port(18085, AppProtocol::Http, Some("http")),
            vec![
                endpoint("203.0.113.32", &[]),
                endpoint("203.0.113.33", &[("metrics", 9090)]),
                endpoint("203.0.113.34", &[("http", 28085)]),
            ],
        ),
    ]);
    assert_eq!(egress_targets(&prepared, "partial-map.ext.test"), None);
    assert_eq!(egress_targets(&prepared, "named-target.ext.test"), None);
    assert_eq!(
        egress_targets(&prepared, "mixed.ext.test"),
        Some(vec![
            ("203.0.113.32".to_string(), 18085),
            ("203.0.113.34".to_string(), 28085),
        ])
    );
}

#[test]
fn a_port_name_shared_by_two_declared_ports_never_falls_back_to_the_service_port() {
    // The workload-selector resolver leaves a key shared by two declared ports
    // out of every selected endpoint's map. That empty map must not be read as
    // "no ports map, dial the service port", and an operator-authored empty
    // map is just as ambiguous.
    let mut entry = static_entry(
        "shared-name",
        "shared-name.ext.test",
        port(18085, AppProtocol::Http, Some("web")),
        vec![endpoint("203.0.113.40", &[])],
    );
    entry.ports.push(port(18086, AppProtocol::Tcp, Some("web")));
    let prepared = prepare_egress(vec![
        entry,
        static_entry(
            "unique-name",
            "unique-name.ext.test",
            port(18087, AppProtocol::Tcp, Some("web")),
            vec![endpoint("203.0.113.41", &[])],
        ),
    ]);
    assert_eq!(egress_targets(&prepared, "shared-name.ext.test"), None);
    assert!(
        !prepared
            .proxies
            .iter()
            .any(|proxy| proxy.listen_port == Some(18086)),
        "an ambiguous port name must not materialize a stream listener"
    );
    assert!(
        prepared
            .proxies
            .iter()
            .any(|proxy| proxy.dispatch_kind.is_stream() && proxy.listen_port == Some(18087)),
        "the same name on a single declared port still falls back"
    );
}
