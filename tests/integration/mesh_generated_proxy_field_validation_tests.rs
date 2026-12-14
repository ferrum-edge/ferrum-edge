//! Issue #7770: Ferrum-generated mesh proxies must pass the warn-only field
//! validator. The builders set `backend_tls_verify_server_cert: false` on
//! plaintext (`http` / `tcp` / `udp`) proxies, so every re-apply of a changed
//! mesh config logged `Config field validation: Proxy "__mesh-…":
//! backend_tls_verify_server_cert cannot be set to false …` once per generated
//! proxy, naming a field the operator cannot change.

use ferrum_edge::config::types::GatewayConfig;
use ferrum_edge::modes::mesh::config::{AppProtocol, ServicePort};
use ferrum_edge::modes::mesh::{
    MeshRuntimeConfig, MeshTopology, prepare_gateway_config_via_mesh_slice,
};

use super::mesh_test_support::{
    default_mesh_runtime, gateway_config_with_mesh, mesh_config_with, runtime_for_topology,
    service_for, workload_for,
};

const REVIEWS_SPIFFE: &str = "spiffe://cluster.local/ns/default/sa/reviews";

fn prepared(runtime: &MeshRuntimeConfig) -> GatewayConfig {
    let reviews = workload_for("reviews", "default", [("app", "reviews")], ["127.0.0.1"]);
    let mut service = service_for("reviews", "default", &[&reviews]);
    service.cluster_ips = vec!["10.96.0.10".to_string()];
    service.ports.push(ServicePort {
        port: 9090,
        protocol: AppProtocol::Tcp,
        name: Some("tcp".to_string()),
        target_port: None,
    });
    prepare_gateway_config_via_mesh_slice(
        gateway_config_with_mesh(
            Vec::new(),
            Vec::new(),
            mesh_config_with(vec![reviews], vec![service], Vec::new()),
        ),
        runtime,
    )
    .expect("mesh config prepares")
}

/// Every generated proxy keeps the default `backend_tls_verify_server_cert`
/// and the field validator raises nothing about it.
fn assert_generated_proxies_pass_field_validation(config: &GatewayConfig, label: &str) {
    let generated: Vec<_> = config
        .proxies
        .iter()
        .filter(|proxy| proxy.id.starts_with("__mesh"))
        .collect();
    assert!(!generated.is_empty(), "{label}: no generated proxies");
    for proxy in &generated {
        assert!(
            proxy.backend_tls_verify_server_cert,
            "{label}: {} sets backend_tls_verify_server_cert=false",
            proxy.id
        );
    }
    let errors = config.validate_all_fields(30).err().unwrap_or_default();
    let flagged: Vec<_> = errors
        .iter()
        .filter(|error| error.contains("backend_tls_verify_server_cert"))
        .collect();
    assert!(
        flagged.is_empty(),
        "{label}: field validation flags generated proxies: {flagged:?}"
    );
}

#[test]
fn sidecar_generated_proxies_pass_field_validation() {
    // Client side: outbound routes to `reviews`.
    let client = default_mesh_runtime();
    let config = prepared(&client);
    assert!(
        config
            .proxies
            .iter()
            .any(|proxy| proxy.id.starts_with("__mesh-outbound-")),
        "client materializes outbound routes"
    );
    assert_generated_proxies_pass_field_validation(&config, "sidecar client");

    // Server side: the local service's inbound loopback routes.
    let mut server = default_mesh_runtime();
    server.workload_spiffe_id = Some(REVIEWS_SPIFFE.to_string());
    let config = prepared(&server);
    assert!(
        config
            .proxies
            .iter()
            .any(|proxy| proxy.id.starts_with("__mesh-inbound-")),
        "server materializes inbound routes"
    );
    assert_generated_proxies_pass_field_validation(&config, "sidecar server");
}

#[test]
fn east_west_generated_proxies_pass_field_validation() {
    let runtime = runtime_for_topology(MeshTopology::EastWestGateway);
    let config = prepared(&runtime);
    assert_generated_proxies_pass_field_validation(&config, "east-west gateway");
}
