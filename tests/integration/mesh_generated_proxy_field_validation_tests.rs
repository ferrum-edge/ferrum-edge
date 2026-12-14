//! Issue #7770: re-applying a mesh config must not log a field-validation
//! warning for Ferrum-generated proxies. The generated plaintext (`http` /
//! `tcp` / `udp`) proxies set `backend_tls_verify_server_cert: false` on
//! purpose (with it on, building their reqwest client would load the backend
//! CA bundle for a backend that never speaks TLS), so every re-apply logged
//! `Config field validation: Proxy "__mesh-…": backend_tls_verify_server_cert
//! cannot be set to false …` once per generated proxy, naming a field the
//! operator cannot change. An operator proxy with the same setting still gets
//! the warning.

use std::io::{self, Write};
use std::sync::{Arc, Mutex};

use tracing_subscriber::fmt::MakeWriter;

use ferrum_edge::_test_support::publish_prepared_mesh_config_for_test;
use ferrum_edge::config::types::GatewayConfig;
use ferrum_edge::config::{EnvConfig, OperatingMode};
use ferrum_edge::dns::{DnsCache, DnsConfig};
use ferrum_edge::modes::mesh::config::{AppProtocol, ServicePort};
use ferrum_edge::modes::mesh::{
    MeshRuntimeConfig, MeshTopology, prepare_gateway_config_via_mesh_slice,
};
use ferrum_edge::proxy::{ConfigApplyOutcome, ProxyState};

use super::mesh_test_support::{
    default_mesh_runtime, gateway_config_with_mesh, http_proxy, mesh_config_with,
    runtime_for_topology, service_for, workload_for,
};

const REVIEWS_SPIFFE: &str = "spiffe://cluster.local/ns/default/sa/reviews";
const OPERATOR_PROXY_ID: &str = "operator-plain";
const VERIFY_FINDING: &str = "backend_tls_verify_server_cert cannot be set to false";

#[derive(Clone, Default)]
struct CapturedLogs(Arc<Mutex<Vec<u8>>>);

impl CapturedLogs {
    fn contents(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap_or_default()
    }
}

impl Write for CapturedLogs {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for CapturedLogs {
    type Writer = Self;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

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

fn proxy_state(config: GatewayConfig, namespace: &str) -> ProxyState {
    let env_config = EnvConfig {
        mode: OperatingMode::Mesh,
        log_level: "error".to_string(),
        proxy_http_port: 0,
        proxy_https_port: 0,
        admin_http_port: 0,
        admin_https_port: 0,
        shutdown_drain_seconds: 0,
        max_connections: 0,
        namespace: namespace.to_string(),
        ..EnvConfig::default()
    };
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

/// Re-apply `config` (plus one operator plaintext proxy with the flag off)
/// through the trusted mesh path and check which proxies the re-apply warns
/// about.
fn reapply_and_capture(runtime: &MeshRuntimeConfig, mut config: GatewayConfig, label: &str) {
    let generated_plaintext_opt_outs = config
        .proxies
        .iter()
        .filter(|proxy| {
            proxy.id.starts_with("__mesh")
                && !proxy.backend_tls_verify_server_cert
                && !proxy.effective_scheme().is_tls_backend()
        })
        .count();
    assert!(
        generated_plaintext_opt_outs > 0,
        "{label}: fixture has no generated plaintext proxy with the flag off"
    );

    let state = proxy_state(config.clone(), &runtime.namespace);

    let mut operator = http_proxy(OPERATOR_PROXY_ID, "operator.example", 9999);
    operator.namespace = runtime.namespace.clone();
    operator.backend_tls_verify_server_cert = false;
    config.proxies.push(operator);

    let logs = CapturedLogs::default();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_target(false)
        .without_time()
        .with_writer(logs.clone())
        .finish();
    crate::diagnostic_test_interest::ensure_interest_floor();
    let outcome = {
        let _guard = tracing::subscriber::set_default(subscriber);
        publish_prepared_mesh_config_for_test(&state, config)
    };
    assert_eq!(outcome, ConfigApplyOutcome::Applied, "{label}: re-apply");

    let logs = logs.contents();
    let findings: Vec<&str> = logs
        .lines()
        .filter(|line| line.contains(VERIFY_FINDING))
        .collect();
    assert!(
        findings
            .iter()
            .any(|line| line.contains(&format!("{OPERATOR_PROXY_ID:?}"))),
        "{label}: the operator proxy keeps its warning; captured: {logs}"
    );
    let generated: Vec<&&str> = findings
        .iter()
        .filter(|line| line.contains("__mesh"))
        .collect();
    assert!(
        generated.is_empty(),
        "{label}: re-apply warned about generated proxies: {generated:?}"
    );
}

#[tokio::test]
async fn sidecar_reapply_does_not_warn_about_generated_proxies() {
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
    reapply_and_capture(&client, config, "sidecar client");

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
    reapply_and_capture(&server, config, "sidecar server");
}

#[tokio::test]
async fn east_west_reapply_does_not_warn_about_generated_proxies() {
    let runtime = runtime_for_topology(MeshTopology::EastWestGateway);
    let config = prepared(&runtime);
    reapply_and_capture(&runtime, config, "east-west gateway");
}

#[test]
fn the_generated_exemption_covers_only_the_selected_proxies() {
    let config = prepared(&default_mesh_runtime());
    let unrestricted = ferrum_edge::config::BackendEgressPolicy::unrestricted();

    // The plain validator still reports the generated opt-outs ...
    let all = config.validate_all_fields(30).err().unwrap_or_default();
    assert!(
        all.iter()
            .any(|e| e.contains("__mesh") && e.contains(VERIFY_FINDING)),
        "the unexempted validator reports generated opt-outs: {all:?}"
    );
    // ... and so does the exempting one when nothing is selected.
    let none = config
        .validate_all_fields_with_ip_policy_for_generated(30, &unrestricted, &|_| false)
        .err()
        .unwrap_or_default();
    assert_eq!(all, none);

    let exempted = config
        .validate_all_fields_with_ip_policy_for_generated(30, &unrestricted, &|proxy| {
            proxy.id.starts_with("__mesh")
        })
        .err()
        .unwrap_or_default();
    assert!(
        !exempted.iter().any(|e| e.contains(VERIFY_FINDING)),
        "selected proxies are exempt: {exempted:?}"
    );
}
