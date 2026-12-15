//! Opt-in mesh `prometheus_metrics` exporter (issue #7635).
//!
//! Mesh RED families (`ferrum_mesh_requests_total`,
//! `ferrum_mesh_request_duration_ms`) are recorded only by the one
//! process-global `prometheus_metrics` exporter, and no mesh config source
//! (file, native, xDS) can carry operator `plugin_configs`. These tests pin
//! the `FERRUM_MESH_PROMETHEUS_METRICS_ENABLED` contract on the mesh
//! preparation path every source converges on:
//!
//! - off (the default) injects no exporter, so mesh mode keeps its historical
//!   behavior;
//! - on injects exactly one valid global exporter under the reserved id, on
//!   every topology;
//! - an enabled operator exporter keeps precedence (never two enabled
//!   instances), a disabled one does not suppress the opt-in;
//! - the injected exporter emits every mesh request family the bundled
//!   `ferrum-mesh` dashboards query.

use std::collections::BTreeSet;

use ferrum_edge::config::types::{GatewayConfig, PluginConfig, PluginScope};
use ferrum_edge::modes::mesh::{
    MESH_PROMETHEUS_METRICS_PLUGIN_ID, MeshRuntimeConfig, MeshTopology,
    prepare_gateway_config_via_mesh_slice, prepare_gateway_config_via_mesh_slice_with_fixtures,
};
use ferrum_edge::plugins::{MetadataMap, TransactionSummary, create_plugin};

use super::mesh_test_support::{
    gateway_config_with_mesh, mesh_config_with, runtime_for_topology, workload_for,
};

const MESH_DASHBOARDS: &[(&str, &str)] = &[
    (
        "mesh-overview.json",
        include_str!("../../charts/ferrum-mesh/dashboards/mesh-overview.json"),
    ),
    (
        "policy-deny.json",
        include_str!("../../charts/ferrum-mesh/dashboards/policy-deny.json"),
    ),
];

fn mesh_input() -> GatewayConfig {
    let workload = workload_for("orders", "default", [("app", "orders")], ["10.0.0.7"]);
    gateway_config_with_mesh(
        Vec::new(),
        Vec::new(),
        mesh_config_with(vec![workload], Vec::new(), Vec::new()),
    )
}

fn runtime(topology: MeshTopology, exporter: bool) -> MeshRuntimeConfig {
    let mut runtime = runtime_for_topology(topology);
    runtime.prometheus_metrics_enabled = exporter;
    runtime
}

fn exporters(config: &GatewayConfig) -> Vec<&PluginConfig> {
    config
        .plugin_configs
        .iter()
        .filter(|plugin| plugin.plugin_name == "prometheus_metrics")
        .collect()
}

fn reserved_exporter(config: &GatewayConfig) -> Option<&PluginConfig> {
    config
        .plugin_configs
        .iter()
        .find(|plugin| plugin.id == MESH_PROMETHEUS_METRICS_PLUGIN_ID)
}

fn prepared_with_exporter() -> GatewayConfig {
    prepare_gateway_config_via_mesh_slice(mesh_input(), &runtime(MeshTopology::Sidecar, true))
        .expect("mesh config with exporter")
}

/// An operator-managed exporter fixture, cloned from the injected shape so the
/// test does not restate every `PluginConfig` field.
fn operator_exporter(enabled: bool) -> PluginConfig {
    let mut plugin = reserved_exporter(&prepared_with_exporter())
        .expect("reserved exporter")
        .clone();
    plugin.id = "operator-prometheus".to_string();
    plugin.enabled = enabled;
    plugin
}

#[test]
fn exporter_is_absent_by_default() {
    assert!(
        !ferrum_edge::config::EnvConfig::default().mesh_prometheus_metrics_enabled,
        "the env default must keep the exporter off"
    );
    for topology in [
        MeshTopology::Sidecar,
        MeshTopology::Ambient,
        MeshTopology::NodeWaypoint,
    ] {
        let prepared =
            prepare_gateway_config_via_mesh_slice(mesh_input(), &runtime(topology, false))
                .expect("mesh config");
        assert!(
            exporters(&prepared).is_empty(),
            "{topology:?}: mesh mode must not inject prometheus_metrics unless opted in, got {:?}",
            exporters(&prepared)
                .iter()
                .map(|plugin| plugin.id.as_str())
                .collect::<Vec<_>>()
        );
    }
}

#[test]
fn exporter_is_injected_once_as_a_valid_global_when_enabled() {
    for topology in [
        MeshTopology::Sidecar,
        MeshTopology::Ambient,
        MeshTopology::NodeWaypoint,
    ] {
        let runtime = runtime(topology, true);
        let prepared =
            prepare_gateway_config_via_mesh_slice(mesh_input(), &runtime).expect("mesh config");
        let found = exporters(&prepared);
        assert_eq!(found.len(), 1, "{topology:?}: exactly one exporter");
        let exporter = found[0];
        assert_eq!(exporter.id, MESH_PROMETHEUS_METRICS_PLUGIN_ID);
        assert_eq!(exporter.scope, PluginScope::Global);
        assert_eq!(exporter.namespace, runtime.namespace);
        assert!(exporter.enabled);
        assert!(
            create_plugin("prometheus_metrics", &exporter.config)
                .expect("injected exporter config builds")
                .is_some()
        );
        if let Err(errors) = prepared.validate_plugin_references() {
            panic!("{topology:?}: prepared config with exporter must validate: {errors:?}");
        }
    }
}

#[test]
fn enabled_operator_exporter_keeps_precedence() {
    let mut input = mesh_input();
    input.plugin_configs = vec![operator_exporter(true)];
    let prepared = prepare_gateway_config_via_mesh_slice_with_fixtures(
        input,
        &runtime(MeshTopology::Sidecar, true),
    )
    .expect("mesh config");
    let found = exporters(&prepared);
    assert_eq!(
        found
            .iter()
            .map(|plugin| plugin.id.as_str())
            .collect::<Vec<_>>(),
        vec!["operator-prometheus"],
        "an enabled operator exporter must suppress the reserved one"
    );
    if let Err(errors) = prepared.validate_plugin_references() {
        panic!("operator exporter alone must validate: {errors:?}");
    }
}

#[test]
fn disabled_operator_exporter_does_not_suppress_the_opt_in() {
    let mut input = mesh_input();
    input.plugin_configs = vec![operator_exporter(false)];
    let prepared = prepare_gateway_config_via_mesh_slice_with_fixtures(
        input,
        &runtime(MeshTopology::Sidecar, true),
    )
    .expect("mesh config");
    let enabled: Vec<&str> = exporters(&prepared)
        .into_iter()
        .filter(|plugin| plugin.enabled)
        .map(|plugin| plugin.id.as_str())
        .collect();
    assert_eq!(enabled, vec![MESH_PROMETHEUS_METRICS_PLUGIN_ID]);
    if let Err(errors) = prepared.validate_plugin_references() {
        panic!("one enabled exporter must validate: {errors:?}");
    }
}

/// Every `ferrum_mesh_request*` series name a bundled mesh dashboard queries.
fn dashboard_mesh_request_series() -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    for (file, json) in MESH_DASHBOARDS {
        let mut rest = *json;
        while let Some(start) = rest.find("ferrum_mesh_request") {
            let tail = &rest[start..];
            let end = tail
                .find(|ch: char| !(ch.is_ascii_alphanumeric() || ch == '_'))
                .unwrap_or(tail.len());
            names.insert(tail[..end].to_string());
            rest = &tail[end..];
        }
        assert!(
            json.contains("ferrum_mesh_requests_total"),
            "{file} no longer reads ferrum_mesh_requests_total; update this test"
        );
    }
    names
}

#[tokio::test]
async fn injected_exporter_emits_every_dashboard_mesh_request_series() {
    let prepared = prepared_with_exporter();
    let exporter = reserved_exporter(&prepared).expect("reserved exporter");
    let plugin = create_plugin(&exporter.plugin_name, &exporter.config)
        .expect("exporter builds")
        .expect("exporter is a built-in");

    // The metadata `workload_metrics` stamps on an mTLS mesh request. 200 and
    // 403 cover the overview panels and the policy-deny `response_code="403"`
    // series.
    for status in [200u16, 403] {
        let summary = TransactionSummary {
            proxy_id: Some("orders-7635".to_string()),
            proxy_name: Some("orders-7635".to_string()),
            http_method: "GET".to_string(),
            response_status_code: status,
            latency_total_ms: 12.0,
            metadata: MetadataMap::from_iter([
                ("mesh.source.workload".to_string(), "frontend".to_string()),
                ("mesh.source.namespace".to_string(), "default".to_string()),
                (
                    "mesh.source.principal".to_string(),
                    "spiffe://cluster.local/ns/default/sa/frontend".to_string(),
                ),
                (
                    "mesh.destination.workload".to_string(),
                    "orders-7635".to_string(),
                ),
                (
                    "mesh.destination.namespace".to_string(),
                    "default".to_string(),
                ),
                (
                    "mesh.destination.service".to_string(),
                    "orders-7635".to_string(),
                ),
                ("mesh.request_protocol".to_string(), "http".to_string()),
                (
                    "mesh.connection_security_policy".to_string(),
                    "mutual_tls".to_string(),
                ),
            ]),
            ..TransactionSummary::default()
        };
        plugin.log(&summary).await;
    }

    let output = ferrum_edge::plugins::prometheus_metrics::global_registry().render_uncached();
    let series = dashboard_mesh_request_series();
    assert!(
        series.contains("ferrum_mesh_request_duration_ms_bucket"),
        "dashboards are expected to chart mesh latency, found {series:?}"
    );
    for name in &series {
        assert!(
            output.contains(&format!("{name}{{")),
            "bundled dashboard series {name} is not emitted by the injected exporter"
        );
    }
    assert!(output.contains("destination_workload=\"orders-7635\""));
    assert!(output.contains("connection_security_policy=\"mutual_tls\""));
    assert!(output.contains("response_code=\"403\""));
}
