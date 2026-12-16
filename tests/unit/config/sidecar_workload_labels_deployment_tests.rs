//! Issue #7636: a sidecar's `FERRUM_MESH_WORKLOAD_LABELS` must carry the Pod's
//! complete label set. A Kubernetes Deployment adds the controller-generated
//! `pod-template-hash`, so a literal `app=…,version=…` value matches no local
//! workload and every inbound route for the local Service is skipped (404).
//! The identity rule is unchanged; the miss is now reported by label key.

use std::collections::{BTreeMap, HashMap};

use ferrum_edge::_test_support::local_workload_label_gaps_for_test;
use ferrum_edge::config::types::GatewayConfig;
use ferrum_edge::config::{EnvConfig, OperatingMode};
use ferrum_edge::identity::spiffe::{SpiffeId, TrustDomain};
use ferrum_edge::modes::mesh::config::{
    AppProtocol, MeshConfig, MeshService, MeshSidecar, MeshSidecarEgress, ServicePort, Workload,
    WorkloadPort, WorkloadRef, WorkloadSelector,
};
use ferrum_edge::modes::mesh::slice::{MeshSlice, MeshSliceRequest};
use ferrum_edge::modes::mesh::{
    MeshRuntimeConfig, MeshTopology, prepare_gateway_config_from_mesh_slice,
};

const SPIFFE: &str = "spiffe://cluster.local/ns/gateway-conformance-infra/sa/readout-api";
const NAMESPACE: &str = "gateway-conformance-infra";

/// The Pod a Deployment creates from a template declaring only `app` and
/// `version`: the controller adds `pod-template-hash`.
fn deployment_pod(hash: &str) -> Workload {
    Workload {
        spiffe_id: SpiffeId::new(SPIFFE).expect("spiffe"),
        selector: WorkloadSelector {
            labels: HashMap::from([
                ("app".to_string(), "readout-api".to_string()),
                ("version".to_string(), "v1".to_string()),
                ("pod-template-hash".to_string(), hash.to_string()),
            ]),
            namespace: Some(NAMESPACE.to_string()),
        },
        service_name: "readout-api".to_string(),
        service_namespace: None,
        addresses: vec!["10.244.0.17".to_string()],
        ports: vec![WorkloadPort {
            port: 8183,
            protocol: AppProtocol::Http,
            name: Some("http".to_string()),
        }],
        trust_domain: TrustDomain::new("cluster.local").expect("trust domain"),
        namespace: NAMESPACE.to_string(),
        network: None,
        cluster: None,
        weight: None,
        locality: None,
        service_account: Some("readout-api".to_string()),
        pod_uid: Some("6ba7b810-9dad-11d1-80b4-00c04fd430c8".to_string()),
        node_waypoint: None,
        remote_provenance: false,
        mesh_transport: None,
    }
}

fn readout_service() -> MeshService {
    MeshService {
        name: "readout-api".to_string(),
        namespace: NAMESPACE.to_string(),
        ports: vec![ServicePort {
            port: 8183,
            protocol: AppProtocol::Http,
            name: Some("http".to_string()),
            target_port: None,
        }],
        workloads: vec![WorkloadRef {
            spiffe_id: SpiffeId::new(SPIFFE).expect("spiffe"),
        }],
        protocol_overrides: HashMap::new(),
        cluster_ips: Vec::new(),
        uid: None,
        allow_path_parameters: false,
    }
}

fn labels(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(key, value)| (key.to_string(), value.to_string()))
        .collect()
}

/// A namespace-wide Sidecar, so the slice resolves the local-inbound view
/// through `resolve_local_workloads` (the same resolver the data plane's
/// inbound-route materializer uses).
fn namespace_sidecar() -> MeshSidecar {
    MeshSidecar {
        name: "default".to_string(),
        namespace: NAMESPACE.to_string(),
        workload_selector: None,
        egress_inherits_defaults: false,
        egress: vec![MeshSidecarEgress {
            hosts: vec!["./*".to_string()],
            port: None,
        }],
        ingress_declared: false,
        ingress: Vec::new(),
        outbound_traffic_policy: None,
    }
}

fn slice_with_labels(pod: Workload, sidecar_labels: BTreeMap<String, String>) -> MeshSlice {
    let config = GatewayConfig {
        mesh: Some(Box::new(MeshConfig {
            sidecars: vec![namespace_sidecar()],
            workloads: vec![pod],
            services: vec![readout_service()],
            ..MeshConfig::default()
        })),
        ..GatewayConfig::default()
    };
    MeshSlice::from_gateway_config(&config, slice_request(sidecar_labels))
}

fn slice_request(sidecar_labels: BTreeMap<String, String>) -> MeshSliceRequest {
    MeshSliceRequest {
        node_id: "readout-api-sidecar".to_string(),
        namespace: NAMESPACE.to_string(),
        workload_spiffe_id: Some(SPIFFE.to_string()),
        waypoint_name: None,
        labels: sidecar_labels,
        cluster_domain: "cluster.local".to_string(),
        enforce_sidecar_egress: true,
        sidecar_egress_dry_run: false,
        enforce_sidecar_identity_narrowing: false,
        ambient_udp_source_scoping: false,
        node_waypoint_capture_scoping: false,
        sidecar_http_routes: false,
        service_waypoint_http_routes: false,
        service_waypoint_l7_termination: false,
        egress_admitted_workload_import: false,
    }
}

fn inbound_services(slice: &MeshSlice) -> Vec<String> {
    slice
        .local_inbound_services
        .iter()
        .map(|service| service.name.clone())
        .collect()
}

#[test]
fn template_only_labels_miss_the_deployment_pod_and_name_the_generated_key() {
    let pod = deployment_pod("7d4b9c5f6d");
    let template_only = labels(&[("app", "readout-api"), ("version", "v1")]);

    // The documented literal value resolves no local workload: this is the
    // inbound 404 from the issue.
    let slice = slice_with_labels(pod.clone(), template_only.clone());
    assert!(
        inbound_services(&slice).is_empty(),
        "template-only labels must not anchor the local Service (identity rule unchanged)"
    );

    // The miss is reported by the generated key, never by value.
    let (gaps, resolved) =
        local_workload_label_gaps_for_test(std::slice::from_ref(&pod), SPIFFE, &template_only);
    assert_eq!(resolved, 0);
    assert_eq!(
        gaps.into_iter().collect::<Vec<_>>(),
        vec!["pod-template-hash".to_string()]
    );
}

#[test]
fn complete_pod_labels_resolve_the_local_service_across_a_rollout() {
    for hash in ["7d4b9c5f6d", "5c8f7b6a9e"] {
        let pod = deployment_pod(hash);
        let complete = labels(&[
            ("app", "readout-api"),
            ("version", "v1"),
            ("pod-template-hash", hash),
        ]);
        let slice = slice_with_labels(pod.clone(), complete.clone());
        assert_eq!(inbound_services(&slice), vec!["readout-api".to_string()]);
        let (gaps, resolved) =
            local_workload_label_gaps_for_test(std::slice::from_ref(&pod), SPIFFE, &complete);
        assert!(gaps.is_empty(), "a matching label set reports no gap");
        assert_eq!(resolved, 1);
    }

    // Mid-rollout, the new Pod's sidecar names a hash discovery has only seen
    // on the old ReplicaSet so far. Nothing resolves yet, but the configured
    // set is complete, so the misconfiguration diagnostic stays quiet.
    let old_replica = deployment_pod("5c8f7b6a9e");
    let new_pod_labels = labels(&[
        ("app", "readout-api"),
        ("version", "v1"),
        ("pod-template-hash", "7d4b9c5f6d"),
    ]);
    let (gaps, resolved) = local_workload_label_gaps_for_test(
        std::slice::from_ref(&old_replica),
        SPIFFE,
        &new_pod_labels,
    );
    assert_eq!(resolved, 0);
    assert!(
        gaps.is_empty(),
        "a differing value is a rollout transient, not a missing key"
    );
}

#[test]
fn unset_labels_keep_the_inferred_single_workload_identity() {
    let pod = deployment_pod("7d4b9c5f6d");
    let slice = slice_with_labels(pod.clone(), BTreeMap::new());
    assert_eq!(inbound_services(&slice), vec!["readout-api".to_string()]);
    let (gaps, resolved) =
        local_workload_label_gaps_for_test(std::slice::from_ref(&pod), SPIFFE, &BTreeMap::new());
    assert!(gaps.is_empty(), "no configured labels, nothing to report");
    assert_eq!(resolved, 1);
}

#[test]
fn other_identities_never_contribute_label_gaps() {
    let mut other = deployment_pod("7d4b9c5f6d");
    other.spiffe_id = SpiffeId::new("spiffe://cluster.local/ns/gateway-conformance-infra/sa/other")
        .expect("spiffe");
    let (gaps, _) = local_workload_label_gaps_for_test(
        std::slice::from_ref(&other),
        SPIFFE,
        &labels(&[("app", "readout-api")]),
    );
    assert!(
        gaps.is_empty(),
        "only this sidecar's own identity is diagnosed"
    );
}

// ---- Emitted diagnostic (captured logs) ----

const DIAGNOSTIC: &str = "No local workload matches FERRUM_MESH_WORKLOAD_LABELS";

#[derive(Clone, Default)]
struct CapturedLabelLogs {
    buffer: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
}

struct CapturedLabelLogsWriter {
    buffer: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
}

impl std::io::Write for CapturedLabelLogsWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.buffer
            .lock()
            .expect("log buffer")
            .extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for CapturedLabelLogs {
    type Writer = CapturedLabelLogsWriter;

    fn make_writer(&'a self) -> Self::Writer {
        CapturedLabelLogsWriter {
            buffer: std::sync::Arc::clone(&self.buffer),
        }
    }
}

impl CapturedLabelLogs {
    fn text(&self) -> String {
        String::from_utf8(self.buffer.lock().expect("log buffer").clone()).expect("utf-8 logs")
    }
}

/// `warn_sampled!` emits every event at DEBUG before sampling the WARN copy, so
/// a DEBUG capture sees each emission regardless of what other tests sampled.
fn slice_logs(workloads: Vec<Workload>, sidecar_labels: BTreeMap<String, String>) -> String {
    let logs = CapturedLabelLogs::default();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_max_level(tracing::Level::DEBUG)
        .with_target(false)
        .without_time()
        .with_writer(logs.clone())
        .finish();
    crate::diagnostic_test_interest::ensure_interest_floor();
    let guard = tracing::subscriber::set_default(subscriber);
    let config = GatewayConfig {
        mesh: Some(Box::new(MeshConfig {
            sidecars: vec![namespace_sidecar()],
            workloads,
            services: vec![readout_service()],
            ..MeshConfig::default()
        })),
        ..GatewayConfig::default()
    };
    let _slice = MeshSlice::from_gateway_config(&config, slice_request(sidecar_labels));
    drop(guard);
    logs.text()
}

#[test]
fn template_only_labels_emit_the_diagnostic_naming_only_the_omitted_key() {
    let logs = slice_logs(
        vec![deployment_pod("7d4b9c5f6d")],
        labels(&[("app", "readout-api"), ("version", "v1")]),
    );
    let line = logs
        .lines()
        .find(|line| line.contains(DIAGNOSTIC))
        .unwrap_or_else(|| panic!("the omitted label key must be reported, got {logs:?}"));
    assert!(line.contains("pod-template-hash"), "{line}");
    assert!(
        !line.contains("7d4b9c5f6d"),
        "label values are never logged: {line}"
    );
}

#[test]
fn complete_labels_emit_no_diagnostic() {
    let logs = slice_logs(
        vec![deployment_pod("7d4b9c5f6d")],
        labels(&[
            ("app", "readout-api"),
            ("version", "v1"),
            ("pod-template-hash", "7d4b9c5f6d"),
        ]),
    );
    assert!(!logs.contains(DIAGNOSTIC), "{logs}");
}

/// With the variable unset, a rolling Deployment's old and new replicas share
/// the SPIFFE id with different hashes; the inferred label intersection lacks
/// `pod-template-hash`. That is the shared-SPIFFE ambiguity guard, not operator
/// misconfiguration, so the diagnostic must not blame the variable.
#[test]
fn unset_labels_during_a_rollout_emit_no_diagnostic() {
    let mut new_replica = deployment_pod("5c8f7b6a9e");
    new_replica.addresses = vec!["10.244.0.18".to_string()];
    new_replica.pod_uid = Some("16b2c3d4-9dad-11d1-80b4-00c04fd430c8".to_string());
    let logs = slice_logs(
        vec![deployment_pod("7d4b9c5f6d"), new_replica],
        BTreeMap::new(),
    );
    assert!(!logs.contains(DIAGNOSTIC), "{logs}");
}

/// The sidecar reports the gap itself, also when its Sidecar declares
/// `ingress[]`: that branch returns before the default service-port routes and
/// only logs that no listener resolved, which does not name the omitted key.
#[test]
fn sidecar_materializer_names_the_omitted_key_when_ingress_is_declared() {
    let template_only = labels(&[("app", "readout-api"), ("version", "v1")]);
    let mut slice = slice_with_labels(deployment_pod("7d4b9c5f6d"), template_only);
    slice.sidecar_ingress_declared = true;
    let _env = crate::unit::env_lock::EnvGuard::new(&[]);
    let mut runtime = MeshRuntimeConfig::from_env_config(&EnvConfig {
        mode: OperatingMode::Mesh,
        dp_cp_grpc_urls: vec!["http://127.0.0.1:1".to_string()],
        ..EnvConfig::default()
    })
    .expect("mesh runtime");
    runtime.topology = MeshTopology::Sidecar;
    runtime.namespace = NAMESPACE.to_string();
    runtime.workload_spiffe_id = Some(SPIFFE.to_string());

    let logs = CapturedLabelLogs::default();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_max_level(tracing::Level::DEBUG)
        .with_target(false)
        .without_time()
        .with_writer(logs.clone())
        .finish();
    crate::diagnostic_test_interest::ensure_interest_floor();
    let guard = tracing::subscriber::set_default(subscriber);
    let _prepared = prepare_gateway_config_from_mesh_slice(&slice, &runtime);
    drop(guard);

    let logs = logs.text();
    let line = logs
        .lines()
        .find(|line| line.contains(DIAGNOSTIC))
        .unwrap_or_else(|| panic!("the sidecar must report the omitted key, got {logs:?}"));
    assert!(line.contains("pod-template-hash"), "{line}");
}
