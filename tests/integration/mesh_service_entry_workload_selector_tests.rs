//! Integration tests for Istio `ServiceEntry.workloadSelector` endpoint
//! selection across both Kubernetes translation (`core::finalize`) and
//! native/file/DB `MeshSlice::from_gateway_config` + EgressGateway / DNS proxy
//! materialization.

use std::collections::HashMap;

use ferrum_edge::config::types::GatewayConfig;
use ferrum_edge::config_sources::k8s::{
    K8sMetadata, K8sObject, K8sTranslationOptions, translate_k8s_objects,
};
use ferrum_edge::identity::spiffe::{SpiffeId, TrustDomain};
use ferrum_edge::modes::mesh::config::{
    AppProtocol, MeshConfig, Resolution, ServiceEntry, ServiceEntryLocation, ServicePort,
    ServiceTargetPort, Workload, WorkloadPort, WorkloadSelector,
};
use ferrum_edge::modes::mesh::dns_proxy::DnsResolutionTable;
use ferrum_edge::modes::mesh::slice::{MeshSlice, MeshSliceRequest};
use ferrum_edge::modes::mesh::{
    MeshTopology, prepare_gateway_config_from_mesh_slice, prepare_gateway_config_via_mesh_slice,
};
use serde_json::{Value, json};

use super::mesh_test_support::default_mesh_runtime;

fn k8s_obj(
    api_version: &str,
    kind: &str,
    namespace: &str,
    name: &str,
    labels: HashMap<String, String>,
    spec: Value,
    status: Value,
) -> K8sObject {
    K8sObject {
        api_version: api_version.to_string(),
        kind: kind.to_string(),
        metadata: K8sMetadata {
            name: name.to_string(),
            namespace: namespace.to_string(),
            uid: format!("{namespace}-{kind}-{name}-uid"),
            generation: Some(1),
            labels,
            annotations: HashMap::new(),
            creation_timestamp: None,
            deletion_timestamp: None,
        },
        spec,
        status,
    }
}

fn pod_obj(
    namespace: &str,
    name: &str,
    ip: &str,
    labels: &[(&str, &str)],
    ports: Value,
    ready: bool,
    phase: &str,
) -> K8sObject {
    k8s_obj(
        "v1",
        "Pod",
        namespace,
        name,
        labels
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
        json!({
            "containers": [{
                "name": "app",
                "ports": ports
            }]
        }),
        json!({
            "phase": phase,
            "podIP": ip,
            "conditions": [{"type": "Ready", "status": if ready { "True" } else { "False" }}]
        }),
    )
}

#[test]
fn k8s_service_entry_workload_selector_selects_unbacked_pods_and_workload_entries_with_isolation() {
    let se = k8s_obj(
        "networking.istio.io/v1",
        "ServiceEntry",
        "payments",
        "vm-pool",
        HashMap::new(),
        json!({
            "hosts": ["pool.payments.example.com"],
            "location": "MESH_EXTERNAL",
            "resolution": "STATIC",
            "ports": [
                {"number": 443, "name": "https", "protocol": "TLS"},
                {"number": 8080, "name": "http", "protocol": "HTTP"}
            ],
            "workloadSelector": {
                "labels": {"app": "legacy-vm"}
            }
        }),
        Value::Null,
    );

    // 1. Ready Pod in same namespace, NOT backed by any Kubernetes Service, overriding `https` port to 8443.
    let ready_pod = pod_obj(
        "payments",
        "vm-pod-ready",
        "10.20.0.10",
        &[("app", "legacy-vm"), ("version", "v1")],
        json!([{"name": "https", "containerPort": 8443}]),
        true,
        "Running",
    );

    // 2. Not-ready Pod in same namespace (must be excluded).
    let unready_pod = pod_obj(
        "payments",
        "vm-pod-notready",
        "10.20.0.11",
        &[("app", "legacy-vm")],
        json!([]),
        false,
        "Running",
    );

    // 3. Terminated (Succeeded) Pod in same namespace (must be excluded).
    let terminal_pod = pod_obj(
        "payments",
        "vm-pod-done",
        "10.20.0.12",
        &[("app", "legacy-vm")],
        json!([]),
        true,
        "Succeeded",
    );

    // 4. Ready Pod in OTHER namespace with matching labels (must be excluded).
    let other_ns_pod = pod_obj(
        "other-ns",
        "vm-pod-other",
        "10.20.0.13",
        &[("app", "legacy-vm")],
        json!([]),
        true,
        "Running",
    );

    // 5. Ready Pod in same namespace with loopback IP (must be refused by attachable_workload_address).
    let loopback_pod = pod_obj(
        "payments",
        "vm-pod-loopback",
        "127.0.0.1",
        &[("app", "legacy-vm")],
        json!([]),
        true,
        "Running",
    );

    // 6. Matching WorkloadEntry in same namespace with explicit port override & network.
    let matching_we = k8s_obj(
        "networking.istio.io/v1",
        "WorkloadEntry",
        "payments",
        "vm-host-1",
        HashMap::new(),
        json!({
            "address": "198.51.100.20",
            "labels": {"app": "legacy-vm", "version": "v2"},
            "network": "vm-net-1",
            "ports": {"https": 9443}
        }),
        Value::Null,
    );

    // 7. Drained WorkloadEntry (weight: 0) in same namespace (must be excluded).
    let drained_we = k8s_obj(
        "networking.istio.io/v1",
        "WorkloadEntry",
        "payments",
        "vm-host-drained",
        HashMap::new(),
        json!({
            "address": "198.51.100.21",
            "labels": {"app": "legacy-vm"},
            "weight": 0
        }),
        Value::Null,
    );

    // 8. Matching WorkloadEntry in OTHER namespace (must be excluded).
    let other_ns_we = k8s_obj(
        "networking.istio.io/v1",
        "WorkloadEntry",
        "other-ns",
        "vm-host-other",
        HashMap::new(),
        json!({
            "address": "198.51.100.22",
            "labels": {"app": "legacy-vm"}
        }),
        Value::Null,
    );

    let translation = translate_k8s_objects(
        &[
            se,
            ready_pod,
            unready_pod,
            terminal_pod,
            other_ns_pod,
            loopback_pod,
            matching_we,
            drained_we,
            other_ns_we,
        ],
        K8sTranslationOptions::new(
            "payments".to_string(),
            TrustDomain::new("cluster.local").unwrap(),
        )
        .with_source_namespaces(Vec::new())
        .with_pod_discovery_enabled(true),
    )
    .expect("translation succeeds");

    // Translated config must pass validate_mesh_fields() cleanly.
    let mesh_errors = translation.config.validate_mesh_fields();
    assert!(
        mesh_errors.is_empty(),
        "translated config must pass validate_mesh_fields: {mesh_errors:?}"
    );
    assert!(
        translation
            .warnings
            .iter()
            .any(|w| w.contains("workloadSelector skipped 1 pod address")),
        "loopback pod IP refusal must emit a warning: {:?}",
        translation.warnings
    );

    let mesh = translation.config.mesh.as_ref().expect("mesh present");
    assert_eq!(mesh.service_entries.len(), 1);
    let entry = &mesh.service_entries[0];
    assert!(entry.workload_selector.is_none());
    assert_eq!(entry.endpoints.len(), 2);

    // Sorted deterministically by address: 10.20.0.10 then 198.51.100.20.
    let pod_ep = &entry.endpoints[0];
    assert_eq!(pod_ep.address, "10.20.0.10");
    assert_eq!(pod_ep.ports.get("https"), Some(&8443));
    assert_eq!(pod_ep.ports.get("http"), Some(&8080));
    assert_eq!(pod_ep.labels.get("version").map(String::as_str), Some("v1"));
    assert_eq!(pod_ep.network, None);

    let we_ep = &entry.endpoints[1];
    assert_eq!(we_ep.address, "198.51.100.20");
    assert_eq!(we_ep.ports.get("https"), Some(&9443));
    assert_eq!(we_ep.ports.get("http"), Some(&8080));
    assert_eq!(we_ep.labels.get("version").map(String::as_str), Some("v2"));
    assert_eq!(we_ep.network.as_deref(), Some("vm-net-1"));

    // Materialize on an EgressGateway slice and verify both upstream targets + ports + labels!
    let mut egress_rt = default_mesh_runtime();
    egress_rt.topology = MeshTopology::EgressGateway;
    egress_rt.namespace = "payments".to_string();
    let prepared = prepare_gateway_config_via_mesh_slice(translation.config, &egress_rt)
        .expect("egress materialization succeeds");

    let https_upstream = prepared
        .upstreams
        .iter()
        .find(|u| u.name.as_deref() == Some("pool.payments.example.com") && u.id.ends_with("-443"))
        .expect("https egress upstream materialized");
    let mut targets: Vec<(String, u16, Option<String>)> = https_upstream
        .targets
        .iter()
        .map(|t| (t.host.clone(), t.port, t.tags.get("version").cloned()))
        .collect();
    targets.sort();
    assert_eq!(
        targets,
        vec![
            ("10.20.0.10".to_string(), 8443, Some("v1".to_string())),
            ("198.51.100.20".to_string(), 9443, Some("v2".to_string())),
        ]
    );
}

#[test]
fn native_mesh_slice_resolves_service_entry_workload_selector_across_exported_namespaces_and_dns() {
    let td = TrustDomain::new("cluster.local").unwrap();
    let se = ServiceEntry {
        name: "internal-vms".to_string(),
        namespace: "backend".to_string(),
        hosts: vec!["vms.internal".to_string()],
        endpoints: Vec::new(),
        resolution: Resolution::Static,
        location: ServiceEntryLocation::MeshInternal,
        ports: vec![
            ServicePort {
                port: 80,
                protocol: AppProtocol::Http,
                name: Some("http".to_string()),
                target_port: Some(ServiceTargetPort::Name("app-http".to_string())),
            },
            ServicePort {
                port: 9090,
                protocol: AppProtocol::Http,
                name: Some("metrics".to_string()),
                target_port: None,
            },
        ],
        export_to: vec!["*".to_string()],
        workload_selector: Some(WorkloadSelector {
            labels: HashMap::from([("role".to_string(), "worker".to_string())]),
            namespace: None,
        }),
    };

    let matching_vm = Workload {
        spiffe_id: SpiffeId::from_parts(&td, "ns/backend/sa/worker").unwrap(),
        selector: WorkloadSelector {
            labels: HashMap::from([
                ("role".to_string(), "worker".to_string()),
                ("tier".to_string(), "gold".to_string()),
            ]),
            namespace: Some("backend".to_string()),
        },
        service_name: "vm-1".to_string(),
        service_namespace: None,
        addresses: vec!["10.99.0.5".to_string()],
        ports: vec![WorkloadPort {
            port: 18080,
            protocol: AppProtocol::Http,
            name: Some("app-http".to_string()),
        }],
        trust_domain: td.clone(),
        namespace: "backend".to_string(),
        network: Some("net-eu".to_string()),
        cluster: None,
        weight: Some(10),
        locality: None,
        service_account: Some("worker".to_string()),
        pod_uid: None,
        node_waypoint: None,
        remote_provenance: false,
        mesh_transport: None,
    };

    // Matching labels in a DIFFERENT namespace must never be selected.
    let other_ns_vm = Workload {
        spiffe_id: SpiffeId::from_parts(&td, "ns/frontend/sa/worker").unwrap(),
        namespace: "frontend".to_string(),
        addresses: vec!["10.99.0.6".to_string()],
        ..matching_vm.clone()
    };

    let cfg = GatewayConfig {
        mesh: Some(Box::new(MeshConfig {
            workloads: vec![matching_vm, other_ns_vm],
            service_entries: vec![se],
            ..MeshConfig::default()
        })),
        ..GatewayConfig::default()
    };

    assert!(
        cfg.validate_mesh_fields().is_empty(),
        "valid native ServiceEntry.workload_selector must pass validate_mesh_fields"
    );

    // Subscriber in `frontend` sees the exported `backend` ServiceEntry with
    // `backend`'s matching workload resolved into `endpoints[]`.
    let req = MeshSliceRequest {
        node_id: "frontend-sidecar".to_string(),
        namespace: "frontend".to_string(),
        ..MeshSliceRequest::default()
    };
    let slice = MeshSlice::from_gateway_config(&cfg, req);
    assert_eq!(slice.service_entries.len(), 1);
    let projected = &slice.service_entries[0];
    assert!(projected.workload_selector.is_none());
    assert_eq!(projected.endpoints.len(), 1);
    assert_eq!(projected.endpoints[0].address, "10.99.0.5");
    assert_eq!(projected.endpoints[0].ports.get("http"), Some(&18080));
    assert_eq!(projected.endpoints[0].ports.get("metrics"), Some(&9090));
    assert_eq!(projected.endpoints[0].network.as_deref(), Some("net-eu"));

    // DP materialization from the projected slice must succeed cleanly (passes DP validate_mesh_fields).
    let mut sidecar_rt = default_mesh_runtime();
    sidecar_rt.topology = MeshTopology::Sidecar;
    sidecar_rt.namespace = "frontend".to_string();
    prepare_gateway_config_from_mesh_slice(&slice, &sidecar_rt)
        .expect("DP materialization from resolved slice succeeds");

    // Mesh DNS proxy indexes the ServiceEntry host with the selected workload IP.
    let dns = DnsResolutionTable::from_mesh_slice_with_cluster_domain_and_response_cache(
        &slice,
        "cluster.local",
        128,
        8,
    );
    assert_eq!(dns.exact_count(), 1);
    assert_eq!(dns.wildcard_count(), 0);
}
