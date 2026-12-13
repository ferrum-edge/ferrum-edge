//! Integration tests for Istio `ServiceEntry.workloadSelector` endpoint
//! selection across both Kubernetes translation (`core::finalize`) and
//! native/file/DB `MeshSlice::from_gateway_config` + EgressGateway / DNS proxy
//! materialization.

use std::collections::HashMap;

use ferrum_edge::_test_support::cp_filter_config_to_mesh_request_for_test;
use ferrum_edge::config::types::{GatewayConfig, LoadBalancerAlgorithm};
use ferrum_edge::config_sources::k8s::{
    K8sMetadata, K8sObject, K8sTranslationOptions, translate_k8s_objects,
};
use ferrum_edge::identity::spiffe::{SpiffeId, TrustDomain};
use ferrum_edge::modes::mesh::config::{
    AppProtocol, MeshConfig, MeshEndpoint, Resolution, ServiceEntry, ServiceEntryLocation,
    ServicePort, ServiceTargetPort, Workload, WorkloadPort, WorkloadSelector,
};
use ferrum_edge::modes::mesh::dns_proxy::DnsResolutionTable;
use ferrum_edge::modes::mesh::slice::{MeshSlice, MeshSliceRequest};
use ferrum_edge::modes::mesh::{
    MeshTopology, prepare_gateway_config_from_mesh_slice, prepare_gateway_config_via_mesh_slice,
};
use ferrum_edge::xds::carrier::MeshSliceCarrier;
use ferrum_edge::xds::translate_mesh_slice_to_snapshot;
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

#[test]
fn cp_filter_preserves_cross_namespace_service_entry_selector_endpoints_and_handles_withdrawal() {
    let td = TrustDomain::new("cluster.local").unwrap();
    let se = ServiceEntry {
        name: "exported-pool".to_string(),
        namespace: "backend".to_string(),
        hosts: vec!["pool.backend.example.com".to_string()],
        endpoints: Vec::new(),
        resolution: Resolution::Static,
        location: ServiceEntryLocation::MeshExternal,
        ports: vec![ServicePort {
            port: 443,
            protocol: AppProtocol::Tls,
            name: Some("https".to_string()),
            target_port: Some(ServiceTargetPort::Number(8443)),
        }],
        export_to: vec!["*".to_string()],
        workload_selector: Some(WorkloadSelector {
            labels: HashMap::from([("app".to_string(), "db-vm".to_string())]),
            namespace: None,
        }),
    };
    let backend_vm = Workload {
        spiffe_id: SpiffeId::from_parts(&td, "ns/backend/sa/db").unwrap(),
        selector: WorkloadSelector {
            labels: HashMap::from([
                ("app".to_string(), "db-vm".to_string()),
                ("tier".to_string(), "primary".to_string()),
            ]),
            namespace: Some("backend".to_string()),
        },
        service_name: "db-vm-1".to_string(),
        service_namespace: None,
        addresses: vec!["198.51.100.55".to_string()],
        ports: vec![WorkloadPort {
            port: 9443,
            protocol: AppProtocol::Tcp,
            name: Some("https".to_string()),
        }],
        trust_domain: td.clone(),
        namespace: "backend".to_string(),
        network: Some("vm-net".to_string()),
        cluster: None,
        weight: Some(75),
        locality: Some("us-east-1/us-east-1a/rack1".to_string()),
        service_account: Some("db".to_string()),
        pod_uid: None,
        node_waypoint: None,
        remote_provenance: false,
        mesh_transport: None,
    };

    let cfg = GatewayConfig {
        mesh: Some(Box::new(MeshConfig {
            workloads: vec![backend_vm],
            service_entries: vec![se.clone()],
            ..MeshConfig::default()
        })),
        ..GatewayConfig::default()
    };

    // Subscriber in `frontend` (a foreign namespace relative to `backend`):
    // CP distribution filters out foreign `mesh.workloads` before projecting the
    // slice, so `CpGrpcServer::filter_config_to_mesh_request_for_scope_and_bearer`
    // must resolve `workload_selector` BEFORE trimming `mesh.workloads`.
    let req = MeshSliceRequest {
        node_id: "frontend-egress".to_string(),
        namespace: "frontend".to_string(),
        ..MeshSliceRequest::default()
    };
    let filtered = cp_filter_config_to_mesh_request_for_test(&cfg, &req);
    assert!(
        filtered
            .mesh
            .as_ref()
            .expect("mesh present")
            .workloads
            .is_empty(),
        "foreign workloads must still be trimmed from the subscriber's config"
    );

    let slice = MeshSlice::from_gateway_config(&filtered, req.clone());
    assert_eq!(slice.service_entries.len(), 1);
    let projected = &slice.service_entries[0];
    assert!(projected.workload_selector.is_none());
    assert_eq!(projected.endpoints.len(), 1);
    assert_eq!(projected.endpoints[0].address, "198.51.100.55");
    assert_eq!(projected.endpoints[0].ports.get("https"), Some(&9443));
    assert_eq!(projected.endpoints[0].weight, Some(75));
    assert_eq!(
        projected.endpoints[0].locality.as_deref(),
        Some("us-east-1/us-east-1a/rack1")
    );

    let snap_with_ep = translate_mesh_slice_to_snapshot(&slice);

    // Withdraw the workload and verify the endpoint disappears cleanly and
    // changes the xDS snapshot version.
    let withdrawn_cfg = GatewayConfig {
        mesh: Some(Box::new(MeshConfig {
            workloads: Vec::new(),
            service_entries: vec![se],
            ..MeshConfig::default()
        })),
        ..GatewayConfig::default()
    };
    let withdrawn_filtered = cp_filter_config_to_mesh_request_for_test(&withdrawn_cfg, &req);
    let withdrawn_slice = MeshSlice::from_gateway_config(&withdrawn_filtered, req);
    assert_eq!(withdrawn_slice.service_entries.len(), 1);
    assert!(withdrawn_slice.service_entries[0].endpoints.is_empty());

    let snap_without_ep = translate_mesh_slice_to_snapshot(&withdrawn_slice);
    assert_ne!(
        snap_with_ep.version, snap_without_ep.version,
        "withdrawing a selected workload must advance the xDS snapshot version"
    );
}

#[test]
fn egress_materialization_honors_per_endpoint_port_override_weight_and_locality_across_http_tcp_and_udp()
 {
    let td = TrustDomain::new("cluster.local").unwrap();
    let se = ServiceEntry {
        name: "heterogeneous-vms".to_string(),
        namespace: "payments".to_string(),
        hosts: vec!["hetero.external.example".to_string()],
        endpoints: Vec::new(),
        resolution: Resolution::Static,
        location: ServiceEntryLocation::MeshExternal,
        ports: vec![
            ServicePort {
                port: 80,
                protocol: AppProtocol::Http,
                name: Some("http".to_string()),
                target_port: Some(ServiceTargetPort::Number(8080)),
            },
            ServicePort {
                port: 9000,
                protocol: AppProtocol::Tcp,
                name: Some("stream".to_string()),
                target_port: Some(ServiceTargetPort::Number(9080)),
            },
            ServicePort {
                port: 514,
                protocol: AppProtocol::Udp,
                name: Some("syslog".to_string()),
                target_port: Some(ServiceTargetPort::Number(1514)),
            },
        ],
        export_to: vec!["*".to_string()],
        workload_selector: Some(WorkloadSelector {
            labels: HashMap::from([("app".to_string(), "multi".to_string())]),
            namespace: None,
        }),
    };

    // Workload 1 overrides all three named ports (beating numeric targetPort),
    // carries weight 90 and explicit locality.
    let w1 = Workload {
        spiffe_id: SpiffeId::from_parts(&td, "ns/payments/sa/multi-1").unwrap(),
        selector: WorkloadSelector {
            labels: HashMap::from([("app".to_string(), "multi".to_string())]),
            namespace: Some("payments".to_string()),
        },
        service_name: "multi-1".to_string(),
        service_namespace: None,
        addresses: vec!["198.51.100.10".to_string()],
        ports: vec![
            WorkloadPort {
                port: 8081,
                protocol: AppProtocol::Http,
                name: Some("http".to_string()),
            },
            WorkloadPort {
                port: 9081,
                protocol: AppProtocol::Tcp,
                name: Some("stream".to_string()),
            },
            WorkloadPort {
                port: 5141,
                protocol: AppProtocol::Udp,
                name: Some("syslog".to_string()),
            },
        ],
        trust_domain: td.clone(),
        namespace: "payments".to_string(),
        network: Some("net-a".to_string()),
        cluster: None,
        weight: Some(90),
        locality: Some("us-west-2/us-west-2a/az1".to_string()),
        service_account: Some("multi-1".to_string()),
        pod_uid: None,
        node_waypoint: None,
        remote_provenance: false,
        mesh_transport: None,
    };

    // Workload 2 overrides HTTP and UDP ports, falls back to numeric targetPort
    // 9080 on TCP stream, and carries weight 10 + different locality.
    let w2 = Workload {
        spiffe_id: SpiffeId::from_parts(&td, "ns/payments/sa/multi-2").unwrap(),
        selector: WorkloadSelector {
            labels: HashMap::from([("app".to_string(), "multi".to_string())]),
            namespace: Some("payments".to_string()),
        },
        service_name: "multi-2".to_string(),
        service_namespace: None,
        addresses: vec!["198.51.100.11".to_string()],
        ports: vec![
            WorkloadPort {
                port: 8082,
                protocol: AppProtocol::Http,
                name: Some("http".to_string()),
            },
            WorkloadPort {
                port: 5142,
                protocol: AppProtocol::Udp,
                name: Some("syslog".to_string()),
            },
        ],
        trust_domain: td,
        namespace: "payments".to_string(),
        network: Some("net-b".to_string()),
        cluster: None,
        weight: Some(10),
        locality: Some("us-west-2/us-west-2b".to_string()),
        service_account: Some("multi-2".to_string()),
        pod_uid: None,
        node_waypoint: None,
        remote_provenance: false,
        mesh_transport: None,
    };

    let cfg = GatewayConfig {
        mesh: Some(Box::new(MeshConfig {
            workloads: vec![w1, w2],
            service_entries: vec![se],
            ..MeshConfig::default()
        })),
        ..GatewayConfig::default()
    };

    let mut egress_rt = default_mesh_runtime();
    egress_rt.topology = MeshTopology::EgressGateway;
    egress_rt.namespace = "payments".to_string();
    egress_rt.egress_stream_enabled = true;
    egress_rt.egress_stream_allow_plaintext = true;

    let prepared = prepare_gateway_config_via_mesh_slice(cfg, &egress_rt)
        .expect("egress materialization succeeds");

    // 1. HTTP egress upstream: per-endpoint ports (8081, 8082) beat numeric targetPort 8080;
    //    unequal weights (90, 10) select WeightedRoundRobin; locality tags propagate.
    let http_up = prepared
        .upstreams
        .iter()
        .find(|u| u.name.as_deref() == Some("hetero.external.example") && u.id.ends_with("-80"))
        .expect("http egress upstream present");
    assert_eq!(http_up.algorithm, LoadBalancerAlgorithm::WeightedRoundRobin);
    let mut http_targets: Vec<_> = http_up
        .targets
        .iter()
        .map(|t| {
            (
                t.host.clone(),
                t.port,
                t.weight,
                t.tags.get("topology.kubernetes.io/region").cloned(),
                t.tags.get("topology.kubernetes.io/zone").cloned(),
            )
        })
        .collect();
    http_targets.sort();
    assert_eq!(
        http_targets,
        vec![
            (
                "198.51.100.10".to_string(),
                8081,
                90,
                Some("us-west-2".to_string()),
                Some("us-west-2a".to_string()),
            ),
            (
                "198.51.100.11".to_string(),
                8082,
                10,
                Some("us-west-2".to_string()),
                Some("us-west-2b".to_string()),
            ),
        ]
    );

    // 2. TCP stream egress upstream: w1 overrides to 9081 (beating numeric targetPort 9080),
    //    w2 falls back to numeric targetPort 9080; weights 90/10 select WeightedRoundRobin.
    let tcp_up = prepared
        .upstreams
        .iter()
        .find(|u| u.name.as_deref() == Some("hetero.external.example") && u.id.ends_with("-9000"))
        .expect("tcp stream egress upstream present");
    assert_eq!(tcp_up.algorithm, LoadBalancerAlgorithm::WeightedRoundRobin);
    let mut tcp_targets: Vec<(String, u16, u32)> = tcp_up
        .targets
        .iter()
        .map(|t| (t.host.clone(), t.port, t.weight))
        .collect();
    tcp_targets.sort();
    assert_eq!(
        tcp_targets,
        vec![
            ("198.51.100.10".to_string(), 9081, 90),
            ("198.51.100.11".to_string(), 9080, 10),
        ]
    );

    // 3. UDP egress destination: dial endpoints honor per-endpoint overrides 5141/5142
    //    beating numeric targetPort 1514.
    let udp_dest = prepared
        .mesh
        .as_ref()
        .expect("mesh present")
        .egress_udp_destinations
        .iter()
        .find(|d| d.host == "hetero.external.example" && d.port == 514)
        .expect("udp egress destination present");
    let mut udp_dial: Vec<(String, u16)> = udp_dest
        .dial_endpoints
        .iter()
        .map(|ep| (ep.host.clone(), ep.port))
        .collect();
    udp_dial.sort();
    assert_eq!(
        udp_dial,
        vec![
            ("198.51.100.10".to_string(), 5141),
            ("198.51.100.11".to_string(), 5142),
        ]
    );
}

#[test]
fn k8s_static_workload_selector_skips_hostname_workload_entries_with_and_without_pod_discovery() {
    let se = k8s_obj(
        "networking.istio.io/v1",
        "ServiceEntry",
        "default",
        "vm-static",
        HashMap::new(),
        json!({
            "hosts": ["vm.static.example"],
            "location": "MESH_EXTERNAL",
            "resolution": "STATIC",
            "ports": [{"number": 443, "name": "https", "protocol": "TLS"}],
            "workloadSelector": {"labels": {"app": "vm"}}
        }),
        Value::Null,
    );
    let ip_we = k8s_obj(
        "networking.istio.io/v1",
        "WorkloadEntry",
        "default",
        "vm-ip",
        HashMap::new(),
        json!({
            "address": "198.51.100.40",
            "labels": {"app": "vm"},
            "weight": 40,
            "locality": "eu-west-1/eu-west-1a"
        }),
        Value::Null,
    );
    let hostname_we = k8s_obj(
        "networking.istio.io/v1",
        "WorkloadEntry",
        "default",
        "vm-hostname",
        HashMap::new(),
        json!({
            "address": "vm-hostname.internal.example",
            "labels": {"app": "vm"}
        }),
        Value::Null,
    );

    for pod_discovery_enabled in [false, true] {
        let translation = translate_k8s_objects(
            &[se.clone(), ip_we.clone(), hostname_we.clone()],
            K8sTranslationOptions::new(
                "default".to_string(),
                TrustDomain::new("cluster.local").unwrap(),
            )
            .with_pod_discovery_enabled(pod_discovery_enabled),
        )
        .expect("translation succeeds");

        let entry = &translation
            .config
            .mesh
            .as_ref()
            .expect("mesh present")
            .service_entries[0];
        assert_eq!(
            entry.endpoints.len(),
            1,
            "pod_discovery_enabled={pod_discovery_enabled}: hostname-only WorkloadEntry must be skipped under STATIC"
        );
        assert_eq!(entry.endpoints[0].address, "198.51.100.40");
        assert_eq!(entry.endpoints[0].weight, Some(40));
        assert_eq!(
            entry.endpoints[0].locality.as_deref(),
            Some("eu-west-1/eu-west-1a")
        );
        assert!(
            translation
                .warnings
                .iter()
                .any(|w| w.contains("non-IP") && w.contains("STATIC")),
            "pod_discovery_enabled={pod_discovery_enabled}: expected non-IP warning, got {:?}",
            translation.warnings
        );
    }
}

#[test]
fn k8s_pod_selector_matches_transport_protocol_and_restartable_sidecar_init_containers() {
    let se = k8s_obj(
        "networking.istio.io/v1",
        "ServiceEntry",
        "default",
        "pod-ports",
        HashMap::new(),
        json!({
            "hosts": ["ports.internal.example"],
            "location": "MESH_EXTERNAL",
            "resolution": "STATIC",
            "ports": [
                {"number": 53, "name": "dns", "protocol": "UDP"},
                {"number": 5353, "name": "dns-tcp", "protocol": "TCP", "targetPort": 5300},
                {"number": 8080, "name": "sidecar-http", "protocol": "HTTP"}
            ],
            "workloadSelector": {"labels": {"app": "sidecar-pod"}}
        }),
        Value::Null,
    );

    let node = k8s_obj(
        "v1",
        "Node",
        "",
        "node-eu-1",
        HashMap::from([
            (
                "topology.kubernetes.io/region".to_string(),
                "eu-central-1".to_string(),
            ),
            (
                "topology.kubernetes.io/zone".to_string(),
                "eu-central-1b".to_string(),
            ),
        ]),
        json!({}),
        Value::Null,
    );

    let pod = k8s_obj(
        "v1",
        "Pod",
        "default",
        "mixed-proto-pod",
        HashMap::from([("app".to_string(), "sidecar-pod".to_string())]),
        json!({
            "nodeName": "node-eu-1",
            "initContainers": [
                {
                    "name": "oneshot-init",
                    "ports": [{"name": "sidecar-http", "containerPort": 11111, "protocol": "TCP"}]
                },
                {
                    "name": "native-sidecar",
                    "restartPolicy": "Always",
                    "ports": [{"name": "sidecar-http", "containerPort": 18080, "protocol": "TCP"}]
                }
            ],
            "containers": [{
                "name": "app",
                "ports": [
                    {"name": "dns", "containerPort": 10053, "protocol": "TCP"},
                    {"name": "dns", "containerPort": 20053, "protocol": "UDP"},
                    {"name": "dns-tcp", "containerPort": 25300, "protocol": "UDP"}
                ]
            }]
        }),
        json!({
            "phase": "Running",
            "podIP": "10.244.1.25",
            "conditions": [{"type": "Ready", "status": "True"}]
        }),
    );

    let translation = translate_k8s_objects(
        &[se, node, pod],
        K8sTranslationOptions::new(
            "default".to_string(),
            TrustDomain::new("cluster.local").unwrap(),
        )
        .with_pod_discovery_enabled(true),
    )
    .expect("translation succeeds");

    let entry = &translation
        .config
        .mesh
        .as_ref()
        .expect("mesh present")
        .service_entries[0];
    assert_eq!(entry.endpoints.len(), 1);
    let ep = &entry.endpoints[0];
    // UDP ServicePort `dns` must select the UDP container port (20053), NOT the TCP one (10053).
    assert_eq!(ep.ports.get("dns"), Some(&20053));
    // TCP ServicePort `dns-tcp` must NOT pick the UDP container port (25300); it falls back to numeric targetPort 5300.
    assert_eq!(ep.ports.get("dns-tcp"), Some(&5300));
    // KEP-753 restartable sidecar initContainer port (18080) is discovered, while one-shot initContainer (11111) is ignored.
    assert_eq!(ep.ports.get("sidecar-http"), Some(&18080));
    // Pod inherits node topology locality.
    assert_eq!(ep.locality.as_deref(), Some("eu-central-1/eu-central-1b"));
}

#[test]
fn xds_service_entries_carrier_serialization_is_deterministic_across_hashmap_insertion_orders() {
    let make_entry = |pairs: &[(&str, &str)], ports: &[(&str, u16)]| {
        let mut labels = HashMap::new();
        for (k, v) in pairs {
            labels.insert((*k).to_string(), (*v).to_string());
        }
        let mut port_map = HashMap::new();
        for (k, v) in ports {
            port_map.insert((*k).to_string(), *v);
        }
        ServiceEntry {
            name: "det-se".to_string(),
            namespace: "default".to_string(),
            hosts: vec!["det.example.com".to_string()],
            endpoints: vec![MeshEndpoint {
                address: "198.51.100.77".to_string(),
                ports: port_map,
                labels,
                network: Some("net-1".to_string()),
                weight: Some(50),
                locality: Some("us-east-1/us-east-1a".to_string()),
            }],
            resolution: Resolution::Static,
            location: ServiceEntryLocation::MeshExternal,
            ports: vec![ServicePort {
                port: 443,
                protocol: AppProtocol::Tls,
                name: Some("https".to_string()),
                target_port: None,
            }],
            export_to: Vec::new(),
            workload_selector: None,
        }
    };

    let se_a = make_entry(
        &[("z", "1"), ("a", "2"), ("m", "3"), ("b", "4")],
        &[("z-port", 9001), ("a-port", 8001), ("https", 8443)],
    );
    let se_b = make_entry(
        &[("b", "4"), ("m", "3"), ("a", "2"), ("z", "1")],
        &[("https", 8443), ("a-port", 8001), ("z-port", 9001)],
    );

    let bytes_a = MeshSliceCarrier::ServiceEntries(vec![se_a.clone()])
        .encode_value()
        .expect("encode a");
    let bytes_b = MeshSliceCarrier::ServiceEntries(vec![se_b.clone()])
        .encode_value()
        .expect("encode b");
    assert_eq!(
        bytes_a, bytes_b,
        "ServiceEntriesCarrier bytes must be identical regardless of HashMap insertion order"
    );

    let slice_a = MeshSlice {
        service_entries: vec![se_a],
        ..MeshSlice::default()
    };
    let slice_b = MeshSlice {
        service_entries: vec![se_b],
        ..MeshSlice::default()
    };
    let snap_a = translate_mesh_slice_to_snapshot(&slice_a);
    let snap_b = translate_mesh_slice_to_snapshot(&slice_b);
    assert_eq!(snap_a.version, snap_b.version);
}
