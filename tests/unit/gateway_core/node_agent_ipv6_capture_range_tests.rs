//! A pod with an IPv6 address is reported when the configured capture ranges
//! name IPv4 only.

use super::*;
use crate::ebpf::MockEbpfBackend;

const MESSAGE: &str = "its outbound IPv6 connections are not captured";
const POD_UID: &str = "pod-uid-range";

fn config(cgroup_root: &std::path::Path, include: &[&str], exclude: &[&str]) -> NodeAgentConfig {
    let owned = |cidrs: &[&str]| cidrs.iter().map(|cidr| cidr.to_string()).collect();
    let mut capture_config = CaptureConfig::explicit(15006, 15001);
    capture_config.mode = CaptureMode::Ebpf;
    capture_config.include_cidrs = owned(include);
    capture_config.exclude_cidrs = owned(exclude);
    NodeAgentConfig {
        node_name: "test-node".to_string(),
        capture_config,
        cgroup_root: cgroup_root.to_string_lossy().into_owned(),
        bpf_fs_path: "/unused-bpffs".to_string(),
        fallback_mode: FallbackMode::Fail,
        excluded_namespaces: HashSet::new(),
        capture_contract: CaptureContract::local_pod_defaults(),
        trust_domain: "cluster.local".to_string(),
        node_waypoint_pod_registry_dir: None,
    }
}

/// Deliver one pod event per entry of `pod_ip6s` and return the matching `WARN`
/// lines. The pod must be enrolled at the end.
fn warnings(
    configure: impl FnOnce(&std::path::Path) -> NodeAgentConfig,
    annotations: &HashMap<String, String>,
    pod_ip6s: &[Option<&str>],
) -> Vec<String> {
    let cgroup_root = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(cgroup_root.path().join(format!("kubepods/pod{POD_UID}"))).unwrap();
    let config = configure(cgroup_root.path());
    let mut backend = MockEbpfBackend::default();
    backend.load_programs().unwrap();
    let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
    let metrics = NodeAgentMetrics::default();
    let labels = HashMap::from([("ferrum.io/mesh".to_string(), "enabled".to_string())]);
    let ((), logs) = crate::modes::tests::capture_logs(|| {
        for pod_ip6 in pod_ip6s {
            let event = PodEvent {
                pod_uid: POD_UID,
                pod_name: "dual-stack-pod",
                namespace: "default",
                service_account: None,
                labels: &labels,
                annotations,
                pod_ip_str: Some("10.0.0.5"),
                pod_source_ips: PodSourceIps {
                    ipv4: Some("10.0.0.5".parse().unwrap()),
                    ipv6: pod_ip6.map(|ip| ip.parse().unwrap()),
                },
                node_probe_ports: Vec::new(),
                inbound_redirect_ports: Vec::new(),
                veth_iface_override: Some("veth-mock"),
                host_network: false,
            };
            handle_pod_added(&mut backend, &pod_states, &config, &metrics, &event);
        }
    });
    assert!(
        pod_states.get(POD_UID).is_some_and(|state| state.attached),
        "the pod must be enrolled: {logs}"
    );
    logs.lines()
        .filter(|line| line.trim_start().starts_with("WARN") && line.contains(MESSAGE))
        .map(str::to_string)
        .collect()
}

#[test]
fn an_ipv4_only_range_list_is_reported_for_a_pod_with_an_ipv6_address() {
    let lines = warnings(
        |root| config(root, &["10.0.0.0/8"], &["10.9.0.0/16"]),
        &HashMap::new(),
        &[Some("fd00::5"), Some("fd00::5")],
    );
    assert_eq!(lines.len(), 1, "once per pod: {lines:?}");
    for expected in [
        "dual-stack-pod",
        "fd00::5",
        "FERRUM_MESH_CAPTURE_INCLUDE_CIDRS",
        "FERRUM_MESH_CAPTURE_EXCLUDE_CIDRS",
    ] {
        assert!(lines[0].contains(expected), "{}", lines[0]);
    }
}

#[test]
fn an_ipv6_address_learned_after_enrollment_is_reported_too() {
    let lines = warnings(
        |root| config(root, &["0.0.0.0/0"], &[]),
        &HashMap::new(),
        &[None, Some("fd00::5"), Some("fd00::6")],
    );
    assert_eq!(lines.len(), 1, "{lines:?}");
}

#[test]
fn a_decision_about_ipv6_is_not_reported() {
    let none = HashMap::new();
    for (include, exclude) in [
        (vec!["0.0.0.0/0", "::/0"], vec![]),
        (vec!["10.0.0.0/8", "fd00::/8"], vec![]),
        (vec!["0.0.0.0/0"], vec!["::/0"]),
    ] {
        let lines = warnings(
            |root| config(root, &include, &exclude),
            &none,
            &[Some("fd00::5")],
        );
        assert!(lines.is_empty(), "{include:?} {exclude:?}: {lines:?}");
    }
}

#[test]
fn a_pod_the_ranges_do_not_decide_for_is_not_reported() {
    let ipv4_only = |root: &std::path::Path| config(root, &["10.0.0.0/8"], &[]);

    let no_ipv6 = warnings(ipv4_only, &HashMap::new(), &[None]);
    assert!(no_ipv6.is_empty(), "{no_ipv6:?}");

    let by_port = HashMap::from([(
        "traffic.sidecar.istio.io/includeOutboundPorts".to_string(),
        "443".to_string(),
    )]);
    let captured_by_port = warnings(ipv4_only, &by_port, &[Some("fd00::5")]);
    assert!(captured_by_port.is_empty(), "{captured_by_port:?}");

    let outbound_off = warnings(
        |root| {
            let mut config = ipv4_only(root);
            config.capture_config.outbound_capture_enabled = false;
            config
        },
        &HashMap::new(),
        &[Some("fd00::5")],
    );
    assert!(outbound_off.is_empty(), "{outbound_off:?}");
}
