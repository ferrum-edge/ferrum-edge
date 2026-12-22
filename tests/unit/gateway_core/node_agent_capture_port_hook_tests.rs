//! Enrollment order of the hooks that keep the outbound capture port for the
//! proxy, relative to the hooks that redirect to that port.

use super::*;
use crate::ebpf::MockEbpfBackend;

/// Every cgroup hook of an enrolled pod, in attach order.
const POD_CGROUP_PROGRAMS: [&str; 6] = [
    "ferrum_bind4",
    "ferrum_bind6",
    "ferrum_connect4",
    "ferrum_connect6",
    "ferrum_getpeername4",
    "ferrum_getpeername6",
];

struct TestNode {
    config: NodeAgentConfig,
    metrics: NodeAgentMetrics,
    pod_states: DashMap<String, PodAttachmentState>,
    cgroup_root: tempfile::TempDir,
    _veth: crate::ebpf::veth::tests::TestOverrideGuard,
}

impl TestNode {
    fn new() -> Self {
        let cgroup_root = tempfile::tempdir().expect("scratch cgroup root");
        Self {
            config: NodeAgentConfig {
                node_name: "test-node".to_string(),
                capture_config: CaptureConfig::explicit(15006, 15001),
                cgroup_root: cgroup_root.path().to_string_lossy().to_string(),
                bpf_fs_path: "/nonexistent".to_string(),
                fallback_mode: FallbackMode::Fail,
                excluded_namespaces: HashSet::new(),
                capture_contract: CaptureContract::local_pod_defaults(),
                trust_domain: "cluster.local".to_string(),
                node_waypoint_pod_registry_dir: None,
            },
            metrics: NodeAgentMetrics::default(),
            pod_states: DashMap::new(),
            cgroup_root,
            // The retry snapshot carries no veth, so both attempts resolve it here.
            _veth: crate::ebpf::veth::tests::TestOverrideGuard::new("veth_test"),
        }
    }

    fn add_pod(&self, backend: &mut MockEbpfBackend, pod_uid: &str) {
        std::fs::create_dir_all(
            self.cgroup_root
                .path()
                .join(format!("kubepods/pod{pod_uid}")),
        )
        .expect("scratch pod cgroup");
        let labels = HashMap::from([("ferrum.io/mesh".to_string(), "enabled".to_string())]);
        let event = PodEvent {
            pod_uid,
            pod_name: "test-pod",
            namespace: "default",
            service_account: None,
            labels: &labels,
            annotations: &HashMap::new(),
            pod_ip_str: Some("10.0.0.5"),
            pod_source_ips: PodSourceIps::from_primary_str(Some("10.0.0.5")),
            node_probe_ports: Vec::new(),
            inbound_redirect_ports: Vec::new(),
            veth_iface_override: None,
            host_network: false,
        };
        handle_pod_added(
            backend,
            &self.pod_states,
            &self.config,
            &self.metrics,
            &event,
        );
    }
}

fn attached_programs(backend: &MockEbpfBackend) -> Vec<&str> {
    backend
        .operations
        .iter()
        .filter_map(|op| op.strip_prefix("attach_cgroup:"))
        .collect()
}

#[test]
fn bind_hooks_are_attached_before_the_connect_hooks() {
    let node = TestNode::new();
    let mut backend = MockEbpfBackend::default();
    backend.load_programs().unwrap();

    node.add_pod(&mut backend, "pod-uid-bind-order");

    assert!(node.pod_states.contains_key("pod-uid-bind-order"));
    assert_eq!(attached_programs(&backend), POD_CGROUP_PROGRAMS);
}

#[test]
fn a_failed_bind_hook_leaves_no_redirect_and_the_enrollment_is_retried() {
    for (failing, pod_uid) in [
        ("ferrum_bind4", "pod-uid-bind4"),
        ("ferrum_bind6", "pod-uid-bind6"),
    ] {
        let node = TestNode::new();
        let mut backend = MockEbpfBackend::default();
        backend.load_programs().unwrap();
        backend.fail_attach_cgroup_program = Some(failing);

        node.add_pod(&mut backend, pod_uid);

        let attached = attached_programs(&backend);
        assert!(
            !attached.contains(&"ferrum_connect4") && !attached.contains(&"ferrum_connect6"),
            "{failing}: nothing may redirect to a port that is not kept free, got {attached:?}"
        );
        assert_eq!(
            backend.detached_pods,
            [pod_uid],
            "{failing}: the hooks attached so far are rolled back"
        );
        assert!(!node.pod_states.contains_key(pod_uid));
        assert_eq!(node.metrics.attach_errors.load(Ordering::Relaxed), 1);

        backend.fail_attach_cgroup_program = None;
        backend.operations.clear();
        retry_backed_off_pod_enrollments(
            &mut backend,
            &node.pod_states,
            &node.config,
            &node.metrics,
            true,
        );

        assert!(node.pod_states.contains_key(pod_uid), "{failing}");
        assert_eq!(attached_programs(&backend), POD_CGROUP_PROGRAMS);
        forget_failed_pod_enrollment(&pod_state_key(&node.pod_states, pod_uid));
    }
}
