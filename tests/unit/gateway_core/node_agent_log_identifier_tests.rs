//! Node-agent pod and node identifiers are logged as is (issue #7819), while
//! configuration values stay withheld.

use super::*;

fn config() -> NodeAgentConfig {
    let mut capture_config = CaptureConfig::explicit(15006, 15001);
    capture_config.mode = CaptureMode::Ebpf;
    NodeAgentConfig {
        node_name: "worker-1".to_string(),
        capture_config,
        cgroup_root: "/UNREGISTERED_cgroup".to_string(),
        bpf_fs_path: "/UNREGISTERED_bpffs".to_string(),
        fallback_mode: FallbackMode::Fail,
        excluded_namespaces: HashSet::new(),
        capture_contract: CaptureContract::local_pod_defaults(),
        trust_domain: "cluster.local".to_string(),
        node_waypoint_pod_registry_dir: None,
    }
}

#[test]
fn the_startup_line_names_the_node_but_keeps_configuration_withheld() {
    let mut config = config();
    config.capture_contract.outbound_capture_port = 49387;
    let ((), logs) = crate::modes::tests::capture_logs(|| log_node_agent_startup(&config));
    assert!(logs.contains("node_name=worker-1"), "{logs}");
    for withheld in ["UNREGISTERED", "49387"] {
        assert!(!logs.contains(withheld), "{logs}");
    }
}

/// Every pod/node identifier field goes through the identifier helper, and no
/// identifier field is left on the always-redacting scalar sanitizer.
#[test]
fn identifier_fields_use_the_identifier_helper() {
    let source = include_str!("../../../src/modes/node_agent.rs");
    for field in [
        "sanitize_startup_scalar(pod_uid)",
        "sanitize_startup_scalar(&pod_uid)",
        "sanitize_startup_scalar(pod_name)",
        "sanitize_startup_scalar(namespace)",
        "sanitize_startup_scalar(&config.node_name)",
        "sanitize_startup_scalar(iface)",
        "sanitize_startup_scalar(format_args!(\"{:?}\", pod_ip))",
    ] {
        assert!(!source.contains(field), "{field} is still withheld");
    }
    assert!(source.contains("pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid)"));
    assert!(source.contains("crate::startup::sanitize_interface_name(iface)"));
    // Config-sourced identifiers are tied to their variable, so a value
    // resolved from an external secret stays withheld (no textual pass needed).
    assert!(!source.contains("sanitize_k8s_identifier(&config.node_name)"));
    let compact: String = source.split_whitespace().collect();
    assert_eq!(
        compact
            .matches(
                "sanitize_config_k8s_identifier(\"FERRUM_NODE_AGENT_NODE_NAME\",&config.node_name)"
            )
            .count(),
        2
    );
    assert!(compact.contains(
        "sanitize_config_interface_name(\"FERRUM_NODE_AGENT_INGRESS_REDIRECT_IFACES\",iface)"
    ));
    // The NodeWaypoint interface fatal names the interface unquoted, so the
    // final renderer does not withhold it as a quoted span.
    assert!(!source.contains("{iface:?} (backend details withheld)"));
}
