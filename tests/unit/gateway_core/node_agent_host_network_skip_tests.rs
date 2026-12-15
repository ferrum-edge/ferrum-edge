//! The hostNetwork enrollment skip is logged at `WARN` once per opted-in pod,
//! not on every watch event and relist (issue #7818).

use super::*;
use std::collections::HashMap;

const SKIP_MESSAGE: &str = "skipping enrollment for pod with spec.hostNetwork=true";

fn lines_at(logs: &str, level: &str) -> usize {
    logs.lines()
        .filter(|line| line.trim_start().starts_with(level) && line.contains(SKIP_MESSAGE))
        .count()
}

fn unique_key(tag: &str) -> String {
    format!("issue-7818-{tag}-{:p}", &SKIP_MESSAGE)
}

#[test]
fn an_opted_in_host_network_pod_warns_once_until_it_is_deleted() {
    let key = unique_key("opted-in");
    let (_, logs) = crate::modes::tests::capture_logs(|| {
        for _ in 0..3 {
            log_host_network_enrollment_skip(&key, true, "uid-a", "pod-a", "app");
        }
    });
    assert_eq!(lines_at(&logs, "WARN"), 1, "{logs}");
    assert_eq!(
        lines_at(&logs, "DEBUG"),
        2,
        "repeats stay at debug:\n{logs}"
    );

    // A deleted pod (or a recreated pod with the same key) warns again.
    forget_host_network_enrollment_skip(&key);
    let (_, logs) = crate::modes::tests::capture_logs(|| {
        log_host_network_enrollment_skip(&key, true, "uid-a", "pod-a", "app");
    });
    assert_eq!(lines_at(&logs, "WARN"), 1, "{logs}");
    forget_host_network_enrollment_skip(&key);
}

#[test]
fn a_host_network_pod_that_never_opted_in_is_logged_at_debug_only() {
    let key = unique_key("system");
    let (_, logs) = crate::modes::tests::capture_logs(|| {
        for _ in 0..2 {
            log_host_network_enrollment_skip(&key, false, "uid-b", "kube-proxy-x", "infra");
        }
    });
    assert_eq!(lines_at(&logs, "WARN"), 0, "{logs}");
    assert_eq!(lines_at(&logs, "DEBUG"), 2, "{logs}");
    assert!(
        !HOST_NETWORK_SKIP_WARNED.contains_key(&key),
        "a pod that never opted in must not occupy the bounded warned set"
    );

    // Opting in later still gets its one WARN.
    let (_, logs) = crate::modes::tests::capture_logs(|| {
        log_host_network_enrollment_skip(&key, true, "uid-b", "kube-proxy-x", "infra");
    });
    assert_eq!(lines_at(&logs, "WARN"), 1, "{logs}");
    forget_host_network_enrollment_skip(&key);
}

#[test]
fn enrollment_requests_are_read_from_the_opt_in_markers() {
    let none = HashMap::new();
    let mesh = HashMap::from([("ferrum.io/mesh".to_string(), "enabled".to_string())]);
    let inject = HashMap::from([("ferrum.io/inject".to_string(), "true".to_string())]);
    let opted_out = HashMap::from([("ferrum.io/inject".to_string(), "false".to_string())]);
    assert!(!pod_watcher::requests_enrollment(&none, &none));
    assert!(pod_watcher::requests_enrollment(&mesh, &none));
    assert!(pod_watcher::requests_enrollment(&none, &inject));
    assert!(!pod_watcher::requests_enrollment(&none, &opted_out));
}

/// The watcher's Delete arm forgets the pod before removal, so the set is
/// bounded by live pods, and the skip arm goes through the once-per-pod helper.
#[test]
fn the_watcher_wires_the_warn_once_helpers() {
    let source = include_str!("../../../src/modes/node_agent.rs");
    assert!(source.contains(
        "forget_host_network_enrollment_skip(&pod_state_key(&pod_states, &uid));\n                            handle_pod_removed("
    ));
    let skip_arm = source
        .find("EnrollmentDecision::SkipHostNetwork => {")
        .expect("skip arm");
    let arm = &source[skip_arm..skip_arm + 400];
    assert!(arm.contains("log_host_network_enrollment_skip("), "{arm}");
    assert!(!arm.contains("warn!("), "{arm}");
}
