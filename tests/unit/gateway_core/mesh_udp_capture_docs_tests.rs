//! UDP capture documentation contract for issue #7791.
//!
//! The node-agent's host-netns iptables fallback emits no UDP TPROXY rules and
//! never owned UDP capture. `docs/mesh_udp_capture.md` and the capture source
//! comments used to say it "logs the limitation" (no such log exists) and
//! described the UDP routing setup as if the fallback ran it.

use std::path::PathBuf;

use ferrum_edge::capture::{CaptureConfig, CaptureMode, IptablesPlan};

fn read(rel: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(rel);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("failed to read {rel}: {e}"))
}

fn normalized(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn udp_config(host_netns: bool) -> CaptureConfig {
    let mut config = CaptureConfig::explicit(15006, 15001);
    config.mode = CaptureMode::Iptables;
    config.udp_capture_enabled = true;
    config.host_netns = host_netns;
    config
}

#[test]
fn host_netns_fallback_emits_no_udp_setup_script() {
    let pod_netns = IptablesPlan::udp_setup_script(&udp_config(false)).expect("pod-netns plan");
    assert!(
        !pod_netns.is_empty(),
        "the pod-netns UDP plan must emit rules, or the host-netns check below proves nothing"
    );
    let host_netns = IptablesPlan::udp_setup_script(&udp_config(true)).expect("host-netns plan");
    assert!(
        host_netns.is_empty(),
        "the node-agent host-netns fallback must emit no UDP TPROXY setup: {host_netns}"
    );
}

#[test]
fn docs_do_not_claim_the_fallback_logs_or_installs_udp_capture() {
    let doc = read("docs/mesh_udp_capture.md");
    let text = normalized(&doc);
    for stale in [
        "logs the limitation",
        "node-agent fallback crash/retry",
        "the node-agent's sequential runner",
    ] {
        assert!(
            !text.contains(stale),
            "docs/mesh_udp_capture.md must not describe UDP setup the node-agent fallback \
             never runs: {stale}"
        );
    }
    for needle in [
        "it logs nothing specific about UDP for this, because it never owns UDP capture in any mode",
        "refuses to start on such a node in every topology",
        "has its own startup check for this, rather than leave pod UDP uncaptured",
        "an Ambient per-pod producer retry before cleanup",
        "the Ambient per-pod producer runs the same script in each enrolled pod netns",
    ] {
        assert!(
            text.contains(needle),
            "docs/mesh_udp_capture.md must say where UDP setup actually runs: {needle}"
        );
    }
    let capture = normalized(&read("src/capture/mod.rs"));
    for stale in [
        "The node-agent logs the limitation",
        "a node-agent fallback crash/retry",
        "the node-agent's sequential runner",
    ] {
        assert!(
            !capture.contains(stale),
            "src/capture/mod.rs comments must not describe node-agent UDP setup: {stale}"
        );
    }
}

#[test]
fn ambient_fallback_refusal_the_docs_cite_still_exists() {
    // The docs rely on this refusal for "has its own startup check for this,
    // rather than leave pod UDP uncaptured".
    let node_agent = read("src/modes/node_agent.rs");
    assert!(
        node_agent.contains("fn ambient_udp_registry_requires_ebpf("),
        "the Ambient fallback refusal moved; update docs/mesh_udp_capture.md"
    );
    assert!(
        node_agent.contains("!supports_ebpf && ambient_topology && registry_dir_configured"),
        "the Ambient fallback refusal changed shape; re-check docs/mesh_udp_capture.md"
    );
}
