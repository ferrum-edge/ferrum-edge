//! UDP capture never takes cluster DNS (issue #7852).
//!
//! A captured datagram whose original destination is not a mesh UDP Service
//! is dropped, and the cluster resolver (`kube-dns`, port 53) is never one.
//! The Ambient producer clears the implicit exclude ports, so before this fix
//! enabling Ambient UDP capture dropped every DNS query from every enrolled
//! pod. Every UDP rule generator must RETURN destination port 53 ahead of its
//! TPROXY, MARK or fail-closed DROP rules, unless the operator explicitly
//! includes port 53.

use ferrum_edge::capture::{
    CaptureConfig, CaptureMode, DNS_UDP_PORT, IptablesPlan, udp_exclude_ports,
};

const DNS_RETURN: &str = "-p udp --dport 53 -j RETURN";

/// The Ambient per-pod-netns producer's posture (`src/modes/mesh/mod.rs`):
/// UDP on, no proxy-UID owner match, implicit exclude ports cleared.
fn ambient_pod_netns_config() -> CaptureConfig {
    let mut config = CaptureConfig::explicit(15006, 15001);
    config.udp_capture_enabled = true;
    config.proxy_uid = None;
    config.exclude_ports.clear();
    config.exclude_ports_explicit = false;
    config
}

fn ambient_host_netns_config() -> CaptureConfig {
    let mut config = ambient_pod_netns_config();
    config.host_netns = true;
    config
}

fn sidecar_config() -> CaptureConfig {
    let mut config = CaptureConfig::explicit(15006, 15001);
    config.mode = CaptureMode::Iptables;
    config.udp_capture_enabled = true;
    config
}

fn line_index(script: &str, pred: impl Fn(&str) -> bool) -> Option<usize> {
    script.lines().position(pred)
}

/// `chain`'s DNS RETURN exists and precedes its first rule ending in `jump`.
fn assert_dns_returns_before(script: &str, chain: &str, jump: &str) {
    let dns = line_index(script, |line| {
        line.contains(&format!("-A {chain} {DNS_RETURN}"))
    })
    .unwrap_or_else(|| panic!("{chain} must RETURN DNS: {script}"));
    let first_capture = line_index(script, |line| {
        line.contains(&format!("-A {chain} ")) && line.contains(jump)
    })
    .unwrap_or_else(|| panic!("{chain} must carry a {jump} rule: {script}"));
    assert!(
        dns < first_capture,
        "{chain}: the DNS RETURN must precede the first {jump} rule: {script}"
    );
}

#[test]
fn ambient_pod_netns_capture_lets_dns_through() {
    let script = IptablesPlan::udp_setup_script(&ambient_pod_netns_config()).unwrap();
    assert_dns_returns_before(&script, "FERRUM_MESH_UDP_OUTBOUND", "-j TPROXY");
    assert_dns_returns_before(&script, "FERRUM_MESH_UDP_OUTPUT_MARK", "-j MARK");
}

#[test]
fn ambient_pod_netns_fail_closed_guard_lets_dns_through() {
    let script = IptablesPlan::udp_fail_closed_script(&ambient_pod_netns_config());
    let dns = line_index(&script, |line| line.contains(DNS_RETURN))
        .unwrap_or_else(|| panic!("the guard must RETURN DNS: {script}"));
    let drop = line_index(&script, |line| line.contains("-j DROP"))
        .unwrap_or_else(|| panic!("the guard must DROP: {script}"));
    assert!(dns < drop, "{script}");
}

#[test]
fn ambient_host_netns_capture_and_guard_let_dns_through() {
    let config = ambient_host_netns_config();
    let ifaces = vec!["vetha".to_string()];
    let plan = IptablesPlan::host_udp_for_config(&config, &ifaces).unwrap();
    let script = plan.v4_commands.join("\n");
    assert_dns_returns_before(&script, "FERRUM_MESH_UDP_HOST", "-j TPROXY");

    let guard = IptablesPlan::host_udp_guard_script(&config, &ifaces).unwrap();
    let dns = line_index(&guard, |line| line.contains(DNS_RETURN))
        .unwrap_or_else(|| panic!("the host guard must RETURN DNS: {guard}"));
    let drop = line_index(&guard, |line| line.contains("-j DROP"))
        .unwrap_or_else(|| panic!("the host guard must DROP: {guard}"));
    assert!(dns < drop, "{guard}");
}

#[test]
fn sidecar_udp_capture_lets_dns_through_without_touching_tcp() {
    let plan = IptablesPlan::for_config(&sidecar_config()).unwrap();
    let script = plan.v4_commands.join("\n");
    assert_dns_returns_before(&script, "FERRUM_MESH_UDP_OUTBOUND", "-j TPROXY");
    assert_dns_returns_before(&script, "FERRUM_MESH_UDP_OUTPUT_MARK", "-j MARK");
    assert!(
        !script.contains("-p tcp --dport 53 -j RETURN"),
        "the DNS passthrough is UDP-only; TCP capture is unchanged: {script}"
    );
}

#[test]
fn explicit_excludes_still_let_dns_through_once() {
    let mut config = ambient_pod_netns_config();
    config.exclude_ports = vec![123];
    config.exclude_ports_explicit = true;
    assert_eq!(udp_exclude_ports(&config), vec![123, DNS_UDP_PORT]);

    config.exclude_ports = vec![53, 123];
    assert_eq!(udp_exclude_ports(&config), vec![53, 123]);
    let script = IptablesPlan::udp_setup_script(&config).unwrap();
    assert_eq!(
        script
            .lines()
            .filter(|line| line.contains(&format!("-A FERRUM_MESH_UDP_OUTBOUND {DNS_RETURN}")))
            .count(),
        1,
        "{script}"
    );
}

#[test]
fn an_explicit_dns_include_keeps_dns_captured() {
    let mut config = ambient_pod_netns_config();
    config.include_outbound_ports = vec![53];
    assert!(udp_exclude_ports(&config).is_empty());
    let script = IptablesPlan::udp_setup_script(&config).unwrap();
    assert!(!script.contains(DNS_RETURN), "{script}");
    assert!(
        script.contains("-p udp --dport 53 -m addrtype ! --dst-type LOCAL -j TPROXY"),
        "{script}"
    );
}

/// Structural parity: every UDP builder's exclude loop goes through
/// `udp_exclude_ports`, so a new UDP chain cannot quietly capture DNS again.
#[test]
fn every_udp_exclude_loop_uses_udp_exclude_ports() {
    let source = include_str!("../../../src/capture/mod.rs");
    let lines: Vec<&str> = source.lines().collect();
    for (index, line) in lines.iter().enumerate() {
        if line.contains("for port in &config.exclude_ports") {
            let body = lines[index..(index + 8).min(lines.len())].join("\n");
            assert!(
                !body.contains("-p udp --dport {port}"),
                "a UDP exclude loop must iterate `udp_exclude_ports(config)`:\n{body}"
            );
        }
    }
    // Pod-netns OUTBOUND, OUTPUT_MARK and fail-closed guard; host chain and
    // host guard. A sixth UDP builder must be added here deliberately.
    assert_eq!(
        source
            .matches("for port in udp_exclude_ports(config)")
            .count(),
        5
    );
}
