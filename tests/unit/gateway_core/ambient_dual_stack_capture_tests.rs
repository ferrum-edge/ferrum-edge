//! Ambient outbound capture covers both address families.
//!
//! Three parts have to agree, and an IPv6 connection of a dual-stack pod leaves
//! the mesh, or is refused, when one of them is IPv4 only: the default capture
//! ranges, the listeners the connect hooks hand connections to, and the per-pod
//! UDP rules.

use std::net::SocketAddr;

use ferrum_edge::capture::{CaptureConfig, IptablesPlan};
use ferrum_edge::config::env_config::EnvConfig;
use ferrum_edge::modes::mesh::{
    MeshListenerKind, MeshRuntimeConfig, MeshTrafficDirection, without_unavailable_ipv6_loopback,
};

use crate::unit::env_lock::EnvGuard;

/// The Ambient runtime config for one configured outbound capture address.
fn ambient_runtime(env: &EnvGuard, outbound: &str) -> MeshRuntimeConfig {
    env.set("FERRUM_MODE", "mesh");
    env.set("FERRUM_DP_CP_GRPC_URLS", "http://cp:50051");
    env.set(
        "FERRUM_CP_DP_GRPC_JWT_SECRET",
        "secret-padding-for-32-char-min!!",
    );
    env.set("FERRUM_MESH_ALLOW_NO_CA", "true");
    env.set("FERRUM_MESH_TOPOLOGY", "ambient");
    env.set("FERRUM_MESH_OUTBOUND_LISTEN_ADDR", outbound);
    let config = EnvConfig::from_env().expect("mesh env config");
    MeshRuntimeConfig::from_env_config(&config).expect("mesh runtime config")
}

/// `(address, dual-stack)` of every outbound capture listener.
fn outbound_listeners(runtime: &MeshRuntimeConfig) -> Vec<(String, bool)> {
    runtime
        .listener_plan()
        .iter()
        .filter(|listener| listener.direction == MeshTrafficDirection::Outbound)
        .map(|listener| {
            assert_eq!(listener.kind, MeshListenerKind::PlaintextCapture);
            (listener.addr.to_string(), listener.dual_stack)
        })
        .collect()
}

#[test]
fn ambient_listens_where_the_connect_hooks_send_each_family() {
    let env = EnvGuard::new(&[]);
    let both_loopbacks = [("127.0.0.1:15001", false), ("[::1]:15001", false)];
    let cases: [(&str, &[(&str, bool)]); 6] = [
        ("127.0.0.1:15001", &both_loopbacks),
        ("[::1]:15001", &both_loopbacks),
        ("0.0.0.0:15001", &[("[::]:15001", true)]),
        ("[::]:15001", &[("[::]:15001", true)]),
        ("10.0.0.5:15001", &[("10.0.0.5:15001", false)]),
        ("127.0.0.1:0", &[("127.0.0.1:0", false)]),
    ];
    for (configured, expected) in cases {
        let runtime = ambient_runtime(&env, configured);
        let planned = outbound_listeners(&runtime);
        let planned: Vec<(&str, bool)> = planned
            .iter()
            .map(|(addr, dual_stack)| (addr.as_str(), *dual_stack))
            .collect();
        assert_eq!(planned, expected, "{configured}");
        runtime
            .validate_listener_direction_ports()
            .expect("the second family must not collide with the inbound listener");
    }
}

/// The capture ranges are the node-agent's setting. The proxy may not see them,
/// so its listeners must not depend on them.
#[test]
fn the_ambient_listeners_do_not_follow_the_capture_ranges() {
    let env = EnvGuard::new(&[]);
    for ranges in ["10.0.0.0/8", "::/0", "0.0.0.0/0,::/0"] {
        env.set("FERRUM_MESH_CAPTURE_INCLUDE_CIDRS", ranges);
        let runtime = ambient_runtime(&env, "127.0.0.1:15001");
        assert_eq!(outbound_listeners(&runtime).len(), 2, "{ranges}");
    }
}

#[test]
fn an_ambient_proxy_without_ipv6_keeps_its_ipv4_listener() {
    let env = EnvGuard::new(&[]);
    let plan = ambient_runtime(&env, "127.0.0.1:15001").listener_plan();
    let inbound: Vec<SocketAddr> = plan
        .iter()
        .filter(|listener| listener.direction == MeshTrafficDirection::Inbound)
        .map(|listener| listener.addr)
        .collect();
    assert_eq!(inbound.len(), 1);

    let served: Vec<SocketAddr> = without_unavailable_ipv6_loopback(plan, || false)
        .iter()
        .map(|listener| listener.addr)
        .collect();
    assert_eq!(
        served,
        ["127.0.0.1:15001".parse::<SocketAddr>().unwrap(), inbound[0]]
    );
}

#[test]
fn the_default_capture_ranges_cover_both_families() {
    let env = EnvGuard::new(&[]);
    let default = CaptureConfig::from_env().expect("default capture config");
    assert_eq!(default.include_cidrs, ["0.0.0.0/0", "::/0"]);
    assert!(!default.include_cidrs_explicit);

    env.set("FERRUM_MESH_CAPTURE_INCLUDE_CIDRS", "10.0.0.0/8");
    let explicit = CaptureConfig::from_env().expect("explicit capture config");
    assert_eq!(
        explicit.include_cidrs,
        ["10.0.0.0/8"],
        "an explicit list replaces the default for both families"
    );
    assert!(explicit.include_cidrs_explicit);
}

/// The Ambient UDP producer's config with nothing but UDP capture turned on.
fn default_udp_config(env: &EnvGuard, host_netns: bool) -> CaptureConfig {
    env.set("FERRUM_MESH_CAPTURE_UDP_ENABLED", "true");
    let mut config = CaptureConfig::from_env().expect("UDP capture config");
    config.proxy_uid = None;
    config.host_netns = host_netns;
    config
}

/// Every setup and guard script of both UDP placements.
fn udp_scripts(env: &EnvGuard) -> Vec<(&'static str, String)> {
    let pod = default_udp_config(env, false);
    let host = default_udp_config(env, true);
    let ifaces = ["vetha".to_string()];
    vec![
        (
            "pod setup",
            IptablesPlan::udp_setup_script(&pod).expect("pod setup"),
        ),
        ("pod guard", IptablesPlan::udp_fail_closed_script(&pod)),
        (
            "host setup",
            IptablesPlan::host_udp_setup_script(&host, &ifaces).expect("host setup"),
        ),
        (
            "host guard",
            IptablesPlan::host_udp_guard_script(&host, &ifaces).expect("host guard"),
        ),
    ]
}

const NO_IPV6_CHECK: &str = "if [ -r /proc/net/dev ] && ";

#[test]
fn udp_capture_installs_ipv6_rules_by_default() {
    let env = EnvGuard::new(&[]);
    for (name, script) in udp_scripts(&env) {
        let target = if name.ends_with("setup") {
            "-j TPROXY"
        } else {
            "-j DROP"
        };
        assert!(
            script
                .lines()
                .any(|line| line.contains("ip6tables") && line.contains(target)),
            "{name}: {script}"
        );
        assert_eq!(script.matches(NO_IPV6_CHECK).count(), 1, "{name}");
    }
}

/// Run the namespace check of `script` against a fake `/proc/net` and report
/// whether the IPv6 rules would be installed.
#[cfg(unix)]
fn installs_ipv6_rules(script: &str, proc_net: &std::path::Path) -> bool {
    let start = script.find(NO_IPV6_CHECK).expect("namespace check");
    // Up to its `else`: the check is under test, not the rules it guards.
    let check: Vec<&str> = script[start..]
        .lines()
        .take_while(|line| line.trim() != "else")
        .collect();
    let harness = format!("set -e\n{}\nelse\n  echo INSTALL\nfi\n", check.join("\n"))
        .replace("/proc/net", &proc_net.display().to_string());
    let output = std::process::Command::new("sh")
        .arg("-c")
        .arg(&harness)
        .output()
        .expect("run sh");
    assert!(output.status.success(), "{harness}\n{output:?}");
    String::from_utf8_lossy(&output.stdout).contains("INSTALL")
}

#[cfg(unix)]
#[test]
fn udp_capture_skips_ipv6_rules_only_in_a_namespace_without_ipv6() {
    let env = EnvGuard::new(&[]);
    let loopback = "00000000000000000000000000000001 01 80 10 80       lo\n";
    // (/proc/net/dev, /proc/net/if_inet6, IPv6 rules installed)
    let cases = [
        (Some("lo:\n"), Some(loopback), true),
        (Some("lo:\n"), Some(""), false),
        (Some("lo:\n"), None, false),
        (None, None, true),
    ];
    for (name, script) in udp_scripts(&env) {
        for (dev, if_inet6, expected) in cases {
            let proc_net = tempfile::tempdir().unwrap();
            for (file, content) in [("dev", dev), ("if_inet6", if_inet6)] {
                if let Some(content) = content {
                    std::fs::write(proc_net.path().join(file), content).unwrap();
                }
            }
            assert_eq!(
                installs_ipv6_rules(&script, proc_net.path()),
                expected,
                "{name}: dev={dev:?} if_inet6={if_inet6:?}"
            );
        }
    }
}
