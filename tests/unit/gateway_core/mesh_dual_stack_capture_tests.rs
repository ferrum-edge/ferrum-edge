//! Dual-stack Sidecar TCP capture contracts (issues #4271 and #4276).
//!
//! Sidecar capture is netfilter REDIRECT, and the injector emits the redirect
//! rules PER ADDRESS FAMILY against the SAME ports. Five properties make that
//! model safe, and each is a silent black hole, a hairpin loop or an uncaptured
//! port if lost:
//!
//! * inbound rules exist in both families whatever the OUTBOUND ranges say, and
//!   are left out only where the pod has no usable IPv6 or the operator opted out;
//! * the listener plan covers every family whose rules exist, or a captured
//!   connection lands on a port with no listener and is refused;
//! * a dual-stack accept's IPv4-mapped local address selects the IPv4 conntrack
//!   socket option, or `SO_ORIGINAL_DST` answers `ENOENT` and multi-port
//!   disambiguation plus pre-handshake `portLevelMtls` selection are lost;
//! * the outbound chain returns locally destined traffic BEFORE any REDIRECT,
//!   or every intra-pod `127.0.0.1` connection is hairpinned into the mesh
//!   outbound proxy;
//! * a sidecar port left out of inbound capture is left out only in the address
//!   families the sidecar owns that port in.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use ferrum_edge::capture::{
    CaptureConfig, CaptureMode, DEFAULT_SIDECAR_INCLUDE_CIDRS, Ip6TablesMode, IptablesPlan,
};
use ferrum_edge::config::env_config::EnvConfig;
use ferrum_edge::modes::mesh::{
    MeshListener, MeshListenerKind, MeshRuntimeConfig, MeshTrafficDirection,
    without_unavailable_ipv6_loopback,
};
use ferrum_edge::socket_opts::{is_ipv6_unavailable_io_error, original_dst_lookup_addr};

use crate::unit::env_lock::EnvGuard;

/// Every variable this suite sets or depends on being absent. `EnvGuard`
/// snapshots and restores all of them, and holds the process-wide env lock for
/// the duration, so a parallel suite can neither observe nor leak into this
/// state.
const MESH_ENV_KEYS: &[&str] = &[
    "FERRUM_MODE",
    "FERRUM_DP_CP_GRPC_URLS",
    "FERRUM_CP_DP_GRPC_JWT_SECRET",
    "FERRUM_MESH_ALLOW_NO_CA",
    "FERRUM_MESH_TOPOLOGY",
    "FERRUM_MESH_INBOUND_LISTEN_ADDR",
    "FERRUM_MESH_OUTBOUND_LISTEN_ADDR",
    "FERRUM_MESH_CAPTURE_MODE",
    "FERRUM_MESH_CAPTURE_IPV6_ENABLED",
    "FERRUM_MESH_IP6TABLES_ENABLED",
    "FERRUM_MESH_CAPTURE_INCLUDE_CIDRS",
    "FERRUM_MESH_CAPTURE_EXCLUDE_CIDRS",
    "FERRUM_MESH_CAPTURE_UDP_ENABLED",
    "FERRUM_NODE_AGENT_INGRESS_REDIRECT_IFACES",
];

/// Build a Sidecar `MeshRuntimeConfig` with `extra` applied on top of the
/// minimum viable mesh env, and hand it to `assert`.
fn with_sidecar_runtime<F: FnOnce(&MeshRuntimeConfig)>(extra: &[(&str, &str)], assert: F) {
    let guard = EnvGuard::new(MESH_ENV_KEYS);
    for &key in MESH_ENV_KEYS {
        guard.unset(key);
    }
    guard.set("FERRUM_MODE", "mesh");
    guard.set("FERRUM_DP_CP_GRPC_URLS", "http://cp:50051");
    guard.set(
        "FERRUM_CP_DP_GRPC_JWT_SECRET",
        "secret-padding-for-32-char-min!!",
    );
    // These tests plan listeners; they do not exercise the PERMISSIVE-no-CA
    // startup gate, so acknowledge the no-CA dev posture explicitly.
    guard.set("FERRUM_MESH_ALLOW_NO_CA", "true");
    for (key, value) in extra {
        guard.set(key, value);
    }

    let env = EnvConfig::from_env().expect("mesh env config");
    let runtime = MeshRuntimeConfig::from_env_config(&env).expect("mesh runtime config");
    assert(&runtime);
}

fn listeners_for(
    runtime: &MeshRuntimeConfig,
    direction: MeshTrafficDirection,
    kind: MeshListenerKind,
) -> Vec<MeshListener> {
    runtime
        .listener_plan()
        .into_iter()
        .filter(|listener| listener.direction == direction && listener.kind == kind)
        .collect()
}

#[test]
fn sidecar_capture_listener_plan_is_unchanged_without_ipv6_capture() {
    with_sidecar_runtime(&[], |runtime| {
        let inbound = listeners_for(
            runtime,
            MeshTrafficDirection::Inbound,
            MeshListenerKind::MtlsTermination,
        );
        let outbound = listeners_for(
            runtime,
            MeshTrafficDirection::Outbound,
            MeshListenerKind::PlaintextCapture,
        );

        assert_eq!(inbound.len(), 1, "{inbound:#?}");
        assert_eq!(outbound.len(), 1, "{outbound:#?}");
        assert_eq!(
            inbound[0].addr,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 15006)
        );
        assert_eq!(
            outbound[0].addr,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 15001)
        );
        assert!(
            !inbound[0].dual_stack && !outbound[0].dual_stack,
            "the IPv4-only default must not request a dual-stack bind"
        );
        runtime
            .validate_capture_listener_families()
            .expect("the shipped defaults must be a serviceable capture configuration");
    });
}

#[test]
fn sidecar_inbound_wildcard_becomes_one_dual_stack_listener_under_ipv6_capture() {
    with_sidecar_runtime(&[("FERRUM_MESH_CAPTURE_IPV6_ENABLED", "true")], |runtime| {
        let inbound = listeners_for(
            runtime,
            MeshTrafficDirection::Inbound,
            MeshListenerKind::MtlsTermination,
        );

        // Exactly ONE listener: a dual-stack `[::]` bind already owns the IPv4
        // wildcard on that port, so a sibling `0.0.0.0` listener would be
        // `EADDRINUSE`.
        assert_eq!(inbound.len(), 1, "{inbound:#?}");
        assert_eq!(
            inbound[0].addr,
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 15006)
        );
        assert!(
            inbound[0].dual_stack,
            "the wildcard capture listener must disable IPV6_V6ONLY explicitly"
        );
    });
}

#[test]
fn sidecar_loopback_outbound_becomes_a_listener_per_family_under_ipv6_capture() {
    with_sidecar_runtime(&[("FERRUM_MESH_CAPTURE_IPV6_ENABLED", "true")], |runtime| {
        let outbound = listeners_for(
            runtime,
            MeshTrafficDirection::Outbound,
            MeshListenerKind::PlaintextCapture,
        );

        // TWO listeners, not one dual-stack socket: `REDIRECT` in `OUTPUT`
        // delivers to `127.0.0.1` for IPv4 and `::1` for IPv6, and a dual-stack
        // socket bound to `[::1]` does NOT receive IPv4 loopback traffic.
        let addrs: Vec<SocketAddr> = outbound.iter().map(|listener| listener.addr).collect();
        assert_eq!(addrs.len(), 2, "{outbound:#?}");
        assert!(addrs.contains(&SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 15001)));
        assert!(addrs.contains(&SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 15001)));
        assert!(
            outbound.iter().all(|listener| !listener.dual_stack),
            "a specific-address bind is never dual-stack: {outbound:#?}"
        );
    });
}

/// `(inbound, outbound)` TCP capture listener addresses of one planned sidecar.
fn capture_addrs(runtime: &MeshRuntimeConfig) -> (Vec<SocketAddr>, Vec<SocketAddr>) {
    let addrs = |direction, kind| -> Vec<SocketAddr> {
        listeners_for(runtime, direction, kind)
            .iter()
            .map(|listener| listener.addr)
            .collect()
    };
    (
        addrs(
            MeshTrafficDirection::Inbound,
            MeshListenerKind::MtlsTermination,
        ),
        addrs(
            MeshTrafficDirection::Outbound,
            MeshListenerKind::PlaintextCapture,
        ),
    )
}

#[test]
fn an_iptables_captured_sidecar_plans_ipv6_listeners_whatever_its_outbound_ranges() {
    let v4 = |ip, port| SocketAddr::new(IpAddr::V4(ip), port);
    let v6 = |ip, port| SocketAddr::new(IpAddr::V6(ip), port);

    // The rule plan of an iptables-captured pod covers inbound IPv6 with no
    // range configured and with an IPv4-only outbound list, so the listeners
    // must too.
    for ranges in [None, Some("0.0.0.0/0"), Some("10.0.0.0/8")] {
        let mut env = vec![("FERRUM_MESH_CAPTURE_MODE", "iptables")];
        env.extend(ranges.map(|ranges| ("FERRUM_MESH_CAPTURE_INCLUDE_CIDRS", ranges)));
        with_sidecar_runtime(&env, |runtime| {
            let (inbound, outbound) = capture_addrs(runtime);
            assert_eq!(inbound, [v6(Ipv6Addr::UNSPECIFIED, 15006)], "{ranges:?}");
            assert_eq!(
                outbound,
                [
                    v4(Ipv4Addr::LOCALHOST, 15001),
                    v6(Ipv6Addr::LOCALHOST, 15001)
                ],
                "{ranges:?}"
            );
            runtime
                .validate_capture_listener_families()
                .expect("the default listen addresses serve both families");
        });
    }

    // The operator's opt-out removes the rules, so the listeners go with them.
    with_sidecar_runtime(
        &[
            ("FERRUM_MESH_CAPTURE_MODE", "iptables"),
            ("FERRUM_MESH_IP6TABLES_ENABLED", "false"),
        ],
        |runtime| {
            let (inbound, outbound) = capture_addrs(runtime);
            assert_eq!(inbound, [v4(Ipv4Addr::UNSPECIFIED, 15006)]);
            assert_eq!(outbound, [v4(Ipv4Addr::LOCALHOST, 15001)]);
        },
    );

    // Turning off the listeners alone would leave the rules with no listener.
    with_sidecar_runtime(
        &[
            ("FERRUM_MESH_CAPTURE_MODE", "iptables"),
            ("FERRUM_MESH_CAPTURE_IPV6_ENABLED", "false"),
        ],
        |runtime| {
            let err = runtime
                .validate_capture_listener_families()
                .expect_err("the listener-only override contradicts the capture mode");
            assert!(
                err.contains("FERRUM_MESH_CAPTURE_MODE is iptables"),
                "{err}"
            );
            assert!(err.contains("FERRUM_MESH_IP6TABLES_ENABLED=false"), "{err}");
        },
    );
}

#[test]
fn a_pod_without_ipv6_keeps_its_ipv4_loopback_capture_listener() {
    with_sidecar_runtime(&[("FERRUM_MESH_CAPTURE_MODE", "iptables")], |runtime| {
        let plan = runtime.listener_plan();
        assert_eq!(
            without_unavailable_ipv6_loopback(plan.clone(), || true),
            plan,
            "a pod with IPv6 serves the whole plan"
        );

        let ipv6_outbound = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 15001);
        assert!(plan.iter().any(|listener| listener.addr == ipv6_outbound));
        let mut expected = plan.clone();
        expected.retain(|listener| listener.addr != ipv6_outbound);
        assert_eq!(
            without_unavailable_ipv6_loopback(plan, || false),
            expected,
            "only the IPv6 half of the loopback pair may be dropped"
        );
    });

    // Without an IPv4 twin the address is the operator's own choice: keep it, so
    // its failed bind stops startup, and do not even probe.
    let ipv6_alone = vec![MeshListener {
        direction: MeshTrafficDirection::Outbound,
        kind: MeshListenerKind::PlaintextCapture,
        addr: SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 15001),
        dual_stack: false,
    }];
    assert_eq!(
        without_unavailable_ipv6_loopback(ipv6_alone.clone(), || panic!("no pair to decide on")),
        ipv6_alone
    );
}

#[test]
fn sidecar_capture_ipv6_is_derived_from_an_ipv6_range_without_a_capture_mode() {
    // A hand-rolled sidecar that installs its own rules may name only the ranges
    // it captures. An IPv6 range means `ip6tables` REDIRECTs exist, so it must
    // plan an IPv6-capable listener.
    with_sidecar_runtime(
        &[("FERRUM_MESH_CAPTURE_INCLUDE_CIDRS", "0.0.0.0/0,fd00::/8")],
        |runtime| {
            let inbound = listeners_for(
                runtime,
                MeshTrafficDirection::Inbound,
                MeshListenerKind::MtlsTermination,
            );
            assert!(
                inbound.len() == 1 && inbound[0].addr.ip().is_ipv6() && inbound[0].dual_stack,
                "an IPv6 include CIDR must plan a dual-stack inbound listener: {inbound:#?}"
            );
        },
    );

    // `FERRUM_MESH_IP6TABLES_ENABLED=false` suppresses the IPv6 rule block, so
    // the listener plan must go back to IPv4-only rather than claiming a port
    // for a family nothing redirects.
    with_sidecar_runtime(
        &[
            ("FERRUM_MESH_CAPTURE_INCLUDE_CIDRS", "0.0.0.0/0,fd00::/8"),
            ("FERRUM_MESH_IP6TABLES_ENABLED", "false"),
        ],
        |runtime| {
            let inbound = listeners_for(
                runtime,
                MeshTrafficDirection::Inbound,
                MeshListenerKind::MtlsTermination,
            );
            assert!(
                inbound.len() == 1 && inbound[0].addr.ip().is_ipv4() && !inbound[0].dual_stack,
                "disabled ip6tables must plan the IPv4 listener alone: {inbound:#?}"
            );
        },
    );
}

#[test]
fn malformed_capture_include_cidr_fails_listener_family_validation() {
    with_sidecar_runtime(
        &[("FERRUM_MESH_CAPTURE_INCLUDE_CIDRS", "not-a-cidr")],
        |runtime| {
            let err = runtime
                .validate_capture_listener_families()
                .expect_err("malformed include CIDR must fail closed at startup");
            assert!(
                err.contains("FERRUM_MESH_CAPTURE_INCLUDE_CIDRS"),
                "the startup error must name the offending variable: {err}"
            );
        },
    );
}

#[test]
fn malformed_capture_exclude_cidr_fails_listener_family_validation() {
    with_sidecar_runtime(
        &[("FERRUM_MESH_CAPTURE_EXCLUDE_CIDRS", "10.0.0.0/64")],
        |runtime| {
            let err = runtime
                .validate_capture_listener_families()
                .expect_err("malformed exclude CIDR must fail closed at startup");
            assert!(
                err.contains("FERRUM_MESH_CAPTURE_EXCLUDE_CIDRS"),
                "the startup error must name the offending variable: {err}"
            );
        },
    );
}

#[test]
fn capture_ipv6_env_errors_withhold_values_and_preserve_fields_and_recovery() {
    use ferrum_edge::capture::capture_ipv6_enabled_from_env;
    use ferrum_edge::startup::sanitize_startup_cause;

    for (key, raw, expected) in [
        (
            "FERRUM_MESH_CAPTURE_IPV6_ENABLED",
            "'capture-secret`5589`\"\nvisible-tail",
            "Invalid FERRUM_MESH_CAPTURE_IPV6_ENABLED <redacted scalar>. Expected true, false, 1, or 0",
        ),
        (
            "FERRUM_MESH_IP6TABLES_ENABLED",
            "'capture-secret`5589`\"\nvisible-tail",
            "Invalid FERRUM_MESH_IP6TABLES_ENABLED <redacted scalar>. Expected: auto, true, or false",
        ),
        (
            "FERRUM_MESH_CAPTURE_INCLUDE_CIDRS",
            "'capture-secret`5589`\"\nvisible-tail",
            "FERRUM_MESH_CAPTURE_INCLUDE_CIDRS: CIDR <redacted scalar> must include a prefix length",
        ),
        (
            "FERRUM_MESH_CAPTURE_EXCLUDE_CIDRS",
            "'capture-secret`5589`\"\nvisible-tail/8",
            "FERRUM_MESH_CAPTURE_EXCLUDE_CIDRS: CIDR <redacted scalar> has invalid IP address",
        ),
        (
            "FERRUM_MESH_CAPTURE_INCLUDE_CIDRS",
            "fd00::/'capture-secret`5589`\"\nvisible-tail",
            "FERRUM_MESH_CAPTURE_INCLUDE_CIDRS: CIDR <redacted scalar> has invalid prefix length",
        ),
        (
            "FERRUM_MESH_CAPTURE_INCLUDE_CIDRS",
            "10.0.0.0/33",
            "FERRUM_MESH_CAPTURE_INCLUDE_CIDRS: CIDR <redacted scalar> prefix length <redacted scalar> exceeds max 32",
        ),
        (
            "FERRUM_MESH_CAPTURE_EXCLUDE_CIDRS",
            "fd00::/129",
            "FERRUM_MESH_CAPTURE_EXCLUDE_CIDRS: CIDR <redacted scalar> prefix length <redacted scalar> exceeds max 128",
        ),
    ] {
        let guard = EnvGuard::new(MESH_ENV_KEYS);
        guard.unset("FERRUM_MESH_CAPTURE_MODE");
        guard.set("FERRUM_MESH_CAPTURE_IPV6_ENABLED", "");
        guard.set("FERRUM_MESH_IP6TABLES_ENABLED", "auto");
        guard.set("FERRUM_MESH_CAPTURE_INCLUDE_CIDRS", "");
        guard.set("FERRUM_MESH_CAPTURE_EXCLUDE_CIDRS", "");
        guard.set(key, raw);
        let error = capture_ipv6_enabled_from_env().unwrap_err();
        assert_eq!(sanitize_startup_cause(error, &[]), expected);
    }

    let guard = EnvGuard::new(MESH_ENV_KEYS);
    guard.unset("FERRUM_MESH_CAPTURE_MODE");
    guard.set("FERRUM_MESH_CAPTURE_IPV6_ENABLED", "false");
    guard.set("FERRUM_MESH_IP6TABLES_ENABLED", "auto");
    guard.set("FERRUM_MESH_CAPTURE_INCLUDE_CIDRS", "fd00::/8");
    guard.set("FERRUM_MESH_CAPTURE_EXCLUDE_CIDRS", "");
    let error = capture_ipv6_enabled_from_env().unwrap_err();
    let rendered = sanitize_startup_cause(&error, &[]);
    assert_eq!(rendered, error);
    assert!(rendered.contains("FERRUM_MESH_CAPTURE_IPV6_ENABLED=false contradicts"));
    assert!(rendered.contains("FERRUM_MESH_IP6TABLES_ENABLED=false instead of leaving"));
    assert!(rendered.contains("leaving ip6tables REDIRECTs without a listener"));

    // Recovery and explicit/derived precedence must retain the same decisions.
    guard.set("FERRUM_MESH_IP6TABLES_ENABLED", "disabled");
    assert!(!capture_ipv6_enabled_from_env().unwrap());
    guard.set("FERRUM_MESH_CAPTURE_IPV6_ENABLED", "");
    guard.set("FERRUM_MESH_IP6TABLES_ENABLED", "auto");
    assert!(capture_ipv6_enabled_from_env().unwrap());
    guard.set("FERRUM_MESH_CAPTURE_INCLUDE_CIDRS", "0.0.0.0/0");
    assert!(!capture_ipv6_enabled_from_env().unwrap());
    guard.set("FERRUM_MESH_CAPTURE_EXCLUDE_CIDRS", "fd00::/8");
    assert!(capture_ipv6_enabled_from_env().unwrap());
    guard.set("FERRUM_MESH_CAPTURE_IPV6_ENABLED", "TRUE");
    guard.set("FERRUM_MESH_IP6TABLES_ENABLED", "invalid-but-bypassed");
    assert!(capture_ipv6_enabled_from_env().unwrap());
}

#[test]
fn explicit_false_cannot_contradict_locally_configured_ipv6_rules() {
    let guard = EnvGuard::new(MESH_ENV_KEYS);
    for &key in MESH_ENV_KEYS {
        guard.unset(key);
    }
    guard.set("FERRUM_MODE", "mesh");
    guard.set("FERRUM_DP_CP_GRPC_URLS", "http://cp:50051");
    guard.set(
        "FERRUM_CP_DP_GRPC_JWT_SECRET",
        "secret-padding-for-32-char-min!!",
    );
    guard.set("FERRUM_MESH_ALLOW_NO_CA", "true");
    guard.set("FERRUM_MESH_CAPTURE_IPV6_ENABLED", "false");
    guard.set("FERRUM_MESH_CAPTURE_INCLUDE_CIDRS", "0.0.0.0/0,fd00::/8");

    let env = EnvConfig::from_env().expect("mesh env config");
    let runtime = MeshRuntimeConfig::from_env_config(&env).expect("mesh runtime config");
    let err = runtime
        .validate_capture_listener_families()
        .expect_err("a listener-only false override must not leave IPv6 REDIRECT rules live");
    assert!(
        err.contains("FERRUM_MESH_CAPTURE_IPV6_ENABLED=false"),
        "{err}"
    );
    assert!(err.contains("FERRUM_MESH_IP6TABLES_ENABLED=false"), "{err}");
}

#[test]
fn a_specific_capture_address_under_ipv6_capture_is_a_startup_error() {
    with_sidecar_runtime(
        &[
            ("FERRUM_MESH_CAPTURE_IPV6_ENABLED", "true"),
            ("FERRUM_MESH_OUTBOUND_LISTEN_ADDR", "10.0.0.5:15001"),
        ],
        |runtime| {
            let err = runtime
                .validate_capture_listener_families()
                .expect_err("a specific IPv4 literal cannot serve the ip6tables REDIRECTs");
            assert!(
                err.contains("FERRUM_MESH_OUTBOUND_LISTEN_ADDR"),
                "the startup error must name the offending variable: {err}"
            );

            // `listener_plan()` stays infallible for read-only callers: it warns
            // and keeps the configured address alone. The serving path refuses
            // to start, which is what makes that fallback safe.
            let outbound = listeners_for(
                runtime,
                MeshTrafficDirection::Outbound,
                MeshListenerKind::PlaintextCapture,
            );
            assert_eq!(outbound.len(), 1, "{outbound:#?}");
            assert_eq!(
                outbound[0].addr,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)), 15001)
            );
        },
    );
}

#[test]
fn an_ephemeral_capture_port_keeps_the_configured_address_alone() {
    // Port 0 is the in-process test / disabled-listener form. Two ephemeral
    // binds would land on two unrelated ports, which no redirect rule can name.
    with_sidecar_runtime(
        &[
            ("FERRUM_MESH_CAPTURE_IPV6_ENABLED", "true"),
            ("FERRUM_MESH_OUTBOUND_LISTEN_ADDR", "127.0.0.1:0"),
        ],
        |runtime| {
            let outbound = listeners_for(
                runtime,
                MeshTrafficDirection::Outbound,
                MeshListenerKind::PlaintextCapture,
            );
            assert_eq!(outbound.len(), 1, "{outbound:#?}");
            assert_eq!(outbound[0].addr.port(), 0);
            runtime
                .validate_capture_listener_families()
                .expect("an ephemeral capture port is not a misconfiguration");
        },
    );
}

#[test]
fn a_v4_mapped_local_address_selects_the_ipv4_conntrack_lookup() {
    // What a dual-stack listener reports for an accepted IPv4 connection.
    let mapped = SocketAddr::new(
        IpAddr::V6(Ipv4Addr::new(10, 4, 2, 1).to_ipv6_mapped()),
        15006,
    );
    assert_eq!(
        original_dst_lookup_addr(mapped),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 4, 2, 1)), 15006),
        "an IPv4-mapped local address describes an IPv4 flow and must use \
         SOL_IP/SO_ORIGINAL_DST"
    );
}

#[test]
fn native_addresses_keep_their_own_conntrack_lookup_family() {
    let native_v6 = SocketAddr::new(
        IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 7)),
        15006,
    );
    assert_eq!(
        original_dst_lookup_addr(native_v6),
        native_v6,
        "native IPv6 must keep IP6T_SO_ORIGINAL_DST"
    );

    let native_v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 4, 2, 1)), 15001);
    assert_eq!(original_dst_lookup_addr(native_v4), native_v4);
}

#[test]
fn only_genuine_ipv6_unavailability_permits_the_v4_wildcard_downgrade() {
    assert!(is_ipv6_unavailable_io_error(&std::io::Error::from(
        std::io::ErrorKind::AddrNotAvailable
    )));
    // A real conflict must NOT downgrade: doing so would report the listener
    // started on IPv4 while `ip6tables` still redirects IPv6 at that port.
    assert!(!is_ipv6_unavailable_io_error(&std::io::Error::from(
        std::io::ErrorKind::AddrInUse
    )));
    assert!(!is_ipv6_unavailable_io_error(&std::io::Error::from(
        std::io::ErrorKind::PermissionDenied
    )));
}

fn iptables_config() -> CaptureConfig {
    let mut config = CaptureConfig::explicit(15006, 15001);
    config.mode = CaptureMode::Iptables;
    config.ip6tables_mode = Ip6TablesMode::Auto;
    // The injector's default outbound ranges, so both families are asserted.
    config.include_cidrs = Vec::from(DEFAULT_SIDECAR_INCLUDE_CIDRS.map(str::to_string));
    config
}

fn assert_local_return_precedes_every_redirect(commands: &[String], family: &str) {
    let redirects: Vec<usize> = commands
        .iter()
        .enumerate()
        .filter(|(_, cmd)| cmd.contains("FERRUM_MESH_OUTBOUND") && cmd.contains("-j REDIRECT"))
        .map(|(index, _)| index)
        .collect();
    assert!(
        !redirects.is_empty(),
        "{family}: expected outbound REDIRECT rules to guard: {commands:#?}"
    );
    let local_return = commands
        .iter()
        .position(|cmd| {
            cmd.contains("FERRUM_MESH_OUTBOUND")
                && cmd.contains("-m addrtype --dst-type LOCAL -j RETURN")
        })
        .unwrap_or_else(|| {
            panic!("{family}: no loopback/self RETURN in FERRUM_MESH_OUTBOUND: {commands:#?}")
        });
    assert!(
        commands[local_return].contains("-D FERRUM_MESH_OUTBOUND")
            && commands[local_return].contains("-I FERRUM_MESH_OUTBOUND 1"),
        "{family}: the safety rule must be repositioned at chain head during a reconcile, not \
         merely appended on fresh creation: {commands:#?}"
    );
    assert!(
        redirects.iter().all(|index| local_return < *index),
        "{family}: the loopback/self RETURN must precede every outbound REDIRECT — \
         once REDIRECT fires the chain returns: {commands:#?}"
    );
}

#[test]
fn tcp_outbound_chain_returns_local_destinations_before_every_redirect() {
    let plan = IptablesPlan::for_config(&iptables_config()).unwrap();
    assert_local_return_precedes_every_redirect(&plan.v4_commands, "iptables");
    assert_local_return_precedes_every_redirect(&plan.v6_commands, "ip6tables");
}

#[test]
fn tcp_outbound_local_return_survives_operator_excludes_and_port_includes() {
    let mut config = iptables_config();
    config.exclude_cidrs = vec!["10.0.0.0/8".to_string()];
    config.exclude_ports = vec![5432];
    config.include_outbound_ports = vec![8080];
    config.include_cidrs_explicit = true;

    let plan = IptablesPlan::for_config(&config).unwrap();
    assert_local_return_precedes_every_redirect(&plan.v4_commands, "iptables");
    assert_local_return_precedes_every_redirect(&plan.v6_commands, "ip6tables");
}

#[test]
fn host_netns_tcp_outbound_chain_omits_the_local_return() {
    // In the HOST namespace pod IPs are FORWARDED rather than `LOCAL`, so the
    // discriminator does not describe "this workload's own address" there —
    // the same reason the UDP sibling suppresses its direction split.
    let mut config = iptables_config();
    config.host_netns = true;

    let plan = IptablesPlan::for_config(&config).unwrap();
    assert!(
        !plan
            .v4_commands
            .iter()
            .chain(plan.v6_commands.iter())
            .any(|cmd| cmd.contains("--dst-type LOCAL -j RETURN")),
        "host-netns rendering must not emit the pod-netns LOCAL RETURN: {plan:#?}"
    );
}

#[test]
fn sidecar_port_exclusions_stay_in_their_own_address_family() {
    let mut config = iptables_config();
    config.udp_capture_enabled = true;
    config.exclude_inbound_tcp_ports_v4 = vec![9000];
    config.exclude_inbound_tcp_ports_v6 = vec![9001];

    let plan = IptablesPlan::for_config(&config).unwrap();
    for (commands, own, other) in [
        (&plan.v4_commands, 9000, 9001),
        (&plan.v6_commands, 9001, 9000),
    ] {
        let position = |needle: &str| commands.iter().position(|cmd| cmd.contains(needle));
        let exclusion = position(&format!(
            "FERRUM_MESH_INBOUND -p tcp --dport {own} -j RETURN"
        ))
        .unwrap_or_else(|| panic!("no exclusion for {own}: {commands:#?}"));
        let redirect = position("FERRUM_MESH_INBOUND -p tcp -j REDIRECT --to-ports 15006")
            .unwrap_or_else(|| panic!("no inbound redirect: {commands:#?}"));
        assert!(exclusion < redirect, "{commands:#?}");
        assert_eq!(
            position(&format!("--dport {other} ")),
            None,
            "{commands:#?}"
        );
        assert_eq!(
            position(&format!("-p udp --dport {own} ")),
            None,
            "the exclusion is TCP-only: {commands:#?}"
        );
    }
}

/// The rules appended to `chain`, without the command and table in front.
fn appended_rules<'a>(commands: &'a [String], chain: &str) -> Vec<&'a str> {
    let append = format!("-A {chain} ");
    commands
        .iter()
        .filter_map(|cmd| cmd.split_once(append.as_str()).map(|(_, rule)| rule))
        .collect()
}

/// Issue #8115: while the sidecar restarts, another container of the pod can
/// bind the sidecar's ports, but it must not get a connection there.
#[test]
fn only_the_proxy_uid_accepts_connections_on_the_sidecar_ports() {
    const CHAIN: &str = "FERRUM_MESH_PORT_OWNER";
    let mut config = iptables_config();
    config.proxy_uid = Some(4242);
    config.udp_capture_enabled = true;
    // The application's own port, and sidecar ports left out of capture in one
    // address family each.
    config.exclude_inbound_ports = vec![8443];
    config.exclude_inbound_tcp_ports_v4 = vec![9000];
    config.exclude_inbound_tcp_ports_v6 = vec![15020];

    let plan = IptablesPlan::for_config(&config).unwrap();
    for (binary, commands, own) in [
        ("iptables", &plan.v4_commands, 9000),
        ("ip6tables", &plan.v6_commands, 15020),
    ] {
        assert_eq!(
            appended_rules(commands, CHAIN),
            [
                // Dialed only from inside the pod: a SYN-ACK without a socket
                // (a SYN cookie) is dropped too.
                "-p tcp --sport 15001 -m owner ! --uid-owner 4242 -j DROP".to_string(),
                "-p tcp --sport 15006 -m owner --socket-exists ! --uid-owner 4242 -j DROP"
                    .to_string(),
                format!("-p tcp --sport {own} -m owner --socket-exists ! --uid-owner 4242 -j DROP"),
            ],
            "{binary}: {commands:#?}"
        );

        // Only the packet that accepts a connection enters the chain, so a
        // client whose source port is one of these numbers is not affected.
        let position = |rule: &str| {
            let rule = format!("{binary} {rule}");
            commands
                .iter()
                .position(|command| command.ends_with(&rule))
                .unwrap_or_else(|| panic!("no `{rule}`: {commands:#?}"))
        };
        let jump = position(&format!(
            "-t filter -w 5 -I OUTPUT 1 -p tcp --tcp-flags SYN,ACK SYN,ACK -j {CHAIN}"
        ));
        for capture in [
            "-t nat -w 5 -A PREROUTING -p tcp -j FERRUM_MESH_INBOUND",
            "-t nat -w 5 -A OUTPUT -p tcp -j FERRUM_MESH_OUTBOUND",
        ] {
            assert!(
                jump < position(capture),
                "{binary}: capture must not start before the owner rules: {commands:#?}"
            );
        }
        assert_eq!(
            commands
                .iter()
                .filter(|command| command.contains(&format!("-j {CHAIN}")))
                .count(),
            1,
            "{commands:#?}"
        );
    }

    // Nothing to compare the owner with, and a namespace where these port
    // numbers do not belong to one pod's sidecar.
    let mut unknown_uid = config.clone();
    unknown_uid.proxy_uid = None;
    let mut host = config.clone();
    host.host_netns = true;
    for config in [unknown_uid, host] {
        let script = IptablesPlan::for_config(&config).unwrap().script();
        assert!(!script.contains(CHAIN), "{script}");
    }
    let ambient = IptablesPlan::udp_setup_script(&config).unwrap();
    assert!(!ambient.contains(CHAIN), "{ambient}");
}

#[test]
fn inbound_capture_is_the_same_in_both_families_whatever_the_outbound_ranges_say() {
    for (include, explicit, exclude) in [
        // The injector default, and the default other callers start from.
        (vec!["0.0.0.0/0", "::/0"], false, vec![]),
        (vec!["0.0.0.0/0"], false, vec![]),
        // Explicit lists naming one family.
        (vec!["10.0.0.0/8"], true, vec![]),
        (vec!["fd00::/8"], true, vec![]),
        (vec!["10.0.0.0/8"], true, vec!["10.96.0.0/12"]),
    ] {
        let mut config = iptables_config();
        config.include_cidrs = include.iter().map(ToString::to_string).collect();
        config.include_cidrs_explicit = explicit;
        config.exclude_cidrs = exclude.iter().map(ToString::to_string).collect();
        config.exclude_inbound_ports = vec![8443];
        config.udp_capture_enabled = true;
        let plan = IptablesPlan::for_config(&config).unwrap();

        // The chains are inert until PREROUTING jumps to them, so compare the
        // jumps as well as the chains.
        for chain in [
            "FERRUM_MESH_INBOUND",
            "FERRUM_MESH_UDP_INBOUND",
            "PREROUTING",
        ] {
            let v4 = appended_rules(&plan.v4_commands, chain);
            assert!(!v4.is_empty(), "{include:?} {chain}: {plan:#?}");
            assert_eq!(
                appended_rules(&plan.v6_commands, chain),
                v4,
                "{include:?} {chain}: IPv6 inbound capture must match IPv4"
            );
        }
    }

    let mut opted_out = iptables_config();
    opted_out.ip6tables_mode = Ip6TablesMode::Disabled;
    let plan = IptablesPlan::for_config(&opted_out).unwrap();
    assert!(plan.v6_commands.is_empty(), "{plan:#?}");
}

#[test]
fn an_explicit_ipv4_list_leaves_outbound_ipv6_alone() {
    /// The outbound IPv6 TCP redirects, and the number of UDP capture rules.
    fn outbound_ipv6(configure: impl FnOnce(&mut CaptureConfig)) -> (Vec<String>, usize) {
        let mut config = iptables_config();
        config.udp_capture_enabled = true;
        configure(&mut config);
        let plan = IptablesPlan::for_config(&config).unwrap();
        let redirects = appended_rules(&plan.v6_commands, "FERRUM_MESH_OUTBOUND")
            .into_iter()
            .filter(|rule| rule.contains("-j REDIRECT"))
            .map(str::to_string)
            .collect();
        let marks = appended_rules(&plan.v6_commands, "FERRUM_MESH_UDP_OUTPUT_MARK")
            .into_iter()
            .filter(|rule| rule.contains("-j MARK"))
            .count();
        (redirects, marks)
    }

    let (tcp, udp) = outbound_ipv6(|_| {});
    assert_eq!(tcp, ["-p tcp -d ::/0 -j REDIRECT --to-ports 15001"]);
    assert_eq!(udp, 1, "the default captures outbound IPv6 UDP too");

    let (tcp, udp) = outbound_ipv6(|config| {
        config.include_cidrs = vec!["10.0.0.0/8".to_string()];
        config.include_cidrs_explicit = true;
    });
    assert!(tcp.is_empty(), "an IPv4 list names no IPv6: {tcp:?}");
    assert_eq!(udp, 0);

    // Listed ports are captured to any destination, in either family.
    let (tcp, udp) = outbound_ipv6(|config| {
        config.include_cidrs = vec!["10.0.0.0/8".to_string()];
        config.include_cidrs_explicit = true;
        config.include_outbound_ports = vec![5432];
    });
    assert_eq!(tcp, ["-p tcp --dport 5432 -j REDIRECT --to-ports 15001"]);
    assert_eq!(udp, 1);

    // An IPv6 exclusion next to an IPv4-only list scopes outbound IPv6: it is
    // captured except for the excluded range.
    let (tcp, _) = outbound_ipv6(|config| {
        config.include_cidrs = vec!["10.0.0.0/8".to_string()];
        config.include_cidrs_explicit = true;
        config.exclude_cidrs = vec!["fd00:96::/112".to_string()];
    });
    assert_eq!(tcp, ["-p tcp -j REDIRECT --to-ports 15001"]);
}

/// Execution of the rendered setup scripts with recording stand-ins for the
/// network tools, so the decision the shell takes is what is asserted.
#[cfg(unix)]
mod capture_script {
    use super::iptables_config;
    use ferrum_edge::capture::{IPV6_ADDRESS_TABLE_PATH, Ip6TablesMode, IptablesPlan};

    const DEVICE_TABLE_PATH: &str = "/proc/net/dev";
    const LOOPBACK: &str = "00000000000000000000000000000001 01 80 10 80       lo\n";
    const LINK_LOCAL: &str = "fe80000000000000a8bbccfffe000001 02 40 20 80     eth0\n";
    const ROUTABLE: &str = "fd000010024400000000000000000007 02 80 00 80     eth0\n";
    const IPV4_INBOUND: &str = "iptables -t nat -w 5 -A PREROUTING -p tcp -j FERRUM_MESH_INBOUND";
    const IPV6_INBOUND: &str = "ip6tables -t nat -w 5 -A PREROUTING -p tcp -j FERRUM_MESH_INBOUND";

    /// What the script finds when it looks for `ip6tables`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Ip6Tables {
        Works,
        Missing,
        /// The binary runs but the kernel table does not load.
        NoTable,
        /// The kernel refuses every rule.
        RefusesRules,
        /// The `nat` table loads and the `filter` table does not.
        NoFilterTable,
    }

    struct Run {
        success: bool,
        stdout: String,
        stderr: String,
        /// Every `iptables` / `ip6tables` / `ip` invocation, one per line.
        calls: String,
    }

    /// Run `script` under `sh` with `if_inet6` as the kernel's IPv6 address
    /// table (`None` for a kernel without IPv6). `PATH` names no directory, so
    /// the host's own tools are out of reach.
    fn run(script: &str, if_inet6: Option<&str>, ip6tables: Ip6Tables) -> Run {
        let dir = tempfile::tempdir().expect("tempdir");
        let log = dir.path().join("calls");
        let addresses = dir.path().join("if_inet6");
        let devices = dir.path().join("dev");
        std::fs::write(&log, "").expect("call log");
        std::fs::write(&devices, "Inter-|\n").expect("device table");
        if let Some(contents) = if_inet6 {
            std::fs::write(&addresses, contents).expect("address table");
        }

        // `-C` answers "no such rule", so every rule takes its append branch.
        let stand_in = |name: &str, answers: &str| {
            format!(
                "{name}() {{\n  echo \"{name} $*\" >>'{}'\n  case \"$*\" in\n    \
                 *' -C '*) return 1 ;;\n    {answers}\n  esac\n}}\n",
                log.display()
            )
        };
        let ip6tables = match ip6tables {
            Ip6Tables::Missing => String::new(),
            Ip6Tables::Works => stand_in("ip6tables", ""),
            Ip6Tables::NoTable => stand_in("ip6tables", "*' -L') return 3 ;;"),
            Ip6Tables::RefusesRules => stand_in("ip6tables", "*' -A '*) return 4 ;;"),
            Ip6Tables::NoFilterTable => stand_in("ip6tables", "'-t filter '*) return 3 ;;"),
        };
        let script = script
            .replace(IPV6_ADDRESS_TABLE_PATH, &addresses.display().to_string())
            .replace(DEVICE_TABLE_PATH, &devices.display().to_string());
        let output = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg(format!(
                "{}{}{ip6tables}{script}",
                stand_in("iptables", ""),
                stand_in("ip", "")
            ))
            .env_clear()
            .env("PATH", dir.path().join("no-tools"))
            .output()
            .expect("run the capture script");
        Run {
            success: output.status.success(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
            calls: std::fs::read_to_string(&log).expect("read the call log"),
        }
    }

    /// The Sidecar init script, with UDP capture on so routing is covered too.
    fn init_script(mode: Ip6TablesMode) -> String {
        let mut config = iptables_config();
        config.udp_capture_enabled = true;
        config.ip6tables_mode = mode;
        IptablesPlan::for_config(&config).unwrap().script()
    }

    #[test]
    fn auto_mode_refuses_to_leave_routable_ipv6_uncaptured() {
        let script = init_script(Ip6TablesMode::Auto);
        assert!(script.contains(IPV6_ADDRESS_TABLE_PATH), "{script}");
        assert!(script.contains(DEVICE_TABLE_PATH), "{script}");

        // Wherever the routable address stands in the table.
        for table in [
            [LOOPBACK, LINK_LOCAL, ROUTABLE].concat(),
            [ROUTABLE, LINK_LOCAL, LOOPBACK].concat(),
        ] {
            let works = run(&script, Some(&table), Ip6Tables::Works);
            assert!(works.success, "{}", works.stderr);
            assert!(works.calls.contains(IPV6_INBOUND), "{}", works.calls);

            for (tool, reason) in [
                (Ip6Tables::Missing, "ip6tables not found"),
                (Ip6Tables::NoTable, "ip6tables nat table unavailable"),
                (
                    Ip6Tables::RefusesRules,
                    "ip6tables rule setup failed with status 4",
                ),
            ] {
                let refused = run(&script, Some(&table), tool);
                assert!(!refused.success, "{tool:?} must fail the init container");
                assert!(
                    refused.stderr.contains(reason)
                        && refused
                            .stderr
                            .contains("FERRUM_MESH_IP6TABLES_ENABLED=false"),
                    "{tool:?}: the refusal must name its reason and the opt-out: {}",
                    refused.stderr
                );
            }
        }
    }

    #[test]
    fn auto_mode_starts_a_pod_without_routable_ipv6() {
        let script = init_script(Ip6TablesMode::Auto);
        // No IPv6 stack, IPv6 disabled by sysctl, and the link-local address
        // every interface of an IPv4-only pod gets.
        let link_local = [LOOPBACK, LINK_LOCAL].concat();
        for table in [None, Some(""), Some(LOOPBACK), Some(link_local.as_str())] {
            for tool in [
                Ip6Tables::Missing,
                Ip6Tables::NoTable,
                Ip6Tables::RefusesRules,
            ] {
                let skipped = run(&script, table, tool);
                assert!(skipped.success, "{tool:?} {table:?}: {}", skipped.stderr);
                assert!(
                    skipped.stdout.contains("skipping IPv6 mesh capture rules"),
                    "{tool:?} {table:?}: the skip must be reported: {}",
                    skipped.stdout
                );
                assert!(
                    skipped.calls.contains(IPV4_INBOUND),
                    "{tool:?} {table:?}: IPv4 stays captured: {}",
                    skipped.calls
                );
            }
            // Working tooling installs the rules anyway, so a link-local peer or
            // an address assigned later is captured.
            let works = run(&script, table, Ip6Tables::Works);
            assert!(works.success, "{table:?}: {}", works.stderr);
            assert!(
                works.calls.contains(IPV6_INBOUND),
                "{table:?}: {}",
                works.calls
            );
        }
    }

    #[test]
    fn unreadable_network_state_is_not_taken_for_a_pod_without_ipv6() {
        let script =
            init_script(Ip6TablesMode::Auto).replace(DEVICE_TABLE_PATH, "/nonexistent/net/dev");
        let refused = run(&script, None, Ip6Tables::Missing);
        assert!(!refused.success, "{}", refused.stdout);
        assert!(refused.stderr.contains("/proc/net"), "{}", refused.stderr);
    }

    #[test]
    fn explicit_modes_do_not_depend_on_the_pods_addresses() {
        // `true` needs the tooling everywhere, and fails before any IPv4 rule.
        let required = init_script(Ip6TablesMode::Required);
        for tool in [
            Ip6Tables::Missing,
            Ip6Tables::NoTable,
            Ip6Tables::RefusesRules,
            Ip6Tables::NoFilterTable,
        ] {
            let refused = run(&required, Some(LINK_LOCAL), tool);
            assert!(!refused.success, "{tool:?}: {}", refused.stdout);
            assert!(
                !refused
                    .calls
                    .lines()
                    .any(|call| call.starts_with("iptables ")),
                "{tool:?}: {}",
                refused.calls
            );
        }
        let works = run(&required, Some(LINK_LOCAL), Ip6Tables::Works);
        assert!(works.success, "{}", works.stderr);
        for rule in [IPV4_INBOUND, IPV6_INBOUND] {
            assert!(works.calls.contains(rule), "{}", works.calls);
        }

        // `false` is the operator's opt-out, whatever the pod has.
        let opted_out = run(
            &init_script(Ip6TablesMode::Disabled),
            Some(ROUTABLE),
            Ip6Tables::Works,
        );
        assert!(opted_out.success, "{}", opted_out.stderr);
        assert!(
            opted_out.calls.contains(IPV4_INBOUND) && !opted_out.calls.contains("ip6tables"),
            "{}",
            opted_out.calls
        );
    }

    /// The Ambient per-pod UDP producer shares the meaning of `auto`. It retries,
    /// so a rule that working tooling refuses stays an error there.
    #[test]
    fn ambient_udp_setup_shares_the_auto_mode_decision() {
        let mut config = iptables_config();
        config.udp_capture_enabled = true;
        let script = IptablesPlan::udp_setup_script(&config).unwrap();

        for (table, tool, starts) in [
            (ROUTABLE, Ip6Tables::Works, true),
            (ROUTABLE, Ip6Tables::Missing, false),
            (ROUTABLE, Ip6Tables::NoTable, false),
            (LINK_LOCAL, Ip6Tables::Missing, true),
            (LINK_LOCAL, Ip6Tables::NoTable, true),
            (LINK_LOCAL, Ip6Tables::RefusesRules, false),
        ] {
            let outcome = run(&script, Some(table), tool);
            assert_eq!(
                outcome.success, starts,
                "{table:?} {tool:?}: {}",
                outcome.stderr
            );
        }
    }
}

/// An `AF_INET6` wildcard listener that leaves the IPv4 half of its port free,
/// or `None` where the host has no IPv6.
#[cfg(target_os = "linux")]
fn ipv6_only_wildcard_listener(port: u16) -> std::io::Result<Option<socket2::Socket>> {
    let bind = || -> std::io::Result<socket2::Socket> {
        let socket = socket2::Socket::new(
            socket2::Domain::IPV6,
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )?;
        socket.set_only_v6(true)?;
        socket.bind(&SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port).into())?;
        socket.listen(1)?;
        Ok(socket)
    };
    match bind() {
        Ok(socket) => Ok(Some(socket)),
        Err(err) if is_ipv6_unavailable_io_error(&err) => {
            eprintln!("skipping: this host has no IPv6 ({err})");
            Ok(None)
        }
        Err(err) => Err(err),
    }
}

#[cfg(target_os = "linux")]
fn bound_port(socket: &socket2::Socket) -> u16 {
    socket
        .local_addr()
        .expect("local address")
        .as_socket()
        .expect("IP socket")
        .port()
}

#[cfg(target_os = "linux")]
fn assert_address_in_use(error: &anyhow::Error) {
    assert_eq!(
        error
            .downcast_ref::<std::io::Error>()
            .map(std::io::Error::kind),
        Some(std::io::ErrorKind::AddrInUse),
        "{error:#}"
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_sidecar_admin_wildcard_bind_owns_the_port_in_both_families() {
    use ferrum_edge::modes::mesh::{MeshTopology, bind_mesh_admin_listener};

    let Some(probe) = ipv6_only_wildcard_listener(0).expect("probe IPv6 support") else {
        return;
    };
    drop(probe);

    let wildcard = |port| SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port);
    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let listener = bind_mesh_admin_listener(wildcard(0), MeshTopology::Sidecar, started_tx)
        .await
        .expect("dual-stack admin bind");
    started_rx.await.expect("the bind signals readiness");
    assert!(
        !socket2::SockRef::from(&listener)
            .only_v6()
            .expect("read IPV6_V6ONLY"),
        "the bind must not inherit net.ipv6.bindv6only"
    );

    // Neither half of the port can be taken by another socket.
    let port = listener.local_addr().expect("local address").port();
    for error in [
        std::net::TcpListener::bind((Ipv4Addr::UNSPECIFIED, port))
            .expect_err("the IPv4 half is owned"),
        ipv6_only_wildcard_listener(port).expect_err("the IPv6 half is owned"),
    ] {
        assert_eq!(error.kind(), std::io::ErrorKind::AddrInUse, "{error}");
    }
    drop(listener);

    // A port already held in one family is a conflict, not a one-family bind.
    let holder = ipv6_only_wildcard_listener(0)
        .expect("bind the IPv6 half")
        .expect("IPv6 is available");
    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let error = bind_mesh_admin_listener(
        wildcard(bound_port(&holder)),
        MeshTopology::Sidecar,
        started_tx,
    )
    .await
    .expect_err("the IPv6 half is taken");
    assert_address_in_use(&error);
    started_rx
        .await
        .expect_err("a failed bind must not signal readiness");
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn the_app_probe_listener_never_settles_for_one_address_family() {
    use ferrum_edge::modes::mesh::app_probe::bind_app_probe_listener;

    // Inbound capture excludes the probe port in both families, so with the
    // IPv6 half taken an IPv4-only listener would leave that half unowned.
    let Some(holder) = ipv6_only_wildcard_listener(0).expect("bind the IPv6 half") else {
        return;
    };
    let error = bind_app_probe_listener(bound_port(&holder)).expect_err("the IPv6 half is taken");
    assert_address_in_use(&error);
}
