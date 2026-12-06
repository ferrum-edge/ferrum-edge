//! Tests for admin security-related EnvConfig fields:
//! - admin_allowed_cidrs
//! - max_concurrent_requests_per_ip
//! - backend_allow_ips
//! - admin HTTP plaintext exposure classification + writable-mode hard-fail
//!
//! These tests verify default values and type semantics. Env var parsing
//! of these fields is covered by env_config_tests.rs; these focus on the
//! domain model and defaults.

use ferrum_edge::config::{
    AdminHttpExposure, BackendAllowIps, BackendEgressPolicy, EnvConfig, OperatingMode,
};

// ── FERRUM_ADMIN_ALLOWED_CIDRS ──────────────────────────────────────────────

#[test]
fn test_admin_allowed_cidrs_default_is_empty() {
    let config = EnvConfig::default();
    assert!(
        config.admin_allowed_cidrs.is_empty(),
        "Default admin_allowed_cidrs should be empty (all IPs allowed)"
    );
}

#[test]
fn test_admin_allowed_cidrs_can_hold_single_cidr() {
    let config = EnvConfig {
        admin_allowed_cidrs: "10.0.0.0/24".to_string(),
        ..Default::default()
    };
    assert_eq!(config.admin_allowed_cidrs, "10.0.0.0/24");
}

#[test]
fn test_admin_allowed_cidrs_can_hold_multiple() {
    let config = EnvConfig {
        admin_allowed_cidrs: "10.0.100.0/24,10.0.200.5,::1".to_string(),
        ..Default::default()
    };
    assert!(config.admin_allowed_cidrs.contains("10.0.100.0/24"));
    assert!(config.admin_allowed_cidrs.contains("::1"));
}

// ── FERRUM_MAX_CONCURRENT_REQUESTS_PER_IP ───────────────────────────────────

#[test]
fn test_max_concurrent_requests_per_ip_default_is_zero() {
    let config = EnvConfig::default();
    assert_eq!(
        config.max_concurrent_requests_per_ip, 0,
        "Default should be 0 (disabled)"
    );
}

#[test]
fn test_max_concurrent_requests_per_ip_can_be_set() {
    let config = EnvConfig {
        max_concurrent_requests_per_ip: 500,
        ..Default::default()
    };
    assert_eq!(config.max_concurrent_requests_per_ip, 500);
}

// ── FERRUM_BACKEND_ALLOW_IPS ────────────────────────────────────────────────

#[test]
fn test_backend_allow_ips_default_is_both() {
    let config = EnvConfig::default();
    assert_eq!(
        config.backend_allow_ips.allow_ips(),
        &BackendAllowIps::Both,
        "Default mode should be Both"
    );
}

#[test]
fn test_backend_allow_ips_variants() {
    let config_private = EnvConfig {
        backend_allow_ips: BackendEgressPolicy::from_allow_ips(BackendAllowIps::Private),
        ..Default::default()
    };
    assert_eq!(
        config_private.backend_allow_ips.allow_ips(),
        &BackendAllowIps::Private
    );

    let config_public = EnvConfig {
        backend_allow_ips: BackendEgressPolicy::from_allow_ips(BackendAllowIps::Public),
        ..Default::default()
    };
    assert_eq!(
        config_public.backend_allow_ips.allow_ips(),
        &BackendAllowIps::Public
    );

    let config_both = EnvConfig {
        backend_allow_ips: BackendEgressPolicy::from_allow_ips(BackendAllowIps::Both),
        ..Default::default()
    };
    assert_eq!(
        config_both.backend_allow_ips.allow_ips(),
        &BackendAllowIps::Both
    );
}

#[test]
fn test_backend_allow_ips_equality() {
    assert_ne!(BackendAllowIps::Private, BackendAllowIps::Public);
    assert_ne!(BackendAllowIps::Private, BackendAllowIps::Both);
    assert_ne!(BackendAllowIps::Public, BackendAllowIps::Both);
}

// ── Admin plaintext HTTP exposure classification ────────────────────────────
//
// `admin_http_exposure()` classifies the plaintext admin HTTP listener
// (FERRUM_ADMIN_HTTP_PORT) independently of mode. The writable-mode hard-fail
// (`admin_insecure_plaintext_startup_error()`) is exercised separately below.

#[test]
fn test_admin_bind_and_port_defaults() {
    // Safe-by-default management plane: admin binds to loopback, plaintext port
    // enabled, no allowlist, dev escape hatch off.
    let config = EnvConfig::default();
    assert_eq!(config.admin_http_port, 9000, "default admin HTTP port");
    assert_eq!(
        config.admin_bind_address, "127.0.0.1",
        "default admin bind is loopback (safe by default)"
    );
    assert!(
        config.admin_allowed_cidrs.is_empty(),
        "default allowlist is empty"
    );
    assert!(
        !config.allow_insecure_admin_http,
        "insecure admin escape hatch defaults off"
    );
}

#[test]
fn test_admin_http_exposure_default_is_loopback() {
    // Default 127.0.0.1:9000 is not network-exposed.
    assert_eq!(
        EnvConfig::default().admin_http_exposure(),
        AdminHttpExposure::Loopback
    );
}

#[test]
fn test_admin_http_exposure_disabled_when_port_zero() {
    let config = EnvConfig {
        admin_http_port: 0,
        admin_bind_address: "0.0.0.0".to_string(),
        ..Default::default()
    };
    assert_eq!(
        config.admin_http_exposure(),
        AdminHttpExposure::Disabled,
        "port 0 means no plaintext admin listener"
    );
}

#[test]
fn test_admin_http_exposure_loopback_is_safe() {
    // Only loopback (127.0.0.0/8, ::1) is reachable solely from within the host.
    for bind in ["127.0.0.1", "127.0.0.5", "::1"] {
        let config = EnvConfig {
            admin_bind_address: bind.to_string(),
            ..Default::default()
        };
        assert_eq!(
            config.admin_http_exposure(),
            AdminHttpExposure::Loopback,
            "{bind} should classify as loopback"
        );
    }
}

#[test]
fn test_admin_http_exposure_private_bind_is_reachable_not_safe() {
    // Codex finding: a private/VPC/link-local interface IP is reachable by other
    // hosts on that network, so it must NOT be treated as a safe loopback bind.
    for bind in [
        "10.0.0.5",
        "192.168.1.10",
        "172.16.0.9",
        "169.254.1.1",
        "fc00::5",
    ] {
        let config = EnvConfig {
            admin_bind_address: bind.to_string(),
            ..Default::default()
        };
        assert_eq!(
            config.admin_http_exposure(),
            AdminHttpExposure::ReachableUnrestricted,
            "{bind} is reachable beyond loopback and must be guarded"
        );
    }
}

#[test]
fn test_admin_http_exposure_unspecified_bind_is_reachable() {
    // 0.0.0.0 / :: ("all interfaces") with no allowlist is the unrestricted
    // posture the writable-mode guard protects against.
    for bind in ["0.0.0.0", "::"] {
        let config = EnvConfig {
            admin_bind_address: bind.to_string(),
            ..Default::default()
        };
        assert_eq!(
            config.admin_http_exposure(),
            AdminHttpExposure::ReachableUnrestricted,
            "{bind} should classify as reachable-unrestricted"
        );
    }
}

#[test]
fn test_admin_http_exposure_reachable_with_allowlist() {
    let config = EnvConfig {
        admin_bind_address: "0.0.0.0".to_string(),
        admin_allowed_cidrs: "10.0.0.0/8".to_string(),
        ..Default::default()
    };
    assert_eq!(
        config.admin_http_exposure(),
        AdminHttpExposure::ReachableAllowlisted,
        "an allowlist downgrades the reachable posture"
    );
}

#[test]
fn test_admin_http_exposure_catch_all_allowlist_is_unrestricted() {
    // Codex finding: a catch-all allowlist (a /0 CIDR) matches every source, so
    // it is no real restriction and must NOT downgrade to ReachableAllowlisted.
    for cidrs in [
        "0.0.0.0/0",
        "::/0",
        "10.0.0.0/8,0.0.0.0/0",
        "0.0.0.0/00",
        "::ffff:0.0.0.0/96", // IPv4-mapped form the filter folds to an IPv4 /0
        "0.0.0.0/1,128.0.0.0/1", // union covers all IPv4 with no literal /0
        "::/1,8000::/1",     // union covers all IPv6 with no literal /0
    ] {
        let config = EnvConfig {
            admin_bind_address: "0.0.0.0".to_string(),
            admin_allowed_cidrs: cidrs.to_string(),
            ..Default::default()
        };
        assert_eq!(
            config.admin_http_exposure(),
            AdminHttpExposure::ReachableUnrestricted,
            "catch-all allowlist {cidrs:?} must be treated as unrestricted"
        );
    }
}

#[test]
fn test_admin_http_exposure_public_routable_ip_no_allowlist() {
    let config = EnvConfig {
        admin_bind_address: "203.0.113.10".to_string(),
        ..Default::default()
    };
    assert_eq!(
        config.admin_http_exposure(),
        AdminHttpExposure::ReachableUnrestricted
    );
}

#[test]
fn test_admin_http_exposure_partial_coverage_allowlist_is_allowlisted() {
    // A genuine (partial-coverage) allowlist must NOT be treated as catch-all —
    // the union-coverage check must not over-match a half-space or a single subnet.
    for cidrs in ["0.0.0.0/1", "10.0.0.0/8,192.168.0.0/16", "::/1"] {
        let config = EnvConfig {
            admin_bind_address: "0.0.0.0".to_string(),
            admin_allowed_cidrs: cidrs.to_string(),
            ..Default::default()
        };
        assert_eq!(
            config.admin_http_exposure(),
            AdminHttpExposure::ReachableAllowlisted,
            "partial allowlist {cidrs:?} must stay ReachableAllowlisted"
        );
    }
}

// ── Writable-mode (database/cp) plaintext-admin hard-fail ───────────────────

#[test]
fn test_default_database_startup_is_safe() {
    // Done criterion: a fresh production-mode DB startup with only the defaults
    // cannot accidentally expose plaintext admin — the default loopback bind is
    // not network-reachable, so startup is permitted with no opt-in.
    let config = EnvConfig {
        mode: OperatingMode::Database,
        ..Default::default()
    };
    assert_eq!(config.admin_http_exposure(), AdminHttpExposure::Loopback);
    assert!(
        config.admin_insecure_plaintext_startup_error().is_none(),
        "default (loopback) database admin must start without any opt-in"
    );
}

#[test]
fn test_database_mode_rejects_explicit_public_plaintext_admin() {
    // Operator explicitly moves admin to a public plaintext bind with no
    // allowlist / TLS / opt-in → must refuse to start.
    let config = EnvConfig {
        mode: OperatingMode::Database,
        admin_bind_address: "0.0.0.0".to_string(),
        ..Default::default()
    };
    let err = config
        .admin_insecure_plaintext_startup_error()
        .expect("explicit public plaintext admin in database mode must hard-fail");
    assert!(
        err.contains("FERRUM_ADMIN_ALLOWED_CIDRS"),
        "error should point at the allowlist remediation: {err}"
    );
    assert!(
        err.contains("FERRUM_ALLOW_INSECURE_ADMIN_HTTP"),
        "error should mention the dev escape hatch: {err}"
    );
    assert!(
        err.contains("FERRUM_ADMIN_HTTP_PORT=0"),
        "error should mention disabling plaintext: {err}"
    );
}

#[test]
fn test_cp_mode_rejects_explicit_public_plaintext_admin() {
    let config = EnvConfig {
        mode: OperatingMode::ControlPlane,
        admin_bind_address: "0.0.0.0".to_string(),
        ..Default::default()
    };
    assert!(
        config.admin_insecure_plaintext_startup_error().is_some(),
        "explicit public plaintext admin in cp mode must hard-fail"
    );
}

#[test]
fn test_escape_hatch_allows_public_plaintext_admin() {
    // FERRUM_ALLOW_INSECURE_ADMIN_HTTP=true is the explicit dev opt-in: the
    // posture is still ReachableUnrestricted, but startup is permitted.
    let config = EnvConfig {
        mode: OperatingMode::Database,
        admin_bind_address: "0.0.0.0".to_string(),
        allow_insecure_admin_http: true,
        ..Default::default()
    };
    assert_eq!(
        config.admin_http_exposure(),
        AdminHttpExposure::ReachableUnrestricted,
        "escape hatch does not change the exposure classification"
    );
    assert!(
        config.admin_insecure_plaintext_startup_error().is_none(),
        "escape hatch permits startup"
    );
}

#[test]
fn test_database_mode_rejects_private_interface_plaintext_admin() {
    // Codex finding: binding the writable admin to a private/VPC interface IP
    // (reachable across the LAN) with no allowlist must be guarded just like a
    // 0.0.0.0 bind — it is not a safe loopback posture.
    let config = EnvConfig {
        mode: OperatingMode::Database,
        admin_bind_address: "10.0.0.5".to_string(),
        ..Default::default()
    };
    assert!(
        config.admin_insecure_plaintext_startup_error().is_some(),
        "private-interface plaintext admin in database mode must hard-fail"
    );
}

#[test]
fn test_loopback_bind_allows_database_startup() {
    let config = EnvConfig {
        mode: OperatingMode::Database,
        admin_bind_address: "127.0.0.1".to_string(),
        ..Default::default()
    };
    assert!(
        config.admin_insecure_plaintext_startup_error().is_none(),
        "loopback admin bind is safe without any opt-in"
    );
}

#[test]
fn test_allowlist_allows_public_database_startup() {
    let config = EnvConfig {
        mode: OperatingMode::Database,
        admin_bind_address: "0.0.0.0".to_string(),
        admin_allowed_cidrs: "10.0.0.0/8,127.0.0.1".to_string(),
        ..Default::default()
    };
    assert!(
        config.admin_insecure_plaintext_startup_error().is_none(),
        "an allowlist satisfies the writable-mode guard"
    );
}

#[test]
fn test_catch_all_allowlist_does_not_satisfy_database_guard() {
    // A /0 allowlist is no protection, so it must NOT permit a public plaintext
    // admin startup in database mode.
    let config = EnvConfig {
        mode: OperatingMode::Database,
        admin_bind_address: "0.0.0.0".to_string(),
        admin_allowed_cidrs: "0.0.0.0/0".to_string(),
        ..Default::default()
    };
    assert!(
        config.admin_insecure_plaintext_startup_error().is_some(),
        "a catch-all /0 allowlist must not satisfy the writable-mode guard"
    );
}

#[test]
fn test_union_coverage_allowlist_does_not_satisfy_database_guard() {
    // A union of CIDRs covering all of IPv4 (no literal /0) is also no
    // protection and must hard-fail in database mode.
    let config = EnvConfig {
        mode: OperatingMode::Database,
        admin_bind_address: "0.0.0.0".to_string(),
        admin_allowed_cidrs: "0.0.0.0/1,128.0.0.0/1".to_string(),
        ..Default::default()
    };
    assert!(
        config.admin_insecure_plaintext_startup_error().is_some(),
        "a full-coverage CIDR union must not satisfy the writable-mode guard"
    );
}

#[test]
fn test_unrestricted_refusal_names_the_actual_allowlist_gap() {
    // Issue #7576: an operator who DID set a catch-all allowlist must not be
    // told there is no allowlist; the refusal must say it is too broad.
    let unset = EnvConfig {
        mode: OperatingMode::Database,
        admin_bind_address: "0.0.0.0".to_string(),
        ..Default::default()
    };
    let err = unset.admin_insecure_plaintext_startup_error().unwrap();
    assert!(
        err.contains("with no FERRUM_ADMIN_ALLOWED_CIDRS allowlist"),
        "unset allowlist must be reported as missing: {err}"
    );

    for cidrs in ["0.0.0.0/0", "::/0", "0.0.0.0/1,128.0.0.0/1"] {
        let config = EnvConfig {
            mode: OperatingMode::Database,
            admin_bind_address: "0.0.0.0".to_string(),
            admin_allowed_cidrs: cidrs.to_string(),
            ..Default::default()
        };
        let err = config.admin_insecure_plaintext_startup_error().unwrap();
        assert!(
            !err.contains("no FERRUM_ADMIN_ALLOWED_CIDRS allowlist"),
            "{cidrs}: a set allowlist must not be reported as missing: {err}"
        );
        assert!(
            err.contains("covers an entire address family")
                && err.contains("does not count as a restriction"),
            "{cidrs}: refusal must say the allowlist is too broad: {err}"
        );
        // Startup prints the refusal through the diagnostic sanitizer, which
        // withholds quoted spans: the explanation and every remedy must survive.
        let rendered = ferrum_edge::startup::sanitize_startup_cause(&err, &[]);
        for kept in [
            "does not count as a restriction, whichever family the listener uses",
            "served in cleartext",
            "(1) bind admin to loopback",
            "(2) restrict callers",
            "include 127.0.0.1/32 so a local ferrum-edge health probe still connects",
            "(3) serve admin over TLS",
            "(4) for local development only",
        ] {
            assert!(
                rendered.contains(kept),
                "{cidrs}: {kept:?} lost: {rendered}"
            );
        }
    }
    let rendered = ferrum_edge::startup::sanitize_startup_cause(&err, &[]);
    assert!(
        rendered.contains("with no FERRUM_ADMIN_ALLOWED_CIDRS allowlist")
            && rendered.contains("(4) for local development only"),
        "{rendered}"
    );
}

#[test]
fn test_allowlist_without_probe_source_is_flagged_for_local_health_probe() {
    // Issue #7576: with a wildcard bind, `ferrum-edge health` (the image
    // HEALTHCHECK) connects from loopback, which the allowlist must admit.
    // (bind, allowlist, expected refused source in display form)
    type Case = (&'static str, &'static str, Option<&'static str>);
    let cases: [Case; 15] = [
        // Private ranges only: the IPv4 probe is refused.
        (
            "0.0.0.0",
            "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16",
            Some("127.0.0.1"),
        ),
        ("0.0.0.0", "10.0.0.0/8,127.0.0.1/32", None),
        ("0.0.0.0", "10.0.0.0/8,127.0.0.0/8", None),
        // An IPv4 peer never matches an IPv6 rule.
        ("0.0.0.0", "::/80", Some("127.0.0.1")),
        // IPv6 wildcard: the CLI probes ::1.
        ("::", "10.0.0.0/8,127.0.0.1/32", Some("::1")),
        ("::", "fd00::/8,::1/128", None),
        // IPv4-mapped wildcard: the probe arrives as ::ffff:127.0.0.1, which an
        // IPv4 rule or an IPv6 rule covering the mapped range admits.
        ("::ffff:0.0.0.0", "10.0.0.0/8", Some("127.0.0.1")),
        ("::ffff:0.0.0.0", "10.0.0.0/8,127.0.0.1/32", None),
        ("::ffff:0.0.0.0", "::/80", None),
        // A specific bind: the OS picks the source, so nothing is predicted.
        ("10.0.0.5", "10.1.0.0/16", None),
        ("127.0.0.2", "10.0.0.0/8", None),
        ("::ffff:10.0.0.5", "10.1.0.0/16", None),
        // No allowlist: nothing is filtered.
        ("0.0.0.0", "", None),
        // An invalid list or bind is reported by validation, not here.
        ("0.0.0.0", "not-a-cidr", None),
        ("not-an-ip", "10.0.0.0/8", None),
    ];
    for (bind, cidrs, expected) in cases {
        let config = EnvConfig {
            mode: OperatingMode::Database,
            admin_bind_address: bind.to_string(),
            admin_allowed_cidrs: cidrs.to_string(),
            ..Default::default()
        };
        assert_eq!(
            config
                .admin_allowlist_refused_health_probe()
                .map(|source| source.to_string()),
            expected.map(str::to_string),
            "bind={bind} cidrs={cidrs}"
        );
    }
}

#[test]
fn test_health_probe_warning_follows_the_listener_the_probe_uses() {
    // Issue #7576: warn only when the admin listener `ferrum-edge health`
    // would connect to is actually served.
    let base = || EnvConfig {
        mode: OperatingMode::Database,
        admin_bind_address: "0.0.0.0".to_string(),
        admin_allowed_cidrs: "10.0.0.0/8".to_string(),
        ..Default::default()
    };
    let flagged = |config: &EnvConfig| config.admin_allowlist_refused_health_probe().is_some();

    for mode in [
        OperatingMode::Database,
        OperatingMode::File,
        OperatingMode::ControlPlane,
        OperatingMode::DataPlane,
        OperatingMode::Mesh,
    ] {
        let config = EnvConfig {
            mode: mode.clone(),
            ..base()
        };
        assert!(flagged(&config), "{mode:?} serves plaintext admin");
    }
    // Modes without an admin listener.
    for mode in [OperatingMode::Injector, OperatingMode::Migrate] {
        let config = EnvConfig {
            mode: mode.clone(),
            ..base()
        };
        assert!(!flagged(&config), "{mode:?}");
    }
    // Node-agent admin is opt-in.
    let node_agent = EnvConfig {
        mode: OperatingMode::NodeAgent,
        ..base()
    };
    assert!(!flagged(&node_agent), "node-agent admin disabled");
    assert!(
        flagged(&EnvConfig {
            node_agent_admin_enabled: true,
            ..node_agent
        }),
        "node-agent admin enabled"
    );

    // Plaintext disabled and no HTTPS listener: the probe has nothing to
    // reach, so adding a CIDR would not help.
    let disabled = EnvConfig {
        admin_http_port: 0,
        ..base()
    };
    assert!(!flagged(&disabled), "both admin listeners disabled");
    assert!(
        !flagged(&EnvConfig {
            admin_https_port: 0,
            admin_tls_cert_path: Some("/tls/admin.crt".to_string()),
            admin_tls_key_path: Some("/tls/admin.key".to_string()),
            ..disabled.clone()
        }),
        "HTTPS port 0 disables the TLS listener"
    );
    // TLS-only admin: the CLI probes the HTTPS listener, still filtered.
    assert!(
        flagged(&EnvConfig {
            admin_tls_cert_path: Some("/tls/admin.crt".to_string()),
            admin_tls_key_path: Some("/tls/admin.key".to_string()),
            ..disabled
        }),
        "TLS-only admin listener"
    );
}

#[test]
fn test_refusal_loopback_advice_matches_the_bind() {
    // Issue #7576 review: loopback advice applies to wildcard binds only; a
    // specific bind is probed at that address from a source the OS picks.
    let refusal = |bind: &str| {
        EnvConfig {
            mode: OperatingMode::Database,
            admin_bind_address: bind.to_string(),
            ..Default::default()
        }
        .admin_insecure_plaintext_startup_error()
        .unwrap()
    };
    assert!(refusal("0.0.0.0").contains("include 127.0.0.1/32"));
    assert!(refusal("::ffff:0.0.0.0").contains("include 127.0.0.1/32"));
    assert!(refusal("::").contains("include ::1/128"));
    let specific = refusal("10.0.0.5");
    assert!(
        specific.contains("the OS picks the source") && !specific.contains("127.0.0.1/32"),
        "{specific}"
    );
    for bind in ["0.0.0.0", "::", "10.0.0.5"] {
        let rendered = ferrum_edge::startup::sanitize_startup_cause(refusal(bind), &[]);
        assert!(
            rendered.contains("health probe")
                && rendered.contains("(3) serve admin over TLS")
                && rendered.contains("(4) for local development only"),
            "{bind}: {rendered}"
        );
    }
}

#[test]
fn test_read_only_database_admin_is_hard_failed_when_plaintext_unrestricted() {
    // FERRUM_ADMIN_READ_ONLY=true blocks mutations, but it does not protect
    // sensitive read endpoints or bearer tokens sent to a plaintext listener.
    for mode in [OperatingMode::Database, OperatingMode::ControlPlane] {
        let config = EnvConfig {
            mode: mode.clone(),
            admin_bind_address: "0.0.0.0".to_string(),
            admin_read_only: true,
            ..Default::default()
        };
        assert_eq!(
            config.admin_http_exposure(),
            AdminHttpExposure::ReachableUnrestricted,
            "exposure classification is unchanged by read-only"
        );
        assert!(
            config.admin_insecure_plaintext_startup_error().is_some(),
            "{mode:?} with FERRUM_ADMIN_READ_ONLY=true still needs loopback, TLS-only admin, an effective allowlist, or the dev opt-in"
        );
    }
}

#[test]
fn test_admin_http_port_zero_allows_public_database_startup() {
    let config = EnvConfig {
        mode: OperatingMode::Database,
        admin_bind_address: "0.0.0.0".to_string(),
        admin_http_port: 0,
        ..Default::default()
    };
    assert!(
        config.admin_insecure_plaintext_startup_error().is_none(),
        "disabling the plaintext listener satisfies the guard"
    );
}

#[test]
fn test_readonly_modes_are_not_hard_failed_on_public_plaintext() {
    // file/dp/mesh admin surfaces are read-only; they are warned (in main.rs),
    // not failed, even with an explicit public plaintext posture.
    for mode in [
        OperatingMode::File,
        OperatingMode::DataPlane,
        OperatingMode::Mesh,
    ] {
        let config = EnvConfig {
            mode: mode.clone(),
            admin_bind_address: "0.0.0.0".to_string(),
            ..Default::default()
        };
        assert!(
            config.admin_insecure_plaintext_startup_error().is_none(),
            "{mode:?} is read-only and must not hard-fail on plaintext admin"
        );
    }
}

#[test]
fn test_node_agent_allowlist_only_admin_is_probed_as_a_wildcard_bind() {
    // Issue #7576 review: node-agent admin with only an allowlist binds
    // 0.0.0.0 while FERRUM_ADMIN_BIND_ADDRESS (unset) keeps its 127.0.0.1
    // default, which is where the bare health command connects. The settings
    // come from an isolated lookup, as startup's environment-then-file lookup
    // would return them, so no ambient environment or settings file matters.
    use ferrum_edge::modes::node_agent::node_agent_effective_admin_bind;
    use std::collections::HashMap;

    let settings = |pairs: &[(&str, &str)]| -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(key, value)| (key.to_string(), value.to_string()))
            .collect()
    };
    let lookup = |map: &HashMap<String, String>| {
        let map = map.clone();
        move |key: &str| map.get(key).cloned()
    };
    let node_agent = |cidrs: &str| EnvConfig {
        mode: OperatingMode::NodeAgent,
        node_agent_admin_enabled: true,
        admin_allowed_cidrs: cidrs.to_string(),
        ..Default::default()
    };

    // Allowlist only, bind unset: the listener binds 0.0.0.0.
    let allowlist_only = settings(&[("FERRUM_ADMIN_ALLOWED_CIDRS", "10.0.0.0/8")]);
    assert_eq!(
        node_agent_effective_admin_bind("127.0.0.1", lookup(&allowlist_only)),
        "0.0.0.0"
    );
    let config = node_agent("10.0.0.0/8");
    assert_eq!(config.admin_bind_address, "127.0.0.1");
    let warning = config
        .admin_health_probe_startup_warning_with(lookup(&allowlist_only))
        .expect("allowlist without loopback refuses the probe");
    assert!(
        warning.contains("does not admit 127.0.0.1")
            && warning.contains("Add 127.0.0.1/32 to FERRUM_ADMIN_ALLOWED_CIDRS"),
        "{warning}"
    );
    assert!(!warning.contains("FERRUM_ADMIN_BIND_ADDRESS"), "{warning}");

    let with_loopback = settings(&[("FERRUM_ADMIN_ALLOWED_CIDRS", "10.0.0.0/8,127.0.0.1/32")]);
    assert_eq!(
        node_agent("10.0.0.0/8,127.0.0.1/32")
            .admin_health_probe_startup_warning_with(lookup(&with_loopback)),
        None
    );

    // An explicit specific bind is kept, and the OS picks the probe's source.
    let explicit = settings(&[
        ("FERRUM_ADMIN_ALLOWED_CIDRS", "10.0.0.0/8"),
        ("FERRUM_ADMIN_BIND_ADDRESS", "10.0.0.5"),
    ]);
    assert_eq!(
        node_agent_effective_admin_bind("10.0.0.5", lookup(&explicit)),
        "10.0.0.5"
    );
    let explicit_config = EnvConfig {
        admin_bind_address: "10.0.0.5".to_string(),
        ..node_agent("10.0.0.0/8")
    };
    assert_eq!(
        explicit_config.admin_health_probe_startup_warning_with(lookup(&explicit)),
        None
    );

    // Other modes use FERRUM_ADMIN_BIND_ADDRESS as is: its loopback default is
    // a specific bind, so no warning; a wildcard bind is warned about.
    let database = EnvConfig {
        mode: OperatingMode::Database,
        admin_allowed_cidrs: "10.0.0.0/8".to_string(),
        ..Default::default()
    };
    assert_eq!(
        database.admin_health_probe_startup_warning_with(lookup(&allowlist_only)),
        None
    );
    let database_wildcard = EnvConfig {
        admin_bind_address: "0.0.0.0".to_string(),
        ..database
    };
    assert!(
        database_wildcard
            .admin_health_probe_startup_warning_with(lookup(&allowlist_only))
            .is_some_and(|warning| warning.contains("does not admit 127.0.0.1"))
    );
}
