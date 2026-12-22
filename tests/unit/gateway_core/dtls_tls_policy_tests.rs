//! The gateway TLS policy on DTLS surfaces (issue #4507).
//!
//! `FERRUM_TLS_MIN_VERSION`, `FERRUM_TLS_MAX_VERSION`, `FERRUM_TLS_CIPHER_SUITES`
//! and `FERRUM_TLS_KEY_EXCHANGE_GROUPS` are documented as applying "inbound + outbound".
//! Before #4507 the DTLS builders never received the parsed `TlsPolicy`, so a
//! `udp` + `dtls` proxy kept accepting DTLS 1.2 with the DTLS stack's full
//! default suite list under `FERRUM_TLS_MIN_VERSION=1.3`.
//!
//! These tests read the policy through `TlsPolicy::from_env_config` — the same
//! constructor every rustls listener uses — so the DTLS mapping can never drift
//! from what the rest of the gateway enforces. No process environment is read:
//! `EnvConfig` fields are set directly, so no env lock is required.

use dimpl::crypto::{Dtls12CipherSuite, Dtls13CipherSuite, NamedGroup};
use ferrum_edge::config::env_config::EnvConfig;
use ferrum_edge::config::types::{BackendScheme, Proxy};
use ferrum_edge::dtls::{DtlsSuitePolicy, build_frontend_dtls_config, check_backend_dtls_policy};
use ferrum_edge::tls::TlsPolicy;

fn policy(min: &str, max: &str, suites: Option<&str>) -> TlsPolicy {
    let env = EnvConfig {
        tls_min_version: min.to_string(),
        tls_max_version: max.to_string(),
        tls_cipher_suites: suites.map(str::to_string),
        ..EnvConfig::default()
    };
    TlsPolicy::from_env_config(&env).expect("policy must parse")
}

fn map(min: &str, max: &str, suites: Option<&str>) -> DtlsSuitePolicy {
    DtlsSuitePolicy::from_tls_policy(&policy(min, max, suites), "frontend DTLS listener")
        .expect("policy must map onto the DTLS stack")
}

fn policy_with_groups(groups: &str) -> TlsPolicy {
    let env = EnvConfig {
        tls_curves: Some(groups.to_string()),
        ..EnvConfig::default()
    };
    TlsPolicy::from_env_config(&env).expect("policy must parse")
}

/// An ECDSA P-256 server identity written to disk, the only key type the DTLS
/// stack accepts.
struct DtlsIdentity {
    _dir: tempfile::TempDir,
    cert_path: String,
    key_path: String,
}

fn dtls_identity() -> DtlsIdentity {
    let dir = tempfile::TempDir::new().expect("temp dir");
    let key_pair =
        rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("generate P-256 key");
    let cert = rcgen::CertificateParams::new(vec!["localhost".to_string()])
        .expect("certificate params")
        .self_signed(&key_pair)
        .expect("self-sign");
    let cert_path = dir.path().join("cert.pem");
    let key_path = dir.path().join("key.pem");
    std::fs::write(&cert_path, cert.pem()).expect("write cert");
    std::fs::write(&key_path, key_pair.serialize_pem()).expect("write key");
    DtlsIdentity {
        cert_path: cert_path.to_string_lossy().into_owned(),
        key_path: key_path.to_string_lossy().into_owned(),
        _dir: dir,
    }
}

#[test]
fn default_policy_keeps_both_dtls_versions_with_the_ecdsa_aead_suites() {
    let mapped = map("1.2", "1.3", None);

    // The defaults name both ECDHE-ECDSA-* and ECDHE-RSA-* TLS 1.2 suites. The
    // RSA-authenticated ones have no DTLS counterpart (the DTLS stack
    // authenticates with ECDSA certificates only), so only the ECDSA ones
    // survive — and their presence is what keeps that exclusion from being a
    // capability loss.
    let mut dtls12: Vec<u16> = mapped
        .dtls12_cipher_suites()
        .iter()
        .map(Dtls12CipherSuite::as_u16)
        .collect();
    dtls12.sort_unstable();
    assert_eq!(
        dtls12,
        vec![0xC02B, 0xC02C, 0xCCA9],
        "the default policy must admit exactly the ECDSA AEAD DTLS 1.2 suites"
    );
    assert!(
        !mapped.dtls13_cipher_suites().is_empty(),
        "DTLS 1.3 must stay enabled under the default policy"
    );
    assert!(
        mapped.kx_groups().contains(&NamedGroup::X25519),
        "the default curve selection must reach the DTLS stack"
    );
}

#[test]
fn min_version_1_3_disables_dtls_1_2() {
    let mapped = map("1.3", "1.3", None);
    assert!(
        mapped.dtls12_cipher_suites().is_empty(),
        "FERRUM_TLS_MIN_VERSION=1.3 must leave no DTLS 1.2 suite"
    );
    assert!(
        !mapped.dtls13_cipher_suites().is_empty(),
        "DTLS 1.3 must remain usable"
    );
}

#[test]
fn max_version_1_2_disables_dtls_1_3() {
    let mapped = map("1.2", "1.2", None);
    assert!(
        mapped.dtls13_cipher_suites().is_empty(),
        "FERRUM_TLS_MAX_VERSION=1.2 must leave no DTLS 1.3 suite"
    );
    assert!(
        !mapped.dtls12_cipher_suites().is_empty(),
        "DTLS 1.2 must remain usable"
    );
}

#[test]
fn a_restricted_cipher_suite_list_maps_to_exactly_that_subset() {
    let mapped = map(
        "1.2",
        "1.3",
        Some("TLS_AES_128_GCM_SHA256,ECDHE-ECDSA-AES128-GCM-SHA256"),
    );
    assert_eq!(
        mapped.dtls12_cipher_suites().to_vec(),
        vec![Dtls12CipherSuite::ECDHE_ECDSA_AES128_GCM_SHA256],
        "only the named DTLS 1.2 suite may be offered"
    );
    assert_eq!(
        mapped.dtls13_cipher_suites().to_vec(),
        vec![Dtls13CipherSuite::AES_128_GCM_SHA256],
        "only the named DTLS 1.3 suite may be offered"
    );
}

#[test]
fn an_rsa_only_tls12_selection_is_a_startup_error_not_a_silent_drop() {
    // `ECDHE-RSA-*` has no DTLS counterpart. Dropping it beside an ECDSA
    // sibling costs nothing, but a selection made ENTIRELY of RSA-auth TLS 1.2
    // suites would silently lose DTLS 1.2 altogether — so it is refused.
    let policy = policy(
        "1.2",
        "1.3",
        Some("TLS_AES_128_GCM_SHA256,ECDHE-RSA-AES128-GCM-SHA256"),
    );
    let error = DtlsSuitePolicy::from_tls_policy(&policy, "frontend DTLS listener")
        .expect_err("an RSA-only TLS 1.2 selection must be refused on a DTLS surface");
    let rendered = error.to_string();
    assert!(
        rendered.contains("ECDHE-RSA-AES128-GCM-SHA256"),
        "the refusal must name the suite: {rendered}"
    );
    assert!(
        rendered.contains("frontend DTLS listener"),
        "the refusal must name the DTLS surface: {rendered}"
    );
}

#[test]
fn an_rsa_suite_beside_its_ecdsa_sibling_is_admitted() {
    let mapped = map(
        "1.2",
        "1.2",
        Some("ECDHE-RSA-AES128-GCM-SHA256,ECDHE-ECDSA-AES128-GCM-SHA256"),
    );
    assert_eq!(
        mapped.dtls12_cipher_suites().to_vec(),
        vec![Dtls12CipherSuite::ECDHE_ECDSA_AES128_GCM_SHA256],
        "the ECDSA sibling carries the selection; the RSA name is inapplicable to DTLS"
    );
}

#[test]
fn a_tls13_only_suite_list_with_tls12_enabled_still_serves_dtls_13() {
    // Naming only TLS 1.3 suites leaves rustls with no TLS 1.2 suites either,
    // so DTLS mirrors it rather than refusing.
    let mapped = map("1.2", "1.3", Some("TLS_AES_256_GCM_SHA384"));
    assert!(mapped.dtls12_cipher_suites().is_empty());
    assert_eq!(
        mapped.dtls13_cipher_suites().to_vec(),
        vec![Dtls13CipherSuite::AES_256_GCM_SHA384]
    );
}

#[test]
fn a_policy_with_no_usable_dtls_suite_is_refused() {
    // TLS 1.3 only, but the only named suite is a TLS 1.2 one: nothing is left
    // for either DTLS version.
    let policy = policy("1.3", "1.3", Some("ECDHE-ECDSA-AES128-GCM-SHA256"));
    let error = DtlsSuitePolicy::from_tls_policy(&policy, "backend DTLS client for proxy 'p1'")
        .expect_err("a policy with no usable DTLS suite must be refused");
    assert!(
        error
            .to_string()
            .contains("backend DTLS client for proxy 'p1'"),
        "the refusal must name the DTLS surface: {error}"
    );
}

#[test]
fn the_built_frontend_config_reports_no_dtls_1_2_suites_under_min_version_1_3() {
    let identity = dtls_identity();
    let policy = policy("1.3", "1.3", None);
    let built = build_frontend_dtls_config(
        &identity.cert_path,
        &identity.key_path,
        None,
        &[],
        Some(&policy),
    )
    .expect("build frontend DTLS config under a 1.3-only policy");
    assert_eq!(
        built.dimpl_config.dtls12_cipher_suites().count(),
        0,
        "a 1.3-only policy must leave the listener with no negotiable DTLS 1.2 suite"
    );
    assert!(
        built.dimpl_config.dtls13_cipher_suites().count() > 0,
        "DTLS 1.3 must remain negotiable"
    );
}

#[test]
fn the_built_frontend_config_offers_only_the_selected_suites() {
    let identity = dtls_identity();
    let policy = policy(
        "1.2",
        "1.3",
        Some("TLS_AES_128_GCM_SHA256,ECDHE-ECDSA-AES128-GCM-SHA256"),
    );
    let built = build_frontend_dtls_config(
        &identity.cert_path,
        &identity.key_path,
        None,
        &[],
        Some(&policy),
    )
    .expect("build frontend DTLS config under a restricted suite policy");
    let dtls12: Vec<u16> = built
        .dimpl_config
        .dtls12_cipher_suites()
        .map(|cs| cs.suite().as_u16())
        .collect();
    assert_eq!(dtls12, vec![0xC02B], "only ECDHE-ECDSA-AES128-GCM-SHA256");
    let dtls13: Vec<u16> = built
        .dimpl_config
        .dtls13_cipher_suites()
        .map(|cs| cs.suite().as_u16())
        .collect();
    assert_eq!(dtls13, vec![0x1301], "only TLS_AES_128_GCM_SHA256");
}

#[test]
fn an_unpoliced_build_keeps_the_dtls_stack_defaults() {
    let identity = dtls_identity();
    let built =
        build_frontend_dtls_config(&identity.cert_path, &identity.key_path, None, &[], None)
            .expect("build frontend DTLS config without a policy");
    assert!(
        built.dimpl_config.dtls12_cipher_suites().count() > 0
            && built.dimpl_config.dtls13_cipher_suites().count() > 0,
        "no policy means the DTLS stack's own defaults, unchanged"
    );
}

// ── The post-quantum hybrid group (issue #8097) ─────────────────────────────

#[test]
fn the_hybrid_group_is_skipped_beside_classical_groups() {
    let mapped = DtlsSuitePolicy::from_tls_policy(
        &policy_with_groups("X25519MLKEM768,secp384r1,X25519"),
        "frontend DTLS listener",
    )
    .expect("the classical groups keep DTLS usable");
    assert_eq!(
        mapped.kx_groups().to_vec(),
        vec![NamedGroup::Secp384r1, NamedGroup::X25519],
        "the classical groups keep the configured order"
    );

    let identity = dtls_identity();
    build_frontend_dtls_config(
        &identity.cert_path,
        &identity.key_path,
        None,
        &[],
        Some(&policy_with_groups("X25519MLKEM768,X25519")),
    )
    .expect("a DTLS listener must build beside a hybrid-enabled TLS policy");
}

#[test]
fn a_hybrid_only_list_is_refused_for_dtls() {
    let error = DtlsSuitePolicy::from_tls_policy(
        &policy_with_groups("X25519MLKEM768"),
        "frontend DTLS listener",
    )
    .expect_err("DTLS would have no key exchange left")
    .to_string();
    for expected in [
        "FERRUM_TLS_KEY_EXCHANGE_GROUPS",
        "X25519MLKEM768",
        "frontend DTLS listener",
        "secp256r1",
    ] {
        assert!(error.contains(expected), "{error}");
    }
}

#[test]
fn only_a_proxy_that_originates_dtls_is_held_to_the_dtls_mapping() {
    let hybrid_only = policy_with_groups("X25519MLKEM768");
    let proxy = |scheme: &str, passthrough: bool| -> Proxy {
        serde_json::from_value(serde_json::json!({
            "id": "game",
            "listen_port": 5684,
            "backend_scheme": scheme,
            "backend_host": "127.0.0.1",
            "backend_port": 5685,
            "passthrough": passthrough,
        }))
        .expect("stream proxy")
    };

    let dtls = proxy("dtls", false);
    assert_eq!(dtls.effective_scheme(), BackendScheme::Dtls);
    let error = check_backend_dtls_policy(&dtls, &hybrid_only)
        .expect_err("the DTLS backend could never be dialled")
        .to_string();
    assert!(
        error.contains("backend DTLS client for proxy 'game'"),
        "{error}"
    );

    check_backend_dtls_policy(&dtls, &policy_with_groups("X25519MLKEM768,X25519"))
        .expect("a classical group remains");
    check_backend_dtls_policy(&proxy("dtls", true), &hybrid_only)
        .expect("passthrough relays the client's own DTLS");
    check_backend_dtls_policy(&proxy("udp", false), &hybrid_only).expect("no DTLS backend");
    check_backend_dtls_policy(&proxy("tcps", false), &hybrid_only).expect("not a DTLS backend");
}

#[test]
fn the_skipped_hybrid_group_is_logged_once_per_process() {
    // The once-guard is process-wide and sibling tests trip it, so observe it
    // in a child process that runs only this test.
    const CHILD: &str = "UNIT_TEST_DTLS_HYBRID_LOG_CHILD";
    const TEST_NAME: &str = "unit::gateway_core::dtls_tls_policy_tests::\
         the_skipped_hybrid_group_is_logged_once_per_process";
    if std::env::var_os(CHILD).is_none() {
        let output = std::process::Command::new(
            std::env::current_exe().expect("resolve unit test executable"),
        )
        .env(CHILD, "1")
        .args(["--exact", TEST_NAME, "--nocapture"])
        .output()
        .expect("run the isolated test");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "{output:?}"
        );
        return;
    }

    #[derive(Clone, Default)]
    struct Logs(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Logs {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let classical = policy_with_groups("X25519,secp256r1");
    let hybrid = policy_with_groups("X25519MLKEM768,X25519");
    let logs = Logs::default();
    let writer = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .json()
        .with_max_level(tracing::Level::WARN)
        .with_writer(move || writer.clone())
        .finish();
    crate::diagnostic_test_interest::ensure_interest_floor();
    let lines = || {
        String::from_utf8(logs.0.lock().unwrap().clone())
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect::<Vec<_>>()
    };
    tracing::subscriber::with_default(subscriber, || {
        DtlsSuitePolicy::from_tls_policy(&classical, "frontend DTLS listener").expect("maps");
        assert!(lines().is_empty(), "nothing was skipped: {:?}", lines());
        for surface in ["frontend DTLS listener", "backend DTLS client", "reload"] {
            DtlsSuitePolicy::from_tls_policy(&hybrid, surface).expect("maps");
        }
    });
    let lines = lines();
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(
        lines[0].contains("X25519MLKEM768") && lines[0].contains("FERRUM_TLS_KEY_EXCHANGE_GROUPS"),
        "{lines:?}"
    );
}
