//! EnvConfig admission: admin vs CP/DP JWT secrets must be distinct when both
//! are configured. Issuer defaults do not domain-separate identical HMAC keys.

use ferrum_edge::config::{EnvConfig, OperatingMode};

use crate::unit::env_lock::with_env_vars;

const SHARED_SECRET: &str = "shared-hmac-secret-32-chars-min!!";
const ADMIN_SECRET: &str = "admin-secret-padding-32-chars!!!";
const CP_DP_SECRET: &str = "grpc-secret-padding-32-char-min!";

fn assert_equal_secret_rejection(error: &str) {
    assert!(
        error.contains("FERRUM_ADMIN_JWT_SECRET"),
        "error must name FERRUM_ADMIN_JWT_SECRET: {error}"
    );
    assert!(
        error.contains("FERRUM_CP_DP_GRPC_JWT_SECRET"),
        "error must name FERRUM_CP_DP_GRPC_JWT_SECRET: {error}"
    );
    assert!(
        error.contains("distinct"),
        "error must require distinct secrets: {error}"
    );
    assert!(
        !error.contains(SHARED_SECRET),
        "error must not echo either secret value: {error}"
    );
}

#[test]
fn cp_mode_rejects_identical_admin_and_cp_dp_jwt_secrets() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "cp"),
            ("FERRUM_ADMIN_JWT_SECRET", SHARED_SECRET),
            ("FERRUM_DB_TYPE", "postgres"),
            ("FERRUM_DB_URL", "postgres://localhost/ferrum"),
            ("FERRUM_CP_GRPC_LISTEN_ADDR", "0.0.0.0:50051"),
            ("FERRUM_CP_DP_GRPC_JWT_SECRET", SHARED_SECRET),
            ("FERRUM_CP_DP_GRPC_ALLOW_PLAINTEXT", "true"),
            ("FERRUM_K8S_CONTROLLER_ENABLED", "false"),
        ],
        || {
            let error = EnvConfig::from_env().expect_err("identical secrets must fail closed");
            assert_equal_secret_rejection(&error);
        },
    );
}

#[test]
fn cp_mode_accepts_distinct_admin_and_cp_dp_jwt_secrets() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "cp"),
            ("FERRUM_ADMIN_JWT_SECRET", ADMIN_SECRET),
            ("FERRUM_DB_TYPE", "postgres"),
            ("FERRUM_DB_URL", "postgres://localhost/ferrum"),
            ("FERRUM_CP_GRPC_LISTEN_ADDR", "0.0.0.0:50051"),
            ("FERRUM_CP_DP_GRPC_JWT_SECRET", CP_DP_SECRET),
            ("FERRUM_CP_DP_GRPC_ALLOW_PLAINTEXT", "true"),
            ("FERRUM_K8S_CONTROLLER_ENABLED", "false"),
        ],
        || {
            let config = EnvConfig::from_env().expect("distinct secrets must be accepted");
            assert_eq!(config.mode, OperatingMode::ControlPlane);
            assert_eq!(config.admin_jwt_secret.as_deref(), Some(ADMIN_SECRET));
            assert_eq!(config.cp_dp_grpc_jwt_secret.as_deref(), Some(CP_DP_SECRET));
        },
    );
}

#[test]
fn dp_mode_rejects_identical_admin_and_cp_dp_jwt_secrets() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "dp"),
            ("FERRUM_ADMIN_JWT_SECRET", SHARED_SECRET),
            ("FERRUM_DP_CP_GRPC_URLS", "http://control-plane:50051"),
            ("FERRUM_CP_DP_GRPC_ALLOW_PLAINTEXT", "true"),
            ("FERRUM_CP_DP_GRPC_JWT_SECRET", SHARED_SECRET),
        ],
        || {
            let error = EnvConfig::from_env().expect_err("identical secrets must fail closed");
            assert_equal_secret_rejection(&error);
        },
    );
}

#[test]
fn dp_mode_accepts_cp_dp_secret_without_admin_secret() {
    // A DP's admin plane is read-only, so it must not be forced to hold an
    // admin signing secret: the only value operators had to hand it was the
    // control plane's, which lets a compromised DP mint fleet-global CP admin
    // tokens. An unset secret falls back to a random read-only primary key at
    // startup, as in file/mesh/node_agent mode.
    with_env_vars(
        &[
            ("FERRUM_MODE", "dp"),
            ("FERRUM_DP_CP_GRPC_URLS", "http://control-plane:50051"),
            ("FERRUM_CP_DP_GRPC_ALLOW_PLAINTEXT", "true"),
            ("FERRUM_CP_DP_GRPC_JWT_SECRET", CP_DP_SECRET),
        ],
        || {
            unsafe {
                std::env::remove_var("FERRUM_ADMIN_JWT_SECRET");
            }
            let config =
                EnvConfig::from_env().expect("DP must start without an admin signing secret");
            assert_eq!(config.mode, OperatingMode::DataPlane);
            assert_eq!(config.admin_jwt_secret, None);
        },
    );
}

#[test]
fn dp_mode_rejects_short_admin_secret_when_configured() {
    // Optional, but a configured DP admin secret must still clear the minimum
    // length so `validate` agrees with `run`.
    with_env_vars(
        &[
            ("FERRUM_MODE", "dp"),
            ("FERRUM_DP_CP_GRPC_URLS", "http://control-plane:50051"),
            ("FERRUM_CP_DP_GRPC_ALLOW_PLAINTEXT", "true"),
            ("FERRUM_CP_DP_GRPC_JWT_SECRET", CP_DP_SECRET),
            ("FERRUM_ADMIN_JWT_SECRET", "too-short-admin-secret"),
        ],
        || {
            let error = EnvConfig::from_env().expect_err("short DP admin secret must fail");
            assert!(error.contains("FERRUM_ADMIN_JWT_SECRET"), "{error}");
            assert!(error.contains("at least"), "{error}");
            assert!(!error.contains("too-short-admin-secret"), "{error}");
        },
    );
}

#[test]
fn database_mode_rejects_identical_admin_and_cp_dp_jwt_secrets() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "database"),
            ("FERRUM_ADMIN_JWT_SECRET", SHARED_SECRET),
            ("FERRUM_DB_TYPE", "sqlite"),
            ("FERRUM_DB_URL", "sqlite::memory:"),
            ("FERRUM_CP_DP_GRPC_JWT_SECRET", SHARED_SECRET),
        ],
        || {
            let error = EnvConfig::from_env().expect_err("identical secrets must fail closed");
            assert_equal_secret_rejection(&error);
        },
    );
}

#[test]
fn database_mode_accepts_admin_secret_without_cp_dp_secret() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "database"),
            ("FERRUM_ADMIN_JWT_SECRET", ADMIN_SECRET),
            ("FERRUM_DB_TYPE", "sqlite"),
            ("FERRUM_DB_URL", "sqlite::memory:"),
        ],
        || {
            unsafe {
                std::env::remove_var("FERRUM_CP_DP_GRPC_JWT_SECRET");
            }
            let config = EnvConfig::from_env().expect("database mode needs only admin secret");
            assert_eq!(config.mode, OperatingMode::Database);
            assert_eq!(config.admin_jwt_secret.as_deref(), Some(ADMIN_SECRET));
            assert!(config.cp_dp_grpc_jwt_secret.is_none());
        },
    );
}

#[test]
fn mesh_mode_rejects_identical_admin_and_cp_dp_jwt_secrets() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "mesh"),
            ("FERRUM_ADMIN_JWT_SECRET", SHARED_SECRET),
            ("FERRUM_DP_CP_GRPC_URLS", "https://control-plane:50051"),
            ("FERRUM_CP_DP_GRPC_JWT_SECRET", SHARED_SECRET),
            ("FERRUM_MESH_CONFIG_PROTOCOL", "native"),
            ("FERRUM_MESH_ALLOW_NO_CA", "true"),
        ],
        || {
            let error = EnvConfig::from_env().expect_err("identical secrets must fail closed");
            assert_equal_secret_rejection(&error);
        },
    );
}

#[test]
fn equal_secret_error_never_includes_secret_material() {
    // Unique marker unlikely to appear in a static error string.
    let marker = "redaction-probe-jwt-secret-value-zzzz-32c!";
    assert!(marker.len() >= 32);
    with_env_vars(
        &[
            ("FERRUM_MODE", "cp"),
            ("FERRUM_ADMIN_JWT_SECRET", marker),
            ("FERRUM_DB_TYPE", "postgres"),
            ("FERRUM_DB_URL", "postgres://localhost/ferrum"),
            ("FERRUM_CP_GRPC_LISTEN_ADDR", "127.0.0.1:50051"),
            ("FERRUM_CP_DP_GRPC_JWT_SECRET", marker),
            ("FERRUM_K8S_CONTROLLER_ENABLED", "false"),
        ],
        || {
            let error = EnvConfig::from_env().expect_err("identical secrets must fail closed");
            assert!(error.contains("FERRUM_ADMIN_JWT_SECRET"));
            assert!(error.contains("FERRUM_CP_DP_GRPC_JWT_SECRET"));
            assert!(
                !error.contains(marker),
                "startup error must never include secret material: {error}"
            );
            assert!(
                !error.contains("redaction-probe"),
                "startup error must never include secret substrings: {error}"
            );
        },
    );
}

// ── FERRUM_ADMIN_JWT_VIEWER_SECRET (issue #5904) ──────────────────────

const VIEWER_SECRET: &str = "viewer-ceiling-secret-padding-32c!!";

fn database_mode_env<'a>(admin: &'a str, viewer: &'a str) -> Vec<(&'a str, &'a str)> {
    vec![
        ("FERRUM_MODE", "database"),
        ("FERRUM_ADMIN_JWT_SECRET", admin),
        ("FERRUM_ADMIN_JWT_VIEWER_SECRET", viewer),
        ("FERRUM_DB_TYPE", "sqlite"),
        ("FERRUM_DB_URL", "sqlite::memory:"),
    ]
}

#[test]
fn identical_admin_and_viewer_secrets_are_refused_at_startup() {
    with_env_vars(&database_mode_env(SHARED_SECRET, SHARED_SECRET), || {
        let error = EnvConfig::from_env().expect_err("identical secrets must fail closed");
        assert!(error.contains("FERRUM_ADMIN_JWT_VIEWER_SECRET"), "{error}");
        assert!(error.contains("FERRUM_ADMIN_JWT_SECRET"), "{error}");
        assert!(
            !error.contains(SHARED_SECRET),
            "startup error must never include secret material: {error}"
        );
    });
}

#[test]
fn viewer_secret_equal_to_cp_dp_secret_is_refused_at_startup() {
    let mut vars = database_mode_env(ADMIN_SECRET, CP_DP_SECRET);
    vars.push(("FERRUM_CP_DP_GRPC_JWT_SECRET", CP_DP_SECRET));
    with_env_vars(&vars, || {
        let error = EnvConfig::from_env().expect_err("shared viewer/CP-DP key must fail");
        assert!(error.contains("FERRUM_ADMIN_JWT_VIEWER_SECRET"), "{error}");
        assert!(error.contains("FERRUM_CP_DP_GRPC_JWT_SECRET"), "{error}");
        assert!(!error.contains(CP_DP_SECRET), "{error}");
    });
}

#[test]
fn short_viewer_secret_is_refused_at_startup() {
    with_env_vars(&database_mode_env(ADMIN_SECRET, "short-viewer"), || {
        let error = EnvConfig::from_env().expect_err("short viewer secret must fail");
        assert!(error.contains("FERRUM_ADMIN_JWT_VIEWER_SECRET"), "{error}");
        assert!(error.contains("at least"), "{error}");
        assert!(!error.contains("short-viewer"), "{error}");
    });
}

#[test]
fn distinct_viewer_secret_is_accepted() {
    with_env_vars(&database_mode_env(ADMIN_SECRET, VIEWER_SECRET), || {
        let config = EnvConfig::from_env().expect("distinct viewer secret is accepted");
        assert_eq!(
            config.admin_jwt_viewer_secret.as_deref(),
            Some(VIEWER_SECRET)
        );
    });
}

// ── FERRUM_ADMIN_JWT_VIEWER_NAMESPACES (issue #5929) ────────────────────

fn with_viewer_namespaces(raw: &str) -> Vec<(&str, &str)> {
    let mut vars = database_mode_env(ADMIN_SECRET, VIEWER_SECRET);
    vars.push(("FERRUM_ADMIN_JWT_VIEWER_NAMESPACES", raw));
    vars
}

#[test]
fn viewer_namespace_ceiling_is_accepted_and_kept_raw() {
    with_env_vars(&with_viewer_namespaces(" staging, analytics "), || {
        let config = EnvConfig::from_env().expect("a valid ceiling is accepted");
        assert_eq!(
            config.admin_jwt_viewer_namespaces.as_deref(),
            Some(" staging, analytics ")
        );
    });
}

#[test]
fn unset_viewer_namespace_ceiling_keeps_the_default() {
    with_env_vars(&database_mode_env(ADMIN_SECRET, VIEWER_SECRET), || {
        let config = EnvConfig::from_env().expect("no ceiling is valid");
        assert_eq!(config.admin_jwt_viewer_namespaces, None);
    });
}

#[test]
fn malformed_viewer_namespace_ceilings_are_refused_at_startup() {
    for (raw, expected) in [
        ("", "lists no namespace"),
        ("   ", "lists no namespace"),
        ("staging,,prod", "entry 2 is empty"),
        ("staging,", "entry 2 is empty"),
        (",staging", "entry 1 is empty"),
        ("staging, ,prod", "entry 2 is empty"),
        ("*", "wildcards are not supported"),
        (
            "staging,Bad Namespace!",
            "Invalid FERRUM_ADMIN_JWT_VIEWER_NAMESPACES entry 2",
        ),
    ] {
        with_env_vars(&with_viewer_namespaces(raw), || {
            let error = EnvConfig::from_env().expect_err("a malformed ceiling must fail closed");
            assert!(
                error.contains("FERRUM_ADMIN_JWT_VIEWER_NAMESPACES"),
                "{raw:?}: {error}"
            );
            assert!(error.contains(expected), "{raw:?}: {error}");
        });
    }
}

#[test]
fn over_long_viewer_namespace_entry_is_refused_at_startup() {
    let long = "a".repeat(255);
    with_env_vars(&with_viewer_namespaces(&long), || {
        let error = EnvConfig::from_env().expect_err("a 255-character name must fail");
        assert!(error.contains("entry 1"), "{error}");
        assert!(error.contains("1-254 characters"), "{error}");
    });
}

// ── FERRUM_ADMIN_CONFIG_EXPORT_FINGERPRINT_SECRET (GHSA-crqx-mp2f-v8c8) ──

const FINGERPRINT_SECRET: &str = "export-fingerprint-secret-padding-32c";

fn with_fingerprint_secret(fingerprint: &str) -> Vec<(&str, &str)> {
    let mut vars = database_mode_env(ADMIN_SECRET, VIEWER_SECRET);
    vars.push(("FERRUM_CP_DP_GRPC_JWT_SECRET", CP_DP_SECRET));
    vars.push(("FERRUM_ADMIN_CONFIG_EXPORT_FINGERPRINT_SECRET", fingerprint));
    vars
}

#[test]
fn config_export_fingerprint_secret_reusing_any_signing_secret_is_refused() {
    for reused in [ADMIN_SECRET, VIEWER_SECRET, CP_DP_SECRET] {
        with_env_vars(&with_fingerprint_secret(reused), || {
            let error =
                EnvConfig::from_env().expect_err("a reused signing secret must fail closed");
            assert!(
                error.contains("FERRUM_ADMIN_CONFIG_EXPORT_FINGERPRINT_SECRET"),
                "{error}"
            );
            assert!(error.contains("must differ"), "{error}");
            assert!(
                !error.contains(reused),
                "startup error must never include secret material"
            );
        });
    }
}

#[test]
fn short_config_export_fingerprint_secret_is_refused() {
    with_env_vars(&with_fingerprint_secret("short-fingerprint"), || {
        let error = EnvConfig::from_env().expect_err("short fingerprint secret must fail");
        assert!(
            error.contains("FERRUM_ADMIN_CONFIG_EXPORT_FINGERPRINT_SECRET"),
            "{error}"
        );
        assert!(error.contains("at least"), "{error}");
        assert!(!error.contains("short-fingerprint"), "{error}");
    });
}

#[test]
fn distinct_config_export_fingerprint_secret_is_accepted() {
    with_env_vars(&with_fingerprint_secret(FINGERPRINT_SECRET), || {
        let config = EnvConfig::from_env().expect("a distinct fingerprint secret is accepted");
        assert_eq!(
            config.admin_config_export_fingerprint_secret.as_deref(),
            Some(FINGERPRINT_SECRET)
        );
    });
}
