//! `ferrum-edge validate` refuses the TLS key-exchange selections `run` refuses
//! (issue #8097), including the one that needs both the environment and the
//! file spec: a DTLS backend under a policy with no DTLS key exchange.

use ferrum_edge::cli::{ValidateArgs, apply_validate_overrides, execute_validate};
use tempfile::TempDir;

use crate::unit::env_lock::EnvGuard;

const HTTP_AND_DTLS_SPEC: &str = r#"
version: "1"
proxies:
  - id: "web"
    listen_path: "/api"
    backend_scheme: http
    backend_host: "localhost"
    backend_port: 3000
  - id: "telemetry"
    listen_port: 25684
    backend_scheme: dtls
    backend_host: "127.0.0.1"
    backend_port: 25685
consumers: []
upstreams: []
plugin_configs: []
"#;

const HTTP_SPEC: &str = r#"
version: "1"
proxies:
  - id: "web"
    listen_path: "/api"
    backend_scheme: http
    backend_host: "localhost"
    backend_port: 3000
consumers: []
upstreams: []
plugin_configs: []
"#;

/// Run `validate` in file mode on `spec` with the given TLS environment.
fn validate(spec: &str, tls_env: &[(&str, &str)]) -> Result<(), String> {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("resources.yaml");
    std::fs::write(&path, spec).unwrap();
    let guard = EnvGuard::new(&[]);
    for (key, value) in tls_env {
        guard.set(key, value);
    }
    let args = ValidateArgs {
        settings: None,
        spec: Some(path),
        mode: Some("file".into()),
        verbose: 0,
        fips_mode: None,
        allow_empty_namespace: false,
        backup: None,
    };
    apply_validate_overrides(&args);
    execute_validate(&args)
}

fn groups(list: &str) -> Vec<(&'static str, &str)> {
    vec![("FERRUM_TLS_KEY_EXCHANGE_GROUPS", list)]
}

#[test]
fn a_dtls_backend_needs_a_group_dtls_implements() {
    let error = validate(HTTP_AND_DTLS_SPEC, &groups("X25519MLKEM768"))
        .expect_err("the DTLS backend could never be dialled");
    for expected in [
        "Startup security validation failed",
        "proxies[#2]",
        "FERRUM_TLS_KEY_EXCHANGE_GROUPS",
        "X25519MLKEM768",
    ] {
        assert!(error.contains(expected), "{error}");
    }

    validate(HTTP_AND_DTLS_SPEC, &groups("X25519MLKEM768,X25519"))
        .expect("a classical group remains for DTLS");
    validate(HTTP_SPEC, &groups("X25519MLKEM768")).expect("no DTLS surface is configured");
}

#[test]
fn an_unusable_or_unknown_group_list_fails() {
    let error = validate(HTTP_SPEC, &groups("X25519,X25519Kyber768Draft00"))
        .expect_err("unknown groups are refused");
    assert!(error.contains("Unknown curve/group"), "{error}");
    assert!(error.contains("X25519MLKEM768"), "{error}");

    let mut tls12_only = groups("X25519MLKEM768");
    tls12_only.push(("FERRUM_TLS_MAX_VERSION", "1.2"));
    let error = validate(HTTP_SPEC, &tls12_only).expect_err("TLS 1.2 has no hybrid group");
    assert!(
        error.contains("requires TLS 1.3") && error.contains("FERRUM_TLS_MAX_VERSION"),
        "{error}"
    );
}
