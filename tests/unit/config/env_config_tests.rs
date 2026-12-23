//! Tests for environment configuration loading and validation.
//!
//! These tests mutate process-global environment variables, so they MUST run serially.
//! We use `serial_test` via a simple mutex to enforce this.

use std::time::Duration;

use ferrum_edge::config::{DbTlsMode, EnvConfig, OperatingMode};
use ferrum_edge::dp_config_freshness::StaleAction;
use ferrum_edge::ebpf::NodeAgentProxyMode;

// Shared process-wide env isolation: serializes against the identity
// guardrail tests that also mutate `FERRUM_MESH_PRODUCTION_MODE` and
// hides ambient `FERRUM_*` from a locally running gateway
// (see tests/unit/env_lock.rs).
use crate::unit::env_lock::{with_env_vars, without_env_vars};

#[test]
fn gateway_per_ip_ipv6_prefix_is_limited_to_one_through_128() {
    for prefix in [1, 64, 128] {
        let config = EnvConfig {
            per_ip_ipv6_prefix: prefix,
            ..Default::default()
        };
        assert!(config.validate_per_ip_ipv6_prefix().is_ok());
    }

    for prefix in [0, 129, u8::MAX] {
        let config = EnvConfig {
            per_ip_ipv6_prefix: prefix,
            ..Default::default()
        };
        assert!(config.validate_per_ip_ipv6_prefix().is_err());
    }
}

/// A Workload API socket path whose every directory component the production
/// socket contract admits on this host.
///
/// The tests that use it are about *attestor* diagnostics, and `validate`
/// checks the socket contract first. A hard-coded `/tmp/...` is a symlinked
/// ancestor on macOS, so the socket check refuses it and the attestor assertion
/// fails on the wrong error — poisoning `ENV_LOCK` for every other test in this
/// binary (issue #4984). The real directory behind the platform temporary
/// directory is resolved instead. The socket file itself is never created:
/// the contract requires the parent to exist, not the socket.
fn admitted_workload_api_socket_path() -> String {
    std::fs::canonicalize(std::env::temp_dir())
        .expect("the platform temporary directory resolves to a real directory")
        .join("fe-env-attestor.sock")
        .to_string_lossy()
        .into_owned()
}

/// Helper to remove an env var (must be called inside with_env_vars or while holding ENV_LOCK).
fn remove_var(key: &str) {
    // SAFETY: Called within with_env_vars which holds ENV_LOCK.
    unsafe {
        std::env::remove_var(key);
    }
}

const RUNTIME_METRICS_ENV_VARS: &[&str] = &[
    "FERRUM_METRICS_SYSTEM_SAMPLE_INTERVAL_MS",
    "FERRUM_METRICS_WINDOW_1M_SECONDS",
    "FERRUM_METRICS_WINDOW_5M_SECONDS",
    "FERRUM_METRICS_LOG_COUNTER_ENABLED",
    "FERRUM_METRICS_RUNTIME_CACHE_MS",
    "FERRUM_METRICS_POOL_TRACKING_ENABLED",
    "FERRUM_METRICS_STATUS_TRACKING_ENABLED",
];

fn remove_runtime_metrics_env_vars() {
    for key in RUNTIME_METRICS_ENV_VARS {
        remove_var(key);
    }
}

/// GHSA-9gqf-79hq-v2v2: an unparseable stream bind address refuses startup
/// instead of silently binding stream listeners on the proxy bind address.
#[test]
fn stream_proxy_bind_address_must_be_an_ip_address() {
    use ferrum_edge::config::conf_file::ConfFile;

    for invalid in ["127.0.0.l", "localhost", "127.0.0.1:9000"] {
        with_env_vars(
            &[
                ("FERRUM_MODE", "file"),
                ("FERRUM_FILE_CONFIG_PATH", "/path/to/config.yaml"),
                ("FERRUM_STREAM_PROXY_BIND_ADDRESS", invalid),
            ],
            || {
                let error = EnvConfig::from_env_with_conf(&ConfFile::default()).unwrap_err();
                assert!(
                    error.contains("Invalid FERRUM_STREAM_PROXY_BIND_ADDRESS"),
                    "unexpected error for {invalid:?}: {error}"
                );
            },
        );
    }

    for valid in ["127.0.0.1", "::1", "0.0.0.0", "::"] {
        with_env_vars(
            &[
                ("FERRUM_MODE", "file"),
                ("FERRUM_FILE_CONFIG_PATH", "/path/to/config.yaml"),
                ("FERRUM_STREAM_PROXY_BIND_ADDRESS", valid),
            ],
            || {
                let env = EnvConfig::from_env_with_conf(&ConfFile::default()).unwrap();
                assert_eq!(env.stream_proxy_bind_address, valid);
            },
        );
    }
}

#[test]
fn metrics_token_admission_trims_and_preserves_disabled_defaults() {
    use ferrum_edge::admin::MetricsAuthPolicy;
    use ferrum_edge::config::conf_file::ConfFile;
    use ferrum_edge::modes::startup_security::load_metrics_auth;

    for raw in [None, Some("".to_string()), Some(" \t\n ".to_string())]
        .into_iter()
        .chain([32, 33].map(|length| Some(format!(" \t{}\n ", "a".repeat(length)))))
    {
        let expected = raw
            .as_deref()
            .map(str::trim)
            .filter(|token| !token.is_empty());
        let direct = EnvConfig {
            metrics_bearer_token: raw.clone(),
            metrics_allowed_cidrs: "10.0.0.0/8".to_string(),
            ..Default::default()
        };
        let policy = MetricsAuthPolicy::from_env(&direct).unwrap();
        assert_eq!(policy.bearer_token.as_deref(), expected);
        assert!(!policy.allowed_cidrs.is_empty());
        assert_eq!(
            load_metrics_auth(&direct).unwrap().bearer_token,
            policy.bearer_token
        );

        let mut vars = vec![
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/to/config.yaml"),
        ];
        if let Some(token) = raw.as_deref() {
            vars.push(("FERRUM_METRICS_BEARER_TOKEN", token));
        }
        with_env_vars(&vars, || {
            let env = EnvConfig::from_env_with_conf(&ConfFile::default()).unwrap();
            assert_eq!(env.metrics_bearer_token.as_deref(), expected);
        });
    }
}

#[test]
fn metrics_token_admission_rejects_short_trimmed_values_without_disclosure() {
    use ferrum_edge::admin::MetricsAuthPolicy;
    use ferrum_edge::config::conf_file::ConfFile;
    use ferrum_edge::modes::startup_security::load_metrics_auth;

    const ERROR: &str = "FERRUM_METRICS_BEARER_TOKEN must be at least 32 characters after trimming";
    for token in ["x".to_string(), "a".repeat(31), "é".repeat(16)] {
        let padded = format!("  {token}  ");
        let direct = EnvConfig {
            metrics_bearer_token: Some(padded.clone()),
            ..Default::default()
        };
        assert_eq!(MetricsAuthPolicy::from_env(&direct).unwrap_err(), ERROR);
        assert_eq!(load_metrics_auth(&direct).unwrap_err().to_string(), ERROR);

        with_env_vars(
            &[
                ("FERRUM_MODE", "file"),
                ("FERRUM_FILE_CONFIG_PATH", "/path/to/config.yaml"),
                ("FERRUM_METRICS_BEARER_TOKEN", padded.as_str()),
            ],
            || {
                let error = EnvConfig::from_env_with_conf(&ConfFile::default()).unwrap_err();
                assert_eq!(error, ERROR);
            },
        );

        with_env_vars(&[], || {
            let conf = ConfFile::parse(&format!(
                "FERRUM_MODE=file\nFERRUM_FILE_CONFIG_PATH=/path/to/config.yaml\n\
                 FERRUM_METRICS_BEARER_TOKEN={padded}\n"
            ))
            .unwrap();
            assert_eq!(EnvConfig::from_env_with_conf(&conf).unwrap_err(), ERROR);
        });
    }
}

#[test]
fn test_operating_mode_database() {
    with_env_vars(&[("FERRUM_MODE", "database")], || {
        let mode = OperatingMode::from_env().unwrap();
        assert_eq!(mode, OperatingMode::Database);
    });
}

#[test]
fn test_operating_mode_file() {
    with_env_vars(&[("FERRUM_MODE", "file")], || {
        let mode = OperatingMode::from_env().unwrap();
        assert_eq!(mode, OperatingMode::File);
    });
}

#[test]
fn test_operating_mode_cp() {
    with_env_vars(&[("FERRUM_MODE", "cp")], || {
        let mode = OperatingMode::from_env().unwrap();
        assert_eq!(mode, OperatingMode::ControlPlane);
    });
}

#[test]
fn test_operating_mode_dp() {
    with_env_vars(&[("FERRUM_MODE", "dp")], || {
        let mode = OperatingMode::from_env().unwrap();
        assert_eq!(mode, OperatingMode::DataPlane);
    });
}

#[test]
fn test_operating_mode_mesh() {
    with_env_vars(&[("FERRUM_MODE", "mesh")], || {
        let mode = OperatingMode::from_env().unwrap();
        assert_eq!(mode, OperatingMode::Mesh);
    });
}

#[test]
fn test_operating_mode_injector() {
    with_env_vars(&[("FERRUM_MODE", "injector")], || {
        let mode = OperatingMode::from_env().unwrap();
        assert_eq!(mode, OperatingMode::Injector);
    });
}

#[test]
fn test_operating_mode_invalid() {
    with_env_vars(&[("FERRUM_MODE", "invalid")], || {
        let result = OperatingMode::from_env();
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("Invalid FERRUM_MODE"));
    });
}

#[test]
fn test_operating_mode_unset_says_so() {
    // Issue #7575: an unset mode is not a withheld value.
    without_env_vars(&["FERRUM_MODE"], || {
        let error = OperatingMode::from_env().unwrap_err();
        assert!(error.starts_with("FERRUM_MODE is not set"), "{error}");
        assert!(
            error.contains("Expected: database, file, cp, dp"),
            "{error}"
        );
    });
}

/// An exported but empty `FERRUM_MODE=` configures nothing, so it must not
/// hide the mode `ferrum.conf` selects. Before the fix this failed with
/// "FERRUM_MODE is not set".
#[test]
fn test_operating_mode_blank_env_falls_back_to_conf_file() {
    use ferrum_edge::config::conf_file::ConfFile;

    for blank in ["", "   "] {
        with_env_vars(
            &[
                ("FERRUM_MODE", blank),
                ("FERRUM_FILE_CONFIG_PATH", "/path/to/config.yaml"),
            ],
            || {
                let conf = ConfFile::parse("FERRUM_MODE=file\n").unwrap();
                let config = EnvConfig::from_env_with_conf(&conf).unwrap();
                assert_eq!(config.mode, OperatingMode::File, "FERRUM_MODE={blank:?}");
            },
        );
    }
}

/// With no mode anywhere else, a blank `FERRUM_MODE` reads as unset, not as a
/// withheld or invalid value.
#[test]
fn test_operating_mode_blank_env_says_not_set() {
    with_env_vars(&[("FERRUM_MODE", "")], || {
        let error = OperatingMode::from_env().unwrap_err();
        assert!(error.starts_with("FERRUM_MODE is not set"), "{error}");
    });
}

/// A non-blank environment value still overrides the settings file.
#[test]
fn test_operating_mode_env_still_overrides_conf_file() {
    use ferrum_edge::config::conf_file::ConfFile;

    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/to/config.yaml"),
        ],
        || {
            let conf = ConfFile::parse("FERRUM_MODE=database\n").unwrap();
            let config = EnvConfig::from_env_with_conf(&conf).unwrap();
            assert_eq!(config.mode, OperatingMode::File);
        },
    );
}

#[test]
fn test_configured_mode_treats_blank_values_as_unset() {
    use ferrum_edge::config::conf_file::configured_mode_from;

    assert_eq!(
        configured_mode_from(Some(""), Some("database")).as_deref(),
        Some("database")
    );
    assert_eq!(
        configured_mode_from(Some(" \t"), Some("cp")).as_deref(),
        Some("cp")
    );
    assert_eq!(
        configured_mode_from(Some("dp"), Some("cp")).as_deref(),
        Some("dp")
    );
    assert_eq!(
        configured_mode_from(None, Some("mesh")).as_deref(),
        Some("mesh")
    );
    assert_eq!(configured_mode_from(Some(""), Some("  ")), None);
    assert_eq!(configured_mode_from(None, None), None);
}

#[test]
fn test_operating_mode_case_insensitive() {
    with_env_vars(&[("FERRUM_MODE", "DATABASE")], || {
        let mode = OperatingMode::from_env().unwrap();
        assert_eq!(mode, OperatingMode::Database);
    });
}

#[test]
fn test_env_config_file_mode_valid() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/to/config.yaml"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.mode, OperatingMode::File);
            assert_eq!(
                config.file_config_path,
                Some("/path/to/config.yaml".to_string())
            );
        },
    );
}

#[test]
fn test_xds_enabled_defaults_false() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/to/config.yaml"),
        ],
        || {
            remove_var("FERRUM_XDS_ENABLED");
            remove_var("FERRUM_XDS_STREAM_CHANNEL_CAPACITY");
            remove_var("FERRUM_XDS_MAX_STREAMS_PER_NODE");
            remove_var("FERRUM_XDS_MAX_TOTAL_STREAMS");
            remove_var("FERRUM_XDS_MAX_STREAMS_PER_NAMESPACE");
            remove_var("FERRUM_XDS_MAX_STREAMS_PER_PRINCIPAL");
            remove_var("FERRUM_XDS_MAX_ACTIVE_NODES");
            remove_var("FERRUM_XDS_MAX_NODE_ID_BYTES");
            remove_var("FERRUM_XDS_FIRST_REQUEST_TIMEOUT_SECONDS");
            remove_var("FERRUM_XDS_ALLOW_UNBOUNDED_STREAM_LIMITS");
            let config = EnvConfig::from_env().unwrap();
            assert!(!config.xds_enabled);
            assert_eq!(config.xds_stream_channel_capacity, 32);
            assert_eq!(config.xds_max_streams_per_node, 4);
            // Issue #3741: every aggregate ADS budget defaults to a finite
            // value; none may be silently unbounded.
            // Sized per DP OR per mesh workload (issue #4531): every injected
            // sidecar and ambient node proxy holds one MeshSubscribe stream.
            assert_eq!(config.xds_max_total_streams, 8192);
            assert_eq!(config.xds_max_streams_per_namespace, 4096);
            assert_eq!(config.xds_max_streams_per_principal, 2048);
            assert_eq!(config.xds_max_active_nodes, 16384);
            assert_eq!(config.xds_max_node_id_bytes, 253);
            assert_eq!(config.xds_first_request_timeout_seconds, 30);
            assert!(!config.xds_allow_unbounded_stream_limits);
            assert!(
                !config.xds_admission_limits().has_unbounded_scope(),
                "default xDS admission budgets must all be finite"
            );
        },
    );
}

#[test]
fn test_xds_enabled_parsed_from_env() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/to/config.yaml"),
            ("FERRUM_XDS_ENABLED", "true"),
            ("FERRUM_XDS_STREAM_CHANNEL_CAPACITY", "64"),
            ("FERRUM_XDS_MAX_STREAMS_PER_NODE", "8"),
            ("FERRUM_XDS_MAX_TOTAL_STREAMS", "77"),
            ("FERRUM_XDS_MAX_STREAMS_PER_NAMESPACE", "55"),
            ("FERRUM_XDS_MAX_STREAMS_PER_PRINCIPAL", "33"),
            ("FERRUM_XDS_MAX_ACTIVE_NODES", "111"),
            ("FERRUM_XDS_MAX_NODE_ID_BYTES", "64"),
            ("FERRUM_XDS_FIRST_REQUEST_TIMEOUT_SECONDS", "5"),
            ("FERRUM_XDS_ALLOW_UNBOUNDED_STREAM_LIMITS", "true"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert!(config.xds_enabled);
            assert_eq!(config.xds_stream_channel_capacity, 64);
            assert_eq!(config.xds_max_streams_per_node, 8);
            assert_eq!(config.xds_max_total_streams, 77);
            assert_eq!(config.xds_max_streams_per_namespace, 55);
            assert_eq!(config.xds_max_streams_per_principal, 33);
            assert_eq!(config.xds_max_active_nodes, 111);
            assert_eq!(config.xds_max_node_id_bytes, 64);
            assert_eq!(config.xds_first_request_timeout_seconds, 5);
            assert!(config.xds_allow_unbounded_stream_limits);

            // The resolved budgets startup enforces come from this one helper,
            // so `validate` and CP startup cannot disagree (issue #3741).
            let limits = config.xds_admission_limits();
            assert_eq!(limits.max_total_streams, 77);
            assert_eq!(limits.max_streams_per_namespace, 55);
            assert_eq!(limits.max_streams_per_principal, 33);
            assert_eq!(limits.max_streams_per_node, 8);
            assert_eq!(limits.max_active_nodes, 111);
            assert_eq!(limits.max_node_id_bytes, 64);
            assert_eq!(limits.first_request_timeout, Duration::from_secs(5));
        },
    );
}

#[test]
fn test_xds_unbounded_budget_allowed_outside_production_mode() {
    // Issue #3741: `0` is unbounded. Outside production posture it is
    // permitted (and warned about at startup), so dev/test setups keep working.
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/to/config.yaml"),
            ("FERRUM_XDS_ENABLED", "true"),
            ("FERRUM_XDS_MAX_TOTAL_STREAMS", "0"),
        ],
        || {
            remove_var("FERRUM_MESH_PRODUCTION_MODE");
            remove_var("FERRUM_XDS_ALLOW_UNBOUNDED_STREAM_LIMITS");
            let config = EnvConfig::from_env().unwrap();
            assert!(config.xds_admission_limits().has_unbounded_scope());
            assert!(
                config.validate_xds_admission_limits().is_ok(),
                "unbounded budgets are a dev-only posture, not a hard error"
            );
        },
    );
}

#[test]
fn test_xds_unbounded_budget_rejected_under_production_mode() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/to/config.yaml"),
            ("FERRUM_XDS_ENABLED", "true"),
            ("FERRUM_MESH_PRODUCTION_MODE", "true"),
            ("FERRUM_XDS_MAX_TOTAL_STREAMS", "0"),
            ("FERRUM_XDS_MAX_ACTIVE_NODES", "0"),
        ],
        || {
            remove_var("FERRUM_XDS_ALLOW_UNBOUNDED_STREAM_LIMITS");
            let error = EnvConfig::from_env()
                .expect_err("production posture must refuse unbounded ADS budgets");
            assert!(error.contains("FERRUM_XDS_MAX_TOTAL_STREAMS"), "{error}");
            assert!(error.contains("FERRUM_XDS_MAX_ACTIVE_NODES"), "{error}");
            assert!(
                error.contains("FERRUM_XDS_ALLOW_UNBOUNDED_STREAM_LIMITS"),
                "the error must name the explicit unsafe override: {error}"
            );
        },
    );
}

#[test]
fn test_xds_unbounded_budget_accepted_with_explicit_unsafe_override() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/to/config.yaml"),
            ("FERRUM_XDS_ENABLED", "true"),
            ("FERRUM_MESH_PRODUCTION_MODE", "true"),
            ("FERRUM_XDS_MAX_TOTAL_STREAMS", "0"),
            ("FERRUM_XDS_ALLOW_UNBOUNDED_STREAM_LIMITS", "true"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert!(config.validate_xds_admission_limits().is_ok());
        },
    );
}

#[test]
fn test_shared_stream_admission_limits_apply_when_xds_is_disabled_on_cp() {
    // Native ConfigSync and MeshSubscribe share these budgets even when ADS is
    // not mounted, so a production CP may not make them silently unbounded.
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/to/config.yaml"),
            ("FERRUM_MESH_PRODUCTION_MODE", "true"),
            ("FERRUM_XDS_MAX_TOTAL_STREAMS", "0"),
        ],
        || {
            remove_var("FERRUM_XDS_ENABLED");
            remove_var("FERRUM_XDS_ALLOW_UNBOUNDED_STREAM_LIMITS");
            let mut config = EnvConfig::from_env().unwrap();
            assert!(!config.xds_enabled);
            config.mode = ferrum_edge::config::env_config::OperatingMode::ControlPlane;
            let error = config
                .validate_xds_admission_limits()
                .expect_err("native CP streams must retain the shared finite budget");
            assert!(error.contains("FERRUM_XDS_MAX_TOTAL_STREAMS"), "{error}");
        },
    );
}

#[test]
fn test_permessage_deflate_max_message_bytes_defaults_to_one_mib() {
    // DEFLATE expands up to ~1032:1, so the decompressed-message bound must
    // not default to the parser's (64 MiB) reassembled-message ceiling.
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/to/config.yaml"),
        ],
        || {
            remove_var("FERRUM_WEBSOCKET_PERMESSAGE_DEFLATE_MAX_MESSAGE_BYTES");
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(
                config.websocket_permessage_deflate_max_message_bytes,
                1 << 20
            );
            assert_eq!(
                EnvConfig::default().websocket_permessage_deflate_max_message_bytes,
                1 << 20
            );
        },
    );
    // `0` stays an explicit opt-in to the reassembled-message ceiling.
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/to/config.yaml"),
            ("FERRUM_WEBSOCKET_PERMESSAGE_DEFLATE_MAX_MESSAGE_BYTES", "0"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.websocket_permessage_deflate_max_message_bytes, 0);
        },
    );
}

#[test]
fn test_http3_websocket_enabled_defaults_true() {
    // RFC 9220 WebSocket-over-HTTP/3 Extended CONNECT defaults to enabled.
    // Operators who run an H3 listener want WebSocket-over-H3 to "just work"
    // out of the box, matching the H2 default
    // (`enable_connect_protocol()` is unconditionally called on the H2 builder).
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/to/config.yaml"),
        ],
        || {
            remove_var("FERRUM_HTTP3_WEBSOCKET_ENABLED");
            let config = EnvConfig::from_env().unwrap();
            assert!(
                config.http3_websocket_enabled,
                "Missing FERRUM_HTTP3_WEBSOCKET_ENABLED must default to true"
            );
        },
    );
}

#[test]
fn test_http3_websocket_enabled_parses_false() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/to/config.yaml"),
            ("FERRUM_HTTP3_WEBSOCKET_ENABLED", "false"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert!(
                !config.http3_websocket_enabled,
                "FERRUM_HTTP3_WEBSOCKET_ENABLED=false must disable the path"
            );
        },
    );
}

#[test]
fn test_mesh_sidecar_identity_narrowing_defaults_true() {
    // Issue #7243: identity narrowing is on by default; it still only takes
    // effect together with FERRUM_MESH_SIDECAR_ENFORCED=true.
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/to/config.yaml"),
        ],
        || {
            remove_var("FERRUM_MESH_SIDECAR_IDENTITY_NARROWING");
            let config = EnvConfig::from_env().unwrap();
            assert!(
                config.mesh_sidecar_identity_narrowing,
                "Missing FERRUM_MESH_SIDECAR_IDENTITY_NARROWING must default to true"
            );
        },
    );
}

#[test]
fn test_mesh_sidecar_identity_narrowing_false_is_the_off_switch() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/to/config.yaml"),
            ("FERRUM_MESH_SIDECAR_IDENTITY_NARROWING", "false"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert!(
                !config.mesh_sidecar_identity_narrowing,
                "FERRUM_MESH_SIDECAR_IDENTITY_NARROWING=false must turn narrowing off"
            );
        },
    );
}

#[test]
fn test_http3_websocket_enabled_parses_true() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/to/config.yaml"),
            ("FERRUM_HTTP3_WEBSOCKET_ENABLED", "true"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert!(config.http3_websocket_enabled);
        },
    );
}

#[test]
fn test_env_config_file_mode_missing_path() {
    with_env_vars(&[("FERRUM_MODE", "file")], || {
        remove_var("FERRUM_FILE_CONFIG_PATH");
        let result = EnvConfig::from_env();
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("FERRUM_FILE_CONFIG_PATH"));
    });
}

#[test]
fn test_env_config_database_mode_missing_jwt() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "database"),
            ("FERRUM_DB_TYPE", "sqlite"),
            ("FERRUM_DB_URL", "sqlite::memory:"),
        ],
        || {
            remove_var("FERRUM_ADMIN_JWT_SECRET");
            let result = EnvConfig::from_env();
            assert!(result.is_err());
            assert!(result.unwrap_err().contains("FERRUM_ADMIN_JWT_SECRET"));
        },
    );
}

#[test]
fn test_env_config_rejects_oversized_admin_jwt_max_ttl() {
    // `0` is the only documented way to disable the admin JWT lifetime cap.
    // A value that cannot be represented as an i64-second bound is a typo,
    // not a disable request, and must fail startup instead of degrading into
    // an effectively unlimited cap.
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/to/config.yaml"),
            ("FERRUM_ADMIN_JWT_MAX_TTL", "18446744073709551615"),
        ],
        || {
            let result = EnvConfig::from_env();
            assert!(result.is_err());
            assert!(
                result.unwrap_err().contains("FERRUM_ADMIN_JWT_MAX_TTL"),
                "startup must name the offending setting"
            );
        },
    );
}

#[test]
fn test_env_config_rejects_non_finite_overload_thresholds() {
    // `"NaN".parse::<f64>()` succeeds and NaN passes through `clamp`; every
    // `ratio >= NaN` comparison is then false, silently disabling shedding.
    for raw in ["NaN", "nan", "inf", "-inf", "infinity"] {
        with_env_vars(
            &[
                ("FERRUM_MODE", "file"),
                ("FERRUM_FILE_CONFIG_PATH", "/path/to/config.yaml"),
                ("FERRUM_OVERLOAD_FD_CRITICAL_THRESHOLD", raw),
            ],
            || {
                let err = EnvConfig::from_env().expect_err("non-finite threshold must fail");
                assert!(
                    err.contains("FERRUM_OVERLOAD_FD_CRITICAL_THRESHOLD"),
                    "startup must name the offending setting for {raw:?}: {err}"
                );
            },
        );
    }
}

#[test]
fn test_env_config_rejects_zero_max_credentials_per_type() {
    // 0 is not "unlimited": credential arrays must be non-empty and at most
    // this long, so 0 would make every consumer credential inadmissible.
    // Supplied through the conf file so the process environment never carries
    // a value that concurrently running validation tests would observe (this
    // suite's validation tests do not all hold ENV_LOCK).
    use ferrum_edge::config::conf_file::ConfFile;

    with_env_vars(&[], || {
        let conf = ConfFile::parse(
            "FERRUM_MODE = file\nFERRUM_FILE_CONFIG_PATH = /path/to/config.yaml\n\
             FERRUM_MAX_CREDENTIALS_PER_TYPE = 0",
        )
        .expect("conf file parses");
        let err = EnvConfig::from_env_with_conf(&conf).expect_err("zero limit must fail startup");
        assert!(err.contains("FERRUM_MAX_CREDENTIALS_PER_TYPE"), "{err}");
    });
}

#[test]
fn test_max_credentials_per_type_runtime_parse_matches_env_config() {
    // Startup trims the value; the runtime resolver must enforce the same
    // number rather than silently falling back to the default.
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/to/config.yaml"),
            ("FERRUM_MAX_CREDENTIALS_PER_TYPE", " 5\n"),
        ],
        || {
            let config = EnvConfig::from_env().expect("trimmed value is valid");
            assert_eq!(config.max_credentials_per_type, 5);
            assert_eq!(
                ferrum_edge::config::types::max_credentials_per_type()
                    .expect("trimmed value is valid"),
                config.max_credentials_per_type
            );
        },
    );
}

#[test]
fn test_max_credentials_per_type_resolver_refuses_invalid_values() {
    use ferrum_edge::config::types::{
        DEFAULT_MAX_CREDENTIALS_PER_TYPE, max_credentials_per_type_from_resolved,
    };

    // Unset keeps the documented default.
    assert_eq!(
        max_credentials_per_type_from_resolved(None).expect("unset limit uses the default"),
        DEFAULT_MAX_CREDENTIALS_PER_TYPE
    );
    // Same surrounding-whitespace trimming as `EnvConfig`.
    assert_eq!(
        max_credentials_per_type_from_resolved(Some(" 5\n")).expect("trimmed value is valid"),
        5
    );

    // A configured but invalid value must refuse instead of silently
    // enforcing the default (issue #6754).
    for raw in ["5x", "0", "", "-1"] {
        let err = max_credentials_per_type_from_resolved(Some(raw))
            .expect_err("invalid rotation ceiling must refuse");
        assert!(
            err.contains("FERRUM_MAX_CREDENTIALS_PER_TYPE"),
            "{raw:?}: {err}"
        );
    }
}

#[test]
fn test_env_config_accepts_admin_jwt_max_ttl_disable_sentinel() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/to/config.yaml"),
            ("FERRUM_ADMIN_JWT_MAX_TTL", "0"),
        ],
        || {
            let config = EnvConfig::from_env().expect("0 is the documented disable sentinel");
            assert_eq!(config.admin_jwt_max_ttl, 0);
        },
    );
}

#[test]
fn test_env_config_database_mode_missing_db_type() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "database"),
            (
                "FERRUM_ADMIN_JWT_SECRET",
                "secret-padding-for-32-characters!!",
            ),
            ("FERRUM_DB_URL", "sqlite::memory:"),
        ],
        || {
            remove_var("FERRUM_DB_TYPE");
            let result = EnvConfig::from_env();
            assert!(result.is_err());
            assert!(result.unwrap_err().contains("FERRUM_DB_TYPE"));
        },
    );
}

#[test]
fn test_env_config_database_mode_missing_db_url() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "database"),
            (
                "FERRUM_ADMIN_JWT_SECRET",
                "secret-padding-for-32-characters!!",
            ),
            ("FERRUM_DB_TYPE", "sqlite"),
        ],
        || {
            remove_var("FERRUM_DB_URL");
            let result = EnvConfig::from_env();
            assert!(result.is_err());
            assert!(result.unwrap_err().contains("FERRUM_DB_URL"));
        },
    );
}

#[test]
fn test_env_config_dp_mode_missing_grpc_url() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "dp"),
            (
                "FERRUM_ADMIN_JWT_SECRET",
                "dp-admin-secret-padding-at-least-32-bytes",
            ),
            (
                "FERRUM_CP_DP_GRPC_JWT_SECRET",
                "secret-padding-for-32-char-min!!",
            ),
        ],
        || {
            remove_var("FERRUM_DP_CP_GRPC_URLS");
            let result = EnvConfig::from_env();
            assert!(result.is_err());
            assert!(result.unwrap_err().contains("FERRUM_DP_CP_GRPC_URLS"));
        },
    );
}

/// Issue #3726: the bounded last-known-good config age is nonzero by default,
/// so an operator who never touches it still gets the safety boundary.
#[test]
fn test_env_config_dp_config_max_stale_defaults_to_one_hour_fail_closed() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "dp"),
            (
                "FERRUM_ADMIN_JWT_SECRET",
                "dp-admin-secret-padding-at-least-32-bytes",
            ),
            ("FERRUM_DP_CP_GRPC_URLS", "http://127.0.0.1:50051"),
            (
                "FERRUM_CP_DP_GRPC_JWT_SECRET",
                "secret-padding-for-32-char-min!!",
            ),
        ],
        || {
            remove_var("FERRUM_DP_CONFIG_MAX_STALE_SECONDS");
            remove_var("FERRUM_DP_CONFIG_STALE_ACTION");
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.dp_config_max_stale_seconds, 3600);
            assert_eq!(
                config.dp_config_max_stale(),
                std::time::Duration::from_secs(3600)
            );
            assert_eq!(
                config.dp_config_stale_action_parsed().unwrap(),
                StaleAction::FailClosed
            );
        },
    );
}

#[test]
fn test_env_config_dp_config_max_stale_zero_is_the_unbounded_opt_in() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "dp"),
            (
                "FERRUM_ADMIN_JWT_SECRET",
                "dp-admin-secret-padding-at-least-32-bytes",
            ),
            ("FERRUM_DP_CP_GRPC_URLS", "http://127.0.0.1:50051"),
            (
                "FERRUM_CP_DP_GRPC_JWT_SECRET",
                "secret-padding-for-32-char-min!!",
            ),
            ("FERRUM_DP_CONFIG_MAX_STALE_SECONDS", "0"),
            ("FERRUM_DP_CONFIG_STALE_ACTION", "readiness_only"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.dp_config_max_stale_seconds, 0);
            assert!(config.dp_config_max_stale().is_zero());
            assert_eq!(
                config.dp_config_stale_action_parsed().unwrap(),
                StaleAction::ReadinessOnly
            );
        },
    );
}

/// The documented accepted values are exactly `fail_closed` and
/// `readiness_only`; a case or dash variant is not an alias.
#[test]
fn test_env_config_dp_config_stale_action_rejects_case_and_dash_variants() {
    for rejected in ["FAIL_CLOSED", "fail-closed", "Readiness-Only"] {
        with_env_vars(
            &[
                ("FERRUM_MODE", "dp"),
                (
                    "FERRUM_ADMIN_JWT_SECRET",
                    "dp-admin-secret-padding-at-least-32-bytes",
                ),
                ("FERRUM_DP_CP_GRPC_URLS", "http://127.0.0.1:50051"),
                (
                    "FERRUM_CP_DP_GRPC_JWT_SECRET",
                    "secret-padding-for-32-char-min!!",
                ),
                ("FERRUM_DP_CONFIG_STALE_ACTION", rejected),
            ],
            || {
                let err = EnvConfig::from_env()
                    .expect_err("only the exact documented spellings are accepted");
                assert!(err.contains("FERRUM_DP_CONFIG_STALE_ACTION"));
            },
        );
    }
}

#[test]
fn test_env_config_dp_config_stale_action_rejects_unknown_values() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "dp"),
            (
                "FERRUM_ADMIN_JWT_SECRET",
                "dp-admin-secret-padding-at-least-32-bytes",
            ),
            ("FERRUM_DP_CP_GRPC_URLS", "http://127.0.0.1:50051"),
            (
                "FERRUM_CP_DP_GRPC_JWT_SECRET",
                "secret-padding-for-32-char-min!!",
            ),
            ("FERRUM_DP_CONFIG_STALE_ACTION", "allow-everything"),
        ],
        || {
            let err = EnvConfig::from_env().expect_err("unknown stale action must fail closed");
            assert!(err.contains("FERRUM_DP_CONFIG_STALE_ACTION"));
        },
    );
}

#[test]
fn test_env_config_dp_mode_missing_jwt_secret() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "dp"),
            (
                "FERRUM_ADMIN_JWT_SECRET",
                "dp-admin-secret-padding-at-least-32-bytes",
            ),
            ("FERRUM_DP_CP_GRPC_URLS", "http://cp:50051"),
        ],
        || {
            remove_var("FERRUM_CP_DP_GRPC_JWT_SECRET");
            let result = EnvConfig::from_env();
            assert!(result.is_err());
            assert!(result.unwrap_err().contains("FERRUM_CP_DP_GRPC_JWT_SECRET"));
        },
    );
}

/// Issue #7273: a stock DP sends a random per-process `node_id`, and
/// `ConfigSync.Subscribe` requires the token's `sub` to equal it, so an
/// externally issued token can never authenticate a DP. The token file wins
/// over a configured secret when both are set, so `dp` mode must refuse the
/// token file whether or not the secret is present, instead of starting a DP
/// that loops on `PERMISSION_DENIED`.
#[test]
fn test_env_config_dp_mode_refuses_cp_token_file() {
    for with_secret in [false, true] {
        let mut vars = vec![
            ("FERRUM_MODE", "dp"),
            (
                "FERRUM_ADMIN_JWT_SECRET",
                "dp-admin-secret-padding-at-least-32-bytes",
            ),
            ("FERRUM_DP_CP_GRPC_URLS", "http://cp:50051"),
            (
                "FERRUM_DP_CP_GRPC_TOKEN_FILE",
                "/var/run/secrets/ferrum/cp-dp-token",
            ),
        ];
        if with_secret {
            vars.push((
                "FERRUM_CP_DP_GRPC_JWT_SECRET",
                "secret-padding-for-32-char-min!!",
            ));
        }
        with_env_vars(&vars, || {
            let error = EnvConfig::from_env()
                .expect_err("dp mode must refuse FERRUM_DP_CP_GRPC_TOKEN_FILE");
            assert!(
                error.contains("FERRUM_DP_CP_GRPC_TOKEN_FILE is not supported in dp mode"),
                "unexpected error (with_secret={with_secret}): {error}"
            );
            // Issue #7720: no apostrophe opens a quoted span that the
            // startup sanitizer would withhold to the end of the message.
            let rendered =
                ferrum_edge::util::deserialization::sanitize_custom_message(&error.to_string());
            assert!(!rendered.contains("<redacted"), "{rendered}");
            assert!(
                rendered.contains("Use FERRUM_CP_DP_GRPC_JWT_SECRET"),
                "{rendered}"
            );
        });
    }
}

/// The same token file stays valid on a mesh node, which presents a stable
/// identity and needs no signing secret alongside it.
#[test]
fn test_env_config_mesh_mode_accepts_cp_token_file_without_secret() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "mesh"),
            ("FERRUM_DP_CP_GRPC_URLS", "http://cp:50051"),
            (
                "FERRUM_DP_CP_GRPC_TOKEN_FILE",
                "/var/run/secrets/ferrum/cp-dp-token",
            ),
            ("FERRUM_MESH_ALLOW_NO_CA", "true"),
        ],
        || {
            remove_var("FERRUM_CP_DP_GRPC_JWT_SECRET");
            let config = EnvConfig::from_env().expect("mesh accepts a token file without a secret");
            assert_eq!(config.mode, OperatingMode::Mesh);
            assert_eq!(
                config.dp_cp_grpc_token_file.as_deref(),
                Some("/var/run/secrets/ferrum/cp-dp-token")
            );
        },
    );
}

#[test]
fn test_env_config_mesh_mode_valid() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "mesh"),
            ("FERRUM_DP_CP_GRPC_URLS", "http://cp:50051"),
            (
                "FERRUM_CP_DP_GRPC_JWT_SECRET",
                "secret-padding-for-32-char-min!!",
            ),
            // The CA backend does not load a runtime SVID yet, so a valid mesh
            // config needs actual identity or the dev opt-out; the gate itself
            // is exercised by the tests below.
            ("FERRUM_MESH_ALLOW_NO_CA", "true"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.mode, OperatingMode::Mesh);
            assert_eq!(config.dp_cp_grpc_urls, vec!["http://cp:50051".to_string()]);
        },
    );
}

#[test]
fn test_stream_gateway_ref_defaults_only_for_mesh_sidecar() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "mesh"),
            ("FERRUM_MESH_TOPOLOGY", "sidecar"),
            ("FERRUM_DP_CP_GRPC_URLS", "http://cp:50051"),
            (
                "FERRUM_CP_DP_GRPC_JWT_SECRET",
                "secret-padding-for-32-char-min!!",
            ),
            ("FERRUM_MESH_ALLOW_NO_CA", "true"),
        ],
        || {
            remove_var("FERRUM_STREAM_GATEWAY_REF");
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.stream_gateway_ref.as_deref(), Some("mesh"));
        },
    );

    with_env_vars(
        &[
            ("FERRUM_MODE", "mesh"),
            ("FERRUM_MESH_TOPOLOGY", "node_waypoint"),
            ("FERRUM_DP_CP_GRPC_URLS", "http://cp:50051"),
            (
                "FERRUM_CP_DP_GRPC_JWT_SECRET",
                "secret-padding-for-32-char-min!!",
            ),
            ("FERRUM_MESH_ALLOW_NO_CA", "true"),
        ],
        || {
            remove_var("FERRUM_STREAM_GATEWAY_REF");
            let config = EnvConfig::from_env().unwrap();
            assert!(config.stream_gateway_ref.is_none());
        },
    );

    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
        ],
        || {
            remove_var("FERRUM_STREAM_GATEWAY_REF");
            let config = EnvConfig::from_env().unwrap();
            assert!(config.stream_gateway_ref.is_none());
        },
    );
}

#[test]
fn test_stream_gateway_ref_is_strict_and_empty_clears_binding() {
    for valid in ["mesh", "istio-system/ingress"] {
        with_env_vars(
            &[
                ("FERRUM_MODE", "file"),
                ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
                ("FERRUM_STREAM_GATEWAY_REF", valid),
            ],
            || {
                let config = EnvConfig::from_env().unwrap();
                assert_eq!(config.stream_gateway_ref.as_deref(), Some(valid));
            },
        );
    }

    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_STREAM_GATEWAY_REF", ""),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert!(config.stream_gateway_ref.is_none());
        },
    );

    for invalid in [
        "ingress",
        " Team-a/ingress",
        "Team-a/ingress",
        "ns/name/extra",
    ] {
        with_env_vars(
            &[
                ("FERRUM_MODE", "file"),
                ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
                ("FERRUM_STREAM_GATEWAY_REF", invalid),
            ],
            || {
                let error = EnvConfig::from_env().unwrap_err();
                assert!(error.contains("FERRUM_STREAM_GATEWAY_REF"), "got: {error}");
            },
        );
    }
}

#[test]
fn test_env_config_injector_mode_valid() {
    with_env_vars(&[("FERRUM_MODE", "injector")], || {
        let config = EnvConfig::from_env().unwrap();
        assert_eq!(config.mode, OperatingMode::Injector);
    });
}

#[test]
fn test_env_config_mesh_mode_missing_grpc_url() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "mesh"),
            (
                "FERRUM_CP_DP_GRPC_JWT_SECRET",
                "secret-padding-for-32-char-min!!",
            ),
        ],
        || {
            remove_var("FERRUM_DP_CP_GRPC_URLS");
            remove_var("FERRUM_DP_CP_GRPC_URLS");
            let result = EnvConfig::from_env();
            assert!(result.is_err());
            assert!(result.unwrap_err().contains("FERRUM_DP_CP_GRPC_URLS"));
        },
    );
}

/// The stock xDS interoperability profile (issue #3317) must be an accepted
/// `FERRUM_MESH_CONFIG_PROTOCOL` value at the single configuration boundary.
/// `MeshRuntimeConfig::from_env_config` never runs if `EnvConfig::validate`
/// already refused the value, so a missing arm here makes the whole profile
/// unstartable in production while every in-process test still passes.
#[test]
fn test_env_config_mesh_mode_stock_xds_requires_the_local_policy_document() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "mesh"),
            ("FERRUM_MESH_CONFIG_PROTOCOL", "stock_xds"),
        ],
        || {
            remove_var("FERRUM_MESH_FILE_CONFIG_PATH");
            remove_var("FERRUM_DP_CP_GRPC_URLS");
            remove_var("FERRUM_CP_DP_GRPC_JWT_SECRET");
            let error = EnvConfig::from_env()
                .expect_err("stock_xds without its policy document must fail closed");
            assert!(
                error.contains("FERRUM_MESH_FILE_CONFIG_PATH"),
                "stock_xds must be refused for the missing POLICY DOCUMENT, got: {error}"
            );
            assert!(
                !error.contains("Invalid FERRUM_MESH_CONFIG_PROTOCOL"),
                "stock_xds must be a recognized protocol value, got: {error}"
            );
        },
    );
}

/// A stock control plane is a third party: `stock_xds` dials
/// `FERRUM_MESH_STOCK_XDS_URLS` and must never be asked for — or present — the
/// Ferrum CP/DP credentials.
#[test]
fn test_env_config_mesh_mode_stock_xds_needs_no_ferrum_cp_credentials() {
    // `validate()` only checks that the path is CONFIGURED; the document itself
    // is read later, by the mesh runtime.
    with_env_vars(
        &[
            ("FERRUM_MODE", "mesh"),
            ("FERRUM_MESH_CONFIG_PROTOCOL", "stock_xds"),
            ("FERRUM_MESH_FILE_CONFIG_PATH", "/etc/ferrum/mesh.yaml"),
        ],
        || {
            remove_var("FERRUM_DP_CP_GRPC_URLS");
            remove_var("FERRUM_CP_DP_GRPC_JWT_SECRET");
            // Later mesh validation (CA backend, workload identity) may still
            // reject this minimal env; what must NOT happen is a refusal for a
            // Ferrum control-plane URL or secret neither this protocol nor its
            // client ever consumes.
            if let Err(error) = EnvConfig::from_env() {
                assert!(
                    !error.contains("FERRUM_DP_CP_GRPC_URLS")
                        && !error.contains("FERRUM_CP_DP_GRPC_JWT_SECRET")
                        && !error.contains("Invalid FERRUM_MESH_CONFIG_PROTOCOL"),
                    "stock_xds must not require Ferrum CP/DP credentials, got: {error}"
                );
            }
        },
    );
}

#[test]
fn test_env_config_mesh_mode_file_requires_the_local_document() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "mesh"),
            ("FERRUM_MESH_CONFIG_PROTOCOL", "file"),
        ],
        || {
            remove_var("FERRUM_MESH_FILE_CONFIG_PATH");
            remove_var("FERRUM_DP_CP_GRPC_URLS");
            remove_var("FERRUM_CP_DP_GRPC_JWT_SECRET");
            let error = EnvConfig::from_env()
                .expect_err("file protocol without its document must fail closed");
            assert!(
                error.contains("FERRUM_MESH_FILE_CONFIG_PATH"),
                "file protocol must be refused for the missing document, got: {error}"
            );
            assert!(
                !error.contains("FERRUM_DP_CP_GRPC_URLS")
                    && !error.contains("FERRUM_CP_DP_GRPC_JWT_SECRET"),
                "file protocol must not require Ferrum CP/DP credentials, got: {error}"
            );
        },
    );
}

#[test]
fn test_env_config_mesh_mode_file_needs_no_ferrum_cp_credentials() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "mesh"),
            ("FERRUM_MESH_CONFIG_PROTOCOL", "file"),
            ("FERRUM_MESH_FILE_CONFIG_PATH", "/etc/ferrum/mesh.yaml"),
            ("FERRUM_MESH_CA_BACKEND", "internal"),
            ("FERRUM_MESH_CA_BOOTSTRAP_DEV", "true"),
            (
                "FERRUM_MESH_WORKLOAD_SPIFFE_ID",
                "spiffe://cluster.local/ns/ferrum/sa/api",
            ),
        ],
        || {
            remove_var("FERRUM_DP_CP_GRPC_URLS");
            remove_var("FERRUM_CP_DP_GRPC_JWT_SECRET");
            remove_var("FERRUM_MESH_PRODUCTION_MODE");
            remove_var("FERRUM_MESH_ALLOW_NO_CA");
            let config = EnvConfig::from_env()
                .expect("file protocol with identity must not require Ferrum CP credentials");
            assert_eq!(config.mode, OperatingMode::Mesh);
            assert_eq!(config.mesh_config_protocol, "file");
        },
    );
}

/// Issue #7075: `EnvConfig` validation (what `ferrum-edge validate` runs),
/// `bootstrap_allowed`, and `bootstrap_dev_root` read
/// `FERRUM_MESH_CA_BOOTSTRAP_DEV` through one helper, so they agree on every
/// spelling. Only the strict guardrail truthy values (`true`/`1`, trimmed,
/// ASCII case-insensitive) opt in; every other value fails closed.
#[test]
fn test_internal_ca_bootstrap_opt_in_spelling_agrees_between_validate_and_bootstrap() {
    use ferrum_edge::identity::ca::bootstrap;
    use ferrum_edge::identity::spiffe::TrustDomain;

    for (spelling, opted_in) in [
        ("true", true),
        ("TRUE", true),
        ("True", true),
        // The identity guardrail rule (#7237): trimmed, case-insensitive
        // true/1 opt in; anything that is not a boolean is refused.
        (" true", true),
        ("true ", true),
        ("1", true),
        ("yes", false),
        ("false", false),
        ("", false),
    ] {
        with_env_vars(
            &[
                ("FERRUM_MODE", "mesh"),
                ("FERRUM_MESH_CONFIG_PROTOCOL", "file"),
                ("FERRUM_MESH_FILE_CONFIG_PATH", "/etc/ferrum/mesh.yaml"),
                ("FERRUM_MESH_CA_BACKEND", "internal"),
                ("FERRUM_MESH_CA_BOOTSTRAP_DEV", spelling),
                (
                    "FERRUM_MESH_WORKLOAD_SPIFFE_ID",
                    "spiffe://cluster.local/ns/ferrum/sa/api",
                ),
            ],
            || {
                remove_var("FERRUM_DP_CP_GRPC_URLS");
                remove_var("FERRUM_CP_DP_GRPC_JWT_SECRET");
                remove_var("FERRUM_MESH_PRODUCTION_MODE");
                remove_var("FERRUM_MESH_ALLOW_NO_CA");

                assert_eq!(
                    bootstrap::dev_bootstrap_opted_in(),
                    opted_in,
                    "dev_bootstrap_opted_in for {spelling:?}"
                );
                assert_eq!(
                    bootstrap::bootstrap_allowed(),
                    opted_in,
                    "bootstrap_allowed for {spelling:?}"
                );
                let trust_domain = TrustDomain::new("td.bootstrap-spelling").unwrap();
                assert_eq!(
                    bootstrap::bootstrap_dev_root(bootstrap::BootstrapConfig::new(trust_domain))
                        .is_ok(),
                    opted_in,
                    "bootstrap_dev_root for {spelling:?}"
                );
                match EnvConfig::from_env() {
                    Ok(_) => assert!(opted_in, "validate admitted {spelling:?}"),
                    Err(error) => {
                        assert!(!opted_in, "validate refused {spelling:?}: {error}");
                        assert!(
                            error.contains("FERRUM_MESH_CA_BOOTSTRAP_DEV"),
                            "validate must name the opt-in for {spelling:?}: {error}"
                        );
                    }
                }
            },
        );
    }
}

#[test]
fn test_env_config_mesh_mode_missing_jwt_secret() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "mesh"),
            ("FERRUM_DP_CP_GRPC_URLS", "http://cp:50051"),
        ],
        || {
            remove_var("FERRUM_CP_DP_GRPC_JWT_SECRET");
            let result = EnvConfig::from_env();
            assert!(result.is_err());
            assert!(result.unwrap_err().contains("FERRUM_CP_DP_GRPC_JWT_SECRET"));
        },
    );
}

#[test]
fn test_env_config_mesh_mode_no_ca_backend_fails_closed() {
    // The default CA backend is `none`. A mesh with no CA cannot establish or
    // verify mTLS, so PeerAuthentication's PERMISSIVE default would silently
    // accept unauthenticated plaintext. Startup must fail closed.
    with_env_vars(
        &[
            ("FERRUM_MODE", "mesh"),
            ("FERRUM_DP_CP_GRPC_URLS", "http://cp:50051"),
            (
                "FERRUM_CP_DP_GRPC_JWT_SECRET",
                "secret-padding-for-32-char-min!!",
            ),
        ],
        || {
            remove_var("FERRUM_MESH_PRODUCTION_MODE");
            remove_var("FERRUM_MESH_CA_BACKEND");
            remove_var("FERRUM_MESH_ALLOW_NO_CA");
            let result = EnvConfig::from_env();
            assert!(result.is_err());
            let err = result.unwrap_err();
            assert!(
                err.contains("FERRUM_MESH_CA_BACKEND"),
                "error should name the CA backend var, got: {err}"
            );
            assert!(
                err.contains("FERRUM_MESH_ALLOW_NO_CA"),
                "error should name the opt-out var, got: {err}"
            );
        },
    );
}

#[test]
fn test_env_config_mesh_mode_no_ca_allowed_with_explicit_opt_out() {
    // Operators may explicitly acknowledge the insecure dev/test posture.
    with_env_vars(
        &[
            ("FERRUM_MODE", "mesh"),
            ("FERRUM_DP_CP_GRPC_URLS", "http://cp:50051"),
            (
                "FERRUM_CP_DP_GRPC_JWT_SECRET",
                "secret-padding-for-32-char-min!!",
            ),
            ("FERRUM_MESH_ALLOW_NO_CA", "true"),
        ],
        || {
            remove_var("FERRUM_MESH_PRODUCTION_MODE");
            remove_var("FERRUM_MESH_CA_BACKEND");
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.mode, OperatingMode::Mesh);
        },
    );
}

#[test]
fn test_env_config_mesh_mode_ca_backend_requires_workload_spiffe_id() {
    // A CA backend can now supply runtime identity, but it needs the local
    // workload SPIFFE ID so the issued SVID matches mesh policy/materialization
    // identity.
    with_env_vars(
        &[
            ("FERRUM_MODE", "mesh"),
            ("FERRUM_DP_CP_GRPC_URLS", "http://cp:50051"),
            (
                "FERRUM_CP_DP_GRPC_JWT_SECRET",
                "secret-padding-for-32-char-min!!",
            ),
            ("FERRUM_MESH_CA_BACKEND", "internal"),
        ],
        || {
            remove_var("FERRUM_MESH_PRODUCTION_MODE");
            remove_var("FERRUM_MESH_ALLOW_NO_CA");
            remove_var("FERRUM_GATEWAY_SVID_CERT_PATH");
            remove_var("FERRUM_GATEWAY_SVID_KEY_PATH");
            remove_var("FERRUM_GATEWAY_SVID_TRUST_BUNDLE_PATH");
            remove_var("FERRUM_MESH_WORKLOAD_SPIFFE_ID");
            let result = EnvConfig::from_env();
            assert!(result.is_err());
            assert!(
                result
                    .unwrap_err()
                    .contains("FERRUM_MESH_WORKLOAD_SPIFFE_ID")
            );
        },
    );
}

#[test]
fn test_env_config_mesh_mode_spire_backend_satisfies_production_identity_gate() {
    // A configured SPIRE backend plus local workload identity now supplies
    // runtime SVID material, so production mode does not require file SVID paths.
    with_env_vars(
        &[
            ("FERRUM_MODE", "mesh"),
            ("FERRUM_DP_CP_GRPC_URLS", "http://cp:50051"),
            (
                "FERRUM_CP_DP_GRPC_JWT_SECRET",
                "secret-padding-for-32-char-min!!",
            ),
            ("FERRUM_MESH_CA_BACKEND", "spire"),
            ("FERRUM_MESH_PRODUCTION_MODE", "true"),
            (
                "FERRUM_MESH_WORKLOAD_SPIFFE_ID",
                "spiffe://cluster.local/ns/default/sa/reviews",
            ),
        ],
        || {
            remove_var("FERRUM_MESH_ALLOW_NO_CA");
            remove_var("FERRUM_GATEWAY_SVID_CERT_PATH");
            remove_var("FERRUM_GATEWAY_SVID_KEY_PATH");
            remove_var("FERRUM_GATEWAY_SVID_TRUST_BUNDLE_PATH");
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.mode, OperatingMode::Mesh);
        },
    );
}

#[test]
fn test_env_config_non_mesh_mode_no_ca_backend_not_gated() {
    // The gate is mesh-mode specific: a non-mesh mode with no CA backend must
    // not be blocked by it.
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            (
                "FERRUM_FILE_CONFIG_PATH",
                "/tmp/ferrum-no-ca-gate-test.yaml",
            ),
            ("FERRUM_MESH_CA_BACKEND", "none"),
        ],
        || {
            remove_var("FERRUM_MESH_ALLOW_NO_CA");
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.mode, OperatingMode::File);
        },
    );
}

#[test]
fn test_env_config_mesh_mode_no_ca_refused_in_production_mode() {
    // FERRUM_MESH_PRODUCTION_MODE=true refuses an identity-less mesh
    // unconditionally, mirroring the bootstrap / static-attestor guardrails.
    with_env_vars(
        &[
            ("FERRUM_MODE", "mesh"),
            ("FERRUM_DP_CP_GRPC_URLS", "http://cp:50051"),
            (
                "FERRUM_CP_DP_GRPC_JWT_SECRET",
                "secret-padding-for-32-char-min!!",
            ),
            ("FERRUM_MESH_PRODUCTION_MODE", "true"),
        ],
        || {
            remove_var("FERRUM_MESH_CA_BACKEND");
            remove_var("FERRUM_MESH_ALLOW_NO_CA");
            let result = EnvConfig::from_env();
            assert!(result.is_err());
            assert!(
                result.unwrap_err().contains("FERRUM_MESH_PRODUCTION_MODE"),
                "production-mode refusal should name the guardrail var"
            );
        },
    );
}

#[test]
fn test_env_config_mesh_mode_production_mode_ignores_no_ca_opt_out() {
    // In production mode the dev opt-out must NOT re-open the no-CA posture.
    with_env_vars(
        &[
            ("FERRUM_MODE", "mesh"),
            ("FERRUM_DP_CP_GRPC_URLS", "http://cp:50051"),
            (
                "FERRUM_CP_DP_GRPC_JWT_SECRET",
                "secret-padding-for-32-char-min!!",
            ),
            ("FERRUM_MESH_PRODUCTION_MODE", "true"),
            ("FERRUM_MESH_ALLOW_NO_CA", "true"),
        ],
        || {
            remove_var("FERRUM_MESH_CA_BACKEND");
            let result = EnvConfig::from_env();
            assert!(
                result.is_err(),
                "production mode must refuse no-CA even with the opt-out set"
            );
            assert!(result.unwrap_err().contains("FERRUM_MESH_PRODUCTION_MODE"));
        },
    );
}

#[test]
fn test_env_config_mesh_mode_no_ca_with_gateway_svid_passes() {
    // File-based gateway SVID material is a workload identity independent of
    // the CA backend, so a CA=none mesh that supplies it is NOT identity-less
    // and must start without any opt-out — even though the CA backend is none.
    with_env_vars(
        &[
            ("FERRUM_MODE", "mesh"),
            ("FERRUM_DP_CP_GRPC_URLS", "http://cp:50051"),
            (
                "FERRUM_CP_DP_GRPC_JWT_SECRET",
                "secret-padding-for-32-char-min!!",
            ),
            ("FERRUM_GATEWAY_SVID_CERT_PATH", "/tmp/ferrum-svid.crt"),
            ("FERRUM_GATEWAY_SVID_KEY_PATH", "/tmp/ferrum-svid.key"),
            (
                "FERRUM_GATEWAY_SVID_TRUST_BUNDLE_PATH",
                "/tmp/ferrum-svid-bundle.pem",
            ),
        ],
        || {
            remove_var("FERRUM_MESH_PRODUCTION_MODE");
            remove_var("FERRUM_MESH_CA_BACKEND");
            remove_var("FERRUM_MESH_ALLOW_NO_CA");
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.mode, OperatingMode::Mesh);
        },
    );
}

#[test]
fn test_env_config_mesh_mode_gateway_svid_takes_precedence_over_ca_backend() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "mesh"),
            ("FERRUM_DP_CP_GRPC_URLS", "http://cp:50051"),
            (
                "FERRUM_CP_DP_GRPC_JWT_SECRET",
                "secret-padding-for-32-char-min!!",
            ),
            ("FERRUM_MESH_CA_BACKEND", "spire"),
            ("FERRUM_GATEWAY_SVID_CERT_PATH", "/tmp/ferrum-svid.crt"),
            ("FERRUM_GATEWAY_SVID_KEY_PATH", "/tmp/ferrum-svid.key"),
            (
                "FERRUM_GATEWAY_SVID_TRUST_BUNDLE_PATH",
                "/tmp/ferrum-svid-bundle.pem",
            ),
        ],
        || {
            remove_var("FERRUM_MESH_WORKLOAD_SPIFFE_ID");
            remove_var("FERRUM_MESH_PRODUCTION_MODE");
            remove_var("FERRUM_MESH_ALLOW_NO_CA");
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.mode, OperatingMode::Mesh);
        },
    );
}

/// Issue #3927: the three `FERRUM_GATEWAY_SVID_*` sources are loaded together
/// by `load_gateway_svid_bundle`, so a partial tuple is never a usable
/// workload identity. `validate` must refuse it with the same
/// together-or-not-at-all diagnostic startup uses, instead of falling through
/// to the generic no-identity error (which points at a CA backend the operator
/// did not ask for).
#[test]
fn test_env_config_mesh_rejects_incomplete_file_svid_tuple() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "mesh"),
            ("FERRUM_DP_CP_GRPC_URLS", "http://cp:50051"),
            (
                "FERRUM_CP_DP_GRPC_JWT_SECRET",
                "secret-padding-for-32-char-min!!",
            ),
            ("FERRUM_GATEWAY_SVID_CERT_PATH", "/tmp/ferrum-svid.crt"),
            ("FERRUM_GATEWAY_SVID_KEY_PATH", "/tmp/ferrum-svid.key"),
        ],
        || {
            remove_var("FERRUM_GATEWAY_SVID_TRUST_BUNDLE_PATH");
            remove_var("FERRUM_MESH_PRODUCTION_MODE");
            remove_var("FERRUM_MESH_CA_BACKEND");
            remove_var("FERRUM_MESH_ALLOW_NO_CA");
            let error = EnvConfig::from_env().expect_err("partial SVID tuple must fail");
            assert!(
                error.contains("file-based gateway SVID material is incomplete"),
                "got: {error}"
            );
            for var in [
                "FERRUM_GATEWAY_SVID_CERT_PATH",
                "FERRUM_GATEWAY_SVID_KEY_PATH",
                "FERRUM_GATEWAY_SVID_TRUST_BUNDLE_PATH",
            ] {
                assert!(error.contains(var), "diagnostic must name {var}: {error}");
            }
        },
    );
}

/// The no-identity dev opt-out acknowledges "no SVID material at all"; it must
/// not excuse a half-configured tuple that `ProxyState` construction would
/// reject anyway (issue #3927). Without this, `validate` reports OK for a mesh
/// that cannot start.
#[test]
fn test_env_config_mesh_incomplete_file_svid_tuple_not_excused_by_allow_no_ca() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "mesh"),
            ("FERRUM_DP_CP_GRPC_URLS", "http://cp:50051"),
            (
                "FERRUM_CP_DP_GRPC_JWT_SECRET",
                "secret-padding-for-32-char-min!!",
            ),
            (
                "FERRUM_GATEWAY_SVID_TRUST_BUNDLE_PATH",
                "/tmp/ferrum-svid-bundle.pem",
            ),
            ("FERRUM_MESH_ALLOW_NO_CA", "true"),
        ],
        || {
            remove_var("FERRUM_GATEWAY_SVID_CERT_PATH");
            remove_var("FERRUM_GATEWAY_SVID_KEY_PATH");
            remove_var("FERRUM_MESH_PRODUCTION_MODE");
            remove_var("FERRUM_MESH_CA_BACKEND");
            let error = EnvConfig::from_env().expect_err("bundle-only tuple must fail");
            assert!(
                error.contains("file-based gateway SVID material is incomplete"),
                "got: {error}"
            );
        },
    );
}

#[test]
fn test_env_config_mesh_workload_api_rejects_file_svid_override() {
    // Mesh startup deliberately suppresses automatic CA-backed issuance when
    // any explicit file SVID path is present. Validation must reject that
    // combination before accepting a Workload API surface with no issuer.
    with_env_vars(
        &[
            ("FERRUM_MODE", "mesh"),
            ("FERRUM_DP_CP_GRPC_URLS", "http://cp:50051"),
            (
                "FERRUM_CP_DP_GRPC_JWT_SECRET",
                "secret-padding-for-32-char-min!!",
            ),
            ("FERRUM_MESH_CA_BACKEND", "internal"),
            (
                "FERRUM_MESH_WORKLOAD_SPIFFE_ID",
                "spiffe://cluster.local/ns/default/sa/ferrum",
            ),
            ("FERRUM_MESH_CA_BOOTSTRAP_DEV", "true"),
            ("FERRUM_MESH_WORKLOAD_API_ENABLED", "true"),
            ("FERRUM_MESH_ALLOW_EPHEMERAL_JWT_KEY", "true"),
            ("FERRUM_GATEWAY_SVID_CERT_PATH", "/tmp/ferrum-svid.crt"),
            ("FERRUM_GATEWAY_SVID_KEY_PATH", "/tmp/ferrum-svid.key"),
            (
                "FERRUM_GATEWAY_SVID_TRUST_BUNDLE_PATH",
                "/tmp/ferrum-svid-bundle.pem",
            ),
        ],
        || {
            remove_var("FERRUM_MESH_PRODUCTION_MODE");
            let error = EnvConfig::from_env().expect_err(
                "file SVID override must not leave an enabled Workload API without an issuer",
            );
            assert!(error.contains("FERRUM_MESH_WORKLOAD_API_ENABLED"));
            assert!(error.contains("FERRUM_GATEWAY_SVID"));
            assert!(error.contains("overrides automatic CA-backed issuance"));
            let rendered =
                ferrum_edge::startup::render_startup_error(anyhow::Error::msg(error.clone()), &[]);
            assert_eq!(rendered, error);
            assert!(rendered.contains("Remove the FERRUM_GATEWAY_SVID_* override"));
            assert!(rendered.contains("or disable the Ferrum Workload API"));
        },
    );
}

#[test]
fn workload_api_spire_refusal_retains_complete_rendered_recovery_guidance() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "mesh"),
            ("FERRUM_DP_CP_GRPC_URLS", "http://127.0.0.1:50051"),
            (
                "FERRUM_CP_DP_GRPC_JWT_SECRET",
                "secret-padding-for-32-char-min!!",
            ),
            ("FERRUM_MESH_CA_BACKEND", "spire"),
            (
                "FERRUM_MESH_WORKLOAD_SPIFFE_ID",
                "spiffe://cluster.local/ns/default/sa/ferrum",
            ),
            ("FERRUM_MESH_WORKLOAD_API_ENABLED", "true"),
        ],
        || {
            let error =
                EnvConfig::from_env().expect_err("SPIRE cannot issue downstream identities");
            let rendered =
                ferrum_edge::startup::render_startup_error(anyhow::Error::msg(error.clone()), &[]);
            assert_eq!(rendered, error);
            for expected in [
                "FERRUM_MESH_WORKLOAD_API_ENABLED=true is not supported",
                "identity of the calling process",
                "cannot mint an X.509-SVID or a JWT-SVID for an attested downstream workload",
                "Point workloads at their local SPIRE agent socket",
                "FERRUM_MESH_SPIRE_AGENT_SOCKET",
                "FERRUM_MESH_CA_BACKEND=internal with FERRUM_MESH_JWT_SIGNING_KEY_PEM",
                "Ferrum still consumes the SPIRE X.509 SVID and trust bundles",
                "only serving a Workload API is refused",
            ] {
                assert!(rendered.contains(expected), "{rendered}");
            }
        },
    );
}

#[test]
fn test_env_config_mesh_workload_api_rejects_malformed_unix_identity_rule() {
    let socket_path = admitted_workload_api_socket_path();
    with_env_vars(
        &[
            ("FERRUM_MODE", "mesh"),
            ("FERRUM_DP_CP_GRPC_URLS", "http://cp:50051"),
            (
                "FERRUM_CP_DP_GRPC_JWT_SECRET",
                "secret-padding-for-32-char-min!!",
            ),
            ("FERRUM_MESH_CA_BACKEND", "internal"),
            (
                "FERRUM_MESH_WORKLOAD_SPIFFE_ID",
                "spiffe://cluster.local/ns/default/sa/ferrum",
            ),
            ("FERRUM_MESH_CA_BOOTSTRAP_DEV", "true"),
            ("FERRUM_MESH_WORKLOAD_API_ENABLED", "true"),
            ("FERRUM_MESH_ALLOW_EPHEMERAL_JWT_KEY", "true"),
            ("FERRUM_MESH_WORKLOAD_API_SOCKET_PATH", socket_path.as_str()),
            (
                "FERRUM_MESH_WORKLOAD_API_UNIX_IDENTITY_RULES",
                "uid:not-a-number=spiffe://cluster.local/ns/default/sa/app",
            ),
        ],
        || {
            remove_var("FERRUM_MESH_PRODUCTION_MODE");
            remove_var("FERRUM_MESH_ALLOW_STATIC_ID");
            let error = EnvConfig::from_env()
                .expect_err("validate must reject an attestor rule startup cannot parse");
            assert!(error.contains("FERRUM_MESH_WORKLOAD_API_UNIX_IDENTITY_RULES"));
            assert!(error.contains("not a numeric uid"));
        },
    );
}

#[test]
fn test_env_config_mesh_workload_api_requires_available_attestor() {
    let socket_path = admitted_workload_api_socket_path();
    with_env_vars(
        &[
            ("FERRUM_MODE", "mesh"),
            ("FERRUM_DP_CP_GRPC_URLS", "http://cp:50051"),
            (
                "FERRUM_CP_DP_GRPC_JWT_SECRET",
                "secret-padding-for-32-char-min!!",
            ),
            ("FERRUM_MESH_CA_BACKEND", "internal"),
            (
                "FERRUM_MESH_WORKLOAD_SPIFFE_ID",
                "spiffe://cluster.local/ns/default/sa/ferrum",
            ),
            ("FERRUM_MESH_CA_BOOTSTRAP_DEV", "true"),
            ("FERRUM_MESH_WORKLOAD_API_ENABLED", "true"),
            ("FERRUM_MESH_ALLOW_EPHEMERAL_JWT_KEY", "true"),
            ("FERRUM_MESH_WORKLOAD_API_SOCKET_PATH", socket_path.as_str()),
        ],
        || {
            remove_var("FERRUM_MESH_PRODUCTION_MODE");
            remove_var("FERRUM_MESH_ALLOW_STATIC_ID");
            remove_var("FERRUM_MESH_WORKLOAD_API_UNIX_IDENTITY_RULES");
            let error = EnvConfig::from_env()
                .expect_err("validate must reject a Workload API with no usable attestor");
            assert!(error.contains("FERRUM_MESH_WORKLOAD_API_ENABLED=true"));
            assert!(error.contains("requires at least one attestor"));
        },
    );
}

#[test]
fn test_env_config_mesh_mode_production_mode_accepts_numeric_one() {
    // FERRUM_MESH_PRODUCTION_MODE=1 must be honored (same truthy spelling as
    // EnvConfig bools), so the opt-out cannot re-open the no-identity posture.
    with_env_vars(
        &[
            ("FERRUM_MODE", "mesh"),
            ("FERRUM_DP_CP_GRPC_URLS", "http://cp:50051"),
            (
                "FERRUM_CP_DP_GRPC_JWT_SECRET",
                "secret-padding-for-32-char-min!!",
            ),
            ("FERRUM_MESH_PRODUCTION_MODE", "1"),
            ("FERRUM_MESH_ALLOW_NO_CA", "true"),
        ],
        || {
            remove_var("FERRUM_MESH_CA_BACKEND");
            remove_var("FERRUM_GATEWAY_SVID_CERT_PATH");
            remove_var("FERRUM_GATEWAY_SVID_KEY_PATH");
            remove_var("FERRUM_GATEWAY_SVID_TRUST_BUNDLE_PATH");
            let result = EnvConfig::from_env();
            assert!(
                result.is_err(),
                "PRODUCTION_MODE=1 must be treated as production and ignore the opt-out"
            );
            assert!(result.unwrap_err().contains("FERRUM_MESH_PRODUCTION_MODE"));
        },
    );
}

#[test]
fn test_env_config_mesh_mode_rejects_malformed_production_mode() {
    // A typo in the production flag must fail loudly (matching EnvConfig bool
    // parsing), not silently fall through to the non-production posture.
    with_env_vars(
        &[
            ("FERRUM_MODE", "mesh"),
            ("FERRUM_DP_CP_GRPC_URLS", "http://cp:50051"),
            (
                "FERRUM_CP_DP_GRPC_JWT_SECRET",
                "secret-padding-for-32-char-min!!",
            ),
            ("FERRUM_MESH_PRODUCTION_MODE", "yes"),
            ("FERRUM_MESH_ALLOW_NO_CA", "true"),
        ],
        || {
            remove_var("FERRUM_MESH_CA_BACKEND");
            remove_var("FERRUM_GATEWAY_SVID_CERT_PATH");
            remove_var("FERRUM_GATEWAY_SVID_KEY_PATH");
            remove_var("FERRUM_GATEWAY_SVID_TRUST_BUNDLE_PATH");
            let result = EnvConfig::from_env();
            assert!(result.is_err());
            assert!(
                result.unwrap_err().contains("FERRUM_MESH_PRODUCTION_MODE"),
                "a malformed production flag must be rejected loudly"
            );
        },
    );
}

#[test]
fn test_env_config_mesh_production_refuses_unbounded_federation_staleness() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "mesh"),
            ("FERRUM_DP_CP_GRPC_URLS", "https://cp:50051"),
            (
                "FERRUM_CP_DP_GRPC_JWT_SECRET",
                "secret-padding-for-32-char-min!!",
            ),
            ("FERRUM_MESH_PRODUCTION_MODE", "true"),
            ("FERRUM_MESH_CA_BACKEND", "spire"),
            (
                "FERRUM_MESH_WORKLOAD_SPIFFE_ID",
                "spiffe://cluster.local/ns/default/sa/reviews",
            ),
            ("FERRUM_MESH_FEDERATION_POLL_INTERVAL_SECONDS", "30"),
            ("FERRUM_MESH_FEDERATION_MAX_STALE_SECONDS", "0"),
        ],
        || {
            let result = EnvConfig::from_env();
            assert!(result.is_err());
            let err = result.unwrap_err();
            assert!(err.contains("FERRUM_MESH_FEDERATION_MAX_STALE_SECONDS"));
        },
    );
}

#[test]
fn test_env_config_mesh_production_refuses_unbounded_remote_discovery_staleness() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "mesh"),
            ("FERRUM_DP_CP_GRPC_URLS", "https://cp:50051"),
            (
                "FERRUM_CP_DP_GRPC_JWT_SECRET",
                "secret-padding-for-32-char-min!!",
            ),
            ("FERRUM_MESH_PRODUCTION_MODE", "true"),
            ("FERRUM_MESH_CA_BACKEND", "spire"),
            (
                "FERRUM_MESH_WORKLOAD_SPIFFE_ID",
                "spiffe://cluster.local/ns/default/sa/reviews",
            ),
            ("FERRUM_MESH_REMOTE_DISCOVERY_POLL_INTERVAL_SECONDS", "30"),
            ("FERRUM_MESH_REMOTE_DISCOVERY_MAX_STALE_SECONDS", "0"),
        ],
        || {
            let result = EnvConfig::from_env();
            assert!(result.is_err());
            let err = result.unwrap_err();
            assert!(err.contains("FERRUM_MESH_REMOTE_DISCOVERY_MAX_STALE_SECONDS"));
        },
    );
}

#[test]
fn test_env_config_mesh_production_refuses_remote_discovery_tls_no_verify() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "mesh"),
            ("FERRUM_DP_CP_GRPC_URLS", "https://cp:50051"),
            (
                "FERRUM_CP_DP_GRPC_JWT_SECRET",
                "secret-padding-for-32-char-min!!",
            ),
            ("FERRUM_MESH_PRODUCTION_MODE", "true"),
            ("FERRUM_MESH_CA_BACKEND", "spire"),
            (
                "FERRUM_MESH_WORKLOAD_SPIFFE_ID",
                "spiffe://cluster.local/ns/default/sa/reviews",
            ),
            ("FERRUM_MESH_REMOTE_DISCOVERY_POLL_INTERVAL_SECONDS", "30"),
            ("FERRUM_DP_GRPC_TLS_NO_VERIFY", "true"),
        ],
        || {
            let result = EnvConfig::from_env();
            assert!(result.is_err());
            let err = result.unwrap_err();
            assert!(err.contains("FERRUM_DP_GRPC_TLS_NO_VERIFY"));
        },
    );
}

/// Shared mesh + production posture used by the TLS no-verify production
/// guardrail tests. `EnvConfig::from_env()` is the same validation path both
/// `ferrum-edge validate` and runtime startup exercise before listeners or
/// background pollers start.
fn mesh_production_tls_guard_base_env() -> Vec<(&'static str, &'static str)> {
    vec![
        ("FERRUM_MODE", "mesh"),
        ("FERRUM_DP_CP_GRPC_URLS", "https://cp:50051"),
        (
            "FERRUM_CP_DP_GRPC_JWT_SECRET",
            "secret-padding-for-32-char-min!!",
        ),
        ("FERRUM_MESH_PRODUCTION_MODE", "true"),
        ("FERRUM_MESH_CA_BACKEND", "spire"),
        (
            "FERRUM_MESH_WORKLOAD_SPIFFE_ID",
            "spiffe://cluster.local/ns/default/sa/reviews",
        ),
    ]
}

#[test]
fn test_env_config_mesh_production_refuses_tls_no_verify() {
    let mut vars = mesh_production_tls_guard_base_env();
    vars.push(("FERRUM_TLS_NO_VERIFY", "true"));
    with_env_vars(&vars, || {
        remove_var("FERRUM_ADMIN_TLS_NO_VERIFY");
        let err = EnvConfig::from_env().expect_err("production must refuse TLS no-verify");
        assert!(
            err.contains("FERRUM_MESH_PRODUCTION_MODE=true"),
            "got: {err}"
        );
        assert!(err.contains("FERRUM_TLS_NO_VERIFY"), "got: {err}");
        assert!(
            !err.contains("FERRUM_ADMIN_TLS_NO_VERIFY"),
            "only the engaged bypass must be named: {err}"
        );
    });
}

#[test]
fn test_env_config_refuses_admin_tls_no_verify_with_client_ca_bundle() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_ADMIN_TLS_NO_VERIFY", "true"),
            (
                "FERRUM_ADMIN_TLS_CLIENT_CA_BUNDLE_PATH",
                "/etc/ferrum/admin-client-ca.pem",
            ),
        ],
        || {
            let err = EnvConfig::from_env()
                .expect_err("admin TLS no-verify paired with a client CA bundle must be refused");
            assert!(err.contains("FERRUM_ADMIN_TLS_NO_VERIFY"), "got: {err}");
            assert!(
                err.contains("FERRUM_ADMIN_TLS_CLIENT_CA_BUNDLE_PATH"),
                "got: {err}"
            );
        },
    );
}

#[test]
fn test_env_config_mesh_production_refuses_admin_tls_no_verify() {
    let mut vars = mesh_production_tls_guard_base_env();
    vars.push(("FERRUM_ADMIN_TLS_NO_VERIFY", "true"));
    with_env_vars(&vars, || {
        remove_var("FERRUM_TLS_NO_VERIFY");
        let err = EnvConfig::from_env().expect_err("production must refuse admin TLS no-verify");
        assert!(
            err.contains("FERRUM_MESH_PRODUCTION_MODE=true"),
            "got: {err}"
        );
        assert!(err.contains("FERRUM_ADMIN_TLS_NO_VERIFY"), "got: {err}");
        assert!(
            !err.contains("FERRUM_TLS_NO_VERIFY"),
            "only the engaged bypass must be named: {err}"
        );
    });
}

#[test]
fn test_env_config_mesh_production_refuses_both_tls_no_verify_flags() {
    let mut vars = mesh_production_tls_guard_base_env();
    vars.push(("FERRUM_TLS_NO_VERIFY", "true"));
    vars.push(("FERRUM_ADMIN_TLS_NO_VERIFY", "true"));
    with_env_vars(&vars, || {
        let err = EnvConfig::from_env().expect_err("production must refuse both bypasses");
        assert!(
            err.contains("FERRUM_MESH_PRODUCTION_MODE=true"),
            "got: {err}"
        );
        assert!(err.contains("FERRUM_TLS_NO_VERIFY"), "got: {err}");
        assert!(err.contains("FERRUM_ADMIN_TLS_NO_VERIFY"), "got: {err}");
        let tls_pos = err.find("FERRUM_TLS_NO_VERIFY").expect("tls flag named");
        let admin_pos = err
            .find("FERRUM_ADMIN_TLS_NO_VERIFY")
            .expect("admin flag named");
        assert!(
            tls_pos < admin_pos,
            "offender order must be deterministic (TLS then ADMIN): {err}"
        );
    });
}

#[test]
fn test_env_config_mesh_production_allows_verified_tls_with_custom_ca() {
    let ca_path = std::fs::canonicalize("tests/certs/server.crt")
        .expect("fixture CA")
        .to_str()
        .expect("utf-8 path")
        .to_string();
    with_env_vars(&mesh_production_tls_guard_base_env(), || {
        remove_var("FERRUM_TLS_NO_VERIFY");
        remove_var("FERRUM_ADMIN_TLS_NO_VERIFY");
        // SAFETY: ENV_LOCK is held by with_env_vars.
        unsafe {
            std::env::set_var("FERRUM_TLS_CA_BUNDLE_PATH", &ca_path);
        }
        let result = EnvConfig::from_env();
        unsafe {
            std::env::remove_var("FERRUM_TLS_CA_BUNDLE_PATH");
        }
        let config =
            result.expect("production mesh with verified TLS and a custom CA must validate");
        assert!(!config.tls_no_verify);
        assert!(!config.admin_tls_no_verify);
        assert_eq!(config.tls_ca_bundle_path.as_deref(), Some(ca_path.as_str()));
    });
}

#[test]
fn test_env_config_mesh_non_production_allows_tls_no_verify_opt_in() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "mesh"),
            ("FERRUM_DP_CP_GRPC_URLS", "https://cp:50051"),
            (
                "FERRUM_CP_DP_GRPC_JWT_SECRET",
                "secret-padding-for-32-char-min!!",
            ),
            ("FERRUM_MESH_PRODUCTION_MODE", "false"),
            ("FERRUM_MESH_CA_BACKEND", "spire"),
            (
                "FERRUM_MESH_WORKLOAD_SPIFFE_ID",
                "spiffe://cluster.local/ns/default/sa/reviews",
            ),
            ("FERRUM_TLS_NO_VERIFY", "true"),
            ("FERRUM_ADMIN_TLS_NO_VERIFY", "true"),
            ("FERRUM_MESH_ALLOW_NO_CA", "false"),
        ],
        || {
            let config = EnvConfig::from_env()
                .expect("non-production mesh must preserve the development no-verify opt-in");
            assert!(config.tls_no_verify);
            assert!(config.admin_tls_no_verify);
        },
    );
}

#[test]
fn test_env_config_mesh_production_tls_no_verify_guard_is_topology_independent() {
    // The EnvConfig guard is mode-scoped, not topology-scoped: every mesh
    // topology must fail closed before topology-specific startup can run.
    for topology in [
        "sidecar",
        "ambient",
        "service_waypoint",
        "node_waypoint",
        "east_west_gateway",
        "egress_gateway",
    ] {
        let mut vars = mesh_production_tls_guard_base_env();
        vars.push(("FERRUM_MESH_TOPOLOGY", topology));
        vars.push(("FERRUM_TLS_NO_VERIFY", "true"));
        with_env_vars(&vars, || {
            remove_var("FERRUM_ADMIN_TLS_NO_VERIFY");
            let err = EnvConfig::from_env().unwrap_err();
            assert!(
                err.contains("FERRUM_TLS_NO_VERIFY"),
                "topology {topology} must still refuse TLS no-verify: {err}"
            );
            assert!(
                err.contains("FERRUM_MESH_PRODUCTION_MODE=true"),
                "topology {topology}: {err}"
            );
        });
    }
}

#[test]
fn test_env_config_mesh_production_tls_no_verify_validation_path_parity() {
    // `from_env` is the shared parse+validate entrypoint for both the
    // `validate` CLI and runtime startup. Re-running it under the same
    // production+bypass posture must yield the same fail-closed verdict and
    // name the same offender — proving the guard is not a one-shot side path.
    let mut vars = mesh_production_tls_guard_base_env();
    vars.push(("FERRUM_ADMIN_TLS_NO_VERIFY", "true"));
    with_env_vars(&vars, || {
        remove_var("FERRUM_TLS_NO_VERIFY");
        let first = EnvConfig::from_env().expect_err("first validate");
        let second = EnvConfig::from_env().expect_err("second validate");
        assert_eq!(first, second);
        assert!(first.contains("FERRUM_ADMIN_TLS_NO_VERIFY"));
        assert!(first.contains("FERRUM_MESH_PRODUCTION_MODE=true"));
    });
}

#[test]
fn test_env_config_mesh_mode_blank_gateway_svid_paths_are_not_identity() {
    // Empty / whitespace SVID paths (`Some("")`) provide no usable cert/key, so
    // they must NOT satisfy the identity check — production mode must still
    // refuse the identity-less posture.
    with_env_vars(
        &[
            ("FERRUM_MODE", "mesh"),
            ("FERRUM_DP_CP_GRPC_URLS", "http://cp:50051"),
            (
                "FERRUM_CP_DP_GRPC_JWT_SECRET",
                "secret-padding-for-32-char-min!!",
            ),
            ("FERRUM_GATEWAY_SVID_CERT_PATH", ""),
            ("FERRUM_GATEWAY_SVID_KEY_PATH", "   "),
            ("FERRUM_MESH_PRODUCTION_MODE", "true"),
        ],
        || {
            remove_var("FERRUM_MESH_CA_BACKEND");
            remove_var("FERRUM_MESH_ALLOW_NO_CA");
            let result = EnvConfig::from_env();
            assert!(
                result.is_err(),
                "blank SVID paths must not count as identity; production mode must refuse"
            );
            assert!(result.unwrap_err().contains("FERRUM_MESH_PRODUCTION_MODE"));
        },
    );
}

#[test]
fn test_env_config_cp_mode_missing_grpc_listen() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "cp"),
            (
                "FERRUM_ADMIN_JWT_SECRET",
                "secret-padding-for-32-characters!!",
            ),
            ("FERRUM_DB_TYPE", "sqlite"),
            ("FERRUM_DB_URL", "sqlite::memory:"),
            (
                "FERRUM_CP_DP_GRPC_JWT_SECRET",
                "grpc-secret-padding-32-char-min!",
            ),
            // Default 0.0.0.0:50051 plaintext bind requires the explicit opt-in
            // under the secure-by-default CP/DP transport policy.
            ("FERRUM_CP_DP_GRPC_ALLOW_PLAINTEXT", "true"),
        ],
        || {
            remove_var("FERRUM_CP_GRPC_LISTEN_ADDR");
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(
                config.cp_grpc_listen_addr,
                Some("0.0.0.0:50051".to_string())
            );
        },
    );
}

#[test]
fn test_env_config_cp_mode_missing_grpc_jwt_secret() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "cp"),
            (
                "FERRUM_ADMIN_JWT_SECRET",
                "secret-padding-for-32-characters!!",
            ),
            ("FERRUM_DB_TYPE", "sqlite"),
            ("FERRUM_DB_URL", "sqlite::memory:"),
            ("FERRUM_CP_GRPC_LISTEN_ADDR", "0.0.0.0:50051"),
        ],
        || {
            remove_var("FERRUM_CP_DP_GRPC_JWT_SECRET");
            let result = EnvConfig::from_env();
            assert!(result.is_err());
            assert!(result.unwrap_err().contains("FERRUM_CP_DP_GRPC_JWT_SECRET"));
        },
    );
}

/// The sample `docker-compose.yml` passes `${FERRUM_CP_DP_GRPC_JWT_SECRET:-}`,
/// so a missing secret reaches the gateway as an empty string rather than an
/// unset variable (issue #7573). CP and DP must refuse it at startup and name
/// the variable, exactly as they do when it is unset.
#[test]
fn test_env_config_cp_and_dp_refuse_empty_grpc_jwt_secret() {
    let admin = (
        "FERRUM_ADMIN_JWT_SECRET",
        "secret-padding-for-32-characters!!",
    );
    let empty_secret = ("FERRUM_CP_DP_GRPC_JWT_SECRET", "");
    let cases: [(&str, Vec<(&str, &str)>); 2] = [
        (
            "cp mode",
            vec![
                ("FERRUM_MODE", "cp"),
                admin,
                ("FERRUM_DB_TYPE", "sqlite"),
                ("FERRUM_DB_URL", "sqlite::memory:"),
                ("FERRUM_CP_GRPC_LISTEN_ADDR", "0.0.0.0:50051"),
                ("FERRUM_CP_DP_GRPC_ALLOW_PLAINTEXT", "true"),
                empty_secret,
            ],
        ),
        (
            "dp mode",
            vec![
                ("FERRUM_MODE", "dp"),
                admin,
                ("FERRUM_DP_CP_GRPC_URLS", "http://cp:50051"),
                ("FERRUM_CP_DP_GRPC_ALLOW_PLAINTEXT", "true"),
                empty_secret,
            ],
        ),
    ];
    for (mode, vars) in cases {
        with_env_vars(&vars, || {
            let error = EnvConfig::from_env()
                .expect_err("an empty FERRUM_CP_DP_GRPC_JWT_SECRET must be refused");
            assert!(
                error.contains("FERRUM_CP_DP_GRPC_JWT_SECRET is required in"),
                "{mode}: unexpected error: {error}"
            );
        });
    }
}

#[test]
fn test_env_config_default_ports() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
        ],
        || {
            remove_var("FERRUM_PROXY_HTTP_PORT");
            remove_var("FERRUM_PROXY_HTTPS_PORT");
            remove_var("FERRUM_ADMIN_HTTP_PORT");
            remove_var("FERRUM_ADMIN_HTTPS_PORT");

            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.proxy_http_port, 8000);
            assert_eq!(config.proxy_https_port, 8443);
            assert_eq!(config.admin_http_port, 9000);
            assert_eq!(config.admin_https_port, 9443);
        },
    );
}

#[test]
fn test_env_config_custom_ports() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_PROXY_HTTP_PORT", "3000"),
            ("FERRUM_ADMIN_HTTP_PORT", "4000"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.proxy_http_port, 3000);
            assert_eq!(config.admin_http_port, 4000);
        },
    );
}

#[test]
fn test_compression_algorithm_gates_default_enabled() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
        ],
        || {
            remove_var("FERRUM_COMPRESSION_GZIP_ENABLED");
            remove_var("FERRUM_COMPRESSION_BROTLI_ENABLED");
            let config = EnvConfig::from_env().unwrap();
            assert!(config.compression_gzip_enabled);
            assert!(config.compression_brotli_enabled);
        },
    );
}

#[test]
fn test_compression_algorithm_gates_parse_independently() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_COMPRESSION_GZIP_ENABLED", "false"),
            ("FERRUM_COMPRESSION_BROTLI_ENABLED", "true"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert!(!config.compression_gzip_enabled);
            assert!(config.compression_brotli_enabled);
        },
    );
}

#[test]
fn test_env_config_default_log_level() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
        ],
        || {
            remove_var("FERRUM_LOG_LEVEL");
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.log_level, "warn");
        },
    );
}

#[test]
fn test_env_config_http3_advertised_port() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_HTTP3_ADVERTISED_PORT", "443"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.http3_advertised_port, 443);
        },
    );
}

#[test]
fn test_env_config_http3_defaults() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
        ],
        || {
            remove_var("FERRUM_ENABLE_HTTP3");
            remove_var("FERRUM_HTTP3_ADVERTISED_PORT");
            remove_var("FERRUM_HTTP3_IDLE_TIMEOUT");
            remove_var("FERRUM_HTTP3_MAX_STREAMS");
            remove_var("FERRUM_HTTP3_STREAM_RECEIVE_WINDOW");
            remove_var("FERRUM_HTTP3_RECEIVE_WINDOW");
            remove_var("FERRUM_HTTP3_SEND_WINDOW");
            remove_var("FERRUM_HTTP3_BACKEND_STREAM_RECEIVE_WINDOW");
            remove_var("FERRUM_HTTP3_BACKEND_RECEIVE_WINDOW");
            remove_var("FERRUM_HTTP3_BACKEND_SEND_WINDOW");
            remove_var("FERRUM_FRONTEND_H2_INITIAL_STREAM_WINDOW_SIZE");
            remove_var("FERRUM_FRONTEND_H2_INITIAL_CONNECTION_WINDOW_SIZE");
            remove_var("FERRUM_FRONTEND_H2_MAX_FRAME_SIZE");

            let config = EnvConfig::from_env().unwrap();
            assert!(!config.enable_http3);
            assert_eq!(config.http3_advertised_port, 0);
            assert_eq!(config.http3_idle_timeout, 30);
            assert_eq!(config.http3_max_streams, 1000);
            // Frontend H3 defaults (conservative for untrusted clients)
            assert_eq!(config.http3_stream_receive_window, 262_144);
            assert_eq!(config.http3_receive_window, 2_097_152);
            assert_eq!(config.http3_send_window, 2_097_152);
            // Backend H3 defaults (throughput-tuned, trusted upstream plane)
            assert_eq!(config.http3_backend_stream_receive_window, 8_388_608);
            assert_eq!(config.http3_backend_receive_window, 33_554_432);
            assert_eq!(config.http3_backend_send_window, 8_388_608);
            assert_eq!(config.http3_connections_per_backend, 4);
            assert_eq!(config.http3_pool_idle_timeout_seconds, 120);
            assert_eq!(config.http3_request_body_channel_capacity, 32);
            // Frontend H2 defaults (conservative for untrusted clients)
            assert_eq!(config.frontend_h2_initial_stream_window_size, 262_144);
            assert_eq!(config.frontend_h2_initial_connection_window_size, 2_097_152);
            assert_eq!(config.frontend_h2_max_frame_size, 16_384);
            assert_eq!(config.server_http2_max_pending_accept_reset_streams, 64);
            assert_eq!(config.server_http2_max_local_error_reset_streams, 256);
            assert_eq!(config.websocket_max_connections, 20_000);
            assert_eq!(config.websocket_max_connections_per_ip, 0);
        },
    );
}

#[test]
fn test_http3_connections_per_backend_from_env() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_HTTP3_CONNECTIONS_PER_BACKEND", "8"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.http3_connections_per_backend, 8);
        },
    );
}

#[test]
fn test_http3_connections_per_backend_clamps_zero() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_HTTP3_CONNECTIONS_PER_BACKEND", "0"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.http3_connections_per_backend, 1);
        },
    );
}

#[test]
fn test_http3_pool_idle_timeout_from_env() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_HTTP3_POOL_IDLE_TIMEOUT_SECONDS", "45"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.http3_pool_idle_timeout_seconds, 45);
        },
    );
}

#[test]
fn test_http3_request_body_channel_capacity_from_env() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_HTTP3_REQUEST_BODY_CHANNEL_CAPACITY", "64"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.http3_request_body_channel_capacity, 64);
        },
    );
}

#[test]
fn test_http3_request_body_channel_capacity_clamped_below_min() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_HTTP3_REQUEST_BODY_CHANNEL_CAPACITY", "0"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.http3_request_body_channel_capacity, 1);
        },
    );
}

#[test]
fn test_http3_request_body_channel_capacity_clamped_above_max() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_HTTP3_REQUEST_BODY_CHANNEL_CAPACITY", "2048"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.http3_request_body_channel_capacity, 1024);
        },
    );
}

#[test]
fn test_http3_request_body_channel_capacity_non_numeric_rejected() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_HTTP3_REQUEST_BODY_CHANNEL_CAPACITY", "many"),
        ],
        || {
            let result = EnvConfig::from_env();
            assert!(result.is_err());
            let err = result.err().unwrap();
            assert!(
                err.contains("FERRUM_HTTP3_REQUEST_BODY_CHANNEL_CAPACITY"),
                "unexpected error: {err}"
            );
        },
    );
}

#[test]
fn test_http3_coalesce_min_default() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
        ],
        || {
            remove_var("FERRUM_HTTP3_COALESCE_MIN_BYTES");
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.http3_coalesce_min_bytes, 32_768);
        },
    );
}

#[test]
fn test_http3_coalesce_min_from_env() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_HTTP3_COALESCE_MIN_BYTES", "16384"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.http3_coalesce_min_bytes, 16_384);
        },
    );
}

#[test]
fn test_http3_coalesce_min_clamped_above_max() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_HTTP3_COALESCE_MIN_BYTES", "262144"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.http3_coalesce_min_bytes, 32_768);
        },
    );
}

#[test]
fn test_http3_coalesce_min_clamped_below_floor() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_HTTP3_COALESCE_MIN_BYTES", "512"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.http3_coalesce_min_bytes, 1024);
        },
    );
}

#[test]
fn test_http3_coalesce_max_default() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
        ],
        || {
            remove_var("FERRUM_HTTP3_COALESCE_MAX_BYTES");
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.http3_coalesce_max_bytes, 32_768);
        },
    );
}

#[test]
fn test_http3_coalesce_max_from_env() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_HTTP3_COALESCE_MAX_BYTES", "131072"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.http3_coalesce_max_bytes, 131_072);
        },
    );
}

#[test]
fn test_http3_coalesce_max_clamped_above_cap() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_HTTP3_COALESCE_MAX_BYTES", "2097152"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.http3_coalesce_max_bytes, 1_048_576);
        },
    );
}

#[test]
fn test_http3_coalesce_max_clamped_below_floor() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_HTTP3_COALESCE_MAX_BYTES", "512"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.http3_coalesce_max_bytes, 1024);
        },
    );
}

#[test]
fn test_http3_coalesce_min_clamped_to_runtime_max() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_HTTP3_COALESCE_MAX_BYTES", "16384"),
            ("FERRUM_HTTP3_COALESCE_MIN_BYTES", "65536"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.http3_coalesce_max_bytes, 16_384);
            assert_eq!(config.http3_coalesce_min_bytes, 16_384);
        },
    );
}

#[test]
fn test_http3_coalesce_min_allows_large_value_when_max_raised() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_HTTP3_COALESCE_MAX_BYTES", "262144"),
            ("FERRUM_HTTP3_COALESCE_MIN_BYTES", "131072"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.http3_coalesce_max_bytes, 262_144);
            assert_eq!(config.http3_coalesce_min_bytes, 131_072);
        },
    );
}

#[test]
fn test_h3_request_body_drain_ms_default() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
        ],
        || {
            remove_var("FERRUM_H3_REQUEST_BODY_DRAIN_MS");
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.h3_request_body_drain_ms, 50);
        },
    );
}

#[test]
fn test_h3_request_body_drain_ms_from_env() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_H3_REQUEST_BODY_DRAIN_MS", "200"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.h3_request_body_drain_ms, 200);
        },
    );
}

#[test]
fn test_h3_request_body_drain_ms_zero_disables() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_H3_REQUEST_BODY_DRAIN_MS", "0"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.h3_request_body_drain_ms, 0);
        },
    );
}

#[test]
fn test_h3_request_body_drain_ms_clamped_above_cap() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_H3_REQUEST_BODY_DRAIN_MS", "5000"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.h3_request_body_drain_ms, 1000);
        },
    );
}

#[test]
fn test_http3_coalesce_min_non_numeric_rejected() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_HTTP3_COALESCE_MIN_BYTES", "abc"),
        ],
        || {
            let result = EnvConfig::from_env();
            assert!(result.is_err());
            let err = result.err().unwrap();
            assert!(
                err.contains("FERRUM_HTTP3_COALESCE_MIN_BYTES"),
                "unexpected error: {err}"
            );
        },
    );
}

#[test]
fn test_http3_flush_interval_default() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
        ],
        || {
            remove_var("FERRUM_HTTP3_FLUSH_INTERVAL_MICROS");
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.http3_flush_interval_micros, 200);
        },
    );
}

#[test]
fn test_http3_flush_interval_from_env() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_HTTP3_FLUSH_INTERVAL_MICROS", "500"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.http3_flush_interval_micros, 500);
        },
    );
}

#[test]
fn test_http3_flush_interval_floor() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_HTTP3_FLUSH_INTERVAL_MICROS", "10"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.http3_flush_interval_micros, 50);
        },
    );
}

#[test]
fn test_http3_flush_interval_ceiling() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_HTTP3_FLUSH_INTERVAL_MICROS", "200000"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.http3_flush_interval_micros, 100_000);
        },
    );
}

/// Backend H3 flow-control windows parse from their own variables and do not
/// disturb the hardened frontend triple (issue #4755).
#[test]
fn test_http3_backend_windows_from_env() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_HTTP3_BACKEND_STREAM_RECEIVE_WINDOW", "16777216"),
            ("FERRUM_HTTP3_BACKEND_RECEIVE_WINDOW", "67108864"),
            ("FERRUM_HTTP3_BACKEND_SEND_WINDOW", "16777216"),
        ],
        || {
            remove_var("FERRUM_HTTP3_STREAM_RECEIVE_WINDOW");
            remove_var("FERRUM_HTTP3_RECEIVE_WINDOW");
            remove_var("FERRUM_HTTP3_SEND_WINDOW");

            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.http3_backend_stream_receive_window, 16_777_216);
            assert_eq!(config.http3_backend_receive_window, 67_108_864);
            assert_eq!(config.http3_backend_send_window, 16_777_216);
            // Frontend triple untouched.
            assert_eq!(config.http3_stream_receive_window, 262_144);
            assert_eq!(config.http3_receive_window, 2_097_152);
            assert_eq!(config.http3_send_window, 2_097_152);
        },
    );
}

/// Raising the frontend windows must not move the backend plane either.
#[test]
fn test_http3_frontend_windows_do_not_move_the_backend_plane() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_HTTP3_STREAM_RECEIVE_WINDOW", "1048576"),
            ("FERRUM_HTTP3_RECEIVE_WINDOW", "4194304"),
            ("FERRUM_HTTP3_SEND_WINDOW", "4194304"),
        ],
        || {
            remove_var("FERRUM_HTTP3_BACKEND_STREAM_RECEIVE_WINDOW");
            remove_var("FERRUM_HTTP3_BACKEND_RECEIVE_WINDOW");
            remove_var("FERRUM_HTTP3_BACKEND_SEND_WINDOW");

            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.http3_stream_receive_window, 1_048_576);
            assert_eq!(config.http3_receive_window, 4_194_304);
            assert_eq!(config.http3_send_window, 4_194_304);
            assert_eq!(config.http3_backend_stream_receive_window, 8_388_608);
            assert_eq!(config.http3_backend_receive_window, 33_554_432);
            assert_eq!(config.http3_backend_send_window, 8_388_608);
        },
    );
}

/// A zero QUIC flow-control window grants no credit at all, so it is refused
/// on BOTH trust planes rather than silently installed.
#[test]
fn test_http3_zero_flow_control_window_rejected() {
    for key in [
        "FERRUM_HTTP3_STREAM_RECEIVE_WINDOW",
        "FERRUM_HTTP3_RECEIVE_WINDOW",
        "FERRUM_HTTP3_SEND_WINDOW",
        "FERRUM_HTTP3_BACKEND_STREAM_RECEIVE_WINDOW",
        "FERRUM_HTTP3_BACKEND_RECEIVE_WINDOW",
        "FERRUM_HTTP3_BACKEND_SEND_WINDOW",
    ] {
        with_env_vars(
            &[
                ("FERRUM_MODE", "file"),
                ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
                (key, "0"),
            ],
            || {
                let err = EnvConfig::from_env()
                    .err()
                    .unwrap_or_else(|| panic!("{key}=0 must be refused"));
                assert!(err.contains(key), "refusal must name {key}: {err}");
            },
        );
    }
}

/// A receive window above the QUIC variable-length integer range used to be
/// swallowed at connection-setup time and replaced by the compiled default.
#[test]
fn test_http3_receive_window_above_varint_range_rejected() {
    for key in [
        "FERRUM_HTTP3_STREAM_RECEIVE_WINDOW",
        "FERRUM_HTTP3_RECEIVE_WINDOW",
        "FERRUM_HTTP3_BACKEND_STREAM_RECEIVE_WINDOW",
        "FERRUM_HTTP3_BACKEND_RECEIVE_WINDOW",
    ] {
        // QUIC_VARINT_MAX_U64 + 1.
        let over = (1u64 << 62).to_string();
        with_env_vars(
            &[
                ("FERRUM_MODE", "file"),
                ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
                (key, over.as_str()),
            ],
            || {
                let err = EnvConfig::from_env()
                    .err()
                    .unwrap_or_else(|| panic!("{key} above the varint range must be refused"));
                assert!(err.contains(key), "refusal must name {key}: {err}");
            },
        );
    }
}

/// The varint bound itself is admitted — the refusal is strictly above it.
#[test]
fn test_http3_receive_window_at_varint_max_accepted() {
    let at_max = ((1u64 << 62) - 1).to_string();
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_HTTP3_BACKEND_RECEIVE_WINDOW", at_max.as_str()),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.http3_backend_receive_window, (1u64 << 62) - 1);
        },
    );
}

#[test]
fn test_http3_initial_mtu_default() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
        ],
        || {
            remove_var("FERRUM_HTTP3_INITIAL_MTU");
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.http3_initial_mtu, 1500);
        },
    );
}

#[test]
fn test_http3_initial_mtu_from_env() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_HTTP3_INITIAL_MTU", "1350"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.http3_initial_mtu, 1350);
        },
    );
}

#[test]
fn test_http3_max_unvalidated_handshakes_default() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
        ],
        || {
            remove_var("FERRUM_HTTP3_MAX_UNVALIDATED_HANDSHAKES");
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.http3_max_unvalidated_handshakes, 1024);
        },
    );
}

/// `0` is accepted and means "send a Retry to every unvalidated client".
#[test]
fn test_http3_max_unvalidated_handshakes_from_env() {
    for (raw, expected) in [("0", 0usize), ("64", 64usize)] {
        with_env_vars(
            &[
                ("FERRUM_MODE", "file"),
                ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
                ("FERRUM_HTTP3_MAX_UNVALIDATED_HANDSHAKES", raw),
            ],
            || {
                let config = EnvConfig::from_env().unwrap();
                assert_eq!(config.http3_max_unvalidated_handshakes, expected);
            },
        );
    }
}

#[test]
fn test_http3_initial_mtu_below_min_rejected() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_HTTP3_INITIAL_MTU", "1199"),
        ],
        || {
            let result = EnvConfig::from_env();
            assert!(result.is_err());
            let err = result.err().unwrap();
            assert!(
                err.contains("FERRUM_HTTP3_INITIAL_MTU"),
                "unexpected error: {err}"
            );
        },
    );
}

#[test]
fn test_http3_initial_mtu_above_max_rejected() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_HTTP3_INITIAL_MTU", "65528"),
        ],
        || {
            let result = EnvConfig::from_env();
            assert!(result.is_err());
            let err = result.err().unwrap();
            assert!(
                err.contains("FERRUM_HTTP3_INITIAL_MTU"),
                "unexpected error: {err}"
            );
        },
    );
}

#[test]
fn test_http3_initial_mtu_u16_overflow_rejected() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_HTTP3_INITIAL_MTU", "70000"),
        ],
        || {
            let result = EnvConfig::from_env();
            assert!(result.is_err());
            let err = result.err().unwrap();
            assert!(
                err.contains("FERRUM_HTTP3_INITIAL_MTU"),
                "unexpected error: {err}"
            );
        },
    );
}

#[test]
fn test_http3_initial_mtu_non_numeric_rejected() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_HTTP3_INITIAL_MTU", "abc"),
        ],
        || {
            let result = EnvConfig::from_env();
            assert!(result.is_err());
            let err = result.err().unwrap();
            assert!(
                err.contains("FERRUM_HTTP3_INITIAL_MTU"),
                "unexpected error: {err}"
            );
        },
    );
}

#[test]
fn test_env_config_http2_reset_and_websocket_limits_custom() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_SERVER_HTTP2_MAX_PENDING_ACCEPT_RESET_STREAMS", "96"),
            ("FERRUM_SERVER_HTTP2_MAX_LOCAL_ERROR_RESET_STREAMS", "384"),
            ("FERRUM_WEBSOCKET_MAX_CONNECTIONS", "4000"),
            ("FERRUM_WEBSOCKET_MAX_CONNECTIONS_PER_IP", "7"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.server_http2_max_pending_accept_reset_streams, 96);
            assert_eq!(config.server_http2_max_local_error_reset_streams, 384);
            assert_eq!(config.websocket_max_connections, 4000);
            assert_eq!(config.websocket_max_connections_per_ip, 7);
        },
    );
}

/// The stream-listener per-source admission bounds ship enabled by default
/// (issue #4544): a listener with no per-source cap can be taken down by one
/// client. `0` remains the explicit opt-out.
#[test]
fn test_stream_per_source_admission_defaults_are_non_zero() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.tcp_max_connections_per_ip, 256);
            assert_eq!(config.udp_max_sessions_per_ip, 1024);
        },
    );
}

#[test]
fn test_stream_per_source_admission_is_overridable_and_zero_disables() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_TCP_MAX_CONNECTIONS_PER_IP", "4"),
            ("FERRUM_UDP_MAX_SESSIONS_PER_IP", "0"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.tcp_max_connections_per_ip, 4);
            assert_eq!(
                config.udp_max_sessions_per_ip, 0,
                "0 must remain the explicit unlimited sentinel"
            );
        },
    );
}

#[test]
fn test_websocket_max_connections_per_ip_zero_disables() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_WEBSOCKET_MAX_CONNECTIONS_PER_IP", "0"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.websocket_max_connections_per_ip, 0);
        },
    );
}

#[test]
fn test_env_config_dns_overrides_parsing() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            (
                "FERRUM_DNS_OVERRIDES",
                r#"{"myhost.local":"10.0.0.1","other.local":"10.0.0.2"}"#,
            ),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.dns_overrides.len(), 2);
            assert_eq!(
                config.dns_overrides.get("myhost.local").unwrap(),
                "10.0.0.1"
            );
            assert_eq!(config.dns_overrides.get("other.local").unwrap(), "10.0.0.2");
        },
    );
}

#[test]
fn test_env_config_dns_overrides_empty() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
        ],
        || {
            remove_var("FERRUM_DNS_OVERRIDES");
            let config = EnvConfig::from_env().unwrap();
            assert!(config.dns_overrides.is_empty());
        },
    );
}

#[test]
fn test_env_config_tls_flags() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_TLS_NO_VERIFY", "true"),
            ("FERRUM_ADMIN_TLS_NO_VERIFY", "true"),
            ("FERRUM_ADMIN_READ_ONLY", "true"),
            ("FERRUM_ADMIN_AUDIT_ENABLED", "true"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert!(config.tls_no_verify);
            assert!(config.admin_tls_no_verify);
            assert!(config.admin_read_only);
            assert!(config.admin_audit_enabled);
        },
    );
}

#[test]
fn test_env_config_tls_flags_default_false() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
        ],
        || {
            remove_var("FERRUM_TLS_NO_VERIFY");
            remove_var("FERRUM_ADMIN_TLS_NO_VERIFY");
            remove_var("FERRUM_ADMIN_READ_ONLY");
            remove_var("FERRUM_ADMIN_AUDIT_ENABLED");

            let config = EnvConfig::from_env().unwrap();
            assert!(!config.tls_no_verify);
            assert!(!config.admin_tls_no_verify);
            assert!(!config.admin_read_only);
            assert!(!config.admin_audit_enabled);
        },
    );
}

#[test]
fn test_env_config_gateway_svid_paths() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            (
                "FERRUM_GATEWAY_SVID_CERT_PATH",
                "/etc/ferrum/svid/gateway-chain.pem",
            ),
            (
                "FERRUM_GATEWAY_SVID_KEY_PATH",
                "/etc/ferrum/svid/gateway-key.pem",
            ),
            (
                "FERRUM_GATEWAY_SVID_TRUST_BUNDLE_PATH",
                "/etc/ferrum/svid/trust-bundle.pem",
            ),
            (
                "FERRUM_GATEWAY_SPIFFE_ID",
                "spiffe://corp.example/ns/gateway/sa/edge",
            ),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(
                config.gateway_svid_cert_path.as_deref(),
                Some("/etc/ferrum/svid/gateway-chain.pem")
            );
            assert_eq!(
                config.gateway_svid_key_path.as_deref(),
                Some("/etc/ferrum/svid/gateway-key.pem")
            );
            assert_eq!(
                config.gateway_svid_trust_bundle_path.as_deref(),
                Some("/etc/ferrum/svid/trust-bundle.pem")
            );
            assert_eq!(
                config.gateway_spiffe_id.as_deref(),
                Some("spiffe://corp.example/ns/gateway/sa/edge")
            );
        },
    );
}

#[test]
fn test_env_config_request_limits_defaults() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
        ],
        || {
            remove_var("FERRUM_MAX_HEADER_SIZE_BYTES");
            remove_var("FERRUM_MAX_REQUEST_BODY_SIZE_BYTES");

            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.max_header_size_bytes, 32768);
            assert_eq!(config.max_single_header_size_bytes, 16384);
            assert_eq!(config.max_request_body_size_bytes, 10_485_760);
            assert_eq!(config.max_response_body_size_bytes, 10_485_760);
            assert_eq!(config.max_header_count, 100);
            assert_eq!(config.max_url_length_bytes, 8_192);
            assert_eq!(config.max_query_params, 100);
            assert_eq!(config.max_grpc_recv_size_bytes, 4_194_304);
            assert_eq!(config.max_websocket_frame_size_bytes, 16_777_216);
            assert_eq!(config.http_header_read_timeout_seconds, 10);
            assert_eq!(config.frontend_tls_handshake_timeout_seconds, 10);
            assert!(config.add_via_header);
            assert_eq!(config.via_pseudonym, "ferrum-edge");
            assert!(!config.add_forwarded_header);
        },
    );
}

#[test]
fn test_env_config_database_mode_valid() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "database"),
            (
                "FERRUM_ADMIN_JWT_SECRET",
                "my-secret-padding-for-32-chars!!!",
            ),
            ("FERRUM_DB_TYPE", "sqlite"),
            ("FERRUM_DB_URL", "sqlite::memory:"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.mode, OperatingMode::Database);
            assert_eq!(config.db_type, Some("sqlite".to_string()));
            assert_eq!(config.db_url, Some("sqlite::memory:".to_string()));
            assert_eq!(
                config.admin_jwt_secret,
                Some("my-secret-padding-for-32-chars!!!".to_string())
            );
        },
    );
}

#[test]
fn test_env_config_dp_mode_valid() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "dp"),
            (
                "FERRUM_ADMIN_JWT_SECRET",
                "dp-admin-secret-padding-at-least-32-bytes",
            ),
            ("FERRUM_DP_CP_GRPC_URLS", "http://control-plane:50051"),
            // Non-loopback http:// CP URL requires the explicit plaintext opt-in.
            ("FERRUM_CP_DP_GRPC_ALLOW_PLAINTEXT", "true"),
            (
                "FERRUM_CP_DP_GRPC_JWT_SECRET",
                "my-secret-padding-for-32-char-min!",
            ),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.mode, OperatingMode::DataPlane);
            assert_eq!(
                config.dp_cp_grpc_urls,
                vec!["http://control-plane:50051".to_string()]
            );
            assert_eq!(
                config.cp_dp_grpc_jwt_secret,
                Some("my-secret-padding-for-32-char-min!".to_string())
            );
        },
    );
}

#[test]
fn test_env_config_cp_mode_valid() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "cp"),
            (
                "FERRUM_ADMIN_JWT_SECRET",
                "admin-secret-padding-32-chars!!!",
            ),
            ("FERRUM_DB_TYPE", "postgres"),
            ("FERRUM_DB_URL", "postgres://localhost/ferrum"),
            ("FERRUM_CP_GRPC_LISTEN_ADDR", "0.0.0.0:50051"),
            (
                "FERRUM_CP_DP_GRPC_JWT_SECRET",
                "grpc-secret-padding-32-char-min!",
            ),
            // Non-loopback plaintext bind requires the explicit plaintext opt-in.
            ("FERRUM_CP_DP_GRPC_ALLOW_PLAINTEXT", "true"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.mode, OperatingMode::ControlPlane);
            assert_eq!(
                config.cp_grpc_listen_addr,
                Some("0.0.0.0:50051".to_string())
            );
            assert_eq!(
                config.cp_dp_grpc_jwt_secret,
                Some("grpc-secret-padding-32-char-min!".to_string())
            );
        },
    );
}

#[test]
fn test_env_config_cp_rejects_control_characters_in_mesh_config_authority() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "cp"),
            (
                "FERRUM_ADMIN_JWT_SECRET",
                "admin-secret-padding-32-chars!!!",
            ),
            ("FERRUM_DB_TYPE", "postgres"),
            ("FERRUM_DB_URL", "postgres://localhost/ferrum"),
            ("FERRUM_CP_GRPC_LISTEN_ADDR", "0.0.0.0:50051"),
            (
                "FERRUM_CP_DP_GRPC_JWT_SECRET",
                "grpc-secret-padding-32-char-min!",
            ),
            ("FERRUM_CP_DP_GRPC_ALLOW_PLAINTEXT", "true"),
            ("FERRUM_K8S_CONTROLLER_ENABLED", "false"),
            ("FERRUM_MESH_CONFIG_AUTHORITY_ID", "db\nforged"),
        ],
        || {
            let error = EnvConfig::from_env().expect_err("control characters must fail closed");
            assert!(error.contains("FERRUM_MESH_CONFIG_AUTHORITY_ID"));
            assert!(error.contains("control-character-free"));
            assert!(
                !error.contains("forged"),
                "the rejected value must not be echoed"
            );
        },
    );
}

#[test]
fn test_env_config_cp_rejects_surrounding_whitespace_in_mesh_config_authority() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "cp"),
            (
                "FERRUM_ADMIN_JWT_SECRET",
                "admin-secret-padding-32-chars!!!",
            ),
            ("FERRUM_DB_TYPE", "postgres"),
            ("FERRUM_DB_URL", "postgres://localhost/ferrum"),
            ("FERRUM_CP_GRPC_LISTEN_ADDR", "0.0.0.0:50051"),
            (
                "FERRUM_CP_DP_GRPC_JWT_SECRET",
                "grpc-secret-padding-32-char-min!",
            ),
            ("FERRUM_CP_DP_GRPC_ALLOW_PLAINTEXT", "true"),
            ("FERRUM_K8S_CONTROLLER_ENABLED", "false"),
            ("FERRUM_MESH_CONFIG_AUTHORITY_ID", " db"),
        ],
        || {
            let error = EnvConfig::from_env().expect_err("surrounding whitespace must fail closed");
            assert!(error.contains("FERRUM_MESH_CONFIG_AUTHORITY_ID"));
            assert!(error.contains("no surrounding whitespace"));
            assert!(
                !error.contains("\" db\""),
                "the rejected value must not be echoed"
            );
        },
    );
}

/// `k8s` (and any `k8s:...` form) names the Kubernetes `resourceVersion`
/// ordering domain. A change-log control plane that claimed it would advertise
/// `config_changes` sequences under a name Kubernetes data planes treat as
/// comparable — a cross-domain ordering claim no gate can detect, because
/// comparability is exactly what an equal authority asserts (issue #3611).
#[test]
fn test_env_config_cp_rejects_the_reserved_kubernetes_authority_domain() {
    for reserved in ["k8s", "k8s:east-2"] {
        with_env_vars(
            &[
                ("FERRUM_MODE", "cp"),
                (
                    "FERRUM_ADMIN_JWT_SECRET",
                    "admin-secret-padding-32-chars!!!",
                ),
                ("FERRUM_DB_TYPE", "postgres"),
                ("FERRUM_DB_URL", "postgres://localhost/ferrum"),
                ("FERRUM_CP_GRPC_LISTEN_ADDR", "0.0.0.0:50051"),
                (
                    "FERRUM_CP_DP_GRPC_JWT_SECRET",
                    "grpc-secret-padding-32-char-min!",
                ),
                ("FERRUM_CP_DP_GRPC_ALLOW_PLAINTEXT", "true"),
                ("FERRUM_K8S_CONTROLLER_ENABLED", "false"),
                ("FERRUM_MESH_CONFIG_AUTHORITY_ID", reserved),
            ],
            || {
                let error =
                    EnvConfig::from_env().expect_err("the reserved domain must fail closed");
                assert!(error.contains("FERRUM_MESH_CONFIG_AUTHORITY_ID"));
                assert!(error.contains("reserved"));
            },
        );
    }

    // A merely similar id is a distinct, legitimate ordering domain.
    with_env_vars(
        &[
            ("FERRUM_MODE", "cp"),
            (
                "FERRUM_ADMIN_JWT_SECRET",
                "admin-secret-padding-32-chars!!!",
            ),
            ("FERRUM_DB_TYPE", "postgres"),
            ("FERRUM_DB_URL", "postgres://localhost/ferrum"),
            ("FERRUM_CP_GRPC_LISTEN_ADDR", "0.0.0.0:50051"),
            (
                "FERRUM_CP_DP_GRPC_JWT_SECRET",
                "grpc-secret-padding-32-char-min!",
            ),
            ("FERRUM_CP_DP_GRPC_ALLOW_PLAINTEXT", "true"),
            ("FERRUM_K8S_CONTROLLER_ENABLED", "false"),
            ("FERRUM_MESH_CONFIG_AUTHORITY_ID", "k8sconfig"),
        ],
        || {
            let config = EnvConfig::from_env().expect("a similar id is not the reserved domain");
            assert_eq!(config.mesh_config_authority_id, "k8sconfig");
        },
    );
}

/// The Kubernetes domain is COMPOSED (`k8s:<qualifier>`), so it is validated
/// through the composed value — that is what a data plane orders against and
/// what the bounded diagnostics render (issue #3611).
#[test]
fn test_env_config_k8s_cp_validates_the_composed_kubernetes_authority() {
    let oversized = "q".repeat(129);
    for (qualifier, expected_fragment) in [
        ("east\n2", "control-character-free"),
        (" east-2", "no surrounding whitespace"),
        (oversized.as_str(), "128 bytes"),
    ] {
        with_env_vars(
            &[
                ("FERRUM_MODE", "cp"),
                (
                    "FERRUM_ADMIN_JWT_SECRET",
                    "admin-secret-padding-32-chars!!!",
                ),
                ("FERRUM_DB_TYPE", "postgres"),
                ("FERRUM_DB_URL", "postgres://localhost/ferrum"),
                ("FERRUM_CP_GRPC_LISTEN_ADDR", "0.0.0.0:50051"),
                (
                    "FERRUM_CP_DP_GRPC_JWT_SECRET",
                    "grpc-secret-padding-32-char-min!",
                ),
                ("FERRUM_CP_DP_GRPC_ALLOW_PLAINTEXT", "true"),
                ("FERRUM_K8S_CONTROLLER_ENABLED", "true"),
                ("FERRUM_MESH_CONFIG_K8S_AUTHORITY_ID", qualifier),
            ],
            || {
                let error = EnvConfig::from_env()
                    .expect_err("an ill-formed Kubernetes authority must fail closed");
                assert!(error.contains("FERRUM_MESH_CONFIG_K8S_AUTHORITY_ID"));
                assert!(
                    error.contains(expected_fragment),
                    "expected {expected_fragment:?} in {error}"
                );
                assert!(
                    !error.contains(qualifier.trim()),
                    "the rejected value must not be echoed"
                );
            },
        );
    }

    with_env_vars(
        &[
            ("FERRUM_MODE", "cp"),
            (
                "FERRUM_ADMIN_JWT_SECRET",
                "admin-secret-padding-32-chars!!!",
            ),
            ("FERRUM_DB_TYPE", "postgres"),
            ("FERRUM_DB_URL", "postgres://localhost/ferrum"),
            ("FERRUM_CP_GRPC_LISTEN_ADDR", "0.0.0.0:50051"),
            (
                "FERRUM_CP_DP_GRPC_JWT_SECRET",
                "grpc-secret-padding-32-char-min!",
            ),
            ("FERRUM_CP_DP_GRPC_ALLOW_PLAINTEXT", "true"),
            ("FERRUM_K8S_CONTROLLER_ENABLED", "true"),
            ("FERRUM_MESH_CONFIG_K8S_AUTHORITY_ID", "east-2"),
        ],
        || {
            let config = EnvConfig::from_env().expect("a well-formed qualifier is accepted");
            assert_eq!(config.mesh_config_k8s_authority_id, "east-2");
            // The change-log id keeps its default and stays the on/off switch.
            assert_eq!(config.mesh_config_authority_id, "db");
        },
    );
}

/// The Kubernetes qualifier is a DIFFERENT variable from the one that disables
/// publication, so disabling publication must not turn it into an unchecked
/// input (issue #3611). Accepting an ill-formed ordering-domain name while
/// `FERRUM_MESH_CONFIG_AUTHORITY_ID` is empty would defer the startup failure
/// to whenever an operator re-enables publication — typically during the
/// incident that made them disable it in the first place.
#[test]
fn test_env_config_k8s_cp_validates_the_qualifier_even_when_publication_is_disabled() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "cp"),
            (
                "FERRUM_ADMIN_JWT_SECRET",
                "admin-secret-padding-32-chars!!!",
            ),
            ("FERRUM_DB_TYPE", "postgres"),
            ("FERRUM_DB_URL", "postgres://localhost/ferrum"),
            ("FERRUM_CP_GRPC_LISTEN_ADDR", "0.0.0.0:50051"),
            (
                "FERRUM_CP_DP_GRPC_JWT_SECRET",
                "grpc-secret-padding-32-char-min!",
            ),
            ("FERRUM_CP_DP_GRPC_ALLOW_PLAINTEXT", "true"),
            ("FERRUM_K8S_CONTROLLER_ENABLED", "true"),
            // Publication disabled on either ordering domain.
            ("FERRUM_MESH_CONFIG_AUTHORITY_ID", ""),
            ("FERRUM_MESH_CONFIG_K8S_AUTHORITY_ID", "east\n2"),
        ],
        || {
            let error = EnvConfig::from_env()
                .expect_err("an ill-formed qualifier must fail closed even while disabled");
            assert!(error.contains("FERRUM_MESH_CONFIG_K8S_AUTHORITY_ID"));
            assert!(
                !error.contains("east"),
                "the rejected value must not be echoed"
            );
        },
    );

    // A well-formed qualifier still starts, and publication stays disabled.
    with_env_vars(
        &[
            ("FERRUM_MODE", "cp"),
            (
                "FERRUM_ADMIN_JWT_SECRET",
                "admin-secret-padding-32-chars!!!",
            ),
            ("FERRUM_DB_TYPE", "postgres"),
            ("FERRUM_DB_URL", "postgres://localhost/ferrum"),
            ("FERRUM_CP_GRPC_LISTEN_ADDR", "0.0.0.0:50051"),
            (
                "FERRUM_CP_DP_GRPC_JWT_SECRET",
                "grpc-secret-padding-32-char-min!",
            ),
            ("FERRUM_CP_DP_GRPC_ALLOW_PLAINTEXT", "true"),
            ("FERRUM_K8S_CONTROLLER_ENABLED", "true"),
            ("FERRUM_MESH_CONFIG_AUTHORITY_ID", ""),
            ("FERRUM_MESH_CONFIG_K8S_AUTHORITY_ID", "east-2"),
        ],
        || {
            let config = EnvConfig::from_env().expect("a well-formed qualifier is accepted");
            assert_eq!(config.mesh_config_k8s_authority_id, "east-2");
            assert_eq!(config.mesh_config_authority_id, "");
        },
    );

    // An empty change-log authority on a NON-Kubernetes CP still disables
    // publication without being validated as an authority.
    with_env_vars(
        &[
            ("FERRUM_MODE", "cp"),
            (
                "FERRUM_ADMIN_JWT_SECRET",
                "admin-secret-padding-32-chars!!!",
            ),
            ("FERRUM_DB_TYPE", "postgres"),
            ("FERRUM_DB_URL", "postgres://localhost/ferrum"),
            ("FERRUM_CP_GRPC_LISTEN_ADDR", "0.0.0.0:50051"),
            (
                "FERRUM_CP_DP_GRPC_JWT_SECRET",
                "grpc-secret-padding-32-char-min!",
            ),
            ("FERRUM_CP_DP_GRPC_ALLOW_PLAINTEXT", "true"),
            ("FERRUM_K8S_CONTROLLER_ENABLED", "false"),
            ("FERRUM_MESH_CONFIG_AUTHORITY_ID", ""),
        ],
        || {
            let config =
                EnvConfig::from_env().expect("an empty change-log authority disables publication");
            assert_eq!(config.mesh_config_authority_id, "");
        },
    );
}

#[test]
fn test_env_config_cp_rejects_oversized_mesh_config_authority() {
    let oversized = "a".repeat(129);
    with_env_vars(
        &[
            ("FERRUM_MODE", "cp"),
            (
                "FERRUM_ADMIN_JWT_SECRET",
                "admin-secret-padding-32-chars!!!",
            ),
            ("FERRUM_DB_TYPE", "postgres"),
            ("FERRUM_DB_URL", "postgres://localhost/ferrum"),
            ("FERRUM_CP_GRPC_LISTEN_ADDR", "0.0.0.0:50051"),
            (
                "FERRUM_CP_DP_GRPC_JWT_SECRET",
                "grpc-secret-padding-32-char-min!",
            ),
            ("FERRUM_CP_DP_GRPC_ALLOW_PLAINTEXT", "true"),
            ("FERRUM_K8S_CONTROLLER_ENABLED", "false"),
            ("FERRUM_MESH_CONFIG_AUTHORITY_ID", oversized.as_str()),
        ],
        || {
            let error = EnvConfig::from_env().expect_err("oversized authority must fail closed");
            assert!(error.contains("FERRUM_MESH_CONFIG_AUTHORITY_ID"));
            assert!(error.contains("128 bytes"));
            assert!(
                !error.contains(oversized.as_str()),
                "the rejected value must not be echoed"
            );
        },
    );
}

// ============================================================================
// DNS Enhanced Configuration Tests
// ============================================================================

#[test]
fn test_env_config_dns_resolver_address() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_DNS_RESOLVER_ADDRESS", "1.1.1.1,8.8.8.8"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(
                config.dns_resolver_address,
                Some("1.1.1.1,8.8.8.8".to_string())
            );
        },
    );
}

#[test]
fn test_env_config_dns_resolver_address_not_set() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
        ],
        || {
            remove_var("FERRUM_DNS_RESOLVER_ADDRESS");
            let config = EnvConfig::from_env().unwrap();
            assert!(config.dns_resolver_address.is_none());
        },
    );
}

#[test]
fn test_env_config_dns_resolver_hosts_file() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_DNS_RESOLVER_HOSTS_FILE", "/custom/hosts"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(
                config.dns_resolver_hosts_file,
                Some("/custom/hosts".to_string())
            );
        },
    );
}

#[test]
fn test_env_config_dns_order() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_DNS_ORDER", "A,AAAA,SRV"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.dns_order, Some("A,AAAA,SRV".to_string()));
        },
    );
}

#[test]
fn test_env_config_dns_ttl_override() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_DNS_TTL_OVERRIDE_SECONDS", "120"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.dns_ttl_override, Some(120));
        },
    );
}

#[test]
fn test_env_config_dns_ttl_override_not_set() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
        ],
        || {
            remove_var("FERRUM_DNS_TTL_OVERRIDE_SECONDS");
            let config = EnvConfig::from_env().unwrap();
            assert!(
                config.dns_ttl_override.is_none(),
                "dns_ttl_override should be None when not set"
            );
        },
    );
}

#[test]
fn test_env_config_dns_stale_ttl_default() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
        ],
        || {
            remove_var("FERRUM_DNS_STALE_TTL");
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(
                config.dns_stale_ttl, 3600,
                "dns_stale_ttl should default to 3600"
            );
        },
    );
}

#[test]
fn test_env_config_dns_stale_ttl_custom() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_DNS_STALE_TTL", "7200"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.dns_stale_ttl, 7200);
        },
    );
}

#[test]
fn test_env_config_dns_error_ttl_default() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
        ],
        || {
            remove_var("FERRUM_DNS_ERROR_TTL");
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.dns_error_ttl, 5, "dns_error_ttl should default to 5");
        },
    );
}

#[test]
fn test_env_config_dns_error_ttl_custom() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_DNS_ERROR_TTL", "5"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.dns_error_ttl, 5);
        },
    );
}

#[test]
fn test_env_config_dns_warmup_concurrency_default() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
        ],
        || {
            remove_var("FERRUM_DNS_WARMUP_CONCURRENCY");
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.dns_warmup_concurrency, 500);
        },
    );
}

#[test]
fn test_env_config_dns_warmup_concurrency_custom() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_DNS_WARMUP_CONCURRENCY", "128"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.dns_warmup_concurrency, 128);
        },
    );
}

#[test]
fn test_env_config_dns_warmup_concurrency_clamps_zero() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_DNS_WARMUP_CONCURRENCY", "0"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.dns_warmup_concurrency, 1);
        },
    );
}

// --- Pool Warmup Tests ---

#[test]
fn test_env_config_pool_warmup_enabled_default() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
        ],
        || {
            remove_var("FERRUM_POOL_WARMUP_ENABLED");
            let config = EnvConfig::from_env().unwrap();
            assert!(config.pool_warmup_enabled);
        },
    );
}

#[test]
fn test_env_config_pool_warmup_enabled_false() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_POOL_WARMUP_ENABLED", "false"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert!(!config.pool_warmup_enabled);
        },
    );
}

#[test]
fn test_env_config_pool_warmup_concurrency_default() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
        ],
        || {
            remove_var("FERRUM_POOL_WARMUP_CONCURRENCY");
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.pool_warmup_concurrency, 500);
        },
    );
}

#[test]
fn test_env_config_pool_warmup_concurrency_custom() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_POOL_WARMUP_CONCURRENCY", "128"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.pool_warmup_concurrency, 128);
        },
    );
}

#[test]
fn test_env_config_pool_warmup_concurrency_clamps_zero() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_POOL_WARMUP_CONCURRENCY", "0"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.pool_warmup_concurrency, 1);
        },
    );
}

// --- Size Limit Tests ---

#[test]
fn test_env_config_max_single_header_size_default() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
        ],
        || {
            remove_var("FERRUM_MAX_SINGLE_HEADER_SIZE_BYTES");
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(
                config.max_single_header_size_bytes, 16384,
                "max_single_header_size_bytes should default to 16384"
            );
        },
    );
}

#[test]
fn test_env_config_max_single_header_size_custom() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_MAX_SINGLE_HEADER_SIZE_BYTES", "4096"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.max_single_header_size_bytes, 4096);
        },
    );
}

#[test]
fn test_env_config_max_response_body_size_default() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
        ],
        || {
            remove_var("FERRUM_MAX_RESPONSE_BODY_SIZE_BYTES");
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(
                config.max_response_body_size_bytes, 10_485_760,
                "max_response_body_size_bytes should default to 10MB"
            );
        },
    );
}

#[test]
fn test_env_config_max_response_body_size_custom() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_MAX_RESPONSE_BODY_SIZE_BYTES", "52428800"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.max_response_body_size_bytes, 52_428_800);
        },
    );
}

#[test]
fn test_env_config_max_header_size_updated_default() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
        ],
        || {
            remove_var("FERRUM_MAX_HEADER_SIZE_BYTES");
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(
                config.max_header_size_bytes, 32768,
                "max_header_size_bytes should default to 32KB"
            );
        },
    );
}

#[test]
fn test_env_config_max_header_count_default() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
        ],
        || {
            remove_var("FERRUM_MAX_HEADER_COUNT");
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(
                config.max_header_count, 100,
                "max_header_count should default to 100"
            );
        },
    );
}

#[test]
fn test_env_config_max_header_count_custom() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_MAX_HEADER_COUNT", "200"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.max_header_count, 200);
        },
    );
}

#[test]
fn test_env_config_max_proxy_hops_defaults_to_ten() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
        ],
        || {
            remove_var("FERRUM_MAX_PROXY_HOPS");
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.max_proxy_hops, 10);
        },
    );
}

#[test]
fn test_env_config_max_proxy_hops_accepts_zero_through_255() {
    for (raw, expected) in [("0", 0u8), ("1", 1), ("32", 32), ("255", 255)] {
        with_env_vars(
            &[
                ("FERRUM_MODE", "file"),
                ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
                ("FERRUM_MAX_PROXY_HOPS", raw),
            ],
            || {
                let config = EnvConfig::from_env().unwrap();
                assert_eq!(config.max_proxy_hops, expected, "{raw}");
            },
        );
    }
}

#[test]
fn test_env_config_max_proxy_hops_refuses_out_of_range_values() {
    for raw in ["256", "-1", "ten"] {
        with_env_vars(
            &[
                ("FERRUM_MODE", "file"),
                ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
                ("FERRUM_MAX_PROXY_HOPS", raw),
            ],
            || {
                let err = EnvConfig::from_env().expect_err("out-of-range hop limit must fail");
                assert!(err.contains("FERRUM_MAX_PROXY_HOPS"), "{raw}: {err}");
            },
        );
    }
}

#[test]
fn test_env_config_max_url_length_bytes_default() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
        ],
        || {
            remove_var("FERRUM_MAX_URL_LENGTH_BYTES");
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(
                config.max_url_length_bytes, 8_192,
                "max_url_length_bytes should default to 8KB"
            );
        },
    );
}

#[test]
fn test_env_config_max_url_length_bytes_custom() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_MAX_URL_LENGTH_BYTES", "16384"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.max_url_length_bytes, 16_384);
        },
    );
}

#[test]
fn test_env_config_max_query_params_default() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
        ],
        || {
            remove_var("FERRUM_MAX_QUERY_PARAMS");
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(
                config.max_query_params, 100,
                "max_query_params should default to 100"
            );
        },
    );
}

#[test]
fn test_env_config_max_query_params_custom() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_MAX_QUERY_PARAMS", "50"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.max_query_params, 50);
        },
    );
}

#[test]
fn test_env_config_max_grpc_recv_size_bytes_default() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
        ],
        || {
            remove_var("FERRUM_MAX_GRPC_RECV_SIZE_BYTES");
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(
                config.max_grpc_recv_size_bytes, 4_194_304,
                "max_grpc_recv_size_bytes should default to 4MB"
            );
        },
    );
}

#[test]
fn test_env_config_max_grpc_recv_size_bytes_custom() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_MAX_GRPC_RECV_SIZE_BYTES", "8388608"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.max_grpc_recv_size_bytes, 8_388_608);
        },
    );
}

#[test]
fn test_env_config_max_websocket_frame_size_bytes_default() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
        ],
        || {
            remove_var("FERRUM_MAX_WEBSOCKET_FRAME_SIZE_BYTES");
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(
                config.max_websocket_frame_size_bytes, 16_777_216,
                "max_websocket_frame_size_bytes should default to 16MB"
            );
        },
    );
}

#[test]
fn test_env_config_max_websocket_frame_size_bytes_custom() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_MAX_WEBSOCKET_FRAME_SIZE_BYTES", "33554432"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.max_websocket_frame_size_bytes, 33_554_432);
        },
    );
}

#[test]
fn test_env_config_websocket_idle_timeout_seconds_default() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
        ],
        || {
            remove_var("FERRUM_WEBSOCKET_IDLE_TIMEOUT_SECONDS");
            let config = EnvConfig::from_env().unwrap();
            // Safe production default: bound idle WebSocket lifetime to 5 minutes.
            assert_eq!(config.websocket_idle_timeout_seconds, 300);
        },
    );
}

#[test]
fn test_env_config_websocket_idle_timeout_seconds_custom() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_WEBSOCKET_IDLE_TIMEOUT_SECONDS", "45"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.websocket_idle_timeout_seconds, 45);
        },
    );
}

#[test]
fn test_env_config_websocket_max_lifetime_is_finite_and_configurable() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
        ],
        || {
            remove_var("FERRUM_WEBSOCKET_MAX_LIFETIME_SECONDS");
            assert_eq!(
                EnvConfig::from_env()
                    .unwrap()
                    .websocket_max_lifetime_seconds,
                3_600
            );
        },
    );
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_WEBSOCKET_MAX_LIFETIME_SECONDS", "900"),
        ],
        || {
            assert_eq!(
                EnvConfig::from_env()
                    .unwrap()
                    .websocket_max_lifetime_seconds,
                900
            );
        },
    );
}

#[test]
fn test_env_config_websocket_max_lifetime_rejects_unbounded_values() {
    for value in ["0", "86401"] {
        with_env_vars(
            &[
                ("FERRUM_MODE", "file"),
                ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
                ("FERRUM_WEBSOCKET_MAX_LIFETIME_SECONDS", value),
            ],
            || {
                let error = EnvConfig::from_env().unwrap_err();
                assert!(error.contains("FERRUM_WEBSOCKET_MAX_LIFETIME_SECONDS"));
            },
        );
    }
}

#[test]
fn test_env_config_authenticated_stream_max_lifetime_is_finite_and_configurable() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
        ],
        || {
            remove_var("FERRUM_AUTHENTICATED_STREAM_MAX_LIFETIME_SECONDS");
            assert_eq!(
                EnvConfig::from_env()
                    .unwrap()
                    .authenticated_stream_max_lifetime_seconds,
                3_600
            );
        },
    );
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_AUTHENTICATED_STREAM_MAX_LIFETIME_SECONDS", "120"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.authenticated_stream_max_lifetime_seconds, 120);
        },
    );
}

/// A configuration REJECTED by a later validation must not mutate the live
/// process-wide authenticated-stream maximum.
///
/// `validate()` used to publish this scalar immediately after its own range
/// check, before a dozen later checks that can still return `Err`. A candidate
/// that cleared `1..=86400` and then failed anything after it silently
/// re-bounded every authenticated stream in a running process — and
/// `ferrum-edge validate`, which is not supposed to touch a live process at
/// all, did the same. Validation is now pure with respect to this global;
/// publication happens once, from the accepted startup configuration.
#[test]
fn test_rejected_env_config_does_not_mutate_the_process_wide_stream_lifetime() {
    // Serializes against every other writer of this process-wide scalar (and
    // against the env-var mutators) through the ONE shared test lock, and
    // restores the prior value on drop.
    let lifetime_guard = crate::unit::env_lock::StreamAuthMaxLifetimeGuard::new();
    lifetime_guard.publish(3_600);

    // Valid for THIS field's range check, but the configuration is rejected by
    // a later check inside the same `validate()` call.
    // SAFETY: `lifetime_guard` owns the process-wide environment lock.
    unsafe {
        std::env::set_var("FERRUM_MODE", "file");
        std::env::set_var("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml");
        std::env::set_var("FERRUM_AUTHENTICATED_STREAM_MAX_LIFETIME_SECONDS", "120");
        std::env::set_var("FERRUM_MESH_UNIX_INGRESS_MAX_CONNECTIONS", "1000000");
    }
    let error = EnvConfig::from_env().expect_err("the later check must reject this configuration");
    assert!(
        error.contains("FERRUM_MESH_UNIX_INGRESS_MAX_CONNECTIONS"),
        "expected the LATER validation to be the rejection reason, got: {error}"
    );
    assert_eq!(
        lifetime_guard.published(),
        3_600,
        "a rejected configuration must not publish its authenticated-stream maximum"
    );

    // The same configuration, now accepted, DOES publish — from the accepted
    // startup seam `main.rs` calls before any listener binds.
    // SAFETY: `lifetime_guard` owns the process-wide environment lock.
    unsafe {
        std::env::remove_var("FERRUM_MESH_UNIX_INGRESS_MAX_CONNECTIONS");
    }
    let accepted = EnvConfig::from_env().expect("now a valid configuration");
    assert_eq!(accepted.authenticated_stream_max_lifetime_seconds, 120);
    assert_eq!(
        lifetime_guard.published(),
        3_600,
        "parsing an accepted configuration is still not publication"
    );
    ferrum_edge::_test_support::publish_accepted_startup_env_config_for_test(&accepted);
    assert_eq!(
        lifetime_guard.published(),
        120,
        "the accepted startup configuration publishes exactly once, at the startup seam"
    );

    // SAFETY: `lifetime_guard` owns the process-wide environment lock.
    unsafe {
        std::env::remove_var("FERRUM_AUTHENTICATED_STREAM_MAX_LIFETIME_SECONDS");
        std::env::remove_var("FERRUM_FILE_CONFIG_PATH");
        std::env::remove_var("FERRUM_MODE");
    }
}

/// The stored value is always inside the validated range, whatever a caller
/// passes. Validation still rejects out-of-range configurations outright — this
/// is the stored-invariant backstop, not a second policy.
#[test]
fn test_published_stream_lifetime_is_always_inside_the_validated_range() {
    let lifetime_guard = crate::unit::env_lock::StreamAuthMaxLifetimeGuard::new();
    for (published, expected) in [(0u64, 1u64), (u64::MAX, 86_400), (120, 120)] {
        lifetime_guard.publish(published);
        assert_eq!(lifetime_guard.published(), expected);
    }
}

#[test]
fn test_env_config_authenticated_stream_max_lifetime_rejects_unbounded_values() {
    // A credential accepted without an authoritative expiry must still receive
    // a finite bound, so there is deliberately no "0 disables" escape hatch.
    for value in ["0", "86401"] {
        with_env_vars(
            &[
                ("FERRUM_MODE", "file"),
                ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
                ("FERRUM_AUTHENTICATED_STREAM_MAX_LIFETIME_SECONDS", value),
            ],
            || {
                let error = EnvConfig::from_env().unwrap_err();
                assert!(error.contains("FERRUM_AUTHENTICATED_STREAM_MAX_LIFETIME_SECONDS"));
            },
        );
    }
}

// ============================================================================
// HTTP Header Read Timeout Tests
// ============================================================================

#[test]
fn test_env_config_http_header_read_timeout_default() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
        ],
        || {
            remove_var("FERRUM_HTTP_HEADER_READ_TIMEOUT_SECONDS");
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(
                config.http_header_read_timeout_seconds, 10,
                "http_header_read_timeout_seconds should default to 10"
            );
        },
    );
}

#[test]
fn test_env_config_http_header_read_timeout_custom() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_HTTP_HEADER_READ_TIMEOUT_SECONDS", "60"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.http_header_read_timeout_seconds, 60);
        },
    );
}

#[test]
fn test_env_config_http_header_read_timeout_disabled() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_HTTP_HEADER_READ_TIMEOUT_SECONDS", "0"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(
                config.http_header_read_timeout_seconds, 0,
                "0 should disable the header read timeout"
            );
        },
    );
}

#[test]
fn test_env_config_http_client_write_timeout_default_custom_and_disabled() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
        ],
        || {
            remove_var("FERRUM_HTTP_CLIENT_WRITE_TIMEOUT_SECONDS");
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(
                config.http_client_write_timeout_seconds, 60,
                "http_client_write_timeout_seconds should default to 60 (nginx send_timeout)"
            );
        },
    );
    for (raw, expected) in [("5", 5), ("0", 0), ("86400", 86_400)] {
        with_env_vars(
            &[
                ("FERRUM_MODE", "file"),
                ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
                ("FERRUM_HTTP_CLIENT_WRITE_TIMEOUT_SECONDS", raw),
            ],
            || {
                let config = EnvConfig::from_env().unwrap();
                assert_eq!(config.http_client_write_timeout_seconds, expected);
            },
        );
    }
}

#[test]
fn test_env_config_http_client_write_timeout_rejects_values_that_would_never_fire() {
    // Above the ceiling the deadline would be unrepresentable and silently
    // never fire; refuse it instead of claiming a bound.
    for value in ["86401", "18446744073709551615"] {
        with_env_vars(
            &[
                ("FERRUM_MODE", "file"),
                ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
                ("FERRUM_HTTP_CLIENT_WRITE_TIMEOUT_SECONDS", value),
            ],
            || {
                let error = EnvConfig::from_env().unwrap_err();
                assert!(
                    error.contains("FERRUM_HTTP_CLIENT_WRITE_TIMEOUT_SECONDS"),
                    "unexpected error for {value}: {error}"
                );
            },
        );
    }
}

#[test]
fn test_env_config_jwks_verified_token_cache_limit_range() {
    let parse = |value: Option<&str>| {
        let mut vars = vec![
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
        ];
        vars.extend(value.map(|value| ("FERRUM_JWKS_VERIFIED_TOKEN_CACHE_MAX_BYTES", value)));
        let mut result = None;
        with_env_vars(&vars, || {
            result = Some(EnvConfig::from_env().map(|c| c.jwks_verified_token_cache_max_bytes));
        });
        result.expect("the closure runs")
    };
    assert_eq!(parse(None), Ok(67_108_864));
    assert_eq!(
        parse(None),
        Ok(EnvConfig::default().jwks_verified_token_cache_max_bytes)
    );
    for (value, expected) in [("0", 0), ("32768", 32_768), ("1073741824", 1_073_741_824)] {
        assert_eq!(parse(Some(value)), Ok(expected));
    }
    // `64` is a likely slip for 64 MiB and would leave a cache that holds nothing.
    for value in [
        "1",
        "64",
        "32767",
        "1073741825",
        "18446744073709551615",
        "-1",
        "64MiB",
    ] {
        let error = parse(Some(value)).expect_err(value);
        assert!(
            error.contains("FERRUM_JWKS_VERIFIED_TOKEN_CACHE_MAX_BYTES"),
            "{value}: {error}"
        );
    }
}

#[test]
fn test_env_config_frontend_tls_handshake_timeout_default() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
        ],
        || {
            remove_var("FERRUM_FRONTEND_TLS_HANDSHAKE_TIMEOUT_SECONDS");
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(
                config.frontend_tls_handshake_timeout_seconds, 10,
                "frontend_tls_handshake_timeout_seconds should default to 10"
            );
        },
    );
}

#[test]
fn test_env_config_frontend_tls_handshake_timeout_custom() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_FRONTEND_TLS_HANDSHAKE_TIMEOUT_SECONDS", "30"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.frontend_tls_handshake_timeout_seconds, 30);
        },
    );
}

#[test]
fn test_env_config_frontend_tls_handshake_timeout_disabled() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_FRONTEND_TLS_HANDSHAKE_TIMEOUT_SECONDS", "0"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(
                config.frontend_tls_handshake_timeout_seconds, 0,
                "0 should disable the frontend TLS handshake timeout"
            );
        },
    );
}

// ============================================================================
// Per-IP Concurrent Request Limit Tests
// ============================================================================

#[test]
fn test_env_config_max_concurrent_requests_per_ip_default() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
        ],
        || {
            remove_var("FERRUM_MAX_CONCURRENT_REQUESTS_PER_IP");
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(
                config.max_concurrent_requests_per_ip, 0,
                "max_concurrent_requests_per_ip should default to 0 (disabled)"
            );
        },
    );
}

#[test]
fn test_env_config_max_concurrent_requests_per_ip_custom() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_MAX_CONCURRENT_REQUESTS_PER_IP", "100"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.max_concurrent_requests_per_ip, 100);
        },
    );
}

#[test]
fn test_env_config_per_ip_ipv6_prefix_default_and_custom() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.per_ip_ipv6_prefix, 64);
        },
    );
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_PER_IP_IPV6_PREFIX", "128"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.per_ip_ipv6_prefix, 128);
            assert!(config.validate_per_ip_ipv6_prefix().is_ok());
        },
    );
}

// ============================================================================
// Admin Allowed CIDRs Tests
// ============================================================================

#[test]
fn test_env_config_admin_allowed_cidrs_default_empty() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
        ],
        || {
            remove_var("FERRUM_ADMIN_ALLOWED_CIDRS");
            let config = EnvConfig::from_env().unwrap();
            assert!(config.admin_allowed_cidrs.is_empty());
        },
    );
}

#[test]
fn test_env_config_admin_allowed_cidrs_set() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_ADMIN_ALLOWED_CIDRS", "10.0.100.0/24,127.0.0.1,::1"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.admin_allowed_cidrs, "10.0.100.0/24,127.0.0.1,::1");
        },
    );
}

// ============================================================================
// Via / Forwarded Header Tests
// ============================================================================

#[test]
fn test_env_config_add_via_header_enabled() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_ADD_VIA_HEADER", "true"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert!(config.add_via_header);
        },
    );
}

#[test]
fn test_env_config_via_pseudonym_custom() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_VIA_PSEUDONYM", "my-gateway"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.via_pseudonym, "my-gateway");
        },
    );
}

#[test]
fn test_env_config_via_pseudonym_must_be_a_header_safe_token() {
    // #6775: the pseudonym is written verbatim into every response `Via`
    // header; a non-token value made the response builder reject every
    // buffered response.
    for valid in [
        "ferrum-edge",
        "gw.example",
        "edge_1:8443",
        "gw:000080",
        "gw:",
    ] {
        with_env_vars(
            &[
                ("FERRUM_MODE", "file"),
                ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
                ("FERRUM_VIA_PSEUDONYM", valid),
            ],
            || {
                let config = EnvConfig::from_env().unwrap();
                assert_eq!(config.via_pseudonym, valid);
            },
        );
    }
    for invalid in [
        "my gateway",
        "gw\tx",
        ":8080",
        "gw:http",
        "gw:80:81",
        "(gw)",
        "gw/1",
    ] {
        with_env_vars(
            &[
                ("FERRUM_MODE", "file"),
                ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
                ("FERRUM_VIA_PSEUDONYM", invalid),
            ],
            || {
                let err = EnvConfig::from_env().unwrap_err();
                assert!(
                    err.contains("FERRUM_VIA_PSEUDONYM"),
                    "unexpected error for {invalid:?}: {err}"
                );
            },
        );
    }
}

#[test]
fn test_env_config_add_forwarded_header_enabled() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_ADD_FORWARDED_HEADER", "true"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert!(config.add_forwarded_header);
        },
    );
}

// ============================================================================
// Backend Allow IPs (SSRF Protection) Tests
// ============================================================================

#[test]
fn test_env_config_backend_allow_ips_default_both() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
        ],
        || {
            remove_var("FERRUM_BACKEND_ALLOW_IPS");
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.backend_allow_ips.allow_ips(), &BackendAllowIps::Both);
        },
    );
}

#[test]
fn test_env_config_backend_allow_ips_private() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_BACKEND_ALLOW_IPS", "private"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(
                config.backend_allow_ips.allow_ips(),
                &BackendAllowIps::Private
            );
        },
    );
}

#[test]
fn test_env_config_backend_allow_ips_public() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_BACKEND_ALLOW_IPS", "public"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(
                config.backend_allow_ips.allow_ips(),
                &BackendAllowIps::Public
            );
        },
    );
}

#[test]
fn test_env_config_backend_allow_ips_case_insensitive() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_BACKEND_ALLOW_IPS", "PRIVATE"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(
                config.backend_allow_ips.allow_ips(),
                &BackendAllowIps::Private
            );
        },
    );
}

#[test]
fn test_env_config_backend_allow_ips_invalid() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_BACKEND_ALLOW_IPS", "invalid"),
        ],
        || {
            let result = EnvConfig::from_env();
            assert!(result.is_err());
            assert!(
                result
                    .unwrap_err()
                    .contains("Invalid FERRUM_BACKEND_ALLOW_IPS")
            );
        },
    );
}

// ============================================================================
// is_private_ip / check_backend_ip_allowed Tests
// ============================================================================

use ferrum_edge::config::{BackendAllowIps, check_backend_ip_allowed, is_private_ip};

#[test]
fn test_is_private_ip_loopback_v4() {
    assert!(is_private_ip(&"127.0.0.1".parse().unwrap()));
    assert!(is_private_ip(&"127.255.255.255".parse().unwrap()));
}

#[test]
fn test_is_private_ip_rfc1918() {
    assert!(is_private_ip(&"10.0.0.1".parse().unwrap()));
    assert!(is_private_ip(&"10.255.255.255".parse().unwrap()));
    assert!(is_private_ip(&"172.16.0.1".parse().unwrap()));
    assert!(is_private_ip(&"172.31.255.255".parse().unwrap()));
    assert!(is_private_ip(&"192.168.0.1".parse().unwrap()));
    assert!(is_private_ip(&"192.168.255.255".parse().unwrap()));
}

#[test]
fn test_is_private_ip_link_local_v4() {
    assert!(is_private_ip(&"169.254.0.1".parse().unwrap()));
    assert!(is_private_ip(&"169.254.169.254".parse().unwrap()));
}

#[test]
fn test_is_private_ip_unspecified_v4() {
    assert!(is_private_ip(&"0.0.0.0".parse().unwrap()));
    assert!(is_private_ip(&"0.1.2.3".parse().unwrap()));
}

#[test]
fn test_is_private_ip_cgnat() {
    assert!(is_private_ip(&"100.64.0.1".parse().unwrap()));
    assert!(is_private_ip(&"100.127.255.255".parse().unwrap()));
    // 100.128.x.x is NOT CGNAT
    assert!(!is_private_ip(&"100.128.0.1".parse().unwrap()));
}

#[test]
fn test_is_private_ip_special_use_v4() {
    assert!(is_private_ip(&"192.0.0.1".parse().unwrap()));
    assert!(is_private_ip(&"192.0.0.8".parse().unwrap()));
    assert!(!is_private_ip(&"192.0.0.9".parse().unwrap()));
    assert!(!is_private_ip(&"192.0.0.10".parse().unwrap()));
    assert!(is_private_ip(&"192.0.0.170".parse().unwrap()));
    assert!(is_private_ip(&"192.0.2.5".parse().unwrap()));
    assert!(is_private_ip(&"192.88.99.1".parse().unwrap()));
    assert!(is_private_ip(&"198.18.0.1".parse().unwrap()));
    assert!(is_private_ip(&"198.51.100.5".parse().unwrap()));
    assert!(is_private_ip(&"203.0.113.5".parse().unwrap()));
    assert!(is_private_ip(&"224.0.0.1".parse().unwrap()));
    assert!(is_private_ip(&"240.0.0.1".parse().unwrap()));
}

#[test]
fn test_is_private_ip_public_v4() {
    assert!(!is_private_ip(&"8.8.8.8".parse().unwrap()));
    assert!(!is_private_ip(&"1.1.1.1".parse().unwrap()));
    assert!(!is_private_ip(&"100.128.0.1".parse().unwrap()));
}

#[test]
fn test_is_private_ip_ipv4_boundary_ranges() {
    for ip in [
        "9.255.255.255",
        "11.0.0.0",
        "172.15.255.255",
        "172.32.0.0",
        "192.167.255.255",
        "192.169.0.0",
        "100.63.255.255",
        "100.128.0.0",
    ] {
        assert!(
            !is_private_ip(&ip.parse().unwrap()),
            "{ip} should be public"
        );
    }

    for ip in [
        "10.0.0.0",
        "10.255.255.255",
        "172.16.0.0",
        "172.31.255.255",
        "192.168.0.0",
        "192.168.255.255",
        "100.64.0.0",
        "100.127.255.255",
    ] {
        assert!(
            is_private_ip(&ip.parse().unwrap()),
            "{ip} should be private/reserved"
        );
    }
}

#[test]
fn test_is_private_ip_ipv6() {
    assert!(is_private_ip(&"::1".parse().unwrap()));
    assert!(is_private_ip(&"::".parse().unwrap()));
    assert!(is_private_ip(&"fe80::1".parse().unwrap()));
    assert!(is_private_ip(&"fc00::1".parse().unwrap()));
    assert!(is_private_ip(&"fd00::1".parse().unwrap()));
    assert!(is_private_ip(&"ff02::1".parse().unwrap()));
    assert!(is_private_ip(&"2001:db8::1".parse().unwrap()));
    assert!(is_private_ip(&"::ffff:127.0.0.1".parse().unwrap()));
    assert!(is_private_ip(&"::127.0.0.1".parse().unwrap()));
    assert!(is_private_ip(&"64:ff9b::192.168.0.1".parse().unwrap()));
    assert!(is_private_ip(&"100::1".parse().unwrap()));
    assert!(is_private_ip(&"100:0:0:1::1".parse().unwrap()));
    assert!(is_private_ip(&"2001::1".parse().unwrap()));
    assert!(is_private_ip(&"2001:1::4".parse().unwrap()));
    assert!(is_private_ip(&"2001:2::1".parse().unwrap()));
    assert!(is_private_ip(&"2001:10::1".parse().unwrap()));
    // Public IPv6
    assert!(!is_private_ip(&"2607:f8b0:4004:800::200e".parse().unwrap()));
    assert!(!is_private_ip(&"::8.8.8.8".parse().unwrap()));
    assert!(!is_private_ip(&"64:ff9b::8.8.8.8".parse().unwrap()));
    assert!(!is_private_ip(&"100:0:0:2::1".parse().unwrap()));
    assert!(!is_private_ip(&"2001:1::1".parse().unwrap()));
    assert!(!is_private_ip(&"2001:1::2".parse().unwrap()));
    assert!(!is_private_ip(&"2001:1::3".parse().unwrap()));
    assert!(!is_private_ip(&"2001:3::1".parse().unwrap()));
    assert!(!is_private_ip(&"2001:4:112::1".parse().unwrap()));
    assert!(!is_private_ip(&"2001:20::1".parse().unwrap()));
    assert!(!is_private_ip(&"2001:30::1".parse().unwrap()));
}

#[test]
fn test_is_private_ip_ipv6_embedded_ipv4_boundaries() {
    for ip in [
        "::ffff:10.0.0.1",
        "::ffff:100.64.0.1",
        "::ffff:169.254.169.254",
        "::ffff:192.0.2.1",
        "::10.0.0.1",
        "64:ff9b::10.0.0.1",
        "64:ff9b::100.64.0.1",
        "64:ff9b::169.254.169.254",
        "64:ff9b::192.0.2.1",
        "64:ff9b:1::8.8.8.8",
    ] {
        assert!(
            is_private_ip(&ip.parse().unwrap()),
            "{ip} should be private/reserved"
        );
    }

    for ip in [
        "::ffff:8.8.8.8",
        "::8.8.8.8",
        "64:ff9b::8.8.8.8",
        "64:ff9b::192.0.0.9",
        "64:ff9b::192.0.0.10",
    ] {
        assert!(
            !is_private_ip(&ip.parse().unwrap()),
            "{ip} should be public"
        );
    }
}

#[test]
fn test_check_backend_ip_allowed_both_allows_all() {
    let policy = BackendAllowIps::Both;
    assert!(check_backend_ip_allowed(
        &"10.0.0.1".parse().unwrap(),
        &policy
    ));
    assert!(check_backend_ip_allowed(
        &"8.8.8.8".parse().unwrap(),
        &policy
    ));
    assert!(check_backend_ip_allowed(
        &"169.254.169.254".parse().unwrap(),
        &policy
    ));
    assert!(check_backend_ip_allowed(
        &"64:ff9b::192.168.0.1".parse().unwrap(),
        &policy
    ));
}

#[test]
fn test_check_backend_ip_allowed_public_denies_private() {
    let policy = BackendAllowIps::Public;
    assert!(!check_backend_ip_allowed(
        &"10.0.0.1".parse().unwrap(),
        &policy
    ));
    assert!(!check_backend_ip_allowed(
        &"127.0.0.1".parse().unwrap(),
        &policy
    ));
    assert!(!check_backend_ip_allowed(
        &"169.254.169.254".parse().unwrap(),
        &policy
    ));
    assert!(!check_backend_ip_allowed(
        &"100.64.0.1".parse().unwrap(),
        &policy
    ));
    assert!(!check_backend_ip_allowed(
        &"::ffff:10.0.0.1".parse().unwrap(),
        &policy
    ));
    assert!(!check_backend_ip_allowed(
        &"64:ff9b::192.168.0.1".parse().unwrap(),
        &policy
    ));
    // Public allowed
    assert!(check_backend_ip_allowed(
        &"8.8.8.8".parse().unwrap(),
        &policy
    ));
    assert!(check_backend_ip_allowed(
        &"64:ff9b::8.8.8.8".parse().unwrap(),
        &policy
    ));
}

#[test]
fn test_check_backend_ip_allowed_private_denies_public() {
    let policy = BackendAllowIps::Private;
    assert!(!check_backend_ip_allowed(
        &"8.8.8.8".parse().unwrap(),
        &policy
    ));
    assert!(!check_backend_ip_allowed(
        &"1.1.1.1".parse().unwrap(),
        &policy
    ));
    assert!(!check_backend_ip_allowed(
        &"64:ff9b::8.8.8.8".parse().unwrap(),
        &policy
    ));
    // Private allowed
    assert!(check_backend_ip_allowed(
        &"10.0.0.1".parse().unwrap(),
        &policy
    ));
    assert!(check_backend_ip_allowed(
        &"127.0.0.1".parse().unwrap(),
        &policy
    ));
    assert!(check_backend_ip_allowed(
        &"169.254.169.254".parse().unwrap(),
        &policy
    ));
    assert!(check_backend_ip_allowed(
        &"::ffff:10.0.0.1".parse().unwrap(),
        &policy
    ));
    assert!(check_backend_ip_allowed(
        &"64:ff9b::192.168.0.1".parse().unwrap(),
        &policy
    ));
}

// ============================================================================
// Database TLS Configuration Tests
// ============================================================================

#[test]
fn test_env_config_db_tls_defaults_none() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
        ],
        || {
            remove_var("FERRUM_DB_TLS_MODE");
            remove_var("FERRUM_DB_TLS_CA_CERT_PATH");
            remove_var("FERRUM_DB_TLS_CLIENT_CERT_PATH");
            remove_var("FERRUM_DB_TLS_CLIENT_KEY_PATH");
            remove_var("FERRUM_DB_SSL_MODE");
            remove_var("FERRUM_DB_TLS_ENABLED");
            remove_var("FERRUM_DB_TLS_INSECURE");
            remove_var("FERRUM_DB_SSL_ROOT_CERT");
            remove_var("FERRUM_DB_SSL_CLIENT_CERT");
            remove_var("FERRUM_DB_SSL_CLIENT_KEY");

            let config = EnvConfig::from_env().unwrap();
            assert!(config.db_tls_mode.is_none());
            assert!(config.db_tls_ca_cert_path.is_none());
            assert!(config.db_tls_client_cert_path.is_none());
            assert!(config.db_tls_client_key_path.is_none());
        },
    );
}

#[test]
fn test_env_config_db_tls_mode_parsed() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "database"),
            (
                "FERRUM_ADMIN_JWT_SECRET",
                "secret-padding-for-32-characters!!",
            ),
            ("FERRUM_DB_TYPE", "postgres"),
            ("FERRUM_DB_URL", "postgres://localhost/ferrum"),
            ("FERRUM_DB_TLS_MODE", "require"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.db_tls_mode, Some(DbTlsMode::Require));
        },
    );
}

#[test]
fn test_env_config_rejects_removed_db_tls_aliases() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "database"),
            (
                "FERRUM_ADMIN_JWT_SECRET",
                "secret-padding-for-32-characters!!",
            ),
            ("FERRUM_DB_TYPE", "postgres"),
            ("FERRUM_DB_URL", "postgres://localhost/ferrum"),
            ("FERRUM_DB_SSL_MODE", "verify-full"),
            ("FERRUM_DB_SSL_ROOT_CERT", "/certs/ca.pem"),
            ("FERRUM_DB_SSL_CLIENT_CERT", "/certs/client.pem"),
            ("FERRUM_DB_SSL_CLIENT_KEY", "/certs/client-key.pem"),
        ],
        || {
            remove_var("FERRUM_DB_TLS_MODE");
            remove_var("FERRUM_DB_TLS_CA_CERT_PATH");
            remove_var("FERRUM_DB_TLS_CLIENT_CERT_PATH");
            remove_var("FERRUM_DB_TLS_CLIENT_KEY_PATH");

            let err = EnvConfig::from_env().unwrap_err();
            assert!(err.contains("Deprecated database TLS environment variables"));
            assert!(err.contains("FERRUM_DB_SSL_MODE"));
        },
    );
}

#[test]
fn test_effective_db_url_no_tls_params() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "database"),
            (
                "FERRUM_ADMIN_JWT_SECRET",
                "secret-padding-for-32-characters!!",
            ),
            ("FERRUM_DB_TYPE", "postgres"),
            ("FERRUM_DB_URL", "postgres://localhost/ferrum"),
        ],
        || {
            remove_var("FERRUM_DB_TLS_MODE");
            remove_var("FERRUM_DB_TLS_CA_CERT_PATH");
            remove_var("FERRUM_DB_TLS_CLIENT_CERT_PATH");
            remove_var("FERRUM_DB_TLS_CLIENT_KEY_PATH");

            let config = EnvConfig::from_env().unwrap();
            assert_eq!(
                config.effective_db_url().unwrap().unwrap(),
                "postgres://localhost/ferrum"
            );
        },
    );
}

#[test]
fn test_effective_db_url_postgres_tls_mode() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "database"),
            (
                "FERRUM_ADMIN_JWT_SECRET",
                "secret-padding-for-32-characters!!",
            ),
            ("FERRUM_DB_TYPE", "postgres"),
            ("FERRUM_DB_URL", "postgres://localhost/ferrum"),
            ("FERRUM_DB_TLS_MODE", "require"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(
                config.effective_db_url().unwrap().unwrap(),
                "postgres://localhost/ferrum?sslmode=require"
            );
        },
    );
}

#[test]
fn test_effective_db_url_postgres_disable_tls_mode() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "database"),
            (
                "FERRUM_ADMIN_JWT_SECRET",
                "secret-padding-for-32-characters!!",
            ),
            ("FERRUM_DB_TYPE", "postgres"),
            ("FERRUM_DB_URL", "postgres://localhost/ferrum"),
            ("FERRUM_DB_TLS_MODE", "disable"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(
                config.effective_db_url().unwrap().unwrap(),
                "postgres://localhost/ferrum?sslmode=disable"
            );
        },
    );
}

#[test]
fn test_effective_db_url_postgres_all_tls_params() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "database"),
            (
                "FERRUM_ADMIN_JWT_SECRET",
                "secret-padding-for-32-characters!!",
            ),
            ("FERRUM_DB_TYPE", "postgres"),
            (
                "FERRUM_DB_URL",
                "postgres://user:pass@db.example.com/ferrum",
            ),
            ("FERRUM_DB_TLS_MODE", "verify-full"),
            ("FERRUM_DB_TLS_CA_CERT_PATH", "/certs/ca.pem"),
            ("FERRUM_DB_TLS_CLIENT_CERT_PATH", "/certs/client.pem"),
            ("FERRUM_DB_TLS_CLIENT_KEY_PATH", "/certs/client-key.pem"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(
                config.effective_db_url().unwrap().unwrap(),
                "postgres://user:pass@db.example.com/ferrum?sslmode=verify-full&sslrootcert=%2Fcerts%2Fca.pem&sslcert=%2Fcerts%2Fclient.pem&sslkey=%2Fcerts%2Fclient-key.pem"
            );
        },
    );
}

#[test]
fn test_effective_db_url_postgres_existing_query_params() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "database"),
            (
                "FERRUM_ADMIN_JWT_SECRET",
                "secret-padding-for-32-characters!!",
            ),
            ("FERRUM_DB_TYPE", "postgres"),
            (
                "FERRUM_DB_URL",
                "postgres://localhost/ferrum?connect_timeout=10",
            ),
            ("FERRUM_DB_TLS_MODE", "require"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(
                config.effective_db_url().unwrap().unwrap(),
                "postgres://localhost/ferrum?connect_timeout=10&sslmode=require"
            );
        },
    );
}

#[test]
fn test_effective_db_url_mysql_tls_mode_mapping() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "database"),
            (
                "FERRUM_ADMIN_JWT_SECRET",
                "secret-padding-for-32-characters!!",
            ),
            ("FERRUM_DB_TYPE", "mysql"),
            ("FERRUM_DB_URL", "mysql://localhost/ferrum"),
            ("FERRUM_DB_TLS_MODE", "require"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(
                config.effective_db_url().unwrap().unwrap(),
                "mysql://localhost/ferrum?ssl-mode=REQUIRED"
            );
        },
    );
}

#[test]
fn test_effective_db_url_mysql_disable_tls_mode() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "database"),
            (
                "FERRUM_ADMIN_JWT_SECRET",
                "secret-padding-for-32-characters!!",
            ),
            ("FERRUM_DB_TYPE", "mysql"),
            ("FERRUM_DB_URL", "mysql://localhost/ferrum"),
            ("FERRUM_DB_TLS_MODE", "disable"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(
                config.effective_db_url().unwrap().unwrap(),
                "mysql://localhost/ferrum?ssl-mode=DISABLED"
            );
        },
    );
}

#[test]
fn test_effective_db_url_mysql_verify_ca() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "database"),
            (
                "FERRUM_ADMIN_JWT_SECRET",
                "secret-padding-for-32-characters!!",
            ),
            ("FERRUM_DB_TYPE", "mysql"),
            ("FERRUM_DB_URL", "mysql://localhost/ferrum"),
            ("FERRUM_DB_TLS_MODE", "verify-ca"),
            ("FERRUM_DB_TLS_CA_CERT_PATH", "/certs/ca.pem"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(
                config.effective_db_url().unwrap().unwrap(),
                "mysql://localhost/ferrum?ssl-mode=VERIFY_CA&ssl-ca=%2Fcerts%2Fca.pem"
            );
        },
    );
}

#[test]
fn test_effective_db_url_mysql_all_tls_params() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "database"),
            (
                "FERRUM_ADMIN_JWT_SECRET",
                "secret-padding-for-32-characters!!",
            ),
            ("FERRUM_DB_TYPE", "mysql"),
            ("FERRUM_DB_URL", "mysql://user:pass@db.example.com/ferrum"),
            ("FERRUM_DB_TLS_MODE", "verify-full"),
            ("FERRUM_DB_TLS_CA_CERT_PATH", "/certs/ca.pem"),
            ("FERRUM_DB_TLS_CLIENT_CERT_PATH", "/certs/client.pem"),
            ("FERRUM_DB_TLS_CLIENT_KEY_PATH", "/certs/client-key.pem"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(
                config.effective_db_url().unwrap().unwrap(),
                "mysql://user:pass@db.example.com/ferrum?ssl-mode=VERIFY_IDENTITY&ssl-ca=%2Fcerts%2Fca.pem&ssl-cert=%2Fcerts%2Fclient.pem&ssl-key=%2Fcerts%2Fclient-key.pem"
            );
        },
    );
}

#[test]
fn test_env_config_db_tls_rejects_sqlite() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "database"),
            (
                "FERRUM_ADMIN_JWT_SECRET",
                "secret-padding-for-32-characters!!",
            ),
            ("FERRUM_DB_TYPE", "sqlite"),
            ("FERRUM_DB_URL", "sqlite://ferrum.db?mode=rwc"),
            ("FERRUM_DB_TLS_MODE", "require"),
            ("FERRUM_DB_TLS_CA_CERT_PATH", "/certs/ca.pem"),
        ],
        || {
            let err = EnvConfig::from_env().unwrap_err();
            assert!(err.contains("SQLite has no network TLS"));
        },
    );
}

#[test]
fn test_env_config_db_tls_accepts_sqlite_disable_mode_as_noop() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "database"),
            (
                "FERRUM_ADMIN_JWT_SECRET",
                "secret-padding-for-32-characters!!",
            ),
            ("FERRUM_DB_TYPE", "sqlite"),
            ("FERRUM_DB_URL", "sqlite://ferrum.db?mode=rwc"),
            ("FERRUM_DB_TLS_MODE", "disable"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.db_tls_mode, Some(DbTlsMode::Disable));
            assert!(!config.db_tls_enabled());
            assert_eq!(
                config.effective_db_url().unwrap().unwrap(),
                "sqlite://ferrum.db?mode=rwc"
            );
        },
    );
}

#[test]
fn test_env_config_db_tls_rejects_sqlite_disable_with_cert_paths() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "database"),
            (
                "FERRUM_ADMIN_JWT_SECRET",
                "secret-padding-for-32-characters!!",
            ),
            ("FERRUM_DB_TYPE", "sqlite"),
            ("FERRUM_DB_URL", "sqlite://ferrum.db?mode=rwc"),
            ("FERRUM_DB_TLS_MODE", "disable"),
            ("FERRUM_DB_TLS_CA_CERT_PATH", "/certs/ca.pem"),
        ],
        || {
            let err = EnvConfig::from_env().unwrap_err();
            assert!(err.contains("cannot be set when FERRUM_DB_TLS_MODE=disable"));
        },
    );
}

#[test]
fn test_env_config_db_tls_rejects_verify_ca_without_a_configured_ca() {
    // `verify-ca` waives the hostname check AND a configured CA replaces the
    // bundled public roots, so verify-ca with no CA pins nothing at all.
    for db_type in ["postgres", "mysql"] {
        let db_url = format!("{db_type}://localhost/ferrum");
        with_env_vars(
            &[
                ("FERRUM_MODE", "database"),
                (
                    "FERRUM_ADMIN_JWT_SECRET",
                    "secret-padding-for-32-characters!!",
                ),
                ("FERRUM_DB_TYPE", db_type),
                ("FERRUM_DB_URL", db_url.as_str()),
                ("FERRUM_DB_TLS_MODE", "verify-ca"),
            ],
            || {
                let err = EnvConfig::from_env().unwrap_err();
                assert!(
                    err.contains(
                        "FERRUM_DB_TLS_MODE=verify-ca requires FERRUM_DB_TLS_CA_CERT_PATH"
                    ) && err.contains("FERRUM_DB_TLS_CA_CERT_SOURCE"),
                    "{db_type}: {err}"
                );
            },
        );
    }
}

#[test]
fn test_env_config_db_tls_accepts_verify_ca_with_a_source_override_only() {
    // The `_SOURCE` override populates `db_tls_ca_cert_path`, so it satisfies
    // the requirement on its own.
    with_env_vars(
        &[
            ("FERRUM_MODE", "database"),
            (
                "FERRUM_ADMIN_JWT_SECRET",
                "secret-padding-for-32-characters!!",
            ),
            ("FERRUM_DB_TYPE", "postgres"),
            ("FERRUM_DB_URL", "postgres://localhost/ferrum"),
            ("FERRUM_DB_TLS_MODE", "verify-ca"),
            ("FERRUM_DB_TLS_CA_CERT_SOURCE", "/certs/source-ca.pem"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(
                config.effective_db_url().unwrap().unwrap(),
                "postgres://localhost/ferrum?sslmode=verify-ca&sslrootcert=%2Fcerts%2Fsource-ca.pem"
            );
        },
    );
}

#[test]
fn test_env_config_db_tls_accepts_verify_full_without_a_configured_ca() {
    // `verify-full` over the bundled public roots still binds the certificate
    // to the database host through the hostname check, so it stays valid.
    for db_type in ["postgres", "mysql"] {
        let db_url = format!("{db_type}://localhost/ferrum");
        with_env_vars(
            &[
                ("FERRUM_MODE", "database"),
                (
                    "FERRUM_ADMIN_JWT_SECRET",
                    "secret-padding-for-32-characters!!",
                ),
                ("FERRUM_DB_TYPE", db_type),
                ("FERRUM_DB_URL", db_url.as_str()),
                ("FERRUM_DB_TLS_MODE", "verify-full"),
            ],
            || {
                let config = EnvConfig::from_env().unwrap();
                assert_eq!(config.db_tls_mode, Some(DbTlsMode::VerifyFull));
                assert!(config.db_tls_ca_cert_path.is_none());
            },
        );
    }
}

#[test]
fn test_env_config_db_tls_rejects_mysql_allow_mode() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "database"),
            (
                "FERRUM_ADMIN_JWT_SECRET",
                "secret-padding-for-32-characters!!",
            ),
            ("FERRUM_DB_TYPE", "mysql"),
            ("FERRUM_DB_URL", "mysql://localhost/ferrum"),
            ("FERRUM_DB_TLS_MODE", "allow"),
        ],
        || {
            let err = EnvConfig::from_env().unwrap_err();
            assert!(err.contains("PostgreSQL-only"));
        },
    );
}

#[test]
fn test_effective_db_url_mysql_allow_returns_error_if_validation_bypassed() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "database"),
            (
                "FERRUM_ADMIN_JWT_SECRET",
                "secret-padding-for-32-characters!!",
            ),
            ("FERRUM_DB_TYPE", "mysql"),
            ("FERRUM_DB_URL", "mysql://localhost/ferrum"),
        ],
        || {
            let mut config = EnvConfig::from_env().unwrap();
            config.db_tls_mode = Some(DbTlsMode::Allow);

            let err = config.effective_db_url().unwrap_err();
            assert!(err.contains("PostgreSQL-only"));
        },
    );
}

#[test]
fn test_env_config_db_tls_rejects_mongodb_unsupported_mode() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "database"),
            (
                "FERRUM_ADMIN_JWT_SECRET",
                "secret-padding-for-32-characters!!",
            ),
            ("FERRUM_DB_TYPE", "mongodb"),
            ("FERRUM_DB_URL", "mongodb://localhost:27017/ferrum"),
            ("FERRUM_DB_TLS_MODE", "verify-ca"),
        ],
        || {
            let err = EnvConfig::from_env().unwrap_err();
            assert!(err.contains("disable, require, verify-full"));
        },
    );
}

#[test]
fn test_env_config_db_tls_accepts_mongodb_require_as_insecure_tls() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "database"),
            (
                "FERRUM_ADMIN_JWT_SECRET",
                "secret-padding-for-32-characters!!",
            ),
            ("FERRUM_DB_TYPE", "mongodb"),
            ("FERRUM_DB_URL", "mongodb://localhost:27017/ferrum"),
            ("FERRUM_DB_TLS_MODE", "require"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.db_tls_mode, Some(DbTlsMode::Require));
            assert!(config.db_tls_enabled());
            assert!(config.mongodb_tls_allows_invalid_certs());
        },
    );
}

#[test]
fn test_env_config_db_tls_accepts_mongodb_verify_full() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "database"),
            (
                "FERRUM_ADMIN_JWT_SECRET",
                "secret-padding-for-32-characters!!",
            ),
            ("FERRUM_DB_TYPE", "mongodb"),
            ("FERRUM_DB_URL", "mongodb://localhost:27017/ferrum"),
            ("FERRUM_DB_TLS_MODE", "verify-full"),
            ("FERRUM_DB_TLS_CA_CERT_PATH", "/certs/ca.pem"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.db_tls_mode, Some(DbTlsMode::VerifyFull));
            assert!(config.db_tls_enabled());
            assert!(!config.mongodb_tls_allows_invalid_certs());
        },
    );
}

#[test]
fn test_env_config_db_tls_rejects_mongodb_uri_tls_conflict() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "database"),
            (
                "FERRUM_ADMIN_JWT_SECRET",
                "secret-padding-for-32-characters!!",
            ),
            ("FERRUM_DB_TYPE", "mongodb"),
            (
                "FERRUM_DB_URL",
                "mongodb://localhost:27017/ferrum?tls=false",
            ),
            ("FERRUM_DB_TLS_MODE", "verify-full"),
        ],
        || {
            let error = EnvConfig::from_env().unwrap_err();
            assert!(error.contains("conflicts with MongoDB URI TLS settings"));
            assert!(error.contains("exactly one source"));
        },
    );
}

#[test]
fn test_env_config_db_tls_rejects_mongodb_srv_implicit_tls_conflict() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "database"),
            (
                "FERRUM_ADMIN_JWT_SECRET",
                "secret-padding-for-32-characters!!",
            ),
            ("FERRUM_DB_TYPE", "mongodb"),
            ("FERRUM_DB_URL", "mongodb+srv://cluster.example.test/ferrum"),
            ("FERRUM_DB_TLS_MODE", "disable"),
        ],
        || {
            let error = EnvConfig::from_env().unwrap_err();
            assert!(error.contains("mongodb+srv implicit TLS"));
        },
    );
}

#[test]
fn test_env_config_db_tls_rejects_mongodb_failover_uri_tls_conflict() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "database"),
            (
                "FERRUM_ADMIN_JWT_SECRET",
                "secret-padding-for-32-characters!!",
            ),
            ("FERRUM_DB_TYPE", "mongodb"),
            ("FERRUM_DB_URL", "mongodb://primary:27017/ferrum"),
            (
                "FERRUM_DB_FAILOVER_URLS",
                "mongodb://secondary:27017/ferrum?tls=true",
            ),
            ("FERRUM_DB_TLS_MODE", "require"),
        ],
        || {
            let error = EnvConfig::from_env().unwrap_err();
            assert!(error.contains("secondary:27017"));
            assert!(error.contains("conflicts with MongoDB URI TLS settings"));
        },
    );
}

#[test]
fn test_env_config_db_tls_rejects_mongodb_seed_list_uri_tls_conflict() {
    // Multi-host seed lists are unparseable by `url::Url`; the conflict must
    // still be caught by MongoDB-aware query parsing.
    with_env_vars(
        &[
            ("FERRUM_MODE", "database"),
            (
                "FERRUM_ADMIN_JWT_SECRET",
                "secret-padding-for-32-characters!!",
            ),
            ("FERRUM_DB_TYPE", "mongodb"),
            (
                "FERRUM_DB_URL",
                "mongodb://db0:27017,db1:27017/ferrum?tls=true",
            ),
            ("FERRUM_DB_TLS_MODE", "disable"),
        ],
        || {
            let error = EnvConfig::from_env().unwrap_err();
            assert!(
                error.contains("conflicts with MongoDB URI TLS settings"),
                "seed-list TLS option was not detected: {error}"
            );
            assert!(error.contains("tls"));
            assert!(error.contains("exactly one source"));
        },
    );
}

#[test]
fn test_env_config_mongodb_ignores_read_replica_url_and_skips_tls_conflict() {
    // FERRUM_DB_READ_REPLICA_URL is SQL-only; the MongoDB config store forces
    // primary reads and never opens a replica pool. A stale/unused Mongo replica
    // URI carrying TLS options must therefore NOT trip the MongoDB URI-TLS
    // conflict check and fail startup — the value is simply ignored.
    with_env_vars(
        &[
            ("FERRUM_MODE", "database"),
            (
                "FERRUM_ADMIN_JWT_SECRET",
                "secret-padding-for-32-characters!!",
            ),
            ("FERRUM_DB_TYPE", "mongodb"),
            ("FERRUM_DB_URL", "mongodb://primary:27017/ferrum"),
            (
                "FERRUM_DB_READ_REPLICA_URL",
                "mongodb://replica:27017/ferrum?tls=true",
            ),
            ("FERRUM_DB_TLS_MODE", "require"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            // The raw value is still parsed into the config...
            assert_eq!(
                config.db_read_replica_url.as_deref(),
                Some("mongodb://replica:27017/ferrum?tls=true")
            );
            // ...but the effective replica URL is None for MongoDB (ignored),
            // so the shared TLS-conflict path never runs for it.
            assert!(config.effective_db_read_replica_url().unwrap().is_none());
        },
    );
}

#[test]
fn test_env_config_db_tls_accepts_mongodb_combined_client_pem() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "database"),
            (
                "FERRUM_ADMIN_JWT_SECRET",
                "secret-padding-for-32-characters!!",
            ),
            ("FERRUM_DB_TYPE", "mongodb"),
            ("FERRUM_DB_URL", "mongodb://localhost:27017/ferrum"),
            ("FERRUM_DB_TLS_MODE", "verify-full"),
            (
                "FERRUM_DB_TLS_CLIENT_CERT_PATH",
                "/certs/client-combined.pem",
            ),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(
                config.db_tls_client_cert_path.as_deref(),
                Some("/certs/client-combined.pem")
            );
            assert!(config.db_tls_client_key_path.is_none());
        },
    );
}

#[test]
fn test_env_config_db_tls_rejects_mongodb_client_key_without_cert() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "database"),
            (
                "FERRUM_ADMIN_JWT_SECRET",
                "secret-padding-for-32-characters!!",
            ),
            ("FERRUM_DB_TYPE", "mongodb"),
            ("FERRUM_DB_URL", "mongodb://localhost:27017/ferrum"),
            ("FERRUM_DB_TLS_MODE", "verify-full"),
            ("FERRUM_DB_TLS_CLIENT_KEY_PATH", "/certs/client-key.pem"),
        ],
        || {
            let err = EnvConfig::from_env().unwrap_err();
            assert!(err.contains("FERRUM_DB_TLS_CLIENT_CERT_PATH is missing"));
        },
    );
}

#[test]
fn test_env_config_db_tls_ca_requires_mode() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "database"),
            (
                "FERRUM_ADMIN_JWT_SECRET",
                "secret-padding-for-32-characters!!",
            ),
            ("FERRUM_DB_TYPE", "postgres"),
            ("FERRUM_DB_URL", "postgres://localhost/ferrum"),
            ("FERRUM_DB_TLS_CA_CERT_PATH", "/certs/ca.pem"),
        ],
        || {
            remove_var("FERRUM_DB_TLS_MODE");
            let err = EnvConfig::from_env().unwrap_err();
            assert!(err.contains("FERRUM_DB_TLS_MODE is required"));
        },
    );
}

#[test]
fn test_env_config_db_tls_rejects_client_cert_without_key() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "database"),
            (
                "FERRUM_ADMIN_JWT_SECRET",
                "secret-padding-for-32-characters!!",
            ),
            ("FERRUM_DB_TYPE", "postgres"),
            ("FERRUM_DB_URL", "postgres://localhost/ferrum"),
            ("FERRUM_DB_TLS_MODE", "verify-full"),
            ("FERRUM_DB_TLS_CLIENT_CERT_PATH", "/certs/client.pem"),
        ],
        || {
            let err = EnvConfig::from_env().unwrap_err();
            assert!(err.contains("FERRUM_DB_TLS_CLIENT_KEY_PATH is missing"));
        },
    );
}

#[test]
fn test_env_config_db_tls_rejects_client_key_without_cert() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "database"),
            (
                "FERRUM_ADMIN_JWT_SECRET",
                "secret-padding-for-32-characters!!",
            ),
            ("FERRUM_DB_TYPE", "mysql"),
            ("FERRUM_DB_URL", "mysql://localhost/ferrum"),
            ("FERRUM_DB_TLS_MODE", "verify-full"),
            ("FERRUM_DB_TLS_CLIENT_KEY_PATH", "/certs/client-key.pem"),
        ],
        || {
            let err = EnvConfig::from_env().unwrap_err();
            assert!(err.contains("FERRUM_DB_TLS_CLIENT_CERT_PATH is missing"));
        },
    );
}

#[test]
fn test_plugin_http_slow_threshold_default() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
        ],
        || {
            remove_var("FERRUM_PLUGIN_HTTP_SLOW_THRESHOLD_MS");
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.plugin_http_slow_threshold_ms, 1000);
        },
    );
}

#[test]
fn test_plugin_http_slow_threshold_custom() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_PLUGIN_HTTP_SLOW_THRESHOLD_MS", "5000"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.plugin_http_slow_threshold_ms, 5000);
        },
    );
}

#[test]
fn test_plugin_http_slow_threshold_zero() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_PLUGIN_HTTP_SLOW_THRESHOLD_MS", "0"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.plugin_http_slow_threshold_ms, 0);
        },
    );
}

#[test]
fn test_plugin_http_slow_threshold_invalid_errors() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_PLUGIN_HTTP_SLOW_THRESHOLD_MS", "not_a_number"),
        ],
        || {
            let result = EnvConfig::from_env();
            assert!(result.is_err());
            assert!(
                result
                    .unwrap_err()
                    .contains("FERRUM_PLUGIN_HTTP_SLOW_THRESHOLD_MS")
            );
        },
    );
}

#[test]
fn test_plugin_http_retries_default() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
        ],
        || {
            remove_var("FERRUM_PLUGIN_HTTP_MAX_RETRIES");
            remove_var("FERRUM_PLUGIN_HTTP_RETRY_DELAY_MS");
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.plugin_http_max_retries, 0);
            assert_eq!(config.plugin_http_retry_delay_ms, 100);
        },
    );
}

#[test]
fn test_plugin_http_retries_custom() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_PLUGIN_HTTP_MAX_RETRIES", "4"),
            ("FERRUM_PLUGIN_HTTP_RETRY_DELAY_MS", "250"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.plugin_http_max_retries, 4);
            assert_eq!(config.plugin_http_retry_delay_ms, 250);
        },
    );
}

#[test]
fn test_plugin_http_retries_invalid_error() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_PLUGIN_HTTP_MAX_RETRIES", "not_a_number"),
            ("FERRUM_PLUGIN_HTTP_RETRY_DELAY_MS", "also_bad"),
        ],
        || {
            let result = EnvConfig::from_env();
            assert!(result.is_err());
            assert!(
                result
                    .unwrap_err()
                    .contains("FERRUM_PLUGIN_HTTP_MAX_RETRIES")
            );
        },
    );
}

#[test]
fn test_effective_db_url_none_when_no_db_url() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
        ],
        || {
            remove_var("FERRUM_DB_URL");
            let config = EnvConfig::from_env().unwrap();
            assert!(config.effective_db_url().unwrap().is_none());
        },
    );
}

// ============================================================================
// Database Failover URL Tests
// ============================================================================

#[test]
fn test_db_failover_urls_empty_by_default() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "database"),
            ("FERRUM_DB_TYPE", "postgres"),
            ("FERRUM_DB_URL", "postgres://localhost/ferrum"),
            (
                "FERRUM_ADMIN_JWT_SECRET",
                "test-secret-padding-for-32-chars!",
            ),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert!(config.db_failover_urls.is_empty());
            assert!(config.effective_db_failover_urls().unwrap().is_empty());
            assert!(!config.db_failover_allow_writes);
        },
    );
}

#[test]
fn test_db_failover_urls_parsed() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "database"),
            ("FERRUM_DB_TYPE", "postgres"),
            ("FERRUM_DB_URL", "postgres://primary/ferrum"),
            (
                "FERRUM_ADMIN_JWT_SECRET",
                "test-secret-padding-for-32-chars!",
            ),
            (
                "FERRUM_DB_FAILOVER_URLS",
                "postgres://secondary1/ferrum, postgres://secondary2/ferrum",
            ),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.db_failover_urls.len(), 2);
            assert_eq!(config.db_failover_urls[0], "postgres://secondary1/ferrum");
            assert_eq!(config.db_failover_urls[1], "postgres://secondary2/ferrum");
            assert!(!config.db_failover_allow_writes);
        },
    );
}

#[test]
fn test_db_failover_allow_writes_opt_in() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "database"),
            ("FERRUM_DB_TYPE", "postgres"),
            ("FERRUM_DB_URL", "postgres://primary/ferrum"),
            (
                "FERRUM_ADMIN_JWT_SECRET",
                "test-secret-padding-for-32-chars!",
            ),
            ("FERRUM_DB_FAILOVER_ALLOW_WRITES", "true"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert!(config.db_failover_allow_writes);
        },
    );
}

#[test]
fn test_db_failover_urls_filters_empty_entries() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "database"),
            ("FERRUM_DB_TYPE", "postgres"),
            ("FERRUM_DB_URL", "postgres://primary/ferrum"),
            (
                "FERRUM_ADMIN_JWT_SECRET",
                "test-secret-padding-for-32-chars!",
            ),
            ("FERRUM_DB_FAILOVER_URLS", "postgres://secondary/ferrum,,, "),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.db_failover_urls.len(), 1);
            assert_eq!(config.db_failover_urls[0], "postgres://secondary/ferrum");
        },
    );
}

#[test]
fn test_db_failover_urls_with_tls_params() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "database"),
            ("FERRUM_DB_TYPE", "postgres"),
            ("FERRUM_DB_URL", "postgres://primary/ferrum"),
            (
                "FERRUM_ADMIN_JWT_SECRET",
                "test-secret-padding-for-32-chars!",
            ),
            ("FERRUM_DB_FAILOVER_URLS", "postgres://secondary/ferrum"),
            ("FERRUM_DB_TLS_MODE", "verify-full"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            let effective = config.effective_db_failover_urls().unwrap();
            assert_eq!(effective.len(), 1);
            assert!(effective[0].contains("sslmode=verify-full"));
        },
    );
}

// ============================================================================
// Database Read Replica URL Tests
// ============================================================================

#[test]
fn test_db_read_replica_url_none_by_default() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "database"),
            ("FERRUM_DB_TYPE", "postgres"),
            ("FERRUM_DB_URL", "postgres://localhost/ferrum"),
            (
                "FERRUM_ADMIN_JWT_SECRET",
                "test-secret-padding-for-32-chars!",
            ),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert!(config.db_read_replica_url.is_none());
            assert!(config.effective_db_read_replica_url().unwrap().is_none());
        },
    );
}

#[test]
fn test_db_read_replica_url_parsed() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "database"),
            ("FERRUM_DB_TYPE", "postgres"),
            ("FERRUM_DB_URL", "postgres://primary/ferrum"),
            (
                "FERRUM_ADMIN_JWT_SECRET",
                "test-secret-padding-for-32-chars!",
            ),
            ("FERRUM_DB_READ_REPLICA_URL", "postgres://replica/ferrum"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(
                config.db_read_replica_url.as_deref(),
                Some("postgres://replica/ferrum")
            );
            assert_eq!(
                config.effective_db_read_replica_url().unwrap().as_deref(),
                Some("postgres://replica/ferrum")
            );
        },
    );
}

#[test]
fn test_db_read_replica_url_with_tls_params() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "database"),
            ("FERRUM_DB_TYPE", "postgres"),
            ("FERRUM_DB_URL", "postgres://primary/ferrum"),
            (
                "FERRUM_ADMIN_JWT_SECRET",
                "test-secret-padding-for-32-chars!",
            ),
            ("FERRUM_DB_READ_REPLICA_URL", "postgres://replica/ferrum"),
            ("FERRUM_DB_TLS_MODE", "verify-ca"),
            ("FERRUM_DB_TLS_CA_CERT_PATH", "/path/to/ca.pem"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            let effective = config.effective_db_read_replica_url().unwrap().unwrap();
            assert!(effective.contains("sslmode=verify-ca"));
            assert!(effective.contains("sslrootcert=%2Fpath%2Fto%2Fca.pem"));
        },
    );
}

#[test]
fn test_db_read_replica_url_mysql_tls_mode_translation() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "database"),
            ("FERRUM_DB_TYPE", "mysql"),
            ("FERRUM_DB_URL", "mysql://primary/ferrum"),
            (
                "FERRUM_ADMIN_JWT_SECRET",
                "test-secret-padding-for-32-chars!",
            ),
            ("FERRUM_DB_READ_REPLICA_URL", "mysql://replica/ferrum"),
            ("FERRUM_DB_TLS_MODE", "verify-full"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            let effective = config.effective_db_read_replica_url().unwrap().unwrap();
            assert!(effective.contains("ssl-mode=VERIFY_IDENTITY"));
        },
    );
}

#[test]
fn test_db_read_replica_url_sqlite_no_tls() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "database"),
            ("FERRUM_DB_TYPE", "sqlite"),
            ("FERRUM_DB_URL", "sqlite://ferrum.db"),
            (
                "FERRUM_ADMIN_JWT_SECRET",
                "test-secret-padding-for-32-chars!",
            ),
            ("FERRUM_DB_READ_REPLICA_URL", "sqlite://replica.db"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            let effective = config.effective_db_read_replica_url().unwrap().unwrap();
            // SQLite should not get SSL params
            assert_eq!(effective, "sqlite://replica.db");
        },
    );
}

#[test]
fn test_env_config_tcp_idle_timeout_default() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
        ],
        || {
            remove_var("FERRUM_TCP_IDLE_TIMEOUT_SECONDS");
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.tcp_idle_timeout_seconds, 300);
        },
    );
}

#[test]
fn test_env_config_tcp_idle_timeout_custom() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_TCP_IDLE_TIMEOUT_SECONDS", "600"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.tcp_idle_timeout_seconds, 600);
        },
    );
}

#[test]
fn test_env_config_tcp_idle_timeout_zero_disables() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_TCP_IDLE_TIMEOUT_SECONDS", "0"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.tcp_idle_timeout_seconds, 0);
        },
    );
}

// ============================================================================
// Database Connection Pool Configuration Tests
// ============================================================================

#[test]
fn test_env_config_db_pool_defaults() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
        ],
        || {
            remove_var("FERRUM_DB_POOL_MAX_CONNECTIONS");
            remove_var("FERRUM_DB_POOL_MIN_CONNECTIONS");
            remove_var("FERRUM_DB_POOL_ACQUIRE_TIMEOUT_SECONDS");
            remove_var("FERRUM_DB_POOL_IDLE_TIMEOUT_SECONDS");
            remove_var("FERRUM_DB_POOL_MAX_LIFETIME_SECONDS");
            remove_var("FERRUM_DB_POOL_CONNECT_TIMEOUT_SECONDS");
            remove_var("FERRUM_DB_POOL_STATEMENT_TIMEOUT_SECONDS");

            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.db_pool_max_connections, 32);
            assert_eq!(config.db_pool_min_connections, 1);
            assert_eq!(config.db_pool_acquire_timeout_seconds, 30);
            assert_eq!(config.db_pool_idle_timeout_seconds, 600);
            assert_eq!(config.db_pool_max_lifetime_seconds, 300);
            assert_eq!(config.db_pool_connect_timeout_seconds, 10);
            assert_eq!(config.db_pool_statement_timeout_seconds, 30);
        },
    );
}

#[test]
fn test_env_config_db_pool_custom_values() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "database"),
            (
                "FERRUM_ADMIN_JWT_SECRET",
                "secret-padding-for-32-characters!!",
            ),
            ("FERRUM_DB_TYPE", "postgres"),
            ("FERRUM_DB_URL", "postgres://localhost/ferrum"),
            ("FERRUM_DB_POOL_MAX_CONNECTIONS", "50"),
            ("FERRUM_DB_POOL_MIN_CONNECTIONS", "5"),
            ("FERRUM_DB_POOL_ACQUIRE_TIMEOUT_SECONDS", "60"),
            ("FERRUM_DB_POOL_IDLE_TIMEOUT_SECONDS", "1200"),
            ("FERRUM_DB_POOL_MAX_LIFETIME_SECONDS", "600"),
            ("FERRUM_DB_POOL_CONNECT_TIMEOUT_SECONDS", "15"),
            ("FERRUM_DB_POOL_STATEMENT_TIMEOUT_SECONDS", "60"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.db_pool_max_connections, 50);
            assert_eq!(config.db_pool_min_connections, 5);
            assert_eq!(config.db_pool_acquire_timeout_seconds, 60);
            assert_eq!(config.db_pool_idle_timeout_seconds, 1200);
            assert_eq!(config.db_pool_max_lifetime_seconds, 600);
            assert_eq!(config.db_pool_connect_timeout_seconds, 15);
            assert_eq!(config.db_pool_statement_timeout_seconds, 60);
        },
    );
}

#[test]
fn test_env_config_db_pool_max_connections_minimum_clamped() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_DB_POOL_MAX_CONNECTIONS", "0"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(
                config.db_pool_max_connections, 1,
                "max_connections should be clamped to at least 1"
            );
        },
    );
}

#[test]
fn test_env_config_db_pool_min_connections_zero_allowed() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_DB_POOL_MIN_CONNECTIONS", "0"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(
                config.db_pool_min_connections, 0,
                "min_connections=0 should be allowed (no eager warming)"
            );
        },
    );
}

#[test]
fn test_env_config_db_pool_statement_timeout_zero_disables() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_DB_POOL_STATEMENT_TIMEOUT_SECONDS", "0"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(
                config.db_pool_statement_timeout_seconds, 0,
                "0 should disable statement timeout"
            );
        },
    );
}

#[test]
fn test_env_config_db_pool_statement_timeout_at_max() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_DB_POOL_STATEMENT_TIMEOUT_SECONDS", "3600"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(
                config.db_pool_statement_timeout_seconds, 3600,
                "3600 should be accepted as-is (at the max boundary)"
            );
        },
    );
}

#[test]
fn test_env_config_db_pool_statement_timeout_above_max_clamped() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_DB_POOL_STATEMENT_TIMEOUT_SECONDS", "3601"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(
                config.db_pool_statement_timeout_seconds, 3600,
                "values above 3600 should be clamped to 3600"
            );
        },
    );
}

#[test]
fn test_env_config_db_pool_invalid_values_error() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_DB_POOL_MAX_CONNECTIONS", "not_a_number"),
            ("FERRUM_DB_POOL_MIN_CONNECTIONS", "abc"),
        ],
        || {
            let result = EnvConfig::from_env();
            assert!(result.is_err());
            assert!(
                result
                    .unwrap_err()
                    .contains("FERRUM_DB_POOL_MAX_CONNECTIONS")
            );
        },
    );
}

// --- reserved_gateway_ports tests ---

#[test]
fn test_reserved_gateway_ports_defaults() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/tmp/test.yaml"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            let ports = config.reserved_gateway_ports();
            assert!(
                ports.contains(&8000),
                "should contain default proxy HTTP port"
            );
            assert!(
                ports.contains(&8443),
                "should contain default proxy HTTPS port"
            );
            assert!(
                ports.contains(&9000),
                "should contain default admin HTTP port"
            );
            assert!(
                ports.contains(&9443),
                "should contain default admin HTTPS port"
            );
        },
    );
}

#[test]
fn test_reserved_gateway_ports_custom_ports() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/tmp/test.yaml"),
            ("FERRUM_PROXY_HTTP_PORT", "3000"),
            ("FERRUM_ADMIN_HTTP_PORT", "4000"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            let ports = config.reserved_gateway_ports();
            assert!(ports.contains(&3000));
            assert!(ports.contains(&4000));
        },
    );
}

#[test]
fn test_reserved_gateway_ports_includes_grpc() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/tmp/test.yaml"),
            ("FERRUM_CP_GRPC_LISTEN_ADDR", "0.0.0.0:50051"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            let ports = config.reserved_gateway_ports();
            assert!(ports.contains(&50051), "should contain CP gRPC port");
        },
    );
}

#[test]
fn test_reserved_gateway_ports_excludes_disabled_ports() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/tmp/test.yaml"),
            ("FERRUM_PROXY_HTTP_PORT", "0"),
            ("FERRUM_PROXY_HTTPS_PORT", "0"),
            ("FERRUM_ADMIN_HTTP_PORT", "0"),
            ("FERRUM_ADMIN_HTTPS_PORT", "0"),
            ("FERRUM_CP_GRPC_LISTEN_ADDR", "0.0.0.0:0"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            let ports = config.reserved_gateway_ports();
            assert!(
                !ports.contains(&0),
                "disabled listener port 0 must not be reserved"
            );
            assert!(ports.is_empty(), "all configured listeners are disabled");
        },
    );
}

#[test]
fn test_reserved_gateway_ports_extracts_ipv6_grpc_port() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/tmp/test.yaml"),
            ("FERRUM_CP_GRPC_LISTEN_ADDR", "[::]:50051"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            let ports = config.reserved_gateway_ports();
            assert!(ports.contains(&50051), "should contain IPv6 CP gRPC port");
        },
    );
}

#[test]
fn test_reserved_gateway_ports_includes_ambient_host_udp_capture_socket() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/tmp/test.yaml"),
            ("FERRUM_MESH_TOPOLOGY", "ambient"),
            ("FERRUM_MESH_CAPTURE_UDP_ENABLED", "true"),
            ("FERRUM_MESH_CAPTURE_UDP_HOST_NETNS_ENABLED", "true"),
            ("FERRUM_MESH_CAPTURE_UDP_PORT", "15011"),
        ],
        || {
            let mut config = EnvConfig::from_env().unwrap();
            // `reserved_gateway_ports` is shared by every mode; exercise the
            // mesh-only branch without requiring a full mesh startup fixture.
            config.mode = OperatingMode::Mesh;
            assert!(
                config.reserved_gateway_ports().contains(&15011),
                "Ambient host placement binds the shared capture socket in the \
                 proxy's own namespace and must reserve it from stream listeners"
            );
        },
    );
}

#[test]
fn test_db_slow_query_threshold_default() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
        ],
        || {
            remove_var("FERRUM_DB_SLOW_QUERY_THRESHOLD_MS");
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.db_slow_query_threshold_ms, None);
        },
    );
}

#[test]
fn test_db_slow_query_threshold_custom() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_DB_SLOW_QUERY_THRESHOLD_MS", "500"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.db_slow_query_threshold_ms, Some(500));
        },
    );
}

#[test]
fn test_db_slow_query_threshold_invalid_errors() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_DB_SLOW_QUERY_THRESHOLD_MS", "not_a_number"),
        ],
        || {
            let result = EnvConfig::from_env();
            assert!(result.is_err());
            assert!(
                result
                    .unwrap_err()
                    .contains("FERRUM_DB_SLOW_QUERY_THRESHOLD_MS")
            );
        },
    );
}

// ---------------------------------------------------------------------------
// MongoDB configuration tests
// ---------------------------------------------------------------------------

#[test]
fn test_mongo_database_defaults_to_ferrum() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.mongo_database, "ferrum");
        },
    );
}

#[test]
fn test_mongo_database_custom_value() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_MONGO_DATABASE", "my_gateway"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.mongo_database, "my_gateway");
        },
    );
}

#[test]
fn test_mongo_app_name_optional() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_MONGO_APP_NAME", "my-edge-proxy"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.mongo_app_name, Some("my-edge-proxy".to_string()));
        },
    );
}

#[test]
fn test_mongo_replica_set_optional() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_MONGO_REPLICA_SET", "rs0"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.mongo_replica_set, Some("rs0".to_string()));
        },
    );
}

#[test]
fn test_mongo_timeouts_custom_values() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_MONGO_SERVER_SELECTION_TIMEOUT_SECONDS", "60"),
            ("FERRUM_MONGO_CONNECT_TIMEOUT_SECONDS", "5"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.mongo_server_selection_timeout_seconds, Some(60));
            assert_eq!(config.mongo_connect_timeout_seconds, Some(5));
        },
    );
}

#[test]
fn test_mongo_timeouts_default_values() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
        ],
        || {
            remove_var("FERRUM_MONGO_SERVER_SELECTION_TIMEOUT_SECONDS");
            remove_var("FERRUM_MONGO_CONNECT_TIMEOUT_SECONDS");
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(
                config.mongo_server_selection_timeout_seconds, None,
                "unset timeout env must stay None so URI values are preserved"
            );
            assert_eq!(
                config.mongo_connect_timeout_seconds, None,
                "unset timeout env must stay None so URI values are preserved"
            );
        },
    );
}

// ============================================================================
// Circuit Breaker Cache Max Entries Tests
// ============================================================================

#[test]
fn test_env_config_circuit_breaker_cache_max_entries_default() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
        ],
        || {
            remove_var("FERRUM_CIRCUIT_BREAKER_CACHE_MAX_ENTRIES");
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(
                config.circuit_breaker_cache_max_entries, 10_000,
                "circuit_breaker_cache_max_entries should default to 10000"
            );
        },
    );
}

#[test]
fn test_env_config_circuit_breaker_cache_max_entries_custom() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_CIRCUIT_BREAKER_CACHE_MAX_ENTRIES", "500"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.circuit_breaker_cache_max_entries, 500);
        },
    );
}

// ============================================================================
// Status Counts Max Entries Tests
// ============================================================================

#[test]
fn test_env_config_status_counts_max_entries_default() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
        ],
        || {
            remove_var("FERRUM_STATUS_COUNTS_MAX_ENTRIES");
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(
                config.status_counts_max_entries, 200,
                "status_counts_max_entries should default to 200"
            );
        },
    );
}

#[test]
fn test_env_config_status_counts_max_entries_custom() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_STATUS_COUNTS_MAX_ENTRIES", "50"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.status_counts_max_entries, 50);
        },
    );
}

// ============================================================================
// Status Metrics Window Seconds Tests
// ============================================================================

#[test]
fn test_env_config_status_metrics_window_seconds_default() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
        ],
        || {
            remove_var("FERRUM_STATUS_METRICS_WINDOW_SECONDS");
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(
                config.status_metrics_window_seconds, 30,
                "status_metrics_window_seconds should default to 30"
            );
        },
    );
}

#[test]
fn test_env_config_status_metrics_window_seconds_custom() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_STATUS_METRICS_WINDOW_SECONDS", "60"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.status_metrics_window_seconds, 60);
        },
    );
}

#[test]
fn test_env_config_status_metrics_window_seconds_minimum_clamped() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_STATUS_METRICS_WINDOW_SECONDS", "0"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(
                config.status_metrics_window_seconds, 1,
                "status_metrics_window_seconds should be clamped to minimum of 1"
            );
        },
    );
}

// ============================================================================
// Runtime Metrics Config Tests
// ============================================================================

#[test]
fn test_env_config_runtime_metrics_defaults() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
        ],
        || {
            remove_runtime_metrics_env_vars();
            let config = EnvConfig::from_env().unwrap();

            assert_eq!(config.runtime_metrics_system_sample_interval_ms, 1000);
            assert_eq!(config.runtime_metrics_window_1m_seconds, 60);
            assert_eq!(config.runtime_metrics_window_5m_seconds, 300);
            assert!(config.runtime_metrics_log_counter_enabled);
            assert_eq!(config.runtime_metrics_cache_ttl_ms, 1000);
            assert!(config.runtime_metrics_pool_tracking_enabled);
            assert!(config.runtime_metrics_status_tracking_enabled);
        },
    );
}

#[test]
fn test_env_config_runtime_metrics_custom_values() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_METRICS_SYSTEM_SAMPLE_INTERVAL_MS", "250"),
            ("FERRUM_METRICS_WINDOW_1M_SECONDS", "15"),
            ("FERRUM_METRICS_WINDOW_5M_SECONDS", "120"),
            ("FERRUM_METRICS_LOG_COUNTER_ENABLED", "false"),
            ("FERRUM_METRICS_RUNTIME_CACHE_MS", "0"),
            ("FERRUM_METRICS_POOL_TRACKING_ENABLED", "false"),
            ("FERRUM_METRICS_STATUS_TRACKING_ENABLED", "false"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();

            assert_eq!(config.runtime_metrics_system_sample_interval_ms, 250);
            assert_eq!(config.runtime_metrics_window_1m_seconds, 15);
            assert_eq!(config.runtime_metrics_window_5m_seconds, 120);
            assert!(!config.runtime_metrics_log_counter_enabled);
            assert_eq!(config.runtime_metrics_cache_ttl_ms, 0);
            assert!(!config.runtime_metrics_pool_tracking_enabled);
            assert!(!config.runtime_metrics_status_tracking_enabled);
        },
    );
}

#[test]
fn test_env_config_runtime_metrics_minimums_are_clamped() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_METRICS_SYSTEM_SAMPLE_INTERVAL_MS", "1"),
            ("FERRUM_METRICS_WINDOW_1M_SECONDS", "0"),
            ("FERRUM_METRICS_WINDOW_5M_SECONDS", "0"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();

            assert_eq!(
                config.runtime_metrics_system_sample_interval_ms, 100,
                "system sampler interval should clamp to the documented minimum"
            );
            assert_eq!(
                config.runtime_metrics_window_1m_seconds, 1,
                "1m runtime metrics window should clamp away from zero"
            );
            assert_eq!(
                config.runtime_metrics_window_5m_seconds, 1,
                "5m runtime metrics window should clamp away from zero"
            );
        },
    );
}

#[test]
fn test_env_config_node_agent_contract_defaults() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "node_agent"),
            ("FERRUM_NODE_AGENT_NODE_NAME", "node-a"),
        ],
        || {
            remove_var("FERRUM_NODE_AGENT_PROXY_MODE");
            remove_var("FERRUM_NODE_AGENT_ADMIN_ENABLED");
            remove_var("FERRUM_NODE_AGENT_HBONE_REDIRECT_PORT");
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.node_agent_proxy_mode, NodeAgentProxyMode::LocalPod);
            assert!(!config.node_agent_admin_enabled);
            assert_eq!(
                config.node_agent_hbone_redirect_port,
                ferrum_ebpf_common::INBOUND_HBONE_PORT
            );
        },
    );
}

#[test]
fn test_env_config_node_agent_contract_custom_values() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "node_agent"),
            ("FERRUM_NODE_AGENT_NODE_NAME", "node-a"),
            ("FERRUM_NODE_AGENT_PROXY_MODE", "node_waypoint"),
            ("FERRUM_NODE_AGENT_ADMIN_ENABLED", "true"),
            ("FERRUM_NODE_AGENT_HBONE_REDIRECT_PORT", "16008"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(
                config.node_agent_proxy_mode,
                NodeAgentProxyMode::NodeWaypoint
            );
            assert!(config.node_agent_admin_enabled);
            assert_eq!(config.node_agent_hbone_redirect_port, 16008);
        },
    );
}

#[test]
fn test_env_config_node_agent_rejects_invalid_proxy_mode() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "node_agent"),
            ("FERRUM_NODE_AGENT_NODE_NAME", "node-a"),
            ("FERRUM_NODE_AGENT_PROXY_MODE", "bad"),
        ],
        || {
            let err = EnvConfig::from_env().unwrap_err();
            assert!(err.contains("FERRUM_NODE_AGENT_PROXY_MODE"));
        },
    );
}

#[test]
fn test_env_config_node_agent_rejects_hbone_port_equal_to_outbound_capture() {
    let outbound_capture_port = ferrum_ebpf_common::OUTBOUND_CAPTURE_PORT.to_string();
    with_env_vars(
        &[
            ("FERRUM_MODE", "node_agent"),
            ("FERRUM_NODE_AGENT_NODE_NAME", "node-a"),
            (
                "FERRUM_NODE_AGENT_HBONE_REDIRECT_PORT",
                outbound_capture_port.as_str(),
            ),
        ],
        || {
            let err = EnvConfig::from_env().unwrap_err();
            assert!(err.contains("FERRUM_NODE_AGENT_HBONE_REDIRECT_PORT"));
            assert!(err.contains("outbound capture port"));
        },
    );
}

// --- DP CP failover URL tests ---

#[test]
fn test_dp_cp_grpc_urls_single_entry() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "dp"),
            (
                "FERRUM_ADMIN_JWT_SECRET",
                "dp-admin-secret-padding-at-least-32-bytes",
            ),
            ("FERRUM_DP_CP_GRPC_URLS", "http://cp1:50051"),
            (
                "FERRUM_CP_DP_GRPC_JWT_SECRET",
                "secret-padding-for-32-char-min!!",
            ),
            // Non-loopback http:// CP URL requires the explicit plaintext opt-in.
            ("FERRUM_CP_DP_GRPC_ALLOW_PLAINTEXT", "true"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            let urls = config.dp_cp_grpc_urls.clone();
            assert_eq!(urls, vec!["http://cp1:50051"]);
        },
    );
}

#[test]
fn test_dp_cp_grpc_urls_multi_urls_only() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "dp"),
            (
                "FERRUM_ADMIN_JWT_SECRET",
                "dp-admin-secret-padding-at-least-32-bytes",
            ),
            (
                "FERRUM_DP_CP_GRPC_URLS",
                "https://cp1:50051,https://cp2:50051,https://cp3:50051",
            ),
            (
                "FERRUM_CP_DP_GRPC_JWT_SECRET",
                "secret-padding-for-32-char-min!!",
            ),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            let urls = config.dp_cp_grpc_urls.clone();
            assert_eq!(
                urls,
                vec![
                    "https://cp1:50051",
                    "https://cp2:50051",
                    "https://cp3:50051",
                ]
            );
        },
    );
}

#[test]
fn test_dp_cp_grpc_urls_trims_whitespace() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "dp"),
            (
                "FERRUM_ADMIN_JWT_SECRET",
                "dp-admin-secret-padding-at-least-32-bytes",
            ),
            (
                "FERRUM_DP_CP_GRPC_URLS",
                " https://cp1:50051 , https://cp2:50051 ",
            ),
            (
                "FERRUM_CP_DP_GRPC_JWT_SECRET",
                "secret-padding-for-32-char-min!!",
            ),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(
                config.dp_cp_grpc_urls,
                vec!["https://cp1:50051", "https://cp2:50051"]
            );
        },
    );
}

#[test]
fn test_dp_cp_grpc_urls_filters_empty() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "dp"),
            (
                "FERRUM_ADMIN_JWT_SECRET",
                "dp-admin-secret-padding-at-least-32-bytes",
            ),
            (
                "FERRUM_DP_CP_GRPC_URLS",
                "https://cp1:50051,,https://cp2:50051,",
            ),
            (
                "FERRUM_CP_DP_GRPC_JWT_SECRET",
                "secret-padding-for-32-char-min!!",
            ),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(
                config.dp_cp_grpc_urls,
                vec!["https://cp1:50051", "https://cp2:50051"]
            );
        },
    );
}

#[test]
fn test_dp_mode_validation_accepts_urls() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "dp"),
            (
                "FERRUM_ADMIN_JWT_SECRET",
                "dp-admin-secret-padding-at-least-32-bytes",
            ),
            ("FERRUM_DP_CP_GRPC_URLS", "https://cp1:50051"),
            (
                "FERRUM_CP_DP_GRPC_JWT_SECRET",
                "secret-padding-for-32-char-min!!",
            ),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.dp_cp_grpc_urls, vec!["https://cp1:50051"]);
        },
    );
}

#[test]
fn test_dp_mode_validation_rejects_no_url() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "dp"),
            (
                "FERRUM_ADMIN_JWT_SECRET",
                "dp-admin-secret-padding-at-least-32-bytes",
            ),
            (
                "FERRUM_CP_DP_GRPC_JWT_SECRET",
                "secret-padding-for-32-char-min!!",
            ),
        ],
        || {
            let result = EnvConfig::from_env();
            assert!(result.is_err());
            let err = result.unwrap_err();
            assert!(
                err.contains("FERRUM_DP_CP_GRPC_URLS"),
                "Error should mention required env var: {}",
                err
            );
        },
    );
}

#[test]
fn test_dp_cp_failover_primary_retry_secs_default() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "dp"),
            (
                "FERRUM_ADMIN_JWT_SECRET",
                "dp-admin-secret-padding-at-least-32-bytes",
            ),
            ("FERRUM_DP_CP_GRPC_URLS", "http://cp:50051"),
            (
                "FERRUM_CP_DP_GRPC_JWT_SECRET",
                "secret-padding-for-32-char-min!!",
            ),
            // Non-loopback http:// CP URL requires the explicit plaintext opt-in.
            ("FERRUM_CP_DP_GRPC_ALLOW_PLAINTEXT", "true"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.dp_cp_failover_primary_retry_secs, 300);
        },
    );
}

#[test]
fn test_dp_cp_failover_primary_retry_secs_custom() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "dp"),
            (
                "FERRUM_ADMIN_JWT_SECRET",
                "dp-admin-secret-padding-at-least-32-bytes",
            ),
            ("FERRUM_DP_CP_GRPC_URLS", "http://cp:50051"),
            (
                "FERRUM_CP_DP_GRPC_JWT_SECRET",
                "secret-padding-for-32-char-min!!",
            ),
            ("FERRUM_DP_CP_FAILOVER_PRIMARY_RETRY_SECS", "60"),
            // Non-loopback http:// CP URL requires the explicit plaintext opt-in.
            ("FERRUM_CP_DP_GRPC_ALLOW_PLAINTEXT", "true"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.dp_cp_failover_primary_retry_secs, 60);
        },
    );
}

// ============================================================================
// TLS 1.3 0-RTT early data methods
// ============================================================================

#[test]
fn test_tls_early_data_methods_default_empty() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/tmp/r.yaml"),
        ],
        || {
            remove_var("FERRUM_TLS_EARLY_DATA_METHODS");
            let config = EnvConfig::from_env().unwrap();
            assert!(config.tls_early_data_methods.is_empty());
        },
    );
}

#[test]
fn test_tls_early_data_methods_single() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/tmp/r.yaml"),
            ("FERRUM_TLS_EARLY_DATA_METHODS", "GET"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.tls_early_data_methods.len(), 1);
            assert!(config.tls_early_data_methods.contains("GET"));
        },
    );
}

#[test]
fn test_tls_early_data_methods_multiple_comma_separated() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/tmp/r.yaml"),
            ("FERRUM_TLS_EARLY_DATA_METHODS", "GET, HEAD, OPTIONS"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.tls_early_data_methods.len(), 3);
            assert!(config.tls_early_data_methods.contains("GET"));
            assert!(config.tls_early_data_methods.contains("HEAD"));
            assert!(config.tls_early_data_methods.contains("OPTIONS"));
        },
    );
}

#[test]
fn test_tls_early_data_methods_uppercased() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/tmp/r.yaml"),
            ("FERRUM_TLS_EARLY_DATA_METHODS", "get,head"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.tls_early_data_methods.len(), 2);
            assert!(config.tls_early_data_methods.contains("GET"));
            assert!(config.tls_early_data_methods.contains("HEAD"));
        },
    );
}

#[test]
fn test_tls_early_data_methods_empty_entries_filtered() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/tmp/r.yaml"),
            ("FERRUM_TLS_EARLY_DATA_METHODS", "GET,,HEAD,"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.tls_early_data_methods.len(), 2);
            assert!(config.tls_early_data_methods.contains("GET"));
            assert!(config.tls_early_data_methods.contains("HEAD"));
        },
    );
}

#[test]
fn test_db_full_load_page_size_default() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
        ],
        || {
            remove_var("FERRUM_DB_FULL_LOAD_PAGE_SIZE");
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.db_full_load_page_size, 10_000);
        },
    );
}

#[test]
fn test_db_full_load_page_size_custom() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_DB_FULL_LOAD_PAGE_SIZE", "20000"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.db_full_load_page_size, 20_000);
        },
    );
}

#[test]
fn test_db_full_load_page_size_clamped_to_minimum() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_DB_FULL_LOAD_PAGE_SIZE", "10"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(
                config.db_full_load_page_size, 100,
                "values below 100 should be clamped to the minimum"
            );
        },
    );
}

#[test]
fn test_db_full_load_page_size_clamped_to_maximum() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_DB_FULL_LOAD_PAGE_SIZE", "999999"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(
                config.db_full_load_page_size, 100_000,
                "values above 100000 should be clamped to the maximum"
            );
        },
    );
}

// ── FERRUM_K8S_WATCH_IDLE_RELIST_SECS ───────────────────────────────────────

#[test]
fn test_k8s_watch_idle_relist_secs_defaults_to_five_minutes() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
        ],
        || {
            remove_var("FERRUM_K8S_WATCH_IDLE_RELIST_SECS");
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(
                config.k8s_watch_idle_relist_secs, 300,
                "a quiet scope relists on every window, so the default has to \
                 be a modest full-list rate across all watched scopes"
            );
        },
    );
}

#[test]
fn test_k8s_watch_idle_relist_secs_zero_is_preserved_as_the_opt_out() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_K8S_WATCH_IDLE_RELIST_SECS", "0"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(
                config.k8s_watch_idle_relist_secs, 0,
                "0 is the documented opt-out and must survive the clamp"
            );
        },
    );
}

#[test]
fn test_k8s_watch_idle_relist_secs_above_max_is_clamped() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_K8S_WATCH_IDLE_RELIST_SECS", "18446744073709551615"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(
                config.k8s_watch_idle_relist_secs, 86_400,
                "an unbounded window would overflow the doubled readiness \
                 timeout and the Instant deadline at runtime"
            );
        },
    );
}

// ── FERRUM_POOL_SHARD_AMOUNT ────────────────────────────────────────────────

#[test]
fn test_pool_shard_amount_default_is_zero() {
    let config = EnvConfig::default();
    assert_eq!(
        config.pool_shard_amount, 0,
        "Default 0 means auto-derive from CPU topology"
    );
}

#[test]
fn selectorless_external_endpoints_opt_in_needs_the_node_watch() {
    // Without the Node watch a Node address, or the IP of a Pod outside the
    // Pod watch scope, cannot be told from an external host (issue #6108).
    let watching = EnvConfig {
        k8s_allow_selectorless_external_endpoints: true,
        k8s_controller_enabled: true,
        k8s_pod_discovery_enabled: true,
        k8s_node_locality_enabled: true,
        ..EnvConfig::default()
    };
    assert!(watching.k8s_selectorless_external_endpoints_active());
    assert_eq!(
        watching.k8s_selectorless_external_endpoints_inactive_reason(),
        None
    );

    let cases = [
        (
            EnvConfig {
                k8s_controller_enabled: false,
                ..watching.clone()
            },
            "FERRUM_K8S_CONTROLLER_ENABLED=false",
        ),
        (
            EnvConfig {
                k8s_pod_discovery_enabled: false,
                ..watching.clone()
            },
            "FERRUM_K8S_POD_DISCOVERY_ENABLED=false",
        ),
        (
            EnvConfig {
                k8s_node_locality_enabled: false,
                ..watching.clone()
            },
            "FERRUM_K8S_NODE_LOCALITY_ENABLED=false",
        ),
    ];
    for (config, reason) in cases {
        assert!(
            !config.k8s_selectorless_external_endpoints_active(),
            "{reason}"
        );
        assert_eq!(
            config.k8s_selectorless_external_endpoints_inactive_reason(),
            Some(reason)
        );
    }

    // Not requested: inactive, with nothing to warn about.
    let not_requested = EnvConfig {
        k8s_allow_selectorless_external_endpoints: false,
        ..watching
    };
    assert!(!not_requested.k8s_selectorless_external_endpoints_active());
    assert_eq!(
        not_requested.k8s_selectorless_external_endpoints_inactive_reason(),
        None
    );
}

#[test]
fn test_k8s_pod_discovery_default_disabled() {
    let config = EnvConfig::default();
    assert!(
        !config.k8s_pod_discovery_enabled,
        "Pod auto-discovery is opt-in for the first rollout"
    );
    assert!(
        !config.k8s_node_locality_enabled,
        "Node locality enrichment is a separate cluster-scoped opt-in"
    );
}

#[test]
fn test_mesh_peer_auth_live_reload_default_disabled() {
    let config = EnvConfig::default();
    assert!(
        !config.mesh_peer_auth_live_reload_enabled,
        "PeerAuthentication live reload is opt-in for the first rollout"
    );
    assert_eq!(
        config.mesh_svid_rotation_drain_seconds, 0,
        "Backend SVID rotation force-drain is disabled by default"
    );
}

#[test]
fn test_frontend_tls_live_reload_default_disabled() {
    let config = EnvConfig::default();
    assert!(
        !config.frontend_tls_live_reload_enabled,
        "Frontend TLS cert/key live reload is opt-in; defaults preserve the historic restart-required behavior"
    );
    assert_eq!(
        config.frontend_tls_watch_interval_seconds, 30,
        "Default frontend TLS watch interval should be 30 seconds when live reload is enabled"
    );
    assert_eq!(
        config.secret_refresh_interval_seconds, 300,
        "Default TLS provider source refresh interval should be 300 seconds"
    );
}

#[test]
fn test_frontend_tls_live_reload_parsed_from_env() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_FRONTEND_TLS_LIVE_RELOAD_ENABLED", "true"),
            ("FERRUM_FRONTEND_TLS_WATCH_INTERVAL_SECONDS", "5"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert!(config.frontend_tls_live_reload_enabled);
            assert_eq!(config.frontend_tls_watch_interval_seconds, 5);
        },
    );
}

#[test]
fn test_db_tls_live_reload_default_disabled() {
    let config = EnvConfig::default();
    assert!(
        !config.db_tls_live_reload_enabled,
        "Database TLS live reload is opt-in"
    );
    assert_eq!(
        config.db_tls_watch_interval_seconds, 30,
        "Default database TLS watch interval should be 30 seconds"
    );
}

#[test]
fn test_db_tls_live_reload_parsed_from_env() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_DB_TYPE", "postgres"),
            ("FERRUM_DB_TLS_LIVE_RELOAD_ENABLED", "true"),
            ("FERRUM_DB_TLS_WATCH_INTERVAL_SECONDS", "5"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert!(config.db_tls_live_reload_enabled);
            assert_eq!(config.db_tls_watch_interval_seconds, 5);
        },
    );
}

#[test]
fn test_db_tls_watch_interval_clamps_to_minimum() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_DB_TYPE", "postgres"),
            ("FERRUM_DB_TLS_WATCH_INTERVAL_SECONDS", "0"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(
                config.db_tls_watch_interval_seconds, 1,
                "FERRUM_DB_TLS_WATCH_INTERVAL_SECONDS=0 should clamp up to 1"
            );
        },
    );
}

#[test]
fn test_tls_ocsp_response_sources_parse_from_env() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            (
                "FERRUM_FRONTEND_TLS_OCSP_RESPONSE_SOURCE",
                "file:///source/frontend.ocsp.der",
            ),
            (
                "FERRUM_ADMIN_TLS_OCSP_RESPONSE_SOURCE",
                "k8s://edge/admin-ocsp#ocsp.der",
            ),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(
                config.frontend_tls_ocsp_response_source.as_deref(),
                Some("file:///source/frontend.ocsp.der")
            );
            assert_eq!(
                config.admin_tls_ocsp_response_source.as_deref(),
                Some("k8s://edge/admin-ocsp#ocsp.der")
            );
        },
    );
}

#[test]
fn test_tls_source_env_overrides_path_env() {
    const INLINE_CERT: &str =
        "-----BEGIN CERTIFICATE-----\nsource-cert\n-----END CERTIFICATE-----\n";
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_FRONTEND_TLS_CERT_PATH", "/path/frontend.crt"),
            ("FERRUM_FRONTEND_TLS_CERT_SOURCE", INLINE_CERT),
            ("FERRUM_FRONTEND_TLS_KEY_PATH", "/path/frontend.key"),
            (
                "FERRUM_FRONTEND_TLS_KEY_SOURCE",
                "file:///source/frontend.key",
            ),
            ("FERRUM_ADMIN_TLS_CERT_PATH", "/path/admin.crt"),
            ("FERRUM_ADMIN_TLS_CERT_SOURCE", "file:///source/admin.crt"),
            ("FERRUM_ADMIN_TLS_KEY_PATH", "/path/admin.key"),
            ("FERRUM_ADMIN_TLS_KEY_SOURCE", "file:///source/admin.key"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.frontend_tls_cert_path.as_deref(), Some(INLINE_CERT));
            assert_eq!(
                config.frontend_tls_key_path.as_deref(),
                Some("file:///source/frontend.key")
            );
            assert_eq!(
                config.admin_tls_cert_path.as_deref(),
                Some("file:///source/admin.crt")
            );
            assert_eq!(
                config.admin_tls_key_path.as_deref(),
                Some("file:///source/admin.key")
            );
        },
    );
}

#[test]
fn test_frontend_tls_watch_interval_clamps_to_minimum() {
    // The watcher must not busy-loop the filesystem; an operator who sets 0
    // gets clamped up to 1 second.
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_FRONTEND_TLS_LIVE_RELOAD_ENABLED", "true"),
            ("FERRUM_FRONTEND_TLS_WATCH_INTERVAL_SECONDS", "0"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(
                config.frontend_tls_watch_interval_seconds, 1,
                "FERRUM_FRONTEND_TLS_WATCH_INTERVAL_SECONDS=0 should clamp up to 1"
            );
        },
    );
}

#[test]
fn test_secret_refresh_interval_parsed_from_env() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_SECRET_REFRESH_INTERVAL_SECONDS", "60"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.secret_refresh_interval_seconds, 60);
        },
    );
}

#[test]
fn test_secret_refresh_interval_clamps_to_minimum() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_SECRET_REFRESH_INTERVAL_SECONDS", "0"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(
                config.secret_refresh_interval_seconds, 1,
                "FERRUM_SECRET_REFRESH_INTERVAL_SECONDS=0 should clamp up to 1"
            );
        },
    );
}

#[test]
fn test_mesh_peer_auth_live_reload_parsed_from_env() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_MESH_PEER_AUTH_LIVE_RELOAD_ENABLED", "true"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert!(config.mesh_peer_auth_live_reload_enabled);
        },
    );
}

#[test]
fn test_mesh_svid_rotation_drain_seconds_parsed_from_env() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_MESH_SVID_ROTATION_DRAIN_SECONDS", "15"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.mesh_svid_rotation_drain_seconds, 15);
        },
    );
}

#[test]
fn test_mesh_remote_discovery_credentials_parsed_from_env() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            (
                "FERRUM_MESH_REMOTE_DISCOVERY_CREDENTIALS",
                r#"{"credB":"secretB"}"#,
            ),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(
                config.mesh_remote_discovery_credentials.as_deref(),
                Some(r#"{"credB":"secretB"}"#)
            );
        },
    );
}

#[test]
fn test_mesh_remote_discovery_credentials_blank_is_none() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_MESH_REMOTE_DISCOVERY_CREDENTIALS", "   "),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert!(
                config.mesh_remote_discovery_credentials.is_none(),
                "blank credential map normalizes to None (shared-secret fallback)"
            );
        },
    );
}

#[test]
fn test_k8s_pod_discovery_parsed_from_env() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_K8S_POD_DISCOVERY_ENABLED", "true"),
            ("FERRUM_K8S_NODE_LOCALITY_ENABLED", "true"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert!(config.k8s_pod_discovery_enabled);
            assert!(config.k8s_node_locality_enabled);
        },
    );
}

#[test]
fn test_pool_shard_amount_parsed_from_env() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_POOL_SHARD_AMOUNT", "256"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(
                config.pool_shard_amount, 256,
                "operator-supplied override must be passed through verbatim; \
                 power-of-two rounding happens at the call site",
            );
        },
    );
}

#[test]
fn test_pool_shard_amount_zero_kept_as_auto_sentinel() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_POOL_SHARD_AMOUNT", "0"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(
                config.pool_shard_amount, 0,
                "FERRUM_POOL_SHARD_AMOUNT=0 must remain 0 (auto sentinel) — \
                 the helper resolves it later, not the parser",
            );
        },
    );
}

#[test]
fn pool_shard_env_admission_matches_runtime_normalization_boundaries() {
    use ferrum_edge::util::sharding::{MAX_SHARD_AMOUNT, pool_shard_amount};

    let mut values = vec![0usize, 1, 2, 3, usize::MAX];
    for exponent in 1..=30 {
        let power = 1usize << exponent;
        values.extend([power - 1, power, power + 1]);
    }
    for value in values {
        let text = value.to_string();
        with_env_vars(
            &[
                ("FERRUM_MODE", "file"),
                ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
                ("FERRUM_POOL_SHARD_AMOUNT", &text),
            ],
            || {
                let config = EnvConfig::from_env().unwrap();
                assert_eq!(config.pool_shard_amount, value);
                let normalized = pool_shard_amount(config.pool_shard_amount);
                assert!(normalized.is_power_of_two());
                assert!((2..=MAX_SHARD_AMOUNT).contains(&normalized));
            },
        );
    }
}

#[test]
fn test_k8s_istio_root_namespace_defaults_to_istio_system() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
        ],
        || {
            remove_var("FERRUM_K8S_ISTIO_ROOT_NAMESPACE");
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.k8s_istio_root_namespace, "istio-system");
        },
    );
}

#[test]
fn test_k8s_istio_root_namespace_parsed_from_env() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_K8S_ISTIO_ROOT_NAMESPACE", "istio-config"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.k8s_istio_root_namespace, "istio-config");
        },
    );
}

#[test]
fn test_k8s_istio_root_namespace_rejects_invalid_k8s_namespace() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_K8S_ISTIO_ROOT_NAMESPACE", "Istio_System"),
        ],
        || {
            let err = EnvConfig::from_env().unwrap_err();
            assert!(err.contains("FERRUM_K8S_ISTIO_ROOT_NAMESPACE"));
        },
    );
}

// ── FERRUM_CP_NAMESPACES / FERRUM_CP_REQUIRE_NAMESPACE_CLAIM (MESH-T2-A) ─

#[test]
fn test_cp_namespaces_defaults_to_empty_for_back_compat() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
        ],
        || {
            remove_var("FERRUM_CP_NAMESPACES");
            let config = EnvConfig::from_env().unwrap();
            assert!(
                config.cp_namespaces.is_empty(),
                "default cp_namespaces must be empty (back-compat single-namespace CP)"
            );
            assert!(
                !config.cp_require_namespace_claim,
                "default cp_require_namespace_claim must be false (back-compat)"
            );
        },
    );
}

#[test]
fn test_cp_namespaces_parses_star_for_cluster_wide() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_CP_NAMESPACES", "*"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.cp_namespaces, vec!["*".to_string()]);
        },
    );
}

#[test]
fn test_cp_namespaces_parses_csv() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_CP_NAMESPACES", "prod,staging,dev"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(
                config.cp_namespaces,
                vec!["prod".to_string(), "staging".to_string(), "dev".to_string()]
            );
        },
    );
}

#[test]
fn test_cp_namespaces_rejects_star_combined_with_explicit() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_CP_NAMESPACES", "*,prod"),
        ],
        || {
            let err = EnvConfig::from_env().unwrap_err();
            assert!(
                err.contains("FERRUM_CP_NAMESPACES") && err.contains("`*`"),
                "error should mention FERRUM_CP_NAMESPACES + `*` constraint, got: {err}"
            );
        },
    );
}

#[test]
fn test_cp_namespaces_rejects_invalid_namespace_entry() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_CP_NAMESPACES", "prod,Bad Namespace!"),
        ],
        || {
            let err = EnvConfig::from_env().unwrap_err();
            assert!(
                err.contains("FERRUM_CP_NAMESPACES"),
                "error should mention FERRUM_CP_NAMESPACES, got: {err}"
            );
        },
    );
}

#[test]
fn test_cp_require_namespace_claim_parses_true() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_CP_REQUIRE_NAMESPACE_CLAIM", "true"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert!(config.cp_require_namespace_claim);
        },
    );
}

// ── T2-B: K8s controller / pod discovery default-on inside a pod ──────────
//
// `EnvConfig::from_env()` invokes the helper that's unit-tested in
// `src/config/env_config.rs::tests`; this layer exercises the
// end-to-end full-config path so a future refactor of the helper can't
// silently drop the integration with the K8s switches.

#[test]
fn test_k8s_controller_default_on_inside_kubernetes_pod() {
    // Pod-like environment: KUBERNETES_SERVICE_HOST set, FERRUM_K8S_* unset.
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("KUBERNETES_SERVICE_HOST", "10.96.0.1"),
        ],
        || {
            // Make sure neither switch is set, then load.
            remove_var("FERRUM_K8S_CONTROLLER_ENABLED");
            remove_var("FERRUM_K8S_POD_DISCOVERY_ENABLED");
            let config = EnvConfig::from_env().unwrap();
            assert!(
                config.k8s_controller_enabled,
                "in-cluster default should flip k8s_controller_enabled to true"
            );
            assert!(
                config.k8s_pod_discovery_enabled,
                "in-cluster default should flip k8s_pod_discovery_enabled to true"
            );
        },
    );
}

#[test]
fn test_k8s_controller_default_off_outside_pod() {
    // CLI / docker-style environment: KUBERNETES_SERVICE_HOST absent.
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
        ],
        || {
            remove_var("KUBERNETES_SERVICE_HOST");
            remove_var("FERRUM_K8S_CONTROLLER_ENABLED");
            remove_var("FERRUM_K8S_POD_DISCOVERY_ENABLED");
            let config = EnvConfig::from_env().unwrap();
            assert!(
                !config.k8s_controller_enabled,
                "outside-cluster default must remain false (back-compat)"
            );
            assert!(!config.k8s_pod_discovery_enabled);
        },
    );
}

#[test]
fn test_k8s_controller_explicit_false_overrides_in_cluster_default() {
    // Pod-like environment + operator explicitly opting OUT.
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("KUBERNETES_SERVICE_HOST", "10.96.0.1"),
            ("FERRUM_K8S_CONTROLLER_ENABLED", "false"),
            ("FERRUM_K8S_POD_DISCOVERY_ENABLED", "false"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert!(
                !config.k8s_controller_enabled,
                "explicit =false must win over the in-cluster default"
            );
            assert!(!config.k8s_pod_discovery_enabled);
        },
    );
}

// ── FERRUM_TRUSTED_PROXIES strict validation (GHSA-pvj7-hhqj-rpv5) ──────────

/// Parse `FERRUM_TRUSTED_PROXIES` through the full env pipeline so the assertion
/// covers `EnvConfig::validate()`, which is what `ferrum-edge validate` and every
/// serving mode run before a listener binds.
fn trusted_proxies_from_env(raw: &str) -> Result<EnvConfig, String> {
    let mut result = None;
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
            ("FERRUM_TRUSTED_PROXIES", raw),
        ],
        || result = Some(EnvConfig::from_env()),
    );
    result.expect("closure ran")
}

#[test]
fn test_trusted_proxies_accepts_valid_mixed_list() {
    let raw = "10.0.0.0/8, 172.16.0.0/12, ::1, ::ffff:192.0.2.0/120";
    let config = trusted_proxies_from_env(raw).expect("a fully valid list must be accepted");
    assert_eq!(config.trusted_proxies, raw);
}

#[test]
fn test_trusted_proxies_empty_stays_valid_secure_default() {
    let config = trusted_proxies_from_env("").expect("empty is the secure default");
    assert!(config.trusted_proxies.is_empty());
}

/// A mistyped prefix in an otherwise valid list must fail configuration rather
/// than silently retain the valid entries — the dropped hop is exactly the one
/// whose forwarded client identity would stop being believed.
#[test]
fn test_trusted_proxies_rejects_invalid_prefix_in_mixed_list() {
    let err = trusted_proxies_from_env("10.0.0.0/8,192.168.0.0/33")
        .expect_err("a malformed prefix must fail configuration");
    assert!(err.contains("FERRUM_TRUSTED_PROXIES"), "got: {err}");
    assert!(err.contains("192.168.0.0/33"), "got: {err}");
}

#[test]
fn test_trusted_proxies_rejects_junk_and_empty_segments() {
    for raw in [
        "not-an-ip",
        "10.0.0.0/8,junk",
        "10.0.0.0/8,",
        ",10.0.0.0/8",
        "10.0.0.0/8,,172.16.0.0/12",
        ",",
    ] {
        assert!(
            trusted_proxies_from_env(raw).is_err(),
            "FERRUM_TRUSTED_PROXIES={raw:?} must fail configuration"
        );
    }
}

// ── Inbound PROXY protocol on the HTTP/HTTPS listeners (issue #5768) ─────────

use ferrum_edge::config::env_config::FrontendProxyProtocolMode as PpMode;

const PP_HTTP: &str = "FERRUM_FRONTEND_PROXY_PROTOCOL_HTTP";
const PP_HTTPS: &str = "FERRUM_FRONTEND_PROXY_PROTOCOL_HTTPS";
const PP_TRUSTED: &str = "FERRUM_FRONTEND_PROXY_PROTOCOL_TRUSTED_CIDRS";

/// Parse through the full env pipeline (file mode unless `extra` overrides
/// it), so every assertion covers `EnvConfig::validate()`.
fn frontend_proxy_protocol_env(extra: &[(&str, &str)]) -> Result<EnvConfig, String> {
    let mut vars = vec![
        ("FERRUM_MODE", "file"),
        ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
    ];
    vars.extend_from_slice(extra);
    let mut result = None;
    with_env_vars(&vars, || result = Some(EnvConfig::from_env()));
    result.expect("closure ran")
}

#[test]
fn frontend_proxy_protocol_defaults_off() {
    let config = frontend_proxy_protocol_env(&[]).expect("defaults are valid");
    assert_eq!(config.frontend_proxy_protocol_http, PpMode::Off);
    assert_eq!(config.frontend_proxy_protocol_https, PpMode::Off);
    assert!(config.frontend_proxy_protocol_trusted_cidrs.is_empty());
}

#[test]
fn frontend_proxy_protocol_parses_every_mode() {
    for (raw, expected) in [
        ("off", PpMode::Off),
        ("v1", PpMode::V1),
        ("V2", PpMode::V2),
        (" auto ", PpMode::Auto),
    ] {
        let config = frontend_proxy_protocol_env(&[
            (PP_HTTP, raw),
            (PP_HTTPS, raw),
            (PP_TRUSTED, "10.0.0.0/16"),
        ])
        .unwrap_or_else(|e| panic!("{raw:?} must parse: {e}"));
        assert_eq!(config.frontend_proxy_protocol_http, expected, "{raw:?}");
        assert_eq!(config.frontend_proxy_protocol_https, expected, "{raw:?}");
    }
}

/// There is no optional or boolean spelling: an enabled listener always
/// requires the header, and a typo must not silently mean `off`.
#[test]
fn frontend_proxy_protocol_rejects_unknown_modes() {
    for raw in ["true", "on", "optional", "v3", "proxy"] {
        let err = frontend_proxy_protocol_env(&[(PP_HTTPS, raw), (PP_TRUSTED, "10.0.0.0/16")])
            .expect_err("an unknown mode must fail configuration");
        assert!(err.contains(PP_HTTPS), "{raw:?}: {err}");
    }
}

#[test]
fn frontend_proxy_protocol_requires_trusted_cidrs() {
    for key in [PP_HTTP, PP_HTTPS] {
        let err = frontend_proxy_protocol_env(&[(key, "auto")])
            .expect_err("an enabled listener without trusted sources must fail");
        assert!(err.contains(key), "{key}: {err}");
        assert!(err.contains(PP_TRUSTED), "{key}: {err}");
    }
}

/// A trusted PROXY header chooses the client address outright, so a list that
/// admits every source would let any direct client spoof its IP.
#[test]
fn frontend_proxy_protocol_rejects_catch_all_trusted_cidrs() {
    for raw in [
        "0.0.0.0/0",
        "::/0",
        "0.0.0.0/1,128.0.0.0/1",
        "10.0.0.0/8,::/0",
    ] {
        let err = frontend_proxy_protocol_env(&[(PP_HTTP, "v1"), (PP_TRUSTED, raw)])
            .expect_err("a catch-all trusted list must fail");
        assert!(err.contains(PP_TRUSTED), "{raw:?}: {err}");
    }
}

/// Like `FERRUM_TRUSTED_PROXIES`, the list is strict even while the listeners
/// are off, so a typo cannot lie dormant until someone enables the setting.
#[test]
fn frontend_proxy_protocol_trusted_cidrs_parse_strictly() {
    for raw in ["10.0.0.0/33", "10.0.0.0/8,", "junk"] {
        let err = frontend_proxy_protocol_env(&[(PP_TRUSTED, raw)])
            .expect_err("a malformed trusted list must fail configuration");
        assert!(err.contains(PP_TRUSTED), "{raw:?}: {err}");
    }
}

/// The load-balancer list and the forwarding-trust list are independent:
/// enabling PROXY protocol neither requires nor changes `FERRUM_TRUSTED_PROXIES`.
#[test]
fn frontend_proxy_protocol_is_independent_of_trusted_proxies() {
    let config = frontend_proxy_protocol_env(&[(PP_HTTPS, "v2"), (PP_TRUSTED, "10.0.0.0/16")])
        .expect("PROXY protocol with a load-balancer list is valid");
    assert_eq!(config.frontend_proxy_protocol_https, PpMode::V2);
    assert_eq!(config.frontend_proxy_protocol_trusted_cidrs, "10.0.0.0/16");
    assert!(config.trusted_proxies.is_empty());
}

/// Only database/file/dp run the global HTTP/HTTPS proxy listeners; enabling
/// the setting anywhere else is refused rather than silently ignored.
#[test]
fn frontend_proxy_protocol_is_refused_outside_proxy_serving_modes() {
    let mut result = None;
    with_env_vars(
        &[
            ("FERRUM_MODE", "cp"),
            (
                "FERRUM_ADMIN_JWT_SECRET",
                "secret-padding-for-32-characters!!",
            ),
            ("FERRUM_DB_TYPE", "sqlite"),
            ("FERRUM_DB_URL", "sqlite::memory:"),
            (
                "FERRUM_CP_DP_GRPC_JWT_SECRET",
                "grpc-secret-padding-32-char-min!",
            ),
            ("FERRUM_CP_DP_GRPC_ALLOW_PLAINTEXT", "true"),
            (PP_HTTP, "auto"),
            (PP_TRUSTED, "10.0.0.0/16"),
        ],
        || result = Some(EnvConfig::from_env()),
    );
    let err = result
        .expect("closure ran")
        .expect_err("cp mode has no global proxy listener to apply it to");
    assert!(err.contains(PP_HTTP), "{err}");
    assert!(err.contains("database, file, and dp"), "{err}");
}

// ---------------------------------------------------------------------------
// Sidecar-ingress Unix transport capacity (issue #3731).
// ---------------------------------------------------------------------------

/// The bound is enforced by DEFAULT, not opt-in: an unbounded local transport is
/// exactly what issue #3731 exists to prevent.
#[test]
fn unix_ingress_max_connections_defaults_to_a_real_bound() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/to/config.yaml"),
        ],
        || {
            remove_var("FERRUM_MESH_UNIX_INGRESS_MAX_CONNECTIONS");
            let config = EnvConfig::from_env().expect("defaults are valid");
            assert_eq!(
                config.mesh_unix_ingress_max_connections,
                ferrum_edge::proxy::unix_backend_pool::DEFAULT_UNIX_INGRESS_MAX_CONNECTIONS,
                "the Unix ingress connection bound must default to a real ceiling"
            );
            assert_ne!(
                ferrum_edge::proxy::unix_backend_pool::DEFAULT_UNIX_INGRESS_MAX_CONNECTIONS,
                0,
                "0 is the explicit operator opt-out and must never be the default"
            );
        },
    );
}

/// `0` is the documented "no bound" sentinel and must be accepted.
#[test]
fn unix_ingress_max_connections_accepts_the_disable_sentinel() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/to/config.yaml"),
            ("FERRUM_MESH_UNIX_INGRESS_MAX_CONNECTIONS", "0"),
        ],
        || {
            let config = EnvConfig::from_env().expect("0 disables the bound");
            assert_eq!(config.mesh_unix_ingress_max_connections, 0);
        },
    );
}

/// A value above the ceiling is rejected at the config boundary rather than
/// clamped, so an operator typo is visible instead of advertising a bound that
/// the file-descriptor limit would reach first.
#[test]
fn unix_ingress_max_connections_rejects_an_unreachable_ceiling() {
    let over = ferrum_edge::proxy::unix_backend_pool::MAX_UNIX_INGRESS_MAX_CONNECTIONS + 1;
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/to/config.yaml"),
            (
                "FERRUM_MESH_UNIX_INGRESS_MAX_CONNECTIONS",
                &over.to_string(),
            ),
        ],
        || {
            let result = EnvConfig::from_env();
            let err = result.expect_err("an unreachable bound must fail startup");
            assert!(
                err.contains("FERRUM_MESH_UNIX_INGRESS_MAX_CONNECTIONS"),
                "the error must name the setting, got {err}"
            );
        },
    );
}

/// Validation must stay PURE with respect to the process-wide
/// authenticated-stream maximum, and the accepted startup configuration must be
/// the one and only publisher — before any mode can bind a listener.
///
/// This is a source contract because the failure it prevents is invisible at
/// runtime in the common case: publishing from `validate` is only wrong when a
/// LATER check rejects the same candidate, or when the non-serving `validate`
/// subcommand runs against a live process.
#[test]
fn test_stream_lifetime_is_published_only_from_the_accepted_startup_config() {
    const ENV_CONFIG_SOURCE: &str = include_str!("../../../src/config/env_config.rs");
    const MAIN_SOURCE: &str = include_str!("../../../src/gateway_entry.rs");
    const STARTUP_SOURCE: &str = include_str!("../../../src/startup.rs");
    const PUBLISH_CALL: &str = "publish_authenticated_stream_max_lifetime_seconds(";

    let validate = ENV_CONFIG_SOURCE
        .split("fn validate(&mut self) -> Result<(), String> {")
        .nth(1)
        .expect("EnvConfig::validate");
    assert!(
        !validate.contains(PUBLISH_CALL),
        "EnvConfig::validate must not publish the process-wide authenticated-stream maximum: \
         a candidate that clears this field's range check can still be rejected by a later \
         check, and `ferrum-edge validate` must not mutate a live process"
    );

    // Exactly one publisher, and it is the accepted-startup seam.
    assert_eq!(
        ENV_CONFIG_SOURCE.matches(PUBLISH_CALL).count(),
        1,
        "the accepted-startup seam is the only caller in env_config.rs"
    );
    let publisher = ENV_CONFIG_SOURCE
        .split("pub(crate) fn publish_process_wide_stream_settings(&self) {")
        .nth(1)
        .expect("the accepted-startup publication seam");
    assert!(publisher.contains(PUBLISH_CALL));

    // The binary reaches the private EnvConfig publisher only through the
    // library startup adapter; validation remains unable to publish it.
    assert_eq!(
        STARTUP_SOURCE
            .matches("env_config.publish_process_wide_stream_settings();")
            .count(),
        1
    );
    let adapter = STARTUP_SOURCE
        .split("pub fn publish_gateway_stream_settings(env_config: &crate::config::EnvConfig) {")
        .nth(1)
        .and_then(|body| body.split('}').next())
        .expect("the library startup adapter");
    assert!(adapter.contains("env_config.publish_process_wide_stream_settings();"));

    // `main.rs` calls the adapter on the serving path, after
    // `EnvConfig::from_env()` succeeded and before mode dispatch.
    let accepted_at = MAIN_SOURCE
        .find("crate::startup::publish_gateway_stream_settings(&env_config);")
        .expect("main.rs must publish the accepted startup stream settings");
    let from_env_at = MAIN_SOURCE
        .find("let env_config = match EnvConfig::from_env() {")
        .expect("the accepted startup configuration");
    let dispatch_at = MAIN_SOURCE
        .find("let result = match env_config.mode {")
        .expect("mode dispatch");
    assert!(
        from_env_at < accepted_at && accepted_at < dispatch_at,
        "publication must sit between the accepted configuration and mode dispatch, so no \
         listener can start against an unpublished or rejected value"
    );
}

/// Issue #4266: the pre-drain window must be honored by `mode=cp`.
///
/// The `ferrum-mesh` chart renders `FERRUM_SHUTDOWN_PREDRAIN_SECONDS` for its
/// `controlPlane` workload and, on Kubernetes older than 1.29, tells operators
/// to replace the `SleepAction` `preStop` with it. That workload runs the
/// binary in `cp` mode, so a mode gate that forces the window to zero there
/// would silently budget grace-period seconds the runtime never spends and let
/// the CP close its accept loops before endpoint withdrawal completes.
#[test]
fn shutdown_predrain_is_honored_by_every_listener_serving_mode() {
    for mode in [
        OperatingMode::Database,
        OperatingMode::File,
        OperatingMode::ControlPlane,
        OperatingMode::DataPlane,
        OperatingMode::Mesh,
    ] {
        let config = EnvConfig {
            // `OperatingMode` is not `Copy`; clone so the loop variable stays
            // available for the assertion messages below.
            mode: mode.clone(),
            shutdown_predrain_seconds: 25,
            ..EnvConfig::default()
        };
        assert_eq!(
            config.effective_shutdown_predrain_seconds(),
            25,
            "{mode:?} serves listeners behind a readiness-driven endpoint set, so it must honor \
             the configured pre-drain window"
        );
    }
}

/// The non-serving modes keep the window at zero: burning grace-period budget
/// there buys no endpoint withdrawal, and the chart deliberately does not render
/// the drain contract for the injector, the node agent, or `migrate`.
#[test]
fn shutdown_predrain_stays_zero_for_non_serving_modes() {
    for mode in [
        OperatingMode::Injector,
        OperatingMode::NodeAgent,
        OperatingMode::Migrate,
    ] {
        let config = EnvConfig {
            // `OperatingMode` is not `Copy`; clone so the loop variable stays
            // available for the assertion messages below.
            mode: mode.clone(),
            shutdown_predrain_seconds: 25,
            ..EnvConfig::default()
        };
        assert_eq!(
            config.effective_shutdown_predrain_seconds(),
            0,
            "{mode:?} has no listener an orchestrator steers traffic at, so the pre-drain window \
             must stay closed"
        );
    }
}

/// A zero configuration keeps the pre-change behavior in every mode: the
/// shutdown broadcast fires immediately after the draining verdict.
#[test]
fn shutdown_predrain_default_is_zero_in_every_mode() {
    for mode in [
        OperatingMode::Database,
        OperatingMode::File,
        OperatingMode::ControlPlane,
        OperatingMode::DataPlane,
        OperatingMode::Mesh,
        OperatingMode::Injector,
        OperatingMode::NodeAgent,
        OperatingMode::Migrate,
    ] {
        let config = EnvConfig {
            // `OperatingMode` is not `Copy`; clone so the loop variable stays
            // available for the assertion messages below.
            mode: mode.clone(),
            ..EnvConfig::default()
        };
        assert_eq!(
            config.effective_shutdown_predrain_seconds(),
            0,
            "{mode:?} must keep the pre-change behavior when the window is unset"
        );
    }
}

/// `main.rs` must resolve the window through the mode gate above rather than
/// re-deriving it, so the chart contract and the runtime cannot drift apart
/// again. The drain sequencer must also publish the draining verdict BEFORE it
/// sleeps: the whole point of the window is that readiness already reports
/// `ready:false` while the accept loops stay open. The window itself races the
/// shutdown-escalation token so a second signal ends it early.
#[test]
fn main_resolves_predrain_through_the_shared_mode_gate() {
    const MAIN_SOURCE: &str = include_str!("../../../src/gateway_entry.rs");

    assert!(
        MAIN_SOURCE.contains("env_config.effective_shutdown_predrain_seconds()"),
        "main.rs must resolve the pre-drain window through \
         EnvConfig::effective_shutdown_predrain_seconds"
    );
    assert!(
        !MAIN_SOURCE.contains("let predrain_seconds = match env_config.mode {"),
        "the mode gate must live in the library (and be covered by these tests), not inline in \
         the binary target"
    );

    let announce_at = MAIN_SOURCE
        .find("overload::announce_shutdown_drain();")
        .expect("the signal handler must publish the draining verdict");
    // The sequencer delegates the window to the shutdown broadcaster so the
    // drain deadline is stamped at the true broadcast moment, never before
    // the pre-drain elapses (issue #6714).
    let predrain_at = MAIN_SOURCE
        .find(".shutdown_after_predrain(shutdown_predrain, overload::shutdown_escalation_token())")
        .expect("the signal handler must hold the accept loops open for the window");
    assert!(
        announce_at < predrain_at,
        "readiness must flip to not-ready before the pre-drain window starts"
    );
    // The wait itself lives in the broadcaster: a `select!` arm rather than
    // a bare `.await`, so a repeated shutdown signal can cut the window
    // short (issue #4829), and the broadcast happens only afterwards.
    const OVERLOAD_SOURCE: &str = include_str!("../../../src/overload.rs");
    let sleep_at = OVERLOAD_SOURCE
        .find("tokio::time::sleep(predrain)")
        .expect("the broadcaster must wait out the pre-drain window");
    let escalation_at = OVERLOAD_SOURCE
        .find("escalation.cancelled()")
        .expect("a repeated shutdown signal must be able to cut the pre-drain window short");
    let broadcast_at = OVERLOAD_SOURCE[sleep_at..]
        .find("self.shutdown();")
        .expect("the broadcaster must close the accept loops afterwards")
        + sleep_at;
    assert!(
        sleep_at < escalation_at && escalation_at < broadcast_at,
        "the pre-drain wait must race the escalation token inside the window, not outlive it"
    );
}

// ── Graceful-shutdown drain bounds (issue #4829) ──────────────────────

#[test]
fn test_env_config_shutdown_drain_seconds_accepts_zero_default_and_maximum() {
    for (value, expected) in [("0", 0u64), ("30", 30), ("86400", 86_400)] {
        with_env_vars(
            &[
                ("FERRUM_MODE", "file"),
                ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
                ("FERRUM_SHUTDOWN_DRAIN_SECONDS", value),
            ],
            || {
                assert_eq!(
                    EnvConfig::from_env().unwrap().shutdown_drain_seconds,
                    expected
                );
            },
        );
    }
}

#[test]
fn test_env_config_shutdown_drain_seconds_rejects_values_above_the_maximum() {
    for value in ["86401", "31536000"] {
        with_env_vars(
            &[
                ("FERRUM_MODE", "file"),
                ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
                ("FERRUM_SHUTDOWN_DRAIN_SECONDS", value),
            ],
            || {
                let error = EnvConfig::from_env().unwrap_err();
                assert!(
                    error.contains("FERRUM_SHUTDOWN_DRAIN_SECONDS"),
                    "unexpected error for {value}: {error}"
                );
                assert!(
                    error.contains("86400"),
                    "error should name the documented maximum: {error}"
                );
            },
        );
    }
}

#[test]
fn test_env_config_shutdown_predrain_seconds_accepts_zero_and_maximum() {
    for (value, expected) in [("0", 0u64), ("3600", 3_600)] {
        with_env_vars(
            &[
                ("FERRUM_MODE", "file"),
                ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
                ("FERRUM_SHUTDOWN_PREDRAIN_SECONDS", value),
            ],
            || {
                assert_eq!(
                    EnvConfig::from_env().unwrap().shutdown_predrain_seconds,
                    expected
                );
            },
        );
    }
}

#[test]
fn test_env_config_shutdown_predrain_seconds_rejects_values_above_the_maximum() {
    for value in ["3601", "86400"] {
        with_env_vars(
            &[
                ("FERRUM_MODE", "file"),
                ("FERRUM_FILE_CONFIG_PATH", "/path/config.yaml"),
                ("FERRUM_SHUTDOWN_PREDRAIN_SECONDS", value),
            ],
            || {
                let error = EnvConfig::from_env().unwrap_err();
                assert!(
                    error.contains("FERRUM_SHUTDOWN_PREDRAIN_SECONDS"),
                    "unexpected error for {value}: {error}"
                );
                assert!(
                    error.contains("3600"),
                    "error should name the documented maximum: {error}"
                );
            },
        );
    }
}

/// Issue #5706: a process that has not opted into the gateway binary's
/// working-directory default — every Rust test harness, which Cargo runs from
/// the repository root — must not resolve the managed-TLS store (and the TLS
/// event log beside it) into the checkout. An explicit path still wins.
#[test]
fn test_unconfigured_tls_managed_store_path_is_private_to_the_process() {
    use ferrum_edge::config::env_config::{
        DEFAULT_TLS_MANAGED_STORE_PATH, tls_managed_store_path_from_env,
    };

    for configured in [None, Some("")] {
        let vars: Vec<(&str, &str)> = configured
            .map(|value| ("FERRUM_TLS_MANAGED_STORE_PATH", value))
            .into_iter()
            .collect();
        with_env_vars(&vars, || {
            let resolved = tls_managed_store_path_from_env();
            assert_ne!(resolved, DEFAULT_TLS_MANAGED_STORE_PATH);
            assert_eq!(
                resolved,
                tls_managed_store_path_from_env(),
                "the private default must be stable for the life of the process"
            );
            let resolved = std::path::Path::new(&resolved);
            assert!(resolved.is_absolute(), "{}", resolved.display());
            assert!(
                !resolved.starts_with(env!("CARGO_MANIFEST_DIR")),
                "the private default must stay outside the checkout: {}",
                resolved.display()
            );
        });
    }

    const EXPLICIT: &str = "/srv/ferrum/managed-tls";
    let explicit = [("FERRUM_TLS_MANAGED_STORE_PATH", EXPLICIT)];
    with_env_vars(&explicit, || {
        assert_eq!(tls_managed_store_path_from_env(), EXPLICIT);
    });
}

/// Issue #7218: `FERRUM_TLS_CURVES` was a compatibility alias of
/// `FERRUM_TLS_KEY_EXCHANGE_GROUPS`; build-out policy keeps no aliases, so only
/// the canonical name selects the key-exchange groups.
#[test]
fn tls_key_exchange_groups_read_only_the_canonical_env_name() {
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/to/config.yaml"),
            ("FERRUM_TLS_CURVES", "secp384r1"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.tls_curves, None);
        },
    );
    with_env_vars(
        &[
            ("FERRUM_MODE", "file"),
            ("FERRUM_FILE_CONFIG_PATH", "/path/to/config.yaml"),
            ("FERRUM_TLS_KEY_EXCHANGE_GROUPS", "X25519,secp384r1"),
        ],
        || {
            let config = EnvConfig::from_env().unwrap();
            assert_eq!(config.tls_curves.as_deref(), Some("X25519,secp384r1"));
        },
    );
}

/// Issue #7710: the settings loader itself (startup and `ferrum-edge
/// validate`) refuses a malformed TLS store limit or lease identity without
/// echoing the value. The bad values come from `ferrum.conf`, never the
/// process environment, so concurrent store tests cannot observe them.
#[test]
fn settings_loader_refuses_malformed_tls_store_settings() {
    use ferrum_edge::config::conf_file::ConfFile;

    let base = [
        ("FERRUM_MODE", "file"),
        ("FERRUM_FILE_CONFIG_PATH", "/path/to/config.yaml"),
    ];
    for (key, value) in [
        ("FERRUM_TLS_STORE_MAX_DOCUMENT_BYTES", "0"),
        ("FERRUM_TLS_MANAGED_MAX_RECORDS", "0"),
        ("FERRUM_TLS_ACME_MAX_CERTIFICATES", "0"),
        ("FERRUM_TLS_ACME_MAX_ACCOUNTS", "nine"),
        ("FERRUM_TLS_ACME_TERMINAL_ORDER_HISTORY", "nine"),
        ("FERRUM_TLS_STORE_INSTANCE_ID", "bad id!"),
    ] {
        // `with_env_vars` clears every ambient FERRUM_* variable first.
        with_env_vars(&base, || {
            let conf = ConfFile::parse(&format!("{key}={value}\n")).unwrap();
            let error = EnvConfig::from_env_with_conf(&conf)
                .expect_err("a malformed TLS store setting must fail the settings load");
            assert!(error.contains(key), "{key}={value:?}: {error}");
            if value.len() > 1 {
                assert!(!error.contains(value), "{key}: value echoed: {error}");
            }
        });
    }

    with_env_vars(&base, || {
        let conf = ConfFile::parse(
            "FERRUM_TLS_ACME_MAX_CERTIFICATES=10\n\
             FERRUM_TLS_ACME_TERMINAL_ORDER_HISTORY=0\n\
             FERRUM_TLS_STORE_INSTANCE_ID=pod-a_1.example:0\n",
        )
        .unwrap();
        EnvConfig::from_env_with_conf(&conf).expect("valid TLS store settings load");
    });
}

/// Issue #7720: the allowed values are fixed text and must survive the startup
/// sanitizer; only the offending value stays quoted.
#[test]
fn stale_action_error_keeps_the_allowed_values_readable() {
    let error = StaleAction::parse("bogus-7720").expect_err("unknown stale action");
    let rendered = ferrum_edge::util::deserialization::sanitize_custom_message(&error.to_string());
    assert!(
        rendered.contains("must be `fail_closed` or `readiness_only`"),
        "{rendered}"
    );
    assert!(!rendered.contains("bogus-7720"), "{rendered}");

    // The value is Debug-quoted, so an apostrophe inside it cannot close the
    // withheld span early and expose the rest of the value.
    let error = StaleAction::parse("can't_7720_apply").expect_err("unknown stale action");
    let rendered = ferrum_edge::util::deserialization::sanitize_custom_message(&error);
    assert!(!rendered.contains("7720"), "{rendered}");
    assert!(!rendered.contains("apply"), "{rendered}");
}
