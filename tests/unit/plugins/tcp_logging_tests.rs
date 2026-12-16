//! Tests for tcp_logging plugin

use ferrum_edge::plugins::{
    ALL_PROTOCOLS, Plugin, PluginFailurePolicy, PluginHttpClient, plugin_failure_policy,
    tcp_logging::TcpLogging,
};
use serde_json::json;

use super::plugin_utils::{
    assert_ws_session_end_record, create_test_stream_transaction_summary,
    create_test_transaction_summary, create_test_ws_disconnect_context,
};

fn default_client() -> PluginHttpClient {
    PluginHttpClient::default()
}

#[test]
fn test_tcp_logging_keeps_last_known_good_on_invalid_candidates() {
    assert_eq!(
        plugin_failure_policy("tcp_logging"),
        Some(PluginFailurePolicy::KeepLastKnownGood)
    );
}

/// `tls: true` now builds a rustls `ClientConfig` in `TcpLogging::new` (finding
/// #74), which requires an installed crypto provider — normally done in
/// `main.rs` at startup.
fn ensure_crypto_provider() {
    let _ = rustls::crypto::CryptoProvider::install_default(crate::ring_provider::provider());
}

/// Build a `PluginHttpClient` that advertises `ca_path` as its TLS CA bundle.
/// `PluginHttpClient::new` only `warn!`s (does not error) on a bad bundle, so
/// the path flows through to `TcpLogging::new`.
fn client_with_ca(ca_path: &str) -> PluginHttpClient {
    use ferrum_edge::config::BackendEgressPolicy;
    use ferrum_edge::config::PoolConfig;
    use ferrum_edge::config::types::DEFAULT_NAMESPACE;
    use ferrum_edge::dns::{DnsCache, DnsConfig};

    PluginHttpClient::new(
        &PoolConfig::default(),
        DnsCache::new(DnsConfig::default()),
        1000,
        0,
        100,
        false,
        Some(ca_path),
        std::sync::Arc::new(Vec::new()),
        DEFAULT_NAMESPACE,
        BackendEgressPolicy::unrestricted(),
        std::sync::Arc::new(Vec::new()),
        0,
    )
}

/// Finding #74: the CA bundle is now parsed once in `TcpLogging::new` (off the
/// async flush task) instead of synchronously on every TLS reconnect. A bad CA
/// bundle therefore fails at construction/admission time rather than silently
/// inside the background batching task on first connect.
#[tokio::test]
async fn test_tcp_logging_tls_rejects_invalid_ca_bundle_at_construction() {
    ensure_crypto_provider();
    let dir = tempfile::tempdir().expect("tempdir");
    let ca_path = dir.path().join("not-a-cert.pem");
    std::fs::write(
        &ca_path,
        b"-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n",
    )
    .expect("write malformed CA");

    let error = TcpLogging::new(
        &json!({
            "host": "logstash.example.com",
            "port": 5141,
            "tls": true,
        }),
        client_with_ca(ca_path.to_str().expect("utf8 path")),
    )
    .err()
    .expect("an all-malformed CA bundle must be rejected at construction");
    assert!(
        error.contains("TCP logging: `FERRUM_TLS_CA_BUNDLE_PATH`"),
        "{error}"
    );
    assert!(error.contains("certificate record #1"), "{error}");
    assert!(
        error.contains("malformed PEM certificate record"),
        "{error}"
    );
}

#[tokio::test]
async fn test_tcp_logging_tls_rejects_mixed_ca_bundle_at_construction() {
    ensure_crypto_provider();
    let dir = tempfile::tempdir().expect("tempdir");
    let ca_path = dir.path().join("'CaPath5594`.pem");
    let valid = std::fs::read_to_string("tests/certs/server.crt").expect("read valid cert");
    for (record, reason) in [
        ("!PemPayload5594", "malformed PEM certificate record"),
        ("AQIDBA==", "certificate failed trust-anchor admission"),
    ] {
        std::fs::write(
            &ca_path,
            format!("{valid}-----BEGIN CERTIFICATE-----\n{record}\n-----END CERTIFICATE-----\n"),
        )
        .expect("write mixed CA");

        let error = TcpLogging::new(
            &json!({
                "host": "logstash.example.com",
                "port": 5141,
                "tls": true,
            }),
            client_with_ca(ca_path.to_str().expect("utf8 path")),
        )
        .err()
        .expect("a rejected later CA record must reject plugin construction");
        let visible = [
            "TCP logging: `FERRUM_TLS_CA_BUNDLE_PATH`",
            "certificate record #2",
            reason,
        ];
        for fragment in visible {
            assert!(error.contains(fragment), "{error}");
        }
        assert!(!error.contains(record), "{error}");
        let rendered = ferrum_edge::startup::render_startup_error(anyhow::Error::msg(error), &[]);
        for fragment in visible {
            assert!(rendered.contains(fragment), "{rendered}");
        }
        for hidden in [
            "CaPath5594",
            record,
            ca_path.to_str().unwrap(),
            valid.as_str(),
        ] {
            assert!(!rendered.contains(hidden), "{rendered}");
        }
    }
}

#[tokio::test]
async fn test_tcp_logging_tls_rejects_empty_custom_ca_store() {
    ensure_crypto_provider();
    let dir = tempfile::tempdir().expect("tempdir");
    let ca_path = dir.path().join("empty-ca.pem");
    std::fs::write(&ca_path, b"").expect("write empty CA");

    let error = TcpLogging::new(
        &json!({
            "host": "logstash.example.com",
            "port": 5141,
            "tls": true,
        }),
        client_with_ca(ca_path.to_str().expect("utf8 path")),
    )
    .err()
    .expect("an empty custom CA store must reject plugin construction");
    assert!(
        error.contains("TCP logging: `FERRUM_TLS_CA_BUNDLE_PATH`"),
        "{error}"
    );
    assert!(
        error.contains("no valid PEM certificates (no CERTIFICATE records)"),
        "{error}"
    );
}

/// Counterpart to the above: TLS with no custom CA (system/webpki roots) still
/// constructs successfully — the connector is prebuilt without touching the
/// filesystem.
#[tokio::test]
async fn test_tcp_logging_tls_without_ca_bundle_constructs() {
    ensure_crypto_provider();
    let plugin = TcpLogging::new(
        &json!({
            "host": "logstash.example.com",
            "port": 5141,
            "tls": true,
        }),
        default_client(),
    );
    assert!(plugin.is_ok(), "TLS with default roots should construct");
}

#[tokio::test]
async fn test_tcp_logging_plugin_creation() {
    let plugin = TcpLogging::new(
        &json!({
            "host": "localhost",
            "port": 5140
        }),
        default_client(),
    )
    .unwrap();
    assert_eq!(plugin.name(), "tcp_logging");
    assert_eq!(plugin.priority(), 9125);
    assert_eq!(plugin.supported_protocols(), ALL_PROTOCOLS);
}

#[tokio::test]
async fn test_tcp_logging_plugin_creation_with_tls() {
    ensure_crypto_provider();
    let plugin = TcpLogging::new(
        &json!({
            "host": "logstash.example.com",
            "port": 5141,
            "tls": true,
            "tls_server_name": "logstash.example.com"
        }),
        default_client(),
    )
    .unwrap();
    assert_eq!(plugin.name(), "tcp_logging");
}

#[tokio::test]
async fn test_tcp_logging_plugin_creation_missing_host() {
    let result = TcpLogging::new(&json!({"port": 5140}), default_client());
    match result {
        Err(e) => assert!(e.contains("host"), "Expected error about host, got: {}", e),
        Ok(_) => panic!("Expected Err when creating tcp_logging without host"),
    }
}

#[tokio::test]
async fn test_tcp_logging_plugin_creation_missing_port() {
    let result = TcpLogging::new(&json!({"host": "localhost"}), default_client());
    match result {
        Err(e) => assert!(e.contains("port"), "Expected error about port, got: {}", e),
        Ok(_) => panic!("Expected Err when creating tcp_logging without port"),
    }
}

#[tokio::test]
async fn test_tcp_logging_plugin_creation_invalid_port_zero() {
    let result = TcpLogging::new(&json!({"host": "localhost", "port": 0}), default_client());
    match result {
        Err(e) => assert!(e.contains("port"), "Expected error about port, got: {}", e),
        Ok(_) => panic!("Expected Err when creating tcp_logging with port 0"),
    }
}

#[tokio::test]
async fn test_tcp_logging_plugin_creation_invalid_port_too_large() {
    let result = TcpLogging::new(
        &json!({"host": "localhost", "port": 70000}),
        default_client(),
    );
    match result {
        Err(e) => assert!(e.contains("port"), "Expected error about port, got: {}", e),
        Ok(_) => panic!("Expected Err when creating tcp_logging with port > 65535"),
    }
}

#[tokio::test]
async fn test_tcp_logging_plugin_creation_empty_host() {
    let result = TcpLogging::new(&json!({"host": "", "port": 5140}), default_client());
    assert!(result.is_err());
}

#[tokio::test]
async fn test_tcp_logging_rejects_host_with_url_or_port_material() {
    for host in [
        "tcp://logs.example.com",
        "user@logs.example.com",
        "logs.example.com/path",
        "logs.example.com?token=secret",
        "logs.example.com#fragment",
        "logs.example.com:5140",
        "bad host",
    ] {
        let result = TcpLogging::new(&json!({"host": host, "port": 5140}), default_client());
        assert!(result.is_err(), "host should fail validation: {host}");
    }
}

#[tokio::test]
async fn test_tcp_logging_rejects_invalid_config_shapes() {
    let cases = [
        json!(null),
        json!({"host": 123, "port": 5140}),
        json!({"host": "localhost", "port": "5140"}),
        json!({"host": "localhost", "port": 5140, "tls": "true"}),
        json!({"host": "localhost", "port": 5140, "tls_server_name": ""}),
        json!({"host": "localhost", "port": 5140, "connect_timeout_ms": false}),
        json!({"host": "localhost", "port": 5140, "batch_size": []}),
        json!({"host": "localhost", "port": 5140, "max_retries": -1}),
    ];

    for config in cases {
        assert!(
            TcpLogging::new(&config, default_client()).is_err(),
            "expected invalid config to be rejected: {config}"
        );
    }
}

#[tokio::test]
async fn test_tcp_logging_log_does_not_panic() {
    let plugin = TcpLogging::new(
        &json!({
            "host": "127.0.0.1",
            "port": 1,
            "batch_size": 1,
            "flush_interval_ms": 100,
            "max_retries": 0
        }),
        default_client(),
    )
    .unwrap();
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let summary = create_test_transaction_summary();

    // Should not panic — entry is queued and background task handles the failure
    plugin.log(&summary).await;

    // Give the background flush task time to attempt delivery
    tokio::time::sleep(tokio::time::Duration::from_millis(300)).await;
}

/// Issue #7144: `tcp_logging` emits the shared WebSocket session-end record
/// from `on_ws_disconnect` as one NDJSON line.
#[tokio::test]
async fn test_tcp_logging_delivers_ws_session_end_record() {
    use tokio::io::AsyncBufReadExt;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind collector");
    let addr = listener.local_addr().expect("collector addr");
    let plugin = TcpLogging::new(
        &json!({
            "host": "127.0.0.1",
            "port": addr.port(),
            "batch_size": 1,
            "flush_interval_ms": 100,
            "max_retries": 0
        }),
        default_client(),
    )
    .unwrap();
    assert!(plugin.requires_ws_disconnect_hooks());
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();

    plugin
        .on_ws_disconnect(&create_test_ws_disconnect_context())
        .await;

    let line = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        let (socket, _) = listener.accept().await.expect("accept sink connection");
        let mut lines = tokio::io::BufReader::new(socket).lines();
        lines
            .next_line()
            .await
            .expect("read NDJSON line")
            .expect("one NDJSON line")
    })
    .await
    .expect("tcp_logging must ship the WebSocket session-end record");
    let record: serde_json::Value = serde_json::from_str(&line).expect("NDJSON record");
    assert_ws_session_end_record(&record, "tcp_logging");
}

#[tokio::test]
async fn test_tcp_logging_stream_disconnect_does_not_panic() {
    let plugin = TcpLogging::new(
        &json!({
            "host": "127.0.0.1",
            "port": 1,
            "batch_size": 1,
            "flush_interval_ms": 100,
            "max_retries": 0
        }),
        default_client(),
    )
    .unwrap();
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let summary = create_test_stream_transaction_summary();

    plugin.on_stream_disconnect(&summary).await;
    tokio::time::sleep(tokio::time::Duration::from_millis(300)).await;
}

#[tokio::test]
async fn test_tcp_logging_default_lifecycle_phases() {
    let plugin =
        TcpLogging::new(&json!({"host": "127.0.0.1", "port": 1}), default_client()).unwrap();

    let mut ctx = ferrum_edge::plugins::RequestContext::new(
        "127.0.0.1".to_string(),
        "GET".to_string(),
        "/test".to_string(),
    );
    let consumer_index = ferrum_edge::ConsumerIndex::new(&[]);

    let result = plugin.on_request_received(&mut ctx).await;
    assert!(matches!(
        result,
        ferrum_edge::plugins::PluginResult::Continue
    ));

    let result = plugin.authenticate(&mut ctx, &consumer_index).await;
    assert!(matches!(
        result,
        ferrum_edge::plugins::PluginResult::Continue
    ));

    let result = plugin.authorize(&mut ctx).await;
    assert!(matches!(
        result,
        ferrum_edge::plugins::PluginResult::Continue
    ));

    let mut headers = std::collections::HashMap::new();
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert!(matches!(
        result,
        ferrum_edge::plugins::PluginResult::Continue
    ));

    let result = plugin.after_proxy(&mut ctx, 200, &mut headers).await;
    assert!(matches!(
        result,
        ferrum_edge::plugins::PluginResult::Continue
    ));
}

#[tokio::test]
async fn test_tcp_logging_batch_config_defaults() {
    let plugin = TcpLogging::new(
        &json!({
            "host": "localhost",
            "port": 5140
        }),
        default_client(),
    )
    .unwrap();
    assert_eq!(plugin.name(), "tcp_logging");
}

#[tokio::test]
async fn test_tcp_logging_custom_batch_config() {
    let plugin = TcpLogging::new(
        &json!({
            "host": "localhost",
            "port": 5140,
            "batch_size": 100,
            "flush_interval_ms": 5000,
            "max_retries": 5,
            "retry_delay_ms": 2000,
            "buffer_capacity": 50000,
            "connect_timeout_ms": 10000
        }),
        default_client(),
    )
    .unwrap();
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    assert_eq!(plugin.name(), "tcp_logging");
}

#[tokio::test]
async fn test_tcp_logging_buffer_accepts_multiple_entries() {
    let plugin = TcpLogging::new(
        &json!({
            "host": "127.0.0.1",
            "port": 1,
            "batch_size": 50,
            "flush_interval_ms": 10000,
            "max_retries": 0,
            "buffer_capacity": 1000
        }),
        default_client(),
    )
    .unwrap();
    plugin.start_background_tasks().expect("live start");

    plugin.commit_background_tasks();
    let summary = create_test_transaction_summary();
    for _ in 0..100 {
        plugin.log(&summary).await;
    }
    // Should not panic or block — entries are queued in the channel
}

#[tokio::test]
async fn test_tcp_logging_buffer_full_drops_gracefully() {
    let plugin = TcpLogging::new(
        &json!({
            "host": "127.0.0.1",
            "port": 1,
            "batch_size": 1000,
            "flush_interval_ms": 60000,
            "max_retries": 0,
            "buffer_capacity": 5
        }),
        default_client(),
    )
    .unwrap();
    plugin.start_background_tasks().expect("live start");

    plugin.commit_background_tasks();
    let summary = create_test_transaction_summary();
    // Send more entries than buffer_capacity — excess should be dropped
    for _ in 0..20 {
        plugin.log(&summary).await;
    }
    // Should not panic — overflow entries are dropped with a warning
}

#[tokio::test]
async fn test_tcp_logging_warmup_hostnames() {
    let plugin = TcpLogging::new(
        &json!({
            "host": "logstash.example.com",
            "port": 5140
        }),
        default_client(),
    )
    .unwrap();

    let hostnames = plugin.warmup_hostnames();
    assert_eq!(hostnames, vec!["logstash.example.com"]);
}

#[tokio::test]
async fn test_tcp_logging_warmup_skips_ip_literals() {
    for host in ["127.0.0.1", "2001:db8::10", "[2001:db8::10]"] {
        let plugin =
            TcpLogging::new(&json!({"host": host, "port": 5140}), default_client()).unwrap();
        assert!(
            plugin.warmup_hostnames().is_empty(),
            "IP literal {host} should not be DNS-warmed"
        );
    }
}

#[tokio::test]
async fn test_tcp_logging_rejects_metadata_host_under_default_policy() {
    use ferrum_edge::config::{BackendAllowIps, BackendEgressPolicy};
    // A socket log sink dials its `host` directly (not via the policy-screened
    // HTTP client), so the default dangerous-range baseline must reject a
    // metadata host at config-load time.
    let client = PluginHttpClient::default_with_backend_allow_ips(
        BackendEgressPolicy::from_env(BackendAllowIps::Both, "", "", true).expect("valid policy"),
    );
    let err = match TcpLogging::new(&json!({"host": "169.254.169.254", "port": 9000}), client) {
        Ok(_) => panic!("metadata host must be rejected"),
        Err(e) => e,
    };
    assert!(
        err.contains("`host`") && err.contains("backend egress policy"),
        "got: {err}"
    );
    assert!(!err.contains("169.254.169.254"), "got: {err}");

    // A loopback sink (local agent) still constructs under the default policy.
    let client = PluginHttpClient::default_with_backend_allow_ips(
        BackendEgressPolicy::from_env(BackendAllowIps::Both, "", "", true).expect("valid policy"),
    );
    assert!(TcpLogging::new(&json!({"host": "127.0.0.1", "port": 9000}), client).is_ok());
}

#[tokio::test]
async fn test_tcp_logging_rejects_unknown_keys_with_suggestion() {
    let err = match TcpLogging::new(
        &json!({
            "host": "logs.example.com",
            "port": 6514,
            "tlls": true
        }),
        default_client(),
    ) {
        Ok(_) => panic!("misspelled tls key must fail admission"),
        Err(e) => e,
    };
    assert!(
        err.contains("unknown configuration key")
            && err.contains("tlls")
            && err.contains("did you mean `tls`?"),
        "got: {err}"
    );
}

#[tokio::test]
async fn test_tcp_logging_rejects_multiple_unknown_keys_sorted() {
    let err = match TcpLogging::new(
        &json!({
            "host": "logs.example.com",
            "port": 6514,
            "zzz_extra": 1,
            "aaa_extra": 2
        }),
        default_client(),
    ) {
        Ok(_) => panic!("unknown keys must fail admission"),
        Err(e) => e,
    };
    let aaa = err.find("aaa_extra").expect("aaa_extra in error");
    let zzz = err.find("zzz_extra").expect("zzz_extra in error");
    assert!(aaa < zzz, "unknown keys must be reported sorted: {err}");
}

#[tokio::test]
async fn test_tcp_logging_rejects_invalid_tls_server_names_at_admission() {
    ensure_crypto_provider();
    for tls_server_name in [
        "https://logs.example.com",
        "logs.example.com/path",
        "logs example.com",
        "logs.example.com:6514",
        " logs.example.com",
        "logs.example.com ",
    ] {
        let err = match TcpLogging::new(
            &json!({
                "host": "logs.example.com",
                "port": 6514,
                "tls": true,
                "tls_server_name": tls_server_name
            }),
            default_client(),
        ) {
            Ok(_) => panic!("invalid tls_server_name must fail admission: {tls_server_name}"),
            Err(e) => e,
        };
        assert!(
            err.contains("invalid TLS server name") || err.contains("tls_server_name"),
            "name={tls_server_name} err={err}"
        );
    }
}

#[tokio::test]
async fn test_tcp_logging_accepts_valid_dns_and_ip_tls_server_names() {
    ensure_crypto_provider();
    for tls_server_name in [
        "logs.example.com",
        "localhost",
        "127.0.0.1",
        "localhost.",
        "log_sink.local",
    ] {
        let result = TcpLogging::new(
            &json!({
                "host": "127.0.0.1",
                "port": 6514,
                "tls": true,
                "tls_server_name": tls_server_name
            }),
            default_client(),
        );
        assert!(
            result.is_ok(),
            "valid tls_server_name {tls_server_name} should admit: {:?}",
            result.as_ref().err()
        );
    }
}

#[tokio::test]
async fn test_tcp_logging_rejects_tls_server_name_without_tls() {
    let err = match TcpLogging::new(
        &json!({
            "host": "logs.example.com",
            "port": 6514,
            "tls": false,
            "tls_server_name": "logs.example.com"
        }),
        default_client(),
    ) {
        Ok(_) => panic!("tls_server_name without tls must fail admission"),
        Err(e) => e,
    };
    assert!(
        err.contains("tls_server_name") && err.contains("tls: true"),
        "got: {err}"
    );
}

#[tokio::test]
async fn test_tcp_logging_accepts_write_timeout_ms() {
    let plugin = TcpLogging::new(
        &json!({
            "host": "localhost",
            "port": 5140,
            "write_timeout_ms": 1500,
            "connect_timeout_ms": 1200
        }),
        default_client(),
    );
    assert!(plugin.is_ok(), "write_timeout_ms should be admitted");
}

#[tokio::test]
async fn test_tcp_logging_rejects_invalid_write_timeout_shape() {
    let result = TcpLogging::new(
        &json!({
            "host": "localhost",
            "port": 5140,
            "write_timeout_ms": false
        }),
        default_client(),
    );
    assert!(result.is_err(), "non-integer write_timeout_ms must fail");
}

#[tokio::test]
async fn test_tcp_logging_rejects_timeouts_above_recovery_bound() {
    for key in ["connect_timeout_ms", "write_timeout_ms"] {
        let mut config = json!({"host": "localhost", "port": 5140});
        config
            .as_object_mut()
            .expect("object config")
            .insert(key.to_string(), json!(60_001));
        let error = TcpLogging::new(&config, default_client())
            .err()
            .expect("excessive timeout must fail admission");
        assert!(
            error.contains(key) && error.contains("60000"),
            "unexpected {key} error: {error}"
        );
    }
}

#[tokio::test]
async fn test_tcp_logging_rejects_malformed_and_out_of_range_batching() {
    for config in [
        json!({"host": "localhost", "port": 5140, "batch_size": null}),
        json!({"host": "localhost", "port": 5140, "batch_size": "50"}),
        json!({"host": "localhost", "port": 5140, "batch_size": true}),
        json!({"host": "localhost", "port": 5140, "batch_size": []}),
        json!({"host": "localhost", "port": 5140, "batch_size": {}}),
        json!({"host": "localhost", "port": 5140, "batch_size": 0}),
        json!({"host": "localhost", "port": 5140, "batch_size": 10_001}),
        json!({"host": "localhost", "port": 5140, "buffer_capacity": null}),
        json!({"host": "localhost", "port": 5140, "buffer_capacity": 0}),
        json!({"host": "localhost", "port": 5140, "buffer_capacity": 1_000_001}),
        json!({"host": "localhost", "port": 5140, "flush_interval_ms": 99}),
        json!({"host": "localhost", "port": 5140, "flush_interval_ms": 600_001}),
        json!({"host": "localhost", "port": 5140, "max_retries": 11}),
        json!({"host": "localhost", "port": 5140, "retry_delay_ms": 60_001}),
        json!({"host": "localhost", "port": 5140, "connect_timeout_ms": null}),
        json!({"host": "localhost", "port": 5140, "connect_timeout_ms": 99}),
        json!({"host": "localhost", "port": 5140, "connect_timeout_ms": -1}),
    ] {
        assert!(
            TcpLogging::new(&config, default_client()).is_err(),
            "expected batching/timeout rejection for {config}"
        );
    }

    assert!(
        TcpLogging::new(
            &json!({
                "host": "localhost",
                "port": 5140,
                "batch_size": 1,
                "buffer_capacity": 1,
                "flush_interval_ms": 600_000,
                "max_retries": 10,
                "retry_delay_ms": 0,
                "connect_timeout_ms": 100,
                "write_timeout_ms": 60_000
            }),
            default_client(),
        )
        .is_ok(),
        "valid batching and connect-timeout boundaries must be admitted"
    );
}

#[test]
fn startup_diagnostics_withhold_tls_identity_and_numeric_values() {
    ensure_crypto_provider();
    for (extra, field, hidden) in [
        (
            json!({"tls": true, "tls_server_name": "'diagnostic-secret-5594"}),
            "`tls_server_name`",
            "diagnostic-secret-5594",
        ),
        (json!({"port": 987654321}), "`port`", "987654321"),
        (
            json!({"connect_timeout_ms": 987654321}),
            "`connect_timeout_ms`",
            "987654321",
        ),
    ] {
        let mut config = json!({"host": "logs.example.com", "port": 9000});
        config
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        let error = TcpLogging::new(&config, default_client())
            .err()
            .expect("invalid sink configuration must still be rejected");
        let rendered = ferrum_edge::startup::render_startup_error(anyhow::Error::msg(error), &[]);
        assert!(rendered.contains("tcp_logging"), "{rendered}");
        assert!(rendered.contains(field), "{rendered}");
        assert!(!rendered.contains(hidden), "{rendered}");
    }
}

#[test]
fn startup_diagnostics_preserve_socket_sink_context_and_egress_remediation() {
    use ferrum_edge::config::{BackendAllowIps, BackendEgressPolicy};
    use ferrum_edge::plugins::{statsd_logging::StatsdLogging, udp_logging::UdpLogging};

    for plugin in ["tcp_logging", "udp_logging", "statsd_logging"] {
        for (host, reason) in [
            (
                "https://credential5594:'hostValue5594`\"\\\n@logs.example.com/path",
                "must be a hostname or IP address without scheme, path, query, fragment, or credentials",
            ),
            (
                "hostValue5594.example.com:987654321",
                "must not include brackets or a port unless it is an IPv6 literal",
            ),
            (
                "169.254.169.254",
                "cloud-metadata/link-local/multicast/unspecified range blocked by default",
            ),
        ] {
            let client = PluginHttpClient::default_with_backend_allow_ips(
                BackendEgressPolicy::from_env(BackendAllowIps::Both, "", "", true)
                    .expect("valid explicit egress policy"),
            );
            let config = json!({"host": host, "port": 9000});
            let result = match plugin {
                "tcp_logging" => TcpLogging::new(&config, client).map(|_| ()),
                "udp_logging" => UdpLogging::new(&config, client).map(|_| ()),
                "statsd_logging" => StatsdLogging::new(&config, client).map(|_| ()),
                _ => unreachable!(),
            };
            let error = result.expect_err("invalid or denied socket host must be rejected");
            let rendered =
                ferrum_edge::startup::render_startup_error(anyhow::Error::msg(error), &[]);
            for visible in [plugin, "`host`", reason] {
                assert!(rendered.contains(visible), "{plugin}: {rendered}");
            }
            if host == "169.254.169.254" {
                for visible in [
                    "blocked by the backend egress policy",
                    "`FERRUM_BACKEND_ALLOW_IPS`",
                    "`FERRUM_BACKEND_ALLOW_CIDRS`",
                ] {
                    assert!(rendered.contains(visible), "{plugin}: {rendered}");
                }
            }
            for hidden in [host, "hostValue5594", "credential5594", "987654321"] {
                assert!(!rendered.contains(hidden), "{plugin}: {rendered}");
            }
        }
    }
}

#[test]
fn tls_source_diagnostics_distinguish_io_invalid_source_and_size() {
    ensure_crypto_provider();
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("MissingSourceMarker5594.pem");
    let oversized = dir.path().join("OversizedSourceMarker5594.pem");
    std::fs::File::create(&oversized)
        .unwrap()
        .set_len(ferrum_edge::config::env_config::HARD_MAX_TLS_MAX_MATERIAL_SIZE_BYTES as u64 + 1)
        .unwrap();
    for (source, class) in [
        (missing.to_str().unwrap(), "io"),
        (
            "file://SourceUserMarker5594:SourceSecretMarker5594@localhost/private",
            "invalid_source",
        ),
        (oversized.to_str().unwrap(), "oversized"),
    ] {
        let error = TcpLogging::new(
            &json!({"host": "localhost", "port": 5141, "tls": true}),
            client_with_ca(source),
        )
        .err()
        .expect("declared invalid CA source must reject construction");
        let rendered = ferrum_edge::startup::render_startup_error(anyhow::Error::msg(error), &[]);
        for expected in [
            "TCP logging",
            "`FERRUM_TLS_CA_BUNDLE_PATH`",
            &format!("({class})"),
        ] {
            assert!(rendered.contains(expected), "{rendered}");
        }
        for hidden in [
            source,
            "SourceMarker5594",
            "SourceUserMarker5594",
            "SourceSecretMarker5594",
        ] {
            assert!(!rendered.contains(hidden), "{rendered}");
        }
    }
}

/// `tls_no_verify` must use the shared `crate::tls::NoVerifier`, whose
/// advertised signature schemes are the active crypto provider's (the FIPS
/// provider on a FIPS build), and must warn that verification is disabled, as
/// `ws_logging` and `ldap_auth` do. A private verifier with a hard-coded scheme
/// list advertised schemes (ED448, ECDSA P-521) the provider cannot verify.
#[test]
fn tls_no_verify_advertises_provider_schemes_and_warns() {
    let provider = ferrum_edge::fips::base_crypto_provider();
    let _ = rustls::crypto::CryptoProvider::install_default(provider.clone());
    let (logs, _guard) = super::plugin_utils::capture_logs();

    let config = ferrum_edge::_test_support::crl_enforcing_outbound_client_config_for_test(
        "tcp_logging",
        true,
        None,
        &[],
    )
    .expect("no-verify TCP logging client config");

    let server_name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
    let mut client = rustls::ClientConnection::new(std::sync::Arc::new(config), server_name)
        .expect("client connection");
    let mut client_hello = Vec::new();
    client.write_tls(&mut client_hello).expect("ClientHello");

    let mut acceptor = rustls::server::Acceptor::default();
    acceptor
        .read_tls(&mut client_hello.as_slice())
        .expect("read ClientHello");
    let accepted = acceptor
        .accept()
        .map_err(|_| "ClientHello must parse")
        .unwrap()
        .expect("complete ClientHello");
    let mut advertised = accepted.client_hello().signature_schemes().to_vec();
    let mut expected = provider
        .signature_verification_algorithms
        .supported_schemes();
    advertised.sort_by_key(|scheme| format!("{scheme:?}"));
    expected.sort_by_key(|scheme| format!("{scheme:?}"));
    assert_eq!(
        advertised, expected,
        "no-verify must advertise exactly the provider's verification schemes"
    );

    assert!(
        logs.contents()
            .contains("TCP logging TLS certificate verification DISABLED"),
        "no-verify must warn: {}",
        logs.contents()
    );
}

// ---------------------------------------------------------------------------
// Issue #7644: a collector restart must not swallow the next batch.
// ---------------------------------------------------------------------------

fn summary_with_path(path: &str) -> ferrum_edge::plugins::TransactionSummary {
    let mut summary = create_test_transaction_summary();
    summary.request_path = path.to_string();
    summary
}

fn record_path(line: &str) -> String {
    let record: serde_json::Value = serde_json::from_str(line).expect("NDJSON record");
    record["request_path"]
        .as_str()
        .expect("request_path")
        .to_string()
}

async fn next_line<R>(lines: &mut tokio::io::Lines<R>, context: &str) -> String
where
    R: tokio::io::AsyncBufRead + Unpin,
{
    tokio::time::timeout(std::time::Duration::from_secs(10), lines.next_line())
        .await
        .unwrap_or_else(|_| panic!("{context}: timed out"))
        .unwrap_or_else(|error| panic!("{context}: read failed: {error}"))
        .unwrap_or_else(|| panic!("{context}: connection closed"))
}

/// The first batch after the collector closed the cached connection used to be
/// written into the dead socket: the kernel accepted it locally, so it counted
/// as delivered and was never retried. `max_retries: 0` proves the batch is
/// delivered on its first attempt over a fresh connection, not by a retry.
#[tokio::test]
async fn test_tcp_logging_reconnects_when_collector_closed_cached_connection() {
    use tokio::io::AsyncBufReadExt;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind collector");
    let addr = listener.local_addr().expect("collector addr");
    let plugin = TcpLogging::new(
        &json!({
            "host": "127.0.0.1",
            "port": addr.port(),
            "batch_size": 1,
            "flush_interval_ms": 100,
            "max_retries": 0
        }),
        default_client(),
    )
    .unwrap();
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();

    plugin.log(&summary_with_path("/before-restart")).await;
    let (first, _) = tokio::time::timeout(std::time::Duration::from_secs(10), listener.accept())
        .await
        .expect("first connection")
        .expect("accept first connection");
    let mut first_lines = tokio::io::BufReader::new(first).lines();
    let line = next_line(&mut first_lines, "first batch").await;
    assert_eq!(record_path(&line), "/before-restart");

    // The collector restarts: it closes the connection the sink still caches.
    drop(first_lines);
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;

    plugin.log(&summary_with_path("/after-restart")).await;
    let (second, _) = tokio::time::timeout(std::time::Duration::from_secs(10), listener.accept())
        .await
        .expect("the first batch after a collector restart must reconnect")
        .expect("accept second connection");
    let mut second_lines = tokio::io::BufReader::new(second).lines();
    let line = next_line(&mut second_lines, "batch after restart").await;
    assert_eq!(record_path(&line), "/after-restart");
}

/// Tokio only learns that a socket became readable when its I/O driver
/// processes the kernel event, and a busy runtime can run the worker first. The
/// blocking sleep keeps this current-thread runtime from polling the driver
/// while the collector's FIN arrives, so the worker's cached readiness still
/// says "not readable": the probe must ask the kernel, not Tokio's cache.
#[tokio::test]
async fn test_tcp_logging_reconnects_before_the_io_driver_sees_the_fin() {
    use tokio::io::AsyncBufReadExt;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind collector");
    let addr = listener.local_addr().expect("collector addr");
    let plugin = TcpLogging::new(
        &json!({
            "host": "127.0.0.1",
            "port": addr.port(),
            "batch_size": 1,
            "flush_interval_ms": 60_000,
            "max_retries": 0
        }),
        default_client(),
    )
    .unwrap();
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();

    plugin.log(&summary_with_path("/before-restart")).await;
    let (first, _) = tokio::time::timeout(std::time::Duration::from_secs(10), listener.accept())
        .await
        .expect("first connection")
        .expect("accept first connection");
    let mut first_lines = tokio::io::BufReader::new(first).lines();
    let line = next_line(&mut first_lines, "first batch").await;
    assert_eq!(record_path(&line), "/before-restart");

    drop(first_lines);
    // Blocking on purpose: the FIN reaches the kernel without this runtime
    // polling its I/O driver.
    std::thread::sleep(std::time::Duration::from_millis(300));

    plugin.log(&summary_with_path("/after-restart")).await;
    let (second, _) = tokio::time::timeout(std::time::Duration::from_secs(10), listener.accept())
        .await
        .expect("a FIN not yet seen by the I/O driver must still force a reconnect")
        .expect("accept second connection");
    let mut second_lines = tokio::io::BufReader::new(second).lines();
    let line = next_line(&mut second_lines, "batch after restart").await;
    assert_eq!(record_path(&line), "/after-restart");
}

/// A full batch is collected by one worker poll: each queued record consumes
/// Tokio's cooperative budget (128 units), so by the time a 128-record batch is
/// flushed the budget is spent. The liveness probe must still observe the
/// collector's FIN rather than read the exhausted budget as `Pending`.
#[tokio::test]
async fn test_tcp_logging_reconnects_after_close_with_a_budget_exhausting_batch() {
    use tokio::io::AsyncBufReadExt;
    const BATCH: usize = 128;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind collector");
    let addr = listener.local_addr().expect("collector addr");
    let plugin = TcpLogging::new(
        &json!({
            "host": "127.0.0.1",
            "port": addr.port(),
            "batch_size": BATCH,
            "flush_interval_ms": 60_000,
            "max_retries": 0
        }),
        default_client(),
    )
    .unwrap();
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();

    for index in 0..BATCH {
        plugin
            .log(&summary_with_path(&format!("/before/{index}")))
            .await;
    }
    let (first, _) = tokio::time::timeout(std::time::Duration::from_secs(10), listener.accept())
        .await
        .expect("first connection")
        .expect("accept first connection");
    let mut first_lines = tokio::io::BufReader::new(first).lines();
    for index in 0..BATCH {
        let line = next_line(&mut first_lines, "first batch").await;
        assert_eq!(record_path(&line), format!("/before/{index}"));
    }

    drop(first_lines);
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;

    for index in 0..BATCH {
        plugin
            .log(&summary_with_path(&format!("/after/{index}")))
            .await;
    }
    let (second, _) = tokio::time::timeout(std::time::Duration::from_secs(10), listener.accept())
        .await
        .expect("a full batch after a collector restart must reconnect")
        .expect("accept second connection");
    let mut second_lines = tokio::io::BufReader::new(second).lines();
    for index in 0..BATCH {
        let line = next_line(&mut second_lines, "batch after restart").await;
        assert_eq!(record_path(&line), format!("/after/{index}"));
    }
}

/// A TLS 1.3 collector: its acceptor plus the CA file (kept alive by the
/// returned temp dir) the sink trusts for `collector.test`.
fn tls_collector() -> (tokio_rustls::TlsAcceptor, tempfile::TempDir, String) {
    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, KeyUsagePurpose};
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    use std::sync::Arc;
    use tokio_rustls::TlsAcceptor;

    ensure_crypto_provider();
    let ca_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("CA key");
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("CA params");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages.push(KeyUsagePurpose::KeyCertSign);
    let ca_cert = ca_params.self_signed(&ca_key).expect("self-sign CA");
    let issuer = Issuer::new(ca_params, ca_key);
    let leaf_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("leaf key");
    let leaf_cert = CertificateParams::new(vec!["collector.test".to_string()])
        .expect("leaf params")
        .signed_by(&leaf_key, &issuer)
        .expect("sign leaf");

    let dir = tempfile::tempdir().expect("tempdir");
    let ca_path = dir.path().join("ca.pem");
    std::fs::write(&ca_path, ca_cert.pem()).expect("write CA");
    let certs = CertificateDer::pem_slice_iter(leaf_cert.pem().as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .expect("leaf chain");
    let key = PrivateKeyDer::from_pem_slice(leaf_key.serialize_pem().as_bytes()).expect("leaf key");
    let server_config =
        rustls::ServerConfig::builder_with_provider(Arc::new(crate::ring_provider::provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3")
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .expect("server config");
    let acceptor = TlsAcceptor::from(Arc::new(server_config));
    let ca_path = ca_path.to_str().expect("utf-8 path").to_string();
    (acceptor, dir, ca_path)
}

/// Over TLS the probe reads through rustls: TLS 1.3 session tickets the
/// collector sends after the handshake must not force a reconnect per batch,
/// while a `close_notify` from a restarting collector must.
#[tokio::test]
async fn test_tcp_logging_tls_reuses_live_connection_and_reconnects_after_close_notify() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt};

    let (acceptor, _dir, ca_path) = tls_collector();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind collector");
    let addr = listener.local_addr().expect("collector addr");
    let plugin = TcpLogging::new(
        &json!({
            "host": "127.0.0.1",
            "port": addr.port(),
            "tls": true,
            "tls_server_name": "collector.test",
            "batch_size": 1,
            "flush_interval_ms": 100,
            "max_retries": 0
        }),
        client_with_ca(&ca_path),
    )
    .unwrap();
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();

    plugin.log(&summary_with_path("/tls-first")).await;
    let (tcp, _) = tokio::time::timeout(std::time::Duration::from_secs(10), listener.accept())
        .await
        .expect("first TLS connection")
        .expect("accept first TLS connection");
    let tls = acceptor.accept(tcp).await.expect("TLS handshake");
    let mut lines = tokio::io::BufReader::new(tls).lines();
    let line = next_line(&mut lines, "first TLS batch").await;
    assert_eq!(record_path(&line), "/tls-first");

    // Session tickets are already queued on the client socket; the next batch
    // must still ride the same connection.
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    plugin.log(&summary_with_path("/tls-second")).await;
    let line = next_line(&mut lines, "second TLS batch on the same connection").await;
    assert_eq!(record_path(&line), "/tls-second");

    // The collector restarts: orderly TLS close, then the socket goes away.
    let mut tls = lines.into_inner().into_inner();
    tls.shutdown().await.expect("send close_notify");
    drop(tls);
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;

    plugin.log(&summary_with_path("/tls-after-restart")).await;
    let (tcp, _) = tokio::time::timeout(std::time::Duration::from_secs(10), listener.accept())
        .await
        .expect("the first TLS batch after a collector restart must reconnect")
        .expect("accept second TLS connection");
    let tls = acceptor
        .accept(tcp)
        .await
        .expect("TLS handshake after restart");
    let mut lines = tokio::io::BufReader::new(tls).lines();
    let line = next_line(&mut lines, "TLS batch after restart").await;
    assert_eq!(record_path(&line), "/tls-after-restart");
}

/// A collector can answer with application data and `close_notify` while its
/// TCP socket stays open. rustls consumes both records in one read, so the
/// probe must ask rustls whether the peer closed instead of trusting an empty
/// kernel buffer.
#[tokio::test]
async fn test_tcp_logging_tls_reconnects_after_data_then_close_notify_without_fin() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt};

    let (acceptor, _dir, ca_path) = tls_collector();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind collector");
    let addr = listener.local_addr().expect("collector addr");
    let plugin = TcpLogging::new(
        &json!({
            "host": "127.0.0.1",
            "port": addr.port(),
            "tls": true,
            "tls_server_name": "collector.test",
            "batch_size": 1,
            "flush_interval_ms": 100,
            "max_retries": 0
        }),
        client_with_ca(&ca_path),
    )
    .unwrap();
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();

    plugin.log(&summary_with_path("/tls-first")).await;
    let (tcp, _) = tokio::time::timeout(std::time::Duration::from_secs(10), listener.accept())
        .await
        .expect("first TLS connection")
        .expect("accept first TLS connection");
    let tls = acceptor.accept(tcp).await.expect("TLS handshake");
    let mut lines = tokio::io::BufReader::new(tls).lines();
    let line = next_line(&mut lines, "first TLS batch").await;
    assert_eq!(record_path(&line), "/tls-first");

    // Application data and close_notify flushed together; the TCP connection
    // stays open (no FIN) for the rest of the test.
    let mut tls = lines.into_inner().into_inner();
    tls.write_all(b"ack\n")
        .await
        .expect("queue application data");
    tls.get_mut().1.send_close_notify();
    tls.flush().await.expect("flush data and close_notify");
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;

    plugin
        .log(&summary_with_path("/tls-after-close-notify"))
        .await;
    let (tcp, _) = tokio::time::timeout(std::time::Duration::from_secs(10), listener.accept())
        .await
        .expect("close_notify behind application data must force a reconnect")
        .expect("accept second TLS connection");
    let reconnected = acceptor
        .accept(tcp)
        .await
        .expect("TLS handshake after close_notify");
    let mut lines = tokio::io::BufReader::new(reconnected).lines();
    let line = next_line(&mut lines, "TLS batch after close_notify").await;
    assert_eq!(record_path(&line), "/tls-after-close-notify");
    drop(tls);
}
