//! Tests for ws_logging plugin
//!
//! The `sink_loss` counters are process-global per registered plugin name, so
//! every `WsLogging` instance in this binary shares one `ws_logging` row and
//! `cargo test --test unit_plugins_b_tests` runs these cases on parallel
//! threads. The cases that assert an exact counter value, or that can land a
//! `batch_discard` in that row, serialize on [`WS_BUCKET_LOCK`] for their whole
//! body, awaits included.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use ferrum_edge::plugins::utils::log_schema::{
    WS_DISCONNECT_FIELDS, transform::TRANSFORMABLE_FIELDS,
};
use ferrum_edge::plugins::utils::sink_loss::{
    SinkLossReason, accepted_total, dropped_total, render_prometheus, snapshot,
};
use ferrum_edge::plugins::{
    ALL_PROTOCOLS, Direction, Plugin, PluginFailurePolicy, PluginHttpClient, PluginResult,
    WsDisconnectContext, plugin_failure_policy, ws_logging::WsLogging,
};
use ferrum_edge::proxy::tcp_proxy::StreamIoSide;
use ferrum_edge::retry::ErrorClass;
use futures_util::{SinkExt, StreamExt};
use serde_json::json;
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::protocol::Message;

use super::plugin_utils::{
    create_test_context, create_test_stream_transaction_summary, create_test_transaction_summary,
};

fn default_client() -> PluginHttpClient {
    PluginHttpClient::default()
}

fn client_with_ca(ca_path: &str) -> PluginHttpClient {
    use ferrum_edge::config::types::DEFAULT_NAMESPACE;
    use ferrum_edge::config::{BackendEgressPolicy, PoolConfig};
    use ferrum_edge::dns::{DnsCache, DnsConfig};

    PluginHttpClient::new(
        &PoolConfig::default(),
        DnsCache::new(DnsConfig::default()),
        1000,
        0,
        100,
        false,
        Some(ca_path),
        Arc::new(Vec::new()),
        DEFAULT_NAMESPACE,
        BackendEgressPolicy::unrestricted(),
        Arc::new(Vec::new()),
        0,
    )
}

fn test_ws_disconnect_context() -> WsDisconnectContext {
    let mut metadata = HashMap::new();
    metadata.insert("correlation_id".to_string(), "cid-123".to_string());
    metadata.insert("authorization".to_string(), "Bearer secret".to_string());

    WsDisconnectContext {
        namespace: "ferrum".to_string(),
        proxy_id: "proxy-ws".to_string(),
        proxy_lifecycle_generation: None,
        proxy_name: Some("websocket-proxy".to_string()),
        client_ip: "127.0.0.1".to_string(),
        backend_target: "ws://backend.local/chat".to_string(),
        http_method: "GET".to_string(),
        request_path: "/".to_string(),
        handshake_status_code: 101,
        listen_port: 8080,
        duration_ms: 250.0,
        frames_client_to_backend: 3,
        frames_backend_to_client: 4,
        bytes_client_to_backend: 128,
        bytes_backend_to_client: 256,
        timestamp_connected: "2026-01-01T00:00:00+00:00".to_string(),
        timestamp_disconnected: "2026-01-01T00:00:01+00:00".to_string(),
        direction: Some(Direction::ClientToBackend),
        io_side: None,
        error_class: None,
        consumer_username: Some("alice".to_string()),
        principal_origin: Some(ferrum_edge::plugins::utils::principal::PrincipalOrigin::Consumer),
        auth_method: None,
        connection_id: 0,
        metadata: metadata.into_iter().collect(),
    }
}

#[tokio::test]
async fn test_ws_logging_plugin_creation() {
    let plugin = WsLogging::new(
        &json!({
            "endpoint_url": "ws://localhost:9300/logs"
        }),
        default_client(),
    )
    .unwrap();
    assert_eq!(plugin.name(), "ws_logging");
    assert_eq!(plugin.priority(), 9175);
    assert_eq!(plugin.supported_protocols(), ALL_PROTOCOLS);
    assert!(plugin.requires_ws_disconnect_hooks());
    assert_eq!(plugin.warmup_hostnames(), vec!["localhost".to_string()]);
}

/// Serializes every case that asserts an exact `ws_logging` sink-loss value or
/// can land a `batch_discard` in that bucket.
///
/// `assert_ws_batch_discard_projections` reads `dropped_total` and then expects
/// `snapshot()` and `render_prometheus()` to project the same number. The
/// counters are shared by every `WsLogging` in the process, so a sibling case's
/// exhausted-retry discard landing between those reads fails the projection;
/// under CPU oversubscription this showed up locally as `left: Some(7)`,
/// `right: Some(6)`. Same family as PR #5520 (`OTHER_BUCKET_LOCK` in
/// `sink_loss_metric_tests.rs`).
///
/// Held by the four `ws_logging_exhausted_*` cases (one of which asserts the
/// projection), by every case whose passing run discards a batch because its
/// collector times out, refuses the dial, or goes away mid-pump (silent peers,
/// denied resolved addresses, the ack-generation reconnects, the redaction
/// probe), and by every case that queues records into a started worker aimed
/// at `127.0.0.1:1`, whose drop-time drain is a discard whenever the flush loop
/// gets polled. Cases whose collector reads every queued record, and
/// construction-only cases, never move the `batch_discard` series and stay
/// unserialized.
///
/// A tokio mutex rather than a `std` one so the async cases hold the guard
/// across their awaits, and so a panicking case releases it instead of
/// poisoning it for the rest of the binary. Bind the guard FIRST in the test
/// body: locals drop in reverse order, so it then outlives every plugin,
/// listener, and server task the case builds, and a drop-time drain's discard
/// stays inside the window. Nothing outside this file drives the `ws_logging`
/// `batch_discard` series in this binary: `logging_sink_lifecycle_tests` only
/// builds the plugin with no queued records or with a pre-start (`shutdown`)
/// drop, and the plugin-cache / integration / trigger-carrier files construct
/// it without starting a worker. Ordering this file against itself is
/// therefore sufficient.
static WS_BUCKET_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn ws_bucket_guard() -> tokio::sync::MutexGuard<'static, ()> {
    WS_BUCKET_LOCK.lock().await
}

async fn wait_for_ws_sink_loss(reason: SinkLossReason, at_least: u64) -> u64 {
    let start = tokio::time::Instant::now();
    loop {
        let current = dropped_total("ws_logging", reason);
        if current >= at_least {
            return current;
        }
        if start.elapsed() > Duration::from_secs(5) {
            panic!(
                "timed out waiting for ws_logging {:?} >= {} (have {})",
                reason, at_least, current,
            );
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn assert_ws_batch_discard_projections() {
    let expected = dropped_total("ws_logging", SinkLossReason::BatchDiscard);
    assert!(
        expected > 0,
        "batch_discard projection requires a non-zero process total"
    );
    let status = snapshot();
    assert_eq!(
        status
            .dropped_by_plugin
            .get("ws_logging")
            .and_then(|reasons| reasons.get("batch_discard"))
            .copied(),
        Some(expected)
    );
    let line = format!(
        "ferrum_plugin_log_sink_records_dropped_total{{plugin=\"ws_logging\",reason=\"batch_discard\"}} {expected}"
    );
    assert!(
        render_prometheus().contains(&line),
        "prometheus exposition missing {line}"
    );
}

#[test]
fn test_ws_logging_rejects_unknown_endpont_url_key() {
    let err = WsLogging::new(
        &json!({
            "endpoint_url": "ws://localhost:9300/logs",
            "endpont_url": "ws://localhost:9300/typo"
        }),
        default_client(),
    )
    .err()
    .expect("typo endpont_url must fail construction");
    assert!(err.contains("unknown configuration key"), "{err}");
    assert!(err.contains("endpont_url"), "{err}");
    assert!(err.contains("did you mean `endpoint_url`?"), "{err}");
}

#[tokio::test]
async fn test_ws_logging_ipv6_endpoint_warmup_hostname_is_unbracketed() {
    let plugin = WsLogging::new(
        &json!({
            "endpoint_url": "ws://[2001:db8::1]:9300/logs"
        }),
        default_client(),
    )
    .unwrap();

    assert_eq!(plugin.warmup_hostnames(), vec!["2001:db8::1".to_string()]);
}

#[tokio::test]
async fn test_ws_logging_plugin_creation_wss() {
    // wss:// triggers rustls ClientConfig construction, which requires
    // a crypto provider to be installed (normally done in main.rs).
    let _ = rustls::crypto::CryptoProvider::install_default(crate::ring_provider::provider());
    let plugin = WsLogging::new(
        &json!({
            "endpoint_url": "wss://localhost:9300/logs"
        }),
        default_client(),
    )
    .unwrap();
    assert_eq!(plugin.name(), "ws_logging");
}

#[test]
fn test_ws_logging_keeps_last_known_good_on_invalid_candidates() {
    assert_eq!(
        plugin_failure_policy("ws_logging"),
        Some(PluginFailurePolicy::KeepLastKnownGood)
    );
}

#[tokio::test]
async fn test_ws_logging_wss_rejects_mixed_ca_bundle_at_construction() {
    let _ = rustls::crypto::CryptoProvider::install_default(crate::ring_provider::provider());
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

        let error = WsLogging::new(
            &json!({"endpoint_url": "wss://localhost:9300/logs"}),
            client_with_ca(ca_path.to_str().expect("utf8 path")),
        )
        .err()
        .expect("a rejected later CA record must reject plugin construction");
        let visible = [
            "ws_logging: `FERRUM_TLS_CA_BUNDLE_PATH`",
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
async fn test_ws_logging_wss_rejects_all_malformed_ca_bundle() {
    let _ = rustls::crypto::CryptoProvider::install_default(crate::ring_provider::provider());
    let dir = tempfile::tempdir().expect("tempdir");
    let ca_path = dir.path().join("malformed-ca.pem");
    std::fs::write(
        &ca_path,
        b"-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n",
    )
    .expect("write malformed CA");

    let error = WsLogging::new(
        &json!({"endpoint_url": "wss://localhost:9300/logs"}),
        client_with_ca(ca_path.to_str().expect("utf8 path")),
    )
    .err()
    .expect("an all-malformed CA bundle must reject plugin construction");
    assert!(
        error.contains("ws_logging: `FERRUM_TLS_CA_BUNDLE_PATH`"),
        "{error}"
    );
    assert!(error.contains("certificate record #1"), "{error}");
    assert!(
        error.contains("malformed PEM certificate record"),
        "{error}"
    );
}

#[tokio::test]
async fn test_ws_logging_wss_rejects_empty_custom_ca_store() {
    let _ = rustls::crypto::CryptoProvider::install_default(crate::ring_provider::provider());
    let dir = tempfile::tempdir().expect("tempdir");
    let ca_path = dir.path().join("empty-ca.pem");
    std::fs::write(&ca_path, b"").expect("write empty CA");

    let error = WsLogging::new(
        &json!({"endpoint_url": "wss://localhost:9300/logs"}),
        client_with_ca(ca_path.to_str().expect("utf8 path")),
    )
    .err()
    .expect("an empty custom CA store must reject plugin construction");
    assert!(
        error.contains("ws_logging: `FERRUM_TLS_CA_BUNDLE_PATH`"),
        "{error}"
    );
    assert!(
        error.contains("no valid PEM certificates (no CERTIFICATE records)"),
        "{error}"
    );
}

#[tokio::test]
async fn test_ws_logging_plugin_creation_empty_config() {
    let result = WsLogging::new(&json!({}), default_client());
    match result {
        Err(e) => assert!(
            e.contains("endpoint_url"),
            "Expected error about endpoint_url, got: {}",
            e
        ),
        Ok(_) => panic!("Expected Err when creating ws_logging without endpoint_url"),
    }
}

#[tokio::test]
async fn test_ws_logging_rejects_invalid_config_shapes() {
    for config in [
        json!("not-an-object"),
        json!({"endpoint_url": 42}),
        json!({"endpoint_url": "ws://localhost:9300/logs", "batch_size": "many"}),
        json!({"endpoint_url": "ws://localhost:9300/logs", "flush_interval_ms": false}),
        json!({"endpoint_url": "ws://localhost:9300/logs", "flush_interval_ms": 600001}),
        json!({"endpoint_url": "ws://localhost:9300/logs", "buffer_capacity": -1}),
        json!({"endpoint_url": "ws://localhost:9300/logs", "max_retries": "3"}),
        json!({"endpoint_url": "ws://localhost:9300/logs", "retry_delay_ms": {}}),
        json!({"endpoint_url": "ws://localhost:9300/logs", "reconnect_delay_ms": "soon"}),
        json!({"endpoint_url": "ws://localhost:9300/logs", "connect_timeout_ms": "slow"}),
        json!({"endpoint_url": "ws://localhost:9300/logs", "write_timeout_ms": false}),
        json!({"endpoint_url": "ws://localhost:9300/logs", "max_entry_bytes": 0}),
        json!({"endpoint_url": "ws://localhost:9300/logs", "buffer_max_bytes": 512}),
        json!({
            "endpoint_url": "ws://localhost:9300/logs",
            "max_entry_bytes": 1024,
            "buffer_max_bytes": 2049
        }),
        json!({
            "endpoint_url": "ws://localhost:9300/logs",
            "max_entry_bytes": 4096,
            "buffer_max_bytes": 1024
        }),
        json!({"endpoint_url": "ws://user:pass@localhost:9300/logs"}),
        json!({"endpoint_url": "ws://@localhost:9300/logs"}),
    ] {
        assert!(
            WsLogging::new(&config, default_client()).is_err(),
            "expected invalid config to be rejected: {config}"
        );
    }
}

#[tokio::test]
async fn test_ws_logging_rejects_malformed_endpoint_url() {
    let result = WsLogging::new(
        &json!({
            "endpoint_url": "not a valid url"
        }),
        default_client(),
    );
    match result {
        Err(e) => assert!(e.contains("invalid `endpoint_url`")),
        Ok(_) => panic!("Expected malformed endpoint_url to be rejected"),
    }
}

#[tokio::test]
async fn test_ws_logging_rejects_non_ws_scheme() {
    let result = WsLogging::new(
        &json!({
            "endpoint_url": "http://127.0.0.1:9000/logs"
        }),
        default_client(),
    );
    match result {
        Err(e) => assert!(e.contains("ws:// or wss://")),
        Ok(_) => panic!("Expected non-ws endpoint_url to be rejected"),
    }
}

#[tokio::test]
async fn test_ws_logging_rejects_tcp_scheme() {
    let result = WsLogging::new(
        &json!({
            "endpoint_url": "tcp://127.0.0.1:9000/logs"
        }),
        default_client(),
    );
    match result {
        Err(e) => assert!(e.contains("ws:// or wss://")),
        Ok(_) => panic!("Expected tcp scheme to be rejected"),
    }
}

#[tokio::test]
async fn test_ws_logging_rejects_missing_hostname() {
    let result = WsLogging::new(
        &json!({
            "endpoint_url": "ws://"
        }),
        default_client(),
    );
    assert!(result.is_err());
}

#[tokio::test]
async fn test_ws_logging_rejects_empty_authority_endpoint() {
    let result = WsLogging::new(
        &json!({
            "endpoint_url": "ws:///logs"
        }),
        default_client(),
    );
    let err = result.err().expect("empty authority endpoint should fail");
    assert!(
        err.contains("hostname or IP address"),
        "expected hostname validation error, got: {err}"
    );
}

#[tokio::test]
async fn test_ws_logging_log_does_not_panic() {
    let _ws_bucket = ws_bucket_guard().await;
    let plugin = WsLogging::new(
        &json!({
            "endpoint_url": "ws://127.0.0.1:1/unreachable",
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

    // Should not panic — entry goes into channel and is drained
    plugin.log(&summary).await;
}

#[tokio::test]
async fn test_ws_logging_ws_disconnect_does_not_panic() {
    let _ws_bucket = ws_bucket_guard().await;
    let plugin = WsLogging::new(
        &json!({
            "endpoint_url": "ws://127.0.0.1:1/unreachable",
            "batch_size": 1000,
            "flush_interval_ms": 60000,
            "max_retries": 0,
            "buffer_capacity": 1
        }),
        default_client(),
    )
    .unwrap();
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let ctx = test_ws_disconnect_context();

    plugin.on_ws_disconnect(&ctx).await;
    plugin.on_ws_disconnect(&ctx).await;
}

#[tokio::test]
async fn test_ws_logging_ws_disconnect_with_auth_method() {
    let _ws_bucket = ws_bucket_guard().await;
    let plugin = WsLogging::new(
        &json!({
            "endpoint_url": "ws://127.0.0.1:1/unreachable",
            "batch_size": 1000,
            "flush_interval_ms": 60000,
            "max_retries": 0,
            "buffer_capacity": 1
        }),
        default_client(),
    )
    .unwrap();
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let mut ctx = test_ws_disconnect_context();
    ctx.auth_method = Some("jwt_auth");

    plugin.on_ws_disconnect(&ctx).await;
}

#[tokio::test]
async fn test_ws_logging_custom_schema_applies_to_ws_disconnect() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let endpoint = format!("ws://{addr}/logs");
    let (payload_tx, payload_rx) = tokio::sync::oneshot::channel::<String>();

    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let ws = tokio_tungstenite::accept_async(stream)
            .await
            .expect("handshake");
        let (_sink, mut read) = ws.split();
        let payload = match read.next().await {
            Some(Ok(Message::Text(payload))) => payload.to_string(),
            other => panic!("expected text log batch, got {other:?}"),
        };
        let _ = payload_tx.send(payload);
    });

    let plugin = WsLogging::new(
        &json!({
            "endpoint_url": endpoint,
            "batch_size": 1,
            "flush_interval_ms": 100,
            "max_retries": 0,
            "reconnect_delay_ms": 100,
            "buffer_capacity": 16,
            "schema": {
                "summary_type": "http",
                "rename": {
                    "event": "kind",
                    "frames_client_to_backend": "upstream_frames",
                    "direction": "disconnect_direction",
                    "io_side": "failure_side",
                    "connection_id": "stream_ordinal",
                    "handshake_status_code": "upgrade_status"
                },
                "omit": ["frames_backend_to_client", "proxy_name"],
                "order": ["kind", "upstream_frames", "*"],
                "static_fields": { "service": "edge-ws" },
                "derived_fields": [
                    { "name": "record_type", "kind": "summary_kind" },
                    { "name": "outcome", "kind": "outcome" },
                    { "name": "backend_host", "kind": "backend_host" }
                ],
                "metadata": { "mode": "flatten", "prefix": "meta_" }
            }
        }),
        default_client(),
    )
    .expect("build plugin");
    plugin.start_background_tasks().expect("live start");

    plugin.commit_background_tasks();
    let mut ctx = test_ws_disconnect_context();
    ctx.auth_method = Some("jwt_auth");
    ctx.error_class = Some(ErrorClass::ConnectionReset);
    ctx.io_side = Some(StreamIoSide::Write);
    ctx.connection_id = 77;
    plugin.on_ws_disconnect(&ctx).await;

    let payload = await_within("custom-schema disconnect batch", payload_rx)
        .await
        .expect("payload channel closed");
    let batch: serde_json::Value = serde_json::from_str(&payload).expect("valid JSON batch");
    let entry = &batch[0];

    assert_eq!(entry["kind"], "websocket_disconnect");
    assert_eq!(entry["upstream_frames"], 3);
    assert_eq!(entry["bytes_client_to_backend"], 128);
    assert_eq!(entry["bytes_backend_to_client"], 256);
    assert_eq!(entry["timestamp_connected"], "2026-01-01T00:00:00+00:00");
    assert_eq!(entry["timestamp_disconnected"], "2026-01-01T00:00:01+00:00");
    assert_eq!(entry["disconnect_direction"], "client_to_backend");
    assert_eq!(entry["failure_side"], "write");
    assert_eq!(entry["service"], "edge-ws");
    assert_eq!(entry["record_type"], "websocket_disconnect");
    assert_eq!(entry["outcome"], "error");
    assert_eq!(entry["backend_host"], "backend.local");
    assert_eq!(entry["meta_correlation_id"], "cid-123");
    assert_eq!(entry["meta_authorization"], "[REDACTED]");
    assert!(entry.get("event").is_none());
    assert!(entry.get("frames_client_to_backend").is_none());
    assert!(entry.get("frames_backend_to_client").is_none());
    assert!(entry.get("proxy_name").is_none());
    assert!(entry.get("metadata").is_none());
    // Session join key and handshake fields are schema-addressable natives.
    assert_eq!(entry["stream_ordinal"], 77);
    assert_eq!(entry["upgrade_status"], 101);
    assert_eq!(entry["http_method"], "GET");
    assert_eq!(entry["request_path"], "/");
    assert!(entry.get("connection_id").is_none());
    assert!(entry.get("handshake_status_code").is_none());

    drop(plugin);
    let _ = await_within("custom-schema server shutdown", server).await;
}

/// A transformed field that the record carries is emitted transformed, for
/// every transformable field of the disconnect record.
#[tokio::test]
async fn test_ws_logging_schema_transforms_apply_to_every_disconnect_field() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let endpoint = format!("ws://{addr}/logs");
    let (payload_tx, payload_rx) = tokio::sync::oneshot::channel::<String>();

    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let ws = tokio_tungstenite::accept_async(stream)
            .await
            .expect("handshake");
        let (_sink, mut read) = ws.split();
        let payload = match read.next().await {
            Some(Ok(Message::Text(payload))) => payload.to_string(),
            other => panic!("expected text log batch, got {other:?}"),
        };
        let _ = payload_tx.send(payload);
    });

    let carried: Vec<&str> = TRANSFORMABLE_FIELDS
        .iter()
        .copied()
        .filter(|name| WS_DISCONNECT_FIELDS.iter().any(|f| f.name == *name))
        .collect();
    assert!(carried.contains(&"request_path"));
    let transforms: serde_json::Map<String, serde_json::Value> = carried
        .iter()
        .map(|name| {
            (
                name.to_string(),
                json!({ "type": "truncate", "max_bytes": 3 }),
            )
        })
        .collect();

    let plugin = WsLogging::new(
        &json!({
            "endpoint_url": endpoint,
            "batch_size": 1,
            "flush_interval_ms": 100,
            "max_retries": 0,
            "reconnect_delay_ms": 100,
            "buffer_capacity": 16,
            "schema": { "summary_type": "http", "transforms": transforms }
        }),
        default_client(),
    )
    .expect("build plugin");
    plugin.start_background_tasks().expect("live start");

    plugin.commit_background_tasks();
    let mut ctx = test_ws_disconnect_context();
    ctx.request_path = "/chat/rooms/7".to_string();
    plugin.on_ws_disconnect(&ctx).await;

    let payload = await_within("transformed disconnect batch", payload_rx)
        .await
        .expect("payload channel closed");
    let batch: serde_json::Value = serde_json::from_str(&payload).expect("valid JSON batch");
    let entry = &batch[0];
    for name in &carried {
        let value = entry[*name]
            .as_str()
            .unwrap_or_else(|| panic!("`{name}` is missing from the transformed record"));
        assert_eq!(value.len(), 3, "`{name}` was not truncated: {value}");
    }
    assert_eq!(entry["request_path"], "/ch");
    assert_eq!(entry["client_ip"], "127");

    drop(plugin);
    let _ = await_within("transformed disconnect server shutdown", server).await;
}

#[tokio::test]
async fn test_ws_logging_stream_disconnect_does_not_panic() {
    let _ws_bucket = ws_bucket_guard().await;
    let plugin = WsLogging::new(
        &json!({
            "endpoint_url": "ws://127.0.0.1:1/unreachable",
            "batch_size": 1000,
            "flush_interval_ms": 60000,
            "max_retries": 0,
            "buffer_capacity": 1
        }),
        default_client(),
    )
    .unwrap();
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let summary = create_test_stream_transaction_summary();

    plugin.on_stream_disconnect(&summary).await;
    plugin.on_stream_disconnect(&summary).await;
}

#[tokio::test]
async fn test_ws_logging_unreachable_endpoint_does_not_panic() {
    let _ws_bucket = ws_bucket_guard().await;
    let plugin = WsLogging::new(
        &json!({
            "endpoint_url": "ws://127.0.0.1:1/unreachable",
            "batch_size": 1,
            "flush_interval_ms": 100,
            "max_retries": 0,
            "reconnect_delay_ms": 100
        }),
        default_client(),
    )
    .unwrap();
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let summary = create_test_transaction_summary();

    plugin.log(&summary).await;

    // Give the background flush task time to attempt delivery
    tokio::time::sleep(tokio::time::Duration::from_millis(500)).await;
}

#[tokio::test]
async fn test_ws_logging_default_lifecycle_phases() {
    let plugin = WsLogging::new(
        &json!({
            "endpoint_url": "ws://127.0.0.1:1/unreachable"
        }),
        default_client(),
    )
    .unwrap();

    let mut ctx = create_test_context();
    let consumer_index = ferrum_edge::ConsumerIndex::new(&[]);

    let result = plugin.on_request_received(&mut ctx).await;
    assert!(matches!(result, PluginResult::Continue));

    let result = plugin.authenticate(&mut ctx, &consumer_index).await;
    assert!(matches!(result, PluginResult::Continue));

    let result = plugin.authorize(&mut ctx).await;
    assert!(matches!(result, PluginResult::Continue));

    let mut headers = std::collections::HashMap::new();
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert!(matches!(result, PluginResult::Continue));

    let result = plugin.after_proxy(&mut ctx, 200, &mut headers).await;
    assert!(matches!(result, PluginResult::Continue));
}

#[tokio::test]
async fn test_ws_logging_batch_config_defaults() {
    let plugin = WsLogging::new(
        &json!({
            "endpoint_url": "ws://localhost:9300/logs"
        }),
        default_client(),
    )
    .unwrap();
    assert_eq!(plugin.name(), "ws_logging");
}

#[tokio::test]
async fn test_ws_logging_custom_batch_config() {
    let plugin = WsLogging::new(
        &json!({
            "endpoint_url": "ws://localhost:9300/logs",
            "batch_size": 100,
            "flush_interval_ms": 5000,
            "max_retries": 5,
            "retry_delay_ms": 2000,
            "reconnect_delay_ms": 10000,
            "buffer_capacity": 50000
        }),
        default_client(),
    )
    .unwrap();
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    assert_eq!(plugin.name(), "ws_logging");
}

#[tokio::test]
async fn test_ws_logging_buffer_accepts_multiple_entries() {
    let _ws_bucket = ws_bucket_guard().await;
    let plugin = WsLogging::new(
        &json!({
            "endpoint_url": "ws://127.0.0.1:1/unreachable",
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
async fn test_ws_logging_buffer_full_drops_gracefully() {
    let _ws_bucket = ws_bucket_guard().await;
    let plugin = WsLogging::new(
        &json!({
            "endpoint_url": "ws://127.0.0.1:1/unreachable",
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

// ============================================================================
// Drain-task regression tests (PR 852 follow-up)
//
// The plugin spawns a background task that drains the WebSocket read half so
// `tokio_tungstenite` can service Ping / Pong / server-initiated Close frames
// internally. Two invariants are tested here:
//
// 1. While the connection is alive, server-issued Pings receive a Pong back —
//    if they didn't, the server's keepalive would tear the connection down.
// 2. When the plugin is dropped, the underlying TCP stream is released
//    promptly. `futures_util::stream::split` keeps the underlying
//    `WebSocketStream` alive via a `BiLock` while either half lives, so
//    aborting the drain task on connection drop is what releases the read
//    half. Without that abort, the server-side socket would linger until the
//    OS keepalive timer fired (minutes-to-hours).
// ============================================================================

/// Wait for a tokio task with a small budget, panicking with the supplied
/// label if the future doesn't complete in time.
async fn await_within<F: std::future::Future>(label: &str, fut: F) -> F::Output {
    match tokio::time::timeout(Duration::from_secs(5), fut).await {
        Ok(v) => v,
        Err(_) => panic!("timed out waiting for {label}"),
    }
}

#[tokio::test]
async fn test_ws_logging_drain_task_replies_to_server_ping() {
    // Server: accept one connection, send a Ping, wait for the Pong reply.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let endpoint = format!("ws://{addr}/logs");

    let (pong_tx, pong_rx) = tokio::sync::oneshot::channel::<Vec<u8>>();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let ws = tokio_tungstenite::accept_async(stream)
            .await
            .expect("handshake");
        let (mut sink, mut read) = ws.split();

        // First inbound message is the log batch from the plugin — drop it.
        let _ = read.next().await;

        // Ask the client to keep the connection alive.
        sink.send(Message::Ping(b"ferrum-keepalive".to_vec().into()))
            .await
            .expect("send Ping");

        // The drain task should respond with a Pong carrying the same
        // payload. Anything else (or `None` / `Err`) means the read half
        // wasn't being polled.
        while let Some(msg) = read.next().await {
            if let Ok(Message::Pong(data)) = msg {
                let _ = pong_tx.send(data.to_vec());
                return;
            }
        }
    });

    let plugin = WsLogging::new(
        &json!({
            "endpoint_url": endpoint,
            "batch_size": 1,
            "flush_interval_ms": 100,
            "max_retries": 0,
            "reconnect_delay_ms": 100,
            "buffer_capacity": 16,
        }),
        default_client(),
    )
    .expect("build plugin");
    plugin.start_background_tasks().expect("live start");

    plugin.commit_background_tasks();
    // Trigger the first flush so the connection is established.
    plugin.log(&create_test_transaction_summary()).await;

    let pong = await_within("server Pong", pong_rx)
        .await
        .expect("Pong channel closed without a reply");
    assert_eq!(pong, b"ferrum-keepalive");

    drop(plugin);
    let _ = await_within("server shutdown", server).await;
}

#[tokio::test]
async fn test_ws_logging_drop_releases_underlying_stream() {
    // Server: accept the connection, wait for the first log frame, then sit
    // quietly with no further traffic. If the plugin's drain task is
    // properly aborted on drop, the read side returns `None` (EOF) almost
    // immediately. If the drain task lingers, the underlying TCP stream
    // stays alive via `BiLock` and the server's `read.next()` blocks until
    // the OS keepalive fires — well past the 5-second budget below.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let endpoint = format!("ws://{addr}/logs");

    let (eof_tx, eof_rx) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let ws = tokio_tungstenite::accept_async(stream)
            .await
            .expect("handshake");
        let (_sink, mut read) = ws.split();

        // Drain everything the client sends. The plugin only writes one
        // batch then is dropped — so `read.next()` should observe EOF /
        // Close shortly after `drop(plugin)`.
        while let Some(msg) = read.next().await {
            if matches!(msg, Ok(Message::Close(_))) {
                break;
            }
            if msg.is_err() {
                break;
            }
        }
        let _ = eof_tx.send(());
    });

    let plugin = WsLogging::new(
        &json!({
            "endpoint_url": endpoint,
            "batch_size": 1,
            "flush_interval_ms": 100,
            "max_retries": 0,
            "reconnect_delay_ms": 100,
            "buffer_capacity": 16,
        }),
        default_client(),
    )
    .expect("build plugin");
    plugin.start_background_tasks().expect("live start");

    plugin.commit_background_tasks();
    plugin.log(&create_test_transaction_summary()).await;

    // Give the flush loop a moment to actually deliver the batch so we know
    // the connection is established before we drop the plugin.
    tokio::time::sleep(Duration::from_millis(200)).await;

    drop(plugin);

    // Without the abort-on-drop fix the drain task would keep polling and
    // hold the read half alive via `BiLock`, so the server's stream would
    // not see EOF and this would time out.
    await_within("server EOF after plugin drop", eof_rx)
        .await
        .expect("server task ended without signalling EOF");
    let _ = await_within("server shutdown", server).await;
}

#[tokio::test]
async fn test_ws_logging_reconnects_after_server_close() {
    // Server: accept two connections sequentially. The first connection's
    // TCP stream is dropped immediately after the initial frame is read —
    // simulating a broken-pipe scenario. The plugin's next `send` errors,
    // which clears `Option<WsConnection>` (aborting the drain task in the
    // process) and the reconnect path establishes connection #2.
    //
    // This exercises the send-failure → reconnect path with the new
    // connection wrapper end-to-end: if the wrapper's Drop misbehaved or
    // the abort-handle plumbing was wrong, either the first reconnect
    // would hang on the lingering drain task or the second accept would
    // never arrive.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let endpoint = format!("ws://{addr}/logs");

    let (second_tx, second_rx) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        // First connection: read one frame, then yank the socket out from
        // under the WebSocket layer. The client's next write will surface
        // an I/O error (broken pipe / connection reset).
        let (stream, _) = listener.accept().await.expect("accept #1");
        let ws = tokio_tungstenite::accept_async(stream)
            .await
            .expect("handshake #1");
        let (sink, mut read) = ws.split();
        let _ = read.next().await;
        drop(sink);
        drop(read);

        // Second connection: just notify and drain.
        let (stream, _) = listener.accept().await.expect("accept #2");
        let ws = tokio_tungstenite::accept_async(stream)
            .await
            .expect("handshake #2");
        let _ = second_tx.send(());
        let (_sink, mut read) = ws.split();
        while let Some(msg) = read.next().await {
            if matches!(msg, Ok(Message::Close(_))) || msg.is_err() {
                break;
            }
        }
    });

    let plugin = WsLogging::new(
        &json!({
            "endpoint_url": endpoint,
            "batch_size": 1,
            "flush_interval_ms": 100,
            "max_retries": 2,
            "retry_delay_ms": 50,
            "reconnect_delay_ms": 50,
            "buffer_capacity": 16,
        }),
        default_client(),
    )
    .expect("build plugin");
    plugin.start_background_tasks().expect("live start");

    plugin.commit_background_tasks();
    // First entry establishes connection #1.
    plugin.log(&create_test_transaction_summary()).await;
    // Wait long enough for the server to read the first frame and drop the
    // socket so the next send observes broken pipe.
    tokio::time::sleep(Duration::from_millis(500)).await;
    // Pump entries until the reconnect path runs. The first send after the
    // server drop fails (closing the stale connection), and the retry
    // budget then connects to the second listener.
    for _ in 0..5 {
        plugin.log(&create_test_transaction_summary()).await;
        // Pace above the admitted flush interval so reconnect attempts can flush.
        tokio::time::sleep(Duration::from_millis(150)).await;
    }

    await_within("second accept", second_rx)
        .await
        .expect("plugin did not reconnect to the second listener");

    drop(plugin);
    let _ = tokio::time::timeout(Duration::from_secs(2), server).await;
}

#[tokio::test]
async fn test_ws_logging_native_disconnect_preserves_bytes_and_timestamps() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let endpoint = format!("ws://{addr}/logs");
    let (payload_tx, payload_rx) = tokio::sync::oneshot::channel::<String>();

    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let ws = tokio_tungstenite::accept_async(stream)
            .await
            .expect("handshake");
        let (_sink, mut read) = ws.split();
        let payload = match read.next().await {
            Some(Ok(Message::Text(payload))) => payload.to_string(),
            other => panic!("expected text log batch, got {other:?}"),
        };
        let _ = payload_tx.send(payload);
    });

    let plugin = WsLogging::new(
        &json!({
            "endpoint_url": endpoint,
            "batch_size": 1,
            "flush_interval_ms": 100,
            "max_retries": 0,
            "reconnect_delay_ms": 100,
            "buffer_capacity": 16,
        }),
        default_client(),
    )
    .expect("build plugin");
    plugin.start_background_tasks().expect("live start");

    plugin.commit_background_tasks();
    let mut ctx = test_ws_disconnect_context();
    ctx.frames_client_to_backend = 0;
    ctx.frames_backend_to_client = 0;
    ctx.bytes_client_to_backend = 4096;
    ctx.bytes_backend_to_client = 8192;
    ctx.timestamp_connected = "2026-07-20T12:00:00+00:00".to_string();
    ctx.timestamp_disconnected = "2026-07-20T12:00:05+00:00".to_string();
    // An HTTP/3 Extended CONNECT session: the disconnect record must repeat
    // the handshake method/status/original path and carry the session ID
    // `ws_frame_logging` frame events use.
    ctx.http_method = "CONNECT".to_string();
    ctx.request_path = "/chat".to_string();
    ctx.handshake_status_code = 200;
    ctx.connection_id = 4242;
    plugin.on_ws_disconnect(&ctx).await;

    let payload = await_within("native disconnect batch", payload_rx)
        .await
        .expect("payload channel closed");
    let batch: serde_json::Value = serde_json::from_str(&payload).expect("valid JSON batch");
    let entry = &batch[0];
    assert_eq!(entry["event"], "websocket_disconnect");
    assert_eq!(entry["frames_client_to_backend"], 0);
    assert_eq!(entry["frames_backend_to_client"], 0);
    assert_eq!(entry["bytes_client_to_backend"], 4096);
    assert_eq!(entry["bytes_backend_to_client"], 8192);
    assert_eq!(entry["timestamp_connected"], "2026-07-20T12:00:00+00:00");
    assert_eq!(entry["timestamp_disconnected"], "2026-07-20T12:00:05+00:00");
    assert_eq!(entry["http_method"], "CONNECT");
    assert_eq!(entry["request_path"], "/chat");
    assert_eq!(entry["handshake_status_code"], 200);
    assert_eq!(entry["connection_id"], 4242);

    drop(plugin);
    let _ = await_within("native disconnect server shutdown", server).await;
}

#[tokio::test]
async fn test_ws_logging_connect_timeout_against_silent_tcp_peer() {
    let _ws_bucket = ws_bucket_guard().await;
    // Accept TCP but never complete the WebSocket Upgrade. Establishment must
    // fail within connect_timeout_ms; a later accept proves the delivery worker
    // recovered enough to keep making queue progress.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let endpoint = format!("ws://{addr}/logs");
    let (first_tx, first_rx) = tokio::sync::oneshot::channel::<()>();
    let (retry_tx, retry_rx) = tokio::sync::oneshot::channel::<()>();

    let server = tokio::spawn(async move {
        // First TCP accept: hold the socket open without speaking Upgrade.
        let (stream1, _) = listener.accept().await.expect("accept #1");
        let _ = first_tx.send(());
        let hold = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(30)).await;
            drop(stream1);
        });

        // Second accept is the observable recovery signal: establishment timed
        // out and the worker advanced into another connect attempt.
        let (stream2, _) = listener.accept().await.expect("accept #2");
        let _ = retry_tx.send(());
        hold.abort();
        drop(stream2);
        // Absorb any further reconnect attempts without racing test teardown.
        while listener.accept().await.is_ok() {}
    });

    let plugin = WsLogging::new(
        &json!({
            "endpoint_url": endpoint,
            "batch_size": 1,
            "flush_interval_ms": 100,
            "max_retries": 1,
            "retry_delay_ms": 50,
            "reconnect_delay_ms": 50,
            "connect_timeout_ms": 200,
            "buffer_capacity": 16,
        }),
        default_client(),
    )
    .expect("build plugin");
    plugin.start_background_tasks().expect("live start");

    plugin.commit_background_tasks();
    plugin.log(&create_test_transaction_summary()).await;
    await_within("silent TCP first accept", first_rx)
        .await
        .expect("peer never accepted TCP");
    await_within("silent TCP retry accept after connect_timeout", retry_rx)
        .await
        .expect("worker did not retry after Upgrade-phase connect timeout");

    // Another enqueue after bounded establishment failure proves the flush
    // loop is still consuming the queue (not permanently wedged on Upgrade).
    plugin.log(&create_test_transaction_summary()).await;
    tokio::time::sleep(Duration::from_millis(200)).await;

    drop(plugin);
    server.abort();
}

#[tokio::test]
async fn test_ws_logging_write_timeout_against_slow_reader_then_recovers() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    // Set this on the listener before the TCP handshake so accepted sockets
    // inherit a small receive window. Hosted runners otherwise autotune
    // loopback buffers into the multi-MiB range and never exert backpressure.
    socket2::SockRef::from(&listener)
        .set_recv_buffer_size(8 * 1024)
        .expect("cap slow-peer SO_RCVBUF");
    let addr = listener.local_addr().expect("local_addr");
    let endpoint = format!("ws://{addr}/logs");
    let (second_tx, second_rx) = tokio::sync::oneshot::channel::<String>();

    let server = tokio::spawn(async move {
        // First connection: handshake then stop reading so write buffers fill
        // and write_timeout_ms fires on the client.
        let (stream, _) = listener.accept().await.expect("accept #1");
        let ws = tokio_tungstenite::accept_async(stream)
            .await
            .expect("handshake #1");
        let (_sink, _read) = ws.split();
        let stall = tokio::spawn(async {
            tokio::time::sleep(Duration::from_secs(30)).await;
        });

        // Second connection: read the recovered batch after reconnect.
        let (stream, _) = listener.accept().await.expect("accept #2");
        let ws = tokio_tungstenite::accept_async(stream)
            .await
            .expect("handshake #2");
        let (_sink, mut read) = ws.split();
        let payload = match read.next().await {
            Some(Ok(Message::Text(payload))) => payload.to_string(),
            other => panic!("expected recovered text batch, got {other:?}"),
        };
        let _ = second_tx.send(payload);
        stall.abort();
    });

    let plugin = WsLogging::new(
        &json!({
            "endpoint_url": endpoint,
            "batch_size": 16,
            "flush_interval_ms": 100,
            "max_retries": 3,
            "retry_delay_ms": 50,
            "reconnect_delay_ms": 50,
            "write_timeout_ms": 200,
            "connect_timeout_ms": 1000,
            "max_entry_bytes": 1_048_576,
            "buffer_capacity": 64,
        }),
        default_client(),
    )
    .expect("build plugin");
    plugin.start_background_tasks().expect("live start");

    plugin.commit_background_tasks();
    // Build one roughly 14 MiB batch against the capped, non-reading peer. The
    // frame exceeds the hosted Linux sender's kernel buffering, so the send
    // must block long enough for the production write timeout to invalidate
    // connection #1; the retry is the only path that can establish #2.
    let mut summary = create_test_transaction_summary();
    summary.request_path = format!("/{}", "x".repeat(900_000));
    for _ in 0..16 {
        plugin.log(&summary).await;
    }

    let payload = await_within("recovered batch after write timeout", second_rx)
        .await
        .expect("plugin did not recover onto a fresh connection");
    let batch: serde_json::Value = serde_json::from_str(&payload).expect("valid JSON");
    assert!(batch.as_array().is_some_and(|a| !a.is_empty()));

    drop(plugin);
    let _ = tokio::time::timeout(Duration::from_secs(2), server).await;
}

#[tokio::test]
async fn test_ws_logging_application_frame_invalidates_and_reconnects() {
    let _ws_bucket = ws_bucket_guard().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let endpoint = format!("ws://{addr}/logs");
    let (second_tx, second_rx) = tokio::sync::oneshot::channel::<()>();
    let (pong_tx, pong_rx) = tokio::sync::oneshot::channel::<Vec<u8>>();

    let server = tokio::spawn(async move {
        // Generation 1: Text application ack. Keep the socket open so a hard
        // TCP close cannot be mistaken for the invalidation signal; only the
        // drain-completion path may cause a prompt reconnect.
        let stale_gen1 = {
            let (stream, _) = listener.accept().await.expect("accept #1");
            let ws = tokio_tungstenite::accept_async(stream)
                .await
                .expect("handshake #1");
            let (mut sink, mut read) = ws.split();
            let _ = read.next().await;
            sink.send(Message::Text("ack".into()))
                .await
                .expect("send ack");
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(30)).await;
                drop(sink);
                drop(read);
            })
        };

        // Generation 2: after Text-ack invalidation/reconnect, Ping must get a Pong.
        let (stream, _) = listener.accept().await.expect("accept #2");
        let ws = tokio_tungstenite::accept_async(stream)
            .await
            .expect("handshake #2");
        let (mut sink, mut read) = ws.split();
        let _ = second_tx.send(());
        let _ = read.next().await;
        sink.send(Message::Ping(b"alive".to_vec().into()))
            .await
            .expect("send Ping");
        while let Some(msg) = read.next().await {
            if let Ok(Message::Pong(data)) = msg {
                let _ = pong_tx.send(data.to_vec());
                break;
            }
        }

        stale_gen1.abort();
    });

    let plugin = WsLogging::new(
        &json!({
            "endpoint_url": endpoint,
            "batch_size": 1,
            "flush_interval_ms": 100,
            "max_retries": 2,
            "retry_delay_ms": 50,
            "reconnect_delay_ms": 50,
            "buffer_capacity": 16,
        }),
        default_client(),
    )
    .expect("build plugin");
    plugin.start_background_tasks().expect("live start");

    plugin.commit_background_tasks();
    // Establish gen1 (Text ack), then pump until gen2 appears while gen1 stays
    // physically open. Reconnect must be driven by drain-completion notification.
    plugin.log(&create_test_transaction_summary()).await;
    for _ in 0..6 {
        plugin.log(&create_test_transaction_summary()).await;
        // Pace above the admitted flush interval so reconnect attempts can flush.
        tokio::time::sleep(Duration::from_millis(120)).await;
    }

    await_within("reconnect after application frame", second_rx)
        .await
        .expect("plugin did not reconnect after Text acknowledgement");
    let pong = await_within("Pong on fresh connection", pong_rx)
        .await
        .expect("fresh connection did not answer Ping");
    assert_eq!(pong, b"alive");

    drop(plugin);
    let _ = tokio::time::timeout(Duration::from_secs(2), server).await;
}

#[tokio::test]
async fn test_ws_logging_connect_timeout_against_silent_tls_peer() {
    let _ws_bucket = ws_bucket_guard().await;
    // WSS peer accepts TCP but withholds TLS handshake progress. The same
    // connect_timeout_ms bound must cover the TLS phase; a later accept proves
    // the delivery worker recovered enough to keep making queue progress.
    let _ = rustls::crypto::CryptoProvider::install_default(crate::ring_provider::provider());

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let endpoint = format!("wss://{addr}/logs");
    let (first_tx, first_rx) = tokio::sync::oneshot::channel::<()>();
    let (retry_tx, retry_rx) = tokio::sync::oneshot::channel::<()>();

    let server = tokio::spawn(async move {
        // First TCP accept: hold the socket open without speaking TLS.
        let (stream1, _) = listener.accept().await.expect("accept #1");
        let _ = first_tx.send(());
        let hold = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(30)).await;
            drop(stream1);
        });

        // Second accept is the observable recovery signal: establishment timed
        // out and the worker advanced into another connect attempt.
        let (stream2, _) = listener.accept().await.expect("accept #2");
        let _ = retry_tx.send(());
        hold.abort();
        drop(stream2);
        // Absorb any further reconnect attempts without racing test teardown.
        while listener.accept().await.is_ok() {}
    });

    let plugin = WsLogging::new(
        &json!({
            "endpoint_url": endpoint,
            "batch_size": 1,
            "flush_interval_ms": 100,
            "max_retries": 1,
            "retry_delay_ms": 50,
            "reconnect_delay_ms": 50,
            "connect_timeout_ms": 200,
            "buffer_capacity": 16,
        }),
        default_client(),
    )
    .expect("build plugin");
    plugin.start_background_tasks().expect("live start");

    plugin.commit_background_tasks();
    plugin.log(&create_test_transaction_summary()).await;
    await_within("silent TLS first accept", first_rx)
        .await
        .expect("TLS-silent peer never accepted TCP");
    await_within("silent TLS retry accept after connect_timeout", retry_rx)
        .await
        .expect("worker did not retry after TLS-phase connect timeout");

    // Another enqueue after bounded establishment failure proves the flush
    // loop is still consuming the queue (not permanently wedged on TLS).
    plugin.log(&create_test_transaction_summary()).await;
    tokio::time::sleep(Duration::from_millis(200)).await;

    drop(plugin);
    server.abort();
}

#[tokio::test]
async fn test_ws_logging_binary_and_repeated_ack_generations() {
    let _ws_bucket = ws_bucket_guard().await;
    // Extend beyond a single Text acknowledgement: Binary then Text acks across
    // reconnect generations, with a stale first socket kept alive server-side,
    // then Ping/Pong + Close on the latest generation. Proves delivery keeps
    // moving and control-frame ownership stays on the selected generation.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let endpoint = format!("ws://{addr}/logs");
    let (gen2_tx, gen2_rx) = tokio::sync::oneshot::channel::<()>();
    let (gen3_tx, gen3_rx) = tokio::sync::oneshot::channel::<()>();
    let (pong_tx, pong_rx) = tokio::sync::oneshot::channel::<Vec<u8>>();
    let (close_tx, close_rx) = tokio::sync::oneshot::channel::<()>();

    let server = tokio::spawn(async move {
        // Generation 1: Binary application ack. Keep the socket open so a hard
        // TCP close cannot be mistaken for the invalidation signal.
        let stale_gen1 = {
            let (stream, _) = listener.accept().await.expect("accept #1");
            let ws = tokio_tungstenite::accept_async(stream)
                .await
                .expect("handshake #1");
            let (mut sink, mut read) = ws.split();
            let _ = read.next().await;
            sink.send(Message::Binary(b"ack-bin".to_vec().into()))
                .await
                .expect("send Binary ack");
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(30)).await;
                drop(sink);
                drop(read);
            })
        };

        // Generation 2: Text ack on the next reconnect generation.
        let stale_gen2 = {
            let (stream, _) = listener.accept().await.expect("accept #2");
            let _ = gen2_tx.send(());
            let ws = tokio_tungstenite::accept_async(stream)
                .await
                .expect("handshake #2");
            let (mut sink, mut read) = ws.split();
            let _ = read.next().await;
            sink.send(Message::Text("ack-text".into()))
                .await
                .expect("send Text ack");
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(30)).await;
                drop(sink);
                drop(read);
            })
        };

        // Generation 3: fresh drain must answer Ping and observe Close.
        {
            let (stream, _) = listener.accept().await.expect("accept #3");
            let _ = gen3_tx.send(());
            let ws = tokio_tungstenite::accept_async(stream)
                .await
                .expect("handshake #3");
            let (mut sink, mut read) = ws.split();
            let _ = read.next().await;
            sink.send(Message::Ping(b"gen3-alive".to_vec().into()))
                .await
                .expect("send Ping on gen3");
            let mut pong_tx = Some(pong_tx);
            while let Some(msg) = read.next().await {
                match msg {
                    Ok(Message::Pong(data)) => {
                        if let Some(pong_tx) = pong_tx.take() {
                            let _ = pong_tx.send(data.to_vec());
                            let _ = sink.send(Message::Close(None)).await;
                        }
                    }
                    Ok(Message::Close(_)) | Err(_) => {
                        let _ = close_tx.send(());
                        break;
                    }
                    _ => {}
                }
            }
        }

        stale_gen1.abort();
        stale_gen2.abort();
    });

    let plugin = WsLogging::new(
        &json!({
            "endpoint_url": endpoint,
            "batch_size": 1,
            "flush_interval_ms": 100,
            "max_retries": 2,
            "retry_delay_ms": 50,
            "reconnect_delay_ms": 50,
            "buffer_capacity": 32,
        }),
        default_client(),
    )
    .expect("build plugin");
    plugin.start_background_tasks().expect("live start");

    plugin.commit_background_tasks();
    // Establish gen1 (Binary ack), then pump until gen2 appears.
    plugin.log(&create_test_transaction_summary()).await;
    for _ in 0..6 {
        plugin.log(&create_test_transaction_summary()).await;
        tokio::time::sleep(Duration::from_millis(120)).await;
    }
    await_within("reconnect generation #2 after Binary ack", gen2_rx)
        .await
        .expect("plugin did not reconnect after Binary acknowledgement");

    // Pump again across the Text-ack invalidation until gen3 appears.
    for _ in 0..6 {
        plugin.log(&create_test_transaction_summary()).await;
        tokio::time::sleep(Duration::from_millis(120)).await;
    }
    await_within("reconnect generation #3 after repeated acks", gen3_rx)
        .await
        .expect("plugin stopped delivering across repeated ack generations");

    let pong = await_within("Pong on generation #3", pong_rx)
        .await
        .expect("latest generation did not answer Ping");
    assert_eq!(pong, b"gen3-alive");
    await_within("Close observed on generation #3", close_rx)
        .await
        .expect("latest generation did not observe server Close");

    drop(plugin);
    let _ = tokio::time::timeout(Duration::from_secs(2), server).await;
}

#[tokio::test(flavor = "current_thread")]
async fn test_ws_logging_diagnostics_redact_endpoint_path_and_query() {
    let _ws_bucket = ws_bucket_guard().await;
    let (writer, guard) = super::plugin_utils::capture_logs();

    let path_secret = "path-token-secret-canary";
    let query_secret = "query-token-secret-canary";
    let plugin = WsLogging::new(
        &json!({
            "endpoint_url": format!(
                "ws://127.0.0.1:1/{path_secret}/ingest?stream={query_secret}"
            ),
            "batch_size": 1,
            "flush_interval_ms": 100,
            "max_retries": 0,
            "reconnect_delay_ms": 50,
            "connect_timeout_ms": 100,
        }),
        default_client(),
    )
    .expect("build plugin");
    plugin.start_background_tasks().expect("live start");

    plugin.commit_background_tasks();
    plugin.log(&create_test_transaction_summary()).await;
    // Poll long enough for admitted flush_interval_ms plus connect_timeout_ms.
    for _ in 0..150 {
        let logs = writer.contents();
        if logs.contains("failed to connect") || logs.contains("connect timeout") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    drop(plugin);
    drop(guard);

    let logs = writer.contents();
    assert!(
        logs.contains("ws://127.0.0.1:1/redacted") || logs.contains("/redacted"),
        "expected redacted endpoint form in diagnostics: {logs}"
    );
    assert!(
        !logs.contains(path_secret),
        "path credential leaked in diagnostics: {logs}"
    );
    assert!(
        !logs.contains(query_secret),
        "query credential leaked in diagnostics: {logs}"
    );
}

#[tokio::test]
async fn test_ws_logging_accepts_timeout_and_budget_config() {
    let plugin = WsLogging::new(
        &json!({
            "endpoint_url": "ws://localhost:9300/logs",
            "connect_timeout_ms": 2500,
            "write_timeout_ms": 2500,
            "max_entry_bytes": 8192,
            "buffer_max_bytes": 65536,
            "buffer_capacity": 128,
        }),
        default_client(),
    )
    .expect("valid timeout/budget config");
    assert_eq!(plugin.name(), "ws_logging");
}

// ---------------------------------------------------------------------------
// Backend egress policy enforcement on the direct WebSocket dial path
// (GHSA-mp2j-gjfp-2vm8). `ws_logging` dials outside the shared reqwest client,
// so every connection and reconnection must resolve fresh, screen the answer,
// and dial only screened addresses — while keeping the configured hostname as
// the TLS SNI / WebSocket `Host` authority.
// ---------------------------------------------------------------------------

/// A plugin HTTP client whose DNS cache resolves `overrides` to fixed
/// addresses and which carries `policy` as its backend egress policy. Lets a
/// test control exactly what a hostname resolves to at dial time.
fn client_with_dns_overrides(
    overrides: &[(&str, &str)],
    policy: ferrum_edge::config::BackendEgressPolicy,
) -> PluginHttpClient {
    let dns_cache = ferrum_edge::dns::DnsCache::new(ferrum_edge::dns::DnsConfig {
        global_overrides: overrides
            .iter()
            .map(|(host, ip)| ((*host).to_string(), (*ip).to_string()))
            .collect(),
        backend_allow_ips: policy.clone(),
        ..ferrum_edge::dns::DnsConfig::default()
    });
    PluginHttpClient::new(
        &ferrum_edge::config::PoolConfig::default(),
        dns_cache,
        1000,
        0,
        100,
        false,
        None,
        Arc::new(Vec::new()),
        "default",
        policy,
        Arc::new(Vec::new()),
        0,
    )
}

fn unrestricted_policy() -> ferrum_edge::config::BackendEgressPolicy {
    ferrum_edge::config::BackendEgressPolicy::unrestricted()
}

/// Production default: `both` + dangerous-range baseline, so link-local /
/// cloud-metadata addresses are denied while loopback stays reachable.
fn default_production_policy() -> ferrum_edge::config::BackendEgressPolicy {
    ferrum_edge::config::BackendEgressPolicy::from_env(
        ferrum_edge::config::BackendAllowIps::Both,
        "",
        "",
        true,
    )
    .expect("valid default egress policy")
}

// tokio-tungstenite's header callback requires its concrete ErrorResponse;
// the test cannot box that error without changing the callback contract.
#[allow(clippy::result_large_err)]
#[tokio::test]
async fn ws_logging_hostname_endpoint_keeps_original_authority_over_screened_dial() {
    // The socket is opened against the screened IPv4 address, but the
    // WebSocket request must still carry the configured hostname — that is the
    // value tungstenite also derives TLS SNI from on `wss://`.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let port = addr.port();
    let endpoint = format!("ws://sink.ferrum.test:{port}/logs");
    let (host_tx, host_rx) = tokio::sync::oneshot::channel::<String>();

    let server = tokio::spawn(async move {
        use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
        let (stream, _) = listener.accept().await.expect("accept");
        let capture = move |req: &Request, res: Response| -> Result<Response, ErrorResponse> {
            let host = req
                .headers()
                .get("host")
                .and_then(|value| value.to_str().ok())
                .unwrap_or_default()
                .to_string();
            let _ = host_tx.send(host);
            Ok(res)
        };
        let ws = tokio_tungstenite::accept_hdr_async(stream, capture)
            .await
            .expect("handshake");
        let (_sink, mut read) = ws.split();
        let _ = read.next().await;
    });

    let plugin = WsLogging::new(
        &json!({
            "endpoint_url": endpoint,
            "batch_size": 1,
            "flush_interval_ms": 100,
            "max_retries": 0,
            "reconnect_delay_ms": 100,
            "buffer_capacity": 16
        }),
        client_with_dns_overrides(&[("sink.ferrum.test", "127.0.0.1")], unrestricted_policy()),
    )
    .expect("build plugin");
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    plugin.log(&create_test_transaction_summary()).await;

    let host = await_within("captured Host header", host_rx)
        .await
        .expect("host channel closed");
    assert_eq!(
        host,
        format!("sink.ferrum.test:{port}"),
        "the configured hostname must remain the WebSocket authority / TLS SNI identity"
    );

    drop(plugin);
    let _ = await_within("authority server shutdown", server).await;
}

#[tokio::test]
async fn ws_logging_refuses_dial_when_hostname_resolves_to_denied_ipv4() {
    let _ws_bucket = ws_bucket_guard().await;
    // The endpoint hostname is allowed at admission (it is not a literal), but
    // at dial time it resolves to the cloud-metadata address, which the default
    // production policy denies. No socket may be opened.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let accepted_clone = accepted.clone();
    let server = tokio::spawn(async move {
        while listener.accept().await.is_ok() {
            accepted_clone.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    });

    let plugin = WsLogging::new(
        &json!({
            "endpoint_url": format!("ws://rebind.ferrum.test:{}/logs", addr.port()),
            "batch_size": 1,
            "flush_interval_ms": 100,
            "max_retries": 0,
            "reconnect_delay_ms": 50,
            "buffer_capacity": 16
        }),
        client_with_dns_overrides(
            &[("rebind.ferrum.test", "169.254.169.254")],
            default_production_policy(),
        ),
    )
    .expect("build plugin");
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    plugin.log(&create_test_transaction_summary()).await;

    // Long enough for several reconnect cycles; every one must be refused.
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(
        accepted.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "a denied resolved address must never be dialed, on the first attempt or any reconnect"
    );

    drop(plugin);
    server.abort();
}

#[tokio::test]
async fn ws_logging_refuses_dial_when_hostname_resolves_to_denied_ipv6() {
    let _ws_bucket = ws_bucket_guard().await;
    // IPv6 parity: the AWS IPv6 instance-metadata host is in the dangerous
    // baseline and must be refused the same way as its IPv4 counterpart.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let accepted_clone = accepted.clone();
    let server = tokio::spawn(async move {
        while listener.accept().await.is_ok() {
            accepted_clone.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    });

    let plugin = WsLogging::new(
        &json!({
            "endpoint_url": format!("ws://v6rebind.ferrum.test:{}/logs", addr.port()),
            "batch_size": 1,
            "flush_interval_ms": 100,
            "max_retries": 0,
            "reconnect_delay_ms": 50,
            "buffer_capacity": 16
        }),
        client_with_dns_overrides(
            &[("v6rebind.ferrum.test", "fd00:ec2::254")],
            default_production_policy(),
        ),
    )
    .expect("build plugin");
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    plugin.log(&create_test_transaction_summary()).await;

    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(
        accepted.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "a denied IPv6 resolved address must never be dialed"
    );

    drop(plugin);
    server.abort();
}

#[tokio::test]
async fn ws_logging_denied_literal_endpoint_is_rejected_at_config_admission() {
    // IPv4 and bracketed-IPv6 literals are refused before the plugin can be
    // registered, so a denied literal never reaches the dial path at all.
    for endpoint in [
        "ws://169.254.169.254:9000/logs",
        "wss://[fd00:ec2::254]:9000/logs",
    ] {
        let error = ferrum_edge::plugins::validate_plugin_config_with_policy(
            "ws_logging",
            &json!({ "endpoint_url": endpoint }),
            &default_production_policy(),
        )
        .expect_err("denied literal endpoint must be rejected");
        assert!(
            error.contains("denied by backend egress policy"),
            "unexpected error for {endpoint}: {error}"
        );
    }
}

#[tokio::test]
async fn test_ws_logging_accepts_uppercase_scheme_and_encoded_paths() {
    for endpoint in [
        "WS://127.0.0.1:9300/logs",
        "ws://127.0.0.1:9300/ingest/a b",
        "ws://127.0.0.1:9300/ingest/\u{65e5}\u{5fd7}",
    ] {
        WsLogging::new(&json!({ "endpoint_url": endpoint }), default_client())
            .unwrap_or_else(|error| panic!("expected {endpoint} to be admitted: {error}"));
    }
}

#[tokio::test]
async fn ws_logging_canonical_urls_complete_collector_handshake() {
    async fn deliver(make_endpoint: impl FnOnce(std::net::SocketAddr) -> String) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let endpoint = make_endpoint(addr);
        let (payload_tx, payload_rx) = tokio::sync::oneshot::channel::<String>();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept");
            let ws = tokio_tungstenite::accept_async(stream)
                .await
                .expect("handshake");
            let (_sink, mut read) = ws.split();
            let payload = match read.next().await {
                Some(Ok(Message::Text(payload))) => payload.to_string(),
                other => panic!("expected text log batch, got {other:?}"),
            };
            let _ = payload_tx.send(payload);
        });

        let plugin = WsLogging::new(
            &json!({
                "endpoint_url": endpoint,
                "batch_size": 1,
                "flush_interval_ms": 100,
                "max_retries": 0,
                "reconnect_delay_ms": 50,
                "buffer_capacity": 16
            }),
            default_client(),
        )
        .expect("admitted endpoint");
        plugin.start_background_tasks().expect("live start");
        plugin.commit_background_tasks();
        plugin.log(&create_test_transaction_summary()).await;

        let payload = await_within("canonical-url batch", payload_rx)
            .await
            .expect("payload channel closed");
        assert!(
            payload.starts_with('['),
            "expected JSON-array batch, got {payload}"
        );

        drop(plugin);
        let _ = await_within("canonical-url server", server).await;
    }

    deliver(|addr| format!("WS://{addr}/logs")).await;
    deliver(|addr| format!("ws://{addr}/ingest/a b")).await;
    deliver(|addr| format!("ws://{addr}/ingest/\u{65e5}\u{5fd7}")).await;
}

#[tokio::test]
async fn ws_logging_exhausted_connection_failure_counts_batch_discard() {
    let _ws_bucket = ws_bucket_guard().await;
    let discarded_before = dropped_total("ws_logging", SinkLossReason::BatchDiscard);
    let accepted_before = accepted_total("ws_logging");
    let plugin = WsLogging::new(
        &json!({
            "endpoint_url": "ws://127.0.0.1:1/unreachable",
            "batch_size": 1,
            "flush_interval_ms": 600000,
            "max_retries": 1,
            "retry_delay_ms": 10,
            "reconnect_delay_ms": 10,
            "connect_timeout_ms": 200,
            "write_timeout_ms": 200,
            "buffer_capacity": 16
        }),
        default_client(),
    )
    .expect("build plugin");
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    plugin.log(&create_test_transaction_summary()).await;

    let after = wait_for_ws_sink_loss(SinkLossReason::BatchDiscard, discarded_before + 1).await;
    assert!(accepted_total("ws_logging") > accepted_before);
    assert_ws_batch_discard_projections();

    drop(plugin);
    let plugin = WsLogging::new(
        &json!({
            "endpoint_url": "ws://127.0.0.1:1/unreachable",
            "batch_size": 1,
            "flush_interval_ms": 600000,
            "max_retries": 0,
            "buffer_capacity": 16
        }),
        default_client(),
    )
    .expect("rebuild after drop");
    assert!(
        dropped_total("ws_logging", SinkLossReason::BatchDiscard) >= after,
        "batch_discard must persist across plugin reload"
    );
    drop(plugin);
}

#[tokio::test]
async fn ws_logging_exhausted_connect_timeout_counts_batch_discard() {
    let _ws_bucket = ws_bucket_guard().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let discarded_before = dropped_total("ws_logging", SinkLossReason::BatchDiscard);
    let plugin = WsLogging::new(
        &json!({
            "endpoint_url": format!("ws://{addr}/logs"),
            "batch_size": 1,
            "flush_interval_ms": 600000,
            "max_retries": 0,
            "retry_delay_ms": 10,
            "reconnect_delay_ms": 10,
            "connect_timeout_ms": 100,
            "write_timeout_ms": 200,
            "buffer_capacity": 16
        }),
        default_client(),
    )
    .expect("build plugin");
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    plugin.log(&create_test_transaction_summary()).await;

    wait_for_ws_sink_loss(SinkLossReason::BatchDiscard, discarded_before + 1).await;
    drop(plugin);
    drop(listener);
}

#[tokio::test]
async fn ws_logging_exhausted_handshake_failure_counts_batch_discard() {
    let _ws_bucket = ws_bucket_guard().await;
    use tokio::io::AsyncWriteExt;

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let server = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let _ = stream
                .write_all(
                    b"HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
            let _ = stream.shutdown().await;
        }
    });

    let discarded_before = dropped_total("ws_logging", SinkLossReason::BatchDiscard);
    let plugin = WsLogging::new(
        &json!({
            "endpoint_url": format!("ws://{addr}/logs"),
            "batch_size": 1,
            "flush_interval_ms": 600000,
            "max_retries": 1,
            "retry_delay_ms": 10,
            "reconnect_delay_ms": 10,
            "connect_timeout_ms": 200,
            "write_timeout_ms": 200,
            "buffer_capacity": 16
        }),
        default_client(),
    )
    .expect("build plugin");
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    plugin.log(&create_test_transaction_summary()).await;

    wait_for_ws_sink_loss(SinkLossReason::BatchDiscard, discarded_before + 1).await;
    drop(plugin);
    server.abort();
}

#[tokio::test]
async fn ws_logging_exhausted_multi_record_batch_counts_each_entry() {
    let _ws_bucket = ws_bucket_guard().await;
    let discarded_before = dropped_total("ws_logging", SinkLossReason::BatchDiscard);
    let accepted_before = accepted_total("ws_logging");
    let plugin = WsLogging::new(
        &json!({
            "endpoint_url": "ws://127.0.0.1:1/unreachable",
            "batch_size": 3,
            "flush_interval_ms": 600000,
            "max_retries": 0,
            "retry_delay_ms": 10,
            "reconnect_delay_ms": 10,
            "connect_timeout_ms": 200,
            "write_timeout_ms": 200,
            "buffer_capacity": 16
        }),
        default_client(),
    )
    .expect("build plugin");
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    for _ in 0..3 {
        plugin.log(&create_test_transaction_summary()).await;
    }

    wait_for_ws_sink_loss(SinkLossReason::BatchDiscard, discarded_before + 3).await;
    assert!(accepted_total("ws_logging") >= accepted_before + 3);
    drop(plugin);
}

#[tokio::test]
async fn ws_logging_successful_retry_does_not_count_batch_discard() {
    use tokio::io::AsyncWriteExt;

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let (payload_tx, payload_rx) = tokio::sync::oneshot::channel::<String>();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("first accept");
        let _ = stream
            .write_all(
                b"HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await;
        drop(stream);

        let (stream, _) = listener.accept().await.expect("retry accept");
        let ws = tokio_tungstenite::accept_async(stream)
            .await
            .expect("retry handshake");
        let (_sink, mut read) = ws.split();
        let payload = match read.next().await {
            Some(Ok(Message::Text(payload))) => payload.to_string(),
            other => panic!("expected text log batch, got {other:?}"),
        };
        let _ = payload_tx.send(payload);
    });

    let plugin = WsLogging::new(
        &json!({
            "endpoint_url": format!("ws://{addr}/logs"),
            "batch_size": 1,
            "flush_interval_ms": 100,
            "max_retries": 1,
            "retry_delay_ms": 20,
            "reconnect_delay_ms": 20,
            "connect_timeout_ms": 500,
            "write_timeout_ms": 500,
            "buffer_capacity": 16
        }),
        default_client(),
    )
    .expect("build plugin");
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    plugin.log(&create_test_transaction_summary()).await;

    let payload = await_within("retry-success batch", payload_rx)
        .await
        .expect("payload channel closed");
    assert!(payload.starts_with('['), "got {payload}");
    drop(plugin);
    let _ = await_within("retry-success server", server).await;
}

#[test]
fn wss_source_diagnostics_distinguish_io_invalid_source_and_size() {
    let _ = rustls::crypto::CryptoProvider::install_default(crate::ring_provider::provider());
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
        let error = WsLogging::new(
            &json!({"endpoint_url": "wss://localhost:9300/logs"}),
            client_with_ca(source),
        )
        .err()
        .expect("declared invalid CA source must reject construction");
        let rendered = ferrum_edge::startup::render_startup_error(anyhow::Error::msg(error), &[]);
        for expected in [
            "ws_logging",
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

/// Issue #6613: a failed connection is charged exactly one `reconnect_delay`
/// before the next attempt (not `reconnect_delay` + `retry_delay`), and nothing
/// after the final attempt. `127.0.0.1:1` refuses immediately, so the time to
/// the discard is the back-off ladder alone.
#[tokio::test]
async fn ws_logging_connect_failures_charge_one_backoff_and_none_after_the_last_attempt() {
    let _ws_bucket = ws_bucket_guard().await;

    // max_retries 0: a single doomed attempt must be discarded without any
    // trailing reconnect sleep (previously a full `reconnect_delay_ms`).
    let discarded_before = dropped_total("ws_logging", SinkLossReason::BatchDiscard);
    let plugin = WsLogging::new(
        &json!({
            "endpoint_url": "ws://127.0.0.1:1/unreachable",
            "batch_size": 1,
            "flush_interval_ms": 600000,
            "max_retries": 0,
            "reconnect_delay_ms": 4000,
            "connect_timeout_ms": 100,
            "buffer_capacity": 16
        }),
        default_client(),
    )
    .expect("build plugin");
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let started = std::time::Instant::now();
    plugin.log(&create_test_transaction_summary()).await;
    wait_for_ws_sink_loss(SinkLossReason::BatchDiscard, discarded_before + 1).await;
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_millis(2500),
        "no back-off may follow the final attempt; discard took {elapsed:?}"
    );
    drop(plugin);

    // max_retries 1: exactly one reconnect back-off between the two attempts.
    // The old ladder slept reconnect_delay inside connect() on BOTH attempts
    // and retry_delay on top (~7.0 s here), and a fix that only dropped the
    // trailing sleep would still take ~5.5 s; the fixed ladder takes ~1.5 s.
    // The 100 ms connect timeout keeps the bound valid on hosts that drop,
    // rather than refuse, connections to port 1.
    let discarded_before = dropped_total("ws_logging", SinkLossReason::BatchDiscard);
    let plugin = WsLogging::new(
        &json!({
            "endpoint_url": "ws://127.0.0.1:1/unreachable",
            "batch_size": 1,
            "flush_interval_ms": 600000,
            "max_retries": 1,
            "retry_delay_ms": 4000,
            "reconnect_delay_ms": 1500,
            "connect_timeout_ms": 100,
            "buffer_capacity": 16
        }),
        default_client(),
    )
    .expect("build plugin");
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();
    let started = std::time::Instant::now();
    plugin.log(&create_test_transaction_summary()).await;
    wait_for_ws_sink_loss(SinkLossReason::BatchDiscard, discarded_before + 1).await;
    let elapsed = started.elapsed();
    assert!(
        elapsed >= Duration::from_millis(1400),
        "the reconnect back-off between attempts must still be honored; discard took {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_millis(2900),
        "reconnect and retry delays must not both be charged; discard took {elapsed:?}"
    );
    drop(plugin);
}

// ---------------------------------------------------------------------------
// Endpoint admission: credential-shaped query names, port 0, fragments
// ---------------------------------------------------------------------------

/// These names match only the `auth` substring rule, not another credential
/// marker. Reverting that rule to `authorization` must fail this regression.
#[tokio::test]
async fn ws_logging_refuses_x_auth_query_credentials() {
    for name in ["x-auth", "X-AuTh", "x-%61uth"] {
        let error = WsLogging::new(
            &json!({
                "endpoint_url": format!("ws://localhost:9300/logs?{name}=xauth-canary")
            }),
            default_client(),
        )
        .err()
        .unwrap_or_else(|| panic!("{name} credential must be refused"));
        assert!(error.contains("names a credential"), "{name}: {error}");
        assert!(error.contains("custom_headers"), "{name}: {error}");
        assert!(!error.contains("xauth-canary"), "{name}: {error}");
    }
}

#[tokio::test]
async fn ws_logging_refuses_credential_query_parameters_port_zero_and_fragments() {
    for endpoint in [
        "ws://localhost:9300/logs?token=abc",
        "ws://localhost:9300/logs?access_token=abc",
        "ws://localhost:9300/logs?stream=a&API_KEY=abc",
        "ws://localhost:9300/logs?x-api-key=abc",
        "ws://localhost:9300/logs?client_secret=abc",
        "ws://localhost:9300/logs?sessionid=abc",
        "ws://localhost:9300/logs?password=abc",
        "ws://localhost:9300/logs?key=abc",
        "ws://localhost:9300/logs?auth_key=abc",
        "ws://localhost:9300/logs?private_key=abc",
        "ws://localhost:9300/logs?passphrase=abc",
        "ws://localhost:9300/logs?assertion=abc",
        "ws://localhost:9300/logs?cookie=abc",
        "ws://localhost:9300/logs?sig=abc",
        "ws://localhost:9300/logs?Authorization=Bearer%20abc",
        // Percent-encoded once: decodes to `token`.
        "ws://localhost:9300/logs?to%6Ben=abc",
        // Percent-encoded twice: still encoded after one decode.
        "ws://localhost:9300/logs?to%256Ben=abc",
    ] {
        let error = WsLogging::new(&json!({ "endpoint_url": endpoint }), default_client())
            .err()
            .unwrap_or_else(|| panic!("{endpoint} must be refused"));
        assert!(error.contains("endpoint_url"), "{endpoint}: {error}");
        assert!(
            !error.contains("abc"),
            "{endpoint}: diagnostic echoed a query value: {error}"
        );
    }

    let port_zero = WsLogging::new(
        &json!({ "endpoint_url": "ws://localhost:0/logs" }),
        default_client(),
    )
    .err()
    .expect("port 0 must be refused");
    assert!(port_zero.contains("port"), "{port_zero}");

    let fragment = WsLogging::new(
        &json!({ "endpoint_url": "ws://localhost:9300/logs#frag" }),
        default_client(),
    )
    .err()
    .expect("fragment must be refused");
    assert!(fragment.contains("fragment"), "{fragment}");

    // Non-credential query parameters stay admissible.
    for endpoint in [
        "ws://localhost:9300/logs?stream=edge&format=json",
        "ws://localhost:9300/logs?dataset=prod",
        "ws://localhost:65535/logs",
    ] {
        WsLogging::new(&json!({ "endpoint_url": endpoint }), default_client())
            .unwrap_or_else(|error| panic!("{endpoint} must be admitted: {error}"));
    }
}

// ---------------------------------------------------------------------------
// custom_headers: the supported collector-credential channel
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ws_logging_rejects_invalid_custom_headers() {
    let too_many: serde_json::Map<String, serde_json::Value> =
        (0..33).map(|i| (format!("x-h{i}"), json!("v"))).collect();
    for (headers, needle) in [
        (json!("Authorization: x"), "must be an object"),
        (json!({"Host": "evil.example"}), "handshake owns"),
        (json!({"Sec-WebSocket-Key": "AAAA"}), "handshake owns"),
        (json!({"upgrade": "h2c"}), "handshake owns"),
        (json!({"bad header": "v"}), "not a valid HTTP header name"),
        (json!({"X-Tenant": 7}), "must be a string"),
        (
            json!({"X-Tenant": "line\r\nInjected: yes"}),
            "not a valid HTTP header value",
        ),
        (
            json!({"Authorization": "a", "authorization": "b"}),
            "more than once",
        ),
        (json!(too_many), "at most 32"),
        (
            json!({"Authorization": "Bearer ${FERRUM_ADMIN_JWT_SECRET}"}),
            "FERRUM_PLUGIN_SECRET_<NAME>",
        ),
        (
            json!({"Authorization": "Bearer ${FERRUM_PLUGIN_SECRET_UNTERMINATED"}),
            "unterminated",
        ),
        (
            json!({"Authorization": "${FERRUM_PLUGIN_SECRET_A}${FERRUM_PLUGIN_SECRET_B}"}),
            "at most one",
        ),
    ] {
        let error = WsLogging::new(
            &json!({
                "endpoint_url": "ws://localhost:9300/logs",
                "custom_headers": headers
            }),
            default_client(),
        )
        .err()
        .unwrap_or_else(|| panic!("custom_headers {headers} must be refused"));
        assert!(error.contains(needle), "{headers}: {error}");
        assert!(
            !error.contains("Injected"),
            "diagnostic echoed a header value: {error}"
        );
    }
}

#[tokio::test]
async fn ws_logging_rejects_invalid_inbound_message_policy() {
    for policy in [json!("drop"), json!(true), json!("")] {
        let error = WsLogging::new(
            &json!({
                "endpoint_url": "ws://localhost:9300/logs",
                "inbound_message_policy": policy
            }),
            default_client(),
        )
        .err()
        .unwrap_or_else(|| panic!("inbound_message_policy {policy} must be refused"));
        assert!(error.contains("inbound_message_policy"), "{error}");
    }
    for policy in ["invalidate", "ignore"] {
        WsLogging::new(
            &json!({
                "endpoint_url": "ws://localhost:9300/logs",
                "inbound_message_policy": policy
            }),
            default_client(),
        )
        .unwrap_or_else(|error| panic!("{policy} must be admitted: {error}"));
    }
}

/// The upgrade request carries `custom_headers` (with a resolved
/// plugin-secret reference) while its request target carries no credential.
// tokio-tungstenite's header callback requires its concrete ErrorResponse;
// the test cannot box that error without changing the callback contract.
#[allow(clippy::result_large_err)]
#[tokio::test]
async fn ws_logging_custom_headers_reach_the_collector_handshake() {
    const SECRET_CANARY: &str = "ws-logging-header-secret-canary";
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let endpoint = format!("ws://{addr}/logs?stream=edge");
    let (seen_tx, seen_rx) = tokio::sync::oneshot::channel::<(String, String, String, String)>();
    let (batch_tx, batch_rx) = tokio::sync::oneshot::channel::<String>();

    let server = tokio::spawn(async move {
        use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
        let (stream, _) = listener.accept().await.expect("accept");
        let capture = move |req: &Request, res: Response| -> Result<Response, ErrorResponse> {
            let header = |name: &str| {
                req.headers()
                    .get(name)
                    .and_then(|value| value.to_str().ok())
                    .unwrap_or_default()
                    .to_string()
            };
            let target = req
                .uri()
                .path_and_query()
                .map(|pq| pq.as_str().to_string())
                .unwrap_or_default();
            let _ = seen_tx.send((
                header("authorization"),
                header("x-collector-tenant"),
                header("x-auth"),
                target,
            ));
            Ok(res)
        };
        let ws = tokio_tungstenite::accept_hdr_async(stream, capture)
            .await
            .expect("handshake");
        let (_sink, mut read) = ws.split();
        let _ = batch_tx.send(match read.next().await {
            Some(Ok(Message::Text(payload))) => payload.to_string(),
            other => format!("unexpected collector read: {other:?}"),
        });
    });

    // The secret resolves in `start_background_tasks` on the serving node;
    // hold the env lock across construction and start, then release it before
    // any await.
    let plugin = {
        let env = crate::unit::env_lock::EnvGuard::new(&[]);
        env.set("FERRUM_PLUGIN_SECRET_WS_LOGGING_TEST_TOKEN", SECRET_CANARY);
        let plugin = WsLogging::new(
            &json!({
                "endpoint_url": endpoint,
                "custom_headers": {
                    "Authorization": "Bearer ${FERRUM_PLUGIN_SECRET_WS_LOGGING_TEST_TOKEN}",
                    "X-Collector-Tenant": "acme",
                    "X-Auth": "${FERRUM_PLUGIN_SECRET_WS_LOGGING_TEST_TOKEN}"
                },
                "batch_size": 1,
                "flush_interval_ms": 100,
                "max_retries": 0,
                "reconnect_delay_ms": 100,
                "buffer_capacity": 16
            }),
            default_client(),
        )
        .expect("build plugin");
        plugin.start_background_tasks().expect("live start");
        plugin
    };
    plugin.commit_background_tasks();
    plugin.log(&create_test_transaction_summary()).await;

    let (authorization, tenant, x_auth, target) = await_within("captured handshake", seen_rx)
        .await
        .expect("handshake channel closed");
    assert_eq!(authorization, format!("Bearer {SECRET_CANARY}"));
    assert_eq!(tenant, "acme");
    assert_eq!(x_auth, SECRET_CANARY);
    assert_eq!(target, "/logs?stream=edge");
    assert!(!target.contains(SECRET_CANARY));
    let batch = await_within("authenticated batch", batch_rx)
        .await
        .expect("batch channel closed");
    assert!(
        batch.starts_with('['),
        "authenticated upgrade must deliver a batch: {batch}"
    );

    drop(plugin);
    await_within("custom-headers server shutdown", server)
        .await
        .expect("collector task");
}

// ---------------------------------------------------------------------------
// inbound_message_policy: ignore keeps an acknowledging collector's connection
// ---------------------------------------------------------------------------

/// Receives `(connection number, payload length)` for each collector batch.
type BatchReceiver = tokio::sync::mpsc::UnboundedReceiver<(usize, usize)>;

/// Spawn a collector that numbers each accepted connection, answers every
/// Text batch with a Text acknowledgement when `ack` is set, and reports
/// `(connection number, payload length)` per received batch.
fn spawn_counting_collector(
    listener: TcpListener,
    ack: bool,
) -> (tokio::task::JoinHandle<()>, BatchReceiver) {
    let (batch_tx, batch_rx) = tokio::sync::mpsc::unbounded_channel::<(usize, usize)>();
    let server = tokio::spawn(async move {
        let mut connection = 0usize;
        while let Ok((stream, _)) = listener.accept().await {
            connection += 1;
            let number = connection;
            let batch_tx = batch_tx.clone();
            tokio::spawn(async move {
                let Ok(ws) = tokio_tungstenite::accept_async(stream).await else {
                    return;
                };
                let (mut sink, mut read) = ws.split();
                while let Some(Ok(message)) = read.next().await {
                    if let Message::Text(payload) = message {
                        let _ = batch_tx.send((number, payload.len()));
                        if ack && sink.send(Message::Text("ack".into())).await.is_err() {
                            return;
                        }
                    }
                }
            });
        }
    });
    (server, batch_rx)
}

async fn next_batch(batches: &mut BatchReceiver, label: &str) -> (usize, usize) {
    await_within(label, batches.recv())
        .await
        .unwrap_or_else(|| panic!("collector closed before {label}"))
}

#[tokio::test]
async fn ws_logging_ignore_policy_keeps_connection_across_acknowledgements() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let (server, mut batches) = spawn_counting_collector(listener, true);

    let plugin = WsLogging::new(
        &json!({
            "endpoint_url": format!("ws://{addr}/logs"),
            "inbound_message_policy": "ignore",
            "batch_size": 1,
            "flush_interval_ms": 100,
            "max_retries": 2,
            "retry_delay_ms": 50,
            "reconnect_delay_ms": 50,
            "buffer_capacity": 16
        }),
        default_client(),
    )
    .expect("build plugin");
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();

    for round in 0..3 {
        plugin.log(&create_test_transaction_summary()).await;
        let (connection, _) = next_batch(&mut batches, "acknowledged batch").await;
        assert_eq!(
            connection, 1,
            "batch {round} must reuse the first connection under `ignore`"
        );
        // Give the drain task time to read the acknowledgement before the
        // next batch; under `invalidate` that read would force a reconnect.
        tokio::time::sleep(Duration::from_millis(150)).await;
    }

    drop(plugin);
    server.abort();
}

// ---------------------------------------------------------------------------
// Large successful sends retire the connection (codec buffer release)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ws_logging_large_batch_send_retires_connection_and_small_batches_reuse() {
    use ferrum_edge::plugins::ws_logging::WS_MAX_PERSISTENT_FRAME_BYTES;

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let (server, mut batches) = spawn_counting_collector(listener, false);

    let plugin = WsLogging::new(
        &json!({
            "endpoint_url": format!("ws://{addr}/logs"),
            // Only batch size triggers a flush, so each pair is one frame.
            "batch_size": 2,
            "flush_interval_ms": 600000,
            "max_retries": 1,
            "retry_delay_ms": 50,
            "reconnect_delay_ms": 50,
            "buffer_capacity": 16,
            "max_entry_bytes": 1048576,
            "buffer_max_bytes": 16777216
        }),
        default_client(),
    )
    .expect("build plugin");
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();

    // Two ~600 KiB records: one frame above the persistent-frame ceiling.
    let mut large = test_ws_disconnect_context();
    large.proxy_name = Some("p".repeat(600 * 1024));
    plugin.on_ws_disconnect(&large).await;
    plugin.on_ws_disconnect(&large).await;
    let (first_connection, first_len) = next_batch(&mut batches, "large batch").await;
    assert_eq!(first_connection, 1);
    assert!(
        first_len > WS_MAX_PERSISTENT_FRAME_BYTES,
        "fixture must exceed the ceiling: {first_len}"
    );

    // The large send closed connection 1, so the next batch dials afresh, and
    // a small batch keeps its connection for the one after it.
    let small = test_ws_disconnect_context();
    plugin.on_ws_disconnect(&small).await;
    plugin.on_ws_disconnect(&small).await;
    let (second_connection, second_len) = next_batch(&mut batches, "first small batch").await;
    assert!(second_len < WS_MAX_PERSISTENT_FRAME_BYTES);
    assert_eq!(
        second_connection, 2,
        "a connection that sent a frame above the ceiling must not be reused"
    );

    plugin.on_ws_disconnect(&small).await;
    plugin.on_ws_disconnect(&small).await;
    let (third_connection, _) = next_batch(&mut batches, "second small batch").await;
    assert_eq!(
        third_connection, 2,
        "a connection that only sent small frames stays persistent"
    );

    drop(plugin);
    server.abort();
}

// ---------------------------------------------------------------------------
// Per-candidate dial time slices
// ---------------------------------------------------------------------------

#[test]
fn candidate_connect_slice_shares_remaining_budget_and_leaves_last_unsliced() {
    use ferrum_edge::plugins::ws_logging::candidate_connect_slice;

    let budget = Duration::from_millis(6000);
    assert_eq!(candidate_connect_slice(budget, 0), None);
    assert_eq!(candidate_connect_slice(budget, 1), None);
    assert_eq!(
        candidate_connect_slice(budget, 2),
        Some(Duration::from_millis(3000))
    );
    assert_eq!(
        candidate_connect_slice(budget, 3),
        Some(Duration::from_millis(2000))
    );
    assert_eq!(
        candidate_connect_slice(Duration::ZERO, 2),
        Some(Duration::ZERO)
    );
}

#[tokio::test]
async fn ws_logging_unreachable_first_candidate_cannot_starve_a_live_second() {
    use ferrum_edge::plugins::ws_logging::dial_screened_candidates;
    use std::net::{IpAddr, Ipv4Addr};

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("local_addr").port();
    let accept = tokio::spawn(async move { listener.accept().await.map(|(stream, _)| stream) });

    // TEST-NET-1 (RFC 5737) is never routed: a SYN to it is dropped (the
    // blackhole case) or refused locally at once; either way the live
    // loopback candidate must be reached inside the establishment budget.
    let candidates = [
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
    ];
    let deadline = tokio::time::Instant::now() + Duration::from_millis(1500);
    let stream = tokio::time::timeout(
        Duration::from_secs(4),
        dial_screened_candidates(&candidates, port, deadline, |_| Ok(())),
    )
    .await
    .expect("dial must finish within the budget")
    .expect("the live second candidate must be dialed");
    assert_eq!(
        stream.peer_addr().expect("peer").ip(),
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    );
    let _ = await_within("loopback accept", accept).await;
}

#[tokio::test]
async fn ws_logging_candidate_screen_refusal_fails_the_whole_dial() {
    use ferrum_edge::plugins::ws_logging::dial_screened_candidates;
    use std::net::{IpAddr, Ipv4Addr};

    let candidates = [IpAddr::V4(Ipv4Addr::LOCALHOST)];
    let deadline = tokio::time::Instant::now() + Duration::from_millis(500);
    let error = dial_screened_candidates(&candidates, 9, deadline, |candidate| {
        Err(format!("dial candidate {candidate} denied"))
    })
    .await
    .expect_err("a screen refusal must fail the dial");
    assert!(error.contains("denied"), "{error}");
}

/// Admission is shape-only: a control plane (or `validate`) admits a
/// well-shaped `custom_headers` reference without the variable, while the
/// serving node's activation fails closed until the variable exists.
#[tokio::test]
async fn ws_logging_header_secret_resolves_on_the_serving_node_not_at_admission() {
    const REFERENCE: &str = "FERRUM_PLUGIN_SECRET_WS_LOGGING_ACTIVATION_TOKEN";
    let config = json!({
        "endpoint_url": "ws://collector.example.com/ingest",
        "custom_headers": {
            "Authorization": format!("Bearer ${{{REFERENCE}}}")
        }
    });
    let env = crate::unit::env_lock::EnvGuard::new(&[]);

    ferrum_edge::plugins::validate_plugin_config("ws_logging", &config)
        .expect("admission must not need the collector credential");
    let plugin = WsLogging::new(&config, default_client())
        .expect("construction must not read the referenced variable");

    let error = plugin
        .start_background_tasks()
        .expect_err("activation without the variable must fail closed");
    assert!(error.contains("is not set"), "{error}");
    assert!(
        !error.contains(REFERENCE),
        "diagnostic named the referenced variable: {error}"
    );

    // Out-of-namespace references are still refused at admission.
    let refused = json!({
        "endpoint_url": "ws://collector.example.com/ingest",
        "custom_headers": { "Authorization": "Bearer ${FERRUM_ADMIN_JWT_SECRET}" }
    });
    let error = ferrum_edge::plugins::validate_plugin_config("ws_logging", &refused)
        .expect_err("an out-of-namespace reference must be refused at admission");
    assert!(error.contains("FERRUM_PLUGIN_SECRET_<NAME>"), "{error}");

    // The failed activation restored its pending config, so it retries once
    // the serving node has the variable; a header-invalid value still fails.
    env.set(REFERENCE, "line\nbreak");
    let error = plugin
        .start_background_tasks()
        .expect_err("a header-invalid secret must fail activation");
    assert!(error.contains("not a valid HTTP header value"), "{error}");
    assert!(
        !error.contains("break"),
        "diagnostic echoed the secret: {error}"
    );
    env.set(REFERENCE, "collector-token");
    plugin
        .start_background_tasks()
        .expect("activation succeeds once the variable is set");
    drop(plugin);
    drop(env);
}

fn leaked_ceiling(
    max_bytes: usize,
) -> &'static ferrum_edge::plugins::utils::byte_budget::RetainedByteCeiling {
    Box::leak(Box::new(
        ferrum_edge::plugins::utils::byte_budget::RetainedByteCeiling::new(max_bytes),
    ))
}

fn ws_logging_with_ceiling(
    config: serde_json::Value,
    ceiling: &'static ferrum_edge::plugins::utils::byte_budget::RetainedByteCeiling,
) -> WsLogging {
    ferrum_edge::_test_support::ws_logging_with_ceiling_for_test(&config, default_client(), ceiling)
        .expect("build plugin")
}

/// Wait until `ceiling.used()` equals `expected`, returning the last value.
async fn wait_for_ceiling_used(
    ceiling: &'static ferrum_edge::plugins::utils::byte_budget::RetainedByteCeiling,
    expected: usize,
) -> usize {
    let start = tokio::time::Instant::now();
    loop {
        let used = ceiling.used();
        if used == expected || start.elapsed() > Duration::from_secs(5) {
            return used;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// A disconnect record whose serialized JSON is roughly `bytes` long.
fn disconnect_of_about(bytes: usize) -> WsDisconnectContext {
    let mut ctx = test_ws_disconnect_context();
    ctx.proxy_name = Some("p".repeat(bytes));
    ctx
}

/// A kept connection charges its codec output buffer against the ceiling
/// once the batch's own leases are released, exactly and only while it lives.
#[tokio::test]
async fn ws_logging_kept_connection_charges_codec_output_capacity() {
    use ferrum_edge::plugins::ws_logging::{WS_MAX_PERSISTENT_FRAME_BYTES, codec_output_charge};

    let ceiling = leaked_ceiling(64 * 1024 * 1024);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let (server, mut batches) = spawn_counting_collector(listener, false);
    let plugin = ws_logging_with_ceiling(
        json!({
            "endpoint_url": format!("ws://{addr}/logs"),
            "batch_size": 1,
            "flush_interval_ms": 600000,
            "max_retries": 1,
            "retry_delay_ms": 50,
            "reconnect_delay_ms": 50,
            "buffer_capacity": 16,
            "max_entry_bytes": 1048576,
            "buffer_max_bytes": 16777216
        }),
        ceiling,
    );
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();

    // ~400 KiB: below the persistent-frame ceiling, so the connection is kept.
    plugin
        .on_ws_disconnect(&disconnect_of_about(400 * 1024))
        .await;
    let (first_connection, first_len) = next_batch(&mut batches, "large kept batch").await;
    assert_eq!(first_connection, 1);
    assert!(first_len < WS_MAX_PERSISTENT_FRAME_BYTES);
    let expected = codec_output_charge(first_len);
    assert_eq!(
        wait_for_ceiling_used(ceiling, expected).await,
        expected,
        "once the batch leases drop, only the kept connection's codec charge remains"
    );

    // A smaller later frame neither grows nor shrinks the charge.
    plugin.on_ws_disconnect(&test_ws_disconnect_context()).await;
    let (second_connection, _) = next_batch(&mut batches, "small batch").await;
    assert_eq!(second_connection, 1, "the connection must be kept");
    assert_eq!(wait_for_ceiling_used(ceiling, expected).await, expected);

    // Dropping the sink closes the connection and releases the charge.
    drop(plugin);
    assert_eq!(wait_for_ceiling_used(ceiling, 0).await, 0);
    server.abort();
}

/// PR6852-SOL-5: a kept connection must never hold so much of the ceiling
/// that the sink's own next records cannot be admitted. With a 1 MiB ceiling
/// and eight ~58 KiB records (all admissible: seven exact leases plus one
/// provisional reservation fit), keeping the ~480 KiB frame's codec charge
/// would leave less than one provisional admission; the connection must close
/// instead, and later records must still be admitted and delivered.
#[tokio::test]
async fn ws_logging_codec_charge_never_starves_later_admissions() {
    let ceiling = leaked_ceiling(1_048_576);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let (server, mut batches) = spawn_counting_collector(listener, false);
    let plugin = ws_logging_with_ceiling(
        json!({
            "endpoint_url": format!("ws://{addr}/logs"),
            "batch_size": 8,
            "flush_interval_ms": 600000,
            "max_retries": 1,
            "retry_delay_ms": 50,
            "reconnect_delay_ms": 50,
            "buffer_capacity": 64
        }),
        ceiling,
    );
    plugin.start_background_tasks().expect("live start");
    plugin.commit_background_tasks();

    let large = disconnect_of_about(58 * 1024);
    for _ in 0..8 {
        plugin.on_ws_disconnect(&large).await;
    }
    let (first_connection, first_len) = next_batch(&mut batches, "near-ceiling batch").await;
    assert_eq!(first_connection, 1);
    assert!(
        first_len > 400 * 1024,
        "fixture batch too small: {first_len}"
    );
    assert_eq!(
        wait_for_ceiling_used(ceiling, 0).await,
        0,
        "a connection whose charge would starve admission must release it"
    );

    // Small records are admitted and delivered without any external
    // disconnect.
    let small = test_ws_disconnect_context();
    for _ in 0..8 {
        plugin.on_ws_disconnect(&small).await;
    }
    let (second_connection, _) = next_batch(&mut batches, "post-pressure batch").await;
    assert_eq!(second_connection, 2);

    drop(plugin);
    server.abort();
}

/// Refusals while connecting and after a kept send precede the next send's
/// fresh retention check. Both initial flush triggers and a reused connection
/// must supersede stale pressure. Partial batches witness timer turns.
#[tokio::test]
async fn ws_logging_fresh_keep_decision_supersedes_stale_ceiling_rejection() {
    use ferrum_edge::plugins::ws_logging::codec_output_charge;

    for first_batch_entries in [1, 2] {
        let ceiling = leaked_ceiling(64 * 1024 * 1024);
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let (connecting_tx, connecting_rx) = tokio::sync::oneshot::channel();
        let (upgrade_tx, upgrade_rx) = tokio::sync::oneshot::channel();
        let (batch_tx, mut batches) = tokio::sync::mpsc::unbounded_channel();
        let server = tokio::spawn(async move {
            let mut first_upgrade = Some((connecting_tx, upgrade_rx));
            let mut connection = 0;
            while let Ok((stream, _)) = listener.accept().await {
                connection += 1;
                if let Some((connecting_tx, upgrade_rx)) = first_upgrade.take() {
                    connecting_tx.send(()).expect("signal connect");
                    upgrade_rx.await.expect("release upgrade");
                }
                let batch_tx = batch_tx.clone();
                tokio::spawn(async move {
                    let ws = tokio_tungstenite::accept_async(stream)
                        .await
                        .expect("collector upgrade");
                    let (_sink, mut read) = ws.split();
                    while let Some(Ok(message)) = read.next().await {
                        if let Message::Text(payload) = message {
                            let _ = batch_tx.send((connection, payload.len()));
                        }
                    }
                });
            }
        });
        let plugin = ws_logging_with_ceiling(
            json!({
                "endpoint_url": format!("ws://{addr}/logs"),
                "batch_size": 2,
                "flush_interval_ms": 1000,
                "max_retries": 0
            }),
            ceiling,
        );
        plugin.start_background_tasks().expect("live start");
        plugin.commit_background_tasks();
        let summary = create_test_transaction_summary();
        for _ in 0..first_batch_entries {
            plugin.log(&summary).await;
        }
        await_within("worker connecting", connecting_rx)
            .await
            .expect("connect signal");
        // The worker has started and is blocked in establishment. There is
        // plenty of headroom by the time it can decide to keep the connection.
        assert!(ceiling.try_acquire(usize::MAX).is_none());
        upgrade_tx.send(()).expect("allow upgrade");
        let (connection, first_len) = next_batch(&mut batches, "freshly kept batch").await;
        assert_eq!(connection, 1);
        let charge = codec_output_charge(first_len);
        assert_eq!(wait_for_ceiling_used(ceiling, charge).await, charge);

        plugin.log(&summary).await;
        let (connection, _) = next_batch(&mut batches, "timed batch before new pressure").await;
        assert_eq!(connection, 1);

        // The timed batch witnesses a flush/reclaim turn on the kept socket.
        // Freeze the clock so the next reclaim cannot race the size-triggered
        // keep decision, even if this test is descheduled by a busy CI runner.
        tokio::time::pause();
        // First send without new pressure: the worker checks ready reclaim
        // ticks before receiving records, so its settled batch is a barrier
        // for any reclaim tick still pending from the witnessed flush turn.
        for inject_pressure in [false, true] {
            if inject_pressure {
                assert!(ceiling.try_acquire(usize::MAX).is_none());
            }
            for _ in 0..2 {
                plugin.log(&summary).await;
            }
            let (connection, _) = {
                let kept_batch = async {
                    let (connection, len) =
                        next_batch(&mut batches, "fresh keep on reused socket").await;
                    let expected = charge.max(codec_output_charge(len));
                    while ceiling.used() != expected {
                        tokio::task::yield_now().await;
                    }
                    (connection, len)
                };
                tokio::pin!(kept_batch);
                let deadline = std::time::Instant::now() + Duration::from_secs(5);
                std::future::poll_fn(|cx| {
                    assert!(
                        std::time::Instant::now() < deadline,
                        "timed out waiting for a settled keep on the reused socket"
                    );
                    let result = std::future::Future::poll(kept_batch.as_mut(), cx);
                    if result.is_pending() {
                        // Keep the runtime runnable while polling real socket I/O:
                        // paused Tokio time must not auto-advance to reclamation.
                        cx.waker().wake_by_ref();
                    }
                    result
                })
                .await
            };
            assert_eq!(connection, 1, "fresh keep must reuse the existing socket");
        }
        tokio::time::resume();

        for turn in 1..=2 {
            plugin.log(&summary).await;
            // One record cannot trigger the size threshold: receiving each
            // batch proves a flush tick ran. Two turns also catch retirement
            // if the reclaim tick follows the first timed send. Connect-time
            // initialization cannot supersede the second pressure injection:
            // removing only the per-send snapshot refresh must fail here.
            let (connection, _) = next_batch(&mut batches, "later timed batch").await;
            assert_eq!(
                connection, 1,
                "stale pressure retired a fresh keep: first batch {first_batch_entries}, turn {turn}"
            );
        }

        drop(plugin);
        assert_eq!(wait_for_ceiling_used(ceiling, 0).await, 0);
        server.abort();
    }
}

/// An idle kept connection gives its codec charge back on the independent
/// reclaim timer, even with a ten-minute partial-batch flush interval.
#[tokio::test]
async fn ws_logging_idle_connection_releases_codec_charge_under_ceiling_pressure() {
    use ferrum_edge::plugins::ws_logging::codec_output_charge;

    let ceiling = leaked_ceiling(64 * 1024 * 1024);
    let config = |addr: std::net::SocketAddr| {
        json!({
            "endpoint_url": format!("ws://{addr}/logs"),
            "batch_size": 1,
            "flush_interval_ms": 600000,
            "max_retries": 1,
            "retry_delay_ms": 50,
            "reconnect_delay_ms": 50,
            "buffer_capacity": 16,
            "max_entry_bytes": 1048576,
            "buffer_max_bytes": 16777216
        })
    };
    let listener_a = TcpListener::bind("127.0.0.1:0").await.expect("bind a");
    let listener_b = TcpListener::bind("127.0.0.1:0").await.expect("bind b");
    let addr_a = listener_a.local_addr().expect("addr a");
    let addr_b = listener_b.local_addr().expect("addr b");
    let (server_a, mut batches_a) = spawn_counting_collector(listener_a, false);
    let (server_b, mut batches_b) = spawn_counting_collector(listener_b, false);
    let plugin_a = ws_logging_with_ceiling(config(addr_a), ceiling);
    let plugin_b = ws_logging_with_ceiling(config(addr_b), ceiling);
    for plugin in [&plugin_a, &plugin_b] {
        plugin.start_background_tasks().expect("live start");
        plugin.commit_background_tasks();
    }

    plugin_a
        .on_ws_disconnect(&disconnect_of_about(300 * 1024))
        .await;
    plugin_b
        .on_ws_disconnect(&disconnect_of_about(300 * 1024))
        .await;
    let (_, len_a) = next_batch(&mut batches_a, "sink a batch").await;
    let (_, len_b) = next_batch(&mut batches_b, "sink b batch").await;
    let both = codec_output_charge(len_a) + codec_output_charge(len_b);
    assert_eq!(
        wait_for_ceiling_used(ceiling, both).await,
        both,
        "both idle connections are kept and charged"
    );

    // Any refusal on the shared ceiling (here a reservation larger than the
    // whole ceiling) is pressure: both idle connections must close and give
    // their charges back without waiting for the ten-minute flush tick.
    assert!(ceiling.try_acquire(usize::MAX).is_none());
    assert_eq!(
        wait_for_ceiling_used(ceiling, 0).await,
        0,
        "idle kept connections must release their codec charge under pressure"
    );

    // Both sinks still deliver afterwards, on fresh connections.
    plugin_a
        .on_ws_disconnect(&test_ws_disconnect_context())
        .await;
    plugin_b
        .on_ws_disconnect(&test_ws_disconnect_context())
        .await;
    let (connection_a, _) = next_batch(&mut batches_a, "sink a after pressure").await;
    let (connection_b, _) = next_batch(&mut batches_b, "sink b after pressure").await;
    assert_eq!((connection_a, connection_b), (2, 2));

    drop(plugin_a);
    drop(plugin_b);
    server_a.abort();
    server_b.abort();
}

#[test]
fn codec_output_charge_covers_twice_the_frame() {
    use ferrum_edge::plugins::ws_logging::codec_output_charge;
    assert!(codec_output_charge(0) > 0);
    assert!(codec_output_charge(400 * 1024) >= 2 * (400 * 1024 + 14));
    assert_eq!(codec_output_charge(usize::MAX), usize::MAX);
}
